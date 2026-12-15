// SPDX-License-Identifier: MIT
//
// Tests for ChameleonAbiPass — non-ABI calling conventions, parameter
// slot-stuffing/permutation, vector lane smuggling, 2-share cross-bank shadow
// returns, public C-ABI trampoline wrapping, and Register-Bank Carousel.

#include "TestHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/passes/ChameleonAbi.hpp"

#include "llvm/IR/CallingConv.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"

#include <set>
#include <string>

using namespace llvm;
using namespace morok::test;

namespace {

const char *kInternalAndPublicIR = R"ir(
target triple = "x86_64-unknown-linux-gnu"

define internal i64 @secret_mix(i64 %a, i32 %b, i64 %c) {
entry:
  %be = zext i32 %b to i64
  %s1 = add i64 %a, %be
  %s2 = mul i64 %s1, %c
  %s3 = xor i64 %s2, %a
  ret i64 %s3
}

define i64 @entry_fn(i64 %x, i32 %y) {
entry:
  %r1 = call i64 @secret_mix(i64 %x, i32 %y, i64 42)
  %r2 = add i64 %r1, %x
  ret i64 %r2
}
)ir";

const char *kRecursiveInternalIR = R"ir(
target triple = "x86_64-unknown-linux-gnu"

define internal i32 @fact(i32 %n) {
entry:
  %cmp = icmp ule i32 %n, 1
  br i1 %cmp, label %base, label %rec
base:
  ret i32 1
rec:
  %nm1 = sub i32 %n, 1
  %sub = call i32 @fact(i32 %nm1)
  %res = mul i32 %n, %sub
  ret i32 %res
}

define i32 @run_fact(i32 %n) {
entry:
  %r = call i32 @fact(i32 %n)
  ret i32 %r
}
)ir";

const char *kHazardousIR = R"ir(
target triple = "x86_64-unknown-linux-gnu"

define i32 @vararg_fn(i32 %a, ...) {
entry:
  %b = add i32 %a, 1
  ret i32 %b
}

define void @sret_fn(ptr sret(i64) %out, i64 %v) {
entry:
  store i64 %v, ptr %out
  ret void
}

define void @naked_fn() naked {
entry:
  unreachable
}

define i32 @musttail_callee(i32 %x) {
entry:
  %y = add i32 %x, 7
  ret i32 %y
}

define i32 @musttail_caller(i32 %x) {
entry:
  %r = musttail call i32 @musttail_callee(i32 %x)
  ret i32 %r
}
)ir";

std::string printModuleIR(const Module &M) {
    std::string Out;
    raw_string_ostream OS(Out);
    M.print(OS, nullptr);
    return Out;
}

void runO2(Module &M) {
    LoopAnalysisManager LAM;
    FunctionAnalysisManager FAM;
    CGSCCAnalysisManager CGAM;
    ModuleAnalysisManager MAM;
    PassBuilder PB(M.getContext());
    PB.registerModuleAnalyses(MAM);
    PB.registerCGSCCAnalyses(CGAM);
    PB.registerFunctionAnalyses(FAM);
    PB.registerLoopAnalyses(LAM);
    PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);
    ModulePassManager MPM =
        PB.buildPerModuleDefaultPipeline(OptimizationLevel::O2);
    MPM.run(M, MAM);
}

} // namespace

TEST_CASE("ChameleonAbi scrambles internal callees and wraps public functions") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kInternalAndPublicIR);
    morok::core::Xoshiro256pp eng = morok::core::Xoshiro256pp::fromSeed(0xC4A31ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::ChameleonAbiParams params;
    params.probability = 100;
    params.wrap_public = true;
    params.shadow_return = true;
    params.vector_smuggle = true;
    params.register_carousel = true;
    params.max_decoy_args = 3;

    const bool changed = morok::passes::chameleonAbiModule(*M, params, rng);
    REQUIRE(changed);
    CHECK_FALSE(verifyModule(*M, &errs()));

    // Original internal function should have been erased in-place.
    CHECK(M->getFunction("secret_mix") == nullptr);

    // Public function keeps exact C-ABI signature, now acts as a trampoline.
    Function *EntryFn = M->getFunction("entry_fn");
    REQUIRE(EntryFn != nullptr);
    CHECK(EntryFn->getCallingConv() == CallingConv::C);
    CHECK(EntryFn->arg_size() == 2);
    CHECK(EntryFn->getReturnType()->isIntegerTy(64));

    // At least two private morok.abi.impl.* functions with non-C calling convs
    // and 2-share shadow return { i64, <2 x i64> } should exist.
    unsigned implCount = 0;
    unsigned shadowRetCount = 0;
    unsigned shufCount = 0;
    for (Function &F : *M) {
        if (!F.getName().starts_with("morok.abi.impl."))
            continue;
        ++implCount;
        CHECK(F.hasPrivateLinkage());
        CHECK(F.getCallingConv() != CallingConv::C);
        CHECK(F.hasFnAttribute(Attribute::NoInline));
        if (auto *ST = dyn_cast<StructType>(F.getReturnType())) {
            if (ST->getNumElements() == 2 &&
                ST->getElementType(0)->isIntegerTy(64) &&
                ST->getElementType(1)->isVectorTy()) {
                ++shadowRetCount;
            }
        }
        for (Instruction &I : instructions(F)) {
            if (isa<ShuffleVectorInst>(&I))
                ++shufCount;
        }
    }
    CHECK(implCount == 2);
    CHECK(shadowRetCount == 2);
    CHECK(shufCount >= 1);

    // Post-pass -O2 must preserve validity.
    runO2(*M);
    CHECK_FALSE(verifyModule(*M, &errs()));
}

TEST_CASE("ChameleonAbi respects wrap_public = false") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kInternalAndPublicIR);
    morok::core::Xoshiro256pp eng = morok::core::Xoshiro256pp::fromSeed(0x12345ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::ChameleonAbiParams params;
    params.wrap_public = false;
    REQUIRE(morok::passes::chameleonAbiModule(*M, params, rng));
    CHECK_FALSE(verifyModule(*M, &errs()));

    CHECK(M->getFunction("secret_mix") == nullptr);
    CHECK(M->getFunction("morok.abi.impl.entry_fn") == nullptr);
    CHECK(M->getFunction("morok.abi.impl.secret_mix") != nullptr);
}

TEST_CASE("ChameleonAbi handles self-recursive internal functions cleanly") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kRecursiveInternalIR);
    morok::core::Xoshiro256pp eng = morok::core::Xoshiro256pp::fromSeed(0xFACC7ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::ChameleonAbiParams params;
    params.wrap_public = true;
    REQUIRE(morok::passes::chameleonAbiModule(*M, params, rng));
    CHECK_FALSE(verifyModule(*M, &errs()));
    CHECK(M->getFunction("fact") == nullptr);
    CHECK(M->getFunction("morok.abi.impl.fact") != nullptr);

    runO2(*M);
    CHECK_FALSE(verifyModule(*M, &errs()));
}

TEST_CASE("ChameleonAbi skips ABI-hazardous constructs safely") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kHazardousIR);
    morok::core::Xoshiro256pp eng = morok::core::Xoshiro256pp::fromSeed(0x9999ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::ChameleonAbiParams params;
    params.wrap_public = true;
    // musttail_callee is eligible for wrap_public (it has a normal body), while
    // vararg_fn, sret_fn, naked_fn, and musttail_caller MUST be skipped.
    (void)morok::passes::chameleonAbiModule(*M, params, rng);
    CHECK_FALSE(verifyModule(*M, &errs()));

    CHECK(M->getFunction("morok.abi.impl.vararg_fn") == nullptr);
    CHECK(M->getFunction("morok.abi.impl.sret_fn") == nullptr);
    CHECK(M->getFunction("morok.abi.impl.naked_fn") == nullptr);
    CHECK(M->getFunction("morok.abi.impl.musttail_caller") == nullptr);
}

TEST_CASE("ChameleonAbi is deterministic and varies calling conventions across targets/seeds") {
    const char *Triples[] = {
        "x86_64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
        "aarch64-unknown-linux-gnu",
        "arm64-apple-darwin",
    };

    for (const char *TripleStr : Triples) {
        std::set<CallingConv::ID> SeenCCs;
        for (std::uint64_t seed = 1; seed <= 12; ++seed) {
            LLVMContext Ctx;
            auto M = parse(Ctx, kInternalAndPublicIR);
            M->setTargetTriple(Triple(TripleStr));
            morok::core::Xoshiro256pp eng =
                morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(eng);

            morok::passes::ChameleonAbiParams params;
            REQUIRE(morok::passes::chameleonAbiModule(*M, params, rng));
            CHECK_FALSE(verifyModule(*M, &errs()));

            for (Function &F : *M) {
                if (F.getName().starts_with("morok.abi.impl."))
                    SeenCCs.insert(F.getCallingConv());
            }
        }
        CHECK(SeenCCs.size() >= 3);
    }

    // Same seed -> byte-for-byte identical IR.
    LLVMContext Ctx1, Ctx2;
    auto M1 = parse(Ctx1, kInternalAndPublicIR);
    auto M2 = parse(Ctx2, kInternalAndPublicIR);
    morok::core::Xoshiro256pp e1 = morok::core::Xoshiro256pp::fromSeed(0xCAFEBABEULL);
    morok::core::Xoshiro256pp e2 = morok::core::Xoshiro256pp::fromSeed(0xCAFEBABEULL);
    morok::ir::IRRandom r1(e1), r2(e2);
    morok::passes::ChameleonAbiParams params;
    REQUIRE(morok::passes::chameleonAbiModule(*M1, params, r1));
    REQUIRE(morok::passes::chameleonAbiModule(*M2, params, r2));
    CHECK(printModuleIR(*M1) == printModuleIR(*M2));
}
