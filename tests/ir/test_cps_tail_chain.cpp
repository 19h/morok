// SPDX-License-Identifier: MIT
//
// Tests for CpsTailChainPass — register-shuffled Continuation-Passing Style
// (preserve_nonecc + musttail) CFG shattering with cross-function table
// interleaving.

#include "TestHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/passes/CpsTailChain.hpp"

#include "llvm/IR/CallingConv.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"

#include <string>

using namespace llvm;
using namespace morok::test;

namespace {

const char *kMultiFunctionLoopAndSwitchIR = R"ir(
target triple = "x86_64-unknown-linux-gnu"

define i64 @sum_loop(i64 %n, i64 %seed) {
entry:
  %acc = alloca i64, align 8
  store i64 %seed, ptr %acc
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %inc, %body ]
  %cmp = icmp ult i64 %i, %n
  br i1 %cmp, label %body, label %exit

body:
  %cur = load i64, ptr %acc
  %next = add i64 %cur, %i
  store i64 %next, ptr %acc
  %inc = add i64 %i, 1
  br label %loop

exit:
  %res = load i64, ptr %acc
  ret i64 %res
}

define i64 @dispatch_switch(i32 %k, i64 %x) {
entry:
  switch i32 %k, label %def [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
  ]
c0:
  %r0 = add i64 %x, 11
  br label %done
c1:
  %r1 = mul i64 %x, 3
  br label %done
c2:
  %r2 = xor i64 %x, 99
  br label %done
def:
  %rd = sub i64 %x, 5
  br label %done
done:
  %out = phi i64 [ %r0, %c0 ], [ %r1, %c1 ], [ %r2, %c2 ], [ %rd, %def ]
  ret i64 %out
}

define void @void_branch(ptr %dst, i32 %flag) {
entry:
  %c = icmp ne i32 %flag, 0
  br i1 %c, label %t, label %f
t:
  store i32 42, ptr %dst
  br label %end
f:
  store i32 99, ptr %dst
  br label %end
end:
  ret void
}
)ir";

const char *kHazardousCpsIR = R"ir(
target triple = "x86_64-unknown-linux-gnu"

define i32 @single_block(i32 %x) {
entry:
  %y = add i32 %x, 1
  ret i32 %y
}

define i32 @vla_fn(i32 %n) {
entry:
  %cmp = icmp sgt i32 %n, 0
  br i1 %cmp, label %dyn, label %exit
dyn:
  %buf = alloca i8, i32 %n
  store i8 7, ptr %buf
  br label %exit
exit:
  ret i32 %n
}

define i32 @vararg_branch(i32 %x, ...) {
entry:
  %c = icmp eq i32 %x, 0
  br i1 %c, label %a, label %b
a:
  ret i32 1
b:
  ret i32 2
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

TEST_CASE("CpsTailChain shatters multi-block functions into preserve_nonecc musttail continuations") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kMultiFunctionLoopAndSwitchIR);
    morok::core::Xoshiro256pp eng =
        morok::core::Xoshiro256pp::fromSeed(0xC957A11ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::CpsTailChainParams params;
    params.probability = 100;
    params.interleave_tables = true;

    REQUIRE(morok::passes::cpsTailChainModule(*M, params, rng));
    CHECK_FALSE(verifyModule(*M, &errs()));

    // Original functions become single-block wrappers keeping their signatures.
    for (const char *Name : {"sum_loop", "dispatch_switch", "void_branch"}) {
        Function *F = M->getFunction(Name);
        REQUIRE(F != nullptr);
        CHECK(F->size() == 1);
    }

    // Two interleaved tables: one for i64 (sum_loop + dispatch_switch = 4 + 6 = 10 blocks)
    // and one for void (void_branch = 4 blocks).
    unsigned tableCount = 0;
    unsigned totalTableEntries = 0;
    for (GlobalVariable &GV : M->globals()) {
        if (GV.getName().starts_with("morok.cps.table.")) {
            ++tableCount;
            auto *AT = cast<ArrayType>(GV.getValueType());
            totalTableEntries += static_cast<unsigned>(AT->getNumElements());
        }
    }
    CHECK(tableCount == 2);
    CHECK(totalTableEntries == 14);

    // Every continuation function must be private, preserve_nonecc, single-block,
    // noinline, and every non-return continuation must end with an indirect
    // musttail call preserve_nonecc.
    unsigned contCount = 0;
    unsigned mustTailCount = 0;
    for (Function &F : *M) {
        if (!F.getName().starts_with("morok.cps."))
            continue;
        ++contCount;
        CHECK(F.hasPrivateLinkage());
        CHECK(F.getCallingConv() == CallingConv::PreserveNone);
        CHECK(F.hasFnAttribute(Attribute::NoInline));
        CHECK(F.size() == 1);
        CHECK(F.arg_size() == 6);

        for (Instruction &I : instructions(F)) {
            if (auto *CI = dyn_cast<CallInst>(&I)) {
                if (CI->isMustTailCall()) {
                    CHECK(CI->getCallingConv() == CallingConv::PreserveNone);
                    CHECK(CI->getCalledFunction() == nullptr); // indirect!
                    ++mustTailCount;
                }
            }
        }
    }
    CHECK(contCount == 14);
    CHECK(mustTailCount == 11); // 14 blocks minus 3 exit/ret blocks

    // Post-pass -O2 must preserve validity AND keep indirect musttail calls.
    runO2(*M);
    CHECK_FALSE(verifyModule(*M, &errs()));

    unsigned postO2MustTail = 0;
    for (Function &F : *M) {
        if (!F.getName().starts_with("morok.cps."))
            continue;
        for (Instruction &I : instructions(F)) {
            if (auto *CI = dyn_cast<CallInst>(&I)) {
                if (CI->isMustTailCall() && CI->getCalledFunction() == nullptr)
                    ++postO2MustTail;
            }
        }
    }
    CHECK(postO2MustTail == 11);
}

TEST_CASE("CpsTailChain skips single-block, dynamic-alloca, and vararg functions") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kHazardousCpsIR);
    morok::core::Xoshiro256pp eng = morok::core::Xoshiro256pp::fromSeed(0x4444ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::CpsTailChainParams params;
    CHECK_FALSE(morok::passes::cpsTailChainModule(*M, params, rng));
    CHECK_FALSE(verifyModule(*M, &errs()));
}

TEST_CASE("CpsTailChain is deterministic and works across all target triples") {
    const char *Triples[] = {
        "x86_64-unknown-linux-gnu",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-unknown-linux-gnu",
        "arm64-apple-darwin",
    };

    for (const char *TripleStr : Triples) {
        LLVMContext Ctx;
        auto M = parse(Ctx, kMultiFunctionLoopAndSwitchIR);
        M->setTargetTriple(Triple(TripleStr));
        morok::core::Xoshiro256pp eng =
            morok::core::Xoshiro256pp::fromSeed(0x5EEDULL);
        morok::ir::IRRandom rng(eng);

        morok::passes::CpsTailChainParams params;
        REQUIRE(morok::passes::cpsTailChainModule(*M, params, rng));
        CHECK_FALSE(verifyModule(*M, &errs()));
        runO2(*M);
        CHECK_FALSE(verifyModule(*M, &errs()));
    }

    // Same seed -> identical IR.
    LLVMContext Ctx1, Ctx2;
    auto M1 = parse(Ctx1, kMultiFunctionLoopAndSwitchIR);
    auto M2 = parse(Ctx2, kMultiFunctionLoopAndSwitchIR);
    morok::core::Xoshiro256pp e1 = morok::core::Xoshiro256pp::fromSeed(0xABCD1234ULL);
    morok::core::Xoshiro256pp e2 = morok::core::Xoshiro256pp::fromSeed(0xABCD1234ULL);
    morok::ir::IRRandom r1(e1), r2(e2);
    morok::passes::CpsTailChainParams params;
    REQUIRE(morok::passes::cpsTailChainModule(*M1, params, r1));
    REQUIRE(morok::passes::cpsTailChainModule(*M2, params, r2));
    CHECK(printModuleIR(*M1) == printModuleIR(*M2));
}
