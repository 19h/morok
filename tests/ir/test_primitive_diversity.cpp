// SPDX-License-Identifier: MIT
//
// Cross-seed primitive diversity, fixed-seed determinism, and retired-beacon
// regression tests covering all four layers of Morok's IR diversification.

#include "TestHelpers.hpp"

#include "morok/config/Preset.hpp"
#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/ir/PolyPrimitives.hpp"
#include "morok/passes/AntiAnalysis.hpp"
#include "morok/passes/ChaosStateMachine.hpp"
#include "morok/passes/ConstantEncryption.hpp"
#include "morok/passes/DecoyStrings.hpp"
#include "morok/passes/Flattening.hpp"
#include "morok/passes/IndirectBranch.hpp"
#include "morok/passes/MicrocodeStress.hpp"
#include "morok/passes/Mirage.hpp"
#include "morok/passes/MisleadingMetadata.hpp"
#include "morok/passes/ShamirShare.hpp"
#include "morok/passes/UniformPrimitiveLowering.hpp"
#include "morok/passes/VTableIntegrity.hpp"
#include "morok/passes/Virtualization.hpp"
#include "morok/pipeline/Scheduler.hpp"

#include "llvm/Analysis/ConstantFolding.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <set>
#include <string>
#include <vector>

using namespace llvm;
using namespace morok::test;

namespace {

std::string render(const Module &M) {
    std::string out;
    raw_string_ostream os(out);
    M.print(os, nullptr);
    os.flush();
    return out;
}

const char *kKernelIR = R"ir(
define i32 @kernel(i32 %a, i32 %b) {
entry:
  %cmp = icmp slt i32 %a, %b
  br i1 %cmp, label %then, label %else
then:
  %t1 = add i32 %a, 305419896
  %t2 = xor i32 %t1, %b
  br label %merge
else:
  %e1 = mul i32 %b, 19088743
  %e2 = sub i32 %e1, %a
  br label %merge
merge:
  %p = phi i32 [ %t2, %then ], [ %e2, %else ]
  %c2 = icmp eq i32 %p, 0
  br i1 %c2, label %z, label %nz
z:
  ret i32 42
nz:
  %out = add i32 %p, 7
  ret i32 %out
}
)ir";

const char *kVerdictIR = R"ir(
define i32 @check_license(i32 %x, i32 %y) {
entry:
  %a = xor i32 %x, %y
  %b = add i32 %a, 1140071481
  %ok = icmp eq i32 %b, 305419896
  %res = select i1 %ok, i32 1, i32 0
  ret i32 %res
}
)ir";

const char *kVTableIR = R"ir(
@_ZTV4Base = constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr null, ptr @_ZN4Base3runEi] }

define i32 @_ZN4Base3runEi(ptr %self, i32 %x) {
entry:
  %r = add i32 %x, 9
  ret i32 %r
}

define i32 @dispatch_virt(ptr %obj, i32 %x) {
entry:
  store ptr getelementptr inbounds (i8, ptr @_ZTV4Base, i64 16), ptr %obj
  %vptr = load ptr, ptr %obj
  %fn = load ptr, ptr %vptr
  %r = call i32 %fn(ptr %obj, i32 %x)
  ret i32 %r
}
)ir";

const char *kFullPipelineIR = R"ir(
declare i32 @puts(ptr)

@msg = private unnamed_addr constant [12 x i8] c"hello morok\00"

define i32 @compute_gate(i32 %a, i32 %b) {
entry:
  %c = icmp slt i32 %a, %b
  br i1 %c, label %b1, label %b2
b1:
  %x = add i32 %a, 287454020
  %y = xor i32 %x, %b
  br label %exit
b2:
  %z = mul i32 %a, 77
  %w = sub i32 %z, %b
  br label %exit
exit:
  %p = phi i32 [ %y, %b1 ], [ %w, %b2 ]
  ret i32 %p
}

define i32 @main(i32 %argc, ptr %argv) {
entry:
  %g = call i32 @compute_gate(i32 %argc, i32 19)
  %r = call i32 @puts(ptr @msg)
  %s = add i32 %g, %r
  ret i32 %s
}
)ir";

} // namespace

TEST_CASE("PolyPrimitives mixers match host eval and vary across seeds") {
    std::set<std::uint64_t> outputs64;
    std::set<std::uint32_t> outputs32;
    std::set<std::uint64_t> hashOuts;

    for (std::uint64_t seed = 1; seed <= 12; ++seed) {
        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);

        const auto mix64 = morok::ir::MixRecipe64::generate(rng);
        const auto mix32 = morok::ir::MixRecipe32::generate(rng);
        const auto hstep = morok::ir::HashStepRecipe64::generate(rng);

        const std::uint64_t in64 = 0x123456789ABCDEF0ULL ^ seed;
        const std::uint32_t in32 = 0x89ABCDEFu ^ static_cast<std::uint32_t>(seed);
        outputs64.insert(mix64.eval(in64));
        outputs32.insert(mix32.eval(in32));
        hashOuts.insert(hstep.step(in64, 0x5Au));

        // Verify emitted IR evaluates identically to host eval via constant folding.
        LLVMContext ctx;
        Module M("poly_test", ctx);
        auto *i64 = Type::getInt64Ty(ctx);
        auto *i32 = Type::getInt32Ty(ctx);
        auto *F = Function::Create(FunctionType::get(i64, false),
                                   GlobalValue::ExternalLinkage, "f", &M);
        auto *BB = BasicBlock::Create(ctx, "entry", F);
        IRBuilder<> B(BB);
        Value *v64 = mix64.emit(B, ConstantInt::get(i64, in64), "m64");
        Value *v32 = mix32.emit(B, ConstantInt::get(i32, in32), "m32");
        Value *vh = hstep.emitStep(B, ConstantInt::get(i64, in64),
                                   ConstantInt::get(Type::getInt8Ty(ctx), 0x5Au),
                                   "hs");
        B.CreateRet(B.CreateAdd(B.CreateAdd(v64, B.CreateZExt(v32, i64)), vh));
        REQUIRE_FALSE(verifyModule(M));

        for (Instruction &I : instructions(*F)) {
            if (isa<ReturnInst>(I))
                continue;
            Constant *folded = ConstantFoldInstruction(&I, M.getDataLayout());
            REQUIRE(folded);
            I.replaceAllUsesWith(folded);
        }
        auto *retVal = cast<ConstantInt>(
            cast<ReturnInst>(F->back().getTerminator())->getReturnValue());
        const std::uint64_t expected =
            mix64.eval(in64) + static_cast<std::uint64_t>(mix32.eval(in32)) +
            hstep.step(in64, 0x5Au);
        CHECK(retVal->getZExtValue() == expected);
    }

    CHECK(outputs64.size() >= 10u);
    CHECK(outputs32.size() >= 10u);
    CHECK(hashOuts.size() >= 10u);
}

TEST_CASE("PolyPrimitives opaque predicates emit both polarities and diverse families") {
    bool sawTrue = false;
    bool sawFalse = false;
    std::set<std::string> shapes;

    for (std::uint64_t seed = 1; seed <= 24; ++seed) {
        LLVMContext ctx;
        Module M("op_test", ctx);
        auto *i64 = Type::getInt64Ty(ctx);
        auto *F = Function::Create(FunctionType::get(i64, {i64}, false),
                                   GlobalValue::ExternalLinkage, "f", &M);
        auto *BB = BasicBlock::Create(ctx, "entry", F);
        IRBuilder<> B(BB);
        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);

        auto op = morok::ir::emitOpaquePredicate(B, M, rng, F->getArg(0),
                                                 "morok.test.op", 1, true);
        if (op.realOnTrue)
            sawTrue = true;
        else
            sawFalse = true;
        B.CreateRet(B.CreateZExt(op.cond, i64));
        CHECK_FALSE(verifyModule(M));
        shapes.insert(render(M));
    }

    CHECK(sawTrue);
    CHECK(sawFalse);
    CHECK(shapes.size() >= 8u);
}

TEST_CASE("ShamirShare diversifies GF(2^8) polynomial and Lagrange bases across seeds") {
    std::set<std::uint64_t> polys;
    std::set<std::string> irVariants;

    for (std::uint64_t seed = 1; seed <= 16; ++seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kKernelIR);
        Function *F = M->getFunction("kernel");
        REQUIRE(F);

        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);
        CHECK(morok::passes::shamirShareFunction(
            *F, {/*probability=*/100, /*threshold=*/2, /*shares=*/3,
                 /*max_secrets=*/4},
            rng));
        CHECK_FALSE(verifyModule(*M));

        NamedMDNode *NMD = M->getNamedMetadata("morok.shamir.poly");
        REQUIRE(NMD != nullptr);
        auto *CAM = cast<ConstantAsMetadata>(NMD->getOperand(0)->getOperand(0));
        polys.insert(cast<ConstantInt>(CAM->getValue())->getZExtValue());
        irVariants.insert(render(*M));
    }

    CHECK(polys.size() >= 5u);
    CHECK(irVariants.size() == 16u);
}

TEST_CASE("ConstantEncryption varies Feistel round count and share codecs across seeds") {
    bool sawXorShare = false;
    bool sawAddShare = false;
    std::set<std::size_t> instCounts;

    for (std::uint64_t seed = 1; seed <= 20; ++seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kVerdictIR);
        Function *F = M->getFunction("check_license");
        REQUIRE(F);

        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);
        morok::passes::ConstEncParams p;
        p.probability = 100;
        p.share_count = 3;
        p.iterations = 1;
        p.feistel = true;
        p.substitute_xor = true;
        p.substitute_xor_prob = 100;
        CHECK(morok::passes::constantEncryptFunction(*F, p, rng));
        CHECK_FALSE(verifyModule(*M));

        for (Instruction &I : instructions(*F)) {
            auto *BO = dyn_cast<BinaryOperator>(&I);
            if (!BO)
                continue;
            if (auto *L = dyn_cast<LoadInst>(BO->getOperand(0))) {
                if (L->isVolatile()) {
                    if (BO->getOpcode() == Instruction::Add)
                        sawAddShare = true;
                    if (BO->getOpcode() == Instruction::Xor)
                        sawXorShare = true;
                }
            }
        }
        instCounts.insert(F->getInstructionCount());
    }

    CHECK(sawXorShare);
    CHECK(sawAddShare);
    CHECK(instCounts.size() >= 3u);
}

TEST_CASE("Virtualization diversifies full-stride layout and removes morokvm1 beacon") {
    std::set<std::uint64_t> bytecodeSizes;
    std::set<std::string> helpers;

    for (std::uint64_t seed = 1; seed <= 12; ++seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kVerdictIR);
        Function *F = M->getFunction("check_license");
        REQUIRE(F);

        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);
        morok::passes::VirtualizationParams p;
        p.probability = 100;
        p.max_functions = 1;
        p.max_instructions = 64;
        p.max_registers = 64;
        CHECK(morok::passes::virtualizeFunction(*F, p, rng));
        CHECK_FALSE(verifyModule(*M));

        const std::string text = render(*M);
        CHECK(text.find("7885647492107857201") == std::string::npos); // morokvm1
        GlobalVariable *bc = M->getGlobalVariable(
            "morok.vm.bytecode.check_license", true);
        REQUIRE(bc != nullptr);
        bytecodeSizes.insert(
            cast<ArrayType>(bc->getValueType())->getNumElements());
        helpers.insert(text);
    }

    CHECK(bytecodeSizes.size() >= 2u);
    CHECK(helpers.size() == 12u);
}

TEST_CASE("Mirage interleaves candidate tables and varies counterfeit archetypes") {
    bool sawNonContiguousReal = false;
    bool sawLoopFake = false;
    bool sawSwitchFake = false;
    bool sawArmFake = false;

    for (std::uint64_t seed = 1; seed <= 16; ++seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kVerdictIR);

        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);
        morok::passes::MirageParams p;
        p.clone_count = 2;
        p.counterfeit_count = 3;
        p.max_functions = 4;
        p.sensitive_only = false;
        CHECK(morok::passes::mirageModule(*M, p, rng));
        CHECK_FALSE(verifyModule(*M));

        GlobalVariable *tbl =
            M->getNamedGlobal("check_license.__mirage.table");
        REQUIRE(tbl != nullptr);
        auto *arr = cast<ConstantArray>(tbl->getInitializer());
        if (!arr->getOperand(0)->getName().contains(".__mirage.real") ||
            !arr->getOperand(1)->getName().contains(".__mirage.real"))
            sawNonContiguousReal = true;

        for (Function &F : *M) {
            if (!F.getName().contains(".__mirage.fake"))
                continue;
            for (BasicBlock &BB : F) {
                if (BB.getName().starts_with("round.header"))
                    sawLoopFake = true;
                if (BB.getName().starts_with("fsm.dispatch"))
                    sawSwitchFake = true;
                if (BB.getName().starts_with("arm.lo"))
                    sawArmFake = true;
            }
        }
    }

    CHECK(sawNonContiguousReal);
    CHECK(sawLoopFake);
    CHECK(sawSwitchFake);
    CHECK(sawArmFake);
}

TEST_CASE("ControlFlowFlattener and ChaosStateMachine emit diverse topologies and params") {
    bool sawSingleSwitch = false;
    bool sawSplitDispatch = false;
    std::set<std::string> csmVariants;

    for (std::uint64_t seed = 1; seed <= 16; ++seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kKernelIR);
        Function *F = M->getFunction("kernel");
        REQUIRE(F);

        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);
        CHECK(morok::passes::chaosStateMachineFunction(*F, {}, rng));
        CHECK_FALSE(verifyModule(*M));

        const std::size_t switches = countOpcode(*M, Instruction::Switch);
        if (switches == 1u)
            sawSingleSwitch = true;
        if (switches == 2u)
            sawSplitDispatch = true;

        const std::string text = render(*M);
        // Hardcoded legacy guards 0x1337 (4919) and 0xC0DE (49374) must not
        // appear universally; verify parameters vary across seeds.
        csmVariants.insert(text);
    }

    CHECK(sawSingleSwitch);
    CHECK(sawSplitDispatch);
    CHECK(csmVariants.size() == 16u);
}

TEST_CASE("AntiAnalysis keys Windows PE hashes and removes absent-export canary") {
    std::set<std::string> hashKeys;

    for (std::uint64_t seed = 1; seed <= 8; ++seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kKernelIR);
        M->setTargetTriple(Triple("x86_64-pc-windows-msvc"));

        auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
        morok::ir::IRRandom rng(eng);
        CHECK(morok::passes::windowsPeFoundationModule(*M, rng));
        CHECK(morok::passes::windowsDebugObjectModule(*M, rng));
        CHECK(morok::passes::antiDebuggingModule(*M, rng));
        CHECK_FALSE(verifyModule(*M));

        const std::string text = render(*M);
        CHECK(text.find("1469598103934665603") == std::string::npos);
        CHECK(text.find("MorokAbsentExportCanary") == std::string::npos);

        NamedMDNode *hkey = M->getNamedMetadata("morok.aa.hkey");
        if (hkey && hkey->getNumOperands() > 0) {
            std::string ks;
            raw_string_ostream os(ks);
            hkey->getOperand(0)->print(os);
            hashKeys.insert(ks);
        }
    }

    CHECK(hashKeys.size() >= 6u);
}

TEST_CASE("DecoyStrings, MisleadingMetadata, MicrocodeStress, and VTableIntegrity vary across seeds") {
    std::set<std::string> decoyHeaders;
    std::set<std::size_t> mdCounts;
    std::set<std::string> microAsms;
    std::set<std::string> vtiIRs;

    for (std::uint64_t seed = 1; seed <= 16; ++seed) {
        // DecoyStrings multi-theme diversity
        {
            LLVMContext ctx;
            auto M = parse(ctx, kKernelIR);
            auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(eng);
            CHECK(morok::passes::decoyStringsModule(*M, rng));
            CHECK_FALSE(verifyModule(*M));
            if (auto *G = M->getNamedGlobal("morok.decoy.str.plain.0")) {
                auto *CDA = cast<ConstantDataArray>(G->getInitializer());
                decoyHeaders.insert(CDA->getAsCString().substr(0, 8).str());
            }
        }
        // MisleadingMetadata varying decoy count
        {
            LLVMContext ctx;
            auto M = parse(ctx, kKernelIR);
            auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(eng);
            CHECK(morok::passes::misleadingMetadataModule(*M, rng));
            CHECK_FALSE(verifyModule(*M));
            mdCounts.insert(M->size());
        }
        // MicrocodeStress randomized dead-byte asm (no 0x13,0x37 / 0x44,0x33,0x22,0x11)
        {
            LLVMContext ctx;
            auto M = parse(ctx, kKernelIR);
            M->setTargetTriple(Triple("x86_64-apple-darwin"));
            Function *F = M->getFunction("kernel");
            REQUIRE(F);
            auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(eng);
            morok::passes::MicrocodeStressParams p;
            p.probability = 100;
            p.max_sites = 1;
            p.decoy_blocks = 2;
            p.table_entries = 8;
            CHECK(morok::passes::microcodeStressFunction(*F, p, rng));
            CHECK_FALSE(verifyModule(*M));
            const std::string text = render(*M);
            CHECK(text.find("0xe9,0x13,0x37") == std::string::npos);
            CHECK(text.find("0xe9,0x44,0x33,0x22,0x11") == std::string::npos);
            microAsms.insert(text);
        }
        // VTableIntegrity seed-keyed mixer + no Murmur3 constant
        {
            LLVMContext ctx;
            auto M = parse(ctx, kVTableIR);
            auto eng = morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(eng);
            CHECK(morok::passes::vtableIntegrityModule(*M, rng));
            CHECK_FALSE(verifyModule(*M));
            const std::string text = render(*M);
            CHECK(text.find("-49064778989728563") == std::string::npos);
            vtiIRs.insert(text);
        }
    }

    CHECK(decoyHeaders.size() >= 8u);
    CHECK(mdCounts.size() >= 3u);
    CHECK(microAsms.size() == 16u);
    CHECK(vtiIRs.size() == 16u);
}

TEST_CASE("Full MorokPass pipeline is deterministic, diverse across seeds, and free of retired beacons") {
    const std::vector<std::string> triples = {
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "arm64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
    };

    const std::vector<std::string> bannedBeacons = {
        "1469598103934665603",   // truncated FNV-1a typo
        "7885647492107857201",   // 0x6D6F726F6B766D31 ("morokvm1")
        "7886452695276811106",   // 0x6D726B3574397362 ("mrk5t9sb")
        "-6968616147720246399",  // 0x9f4a7c15d3e26b81 signed
        "11478127925989305217",  // 0x9f4a7c15d3e26b81 unsigned
        "-49064778989728563",    // 0xFF51AFD7ED558CCD (Murmur3)
        "0xe9,0x13,0x37",        // MicrocodeStress hop beacon
        "0xe9,0x44,0x33,0x22,0x11", // MicrocodeStress bait beacon
        "MorokAbsentExportCanary",  // AntiAnalysis PE canary
    };

    auto runFull = [&](const std::string &triple, std::uint64_t seed) {
        LLVMContext ctx;
        auto M = parse(ctx, kFullPipelineIR);
        M->setTargetTriple(Triple(triple));

        morok::config::Config cfg;
        cfg.seed = seed;
        cfg.passes = morok::config::presetConfig(morok::config::Preset::Max);
        ModuleAnalysisManager MAM;
        morok::pipeline::MorokPass pass(cfg);
        pass.run(*M, MAM);
        REQUIRE_FALSE(verifyModule(*M, &errs()));
        return render(*M);
    };

    for (const std::string &triple : triples) {
        CAPTURE(triple);
        const std::string irA1 = runFull(triple, 0xCAFE0001ULL);
        const std::string irA2 = runFull(triple, 0xCAFE0001ULL);
        const std::string irB = runFull(triple, 0xBEEF0002ULL);

        // Fixed-seed determinism: byte-for-byte identical IR.
        CHECK(irA1 == irA2);
        // Cross-seed polymorphism: distinct IR.
        CHECK(irA1 != irB);

        // Banned-beacon scan across both builds.
        for (const std::string &beacon : bannedBeacons) {
            CAPTURE(beacon);
            CHECK(irA1.find(beacon) == std::string::npos);
            CHECK(irB.find(beacon) == std::string::npos);
        }
    }
}
