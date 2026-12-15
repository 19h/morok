// SPDX-License-Identifier: MIT
//
// Tests for CayleyMeshPass — dispatcherless non-Abelian Cayley-graph CFG over
// GL_2(Z/2^16Z) with zero switch hubs, bounded router out-degree, relative
// right-multiplication transitions, and coherent decoy blocks.

#include "TestHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/passes/CayleyMesh.hpp"

#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"

#include <string>

using namespace llvm;
using namespace morok::test;

namespace {

const char *kMultiBlockSwitchAndLoopIR = R"ir(
define i64 @compute(i32 %mode, i64 %n) {
entry:
  switch i32 %mode, label %def [
    i32 0, label %loop_init
    i32 1, label %branch_a
    i32 2, label %branch_b
  ]

loop_init:
  br label %loop

loop:
  %i = phi i64 [ 0, %loop_init ], [ %ni, %loop_body ]
  %acc = phi i64 [ 1, %loop_init ], [ %nacc, %loop_body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %loop_body, label %exit

loop_body:
  %nacc = add i64 %acc, %i
  %ni = add i64 %i, 1
  br label %loop

branch_a:
  %ra = mul i64 %n, 7
  br label %exit

branch_b:
  %rb = xor i64 %n, 12345
  br label %exit

def:
  %rd = sub i64 %n, 9
  br label %exit

exit:
  %out = phi i64 [ %acc, %loop ], [ %ra, %branch_a ], [ %rb, %branch_b ], [ %rd, %def ]
  ret i64 %out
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

TEST_CASE("CayleyMesh eliminates switch hubs and emits bounded-degree GL_2(Z/2^16Z) routing mesh") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kMultiBlockSwitchAndLoopIR);
    morok::core::Xoshiro256pp eng =
        morok::core::Xoshiro256pp::fromSeed(0xCA71E701ULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::CayleyMeshParams params;
    params.probability = 100;
    params.router_fanout = 2;
    params.decoy_blocks = 2;

    REQUIRE(morok::passes::cayleyMeshModule(*M, params, rng));
    CHECK_FALSE(verifyModule(*M, &errs()));

    Function *F = M->getFunction("compute");
    REQUIRE(F != nullptr);

    unsigned switchCount = 0;
    unsigned routerBlocks = 0;
    unsigned leafBlocks = 0;
    unsigned decoyBlocks = 0;
    unsigned maxOutDegree = 0;
    unsigned cayleyMuls = 0;

    for (BasicBlock &BB : *F) {
        if (BB.getName().starts_with("cayley.route."))
            ++routerBlocks;
        if (BB.getName().starts_with("cayley.leaf."))
            ++leafBlocks;
        if (BB.getName().starts_with("cayley.decoy."))
            ++decoyBlocks;
        const Instruction *Term = BB.getTerminator();
        REQUIRE(Term != nullptr);
        maxOutDegree = std::max(maxOutDegree, Term->getNumSuccessors());
        for (Instruction &I : BB) {
            if (isa<SwitchInst>(&I))
                ++switchCount;
            if (I.getName().starts_with("cy.mul"))
                ++cayleyMuls;
        }
    }

    CHECK(switchCount == 0);
    CHECK(maxOutDegree <= 2);
    CHECK(routerBlocks >= 2);
    CHECK(leafBlocks >= 6);
    CHECK(decoyBlocks == 2);
    CHECK(cayleyMuls >= 6);

    runO2(*M);
    CHECK_FALSE(verifyModule(*M, &errs()));
}

TEST_CASE("CayleyMesh is deterministic for equal seeds and diverse across distinct seeds") {
    LLVMContext Ctx1, Ctx2, Ctx3;
    auto M1 = parse(Ctx1, kMultiBlockSwitchAndLoopIR);
    auto M2 = parse(Ctx2, kMultiBlockSwitchAndLoopIR);
    auto M3 = parse(Ctx3, kMultiBlockSwitchAndLoopIR);

    morok::core::Xoshiro256pp e1 = morok::core::Xoshiro256pp::fromSeed(0x1111ULL);
    morok::core::Xoshiro256pp e2 = morok::core::Xoshiro256pp::fromSeed(0x1111ULL);
    morok::core::Xoshiro256pp e3 = morok::core::Xoshiro256pp::fromSeed(0x2222ULL);
    morok::ir::IRRandom r1(e1), r2(e2), r3(e3);

    morok::passes::CayleyMeshParams params;
    REQUIRE(morok::passes::cayleyMeshModule(*M1, params, r1));
    REQUIRE(morok::passes::cayleyMeshModule(*M2, params, r2));
    REQUIRE(morok::passes::cayleyMeshModule(*M3, params, r3));

    CHECK(printModuleIR(*M1) == printModuleIR(*M2));
    CHECK(printModuleIR(*M1) != printModuleIR(*M3));
}
