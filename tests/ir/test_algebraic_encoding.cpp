// SPDX-License-Identifier: MIT
//
// Tests for AlgebraicEncodingPass — Rivest permutation-polynomial loop IV
// conjugation, GL_2(Z/2^wZ) non-Abelian matrix-ring conjugation, and PAP /
// conjugated-step pure-SSA encodings.

#include "TestHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/passes/AlgebraicEncoding.hpp"

#include "llvm/ADT/DenseMap.h"
#include "llvm/Analysis/ConstantFolding.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"

#include <cstdint>

using namespace llvm;
using namespace morok::test;

namespace {

std::uint64_t evalPureBinaryFn(const Function &F, std::uint64_t a,
                               std::uint64_t b) {
    const DataLayout &DL = F.getParent()->getDataLayout();
    DenseMap<const Value *, Constant *> VMap;
    auto *IT = cast<IntegerType>(F.getReturnType());
    VMap[F.getArg(0)] = ConstantInt::get(IT, a);
    VMap[F.getArg(1)] = ConstantInt::get(IT, b);

    const BasicBlock &BB = F.getEntryBlock();
    for (const Instruction &I : BB) {
        if (const auto *RI = dyn_cast<ReturnInst>(&I)) {
            Constant *RV = VMap.lookup(RI->getReturnValue());
            REQUIRE(RV != nullptr);
            return cast<ConstantInt>(RV)->getZExtValue();
        }
        SmallVector<Constant *, 4> Ops;
        for (const Value *Op : I.operands()) {
            Constant *C = VMap.lookup(Op);
            if (!C)
                C = dyn_cast<Constant>(const_cast<Value *>(Op));
            REQUIRE(C != nullptr);
            Ops.push_back(C);
        }
        Constant *Folded =
            ConstantFoldInstOperands(const_cast<Instruction *>(&I), Ops, DL);
        REQUIRE(Folded != nullptr);
        VMap[&I] = Folded;
    }
    FAIL("Function did not end with ret");
    return 0;
}

// Tiny SSA interpreter for a pure loop function (handles PHIs, branches, and
// constant-foldable instructions) to prove loop IV conjugation is bit-exact!
std::uint64_t evalPureCfgFn(const Function &F, ArrayRef<std::uint64_t> Args) {
    const DataLayout &DL = F.getParent()->getDataLayout();
    DenseMap<const Value *, Constant *> VMap;
    for (unsigned i = 0; i < F.arg_size(); ++i) {
        auto *IT = cast<IntegerType>(F.getArg(i)->getType());
        VMap[F.getArg(i)] = ConstantInt::get(IT, Args[i]);
    }

    const BasicBlock *PrevBB = nullptr;
    const BasicBlock *CurBB = &F.getEntryBlock();
    for (unsigned step = 0; step < 4096; ++step) {
        // Snapshot PHI incoming values from PrevBB first (parallel PHI update).
        SmallVector<std::pair<const PHINode *, Constant *>, 8> PhiUpdates;
        for (const PHINode &PN : CurBB->phis()) {
            Value *InV = PN.getIncomingValueForBlock(PrevBB);
            Constant *C = VMap.lookup(InV);
            if (!C)
                C = cast<Constant>(InV);
            PhiUpdates.push_back({&PN, C});
        }
        for (const auto &[PN, C] : PhiUpdates)
            VMap[PN] = C;

        for (const Instruction &I : *CurBB) {
            if (isa<PHINode>(&I))
                continue;
            if (const auto *RI = dyn_cast<ReturnInst>(&I)) {
                Value *RV = RI->getReturnValue();
                Constant *C = VMap.lookup(RV);
                if (!C)
                    C = cast<Constant>(RV);
                return cast<ConstantInt>(C)->getZExtValue();
            }
            if (const auto *UB = dyn_cast<UncondBrInst>(&I)) {
                PrevBB = CurBB;
                CurBB = UB->getSuccessor();
                break;
            }
            if (const auto *CB = dyn_cast<CondBrInst>(&I)) {
                Constant *C = VMap.lookup(CB->getCondition());
                if (!C)
                    C = cast<Constant>(CB->getCondition());
                const bool taken = cast<ConstantInt>(C)->getZExtValue() != 0;
                PrevBB = CurBB;
                CurBB = CB->getSuccessor(taken ? 0 : 1);
                break;
            }
            SmallVector<Constant *, 4> Ops;
            for (const Value *Op : I.operands()) {
                Constant *C = VMap.lookup(Op);
                if (!C)
                    C = dyn_cast<Constant>(const_cast<Value *>(Op));
                REQUIRE(C != nullptr);
                Ops.push_back(C);
            }
            Constant *Folded =
                ConstantFoldInstOperands(const_cast<Instruction *>(&I), Ops, DL);
            REQUIRE(Folded != nullptr);
            VMap[&I] = Folded;
        }
    }
    FAIL("Loop did not terminate");
    return 0;
}

const char *kMatrixAndPapIR = R"ir(
define i16 @add16(i16 %a, i16 %b) readnone {
entry:
  %r = add i16 %a, %b
  ret i16 %r
}
define i32 @sub32(i32 %a, i32 %b) readnone {
entry:
  %r = sub i32 %a, %b
  ret i32 %r
}
define i64 @mul64(i64 %a, i64 %b) readnone {
entry:
  %r = mul i64 %a, %b
  ret i64 %r
}
define i32 @add_const32(i32 %a, i32 %b) readnone {
entry:
  %t = add i32 %a, 137
  %r = xor i32 %t, %b
  ret i32 %r
}
)ir";

const char *kLoopIR = R"ir(
define i32 @sum_range(i32 %start, i32 %step_scale) readnone {
entry:
  br label %loop

loop:
  %i = phi i32 [ %start, %entry ], [ %next, %loop ]
  %acc = phi i32 [ 0, %entry ], [ %acc_next, %loop ]
  %term = mul i32 %i, %step_scale
  %acc_next = add i32 %acc, %term
  %next = add i32 %i, 3
  %done = icmp eq i32 %next, 30
  br i1 %done, label %exit, label %loop

exit:
  ret i32 %acc_next
}
)ir";

} // namespace

TEST_CASE("AlgebraicEncoding GL_2 matrix-ring conjugation and PAP preserve exact semantics") {
    for (unsigned mode = 0; mode < 2; ++mode) {
        LLVMContext Ctx;
        auto M = parse(Ctx, kMatrixAndPapIR);
        morok::core::Xoshiro256pp eng =
            morok::core::Xoshiro256pp::fromSeed(0xA16E0001ULL + mode);
        morok::ir::IRRandom rng(eng);

        morok::passes::AlgebraicEncodingParams params;
        params.probability = 100;
        params.max_ops = 32;
        params.encode_loops = false;
        params.matrix_conjugation = (mode == 0);
        params.pap_encoding = (mode == 1);

        REQUIRE(morok::passes::algebraicEncodingModule(*M, params, rng));
        CHECK_FALSE(verifyModule(*M, &errs()));

        for (Function &F : *M)
            CHECK(F.doesNotAccessMemory());

        const std::uint64_t Edges[] = {
            0ULL, 1ULL, 2ULL, 127ULL, 0xFFFFULL, 0x7FFFFFFFULL,
            0x80000000ULL, 0xFFFFFFFFULL, 0x123456789ABCDEF0ULL,
            0xFFFFFFFFFFFFFFFFULL};

        for (std::uint64_t a : Edges) {
            for (std::uint64_t b : Edges) {
                CHECK(evalPureBinaryFn(*M->getFunction("add16"), a & 0xFFFF,
                                       b & 0xFFFF) ==
                      ((a + b) & 0xFFFF));
                CHECK(evalPureBinaryFn(*M->getFunction("sub32"), a & 0xFFFFFFFF,
                                       b & 0xFFFFFFFF) ==
                      ((a - b) & 0xFFFFFFFF));
                CHECK(evalPureBinaryFn(*M->getFunction("mul64"), a, b) ==
                      (a * b));
                CHECK(evalPureBinaryFn(*M->getFunction("add_const32"),
                                       a & 0xFFFFFFFF, b & 0xFFFFFFFF) ==
                      ((((a + 137ULL) & 0xFFFFFFFFULL) ^ b) & 0xFFFFFFFFULL));
            }
        }
    }
}

TEST_CASE("AlgebraicEncoding conjugates canonical loop IVs with exact degree-4 step polynomials") {
    LLVMContext Ctx;
    auto M = parse(Ctx, kLoopIR);
    morok::core::Xoshiro256pp eng =
        morok::core::Xoshiro256pp::fromSeed(0x1009C0DEULL);
    morok::ir::IRRandom rng(eng);

    morok::passes::AlgebraicEncodingParams params;
    params.probability = 100;
    params.max_ops = 16;
    params.encode_loops = true;
    params.matrix_conjugation = false;
    params.pap_encoding = false;

    REQUIRE(morok::passes::algebraicEncodingModule(*M, params, rng));
    CHECK_FALSE(verifyModule(*M, &errs()));

    Function *F = M->getFunction("sum_range");
    REQUIRE(F != nullptr);
    CHECK(F->doesNotAccessMemory());

    // Confirm the encoded IV PHI and polynomial step instructions exist and
    // that the equality comparison bound `30` was rewritten to P(30) != 30.
    bool sawEncodedPhi = false;
    bool sawEncodedBound = false;
    for (Instruction &I : instructions(*F)) {
        if (I.getName().starts_with("alg.iv.enc"))
            sawEncodedPhi = true;
        if (auto *IC = dyn_cast<ICmpInst>(&I)) {
            if (auto *CI = dyn_cast<ConstantInt>(IC->getOperand(1))) {
                if (CI->getZExtValue() != 30)
                    sawEncodedBound = true;
            }
        }
    }
    CHECK(sawEncodedPhi);
    CHECK(sawEncodedBound);

    // Execute the transformed loop via SSA interpreter and verify exact results!
    for (std::uint32_t start : {0u, 3u, 9u, 27u}) {
        for (std::uint32_t scale : {1u, 7u, 12345u, 0xDEADBEEFu}) {
            std::uint32_t expected = 0;
            for (std::uint32_t i = start;;) {
                expected += i * scale;
                i += 3;
                if (i == 30)
                    break;
            }
            CHECK(evalPureCfgFn(*F, {start, scale}) == expected);
        }
    }
}
