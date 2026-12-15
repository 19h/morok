// SPDX-License-Identifier: MIT
//
// Tests for RnsArithmeticPass — 4-channel SIMD & scalar RNS/CRT lifting with
// homomorphic blinding, division-free Barrett reduction, and Garner CRT
// reconstruction, verified via exact LLVM IR constant folding across i8/i16/
// i32/i64 add/sub/mul and edge inputs.

#include "TestHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/passes/RnsArithmetic.hpp"

#include "llvm/ADT/DenseMap.h"
#include "llvm/Analysis/ConstantFolding.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"

#include <cstdint>
#include <string>

using namespace llvm;
using namespace morok::test;

namespace {

// Evaluate a single-block pure-SSA integer function on concrete inputs by
// cloning it, substituting args with constants, and folding every instruction.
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
            auto *CI = dyn_cast<ConstantInt>(RV);
            REQUIRE(CI != nullptr);
            return CI->getZExtValue();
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

const char *kAllWidthsIR = R"ir(
define i8 @add8(i8 %a, i8 %b) readnone {
entry:
  %r = add i8 %a, %b
  ret i8 %r
}
define i8 @sub8(i8 %a, i8 %b) readnone {
entry:
  %r = sub i8 %a, %b
  ret i8 %r
}
define i8 @mul8(i8 %a, i8 %b) readnone {
entry:
  %r = mul i8 %a, %b
  ret i8 %r
}

define i16 @add16(i16 %a, i16 %b) readnone {
entry:
  %r = add i16 %a, %b
  ret i16 %r
}
define i16 @sub16(i16 %a, i16 %b) readnone {
entry:
  %r = sub i16 %a, %b
  ret i16 %r
}
define i16 @mul16(i16 %a, i16 %b) readnone {
entry:
  %r = mul i16 %a, %b
  ret i16 %r
}

define i32 @add32(i32 %a, i32 %b) readnone {
entry:
  %r = add i32 %a, %b
  ret i32 %r
}
define i32 @sub32(i32 %a, i32 %b) readnone {
entry:
  %r = sub i32 %a, %b
  ret i32 %r
}
define i32 @mul32(i32 %a, i32 %b) readnone {
entry:
  %r = mul i32 %a, %b
  ret i32 %r
}

define i64 @add64(i64 %a, i64 %b) readnone {
entry:
  %r = add i64 %a, %b
  ret i64 %r
}
define i64 @sub64(i64 %a, i64 %b) readnone {
entry:
  %r = sub i64 %a, %b
  ret i64 %r
}
define i64 @mul64(i64 %a, i64 %b) readnone {
entry:
  %r = mul i64 %a, %b
  ret i64 %r
}
)ir";

} // namespace

TEST_CASE("RnsArithmetic preserves exact semantics across i8/i16/i32/i64 in SIMD and scalar modes") {
    for (bool useSimd : {true, false}) {
        for (bool blind : {true, false}) {
            LLVMContext Ctx;
            auto M = parse(Ctx, kAllWidthsIR);
            morok::core::Xoshiro256pp eng = morok::core::Xoshiro256pp::fromSeed(
                0x845C8701ULL ^ (useSimd ? 0x11ULL : 0x22ULL) ^
                (blind ? 0x3300ULL : 0x4400ULL));
            morok::ir::IRRandom rng(eng);

            morok::passes::RnsArithmeticParams params;
            params.probability = 100;
            params.max_ops = 16;
            params.use_simd = useSimd;
            params.affine_blinding = blind;

            REQUIRE(morok::passes::rnsArithmeticModule(*M, params, rng));
            CHECK_FALSE(verifyModule(*M, &errs()));

            // Verify zero udiv/urem/sdiv/srem and zero i128 anywhere in module.
            unsigned vecOps = 0;
            for (Function &F : *M) {
                CHECK(F.doesNotAccessMemory()); // pure-SSA preserved!
                for (Instruction &I : instructions(F)) {
                    CHECK(I.getOpcode() != Instruction::UDiv);
                    CHECK(I.getOpcode() != Instruction::URem);
                    CHECK(I.getOpcode() != Instruction::SDiv);
                    CHECK(I.getOpcode() != Instruction::SRem);
                    CHECK_FALSE(I.getType()->isIntegerTy(128));
                    if (I.getType()->isVectorTy())
                        ++vecOps;
                }
            }
            if (useSimd)
                CHECK(vecOps >= 12);

            const std::uint64_t Edges[] = {
                0ULL,
                1ULL,
                2ULL,
                127ULL,
                128ULL,
                255ULL,
                65535ULL,
                65536ULL,
                0x7FFFFFFFULL,
                0x80000000ULL,
                0xFFFFFFFFULL,
                0x100000000ULL,
                0x7FFFFFFFFFFFFFFFULL,
                0x8000000000000000ULL,
                0xFFFFFFFFFFFFFFFFULL,
                0xDEADBEEFCAFEBABEULL,
            };

            auto checkWidth = [&](const char *addName, const char *subName,
                                  const char *mulName, unsigned bits) {
                const std::uint64_t mask =
                    bits == 64 ? ~std::uint64_t{0} : ((std::uint64_t{1} << bits) - 1);
                Function *FAdd = M->getFunction(addName);
                Function *FSub = M->getFunction(subName);
                Function *FMul = M->getFunction(mulName);
                REQUIRE(FAdd != nullptr);
                REQUIRE(FSub != nullptr);
                REQUIRE(FMul != nullptr);

                for (std::uint64_t aRaw : Edges) {
                    const std::uint64_t a = aRaw & mask;
                    for (std::uint64_t bRaw : Edges) {
                        const std::uint64_t b = bRaw & mask;
                        CHECK(evalPureBinaryFn(*FAdd, a, b) == ((a + b) & mask));
                        CHECK(evalPureBinaryFn(*FSub, a, b) == ((a - b) & mask));
                        CHECK(evalPureBinaryFn(*FMul, a, b) == ((a * b) & mask));
                    }
                }
            };

            checkWidth("add8", "sub8", "mul8", 8);
            checkWidth("add16", "sub16", "mul16", 16);
            checkWidth("add32", "sub32", "mul32", 32);
            checkWidth("add64", "sub64", "mul64", 64);
        }
    }
}
