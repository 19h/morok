// SPDX-License-Identifier: MIT
//
// Shared adversarial IR corpus, post-pass invariant validators, and in-process
// LLVM -O2 re-verification helpers for Morok's IR torture test suites.

#ifndef MOROK_TESTS_IR_TORTURE_HELPERS_HPP
#define MOROK_TESTS_IR_TORTURE_HELPERS_HPP

#include "TestHelpers.hpp"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/CGSCCPassManager.h"
#include "llvm/Analysis/LoopAnalysisManager.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace morok::test::torture {

// ---------------------------------------------------------------------------
// Deterministic seed control (fast CI default, expandable via env vars)
// ---------------------------------------------------------------------------

inline std::vector<std::uint64_t> tortureSeeds(unsigned defaultCount = 2) {
    unsigned count = defaultCount;
    if (const char *env = std::getenv("MOROK_TORTURE_SEEDS")) {
        long parsed = std::strtol(env, nullptr, 10);
        if (parsed > 0 && parsed <= 64)
            count = static_cast<unsigned>(parsed);
    } else if (const char *deep = std::getenv("MOROK_TORTURE_DEEP")) {
        if (deep[0] != '\0' && deep[0] != '0')
            count = std::max(count, 6u);
    }
    static constexpr std::uint64_t kSeedTable[] = {
        0x1337C0DEULL,  0xDEADBEEFULL,  0xCAFEBABEULL,  0x9E3779B9ULL,
        0xF00D5EEDULL,  0xA5A55A5AULL,  0x01234567ULL,  0x89ABCDEFULL,
        0x31415926ULL,  0x27182818ULL,  0x5555AAAAULL,  0x77773333ULL,
    };
    std::vector<std::uint64_t> out;
    out.reserve(count);
    for (unsigned i = 0; i < count; ++i) {
        if (i < std::size(kSeedTable))
            out.push_back(kSeedTable[i]);
        else
            out.push_back(0x9E3779B97F4A7C15ULL * (i + 1));
    }
    return out;
}

inline std::unique_ptr<llvm::Module>
parseTorture(llvm::LLVMContext &ctx, const std::string &ir,
             const char *label = "torture-input") {
    llvm::SMDiagnostic err;
    auto M = llvm::parseAssemblyString(ir, err, ctx);
    if (!M) {
        std::string msg;
        llvm::raw_string_ostream os(msg);
        err.print(label, os);
        FAIL_CHECK(msg);
        return nullptr;
    }
    std::string verifyErr;
    llvm::raw_string_ostream vos(verifyErr);
    bool brokenDbg = false;
    if (llvm::verifyModule(*M, &vos, &brokenDbg) || brokenDbg) {
        FAIL_CHECK("Malformed torture fixture [" << label << "]: " << verifyErr);
    }
    return M;
}

inline std::string withTarget(const char *triple, const char *body,
                              const char *datalayout = nullptr) {
    std::string out;
    if (datalayout && datalayout[0] != '\0') {
        out += "target datalayout = \"";
        out += datalayout;
        out += "\"\n";
    }
    if (triple && triple[0] != '\0') {
        out += "target triple = \"";
        out += triple;
        out += "\"\n";
    }
    out += body;
    return out;
}

// ---------------------------------------------------------------------------
// Post-pass structural & semantic invariant validator
// ---------------------------------------------------------------------------

struct TortureCheckOpts {
    bool checkNoNewPoison = false;
    bool checkDebugInfo = true;
    bool checkMustTail = true;
    bool checkNoI1BadShift = true;
    bool checkNoTlsInConstInit = true;
    bool checkFuncletEH = true;
    bool checkSwiftErrorAndNonIntegral = true;
};

inline bool constantRefsTlsGlobal(
    const llvm::Constant *C,
    llvm::SmallPtrSetImpl<const llvm::Constant *> &Seen) {
    if (!C || !Seen.insert(C).second)
        return false;
    if (auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(C))
        return GV->isThreadLocal();
    for (unsigned i = 0; i < C->getNumOperands(); ++i) {
        if (auto *Sub = llvm::dyn_cast<llvm::Constant>(C->getOperand(i))) {
            if (constantRefsTlsGlobal(Sub, Seen))
                return true;
        }
    }
    return false;
}

inline void validateTortureModule(llvm::Module &M,
                                  const std::string &context,
                                  const TortureCheckOpts &opts = {}) {
    // 1. Full LLVM IR + DebugInfo verification.
    std::string errMsg;
    llvm::raw_string_ostream os(errMsg);
    bool brokenDbg = false;
    bool bad = llvm::verifyModule(M, &os, &brokenDbg);
    if (bad) {
        FAIL_CHECK("verifyModule failed [" << context << "]:\n" << errMsg);
        return;
    }
    if (opts.checkDebugInfo && brokenDbg) {
        FAIL_CHECK("verifyModule reported BrokenDebugInfo [" << context
                                                             << "]:\n"
                                                             << errMsg);
    }

    // 2. No thread_local global embedded inside any global constant initializer.
    if (opts.checkNoTlsInConstInit) {
        for (const llvm::GlobalVariable &GV : M.globals()) {
            if (!GV.hasInitializer())
                continue;
            // Skip metadata/used arrays.
            if (GV.getName() == "llvm.used" ||
                GV.getName() == "llvm.compiler.used")
                continue;
            llvm::SmallPtrSet<const llvm::Constant *, 32> Seen;
            if (constantRefsTlsGlobal(GV.getInitializer(), Seen)) {
                FAIL_CHECK("TLS global embedded in initializer of @"
                           << GV.getName().str() << " [" << context << "]");
            }
        }
    }

    const llvm::DataLayout &DL = M.getDataLayout();

    for (const llvm::Function &F : M) {
        if (F.isDeclaration())
            continue;

        const bool isFuncletEH =
            F.hasPersonalityFn() &&
            llvm::isFuncletEHPersonality(
                llvm::classifyEHPersonality(F.getPersonalityFn()));

        for (const llvm::BasicBlock &BB : F) {
            for (const llvm::Instruction &I : BB) {
                // 3. Musttail adjacency: musttail call -> [bitcast] -> ret.
                if (opts.checkMustTail) {
                    if (auto *CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                        if (CI->isMustTailCall()) {
                            const llvm::Instruction *Next = CI->getNextNode();
                            if (Next && llvm::isa<llvm::BitCastInst>(Next))
                                Next = Next->getNextNode();
                            if (!Next || !llvm::isa<llvm::ReturnInst>(Next)) {
                                FAIL_CHECK("musttail call in @"
                                           << F.getName().str()
                                           << " not followed by [bitcast]+ret ["
                                           << context << "]");
                            }
                        }
                    }
                }

                // 4. No i1 / <N x i1> shift by constant >= 1 (poison).
                if (opts.checkNoI1BadShift && I.isShift()) {
                    llvm::Type *ScTy = I.getType()->getScalarType();
                    if (ScTy->isIntegerTy(1)) {
                        if (auto *Amt =
                                llvm::dyn_cast<llvm::ConstantInt>(I.getOperand(1))) {
                            if (Amt->getZExtValue() >= 1) {
                                FAIL_CHECK("i1 shift by >= 1 (poison) in @"
                                           << F.getName().str() << " ["
                                           << context << "]");
                            }
                        }
                    }
                }

                // 5. No newly introduced raw PoisonValue operands (excluding
                //    standard LLVM vector-building idioms: insertelement base
                //    and single-vector shufflevector's second operand).
                if (opts.checkNoNewPoison) {
                    for (unsigned opIdx = 0; opIdx < I.getNumOperands(); ++opIdx) {
                        if (opIdx == 0 && llvm::isa<llvm::InsertElementInst>(&I))
                            continue;
                        if (opIdx == 1 && llvm::isa<llvm::ShuffleVectorInst>(&I))
                            continue;
                        if (llvm::isa<llvm::PoisonValue>(I.getOperand(opIdx))) {
                            FAIL_CHECK("PoisonValue operand introduced in @"
                                       << F.getName().str() << " [" << context
                                       << "]");
                        }
                    }
                }

                // 6. No ptrtoint on swifterror or non-integral pointers.
                if (opts.checkSwiftErrorAndNonIntegral) {
                    if (auto *P2I = llvm::dyn_cast<llvm::PtrToIntInst>(&I)) {
                        const llvm::Value *Src = P2I->getPointerOperand();
                        if (Src->isSwiftError()) {
                            FAIL_CHECK("ptrtoint on swifterror in @"
                                       << F.getName().str() << " [" << context
                                       << "]");
                        }
                        if (auto *PT =
                                llvm::dyn_cast<llvm::PointerType>(Src->getType())) {
                            if (DL.isNonIntegralAddressSpace(
                                    PT->getAddressSpace())) {
                                FAIL_CHECK("ptrtoint on non-integral AS in @"
                                           << F.getName().str() << " ["
                                           << context << "]");
                            }
                        }
                    }
                    if (auto *AI = llvm::dyn_cast<llvm::AllocaInst>(&I)) {
                        if (AI->isSwiftError() && &BB != &F.getEntryBlock()) {
                            FAIL_CHECK("swifterror alloca moved out of entry in @"
                                       << F.getName().str() << " [" << context
                                       << "]");
                        }
                    }
                }

                // 7. Funclet EH: no indirectbr in funclet-EH functions.
                if (opts.checkFuncletEH && isFuncletEH) {
                    if (llvm::isa<llvm::IndirectBrInst>(&I)) {
                        FAIL_CHECK("indirectbr emitted in funclet-EH function @"
                                   << F.getName().str() << " [" << context
                                   << "]");
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// In-process LLVM -O2 post-obfuscation optimization + re-verification
// ---------------------------------------------------------------------------

inline void runPostMorokO2(llvm::Module &M, const std::string &context) {
    llvm::LoopAnalysisManager LAM;
    llvm::FunctionAnalysisManager FAM;
    llvm::CGSCCAnalysisManager CGAM;
    llvm::ModuleAnalysisManager MAM;

    llvm::PassBuilder PB(M.getContext());
    PB.registerModuleAnalyses(MAM);
    PB.registerCGSCCAnalyses(CGAM);
    PB.registerFunctionAnalyses(FAM);
    PB.registerLoopAnalyses(LAM);
    PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

    llvm::ModulePassManager MPM =
        PB.buildPerModuleDefaultPipeline(llvm::OptimizationLevel::O2);
    MPM.run(M, MAM);

    std::string errMsg;
    llvm::raw_string_ostream os(errMsg);
    bool brokenDbg = false;
    bool bad = llvm::verifyModule(M, &os, &brokenDbg);
    if (bad || brokenDbg) {
        FAIL_CHECK("Post-Morok LLVM -O2 verifyModule failed ["
                   << context << "]:\n"
                   << errMsg);
    }
}

// ---------------------------------------------------------------------------
// Adversarial IR Fixture Corpus
// ---------------------------------------------------------------------------

// 1. Exotic integer bitwidths, poison/undef/freeze, load i1, select i1.
inline constexpr const char *kOddIntWidthsAndPoison = R"ir(
define i1 @i1_ops(i1 %a, i1 %b, ptr %flagp) {
entry:
  %ld = load i1, ptr %flagp, align 1
  %s1 = add i1 %a, %b
  %s2 = sub i1 %s1, %ld
  %s3 = xor i1 %s2, true
  %s4 = and i1 %s3, %a
  %s5 = or i1 %s4, %b
  %sel = select i1 %a, i1 %s5, i1 %ld
  ret i1 %sel
}

define i7 @odd_widths(i3 %a3, i7 %a7, i17 %a17, i24 %a24, i48 %a48) {
entry:
  %x3 = add i3 %a3, 3
  %x7 = xor i7 %a7, 42
  %z7 = zext i3 %x3 to i7
  %r7 = sub i7 %x7, %z7
  %x17 = mul i17 %a17, 131
  %x24 = add i24 %a24, 12345
  %x48 = xor i48 %a48, 999999
  %t1 = trunc i17 %x17 to i7
  %t2 = trunc i24 %x24 to i7
  %t3 = trunc i48 %x48 to i7
  %m1 = add i7 %r7, %t1
  %m2 = xor i7 %m1, %t2
  %m3 = sub i7 %m2, %t3
  ret i7 %m3
}

define i128 @wide_ints(i128 %a, i128 %b, i256 %c) {
entry:
  %sum = add nsw i128 %a, %b
  %x = xor i128 %sum, 18446744073709551617
  %sh = lshr i128 %x, 65
  %c2 = add i256 %c, 340282366920938463463374607431768211457
  %ct = trunc i256 %c2 to i128
  %res = sub i128 %sh, %ct
  ret i128 %res
}

define i32 @undef_poison_freeze(i32 %x, i1 %cond) {
entry:
  %u_and = and i32 undef, 0
  %u_mul = mul i32 undef, 0
  %p_add = add nsw i32 %x, 2147483647
  %fr = freeze i32 %p_add
  %s = select i1 %cond, i32 %fr, i32 %u_and
  %r = add i32 %s, %u_mul
  br i1 %cond, label %t, label %f
t:
  %t1 = xor i32 %r, 305419896
  ret i32 %t1
f:
  %f1 = add i32 %r, 17
  ret i32 %f1
}
)ir";

// 2. Fixed & scalable vectors, FP-to-i8, nested & zero-sized aggregates.
inline constexpr const char *kVectorsAndAggregates = R"ir(
define <4 x i32> @fixed_vec(<4 x i32> %a, <4 x i32> %b, <2 x i1> %m) {
entry:
  %add = add <4 x i32> %a, %b
  %x = xor <4 x i32> %add, <i32 1, i32 2, i32 3, i32 4>
  %m2 = xor <2 x i1> %m, <i1 true, i1 false>
  %b0 = extractelement <2 x i1> %m2, i32 0
  %sel = select i1 %b0, <4 x i32> %x, <4 x i32> %a
  ret <4 x i32> %sel
}

define <vscale x 4 x i32> @scalable_vec(<vscale x 4 x i32> %a, <vscale x 4 x i32> %b) {
entry:
  %s = add <vscale x 4 x i32> %a, %b
  %x = xor <vscale x 4 x i32> %s, %a
  ret <vscale x 4 x i32> %x
}

define i8 @fp_to_i8_and_agg(float %f, double %d, { i32, {}, [0 x i8] } %agg) {
entry:
  %s8 = fptosi float %f to i8
  %u8 = fptoui double %d to i8
  %v = extractvalue { i32, {}, [0 x i8] } %agg, 0
  %vt = trunc i32 %v to i8
  %a1 = add i8 %s8, %u8
  %a2 = xor i8 %a1, %vt
  %agg2 = insertvalue { i32, {}, [0 x i8] } %agg, i32 42, 0
  %v2 = extractvalue { i32, {}, [0 x i8] } %agg2, 0
  %v2t = trunc i32 %v2 to i8
  %res = add i8 %a2, %v2t
  ret i8 %res
}

define <5 x i24> @odd_vec(<5 x i24> %a, <5 x i24> %b) {
entry:
  %r = add <5 x i24> %a, %b
  ret <5 x i24> %r
}
)ir";

// 3. Canonicalized GEPs, ConstantExprs, TLS, aliases, BlockAddress, addrspace(1).
inline constexpr const char *kCanonicalGepsAndConstExprs = R"ir(
@g_buf = private unnamed_addr constant [32 x i8] c"secret_canonical_gep_payload_01\00", align 1
@g_as1 = addrspace(1) constant [16 x i8] c"addrspace1_str!\00", align 1
@g_tls = thread_local global i32 7, align 4
@g_alias = alias [32 x i8], ptr @g_buf

define i32 @canonical_gep_and_tls(i32 %idx) {
entry:
  %ext = sext i32 %idx to i64
  %p1 = getelementptr inbounds i8, ptr @g_buf, i64 %ext
  %b1 = load i8, ptr %p1, align 1
  %p2 = getelementptr inbounds [32 x i8], ptr @g_buf, i32 0, i32 %idx
  %b2 = load i8, ptr %p2, align 1
  %b0 = load i8, ptr @g_buf, align 1
  %ce = load i8, ptr getelementptr inbounds (i8, ptr @g_buf, i64 5), align 1
  %tls_ptr = call ptr @llvm.threadlocal.address.p0(ptr @g_tls)
  %tv = load i32, ptr %tls_ptr, align 4
  %al = load i8, ptr @g_alias, align 1
  %s1 = zext i8 %b1 to i32
  %s2 = zext i8 %b2 to i32
  %s3 = zext i8 %b0 to i32
  %s4 = zext i8 %ce to i32
  %s5 = zext i8 %al to i32
  %r1 = add i32 %s1, %s2
  %r2 = xor i32 %r1, %s3
  %r3 = add i32 %r2, %s4
  %r4 = add i32 %r3, %s5
  %r5 = add i32 %r4, %tv
  ret i32 %r5
}

define i8 @addrspace_one_load(i32 %i) {
entry:
  %p = getelementptr inbounds i8, ptr addrspace(1) @g_as1, i32 %i
  %v = load i8, ptr addrspace(1) %p, align 1
  ret i8 %v
}

define i64 @ptrtoint_const_expr() {
entry:
  %v = add i64 ptrtoint (ptr @g_buf to i64), 16
  ret i64 %v
}

define i32 @i128_gep_and_alloca(ptr %p) {
entry:
  %arr = alloca i8, i128 16, align 1
  store i8 9, ptr %arr, align 1
  %q = getelementptr i8, ptr %p, i128 1
  %a = load i8, ptr %arr, align 1
  %b = load i8, ptr %q, align 1
  %c = add i8 %a, %b
  %r = zext i8 %c to i32
  ret i32 %r
}

declare nonnull ptr @llvm.threadlocal.address.p0(ptr nonnull)
)ir";

// 4. Non-integral address space (ni:10) — ptrtoint/inttoptr are illegal in AS 10.
inline constexpr const char *kNonIntegralAddrSpace = R"ir(
define ptr addrspace(10) @non_integral_ptr(ptr addrspace(10) %p, i32 %n) {
entry:
  %cmp = icmp sgt i32 %n, 0
  br i1 %cmp, label %yes, label %no
yes:
  %q = getelementptr i8, ptr addrspace(10) %p, i32 4
  br label %done
no:
  br label %done
done:
  %res = phi ptr addrspace(10) [ %q, %yes ], [ %p, %no ]
  ret ptr addrspace(10) %res
}
)ir";

// 5. Adversarial CFG: 0-succ entry + dead block, duplicate switch/br targets
//    into PHIs, i1/i24/i128 switch, irreducible loop, indirectbr, callbr.
inline constexpr const char *kAdversarialCfgAndSwitches = R"ir(
define i32 @entry_ret_with_dead_block(i32 %x) {
entry:
  %y = add i32 %x, 5
  ret i32 %y
dead:
  %z = mul i32 %x, 3
  ret i32 %z
}

define i32 @duplicate_switch_and_branch_phi(i32 %k, i1 %c) {
entry:
  switch i32 %k, label %merge [
    i32 0, label %merge
    i32 1, label %merge
    i32 2, label %alt
    i32 3, label %alt
  ]
alt:
  %a = add i32 %k, 100
  br i1 %c, label %merge, label %merge
merge:
  %p = phi i32 [ 10, %entry ], [ 10, %entry ], [ 10, %entry ], [ %a, %alt ], [ %a, %alt ]
  %r = xor i32 %p, 42
  ret i32 %r
}

define i32 @odd_width_switches(i1 %b, i24 %w24, i128 %w128) {
entry:
  switch i1 %b, label %l0 [
    i1 true, label %l1
  ]
l0:
  switch i24 %w24, label %l2 [
    i24 1, label %l1
    i24 2, label %l3
  ]
l1:
  switch i128 %w128, label %l3 [
    i128 0, label %l2
    i128 18446744073709551617, label %l3
  ]
l2:
  ret i32 11
l3:
  ret i32 22
}

define i32 @irreducible_and_self_loop(i32 %n, i1 %pick) {
entry:
  br i1 %pick, label %loopA, label %loopB
loopA:
  %pa = phi i32 [ %n, %entry ], [ %nb, %loopB ], [ %na, %loopA ]
  %na = sub i32 %pa, 1
  %ca = icmp sgt i32 %na, 10
  br i1 %ca, label %loopA, label %loopA_exit
loopA_exit:
  %ca2 = icmp sgt i32 %na, 0
  br i1 %ca2, label %loopB, label %done
loopB:
  %pb = phi i32 [ %n, %entry ], [ %na, %loopA_exit ]
  %nb = sub i32 %pb, 2
  %cb = icmp sgt i32 %nb, 0
  br i1 %cb, label %loopA, label %done
done:
  %out = phi i32 [ %na, %loopA_exit ], [ %nb, %loopB ]
  ret i32 %out
}

define i32 @indirectbr_and_callbr(i32 %x, i1 %c) {
entry:
  %ba = select i1 %c, ptr blockaddress(@indirectbr_and_callbr, %t1), ptr blockaddress(@indirectbr_and_callbr, %t2)
  indirectbr ptr %ba, [label %t1, label %t2]
t1:
  %cbv = callbr i32 asm "", "=r,!i"() to label %fall [label %t2]
fall:
  %f1 = add i32 %cbv, %x
  br label %t2
t2:
  %res = phi i32 [ %x, %entry ], [ %f1, %fall ], [ %cbv, %t1 ]
  ret i32 %res
}
)ir";

// 6. Itanium EH: invoke, landingpad, resume, PHIs & type-pun candidates in pad.
inline constexpr const char *kItaniumEH = R"ir(
declare i32 @__gxx_personality_v0(...)
declare i32 @may_throw(i32)

define i32 @itanium_eh_torture(i32 %x) personality ptr @__gxx_personality_v0 {
entry:
  %a = add i32 %x, 1
  %r = invoke i32 @may_throw(i32 %a)
          to label %ok unwind label %lpad
ok:
  %y = xor i32 %r, 99
  br label %done
lpad:
  %lp = landingpad { ptr, i32 }
          catch ptr null
  %sel = extractvalue { ptr, i32 } %lp, 1
  %pun = add i32 %sel, %a
  %is_zero = icmp eq i32 %sel, 0
  br i1 %is_zero, label %rethrow, label %done
rethrow:
  resume { ptr, i32 } %lp
done:
  %out = phi i32 [ %y, %ok ], [ %pun, %lpad ]
  ret i32 %out
}
)ir";

// 7. Windows Funclet EH (MSVC __CxxFrameHandler3): single- and multi-handler
//    catchswitch, catchpad, cleanuppad, catchret, cleanupret, vptr in cleanup.
inline constexpr const char *kWindowsFuncletEH = R"ir(
@win_str = private unnamed_addr constant [20 x i8] c"win_funclet_string!\00", align 1
@_ZTV3Obj = constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr null, ptr @win_vmethod] }

declare i32 @__CxxFrameHandler3(...)
declare i32 @win_may_throw(ptr)
declare void @win_cleanup_helper(ptr)

define i32 @win_vmethod(ptr %this) {
entry:
  ret i32 7
}

define i32 @win_funclet_torture(i32 %x, ptr %obj) personality ptr @__CxxFrameHandler3 {
entry:
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV3Obj, i32 0, i32 0, i32 2), ptr %obj, align 8
  %v = invoke i32 @win_may_throw(ptr @win_str)
          to label %normal unwind label %ehcleanup
normal:
  %res = add i32 %v, %x
  br label %done
ehcleanup:
  %cp = cleanuppad within none []
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV3Obj, i32 0, i32 0, i32 2), ptr %obj, align 8
  call void @win_cleanup_helper(ptr @win_str) [ "funclet"(token %cp) ]
  cleanupret from %cp unwind label %catch.dispatch
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %pad = catchpad within %cs [ptr null, i32 64, ptr null]
  %cval = add i32 %x, 123
  catchret from %pad to label %done
done:
  %out = phi i32 [ %res, %normal ], [ %cval, %catch ]
  ret i32 %out
}
)ir";

// 8. Call/ABI/attribute & memory hazards: musttail (direct & bitcast), void
//    callees, signature mismatch, swifterror, inalloca, preallocated,
//    returns_twice, naked, available_externally, varargs, token/coro,
//    memory(none)/speculatable/alwaysinline, dynamic allocas, atomics,
//    ptrtoint string escape, inline asm.
inline constexpr const char *kAbiAndCallHazards = R"ir(
@esc_str = private unnamed_addr constant [22 x i8] c"escaped_via_ptrtoint!\00", align 1

declare void @llvm.va_start.p0(ptr)
declare void @llvm.va_end.p0(ptr)
declare token @llvm.coro.id(i32, ptr, ptr, ptr)
declare i1 @llvm.coro.end(ptr, i1, token)
declare i32 @fake_setjmp(ptr) returns_twice

define internal void @void_callee(i32 %a, ptr %out) {
entry:
  %v = add i32 %a, 11
  store i32 %v, ptr %out, align 4
  ret void
}

define internal i32 @musttail_target(i32 %a, ptr %p) {
entry:
  %v = xor i32 %a, 77
  ret i32 %v
}

define i32 @musttail_direct(i32 %a, ptr %p) {
entry:
  %r = musttail call i32 @musttail_target(i32 %a, ptr %p)
  ret i32 %r
}

define ptr @musttail_target_ptr(i32 %a, ptr %p) {
entry:
  ret ptr %p
}

define ptr @musttail_with_bitcast(i32 %a, ptr %p) {
entry:
  %r = musttail call ptr @musttail_target_ptr(i32 %a, ptr %p)
  ret ptr %r
}

define i32 @call_void_and_mismatch(i32 %x, ptr %out) {
entry:
  call void @void_callee(i32 %x, ptr %out)
  %v = load i32, ptr %out, align 4
  ret i32 %v
}

define i32 @swifterror_user(ptr swifterror %err, i32 %x) {
entry:
  %local_err = alloca ptr, align 8
  store ptr null, ptr %local_err, align 8
  %v = load ptr, ptr %err, align 8
  %isnull = icmp eq ptr %v, null
  %r = select i1 %isnull, i32 %x, i32 0
  ret i32 %r
}

define i32 @inalloca_user(ptr inalloca(i32) %arg) {
entry:
  %v = load i32, ptr %arg, align 4
  %r = add i32 %v, 1
  ret i32 %r
}

define i32 @returns_twice_caller(ptr %env, i32 %x) {
entry:
  %j = call i32 @fake_setjmp(ptr %env) returns_twice
  %r = add i32 %j, %x
  ret i32 %r
}

define void @naked_fn() naked {
entry:
  call void asm sideeffect "nop", ""()
  ret void
}

define available_externally i32 @avail_ext(i32 %x) {
entry:
  %r = add i32 %x, 3
  ret i32 %r
}

define i32 @varargs_fn(i32 %n, ...) {
entry:
  %ap = alloca [24 x i8], align 8
  call void @llvm.va_start.p0(ptr %ap)
  call void @llvm.va_end.p0(ptr %ap)
  %r = add i32 %n, 5
  ret i32 %r
}

define i1 @coro_token_fn(ptr %hdl) presplitcoroutine {
entry:
  %id = call token @llvm.coro.id(i32 0, ptr null, ptr null, ptr null)
  %end = call i1 @llvm.coro.end(ptr %hdl, i1 false, token %id)
  ret i1 %end
}

define i32 @pure_speculatable(i32 %a, i32 %b) memory(none) speculatable alwaysinline {
entry:
  %x = add i32 %a, %b
  %y = xor i32 %x, 123456
  ret i32 %y
}

define i32 @dyn_alloca_and_atomics(i32 %n, ptr %p) {
entry:
  %cmp = icmp sgt i32 %n, 0
  br i1 %cmp, label %alloc_bb, label %done
alloc_bb:
  %buf = alloca i8, i32 %n, align 1
  store volatile i8 7, ptr %buf, align 1
  %old = atomicrmw add ptr %p, i32 1 seq_cst, align 4
  %cx = cmpxchg ptr %p, i32 %old, i32 %n seq_cst seq_cst, align 4
  fence seq_cst
  %cv = extractvalue { i32, i1 } %cx, 0
  br label %done
done:
  %out = phi i32 [ %cv, %alloc_bb ], [ 0, %entry ]
  ret i32 %out
}

define i64 @string_ptrtoint_escape() {
entry:
  %addr = ptrtoint ptr @esc_str to i64
  ret i64 %addr
}
)ir";

// 9. Valid DWARF debug info with DISubprogram, DILocation, and DbgRecords.
inline constexpr const char *kDebugInfoModule = R"ir(
define i32 @dbg_add(i32 %a, i32 %b) !dbg !7 {
entry:
  %slot = alloca i32, align 4
    #dbg_declare(ptr %slot, !12, !DIExpression(), !13)
  %s = add i32 %a, %b, !dbg !13
    #dbg_value(i32 %s, !12, !DIExpression(), !13)
  store i32 %s, ptr %slot, align 4, !dbg !14
  %ld = load i32, ptr %slot, align 4, !dbg !14
  %res = xor i32 %ld, 305419896, !dbg !14
  ret i32 %res, !dbg !14
}

define i32 @dbg_branch(i32 %a, i32 %b) !dbg !15 {
entry:
  %c = icmp sgt i32 %a, %b, !dbg !16
  br i1 %c, label %hi, label %lo, !dbg !16
hi:
  %h = call i32 @dbg_add(i32 %a, i32 %b), !dbg !17
  ret i32 %h, !dbg !17
lo:
  %l = sub i32 %b, %a, !dbg !18
  ret i32 %l, !dbg !18
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "morok-torture", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "torture.c", directory: "/tmp")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!5 = !DISubroutineType(types: !6)
!6 = !{!11, !11, !11}
!7 = distinct !DISubprogram(name: "dbg_add", scope: !1, file: !1, line: 1, type: !5, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!11 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!12 = !DILocalVariable(name: "s", scope: !7, file: !1, line: 2, type: !11)
!13 = !DILocation(line: 2, column: 3, scope: !7)
!14 = !DILocation(line: 3, column: 3, scope: !7)
!15 = distinct !DISubprogram(name: "dbg_branch", scope: !1, file: !1, line: 10, type: !5, scopeLine: 10, spFlags: DISPFlagDefinition, unit: !0)
!16 = !DILocation(line: 11, column: 3, scope: !15)
!17 = !DILocation(line: 12, column: 3, scope: !15)
!18 = !DILocation(line: 14, column: 3, scope: !15)
)ir";

// 10. Pre-existing morok.* symbol squatting (mismatched types/signatures).
inline constexpr const char *kSymbolSquatting = R"ir(
@morok.bcf.opaque = global i8 0
@morok.bcf.entropy = global i8 0
@morok.path.opaque = global i8 0
@morok.decoy.opaque = global i8 0
@morok.ifsm.thread = global i8 0
@morok.trace.seed = global i8 0
@morok.micro.seed = global i8 0
@morok.stackdelta.seed = global i8 0

define i32 @squat_victim(i32 %a, i32 %b) {
entry:
  %c = icmp sgt i32 %a, %b
  br i1 %c, label %yes, label %no
yes:
  %x = add i32 %a, %b
  %y = xor i32 %x, 12345
  br label %done
no:
  %z = sub i32 %b, %a
  br label %done
done:
  %r = phi i32 [ %y, %yes ], [ %z, %no ]
  ret i32 %r
}
)ir";

// 11. Composite realistic + adversarial module for full MorokPass + -O2 torture.
inline constexpr const char *kCompositeTorture = R"ir(
@str_secret = private unnamed_addr constant [24 x i8] c"morok_pipeline_secret!\00\00", align 1
@str_escape = private unnamed_addr constant [18 x i8] c"escape_ptrtoint!\00\00", align 1
@tls_counter = thread_local global i32 1, align 4
@_ZTV4Item = constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr null, ptr @item_eval] }

define i32 @item_eval(ptr %self, i32 %x) {
entry:
  %v = add i32 %x, 37
  %r = xor i32 %v, 286331153
  ret i32 %r
}

define internal void @helper_void(i32 %a, ptr %dst) {
entry:
  %t = add i32 %a, 9
  store i32 %t, ptr %dst, align 4
  ret void
}

define internal i32 @vm_kernel(i32 %a, i32 %b) {
entry:
  %x = add i32 %a, %b
  %y = xor i32 %x, 305419896
  %z = mul i32 %y, %a
  %c = icmp sgt i32 %z, 0
  br i1 %c, label %pos, label %neg
pos:
  %p = add i32 %z, 19
  ret i32 %p
neg:
  %n = sub i32 19, %z
  ret i32 %n
}

define i32 @switch_dup_and_i1(i32 %k, i1 %flag, ptr %flagp) {
entry:
  %ld = load i1, ptr %flagp, align 1
  %b = add i1 %flag, %ld
  switch i32 %k, label %join [
    i32 0, label %join
    i32 1, label %join
    i32 2, label %mid
  ]
mid:
  %m = add i32 %k, 7
  br i1 %b, label %join, label %join
join:
  %pv = phi i32 [ 3, %entry ], [ 3, %entry ], [ 3, %entry ], [ %m, %mid ], [ %m, %mid ]
  %ext = zext i1 %b to i32
  %res = add i32 %pv, %ext
  ret i32 %res
}

define i32 @dead_entry_fn(i32 %x) {
entry:
  ret i32 %x
unreachable_blk:
  %u = add i32 %x, 1
  ret i32 %u
}

define ptr @musttail_leaf(ptr %p) {
entry:
  ret ptr %p
}

define ptr @musttail_wrap(ptr %p) {
entry:
  %r = musttail call ptr @musttail_leaf(ptr %p)
  ret ptr %r
}

define i32 @pipeline_entry(i32 %a, i32 %b, ptr %obj, ptr %flagp) {
entry:
  %slot = alloca i32, align 4
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV4Item, i32 0, i32 0, i32 2), ptr %obj, align 8
  call void @helper_void(i32 %a, ptr %slot)
  %h = load i32, ptr %slot, align 4
  %v1 = call i32 @vm_kernel(i32 %h, i32 %b)
  %v2 = call i32 @switch_dup_and_i1(i32 %v1, i1 true, ptr %flagp)
  %v3 = call i32 @dead_entry_fn(i32 %v2)
  %s0 = load i8, ptr @str_secret, align 1
  %s0z = zext i8 %s0 to i32
  %esc = ptrtoint ptr @str_escape to i64
  %esct = trunc i64 %esc to i32
  %tp = call ptr @llvm.threadlocal.address.p0(ptr @tls_counter)
  %tv = load i32, ptr %tp, align 4
  %vt = load ptr, ptr %obj, align 8
  %fn = load ptr, ptr %vt, align 8
  %vc = call i32 %fn(ptr %obj, i32 %v3)
  %sum1 = add i32 %vc, %s0z
  %sum2 = xor i32 %sum1, %esct
  %sum3 = add i32 %sum2, %tv
  ret i32 %sum3
}

declare nonnull ptr @llvm.threadlocal.address.p0(ptr nonnull)
)ir";

} // namespace morok::test::torture

#endif // MOROK_TESTS_IR_TORTURE_HELPERS_HPP
