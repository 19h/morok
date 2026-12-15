// SPDX-License-Identifier: MIT
//
// Per-pass IR torture suite: sweeps all Morok passes individually at
// probability=100 across adversarial IR fixtures (exotic integer widths,
// fixed/scalable vectors, canonical GEPs & ConstantExprs, non-integral AS,
// 0-succ entry + dead blocks, duplicate switch/br targets into PHIs, callbr,
// Itanium EH, Windows funclet EH, musttail/bitcast, void calls, swifterror,
// inalloca, returns_twice, naked, token/coro, debug info, symbol squatting).

#include "TortureHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/ControlFlowFlattener.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/ir/Reg2Mem.hpp"
#include "morok/passes/AdversarialFunctionMerging.hpp"
#include "morok/passes/AdversarialSelfTuning.hpp"
#include "morok/passes/AlgebraicEncoding.hpp"
#include "morok/passes/AliasOpaquePredicates.hpp"
#include "morok/passes/AntiAnalysis.hpp"
#include "morok/passes/ArithmeticTables.hpp"
#include "morok/passes/BogusControlFlow.hpp"
#include "morok/passes/CallerKeyedDispatch.hpp"
#include "morok/passes/CayleyMesh.hpp"
#include "morok/passes/ChameleonAbi.hpp"
#include "morok/passes/ChaosStateMachine.hpp"
#include "morok/passes/CoherentDecoys.hpp"
#include "morok/passes/ConstantEncryption.hpp"
#include "morok/passes/CpsTailChain.hpp"
#include "morok/passes/DataEntangledFlattening.hpp"
#include "morok/passes/DataFlowIntegrity.hpp"
#include "morok/passes/DecoyStrings.hpp"
#include "morok/passes/DispatcherlessRouting.hpp"
#include "morok/passes/EnvBindingKdf.hpp"
#include "morok/passes/ExternalOpaquePredicates.hpp"
#include "morok/passes/ExternalSecretBinding.hpp"
#include "morok/passes/FaultPagedPayload.hpp"
#include "morok/passes/Flattening.hpp"
#include "morok/passes/FunctionCallObfuscate.hpp"
#include "morok/passes/FunctionFission.hpp"
#include "morok/passes/FunctionWrapper.hpp"
#include "morok/passes/HashGatedSelfDecrypt.hpp"
#include "morok/passes/IndirectBranch.hpp"
#include "morok/passes/InterproceduralFsm.hpp"
#include "morok/passes/Mba.hpp"
#include "morok/passes/MicrocodeStress.hpp"
#include "morok/passes/Mirage.hpp"
#include "morok/passes/MisleadingMetadata.hpp"
#include "morok/passes/MqGate.hpp"
#include "morok/passes/MutualGuardGraph.hpp"
#include "morok/passes/Nanomites.hpp"
#include "morok/passes/NativeCodePack.hpp"
#include "morok/passes/NonInvertibleState.hpp"
#include "morok/passes/OptimizerAmplification.hpp"
#include "morok/passes/PathExplosion.hpp"
#include "morok/passes/PerBuildPolymorphism.hpp"
#include "morok/passes/PhiTangling.hpp"
#include "morok/passes/PointerLaundering.hpp"
#include "morok/passes/ReturnlessDispatch.hpp"
#include "morok/passes/RnsArithmetic.hpp"
#include "morok/passes/SealedBlob.hpp"
#include "morok/passes/SelfChecksumConstants.hpp"
#include "morok/passes/ShamirShare.hpp"
#include "morok/passes/SplitBasicBlocks.hpp"
#include "morok/passes/StackCoalescing.hpp"
#include "morok/passes/StackDeltaGames.hpp"
#include "morok/passes/StackRebase.hpp"
#include "morok/passes/StateOpaquePredicates.hpp"
#include "morok/passes/StringEncryption.hpp"
#include "morok/passes/SubThresholdPersistence.hpp"
#include "morok/passes/Substitution.hpp"
#include "morok/passes/TraceKeying.hpp"
#include "morok/passes/TracerAttestation.hpp"
#include "morok/passes/TypePunning.hpp"
#include "morok/passes/UniformPrimitiveLowering.hpp"
#include "morok/passes/VTableIntegrity.hpp"
#include "morok/passes/VectorObfuscation.hpp"
#include "morok/passes/Virtualization.hpp"

#include <functional>
#include <string>
#include <vector>

using namespace llvm;
using namespace morok::test;
using namespace morok::test::torture;

namespace {

struct TortureFixture {
    const char *name;
    const char *triple;
    const char *datalayout;
    const char *ir;
    bool inputHasPoison;
};

constexpr const char *kLinuxTriple = "x86_64-unknown-linux-gnu";
constexpr const char *kWinTriple = "x86_64-pc-windows-msvc";
constexpr const char *kNonIntegralDL =
    "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128-ni:10";

const std::vector<TortureFixture> &allFixtures() {
    static const std::vector<TortureFixture> kFixtures = {
        {"odd_int_widths", kLinuxTriple, nullptr, kOddIntWidthsAndPoison, false},
        {"vectors_aggregates", kLinuxTriple, nullptr, kVectorsAndAggregates, false},
        {"canonical_geps_tls", kLinuxTriple, nullptr, kCanonicalGepsAndConstExprs, false},
        {"non_integral_as10", kLinuxTriple, kNonIntegralDL, kNonIntegralAddrSpace, false},
        {"adversarial_cfg", kLinuxTriple, nullptr, kAdversarialCfgAndSwitches, false},
        {"itanium_eh", kLinuxTriple, nullptr, kItaniumEH, false},
        {"windows_funclet_eh", kWinTriple, nullptr, kWindowsFuncletEH, false},
        {"abi_call_hazards", kLinuxTriple, nullptr, kAbiAndCallHazards, false},
        {"debug_info", kLinuxTriple, nullptr, kDebugInfoModule, false},
        {"symbol_squatting", kLinuxTriple, nullptr, kSymbolSquatting, false},
    };
    return kFixtures;
}

template <typename FnPass>
void sweepFunctionPass(const char *passName, FnPass &&runOnFn,
                       const std::vector<TortureFixture> &fixtures = allFixtures()) {
    for (std::uint64_t seed : tortureSeeds(2)) {
        for (const TortureFixture &fx : fixtures) {
            LLVMContext ctx;
            auto M = parseTorture(
                ctx, withTarget(fx.triple, fx.ir, fx.datalayout), fx.name);
            REQUIRE(M != nullptr);
            auto engine = morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(engine);

            SmallVector<Function *, 16> fns;
            for (Function &F : *M)
                if (!F.isDeclaration())
                    fns.push_back(&F);
            for (Function *F : fns)
                runOnFn(*F, rng);

            TortureCheckOpts opts;
            opts.checkNoNewPoison = !fx.inputHasPoison;
            validateTortureModule(
                *M,
                std::string(passName) + "/" + fx.name + "/seed=" +
                    std::to_string(seed),
                opts);
        }
    }
}

template <typename ModPass>
void sweepModulePass(const char *passName, ModPass &&runOnMod,
                     const std::vector<TortureFixture> &fixtures = allFixtures()) {
    for (std::uint64_t seed : tortureSeeds(2)) {
        for (const TortureFixture &fx : fixtures) {
            LLVMContext ctx;
            auto M = parseTorture(
                ctx, withTarget(fx.triple, fx.ir, fx.datalayout), fx.name);
            REQUIRE(M != nullptr);
            auto engine = morok::core::Xoshiro256pp::fromSeed(seed);
            morok::ir::IRRandom rng(engine);

            runOnMod(*M, rng);

            TortureCheckOpts opts;
            opts.checkNoNewPoison = !fx.inputHasPoison;
            validateTortureModule(
                *M,
                std::string(passName) + "/" + fx.name + "/seed=" +
                    std::to_string(seed),
                opts);
        }
    }
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Control-flow, flattening, indirect dispatch & CFG passes
// ---------------------------------------------------------------------------

TEST_CASE("torture: control-flow and flattening passes") {
    sweepFunctionPass("Reg2Mem::demoteToStack",
                      [](Function &F, morok::ir::IRRandom &) {
                          morok::ir::demoteToStack(F);
                      });
    sweepFunctionPass("Flattening",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::flattenFunction(F, rng);
                      });
    sweepFunctionPass("ChaosStateMachine(TFunction)",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::CsmParams p;
                          p.generator = morok::passes::CsmGenerator::TFunction;
                          morok::passes::chaosStateMachineFunction(F, p, rng);
                      });
    sweepFunctionPass("ChaosStateMachine(Logistic)",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::CsmParams p;
                          p.generator = morok::passes::CsmGenerator::Logistic;
                          morok::passes::chaosStateMachineFunction(F, p, rng);
                      });
    sweepFunctionPass("DataEntangledFlattening",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::DataEntangledFlattenParams p;
                          morok::passes::dataEntangledFlattenFunction(F, p, rng);
                      });
    sweepFunctionPass("NonInvertibleState",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::NonInvertibleStateParams p;
                          morok::passes::nonInvertibleStateFunction(F, p, rng);
                      });
    sweepFunctionPass("BogusControlFlow",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::BcfParams p;
                          p.probability = 100;
                          p.iterations = 2;
                          p.junk_asm = true;
                          morok::passes::bogusControlFlowFunction(F, p, rng);
                      });
    sweepFunctionPass("SplitBasicBlocks",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::SplitParams p;
                          p.splits = 4;
                          p.stack_confusion = true;
                          morok::passes::splitBlocksFunction(F, p, rng);
                      });
    sweepFunctionPass("IndirectBranch",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::IndirParams p;
                          p.probability = 100;
                          morok::passes::indirectBranchFunction(F, p, rng);
                      });
    sweepFunctionPass("DispatcherlessRouting",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::DispatcherlessRoutingParams p;
                          p.probability = 100;
                          morok::passes::dispatcherlessRoutingFunction(F, p, rng);
                      });
    sweepFunctionPass("UniformPrimitiveLowering",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::UniformLowerParams p;
                          p.op_probability = 100;
                          p.branch_probability = 100;
                          morok::passes::uniformPrimitiveLowerFunction(F, p, rng);
                      });
    sweepFunctionPass("PathExplosion",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::PathExplosionParams p;
                          p.probability = 100;
                          morok::passes::pathExplosionFunction(F, p, rng);
                      });
    sweepFunctionPass("MicrocodeStress",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::MicrocodeStressParams p;
                          p.probability = 100;
                          morok::passes::microcodeStressFunction(F, p, rng);
                      });
    sweepFunctionPass("InterproceduralFsm",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::InterproceduralFsmParams p;
                          p.probability = 100;
                          morok::passes::interproceduralFsmSplitFunction(F, p, rng);
                      });
    sweepFunctionPass("TraceKeying",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::TraceKeyParams p;
                          p.probability = 100;
                          morok::passes::traceKeyFunction(F, p, rng);
                      });
    sweepFunctionPass("AliasOpaquePredicates",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::AliasOpParams p;
                          p.probability = 100;
                          morok::passes::aliasOpaquePredicatesFunction(F, p, rng);
                      });
    sweepFunctionPass("ExternalOpaquePredicates",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::ExternalOpaqueParams p;
                          p.probability = 100;
                          morok::passes::externalOpaquePredicatesFunction(F, p, rng);
                      });
    sweepFunctionPass("StateOpaquePredicates",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::StateOpParams p;
                          p.probability = 100;
                          morok::passes::stateOpaquePredicatesFunction(F, p, rng);
                      });
    sweepFunctionPass("CoherentDecoys",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::CoherentDecoyParams p;
                          p.probability = 100;
                          morok::passes::coherentDecoysFunction(F, p, rng);
                      });
    sweepFunctionPass("CayleyMesh",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::CayleyMeshParams p;
                          p.probability = 100;
                          morok::passes::cayleyMeshFunction(F, p, rng);
                      });
}

// ---------------------------------------------------------------------------
// 2. Arithmetic, data, vector, constant & integrity passes
// ---------------------------------------------------------------------------

TEST_CASE("torture passes: arithmetic data vector and integrity") {
    sweepFunctionPass("Mba",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::MbaParams p;
                          p.probability = 100;
                          morok::passes::mbaFunction(F, p, rng);
                      });
    sweepFunctionPass("Substitution",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::SubstitutionParams p;
                          p.probability = 100;
                          morok::passes::substituteFunction(F, p, rng);
                      });
    sweepFunctionPass("OptimizerAmplification",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::OptAmpParams p;
                          p.probability = 100;
                          morok::passes::optimizerAmplifyFunction(F, p, rng);
                      });
    sweepFunctionPass("RnsArithmetic",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::RnsArithmeticParams p;
                          p.probability = 100;
                          p.max_ops = 8;
                          morok::passes::rnsArithmeticFunction(F, p, rng);
                      });
    sweepFunctionPass("AlgebraicEncoding",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::AlgebraicEncodingParams p;
                          p.probability = 100;
                          p.max_ops = 8;
                          morok::passes::algebraicEncodingFunction(F, p, rng);
                      });
    sweepFunctionPass("ArithmeticTables",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::TableArithParams p;
                          p.probability = 100;
                          morok::passes::tableArithmeticFunction(F, p, rng);
                      });
    sweepFunctionPass("SubThresholdPersistence",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::SubThresholdParams p;
                          p.probability = 100;
                          morok::passes::subThresholdPersistFunction(F, p, rng);
                      });
    sweepFunctionPass("VectorObfuscation",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::VecParams p;
                          p.probability = 100;
                          p.width = 128;
                          p.shuffle = true;
                          morok::passes::vectorObfuscateFunction(F, p, rng);
                      });
    sweepFunctionPass("TypePunning",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::TypePunParams p;
                          p.probability = 100;
                          morok::passes::typePunFunction(F, p, rng);
                      });
    sweepFunctionPass("PhiTangling",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::PhiTangleParams p;
                          p.probability = 100;
                          morok::passes::phiTangleFunction(F, p, rng);
                      });
    sweepFunctionPass("ConstantEncryption",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::ConstEncParams p;
                          p.probability = 100;
                          morok::passes::constantEncryptFunction(F, p, rng);
                      });
    sweepFunctionPass("DeSwitchGateConstants",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::ConstEncParams p;
                          p.probability = 100;
                          morok::passes::deSwitchGateConstantsFunction(F, p, rng);
                      });
    sweepFunctionPass("ShamirShare",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::ShamirShareParams p;
                          p.probability = 100;
                          morok::passes::shamirShareFunction(F, p, rng);
                      });
    sweepFunctionPass("SelfChecksumConstants",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::SelfChecksumParams p;
                          p.probability = 100;
                          morok::passes::selfChecksumConstantsFunction(F, p, rng);
                      });
    sweepFunctionPass("DataFlowIntegrity",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::DataFlowIntegrityParams p;
                          p.probability = 100;
                          morok::passes::dataFlowIntegrityFunction(F, p, rng);
                      });
    sweepFunctionPass("MqGate",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::MqGateParams p;
                          p.probability = 100;
                          morok::passes::mqGateFunction(F, p, rng);
                      });
    sweepFunctionPass("MutualGuardGraph",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::MutualGuardGraphParams p;
                          p.probability = 100;
                          morok::passes::mutualGuardGraphFunction(F, p, rng);
                      });
    sweepFunctionPass("PointerLaundering",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::PointerLaunderParams p;
                          p.pointer_probability = 100;
                          p.integer_probability = 100;
                          morok::passes::pointerLaunderFunction(F, p, rng);
                      });
}

// ---------------------------------------------------------------------------
// 3. Stack, call, module, VM, string & anti-analysis passes
// ---------------------------------------------------------------------------

TEST_CASE("torture passes: stack call module VM and anti-analysis") {
    sweepFunctionPass("StackCoalescing",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::StackCoalesceParams p;
                          p.probability = 100;
                          p.opaque_offsets = true;
                          morok::passes::stackCoalesceFunction(F, p, rng);
                      });
    sweepFunctionPass("StackDeltaGames",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::StackDeltaParams p;
                          p.probability = 100;
                          morok::passes::stackDeltaGamesFunction(F, p, rng);
                      });
    sweepFunctionPass("StackRebase",
                      [](Function &F, morok::ir::IRRandom &rng) {
                          morok::passes::StackRebaseParams p;
                          p.relocate_probability = 100;
                          p.nonentry_shuffle = true;
                          morok::passes::stackRebaseFunction(F, p, rng);
                      });
    sweepModulePass("FunctionWrapper",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::FuncWrapParams p;
                        p.probability = 100;
                        morok::passes::functionWrapModule(M, p, rng);
                    });
    sweepModulePass("FunctionFission",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::FunctionFissionParams p;
                        p.probability = 100;
                        morok::passes::functionFissionModule(M, p, rng);
                    });
    sweepModulePass("FunctionCallObfuscate",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::FcoParams p;
                        p.probability = 100;
                        morok::passes::functionCallObfuscateModule(M, p, rng);
                    });
    sweepModulePass("CallerKeyedDispatch",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::CallerKeyedDispatchParams p;
                        p.probability = 100;
                        morok::passes::callerKeyedDispatchModule(M, p, rng);
                    });
    sweepModulePass("ReturnlessDispatch",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::ReturnlessParams p;
                        p.probability = 100;
                        morok::passes::returnlessDispatchModule(M, p, rng);
                    });
    sweepModulePass("AdversarialFunctionMerging",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::AdversarialMergeParams p;
                        p.probability = 100;
                        morok::passes::adversarialFunctionMergingModule(M, p, rng);
                    });
    sweepModulePass("AdversarialSelfTuning",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::AdversarialTuningParams p;
                        p.max_candidates = 2;
                        morok::passes::adversarialSelfTuneModule(M, p, rng);
                    });
    sweepModulePass("PerBuildPolymorphism",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::PerBuildPolymorphismParams p;
                        p.anchor_probability = 100;
                        morok::passes::perBuildPolymorphismModule(M, p, rng);
                    });
    sweepModulePass("Mirage",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::MirageParams p;
                        p.sensitive_only = false;
                        morok::passes::mirageModule(M, p, rng);
                    });
    sweepModulePass("Virtualization",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::VirtualizationParams p;
                        p.probability = 100;
                        p.max_functions = 8;
                        morok::passes::virtualizeModule(M, p, rng);
                    });
    sweepModulePass("StringEncryption",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::StrEncParams p;
                        p.probability = 100;
                        morok::passes::stringEncryptModule(M, p, rng);
                    });
    sweepModulePass("DecoyStrings",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::decoyStringsModule(M, rng);
                    });
    sweepModulePass("SealedBlob",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::SealedBlobParams p;
                        p.enabled = true;
                        morok::passes::sealedBlobModule(M, p, rng);
                    });
    sweepModulePass("VTableIntegrity",
                    [](Module &M, morok::ir::IRRandom &) {
                        morok::passes::vtableIntegrityModule(M);
                    });
    sweepModulePass("NativeCodePack",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::NativeCodePackParams p;
                        p.enabled = true;
                        morok::passes::nativeCodePackModule(M, p, rng);
                    });
    sweepModulePass("Nanomites",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::NanomiteParams p;
                        p.probability = 100;
                        morok::passes::nanomitesModule(M, p, rng);
                    });
    sweepModulePass("MisleadingMetadata",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::misleadingMetadataModule(M, rng);
                    });
    sweepModulePass("AntiAnalysisSuite",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::antiDebuggingModule(M, rng);
                        morok::passes::antiHookingModule(M, rng);
                        morok::passes::timingOracleModule(M, rng);
                        morok::passes::trapOracleModule(M, rng);
                        morok::passes::bindLeafHelpersToSeal(M, rng);
                    });
    sweepModulePass("ExternalAndEnvKdf",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::ExternalSecretBindingParams ep;
                        ep.enabled = true;
                        morok::passes::externalSecretBindingModule(M, ep, rng);
                        morok::passes::EnvBindingKdfParams kp;
                        kp.enabled = true;
                        morok::passes::envBindingKdfModule(M, kp, rng);
                        morok::passes::TracerAttestationParams tp;
                        morok::passes::tracerAttestationModule(M, tp, rng);
                    });
    sweepModulePass("CpsTailChain",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::CpsTailChainParams p;
                        p.probability = 100;
                        morok::passes::cpsTailChainModule(M, p, rng);
                    });
    sweepModulePass("ChameleonAbi",
                    [](Module &M, morok::ir::IRRandom &rng) {
                        morok::passes::ChameleonAbiParams p;
                        p.probability = 100;
                        morok::passes::chameleonAbiModule(M, p, rng);
                    });
}
