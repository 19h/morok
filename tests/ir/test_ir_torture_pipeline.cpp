// SPDX-License-Identifier: MIT
//
// Full-pipeline MorokPass torture suite: exercises presets (low/mid/high/max),
// opt-in passes (mirage, fpp, returnless_dispatch, function_fission,
// external_secret_binding, env_binding_kdf, native_code_pack), unshadowed
// flatteners, multiple target triples (Linux/macOS/Windows, 64-bit & 32-bit),
// debug-info modules, and in-process post-Morok LLVM -O2 re-verification.

#include "TortureHelpers.hpp"

#include "morok/config/Preset.hpp"
#include "morok/pipeline/Scheduler.hpp"

#include <string>

using namespace llvm;
using namespace morok::test;
using namespace morok::test::torture;

namespace {

morok::config::Config makePresetConfig(morok::config::Preset preset,
                                       std::uint64_t seed) {
    morok::config::Config cfg;
    cfg.seed = seed;
    cfg.passes = morok::config::presetConfig(preset);
    return cfg;
}

void runPipelineCase(const char *triple, const char *ir,
                     morok::config::Config cfg, const std::string &label,
                     bool runO2 = false, bool checkNoNewPoison = true) {
    LLVMContext ctx;
    auto M = parseTorture(ctx, withTarget(triple, ir), label.c_str());
    REQUIRE(M != nullptr);

    ModuleAnalysisManager AM;
    morok::pipeline::MorokPass(std::move(cfg)).run(*M, AM);

    TortureCheckOpts opts;
    opts.checkNoNewPoison = checkNoNewPoison;
    validateTortureModule(*M, label, opts);

    if (runO2)
        runPostMorokO2(*M, label + "+O2");
}

} // namespace

TEST_CASE("torture pipeline: presets low/mid/high/max across 5 primary triples") {
    constexpr const char *kTriples[] = {
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
        "arm64-apple-macosx14.0.0",
        "x86_64-apple-macosx13.0.0",
    };
    constexpr morok::config::Preset kPresets[] = {
        morok::config::Preset::Low,
        morok::config::Preset::Mid,
        morok::config::Preset::High,
        morok::config::Preset::Max,
    };
    const char *kPresetNames[] = {"low", "mid", "high", "max"};

    const auto seeds = tortureSeeds(1);
    const bool deep = seeds.size() > 1;
    for (unsigned ti = 0; ti < 5; ++ti) {
        const char *triple = kTriples[ti];
        for (unsigned pi = 0; pi < 4; ++pi) {
            // In default CI mode, run all 4 presets on Linux x86_64 and run
            // high + max on the other 4 triples; deep mode runs full 5x4.
            if (!deep && ti != 0 && pi < 2)
                continue;
            for (std::uint64_t seed : seeds) {
                auto cfg = makePresetConfig(kPresets[pi], seed);
                const std::string label =
                    std::string("preset=") + kPresetNames[pi] + "/" + triple +
                    "/seed=" + std::to_string(seed);
                const bool doO2 =
                    (pi == 3) &&
                    (StringRef(triple) == "x86_64-unknown-linux-gnu" ||
                     StringRef(triple) == "x86_64-pc-windows-msvc");
                runPipelineCase(triple, kCompositeTorture, std::move(cfg),
                                label, doO2);
            }
        }
    }
}

TEST_CASE("torture pipeline: 32-bit targets (i686 & armv7) through high/max") {
    constexpr const char *kTriples32[] = {
        "i686-unknown-linux-gnu",
        "armv7-unknown-linux-gnueabihf",
    };
    for (const char *triple : kTriples32) {
        auto cfg = makePresetConfig(morok::config::Preset::High, 0x32B17ULL);
        cfg.passes.returnless_dispatch.enabled = true;
        cfg.passes.returnless_dispatch.probability = 100;
        runPipelineCase(triple, kCompositeTorture, std::move(cfg),
                        std::string("32bit-high+returnless/") + triple,
                        /*runO2=*/true);
    }
}

TEST_CASE("torture pipeline: max + all opt-in passes and unshadowed flatteners") {
    for (std::uint64_t seed : tortureSeeds(1)) {
        // 1. max + all opt-in passes (mirage, fpp, returnless, fission, kdfs, pack).
        {
            auto cfg = makePresetConfig(morok::config::Preset::Max, seed);
            cfg.passes.mirage.enabled = true;
            cfg.passes.mirage.sensitive_only = false;
            cfg.passes.fault_paged_payload.enabled = true;
            cfg.passes.fault_paged_payload.probability = 100;
            cfg.passes.returnless_dispatch.enabled = true;
            cfg.passes.returnless_dispatch.probability = 100;
            cfg.passes.function_fission.enabled = true;
            cfg.passes.function_fission.probability = 100;
            cfg.passes.external_secret_binding.enabled = true;
            cfg.passes.env_binding_kdf.enabled = true;
            cfg.passes.native_code_pack.enabled = true;
            cfg.passes.fail_closed_on_unsealed = true;
            runPipelineCase("x86_64-unknown-linux-gnu", kCompositeTorture,
                            std::move(cfg),
                            "max+optin/linux/seed=" + std::to_string(seed),
                            /*runO2=*/true);
        }

        // 2. Unshadowed flatteners: DataEntangledFlatten, CSM(Logistic), classic Flatten.
        const char *flattenerNames[] = {"data_entangled", "csm_logistic",
                                        "classic_flatten"};
        for (unsigned mode = 0; mode < 3; ++mode) {
            auto cfg = makePresetConfig(morok::config::Preset::Mid,
                                        seed + static_cast<std::uint64_t>(mode));
            cfg.passes.non_invertible_state.enabled = false;
            cfg.passes.data_entangled_flatten.enabled = (mode == 0);
            cfg.passes.csm.enabled = (mode == 1);
            if (mode == 1)
                cfg.passes.csm.generator = morok::config::CsmGenerator::Logistic;
            cfg.passes.flatten.enabled = (mode == 2);
            runPipelineCase("x86_64-unknown-linux-gnu", kCompositeTorture,
                            std::move(cfg),
                            std::string("flattener=") + flattenerNames[mode] +
                                "/seed=" + std::to_string(seed),
                            /*runO2=*/true);
        }
    }
}

TEST_CASE("torture pipeline: EH ABI hazards odd widths and debug info through MorokPass + -O2") {
    struct Case {
        const char *name;
        const char *triple;
        const char *ir;
    };
    const Case cases[] = {
        {"odd_widths", "x86_64-unknown-linux-gnu", kOddIntWidthsAndPoison},
        {"vectors_agg", "x86_64-unknown-linux-gnu", kVectorsAndAggregates},
        {"adversarial_cfg", "x86_64-unknown-linux-gnu", kAdversarialCfgAndSwitches},
        {"itanium_eh", "x86_64-unknown-linux-gnu", kItaniumEH},
        {"windows_funclet_eh", "x86_64-pc-windows-msvc", kWindowsFuncletEH},
        {"abi_hazards", "x86_64-unknown-linux-gnu", kAbiAndCallHazards},
        {"debug_info", "x86_64-unknown-linux-gnu", kDebugInfoModule},
    };
    for (const Case &c : cases) {
        auto cfg = makePresetConfig(morok::config::Preset::Max, 0xC0FFEEULL);
        cfg.passes.adversarial_tuning.max_candidates = 1;
        cfg.passes.fault_paged_payload.enabled = true;
        cfg.passes.fault_paged_payload.probability = 100;
        cfg.passes.returnless_dispatch.enabled = true;
        cfg.passes.returnless_dispatch.probability = 100;
        cfg.passes.function_fission.enabled = true;
        cfg.passes.function_fission.probability = 100;
        runPipelineCase(c.triple, c.ir, std::move(cfg),
                        std::string("full-max-o2/") + c.name,
                        /*runO2=*/true);
    }
}
