// SPDX-License-Identifier: MIT
//
// Morok — modular LLVM IR obfuscator.
//
// morok/passes/DecoyStrings.cpp
//
// Sprinkle decoy logging calls across the module.  Each call looks like a
// legitimate diagnostics/instrumentation function writing a log line — firmware
// init output, hardware calibration data, build metadata, distribution notices.
// A reverse engineer tracing the call graph finds plausible-looking logging
// infrastructure and wastes time cross-referencing document numbers that don't
// exist.

#include "morok/passes/DecoyStrings.hpp"

#include "morok/ir/InstUtil.hpp"
#include "morok/ir/PolyPrimitives.hpp"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Type.h"
#include "llvm/Support/ModRef.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace llvm;

namespace morok::passes {

namespace {

constexpr std::size_t kNumDecoys = 6;

// Procedural multi-domain decoy templates.  Placeholders (`__TARGET_TRIPLE__`,
// `__VER__`, `__REV__`, `__PORT__`, `__NODE__`, `__TAG__`) are filled per build
// from `IRRandom` so no fixed vendor/tool signature repeats across binaries.
constexpr std::array<std::string_view, kNumDecoys> kDecoyStrings = {
    // clang-format off

    // Theme 0: TLS / mTLS service-mesh proxy diagnostics.
    "EDGE-INIT: envoy-mesh-shim v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  listener: 0.0.0.0:__PORT__ (tls1.3, ALPN h2/http1.1, mTLS enforced)\n"
    "  upstream: cluster-__NODE__ (%d endpoints, circuit-breaker %d/%d, outlier %.1f%%)\n"
    "  cert-rotator: spiffe://mesh.internal/ns/prod/sa/%s (ttl %ds, tag __TAG__)\n"
    "  cipher-suite: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, X25519\n"
    "  healthcheck: /readyz interval=%dms timeout=%dms healthy=%d/%d\n"
    "  rate-limit: token-bucket %d rps burst=%d policy=%s\n"
    "  session-ticket: key-id __TAG__ rotated, %d active sessions\n"
    "  drain-state: nominal (worker pool %d threads, epoll/kqueue ring=%d)\n",

    // Theme 1: Distributed storage / WAL compaction engine.
    "WAL-ENG: kvstore-wal v__VER__ (__TARGET_TRIPLE__, build __REV__)\n"
    "  segment: /var/lib/kvstore/wal/__TAG__-%06d.log (sync=fdatasync, crc32c)\n"
    "  compaction: L%d->L%d (%d tables, %dMiB input, ratio %.2fx, node=__NODE__)\n"
    "  memtable: %dKiB/%dKiB immutable=%d write-stall=%s\n"
    "  manifest: CURRENT seq=%llu epoch=%u quorum=%d/%d port=__PORT__\n"
    "  bloom-filter: 10 bits/key, fp-rate %.4f, cache-hit %.1f%%\n"
    "  snapshot: export id=__TAG__ verified (%d SSTs, %d checksums ok)\n"
    "  recovery: replayed %d records in %dms (0 torn writes)\n"
    "  status: READY — replication lag %dms, disk-headroom %.1f%%\n",

    // Theme 2: Graphics / compute shader pipeline cache.
    "GFX-PIPE: render-cache v__VER__ (__TARGET_TRIPLE__, commit __REV__)\n"
    "  adapter: device-__NODE__ (compute queues=%d, transfer queues=%d, vram=%dMiB)\n"
    "  pso-cache: /var/cache/gfx/__TAG__.bin (%d pipelines, %d spirv modules)\n"
    "  shader-compile: %s stage=%s opt-level=%d (register pressure=%d, spill=%d)\n"
    "  descriptor-heap: %d/%d samplers, %d/%d storage buffers\n"
    "  frame-graph: %d passes, %d barriers, transient pool %dMiB\n"
    "  swapchain: %dx%d format=BGRA8_UNORM present=FIFO vsync=%d\n"
    "  telemetry: gpu-time %.2fms cpu-submit %.2fms port=__PORT__\n"
    "  validation: layer disabled in release build (tag __TAG__)\n",

    // Theme 3: OTLP telemetry & metrics collector.
    "OTLP-COL: metric-agent v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  exporter: grpc://collector-__NODE__.internal:__PORT__ (gzip, batch=%d)\n"
    "  pipelines: traces=%s metrics=%s logs=%s (sampling=%.2f%%)\n"
    "  ring-buffer: %d/%d spans queued, dropped=%d, flush=%dms\n"
    "  cardinality: %d active series, limit=%d, tag=__TAG__\n"
    "  scrape-target: %s status=%d latency=%.1fms\n"
    "  resource-attrs: service.name=%s host.arch=__TARGET_TRIPLE__\n"
    "  backpressure: watermark %.0f%% retry-backoff %dms\n"
    "  health: collector nominal (uptime %ds, rss %dMiB)\n",

    // Theme 4: KMS / envelope encryption & key-rotation daemon.
    "KMS-DAEMON: keyvault-client v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  endpoint: hsm-__NODE__.vault.local:__PORT__ (mTLS, pin=__TAG__)\n"
    "  kek-version: key/%s/v%d (AES-256-GCM, wrapping HKDF-SHA384)\n"
    "  dek-cache: %d entries, ttl=%ds, zeroize-on-evict=enabled\n"
    "  attestation: nonce=%s quote-status=OK policy-rev=%d\n"
    "  audit-sink: /var/log/kms/audit-__TAG__.jsonl (seq=%llu)\n"
    "  crypto-selftest: AES-256-GCM, SHA-384, ECDSA-P384, X25519 — PASS\n"
    "  rotation-window: next=%ds grace=%ds quorum=%d/%d\n"
    "  status: SEALED-OK — zero failed unwraps in current epoch\n",

    // Theme 5: Hardware-in-the-loop calibration & simulation harness.
    "SIM-CAL: env-harness v__VER__ (__TARGET_TRIPLE__, rev __REV__)\n"
    "  fixture: rack-__NODE__ slot=%d (port __PORT__, tag __TAG__)\n"
    "  sensor-bus: baro=%.2fPa imu-drift=%.3fdeg/hr temp=%.1fC\n"
    "  state-machine: %d states, %d transitions, coverage=%.1f%%\n"
    "  montecarlo: %d runs, seed=0x%X, margin=%.2f%% (3-sigma)\n"
    "  cal-table: /opt/harness/cal/__TAG__.db (%d entries, sha256 ok)\n"
    "  actuator-check: %d channels within %d%% nominal tolerance\n"
    "  cross-check: reference solver deviation <%.2f%% on %d vectors\n"
    "  summary: PASS — calibration certificate __TAG__ archived\n",

    // clang-format on
};

std::string hex32(std::uint32_t v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(8, '0');
    for (int i = 7; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = kHex[v & 0xFu];
        v >>= 4;
    }
    return out;
}

void replaceAll(std::string &text, std::string_view from,
                std::string_view to) {
    std::size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        text.replace(pos, from.size(), to);
        pos += to.size();
    }
}

// Logging function names — each looks like a plausible diagnostics subsystem.
constexpr std::array<std::string_view, 5> kLogFnNames = {
    "morok.dbglog.event",  "morok.dbglog.trace",      "morok.dbglog.emit",
    "morok.dbglog.notify", "morok.dbglog.diagnostic",
};

// Create a set of bogus logging functions.  Each writes to its own volatile
// global so the optimizer cannot eliminate calls to it.  Returns the created
// functions in the same order as kLogFnNames.
std::vector<Function *>
createLogFunctions(Module &M, SmallVectorImpl<GlobalValue *> &Retained,
                   ir::IRRandom &rng) {
    auto &Ctx = M.getContext();
    auto *voidTy = Type::getVoidTy(Ctx);
    auto *i32Ty = Type::getInt32Ty(Ctx);
    auto *ptrTy = PointerType::getUnqual(Ctx);

    FunctionType *logFnTy = FunctionType::get(voidTy, {ptrTy, i32Ty}, false);

    std::vector<Function *> fns;
    fns.reserve(kLogFnNames.size());

    for (std::size_t i = 0; i < kLogFnNames.size(); ++i) {
        const std::uint64_t initSeed = rng.next() | 1ULL;
        const ir::HashStepRecipe64 step = ir::HashStepRecipe64::generate(rng);

        // Volatile state global — each function writes here, preventing
        // the optimizer from proving the call has no side effects.
        auto *i8Ty = Type::getInt8Ty(Ctx);
        auto *i64Ty = Type::getInt64Ty(Ctx);
        auto *stateTy = StructType::get(Ctx, {i64Ty, i32Ty});
        auto *state =
            new GlobalVariable(M, stateTy, false, GlobalValue::PrivateLinkage,
                               ConstantAggregateZero::get(stateTy),
                               "morok.dbglog.state." + Twine(i));
        state->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
        Retained.push_back(state);

        auto *fn = Function::Create(logFnTy, GlobalValue::InternalLinkage,
                                    kLogFnNames[i], &M);
        fn->setDoesNotThrow();
        fn->addParamAttr(
            0, Attribute::getWithCaptureInfo(Ctx, CaptureInfo::none()));
        fn->addParamAttr(0, Attribute::ReadOnly);
        Retained.push_back(fn);

        BasicBlock *entry = BasicBlock::Create(Ctx, "entry", fn);
        BasicBlock *loop = BasicBlock::Create(Ctx, "morok.dbglog.hash", fn);
        BasicBlock *body =
            BasicBlock::Create(Ctx, "morok.dbglog.hash.body", fn);
        BasicBlock *done =
            BasicBlock::Create(Ctx, "morok.dbglog.hash.done", fn);
        auto argIt = fn->arg_begin();
        Value *msgPtr = &*argIt++;
        Value *level = &*argIt;

        IRBuilder<NoFolder> B(entry);
        B.CreateBr(loop);

        B.SetInsertPoint(loop);
        PHINode *idx = B.CreatePHI(i64Ty, 2, "morok.dbglog.i");
        PHINode *acc = B.CreatePHI(i64Ty, 2, "morok.dbglog.h");
        idx->addIncoming(ConstantInt::get(i64Ty, 0), entry);
        acc->addIncoming(ConstantInt::get(i64Ty, initSeed), entry);
        Value *chPtr =
            B.CreateInBoundsGEP(i8Ty, msgPtr, {idx}, "morok.dbglog.ch.ptr");
        Value *ch = B.CreateLoad(i8Ty, chPtr, "morok.dbglog.ch");
        B.CreateCondBr(
            B.CreateICmpEQ(ch, ConstantInt::get(i8Ty, 0), "morok.dbglog.done"),
            done, body);

        B.SetInsertPoint(body);
        Value *mix =
            step.emitStep(B, acc, ch, "morok.dbglog.mix");
        Value *next =
            B.CreateAdd(idx, ConstantInt::get(i64Ty, 1), "morok.dbglog.next");
        idx->addIncoming(next, body);
        acc->addIncoming(mix, body);
        B.CreateBr(loop);

        B.SetInsertPoint(done);
        // Store the consumed message hash to the first slot (volatile).
        auto *slot0 = B.CreateStructGEP(stateTy, state, 0);
        auto *s0 = B.CreateStore(acc, slot0);
        s0->setVolatile(true);

        // Store the level to the second slot (volatile).
        auto *slot1 = B.CreateStructGEP(stateTy, state, 1);
        auto *s1 = B.CreateStore(level, slot1);
        s1->setVolatile(true);

        B.CreateRetVoid();

        fns.push_back(fn);
    }
    return fns;
}

// Split a multi-line string on '\n', skipping empty trailing lines.
std::vector<std::string_view> splitLines(std::string_view text) {
    std::vector<std::string_view> lines;
    while (!text.empty()) {
        auto pos = text.find('\n');
        if (pos == std::string_view::npos) {
            if (!text.empty())
                lines.push_back(text);
            break;
        }
        auto line = text.substr(0, pos);
        if (!line.empty())
            lines.push_back(line);
        text = text.substr(pos + 1);
    }
    return lines;
}

bool useIsolatedDecoyDispatch(const Module &M) {
    const Triple TT(M.getTargetTriple());
    return TT.getArch() == Triple::x86_64 && TT.isOSLinux();
}

} // namespace

bool decoyStringsModule(Module &M, ir::IRRandom &rng) {
    // Pick one of the decoy themes at random and instantiate per-build values.
    const std::string_view chosen = kDecoyStrings[rng.range(kNumDecoys)];
    std::string expanded(chosen);
    {
        const std::string triple = M.getTargetTriple().str();
        const std::string ver = std::to_string(1u + rng.range(5u)) + "." +
                                std::to_string(rng.range(12u)) + "." +
                                std::to_string(rng.range(20u));
        const std::string rev =
            hex32(static_cast<std::uint32_t>(rng.next())).substr(0, 7);
        const std::string port = std::to_string(4000u + rng.range(55000u));
        const std::string node = std::to_string(1u + rng.range(99u));
        const std::string tag =
            hex32(static_cast<std::uint32_t>(rng.next())).substr(0, 6);
        replaceAll(expanded, "__TARGET_TRIPLE__", triple);
        replaceAll(expanded, "__VER__", ver);
        replaceAll(expanded, "__REV__", rev);
        replaceAll(expanded, "__PORT__", port);
        replaceAll(expanded, "__NODE__", node);
        replaceAll(expanded, "__TAG__", tag);
    }

    auto lines = splitLines(expanded);
    if (lines.empty())
        return false;

    // Collect eligible functions — anything with a body that isn't a morok
    // helper (we don't want to pollute the generated infrastructure).
    std::vector<Function *> targets;
    for (Function &F : M) {
        if (F.isDeclaration())
            continue;
        if (F.getName().starts_with("morok."))
            continue;
        if (F.getEntryBlock().empty())
            continue;
        // Inserting a normal (memory-effecting) call into the entry block is
        // unsafe for several special function kinds, matching the guards every
        // other instrumenting pass applies (Nanomites, AntiAnalysis,
        // AdversarialFunctionMerging, StackDeltaGames):
        //  - Naked: has no prologue; a spliced call corrupts the stack frame.
        //  - available_externally: the body must stay ODR-identical to the
        //    external definition, so it must not be mutated.
        //  - intrinsic: not a real definition to instrument.
        //  - OptimizeNone: left untouched by convention.
        //  - memory(none)/memory(read): a call that writes memory contradicts
        //    the declared effects and miscompiles.
        if (F.hasFnAttribute(Attribute::Naked) ||
            F.hasAvailableExternallyLinkage() || F.isIntrinsic() ||
            F.hasFnAttribute(Attribute::OptimizeNone) ||
            F.doesNotAccessMemory() || F.onlyReadsMemory())
            continue;
        targets.push_back(&F);
    }
    if (targets.empty())
        return false;

    auto &Ctx = M.getContext();
    const bool isolatedDispatch = useIsolatedDecoyDispatch(M);

    // Create the bogus logging infrastructure.
    SmallVector<GlobalValue *, 64> retained;
    auto logFns = createLogFunctions(M, retained, rng);

    Function *dispatchFn = nullptr;
    IRBuilder<NoFolder> DispatchB(Ctx);
    if (isolatedDispatch) {
        auto *dispatchTy = FunctionType::get(Type::getVoidTy(Ctx), false);
        dispatchFn =
            Function::Create(dispatchTy, GlobalValue::InternalLinkage,
                             "morok.decoy.dispatch", &M);
        dispatchFn->setDoesNotThrow();
        dispatchFn->addFnAttr(Attribute::NoInline);
        retained.push_back(dispatchFn);

        BasicBlock *dispatchEntry =
            BasicBlock::Create(Ctx, "entry", dispatchFn);
        DispatchB.SetInsertPoint(dispatchEntry);
    }

    // For each line of the decoy string, create a global constant and insert
    // a call to one of the logging functions in a random target function.
    for (std::size_t i = 0; i < lines.size(); ++i) {
        std::string line(lines[i]);

        Constant *strConst =
            ConstantDataArray::getString(Ctx, line, /*AddNull=*/true);
        auto *strGV =
            new GlobalVariable(M, strConst->getType(), /*isConstant=*/true,
                               GlobalValue::PrivateLinkage, strConst,
                               "morok.decoy.str." + Twine(i));
        strGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

        // Pick a random logging function and log level.  Keep the string
        // operand inside a generated helper so later user-function transforms
        // do not rewrite the per-callsite decrypt loop into user CFGs.
        Function *logFn =
            logFns[rng.range(static_cast<std::uint32_t>(logFns.size()))];
        Value *level = ConstantInt::get(Type::getInt32Ty(Ctx), rng.range(8));

        FunctionType *siteTy = FunctionType::get(Type::getVoidTy(Ctx), false);
        Function *siteFn =
            Function::Create(siteTy, GlobalValue::InternalLinkage,
                             "morok.decoy.site." + Twine(i), &M);
        siteFn->setDoesNotThrow();
        siteFn->addFnAttr(Attribute::NoInline);
        retained.push_back(siteFn);

        BasicBlock *siteEntry = BasicBlock::Create(Ctx, "entry", siteFn);
        IRBuilder<NoFolder> SB(siteEntry);
        SB.CreateCall(logFn->getFunctionType(), logFn, {strGV, level});
        SB.CreateRetVoid();

        if (dispatchFn) {
            DispatchB.CreateCall(siteFn->getFunctionType(), siteFn, {});
        } else {
            // Pick a random target function and a random position in its entry
            // block (but always after the first instruction, so allocas stay
            // first).
            Function *target =
                targets[rng.range(static_cast<std::uint32_t>(targets.size()))];
            BasicBlock &entry = target->getEntryBlock();

            auto firstSafe = entry.begin();
            while (firstSafe != entry.end() && isa<AllocaInst>(*firstSafe))
                ++firstSafe;
            auto lastSafe = entry.getTerminator()->getIterator();
            if (auto *ret = dyn_cast<ReturnInst>(entry.getTerminator())) {
                if (ir::isMustTailReturn(*ret)) {
                    auto prev = std::prev(lastSafe);
                    if (isa<BitCastInst>(&*prev))
                        prev = std::prev(prev);
                    lastSafe = prev;
                }
            }
            std::uint32_t safeCount = 0;
            for (auto scan = firstSafe; scan != lastSafe; ++scan)
                ++safeCount;
            auto it = firstSafe;
            if (safeCount > 0) {
                std::uint32_t skip = rng.range(safeCount + 1);
                for (std::uint32_t s = 0; s < skip && it != lastSafe; ++s)
                    ++it;
            }

            IRBuilder<NoFolder> B(&*it);
            B.CreateCall(siteFn->getFunctionType(), siteFn, {});
        }
    }

    if (dispatchFn) {
        DispatchB.CreateRetVoid();
        appendToGlobalCtors(M, dispatchFn, /*Priority=*/65535);
    }

    appendToUsed(M, retained);
    appendToCompilerUsed(M, retained);
    return true;
}

PreservedAnalyses DecoyStringsPass::run(Module &M, ModuleAnalysisManager &) {
    ir::IRRandom rng(engine_);
    return decoyStringsModule(M, rng) ? PreservedAnalyses::none()
                                      : PreservedAnalyses::all();
}

} // namespace morok::passes
