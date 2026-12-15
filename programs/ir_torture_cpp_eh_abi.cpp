// SPDX-License-Identifier: MIT
//
// E2E differential torture program exercising tricky C++23 / LLVM IR constructs:
//   - Nested C++ exceptions (try/catch/rethrow) + RAII destructors invoking
//     virtual methods (vtable integrity + EH unwind/cleanup paths)
//   - [[clang::musttail]] chains
//   - thread_local variables accessed from arithmetic-heavy functions
//   - Multi-threaded concurrent invocations of obfuscated helpers (catches
//     unsynchronized global-cell or TLS races)

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

thread_local uint32_t g_tls_accum = 0x12345u;

struct BaseOp {
    virtual ~BaseOp() = default;
    virtual uint32_t apply(uint32_t x) const = 0;
};

struct XorOp final : BaseOp {
    uint32_t k;
    explicit XorOp(uint32_t key) : k(key) {}
    uint32_t apply(uint32_t x) const override {
        return (x ^ k) + (k >> 3);
    }
};

struct MulOp final : BaseOp {
    uint32_t m;
    explicit MulOp(uint32_t mul) : m(mul | 1u) {}
    uint32_t apply(uint32_t x) const override {
        return (x * m) ^ (x >> 11);
    }
};

struct UnwindGuard {
    const BaseOp &op;
    uint32_t &acc;
    UnwindGuard(const BaseOp &o, uint32_t &a) : op(o), acc(a) {}
    ~UnwindGuard() { acc = op.apply(acc ^ 0x55AAu); }
};

__attribute__((noinline)) void maybe_throw_nested(const BaseOp &op,
                                                  uint32_t &acc, int depth) {
    UnwindGuard guard(op, acc);
    if (depth <= 0)
        throw std::runtime_error("morok_eh_torture");
    try {
        maybe_throw_nested(op, acc, depth - 1);
    } catch (const std::runtime_error &) {
        acc = op.apply(acc + static_cast<uint32_t>(depth));
        if (depth == 1)
            throw;
    }
}

__attribute__((noinline)) uint32_t musttail_leaf(uint32_t a, uint32_t b) {
    return (a ^ b) + (a * 3u);
}

__attribute__((noinline)) uint32_t musttail_step(uint32_t a, uint32_t b) {
    uint32_t na = a ^ 0x13579BDFu;
    uint32_t nb = b + 0x2468ACE0u;
#if defined(__clang__) && __has_cpp_attribute(clang::musttail)
    [[clang::musttail]] return musttail_leaf(na, nb);
#else
    return musttail_leaf(na, nb);
#endif
}

__attribute__((noinline)) uint32_t tls_and_arith(uint32_t x, uint32_t y) {
    uint32_t v = (x + y) ^ 0x9E3779B9u;
    g_tls_accum = (g_tls_accum * 1664525u + 1013904223u) ^ v;
    return g_tls_accum ^ (v >> 7);
}

} // namespace

int main() {
    XorOp xop(0xCAFEBABEu);
    MulOp mop(0x27D4EB2Du);

    uint32_t eh_acc = 0x42u;
    try {
        maybe_throw_nested(xop, eh_acc, 3);
    } catch (const std::runtime_error &) {
        eh_acc = mop.apply(eh_acc);
    }

    uint32_t mt_acc = 0;
    for (uint32_t i = 0; i < 16; ++i)
        mt_acc ^= musttail_step(i * 37u, eh_acc + i);

    constexpr int kThreads = 4;
    constexpr uint32_t kIters = 250;
    std::vector<uint32_t> per_thread(kThreads, 0);
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([t, &per_thread]() {
            g_tls_accum = 0x10001u + static_cast<uint32_t>(t) * 97u;
            uint32_t acc = 0;
            for (uint32_t i = 0; i < kIters; ++i)
                acc ^= tls_and_arith(i + static_cast<uint32_t>(t), acc);
            per_thread[static_cast<size_t>(t)] = acc;
        });
    }
    for (auto &th : threads)
        th.join();

    uint64_t final_hash = 0xCBF29CE484222325ULL;
    auto fold = [&](uint32_t v) {
        final_hash ^= v;
        final_hash *= 0x100000001B3ULL;
    };
    fold(eh_acc);
    fold(mt_acc);
    for (uint32_t v : per_thread)
        fold(v);

    std::printf("torture_cpp=%016llx\n",
                static_cast<unsigned long long>(final_hash));
    return 0;
}
