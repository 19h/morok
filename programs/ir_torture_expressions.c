// SPDX-License-Identifier: MIT
//
// E2E differential torture program exercising tricky C11/LLVM IR expressions:
//   - _Bool & odd-width bitfields (1, 3, 7, 17, 24 bits)
//   - __int128 arithmetic, shifts, and comparisons
//   - switch with duplicate/merged case labels feeding merged values
//   - asm goto (callbr) on x86_64 / aarch64
//   - setjmp / longjmp (returns_twice)
//   - void-returning internal helpers & indirect function-pointer tables
//   - string literal escaping through uintptr_t (ptrtoint)
//   - FP-to-int8_t boundary conversions (-128.0f, 127.0f, 0.0f)
//   - C11 atomics (atomic_fetch_add / atomic_compare_exchange_strong)

#include <setjmp.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    unsigned b1 : 1;
    unsigned b3 : 3;
    unsigned b7 : 7;
    unsigned b17 : 17;
    unsigned b24 : 24;
} OddBits;

__attribute__((noinline)) static void void_helper(uint32_t x, uint32_t *out) {
    uint32_t v = (x ^ 0x9E3779B9u) + 0x7F4A7C15u;
    *out = (v << 5) | (v >> 27);
}

__attribute__((noinline)) static uint32_t odd_bitfield_mix(uint32_t seed) {
    OddBits ob;
    ob.b1 = seed & 1u;
    ob.b3 = (seed >> 1) & 7u;
    ob.b7 = (seed >> 4) & 0x7Fu;
    ob.b17 = (seed >> 7) & 0x1FFFFu;
    ob.b24 = (seed * 2654435761u) & 0xFFFFFFu;

    bool flag = ob.b1 != 0;
    bool alt = (ob.b3 & 1u) != 0;
    bool combined = (flag ^ alt) || (ob.b7 > 60u);
    uint32_t acc = (uint32_t)combined + (uint32_t)ob.b3 * 13u +
                   (uint32_t)ob.b7 * 29u + (uint32_t)ob.b17 +
                   (uint32_t)ob.b24;
    return acc ^ (flag ? 0xA5A5u : 0x5A5Au);
}

__attribute__((noinline)) static uint64_t wide_int128_mix(uint64_t a,
                                                          uint64_t b) {
#ifdef __SIZEOF_INT128__
    unsigned __int128 x = ((unsigned __int128)a << 64) | b;
    unsigned __int128 y = ((unsigned __int128)b << 64) | (a ^ 0x123456789ABCDEF0ULL);
    unsigned __int128 z = (x + y) ^ (x >> 65);
    z *= (unsigned __int128)0xFF51AFD7ED558CCDULL;
    return (uint64_t)(z ^ (z >> 64));
#else
    return (a + b) ^ (a >> 7);
#endif
}

__attribute__((noinline)) static uint32_t dup_switch_mix(uint32_t k, bool c) {
    uint32_t v = 0;
    switch (k & 7u) {
    case 0:
    case 1:
    case 2:
        v = 111u;
        break;
    case 3:
    case 4:
        v = c ? 222u : 223u;
        break;
    case 5:
        v = 333u;
        break;
    default:
        v = 111u;
        break;
    }
    return v ^ (k * 17u);
}

__attribute__((noinline)) static uint32_t asm_goto_mix(uint32_t x) {
#if (defined(__x86_64__) || defined(__aarch64__)) && !defined(_MSC_VER)
    uint32_t out = x + 3u;
    if ((x & 1u) != 0u) {
        __asm__ goto("" : : "r"(out) : : taken_lbl);
        return out + 10u;
    }
    return out + 20u;
taken_lbl:
    return out ^ 0x55AAu;
#else
    return (x + 3u) + ((x & 1u) ? 10u : 20u);
#endif
}

static jmp_buf g_jb;

__attribute__((noinline)) static void do_longjmp(int code) {
    longjmp(g_jb, code);
}

__attribute__((noinline)) static uint32_t setjmp_mix(uint32_t x) {
    volatile uint32_t acc = x;
    int rc = setjmp(g_jb);
    if (rc == 0) {
        acc += 41u;
        do_longjmp((int)((x & 7u) + 1u));
    }
    return acc + (uint32_t)rc * 19u;
}

__attribute__((noinline)) static uintptr_t escape_string_ptrtoint(void) {
    return (uintptr_t)"morok_ptrtoint_escape_payload_ok";
}

__attribute__((noinline)) static uint32_t fp_boundary_mix(void) {
    volatile float vals[5] = {-128.0f, -1.0f, 0.0f, 42.5f, 127.0f};
    uint32_t acc = 0;
    for (int i = 0; i < 5; ++i) {
        int8_t s = (int8_t)vals[i];
        acc = (acc * 31u) ^ (uint32_t)(uint8_t)s;
    }
    return acc;
}

__attribute__((noinline)) static uint32_t atomic_mix(uint32_t seed) {
    _Atomic uint32_t cell = seed;
    uint32_t prev = atomic_fetch_add_explicit(&cell, 7u, memory_order_seq_cst);
    uint32_t expected = prev + 7u;
    uint32_t desired = expected ^ 0x33CCu;
    atomic_compare_exchange_strong_explicit(
        &cell, &expected, desired, memory_order_seq_cst, memory_order_seq_cst);
    return atomic_load_explicit(&cell, memory_order_seq_cst);
}

typedef uint32_t (*OpFn)(uint32_t, bool);

int main(void) {
    uint64_t hash = 0xCBF29CE484222325ULL;
    OpFn ops[2] = {dup_switch_mix, dup_switch_mix};

    for (uint32_t i = 0; i < 16; ++i) {
        uint32_t vh = 0;
        void_helper(i * 131u + 7u, &vh);
        hash ^= vh;
        hash *= 0x100000001B3ULL;

        hash ^= odd_bitfield_mix(i * 997u + 3u);
        hash *= 0x100000001B3ULL;

        hash ^= wide_int128_mix(hash, (uint64_t)i * 0x9E3779B97F4A7C15ULL);
        hash *= 0x100000001B3ULL;

        hash ^= ops[i & 1u](i, (i & 2u) != 0u);
        hash *= 0x100000001B3ULL;

        hash ^= asm_goto_mix(i);
        hash *= 0x100000001B3ULL;
    }

    hash ^= setjmp_mix(12345u);
    hash *= 0x100000001B3ULL;

    const char *escaped = (const char *)escape_string_ptrtoint();
    for (size_t i = 0; escaped[i] != '\0'; ++i) {
        hash ^= (uint8_t)escaped[i];
        hash *= 0x100000001B3ULL;
    }

    hash ^= fp_boundary_mix();
    hash *= 0x100000001B3ULL;

    hash ^= atomic_mix((uint32_t)hash);
    hash *= 0x100000001B3ULL;

    printf("torture_c=%016llx\n", (unsigned long long)hash);
    return 0;
}
