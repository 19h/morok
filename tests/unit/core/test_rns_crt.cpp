// SPDX-License-Identifier: MIT
//
// Exhaustive unit tests for morok::core::rns (Barrett reduction, Garner CRT,
// affine blinding, and exact wrapping add/sub/mul across i8/i16/i32).

#include "morok/core/RnsCrt.hpp"
#include "morok/core/Xoshiro256.hpp"

#include <doctest.h>

#include <array>
#include <cstdint>

using namespace morok::core;

TEST_CASE("rns::barrettMod matches exact remainder across primes and bounds") {
    for (std::uint32_t m : rns::kSmallPrimes) {
        const std::uint64_t mu = rns::barrettMu(m);
        for (std::uint64_t u : {std::uint64_t{0}, std::uint64_t{1},
                                std::uint64_t{m - 1}, std::uint64_t{m},
                                std::uint64_t{m + 1}, std::uint64_t{0xFFFFFFFF},
                                std::uint64_t{(1ULL << 34) - 1ULL}}) {
            CHECK(rns::barrettMod(u, m, mu) == u % m);
        }
    }
    for (std::uint32_t m : rns::kMediumPrimes) {
        const std::uint64_t mu = rns::barrettMu(m);
        for (std::uint64_t u : {std::uint64_t{0}, std::uint64_t{1},
                                std::uint64_t{m - 1}, std::uint64_t{m},
                                std::uint64_t{m + 1},
                                std::uint64_t{m} * m - std::uint64_t{1},
                                std::uint64_t{3} * m * m - std::uint64_t{1},
                                std::uint64_t{0xFFFFFFFF},
                                std::uint64_t{(1ULL << 35) - 1ULL}}) {
            CHECK(rns::barrettMod(u, m, mu) == u % m);
        }
    }
}

TEST_CASE("rns exact i8 and i16 add/sub/mul across random small-prime bases") {
    auto rng = Xoshiro256pp::fromSeed(0xC870001ULL);
    for (unsigned b = 0; b < 24; ++b) {
        const rns::Basis B = rns::randomBasis(rng, /*mediumPrimes=*/false, true);
        for (unsigned t = 0; t < 200; ++t) {
            const std::uint16_t a16 = static_cast<std::uint16_t>(rng());
            const std::uint16_t b16 = static_cast<std::uint16_t>(rng());
            const auto ra = rns::unblind(rns::blind(rns::lift(a16, B), B), B);
            const auto rb = rns::unblind(rns::blind(rns::lift(b16, B), B), B);

            CHECK(static_cast<std::uint16_t>(
                      rns::reconstruct(rns::add(ra, rb, B), B)) ==
                  static_cast<std::uint16_t>(a16 + b16));
            CHECK(static_cast<std::uint16_t>(
                      rns::reconstruct(rns::subWrapping(ra, rb, 16, B), B)) ==
                  static_cast<std::uint16_t>(a16 - b16));
            CHECK(static_cast<std::uint16_t>(
                      rns::reconstruct(rns::mul(ra, rb, B), B)) ==
                  static_cast<std::uint16_t>(a16 * b16));

            const std::uint8_t a8 = static_cast<std::uint8_t>(a16);
            const std::uint8_t b8 = static_cast<std::uint8_t>(b16);
            const auto r8a = rns::lift(a8, B);
            const auto r8b = rns::lift(b8, B);
            CHECK(static_cast<std::uint8_t>(
                      rns::reconstruct(rns::subWrapping(r8a, r8b, 8, B), B)) ==
                  static_cast<std::uint8_t>(a8 - b8));
        }
    }
}

TEST_CASE("rns exact i32 add/sub/mul including extremes across medium-prime bases") {
    auto rng = Xoshiro256pp::fromSeed(0xC870002ULL);
    const std::array<std::uint32_t, 8> corners = {
        0u,          1u,          2u,          0x7FFFFFFFu,
        0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xDEADBEEFu,
    };

    for (unsigned b = 0; b < 32; ++b) {
        const rns::Basis B = rns::randomBasis(rng, /*mediumPrimes=*/true, true);
        for (std::uint32_t x : corners) {
            for (std::uint32_t y : corners) {
                const auto rx = rns::unblind(rns::blind(rns::lift(x, B), B), B);
                const auto ry = rns::unblind(rns::blind(rns::lift(y, B), B), B);
                CHECK(static_cast<std::uint32_t>(
                          rns::reconstruct(rns::add(rx, ry, B), B)) ==
                      static_cast<std::uint32_t>(x + y));
                CHECK(static_cast<std::uint32_t>(rns::reconstruct(
                          rns::subWrapping(rx, ry, 32, B), B)) ==
                      static_cast<std::uint32_t>(x - y));
                CHECK(static_cast<std::uint32_t>(
                          rns::reconstruct(rns::mul(rx, ry, B), B)) ==
                      static_cast<std::uint32_t>(x * y));
            }
        }
        for (unsigned t = 0; t < 300; ++t) {
            const std::uint32_t x = static_cast<std::uint32_t>(rng());
            const std::uint32_t y = static_cast<std::uint32_t>(rng());
            const auto rx = rns::lift(x, B);
            const auto ry = rns::lift(y, B);
            CHECK(static_cast<std::uint32_t>(
                      rns::reconstruct(rns::mul(rx, ry, B), B)) ==
                  static_cast<std::uint32_t>(x * y));
        }
    }
}
