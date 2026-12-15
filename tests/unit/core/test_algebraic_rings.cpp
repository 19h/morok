// SPDX-License-Identifier: MIT
//
// Exhaustive unit tests for morok::core::permpoly (Rivest permutation
// polynomials, Hensel-lifted inverses, conjugated loop steps, PAP codecs) and
// morok::core::matring (GL_2(Z/2^wZ) matrix-ring conjugation).

#include "morok/core/MatrixRing.hpp"
#include "morok/core/PermPoly.hpp"
#include "morok/core/Xoshiro256.hpp"

#include <doctest.h>

#include <cstdint>

using namespace morok::core;

TEST_CASE("permpoly exact bijection and Hensel inverse across i8/i16/i32/i64") {
    auto rng = Xoshiro256pp::fromSeed(0x9017001ULL);

    // Exhaustive over all 256 values of i8 for 16 random polynomials.
    for (unsigned p = 0; p < 16; ++p) {
        const auto pair = permpoly::randomPair(rng, 8);
        for (std::uint64_t x = 0; x < 256; ++x) {
            const std::uint64_t y = pair.fwd.eval(x);
            CHECK(pair.inv.eval(y) == x);
            CHECK(pair.fwd.eval(pair.inv.eval(x)) == x);
        }
    }

    // Randomized + corner values across i16, i32, i64.
    for (unsigned bits : {16u, 32u, 64u}) {
        const std::uint64_t mask = permpoly::widthMask(bits);
        for (unsigned p = 0; p < 24; ++p) {
            const auto pair = permpoly::randomPair(rng, bits);
            const std::uint64_t step = (rng() | 1u) & mask;
            const auto conjStep = permpoly::conjugatedAddStep(pair, step);
            const auto pap = permpoly::randomPap(rng, bits);

            for (unsigned t = 0; t < 200; ++t) {
                const std::uint64_t x =
                    (t == 0 ? 0ULL
                            : t == 1 ? 1ULL
                                     : t == 2 ? mask : (rng() & mask));
                const std::uint64_t y = pair.fwd.eval(x);
                CHECK(pair.inv.eval(y) == x);
                CHECK(pair.fwd.eval(pair.inv.eval(x)) == x);

                // Exact conjugated loop transition: T(P(x)) == P(x + step).
                CHECK(conjStep.eval(y) == pair.fwd.eval((x + step) & mask));

                // PAP codec bijection.
                CHECK(pap.decode(pap.encode(x)) == x);
                CHECK(pap.encode(pap.decode(x)) == x);
            }
        }
    }
}

TEST_CASE("matring GL_2(Z/2^wZ) conjugation is an exact ring automorphism") {
    auto rng = Xoshiro256pp::fromSeed(0x9017002ULL);
    for (unsigned bits : {16u, 32u, 64u}) {
        const std::uint64_t mask = permpoly::widthMask(bits);
        for (unsigned c = 0; c < 20; ++c) {
            const auto conj = matring::randomConjugator(rng, bits);
            const auto I = matring::mul(conj.A, conj.AInv, bits);
            CHECK(I == matring::Mat2{1, 0, 0, 1});

            for (unsigned t = 0; t < 100; ++t) {
                const std::uint64_t x1 = rng() & mask;
                const std::uint64_t y1 = rng() & mask;
                const std::uint64_t r1 = rng() & mask;
                const std::uint64_t x2 = rng() & mask;
                const std::uint64_t y2 = rng() & mask;
                const std::uint64_t r2 = rng() & mask;

                const matring::Mat2 M1{x1, r1, 0, y1};
                const matring::Mat2 M2{x2, r2, 0, y2};
                const matring::Mat2 U1 = conj.encode(M1);
                const matring::Mat2 U2 = conj.encode(M2);

                const auto decAdd = conj.decode(matring::add(U1, U2, bits));
                CHECK(decAdd.m00 == ((x1 + x2) & mask));
                CHECK(decAdd.m11 == ((y1 + y2) & mask));

                const auto decSub = conj.decode(matring::sub(U1, U2, bits));
                CHECK(decSub.m00 == ((x1 - x2) & mask));
                CHECK(decSub.m11 == ((y1 - y2) & mask));

                const auto decMul = conj.decode(matring::mul(U1, U2, bits));
                CHECK(decMul.m00 == ((x1 * x2) & mask));
                CHECK(decMul.m11 == ((y1 * y2) & mask));
            }
        }
    }
}
