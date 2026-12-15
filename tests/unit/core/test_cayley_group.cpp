// SPDX-License-Identifier: MIT
//
// Unit tests for morok::core::cayley (GL_2(Z/2^16Z) non-Abelian group axioms,
// exact inverses, relative quotient telescoping, and non-commutativity).

#include "morok/core/CayleyGroup.hpp"
#include "morok/core/Xoshiro256.hpp"

#include <doctest.h>

#include <cstdint>

using namespace morok::core;

TEST_CASE("cayley GL_2(Z/2^16Z) satisfies group axioms and quotient telescoping") {
    auto rng = Xoshiro256pp::fromSeed(0xCA71E701ULL);
    const auto elems = cayley::sampleDistinctPacked(rng, 32);
    REQUIRE(elems.size() == 32u);

    const std::uint64_t id = cayley::pack(cayley::identity());
    unsigned nonCommutingPairs = 0;

    for (std::size_t i = 0; i < elems.size(); ++i) {
        const auto gi = cayley::unpack(elems[i]);
        CHECK(cayley::pack(cayley::mul(gi, cayley::inv(gi))) == id);
        CHECK(cayley::pack(cayley::mul(cayley::inv(gi), gi)) == id);

        for (std::size_t j = 0; j < elems.size(); ++j) {
            const std::uint64_t delta =
                cayley::quotientPacked(elems[i], elems[j]);
            CHECK(cayley::mulPacked(elems[i], delta) == elems[j]);
            if (cayley::mulPacked(elems[i], elems[j]) !=
                cayley::mulPacked(elems[j], elems[i]))
                ++nonCommutingPairs;
            // Forged arrival at wrong vertex k != i must NOT reach j.
            const std::size_t k = (i + 1) % elems.size();
            CHECK(cayley::mulPacked(elems[k], delta) != elems[j]);
        }
    }
    CHECK(nonCommutingPairs > 800u);
}
