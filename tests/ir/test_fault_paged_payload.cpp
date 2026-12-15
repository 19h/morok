// SPDX-License-Identifier: MIT
//
// Tests for FaultPagedPayload — page-local VM bytecode delivery.

#include "TestHelpers.hpp"

#include "morok/core/Xoshiro256.hpp"
#include "morok/ir/IRRandom.hpp"
#include "morok/passes/FaultPagedPayload.hpp"

#include "llvm/IR/Instructions.h"
#include "llvm/IR/Verifier.h"

using namespace llvm;
using namespace morok::test;

namespace {

const char *kVmBytecode = R"ir(
@morok.vm.bytecode = private constant [16 x i8] c"\01\02\03\04\05\06\07\08\09\0A\0B\0C\0D\0E\0F\10"

define i32 @vm_dispatch(i32 %pc) {
entry:
  %idx = zext i32 %pc to i64
  %ptr = getelementptr i8, ptr @morok.vm.bytecode, i64 %idx
  %byte = load i8, ptr %ptr
  %ext = zext i8 %byte to i32
  ret i32 %ext
}
)ir";

const char *kNoBytecode = R"ir(
define i32 @simple(i32 %x) {
entry:
  ret i32 %x
}
)ir";

morok::ir::IRRandom makeRng(std::uint64_t seed = 0xF00D) {
    static auto engine = morok::core::Xoshiro256pp::fromSeed(seed);
    return morok::ir::IRRandom(engine);
}

} // namespace

TEST_CASE("faultPagedPayloadModule processes modules with bytecode") {
    LLVMContext ctx;
    auto M = parse(ctx, kVmBytecode);

    auto rng = makeRng(0xF00D1);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 100;

    // May or may not change depending on whether VM bytecode is detected
    morok::passes::faultPagedPayloadModule(*M, p, rng);
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule skips modules without bytecode") {
    LLVMContext ctx;
    auto M = parse(ctx, kNoBytecode);

    auto rng = makeRng(0xF00D2);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 100;

    CHECK_FALSE(morok::passes::faultPagedPayloadModule(*M, p, rng));
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule skips disabled") {
    LLVMContext ctx;
    auto M = parse(ctx, kVmBytecode);

    auto rng = makeRng(0xF00D3);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = false;

    CHECK_FALSE(morok::passes::faultPagedPayloadModule(*M, p, rng));
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule respects probability=0") {
    LLVMContext ctx;
    auto M = parse(ctx, kVmBytecode);

    auto rng = makeRng(0xF00D4);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 0;

    CHECK_FALSE(morok::passes::faultPagedPayloadModule(*M, p, rng));
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule is idempotent") {
    LLVMContext ctx;
    auto M = parse(ctx, kVmBytecode);

    auto rng = makeRng(0xF00D5);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 100;

    morok::passes::faultPagedPayloadModule(*M, p, rng);
    CHECK_FALSE(verifyModule(*M));

    // Second run should not crash
    auto rng2 = makeRng(0xF00D6);
    morok::passes::faultPagedPayloadModule(*M, p, rng2);
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule handles empty modules") {
    LLVMContext ctx;
    auto M = parse(ctx, R"ir(
declare void @external()
)ir");

    auto rng = makeRng(0xF00D7);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 100;

    CHECK_FALSE(morok::passes::faultPagedPayloadModule(*M, p, rng));
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule rewrites canonicalized 1-index i8 GEP, "
          "2-index array GEP, and direct byte-0 loads") {
    LLVMContext ctx;
    auto M = parse(ctx, R"ir(
@morok.vm.bytecode.mix = private constant [16 x i8] c"\01\02\03\04\05\06\07\08\09\0A\0B\0C\0D\0E\0F\10"

define i8 @morok.vm.mix.exec(i32 %pc) {
entry:
  %idx64 = sext i32 %pc to i64
  %p1 = getelementptr inbounds i8, ptr @morok.vm.bytecode.mix, i64 %idx64
  %b1 = load volatile i8, ptr %p1, align 1
  %p2 = getelementptr inbounds [16 x i8], ptr @morok.vm.bytecode.mix, i32 0, i32 %pc
  %b2 = load volatile i8, ptr %p2, align 1
  %b0 = load volatile i8, ptr @morok.vm.bytecode.mix, align 1
  %x = xor i8 %b1, %b2
  %y = xor i8 %x, %b0
  ret i8 %y
}
)ir");

    auto rng = makeRng(0xF00D8);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 100;
    p.page_size = 16;

    CHECK(morok::passes::faultPagedPayloadModule(*M, p, rng));
    Function *Accessor = M->getFunction("morok.fpp.load.mix");
    REQUIRE(Accessor != nullptr);
    Function *Helper = M->getFunction("morok.vm.mix.exec");
    REQUIRE(Helper != nullptr);
    CHECK(countCallsTo(*Helper, "morok.fpp.load.mix") == 3u);
    CHECK_FALSE(verifyModule(*M));
}

TEST_CASE("faultPagedPayloadModule ignores non-byte-stride GEPs") {
    LLVMContext ctx;
    auto M = parse(ctx, R"ir(
@morok.vm.bytecode.bad = private constant [16 x i8] c"\01\02\03\04\05\06\07\08\09\0A\0B\0C\0D\0E\0F\10"

define i8 @morok.vm.bad.exec(i32 %pc) {
entry:
  %p1 = getelementptr [16 x i8], ptr @morok.vm.bytecode.bad, i32 %pc
  %b1 = load volatile i8, ptr %p1, align 1
  %p2 = getelementptr [16 x i8], ptr @morok.vm.bytecode.bad, i32 1, i32 %pc
  %b2 = load volatile i8, ptr %p2, align 1
  %x = xor i8 %b1, %b2
  ret i8 %x
}
)ir");

    auto rng = makeRng(0xF00D9);
    morok::passes::FaultPagedPayloadParams p;
    p.enabled = true;
    p.probability = 100;
    p.page_size = 16;

    CHECK_FALSE(morok::passes::faultPagedPayloadModule(*M, p, rng));
    CHECK(M->getFunction("morok.fpp.load.bad") == nullptr);
    CHECK_FALSE(verifyModule(*M));
}
