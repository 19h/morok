#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Regression: cross_build.sh must derive default CLANG/CLANGXX from
# BUILD_DIR/CMakeCache.txt so it loads the Morok plugin with the matching LLVM
# ABI instead of failing against a stale system clang-23, while still honoring
# explicit env/CLI overrides and falling back when no cache exists.
set -euo pipefail

script="${1:?usage: cross_build_compiler_defaults.sh <path-to-cross_build.sh>}"

fail() { echo "FAIL: $*"; exit 1; }

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
workdir_phys="$(cd -P "$workdir" && pwd)"

extract_field() {
  printf '%s\n' "$1" | awk -F= -v k="$2" '$1 == k { print substr($0, length(k) + 2) }'
}

# 1. Prefer LLVM_DIR's bin/clang and bin/clang++ even when CMAKE_C_COMPILER is gcc.
llvm_prefix="$workdir/llvm-trunk"
mkdir -p "$llvm_prefix/bin" "$llvm_prefix/lib/cmake/llvm" "$workdir/build-llvm"
printf '#!/bin/sh\n' >"$llvm_prefix/bin/clang"
printf '#!/bin/sh\n' >"$llvm_prefix/bin/clang++"
chmod +x "$llvm_prefix/bin/clang" "$llvm_prefix/bin/clang++"
cat >"$workdir/build-llvm/CMakeCache.txt" <<EOF
CMAKE_C_COMPILER:FILEPATH=/usr/bin/gcc
CMAKE_CXX_COMPILER:FILEPATH=/usr/bin/g++
LLVM_DIR:UNINITIALIZED=$llvm_prefix/lib/cmake/llvm
EOF

got="$(BUILD_DIR="$workdir/build-llvm" CLANG="" CLANGXX="" "$script" --emit-platform-defaults)"
got_c="$(extract_field "$got" clang)"
got_cxx="$(extract_field "$got" clangxx)"
[ "$got_c" = "$workdir_phys/llvm-trunk/bin/clang" ] ||
  fail "LLVM_DIR clang mismatch: got '$got_c'"
[ "$got_cxx" = "$workdir_phys/llvm-trunk/bin/clang++" ] ||
  fail "LLVM_DIR clang++ mismatch: got '$got_cxx'"

# 2. Explicit env and CLI overrides must win over CMakeCache.txt.
got="$(BUILD_DIR="$workdir/build-llvm" CLANG=/env/clang CLANGXX=/env/clang++ "$script" --emit-platform-defaults)"
[ "$(extract_field "$got" clang)" = "/env/clang" ] ||
  fail "CLANG env override was ignored"
[ "$(extract_field "$got" clangxx)" = "/env/clang++" ] ||
  fail "CLANGXX env override was ignored"

got="$(BUILD_DIR="$workdir/build-llvm" CLANG=/env/clang CLANGXX=/env/clang++ "$script" \
  --clang /cli/clang --clangxx /cli/clang++ --emit-platform-defaults)"
[ "$(extract_field "$got" clang)" = "/cli/clang" ] ||
  fail "--clang CLI override was ignored"
[ "$(extract_field "$got" clangxx)" = "/cli/clang++" ] ||
  fail "--clangxx CLI override was ignored"

# 3. Fall back to CMAKE_C_COMPILER/CMAKE_CXX_COMPILER when LLVM_DIR has no bin/clang.
mkdir -p "$workdir/custom-cc/bin" "$workdir/empty-llvm/lib/cmake/llvm" "$workdir/build-cc"
printf '#!/bin/sh\n' >"$workdir/custom-cc/bin/clang-24"
printf '#!/bin/sh\n' >"$workdir/custom-cc/bin/clang++-24"
chmod +x "$workdir/custom-cc/bin/clang-24" "$workdir/custom-cc/bin/clang++-24"
cat >"$workdir/build-cc/CMakeCache.txt" <<EOF
CMAKE_C_COMPILER:STRING=$workdir/custom-cc/bin/clang-24
CMAKE_CXX_COMPILER:STRING=$workdir/custom-cc/bin/clang++-24
LLVM_DIR:PATH=$workdir/empty-llvm/lib/cmake/llvm
EOF

got="$(BUILD_DIR="$workdir/build-cc" CLANG="" CLANGXX="" "$script" --emit-platform-defaults)"
[ "$(extract_field "$got" clang)" = "$workdir/custom-cc/bin/clang-24" ] ||
  fail "CMAKE_C_COMPILER fallback mismatch: got '$(extract_field "$got" clang)'"
[ "$(extract_field "$got" clangxx)" = "$workdir/custom-cc/bin/clang++-24" ] ||
  fail "CMAKE_CXX_COMPILER fallback mismatch: got '$(extract_field "$got" clangxx)'"

# 4. Ignore non-clang build compilers and fall back to clang-23/clang++ when no cache matches.
mkdir -p "$workdir/build-gcc" "$workdir/build-nocache"
cat >"$workdir/build-gcc/CMakeCache.txt" <<EOF
CMAKE_C_COMPILER:FILEPATH=/usr/bin/gcc
CMAKE_CXX_COMPILER:FILEPATH=/usr/bin/g++
LLVM_DIR:PATH=$workdir/empty-llvm/lib/cmake/llvm
EOF

got="$(BUILD_DIR="$workdir/build-gcc" CLANG="" CLANGXX="" "$script" --emit-platform-defaults)"
[ "$(extract_field "$got" clang)" = "clang-23" ] ||
  fail "non-clang cache fallback mismatch: got '$(extract_field "$got" clang)'"
[ "$(extract_field "$got" clangxx)" = "clang++" ] ||
  fail "non-clang C++ cache fallback mismatch: got '$(extract_field "$got" clangxx)'"

got="$(BUILD_DIR="$workdir/build-nocache" CLANG="" CLANGXX="" "$script" --emit-platform-defaults)"
[ "$(extract_field "$got" clang)" = "clang-23" ] ||
  fail "no-cache fallback mismatch: got '$(extract_field "$got" clang)'"
[ "$(extract_field "$got" clangxx)" = "clang++" ] ||
  fail "no-cache C++ fallback mismatch: got '$(extract_field "$got" clangxx)'"

echo "PASS: cross_build derives matching LLVM compilers from CMakeCache.txt"
