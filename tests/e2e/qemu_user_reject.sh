#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# End-to-end qemu-user anti-emulation and memfd-escape regression test.
#
# Verifies on Linux x86_64 that:
#   1. Clean native runs succeed and match the unobfuscated reference output.
#   2. anti_hooking standalone catches qemu-x86_64 (including a renamed binary
#      and -0 argv0 spoofing) via TCG CPUID + thread comm + corroborated Tier-7
#      enforcement and kAntiHookChannel seal consumers.
#   3. anti_debugging standalone does NOT escape qemu-x86_64 via memfd execveat
#      on a same-arch host, so emulation stays inside QEMU and fails closed.
#   4. Combined anti_hooking + anti_debugging + tracer_attestation rejects
#      qemu-x86_64 while passing cleanly natively.
#
# Usage: qemu_user_reject.sh <clang> <plugin> <sdk> <source> [seed]
set -euo pipefail

CLANG="$1"; PLUGIN="$2"; SDK="$3"; SRC="$4"; SEED="${5:-4242}"

QEMU="$(command -v qemu-x86_64 || true)"
if [ -z "$QEMU" ]; then
  echo "SKIP qemu-x86_64 not installed"
  exit 77
fi

SYSROOT=()
[ -n "$SDK" ] && SYSROOT=(-isysroot "$SDK")

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

"$CLANG" "${SYSROOT[@]}" -O2 "$SRC" -o "$TMP/ref"
REF="$("$TMP/ref")"

# Copy qemu-x86_64 under an innocuous name so PR_GET_NAME is not "qemu-*"
cp "$QEMU" "$TMP/runner"
chmod +x "$TMP/runner"

cat >"$TMP/antihook.toml" <<'EOF'
[passes.platform_runtime]
enabled = true

[passes.anti_hooking]
enabled = true

[passes.string_encryption]
enabled = true
probability = 100

[passes.virtualization]
enabled = true
probability = 100
max_functions = 8
max_instructions = 512
max_registers = 128
EOF

cat >"$TMP/antidbg.toml" <<'EOF'
[passes.platform_runtime]
enabled = true

[passes.anti_debugging]
enabled = true

[passes.string_encryption]
enabled = true
probability = 100

[passes.virtualization]
enabled = true
probability = 100
max_functions = 8
max_instructions = 512
max_registers = 128
EOF

cat >"$TMP/combined.toml" <<'EOF'
[passes.platform_runtime]
enabled = true

[passes.anti_hooking]
enabled = true

[passes.anti_debugging]
enabled = true

[passes.tracer_attestation]
enabled = true
mode = "linux_ptrace"
shares = 4
renewal = "startup"
bind_to_runtime_seal = true

[passes.string_encryption]
enabled = true
probability = 100

[passes.virtualization]
enabled = true
probability = 100
max_functions = 8
max_instructions = 512
max_registers = 128
EOF

check_case() {
  local name="$1"
  local cfg="$2"
  local bin="$TMP/$name"

  env MOROK_ENABLE=1 MOROK_SEED="$SEED" MOROK_CONFIG="$cfg" \
      "$CLANG" "${SYSROOT[@]}" -O2 -fpass-plugin="$PLUGIN" "$SRC" -o "$bin"

  local native_out
  native_out="$("$bin")"
  if [ "$native_out" != "$REF" ]; then
    echo "FAIL [$name] clean native output mismatched reference" >&2
    exit 1
  fi

  local emu_rc emu_out
  set +e
  emu_out="$(timeout 10 "$QEMU" "$bin" 2>/dev/null | tr -d '\0')"
  emu_rc=$?
  set -e
  if [ "$emu_rc" -eq 0 ] && [ "$emu_out" = "$REF" ]; then
    echo "FAIL [$name] qemu-x86_64 produced clean reference output (rc=0)" >&2
    exit 1
  fi

  local renamed_rc renamed_out
  set +e
  renamed_out="$(timeout 10 "$TMP/runner" -cpu max -0 notqemu "$bin" 2>/dev/null | tr -d '\0')"
  renamed_rc=$?
  set -e
  if [ "$renamed_rc" -eq 0 ] && [ "$renamed_out" = "$REF" ]; then
    echo "FAIL [$name] renamed qemu-x86_64 produced clean reference output (rc=0)" >&2
    exit 1
  fi

  echo "OK   [$name] native matched; qemu-x86_64 rejected (rc=$emu_rc, renamed_rc=$renamed_rc)"
}

check_case antihook "$TMP/antihook.toml"
check_case antidbg "$TMP/antidbg.toml"
check_case combined "$TMP/combined.toml"
exit 0
