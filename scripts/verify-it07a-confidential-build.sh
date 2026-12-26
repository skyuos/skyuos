#!/usr/bin/env bash
set -euo pipefail

# IT07a confidential bare-metal build gate.
# Verifies that `p0-kernel` (--features p0-kernel, NO test-console) and
# `cvm-hv` (--features tee, NO test-console) compile and pass clippy with
# `-D warnings` on `x86_64-unknown-none`, and that the resulting `p0-kernel`
# ELF contains zero `console_write` or `FixedKeyTestProvider` symbols.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
P0_RUSTFLAGS='--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg aes_backend="soft" --cfg polyval_backend="soft"'
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"

if [[ -n "${CARGO_TARGET_DIR:-}" && "${CARGO_TARGET_DIR}" != /* ]]; then
  export CARGO_TARGET_DIR="${PWD}/${CARGO_TARGET_DIR}"
fi

cd "${REPO_ROOT}"

TARGET_DIR="$(python3 - "${MANIFEST_PATH}" <<'PY'
import json
import subprocess
import sys

meta = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--manifest-path", sys.argv[1], "--no-deps", "--format-version", "1"],
        text=True,
    )
)
print(meta["target_directory"])
PY
)"

echo "==> Clippy p0-kernel (x86_64-unknown-none, --features p0-kernel, no test-console)"
RUSTFLAGS="${P0_RUSTFLAGS}" \
  cargo clippy --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p p0-frame \
    --target x86_64-unknown-none \
    --features p0-kernel \
    --bin p0-kernel \
    -- -D warnings

echo "==> Building p0-kernel ELF (x86_64-unknown-none, --features p0-kernel, no test-console)"
RUSTFLAGS="${P0_RUSTFLAGS}" \
  cargo rustc --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p p0-frame \
    --target x86_64-unknown-none \
    --features p0-kernel \
    --bin p0-kernel \
    -- \
    -C relocation-model=static \
    -C link-arg=-T"${REPO_ROOT}/crates/p0-frame/p0-kernel.ld" \
    -C link-arg=-no-pie \
    -C link-arg=--strip-debug

P0_ELF="${TARGET_DIR}/x86_64-unknown-none/debug/p0-kernel"
if [[ ! -f "${P0_ELF}" ]]; then
  echo "error: built p0-kernel ELF not found at ${P0_ELF}" >&2
  exit 1
fi

echo "==> Checking p0-kernel ELF symbols for forbidden test-only references"
if command -v nm >/dev/null 2>&1; then
  SYMS="$(nm -C "${P0_ELF}" 2>/dev/null || nm "${P0_ELF}")"
elif command -v objdump >/dev/null 2>&1; then
  SYMS="$(objdump -t -C "${P0_ELF}" 2>/dev/null || objdump -t "${P0_ELF}")"
else
  echo "error: neither nm nor objdump found for symbol inspection" >&2
  exit 1
fi

for forbidden in "console_write" "FixedKeyTestProvider"; do
  if printf '%s\n' "${SYMS}" | grep -qF "${forbidden}"; then
    echo "error: forbidden symbol '${forbidden}' found in confidential p0-kernel ELF!" >&2
    printf '%s\n' "${SYMS}" | grep -F "${forbidden}" >&2
    exit 1
  fi
done
echo "==> OK: zero console_write / FixedKeyTestProvider symbols in ${P0_ELF}"

echo "==> Clippy cvm-hv (x86_64-unknown-none, --features tee, no test-console)"
cargo clippy --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p cvm-hv \
  --target x86_64-unknown-none \
  --features tee \
  --bin cvm-hv \
  -- -D warnings

echo "==> Building cvm-hv ELF (x86_64-unknown-none, --features tee, no test-console)"
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p cvm-hv \
  --target x86_64-unknown-none \
  --features tee \
  --bin cvm-hv \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${REPO_ROOT}/crates/cvm-hv/linker.ld" \
  -C link-arg=-no-pie

HV_ELF="${TARGET_DIR}/x86_64-unknown-none/debug/cvm-hv"
if [[ ! -f "${HV_ELF}" ]]; then
  echo "error: built cvm-hv ELF not found at ${HV_ELF}" >&2
  exit 1
fi

echo "IT07a confidential bare-metal build gate passed."
