#!/usr/bin/env bash
set -euo pipefail

# IT07a confidential bare-metal build gate.
# Verifies that `p0-kernel` (--features p0-kernel, NO test-console) and
# `cvm-hv` (--features tee, NO test-console) compile and pass clippy with
# `-D warnings` on `x86_64-unknown-none`, and that the resulting `p0-kernel`
# ELF contains zero `console_write` or `FixedKeyTestProvider` symbols.
#
# Optional mode: `--check-elf <path>` runs only the symbol-table check against
# an existing ELF (used for positive-control verification).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
P0_RUSTFLAGS='--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg aes_backend="soft" --cfg polyval_backend="soft"'
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"

SYM_FILE=""
trap 'if [[ -n "${SYM_FILE}" ]]; then rm -f "${SYM_FILE}"; fi' EXIT

check_elf_symbols() {
  local elf_path="$1"
  if [[ ! -f "${elf_path}" ]]; then
    echo "error: ELF not found at ${elf_path}" >&2
    exit 1
  fi

  SYM_FILE="$(mktemp)"
  if command -v nm >/dev/null 2>&1; then
    nm -C "${elf_path}" >"${SYM_FILE}" 2>/dev/null || nm "${elf_path}" >"${SYM_FILE}"
  elif command -v objdump >/dev/null 2>&1; then
    objdump -t -C "${elf_path}" >"${SYM_FILE}" 2>/dev/null || objdump -t "${elf_path}" >"${SYM_FILE}"
  else
    echo "error: neither nm nor objdump found for symbol inspection" >&2
    exit 1
  fi

  # Guard against stripped ELFs falsely passing negative symbol checks.
  if ! grep -qE '(^|[[:space:]])_start$' "${SYM_FILE}"; then
    echo "error: expected known symbol '_start' not found in ${elf_path} (is the ELF stripped?)" >&2
    exit 1
  fi

  local found_any=0
  local forbidden
  for forbidden in "console_write" "FixedKeyTestProvider"; do
    # Read from file directly (not piped to `grep -q` under `set -o pipefail`,
    # which can hide matches via SIGPIPE on the upstream writer).
    if grep -qF -- "${forbidden}" "${SYM_FILE}"; then
      echo "error: forbidden symbol '${forbidden}' found in ${elf_path}!" >&2
      grep -F -- "${forbidden}" "${SYM_FILE}" >&2 || true
      found_any=1
    fi
  done

  if [[ "${found_any}" -ne 0 ]]; then
    exit 1
  fi
  echo "==> OK: zero console_write / FixedKeyTestProvider symbols in ${elf_path}"
}

if [[ "${1:-}" == "--check-elf" ]]; then
  if [[ -z "${2:-}" || $# -ne 2 ]]; then
    echo "usage: $0 [--check-elf <elf-path>]" >&2
    exit 2
  fi
  check_elf_symbols "$2"
  exit 0
elif [[ $# -ne 0 ]]; then
  echo "usage: $0 [--check-elf <elf-path>]" >&2
  exit 2
fi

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
echo "==> Checking p0-kernel ELF symbols for forbidden test-only references"
check_elf_symbols "${P0_ELF}"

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
