#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
EXPECTED_MARKER="IT02_FIRST_BOOT_MARKER"
EXPECTED_EXIT_LINE="exited with status 42"
EXPECTED_BANNER="cvm-hv: IT02 first boot ok"
EXPECTED_EXIT=33 # (EXIT_SUCCESS (0x10) << 1) | 1

# Fixed public test-only DEK matching snapfs-tools::fixture::IT02_FIXTURE_DEK.
IT02_DEK_HEX="495430325f464958545552455f44454b9173553719fbddbf20426486a8caec0e"

PROFILE="debug"
CARGO_PROFILE_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      CARGO_PROFILE_ARGS=(--release)
      shift
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      echo "usage: $0 [--release]" >&2
      exit 2
      ;;
  esac
done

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

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# 1. Build reusable encrypted FS28 SnapFS root fixture (IO07 VolumeCrypto<FixedKeyTestProvider>).
echo "==> Building IT02 encrypted FS28 SnapFS fixture"
cargo run --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p snapfs-tools \
  --features fixture \
  --bin it02-fixture \
  -- "${WORK_DIR}/it02-root.img" --force

# 2. Build bare-metal Partition 0 kernel (`p0-kernel`) using software crypto backends
#    for `x86_64-unknown-none` (no SSE/AVX assumed).
echo "==> Building p0-kernel (${PROFILE}, x86_64-unknown-none)"
RUSTFLAGS='--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg aes_backend="soft" --cfg polyval_backend="soft"' \
  cargo rustc --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p p0-frame \
    --target x86_64-unknown-none \
    --features p0-kernel,test-console \
    --bin p0-kernel \
    "${CARGO_PROFILE_ARGS[@]}" \
    -- \
    -C relocation-model=static \
    -C link-arg=-T"${REPO_ROOT}/crates/p0-frame/p0-kernel.ld" \
    -C link-arg=-no-pie \
    -C link-arg=--strip-debug

# 3. Build bare-metal agent kernel (`agent-kernel`).
echo "==> Building agent-kernel (${PROFILE}, x86_64-unknown-none)"
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p ostd-hv \
  --target x86_64-unknown-none \
  --features agent-kernel \
  --bin agent-kernel \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${REPO_ROOT}/crates/ostd-hv/agent-kernel.ld" \
  -C link-arg=-no-pie \
  -C link-arg=--strip-debug

export IT02_P0_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/p0-kernel"
export IT02_AGENT_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/agent-kernel"
export IT02_DEK_HEX

for f in "${IT02_P0_ELF}" "${IT02_AGENT_ELF}"; do
  if [[ ! -f "${f}" ]]; then
    echo "error: expected ELF not found at ${f}" >&2
    exit 1
  fi
done

# 4. Build `cvm-hv` with `it02-first-boot`.
echo "==> Building cvm-hv with it02-first-boot (${PROFILE}, x86_64-unknown-none)"
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p cvm-hv \
  --target x86_64-unknown-none \
  --features it02-first-boot \
  --bin cvm-hv \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${REPO_ROOT}/crates/cvm-hv/linker.ld" \
  -C link-arg=-no-pie

KERNEL_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/cvm-hv"
if [[ ! -f "${KERNEL_ELF}" ]]; then
  echo "error: built kernel ELF not found at ${KERNEL_ELF}" >&2
  exit 1
fi

# 5. Select KVM when /dev/kvm is accessible, otherwise auto-fallback to TCG.
ACCEL_ARGS=(-accel tcg)
CPU_ARG=(-cpu max,vendor=GenuineIntel)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-accel kvm)
  CPU_ARG=(-cpu host,topoext=on)
  echo "==> Running QEMU with KVM acceleration"
else
  echo "==> /dev/kvm unavailable; falling back to TCG"
fi

OUT_FILE="${WORK_DIR}/qemu-com1.log"
set +e
timeout 60 qemu-system-x86_64 \
  -machine q35 \
  "${CPU_ARG[@]}" \
  "${ACCEL_ARGS[@]}" \
  -smp "${QEMU_CORES:-2},sockets=1,cores=${QEMU_CORES:-2},threads=1" \
  -m 256M \
  -nographic \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -drive "file=${WORK_DIR}/it02-root.img,format=raw,if=none,id=hd0" \
  -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
  -kernel "${KERNEL_ELF}" \
  < /dev/null > "${OUT_FILE}" 2>&1
QEMU_EXIT=$?
set -e

echo "--- QEMU COM1 output (exit=${QEMU_EXIT}) ---"
cat "${OUT_FILE}"
echo "--- end QEMU COM1 output ---"

if [[ "${QEMU_EXIT}" -eq 124 ]]; then
  echo "error: QEMU timed out after 60s" >&2
  exit 1
fi

if [[ "${QEMU_EXIT}" -ne "${EXPECTED_EXIT}" ]]; then
  echo "error: expected QEMU exit code ${EXPECTED_EXIT}, got ${QEMU_EXIT}" >&2
  exit 1
fi

if ! tr -d '\r' < "${OUT_FILE}" | grep -qE 'exited with status 42$'; then
  echo "error: COM1 output missing anchored exit status line: ${EXPECTED_EXIT_LINE}" >&2
  exit 1
fi
CORES_BANNER="cvm-hv: IT02 Partition 0 on core 0, agent on core 1"
if [[ "${QEMU_CORES:-2}" -eq 1 ]]; then
  CORES_BANNER="cvm-hv: IT02 Partition 0 and agent on core 0"
elif [[ "${QEMU_CORES:-2}" -gt 2 ]]; then
  # An agent has at most 4 vCPUs.
  LAST_CORE=$((QEMU_CORES > 5 ? 4 : QEMU_CORES - 1))
  CORES_BANNER="cvm-hv: IT02 Partition 0 on core 0, agent on cores 1 to ${LAST_CORE}"
fi
for needle in "${EXPECTED_MARKER}" "${EXPECTED_BANNER}" "${CORES_BANNER}" "p0-kernel: checkpoint pinned"; do
  if ! grep -qF "${needle}" "${OUT_FILE}"; then
    echo "error: COM1 output missing expected text: ${needle}" >&2
    exit 1
  fi
done

echo "IT02-first-boot passed (${PROFILE}, exit=${QEMU_EXIT})."
