#!/usr/bin/env bash
set -euo pipefail

# Boots guests with several vCPUs in QEMU and runs the stress test in tests/smp-stress/stress.c.
# Uses KVM if it can, and TCG otherwise.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
TARGET=x86_64-unknown-none
CC="${CC:-gcc}"
# Fixed public test-only DEK matching snapfs-tools::fixture::IT02_FIXTURE_DEK.
export IT02_DEK_HEX="495430325f464958545552455f44454b9173553719fbddbf20426486a8caec0e"

VCPUS=(1 2 4)
SECONDS_PER_CASE=1
ROUNDS=1
TIMEOUT_SECS=300

usage() {
  cat <<USAGE
usage: $0 [--vcpus "1 2 4"] [--seconds N] [--rounds N] [--timeout N]

  --vcpus    How many vCPUs the agents have, one boot for each number
  --seconds  How long each part of a case takes (default ${SECONDS_PER_CASE})
  --rounds   How often to boot each of them (default ${ROUNDS})
  --timeout  Seconds until a boot has failed (default ${TIMEOUT_SECS})
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vcpus) read -r -a VCPUS <<< "$2"; shift 2 ;;
    --seconds) SECONDS_PER_CASE="$2"; shift 2 ;;
    --rounds) ROUNDS="$2"; shift 2 ;;
    --timeout) TIMEOUT_SECS="$2"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# Release kernels, because debug kernels hold their lock for so long that little runs in parallel.
# The large guest takes no checkpoints, which the test console would keep in Partition 0's heap.
build_kernel() {
  local package="$1" features="$2" script="$3"
  echo "==> Building ${package} (${features})"
  cargo rustc --locked --release --manifest-path "${MANIFEST_PATH}" -p "${package}" \
    --target "${TARGET}" --features "${features}" --bin "$4" -- \
    -C relocation-model=static -C link-arg=-no-pie \
    -C link-arg=-T"${REPO_ROOT}/crates/${script}" "${@:5}"
}
RUSTFLAGS='--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg aes_backend="soft" --cfg polyval_backend="soft"' \
  build_kernel p0-frame p0-kernel,test-console p0-frame/p0-kernel.ld p0-kernel -C link-arg=--strip-debug
build_kernel ostd-hv agent-kernel,large-heap ostd-hv/agent-kernel.ld agent-kernel -C link-arg=--strip-debug
export IT02_P0_ELF="${TARGET_DIR}/${TARGET}/release/p0-kernel"
export IT02_AGENT_ELF="${TARGET_DIR}/${TARGET}/release/agent-kernel"
build_kernel cvm-hv lx31b-large-guest cvm-hv/linker.ld cvm-hv

echo "==> Building the stress test"
"${CC}" -O2 -static -pthread -Wall -Wextra -Werror -DCASE_SECONDS="${SECONDS_PER_CASE}" \
  -o "${WORK_DIR}/init" "${REPO_ROOT}/tests/smp-stress/stress.c"
cargo run --quiet --locked --manifest-path "${MANIFEST_PATH}" -p snapfs-tools --features fixture \
  --bin it02-fixture -- "${WORK_DIR}/root.img" --init-bin "${WORK_DIR}/init" --size 64M --force

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-accel kvm -cpu host,topoext=on)
  echo "==> Running QEMU with KVM acceleration"
else
  ACCEL_ARGS=(-accel tcg,thread=multi -cpu max,vendor=GenuineIntel)
  echo "==> /dev/kvm unavailable; falling back to TCG"
fi

boot() {
  local vcpus="$1" cores=$(($1 + 1)) out="${WORK_DIR}/qemu.log" code=0
  cp "${WORK_DIR}/root.img" "${WORK_DIR}/run.img"
  timeout "${TIMEOUT_SECS}" qemu-system-x86_64 -machine q35 "${ACCEL_ARGS[@]}" \
    -smp "${cores},sockets=1,cores=${cores},threads=1" -m 512M -nographic -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -drive "file=${WORK_DIR}/run.img,format=raw,if=none,id=hd0" \
    -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
    -kernel "${TARGET_DIR}/${TARGET}/release/cvm-hv" < /dev/null 2>&1 | tr -d '\r' > "${out}" ||
    code="${PIPESTATUS[0]}"
  cat "${out}"
  # cvm-hv ends QEMU with 33 after `init` has printed the marker and ended with status 42.
  if [[ "${code}" -ne 33 ]] || ! grep -qE "^SMP_SUMMARY: ([0-9]+)/\1 PASS with ${vcpus} CPUs$" "${out}"; then
    echo "error: the stress test failed with ${vcpus} vCPUs (QEMU exit ${code})" >&2
    return 1
  fi
}

for ((round = 1; round <= ROUNDS; round++)); do
  for vcpus in "${VCPUS[@]}"; do
    echo "==> Booting a guest with ${vcpus} vCPUs (round ${round} of ${ROUNDS})"
    boot "${vcpus}"
  done
done
echo "The stress test passed with ${VCPUS[*]} vCPUs, ${ROUNDS} times each."
