#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
EXPECTED_MARKER="IT02_FIRST_BOOT_MARKER"
EXPECTED_BANNER="cvm-hv: IT02 first boot ok"
EXPECTED_EXIT=33 # (EXIT_SUCCESS (0x10) << 1) | 1
IT02_DEK_HEX="495430325f464958545552455f44454b9173553719fbddbf20426486a8caec0e"

PROFILE="debug"
CARGO_PROFILE_ARGS=()
RUN_PYTHON=1
RUN_NODE=1
TIMEOUT_SECS="${LX31B_QEMU_TIMEOUT:-300}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      CARGO_PROFILE_ARGS=(--release)
      shift
      ;;
    --only)
      shift
      case "${1:-}" in
        python)
          RUN_PYTHON=1
          RUN_NODE=0
          ;;
        node)
          RUN_PYTHON=0
          RUN_NODE=1
          ;;
        *)
          echo "error: --only expects 'python' or 'node'" >&2
          exit 2
          ;;
      esac
      shift
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      echo "usage: $0 [--release] [--only python|node]" >&2
      exit 2
      ;;
  esac
done

if [[ -n "${CARGO_TARGET_DIR:-}" && "${CARGO_TARGET_DIR}" != /* ]]; then
  export CARGO_TARGET_DIR="${PWD}/${CARGO_TARGET_DIR}"
fi

cd "${REPO_ROOT}"

TARGET_DIR="$(python3 - "${MANIFEST_PATH}" <<'PY'
import json, subprocess, sys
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

# Helper to copy a shared library and its symlink chain into a staging rootfs.
copy_with_symlinks() {
  local src="$1"
  local root="$2"
  local cur="${src}"
  while [[ -L "${cur}" ]]; do
    local dst="${root}${cur}"
    mkdir -p "$(dirname "${dst}")"
    local link_target
    link_target="$(readlink "${cur}")"
    ln -sf "${link_target}" "${dst}"
    if [[ "${link_target}" == /* ]]; then
      cur="${link_target}"
    else
      cur="$(dirname "${cur}")/${link_target}"
    fi
  done
  local dst="${root}${cur}"
  mkdir -p "$(dirname "${dst}")"
  cp -a "${cur}" "${dst}"
}

# 1. Compile static freestanding x86-64 C /init launcher.
echo "==> Compiling LX31b /init launcher"
CC="${CC:-gcc}"
CFLAGS=(
  -march=x86-64 -mtune=generic
  -static -nostdlib -ffreestanding -fno-pic -fno-pie
  -fno-stack-protector -fno-asynchronous-unwind-tables -fcf-protection=none
  -mno-red-zone -mno-mmx -mno-sse -mno-sse2
  -O2 -Wall -Wextra -Werror
  -Wl,-z,noexecstack -Wl,-z,separate-code -Wl,-z,max-page-size=4096
  -Wl,--build-id=none -Wl,-T,"${REPO_ROOT}/tests/lx30-ltp/user.ld"
)
CC_PROBE="${WORK_DIR}/cc-probe"
if printf '' | "${CC}" -x c -c - -fno-tree-loop-distribute-patterns -o "${CC_PROBE}.o" 2>/dev/null; then
  CFLAGS+=(-fno-tree-loop-distribute-patterns)
fi
if printf 'void _start(void){}\n' | "${CC}" -x c - -static -nostdlib -no-pie -Werror -o "${CC_PROBE}" 2>/dev/null; then
  CFLAGS+=(-no-pie)
fi
rm -f "${CC_PROBE}" "${CC_PROBE}.o"
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx31b-runtime/init_launcher.c" -o "${WORK_DIR}/init"

# 2. Build p0-kernel, agent-kernel, and cvm-hv (lx31b-large-guest).
echo "==> Building p0-kernel (${PROFILE}, x86_64-unknown-none)"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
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

echo "==> Building agent-kernel (${PROFILE}, x86_64-unknown-none)"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  cargo rustc --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p ostd-hv \
    --target x86_64-unknown-none \
    --features agent-kernel,large-heap \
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

echo "==> Building cvm-hv with lx31b-large-guest (${PROFILE}, x86_64-unknown-none)"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  cargo rustc --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p cvm-hv \
    --target x86_64-unknown-none \
    --features lx31b-large-guest \
    --bin cvm-hv \
    "${CARGO_PROFILE_ARGS[@]}" \
    -- \
    -C relocation-model=static \
    -C link-arg=-T"${REPO_ROOT}/crates/cvm-hv/linker.ld" \
    -C link-arg=-no-pie

KERNEL_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/cvm-hv"

echo "==> Building it02-fixture tool"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  cargo build --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p snapfs-tools \
    --features fixture \
    --bin it02-fixture \
    "${CARGO_PROFILE_ARGS[@]}"
FIXTURE_BIN="${TARGET_DIR}/${PROFILE}/it02-fixture"

ACCEL_ARGS=(-accel tcg)
CPU_ARG=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-accel kvm)
  CPU_ARG=(-cpu host)
  echo "==> Running QEMU with KVM acceleration"
else
  echo "==> /dev/kvm unavailable; falling back to TCG"
fi

run_qemu_case() {
  local label="$1"
  local img_path="$2"
  local summary_line="$3"
  local out_file="${WORK_DIR}/qemu-${label}.log"

  echo "==> Booting ${label} in QEMU (-m 512M, timeout=${TIMEOUT_SECS}s)"
  set +e
  timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine q35 \
    "${CPU_ARG[@]}" \
    "${ACCEL_ARGS[@]}" \
    -m 512M \
    -nographic \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -drive "file=${img_path},format=raw,if=none,id=hd0" \
    -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
    -kernel "${KERNEL_ELF}" \
    < /dev/null > "${out_file}" 2>&1
  local qemu_exit=$?
  set -e

  echo "--- QEMU COM1 output (${label}, exit=${qemu_exit}) ---"
  cat "${out_file}"
  echo "--- end QEMU COM1 output (${label}) ---"

  local clean_out="${WORK_DIR}/qemu-${label}-clean.log"
  tr -d '\r' < "${out_file}" > "${clean_out}"

  if [[ "${qemu_exit}" -eq 124 ]]; then
    echo "error: QEMU timed out after ${TIMEOUT_SECS}s for ${label}" >&2
    exit 1
  fi
  if [[ "${qemu_exit}" -ne "${EXPECTED_EXIT}" ]]; then
    echo "error: ${label}: expected QEMU exit ${EXPECTED_EXIT}, got ${qemu_exit}" >&2
    exit 1
  fi
  for needle in "${summary_line}" "LX31B_SUITE_OK" "${EXPECTED_MARKER}" "${EXPECTED_BANNER}"; do
    if ! grep -qF "${needle}" "${clean_out}"; then
      echo "error: ${label}: COM1 output missing '${needle}'" >&2
      exit 1
    fi
  done
}

# 3. Python 3.12 unmodified glibc rootfs + QEMU run.
echo "==> Toolchain: cc=$(${CC} --version | head -n1) qemu=$(qemu-system-x86_64 --version | head -n1)"
PYTHON_BIN="${LX31B_PYTHON_BIN:-$(if [[ -x /usr/bin/python3.12 ]]; then echo /usr/bin/python3.12; else command -v python3.12 || command -v python3 || true; fi)}"
NODE_BIN="${LX31B_NODE_BIN:-$(command -v node || echo /opt/nvm/current/bin/node)}"
if [[ "${RUN_PYTHON}" -eq 1 ]]; then
  echo "==> Python binary: ${PYTHON_BIN} ($("${PYTHON_BIN}" --version 2>&1))"
  PY_STAGE="${WORK_DIR}/py-root"
  mkdir -p "${PY_STAGE}/usr/bin" "${PY_STAGE}/usr/lib/python3.12" "${PY_STAGE}/smoke"
  cp "${WORK_DIR}/init" "${PY_STAGE}/init"
  cp -aL "${PYTHON_BIN}" "${PY_STAGE}/usr/bin/python3.12"
  cp "${REPO_ROOT}/tests/lx31b-runtime/py_smoke.py" "${PY_STAGE}/smoke/py_smoke.py"
  # Copy interpreter + glibc shared libraries (preserving real symlinks).
  for lib in \
    /lib64/ld-linux-x86-64.so.2 \
    /lib/x86_64-linux-gnu/libc.so.6 \
    /lib/x86_64-linux-gnu/libm.so.6 \
    /lib/x86_64-linux-gnu/libz.so.1 \
    /lib/x86_64-linux-gnu/libexpat.so.1; do
    copy_with_symlinks "${lib}" "${PY_STAGE}"
  done
  # Copy Python 3.12 stdlib subset (pure .py sources without __pycache__).
  (
    cd /usr/lib/python3.12
    find . -maxdepth 3 \( -name '*.py' -o -name '*.so' \) ! -path '*/__pycache__/*' ! -path './test/*' \
      -exec cp --parents -a {} "${PY_STAGE}/usr/lib/python3.12/" \;
  )
  echo "==> Packing Python 3.12 encrypted FS28 SnapFS image (64M)"
  "${FIXTURE_BIN}" "${WORK_DIR}/lx31b-python.img" --size 64M --root-dir "${PY_STAGE}" --force
  run_qemu_case "python3.12" "${WORK_DIR}/lx31b-python.img" "LX31B_PY_SUMMARY: 5/5 TPASS"
fi

# 4. Node.js 22 unmodified glibc rootfs + QEMU run.
if [[ "${RUN_NODE}" -eq 1 ]]; then
  echo "==> Node binary: ${NODE_BIN} ($("${NODE_BIN}" --version 2>&1))"
  NODE_STAGE="${WORK_DIR}/node-root"
  mkdir -p "${NODE_STAGE}/usr/bin" "${NODE_STAGE}/smoke"
  cp "${WORK_DIR}/init" "${NODE_STAGE}/init"
  cp -aL "${NODE_BIN}" "${NODE_STAGE}/usr/bin/node"
  cp "${REPO_ROOT}/tests/lx31b-runtime/node_smoke.js" "${NODE_STAGE}/smoke/node_smoke.js"
  for lib in \
    /lib64/ld-linux-x86-64.so.2 \
    /lib/x86_64-linux-gnu/libdl.so.2 \
    /lib/x86_64-linux-gnu/libstdc++.so.6 \
    /lib/x86_64-linux-gnu/libm.so.6 \
    /lib/x86_64-linux-gnu/libgcc_s.so.1 \
    /lib/x86_64-linux-gnu/libpthread.so.0 \
    /lib/x86_64-linux-gnu/libc.so.6; do
    copy_with_symlinks "${lib}" "${NODE_STAGE}"
  done
  echo "==> Packing Node.js 22 encrypted FS28 SnapFS image (256M)"
  "${FIXTURE_BIN}" "${WORK_DIR}/lx31b-node.img" --size 256M --root-dir "${NODE_STAGE}" --force
  run_qemu_case "node22" "${WORK_DIR}/lx31b-node.img" "LX31B_NODE_SUMMARY: 5/5 TPASS"
fi

echo "LX31b-runtime-python-node QEMU checks passed (${PROFILE})."
