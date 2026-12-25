#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
EXPECTED_MARKER="IT02_FIRST_BOOT_MARKER"
EXPECTED_BANNER="cvm-hv: IT02 first boot ok"
EXPECTED_EXIT=33 # (EXIT_SUCCESS (0x10) << 1) | 1
EXPECTED_CASES=(
  fs_open_rw_lseek
  fs_trunc_append_pread_pwrite
  fs_readv_writev
  fs_fstat_statx_getdents64
  fs_dir_rename_unlink_rmdir
  fs_fsync_fdatasync
  fs_negative_errnos
  mm_mmap_anon_demand
  mm_mmap_file_private
  mm_mprotect_munmap
  mm_brk
  ipc_dup_and_fcntl
  ipc_pipe2
  ipc_eventfd2
  ipc_epoll
  proc_fork_cow_wait4
  proc_clone3_futex
  proc_execve_helper
  proc_signals
  misc_ids_session_umask
  misc_uname_prlimit_sysinfo
  misc_clock_getrandom
  misc_pseudofs
)
EXPECTED_SUMMARY="LX30_LTP_SUMMARY: ${#EXPECTED_CASES[@]}/${#EXPECTED_CASES[@]} PASS"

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

# 1. Compile static freestanding x86-64 C LTP-subset /init and /bin/echo_exit helper.
echo "==> Compiling LX30 LTP subset C binaries"
CC="${CC:-gcc}"
"${CC}" --version | head -n 1
CFLAGS=(
  -march=x86-64 -mtune=generic
  -static -nostdlib -ffreestanding -fno-pic -fno-pie -no-pie
  -fno-stack-protector -fno-asynchronous-unwind-tables -fcf-protection=none
  -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -fno-tree-loop-distribute-patterns
  -O2 -Wall -Wextra -Werror
  -Wl,-z,noexecstack -Wl,-z,separate-code -Wl,-z,max-page-size=4096
  -Wl,--build-id=none -Wl,-T,"${REPO_ROOT}/tests/lx30-ltp/user.ld"
)
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx30-ltp/echo_exit.c" -o "${WORK_DIR}/echo_exit"
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx30-ltp/ltp_subset.c" -o "${WORK_DIR}/init"

for bin in "${WORK_DIR}/init" "${WORK_DIR}/echo_exit"; do
  echo "==> ELF layout for $(basename "${bin}")"
  readelf -h -l "${bin}"
  if readelf -l "${bin}" | grep -qE 'INTERP|RWE'; then
    echo "error: forbidden INTERP or RWE segment in ${bin}" >&2
    exit 1
  fi
  if ! readelf -r "${bin}" | grep -qF 'There are no relocations in this file.'; then
    echo "error: unexpected relocations in ${bin}" >&2
    readelf -r "${bin}" >&2
    exit 1
  fi
  if objdump -d "${bin}" | grep -qE 'xmm|ymm|zmm|endbr|movaps|movups|movdqa|movdqu'; then
    echo "error: unexpected SSE/AVX/CET instruction in ${bin}" >&2
    objdump -d "${bin}" | grep -E 'xmm|ymm|zmm|endbr|movaps|movups|movdqa|movdqu' | head -n 20 >&2
    exit 1
  fi
done

# 2. Package encrypted FS28 SnapFS root image via it02-fixture --init-bin/--extra-file.
echo "==> Building LX30 encrypted FS28 SnapFS fixture"
cargo run --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p snapfs-tools \
  --features fixture \
  --bin it02-fixture \
  -- "${WORK_DIR}/lx30-root.img" \
  --init-bin "${WORK_DIR}/init" \
  --extra-file "/bin/echo_exit=${WORK_DIR}/echo_exit" \
  --force

# 3. Build bare-metal Partition 0 kernel (`p0-kernel`) using software crypto backends.
echo "==> Building p0-kernel (${PROFILE}, x86_64-unknown-none)"
RUSTFLAGS='--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg aes_backend="soft"' \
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

# 4. Build bare-metal agent kernel (`agent-kernel`).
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

# 5. Build `cvm-hv` with `it02-first-boot` (reused directly with zero cvm-hv edits).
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

# 6. Select KVM when /dev/kvm is accessible, otherwise auto-fallback to TCG.
ACCEL_ARGS=(-accel tcg)
CPU_ARG=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-accel kvm)
  CPU_ARG=(-cpu host)
  echo "==> Running QEMU with KVM acceleration"
else
  echo "==> /dev/kvm unavailable; falling back to TCG"
fi

OUT_FILE="${WORK_DIR}/qemu-com1.log"
set +e
timeout 120 qemu-system-x86_64 \
  -machine q35 \
  "${CPU_ARG[@]}" \
  "${ACCEL_ARGS[@]}" \
  -m 256M \
  -nographic \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -drive "file=${WORK_DIR}/lx30-root.img,format=raw,if=none,id=hd0" \
  -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
  -kernel "${KERNEL_ELF}" \
  < /dev/null > "${OUT_FILE}" 2>&1
QEMU_EXIT=$?
set -e

echo "--- QEMU COM1 output (exit=${QEMU_EXIT}) ---"
cat "${OUT_FILE}"
echo "--- end QEMU COM1 output ---"

if [[ "${QEMU_EXIT}" -eq 124 ]]; then
  echo "error: QEMU timed out after 120s" >&2
  exit 1
fi

if [[ "${QEMU_EXIT}" -ne "${EXPECTED_EXIT}" ]]; then
  echo "error: expected QEMU exit code ${EXPECTED_EXIT}, got ${QEMU_EXIT}" >&2
  echo "--- objdump init (case_mm_mmap_file_private) ---" >&2
  objdump -d "${WORK_DIR}/init" | awk '/<case_mm_mmap_file_private>:/{f=1} f{print} f && /^$/{exit}' >&2 || true
  exit 1
fi

CLEAN_OUT="${WORK_DIR}/qemu-com1-clean.log"
tr -d '\r' < "${OUT_FILE}" > "${CLEAN_OUT}"

if grep -qF ': FAIL' "${CLEAN_OUT}"; then
  echo "error: one or more LTP_CASE entries failed" >&2
  exit 1
fi

for case_name in "${EXPECTED_CASES[@]}"; do
  expected_line="LTP_CASE ${case_name}: PASS"
  if ! grep -qxF "${expected_line}" "${CLEAN_OUT}"; then
    echo "error: COM1 output missing expected line: ${expected_line}" >&2
    exit 1
  fi
done

if ! grep -qxF "${EXPECTED_SUMMARY}" "${CLEAN_OUT}"; then
  echo "error: COM1 output missing expected summary: ${EXPECTED_SUMMARY}" >&2
  exit 1
fi

if ! grep -qE 'exited with status 42$' "${CLEAN_OUT}"; then
  echo "error: COM1 output missing anchored exit status line: exited with status 42" >&2
  exit 1
fi

for needle in "${EXPECTED_MARKER}" "${EXPECTED_BANNER}"; do
  if ! grep -qF "${needle}" "${CLEAN_OUT}"; then
    echo "error: COM1 output missing expected text: ${needle}" >&2
    exit 1
  fi
done

echo "LX30-ltp-subset passed (${PROFILE}, ${#EXPECTED_CASES[@]}/${#EXPECTED_CASES[@]} cases, exit=${QEMU_EXIT})."
