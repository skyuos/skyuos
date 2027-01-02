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
  fs_parent_dir_paths
  fs_fchdir
  fs_links_and_xattr
  fs_dev_links
  fs_open_deleted_file
  fs_inotify
  fs_fsync_fdatasync
  fs_truncate_unlink_large
  fs_negative_errnos
  mm_mmap_anon_demand
  mm_mmap_file_private
  mm_shared_file_map
  mm_mprotect_munmap
  mm_brk
  mm_full_kernel_heap
  ipc_dup_and_fcntl
  ipc_pipe2
  ipc_eventfd2
  ipc_epoll
  ipc_pty
  ipc_unix_socket
  ipc_udp_batch
  proc_fork_cow_wait4
  proc_clone3_futex
  proc_execve_helper
  proc_execve_script
  proc_execve_long_args
  proc_fork_shared_offset
  proc_job_control
  proc_ids_and_umask
  proc_signals
  proc_timers
  proc_restart
  misc_ids_session_umask
  misc_uname_prlimit_sysinfo
  misc_clock_getrandom
  misc_pseudofs
  misc_proc_processes
)
EXPECTED_SUITE_OK="LX30_SUITE_OK"
EXPECTED_SUMMARY="LX30_LTP_SUMMARY: ${#EXPECTED_CASES[@]}/${#EXPECTED_CASES[@]} TPASS"

# Fixed public test-only DEK matching snapfs-tools::fixture::IT02_FIXTURE_DEK.
IT02_DEK_HEX="495430325f464958545552455f44454b9173553719fbddbf20426486a8caec0e"

PROFILE="debug"
CARGO_PROFILE_ARGS=()
AGENT_FEATURES=agent-kernel
HV_FEATURES=it02-first-boot
MEMORY=256M
LARGE_FILE_KIB=256
IMAGE_MIB=16
while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      CARGO_PROFILE_ARGS=(--release)
      # Freeing this many blocks at once needs more than the agent kernel's heap.
      # A debug kernel would take minutes to send it with the first checkpoint.
      LARGE_FILE_KIB=$((128 * 1024))
      IMAGE_MIB=160
      shift
      ;;
    --large-guest)
      # Takes no checkpoints. With KVM, the test console gets so many that the copies that it keeps
      # fill Partition 0's heap.
      AGENT_FEATURES=agent-kernel,large-heap
      HV_FEATURES=lx31b-large-guest
      MEMORY=512M
      shift
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      echo "usage: $0 [--release] [--large-guest]" >&2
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

# 1. Compile static freestanding x86-64 C LTP-derived suite and /bin/echo_exit helper.
echo "==> Compiling LX30 LTP-derived C binaries"
CC="${CC:-gcc}"
"${CC}" --version | head -n 1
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
# Only pass GCC's loop-distribution flag when supported so CC=clang also works.
if printf '' | "${CC}" -x c -c - -fno-tree-loop-distribute-patterns -o "${CC_PROBE}.o" 2>/dev/null; then
  CFLAGS+=(-fno-tree-loop-distribute-patterns)
fi
# Clang rejects -no-pie as unused with -static + -Werror.
if printf 'void _start(void){}\n' | "${CC}" -x c - -static -nostdlib -no-pie -Werror -o "${CC_PROBE}" 2>/dev/null; then
  CFLAGS+=(-no-pie)
fi
rm -f "${CC_PROBE}" "${CC_PROBE}.o"
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx30-ltp/echo_exit.c" -o "${WORK_DIR}/echo_exit"
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx30-ltp/ltp_subset.c" -o "${WORK_DIR}/init"

for bin in "${WORK_DIR}/init" "${WORK_DIR}/echo_exit"; do
  name="$(basename "${bin}")"
  phdrs_file="${WORK_DIR}/${name}.phdrs"
  relocs_file="${WORK_DIR}/${name}.relocs"
  disasm_file="${WORK_DIR}/${name}.disasm"
  echo "==> ELF layout for ${name}"
  readelf -h -l "${bin}"
  # Write tool outputs to files before grepping so `grep -q` cannot trigger SIGPIPE
  # under `set -o pipefail`.
  readelf -l "${bin}" > "${phdrs_file}"
  readelf -r "${bin}" > "${relocs_file}"
  objdump -d "${bin}" > "${disasm_file}"
  if grep -qE 'INTERP|RWE' "${phdrs_file}"; then
    echo "error: forbidden INTERP or RWE segment in ${bin}" >&2
    exit 1
  fi
  if ! grep -qF 'There are no relocations in this file.' "${relocs_file}"; then
    echo "error: unexpected relocations in ${bin}" >&2
    cat "${relocs_file}" >&2
    exit 1
  fi
  if grep -qE 'xmm|ymm|zmm|endbr|movaps|movups|movdqa|movdqu' "${disasm_file}"; then
    echo "error: unexpected SSE/AVX/CET instruction in ${bin}" >&2
    grep -E 'xmm|ymm|zmm|endbr|movaps|movups|movdqa|movdqu' "${disasm_file}" | head -n 20 >&2
    exit 1
  fi
done

# 2. Package encrypted FS28 SnapFS root image via it02-fixture --init-bin/--extra-file.
echo "==> Building LX30 encrypted FS28 SnapFS fixture"
head -c "${LARGE_FILE_KIB}K" /dev/zero | tr '\0' 'x' > "${WORK_DIR}/large.bin"
cargo run --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p snapfs-tools \
  --features fixture \
  --bin it02-fixture \
  -- "${WORK_DIR}/lx30-root.img" \
  --init-bin "${WORK_DIR}/init" \
  --extra-file "/bin/echo_exit=${WORK_DIR}/echo_exit" \
  --extra-file "/large.bin=${WORK_DIR}/large.bin" \
  --size "${IMAGE_MIB}M" \
  --force

# 3. Build bare-metal Partition 0 kernel (`p0-kernel`) using software crypto backends.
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

# 4. Build bare-metal agent kernel (`agent-kernel`).
echo "==> Building agent-kernel (${PROFILE}, x86_64-unknown-none)"
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p ostd-hv \
  --target x86_64-unknown-none \
  --features "${AGENT_FEATURES}" \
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

# 5. Build `cvm-hv` with `it02-first-boot` (with RFLAGS.RF exit-capture fix in run_user.rs).
echo "==> Building cvm-hv with ${HV_FEATURES} (${PROFILE}, x86_64-unknown-none)"
cargo rustc --locked \
  --manifest-path "${MANIFEST_PATH}" \
  -p cvm-hv \
  --target x86_64-unknown-none \
  --features "${HV_FEATURES}" \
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
# Without KVM, the debug build can need about 230 s on a slow runner.
timeout 480 qemu-system-x86_64 \
  -machine q35 \
  "${CPU_ARG[@]}" \
  "${ACCEL_ARGS[@]}" \
  -smp "${QEMU_CORES:-2},sockets=1,cores=${QEMU_CORES:-2},threads=1" \
  -m "${MEMORY}" \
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

CLEAN_OUT="${WORK_DIR}/qemu-com1-clean.log"
tr -d '\r' < "${OUT_FILE}" > "${CLEAN_OUT}"

# Check test failures and agent exit status BEFORE reporting a generic timeout.
if grep -qF ': TFAIL' "${CLEAN_OUT}"; then
  echo "error: one or more LX30_CASE entries reported TFAIL" >&2
  exit 1
fi

if [[ "${QEMU_EXIT}" -eq 124 ]]; then
  if grep -qE 'exited with status [0-9]+' "${CLEAN_OUT}"; then
    echo "error: agent exited before completing suite (QEMU subsequently timed out at 480s)" >&2
  else
    echo "error: QEMU timed out after 480s" >&2
  fi
  exit 1
fi

if [[ "${QEMU_EXIT}" -ne "${EXPECTED_EXIT}" ]]; then
  echo "error: expected QEMU exit code ${EXPECTED_EXIT}, got ${QEMU_EXIT}" >&2
  exit 1
fi

for case_name in "${EXPECTED_CASES[@]}"; do
  expected_line="LX30_CASE ${case_name}: TPASS"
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

for needle in "${EXPECTED_SUITE_OK}" "${EXPECTED_MARKER}" "${EXPECTED_BANNER}"; do
  if ! grep -qF "${needle}" "${CLEAN_OUT}"; then
    echo "error: COM1 output missing expected text: ${needle}" >&2
    exit 1
  fi
done

echo "LX30-ltp-subset passed (${PROFILE}, ${#EXPECTED_CASES[@]}/${#EXPECTED_CASES[@]} TPASS, exit=${QEMU_EXIT})."
