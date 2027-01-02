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
RUN_GCC=1
RUN_PIP=1
RUN_NPM=1
RUN_CARGO=1
RUN_PARALLEL=0 # Only on request, because it takes minutes without KVM.
PROFILE_GUEST=0
TIMEOUT_SECS="${LX32_QEMU_TIMEOUT:-600}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      CARGO_PROFILE_ARGS=(--release)
      shift
      ;;
    --profile-guest)
      PROFILE_GUEST=1
      shift
      ;;
    --only)
      shift
      RUN_GCC=0
      RUN_PIP=0
      RUN_NPM=0
      RUN_CARGO=0
      case "${1:-}" in
        gcc) RUN_GCC=1 ;;
        pip) RUN_PIP=1 ;;
        npm) RUN_NPM=1 ;;
        cargo) RUN_CARGO=1 ;;
        parallel) RUN_PARALLEL=1 ;;
        *)
          echo "error: --only expects 'gcc', 'pip', 'npm', 'cargo', or 'parallel'" >&2
          exit 2
          ;;
      esac
      shift
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      echo "usage: $0 [--release] [--profile-guest] [--only gcc|pip|npm|cargo|parallel]" >&2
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
REG_PID=""
cleanup() {
  if [[ -n "${REG_PID}" ]]; then
    kill "${REG_PID}" 2>/dev/null || true
    wait "${REG_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

copy_with_symlinks() {
  local src="$1"
  local root="$2"
  [[ -e "${src}" || -L "${src}" ]] || return 0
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

copy_ldd_deps() {
  local bin="$1"
  local root="$2"
  local skip_prefix="${3:-}"
  ldd "${bin}" 2>/dev/null | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' | sort -u | while read -r lib; do
    if [[ -n "${skip_prefix}" && "${lib}" == "${skip_prefix}"* ]]; then
      continue
    fi
    copy_with_symlinks "${lib}" "${root}"
  done
}

# Stage gcc + binutils + glibc dev headers/objects needed for compiling/linking inside guest.
stage_gcc_toolchain() {
  local root="$1"
  local cc="${LX32_CC_BIN:-$(command -v gcc)}"
  local gcc_dir
  gcc_dir="$(dirname "$("${cc}" -print-file-name=libgcc.a)")"
  local cc1
  cc1="$("${cc}" -print-prog-name=cc1)"
  local collect2
  collect2="$("${cc}" -print-prog-name=collect2)"
  local libexec_dir
  libexec_dir="$(dirname "${cc1}")"
  local as_bin
  as_bin="$(command -v as)"
  local ld_bin
  ld_bin="$(command -v ld)"

  mkdir -p "${root}/usr/bin" "${root}${libexec_dir}" "${root}${gcc_dir}" "${root}/usr/lib/x86_64-linux-gnu"
  cp -aL "${cc}" "${root}/usr/bin/gcc"
  ln -sf gcc "${root}/usr/bin/cc"
  cp -aL "${as_bin}" "${root}/usr/bin/as"
  cp -aL "${ld_bin}" "${root}/usr/bin/ld"
  cp -aL "${cc1}" "${root}${cc1}"
  cp -aL "${collect2}" "${root}${collect2}"
  if [[ -x "${libexec_dir}/liblto_plugin.so" ]]; then
    cp -aL "${libexec_dir}/liblto_plugin.so" "${root}${libexec_dir}/liblto_plugin.so"
  fi
  if [[ -x "${libexec_dir}/lto-wrapper" ]]; then
    cp -aL "${libexec_dir}/lto-wrapper" "${root}${libexec_dir}/lto-wrapper"
    copy_ldd_deps "${libexec_dir}/lto-wrapper" "${root}"
  fi
  # Copy runtime shared library deps of gcc, cc1, collect2, as, ld.
  for b in "${cc}" "${cc1}" "${collect2}" "${as_bin}" "${ld_bin}"; do
    copy_ldd_deps "${b}" "${root}"
  done
  # Copy crt objects, libgcc, specs, and gcc private include headers.
  cp -a "${gcc_dir}"/*.o "${gcc_dir}"/*.a "${gcc_dir}"/*.so* "${root}${gcc_dir}/" 2>/dev/null || true
  if [[ -d "${gcc_dir}/include" ]]; then
    mkdir -p "${root}${gcc_dir}/include"
    cp -a "${gcc_dir}/include/." "${root}${gcc_dir}/include/"
  fi
  # Copy x86_64-linux-gnu crt objects and linker scripts/libraries for libc/libm/libpthread.
  for obj in crt1.o crti.o crtn.o Scrt1.o rcrt1.o gcrt1.o libc.so libc.a libc_nonshared.a libm.so libm.a libpthread.a libpthread.so libdl.a libdl.so librt.a librt.so libutil.a; do
    if [[ -e "/usr/lib/x86_64-linux-gnu/${obj}" ]]; then
      cp -a "/usr/lib/x86_64-linux-gnu/${obj}" "${root}/usr/lib/x86_64-linux-gnu/${obj}"
    fi
  done
  # Ensure exact shared objects referenced by linker scripts exist under /usr/lib/x86_64-linux-gnu and /lib/x86_64-linux-gnu.
  for so in libc.so.6 libm.so.6 libmvec.so.1 libpthread.so.0 libdl.so.2 librt.so.1 libgcc_s.so.1; do
    if [[ -e "/lib/x86_64-linux-gnu/${so}" ]]; then
      copy_with_symlinks "/lib/x86_64-linux-gnu/${so}" "${root}"
    fi
    if [[ -e "/usr/lib/x86_64-linux-gnu/${so}" ]]; then
      copy_with_symlinks "/usr/lib/x86_64-linux-gnu/${so}" "${root}"
    fi
  done
  # Copy ld-linux.
  copy_with_symlinks /lib64/ld-linux-x86-64.so.2 "${root}"
  # Copy C standard library headers (exclude large unrelated SDKs).
  mkdir -p "${root}/usr/include"
  for hdr in \
    stdio.h stdlib.h string.h strings.h stdint.h stddef.h stdbool.h stdarg.h \
    limits.h float.h errno.h math.h pthread.h sched.h time.h signal.h unistd.h \
    fcntl.h features.h features-time64.h stdc-predef.h ctype.h inttypes.h \
    alloca.h assert.h endian.h libio.h locale.h malloc.h memory.h \
    sys x86_64-linux-gnu bits gnu asm asm-generic linux; do
    if [[ -e "/usr/include/${hdr}" ]]; then
      cp -a "/usr/include/${hdr}" "${root}/usr/include/${hdr}"
    fi
  done
}

# Stage cargo, rustc, the standard library and the gcc toolchain, and the launcher.
stage_rust_toolchain() {
  local root="$1"
  local SYSROOT
  SYSROOT="$(rustc --print sysroot)"
  local RUSTC_BIN="${LX32_RUSTC_BIN:-${SYSROOT}/bin/rustc}"
  local CARGO_BIN="${LX32_CARGO_BIN:-${SYSROOT}/bin/cargo}"
  echo "==> Rust sysroot: ${SYSROOT}"
  mkdir -p "${root}/usr/bin" "${root}/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib" \
    "${root}/tmp/cargo-home" "${root}/tmp/rustup" "${root}/root"
  cp "${WORK_DIR}/init" "${root}/init"
  stage_gcc_toolchain "${root}"
  cp -aL "${CARGO_BIN}" "${root}/usr/bin/cargo"
  cp -aL "${RUSTC_BIN}" "${root}/usr/bin/rustc"
  copy_ldd_deps "${CARGO_BIN}" "${root}" "${SYSROOT}/"
  copy_ldd_deps "${RUSTC_BIN}" "${root}" "${SYSROOT}/"
  local so item base
  for so in "${SYSROOT}"/lib/librustc_driver-*.so "${SYSROOT}"/lib/libLLVM*.so*; do
    if [[ -e "${so}" ]]; then
      cp -aL "${so}" "${root}/usr/lib/$(basename "${so}")"
    fi
  done
  if [[ -x "${SYSROOT}/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" ]]; then
    mkdir -p "${root}/usr/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld"
    cp -aL "${SYSROOT}/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" \
      "${root}/usr/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    copy_ldd_deps "${SYSROOT}/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" "${root}" "${SYSROOT}/"
    if [[ -x "${SYSROOT}/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld" ]]; then
      cp -aL "${SYSROOT}/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld" \
        "${root}/usr/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld"
      copy_ldd_deps "${SYSROOT}/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld" "${root}" "${SYSROOT}/"
    fi
  fi
  for item in "${SYSROOT}"/lib/rustlib/x86_64-unknown-linux-gnu/lib/*; do
    base="$(basename "${item}")"
    # Skip duplicate libLLVM inside rustlib/lib when already copied to /usr/lib.
    if [[ "${base}" == libLLVM.so.* && -e "${root}/usr/lib/${base}" ]]; then
      ln -sf "../../../${base}" "${root}/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/${base}"
      continue
    fi
    cp -aL "${item}" "${root}/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/${base}"
  done
}

# 1. Compile static freestanding x86-64 C /init launcher.
echo "==> Compiling LX32 /init launcher"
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
if printf '' | "${CC}" -x c -c - -fno-tree-loop-distribute-patterns -o "${CC_PROBE}" 2>/dev/null; then
  CFLAGS+=(-fno-tree-loop-distribute-patterns)
fi
if printf 'void _start(void){}\n' | "${CC}" -x c - -static -nostdlib -no-pie -Werror -o "${CC_PROBE}" 2>/dev/null; then
  CFLAGS+=(-no-pie)
fi
rm -f "${CC_PROBE}"
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx32-builds/init_launcher.c" -o "${WORK_DIR}/init"
echo "==> Toolchain: cc=$(${CC} --version | head -n1) rustc=$(rustc --version) qemu=$(qemu-system-x86_64 --version | head -n1)"

# 2. Build p0-kernel, agent-kernel, cvm-hv (lx32-build-guest), and it02-fixture.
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
    --features agent-kernel,xl-heap \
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

echo "==> Building cvm-hv with lx32-build-guest (${PROFILE}, x86_64-unknown-none)"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
  cargo rustc --locked \
    --manifest-path "${MANIFEST_PATH}" \
    -p cvm-hv \
    --target x86_64-unknown-none \
    --features lx32-build-guest \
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

# 3. Start host-local HTTP registries (PyPI, npm, Cargo sparse).
REG_PORT_FILE="${WORK_DIR}/registry.port"
REG_LOG_FILE="${WORK_DIR}/registry.jsonl"
python3 "${REPO_ROOT}/tests/lx32-builds/registry_server.py" \
  --bind 127.0.0.1 \
  --port 0 \
  --advertised-host 192.168.76.2 \
  --port-file "${REG_PORT_FILE}" \
  --log-file "${REG_LOG_FILE}" \
  > "${WORK_DIR}/registry.stdout" 2>&1 &
REG_PID=$!

for _ in $(seq 1 50); do
  if [[ -s "${REG_PORT_FILE}" ]]; then
    break
  fi
  sleep 0.1
done
if [[ ! -s "${REG_PORT_FILE}" ]]; then
  echo "error: registry_server.py failed to start" >&2
  cat "${WORK_DIR}/registry.stdout" >&2 || true
  exit 1
fi
REG_PORT="$(tr -d '[:space:]' < "${REG_PORT_FILE}")"
echo "==> Started host-local HTTP registries at 127.0.0.1:${REG_PORT} (guest: http://192.168.76.2:${REG_PORT})"

ACCEL_ARGS=(-accel tcg)
CPU_ARG=(-cpu max,vendor=GenuineIntel)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-accel kvm)
  CPU_ARG=(-cpu host,topoext=on)
  echo "==> Running QEMU with KVM acceleration"
else
  echo "==> /dev/kvm unavailable; falling back to TCG"
fi

run_qemu_case() {
  local label="$1"
  local img_path="$2"
  local pass_marker="$3"
  local out_file="${WORK_DIR}/qemu-${label}.log"

  echo "==> Booting ${label} in QEMU (-m 1536M, timeout=${TIMEOUT_SECS}s)"
  local case_start="${SECONDS}"
  local qmp_args=()
  local profiler_pid=""
  if [[ "${PROFILE_GUEST}" -eq 1 ]]; then
    local qmp_sock="${WORK_DIR}/qmp-${label}.sock"
    qmp_args=(-qmp "unix:${qmp_sock},server=on,wait=off")
    python3 "${REPO_ROOT}/scripts/profile-guest.py" --qmp "${qmp_sock}" \
      --hv "${KERNEL_ELF}" --p0 "${IT02_P0_ELF}" --agent "${IT02_AGENT_ELF}" \
      > "${WORK_DIR}/profile-${label}.txt" 2>&1 &
    profiler_pid=$!
  fi
  set +e
  echo "--- QEMU COM1 output (${label}) ---"
  timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine q35 \
    "${CPU_ARG[@]}" \
    "${ACCEL_ARGS[@]}" \
    -smp "${QEMU_CORES:-2},sockets=1,cores=${QEMU_CORES:-2},threads=1" \
    -m 1536M \
    -nographic \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -drive "file=${img_path},format=raw,if=none,id=hd0" \
    -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
    -netdev "user,id=n0,net=192.168.76.0/24,host=192.168.76.2,dhcpstart=192.168.76.15" \
    -device "virtio-net-pci,netdev=n0,disable-legacy=on" \
    -kernel "${KERNEL_ELF}" \
    "${qmp_args[@]}" \
    < /dev/null > "${out_file}" 2>&1 &
  local qemu_pid=$!
  (
    tail -n +1 -f "${out_file}" 2>/dev/null &
    local tail_pid=$!
    trap "kill ${tail_pid} 2>/dev/null || true" EXIT
    while kill -0 "${qemu_pid}" 2>/dev/null; do
      if grep -qE "LX32_SUITE_FAIL|agent-kernel: panic" "${out_file}" 2>/dev/null; then
        sleep 0.3
        kill "${qemu_pid}" 2>/dev/null || true
        break
      fi
      sleep 0.5
    done
    sleep 0.2
  )
  wait "${qemu_pid}"
  local qemu_exit=$?
  local case_elapsed=$((SECONDS - case_start))
  if [[ -n "${profiler_pid}" ]]; then
    wait "${profiler_pid}"
    echo "--- where the guest spent its time (${label}) ---"
    cat "${WORK_DIR}/profile-${label}.txt"
  fi
  set -e
  echo
  echo "--- end QEMU COM1 output (${label}, exit=${qemu_exit}, elapsed=${case_elapsed}s) ---"
  if [[ "${qemu_exit}" -ne "${EXPECTED_EXIT}" ]]; then
    echo "--- full QEMU COM1 log (${label}) ---"
    cat "${out_file}"
    echo "--- end full QEMU COM1 log (${label}) ---"
  fi
  if [[ "${qemu_exit}" -ne "${EXPECTED_EXIT}" && -s "${WORK_DIR}/registry.stdout" ]]; then
    echo "--- registry_server.py log ---"
    cat "${WORK_DIR}/registry.stdout"
    echo "--- end registry_server.py log ---"
  fi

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
  for needle in "${pass_marker}" "LX32_SUITE_OK" "${EXPECTED_MARKER}" "${EXPECTED_BANNER}"; do
    if ! grep -qF "${needle}" "${clean_out}"; then
      echo "error: ${label}: COM1 output missing '${needle}'" >&2
      exit 1
    fi
  done
  echo "==> LX32 case passed (${label}, exit=${qemu_exit}, elapsed=${case_elapsed}s, marker=${pass_marker})"
}

verify_registry_hits() {
  local label="$1"
  shift
  python3 - "${REG_LOG_FILE}" "${label}" "$@" <<'PY'
import json, sys
log_path = sys.argv[1]
label = sys.argv[2]
required = sys.argv[3:]
hits = set()
with open(log_path, "r", encoding="utf-8") as fp:
    for line in fp:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("status") == 200:
            hits.add(rec.get("path", ""))
missing = [p for p in required if p not in hits]
if missing:
    print(f"error: {label}: missing HTTP 200 registry hits: {missing}", file=sys.stderr)
    print(f"observed HTTP 200 paths: {sorted(hits)}", file=sys.stderr)
    sys.exit(1)
print(f"==> Verified HTTP 200 registry hits for {label}: {required}")
PY
}

# Compute SnapFS size dynamically from staged directory (round up to next power-of-2 / 64M multiple with headroom).
pack_fixture() {
  local stage="$1"
  local img="$2"
  local min_mb="$3"
  local used_mb
  used_mb="$(du -sm "${stage}" | awk '{print $1}')"
  local size_mb=$(( used_mb * 3 / 2 + 32 ))
  if (( size_mb < min_mb )); then
    size_mb="${min_mb}"
  fi
  echo "==> Packing encrypted FS28 SnapFS image ${img} (${size_mb}M, payload ${used_mb}M)"
  "${FIXTURE_BIN}" "${img}" --size "${size_mb}M" --root-dir "${stage}" --force
}

# Workload 1: gcc multi-file C build (header + libm + pthread).
if [[ "${RUN_GCC}" -eq 1 ]]; then
  GCC_STAGE="${WORK_DIR}/gcc-root"
  mkdir -p "${GCC_STAGE}/work" "${GCC_STAGE}/tmp" "${GCC_STAGE}/root"
  cp "${WORK_DIR}/init" "${GCC_STAGE}/init"
  cp "${REPO_ROOT}/tests/lx32-builds/c_app/"* "${GCC_STAGE}/work/"
  stage_gcc_toolchain "${GCC_STAGE}"
  pack_fixture "${GCC_STAGE}" "${WORK_DIR}/lx32-gcc.img" 256
  run_qemu_case "gcc" "${WORK_DIR}/lx32-gcc.img" "LX32_GCC_PASS"
fi

# Workload 2: pip install from host-local PyPI simple index.
if [[ "${RUN_PIP}" -eq 1 ]]; then
  if [[ -n "${LX32_PYTHON_BIN:-}" ]]; then
    PY_BIN="${LX32_PYTHON_BIN}"
  elif [[ -x /opt/pyenv/versions/3.12.16/bin/python3.12 ]]; then
    PY_BIN="/opt/pyenv/versions/3.12.16/bin/python3.12"
  else
    PY_BIN="$(command -v python3.12 || command -v python3)"
  fi
  echo "==> Python binary: ${PY_BIN} ($("${PY_BIN}" --version 2>&1))"
  PY_PREFIX="$(dirname "$(dirname "${PY_BIN}")")"
  PY_MM="$("${PY_BIN}" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
  if [[ "${PY_MM}" != "3.12" ]]; then
    echo "error: LX32 pip requires Python 3.12 (init_launcher hardcodes python3.12), got ${PY_MM} from ${PY_BIN}" >&2
    exit 1
  fi
  PY_STDLIB="$("${PY_BIN}" -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')"
  PY_PLATSTDLIB="$("${PY_BIN}" -c 'import sysconfig; print(sysconfig.get_path("platstdlib"))')"
  PY_STAGE="${WORK_DIR}/pip-root"
  PY_SITE="${PY_STAGE}/usr/lib/python${PY_MM}/site-packages"
  mkdir -p "${PY_STAGE}/usr/bin" "${PY_SITE}" "${PY_STAGE}/usr/local/lib/python${PY_MM}/dist-packages" "${PY_STAGE}/work" "${PY_STAGE}/tmp" "${PY_STAGE}/root"
  cp "${WORK_DIR}/init" "${PY_STAGE}/init"
  cp -aL "${PY_BIN}" "${PY_STAGE}/usr/bin/python3.12"
  ln -sf python3.12 "${PY_STAGE}/usr/bin/python3"
  echo "${REG_PORT}" > "${PY_STAGE}/work/port"
  touch "${PY_STAGE}/work/run_pip"
  copy_ldd_deps "${PY_BIN}" "${PY_STAGE}"
  if [[ -f "${PY_PREFIX}/lib/libpython3.12.so.1.0" ]]; then
    cp -aL "${PY_PREFIX}/lib/libpython3.12.so.1.0" "${PY_STAGE}/usr/lib/libpython3.12.so.1.0"
  fi
  for src_lib in "${PY_STDLIB}" "${PY_PLATSTDLIB}"; do
    [[ -d "${src_lib}" ]] || continue
    (
      cd "${src_lib}"
      find . -maxdepth 4 \( -name '*.py' -o -name '*.so' \) \
        ! -path '*/__pycache__/*' ! -path './test/*' ! -path './site-packages/*' ! -path './dist-packages/*' \
        -exec cp --parents -a {} "${PY_STAGE}/usr/lib/python${PY_MM}/" \;
    )
  done
  # Stage pip package (+ dist-info) cleanly from its actual parent dir (supports dist-packages too).
  PIP_DIR="$("${PY_BIN}" -c 'import os, pip; print(os.path.dirname(pip.__file__))' 2>/dev/null || true)"
  if [[ -z "${PIP_DIR}" || ! -d "${PIP_DIR}" ]]; then
    echo "error: could not locate pip package for ${PY_BIN} (got '${PIP_DIR}')" >&2
    exit 1
  fi
  PIP_PARENT="$(dirname "${PIP_DIR}")"
  for item in "${PIP_DIR}" "${PIP_PARENT}"/pip-*.dist-info; do
    if [[ -e "${item}" ]]; then
      cp -a "${item}" "${PY_SITE}/"
    fi
  done
  # Ensure SSL/zlib/expat deps of python lib-dynload extensions exist.
  for lib in /lib/x86_64-linux-gnu/libz.so.1 /lib/x86_64-linux-gnu/libexpat.so.1 /lib/x86_64-linux-gnu/libbz2.so.1.0 /lib/x86_64-linux-gnu/liblzma.so.5 /lib/x86_64-linux-gnu/libffi.so.8; do
    copy_with_symlinks "${lib}" "${PY_STAGE}"
  done
  # Verify staged interpreter loads pip strictly from PY_STAGE without host packages.
  env -i \
    PATH="${PY_STAGE}/usr/bin:/usr/bin:/bin" \
    PYTHONHOME="${PY_STAGE}/usr" \
    PYTHONPATH="${PY_SITE}" \
    PYTHONNOUSERSITE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LD_LIBRARY_PATH="${PY_STAGE}/usr/lib:${PY_STAGE}/usr/lib/x86_64-linux-gnu:${PY_STAGE}/lib/x86_64-linux-gnu" \
    "${PY_STAGE}/usr/bin/python3.12" -S -c '
import os, pip, sys
stage = os.path.realpath(sys.argv[1]) + os.sep
pip_file = os.path.realpath(pip.__file__)
assert pip_file.startswith(stage), f"staged pip resolved outside stage: {pip_file}"
' "${PY_STAGE}"
  env -i \
    PATH="${PY_STAGE}/usr/bin:/usr/bin:/bin" \
    PYTHONHOME="${PY_STAGE}/usr" \
    PYTHONPATH="${PY_SITE}" \
    PYTHONNOUSERSITE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LD_LIBRARY_PATH="${PY_STAGE}/usr/lib:${PY_STAGE}/usr/lib/x86_64-linux-gnu:${PY_STAGE}/lib/x86_64-linux-gnu" \
    "${PY_STAGE}/usr/bin/python3.12" -S -m pip --version
  pack_fixture "${PY_STAGE}" "${WORK_DIR}/lx32-pip.img" 192
  run_qemu_case "pip" "${WORK_DIR}/lx32-pip.img" "LX32_PIP_PASS"
  verify_registry_hits "pip" \
    "/pypi/simple/skyu-pkg/" \
    "/pypi/packages/skyu_pkg-0.1.0-py3-none-any.whl"
fi

# Workload 3: npm install from host-local npm HTTP registry.
if [[ "${RUN_NPM}" -eq 1 ]]; then
  NODE_BIN="${LX32_NODE_BIN:-$(command -v node || echo /opt/nvm/current/bin/node)}"
  NPM_CLI="$(readlink -f "$(command -v npm)")"
  NPM_DIR="${LX32_NPM_DIR:-$(dirname "$(dirname "${NPM_CLI}")")}"
  echo "==> Node binary: ${NODE_BIN} ($("${NODE_BIN}" --version 2>&1)), npm dir: ${NPM_DIR}"
  NPM_STAGE="${WORK_DIR}/npm-root"
  mkdir -p "${NPM_STAGE}/usr/bin" "${NPM_STAGE}/usr/lib/node_modules/npm" "${NPM_STAGE}/work/npm_app" "${NPM_STAGE}/tmp" "${NPM_STAGE}/root"
  cp "${WORK_DIR}/init" "${NPM_STAGE}/init"
  cp -aL "${NODE_BIN}" "${NPM_STAGE}/usr/bin/node"
  cp -a "${NPM_DIR}/." "${NPM_STAGE}/usr/lib/node_modules/npm/"
  copy_ldd_deps "${NODE_BIN}" "${NPM_STAGE}"
  echo "${REG_PORT}" > "${NPM_STAGE}/work/port"
  cat > "${NPM_STAGE}/work/npm_app/package.json" <<'JSON'
{
  "name": "lx32-npm-app",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "skyu-greet": "0.1.0"
  }
}
JSON
  pack_fixture "${NPM_STAGE}" "${WORK_DIR}/lx32-npm.img" 320
  run_qemu_case "npm" "${WORK_DIR}/lx32-npm.img" "LX32_NPM_PASS"
  verify_registry_hits "npm" \
    "/npm/skyu-greet" \
    "/npm/skyu-greet/-/skyu-greet-0.1.0.tgz"
fi

# Workload 4: cargo build from host-local Cargo sparse HTTP registry.
if [[ "${RUN_CARGO}" -eq 1 ]]; then
  CARGO_STAGE="${WORK_DIR}/cargo-root"
  mkdir -p "${CARGO_STAGE}/work/cargo_app/.cargo" "${CARGO_STAGE}/work/cargo_app/src"
  stage_rust_toolchain "${CARGO_STAGE}"
  echo "${REG_PORT}" > "${CARGO_STAGE}/work/port"
  cat > "${CARGO_STAGE}/work/cargo_app/.cargo/config.toml" <<TOML
[registries.lx32]
index = "sparse+http://192.168.76.2:${REG_PORT}/cargo/index/"
TOML
  cat > "${CARGO_STAGE}/work/cargo_app/Cargo.toml" <<'TOML'
[package]
name = "cargo_app"
version = "0.1.0"
edition = "2021"

[dependencies]
skyu_dep = { version = "0.1.0", registry = "lx32" }
TOML
  cat > "${CARGO_STAGE}/work/cargo_app/src/main.rs" <<'RS'
fn main() {
    let v = skyu_dep::skyu_answer(6);
    assert_eq!(v, 42);
    println!("LX32_CARGO_RESULT={v}");
}
RS
  pack_fixture "${CARGO_STAGE}" "${WORK_DIR}/lx32-cargo.img" 768
  run_qemu_case "cargo" "${WORK_DIR}/lx32-cargo.img" "LX32_CARGO_PASS"
  verify_registry_hits "cargo" \
    "/cargo/index/config.json" \
    "/cargo/index/sk/yu/skyu_dep" \
    "/cargo/crates/skyu_dep/0.1.0/download"
fi

# Workload 5: cargo build of several crates, with one job per CPU of the guest and no network.
if [[ "${RUN_PARALLEL}" -eq 1 ]]; then
  PARALLEL_STAGE="${WORK_DIR}/parallel-root"
  mkdir -p "${PARALLEL_STAGE}/work"
  stage_rust_toolchain "${PARALLEL_STAGE}"
  python3 "${REPO_ROOT}/tests/lx32-builds/make_workspace.py" "${PARALLEL_STAGE}/work/parallel_app"
  pack_fixture "${PARALLEL_STAGE}" "${WORK_DIR}/lx32-parallel.img" 768
  run_qemu_case "parallel" "${WORK_DIR}/lx32-parallel.img" "LX32_PARALLEL_PASS"
fi

echo "LX32-runtime-builds QEMU checks passed (${PROFILE})."
