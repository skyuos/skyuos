#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
LOCKFILE="${LX31C_LOCKFILE:-${REPO_ROOT}/tests/lx31c-musl/alpine-v3.21-x86_64.sha256}"
MIRROR_OVERRIDE="${LX31C_MIRROR:-}"
CACHE_DIR="${LX31C_CACHE_DIR:-/tmp/lx31c-alpine-cache}"
EXPLICIT_STAGE_DIR="${LX31C_STAGE_DIR:-}"
EXPECTED_MARKER="IT02_FIRST_BOOT_MARKER"
EXPECTED_BANNER="cvm-hv: IT02 first boot ok"
EXPECTED_EXIT=33 # (EXIT_SUCCESS (0x10) << 1) | 1
IT02_DEK_HEX="495430325f464958545552455f44454b9173553719fbddbf20426486a8caec0e"
PINNED_ALPINE="v3.21 (musl-1.2.5-r12, python3-3.12.16-r0, nodejs-22.23.5-r0)"

MODE="run"
PROFILE="debug"
CARGO_PROFILE_ARGS=()
RUN_FPSTATE=1
RUN_PYTHON=1
RUN_NODE=1
TIMEOUT_SECS="${LX31C_QEMU_TIMEOUT:-360}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify-only)
      MODE="verify"
      shift
      ;;
    --stage-only)
      MODE="stage"
      shift
      ;;
    --release)
      PROFILE="release"
      CARGO_PROFILE_ARGS=(--release)
      shift
      ;;
    --only)
      shift
      RUN_FPSTATE=0
      RUN_PYTHON=0
      RUN_NODE=0
      case "${1:-}" in
        fpstate) RUN_FPSTATE=1 ;;
        python) RUN_PYTHON=1 ;;
        node) RUN_NODE=1 ;;
        *)
          echo "error: --only expects 'fpstate', 'python', or 'node'" >&2
          exit 2
          ;;
      esac
      shift
      ;;
    *)
      echo "usage: $0 [--verify-only|--stage-only] [--release] [--only fpstate|python|node]" >&2
      exit 2
      ;;
  esac
done

WORK_DIR="$(mktemp -d)"
HTTP_PID=""
STAGE_CREATED_OUTSIDE_WORK=0
STAGE_SUCCEEDED=0
cleanup() {
  if [[ -n "${HTTP_PID}" ]]; then
    kill "${HTTP_PID}" >/dev/null 2>&1 || true
    wait "${HTTP_PID}" >/dev/null 2>&1 || true
  fi
  if [[ "${STAGE_CREATED_OUTSIDE_WORK}" -eq 1 && "${STAGE_SUCCEEDED}" -eq 0 && -n "${STAGE_DIR:-}" ]]; then
    rm -rf "${STAGE_DIR}"
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

if [[ -n "${EXPLICIT_STAGE_DIR}" ]]; then
  STAGE_DIR="${EXPLICIT_STAGE_DIR}"
  mkdir -p "${STAGE_DIR}"
elif [[ "${MODE}" == "stage" ]]; then
  STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lx31c-alpine-rootfs.XXXXXX")"
  STAGE_CREATED_OUTSIDE_WORK=1
else
  STAGE_DIR="${WORK_DIR}/alpine-rootfs"
  mkdir -p "${STAGE_DIR}"
fi

echo "==> LX31c Alpine musl pin: ${PINNED_ALPINE}"

STAGE_ARGS=(
  --lockfile "${LOCKFILE}"
  --cache-dir "${CACHE_DIR}"
  --out-root "${STAGE_DIR}"
)
if [[ -n "${MIRROR_OVERRIDE}" ]]; then
  STAGE_ARGS+=(--mirror "${MIRROR_OVERRIDE}")
fi
if [[ "${MODE}" == "verify" ]]; then
  STAGE_ARGS+=(--verify-only)
  python3 -m unittest "${REPO_ROOT}/tests/lx31c-musl/test_stage_alpine_musl.py"
fi

python3 "${REPO_ROOT}/tests/lx31c-musl/stage_alpine_musl.py" "${STAGE_ARGS[@]}"
cp "${REPO_ROOT}/tests/lx31c-musl/py_musl_smoke.py" "${STAGE_DIR}/py_musl_smoke.py"
cp "${REPO_ROOT}/tests/lx31c-musl/node_musl_smoke.js" "${STAGE_DIR}/node_musl_smoke.js"
if [[ "${MODE}" != "run" ]]; then
  STAGE_SUCCEEDED=1
  echo "LX31c Alpine musl staging ready at ${STAGE_DIR}"
  exit 0
fi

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

# 1. Compile freestanding /init launcher and static fpstate/timerfd/futex probe.
echo "==> Compiling LX31c /init launcher and fpstate_signal_probe"
CC="${CC:-gcc}"
CC_PROBE="${WORK_DIR}/cc-probe"
CFLAGS=(
  -march=x86-64 -mtune=generic
  -static -nostdlib -ffreestanding -fno-pic -fno-pie
  -fno-stack-protector -fno-asynchronous-unwind-tables -fcf-protection=none
  -mno-red-zone -mno-mmx -mno-sse -mno-sse2
  -O2 -Wall -Wextra -Werror
  -Wl,-z,noexecstack -Wl,-z,separate-code -Wl,-z,max-page-size=4096
  -Wl,--build-id=none -Wl,-T,"${REPO_ROOT}/tests/lx30-ltp/user.ld"
)
if printf '' | "${CC}" -x c -c - -fno-tree-loop-distribute-patterns -o "${CC_PROBE}.o" 2>/dev/null; then
  CFLAGS+=(-fno-tree-loop-distribute-patterns)
fi
if printf 'void _start(void){}\n' | "${CC}" -x c - -static -nostdlib -no-pie -Werror -o "${CC_PROBE}" 2>/dev/null; then
  CFLAGS+=(-no-pie)
fi
rm -f "${CC_PROBE}" "${CC_PROBE}.o"
"${CC}" "${CFLAGS[@]}" "${REPO_ROOT}/tests/lx31c-musl/init_launcher.c" -o "${WORK_DIR}/init"
"${CC}" -O2 -Wall -Wextra -Werror -static "${REPO_ROOT}/tests/lx31c-musl/fpstate_signal_probe.c" \
  -o "${WORK_DIR}/fpstate_signal_probe"

# 2. Build p0-kernel, agent-kernel (xl-heap), cvm-hv (lx32-build-guest), and it02-fixture.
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

echo "==> Building agent-kernel (${PROFILE}, x86_64-unknown-none, xl-heap)"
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

# 3. Start host-local HTTP probe server for live virtio-net-pci tests.
PORT_FILE="${WORK_DIR}/http_port.txt"
python3 - "${PORT_FILE}" <<'PY' &
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"LX31C_NET_OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PY
HTTP_PID=$!
for _ in $(seq 1 50); do
  [[ -s "${PORT_FILE}" ]] && break
  sleep 0.1
done
HTTP_PORT="$(cat "${PORT_FILE}")"
GUEST_HTTP_URL="http://192.168.76.2:${HTTP_PORT}/lx31c"
echo "==> Started host-local HTTP probe server at 127.0.0.1:${HTTP_PORT} (guest: ${GUEST_HTTP_URL})"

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
  local summary_line="$3"
  local out_file="${WORK_DIR}/qemu-${label}.log"
  local t0 t1
  t0="$(date +%s)"

  echo "==> Booting ${label} in QEMU (-m 1536M, live virtio-net-pci, timeout=${TIMEOUT_SECS}s)"
  set +e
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
    < /dev/null > "${out_file}" 2>&1
  local qemu_exit=$?
  set -e
  t1="$(date +%s)"

  echo "--- QEMU COM1 output (${label}, exit=${qemu_exit}, elapsed=$((t1 - t0))s) ---"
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
  for needle in "${summary_line}" "LX31C_SUITE_OK" "${EXPECTED_MARKER}" "${EXPECTED_BANNER}"; do
    if ! grep -qF "${needle}" "${clean_out}"; then
      echo "error: ${label}: COM1 output missing '${needle}'" >&2
      exit 1
    fi
  done
}

# 4. Run fpstate_signal_probe.
if [[ "${RUN_FPSTATE}" -eq 1 ]]; then
  FP_STAGE="${WORK_DIR}/fp-root"
  mkdir -p "${FP_STAGE}/smoke" "${FP_STAGE}/tmp"
  cp "${WORK_DIR}/init" "${FP_STAGE}/init"
  cp "${WORK_DIR}/fpstate_signal_probe" "${FP_STAGE}/smoke/fpstate_signal_probe"
  echo "==> Packing fpstate_signal_probe encrypted FS28 SnapFS image (16M)"
  "${FIXTURE_BIN}" "${WORK_DIR}/lx31c-fpstate.img" --size 16M --root-dir "${FP_STAGE}" --force
  run_qemu_case "fpstate" "${WORK_DIR}/lx31c-fpstate.img" "LX31C_FPSTATE_SUMMARY: PASS"
fi

# 5. Run unmodified Alpine musl Python 3.12 (with timerfd + live virtio-net-pci HTTP GET).
if [[ "${RUN_PYTHON}" -eq 1 ]]; then
  PY_STAGE="${WORK_DIR}/py-musl-root"
  mkdir -p "${PY_STAGE}/smoke" "${PY_STAGE}/tmp"
  cp -a "${STAGE_DIR}/." "${PY_STAGE}/"
  rm -f "${PY_STAGE}/usr/bin/node" "${PY_STAGE}/py_musl_smoke.py" "${PY_STAGE}/node_musl_smoke.js"
  cp "${WORK_DIR}/init" "${PY_STAGE}/init"
  cp "${REPO_ROOT}/tests/lx31c-musl/py_musl_smoke.py" "${PY_STAGE}/smoke/py_musl_smoke.py"
  printf '%s\n' "${GUEST_HTTP_URL}" > "${PY_STAGE}/smoke/http_url.txt"
  echo "==> Packing Alpine musl Python 3.12 encrypted FS28 SnapFS image (192M)"
  "${FIXTURE_BIN}" "${WORK_DIR}/lx31c-python-musl.img" --size 192M --root-dir "${PY_STAGE}" --force
  run_qemu_case "musl-python3.12" "${WORK_DIR}/lx31c-python-musl.img" "LX31C_PY_MUSL_SUMMARY: 5/5 TPASS"
fi

# 6. Run unmodified Alpine musl Node.js 22 (with live virtio-net-pci HTTP GET).
if [[ "${RUN_NODE}" -eq 1 ]]; then
  NODE_STAGE="${WORK_DIR}/node-musl-root"
  mkdir -p "${NODE_STAGE}/smoke" "${NODE_STAGE}/tmp"
  cp -a "${STAGE_DIR}/." "${NODE_STAGE}/"
  rm -f "${NODE_STAGE}/usr/bin/python3.12" "${NODE_STAGE}/usr/bin/python3" "${NODE_STAGE}/py_musl_smoke.py" "${NODE_STAGE}/node_musl_smoke.js"
  cp "${WORK_DIR}/init" "${NODE_STAGE}/init"
  cp "${REPO_ROOT}/tests/lx31c-musl/node_musl_smoke.js" "${NODE_STAGE}/smoke/node_musl_smoke.js"
  printf '%s\n' "${GUEST_HTTP_URL}" > "${NODE_STAGE}/smoke/http_url.txt"
  echo "==> Packing Alpine musl Node.js 22 encrypted FS28 SnapFS image (256M)"
  "${FIXTURE_BIN}" "${WORK_DIR}/lx31c-node-musl.img" --size 256M --root-dir "${NODE_STAGE}" --force
  run_qemu_case "musl-node22" "${WORK_DIR}/lx31c-node-musl.img" "LX31C_NODE_MUSL_SUMMARY: 5/5 TPASS"
fi
