#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LINKER_SCRIPT="${REPO_ROOT}/crates/cvm-hv/linker.ld"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
EXPECTED_BANNER="cvm-hv: PVH boot ok (64-bit long mode)"
EXPECTED_ENTRY_AREA_BANNER="cvm-hv: entry area core 0 ok"
EXPECTED_SYSCALL_BANNER="cvm-hv: syscall trampoline ok"
EXPECTED_EVENTS_TIMER_BANNER="cvm-hv: events/timer/pv-clock ok"
EXPECTED_P0_GATE_BANNER="cvm-hv: p0 gate/event inject ok"
EXPECTED_BOUNCE_IO_BANNER="cvm-hv: L0_SWIOTLB bounce io ok"
EXPECTED_HV30_BANNER="cvm-hv: hv30 hypercall conformance ok"
EXPECTED_EXIT=33 # (EXIT_SUCCESS (0x10) << 1) | 1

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

# Build HV30 conformance test guest ELF (`ostd-hv` + `frame-mock::contract`).
HV30_GUEST_LINKER_SCRIPT="${REPO_ROOT}/crates/ostd-hv/agent-kernel.ld"
cargo rustc \
  --manifest-path "${MANIFEST_PATH}" \
  -p ostd-hv \
  --target x86_64-unknown-none \
  --features hv30-guest \
  --bin hv30-guest \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${HV30_GUEST_LINKER_SCRIPT}" \
  -C link-arg=-no-pie

export HV30_GUEST_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/hv30-guest"
if [[ ! -f "${HV30_GUEST_ELF}" ]]; then
  echo "error: built HV30 guest ELF not found at ${HV30_GUEST_ELF}" >&2
  exit 1
fi

cargo rustc \
  --manifest-path "${MANIFEST_PATH}" \
  -p cvm-hv \
  --target x86_64-unknown-none \
  --features hv30-conformance \
  --bin cvm-hv \
  "${CARGO_PROFILE_ARGS[@]}" \
  -- \
  -C relocation-model=static \
  -C link-arg=-T"${LINKER_SCRIPT}" \
  -C link-arg=-no-pie

KERNEL_ELF="${TARGET_DIR}/x86_64-unknown-none/${PROFILE}/cvm-hv"
if [[ ! -f "${KERNEL_ELF}" ]]; then
  echo "error: built kernel ELF not found at ${KERNEL_ELF}" >&2
  exit 1
fi

# Verify ELF contains a PT_NOTE segment with Xen PVH note type 18 (XEN_ELFNOTE_PHYS32_ENTRY).
python3 - "${KERNEL_ELF}" <<'PY'
import struct
import sys

path = sys.argv[1]
with open(path, "rb") as f:
    data = f.read()

if len(data) < 64 or data[:4] != b"\x7fELF":
    sys.exit("error: not an ELF file")

ei_class = data[4]
ei_data = data[5]
if ei_class != 2 or ei_data != 1:
    sys.exit(f"error: expected ELF64 little-endian, got class={ei_class} data={ei_data}")

e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)

PT_NOTE = 4
XEN_ELFNOTE_PHYS32_ENTRY = 18
found_pt_note = False
found_pvh_note = False
entry_addr = None

for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
        struct.unpack_from("<IIQQQQQQ", data, off)
    )
    if p_type != PT_NOTE:
        continue
    found_pt_note = True
    cur = p_offset
    end = p_offset + p_filesz
    while cur + 12 <= end:
        namesz, descsz, note_type = struct.unpack_from("<III", data, cur)
        cur += 12
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if cur + name_aligned + desc_aligned > end:
            break
        name = data[cur : cur + namesz].rstrip(b"\x00")
        desc = data[cur + name_aligned : cur + name_aligned + descsz]
        cur += name_aligned + desc_aligned
        if name == b"Xen" and note_type == XEN_ELFNOTE_PHYS32_ENTRY and descsz == 4:
            found_pvh_note = True
            entry_addr = struct.unpack("<I", desc)[0]
            break

if not found_pt_note:
    sys.exit("error: ELF has no PT_NOTE segment")
if not found_pvh_note:
    sys.exit("error: ELF PT_NOTE is missing Xen XEN_ELFNOTE_PHYS32_ENTRY (type 18, descsz 4)")

print(f"verified PVH ELF note: XEN_ELFNOTE_PHYS32_ENTRY={entry_addr:#x}")
PY

OUT_FILE="$(mktemp)"
trap 'rm -f "${OUT_FILE}"' EXIT

set +e
timeout 30 qemu-system-x86_64 \
  -machine q35 \
  -cpu max,vendor=GenuineIntel \
  -smp 2,sockets=1,cores=2,threads=1 \
  -accel tcg \
  -m 256M \
  -nographic \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -kernel "${KERNEL_ELF}" \
  < /dev/null > "${OUT_FILE}" 2>&1
QEMU_EXIT=$?
set -e

echo "--- QEMU output (exit=${QEMU_EXIT}) ---"
cat "${OUT_FILE}"
echo "--- end QEMU output ---"

if [[ "${QEMU_EXIT}" -eq 124 ]]; then
  echo "error: QEMU timed out after 30s" >&2
  exit 1
fi

if [[ "${QEMU_EXIT}" -ne "${EXPECTED_EXIT}" ]]; then
  echo "error: expected QEMU exit code ${EXPECTED_EXIT} (EXIT_SUCCESS), got ${QEMU_EXIT}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_BANNER}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_ENTRY_AREA_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_ENTRY_AREA_BANNER}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_SYSCALL_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_SYSCALL_BANNER}" >&2
  exit 1
fi

EXPECTED_RUN_USER_BANNER="cvm-hv: run_user_asid cpl3 ok"
if ! grep -qF "${EXPECTED_RUN_USER_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_RUN_USER_BANNER}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_EVENTS_TIMER_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_EVENTS_TIMER_BANNER}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_P0_GATE_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_P0_GATE_BANNER}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_BOUNCE_IO_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_BOUNCE_IO_BANNER}" >&2
  exit 1
fi

if ! grep -qF "${EXPECTED_HV30_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_HV30_BANNER}" >&2
  exit 1
fi

EXPECTED_LIFECYCLE_BANNER="cvm-hv: partition lifecycle ok"
if ! grep -qF "${EXPECTED_LIFECYCLE_BANNER}" "${OUT_FILE}"; then
  echo "error: serial output missing expected banner: ${EXPECTED_LIFECYCLE_BANNER}" >&2
  exit 1
fi

echo "HV01/HV04/HV06/HV14/HV15/HV17/HV18/HV19/HV30 QEMU PVH boot + entry area + syscall + run_user_asid + events/timer/pv-clock + p0 gate/event inject + L0_SWIOTLB bounce io + partition lifecycle + hv30 hypercall conformance check passed (${PROFILE}, exit=${QEMU_EXIT})."
