#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${REPO_ROOT}"

CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo rustc --locked \
    -p ostd-hv \
    --features agent-kernel \
    --target x86_64-unknown-none \
    --bin agent-kernel \
    -- \
    -C relocation-model=static \
    -C link-arg=-Tcrates/ostd-hv/agent-kernel.ld \
    -C link-arg=-no-pie

TARGET_DIR="$(
    cargo metadata --no-deps --format-version 1 \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
)"

python3 - "${TARGET_DIR}/x86_64-unknown-none/debug/agent-kernel" <<'PY'
import struct, sys

path = sys.argv[1]
data = open(path, "rb").read()
assert data[:4] == b"\x7fELF", "not ELF"
assert data[4] == 2 and data[5] == 1 and data[6] == 1, "bad ELF class/endian/version"
(
    e_type,
    e_machine,
    e_version,
    e_entry,
    e_phoff,
    _e_shoff,
    _e_flags,
    _e_ehsize,
    e_phentsize,
    e_phnum,
) = struct.unpack_from("<HHIQQQIHHH", data, 16)
assert e_type == 2, f"expected ET_EXEC(2), got {e_type}"
assert e_machine == 62, f"expected EM_X86_64(62), got {e_machine}"
assert e_version == 1 and e_phnum > 0

USER_VA_LIMIT = 0x0000_8000_0000_0000
KERNEL_TYPED_LEN = 16 * 1024 * 1024
segs = []
entry_exec = False
for i in range(e_phnum):
    p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
        "<IIQQQQQQ", data, e_phoff + i * e_phentsize
    )
    if p_type != 1:
        continue
    assert p_memsz > 0 and (p_flags & 7) != 0 and (p_flags & 3) != 3
    assert p_filesz <= p_memsz and p_offset + p_filesz <= len(data)
    assert p_vaddr + p_memsz <= USER_VA_LIMIT
    if p_align > 1:
        assert (p_align & (p_align - 1)) == 0
        assert ((p_vaddr ^ p_offset) & (p_align - 1)) == 0
    ps = p_vaddr & ~0xFFF
    pe = (p_vaddr + p_memsz + 0xFFF) & ~0xFFF
    for _j, prev_s, prev_e in segs:
        assert not (ps < prev_e and prev_s < pe), "overlapping PT_LOAD segments"
    segs.append((i, ps, pe))
    if (p_flags & 1) and p_vaddr <= e_entry < p_vaddr + p_memsz:
        entry_exec = True
    perm = ("R" if p_flags & 4 else "-") + ("W" if p_flags & 2 else "-") + ("X" if p_flags & 1 else "-")
    print(f"PT_LOAD[{i}] {perm} {p_vaddr:#x}..{p_vaddr+p_memsz:#x} (pages {ps:#x}..{pe:#x}, off {p_offset:#x}, filesz {p_filesz:#x})")

assert entry_exec, "entry point not inside executable segment"
max_end = max(e for _, _, e in segs)
print(f"HV09 PASS: e_entry={e_entry:#x} max_page_end={max_end:#x} ({max_end / (1024 * 1024):.2f} MiB <= 16.00 MiB)")
assert max_end <= KERNEL_TYPED_LEN, f"exceeds 16 MiB: {max_end:#x}"
PY
