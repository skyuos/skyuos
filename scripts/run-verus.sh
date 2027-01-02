#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

# The slowest ones come first, so that the last ones to end are short.
VERUS_FILES=(
    "verify/verus/snapfs_crash_atomicity.rs"
    "verify/verus/hv_p0_gate_lifecycle.rs"
    "verify/verus/snapfs_send_recv.rs"
    "verify/verus/hv_mmu_bounds.rs"
    "verify/verus/linux_abi_fd_task.rs"
    "verify/verus/hv_context_quantum.rs"
    "verify/verus/snapfs_block_conservation.rs"
    "verify/verus/hv_pte_confinement.rs"
    "verify/verus/smoke.rs"
    "verify/verus/hv_disjointness.rs"
    "verify/verus/hv_entry_return.rs"
    "verify/verus/hv_tlb_shootdown.rs"
    "verify/verus/hv_swiotlb_confinement.rs"
    "verify/verus/snapfs_pool_model.rs"
    "verify/verus/virtio_ring_progress.rs"
    "verify/verus/ostd_hv_frame.rs"
    "verify/verus/io_dual_check_flush.rs"
)

resolve_abs_path() {
    local p="$1"
    local dir base
    dir="$(cd "$(dirname "${p}")" && pwd -P)"
    base="$(basename "${p}")"
    printf '%s/%s\n' "${dir}" "${base}"
}

locate_verus() {
    if [[ -n "${VERUS_BIN:-}" ]]; then
        if [[ -x "${VERUS_BIN}" ]]; then
            resolve_abs_path "${VERUS_BIN}"
            return 0
        fi
        echo "error: VERUS_BIN is set to '${VERUS_BIN}', which is not executable" >&2
        exit 1
    fi

    local default_bin="${VERUS_HOME:-${HOME}/.local/verus-${VERUS_VERSION}}/verus-x86-linux/verus"
    if [[ -x "${default_bin}" ]]; then
        resolve_abs_path "${default_bin}"
        return 0
    fi

    if command -v verus >/dev/null 2>&1; then
        resolve_abs_path "$(command -v verus)"
        return 0
    fi

    echo "error: could not locate verus binary (set VERUS_BIN, set VERUS_HOME, run scripts/install-verus.sh, or add to PATH)" >&2
    exit 1
}

VERUS="$(locate_verus)"
version_output="$("${VERUS}" --version 2>/dev/null || true)"
actual_version="$(printf '%s\n' "${version_output}" | sed -n 's/^[[:space:]]*Version:[[:space:]]*//p' | head -n 1)"

if [[ "${actual_version}" != "${VERUS_VERSION}" ]]; then
    echo "error: Verus version mismatch at '${VERUS}': expected '${VERUS_VERSION}', got '${actual_version:-unknown}'" >&2
    exit 1
fi

echo "Using Verus: ${VERUS}"
printf '%s\n' "${version_output}"

# Verifies one file, and then prints all of its output at once.
verify_file() {
    local file="$1" log="${LOG_DIR}/${1##*/}.log" status=0 start="${SECONDS}"
    (cd "${REPO_ROOT}" && "${VERUS}" "${file}") > "${log}" 2>&1 || status=1
    if (( status == 0 )); then
        echo "Verified ${file} in $(( SECONDS - start )) s" >> "${log}"
    else
        echo "error: ${file} failed" >> "${log}"
    fi
    flock "${LOG_DIR}/lock" cat "${log}"
    return "${status}"
}

# One file per CPU at a time. All of them run, even if one fails.
JOBS="${VERIFY_JOBS:-$(nproc)}"
LOG_DIR="$(mktemp -d)"
trap 'rm -rf "${LOG_DIR}"' EXIT
export VERUS REPO_ROOT LOG_DIR
export -f verify_file
echo "Verifying ${#VERUS_FILES[@]} files, up to ${JOBS} at a time..."
if ! printf '%s\0' "${VERUS_FILES[@]}" | xargs -0 -n 1 -P "${JOBS}" bash -c 'verify_file "$1"' _; then
    echo "error: not all Verus files were verified, see above" >&2
    exit 1
fi

echo "Checking HV44 mirrored constants against cvm-hv and hv-abi..."
python3 - "${REPO_ROOT}" <<'PY'
import ast, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
sources = [
    root / "crates/hv-abi/src/hypercall.rs",
    root / "crates/hv-abi/src/shared.rs",
    root / "crates/cvm-hv/src/partition_map.rs",
    root / "crates/cvm-hv/src/smp.rs",
    root / "crates/cvm-hv/src/exceptions.rs",
    root / "crates/cvm-hv/src/syscall.rs",
    root / "crates/cvm-hv/src/context_switch.rs",
]
verus_file = root / "verify/verus/hv_context_quantum.rs"

const_re = re.compile(r"^\s*pub\s+const\s+([A-Z0-9_]+)\s*:\s*[a-z0-9_]+\s*=\s*(.+?);\s*$", re.M | re.S)
int_suffix_re = re.compile(r"\b(0[xXbBoO][0-9a-fA-F_]+|[0-9][0-9_]*)(u8|u16|u32|u64|usize)\b")

def parse_consts(path: pathlib.Path) -> dict[str, str]:
    text = path.read_text()
    # Strip line comments so expressions don't accidentally swallow comment text.
    text = re.sub(r"//.*", "", text)
    out = {}
    for m in const_re.finditer(text):
        name, expr = m.group(1), " ".join(m.group(2).split())
        out.setdefault(name, expr)
    return out

def safe_eval(expr: str, env: dict[str, int]) -> int:
    cleaned = int_suffix_re.sub(r"\1", expr)
    tree = ast.parse(cleaned, mode="eval")
    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name) and node.id in env:
            return env[node.id]
        if isinstance(node, ast.BinOp):
            l, r = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.BitOr): return l | r
            if isinstance(node.op, ast.BitAnd): return l & r
            if isinstance(node.op, ast.LShift): return l << r
            if isinstance(node.op, ast.RShift): return l >> r
            if isinstance(node.op, ast.Add): return l + r
            if isinstance(node.op, ast.Sub): return l - r
            if isinstance(node.op, ast.Mult): return l * r
        raise ValueError(f"unsupported expression: {expr!r}")
    return ev(tree)

def resolve_all(raw: dict[str, str]) -> dict[str, int]:
    vals: dict[str, int] = {}
    for _ in range(8):
        progressed = False
        for k, v in raw.items():
            if k in vals:
                continue
            try:
                vals[k] = safe_eval(v, vals)
                progressed = True
            except (SyntaxError, ValueError, KeyError):
                pass
        if not progressed:
            break
    return vals

src_raw: dict[str, str] = {}
for p in sources:
    for k, v in parse_consts(p).items():
        src_raw.setdefault(k, v)
src_vals = resolve_all(src_raw)
verus_vals = resolve_all(parse_consts(verus_file))

checked = [
    "PAGE_SIZE", "USER_VA_LIMIT", "CR3_ADDR_MASK", "MAX_PARTITIONS",
    "HOST_QUANTUM_NS", "EV_TIMER", "EV_ALL_VALID",
    "RFLAGS_ALWAYS_1", "RFLAGS_TF", "RFLAGS_IF", "RFLAGS_IOPL_MASK",
    "RFLAGS_NT", "RFLAGS_RF", "RFLAGS_AC", "RFLAGS_SYSRET_FORBIDDEN_MASK",
    "XSAVE_AREA_ALIGN", "XSAVE_MIN_SIZE", "XSAVE_AVX_SIZE",
    "XSAVE_AVX512_SIZE", "XSAVE_MAX_AREA_SIZE",
    "DEFAULT_FCW", "DEFAULT_MXCSR", "DEFAULT_MXCSR_MASK",
    "XCR0_X87", "XCR0_SSE", "XCR0_AVX", "XCR0_OPMASK",
    "XCR0_ZMM_HI256", "XCR0_HI16_ZMM", "XCR0_AVX512_MASK", "XCR0_SUPPORTED_MASK",
]

errors = []
for name in checked:
    if name not in src_vals:
        errors.append(f"missing source constant: {name}")
    elif name not in verus_vals:
        errors.append(f"missing Verus constant: {name}")
    elif src_vals[name] != verus_vals[name]:
        errors.append(f"constant drift for {name}: source={src_vals[name]:#x}, verus={verus_vals[name]:#x}")

if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    sys.exit(1)
print(f"HV44 constants drift check OK ({len(checked)} constants matched)")
PY

echo "Checking HV43 mirrored constants against cvm-hv and hv-abi..."
python3 - "${REPO_ROOT}" <<'PY'
import ast, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
sources = [
    root / "crates/hv-abi/src/hypercall.rs",
    root / "crates/cvm-hv/src/entry_area.rs",
    root / "crates/cvm-hv/src/exceptions.rs",
    root / "crates/cvm-hv/src/syscall.rs",
    root / "crates/cvm-hv/src/snp.rs",
    root / "crates/cvm-hv/src/tdx.rs",
]
verus_file = root / "verify/verus/hv_entry_return.rs"

const_re = re.compile(r"^\s*pub\s+const\s+([A-Z0-9_]+)\s*:\s*[a-z0-9_]+\s*=\s*(.+?);\s*$", re.M | re.S)
int_suffix_re = re.compile(r"\b(0[xXbBoO][0-9a-fA-F_]+|[0-9][0-9_]*)(u8|u16|u32|u64|usize)\b")
as_cast_re = re.compile(r"\s+as\s+(u8|u16|u32|u64|usize)\b")

def parse_consts(path: pathlib.Path) -> dict[str, str]:
    text = re.sub(r"//.*", "", path.read_text())
    out = {}
    for m in const_re.finditer(text):
        name, expr = m.group(1), " ".join(m.group(2).split())
        out.setdefault(name, expr)
    return out

def safe_eval(expr: str, env: dict[str, int]) -> int:
    cleaned = as_cast_re.sub("", int_suffix_re.sub(r"\1", expr))
    tree = ast.parse(cleaned, mode="eval")
    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name) and node.id in env:
            return env[node.id]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and len(node.args) == 1:
            a = ev(node.args[0])
            if node.func.id == "pml4_index": return (a >> 39) & 0x1FF
            if node.func.id == "pdpt_index": return (a >> 30) & 0x1FF
            if node.func.id == "pd_index": return (a >> 21) & 0x1FF
        if isinstance(node, ast.BinOp):
            l, r = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.BitOr): return l | r
            if isinstance(node.op, ast.BitAnd): return l & r
            if isinstance(node.op, ast.LShift): return l << r
            if isinstance(node.op, ast.RShift): return l >> r
            if isinstance(node.op, ast.Add): return l + r
            if isinstance(node.op, ast.Sub): return l - r
            if isinstance(node.op, ast.Mult): return l * r
        raise ValueError(f"unsupported expression: {expr!r}")
    return ev(tree)

def resolve_all(raw: dict[str, str]) -> dict[str, int]:
    vals: dict[str, int] = {}
    for _ in range(10):
        progressed = False
        for k, v in raw.items():
            if k in vals:
                continue
            try:
                vals[k] = safe_eval(v, vals)
                progressed = True
            except (SyntaxError, ValueError, KeyError):
                pass
        if not progressed:
            break
    return vals

src_raw: dict[str, str] = {}
for p in sources:
    for k, v in parse_consts(p).items():
        src_raw.setdefault(k, v)
src_vals = resolve_all(src_raw)
verus_raw = parse_consts(verus_file)
verus_vals = resolve_all(verus_raw)

unresolved = sorted(set(verus_raw.keys()) - set(verus_vals.keys()))
if unresolved:
    for name in unresolved:
        print(f"error: unresolved HV43 Verus constant initializer: {name} = {verus_raw[name]!r}", file=sys.stderr)
    sys.exit(1)

checked = sorted(verus_vals.keys())
if not checked:
    print("error: no HV43 constants parsed from verus file", file=sys.stderr)
    sys.exit(1)

errors = []
for name in checked:
    if name not in src_vals:
        errors.append(f"missing source constant: {name}")
    elif src_vals[name] != verus_vals[name]:
        errors.append(f"constant drift for {name}: source={src_vals[name]:#x}, verus={verus_vals[name]:#x}")

if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    sys.exit(1)
print(f"HV43 constants drift check OK ({len(checked)} constants matched)")
PY

echo "Checking HV45 mirrored constants against cvm-hv and hv-abi..."
python3 - "${REPO_ROOT}" <<'PY'
import ast, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
sources = [
    root / "crates/hv-abi/src/hypercall.rs",
    root / "crates/cvm-hv/src/partition_map.rs",
    root / "crates/cvm-hv/src/page_table.rs",
    root / "crates/cvm-hv/src/bounce_io.rs",
    root / "crates/cvm-hv/src/snp.rs",
    root / "crates/cvm-hv/src/tdx.rs",
]
verus_file = root / "verify/verus/hv_swiotlb_confinement.rs"

const_re = re.compile(r"^\s*(?:pub\s+)?const\s+([A-Z0-9_]+)\s*:\s*[a-z0-9_]+\s*=\s*(.+?);\s*$", re.M | re.S)
int_suffix_re = re.compile(r"\b(0[xXbBoO][0-9a-fA-F_]+|[0-9][0-9_]*)(u8|u16|u32|u64|usize)\b")
cast_re = re.compile(r"\bas\s+(u8|u16|u32|u64|usize)\b")

def parse_consts(path: pathlib.Path) -> dict[str, str]:
    text = re.sub(r"//.*", "", path.read_text())
    out = {}
    for m in const_re.finditer(text):
        name, expr = m.group(1), " ".join(m.group(2).split())
        out.setdefault(name, expr)
    return out

def safe_eval(expr: str, env: dict[str, int]) -> int:
    cleaned = cast_re.sub("", int_suffix_re.sub(r"\1", expr))
    tree = ast.parse(cleaned, mode="eval")
    def ev(node):
        if isinstance(node, ast.Expression): return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int): return node.value
        if isinstance(node, ast.Name) and node.id in env: return env[node.id]
        if isinstance(node, ast.BinOp):
            l, r = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.BitOr): return l | r
            if isinstance(node.op, ast.BitAnd): return l & r
            if isinstance(node.op, ast.LShift): return l << r
            if isinstance(node.op, ast.RShift): return l >> r
            if isinstance(node.op, ast.Add): return l + r
            if isinstance(node.op, ast.Sub): return l - r
            if isinstance(node.op, ast.Mult): return l * r
            if isinstance(node.op, (ast.Div, ast.FloorDiv)): return l // r
        raise ValueError(f"unsupported expression: {expr!r}")
    return ev(tree)

def resolve_all(raw: dict[str, str]) -> dict[str, int]:
    vals: dict[str, int] = {}
    for _ in range(8):
        progressed = False
        for k, v in raw.items():
            if k in vals: continue
            try:
                vals[k] = safe_eval(v, vals)
                progressed = True
            except (SyntaxError, ValueError, KeyError, ZeroDivisionError):
                pass
        if not progressed: break
    return vals

src_raw: dict[str, str] = {}
for p in sources:
    for k, v in parse_consts(p).items():
        src_raw.setdefault(k, v)
src_vals = resolve_all(src_raw)
verus_raw = parse_consts(verus_file)
verus_vals = resolve_all(verus_raw)

checked = [
    "PAGE_SIZE", "LARGE_PAGE_SIZE", "MAX_PARTITIONS",
    "HV_CODE_DATA_SIZE", "SWIOTLB_DEFAULT_SIZE", "MAX_HPA_END",
    "SWIOTLB_FRAME_SIZE", "SWIOTLB_MAX_FRAMES",
    "PTE_PRESENT", "PTE_HUGE", "PTE_ADDR_MASK",
    "PVALIDATE_OK", "PAGES_PER_2M",
    "GHCB_SHARED_BUF_SIZE", "MAX_PSC_ENTRIES",
    "GHCB_MSR_INFO_MASK", "GHCB_MSR_CPUID_RESP",
    "GHCB_MSR_SNP_GPA_REGISTER_REQ", "GHCB_MSR_SNP_GPA_REGISTER_RESP",
    "GHCB_MSR_PAGE_STATE_CHANGE_REQ", "GHCB_MSR_PAGE_STATE_CHANGE_RESP",
    "SVM_VMGEXIT_PSC",
    "TDX_SUCCESS", "TDX_PAGE_ALREADY_ACCEPTED", "TDVMCALL_MAP_GPA",
    "TDX_GPAW_48", "TDX_GPAW_52", "TDX_PAGE_LEVEL_4K", "TDX_PAGE_LEVEL_2M",
    "MAX_MAP_GPA_RETRIES", "MAX_ACCEPT_BUSY_RETRIES", "HUGE_2M_RESERVED_MASK",
]

errors = []
unresolved_verus = sorted(set(verus_raw.keys()) - set(verus_vals.keys()))
if unresolved_verus:
    errors.append(f"unparsed/unresolved Verus constants: {unresolved_verus}")
for name in checked:
    if name not in src_vals:
        errors.append(f"missing source constant: {name}")
    elif name not in verus_vals:
        errors.append(f"missing Verus constant: {name}")
    elif src_vals[name] != verus_vals[name]:
        errors.append(f"constant drift for {name}: source={src_vals[name]:#x}, verus={verus_vals[name]:#x}")

if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    sys.exit(1)
print(f"HV45 constants drift check OK ({len(checked)} constants matched)")
PY

echo "Checking HV46 mirrored constants and enum discriminants against cvm-hv and hv-abi..."
python3 - "${REPO_ROOT}" <<'PY'
import ast, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
sources = [
    root / "crates/hv-abi/src/hypercall.rs",
    root / "crates/hv-abi/src/p0.rs",
    root / "crates/hv-abi/src/arena.rs",
    root / "crates/hv-abi/src/shared.rs",
    root / "crates/cvm-hv/src/p0_gate.rs",
    root / "crates/cvm-hv/src/partition_lifecycle.rs",
    root / "crates/cvm-hv/src/partition_map.rs",
    root / "crates/cvm-hv/src/context_switch.rs",
    root / "crates/cvm-hv/src/elf_loader.rs",
    root / "crates/cvm-hv/src/syscall.rs",
]
verus_file = root / "verify/verus/hv_p0_gate_lifecycle.rs"

const_re = re.compile(r"^\s*pub\s+(?:spec\s+)?const\s+([A-Z0-9_]+)\s*:\s*[a-z0-9_]+\s*=\s*(.+?);\s*$", re.M | re.S)
int_suffix_re = re.compile(r"\b(0[xXbBoO][0-9a-fA-F_]+|[0-9][0-9_]*)(u8|u16|u32|u64|usize)\b")

def parse_consts(path: pathlib.Path) -> dict[str, str]:
    text = re.sub(r"//.*", "", path.read_text())
    out = {}
    for m in const_re.finditer(text):
        name, expr = m.group(1), " ".join(m.group(2).split())
        out.setdefault(name, expr)
    return out

def safe_eval(expr: str, env: dict[str, int]) -> int:
    cleaned = int_suffix_re.sub(r"\1", expr)
    tree = ast.parse(cleaned, mode="eval")
    def ev(node):
        if isinstance(node, ast.Expression): return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int): return node.value
        if isinstance(node, ast.Name) and node.id in env: return env[node.id]
        if isinstance(node, ast.BinOp):
            l, r = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.BitOr): return l | r
            if isinstance(node.op, ast.BitAnd): return l & r
            if isinstance(node.op, ast.LShift): return l << r
            if isinstance(node.op, ast.RShift): return l >> r
            if isinstance(node.op, ast.Add): return l + r
            if isinstance(node.op, ast.Sub): return l - r
            if isinstance(node.op, ast.Mult): return l * r
            if isinstance(node.op, ast.Div): return l // r
        raise ValueError(f"unsupported expression: {expr!r}")
    return ev(tree)

def resolve_all(raw: dict[str, str]) -> dict[str, int]:
    vals: dict[str, int] = {}
    for _ in range(8):
        progressed = False
        for k, v in raw.items():
            if k in vals:
                continue
            try:
                vals[k] = safe_eval(v, vals)
                progressed = True
            except (SyntaxError, ValueError, KeyError):
                pass
        if not progressed:
            break
    return vals

def parse_enum_variants(path: pathlib.Path, enum_name: str, env: dict[str, int]) -> dict[str, int]:
    text = re.sub(r"//.*", "", path.read_text())
    m = re.search(rf"pub\s+enum\s+{enum_name}\s*\{{(.*?)\}}", text, re.S)
    if not m:
        raise ValueError(f"enum {enum_name} not found in {path}")
    body = re.sub(r"#\[[^\]]*\]", "", m.group(1))
    out: dict[str, int] = {}
    for vm in re.finditer(r"([A-Za-z][A-Za-z0-9_]*)\s*=\s*([^,]+),", body):
        out[vm.group(1)] = safe_eval(" ".join(vm.group(2).split()), env)
    return out

src_raw: dict[str, str] = {}
for p in sources:
    for k, v in parse_consts(p).items():
        src_raw.setdefault(k, v)
src_vals = resolve_all(src_raw)
verus_vals = resolve_all(parse_consts(verus_file))

checked_consts = [
    "MAX_HPA_END", "PAGE_SIZE", "LARGE_PAGE_SIZE", "USER_VA_LIMIT",
    "KERNEL_ASID", "MAX_USER_ASIDS", "MAX_AGENTS", "MAX_P0_WORKERS",
    "MAX_CORES", "AGENT_FIXED_KERNEL_MEM", "STATIC_DMA_ARENA_SIZE",
    "PARTITION_ZERO_ID", "P0_CALL_BASE", "EV_ALL_VALID", "SNAP_CTRL_G2P_SLOTS",
    "RFLAGS_ALWAYS_1", "RFLAGS_SYSRET_FORBIDDEN_MASK", "INITIAL_CPL3_RFLAGS",
    "DEFAULT_FCW", "DEFAULT_MXCSR", "DEFAULT_MXCSR_MASK", "XCR0_SUPPORTED_MASK",
]

hv_status_map = {
    "Ok": "HV_OK",
    "Eperm": "HV_EPERM",
    "Eio": "HV_EIO",
    "Enomem": "HV_ENOMEM",
    "Efault": "HV_EFAULT",
    "Ebusy": "HV_EBUSY",
    "Einval": "HV_EINVAL",
    "Enosys": "HV_ENOSYS",
}
p0_call_map = {
    "GetAttestationReport": "P0_CALL_GET_ATTESTATION_REPORT",
    "InjectAgentEvent": "P0_CALL_INJECT_AGENT_EVENT",
    "BounceIoSubmit": "P0_CALL_BOUNCE_IO_SUBMIT",
    "BounceIoPoll": "P0_CALL_BOUNCE_IO_POLL",
    "PollSnapCommitAcks": "P0_CALL_POLL_SNAP_COMMIT_ACKS",
    "PartitionControl": "P0_CALL_PARTITION_CONTROL",
    "ConsoleWrite": "P0_CALL_CONSOLE_WRITE",
}

errors = []
for name in checked_consts:
    if name not in src_vals:
        errors.append(f"missing source constant: {name}")
    elif name not in verus_vals:
        errors.append(f"missing Verus constant: {name}")
    elif src_vals[name] != verus_vals[name]:
        errors.append(f"constant drift for {name}: source={src_vals[name]:#x}, verus={verus_vals[name]:#x}")

hv_variants = parse_enum_variants(root / "crates/hv-abi/src/hypercall.rs", "HvStatus", src_vals)
for variant, vname in hv_status_map.items():
    if variant not in hv_variants:
        errors.append(f"missing HvStatus::{variant}")
    elif vname not in verus_vals:
        errors.append(f"missing Verus spec const {vname}")
    elif hv_variants[variant] != verus_vals[vname]:
        errors.append(f"HvStatus::{variant} drift: source={hv_variants[variant]}, verus={verus_vals[vname]}")

p0_variants = parse_enum_variants(root / "crates/hv-abi/src/p0.rs", "P0CallNumber", src_vals)
for variant, vname in p0_call_map.items():
    if variant not in p0_variants:
        errors.append(f"missing P0CallNumber::{variant}")
    elif vname not in verus_vals:
        errors.append(f"missing Verus spec const {vname}")
    elif p0_variants[variant] != verus_vals[vname]:
        errors.append(f"P0CallNumber::{variant} drift: source={p0_variants[variant]:#x}, verus={verus_vals[vname]:#x}")

total = len(checked_consts) + len(hv_status_map) + len(p0_call_map)
if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    sys.exit(1)
print(f"HV46 constants & enum discriminants drift check OK ({total} matched)")
PY
