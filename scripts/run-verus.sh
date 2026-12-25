#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

VERUS_FILES=(
    "verify/verus/smoke.rs"
    "verify/verus/hv_disjointness.rs"
    "verify/verus/hv_pte_confinement.rs"
    "verify/verus/hv_mmu_bounds.rs"
    "verify/verus/hv_context_quantum.rs"
    "verify/verus/hv_entry_return.rs"
    "verify/verus/hv_swiotlb_confinement.rs"
    "verify/verus/snapfs_pool_model.rs"
    "verify/verus/snapfs_block_conservation.rs"
    "verify/verus/snapfs_crash_atomicity.rs"
    "verify/verus/snapfs_send_recv.rs"
    "verify/verus/virtio_ring_progress.rs"
    "verify/verus/ostd_hv_frame.rs"
    "verify/verus/io_dual_check_flush.rs"
    "verify/verus/linux_abi_fd_task.rs"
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

for file in "${VERUS_FILES[@]}"; do
    echo "Verifying ${file}..."
    (cd "${REPO_ROOT}" && "${VERUS}" "${file}")
done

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
