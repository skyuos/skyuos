#!/usr/bin/env bash
# Runs the Kani harnesses of all packages, or of a part of them:
#   run-kani.sh [PACKAGE...]
#   run-kani.sh --except PACKAGE...
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

KANI_PACKAGES=(
    "hv-abi"
    "cvm-hv"
    "virtio-guest"
    "ostd-hv"
    "partition0-io"
    "net-core"
)

# Most harnesses at a time for packages whose harnesses need much memory. Two of `ostd-hv` need
# 9.4 and 6.5 GiB, and a runner in CI has 16 GB.
declare -A MAX_JOBS=(
    ["ostd-hv"]=1
)

except=0
if [[ "${1:-}" == "--except" ]]; then
    except=1
    shift
fi
if (( $# > 0 || except )); then
    declare -A named=()
    for arg in "$@"; do
        if [[ " ${KANI_PACKAGES[*]} " != *" ${arg} "* ]]; then
            echo "error: '${arg}' is not in KANI_PACKAGES" >&2
            exit 1
        fi
        named["${arg}"]=1
    done
    selected=()
    for pkg in "${KANI_PACKAGES[@]}"; do
        if (( ${named["${pkg}"]:-0} != except )); then
            selected+=("${pkg}")
        fi
    done
    KANI_PACKAGES=("${selected[@]}")
fi
if (( ${#KANI_PACKAGES[@]} == 0 )); then
    echo "error: no packages to verify" >&2
    exit 1
fi

if ! command -v cargo-kani >/dev/null 2>&1; then
    echo "error: cargo-kani not found on PATH (run scripts/install-kani.sh)" >&2
    exit 1
fi

version_output="$(cargo kani --version 2>/dev/null || true)"
actual_line="$(printf '%s\n' "${version_output}" | head -n 1)"
if [[ "${actual_line}" != "Kani Rust Verifier ${KANI_VERSION}" && "${actual_line}" != "Kani Rust Verifier ${KANI_VERSION} "* ]]; then
    echo "error: Kani version mismatch: expected '${KANI_VERSION}', got '${actual_line:-unknown}'" >&2
    exit 1
fi

echo "Using Kani:"
printf '%s\n' "${version_output}"

# One harness per CPU at a time. Kani allows that only with its terse output.
JOBS="${VERIFY_JOBS:-$(nproc)}"

for pkg in "${KANI_PACKAGES[@]}"; do
    jobs="${MAX_JOBS["${pkg}"]:-${JOBS}}"
    jobs=$(( jobs < JOBS ? jobs : JOBS ))
    echo "Running Kani proofs for package '${pkg}', up to ${jobs} at a time..."
    log_file="$(mktemp)"
    trap 'rm -f "${log_file}"' EXIT
    kani_args=(-p "${pkg}" --jobs "${jobs}" --output-format terse)
    if [[ "${pkg}" == "ostd-hv" ]]; then
        kani_args+=(--lib)
    fi
    (cd "${REPO_ROOT}" && cargo kani "${kani_args[@]}") 2>&1 | tee "${log_file}"
    python3 - "${pkg}" "${log_file}" <<'PY'
import re, sys
pkg, path = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8", errors="replace").read()
bad = []
for m in re.finditer(r"\*\*\s+([0-9]+)\s+of\s+([0-9]+)\s+cover properties satisfied", text):
    got, total = int(m.group(1)), int(m.group(2))
    if got != total:
        bad.append(m.group(0))
if bad:
    for line in bad:
        print(f"error: unsatisfied kani::cover! in '{pkg}': {line}", file=sys.stderr)
    sys.exit(1)
PY
    rm -f "${log_file}"
    trap - EXIT
done
