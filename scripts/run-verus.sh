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
    "verify/verus/snapfs_pool_model.rs"
    "verify/verus/snapfs_block_conservation.rs"
    "verify/verus/snapfs_crash_atomicity.rs"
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

for file in "${VERUS_FILES[@]}"; do
    echo "Verifying ${file}..."
    (cd "${REPO_ROOT}" && "${VERUS}" "${file}")
done
