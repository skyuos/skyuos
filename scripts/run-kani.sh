#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

KANI_PACKAGES=(
    "hv-abi"
    "virtio-guest"
    "ostd-hv"
    "partition0-io"
)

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

for pkg in "${KANI_PACKAGES[@]}"; do
    echo "Running Kani proofs for package '${pkg}'..."
    if [[ "${pkg}" == "ostd-hv" ]]; then
        (cd "${REPO_ROOT}" && cargo kani -p "${pkg}" --lib)
    else
        (cd "${REPO_ROOT}" && cargo kani -p "${pkg}")
    fi
done
