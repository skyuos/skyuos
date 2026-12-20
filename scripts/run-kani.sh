#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

KANI_PACKAGES=(
    "hv-abi"
)

if ! command -v cargo-kani >/dev/null 2>&1; then
    echo "error: cargo-kani not found on PATH (run scripts/install-kani.sh)" >&2
    exit 1
fi

echo "Using Kani:"
cargo kani --version

for pkg in "${KANI_PACKAGES[@]}"; do
    echo "Running Kani proofs for package '${pkg}'..."
    (cd "${REPO_ROOT}" && cargo kani -p "${pkg}")
done
