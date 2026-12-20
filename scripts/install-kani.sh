#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

KANI_BUNDLE_DIR="${KANI_HOME:-${HOME}/.kani}/kani-${KANI_VERSION}"

matches_kani_version() {
    local line="$1"
    [[ "${line}" == "Kani Rust Verifier ${KANI_VERSION}" || "${line}" == "Kani Rust Verifier ${KANI_VERSION} "* ]]
}

installed_version=""
if command -v cargo-kani >/dev/null 2>&1; then
    installed_version="$(cargo kani --version 2>/dev/null | head -n 1 || true)"
fi

if matches_kani_version "${installed_version}"; then
    echo "kani-verifier ${KANI_VERSION} already installed (${installed_version})"
else
    echo "Installing kani-verifier ${KANI_VERSION}..."
    cargo install --locked kani-verifier --version "${KANI_VERSION}"
fi

bundle_bins_ok=0
if [[ -x "${KANI_BUNDLE_DIR}/bin/kani-driver" && -x "${KANI_BUNDLE_DIR}/bin/kani-compiler" && -x "${KANI_BUNDLE_DIR}/bin/cbmc" ]]; then
    bundle_bins_ok=1
fi

if (( bundle_bins_ok == 1 )) && [[ -x "${KANI_BUNDLE_DIR}/toolchain/bin/cargo" ]]; then
    echo "Kani ${KANI_VERSION} bundle and toolchain already set up at ${KANI_BUNDLE_DIR}"
elif (( bundle_bins_ok == 1 )) && [[ -f "${KANI_BUNDLE_DIR}/rust-toolchain-version" ]]; then
    kani_toolchain="$(tr -d '[:space:]' < "${KANI_BUNDLE_DIR}/rust-toolchain-version")"
    if [[ -z "${kani_toolchain}" ]]; then
        echo "error: ${KANI_BUNDLE_DIR}/rust-toolchain-version is empty" >&2
        exit 1
    fi
    echo "Kani ${KANI_VERSION} bundle found but toolchain/bin/cargo is missing; installing ${kani_toolchain}..."
    rustup toolchain install --no-self-update "${kani_toolchain}"
    # If the cached symlink is still broken (e.g. different RUSTUP_HOME), clear it before setup.
    if [[ ! -x "${KANI_BUNDLE_DIR}/toolchain/bin/cargo" ]]; then
        if [[ -L "${KANI_BUNDLE_DIR}/toolchain" && ! -e "${KANI_BUNDLE_DIR}/toolchain" ]]; then
            rm -f "${KANI_BUNDLE_DIR}/toolchain"
        fi
        cargo kani setup
    fi
else
    if [[ -L "${KANI_BUNDLE_DIR}/toolchain" && ! -e "${KANI_BUNDLE_DIR}/toolchain" ]]; then
        rm -f "${KANI_BUNDLE_DIR}/toolchain"
    fi
    echo "Running cargo kani setup..."
    cargo kani setup
fi

actual_version="$(cargo kani --version 2>/dev/null | head -n 1 || true)"
if ! matches_kani_version "${actual_version}"; then
    echo "error: Kani version mismatch: expected '${KANI_VERSION}', got '${actual_version:-unknown}'" >&2
    exit 1
fi
cargo kani --version
