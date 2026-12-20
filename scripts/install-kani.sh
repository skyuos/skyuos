#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

KANI_BUNDLE_DIR="${KANI_HOME:-${HOME}/.kani}/kani-${KANI_VERSION}"

installed_version=""
if command -v cargo-kani >/dev/null 2>&1; then
    installed_version="$(cargo kani --version 2>/dev/null | head -n 1 || true)"
fi

if [[ "${installed_version}" == "Kani Rust Verifier ${KANI_VERSION}" || "${installed_version}" == "Kani Rust Verifier ${KANI_VERSION} "* ]]; then
    echo "kani-verifier ${KANI_VERSION} already installed (${installed_version})"
else
    echo "Installing kani-verifier ${KANI_VERSION}..."
    cargo install --locked kani-verifier --version "${KANI_VERSION}"
fi

if [[ -x "${KANI_BUNDLE_DIR}/bin/kani-driver" && -x "${KANI_BUNDLE_DIR}/bin/kani-compiler" && -x "${KANI_BUNDLE_DIR}/bin/cbmc" ]]; then
    echo "Kani ${KANI_VERSION} bundle already set up at ${KANI_BUNDLE_DIR}"
else
    echo "Running cargo kani setup..."
    cargo kani setup
fi

cargo kani --version
