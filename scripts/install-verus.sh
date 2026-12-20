#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

VERUS_DIR="${VERUS_HOME:-${HOME}/.local/verus-${VERUS_VERSION}}"
VERUS_BIN="${VERUS_DIR}/verus-x86-linux/verus"
VERSION_REGEX="^[[:space:]]*Version: ${VERUS_VERSION//./\\.}$"

if [[ -x "${VERUS_BIN}" ]] && "${VERUS_BIN}" --version 2>/dev/null | grep -Eq "${VERSION_REGEX}"; then
    echo "Verus ${VERUS_VERSION} already installed at ${VERUS_DIR}"
    "${VERUS_BIN}" --version
    exit 0
fi

URL="https://github.com/verus-lang/verus/releases/download/${VERUS_TAG}/${VERUS_ARCHIVE}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TMP_ZIP="${TMP_DIR}/${VERUS_ARCHIVE}"
EXTRACT_DIR="${TMP_DIR}/extract"

echo "Downloading ${URL}..."
curl -fsSL -o "${TMP_ZIP}" "${URL}"

echo "Verifying SHA-256 checksum..."
printf '%s  %s\n' "${VERUS_SHA256}" "${TMP_ZIP}" | sha256sum -c -

echo "Extracting into ${VERUS_DIR}..."
mkdir -p "${EXTRACT_DIR}"
unzip -q "${TMP_ZIP}" -d "${EXTRACT_DIR}"

if [[ ! -x "${EXTRACT_DIR}/verus-x86-linux/verus" ]]; then
    echo "error: expected verus binary at ${EXTRACT_DIR}/verus-x86-linux/verus" >&2
    exit 1
fi

mkdir -p "$(dirname "${VERUS_DIR}")"
rm -rf "${VERUS_DIR}"
mv "${EXTRACT_DIR}" "${VERUS_DIR}"

"${VERUS_BIN}" --version
