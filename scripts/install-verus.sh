#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/verify-versions.env
source "${SCRIPT_DIR}/verify-versions.env"

VERUS_DIR="${VERUS_HOME:-${HOME}/.local/verus-${VERUS_VERSION}}"
TARGET_SUBDIR="${VERUS_DIR}/verus-x86-linux"
VERUS_BIN="${TARGET_SUBDIR}/verus"

read_verus_version() {
    local bin="$1"
    "${bin}" --version 2>/dev/null | sed -n 's/^[[:space:]]*Version:[[:space:]]*//p' | head -n 1 || true
}

if [[ -x "${VERUS_BIN}" ]]; then
    installed_version="$(read_verus_version "${VERUS_BIN}")"
    if [[ "${installed_version}" == "${VERUS_VERSION}" ]]; then
        echo "Verus ${VERUS_VERSION} already installed at ${TARGET_SUBDIR}"
        "${VERUS_BIN}" --version
        exit 0
    fi
fi

# Refuse to overwrite an existing verus-x86-linux path that lacks a Verus marker.
if [[ -e "${TARGET_SUBDIR}" || -L "${TARGET_SUBDIR}" ]]; then
    if [[ -L "${TARGET_SUBDIR}" || ! -d "${TARGET_SUBDIR}" || ( ! -f "${TARGET_SUBDIR}/version.json" && ! -x "${TARGET_SUBDIR}/verus" ) ]]; then
        echo "error: refusing to overwrite unrecognized path at ${TARGET_SUBDIR}" >&2
        exit 1
    fi
fi

# Ensure VERUS_DIR exists and stage download/extraction on the same filesystem
# so directory swaps are atomic renames and unrelated files in VERUS_DIR stay intact.
mkdir -p "${VERUS_DIR}"
TMP_DIR="$(mktemp -d "${VERUS_DIR}/.install-tmp.XXXXXX")"
moved_backup=0
preserve_backup=0
BACKUP_SUBDIR="${TMP_DIR}/backup"
TMP_ZIP="${TMP_DIR}/${VERUS_ARCHIVE}"
EXTRACT_DIR="${TMP_DIR}/extract"

cleanup() {
    local rc=$?
    if (( rc != 0 && moved_backup == 1 && preserve_backup == 0 )) && [[ -e "${BACKUP_SUBDIR}" ]]; then
        if [[ ! -e "${TARGET_SUBDIR}" && ! -L "${TARGET_SUBDIR}" ]]; then
            if mv "${BACKUP_SUBDIR}" "${TARGET_SUBDIR}"; then
                echo "Restored previous Verus installation at ${TARGET_SUBDIR}" >&2
            else
                preserve_backup=1
                echo "error: rollback failed; previous Verus installation preserved at ${BACKUP_SUBDIR}" >&2
            fi
        else
            preserve_backup=1
            echo "error: cannot restore ${TARGET_SUBDIR} because path exists; previous Verus installation preserved at ${BACKUP_SUBDIR}" >&2
        fi
    fi

    if (( preserve_backup == 1 )) || { (( rc != 0 )) && [[ -e "${BACKUP_SUBDIR}" ]]; }; then
        rm -rf "${TMP_ZIP}" "${EXTRACT_DIR}"
        echo "warning: keeping backup directory for manual recovery: ${BACKUP_SUBDIR}" >&2
    else
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup EXIT

URL="https://github.com/verus-lang/verus/releases/download/${VERUS_TAG}/${VERUS_ARCHIVE}"
STAGED_SUBDIR="${EXTRACT_DIR}/verus-x86-linux"

echo "Downloading ${URL}..."
curl -fsSL -o "${TMP_ZIP}" "${URL}"

echo "Verifying SHA-256 checksum..."
printf '%s  %s\n' "${VERUS_SHA256}" "${TMP_ZIP}" | sha256sum -c -

echo "Extracting into ${TARGET_SUBDIR}..."
mkdir -p "${EXTRACT_DIR}"
unzip -q "${TMP_ZIP}" -d "${EXTRACT_DIR}"

if [[ ! -x "${STAGED_SUBDIR}/verus" ]]; then
    echo "error: expected verus binary at ${STAGED_SUBDIR}/verus" >&2
    exit 1
fi

staged_version="$(read_verus_version "${STAGED_SUBDIR}/verus")"
if [[ "${staged_version}" != "${VERUS_VERSION}" ]]; then
    echo "error: staged Verus version mismatch: expected '${VERUS_VERSION}', got '${staged_version:-unknown}'" >&2
    exit 1
fi

if [[ -e "${TARGET_SUBDIR}" ]]; then
    mv "${TARGET_SUBDIR}" "${BACKUP_SUBDIR}"
    moved_backup=1
fi

mv "${STAGED_SUBDIR}" "${TARGET_SUBDIR}"

if ! verify_output="$("${VERUS_BIN}" --version)"; then
    echo "error: newly installed Verus failed to run; rolling back" >&2
    if ! rm -rf "${TARGET_SUBDIR}"; then
        preserve_backup=1
        echo "error: failed to remove broken ${TARGET_SUBDIR}; previous Verus installation preserved at ${BACKUP_SUBDIR}" >&2
        exit 1
    fi
    if (( moved_backup == 1 )) && [[ -e "${BACKUP_SUBDIR}" ]]; then
        if mv "${BACKUP_SUBDIR}" "${TARGET_SUBDIR}"; then
            echo "Restored previous Verus installation at ${TARGET_SUBDIR}" >&2
        else
            preserve_backup=1
            echo "error: rollback failed; previous Verus installation preserved at ${BACKUP_SUBDIR}" >&2
        fi
    fi
    exit 1
fi

printf '%s\n' "${verify_output}"
