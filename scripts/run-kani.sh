#!/usr/bin/env bash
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

# One harness per CPU at a time. Kani supports this only with the terse output.
JOBS="${VERIFY_JOBS:-$(nproc)}"

for pkg in "${KANI_PACKAGES[@]}"; do
    echo "Running Kani proofs for package '${pkg}', up to ${JOBS} harnesses at a time..."
    log_file="$(mktemp)"
    trap 'rm -f "${log_file}"' EXIT
    kani_args=(-p "${pkg}" --jobs "${JOBS}" --output-format terse)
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
