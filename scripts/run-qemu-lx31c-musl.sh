#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCKFILE="${REPO_ROOT}/tests/lx31c-musl/alpine-v3.21-x86_64.sha256"
CACHE_DIR="${LX31C_CACHE_DIR:-/tmp/lx31c-alpine-cache}"
STAGE_DIR="${LX31C_STAGE_DIR:-/tmp/lx31c-alpine-rootfs}"
MODE="stage"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify-only)
      MODE="verify"
      shift
      ;;
    --stage-only)
      MODE="stage"
      shift
      ;;
    *)
      echo "usage: $0 [--verify-only|--stage-only]" >&2
      exit 2
      ;;
  esac
done

ARGS=(
  --lockfile "${LOCKFILE}"
  --cache-dir "${CACHE_DIR}"
  --out-root "${STAGE_DIR}"
)
if [[ "${MODE}" == "verify" ]]; then
  ARGS+=(--verify-only)
fi

python3 "${REPO_ROOT}/tests/lx31c-musl/stage_alpine_musl.py" "${ARGS[@]}"
cp "${REPO_ROOT}/tests/lx31c-musl/py_musl_smoke.py" "${STAGE_DIR}/py_musl_smoke.py"
cp "${REPO_ROOT}/tests/lx31c-musl/node_musl_smoke.js" "${STAGE_DIR}/node_musl_smoke.js"
echo "LX31c Alpine musl staging ready at ${STAGE_DIR}"
