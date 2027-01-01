#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"

echo "[test-lsp] 1/2 Running end-to-end LSP + --diag-format=json suite against build/debug/zeus..."
if [ ! -x "${ROOT}/build/debug/zeus" ]; then
    MODE=debug bash "${ROOT}/scripts/build.sh"
fi
python3 "${ROOT}/tests/lsp/test_lsp.py" "${ROOT}/build/debug/zeus"

echo "[test-lsp] 2/2 Running end-to-end LSP + --diag-format=json suite against build/san/zeus (ASan+UBSan)..."
if [ ! -x "${ROOT}/build/san/zeus" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi
ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" python3 "${ROOT}/tests/lsp/test_lsp.py" "${ROOT}/build/san/zeus"

echo "[test-lsp] ALL LSP TESTS PASSED!"
