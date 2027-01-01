#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[test-debug] 1/2 Running end-to-end CLI debugger suite against build/debug/zeus..."
if [ ! -x "${ROOT}/build/debug/zeus" ]; then
    MODE=debug bash "${ROOT}/scripts/build.sh"
fi
python3 "${ROOT}/tests/dap/test_debug_cli.py" "${ROOT}/build/debug/zeus"

echo "[test-debug] 2/2 Running end-to-end CLI debugger suite against build/san/zeus (ASan+UBSan)..."
if [ ! -x "${ROOT}/build/san/zeus" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi
ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" python3 "${ROOT}/tests/dap/test_debug_cli.py" "${ROOT}/build/san/zeus"

echo "[test-debug] ALL DEBUG CLI TESTS PASSED!"
