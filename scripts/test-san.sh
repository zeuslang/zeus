#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-cc}"

if [ "$(uname -s)" = "Linux" ]; then
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1:halt_on_error=1}"
fi
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}"

echo "[test-san] running arena ASan poisoning & redzone negative controls..."
NEG_BIN="${ROOT}/build/san/tests/test_arena_neg"
mkdir -p "$(dirname "${NEG_BIN}")"
"${CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
    -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wformat=2 -Wcast-qual -Wnull-dereference \
    -fno-common -fstrict-aliasing -O1 -g -fno-omit-frame-pointer \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    "-I${ROOT}/include" "-I${ROOT}/src" \
    "${ROOT}/tests/unit/test_arena_neg.c" "${ROOT}/build/san/libzeus.a" \
    -lm -lpthread -fsanitize=address,undefined -o "${NEG_BIN}"

for neg_mode in oob_write oob_write_unaligned oob_read uaf_reset; do
    set +e
    neg_out="$(ASAN_OPTIONS="abort_on_error=0:halt_on_error=1:symbolize=0" "${NEG_BIN}" "${neg_mode}" 2>&1)"
    neg_rc=$?
    set -e
    if [ "${neg_rc}" -eq 0 ] || ! echo "${neg_out}" | grep -q "AddressSanitizer: use-after-poison"; then
        echo "[test-san] FAIL: arena negative control '${neg_mode}' was NOT caught by ASan! (rc=${neg_rc})" >&2
        echo "${neg_out}" >&2
        exit 1
    fi
done
set +e
ASAN_OPTIONS="abort_on_error=0:halt_on_error=1:symbolize=0" "${NEG_BIN}" uninit_read >/dev/null 2>&1
uninit_rc=$?
set -e
if [ "${uninit_rc}" -ne 10 ]; then
    echo "[test-san] FAIL: arena negative control 'uninit_read' did not observe 0xAA poison (rc=${uninit_rc})" >&2
    exit 1
fi
if [ "$(uname -s)" = "Linux" ]; then
    set +e
    leak_out="$(ASAN_OPTIONS="detect_leaks=1:abort_on_error=0:symbolize=0" "${NEG_BIN}" leak 2>&1)"
    leak_rc=$?
    set -e
    if [ "${leak_rc}" -eq 0 ] || ! echo "${leak_out}" | grep -q "LeakSanitizer"; then
        echo "[test-san] FAIL: arena negative control 'leak' was NOT caught by LSan!" >&2
        echo "${leak_out}" >&2
        exit 1
    fi
fi
echo "[test-san] OK: arena ASan negative controls caught (oob_write, oob_write_unaligned, oob_read, uaf_reset, uninit_poison)."

echo "[test-san] running unit tests under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-unit.sh"

echo "[test-san] running diagnostic & warning tests under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-diag.sh"

echo "[test-san] running JIT tests under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-jit.sh"

echo "[test-san] running clang <-> zeus ABI interop under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-abi.sh"

echo "[test-san] running Safe C suite (including multi-context Safe C JIT) under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-safec.sh"

echo "[test-san] running interpreter suite under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-interp.sh"

echo "[test-san] running ISO C23 suite under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-c23.sh"

echo "[test-san] running UBSan suite under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-ubsan.sh"

echo "[test-san] running optimizer soundness suite under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-opt-sound.sh"

echo "[test-san] running ISO C11 torture suite under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-torture.sh"

echo "[test-san] running cross-backend parity suite under ASan + UBSan..."
MODE=san bash "${ROOT}/scripts/test-zedpl-parity.sh"

echo "[test-san] running CLI smoke checks under ASan + UBSan..."
"${ROOT}/build/san/zeus" --version >/dev/null
"${ROOT}/build/san/zeus" --help >/dev/null

echo "[test-san] ALL SANITIZER TESTS PASSED."
