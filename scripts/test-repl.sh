#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-cc}"

echo "[test-repl] 1/4 Building & running test_repl_engine (debug + release latency)..."
mkdir -p "${ROOT}/build/repl_test"

# Debug unit suite (with libzeus.a + repl_history.c)
"${CC}" -std=c11 -Wall -Wextra -Werror -O0 -g \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/unit/test_repl_engine.c" \
    "${ROOT}/src/repl/repl_history.c" \
    "${ROOT}/build/debug/libzeus.a" -lm -o "${ROOT}/build/repl_test/test_repl_engine_dbg"
"${ROOT}/build/repl_test/test_repl_engine_dbg"

# Release turn-latency verification (< 1 ms interactive target!)
if [ ! -f "${ROOT}/build/release/libzeus.a" ]; then
    MODE=release bash "${ROOT}/scripts/build.sh"
fi
"${CC}" -std=c11 -Wall -Wextra -Werror -O2 \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/unit/test_repl_engine.c" \
    "${ROOT}/src/repl/repl_history.c" \
    "${ROOT}/build/release/libzeus.a" -lm -o "${ROOT}/build/repl_test/test_repl_engine_rel"
"${ROOT}/build/repl_test/test_repl_engine_rel"

echo "[test-repl] 2/4 Running test_repl_engine under ASan + UBSan (zero leaks / zero UB)..."
if [ ! -f "${ROOT}/build/san/libzeus.a" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi
"${CC}" -std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/unit/test_repl_engine.c" \
    "${ROOT}/src/repl/repl_history.c" \
    "${ROOT}/build/san/libzeus.a" -lm -o "${ROOT}/build/repl_test/test_repl_engine_san"
ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${ROOT}/build/repl_test/test_repl_engine_san"

echo "[test-repl] 3/4 Running piped non-TTY & one-shot -e CLI tests..."
PIPE_OUT="$(printf 'int x = 21;\nx * 2\n' | "${ROOT}/build/debug/zeus" --repl --no-init)"
if [ "${PIPE_OUT}" != "42" ]; then
    echo "[test-repl] FAIL: piped mode expected '42', got '${PIPE_OUT}'" >&2
    exit 1
fi
EVAL_OUT="$("${ROOT}/build/debug/zeus" --repl --no-init -e 'int a = 7;' -e 'a * 6')"
if [ "${EVAL_OUT}" != "42" ]; then
    echo "[test-repl] FAIL: -e mode expected '42', got '${EVAL_OUT}'" >&2
    exit 1
fi

# Test :reload state-migrating hot-reload in REPL (preserving counter + struct fields across edits)
RELOAD_FILE="${ROOT}/build/repl_test/reload_sample.c"
cat > "${RELOAD_FILE}" << 'EOF'
struct Hero { int hp; int mp; };
struct Hero h = { 100, 50 };
int counter = 10;
int step(void) { counter += 1; h.hp += 5; return counter; }
EOF
RELOAD_FILE_V2="${ROOT}/build/repl_test/reload_sample_v2.c"
cat > "${RELOAD_FILE_V2}" << 'EOF'
struct Hero { int mp; int shield; int hp; };
struct Hero h = { 0, 25, 0 };
int counter = 0;
int step(void) { counter += 100; return counter + h.hp + h.mp + h.shield; }
EOF
RELOAD_OUT="$("${ROOT}/build/debug/zeus" --repl --no-init \
    -e ":load ${RELOAD_FILE}" \
    -e "step()" \
    -e "step()" \
    -e ":reload ${RELOAD_FILE_V2}" \
    -e "step()" | tail -n 1)"
# After 2 calls to v1 step(): counter=12, h.hp=110, h.mp=50.
# After :reload v2: h.shield=25, h.hp=110, h.mp=50, counter=12.
# v2 step(): counter becomes 112, returns 112 + 110 + 50 + 25 = 297.
if [ "${RELOAD_OUT}" != "297" ]; then
    echo "[test-repl] FAIL: :reload expected final value '297', got '${RELOAD_OUT}'" >&2
    exit 1
fi
echo "  [ok] piped non-TTY, -e one-shot & :reload state-migrating hot-reload CLI modes"

echo "[test-repl] 4/4 Running real POSIX PTY interactive TUI tests (debug & ASan)..."
PTY_LIBS=()
if [ "$(uname -s)" != "Darwin" ]; then PTY_LIBS=(-lutil); fi
"${CC}" -std=c11 -Wall -Wextra -Werror -O1 -g \
    "${ROOT}/tests/unit/test_repl_tui.c" ${PTY_LIBS[@]+"${PTY_LIBS[@]}"} \
    -o "${ROOT}/build/repl_test/test_repl_tui"
"${ROOT}/build/repl_test/test_repl_tui" "${ROOT}/build/debug/zeus"
ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${ROOT}/build/repl_test/test_repl_tui" "${ROOT}/build/san/zeus"

echo "[test-repl] ALL REPL TESTS PASSED!"
