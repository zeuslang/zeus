#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
CC="${CC:-cc}"

STRICT_CFLAGS=(
    -std=c11
    -Wall
    -Wextra
    -Werror
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Wstrict-prototypes
    -Wmissing-prototypes
    -Wundef
    -Wformat=2
    -Wcast-qual
    -Wnull-dereference
    -fno-common
    -fstrict-aliasing
)

EXTRA_CFLAGS=()
EXTRA_LDFLAGS=()
if [[ "${MODE}" == "san" ]]; then
    EXTRA_CFLAGS=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
    EXTRA_LDFLAGS=(-fsanitize=address,undefined)
elif [[ "${MODE}" == "cov" ]]; then
    EXTRA_CFLAGS=(-O0 -g)
    EXTRA_LDFLAGS=(-fprofile-instr-generate -fcoverage-mapping)
else
    EXTRA_CFLAGS=(-O0 -g)
fi

OUT_DIR="${ROOT}/build/${MODE}/tests"
mkdir -p "${OUT_DIR}"

JIT_TESTS=(
    tests/jit/test_jit_m1.c
    tests/jit/test_jit_m2.c
    tests/jit/test_jit_multi_mt.c
)

for test_src in "${JIT_TESTS[@]}"; do
    base="$(basename "${test_src}" .c)"
    bin="${OUT_DIR}/${base}"
    "${CC}" "${STRICT_CFLAGS[@]}" "${EXTRA_CFLAGS[@]}" \
        "-I${ROOT}/include" "-I${ROOT}/src" \
        "${ROOT}/${test_src}" "${ROOT}/build/${MODE}/libzeus.a" \
        -lm -lpthread ${EXTRA_LDFLAGS[@]+"${EXTRA_LDFLAGS[@]}"} -o "${bin}"
    echo "[test-jit:${MODE}] running ${base}..."
    "${bin}"
done

# Also verify `zeus -run` CLI JIT execution end-to-end
TMP_C="${OUT_DIR}/cli_jit_smoke.c"
cat > "${TMP_C}" << 'EOF'
int fib(int n) {
    if (n <= 1) return n;
    return fib(n - 1) + fib(n - 2);
}
int main(void) {
    return fib(10) == 55 ? 0 : 1;
}
EOF
echo "[test-jit:${MODE}] running zeus -run cli_jit_smoke.c..."
"${ROOT}/build/${MODE}/zeus" -run "${TMP_C}"

# Verify multi-file CLI JIT (`zeus -O2 -run a.c b.c`)
echo "[test-jit:${MODE}] running multi-file CLI JIT..."
CLI_JA="${OUT_DIR}/cli_jit_a.c"
CLI_JB="${OUT_DIR}/cli_jit_b.c"
cat > "${CLI_JA}" << 'EOF'
extern int mul_add(int a, int b);
int main(void) { return mul_add(6, 7) == 49 ? 0 : 1; }
EOF
cat > "${CLI_JB}" << 'EOF'
int mul_add(int a, int b) { return a * b + 7; }
EOF
"${ROOT}/build/${MODE}/zeus" -O2 -run "${CLI_JA}" "${CLI_JB}"

# Also verify multi-file CLI compile + link (`zeus -O2 a.c b.c -o app`)
CLI_A="${OUT_DIR}/cli_multi_a.c"
CLI_B="${OUT_DIR}/cli_multi_b.c"
CLI_BIN="${OUT_DIR}/cli_multi_bin"
cat > "${CLI_A}" << 'EOF'
extern int add_scaled(int a, int b);
int main(void) {
    return add_scaled(13, 29) == 84 ? 0 : 1;
}
EOF
cat > "${CLI_B}" << 'EOF'
int add_scaled(int a, int b) {
    return (a + b) * 2;
}
EOF
echo "[test-jit:${MODE}] running multi-file CLI compile+link..."
"${ROOT}/build/${MODE}/zeus" -O2 "${CLI_A}" "${CLI_B}" -o "${CLI_BIN}"
"${CLI_BIN}"

echo "[test-jit:${MODE}] ALL JIT TESTS PASSED."
