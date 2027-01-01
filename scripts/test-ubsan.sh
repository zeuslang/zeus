#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/ubsan_tests"
CC="${CC:-cc}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

echo "=== [test-ubsan] 1. Unit tests via libzeus_interp (zero-JIT SSA-IR VM) ==="
EXTRA_FLAGS=()
if [ "${MODE}" = "san" ]; then
    EXTRA_FLAGS=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all)
else
    EXTRA_FLAGS=(-O1 -g)
fi
"${CC}" -std=c11 -Wall -Wextra -Werror "${EXTRA_FLAGS[@]}" \
    -I"${ROOT}/include" \
    "${ROOT}/tests/unit/test_ubsan.c" \
    "${ROOT}/build/${MODE}/libzeus_interp.a" \
    -lm -o "${OUT_DIR}/test_ubsan"
"${OUT_DIR}/test_ubsan"

echo "=== [test-ubsan] 2. Native AOT (-O0 & -O2) + JIT UB trap & diagnostic verification ==="
run_ub_case() {
    local name="$1"
    local expect="$2"
    local code="$3"
    local src="${OUT_DIR}/ub_${name}.c"
    printf '%s\n' "${code}" > "${src}"

    for opt in O0 O2; do
        local bin="${OUT_DIR}/ub_${name}_${opt}"
        "${ZEUS}" -fsanitize=undefined -${opt} --verify-ir "${src}" -o "${bin}"
        local err_file="${OUT_DIR}/ub_${name}_${opt}.err"
        set +e
        sh -c '"$1" 2> "$2"' _ "${bin}" "${err_file}" >/dev/null 2>&1
        local rc=$?
        set -e
        if [ "${rc}" -eq 0 ]; then
            echo "[test-ubsan] FAIL: ${name} (-${opt} AOT) exited 0 instead of trapping!" >&2
            exit 1
        fi
        if ! grep -Fq "runtime error: ${expect}" "${err_file}"; then
            echo "[test-ubsan] FAIL: ${name} (-${opt} AOT) missing 'runtime error: ${expect}'" >&2
            cat "${err_file}" >&2
            exit 1
        fi
    done

    # Also test JIT (-run) at -O2
    local jerr="${OUT_DIR}/ub_${name}_jit.err"
    set +e
    sh -c '"$1" -fsanitize=undefined -O2 --verify-ir -run "$2" 2> "$3"' _ "${ZEUS}" "${src}" "${jerr}" >/dev/null 2>&1
    local jrc=$?
    set -e
    if [ "${jrc}" -eq 0 ]; then
        echo "[test-ubsan] FAIL: ${name} (JIT) exited 0 instead of trapping!" >&2
        exit 1
    fi
    if ! grep -Fq "runtime error: ${expect}" "${jerr}"; then
        echo "[test-ubsan] FAIL: ${name} (JIT) missing 'runtime error: ${expect}'" >&2
        cat "${jerr}" >&2
        exit 1
    fi
}

run_ub_case "add_ovf" "signed integer overflow in addition" \
    'volatile int g = 2147483647; int main(void) { int x = g + 1; return x; }'
run_ub_case "sub_ovf" "signed integer overflow in subtraction" \
    'volatile int g = -2147483647 - 1; int main(void) { int x = g - 1; return x; }'
run_ub_case "mul_ovf" "signed integer overflow in multiplication" \
    'volatile int g = 100000; int main(void) { int x = g * g; return x; }'
run_ub_case "mul64_ovf" "signed integer overflow in multiplication" \
    'volatile long long g = 10000000000LL; int main(void) { long long x = g * g; return (int)x; }'
run_ub_case "neg_ovf" "signed integer overflow in negation" \
    'volatile int g = -2147483647 - 1; int main(void) { int x = -g; return x; }'
run_ub_case "shift_range" "shift exponent out of range" \
    'volatile int s = 32; int main(void) { return 1 << s; }'
run_ub_case "shift_neg" "left shift of negative value" \
    'volatile int g = -2; int main(void) { return g << 1; }'
run_ub_case "shift_ovf" "left shift overflow" \
    'volatile int g = 1; volatile int s = 31; int main(void) { return g << s; }'
run_ub_case "div_zero" "division by zero" \
    'volatile int d = 0; int main(void) { return 10 / d; }'
run_ub_case "div_ovf" "signed integer overflow in division" \
    'volatile int a = -2147483647 - 1; volatile int b = -1; int main(void) { return a / b; }'
run_ub_case "null_deref" "null pointer dereference" \
    'int *volatile p = (int *)0; int main(void) { return *p; }'
run_ub_case "misalign" "misaligned pointer dereference" \
    'int main(void) { int buf[4] = {0}; char *volatile cp = (char *)buf + 1; return *(int *)cp; }'
run_ub_case "unreachable" "execution reached an unreachable program point" \
    'volatile int g = 1; int main(void) { if (g) __builtin_unreachable(); return 0; }'
run_ub_case "null_member_arr" "null pointer dereference" \
    'struct S { int pad; int arr[4]; }; struct S *volatile sp = (struct S *)0; int main(void) { return sp->arr[0]; }'

# Opt-in -fsanitize=return check (not enabled by default in C -fsanitize=undefined)
printf '%s\n' 'int f(int x) { if (x > 9) return 1; } volatile int g = 2; int main(void) { return f(g); }' > "${OUT_DIR}/ub_no_return.c"
"${ZEUS}" -fsanitize=return -O2 --verify-ir "${OUT_DIR}/ub_no_return.c" -o "${OUT_DIR}/ub_no_return"
set +e
sh -c '"$1" 2> "$2"' _ "${OUT_DIR}/ub_no_return" "${OUT_DIR}/ub_no_return.err" >/dev/null 2>&1
nr_rc=$?
set -e
if [ "${nr_rc}" -eq 0 ] || ! grep -Fq "without returning a value" "${OUT_DIR}/ub_no_return.err"; then
    echo "[test-ubsan] FAIL: opt-in -fsanitize=return did not trap cleanly!" >&2
    exit 1
fi

echo "[test-ubsan] OK: all 14 UB triggers + opt-in -fsanitize=return trapped cleanly"

echo "=== [test-ubsan] 3. Recoverable mode (-fsanitize-recover=undefined) ==="
cat > "${OUT_DIR}/recover.c" <<'EOF'
volatile int g = 2147483647;
int main(void) {
    int x = g + 1;
    return (x == (-2147483647 - 1)) ? 0 : 1;
}
EOF
"${ZEUS}" -fsanitize=undefined -fsanitize-recover=undefined -O2 --verify-ir "${OUT_DIR}/recover.c" -o "${OUT_DIR}/recover"
"${OUT_DIR}/recover" 2> "${OUT_DIR}/recover.err"
grep -Fq "runtime error: signed integer overflow in addition" "${OUT_DIR}/recover.err"
echo "[test-ubsan] OK: recoverable mode logged diagnostic and exited 0"

echo "=== [test-ubsan] 4. Clean C11 corpus zero-false-positive check (-O0 & -O2) ==="
for tc in 01_arith_64 04_structs_bitfields 07_sha256 08_json_parser 09_lz77_rbtree; do
    src="${ROOT}/tests/corpus/${tc}.c"
    for opt in O0 O2; do
        bin="${OUT_DIR}/clean_${tc}_${opt}"
        "${ZEUS}" -fsanitize=undefined -${opt} --verify-ir "${src}" -o "${bin}"
        "${bin}" > "${OUT_DIR}/clean_${tc}_${opt}.out" 2> "${OUT_DIR}/clean_${tc}_${opt}.err"
        if [ -s "${OUT_DIR}/clean_${tc}_${opt}.err" ]; then
            echo "[test-ubsan] FAIL: false positive on ${tc} (-${opt}):" >&2
            cat "${OUT_DIR}/clean_${tc}_${opt}.err" >&2
            exit 1
        fi
    done
done
echo "[test-ubsan] OK: 5/5 clean C11 corpus programs passed with 0 false positives"

echo "=== [test-ubsan] 5. Cross-target SSA UBSan codegen (ARM64 Linux/Win, x86_64, WASM32) ==="
cat > "${OUT_DIR}/xtarget.c" <<'EOF'
int compute(int a, int b, int *p) {
    int s = a + b;
    int q = s / (b ? b : 1);
    return q + *p;
}
EOF
for tgt in arm64-linux arm64-windows x86_64-darwin x86_64-linux x86_64-windows riscv64-linux wasm32 wasm64; do
    "${ZEUS}" --target="${tgt}" -fsanitize=undefined -O2 --verify-ir -c "${OUT_DIR}/xtarget.c" -o "${OUT_DIR}/xtarget_${tgt}.o"
done
echo "[test-ubsan] OK: cross-target SSA UBSan codegen verified on all 8 targets"
echo "[test-ubsan] ALL PASS"
