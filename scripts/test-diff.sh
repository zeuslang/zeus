#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
OPT="${OPT:-all}"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
LINK_LIBS=()
if [[ "$(uname -s)" == "Linux" ]]; then
    LINK_LIBS=(-lm)
    if "${REF_CC}" -x c - -latomic -o /dev/null <<<'int main(void){return 0;}' 2>/dev/null; then
        LINK_LIBS+=(-latomic)
    fi
fi
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/diff"
mkdir -p "${OUT_DIR}"

OPTS=()
if [[ "${OPT}" == "all" ]]; then
    OPTS=(-O0 -O1 -O2 -Os)
else
    OPTS=("-${OPT#-}")
fi

PASS=0
for src in "${ROOT}"/tests/corpus/*.c; do
    base="$(basename "${src}" .c)"
    clang_bin="${OUT_DIR}/${base}_clang"

    "${REF_CC}" -std=c11 -ffp-contract=off -O1 "${src}" ${LINK_LIBS[@]+"${LINK_LIBS[@]}"} -o "${clang_bin}"
    clang_out="$("${clang_bin}")"

    for opt_flag in "${OPTS[@]}"; do
        tag="${opt_flag#-}"
        zeus_obj="${OUT_DIR}/${base}_${tag}_zeus.o"
        zeus_bin="${OUT_DIR}/${base}_${tag}_zeus"

        # 1. ZEUS JIT mode (-run)
        jit_out="$("${ZEUS}" "${opt_flag}" -run "${src}")"
        if [[ "${jit_out}" != "${clang_out}" ]]; then
            echo "[test-diff:${MODE}] FAIL (JIT ${opt_flag}) on ${base}:" >&2
            echo "  ref : ${clang_out}" >&2
            echo "  zeus : ${jit_out}" >&2
            exit 1
        fi

        # 2. ZEUS AOT .o (Mach-O or ELF) linked with host compiler
        "${ZEUS}" "${opt_flag}" -c "${src}" -o "${zeus_obj}"
        "${REF_CC}" "${zeus_obj}" ${LINK_LIBS[@]+"${LINK_LIBS[@]}"} -o "${zeus_bin}"
        aot_out="$("${zeus_bin}")"
        if [[ "${aot_out}" != "${clang_out}" ]]; then
            echo "[test-diff:${MODE}] FAIL (AOT ${opt_flag}) on ${base}:" >&2
            echo "  ref : ${clang_out}" >&2
            echo "  zeus : ${aot_out}" >&2
            exit 1
        fi
    done

    echo "[test-diff:${MODE}] OK: ${base} (${OPTS[*]} JIT + AOT == ${REF_CC##*/})"
    PASS=$((PASS + 1))
done

# Multi-TU ThinLTO (-flto) differential + cross-TU inlining + speedup check
if [[ "${OPT}" == "all" || "${OPT}" == "O2" || "${OPT}" == "-O2" ]]; then
    LTO_DIR="${OUT_DIR}/lto_e2e"
    mkdir -p "${LTO_DIR}"
    cat > "${LTO_DIR}/math_tu.c" <<'EOF'
int lto_step_inline_me(int acc, int i) {
    return (acc * 33 + (i ^ 0x5a5a)) ^ (acc >> 3);
}
EOF
    cat > "${LTO_DIR}/main_tu.c" <<'EOF'
#include <stdio.h>
extern int lto_step_inline_me(int acc, int i);
int main(void) {
    int acc = 7;
    for (int i = 0; i < 20000000; i++) {
        acc = lto_step_inline_me(acc, i);
    }
    printf("lto=%d\n", acc);
    return 0;
}
EOF
    "${REF_CC}" -std=c11 -O2 "${LTO_DIR}/math_tu.c" "${LTO_DIR}/main_tu.c" -o "${LTO_DIR}/ref_bin"
    ref_lto_out="$("${LTO_DIR}/ref_bin")"

    # Non-LTO separate compilation + built-in link
    "${ZEUS}" -O2 -c "${LTO_DIR}/math_tu.c" -o "${LTO_DIR}/math_nolto.o"
    "${ZEUS}" -O2 -c "${LTO_DIR}/main_tu.c" -o "${LTO_DIR}/main_nolto.o"
    "${ZEUS}" -O2 "${LTO_DIR}/main_nolto.o" "${LTO_DIR}/math_nolto.o" -o "${LTO_DIR}/zeus_nolto"
    nolto_out="$("${LTO_DIR}/zeus_nolto")"

    # ThinLTO separate compilation (-flto) + built-in link
    "${ZEUS}" -O2 -flto -c "${LTO_DIR}/math_tu.c" -o "${LTO_DIR}/math_lto.o"
    "${ZEUS}" -O2 -flto -c "${LTO_DIR}/main_tu.c" -o "${LTO_DIR}/main_lto.o"
    "${ZEUS}" -O2 -flto "${LTO_DIR}/main_lto.o" "${LTO_DIR}/math_lto.o" -o "${LTO_DIR}/zeus_lto"
    lto_out="$("${LTO_DIR}/zeus_lto")"

    if [[ "${nolto_out}" != "${ref_lto_out}" || "${lto_out}" != "${ref_lto_out}" ]]; then
        echo "[test-diff:${MODE}] FAIL (multi-TU -flto): ref='${ref_lto_out}' nolto='${nolto_out}' lto='${lto_out}'" >&2
        exit 1
    fi

    # Verify cross-TU inlining eliminated lto_step_inline_me symbol from final binary
    if command -v nm >/dev/null 2>&1; then
        if nm "${LTO_DIR}/zeus_lto" 2>/dev/null | grep -q "lto_step_inline_me"; then
            echo "[test-diff:${MODE}] FAIL (multi-TU -flto): lto_step_inline_me was NOT inlined & eliminated!" >&2
            exit 1
        fi
    fi

    # Verify measurable speedup from cross-TU inlining (-flto faster than non-LTO; skip noisy wall-clock gate on CI)
    python3 - "${LTO_DIR}/zeus_nolto" "${LTO_DIR}/zeus_lto" <<'PY'
import os, subprocess, sys, time
def best_ms(bin_path):
    best = 1e9
    for _ in range(3):
        t0 = time.perf_counter()
        subprocess.run([bin_path], check=True, stdout=subprocess.DEVNULL)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < best:
            best = dt
    return best
t_nolto = best_ms(sys.argv[1])
t_lto = best_ms(sys.argv[2])
print(f"[test-diff] OK: multi-TU -flto (inlined & eliminated callee; nolto={t_nolto:.2f}ms, lto={t_lto:.2f}ms, {t_nolto/max(t_lto,0.01):.2f}x faster)")
if os.environ.get("CI") != "true" and t_lto >= t_nolto * 0.95:
    print(f"FAIL: expected measurable -flto speedup, got lto={t_lto:.2f}ms vs nolto={t_nolto:.2f}ms", file=sys.stderr)
    sys.exit(1)
PY
fi

echo "[test-diff:${MODE}] ALL ${PASS} DIFFERENTIAL TESTS PASSED across ${OPTS[*]}."
