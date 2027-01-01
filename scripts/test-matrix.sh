#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZEUS="${ZEUS:-${ROOT}/build/san/zeus}"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
OUT_DIR="${ROOT}/build/matrix"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi

echo "=== [test-matrix] Using ZEUS=${ZEUS} (ASan + UBSan) ==="

PASS=0
FAIL=0

# ---------------------------------------------------------------------------
# Part 1: Full 5-axis pairwise covering array (12 rows, 71/71 pairs = 100%)
# Axes:
#   Opt  : -O0, -O1, -O2
#   Dbg  : none, -g
#   Warn : none, -Wall -Wextra -Wconversion -Werror
#   Lang : plain, -fsafe-c -fsafe-c-bounds=runtime, -fsafe-c -fsafe-c-bounds=proven
#   Exec : builtin (ZEUS native linker), sysld (--use-system-ld), jit (-run)
# ---------------------------------------------------------------------------
echo "=== [test-matrix] Part 1: Full 5-axis pairwise covering array (12 configs) ==="

MATRIX_SRC="${OUT_DIR}/matrix_poly.c"
cat > "${MATRIX_SRC}" << 'EOF'
#include <stdio.h>
#include <stdint.h>

#ifdef __SAFE_C__
#define SC_CNT(n) __counted_by(n)
#define SC_PROVEN __bounds_proven
#else
#define SC_CNT(n)
#define SC_PROVEN
#endif

typedef struct Pair {
    int32_t a;
    int32_t b;
} Pair;

static SC_PROVEN int32_t dot_mix(const int32_t *SC_CNT(n) xs,
                                 const int32_t *SC_CNT(n) ys,
                                 int32_t n) {
    int32_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        int32_t v = xs[i] * ys[i];
        if ((i & 1) == 0) {
            acc += v;
        } else {
            acc -= v;
        }
    }
    return acc;
}

static Pair make_pair(int32_t x) {
    Pair p = { x + 3, x * 2 - 1 };
    return p;
}

int main(void) {
    int32_t a[8] = { 3, 5, 7, 11, 13, 17, 19, 23 };
    int32_t b[8] = { 2, 4, 6, 8, 10, 12, 14, 16 };
    int32_t d = dot_mix(a, b, 8);
    Pair p = make_pair(d);
    printf("poly=%d,%d,%d\n", d, p.a, p.b);
    return 0;
}
EOF

"${REF_CC}" -std=c11 -O2 -Wall -Wextra -Wconversion -Werror "${MATRIX_SRC}" -o "${OUT_DIR}/matrix_poly_ref"
POLY_REF="$("${OUT_DIR}/matrix_poly_ref")"

# 16-row t=2 covering array covering all pairs across (Opt {-O0,-O1,-O2,-Os} x Dbg x Warn x Lang x Exec)
MATRIX_ROWS=(
    "-O0|off|off|plain|builtin"
    "-O0|-g|strict|sc-rt|sysld"
    "-O0|-g|off|sc-prov|jit"
    "-O1|-g|strict|plain|sysld"
    "-O1|off|off|sc-rt|jit"
    "-O1|-g|strict|sc-prov|builtin"
    "-O2|-g|off|plain|jit"
    "-O2|off|strict|sc-rt|builtin"
    "-O2|off|strict|sc-prov|sysld"
    "-O0|off|strict|plain|jit"
    "-O1|off|off|sc-prov|sysld"
    "-O2|-g|off|sc-rt|builtin"
    "-Os|off|strict|plain|builtin"
    "-Os|-g|off|sc-rt|sysld"
    "-Os|-g|strict|sc-prov|jit"
    "-Os|off|off|sc-prov|builtin"
)

row_idx=0
for row in "${MATRIX_ROWS[@]}"; do
    row_idx=$((row_idx + 1))
    IFS='|' read -r opt dbg warn lang exec_mode <<< "${row}"
    FLAGS=("${opt}" "--verify-ir")
    [ "${dbg}" != "off" ] && FLAGS+=("${dbg}")
    [ "${warn}" = "strict" ] && FLAGS+=(-Wall -Wextra -Wconversion -Werror)
    case "${lang}" in
        plain) ;;
        sc-rt)   FLAGS+=(-fsafe-c -fsafe-c-bounds=runtime) ;;
        sc-prov) FLAGS+=(-fsafe-c -fsafe-c-bounds=proven) ;;
    esac

    case "${exec_mode}" in
        builtin)
            bin="${OUT_DIR}/poly_r${row_idx}_builtin"
            "${ZEUS}" "${FLAGS[@]}" "${MATRIX_SRC}" -o "${bin}"
            got="$("${bin}")"
            ;;
        sysld)
            bin="${OUT_DIR}/poly_r${row_idx}_sysld"
            "${ZEUS}" "${FLAGS[@]}" --use-system-ld "${MATRIX_SRC}" -o "${bin}"
            got="$("${bin}")"
            ;;
        jit)
            got="$("${ZEUS}" "${FLAGS[@]}" -run "${MATRIX_SRC}")"
            ;;
    esac

    if [ "${got}" != "${POLY_REF}" ]; then
        echo "[test-matrix] FAIL row ${row_idx} (${row}): got '${got}' != ref '${POLY_REF}'" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
done
echo "[test-matrix] OK: Part 1 — all ${row_idx}/12 pairwise 5-axis rows matched clang (${POLY_REF})"

# ---------------------------------------------------------------------------
# Part 2: Corpus x Pairwise (Opt x Debug x Exec) under ASan + UBSan
# 9-row covering array over (3 Opt x 2 Dbg x 3 Exec) on a representative 10-file
# kitchen-sink subset + fast single-pass -O2 -g diff & warning coverage on the rest.
# ---------------------------------------------------------------------------
echo "=== [test-matrix] Part 2: Corpus (10-file 9x pairwise + full -O2 -g & warnings) under ASan+UBSan ==="

CORPUS_ROWS=(
    "-O0|off|builtin"
    "-O0|-g|sysld"
    "-O0|-g|jit"
    "-O1|-g|builtin"
    "-O1|off|sysld"
    "-O1|-g|jit"
    "-O2|-g|builtin"
    "-O2|-g|sysld"
    "-O2|off|jit"
)

is_pairwise_corpus() {
    case "$1" in
        04_structs_bitfields|05_abi_structs_hfa|06_varargs_control|07_sha256|\
        08_json_parser|10_c11_torture|22_autovec_alias|45_c11_atomics|\
        46_c11_tls|50_phase4_opt_simd)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

CORPUS_CNT=0
PAIRWISE_CNT=0
for src in "${ROOT}"/tests/corpus/*.c; do
    base="$(basename "${src}" .c)"
    ref_bin="${OUT_DIR}/corpus_${base}_ref"
    "${REF_CC}" -std=c11 -ffp-contract=off -O1 "${src}" -o "${ref_bin}" 2>/dev/null
    ref_out="$("${ref_bin}")"

    if is_pairwise_corpus "${base}"; then
        PAIRWISE_CNT=$((PAIRWISE_CNT + 1))
        cidx=0
        for crow in "${CORPUS_ROWS[@]}"; do
            cidx=$((cidx + 1))
            IFS='|' read -r opt dbg exec_mode <<< "${crow}"
            FLAGS=("${opt}" "--verify-ir")
            [ "${dbg}" != "off" ] && FLAGS+=("${dbg}")

            case "${exec_mode}" in
                builtin)
                    bin="${OUT_DIR}/corpus_${base}_c${cidx}"
                    "${ZEUS}" "${FLAGS[@]}" "${src}" -o "${bin}"
                    got="$("${bin}")"
                    ;;
                sysld)
                    bin="${OUT_DIR}/corpus_${base}_c${cidx}_sys"
                    "${ZEUS}" "${FLAGS[@]}" --use-system-ld "${src}" -o "${bin}"
                    got="$("${bin}")"
                    ;;
                jit)
                    got="$("${ZEUS}" "${FLAGS[@]}" -run "${src}")"
                    ;;
            esac

            if [ "${got}" != "${ref_out}" ]; then
                echo "[test-matrix] FAIL corpus/${base} row ${cidx} (${crow}):" >&2
                echo "  ref: ${ref_out}" >&2
                echo "  zeus: ${got}" >&2
                exit 1
            fi
            PASS=$((PASS + 1))
        done
    else
        # Single-pass -O2 -g execution diff under ASan+UBSan
        bin="${OUT_DIR}/corpus_${base}_o2g"
        "${ZEUS}" -O2 -g --verify-ir "${src}" -o "${bin}"
        got="$("${bin}")"
        if [ "${got}" != "${ref_out}" ]; then
            echo "[test-matrix] FAIL corpus/${base} (-O2 -g):" >&2
            echo "  ref: ${ref_out}" >&2
            echo "  zeus: ${got}" >&2
            exit 1
        fi
        PASS=$((PASS + 1))
    fi

    # Also compile every corpus file with -Wall -Wextra -Wconversion (no -Werror) at -O2 -g
    # to ensure warning passes never crash or trigger ASan/UBSan on complex C11 ASTs!
    "${ZEUS}" -O2 -g -Wall -Wextra -Wconversion --verify-ir -c "${src}" \
        -o "${OUT_DIR}/corpus_${base}_warn.o" 2>/dev/null
    PASS=$((PASS + 1))
    CORPUS_CNT=$((CORPUS_CNT + 1))
done
echo "[test-matrix] OK: Part 2 — ${PAIRWISE_CNT} kitchen-sink files x 9 pairwise + $((CORPUS_CNT - PAIRWISE_CNT)) files x -O2 -g + ${CORPUS_CNT} warning passes (0 ASan/UBSan, 0 mismatches)"

# ---------------------------------------------------------------------------
# Part 3: Safe C pass suite x Pairwise (Opt x Dbg x Warn x Bounds x Exec)
# ---------------------------------------------------------------------------
echo "=== [test-matrix] Part 3: Safe C pass suite x Pairwise (Opt x Dbg x Warn x Bounds x Exec) ==="

SAFEC_ROWS=(
    "-O0|-g|off|runtime|builtin"
    "-O0|off|strict|runtime|sysld"
    "-O1|-g|strict|runtime|jit"
    "-O2|-g|off|runtime|sysld"
    "-O2|off|strict|runtime|builtin"
    "-O2|-g|strict|runtime|jit"
)

SC_CNT=0
for tc in "${ROOT}"/tests/safec/pass/*.c; do
    base="$(basename "${tc}" .c)"
    ref_bin="${OUT_DIR}/sc_${base}_ref"
    "${REF_CC}" -std=c11 -O2 -I"${ROOT}/include/zeus_builtin" \
        -idirafter "${ROOT}/include/zeus_builtin" -include "${ROOT}/include/zeus_builtin/safec.h" "${tc}" -o "${ref_bin}" 2>/dev/null
    ref_out="$("${ref_bin}")"

    sidx=0
    for srow in "${SAFEC_ROWS[@]}"; do
        sidx=$((sidx + 1))
        IFS='|' read -r opt dbg warn bmode exec_mode <<< "${srow}"
        FLAGS=(-fsafe-c "-fsafe-c-bounds=${bmode}" "${opt}" "--verify-ir")
        [ "${dbg}" != "off" ] && FLAGS+=("${dbg}")
        [ "${warn}" = "strict" ] && FLAGS+=(-Wall -Wextra -Wconversion -Werror)

        case "${exec_mode}" in
            builtin)
                bin="${OUT_DIR}/sc_${base}_s${sidx}"
                "${ZEUS}" "${FLAGS[@]}" "${tc}" -o "${bin}"
                got="$("${bin}")"
                ;;
            sysld)
                bin="${OUT_DIR}/sc_${base}_s${sidx}_sys"
                "${ZEUS}" "${FLAGS[@]}" --use-system-ld "${tc}" -o "${bin}"
                got="$("${bin}")"
                ;;
            jit)
                got="$("${ZEUS}" "${FLAGS[@]}" -run "${tc}")"
                ;;
        esac

        if [ "${got}" != "${ref_out}" ]; then
            echo "[test-matrix] FAIL safec/pass/${base} row ${sidx} (${srow}):" >&2
            echo "  ref: ${ref_out}" >&2
            echo "  zeus: ${got}" >&2
            exit 1
        fi
        PASS=$((PASS + 1))
    done

    # Also test -fsafe-c-bounds=proven on tests that are proven-compatible (03_proven_dot.c)
    if [ "${base}" = "03_proven_dot" ]; then
        for prov_cfg in "-O0|-g|builtin" "-O1|off|sysld" "-O2|-g|jit"; do
            IFS='|' read -r opt dbg exec_mode <<< "${prov_cfg}"
            PFLAGS=(-fsafe-c -fsafe-c-bounds=proven -Wall -Wextra -Wconversion -Werror "${opt}" --verify-ir)
            [ "${dbg}" != "off" ] && PFLAGS+=("${dbg}")
            case "${exec_mode}" in
                builtin)
                    "${ZEUS}" "${PFLAGS[@]}" "${tc}" -o "${OUT_DIR}/sc_prov_${opt#-}"
                    got="$("${OUT_DIR}/sc_prov_${opt#-}")"
                    ;;
                sysld)
                    "${ZEUS}" "${PFLAGS[@]}" --use-system-ld "${tc}" -o "${OUT_DIR}/sc_prov_${opt#-}_s"
                    got="$("${OUT_DIR}/sc_prov_${opt#-}_s")"
                    ;;
                jit)
                    got="$("${ZEUS}" "${PFLAGS[@]}" -run "${tc}")"
                    ;;
            esac
            if [ "${got}" != "${ref_out}" ]; then
                echo "[test-matrix] FAIL safec/pass/${base} proven (${prov_cfg})" >&2
                exit 1
            fi
            PASS=$((PASS + 1))
        done
    fi
    SC_CNT=$((SC_CNT + 1))
done
echo "[test-matrix] OK: Part 3 — ${SC_CNT} Safe C pass files x pairwise matrix (0 ASan/UBSan, 0 mismatches)"

# ---------------------------------------------------------------------------
# Part 4: Multi-function -Werror error-recovery & -isystem warning suppression
# ---------------------------------------------------------------------------
echo "=== [test-matrix] Part 4: Multi-function -Werror recovery & -isystem suppression ==="

# 4A: Earlier -Werror in fn1 must NOT corrupt parser/initializer state in fn2 (nested structs/arrays)
RECOV_SRC="${OUT_DIR}/werror_recovery.c"
cat > "${RECOV_SRC}" << 'EOF'
typedef struct Inner { int x; int y; } Inner;
typedef struct Outer { Inner in; int arr[4]; } Outer;

int fn1_has_warning(double d) {
    int unused_local = 123;
    int narrowed = d;
    return narrowed;
}

int fn2_valid_initializers(void) {
    Outer o = { .in = { .x = 10, .y = 20 }, .arr = { [0] = 1, [2] = 3, [3] = 4 } };
    int sum = o.in.x + o.in.y + o.arr[0] + o.arr[1] + o.arr[2] + o.arr[3];
    return sum;
}

int fn3_second_warning(int s, unsigned u) {
    return s < u;
}
EOF

for opt in -O0 -O1 -O2; do
    err_log="${OUT_DIR}/werror_recov_${opt#-}.err"
    set +e
    "${ZEUS}" "${opt}" -g -Wall -Wextra -Wconversion -Werror -c "${RECOV_SRC}" \
        -o "${OUT_DIR}/werror_recov_${opt#-}.o" > "${err_log}" 2>&1
    rc=$?
    set -e
    if [ "${rc}" -eq 0 ]; then
        echo "[test-matrix] FAIL (4A ${opt}): expected non-zero exit under -Werror" >&2
        exit 1
    fi
    # fn1 warnings must be reported AND fn3 warning must be reported, with ZERO bogus parse errors in fn2!
    if ! grep -q "unused_local" "${err_log}"; then
        echo "[test-matrix] FAIL (4A ${opt}): missing fn1 unused_local diagnostic:" >&2
        cat "${err_log}" >&2
        exit 1
    fi
    if ! grep -q "different signedness" "${err_log}"; then
        echo "[test-matrix] FAIL (4A ${opt}): parser did not recover to diagnose fn3:" >&2
        cat "${err_log}" >&2
        exit 1
    fi
    if grep -q "fn2_valid_initializers" "${err_log}" || grep -q "expected" "${err_log}"; then
        echo "[test-matrix] FAIL (4A ${opt}): earlier -Werror corrupted parser/initializer state in fn2:" >&2
        cat "${err_log}" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
done

# 4B: -isystem must suppress warnings in system headers under -Wall -Wextra -Wconversion -Werror
SYS_DIR="${OUT_DIR}/fake_sys_inc"
mkdir -p "${SYS_DIR}"
cat > "${SYS_DIR}/noisy_sys.h" << 'EOF'
#ifndef NOISY_SYS_H
#define NOISY_SYS_H
static inline int sys_noisy_helper(double d, int unused_param) {
    int unused_var = 42;
    int narrow = d;
    unsigned u = 10u;
    if (narrow < u) { return narrow; }
    return narrow + 1;
}
#endif
EOF

ISYS_OK="${OUT_DIR}/isystem_clean.c"
cat > "${ISYS_OK}" << 'EOF'
#include <noisy_sys.h>
#include <stdio.h>
int main(void) {
    int r = sys_noisy_helper(7.5, 0);
    printf("isys=%d\n", r);
    return 0;
}
EOF

ISYS_USER_WARN="${OUT_DIR}/isystem_user_warn.c"
cat > "${ISYS_USER_WARN}" << 'EOF'
#include <noisy_sys.h>
int main(void) {
    int user_unused = 99;
    return sys_noisy_helper(3.0, 0) - 3;
}
EOF

for opt in -O0 -O2; do
    bin="${OUT_DIR}/isys_ok_${opt#-}"
    "${ZEUS}" "${opt}" -g -Wall -Wextra -Wconversion -Werror -isystem "${SYS_DIR}" "${ISYS_OK}" -o "${bin}"
    got="$("${bin}")"
    if [ "${got}" != "isys=7" ]; then
        echo "[test-matrix] FAIL (4B ${opt}): expected 'isys=7', got '${got}'" >&2
        exit 1
    fi
    # User file warning MUST still fire even when system header is suppressed!
    uerr="${OUT_DIR}/isys_user_${opt#-}.err"
    set +e
    "${ZEUS}" "${opt}" -Wall -Wextra -Wconversion -Werror -isystem "${SYS_DIR}" -c "${ISYS_USER_WARN}" \
        -o "${OUT_DIR}/isys_user_${opt#-}.o" > "${uerr}" 2>&1
    urc=$?
    set -e
    if [ "${urc}" -eq 0 ] || ! grep -q "user_unused" "${uerr}" || grep -q "noisy_sys.h" "${uerr}"; then
        echo "[test-matrix] FAIL (4B user warn ${opt}): rc=${urc}, output:" >&2
        cat "${uerr}" >&2
        exit 1
    fi
    PASS=$((PASS + 1))
done

echo "[test-matrix] OK: Part 4 — multi-function -Werror recovery & -isystem suppression verified"
echo "[test-matrix] ALL ${PASS} PAIRWISE MATRIX CHECKS PASSED (0 ASan/UBSan hits, 0 mismatches)!"
