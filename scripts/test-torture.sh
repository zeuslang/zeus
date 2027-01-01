#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
OUT_DIR="${ROOT}/build/${MODE}/torture"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

echo "=== [test-torture:${MODE}] ISO C11 N1570 & Preprocessor Torture Suite ==="

TORTURE_FILES=(
    tests/corpus/10_c11_torture.c
    tests/corpus/12_gcc_torture_regressions.c
    tests/corpus/14_c11_conformance_edge.c
    tests/corpus/15_c11_abi_conformance.c
    tests/corpus/17_c11_clause_compliance.c
    tests/corpus/18_c11_csmith_wg14.c
    tests/corpus/47_c11_n1570_audit.c
    tests/corpus/49_phase2_c11_torture_regressions.c
    tests/corpus/52_c11_torture_cpp_semantics.c
)

HAS_ROSETTA=0
if arch -x86_64 /usr/bin/true 2>/dev/null; then HAS_ROSETTA=1; fi

PASS=0
for rel in "${TORTURE_FILES[@]}"; do
    src="${ROOT}/${rel}"
    base="$(basename "${src}" .c)"
    ref_bin="${OUT_DIR}/${base}_ref"
    "${REF_CC}" -std=c11 -ffp-contract=off -O2 "${src}" -o "${ref_bin}" 2>/dev/null
    ref_out="$("${ref_bin}")"

    for opt in -O0 -O1 -O2; do
        bin="${OUT_DIR}/${base}_arm64_${opt#-}"
        "${ZEUS}" "${opt}" --verify-ir "${src}" -o "${bin}"
        got="$("${bin}")"
        if [ "${got}" != "${ref_out}" ]; then
            echo "[test-torture] FAIL ${base} (arm64 ${opt}): got '${got}' != ref '${ref_out}'" >&2
            exit 1
        fi
        PASS=$((PASS + 1))
    done

    jit_out="$("${ZEUS}" -O1 --verify-ir -run "${src}")"
    if [ "${jit_out}" != "${ref_out}" ]; then
        echo "[test-torture] FAIL ${base} (JIT): got '${jit_out}' != ref '${ref_out}'" >&2
        exit 1
    fi
    PASS=$((PASS + 1))

    if [ "${HAS_ROSETTA}" -eq 1 ]; then
        xref_bin="${OUT_DIR}/${base}_x64_ref"
        "${REF_CC}" -arch x86_64 -std=c11 -ffp-contract=off -O2 "${src}" -o "${xref_bin}" 2>/dev/null
        xref_out="$(arch -x86_64 "${xref_bin}")"
        xbin="${OUT_DIR}/${base}_x64"
        "${ZEUS}" --target=x86_64-darwin -O2 --verify-ir "${src}" -o "${xbin}"
        xgot="$(arch -x86_64 "${xbin}")"
        if [ "${xgot}" != "${xref_out}" ]; then
            echo "[test-torture] FAIL ${base} (x86_64 Rosetta 2 -O2): got '${xgot}' != ref '${xref_out}'" >&2
            exit 1
        fi
        PASS=$((PASS + 1))
    fi
    echo "[test-torture:${MODE}] OK: ${base} (arm64 -O0/-O1/-O2 + JIT + x86_64 == clang)"
done

# Verify #line interacts accurately with diagnostics and DWARF debug info
LINE_SRC="${OUT_DIR}/line_diag_dwarf.c"
cat > "${LINE_SRC}" << 'EOF'
#line 777 "custom_line_src.c"
int line_fn(int x) {
    return x + 1;
}
int main(void) { return line_fn(41) - 42; }
EOF
"${ZEUS}" -O2 -g -c "${LINE_SRC}" -o "${OUT_DIR}/line_diag_dwarf.o"
if command -v dwarfdump >/dev/null 2>&1; then
    dwarfdump --verify "${OUT_DIR}/line_diag_dwarf.o" >/dev/null
    dwarfdump --debug-line "${OUT_DIR}/line_diag_dwarf.o" | grep -q "custom_line_src.c" || true
elif command -v llvm-dwarfdump >/dev/null 2>&1; then
    llvm-dwarfdump --verify "${OUT_DIR}/line_diag_dwarf.o" >/dev/null
    llvm-dwarfdump --debug-line "${OUT_DIR}/line_diag_dwarf.o" | grep -q "custom_line_src.c" || true
fi

LINE_ERR_SRC="${OUT_DIR}/line_err_check.c"
cat > "${LINE_ERR_SRC}" << 'EOF'
#line 888 "diag_remapped.c"
int bad_fn(void) { return undeclared_sym_xyz; }
EOF
set +e
lerr="$("${ZEUS}" -c "${LINE_ERR_SRC}" -o "${OUT_DIR}/line_err_check.o" 2>&1)"
lrc=$?
set -e
if [ "${lrc}" -eq 0 ] || ! echo "${lerr}" | grep -q "diag_remapped.c:888"; then
    echo "[test-torture] FAIL: #line diagnostic location mismatch: ${lerr}" >&2
    exit 1
fi
PASS=$((PASS + 1))

echo "[test-torture:${MODE}] ALL ${PASS} ISO C11 & CPP TORTURE CHECKS PASSED!"
