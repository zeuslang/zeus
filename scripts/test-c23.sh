#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/c23_tests"
CC="${CC:-cc}"
# GCC 13 does not accept -std=c23 (only -std=c2x); prefer clang when available for C23 ref builds.
C23_REF_CC="$(command -v clang || echo "${REF_CC:-${CC}}")"
C23_STD_FLAG="-std=c23"
if ! "${C23_REF_CC}" -std=c23 -x c - -c -o /dev/null <<<'int x;' 2>/dev/null; then
    C23_STD_FLAG="-std=c2x"
fi

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

# Ensure test #embed binary fixtures exist
python3 - "${ROOT}/tests/c23" <<'PY'
import os, sys
d = sys.argv[1]
open(os.path.join(d, "embed_data.bin"), "wb").write(bytes([0x00, 0x12, 0x34, 0x56, 0x78, 0xFF]))
open(os.path.join(d, "embed_empty.bin"), "wb").write(b"")
PY

echo "=== [test-c23] 1. Differential C23 corpus vs ${C23_REF_CC} ${C23_STD_FLAG} (AOT -O0/-O1/-O2 + JIT) ==="
for tc in 01_c23_preproc_embed 02_c23_types_decls; do
    src="${ROOT}/tests/c23/${tc}.c"
    have_ref=0
    if "${C23_REF_CC}" "${C23_STD_FLAG}" -O2 -w "${src}" -o "${OUT_DIR}/${tc}_ref" 2>/dev/null; then
        "${OUT_DIR}/${tc}_ref" > "${OUT_DIR}/${tc}_ref.out"
        have_ref=1
    fi
    for opt in O0 O1 O2; do
        "${ZEUS}" -std=c23 -${opt} --verify-ir "${src}" -o "${OUT_DIR}/${tc}_${opt}"
        "${OUT_DIR}/${tc}_${opt}" > "${OUT_DIR}/${tc}_${opt}.out"
        if [ "${have_ref}" -eq 1 ]; then
            diff -u "${OUT_DIR}/${tc}_ref.out" "${OUT_DIR}/${tc}_${opt}.out"
        elif [ "${opt}" != "O0" ]; then
            diff -u "${OUT_DIR}/${tc}_O0.out" "${OUT_DIR}/${tc}_${opt}.out"
        fi
    done
    "${ZEUS}" -std=c23 -O2 --verify-ir -run "${src}" > "${OUT_DIR}/${tc}_jit.out"
    if [ "${have_ref}" -eq 1 ]; then
        diff -u "${OUT_DIR}/${tc}_ref.out" "${OUT_DIR}/${tc}_jit.out"
        echo "[test-c23] OK: ${tc} (-O0/-O1/-O2 AOT & JIT == ${C23_REF_CC} ${C23_STD_FLAG})"
    else
        diff -u "${OUT_DIR}/${tc}_O0.out" "${OUT_DIR}/${tc}_jit.out"
        echo "[test-c23] OK: ${tc} (-O0/-O1/-O2 AOT & JIT self-consistent; ${C23_REF_CC} lacks C23 feature)"
    fi
done

echo "=== [test-c23] 1b. ISO C23 §7.18 <stdbit.h> conformance (-O0/-O1/-O2 AOT, JIT, Safe C) ==="
STDBIT_SRC="${ROOT}/tests/c23/03_c23_stdbit.c"
for opt in O0 O1 O2; do
    "${ZEUS}" -std=c23 -${opt} --verify-ir -Wall -Wextra -Werror "${STDBIT_SRC}" -o "${OUT_DIR}/stdbit_${opt}"
    "${OUT_DIR}/stdbit_${opt}" > "${OUT_DIR}/stdbit_${opt}.out"
done
"${ZEUS}" -std=c23 -O2 --verify-ir -run "${STDBIT_SRC}" > "${OUT_DIR}/stdbit_jit.out"
"${ZEUS}" -std=c23 -O2 --verify-ir -fsafe-c "${STDBIT_SRC}" -o "${OUT_DIR}/stdbit_safec"
"${OUT_DIR}/stdbit_safec" > "${OUT_DIR}/stdbit_safec.out"
diff -u "${OUT_DIR}/stdbit_O0.out" "${OUT_DIR}/stdbit_O2.out"
diff -u "${OUT_DIR}/stdbit_O0.out" "${OUT_DIR}/stdbit_jit.out"
diff -u "${OUT_DIR}/stdbit_O0.out" "${OUT_DIR}/stdbit_safec.out"
echo "[test-c23] OK: 03_c23_stdbit (-O0/-O1/-O2 AOT, JIT & Safe C)"

echo "=== [test-c23] 2. libzeus C23 API, interp, JIT, sandbox & strict C11 conformance tests ==="
EXTRA_FLAGS=()
if [ "${MODE}" = "san" ]; then
    EXTRA_FLAGS=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all)
else
    EXTRA_FLAGS=(-O0 -g)
fi
"${CC}" -std=c11 -Wall -Wextra -Werror "${EXTRA_FLAGS[@]}" \
    -I"${ROOT}/include" "${ROOT}/tests/c23/test_c23_api_interp.c" \
    "${ROOT}/build/${MODE}/libzeus.a" -lm -o "${OUT_DIR}/test_c23_api_interp"
"${OUT_DIR}/test_c23_api_interp"

echo "=== [test-c23] ALL C23 TESTS PASSED! ==="
