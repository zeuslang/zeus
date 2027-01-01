#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/c23_tests"
CC="${CC:-cc}"
REF_CC="${REF_CC:-$(command -v clang || command -v cc || command -v gcc)}"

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

echo "=== [test-c23] 1. Differential C23 corpus vs clang -std=c23 (AOT -O0/-O1/-O2 + JIT) ==="
for tc in 01_c23_preproc_embed 02_c23_types_decls; do
    src="${ROOT}/tests/c23/${tc}.c"
    "${REF_CC}" -std=c23 -O2 -w "${src}" -o "${OUT_DIR}/${tc}_ref"
    "${OUT_DIR}/${tc}_ref" > "${OUT_DIR}/${tc}_ref.out"
    for opt in O0 O1 O2; do
        "${ZEUS}" -std=c23 -${opt} --verify-ir "${src}" -o "${OUT_DIR}/${tc}_${opt}"
        "${OUT_DIR}/${tc}_${opt}" > "${OUT_DIR}/${tc}_${opt}.out"
        diff -u "${OUT_DIR}/${tc}_ref.out" "${OUT_DIR}/${tc}_${opt}.out"
    done
    "${ZEUS}" -std=c23 -O2 --verify-ir -run "${src}" > "${OUT_DIR}/${tc}_jit.out"
    diff -u "${OUT_DIR}/${tc}_ref.out" "${OUT_DIR}/${tc}_jit.out"
    echo "[test-c23] OK: ${tc} (-O0/-O1/-O2 AOT & JIT == clang -std=c23)"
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
