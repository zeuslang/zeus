#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ZEUS:-${ROOT}/build/${MODE}/zeus}"
CC="${CC:-cc}"
PROG="${ROOT}/tests/unit/zedpl_parity_prog.c"
WASI_INC="${ROOT}/include/zeus_wasi"
WASI_LIBC="${WASI_INC}/wasi_libc.c"

if [[ ! -x "${ZEUS}" ]]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

TMP_DIR="$(mktemp -d /tmp/zeus_zedpl_parity.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

REF_BIN="${TMP_DIR}/ref_clang"
REF_OUT="${TMP_DIR}/ref_clang.out"

echo "[zedpl-parity] Building reference oracle with ${CC} -std=c11 -O2 -ffp-contract=off..."
"${CC}" -std=c11 -O2 -ffp-contract=off -Wall -Wextra -Werror \
    "-I${ROOT}/include/zeus_builtin" "${PROG}" -lm -o "${REF_BIN}"
"${REF_BIN}" > "${REF_OUT}"

check_output() {
    local label="$1"
    local out_file="$2"
    if ! diff -u "${REF_OUT}" "${out_file}"; then
        echo "[zedpl-parity] FAIL: output mismatch on ${label}!" >&2
        exit 1
    fi
    echo "[zedpl-parity] OK: ${label} == clang -O2"
}

# 1. zeus -O0 (AOT)
"${ZEUS}" -O0 --verify-ir "${PROG}" -o "${TMP_DIR}/zeus_o0"
"${TMP_DIR}/zeus_o0" > "${TMP_DIR}/zeus_o0.out"
check_output "zeus -O0 (AOT)" "${TMP_DIR}/zeus_o0.out"

# 2. zeus -O2 & -Os (AOT)
"${ZEUS}" -O2 --verify-ir "${PROG}" -o "${TMP_DIR}/zeus_o2"
"${TMP_DIR}/zeus_o2" > "${TMP_DIR}/zeus_o2.out"
check_output "zeus -O2 (AOT)" "${TMP_DIR}/zeus_o2.out"
"${ZEUS}" -Os --verify-ir "${PROG}" -o "${TMP_DIR}/zeus_os"
"${TMP_DIR}/zeus_os" > "${TMP_DIR}/zeus_os.out"
check_output "zeus -Os (AOT)" "${TMP_DIR}/zeus_os.out"

# 3. zeus -O2 -fsafe-c (AOT Safe C, -Werror)
"${ZEUS}" -O2 -fsafe-c -Werror --verify-ir "${PROG}" -o "${TMP_DIR}/zeus_o2_safec"
"${TMP_DIR}/zeus_o2_safec" > "${TMP_DIR}/zeus_o2_safec.out"
check_output "zeus -O2 -fsafe-c (AOT)" "${TMP_DIR}/zeus_o2_safec.out"

# 4. zeus -O2 -run (in-process W^X JIT)
"${ZEUS}" -O2 -run "${PROG}" > "${TMP_DIR}/zeus_jit.out"
check_output "zeus -O2 -run (JIT)" "${TMP_DIR}/zeus_jit.out"

# 5. zeus -O0, -O2 & -Os -run-interp (SSA-IR bytecode interpreter)
"${ZEUS}" -O0 -run-interp "${PROG}" > "${TMP_DIR}/zeus_interp_o0.out"
check_output "zeus -O0 -run-interp (VM)" "${TMP_DIR}/zeus_interp_o0.out"
"${ZEUS}" -O2 -run-interp "${PROG}" > "${TMP_DIR}/zeus_interp.out"
check_output "zeus -O2 -run-interp (VM)" "${TMP_DIR}/zeus_interp.out"
"${ZEUS}" -Os -run-interp "${PROG}" > "${TMP_DIR}/zeus_interp_os.out"
check_output "zeus -Os -run-interp (VM)" "${TMP_DIR}/zeus_interp_os.out"

# 6. zeus --target=wasm32 -O0, -O2 & -Os (WASM32 WASI via wasmtime -W exceptions)
WASMTIME_BIN="$(command -v wasmtime || true)"
if [[ -z "${WASMTIME_BIN}" && -x "${HOME}/.wasmtime/bin/wasmtime" ]]; then
    WASMTIME_BIN="${HOME}/.wasmtime/bin/wasmtime"
fi
if [[ -z "${WASMTIME_BIN}" ]]; then
    echo "[zedpl-parity] SKIP: wasmtime not found (WASM32 parity verified in dedicated WASM suite)"
    echo "[zedpl-parity] ALL 8 NATIVE+INTERP BACKEND CONFIGS (-O0/-O2/-Os AOT, -O2 -fsafe-c, -run, -run-interp -O0/-O2/-Os) MATCHED clang -O2 BIT-FOR-BIT (3 wasm32 configs skipped)!"
else
    "${ZEUS}" --target=wasm32 -O0 --verify-ir "-I${WASI_INC}" "${WASI_LIBC}" "${PROG}" -o "${TMP_DIR}/zeus_wasm32_o0.wasm"
    "${WASMTIME_BIN}" -W exceptions "${TMP_DIR}/zeus_wasm32_o0.wasm" > "${TMP_DIR}/zeus_wasm32_o0.out"
    check_output "zeus --target=wasm32 -O0 (wasmtime)" "${TMP_DIR}/zeus_wasm32_o0.out"
    "${ZEUS}" --target=wasm32 -O2 --verify-ir "-I${WASI_INC}" "${WASI_LIBC}" "${PROG}" -o "${TMP_DIR}/zeus_wasm32.wasm"
    "${WASMTIME_BIN}" -W exceptions "${TMP_DIR}/zeus_wasm32.wasm" > "${TMP_DIR}/zeus_wasm32.out"
    check_output "zeus --target=wasm32 -O2 (wasmtime)" "${TMP_DIR}/zeus_wasm32.out"
    "${ZEUS}" --target=wasm32 -Os --verify-ir "-I${WASI_INC}" "${WASI_LIBC}" "${PROG}" -o "${TMP_DIR}/zeus_wasm32_os.wasm"
    "${WASMTIME_BIN}" -W exceptions "${TMP_DIR}/zeus_wasm32_os.wasm" > "${TMP_DIR}/zeus_wasm32_os.out"
    check_output "zeus --target=wasm32 -Os (wasmtime)" "${TMP_DIR}/zeus_wasm32_os.out"
    echo "[zedpl-parity] ALL 11 BACKEND CONFIGS (-O0/-O2/-Os AOT, -O2 -fsafe-c, -run, -run-interp -O0/-O2/-Os, wasm32 -O0/-O2/-Os) MATCHED clang -O2 BIT-FOR-BIT!"
fi
