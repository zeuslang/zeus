#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/abi"
mkdir -p "${OUT_DIR}"

"${REF_CC}" -std=c11 -Wall -Wextra -Werror -c -I"${ROOT}/tests/abi" "${ROOT}/tests/abi/abi_clang.c" -o "${OUT_DIR}/abi_clang.o"

for opt_flag in -O0 -O1 -O2; do
    tag="${opt_flag#-}"
    echo "[test-abi:${MODE}] testing ${REF_CC##*/} <-> zeus ABI interop (${opt_flag})..."
    "${ZEUS}" "${opt_flag}" -c -I"${ROOT}/tests/abi" "${ROOT}/tests/abi/abi_zeus.c" -o "${OUT_DIR}/abi_zeus_${tag}.o"
    "${REF_CC}" "${OUT_DIR}/abi_clang.o" "${OUT_DIR}/abi_zeus_${tag}.o" -o "${OUT_DIR}/abi_interop_${tag}"
    "${OUT_DIR}/abi_interop_${tag}"
done
