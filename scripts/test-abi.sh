#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ABI_CC="${ABI_CC:-$(command -v clang || echo "${REF_CC:-cc}")}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/abi"
mkdir -p "${OUT_DIR}"

"${ABI_CC}" -std=c11 -Wall -Wextra -Werror -c -I"${ROOT}/tests/abi" "${ROOT}/tests/abi/abi_clang.c" -o "${OUT_DIR}/abi_clang.o"

for opt_flag in -O0 -O1 -O2; do
    tag="${opt_flag#-}"
    echo "[test-abi:${MODE}] testing ${ABI_CC##*/} <-> zeus ABI interop (${opt_flag})..."
    "${ZEUS}" "${opt_flag}" -c -I"${ROOT}/tests/abi" "${ROOT}/tests/abi/abi_zeus.c" -o "${OUT_DIR}/abi_zeus_${tag}.o"
    "${ABI_CC}" "${OUT_DIR}/abi_clang.o" "${OUT_DIR}/abi_zeus_${tag}.o" -o "${OUT_DIR}/abi_interop_${tag}"
    "${OUT_DIR}/abi_interop_${tag}"
done
