#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
ABI_FUNCS="${ABI_FUNCS:-220}"
ABI_SEED="${ABI_SEED:-1337}"
OUT_DIR="${ROOT}/build/${MODE}/abi_fuzz"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

echo "=== [test-abi-fuzz:${MODE}] Building ABI fuzzer generator (${ABI_FUNCS} random signatures) ==="
"${REF_CC}" -std=c11 -O2 -Wall -Wextra -Werror \
    "${ROOT}/tests/abi/abi_fuzz_gen.c" -o "${OUT_DIR}/abi_fuzz_gen"
"${OUT_DIR}/abi_fuzz_gen" "${OUT_DIR}" "${ABI_FUNCS}" "${ABI_SEED}"

A_SRC="${OUT_DIR}/abi_fuzz_a.c"
B_SRC="${OUT_DIR}/abi_fuzz_b.c"
CHECKS=0

run_abi_arch() {
    local arch_tag="$1"
    local zeus_tgt="$2"
    local clang_arch="$3"
    local runner="$4"
    local arch_flags=()
    if [ -n "${clang_arch}" ]; then
        arch_flags=(-arch "${clang_arch}")
    fi

    echo "=== [test-abi-fuzz:${MODE}] Testing ${arch_tag} (${ABI_FUNCS} signatures x cc<->zeus x -O0/-O1/-O2/-Os) ==="

    # Reference: both caller A and callee B compiled with host cc/clang
    "${REF_CC}" "${arch_flags[@]}" -std=c11 -ffp-contract=off -O2 -I"${OUT_DIR}" \
        -c "${A_SRC}" -o "${OUT_DIR}/a_clang_${arch_tag}.o"
    "${REF_CC}" "${arch_flags[@]}" -std=c11 -ffp-contract=off -O2 -I"${OUT_DIR}" \
        -c "${B_SRC}" -o "${OUT_DIR}/b_clang_${arch_tag}.o"
    "${REF_CC}" "${arch_flags[@]}" \
        "${OUT_DIR}/a_clang_${arch_tag}.o" "${OUT_DIR}/b_clang_${arch_tag}.o" \
        -o "${OUT_DIR}/ref_${arch_tag}"
    local ref_out
    if [ -n "${runner}" ]; then
        ref_out="$(${runner} "${OUT_DIR}/ref_${arch_tag}")"
    else
        ref_out="$("${OUT_DIR}/ref_${arch_tag}")"
    fi

    for opt in -O0 -O1 -O2 -Os; do
        local tag="${opt#-}"
        "${ZEUS}" --target="${zeus_tgt}" "${opt}" --verify-ir -I"${OUT_DIR}" \
            -c "${A_SRC}" -o "${OUT_DIR}/a_zeus_${arch_tag}_${tag}.o"
        "${ZEUS}" --target="${zeus_tgt}" "${opt}" --verify-ir -I"${OUT_DIR}" \
            -c "${B_SRC}" -o "${OUT_DIR}/b_zeus_${arch_tag}_${tag}.o"

        # Direction 1: host cc caller A -> zeus callee B
        local bin1="${OUT_DIR}/c2m_${arch_tag}_${tag}"
        "${REF_CC}" "${arch_flags[@]}" \
            "${OUT_DIR}/a_clang_${arch_tag}.o" "${OUT_DIR}/b_zeus_${arch_tag}_${tag}.o" \
            -o "${bin1}"
        local out1
        if [ -n "${runner}" ]; then out1="$(${runner} "${bin1}")"; else out1="$("${bin1}")"; fi
        if [ "${out1}" != "${ref_out}" ]; then
            echo "[test-abi-fuzz] FAIL (${arch_tag} ${opt} cc->zeus): got '${out1}' != ref '${ref_out}'" >&2
            exit 1
        fi

        # Direction 2: zeus caller A -> host cc callee B
        local bin2="${OUT_DIR}/m2c_${arch_tag}_${tag}"
        "${REF_CC}" "${arch_flags[@]}" \
            "${OUT_DIR}/a_zeus_${arch_tag}_${tag}.o" "${OUT_DIR}/b_clang_${arch_tag}.o" \
            -o "${bin2}"
        local out2
        if [ -n "${runner}" ]; then out2="$(${runner} "${bin2}")"; else out2="$("${bin2}")"; fi
        if [ "${out2}" != "${ref_out}" ]; then
            echo "[test-abi-fuzz] FAIL (${arch_tag} ${opt} zeus->cc): got '${out2}' != ref '${ref_out}'" >&2
            exit 1
        fi

        CHECKS=$((CHECKS + 2))
        echo "[test-abi-fuzz:${MODE}] OK: ${arch_tag} ${opt} (cc->zeus AND zeus->cc == ${ref_out})"
    done
}

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [ "${HOST_OS}" = "Darwin" ]; then
    run_abi_arch "arm64" "arm64-darwin" "arm64" ""
    if arch -x86_64 /usr/bin/true 2>/dev/null; then
        run_abi_arch "x86_64" "x86_64-darwin" "x86_64" "arch -x86_64"
    else
        echo "[test-abi-fuzz] SKIP: x86_64 Rosetta 2 not available on this host"
    fi
elif [ "${HOST_OS}" = "Linux" ]; then
    if [ "${HOST_ARCH}" = "aarch64" ] || [ "${HOST_ARCH}" = "arm64" ]; then
        run_abi_arch "arm64-linux" "arm64-linux" "" ""
    else
        run_abi_arch "x86_64-linux" "x86_64-linux" "" ""
    fi
fi

echo "[test-abi-fuzz:${MODE}] ALL ${CHECKS} CROSS-COMPILER ABI FUZZ CONFIGS (${ABI_FUNCS} signatures each) PASSED (0 MISMATCHES)!"
