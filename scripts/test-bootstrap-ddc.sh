#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-cc}"

BOOT_A="/tmp/zeus_boot_a"
BOOT_B="/tmp/zeus_boot_b"
BOOT_C="/tmp/zeus_boot_c"
BOOT_D="/tmp/zeus_boot_d"

cleanup() {
    rm -rf "${BOOT_A}" "${BOOT_B}" "${BOOT_C}" "${BOOT_D}"
}
trap cleanup EXIT

cleanup
mkdir -p "${BOOT_A}" "${BOOT_B}" "${BOOT_C}" "${BOOT_D}"

# shellcheck source=scripts/sources.sh
source "${ROOT}/scripts/sources.sh"
SRCS=("${LIB_SRCS[@]}" "${CLI_SRCS[@]}")
NSRCS="${#SRCS[@]}"

stage_tree() {
    local dst="$1"
    mkdir -p "${dst}/tree"
    cp -R "${ROOT}/include" "${dst}/tree/include"
    cp -R "${ROOT}/src" "${dst}/tree/src"
}

stage_tree "${BOOT_A}"
stage_tree "${BOOT_B}"
stage_tree "${BOOT_C}"
stage_tree "${BOOT_D}"

build_with_clang() {
    local tree_dir="$1"
    local opt_flag="$2"
    local out_dir="$3"
    local out_bin="$4"
    mkdir -p "${out_dir}"
    local objs=()
    (
        cd "${tree_dir}"
        for src in "${SRCS[@]}"; do
            local obj="${out_dir}/${src//\//_}.o"
            "${CC}" -std=c11 "${opt_flag}" -DNDEBUG -Wall -Wextra -Werror \
                -Iinclude -Isrc -c "${src}" -o "${obj}"
            objs+=("${obj}")
        done
        "${CC}" "${objs[@]}" -lm -lpthread -o "${out_bin}"
    )
}

build_with_zeus() {
    local compiler="$1"
    local tree_dir="$2"
    local out_dir="$3"
    local out_bin="$4"
    mkdir -p "${out_dir}"
    local objs=()
    (
        cd "${tree_dir}"
        for src in "${SRCS[@]}"; do
            local obj="${out_dir}/${src//\//_}.o"
            LC_ALL=C TZ=UTC "${compiler}" -O2 -DNDEBUG -Wall -Wextra -Wconversion -Werror \
                -Iinclude -Isrc -c "${src}" -o "${obj}"
            objs+=("${obj}")
        done
        LC_ALL=C TZ=UTC "${compiler}" "${objs[@]}" -lm -lpthread -o "${out_bin}"
    )
}

echo "[bootstrap-ddc] Stage 1A: building with host ${CC} -O2 in ${BOOT_A}..."
build_with_clang "${BOOT_A}/tree" "-O2" "${BOOT_A}/obj_o2" "${BOOT_A}/zeus"

echo "[bootstrap-ddc] Stage 1B (DDC): building with host ${CC} -O0 in ${BOOT_A}..."
build_with_clang "${BOOT_A}/tree" "-O0" "${BOOT_A}/obj_o0" "${BOOT_A}/zeus_o0"

echo "[bootstrap-ddc] Stage 2: building ${NSRCS} sources with Stage 1A in ${BOOT_B}..."
build_with_zeus "${BOOT_A}/zeus" "${BOOT_B}/tree" "${BOOT_B}/obj" "${BOOT_B}/zeus"

echo "[bootstrap-ddc] Stage 3: building ${NSRCS} sources with Stage 2 in ${BOOT_C}..."
build_with_zeus "${BOOT_B}/zeus" "${BOOT_C}/tree" "${BOOT_C}/obj" "${BOOT_C}/zeus"

echo "[bootstrap-ddc] Stage 2-DDC: building ${NSRCS} sources with Stage 1B (-O0 seed) in ${BOOT_D}..."
build_with_zeus "${BOOT_A}/zeus_o0" "${BOOT_D}/tree" "${BOOT_D}/obj" "${BOOT_D}/zeus"

SHA_S2="$(shasum -a 256 "${BOOT_B}/zeus" | awk '{print $1}')"
SHA_S3="$(shasum -a 256 "${BOOT_C}/zeus" | awk '{print $1}')"
SHA_DDC="$(shasum -a 256 "${BOOT_D}/zeus" | awk '{print $1}')"

echo "[bootstrap-ddc] Stage 2     SHA-256: ${SHA_S2}"
echo "[bootstrap-ddc] Stage 3     SHA-256: ${SHA_S3}"
echo "[bootstrap-ddc] Stage 2-DDC SHA-256: ${SHA_DDC}"

DIFFS=0
for src in "${SRCS[@]}"; do
    base="${src//\//_}.o"
    if ! cmp -s "${BOOT_B}/obj/${base}" "${BOOT_C}/obj/${base}"; then
        echo "[bootstrap-ddc] FAIL: Stage 2 != Stage 3 object mismatch on ${src} (${base})" >&2
        DIFFS=$((DIFFS + 1))
    fi
    if ! cmp -s "${BOOT_B}/obj/${base}" "${BOOT_D}/obj/${base}"; then
        echo "[bootstrap-ddc] FAIL: Stage 2 != Stage 2-DDC object mismatch on ${src} (${base})" >&2
        DIFFS=$((DIFFS + 1))
    fi
done

if [[ "${SHA_S2}" != "${SHA_S3}" ]]; then
    echo "[bootstrap-ddc] FAIL: Stage 2 != Stage 3 executable SHA-256 mismatch!" >&2
    DIFFS=$((DIFFS + 1))
fi
if [[ "${SHA_S2}" != "${SHA_DDC}" ]]; then
    echo "[bootstrap-ddc] FAIL: Stage 2 != Stage 2-DDC executable SHA-256 mismatch!" >&2
    DIFFS=$((DIFFS + 1))
fi

# Verify no temporary build directory paths leaked into the emitted binaries
if strings "${BOOT_B}/zeus" | grep -q '/tmp/zeus_boot_'; then
    echo "[bootstrap-ddc] FAIL: build directory path '/tmp/zeus_boot_' leaked into Stage 2 binary!" >&2
    DIFFS=$((DIFFS + 1))
fi
if strings "${BOOT_C}/zeus" | grep -q '/tmp/zeus_boot_'; then
    echo "[bootstrap-ddc] FAIL: build directory path '/tmp/zeus_boot_' leaked into Stage 3 binary!" >&2
    DIFFS=$((DIFFS + 1))
fi

if [[ "${DIFFS}" -ne 0 ]]; then
    echo "[bootstrap-ddc] FAILED (${DIFFS} discrepancies)." >&2
    exit 1
fi

# Smoke-verify Stage 3 works on real C11 programs
"${BOOT_C}/zeus" --version
for tc in 01_arith_64.c 07_sha256.c; do
    SMOKE_OUT="$("${BOOT_C}/zeus" -O2 -run "${ROOT}/tests/corpus/${tc}")"
    REF_OUT="$("${BOOT_A}/zeus" -O2 -run "${ROOT}/tests/corpus/${tc}")"
    if [[ "${SMOKE_OUT}" != "${REF_OUT}" ]]; then
        echo "[bootstrap-ddc] FAIL: Stage 3 execution output mismatch on ${tc}!" >&2
        exit 1
    fi
done

echo "[bootstrap-ddc] OK: Cross-Directory 3-Stage Fixpoint + DDC PASSED (${NSRCS}/${NSRCS} .o files + binaries bit-exact, SHA-256=${SHA_S2})!"
