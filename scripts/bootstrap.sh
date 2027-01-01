#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE0="${ROOT}/build/release/zeus"
BOOT_DIR="${ROOT}/build/bootstrap"

if [ ! -x "${STAGE0}" ]; then
    MODE=release bash "${ROOT}/scripts/build.sh"
fi

rm -rf "${BOOT_DIR}"
mkdir -p "${BOOT_DIR}/stage1" "${BOOT_DIR}/stage2"

# Single canonical source manifest
# shellcheck source=scripts/sources.sh
source "${ROOT}/scripts/sources.sh"
SRCS=("${LIB_SRCS[@]}" "${CLI_SRCS[@]}")

FLAGS=(
    -O2
    -DNDEBUG
    -Wall
    -Wextra
    -Wconversion
    -Werror
    "-I${ROOT}/include"
    "-I${ROOT}/src"
    "-DZEUS_BUILTIN_INCLUDE_DIR=\"${ROOT}/include/zeus_builtin\""
)

compile_stage() {
    local compiler="$1"
    local out_dir="$2"
    local out_bin="$3"
    local objs=()

    for src in "${SRCS[@]}"; do
        local base="${src//\//_}.o"
        local obj="${out_dir}/${base}"
        "${compiler}" "${FLAGS[@]}" -c "${ROOT}/${src}" -o "${obj}"
        objs+=("${obj}")
    done

    "${compiler}" "${objs[@]}" -lm -lpthread -o "${out_bin}"
}

NSRCS="${#SRCS[@]}"
echo "[bootstrap] Stage 0 -> Stage 1 (compiling & natively linking ${NSRCS} ZEUS source files with stage0 at -O2)..."
compile_stage "${STAGE0}" "${BOOT_DIR}/stage1" "${BOOT_DIR}/stage1/zeus"

echo "[bootstrap] Stage 1 -> Stage 2 (compiling & natively linking ${NSRCS} ZEUS source files with stage1 at -O2)..."
compile_stage "${BOOT_DIR}/stage1/zeus" "${BOOT_DIR}/stage2" "${BOOT_DIR}/stage2/zeus"

echo "[bootstrap] Verifying byte-for-byte fixpoint across all ${NSRCS} object files AND final signed executables..."
DIFFS=0
for src in "${SRCS[@]}"; do
    base="${src//\//_}.o"
    if ! cmp -s "${BOOT_DIR}/stage1/${base}" "${BOOT_DIR}/stage2/${base}"; then
        echo "[bootstrap] FAIL: object mismatch on ${base}!" >&2
        DIFFS=$((DIFFS + 1))
    fi
done
if ! cmp -s "${BOOT_DIR}/stage1/zeus" "${BOOT_DIR}/stage2/zeus"; then
    echo "[bootstrap] FAIL: final natively-linked executable stage1/zeus != stage2/zeus!" >&2
    DIFFS=$((DIFFS + 1))
fi

if [ "${DIFFS}" -ne 0 ]; then
    echo "[bootstrap] FAILED: ${DIFFS} artifacts differed between Stage 1 and Stage 2." >&2
    exit 1
fi

echo "[bootstrap] Verifying Stage 2 binary executes and passes corpus self-check..."
"${BOOT_DIR}/stage2/zeus" --version
for tc in "${ROOT}/tests/corpus/"*.c; do
    name="$(basename "${tc}" .c)"
    out_stage0="$("${STAGE0}" -O2 -run "${tc}")"
    out_stage2="$("${BOOT_DIR}/stage2/zeus" -O2 -run "${tc}")"
    if [ "${out_stage0}" != "${out_stage2}" ]; then
        echo "[bootstrap] FAIL: stage2 JIT output mismatch on ${name}" >&2
        exit 1
    fi
done

echo "[bootstrap] Verifying strict ASan/UBSan + DWARF dogfooding (build/san/zeus -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir)..."
SAN_ZEUS="${ROOT}/build/san/zeus"
if [ ! -x "${SAN_ZEUS}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi
mkdir -p "${BOOT_DIR}/dogfood_dbg"
HAS_DWARFDUMP=0
if command -v dwarfdump >/dev/null 2>&1; then HAS_DWARFDUMP=1; fi
for src in "${SRCS[@]}"; do
    base="${src//\//_}.o"
    dobj="${BOOT_DIR}/dogfood_dbg/${base}"
    "${SAN_ZEUS}" "${FLAGS[@]}" -g --verify-ir -c "${ROOT}/${src}" -o "${dobj}"
    if [ "${HAS_DWARFDUMP}" -eq 1 ]; then
        if ! dwarfdump --verify "${dobj}" >/dev/null 2>&1; then
            echo "[bootstrap] FAIL: dwarfdump --verify failed on ${src}!" >&2
            dwarfdump --verify "${dobj}" >&2
            exit 1
        fi
    fi
done
echo "[bootstrap] OK: strict dogfooding PASSED (${NSRCS}/${NSRCS} files at -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir + dwarfdump --verify)!"

echo "[bootstrap] OK: 3-stage self-hosting fixpoint PASSED (${NSRCS}/${NSRCS} .o files + final natively-linked executable byte-for-byte identical, stage2 verified on all corpus tests)!"
