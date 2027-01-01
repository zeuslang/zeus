#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -n "${EMCC:-}" ]]; then
    EMCC_BIN="${EMCC}"
elif command -v emcc >/dev/null 2>&1; then
    EMCC_BIN="$(command -v emcc)"
elif [[ -x /opt/homebrew/bin/emcc ]]; then
    EMCC_BIN="/opt/homebrew/bin/emcc"
else
    echo "build-wasm.sh: emcc not found (set EMCC=/path/to/emcc or install emscripten)" >&2
    exit 1
fi

EM_DIR="$(dirname "${EMCC_BIN}")"
EMAR_BIN="${EMAR:-${EM_DIR}/emar}"
if [[ ! -x "${EMAR_BIN}" ]]; then
    EMAR_BIN="$(command -v emar || true)"
fi
if [[ -z "${EMAR_BIN}" ]]; then
    echo "build-wasm.sh: emar not found alongside ${EMCC_BIN}" >&2
    exit 1
fi

STRICT_CFLAGS=(
    -std=c11
    -Wall
    -Wextra
    -Werror
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Wstrict-prototypes
    -Wmissing-prototypes
    -Wundef
    -Wformat=2
    -Wcast-qual
    -Wnull-dereference
    -fno-common
    -fstrict-aliasing
)

WASM_OPT="${WASM_OPT:--O2}"
WASM_CFLAGS=(
    "${WASM_OPT}"
    -DNDEBUG
)

INCLUDES=(
    "-I${ROOT}/include"
    "-I${ROOT}/src"
    "-DZEUS_BUILTIN_INCLUDE_DIR=\"/zeus_builtin\""
)

# shellcheck source=scripts/sources.sh
source "${ROOT}/scripts/sources.sh"

OUT_DIR="${ROOT}/build/wasm"
OBJ_DIR="${OUT_DIR}/obj"
mkdir -p "${OBJ_DIR}"

JOBS="${JOBS:-8}"

compile_srcs() {
    local pids=()
    for src in "$@"; do
        local rel_obj="${src//\//_}.o"
        local obj="${OBJ_DIR}/${rel_obj}"
        if [[ "${JOBS}" -gt 1 ]]; then
            "${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${WASM_CFLAGS[@]}" "${INCLUDES[@]}" \
                -c "${ROOT}/${src}" -o "${obj}" &
            pids+=($!)
            if [[ "${#pids[@]}" -ge "${JOBS}" ]]; then
                for pid in "${pids[@]}"; do wait "${pid}"; done
                pids=()
            fi
        else
            "${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${WASM_CFLAGS[@]}" "${INCLUDES[@]}" \
                -c "${ROOT}/${src}" -o "${obj}"
        fi
    done
    if [[ "${#pids[@]}" -gt 0 ]]; then
        for pid in "${pids[@]}"; do wait "${pid}"; done
    fi
}

compile_srcs "${LIB_SRCS[@]}" "${CLI_SRCS[@]}"

LIB_OBJS=()
for src in "${LIB_SRCS[@]}"; do
    LIB_OBJS+=("${OBJ_DIR}/${src//\//_}.o")
done
CLI_OBJS=()
for src in "${CLI_SRCS[@]}"; do
    CLI_OBJS+=("${OBJ_DIR}/${src//\//_}.o")
done

rm -f "${OUT_DIR}/libzeus.a"
"${EMAR_BIN}" rcs "${OUT_DIR}/libzeus.a" "${LIB_OBJS[@]}"

LINK_FLAGS=(
    "${WASM_OPT}"
    -sMODULARIZE=1
    -sEXPORT_NAME=createZeusModule
    -sFORCE_FILESYSTEM=1
    -sALLOW_MEMORY_GROWTH=1
    -sINITIAL_MEMORY=33554432
    -sSTACK_SIZE=4194304
    -sEXIT_RUNTIME=0
    -sEXPORTED_RUNTIME_METHODS=FS,callMain
    -lm
)
if [[ "${WASM_ES6:-0}" == "1" ]]; then
    LINK_FLAGS+=(-sEXPORT_ES6=1)
fi

"${EMCC_BIN}" "${CLI_OBJS[@]}" "${OUT_DIR}/libzeus.a" "${LINK_FLAGS[@]}" \
    -o "${OUT_DIR}/zeus.js"

echo "[build-wasm] emcc=${EMCC_BIN} -> ${OUT_DIR}/libzeus.a + ${OUT_DIR}/zeus.js + ${OUT_DIR}/zeus.wasm"

if [[ "${WASM_SMOKE:-1}" == "1" ]] && command -v node >/dev/null 2>&1; then
    node "${ROOT}/scripts/test-wasm-emcc.mjs" "${OUT_DIR}/zeus.js"
fi
