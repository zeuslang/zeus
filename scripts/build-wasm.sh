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

# Build interpreter-only static archive libzeus_interp.a (zero backend/emit/link/jit)
INTERP_API_OBJ="${OBJ_DIR}/src_api_zeus_interp.c.o"
"${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${WASM_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_INTERP_ONLY \
    -c "${ROOT}/src/api/zeus.c" -o "${INTERP_API_OBJ}"
INTERP_REPL_ENG_OBJ="${OBJ_DIR}/src_repl_repl_engine_interp.c.o"
"${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${WASM_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_INTERP_ONLY \
    -c "${ROOT}/src/repl/repl_engine.c" -o "${INTERP_REPL_ENG_OBJ}"
INTERP_REPL_MAG_OBJ="${OBJ_DIR}/src_repl_repl_magic_interp.c.o"
"${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${WASM_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_INTERP_ONLY \
    -c "${ROOT}/src/repl/repl_magic.c" -o "${INTERP_REPL_MAG_OBJ}"
INTERP_OBJS=()
for src in "${INTERP_LIB_SRCS[@]}"; do
    INTERP_OBJS+=("${OBJ_DIR}/${src//\//_}.o")
done
INTERP_OBJS+=("${INTERP_API_OBJ}" "${INTERP_REPL_ENG_OBJ}" "${INTERP_REPL_MAG_OBJ}")
rm -f "${OUT_DIR}/libzeus_interp.a"
"${EMAR_BIN}" rcs "${OUT_DIR}/libzeus_interp.a" "${INTERP_OBJS[@]}"

# Build ultra-tiny VM-only static archive libzeus_vm.a (zero compiler/IR/opt/backends/JIT/REPL)
VM_OPT_CFLAGS=(-Os -DNDEBUG)
VM_STANDALONE_OBJ="${OBJ_DIR}/src_interp_interp_vm_standalone.c.o"
"${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${VM_OPT_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_VM_ONLY \
    -c "${ROOT}/src/interp/interp_vm_standalone.c" -o "${VM_STANDALONE_OBJ}"
VM_OBJS=()
for src in "${VM_LIB_SRCS[@]}"; do
    if [[ "${src}" != "src/interp/interp_vm.c" ]]; then
        vm_obj="${OBJ_DIR}/vm_${src//\//_}.o"
        "${EMCC_BIN}" "${STRICT_CFLAGS[@]}" "${VM_OPT_CFLAGS[@]}" "${INCLUDES[@]}" \
            -c "${ROOT}/${src}" -o "${vm_obj}"
        VM_OBJS+=("${vm_obj}")
    else
        VM_OBJS+=("${OBJ_DIR}/${src//\//_}.o")
    fi
done
VM_OBJS+=("${VM_STANDALONE_OBJ}")
rm -f "${OUT_DIR}/libzeus_vm.a"
"${EMAR_BIN}" rcs "${OUT_DIR}/libzeus_vm.a" "${VM_OBJS[@]}"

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

echo "[build-wasm] emcc=${EMCC_BIN} -> ${OUT_DIR}/libzeus.a + ${OUT_DIR}/libzeus_interp.a + ${OUT_DIR}/libzeus_vm.a + ${OUT_DIR}/zeus.js + ${OUT_DIR}/zeus.wasm"

if [[ "${WASM_SMOKE:-1}" == "1" ]] && command -v node >/dev/null 2>&1; then
    node "${ROOT}/scripts/test-wasm-emcc.mjs" "${OUT_DIR}/zeus.js"

    # Verify libzeus_interp.a and libzeus_vm.a link & run cleanly under emcc + node
    SMOKE_DIR="${OUT_DIR}/smoke"
    mkdir -p "${SMOKE_DIR}"
    "${EMCC_BIN}" -std=c11 -O2 -I"${ROOT}/include" \
        "${ROOT}/examples/embed_interp.c" "${OUT_DIR}/libzeus_interp.a" -lm \
        -sALLOW_MEMORY_GROWTH=1 -sSTACK_SIZE=2097152 \
        -o "${SMOKE_DIR}/embed_interp.js"
    node "${SMOKE_DIR}/embed_interp.js" >/dev/null

    cat > "${SMOKE_DIR}/vm_smoke.c" <<'EOF'
#include "zeus.h"
#include <stdio.h>
int main(void) {
    const char *v = zeus_version();
    if (!v || !v[0]) return 1;
    ZeusContext *ctx = zeus_new();
    if (!ctx) return 2;
    zeus_free(ctx);
    printf("wasm_vm_ok=%s\n", v);
    return 0;
}
EOF
    "${EMCC_BIN}" -std=c11 -Os -I"${ROOT}/include" \
        "${SMOKE_DIR}/vm_smoke.c" "${OUT_DIR}/libzeus_vm.a" -lm \
        -o "${SMOKE_DIR}/vm_smoke.js"
    VM_OUT="$(node "${SMOKE_DIR}/vm_smoke.js")"
    [[ "${VM_OUT}" == wasm_vm_ok=* ]]
    echo "[build-wasm] OK: libzeus_interp.a & libzeus_vm.a emcc+node smoke tests passed (${VM_OUT})"
fi
