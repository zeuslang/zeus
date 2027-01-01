#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
CC="${CC:-cc}"
AR="${AR:-ar}"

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

DARWIN_MINOS_FLAGS=()
if [[ "$(uname -s)" == "Darwin" ]]; then
    export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
    DARWIN_MINOS_FLAGS=(-mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}")
    STRICT_CFLAGS+=("${DARWIN_MINOS_FLAGS[@]}")
elif [[ "$(uname -s)" == "Linux" ]]; then
    # Build PIC static archives on Linux so libzeus*.a link cleanly into shared objects (.so)
    STRICT_CFLAGS+=(-fPIC)
fi

INCLUDES=(
    "-I${ROOT}/include"
    "-I${ROOT}/src"
    "-DZEUS_BUILTIN_INCLUDE_DIR=\"${ROOT}/include/zeus_builtin\""
)

MODE_CFLAGS=()
MODE_LDFLAGS=()
case "${MODE}" in
    debug)
        MODE_CFLAGS=(-O0 -g -DZEUS_DEBUG)
        ;;
    release)
        MODE_CFLAGS=(-O2 -DNDEBUG)
        ;;
    san)
        MODE_CFLAGS=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
        MODE_LDFLAGS=(-fsanitize=address,undefined)
        ;;
    valgrind)
        MODE_CFLAGS=(-O1 -g -fno-omit-frame-pointer -DZEUS_VALGRIND)
        ;;
    tsan)
        MODE_CFLAGS=(-O1 -g -fno-omit-frame-pointer -fsanitize=thread)
        MODE_LDFLAGS=(-fsanitize=thread)
        ;;
    cov)
        MODE_CFLAGS=(-O0 -g -fprofile-instr-generate -fcoverage-mapping)
        MODE_LDFLAGS=(-fprofile-instr-generate -fcoverage-mapping)
        ;;
    *)
        echo "build.sh: unknown MODE='${MODE}' (expected debug|release|san|valgrind|tsan|cov)" >&2
        exit 1
        ;;
esac

# Single canonical source manifest (shared with bootstrap.sh, bench.sh, fuzz, Windows scripts)
# shellcheck source=scripts/sources.sh
source "${ROOT}/scripts/sources.sh"

OUT_DIR="${ROOT}/build/${MODE}"
OBJ_DIR="${OUT_DIR}/obj"
mkdir -p "${OBJ_DIR}"

JOBS="${JOBS:-1}"
INTERP_THREADED="${INTERP_THREADED:-0}"
LIB_OBJS=()
PIDS=()
for src in "${LIB_SRCS[@]}"; do
    rel_obj="${src//\//_}.o"
    obj="${OBJ_DIR}/${rel_obj}"
    LIB_OBJS+=("${obj}")
    SRC_EXTRA=()
    if [ "${INTERP_THREADED}" = "1" ] && [ "${src}" = "src/interp/interp_vm.c" ]; then
        SRC_EXTRA=(-DZEUS_INTERP_THREADED)
    fi
    if [ "${JOBS}" -gt 1 ]; then
        "${CC}" "${STRICT_CFLAGS[@]}" "${MODE_CFLAGS[@]}" "${INCLUDES[@]}" ${SRC_EXTRA[@]+"${SRC_EXTRA[@]}"} -c "${ROOT}/${src}" -o "${obj}" &
        PIDS+=($!)
        if [ "${#PIDS[@]}" -ge "${JOBS}" ]; then
            for pid in "${PIDS[@]}"; do wait "${pid}"; done
            PIDS=()
        fi
    else
        "${CC}" "${STRICT_CFLAGS[@]}" "${MODE_CFLAGS[@]}" "${INCLUDES[@]}" ${SRC_EXTRA[@]+"${SRC_EXTRA[@]}"} -c "${ROOT}/${src}" -o "${obj}"
    fi
done
if [ "${#PIDS[@]}" -gt 0 ]; then
    for pid in "${PIDS[@]}"; do wait "${pid}"; done
fi

rm -f "${OUT_DIR}/libzeus.a"
"${AR}" rcs "${OUT_DIR}/libzeus.a" "${LIB_OBJS[@]}"

# Build interpreter-only static archive libzeus_interp.a (zero backend/emit/link/jit)
INTERP_API_OBJ="${OBJ_DIR}/src_api_zeus_interp.c.o"
"${CC}" "${STRICT_CFLAGS[@]}" "${MODE_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_INTERP_ONLY \
    -c "${ROOT}/src/api/zeus.c" -o "${INTERP_API_OBJ}"
INTERP_REPL_ENG_OBJ="${OBJ_DIR}/src_repl_repl_engine_interp.c.o"
"${CC}" "${STRICT_CFLAGS[@]}" "${MODE_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_INTERP_ONLY \
    -c "${ROOT}/src/repl/repl_engine.c" -o "${INTERP_REPL_ENG_OBJ}"
INTERP_REPL_MAG_OBJ="${OBJ_DIR}/src_repl_repl_magic_interp.c.o"
"${CC}" "${STRICT_CFLAGS[@]}" "${MODE_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_INTERP_ONLY \
    -c "${ROOT}/src/repl/repl_magic.c" -o "${INTERP_REPL_MAG_OBJ}"
INTERP_OBJS=()
for src in "${INTERP_LIB_SRCS[@]}"; do
    INTERP_OBJS+=("${OBJ_DIR}/${src//\//_}.o")
done
INTERP_OBJS+=("${INTERP_API_OBJ}" "${INTERP_REPL_ENG_OBJ}" "${INTERP_REPL_MAG_OBJ}")
rm -f "${OUT_DIR}/libzeus_interp.a"
"${AR}" rcs "${OUT_DIR}/libzeus_interp.a" "${INTERP_OBJS[@]}"

# Build ultra-tiny VM-only static archive libzeus_vm.a (< 250 KiB; zero compiler/IR/opt/backends/JIT/REPL)
VM_OPT_CFLAGS=("${MODE_CFLAGS[@]}")
if [ "${MODE}" = "release" ]; then
    VM_OPT_CFLAGS=(-Os -DNDEBUG)
fi
VM_STANDALONE_OBJ="${OBJ_DIR}/src_interp_interp_vm_standalone.c.o"
"${CC}" "${STRICT_CFLAGS[@]}" "${VM_OPT_CFLAGS[@]}" "${INCLUDES[@]}" -DZEUS_VM_ONLY \
    -c "${ROOT}/src/interp/interp_vm_standalone.c" -o "${VM_STANDALONE_OBJ}"
VM_OBJS=()
for src in "${VM_LIB_SRCS[@]}"; do
    if [ "${MODE}" = "release" ] && [ "${src}" != "src/interp/interp_vm.c" ]; then
        vm_obj="${OBJ_DIR}/vm_${src//\//_}.o"
        "${CC}" "${STRICT_CFLAGS[@]}" "${VM_OPT_CFLAGS[@]}" "${INCLUDES[@]}" \
            -c "${ROOT}/${src}" -o "${vm_obj}"
        VM_OBJS+=("${vm_obj}")
    else
        VM_OBJS+=("${OBJ_DIR}/${src//\//_}.o")
    fi
done
VM_OBJS+=("${VM_STANDALONE_OBJ}")
rm -f "${OUT_DIR}/libzeus_vm.a"
"${AR}" rcs "${OUT_DIR}/libzeus_vm.a" "${VM_OBJS[@]}"

CLI_OBJS=()
for src in "${CLI_SRCS[@]}"; do
    rel_obj="${src//\//_}.o"
    obj="${OBJ_DIR}/${rel_obj}"
    "${CC}" "${STRICT_CFLAGS[@]}" "${MODE_CFLAGS[@]}" "${INCLUDES[@]}" -c "${ROOT}/${src}" -o "${obj}"
    CLI_OBJS+=("${obj}")
done

CLI_LIBS=(-lm)
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *) CLI_LIBS+=(-lpthread) ;;
esac

"${CC}" ${DARWIN_MINOS_FLAGS[@]+"${DARWIN_MINOS_FLAGS[@]}"} ${MODE_LDFLAGS[@]+"${MODE_LDFLAGS[@]}"} "${CLI_OBJS[@]}" "${OUT_DIR}/libzeus.a" "${CLI_LIBS[@]}" -o "${OUT_DIR}/zeus"

# Convenience top-level symlinks/copies for default debug/release builds
if [[ "${MODE}" == "debug" || "${MODE}" == "release" ]]; then
    cp "${OUT_DIR}/zeus" "${ROOT}/build/zeus"
    cp "${OUT_DIR}/libzeus.a" "${ROOT}/build/libzeus.a"
    cp "${OUT_DIR}/libzeus_interp.a" "${ROOT}/build/libzeus_interp.a"
    cp "${OUT_DIR}/libzeus_vm.a" "${ROOT}/build/libzeus_vm.a"
fi

echo "[build] mode=${MODE} cc=${CC} -> ${OUT_DIR}/zeus + ${OUT_DIR}/libzeus.a + ${OUT_DIR}/libzeus_interp.a + ${OUT_DIR}/libzeus_vm.a"
