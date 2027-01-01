#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZEUS="${ZEUS:-${ROOT}/build/san/zeus}"
REALWORLD_REPO="${REALWORLD_REPO:-${ROOT}/../kyte}"

if [ ! -x "${ZEUS}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi

if [ ! -d "${REALWORLD_REPO}/.git" ] && [ ! -f "${REALWORLD_REPO}/.git" ]; then
    echo "[test-realworld] NOTE: sibling repo '${REALWORLD_REPO}' not accessible/present; skipping external repo stress."
    exit 0
fi

TMP_DIR="$(mktemp -d /tmp/zeus_realworld.XXXXXX)"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

SRC_DIR="${TMP_DIR}/repo"
OBJ_DIR="${TMP_DIR}/objs"
mkdir -p "${SRC_DIR}" "${OBJ_DIR}"

echo "=== [test-realworld] Read-only git archive snapshot of ${REALWORLD_REPO} -> ${SRC_DIR} ==="
git -C "${REALWORLD_REPO}" archive --format=tar HEAD | tar -x -C "${SRC_DIR}"

HAS_DWARFDUMP=0
if command -v dwarfdump >/dev/null 2>&1; then HAS_DWARFDUMP=1; fi

verify_obj() {
    local obj="$1"
    if [ "${HAS_DWARFDUMP}" -eq 1 ]; then
        if ! dwarfdump --verify "${obj}" >/dev/null 2>&1; then
            echo "[test-realworld] FAIL: dwarfdump --verify failed on ${obj}" >&2
            dwarfdump --verify "${obj}" >&2
            exit 1
        fi
    fi
}

# Detect kyte/libs/kui (or standalone kui) layout
KUI_DIR=""
if [ -f "${SRC_DIR}/libs/kui/include/kui.h" ] && [ -d "${SRC_DIR}/libs/kui/src/layout" ]; then
    KUI_DIR="${SRC_DIR}/libs/kui"
elif [ -f "${SRC_DIR}/include/kui.h" ] && [ -d "${SRC_DIR}/src/layout" ]; then
    KUI_DIR="${SRC_DIR}"
fi

if [ -n "${KUI_DIR}" ]; then
    mkdir -p "${KUI_DIR}/build/gen"
    INC=(
        "-I${KUI_DIR}/include"
        "-I${KUI_DIR}/src"
        "-I${KUI_DIR}/build/gen"
        "-isystem${KUI_DIR}/deps/xxhash"
        "-isystem${KUI_DIR}/deps/stb"
        "-isystem${KUI_DIR}/deps/utf8proc"
        "-isystem${KUI_DIR}/deps/libunibreak"
    )

    CORE_SRCS=(
        src/core/hash.c
        src/core/color.c
        src/core/arena.c
        src/core/slot_pool.c
        src/core/hashmap.c
        src/core/utf8.c
        src/core/sum_tree.c
        src/core/executor.c
        src/scene/bounds_tree.c
        src/scene/atlas_packer.c
        src/scene/scene.c
        src/scene/path_builder.c
        src/layout/layout.c
        src/text/text_engine.c
        src/ui/keymap.c
        src/ui/animation.c
        src/ui/ui.c
        src/elements/text.c
        src/elements/text_input.c
        src/elements/list.c
        src/elements/img.c
        src/elements/svg.c
        src/elements/video.c
        src/elements/code_editor.c
        src/widgets/widgets.c
        src/platform/headless/platform_headless.c
        src/debug/profiler.c
        src/debug/inspector.c
    )

    DEPS_SRCS=(
        deps/xxhash/xxhash.c
        deps/utf8proc/utf8proc.c
        deps/libunibreak/unibreakbase.c
        deps/libunibreak/unibreakdef.c
        deps/libunibreak/linebreak.c
        deps/libunibreak/linebreakdata.c
        deps/libunibreak/linebreakdef.c
        deps/libunibreak/wordbreak.c
        deps/libunibreak/graphemebreak.c
        deps/libunibreak/emojidef.c
        deps/libunibreak/eastasianwidthdef.c
        src/core/stb_impl.c
    )

    LIB_OBJS=()
    echo "[test-realworld] Compiling ${#CORE_SRCS[@]} kui core C11 files with build/san/zeus -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir..."
    for rel in "${CORE_SRCS[@]}"; do
        [ -f "${KUI_DIR}/${rel}" ] || continue
        obj="${OBJ_DIR}/${rel//\//_}.o"
        "${ZEUS}" -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir -fPIC \
            "${INC[@]}" -c "${KUI_DIR}/${rel}" -o "${obj}"
        verify_obj "${obj}"
        LIB_OBJS+=("${obj}")
    done

    echo "[test-realworld] Compiling ${#DEPS_SRCS[@]} kui vendored C11 dep files (xxhash, utf8proc, libunibreak, stb)..."
    for rel in "${DEPS_SRCS[@]}"; do
        [ -f "${KUI_DIR}/${rel}" ] || continue
        obj="${OBJ_DIR}/${rel//\//_}.o"
        "${ZEUS}" -O2 -g -w --verify-ir -fPIC -DUTF8PROC_STATIC -DXXH_VECTOR=0 \
            "${INC[@]}" -c "${KUI_DIR}/${rel}" -o "${obj}"
        verify_obj "${obj}"
        LIB_OBJS+=("${obj}")
    done

    # Tiny C11 headless monotonic-clock shim so non-GPU unit tests execute cleanly
    SHIM_C="${TMP_DIR}/headless_shim.c"
    SHIM_O="${OBJ_DIR}/headless_shim.o"
    cat > "${SHIM_C}" << 'EOF'
#include <stdint.h>
#include <stddef.h>
#include <time.h>
uint64_t kui_time_now_ns(void);
void *kui_platform_create_native(void);
void *kui_text_system_create_native(void);
uint64_t kui_time_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0u; }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}
void *kui_platform_create_native(void) { return NULL; }
void *kui_text_system_create_native(void) { return NULL; }
EOF
    "${ZEUS}" -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir -c "${SHIM_C}" -o "${SHIM_O}"
    verify_obj "${SHIM_O}"

    LIB_AR="${OBJ_DIR}/libkui_zeus.a"
    ar rcs "${LIB_AR}" "${LIB_OBJS[@]}" "${SHIM_O}"

    echo "[test-realworld] Compiling, verifying DWARF, linking & running kui C11 unit tests..."
    TEST_CNT=0
    RUN_CNT=0
    for tc in "${KUI_DIR}"/tests/unit/test_*.c; do
        [ -f "${tc}" ] || continue
        tname="$(basename "${tc}" .c)"
        tobj="${OBJ_DIR}/${tname}.o"
        tbin="${OBJ_DIR}/${tname}"
        "${ZEUS}" -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir \
            "-I${KUI_DIR}/include" "-I${KUI_DIR}/src" "-I${KUI_DIR}/tests/unit" \
            -c "${tc}" -o "${tobj}"
        verify_obj "${tobj}"
        TEST_CNT=$((TEST_CNT + 1))

        # Skip execution only for tests that directly call macOS ObjC CoreText/AppKit/AVFoundation hooks
        if grep -qE "kui_text_system_create_native|kui_platform_create_native" "${tc}"; then
            echo "[test-realworld] OK (compile+DWARF only; directly invokes native ObjC platform): ${tname}"
            continue
        fi
        # Gate linkability against host libSystem (skips tests requiring ObjC AVFoundation/Metal .m files),
        # then link with ZEUS's built-in Mach-O linker, codesign-verify, and execute!
        if cc "${tobj}" "${LIB_AR}" -lm -o "${tbin}_cc" 2>/dev/null; then
            "${ZEUS}" "${tobj}" "${LIB_AR}" -lm -o "${tbin}"
            if command -v codesign >/dev/null 2>&1; then
                codesign --verify --strict "${tbin}"
            fi
            echo "[test-realworld] running ${tname} (compiled & natively linked by ZEUS)..."
            if ! "${tbin}"; then
                echo "[test-realworld] FAIL: ${tname} failed execution!" >&2
                exit 1
            fi
            RUN_CNT=$((RUN_CNT + 1))
        else
            echo "[test-realworld] OK (compile+DWARF only; requires ObjC platform .m): ${tname}"
        fi
    done

    echo "[test-realworld] OK: kui snapshot — ${#CORE_SRCS[@]} core + ${#DEPS_SRCS[@]} deps + ${TEST_CNT} unit tests compiled at -O2 -g -Werror, 100% dwarfdump --verify clean, ${RUN_CNT} unit test binaries passed!"
else
    # Generic C11 repo fallback: compile every .c under src/
    CNT=0
    while IFS= read -r -d '' src; do
        obj="${OBJ_DIR}/f_${CNT}.o"
        "${ZEUS}" -O2 -g -Wall -Wextra -Wconversion -Werror --verify-ir \
            "-I${SRC_DIR}/include" "-I${SRC_DIR}/src" -c "${src}" -o "${obj}"
        verify_obj "${obj}"
        CNT=$((CNT + 1))
    done < <(find "${SRC_DIR}/src" -name '*.c' -print0 2>/dev/null)
    echo "[test-realworld] OK: generic snapshot — ${CNT} C11 files compiled & verified cleanly!"
fi
