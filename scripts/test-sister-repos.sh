#!/usr/bin/env bash
# Cross-OS Sister-Repo Pure CC=zeus CI Matrix (kyte/{kui,kterm} & atlas across macOS, Linux, Windows)
# Uses read-only `git archive HEAD` snapshots — never mutates sibling repositories.
#
# Usage:
#   bash scripts/test-sister-repos.sh [--os=macos,linux,windows] [--repos=kui,kterm,atlas] [--mode=release|debug]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
OS_FILTER="macos,linux,windows"
REPO_FILTER="kui,kterm,atlas"
KYTE_SRC="${KYTE_SRC:-${ROOT}/../kyte}"
ATLAS_SRC="${ATLAS_SRC:-${ROOT}/../atlas}"
MB_BIN="${MB_BIN:-/Applications/Moreboxed.app/Contents/MacOS/mb}"
MB_DATA="${MB_DATA:-${HOME}/.mb}"
LINUX_VM="${LINUX_VM:-}"
WIN_VM="${WIN_VM:-}"

for arg in "$@"; do
    case "$arg" in
        --os=*)    OS_FILTER="${arg#--os=}" ;;
        --repos=*) REPO_FILTER="${arg#--repos=}" ;;
        --mode=*)  MODE="${arg#--mode=}" ;;
        -h|--help)
            echo "Usage: $0 [--os=macos,linux,windows] [--repos=kui,kterm,atlas] [--mode=release|debug]"
            echo "  Validates pure CC=zeus builds & unit tests on read-only git archive snapshots."
            exit 0
            ;;
        *)
            echo "[test-sister-repos] Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

want_os() {
    case ",${OS_FILTER}," in
        *",$1,"*) return 0 ;;
        *)        return 1 ;;
    esac
}

want_repo() {
    case ",${REPO_FILTER}," in
        *",$1,"*) return 0 ;;
        *)        return 1 ;;
    esac
}

has_git_repo() {
    [ -d "$1/.git" ] || [ -f "$1/.git" ]
}

mb_vm_running() {
    local vm="$1"
    [ -x "${MB_BIN}" ] || return 1
    "${MB_BIN}" --data-dir "${MB_DATA}" vm list 2>/dev/null | grep -E "^${vm}[[:space:]]" | grep -qi "running"
}

LOG_DIR="${ROOT}/build/sister-ci-logs"
mkdir -p "${LOG_DIR}"

ROW_NAMES=()
ROW_STATUS=()
ROW_SECS=()
PASS_CNT=0
FAIL_CNT=0
SKIP_CNT=0

record_row() {
    ROW_NAMES+=("$1")
    ROW_STATUS+=("$2")
    ROW_SECS+=("$3")
    case "$2" in
        PASS) PASS_CNT=$((PASS_CNT + 1)) ;;
        FAIL) FAIL_CNT=$((FAIL_CNT + 1)) ;;
        SKIP) SKIP_CNT=$((SKIP_CNT + 1)) ;;
    esac
}

run_lane() {
    local name="$1"
    shift
    local safe_name="${name//\//_}"
    local logf="${LOG_DIR}/${safe_name}.log"
    local t0
    t0="$(date +%s)"
    echo ">>> [test-sister-repos] Running ${name} ..."
    if "$@" > "${logf}" 2>&1; then
        local dt=$(( $(date +%s) - t0 ))
        echo "    [PASS] ${name} (${dt}s)"
        record_row "${name}" "PASS" "${dt}s"
    else
        local dt=$(( $(date +%s) - t0 ))
        echo "    [FAIL] ${name} (${dt}s) — tail of ${logf}:" >&2
        tail -n 35 "${logf}" >&2 || true
        record_row "${name}" "FAIL" "${dt}s"
    fi
}

skip_lane() {
    local name="$1"
    local why="$2"
    echo ">>> [test-sister-repos] Skipping ${name} (${why})"
    record_row "${name}" "SKIP" "-"
}

# =========================================================================
# 1. macOS ARM64 Host (Pure CC=zeus + LDCC=zeus)
# =========================================================================
MACOS_SNAP="/tmp/zeus-sister-ci-macos"

prep_macos_snapshots() {
    if [ ! -x "${ROOT}/build/${MODE}/zeus" ] || [ ! -f "${ROOT}/build/${MODE}/libzeus_interp.a" ]; then
        MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
    fi
    rm -rf "${MACOS_SNAP}"
    mkdir -p "${MACOS_SNAP}/kyte" "${MACOS_SNAP}/atlas"
    if has_git_repo "${KYTE_SRC}"; then
        git -C "${KYTE_SRC}" archive --format=tar HEAD | tar -x -C "${MACOS_SNAP}/kyte"
    fi
    if has_git_repo "${ATLAS_SRC}"; then
        git -C "${ATLAS_SRC}" archive --format=tar HEAD | tar -x -C "${MACOS_SNAP}/atlas"
    fi
}

run_macos_kui() {
    local z="${ROOT}/build/${MODE}/zeus"
    local xxh_inc=""
    case "$(uname -m)" in
        arm64|aarch64) xxh_inc="-include arm_neon.h" ;;
        x86_64|amd64)  xxh_inc="-include emmintrin.h" ;;
    esac
    (cd "${MACOS_SNAP}/kyte/libs/kui" && \
        MODE="${MODE}" CC="${z}" LDCC="${z}" EXTRA_CFLAGS="${xxh_inc}" bash scripts/build.sh && \
        MODE="${MODE}" CC="${z}" LDCC="${z}" bash scripts/test_unit.sh)
}

run_macos_kterm() {
    local z="${ROOT}/build/${MODE}/zeus"
    (cd "${MACOS_SNAP}/kyte/libs/kterm" && \
        MODE="${MODE}" CC="${z}" LDCC="${z}" KUI_ROOT="${MACOS_SNAP}/kyte/libs/kui" bash scripts/test.sh)
}

run_macos_atlas() {
    local z="${ROOT}/build/${MODE}/zeus"
    (cd "${MACOS_SNAP}/atlas" && \
        MODE="${MODE}" CC="${z}" DEPS_CC="${z}" LDCC="${z}" \
        KUI_ROOT="${MACOS_SNAP}/kyte/libs/kui" KTERM_ROOT="${MACOS_SNAP}/kyte/libs/kterm" ZEUS_ROOT="${ROOT}" \
        bash scripts/test.sh)
}

if want_os macos; then
    if [ "$(uname -s)" != "Darwin" ]; then
        skip_lane "macos/sister-repos" "not running on macOS host"
    else
        prep_macos_snapshots
        if want_repo kui; then
            if has_git_repo "${KYTE_SRC}" && [ -d "${MACOS_SNAP}/kyte/libs/kui" ]; then
                run_lane "macos/kui (CC=zeus, 11 suites)" run_macos_kui
            else
                skip_lane "macos/kui" "${KYTE_SRC}/libs/kui not found"
            fi
        fi
        if want_repo kterm; then
            if has_git_repo "${KYTE_SRC}" && [ -d "${MACOS_SNAP}/kyte/libs/kterm" ]; then
                run_lane "macos/kterm (CC=zeus, NEON, 5 suites)" run_macos_kterm
            else
                skip_lane "macos/kterm" "missing kyte/libs/kterm or kyte/libs/kui"
            fi
        fi
        if want_repo atlas; then
            if has_git_repo "${ATLAS_SRC}" && has_git_repo "${KYTE_SRC}"; then
                run_lane "macos/atlas (CC=zeus, 6 suites)" run_macos_atlas
            else
                skip_lane "macos/atlas" "missing atlas or kyte repo"
            fi
        fi
        rm -rf "${MACOS_SNAP}"
    fi
fi

# =========================================================================
# 2. Linux ARM64 (Linux VM — Pure CC=zeus + LDCC=zeus)
# =========================================================================
sync_and_build_linux_zeus() {
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- \
        'rm -rf /tmp/zeus-sister-ci && mkdir -p /tmp/zeus-sister-ci/{zeus,kyte,atlas}'
    tar --exclude='./build' --exclude='./.git' -cf - -C "${ROOT}" . \
        | "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- 'tar -xf - -C /tmp/zeus-sister-ci/zeus'
    if has_git_repo "${KYTE_SRC}"; then
        git -C "${KYTE_SRC}" archive --format=tar HEAD \
            | "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- 'tar -xf - -C /tmp/zeus-sister-ci/kyte'
    fi
    if has_git_repo "${ATLAS_SRC}"; then
        git -C "${ATLAS_SRC}" archive --format=tar HEAD \
            | "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- 'tar -xf - -C /tmp/zeus-sister-ci/atlas'
    fi
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- bash -lc \
        "set -euo pipefail; cd /tmp/zeus-sister-ci/zeus; CC=gcc MODE=${MODE} bash scripts/build.sh"
}

run_linux_kui() {
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- bash -lc "
set -euo pipefail
ZEUS=/tmp/zeus-sister-ci/zeus/build/${MODE}/zeus
cd /tmp/zeus-sister-ci/kyte/libs/kui
if command -v glslangValidator >/dev/null 2>&1 && pkg-config --exists wayland-client freetype2 harfbuzz 2>/dev/null; then
    MODE=${MODE} CC=\"\$ZEUS\" LDCC=\"\$ZEUS\" EXTRA_CFLAGS=\"-include arm_neon.h\" bash scripts/build.sh
    MODE=${MODE} CC=\"\$ZEUS\" LDCC=\"\$ZEUS\" bash scripts/test_unit.sh
    exit 0
fi
OPT_FLAGS=(-O2 -DNDEBUG)
[ \"${MODE}\" = 'debug' ] && OPT_FLAGS=(-O0 -g)
STRICT=(-std=c11 -fPIC -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wformat=2 -Wcast-qual -Wnull-dereference -fno-common -fstrict-aliasing)
OUT=/tmp/zeus-sister-ci/kyte/libs/kui/build/linux/${MODE}
OBJ=\"\$OUT/obj\"
rm -rf \"\$OUT\"
mkdir -p \"\$OBJ\" \"\$OUT/tests\" \"\$OUT/gen\"
INC=(-Iinclude -Isrc -I\"\$OUT/gen\" -isystemdeps/xxhash -isystemdeps/stb -isystemdeps/utf8proc -isystemdeps/libunibreak)
OBJS=()
for s in deps/xxhash/xxhash.c deps/utf8proc/utf8proc.c deps/libunibreak/unibreakbase.c deps/libunibreak/unibreakdef.c deps/libunibreak/linebreak.c deps/libunibreak/linebreakdata.c deps/libunibreak/linebreakdef.c deps/libunibreak/wordbreak.c deps/libunibreak/graphemebreak.c deps/libunibreak/emojidef.c deps/libunibreak/eastasianwidthdef.c src/core/stb_impl.c; do
    o=\"\$OBJ/\${s//\//_}.o\"
    \"\$ZEUS\" -std=c11 -fPIC -w -DUTF8PROC_STATIC -fno-common \"\${OPT_FLAGS[@]}\" -include arm_neon.h \"\${INC[@]}\" -c \"\$s\" -o \"\$o\"
    OBJS+=(\"\$o\")
done
for s in src/core/*.c src/scene/*.c src/layout/*.c src/text/*.c src/ui/*.c src/elements/*.c src/widgets/*.c src/platform/headless/platform_headless.c src/platform/linux/time_linux.c src/debug/*.c; do
    [ \"\$(basename \"\$s\")\" = 'stb_impl.c' ] && continue
    o=\"\$OBJ/\${s//\//_}.o\"
    \"\$ZEUS\" \"\${STRICT[@]}\" -D_POSIX_C_SOURCE=200809L \"\${OPT_FLAGS[@]}\" \"\${INC[@]}\" -c \"\$s\" -o \"\$o\"
    OBJS+=(\"\$o\")
done
cat > \"\$OUT/headless_stubs.c\" << 'EOF'
#include <stddef.h>
void *kui_platform_create_native(void);
void *kui_text_system_create_native(void);
void *kui_platform_create_native(void) { return NULL; }
void *kui_text_system_create_native(void) { return NULL; }
EOF
\"\$ZEUS\" \"\${STRICT[@]}\" \"\${OPT_FLAGS[@]}\" -c \"\$OUT/headless_stubs.c\" -o \"\$OBJ/headless_stubs.o\"
OBJS+=(\"\$OBJ/headless_stubs.o\")
ar rcs \"\$OUT/libkui.a\" \"\${OBJS[@]}\"
for t in test_core test_scene test_platform test_layout test_ui test_text test_list_media test_m7 test_m8 test_m9 test_widgets; do
    \"\$ZEUS\" \"\${STRICT[@]}\" \"\${OPT_FLAGS[@]}\" -Iinclude -Isrc -Itests/unit -c \"tests/unit/\${t}.c\" -o \"\$OUT/tests/\${t}.o\"
    if grep -qE 'kui_text_system_create_native|kui_platform_create_native|kui_app_init_text_system|kui_video_decoder_|kui_video_player|kui_audio_out' \"tests/unit/\${t}.c\"; then
        echo \"[linux/kui] compile-only (requires desktop GUI/text backend): \${t}\"
        continue
    fi
    \"\$ZEUS\" \"\$OUT/tests/\${t}.o\" \"\$OUT/libkui.a\" -lm -lpthread -o \"\$OUT/tests/\${t}\"
    echo \"[linux/kui] running \${t}...\"
    \"\$OUT/tests/\${t}\"
done
"
}

run_linux_kterm() {
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- bash -lc "
set -euo pipefail
ZEUS=/tmp/zeus-sister-ci/zeus/build/${MODE}/zeus
OPT_FLAGS=(-O2 -DNDEBUG)
[ \"${MODE}\" = 'debug' ] && OPT_FLAGS=(-O0 -g)
STRICT=(-std=c11 -fPIC -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wformat=2 -Wcast-qual -Wnull-dereference -fno-common -fstrict-aliasing)
cd /tmp/zeus-sister-ci/kyte/libs/kterm
KOUT=build/${MODE}
rm -rf \"\$KOUT\"
mkdir -p \"\$KOUT/obj\" \"\$KOUT/tests\"
VT_OBJS=()
for s in src/vt/*.c; do
    o=\"\$KOUT/obj/\${s//\//_}.o\"
    \"\$ZEUS\" \"\${STRICT[@]}\" \"\${OPT_FLAGS[@]}\" -Iinclude -Isrc -c \"\$s\" -o \"\$o\"
    VT_OBJS+=(\"\$o\")
done
ar rcs \"\$KOUT/libkterm_vt.a\" \"\${VT_OBJS[@]}\"
PTY_OBJS=()
for s in src/platform/pty_posix.c src/platform/session.c; do
    o=\"\$KOUT/obj/\${s//\//_}.o\"
    \"\$ZEUS\" \"\${STRICT[@]}\" \"\${OPT_FLAGS[@]}\" -Iinclude -Isrc -c \"\$s\" -o \"\$o\"
    PTY_OBJS+=(\"\$o\")
done
ar rcs \"\$KOUT/libkterm_pty.a\" \"\${PTY_OBJS[@]}\"
for dir in tests/unit tests/conformance; do
    for src in \"\$dir\"/test_*.c; do
        [ -f \"\$src\" ] || continue
        name=\"\$(basename \"\$src\" .c)\"
        \"\$ZEUS\" \"\${STRICT[@]}\" \"\${OPT_FLAGS[@]}\" -Iinclude -Isrc -Itests -c \"\$src\" -o \"\$KOUT/tests/\${name}.o\"
        \"\$ZEUS\" \"\$KOUT/tests/\${name}.o\" \"\$KOUT/libkterm_pty.a\" \"\$KOUT/libkterm_vt.a\" -lpthread -lm -ldl -lutil -lrt -o \"\$KOUT/tests/\${name}\"
        echo \"[linux/kterm] running \${name}...\"
        \"\$KOUT/tests/\${name}\"
    done
done
"
}

run_linux_atlas() {
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- bash -lc "
set -euo pipefail
ZEUS=/tmp/zeus-sister-ci/zeus/build/${MODE}/zeus
ZEUS_INTERP=/tmp/zeus-sister-ci/zeus/build/${MODE}/libzeus_interp.a
OPT_FLAGS=(-O2 -DNDEBUG)
[ \"${MODE}\" = 'debug' ] && OPT_FLAGS=(-O0 -g)
STRICT=(-std=c11 -fPIC -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wformat=2 -Wcast-qual -Wnull-dereference -fno-common -fstrict-aliasing)
cd /tmp/zeus-sister-ci/atlas
AOUT=build/${MODE}
AGEN=build/generated
rm -rf \"\$AOUT\" \"\$AGEN\"
mkdir -p \"\$AOUT/deps_obj\" \"\$AOUT/obj\" \"\$AOUT/tests\" \"\$AGEN\"
GEN_DIR=\"\$AGEN\" bash scripts/gen_remote_assets.sh
GEN_DIR=\"\$AGEN\" bash scripts/gen_builtin_plugins.sh
DEPS_OBJS=()
\"\$ZEUS\" -std=c11 -w -fno-common \"\${OPT_FLAGS[@]}\" -Ideps/sqlite3 -DSQLITE_THREADSAFE=1 -DSQLITE_DQS=0 -DSQLITE_DEFAULT_FOREIGN_KEYS=1 -DSQLITE_DEFAULT_FILE_PERMISSIONS=0600 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_LOAD_EXTENSION=1 -c deps/sqlite3/sqlite3.c -o \"\$AOUT/deps_obj/sqlite3.o\"
DEPS_OBJS+=(\"\$AOUT/deps_obj/sqlite3.o\")
\"\$ZEUS\" -std=c11 -w -fno-common \"\${OPT_FLAGS[@]}\" -Ideps/cjson -c deps/cjson/cJSON.c -o \"\$AOUT/deps_obj/cJSON.o\"
DEPS_OBJS+=(\"\$AOUT/deps_obj/cJSON.o\")
\"\$ZEUS\" -std=c11 -w -fno-common \"\${OPT_FLAGS[@]}\" -Ideps/tree-sitter/runtime/src -Ideps/tree-sitter/runtime/include -c deps/tree-sitter/runtime/src/lib.c -o \"\$AOUT/deps_obj/ts_runtime.o\"
DEPS_OBJS+=(\"\$AOUT/deps_obj/ts_runtime.o\")
for g in bash c cpp go javascript json lua markdown markdown_inline python rust swift toml tsx typescript yaml; do
    gdir=\"deps/tree-sitter/grammars/\${g}/src\"
    \"\$ZEUS\" -std=c11 -w -fno-common \"\${OPT_FLAGS[@]}\" -I\"\$gdir\" -Ideps/tree-sitter/runtime/include -c \"\$gdir/parser.c\" -o \"\$AOUT/deps_obj/ts_\${g}_parser.o\"
    DEPS_OBJS+=(\"\$AOUT/deps_obj/ts_\${g}_parser.o\")
    if [ -f \"\$gdir/scanner.c\" ]; then
        \"\$ZEUS\" -std=c11 -w -fno-common \"\${OPT_FLAGS[@]}\" -I\"\$gdir\" -Ideps/tree-sitter/runtime/include -c \"\$gdir/scanner.c\" -o \"\$AOUT/deps_obj/ts_\${g}_scanner.o\"
        DEPS_OBJS+=(\"\$AOUT/deps_obj/ts_\${g}_scanner.o\")
    fi
done
ar rcs \"\$AOUT/libatlas_deps.a\" \"\${DEPS_OBJS[@]}\"
CORE_INC=(-Iinclude -Isrc -I\"\$AGEN\" -I/tmp/zeus-sister-ci/zeus/include -isystemdeps/sqlite3 -isystemdeps/tree-sitter/runtime/include -isystemdeps/cjson -isystemdeps/stb)
CORE_OBJS=()
for s in src/platform/platform_linux.c src/platform/plat_proc.c src/core/*.c src/diff/*.c src/runtime/*.c src/daemon/*.c src/mcp/*.c; do
    [ -f \"\$s\" ] || continue
    o=\"\$AOUT/obj/\${s//\//_}.o\"
    \"\$ZEUS\" \"\${STRICT[@]}\" -D_GNU_SOURCE \"\${OPT_FLAGS[@]}\" \"\${CORE_INC[@]}\" -c \"\$s\" -o \"\$o\"
    CORE_OBJS+=(\"\$o\")
done
ar rcs \"\$AOUT/libatlas_core.a\" \"\${CORE_OBJS[@]}\"
for bin_spec in 'atlasd:src/bin/atlasd_main.c' 'atlas:src/bin/atlas_cli_main.c' 'atlas-session:src/bin/atlas_session_main.c'; do
    bname=\"\${bin_spec%%:*}\"; bsrc=\"\${bin_spec#*:}\"
    \"\$ZEUS\" \"\${STRICT[@]}\" -D_GNU_SOURCE \"\${OPT_FLAGS[@]}\" \"\${CORE_INC[@]}\" -c \"\$bsrc\" -o \"\$AOUT/obj/\${bname}.o\"
    \"\$ZEUS\" \"\$AOUT/obj/\${bname}.o\" \"\$AOUT/libatlas_core.a\" \"\$AOUT/libatlas_deps.a\" \"\$ZEUS_INTERP\" -lpthread -lm -ldl -o \"\$AOUT/\${bname}\"
done
for src in tests/unit/test_*.c; do
    [ -f \"\$src\" ] || continue
    name=\"\$(basename \"\$src\" .c)\"
    \"\$ZEUS\" \"\${STRICT[@]}\" -D_GNU_SOURCE \"\${OPT_FLAGS[@]}\" \"\${CORE_INC[@]}\" -Itests -c \"\$src\" -o \"\$AOUT/tests/\${name}.o\"
    \"\$ZEUS\" \"\$AOUT/tests/\${name}.o\" \"\$AOUT/libatlas_core.a\" \"\$AOUT/libatlas_deps.a\" \"\$ZEUS_INTERP\" -lpthread -lm -ldl -o \"\$AOUT/tests/\${name}\"
    echo \"[linux/atlas] running \${name}...\"
    ATLAS_BIN_DIR=\"\$AOUT\" \"\$AOUT/tests/\${name}\"
done
"
}

if want_os linux; then
    if ! mb_vm_running "${LINUX_VM}"; then
        skip_lane "linux/sister-repos" "VM '${LINUX_VM}' not running"
    else
        run_lane "linux/zeus-native-build" sync_and_build_linux_zeus
        if [ "${FAIL_CNT}" -eq 0 ] || [ "${ROW_STATUS[$((${#ROW_STATUS[@]} - 1))]}" = "PASS" ]; then
            if want_repo kui && has_git_repo "${KYTE_SRC}"; then
                run_lane "linux/kui (CC=zeus, headless+NEON)" run_linux_kui
            fi
            if want_repo kterm && has_git_repo "${KYTE_SRC}"; then
                run_lane "linux/kterm (CC=zeus, NEON, 5 suites)" run_linux_kterm
            fi
            if want_repo atlas && has_git_repo "${ATLAS_SRC}"; then
                run_lane "linux/atlas (CC=zeus, 6 suites)" run_linux_atlas
            fi
        fi
    fi
fi

# =========================================================================
# 3. Windows 11 ARM64 (Windows VM — Pure CC=zeus.exe + pe_link)
# =========================================================================
win_exec() {
    "${MB_BIN}" --data-dir "${MB_DATA}" exec "${WIN_VM}" -- "$@"
}

sync_and_build_win_zeus() {
    local tar_dir="${ROOT}/build/sister_win_tars"
    rm -rf "${tar_dir}"
    mkdir -p "${tar_dir}"
    tar --exclude='./build' --exclude='./.git' -cf "${tar_dir}/zeus.tar" -C "${ROOT}" .
    has_git_repo "${KYTE_SRC}"  && git -C "${KYTE_SRC}" archive --format=tar HEAD -o "${tar_dir}/kyte.tar"
    has_git_repo "${ATLAS_SRC}" && git -C "${ATLAS_SRC}" archive --format=tar HEAD -o "${tar_dir}/atlas.tar"

    win_exec powershell -NoProfile -Command 'if (Test-Path C:\zeus-sister-ci) { Remove-Item -Recurse -Force C:\zeus-sister-ci }; New-Item -ItemType Directory -Force C:\zeus-sister-ci\zeus,C:\zeus-sister-ci\kyte,C:\zeus-sister-ci\atlas | Out-Null'
    "${MB_BIN}" --data-dir "${MB_DATA}" copy-to "${WIN_VM}" "${tar_dir}/zeus.tar" "C:/zeus-sister-ci/zeus.tar" >/dev/null
    [ -f "${tar_dir}/kyte.tar" ]  && "${MB_BIN}" --data-dir "${MB_DATA}" copy-to "${WIN_VM}" "${tar_dir}/kyte.tar" "C:/zeus-sister-ci/kyte.tar" >/dev/null
    [ -f "${tar_dir}/atlas.tar" ] && "${MB_BIN}" --data-dir "${MB_DATA}" copy-to "${WIN_VM}" "${tar_dir}/atlas.tar" "C:/zeus-sister-ci/atlas.tar" >/dev/null
    win_exec powershell -NoProfile -Command 'tar -xf C:\zeus-sister-ci\zeus.tar -C C:\zeus-sister-ci\zeus; if (Test-Path C:\zeus-sister-ci\kyte.tar) { tar -xf C:\zeus-sister-ci\kyte.tar -C C:\zeus-sister-ci\kyte }; if (Test-Path C:\zeus-sister-ci\atlas.tar) { tar -xf C:\zeus-sister-ci\atlas.tar -C C:\zeus-sister-ci\atlas }'
    rm -rf "${tar_dir}"

    # Build zeus.exe + libzeus_interp.a via shell (no 30s exec cap)
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${WIN_VM}" -- \
        "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass; Set-Location C:\\zeus-sister-ci\\zeus; & .\\scripts\\build_windows.ps1 -Target all -Mode ${MODE} -OutDir C:\\zeus-sister-ci\\zeus\\build\\windows\\${MODE}"
    # Verify zeus.exe was actually produced
    win_exec powershell -NoProfile -Command "if (-not (Test-Path 'C:\zeus-sister-ci\zeus\build\windows\\${MODE}\zeus.exe')) { exit 1 }"
}

run_win_kui() {
    local opt="-O2 -DNDEBUG"
    [ "${MODE}" = "debug" ] && opt="-O0 -g"
    # Pre-compile xxhash.c with -include arm_neon.h (upstream xxhash.h guards #include <arm_neon.h> on __GNUC__/__clang__)
    win_exec powershell -NoProfile -ExecutionPolicy Bypass -Command "\$ErrorActionPreference='Stop'; \$env:PATH='C:\llvm-mingw\bin;'+\$env:PATH; \$Z='C:\zeus-sister-ci\zeus\build\windows\\${MODE}\zeus.exe'; New-Item -ItemType Directory -Force 'C:\zeus-sister-ci\kyte\libs\kui\build\windows\\${MODE}\obj' | Out-Null; & \$Z -std=c11 -w -DUTF8PROC_STATIC -fno-common ${opt} -include arm_neon.h -IC:\zeus-sister-ci\kyte\libs\kui\include -IC:\zeus-sister-ci\kyte\libs\kui\src -IC:\zeus-sister-ci\kyte\libs\kui\build\windows\generated -isystemC:\zeus-sister-ci\kyte\libs\kui\deps\xxhash -c C:\zeus-sister-ci\kyte\libs\kui\deps\xxhash\xxhash.c -o 'C:\zeus-sister-ci\kyte\libs\kui\build\windows\\${MODE}\obj\deps_xxhash_xxhash.c.o'; & C:\zeus-sister-ci\kyte\libs\kui\scripts\build_windows.ps1 -Mode ${MODE} -CC \$Z -AR C:\llvm-mingw\bin\llvm-ar.exe"
    win_exec powershell -NoProfile -ExecutionPolicy Bypass -Command "\$ErrorActionPreference='Stop'; \$env:PATH='C:\llvm-mingw\bin;'+\$env:PATH; \$Z='C:\zeus-sister-ci\zeus\build\windows\\${MODE}\zeus.exe'; & C:\zeus-sister-ci\kyte\libs\kui\scripts\test_windows.ps1 -Mode ${MODE} -Suite unit -CC \$Z"
}

run_win_kterm() {
    win_exec powershell -NoProfile -ExecutionPolicy Bypass -Command "\$ErrorActionPreference='Stop'; \$env:PATH='C:\llvm-mingw\bin;'+\$env:PATH; \$Z='C:\zeus-sister-ci\zeus\build\windows\\${MODE}\zeus.exe'; & C:\zeus-sister-ci\kyte\libs\kterm\scripts\test_windows.ps1 -Mode ${MODE} -Suite unit -KuiRoot C:\zeus-sister-ci\kyte\libs\kui -CC \$Z -AR C:\llvm-mingw\bin\llvm-ar.exe; \$env:SMOKE='1'; & 'C:\zeus-sister-ci\kyte\libs\kterm\build\windows\\${MODE}\kterm.exe' --version; & 'C:\zeus-sister-ci\kyte\libs\kterm\build\windows\\${MODE}\kterm.exe'; if (\$LASTEXITCODE -ne 0) { throw 'kterm SMOKE=1 failed' }"
}

run_win_atlas() {
    win_exec powershell -NoProfile -ExecutionPolicy Bypass -Command "\$ErrorActionPreference='Stop'; \$env:PATH='C:\llvm-mingw\bin;'+\$env:PATH; \$Z='C:\zeus-sister-ci\zeus\build\windows\\${MODE}\zeus.exe'; & C:\zeus-sister-ci\atlas\scripts\build_windows.ps1 -Mode ${MODE} -CC \$Z -AR C:\llvm-mingw\bin\llvm-ar.exe -KuiRoot C:\zeus-sister-ci\kyte\libs\kui -ZeusRoot C:\zeus-sister-ci\zeus -KtermRoot C:\zeus-sister-ci\kyte\libs\kterm"
    # D3D11 headless SMOKE=1 (0 mallocs) + all 6 Windows unit test suites (unpatched!)
    win_exec powershell -NoProfile -ExecutionPolicy Bypass -Command "\$ErrorActionPreference='Stop'; \$env:SMOKE='1'; \$tmp=\"\$env:TEMP\atlas_zeus_ci_\$([guid]::NewGuid().ToString('N'))\"; New-Item -ItemType Directory -Force \$tmp | Out-Null; \$env:ATLAS_DATA_DIR=\$tmp; & 'C:\zeus-sister-ci\atlas\build\windows\\${MODE}\atlas-desktop.exe'; \$rc=\$LASTEXITCODE; Remove-Item -Recurse -Force -ErrorAction SilentlyContinue \$tmp; if (\$rc -ne 0) { throw \"atlas-desktop SMOKE=1 failed (\$rc)\" }"
    local opt_ps="@('-O2','-DNDEBUG')"
    [ "${MODE}" = "debug" ] && opt_ps="@('-O0','-g')"
    for suite in test_m0_bootstrap test_m1_core test_m2_diff test_m2_keymap test_m3_runtime test_m4_daemon; do
        win_exec powershell -NoProfile -ExecutionPolicy Bypass -Command "\$ErrorActionPreference='Stop'; \$env:PATH='C:\llvm-mingw\bin;'+\$env:PATH; \$Z='C:\zeus-sister-ci\zeus\build\windows\\${MODE}\zeus.exe'; \$Root='C:\zeus-sister-ci\atlas'; \$OutDir=\"\$Root\build\windows\\${MODE}\"; \$TestDir=\"\$OutDir\tests\"; New-Item -ItemType Directory -Force \$TestDir | Out-Null; \$Strict=@('-std=c11','-Wall','-Wextra','-Werror','-Wpedantic','-Wshadow','-Wconversion','-Wsign-conversion','-Wstrict-prototypes','-Wmissing-prototypes','-Wundef','-Wformat=2','-Wcast-qual','-Wnull-dereference','-fno-common','-fstrict-aliasing')+${opt_ps}; \$Incs=@(\"-I\$Root\include\",\"-I\$Root\src\",\"-I\$Root\tests\",\"-I\$Root\build\windows\generated\",'-IC:\zeus-sister-ci\zeus\include',\"-isystem\$Root\deps\sqlite3\",\"-isystem\$Root\deps\tree-sitter\runtime\include\",\"-isystem\$Root\deps\cjson\"); \$Libs=@('-Wl,--stack,8388608','-lws2_32','-liphlpapi','-lbcrypt','-ladvapi32','-lshell32','-lpsapi','-Wl,-Bstatic','-lpthread','-Wl,-Bdynamic'); Set-Location \$Root; \$env:ATLAS_BIN_DIR=\$OutDir; & \$Z @Strict @Incs -c \"\$Root\tests\unit\\${suite}.c\" -o \"\$TestDir\\${suite}.o\"; if (\$LASTEXITCODE -ne 0) { throw 'compile ${suite}' }; & \$Z \"\$TestDir\\${suite}.o\" \"\$OutDir\libatlas_core.a\" \"\$OutDir\libatlas_deps.a\" \"C:\zeus-sister-ci\zeus\build\windows\\${MODE}\libzeus_interp.a\" @Libs -o \"\$TestDir\\${suite}.exe\"; if (\$LASTEXITCODE -ne 0) { throw 'link ${suite}' }; & \"\$TestDir\\${suite}.exe\"; if (\$LASTEXITCODE -ne 0) { throw 'run ${suite}' }"
    done
}

if want_os windows; then
    if ! mb_vm_running "${WIN_VM}"; then
        skip_lane "windows/sister-repos" "VM '${WIN_VM}' not running"
    else
        run_lane "windows/zeus-native-build" sync_and_build_win_zeus
        if [ "${ROW_STATUS[$((${#ROW_STATUS[@]} - 1))]}" = "PASS" ]; then
            if want_repo kui && has_git_repo "${KYTE_SRC}"; then
                run_lane "windows/kui (CC=zeus.exe, D3D11+11 suites)" run_win_kui
            fi
            if want_repo kterm && has_git_repo "${KYTE_SRC}"; then
                run_lane "windows/kterm (CC=zeus.exe, NEON+ConPTY+5 suites)" run_win_kterm
            fi
            if want_repo atlas && has_git_repo "${ATLAS_SRC}" && has_git_repo "${KYTE_SRC}"; then
                run_lane "windows/atlas (CC=zeus.exe, D3D11 SMOKE+6 suites)" run_win_atlas
            fi
        fi
    fi
fi

# =========================================================================
# Summary Table
# =========================================================================
echo ""
echo "==================================================================="
printf "ZEUS Cross-OS Sister-Repo CC=zeus CI Matrix (mode=%s)\n" "${MODE}"
echo "==================================================================="
printf "%-50s %-8s %s\n" "Lane" "Status" "Time"
echo "-------------------------------------------------------------------"
for i in "${!ROW_NAMES[@]}"; do
    printf "%-50s %-8s %s\n" "${ROW_NAMES[$i]}" "${ROW_STATUS[$i]}" "${ROW_SECS[$i]}"
done
echo "-------------------------------------------------------------------"
printf "Totals: %d PASS, %d SKIP, %d FAIL\n" "${PASS_CNT}" "${SKIP_CNT}" "${FAIL_CNT}"
echo "==================================================================="

if [ "${FAIL_CNT}" -ne 0 ]; then
    exit 1
fi
exit 0
