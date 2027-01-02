#!/usr/bin/env bash
# Canonical 3-Stage Self-Hosting Fixpoint + Diverse Double-Compiling (DDC)
# Release Builder & Packager for POSIX hosts (macOS, Linux, and cross RISC-V 64).
#
# Never ships Stage 0 (host Clang/GCC) binaries: every released `zeus` binary
# and static library (`libzeus.a`, `libzeus_interp.a`, `libzeus_vm.a`) is
# compiled by Zeus itself (Stage 2) after verifying byte-for-byte identity
# across Stage 1A, Stage 2, and Stage 1B (DDC) in separate clean directories.
#
# Environment overrides:
#   VERSION       Release version string (default: ZEUS_VERSION_STRING in include/zeus.h)
#   TARGET_NAME   Archive target slug, e.g. darwin-arm64, darwin-x86_64,
#                 linux-x86_64, linux-arm64, linux-riscv64 (default: host OS/arch)
#   ZEUS_TARGET   Optional explicit --target=<triple> for cross-bootstrap
#                 (e.g. riscv64-linux or x86_64-darwin)
#   EMU           Optional emulator prefix to run target binaries during Stage 2
#                 and smoke tests (e.g. "qemu-riscv64 -L /usr/riscv64-linux-gnu"
#                 or "arch -x86_64")
#   CROSS_SYSINC  Optional extra -isystem flags for cross-bootstrap
#   CC            Primary Stage 0A host C11 compiler (default: cc)
#   CC_DDC        Optional diverse Stage 0B host C11 compiler (default: "${CC}" at -O0)
#   AR            Archiver for target static libraries (default: ar)
#   JOBS          Parallel compile jobs (default: 4)
#   SYSROOT_DIR   Optional path to zeus_sysroot to bundle under lib/zeus/sysroot/
#                 (default: auto-detected from ../zeus_sysroot or ../zeus-sysroot)
#   REQUIRE_SYSROOT Set to 1 to fail if zeus_sysroot cannot be found (default: 0)
#   DIST_DIR      Output directory for release archives (default: <repo>/dist)
#   SKIP_PACKAGE  Set to 1 to verify bootstrap + libs without creating .zip (default: 0)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-cc}"
CC_DDC="${CC_DDC:-}"
AR="${AR:-ar}"
JOBS="${JOBS:-4}"
ZEUS_TARGET="${ZEUS_TARGET:-}"
EMU="${EMU:-}"
CROSS_SYSINC="${CROSS_SYSINC:-}"
SYSROOT_DIR="${SYSROOT_DIR:-}"
REQUIRE_SYSROOT="${REQUIRE_SYSROOT:-0}"
DIST_DIR="${DIST_DIR:-${ROOT}/dist}"
SKIP_PACKAGE="${SKIP_PACKAGE:-0}"

if [[ -z "${SYSROOT_DIR}" ]]; then
    if [[ -f "${ROOT}/../zeus_sysroot/rt/zeus_rt.c" ]]; then
        SYSROOT_DIR="$(cd "${ROOT}/../zeus_sysroot" && pwd)"
    elif [[ -f "${ROOT}/../zeus-sysroot/rt/zeus_rt.c" ]]; then
        SYSROOT_DIR="$(cd "${ROOT}/../zeus-sysroot" && pwd)"
    elif [[ -f "${ROOT}/zeus_sysroot/rt/zeus_rt.c" ]]; then
        SYSROOT_DIR="${ROOT}/zeus_sysroot"
    fi
fi
if [[ "${REQUIRE_SYSROOT}" == "1" ]] && [[ -z "${SYSROOT_DIR}" || ! -f "${SYSROOT_DIR}/rt/zeus_rt.c" ]]; then
    echo "[release-bootstrap] FAIL: REQUIRE_SYSROOT=1 but valid zeus_sysroot not found (SYSROOT_DIR='${SYSROOT_DIR}')" >&2
    exit 1
fi

if [[ -z "${VERSION:-}" ]]; then
    VERSION="$(sed -n 's/^#define ZEUS_VERSION_STRING "\([^"]*\)"/\1/p' "${ROOT}/include/zeus.h")"
fi
VERSION="${VERSION#v}"

if [[ -z "${TARGET_NAME:-}" ]]; then
    HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    HOST_ARCH="$(uname -m)"
    case "${HOST_ARCH}" in
        aarch64|arm64) HOST_ARCH="arm64" ;;
        x86_64|amd64)  HOST_ARCH="x86_64" ;;
        riscv64)       HOST_ARCH="riscv64" ;;
    esac
    TARGET_NAME="${HOST_OS}-${HOST_ARCH}"
fi

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# Build array from optional whitespace-separated strings
EMU_ARR=()
if [[ -n "${EMU}" ]]; then
    # shellcheck disable=SC2206
    EMU_ARR=(${EMU})
fi

TARGET_FLAGS=()
if [[ -n "${ZEUS_TARGET}" ]]; then
    TARGET_FLAGS+=("--target=${ZEUS_TARGET}")
fi
if [[ "${TARGET_NAME}" == linux-* ]]; then
    # Build PIC objects on Linux so shipped libzeus*.a archives link cleanly into shared objects (.so)
    TARGET_FLAGS+=(-fPIC)
fi
if [[ -n "${CROSS_SYSINC}" ]]; then
    # shellcheck disable=SC2206
    TARGET_FLAGS+=(${CROSS_SYSINC})
fi

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/zeus_relboot.XXXXXX")"
BOOT_A="${WORK_ROOT}/boot_a"
BOOT_B="${WORK_ROOT}/boot_b"
BOOT_C="${WORK_ROOT}/boot_c"
BOOT_D="${WORK_ROOT}/boot_d"

cleanup() {
    rm -rf "${WORK_ROOT}"
}
trap cleanup EXIT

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

HOST_DARWIN_FLAGS=()
if [[ "$(uname -s)" == "Darwin" ]]; then
    export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
    HOST_DARWIN_FLAGS=(-mmacosx-version-min="${MACOSX_DEPLOYMENT_TARGET}")
fi

build_stage0() {
    local host_cc="$1"
    local opt_flag="$2"
    local tree_dir="$3"
    local out_dir="$4"
    local out_bin="$5"
    mkdir -p "${out_dir}"
    local objs=()
    local pids=()
    (
        cd "${tree_dir}"
        for src in "${SRCS[@]}"; do
            local obj="${out_dir}/${src//\//_}.o"
            objs+=("${obj}")
            if [[ "${JOBS}" -gt 1 ]]; then
                "${host_cc}" -std=c11 "${opt_flag}" -DNDEBUG -Wall -Wextra -Werror \
                    ${HOST_DARWIN_FLAGS[@]+"${HOST_DARWIN_FLAGS[@]}"} \
                    -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' \
                    -c "${src}" -o "${obj}" &
                pids+=($!)
                if [[ "${#pids[@]}" -ge "${JOBS}" ]]; then
                    for pid in "${pids[@]}"; do wait "${pid}"; done
                    pids=()
                fi
            else
                "${host_cc}" -std=c11 "${opt_flag}" -DNDEBUG -Wall -Wextra -Werror \
                    ${HOST_DARWIN_FLAGS[@]+"${HOST_DARWIN_FLAGS[@]}"} \
                    -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' \
                    -c "${src}" -o "${obj}"
            fi
        done
        if [[ "${#pids[@]}" -gt 0 ]]; then
            for pid in "${pids[@]}"; do wait "${pid}"; done
        fi
        "${host_cc}" ${HOST_DARWIN_FLAGS[@]+"${HOST_DARWIN_FLAGS[@]}"} \
            "${objs[@]}" -lm -lpthread -o "${out_bin}"
    )
}

build_with_zeus() {
    local use_emu="$1"
    local compiler="$2"
    local tree_dir="$3"
    local out_dir="$4"
    local out_bin="$5"
    mkdir -p "${out_dir}"
    local cmd=()
    if [[ "${use_emu}" == "1" && "${#EMU_ARR[@]}" -gt 0 ]]; then
        cmd=("${EMU_ARR[@]}" "${compiler}")
    else
        cmd=("${compiler}")
    fi
    local objs=()
    local pids=()
    (
        cd "${tree_dir}"
        for src in "${SRCS[@]}"; do
            local obj="${out_dir}/${src//\//_}.o"
            objs+=("${obj}")
            if [[ "${JOBS}" -gt 1 ]]; then
                LC_ALL=C TZ=UTC "${cmd[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} \
                    -O2 -DNDEBUG -Wall -Wextra -Wconversion -Werror \
                    -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' \
                    -c "${src}" -o "${obj}" &
                pids+=($!)
                if [[ "${#pids[@]}" -ge "${JOBS}" ]]; then
                    for pid in "${pids[@]}"; do wait "${pid}"; done
                    pids=()
                fi
            else
                LC_ALL=C TZ=UTC "${cmd[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} \
                    -O2 -DNDEBUG -Wall -Wextra -Wconversion -Werror \
                    -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' \
                    -c "${src}" -o "${obj}"
            fi
        done
        if [[ "${#pids[@]}" -gt 0 ]]; then
            for pid in "${pids[@]}"; do wait "${pid}"; done
        fi
        LC_ALL=C TZ=UTC "${cmd[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} \
            "${objs[@]}" -lm -lpthread -o "${out_bin}"
    )
}

echo "=================================================================="
echo "[release-bootstrap] Target: ${TARGET_NAME} (v${VERSION})"
echo "[release-bootstrap] Stage 0A seed : ${CC} -O2"
if [[ -n "${CC_DDC}" ]]; then
    SEED_B_DESC="${CC_DDC} -O2"
else
    SEED_B_DESC="${CC} -O0"
fi
echo "[release-bootstrap] Stage 0B seed : ${SEED_B_DESC} (DDC)"
if [[ -n "${ZEUS_TARGET}" ]]; then
    echo "[release-bootstrap] Cross target  : --target=${ZEUS_TARGET} (emu='${EMU:-native}')"
fi
echo "=================================================================="

echo "[release-bootstrap] 1/6 Stage 0A: building host seed with ${CC} -O2..."
build_stage0 "${CC}" "-O2" "${BOOT_A}/tree" "${BOOT_A}/obj_0a" "${BOOT_A}/zeus_0a"

echo "[release-bootstrap] 2/6 Stage 0B (DDC): building diverse host seed with ${SEED_B_DESC}..."
if [[ -n "${CC_DDC}" ]]; then
    build_stage0 "${CC_DDC}" "-O2" "${BOOT_A}/tree" "${BOOT_A}/obj_0b" "${BOOT_A}/zeus_0b"
else
    build_stage0 "${CC}" "-O0" "${BOOT_A}/tree" "${BOOT_A}/obj_0b" "${BOOT_A}/zeus_0b"
fi

echo "[release-bootstrap] 3/6 Stage 1A: building ${NSRCS} sources with Stage 0A -> ${TARGET_NAME}..."
build_with_zeus "0" "${BOOT_A}/zeus_0a" "${BOOT_B}/tree" "${BOOT_B}/obj" "${BOOT_B}/zeus"

echo "[release-bootstrap] 4/6 Stage 1B (DDC): building ${NSRCS} sources with Stage 0B -> ${TARGET_NAME}..."
build_with_zeus "0" "${BOOT_A}/zeus_0b" "${BOOT_D}/tree" "${BOOT_D}/obj" "${BOOT_D}/zeus"

echo "[release-bootstrap] 5/6 Stage 2 (Self-Host Fixpoint): building ${NSRCS} sources with Stage 1A..."
build_with_zeus "1" "${BOOT_B}/zeus" "${BOOT_C}/tree" "${BOOT_C}/obj" "${BOOT_C}/zeus"

SHA_S1A="$(sha256_file "${BOOT_B}/zeus")"
SHA_S2="$(sha256_file "${BOOT_C}/zeus")"
SHA_S1B="$(sha256_file "${BOOT_D}/zeus")"

echo "[release-bootstrap] Stage 1A     SHA-256: ${SHA_S1A}"
echo "[release-bootstrap] Stage 2      SHA-256: ${SHA_S2}"
echo "[release-bootstrap] Stage 1B-DDC SHA-256: ${SHA_S1B}"

DIFFS=0
for src in "${SRCS[@]}"; do
    base="${src//\//_}.o"
    if ! cmp -s "${BOOT_B}/obj/${base}" "${BOOT_C}/obj/${base}"; then
        echo "[release-bootstrap] FAIL: Stage 1A != Stage 2 object mismatch on ${src}!" >&2
        DIFFS=$((DIFFS + 1))
    fi
    if ! cmp -s "${BOOT_B}/obj/${base}" "${BOOT_D}/obj/${base}"; then
        echo "[release-bootstrap] FAIL: Stage 1A != Stage 1B-DDC object mismatch on ${src}!" >&2
        DIFFS=$((DIFFS + 1))
    fi
done

if [[ "${SHA_S1A}" != "${SHA_S2}" ]]; then
    echo "[release-bootstrap] FAIL: Stage 1A != Stage 2 executable SHA-256 mismatch!" >&2
    DIFFS=$((DIFFS + 1))
fi
if [[ "${SHA_S1A}" != "${SHA_S1B}" ]]; then
    echo "[release-bootstrap] FAIL: Stage 1A != Stage 1B-DDC executable SHA-256 mismatch!" >&2
    DIFFS=$((DIFFS + 1))
fi

if strings "${BOOT_C}/zeus" | grep -Fq "${WORK_ROOT}"; then
    echo "[release-bootstrap] FAIL: temporary build directory leaked into Stage 2 binary!" >&2
    DIFFS=$((DIFFS + 1))
fi

if [[ "${DIFFS}" -ne 0 ]]; then
    echo "[release-bootstrap] FAILED (${DIFFS} discrepancies)." >&2
    exit 1
fi
echo "[release-bootstrap] OK: Double-build 3-stage fixpoint + DDC PASSED (${NSRCS}/${NSRCS} .o files + binary bit-exact)!"

# Build self-hosted static libraries using Stage 2 (or Stage 1A when cross-emulated, which is bit-identical to Stage 2)
echo "[release-bootstrap] 6/6 Building self-hosted static libraries (libzeus.a, libzeus_interp.a, libzeus_vm.a) & verifying Stage 2..."
LIB_BUILD_DIR="${WORK_ROOT}/libs"
mkdir -p "${LIB_BUILD_DIR}"

LIB_COMPILER_CMD=("${BOOT_C}/zeus")
if [[ "${#EMU_ARR[@]}" -gt 0 ]]; then
    LIB_COMPILER_CMD=("${EMU_ARR[@]}" "${BOOT_C}/zeus")
fi

# libzeus.a (directly from Stage 2 verified objects)
LIB_OBJS=()
for src in "${LIB_SRCS[@]}"; do
    LIB_OBJS+=("${BOOT_C}/obj/${src//\//_}.o")
done
rm -f "${LIB_BUILD_DIR}/libzeus.a"
"${AR}" rcs "${LIB_BUILD_DIR}/libzeus.a" "${LIB_OBJS[@]}"

# libzeus_interp.a (Stage 2 compiled)
(
    cd "${BOOT_C}/tree"
    for extra in \
        "src/api/zeus.c:api_interp.o" \
        "src/repl/repl_engine.c:repl_engine_interp.o" \
        "src/repl/repl_magic.c:repl_magic_interp.o"; do
        src="${extra%%:*}"
        oname="${extra##*:}"
        LC_ALL=C TZ=UTC "${LIB_COMPILER_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} \
            -O2 -DNDEBUG -Wall -Wextra -Wconversion -Werror \
            -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' -DZEUS_INTERP_ONLY \
            -c "${src}" -o "${LIB_BUILD_DIR}/${oname}"
    done
)
INTERP_OBJS=()
for src in "${INTERP_LIB_SRCS[@]}"; do
    INTERP_OBJS+=("${BOOT_C}/obj/${src//\//_}.o")
done
INTERP_OBJS+=(
    "${LIB_BUILD_DIR}/api_interp.o"
    "${LIB_BUILD_DIR}/repl_engine_interp.o"
    "${LIB_BUILD_DIR}/repl_magic_interp.o"
)
rm -f "${LIB_BUILD_DIR}/libzeus_interp.a"
"${AR}" rcs "${LIB_BUILD_DIR}/libzeus_interp.a" "${INTERP_OBJS[@]}"

# libzeus_vm.a (Stage 2 compiled, -Os for helper modules + -O2 for interp_vm.c)
VM_OBJS=()
(
    cd "${BOOT_C}/tree"
    LC_ALL=C TZ=UTC "${LIB_COMPILER_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} \
        -Os -DNDEBUG -Wall -Wextra -Wconversion -Werror \
        -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' -DZEUS_VM_ONLY \
        -c "src/interp/interp_vm_standalone.c" -o "${LIB_BUILD_DIR}/vm_standalone.o"
    for src in "${VM_LIB_SRCS[@]}"; do
        if [[ "${src}" != "src/interp/interp_vm.c" ]]; then
            LC_ALL=C TZ=UTC "${LIB_COMPILER_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} \
                -Os -DNDEBUG -Wall -Wextra -Wconversion -Werror \
                -Iinclude -Isrc -DZEUS_BUILTIN_INCLUDE_DIR='"/zeus_builtin"' \
                -c "${src}" -o "${LIB_BUILD_DIR}/vm_${src//\//_}.o"
        fi
    done
)
for src in "${VM_LIB_SRCS[@]}"; do
    if [[ "${src}" != "src/interp/interp_vm.c" ]]; then
        VM_OBJS+=("${LIB_BUILD_DIR}/vm_${src//\//_}.o")
    else
        VM_OBJS+=("${BOOT_C}/obj/${src//\//_}.o")
    fi
done
VM_OBJS+=("${LIB_BUILD_DIR}/vm_standalone.o")
rm -f "${LIB_BUILD_DIR}/libzeus_vm.a"
"${AR}" rcs "${LIB_BUILD_DIR}/libzeus_vm.a" "${VM_OBJS[@]}"

# Smoke-test the Stage 2 self-hosted binary!
STAGE2_CMD=("${BOOT_C}/zeus")
if [[ "${#EMU_ARR[@]}" -gt 0 ]]; then
    STAGE2_CMD=("${EMU_ARR[@]}" "${BOOT_C}/zeus")
fi

VER_LINE="$("${STAGE2_CMD[@]}" --version)"
echo "[release-bootstrap] Stage 2 --version: ${VER_LINE}"

# On macOS, verify built-in ad-hoc LC_CODE_SIGNATURE passes Apple codesign --verify
if [[ "$(uname -s)" == "Darwin" && "${TARGET_NAME}" == darwin-* ]]; then
    codesign --verify --strict "${BOOT_C}/zeus"
    echo "[release-bootstrap] OK: macOS codesign --verify passed on self-hosted Stage 2 binary"
fi

SMOKE_DIR="${WORK_ROOT}/smoke"
mkdir -p "${SMOKE_DIR}"

for tc in 01_arith_64.c 07_sha256.c 09_lz77_rbtree.c; do
    ref_out="$("${BOOT_A}/zeus_0a" -O2 -run "${ROOT}/tests/corpus/${tc}")"
    interp_out="$("${STAGE2_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} -O2 -run-interp "${ROOT}/tests/corpus/${tc}")"
    if [[ "${interp_out}" != "${ref_out}" ]]; then
        echo "[release-bootstrap] FAIL: Stage 2 -run-interp mismatch on ${tc}!" >&2
        exit 1
    fi
    # Native AOT compile + link + execute with Stage 2
    aot_bin="${SMOKE_DIR}/${tc%.c}_aot"
    "${STAGE2_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} -O2 "${ROOT}/tests/corpus/${tc}" -o "${aot_bin}"
    if [[ "${#EMU_ARR[@]}" -gt 0 ]]; then
        aot_out="$("${EMU_ARR[@]}" "${aot_bin}")"
    else
        aot_out="$("${aot_bin}")"
    fi
    if [[ "${aot_out}" != "${ref_out}" ]]; then
        echo "[release-bootstrap] FAIL: Stage 2 AOT mismatch on ${tc}!" >&2
        exit 1
    fi
    # Native JIT (-run) on native hosts (skip under user-mode QEMU where W^X JIT is host-specific)
    if [[ -z "${EMU}" || "${EMU}" == "arch -x86_64" ]]; then
        jit_out="$("${STAGE2_CMD[@]}" -O2 -run "${ROOT}/tests/corpus/${tc}")"
        if [[ "${jit_out}" != "${ref_out}" ]]; then
            echo "[release-bootstrap] FAIL: Stage 2 JIT mismatch on ${tc}!" >&2
            exit 1
        fi
    fi
done

# Safe C positive + negative smoke check with Stage 2 (verifies embedded <safec.h> works relocatably!)
cat > "${SMOKE_DIR}/sc_ok.c" <<'EOF'
#include <safec.h>
#include <stdio.h>
int sum(const int *__counted_by(n) a, size_t n) __bounds_proven {
    int s = 0;
    for (size_t i = 0; i < n; i++) s += a[i];
    return s;
}
int main(void) {
    int arr[4] = {10, 20, 30, 40};
    printf("sc=%d\n", sum(arr, 4));
    return 0;
}
EOF
"${STAGE2_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} -O2 -fsafe-c -fsafe-c-bounds=proven "${SMOKE_DIR}/sc_ok.c" -o "${SMOKE_DIR}/sc_ok"
if [[ "${#EMU_ARR[@]}" -gt 0 ]]; then
    SC_OUT="$("${EMU_ARR[@]}" "${SMOKE_DIR}/sc_ok")"
else
    SC_OUT="$("${SMOKE_DIR}/sc_ok")"
fi
if [[ "${SC_OUT}" != "sc=100" ]]; then
    echo "[release-bootstrap] FAIL: Stage 2 Safe C positive smoke test failed (got '${SC_OUT}')!" >&2
    exit 1
fi
cat > "${SMOKE_DIR}/sc_bad.c" <<'EOF'
#include <safec.h>
int f(int *_Nullable p) { return *p; }
EOF
if "${STAGE2_CMD[@]}" ${TARGET_FLAGS[@]+"${TARGET_FLAGS[@]}"} -fsafe-c -fsyntax-only "${SMOKE_DIR}/sc_bad.c" >/dev/null 2>&1; then
    echo "[release-bootstrap] FAIL: Stage 2 Safe C failed to reject nullable dereference!" >&2
    exit 1
fi

# On native hosts, verify host C compiler links cleanly against Stage 2's self-hosted libzeus.a & libzeus_interp.a
if [[ -z "${ZEUS_TARGET}" ]]; then
    "${CC}" -std=c11 -O2 -I"${ROOT}/include" "${ROOT}/examples/embed_jit.c" "${LIB_BUILD_DIR}/libzeus.a" -lm -lpthread -o "${SMOKE_DIR}/embed_jit"
    "${SMOKE_DIR}/embed_jit" >/dev/null
    "${CC}" -std=c11 -O2 -I"${ROOT}/include" "${ROOT}/examples/embed_interp.c" "${LIB_BUILD_DIR}/libzeus_interp.a" -lm -o "${SMOKE_DIR}/embed_interp"
    "${SMOKE_DIR}/embed_interp" >/dev/null
    echo "[release-bootstrap] OK: host ${CC} linked & ran embed_jit + embed_interp against Stage 2 self-hosted static libraries"
fi

echo "[release-bootstrap] OK: Stage 2 self-hosted binary passed all smoke checks!"

if [[ "${SKIP_PACKAGE}" == "1" ]]; then
    exit 0
fi

# Package release .zip archive
mkdir -p "${DIST_DIR}"
DIST_DIR="$(cd "${DIST_DIR}" && pwd)"
PKG_NAME="zeus-${VERSION}-${TARGET_NAME}"
STAGE_PKG="${WORK_ROOT}/${PKG_NAME}"
mkdir -p "${STAGE_PKG}/bin" "${STAGE_PKG}/lib" "${STAGE_PKG}/include/zeus_builtin" "${STAGE_PKG}/share/man/man1"

cp "${BOOT_C}/zeus" "${STAGE_PKG}/bin/zeus"
chmod 755 "${STAGE_PKG}/bin/zeus"
cp "${LIB_BUILD_DIR}/libzeus.a" "${STAGE_PKG}/lib/libzeus.a"
cp "${LIB_BUILD_DIR}/libzeus_interp.a" "${STAGE_PKG}/lib/libzeus_interp.a"
cp "${LIB_BUILD_DIR}/libzeus_vm.a" "${STAGE_PKG}/lib/libzeus_vm.a"
cp "${ROOT}/include/zeus.h" "${STAGE_PKG}/include/zeus.h"
cp "${ROOT}/include/zeus_repl.h" "${STAGE_PKG}/include/zeus_repl.h"
cp "${ROOT}/include/zeus_builtin/"*.h "${STAGE_PKG}/include/zeus_builtin/"
cp -R "${ROOT}/include/zeus_wasi" "${STAGE_PKG}/include/zeus_wasi"
find "${STAGE_PKG}/include" -name '.DS_Store' -delete 2>/dev/null || true
cp "${ROOT}/docs/zeus.1" "${STAGE_PKG}/share/man/man1/zeus.1"
cp "${ROOT}/LICENSE" "${STAGE_PKG}/LICENSE"
cp "${ROOT}/README.md" "${STAGE_PKG}/README.md"

SYSROOT_PROV="not bundled"
if [[ -n "${SYSROOT_DIR}" && -f "${SYSROOT_DIR}/rt/zeus_rt.c" ]]; then
    SYSROOT_DST="${STAGE_PKG}/lib/zeus/sysroot"
    mkdir -p "${SYSROOT_DST}"
    for sub in darwin glibc mingw musl rt; do
        if [[ -d "${SYSROOT_DIR}/${sub}" ]]; then
            cp -R "${SYSROOT_DIR}/${sub}" "${SYSROOT_DST}/${sub}"
        fi
    done
    for meta in LICENSE THIRD_PARTY_NOTICES.md README.md; do
        if [[ -f "${SYSROOT_DIR}/${meta}" ]]; then
            cp "${SYSROOT_DIR}/${meta}" "${SYSROOT_DST}/${meta}"
        fi
    done
    find "${SYSROOT_DST}" -name '.DS_Store' -delete 2>/dev/null || true

    SR_REV="local"
    if command -v git >/dev/null 2>&1 && git -C "${SYSROOT_DIR}" rev-parse --short HEAD >/dev/null 2>&1; then
        SR_REV="$(git -C "${SYSROOT_DIR}" rev-parse --short HEAD)"
    fi
    SYSROOT_PROV="lib/zeus/sysroot (${SR_REV})"

    # Verify the staged binary auto-discovers lib/zeus/sysroot with ZEUS_SYSROOT unset!
    STAGED_CMD=("${STAGE_PKG}/bin/zeus")
    if [[ "${#EMU_ARR[@]}" -gt 0 ]]; then
        STAGED_CMD=("${EMU_ARR[@]}" "${STAGE_PKG}/bin/zeus")
    fi
    cat > "${SMOKE_DIR}/sr_hello.c" <<'EOF'
#include <stdio.h>
int main(void) { puts("sysroot_ok"); return 0; }
EOF
    (
        cd "${SMOKE_DIR}"
        env -u ZEUS_SYSROOT ZEUS_CACHE_DIR="${SMOKE_DIR}/sr_cache" \
            "${STAGED_CMD[@]}" --target=arm64-linux-musl --sysroot=auto -O2 \
            "${SMOKE_DIR}/sr_hello.c" -o "${SMOKE_DIR}/sr_hello_arm64"
    )
    [[ -s "${SMOKE_DIR}/sr_hello_arm64" ]]
    echo "[release-bootstrap] OK: bundled lib/zeus/sysroot (${SR_REV}) verified via --sysroot=auto"
fi

# Verify packaged include/zeus_wasi compiles a standalone WASI .wasm module
STAGED_WASI_CMD=("${STAGE_PKG}/bin/zeus")
if [[ "${#EMU_ARR[@]}" -gt 0 ]]; then
    STAGED_WASI_CMD=("${EMU_ARR[@]}" "${STAGE_PKG}/bin/zeus")
fi
cat > "${SMOKE_DIR}/wasi_smoke.c" <<'EOF'
#include <stdio.h>
int main(void) { puts("wasi_ok"); return 0; }
EOF
"${STAGED_WASI_CMD[@]}" --target=wasm32 -O2 \
    -I"${STAGE_PKG}/include/zeus_wasi" "${STAGE_PKG}/include/zeus_wasi/wasi_libc.c" \
    "${SMOKE_DIR}/wasi_smoke.c" -o "${SMOKE_DIR}/wasi_smoke.wasm"
[[ -s "${SMOKE_DIR}/wasi_smoke.wasm" ]]
echo "[release-bootstrap] OK: bundled include/zeus_wasi verified via --target=wasm32"

cat > "${STAGE_PKG}/BUILD_PROVENANCE.txt" <<EOF
Zeus Self-Hosted Release Build Provenance
=========================================
Version:             ${VERSION}
Target:              ${TARGET_NAME}
Zeus --version:      ${VER_LINE}
Bootstrap method:    3-stage cross-directory fixpoint + Diverse Double-Compiling (DDC)
Stage 0A seed:       ${CC} -O2
Stage 0B seed (DDC): ${SEED_B_DESC}
Sources verified:    ${NSRCS}/${NSRCS} object files + final executable bit-exact
Stage 1A SHA-256:    ${SHA_S1A}
Stage 2  SHA-256:    ${SHA_S2}
Stage 1B SHA-256:    ${SHA_S1B}
Shipped binary:      Stage 2 (compiled & linked natively by Zeus itself)
Shipped libraries:   libzeus.a, libzeus_interp.a, libzeus_vm.a (compiled by Stage 2 Zeus)
Bundled sysroot:     ${SYSROOT_PROV}
EOF

ARCHIVE_PATH="${DIST_DIR}/${PKG_NAME}.zip"
rm -f "${ARCHIVE_PATH}"
(cd "${WORK_ROOT}" && zip -rq -9 "${ARCHIVE_PATH}" "${PKG_NAME}")
ARCHIVE_SHA="$(sha256_file "${ARCHIVE_PATH}")"
printf '%s  %s\n' "${ARCHIVE_SHA}" "${PKG_NAME}.zip" > "${ARCHIVE_PATH}.sha256"
cp "${STAGE_PKG}/BUILD_PROVENANCE.txt" "${DIST_DIR}/${PKG_NAME}.provenance.txt"

echo "[release-bootstrap] Packaged: ${ARCHIVE_PATH}"
echo "[release-bootstrap] Archive SHA-256: ${ARCHIVE_SHA}"
