#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PHASE="${VG_PHASE:-all}"

VG_FLAGS=(
    --error-exitcode=42
    --leak-check=full
    --show-leak-kinds=definite,indirect
    --track-origins=yes
    --errors-for-leak-kinds=definite,indirect
)

STRICT_CFLAGS=(
    -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow
    -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes
    -Wundef -Wformat=2 -Wcast-qual -Wnull-dereference -fno-common -fstrict-aliasing
    -O1 -g -fno-omit-frame-pointer -DZEUS_VALGRIND
)

run_phase_build() {
    local workdir="$1"
    cd "${workdir}"
    echo "[test-valgrind] Valgrind version: $(valgrind --version)"
    echo "[test-valgrind] Building Zeus in MODE=valgrind (-DZEUS_VALGRIND)..."
    JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}" MODE=valgrind bash "${workdir}/scripts/build.sh"
}

run_phase_neg() {
    local workdir="$1"
    cd "${workdir}"
    local OUT_DIR="${workdir}/build/valgrind/tests"
    mkdir -p "${OUT_DIR}"
    echo "[test-valgrind] 1. Verifying 5 arena negative controls under Valgrind..."
    local NEG_BIN="${OUT_DIR}/test_arena_neg"
    cc "${STRICT_CFLAGS[@]}" "-I${workdir}/include" "-I${workdir}/src" \
        "${workdir}/tests/unit/test_arena_neg.c" "${workdir}/build/valgrind/libzeus.a" \
        -lm -lpthread -o "${NEG_BIN}"

    for mode in oob_write oob_read uaf_reset uninit_read leak; do
        set +e
        vg_out="$(valgrind "${VG_FLAGS[@]}" "${NEG_BIN}" "${mode}" 2>&1)"
        vg_rc=$?
        set -e
        if [ "${vg_rc}" -ne 42 ]; then
            echo "[test-valgrind] FAIL: negative control '${mode}' did NOT fail with exit 42 (got ${vg_rc})!" >&2
            echo "${vg_out}" >&2
            exit 1
        fi
        echo "[test-valgrind] OK: Valgrind caught negative control '${mode}'"
    done
}

run_unit_subset() {
    local workdir="$1"
    shift
    cd "${workdir}"
    local OUT_DIR="${workdir}/build/valgrind/tests"
    mkdir -p "${OUT_DIR}"
    for src in "$@"; do
        local base
        base="$(basename "${src}" .c)"
        local bin="${OUT_DIR}/${base}"
        local TEST_CFLAGS=("${STRICT_CFLAGS[@]}")
        if [ "${base}" = "test_interp" ]; then
            TEST_CFLAGS=(-std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer -DZEUS_VALGRIND)
        fi
        cc "${TEST_CFLAGS[@]}" "-I${workdir}/include" "-I${workdir}/src" \
            "-DZEUS_BUILTIN_INCLUDE_DIR=\"${workdir}/include/zeus_builtin\"" \
            "-DZEUS_BIN_PATH=\"${workdir}/build/valgrind/zeus\"" \
            "${workdir}/${src}" "${workdir}/build/valgrind/libzeus.a" \
            -lm -lpthread -o "${bin}"
        echo "[test-valgrind]   valgrind ${base}..."
        valgrind "${VG_FLAGS[@]}" "${bin}"
    done
}

run_phase_cli() {
    local workdir="$1"
    cd "${workdir}"
    local OUT_DIR="${workdir}/build/valgrind/tests"
    mkdir -p "${OUT_DIR}"
    local ZEUS_BIN="${workdir}/build/valgrind/zeus"

    echo "[test-valgrind] 3. Running Zeus compiler CLI under Valgrind across opt levels & backends..."
    local CLI_TESTS=(
        tests/corpus/01_arith_64.c
        tests/corpus/05_abi_structs_hfa.c
        tests/corpus/06_varargs_control.c
        tests/corpus/10_c11_torture.c
        tests/corpus/53_opt_soundness_corners.c
        tests/corpus/57_int128_arith_abi.c
        tests/unit/zedpl_parity_prog.c
    )
    for tc in "${CLI_TESTS[@]}"; do
        local bname
        bname="$(basename "${tc}" .c)"
        for opt in -O0 -O2 -Os; do
            echo "[test-valgrind]   zeus ${opt} --verify-ir -c ${bname}.c..."
            valgrind "${VG_FLAGS[@]}" "${ZEUS_BIN}" "${opt}" --verify-ir -c "${workdir}/${tc}" -o "${OUT_DIR}/${bname}_${opt#-}.o"
        done
    done

    echo "[test-valgrind]   zeus -O2 --verify-ir -run-interp zedpl_parity_prog.c..."
    valgrind "${VG_FLAGS[@]}" "${ZEUS_BIN}" -O2 --verify-ir -run-interp "${workdir}/tests/unit/zedpl_parity_prog.c" >/dev/null

    echo "[test-valgrind]   zeus -O2 --verify-ir -run-interp 05_abi_structs_hfa.c..."
    valgrind "${VG_FLAGS[@]}" "${ZEUS_BIN}" -O2 --verify-ir -run-interp "${workdir}/tests/corpus/05_abi_structs_hfa.c" >/dev/null

    echo "[test-valgrind]   zeus -O2 -fsafe-c --verify-ir -c zedpl_parity_prog.c..."
    valgrind "${VG_FLAGS[@]}" "${ZEUS_BIN}" -O2 -fsafe-c --verify-ir -c "${workdir}/tests/unit/zedpl_parity_prog.c" -o "${OUT_DIR}/parity_safec.o"

    for tgt in arm64-darwin x86_64-linux riscv64-linux arm64-windows x86_64-windows wasm32; do
        echo "[test-valgrind]   zeus --target=${tgt} -O2 --verify-ir -c 05_abi_structs_hfa.c..."
        valgrind "${VG_FLAGS[@]}" "${ZEUS_BIN}" --target="${tgt}" -O2 --verify-ir -c "${workdir}/tests/corpus/05_abi_structs_hfa.c" -o "${OUT_DIR}/hfa_${tgt}.o"
    done
}

run_valgrind_native() {
    local workdir="$1"
    if ! command -v valgrind >/dev/null 2>&1; then
        echo "[test-valgrind] FAIL: valgrind not found in PATH" >&2
        exit 1
    fi
    case "${PHASE}" in
        build) run_phase_build "${workdir}" ;;
        neg)   run_phase_neg "${workdir}" ;;
        unit1)
            echo "[test-valgrind] 2a. Running frontend/core/encoder unit tests under Valgrind..."
            run_unit_subset "${workdir}" \
                tests/unit/test_core.c \
                tests/unit/test_cpp.c \
                tests/unit/test_parser_c11.c \
                tests/unit/test_frontend_ir.c \
                tests/unit/test_arm64_enc.c \
                tests/unit/test_x86_64_enc.c \
                tests/unit/test_rv64_enc.c \
                tests/unit/test_elf.c \
                tests/unit/test_coff.c
            ;;
        unit2)
            echo "[test-valgrind] 2b. Running linker/LTO/SafeC/interp unit tests under Valgrind..."
            run_unit_subset "${workdir}" \
                tests/unit/test_macho_link.c \
                tests/unit/test_elf_link.c \
                tests/unit/test_pe_link.c \
                tests/unit/test_lto.c \
                tests/unit/test_safec_s0.c \
                tests/unit/test_interp.c
            ;;
        cli)   run_phase_cli "${workdir}" ;;
        all)
            run_phase_build "${workdir}"
            run_phase_neg "${workdir}"
            echo "[test-valgrind] 2. Running unit tests under Valgrind (0 errors / 0 leaks)..."
            run_unit_subset "${workdir}" \
                tests/unit/test_core.c \
                tests/unit/test_cpp.c \
                tests/unit/test_parser_c11.c \
                tests/unit/test_frontend_ir.c \
                tests/unit/test_arm64_enc.c \
                tests/unit/test_x86_64_enc.c \
                tests/unit/test_rv64_enc.c \
                tests/unit/test_elf.c \
                tests/unit/test_coff.c \
                tests/unit/test_macho_link.c \
                tests/unit/test_elf_link.c \
                tests/unit/test_pe_link.c \
                tests/unit/test_lto.c \
                tests/unit/test_safec_s0.c \
                tests/unit/test_interp.c
            run_phase_cli "${workdir}"
            echo "[test-valgrind] ALL VALGRIND CHECKS PASSED (0 errors, 0 leaks, 5/5 negative controls caught)!"
            ;;
        *)
            echo "[test-valgrind] unknown VG_PHASE='${PHASE}'" >&2
            exit 1
            ;;
    esac
}

if [ "$(uname -s)" = "Linux" ] && [ -z "${VALGRIND_SSH:-}" ] && [ -z "${VALGRIND_MB_VM:-}" ]; then
    run_valgrind_native "${ROOT}"
    exit 0
fi

# Remote Linux execution via SSH (VALGRIND_SSH=user@host) or local VM CLI (VALGRIND_MB_VM=<vm-name>)
if [ -z "${VALGRIND_SSH:-}" ] && [ -z "${VALGRIND_MB_VM:-}" ]; then
    echo "[test-valgrind] On non-Linux hosts, set VALGRIND_SSH=user@host or VALGRIND_MB_VM=<linux-vm>." >&2
    exit 1
fi

STAMP="zeus_valgrind_$$_$(date +%s)"
REMOTE_DIR="/tmp/${STAMP}"
REMOTE_TAR="/tmp/${STAMP}.tar.gz"
LOCAL_TAR="$(mktemp /tmp/zeus_vg_src.XXXXXX.tar.gz)"
MB_BIN="${MB_BIN:-$(command -v mb || echo /Applications/Moreboxed.app/Contents/MacOS/mb)}"

cleanup_remote() {
    rm -f "${LOCAL_TAR}"
    if [ -n "${VALGRIND_SSH:-}" ]; then
        ssh "${VALGRIND_SSH}" "rm -rf '${REMOTE_DIR}' '${REMOTE_TAR}'" >/dev/null 2>&1 || true
    elif [ -n "${VALGRIND_MB_VM:-}" ]; then
        "${MB_BIN}" exec "${VALGRIND_MB_VM}" -- rm -rf "${REMOTE_DIR}" "${REMOTE_TAR}" >/dev/null 2>&1 || true
    fi
}
trap cleanup_remote EXIT

run_remote() {
    local cmd="$1"
    if [ -n "${VALGRIND_SSH:-}" ]; then
        ssh "${VALGRIND_SSH}" "${cmd}"
    else
        "${MB_BIN}" exec "${VALGRIND_MB_VM}" -- bash -lc "${cmd}"
    fi
}

echo "[test-valgrind] Packing source tree into ${LOCAL_TAR}..."
COPYFILE_DISABLE=1 tar --no-xattrs -czf "${LOCAL_TAR}" -C "${ROOT}" --exclude=build --exclude=.git .

if [ -n "${VALGRIND_SSH:-}" ]; then
    scp -q "${LOCAL_TAR}" "${VALGRIND_SSH}:${REMOTE_TAR}"
else
    "${MB_BIN}" copy-to "${VALGRIND_MB_VM}" "${LOCAL_TAR}" "${REMOTE_TAR}" >/dev/null
fi

run_remote "set -euo pipefail; mkdir -p '${REMOTE_DIR}'; tar -xzf '${REMOTE_TAR}' -C '${REMOTE_DIR}'; rm -f '${REMOTE_TAR}'"
for ph in build neg unit1 unit2 cli; do
    run_remote "set -euo pipefail; VG_PHASE=${ph} bash '${REMOTE_DIR}/scripts/test-valgrind.sh'"
done
echo "[test-valgrind] ALL VALGRIND CHECKS PASSED (0 errors, 0 leaks, 5/5 negative controls caught)!"
