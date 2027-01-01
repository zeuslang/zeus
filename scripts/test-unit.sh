#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
CC="${CC:-cc}"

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

EXTRA_CFLAGS=()
EXTRA_LDFLAGS=()
if [[ "${MODE}" == "san" ]]; then
    EXTRA_CFLAGS=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
    EXTRA_LDFLAGS=(-fsanitize=address,undefined)
elif [[ "${MODE}" == "cov" ]]; then
    EXTRA_CFLAGS=(-O0 -g)
    EXTRA_LDFLAGS=(-fprofile-instr-generate -fcoverage-mapping)
else
    EXTRA_CFLAGS=(-O0 -g)
fi

OUT_DIR="${ROOT}/build/${MODE}/tests"
mkdir -p "${OUT_DIR}"

UNIT_TESTS=(
    tests/unit/test_core.c
    tests/unit/test_arm64_enc.c
    tests/unit/test_x86_64_enc.c
    tests/unit/test_rv64_enc.c
    tests/unit/test_frontend_ir.c
    tests/unit/test_cpp.c
    tests/unit/test_parser_c11.c
    tests/unit/test_elf.c
    tests/unit/test_coff.c
    tests/unit/test_macho_link.c
    tests/unit/test_elf_link.c
    tests/unit/test_pe_link.c
    tests/unit/test_lto.c
    tests/unit/test_driver_cli.c
    tests/unit/test_debug_unwind.c
    tests/unit/test_wasm_atomics.c
    tests/unit/test_safec_s0.c
    tests/unit/test_coverage_gaps.c
    tests/unit/test_sdk_api.c
    tests/unit/test_sysroot.c
)

for test_src in "${UNIT_TESTS[@]}"; do
    base="$(basename "${test_src}" .c)"
    bin="${OUT_DIR}/${base}"
    "${CC}" "${STRICT_CFLAGS[@]}" "${EXTRA_CFLAGS[@]}" \
        "-I${ROOT}/include" "-I${ROOT}/src" \
        "-DZEUS_BUILTIN_INCLUDE_DIR=\"${ROOT}/include/zeus_builtin\"" \
        "-DZEUS_BIN_PATH=\"${ROOT}/build/${MODE}/zeus\"" \
        "${ROOT}/${test_src}" "${ROOT}/build/${MODE}/libzeus.a" \
        -lm -lpthread ${EXTRA_LDFLAGS[@]+"${EXTRA_LDFLAGS[@]}"} -o "${bin}"
    echo "[test-unit:${MODE}] running ${base}..."
    "${bin}"
done

echo "[test-unit:${MODE}] ALL UNIT TESTS PASSED."
