#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
LIB="${ROOT}/build/${MODE}/libzeus.a"
INTERP_LIB="${ROOT}/build/${MODE}/libzeus_interp.a"
VM_LIB="${ROOT}/build/${MODE}/libzeus_vm.a"
OUT_DIR="${ROOT}/build/${MODE}/interp_tests"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ] || [ ! -f "${LIB}" ] || [ ! -f "${INTERP_LIB}" ] || [ ! -f "${VM_LIB}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

# 0. Static iOS / App Store compliance audit: zero executable-memory primitives in src/interp/
if grep -rnE "MAP_JIT|PROT_EXEC|mprotect|VirtualProtect|pthread_jit_write_protect|sys_icache_invalidate|dlsym" "${ROOT}/src/interp/" >/dev/null 2>&1; then
    echo "[test-interp:${MODE}] FAIL: forbidden executable-memory/JIT symbol found in src/interp/!" >&2
    exit 1
fi
echo "[test-interp:${MODE}] OK: iOS/App Store static audit passed (zero MAP_JIT/PROT_EXEC/mprotect/VirtualProtect/dlsym in src/interp/)"

# 1. Unit + embedding + Safe C traps + step limit + 8-thread concurrency test
EXTRA_FLAGS=()
if [ "${MODE}" = "san" ]; then
    EXTRA_FLAGS=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all)
elif [ "${MODE}" = "tsan" ]; then
    EXTRA_FLAGS=(-O1 -g -fsanitize=thread)
elif [ "${MODE}" = "cov" ]; then
    EXTRA_FLAGS=(-O0 -g -fprofile-instr-generate -fcoverage-mapping)
else
    EXTRA_FLAGS=(-O1 -g)
fi

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_interp.c" "${LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_interp"
"${OUT_DIR}/test_interp"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_interp_sandbox.c" "${LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_interp_sandbox"
"${OUT_DIR}/test_interp_sandbox"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_interp_coro.c" "${LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_interp_coro"
"${OUT_DIR}/test_interp_coro"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_interp_hot_reload.c" "${LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_interp_hot_reload"
"${OUT_DIR}/test_interp_hot_reload"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_zbc.c" "${INTERP_LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_zbc"
"${OUT_DIR}/test_zbc"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_zbc_vm_runner.c" "${VM_LIB}" -lm \
    -o "${OUT_DIR}/test_zbc_vm_runner"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_interp_snapshot.c" "${INTERP_LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_interp_snapshot"
"${OUT_DIR}/test_interp_snapshot"
"${OUT_DIR}/test_interp_snapshot" --parent-save "${OUT_DIR}/cross_proc.zbc" "${OUT_DIR}/cross_proc.zsnap"
"${OUT_DIR}/test_interp_snapshot" --child-restore "${OUT_DIR}/cross_proc.zbc" "${OUT_DIR}/cross_proc.zsnap"

cc -std=c11 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${EXTRA_FLAGS[@]}" \
    "${ROOT}/tests/unit/test_interp_program.c" "${INTERP_LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_interp_program"
"${OUT_DIR}/test_interp_program"

# 2. All 36/36 tests/corpus/*.c differential test: zeus -run-interp (-O0 and -O2 --verify-ir) vs clang -O2
REF_LINK_LIBS=(-lm)
if [ "$(uname -s)" = "Linux" ]; then
    if cc -x c - -latomic -o /dev/null <<<'int main(void){return 0;}' 2>/dev/null; then
        REF_LINK_LIBS+=(-latomic)
    fi
fi
CORPUS_PASS=0
for tc in "${ROOT}/tests/corpus/"*.c; do
    name="$(basename "${tc}" .c)"
    ref_bin="${OUT_DIR}/${name}_clang"
    ref_out="${OUT_DIR}/${name}_clang.out"
    EXTRA_CORPUS_FLAGS=()
    if [ "${name}" = "68_campaign20_eco7_opt" ]; then
        EXTRA_CORPUS_FLAGS=(-U__ARM_NEON)
    elif [ "${name}" = "62_x86_64_cpuid_and_o0_fast" ]; then
        EXTRA_CORPUS_FLAGS=(-DZEUS_SKIP_CPUID)
    fi
    cc -std=c11 -ffp-contract=off -O2 ${EXTRA_CORPUS_FLAGS[@]+"${EXTRA_CORPUS_FLAGS[@]}"} "${tc}" "${REF_LINK_LIBS[@]}" -o "${ref_bin}" 2>/dev/null
    "${ref_bin}" > "${ref_out}"

    for opt in -O0 -O2; do
        io="${OUT_DIR}/${name}_interp_${opt#-}.out"
        "${ZEUS}" "${opt}" --verify-ir ${EXTRA_CORPUS_FLAGS[@]+"${EXTRA_CORPUS_FLAGS[@]}"} -run-interp "${tc}" > "${io}"
        if ! diff -u "${ref_out}" "${io}"; then
            echo "[test-interp:${MODE}] FAIL: corpus ${name} (${opt}) mismatch vs clang -O2!" >&2
            exit 1
        fi
    done
    zbc_file="${OUT_DIR}/${name}.zbc"
    zbc_cli_out="${OUT_DIR}/${name}_zbc_cli.out"
    zbc_vm_out="${OUT_DIR}/${name}_zbc_vm.out"
    "${ZEUS}" -O2 --verify-ir ${EXTRA_CORPUS_FLAGS[@]+"${EXTRA_CORPUS_FLAGS[@]}"} --emit-zbc "${tc}" -o "${zbc_file}"
    "${ZEUS}" -run "${zbc_file}" > "${zbc_cli_out}"
    if ! diff -u "${ref_out}" "${zbc_cli_out}"; then
        echo "[test-interp:${MODE}] FAIL: corpus ${name} (.zbc CLI -run) mismatch vs clang -O2!" >&2
        exit 1
    fi
    "${OUT_DIR}/test_zbc_vm_runner" "${zbc_file}" > "${zbc_vm_out}"
    if ! diff -u "${ref_out}" "${zbc_vm_out}"; then
        echo "[test-interp:${MODE}] FAIL: corpus ${name} (.zbc libzeus_vm.a) mismatch vs clang -O2!" >&2
        exit 1
    fi
    CORPUS_PASS=$((CORPUS_PASS + 1))
done
echo "[test-interp:${MODE}] OK: ${CORPUS_PASS}/${CORPUS_PASS} tests/corpus/*.c passed identically under zeus_interp (-O0/-O2) AND .zbc (CLI + standalone libzeus_vm.a) vs clang -O2"

# 3. Safe C pass tests under zeus_interp (-O0 and -O2) + .zbc roundtrip (libzeus_vm.a)
SAFEC_PASS=0
for tc in "${ROOT}/tests/safec/pass/"*.c; do
    name="$(basename "${tc}" .c)"
    case "${name}" in
        # OS-specific POSIX/Darwin SDK contract tests (nanosleep, pthread_*, getaddrinfo, mach_*, kqueue)
        11_runtime_findings|14_os_contracts_042_045|15_zero_silent_trap_046_047|17_mvmm_runtime_048_053|18_campaign11_quickwins)
            continue ;;
    esac
    for opt in -O0 -O2; do
        "${ZEUS}" -fsafe-c "${opt}" --verify-ir -run-interp "${tc}" >/dev/null
    done
    "${ZEUS}" -fsafe-c -O2 --verify-ir --emit-zbc "${tc}" -o "${OUT_DIR}/sc_${name}.zbc"
    "${OUT_DIR}/test_zbc_vm_runner" "${OUT_DIR}/sc_${name}.zbc" >/dev/null
    SAFEC_PASS=$((SAFEC_PASS + 1))
done
echo "[test-interp:${MODE}] OK: ${SAFEC_PASS}/${SAFEC_PASS} tests/safec/pass/*.c passed under zeus_interp (-O0/-O2) and .zbc (libzeus_vm.a)"

# 4. Safe C runtime traps under zeus_interp + .zbc (must return clean non-zero exit code 1, NOT signal crash!)
SAFEC_TRAPS=0
for tc in "${ROOT}/tests/safec/trap/trap_"*.c; do
    name="$(basename "${tc}" .c)"
    set +e
    "${ZEUS}" -fsafe-c -O2 --verify-ir -run-interp "${tc}" >/dev/null 2>&1
    rc=$?
    set -e
    if [ "${rc}" -eq 0 ] || [ "${rc}" -ge 128 ]; then
        echo "[test-interp:${MODE}] FAIL: Safe C trap ${name} expected clean exit 1, got rc=${rc}!" >&2
        exit 1
    fi
    "${ZEUS}" -fsafe-c -O2 --verify-ir --emit-zbc "${tc}" -o "${OUT_DIR}/sc_trap_${name}.zbc"
    set +e
    "${OUT_DIR}/test_zbc_vm_runner" "${OUT_DIR}/sc_trap_${name}.zbc" >/dev/null 2>&1
    vrc=$?
    set -e
    if [ "${vrc}" -eq 0 ] || [ "${vrc}" -ge 128 ]; then
        echo "[test-interp:${MODE}] FAIL: Safe C trap ${name} (.zbc libzeus_vm.a) expected clean exit 1, got rc=${vrc}!" >&2
        exit 1
    fi
    SAFEC_TRAPS=$((SAFEC_TRAPS + 1))
done
echo "[test-interp:${MODE}] OK: ${SAFEC_TRAPS}/${SAFEC_TRAPS} tests/safec/trap/*.c returned clean ZEUS_ERR_TRAP (interp + .zbc libzeus_vm.a)"

# 5. Also run test_interp under ASan+UBSan and TSan when in default debug mode
if [ "${MODE}" = "debug" ] && [ "${INTERP_SKIP_EXTRA_MODES:-0}" != "1" ]; then
    echo "[test-interp] Running test_interp under ASan+UBSan..."
    MODE=san bash "${ROOT}/scripts/build.sh"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp.c" "${ROOT}/build/san/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_san"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_sandbox.c" "${ROOT}/build/san/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_sandbox_san"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_coro.c" "${ROOT}/build/san/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_coro_san"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_hot_reload.c" "${ROOT}/build/san/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_hot_reload_san"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_zbc.c" "${ROOT}/build/san/libzeus_interp.a" -lm -lpthread \
        -o "${OUT_DIR}/test_zbc_san"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_snapshot.c" "${ROOT}/build/san/libzeus_interp.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_snapshot_san"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_program.c" "${ROOT}/build/san/libzeus_interp.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_program_san"
    if [ "$(uname -s)" = "Linux" ]; then
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_san"
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_sandbox_san"
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_coro_san"
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_hot_reload_san"
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_zbc_san"
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_snapshot_san"
        ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_program_san"
    else
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_san"
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_sandbox_san"
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_coro_san"
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_hot_reload_san"
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_zbc_san"
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_snapshot_san"
        ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/test_interp_program_san"
    fi
    echo "[test-interp] OK: test_interp + sandbox + coro + hot_reload + zbc + snapshot passed under ASan+UBSan (0 errors, 0 leaks)"

    # Verify release libzeus_vm.a cold .zbc load+verify+run latency (< 25 us gate!)
    MODE=release bash "${ROOT}/scripts/build.sh"
    cc -std=c11 -Wall -Wextra -Werror -O2 -DNDEBUG -I"${ROOT}/include" \
        "${ROOT}/tests/unit/test_zbc.c" "${ROOT}/build/release/libzeus_interp.a" -lm -lpthread \
        -o "${OUT_DIR}/test_zbc_rel"
    "${OUT_DIR}/test_zbc_rel"
    cc -std=c11 -Wall -Wextra -Werror -O2 -DNDEBUG -I"${ROOT}/include" \
        "${ROOT}/tests/unit/test_zbc_vm_runner.c" "${ROOT}/build/release/libzeus_vm.a" -lm \
        -o "${OUT_DIR}/test_zbc_vm_runner_rel"
    printf 'int main(void) { int s = 0; for (int i = 0; i < 10; i++) s += i; return s == 45 ? 0 : 1; }\n' > "${OUT_DIR}/cold_bench.c"
    "${ROOT}/build/release/zeus" -O2 --emit-zbc "${OUT_DIR}/cold_bench.c" -o "${OUT_DIR}/cold_bench.zbc"
    "${OUT_DIR}/test_zbc_vm_runner_rel" --bench "${OUT_DIR}/cold_bench.zbc"

    echo "[test-interp] Running 8-thread test_interp + test_interp_sandbox + test_interp_coro under ThreadSanitizer (TSan)..."
    MODE=tsan bash "${ROOT}/scripts/build.sh"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=thread \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp.c" "${ROOT}/build/tsan/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_tsan"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=thread \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_sandbox.c" "${ROOT}/build/tsan/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_sandbox_tsan"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=thread \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_coro.c" "${ROOT}/build/tsan/libzeus.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_coro_tsan"
    cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=thread \
        -I"${ROOT}/include" "${ROOT}/tests/unit/test_interp_program.c" "${ROOT}/build/tsan/libzeus_interp.a" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_program_tsan"
    "${OUT_DIR}/test_interp_tsan"
    "${OUT_DIR}/test_interp_sandbox_tsan"
    "${OUT_DIR}/test_interp_coro_tsan"
    "${OUT_DIR}/test_interp_program_tsan"
    echo "[test-interp] OK: test_interp + test_interp_sandbox + test_interp_coro + test_interp_program passed under TSan (0 data races)"

    echo "[test-interp] Verifying opt-in -DZEUS_INTERP_THREADED direct-threaded VM..."
    cc -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -O2 -DNDEBUG \
        -DZEUS_INTERP_THREADED -I"${ROOT}/include" -I"${ROOT}/src" \
        -c "${ROOT}/src/interp/interp_vm.c" -o "${OUT_DIR}/interp_vm_threaded.o"
    cc -std=c11 -Wall -Wextra -Werror -O2 -I"${ROOT}/include" \
        "${ROOT}/tests/unit/test_interp.c" "${OUT_DIR}/interp_vm_threaded.o" "${LIB}" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_threaded"
    cc -std=c11 -Wall -Wextra -Werror -O2 -I"${ROOT}/include" \
        "${ROOT}/tests/unit/test_interp_sandbox.c" "${OUT_DIR}/interp_vm_threaded.o" "${LIB}" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_sandbox_threaded"
    cc -std=c11 -Wall -Wextra -Werror -O2 -I"${ROOT}/include" \
        "${ROOT}/tests/unit/test_interp_coro.c" "${OUT_DIR}/interp_vm_threaded.o" "${LIB}" -lm -lpthread \
        -o "${OUT_DIR}/test_interp_coro_threaded"
    "${OUT_DIR}/test_interp_threaded"
    "${OUT_DIR}/test_interp_sandbox_threaded"
    "${OUT_DIR}/test_interp_coro_threaded"
    echo "[test-interp] OK: opt-in -DZEUS_INTERP_THREADED direct-threaded VM passed all suites"
fi

echo "[test-interp:${MODE}] ALL INTERPRETER TESTS PASSED!"
