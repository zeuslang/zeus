#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZ_ITERS="${FUZZ_ITERS:-2000}"
DIFF_GEN_COUNT="${DIFF_GEN_COUNT:-512}"
DIFF_GEN_JOBS="${DIFF_GEN_JOBS:-8}"
LIB="${ROOT}/build/san/libzeus.a"
ZEUS_SAN="${ROOT}/build/san/zeus"
BIN="${ROOT}/build/san/fuzz_c11"

if [ ! -f "${LIB}" ] || [ ! -x "${ZEUS_SAN}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi

cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" \
    "${ROOT}/tests/fuzz/fuzz_c11.c" "${LIB}" -lm -o "${BIN}"

echo "[fuzz] running ${FUZZ_ITERS} flag-randomized hostile C11 inputs under ASan + UBSan..."
"${BIN}" "${FUZZ_ITERS}"

LBIN="${ROOT}/build/san/fuzz_linkers"
cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/fuzz/fuzz_linkers.c" "${LIB}" -lm -o "${LBIN}"

LINK_ITERS="${LINK_ITERS:-500}"
echo "[fuzz] running ${LINK_ITERS} x 7 targets deep hostile/corrupt .o/.a/.tbd/LTO/ar linker fuzz inputs under ASan + UBSan..."
"${LBIN}" "${LINK_ITERS}"

SBIN="${ROOT}/build/san/fuzz_safec"
cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" \
    "${ROOT}/tests/fuzz/fuzz_safec.c" "${LIB}" -lm -o "${SBIN}"

SAFEC_ITERS="${SAFEC_ITERS:-1500}"
echo "[fuzz] running ${SAFEC_ITERS} flag-randomized hostile Safe C inputs under ASan + UBSan..."
"${SBIN}" "${SAFEC_ITERS}"

MBIN="${ROOT}/build/san/fuzz_zbc_snapshot"
cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/fuzz/fuzz_zbc_snapshot.c" "${LIB}" -lm -o "${MBIN}"

ZBC_ITERS="${ZBC_ITERS:-12000}"
echo "[fuzz] running ${ZBC_ITERS} hostile .zbc / .zsnap snapshot / .wit fuzz inputs under ASan + UBSan..."
"${MBIN}" "${ZBC_ITERS}"

DBIN="${ROOT}/build/san/fuzz_diff_gen"
cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wsign-conversion \
    "${ROOT}/tests/fuzz/fuzz_diff_gen.c" -o "${DBIN}"

DWORK="${ROOT}/build/san/diff_gen_work"
rm -rf "${DWORK}"
mkdir -p "${DWORK}"

echo "[fuzz] running ${DIFF_GEN_COUNT} structured valid-C11 differential programs across ${DIFF_GEN_JOBS} parallel shards (clang -O2 vs build/san/zeus -O0 -g, -O1, -O2 -g, JIT)..."
PER_JOB=$(( (DIFF_GEN_COUNT + DIFF_GEN_JOBS - 1) / DIFF_GEN_JOBS ))
PIDS=()
for (( j=0; j<DIFF_GEN_JOBS; j++ )); do
    START=$(( j * PER_JOB ))
    REM=$(( DIFF_GEN_COUNT - START ))
    if [ "${REM}" -le 0 ]; then break; fi
    CNT="${PER_JOB}"
    if [ "${CNT}" -gt "${REM}" ]; then CNT="${REM}"; fi
    "${DBIN}" "${ZEUS_SAN}" "${DWORK}" "${START}" "${CNT}" &
    PIDS+=($!)
done

FAILED=0
for pid in "${PIDS[@]}"; do
    if ! wait "${pid}"; then
        FAILED=1
    fi
done

if [ "${FAILED}" -ne 0 ]; then
    echo "[fuzz] FAIL: structured valid-C11 differential fuzzer (arm64) detected failure (failing sources preserved in ${DWORK})!" >&2
    exit 1
fi

# Secondary target 1: x86_64-darwin (Rosetta 2)
DIFF_X64_COUNT="${DIFF_X64_COUNT:-120}"
if arch -x86_64 /usr/bin/true 2>/dev/null; then
    echo "[fuzz] running ${DIFF_X64_COUNT} structured valid-C11 differential programs on x86_64-darwin Rosetta 2 (multi-TU + aliasing + packed + long double)..."
    PER_X64=$(( (DIFF_X64_COUNT + DIFF_GEN_JOBS - 1) / DIFF_GEN_JOBS ))
    PIDS=()
    for (( j=0; j<DIFF_GEN_JOBS; j++ )); do
        START=$(( 10000 + j * PER_X64 ))
        REM=$(( DIFF_X64_COUNT - j * PER_X64 ))
        if [ "${REM}" -le 0 ]; then break; fi
        CNT="${PER_X64}"
        if [ "${CNT}" -gt "${REM}" ]; then CNT="${REM}"; fi
        "${DBIN}" "${ZEUS_SAN}" "${DWORK}" "${START}" "${CNT}" x86_64 &
        PIDS+=($!)
    done
    for pid in "${PIDS[@]}"; do
        if ! wait "${pid}"; then FAILED=1; fi
    done
    if [ "${FAILED}" -ne 0 ]; then
        echo "[fuzz] FAIL: structured valid-C11 differential fuzzer (x86_64) detected failure (sources preserved in ${DWORK})!" >&2
        exit 1
    fi
fi

# Secondary target 2: wasm32 (wasmtime)
DIFF_WASM_COUNT="${DIFF_WASM_COUNT:-120}"
if command -v wasmtime >/dev/null 2>&1; then
    echo "[fuzz] running ${DIFF_WASM_COUNT} structured valid-C11 differential programs on wasm32 (wasmtime)..."
    PER_W=$(( (DIFF_WASM_COUNT + DIFF_GEN_JOBS - 1) / DIFF_GEN_JOBS ))
    PIDS=()
    for (( j=0; j<DIFF_GEN_JOBS; j++ )); do
        START=$(( 20000 + j * PER_W ))
        REM=$(( DIFF_WASM_COUNT - j * PER_W ))
        if [ "${REM}" -le 0 ]; then break; fi
        CNT="${PER_W}"
        if [ "${CNT}" -gt "${REM}" ]; then CNT="${REM}"; fi
        "${DBIN}" "${ZEUS_SAN}" "${DWORK}" "${START}" "${CNT}" wasm32 &
        PIDS+=($!)
    done
    for pid in "${PIDS[@]}"; do
        if ! wait "${pid}"; then FAILED=1; fi
    done
    if [ "${FAILED}" -ne 0 ]; then
        echo "[fuzz] FAIL: structured valid-C11 differential fuzzer (wasm32) detected failure (sources preserved in ${DWORK})!" >&2
        exit 1
    fi
fi

rm -rf "${DWORK}"
echo "[fuzz] ALL FUZZERS PASSED (${FUZZ_ITERS} C11 + ${LINK_ITERS}x6 linkers + ${SAFEC_ITERS} Safe C + ${DIFF_GEN_COUNT} arm64 + ${DIFF_X64_COUNT} x86_64 + ${DIFF_WASM_COUNT} wasm32 differential C11)!"
