#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIBFUZZ_SECS="${LIBFUZZ_SECS:-12}"
OUT_DIR="${ROOT}/build/libfuzzer"
mkdir -p "${OUT_DIR}"

# Pick a clang that ships libclang_rt.fuzzer (Homebrew LLVM or system clang)
FUZZ_CC="${FUZZ_CC:-}"
if [ -z "${FUZZ_CC}" ]; then
    for cand in /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang clang; do
        if command -v "${cand}" >/dev/null 2>&1; then
            if printf '#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d,size_t n){(void)d;(void)n;return 0;}\n' \
                | "${cand}" -fsanitize=fuzzer,address,undefined -x c - -o "${OUT_DIR}/_probe" >/dev/null 2>&1; then
                FUZZ_CC="${cand}"
                rm -f "${OUT_DIR}/_probe"
                break
            fi
        fi
    done
fi

if [ -z "${FUZZ_CC}" ]; then
    echo "[fuzz-libfuzzer] ERROR: no clang with -fsanitize=fuzzer found (install LLVM or set FUZZ_CC=...)" >&2
    exit 1
fi

echo "=== [fuzz-libfuzzer] Building coverage-guided libzeus with ${FUZZ_CC} (-fsanitize=fuzzer-no-link,address,undefined) ==="

# Compile libzeus sources with fuzzer-no-link + ASan + UBSan for full compiler edge coverage
OBJ_DIR="${OUT_DIR}/obj"
mkdir -p "${OBJ_DIR}"
LIB_A="${OUT_DIR}/libzeus_fuzz.a"

# Extract exact library source list from scripts/sources.sh
LIB_SRCS=()
while IFS= read -r rel; do
    [ -n "${rel}" ] && LIB_SRCS+=("${ROOT}/${rel}")
done < <(python3 - "${ROOT}/scripts/sources.sh" << 'PYEOF'
import re, sys
txt = open(sys.argv[1]).read()
m = re.search(r"LIB_SRCS=\((.*?)\)", txt, re.S)
assert m, "LIB_SRCS not found in scripts/sources.sh"
for tok in m.group(1).split():
    tok = tok.strip('"').strip("'")
    if tok.endswith(".c") and not tok.startswith("#"):
        print(tok)
PYEOF
)

OBJS=()
PIDS=()
JOBS=8
for src in "${LIB_SRCS[@]}"; do
    rel="${src#${ROOT}/}"
    obj="${OBJ_DIR}/$(echo "${rel}" | tr '/' '_').o"
    OBJS+=("${obj}")
    if [ ! -f "${obj}" ] || [ "${src}" -nt "${obj}" ]; then
        "${FUZZ_CC}" -std=c11 -O1 -g -fno-omit-frame-pointer \
            -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all \
            -I"${ROOT}/include" -I"${ROOT}/src" \
            -c "${src}" -o "${obj}" &
        PIDS+=($!)
        if [ "${#PIDS[@]}" -ge "${JOBS}" ]; then
            wait "${PIDS[0]}"
            PIDS=("${PIDS[@]:1}")
        fi
    fi
done
for pid in ${PIDS[@]+"${PIDS[@]}"}; do wait "${pid}"; done
ar rcs "${LIB_A}" "${OBJS[@]}"

# Build the 3 libFuzzer binaries
for tgt in libfuzz_c11 libfuzz_safec libfuzz_linkers; do
    "${FUZZ_CC}" -std=c11 -O1 -g -fno-omit-frame-pointer \
        -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
        -Wall -Wextra -Werror \
        -I"${ROOT}/include" \
        "${ROOT}/tests/fuzz/${tgt}.c" "${LIB_A}" -o "${OUT_DIR}/${tgt}"
done

# Prepare seed corpora
CORPUS_C11="${OUT_DIR}/corpus_c11"
CORPUS_SC="${OUT_DIR}/corpus_safec"
CORPUS_LNK="${OUT_DIR}/corpus_linkers"
rm -rf "${CORPUS_C11}" "${CORPUS_SC}" "${CORPUS_LNK}"
mkdir -p "${CORPUS_C11}" "${CORPUS_SC}" "${CORPUS_LNK}"

# Seed C11 corpus (prepend 1-byte config selector)
idx=0
for f in "${ROOT}"/tests/corpus/*.c; do
    [ -f "${f}" ] || continue
    python3 -c 'import sys; d=open(sys.argv[1],"rb").read()[:8000]; open(sys.argv[2],"wb").write(bytes([int(sys.argv[3])&0xff])+d)' \
        "${f}" "${CORPUS_C11}/seed_${idx}" "${idx}"
    idx=$((idx + 1))
done

# Seed Safe C corpus
idx=0
for f in "${ROOT}"/tests/safec/pass/*.c "${ROOT}"/tests/safec/fail/*.c "${ROOT}"/tests/safec/holes/*.c; do
    [ -f "${f}" ] || continue
    python3 -c 'import sys; d=open(sys.argv[1],"rb").read()[:8000]; open(sys.argv[2],"wb").write(bytes([int(sys.argv[3])&0xff])+d)' \
        "${f}" "${CORPUS_SC}/seed_${idx}" "${idx}"
    idx=$((idx + 1))
done

# Seed Linkers corpus with real Mach-O, ELF, COFF .o and .a files emitted by ZEUS
ZEUS_BIN="${ROOT}/build/debug/zeus"
if [ ! -x "${ZEUS_BIN}" ]; then
    MODE=debug bash "${ROOT}/scripts/build.sh"
fi
cat > "${OUT_DIR}/_seed.c" << 'EOF'
int helper(int x) { return x * 3 + 1; }
int g_arr[4] = { 1, 2, 3, 4 };
int main(void) { return helper(g_arr[1]); }
EOF
lidx=0
for ltarget in arm64-darwin x86_64-darwin arm64-linux x86_64-linux arm64-windows x86_64-windows; do
    "${ZEUS_BIN}" --target="${ltarget}" -c "${OUT_DIR}/_seed.c" -o "${OUT_DIR}/_seed_${ltarget}.o"
    ar rc "${OUT_DIR}/_seed_${ltarget}.a" "${OUT_DIR}/_seed_${ltarget}.o" 2>/dev/null
    python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); open(sys.argv[2],"wb").write(bytes([int(sys.argv[3])&0xff])+d)' \
        "${OUT_DIR}/_seed_${ltarget}.o" "${CORPUS_LNK}/seed_o_${lidx}" "${lidx}"
    python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); open(sys.argv[2],"wb").write(bytes([int(sys.argv[3])&0xff])+d)' \
        "${OUT_DIR}/_seed_${ltarget}.a" "${CORPUS_LNK}/seed_a_${lidx}" "${lidx}"
    lidx=$((lidx + 1))
done

# Run bounded coverage-guided fuzz passes under ASan + UBSan + LSan
# (suppress only libFuzzer's own detached StartRssThread on macOS; 100% of ZEUS leaks remain fatal)
printf 'leak:fuzzer::StartRssThread\n' > "${OUT_DIR}/lsan.supp"
export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1"
export LSAN_OPTIONS="suppressions=${OUT_DIR}/lsan.supp"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

for pair in "libfuzz_c11:${CORPUS_C11}:8192" "libfuzz_safec:${CORPUS_SC}:8192" "libfuzz_linkers:${CORPUS_LNK}:16384"; do
    name="${pair%%:*}"
    rest="${pair#*:}"
    cdir="${rest%%:*}"
    mlen="${rest#*:}"
    echo "=== [fuzz-libfuzzer] Running ${name} (${LIBFUZZ_SECS}s, max_len=${mlen}) ==="
    "${OUT_DIR}/${name}" "${cdir}" \
        -artifact_prefix="${OUT_DIR}/" \
        -max_total_time="${LIBFUZZ_SECS}" \
        -max_len="${mlen}" \
        -timeout=5 \
        -rss_limit_mb=2048 \
        -print_final_stats=1
done

echo "[fuzz-libfuzzer] ALL 3 COVERAGE-GUIDED LIBFUZZER TARGETS PASSED (0 crashes, 0 hangs, 0 ASan/UBSan/LSan hits)!"
