#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/build/security"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

# ---------------------------------------------------------------------------
# Part 1: ThreadSanitizer (0 data races in multi-threaded libzeus + W^X JIT)
# ---------------------------------------------------------------------------
echo "=== [test-security] Part 1: ThreadSanitizer (multi-threaded libzeus + Safe C JIT) ==="
MODE=tsan bash "${ROOT}/scripts/build.sh"
TSAN_LIB="${ROOT}/build/tsan/libzeus.a"

cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=thread \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/jit/test_jit_multi_mt.c" "${TSAN_LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_jit_multi_mt_tsan"

cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=thread \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/safec/jit/test_safec_jit.c" "${TSAN_LIB}" -lm -lpthread \
    -o "${OUT_DIR}/test_safec_jit_tsan"

TSAN_OPTIONS="halt_on_error=1:exitcode=66" "${OUT_DIR}/test_jit_multi_mt_tsan"
TSAN_OPTIONS="halt_on_error=1:exitcode=66" "${OUT_DIR}/test_safec_jit_tsan"
echo "[test-security] OK: ThreadSanitizer passed with 0 data races!"

# ---------------------------------------------------------------------------
# Part 2: Algorithmic Complexity / DoS Resilience (<2s wall time & RSS cap)
# ---------------------------------------------------------------------------
echo "=== [test-security] Part 2: Algorithmic Complexity / DoS Resilience (<2s wall time) ==="
ZEUS_REL="${ROOT}/build/release/zeus"
if [ ! -x "${ZEUS_REL}" ]; then
    MODE=release bash "${ROOT}/scripts/build.sh"
fi

python3 - "${ZEUS_REL}" "${OUT_DIR}" << 'PYEOF'
import os, subprocess, sys, time

zeus, out_dir = sys.argv[1], sys.argv[2]

def run_bounded(label, args, expect_ok, max_sec=2.0):
    t0 = time.monotonic()
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    dt = time.monotonic() - t0
    if expect_ok and p.returncode != 0:
        raise AssertionError(f"{label}: expected rc=0, got {p.returncode}:\n{p.stderr.decode('utf-8','replace')}")
    if (not expect_ok) and p.returncode == 0:
        raise AssertionError(f"{label}: expected clean rejection (rc!=0), got rc=0")
    if p.returncode < 0:
        raise AssertionError(f"{label}: crashed with signal {-p.returncode}")
    if dt > max_sec:
        raise AssertionError(f"{label}: exceeded {max_sec:.2f}s DoS cap ({dt:.3f}s)")
    print(f"[test-security] OK: {label} ({dt*1000:.1f} ms)")

# 2A. 4,000-case switch
sw_c = os.path.join(out_dir, "dos_switch_4000.c")
sw_bin = os.path.join(out_dir, "dos_switch_4000")
with open(sw_c, "w") as f:
    f.write("int pick(int x) {\n    switch (x) {\n")
    for i in range(4000):
        f.write(f"        case {i}: return {i * 3 + 7};\n")
    f.write("        default: return -1;\n    }\n}\n")
    f.write("int main(void) { return (pick(0)==7 && pick(3999)==12004 && pick(5000)==-1) ? 0 : 1; }\n")
run_bounded("4,000-case switch (-O2)", [zeus, "-O2", sw_c, "-o", sw_bin], True)
subprocess.run([sw_bin], check=True)

# 2B. 2,000-field struct
st_c = os.path.join(out_dir, "dos_struct_2000.c")
st_bin = os.path.join(out_dir, "dos_struct_2000")
with open(st_c, "w") as f:
    f.write("struct Big {\n")
    for i in range(2000):
        f.write(f"    int f{i};\n")
    f.write("};\n")
    f.write("int main(void) {\n    static struct Big b;\n    b.f0 = 11; b.f1000 = 22; b.f1999 = 33;\n")
    f.write("    return (b.f0 + b.f1000 + b.f1999 == 66 && sizeof(b) == 8000) ? 0 : 1;\n}\n")
run_bounded("2,000-field struct (-O2)", [zeus, "-O2", st_c, "-o", st_bin], True)
subprocess.run([st_bin], check=True)

# 2C. 500-deep if/else if chain
if_c = os.path.join(out_dir, "dos_ifelse_500.c")
if_bin = os.path.join(out_dir, "dos_ifelse_500")
with open(if_c, "w") as f:
    f.write("int ladder(int x) {\n")
    for i in range(500):
        kw = "if" if i == 0 else "else if"
        f.write(f"    {kw} (x == {i}) return {i + 10};\n")
    f.write("    else return -1;\n}\n")
    f.write("int main(void) { return (ladder(0)==10 && ladder(250)==260 && ladder(499)==509 && ladder(999)==-1) ? 0 : 1; }\n")
run_bounded("500-deep if/else-if chain (-O2)", [zeus, "-O2", if_c, "-o", if_bin], True)
subprocess.run([if_bin], check=True)

# 2D. Exponential macro expansion bomb
mb_c = os.path.join(out_dir, "dos_macro_bomb.c")
mb_o = os.path.join(out_dir, "dos_macro_bomb.o")
with open(mb_c, "w") as f:
    f.write("#define M0 1+\n")
    for i in range(1, 26):
        f.write(f"#define M{i} M{i-1} M{i-1}\n")
    f.write("int f(void) { return M25 0; }\n")
run_bounded("exponential macro expansion bomb (2^25)", [zeus, "-c", mb_c, "-o", mb_o], False)

# 2E. Huge .bss array (256 MiB) without object-file bloat
bss_c = os.path.join(out_dir, "dos_huge_bss.c")
bss_o = os.path.join(out_dir, "dos_huge_bss.o")
with open(bss_c, "w") as f:
    f.write("static char big[1ULL << 28];\n")
    f.write("int touch(unsigned idx) { big[idx] = 42; return big[idx]; }\n")
run_bounded("huge 256 MiB .bss array (-O2 -c)", [zeus, "-O2", "-c", bss_c, "-o", bss_o], True)
bss_sz = os.path.getsize(bss_o)
if bss_sz > 16384:
    raise AssertionError(f"huge .bss bloated .o file to {bss_sz} bytes (expected <= 16384)")
print(f"[test-security] OK: 256 MiB .bss emitted compact .o ({bss_sz} bytes, zero bloat!)")

# 2F. Overflow-checked huge .data / struct sizes cleanly rejected
ov_c = os.path.join(out_dir, "dos_huge_overflow.c")
ov_o = os.path.join(out_dir, "dos_huge_overflow.o")
with open(ov_c, "w") as f:
    f.write("struct HugeOverflow {\n")
    f.write("    char a[1ULL << 62];\n")
    f.write("    char b[1ULL << 62];\n")
    f.write("    char c[1ULL << 62];\n")
    f.write("    char d[1ULL << 62];\n")
    f.write("};\n")
    f.write("struct HugeOverflow g;\n")
run_bounded("overflow-checked huge struct size rejected", [zeus, "-c", ov_c, "-o", ov_o], False)

# 2G. Anonymous-struct DAG blowup & self-referential struct init regression
dag_c = os.path.join(out_dir, "dos_anon_dag.c")
dag_o = os.path.join(out_dir, "dos_anon_dag.o")
with open(dag_c, "w") as f:
    f.write("struct S0 { int x; };\n")
    for i in range(1, 40):
        f.write(f"struct S{i} {{ struct S{i-1}; struct S{i-1}; }};\n")
    f.write("struct Self { struct Self bad; };\nstruct Self g_s = { 1 };\n")
run_bounded("anonymous-struct DAG & self-ref init DoS regression", [zeus, "-c", dag_c, "-o", dag_o], False)
PYEOF

# ---------------------------------------------------------------------------
# Part 3: JIT W^X Hardware Proof, 64+ Veneers & 500-Iter ASan/LSan Leak Soak
# ---------------------------------------------------------------------------
echo "=== [test-security] Part 3: JIT W^X, 64+ ARM64 Veneers & 500-Iter ASan/LSan Soak ==="
SAN_LIB="${ROOT}/build/san/libzeus.a"
if [ ! -f "${SAN_LIB}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi

cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/jit/test_jit_security.c" "${SAN_LIB}" -lm \
    -o "${OUT_DIR}/test_jit_security_san"

ASAN_OPTS="abort_on_error=1:halt_on_error=1"
if [ "$(uname -s)" = "Linux" ]; then
    ASAN_OPTS="detect_leaks=1:${ASAN_OPTS}"
fi
ASAN_OPTIONS="${ASAN_OPTS}" \
UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
    "${OUT_DIR}/test_jit_security_san"

# Also run against release libzeus.a (no ASan quarantine) to prove exact 0-byte net heap growth
cc -std=c11 -O2 -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/jit/test_jit_security.c" "${ROOT}/build/release/libzeus.a" -lm \
    -o "${OUT_DIR}/test_jit_security_rel"
"${OUT_DIR}/test_jit_security_rel"

# ---------------------------------------------------------------------------
# Part 4: Reproducible / Deterministic Builds (distinct dirs & timestamps)
# ---------------------------------------------------------------------------
echo "=== [test-security] Part 4: Reproducible Builds (distinct working dirs & timestamps) ==="
DIR_A="${OUT_DIR}/repro_dir_alpha"
DIR_B="${OUT_DIR}/repro_dir_beta_longer_path"
mkdir -p "${DIR_A}" "${DIR_B}"

cat > "${DIR_A}/repro.c" << 'EOF'
#include <stdint.h>
#include <stdio.h>

typedef struct Item { uint32_t k; int64_t v; } Item;
static const Item k_tab[4] = { {1u, 10}, {2u, 20}, {3u, 30}, {4u, 40} };

static int64_t accum(int n) {
    int64_t s = 0;
    for (int i = 0; i < n; i++) { s += k_tab[i & 3].v * (int64_t)k_tab[i & 3].k; }
    return s;
}

int main(void) {
    printf("repro=%lld\n", (long long)accum(16));
    return 0;
}
EOF
cp "${DIR_A}/repro.c" "${DIR_B}/repro.c"
touch -t 202001010000 "${DIR_A}/repro.c"
touch -t 202606151234 "${DIR_B}/repro.c"

for flag_mode in "-O2" "-O2 -g"; do
    tag="$(echo "${flag_mode}" | tr ' -' '__')"
    (cd "${DIR_A}" && "${ZEUS_REL}" ${flag_mode} -c repro.c -o "out_${tag}.o")
    (cd "${DIR_A}" && "${ZEUS_REL}" ${flag_mode} "out_${tag}.o" -o "bin_${tag}")
    (cd "${DIR_B}" && "${ZEUS_REL}" ${flag_mode} -c repro.c -o "out_${tag}.o")
    (cd "${DIR_B}" && "${ZEUS_REL}" ${flag_mode} "out_${tag}.o" -o "bin_${tag}")

    if ! cmp -s "${DIR_A}/out_${tag}.o" "${DIR_B}/out_${tag}.o"; then
        echo "[test-security] FAIL: non-reproducible .o under '${flag_mode}' across distinct dirs/timestamps!" >&2
        exit 1
    fi
    if ! cmp -s "${DIR_A}/bin_${tag}" "${DIR_B}/bin_${tag}"; then
        echo "[test-security] FAIL: non-reproducible linked binary under '${flag_mode}' across distinct dirs/timestamps!" >&2
        exit 1
    fi
    echo "[test-security] OK: reproducible .o AND natively linked binary byte-for-byte identical (${flag_mode})"
done

echo "=== [test-security] Part 5: Adversarial .zbc / .zsnap Snapshot / .wit Fuzzer (10,000 iters, ASan+UBSan) ==="
SAN_LIB="${ROOT}/build/san/libzeus.a"
if [ ! -f "${SAN_LIB}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi
cc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror \
    -I"${ROOT}/include" -I"${ROOT}/src" \
    "${ROOT}/tests/fuzz/fuzz_zbc_snapshot.c" "${SAN_LIB}" -lm -o "${OUT_DIR}/fuzz_zbc_snapshot"
ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "${OUT_DIR}/fuzz_zbc_snapshot" 10000

echo "[test-security] ALL SECURITY, TSAN, DOS, W^X, FUZZ & REPRODUCIBLE-BUILD GATES PASSED!"
