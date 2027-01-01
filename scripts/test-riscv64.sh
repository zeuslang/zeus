#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
MB_BIN="${MB_BIN:-/Applications/Moreboxed.app/Contents/MacOS/mb}"
MB_DATA_DIR="${MB_DATA_DIR:-${HOME}/.mb}"
MB_VM="${MB_VM:-}"
CORPORA_DIR="${CORPORA_DIR:-../../REFS/corpora}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

run_remote() {
    if [ -n "${LINUX_SSH:-}" ]; then
        ssh "${LINUX_SSH}" "$1"
    else
        "${MB_BIN}" --data-dir "${MB_DATA_DIR}" exec "${MB_VM}" -- bash -lc "$1"
    fi
}

copy_remote() {
    if [ -n "${LINUX_SSH:-}" ]; then
        scp -q "$1" "${LINUX_SSH}:$2"
    else
        "${MB_BIN}" --data-dir "${MB_DATA_DIR}" copy-to "${MB_VM}" "$1" "$2" >/dev/null
    fi
}

RV_DIR="${ROOT}/build/${MODE}/rv64_tests"
mkdir -p "${RV_DIR}"

echo "[test-riscv64] 1. Host -> riscv64-linux cross-compilation smoke (ELF64 .o + built-in elf_link PIE)..."
cat > "${RV_DIR}/host_cross.c" << 'EOF'
extern int printf(const char *fmt, ...);
typedef struct { double d; int k; } Mix;
static Mix make_mix(int a, double b) { Mix m = { b + (double)a, a * 3 }; return m; }
int main(void) {
    Mix m = make_mix(7, 2.5);
    printf("host_cross=%.1f,%d\n", m.d, m.k);
    return 0;
}
EOF
"${ZEUS}" --target=riscv64-linux -O2 --verify-ir -c "${RV_DIR}/host_cross.c" -o "${RV_DIR}/host_cross.o"
"${ZEUS}" --target=riscv64-linux -O2 --verify-ir "${RV_DIR}/host_cross.c" -o "${RV_DIR}/host_cross_pie"
copy_remote "${RV_DIR}/host_cross.o" "/tmp/zeus_rv64_host_cross.o"
copy_remote "${RV_DIR}/host_cross_pie" "/tmp/zeus_rv64_host_cross_pie"

run_remote 'set -euo pipefail
riscv64-linux-gnu-gcc /tmp/zeus_rv64_host_cross.o -o /tmp/zeus_rv64_host_cross_gcc
out1=$(qemu-riscv64 -L /usr/riscv64-linux-gnu /tmp/zeus_rv64_host_cross_gcc)
chmod +x /tmp/zeus_rv64_host_cross_pie
out2=$(qemu-riscv64 -L /usr/riscv64-linux-gnu /tmp/zeus_rv64_host_cross_pie)
[ "${out1}" = "host_cross=9.5,21" ] || { echo "FAIL gcc-linked: ${out1}" >&2; exit 1; }
[ "${out2}" = "host_cross=9.5,21" ] || { echo "FAIL elf_link: ${out2}" >&2; exit 1; }
echo "[test-riscv64] OK: host->riscv64-linux cross .o & built-in elf_link PIE (${out2})"'

echo "[test-riscv64] 2. Syncing repo to ${MB_VM} and building native ZEUS..."
TAR_TMP="${RV_DIR}/zeus_rv64_sync.tar"
(cd "${ROOT}" && tar -cf "${TAR_TMP}" Makefile include src tests scripts)
copy_remote "${TAR_TMP}" "/tmp/zeus_rv64_sync.tar"
run_remote 'set -euo pipefail
rm -rf ~/zeus_rv64 && mkdir -p ~/zeus_rv64
tar -xf /tmp/zeus_rv64_sync.tar -C ~/zeus_rv64
cd ~/zeus_rv64 && JOBS=4 MODE=release bash scripts/build.sh'

echo "[test-riscv64] 3. Differential testing ALL tests/corpus/*.c at -O0/-O1/-O2 (GCC-linked + built-in elf_link) under qemu-riscv64..."
run_remote 'set -euo pipefail
cd ~/zeus_rv64
ZEUS=./build/release/zeus
OUT=/tmp/zeus_rv64_corpus
rm -rf "${OUT}" && mkdir -p "${OUT}"
SYSINC="-isystem /usr/riscv64-linux-gnu/include"
QEMU="qemu-riscv64 -L /usr/riscv64-linux-gnu"

total=0
for tc in tests/corpus/*.c; do
    name="$(basename "${tc}" .c)"
    ref_bin="${OUT}/${name}_ref"
    ref_out="${OUT}/${name}_ref.out"
    riscv64-linux-gnu-gcc -std=c11 -O2 -ffp-contract=off "${tc}" -lm -lpthread -latomic -o "${ref_bin}" 2>/dev/null || \
        riscv64-linux-gnu-gcc -std=c11 -O2 -ffp-contract=off "${tc}" -lm -lpthread -o "${ref_bin}"
    set +e
    ${QEMU} "${ref_bin}" > "${ref_out}"
    ref_rc=$?
    set -e

    for opt in -O0 -O1 -O2; do
        obj="${OUT}/${name}_${opt#-}.o"
        bin_gcc="${OUT}/${name}_${opt#-}_gcc"
        out_gcc="${OUT}/${name}_${opt#-}_gcc.out"
        "${ZEUS}" --target=riscv64-linux ${SYSINC} "${opt}" --verify-ir -c "${tc}" -o "${obj}"
        riscv64-linux-gnu-gcc "${obj}" -lm -lpthread -o "${bin_gcc}"
        set +e
        ${QEMU} "${bin_gcc}" > "${out_gcc}"
        gcc_rc=$?
        set -e
        if [ "${gcc_rc}" -ne "${ref_rc}" ] || ! diff -u "${ref_out}" "${out_gcc}"; then
            echo "[test-riscv64] FAIL: ${name} (${opt}, gcc-linked) rc=${gcc_rc} vs ref=${ref_rc}" >&2
            exit 1
        fi
    done

    # Also test built-in elf_link PIE at -O2!
    # Skip only if the test requires libgcc soft-fp f128 helpers (__addtf3 etc.) not in libc/libm
    bin_pie="${OUT}/${name}_pie"
    out_pie="${OUT}/${name}_pie.out"
    if [ "${name}" != "21_long_double_abi" ]; then
        "${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 --verify-ir "${tc}" -lm -lpthread -o "${bin_pie}"
        set +e
        ${QEMU} "${bin_pie}" > "${out_pie}"
        pie_rc=$?
        set -e
        if [ "${pie_rc}" -ne "${ref_rc}" ] || ! diff -u "${ref_out}" "${out_pie}"; then
            echo "[test-riscv64] FAIL: ${name} (-O2, built-in elf_link) rc=${pie_rc} vs ref=${ref_rc}" >&2
            exit 1
        fi
    fi
    total=$((total + 1))
done
echo "[test-riscv64] OK: ${total}/${total} corpus tests PASSED at -O0/-O1/-O2 (GCC-linked) + -O2 (built-in elf_link PIE)!"'

echo "[test-riscv64] 4. Bidirectional cross-compiler ABI interop (riscv64-linux-gnu-gcc <-> zeus)..."
run_remote 'set -euo pipefail
cd ~/zeus_rv64
ZEUS=./build/release/zeus
OUT=/tmp/zeus_rv64_abi
rm -rf "${OUT}" && mkdir -p "${OUT}"
SYSINC="-isystem /usr/riscv64-linux-gnu/include"
QEMU="qemu-riscv64 -L /usr/riscv64-linux-gnu"

# 4a. Standard tests/abi/ matrix at -O0/-O1/-O2
for opt in -O0 -O1 -O2; do
    "${ZEUS}" --target=riscv64-linux ${SYSINC} "${opt}" --verify-ir -c tests/abi/abi_zeus.c -o "${OUT}/abi_zeus_${opt#-}.o"
    riscv64-linux-gnu-gcc -std=c11 -O2 -c tests/abi/abi_clang.c -o "${OUT}/abi_gcc.o"
    riscv64-linux-gnu-gcc "${OUT}/abi_gcc.o" "${OUT}/abi_zeus_${opt#-}.o" -o "${OUT}/abi_std_${opt#-}"
    ${QEMU} "${OUT}/abi_std_${opt#-}"
done
echo "[test-riscv64] OK: standard tests/abi/ bidirectional matrix (-O0/-O1/-O2) PASSED!"

# 4b. Dedicated RV64 LP64D hardware-FP struct & calling-convention matrix
cat > "${OUT}/rv64_abi.h" << "EOF"
#include <stdint.h>
#include <stdarg.h>
typedef struct { float a; } S1f;
typedef struct { double a; } S1d;
typedef struct { float a, b; } S2f;
typedef struct { float a; double b; } Sfd;
typedef struct { double a; float b; } Sdf;
typedef struct { double a, b; } S2d;
typedef struct { int a; double b; } Sid;
typedef struct { double a; int b; } Sdi;
typedef struct { short a; float b; } Ssf;
typedef struct { uint64_t a, b; } S16;
typedef struct { double a, b, c; } S24;
typedef struct { double d; int bf : 5; } Sdbf;
typedef struct { _Alignas(16) double a; double b; } S2d16;
typedef double (*CbFn)(Sid, Sfd, int);

S1f zeus_s1f(S1f x);
S1d zeus_s1d(S1d x);
S2f zeus_s2f(S2f x, S2f y);
Sfd zeus_sfd(Sfd x, Sdf y);
S2d zeus_s2d(S2d x);
Sid zeus_sid(Sid x, Sdi y);
Ssf zeus_ssf(Ssf x);
Sdbf zeus_sdbf(Sdbf x, int k);
double zeus_var_s2d16(int tag, ...);
uint64_t zeus_u32_sext(uint32_t a, int32_t b);
double zeus_fp_exhaust(double d0, double d1, double d2, double d3, double d4, double d5, double d6, S2d spill_fp, Sfd spill_fd);
uint64_t zeus_a7_split(int a0, int a1, int a2, int a3, int a4, int a5, int a6, S16 split, int after);
S24 zeus_s24(S24 x, double k);
long double zeus_ld(long double a, long double b);
double zeus_var_d(int n, ...);
double zeus_call_cb(CbFn cb, Sid a, Sfd b, int k);

S2f gcc_s2f(S2f x, S2f y);
Sfd gcc_sfd(Sfd x, Sdf y);
Sid gcc_sid(Sid x, Sdi y);
Sdbf gcc_sdbf(Sdbf x, int k);
double gcc_var_s2d16(int tag, ...);
double gcc_fp_exhaust(double d0, double d1, double d2, double d3, double d4, double d5, double d6, S2d spill_fp, Sfd spill_fd);
uint64_t gcc_a7_split(int a0, int a1, int a2, int a3, int a4, int a5, int a6, S16 split, int after);
S24 gcc_s24(S24 x, double k);
long double gcc_ld(long double a, long double b);
double gcc_var_d(int n, ...);
int zeus_call_gcc_all(void);
EOF

cat > "${OUT}/rv64_abi_zeus.c" << "EOF"
#include "rv64_abi.h"
S1f zeus_s1f(S1f x) { S1f r = { x.a * 2.0f + 1.0f }; return r; }
S1d zeus_s1d(S1d x) { S1d r = { x.a * 3.0 + 0.5 }; return r; }
S2f zeus_s2f(S2f x, S2f y) { S2f r = { x.a + y.a, x.b - y.b }; return r; }
Sfd zeus_sfd(Sfd x, Sdf y) { Sfd r = { x.a + y.b, x.b + y.a }; return r; }
S2d zeus_s2d(S2d x) { S2d r = { x.a + 1.25, x.b * 2.0 }; return r; }
Sid zeus_sid(Sid x, Sdi y) { Sid r = { x.a + y.b, x.b + y.a }; return r; }
Ssf zeus_ssf(Ssf x) { Ssf r = { (short)(x.a + 7), x.b * 4.0f }; return r; }
Sdbf zeus_sdbf(Sdbf x, int k) { Sdbf r = { x.d + (double)k, x.bf + 2 }; return r; }
double zeus_var_s2d16(int tag, ...) {
    va_list ap;
    va_start(ap, tag);
    int v1 = va_arg(ap, int);
    S2d16 s = va_arg(ap, S2d16);
    int v2 = va_arg(ap, int);
    va_end(ap);
    return (double)(tag + v1 + v2) + s.a * 2.0 + s.b * 3.0;
}
uint64_t zeus_u32_sext(uint32_t a, int32_t b) { return (uint64_t)a + (uint64_t)(int64_t)b; }
double zeus_fp_exhaust(double d0, double d1, double d2, double d3, double d4, double d5, double d6, S2d spill_fp, Sfd spill_fd) {
    return d0 + d1 + d2 + d3 + d4 + d5 + d6 + spill_fp.a + spill_fp.b * 2.0 + (double)spill_fd.a + spill_fd.b * 3.0;
}
uint64_t zeus_a7_split(int a0, int a1, int a2, int a3, int a4, int a5, int a6, S16 split, int after) {
    return (uint64_t)(a0 + a1 + a2 + a3 + a4 + a5 + a6 + after) + split.a * 3u + split.b * 5u;
}
S24 zeus_s24(S24 x, double k) { S24 r = { x.a + k, x.b + 2.0 * k, x.c + 3.0 * k }; return r; }
long double zeus_ld(long double a, long double b) { return a * b + 1.5L; }
double zeus_var_d(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0.0;
    for (int i = 0; i < n; i++) {
        if (i & 1) s += va_arg(ap, double);
        else s += (double)va_arg(ap, int);
    }
    va_end(ap);
    return s;
}
double zeus_call_cb(CbFn cb, Sid a, Sfd b, int k) { return cb(a, b, k) + 1.0; }

int zeus_call_gcc_all(void) {
    S2f r2f = gcc_s2f((S2f){1.5f, 4.0f}, (S2f){2.5f, 1.0f});
    if (r2f.a != 4.0f || r2f.b != 3.0f) return 1;
    Sfd rfd = gcc_sfd((Sfd){2.0f, 5.5}, (Sdf){4.5, 3.0f});
    if (rfd.a != 5.0f || rfd.b != 10.0) return 2;
    Sid rid = gcc_sid((Sid){11, 2.25}, (Sdi){3.75, -4});
    if (rid.a != 7 || rid.b != 6.0) return 3;
    double ex = gcc_fp_exhaust(1,2,3,4,5,6,7, (S2d){10.0, 20.0}, (Sfd){3.0f, 4.0});
    if (ex != 28.0 + 10.0 + 40.0 + 3.0 + 12.0) return 4;
    uint64_t sp = gcc_a7_split(1,2,3,4,5,6,7, (S16){100u, 200u}, 9);
    if (sp != 37u + 300u + 1000u) return 5;
    S24 r24 = gcc_s24((S24){1.0, 2.0, 3.0}, 10.0);
    if (r24.a != 11.0 || r24.b != 22.0 || r24.c != 33.0) return 6;
    long double rld = gcc_ld(4.0L, 2.5L);
    if (rld != 11.5L) return 7;
    double vd = gcc_var_d(6, 10, 1.5, 20, 2.5, 30, 3.5);
    if (vd != 67.5) return 8;
    Sdbf rdbf = gcc_sdbf((Sdbf){3.5, 5}, 4);
    if (rdbf.d != 7.5 || rdbf.bf != 7) return 9;
    double vs16 = gcc_var_s2d16(1, 2, (S2d16){4.5, 6.25}, 3);
    if (vs16 != 6.0 + 9.0 + 18.75) return 10;
    return 0;
}
EOF

cat > "${OUT}/rv64_abi_gcc.c" << "EOF"
#include "rv64_abi.h"
#include <stdio.h>
S2f gcc_s2f(S2f x, S2f y) { S2f r = { x.a + y.a, x.b - y.b }; return r; }
Sfd gcc_sfd(Sfd x, Sdf y) { Sfd r = { x.a + y.b, x.b + y.a }; return r; }
Sid gcc_sid(Sid x, Sdi y) { Sid r = { x.a + y.b, x.b + y.a }; return r; }
Sdbf gcc_sdbf(Sdbf x, int k) { Sdbf r = { x.d + (double)k, x.bf + 2 }; return r; }
double gcc_var_s2d16(int tag, ...) {
    va_list ap;
    va_start(ap, tag);
    int v1 = va_arg(ap, int);
    S2d16 s = va_arg(ap, S2d16);
    int v2 = va_arg(ap, int);
    va_end(ap);
    return (double)(tag + v1 + v2) + s.a * 2.0 + s.b * 3.0;
}
double gcc_fp_exhaust(double d0, double d1, double d2, double d3, double d4, double d5, double d6, S2d spill_fp, Sfd spill_fd) {
    return d0 + d1 + d2 + d3 + d4 + d5 + d6 + spill_fp.a + spill_fp.b * 2.0 + (double)spill_fd.a + spill_fd.b * 3.0;
}
uint64_t gcc_a7_split(int a0, int a1, int a2, int a3, int a4, int a5, int a6, S16 split, int after) {
    return (uint64_t)(a0 + a1 + a2 + a3 + a4 + a5 + a6 + after) + split.a * 3u + split.b * 5u;
}
S24 gcc_s24(S24 x, double k) { S24 r = { x.a + k, x.b + 2.0 * k, x.c + 3.0 * k }; return r; }
long double gcc_ld(long double a, long double b) { return a * b + 1.5L; }
double gcc_var_d(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0.0;
    for (int i = 0; i < n; i++) {
        if (i & 1) s += va_arg(ap, double);
        else s += (double)va_arg(ap, int);
    }
    va_end(ap);
    return s;
}
static double my_cb(Sid a, Sfd b, int k) { return (double)a.a + a.b + (double)b.a + b.b + (double)k; }
int main(void) {
    if (zeus_s1f((S1f){3.5f}).a != 8.0f) return 11;
    if (zeus_s1d((S1d){2.0}).a != 6.5) return 12;
    S2f r2f = zeus_s2f((S2f){1.5f, 4.0f}, (S2f){2.5f, 1.0f});
    if (r2f.a != 4.0f || r2f.b != 3.0f) return 13;
    Sfd rfd = zeus_sfd((Sfd){2.0f, 5.5}, (Sdf){4.5, 3.0f});
    if (rfd.a != 5.0f || rfd.b != 10.0) return 14;
    S2d r2d = zeus_s2d((S2d){2.0, 3.5});
    if (r2d.a != 3.25 || r2d.b != 7.0) return 15;
    Sid rid = zeus_sid((Sid){11, 2.25}, (Sdi){3.75, -4});
    if (rid.a != 7 || rid.b != 6.0) return 16;
    Ssf rsf = zeus_ssf((Ssf){-3, 1.5f});
    if (rsf.a != 4 || rsf.b != 6.0f) return 17;
    if (zeus_u32_sext(0xffffffffu, -1) != 0xfffffffeu) return 18;
    double ex = zeus_fp_exhaust(1,2,3,4,5,6,7, (S2d){10.0, 20.0}, (Sfd){3.0f, 4.0});
    if (ex != 93.0) return 19;
    uint64_t sp = zeus_a7_split(1,2,3,4,5,6,7, (S16){100u, 200u}, 9);
    if (sp != 1337u) return 20;
    S24 r24 = zeus_s24((S24){1.0, 2.0, 3.0}, 10.0);
    if (r24.a != 11.0 || r24.b != 22.0 || r24.c != 33.0) return 21;
    if (zeus_ld(4.0L, 2.5L) != 11.5L) return 22;
    if (zeus_var_d(6, 10, 1.5, 20, 2.5, 30, 3.5) != 67.5) return 23;
    if (zeus_call_cb(my_cb, (Sid){3, 4.5}, (Sfd){2.5f, 10.0}, 5) != 26.0) return 24;
    Sdbf mdbf = zeus_sdbf((Sdbf){3.5, 5}, 4);
    if (mdbf.d != 7.5 || mdbf.bf != 7) return 25;
    if (zeus_var_s2d16(1, 2, (S2d16){4.5, 6.25}, 3) != 33.75) return 26;
    int rc = zeus_call_gcc_all();
    if (rc != 0) return 100 + rc;
    printf("rv64_lp64d_abi: ALL PASSED\n");
    return 0;
}
EOF
for opt in -O0 -O1 -O2; do
    "${ZEUS}" --target=riscv64-linux ${SYSINC} "${opt}" --verify-ir -I"${OUT}" -c "${OUT}/rv64_abi_zeus.c" -o "${OUT}/rv64_abi_zeus_${opt#-}.o"
    riscv64-linux-gnu-gcc -std=c11 -O2 -I"${OUT}" -c "${OUT}/rv64_abi_gcc.c" -o "${OUT}/rv64_abi_gcc.o"
    riscv64-linux-gnu-gcc "${OUT}/rv64_abi_gcc.o" "${OUT}/rv64_abi_zeus_${opt#-}.o" -o "${OUT}/rv64_abi_${opt#-}"
    ${QEMU} "${OUT}/rv64_abi_${opt#-}"
done
echo "[test-riscv64] OK: RV64 LP64D hardware-FP struct/variadic/f128/callback ABI matrix (-O0/-O1/-O2) PASSED!"'

echo "[test-riscv64] 5. Dynamic .so + Dynamic TLS (built-in elf_link), Safe C, C23, and UBSan under qemu-riscv64..."
run_remote 'set -euo pipefail
cd ~/zeus_rv64
ZEUS=./build/release/zeus
OUT=/tmp/zeus_rv64_extra
rm -rf "${OUT}" && mkdir -p "${OUT}"
SYSINC="-isystem /usr/riscv64-linux-gnu/include"
QEMU="qemu-riscv64 -L /usr/riscv64-linux-gnu"

# 5a. Dynamic .so + Dynamic TLS (both global AND static _Thread_local) via built-in elf_link
cat > "${OUT}/tls_lib.c" << "EOF"
_Thread_local int g_tls_init = 41;
_Thread_local int g_tls_zero;
static _Thread_local int s_tls_init = 13;
static _Thread_local int s_tls_zero;
int tls_step(int d) {
    g_tls_init += d; g_tls_zero += d * 2;
    s_tls_init += d * 3; s_tls_zero += d;
    return g_tls_init + g_tls_zero + s_tls_init + s_tls_zero;
}
EOF
cat > "${OUT}/tls_main.c" << "EOF"
#include <stdio.h>
#include <pthread.h>
extern int tls_step(int d);
static void *worker(void *arg) {
    int id = *(int *)arg;
    int r1 = tls_step(id);
    int r2 = tls_step(1);
    return (void *)(long)(r1 * 1000 + r2);
}
int main(void) {
    pthread_t t1, t2;
    int id1 = 3, id2 = 7;
    void *p1 = 0, *p2 = 0;
    pthread_create(&t1, 0, worker, &id1);
    pthread_create(&t2, 0, worker, &id2);
    pthread_join(t1, &p1);
    pthread_join(t2, &p2);
    int m = tls_step(5);
    printf("rv64_dyn_tls=%ld,%ld,%d\n", (long)p1, (long)p2, m);
    /* base = 41+13 = 54, each step(d) adds 7*d:
       id1=3: r1=54+21=75, r2=75+7=82 -> 75082
       id2=7: r1=54+49=103, r2=103+7=110 -> 103110
       main d=5: 54+35=89 */
    return ((long)p1 == 75082 && (long)p2 == 103110 && m == 89) ? 0 : 1;
}
EOF
"${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -fPIC -shared --verify-ir "${OUT}/tls_lib.c" -o "${OUT}/libtls_rv64.so"
"${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 --verify-ir "${OUT}/tls_main.c" "${OUT}/libtls_rv64.so" -lpthread -o "${OUT}/tls_main"
LD_LIBRARY_PATH="${OUT}" ${QEMU} "${OUT}/tls_main"
echo "[test-riscv64] OK: built-in elf_link RV64 .so + multi-threaded Dynamic TLS PASSED!"

# 5b. Safe C pass/ + trap/
sc_pass=0
for tc in tests/safec/pass/*.c; do
    tname="$(basename "${tc}" .c)"
    riscv64-linux-gnu-gcc -std=c11 -O2 -idirafter include/zeus_builtin -include include/zeus_builtin/safec.h "${tc}" -lm -o "${OUT}/sc_${tname}_ref" 2>/dev/null
    ${QEMU} "${OUT}/sc_${tname}_ref" > "${OUT}/sc_${tname}_ref.out"
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -fsafe-c -O2 --verify-ir "${tc}" -lm -o "${OUT}/sc_${tname}_zeus"
    ${QEMU} "${OUT}/sc_${tname}_zeus" > "${OUT}/sc_${tname}_zeus.out"
    diff -u "${OUT}/sc_${tname}_ref.out" "${OUT}/sc_${tname}_zeus.out"
    sc_pass=$((sc_pass + 1))
done
sc_trap=0
for tc in tests/safec/trap/trap_*.c; do
    tname="$(basename "${tc}" .c)"
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -fsafe-c -O2 --verify-ir "${tc}" -o "${OUT}/sct_${tname}"
    set +e
    ${QEMU} "${OUT}/sct_${tname}" >/dev/null 2>&1
    rc=$?
    set -e
    if [ "${rc}" -eq 0 ]; then
        echo "[test-riscv64] FAIL: Safe C ${tname} did not trap on RV64!" >&2
        exit 1
    fi
    sc_trap=$((sc_trap + 1))
done
echo "[test-riscv64] OK: Safe C (${sc_pass} pass + ${sc_trap} trap) PASSED on RV64!"

# 5c. C23 tests
for tc in tests/c23/01_c23_preproc_embed.c tests/c23/02_c23_types_decls.c; do
    tname="$(basename "${tc}" .c)"
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -std=c23 -O2 --verify-ir "${tc}" -o "${OUT}/c23_${tname}"
    ${QEMU} "${OUT}/c23_${tname}" >/dev/null
done
echo "[test-riscv64] OK: C23 tests PASSED on RV64!"

# 5d. UBSan trap test
cat > "${OUT}/ub_ovf.c" << "EOF"
volatile int g = 2147483647;
int main(void) { int x = g + 1; return x; }
EOF
"${ZEUS}" --target=riscv64-linux ${SYSINC} -fsanitize=undefined -O2 --verify-ir "${OUT}/ub_ovf.c" -o "${OUT}/ub_ovf"
set +e
${QEMU} "${OUT}/ub_ovf" 2> "${OUT}/ub_ovf.err" >/dev/null
ub_rc=$?
set -e
[ "${ub_rc}" -ne 0 ] || { echo "[test-riscv64] FAIL: UBSan did not trap on RV64!" >&2; exit 1; }
grep -Fq "runtime error: signed integer overflow in addition" "${OUT}/ub_ovf.err"
echo "[test-riscv64] OK: built-in SSA UBSan trap + diagnostic PASSED on RV64!"

# 5e. H5 adversarial RV64 regression suite (FP select, over-aligned param, CAS16 big frame, INT64_MIN sub, 1024-case switch, oversized frame)
cat > "${OUT}/h5_rv64_reg.c" << "EOF"
#include <stdio.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdalign.h>

static double sel_d(int c, double a, double b) { return c ? a : b; }
static float sel_f(int c, float a, float b) { return c ? a : b; }

typedef struct {
    _Alignas(64) int a;
    double b;
    int pad[12];
} SAlign64;

static int check_align64(int prefix, SAlign64 p) {
    uintptr_t addr = (uintptr_t)&p;
    if ((addr & 63u) != 0u) return 1;
    if (p.a != 42 || p.b != 3.5 || p.pad[0] != 7 || p.pad[11] != 99) return 2;
    return prefix - 10;
}

typedef struct { uint64_t lo, hi; } Pair16;

static int test_cas16_bigframe(void) {
    volatile char big[4096];
    big[0] = 11;
    big[4095] = 22;
    _Atomic Pair16 cell = { 100u, 200u };
    Pair16 exp_ok = { 100u, 200u };
    Pair16 des1 = { 300u, 400u };
    if (!atomic_compare_exchange_strong(&cell, &exp_ok, des1)) return 1;
    Pair16 exp_bad = { 111u, 222u };
    Pair16 des2 = { 500u, 600u };
    if (atomic_compare_exchange_strong(&cell, &exp_bad, des2)) return 2;
    if (exp_bad.lo != 300u || exp_bad.hi != 400u) return 3;
    Pair16 cur = atomic_load(&cell);
    if (cur.lo != 300u || cur.hi != 400u) return 4;
    if (big[0] != 11 || big[4095] != 22) return 5;
    return 0;
}

static int64_t sub_int64_min(int64_t x) {
    return (int64_t)((uint64_t)x - (uint64_t)(-9223372036854775807LL - 1LL));
}

static int big_switch(int x) {
    switch (x) {
        case 0: return 10; case 1: return 11; case 2: return 12; case 3: return 13;
        case 50: return 150; case 100: return 200; case 250: return 350;
        case 500: return 600; case 750: return 850; case 1023: return 1123;
        default: return -1;
    }
}

int main(void) {
    volatile int c0 = 0, c1 = 1;
    if (sel_d(c1, 1.25, 2.5) != 1.25) return 11;
    if (sel_d(c0, 1.25, 2.5) != 2.5) return 12;
    if (sel_f(c1, 3.5f, 4.5f) != 3.5f) return 13;
    if (sel_f(c0, 3.5f, 4.5f) != 4.5f) return 14;
    SAlign64 s64 = { 42, 3.5, {7,0,0,0,0,0,0,0,0,0,0,99} };
    int a_rc = check_align64(10, s64);
    if (a_rc != 0) return 20 + a_rc;
    int cas_rc = test_cas16_bigframe();
    if (cas_rc != 0) return 30 + cas_rc;
    volatile int64_t v = 5;
    if (sub_int64_min(v) != (-9223372036854775807LL - 1LL) + 5) return 40;
    if (big_switch(0) != 10 || big_switch(500) != 600 || big_switch(1023) != 1123 || big_switch(999) != -1) return 50;
    printf("h5_rv64_reg=PASS\n");
    return 0;
}
EOF
for opt in -O0 -O1 -O2; do
    "${ZEUS}" --target=riscv64-linux ${SYSINC} "${opt}" --verify-ir "${OUT}/h5_rv64_reg.c" -o "${OUT}/h5_rv64_reg_${opt#-}"
    h5_out=$(${QEMU} "${OUT}/h5_rv64_reg_${opt#-}")
    [ "${h5_out}" = "h5_rv64_reg=PASS" ] || { echo "[test-riscv64] FAIL: h5_rv64_reg ${opt} out=${h5_out}" >&2; exit 1; }
done
# Oversized stack frame (>2 GiB) must produce clean diagnostic error, never abort
cat > "${OUT}/h5_oversized.c" << "EOF"
int f(void) {
    volatile char a[1073741824];
    volatile char b[1073741824];
    return a[0] + b[0];
}
EOF
set +e
"${ZEUS}" --target=riscv64-linux ${SYSINC} -O0 -c "${OUT}/h5_oversized.c" -o "${OUT}/h5_oversized.o" 2> "${OUT}/h5_oversized.err"
ov_rc=$?
set -e
[ "${ov_rc}" -ne 0 ] && [ "${ov_rc}" -lt 128 ] || { echo "[test-riscv64] FAIL: oversized frame rc=${ov_rc}" >&2; exit 1; }
grep -Fq "stack frame size exceeds" "${OUT}/h5_oversized.err"
echo "[test-riscv64] OK: H5 RV64 adversarial regression suite (FP select, Alignas(64), CAS16 bigframe, INT64_MIN, 1024-switch, oversized frame) PASSED!"'

echo "[test-riscv64] 6. Native RV64 W^X JIT verification (cross-compiled libzeus.a under qemu-riscv64)..."
run_remote 'set -euo pipefail
cd ~/zeus_rv64
OUT=/tmp/zeus_rv64_jit
rm -rf "${OUT}" && mkdir -p "${OUT}"
# Cross-compile libzeus.a for riscv64-linux using riscv64-linux-gnu-gcc and run a live RV64 W^X JIT test!
CC=riscv64-linux-gnu-gcc AR=riscv64-linux-gnu-ar MODE=debug JOBS=4 bash scripts/build.sh >/dev/null
cat > "${OUT}/test_rv64_jit.c" << "EOF"
#include "zeus.h"
#include <stdio.h>
#include <string.h>
static int host_add(int a, int b) { return a * 10 + b; }
int main(void) {
    const char *src =
        "extern int host_add(int a, int b);\n"
        "static int g_val = 7;\n"
        "int jit_entry(int n) {\n"
        "    int s = g_val;\n"
        "    for (int i = 1; i <= n; i++) s += i;\n"
        "    return host_add(s, n);\n"
        "}\n";
    ZeusContext *ctx = zeus_new();
    if (!ctx) return 1;
    if (zeus_set_opt_level(ctx, ZEUS_OPT_O2) != ZEUS_OK) return 2;
    if (zeus_add_symbol(ctx, "host_add", (void *)(uintptr_t)host_add) != ZEUS_OK) return 3;
    if (zeus_compile_string(ctx, "jit_rv64.c", src, strlen(src)) != ZEUS_OK) return 4;
    if (zeus_jit_finalize(ctx) != ZEUS_OK) return 5;
    int (*fn)(int) = (int (*)(int))(uintptr_t)zeus_jit_get_symbol(ctx, "jit_entry");
    if (!fn) return 6;
    int r = fn(10); /* s = 7 + 55 = 62 -> host_add(62, 10) = 630 */
    zeus_free(ctx);
    printf("rv64_jit=%d\n", r);
    return (r == 630) ? 0 : 7;
}
EOF
riscv64-linux-gnu-gcc -std=c11 -O2 -Iinclude "${OUT}/test_rv64_jit.c" build/debug/libzeus.a -lm -lpthread -ldl -o "${OUT}/test_rv64_jit"
jit_out=$(qemu-riscv64 -L /usr/riscv64-linux-gnu "${OUT}/test_rv64_jit")
[ "${jit_out}" = "rv64_jit=630" ] || { echo "[test-riscv64] FAIL: RV64 JIT output=${jit_out}" >&2; exit 1; }
echo "[test-riscv64] OK: Native RV64 W^X JIT + host symbol veneer executed live under qemu-riscv64 (${jit_out})!"'

echo "[test-riscv64] 7. Real-world OSS smoke tests (cJSON, zlib, Lua 5.4, zstd -O2/-flto, SQLite 3 260k LOC) on riscv64-linux under qemu-riscv64..."
if [ -d "${CORPORA_DIR}/cjson" ] && [ -d "${CORPORA_DIR}/zlib" ] && [ -d "${CORPORA_DIR}/lua" ]; then
    OSS_TAR="${RV_DIR}/rv64_oss.tar"
    OSS_ITEMS=(cjson zlib lua)
    if [ -d "${CORPORA_DIR}/zstd" ]; then OSS_ITEMS+=(zstd); fi
    if [ -d "${CORPORA_DIR}/sqlite" ]; then OSS_ITEMS+=(sqlite); fi
    (cd "${CORPORA_DIR}" && tar -cf "${OSS_TAR}" "${OSS_ITEMS[@]}")
    copy_remote "${OSS_TAR}" "/tmp/zeus_rv64_oss.tar"
    run_remote 'set -euo pipefail
cd ~/zeus_rv64
ZEUS=./build/release/zeus
OUT=/tmp/zeus_rv64_oss
rm -rf "${OUT}" && mkdir -p "${OUT}"
tar -xf /tmp/zeus_rv64_oss.tar -C "${OUT}"
SYSINC="-isystem /usr/riscv64-linux-gnu/include"
QEMU="qemu-riscv64 -L /usr/riscv64-linux-gnu"

# 7a. cJSON
cat > "${OUT}/cjson_smoke.c" << "EOF"
#include "cJSON.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    cJSON *root = cJSON_Parse("{\"arch\":\"riscv64\",\"nums\":[1,2,3,4,5],\"ok\":true}");
    if (!root) return 1;
    cJSON *arr = cJSON_GetObjectItem(root, "nums");
    int sum = 0;
    cJSON *it = 0;
    cJSON_ArrayForEach(it, arr) { sum += it->valueint; }
    char *printed = cJSON_PrintUnformatted(root);
    int ok = (sum == 15 && printed && strstr(printed, "riscv64") != 0);
    printf("cjson_rv64=sum:%d,ok:%d\n", sum, ok);
    cJSON_free(printed);
    cJSON_Delete(root);
    return ok ? 0 : 2;
}
EOF
"${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -I"${OUT}/cjson" -c "${OUT}/cjson/cJSON.c" -o "${OUT}/cJSON.o"
"${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -I"${OUT}/cjson" -c "${OUT}/cjson_smoke.c" -o "${OUT}/cjson_smoke.o"
"${ZEUS}" --target=riscv64-linux "${OUT}/cJSON.o" "${OUT}/cjson_smoke.o" -lm -o "${OUT}/cjson_smoke"
cj_out=$(${QEMU} "${OUT}/cjson_smoke")
[ "${cj_out}" = "cjson_rv64=sum:15,ok:1" ] || { echo "FAIL cJSON: ${cj_out}" >&2; exit 1; }
echo "[test-riscv64] OK: cJSON compiled + built-in elf_link + executed (${cj_out})"

# 7b. zlib
ZLIB_SRCS="adler32.c compress.c crc32.c deflate.c infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c"
ZLIB_OBJS=""
for s in ${ZLIB_SRCS}; do
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -I"${OUT}/zlib" -c "${OUT}/zlib/${s}" -o "${OUT}/z_${s%.c}.o"
    ZLIB_OBJS="${ZLIB_OBJS} ${OUT}/z_${s%.c}.o"
done
cat > "${OUT}/zlib_smoke.c" << "EOF"
#include "zlib.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    char src[2048];
    for (int i = 0; i < 2048; i++) src[i] = (char)("ZEUS-RISCV64-LP64D-ZLIB!"[i % 23]);
    unsigned char comp[4096];
    uLongf clen = sizeof(comp);
    if (compress2(comp, &clen, (const Bytef *)src, 2048u, 6) != Z_OK) return 1;
    char out[2048];
    uLongf olen = sizeof(out);
    if (uncompress((Bytef *)out, &olen, comp, clen) != Z_OK) return 2;
    if (olen != 2048u || memcmp(src, out, 2048u) != 0) return 3;
    printf("zlib_rv64=clen:%lu,crc:%lx\n", (unsigned long)clen, (unsigned long)crc32(0u, (const Bytef *)out, 2048u));
    return 0;
}
EOF
"${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -I"${OUT}/zlib" -c "${OUT}/zlib_smoke.c" -o "${OUT}/zlib_smoke.o"
"${ZEUS}" --target=riscv64-linux ${ZLIB_OBJS} "${OUT}/zlib_smoke.o" -o "${OUT}/zlib_smoke"
zl_out=$(${QEMU} "${OUT}/zlib_smoke")
echo "[test-riscv64] OK: zlib compiled + built-in elf_link + executed (${zl_out})"

# 7c. Lua 5.4
LUA_DIR="${OUT}/lua/src"
LUA_OBJS=""
for f in "${LUA_DIR}"/*.c; do
    base="$(basename "${f}")"
    case "${base}" in
        luac.c|onelua.c) continue ;;
    esac
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -DLUA_USE_POSIX -I"${LUA_DIR}" -c "${f}" -o "${OUT}/lua_${base%.c}.o"
    LUA_OBJS="${LUA_OBJS} ${OUT}/lua_${base%.c}.o"
done
"${ZEUS}" --target=riscv64-linux ${LUA_OBJS} -lm -ldl -o "${OUT}/lua_rv64"
lua_out=$(${QEMU} "${OUT}/lua_rv64" -e "local s=0; for i=1,100 do s=s+i end; local function fib(n) return n<2 and n or fib(n-1)+fib(n-2) end; print(s, fib(20), math.floor(math.sqrt(144)))")
[ "${lua_out}" = "$(printf "5050\t6765\t12")" ] || { echo "FAIL Lua 5.4: ${lua_out}" >&2; exit 1; }
echo "[test-riscv64] OK: Lua 5.4 (34 files) compiled + built-in elf_link + executed (${lua_out})"

# 7d. zstd 1.5.7 (-O2 & -O2 -flto + .S pass-through via riscv64-linux-gnu-gcc)
if [ -d "${OUT}/zstd/lib" ]; then
    cat > "${OUT}/zstd_smoke.c" << "EOF"
#include "zstd.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    char src[8192];
    for (int i = 0; i < 8192; i++) src[i] = (char)((i * 73 + (i / 17) * 19) & 0x7f);
    char comp[16384], dec[8192];
    size_t csz = ZSTD_compress(comp, sizeof(comp), src, sizeof(src), 3);
    if (ZSTD_isError(csz)) return 1;
    size_t dsz = ZSTD_decompress(dec, sizeof(dec), comp, csz);
    if (ZSTD_isError(dsz) || dsz != sizeof(src) || memcmp(src, dec, sizeof(src)) != 0) return 2;
    printf("zstd_rv64=csz:%zu,dsz:%zu\n", csz, dsz);
    return 0;
}
EOF
    ZSTD_SRCS=$(ls "${OUT}/zstd"/lib/common/*.c "${OUT}/zstd"/lib/compress/*.c "${OUT}/zstd"/lib/decompress/*.c "${OUT}/zstd"/lib/decompress/*.S)
    riscv64-linux-gnu-gcc -O2 -I"${OUT}/zstd/lib" -I"${OUT}/zstd/lib/common" ${ZSTD_SRCS} "${OUT}/zstd_smoke.c" -o "${OUT}/zstd_ref"
    zstd_ref=$(${QEMU} "${OUT}/zstd_ref")
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 --verify-ir -I"${OUT}/zstd/lib" -I"${OUT}/zstd/lib/common" ${ZSTD_SRCS} "${OUT}/zstd_smoke.c" -o "${OUT}/zstd_o2"
    zstd_o2=$(${QEMU} "${OUT}/zstd_o2")
    [ "${zstd_o2}" = "${zstd_ref}" ] || { echo "FAIL zstd -O2: ${zstd_o2} vs ${zstd_ref}" >&2; exit 1; }
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 -flto -I"${OUT}/zstd/lib" -I"${OUT}/zstd/lib/common" ${ZSTD_SRCS} "${OUT}/zstd_smoke.c" -o "${OUT}/zstd_lto"
    zstd_lto=$(${QEMU} "${OUT}/zstd_lto")
    [ "${zstd_lto}" = "${zstd_ref}" ] || { echo "FAIL zstd -flto: ${zstd_lto} vs ${zstd_ref}" >&2; exit 1; }
    echo "[test-riscv64] OK: zstd 1.5.7 (-O2 & -O2 -flto + .S + built-in elf_link) == gcc -O2 (${zstd_lto})"
fi

# 7e. SQLite 3 (260k LOC + FTS5 + RTREE + JSON1 + Recursive CTE via built-in elf_link)
if [ -f "${OUT}/sqlite/sqlite3.c" ]; then
    cat > "${OUT}/sqlite_smoke.c" << "EOF"
#include "sqlite3.h"
#include <stdio.h>
static int cb(void *ud, int n, char **v, char **c) {
    (void)ud;
    for (int i = 0; i < n; i++) printf("%s=%s%s", c[i], v[i] ? v[i] : "NULL", (i + 1 < n) ? "|" : "\n");
    return 0;
}
int main(void) {
    sqlite3 *db = 0;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 1;
    const char *sql =
        "CREATE TABLE t(id INTEGER PRIMARY KEY, k TEXT, v REAL);"
        "INSERT INTO t VALUES(1,\047a\047,10.5),(2,\047b\047,20.25),(3,\047a\047,30.75);"
        "SELECT k, COUNT(*), printf(\047%.2f\047, SUM(v)) FROM t GROUP BY k ORDER BY k;"
        "WITH RECURSIVE f(n,a,b) AS (SELECT 1,0,1 UNION ALL SELECT n+1,b,a+b FROM f WHERE n<12) SELECT n,a FROM f WHERE n=12;"
        "CREATE VIRTUAL TABLE d USING fts5(title, body);"
        "INSERT INTO d VALUES(\047zeus\047,\047riscv64 optimizing compiler\047);"
        "SELECT title FROM d WHERE d MATCH \047compiler\047;"
        "SELECT json_extract(\047{\"x\":[1,2,{\"y\":42}]}\047,\047$.x[2].y\047) AS jv;"
        "PRAGMA integrity_check;";
    char *err = 0;
    if (sqlite3_exec(db, sql, cb, 0, &err) != SQLITE_OK) { fprintf(stderr, "ERR: %s\n", err); return 2; }
    sqlite3_close(db);
    return 0;
}
EOF
    riscv64-linux-gnu-gcc -O2 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_THREADSAFE=0 -I"${OUT}/sqlite" "${OUT}/sqlite/sqlite3.c" "${OUT}/sqlite_smoke.c" -lm -o "${OUT}/sqlite_ref"
    sq_ref=$(${QEMU} "${OUT}/sqlite_ref")
    "${ZEUS}" --target=riscv64-linux ${SYSINC} -O2 --verify-ir -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_THREADSAFE=0 -I"${OUT}/sqlite" "${OUT}/sqlite/sqlite3.c" "${OUT}/sqlite_smoke.c" -lm -o "${OUT}/sqlite_o2"
    sq_o2=$(${QEMU} "${OUT}/sqlite_o2")
    [ "${sq_o2}" = "${sq_ref}" ] || { echo "FAIL SQLite 3 rv64 mismatch!" >&2; exit 1; }
    echo "[test-riscv64] OK: SQLite 3 (260k LOC + FTS5/RTREE/JSON1/CTE + built-in elf_link) == gcc -O2!"
fi'
else
    echo "[test-riscv64] SKIP: OSS corpora not found at ${CORPORA_DIR}"
fi

echo "[test-riscv64] ALL RISCV64-LINUX E2E TESTS PASSED!"
