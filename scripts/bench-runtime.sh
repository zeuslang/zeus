#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/build/bench_runtime"
mkdir -p "${OUT_DIR}"

echo "[bench-runtime] Building release ZEUS libraries & tools..."
JOBS="${JOBS:-8}" MODE=release bash "${ROOT}/scripts/build.sh"

ZEUS="${ROOT}/build/release/zeus"
LIB_FULL="${ROOT}/build/release/libzeus.a"
LIB_INTERP="${ROOT}/build/release/libzeus_interp.a"
LIB_VM="${ROOT}/build/release/libzeus_vm.a"

# 1. Build C benchmark harness for ZEUS (libzeus JIT, libzeus_interp source, libzeus_vm .zbc)
cat > "${OUT_DIR}/bench_zeus_rt.c" << 'EOF'
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static double now_us(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static long peak_rss_kib(void) {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
#if defined(__APPLE__)
    return ru.ru_maxrss / 1024L;
#else
    return ru.ru_maxrss;
#endif
}

static ZeusStatus host_noop(ZeusContext *c, void *u, const ZeusVal *a, size_t n, ZeusVal *o) {
    (void)c; (void)u;
    *o = zeus_val_i64(n > 0u ? a[0].i64 + 1 : 1);
    return ZEUS_OK;
}

static ZeusStatus host_yield_fn(ZeusContext *c, void *u, const ZeusVal *a, size_t n, ZeusVal *o) {
    (void)u; (void)o;
    ZeusVal v = (n > 0u) ? a[0] : zeus_val_i64(0);
    return zeus_interp_yield(c, &v);
}

static int64_t jit_host_noop(int64_t x) { return x + 1; }

static const char k_compute_src[] =
    "#include <stdint.h>\n"
    "int64_t fib_iter(int64_t n) {\n"
    "    int64_t a = 0, b = 1;\n"
    "    for (int64_t i = 0; i < n; i++) { int64_t t = a + b; a = b; b = t; }\n"
    "    return a;\n"
    "}\n"
    "uint64_t hash_loop(int64_t n) {\n"
    "    uint64_t h = 0xcbf29ce484222325ULL;\n"
    "    for (int64_t i = 0; i < n; i++) {\n"
    "        h ^= (uint64_t)i;\n"
    "        h *= 0x100000001b3ULL;\n"
    "    }\n"
    "    return h;\n"
    "}\n"
    "extern int64_t host_noop(int64_t x);\n"
    "int64_t ffi_loop(int64_t n) {\n"
    "    int64_t s = 0;\n"
    "    for (int64_t i = 0; i < n; i++) s = host_noop(s);\n"
    "    return s;\n"
    "}\n";

static const char k_coro_src[] =
    "#include <stdint.h>\n"
    "extern int64_t host_yield(int64_t x);\n"
    "int64_t coro_ping(int64_t n) {\n"
    "    int64_t s = 0;\n"
    "    for (int64_t i = 0; i < n; i++) s += host_yield(i);\n"
    "    return s;\n"
    "}\n";

int main(int argc, char **argv) {
    const char *mode = (argc >= 2) ? argv[1] : "interp";

    /* Precompile .zbc for vm mode */
    uint8_t *bc = NULL;
    size_t bc_len = 0u;
    if (strcmp(mode, "zbc") == 0) {
        ZeusContext *c0 = zeus_new();
        zeus_set_opt_level(c0, ZEUS_OPT_O2);
        zeus_add_string(c0, "k.c", k_compute_src, sizeof(k_compute_src) - 1u);
        zeus_interp_finalize(c0);
        zeus_interp_save_bytecode(c0, &bc, &bc_len);
        zeus_free(c0);
    }

    if (strcmp(mode, "zbc") == 0) {
        /* Cold load+verify+run */
        const int COLD_N = 200;
        double t0 = now_us();
        for (int i = 0; i < COLD_N; i++) {
            ZeusContext *c = zeus_new();
            zeus_interp_set_stack_limit(c, 64u * 1024u);
            zeus_interp_set_reg_limit(c, 4096u);
            zeus_interp_set_call_depth_limit(c, 64u);
            zeus_interp_load_bytecode(c, bc, bc_len);
            ZeusVal a = zeus_val_i64(25), r = zeus_val_void();
            zeus_interp_call(c, "fib_iter", &a, 1u, &r);
            zeus_free(c);
        }
        double cold_us = (now_us() - t0) / (double)COLD_N;

        ZeusContext *c = zeus_new();
        zeus_interp_add_host_fn(c, "host_noop", host_noop, NULL);
        zeus_interp_load_bytecode(c, bc, bc_len);
        ZeusInterpFn fn_hash = zeus_interp_get_fn(c, "hash_loop");
        ZeusInterpFn fn_ffi = zeus_interp_get_fn(c, "ffi_loop");

        ZeusVal n_hash = zeus_val_i64(5000000), r = zeus_val_void();
        t0 = now_us();
        zeus_interp_call_fn(c, fn_hash, &n_hash, 1u, &r);
        double hash_ms = (now_us() - t0) / 1000.0;

        const int64_t FFI_N = 200000;
        ZeusVal n_ffi = zeus_val_i64(FFI_N);
        t0 = now_us();
        zeus_interp_call_fn(c, fn_ffi, &n_ffi, 1u, &r);
        double ffi_ns = ((now_us() - t0) * 1000.0) / (double)FFI_N;

        printf("ZEUS .zbc (libzeus_vm)  | cold=%7.2f us | hash5M=%7.2f ms | ffi=%6.1f ns/call | rss=%5ld KiB\n",
               cold_us, hash_ms, ffi_ns, peak_rss_kib());
        zeus_free(c);
        zeus_free_buffer(bc);
        return 0;
    }

    if (strcmp(mode, "interp") == 0) {
        const int COLD_N = 50;
        double t0 = now_us();
        for (int i = 0; i < COLD_N; i++) {
            ZeusContext *c = zeus_new();
            zeus_set_opt_level(c, ZEUS_OPT_O1);
            zeus_add_string(c, "k.c", k_compute_src, sizeof(k_compute_src) - 1u);
            zeus_interp_finalize(c);
            ZeusVal a = zeus_val_i64(25), r = zeus_val_void();
            zeus_interp_call(c, "fib_iter", &a, 1u, &r);
            zeus_free(c);
        }
        double cold_us = (now_us() - t0) / (double)COLD_N;

        ZeusContext *c = zeus_new();
        zeus_set_opt_level(c, ZEUS_OPT_O2);
        zeus_interp_add_host_fn(c, "host_noop", host_noop, NULL);
        zeus_add_string(c, "k.c", k_compute_src, sizeof(k_compute_src) - 1u);
        zeus_interp_finalize(c);
        ZeusInterpFn fn_hash = zeus_interp_get_fn(c, "hash_loop");
        ZeusInterpFn fn_ffi = zeus_interp_get_fn(c, "ffi_loop");

        ZeusVal n_hash = zeus_val_i64(5000000), r = zeus_val_void();
        t0 = now_us();
        zeus_interp_call_fn(c, fn_hash, &n_hash, 1u, &r);
        double hash_ms = (now_us() - t0) / 1000.0;

        const int64_t FFI_N = 200000;
        ZeusVal n_ffi = zeus_val_i64(FFI_N);
        t0 = now_us();
        zeus_interp_call_fn(c, fn_ffi, &n_ffi, 1u, &r);
        double ffi_ns = ((now_us() - t0) * 1000.0) / (double)FFI_N;
        zeus_free(c);

        /* Coroutine yield/resume + snapshot/restore latency */
        ZeusContext *cc = zeus_new();
        zeus_set_opt_level(cc, ZEUS_OPT_O2);
        zeus_interp_add_host_fn(cc, "host_yield", host_yield_fn, NULL);
        zeus_add_string(cc, "co.c", k_coro_src, sizeof(k_coro_src) - 1u);
        zeus_interp_finalize(cc);
        ZeusVal cn = zeus_val_i64(10000);
        ZeusInterpCoro *co = zeus_interp_coro_new(cc, "coro_ping", &cn, 1u);
        ZeusVal yv = zeus_val_void(), rv = zeus_val_i64(1);
        t0 = now_us();
        for (int i = 0; i < 10000; i++) {
            zeus_interp_coro_resume(co, i == 0 ? NULL : &rv, &yv);
        }
        double yr_us = (now_us() - t0) / 10000.0;

        /* Snapshot + restore roundtrip latency */
        uint8_t *sn = NULL; size_t snl = 0u;
        const int SN_N = 100;
        t0 = now_us();
        for (int i = 0; i < SN_N; i++) {
            zeus_interp_coro_snapshot(cc, co, &sn, &snl);
            ZeusInterpCoro *co2 = NULL;
            zeus_interp_coro_restore(cc, sn, snl, &co2);
            zeus_interp_coro_free(co2);
            zeus_free_buffer(sn);
        }
        double snap_us = (now_us() - t0) / (double)SN_N;
        zeus_interp_coro_free(co);
        zeus_free(cc);

        printf("ZEUS interp (source)    | cold=%7.2f us | hash5M=%7.2f ms | ffi=%6.1f ns/call | rss=%5ld KiB\n",
               cold_us, hash_ms, ffi_ns, peak_rss_kib());
        printf("ZEUS coro yield/resume  | %.3f us/yield | snapshot+restore = %.2f us/roundtrip (%zu B)\n",
               yr_us, snap_us, snl);
        return 0;
    }

    /* JIT mode */
    {
        const int COLD_N = 50;
        double t0 = now_us();
        for (int i = 0; i < COLD_N; i++) {
            ZeusContext *c = zeus_new();
            zeus_set_opt_level(c, ZEUS_OPT_O1);
            zeus_add_symbol(c, "host_noop", (void *)(uintptr_t)jit_host_noop);
            zeus_compile_string(c, "k.c", k_compute_src, sizeof(k_compute_src) - 1u);
            zeus_jit_finalize(c);
            typedef int64_t (*FibFn)(int64_t);
            FibFn fn = NULL;
            void *p = zeus_jit_get_symbol(c, "fib_iter");
            memcpy(&fn, &p, sizeof(fn));
            volatile int64_t res = fn(25);
            (void)res;
            zeus_free(c);
        }
        double cold_us = (now_us() - t0) / (double)COLD_N;

        ZeusContext *c = zeus_new();
        zeus_set_opt_level(c, ZEUS_OPT_O2);
        zeus_add_symbol(c, "host_noop", (void *)(uintptr_t)jit_host_noop);
        zeus_compile_string(c, "k.c", k_compute_src, sizeof(k_compute_src) - 1u);
        zeus_jit_finalize(c);
        typedef uint64_t (*HashFn)(int64_t);
        typedef int64_t (*FfiFn)(int64_t);
        HashFn fn_hash = NULL;
        FfiFn fn_ffi = NULL;
        void *p1 = zeus_jit_get_symbol(c, "hash_loop");
        void *p2 = zeus_jit_get_symbol(c, "ffi_loop");
        memcpy(&fn_hash, &p1, sizeof(fn_hash));
        memcpy(&fn_ffi, &p2, sizeof(fn_ffi));

        t0 = now_us();
        volatile uint64_t hr = fn_hash(5000000);
        double hash_ms = (now_us() - t0) / 1000.0;
        (void)hr;

        const int64_t FFI_N = 2000000;
        t0 = now_us();
        volatile int64_t fr = fn_ffi(FFI_N);
        double ffi_ns = ((now_us() - t0) * 1000.0) / (double)FFI_N;
        (void)fr;

        printf("ZEUS JIT (native W^X)   | cold=%7.2f us | hash5M=%7.2f ms | ffi=%6.1f ns/call | rss=%5ld KiB\n",
               cold_us, hash_ms, ffi_ns, peak_rss_kib());
        zeus_free(c);
    }
    return 0;
}
EOF

cc -std=c11 -O2 -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${OUT_DIR}/bench_zeus_rt.c" "${LIB_FULL}" -lm -o "${OUT_DIR}/bench_zeus_rt"

echo ""
echo "=========================================================================================="
echo " ZEUS Campaign 4 — Head-to-Head Embeddable Scripting Runtime Benchmark"
echo "=========================================================================================="
"${OUT_DIR}/bench_zeus_rt" zbc
"${OUT_DIR}/bench_zeus_rt" interp
"${OUT_DIR}/bench_zeus_rt" jit

# 2. Lua 5.4 comparison (if installed)
if command -v lua >/dev/null 2>&1; then
    cat > "${OUT_DIR}/bench.lua" << 'EOF'
local t0 = os.clock()
local h = 0xcbf29ce484222325
for i = 0, 4999999 do
    h = (h ~ i) * 0x100000001b3
end
local hash_ms = (os.clock() - t0) * 1000.0
local function noop(x) return x + 1 end
t0 = os.clock()
local s = 0
for i = 1, 200000 do s = noop(s) end
local ffi_ns = ((os.clock() - t0) * 1e9) / 200000.0
io.write(string.format("Lua 5.4 (CLI)          | hash5M=%7.2f ms | call=%6.1f ns/call (sink=%d)\n", hash_ms, ffi_ns, h & 1))
EOF
    lua "${OUT_DIR}/bench.lua"
fi

# 3. Python 3 comparison (if installed)
if command -v python3 >/dev/null 2>&1; then
    python3 - << 'EOF'
import time
t0 = time.perf_counter()
h = 0xcbf29ce484222325
mask = (1 << 64) - 1
for i in range(5000000):
    h = ((h ^ i) * 0x100000001b3) & mask
hash_ms = (time.perf_counter() - t0) * 1000.0
def noop(x): return x + 1
t0 = time.perf_counter()
s = 0
for _ in range(200000):
    s = noop(s)
call_ns = ((time.perf_counter() - t0) * 1e9) / 200000.0
print(f"Python 3 (CPython)     | hash5M={hash_ms:7.2f} ms | call={call_ns:6.1f} ns/call")
EOF
fi

# 4. Wasmtime comparison (if installed, compiling same kernel with ZEUS --target=wasm32!)
if command -v wasmtime >/dev/null 2>&1; then
    cat > "${OUT_DIR}/wt_hash.c" << 'EOF'
#include <stdint.h>
uint64_t hash_loop(int64_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int64_t i = 0; i < n; i++) {
        h ^= (uint64_t)i;
        h *= 0x100000001b3ULL;
    }
    return h;
}
EOF
    "${ZEUS}" --target=wasm32 -O2 "${OUT_DIR}/wt_hash.c" -o "${OUT_DIR}/wt_hash.wasm"
    python3 - "${OUT_DIR}/wt_hash.wasm" << 'EOF'
import subprocess, sys, time
w = sys.argv[1]
t0 = time.perf_counter()
subprocess.run(["wasmtime", "--invoke", "hash_loop", w, "1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
cold_us = (time.perf_counter() - t0) * 1e6
t0 = time.perf_counter()
subprocess.run(["wasmtime", "--invoke", "hash_loop", w, "5000000"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
hash_ms = (time.perf_counter() - t0) * 1000.0
print(f"Wasmtime CLI (wasm32)  | cold={cold_us:7.1f} us | hash5M={hash_ms:7.2f} ms (incl. process+Cranelift)")
EOF
fi

# 5. Archive footprint summary
echo "------------------------------------------------------------------------------------------"
printf "Archive footprints     | libzeus_vm.a = %6d B | libzeus_interp.a = %7d B | libzeus.a = %7d B\n" \
    "$(wc -c < "${LIB_VM}" | tr -d ' ')" \
    "$(wc -c < "${LIB_INTERP}" | tr -d ' ')" \
    "$(wc -c < "${LIB_FULL}" | tr -d ' ')"
echo "=========================================================================================="
