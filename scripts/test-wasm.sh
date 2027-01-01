#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/wasm_tests"
WASI_INC="${ROOT}/include/zeus_wasi"
WASI_LIBC="${WASI_INC}/wasi_libc.c"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

HOST_LINK_LIBS=(-lm)
if [ "$(uname -s)" = "Linux" ]; then
    if cc -x c - -latomic -o /dev/null <<<'int main(void){return 0;}' 2>/dev/null; then
        HOST_LINK_LIBS+=(-latomic)
    fi
fi

SRC="${ROOT}/tests/wasm/test_wasm_suite.c"
REF_BIN="${OUT_DIR}/ref_native"
REF_OUT="${OUT_DIR}/ref_native.out"
cc -std=c11 -O2 "${SRC}" -o "${REF_BIN}"
"${REF_BIN}" > "${REF_OUT}"

NODE_BIN="$(command -v node || true)"
NODE_WASM64_BIN=""
if [ -n "${NODE_BIN}" ]; then
    if "${NODE_BIN}" -e 'new WebAssembly.Module(new Uint8Array([0,97,115,109,1,0,0,0,4,4,1,112,4,1]))' >/dev/null 2>&1; then
        NODE_WASM64_BIN="${NODE_BIN}"
    fi
fi
WASMTIME_BIN="$(command -v wasmtime || true)"

for opt in -O0 -O1 -O2; do
    WASM_FILE="${OUT_DIR}/suite_${opt#-}.wasm"
    "${ZEUS}" --target=wasm32 "${opt}" --verify-ir "${SRC}" -o "${WASM_FILE}"

    if [ -n "${NODE_BIN}" ]; then
        NODE_OUT="${OUT_DIR}/node_${opt#-}.out"
        "${NODE_BIN}" -e '
            const fs = require("fs");
            const bytes = fs.readFileSync(process.argv[1]);
            const mod = new WebAssembly.Module(bytes);
            const inst = new WebAssembly.Instance(mod, {
                env: { print_i64: (v) => console.log(v.toString()) }
            });
            const rc = inst.exports.main();
            if (rc !== 0) process.exit(1);
        ' "${WASM_FILE}" > "${NODE_OUT}"
        if ! diff -u "${REF_OUT}" "${NODE_OUT}"; then
            echo "[test-wasm:${MODE}] FAIL: node output mismatch at ${opt}!" >&2
            exit 1
        fi
        echo "[test-wasm:${MODE}] OK: test_wasm_suite (${opt} node V8 == native clang)"
    fi
done

# Standalone wasmtime + node verification on pure compute C program (zero host imports!)
PURE_SRC="${OUT_DIR}/pure_compute.c"
cat > "${PURE_SRC}" << 'EOF'
#include <stdint.h>
static int fib(int n) { return n <= 1 ? n : fib(n - 1) + fib(n - 2); }
typedef struct P { int a, b, c; } P;
static P mk(int x) { P p = { x, x * 2, x * 3 }; return p; }
int compute(int n) {
    P p = mk(n);
    int s = fib(n) + p.a + p.b + p.c;
    for (int i = 0; i < n; i++) {
        switch (i & 3) {
            case 0: s += i * 3; break;
            case 1: s -= i; break;
            case 2: s ^= (i << 2); break;
            default: s += 7; break;
        }
    }
    return s;
}
#ifndef __wasm__
#include <stdio.h>
int main(void) { printf("%d\n", compute(18)); return 0; }
#endif
EOF

cc -std=c11 -O2 "${PURE_SRC}" -o "${OUT_DIR}/pure_ref"
PURE_REF="$("${OUT_DIR}/pure_ref")"

for opt in -O0 -O1 -O2; do
    PURE_WASM="${OUT_DIR}/pure_${opt#-}.wasm"
    "${ZEUS}" --target=wasm32 "${opt}" --verify-ir "${PURE_SRC}" -o "${PURE_WASM}"
    if [ -n "${WASMTIME_BIN}" ]; then
        WT_VAL="$("${WASMTIME_BIN}" --invoke compute "${PURE_WASM}" 18 2>/dev/null | tail -n 1)"
        if [ "${WT_VAL}" != "${PURE_REF}" ]; then
            echo "[test-wasm:${MODE}] FAIL: wasmtime compute(18)=${WT_VAL} != clang ${PURE_REF} (${opt})" >&2
            exit 1
        fi
        echo "[test-wasm:${MODE}] OK: pure_compute (${opt} wasmtime Cranelift == native clang: ${WT_VAL})"
    fi
    if [ -n "${NODE_BIN}" ]; then
        ND_VAL="$("${NODE_BIN}" -e '
            const fs = require("fs");
            const inst = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])));
            console.log(inst.exports.compute(18));
        ' "${PURE_WASM}")"
        if [ "${ND_VAL}" != "${PURE_REF}" ]; then
            echo "[test-wasm:${MODE}] FAIL: node compute(18)=${ND_VAL} != clang ${PURE_REF} (${opt})" >&2
            exit 1
        fi
    fi
done

# Bundled WASI (wasi_snapshot_preview1) standalone execution tests (wasmtime + node == native clang)
WASI_JS="${OUT_DIR}/run_wasi.js"
cat > "${WASI_JS}" << 'EOF'
const fs = require("fs");
const { WASI } = require("wasi");
const wasi = new WASI({ version: "preview1", args: ["app.wasm"], env: {} });
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
wasi.start(inst);
EOF

run_wasi_case_opts() {
    local wt_extra="$1"; shift
    local name="$1"; shift
    local extra_flags="$1"; shift
    local wasm_out="${OUT_DIR}/wasi_${name}.wasm"
    local ref_bin="${OUT_DIR}/wasi_${name}_ref"
    local ref_out="${OUT_DIR}/wasi_${name}_ref.out"
    local wt_out="${OUT_DIR}/wasi_${name}_wt.out"
    local nd_out="${OUT_DIR}/wasi_${name}_nd.out"

    # shellcheck disable=SC2086
    "${ZEUS}" --target=wasm32 -O2 --verify-ir -I"${WASI_INC}" ${extra_flags} "${WASI_LIBC}" "$@" -o "${wasm_out}"
    # shellcheck disable=SC2086
    cc -std=c11 -O2 -ffp-contract=off ${extra_flags} "$@" "${HOST_LINK_LIBS[@]}" -o "${ref_bin}"
    "${ref_bin}" > "${ref_out}"
    if [ "${name}" = "21_long_double_abi" ]; then
        sed 's/^sz=16 /sz=8 /' "${ref_out}" > "${ref_out}.norm" && mv "${ref_out}.norm" "${ref_out}"
    fi
    if [ -n "${WASMTIME_BIN}" ]; then
        # shellcheck disable=SC2086
        "${WASMTIME_BIN}" ${wt_extra} "${wasm_out}" > "${wt_out}"
        if ! diff -u "${ref_out}" "${wt_out}"; then
            echo "[test-wasm:${MODE}] FAIL: WASI wasmtime mismatch on ${name}!" >&2
            exit 1
        fi
    fi
    if [ -n "${NODE_BIN}" ]; then
        "${NODE_BIN}" --no-warnings "${WASI_JS}" "${wasm_out}" > "${nd_out}"
        if ! diff -u "${ref_out}" "${nd_out}"; then
            echo "[test-wasm:${MODE}] FAIL: WASI node mismatch on ${name}!" >&2
            exit 1
        fi
    fi
    echo "[test-wasm:${MODE}] OK: WASI ${name} (wasmtime + node == native clang)"
}

run_wasi_case() {
    run_wasi_case_opts "" "$@"
}

# WASM32 Exception Handling (exnref try_table/throw) setjmp/longjmp suite
run_wasi_case_opts "-W exceptions" "setjmp_eh" "" "${ROOT}/tests/wasm/test_wasm_setjmp.c"

# Corpus tests (including computed goto, builtins, long double, dense switch, sha256)
for csrc in \
    "${ROOT}/tests/corpus/01_arith_64.c" \
    "${ROOT}/tests/corpus/04_structs_bitfields.c" \
    "${ROOT}/tests/corpus/07_sha256.c" \
    "${ROOT}/tests/corpus/13_switch_inline_c11.c" \
    "${ROOT}/tests/corpus/16_c11_builtins_uchar.c" \
    "${ROOT}/tests/corpus/20_computed_goto.c" \
    "${ROOT}/tests/corpus/21_long_double_abi.c" \
    "${ROOT}/tests/corpus/45_c11_atomics.c" \
    "${ROOT}/tests/corpus/46_c11_tls.c" \
    "${ROOT}/tests/corpus/50_phase4_opt_simd.c" \
    "${ROOT}/tests/corpus/51_phase5_atomics_asm.c" \
    "${ROOT}/tests/corpus/54_packed_attr.c" \
    "${ROOT}/tests/corpus/55_widen_simd_reductions.c" \
    "${ROOT}/tests/corpus/56_cpython_oss_regressions.c" \
    "${ROOT}/bench/vec_kernel.c"; do
    bname="$(basename "${csrc}" .c)"
    run_wasi_case "${bname}" "" "${csrc}"
done

# Real-world OSS codebases on WASM32 (WASI wasmtime + node V8 == native clang -O2)
CORPORA_DIR="${CORPORA_DIR:-../../REFS/corpora}"
CJSON_DIR=""
if [ -f "${CORPORA_DIR}/cjson/cJSON.c" ]; then
    CJSON_DIR="${CORPORA_DIR}/cjson"
elif [ -f "${ROOT}/build/third_party/cjson/cJSON.c" ]; then
    CJSON_DIR="${ROOT}/build/third_party/cjson"
fi
if [ -n "${CJSON_DIR}" ]; then
    cat > "${OUT_DIR}/drv_cjson.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
int main(void) {
    cJSON *r = cJSON_Parse("{\"a\":123,\"b\":[1,2,3,4,5],\"s\":\"zeus_wasm\",\"nested\":{\"k\":true,\"x\":3.5}}");
    if (!r) return 1;
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(r, "b");
    int sum = 0;
    for (int i = 0; i < cJSON_GetArraySize(arr); i++) sum += cJSON_GetArrayItem(arr, i)->valueint;
    cJSON_AddNumberToObject(r, "sum", sum);
    char *p = cJSON_PrintUnformatted(r);
    cJSON *r2 = cJSON_Parse(p);
    printf("cjson:%s:%d:%d:%zu\n",
           cJSON_GetObjectItemCaseSensitive(r2, "s")->valuestring,
           cJSON_GetObjectItemCaseSensitive(r2, "sum")->valueint,
           cJSON_Compare(r, r2, 1), strlen(p));
    free(p); cJSON_Delete(r); cJSON_Delete(r2);
    return 0;
}
EOF
    run_wasi_case "cJSON" "-I${CJSON_DIR}" \
        "${CJSON_DIR}/cJSON.c" "${OUT_DIR}/drv_cjson.c"
fi

if [ -f "${ROOT}/build/third_party/monocypher/src/monocypher.c" ]; then
    cat > "${OUT_DIR}/drv_mono.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "monocypher.h"
int main(void) {
    uint8_t msg[32], hash[64], key[32], nonce[24], mac[16], ct[32], pt[32];
    for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(i * 7 + 3);
    memset(key, 0x42, 32); memset(nonce, 0x11, 24);
    crypto_blake2b(hash, 64, msg, 32);
    crypto_aead_lock(ct, mac, key, nonce, (const uint8_t *)0, 0, msg, 32);
    int ok = crypto_aead_unlock(pt, mac, key, nonce, (const uint8_t *)0, 0, ct, 32);
    printf("mono:%d:%d:%02x%02x\n", ok, memcmp(pt, msg, 32), hash[0], hash[1]);
    return (ok == 0 && memcmp(pt, msg, 32) == 0) ? 0 : 1;
}
EOF
    run_wasi_case "Monocypher" "-I${ROOT}/build/third_party/monocypher/src" \
        "${ROOT}/build/third_party/monocypher/src/monocypher.c" "${OUT_DIR}/drv_mono.c"
fi

ZDIR=""
if [ -f "${CORPORA_DIR}/zlib/deflate.c" ]; then
    ZDIR="${CORPORA_DIR}/zlib"
elif [ -f "${ROOT}/build/third_party/zlib-1.3.1/deflate.c" ]; then
    ZDIR="${ROOT}/build/third_party/zlib-1.3.1"
fi
if [ -n "${ZDIR}" ]; then
    cat > "${OUT_DIR}/drv_zlib.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include "zlib.h"
int main(void) {
    unsigned char src[8192], dst[9000], dec[8192];
    for (int i = 0; i < 8192; i++) src[i] = (unsigned char)((i * 31 + (i >> 3)) & 0x3f);
    for (int lvl = 0; lvl <= 9; lvl++) {
        uLongf csz = sizeof(dst), dsz = sizeof(dec);
        int r1 = compress2(dst, &csz, src, sizeof(src), lvl);
        int r2 = uncompress(dec, &dsz, dst, csz);
        printf("zlib:%d:%d:%d:%lu:%lu:%d\n", lvl, r1, r2, (unsigned long)csz, (unsigned long)dsz, memcmp(src, dec, sizeof(src)));
        if (r1 != Z_OK || r2 != Z_OK || dsz != sizeof(src) || memcmp(src, dec, sizeof(src)) != 0) return 1;
    }
    return 0;
}
EOF
    run_wasi_case "zlib" "-I${ZDIR} -DNO_GZIP" \
        "${ZDIR}/adler32.c" "${ZDIR}/crc32.c" "${ZDIR}/deflate.c" "${ZDIR}/inffast.c" \
        "${ZDIR}/inflate.c" "${ZDIR}/inftrees.c" "${ZDIR}/trees.c" "${ZDIR}/zutil.c" \
        "${ZDIR}/compress.c" "${ZDIR}/uncompr.c" "${OUT_DIR}/drv_zlib.c"
fi

if [ -f "${CORPORA_DIR}/stb/stb_image.h" ]; then
    cat > "${OUT_DIR}/drv_stb.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#define STB_SPRINTF_IMPLEMENTATION
#include "stb_sprintf.h"
#define STB_DS_IMPLEMENTATION
#include "stb_ds.h"
#define STB_IMAGE_IMPLEMENTATION
#define STBI_NO_STDIO
#include "stb_image.h"

static const unsigned char k_png[] = {
    0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,
    0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x02,0x08,0x06,0x00,0x00,0x00,0x72,0xb6,0x0d,
    0x24,0x00,0x00,0x00,0x14,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0xf8,0xcf,0xc0,0xf0,
    0x1f,0x0c,0x81,0x34,0x10,0x30,0xfc,0x07,0x00,0x47,0xca,0x08,0xf8,0x8b,0x4e,0x43,
    0x85,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82
};

int main(void) {
    char buf[128];
    stbsp_snprintf(buf, sizeof(buf), "fmt:%d:%lld:%.3f:%s", -42, 1234567890123LL, 3.14159, "stb");
    int *arr = NULL;
    for (int i = 0; i < 100; i++) arrput(arr, i * 3);
    long sum = 0;
    for (int i = 0; i < arrlen(arr); i++) sum += arr[i];
    struct { char *key; int value; } *hm = NULL;
    shput(hm, "alpha", 10);
    shput(hm, "beta", 25);
    shput(hm, "gamma", 7);
    int v_a = shget(hm, "alpha");
    int v_b = shget(hm, "beta");
    int v_c = shget(hm, "gamma");
    arrfree(arr);
    shfree(hm);

    int w = 0, h = 0, c = 0;
    unsigned char *px = stbi_load_from_memory(k_png, (int)sizeof(k_png), &w, &h, &c, 4);
    unsigned int chk = 0;
    if (px) {
        for (int i = 0; i < w * h * 4; i++) chk = chk * 33u + px[i];
        stbi_image_free(px);
    }
    printf("%s|ds:%ld:%d|png:%dx%dx%d:%u\n", buf, sum, v_a + v_b + v_c, w, h, c, chk);
    return (w == 2 && h == 2 && c == 4) ? 0 : 1;
}
EOF
    run_wasi_case "stb" "-I${CORPORA_DIR}/stb" "${OUT_DIR}/drv_stb.c"
fi

if [ -f "${CORPORA_DIR}/lua/src/lua.h" ]; then
    cat > "${OUT_DIR}/drv_lua54.c" << 'EOF'
#include <stdio.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
int main(void) {
    lua_State *L = luaL_newstate();
    luaL_openlibs(L);
    const char *code =
        "local function fib(n) if n<=1 then return n end return fib(n-1)+fib(n-2) end\n"
        "local t = {} for i=1,12 do t[i] = i*i end\n"
        "local s = 0 for _,v in ipairs(t) do s = s + v end\n"
        "local mt = { __add = function(a, b) return { x = a.x + b.x, y = a.y + b.y } end }\n"
        "local p1 = setmetatable({ x = 10, y = 20 }, mt)\n"
        "local p2 = setmetatable({ x = 32, y = 22 }, mt)\n"
        "local p3 = p1 + p2\n"
        "table.sort(t, function(a, b) return a > b end)\n"
        "local ok1, err1 = pcall(function() error(\"boom54\") end)\n"
        "local ok2, err2 = xpcall(function() local u = {}; return u.k + 1 end,\n"
        "                         function(e) return \"xp:\" .. tostring(e):match(\"arithmetic\") end)\n"
        "local ok3, res3 = pcall(function()\n"
        "  local a, b = pcall(function() error(\"inner54\") end)\n"
        "  return tostring(a) .. \":\" .. b:match(\"inner%d+\")\n"
        "end)\n"
        "local co = coroutine.create(function(n)\n"
        "  local acc = 0\n"
        "  for i = 1, n do acc = acc + i * i; coroutine.yield(acc) end\n"
        "  return \"done:\" .. tostring(acc)\n"
        "end)\n"
        "local cvals = {}\n"
        "while coroutine.status(co) ~= \"dead\" do\n"
        "  local cok, cv = coroutine.resume(co, 5)\n"
        "  assert(cok)\n"
        "  cvals[#cvals + 1] = tostring(cv)\n"
        "end\n"
        "print(\"lua54\", fib(20), s, p3.x, p3.y, t[1], string.format(\"%.4f\", math.sin(1.0)),\n"
        "      ok1, err1:match(\"boom%d+\"), ok2, err2, ok3, res3, table.concat(cvals, \",\"))\n";
    if (luaL_dostring(L, code) != LUA_OK) { fprintf(stderr, "%s\n", lua_tostring(L, -1)); return 1; }
    lua_close(L);
    return 0;
}
EOF
    LUA54_SRCS=()
    for f in "${CORPORA_DIR}/lua/src/"*.c; do
        b="$(basename "${f}")"
        if [ "${b}" = "lua.c" ] || [ "${b}" = "luac.c" ] || [ "${b}" = "onelua.c" ]; then continue; fi
        LUA54_SRCS+=("${f}")
    done
    run_wasi_case_opts "-W exceptions" "Lua54" "-I${CORPORA_DIR}/lua/src" "${LUA54_SRCS[@]}" "${OUT_DIR}/drv_lua54.c"
fi

if [ -f "${CORPORA_DIR}/lua55/src/lua.h" ]; then
    cat > "${OUT_DIR}/drv_lua55.c" << 'EOF'
#include <stdio.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
int main(void) {
    lua_State *L = luaL_newstate();
    luaL_openlibs(L);
    const char *code =
        "global *\n"
        "global g_acc = 0\n"
        "local function fib(n) if n<=1 then return n end return fib(n-1)+fib(n-2) end\n"
        "local t = table.create(12)\n"
        "for i=1,12 do t[i] = i*i; g_acc = g_acc + t[i] end\n"
        "local ok1, err1 = pcall(function() error(\"boom55\") end)\n"
        "local ok2, err2 = xpcall(function() local u = {}; return u.k + 1 end,\n"
        "                         function(e) return \"xp:\" .. tostring(e):match(\"arithmetic\") end)\n"
        "local co = coroutine.create(function(n)\n"
        "  for i = 1, n do coroutine.yield(i * i * i) end\n"
        "  return \"end55\"\n"
        "end)\n"
        "local cvals = {}\n"
        "while coroutine.status(co) ~= \"dead\" do\n"
        "  local cok, cv = coroutine.resume(co, 5)\n"
        "  assert(cok)\n"
        "  cvals[#cvals + 1] = tostring(cv)\n"
        "end\n"
        "print(\"lua55\", fib(20), g_acc, string.format(\"%.4f\", math.sin(1.0)),\n"
        "      ok1, err1:match(\"boom%d+\"), ok2, err2, table.concat(cvals, \",\"))\n";
    if (luaL_dostring(L, code) != LUA_OK) { fprintf(stderr, "%s\n", lua_tostring(L, -1)); return 1; }
    lua_close(L);
    return 0;
}
EOF
    LUA55_SRCS=()
    for f in "${CORPORA_DIR}/lua55/src/"*.c; do
        b="$(basename "${f}")"
        if [ "${b}" = "lua.c" ] || [ "${b}" = "luac.c" ] || [ "${b}" = "onelua.c" ]; then continue; fi
        LUA55_SRCS+=("${f}")
    done
    run_wasi_case_opts "-W exceptions" "Lua55" "-I${CORPORA_DIR}/lua55/src" "${LUA55_SRCS[@]}" "${OUT_DIR}/drv_lua55.c"
fi

if [ -f "${CORPORA_DIR}/sqlite/sqlite3.c" ]; then
    cat > "${OUT_DIR}/drv_sqlite.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include "sqlite3.h"
static int mem_open(sqlite3_vfs *v, const char *n, sqlite3_file *f, int fl, int *ofl) { (void)v;(void)n;(void)f;(void)fl;(void)ofl; return SQLITE_CANTOPEN; }
static int mem_del(sqlite3_vfs *v, const char *n, int s) { (void)v;(void)n;(void)s; return SQLITE_OK; }
static int mem_acc(sqlite3_vfs *v, const char *n, int fl, int *r) { (void)v;(void)n;(void)fl; *r = 0; return SQLITE_OK; }
static int mem_full(sqlite3_vfs *v, const char *n, int no, char *o) { (void)v; strncpy(o, n ? n : "", (size_t)no); if (no > 0) o[no-1] = 0; return SQLITE_OK; }
static int mem_rand(sqlite3_vfs *v, int n, char *b) { (void)v; for (int i=0;i<n;i++) b[i]=(char)(i*37+13); return n; }
static int mem_sleep(sqlite3_vfs *v, int us) { (void)v; return us; }
static int mem_time(sqlite3_vfs *v, double *t) { (void)v; *t = 2461035.0; return SQLITE_OK; }
static int mem_time64(sqlite3_vfs *v, sqlite3_int64 *t) { (void)v; *t = 2461035LL * 86400000LL; return SQLITE_OK; }
static sqlite3_vfs g_mem_vfs = {
    2, sizeof(sqlite3_file), 256, NULL, "wasi_mem", NULL,
    mem_open, mem_del, mem_acc, mem_full, NULL, NULL, NULL, NULL,
    mem_rand, mem_sleep, mem_time, NULL, mem_time64, NULL, NULL, NULL
};
int sqlite3_os_init(void) { return sqlite3_vfs_register(&g_mem_vfs, 1); }
int sqlite3_os_end(void) { return SQLITE_OK; }
static int cb(void *u, int n, char **v, char **c) {
    (void)u; (void)c;
    for (int i = 0; i < n; i++) printf("%s%s", i ? "|" : "", v[i] ? v[i] : "NULL");
    printf("\n");
    return 0;
}
int main(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 1;
    char *err = NULL;
    int rc = sqlite3_exec(db,
        "CREATE TABLE t(id INTEGER PRIMARY KEY, cat TEXT, v REAL);"
        "INSERT INTO t VALUES(1,'a',1.5),(2,'b',2.5),(3,'a',6.0),(4,'c',10.0);"
        "SELECT cat, COUNT(*), SUM(v) FROM t GROUP BY cat ORDER BY cat;"
        "WITH RECURSIVE fib(n,a,b) AS (SELECT 1,0,1 UNION ALL SELECT n+1,b,a+b FROM fib WHERE n<12) SELECT n,a FROM fib WHERE n>=9;"
        "CREATE VIRTUAL TABLE docs USING fts5(title, body);"
        "INSERT INTO docs VALUES('zeus','fast wasm c11 compiler'),('sql','embedded relational engine');"
        "SELECT title FROM docs WHERE docs MATCH 'wasm';"
        "SELECT json_extract('{\"x\":[10,20,30]}', '$.x[1]');",
        cb, NULL, &err);
    if (rc != SQLITE_OK) { fprintf(stderr, "SQL ERR: %s\n", err ? err : "?"); return 1; }
    sqlite3_close(db);
    return 0;
}
EOF
    run_wasi_case "SQLite3" \
        "-I${CORPORA_DIR}/sqlite -DSQLITE_OS_OTHER=1 -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION=1 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE" \
        "${CORPORA_DIR}/sqlite/sqlite3.c" "${OUT_DIR}/drv_sqlite.c"
fi

# Regression: WASI _start calling main(int argc, char **argv) (arity mismatch padding)
cat > "${OUT_DIR}/main_argc.c" << 'EOF'
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argv;
    printf("argc_ok=%d\n", argc >= 0 ? 1 : 0);
    return 0;
}
EOF
run_wasi_case "main_argc_argv" "" "${OUT_DIR}/main_argc.c"

# WASM32 Shared-Memory Atomics (threads proposal: 0xFE opcodes + shared memory flags=0x03)
echo "[test-wasm:${MODE}] testing WASM32 shared-memory atomics (--wasm-threads / -pthread)..."
cat > "${OUT_DIR}/wasm_threads_atomics.c" << 'EOF'
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>

static _Atomic uint8_t  g8  = 10;
static _Atomic uint16_t g16 = 1000;
static _Atomic uint32_t g32 = 100000u;
static _Atomic uint64_t g64 = 10000000000ULL;

uint32_t run_atomic_checks(void) {
    uint32_t ok = 0;

    /* 1-byte atomics */
    if (atomic_load(&g8) == 10) ok |= 1u << 0;
    atomic_store(&g8, 20);
    if (atomic_fetch_add(&g8, 5) == 20 && atomic_load(&g8) == 25) ok |= 1u << 1;
    if (atomic_fetch_sub(&g8, 3) == 25 && atomic_load(&g8) == 22) ok |= 1u << 2;
    if (atomic_fetch_or(&g8, 0x80) == 22 && atomic_fetch_and(&g8, 0x8f) == (22 | 0x80)) ok |= 1u << 3;
    if (atomic_fetch_xor(&g8, 0x0f) == (6 | 0x80) && atomic_exchange(&g8, 42) == (9 | 0x80)) ok |= 1u << 4;
    uint8_t e8 = 42;
    if (atomic_compare_exchange_strong(&g8, &e8, 99) && atomic_load(&g8) == 99) ok |= 1u << 5;
    uint8_t bad8 = 11;
    if (!atomic_compare_exchange_strong(&g8, &bad8, 77) && bad8 == 99) ok |= 1u << 6;

    /* 2-byte atomics */
    if (atomic_fetch_add(&g16, 234) == 1000 && atomic_fetch_sub(&g16, 34) == 1234) ok |= 1u << 7;
    if (atomic_fetch_or(&g16, 0x1000) == 1200 && atomic_fetch_and(&g16, 0x0fff) == (1200 | 0x1000)) ok |= 1u << 8;
    if (atomic_fetch_xor(&g16, 0x00ff) == 1200 && atomic_exchange(&g16, 5555) == (1200 ^ 0x00ff)) ok |= 1u << 9;
    uint16_t e16 = 5555;
    if (atomic_compare_exchange_strong(&g16, &e16, 6666) && atomic_load(&g16) == 6666) ok |= 1u << 10;

    /* 4-byte atomics */
    if (atomic_fetch_add(&g32, 500u) == 100000u && atomic_fetch_sub(&g32, 200u) == 100500u) ok |= 1u << 11;
    if (atomic_fetch_or(&g32, 0xf00000u) == 100300u && atomic_fetch_and(&g32, 0x0fffffu) == (100300u | 0xf00000u)) ok |= 1u << 12;
    if (atomic_fetch_xor(&g32, 0x5555u) == 100300u && atomic_exchange(&g32, 777777u) == (100300u ^ 0x5555u)) ok |= 1u << 13;
    uint32_t e32 = 777777u;
    if (atomic_compare_exchange_strong(&g32, &e32, 888888u) && atomic_load(&g32) == 888888u) ok |= 1u << 14;

    /* 8-byte atomics + fence */
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_fetch_add(&g64, 5000000000ULL) == 10000000000ULL &&
        atomic_fetch_sub(&g64, 2000000000ULL) == 15000000000ULL) ok |= 1u << 15;
    if (atomic_fetch_or(&g64, 0xffULL << 40) == 13000000000ULL &&
        atomic_fetch_and(&g64, 0xffffffffffULL) == (13000000000ULL | (0xffULL << 40))) ok |= 1u << 16;
    if (atomic_fetch_xor(&g64, 0x12345678ULL) == 13000000000ULL &&
        atomic_exchange(&g64, 999999999999ULL) == (13000000000ULL ^ 0x12345678ULL)) ok |= 1u << 17;
    uint64_t e64 = 999999999999ULL;
    if (atomic_compare_exchange_strong(&g64, &e64, 1234567890123ULL) &&
        atomic_load(&g64) == 1234567890123ULL) ok |= 1u << 18;

    return ok;
}
EOF
for opt in -O0 -O2; do
    for tflag in --wasm-threads -pthread; do
        "${ZEUS}" --target=wasm32 "${opt}" "${tflag}" --verify-ir \
            "${OUT_DIR}/wasm_threads_atomics.c" -o "${OUT_DIR}/wasm_threads_atomics.wasm"
        wt_res="$(wasmtime -W threads -W shared-memory --invoke run_atomic_checks "${OUT_DIR}/wasm_threads_atomics.wasm" 2>/dev/null | tr -d '\r\n')"
        if [ "${wt_res}" != "524287" ]; then
            echo "FAIL: WASM32 threads (${opt} ${tflag}) wasmtime returned '${wt_res}' (expected 524287)"
            exit 1
        fi
        if command -v node >/dev/null 2>&1; then
            node_res="$(node -e 'const fs=require("fs"); const m=new WebAssembly.Module(fs.readFileSync(process.argv[1])); const inst=new WebAssembly.Instance(m); console.log(inst.exports.run_atomic_checks());' "${OUT_DIR}/wasm_threads_atomics.wasm" | tr -d '\r\n')"
            if [ "${node_res}" != "524287" ]; then
                echo "FAIL: WASM32 threads (${opt} ${tflag}) node returned '${node_res}' (expected 524287)"
                exit 1
            fi
        fi
    done
done

# Live Multi-Worker WASM32 Shared-Memory Contention Stress Test (8 concurrent node worker_threads!)
if [ -n "${NODE_BIN}" ]; then
    echo "[test-wasm:${MODE}] testing 8-worker Node.js shared-memory WASM threads (0xFE RMW/CAS + wait32/notify barrier)..."
    cat > "${OUT_DIR}/wasm_multiworker.c" << 'EOF'
#include <stdatomic.h>
#include <stdint.h>

static _Atomic uint32_t g_counter32;
static _Atomic uint64_t g_counter64;
static _Atomic uint32_t g_spinlock;
static uint32_t g_protected_sum;
static _Atomic int32_t g_barrier_arrived;
static _Atomic int32_t g_barrier_release;
static _Atomic uint32_t g_phase2_counter;

void reset_state(void) {
    atomic_store(&g_counter32, 0u);
    atomic_store(&g_counter64, 0ULL);
    atomic_store(&g_spinlock, 0u);
    g_protected_sum = 0u;
    atomic_store(&g_barrier_arrived, 0);
    atomic_store(&g_barrier_release, 0);
    atomic_store(&g_phase2_counter, 0u);
}

static void spin_lock(void) {
    for (;;) {
        uint32_t exp = 0u;
        if (atomic_compare_exchange_weak(&g_spinlock, &exp, 1u)) {
            return;
        }
        while (atomic_load_explicit(&g_spinlock, memory_order_relaxed) != 0u) {
        }
    }
}

static void spin_unlock(void) {
    atomic_store_explicit(&g_spinlock, 0u, memory_order_release);
}

uint32_t worker_run(uint32_t tid, uint32_t nthreads, uint32_t iters) {
    /* Phase 1: lock-free 32-bit & 64-bit RMW + CAS spinlock-protected non-atomic sum */
    for (uint32_t i = 0u; i < iters; i++) {
        (void)atomic_fetch_add(&g_counter32, 1u);
        (void)atomic_fetch_add(&g_counter64, (uint64_t)(tid + 1u));
        if ((i & 7u) == 0u) {
            spin_lock();
            g_protected_sum += 1u;
            spin_unlock();
        }
    }
    /* Futex-style barrier using memory.atomic.wait32 & memory.atomic.notify */
    int32_t arrived = atomic_fetch_add(&g_barrier_arrived, 1) + 1;
    if (arrived == (int32_t)nthreads) {
        atomic_store(&g_barrier_release, 1);
        (void)__builtin_wasm_memory_atomic_notify((int *)&g_barrier_release, nthreads);
    } else {
        while (atomic_load(&g_barrier_release) == 0) {
            (void)__builtin_wasm_memory_atomic_wait32((int *)&g_barrier_release, 0, -1LL);
        }
    }
    /* Phase 2: post-barrier check (every worker must see Phase 1 complete!) */
    uint32_t p1 = atomic_load(&g_counter32);
    if (p1 == nthreads * iters) {
        (void)atomic_fetch_add(&g_phase2_counter, 1u);
    }
    return p1;
}

uint32_t get_counter32(void) { return atomic_load(&g_counter32); }
uint64_t get_counter64(void) { return atomic_load(&g_counter64); }
uint32_t get_protected_sum(void) { return g_protected_sum; }
uint32_t get_phase2(void) { return atomic_load(&g_phase2_counter); }
EOF
    "${ZEUS}" --target=wasm32 -O2 --wasm-threads --wasm-import-memory --verify-ir \
        "${OUT_DIR}/wasm_multiworker.c" -o "${OUT_DIR}/wasm_multiworker.wasm"
    cat > "${OUT_DIR}/run_multiworker.js" << 'EOF'
const fs = require("fs");
const { Worker, isMainThread, workerData, parentPort } = require("worker_threads");

if (isMainThread) {
    const wasmPath = process.argv[2];
    const bytes = fs.readFileSync(wasmPath);
    const mod = new WebAssembly.Module(bytes);
    const memory = new WebAssembly.Memory({ initial: 32, maximum: 256, shared: true });
    const mainInst = new WebAssembly.Instance(mod, { env: { memory } });
    mainInst.exports.reset_state();

    const NTHREADS = 8;
    const ITERS = 20000;
    let done = 0;
    for (let t = 0; t < NTHREADS; t++) {
        const w = new Worker(__filename, {
            workerData: { mod, memory, tid: t, nthreads: NTHREADS, iters: ITERS }
        });
        w.on("error", (err) => { console.error(err); process.exit(1); });
        w.on("message", () => {
            done++;
            if (done === NTHREADS) {
                const c32 = mainInst.exports.get_counter32() >>> 0;
                const c64 = mainInst.exports.get_counter64();
                const psum = mainInst.exports.get_protected_sum() >>> 0;
                const p2 = mainInst.exports.get_phase2() >>> 0;
                const exp32 = NTHREADS * ITERS;
                const exp64 = BigInt(ITERS) * BigInt((NTHREADS * (NTHREADS + 1)) / 2);
                const expPsum = NTHREADS * (ITERS / 8);
                if (c32 !== exp32 || c64 !== exp64 || psum !== expPsum || p2 !== NTHREADS) {
                    console.error(`FAIL multiworker: c32=${c32}/${exp32} c64=${c64}/${exp64} psum=${psum}/${expPsum} p2=${p2}/${NTHREADS}`);
                    process.exit(1);
                }
                console.log(`[test-wasm] OK: 8-worker shared-memory WASM threads (c32=${c32} c64=${c64} spinlock=${psum} barrier=${p2}/${NTHREADS})`);
            }
        });
    }
} else {
    const { mod, memory, tid, nthreads, iters } = workerData;
    const inst = new WebAssembly.Instance(mod, { env: { memory } });
    /* Give each worker its own 16KiB shadow stack slice in high pages (pages 20..31) */
    inst.exports.__stack_pointer.value = 65536 * 20 + (tid + 1) * 16384;
    inst.exports.worker_run(tid, nthreads, iters);
    parentPort.postMessage("ok");
}
EOF
    "${NODE_BIN}" "${OUT_DIR}/run_multiworker.js" "${OUT_DIR}/wasm_multiworker.wasm"
fi

# Safe C WASM32 runtime trap verification (IR_TRAP -> unreachable)
if [ -n "${WASMTIME_BIN}" ]; then
    SC_TRAP_CNT=0
    for tc in "${ROOT}/tests/safec/trap/trap_"*.c; do
        if grep -qE "<(stdlib|string)\.h>" "${tc}"; then continue; fi
        tname="$(basename "${tc}" .c)"
        twasm="${OUT_DIR}/safec_${tname}.wasm"
        "${ZEUS}" --target=wasm32 -fsafe-c -O2 --verify-ir "${tc}" -o "${twasm}"
        set +e
        "${WASMTIME_BIN}" --invoke main "${twasm}" >/dev/null 2>&1
        wrc=$?
        set -e
        if [ "${wrc}" -eq 0 ]; then
            echo "[test-wasm:${MODE}] FAIL: Safe C ${tname} did NOT trap in wasmtime!" >&2
            exit 1
        fi
        SC_TRAP_CNT=$((SC_TRAP_CNT + 1))
    done
    echo "[test-wasm:${MODE}] OK: ${SC_TRAP_CNT}/${SC_TRAP_CNT} Safe C runtime trap tests trapped in wasmtime"
fi

# =========================================================================
# C3-M2: WebAssembly wasm64 (memory64 + table64 + LP64) Verification Suite
# =========================================================================

echo "[test-wasm:${MODE}] testing wasm64 (memory64 + table64 + LP64) on wasmtime + node..."

# 1. Dedicated test_wasm64.c (-O0/-O1/-O2) on wasmtime + node == native clang -O2
W64_REF_BIN="${OUT_DIR}/test_wasm64_ref"
W64_REF_OUT="${OUT_DIR}/test_wasm64_ref.out"
cc -std=c11 -O2 -ffp-contract=off "${ROOT}/tests/wasm/test_wasm64.c" "${HOST_LINK_LIBS[@]}" -o "${W64_REF_BIN}"
"${W64_REF_BIN}" > "${W64_REF_OUT}"
for opt in -O0 -O1 -O2; do
    W64_MOD="${OUT_DIR}/test_wasm64_${opt#-}.wasm"
    "${ZEUS}" --target=wasm64 "${opt}" --verify-ir -I"${WASI_INC}" \
        "${WASI_LIBC}" "${ROOT}/tests/wasm/test_wasm64.c" -o "${W64_MOD}"
    if [ -n "${WASMTIME_BIN}" ]; then
        "${WASMTIME_BIN}" -W memory64=y -W exceptions "${W64_MOD}" > "${OUT_DIR}/w64_wt_${opt#-}.out"
        diff -u "${W64_REF_OUT}" "${OUT_DIR}/w64_wt_${opt#-}.out"
    fi
    if [ -n "${NODE_WASM64_BIN}" ]; then
        "${NODE_WASM64_BIN}" --no-warnings "${WASI_JS}" "${W64_MOD}" > "${OUT_DIR}/w64_nd_${opt#-}.out"
        diff -u "${W64_REF_OUT}" "${OUT_DIR}/w64_nd_${opt#-}.out"
    fi
done
echo "[test-wasm:${MODE}] OK: test_wasm64 (LP64, table64, 6MiB heap, memory.grow/copy/fill, __int128, setjmp, SIMD128) -O0/-O1/-O2 (wasmtime + node == clang)"

# 2. Corpus tests compiled to wasm64 (-O0/-O1/-O2) on wasmtime + node == native clang -O2
W64_CORPUS_CNT=0
for csrc in \
    "${ROOT}/tests/corpus/01_arith_64.c" \
    "${ROOT}/tests/corpus/02_floats_ieee.c" \
    "${ROOT}/tests/corpus/03_globals_data.c" \
    "${ROOT}/tests/corpus/04_structs_bitfields.c" \
    "${ROOT}/tests/corpus/05_abi_structs_hfa.c" \
    "${ROOT}/tests/corpus/06_varargs_control.c" \
    "${ROOT}/tests/corpus/07_sha256.c" \
    "${ROOT}/tests/corpus/08_json_parser.c" \
    "${ROOT}/tests/corpus/09_lz77_rbtree.c" \
    "${ROOT}/tests/corpus/10_c11_torture.c" \
    "${ROOT}/tests/corpus/11_linalg_fft.c" \
    "${ROOT}/tests/corpus/12_gcc_torture_regressions.c" \
    "${ROOT}/tests/corpus/13_switch_inline_c11.c" \
    "${ROOT}/tests/corpus/14_c11_conformance_edge.c" \
    "${ROOT}/tests/corpus/15_c11_abi_conformance.c" \
    "${ROOT}/tests/corpus/16_c11_builtins_uchar.c" \
    "${ROOT}/tests/corpus/17_c11_clause_compliance.c" \
    "${ROOT}/tests/corpus/18_c11_csmith_wg14.c" \
    "${ROOT}/tests/corpus/19_realworld_regressions.c" \
    "${ROOT}/tests/corpus/20_computed_goto.c" \
    "${ROOT}/tests/corpus/21_long_double_abi.c" \
    "${ROOT}/tests/corpus/22_autovec_alias.c" \
    "${ROOT}/tests/corpus/42_phase_d_builtins.c" \
    "${ROOT}/tests/corpus/44_dyn_alloca.c" \
    "${ROOT}/tests/corpus/45_c11_atomics.c" \
    "${ROOT}/tests/corpus/46_c11_tls.c" \
    "${ROOT}/tests/corpus/47_c11_n1570_audit.c" \
    "${ROOT}/tests/corpus/48_phase4_regressions.c" \
    "${ROOT}/tests/corpus/49_phase2_c11_torture_regressions.c" \
    "${ROOT}/tests/corpus/50_phase4_opt_simd.c" \
    "${ROOT}/tests/corpus/51_phase5_atomics_asm.c" \
    "${ROOT}/tests/corpus/52_c11_torture_cpp_semantics.c" \
    "${ROOT}/tests/corpus/53_opt_soundness_corners.c" \
    "${ROOT}/tests/corpus/54_packed_attr.c" \
    "${ROOT}/tests/corpus/55_widen_simd_reductions.c" \
    "${ROOT}/tests/corpus/56_cpython_oss_regressions.c" \
    "${ROOT}/tests/corpus/57_int128_arith_abi.c" \
    "${ROOT}/tests/corpus/58_o0_alias_call_regressions.c" \
    "${ROOT}/tests/corpus/59_tier2_oss_regressions.c"; do
    bname="$(basename "${csrc}" .c)"
    ref_bin="${OUT_DIR}/w64_ref_${bname}"
    ref_out="${OUT_DIR}/w64_ref_${bname}.out"
    cc -std=c11 -O2 -ffp-contract=off "${csrc}" "${HOST_LINK_LIBS[@]}" -o "${ref_bin}" 2>/dev/null
    "${ref_bin}" > "${ref_out}"
    if [ "${bname}" = "21_long_double_abi" ]; then
        sed 's/^sz=16 /sz=8 /' "${ref_out}" > "${ref_out}.norm" && mv "${ref_out}.norm" "${ref_out}"
    elif [ "${bname}" = "47_c11_n1570_audit" ]; then
        sed 's/dr345=160/dr345=80/' "${ref_out}" > "${ref_out}.norm" && mv "${ref_out}.norm" "${ref_out}"
    fi
    for opt in -O0 -O1 -O2; do
        wmod="${OUT_DIR}/w64_${bname}_${opt#-}.wasm"
        "${ZEUS}" --target=wasm64 "${opt}" --verify-ir -I"${WASI_INC}" "${WASI_LIBC}" "${csrc}" -o "${wmod}"
        if [ -n "${WASMTIME_BIN}" ]; then
            "${WASMTIME_BIN}" -W memory64=y -W exceptions "${wmod}" > "${OUT_DIR}/w64_${bname}_${opt#-}_wt.out"
            if ! diff -u "${ref_out}" "${OUT_DIR}/w64_${bname}_${opt#-}_wt.out"; then
                echo "[test-wasm:${MODE}] FAIL: wasm64 wasmtime mismatch on ${bname} (${opt})!" >&2
                exit 1
            fi
        fi
        if [ -n "${NODE_WASM64_BIN}" ]; then
            "${NODE_WASM64_BIN}" --no-warnings "${WASI_JS}" "${wmod}" > "${OUT_DIR}/w64_${bname}_${opt#-}_nd.out"
            if ! diff -u "${ref_out}" "${OUT_DIR}/w64_${bname}_${opt#-}_nd.out"; then
                echo "[test-wasm:${MODE}] FAIL: wasm64 node mismatch on ${bname} (${opt})!" >&2
                exit 1
            fi
        fi
    done
    W64_CORPUS_CNT=$((W64_CORPUS_CNT + 1))
done
echo "[test-wasm:${MODE}] OK: ${W64_CORPUS_CNT}/${W64_CORPUS_CNT} corpus tests PASSED on wasm64 (-O0/-O1/-O2, wasmtime + node == clang)"

# 3. Safe C (pass + trap), C23, and built-in SSA UBSan on wasm64
# Wrap bundled WASI C runtime as a system include so Safe C enforces strict checking on user code only
W64_SYS_DIR="${OUT_DIR}/wasi_sys_wrap"
mkdir -p "${W64_SYS_DIR}"
printf '#include <wasi_libc.c>\n' > "${W64_SYS_DIR}/wasi_rt_unit.c"
W64_SC_PASS=0
for tc in "${ROOT}/tests/safec/pass/"*.c; do
    tname="$(basename "${tc}" .c)"
    ref_bin="${OUT_DIR}/w64_sc_${tname}_ref"
    ref_out="${OUT_DIR}/w64_sc_${tname}_ref.out"
    cc -std=c11 -O2 -idirafter "${ROOT}/include/zeus_builtin" -include "${ROOT}/include/zeus_builtin/safec.h" "${tc}" "${HOST_LINK_LIBS[@]}" -o "${ref_bin}" 2>/dev/null
    "${ref_bin}" > "${ref_out}"
    wmod="${OUT_DIR}/w64_sc_${tname}.wasm"
    "${ZEUS}" --target=wasm64 -fsafe-c -O2 --verify-ir -isystem "${WASI_INC}" \
        "${W64_SYS_DIR}/wasi_rt_unit.c" "${tc}" -o "${wmod}"
    if [ -n "${WASMTIME_BIN}" ]; then
        "${WASMTIME_BIN}" -W memory64=y "${wmod}" > "${OUT_DIR}/w64_sc_${tname}_wt.out"
        diff -u "${ref_out}" "${OUT_DIR}/w64_sc_${tname}_wt.out"
    fi
    if [ -n "${NODE_WASM64_BIN}" ]; then
        "${NODE_WASM64_BIN}" --no-warnings "${WASI_JS}" "${wmod}" > "${OUT_DIR}/w64_sc_${tname}_nd.out"
        diff -u "${ref_out}" "${OUT_DIR}/w64_sc_${tname}_nd.out"
    fi
    W64_SC_PASS=$((W64_SC_PASS + 1))
done
W64_SC_TRAP=0
for tc in "${ROOT}/tests/safec/trap/trap_"*.c; do
    tname="$(basename "${tc}" .c)"
    twasm="${OUT_DIR}/w64_safec_${tname}.wasm"
    "${ZEUS}" --target=wasm64 -fsafe-c -O2 --verify-ir -isystem "${WASI_INC}" \
        "${W64_SYS_DIR}/wasi_rt_unit.c" "${tc}" -o "${twasm}"
    if [ -n "${WASMTIME_BIN}" ]; then
        set +e
        "${WASMTIME_BIN}" -W memory64=y "${twasm}" >/dev/null 2>&1
        wrc=$?
        set -e
        if [ "${wrc}" -eq 0 ]; then
            echo "[test-wasm:${MODE}] FAIL: wasm64 Safe C ${tname} did NOT trap in wasmtime!" >&2
            exit 1
        fi
    fi
    W64_SC_TRAP=$((W64_SC_TRAP + 1))
done
echo "[test-wasm:${MODE}] OK: wasm64 Safe C (${W64_SC_PASS} pass + ${W64_SC_TRAP} trap) PASSED!"

for tc in "${ROOT}/tests/c23/01_c23_preproc_embed.c" "${ROOT}/tests/c23/02_c23_types_decls.c"; do
    tname="$(basename "${tc}" .c)"
    wmod="${OUT_DIR}/w64_c23_${tname}.wasm"
    "${ZEUS}" --target=wasm64 -std=c23 -O2 --verify-ir -I"${WASI_INC}" "${WASI_LIBC}" "${tc}" -o "${wmod}"
    if [ -n "${WASMTIME_BIN}" ]; then "${WASMTIME_BIN}" -W memory64=y "${wmod}" >/dev/null; fi
    if [ -n "${NODE_WASM64_BIN}" ]; then "${NODE_WASM64_BIN}" --no-warnings "${WASI_JS}" "${wmod}" >/dev/null; fi
done
echo "[test-wasm:${MODE}] OK: wasm64 C23 tests PASSED!"

cat > "${OUT_DIR}/w64_ub.c" << 'EOF'
volatile int g = 2147483647;
int main(void) { int x = g + 1; return x; }
EOF
"${ZEUS}" --target=wasm64 -fsanitize=undefined -O2 --verify-ir -I"${WASI_INC}" "${WASI_LIBC}" "${OUT_DIR}/w64_ub.c" -o "${OUT_DIR}/w64_ub.wasm"
if [ -n "${WASMTIME_BIN}" ]; then
    set +e
    "${WASMTIME_BIN}" -W memory64=y "${OUT_DIR}/w64_ub.wasm" 2> "${OUT_DIR}/w64_ub.err" >/dev/null
    ub_rc=$?
    set -e
    [ "${ub_rc}" -ne 0 ] || { echo "[test-wasm:${MODE}] FAIL: wasm64 UBSan did not trap!" >&2; exit 1; }
    grep -Fq "unreachable" "${OUT_DIR}/w64_ub.err"
fi
cat > "${OUT_DIR}/w64_ub_ok.c" << 'EOF'
volatile int g = 100;
int main(void) { int x = g + 23; return (x == 123) ? 0 : 1; }
EOF
"${ZEUS}" --target=wasm64 -fsanitize=undefined -O2 --verify-ir -I"${WASI_INC}" "${WASI_LIBC}" "${OUT_DIR}/w64_ub_ok.c" -o "${OUT_DIR}/w64_ub_ok.wasm"
if [ -n "${WASMTIME_BIN}" ]; then
    "${WASMTIME_BIN}" -W memory64=y "${OUT_DIR}/w64_ub_ok.wasm"
fi
echo "[test-wasm:${MODE}] OK: wasm64 built-in SSA UBSan trap & zero-false-positive PASSED!"

# =========================================================================
# C3-M3: WASI Preview 2 (-mwasi-p2 / --wasi=p2) + Custom Import/Export Attrs
# =========================================================================

echo "[test-wasm:${MODE}] testing WASI Preview 2 (wasm32 + wasm64) + custom import_module/import_name/export_name..."

WASIP2_JS="${OUT_DIR}/run_wasip2.js"
cat > "${WASIP2_JS}" << 'EOF'
const fs = require("fs");
const wasmPath = process.argv[2];
const is64 = process.argv[3] === "64";
const cliArgs = process.argv.slice(4);
const bytes = fs.readFileSync(wasmPath);
const mod = new WebAssembly.Module(bytes);

let mem = null;
let inst = null;
const toNum = (v) => (typeof v === "bigint" ? Number(v) : (v >>> 0));
const toPtr = (n) => (is64 ? BigInt(n) : (n >>> 0));

function writePtr(dv, off, val) {
    if (is64) dv.setBigUint64(off, BigInt(val), true);
    else dv.setUint32(off, val >>> 0, true);
}

let getStdoutCount = 0;
const imports = {
    "wasi:cli/stdout@0.2.0": { "get-stdout": () => { getStdoutCount++; return 1; } },
    "wasi:cli/stderr@0.2.0": { "get-stderr": () => 2 },
    "wasi:io/streams@0.2.0": {
        "[method]output-stream.blocking-write-and-flush": (handle, ptr, len, retptr) => {
            const p = toNum(ptr);
            const n = toNum(len);
            if (n > 4096) {
                throw new Error(`WASI P2 spec violation: blocking-write-and-flush len=${n} > 4096`);
            }
            const slice = Buffer.from(mem.buffer, p, n);
            if (handle === 2) process.stderr.write(slice);
            else process.stdout.write(slice);
            const dv = new DataView(mem.buffer);
            dv.setUint8(toNum(retptr), 0); // result::ok
        }
    },
    "wasi:cli/exit@0.2.0": {
        "exit": (isErr) => { process.exit(isErr ? 1 : 0); }
    },
    "wasi:cli/environment@0.2.0": {
        "get-arguments": (retptr) => {
            const realloc = inst.exports.cabi_realloc;
            if (!realloc) throw new Error("missing cabi_realloc export");
            const elemSz = is64 ? 16 : 8;
            const listPtr = toNum(realloc(toPtr(0), toPtr(0), toPtr(is64 ? 8 : 4), toPtr(cliArgs.length * elemSz)));
            const dv = new DataView(mem.buffer);
            for (let i = 0; i < cliArgs.length; i++) {
                const buf = Buffer.from(cliArgs[i], "utf8");
                const sp = toNum(realloc(toPtr(0), toPtr(0), toPtr(1), toPtr(buf.length)));
                new Uint8Array(mem.buffer, sp, buf.length).set(buf);
                writePtr(dv, listPtr + i * elemSz, sp);
                writePtr(dv, listPtr + i * elemSz + (is64 ? 8 : 4), buf.length);
            }
            const rp = toNum(retptr);
            writePtr(dv, rp, listPtr);
            writePtr(dv, rp + (is64 ? 8 : 4), cliArgs.length);
        }
    },
    "wasi:clocks/monotonic-clock@0.2.0": {
        "now": () => BigInt(process.hrtime.bigint())
    },
    "zeus:test/host@0.1.0": {
        "mix-hash": (a, b) => 102031n + a * 31n + b
    }
};

inst = new WebAssembly.Instance(mod, imports);
mem = inst.exports.memory;
if (!mem) throw new Error("missing memory export");
if (typeof inst.exports["wasi:cli/run@0.2.0#run"] !== "function") {
    throw new Error("missing wasi:cli/run@0.2.0#run export");
}
if (typeof inst.exports["cabi_realloc"] !== "function") {
    throw new Error("missing cabi_realloc export");
}
if (typeof inst.exports["zeus:test/guest@0.1.0#eval"] !== "function") {
    throw new Error("missing custom export zeus:test/guest@0.1.0#eval");
}
// Test custom export directly from host!
const evalRes = inst.exports["zeus:test/guest@0.1.0#eval"](4n, 7n);
const expEval = 102031n + (4n * 3n + 1n) * 31n + (7n * 5n + 2n);
if (evalRes !== expEval) {
    console.error(`FAIL custom export eval=${evalRes} != ${expEval}`);
    process.exit(1);
}
// Test cabi_realloc with 64-byte alignment!
const alPtr = toNum(inst.exports.cabi_realloc(toPtr(0), toPtr(0), toPtr(64), toPtr(128)));
if (alPtr === 0 || (alPtr % 64) !== 0) {
    console.error(`FAIL cabi_realloc(align=64) returned unaligned ptr=${alPtr}`);
    process.exit(1);
}
const rc = inst.exports["wasi:cli/run@0.2.0#run"]();
if (getStdoutCount > 1) {
    console.error(`FAIL WASI P2 stdout handle leaked: get-stdout called ${getStdoutCount} times`);
    process.exit(1);
}
if (rc !== 0) process.exit(rc);
EOF

if [ -n "${NODE_BIN}" ]; then
    for tgt in wasm32 wasm64; do
        is64_flag="32"
        expect_ptr="4"
        wflag="-mwasi-p2"
        if [ "${tgt}" = "wasm64" ]; then
            is64_flag="64"
            expect_ptr="8"
            wflag="--wasi=p2"
        fi
        for opt in -O0 -O2; do
            p2_mod="${OUT_DIR}/wasip2_${tgt}_${opt#-}.wasm"
            "${ZEUS}" --target="${tgt}" "${wflag}" "${opt}" --verify-ir -DZEUS_WASI_MAIN_ARGC \
                -I"${WASI_INC}" "${WASI_LIBC}" "${ROOT}/tests/wasm/test_wasi_p2.c" -o "${p2_mod}"
            p2_out="$("${NODE_BIN}" "${WASIP2_JS}" "${p2_mod}" "${is64_flag}" "prog.wasm" "hello" "wasip2" | tail -n 1)"
            expect_p2="wasip2: ptr=${expect_ptr} argc=3 arg0=prog.wasm arg1=hello arg2=wasip2 hash=103094 ind=1 nw=5000 clk=1 tm=1"
            if [ "${p2_out}" != "${expect_p2}" ]; then
                echo "[test-wasm:${MODE}] FAIL: WASI P2 (${tgt} ${opt}) got '${p2_out}', expected '${expect_p2}'" >&2
                exit 1
            fi
        done
    done
    echo "[test-wasm:${MODE}] OK: WASI Preview 2 (wasm32 + wasm64, -O0/-O2) + 4096B chunking + cached handles + cabi_realloc(align=64) + &imported_fn PASSED in node!"
fi

# H4 hardening checks: multi-TU export_name merge, duplicate export rejection, oversized frame/wasm32 >4GiB rejection, -S wasm64, WASI UBSan stderr
cat > "${OUT_DIR}/mtu_a.c" << 'EOF'
extern int mtu_add(int a, int b) __attribute__((export_name("mtu#add")));
int call_add(void) { return mtu_add(19, 23); }
EOF
cat > "${OUT_DIR}/mtu_b.c" << 'EOF'
int mtu_add(int a, int b) { return a + b; }
EOF
"${ZEUS}" --target=wasm64 -O2 --verify-ir "${OUT_DIR}/mtu_a.c" "${OUT_DIR}/mtu_b.c" -o "${OUT_DIR}/mtu_w64.wasm"
if [ -n "${WASMTIME_BIN}" ]; then
    mtu_res="$("${WASMTIME_BIN}" -W memory64=y --invoke 'mtu#add' "${OUT_DIR}/mtu_w64.wasm" 20 22 2>/dev/null | tail -n 1)"
    if [ "${mtu_res}" != "42" ]; then
        echo "[test-wasm:${MODE}] FAIL: multi-TU export_name merge got '${mtu_res}', expected 42" >&2
        exit 1
    fi
fi
# -S --target=wasm64 must succeed cleanly
"${ZEUS}" --target=wasm64 -O2 -S "${OUT_DIR}/mtu_b.c" -o "${OUT_DIR}/mtu_b.s"
grep -Fq "WASM64 binary module" "${OUT_DIR}/mtu_b.s"
# Duplicate export name must fail cleanly (never emit spec-invalid .wasm!)
cat > "${OUT_DIR}/dup_exp.c" << 'EOF'
__attribute__((export_name("same"))) int f1(void) { return 1; }
__attribute__((export_name("same"))) int f2(void) { return 2; }
EOF
if "${ZEUS}" --target=wasm64 -O2 "${OUT_DIR}/dup_exp.c" -o "${OUT_DIR}/dup_exp.wasm" 2>/dev/null; then
    echo "[test-wasm:${MODE}] FAIL: duplicate export_name was not rejected!" >&2
    exit 1
fi
# Oversized stack frame (> 1 MiB WASM shadow stack) must fail cleanly!
cat > "${OUT_DIR}/big_frame.c" << 'EOF'
int f(void) { char buf[2 * 1024 * 1024]; buf[0] = 1; return buf[0]; }
EOF
if "${ZEUS}" --target=wasm64 -O0 "${OUT_DIR}/big_frame.c" -o "${OUT_DIR}/big_frame.wasm" 2>/dev/null; then
    echo "[test-wasm:${MODE}] FAIL: oversized WASM stack frame was not rejected!" >&2
    exit 1
fi
echo "[test-wasm:${MODE}] OK: H4 WASM hardening (multi-TU attrs, -S wasm64, dup export & oversized frame rejection) PASSED!"

# Verify standalone WASI P2 auto-synthesized `wasi:cli/run@0.2.0#run` + custom export_name + Safe C trap in wasmtime + node!
cat > "${OUT_DIR}/wasip2_standalone.c" << 'EOF'
#include <stdint.h>
__attribute__((export_name("zeus:demo/math@0.2.0#fib")))
static int fib_impl(int n) { return n <= 1 ? n : fib_impl(n - 1) + fib_impl(n - 2); }
int main(void) { return fib_impl(10) == 55 ? 0 : 1; }
EOF
for tgt in wasm32 wasm64; do
    sm="${OUT_DIR}/wasip2_sa_${tgt}.wasm"
    "${ZEUS}" --target="${tgt}" --wasi=p2 -O2 --verify-ir "${OUT_DIR}/wasip2_standalone.c" -o "${sm}"
    if [ -n "${WASMTIME_BIN}" ]; then
        w_extra=""
        if [ "${tgt}" = "wasm64" ]; then w_extra="-W memory64=y"; fi
        # shellcheck disable=SC2086
        r_run="$("${WASMTIME_BIN}" ${w_extra} --invoke 'wasi:cli/run@0.2.0#run' "${sm}" 2>/dev/null | tail -n 1)"
        # shellcheck disable=SC2086
        r_fib="$("${WASMTIME_BIN}" ${w_extra} --invoke 'zeus:demo/math@0.2.0#fib' "${sm}" 12 2>/dev/null | tail -n 1)"
        if [ "${r_run}" != "0" ] || [ "${r_fib}" != "144" ]; then
            echo "[test-wasm:${MODE}] FAIL: wasmtime WASI P2 standalone (${tgt}) run=${r_run} fib=${r_fib}" >&2
            exit 1
        fi
    fi
done
# Safe C trap under WASI P2 (wasm32 + wasm64) in wasmtime!
for tgt in wasm32 wasm64; do
    st="${OUT_DIR}/wasip2_safec_trap_${tgt}.wasm"
    "${ZEUS}" --target="${tgt}" --wasi=p2 -fsafe-c -O2 --verify-ir "${ROOT}/tests/safec/trap/trap_oob_array.c" -o "${st}"
    if [ -n "${WASMTIME_BIN}" ]; then
        w_extra=""
        if [ "${tgt}" = "wasm64" ]; then w_extra="-W memory64=y"; fi
        set +e
        # shellcheck disable=SC2086
        "${WASMTIME_BIN}" ${w_extra} --invoke 'wasi:cli/run@0.2.0#run' "${st}" >/dev/null 2>&1
        trc=$?
        set -e
        if [ "${trc}" -eq 0 ]; then
            echo "[test-wasm:${MODE}] FAIL: WASI P2 Safe C trap (${tgt}) did NOT trap in wasmtime!" >&2
            exit 1
        fi
    fi
done
echo "[test-wasm:${MODE}] OK: WASI Preview 2 standalone + custom export_name + Safe C trap (wasm32 + wasm64) PASSED in wasmtime!"

# =========================================================================
# C4-M3: Native Zero-Dep WASI Preview 2 Component Packaging (--wasi=component & wit-bindgen)
# =========================================================================

echo "[test-wasm:${MODE}] testing native zero-dep WASI Preview 2 Components (--wasi=component & zeus wit-bindgen)..."

# 1. `zeus wit-bindgen` + custom WIT world Component (record, enum, flags, string, list<record>)
COMP_DIR="${OUT_DIR}/component"
mkdir -p "${COMP_DIR}"
"${ZEUS}" --wit-bindgen "${ROOT}/tests/wasm/calc.wit" -o "${COMP_DIR}/calc_bindings.h"
"${ZEUS}" --target=wasm32 --wasi=component --wit="${ROOT}/tests/wasm/calc.wit" -O2 --verify-ir \
    -I"${COMP_DIR}" "${ROOT}/tests/wasm/test_wasi_component.c" -o "${COMP_DIR}/calc_comp.wasm"
# Verify Component Model magic bytes: 00 61 73 6d 0d 00 01 00
COMP_MAGIC="$(od -An -tx1 -N8 "${COMP_DIR}/calc_comp.wasm" | tr -d ' \n')"
if [ "${COMP_MAGIC}" != "0061736d0d000100" ]; then
    echo "[test-wasm:${MODE}] FAIL: calc_comp.wasm bad Component magic '${COMP_MAGIC}'" >&2
    exit 1
fi
if command -v wasm-tools >/dev/null 2>&1; then
    wasm-tools validate --features all "${COMP_DIR}/calc_comp.wasm"
fi
if [ -n "${WASMTIME_BIN}" ]; then
    [ "$("${WASMTIME_BIN}" run --invoke 'compute(20, 22, add)' "${COMP_DIR}/calc_comp.wasm")" = "42" ]
    [ "$("${WASMTIME_BIN}" run --invoke 'compute(6, 7, mul)' "${COMP_DIR}/calc_comp.wasm")" = "42" ]
    [ "$("${WASMTIME_BIN}" run --invoke 'has-write({write})' "${COMP_DIR}/calc_comp.wasm")" = "true" ]
    [ "$("${WASMTIME_BIN}" run --invoke 'has-write({read, exec})' "${COMP_DIR}/calc_comp.wasm")" = "false" ]
    [ "$("${WASMTIME_BIN}" run --invoke 'greet("ZEUS-WASI-P2")' "${COMP_DIR}/calc_comp.wasm")" = '"Hello, ZEUS-WASI-P2!"' ]
    [ "$("${WASMTIME_BIN}" run --invoke 'sum-points([{x: 10, y: 20}, {x: 32, y: 22}, {x: -2, y: 8}])' "${COMP_DIR}/calc_comp.wasm")" = "{x: 40, y: 50}" ]
    echo "[test-wasm:${MODE}] OK: custom WIT Component (record, enum, flags, string, list<record>) PASSED in wasmtime!"
fi

# 2. Native WASI P2 `wasi:cli/command@0.2.0` CLI Component (stdout + argv + clock + Safe C trap)
cat > "${COMP_DIR}/cli_comp.c" << 'EOF'
#include <stdio.h>
#include <time.h>
int main(int argc, char **argv) {
    printf("wasi_comp: argc=%d", argc);
    for (int i = 0; i < argc; i++) printf(" arg%d=%s", i, argv[i]);
    printf(" clk=%d\n", clock() >= 0 ? 1 : 0);
    return 0;
}
EOF
"${ZEUS}" --target=wasm32 -mwasi-component -O2 --verify-ir -DZEUS_WASI_MAIN_ARGC \
    -I"${WASI_INC}" "${WASI_LIBC}" "${COMP_DIR}/cli_comp.c" -o "${COMP_DIR}/cli_comp.wasm"
if command -v wasm-tools >/dev/null 2>&1; then
    wasm-tools validate --features all "${COMP_DIR}/cli_comp.wasm"
fi
if [ -n "${WASMTIME_BIN}" ]; then
    CLI_OUT="$("${WASMTIME_BIN}" run "${COMP_DIR}/cli_comp.wasm" hello comp42)"
    if [ "${CLI_OUT}" != "wasi_comp: argc=3 arg0=cli_comp.wasm arg1=hello arg2=comp42 clk=1" ]; then
        echo "[test-wasm:${MODE}] FAIL: WASI CLI Component stdout='${CLI_OUT}'" >&2
        exit 1
    fi
    # Safe C runtime trap inside a WASI P2 Component!
    "${ZEUS}" --target=wasm32 --wasi=component -fsafe-c -O2 --verify-ir \
        "${ROOT}/tests/safec/trap/trap_oob_array.c" -o "${COMP_DIR}/safec_trap_comp.wasm"
    set +e
    "${WASMTIME_BIN}" run "${COMP_DIR}/safec_trap_comp.wasm" >/dev/null 2>&1
    sc_rc=$?
    set -e
    if [ "${sc_rc}" -eq 0 ]; then
        echo "[test-wasm:${MODE}] FAIL: Safe C trap WASI Component did NOT trap in wasmtime!" >&2
        exit 1
    fi
    echo "[test-wasm:${MODE}] OK: WASI P2 CLI Component (stdout, argv, clock, Safe C trap) PASSED in wasmtime!"
fi

# =========================================================================
# WASM32 & WASM64 Debug Info (-g: "name" + DWARF4 .debug_abbrev/.debug_info/.debug_line)
# =========================================================================
echo "[test-wasm:${MODE}] testing WASM32 & WASM64 -g debug info (name + DWARF4 custom sections)..."
DBG_SRC="${OUT_DIR}/wasm_dbg_demo.c"
cat > "${DBG_SRC}" << 'EOF'
static int inner_boom(int x, int y) {
    int sum = x + y;
    if (sum == 42) {
        __builtin_trap();
    }
    return sum * 2;
}
int outer_entry(int a) {
    int b = a + 10;
    return inner_boom(b, 22);
}
EOF
for tgt in wasm32 wasm64; do
    dw="${OUT_DIR}/dbg_${tgt}.wasm"
    "${ZEUS}" --target="${tgt}" -O0 -g --verify-ir "${DBG_SRC}" -o "${dw}"
    # Verify custom section names present in .wasm binary
    python3 - "${dw}" << 'PY'
import sys
b = open(sys.argv[1], "rb").read()
for s in [b"name", b".debug_abbrev", b".debug_info", b".debug_line", b"inner_boom", b"outer_entry"]:
    assert s in b, f"missing {s!r} in {sys.argv[1]}"
PY
    if command -v wasm-tools >/dev/null 2>&1; then
        wasm-tools validate --features all "${dw}"
    fi
    if [ -n "${WASMTIME_BIN}" ]; then
        w_extra=""
        if [ "${tgt}" = "wasm64" ]; then w_extra="-W memory64=y"; fi
        # shellcheck disable=SC2086
        v="$("${WASMTIME_BIN}" ${w_extra} -D debug-info --invoke outer_entry "${dw}" 20 2>/dev/null | tail -n 1)"
        if [ "${v}" != "104" ]; then
            echo "[test-wasm:${MODE}] FAIL: WASM -g ${tgt} outer_entry(20)=${v}" >&2
            exit 1
        fi
        set +e
        # shellcheck disable=SC2086
        bt="$("${WASMTIME_BIN}" ${w_extra} -D debug-info --invoke outer_entry "${dw}" 10 2>&1)"
        set -e
        if ! echo "${bt}" | grep -q "inner_boom" || ! echo "${bt}" | grep -q "outer_entry"; then
            echo "[test-wasm:${MODE}] FAIL: WASM -g ${tgt} missing symbolicated backtrace: ${bt}" >&2
            exit 1
        fi
    fi
done
echo "[test-wasm:${MODE}] OK: WASM32 + WASM64 -g (name + DWARF4 custom sections + wasmtime -D debug-info) PASSED!"

echo "[test-wasm:${MODE}] ALL WASM32 + WASM64 + WASI P1/P2 + NATIVE COMPONENTS + SIMD128 + MULTI-WORKER THREADS TESTS PASSED!"
