#!/usr/bin/env bash
set -euo pipefail

# Real-world OSS Gauntlet on WebAssembly (wasm32 & wasm64 via WASI Preview 1 + wasmtime):
# Differential-tests unmodified upstream OSS libraries against native host clang -O2:
#   1. cJSON        (JSON parse/serialize/DOM traversal)
#   2. zlib 1.3.1   (11-TU deflate/inflate + CRC32/Adler32)
#   3. Lua 5.4.7    (full 33-TU embedded VM + Wasm EH setjmp/longjmp via -W exceptions)
#   4. zstd 1.5.7   (full libzstd compress/decompress roundtrip)
#   5. SQLite 3     (260k LOC + FTS5 + RTREE + JSON1 + Recursive CTE, in-memory VFS)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ROOT}/build/${MODE}/zeus"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
WASMTIME_BIN="${WASMTIME_BIN:-$(command -v wasmtime || true)}"
CORPORA="${CORPORA:-../../REFS/corpora}"
WASI_INC="${ROOT}/include/zeus_wasi"
WASI_LIBC="${WASI_INC}/wasi_libc.c"
OUT_DIR="${ROOT}/build/${MODE}/wasm_oss"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

if [ -z "${WASMTIME_BIN}" ]; then
    echo "[test-oss-wasm] SKIP: wasmtime not found in PATH" >&2
    exit 0
fi

if [ ! -d "${CORPORA}/cjson" ] || [ ! -d "${CORPORA}/zlib" ] || [ ! -d "${CORPORA}/lua" ] || \
   [ ! -d "${CORPORA}/zstd" ] || [ ! -d "${CORPORA}/sqlite" ]; then
    echo "[test-oss-wasm] SKIP: OSS corpora not found under ${CORPORA}" >&2
    exit 0
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

run_wasm_oss_case() {
    local name="$1"; shift
    local wt_flags="$1"; shift
    local cflags="$1"; shift
    local ref_out="${OUT_DIR}/${name}_ref.out"
    local ref_bin="${OUT_DIR}/${name}_ref"

    # shellcheck disable=SC2086
    "${REF_CC}" -std=c11 -O2 -ffp-contract=off -w ${cflags} "$@" -lm -o "${ref_bin}"
    "${ref_bin}" > "${ref_out}"

    for tgt in wasm32 wasm64; do
        local wasm_file="${OUT_DIR}/${name}_${tgt}.wasm"
        local wt_out="${OUT_DIR}/${name}_${tgt}.out"
        local extra_wt="${wt_flags}"
        if [ "${tgt}" = "wasm64" ]; then
            extra_wt="-W memory64 ${extra_wt}"
        fi

        local t0 t1 ms
        t0="$(python3 -c 'import time; print(int(time.time()*1000))')"
        # shellcheck disable=SC2086
        "${ZEUS}" --target="${tgt}" -O2 --verify-ir -I"${WASI_INC}" ${cflags} "${WASI_LIBC}" "$@" -o "${wasm_file}"
        t1="$(python3 -c 'import time; print(int(time.time()*1000))')"
        ms=$((t1 - t0))

        # shellcheck disable=SC2086
        "${WASMTIME_BIN}" ${extra_wt} "${wasm_file}" > "${wt_out}"
        if ! diff -u "${ref_out}" "${wt_out}"; then
            echo "[test-oss-wasm] FAIL: ${name} (${tgt}) output mismatch vs ${REF_CC} -O2!" >&2
            exit 1
        fi
        echo "[test-oss-wasm] OK: ${name} (${tgt}, ${ms}ms) == ${REF_CC} -O2 ($(tr '\n' ' ' < "${wt_out}" | sed 's/ $//'))"
    done
}

# 1. cJSON
cat > "${OUT_DIR}/cjson_drv.c" << 'EOF'
#include "cJSON.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    cJSON *root = cJSON_Parse("{\"compiler\":\"zeus\",\"nums\":[3,1,4,1,5,9],\"nested\":{\"ok\":true}}");
    if (!root) return 1;
    cJSON *arr = cJSON_GetObjectItem(root, "nums");
    int sum = 0;
    cJSON *it = NULL;
    cJSON_ArrayForEach(it, arr) { sum += it->valueint; }
    char *s = cJSON_PrintUnformatted(root);
    printf("cjson sum=%d len=%zu\n", sum, s ? strlen(s) : 0u);
    cJSON_free(s);
    cJSON_Delete(root);
    return 0;
}
EOF
run_wasm_oss_case "cjson" "" "-I${CORPORA}/cjson" "${CORPORA}/cjson/cJSON.c" "${OUT_DIR}/cjson_drv.c"

# 2. zlib 1.3.1
cat > "${OUT_DIR}/zlib_drv.c" << 'EOF'
#include "zlib.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    char src[4096];
    for (int i = 0; i < 4096; i++) src[i] = (char)((i * 31 + (i / 13) * 7) & 0x7f);
    unsigned char comp[8192];
    uLongf clen = sizeof(comp);
    if (compress2(comp, &clen, (const Bytef *)src, sizeof(src), 6) != Z_OK) return 1;
    char dec[4096];
    uLongf dlen = sizeof(dec);
    if (uncompress((Bytef *)dec, &dlen, comp, clen) != Z_OK) return 2;
    if (dlen != sizeof(src) || memcmp(src, dec, sizeof(src)) != 0) return 3;
    printf("zlib clen=%lu crc=%08lx adler=%08lx\n",
           (unsigned long)clen,
           (unsigned long)crc32(0u, (const Bytef *)dec, sizeof(dec)),
           (unsigned long)adler32(1u, (const Bytef *)dec, sizeof(dec)));
    return 0;
}
EOF
ZLIB_SRCS=()
for f in adler32.c compress.c crc32.c deflate.c infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c; do
    ZLIB_SRCS+=("${CORPORA}/zlib/${f}")
done
run_wasm_oss_case "zlib" "" "-I${CORPORA}/zlib" "${ZLIB_SRCS[@]}" "${OUT_DIR}/zlib_drv.c"

# 3. Lua 5.4.7 (embedded VM + Wasm EH setjmp/longjmp via -W exceptions)
cat > "${OUT_DIR}/lua_drv.c" << 'EOF'
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include <stdio.h>
int main(void) {
    lua_State *L = luaL_newstate();
    if (!L) return 1;
    luaL_openlibs(L);
    const char *code =
        "local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end\n"
        "local t = {9,3,7,1,8,2,6,4,5}; table.sort(t)\n"
        "local ok, err = pcall(function() error('boom') end)\n"
        "assert(not ok and string.find(err, 'boom'))\n"
        "local s = string.pack('<I4i2z', 12345678, -321, 'zeus-wasm')\n"
        "local a, b, c = string.unpack('<I4i2z', s)\n"
        "print(string.format('fib=%d sort=%s pack=%d,%d,%s utf8=%d',\n"
        "  fib(25), table.concat(t), a, b, c, utf8.len('ok')))\n";
    if (luaL_dostring(L, code) != LUA_OK) {
        fprintf(stderr, "lua err: %s\n", lua_tostring(L, -1));
        lua_close(L);
        return 2;
    }
    lua_close(L);
    return 0;
}
EOF
LUA_SRCS=()
for f in "${CORPORA}/lua/src/"*.c; do
    base="$(basename "${f}")"
    case "${base}" in
        lua.c|luac.c|onelua.c) continue ;;
    esac
    LUA_SRCS+=("${f}")
done
run_wasm_oss_case "lua54" "-W exceptions" "-I${CORPORA}/lua/src" "${LUA_SRCS[@]}" "${OUT_DIR}/lua_drv.c"

# 4. zstd 1.5.7
cat > "${OUT_DIR}/zstd_drv.c" << 'EOF'
#include "zstd.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    char src[8192];
    for (int i = 0; i < 8192; i++) src[i] = (char)((i * 73 + (i / 17) * 19) & 0x7f);
    char comp[16384], dec[8192];
    size_t csz = ZSTD_compress(comp, sizeof(comp), src, sizeof(src), 3);
    if (ZSTD_isError(csz)) { printf("CERR %s\n", ZSTD_getErrorName(csz)); return 1; }
    size_t dsz = ZSTD_decompress(dec, sizeof(dec), comp, csz);
    if (ZSTD_isError(dsz) || dsz != sizeof(src) || memcmp(src, dec, sizeof(src)) != 0) return 2;
    printf("zstd csz=%zu dsz=%zu\n", csz, dsz);
    return 0;
}
EOF
ZSTD_SRCS=()
for sd in common compress decompress; do
    for f in "${CORPORA}/zstd/lib/${sd}/"*.c; do
        ZSTD_SRCS+=("${f}")
    done
done
run_wasm_oss_case "zstd" "" "-I${CORPORA}/zstd/lib -I${CORPORA}/zstd/lib/common -DZSTD_DISABLE_ASM=1 -DZSTD_NO_INTRINSICS=1" \
    "${ZSTD_SRCS[@]}" "${OUT_DIR}/zstd_drv.c"

# 5. SQLite 3 (260k LOC + FTS5 + RTREE + JSON1 + Recursive CTE, pure-C11 in-memory VFS)
cat > "${OUT_DIR}/sqlite_drv.c" << 'EOF'
#include "sqlite3.h"
#include <stdio.h>
#include <string.h>

static int mem_open(sqlite3_vfs *v, const char *n, sqlite3_file *f, int fl, int *ofl) {
    (void)v; (void)n; (void)f; (void)fl; (void)ofl; return SQLITE_CANTOPEN;
}
static int mem_del(sqlite3_vfs *v, const char *n, int s) { (void)v; (void)n; (void)s; return SQLITE_OK; }
static int mem_acc(sqlite3_vfs *v, const char *n, int f, int *r) { (void)v; (void)n; (void)f; *r = 0; return SQLITE_OK; }
static int mem_full(sqlite3_vfs *v, const char *n, int no, char *o) {
    (void)v; (void)no; strncpy(o, n ? n : "", (size_t)no - 1u); o[no - 1] = '\0'; return SQLITE_OK;
}
static int mem_rand(sqlite3_vfs *v, int n, char *o) {
    (void)v;
    for (int i = 0; i < n; i++) o[i] = (char)((i * 37 + 13) & 0xff);
    return n;
}
static int mem_sleep(sqlite3_vfs *v, int us) { (void)v; (void)us; return 0; }
static int mem_time(sqlite3_vfs *v, double *t) { (void)v; *t = 2460000.5; return SQLITE_OK; }
static int mem_time64(sqlite3_vfs *v, sqlite3_int64 *t) { (void)v; *t = 2460000LL * 86400000LL; return SQLITE_OK; }

int sqlite3_os_init(void) {
    static sqlite3_vfs vfs = {
        3, 0, 256, NULL, "zeus_mem", NULL,
        mem_open, mem_del, mem_acc, mem_full,
        NULL, NULL, NULL, NULL,
        mem_rand, mem_sleep, mem_time, NULL, mem_time64,
        NULL, NULL, NULL
    };
    return sqlite3_vfs_register(&vfs, 1);
}
int sqlite3_os_end(void) { return SQLITE_OK; }

static int cb(void *ud, int ncols, char **vals, char **cols) {
    (void)ud; (void)cols;
    for (int i = 0; i < ncols; i++) {
        printf("%s%s", vals[i] ? vals[i] : "NULL", (i + 1 < ncols) ? "|" : "\n");
    }
    return 0;
}

int main(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 1;
    const char *sql =
        "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<10) "
        "SELECT SUM(x) FROM c;"
        "SELECT json_extract('{\"k\":[10,77,99]}', '$.k[1]');"
        "CREATE VIRTUAL TABLE d USING fts5(t);"
        "INSERT INTO d VALUES('alpha'),('beta'),('gamma'),('delta');"
        "SELECT group_concat(t) FROM (SELECT t FROM d ORDER BY t);"
        "CREATE VIRTUAL TABLE r USING rtree(id, x0, x1, y0, y1);"
        "INSERT INTO r VALUES(1,0,10,0,10),(2,5,15,5,15),(3,20,30,20,30);"
        "SELECT COUNT(*) FROM r WHERE x1 >= 6 AND x0 <= 8;"
        "CREATE TABLE kv(k TEXT, v INT); INSERT INTO kv VALUES('a',10),('a',20);"
        "SELECT SUM(v) FROM kv WHERE k='a';";
    char *err = NULL;
    if (sqlite3_exec(db, sql, cb, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "sqlite err: %s\n", err ? err : "?");
        return 2;
    }
    sqlite3_close(db);
    return 0;
}
EOF
run_wasm_oss_case "sqlite3" "" \
    "-I${CORPORA}/sqlite -DSQLITE_OS_OTHER=1 -DSQLITE_THREADSAFE=0 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_TEMP_STORE=3" \
    "${CORPORA}/sqlite/sqlite3.c" "${OUT_DIR}/sqlite_drv.c"

echo "[test-oss-wasm] ALL 5 REAL-WORLD OSS LIBRARIES PASSED ON BOTH wasm32 AND wasm64 (cJSON, zlib, Lua 5.4, zstd, SQLite 3 260k LOC)!"
