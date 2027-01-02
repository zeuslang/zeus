#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ZEUS:-${ROOT}/build/${MODE}/zeus}"
CORPORA_DIR="${CORPORA_DIR:-../../REFS/corpora}"
if [ -d "${CORPORA_DIR}" ]; then
    CORPORA_DIR="$(cd "${CORPORA_DIR}" && pwd)"
fi
OUT_DIR="${ROOT}/build/${MODE}/oss_tests"
HOST_OS="$(uname -s)"
REF_CC="${REF_CC:-$(command -v clang || command -v cc || command -v gcc)}"
if [ "${HOST_OS}" = "Darwin" ]; then
    LUA_PLAT_DEF="-DLUA_USE_MACOSX"
    LUA55_RL_LIB="-lreadline"
else
    LUA_PLAT_DEF="-DLUA_USE_POSIX"
    LUA55_RL_LIB=""
fi

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

if [ ! -d "${CORPORA_DIR}/cjson" ] || [ ! -d "${CORPORA_DIR}/zlib" ] || \
   [ ! -d "${CORPORA_DIR}/stb" ] || [ ! -d "${CORPORA_DIR}/lua" ] || \
   [ ! -d "${CORPORA_DIR}/lua55" ] || [ ! -d "${CORPORA_DIR}/sqlite" ] || \
   [ ! -d "${CORPORA_DIR}/cpython" ]; then
    echo "[test-oss] ERROR: corpora missing under ${CORPORA_DIR} (expected cjson, zlib, stb, lua, lua55, sqlite, cpython)" >&2
    exit 1
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

echo "=== [test-oss] 1/7: cJSON (test.c + 18 core Unity + 3 cJSON_Utils suites) ==="
CJSON_CORE_TESTS=(
    parse_examples parse_number parse_hex4 parse_string parse_array parse_object
    parse_value print_string print_number print_array print_object print_value
    misc_tests parse_with_opts compare_tests cjson_add readme_examples minify_tests
)
CJSON_UTILS_TESTS=(misc_utils_tests old_utils_tests json_patch_tests)

for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/cjson_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -std=c11 -O2 -w)
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
    fi
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -c "${CORPORA_DIR}/cjson/cJSON.c" -o "${d}/cJSON.o"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -c "${CORPORA_DIR}/cjson/cJSON_Utils.c" -o "${d}/cJSON_Utils.o"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -I"${CORPORA_DIR}/cjson/tests/unity/src" \
        -D"UNITY_WEAK_ATTRIBUTE=__attribute__((weak))" \
        -c "${CORPORA_DIR}/cjson/tests/unity/src/unity.c" -o "${d}/unity.o"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -c "${CORPORA_DIR}/cjson/test.c" -o "${d}/test.o"
    "${REF_CC}" "${d}/cJSON.o" "${d}/test.o" -lm -o "${d}/test_bin"
    "${d}/test_bin" > "${d}/test.out"

    for t in "${CJSON_CORE_TESTS[@]}"; do
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -I"${CORPORA_DIR}/cjson/tests/unity/src" \
            -I"${CORPORA_DIR}/cjson/tests" -c "${CORPORA_DIR}/cjson/tests/${t}.c" -o "${d}/${t}.o"
        "${REF_CC}" "${d}/unity.o" "${d}/${t}.o" -lm -o "${d}/${t}"
        (cd "${CORPORA_DIR}/cjson/tests" && "${d}/${t}") > "${d}/${t}.out"
    done
    for t in "${CJSON_UTILS_TESTS[@]}"; do
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -I"${CORPORA_DIR}/cjson/tests/unity/src" \
            -I"${CORPORA_DIR}/cjson/tests" -c "${CORPORA_DIR}/cjson/tests/${t}.c" -o "${d}/${t}.o"
        if grep -q "cJSON_Utils.c" "${CORPORA_DIR}/cjson/tests/${t}.c"; then
            "${REF_CC}" "${d}/unity.o" "${d}/${t}.o" -lm -o "${d}/${t}"
        else
            "${REF_CC}" "${d}/unity.o" "${d}/cJSON_Utils.o" "${d}/${t}.o" -lm -o "${d}/${t}"
        fi
        (cd "${CORPORA_DIR}/cjson/tests" && "${d}/${t}") > "${d}/${t}.out"
    done
done
diff -u "${OUT_DIR}/cjson_clang_o2/test.out" "${OUT_DIR}/cjson_zeus_o0/test.out"
diff -u "${OUT_DIR}/cjson_clang_o2/test.out" "${OUT_DIR}/cjson_zeus_o2/test.out"
echo "[test-oss] OK: cJSON (test.c + 21 Unity suites, -O0 & -O2 == clang -O2)"

echo "=== [test-oss] 2/7: zlib (15 files + example + infcover + multi-level roundtrip) ==="
ZLIB_SRCS=(
    adler32.c compress.c crc32.c deflate.c gzclose.c gzlib.c gzread.c gzwrite.c
    infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c
)
cat > "${OUT_DIR}/zlib_roundtrip.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "zlib.h"

int main(void) {
    const size_t N = 65536;
    unsigned char *src = (unsigned char *)malloc(N);
    unsigned char *cmp = (unsigned char *)malloc(N + 4096);
    unsigned char *dst = (unsigned char *)malloc(N);
    if (!src || !cmp || !dst) return 1;
    uint32_t st = 0x12345678u;
    for (size_t i = 0; i < N; i++) {
        if ((i & 63u) < 40u) {
            src[i] = (unsigned char)('A' + (i % 7u));
        } else {
            st = st * 1664525u + 1013904223u;
            src[i] = (unsigned char)(st >> 24);
        }
    }
    uLong ref_crc = crc32(0L, src, (uInt)N);
    uLong ref_adl = adler32(0L, src, (uInt)N);
    for (int lvl = 0; lvl <= 9; lvl++) {
        uLongf clen = (uLongf)(N + 4096);
        int rc = compress2(cmp, &clen, src, (uLong)N, lvl);
        if (rc != Z_OK) { fprintf(stderr, "compress2 lvl=%d rc=%d\n", lvl, rc); return 2; }
        uLongf dlen = (uLongf)N;
        rc = uncompress(dst, &dlen, cmp, clen);
        if (rc != Z_OK || dlen != N || memcmp(src, dst, N) != 0) {
            fprintf(stderr, "uncompress lvl=%d failed rc=%d\n", lvl, rc);
            return 3;
        }
        printf("lvl=%d clen=%lu crc=%08lx adl=%08lx\n",
               lvl, (unsigned long)clen, (unsigned long)ref_crc, (unsigned long)ref_adl);
    }
    free(src); free(cmp); free(dst);
    return 0;
}
EOF

for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/zlib_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -std=c11 -O2 -w)
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
    fi
    objs=()
    for f in "${ZLIB_SRCS[@]}"; do
        "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/${f}" -o "${d}/${f}.o"
        objs+=("${d}/${f}.o")
    done
    "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/test/example.c" -o "${d}/example.o"
    "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/test/infcover.c" -o "${d}/infcover.o"
    "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${OUT_DIR}/zlib_roundtrip.c" -o "${d}/roundtrip.o"
    "${REF_CC}" "${objs[@]}" "${d}/example.o" -o "${d}/example"
    "${REF_CC}" "${objs[@]}" "${d}/infcover.o" -o "${d}/infcover"
    "${REF_CC}" "${objs[@]}" "${d}/roundtrip.o" -o "${d}/roundtrip"
    (cd "${d}" && "${d}/example") > "${d}/example.out" 2>&1
    (cd "${d}" && "${d}/infcover") > "${d}/infcover.out" 2>&1
    "${d}/roundtrip" > "${d}/roundtrip.out"
done
for out_f in example.out infcover.out roundtrip.out; do
    diff -u "${OUT_DIR}/zlib_clang_o2/${out_f}" "${OUT_DIR}/zlib_zeus_o0/${out_f}"
    diff -u "${OUT_DIR}/zlib_clang_o2/${out_f}" "${OUT_DIR}/zlib_zeus_o2/${out_f}"
done
echo "[test-oss] OK: zlib (example + infcover + 10-level roundtrip, -O0 & -O2 == clang -O2)"

echo "=== [test-oss] 3/7: stb (stb_sprintf + stb_ds + stb_image 77 PNGs) ==="
cat > "${OUT_DIR}/stb_ds_runner.c" << 'EOF'
#define STB_DS_IMPLEMENTATION
#define STBDS_UNIT_TESTS
#include "stb_ds.h"
#include <stdio.h>
int main(void) {
    stbds_unit_tests();
    printf("stbds_unit_tests PASS\n");
    return 0;
}
EOF
cat > "${OUT_DIR}/stb_img_runner.c" << 'EOF'
#define STBI_NO_SIMD
#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#include <stdio.h>
#include <stdint.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        int w = 0, h = 0, c = 0;
        unsigned char *p = stbi_load(argv[i], &w, &h, &c, 4);
        if (!p) { printf("%d:ERR:%s\n", i, stbi_failure_reason()); continue; }
        uint32_t hsh = 2166136261u;
        size_t n = (size_t)w * (size_t)h * 4u;
        for (size_t k = 0; k < n; k++) { hsh ^= p[k]; hsh *= 16777619u; }
        printf("%d:%dx%d:%d:%08x\n", i, w, h, c, hsh);
        stbi_image_free(p);
    }
    return 0;
}
EOF
PNGS=("${CORPORA_DIR}/stb/tests/pngsuite/primary/"*.png)
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/stb_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -std=c11 -O2 -w)
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
    fi
    "${CC_CMD[@]}" -D_POSIX_C_SOURCE=200809L -DTEST_SPRINTF -DSTB_SPRINTF_IMPLEMENTATION -I"${CORPORA_DIR}/stb" \
        -c "${CORPORA_DIR}/stb/tests/test_sprintf.c" -o "${d}/sp.o"
    "${REF_CC}" "${d}/sp.o" -lm -o "${d}/sp"
    "${d}/sp"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/stb" -c "${OUT_DIR}/stb_img_runner.c" -o "${d}/img.o"
    "${REF_CC}" "${d}/img.o" -lm -o "${d}/img"
    "${d}/img" "${PNGS[@]}" > "${d}/img.out"
    if [ "${mode}" != "clang_o2" ]; then
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/stb" -c "${OUT_DIR}/stb_ds_runner.c" -o "${d}/ds.o"
        "${REF_CC}" "${d}/ds.o" -o "${d}/ds"
        "${d}/ds" > "${d}/ds.out"
    fi
done
diff -u "${OUT_DIR}/stb_clang_o2/img.out" "${OUT_DIR}/stb_zeus_o0/img.out"
diff -u "${OUT_DIR}/stb_clang_o2/img.out" "${OUT_DIR}/stb_zeus_o2/img.out"
echo "[test-oss] OK: stb (test_sprintf + stbds_unit_tests + stb_image ${#PNGS[@]} PNGs, -O0 & -O2 == clang -O2)"

echo "=== [test-oss] 4/7: Lua 5.4 (33 files + luac + built-in linker + comprehensive Lua suite) ==="
cat > "${OUT_DIR}/lua_suite.lua" << 'EOF'
-- 1. 64-bit integer, bitwise, floor div, modulo, float
local s = 0
for i = 1, 2000 do
  s = s + ((i * 31) ~ (i << 3)) - (i // 7) + (i % 13)
end
print("arith", s)

-- 2. Closures, upvalues, deep tail recursion
local function make_adder(x)
  return function(y) x = x + y; return x end
end
local a1, a2 = make_adder(10), make_adder(100)
print("closures", a1(5), a1(7), a2(3), a1(1))
local function tail_sum(n, acc)
  if n == 0 then return acc end
  return tail_sum(n - 1, acc + n)
end
print("tail", tail_sum(10000, 0))

-- 3. Metatables & metamethods
local Vec = {}
Vec.__index = Vec
function Vec.new(x, y) return setmetatable({x=x, y=y}, Vec) end
function Vec.__add(a, b) return Vec.new(a.x + b.x, a.y + b.y) end
function Vec.__tostring(v) return string.format("(%.2f,%.2f)", v.x, v.y) end
local v = Vec.new(1.5, 2.25) + Vec.new(3.5, -0.75)
print("meta", tostring(v))

-- 4. Coroutines
local co = coroutine.create(function()
  for i = 1, 8 do coroutine.yield(i * i) end
  return "done"
end)
local cres = {}
while coroutine.status(co) ~= "dead" do
  local ok, val = coroutine.resume(co)
  assert(ok)
  cres[#cres + 1] = tostring(val)
end
print("coro", table.concat(cres, ","))

-- 5. pcall / xpcall (exercises setjmp/longjmp)
local ok, err = pcall(function() error("boom42") end)
print("pcall", ok, err:match("boom%d+"))
local ok2, msg = xpcall(function() local t = {}; return t.x + 1 end,
                        function(e) return "caught:" .. tostring(e):sub(-15) end)
print("xpcall", ok2, msg ~= nil)

-- 6. string.pack/unpack, string.dump/load, goto, patterns, utf8, sort, math
local packed = string.pack("<i4dI8s1", -123456, 3.5, 0x1122334455667788, "zeus")
local pi, pd, pu, ps = string.unpack("<i4dI8s1", packed)
print("pack", pi, pd, string.format("%x", pu), ps)

local fn_src = function(x) return x * x + 1 end
local dumped = string.dump(fn_src)
local loaded = assert(load(dumped))
print("dump_load", loaded(9))

local gsum, gi = 0, 1
::again::
if gi <= 10 then gsum = gsum + gi; gi = gi + 1; goto again end
print("goto", gsum)

local words = {}
for w in ("the quick brown fox jumps over the lazy dog 12345"):gmatch("%w+") do
  words[#words + 1] = w
end
table.sort(words)
print("sort", table.concat(words, "|"))
print("utf8", utf8.len("hello \u{03BB} world"), utf8.codepoint("\u{03BB}"))
print("math", string.format("%.6f %.6f", math.sin(1.0), math.sqrt(2.0)))

-- 7. GC stress with weak tables
local weak = setmetatable({}, {__mode = "v"})
for i = 1, 5000 do
  local t = {i, tostring(i), {a=i, b=i*2}}
  if i % 100 == 0 then weak[i] = t end
end
collectgarbage("collect")
local alive = 0
for _ in pairs(weak) do alive = alive + 1 end
print("gc_weak_alive", alive)
EOF

LUA_LIB_SRCS=(
    lapi.c lcode.c lctype.c ldebug.c ldo.c ldump.c lfunc.c lgc.c llex.c lmem.c
    lobject.c lopcodes.c lparser.c lstate.c lstring.c ltable.c ltm.c lundump.c
    lvm.c lzio.c lauxlib.c lbaselib.c lcorolib.c ldblib.c liolib.c lmathlib.c
    loadlib.c loslib.c lstrlib.c ltablib.c lutf8lib.c linit.c
)
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/lua_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -std=c11 -O2 -w)
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
    fi
    objs=()
    for f in "${LUA_LIB_SRCS[@]}"; do
        "${CC_CMD[@]}" "${LUA_PLAT_DEF}" -I"${CORPORA_DIR}/lua/src" -c "${CORPORA_DIR}/lua/src/${f}" -o "${d}/${f}.o"
        objs+=("${d}/${f}.o")
    done
    "${CC_CMD[@]}" "${LUA_PLAT_DEF}" -I"${CORPORA_DIR}/lua/src" -c "${CORPORA_DIR}/lua/src/lua.c" -o "${d}/lua.o"
    "${CC_CMD[@]}" "${LUA_PLAT_DEF}" -I"${CORPORA_DIR}/lua/src" -c "${CORPORA_DIR}/lua/src/luac.c" -o "${d}/luac.o"
    if [ "${mode}" = "zeus_o2" ]; then
        "${ZEUS}" "${objs[@]}" "${d}/lua.o" -lm -o "${d}/lua"
        "${ZEUS}" "${objs[@]}" "${d}/luac.o" -lm -o "${d}/luac"
    else
        "${REF_CC}" "${objs[@]}" "${d}/lua.o" -lm -o "${d}/lua"
        "${REF_CC}" "${objs[@]}" "${d}/luac.o" -lm -o "${d}/luac"
    fi
    "${d}/lua" "${OUT_DIR}/lua_suite.lua" > "${d}/lua.out"
    "${d}/luac" -o "${d}/suite.luac" "${OUT_DIR}/lua_suite.lua"
    "${d}/lua" "${d}/suite.luac" > "${d}/luac.out"
    diff -u "${d}/lua.out" "${d}/luac.out"
done
diff -u "${OUT_DIR}/lua_clang_o2/lua.out" "${OUT_DIR}/lua_zeus_o0/lua.out"
diff -u "${OUT_DIR}/lua_clang_o2/lua.out" "${OUT_DIR}/lua_zeus_o2/lua.out"
echo "[test-oss] OK: Lua 5.4 (33 files + luac + built-in linker, -O0 & -O2 == clang -O2)"

echo "=== [test-oss] 5/7: Lua 5.5.1 (34 files + luac + built-in linker + Lua 5.5 feature suite) ==="
cat > "${OUT_DIR}/lua55_extra.lua" << 'EOF'
-- Lua 5.5 new features: table.create, named vararg table, global declaration
local t = table.create(64)
for i = 1, 64 do t[i] = i * i end
local s = 0
for i = 1, 64 do s = s + t[i] end
print("lua55_table_create", s)

local function vsum(...args)
  local acc = 0
  for i = 1, args.n do acc = acc + args[i] end
  return acc, args.n
end
print("lua55_named_vararg", vsum(10, 20, 30, 40, 50))
EOF

for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/lua55_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -std=c11 -O2 -w)
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
    fi
    objs=()
    for f in "${LUA_LIB_SRCS[@]}"; do
        "${CC_CMD[@]}" "${LUA_PLAT_DEF}" -I"${CORPORA_DIR}/lua55/src" -c "${CORPORA_DIR}/lua55/src/${f}" -o "${d}/${f}.o"
        objs+=("${d}/${f}.o")
    done
    "${CC_CMD[@]}" "${LUA_PLAT_DEF}" -I"${CORPORA_DIR}/lua55/src" -c "${CORPORA_DIR}/lua55/src/lua.c" -o "${d}/lua.o"
    "${CC_CMD[@]}" "${LUA_PLAT_DEF}" -I"${CORPORA_DIR}/lua55/src" -c "${CORPORA_DIR}/lua55/src/luac.c" -o "${d}/luac.o"
    if [ -n "${LUA55_RL_LIB}" ]; then
        "${REF_CC}" "${objs[@]}" "${d}/lua.o" -lm "${LUA55_RL_LIB}" -o "${d}/lua"
    elif [ "${mode}" = "zeus_o2" ]; then
        "${ZEUS}" "${objs[@]}" "${d}/lua.o" -lm -o "${d}/lua"
    else
        "${REF_CC}" "${objs[@]}" "${d}/lua.o" -lm -o "${d}/lua"
    fi
    if [ "${mode}" = "zeus_o2" ]; then
        "${ZEUS}" "${objs[@]}" "${d}/luac.o" -lm -o "${d}/luac"
    else
        "${REF_CC}" "${objs[@]}" "${d}/luac.o" -lm -o "${d}/luac"
    fi
    "${d}/lua" "${OUT_DIR}/lua_suite.lua" > "${d}/lua.out"
    "${d}/lua" "${OUT_DIR}/lua55_extra.lua" >> "${d}/lua.out"
    "${d}/luac" -o "${d}/suite.luac" "${OUT_DIR}/lua_suite.lua"
    "${d}/lua" "${d}/suite.luac" > "${d}/luac.out"
    "${d}/luac" -o "${d}/extra.luac" "${OUT_DIR}/lua55_extra.lua"
    "${d}/lua" "${d}/extra.luac" >> "${d}/luac.out"
    diff -u "${d}/lua.out" "${d}/luac.out"
done
diff -u "${OUT_DIR}/lua55_clang_o2/lua.out" "${OUT_DIR}/lua55_zeus_o0/lua.out"
diff -u "${OUT_DIR}/lua55_clang_o2/lua.out" "${OUT_DIR}/lua55_zeus_o2/lua.out"
echo "[test-oss] OK: Lua 5.5.1 (34 files + luac + built-in linker, -O0 & -O2 == clang -O2)"

echo "=== [test-oss] 6/7: SQLite 3 (260k LOC amalgamation + shell.c + FTS5/RTREE/JSON1/CTE/Triggers) ==="
cat > "${OUT_DIR}/sqlite_suite.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

static void check(int rc, sqlite3 *db, const char *ctx) {
    if (rc != SQLITE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) {
        fprintf(stderr, "SQLite error (%s): rc=%d msg=%s\n", ctx, rc, db ? sqlite3_errmsg(db) : "null");
        exit(1);
    }
}

static int print_cb(void *ud, int ncols, char **vals, char **cols) {
    (void)ud;
    for (int i = 0; i < ncols; i++) {
        printf("%s=%s%s", cols[i], vals[i] ? vals[i] : "NULL", (i + 1 < ncols) ? "|" : "\n");
    }
    return 0;
}

int main(void) {
    sqlite3 *db = NULL;
    check(sqlite3_open(":memory:", &db), db, "open");
    char *err = NULL;

    check(sqlite3_exec(db,
        "CREATE TABLE items(id INTEGER PRIMARY KEY, cat TEXT, name TEXT, price REAL, qty INTEGER);"
        "CREATE INDEX idx_cat_price ON items(cat, price);"
        "CREATE TABLE audit(msg TEXT);"
        "CREATE TRIGGER trg_ins AFTER INSERT ON items BEGIN "
        "  INSERT INTO audit VALUES(NEW.cat || ':' || NEW.name);"
        "END;",
        NULL, NULL, &err), db, "schema");

    check(sqlite3_exec(db, "BEGIN;", NULL, NULL, &err), db, "begin1");
    sqlite3_stmt *ins = NULL;
    check(sqlite3_prepare_v2(db, "INSERT INTO items(cat, name, price, qty) VALUES(?, ?, ?, ?);", -1, &ins, NULL), db, "prep");
    const char *cats[4] = {"book", "tool", "food", "tech"};
    for (int i = 1; i <= 200; i++) {
        char name[32];
        snprintf(name, sizeof(name), "item_%03d", i);
        sqlite3_bind_text(ins, 1, cats[i % 4], -1, SQLITE_STATIC);
        sqlite3_bind_text(ins, 2, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(ins, 3, (double)(i % 37) * 1.25 + 0.5);
        sqlite3_bind_int(ins, 4, (i * 7) % 19 + 1);
        check(sqlite3_step(ins), db, "step");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    check(sqlite3_exec(db, "COMMIT;", NULL, NULL, &err), db, "commit1");

    check(sqlite3_exec(db, "BEGIN; DELETE FROM items WHERE id <= 50; ROLLBACK;", NULL, NULL, &err), db, "rollback");

    check(sqlite3_exec(db,
        "SELECT cat, COUNT(*) AS cnt, SUM(qty) AS sq, printf(\"%.2f\", AVG(price)) AS ap "
        "FROM items GROUP BY cat HAVING cnt > 10 ORDER BY cat;",
        print_cb, NULL, &err), db, "agg");

    check(sqlite3_exec(db,
        "WITH RECURSIVE fib(n, a, b) AS ("
        "  SELECT 1, 0, 1 UNION ALL SELECT n+1, b, a+b FROM fib WHERE n < 15"
        ") SELECT n, a, SUM(a) OVER (ORDER BY n) AS running FROM fib WHERE n >= 11;",
        print_cb, NULL, &err), db, "cte_win");

    check(sqlite3_exec(db,
        "CREATE VIRTUAL TABLE docs USING fts5(title, body);"
        "INSERT INTO docs VALUES('zeus', 'fast optimizing C11 compiler and JIT engine');"
        "INSERT INTO docs VALUES('sqlite', 'embedded relational SQL database engine');"
        "INSERT INTO docs VALUES('lua', 'lightweight embeddable scripting language');"
        "SELECT title, snippet(docs, 1, '[', ']', '...', 8) AS snip FROM docs WHERE docs MATCH 'engine' ORDER BY title;",
        print_cb, NULL, &err), db, "fts5");

    check(sqlite3_exec(db,
        "CREATE VIRTUAL TABLE r USING rtree(id, minX, maxX, minY, maxY);"
        "INSERT INTO r VALUES(1, 0.0, 10.0, 0.0, 10.0), (2, 5.0, 15.0, 5.0, 15.0), (3, 20.0, 30.0, 20.0, 30.0);"
        "SELECT id FROM r WHERE maxX >= 6.0 AND minX <= 8.0 ORDER BY id;"
        "SELECT json_extract('{\"a\":[10,20,{\"b\":\"hello\"}]}', '$.a[2].b') AS jv, json_array_length('[1,2,3,4]') AS jl;",
        print_cb, NULL, &err), db, "rtree_json");

    check(sqlite3_exec(db,
        "SELECT COUNT(*) AS audit_cnt FROM audit;"
        "UPDATE items SET price = price * 1.1 WHERE cat = 'tech';"
        "DELETE FROM items WHERE id % 5 = 0;"
        "VACUUM;"
        "SELECT COUNT(*) AS rem, printf(\"%.2f\", SUM(price * qty)) AS val FROM items;"
        "PRAGMA integrity_check;",
        print_cb, NULL, &err), db, "post_ops");

    sqlite3_close(db);
    return 0;
}
EOF

for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/sqlite_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -std=c11 -O2 -w)
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
    fi
    "${CC_CMD[@]}" -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_THREADSAFE=1 \
        -c "${CORPORA_DIR}/sqlite/sqlite3.c" -o "${d}/sqlite3.o"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/sqlite" -c "${OUT_DIR}/sqlite_suite.c" -o "${d}/sqlite_suite.o"
    if [ "${mode}" = "zeus_o2" ]; then
        "${ZEUS}" "${d}/sqlite3.o" "${d}/sqlite_suite.o" -lpthread -ldl -lm -o "${d}/sqlite_suite"
    else
        "${REF_CC}" "${d}/sqlite3.o" "${d}/sqlite_suite.o" -lpthread -ldl -lm -o "${d}/sqlite_suite"
    fi
    "${d}/sqlite_suite" > "${d}/sqlite.out"
done
diff -u "${OUT_DIR}/sqlite_clang_o2/sqlite.out" "${OUT_DIR}/sqlite_zeus_o0/sqlite.out"
diff -u "${OUT_DIR}/sqlite_clang_o2/sqlite.out" "${OUT_DIR}/sqlite_zeus_o2/sqlite.out"
echo "[test-oss] OK: SQLite 3 (260k LOC + FTS5/RTREE/JSON1/CTE/Triggers + built-in linker, -O0 & -O2 == clang -O2)"

echo ""
python3 - "${ZEUS}" "${CORPORA_DIR}/sqlite/sqlite3.c" "${OUT_DIR}" "${REF_CC}" << 'PY'
import os, re, subprocess, sys, time

zeus, src, out_dir, ref_cc = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
ref_name = os.path.basename(ref_cc)
lines = sum(1 for _ in open(src, errors="ignore"))

tcc = None
for cand in [
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(zeus))), "../../EXPERIMENTS/mtcc/tcc"),
    "../../EXPERIMENTS/mtcc/tcc",
    "../../MYTE/mtcc/tcc",
]:
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        tcc = cand
        break

cmds = [
    ("zeus -O0", [zeus, "-O0", "-DSQLITE_ENABLE_FTS5", "-DSQLITE_THREADSAFE=1", "-c", src, "-o", f"{out_dir}/bench_sq_zeus0.o"]),
    ("zeus -O2", [zeus, "-O2", "-DSQLITE_ENABLE_FTS5", "-DSQLITE_THREADSAFE=1", "-c", src, "-o", f"{out_dir}/bench_sq_zeus2.o"]),
]
if tcc:
    cmds.append(("mtcc", [tcc, "-B", os.path.dirname(tcc), "-DSQLITE_ENABLE_FTS5", "-DSQLITE_THREADSAFE=1", "-c", src, "-o", f"{out_dir}/bench_sq_tcc.o"]))
cmds.extend([
    (f"{ref_name} -O0", [ref_cc, "-std=c11", "-w", "-O0", "-DSQLITE_ENABLE_FTS5", "-DSQLITE_THREADSAFE=1", "-c", src, "-o", f"{out_dir}/bench_sq_c0.o"]),
    (f"{ref_name} -O2", [ref_cc, "-std=c11", "-w", "-O2", "-DSQLITE_ENABLE_FTS5", "-DSQLITE_THREADSAFE=1", "-c", src, "-o", f"{out_dir}/bench_sq_c2.o"]),
])

print(f"=== SQLite3 Single-TU Compile Speed & Peak RSS ({lines:,} LOC -> .o) ===")
for label, cmd in cmds:
    t0 = time.perf_counter()
    if os.path.exists("/usr/bin/time") and sys.platform == "darwin":
        p = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True, text=True, check=True)
        m = re.search(r"(\d+)\s+maximum resident set size", p.stderr)
        rss = int(m.group(1)) / (1024.0 * 1024.0) if m else 0.0
    else:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        rss = 0.0
    dt = (time.perf_counter() - t0) * 1000.0
    loc_s = lines / (dt / 1000.0)
    print(f"  {label:<10}: {dt:8.1f} ms  ({loc_s:10,.0f} LOC/s)  peak RSS={rss:6.1f} MiB")
PY

echo "=== [test-oss] 7/7: CPython 3.14.11 (core interpreter + frozen stdlib + C extensions, ZEUS -O2 vs clang -O2) ==="
cat > "${OUT_DIR}/cpython_suite.py" << 'EOF'
import ast, bisect, cmath, collections, csv, datetime, decimal, dis, functools
import gc, hashlib, heapq, inspect, io, itertools, json, math, os, pickle
import queue, random, re, struct, sys, threading, time, unicodedata, unittest, array

print("py_ver", sys.version_info[:3])

# 1. AST parse/compile/exec, match/case, comprehensions
src = """
def qsort(a):
    if len(a) <= 1: return a
    p = a[len(a)//2]
    return qsort([x for x in a if x < p]) + [x for x in a if x == p] + qsort([x for x in a if x > p])
def classify(x):
    match x:
        case (0, y): return f"y={y}"
        case (x, 0): return f"x={x}"
        case (x, y) if x == y: return f"diag={x}"
        case _: return "other"
"""
ns = {}
exec(compile(ast.parse(src), "<zeus>", "exec"), ns)
print("qsort", ns["qsort"]([9, 3, 7, 1, 8, 2, 5, 4, 6, 3]))
print("match", [ns["classify"](p) for p in [(0, 5), (4, 0), (3, 3), (1, 2)]])

# 2. Big ints, modular exponentiation, generators, exceptions
big = (1 << 256) - 189
print("fermat256", pow(3, big - 1, big))
def gen():
    total = 0
    while True:
        x = yield total
        if x is None: break
        total += x
g = gen()
print("gen", next(g), g.send(10), g.send(32))
g.close()
try:
    1 / 0
except ZeroDivisionError as e:
    print("exc", type(e).__name__)

# 3. Built-in & shared C extensions: math, cmath, json, struct, pickle, decimal, hashlib, re, datetime, unicodedata
print("math", f"{math.sin(1.0):.12f}", f"{abs(cmath.exp(1j * math.pi) + 1.0):.2e}")
obj = {"zeus": [1, 2.5, True, None, "ok"], "pair": [4, 5]}
print("json", json.loads(json.dumps(obj)) == obj)
print("struct", struct.unpack("<idQ", struct.pack("<idQ", -42, 3.25, 0x1122334455667788)))
print("pickle", pickle.loads(pickle.dumps({"a": [1, 2, 3], "b": (4, 5)})))
decimal.getcontext().prec = 40
print("decimal", str(decimal.Decimal(2).sqrt())[:24])
print("sha256", hashlib.sha256(b"zeus").hexdigest())
print("blake2b", hashlib.blake2b(b"zeus", digest_size=16).hexdigest())
print("re", sorted(set(re.findall(r"[a-z]+", "The Quick Brown Fox Jumps Over 123 Lazy Dogs".lower())))[:5])
print("counter", collections.Counter("abracadabra").most_common(3))
print("reduce", functools.reduce(lambda a, b: a * b, range(1, 11)))
print("date", datetime.date(2026, 12, 24).isoformat(), abs(time.timezone) <= 48 * 3600)
print("unicode", unicodedata.name("\u03bb"))
arr = array.array("i", [5, 1, 4, 2, 3])
print("array", sum(arr), bisect.bisect_left([1, 2, 4, 8], 4), heapq.nsmallest(2, [9, 3, 7, 1]))

# 4. Multi-threaded Python execution
acc = []
lock = threading.Lock()
def worker(k):
    s = sum(i * i for i in range(k))
    with lock:
        acc.append((k, s))
ts = [threading.Thread(target=worker, args=(i,)) for i in range(1, 9)]
for t in ts: t.start()
for t in ts: t.join()
print("threads", sorted(acc))
gc.collect()
EOF

CPY_EXT_BASES=(
    Modules/math
    Modules/cmath
    Modules/_json
    Modules/_struct
    Modules/_pickle
    Modules/_decimal
    Modules/_hashlib
    Modules/_sha1
    Modules/_sha2
    Modules/_sha3
    Modules/_md5
    Modules/_blake2
    Modules/_random
    Modules/_queue
    Modules/_csv
    Modules/_bisect
    Modules/_heapq
    Modules/array
    Modules/unicodedata
)
for mode in clang_o2 zeus_o2; do
    d="${OUT_DIR}/cpython_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CPY_CC="${REF_CC}"
        CPY_CFLAGS="-O2 -w"
        CPY_EXTRA=""
    else
        CPY_CC="${ZEUS}"
        if [ "${HOST_OS}" = "Darwin" ]; then
            # Avoid Apple's Clang-only <os/log.h> (__builtin_os_log_format) in pylifecycle.c
            CPY_CFLAGS="-O2 -Dthread_local=_Thread_local -DMAC_OS_X_VERSION_MIN_REQUIRED=101100"
        else
            CPY_CFLAGS="-O2 -Dthread_local=_Thread_local"
        fi
        CPY_EXTRA="-D_Py_TYPEOF=__typeof__"
    fi
    (cd "${d}" && "${CORPORA_DIR}/cpython/configure" CC="${CPY_CC}" CFLAGS="${CPY_CFLAGS}" \
        --disable-test-modules --without-ensurepip --without-dtrace --without-valgrind > configure.log 2>&1)
    if [ "${HOST_OS}" = "Darwin" ]; then py_bin="python.exe"; else py_bin="python"; fi
    ext_sfx=$(awk -F= '/^EXT_SUFFIX=/{gsub(/[ \t]/,"",$2); print $2; exit}' "${d}/Makefile")
    ext_targets=()
    for b in "${CPY_EXT_BASES[@]}"; do
        mname="${b#Modules/}"
        mupper=$(printf '%s' "${mname}" | tr '[:lower:]' '[:upper:]')
        if grep -q "^MODULE_${mupper}_STATE=yes" "${d}/Makefile"; then
            ext_targets+=("${b}${ext_sfx}")
        fi
    done
    t0=$(python3 -c 'import time; print(time.perf_counter())')
    make -C "${d}" -j8 EXTRA_CFLAGS="${CPY_EXTRA}" "${py_bin}" "${ext_targets[@]}" > "${d}/build.log" 2>&1
    dt=$(python3 -c "import time; print(f'{time.perf_counter() - ${t0}:.2f}')")
    echo "  CPython 3.14.11 build (${mode}, ${#ext_targets[@]} C exts): ${dt} s"
    PYTHONPATH="${d}/Modules" "${d}/${py_bin}" "${OUT_DIR}/cpython_suite.py" > "${d}/cpython.out"
done
diff -u "${OUT_DIR}/cpython_clang_o2/cpython.out" "${OUT_DIR}/cpython_zeus_o2/cpython.out"
echo "[test-oss] OK: CPython 3.14.11 (core interpreter + frozen stdlib + 17 C extensions + built-in linker, ZEUS -O2 == clang -O2)"

echo ""
echo "[test-oss] ALL 7 REAL-WORLD OSS CORPORA PASSED (cJSON, zlib, stb, Lua 5.4, Lua 5.5.1, SQLite 3, CPython 3.14.11)!"
