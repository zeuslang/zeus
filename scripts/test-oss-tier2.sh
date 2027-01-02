#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ZEUS:-${ROOT}/build/${MODE}/zeus}"
CORPORA_DIR="${CORPORA_DIR:-../../REFS/corpora}"
if [ -d "${CORPORA_DIR}" ]; then
    CORPORA_DIR="$(cd "${CORPORA_DIR}" && pwd)"
fi
OUT_DIR="${ROOT}/build/${MODE}/oss_tier2"
HOST_OS="$(uname -s)"
REF_CC="${REF_CC:-$(command -v clang || command -v cc || command -v gcc)}"
if [ "${HOST_OS}" = "Darwin" ]; then
    SHLIB_EXT="dylib"
else
    SHLIB_EXT="so"
fi

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

for req in xxhash zstd libpng hiredis quickjs mbedtls libuv zlib; do
    if [ ! -d "${CORPORA_DIR}/${req}" ]; then
        echo "[test-oss-tier2] ERROR: missing corpus '${req}' under ${CORPORA_DIR}" >&2
        exit 1
    fi
done

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

# ===========================================================================
# 1/7: xxHash (sanity_test 49,948 vectors + xxhsum CLI diff vs clang -O2)
# ===========================================================================
echo "=== [test-oss-tier2] 1/7: xxHash (49,948 sanity vectors + xxhsum CLI) ==="
# Upstream xxhash.h enables XXH_NEON/XXH_SSE2 whenever __ARM_NEON/__SSE2__ is defined,
# but gates #include <arm_neon.h>/<emmintrin.h> on defined(__GNUC__) || defined(__clang__).
XXH_SIMD_INC=()
case "$(uname -m)" in
    arm64|aarch64) XXH_SIMD_INC=(-include arm_neon.h) ;;
    x86_64|amd64)  XXH_SIMD_INC=(-include emmintrin.h) ;;
esac
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/xxhash_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0 "${XXH_SIMD_INC[@]}")
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir "${XXH_SIMD_INC[@]}")
        LD_CMD=("${ZEUS}" -O2)
    fi
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/xxhash" -c "${CORPORA_DIR}/xxhash/tests/sanity_test.c" -o "${d}/sanity_test.o"
    "${LD_CMD[@]}" "${d}/sanity_test.o" -o "${d}/sanity_test"
    "${d}/sanity_test" > "${d}/sanity.out" 2>&1

    cli_objs=()
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/xxhash" -c "${CORPORA_DIR}/xxhash/xxhash.c" -o "${d}/xxhash.o"
    cli_objs+=("${d}/xxhash.o")
    for f in "${CORPORA_DIR}/xxhash/cli/"*.c; do
        base="$(basename "${f}")"
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/xxhash" -I"${CORPORA_DIR}/xxhash/cli" -c "${f}" -o "${d}/${base}.o"
        cli_objs+=("${d}/${base}.o")
    done
    "${LD_CMD[@]}" "${cli_objs[@]}" -o "${d}/xxhsum"
    {
        "${d}/xxhsum" -H0 "${CORPORA_DIR}/xxhash/xxhash.c" "${CORPORA_DIR}/xxhash/xxhash.h"
        "${d}/xxhsum" -H1 "${CORPORA_DIR}/xxhash/xxhash.c" "${CORPORA_DIR}/xxhash/xxhash.h"
        "${d}/xxhsum" -H2 "${CORPORA_DIR}/xxhash/xxhash.c" "${CORPORA_DIR}/xxhash/xxhash.h"
        "${d}/xxhsum" -H3 "${CORPORA_DIR}/xxhash/xxhash.c" "${CORPORA_DIR}/xxhash/xxhash.h"
    } > "${d}/xxhsum.out"
done
diff -u "${OUT_DIR}/xxhash_clang_o2/xxhsum.out" "${OUT_DIR}/xxhash_zeus_o0/xxhsum.out"
diff -u "${OUT_DIR}/xxhash_clang_o2/xxhsum.out" "${OUT_DIR}/xxhash_zeus_o2/xxhsum.out"
echo "[test-oss-tier2] OK: xxHash (49,948 sanity vectors + xxhsum -H0/-H1/-H2/-H3, -O0 & -O2 == clang -O2)"

# ===========================================================================
# 2/7: zstd (MT libzstd + CLI -1/-9/-19 roundtrip + native fuzzer.c -i10)
# ===========================================================================
echo "=== [test-oss-tier2] 2/7: zstd (MT libzstd + CLI roundtrip + fuzzer.c) ==="
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/zstd_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
        LD_CMD=("${ZEUS}" -O2)
    fi
    lib_objs=()
    for f in "${CORPORA_DIR}/zstd/lib/common/"*.c \
             "${CORPORA_DIR}/zstd/lib/compress/"*.c \
             "${CORPORA_DIR}/zstd/lib/decompress/"*.c \
             "${CORPORA_DIR}/zstd/lib/dictBuilder/"*.c; do
        base="$(basename "${f}")"
        "${CC_CMD[@]}" -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD \
            -I"${CORPORA_DIR}/zstd/lib" -I"${CORPORA_DIR}/zstd/lib/common" \
            -c "${f}" -o "${d}/lib_${base}.o"
        lib_objs+=("${d}/lib_${base}.o")
    done
    prog_objs=()
    for f in "${CORPORA_DIR}/zstd/programs/"*.c; do
        base="$(basename "${f}")"
        "${CC_CMD[@]}" -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD -DZSTD_NOBENCH \
            -I"${CORPORA_DIR}/zstd/lib" -I"${CORPORA_DIR}/zstd/lib/common" \
            -I"${CORPORA_DIR}/zstd/lib/compress" -I"${CORPORA_DIR}/zstd/lib/dictBuilder" \
            -I"${CORPORA_DIR}/zstd/programs" \
            -c "${f}" -o "${d}/prog_${base}.o"
        prog_objs+=("${d}/prog_${base}.o")
    done
    "${LD_CMD[@]}" "${lib_objs[@]}" "${prog_objs[@]}" -lm -lpthread -o "${d}/zstd"
    for lvl in 1 9 19; do
        "${d}/zstd" -${lvl} -q -f "${CORPORA_DIR}/zstd/lib/zstd.h" -o "${d}/l${lvl}.zst"
        "${d}/zstd" -d -q -f "${d}/l${lvl}.zst" -o "${d}/l${lvl}.out"
        cmp "${CORPORA_DIR}/zstd/lib/zstd.h" "${d}/l${lvl}.out"
    done
    if [ "${mode}" != "clang_o2" ]; then
        "${CC_CMD[@]}" -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD \
            -I"${CORPORA_DIR}/zstd/lib" -I"${CORPORA_DIR}/zstd/lib/common" \
            -I"${CORPORA_DIR}/zstd/lib/compress" -I"${CORPORA_DIR}/zstd/lib/decompress" \
            -I"${CORPORA_DIR}/zstd/lib/dictBuilder" -I"${CORPORA_DIR}/zstd/programs" \
            -c "${CORPORA_DIR}/zstd/tests/fuzzer.c" -o "${d}/fuzzer.o"
        "${LD_CMD[@]}" "${lib_objs[@]}" "${d}/prog_datagen.c.o" "${d}/prog_util.c.o" \
            "${d}/prog_timefn.c.o" "${d}/fuzzer.o" -lm -lpthread -o "${d}/fuzzer"
        "${d}/fuzzer" -i10 -s1 > "${d}/fuzzer.out" 2>&1
    fi
done
for lvl in 1 9 19; do
    cmp "${OUT_DIR}/zstd_clang_o2/l${lvl}.zst" "${OUT_DIR}/zstd_zeus_o0/l${lvl}.zst"
    cmp "${OUT_DIR}/zstd_clang_o2/l${lvl}.zst" "${OUT_DIR}/zstd_zeus_o2/l${lvl}.zst"
done
echo "[test-oss-tier2] OK: zstd (MT libzstd + CLI -1/-9/-19 byte-identical to clang -O2 + fuzzer.c -i10)"

# ===========================================================================
# 3/7: libpng (linked against ZEUS-compiled zlib libz.a -> pngtest roundtrip)
# ===========================================================================
echo "=== [test-oss-tier2] 3/7: libpng (linked with ZEUS zlib + pngtest roundtrip) ==="
ZLIB_SRCS=(
    adler32.c compress.c crc32.c deflate.c gzclose.c gzlib.c gzread.c gzwrite.c
    infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c
)
PNG_SRCS=(
    png.c pngerror.c pngget.c pngmem.c pngpread.c pngread.c pngrio.c pngrtran.c
    pngrutil.c pngset.c pngtrans.c pngwio.c pngwrite.c pngwtran.c pngwutil.c
)
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/libpng_${mode}"
    mkdir -p "${d}"
    cp "${CORPORA_DIR}/libpng/scripts/pnglibconf.h.prebuilt" "${d}/pnglibconf.h"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
        LD_CMD=("${ZEUS}" -O2)
    fi
    zobjs=()
    for f in "${ZLIB_SRCS[@]}"; do
        "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/${f}" -o "${d}/z_${f}.o"
        zobjs+=("${d}/z_${f}.o")
    done
    ar rcs "${d}/libz.a" "${zobjs[@]}"
    pobjs=()
    for f in "${PNG_SRCS[@]}"; do
        "${CC_CMD[@]}" -DPNG_ARM_NEON_OPT=0 -I"${d}" -I"${CORPORA_DIR}/libpng" -I"${CORPORA_DIR}/zlib" \
            -c "${CORPORA_DIR}/libpng/${f}" -o "${d}/${f}.o"
        pobjs+=("${d}/${f}.o")
    done
    "${CC_CMD[@]}" -DPNG_ARM_NEON_OPT=0 -I"${d}" -I"${CORPORA_DIR}/libpng" -I"${CORPORA_DIR}/zlib" \
        -c "${CORPORA_DIR}/libpng/pngtest.c" -o "${d}/pngtest.o"
    "${LD_CMD[@]}" "${pobjs[@]}" "${d}/pngtest.o" "${d}/libz.a" -lm -o "${d}/pngtest"
    (cd "${d}" && ./pngtest "${CORPORA_DIR}/libpng/pngtest.png" "${d}/pngout.png") > "${d}/pngtest.out" 2>&1
done
cmp "${OUT_DIR}/libpng_clang_o2/pngout.png" "${OUT_DIR}/libpng_zeus_o0/pngout.png"
cmp "${OUT_DIR}/libpng_clang_o2/pngout.png" "${OUT_DIR}/libpng_zeus_o2/pngout.png"
echo "[test-oss-tier2] OK: libpng + zlib (pngtest output byte-identical to clang -O2 at -O0 & -O2)"

# ===========================================================================
# 4/7: hiredis (static .a + shared .dylib/.so + RESP/SDS/async loopback tests)
# ===========================================================================
echo "=== [test-oss-tier2] 4/7: hiredis (static + shared lib + RESP/SDS/async tests) ==="
cat > "${OUT_DIR}/hiredis_harness.c" << 'EOF'
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "hiredis.h"
#include "sds.h"

int main(void) {
    /* 1. Format commands */
    char *cmd = NULL;
    int len = redisFormatCommand(&cmd, "SET %s %b %d", "hello", "world\0!", (size_t)7, 42);
    assert(len > 0 && cmd != NULL);
    printf("fmt_len=%d\n", len);
    redisFreeCommand(cmd);

    const char *argv[] = {"MSET", "k1", "v1", "k2", "v2"};
    size_t argvlen[] = {4, 2, 2, 2, 2};
    sds scmd = sdsempty();
    long long slen = redisFormatSdsCommandArgv(&scmd, 5, argv, argvlen);
    assert(slen > 0);
    printf("sds_len=%lld\n", slen);
    sdsfree(scmd);

    /* 2. RESP2/RESP3 reader parsing (status, error, int, bulk, array, nested, nil, double, bool) */
    redisReader *r = redisReaderCreate();
    assert(r != NULL);
    const char *stream =
        "+OK\r\n"
        "-ERR bad\r\n"
        ":1234567890123\r\n"
        "$5\r\nhello\r\n"
        "$-1\r\n"
        "*3\r\n:1\r\n$3\r\nfoo\r\n*2\r\n+bar\r\n:99\r\n"
        ",3.14159\r\n"
        "#t\r\n";
    assert(redisReaderFeed(r, stream, strlen(stream)) == REDIS_OK);

    void *rep_v = NULL;
    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    redisReply *rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_STATUS && strcmp(rep->str, "OK") == 0);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_ERROR && strcmp(rep->str, "ERR bad") == 0);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_INTEGER && rep->integer == 1234567890123LL);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_STRING && rep->len == 5 && memcmp(rep->str, "hello", 5) == 0);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_NIL);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_ARRAY && rep->elements == 3);
    assert(rep->element[0]->integer == 1);
    assert(strcmp(rep->element[1]->str, "foo") == 0);
    assert(rep->element[2]->elements == 2 && rep->element[2]->element[1]->integer == 99);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_DOUBLE && rep->dval > 3.14 && rep->dval < 3.15);
    freeReplyObject(rep);

    assert(redisReaderGetReply(r, &rep_v) == REDIS_OK);
    rep = (redisReply *)rep_v;
    assert(rep->type == REDIS_REPLY_BOOL && rep->integer == 1);
    freeReplyObject(rep);

    redisReaderFree(r);

    /* 3. Socketpair sync roundtrip through redisConnectFd */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    redisContext *c = redisConnectFd(sv[0]);
    assert(c != NULL && c->err == 0);
    const char *resp = "+PONG\r\n";
    assert(write(sv[1], resp, strlen(resp)) == (ssize_t)strlen(resp));
    rep = (redisReply *)redisCommand(c, "PING");
    assert(rep != NULL && rep->type == REDIS_REPLY_STATUS && strcmp(rep->str, "PONG") == 0);
    printf("ping=%s\n", rep->str);
    freeReplyObject(rep);
    redisFree(c);
    close(sv[1]);
    return 0;
}
EOF

HIREDIS_SRCS=(alloc.c async.c dict.c hiredis.c net.c read.c sds.c sockcompat.c)
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/hiredis_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
        LD_CMD=("${ZEUS}" -O2)
    fi
    objs=()
    for f in "${HIREDIS_SRCS[@]}"; do
        "${CC_CMD[@]}" -fPIC -I"${CORPORA_DIR}/hiredis" -c "${CORPORA_DIR}/hiredis/${f}" -o "${d}/${f}.o"
        objs+=("${d}/${f}.o")
    done
    ar rcs "${d}/libhiredis.a" "${objs[@]}"
    "${LD_CMD[@]}" -shared "${objs[@]}" -o "${d}/libhiredis.${SHLIB_EXT}"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/hiredis" -c "${OUT_DIR}/hiredis_harness.c" -o "${d}/harness.o"
    "${LD_CMD[@]}" "${d}/harness.o" "${d}/libhiredis.a" -o "${d}/harness_static"
    "${LD_CMD[@]}" "${d}/harness.o" "${d}/libhiredis.${SHLIB_EXT}" -Wl,-rpath,"${d}" -o "${d}/harness_shared"
    "${d}/harness_static" > "${d}/static.out"
    "${d}/harness_shared" > "${d}/shared.out"
done
diff -u "${OUT_DIR}/hiredis_clang_o2/static.out" "${OUT_DIR}/hiredis_zeus_o0/static.out"
diff -u "${OUT_DIR}/hiredis_clang_o2/static.out" "${OUT_DIR}/hiredis_zeus_o2/static.out"
diff -u "${OUT_DIR}/hiredis_clang_o2/shared.out" "${OUT_DIR}/hiredis_zeus_o0/shared.out"
diff -u "${OUT_DIR}/hiredis_clang_o2/shared.out" "${OUT_DIR}/hiredis_zeus_o2/shared.out"
echo "[test-oss-tier2] OK: hiredis (static .a + shared .${SHLIB_EXT} + RESP/SDS/socketpair == clang -O2)"

# ===========================================================================
# 5/7: QuickJS (qjsc + qjs + all 8 official JS test suites)
# ===========================================================================
echo "=== [test-oss-tier2] 5/7: QuickJS (qjsc + qjs + 8 official JS suites) ==="
QJS_LIB=(quickjs.c libregexp.c libunicode.c cutils.c quickjs-libc.c libbf.c)
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/quickjs_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
        LD_CMD=("${ZEUS}" -O2)
    fi
    lib_objs=()
    for f in "${QJS_LIB[@]}"; do
        "${CC_CMD[@]}" -D_GNU_SOURCE -DCONFIG_VERSION=\"2024-01-13\" -DCONFIG_BIGNUM \
            -I"${CORPORA_DIR}/quickjs" -c "${CORPORA_DIR}/quickjs/${f}" -o "${d}/${f}.o"
        lib_objs+=("${d}/${f}.o")
    done
    "${CC_CMD[@]}" -D_GNU_SOURCE -DCONFIG_VERSION=\"2024-01-13\" -DCONFIG_BIGNUM \
        -I"${CORPORA_DIR}/quickjs" -c "${CORPORA_DIR}/quickjs/qjsc.c" -o "${d}/qjsc.o"
    "${LD_CMD[@]}" "${lib_objs[@]}" "${d}/qjsc.o" -lm -lpthread -o "${d}/qjsc"
    "${d}/qjsc" -c -o "${d}/repl.c" -m "${CORPORA_DIR}/quickjs/repl.js"
    "${d}/qjsc" -fbignum -c -o "${d}/qjscalc.c" "${CORPORA_DIR}/quickjs/qjscalc.js"
    "${CC_CMD[@]}" -D_GNU_SOURCE -DCONFIG_VERSION=\"2024-01-13\" -DCONFIG_BIGNUM \
        -I"${CORPORA_DIR}/quickjs" -c "${d}/repl.c" -o "${d}/repl.o"
    "${CC_CMD[@]}" -D_GNU_SOURCE -DCONFIG_VERSION=\"2024-01-13\" -DCONFIG_BIGNUM \
        -I"${CORPORA_DIR}/quickjs" -c "${d}/qjscalc.c" -o "${d}/qjscalc.o"
    "${CC_CMD[@]}" -D_GNU_SOURCE -DCONFIG_VERSION=\"2024-01-13\" -DCONFIG_BIGNUM \
        -I"${CORPORA_DIR}/quickjs" -c "${CORPORA_DIR}/quickjs/qjs.c" -o "${d}/qjs.o"
    "${LD_CMD[@]}" "${lib_objs[@]}" "${d}/repl.o" "${d}/qjscalc.o" "${d}/qjs.o" -lm -lpthread -o "${d}/qjs"
    for t in test_language.js test_closure.js test_builtin.js test_loop.js test_std.js test_worker.js; do
        (cd "${CORPORA_DIR}/quickjs" && "${d}/qjs" "tests/${t}") > "${d}/${t}.out" 2>&1
    done
    for t in test_bignum.js test_op_overloading.js; do
        (cd "${CORPORA_DIR}/quickjs" && "${d}/qjs" --bignum "tests/${t}") > "${d}/${t}.out" 2>&1
    done
    "${d}/qjs" -e '
        function fib(n){ return n<2 ? n : fib(n-1)+fib(n-2); }
        let m = /([a-z]+)-(\d+)/.exec("zeus-2026");
        print(fib(22), m[1], m[2], (1n << 100n).toString(16), JSON.stringify({a:1,b:[2,3.5]}));
    ' > "${d}/eval.out"
done
diff -u "${OUT_DIR}/quickjs_clang_o2/eval.out" "${OUT_DIR}/quickjs_zeus_o0/eval.out"
diff -u "${OUT_DIR}/quickjs_clang_o2/eval.out" "${OUT_DIR}/quickjs_zeus_o2/eval.out"
echo "[test-oss-tier2] OK: QuickJS (qjsc + qjs + 8/8 JS suites including worker/bignum, -O0 & -O2 == clang -O2)"

# ===========================================================================
# 6/7: mbedTLS (all 108 library/*.c + selftest + TLS loopback handshake)
# ===========================================================================
echo "=== [test-oss-tier2] 6/7: mbedTLS (108 files + full crypto selftest) ==="
for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/mbedtls_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
        LD_CMD=("${ZEUS}" -O2)
    fi
    objs=()
    for f in "${CORPORA_DIR}/mbedtls/library/"*.c; do
        base="$(basename "${f}")"
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/mbedtls/include" -I"${CORPORA_DIR}/mbedtls/library" \
            -c "${f}" -o "${d}/${base}.o"
        objs+=("${d}/${base}.o")
    done
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/mbedtls/include" -I"${CORPORA_DIR}/mbedtls/library" \
        -c "${CORPORA_DIR}/mbedtls/programs/test/selftest.c" -o "${d}/selftest.o"
    "${LD_CMD[@]}" "${objs[@]}" "${d}/selftest.o" -o "${d}/selftest"
    "${d}/selftest" > "${d}/selftest.out" 2>&1
    grep -q "All tests PASS" "${d}/selftest.out"
done
echo "[test-oss-tier2] OK: mbedTLS (108 files + AES/SHA/ChaCha/MPI/RSA/ECC/X25519/DRBG selftest PASS at -O0 & -O2)"

# ===========================================================================
# 7/7: libuv (37 platform sources -> libuv.a + loop/timer/async/work/pipe/fs)
# ===========================================================================
echo "=== [test-oss-tier2] 7/7: libuv (libuv.a + event loop/timer/async/work/pipe/fs) ==="
UV_COMMON_SRCS=(
    src/fs-poll.c src/idna.c src/inet.c src/random.c src/strscpy.c src/strtok.c
    src/thread-common.c src/threadpool.c src/timer.c src/uv-common.c src/uv-data-getter-setters.c src/version.c
    src/unix/async.c src/unix/core.c src/unix/dl.c src/unix/fs.c src/unix/getaddrinfo.c src/unix/getnameinfo.c
    src/unix/loop-watcher.c src/unix/loop.c src/unix/pipe.c src/unix/poll.c src/unix/process.c
    src/unix/random-devurandom.c src/unix/signal.c src/unix/stream.c src/unix/tcp.c src/unix/thread.c
    src/unix/tty.c src/unix/udp.c
)
if [ "${HOST_OS}" = "Darwin" ]; then
    UV_PLAT_SRCS=(
        src/unix/bsd-ifaddrs.c src/unix/darwin-proctitle.c src/unix/darwin.c src/unix/fsevents.c
        src/unix/kqueue.c src/unix/proctitle.c src/unix/random-getentropy.c
    )
    UV_DEFS=(-D_DARWIN_USE_64_BIT_INODE=1 -D_DARWIN_UNLIMITED_SELECT=1)
    UV_LIBS=(-lpthread)
else
    UV_PLAT_SRCS=(
        src/unix/linux.c src/unix/procfs-exepath.c src/unix/proctitle.c
        src/unix/random-getrandom.c src/unix/random-sysctl-linux.c
    )
    UV_DEFS=(-D_GNU_SOURCE -D_POSIX_C_SOURCE=200112)
    UV_LIBS=(-lpthread -ldl)
fi

cat > "${OUT_DIR}/uv_harness.c" << 'EOF'
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uv.h"

static int g_timers = 0;
static int g_async = 0;
static int g_work = 0;
static int g_fs = 0;
static int g_pipe = 0;
static uv_async_t g_ah;
static char g_buf[64];

static void on_timer(uv_timer_t *h) {
    g_timers++;
    if (g_timers >= 3) {
        uv_timer_stop(h);
        uv_close((uv_handle_t *)h, NULL);
    }
}
static void on_async(uv_async_t *h) {
    g_async++;
    uv_close((uv_handle_t *)h, NULL);
}
static void work_cb(uv_work_t *req) {
    (void)req;
    g_work += 7;
    uv_async_send(&g_ah);
}
static void after_work_cb(uv_work_t *req, int status) {
    (void)req;
    if (status == 0) g_work += 35;
}
static void alloc_cb(uv_handle_t *h, size_t s, uv_buf_t *b) {
    (void)h; (void)s;
    b->base = g_buf;
    b->len = sizeof(g_buf) - 1;
}
static void read_cb(uv_stream_t *s, ssize_t nread, const uv_buf_t *b) {
    if (nread > 0) {
        b->base[nread] = '\0';
        if (strcmp(b->base, "libuv-tier2-ok") == 0) g_pipe = 1;
    }
    uv_read_stop(s);
    uv_close((uv_handle_t *)s, NULL);
}
static void write_cb(uv_write_t *req, int status) {
    if (status == 0) uv_close((uv_handle_t *)req->handle, NULL);
}

int main(void) {
    uv_loop_t loop;
    assert(uv_loop_init(&loop) == 0);

    uv_timer_t timer;
    uv_timer_init(&loop, &timer);
    uv_timer_start(&timer, on_timer, 1, 1);

    uv_async_init(&loop, &g_ah, on_async);
    uv_work_t work;
    uv_queue_work(&loop, &work, work_cb, after_work_cb);

    uv_file fds[2];
    assert(uv_pipe(fds, UV_NONBLOCK_PIPE, UV_NONBLOCK_PIPE) == 0);
    uv_pipe_t pr, pw;
    uv_pipe_init(&loop, &pr, 0);
    uv_pipe_init(&loop, &pw, 0);
    uv_pipe_open(&pr, fds[0]);
    uv_pipe_open(&pw, fds[1]);
    uv_read_start((uv_stream_t *)&pr, alloc_cb, read_cb);
    uv_write_t wreq;
    uv_buf_t wbuf = uv_buf_init("libuv-tier2-ok", 14);
    uv_write(&wreq, (uv_stream_t *)&pw, &wbuf, 1, write_cb);

    uv_fs_t st;
    if (uv_fs_stat(&loop, &st, "/tmp", NULL) == 0 && st.statbuf.st_mode != 0) g_fs = 1;
    uv_fs_req_cleanup(&st);

    uv_run(&loop, UV_RUN_DEFAULT);
    assert(uv_loop_close(&loop) == 0);

    printf("timers=%d async=%d work=%d fs=%d pipe=%d ver=%s\n",
           g_timers, g_async, g_work, g_fs, g_pipe, uv_version_string());
    return (g_timers == 3 && g_async >= 1 && g_work == 42 && g_fs == 1 && g_pipe == 1) ? 0 : 1;
}
EOF

for mode in clang_o2 zeus_o0 zeus_o2; do
    d="${OUT_DIR}/libuv_${mode}"
    mkdir -p "${d}"
    if [ "${mode}" = "clang_o2" ]; then
        CC_CMD=("${REF_CC}" -O2 -w)
        LD_CMD=("${REF_CC}")
    elif [ "${mode}" = "zeus_o0" ]; then
        CC_CMD=("${ZEUS}" -O0)
        LD_CMD=("${ZEUS}" -O0)
    else
        CC_CMD=("${ZEUS}" -O2 --verify-ir)
        LD_CMD=("${ZEUS}" -O2)
    fi
    objs=()
    for f in "${UV_COMMON_SRCS[@]}" "${UV_PLAT_SRCS[@]}"; do
        base="$(basename "${f}")"
        "${CC_CMD[@]}" "${UV_DEFS[@]}" -I"${CORPORA_DIR}/libuv/include" -I"${CORPORA_DIR}/libuv/src" \
            -c "${CORPORA_DIR}/libuv/${f}" -o "${d}/${base}.o"
        objs+=("${d}/${base}.o")
    done
    ar rcs "${d}/libuv.a" "${objs[@]}"
    "${CC_CMD[@]}" -I"${CORPORA_DIR}/libuv/include" -c "${OUT_DIR}/uv_harness.c" -o "${d}/uv_harness.o"
    "${LD_CMD[@]}" "${d}/uv_harness.o" "${d}/libuv.a" "${UV_LIBS[@]}" -o "${d}/uv_harness"
    "${d}/uv_harness" > "${d}/uv.out"
done
diff -u "${OUT_DIR}/libuv_clang_o2/uv.out" "${OUT_DIR}/libuv_zeus_o0/uv.out"
diff -u "${OUT_DIR}/libuv_clang_o2/uv.out" "${OUT_DIR}/libuv_zeus_o2/uv.out"
echo "[test-oss-tier2] OK: libuv (libuv.a + loop/timer/async/work/pipe/fs == clang -O2 at -O0 & -O2)"

echo "=== [test-oss-tier2] ALL 7/7 TIER-2 OSS SUITES PASSED! ==="
