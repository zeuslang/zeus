#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/x86_64_tests"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

# 1. Verify x86_64-linux ELF emission & objdump disassembly
"${ZEUS}" --target=x86_64-linux -O2 --verify-ir -c "${ROOT}/tests/corpus/01_arith_64.c" -o "${OUT_DIR}/arith_linux_x64.o"
/usr/bin/objdump -d -r "${OUT_DIR}/arith_linux_x64.o" > "${OUT_DIR}/arith_linux_x64.asm"
grep -q "elf64-x86-64" "${OUT_DIR}/arith_linux_x64.asm"
echo "[test-x86_64:${MODE}] OK: x86_64-linux ELF64 emission + objdump verified"

# 2. Verify all 19 corpus C11 differential tests on x86_64-darwin via Rosetta 2!
if ! arch -x86_64 /usr/bin/true 2>/dev/null; then
    echo "[test-x86_64:${MODE}] SKIP: Rosetta 2 (arch -x86_64) not available on this host"
    exit 0
fi

for tc in "${ROOT}/tests/corpus/"*.c; do
    name="$(basename "${tc}" .c)"
    ref_bin="${OUT_DIR}/${name}_clang"
    ref_out="${OUT_DIR}/${name}_clang.out"
    cc -arch x86_64 -std=c11 -O2 "${tc}" -o "${ref_bin}" 2>/dev/null
    arch -x86_64 "${ref_bin}" > "${ref_out}"

    for opt in -O0 -O1 -O2; do
        zeus_bin="${OUT_DIR}/${name}_zeus_${opt#-}"
        zeus_out="${OUT_DIR}/${name}_zeus_${opt#-}.out"
        "${ZEUS}" --target=x86_64-darwin "${opt}" --verify-ir "${tc}" -o "${zeus_bin}"
        arch -x86_64 "${zeus_bin}" > "${zeus_out}"
        if ! diff -u "${ref_out}" "${zeus_out}"; then
            echo "[test-x86_64:${MODE}] FAIL: ${name} (${opt}) output mismatch vs clang -arch x86_64!" >&2
            exit 1
        fi
    done
    echo "[test-x86_64:${MODE}] OK: ${name} (-O0 -O1 -O2 x86_64-darwin Rosetta 2 == clang)"
done

# 3. Bidirectional clang -arch x86_64 <-> zeus --target=x86_64-darwin ABI interop matrix!
for opt in -O0 -O1 -O2; do
    "${ZEUS}" --target=x86_64-darwin "${opt}" --verify-ir -c "${ROOT}/tests/abi/abi_zeus.c" -o "${OUT_DIR}/abi_zeus_${opt#-}.o"
    cc -arch x86_64 -std=c11 -O2 -c "${ROOT}/tests/abi/abi_clang.c" -o "${OUT_DIR}/abi_clang.o"
    cc -arch x86_64 "${OUT_DIR}/abi_clang.o" "${OUT_DIR}/abi_zeus_${opt#-}.o" -o "${OUT_DIR}/abi_x64_${opt#-}"
    arch -x86_64 "${OUT_DIR}/abi_x64_${opt#-}"
    echo "[test-x86_64:${MODE}] OK: bidirectional clang -arch x86_64 <-> zeus ABI matrix (${opt}) PASSED!"
done

# 4. Safe C x86_64-darwin runtime trap verification via Rosetta 2 (IR_TRAP -> UD2)
SC_X64_TRAPS=0
for tc in "${ROOT}/tests/safec/trap/trap_"*.c; do
    tname="$(basename "${tc}" .c)"
    tbin="${OUT_DIR}/safec_${tname}_x64"
    "${ZEUS}" --target=x86_64-darwin -fsafe-c -O2 --verify-ir "${tc}" -o "${tbin}"
    set +e
    arch -x86_64 "${tbin}" >/dev/null 2>&1
    xrc=$?
    set -e
    if [ "${xrc}" -eq 0 ]; then
        echo "[test-x86_64:${MODE}] FAIL: Safe C ${tname} did NOT trap on x86_64!" >&2
        exit 1
    fi
    SC_X64_TRAPS=$((SC_X64_TRAPS + 1))
done
echo "[test-x86_64:${MODE}] OK: ${SC_X64_TRAPS}/${SC_X64_TRAPS} Safe C runtime trap tests trapped on x86_64 Rosetta 2"

# 5. x86_64 Direct AST -> Machine Code Fast Path (-O0 WITHOUT --verify-ir, int + leaf FP SSE2!)
FAST_SRC="${OUT_DIR}/x64_fast_o0.c"
cat > "${FAST_SRC}" << 'EOF'
static int fast_int(int a, int b, unsigned u, long l) {
    int x = (a + b) * 3 - (a ^ b);
    int d = (b != 0) ? (x / (b | 1)) + (x % (b | 1)) : 0;
    unsigned ur = (u / 3u) + (u % 5u) + (u >> 2) + (u << 1);
    int c = (a < b) + (a <= b) + (a > b) + (a >= b) + (a == b) + (a != b);
    int sc = ((a > 0) && (b > 0)) || ((u == 0u) && !(a == 0));
    int acc = d + (int)ur + c + sc + (int)(l >> 2);
    acc += 5; acc -= 2; acc *= 3; acc /= 2; acc %= 503;
    acc &= 0xfff; acc |= 7; acc ^= 3; acc <<= 1; acc >>= 1;
    int p1 = ++acc;
    int p2 = acc--;
    int p3 = --acc;
    int p4 = acc++;
    int p = p1 + p2 + p3 + p4;
    for (int i = 0; i < 5; i++) {
        if (i == 2) continue;
        if (i == 4) break;
        p += i * 9;
    }
    int w = 3;
    while (w > 0) { p ^= w * 13; w--; }
    int dw = 0;
    do { p += dw * 5; dw++; } while (dw < 3);
    return p + (-a) + (!b);
}
static double fast_fp(double a, double b, float fa, float fb) {
    double r = (a + b) * (a - b);
    if (b != 0.0) { r = r / b; }
    float fr = (fa + fb) * (fa - fb);
    if (fb != 0.0f) { fr = fr / fb; }
    int cmp = (a < b) + (a <= b) + (a > b) + (a >= b) + (a == b) + (a != b) + (fa < fb) + (fa > fb);
    int iv = (int)r + (int)fr;
    double out = -r + (double)iv + (double)fr + (double)cmp;
    for (int i = 0; i < 4; i++) { out += (double)i * 0.25; }
    return out;
}
int main(void) {
    int ri = fast_int(17, 5, 42u, 100L) + fast_int(-9, 3, 7u, -40L);
    double rf = fast_fp(6.5, 2.0, 4.5f, 1.5f) + fast_fp(1.5, 4.0, 1.0f, 3.0f);
    int check = ri + (int)(rf * 4.0);
    return (check & 0x7f);
}
EOF
cc -arch x86_64 -std=c11 -ffp-contract=off -O2 "${FAST_SRC}" -o "${OUT_DIR}/x64_fast_ref"
set +e
arch -x86_64 "${OUT_DIR}/x64_fast_ref"
REF_FAST_RC=$?
set -e
"${ZEUS}" --target=x86_64-darwin -O0 "${FAST_SRC}" -o "${OUT_DIR}/x64_fast_zeus"
set +e
arch -x86_64 "${OUT_DIR}/x64_fast_zeus"
ZEUS_FAST_RC=$?
set -e
if [ "${ZEUS_FAST_RC}" -ne "${REF_FAST_RC}" ]; then
    echo "[test-x86_64:${MODE}] FAIL: x86_64 -O0 rc=${ZEUS_FAST_RC} != clang rc=${REF_FAST_RC}!" >&2
    exit 1
fi
echo "[test-x86_64:${MODE}] OK: x86_64 -O0 codegen (int + leaf FP SSE2) == clang (rc=${ZEUS_FAST_RC})"

# 6. x86_64 Safe C pass/ suite compiled & executed under Rosetta 2 (-O0 and -O2)
SC_X64_PASS=0
for tc in "${ROOT}/tests/safec/pass/"*.c; do
    tname="$(basename "${tc}" .c)"
    ref_bin="${OUT_DIR}/safec_${tname}_clang_x64"
    ref_out="${OUT_DIR}/safec_${tname}_clang_x64.out"
    cc -arch x86_64 -std=c11 -O2 -idirafter "${ROOT}/include/zeus_builtin" -include "${ROOT}/include/zeus_builtin/safec.h" "${tc}" -o "${ref_bin}" 2>/dev/null
    arch -x86_64 "${ref_bin}" > "${ref_out}"
    for opt in -O0 -O2; do
        tbin="${OUT_DIR}/safec_${tname}_zeus_x64_${opt#-}"
        tout="${OUT_DIR}/safec_${tname}_zeus_x64_${opt#-}.out"
        "${ZEUS}" --target=x86_64-darwin -fsafe-c "${opt}" --verify-ir "${tc}" -o "${tbin}"
        arch -x86_64 "${tbin}" > "${tout}"
        if ! diff -u "${ref_out}" "${tout}"; then
            echo "[test-x86_64:${MODE}] FAIL: Safe C ${tname} (${opt}) mismatch on x86_64!" >&2
            exit 1
        fi
    done
    SC_X64_PASS=$((SC_X64_PASS + 1))
done
echo "[test-x86_64:${MODE}] OK: ${SC_X64_PASS}/${SC_X64_PASS} Safe C pass/ tests passed on x86_64 Rosetta 2 (-O0 & -O2 == clang)"

# 7. x86_64 SSE4.1 / no-SSE4.1 runtime parity + AVX2/FMA codegen verification
for feat in "-mno-sse4.1" "-msse4.1"; do
    ftag="${feat#-}"
    vbin="${OUT_DIR}/widen_simd_${ftag}"
    vout="${OUT_DIR}/widen_simd_${ftag}.out"
    "${ZEUS}" --target=x86_64-darwin -O2 "${feat}" --verify-ir "${ROOT}/tests/corpus/55_widen_simd_reductions.c" -o "${vbin}"
    arch -x86_64 "${vbin}" > "${vout}"
    if ! diff -u "${OUT_DIR}/55_widen_simd_reductions_clang.out" "${vout}"; then
        echo "[test-x86_64:${MODE}] FAIL: x86_64 SIMD ${feat} mismatch!" >&2
        exit 1
    fi
done
"${ZEUS}" --target=x86_64-darwin -O2 -mavx2 -mfma -ffp-contract=fast --verify-ir -c "${ROOT}/bench/vec_kernel.c" -o "${OUT_DIR}/vec_avx2.o"
/usr/bin/objdump -d "${OUT_DIR}/vec_avx2.o" > "${OUT_DIR}/vec_avx2.asm"
grep -qE "vfmadd231ps.*%ymm" "${OUT_DIR}/vec_avx2.asm"
grep -qE "vfmadd231pd.*%ymm" "${OUT_DIR}/vec_avx2.asm"
grep -qE "vpaddd.*%ymm" "${OUT_DIR}/vec_avx2.asm"
grep -qE "vpmulld.*%ymm" "${OUT_DIR}/vec_avx2.asm"
grep -qE "vextracti128" "${OUT_DIR}/vec_avx2.asm"
grep -qE "vzeroupper" "${OUT_DIR}/vec_avx2.asm"
echo "[test-x86_64:${MODE}] OK: x86_64 -mno-sse4.1 / -msse4.1 Rosetta 2 parity + 256-bit -mavx2 -mfma codegen verified"

# 8. x86_64 Win64 ABI corners (32B shadow space, hidden struct ptr, variadics, __chkstk, -O0)
WIN64_SRC="${OUT_DIR}/win64_abi_corners.c"
cat > "${WIN64_SRC}" << 'EOF'
#include <stdarg.h>
#include <stdint.h>
typedef struct { uint8_t a, b, c; } S3;
typedef struct { int64_t a, b, c; } S24;
S24 make_s24(S3 s, double d, int k, ...) {
    va_list ap;
    va_start(ap, k);
    int64_t acc = (int64_t)s.a + s.b + s.c + (int64_t)d;
    for (int i = 0; i < k; i++) { acc += va_arg(ap, int64_t); }
    va_end(ap);
    S24 r = { acc, acc + 1, acc + 2 };
    return r;
}
int big_frame(int n) {
    volatile char buf[12288];
    buf[0] = (char)n;
    buf[12287] = (char)(n + 1);
    return (int)buf[0] + (int)buf[12287];
}
int fast_win64(int a, int b, int c, int d) {
    int s = a + b * 3 - c + d;
    for (int i = 0; i < 4; i++) { s ^= (i + a); }
    return s;
}
int main(void) {
    S3 s3 = {1, 2, 3};
    S24 r = make_s24(s3, 4.0, 2, (int64_t)10, (int64_t)20);
    return (int)(r.a + big_frame(5) + fast_win64(1, 2, 3, 4));
}
EOF
for opt in -O0 -O2; do
    wtag="${opt#-}"
    "${ZEUS}" --target=x86_64-windows "${opt}" -c "${WIN64_SRC}" -o "${OUT_DIR}/win64_${wtag}.obj"
    /usr/bin/objdump -d -r "${OUT_DIR}/win64_${wtag}.obj" > "${OUT_DIR}/win64_${wtag}.asm"
    grep -q "coff-x86-64" "${OUT_DIR}/win64_${wtag}.asm"
    grep -qE "0x1000,.*%rsp" "${OUT_DIR}/win64_${wtag}.asm"
done
"${ZEUS}" --target=x86_64-windows -O2 "${WIN64_SRC}" -o "${OUT_DIR}/win64_corners.exe"
test -s "${OUT_DIR}/win64_corners.exe"
echo "[test-x86_64:${MODE}] OK: x86_64-windows Win64 ABI corners (S3/S24/varargs/__chkstk/-O0 + PE32+ link) verified"

# 9. x86_64 target under zeus_interp (verifies cross-target IR runs identically in interpreter)
for tc in 01_arith_64 05_abi_structs_hfa 06_varargs_control 11_linalg_fft; do
    iout="${OUT_DIR}/${tc}_x64_interp.out"
    "${ZEUS}" --target=x86_64-darwin -O2 --verify-ir -run-interp "${ROOT}/tests/corpus/${tc}.c" > "${iout}"
    if ! diff -u "${OUT_DIR}/${tc}_clang.out" "${iout}"; then
        echo "[test-x86_64:${MODE}] FAIL: x86_64-darwin zeus_interp mismatch on ${tc}!" >&2
        exit 1
    fi
done
echo "[test-x86_64:${MODE}] OK: x86_64-darwin zeus_interp cross-target verification passed"

# 10. Real-world OSS libraries on x86_64-darwin via Rosetta 2 (cJSON, zlib, stb, Lua 5.4, Lua 5.5.1, SQLite 3)
CORPORA_DIR="${CORPORA_DIR:-../../REFS/corpora}"
if [ -d "${CORPORA_DIR}/cjson" ] && [ -d "${CORPORA_DIR}/zlib" ] && [ -d "${CORPORA_DIR}/stb" ] && \
   [ -d "${CORPORA_DIR}/lua/src" ] && [ -d "${CORPORA_DIR}/lua55/src" ] && [ -f "${CORPORA_DIR}/sqlite/sqlite3.c" ]; then
    echo "=== [test-x86_64:${MODE}] 10. Real-world OSS libraries on x86_64-darwin Rosetta 2 ==="
    OSS_DIR="${OUT_DIR}/oss"
    mkdir -p "${OSS_DIR}"

    # 10.1 cJSON
    for mode in clang_o2 zeus_o2; do
        d="${OSS_DIR}/cjson_${mode}"
        mkdir -p "${d}"
        if [ "${mode}" = "clang_o2" ]; then
            CC_CMD=(cc -arch x86_64 -std=c11 -O2 -w)
        else
            CC_CMD=("${ZEUS}" --target=x86_64-darwin -O2 --verify-ir)
        fi
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -c "${CORPORA_DIR}/cjson/cJSON.c" -o "${d}/cJSON.o"
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/cjson" -c "${CORPORA_DIR}/cjson/test.c" -o "${d}/test.o"
        cc -arch x86_64 "${d}/cJSON.o" "${d}/test.o" -lm -o "${d}/test_bin"
        arch -x86_64 "${d}/test_bin" > "${d}/test.out"
    done
    diff -u "${OSS_DIR}/cjson_clang_o2/test.out" "${OSS_DIR}/cjson_zeus_o2/test.out"
    echo "[test-x86_64:${MODE}] OK: OSS 1/6 cJSON (x86_64 Rosetta 2 == clang -arch x86_64 -O2)"

    # 10.2 zlib
    ZLIB_SRCS=(
        adler32.c compress.c crc32.c deflate.c gzclose.c gzlib.c gzread.c gzwrite.c
        infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c
    )
    for mode in clang_o2 zeus_o2; do
        d="${OSS_DIR}/zlib_${mode}"
        mkdir -p "${d}"
        if [ "${mode}" = "clang_o2" ]; then
            CC_CMD=(cc -arch x86_64 -std=c11 -O2 -w)
        else
            CC_CMD=("${ZEUS}" --target=x86_64-darwin -O2 --verify-ir)
        fi
        objs=()
        for f in "${ZLIB_SRCS[@]}"; do
            "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/${f}" -o "${d}/${f}.o"
            objs+=("${d}/${f}.o")
        done
        "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/test/example.c" -o "${d}/example.o"
        "${CC_CMD[@]}" -DHAVE_UNISTD_H -I"${CORPORA_DIR}/zlib" -c "${CORPORA_DIR}/zlib/test/infcover.c" -o "${d}/infcover.o"
        cc -arch x86_64 "${objs[@]}" "${d}/example.o" -o "${d}/example"
        cc -arch x86_64 "${objs[@]}" "${d}/infcover.o" -o "${d}/infcover"
        (cd "${d}" && arch -x86_64 "${d}/example") > "${d}/example.out" 2>&1
        (cd "${d}" && arch -x86_64 "${d}/infcover") > "${d}/infcover.out" 2>&1
    done
    diff -u "${OSS_DIR}/zlib_clang_o2/example.out" "${OSS_DIR}/zlib_zeus_o2/example.out"
    diff -u "${OSS_DIR}/zlib_clang_o2/infcover.out" "${OSS_DIR}/zlib_zeus_o2/infcover.out"
    echo "[test-x86_64:${MODE}] OK: OSS 2/6 zlib (example + infcover, x86_64 Rosetta 2 == clang -arch x86_64 -O2)"

    # 10.3 stb (stb_sprintf + stb_ds + stb_image PNGs)
    cat > "${OSS_DIR}/stb_ds_runner.c" << 'EOF'
#define STB_DS_IMPLEMENTATION
#define STBDS_UNIT_TESTS
#include "stb_ds.h"
#include <stdio.h>
int main(void) { stbds_unit_tests(); printf("stbds PASS\n"); return 0; }
EOF
    cat > "${OSS_DIR}/stb_img_runner.c" << 'EOF'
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
    for mode in clang_o2 zeus_o2; do
        d="${OSS_DIR}/stb_${mode}"
        mkdir -p "${d}"
        if [ "${mode}" = "clang_o2" ]; then
            CC_CMD=(cc -arch x86_64 -std=c11 -O2 -w)
        else
            CC_CMD=("${ZEUS}" --target=x86_64-darwin -O2 --verify-ir)
        fi
        "${CC_CMD[@]}" -D_POSIX_C_SOURCE=200809L -DTEST_SPRINTF -DSTB_SPRINTF_IMPLEMENTATION \
            -I"${CORPORA_DIR}/stb" -c "${CORPORA_DIR}/stb/tests/test_sprintf.c" -o "${d}/sp.o"
        cc -arch x86_64 "${d}/sp.o" -lm -o "${d}/sp"
        arch -x86_64 "${d}/sp"
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/stb" -c "${OSS_DIR}/stb_img_runner.c" -o "${d}/img.o"
        cc -arch x86_64 "${d}/img.o" -lm -o "${d}/img"
        arch -x86_64 "${d}/img" "${PNGS[@]}" > "${d}/img.out"
        if [ "${mode}" = "zeus_o2" ]; then
            "${CC_CMD[@]}" -I"${CORPORA_DIR}/stb" -c "${OSS_DIR}/stb_ds_runner.c" -o "${d}/ds.o"
            cc -arch x86_64 "${d}/ds.o" -o "${d}/ds"
            arch -x86_64 "${d}/ds" > "${d}/ds.out"
        fi
    done
    diff -u "${OSS_DIR}/stb_clang_o2/img.out" "${OSS_DIR}/stb_zeus_o2/img.out"
    echo "[test-x86_64:${MODE}] OK: OSS 3/6 stb (test_sprintf + stb_ds + ${#PNGS[@]} PNGs, x86_64 Rosetta 2 == clang)"

    # 10.4 Lua 5.4 & 10.5 Lua 5.5.1
    cat > "${OSS_DIR}/lua_suite.lua" << 'EOF'
local s = 0
for i = 1, 2000 do
  s = s + ((i * 31) ~ (i << 3)) - (i // 7) + (i % 13)
end
print("arith", s)
local function make_adder(x) return function(y) x = x + y; return x end end
local a1, a2 = make_adder(10), make_adder(100)
print("closures", a1(5), a1(7), a2(3), a1(1))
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
local ok, err = pcall(function() error("boom42") end)
print("pcall", ok, err:match("boom%d+"))
local packed = string.pack("<i4dI8s1", -123456, 3.5, 0x1122334455667788, "zeus")
local pi, pd, pu, ps = string.unpack("<i4dI8s1", packed)
print("pack", pi, pd, string.format("%x", pu), ps)
print("math", string.format("%.6f %.6f", math.sin(1.0), math.sqrt(2.0)))
EOF
    cat > "${OSS_DIR}/lua55_extra.lua" << 'EOF'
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
    LUA_LIB_SRCS=(
        lapi.c lcode.c lctype.c ldebug.c ldo.c ldump.c lfunc.c lgc.c llex.c lmem.c
        lobject.c lopcodes.c lparser.c lstate.c lstring.c ltable.c ltm.c lundump.c
        lvm.c lzio.c lauxlib.c lbaselib.c lcorolib.c ldblib.c liolib.c lmathlib.c
        loadlib.c loslib.c lstrlib.c ltablib.c lutf8lib.c linit.c
    )
    for lver in lua lua55; do
        for mode in clang_o2 zeus_o2; do
            d="${OSS_DIR}/${lver}_${mode}"
            mkdir -p "${d}"
            if [ "${mode}" = "clang_o2" ]; then
                CC_CMD=(cc -arch x86_64 -std=c11 -O2 -w)
            else
                CC_CMD=("${ZEUS}" --target=x86_64-darwin -O2 --verify-ir)
            fi
            objs=()
            for f in "${LUA_LIB_SRCS[@]}"; do
                "${CC_CMD[@]}" -DLUA_USE_POSIX -I"${CORPORA_DIR}/${lver}/src" -c "${CORPORA_DIR}/${lver}/src/${f}" -o "${d}/${f}.o"
                objs+=("${d}/${f}.o")
            done
            "${CC_CMD[@]}" -DLUA_USE_POSIX -I"${CORPORA_DIR}/${lver}/src" -c "${CORPORA_DIR}/${lver}/src/lua.c" -o "${d}/lua.o"
            cc -arch x86_64 "${objs[@]}" "${d}/lua.o" -lm -o "${d}/lua"
            arch -x86_64 "${d}/lua" "${OSS_DIR}/lua_suite.lua" > "${d}/lua.out"
            if [ "${lver}" = "lua55" ]; then
                arch -x86_64 "${d}/lua" "${OSS_DIR}/lua55_extra.lua" >> "${d}/lua.out"
            fi
        done
        diff -u "${OSS_DIR}/${lver}_clang_o2/lua.out" "${OSS_DIR}/${lver}_zeus_o2/lua.out"
        echo "[test-x86_64:${MODE}] OK: OSS ${lver} (x86_64 Rosetta 2 == clang -arch x86_64 -O2)"
    done

    # 10.6 SQLite 3 (260k LOC amalgamation)
    cat > "${OSS_DIR}/sqlite_suite.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include "sqlite3.h"
static int cb(void *u, int n, char **v, char **c) {
    (void)u;
    for (int i = 0; i < n; i++) printf("%s=%s%s", c[i], v[i] ? v[i] : "NULL", (i + 1 < n) ? "|" : "\n");
    return 0;
}
int main(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 1;
    char *err = NULL;
    const char *sql =
        "CREATE TABLE t(id INTEGER PRIMARY KEY, cat TEXT, val REAL);"
        "INSERT INTO t VALUES(1,'a',10.5),(2,'b',20.25),(3,'a',30.75),(4,'b',40.5);"
        "SELECT cat, COUNT(*) AS c, printf('%.2f', SUM(val)) AS s FROM t GROUP BY cat ORDER BY cat;"
        "WITH RECURSIVE f(n,a,b) AS (SELECT 1,0,1 UNION ALL SELECT n+1,b,a+b FROM f WHERE n<12) "
        "SELECT n, a FROM f WHERE n>=10;"
        "CREATE VIRTUAL TABLE d USING fts5(k, v);"
        "INSERT INTO d VALUES('zeus','fast x86_64 optimizing compiler'),('sq','embedded sql engine');"
        "SELECT k FROM d WHERE d MATCH 'compiler';"
        "SELECT json_extract('{\"x\":[1,2,{\"y\":\"ok\"}]}', '$.x[2].y') AS j;"
        "PRAGMA integrity_check;";
    if (sqlite3_exec(db, sql, cb, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "sqlite err: %s\n", err ? err : "?");
        return 2;
    }
    sqlite3_close(db);
    return 0;
}
EOF
    for mode in clang_o2 zeus_o2; do
        d="${OSS_DIR}/sqlite_${mode}"
        mkdir -p "${d}"
        if [ "${mode}" = "clang_o2" ]; then
            CC_CMD=(cc -arch x86_64 -std=c11 -O2 -w)
        else
            CC_CMD=("${ZEUS}" --target=x86_64-darwin -O2 --verify-ir)
        fi
        "${CC_CMD[@]}" -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_THREADSAFE=1 \
            -c "${CORPORA_DIR}/sqlite/sqlite3.c" -o "${d}/sqlite3.o"
        "${CC_CMD[@]}" -I"${CORPORA_DIR}/sqlite" -c "${OSS_DIR}/sqlite_suite.c" -o "${d}/sqlite_suite.o"
        cc -arch x86_64 "${d}/sqlite3.o" "${d}/sqlite_suite.o" -lpthread -ldl -lm -o "${d}/sqlite_suite"
        arch -x86_64 "${d}/sqlite_suite" > "${d}/sqlite.out"
    done
    diff -u "${OSS_DIR}/sqlite_clang_o2/sqlite.out" "${OSS_DIR}/sqlite_zeus_o2/sqlite.out"
    echo "[test-x86_64:${MODE}] OK: OSS 6/6 SQLite 3 (260k LOC + FTS5/RTREE/JSON1, x86_64 Rosetta 2 == clang)"
else
    echo "[test-x86_64:${MODE}] SKIP: OSS corpora not found at ${CORPORA_DIR}"
fi

# 11. All 8 runtime macro-benchmarks on x86_64-darwin (zeus -O2 vs clang -arch x86_64 -O2)
echo "=== [test-x86_64:${MODE}] 11. x86_64 8-Benchmark Macro Suite (Rosetta 2) ==="
python3 - "${ROOT}" "${ZEUS}" "${OUT_DIR}/bench_x64" << 'PY'
import math, os, subprocess, sys, time

root, zeus, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)

def make_macro_wrapper(name, corpus_rel, reps):
    body = open(os.path.join(root, corpus_rel)).read()
    out_c = os.path.join(out, f"macro_{name}.c")
    wrapped = (
        "#include <stdio.h>\n"
        "static int _bench_quiet = 1;\n"
        "#define printf(...) (_bench_quiet ? 0 : printf(__VA_ARGS__))\n"
        + body.replace("int main(void)", "static int _bench_main(void)")
        + "\n#undef printf\n"
        + f"int main(void) {{\n"
        + f"    int rc = 0;\n"
        + f"    for (int _r = 0; _r < {reps}; _r++) {{\n"
        + f"        _bench_quiet = (_r + 1 < {reps});\n"
        + f"        rc |= _bench_main();\n"
        + f"    }}\n"
        + f"    return rc;\n"
        + f"}}\n"
    )
    open(out_c, "w").write(wrapped)
    return out_c

benches = [
    ("fib",           os.path.join(root, "bench", "fib.c")),
    ("mandelbrot",    os.path.join(root, "bench", "mandelbrot.c")),
    ("sieve_crc",     os.path.join(root, "bench", "sieve_crc.c")),
    ("vec_kernel",    os.path.join(root, "bench", "vec_kernel.c")),
    ("07_sha256",     make_macro_wrapper("07_sha256",     "tests/corpus/07_sha256.c",      800)),
    ("08_json",       make_macro_wrapper("08_json",       "tests/corpus/08_json_parser.c", 1500)),
    ("09_lz77_rb",    make_macro_wrapper("09_lz77_rb",    "tests/corpus/09_lz77_rbtree.c",  400)),
    ("11_linalg_fft", make_macro_wrapper("11_linalg_fft", "tests/corpus/11_linalg_fft.c",   600)),
]

def run_best(bin_path, reps=3):
    best = 1e9
    out_bytes = None
    for _ in range(reps):
        t0 = time.perf_counter()
        p = subprocess.run(["arch", "-x86_64", bin_path], capture_output=True, check=True)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < best:
            best = dt
        out_bytes = p.stdout
    return best, out_bytes

ratios = []
print(f"{'Benchmark':16s} {'clang -O2':>10s} {'zeus -O2':>10s} {'Ratio':>8s}")
for name, src in benches:
    cb = os.path.join(out, f"{name}_clang")
    mb = os.path.join(out, f"{name}_zeus")
    subprocess.run(["cc", "-arch", "x86_64", "-std=c11", "-ffp-contract=off", "-O2", src, "-lm", "-o", cb], check=True)
    subprocess.run([zeus, "--target=x86_64-darwin", "-O2", "--verify-ir", src, "-lm", "-o", mb], check=True)
    tc, oc = run_best(cb)
    tm, om = run_best(mb)
    if oc != om:
        print(f"FAIL: x86_64 benchmark {name} output mismatch vs clang -arch x86_64 -O2!", file=sys.stderr)
        sys.exit(1)
    r = tm / tc
    ratios.append(r)
    print(f"{name:16s} {tc:8.2f}ms {tm:8.2f}ms {r:7.2f}x")

gm = math.exp(sum(math.log(r) for r in ratios) / len(ratios))
print(f"x86_64 8-bench geometric mean (zeus -O2 / clang -O2): {gm:.3f}x")
PY

echo "[test-x86_64:${MODE}] ALL x86_64 TESTS PASSED!"
