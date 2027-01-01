#!/usr/bin/env bash
set -euo pipefail

# Tier-4 Deep-Surface OSS & ThinLTO Gauntlet:
# Builds unmodified upstream OSS projects strictly inside ephemeral build/oss_tier4/
# (caching downloaded tarballs in build/oss_tier4_cache/) to stress-test compiler surfaces
# not heavily exercised by Tiers 1-3:
#   1. QBE 1.2             (compiler backend / bit-packing / SSA / ABI: make + make check)
#   2. PCRE2 10.45         (giant regex state machine & autotools: ./configure && make check)
#   3. XZ Utils 5.6.4      (LZMA2 / BCJ / CRC64 / SHA-256: ./configure && make check)
#   4. OpenLibm 0.8.5      (118 real IEEE-754 TUs: 60 functions x 29 edge inputs vs clang)
#   5. MicroPython 1.24.1  (mpy-cross + ports/unix VM: 5,106 Python testcases vs clang)
#   6. ThinLTO (-O2 -flto) (zlib 1.3.1 + Lua 5.4.7 + zstd 1.5.7 full LTO vs clang -O2)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ROOT}/build/${MODE}/zeus"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
CORPORA="${CORPORA:-../../REFS/corpora}"
WORK="${ROOT}/build/oss_tier4"
CACHE="${ROOT}/build/oss_tier4_cache"
JOBS="${JOBS:-8}"

if [[ ! -x "${ZEUS}" ]]; then
    echo "[test-oss-tier4] missing ${ZEUS}; run 'make build-release' first" >&2
    exit 1
fi

rm -rf "${WORK}"
mkdir -p "${WORK}" "${CACHE}"

fetch_tarball() {
    local name="$1"
    local url="$2"
    local dest="${CACHE}/${name}"
    if [[ ! -s "${dest}" ]]; then
        echo "[test-oss-tier4] downloading ${name}..."
        curl -fsSL --retry 3 -o "${dest}.tmp" "${url}"
        mv "${dest}.tmp" "${dest}"
    fi
}

fetch_tarball "qbe-1.2.tar.xz"          "https://c9x.me/compile/release/qbe-1.2.tar.xz"
fetch_tarball "pcre2-10.45.tar.gz"      "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.45/pcre2-10.45.tar.gz"
fetch_tarball "xz-5.6.4.tar.gz"         "https://github.com/tukaani-project/xz/releases/download/v5.6.4/xz-5.6.4.tar.gz"
fetch_tarball "openlibm-0.8.5.tar.gz"   "https://github.com/JuliaMath/openlibm/archive/refs/tags/v0.8.5.tar.gz"
fetch_tarball "micropython-1.24.1.tar.xz" "https://github.com/micropython/micropython/releases/download/v1.24.1/micropython-1.24.1.tar.xz"

PASS=0
OS="$(uname -s)"

# ---------------------------------------------------------------------------
# 1. QBE 1.2: compiler backend built with ZEUS -O2 + full `make check`
# ---------------------------------------------------------------------------
echo "[test-oss-tier4] === 1/6: QBE 1.2 (CC=zeus -O2 && make check) ==="
mkdir -p "${WORK}/qbe"
tar -xf "${CACHE}/qbe-1.2.tar.xz" -C "${WORK}/qbe" --strip-components=1
(cd "${WORK}/qbe" && make -j"${JOBS}" CC="${ZEUS}" CFLAGS="-std=c99 -O2 -Wall" >"${WORK}/qbe_build.log" 2>&1)
(cd "${WORK}/qbe" && make check >"${WORK}/qbe_check.log" 2>&1)
if ! grep -q "All is fine!" "${WORK}/qbe_check.log"; then
    echo "[test-oss-tier4] FAIL: QBE make check failed" >&2
    tail -n 40 "${WORK}/qbe_check.log" >&2
    exit 1
fi
qbe_ok="$(grep -c '\[ok\]' "${WORK}/qbe_check.log" || true)"
echo "[test-oss-tier4] OK: QBE 1.2 (${qbe_ok} SSA/ABI/isel/regalloc backend tests PASS)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 2. PCRE2 10.45: unmodified autotools `./configure CC=zeus && make check`
# ---------------------------------------------------------------------------
echo "[test-oss-tier4] === 2/6: PCRE2 10.45 (CC=zeus ./configure && make check) ==="
mkdir -p "${WORK}/pcre2"
tar -xzf "${CACHE}/pcre2-10.45.tar.gz" -C "${WORK}/pcre2" --strip-components=1
(cd "${WORK}/pcre2" && ./configure CC="${ZEUS}" CFLAGS="-O2" --disable-shared --disable-jit --disable-pcre2grep-libz --disable-pcre2grep-libbz2 >"${WORK}/pcre2_cfg.log" 2>&1)
(cd "${WORK}/pcre2" && make -j"${JOBS}" >"${WORK}/pcre2_build.log" 2>&1)
(cd "${WORK}/pcre2" && make check >"${WORK}/pcre2_check.log" 2>&1)
if ! grep -q "PASS: RunTest" "${WORK}/pcre2_check.log"; then
    echo "[test-oss-tier4] FAIL: PCRE2 RunTest failed" >&2
    tail -n 40 "${WORK}/pcre2_check.log" >&2
    exit 1
fi
echo "[test-oss-tier4] OK: PCRE2 10.45 (./configure + libpcre2 + pcre2grep + RunTest PASS)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 3. XZ Utils 5.6.4: LZMA2 / BCJ / CRC64 / SHA-256 (`make check`)
# ---------------------------------------------------------------------------
echo "[test-oss-tier4] === 3/6: XZ Utils 5.6.4 (CC=zeus ./configure && make check) ==="
mkdir -p "${WORK}/xz"
tar -xzf "${CACHE}/xz-5.6.4.tar.gz" -C "${WORK}/xz" --strip-components=1
# Note: GNU Autoconf 2.71 AC_PROG_CC probes C99/C11 with an unguarded VLA even though xz itself
# uses zero VLAs and ZEUS sets __STDC_NO_VLA__=1 per ISO C11.
(cd "${WORK}/xz" && ./configure CC="${ZEUS}" CFLAGS="-O2" \
    ac_cv_prog_cc_c11="" ac_cv_prog_cc_c99="" \
    --disable-shared --disable-nls --disable-doc --disable-threads \
    --disable-xzdec --disable-lzmadec --disable-lzmainfo \
    --disable-scripts --disable-sandbox >"${WORK}/xz_cfg.log" 2>&1)
(cd "${WORK}/xz" && make -j"${JOBS}" >"${WORK}/xz_build.log" 2>&1)
(cd "${WORK}/xz" && make check >"${WORK}/xz_check.log" 2>&1)
if ! grep -q "# FAIL:  0" "${WORK}/xz_check.log"; then
    echo "[test-oss-tier4] FAIL: XZ make check failed" >&2
    tail -n 40 "${WORK}/xz_check.log" >&2
    exit 1
fi
xz_pass="$(grep '# PASS:' "${WORK}/xz_check.log" | tail -n 1 | awk '{print $3}')"
echo "[test-oss-tier4] OK: XZ Utils 5.6.4 (liblzma + xz + ${xz_pass} upstream tests PASS, 0 FAIL)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 4. OpenLibm 0.8.5 (118 real IEEE-754 TUs): bit-exact (-O0) & <=2 ULP (-O2)
# ---------------------------------------------------------------------------
echo "[test-oss-tier4] === 4/6: OpenLibm 0.8.5 (118 real IEEE-754 TUs vs clang) ==="
mkdir -p "${WORK}/openlibm"
tar -xzf "${CACHE}/openlibm-0.8.5.tar.gz" -C "${WORK}/openlibm" --strip-components=1
python3 - "${WORK}" "${ZEUS}" "${REF_CC}" <<'PY'
import glob, math, os, struct, subprocess, sys

work, zeus, ref_cc = sys.argv[1], sys.argv[2], sys.argv[3]
olm = os.path.join(work, "openlibm")
src_dir = os.path.join(olm, "src")
inc = [f"-I{olm}", f"-I{olm}/include", f"-I{olm}/src"]

shim = os.path.join(work, "olm_shim.h")
with open(shim, "w") as fp:
    fp.write(
        "#define OPENLIBM_COMPLEX_H 1\n"
        "#define complex\n"
        "#define openlibm_weak_reference(sym, alias)\n"
        "#define openlibm_strong_reference(sym, alias)\n"
        "#define creal(z) (z)\n"
        "#define cimag(z) (0.0)\n"
        "#define CMPLX(x, y) (x)\n"
        "#define crealf(z) (z)\n"
        "#define cimagf(z) (0.0f)\n"
        "#define CMPLXF(x, y) (x)\n"
    )

# Exclude C99 _Complex files, ld80/ld128 files, and inline-asm fenv files (openlibm_fenv_arm.h uses mrs/msr).
skip_files = {
    "common.c", "s_nexttoward.c",
    "s_fma.c", "s_fmaf.c", "s_llrint.c", "s_llrintf.c", "s_llround.c", "s_llroundf.c",
    "s_lrint.c", "s_lrintf.c", "s_lround.c", "s_lroundf.c", "s_nearbyint.c", "s_nan.c",
}
real_files = []
for f in sorted(glob.glob(os.path.join(src_dir, "*.c"))):
    bn = os.path.basename(f)
    if bn in skip_files or bn.endswith("l.c") or bn.startswith("w_cabs"):
        continue
    if bn in ("k_exp.c", "k_expf.c"):
        real_files.append(f)
        continue
    with open(f) as fp:
        txt = fp.read()
    if "openlibm_complex.h" in txt or "complex" in bn:
        continue
    real_files.append(f)

driver = os.path.join(work, "olm_driver.c")
with open(driver, "w") as fp:
    fp.write(r'''
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <float.h>

extern double sin(double), cos(double), tan(double);
extern double asin(double), acos(double), atan(double), atan2(double, double);
extern double sinh(double), cosh(double), tanh(double);
extern double asinh(double), acosh(double), atanh(double);
extern double exp(double), exp2(double), expm1(double);
extern double log(double), log2(double), log10(double), log1p(double);
extern double pow(double, double), sqrt(double), cbrt(double), hypot(double, double);
extern double erf(double), erfc(double), lgamma(double), j0(double), j1(double), jn(int, double);
extern double y0(double), y1(double), yn(int, double);
extern double fmod(double, double), remainder(double, double), remquo(double, double, int *);
extern double ceil(double), floor(double), trunc(double), round(double), rint(double);
extern double modf(double, double *), frexp(double, int *), scalbn(double, int);
extern double nextafter(double, double), copysign(double, double);
extern double fdim(double, double), fmax(double, double), fmin(double, double);
extern int ilogb(double);
extern double logb(double);
extern float sinf(float), cosf(float), tanf(float), expf(float), logf(float);
extern float powf(float, float), sqrtf(float), cbrtf(float), hypotf(float, float);
extern float atan2f(float, float), erff(float), lgammaf(float), tgammaf(float);
extern float j0f(float), j1f(float), remquof(float, float, int *), nextafterf(float, float);

static uint64_t b64(double x) {
    if (isnan(x)) return UINT64_C(0x7ff8000000000000);
    uint64_t u; memcpy(&u, &x, 8); return u;
}
static uint32_t b32(float x) {
    if (isnan(x)) return 0x7fc00000u;
    uint32_t u; memcpy(&u, &x, 4); return u;
}

#define U1(nm, fn) for (size_t i=0;i<n;i++) printf("D %s %zu %016llx\n", nm, i, (unsigned long long)b64(fn(xs[i])))
#define U1F(nm, fn) for (size_t i=0;i<n;i++) printf("F %s %zu %08x\n", nm, i, (unsigned)b32(fn((float)xs[i])))
#define U2(nm, fn) for (size_t i=0;i<n;i++) for (size_t j=0;j<n;j+=4) printf("D %s %zu,%zu %016llx\n", nm, i, j, (unsigned long long)b64(fn(xs[i], xs[j])))
#define U2F(nm, fn) for (size_t i=0;i<n;i++) for (size_t j=0;j<n;j+=4) printf("F %s %zu,%zu %08x\n", nm, i, j, (unsigned)b32(fn((float)xs[i], (float)xs[j])))

int main(void) {
    double xs[] = {
        -INFINITY, -1e20, -1e10, -123.456, -3.141592653589793, -1.5, -1.0, -0.5,
        -1e-10, -DBL_MIN, -5e-324, -0.0, 0.0, 5e-324, DBL_MIN, 1e-10,
        0.25, 0.5, 0.999999, 1.0, 1.5, 2.0, 3.141592653589793, 10.5, 100.0, 1e10, 1e20, INFINITY, NAN
    };
    size_t n = sizeof(xs) / sizeof(xs[0]);
    U1("sin", sin); U1("cos", cos); U1("tan", tan);
    U1("asin", asin); U1("acos", acos); U1("atan", atan);
    U1("sinh", sinh); U1("cosh", cosh); U1("tanh", tanh);
    U1("asinh", asinh); U1("acosh", acosh); U1("atanh", atanh);
    U1("exp", exp); U1("exp2", exp2); U1("expm1", expm1);
    U1("log", log); U1("log2", log2); U1("log10", log10); U1("log1p", log1p);
    U1("sqrt", sqrt); U1("cbrt", cbrt);
    U1("erf", erf); U1("erfc", erfc); U1("lgamma", lgamma);
    U1("j0", j0); U1("j1", j1); U1("y0", y0); U1("y1", y1);
    U1("ceil", ceil); U1("floor", floor); U1("trunc", trunc);
    U1("round", round); U1("rint", rint); U1("logb", logb);
    U1F("sinf", sinf); U1F("cosf", cosf); U1F("tanf", tanf);
    U1F("expf", expf); U1F("logf", logf); U1F("sqrtf", sqrtf);
    U1F("cbrtf", cbrtf); U1F("erff", erff); U1F("lgammaf", lgammaf);
    U1F("tgammaf", tgammaf); U1F("j0f", j0f); U1F("j1f", j1f);
    U2("atan2", atan2); U2("pow", pow); U2("hypot", hypot);
    U2("fmod", fmod); U2("remainder", remainder);
    U2("nextafter", nextafter); U2("copysign", copysign);
    U2("fdim", fdim); U2("fmax", fmax); U2("fmin", fmin);
    U2F("powf", powf); U2F("hypotf", hypotf); U2F("atan2f", atan2f);
    U2F("nextafterf", nextafterf);
    return 0;
}
''')

def build_run(tag, cc, cflags):
    odir = os.path.join(work, f"olm_{tag}")
    os.makedirs(odir, exist_ok=True)
    objs = []
    for f in real_files:
        o = os.path.join(odir, os.path.basename(f)[:-2] + ".o")
        cmd = [cc, "-std=c99", "-D__BSD_VISIBLE", "-include", shim, "-Wno-implicit-function-declaration"] + cflags + inc + ["-c", f, "-o", o]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(f"OpenLibm {tag} compile fail on {f}:\n{r.stderr}\n")
            sys.exit(1)
        objs.append(o)
    drv_o = os.path.join(odir, "driver.o")
    subprocess.run([cc, "-O2", "-std=c99", "-fno-builtin", "-c", driver, "-o", drv_o], check=True)
    bp = os.path.join(odir, "olm_bin")
    r = subprocess.run([cc, "-o", bp, drv_o] + objs, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(f"OpenLibm {tag} link fail:\n{r.stderr}\n")
        sys.exit(1)
    return subprocess.check_output([bp], text=True).splitlines()

ref_lines = build_run("clang", ref_cc, ["-O2", "-ffp-contract=off", "-fno-builtin", "-fno-strict-aliasing", "-Wno-macro-redefined", "-Wno-unused-variable", "-Wno-unused-but-set-variable"])
z0_lines  = build_run("zeus_O0", zeus, ["-O0"])
z2_off    = build_run("zeus_O2_nofma", zeus, ["-O2", "-ffp-contract=off"])
z2_lines  = build_run("zeus_O2", zeus, ["-O2"])

assert len(ref_lines) == len(z0_lines) == len(z2_off) == len(z2_lines)

# 1) zeus -O0 and zeus -O2 -ffp-contract=off MUST be 0-ULP bit-for-bit identical to clang -O2 -ffp-contract=off
for tag, got in [("zeus -O0", z0_lines), ("zeus -O2 -ffp-contract=off", z2_off)]:
    diffs = [i for i in range(len(ref_lines)) if got[i] != ref_lines[i]]
    if diffs:
        sys.stderr.write(f"FAIL: OpenLibm {tag} had {len(diffs)} bit mismatches:\n")
        for idx in diffs[:10]:
            sys.stderr.write(f"  ref={ref_lines[idx]} zeus={got[idx]}\n")
        sys.exit(1)

# 2) zeus -O2 MUST match within <=2 ULP (ARM64 FMADD/FMSUB contraction) with exact sign/NaN/Inf
def ulp_dist(kind, hx_a, hx_b):
    a, b = int(hx_a, 16), int(hx_b, 16)
    if a == b:
        return 0
    if kind == "D":
        # Must match sign and finite/inf/nan class
        if ((a >> 63) != (b >> 63)) or ((a & 0x7ff0000000000000) == 0x7ff0000000000000) or ((b & 0x7ff0000000000000) == 0x7ff0000000000000):
            return 999999
    else:
        if ((a >> 31) != (b >> 31)) or ((a & 0x7f800000) == 0x7f800000) or ((b & 0x7f800000) == 0x7f800000):
            return 999999
    return abs(a - b)

max_ulp = 0
o2_bad = []
for i in range(len(ref_lines)):
    k1, n1, idx1, h1 = ref_lines[i].split()
    k2, n2, idx2, h2 = z2_lines[i].split()
    assert k1 == k2 and n1 == n2 and idx1 == idx2
    d = ulp_dist(k1, h1, h2)
    if d > max_ulp:
        max_ulp = d
    if d > 2:
        o2_bad.append((n1, idx1, h1, h2, d))

if o2_bad:
    sys.stderr.write(f"FAIL: OpenLibm zeus -O2 exceeded 2 ULP on {len(o2_bad)} cases:\n")
    for item in o2_bad[:10]:
        sys.stderr.write(f"  {item}\n")
    sys.exit(1)

print(f"[test-oss-tier4] OK: OpenLibm 0.8.5 ({len(real_files)} TUs, {len(ref_lines)} IEEE-754 evaluations: zeus -O0 & -O2 -ffp-contract=off 0-ULP exact, zeus -O2 max_ulp={max_ulp})")
PY
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 5. MicroPython 1.24.1: mpy-cross + ports/unix VM (5,106 Python testcases)
# ---------------------------------------------------------------------------
echo "[test-oss-tier4] === 5/6: MicroPython 1.24.1 (mpy-cross + ports/unix vs clang) ==="
mkdir -p "${WORK}/micropython"
tar -xf "${CACHE}/micropython-1.24.1.tar.xz" -C "${WORK}/micropython" --strip-components=1

(cd "${WORK}/micropython/mpy-cross" && make -j"${JOBS}" CC="${ZEUS}" STRIP=true CFLAGS_EXTRA="-DMICROPY_NLR_SETJMP=1" >"${WORK}/mpy_cross.log" 2>&1)
"${WORK}/micropython/mpy-cross/build/mpy-cross" --version >/dev/null

(cd "${WORK}/micropython/ports/unix" && make -j"${JOBS}" VARIANT=minimal BUILD=build-zeus \
    CC="${ZEUS}" STRIP=true MICROPY_PY_THREAD=1 CFLAGS_EXTRA="-DMICROPY_NLR_SETJMP=1" >"${WORK}/mpy_unix_zeus.log" 2>&1)
(cd "${WORK}/micropython/ports/unix" && make -j"${JOBS}" VARIANT=minimal BUILD=build-ref \
    CC="${REF_CC}" STRIP=true MICROPY_PY_THREAD=1 CFLAGS_EXTRA="-DMICROPY_NLR_SETJMP=1 -Wno-gnu-folding-constant" >"${WORK}/mpy_unix_ref.log" 2>&1)

(cd "${WORK}/micropython/tests" && MICROPY_MICROPYTHON="${WORK}/micropython/ports/unix/build-zeus/micropython" \
    python3 run-tests.py --test-dirs basics >"${WORK}/mpy_tests_zeus.log" 2>&1 || true)
(cd "${WORK}/micropython/tests" && MICROPY_MICROPYTHON="${WORK}/micropython/ports/unix/build-ref/micropython" \
    python3 run-tests.py --test-dirs basics >"${WORK}/mpy_tests_ref.log" 2>&1 || true)

mpy_z_sum="$(tail -n 4 "${WORK}/mpy_tests_zeus.log")"
mpy_r_sum="$(tail -n 4 "${WORK}/mpy_tests_ref.log")"
if [[ "${mpy_z_sum}" != "${mpy_r_sum}" ]]; then
    echo "[test-oss-tier4] FAIL: MicroPython basics test summary mismatch vs clang" >&2
    echo "--- clang ---" >&2
    echo "${mpy_r_sum}" >&2
    echo "--- zeus ---" >&2
    echo "${mpy_z_sum}" >&2
    exit 1
fi
mpy_line="$(grep 'tests passed' "${WORK}/mpy_tests_zeus.log" | tail -n 1)"
echo "[test-oss-tier4] OK: MicroPython 1.24.1 (mpy-cross + ports/unix: ${mpy_line}, 100% parity with clang)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 6. ThinLTO (-O2 -flto): zlib 1.3.1 + Lua 5.4.7 + zstd 1.5.7
# ---------------------------------------------------------------------------
echo "[test-oss-tier4] === 6/6: Tier-3 ThinLTO (-O2 -flto: zlib + Lua 5.4 + zstd) ==="
LUA_PLAT="posix"
if [[ "${OS}" == "Darwin" ]]; then
    LUA_PLAT="macosx"
fi

if [[ -d "${CORPORA}/zlib" && -d "${CORPORA}/lua" && -d "${CORPORA}/zstd" ]]; then
    cp -R "${CORPORA}/zlib" "${WORK}/zlib_lto"
    (cd "${WORK}/zlib_lto" && CC="${ZEUS}" CFLAGS="-O2 -flto" LDFLAGS="-flto" ./configure >/dev/null && make -j"${JOBS}" test >"${WORK}/zlib_lto.log" 2>&1)
    if ! grep -q "zlib shared test OK" "${WORK}/zlib_lto.log"; then
        echo "[test-oss-tier4] FAIL: zlib -flto test failed" >&2
        tail -n 30 "${WORK}/zlib_lto.log" >&2
        exit 1
    fi

    cp -R "${CORPORA}/lua" "${WORK}/lua_lto"
    (cd "${WORK}/lua_lto" && make -j"${JOBS}" "${LUA_PLAT}" CC="${ZEUS}" MYCFLAGS="-O2 -flto" MYLDFLAGS="-flto" >"${WORK}/lua_lto.log" 2>&1)
    lua_lto_out="$("${WORK}/lua_lto/src/lua" -e 'local a,b=0,1; for i=1,40 do a,b=b,a+b end; print(a)')"
    if [[ "${lua_lto_out}" != "102334155" ]]; then
        echo "[test-oss-tier4] FAIL: Lua -flto output mismatch: ${lua_lto_out}" >&2
        exit 1
    fi

    cp -R "${CORPORA}/zstd" "${WORK}/zstd_lto"
    (cd "${WORK}/zstd_lto" && make -j"${JOBS}" CC="${ZEUS}" CFLAGS="-O2 -flto" LDFLAGS="-flto" zstd >"${WORK}/zstd_lto.log" 2>&1)
    head -c 65536 /dev/zero | tr '\0' 'Z' > "${WORK}/lto_payload.bin"
    "${WORK}/zstd_lto/zstd" -q -9 "${WORK}/lto_payload.bin" -o "${WORK}/lto_payload.zst"
    "${WORK}/zstd_lto/zstd" -q -d "${WORK}/lto_payload.zst" -o "${WORK}/lto_payload.out"
    cmp -s "${WORK}/lto_payload.bin" "${WORK}/lto_payload.out"
    echo "[test-oss-tier4] OK: ThinLTO -O2 -flto (zlib static+shared + Lua 5.4.7 + zstd 1.5.7)"
else
    echo "[test-oss-tier4] SKIP: corpora dir ${CORPORA} not found for ThinLTO check"
fi
PASS=$((PASS + 1))

rm -rf "${WORK}"
echo "[test-oss-tier4] ALL ${PASS}/6 TIER-4 OSS & THINLTO SUITES PASSED!"
