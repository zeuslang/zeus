#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ZEUS:-${ROOT}/build/${MODE}/zeus}"
OUT_DIR="${ROOT}/build/${MODE}/test_simd"
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
REF_CC="${REF_CC:-$(command -v clang || command -v cc || command -v gcc)}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

STRICT_FLAGS=(
    -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow
    -Wconversion -Wsign-conversion -Wcast-qual
)

echo "=== [test-simd] 1/4: ARM64 <arm_neon.h> differential, Safe C & hardware codegen ==="
A64_SRC="${ROOT}/tests/unit/test_simd_arm64.c"
A64_SYSROOT_FLAGS=()
if [ "${HOST_OS}" = "Darwin" ]; then
    A64_TARGET="arm64-darwin"
    A64_DOT_FLAGS=()
else
    A64_TARGET="arm64-linux"
    A64_DOT_FLAGS=(-mdotprod -mfp16)
    if [ "${HOST_ARCH}" != "aarch64" ] && [ "${HOST_ARCH}" != "arm64" ] && \
       [ ! -f /usr/include/aarch64-linux-gnu/bits/libc-header-start.h ]; then
        A64_SYSROOT_FLAGS=(--sysroot=auto)
    fi
fi

# Strict C11 compile (-O0, -O2 --verify-ir, and -fsafe-c)
"${ZEUS}" --target="${A64_TARGET}" ${A64_SYSROOT_FLAGS[@]+"${A64_SYSROOT_FLAGS[@]}"} ${A64_DOT_FLAGS[@]+"${A64_DOT_FLAGS[@]}"} -O0 "${STRICT_FLAGS[@]}" -c "${A64_SRC}" -o "${OUT_DIR}/neon_o0.o"
"${ZEUS}" --target="${A64_TARGET}" ${A64_SYSROOT_FLAGS[@]+"${A64_SYSROOT_FLAGS[@]}"} ${A64_DOT_FLAGS[@]+"${A64_DOT_FLAGS[@]}"} -O2 --verify-ir "${STRICT_FLAGS[@]}" -c "${A64_SRC}" -o "${OUT_DIR}/neon_o2.o"
"${ZEUS}" --target="${A64_TARGET}" ${A64_SYSROOT_FLAGS[@]+"${A64_SYSROOT_FLAGS[@]}"} ${A64_DOT_FLAGS[@]+"${A64_DOT_FLAGS[@]}"} -O2 --verify-ir -fsafe-c -c "${A64_SRC}" -o "${OUT_DIR}/neon_safec.o"

# Verify real ARM64 NEON instructions in disassembly (LLVM & GNU objdump formats)
if command -v objdump >/dev/null 2>&1 && objdump -d "${OUT_DIR}/neon_o2.o" > "${OUT_DIR}/neon_o2.asm" 2>/dev/null; then
    for pat in 'ldr[[:space:]]+q' 'cmhs(\.16b|[[:space:]].*\.16b)' 'uminv(\.16b|[[:space:]].*\.16b)' 'tbl(\.16b|[[:space:]])' 'ext(\.16b|[[:space:]])' 'shl(\.16b|[[:space:]].*\.16b)' 'ushr(\.16b|[[:space:]].*\.16b)' 'fadd(\.4s|[[:space:]].*\.4s)' 'fmul(\.2d|[[:space:]].*\.2d)' 'sdot(\.4s|[[:space:]].*\.4s)' 'udot(\.4s|[[:space:]].*\.4s)' 'sdot(\.2s|[[:space:]].*\.2s)' 'udot(\.2s|[[:space:]].*\.2s)' 'fsqrt(\.4s|[[:space:]].*\.4s)' 'fmax(\.4s|[[:space:]].*\.4s)' 'fcvtzs(\.4s|[[:space:]].*\.4s)' 'sqadd(\.4s|[[:space:]].*\.4s)' 'frintp(\.2s|[[:space:]].*\.2s)' 'sshl[[:space:]]+d' 'rshrn(\.4h|[[:space:]].*\.4h)' 'shll(\.8h|[[:space:]].*\.8h)' 'shll(\.4s|[[:space:]].*\.4s)' 'shll(\.2d|[[:space:]].*\.2d)' 'fcvtl[[:space:]]' 'fcvtl2[[:space:]]' 'fcvtn[[:space:]]' 'fcvtn2[[:space:]]' 'fadd(\.8h|[[:space:]].*\.8h)' 'fsub(\.8h|[[:space:]].*\.8h)' 'fmul(\.8h|[[:space:]].*\.8h)' 'fmla(\.8h|[[:space:]].*\.8h)' 'fmla(\.4h|[[:space:]].*\.4h)'; do
        if ! grep -Eq "${pat}" "${OUT_DIR}/neon_o2.asm"; then
            echo "[test-simd] FAIL: missing expected ARM64 NEON instruction pattern '${pat}' in neon_o2.asm" >&2
            exit 1
        fi
    done
    echo "[test-simd] OK: ARM64 NEON hardware codegen verified (ldr q, cmhs, uminv, tbl, ext, shl, ushr, fadd.4s, fmul.2d, sdot/udot, fsqrt, fmax, fcvtzs, sqadd, frintp, sshl, rshrn)"
fi

# Native differential execution on ARM64 hosts
if [ "${HOST_ARCH}" = "arm64" ] || [ "${HOST_ARCH}" = "aarch64" ]; then
    REF_A64_FLAGS=()
    if [ "${HOST_OS}" != "Darwin" ]; then
        REF_A64_FLAGS=(-march=armv8.2-a+dotprod+fp16)
    fi
    "${REF_CC}" -O2 ${REF_A64_FLAGS[@]+"${REF_A64_FLAGS[@]}"} "${STRICT_FLAGS[@]}" "${A64_SRC}" -o "${OUT_DIR}/neon_ref"
    "${ZEUS}" -O0 "${OUT_DIR}/neon_o0.o" -o "${OUT_DIR}/neon_o0"
    "${ZEUS}" -O2 "${OUT_DIR}/neon_o2.o" -o "${OUT_DIR}/neon_o2"
    "${OUT_DIR}/neon_ref" > "${OUT_DIR}/neon_ref.out"
    "${OUT_DIR}/neon_o0"  > "${OUT_DIR}/neon_o0.out"
    "${OUT_DIR}/neon_o2"  > "${OUT_DIR}/neon_o2.out"
    diff -u "${OUT_DIR}/neon_ref.out" "${OUT_DIR}/neon_o0.out"
    diff -u "${OUT_DIR}/neon_ref.out" "${OUT_DIR}/neon_o2.out"
    echo "[test-simd] OK: ARM64 <arm_neon.h> differential execution (-O0 & -O2 == clang -O2)"
fi

echo "=== [test-simd] 2/4: x86_64 <immintrin.h> (SSE2/SSSE3/SSE4.1/SSE4.2) differential & codegen ==="
X64_SRC="${ROOT}/tests/unit/test_simd_x86_64.c"
X64_EXTRA_FLAGS=()
if [ "${HOST_OS}" = "Darwin" ]; then
    X64_TARGET="x86_64-darwin"
else
    X64_TARGET="x86_64-linux"
    if [ "${HOST_ARCH}" != "x86_64" ] && [ ! -f /usr/include/x86_64-linux-gnu/bits/libc-header-start.h ]; then
        X64_EXTRA_FLAGS+=(-DTEST_SIMD_FREESTANDING)
        if [ -d "/usr/include/${HOST_ARCH}-linux-gnu" ]; then
            X64_EXTRA_FLAGS+=(-isystem "/usr/include/${HOST_ARCH}-linux-gnu")
        fi
    fi
fi

"${ZEUS}" --target="${X64_TARGET}" -mssse3 -msse4.1 -O0 "${STRICT_FLAGS[@]}" ${X64_EXTRA_FLAGS[@]+"${X64_EXTRA_FLAGS[@]}"} -c "${X64_SRC}" -o "${OUT_DIR}/x64_o0.o"
"${ZEUS}" --target="${X64_TARGET}" -mssse3 -msse4.1 -O2 --verify-ir "${STRICT_FLAGS[@]}" ${X64_EXTRA_FLAGS[@]+"${X64_EXTRA_FLAGS[@]}"} -c "${X64_SRC}" -o "${OUT_DIR}/x64_o2.o"
"${ZEUS}" --target="${X64_TARGET}" -mssse3 -msse4.1 -O2 --verify-ir -fsafe-c ${X64_EXTRA_FLAGS[@]+"${X64_EXTRA_FLAGS[@]}"} -c "${X64_SRC}" -o "${OUT_DIR}/x64_safec.o"

if command -v objdump >/dev/null 2>&1 && objdump -d "${OUT_DIR}/x64_o2.o" > "${OUT_DIR}/x64_o2.asm" 2>/dev/null; then
    for pat in 'movdqu' 'pcmpgtb' 'pmovmskb' 'pshufb' 'palignr' 'pmulld' 'addps' 'mulpd'; do
        if ! grep -Eq "${pat}" "${OUT_DIR}/x64_o2.asm"; then
            echo "[test-simd] FAIL: missing expected x86_64 SSE/SSSE3/SSE4.1 instruction '${pat}' in x64_o2.asm" >&2
            exit 1
        fi
    done
    echo "[test-simd] OK: x86_64 SSE2/SSSE3/SSE4.1 hardware codegen verified (movdqu, pcmpgtb, pmovmskb, pshufb, palignr, pmulld, addps, mulpd)"
fi

# Run x86_64 differential test on macOS (Rosetta 2) or native x86_64 Linux
if [ "${HOST_OS}" = "Darwin" ] && arch -x86_64 /usr/bin/true 2>/dev/null; then
    "${REF_CC}" -arch x86_64 -mssse3 -msse4.1 -O2 "${STRICT_FLAGS[@]}" "${X64_SRC}" -o "${OUT_DIR}/x64_ref"
    "${REF_CC}" -arch x86_64 "${OUT_DIR}/x64_o0.o" -o "${OUT_DIR}/x64_o0"
    "${REF_CC}" -arch x86_64 "${OUT_DIR}/x64_o2.o" -o "${OUT_DIR}/x64_o2"
    arch -x86_64 "${OUT_DIR}/x64_ref" > "${OUT_DIR}/x64_ref.out"
    arch -x86_64 "${OUT_DIR}/x64_o0"  > "${OUT_DIR}/x64_o0.out"
    arch -x86_64 "${OUT_DIR}/x64_o2"  > "${OUT_DIR}/x64_o2.out"
    diff -u "${OUT_DIR}/x64_ref.out" "${OUT_DIR}/x64_o0.out"
    diff -u "${OUT_DIR}/x64_ref.out" "${OUT_DIR}/x64_o2.out"
    echo "[test-simd] OK: x86_64 SSE2/SSSE3/SSE4.1 differential execution via Rosetta 2 (-O0 & -O2 == clang -O2)"
elif [ "${HOST_ARCH}" = "x86_64" ]; then
    "${REF_CC}" -mssse3 -msse4.1 -O2 "${STRICT_FLAGS[@]}" "${X64_SRC}" -o "${OUT_DIR}/x64_ref"
    "${ZEUS}" -O0 "${OUT_DIR}/x64_o0.o" -o "${OUT_DIR}/x64_o0"
    "${ZEUS}" -O2 "${OUT_DIR}/x64_o2.o" -o "${OUT_DIR}/x64_o2"
    "${OUT_DIR}/x64_ref" > "${OUT_DIR}/x64_ref.out"
    "${OUT_DIR}/x64_o0"  > "${OUT_DIR}/x64_o0.out"
    "${OUT_DIR}/x64_o2"  > "${OUT_DIR}/x64_o2.out"
    diff -u "${OUT_DIR}/x64_ref.out" "${OUT_DIR}/x64_o0.out"
    diff -u "${OUT_DIR}/x64_ref.out" "${OUT_DIR}/x64_o2.out"
    echo "[test-simd] OK: x86_64 SSE2/SSSE3/SSE4.1 differential execution (-O0 & -O2 == clang -O2)"
fi

echo "=== [test-simd] 3/4: x86_64 AVX2 + FMA3 256-bit YMM compilation & hardware codegen ==="
"${ZEUS}" --target="${X64_TARGET}" -mavx2 -mfma -O2 --verify-ir "${STRICT_FLAGS[@]}" ${X64_EXTRA_FLAGS[@]+"${X64_EXTRA_FLAGS[@]}"} -c "${X64_SRC}" -o "${OUT_DIR}/x64_avx2.o"
if command -v objdump >/dev/null 2>&1 && objdump -d "${OUT_DIR}/x64_avx2.o" > "${OUT_DIR}/x64_avx2.asm" 2>/dev/null; then
    for pat in 'vmovdqu.*%ymm' 'vpshufb.*%ymm' 'vpalignr.*%ymm' 'vpcmpgtb.*%ymm' 'vpmovmskb.*%ymm' 'vpaddb.*%ymm' 'vmulps.*%ymm|vfmadd.*%ymm'; do
        if ! grep -Eq "${pat}" "${OUT_DIR}/x64_avx2.asm"; then
            echo "[test-simd] FAIL: missing expected x86_64 AVX2/FMA3 instruction '${pat}' in x64_avx2.asm" >&2
            exit 1
        fi
    done
    echo "[test-simd] OK: x86_64 AVX2/FMA3 YMM hardware codegen verified (vmovdqu, vpshufb, vpalignr, vpcmpgtb, vpmovmskb, vpaddb, vmulps/vfmadd)"
fi

echo "=== [test-simd] 4/4: ARM64 <arm_acle.h> (CRC32/CRC32C) & ARMv8 Crypto (AES/SHA-256) ==="
ACLE_SRC="${ROOT}/tests/unit/test_acle_crypto_arm64.c"
"${ZEUS}" --target="${A64_TARGET}" ${A64_SYSROOT_FLAGS[@]+"${A64_SYSROOT_FLAGS[@]}"} -mcrc -mcrypto -O0 "${STRICT_FLAGS[@]}" -c "${ACLE_SRC}" -o "${OUT_DIR}/acle_o0.o"
"${ZEUS}" --target="${A64_TARGET}" ${A64_SYSROOT_FLAGS[@]+"${A64_SYSROOT_FLAGS[@]}"} -mcrc -mcrypto -O2 --verify-ir "${STRICT_FLAGS[@]}" -c "${ACLE_SRC}" -o "${OUT_DIR}/acle_o2.o"
"${ZEUS}" --target="${A64_TARGET}" ${A64_SYSROOT_FLAGS[@]+"${A64_SYSROOT_FLAGS[@]}"} -mcrc -mcrypto -O2 --verify-ir -fsafe-c -c "${ACLE_SRC}" -o "${OUT_DIR}/acle_safec.o"

if command -v objdump >/dev/null 2>&1 && objdump -d "${OUT_DIR}/acle_o2.o" > "${OUT_DIR}/acle_o2.asm" 2>/dev/null; then
    for pat in 'crc32b[[:space:]]' 'crc32h[[:space:]]' 'crc32w[[:space:]]' 'crc32x[[:space:]]' 'crc32cb[[:space:]]' 'crc32ch[[:space:]]' 'crc32cw[[:space:]]' 'crc32cx[[:space:]]' 'aese(\.16b|[[:space:]])' 'aesd(\.16b|[[:space:]])' 'aesmc(\.16b|[[:space:]])' 'aesimc(\.16b|[[:space:]])' 'sha256h(\.4s|[[:space:]])' 'sha256h2(\.4s|[[:space:]])' 'sha256su0(\.4s|[[:space:]])' 'sha256su1(\.4s|[[:space:]])'; do
        if ! grep -Eq "${pat}" "${OUT_DIR}/acle_o2.asm"; then
            echo "[test-simd] FAIL: missing expected ARM64 ACLE/Crypto instruction '${pat}' in acle_o2.asm" >&2
            exit 1
        fi
    done
    echo "[test-simd] OK: ARM64 ACLE/Crypto hardware codegen verified (crc32{b,h,w,x,cb,ch,cw,cx}, aese/d/mc/imc, sha256{h,h2,su0,su1})"
fi

if [ "${HOST_ARCH}" = "arm64" ] || [ "${HOST_ARCH}" = "aarch64" ]; then
    REF_CRYPTO_FLAGS=()
    if [ "${HOST_OS}" != "Darwin" ]; then
        REF_CRYPTO_FLAGS=(-march=armv8-a+crc+crypto)
    fi
    "${REF_CC}" -O2 ${REF_CRYPTO_FLAGS[@]+"${REF_CRYPTO_FLAGS[@]}"} "${STRICT_FLAGS[@]}" "${ACLE_SRC}" -o "${OUT_DIR}/acle_ref"
    "${ZEUS}" -O0 "${OUT_DIR}/acle_o0.o" -o "${OUT_DIR}/acle_o0"
    "${ZEUS}" -O2 "${OUT_DIR}/acle_o2.o" -o "${OUT_DIR}/acle_o2"
    "${OUT_DIR}/acle_ref" > "${OUT_DIR}/acle_ref.out"
    "${OUT_DIR}/acle_o0"  > "${OUT_DIR}/acle_o0.out"
    "${OUT_DIR}/acle_o2"  > "${OUT_DIR}/acle_o2.out"
    diff -u "${OUT_DIR}/acle_ref.out" "${OUT_DIR}/acle_o0.out"
    diff -u "${OUT_DIR}/acle_ref.out" "${OUT_DIR}/acle_o2.out"
    echo "[test-simd] OK: ARM64 <arm_acle.h> + AES-128 + SHA-256 differential execution (-O0 & -O2 == clang -O2)"
fi

echo "[test-simd] ALL TARGET SIMD INTRINSIC TESTS PASSED!"
