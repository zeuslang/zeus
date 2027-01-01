#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
OUT_DIR="${ROOT}/build/${MODE}/opt_sound"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

echo "=== [test-opt-sound:${MODE}] Part 1: Alive2-Style Optimizer Soundness Corners ==="
SRC="${ROOT}/tests/corpus/53_opt_soundness_corners.c"
CHECKS=0

# 1A. ARM64 Darwin: -O0 vs -O1 vs -O2 vs JIT vs clang -ffp-contract=off -O2
"${REF_CC}" -std=c11 -ffp-contract=off -O2 "${SRC}" -o "${OUT_DIR}/ref_arm64"
REF_ARM64="$("${OUT_DIR}/ref_arm64")"

for opt in -O0 -O1 -O2; do
    bin="${OUT_DIR}/zeus_arm64_${opt#-}"
    "${ZEUS}" "${opt}" --verify-ir "${SRC}" -o "${bin}"
    got="$("${bin}")"
    if [ "${got}" != "${REF_ARM64}" ]; then
        echo "[test-opt-sound] FAIL arm64 ${opt}: got '${got}' != ref '${REF_ARM64}'" >&2
        exit 1
    fi
    CHECKS=$((CHECKS + 1))
done

jit_out="$("${ZEUS}" -O2 --verify-ir -run "${SRC}")"
if [ "${jit_out}" != "${REF_ARM64}" ]; then
    echo "[test-opt-sound] FAIL arm64 JIT -O2: got '${jit_out}' != ref '${REF_ARM64}'" >&2
    exit 1
fi
CHECKS=$((CHECKS + 1))
echo "[test-opt-sound:${MODE}] OK: arm64-darwin (-O0/-O1/-O2 + JIT == clang -ffp-contract=off -O2: ${REF_ARM64})"

# 1B. x86_64 Darwin (Rosetta 2)
if arch -x86_64 /usr/bin/true 2>/dev/null; then
    "${REF_CC}" -arch x86_64 -std=c11 -ffp-contract=off -O2 "${SRC}" -o "${OUT_DIR}/ref_x64"
    REF_X64="$(arch -x86_64 "${OUT_DIR}/ref_x64")"
    for opt in -O0 -O1 -O2; do
        xbin="${OUT_DIR}/zeus_x64_${opt#-}"
        "${ZEUS}" --target=x86_64-darwin "${opt}" --verify-ir "${SRC}" -o "${xbin}"
        xgot="$(arch -x86_64 "${xbin}")"
        if [ "${xgot}" != "${REF_X64}" ]; then
            echo "[test-opt-sound] FAIL x86_64 ${opt}: got '${xgot}' != ref '${REF_X64}'" >&2
            exit 1
        fi
        CHECKS=$((CHECKS + 1))
    done
    echo "[test-opt-sound:${MODE}] OK: x86_64-darwin Rosetta 2 (-O0/-O1/-O2 == clang: ${REF_X64})"
fi

# 1C. WASM32 (wasmtime): freestanding integer + IEEE-754 + autovec overlap kernel
WASMTIME_BIN="$(command -v wasmtime || true)"
if [ -n "${WASMTIME_BIN}" ]; then
    WASM_SRC="${OUT_DIR}/wasm_opt_sound.c"
    cat > "${WASM_SRC}" << 'EOF'
#include <stdint.h>

static uint64_t f64_u(double d) { union { double f; uint64_t u; } x; x.f = d; return x.u; }
static double u_f64(uint64_t u) { union { double f; uint64_t u; } x; x.u = u; return x.f; }

static void ov_add(int32_t *dst, const int32_t *src, int n) {
    for (int i = 0; i < n; i++) { dst[i] = src[i] + 5; }
}

int32_t wasm_opt_check(int32_t seed) {
    double nz = u_f64(UINT64_C(0x8000000000000000));
    double qn = u_f64(UINT64_C(0x7ff8000000000000));
    uint64_t h = (uint64_t)(uint32_t)seed;
    h ^= f64_u(nz + 0.0);
    h ^= f64_u(nz - 0.0);
    h ^= (uint64_t)((!(qn < 1.0)) * 4 + (qn >= 1.0) * 2 + (qn != qn));
    int32_t buf[24];
    for (int i = 0; i < 24; i++) { buf[i] = i * 3 + seed; }
    ov_add(&buf[5], &buf[4], 11);
    for (int i = 0; i < 24; i++) { h = (h * 31u) ^ (uint64_t)(uint32_t)buf[i]; }
    return (int32_t)(h ^ (h >> 32));
}
#ifndef __wasm__
#include <stdio.h>
int main(void) { printf("%d\n", wasm_opt_check(7)); return 0; }
#endif
EOF
    "${REF_CC}" -std=c11 -ffp-contract=off -O2 "${WASM_SRC}" -o "${OUT_DIR}/wasm_ref"
    W_REF="$("${OUT_DIR}/wasm_ref")"
    for opt in -O0 -O1 -O2; do
        wf="${OUT_DIR}/wasm_opt_${opt#-}.wasm"
        "${ZEUS}" --target=wasm32 "${opt}" --verify-ir "${WASM_SRC}" -o "${wf}"
        wg="$("${WASMTIME_BIN}" --invoke wasm_opt_check "${wf}" 7 2>/dev/null | tail -n 1)"
        if [ "${wg}" != "${W_REF}" ]; then
            echo "[test-opt-sound] FAIL wasm32 ${opt}: got '${wg}' != ref '${W_REF}'" >&2
            exit 1
        fi
        CHECKS=$((CHECKS + 1))
    done
    echo "[test-opt-sound:${MODE}] OK: wasm32 wasmtime (-O0/-O1/-O2 == clang: ${W_REF})"
fi

echo "=== [test-opt-sound:${MODE}] Part 2: -O2 vs -O2 -g __TEXT,__text Byte-for-Byte Invariance ==="
INV_FILES=(
    tests/corpus/04_structs_bitfields.c
    tests/corpus/07_sha256.c
    tests/corpus/08_json_parser.c
    tests/corpus/10_c11_torture.c
    tests/corpus/22_autovec_alias.c
    tests/corpus/53_opt_soundness_corners.c
    src/core/arena.c
    src/frontend/lexer.c
    src/opt/opt_constfold.c
)

for rel in "${INV_FILES[@]}"; do
    src_f="${ROOT}/${rel}"
    tag="$(echo "${rel}" | tr '/.' '__')"
    o_plain="${OUT_DIR}/inv_${tag}_O2.o"
    o_dbg="${OUT_DIR}/inv_${tag}_O2g.o"
    EXTRA=()
    case "${rel}" in
        src/*) EXTRA=(-I"${ROOT}/include" -I"${ROOT}/src") ;;
    esac
    "${ZEUS}" -O2 ${EXTRA[@]+"${EXTRA[@]}"} -c "${src_f}" -o "${o_plain}"
    "${ZEUS}" -O2 -g ${EXTRA[@]+"${EXTRA[@]}"} -c "${src_f}" -o "${o_dbg}"

    python3 - "${rel}" "${o_plain}" "${o_dbg}" << 'PYEOF'
import struct, sys

rel, p1, p2 = sys.argv[1], sys.argv[2], sys.argv[3]

def read_obj_text(path):
    buf = open(path, "rb").read()
    if buf[:4] == b"\x7fELF":
        e_shoff = struct.unpack_from("<Q", buf, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
        shstr_hdr = e_shoff + e_shstrndx * e_shentsize
        shstr_off, shstr_sz = struct.unpack_from("<QQ", buf, shstr_hdr + 24)
        shstr = buf[shstr_off:shstr_off + shstr_sz]
        for i in range(e_shnum):
            so = e_shoff + i * e_shentsize
            sh_name = struct.unpack_from("<I", buf, so)[0]
            name = shstr[sh_name:].split(b"\x00", 1)[0]
            if name == b".text":
                foff, size = struct.unpack_from("<QQ", buf, so + 24)
                return buf[foff:foff + size]
        raise AssertionError(f"{path}: ELF .text not found")
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, res = struct.unpack_from("<IIIIIIII", buf, 0)
    assert magic == 0xfeedfacf, f"{path}: neither ELF64 nor Mach-O 64"
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", buf, off + 64)[0]
            for s in range(nsects):
                so = off + 72 + s * 80
                sname = buf[so:so+16].split(b"\x00", 1)[0].decode("ascii", "replace")
                gname = buf[so+16:so+32].split(b"\x00", 1)[0].decode("ascii", "replace")
                if gname == "__TEXT" and sname == "__text":
                    _, size, foff = struct.unpack_from("<QQI", buf, so + 32)
                    return buf[foff:foff + size]
        off += cmdsize
    raise AssertionError(f"{path}: __TEXT,__text not found")

t1 = read_obj_text(p1)
t2 = read_obj_text(p2)
if t1 != t2:
    # Find first differing byte for diagnostic
    lim = min(len(t1), len(t2))
    diff_at = next((i for i in range(lim) if t1[i] != t2[i]), lim)
    raise AssertionError(
        f"-O2 vs -O2 -g __TEXT,__text mismatch in {rel}: len {len(t1)} vs {len(t2)}, first diff at +0x{diff_at:x}"
    )
PYEOF
    CHECKS=$((CHECKS + 1))
done
echo "[test-opt-sound:${MODE}] OK: ${#INV_FILES[@]}/${#INV_FILES[@]} files emitted byte-for-byte identical __TEXT,__text under -O2 vs -O2 -g!"
echo "[test-opt-sound:${MODE}] ALL ${CHECKS} OPTIMIZER SOUNDNESS & -g INVARIANCE CHECKS PASSED!"
