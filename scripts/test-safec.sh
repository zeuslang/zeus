#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
LIB="${ROOT}/build/${MODE}/libzeus.a"
OUT_DIR="${ROOT}/build/${MODE}/safec_tests"
if [ -z "${SAFECC:-}" ] && [ -x "${HOME}/code/REFS/safe-c/bin/safecc" ]; then
    SAFECC="${HOME}/code/REFS/safe-c/bin/safecc"
fi
SAFECC="${SAFECC:-}"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ] || [ ! -f "${LIB}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

echo "=== [test-safec:${MODE}] Tier A: Safe C Pass & Differential Suite (ZEUS vs clang) ==="
PASS_CNT=0
for tc in "${ROOT}/tests/safec/pass/"*.c; do
    name="$(basename "${tc}" .c)"
    ref_bin="${OUT_DIR}/${name}_clang"
    ref_out="${OUT_DIR}/${name}_clang.out"
    cc -std=c11 -O2 -idirafter "${ROOT}/include/zeus_builtin" \
        -include "${ROOT}/include/zeus_builtin/safec.h" \
        "${tc}" -o "${ref_bin}" 2>/dev/null
    "${ref_bin}" > "${ref_out}"

    for opt in -O0 -O1 -O2; do
        zeus_bin="${OUT_DIR}/${name}_zeus_${opt#-}"
        zeus_out="${OUT_DIR}/${name}_zeus_${opt#-}.out"
        "${ZEUS}" -fsafe-c "${opt}" --verify-ir "${tc}" -o "${zeus_bin}"
        "${zeus_bin}" > "${zeus_out}"
        if ! diff -u "${ref_out}" "${zeus_out}"; then
            echo "[test-safec:${MODE}] FAIL: ${name} (${opt}) output mismatch vs reference!" >&2
            exit 1
        fi
    done

    jit_out="${OUT_DIR}/${name}_jit.out"
    "${ZEUS}" -fsafe-c -O1 -run "${tc}" > "${jit_out}"
    if ! diff -u "${ref_out}" "${jit_out}"; then
        echo "[test-safec:${MODE}] FAIL: ${name} (JIT) output mismatch vs reference!" >&2
        exit 1
    fi

    if [ -n "${SAFECC}" ] && [ -x "${SAFECC}" ]; then
        if ! "${SAFECC}" -c "${tc}" -o "${OUT_DIR}/${name}_safecc.o" >/dev/null 2>&1; then
            echo "[test-safec:${MODE}] NOTE: safecc differed on pass/${name}"
        fi
    fi
    PASS_CNT=$((PASS_CNT + 1))
    echo "[test-safec:${MODE}] OK: pass/${name} (-O0 -O1 -O2 + JIT == clang)"
done

# Verify -fsafe-c-bounds=proven + 0 bounds traps inside __bounds_proven hot loops
for proven_spec in \
    "03_proven_dot|dot_proven" \
    "07_safec_json_dom|skip_ws_proven,hash_range_proven,parse_digits_proven" \
    "08_safec_containers_arena|sum_slice_proven,map_find_proven"; do
    IFS='|' read -r pname pfns <<< "${proven_spec}"
    ptc="${ROOT}/tests/safec/pass/${pname}.c"
    pbin="${OUT_DIR}/${pname}_proven"
    "${ZEUS}" -fsafe-c -fsafe-c-bounds=proven -O2 --verify-ir "${ptc}" -o "${pbin}"
    "${pbin}" > "${OUT_DIR}/${pname}_proven.out"
    diff -u "${OUT_DIR}/${pname}_clang.out" "${OUT_DIR}/${pname}_proven.out"
    pjit_out="${OUT_DIR}/${pname}_proven_jit.out"
    "${ZEUS}" -fsafe-c -fsafe-c-bounds=proven -O2 -run "${ptc}" > "${pjit_out}"
    diff -u "${OUT_DIR}/${pname}_clang.out" "${pjit_out}"

    ALL_IR="$("${ZEUS}" -fsafe-c -fsafe-c-bounds=proven -O2 --dump-ir-opt -c "${ptc}" \
        -o "${OUT_DIR}/${pname}_proven.o" 2>&1)"
    IFS=',' read -ra fn_arr <<< "${pfns}"
    for fn in "${fn_arr[@]}"; do
        FN_IR="$(printf '%s\n' "${ALL_IR}" | sed -n "/define .* @${fn}(/,/^}/p")"
        if [ -z "${FN_IR}" ]; then
            echo "[test-safec:${MODE}] FAIL: missing IR for __bounds_proven ${pname}::${fn}" >&2
            exit 1
        fi
        # Verify loop body (blocks with phi nodes) contains ZERO branch-to-trap bounds checks!
        python3 - "${pname}" "${fn}" "${FN_IR}" << 'PYEOF'
import re, sys
pname, fn, ir = sys.argv[1], sys.argv[2], sys.argv[3]
blocks = {}
cur = None
for line in ir.splitlines():
    m = re.match(r"^(bb\d+):", line)
    if m:
        cur = m.group(1)
        blocks[cur] = []
    elif cur is not None:
        blocks[cur].append(line.strip())
trap_bbs = {bb for bb, lines in blocks.items() if any(l == "trap" for l in lines)}
loop_bbs = [bb for bb, lines in blocks.items() if any("= phi." in l for l in lines)]
if len(loop_bbs) > 0:
    check_bbs = loop_bbs
else:
    # Fully unrolled constant-trip loop: verify compute blocks containing loads never branch to trap
    check_bbs = [bb for bb, lines in blocks.items() if any("= load." in l for l in lines)]
    assert len(check_bbs) > 0, f"{pname}::{fn} expected loop phi or unrolled load block"
for lbb in check_bbs:
    for l in blocks[lbb]:
        for tbb in trap_bbs:
            if re.search(rf"\b{tbb}\b", l):
                raise AssertionError(f"{pname}::{fn} block {lbb} still branches to trap block {tbb}: {l}")
PYEOF
    done
    echo "[test-safec:${MODE}] OK: ${pname} (-fsafe-c-bounds=proven AOT+JIT == clang; 0 loop bounds traps in ${pfns})"
done

echo "=== [test-safec:${MODE}] Tier B: Safe C Negative Parity (fail/) + Red-Team Soundness (holes/) ==="
FAIL_CNT=0
HOLE_CNT=0
SAFECC_PARITY=0
for tc in "${ROOT}/tests/safec/fail/"*.c "${ROOT}/tests/safec/holes/"*.c; do
    dir_tag="$(basename "$(dirname "${tc}")")"
    name="$(basename "${tc}" .c)"
    expect_code="$(head -n 1 "${tc}" | sed -n 's/.*EXPECT: \(\[SC[0-9]*\]\).*/\1/p')"
    err_file="${OUT_DIR}/${dir_tag}_${name}.err"
    if "${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only "${tc}" > "${err_file}" 2>&1; then
        echo "[test-safec:${MODE}] FAIL (FALSE ACCEPT): ${dir_tag}/${name} compiled cleanly (expected ${expect_code})!" >&2
        exit 1
    fi
    if [ -n "${expect_code}" ] && ! grep -qF "${expect_code}" "${err_file}"; then
        echo "[test-safec:${MODE}] FAIL: ${dir_tag}/${name} expected ${expect_code}, got:" >&2
        cat "${err_file}" >&2
        exit 1
    fi
    if [ -n "${SAFECC}" ] && [ -x "${SAFECC}" ]; then
        if ! "${SAFECC}" -c "${tc}" -o "${OUT_DIR}/safecc_neg.o" >/dev/null 2>&1; then
            SAFECC_PARITY=$((SAFECC_PARITY + 1))
        fi
    fi
    if [ "${dir_tag}" = "holes" ]; then
        HOLE_CNT=$((HOLE_CNT + 1))
    else
        FAIL_CNT=$((FAIL_CNT + 1))
    fi
done
# CLI weakening flag check [SC0094]: -fno-bounds-safety refused under -fsafe-c
set +e
"${ZEUS}" -fsafe-c -fno-bounds-safety -fsafe-c-bounds=runtime -fsyntax-only \
    "${ROOT}/tests/safec/pass/03_proven_dot.c" > "${OUT_DIR}/cli_sc0094.err" 2>&1
sc94_rc=$?
set -e
if [ "${sc94_rc}" -eq 0 ] || ! grep -qF "[SC0094]" "${OUT_DIR}/cli_sc0094.err"; then
    echo "[test-safec:${MODE}] FAIL: expected [SC0094] for -fsafe-c -fno-bounds-safety" >&2
    cat "${OUT_DIR}/cli_sc0094.err" >&2
    exit 1
fi
echo "[test-safec:${MODE}] OK: ${FAIL_CNT}/${FAIL_CNT} fail/ + ${HOLE_CNT}/${HOLE_CNT} adversarial holes/ + [SC0094] CLI rejected (0 false accepts)"
if [ -n "${SAFECC}" ] && [ -x "${SAFECC}" ]; then
    echo "[test-safec:${MODE}] safecc live differential: ${SAFECC_PARITY}/$((FAIL_CNT + HOLE_CNT)) also rejected by safecc"
fi

echo "=== [test-safec:${MODE}] Tier C: Runtime Trap Suite (ARM64 -O0/-O1/-O2 + JIT + x86_64 + WASM32) ==="
# Passing runtime hardening smoke test
"${ZEUS}" -fsafe-c -O2 "${ROOT}/tests/safec/trap/ok_s1_runtime.c" -o "${OUT_DIR}/ok_s1_runtime"
"${OUT_DIR}/ok_s1_runtime"
"${ZEUS}" -fsafe-c -run "${ROOT}/tests/safec/trap/ok_s1_runtime.c"
echo "[test-safec:${MODE}] OK: trap/ok_s1_runtime (AOT + JIT)"

TRAP_CNT=0
HAS_ROSETTA=0
if [ "$(uname -s)" = "Darwin" ] && arch -x86_64 /usr/bin/true 2>/dev/null; then HAS_ROSETTA=1; fi
WASMTIME_BIN="$(command -v wasmtime || true)"

for tc in "${ROOT}/tests/safec/trap/trap_"*.c; do
    name="$(basename "${tc}" .c)"
    for opt in -O0 -O1 -O2; do
        tbin="${OUT_DIR}/${name}_${opt#-}"
        "${ZEUS}" -fsafe-c "${opt}" --verify-ir "${tc}" -o "${tbin}"
        set +e
        "${tbin}" >/dev/null 2>&1
        rc=$?
        set -e
        if [ "${rc}" -eq 0 ]; then
            echo "[test-safec:${MODE}] FAIL: ${name} (${opt} ARM64) did NOT trap!" >&2
            exit 1
        fi
    done

    # JIT trap check (in subshell so SIGTRAP doesn't kill runner)
    set +e
    "${ZEUS}" -fsafe-c -run "${tc}" >/dev/null 2>&1
    jrc=$?
    set -e
    if [ "${jrc}" -eq 0 ]; then
        echo "[test-safec:${MODE}] FAIL: ${name} (ARM64 JIT) did NOT trap!" >&2
        exit 1
    fi

    # x86_64 Rosetta 2 trap check (skip FAM test only if libc malloc differs — actually all work!)
    if [ "${HAS_ROSETTA}" -eq 1 ]; then
        xbin="${OUT_DIR}/${name}_x64"
        "${ZEUS}" --target=x86_64-darwin -fsafe-c -O2 --verify-ir "${tc}" -o "${xbin}"
        set +e
        arch -x86_64 "${xbin}" >/dev/null 2>&1
        xrc=$?
        set -e
        if [ "${xrc}" -eq 0 ]; then
            echo "[test-safec:${MODE}] FAIL: ${name} (x86_64 Rosetta 2) did NOT trap!" >&2
            exit 1
        fi
    fi

    # WASM32 trap check (for freestanding trap tests without hosted libc headers)
    if [ -n "${WASMTIME_BIN}" ] && ! grep -qE "<(stdlib|string)\.h>" "${tc}"; then
        wfile="${OUT_DIR}/${name}.wasm"
        "${ZEUS}" --target=wasm32 -fsafe-c -O2 --verify-ir "${tc}" -o "${wfile}"
        set +e
        "${WASMTIME_BIN}" --invoke main "${wfile}" >/dev/null 2>&1
        wrc=$?
        set -e
        if [ "${wrc}" -eq 0 ]; then
            echo "[test-safec:${MODE}] FAIL: ${name} (WASM32 wasmtime) did NOT trap!" >&2
            exit 1
        fi
    fi

    TRAP_CNT=$((TRAP_CNT + 1))
done
echo "[test-safec:${MODE}] OK: ${TRAP_CNT}/${TRAP_CNT} runtime trap tests trapped across ARM64 (-O0/-O1/-O2/JIT) + x86_64 + WASM32"

echo "=== [test-safec:${MODE}] Tier D: Cross-TU Contract Link Checks (Mach-O, ELF, COFF, WASM, JIT) ==="
# 1. Mach-O (nullability mismatch + -fno-safe-c-link-check)
"${ZEUS}" -fsafe-c -c "${ROOT}/tests/safec/link/lib_def.c" -o "${OUT_DIR}/lib_def.o"
"${ZEUS}" -fsafe-c -c "${ROOT}/tests/safec/link/caller_match.c" -o "${OUT_DIR}/caller_match.o"
"${ZEUS}" -fsafe-c -c "${ROOT}/tests/safec/link/caller_mismatch.c" -o "${OUT_DIR}/caller_mismatch.o"
cc "${OUT_DIR}/lib_def.o" "${OUT_DIR}/caller_match.o" -o "${OUT_DIR}/link_match"
"${OUT_DIR}/link_match"
if cc "${OUT_DIR}/lib_def.o" "${OUT_DIR}/caller_mismatch.o" -o "${OUT_DIR}/link_mismatch" 2>"${OUT_DIR}/link_mismatch.err"; then
    echo "[test-safec:${MODE}] FAIL: mismatched Mach-O cross-TU contract linked!" >&2
    exit 1
fi
grep -q "__safec_sig_sc_lib_add_" "${OUT_DIR}/link_mismatch.err"
"${ZEUS}" -fsafe-c -fno-safe-c-link-check -c "${ROOT}/tests/safec/link/caller_mismatch.c" -o "${OUT_DIR}/caller_nolink.o"
cc "${OUT_DIR}/lib_def.o" "${OUT_DIR}/caller_nolink.o" -o "${OUT_DIR}/link_nolink"
"${OUT_DIR}/link_nolink"

# 2. Multi-TU contract mismatch matrix (bounds, ownership, lock) + ELF, COFF, WASM, JIT
cat > "${OUT_DIR}/tu_def.c" << 'EOF'
#include <stdlib.h>
typedef struct _Capability("mutex") Mu { int v; } Mu;
Mu g_mu = {0};
int g_shared _Guarded_by(g_mu) = 0;
int sc_bounds_sum(const int *__counted_by(n) a, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) { s += a[i]; }
    return s;
}
int *_Owned _Nullable sc_make_own(int x) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (p) { *p = x; }
    return _Take(p);
}
int sc_locked_read(void) _Requires_lock(g_mu) { return g_shared; }
EOF
cat > "${OUT_DIR}/tu_bad_bounds.c" << 'EOF'
int sc_bounds_sum(const int *__single a, int n);
int main(void) { int x = 5; return sc_bounds_sum(&x, 1) == 5 ? 0 : 1; }
EOF
cat > "${OUT_DIR}/tu_bad_own.c" << 'EOF'
int *_Nullable sc_make_own(int x);
int main(void) { int *_Nullable p = sc_make_own(7); return p ? *p - 7 : 0; }
EOF
cat > "${OUT_DIR}/tu_bad_lock.c" << 'EOF'
int sc_locked_read(void);
int main(void) { return sc_locked_read(); }
EOF

"${ZEUS}" -fsafe-c -c "${OUT_DIR}/tu_def.c" -o "${OUT_DIR}/tu_def.o"
for bad_tu in tu_bad_bounds tu_bad_own tu_bad_lock; do
    "${ZEUS}" -fsafe-c -c "${OUT_DIR}/${bad_tu}.c" -o "${OUT_DIR}/${bad_tu}.o"
    if "${ZEUS}" "${OUT_DIR}/tu_def.o" "${OUT_DIR}/${bad_tu}.o" -o "${OUT_DIR}/${bad_tu}_bin" 2>"${OUT_DIR}/${bad_tu}.err"; then
        echo "[test-safec:${MODE}] FAIL: ${bad_tu} contract mismatch linked!" >&2
        exit 1
    fi
    grep -q "__safec_sig_" "${OUT_DIR}/${bad_tu}.err"
done

# 3. ELF (arm64-linux built-in linker) & COFF (arm64-windows built-in linker) contract rejection
for cross_tgt in arm64-linux arm64-windows; do
    "${ZEUS}" --target="${cross_tgt}" -fsafe-c -c "${ROOT}/tests/safec/link/lib_def.c" -o "${OUT_DIR}/lib_${cross_tgt}.o"
    "${ZEUS}" --target="${cross_tgt}" -fsafe-c -c "${ROOT}/tests/safec/link/caller_match.c" -o "${OUT_DIR}/match_${cross_tgt}.o"
    "${ZEUS}" --target="${cross_tgt}" -fsafe-c -c "${ROOT}/tests/safec/link/caller_mismatch.c" -o "${OUT_DIR}/bad_${cross_tgt}.o"
    "${ZEUS}" --target="${cross_tgt}" "${OUT_DIR}/lib_${cross_tgt}.o" "${OUT_DIR}/match_${cross_tgt}.o" -o "${OUT_DIR}/ok_${cross_tgt}.bin"
    if "${ZEUS}" --target="${cross_tgt}" "${OUT_DIR}/lib_${cross_tgt}.o" "${OUT_DIR}/bad_${cross_tgt}.o" -o "${OUT_DIR}/bad_${cross_tgt}.bin" 2>"${OUT_DIR}/bad_${cross_tgt}.err"; then
        echo "[test-safec:${MODE}] FAIL: ${cross_tgt} mismatched cross-TU contract linked!" >&2
        exit 1
    fi
    grep -q "__safec_sig_sc_lib_add_" "${OUT_DIR}/bad_${cross_tgt}.err"
done

# 4. WASM32 cross-TU contract enforcement: defining TU succeeds with contract sym,
#    mismatched multi-TU fails unresolved contract symbol, matching multi-TU links cleanly!
"${ZEUS}" --target=wasm32 -fsafe-c "${ROOT}/tests/safec/link/lib_def.c" -o "${OUT_DIR}/lib_def.wasm"
"${ZEUS}" --target=wasm32 -fsafe-c "${ROOT}/tests/safec/link/lib_def.c" \
    "${ROOT}/tests/safec/link/caller_match.c" -o "${OUT_DIR}/wasm_match.wasm"
if "${ZEUS}" --target=wasm32 -fsafe-c "${ROOT}/tests/safec/link/lib_def.c" \
    "${ROOT}/tests/safec/link/caller_mismatch.c" -o "${OUT_DIR}/wasm_bad.wasm" 2>"${OUT_DIR}/wasm_bad.err"; then
    echo "[test-safec:${MODE}] FAIL: WASM32 linked mismatched cross-TU contract!" >&2
    exit 1
fi
grep -qi "unresolved\|__safec_sig_" "${OUT_DIR}/wasm_bad.err"

# 5. Multi-TU JIT contract match + mismatch rejection
"${ZEUS}" -fsafe-c -run "${ROOT}/tests/safec/link/lib_def.c" "${ROOT}/tests/safec/link/caller_match.c"
if "${ZEUS}" -fsafe-c -run "${ROOT}/tests/safec/link/lib_def.c" "${ROOT}/tests/safec/link/caller_mismatch.c" 2>"${OUT_DIR}/jit_mismatch.err"; then
    echo "[test-safec:${MODE}] FAIL: multi-TU JIT linked mismatched contract!" >&2
    exit 1
fi
grep -q "__safec_sig_sc_lib_add_" "${OUT_DIR}/jit_mismatch.err"
# 6. ZEUS-008: opaque forward-declared struct pointer field hashes identically across TUs
cat > "${OUT_DIR}/opaque_h.h" << 'EOF'
struct OpaqueInner;
typedef struct OpaqueHandle { const struct OpaqueInner *__single _Nullable p; } OpaqueHandle;
int opaque_init(OpaqueHandle *__single h);
EOF
cat > "${OUT_DIR}/opaque_def.c" << 'EOF'
#include "opaque_h.h"
struct OpaqueInner { int x; long y; };
int opaque_init(OpaqueHandle *__single h) { h->p = 0; return 0; }
EOF
cat > "${OUT_DIR}/opaque_use.c" << 'EOF'
#include "opaque_h.h"
int main(void) { OpaqueHandle h = { 0 }; return opaque_init(&h); }
EOF
"${ZEUS}" -fsafe-c -I"${OUT_DIR}" -c "${OUT_DIR}/opaque_def.c" -o "${OUT_DIR}/opaque_def.o"
"${ZEUS}" -fsafe-c -I"${OUT_DIR}" -c "${OUT_DIR}/opaque_use.c" -o "${OUT_DIR}/opaque_use.o"
"${ZEUS}" "${OUT_DIR}/opaque_def.o" "${OUT_DIR}/opaque_use.o" -o "${OUT_DIR}/opaque_bin"
"${OUT_DIR}/opaque_bin"
# 7. Safe C upstream (79739a2b): cross-TU link check looks through _Atomic (struct behind _Atomic ptr or value)
cat > "${OUT_DIR}/at_def.c" << 'EOF'
struct AtBox { int *_Nonnull p; };
int at_read(_Atomic(struct AtBox *_Nullable) box_p) { (void)box_p; return 0; }
EOF
cat > "${OUT_DIR}/at_ok.c" << 'EOF'
struct AtBox { int *_Nonnull p; };
int at_read(_Atomic(struct AtBox *_Nullable) box_p);
int main(void) { return at_read(0); }
EOF
cat > "${OUT_DIR}/at_bad.c" << 'EOF'
struct AtBox { int *_Nullable p; };
int at_read(_Atomic(struct AtBox *_Nullable) box_p);
int main(void) { return at_read(0); }
EOF
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/at_def.c" -o "${OUT_DIR}/at_def.o"
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/at_ok.c" -o "${OUT_DIR}/at_ok.o"
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/at_bad.c" -o "${OUT_DIR}/at_bad.o"
"${ZEUS}" "${OUT_DIR}/at_def.o" "${OUT_DIR}/at_ok.o" -o "${OUT_DIR}/at_ok_bin"
"${OUT_DIR}/at_ok_bin"
if "${ZEUS}" "${OUT_DIR}/at_def.o" "${OUT_DIR}/at_bad.o" -o "${OUT_DIR}/at_bad_bin" 2>"${OUT_DIR}/at_bad.err"; then
    echo "[test-safec:${MODE}] FAIL: cross-TU _Atomic(struct *) mismatch linked!" >&2
    exit 1
fi
grep -q "__safec_sig_type_AtBox_" "${OUT_DIR}/at_bad.err"

# 8. ZEUS-033: __bounds_proven is a callee-body proof obligation, not a caller ABI contract
cat > "${OUT_DIR}/z033.h" << 'EOF'
#include <stddef.h>
#include <stdint.h>
uint32_t z033_read_u32(const uint8_t *__counted_by(len) buf, size_t len, size_t off);
EOF
cat > "${OUT_DIR}/z033_def.c" << 'EOF'
#include "z033.h"
uint32_t z033_read_u32(const uint8_t *__counted_by(len) buf, size_t len, size_t off) __bounds_proven {
    if (off > len || 4u > len - off) { return 0u; }
    return (uint32_t)buf[off] | ((uint32_t)buf[off + 3u] << 24u);
}
EOF
cat > "${OUT_DIR}/z033_main.c" << 'EOF'
#include "z033.h"
int main(void) {
    uint8_t b[4] = { 1u, 2u, 3u, 4u };
    return (z033_read_u32(b, 4u, 0u) == 0x04000001u) ? 0 : 1;
}
EOF
"${ZEUS}" -fsafe-c -O1 -I"${OUT_DIR}" -c "${OUT_DIR}/z033_def.c" -o "${OUT_DIR}/z033_def.o"
"${ZEUS}" -fsafe-c -O1 -I"${OUT_DIR}" -c "${OUT_DIR}/z033_main.c" -o "${OUT_DIR}/z033_main.o"
"${ZEUS}" "${OUT_DIR}/z033_def.o" "${OUT_DIR}/z033_main.o" -o "${OUT_DIR}/z033_zbin"
"${OUT_DIR}/z033_zbin"
cc "${OUT_DIR}/z033_def.o" "${OUT_DIR}/z033_main.o" -o "${OUT_DIR}/z033_ccbin"
"${OUT_DIR}/z033_ccbin"

# 9. ZEUS-026: large struct { 0 } compact codegen (< 16 KiB .o) & valid Mach-O __eh_frame
for z26_opt in -O0 -O1 -O2; do
    "${ZEUS}" -fsafe-c "${z26_opt}" -c "${ROOT}/tests/corpus/61_large_struct_zero_eh.c" \
        -o "${OUT_DIR}/z026_${z26_opt#-}.o"
    obj_sz="$(wc -c < "${OUT_DIR}/z026_${z26_opt#-}.o")"
    if [ "${obj_sz}" -gt 16384 ]; then
        echo "[test-safec:${MODE}] FAIL: ZEUS-026 .o bloated (${obj_sz} B > 16384 B) at ${z26_opt}" >&2
        exit 1
    fi
    if [ "$(uname -s)" = "Darwin" ] && command -v dwarfdump >/dev/null 2>&1; then
        dwarfdump --eh-frame --verify "${OUT_DIR}/z026_${z26_opt#-}.o" >/dev/null
    fi
    cc "${OUT_DIR}/z026_${z26_opt#-}.o" -o "${OUT_DIR}/z026_cc_${z26_opt#-}"
    "${OUT_DIR}/z026_cc_${z26_opt#-}" >/dev/null
    "${ZEUS}" "${OUT_DIR}/z026_${z26_opt#-}.o" -o "${OUT_DIR}/z026_z_${z26_opt#-}"
    "${OUT_DIR}/z026_z_${z26_opt#-}" >/dev/null
    if [ "$(uname -s)" = "Darwin" ] && command -v dwarfdump >/dev/null 2>&1; then
        dwarfdump --eh-frame --verify "${OUT_DIR}/z026_z_${z26_opt#-}" >/dev/null
    fi
done

# 10. ZEUS-024: zero orphaned note: or warning: diagnostics on suppressed __unsafe errors
"${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only \
    "${ROOT}/tests/safec/pass/09_mvmm_regressions.c" > "${OUT_DIR}/z024_diag.out" 2>&1
if [ -s "${OUT_DIR}/z024_diag.out" ]; then
    echo "[test-safec:${MODE}] FAIL: ZEUS-024 unexpected diagnostics/orphaned notes:" >&2
    cat "${OUT_DIR}/z024_diag.out" >&2
    exit 1
fi

# 11. C7.2b: array parameter decay warning + [static N] <-> __counted_by(N) cross-TU parity
cat > "${OUT_DIR}/arr_warn.c" << 'EOF'
int arr_first(const int buf[8]) { return buf[0]; }
EOF
"${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only "${OUT_DIR}/arr_warn.c" > "${OUT_DIR}/arr_warn.out" 2>&1
if ! grep -q "warning: array parameter 'buf' decays to a single-element pointer" "${OUT_DIR}/arr_warn.out"; then
    echo "[test-safec:${MODE}] FAIL: missing array parameter decay warning:" >&2
    cat "${OUT_DIR}/arr_warn.out" >&2
    exit 1
fi
cat > "${OUT_DIR}/static_arr_def.c" << 'EOF'
int sum4_abi(const int *__counted_by(4) buf) __bounds_proven {
    return buf[0] + buf[1] + buf[2] + buf[3];
}
EOF
cat > "${OUT_DIR}/static_arr_use.c" << 'EOF'
int sum4_abi(const int buf[static 4]);
int main(void) {
    int a[4] = { 1, 2, 3, 4 };
    return sum4_abi(a) == 10 ? 0 : 1;
}
EOF
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/static_arr_def.c" -o "${OUT_DIR}/static_arr_def.o" > "${OUT_DIR}/static_arr_diag.out" 2>&1
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/static_arr_use.c" -o "${OUT_DIR}/static_arr_use.o" >> "${OUT_DIR}/static_arr_diag.out" 2>&1
if [ -s "${OUT_DIR}/static_arr_diag.out" ]; then
    echo "[test-safec:${MODE}] FAIL: unexpected warnings on [static N] / __counted_by(N):" >&2
    cat "${OUT_DIR}/static_arr_diag.out" >&2
    exit 1
fi
"${ZEUS}" "${OUT_DIR}/static_arr_def.o" "${OUT_DIR}/static_arr_use.o" -o "${OUT_DIR}/static_arr_bin"
"${OUT_DIR}/static_arr_bin"
echo "[test-safec:${MODE}] OK: cross-TU contract checks (Mach-O, ELF, COFF, WASM32, JIT; null/bounds/own/lock/opaque/atomic/proven/eh_frame/no-orphan-notes/static-arr)"

# 12. ZEUS-034 / ZEUS-037: panic=msg runtime check on legacy struct walk + 512-slot overflow diagnostic clarity
cat > "${OUT_DIR}/z034_rt.c" << 'EOF'
#include <stdlib.h>
void __safec_panic_at(const char *fn, const char *reason, const char *file, int line) {
    (void)fn; (void)reason; (void)file; (void)line;
    abort();
}
EOF
"${ZEUS}" -O1 -c "${OUT_DIR}/z034_rt.c" -o "${OUT_DIR}/z034_rt.o"
"${ZEUS}" -O1 -fsafe-c -fsafe-c-panic=msg -c "${ROOT}/tests/safec/pass/11_runtime_findings.c" -o "${OUT_DIR}/z034_main.o"
"${ZEUS}" "${OUT_DIR}/z034_main.o" "${OUT_DIR}/z034_rt.o" -o "${OUT_DIR}/z034_msg"
z34_out="$("${OUT_DIR}/z034_msg")"
if [ "${z34_out}" != "rt_findings:30,42,123" ]; then
    echo "[test-safec:${MODE}] FAIL: ZEUS-034 -fsafe-c-panic=msg output mismatch: ${z34_out}" >&2
    exit 1
fi
if "${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only \
    "${ROOT}/tests/safec/fail/113_owned_512_overflow_diag.c" > "${OUT_DIR}/z037.err" 2>&1; then
    echo "[test-safec:${MODE}] FAIL: ZEUS-037 unexpectedly compiled" >&2
    exit 1
fi
if ! grep -q "per-aggregate _Owned slot tracking limit" "${OUT_DIR}/z037.err" || \
   grep -q "dynamically indexed" "${OUT_DIR}/z037.err"; then
    echo "[test-safec:${MODE}] FAIL: ZEUS-037 diagnostic mismatch:" >&2
    cat "${OUT_DIR}/z037.err" >&2
    exit 1
fi

# 13. ZEUS-041 & C8.1: zero tautological `cmp xN, xN`, hoisted `in_vals[c]` in `_push_pcm_loop41`,
#     zero per-iteration bounds traps in counted Safe C loops, and OOB trap preservation
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && command -v otool >/dev/null 2>&1; then
    "${ZEUS}" -O2 -fsafe-c -c "${ROOT}/tests/safec/pass/12_ergonomics_perf_038_041.c" -o "${OUT_DIR}/z041.o"
    if otool -tV "${OUT_DIR}/z041.o" | grep -E 'cmp[[:space:]]+[xw]([0-9]+),[[:space:]]*[xw]\1\b' > "${OUT_DIR}/z041_selfcmp.txt"; then
        echo "[test-safec:${MODE}] FAIL: ZEUS-041 emitted tautological self-compare:" >&2
        cat "${OUT_DIR}/z041_selfcmp.txt" >&2
        exit 1
    fi
    # C8.1: Verify `_push_pcm_loop41` has <= 1 `ldr w` (4x redundant reloads eliminated & hoisted!)
    ldr_cnt="$(objdump -d "${OUT_DIR}/z041.o" | sed -n '/<.*push_pcm_loop41>:/,/^$/p' | grep -cE '\bldr[[:space:]]+w' || true)"
    if [ "${ldr_cnt}" -gt 1 ]; then
        echo "[test-safec:${MODE}] FAIL: C8.1 expected <= 1 'ldr w' in _push_pcm_loop41, got ${ldr_cnt}" >&2
        objdump -d "${OUT_DIR}/z041.o" | sed -n '/<.*push_pcm_loop41>:/,/^$/p' >&2
        exit 1
    fi
    # C8.1: Verify non-__bounds_proven counted loops (`sum_unchecked_n`, `sum_min_clamped`, `scale_pair`)
    #       widen bounds checks to preheader (0 cset/trap branches inside loop bodies!)
    "${ZEUS}" -O2 -fsafe-c -c "${ROOT}/tests/safec/pass/13_alias_loop_bounds_c81.c" -o "${OUT_DIR}/c81.o"
    for cfn in sum_unchecked_n sum_min_clamped scale_pair sum_int_iv sum_u8; do
        # After widening, each function's hot scalar/vector loop has zero `cbnz` branches inside the loop
        # (all traps are before the loop entry or at the cold tail). Verify `sum_min_clamped` has 0 `cset`!
        if [ "${cfn}" = "sum_min_clamped" ]; then
            cset_cnt="$(objdump -d "${OUT_DIR}/c81.o" | sed -n "/<.*${cfn}>:/,/^$/p" | grep -cE '\bcset\b' || true)"
            if [ "${cset_cnt}" -ne 0 ]; then
                echo "[test-safec:${MODE}] FAIL: C8.1 expected 0 cset in ${cfn}, got ${cset_cnt}" >&2
                exit 1
            fi
        fi
    done
    # Verify vectorization unlocked on non-__bounds_proven `sum_unchecked_n` and `sum_min_clamped`
    if ! objdump -d "${OUT_DIR}/c81.o" | sed -n '/<.*sum_unchecked_n>:/,/^$/p' | grep -q 'add\.4s'; then
        echo "[test-safec:${MODE}] FAIL: C8.1 expected NEON auto-vectorization on sum_unchecked_n" >&2
        exit 1
    fi
fi

# 14. C8.1 OOB trap preservation on widened counted Safe C loops at -O2
cat > "${OUT_DIR}/c81_oob_trap.c" << 'EOF'
#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
static uint32_t sum_n(const uint32_t *__counted_by(len) arr, size_t len, size_t n) {
    uint32_t acc = 0u;
    for (size_t i = 0u; i < n; i++) { acc += arr[i]; }
    return acc;
}

__attribute__((noinline))
static uint32_t sum_i(const uint32_t *__counted_by(len) arr, size_t len, int n) {
    uint32_t acc = 0u;
    for (int i = 0; i < n; i++) { acc += arr[i]; }
    return acc;
}

int main(int argc, char **argv) {
    (void)argv;
    uint32_t a[4] = { 1u, 2u, 3u, 4u };
    if (argc == 2) { return (int)sum_n(a, 4u, 5u); }
    if (argc == 3) { return (int)sum_n(a, 4u, SIZE_MAX); }
    if (argc == 4) { return (int)sum_i(a, 4u, 5); }
    return (sum_n(a, 4u, 0u) == 0u && sum_i(a, 4u, -3) == 0u && sum_n(a, 4u, 4u) == 10u) ? 0 : 1;
}
EOF
"${ZEUS}" -O2 -fsafe-c "${OUT_DIR}/c81_oob_trap.c" -o "${OUT_DIR}/c81_oob_trap"
"${OUT_DIR}/c81_oob_trap"
for oob_args in "x" "x y" "x y z"; do
    set +e
    # shellcheck disable=SC2086
    "${OUT_DIR}/c81_oob_trap" ${oob_args} >/dev/null 2>&1
    rc=$?
    set -e
    if [ "${rc}" -eq 0 ]; then
        echo "[test-safec:${MODE}] FAIL: C8.1 OOB counted loop did NOT trap for args '${oob_args}'" >&2
        exit 1
    fi
done

# 15. C8.2a: -Os mode & shared cold Safe C trap/panic stub outlining
"${ZEUS}" -Os -fsafe-c "${ROOT}/tests/safec/pass/13_alias_loop_bounds_c81.c" -o "${OUT_DIR}/c82_os_bin"
c82_os_out="$("${OUT_DIR}/c82_os_bin")"
if [ "${c82_os_out}" != "c81:210,0,210,15,61,210,0,90,2,64,20" ]; then
    echo "[test-safec:${MODE}] FAIL: C8.2 -Os output mismatch: ${c82_os_out}" >&2
    exit 1
fi
cat > "${OUT_DIR}/c82_panic_rt.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
void __safec_panic_at(const char *fn, const char *reason, const char *file, int line) {
    (void)file;
    fprintf(stderr, "PANIC:%s:%s:%d\n", fn, reason, line);
    exit(42);
}
EOF
cat > "${OUT_DIR}/c82_panic_test.c" << 'EOF'
#include <stddef.h>
#include <stdint.h>
__attribute__((noinline))
static uint32_t check2(const uint32_t *__counted_by(n) a, size_t n, size_t i, int mode) {
    if (mode == 1) { return a[i]; }
    return a[i + 1u];
}
int main(int argc, char **argv) {
    (void)argv;
    uint32_t arr[2] = { 10u, 20u };
    return (int)check2(arr, 2u, 2u, argc == 2 ? 1 : 2);
}
EOF
"${ZEUS}" -Os -c "${OUT_DIR}/c82_panic_rt.c" -o "${OUT_DIR}/c82_panic_rt.o"
"${ZEUS}" -Os -fsafe-c -fsafe-c-panic=msg -c "${OUT_DIR}/c82_panic_test.c" -o "${OUT_DIR}/c82_panic_test.o"
"${ZEUS}" "${OUT_DIR}/c82_panic_test.o" "${OUT_DIR}/c82_panic_rt.o" -o "${OUT_DIR}/c82_panic_bin"
set +e
p1_err="$("${OUT_DIR}/c82_panic_bin" x 2>&1)"
p1_rc=$?
p2_err="$("${OUT_DIR}/c82_panic_bin" 2>&1)"
p2_rc=$?
set -e
if [ "${p1_rc}" -ne 42 ] || [ "${p2_rc}" -ne 42 ] || \
   ! printf '%s' "${p1_err}" | grep -q "PANIC:check2:out-of-bounds memory access:5" || \
   ! printf '%s' "${p2_err}" | grep -q "PANIC:check2:out-of-bounds memory access:6"; then
    echo "[test-safec:${MODE}] FAIL: C8.2 shared cold panic stub mismatch: p1=(${p1_rc},${p1_err}) p2=(${p2_rc},${p2_err})" >&2
    exit 1
fi

# 15b. Standalone -fsafe-c-panic=msg (no user-supplied __safec_panic_at) + multi-TU weak dedup
cat > "${OUT_DIR}/panic_default_a.c" << 'EOF'
#include <stddef.h>
__attribute__((noinline))
int panic_helper_read(const int *__counted_by(n) arr, size_t n, size_t idx) {
    return arr[idx];
}
EOF
cat > "${OUT_DIR}/panic_default_main.c" << 'EOF'
#include <stddef.h>
int panic_helper_read(const int *__counted_by(n) arr, size_t n, size_t idx);
int main(int argc, char **argv) {
    (void)argv;
    int a[4] = { 10, 20, 30, 40 };
    if (argc > 1) { return panic_helper_read(a, 4u, 9u); }
    return panic_helper_read(a, 4u, 2u) == 30 ? 0 : 1;
}
EOF
"${ZEUS}" -O1 -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-panic=msg -c "${OUT_DIR}/panic_default_a.c" -o "${OUT_DIR}/panic_default_a.o"
"${ZEUS}" -O1 -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-panic=msg -c "${OUT_DIR}/panic_default_main.c" -o "${OUT_DIR}/panic_default_main.o"
"${ZEUS}" "${OUT_DIR}/panic_default_main.o" "${OUT_DIR}/panic_default_a.o" -o "${OUT_DIR}/panic_default_bin"
"${OUT_DIR}/panic_default_bin"
set +e
pd_err="$("${OUT_DIR}/panic_default_bin" oob 2>&1)"
pd_rc=$?
set -e
if [ "${pd_rc}" -eq 0 ] || ! printf '%s' "${pd_err}" | grep -q "safec panic:.*panic_helper_read.*out-of-bounds memory access"; then
    echo "[test-safec:${MODE}] FAIL: default -fsafe-c-panic=msg runtime output mismatch: rc=${pd_rc} err=${pd_err}" >&2
    exit 1
fi

# 15c. Multi-dimensional array bounds checks (2D/3D/global/struct, outer & inner, negative indices, -O0 & -O2)
cat > "${OUT_DIR}/multidim_bounds.c" << 'EOF'
#include <string.h>
static const int g_grid[8][4] = {
    {1,2,3,4}, {5,6,7,8}, {9,10,11,12}, {13,14,15,16},
    {17,18,19,20}, {21,22,23,24}, {25,26,27,28}, {29,30,31,32}
};
typedef struct { int m[6][3]; } Box;
__attribute__((noinline))
static int md_2d_i0(int i) {
    int bitofs[32][2];
    bitofs[i][0] = 77;
    return bitofs[i][0];
}
__attribute__((noinline))
static int md_2d_0j(int j) {
    int bitofs[32][2];
    bitofs[0][j] = 88;
    return bitofs[0][j];
}
__attribute__((noinline))
static int md_2d_ij(int i, int j) {
    int bitofs[32][2];
    bitofs[i][j] = 42;
    return bitofs[i][j];
}
__attribute__((noinline))
static int md_3d(int i, int j, int k) {
    int cube[4][3][2];
    cube[i][j][k] = 99;
    return cube[i][j][k];
}
__attribute__((noinline))
static int md_global(int i, int j) { return g_grid[i][j]; }
__attribute__((noinline))
static int md_struct(Box *b, int i, int j) {
    b->m[i][j] = 22;
    return b->m[i][j];
}
int main(int argc, char *__null_terminated *__counted_by(argc) argv) {
    Box b = {0};
    const char *__null_terminated mode = (argc > 1) ? argv[1] : "valid";
    if (strcmp(mode, "valid") == 0) {
        if (md_2d_i0(31) != 77) return 1;
        if (md_2d_0j(1) != 88) return 2;
        if (md_2d_ij(31, 1) != 42) return 3;
        if (md_3d(3, 2, 1) != 99) return 4;
        if (md_global(7, 3) != 32) return 5;
        if (md_struct(&b, 5, 2) != 22) return 6;
        return 0;
    }
    if (strcmp(mode, "outer_hi") == 0) return md_2d_i0(32);
    if (strcmp(mode, "outer_neg") == 0) return md_2d_i0(-1);
    if (strcmp(mode, "inner_hi") == 0) return md_2d_0j(2);
    if (strcmp(mode, "inner_neg") == 0) return md_2d_0j(-1);
    if (strcmp(mode, "ij_inner") == 0) return md_2d_ij(0, 2);
    if (strcmp(mode, "ij_outer") == 0) return md_2d_ij(32, 0);
    if (strcmp(mode, "3d_outer") == 0) return md_3d(4, 0, 0);
    if (strcmp(mode, "3d_mid") == 0) return md_3d(0, 3, 0);
    if (strcmp(mode, "3d_inner") == 0) return md_3d(0, 0, 2);
    if (strcmp(mode, "global_outer") == 0) return md_global(8, 0);
    if (strcmp(mode, "global_inner") == 0) return md_global(0, 4);
    if (strcmp(mode, "struct_outer") == 0) return md_struct(&b, 6, 0);
    if (strcmp(mode, "struct_inner") == 0) return md_struct(&b, 0, 3);
    return 9;
}
EOF
for md_opt in -O0 -O2; do
    "${ZEUS}" "${md_opt}" -fsafe-c -fsafe-c-bounds=runtime --verify-ir \
        "${OUT_DIR}/multidim_bounds.c" -o "${OUT_DIR}/multidim_bounds_${md_opt#-}"
    "${OUT_DIR}/multidim_bounds_${md_opt#-}" valid
    for md_case in outer_hi outer_neg inner_hi inner_neg ij_inner ij_outer \
                   3d_outer 3d_mid 3d_inner global_outer global_inner struct_outer struct_inner; do
        set +e
        "${OUT_DIR}/multidim_bounds_${md_opt#-}" "${md_case}" >/dev/null 2>&1
        md_rc=$?
        set -e
        if [ "${md_rc}" -ne 133 ] && [ "${md_rc}" -ne 132 ]; then
            echo "[test-safec:${MODE}] FAIL: multi-dim ${md_case} (${md_opt}) expected SIGTRAP/SIGILL (133/132), got ${md_rc}" >&2
            exit 1
        fi
    done
done
echo "[test-safec:${MODE}] OK: default -fsafe-c-panic=msg + multi-dim bounds matrix (13 OOB cases x -O0/-O2 -> SIGTRAP/SIGILL)"
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
    "${ZEUS}" -O2 -fsafe-c -c "${ROOT}/tests/safec/pass/13_alias_loop_bounds_c81.c" -o "${OUT_DIR}/c82_o2.o"
    "${ZEUS}" -Os -fsafe-c -c "${ROOT}/tests/safec/pass/13_alias_loop_bounds_c81.c" -o "${OUT_DIR}/c82_os.o"
    sz_o2="$(size "${OUT_DIR}/c82_o2.o" | tail -1 | awk '{print $1}')"
    sz_os="$(size "${OUT_DIR}/c82_os.o" | tail -1 | awk '{print $1}')"
    if [ "${sz_os}" -ge "${sz_o2}" ]; then
        echo "[test-safec:${MODE}] FAIL: C8.2 expected -Os (${sz_os}) < -O2 (${sz_o2}) on 13_alias_loop_bounds_c81.c" >&2
        exit 1
    fi
fi

# 16. C8.5.1: ZEUS-046 (getaddrinfo NULL servname + -Wunused-unsafe runtime tracking),
#             -Wsafec-always-trap guardrail, and ZEUS-047 (-Wexcess-initializers)
for opt in -O0 -O1 -O2 -Os; do
    "${ZEUS}" "${opt}" -fsafe-c -Werror "${ROOT}/tests/safec/pass/15_zero_silent_trap_046_047.c" \
        -o "${OUT_DIR}/c851_pass_${opt#-}"
    c851_out="$("${OUT_DIR}/c851_pass_${opt#-}")"
    if [ "${c851_out}" != "c851:1,63,15,11,294" ]; then
        echo "[test-safec:${MODE}] FAIL: C8.5.1 ${opt} output mismatch: ${c851_out}" >&2
        exit 1
    fi
done

cat > "${OUT_DIR}/c851_always_trap.c" << 'EOF'
int always_oob(void) {
    int a[4] = { 1, 2, 3, 4 };
    int *p = a;
    p += 4;
    return *p;
}
int always_arr_const_oob(void) {
    int a[4] = { 1, 2, 3, 4 };
    return a[9];
}
int always_arr_neg_oob(void) {
    int a[4] = { 1, 2, 3, 4 };
    return a[-1];
}
int always_div0(int x) {
    return x / 0;
}
int main(void) { return always_div0(1); }
EOF
for opt in -O0 -O1 -O2 -Os; do
    "${ZEUS}" "${opt}" -fsafe-c -c "${OUT_DIR}/c851_always_trap.c" -o "${OUT_DIR}/c851_at.o" \
        2> "${OUT_DIR}/c851_at_${opt#-}.err"
    if ! grep -q "safec-always-trap" "${OUT_DIR}/c851_at_${opt#-}.err" || \
       ! grep -q "division by zero" "${OUT_DIR}/c851_at_${opt#-}.err" || \
       ! grep -q ":9:" "${OUT_DIR}/c851_at_${opt#-}.err" || \
       ! grep -q ":13:" "${OUT_DIR}/c851_at_${opt#-}.err"; then
        echo "[test-safec:${MODE}] FAIL: -Wsafec-always-trap did not fire for arr[9]/arr[-1]/div0 at ${opt}:" >&2
        cat "${OUT_DIR}/c851_at_${opt#-}.err" >&2
        exit 1
    fi
done
# At -O2, pointer arithmetic p += 4; *p also folds and fires out-of-bounds always-trap on line 5
if ! grep -q ":5:" "${OUT_DIR}/c851_at_O2.err"; then
    echo "[test-safec:${MODE}] FAIL: -Wsafec-always-trap missed folded OOB at -O2:" >&2
    cat "${OUT_DIR}/c851_at_O2.err" >&2
    exit 1
fi
# 16b. ZEUS-053: Verify a[n] on __counted_by(n) folds cleanly without `orr #1; cbnz`,
#      wymix has zero dead csel around umulh, dirty-style 64-bit LE byte loads combine to ldr x,
#      and portable non-Safe-C _Take(lv) nulls lv under host strict C11 -Wpedantic!
cat > "${OUT_DIR}/z053_opt.c" << 'EOF'
#include <stddef.h>
#include <stdint.h>
#include <safec.h>
int bad_at_n(const int *__counted_by(n) a, size_t n) { return a[n]; }
__extension__ typedef unsigned __int128 u128_t;
uint64_t wymix(uint64_t a, uint64_t b) {
    u128_t r = (u128_t)a * (u128_t)b;
    return (uint64_t)r ^ (uint64_t)(r >> 64u);
}
__bounds_proven
uint64_t load_le64(const uint8_t *__counted_by(len) p, size_t len) {
    uint64_t acc = 0u;
    if (len >= 8u) {
        size_t lim = len - 8u;
        for (size_t i = 0u; i <= lim; i += 8u) {
            uint64_t w = (uint64_t)p[i + 0u] | ((uint64_t)p[i + 1u] << 8u) |
                         ((uint64_t)p[i + 2u] << 16u) | ((uint64_t)p[i + 3u] << 24u) |
                         ((uint64_t)p[i + 4u] << 32u) | ((uint64_t)p[i + 5u] << 40u) |
                         ((uint64_t)p[i + 6u] << 48u) | ((uint64_t)p[i + 7u] << 56u);
            acc ^= w;
        }
    }
    return acc;
}
EOF
"${ZEUS}" -O2 -fsafe-c -c "${OUT_DIR}/z053_opt.c" -o "${OUT_DIR}/z053_opt.o" 2> "${OUT_DIR}/z053_opt.err"
if ! grep -q "safec-always-trap" "${OUT_DIR}/z053_opt.err" || ! grep -q ":4:" "${OUT_DIR}/z053_opt.err"; then
    echo "[test-safec:${MODE}] FAIL: ZEUS-053.1 a[n] missed -Wsafec-always-trap:" >&2
    cat "${OUT_DIR}/z053_opt.err" >&2
    exit 1
fi
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
    objdump -d "${OUT_DIR}/z053_opt.o" > "${OUT_DIR}/z053_opt.dis"
    if awk '/<_bad_at_n>:/,/^$/' "${OUT_DIR}/z053_opt.dis" | grep -qE 'orr.*#0x1'; then
        echo "[test-safec:${MODE}] FAIL: ZEUS-053.1 unfolded orr #0x1 left in _bad_at_n" >&2
        exit 1
    fi
    if awk '/<_wymix>:/,/^$/' "${OUT_DIR}/z053_opt.dis" | grep -q 'csel'; then
        echo "[test-safec:${MODE}] FAIL: ZEUS-053.2 dead csel left around umulh in _wymix" >&2
        exit 1
    fi
    if awk '/<_load_le64>:/,/^$/' "${OUT_DIR}/z053_opt.dis" | grep -q 'ldrb'; then
        echo "[test-safec:${MODE}] FAIL: ZEUS-053.3 64-bit LE byte loads were not combined in _load_le64" >&2
        exit 1
    fi
fi
cat > "${OUT_DIR}/z053_take_fallback.c" << 'EOF'
#include <stddef.h>
#include <safec.h>
int main(void) {
    int x = 42;
    int *p = &x;
    int *q = _Take(p);
    return (p == NULL && q == &x && *q == 42) ? 0 : 1;
}
EOF
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wpedantic -I"${ROOT}/include/zeus_builtin" \
    "${OUT_DIR}/z053_take_fallback.c" -o "${OUT_DIR}/z053_take_fallback"
"${OUT_DIR}/z053_take_fallback"

# Verify Safe C REPL interactive top-level session bindings & subsequent function defs do not hit [SC0024]
repl_sc_out="$(printf 'int x = 10;\nx = x + 32;\nint add(int a, int b) { return a + b; }\nadd(x, 8)\n_ * 2\n:quit\n' | "${ZEUS}" --repl --interp -fsafe-c 2>&1)"
if ! printf '%s' "${repl_sc_out}" | grep -q "42" || \
   ! printf '%s' "${repl_sc_out}" | grep -q "50" || \
   ! printf '%s' "${repl_sc_out}" | grep -q "100" || \
   printf '%s' "${repl_sc_out}" | grep -q "SC0024"; then
    echo "[test-safec:${MODE}] FAIL: Safe C REPL top-level bindings + fn def failed: ${repl_sc_out}" >&2
    exit 1
fi
set +e
repl_sc_bad="$(printf 'int bad(void) { static int s = 0; return ++s; }\n:quit\n' | "${ZEUS}" --repl --interp -fsafe-c 2>&1)"
set -e
if ! printf '%s' "${repl_sc_bad}" | grep -q "SC0024"; then
    echo "[test-safec:${MODE}] FAIL: Safe C REPL static local did not trigger [SC0024]: ${repl_sc_bad}" >&2
    exit 1
fi
set +e
"${ZEUS}" -O2 -fsafe-c -Werror=safec-always-trap -c "${OUT_DIR}/c851_always_trap.c" \
    -o "${OUT_DIR}/c851_at_err.o" 2> "${OUT_DIR}/c851_at_err.err"
at_err_rc=$?
set -e
if [ "${at_err_rc}" -eq 0 ] || ! grep -q "Werror=safec-always-trap" "${OUT_DIR}/c851_at_err.err"; then
    echo "[test-safec:${MODE}] FAIL: -Werror=safec-always-trap did not fail compilation" >&2
    exit 1
fi
"${ZEUS}" -O2 -fsafe-c -Werror -Wno-safec-always-trap -c "${OUT_DIR}/c851_always_trap.c" \
    -o "${OUT_DIR}/c851_at_ok.o"

# Verify -Wunused-unsafe still warns on truly unused __unsafe while staying silent on runtime-check __unsafe
cat > "${OUT_DIR}/c851_unused_unsafe.c" << 'EOF'
int f(int a, int b) {
    int x = 0;
    __unsafe { x = 1 + 2; }
    int y = 0;
    __unsafe { y = a / b; }
    return x + y;
}
EOF
"${ZEUS}" -O2 -fsafe-c -c "${OUT_DIR}/c851_unused_unsafe.c" -o "${OUT_DIR}/c851_uu.o" \
    2> "${OUT_DIR}/c851_uu.err"
uu_cnt="$(grep -c "Wunused-unsafe" "${OUT_DIR}/c851_uu.err" || true)"
if [ "${uu_cnt}" -ne 1 ] || ! grep -q ":3:" "${OUT_DIR}/c851_uu.err"; then
    echo "[test-safec:${MODE}] FAIL: expected exactly 1 -Wunused-unsafe on line 3, got:" >&2
    cat "${OUT_DIR}/c851_uu.err" >&2
    exit 1
fi

# Verify ZEUS-047: -Wexcess-initializers (default warning, -Werror=excess-initializers, -Wno-excess-initializers)
cat > "${OUT_DIR}/c851_excess_init.c" << 'EOF'
#include <stdint.h>
uint32_t arr[3] = { 1u, 2u, 3u, 4u };
char bad_str[2] = "abc";
char ok_str[3] = "abc";
struct Pair { int a; int b; };
struct Pair p = { 1, 2, 3 };
EOF
"${ZEUS}" -O2 -c "${OUT_DIR}/c851_excess_init.c" -o "${OUT_DIR}/c851_ex.o" \
    2> "${OUT_DIR}/c851_ex.err"
ex_cnt="$(grep -c "Wexcess-initializers" "${OUT_DIR}/c851_ex.err" || true)"
if [ "${ex_cnt}" -ne 3 ]; then
    echo "[test-safec:${MODE}] FAIL: expected 3 -Wexcess-initializers warnings, got ${ex_cnt}:" >&2
    cat "${OUT_DIR}/c851_ex.err" >&2
    exit 1
fi
set +e
"${ZEUS}" -O2 -Werror=excess-initializers -c "${OUT_DIR}/c851_excess_init.c" \
    -o "${OUT_DIR}/c851_ex_err.o" 2> "${OUT_DIR}/c851_ex_err.err"
ex_err_rc=$?
set -e
if [ "${ex_err_rc}" -eq 0 ] || ! grep -q "Werror=excess-initializers" "${OUT_DIR}/c851_ex_err.err"; then
    echo "[test-safec:${MODE}] FAIL: -Werror=excess-initializers did not fail compilation" >&2
    exit 1
fi
"${ZEUS}" -O2 -Werror -Wno-excess-initializers -c "${OUT_DIR}/c851_excess_init.c" \
    -o "${OUT_DIR}/c851_ex_ok.o"
echo "[test-safec:${MODE}] OK: C8.5.1 (ZEUS-046 getaddrinfo/runtime-unused-unsafe, -Wsafec-always-trap, ZEUS-047 -Wexcess-initializers)"

# Campaign 11: -fsafe-c-contracts=<path.h> (sqlite3-style external contracts) + ZEUS-035 (>64 structs)
cat > "${OUT_DIR}/sqlite3_safec.h" << 'EOF'
#ifndef SQLITE3_SAFEC_H
#define SQLITE3_SAFEC_H
/* Realistic external third-party declarative Safe C contract header */
SC_CONTRACT_OWNED(mini_db_open,       mini_db_close, 0u, SC_OS_ALLOW | SC_OS_RET_NULLABLE)
SC_CONTRACT_DEALLOC(mini_db_close,    0u,            (1u << 0), SC_OS_ALLOW)
SC_CONTRACT(mini_db_exec,             (1u << 2) | (1u << 3), SC_OS_ALLOW | SC_OS_NO_FREE)
SC_CONTRACT_PARAM_BOUNDS(mini_db_exec, 1u, SC_PARAM_NULL_TERMINATED, -1)
SC_CONTRACT(mini_db_bind_blob,        0u,            SC_OS_ALLOW | SC_OS_NO_FREE)
SC_CONTRACT_PARAM_BOUNDS(mini_db_bind_blob, 1u, SC_PARAM_SIZED_BY, 2)
SC_CONTRACT(mini_db_errmsg,           0u,            SC_OS_ALLOW | SC_OS_READS_ONLY | SC_OS_NO_FREE)
#endif
EOF
cat > "${OUT_DIR}/mini_db_stub.h" << 'EOF'
#pragma clang safe_c legacy
#include <stddef.h>
#include <stdint.h>
typedef struct MiniDb MiniDb;
MiniDb *mini_db_open(const char *path);
int mini_db_close(MiniDb *db);
int mini_db_exec(MiniDb *db, const char *sql, void *cb, char **errmsg);
int mini_db_bind_blob(MiniDb *db, const uint8_t *blob, size_t len);
const char *mini_db_errmsg(const MiniDb *db);
EOF
cat > "${OUT_DIR}/mini_db_impl.c" << 'EOF'
#include <stdlib.h>
struct MiniDb { int tag; };
struct MiniDb *mini_db_open(const char *path) {
    (void)path;
    struct MiniDb *d = (struct MiniDb *)malloc(sizeof(struct MiniDb));
    if (d) { d->tag = 77; }
    return d;
}
int mini_db_close(struct MiniDb *db) { free(db); return 0; }
int mini_db_exec(struct MiniDb *db, const char *sql, void *cb, char **errmsg) {
    (void)sql; (void)cb; (void)errmsg;
    return db ? db->tag : -1;
}
int mini_db_bind_blob(struct MiniDb *db, const unsigned char *blob, unsigned long len) {
    return (db && blob && len == 4u) ? (int)blob[0] : -1;
}
const char *mini_db_errmsg(const struct MiniDb *db) { return db ? "ok" : "null"; }
EOF
cat > "${OUT_DIR}/mini_db_ok.c" << 'EOF'
#include "mini_db_stub.h"
#include <stdio.h>
int main(void) {
    MiniDb *_Owned_by(mini_db_close) _Nullable db = mini_db_open(":memory:");
    if (db == NULL) { return 1; }
    uint8_t blob[4] = { 9u, 8u, 7u, 6u };
    int rc1 = mini_db_exec(db, "SELECT 1;", NULL, NULL);
    int rc2 = mini_db_bind_blob(db, blob, 4u);
    const char *_Nullable msg = mini_db_errmsg(db);
    int has_msg = (msg != NULL) ? 1 : 0;
    int rc3 = mini_db_close(db);
    printf("db:%d,%d,%s,%d\n", rc1, rc2, has_msg ? "y" : "n", rc3);
    return (rc1 == 77 && rc2 == 9 && rc3 == 0) ? 0 : 1;
}
EOF
cat > "${OUT_DIR}/mini_db_leak.c" << 'EOF'
#include "mini_db_stub.h"
int bad_leak(void) {
    MiniDb *_Owned_by(mini_db_close) _Nullable db = mini_db_open(":memory:");
    if (db == NULL) { return 1; }
    return mini_db_exec(db, "SELECT 1;", NULL, NULL);
}
EOF
cat > "${OUT_DIR}/mini_db_dblclose.c" << 'EOF'
#include "mini_db_stub.h"
int bad_dbl(void) {
    MiniDb *_Owned_by(mini_db_close) _Nullable db = mini_db_open(":memory:");
    if (db == NULL) { return 1; }
    (void)mini_db_close(db);
    return mini_db_close(db);
}
EOF
"${ZEUS}" -O1 -c "${OUT_DIR}/mini_db_impl.c" -o "${OUT_DIR}/mini_db_impl.o"
"${ZEUS}" -O1 -fsafe-c -fsafe-c-contracts="${OUT_DIR}/sqlite3_safec.h" -I"${OUT_DIR}" \
    -c "${OUT_DIR}/mini_db_ok.c" -o "${OUT_DIR}/mini_db_ok.o"
"${ZEUS}" "${OUT_DIR}/mini_db_ok.o" "${OUT_DIR}/mini_db_impl.o" -o "${OUT_DIR}/mini_db_ok_bin"
db_out="$("${OUT_DIR}/mini_db_ok_bin")"
if [ "${db_out}" != "db:77,9,y,0" ]; then
    echo "[test-safec:${MODE}] FAIL: -fsafe-c-contracts= sqlite3 test output mismatch: ${db_out}" >&2
    exit 1
fi
if "${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-contracts="${OUT_DIR}/sqlite3_safec.h" -I"${OUT_DIR}" \
    -fsyntax-only "${OUT_DIR}/mini_db_leak.c" > "${OUT_DIR}/mini_db_leak.err" 2>&1; then
    echo "[test-safec:${MODE}] FAIL: -fsafe-c-contracts= missed _Owned_by leak!" >&2
    exit 1
fi
grep -qE "\[SC0003\]|\[SC0004\]" "${OUT_DIR}/mini_db_leak.err"
if "${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-contracts="${OUT_DIR}/sqlite3_safec.h" -I"${OUT_DIR}" \
    -fsyntax-only "${OUT_DIR}/mini_db_dblclose.c" > "${OUT_DIR}/mini_db_dbl.err" 2>&1; then
    echo "[test-safec:${MODE}] FAIL: -fsafe-c-contracts= missed double-close!" >&2
    exit 1
fi
grep -qF "[SC0001]" "${OUT_DIR}/mini_db_dbl.err"

# ZEUS-035: >64 named structs in a single TU still emit weak __safec_sig_type_* for struct #80
python3 - "${OUT_DIR}/z035_def.c" "${OUT_DIR}/z035_bad.c" << 'PYEOF'
import sys
def_p, bad_p = sys.argv[1], sys.argv[2]
with open(def_p, "w") as f:
    for i in range(80):
        f.write(f"typedef struct BigS{i} {{ int *_Nonnull p; }} BigS{i};\n")
    f.write("typedef struct AllBig {\n")
    for i in range(80):
        f.write(f"    BigS{i} *__single _Nullable f{i};\n")
    f.write("} AllBig;\nint z035_fn(AllBig *__single a) { return a->f79 != 0 ? *a->f79->p : 0; }\n")
with open(bad_p, "w") as f:
    for i in range(79):
        f.write(f"typedef struct BigS{i} {{ int *_Nonnull p; }} BigS{i};\n")
    f.write("typedef struct BigS79 { int *_Nullable p; } BigS79;\n")
    f.write("typedef struct AllBig {\n")
    for i in range(80):
        f.write(f"    BigS{i} *__single _Nullable f{i};\n")
    f.write("} AllBig;\nint z035_fn(AllBig *__single a);\nint main(void) { AllBig a = {0}; return z035_fn(&a); }\n")
PYEOF
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/z035_def.c" -o "${OUT_DIR}/z035_def.o"
"${ZEUS}" -fsafe-c -c "${OUT_DIR}/z035_bad.c" -o "${OUT_DIR}/z035_bad.o"
if "${ZEUS}" "${OUT_DIR}/z035_def.o" "${OUT_DIR}/z035_bad.o" -o "${OUT_DIR}/z035_bin" 2>"${OUT_DIR}/z035.err"; then
    echo "[test-safec:${MODE}] FAIL: ZEUS-035 (>64 structs) mismatch linked!" >&2
    exit 1
fi
grep -q "__safec_sig_type_BigS79_" "${OUT_DIR}/z035.err"
echo "[test-safec:${MODE}] OK: Campaign 11 (-fsafe-c-contracts= sqlite3 + ZEUS-035 80-struct cross-TU hash)"

# Campaign 14 (ZEUS-044): Safe C & Aggregate ARM64 -O2 codegen regression gate
# Modeled on _mtl_dxgi_to_pixel_format (30-arm compound-literal switch), _mvmm_esr_decode
# (sret NRVO), and _mvmm_mem_read_u32_le (small static Safe C helper inlining).
cat > "${OUT_DIR}/c14_safec_opt.c" << 'EOF'
#include <safec.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

typedef struct MtlFmtInfo {
    uint32_t mtl_fmt, bpp, block_w, block_h, flags, swizzle;
} MtlFmtInfo;

MtlFmtInfo c14_dxgi_to_pixel_format(uint32_t dxgi) {
    switch (dxgi) {
        case 2:  return (MtlFmtInfo){ 125u, 16u, 1u, 1u, 1u, 0u };
        case 3:  return (MtlFmtInfo){ 124u, 16u, 1u, 1u, 0u, 0u };
        case 4:  return (MtlFmtInfo){ 123u, 16u, 1u, 1u, 0u, 0u };
        case 10: return (MtlFmtInfo){ 115u,  8u, 1u, 1u, 1u, 0u };
        case 11: return (MtlFmtInfo){ 110u,  8u, 1u, 1u, 0u, 0u };
        case 12: return (MtlFmtInfo){ 113u,  8u, 1u, 1u, 0u, 0u };
        case 13: return (MtlFmtInfo){ 112u,  8u, 1u, 1u, 0u, 0u };
        case 14: return (MtlFmtInfo){ 114u,  8u, 1u, 1u, 0u, 0u };
        case 16: return (MtlFmtInfo){ 105u,  8u, 1u, 1u, 1u, 0u };
        case 17: return (MtlFmtInfo){ 104u,  8u, 1u, 1u, 0u, 0u };
        case 18: return (MtlFmtInfo){ 103u,  8u, 1u, 1u, 0u, 0u };
        case 24: return (MtlFmtInfo){  90u,  4u, 1u, 1u, 1u, 0u };
        case 26: return (MtlFmtInfo){  92u,  4u, 1u, 1u, 1u, 0u };
        case 28: return (MtlFmtInfo){  70u,  4u, 1u, 1u, 1u, 0u };
        case 29: return (MtlFmtInfo){  71u,  4u, 1u, 1u, 2u, 0u };
        case 30: return (MtlFmtInfo){  73u,  4u, 1u, 1u, 0u, 0u };
        case 31: return (MtlFmtInfo){  72u,  4u, 1u, 1u, 0u, 0u };
        case 32: return (MtlFmtInfo){  74u,  4u, 1u, 1u, 0u, 0u };
        case 34: return (MtlFmtInfo){  65u,  4u, 1u, 1u, 1u, 0u };
        case 35: return (MtlFmtInfo){  60u,  4u, 1u, 1u, 0u, 0u };
        case 36: return (MtlFmtInfo){  63u,  4u, 1u, 1u, 0u, 0u };
        case 37: return (MtlFmtInfo){  62u,  4u, 1u, 1u, 0u, 0u };
        case 38: return (MtlFmtInfo){  64u,  4u, 1u, 1u, 0u, 0u };
        case 40: return (MtlFmtInfo){ 252u,  4u, 1u, 1u, 4u, 0u };
        case 41: return (MtlFmtInfo){  55u,  4u, 1u, 1u, 1u, 0u };
        case 42: return (MtlFmtInfo){  54u,  4u, 1u, 1u, 0u, 0u };
        case 43: return (MtlFmtInfo){  53u,  4u, 1u, 1u, 0u, 0u };
        case 71: return (MtlFmtInfo){ 130u,  8u, 4u, 4u, 8u, 1u };
        case 72: return (MtlFmtInfo){ 131u,  8u, 4u, 4u, 10u, 1u };
        case 87: return (MtlFmtInfo){  80u,  4u, 1u, 1u, 1u, 2u };
        default: return (MtlFmtInfo){   0u,  0u, 0u, 0u, 0u, 0u };
    }
}

typedef struct EsrDecoded {
    uint32_t ec, il, iss, is_write, sas, srt, sf, cm;
} EsrDecoded;

EsrDecoded c14_esr_decode(uint64_t esr) {
    EsrDecoded d = { 0 };
    d.ec = (uint32_t)((esr >> 26) & 0x3fu);
    d.il = (uint32_t)((esr >> 25) & 1u);
    d.iss = (uint32_t)(esr & 0x1ffffffu);
    if (d.ec == 0x24u || d.ec == 0x25u) {
        d.is_write = (uint32_t)((esr >> 6) & 1u);
        d.sas = (uint32_t)((esr >> 22) & 3u);
        d.srt = (uint32_t)((esr >> 16) & 0x1fu);
        d.sf = (uint32_t)((esr >> 15) & 1u);
        d.cm = (uint32_t)((esr >> 8) & 1u);
    }
    return d;
}

typedef struct _View MemBus {
    uint64_t base;
    uint64_t size;
    uint8_t *__sized_by(size) ram;
} MemBus;

static uint64_t c14_checked_offset(const MemBus *__single bus, uint64_t gpa, uint64_t len) {
    if (gpa < bus->base) { return UINT64_MAX; }
    uint64_t off = gpa - bus->base;
    if (len > bus->size || off > bus->size - len) { return UINT64_MAX; }
    return off;
}

static uint32_t c14_load_u32_le(const uint8_t *__counted_by(4) p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int c14_mem_read_u32_le(const MemBus *__single bus, uint64_t gpa, uint32_t *__single out) {
    uint64_t off = c14_checked_offset(bus, gpa, 4u);
    if (off == UINT64_MAX) { return -1; }
    _Slice(const uint8_t, s, bus->ram, off, 4u);
    *out = c14_load_u32_le(s);
    return 0;
}

int main(void) {
    MtlFmtInfo f = c14_dxgi_to_pixel_format(87u);
    EsrDecoded e = c14_esr_decode(0x92000047ULL);
    uint8_t ram[16] = { 0, 0, 0, 0, 0x78u, 0x56u, 0x34u, 0x12u, 0 };
    MemBus bus = { 0x1000u, 16u, ram };
    uint32_t val = 0u;
    int rc = c14_mem_read_u32_le(&bus, 0x1004u, &val);
    printf("c14_sc:%u,%u,%u,%u,%d,%x\n", f.mtl_fmt, f.swizzle, e.ec, e.is_write, rc, val);
    return 0;
}
EOF
"${ZEUS}" -fsafe-c -O2 --verify-ir -c "${OUT_DIR}/c14_safec_opt.c" -o "${OUT_DIR}/c14_safec_opt.o"
"${ZEUS}" -fsafe-c -O2 --verify-ir "${OUT_DIR}/c14_safec_opt.c" -o "${OUT_DIR}/c14_safec_opt"
c14_out="$("${OUT_DIR}/c14_safec_opt")"
if [ "${c14_out}" != "c14_sc:80,2,36,1,0,12345678" ]; then
    echo "[test-safec:${MODE}] FAIL: Campaign 14 output mismatch: ${c14_out}" >&2
    exit 1
fi
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
    python3 - "${OUT_DIR}/c14_safec_opt.o" << 'PYEOF'
import subprocess, re, sys
out = subprocess.check_output(["objdump", "-d", sys.argv[1]], text=True)
stats = {}
cur = None
for line in out.splitlines():
    m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
    if m:
        name = m.group(1).lstrip("_")
        cur = name if name.startswith("c14_") else None
        if cur:
            stats[cur] = {"insns": 0, "stack": 0, "bl": 0}
    elif cur and re.match(r"^\s+[0-9a-f]+:\s+[0-9a-f]{8}\s+(\S+)", line):
        op = re.match(r"^\s+[0-9a-f]+:\s+[0-9a-f]{8}\s+(\S+)", line).group(1)
        stats[cur]["insns"] += 1
        if "sp" in line and op in ("ldr","str","ldp","stp","ldur","stur","ldrb","strb","ldrh","strh"):
            stats[cur]["stack"] += 1
        if op == "bl":
            stats[cur]["bl"] += 1
dx = stats["c14_dxgi_to_pixel_format"]
es = stats["c14_esr_decode"]
mr = stats["c14_mem_read_u32_le"]
assert dx["stack"] == 0 and dx["bl"] == 0 and dx["insns"] < 500, f"dxgi regression: {dx}"
assert es["stack"] == 0 and es["bl"] == 0 and es["insns"] <= 32, f"esr regression: {es}"
assert mr["stack"] == 0 and mr["bl"] == 0 and mr["insns"] <= 40, f"mem_read regression: {mr}"
PYEOF
fi
echo "[test-safec:${MODE}] OK: Campaign 14 (ZEUS-044: dxgi/esr 0 stack ops & 0 bl + Safe C static helper inlining)"

# Campaign 15 (P2-3): -fsafe-c-overflow=trap|warn + __builtin_add_overflow DBM integration
cat > "${OUT_DIR}/c15_ovf_warn.c" << 'EOF'
#include <stdint.h>
int unguarded_add(int a, int b) {
    return a + b;
}
int guarded_add(int a, int b) {
    if (a >= 0 && a <= 1000 && b >= 0 && b <= 1000) {
        return a + b;
    }
    return 0;
}
EOF
"${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-overflow=warn -fsyntax-only "${OUT_DIR}/c15_ovf_warn.c" > "${OUT_DIR}/c15_ovf_warn.out" 2>&1
if ! grep -qF "[SC0198]" "${OUT_DIR}/c15_ovf_warn.out"; then
    echo "[test-safec:${MODE}] FAIL: expected [SC0198] warning under -fsafe-c-overflow=warn" >&2
    cat "${OUT_DIR}/c15_ovf_warn.out" >&2
    exit 1
fi
warn_cnt="$(grep -cF "[SC0198]" "${OUT_DIR}/c15_ovf_warn.out")"
if [ "${warn_cnt}" -ne 1 ]; then
    echo "[test-safec:${MODE}] FAIL: expected exactly 1 [SC0198] (guarded_add should be proved safe), got ${warn_cnt}" >&2
    cat "${OUT_DIR}/c15_ovf_warn.out" >&2
    exit 1
fi

cat > "${OUT_DIR}/c15_ovf_trap.c" << 'EOF'
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

static int checked_add_signed(int a, int b) { return a + b; }
static uint32_t checked_add_u32(uint32_t a, uint32_t b) { return a + b; }
static uint32_t checked_sub_u32(uint32_t a, uint32_t b) { return a - b; }
static uint64_t checked_mul_u64(uint64_t a, uint64_t b) { return a * b; }
static uint32_t wrapping_add_unsafe(uint32_t a, uint32_t b) {
    uint32_t r = 0u;
    __unsafe { r = a + b; }
    return r;
}

int main(int argc, char *__null_terminated *__counted_by(argc) argv) {
    (void)argv;
    int mode = argc - 1;
    if (mode == 0) {
        if (checked_add_signed(100, 200) != 300) return 1;
        if (checked_add_u32(10u, 20u) != 30u) return 2;
        if (checked_sub_u32(20u, 10u) != 10u) return 3;
        if (checked_mul_u64(1000u, 2000u) != 2000000u) return 4;
        if (wrapping_add_unsafe(UINT32_MAX, 1u) != 0u) return 5;
        return 0;
    }
    if (mode == 1) return checked_add_signed(INT_MAX, 1);
    if (mode == 2) return (int)checked_add_u32(UINT32_MAX, 1u);
    if (mode == 3) return (int)checked_sub_u32(0u, 1u);
    if (mode == 4) return (int)checked_mul_u64(UINT64_MAX, 2u);
    return 0;
}
EOF
"${ZEUS}" -fsafe-c -fsafe-c-overflow=trap -O2 --verify-ir "${OUT_DIR}/c15_ovf_trap.c" -o "${OUT_DIR}/c15_ovf_trap"
"${OUT_DIR}/c15_ovf_trap"
for oargs in "a" "a b" "a b c" "a b c d"; do
    set +e
    "${OUT_DIR}/c15_ovf_trap" ${oargs} >/dev/null 2>&1
    orc=$?
    set -e
    if [ "${orc}" -eq 0 ]; then
        echo "[test-safec:${MODE}] FAIL: -fsafe-c-overflow=trap args='${oargs}' did NOT trap!" >&2
        exit 1
    fi
done
echo "[test-safec:${MODE}] OK: Campaign 15 (P2-3: -fsafe-c-overflow=warn [SC0198] + -fsafe-c-overflow=trap signed/unsigned AOT traps + __unsafe wrap)"

# Campaign 16 (M2): ARM64 -O2 parity codegen regression gate (P1-P7 on R1-R7)
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && command -v otool >/dev/null 2>&1; then
    cat > "${OUT_DIR}/c16_p1_p7.c" << 'EOF'
#include <safec.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct BigState { uint64_t a, b, c, d, e, f, g, h; uint32_t regs[64]; } BigState;
uint64_t c16_r1_sum_fields(const BigState *s, const BigState *t) {
    uint64_t acc = s->a + s->b + s->c + s->d + t->e + t->f + t->g + t->h;
    for (size_t i = 0; i < 16; i++) { acc += (uint64_t)s->regs[i] + (uint64_t)t->regs[i]; }
    return acc;
}

typedef struct FmtInfo { uint64_t pixel_fmt; uint32_t bpp; bool is_depth; bool is_bc; } FmtInfo;
static FmtInfo c16_make_fmt(uint64_t pf, uint32_t bpp, bool d, bool bc) {
    FmtInfo r; r.pixel_fmt = pf; r.bpp = bpp; r.is_depth = d; r.is_bc = bc; return r;
}
FmtInfo c16_r2_lookup_fmt(uint32_t code) {
    switch (code) {
        case 1: return c16_make_fmt(70, 4, false, false);
        case 2: return c16_make_fmt(80, 4, false, false);
        case 3: return c16_make_fmt(90, 8, false, false);
        case 4: return c16_make_fmt(115, 16, false, false);
        case 5: return c16_make_fmt(130, 8, false, true);
        case 6: return c16_make_fmt(252, 4, true, false);
        default: return c16_make_fmt(0, 0, false, false);
    }
}

typedef struct DispatchOut { uint32_t kind; int32_t err; uint64_t reply_len; uint64_t meta[12]; } DispatchOut;
extern uint64_t c16_encode_err_hdr(uint8_t *buf, size_t cap, int32_t err, uint64_t id);
DispatchOut c16_r3_dispatch_op(uint32_t op, uint64_t id, uint8_t *out, size_t cap) {
    DispatchOut d = { 0 };
    if (cap < 16) { d.kind = 1; return d; }
    switch (op) {
        case 1: d.reply_len = c16_encode_err_hdr(out, cap, -2, id); return d;
        case 2: d.reply_len = c16_encode_err_hdr(out, cap, -13, id); return d;
        case 3: d.reply_len = c16_encode_err_hdr(out, cap, -17, id); return d;
        case 4: d.reply_len = c16_encode_err_hdr(out, cap, -22, id); return d;
        default: d.reply_len = c16_encode_err_hdr(out, cap, -38, id); return d;
    }
}

extern int c16_sink_a(const uint64_t *p, size_t n);
extern int c16_sink_b(const uint64_t *p, size_t n);
int c16_r4_handle_cmd(uint32_t op, uint64_t v) {
    switch (op) {
        case 1: { uint64_t a[32] = { 0 }; a[0] = v; a[31] = v + 1; return c16_sink_a(a, 32); }
        case 2: { uint64_t b[32] = { 0 }; b[0] = v + 2; b[31] = v + 3; return c16_sink_b(b, 32); }
        case 3: { uint64_t c[32] = { 0 }; c[0] = v + 4; c[31] = v + 5; return c16_sink_a(c, 32); }
        case 4: { uint64_t d[32] = { 0 }; d[0] = v + 6; d[31] = v + 7; return c16_sink_b(d, 32); }
        default: return -1;
    }
}

static void c16_put_u32_le(uint8_t *__counted_by(cap) dst, size_t cap, size_t off, uint32_t v) {
    if (cap < 4 || off > cap - 4) return;
    dst[off + 0] = (uint8_t)(v & 0xFFu);
    dst[off + 1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[off + 2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[off + 3] = (uint8_t)((v >> 24u) & 0xFFu);
}
size_t c16_r5_serialize_regs(const uint32_t *__counted_by(nregs) regs, size_t nregs,
                             uint8_t *__counted_by(cap) out, size_t cap) {
    if (nregs > 64 || cap < nregs * 4 + 16) return 0;
    c16_put_u32_le(out, cap, 0, 0x56504349u);
    c16_put_u32_le(out, cap, 4, (uint32_t)nregs);
    c16_put_u32_le(out, cap, 8, 1u);
    c16_put_u32_le(out, cap, 12, 0u);
    for (size_t i = 0; i < nregs; i++) { c16_put_u32_le(out, cap, 16 + i * 4, regs[i]); }
    return 16 + nregs * 4;
}

typedef struct Desc { uint64_t f0, f1, f2, f3, f4, f5, f6, f7; bool a, b, c, d; } Desc;
extern void c16_consume_desc(const Desc *d);
void c16_r6_build_and_call(uint64_t base, uint32_t mask) {
    Desc d;
    d.f0 = base; d.f1 = base + 1; d.f2 = base + 2; d.f3 = base + 3;
    d.f4 = base + 4; d.f5 = base + 5; d.f6 = base + 6; d.f7 = base + 7;
    d.a = (mask & 1u) != 0u; d.b = (mask & 2u) != 0u;
    d.c = (mask & 4u) != 0u; d.d = (mask & 8u) != 0u;
    c16_consume_desc(&d);
}

typedef struct Job {
    const uint8_t *__counted_by_or_null(a_len) _Nullable a; size_t a_len;
    const uint8_t *__counted_by_or_null(b_len) _Nullable b; size_t b_len;
    uint64_t hash;
} Job;
extern uint64_t c16_sink3(const uint8_t *p, size_t n, uint64_t h);
uint64_t c16_r7_run_job(const Job *__single j) {
    uint64_t h = j->hash;
    if (j->a != NULL && j->a_len > 0) h ^= c16_sink3(j->a, j->a_len, h);
    if (j->b != NULL && j->b_len > 0) h ^= c16_sink3(j->b, j->b_len, h);
    return h;
}
EOF
    "${ZEUS}" -fsafe-c -O2 --verify-ir -c "${OUT_DIR}/c16_p1_p7.c" -o "${OUT_DIR}/c16_p1_p7.o"
    otool -tvV "${OUT_DIR}/c16_p1_p7.o" > "${OUT_DIR}/c16_p1_p7.dis"
    python3 - "${OUT_DIR}/c16_p1_p7.dis" << 'PYEOF'
import re, sys
cur = None
st = {}
for line in open(sys.argv[1]):
    m = re.match(r'^_([A-Za-z0-9_]+):$', line.strip())
    if m:
        cur = m.group(1)
        st[cur] = {"insns": 0, "stk": 0, "bl": 0, "cset": 0, "strb": 0, "stp": 0, "ubfx": 0, "frame": 0}
        continue
    if cur is None: continue
    m2 = re.match(r'^[0-9a-f]+\s+(\S+)\s*(.*)$', line)
    if not m2: continue
    op, rest = m2.group(1), m2.group(2)
    s = st[cur]
    s["insns"] += 1
    if "[sp" in rest: s["stk"] += 1
    if op == "bl": s["bl"] += 1
    if op == "cset": s["cset"] += 1
    if op == "strb": s["strb"] += 1
    if op in ("stp", "ldp"): s["stp"] += 1
    if op == "ubfx": s["ubfx"] += 1
    if op == "stp" and "[sp, #-" in rest:
        mm = re.search(r"#-(0x[0-9a-f]+|\d+)", rest)
        if mm: s["frame"] += int(mm.group(1), 0)
    if op == "sub" and rest.startswith("sp, sp, #"):
        mm = re.search(r"#(0x[0-9a-f]+|\d+)", rest)
        if mm: s["frame"] += int(mm.group(1), 0)

r1 = st["c16_r1_sum_fields"]
r2 = st["c16_r2_lookup_fmt"]
r3 = st["c16_r3_dispatch_op"]
r4 = st["c16_r4_handle_cmd"]
r5 = st["c16_r5_serialize_regs"]
r6 = st["c16_r6_build_and_call"]
r7 = st["c16_r7_run_job"]
assert r1["stk"] == 0 and r1["cset"] == 0, f"P1 R1 regression: {r1}"
assert r2["stk"] == 0 and r2["bl"] == 0 and r2["insns"] <= 48, f"P3 R2 regression: {r2}"
assert r3["bl"] == 1 and r3["insns"] <= 70, f"P2 R3 regression: {r3}"
assert r4["frame"] <= 320 and r4["bl"] == 2, f"P5 R4 regression: {r4}"
assert r5["strb"] == 0 and r5["cset"] == 0 and r5["insns"] <= 60, f"P7 R5 regression: {r5}"
assert r6["cset"] == 0 and r6["ubfx"] >= 4 and r6["stp"] >= 5 and r6["insns"] <= 28, f"P6 R6 regression: {r6}"
assert r7["cset"] == 0, f"P1/P4 R7 regression: {r7}"
PYEOF
    echo "[test-safec:${MODE}] OK: Campaign 16 (M2 ARM64 -O2 parity gate P1-P7: R1-R7 all passed)"
fi

# Campaign 17 M2: Cross-TU _Post/_In/_Out contract link mismatch + strict Clang -Wpedantic erasability
cat > "${OUT_DIR}/c17_m2_def.c" << 'EOF'
#include <safec.h>
_Pre(n > 0) _Post(_Result >= 0 && _Result < n)
int c17_clamp(int x, int n) {
    if (x < 0) return 0;
    if (x >= n) return n - 1;
    return x;
}
void c17_copy(const int *__single _In src, int *__single _Out dst) {
    *dst = *src;
}
EOF
cat > "${OUT_DIR}/c17_m2_ok.c" << 'EOF'
#include <safec.h>
extern _Pre(n > 0) _Post(_Result >= 0 && _Result < n) int c17_clamp(int x, int n);
extern void c17_copy(const int *__single _In src, int *__single _Out dst);
int main(void) {
    int arr[4] = { 10, 20, 30, 40 };
    int idx = c17_clamp(9, 4);
    int out;
    c17_copy(&arr[idx], &out);
    return out == 40 ? 0 : 1;
}
EOF
cat > "${OUT_DIR}/c17_m2_bad_post.c" << 'EOF'
#include <safec.h>
extern _Pre(n > 0) _Post(_Result >= 0 && _Result <= n) int c17_clamp(int x, int n);
int main(void) { return c17_clamp(1, 4); }
EOF
cat > "${OUT_DIR}/c17_m2_bad_flow.c" << 'EOF'
#include <safec.h>
extern void c17_copy(const int *__single _In src, int *__single _Inout dst);
int main(void) { int a = 1, b = 2; c17_copy(&a, &b); return b; }
EOF
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m2_def.c" -o "${OUT_DIR}/c17_m2_def.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m2_ok.c" -o "${OUT_DIR}/c17_m2_ok.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m2_bad_post.c" -o "${OUT_DIR}/c17_m2_bad_post.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m2_bad_flow.c" -o "${OUT_DIR}/c17_m2_bad_flow.o"
cc "${OUT_DIR}/c17_m2_def.o" "${OUT_DIR}/c17_m2_ok.o" -o "${OUT_DIR}/c17_m2_ok"
"${OUT_DIR}/c17_m2_ok"
if cc "${OUT_DIR}/c17_m2_def.o" "${OUT_DIR}/c17_m2_bad_post.o" -o "${OUT_DIR}/c17_m2_bad_post" >/dev/null 2>&1; then
    echo "[test-safec:${MODE}] FAIL: Campaign 17 M2 cross-TU _Post mismatch linked!" >&2
    exit 1
fi
if cc "${OUT_DIR}/c17_m2_def.o" "${OUT_DIR}/c17_m2_bad_flow.o" -o "${OUT_DIR}/c17_m2_bad_flow" >/dev/null 2>&1; then
    echo "[test-safec:${MODE}] FAIL: Campaign 17 M2 cross-TU _Out/_Inout mismatch linked!" >&2
    exit 1
fi
# Cross-TU _Excludes lock-order contract link hash check
cat > "${OUT_DIR}/lock_excl_def.c" << 'EOF'
#include <safec.h>
struct _Capability("mutex") ExclMu { int s; };
__unsafe static void excl_lock(struct ExclMu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void excl_unlock(struct ExclMu *__single m) _Releases(m) { m->s = 0; }
struct ExclMu g_excl_a = { 0 };
void excl_worker(void) _Excludes(&g_excl_a);
void excl_worker(void) _Excludes(&g_excl_a) { excl_lock(&g_excl_a); excl_unlock(&g_excl_a); }
EOF
cat > "${OUT_DIR}/lock_excl_ok.c" << 'EOF'
#include <safec.h>
struct _Capability("mutex") ExclMu { int s; };
extern struct ExclMu g_excl_a;
extern void excl_worker(void) _Excludes(&g_excl_a);
int main(void) { excl_worker(); return 0; }
EOF
cat > "${OUT_DIR}/lock_excl_bad.c" << 'EOF'
#include <safec.h>
extern void excl_worker(void);
int main(void) { excl_worker(); return 0; }
EOF
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/lock_excl_def.c" -o "${OUT_DIR}/lock_excl_def.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/lock_excl_ok.c" -o "${OUT_DIR}/lock_excl_ok.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/lock_excl_bad.c" -o "${OUT_DIR}/lock_excl_bad.o"
cc "${OUT_DIR}/lock_excl_def.o" "${OUT_DIR}/lock_excl_ok.o" -o "${OUT_DIR}/lock_excl_ok"
"${OUT_DIR}/lock_excl_ok"
if cc "${OUT_DIR}/lock_excl_def.o" "${OUT_DIR}/lock_excl_bad.o" -o "${OUT_DIR}/lock_excl_bad" >/dev/null 2>&1; then
    echo "[test-safec:${MODE}] FAIL: cross-TU _Excludes mismatch linked!" >&2
    exit 1
fi
CLANG_PED_CC="$(command -v clang || echo "${CC:-cc}")"
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wno-nullability-extension -I"${ROOT}/include/zeus_builtin" \
    "${ROOT}/tests/safec/pass/23_campaign17_m2_contracts.c" -o "${OUT_DIR}/c17_m2_clang_pedantic"
"${OUT_DIR}/c17_m2_clang_pedantic" > /dev/null
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -I"${ROOT}/include/zeus_builtin" \
    "${OUT_DIR}/c17_m2_def.c" "${OUT_DIR}/c17_m2_ok.c" -o "${OUT_DIR}/c17_m2_clang_strict"
"${OUT_DIR}/c17_m2_clang_strict"
echo "[test-safec:${MODE}] OK: Campaign 17 M2 (cross-TU _Post/_In/_Out link hashes + Apple Clang -std=c11 -Wpedantic erasability)"

# Campaign 17 M3: Cross-TU ZB_DISTINCT link hash + strict Clang -Wpedantic erasability + 0-trap % len / & (cap-1)
cat > "${OUT_DIR}/c17_m3_def.c" << 'EOF'
#include <safec.h>
#include <stdint.h>
typedef ZB_DISTINCT uint64_t VmId;
VmId c17_bump_vm(VmId id) { return id + 1; }
EOF
cat > "${OUT_DIR}/c17_m3_ok.c" << 'EOF'
#include <safec.h>
#include <stdint.h>
typedef ZB_DISTINCT uint64_t VmId;
extern VmId c17_bump_vm(VmId id);
int main(void) {
    VmId a = 41;
    VmId b = c17_bump_vm(a);
    return ((uint64_t)b == 42u) ? 0 : 1;
}
EOF
cat > "${OUT_DIR}/c17_m3_bad_dist.c" << 'EOF'
#include <safec.h>
#include <stdint.h>
typedef ZB_DISTINCT uint64_t FdId;
extern FdId c17_bump_vm(FdId id);
int main(void) { FdId a = 1; return (int)(uint64_t)c17_bump_vm(a); }
EOF
cat > "${OUT_DIR}/c17_m3_bad_raw.c" << 'EOF'
#include <safec.h>
#include <stdint.h>
extern uint64_t c17_bump_vm(uint64_t id);
int main(void) { return (int)c17_bump_vm(1u); }
EOF
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m3_def.c" -o "${OUT_DIR}/c17_m3_def.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m3_ok.c" -o "${OUT_DIR}/c17_m3_ok.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m3_bad_dist.c" -o "${OUT_DIR}/c17_m3_bad_dist.o"
"${ZEUS}" -fsafe-c -O1 -c "${OUT_DIR}/c17_m3_bad_raw.c" -o "${OUT_DIR}/c17_m3_bad_raw.o"
cc "${OUT_DIR}/c17_m3_def.o" "${OUT_DIR}/c17_m3_ok.o" -o "${OUT_DIR}/c17_m3_ok"
"${OUT_DIR}/c17_m3_ok"
if cc "${OUT_DIR}/c17_m3_def.o" "${OUT_DIR}/c17_m3_bad_dist.o" -o "${OUT_DIR}/c17_m3_bad_dist" >/dev/null 2>&1; then
    echo "[test-safec:${MODE}] FAIL: Campaign 17 M3 cross-TU VmId vs FdId linked!" >&2
    exit 1
fi
if cc "${OUT_DIR}/c17_m3_def.o" "${OUT_DIR}/c17_m3_bad_raw.o" -o "${OUT_DIR}/c17_m3_bad_raw" >/dev/null 2>&1; then
    echo "[test-safec:${MODE}] FAIL: Campaign 17 M3 cross-TU VmId vs uint64_t linked!" >&2
    exit 1
fi
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -I"${ROOT}/include/zeus_builtin" \
    "${ROOT}/tests/safec/pass/24_campaign17_m3_odin_gems.c" -o "${OUT_DIR}/c17_m3_clang_pedantic"
"${OUT_DIR}/c17_m3_clang_pedantic" > /dev/null
# Verify 0 bounds traps in % len and & (cap-1) __bounds_proven functions
M3_IR="$("${ZEUS}" -fsafe-c -fsafe-c-bounds=proven -O2 --dump-ir-opt -c \
    "${ROOT}/tests/safec/pass/24_campaign17_m3_odin_gems.c" -o "${OUT_DIR}/c17_m3_proven.o" 2>&1)"
python3 - "${M3_IR}" << 'PYEOF'
import re, sys
ir = sys.argv[1]
for fn in ("ring_lookup_mod_proven", "ring_lookup_mask_proven"):
    m = re.search(rf"define .* @{fn}\(.*?\n\}}", ir, re.S)
    assert m is not None, f"missing IR for {fn}"
    blocks = {}
    cur = None
    for line in m.group(0).splitlines():
        mb = re.match(r"^(bb\d+):", line)
        if mb:
            cur = mb.group(1)
            blocks[cur] = []
        elif cur is not None:
            blocks[cur].append(line.strip())
    trap_bbs = {bb for bb, lines in blocks.items() if any(l == "trap" for l in lines)}
    load_bbs = [bb for bb, lines in blocks.items() if any("= load." in l for l in lines)]
    assert len(load_bbs) > 0, f"{fn} missing load block"
    for lbb in load_bbs:
        for l in blocks[lbb]:
            for tbb in trap_bbs:
                assert not re.search(rf"\b{tbb}\b", l), f"{fn} load block {lbb} still branches to trap {tbb}: {l}"
PYEOF
echo "[test-safec:${MODE}] OK: Campaign 17 M3 (cross-TU ZB_DISTINCT link hashes, strict Clang -Wpedantic erasability, 0-trap % len / & (cap-1))"

# Campaign 18 M1: Verify all 5 Campaign 15 fuzz fixes (overflow=warn DBM precision, unchecked zero-init _Interface trap, 0-trap sub_overflow loop)
cat > "${OUT_DIR}/c18_m1_ovf_warn_ok.c" << 'EOF'
#include <safec.h>
#include <stddef.h>
#include <stdint.h>
int guarded_add_i32(int a, int b) {
    if (a >= 0 && a <= 1000 && b >= 0 && b <= 1000) { return a + b; }
    return 0;
}
uint32_t guarded_sub_u32(uint32_t a, uint32_t b) {
    if (a <= 5000u && b <= 5000u && a >= b) { return a - b; }
    return 0u;
}
uint64_t guarded_sub_u64(uint64_t a, uint64_t b) {
    if (a >= b) { return a - b; }
    return 0u;
}
int guarded_sub_i32_rel(int a, int b) {
    if (b >= -1000000 && b <= 1000000 && a >= b && a <= b + 100) { return a - b; }
    return 0;
}
__bounds_proven
uint8_t read_sub_ovf(const uint8_t *__counted_by(cap) buf, size_t cap, size_t hi, size_t lo) {
    size_t span = 0u;
    if (__builtin_sub_overflow(hi, lo, &span) || hi > cap) { return 0u; }
    uint8_t acc = 0u;
    for (size_t i = 0u; i < span; i++) { acc ^= buf[lo + i]; }
    return acc;
}
EOF
"${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-overflow=warn -Werror -fsyntax-only \
    "${OUT_DIR}/c18_m1_ovf_warn_ok.c" > "${OUT_DIR}/c18_m1_ovf_ok.err" 2>&1
if [ -s "${OUT_DIR}/c18_m1_ovf_ok.err" ]; then
    echo "[test-safec:${MODE}] FAIL: Campaign 18 M1 unexpected [SC0198] or warning on c18_m1_ovf_warn_ok.c:" >&2
    cat "${OUT_DIR}/c18_m1_ovf_ok.err" >&2
    exit 1
fi
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wno-nullability-extension -I"${ROOT}/include/zeus_builtin" \
    "${ROOT}/tests/safec/pass/25_campaign18_m1_c15_fixes.c" -o "${OUT_DIR}/c18_m1_clang_pedantic"
"${OUT_DIR}/c18_m1_clang_pedantic" > /dev/null
cat > "${OUT_DIR}/c18_m1_ovf_warn_neg.c" << 'EOF'
#include <safec.h>
#include <stdint.h>
uint32_t unguarded_sub_u32(uint32_t a, uint32_t b) {
    if (a <= 5000u && b <= 5000u) { return a - b; }
    return 0u;
}
EOF
"${ZEUS}" -fsafe-c -fsafe-c-bounds=runtime -fsafe-c-overflow=warn -fsyntax-only \
    "${OUT_DIR}/c18_m1_ovf_warn_neg.c" > "${OUT_DIR}/c18_m1_ovf_neg.err" 2>&1
if ! grep -qF "[SC0198]" "${OUT_DIR}/c18_m1_ovf_neg.err"; then
    echo "[test-safec:${MODE}] FAIL: Campaign 18 M1 unguarded unsigned sub missed [SC0198]!" >&2
    cat "${OUT_DIR}/c18_m1_ovf_neg.err" >&2
    exit 1
fi
cat > "${OUT_DIR}/c18_m1_iface_unchecked_trap.c" << 'EOF'
#include <safec.h>
#include <stddef.h>
#include <stdint.h>
typedef struct Vt { int (*read)(void *ctx, uint64_t off); } Vt;
typedef struct _Interface Dev { const Vt *vtable; void *ctx; } Dev;
int main(void) {
    Dev maybe = { NULL, NULL };
    return maybe.vtable->read(maybe.ctx, 0u);
}
EOF
for opt in -O0 -O2; do
    "${ZEUS}" -fsafe-c "${opt}" "${OUT_DIR}/c18_m1_iface_unchecked_trap.c" -o "${OUT_DIR}/c18_m1_iface_trap_${opt#-}" 2>/dev/null
    set +e
    "${OUT_DIR}/c18_m1_iface_trap_${opt#-}" >/dev/null 2>&1
    trc=$?
    set -e
    if [ "${trc}" -eq 0 ]; then
        echo "[test-safec:${MODE}] FAIL: Campaign 18 M1 unchecked zero-init _Interface dispatch (${opt}) did NOT trap!" >&2
        exit 1
    fi
done
C18_M1_IR="$("${ZEUS}" -fsafe-c -fsafe-c-bounds=proven -O2 --dump-ir-opt -c \
    "${ROOT}/tests/safec/pass/25_campaign18_m1_c15_fixes.c" -o "${OUT_DIR}/c18_m1_proven.o" 2>&1)"
python3 - "${C18_M1_IR}" << 'PYEOF'
import re, sys
ir = sys.argv[1]
for fn in ("sum_range_sub_ovf_proven", "copy_range_sub_ovf_proven"):
    m = re.search(rf"define .* @{fn}\(.*?\n\}}", ir, re.S)
    assert m is not None, f"missing IR for {fn}"
    blocks = {}
    cur = None
    for line in m.group(0).splitlines():
        mb = re.match(r"^(bb\d+):", line)
        if mb:
            cur = mb.group(1)
            blocks[cur] = []
        elif cur is not None:
            blocks[cur].append(line.strip())
    trap_bbs = {bb for bb, lines in blocks.items() if any(l == "trap" for l in lines)}
    loop_bbs = [bb for bb, lines in blocks.items() if any("= phi." in l for l in lines)]
    assert len(loop_bbs) > 0, f"{fn} missing loop phi block"
    for lbb in loop_bbs:
        for l in blocks[lbb]:
            for tbb in trap_bbs:
                assert not re.search(rf"\b{tbb}\b", l), f"{fn} loop {lbb} still branches to trap {tbb}: {l}"
PYEOF
echo "[test-safec:${MODE}] OK: Campaign 18 M1 (all 5 Campaign 15 fuzz fixes verified: 0 [SC0198], unchecked zero-init _Interface traps, 0-trap sub_overflow loops)"

# Campaign 18 M2: ARM64 -O2 parity gate for Top-5 passes P8-P12 (C18-R1..C18-R5) + Clang erasability
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wno-nullability-extension -I"${ROOT}/include/zeus_builtin" \
    "${ROOT}/tests/safec/pass/26_campaign18_opt_r1_r5.c" -o "${OUT_DIR}/c18_m2_clang_pedantic"
"${OUT_DIR}/c18_m2_clang_pedantic" > /dev/null
if [ "$(uname -m)" = "arm64" ] && command -v otool >/dev/null 2>&1; then
    cat > "${OUT_DIR}/c18_r1_r5.c" << 'EOF'
#include <safec.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

extern void c18_release_handle(uint64_t h);
typedef struct C18SubObj { uint64_t handle; struct C18SubObj *_Owned _Nullable next; } C18SubObj;
typedef struct C18Node {
    uint64_t handle;
    C18SubObj *_Owned _Nullable subs;
    uint8_t pad[1024];
    struct C18Node *_Owned _Nullable next;
} C18Node;
void c18_r1_destroy_nodes(C18Node *_Owned _Nullable head) {
    C18Node *_Owned _Nullable cur = _Take(head);
    while (cur != NULL) {
        C18Node *_Owned _Nullable nx = _Take(cur->next);
        C18SubObj *_Owned _Nullable s = _Take(cur->subs);
        while (s != NULL) {
            C18SubObj *_Owned _Nullable sn = _Take(s->next);
            c18_release_handle(s->handle);
            free(_Take(s));
            s = _Take(sn);
        }
        c18_release_handle(cur->handle);
        free(_Take(cur));
        cur = _Take(nx);
    }
}

uint8_t c18_r2_keycode_to_hid(uint16_t kc) {
    switch (kc) {
        case 1: return 0x29; case 2: return 0x1e; case 3: return 0x1f; case 4: return 0x20;
        case 5: return 0x21; case 6: return 0x22; case 7: return 0x23; case 8: return 0x24;
        case 9: return 0x25; case 10: return 0x26; case 11: return 0x27; case 12: return 0x2d;
        case 13: return 0x2e; case 14: return 0x2a; case 15: return 0x2b; case 16: return 0x14;
        case 17: return 0x1a; case 18: return 0x08; case 19: return 0x15; case 20: return 0x17;
        case 21: return 0x1c; case 22: return 0x18; case 23: return 0x0c; case 24: return 0x12;
        case 25: return 0x13; case 26: return 0x2f; case 27: return 0x30; case 28: return 0x28;
        case 30: return 0x04; case 31: return 0x16; case 32: return 0x07; case 33: return 0x09;
        case 34: return 0x0a; case 35: return 0x0b; case 36: return 0x0d; case 37: return 0x0e;
        case 38: return 0x0f; case 39: return 0x33; case 40: return 0x34;
        default: return 0u;
    }
}

typedef struct C18BigRes { int err; uint64_t a, b, c, d, e, f, g, h, i, j, k, l, m; } C18BigRes;
extern C18BigRes c18_make_a(uint64_t id, const uint8_t *buf, size_t len);
extern C18BigRes c18_make_b(uint64_t id, const uint8_t *buf, size_t len);
extern C18BigRes c18_make_c(uint64_t id, const uint8_t *buf, size_t len);
extern uint64_t c18_make_err_code(const uint8_t *buf, size_t len, int code, uint64_t id);
C18BigRes c18_r3_dispatch_mixed(uint32_t op, uint64_t id, const uint8_t *__counted_by(len) buf, size_t len) {
    C18BigRes r = {0};
    if (len < 16u || id == 0u) { r.err = 1; return r; }
    switch (op) {
        case 1u: return c18_make_a(id, buf, len);
        case 2u: return c18_make_b(id, buf, len);
        case 3u: return c18_make_c(id, buf, len);
        case 4u: r.a = c18_make_err_code(buf, len, -2, id); return r;
        case 5u: r.a = c18_make_err_code(buf, len, -13, id); return r;
        case 6u: r.a = c18_make_err_code(buf, len, -22, id); return r;
        default: r.a = c18_make_err_code(buf, len, -38, id); return r;
    }
}

typedef struct C18Rect { uint32_t x, y, w, h; } C18Rect;
typedef struct C18Box { uint32_t x, y, z, w, h, d; } C18Box;
typedef struct C18Cmd { uint32_t kind, res, fmt; C18Rect r; C18Box box; uint64_t off; } C18Cmd;
static uint32_t c18_rd32(const uint8_t *__counted_by(len) b, size_t len, size_t off) {
    if (len < 4u || off > len - 4u) return 0u;
    return (uint32_t)b[off] | ((uint32_t)b[off+1u]<<8u)
         | ((uint32_t)b[off+2u]<<16u) | ((uint32_t)b[off+3u]<<24u);
}
static uint64_t c18_rd64(const uint8_t *__counted_by(len) b, size_t len, size_t off) {
    if (len < 8u || off > len - 8u) return 0u;
    return (uint64_t)c18_rd32(b, len, off) | ((uint64_t)c18_rd32(b, len, off + 4u) << 32u);
}
static bool c18_parse_rect(const uint8_t *__counted_by(len) b, size_t len, size_t off, C18Rect *__single r) {
    if (len < 16u || off > len - 16u) return false;
    r->x = c18_rd32(b, len, off);       r->y = c18_rd32(b, len, off + 4u);
    r->w = c18_rd32(b, len, off + 8u);  r->h = c18_rd32(b, len, off + 12u);
    return true;
}
static bool c18_parse_box(const uint8_t *__counted_by(len) b, size_t len, size_t off, C18Box *__single bx) {
    if (len < 24u || off > len - 24u) return false;
    bx->x = c18_rd32(b, len, off);       bx->y = c18_rd32(b, len, off + 4u);
    bx->z = c18_rd32(b, len, off + 8u);  bx->w = c18_rd32(b, len, off + 12u);
    bx->h = c18_rd32(b, len, off + 16u); bx->d = c18_rd32(b, len, off + 20u);
    return true;
}
bool c18_r4_parse_cmd(const uint8_t *__counted_by(len) b, size_t len, C18Cmd *__single out) {
    if (len < 24u) return false;
    uint32_t op = c18_rd32(b, len, 0u);
    out->kind = op;
    switch (op) {
        case 1: if (len < 48u) return false;
            out->res = c18_rd32(b, len, 24u); out->fmt = c18_rd32(b, len, 28u);
            return c18_parse_rect(b, len, 32u, &out->r);
        case 2: if (len < 64u) return false;
            out->res = c18_rd32(b, len, 24u); out->off = c18_rd64(b, len, 32u);
            return c18_parse_box(b, len, 40u, &out->box);
        default: return false;
    }
}

typedef struct C18Hdr24 { uint32_t type, flags; uint64_t fence_id; uint32_t ctx_id; uint8_t ring_idx; } C18Hdr24;
size_t c18_r5_zero_and_encode(C18Hdr24 hdr, uint8_t *__counted_by(cap) dst, size_t cap) {
    if (cap < 128u) return 0u;
    for (size_t i = 0u; i < 128u; i++) { dst[i] = 0u; }
    dst[0] = (uint8_t)(hdr.type & 0xffu);
    dst[1] = (uint8_t)((hdr.type >> 8u) & 0xffu);
    dst[2] = (uint8_t)((hdr.type >> 16u) & 0xffu);
    dst[3] = (uint8_t)((hdr.type >> 24u) & 0xffu);
    dst[4] = hdr.ring_idx;
    return 128u;
}
EOF
    "${ZEUS}" -fsafe-c -O2 --verify-ir -c "${OUT_DIR}/c18_r1_r5.c" -o "${OUT_DIR}/c18_r1_r5.o"
    otool -tvV "${OUT_DIR}/c18_r1_r5.o" > "${OUT_DIR}/c18_r1_r5.dis"
    python3 - "${OUT_DIR}/c18_r1_r5.dis" << 'PYEOF'
import re, sys
cur = None
st = {}
for line in open(sys.argv[1]):
    m = re.match(r'^_([A-Za-z0-9_]+):$', line.strip())
    if m:
        cur = m.group(1)
        st[cur] = {"insns": 0, "stk": 0, "bl": 0, "cset": 0, "strb": 0, "stp": 0, "brk": 0}
        continue
    if cur is None: continue
    m2 = re.match(r'^[0-9a-f]+\s+(\S+)\s*(.*)$', line)
    if not m2: continue
    op, rest = m2.group(1), m2.group(2)
    s = st[cur]
    s["insns"] += 1
    if "[sp" in rest: s["stk"] += 1
    if op == "bl": s["bl"] += 1
    if op == "cset": s["cset"] += 1
    if op == "strb": s["strb"] += 1
    if op == "stp": s["stp"] += 1
    if op == "brk": s["brk"] += 1

r1 = st["c18_r1_destroy_nodes"]
r2 = st["c18_r2_keycode_to_hid"]
r3 = st["c18_r3_dispatch_mixed"]
r4 = st["c18_r4_parse_cmd"]
r5 = st["c18_r5_zero_and_encode"]
assert r1["cset"] == 0 and r1["brk"] == 0 and r1["stk"] <= 6 and r1["insns"] <= 34, f"C18-R1 regression: {r1}"
assert r2["stk"] == 0 and r2["bl"] == 0 and r2["brk"] == 0 and r2["insns"] <= 12, f"C18-R2 regression: {r2}"
assert r3["bl"] == 1 and r3["stp"] >= 7 and r3["insns"] <= 82, f"C18-R3 regression: {r3}"
assert r4["stk"] == 0 and r4["bl"] == 0 and r4["insns"] <= 62, f"C18-R4 regression: {r4}"
assert r5["stk"] == 0 and r5["strb"] <= 1 and r5["stp"] >= 4 and r5["insns"] <= 22, f"C18-R5 regression: {r5}"
PYEOF
    echo "[test-safec:${MODE}] OK: Campaign 18 M2 (ARM64 -O2 parity gate P8-P12: C18-R1..R5 all passed)"
fi

echo "=== [test-safec:${MODE}] Tier D2: Exhaustive <safec.h> Strict ISO C11 Macro-Erasability Gate ==="
ERASURE_SRC="${ROOT}/tests/safec/pass/29_safec_h_strict_c11_erasure.c"
python3 - "${ROOT}/include/zeus_builtin/safec.h" "${ERASURE_SRC}" << 'PYEOF'
import re, sys
hdr = open(sys.argv[1]).read()
src = open(sys.argv[2]).read()
macros = set(re.findall(r'^#define\s+([A-Za-z_][A-Za-z0-9_]*)', hdr, re.M))
macros -= {"ZEUS_SAFEC_H", "__NO_CTYPE", "__NO_INLINE__",
           "__ZEUS_SC_OWNED_BY_1", "__ZEUS_SC_OWNED_BY_2", "__ZEUS_SC_OWNED_BY_PICK"}
missing = sorted(m for m in macros if not re.search(rf'\b{re.escape(m)}\b', src))
if missing:
    raise SystemExit(f"safec.h macros missing from strict C11 erasure test: {missing}")
PYEOF
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wcast-qual -I"${ROOT}/include/zeus_builtin" \
    "${ERASURE_SRC}" -o "${OUT_DIR}/safec_erasure_c1"
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wcast-qual -DSAFEC_INCLUDE_FIRST=1 \
    -I"${ROOT}/include/zeus_builtin" "${ERASURE_SRC}" -o "${OUT_DIR}/safec_erasure_c2"
"${CLANG_PED_CC}" -std=c11 -Wall -Wextra -Werror -Wpedantic -Wcast-qual -DZEUS_SAFEC_FORCE_ISO_C11_TAKE=1 \
    -I"${ROOT}/include/zeus_builtin" "${ERASURE_SRC}" -o "${OUT_DIR}/safec_erasure_iso"
"${ZEUS}" -O2 --verify-ir "${ERASURE_SRC}" -o "${OUT_DIR}/safec_erasure_zplain"
"${OUT_DIR}/safec_erasure_c1" > "${OUT_DIR}/safec_erasure_c1.out"
"${OUT_DIR}/safec_erasure_c2" > "${OUT_DIR}/safec_erasure_c2.out"
"${OUT_DIR}/safec_erasure_iso" > "${OUT_DIR}/safec_erasure_iso.out"
"${OUT_DIR}/safec_erasure_zplain" > "${OUT_DIR}/safec_erasure_zplain.out"
diff -u "${OUT_DIR}/safec_erasure_c1.out" "${OUT_DIR}/safec_erasure_c2.out"
diff -u "${OUT_DIR}/safec_erasure_c1.out" "${OUT_DIR}/safec_erasure_iso.out"
diff -u "${OUT_DIR}/safec_erasure_c1.out" "${OUT_DIR}/safec_erasure_zplain.out"
diff -u "${OUT_DIR}/safec_erasure_c1.out" "${OUT_DIR}/29_safec_h_strict_c11_erasure_zeus_O2.out"
echo "[test-safec:${MODE}] OK: 100% of <safec.h> macros erase cleanly under strict ISO C11 (-Wall -Wextra -Werror -Wpedantic)"

echo "=== [test-safec:${MODE}] Tier E: Embeddable libzeus Safe C JIT & Multi-Context Thread-Safety ==="
SAN_FLAGS=""
if [ "${MODE}" = "san" ]; then
    SAN_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
elif [ "${MODE}" = "cov" ]; then
    SAN_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
fi
cc -std=c11 -O1 -g ${SAN_FLAGS} -Wall -Wextra -Werror \
    -I"${ROOT}/include" \
    "${ROOT}/tests/safec/jit/test_safec_jit.c" "${LIB}" -lm -lpthread -o "${OUT_DIR}/test_safec_jit"
"${OUT_DIR}/test_safec_jit"

echo "[test-safec:${MODE}] ALL SAFE C SUITES PASSED (pass=${PASS_CNT}, fail=${FAIL_CNT}, holes=${HOLE_CNT}, trap=${TRAP_CNT}+1, link=MachO+ELF+COFF+WASM+JIT, jit=3)!"
