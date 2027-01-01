#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZEUS="${ZEUS:-${ROOT}/build/san/zeus}"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
OUT_DIR="${ROOT}/build/oracles"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi

echo "=== [test-oracles] Using ZEUS=${ZEUS} (ASan + UBSan) ==="
CHECKS=0

# Rich stress source exercising alignas(64), SIMD .rodata, structs, bitfields,
# enums, static locals, floats, inline helpers, and multiple functions for DWARF/Mach-O/ELF/COFF.
STRESS_SRC="${OUT_DIR}/oracle_stress.c"
cat > "${STRESS_SRC}" << 'EOF'
#include <stdalign.h>
#include <stdint.h>
extern int printf(const char *, ...);

typedef enum Color { COL_RED = 1, COL_GREEN = 2, COL_BLUE = 4 } Color;

typedef struct Node {
    uint32_t tag : 4;
    uint32_t flags : 12;
    int32_t val;
    double weight;
} Node;

alignas(64) static const int32_t k_weights[16] = {
    1, 2, 3, 4, 5, 6, 7, 8,
    9, 10, 11, 12, 13, 14, 15, 16
};

alignas(64) int32_t g_buf[16] = {
    16, 15, 14, 13, 12, 11, 10, 9,
    8, 7, 6, 5, 4, 3, 2, 1
};

static inline int32_t mix_elem(int32_t a, int32_t b) {
    return a * b + (a ^ b);
}

int32_t simd_dot_64(const int32_t *a, const int32_t *b, int n) {
    int32_t sum = 0;
    for (int i = 0; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
}

int32_t node_score(Node n, Color c) {
    static int32_t calls = 0;
    calls++;
    return (int32_t)n.tag + (int32_t)n.flags + n.val + (int32_t)n.weight + (int32_t)c + calls;
}

int main(void) {
    alignas(64) int32_t local_arr[16];
    for (int i = 0; i < 16; i++) {
        local_arr[i] = mix_elem(g_buf[i], k_weights[i]);
    }
    int32_t d = simd_dot_64(local_arr, k_weights, 16);
    Node nd = { .tag = 3u, .flags = 5u, .val = d, .weight = 2.5 };
    int32_t sc = node_score(nd, COL_BLUE);
    printf("oracle=%d,%d\n", d, sc);
    return 0;
}
EOF

# Helper: verify otool -lv invariants on any Mach-O (.o, executable, .dylib)
verify_macho_otool() {
    local path="$1"
    local is_obj="$2"
    local lv_out="${OUT_DIR}/otool_lv.txt"
    otool -lv "${path}" > "${lv_out}"
    python3 - "${path}" "${lv_out}" "${is_obj}" << 'PYEOF'
import os, re, sys

path, lv_path, is_obj = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
file_size = os.path.getsize(path)
text = open(lv_path, "r", encoding="utf-8", errors="replace").read()

lines = text.splitlines()
cur_seg = None
cur_sec = None
segs = []
secs = []

for line in lines:
    s = line.strip()
    if s.startswith("cmd LC_SEGMENT_64"):
        cur_seg = {"sections": []}
        cur_sec = None
        segs.append(cur_seg)
    elif s.startswith("Load command "):
        cur_seg = None
        cur_sec = None
    elif s == "Section":
        cur_sec = {}
        if cur_seg is not None:
            cur_seg["sections"].append(cur_sec)
        secs.append(cur_sec)
    elif cur_sec is not None:
        m = re.match(r"(\S+)\s+(.+)", s)
        if m:
            cur_sec[m.group(1)] = m.group(2).strip()
    elif cur_seg is not None:
        m = re.match(r"(\S+)\s+(.+)", s)
        if m:
            cur_seg[m.group(1)] = m.group(2).strip()

assert len(segs) > 0, f"{path}: no LC_SEGMENT_64 found!"

def parse_int(val):
    tok = val.split()[0]
    return int(tok, 16) if tok.startswith("0x") else int(tok, 10)

for seg in segs:
    name = seg.get("segname", "<unnamed>")
    vmaddr = parse_int(seg["vmaddr"])
    vmsize = parse_int(seg["vmsize"])
    fileoff = parse_int(seg["fileoff"])
    filesize = parse_int(seg["filesize"])
    if filesize > vmsize:
        raise AssertionError(f"{path}: segment {name} has filesize ({filesize}) > vmsize ({vmsize})!")
    if fileoff + filesize > file_size:
        raise AssertionError(f"{path}: segment {name} file range [{fileoff}, {fileoff+filesize}) exceeds file size {file_size}!")
    for sec in seg["sections"]:
        sname = sec.get("sectname", "?")
        sseg = sec.get("segname", "?")
        addr = parse_int(sec["addr"])
        size = parse_int(sec["size"])
        offset = parse_int(sec["offset"])
        align_m = re.search(r"2\^(\d+)", sec.get("align", "2^0"))
        align_pow = int(align_m.group(1)) if align_m else 0
        align = 1 << align_pow
        sec_type_str = sec.get("type", "")
        flags_str = sec.get("flags", "0x0")
        flags = parse_int(flags_str)
        sec_type = flags & 0xff
        is_zerofill = (
            sec_type in (0x1, 0xc, 0x12)
            or sec_type_str in ("S_ZEROFILL", "S_GB_ZEROFILL", "S_THREAD_LOCAL_ZEROFILL")
        )
        if not is_obj:
            if addr < vmaddr or addr + size > vmaddr + vmsize:
                raise AssertionError(f"{path}: section {sseg},{sname} [{hex(addr)}, {hex(addr+size)}) outside segment {name} [{hex(vmaddr)}, {hex(vmaddr+vmsize)})")
        if align > 1 and size > 0:
            if (addr % align) != 0:
                raise AssertionError(f"{path}: section {sseg},{sname} addr {hex(addr)} not aligned to {align} (2^{align_pow})")
            if not is_zerofill and offset > 0 and (offset % align) != 0:
                raise AssertionError(f"{path}: section {sseg},{sname} file offset {offset} not aligned to {align} (2^{align_pow})")
        if not is_zerofill and size > 0:
            if offset + size > file_size:
                raise AssertionError(f"{path}: section {sseg},{sname} [{offset}, {offset+size}) exceeds file size {file_size}")
            if offset < fileoff or offset + size > fileoff + filesize:
                raise AssertionError(f"{path}: section {sseg},{sname} file range [{offset}, {offset+size}) outside segment {name} [{fileoff}, {fileoff+filesize})")
PYEOF
}

verify_dwarf() {
    local path="$1"
    local out
    if ! out="$(dwarfdump --verify "${path}" 2>&1)"; then
        echo "[test-oracles] FAIL: dwarfdump --verify failed on ${path}:" >&2
        echo "${out}" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# 1. Mach-O Oracles (arm64-darwin & x86_64-darwin)
# ---------------------------------------------------------------------------
echo "=== [test-oracles] 1/4 Mach-O Oracles (dwarfdump --verify, otool -lv, codesign --verify) ==="

"${REF_CC}" -std=c11 -O2 "${STRESS_SRC}" -o "${OUT_DIR}/stress_ref"
STRESS_REF="$("${OUT_DIR}/stress_ref")"

for tgt in arm64-darwin x86_64-darwin; do
    for opt in -O0 -O1 -O2; do
        obj="${OUT_DIR}/stress_${tgt}_${opt#-}.o"
        exe="${OUT_DIR}/stress_${tgt}_${opt#-}"
        "${ZEUS}" --target="${tgt}" "${opt}" -g --verify-ir -c "${STRESS_SRC}" -o "${obj}"
        verify_macho_otool "${obj}" 1
        verify_dwarf "${obj}"

        "${ZEUS}" --target="${tgt}" "${opt}" -g --verify-ir "${STRESS_SRC}" -o "${exe}"
        verify_macho_otool "${exe}" 0
        verify_dwarf "${exe}"
        codesign --verify --strict "${exe}"

        if [ "${tgt}" = "arm64-darwin" ]; then
            got="$("${exe}")"
            [ "${got}" = "${STRESS_REF}" ] || { echo "[test-oracles] FAIL ${exe}: ${got} != ${STRESS_REF}" >&2; exit 1; }
        elif arch -x86_64 /usr/bin/true 2>/dev/null; then
            got="$(arch -x86_64 "${exe}")"
            [ "${got}" = "${STRESS_REF}" ] || { echo "[test-oracles] FAIL ${exe}: ${got} != ${STRESS_REF}" >&2; exit 1; }
        fi
        CHECKS=$((CHECKS + 1))
    done

    # Edge case: tiny __text + alignas(64) .rodata + alignas(64) .bss (no .data) at -O2 -g
    align_src="${OUT_DIR}/align64_edge.c"
    cat > "${align_src}" << 'EOF'
#include <stdalign.h>
#include <stdint.h>
alignas(64) static const uint32_t k_ro[4] = { 11u, 22u, 33u, 44u };
alignas(64) static uint32_t g_bss[4];
int main(void) {
    uint32_t s = 0u;
    for (int i = 0; i < 4; i++) { g_bss[i] = k_ro[i] + (uint32_t)i; s += g_bss[i]; }
    return s == 116u ? 0 : 1;
}
EOF
    "${ZEUS}" --target="${tgt}" -O2 -g -c "${align_src}" -o "${OUT_DIR}/align64_${tgt}.o"
    verify_macho_otool "${OUT_DIR}/align64_${tgt}.o" 1
    verify_dwarf "${OUT_DIR}/align64_${tgt}.o"
    "${ZEUS}" --target="${tgt}" -O2 -g "${align_src}" -o "${OUT_DIR}/align64_${tgt}"
    verify_macho_otool "${OUT_DIR}/align64_${tgt}" 0
    verify_dwarf "${OUT_DIR}/align64_${tgt}"
    codesign --verify --strict "${OUT_DIR}/align64_${tgt}"
    CHECKS=$((CHECKS + 1))

    # Also verify shared library (.dylib) structural layout + codesign
    dylib_src="${OUT_DIR}/lib_oracle.c"
    cat > "${dylib_src}" << 'EOF'
#include <stdalign.h>
alignas(64) const int g_tbl[8] = { 10, 20, 30, 40, 50, 60, 70, 80 };
int oracle_add(int a, int b) { return a + b + g_tbl[3]; }
EOF
    dylib="${OUT_DIR}/liboracle_${tgt}.dylib"
    "${ZEUS}" --target="${tgt}" -O2 -g -shared "${dylib_src}" -o "${dylib}"
    verify_macho_otool "${dylib}" 0
    codesign --verify --strict "${dylib}"
    CHECKS=$((CHECKS + 1))
done

# Verify dwarfdump --verify + otool -lv on ALL corpus files at -O2 -g
# (compile .c -> .o once, verify .o, then link .o -> exe and verify exe to avoid double compilation)
for corpus_src in "${ROOT}"/tests/corpus/*.c; do
    base="$(basename "${corpus_src}" .c)"
    obj="${OUT_DIR}/corpus_${base}_O2.o"
    exe="${OUT_DIR}/corpus_${base}_O2"
    "${ZEUS}" -O2 -g --verify-ir -c "${corpus_src}" -o "${obj}"
    verify_macho_otool "${obj}" 1
    verify_dwarf "${obj}"
    "${ZEUS}" -g "${obj}" -o "${exe}"
    verify_macho_otool "${exe}" 0
    verify_dwarf "${exe}"
    codesign --verify --strict "${exe}"
    CHECKS=$((CHECKS + 1))
done
for corpus_file in 04_structs_bitfields.c 07_sha256.c 10_c11_torture.c 22_autovec_alias.c 50_phase4_opt_simd.c; do
    base="${corpus_file%.c}"
    obj="${OUT_DIR}/corpus_${base}_O0.o"
    "${ZEUS}" -O0 -g --verify-ir -c "${ROOT}/tests/corpus/${corpus_file}" -o "${obj}"
    verify_macho_otool "${obj}" 1
    verify_dwarf "${obj}"
    obj_x64="${OUT_DIR}/corpus_${base}_x64_O2.o"
    "${ZEUS}" --target=x86_64-darwin -O2 -g --verify-ir -c "${ROOT}/tests/corpus/${corpus_file}" -o "${obj_x64}"
    verify_macho_otool "${obj_x64}" 1
    verify_dwarf "${obj_x64}"
    CHECKS=$((CHECKS + 1))
done
echo "[test-oracles] OK: Mach-O arm64-darwin + x86_64-darwin (dwarfdump --verify, otool -lv, codesign --verify)"

# ---------------------------------------------------------------------------
# 2. ELF (arm64-linux, x86_64-linux) & COFF/PE (arm64-windows, x86_64-windows)
# ---------------------------------------------------------------------------
echo "=== [test-oracles] 2/4 ELF64 & COFF/PE32+ Structural Oracles ==="

SHARED_SRC="${OUT_DIR}/shared_oracle.c"
cat > "${SHARED_SRC}" << 'EOF'
#include <stdalign.h>
#include <stdint.h>
alignas(64) const int32_t k_arr[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
int32_t exported_sum(int32_t x) {
    int32_t s = x;
    for (int i = 0; i < 8; i++) { s += k_arr[i]; }
    return s;
}
EOF

for tgt in arm64-linux x86_64-linux; do
    obj="${OUT_DIR}/elf_${tgt}.o"
    so="${OUT_DIR}/lib_${tgt}.so"
    exe="${OUT_DIR}/exe_${tgt}"
    "${ZEUS}" --target="${tgt}" -O2 -g --verify-ir -c "${STRESS_SRC}" -o "${obj}"
    "${ZEUS}" --target="${tgt}" -O2 -g -shared "${SHARED_SRC}" -o "${so}"
    "${ZEUS}" --target="${tgt}" -O2 -g --verify-ir "${STRESS_SRC}" -o "${exe}"

    /usr/bin/objdump -h -d -r "${obj}" > "${OUT_DIR}/elf_${tgt}_obj.dump"
    /usr/bin/objdump -h -p "${exe}" > "${OUT_DIR}/elf_${tgt}_exe.dump"
    /usr/bin/objdump -h -p "${so}" > "${OUT_DIR}/elf_${tgt}_so.dump"

    python3 - "${obj}" "${exe}" "${so}" "${tgt}" << 'PYEOF'
import os, struct, sys

obj_p, exe_p, so_p, tgt = sys.argv[1:5]
expected_machine = 183 if tgt.startswith("arm64") else 62 # EM_AARCH64 / EM_X86_64

def check_elf(path, expect_type, expect_dwarf):
    data = open(path, "rb").read()
    assert len(data) >= 64, f"{path}: too small"
    assert data[:4] == b"\x7fELF", f"{path}: bad ELF magic"
    assert data[4] == 2 and data[5] == 1, f"{path}: expected ELF64 LE"
    e_type, e_machine, e_ver, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    assert e_type == expect_type, f"{path}: e_type={e_type} != {expect_type}"
    assert e_machine == expected_machine, f"{path}: e_machine={e_machine} != {expected_machine}"
    # Verify program headers
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        assert off + 56 <= len(data)
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1: # PT_LOAD
            assert p_filesz <= p_memsz, f"{path}: PT_LOAD[{i}] filesz {p_filesz} > memsz {p_memsz}"
            assert p_offset + p_filesz <= len(data), f"{path}: PT_LOAD[{i}] past EOF"
            if p_align > 1:
                assert (p_offset % p_align) == (p_vaddr % p_align), f"{path}: PT_LOAD[{i}] offset/vaddr mod align mismatch"
    # Verify section headers & names
    assert e_shnum > 0 and e_shstrndx < e_shnum
    shstr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_file_off, shstr_sz = struct.unpack_from("<QQ", data, shstr_off + 24)
    shstr = data[shstr_file_off:shstr_file_off + shstr_sz]
    sec_names = set()
    sym_count = 0
    rela_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        assert off + 64 <= len(data)
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", data, off)
        end_z = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end_z].decode("ascii", "replace") if end_z != -1 else ""
        sec_names.add(name)
        if sh_type != 8 and sh_size > 0: # not SHT_NOBITS
            assert sh_offset + sh_size <= len(data), f"{path}: section {name} past EOF"
        if sh_type == 2: # SHT_SYMTAB
            assert sh_entsize == 24
            sym_count = sh_size // 24
        if sh_type == 4: # SHT_RELA
            rela_secs.append((name, sh_offset, sh_size, sh_entsize))
    if expect_type == 1: # ET_REL: validate every relocation symbol index
        for name, roff, rsz, entsz in rela_secs:
            assert entsz == 24
            for k in range(0, rsz, 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, roff + k)
                sym_idx = r_info >> 32
                assert sym_idx < sym_count, f"{path}: {name} reloc sym_idx {sym_idx} >= sym_count {sym_count}"
    if expect_dwarf:
        for dn in (".debug_line", ".debug_info", ".debug_abbrev"):
            assert dn in sec_names, f"{path}: missing {dn} (have {sorted(sec_names)})"

check_elf(obj_p, 1, True)  # ET_REL
check_elf(exe_p, 3, True)  # ET_DYN (PIE)
check_elf(so_p,  3, False) # ET_DYN (.so)
PYEOF
    CHECKS=$((CHECKS + 1))
done

for tgt in arm64-windows x86_64-windows; do
    obj="${OUT_DIR}/coff_${tgt}.obj"
    dll="${OUT_DIR}/lib_${tgt}.dll"
    exe="${OUT_DIR}/exe_${tgt}.exe"
    "${ZEUS}" --target="${tgt}" -O2 -g --verify-ir -c "${STRESS_SRC}" -o "${obj}"
    "${ZEUS}" --target="${tgt}" -O2 -shared "${SHARED_SRC}" -o "${dll}"
    "${ZEUS}" --target="${tgt}" -O2 --verify-ir "${STRESS_SRC}" -o "${exe}"

    /usr/bin/objdump -h -d -r "${obj}" > "${OUT_DIR}/coff_${tgt}_obj.dump"
    /usr/bin/objdump -h "${exe}" > "${OUT_DIR}/coff_${tgt}_exe.dump"
    /usr/bin/objdump -h "${dll}" > "${OUT_DIR}/coff_${tgt}_dll.dump"

    python3 - "${obj}" "${exe}" "${dll}" "${tgt}" << 'PYEOF'
import struct, sys

obj_p, exe_p, dll_p, tgt = sys.argv[1:5]
expected_mach = 0xAA64 if tgt.startswith("arm64") else 0x8664

# 1. Validate COFF .obj
data = open(obj_p, "rb").read()
mach, nsecs, ts, ptr_syms, nsyms, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, 0)
assert mach == expected_mach, f"{obj_p}: machine {hex(mach)} != {hex(expected_mach)}"
assert ptr_syms + nsyms * 18 <= len(data), f"{obj_p}: symtab past EOF"
sec_names = set()
for i in range(nsecs):
    off = 20 + opt_sz + i * 40
    raw_name = data[off:off+8].split(b"\x00", 1)[0].decode("ascii", "replace")
    sec_names.add(raw_name)
    vsz, vaddr, raw_sz, raw_ptr, rel_ptr, line_ptr, nrel, nline, schars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
    if raw_ptr > 0 and raw_sz > 0:
        assert raw_ptr + raw_sz <= len(data), f"{obj_p}: section {raw_name} raw past EOF"
    if nrel > 0 and rel_ptr > 0:
        assert rel_ptr + nrel * 10 <= len(data), f"{obj_p}: section {raw_name} relocs past EOF"
        for k in range(nrel):
            r_va, r_sym, r_type = struct.unpack_from("<IIH", data, rel_ptr + k * 10)
            assert r_sym < nsyms, f"{obj_p}: section {raw_name} reloc sym {r_sym} >= nsyms {nsyms}"

# 2. Validate PE32+ .exe and .dll
for path, expect_dll in ((exe_p, False), (dll_p, True)):
    pe = open(path, "rb").read()
    assert pe[:2] == b"MZ", f"{path}: missing MZ"
    pe_off = struct.unpack_from("<I", pe, 0x3c)[0]
    assert pe[pe_off:pe_off+4] == b"PE\x00\x00", f"{path}: missing PE signature"
    pmach, pnsecs, _, _, _, popt_sz, pchars = struct.unpack_from("<HHIIIHH", pe, pe_off + 4)
    assert pmach == expected_mach, f"{path}: PE machine {hex(pmach)} != {hex(expected_mach)}"
    if expect_dll:
        assert (pchars & 0x2000) != 0, f"{path}: missing IMAGE_FILE_DLL flag"
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", pe, opt_off)[0]
    assert opt_magic == 0x20b, f"{path}: expected PE32+ magic 0x20b, got {hex(opt_magic)}"
    sec_align, file_align = struct.unpack_from("<II", pe, opt_off + 32)
    size_of_img, size_of_hdrs = struct.unpack_from("<II", pe, opt_off + 56)
    assert size_of_hdrs <= len(pe)
    prev_rva = 0
    for i in range(pnsecs):
        soff = opt_off + popt_sz + i * 40
        sname = pe[soff:soff+8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsz, rva, raw_sz, raw_ptr = struct.unpack_from("<IIII", pe, soff + 8)
        assert rva >= prev_rva and (rva % sec_align) == 0, f"{path}: section {sname} bad RVA {hex(rva)}"
        assert rva + vsz <= size_of_img, f"{path}: section {sname} exceeds SizeOfImage"
        if raw_sz > 0:
            assert (raw_ptr % file_align) == 0 and raw_ptr + raw_sz <= len(pe), f"{path}: section {sname} raw bounds invalid"
        prev_rva = rva
PYEOF
    CHECKS=$((CHECKS + 1))
done
echo "[test-oracles] OK: ELF64 (arm64/x86_64) & COFF/PE32+ (arm64/x86_64) structural oracles passed"

# ---------------------------------------------------------------------------
# 3. WASM32 Oracles (wasmtime + Node V8 across -O0/-O1/-O2 + -g + -fsafe-c)
# ---------------------------------------------------------------------------
echo "=== [test-oracles] 3/4 WASM32 Oracles (wasmtime + Node V8 across -O0/-O1/-O2 + -g + -fsafe-c) ==="

WASM_SRC="${OUT_DIR}/wasm_oracle.c"
cat > "${WASM_SRC}" << 'EOF'
#include <stdint.h>

#ifdef __SAFE_C__
#define SC_CNT(n) __counted_by(n)
#else
#define SC_CNT(n)
#endif

static int32_t sum_arr(const int32_t *SC_CNT(n) a, int32_t n) {
    int32_t s = 0;
    for (int32_t i = 0; i < n; i++) {
        s += a[i] * (i + 1);
    }
    return s;
}

int32_t wasm_entry(int32_t seed) {
    int32_t arr[8] = { seed, seed + 1, seed + 2, seed + 3, seed + 4, seed + 5, seed + 6, seed + 7 };
    return sum_arr(arr, 8);
}

#ifndef __wasm__
#include <stdio.h>
int main(void) { printf("%d\n", wasm_entry(5)); return 0; }
#endif
EOF

"${REF_CC}" -std=c11 -O2 "${WASM_SRC}" -o "${OUT_DIR}/wasm_oracle_ref"
WASM_REF="$("${OUT_DIR}/wasm_oracle_ref")"
WASMTIME_BIN="$(command -v wasmtime || true)"
NODE_BIN="$(command -v node || true)"

for opt in -O0 -O1 -O2; do
    for mode in plain dbg safec safec_dbg; do
        WFLAGS=(--target=wasm32 "${opt}" --verify-ir)
        case "${mode}" in
            plain)     ;;
            dbg)       WFLAGS+=(-g) ;;
            safec)     WFLAGS+=(-fsafe-c) ;;
            safec_dbg) WFLAGS+=(-fsafe-c -g) ;;
        esac
        wfile="${OUT_DIR}/oracle_${opt#-}_${mode}.wasm"
        "${ZEUS}" "${WFLAGS[@]}" "${WASM_SRC}" -o "${wfile}"
        if [ -n "${WASMTIME_BIN}" ]; then
            wt_val="$("${WASMTIME_BIN}" --invoke wasm_entry "${wfile}" 5 2>/dev/null | tail -n 1)"
            if [ "${wt_val}" != "${WASM_REF}" ]; then
                echo "[test-oracles] FAIL wasmtime (${opt} ${mode}): got '${wt_val}' != '${WASM_REF}'" >&2
                exit 1
            fi
        fi
        if [ -n "${NODE_BIN}" ]; then
            nd_val="$("${NODE_BIN}" -e '
                const fs = require("fs");
                const m = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
                const i = new WebAssembly.Instance(m);
                console.log(i.exports.wasm_entry(5));
            ' "${wfile}")"
            if [ "${nd_val}" != "${WASM_REF}" ]; then
                echo "[test-oracles] FAIL node V8 (${opt} ${mode}): got '${nd_val}' != '${WASM_REF}'" >&2
                exit 1
            fi
        fi
        CHECKS=$((CHECKS + 1))
    done
done
echo "[test-oracles] OK: WASM32 validated across -O0/-O1/-O2 x (-g, -fsafe-c) in wasmtime & Node V8 (${WASM_REF})"

# ---------------------------------------------------------------------------
# 4. Cross-Linker Interop (ZEUS .o -> system ld; clang .o/.a -> ZEUS linker; ObjC stub diag)
# ---------------------------------------------------------------------------
echo "=== [test-oracles] 4/4 Cross-Linker Interop & Unsupported Input Diagnostics ==="

X_A="${OUT_DIR}/xlink_a.c"
X_B="${OUT_DIR}/xlink_b.c"
X_C="${OUT_DIR}/xlink_c.c"
cat > "${X_A}" << 'EOF'
#include <stdio.h>
extern int clang_helper(int x);
extern int archive_helper(int x);
int main(void) {
    int r = clang_helper(10) + archive_helper(7);
    printf("xlink=%d\n", r);
    return r == 102 ? 0 : 1;
}
EOF
cat > "${X_B}" << 'EOF'
int clang_helper(int x) { return x * 5 + 3; }
EOF
cat > "${X_C}" << 'EOF'
int archive_helper(int x) { return x * 7; }
EOF

# 4A: ZEUS .o (-O2 -g) linked with system clang/ld (both arm64 and x86_64)
"${ZEUS}" -O2 -g -c "${X_A}" -o "${OUT_DIR}/xa_zeus.o"
"${REF_CC}" -std=c11 -O2 -g -c "${X_B}" -o "${OUT_DIR}/xb_clang.o"
"${REF_CC}" -std=c11 -O2 -g -c "${X_C}" -o "${OUT_DIR}/xc_clang.o"
ar rcs "${OUT_DIR}/libxc_clang.a" "${OUT_DIR}/xc_clang.o"
"${REF_CC}" "${OUT_DIR}/xa_zeus.o" "${OUT_DIR}/xb_clang.o" "${OUT_DIR}/libxc_clang.a" -o "${OUT_DIR}/xlink_sysld"
verify_macho_otool "${OUT_DIR}/xa_zeus.o" 1
verify_dwarf "${OUT_DIR}/xa_zeus.o"
[ "$("${OUT_DIR}/xlink_sysld")" = "xlink=102" ]
CHECKS=$((CHECKS + 1))

# 4B: Host clang-emitted .o and .a linked with ZEUS's built-in Mach-O linker!
"${ZEUS}" -O2 "${OUT_DIR}/xa_zeus.o" "${OUT_DIR}/xb_clang.o" "${OUT_DIR}/libxc_clang.a" -o "${OUT_DIR}/xlink_zeusld"
verify_macho_otool "${OUT_DIR}/xlink_zeusld" 0
codesign --verify --strict "${OUT_DIR}/xlink_zeusld"
[ "$("${OUT_DIR}/xlink_zeusld")" = "xlink=102" ]
CHECKS=$((CHECKS + 1))

# 4C: Unsupported ObjC _objc_msgSend$ stub symbol in clang .o -> clean diagnostic, zero crash
OBJC_STUB="${OUT_DIR}/objc_stub.c"
cat > "${OBJC_STUB}" << 'EOF'
extern void objc_msgSend_foo(void) __asm__("_objc_msgSend$foo");
int main(void) { objc_msgSend_foo(); return 0; }
EOF
"${REF_CC}" -std=c11 -O2 -c "${OBJC_STUB}" -o "${OUT_DIR}/objc_stub.o"
set +e
objc_err="$("${ZEUS}" "${OUT_DIR}/objc_stub.o" -o "${OUT_DIR}/objc_stub_bin" 2>&1)"
objc_rc=$?
set -e
if [ "${objc_rc}" -eq 0 ] || [ "${objc_rc}" -ge 128 ]; then
    echo "[test-oracles] FAIL (4C): ObjC stub link returned unexpected rc=${objc_rc}: ${objc_err}" >&2
    exit 1
fi
echo "${objc_err}" | grep -qiE "objc_msgSend|unresolved|undefined|unsupported" || {
    echo "[test-oracles] FAIL (4C): expected clean diagnostic for _objc_msgSend$, got: ${objc_err}" >&2
    exit 1
}
CHECKS=$((CHECKS + 1))

echo "[test-oracles] ALL ${CHECKS} EXTERNAL STRUCTURAL ORACLE CHECKS PASSED!"
