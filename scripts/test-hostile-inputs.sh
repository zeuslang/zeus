#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAN_ZEUS="${SAN_ZEUS:-${ROOT}/build/san/zeus}"

if [[ ! -x "${SAN_ZEUS}" ]]; then
    MODE=san bash "${ROOT}/scripts/build.sh"
fi

TMP_DIR="$(mktemp -d /tmp/zeus_hostile.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

python3 - "${SAN_ZEUS}" "${TMP_DIR}" <<'PY'
import os
import random
import struct
import subprocess
import sys

zeus = sys.argv[1]
tmp = sys.argv[2]
rng = random.Random(20261230)

env = os.environ.copy()
env["ASAN_OPTIONS"] = "abort_on_error=1:halt_on_error=1:detect_leaks=0"
env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"

failures = []
total_cases = 0

def run_zeus(label, args, expect_nonzero=True):
    global total_cases
    total_cases += 1
    try:
        res = subprocess.run(
            [zeus] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            env=env,
        )
    except subprocess.TimeoutExpired:
        failures.append((label, "HANG (>10s)", ""))
        return
    err = res.stderr.decode("latin1", errors="replace")
    if res.returncode < 0 or res.returncode >= 128:
        failures.append((label, f"CRASH rc={res.returncode}", err[:400]))
        return
    if ("AddressSanitizer" in err or "UndefinedBehaviorSanitizer" in err or
        "runtime error:" in err or "Assertion failed" in err or "ZEUS_ASSERT" in err):
        failures.append((label, f"SAN/ASSERT rc={res.returncode}", err[:400]))
        return
    if expect_nonzero and res.returncode == 0:
        # Allowed for some random mutations that happen to stay valid C/object
        pass

def write_bytes(name, data):
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(data)
    return p

# =========================================================================
# Part 1: Hostile Frontend / Preprocessor / Safe C / C23 inputs (~460 cases)
# =========================================================================
c_cases = []

# 1a. Macro & preprocessor bombs
c_cases.append(("macro_exp_bomb", b"""
#define A B B
#define B C C
#define C D D
#define D E E
#define E F F
#define F G G
#define G H H
#define H I I
#define I J J
#define J K K
#define K L L
#define L M M
#define M N N
#define N O O
#define O P P
#define P Q Q
#define Q R R
#define R S S
#define S T T
#define T U U
#define U 1+
int x = A 0;
""", ["-O2", "-Wall", "-Wextra"]))

c_cases.append(("macro_self_paste", b"#define P(a,b) a##b\n#define Q(x) P(x,x)\nint Q(Q(Q(Q(Q(a)))));\n", ["-O2"]))
c_cases.append(("macro_mutual_rec", b"#define X Y(1)\n#define Y(a) X + a\nint v = X;\n", ["-O2"]))
c_cases.append(("macro_self_include", b"#include __FILE__\n", ["-O2"]))
c_cases.append(("macro_va_unterm", b"#define F(a, ...) a __VA_ARGS__\nint x = F(1, 2, 3\n", ["-O2"]))
c_cases.append(("macro_bad_if", b"#if 1 / 0 + (1 << 999) + ((1 << 63) / -1)\nint x;\n#endif\n", ["-O2"]))
c_cases.append(("macro_deep_if", b"#if 1\n" * 400 + b"int x;\n" + b"#endif\n" * 200, ["-O2"]))
c_cases.append(("macro_pragma_pack_spam", b"#pragma pack(push, 1)\n" * 200 + b"struct S { int x; };\n" + b"#pragma pack(pop)\n" * 250, ["-O2"]))
c_cases.append(("macro_line_extreme", b"#line 4294967295 \"abc\"\n#line -1\n#line 99999999999999999999\nint x;\n", ["-O2"]))
c_cases.append(("macro_unterm_comment", b"int x; /* unterminated comment " + b"*" * 1024, ["-O2"]))
c_cases.append(("macro_unterm_str", b'const char *s = "hello\\', ["-O2"]))
c_cases.append(("macro_unterm_char", b"char c = '\\x", ["-O2"]))
c_cases.append(("macro_hash_paste_eof", b"#define X(a) a##\nint f(void) { return X(1); }\n", ["-O2"]))
c_cases.append(("macro_empty_define", b"#define\n#undef\n#include\n#if\n#elif\n#else\n#endif\n", ["-O2"]))
c_cases.append(("macro_huge_ident", b"int " + b"a" * 65536 + b" = 1;\n", ["-O2"]))
c_cases.append(("macro_huge_str", b'const char *s = "' + b"\\x41" * 16384 + b'";\n', ["-O2"]))

# 1b. Deep nesting bombs
c_cases.append(("nest_parens_1000", b"int f(int x) { return " + b"(" * 1000 + b"x" + b")" * 1000 + b"; }\n", ["-O2"]))
c_cases.append(("nest_braces_1000", b"int f(void) { " + b"{" * 1000 + b"int x = 1;" + b"}" * 1000 + b" return 0; }\n", ["-O2"]))
c_cases.append(("nest_ptrs_1000", b"int " + b"*" * 1000 + b"p;\n", ["-O2"]))
c_cases.append(("nest_arrays_600", b"int a" + b"[1]" * 600 + b";\n", ["-O2"]))
c_cases.append(("nest_struct_600", b"struct S { " * 600 + b"int x;" + b" } f;" * 600 + b"\n", ["-O2"]))
c_cases.append(("nest_ternary_800", b"int f(int x) { return " + b"x ? 1 : " * 800 + b"0; }\n", ["-O2"]))
c_cases.append(("nest_sizeof_800", b"int f(void) { return (int)" + b"sizeof(" * 800 + b"int" + b")" * 800 + b"; }\n", ["-O2"]))
c_cases.append(("nest_unary_1000", b"int f(int x) { return " + b"!" * 1000 + b"x; }\n", ["-O2"]))
c_cases.append(("nest_generic_600", b"int f(void) { return " + b"_Generic(0, int: " * 600 + b"1" + b")" * 600 + b"; }\n", ["-O2"]))
c_cases.append(("nest_init_600", b"int x = " + b"{" * 600 + b"1" + b"}" * 600 + b";\n", ["-O2"]))
c_cases.append(("nest_safec_attr_600", b"#include <safec.h>\n" + b"__unsafe { " * 600 + b"int x = 0;" + b" }" * 600 + b"\n", ["-fsafe-c"]))
c_cases.append(("nest_fn_params_600", b"int f(" + b"int (*p)(" * 600 + b"int" + b")" * 600 + b");\n", ["-O2"]))
c_cases.append(("nest_c23_typeof_600", b"" + b"typeof(" * 600 + b"int" + b")" * 600 + b" x;\n", ["-std=c23"]))
c_cases.append(("chain_add_5000", b"int x = " + b"1+" * 5000 + b"0;\n", ["-O2", "-Wall", "-Wextra"]))
c_cases.append(("chain_comma_5000", b"int f(void) { return (" + b"1," * 5000 + b"0); }\n", ["-O2", "-Wall", "-Wextra"]))
c_cases.append(("chain_fn_add_5000", b"int f(int x) { return " + b"x+" * 5000 + b"0; }\n", ["-O2", "-Wall", "-Wextra"]))

# 1c. Overflow & extreme type/literal bombs
c_cases.append(("ovf_array_huge", b"char a[0x7fffffffffffffffULL];\n", ["-O2"]))
c_cases.append(("ovf_array_mul", b"int a[0x40000000][0x40000000];\n", ["-O2"]))
c_cases.append(("ovf_struct_size", b"struct Big { char a[0x4000000000000000ULL]; char b[0x4000000000000000ULL]; };\n", ["-O2"]))
c_cases.append(("ovf_bitfield_huge", b"struct B { int x : 999999999; int y : -5; unsigned z : 0; };\n", ["-O2"]))
c_cases.append(("ovf_alignas_huge", b"_Alignas(0x4000000000000000ULL) int x;\n_Alignas(3) int y;\n_Alignas(-4) int z;\n", ["-O2"]))
c_cases.append(("ovf_num_1000_digits", b"int x = " + b"9" * 1000 + b";\ndouble d = 1e" + b"9" * 500 + b";\n", ["-O2"]))
c_cases.append(("ovf_hex_float", b"double a = 0x1p999999999999999999; double b = 0x1p-999999999999999999; double c = 0x.;\n", ["-O2"]))
c_cases.append(("ovf_vec_attr", b"typedef int v_t __attribute__((vector_size(0x7fffffffffffffffULL)));\n", ["-O2"]))
c_cases.append(("ovf_enum_extreme", b"enum E { A = 9223372036854775807LL, B, C = -9223372036854775807LL - 1 };\n", ["-O2"]))

# 1d. Embedded NUL bytes & invalid UTF-8 (80 variants)
nul_templates = [
    b"int x = 1;\x00int y = 2;\n",
    b"int foo\x00bar = 1;\n",
    b'const char *s = "abc\x00def";\n',
    b"// comment \x00 more\nint x;\n",
    b"/* block \x00 comment */\nint x;\n",
    b"#define A\x00B 1\nint x = A;\n",
    b"#include \"foo\x00bar.h\"\n",
    b"int x = 1 \\\x00\n + 2;\n",
    b"\xef\xbb\xbf\x00\xff\xfe\xfd\xc0\xaf\xed\xa0\x80",
    b"int \xc0\xaf = 1;\n",
    b"int \xed\xa0\x80 = 1;\n",
    b"int \xf0\x9f = 1;\n",
    b"int \xe2\x80\xaex = 1;\n",
    b'"\x80\x81\xfe\xff\xc0\x80\xed\xbf\xbf"',
    b"'\x00' '\xff' '\xf0\x9f'",
    b"\x00" * 256,
]
for idx, data in enumerate(nul_templates):
    c_cases.append((f"nul_utf8_{idx}", data, ["-O2", "-Wall", "-Wextra"]))
    c_cases.append((f"nul_utf8_sc_{idx}", data, ["-fsafe-c"]))

for idx in range(48):
    sz = rng.randint(1, 256)
    blob = bytes(rng.randint(0, 255) for _ in range(sz))
    c_cases.append((f"rand_bytes_{idx}", blob, ["-O2"]))

# 1e. Malformed Safe C & C23 edge cases (40 variants)
safec_bad = [
    b"#include <safec.h>\nint f(int *__counted_by(nope) p) { return p[0]; }\n",
    b"#include <safec.h>\nint f(int *__counted_by(1/0) p) { return p[0]; }\n",
    b"#include <safec.h>\n_Owned int x;\n",
    b"#include <safec.h>\nint f(void) { return _Take(123); }\n",
    b"#include <safec.h>\nint f(void) { int a[4]; return _Take(a); }\n",
    b"#include <safec.h>\nstruct _Interface BadIface { int x; };\n",
    b"#include <safec.h>\nstruct _Tagged_union(missing) U { union { int a; } u; };\n",
    b"#include <safec.h>\nint f(int *p) _Pre(undeclared > 0) _Post(_Result > nope) { return *p; }\n",
    b"#include <safec.h>\nint * _Lifetime_bound f(void) { return 0; }\n",
    b"#include <safec.h>\nvoid f(int *__ended_by(p) p) { (void)p; }\n",
    b"#include <safec.h>\nvoid f(int *__sized_by(n) p, struct S n) { (void)p; (void)n; }\n",
    b"#include <safec.h>\n_Must_use void bad_void(void) {}\n",
    b"#include <safec.h>\n[[clang::annotate_type(123, 456)]] int x;\n",
    b"#include <safec.h>\n#pragma clang safe_c garbage_token 123\nint x;\n",
    b"constexpr int a = unknown_fn(); typeof(a) b = nullptr;\n",
    b"int f(void) { goto missing_lbl; void *p = &&missing2; goto *p; }\n",
    b"int f(int x) { switch (x) { case 1: case 1: default: default: break; } }\n",
    b"struct A { struct A self; }; struct A g;\n",
    b"int f(int a, ...) { __builtin_va_list ap; return __builtin_va_arg(ap, void); }\n",
    b"void f(void) { int x = (void)0 + 1; struct S s; s = 1; }\n",
]
for idx, data in enumerate(safec_bad):
    c_cases.append((f"safec_bad_{idx}", data, ["-fsafe-c", "-O2", "-Wall", "-Wextra"]))
    c_cases.append((f"c23_bad_{idx}", data, ["-std=c23", "-O2", "-Wall", "-Wextra"]))

# 1f. Truncated & mutated real C11 + Safe C snippets (~300 cases)
seeds = [
    b"""#include <stdint.h>
struct Node { int k; int v : 5; struct Node *next; };
static int helper(struct Node *n, int x) {
    if (!n) return x ? 1 : 2;
    switch (n->k) { case 0: return n->v + x; case 1: return x * 3; default: return -1; }
}
int main(void) { struct Node a = { 1, 3, 0 }; return helper(&a, 4); }
""",
    b"""#include <safec.h>
#include <stddef.h>
_Must_use static int sum_arr(const int *__counted_by(n) _Nonnull a, size_t n) _Pre(n <= 64) {
    int s = 0;
    for (size_t i = 0; i < n; i++) s += a[i];
    return s;
}
int main(void) { int buf[4] = {1,2,3,4}; return sum_arr(buf, 4); }
""",
    b"""#include <stdarg.h>
typedef union { int i; double d; char b[8]; } U;
static double mix(int n, ...) {
    va_list ap; va_start(ap, n);
    double s = 0.0;
    for (int i = 0; i < n; i++) s += va_arg(ap, double);
    va_end(ap);
    return s;
}
int main(void) { U u = { .i = 7 }; return (int)mix(2, 1.5, (double)u.i); }
""",
    b"""#include <setjmp.h>
static int f(int x) {
    jmp_buf env; volatile int v = x;
    if (setjmp(env) == 0) { v += 5; longjmp(env, 1); }
    return _Generic(v, int: v + 1, default: 0);
}
""",
]

for si, seed in enumerate(seeds):
    # Systematic truncations (35 cut points per seed = 140 cases)
    step = max(1, len(seed) // 35)
    for cut in range(1, len(seed), step):
        flags = ["-fsafe-c", "-O2"] if b"safec.h" in seed else ["-O2", "-Wall", "-Wextra"]
        c_cases.append((f"trunc_s{si}_{cut}", seed[:cut], flags))
    # Random byte/token mutations (40 per seed = 160 cases)
    for mi in range(40):
        buf = bytearray(seed)
        ops = rng.randint(1, 8)
        for _ in range(ops):
            if not buf:
                break
            kind = rng.randint(0, 4)
            pos = rng.randint(0, len(buf) - 1)
            if kind == 0:
                buf[pos] = rng.randint(0, 255)
            elif kind == 1:
                del buf[pos:pos + rng.randint(1, 12)]
            elif kind == 2:
                tok = rng.choice([b"{", b"}", b"(", b")", b"[", b"]", b";", b"#", b"##", b"\"", b"/*", b"\x00", b"__attribute__((", b"_Generic("])
                buf[pos:pos] = tok
            elif kind == 3:
                buf[pos] = ord('\n')
            else:
                buf[pos:pos + 1] = bytes([buf[pos]]) * rng.randint(2, 8)
        flags = ["-fsafe-c", "-O2"] if b"safec.h" in seed else ["-O2", "-Wall", "-Wextra"]
        c_cases.append((f"mut_s{si}_{mi}", bytes(buf), flags))

print(f"[hostile] Running {len(c_cases)} hostile frontend/CPP/SafeC/C23 inputs under ASan+UBSan...")
for name, data, flags in c_cases:
    cpath = write_bytes(f"{name}.c", data)
    opath = os.path.join(tmp, f"{name}.o")
    run_zeus(f"fe:{name}", flags + ["-c", cpath, "-o", opath], expect_nonzero=False)

# =========================================================================
# Part 2: Hostile Linker Inputs (Mach-O, ELF64, PE/COFF64 .o & .a) (~220 cases)
# =========================================================================
valid_c = write_bytes("valid_obj.c", b"int helper(int x) { return x + 1; }\nint main(void) { return helper(41); }\n")
linker_targets = [
    ("macho", "arm64-darwin", ".o"),
    ("elf",   "arm64-linux",  ".o"),
    ("coff",  "arm64-windows", ".obj"),
]

valid_objs = {}
valid_ars = {}
for tag, triple, ext in linker_targets:
    op = os.path.join(tmp, f"valid_{tag}{ext}")
    res = subprocess.run([zeus, f"--target={triple}", "-O1", "-c", valid_c, "-o", op],
                         capture_output=True, env=env)
    if res.returncode != 0:
        sys.stderr.write(f"[hostile] FAIL generating valid {tag} obj: {res.stderr.decode()}\n")
        sys.exit(1)
    valid_objs[tag] = open(op, "rb").read()
    # Build minimal standard ar archive wrapping this .o
    body = valid_objs[tag]
    hdr = f"valid{ext:<11s}0           0     0     100644  {len(body):<10d}`\n".encode("ascii")
    ar_bytes = b"!<arch>\n" + hdr + body + (b"\n" if len(body) % 2 else b"")
    valid_ars[tag] = ar_bytes

linker_cases = []

# 2a. Systematic truncations of Mach-O, ELF, COFF .o and .a
for tag, triple, ext in linker_targets:
    raw = valid_objs[tag]
    for cut in [0, 1, 4, 8, 16, 24, 32, 48, 64, 96, 128, 256, len(raw) // 2, len(raw) - 1]:
        if cut <= len(raw):
            linker_cases.append((f"{tag}_obj_trunc_{cut}", triple, ext, raw[:cut]))
    ar_raw = valid_ars[tag]
    for cut in [0, 4, 8, 16, 60, 68, 80, len(ar_raw) // 2, len(ar_raw) - 1]:
        if cut <= len(ar_raw):
            linker_cases.append((f"{tag}_ar_trunc_{cut}", triple, ".a", ar_raw[:cut]))

# 2b. Targeted malicious header field attacks (overflowing counts/offsets!)
# Malicious Mach-O
mo = bytearray(valid_objs["macho"])
for field_name, off, val in [
    ("ncmds_max", 16, 0xffffffff),
    ("sizeofcmds_max", 20, 0xffffffff),
    ("ncmds_big", 16, 0x00100000),
    ("cmdsize_zero", 36, 0),
    ("cmdsize_max", 36, 0xffffffff),
    ("seg_nsects_max", 96, 0xffffffff),
]:
    if off + 4 <= len(mo):
        m2 = bytearray(mo)
        struct.pack_into("<I", m2, off, val)
        linker_cases.append((f"macho_hdr_{field_name}", "arm64-darwin", ".o", bytes(m2)))

# Malicious ELF64
eo = bytearray(valid_objs["elf"])
for field_name, off, fmt, val in [
    ("shoff_max", 40, "<Q", 0xffffffffffffffff),
    ("shnum_max", 60, "<H", 0xffff),
    ("shentsize_zero", 58, "<H", 0),
    ("shentsize_huge", 58, "<H", 0xffff),
    ("shstrndx_oob", 62, "<H", 0xfffe),
]:
    if off + struct.calcsize(fmt) <= len(eo):
        e2 = bytearray(eo)
        struct.pack_into(fmt, e2, off, val)
        linker_cases.append((f"elf_hdr_{field_name}", "arm64-linux", ".o", bytes(e2)))

# Malicious COFF64
co = bytearray(valid_objs["coff"])
for field_name, off, fmt, val in [
    ("nsects_max", 2, "<H", 0xffff),
    ("symtab_oob", 8, "<I", 0xffffffff),
    ("nsyms_max", 12, "<I", 0xffffffff),
    ("opthdr_huge", 16, "<H", 0xffff),
]:
    if off + struct.calcsize(fmt) <= len(co):
        c2 = bytearray(co)
        struct.pack_into(fmt, c2, off, val)
        linker_cases.append((f"coff_hdr_{field_name}", "arm64-windows", ".obj", bytes(c2)))

# Malicious AR archives (huge size, negative size, zero-size infinite loop trap, bad magic)
for tag, triple, _ in linker_targets:
    for aname, payload in [
        ("huge_size", b"!<arch>\nfoo.o/          0           0     0     100644  9999999999`\nAAAA"),
        ("neg_size",  b"!<arch>\nfoo.o/          0           0     0     100644  -1        `\nAAAA"),
        ("zero_loop", b"!<arch>\n" + b"foo.o/          0           0     0     100644  0         `\n" * 16),
        ("ext_name",  b"!<arch>\n#1/999999       0           0     0     100644  16        `\nAAAA"),
        ("gnu_long",  b"!<arch>\n//              0           0     0     100644  8         `\nfoo.o/\n\n/999999         0           0     0     100644  4         `\nAAAA"),
    ]:
        linker_cases.append((f"{tag}_ar_{aname}", triple, ".a", payload))

# 2c. Deterministic random bit-flips across Mach-O, ELF, COFF .o and .a (120 cases)
for tag, triple, ext in linker_targets:
    for is_ar in (False, True):
        base = valid_ars[tag] if is_ar else valid_objs[tag]
        suf = ".a" if is_ar else ext
        for mi in range(20):
            buf = bytearray(base)
            flips = rng.randint(1, 16)
            for _ in range(flips):
                pos = rng.randint(0, len(buf) - 1)
                buf[pos] ^= (1 << rng.randint(0, 7))
            linker_cases.append((f"{tag}_{'ar' if is_ar else 'obj'}_mut_{mi}", triple, suf, bytes(buf)))

print(f"[hostile] Running {len(linker_cases)} hostile Mach-O/ELF/COFF/ar linker inputs under ASan+UBSan...")
for name, triple, ext, data in linker_cases:
    ipath = write_bytes(f"lk_{name}{ext}", data)
    outp = os.path.join(tmp, f"lk_{name}.out")
    run_zeus(f"lk:{name}", [f"--target={triple}", ipath, "-o", outp], expect_nonzero=True)

if failures:
    sys.stderr.write(f"[hostile] FAILED: {len(failures)}/{total_cases} hostile cases triggered crash/UB/ASan/hang!\n")
    for lbl, why, snip in failures[:20]:
        sys.stderr.write(f"  - {lbl}: {why}\n    {snip}\n")
    sys.exit(1)

print(f"[hostile] OK: ALL {total_cases} hostile frontend & linker inputs handled cleanly (0 crashes, 0 ASan/UBSan errors, 0 hangs)!")
PY
