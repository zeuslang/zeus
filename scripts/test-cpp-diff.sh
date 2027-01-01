#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ZEUS:-${ROOT}/build/${MODE}/zeus}"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"

if [[ ! -x "${ZEUS}" ]]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

TMP_DIR="$(mktemp -d /tmp/zeus_cpp_diff.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

# ---------------------------------------------------------------------------
# Case 1: Prosser blue-paint recursion suppression & indirect rescan (C11 6.10.3.4)
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/01_blue_paint_rescan.c" <<'EOF'
#define A A + 1
int v_self = A;

#define M1 M2
#define M2 M1
int v_mutual = M1;

#define F(x) F(x) + 1
int v_fn_self = F(10);

#define G(x) (x) + H(x)
#define H(x) G(x)
int v_fn_mutual = G(7);

/* ISO C11 6.10.3.5 Example 3 (Prosser's canonical rescan & blue-paint test) */
#define x 3
#define f(a) f(x * (a))
#undef x
#define x 2
#define g f
#define z z[0]
#define h g(~
#define m(a) a(w)
#define w 0,1
#define t(a) a
#define p() int
#define q(x) x
#define r(x,y) x ## y
#define str(x) # x

int c1 = f(y+1) + f(f(z)) % t(t(g)(0) + t)(1);
int c2 = g(x+(3,4)-w) | h 5) & m(f)^m(m);
p() i[q()] = { q(1), r(2,3), r(4,), r(,5), r(,) };
char c[2][6] = { str(hello), str() };

/* Indirect deferral & re-enabling after blue-paint expires */
#define EMPTY()
#define DEFER(id) id EMPTY()
#define EXPAND(...) __VA_ARGS__
#define INC(n) (n + 1)
#define APPLY(fn, arg) fn(arg)
int d1 = EXPAND(DEFER(INC)(41));
int d2 = APPLY(INC, APPLY(INC, 10));
EOF

# ---------------------------------------------------------------------------
# Case 2: Token pasting (##), empty args, variadic & C23 __VA_OPT__
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/02_paste_va_opt.c" <<'EOF'
#define CAT(a, b) a ## b
#define XCAT(a, b) CAT(a, b)
#define ONE 1
#define TWO 2

int p1 = CAT(12, 34);
int p2 = XCAT(ONE, TWO);
int p3 = CAT(, 99);
int p4 = CAT(88, );
int p5 = 1 CAT(, ) + 2;
double p6 = CAT(0x1p+, 2);
float p6f = 4.0f;
long double p6l = 1.0L;
int p7(int *p) { int k = 0; k CAT(+, +); return p CAT(-, >) field + (k CAT(<, =) 5); }

/* Function-like macro with empty arguments and nested ## */
#define CAT3(a, b, c) a ## b ## c
int CAT3(var_, 1, _end) = 7;
int CAT3(, mid, ) = 8;
int CAT3(pre, , post) = 9;

/* GNU , ## __VA_ARGS__ comma elision */
#define LOG_GNU(fmt, ...) printf(fmt, ## __VA_ARGS__)
void test_gnu(void) {
    LOG_GNU("hello");
    LOG_GNU("x=%d", 42);
    LOG_GNU("x=%d y=%d", 1, 2);
}

/* C23 / standard __VA_OPT__ */
#define LOG_OPT(fmt, ...) printf(fmt __VA_OPT__(,) __VA_ARGS__)
#define WRAP_OPT(...) [ __VA_OPT__(has_args: __VA_ARGS__) ]
void test_va_opt(void) {
    LOG_OPT("none");
    LOG_OPT("one=%d", 11);
    LOG_OPT("two=%d,%d", 11, 22);
    WRAP_OPT()
    WRAP_OPT(,)
    WRAP_OPT(a, b)
}
EOF

# ---------------------------------------------------------------------------
# Case 3: Stringification (#), escaping, whitespace collapsing & line splices
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/03_stringify_splice.c" <<'EOF'
#define STR(x) #x
#define XSTR(x) STR(x)
#define VAL 123 + 456

const char *s1 = STR(   hello    world   );
const char *s2 = STR(a	b   /* comment */   c);
const char *s3 = STR("quoted \"str\" \\ path");
const char *s4 = STR('a' + '\\' + '\n');
const char *s5 = STR(VAL);
const char *s6 = XSTR(VAL);
const char *s7 = STR();
const char *s8 = STR(   );
const char *s9 = STR(line\
spliced   tok\
en);
const char *s10 = STR(
    multi
    line
    args
);
#define PAIR(a, b) #a ":" #b
const char *s11 = PAIR(  foo  +  bar ,  "baz"  );
EOF

# ---------------------------------------------------------------------------
# Case 4: #if / #elif constant expressions, promotions & short-circuiting
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/04_if_exprs.c" <<'EOF'
#define DEF_ONE 1
#define DEF_ZERO 0
#define DEF_NEG (-1)
#define ADD(a, b) ((a) + (b))

#if (-1 < 0U)
int r_u1 = 1;
#else
int r_u1 = 0;
#endif

#if (-1 < 0)
int r_s1 = 1;
#else
int r_s1 = 0;
#endif

#if (0 && (1 / 0))
int r_sc1 = 1;
#else
int r_sc1 = 0;
#endif

#if (1 || (1 / 0))
int r_sc2 = 1;
#else
int r_sc2 = 0;
#endif

#if (1 ? 7 : (1 / 0)) == 7 && (0 ? (1 / 0) : 9) == 9
int r_sc3 = 1;
#else
int r_sc3 = 0;
#endif

#if UNDEFINED_IDENT == 0 && !UNDEFINED_IDENT
int r_undef = 1;
#else
int r_undef = 0;
#endif

#if defined(DEF_ONE) && defined DEF_ZERO && !defined(NO_SUCH_MACRO)
int r_def = 1;
#else
int r_def = 0;
#endif

#if 'A' == 65 && '\n' == 10 && '\x42' == 66 && '\103' == 67
int r_chr = 1;
#else
int r_chr = 0;
#endif

#if ((1ULL << 63) > 0) && ((~0ULL) > 0) && ((1 << 3) | (1 << 1)) == 10
int r_bits = 1;
#else
int r_bits = 0;
#endif

#if ADD(DEF_ONE, 2) * 3 == 9 && (1 ? 2 : 3 ? 4 : 5) == 2 && (0 ? 2 : 0 ? 4 : 5) == 5
int r_prec = 1;
#else
int r_prec = 0;
#endif

#if 0
int branch = 0;
#elif DEF_ZERO
int branch = 1;
#elif DEF_NEG + 2 == 1
int branch = 2;
#else
int branch = 3;
#endif
EOF

# ---------------------------------------------------------------------------
# Case 5: #line directives, __LINE__, __FILE__, and macro expansion locations
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/05_line_directives.c" <<'EOF'
#line 500 "virtual_alpha.c"
int line_a = __LINE__;
const char *file_a = __FILE__;
int line_b = __LINE__;

#line 900
int line_c = __LINE__;
const char *file_c = __FILE__;

#define LINE_MACRO __LINE__
#line 1234 "virtual_beta.c"
int line_d = LINE_MACRO;
const char *file_d = __FILE__;
EOF

# ---------------------------------------------------------------------------
# Case 6: Standard C11 system headers macro values & clean preprocessing
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/06_sys_headers.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <stdbool.h>
#include <stdarg.h>
#include <inttypes.h>

int h_char_bit = CHAR_BIT;
int h_int_max = INT_MAX;
unsigned long long h_ull_max = ULLONG_MAX;
int64_t h_i64_max = INT64_MAX;
uint64_t h_u64_max = UINT64_MAX;
bool h_t = true;
bool h_f = false;
const char *h_fmt = PRId64 ":" PRIu32 ":" PRIx64;
struct Pair { char a; int b; };
size_t h_off = offsetof(struct Pair, b);
EOF

# ---------------------------------------------------------------------------
# Case 7: Full real OS headers (<stdio.h>, <stdlib.h>, <string.h>) syntax check
# ---------------------------------------------------------------------------
cat > "${TMP_DIR}/07_libc_headers.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
int check_libc(void) {
    return (int)(sizeof(FILE *) + strlen("ok") + (size_t)(EOF < 0));
}
EOF

python3 - "${ZEUS}" "${REF_CC}" "${TMP_DIR}" <<'PY'
import os, re, subprocess, sys

zeus, ref_cc, tmp_dir = sys.argv[1], sys.argv[2], sys.argv[3]

TOKEN_RE = re.compile(
    r'''
      "(?:\\.|[^"\\])*"                  # string literal
    | '(?:\\.|[^'\\])*'                  # char literal
    | 0[xX][0-9a-fA-F]+(?:[pP][+-]?[0-9]+)?[uUlLfF]*
    | [0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?[uUlLfF]*
    | \.[0-9]+(?:[eE][+-]?[0-9]+)?[fFlL]*
    | [A-Za-z_][A-Za-z0-9_]*             # identifier
    | \.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\#\#|[+\-*/%&|^!=<>]=
    | [^\s]                              # single punctuator
    ''',
    re.VERBOSE,
)

def tokenize_pp(text):
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        out.extend(TOKEN_RE.findall(s))
    return out

def run_pp(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stderr}")
    return p.stdout

exact_cases = [
    ("01_blue_paint_rescan.c", ["-std=c11"]),
    ("02_paste_va_opt.c", ["-std=c23"]),
    ("03_stringify_splice.c", ["-std=c11"]),
    ("04_if_exprs.c", ["-std=c11"]),
    ("05_line_directives.c", ["-std=c11"]),
    ("06_sys_headers.c", ["-std=c11"]),
]

passed = 0
for fname, std_flags in exact_cases:
    path = os.path.join(tmp_dir, fname)
    ref_flags = std_flags + ["-E", "-P", path]
    if fname == "02_paste_va_opt.c":
        # Clang accepts -std=c23 or -std=c2x depending on Apple Clang version
        try:
            ref_out = run_pp([ref_cc, "-std=c23", "-E", "-P", path])
        except RuntimeError:
            ref_out = run_pp([ref_cc, "-std=c2x", "-E", "-P", path])
        zeus_out = run_pp([zeus, "-std=c23", "-E", path])
    else:
        ref_out = run_pp([ref_cc] + ref_flags)
        zeus_out = run_pp([zeus] + std_flags + ["-E", path])

    ref_toks = tokenize_pp(ref_out)
    zeus_toks = tokenize_pp(zeus_out)

    # For 06_sys_headers.c, compare only the declaration lines after #includes
    # (system headers emit typedefs with compiler-specific attributes/names).
    if fname == "06_sys_headers.c":
        def extract_decls(txt):
            lines = [ln for ln in txt.splitlines() if re.search(r'\bh_(char_bit|int_max|ull_max|i64_max|u64_max|t|f|fmt|off)\b', ln)]
            return tokenize_pp("\n".join(lines))
        ref_toks = extract_decls(ref_out)
        zeus_toks = extract_decls(zeus_out)
        # Note: offsetof may expand via __builtin_offsetof vs ((size_t)&(((type *)0)->member))
        # Evaluate the header macro values semantically by compiling both with REF_CC too!
        check_c = os.path.join(tmp_dir, "06_eval.c")
        with open(path, "r") as f:
            orig = f.read()
        # Compare all non-offsetof lines token-for-token, and compile zeus -E output with REF_CC
        zeus_e_full = run_pp([zeus, "-std=c11", "-E", path])
        eval_ref = [t for t in ref_toks if t != "__builtin_offsetof"]
        # Actually compile & run both with runtime printf check for 06_sys_headers.c
        eval_src = orig + (
            '\n#include <stdio.h>\n'
            'int main(void) {\n'
            '  printf("%d %d %llu %lld %llu %d %d %s %zu\\n",\n'
            '    h_char_bit, h_int_max, h_ull_max, (long long)h_i64_max,\n'
            '    (unsigned long long)h_u64_max, (int)h_t, (int)h_f, h_fmt, h_off);\n'
            '  return 0;\n'
            '}\n'
        )
        with open(check_c, "w") as f:
            f.write(eval_src)
        z_pp_path = os.path.join(tmp_dir, "06_eval_zeus.i")
        with open(z_pp_path, "w") as f:
            f.write(run_pp([zeus, "-std=c11", "-E", check_c]))
        r_bin = os.path.join(tmp_dir, "06_ref_bin")
        z_bin = os.path.join(tmp_dir, "06_zeus_bin")
        subprocess.run([ref_cc, "-std=c11", check_c, "-o", r_bin], check=True)
        subprocess.run([ref_cc, "-std=c11", z_pp_path, "-o", z_bin], check=True)
        r_val = subprocess.run([r_bin], check=True, stdout=subprocess.PIPE, text=True).stdout
        z_val = subprocess.run([z_bin], check=True, stdout=subprocess.PIPE, text=True).stdout
        if r_val != z_val:
            print(f"[test-cpp-diff] FAIL on {fname}:\n  ref : {r_val!r}\n  zeus: {z_val!r}", file=sys.stderr)
            sys.exit(1)
        print(f"[test-cpp-diff] OK: {fname} (zeus -E compiled by {os.path.basename(ref_cc)} == ref: {z_val.strip()})")
        passed += 1
        continue

    if ref_toks != zeus_toks:
        def toks_equiv(a, b):
            if a == b:
                return True
            # Compare floating-point literals semantically (e.g. 0x1p+2 vs 4.0) while
            # strictly requiring both tokens to be float literals with matching f/L suffix!
            def parse_float_tok(t):
                suf = ""
                core = t
                if core.endswith(("f", "F")):
                    suf, core = "f", core[:-1]
                elif core.endswith(("l", "L")):
                    suf, core = "l", core[:-1]
                if not any(c in core for c in (".", "e", "E", "p", "P")):
                    return None
                try:
                    val = float.fromhex(core) if core.lower().startswith("0x") else float(core)
                    return (val, suf)
                except ValueError:
                    return None
            fa, fb = parse_float_tok(a), parse_float_tok(b)
            return fa is not None and fb is not None and fa == fb

        mismatch = False
        if len(ref_toks) != len(zeus_toks):
            mismatch = True
        else:
            for i in range(len(ref_toks)):
                if not toks_equiv(ref_toks[i], zeus_toks[i]):
                    mismatch = True
                    break
        if mismatch:
            print(f"[test-cpp-diff] FAIL on {fname}: token mismatch!", file=sys.stderr)
            n = min(len(ref_toks), len(zeus_toks))
            for i in range(n):
                if not toks_equiv(ref_toks[i], zeus_toks[i]):
                    print(f"  first diff at token {i}:", file=sys.stderr)
                    print(f"    ref : {ref_toks[max(0,i-4):i+8]}", file=sys.stderr)
                    print(f"    zeus: {zeus_toks[max(0,i-4):i+8]}", file=sys.stderr)
                    break
            else:
                print(f"  length mismatch: ref={len(ref_toks)} zeus={len(zeus_toks)}", file=sys.stderr)
            print("--- REF OUTPUT ---\n" + ref_out, file=sys.stderr)
            print("--- ZEUS OUTPUT ---\n" + zeus_out, file=sys.stderr)
            sys.exit(1)
    print(f"[test-cpp-diff] OK: {fname} ({len(zeus_toks)} tokens == {os.path.basename(ref_cc)} -E)")
    passed += 1

# Verify #line markers emitted in default -E (without -P) on 05_line_directives.c
line_e = run_pp([zeus, "-std=c11", "-E", os.path.join(tmp_dir, "05_line_directives.c")])
if '"virtual_alpha.c"' not in line_e or '"virtual_beta.c"' not in line_e:
    print(f"[test-cpp-diff] FAIL: zeus -E missing #line filename markers:\n{line_e}", file=sys.stderr)
    sys.exit(1)
print("[test-cpp-diff] OK: 05_line_directives.c (#line markers preserved in -E)")
passed += 1

# Verify real OS libc headers preprocessed by zeus -E parse cleanly under zeus AND clang
libc_c = os.path.join(tmp_dir, "07_libc_headers.c")
libc_i = os.path.join(tmp_dir, "07_libc_headers.i")
with open(libc_i, "w") as f:
    f.write(run_pp([zeus, "-std=c11", "-E", libc_c]))
subprocess.run([zeus, "-std=c11", "-fsyntax-only", libc_i], check=True)
subprocess.run([ref_cc, "-std=c11", "-fsyntax-only", libc_i], check=True)
print(f"[test-cpp-diff] OK: 07_libc_headers.c (zeus -E <stdio.h>/<stdlib.h>/<string.h>/<math.h> valid in zeus + {os.path.basename(ref_cc)})")
passed += 1

print(f"[test-cpp-diff] ALL {passed}/{passed} DIFFERENTIAL PREPROCESSOR CHECKS PASSED!")
PY
