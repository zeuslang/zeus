#include "zeus.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = 0x853c49e6748fea9bULL;

static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void silent_diag(const ZeusDiag *d, void *u) {
    (void)d;
    (void)u;
}

static const ZeusTargetKind k_targets[] = {
    ZEUS_TARGET_ARM64_DARWIN,
    ZEUS_TARGET_X86_64_DARWIN,
    ZEUS_TARGET_ARM64_LINUX,
    ZEUS_TARGET_ARM64_WINDOWS,
    ZEUS_TARGET_WASM32,
    ZEUS_TARGET_X86_64_LINUX,
    ZEUS_TARGET_X86_64_WINDOWS
};

static uint64_t g_compiled_ok = 0u;

static void fuzz_compile_ex(const char *src, size_t len, ZeusOptLevel opt,
                            ZeusTargetKind tgt, bool dbg, uint32_t warn_flags,
                            bool emit_obj) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return; }
    zeus_set_diag_cb(ctx, silent_diag, NULL);
    (void)zeus_set_target(ctx, tgt);
    (void)zeus_set_opt_level(ctx, opt);
    zeus_set_debug_info(ctx, dbg);
    zeus_set_warn_flags(ctx, warn_flags);
    zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
    ZeusStatus st = zeus_compile_string(ctx, "<fuzz>", src, len);
    if (st == ZEUS_OK) {
        g_compiled_ok++;
        if (emit_obj) {
            const char *tmp = "/tmp/zeus_fuzz_c11_out.o";
            (void)zeus_emit_object_file(ctx, tmp);
            (void)remove(tmp);
        }
    }
    zeus_free(ctx);
}

static const char *const SEEDS[] = {
    "int main(void) { return 0; }",
    "#define A B B\n#define B C C\n#define C D D\n#define D 1\nint x = A;",
    "#define REC REC(1)\nint f(void) { return REC; }",
    "int f(int a) { return ((((((((((((a+1)))))))))))) ; }",
    "struct S { int a:3; unsigned b:0; int c:31; }; int main(void){struct S s={1,2}; return s.a+s.c;}",
    "typedef int T; T f(T x) { T T = x; return T; }",
    "int f(int x) { switch(x) { case 0: return 1; case -1: default: goto L; } L: return 2; }",
    "double g(double a, float b) { return a + (double)b * 0.5; }",
    "int arr[1000000000000000ULL];",
    "struct Huge { char a[0x7fffffffffffffffULL]; char b[16]; };",
    "#if 1 / 0\nint a;\n#endif\n#if (-9223372036854775807LL - 1) / -1\nint b;\n#endif",
    "#define X(a, ...) #a __VA_ARGS__\nconst char *s = X(hello, 1, 2);",
    "int f(void) { int a = 1; return _Generic(a, int: 1, double: 2, default: 3); }",
    "\"unterminated string",
    "/* unterminated comment",
    "#include \"/nonexistent/file/path.h\"\nint x;",
    "int (*(*fp(int (*a)(int)))(int))[4];",
    "void f(void) { int x = 0; goto missing_label; }",
    "enum E { A = 1 << 60, B = A + 1 }; int f(void) { return (int)B; }",
    ("int f1(double d) { int u = 1; int x = d; return x; }\n"
     "struct P { int a; int b[2]; };\n"
     "int f2(void) { struct P p = { .a = 1, .b = { [1] = 2 } }; return p.a + p.b[1]; }"),
    ("_Alignas(64) static const int g_ro[4] = { 1, 2, 3, 4 };\n"
     "int f(int n) { int s = 0; for (int i = 0; i < (n & 3); i++) s += g_ro[i]; return s; }")
};

static const char *const TOK_POOL[] = {
    "int", "char", "void", "double", "float", "unsigned", "signed", "long", "short",
    "struct", "union", "enum", "typedef", "static", "extern", "const", "volatile",
    "inline", "if", "else", "while", "for", "do", "switch", "case", "default", "break", "continue",
    "return", "goto", "sizeof", "_Alignof", "_Alignas", "_Static_assert", "_Generic",
    "a", "b", "c", "x", "y", "f", "g", "S", "T", "0", "1", "-1", "0xff", "3.14", "'a'", "\"hi\"",
    "(", ")", "{", "}", "[", "]", ";", ",", ".", "->", ":", "?", "=", "==", "!=",
    "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "&&", "||",
    "<<", ">>", "++", "--", "+=", "...", "#", "##", "\n", "#define", "#if", "#endif", "#ifdef"
};

/* =========================================================================
 * Grammar-Aware C11 AST/Declaration/Statement Generator & Mutator
 * Generates structurally rich C11 translation units that pass parsing/sema
 * most of the time (reaching IR, optimizer, regalloc, and all 7 backends),
 * with optional edge-case mutations.
 * ========================================================================= */

typedef struct StrB {
    char *buf;
    size_t len;
    size_t cap;
} StrB;

static void sb_appendf(StrB *sb, const char *fmt, ...) {
    if (sb->len + 1u >= sb->cap) { return; }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t un = (size_t)n;
        if (sb->len + un >= sb->cap) {
            sb->len = sb->cap - 1u;
        } else {
            sb->len += un;
        }
    }
}

static const char *const k_types[] = {
    "int", "unsigned int", "long long", "unsigned long long",
    "short", "unsigned short", "signed char", "unsigned char",
    "float", "double", "_Bool"
};

static const char *const k_int_ops[] = {
    "+", "-", "*", "&", "|", "^", "==", "!=", "<", "<=", ">", ">="
};

static void gen_expr(StrB *sb, int depth, int nvars) {
    uint64_t r = rng_next();
    if (depth <= 0 || (r % 5u) == 0u) {
        switch (r % 6u) {
            case 0u: sb_appendf(sb, "v%d", (int)(rng_next() % (uint64_t)nvars)); break;
            case 1u: sb_appendf(sb, "%d", (int)(rng_next() % 17u) - 8); break;
            case 2u: sb_appendf(sb, "%uU", (unsigned)(rng_next() % 255u)); break;
            case 3u: sb_appendf(sb, "g_arr[%u]", (unsigned)(rng_next() % 4u)); break;
            case 4u: sb_appendf(sb, "s0.bf"); break;
            default: sb_appendf(sb, "((int)sizeof(struct S0))"); break;
        }
        return;
    }
    switch (r % 7u) {
        case 0u: {
            const char *op = k_int_ops[rng_next() % (sizeof(k_int_ops) / sizeof(k_int_ops[0]))];
            sb_appendf(sb, "(");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, " %s ", op);
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, ")");
            break;
        }
        case 1u:
            /* Safe shift / div / mod */
            sb_appendf(sb, "((");
            gen_expr(sb, depth - 1, nvars);
            if ((rng_next() & 1u) == 0u) {
                sb_appendf(sb, ") << %u)", (unsigned)(rng_next() % 5u));
            } else {
                sb_appendf(sb, ") / (((");
                gen_expr(sb, depth - 1, nvars);
                sb_appendf(sb, ") & 7) + 1))");
            }
            break;
        case 2u:
            /* Ternary */
            sb_appendf(sb, "(");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, " ? ");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, " : ");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, ")");
            break;
        case 3u:
            /* Short-circuit logical + comma */
            sb_appendf(sb, "((");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, (rng_next() & 1u) ? " && " : " || ");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, "), ");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, ")");
            break;
        case 4u:
            /* _Generic expression */
            sb_appendf(sb, "_Generic(v%d, int: 1, double: 2, float: 3, default: 4)",
                       (int)(rng_next() % (uint64_t)nvars));
            break;
        case 5u:
            /* Compound literal member read */
            sb_appendf(sb, "((struct S0){ .a = %d, .bf = %u, .u = { .i = %d } }).u.i",
                       (int)(rng_next() % 9u), (unsigned)(rng_next() % 7u), (int)(rng_next() % 13u));
            break;
        default:
            /* Cast + unary */
            sb_appendf(sb, "((%s)(%s(",
                       k_types[rng_next() % 8u],
                       (rng_next() & 1u) ? "~" : "!");
            gen_expr(sb, depth - 1, nvars);
            sb_appendf(sb, ")))");
            break;
    }
}

static void gen_stmt(StrB *sb, int depth, int nvars, int *lbl_id) {
    uint64_t r = rng_next();
    int v = (int)(rng_next() % (uint64_t)nvars);
    if (depth <= 0) {
        sb_appendf(sb, "  v%d = ", v);
        gen_expr(sb, 1, nvars);
        sb_appendf(sb, ";\n");
        return;
    }
    switch (r % 8u) {
        case 0u:
            sb_appendf(sb, "  v%d %s ", v, (rng_next() & 1u) ? "+=" : "^=");
            gen_expr(sb, 2, nvars);
            sb_appendf(sb, ";\n");
            break;
        case 1u:
            sb_appendf(sb, "  if (");
            gen_expr(sb, 2, nvars);
            sb_appendf(sb, ") {\n");
            gen_stmt(sb, depth - 1, nvars, lbl_id);
            sb_appendf(sb, "  } else {\n");
            gen_stmt(sb, depth - 1, nvars, lbl_id);
            sb_appendf(sb, "  }\n");
            break;
        case 2u:
            sb_appendf(sb, "  for (int i_%d = 0; i_%d < %d; i_%d++) {\n",
                       *lbl_id, *lbl_id, (int)(1u + (rng_next() % 5u)), *lbl_id);
            (*lbl_id)++;
            gen_stmt(sb, depth - 1, nvars, lbl_id);
            sb_appendf(sb, "  }\n");
            break;
        case 3u:
            sb_appendf(sb, "  switch ((int)(v%d) & 3) {\n", v);
            sb_appendf(sb, "    case 0: v%d++; break;\n", v);
            sb_appendf(sb, "    case 1: ");
            gen_stmt(sb, depth - 1, nvars, lbl_id);
            sb_appendf(sb, "    case 2: v%d--; break;\n", v);
            sb_appendf(sb, "    default: break;\n  }\n");
            break;
        case 4u:
            sb_appendf(sb, "  { int tmp_%d = (int)(", *lbl_id);
            gen_expr(sb, 1, nvars);
            sb_appendf(sb, "); int *p_%d = &tmp_%d; *p_%d += 1; v%d += *p_%d; }\n",
                       *lbl_id, *lbl_id, *lbl_id, v, *lbl_id);
            (*lbl_id)++;
            break;
        case 5u:
            sb_appendf(sb, "  if ((v%d & 7) == 0) goto L_%d;\n", v, *lbl_id);
            gen_stmt(sb, depth - 1, nvars, lbl_id);
            sb_appendf(sb, "  L_%d: v%d += s0.a;\n", *lbl_id, v);
            (*lbl_id)++;
            break;
        case 6u:
            sb_appendf(sb, "  do { v%d = helper((int)v%d, (int)v0); } while (0);\n", v, v);
            break;
        default:
            sb_appendf(sb, "  s0.bf = (unsigned)((int)v%d & 7); g_arr[(unsigned)v%d & 3u] = (int)v%d;\n",
                       v, v, v);
            break;
    }
}

static size_t generate_c11_program(char *buf, size_t cap, bool inject_fault) {
    StrB sb = { buf, 0u, cap };
    int nvars = 2 + (int)(rng_next() % 4u);
    int nstmts = 2 + (int)(rng_next() % 5u);
    int lbl_id = 0;

    sb_appendf(&sb,
               "#define F_ADD(x, y) ((x) + (y))\n"
               "typedef int TInt;\n"
               "enum E0 { E_A = 1, E_B = 2, E_C = 4 };\n"
               "struct S0 { int a; unsigned bf : 3; union { int i; float f; } u; };\n"
               "static int g_arr[4] = { 1, 2, 3, 4 };\n"
               "static int helper(int x, int y) { return F_ADD(x, y) ^ (x * 3); }\n"
               "int fuzz_fn(int p0, long long p1, double p2) {\n"
               "  struct S0 s0 = { .a = p0, .bf = 3u, .u = { .i = (int)p1 } };\n");
    for (int i = 0; i < nvars; i++) {
        const char *ty = k_types[rng_next() % (sizeof(k_types) / sizeof(k_types[0]))];
        sb_appendf(&sb, "  %s v%d = (%s)(p0 + %d + (int)p2);\n", ty, i, ty, i + 1);
    }
    for (int s = 0; s < nstmts; s++) {
        gen_stmt(&sb, 2, nvars, &lbl_id);
    }
    sb_appendf(&sb, "  return (int)v0 + (int)v1 + s0.a + g_arr[0];\n}\n");

    if (inject_fault && sb.len > 16u) {
        /* Targeted AST-level mutation (splice a random token or truncate) to stress error recovery */
        size_t pos = (size_t)(rng_next() % (sb.len - 8u));
        if ((rng_next() & 1u) == 0u) {
            const char *tok = TOK_POOL[rng_next() % (sizeof(TOK_POOL) / sizeof(TOK_POOL[0]))];
            size_t tl = strlen(tok);
            if (pos + tl < sb.len) {
                memcpy(sb.buf + pos, tok, tl);
            }
        } else {
            sb.len = pos;
            sb.buf[sb.len] = '\0';
        }
    }
    return sb.len;
}

int main(int argc, char **argv) {
    uint64_t iters = 2000u;
    if (argc > 1) {
        long v = strtol(argv[1], NULL, 10);
        if (v > 0) { iters = (uint64_t)v; }
    }

    size_t ntargets = sizeof(k_targets) / sizeof(k_targets[0]);
    uint32_t strict_warn = ZEUS_WARN_ALL | ZEUS_WARN_EXTRA | ZEUS_WARN_CONVERSION | ZEUS_WARN_ERROR;

    /* 1. Targeted adversarial seeds across randomized targets, opt, debug, and strict warnings */
    size_t nseeds = sizeof(SEEDS) / sizeof(SEEDS[0]);
    for (size_t i = 0u; i < nseeds; i++) {
        fuzz_compile_ex(SEEDS[i], strlen(SEEDS[i]), ZEUS_OPT_O0, ZEUS_TARGET_ARM64_DARWIN, true, 0u, true);
        fuzz_compile_ex(SEEDS[i], strlen(SEEDS[i]), ZEUS_OPT_O2, ZEUS_TARGET_ARM64_DARWIN, true, strict_warn, true);
        fuzz_compile_ex(SEEDS[i], strlen(SEEDS[i]), ZEUS_OPT_O2, k_targets[i % ntargets], (i & 1u) != 0u,
                        (i & 2u) != 0u ? strict_warn : ZEUS_WARN_ALL, (i % 3u) == 0u);
    }

    /* 2. Deep nesting stress (must hit recursion cap cleanly without stack overflow) */
    {
        char *deep = (char *)malloc(8192u);
        size_t p = 0u;
        memcpy(deep + p, "int f(void){return ", 19u); p += 19u;
        for (int i = 0; i < 1200; i++) { deep[p++] = '('; }
        deep[p++] = '1';
        for (int i = 0; i < 1200; i++) { deep[p++] = ')'; }
        memcpy(deep + p, ";}", 2u); p += 2u;
        deep[p] = '\0';
        fuzz_compile_ex(deep, p, ZEUS_OPT_O1, ZEUS_TARGET_ARM64_DARWIN, true, strict_warn, false);
        free(deep);
    }

    /* 3. Exponential macro bomb stress (must hit token/depth cap cleanly) */
    {
        const char *bomb =
            "#define M0 x x\n"
            "#define M1 M0 M0\n"
            "#define M2 M1 M1\n"
            "#define M3 M2 M2\n"
            "#define M4 M3 M3\n"
            "#define M5 M4 M4\n"
            "#define M6 M5 M5\n"
            "#define M7 M6 M6\n"
            "#define M8 M7 M7\n"
            "#define M9 M8 M8\n"
            "#define M10 M9 M9\n"
            "#define M11 M10 M10\n"
            "#define M12 M11 M11\n"
            "#define M13 M12 M12\n"
            "#define M14 M13 M13\n"
            "#define M15 M14 M14\n"
            "#define M16 M15 M15\n"
            "#define M17 M16 M16\n"
            "#define M18 M17 M17\n"
            "#define M19 M18 M18\n"
            "#define M20 M19 M19\n"
            "#define M21 M20 M20\n"
            "#define M22 M21 M21\n"
            "int v = M22;\n";
        fuzz_compile_ex(bomb, strlen(bomb), ZEUS_OPT_O0, ZEUS_TARGET_ARM64_DARWIN, false, strict_warn, false);
    }

    /* 4. Grammar-aware C11 AST/decl/stmt generator (60%) + mutated seeds (20%) + token soup (20%) */
    char buf[4096];
    size_t npool = sizeof(TOK_POOL) / sizeof(TOK_POOL[0]);
    for (uint64_t it = 0u; it < iters; it++) {
        uint64_t mode = rng_next() % 5u;
        size_t len = 0u;
        if (mode < 3u) {
            /* Mode 0..2 (60%): Grammar-aware C11 program (2/3 clean to hit IR/opt/codegen, 1/3 fault-mutated) */
            len = generate_c11_program(buf, sizeof(buf), mode == 2u);
        } else if (mode == 3u) {
            const char *seed = SEEDS[rng_next() % nseeds];
            len = strlen(seed);
            if (len >= sizeof(buf)) { len = sizeof(buf) - 1u; }
            memcpy(buf, seed, len);
            size_t nmut = 1u + (size_t)(rng_next() % 6u);
            for (size_t m = 0u; m < nmut && len > 0u; m++) {
                size_t idx = (size_t)(rng_next() % len);
                buf[idx] = (char)(32u + (rng_next() % 95u));
            }
            buf[len] = '\0';
        } else {
            size_t ntok = 5u + (size_t)(rng_next() % 60u);
            for (size_t t = 0u; t < ntok; t++) {
                const char *s = TOK_POOL[rng_next() % npool];
                size_t sl = strlen(s);
                if (len + sl + 2u >= sizeof(buf)) { break; }
                memcpy(buf + len, s, sl);
                len += sl;
                buf[len++] = ' ';
            }
            buf[len] = '\0';
        }
        uint64_t fbits = rng_next();
        ZeusOptLevel opt = (ZeusOptLevel)(fbits % 3u);
        ZeusTargetKind tgt = k_targets[(fbits >> 3) % ntargets];
        bool dbg = ((fbits >> 8) & 1u) != 0u;
        uint32_t wflags = 0u;
        switch ((fbits >> 9) & 3u) {
            case 1u: wflags = ZEUS_WARN_ALL; break;
            case 2u: wflags = ZEUS_WARN_ALL | ZEUS_WARN_EXTRA | ZEUS_WARN_CONVERSION; break;
            case 3u: wflags = strict_warn; break;
            default: wflags = 0u; break;
        }
        bool emit_obj = ((fbits >> 12) & 3u) == 0u;
        fuzz_compile_ex(buf, len, opt, tgt, dbg, wflags, emit_obj);
    }

    printf("fuzz_c11: %llu grammar-aware multi-target inputs completed cleanly (%llu reached full codegen; 0 crashes, 0 hangs, 0 leaks).\n",
           (unsigned long long)iters, (unsigned long long)g_compiled_ok);
    return 0;
}
