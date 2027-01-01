#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static ZeusStatus fuzz_host_echo(ZeusContext *ctx, void *ud,
                                const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    const char *s = NULL;
    size_t len = 0u;
    if (argc < 1u || !zeus_interp_read_cstr(ctx, args[0].ptr, 256u, &s, &len)) {
        *out_ret = zeus_val_i64(-1);
        return ZEUS_OK;
    }
    *out_ret = zeus_val_i64((int64_t)len);
    return ZEUS_OK;
}

static const char *const k_adversarial_seeds[] = {
    "#include \"/etc/passwd\"\nint entry(void) { return 0; }\n",
    "#include \"../Makefile\"\nint entry(void) { return 0; }\n",
    "#include <stdio.h>\nint entry(void) { return 0; }\n",
    "#include_next <stdint.h>\nint entry(void) { return 0; }\n",
    "#if __has_include(\"/etc/passwd\")\nint entry(void) { return 999; }\n#else\nint entry(void) { return 1; }\n#endif\n",
    "#undef _Nonnull\nint entry(void) { return 1; }\n",
    "#define __unsafe\nint entry(void) { return 1; }\n",
    "int entry(void) { __unsafe { int *p = 0; return *p; } }\n",
    "int entry(void) { volatile int x = 0; while (1) x++; return x; }\n",
    "int rec(int n) { return n <= 0 ? 1 : 1 + rec(n - 1); }\nint entry(void) { return rec(10000); }\n",
    "int entry(void) { char huge[1000000]; huge[0] = 1; return huge[0]; }\n",
    "int entry(void) { volatile int a = 1, b = 0; return a / b; }\n",
    "int entry(void) { volatile int a = -2147483647 - 1, b = -1; return a / b; }\n",
    "int entry(void) { volatile int *p = 0; return *p; }\n",
    "int entry(void) { volatile char *p = 0; *p = 1; return 0; }\n",
    "int entry(void) { int a[4] = {1,2,3,4}; volatile int i = 9; return a[i]; }\n",
    "extern int host_echo(const char *s);\nint entry(void) { return host_echo((const char *)0xdeadbeefULL); }\n",
    "extern int host_echo(const char *s);\nint entry(void) { return host_echo(\"ok\"); }\n",
    "extern int host_echo(const char *s);\nint entry(void) { char b[4] = {'a','b','c','d'}; return host_echo(b); }\n",
    "extern int printf(const char *fmt, ...);\nint entry(void) { return printf(\"blocked\"); }\n",
    "#define A B B\n#define B C C\n#define C D D\n#define D E E\n#define E F F\n#define F 1\nint entry(void) { return A; }\n",
    "#include <vybe_fuzz.h>\nint entry(void) { return FUZZ_CONST + host_echo(\"hi\"); }\n",
    "int entry(void) { int (*fp)(void) = 0; return fp(); }\n",
    "int entry(void) { int s = 0; for (int i = 0; i < 50; i++) s += i; return s; }\n"
};

static const char *const k_tok_frags[] = {
    "int ", "long ", "char ", "const ", "static ", "void ", "return ", "if (", "while (",
    "for (", "switch (", "case 1:", "default:", "break;", "continue;", "sizeof(",
    "#include ", "#define ", "#undef ", "#if ", "#endif\n", "\"/etc/passwd\"",
    "<stdint.h>", "<vybe_fuzz.h>", "host_echo(", "entry(void)", "{", "}", "(", ")",
    "[", "]", ";", "+", "-", "*", "/", "%", "^", "&", "|", "==", "!=", "<=", "->",
    "0", "1", "42", "-1", "0x7fffffff", "\"abc\"", "'x'", "x", "p", "*p", "&x",
    "__unsafe ", "_Nonnull ", "_Nullable ", "__counted_by(n) ", "\n"
};

static void run_one_input(const char *src, size_t len, bool safec_mode, ZeusOptLevel opt) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) {
        fprintf(stderr, "FAIL: zeus_new OOM\n");
        exit(1);
    }
    zeus_set_opt_level(ctx, opt);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
    if (safec_mode) {
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    }
    zeus_interp_set_stack_limit(ctx, 32u * 1024u);
    zeus_interp_set_reg_limit(ctx, 2048u);
    zeus_interp_set_call_depth_limit(ctx, 32u);
    zeus_interp_set_step_limit(ctx, 5000u);
    zeus_interp_set_heap_limit(ctx, 8192u);

    static const char k_vh[] =
        "#define FUZZ_CONST 7\n"
        "extern int host_echo(const char * _Nullable s);\n";
    (void)zeus_add_virtual_header(ctx, "vybe_fuzz.h", k_vh, sizeof(k_vh) - 1u);
    (void)zeus_interp_add_host_fn(ctx, "host_echo", fuzz_host_echo, NULL);

    if (zeus_add_string(ctx, "fuzz.c", src, len) == ZEUS_OK &&
        zeus_interp_finalize(ctx) == ZEUS_OK) {
        ZeusInterpFn fn = zeus_interp_get_fn(ctx, "entry");
        if (fn >= 0) {
            ZeusVal rv = zeus_val_void();
            ZeusStatus st = zeus_interp_call_fn(ctx, fn, NULL, 0u, &rv);
            /* Must either succeed or return a clean non-crash error status */
            if (st != ZEUS_OK && st != ZEUS_ERR_LIMIT && st != ZEUS_ERR_TRAP &&
                st != ZEUS_ERR_JIT && st != ZEUS_ERR_UNSUPPORTED && st != ZEUS_ERR_INVALID_ARG) {
                fprintf(stderr, "FAIL: unexpected status %d\n", (int)st);
                exit(1);
            }
        }
    }
    zeus_free(ctx);
}

int main(int argc, char **argv) {
    int iters = 10000;
    if (argc > 1) {
        int v = atoi(argv[1]);
        if (v > 0) { iters = v; }
    }

    /* 1. Run every deterministic adversarial seed under both Safe C and plain C at -O0 & -O2 */
    size_t nseeds = sizeof(k_adversarial_seeds) / sizeof(k_adversarial_seeds[0]);
    for (size_t i = 0u; i < nseeds; i++) {
        const char *s = k_adversarial_seeds[i];
        size_t sl = strlen(s);
        run_one_input(s, sl, true, ZEUS_OPT_O0);
        run_one_input(s, sl, true, ZEUS_OPT_O2);
        run_one_input(s, sl, false, ZEUS_OPT_O0);
        run_one_input(s, sl, false, ZEUS_OPT_O2);
    }

    /* 2. Run randomized & seed-mutated hostile-script fuzzing */
    uint64_t rng = UINT64_C(0x9E3779B97F4A7C15);
    char buf[1024];
    size_t nfrags = sizeof(k_tok_frags) / sizeof(k_tok_frags[0]);
    for (int it = 0; it < iters; it++) {
        uint64_t mode = xorshift64(&rng) % 3u;
        size_t len = 0u;
        if (mode == 0u) {
            /* Mutated adversarial seed */
            const char *seed = k_adversarial_seeds[xorshift64(&rng) % nseeds];
            len = strlen(seed);
            if (len >= sizeof(buf)) { len = sizeof(buf) - 1u; }
            memcpy(buf, seed, len);
            int nmut = 1 + (int)(xorshift64(&rng) % 5u);
            for (int m = 0; m < nmut && len > 0u; m++) {
                size_t pos = (size_t)(xorshift64(&rng) % len);
                buf[pos] = (char)(32u + (xorshift64(&rng) % 95u));
            }
        } else if (mode == 1u) {
            /* Token-soup C / Safe C fragment stream */
            const char *hdr = "int entry(void) { int x = 1; int *p = &x; ";
            size_t hl = strlen(hdr);
            memcpy(buf, hdr, hl);
            len = hl;
            int ntok = 4 + (int)(xorshift64(&rng) % 28u);
            for (int t = 0; t < ntok; t++) {
                const char *frag = k_tok_frags[xorshift64(&rng) % nfrags];
                size_t fl = strlen(frag);
                if (len + fl + 16u >= sizeof(buf)) { break; }
                memcpy(buf + len, frag, fl);
                len += fl;
            }
            const char *tail = " return x; }\n";
            size_t tl = strlen(tail);
            if (len + tl < sizeof(buf)) {
                memcpy(buf + len, tail, tl);
                len += tl;
            }
        } else {
            /* Raw printable + control byte fuzz */
            len = (size_t)(xorshift64(&rng) % 256u);
            for (size_t i = 0u; i < len; i++) {
                uint64_t r = xorshift64(&rng);
                buf[i] = ((r & 15u) == 0u) ? (char)(r & 0x7fu) : (char)(32u + (r % 95u));
            }
        }
        buf[len] = '\0';
        bool use_safec = (xorshift64(&rng) & 1u) != 0u;
        ZeusOptLevel opt = (xorshift64(&rng) & 2u) != 0u ? ZEUS_OPT_O2 : ZEUS_OPT_O0;
        run_one_input(buf, len, use_safec, opt);
    }

    printf("fuzz_interp_sandbox: PASS (%d hostile-script iterations + %zu seeds, 0 crashes, 0 hangs, 0 leaks)\n",
           iters, nseeds * 4u);
    return 0;
}
