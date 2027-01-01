/*
 * ZEUS Built-In SSA UBSan Unit Tests (libzeus + zeus_interp)
 * Tests every UB category (signed overflow, shifts, div/mod, null/misaligned deref,
 * unreachable / missing return), recoverable mode, and zero false positives.
 */
#include "zeus.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct DiagCapture {
    char buf[1024];
    size_t len;
    int count;
} DiagCapture;

static void capture_diag(const ZeusDiag *d, void *ud) {
    DiagCapture *cap = (DiagCapture *)ud;
    cap->count++;
    if (d != NULL && d->message != NULL && cap->len + 1u < sizeof(cap->buf)) {
        int n = snprintf(cap->buf + cap->len, sizeof(cap->buf) - cap->len, "%s:%u: %s\n",
                         d->loc.filename != NULL ? d->loc.filename : "<mem>",
                         d->loc.line, d->message);
        if (n > 0) {
            size_t avail = sizeof(cap->buf) - 1u - cap->len;
            cap->len += (size_t)n < avail ? (size_t)n : avail;
        }
    }
}

static void expect_interp_ubsan_trap(const char *name, const char *src,
                                     const char *expect_substr, ZeusOptLevel opt) {
    ZeusContext *ctx = zeus_new();
    assert(ctx != NULL);
    DiagCapture cap;
    memset(&cap, 0, sizeof(cap));
    zeus_set_diag_cb(ctx, capture_diag, &cap);
    zeus_set_opt_level(ctx, opt);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
    zeus_set_ubsan(ctx, ZEUS_UBSAN_ALL);

    ZeusStatus st = zeus_add_string(ctx, name, src, strlen(src));
    assert(st == ZEUS_OK);
    st = zeus_interp_finalize(ctx);
    if (st != ZEUS_OK) {
        fprintf(stderr, "FAIL %s (opt=%d): finalize failed: %s\n", name, (int)opt, cap.buf);
        exit(1);
    }
    ZeusVal rv;
    memset(&rv, 0, sizeof(rv));
    st = zeus_interp_call(ctx, "trigger", NULL, 0u, &rv);
    if (st != ZEUS_ERR_TRAP) {
        fprintf(stderr, "FAIL %s (opt=%d): expected ZEUS_ERR_TRAP, got %d (diags: %s)\n",
                name, (int)opt, (int)st, cap.buf);
        exit(1);
    }
    if (strstr(cap.buf, expect_substr) == NULL) {
        fprintf(stderr, "FAIL %s (opt=%d): expected '%s' in diag, got:\n%s\n",
                name, (int)opt, expect_substr, cap.buf);
        exit(1);
    }
    zeus_free(ctx);
}

static void expect_interp_ubsan_ok(const char *name, const char *src,
                                   int64_t expected_ret, ZeusOptLevel opt) {
    ZeusContext *ctx = zeus_new();
    assert(ctx != NULL);
    DiagCapture cap;
    memset(&cap, 0, sizeof(cap));
    zeus_set_diag_cb(ctx, capture_diag, &cap);
    zeus_set_opt_level(ctx, opt);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
    zeus_set_ubsan(ctx, ZEUS_UBSAN_ALL);

    ZeusStatus st = zeus_add_string(ctx, name, src, strlen(src));
    assert(st == ZEUS_OK);
    st = zeus_interp_finalize(ctx);
    if (st != ZEUS_OK) {
        fprintf(stderr, "FAIL %s (opt=%d): finalize failed: %s\n", name, (int)opt, cap.buf);
        exit(1);
    }
    ZeusVal rv;
    memset(&rv, 0, sizeof(rv));
    st = zeus_interp_call(ctx, "run", NULL, 0u, &rv);
    if (st != ZEUS_OK) {
        fprintf(stderr, "FAIL %s (opt=%d): unexpected status %d (diags: %s)\n",
                name, (int)opt, (int)st, cap.buf);
        exit(1);
    }
    if (rv.i64 != expected_ret) {
        fprintf(stderr, "FAIL %s (opt=%d): expected %lld, got %lld\n",
                name, (int)opt, (long long)expected_ret, (long long)rv.i64);
        exit(1);
    }
    if (cap.count != 0) {
        fprintf(stderr, "FAIL %s (opt=%d): unexpected diagnostics:\n%s\n",
                name, (int)opt, cap.buf);
        exit(1);
    }
    zeus_free(ctx);
}

static void test_recoverable_mode(void) {
    const char *src =
        "int add_ovf(int a, int b) { return a + b; }\n"
        "int run(void) {\n"
        "    int x = add_ovf(2147483647, 1);\n"
        "    return x == (-2147483647 - 1) ? 77 : 0;\n"
        "}\n";
    ZeusContext *ctx = zeus_new();
    assert(ctx != NULL);
    DiagCapture cap;
    memset(&cap, 0, sizeof(cap));
    zeus_set_diag_cb(ctx, capture_diag, &cap);
    zeus_set_opt_level(ctx, ZEUS_OPT_O0);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
    zeus_set_ubsan(ctx, ZEUS_UBSAN_ALL & ~ZEUS_UBSAN_NO_RECOVER);

    assert(zeus_add_string(ctx, "recover.c", src, strlen(src)) == ZEUS_OK);
    assert(zeus_interp_finalize(ctx) == ZEUS_OK);
    ZeusVal rv;
    memset(&rv, 0, sizeof(rv));
    ZeusStatus st = zeus_interp_call(ctx, "run", NULL, 0u, &rv);
    assert(st == ZEUS_OK);
    assert(rv.i64 == 77);
    assert(strstr(cap.buf, "signed integer overflow in addition") != NULL);
    zeus_free(ctx);
}

int main(void) {
    static const struct {
        const char *name;
        const char *src;
        const char *expect;
    } traps[] = {
        {
            "add_i32_ovf.c",
            "int f(int a, int b) { return a + b; }\n"
            "int trigger(void) { return f(2147483647, 1); }\n",
            "signed integer overflow in addition"
        },
        {
            "sub_i32_ovf.c",
            "int f(int a, int b) { return a - b; }\n"
            "int trigger(void) { return f(-2147483647 - 1, 1); }\n",
            "signed integer overflow in subtraction"
        },
        {
            "mul_i32_ovf.c",
            "int f(int a, int b) { return a * b; }\n"
            "int trigger(void) { return f(100000, 100000); }\n",
            "signed integer overflow in multiplication"
        },
        {
            "neg_i32_ovf.c",
            "int f(int a) { return -a; }\n"
            "int trigger(void) { return f(-2147483647 - 1); }\n",
            "signed integer overflow in negation"
        },
        {
            "inc_i32_ovf.c",
            "int f(int a) { return ++a; }\n"
            "int trigger(void) { return f(2147483647); }\n",
            "signed integer overflow in addition"
        },
        {
            "add_i64_ovf.c",
            "long long f(long long a, long long b) { return a + b; }\n"
            "int trigger(void) { return (int)f(9223372036854775807LL, 1LL); }\n",
            "signed integer overflow in addition"
        },
        {
            "mul_i64_ovf.c",
            "long long f(long long a, long long b) { return a * b; }\n"
            "int trigger(void) { return (int)f(10000000000LL, 10000000000LL); }\n",
            "signed integer overflow in multiplication"
        },
        {
            "neg_i64_ovf.c",
            "long long f(long long a) { return -a; }\n"
            "int trigger(void) { return (int)f(-9223372036854775807LL - 1LL); }\n",
            "signed integer overflow in negation"
        },
        {
            "shl_neg_cnt.c",
            "int f(int a, int s) { return a << s; }\n"
            "int trigger(void) { return f(1, -1); }\n",
            "shift exponent out of range"
        },
        {
            "shl_big_cnt.c",
            "int f(int a, int s) { return a << s; }\n"
            "int trigger(void) { return f(1, 32); }\n",
            "shift exponent out of range"
        },
        {
            "shr_big_cnt.c",
            "unsigned f(unsigned a, int s) { return a >> s; }\n"
            "int trigger(void) { return (int)f(1u, 32); }\n",
            "shift exponent out of range"
        },
        {
            "shl_neg_val.c",
            "int f(int a, int s) { return a << s; }\n"
            "int trigger(void) { return f(-1, 1); }\n",
            "left shift of negative value"
        },
        {
            "shl_signed_ovf.c",
            "int f(int a, int s) { return a << s; }\n"
            "int trigger(void) { return f(1, 31); }\n",
            "left shift overflow"
        },
        {
            "div_zero.c",
            "int f(int a, int b) { return a / b; }\n"
            "int trigger(void) { return f(42, 0); }\n",
            "division by zero"
        },
        {
            "mod_zero.c",
            "int f(int a, int b) { return a % b; }\n"
            "int trigger(void) { return f(42, 0); }\n",
            "division by zero"
        },
        {
            "div_min_m1.c",
            "int f(int a, int b) { return a / b; }\n"
            "int trigger(void) { return f(-2147483647 - 1, -1); }\n",
            "signed integer overflow in division"
        },
        {
            "mod_min_m1.c",
            "int f(int a, int b) { return a % b; }\n"
            "int trigger(void) { return f(-2147483647 - 1, -1); }\n",
            "signed integer overflow in division"
        },
        {
            "null_deref.c",
            "int f(int *p) { return *p; }\n"
            "int trigger(void) { return f((int *)0); }\n",
            "null pointer dereference"
        },
        {
            "null_member.c",
            "struct S { int a; int b; };\n"
            "int f(struct S *p) { return p->b; }\n"
            "int trigger(void) { return f((struct S *)0); }\n",
            "null pointer dereference"
        },
        {
            "misaligned_deref.c",
            "int f(char *buf) { int *p = (int *)(buf + 1); return *p; }\n"
            "int trigger(void) { int arr[4] = {1, 2, 3, 4}; return f((char *)arr); }\n",
            "misaligned pointer dereference"
        },
        {
            "unreachable.c",
            "int f(int x) { if (x) __builtin_unreachable(); return 0; }\n"
            "int trigger(void) { return f(1); }\n",
            "unreachable program point"
        },
        {
            "null_member_array_decay.c",
            "struct S { int pad; int arr[4]; };\n"
            "int f(struct S *p) { return p->arr[0]; }\n"
            "int trigger(void) { return f((struct S *)0); }\n",
            "null pointer dereference"
        }
    };

    const char *clean_src =
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "struct S { int a; double b; };\n"
        "struct __attribute__((packed)) P { char c; int x; };\n"
        "int add_safe(int a, int b) { return a + b; }\n"
        "unsigned uwrap(unsigned a, unsigned b) { return a + b; }\n"
        "int run(void) {\n"
        "    unsigned u = uwrap(0xFFFFFFFFu, 2u);\n"
        "    if (u != 1u) return -1;\n"
        "    int s = add_safe(1000, -500) + (1 << 30);\n"
        "    if (s != 500 + 1073741824) return -2;\n"
        "    size_t off = (size_t)&(((struct S *)0)->b);\n"
        "    if (off != offsetof(struct S, b)) return -3;\n"
        "    struct P pk = { 7, 12345 };\n"
        "    char raw[sizeof(struct P) + 4];\n"
        "    for (size_t i = 0; i < sizeof(raw); i++) raw[i] = 0;\n"
        "    struct P *pp = (struct P *)(raw + 1);\n"
        "    pp->c = pk.c; pp->x = pk.x;\n"
        "    if (pp->x != 12345) return -4;\n"
        "    return 42;\n"
        "}\n";

    ZeusOptLevel opts[2] = { ZEUS_OPT_O0, ZEUS_OPT_O2 };
    for (size_t oi = 0u; oi < 2u; oi++) {
        for (size_t i = 0u; i < sizeof(traps) / sizeof(traps[0]); i++) {
            expect_interp_ubsan_trap(traps[i].name, traps[i].src, traps[i].expect, opts[oi]);
        }
        expect_interp_ubsan_ok("clean.c", clean_src, 42, opts[oi]);
    }

    test_recoverable_mode();

    /* H3 regression:
     * 1. Opt-in ZEUS_UBSAN_RETURN traps on missing return (and auto-enables ZEUS_UBSAN_ENABLE!)
     * 2. Default ZEUS_UBSAN_ALL does NOT falsely trap on falling off non-void C function when return unused
     * 3. Passing individual sub-flag (ZEUS_UBSAN_SIGNED_OVF | ZEUS_UBSAN_NO_RECOVER) without ZEUS_UBSAN_ENABLE works! */
    {
        const char *mret_src =
            "int f(int x) { if (x > 10) return 1; }\n"
            "int trigger(void) { f(3); return 42; }\n";
        /* Default ZEUS_UBSAN_ALL: must NOT trap in C */
        ZeusContext *c1 = zeus_new();
        assert(c1 != NULL);
        zeus_set_sandbox(c1, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
        zeus_set_ubsan(c1, ZEUS_UBSAN_ALL);
        assert(zeus_add_string(c1, "c_falloff.c", mret_src, strlen(mret_src)) == ZEUS_OK);
        assert(zeus_interp_finalize(c1) == ZEUS_OK);
        ZeusVal rv1 = zeus_val_void();
        assert(zeus_interp_call(c1, "trigger", NULL, 0u, &rv1) == ZEUS_OK && rv1.i64 == 42);
        zeus_free(c1);

        /* Opt-in ZEUS_UBSAN_RETURN without explicit ZEUS_UBSAN_ENABLE: auto-enables & traps! */
        ZeusContext *c2 = zeus_new();
        assert(c2 != NULL);
        DiagCapture cap2;
        memset(&cap2, 0, sizeof(cap2));
        zeus_set_diag_cb(c2, capture_diag, &cap2);
        zeus_set_sandbox(c2, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
        zeus_set_ubsan(c2, ZEUS_UBSAN_RETURN | ZEUS_UBSAN_NO_RECOVER);
        assert(zeus_add_string(c2, "optin_ret.c", mret_src, strlen(mret_src)) == ZEUS_OK);
        assert(zeus_interp_finalize(c2) == ZEUS_OK);
        ZeusVal rv2 = zeus_val_void();
        assert(zeus_interp_call(c2, "trigger", NULL, 0u, &rv2) == ZEUS_ERR_TRAP);
        assert(strstr(cap2.buf, "without returning a value") != NULL);
        zeus_free(c2);

        /* Passing ZEUS_UBSAN_SIGNED_OVF alone auto-enables UBSan */
        const char *ovf_src = "int f(int a, int b) { return a + b; }\nint trigger(void) { return f(2147483647, 1); }\n";
        ZeusContext *c3 = zeus_new();
        assert(c3 != NULL);
        zeus_set_sandbox(c3, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
        zeus_set_ubsan(c3, ZEUS_UBSAN_SIGNED_OVF | ZEUS_UBSAN_NO_RECOVER);
        assert(zeus_add_string(c3, "subflag.c", ovf_src, strlen(ovf_src)) == ZEUS_OK);
        assert(zeus_interp_finalize(c3) == ZEUS_OK);
        ZeusVal rv3 = zeus_val_void();
        assert(zeus_interp_call(c3, "trigger", NULL, 0u, &rv3) == ZEUS_ERR_TRAP);
        zeus_free(c3);
    }

    printf("[test_ubsan] PASS (%zu UB triggers x 2 opts + clean + recover + H3 hardening)\n",
           sizeof(traps) / sizeof(traps[0]));
    return 0;
}
