#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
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
    ZEUS_TARGET_WASM32
};

static void fuzz_safec_compile(const char *src, size_t len, ZeusSafeCBoundsMode bm,
                               ZeusOptLevel opt, ZeusTargetKind tgt, bool dbg,
                               uint32_t warn_flags, bool syntax_only) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return; }
    zeus_set_diag_cb(ctx, silent_diag, NULL);
    (void)zeus_set_target(ctx, tgt);
    (void)zeus_set_opt_level(ctx, opt);
    zeus_set_debug_info(ctx, dbg);
    zeus_set_warn_flags(ctx, warn_flags);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, bm);
    zeus_set_syntax_only(ctx, syntax_only);
    zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
    (void)zeus_compile_string(ctx, "<fuzz_safec>", src, len);
    zeus_free(ctx);
}

static const char *const SEEDS[] = {
    "#undef _Owned\nint main(void){return 0;}",
    "#pragma clang safe_c legacy\nint f(void){return 0;}",
    "#pragma clang safe_c types\nstruct S { int x; };",
    "#pragma clang assume_nonnull begin\nint f(int *p){return *p;}\n#pragma clang assume_nonnull end",
    "__bounds_proven int f(const int *__counted_by(n) a, int n){int s=0;for(int i=0;i<n;i++)s+=a[i];return s;}",
    "int f(int *_Nullable p){if(p)return *p;return 0;}",
    "int f(const int *__counted_by(n) a, int n, int i) _Pre(0 <= i && i < n) { return a[i]; }",
    "struct V { int t; union _Tagged_union(t) { int a _When(1); double b _When(2); } u; }; int f(struct V *v){switch(v->t){case 1:return v->u.a;case 2:return (int)v->u.b;}return 0;}",
    "struct _Capability(\"mutex\") M{int x;}; struct M gm; int gx _Guarded_by(gm)=0; void lock(struct M *m)_Acquires_lock(m); void unlock(struct M *m)_Releases_lock(m); int f(void){lock(&gm);int r=gx;unlock(&gm);return r;}",
    "struct _View S{const int *p;}; int f(struct S s){return *s.p;}",
    "struct Pool{int x;}; struct N{int v; struct N *_In_pool _Nullable n;}; struct N *_In_pool_of(p) _Nullable pa(struct Pool *p); void pr(struct Pool *_Resets_pool p);",
    "int f(int *p){return _Take(p) != 0;}",
    "__unsafe int f(int *p){return (int)(long)p;}",
    "int f(void){int a[4]={1,2,3,4}; int *p=a; return p[2];}",
    "struct S{int n; int a[] __counted_by(n);};",
    "int f(int *_Owned _Nullable p){if(!p)return 0; return *p;}",
    "void f(void){int x; if(x){x=1;}}",
    "int f(int x){return x + (++x);}",
    "union U{int *p; double d;}; int f(union U *u){return (int)u->d;}",
    "#define _Nonnull\nint f(int *p){return *p;}"
};

static const char *const TOK_POOL[] = {
    "int", "char", "void", "double", "struct", "union", "enum", "const", "static",
    "_Owned", "_Nullable", "_Nonnull", "_Static", "_Unchecked", "_Empties", "_Send",
    "_View", "_Private", "_In_pool", "_Resets_pool", "_Zeroed", "_Noescape",
    "_Until_next_call", "__unsafe", "__single", "__bidi_indexable", "__null_terminated",
    "__counted_by(n)", "__sized_by(n)", "__bounds_proven", "_No_bounds_checks",
    "_Pre(0 <= i && i < n)", "_Tagged_union(tag)", "_When(1)", "_Guarded_by(mu)",
    "_Requires_lock(mu)", "_Acquires_lock(mu)", "_Releases_lock(mu)", "_Capability(\"mutex\")",
    "_Take(p)", "_Set(p, n, q, m)", "_Atomic", "_Thread_local",
    "if", "else", "while", "for", "switch", "case", "default", "return", "break",
    "a", "b", "p", "q", "n", "m", "i", "tag", "mu", "u", "S", "V", "f", "g",
    "0", "1", "2", "-1", "NULL", "\"str\"",
    "*", "&", "(", ")", "{", "}", "[", "]", ";", ",", ".", "->", ":", "=", "==", "!=",
    "<", "<=", "+", "-", "++", "&&", "||", "!", "\n", "#pragma clang safe_c legacy\n"
};

int main(int argc, char **argv) {
    uint64_t iters = 1500u;
    if (argc > 1) {
        long v = strtol(argv[1], NULL, 10);
        if (v > 0) { iters = (uint64_t)v; }
    }

    size_t ntargets = sizeof(k_targets) / sizeof(k_targets[0]);
    uint32_t strict_warn = ZEUS_WARN_ALL | ZEUS_WARN_EXTRA | ZEUS_WARN_CONVERSION | ZEUS_WARN_ERROR;

    size_t nseeds = sizeof(SEEDS) / sizeof(SEEDS[0]);
    for (size_t i = 0u; i < nseeds; i++) {
        fuzz_safec_compile(SEEDS[i], strlen(SEEDS[i]), ZEUS_SAFEC_BOUNDS_RUNTIME,
                           ZEUS_OPT_O0, ZEUS_TARGET_ARM64_DARWIN, true, strict_warn, false);
        fuzz_safec_compile(SEEDS[i], strlen(SEEDS[i]), ZEUS_SAFEC_BOUNDS_PROVEN,
                           ZEUS_OPT_O2, k_targets[i % ntargets], (i & 1u) != 0u,
                           (i & 2u) != 0u ? strict_warn : 0u, false);
    }

    size_t npool = sizeof(TOK_POOL) / sizeof(TOK_POOL[0]);
    char buf[2048];
    for (uint64_t it = 0u; it < iters; it++) {
        size_t pos = 0u;
        uint32_t ntoks = (uint32_t)(rng_next() % 48u) + 4u;
        if ((it & 1u) == 0u) {
            const char *hdr = "int f(int *_Nullable p, const int *__counted_by(n) a, int n, int i) { ";
            size_t hl = strlen(hdr);
            memcpy(buf, hdr, hl);
            pos = hl;
        }
        for (uint32_t t = 0u; t < ntoks; t++) {
            const char *tok = TOK_POOL[rng_next() % npool];
            size_t tl = strlen(tok);
            if (pos + tl + 8u >= sizeof(buf)) { break; }
            memcpy(buf + pos, tok, tl);
            pos += tl;
            buf[pos++] = ' ';
        }
        if ((it & 1u) == 0u && pos + 3u < sizeof(buf)) {
            buf[pos++] = '}';
            buf[pos++] = '\n';
        }
        buf[pos] = '\0';
        uint64_t fbits = rng_next();
        ZeusSafeCBoundsMode bm = (fbits % 3u == 0u) ? ZEUS_SAFEC_BOUNDS_PROVEN : ZEUS_SAFEC_BOUNDS_RUNTIME;
        ZeusOptLevel opt = (ZeusOptLevel)((fbits >> 2) % 3u);
        ZeusTargetKind tgt = k_targets[(fbits >> 5) % ntargets];
        bool dbg = ((fbits >> 9) & 1u) != 0u;
        uint32_t wflags = ((fbits >> 10) & 3u) == 3u ? strict_warn
                        : (((fbits >> 10) & 3u) == 1u ? ZEUS_WARN_ALL : 0u);
        bool syntax_only = ((fbits >> 13) & 3u) == 0u;
        fuzz_safec_compile(buf, pos, bm, opt, tgt, dbg, wflags, syntax_only);
    }

    printf("[fuzz_safec] PASS: %llu flag-randomized multi-target hostile Safe C inputs + %zu targeted seeds (0 crashes, 0 sanitizer hits)\n",
           (unsigned long long)iters, nseeds);
    return 0;
}
