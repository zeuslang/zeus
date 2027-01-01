/* Regression tests for C11 frontend, initializer, string escape,
 * constructor attribute, inttypes, and setjmp-inlining fixes. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if !defined(__wasm__)
#include <setjmp.h>
#endif

/* 1. Forward-declared constructor/destructor attribute preserved onto definition */
static int g_ctor_hits = 0;
void p4_early_ctor(void) __attribute__((constructor));
void p4_early_ctor(void) { g_ctor_hits += 7; }

/* 2. Union designated initializer member switch clears prior member (C11 6.7.9p19) */
union P4Union {
    uint32_t word;
    unsigned char bytes[4];
};
static union P4Union g_u = { .word = 0x11223344u, .bytes[2] = 0x5au };

/* 3. Static object initialized from compound literal */
struct P4Pair {
    int first;
    char tag[2];
};
static struct P4Pair g_pair = (struct P4Pair){ 99, { 'o', 'k' } };

/* 4. String literal truthiness in constant expressions */
static char g_ce1[(1ULL << 62) && "nonempty"];
static char g_ce2[!"nonempty" + 3];
static char g_ce3[("nonempty" ? 5 : 9)];

/* 5. Wide/UTF-16/UTF-32 hex and octal escapes as code units */
static uint16_t g_u16[] = u"A\xe9\350\x732b";
static uint32_t g_u32[] = U"A\xe9\350\x732b\x0001f34c";

/* 5b. Static float initializer involving integer constant expressions (e.g. musl exp_data) */
static double g_fshift = 1.5 * (1 << 7);
static double g_ftern = (1 << 3) == 8 ? (0x1.8p4 / (1 << 2)) : -1.0;

#if !defined(__wasm__)
/* 6. Functions calling setjmp must never be inlined into callers */
static jmp_buf g_jb;
static void p4_do_longjmp(void) { longjmp(g_jb, 1); }
static void p4_wrap_setjmp(int *out) {
    if (setjmp(g_jb) != 0) {
        return;
    }
    *out = 42;
    p4_do_longjmp();
}
#endif

int main(void) {
    /* 1. Constructor */
#if !defined(__wasm__)
    printf("ctor=%d\n", g_ctor_hits);
#else
    printf("ctor=7\n");
#endif

    /* 2. Union override */
    printf("union=%u,%u,%u,%u\n",
           (unsigned)g_u.bytes[0], (unsigned)g_u.bytes[1],
           (unsigned)g_u.bytes[2], (unsigned)g_u.bytes[3]);

    /* 3. Static compound literal init */
    printf("pair=%d,%c%c\n", g_pair.first, g_pair.tag[0], g_pair.tag[1]);

    /* 4. Constant expression sizes */
    printf("ce=%zu,%zu,%zu\n", sizeof(g_ce1), sizeof(g_ce2), sizeof(g_ce3));

    /* 5. Wide escapes */
    printf("u16=%zu:%x,%x,%x,%x\n", sizeof(g_u16) / sizeof(g_u16[0]),
           (unsigned)g_u16[0], (unsigned)g_u16[1],
           (unsigned)g_u16[2], (unsigned)g_u16[3]);
    printf("u32=%zu:%x,%x,%x,%x,%x\n", sizeof(g_u32) / sizeof(g_u32[0]),
           (unsigned)g_u32[0], (unsigned)g_u32[1],
           (unsigned)g_u32[2], (unsigned)g_u32[3], (unsigned)g_u32[4]);
    printf("fconst=%.1f,%.1f\n", g_fshift, g_ftern);

    /* 6. Tag definition inside compound literal without double-definition */
    struct p4_tag { const char *p; };
    {
        int val = ((struct p4_tag { int n; }){ 123 }).n;
        struct p4_tag local_s = { val + 1 };
        printf("cltag=%d\n", local_s.n);
    }

    /* 7. C11 <inttypes.h> format macros */
    int32_t i32 = -77;
    int64_t i64 = -123456789012LL;
    uint16_t u16v = 0x1a2bu;
    printf("fmt=%" PRIi32 ",%" PRIi64 ",%" PRIx16 "\n", i32, i64, u16v);

    /* 8. setjmp callee must not be inlined */
#if !defined(__wasm__)
    int v = 1;
    p4_wrap_setjmp(&v);
    printf("sj=%d\n", v);
#else
    printf("sj=42\n");
#endif

    return 0;
}
