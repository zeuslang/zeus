%:include <stdio.h>
%:include <stdint.h>
%:include <stddef.h>
%:include <stdbool.h>
%:include <stdarg.h>
%:include <stdalign.h>
%:include <stdnoreturn.h>
%:include <iso646.h>
%:include <string.h>

/* 1. Digraphs (C11 6.4.6p3) */
static int test_digraphs(void) <%
    int a<:4:> = <% 10, 20, 30, 40 %>;
    return a<:0:> + a<:3:>;
%>

/* 2. AAPCS64 bitfield struct layout ABI (C11 6.7.2.1 + AAPCS64 7.1.7.5) */
struct Bf1  { _Bool a : 1; int b : 5; };
struct Bf2  { char a : 3; short b : 5; };
struct Bf3  { uint32_t a : 20; uint32_t b : 20; };
struct Bf4  { char a; int : 5; char b; };
struct Bf5  { char a; int : 0; char b; };
struct Bf6  { uint32_t a : 7; uint64_t b : 40; };
struct Bf7  { uint32_t a : 7; uint64_t b : 60; };
struct Bf8  { _Bool f : 1; unsigned int : 3; int s : 5; int : 0; unsigned int u : 7; uint64_t big : 40; };
struct Bf10 { char a; long long : 0; char b; };
struct Bf14 { uint16_t a : 10; uint32_t b : 25; };
struct Bf15 { char a; short : 4; int : 4; char b; };
struct Bf16 { char a; int x : 1; char b; };
struct Bf18 { uint64_t a : 33; uint32_t b : 5; };

/* 3. Braced string array init, nested designated override zero-fill, global addr diff */
struct Inner { int x, y; };
struct Outer { struct Inner a; int z; };
static struct Outer g_o1 = { .a = { 1, 2 }, .a.x = 9, .z = 3 };
static struct Outer g_o2 = { .a = { 1, 2 }, .a = { .x = 9 }, .z = 4 };
static char g_bstr[6] = { "hi" };
static wchar_t g_wbstr[] = { L"AB" };
static int g_arr_auto[] = { [5] = 1, [2] = 3 };

struct AddrS { int a; int b; int c[4]; };
static struct AddrS g_as = { 10, 20, { 30, 40, 50, 60 } };
static int *g_p1 = &g_as.c[3] - 1;
static ptrdiff_t g_pdiff = &g_as.c[3] - &g_as.c[0];

/* 4. Tentative definitions + block-scope extern */
int g_tent;
int g_tent;
int g_tent = 42;
int g_tent;
static int g_stent;
static int g_stent = 17;
static int g_stent;

/* 5. Inner-block tag shadowing (C11 6.7.2.3p7) */
struct ShadowTag { int x; };
static int test_tag_shadow(void) {
    struct ShadowTag outer = { 10 };
    int r = 0;
    {
        struct ShadowTag;
        struct ShadowTag *p;
        struct ShadowTag { double a, b; };
        struct ShadowTag inner = { 2.0, 3.0 };
        p = &inner;
        r = (int)(p->a + p->b) + (int)sizeof(struct ShadowTag);
    }
    return outer.x * 100 + (int)sizeof(struct ShadowTag) * 10 + r;
}

/* 6. _Generic decay & qualifier stripping + _Alignas array */
struct S32 { _Alignas(32) int x; char c; };
static struct S32 g_s32[2] = { {11, 'a'}, {22, 'b'} };
static int helper_fn(int x) { return x + 1; }

/* 7. Bit-rotation patterns (exercises IR_ROTR / ARM64 EXTR) */
static uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
static uint32_t rotl32_xor(uint32_t x) { return (x << 12) ^ (x >> 20); }
static uint64_t rotr64_24(uint64_t x) { return (x >> 24) | (x << 40); }
static uint64_t rotl64_17(uint64_t x) { return (x << 17) | (x >> 47); }

/* 8. 32x32->64 widening multiply-accumulate (exercises ARM64 SMADDL / UMADDL) */
static int64_t dot_s32(const int32_t *a, const int32_t *b, int n) {
    int64_t acc = 0;
    for (int i = 0; i < n; i++) {
        acc += (int64_t)a[i] * (int64_t)b[i];
    }
    return acc;
}
static uint64_t dot_u32(const uint32_t *a, const uint32_t *b, int n) {
    uint64_t acc = 0;
    for (int i = 0; i < n; i++) {
        acc += (uint64_t)a[i] * (uint64_t)b[i];
    }
    return acc;
}

int main(void) {
    printf("dg=%d\n", test_digraphs());
    printf("bf=%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu|%zu,%zu,%zu\n",
           sizeof(struct Bf1), sizeof(struct Bf2), sizeof(struct Bf3),
           sizeof(struct Bf4), sizeof(struct Bf5), sizeof(struct Bf6),
           sizeof(struct Bf7), sizeof(struct Bf8), sizeof(struct Bf10),
           sizeof(struct Bf14), sizeof(struct Bf15), sizeof(struct Bf16),
           sizeof(struct Bf18),
           _Alignof(struct Bf4), _Alignof(struct Bf5), offsetof(struct Bf16, b));

    struct Outer lo1 = { .a = { 1, 2 }, .a.x = 9, .z = 3 };
    struct Outer lo2 = { .a = { 1, 2 }, .a = { .x = 9 }, .z = 4 };
    char l_bstr[6] = { "hi" };
    printf("init=%d,%d,%d|%d,%d,%d|%d,%d,%d|%d,%d,%d|%s,%s,%zu,%d|%zu,%d,%d|%d,%td\n",
           g_o1.a.x, g_o1.a.y, g_o1.z, g_o2.a.x, g_o2.a.y, g_o2.z,
           lo1.a.x, lo1.a.y, lo1.z, lo2.a.x, lo2.a.y, lo2.z,
           g_bstr, l_bstr, sizeof(g_wbstr), (int)g_wbstr[1],
           sizeof(g_arr_auto), g_arr_auto[2], g_arr_auto[5],
           *g_p1, g_pdiff);

    int g_tent = 99;
    {
        extern int g_tent;
        extern int g_stent;
        printf("tent=%d,%d ", g_tent, g_stent);
    }
    printf("%d\n", g_tent);

    printf("tag=%d\n", test_tag_shadow());

    const int ci = 1;
    int arr[3] = {1, 2, 3};
    int g1 = _Generic(ci, int: 1, default: 0);
    int g2 = _Generic(arr, int *: 2, default: 0);
    int g3 = _Generic(helper_fn, int (*)(int): 3, default: 0);
    struct S32 ls32[2] = { {33, 'c'}, {44, 'd'} };
    int al_ok = (sizeof(struct S32) == 32u) &&
                (((uintptr_t)&g_s32[1] % 32u) == 0u) &&
                (((uintptr_t)&ls32[1] % 32u) == 0u);
    printf("gen=%d,%d,%d al=%d,%d\n", g1, g2, g3, al_ok, ls32[1].x);

    volatile uint32_t x32 = 0x12345678u;
    volatile uint32_t k32 = 13u;
    volatile uint64_t x64 = 0x0123456789ABCDEFULL;
    printf("rot=%08x,%08x,%016llx,%016llx\n",
           rotr32(x32, k32), rotl32_xor(x32),
           (unsigned long long)rotr64_24(x64),
           (unsigned long long)rotl64_17(x64));

    int32_t sa[4] = { -1000000, 2000000, -3000000, 4000000 };
    int32_t sb[4] = { 500000, -600000, 700000, 800000 };
    uint32_t ua[4] = { 3000000000u, 2000000000u, 1000000000u, 4000000000u };
    uint32_t ub[4] = { 10u, 20u, 30u, 40u };
    printf("dot=%lld,%llu\n", (long long)dot_s32(sa, sb, 4), (unsigned long long)dot_u32(ua, ub, 4));

    _Alignas(0) _Alignas(8) _Alignas(32) int l_al0 = 77;
    const uint16_t *u16s = u"\u00e9\U0001F680";
    uint16_t u16arr[] = u"\u00e9\U0001F680";
    int iso_r = (5 bitand 3) + ((5 not_eq 3) and (3 < 5));
    printf("c11x=%d,%d|%04x,%04x,%04x,%zu|%d\n",
           l_al0, ((uintptr_t)&l_al0 % 32u) == 0u,
           u16s[0], u16s[1], u16s[2], sizeof(u16arr), iso_r);
    return 0;
}
