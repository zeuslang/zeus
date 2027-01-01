_Pragma("once")
#include <limits.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* N1570 §6.2.7p3: composite type merging across redeclarations */
extern int g_arr[];
int g_arr[5] = { 1, 2, 3, 4, 5 };
extern int g_arr[];
_Static_assert(sizeof(g_arr) == 5u * sizeof(int), "6.2.7p3 array merge");

extern int (*g_pa)[];
int (*g_pa)[4];
_Static_assert(sizeof(*g_pa) == 4u * sizeof(int), "6.2.7p3 ptr-to-array merge");

/* N1570 §6.2.1p7 / WG14 DR345: prototype parameter scope begins per declarator */
static int dr345_fn(long double f, char (*a)[10 * sizeof(f)]) {
    _Static_assert(sizeof(*a) == 10u * sizeof(long double), "DR345 param scope");
    (void)f;
    (void)a;
    return (int)sizeof(*a);
}

/* N1570 §6.7.2.2p4 / WG14 DR230: enum compatible with underlying int type */
enum PosEnum { PE_MAX = INT_MAX };
enum NegEnum { NE_NEG = -1, NE_POS = 1 };

/* N1570 §6.6p6 / WG14 DR263: pure builtin ICE folding */
_Static_assert(__builtin_popcount(0) == 0, "DR263 popcount 0");
_Static_assert(__builtin_popcount(0x5555u) == 8, "popcount 0x5555");
_Static_assert(__builtin_bswap16(0x1234u) == 0x3412u, "bswap16 ICE");
_Static_assert(__builtin_bswap32(0x12345678u) == 0x78563412u, "bswap32 ICE");

/* N1570 §6.3.1.1p2: bit-field and narrow integer promotions */
struct BfProm {
    unsigned int small_u : 5;
    unsigned int full_u : 32;
};

/* N1570 §6.7.5p6: _Alignas(0) has no effect */
_Alignas(0) int g_al0 = 17;

/* N1570 §6.5.3.4p1 / WG14 DR010: typedef incomplete array not mutated by object init */
typedef int IncArr[];
static IncArr g_ia1 = { 10 };
static IncArr g_ia2 = { 10, 20, 30 };
_Static_assert(sizeof(g_ia1) == sizeof(int), "DR010 ia1");
_Static_assert(sizeof(g_ia2) == 3u * sizeof(int), "DR010 ia2");

/* N1570 §6.10.3.4: Prosser hide-set mutual recursion */
#define PM_F(x) ((x) + PM_G(x))
#define PM_G(x) PM_F(x)
static int (PM_F)(int v) { return v + 1; }

/* N1570 §6.10.9: macro-generated _Pragma */
#define DO_PRAGMA(x) _Pragma(#x)
DO_PRAGMA(once)

int main(void) {
    enum PosEnum pe = PE_MAX;
    enum NegEnum ne = NE_NEG;
    int g_pe = _Generic(pe, int: 1, unsigned int: 2, default: 0);
    int g_ne = _Generic(ne, int: 1, unsigned int: 2, default: 0);
    if (g_pe == 0 || g_ne != 1) { return 1; }

    struct BfProm bf = { 3u, 7u };
    int bf_ok = _Generic(+bf.small_u, int: 1, default: 0) &&
                _Generic(+bf.full_u, unsigned int: 1, default: 0);
    if (!bf_ok) { return 2; }

    int x = 1;
    int *p = &x;
    int tern_ok = _Generic(1 ? p : (void *)0, int *: 1, default: 0) &&
                  _Generic(1 ? p : (const void *)0, const void *: 1, default: 0);
    if (!tern_ok) { return 3; }

    int dr = dr345_fn(1.0L, (void *)0);
    int hs = PM_F(5);
    if (hs != 11) { return 4; }

    /* N1570 §6.4.4.1p5: decimal vs hex constant typing */
    int dec_ok = _Generic(2147483648, long: 1, long long: 1, default: 0);
    int hex_ok = _Generic(0x80000000, unsigned int: 1, default: 0);
    if (!dec_ok || !hex_ok) { return 5; }

    /* N1570 §5.1.1.2p2: line splicing inside identifier & string */
    int spl\
iced = 9;
    const char *ss = "he\
llo";
    if (spliced != 9 || strcmp(ss, "hello") != 0) { return 6; }

    printf("n1570_audit OK dr345=%d al0=%d ia=%zu,%zu hs=%d\n",
           dr, g_al0, sizeof(g_ia1), sizeof(g_ia2), hs);
    return 0;
}
