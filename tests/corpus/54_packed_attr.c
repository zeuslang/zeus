#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct __attribute__((packed)) P1 {
    char a;
    int b;
    short c;
    double d;
};

struct P2 {
    char a;
    int b;
    short c;
} __attribute__((packed));

typedef struct __attribute__((packed)) {
    uint8_t tag;
    uint64_t val;
    uint16_t flags;
} PTypedef;

struct PFieldPost {
    char a;
    int b __attribute__((packed));
    short c;
};

struct PFieldPre {
    char a;
    __attribute__((packed)) int b;
    short c;
};

struct UnpackedInner {
    char x;
    int y;
};

struct __attribute__((packed)) PNestedStruct {
    char a;
    struct UnpackedInner b;
};

struct PNestedField {
    char a;
    struct UnpackedInner b __attribute__((packed));
};

struct __attribute__((packed)) PAlignasOverride {
    char a;
    _Alignas(8) int b;
    char c;
};

struct __attribute__((packed)) PAlignedAttrOverride {
    char a;
    int b __attribute__((aligned(4)));
};

struct __attribute__((packed)) PBitfields1 {
    unsigned a : 5;
    unsigned b : 6;
    unsigned c : 22;
};

struct __attribute__((packed)) PBitfields2 {
    uint8_t a;
    uint32_t b : 12;
    uint32_t c : 12;
};

struct __attribute__((packed)) PBitfieldsTight {
    uint8_t a;
    int32_t b : 12;
};

struct __attribute__((packed)) PBitfieldsSpan {
    uint32_t a : 5;
    uint32_t b : 30;
};

struct __attribute__((packed, aligned(4))) PPackedAligned {
    char a;
    int b;
};

union __attribute__((packed)) UPacked {
    char a;
    int b;
    char c[5];
};

static struct P1 g_p1 = { 7, -123456, 30000, 3.25 };
static struct PBitfields1 g_bf1 = { 19u, 45u, 2718281u };
static struct PBitfieldsTight g_bft = { 0x5au, -777 };
static struct PBitfieldsSpan g_bfs = { 21u, 0x2abcdef1u };

static int sum_p2_val(struct P2 v) {
    return (int)v.a + v.b + (int)v.c;
}

static struct P2 make_p2(char a, int b, short c) {
    struct P2 r;
    r.a = a;
    r.b = b;
    r.c = c;
    return r;
}

int main(void) {
    printf("P1  sz=%zu al=%zu off=%zu,%zu,%zu,%zu\n",
           sizeof(struct P1), alignof(struct P1),
           offsetof(struct P1, a), offsetof(struct P1, b),
           offsetof(struct P1, c), offsetof(struct P1, d));
    printf("P2  sz=%zu al=%zu off=%zu,%zu,%zu\n",
           sizeof(struct P2), alignof(struct P2),
           offsetof(struct P2, a), offsetof(struct P2, b),
           offsetof(struct P2, c));
    printf("PT  sz=%zu al=%zu off=%zu,%zu,%zu\n",
           sizeof(PTypedef), alignof(PTypedef),
           offsetof(PTypedef, tag), offsetof(PTypedef, val),
           offsetof(PTypedef, flags));
    printf("PFP sz=%zu al=%zu off=%zu,%zu,%zu\n",
           sizeof(struct PFieldPost), alignof(struct PFieldPost),
           offsetof(struct PFieldPost, a), offsetof(struct PFieldPost, b),
           offsetof(struct PFieldPost, c));
    printf("PFR sz=%zu al=%zu off=%zu,%zu,%zu\n",
           sizeof(struct PFieldPre), alignof(struct PFieldPre),
           offsetof(struct PFieldPre, a), offsetof(struct PFieldPre, b),
           offsetof(struct PFieldPre, c));
    printf("PNS sz=%zu al=%zu off=%zu,%zu\n",
           sizeof(struct PNestedStruct), alignof(struct PNestedStruct),
           offsetof(struct PNestedStruct, a), offsetof(struct PNestedStruct, b));
    printf("PNF sz=%zu al=%zu off=%zu,%zu\n",
           sizeof(struct PNestedField), alignof(struct PNestedField),
           offsetof(struct PNestedField, a), offsetof(struct PNestedField, b));
    printf("PAO sz=%zu al=%zu off=%zu,%zu,%zu\n",
           sizeof(struct PAlignasOverride), alignof(struct PAlignasOverride),
           offsetof(struct PAlignasOverride, a), offsetof(struct PAlignasOverride, b),
           offsetof(struct PAlignasOverride, c));
    printf("PAA sz=%zu al=%zu off=%zu,%zu\n",
           sizeof(struct PAlignedAttrOverride), alignof(struct PAlignedAttrOverride),
           offsetof(struct PAlignedAttrOverride, a), offsetof(struct PAlignedAttrOverride, b));
    printf("BF  sz=%zu,%zu,%zu,%zu al=%zu,%zu,%zu,%zu\n",
           sizeof(struct PBitfields1), sizeof(struct PBitfields2),
           sizeof(struct PBitfieldsTight), sizeof(struct PBitfieldsSpan),
           alignof(struct PBitfields1), alignof(struct PBitfields2),
           alignof(struct PBitfieldsTight), alignof(struct PBitfieldsSpan));
    printf("PPA sz=%zu al=%zu off=%zu,%zu\n",
           sizeof(struct PPackedAligned), alignof(struct PPackedAligned),
           offsetof(struct PPackedAligned, a), offsetof(struct PPackedAligned, b));
    printf("UP  sz=%zu al=%zu\n", sizeof(union UPacked), alignof(union UPacked));

    /* Runtime unaligned accesses, array of packed structs, pass/return by value */
    struct P1 arr[3];
    for (int i = 0; i < 3; i++) {
        arr[i].a = (char)(i + 10);
        arr[i].b = 100000 * (i + 1) - 7;
        arr[i].c = (short)(i * 300 - 50);
        arr[i].d = 1.5 * (double)(i + 1);
    }
    printf("G1  %d %d %d %.2f\n", (int)g_p1.a, g_p1.b, (int)g_p1.c, g_p1.d);
    printf("A1  %d %d %d %.2f\n", (int)arr[1].a, arr[1].b, (int)arr[1].c, arr[1].d);

    struct P2 p2 = make_p2(5, 1000000, -123);
    printf("P2V %d\n", sum_p2_val(p2));

    /* Packed bitfield runtime + static init + mutation */
    printf("BFG %u %u %u | %u %d | %u %u\n",
           g_bf1.a, g_bf1.b, g_bf1.c,
           (unsigned)g_bft.a, (int)g_bft.b,
           g_bfs.a, g_bfs.b);

    struct PBitfieldsSpan s;
    s.a = 17u;
    s.b = 0x35555555u;
    s.a += 3u;
    s.b -= 5u;
    struct PBitfieldsTight t[2];
    t[0].a = 0x11u;
    t[0].b = -1000;
    t[1].a = 0x22u;
    t[1].b = 1000;
    printf("BFR %u %u | %u %d %u %d\n",
           s.a, s.b, (unsigned)t[0].a, (int)t[0].b, (unsigned)t[1].a, (int)t[1].b);
    return 0;
}
