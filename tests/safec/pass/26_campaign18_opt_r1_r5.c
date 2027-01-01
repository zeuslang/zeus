/* Campaign 18 M2: End-to-end differential tests for ARM64 -O2 passes P8-P12 (C18-R1..C18-R5) */
#include <safec.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* ---- C18-R1 (P8): Owned nested linked-list teardown without wide-ptr synthesis ---- */
static _Thread_local uint64_t g_released_sum = 0u;
static _Thread_local uint32_t g_released_cnt = 0u;

static void release_handle(uint64_t h) {
    g_released_sum += h;
    g_released_cnt += 1u;
}

typedef struct SubObj {
    uint64_t handle;
    struct SubObj *_Owned _Nullable next;
} SubObj;

typedef struct Node {
    uint64_t handle;
    SubObj *_Owned _Nullable subs;
    uint8_t pad[1024];
    struct Node *_Owned _Nullable next;
} Node;

static void destroy_nodes(Node *_Owned _Nullable head) {
    Node *_Owned _Nullable cur = _Take(head);
    while (cur != NULL) {
        Node *_Owned _Nullable nx = _Take(cur->next);
        SubObj *_Owned _Nullable s = _Take(cur->subs);
        while (s != NULL) {
            SubObj *_Owned _Nullable sn = _Take(s->next);
            release_handle(s->handle);
            free(_Take(s));
            s = _Take(sn);
        }
        release_handle(cur->handle);
        free(_Take(cur));
        cur = _Take(nx);
    }
}

/* ---- C18-R2 (P9): Pure-constant dense switch -> .rodata LUT (Pattern A + Pattern B + signed/wide) ---- */
static uint8_t keycode_to_hid(uint16_t kc) {
    switch (kc) {
        case 1: return 0x29; case 2: return 0x1e; case 3: return 0x1f; case 4: return 0x20;
        case 5: return 0x21; case 6: return 0x22; case 7: return 0x23; case 8: return 0x24;
        case 9: return 0x25; case 10: return 0x26; case 11: return 0x27; case 12: return 0x2d;
        case 13: return 0x2e; case 14: return 0x2a; case 15: return 0x2b; case 16: return 0x14;
        case 17: return 0x1a; case 18: return 0x08; case 19: return 0x15; case 20: return 0x17;
        case 21: return 0x1c; case 22: return 0x18; case 23: return 0x0c; case 24: return 0x12;
        case 25: return 0x13; case 26: return 0x2f; case 27: return 0x30; case 28: return 0x28;
        case 30: return 0x04; case 31: return 0x16; case 32: return 0x07; case 33: return 0x09;
        case 34: return 0x0a; case 35: return 0x0b; case 36: return 0x0d; case 37: return 0x0e;
        case 38: return 0x0f; case 39: return 0x33; case 40: return 0x34;
        default: return 0u;
    }
}

/* Pattern B (single-PHI merge) + negative base + signed int16_t values + holes */
static int32_t signed_lut_phi(int32_t code, int32_t bias) {
    int32_t v = -777;
    switch (code) {
        case -3: v = -300; break;
        case -2: v = 12; break;
        case -1: v = -1; break;
        case 0:  v = 0; break;
        case 2:  v = 1024; break;
        case 3:  v = -512; break;
        case 4:  v = 32767; break;
        default: v = -777; break;
    }
    return v + bias;
}

/* 64-bit constant LUT */
static uint64_t wide64_lut(uint32_t k) {
    switch (k) {
        case 10u: return UINT64_C(0x1122334455667788);
        case 11u: return UINT64_C(0x99aabbccddeeff00);
        case 12u: return UINT64_C(0xdeadbeefcafebabe);
        case 13u: return UINT64_C(0x0123456789abcdef);
        default:  return UINT64_C(0xffffffff00000001);
    }
}

/* ---- C18-R3 (P10): Mixed-return sret NRVO + sibling tail-call sret forwarding ---- */
typedef struct BigRes {
    int err;
    uint64_t a, b, c, d, e, f, g, h, i, j, k, l, m;
} BigRes;

static BigRes make_a(uint64_t id, const uint8_t *__counted_by(len) buf, size_t len) {
    BigRes r = {0};
    r.err = 10;
    r.a = id + (uint64_t)len;
    r.b = (len > 0u) ? (uint64_t)buf[0] : 0u;
    r.m = 101u;
    return r;
}

static BigRes make_b(uint64_t id, const uint8_t *__counted_by(len) buf, size_t len) {
    BigRes r = {0};
    r.err = 20;
    r.a = id * 2u + (uint64_t)len;
    r.c = (len > 1u) ? (uint64_t)buf[1] : 0u;
    r.m = 202u;
    return r;
}

static BigRes make_c(uint64_t id, const uint8_t *__counted_by(len) buf, size_t len) {
    BigRes r = {0};
    r.err = 30;
    r.a = id ^ (uint64_t)len;
    r.d = (len > 2u) ? (uint64_t)buf[2] : 0u;
    r.m = 303u;
    return r;
}

static uint64_t make_err_code(const uint8_t *__counted_by(len) buf, size_t len, int code, uint64_t id) {
    uint64_t acc = (uint64_t)(uint32_t)(-code) * 100u + id + (uint64_t)len;
    if (len > 0u) { acc += (uint64_t)buf[0]; }
    return acc;
}

static BigRes dispatch_mixed(uint32_t op, uint64_t id, const uint8_t *__counted_by(len) buf, size_t len) {
    BigRes r = {0};
    if (len < 16u || id == 0u) { r.err = 1; return r; }
    switch (op) {
        case 1u: return make_a(id, buf, len);
        case 2u: return make_b(id, buf, len);
        case 3u: return make_c(id, buf, len);
        case 4u: r.a = make_err_code(buf, len, -2, id); return r;
        case 5u: r.a = make_err_code(buf, len, -13, id); return r;
        case 6u: r.a = make_err_code(buf, len, -22, id); return r;
        default: r.a = make_err_code(buf, len, -38, id); return r;
    }
}

/* ---- C18-R4 (P11): Shifted subtracted-bound interval propagation ---- */
typedef struct Rect { uint32_t x, y, w, h; } Rect;
typedef struct Box { uint32_t x, y, z, w, h, d; } Box;
typedef struct Cmd { uint32_t kind, res, fmt; Rect r; Box box; uint64_t off; } Cmd;

static uint32_t rd32(const uint8_t *__counted_by(len) b, size_t len, size_t off) {
    if (len < 4u || off > len - 4u) return 0u;
    return (uint32_t)b[off] | ((uint32_t)b[off + 1u] << 8u)
         | ((uint32_t)b[off + 2u] << 16u) | ((uint32_t)b[off + 3u] << 24u);
}

static uint64_t rd64(const uint8_t *__counted_by(len) b, size_t len, size_t off) {
    if (len < 8u || off > len - 8u) return 0u;
    uint32_t lo = rd32(b, len, off);
    uint32_t hi = rd32(b, len, off + 4u);
    return (uint64_t)lo | ((uint64_t)hi << 32u);
}

static bool parse_rect(const uint8_t *__counted_by(len) b, size_t len, size_t off, Rect *__single r) {
    if (len < 16u || off > len - 16u) return false;
    r->x = rd32(b, len, off);       r->y = rd32(b, len, off + 4u);
    r->w = rd32(b, len, off + 8u);  r->h = rd32(b, len, off + 12u);
    return true;
}

static bool parse_box(const uint8_t *__counted_by(len) b, size_t len, size_t off, Box *__single bx) {
    if (len < 24u || off > len - 24u) return false;
    bx->x = rd32(b, len, off);       bx->y = rd32(b, len, off + 4u);
    bx->z = rd32(b, len, off + 8u);  bx->w = rd32(b, len, off + 12u);
    bx->h = rd32(b, len, off + 16u); bx->d = rd32(b, len, off + 20u);
    return true;
}

static bool parse_cmd(const uint8_t *__counted_by(len) b, size_t len, Cmd *__single out) {
    if (len < 24u) return false;
    uint32_t op = rd32(b, len, 0u);
    out->kind = op;
    switch (op) {
        case 1u:
            if (len < 48u) return false;
            out->res = rd32(b, len, 24u);
            out->fmt = rd32(b, len, 28u);
            return parse_rect(b, len, 32u, &out->r);
        case 2u:
            if (len < 64u) return false;
            out->res = rd32(b, len, 24u);
            out->off = rd64(b, len, 32u);
            return parse_box(b, len, 40u, &out->box);
        default:
            return false;
    }
}

/* ---- C18-R5 (P12): Byte-fill loop idiom + RO >16B struct param copy elision + load CSE ---- */
typedef struct Hdr24 {
    uint32_t type, flags;
    uint64_t fence_id;
    uint32_t ctx_id;
    uint8_t ring_idx;
} Hdr24;

static size_t zero_and_encode(Hdr24 hdr, uint8_t *__counted_by(cap) dst, size_t cap) {
    if (cap < 128u) return 0u;
    for (size_t i = 0u; i < 128u; i++) {
        dst[i] = 0u;
    }
    dst[0] = (uint8_t)(hdr.type & 0xffu);
    dst[1] = (uint8_t)((hdr.type >> 8u) & 0xffu);
    dst[2] = (uint8_t)((hdr.type >> 16u) & 0xffu);
    dst[3] = (uint8_t)((hdr.type >> 24u) & 0xffu);
    dst[4] = hdr.ring_idx;
    return 128u;
}

/* Non-zero byte fill + unaligned 37-byte count + mutated >16B param (must NOT clobber caller!) */
static uint32_t fill_37_and_mutate_param(Hdr24 hdr, uint8_t *__counted_by(cap) dst, size_t cap) {
    if (cap < 40u) return 0u;
    for (size_t i = 0u; i < 37u; i++) {
        dst[i] = 0x5au;
    }
    hdr.type ^= 0xffffffffu;
    return hdr.type + (uint32_t)dst[0] + (uint32_t)dst[36];
}

static uint32_t checksum_bytes(const uint8_t *__counted_by(n) p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < n; i++) {
        h = (h ^ (uint32_t)p[i]) * 16777619u;
    }
    return h;
}

int main(void) {
    /* 1. Test C18-R1 */
    Node *_Owned _Nullable n1 = calloc(1u, sizeof(Node));
    Node *_Owned _Nullable n2 = calloc(1u, sizeof(Node));
    SubObj *_Owned _Nullable s1 = calloc(1u, sizeof(SubObj));
    SubObj *_Owned _Nullable s2 = calloc(1u, sizeof(SubObj));
    if (n1 == NULL || n2 == NULL || s1 == NULL || s2 == NULL) {
        free(_Take(n1)); free(_Take(n2)); free(_Take(s1)); free(_Take(s2));
        return 1;
    }
    s2->handle = 1002u; s2->next = NULL;
    s1->handle = 1001u; s1->next = _Take(s2);
    n2->handle = 2002u; n2->subs = NULL; n2->next = NULL;
    n1->handle = 2001u; n1->subs = _Take(s1); n1->next = _Take(n2);
    destroy_nodes(_Take(n1));
    destroy_nodes(NULL);

    /* 2. Test C18-R2 (Pattern A, Pattern B signed+holes, 64-bit) */
    uint32_t lut_sum = 0u;
    for (uint16_t kc = 0u; kc < 45u; kc++) {
        lut_sum = lut_sum * 31u + (uint32_t)keycode_to_hid(kc);
    }
    int32_t s_sum = 0;
    for (int32_t c = -5; c <= 6; c++) {
        s_sum += signed_lut_phi(c, c * 3);
    }
    uint64_t w64 = wide64_lut(9u);
    w64 ^= wide64_lut(10u);
    w64 ^= wide64_lut(11u);
    w64 ^= wide64_lut(12u);
    w64 ^= wide64_lut(13u);
    w64 ^= wide64_lut(14u);

    /* 3. Test C18-R3 (all 8 dispatch paths) */
    uint8_t dbuf[20];
    for (size_t i = 0u; i < 20u; i++) { dbuf[i] = (uint8_t)(i + 3u); }
    uint64_t d_acc = 0u;
    for (uint32_t op = 0u; op <= 7u; op++) {
        BigRes r = dispatch_mixed(op, 7u, dbuf, 20u);
        d_acc = d_acc * 131u + (uint64_t)(uint32_t)r.err + r.a + r.b + r.c + r.d + r.m;
    }
    BigRes r_short = dispatch_mixed(1u, 7u, dbuf, 8u);
    BigRes r_zero = dispatch_mixed(1u, 0u, dbuf, 20u);
    d_acc += (uint64_t)(uint32_t)r_short.err * 10u + (uint64_t)(uint32_t)r_zero.err;

    /* 4. Test C18-R4 */
    uint8_t cbuf[64];
    for (size_t i = 0u; i < 64u; i++) { cbuf[i] = (uint8_t)(i * 7u + 1u); }
    cbuf[0] = 1u; cbuf[1] = 0u; cbuf[2] = 0u; cbuf[3] = 0u;
    Cmd c1 = {0};
    bool ok1_short = parse_cmd(cbuf, 47u, &c1);
    bool ok1 = parse_cmd(cbuf, 48u, &c1);
    cbuf[0] = 2u;
    Cmd c2 = {0};
    bool ok2_short = parse_cmd(cbuf, 63u, &c2);
    bool ok2 = parse_cmd(cbuf, 64u, &c2);

    /* 5. Test C18-R5 */
    Hdr24 hdr;
    hdr.type = 0x12345678u;
    hdr.flags = 0x99u;
    hdr.fence_id = UINT64_C(0xabcdef0123456789);
    hdr.ctx_id = 42u;
    hdr.ring_idx = 0x7eu;
    uint8_t out[132];
    for (size_t i = 0u; i < 132u; i++) { out[i] = 0xffu; }
    size_t n0 = zero_and_encode(hdr, out, 64u);
    size_t n128 = zero_and_encode(hdr, out, 128u);
    uint32_t cs128 = checksum_bytes(out, 132u);
    uint8_t out37[40];
    for (size_t i = 0u; i < 40u; i++) { out37[i] = 0x11u; }
    uint32_t fm = fill_37_and_mutate_param(hdr, out37, 40u);
    uint32_t cs37 = checksum_bytes(out37, 40u);

    printf("R1:%u:%llu R2:%u:%d:%llu R3:%llu R4:%d:%d:%u:%u:%d:%d:%llu:%u R5:%zu:%zu:%u:%u:%u:%u\n",
           g_released_cnt, (unsigned long long)g_released_sum,
           lut_sum, s_sum, (unsigned long long)w64,
           (unsigned long long)d_acc,
           (int)ok1_short, (int)ok1, c1.res + c1.fmt, c1.r.x + c1.r.y + c1.r.w + c1.r.h,
           (int)ok2_short, (int)ok2, (unsigned long long)c2.off,
           c2.box.x + c2.box.y + c2.box.z + c2.box.w + c2.box.h + c2.box.d,
           n0, n128, cs128, fm, cs37, hdr.type);
    return 0;
}
