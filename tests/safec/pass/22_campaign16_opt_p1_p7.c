/* Campaign 16 M2: End-to-end differential runtime test for ARM64 -O2 passes P1-P7 */
#include <safec.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* P1: non-reassigned __single struct pointer + fixed array */
typedef struct BigState {
    uint64_t a, b, c, d, e, f, g, h;
    uint32_t regs[64];
} BigState;

static uint64_t sum_fields(const BigState *s, const BigState *t) {
    uint64_t acc = s->a + s->b + s->c + s->d + t->e + t->f + t->g + t->h;
    for (size_t i = 0; i < 16; i++) {
        acc += (uint64_t)s->regs[i] + (uint64_t)t->regs[i];
    }
    return acc;
}

/* P3: <= 16B register-returned struct helper inlining & return-temp elision */
typedef struct FmtInfo {
    uint64_t pixel_fmt;
    uint32_t bpp;
    bool is_depth;
    bool is_bc;
} FmtInfo;

static FmtInfo make_fmt(uint64_t pf, uint32_t bpp, bool d, bool bc) {
    FmtInfo r;
    r.pixel_fmt = pf;
    r.bpp = bpp;
    r.is_depth = d;
    r.is_bc = bc;
    return r;
}

static FmtInfo lookup_fmt(uint32_t code) {
    switch (code) {
        case 1: return make_fmt(70, 4, false, false);
        case 2: return make_fmt(80, 4, false, false);
        case 3: return make_fmt(90, 8, false, false);
        case 4: return make_fmt(115, 16, false, false);
        case 5: return make_fmt(130, 8, false, true);
        case 6: return make_fmt(252, 4, true, false);
        default: return make_fmt(0, 0, false, false);
    }
}

/* P2: sret direct-construct + switch-arm call-tail merging */
typedef struct DispatchOut {
    uint32_t kind;
    int32_t err;
    uint64_t reply_len;
    uint64_t meta[12];
} DispatchOut;

static uint64_t encode_err_hdr(uint8_t *__counted_by(cap) buf, size_t cap, int32_t err, uint64_t id) {
    if (cap >= 4) {
        buf[0] = (uint8_t)(err & 0xFF);
        buf[1] = (uint8_t)((id) & 0xFFu);
    }
    return (uint64_t)(uint32_t)(-err) + (id & 0xFFu);
}

static DispatchOut dispatch_op(uint32_t op, uint64_t id, uint8_t *__counted_by(cap) out, size_t cap) {
    DispatchOut d = { 0 };
    if (cap < 16) { d.kind = 1; return d; }
    switch (op) {
        case 1: d.reply_len = encode_err_hdr(out, cap, -2, id); return d;
        case 2: d.reply_len = encode_err_hdr(out, cap, -13, id); return d;
        case 3: d.reply_len = encode_err_hdr(out, cap, -17, id); return d;
        case 4: d.reply_len = encode_err_hdr(out, cap, -22, id); return d;
        default: d.reply_len = encode_err_hdr(out, cap, -38, id); return d;
    }
}

/* P5: disjoint switch-case stack-slot coloring */
static uint64_t sink_a(const uint64_t *__counted_by(n) p, size_t n) {
    return n >= 32 ? p[0] + p[31] * 3u + p[15] : 0u;
}

static uint64_t sink_b(const uint64_t *__counted_by(n) p, size_t n) {
    return n >= 32 ? p[0] * 5u + p[31] + p[1] : 0u;
}

static uint64_t handle_cmd(uint32_t op, uint64_t v) {
    switch (op) {
        case 1: { uint64_t a[32] = { 0 }; a[0] = v; a[31] = v + 1u; return sink_a(a, 32); }
        case 2: { uint64_t b[32] = { 0 }; b[0] = v + 2u; b[31] = v + 3u; return sink_b(b, 32); }
        case 3: { uint64_t c[32] = { 0 }; c[0] = v + 4u; c[31] = v + 5u; return sink_a(c, 32); }
        case 4: { uint64_t d[32] = { 0 }; d[0] = v + 6u; d[31] = v + 7u; return sink_b(d, 32); }
        default: return 999u;
    }
}

/* P1 + P7: LE byte-store merging (4x strb -> str w, 8x strb -> str x) */
static void put_u32_le(uint8_t *__counted_by(cap) dst, size_t cap, size_t off, uint32_t v) {
    if (cap < 4 || off > cap - 4) return;
    dst[off + 0] = (uint8_t)(v & 0xFFu);
    dst[off + 1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[off + 2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[off + 3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void put_u64_le(uint8_t *__counted_by(cap) dst, size_t cap, size_t off, uint64_t v) {
    if (cap < 8 || off > cap - 8) return;
    dst[off + 0] = (uint8_t)(v & 0xFFu);
    dst[off + 1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[off + 2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[off + 3] = (uint8_t)((v >> 24u) & 0xFFu);
    dst[off + 4] = (uint8_t)((v >> 32u) & 0xFFu);
    dst[off + 5] = (uint8_t)((v >> 40u) & 0xFFu);
    dst[off + 6] = (uint8_t)((v >> 48u) & 0xFFu);
    dst[off + 7] = (uint8_t)((v >> 56u) & 0xFFu);
}

static size_t serialize_regs(const uint32_t *__counted_by(nregs) regs, size_t nregs,
                             uint8_t *__counted_by(cap) out, size_t cap) {
    if (nregs > 64 || cap < nregs * 4 + 24) return 0;
    put_u32_le(out, cap, 0, 0x56504349u);
    put_u32_le(out, cap, 4, (uint32_t)nregs);
    put_u32_le(out, cap, 8, 1u);
    put_u32_le(out, cap, 12, 0u);
    put_u64_le(out, cap, 16, UINT64_C(0x0102030405060708));
    for (size_t i = 0; i < nregs; i++) {
        put_u32_le(out, cap, 24 + i * 4, regs[i]);
    }
    return 24 + nregs * 4;
}

/* P6: stp pairing + ubfx bit-test */
typedef struct Desc {
    uint64_t f0, f1, f2, f3, f4, f5, f6, f7;
    bool flag_a, flag_b, flag_c, flag_d;
} Desc;

static uint64_t consume_desc(const Desc *__single d) {
    uint64_t s = d->f0 + d->f1 + d->f2 + d->f3 + d->f4 + d->f5 + d->f6 + d->f7;
    s += (d->flag_a ? 1u : 0u) + (d->flag_b ? 2u : 0u) +
         (d->flag_c ? 4u : 0u) + (d->flag_d ? 8u : 0u);
    return s;
}

static uint64_t build_and_call(uint64_t base, uint32_t mask) {
    Desc d;
    d.f0 = base;       d.f1 = base + 1;
    d.f2 = base + 2;   d.f3 = base + 3;
    d.f4 = base + 4;   d.f5 = base + 5;
    d.f6 = base + 6;   d.f7 = base + 7;
    d.flag_a = (mask & 1u) != 0u;
    d.flag_b = (mask & 2u) != 0u;
    d.flag_c = (mask & 4u) != 0u;
    d.flag_d = (mask & 8u) != 0u;
    return consume_desc(&d);
}

/* P1 + P4: dominating null check elimination */
typedef struct _View Job {
    const uint8_t *__counted_by_or_null(a_len) _Nullable a; size_t a_len;
    const uint8_t *__counted_by_or_null(b_len) _Nullable b; size_t b_len;
    const uint8_t *__counted_by_or_null(c_len) _Nullable c; size_t c_len;
    uint64_t hash;
} Job;

static uint64_t sink3(const uint8_t *__counted_by(n) p, size_t n, uint64_t h) {
    for (size_t i = 0; i < n; i++) { h = h * 31u + p[i]; }
    return h;
}

static uint64_t run_job(const Job *__single j) {
    uint64_t h = j->hash;
    if (j->a != NULL && j->a_len > 0) h ^= sink3(j->a, j->a_len, h);
    if (j->b != NULL && j->b_len > 0) h ^= sink3(j->b, j->b_len, h);
    if (j->c != NULL && j->c_len > 0) h ^= sink3(j->c, j->c_len, h);
    return h;
}

int main(void) {
    BigState s = { 1, 2, 3, 4, 5, 6, 7, 8, { 0 } };
    BigState t = { 9, 10, 11, 12, 13, 14, 15, 16, { 0 } };
    for (uint32_t i = 0; i < 16; i++) { s.regs[i] = i * 3u; t.regs[i] = i * 7u + 1u; }
    uint64_t r1 = sum_fields(&s, &t);

    uint64_t r2 = 0;
    for (uint32_t c = 0; c <= 7; c++) {
        FmtInfo fi = lookup_fmt(c);
        r2 = r2 * 33u + fi.pixel_fmt + fi.bpp + (fi.is_depth ? 100u : 0u) + (fi.is_bc ? 200u : 0u);
    }

    uint8_t buf[64] = { 0 };
    uint64_t r3 = 0;
    for (uint32_t op = 0; op <= 5; op++) {
        DispatchOut d = dispatch_op(op, 42u + op, buf, sizeof(buf));
        r3 += d.kind * 1000u + d.reply_len + d.meta[0];
    }
    DispatchOut dshort = dispatch_op(1, 1, buf, 4);
    r3 += dshort.kind * 77u;

    uint64_t r4 = 0;
    for (uint32_t op = 1; op <= 5; op++) { r4 += handle_cmd(op, 10u * op); }

    uint32_t regs[4] = { 0x11223344u, 0x55667788u, 0x99aabbccu, 0xddeeff00u };
    uint8_t ser[64] = { 0 };
    size_t nser = serialize_regs(regs, 4, ser, sizeof(ser));
    uint64_t r5 = nser;
    for (size_t i = 0; i < nser; i++) { r5 = r5 * 131u + ser[i]; }

    uint64_t r6 = 0;
    for (uint32_t m = 0; m < 16; m++) { r6 += build_and_call(100u + m, m); }

    uint8_t d1[3] = { 1, 2, 3 };
    uint8_t d2[2] = { 9, 8 };
    Job jb = { d1, 3, NULL, 0, d2, 2, 0x1234u };
    uint64_t r7 = run_job(&jb);

    printf("r1=%llu r2=%llu r3=%llu r4=%llu r5=%llu r6=%llu r7=%llu\n",
           (unsigned long long)r1, (unsigned long long)r2, (unsigned long long)r3,
           (unsigned long long)r4, (unsigned long long)r5, (unsigned long long)r6,
           (unsigned long long)r7);
    return 0;
}
