/* Campaign 14 (ZEUS-044): SROA, compound-literal scalarization, sret NRVO (incl. aliasing
 * safety), small Safe C helper inlining, multi-block shrink-wrapping, and regalloc tuning. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef struct MtlFmtInfo {
    uint32_t mtl_fmt;
    uint32_t bpp;
    uint32_t block_w;
    uint32_t block_h;
    uint32_t flags;
    uint32_t swizzle;
} MtlFmtInfo;

static MtlFmtInfo dxgi_to_pixel_format(uint32_t dxgi) {
    switch (dxgi) {
        case 2:  return (MtlFmtInfo){ 125u, 16u, 1u, 1u, 1u, 0u };
        case 3:  return (MtlFmtInfo){ 124u, 16u, 1u, 1u, 0u, 0u };
        case 4:  return (MtlFmtInfo){ 123u, 16u, 1u, 1u, 0u, 0u };
        case 10: return (MtlFmtInfo){ 115u,  8u, 1u, 1u, 1u, 0u };
        case 11: return (MtlFmtInfo){ 110u,  8u, 1u, 1u, 0u, 0u };
        case 12: return (MtlFmtInfo){ 113u,  8u, 1u, 1u, 0u, 0u };
        case 13: return (MtlFmtInfo){ 112u,  8u, 1u, 1u, 0u, 0u };
        case 14: return (MtlFmtInfo){ 114u,  8u, 1u, 1u, 0u, 0u };
        case 16: return (MtlFmtInfo){ 105u,  8u, 1u, 1u, 1u, 0u };
        case 17: return (MtlFmtInfo){ 104u,  8u, 1u, 1u, 0u, 0u };
        case 18: return (MtlFmtInfo){ 103u,  8u, 1u, 1u, 0u, 0u };
        case 24: return (MtlFmtInfo){  90u,  4u, 1u, 1u, 1u, 0u };
        case 26: return (MtlFmtInfo){  92u,  4u, 1u, 1u, 1u, 0u };
        case 28: return (MtlFmtInfo){  70u,  4u, 1u, 1u, 1u, 0u };
        case 29: return (MtlFmtInfo){  71u,  4u, 1u, 1u, 2u, 0u };
        case 30: return (MtlFmtInfo){  73u,  4u, 1u, 1u, 0u, 0u };
        case 31: return (MtlFmtInfo){  72u,  4u, 1u, 1u, 0u, 0u };
        case 32: return (MtlFmtInfo){  74u,  4u, 1u, 1u, 0u, 0u };
        case 34: return (MtlFmtInfo){  65u,  4u, 1u, 1u, 1u, 0u };
        case 35: return (MtlFmtInfo){  60u,  4u, 1u, 1u, 0u, 0u };
        case 36: return (MtlFmtInfo){  63u,  4u, 1u, 1u, 0u, 0u };
        case 37: return (MtlFmtInfo){  62u,  4u, 1u, 1u, 0u, 0u };
        case 38: return (MtlFmtInfo){  64u,  4u, 1u, 1u, 0u, 0u };
        case 40: return (MtlFmtInfo){ 252u,  4u, 1u, 1u, 4u, 0u };
        case 41: return (MtlFmtInfo){  55u,  4u, 1u, 1u, 1u, 0u };
        case 42: return (MtlFmtInfo){  54u,  4u, 1u, 1u, 0u, 0u };
        case 43: return (MtlFmtInfo){  53u,  4u, 1u, 1u, 0u, 0u };
        case 71: return (MtlFmtInfo){ 130u,  8u, 4u, 4u, 8u, 1u };
        case 72: return (MtlFmtInfo){ 131u,  8u, 4u, 4u, 10u, 1u };
        case 87: return (MtlFmtInfo){  80u,  4u, 1u, 1u, 1u, 2u };
        default: return (MtlFmtInfo){   0u,  0u, 0u, 0u, 0u, 0u };
    }
}

typedef struct EsrDecoded {
    uint32_t ec;
    uint32_t il;
    uint32_t iss;
    uint32_t is_write;
    uint32_t sas;
    uint32_t srt;
    uint32_t sf;
    uint32_t cm;
} EsrDecoded;

static EsrDecoded esr_decode(uint64_t esr) {
    EsrDecoded d = { 0 };
    d.ec = (uint32_t)((esr >> 26) & 0x3fu);
    d.il = (uint32_t)((esr >> 25) & 1u);
    d.iss = (uint32_t)(esr & 0x1ffffffu);
    if (d.ec == 0x24u || d.ec == 0x25u) {
        d.is_write = (uint32_t)((esr >> 6) & 1u);
        d.sas = (uint32_t)((esr >> 22) & 3u);
        d.srt = (uint32_t)((esr >> 16) & 0x1fu);
        d.sf = (uint32_t)((esr >> 15) & 1u);
        d.cm = (uint32_t)((esr >> 8) & 1u);
    }
    return d;
}

/* Aliasing soundness guard: caller passes &s while assigning return value back to s! */
static EsrDecoded esr_rotate_alias(const EsrDecoded *in) {
    EsrDecoded out = { 0 };
    out.ec = in->cm + 1u;
    out.il = in->ec + 2u;
    out.iss = in->il + 3u;
    out.is_write = in->iss + 4u;
    out.sas = in->is_write + 5u;
    out.srt = in->sas + 6u;
    out.sf = in->srt + 7u;
    out.cm = in->sf + 8u;
    return out;
}

/* Zero-store-splitting SROA: { 0 } + memset initialized local aggregates promoted to SSA */
static uint64_t sroa_zero_split_test(uint32_t n) {
    uint64_t acc = 0u;
    for (uint32_t i = 0u; i < n; i++) {
        MtlFmtInfo tmp = { 0 };
        tmp.mtl_fmt = i * 3u + 1u;
        tmp.bpp = (i & 3u) + 1u;
        tmp.flags = (i & 1u) ? 7u : 2u;
        if ((i & 2u) != 0u) {
            tmp.swizzle = tmp.mtl_fmt ^ tmp.bpp;
        }
        MtlFmtInfo z2;
        memset(&z2, 0, sizeof(z2));
        z2.block_w = tmp.bpp;
        z2.block_h = tmp.flags;
        acc += (uint64_t)tmp.mtl_fmt + (uint64_t)tmp.swizzle +
               (uint64_t)z2.block_w * (uint64_t)z2.block_h;
    }
    return acc;
}

/* High-register-pressure inner loop (tests max_loop_depth spill priority & constant remat) */
static uint64_t high_pressure_loop(const uint32_t *a, size_t n, uint32_t seed) {
    uint64_t s0 = seed + 1u, s1 = seed + 3u, s2 = seed + 5u, s3 = seed + 7u;
    uint64_t s4 = seed + 11u, s5 = seed + 13u, s6 = seed + 17u, s7 = seed + 19u;
    for (size_t i = 0u; i < n; i++) {
        uint64_t v = a[i];
        s0 += (v ^ 0x11111111u) + s7;
        s1 += (v ^ 0x22222222u) + s0;
        s2 += (v ^ 0x33333333u) + s1;
        s3 += (v ^ 0x44444444u) + s2;
        s4 += (v ^ 0x55555555u) + s3;
        s5 += (v ^ 0x66666666u) + s4;
        s6 += (v ^ 0x77777777u) + s5;
        s7 += (v ^ 0x88888888u) + s6;
    }
    return s0 ^ s1 ^ s2 ^ s3 ^ s4 ^ s5 ^ s6 ^ s7;
}

int main(void) {
    uint64_t fmt_sum = 0u;
    for (uint32_t d = 0u; d < 96u; d++) {
        MtlFmtInfo f = dxgi_to_pixel_format(d);
        fmt_sum = fmt_sum * 31u + f.mtl_fmt + f.bpp * 3u + f.block_w * 7u +
                  f.block_h * 11u + f.flags * 13u + f.swizzle * 17u;
    }

    EsrDecoded e1 = esr_decode(0x92000047ULL);
    EsrDecoded e2 = esr_decode(0x56000001ULL);
    EsrDecoded e3 = e1;
    e3 = esr_rotate_alias(&e3); /* Self-aliasing sret call MUST preserve original e3 reads! */

    uint64_t sroa_sum = sroa_zero_split_test(64u);

    uint32_t arr[32];
    for (uint32_t i = 0u; i < 32u; i++) { arr[i] = i * 2654435761u; }
    uint64_t hp = high_pressure_loop(arr, 32u, 42u);

    printf("c14:%llu,%u,%u,%u,%u,%u,%u,%u,%u,%llu,%llu\n",
           (unsigned long long)fmt_sum,
           e1.ec, e1.is_write, e1.sas, e1.srt,
           e2.ec, e2.is_write,
           e3.il, e3.is_write,
           (unsigned long long)sroa_sum,
           (unsigned long long)hp);
    return 0;
}
