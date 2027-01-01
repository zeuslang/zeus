/* Campaign 5 permanent regression & stress suite:
 *  - Csmith-derived packed-struct bitfields, unions, volatile pointer chains,
 *    64-bit safe arithmetic, float/int edge conversions, and Campaign 5
 *    optimizer/codegen/LTO regressions. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct PackedBf {
    int8_t a;
    signed bf1 : 7;
    unsigned bf2 : 11;
    uint32_t c;
} PackedBf;
#pragma pack(pop)

typedef union MixU {
    int32_t i;
    uint16_t u16;
    struct {
        signed b0 : 5;
        unsigned b1 : 9;
    } bf;
} MixU;

static uint32_t crc32_step(uint32_t crc, uint32_t val) {
    crc ^= val;
    for (int i = 0; i < 8; i++) {
        if (crc & 1u) {
            crc = (crc >> 1) ^ 0xedb88320u;
        } else {
            crc >>= 1;
        }
    }
    return crc;
}

static uint32_t test_csmith_packed_union_vol(void) {
    PackedBf s = { -17, -41, 1523u, 0x12345678u };
    volatile PackedBf *vp = &s;
    MixU u;
    u.i = 0;
    u.bf.b0 = -13;
    u.bf.b1 = 411u;

    int32_t x = (int32_t)vp->a + (int32_t)vp->bf1 + (int32_t)vp->bf2 + (int32_t)u.bf.b0 + (int32_t)u.bf.b1;
    uint32_t crc = 0xffffffffu;
    crc = crc32_step(crc, (uint32_t)x);
    crc = crc32_step(crc, vp->c);
    crc = crc32_step(crc, (uint32_t)sizeof(PackedBf));
    return crc ^ 0xffffffffu;
}

/* Counted loops with select predication, strided access, and reductions (C5-M1 targets) */
static int32_t test_predicated_select_loop(const int32_t *a, const int32_t *b, int32_t *out, int n) {
    int32_t sum = 0;
    for (int i = 0; i < n; i++) {
        int32_t v = (a[i] > b[i]) ? (a[i] - b[i]) : (b[i] - a[i]);
        out[i] = v;
        sum += v;
    }
    return sum;
}

static double test_f64_min_max_dot(const double *a, const double *b, int n, double *out_min, double *out_max) {
    double mn = a[0];
    double mx = a[0];
    double dot = 0.0;
    for (int i = 0; i < n; i++) {
        double v = a[i];
        if (v < mn) { mn = v; }
        if (v > mx) { mx = v; }
        dot += v * b[i];
    }
    *out_min = mn;
    *out_max = mx;
    return dot;
}

static int64_t test_multi_store_loop(int32_t *dst1, int32_t *dst2, const int32_t *src, int n) {
    for (int i = 0; i < n; i++) {
        int32_t v = src[i];
        dst1[i] = v * 3 + 1;
        dst2[i] = v * 5 - 2;
    }
    int64_t acc = 0;
    for (int i = 0; i < n; i++) {
        acc += (int64_t)dst1[i] + (int64_t)dst2[i];
    }
    return acc;
}

int main(void) {
    uint32_t c1 = test_csmith_packed_union_vol();

    int32_t a[67], b[67], out[67], d1[67], d2[67];
    double da[67], db[67];
    for (int i = 0; i < 67; i++) {
        a[i] = (i * 17 - 500);
        b[i] = (i * 11 - 300);
        da[i] = (double)((i * 7) % 31 - 15) * 0.25;
        db[i] = (double)((i * 5) % 29 - 14) * 0.5;
    }
    int32_t ps = test_predicated_select_loop(a, b, out, 67);
    double mn = 0.0, mx = 0.0;
    double dot = test_f64_min_max_dot(da, db, 67, &mn, &mx);
    int64_t ms = test_multi_store_loop(d1, d2, a, 67);
    /* Aliasing overlap test: dst1 overlaps src by 1 element */
    int32_t ov[32];
    for (int i = 0; i < 32; i++) { ov[i] = i + 1; }
    int32_t ov_sum = test_predicated_select_loop(ov, ov + 1, ov + 1, 30);

    /* C11 <inttypes.h> strtoimax / strtoumax / imaxabs regression (exposed by upstream Git) */
    char *ep1 = NULL, *ep2 = NULL;
    intmax_t iv = strtoimax("-1234567", &ep1, 10);
    uintmax_t uv = strtoumax("0x1a2b", &ep2, 16);
    intmax_t av = imaxabs(iv);

    printf("c5_reg: c1=%08x ps=%d dot=%.2f mn=%.2f mx=%.2f ms=%lld ov=%d imax=%lld umax=%llu\n",
           c1, ps, dot, mn, mx, (long long)ms, ov_sum, (long long)av, (unsigned long long)uv);
    return 0;
}
