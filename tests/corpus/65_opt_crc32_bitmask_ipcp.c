/* Differential regression test for Campaign 10+ optimizer additions:
 * - 8-step reflected IEEE & Castagnoli CRC-32 idiom recognition
 * - 3..16-way constant-equality OR-chain 64-bit bitmask folding (signed/unsigned/OOB)
 * - Intra-TU IPCP (constant scalar propagation into static helpers)
 * - Sliding-window unrolled load_elim + store-to-load forwarding
 * - Loop-triangle latch-before-header + extended-ADD fusion + depth-2 self-inlining */
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
static uint32_t crc32_ieee_buf(uint32_t init, const uint8_t *p, size_t n) {
    uint32_t crc = init;
    for (size_t i = 0u; i < n; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
        }
    }
    return crc;
}

__attribute__((noinline))
static uint32_t crc32_castagnoli_buf(uint32_t init, const uint8_t *p, size_t n) {
    uint32_t crc = init;
    for (size_t i = 0u; i < n; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82f63b78u) : (crc >> 1);
        }
    }
    return crc;
}

/* Character-set bitmask folding: signed char (including negative bytes!), span <= 63, span > 63 */
__attribute__((noinline))
static int classify_char(char c) {
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { return 1; }
    if (c == ',' || c == ':' || c == '[' || c == ']' || c == '{' || c == '}') { return 2; }
    if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u') { return 3; }
    return 0;
}

/* IPCP static helper with constant int & double params */
__attribute__((noinline))
static double ipcp_scale_window(const double *a, double *out, int n, double div_pow2) {
    double acc = 0.0;
    for (int i = 0; i < n; i++) {
        double v = a[i] / div_pow2;
        out[i] = v;
        acc += v;
    }
    return acc;
}

/* Sliding-window recurrence (exercises cross-iteration load_elim + store-to-load forward) */
__attribute__((noinline))
static uint32_t sliding_window_u32(uint32_t seed) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = seed ^ (uint32_t)(i * 2654435761u);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t a = w[i - 15];
        uint32_t b = w[i - 2];
        w[i] = ((a >> 7) | (a << 25)) ^ ((b >> 17) | (b << 15)) + w[i - 16] + w[i - 7];
    }
    uint32_t s = 0u;
    for (int i = 0; i < 64; i++) { s ^= w[i] + (uint32_t)i; }
    return s;
}

/* Depth-2 self-inlined tiny recursive function */
static int64_t tri_rec(int64_t n) {
    if (n <= 1) { return n + 1; }
    return tri_rec(n - 1) + tri_rec(n - 2);
}

int main(void) {
    uint8_t all_bytes[256];
    for (unsigned i = 0u; i < 256u; i++) { all_bytes[i] = (uint8_t)i; }
    uint32_t c_ieee = crc32_ieee_buf(0xffffffffu, all_bytes, 256u) ^ 0xffffffffu;
    uint32_t c_cast = crc32_castagnoli_buf(0x13579bdfu, all_bytes, 256u);

    /* Test all 256 signed char values including negative bytes -128..-1 */
    uint32_t cls_hash = 2166136261u;
    for (int v = -128; v < 128; v++) {
        cls_hash = (cls_hash ^ (uint32_t)classify_char((char)v)) * 16777619u;
    }

    double a[64], out[64];
    for (int i = 0; i < 64; i++) { a[i] = (double)(i * 3 - 40); }
    double sum = ipcp_scale_window(a, out, 64, 16.0);
    double sum2 = ipcp_scale_window(out, a, 64, 16.0);

    uint32_t sw = sliding_window_u32(0xdeadbeefu);
    int64_t tr = tri_rec(22);

    printf("crc=%08x/%08x cls=%08x ipcp=%.6f/%.6f sw=%08x tri=%lld\n",
           c_ieee, c_cast, cls_hash, sum, sum2, sw, (long long)tr);
    return 0;
}
