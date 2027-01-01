#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Rng {
    uint64_t s;
} Rng;

static uint64_t rng_next(Rng *r) {
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}

static uint32_t rng_u32(Rng *r, uint32_t bound) {
    return (uint32_t)(rng_next(r) % (uint64_t)bound);
}

static int32_t rng_range(Rng *r, int32_t lo, int32_t hi) {
    return lo + (int32_t)rng_u32(r, (uint32_t)(hi - lo + 1));
}

static void emit_binop_u32(FILE *fp, Rng *r, const char *lhs, const char *rhs) {
    switch (rng_u32(r, 9u)) {
        case 0: fprintf(fp, "(%s + %s)", lhs, rhs); break;
        case 1: fprintf(fp, "(%s - %s)", lhs, rhs); break;
        case 2: fprintf(fp, "(%s * (%s | 1u))", lhs, rhs); break;
        case 3: fprintf(fp, "(%s ^ %s)", lhs, rhs); break;
        case 4: fprintf(fp, "(%s & (%s | 0x5555u))", lhs, rhs); break;
        case 5: fprintf(fp, "(%s | (%s & 0xffffu))", lhs, rhs); break;
        case 6: fprintf(fp, "(%s << (%s & 7u))", lhs, rhs); break;
        case 7: fprintf(fp, "(%s >> (%s & 7u))", lhs, rhs); break;
        default: fprintf(fp, "(%s / ((%s & 31u) + 1u))", lhs, rhs); break;
    }
}

/* Generate shared companion TU2 source (linked separately in AOT multi-TU mode,
 * or included via -DSINGLE_TU in JIT / freestanding WASM mode). */
static bool generate_tu2(uint64_t seed, const char *tu2_path) {
    FILE *fp = fopen(tu2_path, "wb");
    if (fp == NULL) { return false; }

    Rng rng;
    rng.s = seed * UINT64_C(0xd1b54a32d192ed03) ^ UINT64_C(0x94d049bb133111eb);
    if (rng.s == 0u) { rng.s = 1u; }
    uint32_t salt = (uint32_t)rng_next(&rng) | 1u;
    int32_t step = rng_range(&rng, 1, 7);

    fprintf(fp,
        "#include <stdint.h>\n\n"
        "#pragma pack(push, 1)\n"
        "typedef struct PackedRec {\n"
        "    uint8_t  tag;\n"
        "    int16_t  s;\n"
        "    int32_t  w;\n"
        "    uint64_t q;\n"
        "    uint8_t  tail;\n"
        "} PackedRec;\n"
        "#pragma pack(pop)\n\n"
        "static volatile uint32_t g_tu2_vol = %uu;\n\n"
        "uint64_t tu2_combine(const PackedRec *rec, int32_t *alias_p, int32_t *alias_q,\n"
        "                     int n, long double ld_in) {\n"
        "    volatile uint32_t vacc = g_tu2_vol;\n"
        "    for (int i = 0; i < n; i++) {\n"
        "        /* Deliberately overlapping pointers: alias_q may point to alias_p + 1! */\n"
        "        int32_t v = alias_p[i];\n"
        "        alias_q[i] = (int32_t)((uint32_t)v + (uint32_t)rec->w + (uint32_t)i * %uu);\n"
        "        vacc = (vacc ^ (uint32_t)alias_p[i]) + (uint32_t)alias_q[i];\n"
        "    }\n"
        "    long double ld = ld_in * 1.5L + (long double)rec->s * 0.25L;\n"
        "    int64_t ldi = (int64_t)(ld * 8.0L);\n"
        "    uint64_t h = rec->q ^ ((uint64_t)rec->tag << 56) ^ ((uint64_t)rec->tail << 48);\n"
        "    h ^= (uint64_t)(uint32_t)rec->w ^ ((uint64_t)vacc << 16);\n"
        "    h = (h + (uint64_t)ldi) * UINT64_C(0x9e3779b97f4a7c15);\n"
        "    g_tu2_vol = (uint32_t)(h ^ (h >> 32));\n"
        "    return h;\n"
        "}\n",
        salt, (uint32_t)step);

    bool ok = (ferror(fp) == 0);
    if (fclose(fp) != 0) { ok = false; }
    return ok;
}

static bool generate_program(uint64_t seed, const char *c_path, const char *tu2_path,
                             bool freestanding_wasm) {
    if (!generate_tu2(seed, tu2_path)) { return false; }

    FILE *fp = fopen(c_path, "wb");
    if (fp == NULL) { return false; }

    Rng rng;
    rng.s = seed * UINT64_C(0x9e3779b97f4a7c15) ^ UINT64_C(0xbf58476d1ce4e5b9);
    if (rng.s == 0u) { rng.s = 1u; }

    static const int k_sizes[5] = { 16, 20, 24, 32, 48 };
    int arr_n = k_sizes[rng_u32(&rng, 5u)];
    uint32_t bf1 = 3u + rng_u32(&rng, 5u);
    uint32_t bf2 = 4u + rng_u32(&rng, 6u);
    uint32_t bf3 = 5u + rng_u32(&rng, 7u);
    uint32_t bf1_mask = (1u << bf1) - 1u;
    uint32_t bf2_mask = (1u << bf2) - 1u;
    int32_t bf3_max = (1 << (bf3 - 1u)) - 1;
    uint32_t red_kind = rng_u32(&rng, 5u);
    uint32_t nregs = 12u + rng_u32(&rng, 10u); /* 12..21 live locals for spill pressure */
    bool use_big_struct = (rng_u32(&rng, 2u) == 1u);
    uint32_t rec_depth = 3u + rng_u32(&rng, 4u);

    fprintf(fp,
        "#include <stdalign.h>\n"
        "#include <stdarg.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n");
    if (!freestanding_wasm) {
        fprintf(fp, "#include <stdio.h>\n");
    } else {
        fprintf(fp, "#ifndef __wasm__\n#include <stdio.h>\n#endif\n");
    }

    /* Packed struct + companion TU2 declaration (or inline via SINGLE_TU) */
    fprintf(fp,
        "\n#ifdef SINGLE_TU\n"
        "#include \"%s\"\n"
        "#else\n"
        "#pragma pack(push, 1)\n"
        "typedef struct PackedRec {\n"
        "    uint8_t  tag;\n"
        "    int16_t  s;\n"
        "    int32_t  w;\n"
        "    uint64_t q;\n"
        "    uint8_t  tail;\n"
        "} PackedRec;\n"
        "#pragma pack(pop)\n"
        "uint64_t tu2_combine(const PackedRec *rec, int32_t *alias_p, int32_t *alias_q,\n"
        "                     int n, long double ld_in);\n"
        "#endif\n\n"
        "typedef struct Inner {\n"
        "    unsigned a : %u;\n"
        "    unsigned b : %u;\n"
        "    int32_t  c : %u;\n"
        "    int16_t  d;\n"
        "    uint8_t  e;\n"
        "} Inner;\n\n"
        "typedef union ValU {\n"
        "    uint32_t u;\n"
        "    int32_t  i;\n"
        "    float    f;\n"
        "} ValU;\n\n"
        "typedef struct Outer {\n"
        "    Inner in;\n"
        "    uint8_t tag;\n"
        "    ValU val;\n"
        "    int32_t lane[4];\n"
        "%s"
        "} Outer;\n\n"
        "typedef struct Hfa3 { double x; double y; double z; } Hfa3;\n\n",
        tu2_path, bf1, bf2, bf3,
        use_big_struct ? "    uint64_t pad[3];\n" : "");

    /* alignas(64) rodata and data arrays */
    fprintf(fp, "alignas(64) static const int32_t k_ro[%d] = {\n    ", arr_n);
    for (int i = 0; i < arr_n; i++) {
        fprintf(fp, "%d%s", rng_range(&rng, -200, 200), (i + 1 < arr_n) ? ", " : "");
        if ((i & 7) == 7 && i + 1 < arr_n) { fprintf(fp, "\n    "); }
    }
    fprintf(fp, "\n};\n\nalignas(64) static int32_t g_arr[%d] = {\n    ", arr_n);
    for (int i = 0; i < arr_n; i++) {
        fprintf(fp, "%d%s", rng_range(&rng, -150, 150), (i + 1 < arr_n) ? ", " : "");
        if ((i & 7) == 7 && i + 1 < arr_n) { fprintf(fp, "\n    "); }
    }
    fprintf(fp, "\n};\n\nalignas(64) static const double k_fp[8] = { ");
    for (int i = 0; i < 8; i++) {
        int32_t q = rng_range(&rng, -32, 32);
        fprintf(fp, "%.2f%s", (double)q * 0.25, (i + 1 < 8) ? ", " : "");
    }
    fprintf(fp, " };\n\n");

    /* Helper 1: static inline bit-mixer (stresses inlining + -g line table compaction) */
    uint32_t c1 = (uint32_t)(rng_next(&rng) | 1u);
    uint32_t sh1 = 1u + rng_u32(&rng, 15u);
    uint32_t sh2 = 1u + rng_u32(&rng, 15u);
    fprintf(fp,
        "static inline uint32_t mix_inl(uint32_t x, uint32_t y) {\n"
        "    uint32_t t = (x ^ (y >> %u)) * %uu;\n"
        "    uint32_t r = (t << %u) | (t >> %u);\n"
        "    return (x & 1u) ? (r ^ y) : (r + (x ^ %uu));\n"
        "}\n\n",
        sh1, c1, sh2, 32u - sh2, (uint32_t)rng_next(&rng));

    /* Helper 2: Vectorizable / unrollable loop kernel */
    fprintf(fp,
        "static int32_t vec_kernel(const int32_t *a, int32_t *b, int n, int32_t bias) {\n"
        "    for (int i = 0; i < n; i++) {\n"
        "        b[i] = (int32_t)((uint32_t)b[i] + (uint32_t)(a[i] * 3) + (uint32_t)bias);\n"
        "    }\n");
    if (red_kind == 0u) {
        fprintf(fp,
            "    uint32_t acc = 0u;\n"
            "    for (int i = 0; i < n; i++) { acc += (uint32_t)b[i] * (uint32_t)(a[i] + 5); }\n"
            "    return (int32_t)acc;\n");
    } else if (red_kind == 1u) {
        fprintf(fp,
            "    uint32_t acc = 0x13579bdfu;\n"
            "    for (int i = 0; i < n; i++) { acc ^= (uint32_t)b[i] + (uint32_t)a[i]; }\n"
            "    return (int32_t)acc;\n");
    } else if (red_kind == 2u) {
        fprintf(fp,
            "    int32_t mn = b[0];\n"
            "    for (int i = 1; i < n; i++) { if (b[i] < mn) mn = b[i]; }\n"
            "    return mn;\n");
    } else if (red_kind == 3u) {
        fprintf(fp,
            "    int32_t mx = b[0];\n"
            "    for (int i = 1; i < n; i++) { if (b[i] > mx) mx = b[i]; }\n"
            "    return mx;\n");
    } else {
        fprintf(fp,
            "    uint32_t acc = 0xffffffffu;\n"
            "    for (int i = 0; i < n; i++) { acc = (acc & ((uint32_t)b[i] | 0x0f0f0f0fu)) ^ (uint32_t)a[i]; }\n"
            "    return (int32_t)acc;\n");
    }
    fprintf(fp, "}\n\n");

    /* Helper 3: Switch + while/do-while + static local state */
    int32_t sparse_c = rng_range(&rng, 50, 200);
    fprintf(fp,
        "static uint32_t switch_state(uint32_t x, int steps) {\n"
        "    static uint32_t s_acc = %uu;\n"
        "    uint32_t r = x ^ s_acc;\n"
        "    int k = 0;\n"
        "    while (k < steps) {\n"
        "        uint32_t sel = (r + (uint32_t)k) & 7u;\n"
        "        if (k == 3) { sel = %uu; }\n"
        "        switch (sel) {\n"
        "            case 0: r = mix_inl(r, (uint32_t)k + 1u); break;\n"
        "            case 1:\n"
        "            case 2: r += (uint32_t)(k * 17 + 3); break;\n"
        "            case 3: r ^= (r >> 3) + 0x9eu; break;\n"
        "            case 4: r = (r * 33u) ^ (uint32_t)k; break;\n"
        "            case 5: r -= (uint32_t)(k + 11); break;\n"
        "            case %u: r = mix_inl(r ^ 0x55aau, 7u); break;\n"
        "            default: r = (r << 1) ^ 0x11u; break;\n"
        "        }\n"
        "        k++;\n"
        "    }\n"
        "    int d = 0;\n"
        "    do {\n"
        "        r = mix_inl(r, (uint32_t)d);\n"
        "        d++;\n"
        "    } while (d < 3);\n"
        "    s_acc ^= r;\n"
        "    return r;\n"
        "}\n\n",
        (uint32_t)rng_next(&rng), (uint32_t)sparse_c, (uint32_t)sparse_c);

    /* Helper 4: High register pressure + pointer arithmetic */
    fprintf(fp,
        "static uint32_t spill_stress(const int32_t *base, int n, uint32_t seed_v) {\n"
        "    const int32_t *p = base;\n");
    for (uint32_t v = 0u; v < nregs; v++) {
        fprintf(fp, "    uint32_t v%u = (uint32_t)p[%u %% (uint32_t)n] ^ (seed_v + %uu);\n",
                v, v, (uint32_t)(rng_next(&rng) & 0xffffu));
    }
    fprintf(fp, "    for (int it = 0; it < 3; it++) {\n");
    for (uint32_t v = 0u; v < nregs; v++) {
        char a[16], b[16];
        (void)snprintf(a, sizeof(a), "v%u", (v + 1u) % nregs);
        (void)snprintf(b, sizeof(b), "v%u", (v + 3u) % nregs);
        fprintf(fp, "        v%u ^= ", v);
        emit_binop_u32(fp, &rng, a, b);
        fprintf(fp, ";\n");
    }
    fprintf(fp, "        v0 = mix_inl(v0, v%u);\n    }\n    uint32_t out = 0u;\n", nregs - 1u);
    for (uint32_t v = 0u; v < nregs; v++) {
        fprintf(fp, "    out = mix_inl(out, v%u);\n", v);
    }
    fprintf(fp, "    return out;\n}\n\n");

    /* Helper 5: Bounded recursion + struct/HFA by-value + floats + bitfields */
    fprintf(fp,
        "static Hfa3 hfa_step(Hfa3 h, float scale) {\n"
        "    Hfa3 r = { h.x + (double)scale, h.y * 0.5 - (double)scale, h.z + h.x * 0.25 };\n"
        "    return r;\n"
        "}\n\n"
        "static Outer rec_struct(Outer o, int depth, Hfa3 h) {\n"
        "    if (depth <= 0) { return o; }\n"
        "    Hfa3 h2 = hfa_step(h, (float)((depth & 3) - 1) * 0.5f);\n"
        "    int32_t fi = (int32_t)(h2.x + h2.y + h2.z);\n"
        "    o.in.a = (o.in.a + (unsigned)depth) & %uu;\n"
        "    o.in.b = (o.in.b ^ (unsigned)(depth * 3)) & %uu;\n"
        "    int32_t nc = (int32_t)o.in.c + (depth & 1 ? 1 : -1);\n"
        "    if (nc > %d) { nc = %d; }\n"
        "    if (nc < -%d) { nc = -%d; }\n"
        "    o.in.c = nc;\n"
        "    o.lane[depth & 3] = (int32_t)((uint32_t)o.lane[depth & 3] + (uint32_t)fi + o.in.a);\n"
        "    if ((depth & 1) == 0) {\n"
        "        o.tag = 1u;\n"
        "        o.val.u = mix_inl((uint32_t)o.lane[depth & 3], (uint32_t)depth);\n"
        "    } else {\n"
        "        o.tag = 2u;\n"
        "        o.val.f = (float)(depth * 2) * 0.25f + 1.5f;\n"
        "    }\n"
        "    return rec_struct(o, depth - 1, h2);\n"
        "}\n\n",
        bf1_mask, bf2_mask, bf3_max, bf3_max, bf3_max, bf3_max);

    /* Helper 6: 12-arg stack-spill + varargs + function pointer table + float<->u64/i64 + goto */
    fprintf(fp,
        "static int64_t fp_op0(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b * 3ULL); }\n"
        "static int64_t fp_op1(int64_t a, int64_t b) { return (int64_t)((uint64_t)a ^ ((uint64_t)b << 5)); }\n"
        "static int64_t fp_op2(int64_t a, int64_t b) { int64_t d = (b & 15) + 1; return (a / d) + (a %% d); }\n\n"
        "static int64_t many_args_fn(int8_t a0, int16_t a1, int32_t a2, int64_t a3,\n"
        "                            uint8_t a4, uint16_t a5, uint32_t a6, uint64_t a7,\n"
        "                            int32_t a8, int16_t a9, int8_t a10, double f0, float f1) {\n"
        "    int64_t (*ops[3])(int64_t, int64_t) = { fp_op0, fp_op1, fp_op2 };\n"
        "    int64_t acc = (int64_t)a0 + (int64_t)a1 + (int64_t)a2 + a3;\n"
        "    acc ^= (int64_t)((uint64_t)a4 + (uint64_t)a5 + (uint64_t)a6 + a7);\n"
        "    acc += (int64_t)a8 * 7 + (int64_t)a9 - (int64_t)a10;\n"
        "    double fd = f0 + (double)f1;\n"
        "    uint64_t uconv = (fd >= 0.0) ? (uint64_t)fd : (uint64_t)(-fd);\n"
        "    int64_t iconv = (int64_t)fd;\n"
        "    acc = ops[(uint32_t)(a4 + a5) %% 3u](acc, (int64_t)(uconv ^ (uint64_t)iconv));\n"
        "    int gstep = 0;\n"
        "retry:\n"
        "    if (gstep < 2) {\n"
        "        acc = ops[(uint32_t)gstep](acc, (int64_t)(gstep + 11));\n"
        "        gstep++;\n"
        "        goto retry;\n"
        "    }\n"
        "    return acc;\n"
        "}\n\n"
        "static int64_t varargs_mix(int n, ...) {\n"
        "    va_list ap;\n"
        "    va_start(ap, n);\n"
        "    int64_t s = 0;\n"
        "    for (int i = 0; i < n; i++) {\n"
        "        if ((i & 1) == 0) {\n"
        "            s += (int64_t)va_arg(ap, int);\n"
        "        } else {\n"
        "            double dv = va_arg(ap, double);\n"
        "            s += (int64_t)(dv * 4.0);\n"
        "        }\n"
        "    }\n"
        "    va_end(ap);\n"
        "    return s;\n"
        "}\n\n");

    uint32_t packed_tag = rng_u32(&rng, 255u);
    int32_t packed_s = rng_range(&rng, -300, 300);
    int32_t packed_w = rng_range(&rng, -5000, 5000);
    uint64_t packed_q = rng_next(&rng) & UINT64_C(0x00ffffffffffffff);
    uint32_t packed_tail = rng_u32(&rng, 255u);
    int alias_off = 1 + (int)rng_u32(&rng, 3u);
    int alias_n = arr_n - alias_off - 1;

    if (freestanding_wasm) {
        fprintf(fp, "int32_t fuzz_entry(void) {\n");
    } else {
        fprintf(fp, "int main(void) {\n");
    }
    fprintf(fp,
        "    alignas(64) int32_t local_buf[%d];\n"
        "    for (int i = 0; i < %d; i++) { local_buf[i] = g_arr[i]; }\n"
        "    int32_t k1 = vec_kernel(k_ro, local_buf, %d, %d);\n"
        "    int32_t k2 = vec_kernel(k_ro, g_arr, %d, %d);\n"
        "    uint32_t sw1 = switch_state((uint32_t)k1, %d);\n"
        "    uint32_t sw2 = switch_state((uint32_t)k2 ^ sw1, %d);\n"
        "    uint32_t sp1 = spill_stress(local_buf, %d, sw1);\n"
        "    uint32_t sp2 = spill_stress(g_arr, %d, sw2);\n"
        "    PackedRec prec = { (uint8_t)%uu, (int16_t)%d, (int32_t)%d, UINT64_C(%" PRIu64 "), (uint8_t)%uu };\n"
        "    uint64_t tu2h = tu2_combine(&prec, &local_buf[0], &local_buf[%d], %d, (long double)k_fp[%u] + 3.25L);\n"
        "    int64_t ma = many_args_fn((int8_t)(k1 & 127), (int16_t)(k2 & 4095), k1, (int64_t)sp1,\n"
        "                              (uint8_t)(sw1 & 255u), (uint16_t)(sw2 & 65535u), sp2,\n"
        "                              (uint64_t)sp1 * 9ULL, k2, (int16_t)-17, (int8_t)-5,\n"
        "                              k_fp[%u] + 10.5, (float)k_fp[%u]);\n"
        "    int64_t va = varargs_mix(6, k1, k_fp[%u], (int)(sw1 & 1023u), k_fp[%u], k2, 3.25);\n"
        "    Outer o0 = {\n"
        "        .in = { .a = %uu, .b = %uu, .c = %d, .d = %d, .e = %uu },\n"
        "        .tag = 0u,\n"
        "        .val = { .i = %d },\n"
        "        .lane = { [0] = k1, [1] = k2, [2] = (int32_t)sw1, [3] = (int32_t)sp1 }\n"
        "    };\n"
        "    Hfa3 h0 = (Hfa3){ k_fp[%u], k_fp[%u], k_fp[%u] };\n"
        "    Outer o1 = rec_struct(o0, %u, h0);\n"
        "    uint32_t uv = (o1.tag == 1u) ? o1.val.u : (uint32_t)(int32_t)(o1.val.f * 16.0f);\n"
        "    uint32_t chk = 2166136261u;\n"
        "    chk = (chk ^ (uint32_t)k1) * 16777619u;\n"
        "    chk = (chk ^ (uint32_t)k2) * 16777619u;\n"
        "    chk = (chk ^ sw1) * 16777619u;\n"
        "    chk = (chk ^ sw2) * 16777619u;\n"
        "    chk = (chk ^ sp1) * 16777619u;\n"
        "    chk = (chk ^ sp2) * 16777619u;\n"
        "    chk = (chk ^ (uint32_t)tu2h ^ (uint32_t)(tu2h >> 32)) * 16777619u;\n"
        "    chk = (chk ^ (uint32_t)ma ^ (uint32_t)((uint64_t)ma >> 32)) * 16777619u;\n"
        "    chk = (chk ^ (uint32_t)va ^ (uint32_t)((uint64_t)va >> 32)) * 16777619u;\n"
        "    chk = (chk ^ o1.in.a ^ (o1.in.b << 8) ^ (uint32_t)(int32_t)o1.in.c) * 16777619u;\n"
        "    chk = (chk ^ uv ^ (uint32_t)o1.lane[0] ^ (uint32_t)o1.lane[3]) * 16777619u;\n"
        "    for (int i = 0; i < %d; i++) { chk = (chk ^ (uint32_t)local_buf[i]) * 16777619u; }\n",
        arr_n, arr_n,
        arr_n, rng_range(&rng, -20, 20),
        arr_n, rng_range(&rng, -20, 20),
        4 + (int)rng_u32(&rng, 8u),
        4 + (int)rng_u32(&rng, 8u),
        arr_n, arr_n,
        packed_tag, packed_s, packed_w, packed_q, packed_tail,
        alias_off, alias_n, rng_u32(&rng, 8u),
        rng_u32(&rng, 8u), rng_u32(&rng, 8u),
        rng_u32(&rng, 8u), rng_u32(&rng, 8u),
        rng_u32(&rng, bf1_mask + 1u),
        rng_u32(&rng, bf2_mask + 1u),
        rng_range(&rng, -bf3_max, bf3_max),
        rng_range(&rng, -1000, 1000),
        rng_u32(&rng, 255u),
        rng_range(&rng, -500, 500),
        rng_u32(&rng, 8u), rng_u32(&rng, 8u), rng_u32(&rng, 8u),
        rec_depth, arr_n);

    if (freestanding_wasm) {
        fprintf(fp,
            "    return (int32_t)chk;\n"
            "}\n"
            "#ifndef __wasm__\n"
            "int main(void) { printf(\"%%d\\n\", fuzz_entry()); return 0; }\n"
            "#endif\n");
    } else {
        fprintf(fp,
            "    printf(\"seed=%%" PRIu64 " k=%%d,%%d sw=%%u,%%u sp=%%u,%%u ma=%%" PRId64 " va=%%" PRId64 " bf=%%u,%%u,%%d tu2=%%016" PRIx64 " chk=%%08x\\n\",\n"
            "           (uint64_t)%" PRIu64 "ULL, k1, k2, sw1, sw2, sp1, sp2, ma, va,\n"
            "           o1.in.a, o1.in.b, (int32_t)o1.in.c, tu2h, chk);\n"
            "    return (int)(chk & 0x7fu);\n"
            "}\n",
            seed);
    }

    bool ok = (ferror(fp) == 0);
    if (fclose(fp) != 0) { ok = false; }
    return ok;
}

static bool read_file_str(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { buf[0] = '\0'; return false; }
    size_t n = fread(buf, 1u, cap - 1u, fp);
    buf[n] = '\0';
    fclose(fp);
    return true;
}

static void trim_trailing_ws(char *s) {
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == '\n' || s[n - 1u] == '\r' || s[n - 1u] == ' ')) {
        s[--n] = '\0';
    }
}

static int run_cmd_capture(const char *cmd, const char *out_path, char *buf, size_t cap) {
    char full[2048];
    (void)snprintf(full, sizeof(full), "%s > '%s' 2>&1", cmd, out_path);
    int rc = system(full);
    (void)read_file_str(out_path, buf, cap);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <zeus_bin> <work_dir> <start_seed> <count> [arm64|x86_64|wasm32]\n",
                argv[0]);
        return 2;
    }
    const char *zeus_bin = argv[1];
    const char *work_dir = argv[2];
    uint64_t start_seed = strtoull(argv[3], NULL, 10);
    uint64_t count = strtoull(argv[4], NULL, 10);
    const char *mode = (argc >= 6) ? argv[5] : "arm64";
    bool is_x64 = (strcmp(mode, "x86_64") == 0);
    bool is_wasm = (strcmp(mode, "wasm32") == 0);

    char c_path[512], tu2_path[512], ref_bin[512], zeus_bin_out[512], out_file[512];
    char o1_path[512], o2_path[512], cmd[2048];
    char ref_out[1024], got_out[1024], err_out[2048];

    static const char *const k_arm64_variants[4] = {
        "-O0 -g --verify-ir",
        "-O1 --verify-ir",
        "-O2 -g --verify-ir",
        "JIT"
    };
    static const char *const k_sec_variants[3] = {
        "-O0 --verify-ir",
        "-O1 --verify-ir",
        "-O2 --verify-ir"
    };

    for (uint64_t i = 0u; i < count; i++) {
        uint64_t seed = start_seed + i;
        (void)snprintf(c_path, sizeof(c_path), "%s/gen_%s_%" PRIu64 ".c", work_dir, mode, seed);
        (void)snprintf(tu2_path, sizeof(tu2_path), "%s/gen_%s_%" PRIu64 "_tu2.c", work_dir, mode, seed);
        (void)snprintf(o1_path, sizeof(o1_path), "%s/gen_%s_%" PRIu64 "_1.o", work_dir, mode, seed);
        (void)snprintf(o2_path, sizeof(o2_path), "%s/gen_%s_%" PRIu64 "_2.o", work_dir, mode, seed);
        (void)snprintf(ref_bin, sizeof(ref_bin), "%s/gen_%s_%" PRIu64 "_ref", work_dir, mode, seed);
        (void)snprintf(zeus_bin_out, sizeof(zeus_bin_out), "%s/gen_%s_%" PRIu64 "_zeus%s",
                       work_dir, mode, seed, is_wasm ? ".wasm" : "");
        (void)snprintf(out_file, sizeof(out_file), "%s/gen_%s_%" PRIu64 ".out", work_dir, mode, seed);

        if (!generate_program(seed, c_path, tu2_path, is_wasm)) {
            fprintf(stderr, "[fuzz_diff_gen] failed writing %s\n", c_path);
            return 1;
        }

        /* 1. Compile & run clang reference */
        if (is_x64) {
            (void)snprintf(cmd, sizeof(cmd),
                           "clang -arch x86_64 -std=c11 -ffp-contract=off -O2 -Wall -Wextra -Werror '%s' '%s' -o '%s'",
                           c_path, tu2_path, ref_bin);
        } else if (is_wasm) {
            (void)snprintf(cmd, sizeof(cmd),
                           "clang -std=c11 -ffp-contract=off -O2 -DSINGLE_TU -Wall -Wextra -Werror '%s' -o '%s'",
                           c_path, ref_bin);
        } else {
            (void)snprintf(cmd, sizeof(cmd),
                           "clang -std=c11 -ffp-contract=off -O2 -Wall -Wextra -Werror '%s' '%s' -o '%s'",
                           c_path, tu2_path, ref_bin);
        }
        if (run_cmd_capture(cmd, out_file, err_out, sizeof(err_out)) != 0) {
            fprintf(stderr, "[fuzz_diff_gen] GENERATOR BUG (%s): clang rejected seed %" PRIu64 " (%s):\n%s\n",
                    mode, seed, c_path, err_out);
            return 1;
        }

        int ref_rc = 0;
        if (is_x64) {
            (void)snprintf(cmd, sizeof(cmd), "arch -x86_64 '%s'", ref_bin);
            ref_rc = run_cmd_capture(cmd, out_file, ref_out, sizeof(ref_out));
        } else {
            ref_rc = run_cmd_capture(ref_bin, out_file, ref_out, sizeof(ref_out));
        }
        if (is_wasm) { trim_trailing_ws(ref_out); }

        /* 2. Compile & execute ZEUS variants */
        int nvar = is_wasm || is_x64 ? 3 : 4;
        for (int v = 0; v < nvar; v++) {
            int got_rc = 0;
            const char *vflag = (is_wasm || is_x64) ? k_sec_variants[v] : k_arm64_variants[v];
            if (!is_wasm && !is_x64 && strcmp(vflag, "JIT") == 0) {
                const char *jopt = (seed % 3u == 0u) ? "-O0" : ((seed % 3u == 1u) ? "-O1" : "-O2");
                (void)snprintf(cmd, sizeof(cmd), "'%s' %s -DSINGLE_TU --verify-ir -run '%s'",
                               zeus_bin, jopt, c_path);
                got_rc = run_cmd_capture(cmd, out_file, got_out, sizeof(got_out));
            } else if (is_wasm) {
                (void)snprintf(cmd, sizeof(cmd), "'%s' --target=wasm32 %s -DSINGLE_TU '%s' -o '%s'",
                               zeus_bin, vflag, c_path, zeus_bin_out);
                int crc = run_cmd_capture(cmd, out_file, err_out, sizeof(err_out));
                if (crc != 0) {
                    fprintf(stderr, "[fuzz_diff_gen] COMPILE FAIL (wasm32) seed=%" PRIu64 " variant='%s':\n%s\n",
                            seed, vflag, err_out);
                    return 1;
                }
                (void)snprintf(cmd, sizeof(cmd), "wasmtime --invoke fuzz_entry '%s'", zeus_bin_out);
                got_rc = run_cmd_capture(cmd, out_file, got_out, sizeof(got_out));
                /* wasmtime may print warnings on earlier lines; compare last non-empty line */
                trim_trailing_ws(got_out);
                char *nl = strrchr(got_out, '\n');
                if (nl != NULL) { memmove(got_out, nl + 1, strlen(nl + 1) + 1u); }
            } else {
                const char *tgt_arg = is_x64 ? "--target=x86_64-darwin" : "";
                /* Multi-TU separate compile + link */
                (void)snprintf(cmd, sizeof(cmd),
                               "'%s' %s %s -c '%s' -o '%s' && '%s' %s %s -c '%s' -o '%s' && '%s' %s '%s' '%s' -o '%s'",
                               zeus_bin, tgt_arg, vflag, c_path, o1_path,
                               zeus_bin, tgt_arg, vflag, tu2_path, o2_path,
                               zeus_bin, tgt_arg, o1_path, o2_path, zeus_bin_out);
                int crc = run_cmd_capture(cmd, out_file, err_out, sizeof(err_out));
                if (crc != 0) {
                    fprintf(stderr, "[fuzz_diff_gen] COMPILE FAIL (%s) seed=%" PRIu64 " variant='%s' rc=%d (%s):\n%s\n",
                            mode, seed, vflag, crc, c_path, err_out);
                    return 1;
                }
                if (is_x64) {
                    (void)snprintf(cmd, sizeof(cmd), "arch -x86_64 '%s'", zeus_bin_out);
                    got_rc = run_cmd_capture(cmd, out_file, got_out, sizeof(got_out));
                } else {
                    got_rc = run_cmd_capture(zeus_bin_out, out_file, got_out, sizeof(got_out));
                    if (v == 2 && (seed % 32u) == 0u) {
                        (void)snprintf(cmd, sizeof(cmd), "dwarfdump --verify '%s'", zeus_bin_out);
                        if (run_cmd_capture(cmd, out_file, err_out, sizeof(err_out)) != 0) {
                            fprintf(stderr, "[fuzz_diff_gen] DWARF VERIFY FAIL seed=%" PRIu64 " (%s):\n%s\n",
                                    seed, c_path, err_out);
                            return 1;
                        }
                    }
                }
            }

            if (got_rc != ref_rc || strcmp(got_out, ref_out) != 0) {
                fprintf(stderr,
                        "[fuzz_diff_gen] MISCOMPILATION (%s) seed=%" PRIu64 " variant='%s' (%s):\n"
                        "  clang rc=%d out=%s\n"
                        "  zeus   rc=%d out=%s\n",
                        mode, seed, vflag, c_path, ref_rc, ref_out, got_rc, got_out);
                return 1;
            }
        }

        (void)remove(c_path);
        (void)remove(tu2_path);
        (void)remove(o1_path);
        (void)remove(o2_path);
        (void)remove(ref_bin);
        (void)remove(zeus_bin_out);
        (void)remove(out_file);
    }

    printf("[fuzz_diff_gen:%s] PASS: %" PRIu64 " structured valid-C11 programs (seeds %" PRIu64 "..%" PRIu64 ") == clang -O2 (0 mismatches)\n",
           mode, count, start_seed, start_seed + count - 1u);
    return 0;
}
