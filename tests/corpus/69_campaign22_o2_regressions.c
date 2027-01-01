/* Campaign 22 M1 differential regressions:
 * 1. opt_sink.c (zeus_opt_pass_pair_mem_ops): adjacent 32/64-bit stores through a
 *    phi.ptr base must never hoist pure ALU instructions before the IR_PHI (or before
 *    any instruction in the first store's address chain that they depend on).
 * 2. regalloc.c (exact_crosses for IR_CALL call_ret_ptr): for ABI_STRUCT_REGS and
 *    ABI_STRUCT_HFA calls, call_ret_ptr is loaded AFTER the call instruction to store
 *    returned register values, so it MUST be treated as crossing the call and assigned
 *    a callee-saved register or spill slot (never a caller-saved scratch like x13). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct Pair8 {
    uint32_t a;
    uint32_t b;
} Pair8;

typedef struct Pair16 {
    uint64_t lo;
    uint64_t hi;
} Pair16;

typedef struct Hfa4 {
    float x, y, z, w;
} Hfa4;

static volatile uint64_t g_sink = 0u;

/* Deliberately clobber many caller-saved registers before returning structs by value */
static uint64_t clobber_caller_regs(uint64_t seed) {
    uint64_t a = seed ^ 0x1111111111111111ull;
    uint64_t b = seed + 0x2222222222222222ull;
    uint64_t c = seed * 3ull + 7ull;
    uint64_t d = (a >> 3) ^ (b << 5) ^ c;
    uint64_t e = (d + 13ull) * 0x9e3779b97f4a7c15ull;
    uint64_t f = (e ^ a) + (b ^ c);
    g_sink = a ^ b ^ c ^ d ^ e ^ f;
    return f;
}

static Pair8 make_pair8(uint32_t x, uint32_t y) {
    uint64_t mix = clobber_caller_regs((uint64_t)x * 17ull + y);
    Pair8 r;
    r.a = x + (uint32_t)(mix & 0xffu);
    r.b = y + (uint32_t)((mix >> 8) & 0xffu);
    return r;
}

static Pair16 make_pair16(uint64_t x, uint64_t y) {
    uint64_t mix = clobber_caller_regs(x ^ (y << 1));
    Pair16 r;
    r.lo = x + (mix & 0xffffu);
    r.hi = y + ((mix >> 16) & 0xffffu);
    return r;
}

static Hfa4 make_hfa4(float a, float b) {
    uint64_t mix = clobber_caller_regs((uint64_t)(int)a + (uint64_t)(int)b);
    float d = (float)(mix & 7u);
    Hfa4 h;
    h.x = a + d;
    h.y = b + d;
    h.z = a - b;
    h.w = a * b + d;
    return h;
}

/* Repro 1: ksh_back_spirv.c spv_fn_type pattern (phi.ptr + adjacent stores + loop) */
static uint32_t *alloc_u32(size_t n) {
    return (uint32_t *)calloc(n, sizeof(uint32_t));
}

static uint32_t emit_words(uint32_t id, uint32_t ret_ty, const uint32_t *ptys, size_t pcnt) {
    uint32_t stack_args[34];
    uint32_t *args = stack_args;
    if (pcnt > 32u) {
        args = alloc_u32(2u + pcnt);
        if (args == NULL) return 0u;
    }
    args[0] = id;
    args[1] = ret_ty;
    for (size_t k = 0u; k < pcnt; k++) {
        args[2u + k] = ptys[k];
    }
    uint32_t acc = 0u;
    for (size_t k = 0u; k < 2u + pcnt; k++) {
        acc = acc * 31u + args[k];
    }
    if (pcnt > 32u) {
        free(args);
    }
    return acc;
}

/* Repro 2: ksh_sema.c lower_expr_inner pattern (ABI_STRUCT_REGS/HFA call_ret_ptr
 * is a phi/computed pointer whose last use is the call itself, so it crosses the call). */
static uint32_t dispatch_pair8(int sel, uint32_t a, uint32_t b) {
    Pair8 s0 = {0u, 0u};
    Pair8 s1 = {0u, 0u};
    Pair8 *dst = (sel != 0) ? &s0 : &s1;
    /* dst is NOT read after the call; only s0/s1 are inspected via separate paths */
    *dst = make_pair8(a, b);
    return (sel != 0) ? (s0.a ^ (s0.b << 1)) : (s1.a ^ (s1.b << 2));
}

static void store_pair8_param(Pair8 *dst, uint32_t a, uint32_t b) {
    /* dst is a function param whose ONLY use is call_ret_ptr */
    *dst = make_pair8(a, b);
}

static uint64_t dispatch_pair16(int sel, uint64_t a, uint64_t b) {
    Pair16 arr[4];
    for (int i = 0; i < 4; i++) {
        arr[i].lo = 0u;
        arr[i].hi = 0u;
    }
    Pair16 *dst = &arr[sel & 3];
    *dst = make_pair16(a, b);
    return arr[sel & 3].lo ^ arr[sel & 3].hi;
}

static int dispatch_hfa4(int sel, float a, float b) {
    Hfa4 h0 = {0.0f, 0.0f, 0.0f, 0.0f};
    Hfa4 h1 = {0.0f, 0.0f, 0.0f, 0.0f};
    Hfa4 *dst = (sel != 0) ? &h0 : &h1;
    *dst = make_hfa4(a, b);
    float sum = (sel != 0) ? (h0.x + h0.y + h0.z + h0.w)
                           : (h1.x + h1.y + h1.z + h1.w);
    return (int)sum;
}

int main(void) {
    uint32_t small_p[4] = {10u, 20u, 30u, 40u};
    uint32_t big_p[40];
    for (uint32_t i = 0u; i < 40u; i++) {
        big_p[i] = i * 7u + 3u;
    }
    uint32_t r1 = emit_words(11u, 22u, small_p, 4u);
    uint32_t r2 = emit_words(33u, 44u, big_p, 40u);
    uint32_t r3 = emit_words(55u, 66u, NULL, 0u);

    uint32_t p8a = dispatch_pair8(0, 100u, 200u);
    uint32_t p8b = dispatch_pair8(1, 300u, 400u);
    Pair8 p8c = {0u, 0u};
    store_pair8_param(&p8c, 500u, 600u);

    uint64_t p16a = dispatch_pair16(1, 0x123456789ull, 0x987654321ull);
    uint64_t p16b = dispatch_pair16(2, 0xabcdef012ull, 0x3456789abull);

    int h0 = dispatch_hfa4(0, 3.0f, 5.0f);
    int h1 = dispatch_hfa4(1, 7.0f, 2.0f);

    printf("r=%u,%u,%u p8=%u,%u,%u,%u p16=%llu,%llu hfa=%d,%d\n",
           r1, r2, r3, p8a, p8b, p8c.a, p8c.b,
           (unsigned long long)p16a, (unsigned long long)p16b, h0, h1);
    return 0;
}
