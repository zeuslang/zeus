/* Differential execution test for real-world C11, Apple-SDK & ARM64 NEON compatibility gaps:
 *  - GCC __attribute__((__transparent_union__)) call-site conversion & ABI passing
 *  - Clang Block opaque-pointer declarators Ret (^Name)(Params)
 *  - _Alignas on typedef struct _Alignas(N) name { ... }
 *  - Predefined __AARCH64EL__=1 on little-endian ARM64
 *  - Missing <arm_neon.h> intrinsics:
 *      vrndm_f32, vpadd_s32, vrev64q_s32, vrev64q_f32,
 *      vshlq_u32, vshl_s32, vzipq_u32, vmulq_n_f32, vminq_f32
 */
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __aarch64__
#ifndef __AARCH64EL__
#error "__AARCH64EL__ must be predefined on ARM64"
#endif
#if __AARCH64EL__ != 1
#error "__AARCH64EL__ must equal 1"
#endif
#include <arm_neon.h>
#endif

/* 1. GCC __attribute__((__transparent_union__)) */
struct MySema {
    int id;
    uint64_t count;
};
typedef struct MySema *my_sema_t;

typedef union {
    void *_raw;
    my_sema_t _sema;
    const uint32_t *_u32p;
} my_obj_t __attribute__((__transparent_union__));

static uint64_t my_inspect(my_obj_t obj, int kind) {
    if (obj._raw == NULL) { return UINT64_C(0x5555); }
    if (kind == 0) { return obj._sema->count + (uint64_t)obj._sema->id; }
    if (kind == 1) { return (uint64_t)(*obj._u32p) * 3u; }
    return (uint64_t)(*(const uint8_t *)obj._raw);
}

typedef union {
    int64_t s;
    uint64_t bits;
} num_tunion_t __attribute__((__transparent_union__));

static uint64_t int_bits_via_tu(num_tunion_t x) {
    return x.bits;
}

/* 2. Clang Block declarators & _Alignas on typedef struct (ZEUS extensions) */
#ifdef __ZEUS__
typedef void (^my_block_t)(void);
typedef int (^my_cb_t)(int a, int b);
static int check_block_decl(my_block_t h, my_cb_t cb) {
    return (h == NULL ? 1 : 0) + (cb == NULL ? 2 : 0) + (int)sizeof(my_block_t);
}

typedef struct _Alignas(16) my_aligned_page_s {
    int tag;
} my_aligned_page_t;
_Static_assert(_Alignof(my_aligned_page_t) == 16, "aligned page align");
_Static_assert(sizeof(my_aligned_page_t) == 16, "aligned page size");
#endif

static uint32_t f32_bits(float f) {
    uint32_t u = 0u;
    memcpy(&u, &f, 4u);
    return u;
}

int main(void) {
    /* Verify transparent_union */
    struct MySema s = { 11, 1000u };
    uint32_t uval = 77u;
    uint8_t byte_val = 0xABu;
    uint64_t t0 = my_inspect(&s, 0);
    uint64_t t1 = my_inspect(&uval, 1);
    uint64_t t2 = my_inspect((void *)&byte_val, 2);
    uint64_t t3 = my_inspect(NULL, 0);
    uint64_t t4 = int_bits_via_tu(INT64_C(-42));
    uint64_t t5 = int_bits_via_tu(UINT64_C(0x3FF8000000000000));
    printf("tu:%llu,%llu,%llu,%llu,%llx,%llx\n",
           (unsigned long long)t0, (unsigned long long)t1,
           (unsigned long long)t2, (unsigned long long)t3,
           (unsigned long long)t4, (unsigned long long)t5);

#ifdef __ZEUS__
    if (check_block_decl(NULL, NULL) != 3 + (int)sizeof(void *)) {
        printf("FAIL block decl\n");
        return 1;
    }
    my_aligned_page_t pg = { 42 };
    if (pg.tag != 42 || _Alignof(my_aligned_page_t) != 16 || sizeof(my_aligned_page_t) != 16) {
        printf("FAIL alignas struct\n");
        return 1;
    }
#endif

#ifdef __aarch64__
    /* Verify all 9 Campaign 16 M3 NEON intrinsics bit-exact against Clang */
    {
        float in_rnd[8] = { 1.9f, -1.1f, -0.0f, 0.0f, 8388608.0f, -8388607.5f, 3.0f, -2.0f };
        for (int k = 0; k < 8; k += 2) {
            float32x2_t v = vld1_f32(&in_rnd[k]);
            float32x2_t r = vrndm_f32(v);
            float out[2];
            vst1_f32(out, r);
            printf("vrndm[%d]:%08x,%08x\n", k, f32_bits(out[0]), f32_bits(out[1]));
        }
    }
    {
        int32_t a[2] = { 2147483640, 100 };
        int32_t b[2] = { -50, 20 };
        int32x2_t r = vpadd_s32(vld1_s32(a), vld1_s32(b));
        int32_t out[2];
        vst1_s32(out, r);
        printf("vpadd:%d,%d\n", out[0], out[1]);
    }
    {
        int32_t a[4] = { 10, 20, 30, 40 };
        int32_t out[4];
        vst1q_s32(out, vrev64q_s32(vld1q_s32(a)));
        printf("vrev64s:%d,%d,%d,%d\n", out[0], out[1], out[2], out[3]);

        float fa[4] = { 1.25f, -2.5f, 3.75f, -4.5f };
        float fout[4];
        vst1q_f32(fout, vrev64q_f32(vld1q_f32(fa)));
        printf("vrev64f:%08x,%08x,%08x,%08x\n",
               f32_bits(fout[0]), f32_bits(fout[1]), f32_bits(fout[2]), f32_bits(fout[3]));
    }
    {
        uint32_t a[4] = { 0x80000001u, 0x12345678u, 0xF000000Fu, 0x00FF00FFu };
        int32_t sh1[4] = { 1, -4, 32, -32 };
        int32_t sh2[4] = { 0, -1, 255, 31 };
        uint32_t o1[4], o2[4];
        vst1q_u32(o1, vshlq_u32(vld1q_u32(a), vld1q_s32(sh1)));
        vst1q_u32(o2, vshlq_u32(vld1q_u32(a), vld1q_s32(sh2)));
        printf("vshlqu1:%08x,%08x,%08x,%08x\n", o1[0], o1[1], o1[2], o1[3]);
        printf("vshlqu2:%08x,%08x,%08x,%08x\n", o2[0], o2[1], o2[2], o2[3]);
    }
    {
        int32_t a1[2] = { -16, 0x12345678 };
        int32_t s1[2] = { -2, 4 };
        int32_t a2[2] = { -1, 100 };
        int32_t s2[2] = { -35, -35 };
        int32_t a3[2] = { -5, 7 };
        int32_t s3[2] = { 33, 255 };
        int32_t o1[2], o2[2], o3[2];
        vst1_s32(o1, vshl_s32(vld1_s32(a1), vld1_s32(s1)));
        vst1_s32(o2, vshl_s32(vld1_s32(a2), vld1_s32(s2)));
        vst1_s32(o3, vshl_s32(vld1_s32(a3), vld1_s32(s3)));
        printf("vshls:%d,%d,%d,%d,%d,%d\n", o1[0], o1[1], o2[0], o2[1], o3[0], o3[1]);
    }
    {
        uint32_t a[4] = { 1u, 2u, 3u, 4u };
        uint32_t b[4] = { 10u, 20u, 30u, 40u };
        uint32x4x2_t z = vzipq_u32(vld1q_u32(a), vld1q_u32(b));
        uint32_t o0[4], o1[4];
        vst1q_u32(o0, z.val[0]);
        vst1q_u32(o1, z.val[1]);
        printf("vzipq:%u,%u,%u,%u|%u,%u,%u,%u\n",
               o0[0], o0[1], o0[2], o0[3], o1[0], o1[1], o1[2], o1[3]);
    }
    {
        float a[4] = { 1.5f, -2.0f, 0.25f, 4.0f };
        float out[4];
        vst1q_f32(out, vmulq_n_f32(vld1q_f32(a), -2.5f));
        printf("vmulqn:%08x,%08x,%08x,%08x\n",
               f32_bits(out[0]), f32_bits(out[1]), f32_bits(out[2]), f32_bits(out[3]));
    }
    {
        float a[4] = { 1.5f, -0.0f, -3.5f, 0.0f };
        float b[4] = { -2.5f, 0.0f, -3.5f, -0.0f };
        float out[4];
        vst1q_f32(out, vminq_f32(vld1q_f32(a), vld1q_f32(b)));
        printf("vminqf:%08x,%08x,%08x,%08x\n",
               f32_bits(out[0]), f32_bits(out[1]), f32_bits(out[2]), f32_bits(out[3]));
    }
#endif
    return 0;
}
