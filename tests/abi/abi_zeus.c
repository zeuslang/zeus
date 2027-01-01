#include "abi_common.h"
#include <stdarg.h>

int64_t zeus_mix_args(int8_t a0, int16_t a1, int32_t a2, int64_t a3,
                     int32_t a4, int32_t a5, int32_t a6, int32_t a7,
                     int8_t s0, int16_t s1, int32_t s2, int64_t s3) {
    return (int64_t)a0 + (int64_t)a1 * 2 + (int64_t)a2 * 3 + a3 * 4 +
           (int64_t)a4 + (int64_t)a5 + (int64_t)a6 + (int64_t)a7 +
           (int64_t)s0 * 10 + (int64_t)s1 * 100 + (int64_t)s2 * 1000 + s3;
}

double zeus_ten_doubles(double d0, double d1, double d2, double d3, double d4,
                       double d5, double d6, double d7, double d8, double d9) {
    return d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7 + d8 * 10.0 + d9 * 100.0;
}

Small5 zeus_small5(Small5 a, Small5 b) {
    Small5 r = {
        (uint8_t)(a.a + b.a), (uint8_t)(a.b + b.b), (uint8_t)(a.c + b.c),
        (uint8_t)(a.d + b.d), (uint8_t)(a.e + b.e)
    };
    return r;
}

Small12 zeus_small12(Small12 a, Small12 b) {
    Small12 r = { a.x + b.x, a.y - b.y, a.z * b.z };
    return r;
}

Small16 zeus_small16(Small16 a, Small16 b) {
    Small16 r = { a.lo + b.lo, a.hi ^ b.hi };
    return r;
}

Hfa3f zeus_hfa3f(Hfa3f a, float scale) {
    Hfa3f r = { a.x * scale, a.y * scale, a.z * scale };
    return r;
}

Hfa4d zeus_hfa4d(Hfa4d a, Hfa4d b) {
    Hfa4d r = { a.a + b.a, a.b + b.b, a.c + b.c, a.d + b.d };
    return r;
}

Big48 zeus_big48(Big48 a, int64_t bias) {
    Big48 r = a;
    for (int i = 0; i < 6; i++) {
        r.a[i] += bias * (i + 1);
    }
    return r;
}

double zeus_varargs_mix(int count, ...) {
    va_list ap;
    va_start(ap, count);
    double acc = 0.0;
    for (int i = 0; i < count; i++) {
        int iv = va_arg(ap, int);
        double dv = va_arg(ap, double);
        acc += (double)iv + dv;
    }
    va_end(ap);
    return acc;
}

unsigned __int128 zeus_u128_mix(int prefix, unsigned __int128 a, __int128 b) {
    return a * (unsigned __int128)(unsigned int)prefix + (unsigned __int128)b;
}

#ifdef ZEUS_ABI_TEST_VECTORS
int32_t zeus_hv_set_simd_reg(uint64_t vcpu, uint32_t reg, AbiVec16u8 value) {
    if (vcpu != UINT64_C(0x1122334455667788) || reg != 31u) { return -100; }
    int32_t sum = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t exp = (uint8_t)(0x10u + (uint8_t)i * 7u);
        if (value[i] != exp) { return -(i + 1); }
        sum += (int32_t)value[i];
    }
    return sum;
}

AbiVec16u8 zeus_ret_vec16(uint64_t a, uint32_t b, AbiVec16u8 v) {
    AbiVec16u8 r = v;
    for (int i = 0; i < 16; i++) {
        r[i] = (uint8_t)(v[i] ^ (uint8_t)(a + b + (uint32_t)i));
    }
    return r;
}

AbiVec16u8 zeus_ten_vec16(AbiVec16u8 v0, AbiVec16u8 v1, AbiVec16u8 v2, AbiVec16u8 v3,
                          AbiVec16u8 v4, AbiVec16u8 v5, AbiVec16u8 v6, AbiVec16u8 v7,
                          AbiVec16u8 v8, AbiVec16u8 v9) {
    AbiVec16u8 r = { 0 };
    for (int i = 0; i < 16; i++) {
        r[i] = (uint8_t)(v0[i] + v1[i] + v2[i] + v3[i] + v4[i] +
                         v5[i] + v6[i] + v7[i] + v8[i] * 2u + v9[i] * 3u);
    }
    return r;
}

AbiVec64u8 zeus_echo_vec64(uint64_t a, AbiVec64u8 v, uint32_t mask) {
    AbiVec64u8 r = v;
    for (int i = 0; i < 64; i++) {
        r[i] = (uint8_t)(v[i] ^ (uint8_t)((a & 0xffu) + mask + (uint32_t)i));
    }
    return r;
}
#endif

uint64_t zeus_tunion_ptr_read(abi_tunion_ptr_t obj, int mode) {
    if (obj._raw == NULL) return UINT64_C(0xDEAD);
    if (mode == 0) return obj._sema->val + (uint64_t)obj._sema->tag;
    return *obj._u64p;
}

uint64_t zeus_tunion_i64_mix(abi_tunion_i64_t a, uint64_t b) {
    return a.u ^ b;
}

int zeus_call_clang_suite(void) {
    int64_t m = clang_mix_args(-3, 250, -1000, 50000, 1, 2, 3, 4, -7, 300, -40, 999999);
    int64_t m_exp = -3 + 500 - 3000 + 200000 + 10 - 70 + 30000 - 40000 + 999999;
    if (m != m_exp) return 1;

    double td = clang_ten_doubles(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0);
    if (td != 1126.0) return 2;

    Small12 s12 = clang_small12((Small12){10, 20, 3}, (Small12){4, 7, 5});
    if (s12.x != 14 || s12.y != 13 || s12.z != 15) return 3;

    Hfa3f h3 = clang_hfa3f((Hfa3f){1.5f, -2.0f, 4.25f}, 4.0f);
    if (h3.x != 6.0f || h3.y != -8.0f || h3.z != 17.0f) return 4;

    Hfa4d h4 = clang_hfa4d((Hfa4d){1.0, 2.0, 3.0, 4.0}, (Hfa4d){0.5, 1.5, 2.5, 3.5});
    if (h4.a != 1.5 || h4.b != 3.5 || h4.c != 5.5 || h4.d != 7.5) return 5;

    Big48 b0 = { .a = {10, 20, 30, 40, 50, 60} };
    Big48 b1 = clang_big48(b0, 100);
    if (b1.a[0] != 110 || b1.a[5] != 660 || b0.a[0] != 10) return 6;

    double va = clang_varargs_mix(2, 10, 0.5, 20, 1.25);
    if (va != 31.75) return 7;

    unsigned __int128 ua = (((unsigned __int128)0x0102030405060708ULL) << 64) | 0xfedcba9876543210ULL;
    __int128 sb = -(((__int128)1 << 80) + 77);
    unsigned __int128 ur = clang_u128_mix(3, ua, sb);
    if (ur != ua * 3u + (unsigned __int128)sb) return 8;

#ifdef ZEUS_ABI_TEST_VECTORS
    AbiVec16u8 vin = {
        0x10, 0x17, 0x1e, 0x25, 0x2c, 0x33, 0x3a, 0x41,
        0x48, 0x4f, 0x56, 0x5d, 0x64, 0x6b, 0x72, 0x79
    };
    if (clang_hv_set_simd_reg(UINT64_C(0x1122334455667788), 31u, vin) != 1096) return 9;
    AbiVec16Post pv = vin;
    AbiVec16Gnu gv = pv;
    if (clang_hv_set_simd_reg(UINT64_C(0x1122334455667788), 31u, gv) != 1096) return 10;
    AbiVec16u8 vret = clang_ret_vec16(10u, 20u, vin);
    for (int i = 0; i < 16; i++) {
        if (vret[i] != (uint8_t)(vin[i] ^ (uint8_t)(30u + (uint32_t)i))) return 11;
    }
    AbiVec16u8 vs[10];
    for (int k = 0; k < 10; k++) {
        for (int i = 0; i < 16; i++) { vs[k][i] = (uint8_t)(k * 10 + i); }
    }
    AbiVec16u8 v10 = clang_ten_vec16(vs[0], vs[1], vs[2], vs[3], vs[4],
                                     vs[5], vs[6], vs[7], vs[8], vs[9]);
    for (int i = 0; i < 16; i++) {
        uint8_t exp = (uint8_t)(vs[0][i] + vs[1][i] + vs[2][i] + vs[3][i] + vs[4][i] +
                                vs[5][i] + vs[6][i] + vs[7][i] + vs[8][i] * 2u + vs[9][i] * 3u);
        if (v10[i] != exp) return 12;
    }
    AbiVec64u8 v64 = { 0 };
    for (int i = 0; i < 64; i++) { v64[i] = (uint8_t)(i * 3 + 7); }
    AbiVec64u8 r64 = clang_echo_vec64(0x55u, v64, 0x0au);
    for (int i = 0; i < 64; i++) {
        if (r64[i] != (uint8_t)(v64[i] ^ (uint8_t)(0x55u + 0x0au + (uint32_t)i))) return 13;
    }
#endif

    /* Transparent union calls: ZEUS caller -> Clang callee */
    struct AbiSema sema = { 7, UINT64_C(0x123456789ABCDEF0) };
    uint64_t raw_u = UINT64_C(0xCAFEBABE11223344);
    if (clang_tunion_ptr_read(&sema, 0) != UINT64_C(0x123456789ABCDEF7)) return 14;
    if (clang_tunion_ptr_read(&raw_u, 1) != raw_u) return 15;
    if (clang_tunion_ptr_read(NULL, 0) != UINT64_C(0xDEAD)) return 16;
    if (clang_tunion_i64_mix(INT64_C(-1), UINT64_C(0xFF)) != ~UINT64_C(0xFF)) return 17;
    if (clang_tunion_i64_mix(UINT64_C(0x12340000), UINT64_C(0x5678)) != UINT64_C(0x12345678)) return 18;

    return 0;
}
