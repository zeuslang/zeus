#ifndef ZEUS_ABI_COMMON_H
#define ZEUS_ABI_COMMON_H

#include <stddef.h>
#include <stdint.h>

typedef struct Small5 {
    uint8_t a, b, c, d, e;
} Small5;

typedef struct Small12 {
    int32_t x, y, z;
} Small12;

typedef struct Small16 {
    int64_t lo;
    uint64_t hi;
} Small16;

typedef struct Hfa3f {
    float x, y, z;
} Hfa3f;

typedef struct Hfa4d {
    double a, b, c, d;
} Hfa4d;

typedef struct Big48 {
    int64_t a[6];
} Big48;

#if (defined(__aarch64__) || defined(__arm64__)) && (defined(__clang__) || defined(__ZEUS__))
#define ZEUS_ABI_TEST_VECTORS 1
typedef __attribute__((ext_vector_type(16))) uint8_t AbiVec16u8;
typedef __attribute__((ext_vector_type(64))) uint8_t AbiVec64u8;
typedef uint8_t AbiVec16Post __attribute__((ext_vector_type(16)));
typedef uint8_t AbiVec16Gnu __attribute__((vector_size(16)));
#endif

/* Implemented in abi_zeus.c (compiled by ZEUS), called by abi_clang.c (compiled by Clang) */
int64_t zeus_mix_args(int8_t a0, int16_t a1, int32_t a2, int64_t a3,
                     int32_t a4, int32_t a5, int32_t a6, int32_t a7,
                     int8_t s0, int16_t s1, int32_t s2, int64_t s3);
double zeus_ten_doubles(double d0, double d1, double d2, double d3, double d4,
                       double d5, double d6, double d7, double d8, double d9);
Small5 zeus_small5(Small5 a, Small5 b);
Small12 zeus_small12(Small12 a, Small12 b);
Small16 zeus_small16(Small16 a, Small16 b);
Hfa3f zeus_hfa3f(Hfa3f a, float scale);
Hfa4d zeus_hfa4d(Hfa4d a, Hfa4d b);
Big48 zeus_big48(Big48 a, int64_t bias);
double zeus_varargs_mix(int count, ...);
unsigned __int128 zeus_u128_mix(int prefix, unsigned __int128 a, __int128 b);
#ifdef ZEUS_ABI_TEST_VECTORS
int32_t zeus_hv_set_simd_reg(uint64_t vcpu, uint32_t reg, AbiVec16u8 value);
AbiVec16u8 zeus_ret_vec16(uint64_t a, uint32_t b, AbiVec16u8 v);
AbiVec16u8 zeus_ten_vec16(AbiVec16u8 v0, AbiVec16u8 v1, AbiVec16u8 v2, AbiVec16u8 v3,
                          AbiVec16u8 v4, AbiVec16u8 v5, AbiVec16u8 v6, AbiVec16u8 v7,
                          AbiVec16u8 v8, AbiVec16u8 v9);
AbiVec64u8 zeus_echo_vec64(uint64_t a, AbiVec64u8 v, uint32_t mask);
#endif

/* Implemented in abi_clang.c (compiled by Clang), called by abi_zeus.c (compiled by ZEUS) */
int64_t clang_mix_args(int8_t a0, int16_t a1, int32_t a2, int64_t a3,
                       int32_t a4, int32_t a5, int32_t a6, int32_t a7,
                       int8_t s0, int16_t s1, int32_t s2, int64_t s3);
double clang_ten_doubles(double d0, double d1, double d2, double d3, double d4,
                         double d5, double d6, double d7, double d8, double d9);
Small12 clang_small12(Small12 a, Small12 b);
Hfa3f clang_hfa3f(Hfa3f a, float scale);
Hfa4d clang_hfa4d(Hfa4d a, Hfa4d b);
Big48 clang_big48(Big48 a, int64_t bias);
double clang_varargs_mix(int count, ...);
unsigned __int128 clang_u128_mix(int prefix, unsigned __int128 a, __int128 b);
#ifdef ZEUS_ABI_TEST_VECTORS
int32_t clang_hv_set_simd_reg(uint64_t vcpu, uint32_t reg, AbiVec16u8 value);
AbiVec16u8 clang_ret_vec16(uint64_t a, uint32_t b, AbiVec16u8 v);
AbiVec16u8 clang_ten_vec16(AbiVec16u8 v0, AbiVec16u8 v1, AbiVec16u8 v2, AbiVec16u8 v3,
                           AbiVec16u8 v4, AbiVec16u8 v5, AbiVec16u8 v6, AbiVec16u8 v7,
                           AbiVec16u8 v8, AbiVec16u8 v9);
AbiVec64u8 clang_echo_vec64(uint64_t a, AbiVec64u8 v, uint32_t mask);
#endif

/* Campaign 16 M3: GCC __attribute__((__transparent_union__)) ABI interop */
struct AbiSema { int tag; uint64_t val; };
typedef struct AbiSema *abi_sema_t;
typedef union {
    void *_raw;
    abi_sema_t _sema;
    const uint64_t *_u64p;
} abi_tunion_ptr_t __attribute__((__transparent_union__));

typedef union {
    int64_t s;
    uint64_t u;
} abi_tunion_i64_t __attribute__((__transparent_union__));

uint64_t zeus_tunion_ptr_read(abi_tunion_ptr_t obj, int mode);
uint64_t clang_tunion_ptr_read(abi_tunion_ptr_t obj, int mode);
uint64_t zeus_tunion_i64_mix(abi_tunion_i64_t a, uint64_t b);
uint64_t clang_tunion_i64_mix(abi_tunion_i64_t a, uint64_t b);

/* Called from clang main() to run ZEUS -> Clang call verification */
int zeus_call_clang_suite(void);

#endif /* ZEUS_ABI_COMMON_H */
