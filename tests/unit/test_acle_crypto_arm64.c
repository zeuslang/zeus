/* Deterministic differential & hardware-codegen test for ZEUS <arm_acle.h>
 * and ARMv8 Crypto AES / SHA-256 <arm_neon.h> intrinsics.
 * Compiles cleanly under strict ISO C11 -Wall -Wextra -Werror -Wpedantic
 * -Wshadow -Wconversion -Wsign-conversion -Wcast-qual AND -fsafe-c. */
#include <arm_acle.h>
#include <arm_neon.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__ZEUS__) && !defined(__ARM_ACLE)
#  error "Expected __ARM_ACLE predefined macro"
#endif
#if !defined(__ARM_FEATURE_CRC32)
#  error "Expected __ARM_FEATURE_CRC32 predefined macro"
#endif
#if !defined(__ARM_FEATURE_CRYPTO) || !defined(__ARM_FEATURE_AES) || !defined(__ARM_FEATURE_SHA2)
#  error "Expected __ARM_FEATURE_CRYPTO / AES / SHA2 predefined macros"
#endif

static uint32_t sw_crc32_step(uint32_t crc, uint64_t val, unsigned nbytes, uint32_t poly) {
    for (unsigned i = 0u; i < nbytes; i++) {
        crc ^= (uint32_t)((val >> (i * 8u)) & 0xffu);
        for (unsigned b = 0u; b < 8u; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ poly) : (crc >> 1);
        }
    }
    return crc;
}

/* Exercises all 8 hardware CRC32/CRC32C intrinsics */
__attribute__((noinline))
static uint32_t test_hw_crc32_all(uint32_t seed, const uint8_t buf[static 16]) {
    uint32_t a = seed;
    uint16_t h = (uint16_t)((uint16_t)buf[1] | ((uint16_t)buf[2] << 8));
    uint32_t w = (uint32_t)buf[3] | ((uint32_t)buf[4] << 8) |
                 ((uint32_t)buf[5] << 16) | ((uint32_t)buf[6] << 24);
    uint64_t d = 0u;
    for (unsigned i = 0u; i < 8u; i++) {
        d |= ((uint64_t)buf[7u + i]) << (i * 8u);
    }
    a = __crc32b(a, buf[0]);
    a = __crc32h(a, h);
    a = __crc32w(a, w);
    a = __crc32d(a, d);
    uint32_t c = seed ^ 0xa5a55a5au;
    c = __crc32cb(c, buf[0]);
    c = __crc32ch(c, h);
    c = __crc32cw(c, w);
    c = __crc32cd(c, d);
    return a ^ c;
}

/* Exercises compiler CRC-32 idiom recognition (8-step bitwise -> hardware crc32b/crc32cb) */
__attribute__((noinline))
static uint32_t crc32_ieee_loop(uint32_t crc, const uint8_t *p, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
        }
    }
    return crc;
}

__attribute__((noinline))
static uint32_t crc32c_loop(uint32_t crc, const uint8_t *p, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82f63b78u) : (crc >> 1);
        }
    }
    return crc;
}

/* FIPS-197 Appendix B AES-128 encrypt + decrypt roundtrip using ARMv8 AES instructions */
__attribute__((noinline))
static void aes128_roundtrip_hw(const uint8_t rk[static 11][16], const uint8_t pt[static 16],
                                uint8_t ct_out[static 16], uint8_t dec_out[static 16]) {
    uint8x16_t s = vld1q_u8(pt);
    for (int r = 0; r < 9; r++) {
        s = vaeseq_u8(s, vld1q_u8(rk[r]));
        s = vaesmcq_u8(s);
    }
    s = vaeseq_u8(s, vld1q_u8(rk[9]));
    s = veorq_u8(s, vld1q_u8(rk[10]));
    vst1q_u8(ct_out, s);

    /* Equivalent Inverse Cipher (FIPS-197 §5.3.5) with vaesdq_u8 + vaesimcq_u8 */
    uint8x16_t d = vld1q_u8(ct_out);
    d = vaesdq_u8(d, vld1q_u8(rk[10]));
    d = vaesimcq_u8(d);
    for (int r = 9; r >= 2; r--) {
        d = vaesdq_u8(d, vaesimcq_u8(vld1q_u8(rk[r])));
        d = vaesimcq_u8(d);
    }
    d = vaesdq_u8(d, vaesimcq_u8(vld1q_u8(rk[1])));
    d = veorq_u8(d, vld1q_u8(rk[0]));
    vst1q_u8(dec_out, d);
}

/* NIST FIPS 180-4 SHA-256 single-block compression using ARMv8 SHA-256 instructions */
static const uint32_t k_sha256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

__attribute__((noinline))
static void sha256_block_hw(uint32_t state[static 8], const uint32_t msg_words[static 16]) {
    uint32x4_t abcd = vld1q_u32(state);
    uint32x4_t efgh = vld1q_u32(state + 4);
    uint32x4_t abcd0 = abcd;
    uint32x4_t efgh0 = efgh;

    uint32x4_t m0 = vld1q_u32(msg_words + 0);
    uint32x4_t m1 = vld1q_u32(msg_words + 4);
    uint32x4_t m2 = vld1q_u32(msg_words + 8);
    uint32x4_t m3 = vld1q_u32(msg_words + 12);

    for (int r = 0; r < 64; r += 4) {
        uint32x4_t wk = vaddq_u32(m0, vld1q_u32(k_sha256 + r));
        uint32x4_t old_abcd = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, old_abcd, wk);
        if (r < 48) {
            uint32x4_t next_m = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
            m0 = m1;
            m1 = m2;
            m2 = m3;
            m3 = next_m;
        } else {
            m0 = m1;
            m1 = m2;
            m2 = m3;
        }
    }

    vst1q_u32(state, vaddq_u32(abcd, abcd0));
    vst1q_u32(state + 4, vaddq_u32(efgh, efgh0));
}

int main(void) {
    /* 1. Hardware CRC32 & CRC32C intrinsics + software golden check */
    uint8_t data[32];
    for (unsigned i = 0u; i < 32u; i++) {
        data[i] = (uint8_t)(i * 19u + 7u);
    }
    uint32_t hw_mix = test_hw_crc32_all(0x12345678u, data);
    uint16_t h = (uint16_t)((uint16_t)data[1] | ((uint16_t)data[2] << 8));
    uint32_t w = (uint32_t)data[3] | ((uint32_t)data[4] << 8) |
                 ((uint32_t)data[5] << 16) | ((uint32_t)data[6] << 24);
    uint64_t d = 0u;
    for (unsigned i = 0u; i < 8u; i++) {
        d |= ((uint64_t)data[7u + i]) << (i * 8u);
    }
    uint32_t sw_a = 0x12345678u;
    sw_a = sw_crc32_step(sw_a, data[0], 1u, 0xedb88320u);
    sw_a = sw_crc32_step(sw_a, h, 2u, 0xedb88320u);
    sw_a = sw_crc32_step(sw_a, w, 4u, 0xedb88320u);
    sw_a = sw_crc32_step(sw_a, d, 8u, 0xedb88320u);
    uint32_t sw_c = 0x12345678u ^ 0xa5a55a5au;
    sw_c = sw_crc32_step(sw_c, data[0], 1u, 0x82f63b78u);
    sw_c = sw_crc32_step(sw_c, h, 2u, 0x82f63b78u);
    sw_c = sw_crc32_step(sw_c, w, 4u, 0x82f63b78u);
    sw_c = sw_crc32_step(sw_c, d, 8u, 0x82f63b78u);
    if (hw_mix != (sw_a ^ sw_c)) {
        fprintf(stderr, "CRC32 mismatch: hw=%08x sw=%08x\n", hw_mix, sw_a ^ sw_c);
        return 1;
    }

    uint32_t loop_ieee = crc32_ieee_loop(0xffffffffu, data, sizeof(data)) ^ 0xffffffffu;
    uint32_t loop_c    = crc32c_loop(0xffffffffu, data, sizeof(data)) ^ 0xffffffffu;
    printf("crc32_hw=%08x ieee=%08x crc32c=%08x\n", hw_mix, loop_ieee, loop_c);

    /* 2. ACLE bit/byte/barrier helpers */
#if defined(__ZEUS__) || defined(__clang__)
    __nop();
    __dmb(0xf);
    __dsb(0xf);
    __isb(0xf);
#endif
    uint32_t b32 = __rev(0x12345678u);
    b32 ^= __rev16(0x12345678u);
    b32 ^= (uint32_t)(uint16_t)__revsh((int16_t)0x1234);
    b32 ^= __rbit(0x80000003u);
    b32 ^= __ror(0xdeadbeefu, 13u);
    b32 ^= __clz(0x00012340u);
    b32 ^= __cls(0x00012340u);
    b32 ^= __cls(0xffff0001u);
    uint64_t b64 = __revll(0x0123456789abcdefull);
    b64 ^= __rbitll(0x8000000000000003ull);
    b64 ^= __rorll(0xfedcba9876543210ull, 19u);
    b64 ^= (uint64_t)__clzll(0x0000000100000000ull);
    b64 ^= (uint64_t)__clsll(0xfffffff000000000ull);
    printf("acle_bits=%08x %016llx\n", b32, (unsigned long long)b64);

    /* 3. FIPS-197 Appendix B AES-128 known-answer test + decrypt roundtrip */
    static const uint8_t rk[11][16] = {
        {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c},
        {0xa0,0xfa,0xfe,0x17,0x88,0x54,0x2c,0xb1,0x23,0xa3,0x39,0x39,0x2a,0x6c,0x76,0x05},
        {0xf2,0xc2,0x95,0xf2,0x7a,0x96,0xb9,0x43,0x59,0x35,0x80,0x7a,0x73,0x59,0xf6,0x7f},
        {0x3d,0x80,0x47,0x7d,0x47,0x16,0xfe,0x3e,0x1e,0x23,0x7e,0x44,0x6d,0x7a,0x88,0x3b},
        {0xef,0x44,0xa5,0x41,0xa8,0x52,0x5b,0x7f,0xb6,0x71,0x25,0x3b,0xdb,0x0b,0xad,0x00},
        {0xd4,0xd1,0xc6,0xf8,0x7c,0x83,0x9d,0x87,0xca,0xf2,0xb8,0xbc,0x11,0xf9,0x15,0xbc},
        {0x6d,0x88,0xa3,0x7a,0x11,0x0b,0x3e,0xfd,0xdb,0xf9,0x86,0x41,0xca,0x00,0x93,0xfd},
        {0x4e,0x54,0xf7,0x0e,0x5f,0x5f,0xc9,0xf3,0x84,0xa6,0x4f,0xb2,0x4e,0xa6,0xdc,0x4f},
        {0xea,0xd2,0x73,0x21,0xb5,0x8d,0xba,0xd2,0x31,0x2b,0xf5,0x60,0x7f,0x8d,0x29,0x2f},
        {0xac,0x77,0x66,0xf3,0x19,0xfa,0xdc,0x21,0x28,0xd1,0x29,0x41,0x57,0x5c,0x00,0x6e},
        {0xd0,0x14,0xf9,0xa8,0xc9,0xee,0x25,0x89,0xe1,0x3f,0x0c,0xc8,0xb6,0x63,0x0c,0xa6}
    };
    static const uint8_t pt[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    static const uint8_t exp_ct[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint8_t ct[16], dec[16];
    aes128_roundtrip_hw(rk, pt, ct, dec);
    if (memcmp(ct, exp_ct, 16u) != 0 || memcmp(dec, pt, 16u) != 0) {
        fprintf(stderr, "AES-128 FIPS-197 mismatch!\n");
        return 2;
    }
    printf("aes128=");
    for (int i = 0; i < 16; i++) { printf("%02x", ct[i]); }
    printf("\n");

    /* 4. NIST FIPS 180-4 SHA-256("abc") known-answer test */
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint32_t msg[16];
    memset(msg, 0, sizeof(msg));
    msg[0] = 0x61626380u; /* "abc" + 0x80 */
    msg[15] = 24u;        /* bit length = 24 */
    sha256_block_hw(st, msg);
    static const uint32_t exp_sha[8] = {
        0xba7816bfu, 0x8f01cfeau, 0x414140deu, 0x5dae2223u,
        0xb00361a3u, 0x96177a9cu, 0xb410ff61u, 0xf20015adu
    };
    if (memcmp(st, exp_sha, sizeof(exp_sha)) != 0) {
        fprintf(stderr, "SHA-256('abc') FIPS 180-4 mismatch: %08x %08x\n", st[0], st[1]);
        return 3;
    }
    printf("sha256=");
    for (int i = 0; i < 8; i++) { printf("%08x", st[i]); }
    printf("\n");

    return 0;
}
