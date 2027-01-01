#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdckdint.h>

static_assert(__STDC_VERSION__ == 202311L);
#ifdef __ZEUS__
static_assert(__STDC_NO_VLA__ == 1);
static_assert(__STDC_NO_COMPLEX__ == 1);
#endif

/* #elifdef and #elifndef */
#define HAS_B 1
#ifdef HAS_A
#  define PICKED 10
#elifdef HAS_B
#  define PICKED 20
#else
#  define PICKED 30
#endif
static_assert(PICKED == 20);

#ifdef HAS_A
#  define PICKED2 100
#elifndef HAS_C
#  define PICKED2 200
#else
#  define PICKED2 300
#endif
static_assert(PICKED2 == 200);

/* Binary literals & digit separators & true/false in #if */
#if 0b1010'0101 == 0xA5 && 1'000'000 == 1000000 && true && !false
#  define IF_C23_OK 1
#else
#  define IF_C23_OK 0
#endif
static_assert(IF_C23_OK == 1);

/* #embed with full file, limit, prefix, suffix, and if_empty */
static const unsigned char emb_full[] = {
#embed "embed_data.bin"
};

static const unsigned char emb_lim[] = {
#embed "embed_data.bin" limit(4) prefix(0xAA,) suffix(,0xBB)
};

static const unsigned char emb_empty[] = {
#embed "embed_empty.bin" prefix(0x11,) suffix(,0x22) if_empty(0x77, 0x88)
};

static const unsigned char emb_lim0[] = {
#embed "embed_data.bin" limit(0) if_empty(0x99)
};

int main(void) {
    int bin = 0b1100'1010;
    int dec = 1'234'567;
    unsigned hex = 0xDE'AD'BE'EFu;
    double flt = 1'000.25'0;

    int32_t s32 = 0;
    bool ov1 = ckd_add(&s32, INT32_MAX, 1);
    int32_t s32_ok = 0;
    bool ov2 = ckd_add(&s32_ok, 100, 234);
    int32_t sub_r = 0;
    bool ov3 = ckd_sub(&sub_r, INT32_MIN, 1);
    uint64_t mul_r = 0;
    bool ov4 = ckd_mul(&mul_r, UINT64_C(1'000'000'000'000), UINT64_C(1'000'000'000'000));
    int64_t mul_ok = 0;
    bool ov5 = ckd_mul(&mul_ok, 1'000, 2'000);

    printf("lit=%d,%d,%x,%.2f\n", bin, dec, hex, flt);
    printf("ckd=%d:%d,%d:%d,%d,%d,%d:%lld\n",
           (int)ov1, (int)s32, (int)ov2, (int)s32_ok, (int)ov3, (int)ov4,
           (int)ov5, (long long)mul_ok);
    printf("emb_full=%zu:%02x,%02x,%02x,%02x,%02x,%02x\n",
           sizeof(emb_full), emb_full[0], emb_full[1], emb_full[2],
           emb_full[3], emb_full[4], emb_full[5]);
    printf("emb_lim=%zu:%02x,%02x,%02x,%02x,%02x,%02x\n",
           sizeof(emb_lim), emb_lim[0], emb_lim[1], emb_lim[2],
           emb_lim[3], emb_lim[4], emb_lim[5]);
    printf("emb_empty=%zu:%02x,%02x emb_lim0=%zu:%02x\n",
           sizeof(emb_empty), emb_empty[0], emb_empty[1],
           sizeof(emb_lim0), emb_lim0[0]);
    return 0;
}
