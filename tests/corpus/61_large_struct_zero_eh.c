#include <stdint.h>
#include <stdio.h>

/* ZEUS-026: Large stack struct { 0 } bulk zero-init, by-value return/pass,
 * and Mach-O __eh_frame FDE verification for frames > 16 KiB. */
#if defined(__wasm__)
#define BIG_BUF_LEN 16384u
#else
#define BIG_BUF_LEN 330000u
#endif

typedef struct Big {
    uint8_t buf[BIG_BUF_LEN];
    int x;
} Big;

static Big make_big(int v) {
    Big b = { 0 };
    b.buf[0] = (uint8_t)(v & 0xff);
    b.buf[BIG_BUF_LEN - 1u] = (uint8_t)((v + 7) & 0xff);
    b.x = v;
    return b;
}

static int check_big_val(Big b) {
    uint32_t sum = 0u;
    for (uint32_t i = 1u; i < BIG_BUF_LEN - 1u; i++) {
        sum += b.buf[i];
    }
    return (sum == 0u && b.buf[0] == (uint8_t)(b.x & 0xff) &&
            b.buf[BIG_BUF_LEN - 1u] == (uint8_t)((b.x + 7) & 0xff))
               ? b.x : -1;
}

int main(void) {
    Big a = make_big(42);
    Big z = { 0 };
    int r = check_big_val(a);
    int zok = (z.x == 0 && z.buf[0] == 0u && z.buf[BIG_BUF_LEN - 1u] == 0u);
    printf("big=%d zok=%d\n", r, zok);
    return (r == 42 && zok == 1) ? 0 : 1;
}
