#include <stdint.h>
#include <stddef.h>

extern int printf(const char *fmt, ...);

struct Record {
    uint8_t tag;
    union {
        struct { int32_t x; int32_t y; };
        int64_t packed;
    };
    unsigned u3 : 3;
    int s5 : 5;
};

int main(void) {
    struct Record r = { .tag = 7, .x = -12, .y = 34, .u3 = 6, .s5 = -9 };
    struct Record copy = r;
    copy.s5 += 2;
    copy.x *= 3;
    struct Record lit = (struct Record){ .tag = 2, .x = 100, .y = 200, .u3 = 5, .s5 = -1 };
    printf("sz=%zu off=%zu,%zu r=%d,%d,%u,%d copy=%d,%d lit=%d,%d,%u,%d\n",
           sizeof(struct Record), offsetof(struct Record, x), offsetof(struct Record, y),
           r.x, r.y, r.u3, r.s5, copy.x, copy.s5, lit.x, lit.y, lit.u3, lit.s5);
    return 0;
}
