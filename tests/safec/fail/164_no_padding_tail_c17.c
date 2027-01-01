/* EXPECT: [SC0209] */
#include <safec.h>
#include <stdint.h>

typedef struct _No_padding {
    uint32_t value;
    uint8_t tag; /* 3 bytes of hidden tail padding */
} BadTailPkt;

int main(void) {
    BadTailPkt p = { 1u, 2u };
    return (int)p.tag;
}
