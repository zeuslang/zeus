/* EXPECT: [SC0209] */
#include <safec.h>
#include <stdint.h>

typedef struct _No_padding {
    uint8_t tag;
    uint32_t value; /* 3 bytes of hidden padding before value */
} BadPkt;

int main(void) {
    BadPkt p = { 1u, 2u };
    return (int)p.value;
}
