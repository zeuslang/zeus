/* EXPECT: [SC0224] */
#include <stddef.h>
#include <string.h>

void bad_memcpy_overlap(void) {
    char buf[16] = { 0 };
    memcpy(buf, buf + 4, 8u);
}
