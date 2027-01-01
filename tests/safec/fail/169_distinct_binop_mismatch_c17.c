/* EXPECT: [SC0212] */
#include <safec.h>
#include <stdint.h>

typedef ZB_DISTINCT uint64_t VmId;
typedef ZB_DISTINCT uint64_t FdId;

int main(void) {
    VmId a = 3;
    FdId b = 4;
    if (a == b) { return 1; } /* BUG: mixing distinct types in binary comparison */
    return 0;
}
