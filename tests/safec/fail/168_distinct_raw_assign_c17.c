/* EXPECT: [SC0212] */
#include <safec.h>
#include <stdint.h>

typedef ZB_DISTINCT uint64_t VmId;

int main(void) {
    uint64_t raw = 42u;
    VmId vm = raw; /* BUG: non-literal uint64_t requires explicit cast to VmId */
    return (int)(uint64_t)vm;
}
