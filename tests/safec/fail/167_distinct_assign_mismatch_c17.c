/* EXPECT: [SC0212] */
#include <safec.h>
#include <stdint.h>

typedef ZB_DISTINCT uint64_t VmId;
typedef ZB_DISTINCT uint64_t FdId;

int main(void) {
    VmId vm = 7;
    FdId fd = vm; /* BUG: cannot implicitly convert VmId to FdId */
    return (int)(uint64_t)fd;
}
