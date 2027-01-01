/* EXPECT: [SC0001] */
/* Campaign 13 P0-2: double-close / use-after-consume of _Owned(dtor, sentinel) handle must fail [SC0001]. */
#include <safec.h>

static void my_close(int fd) { (void)fd; }
typedef _Owned(my_close, -1) int OwnedFd;
static OwnedFd my_open(void) { return 3; }

void double_close(void) {
    OwnedFd fd = my_open();
    my_close(fd);
    my_close(fd); /* Use-after-consume! */
}
