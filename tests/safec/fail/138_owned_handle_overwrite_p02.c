/* EXPECT: [SC0006] */
/* Campaign 13 P0-2: overwriting a live _Owned(dtor, sentinel) handle without consuming must fail [SC0006]. */
#include <safec.h>

static void my_close(int fd) { (void)fd; }
typedef _Owned(my_close, -1) int OwnedFd;
static OwnedFd my_open(void) { return 3; }

void overwrite_fd(void) {
    OwnedFd fd = my_open();
    fd = my_open(); /* Overwrite without closing! */
    my_close(fd);
}
