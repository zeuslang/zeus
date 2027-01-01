/* EXPECT: [SC0004] */
/* Campaign 13 P0-2: leaking an _Owned(dtor, sentinel) linear handle must fail [SC0004]. */
#include <safec.h>

static void my_close(int fd) { (void)fd; }
typedef _Owned(my_close, -1) int OwnedFd;
static OwnedFd my_open(void) { return 3; }

int leak_fd(void) {
    OwnedFd fd = my_open();
    if (fd < 0) { return -1; }
    return 0; /* Leak: fd not closed! */
}
