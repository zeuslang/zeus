/* EXPECT: [SC0155] */
#include <stdlib.h>
int bad(void) {
#if defined(_WIN32)
    return _set_errno(0);
#else
    double load[3];
    return getloadavg(load, 3);
#endif
}
