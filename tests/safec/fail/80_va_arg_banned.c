/* EXPECT: [SC0142] */
#include <stdarg.h>
int bad(va_list ap) {
    return va_arg(ap, int);
}
