/* EXPECT: [SC0022] */
#include <safec.h>
#include <stddef.h>
#include <string.h>

size_t bad_strnlen_null(const char *__null_terminated _Nullable s) {
    return strnlen(s, 16u);
}
