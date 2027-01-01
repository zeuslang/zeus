/* EXPECT: [SC0131] */
#include <string.h>
typedef size_t (*StrlenFn)(const char *);
size_t bad(const char *s) {
    StrlenFn fp = strlen;
    return fp(s);
}
