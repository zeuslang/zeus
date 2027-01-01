/* EXPECT: [SC0170] */
#include <string.h>
struct _Private Secret {
    int key;
};
void bad(struct Secret *s) {
    memset(s, 0, sizeof(*s)); /* bypassing _Private via memset! */
}
