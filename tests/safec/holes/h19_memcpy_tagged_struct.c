/* EXPECT: [SC0041] */
#include <string.h>
enum Kind { K_INT = 1, K_DBL = 2 };
typedef struct Val {
    enum Kind tag;
    union _Tagged_union(tag) {
        int i _When(K_INT);
        double d _When(K_DBL);
    } u;
} Val;
void bad(Val *v) {
    memset(v, 0, sizeof(*v)); /* byte-overwriting tagged union! */
}
