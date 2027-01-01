/* EXPECT: [SC0128] */
#include <string.h>
typedef struct Fam {
    int len;
    int data[] __counted_by(len);
} Fam;
void bad(Fam *f) {
    memset(f, 0, sizeof(*f));
}
