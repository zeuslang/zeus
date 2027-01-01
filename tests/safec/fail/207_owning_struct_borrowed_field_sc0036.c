/* EXPECT: [SC0036] */
#include <stddef.h>

struct OwningWithBorrow {
    size_t max;
    unsigned char *_Owned _Nullable __counted_by(max) data;
    unsigned char *_Nullable cursor;
};

int main(void) {
    struct OwningWithBorrow s = {0u, NULL, NULL};
    return s.cursor != NULL ? (int)*s.cursor : 0;
}
