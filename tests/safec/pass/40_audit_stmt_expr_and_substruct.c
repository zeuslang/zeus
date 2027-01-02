/* Safe C regression pass test:
 *  - Statement expression if/else disjoint frees (must NOT false-positive double-free)
 *  - Statement expression local init + return value (must NOT false-positive [SC0018] or [SC0011])
 *  - Sub-struct pointer overwrite after emptying sub-struct while sibling _Owned stays live
 */
#include <safec.h>
#include <stdlib.h>

typedef struct Sub {
    int *_Owned _Nullable p;
} Sub;

typedef struct Outer {
    Sub sub;
    int *_Owned _Nullable other;
} Outer;

static int test_stmt_expr_branches(int c) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return 0; }
    *p = 7;
    int v = ({
        int res = *p;
        if (c) {
            free(_Take(p));
        } else {
            free(_Take(p));
        }
        res;
    });
    return v;
}

static int test_substruct_overwrite(void) {
    Outer o = {0};
    o.sub.p = malloc(sizeof(int));
    o.other = malloc(sizeof(int));
    if (!o.sub.p || !o.other) {
        free(_Take(o.sub.p));
        free(_Take(o.other));
        return 0;
    }
    *o.sub.p = 11;
    *o.other = 31;
    int sum = *o.sub.p;
    free(_Take(o.sub.p));
    Sub *sp = &o.sub;
    *sp = (Sub){0};
    if (o.other) { sum += *o.other; }
    free(_Take(o.other));
    return sum;
}

int main(void) {
    int a = test_stmt_expr_branches(1);
    int b = test_stmt_expr_branches(0);
    int c = test_substruct_overwrite();
    return (a == 7 && b == 7 && c == 42) ? 0 : 1;
}
