/* EXPECT: [SC0112] */
/* Campaign 22 soundness test (C19-1): dereferencing `p` in LHS `p->val` while `_Take(p)`
 * mutates `p` in RHS is genuinely unsequenced and MUST still fail [SC0112]. */
#include <safec.h>
#include <stdlib.h>

typedef struct Node {
    int val;
} Node;

static int consume_val(Node *_Owned _Nullable p) {
    int v = (p != NULL) ? p->val : 0;
    free(_Take(p));
    return v;
}

int main(void) {
    Node *_Owned _Nullable p = calloc(1u, sizeof(Node));
    if (p == NULL) { return 1; }
    p->val = consume_val(_Take(p));
    return 0;
}
