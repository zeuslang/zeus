/* EXPECT: [SC0004] */
/* Campaign 13 P1-2: overwriting *cur through _Owned field cursor without _Take(*cur) must fail [SC0004]. */
#include <safec.h>
#include <stdlib.h>

typedef struct Node {
    int id;
    struct Node *_Owned _Nullable next;
} Node;

typedef struct List {
    Node *_Owned _Nullable head;
} List;

void bad_overwrite(List *__single lst) {
    Node *_Owned _Nullable *cur = &lst->head;
    *cur = malloc(sizeof(Node)); /* *cur may hold a live node! */
}
