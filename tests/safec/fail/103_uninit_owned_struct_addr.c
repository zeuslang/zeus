/* EXPECT: [SC0018] */
/* ZEUS-030: Reject passing &uninit_struct containing _Owned fields to a function */
#include <stdlib.h>

typedef struct BlobTbl {
    int *_Owned _Nullable entries;
} BlobTbl;

static void tbl_init(BlobTbl *__single t) {
    if (t->entries != NULL) { free(_Take(t->entries)); }
    t->entries = NULL;
}

int main(void) {
    BlobTbl tbl;
    tbl_init(&tbl);
    return 0;
}
