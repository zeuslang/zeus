/* EXPECT: [SC0042] */
typedef struct Pool { int id; } Pool;
typedef struct PNode {
    int val;
    struct PNode *_In_pool _Nullable next;
} PNode;
PNode *_In_pool _Nullable pool_alloc(Pool *p) __attribute__((malloc));
void bad(Pool *p1, Pool *p2) {
    PNode *_In_pool _Nullable a = pool_alloc(p1);
    PNode *_In_pool _Nullable b = pool_alloc(p2);
    if (a && b) {
        a->next = b; /* cross-pool aliasing! */
    }
}
