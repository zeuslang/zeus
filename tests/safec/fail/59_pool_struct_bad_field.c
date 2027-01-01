/* EXPECT: [SC0044] */
typedef struct Pool { int id; } Pool;
typedef struct BadNode {
    int *_Owned _Nullable owned_ptr;
} BadNode;
BadNode *_In_pool _Nullable palloc_bad(Pool *p) __attribute__((malloc));
void bad(Pool *p) {
    BadNode *_In_pool _Nullable n = palloc_bad(p);
    (void)n;
}
