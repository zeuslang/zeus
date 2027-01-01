/* EXPECT: [SC0001] */
struct Pool { int x; };
struct Node { int v; struct Node *_In_pool _Nullable next; };
struct Node *_In_pool_of(p) _Nullable palloc(struct Pool *p);
void preset(struct Pool *_Resets_pool p);
int f(struct Pool *p) {
    struct Node *_In_pool _Nullable a = palloc(p);
    if (a) {
        preset(p);
        return a->v;
    }
    return 0;
}
