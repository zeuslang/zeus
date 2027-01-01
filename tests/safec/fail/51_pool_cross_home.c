/* EXPECT: [SC0042] */
struct Pool { int x; };
struct Node { int v; struct Node *_In_pool _Nullable next; };
struct Node *_In_pool_of(p) _Nullable palloc(struct Pool *p);
void f(struct Pool *p1, struct Pool *p2) {
    struct Node *_In_pool _Nullable a = palloc(p1);
    struct Node *_In_pool _Nullable b = palloc(p2);
    if (a && b) { a->next = b; }
}
