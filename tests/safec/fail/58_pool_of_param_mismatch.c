/* EXPECT: [SC0043] */
typedef struct Pool { int id; } Pool;
typedef struct Item { int x; } Item;
Item *_In_pool _Nullable palloc(Pool *p) __attribute__((malloc));
void link_item(Pool *p, Item *_In_pool_of(p) it);
void bad(Pool *p1, Pool *p2) {
    Item *_In_pool _Nullable it = palloc(p2);
    if (it) { link_item(p1, it); }
}
