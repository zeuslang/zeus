/* Safe C v0.5.29: count field in __counted_by must be in the same struct (not an enclosing struct) */
struct Parent {
    int n;
    struct Child {
        int *__counted_by(n) items;
    } child;
};

int use_child(struct Child *c) {
    return c->items[0];
}
