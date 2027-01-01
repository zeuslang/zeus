/* Safe C v0.5.30 (SC0042): function pointer parameter nullability must agree with target function */
static int first(int *_Nonnull p) {
    return *p;
}

typedef int (*callback)(int *_Nullable);

int test_fn(int *_Nullable q) {
    callback c = first;
    return c(q);
}
