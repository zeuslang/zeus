/* Safe C v0.5.30 (SC0042): casting a function to a fn-ptr with incompatible nullability is an error */
static int *_Nullable maybe_null(int x) {
    (void)x;
    return 0;
}

typedef int *_Nonnull (*nonnull_ret_fn)(int);

int test_cast(void) {
    nonnull_ret_fn f = (nonnull_ret_fn)maybe_null;
    return *f(1);
}
