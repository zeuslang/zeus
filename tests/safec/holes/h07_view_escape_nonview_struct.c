/* EXPECT: [SC0007] */
struct _View Slice {
    const int *p;
};
struct Holder {
    struct Slice v; /* _View embedded inside non-_View struct! */
};
int bad(const int *x) {
    struct Holder h = { .v = { .p = x } };
    return *h.v.p;
}
