/* EXPECT: [SC0109] */
int bad(int *p) {
    int *q = __unsafe_forge_single(int *, p);
    return *q;
}
