/* EXPECT: [SC0011] */
int *f(void) {
    int x = 1;
    return &x;
}
