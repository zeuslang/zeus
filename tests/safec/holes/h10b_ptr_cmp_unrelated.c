/* EXPECT: [SC0112] */
int bad(void) {
    int a[4] = {1, 2, 3, 4};
    int b[4] = {5, 6, 7, 8};
    return &a[0] < &b[0];
}
