/* EXPECT: [SC0011] */
int *bad(void) {
    return ({ int x = 42; &x; });
}
