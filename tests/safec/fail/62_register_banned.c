/* EXPECT: [SC0105] */
int bad(int x) {
    register int y = x + 1;
    return y;
}
