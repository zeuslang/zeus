/* EXPECT: [SC0011] */
int bad(void) {
    int *q = ({ int x = 42; &x; });
    return *q;
}
