/* EXPECT: [SC0140] */
int ext_vararg(int x, ...);
int bad(void) {
    return ext_vararg(1, 2, 3);
}
