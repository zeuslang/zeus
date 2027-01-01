/* EXPECT: [SC0100] */
int f(void) {
    void *p = &&lbl;
    goto *p;
lbl:
    return 0;
}
