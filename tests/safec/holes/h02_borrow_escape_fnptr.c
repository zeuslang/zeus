/* EXPECT: [SC0011] */
typedef void (*EscapeFn)(int **out, int *src);
static void stash(int **out, int *src) { (void)out; (void)src; }
int *bad(int **slot) {
    int local = 42;
    EscapeFn fp = stash;
    fp(slot, &local);
    return *slot;
}
