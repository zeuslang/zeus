/* EXPECT: [SC0224] */
void bad_local_restrict(int *p) {
    int *restrict q = p;
    *p = 1;
    *q = 2;
}
