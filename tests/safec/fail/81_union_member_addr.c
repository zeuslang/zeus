/* EXPECT: [SC0146] */
union U { int i; double d; };
int bad(void) {
    union U u = { .i = 3 };
    int *p = &u.i;
    return *p;
}
