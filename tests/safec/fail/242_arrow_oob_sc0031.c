/* EXPECT: [SC0031] */
struct S { int x; };
int bad(struct S *p) {
    return (p + 5)->x;
}
