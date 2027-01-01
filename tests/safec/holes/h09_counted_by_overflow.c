/* EXPECT: [SC0035] */
int bad_mul(const int *__counted_by(a * b) p, int a, int b) {
    if (a > 0 && b > 0) return p[0];
    return 0;
}
