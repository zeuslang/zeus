/* EXPECT: [SC0031] */
int bad(const int *__single p) {
    return p[1]; /* non-zero index on __single! */
}
