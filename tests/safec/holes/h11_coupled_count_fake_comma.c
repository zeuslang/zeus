/* EXPECT: [SC0033] */
typedef struct Buf {
    int *__counted_by(len) data;
    int len;
} Buf;
void bad(Buf *b) {
    int dummy = 0;
    (dummy = 1, b->len = 9999); /* fake comma without updating b->data! */
    (void)dummy;
}
