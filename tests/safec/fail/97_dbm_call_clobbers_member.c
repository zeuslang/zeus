/* EXPECT: [SC0031] */
typedef struct Buf {
    int *__counted_by(n) data;
    int n;
} Buf;
extern void maybe_shrink(Buf *b);
__bounds_proven
int bad(Buf *b, int i) {
    if (i >= 0 && i < b->n) {
        maybe_shrink(b); /* non-pure call clobbers b->n! */
        return b->data[i];
    }
    return 0;
}
