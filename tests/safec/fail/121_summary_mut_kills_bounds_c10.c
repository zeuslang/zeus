/* EXPECT: [SC0031] */
/* C10.2 negative: intra-TU helper that ACTUALLY mutates b->n must still invalidate DBM bounds */
typedef struct Buf {
    int *__counted_by(n) data;
    int n;
} Buf;

static void real_shrink(Buf *b) {
    if (b->n > 0) { b->n--; }
}

__bounds_proven
int bad(Buf *b, int i) {
    if (i >= 0 && i < b->n) {
        real_shrink(b);
        return b->data[i];
    }
    return 0;
}
