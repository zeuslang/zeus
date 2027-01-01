/* EXPECT: [SC0033] */
typedef struct Buf {
    int *__counted_by(len) data;
    int len;
} Buf;
void bad(Buf *b) {
    b->len++; /* incrementing coupled count field without _Set! */
}
