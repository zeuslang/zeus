/* EXPECT: [SC0127] */
typedef struct Fam {
    int len;
    int data[] __counted_by(len);
} Fam;
int bad(char *buf) {
    Fam *f = (Fam *)buf;
    return f->len;
}
