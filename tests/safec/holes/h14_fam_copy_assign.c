/* EXPECT: [SC0126] */
typedef struct Fam {
    int len;
    int data[] __counted_by(len);
} Fam;
void bad(Fam *dst, const Fam *src) {
    *dst = *src; /* by-value copy of flexible-array-member struct! */
}
