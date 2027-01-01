/* EXPECT: [SC0112] */
typedef struct Pair {
    int a;
    int b;
} Pair;

int bad_same_field(Pair *p) {
    return (p->a++) + p->a;
}
