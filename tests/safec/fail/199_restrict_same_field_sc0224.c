/* EXPECT: [SC0224] */
typedef struct Pair {
    int a;
    int b;
} Pair;

static void pair_mut(int *restrict x, int *restrict y) {
    *x += 1;
    *y += 2;
}

void bad_same_field(Pair *p) {
    pair_mut(&p->a, &p->a);
}
