/* EXPECT: [SC0224] */
typedef struct Pair {
    int a;
    int b;
} Pair;

static void whole_and_field(Pair *restrict whole, int *restrict field) {
    whole->b += 1;
    *field += 2;
}

void bad_whole_vs_field(Pair *p) {
    whole_and_field(p, &p->b);
}
