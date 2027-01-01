/* EXPECT: [SC0224] */
typedef struct Pair {
    int a;
    int b;
} Pair;

void bad_local_same_field(Pair *p) {
    int *restrict ra = &p->a;
    p->a = 1;
    *ra = 2;
}
