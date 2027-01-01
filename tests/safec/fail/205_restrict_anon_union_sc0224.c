/* EXPECT: [SC0224] */
typedef struct S {
    int tag;
    union {
        int a;
        float b;
    };
} S;

static void mut_both(int *restrict x, float *restrict y) {
    *x = 1;
    *y = 2.0f;
}

void bad_anon_union(S *s) {
    mut_both(&s->a, &s->b);
}
