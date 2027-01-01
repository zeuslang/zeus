/* EXPECT: [SC0040] */
enum Tag { T_A = 1, T_B = 2 };
typedef struct S {
    enum Tag tag;
    union _Tagged_union(tag) {
        int a _When(T_A);
        int b _When(T_B);
    } u;
} S;
extern void side_effect(void);
int bad(S *s) {
    s->tag = T_A;
    s->u.a = 10;
    side_effect(); /* non-pure call invalidates pointer-rooted tag knowledge! */
    return s->u.a;
}
