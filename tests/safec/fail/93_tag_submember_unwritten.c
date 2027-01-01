/* EXPECT: [SC0040] */
enum Tag { T_A = 1, T_B = 2 };
typedef struct Pair { int x; int y; } Pair;
typedef struct S {
    enum Tag tag;
    union _Tagged_union(tag) {
        int a _When(T_A);
        Pair b _When(T_B);
    } u;
} S;
int bad(void) {
    S s = { .tag = T_A, .u = { .a = 1 } };
    s.tag = T_B;
    s.u.b.x = 2; /* partial sub-member write leaves s.u.b.y holding stale bytes! */
    return 0;
}
