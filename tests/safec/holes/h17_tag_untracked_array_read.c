/* EXPECT: [SC0040] */
enum Kind { K_INT = 1, K_DBL = 2 };
typedef struct Val {
    enum Kind tag;
    union _Tagged_union(tag) {
        int i _When(K_INT);
        double d _When(K_DBL);
    } u;
} Val;
double bad(const Val *__counted_by(n) arr, int n) {
    if (n > 0) return arr[0].u.d; /* untracked tagged union read without tag guard! */
    return 0.0;
}
