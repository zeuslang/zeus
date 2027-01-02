/* EXPECT: [SC0054] */
/* Mutating a _Post()-referenced parameter inside a GNU statement-expression must be rejected. */
#include <safec.h>

static int stmt_expr_mut(int n) _Pre(n >= 0) _Post(_Result <= n) {
    int x = ({ n = 1000; 0; });
    return x;
}

int main(void) { return stmt_expr_mut(5); }
