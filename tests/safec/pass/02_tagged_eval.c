#include <stdio.h>

enum Op { OP_NUM = 1, OP_ADD = 2, OP_MUL = 3 };

typedef struct ExprPair {
    int lhs;
    int rhs;
} ExprPair;

typedef struct Expr {
    enum Op tag;
    union _Tagged_union(tag) {
        int num _When(OP_NUM);
        ExprPair pair _When(OP_ADD, OP_MUL);
    } u;
} Expr;

static int eval(const Expr *e) {
    switch (e->tag) {
        case OP_NUM: return e->u.num;
        case OP_ADD: return e->u.pair.lhs + e->u.pair.rhs;
        case OP_MUL: return e->u.pair.lhs * e->u.pair.rhs;
    }
    return 0;
}

int main(void) {
    Expr e = { .tag = OP_NUM, .u = { .num = 7 } };
    int a = eval(&e);
    e.tag = OP_ADD;
    e.u.pair = (ExprPair){ a, 5 };
    int b = eval(&e);
    e.tag = OP_MUL;
    e.u.pair = (ExprPair){ b, 3 };
    int c = eval(&e);
    printf("%d %d %d\n", a, b, c);
    return (a == 7 && b == 12 && c == 36) ? 0 : 1;
}
