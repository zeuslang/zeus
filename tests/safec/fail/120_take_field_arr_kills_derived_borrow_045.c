/* ZEUS-045 negative test: _Take(st->rasts[0]) MUST still kill borrows derived from st->rasts[0] ([SC0001]). */
#include <stdlib.h>

struct Node45Neg {
    int val;
};

struct Tables45Neg {
    struct Node45Neg *_Owned _Nullable rasts[4];
};

struct Ctx45Neg {
    struct Tables45Neg *_Owned _Nullable states;
};

int main(void) {
    struct Ctx45Neg ctx = { NULL };
    struct Tables45Neg *_Owned _Nullable t = (struct Tables45Neg *)calloc(1u, sizeof(struct Tables45Neg));
    struct Node45Neg *_Owned _Nullable n = (struct Node45Neg *)calloc(1u, sizeof(struct Node45Neg));
    if (t == NULL || n == NULL) {
        if (t != NULL) { free(t); }
        if (n != NULL) { free(n); }
        return 0;
    }
    n->val = 9;
    t->rasts[0] = _Take(n);
    ctx.states = _Take(t);

    struct Tables45Neg *__single _Nullable st = ctx.states;
    int out = 0;
    if (st != NULL && st->rasts[0] != NULL) {
        struct Node45Neg *__single borrowed = st->rasts[0];
        struct Node45Neg *_Owned _Nullable moved = _Take(st->rasts[0]);
        out = borrowed->val; /* MUST FAIL [SC0001]: derived borrow invalidated by _Take! */
        if (moved != NULL) { free(moved); }
    }
    struct Tables45Neg *_Owned _Nullable dt = _Take(ctx.states);
    if (dt != NULL) {
        for (size_t i = 0u; i < 4u; i++) {
            struct Node45Neg *_Owned _Nullable e = _Take(dt->rasts[i]);
            if (e != NULL) { free(e); }
        }
        free(dt);
    }
    return out;
}
