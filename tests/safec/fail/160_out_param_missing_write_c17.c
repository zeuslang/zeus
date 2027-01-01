/* EXPECT: [SC0208] */
#include <safec.h>

static void maybe_forget_out(int *__single _Out p, int flag) {
    if (flag) {
        *p = 10;
    }
    /* BUG: else path exits without writing *p */
}

int main(void) {
    int x;
    maybe_forget_out(&x, 0);
    return x;
}
