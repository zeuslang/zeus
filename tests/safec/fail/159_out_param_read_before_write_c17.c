/* EXPECT: [SC0207] */
#include <safec.h>

static int read_out_early(int *__single _Out p) {
    int prev = *p; /* BUG: read before write on _Out param */
    *p = prev + 1;
    return prev;
}

int main(void) {
    int x;
    return read_out_early(&x);
}
