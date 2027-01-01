/* EXPECT: [SC0206] */
#include <safec.h>

static void write_out(const int *__single _Out p) {
    (void)p;
}

int main(void) {
    const int x = 5;
    write_out(&x);
    return x;
}
