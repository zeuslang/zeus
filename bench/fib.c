#include <stdint.h>

extern int printf(const char *fmt, ...);

static int64_t fib(int64_t n) {
    if (n <= 1) return n;
    return fib(n - 1) + fib(n - 2);
}

int main(void) {
    int64_t r = fib(38);
    printf("fib(38)=%lld\n", (long long)r);
    return r == 39088169 ? 0 : 1;
}
