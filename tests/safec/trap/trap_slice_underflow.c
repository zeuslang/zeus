#include <safec.h>
#include <stddef.h>

__attribute__((noinline))
static int read_slice_neg(const int *__counted_by(n) p, size_t n, ptrdiff_t i) {
    if (n < 4u) { return 0; }
    _Slice(const int, s, p, 2u, 2u);
    return s[i];
}

int main(void) {
    int a[16] = {0};
    volatile ptrdiff_t i = -1;
    return read_slice_neg(a, 16u, i);
}
