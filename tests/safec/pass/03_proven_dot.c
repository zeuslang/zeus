#include <stdio.h>

__bounds_proven __attribute__((noinline))
static int dot_proven(const int *__counted_by(n) a,
                      const int *__counted_by(n) b, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += a[i] * b[i];
    }
    return s;
}

__bounds_proven
static int pick_pre(const int *__counted_by(n) a, int n, int idx)
    _Pre(0 <= idx && idx < n)
{
    return a[idx];
}

int main(void) {
    int a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int b[8] = {8, 7, 6, 5, 4, 3, 2, 1};
    int d = dot_proven(a, b, 8);
    int p = pick_pre(a, 8, 5);
    printf("%d %d\n", d, p);
    return (d == 120 && p == 6) ? 0 : 1;
}
