#include <safec.h>
#include <stdio.h>

static int clamp_index(int x, int n) _Pre(n > 0) _Post(0 <= _Result && _Result < n) {
    if (x < 0) { return 0; }
    if (x >= n) { return n - 1; }
    return x;
}

static int clamp_mut_x(int x, int n) _Pre(n > 0) _Post(0 <= _Result && _Result < n) {
    /* x is NOT named in _Post, so mutating x is allowed */
    x += 1;
    if (x < 0) { return 0; }
    if (x >= n) { return n - 1; }
    return x;
}

static unsigned long smaller(unsigned long a, unsigned long b)
    _Post(_Result <= a && _Result <= b) {
    return a < b ? a : b;
}

__bounds_proven
static int pick(int i) {
    int a[4] = { 10, 20, 30, 40 };
    return a[clamp_index(i, 4)] + a[clamp_mut_x(i, 4)];
}

__bounds_proven
static int head_sum(const int *__counted_by(n) p, unsigned long n, unsigned long want) {
    int s = 0;
    unsigned long m = smaller(want, n);
    for (unsigned long i = 0u; i < m; i++) {
        s += p[i];
    }
    return s;
}

static int twice(int x, int n) _Pre(n > 0) _Post(0 <= _Result && _Result < n) {
    return clamp_index(clamp_index(x, n), n);
}

static int down(int x) _Post(_Result <= 0) {
    if (x <= 0) { return x; }
    return down(x - 1);
}

int main(void) {
    int a[4] = { 1, 2, 3, 4 };
    int r1 = pick(-5);
    int r2 = pick(1);
    int r3 = pick(99);
    int r4 = head_sum(a, 4u, 3u);
    int r5 = twice(10, 3);
    int r6 = down(4);
    printf("post_inline:%d,%d,%d,%d,%d,%d\n", r1, r2, r3, r4, r5, r6);
    return 0;
}
