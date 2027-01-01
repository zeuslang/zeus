#include <limits.h>
#include <stdint.h>
#include <stdio.h>

static int64_t dot_i32_i64(const int32_t *a, const int32_t *b, int n, int64_t init) {
    int64_t sum = init;
    for (int i = 0; i < n; i++) {
        sum += (int64_t)a[i] * (int64_t)b[i];
    }
    return sum;
}

static int64_t stencil3_i32_i64(const int32_t *a, int n, int64_t init) {
    int64_t acc = init;
    for (int i = 1; i + 1 < n; i++) {
        acc += (int64_t)a[i - 1] + (int64_t)a[i] * 2 + (int64_t)a[i + 1];
    }
    return acc;
}

static int64_t sum_scaled_i32_i64(const int32_t *a, int n, int32_t k) {
    int64_t acc = 12345;
    for (int i = 0; i < n; i++) {
        acc += (int64_t)a[i] * (int64_t)k;
    }
    return acc;
}

static int64_t sum_plain_i32_i64(const int32_t *a, int n) {
    int64_t acc = -999;
    for (int i = 0; i < n; i++) {
        acc += (int64_t)a[i];
    }
    return acc;
}

int main(void) {
    int32_t a[135];
    int32_t b[135];
    for (int i = 0; i < 135; i++) {
        if (i == 3) {
            a[i] = INT32_MAX;
            b[i] = INT32_MIN;
        } else if (i == 19) {
            a[i] = INT32_MIN;
            b[i] = INT32_MIN;
        } else if (i == 37) {
            a[i] = INT32_MAX;
            b[i] = INT32_MAX;
        } else {
            a[i] = (i * 1103515245 + 12345) ^ (i * -7919);
            b[i] = (i * -265443576 + 98765) ^ (i * 65537);
        }
    }

    int sizes[] = { 0, 1, 2, 3, 7, 8, 15, 16, 17, 18, 31, 32, 33, 64, 129, 135 };
    int nsizes = (int)(sizeof(sizes) / sizeof(sizes[0]));
    for (int s = 0; s < nsizes; s++) {
        int n = sizes[s];
        printf("n=%d dot=%lld st=%lld sc=%lld pl=%lld\n", n,
               (long long)dot_i32_i64(a, b, n, -777777LL),
               (long long)stencil3_i32_i64(a, n, 555555LL),
               (long long)sum_scaled_i32_i64(a, n, -17),
               (long long)sum_plain_i32_i64(a, n));
    }
    return 0;
}
