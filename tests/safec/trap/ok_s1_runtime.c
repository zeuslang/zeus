#include <stdlib.h>

struct Flex {
    int len;
    int data[] __counted_by(len);
};

static int sum_counted(const int *__counted_by(n) p, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += p[i];
    }
    return s;
}

static int str_ok(const char *s) {
    int n = 0;
    while (s[n] != '\0') { n++; }
    return n;
}

int main(void) {
    /* 1. Zero-initialized local (verified inside __unsafe to bypass definite-init error) */
    int uninit_local;
    __unsafe {
        if (uninit_local != 0) return 1;
    }

    /* 2. Valid wide pointer arithmetic including one-past-the-end without deref */
    int arr[4] = {10, 20, 30, 40};
    int *end = &arr[4];
    int *p = arr;
    int total = 0;
    while (p < end) {
        total += *p;
        p++;
    }
    if (total != 100) return 2;

    /* 3. Valid __counted_by */
    if (sum_counted(arr, 4) != 100) return 3;

    /* 4. Valid null-terminated string scan (ntBounded) */
    char sbuf[4] = {'h', 'i', '\0', 'x'};
    if (str_ok(sbuf) != 2) return 4;

    /* 5. Zeroed malloc */
    int *_Owned _Nullable heap = malloc(16u);
    if (!heap) return 5;
    if (heap[0] != 0) { free(_Take(heap)); return 6; }
    free(_Take(heap));

    /* 6. Wrapping signed arithmetic */
    volatile int big = 2147483647;
    int wrapped = big + 1;
    if (wrapped != (-2147483647 - 1)) return 7;

    /* 7. Valid float-to-int */
    volatile double d = -42.5;
    if ((int)d != -42) return 8;

    return 0;
}
