#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int sum10(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {
    return a + b + c + d + e + f + g + h + i + j;
}

static uint64_t test_alloca_basic(int n) {
    int local_before = 12345;
    int *buf = (int *)__builtin_alloca((size_t)n * sizeof(int));
    for (int i = 0; i < n; i++) {
        buf[i] = i * 3 + 7;
    }
    /* Call with 10 args (uses outgoing stack args on ARM64/x86_64!) to verify
       outgoing stack args never clobber the alloca buffer! */
    int s10 = sum10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    uint64_t total = (uint64_t)s10 + (uint64_t)local_before;
    for (int i = 0; i < n; i++) {
        total += (uint64_t)buf[i];
    }
    /* Second dynamic alloca in same function */
    char *s = (char *)__builtin_alloca((size_t)(n + 16));
    for (int i = 0; i < n; i++) {
        s[i] = (char)('a' + (i % 26));
    }
    s[n] = '\0';
    total += (uint64_t)strlen(s) + (uint64_t)(unsigned char)s[n - 1];
    return total;
}

int main(void) {
    uint64_t r1 = test_alloca_basic(5);
    uint64_t r2 = test_alloca_basic(37);
    uint64_t r3 = test_alloca_basic(128);
    printf("alloca=%llu,%llu,%llu\n",
           (unsigned long long)r1, (unsigned long long)r2, (unsigned long long)r3);
    return 0;
}
