#include <stdio.h>

typedef struct _View Slice {
    const int *__counted_by(n) data;
    int n;
} Slice;

static int sum_slice(Slice s) {
    int total = 0;
    for (int i = 0; i < s.n; i++) {
        total += s.data[i];
    }
    return total;
}

typedef int (*ScaleCb)(void *user);

static int apply_all(const int *__counted_by(n) arr, int n, ScaleCb _Noescape cb, void *_Noescape user)
#if defined(__clang__) || defined(__ZEUS__) || defined(__SAFE_C__)
    __attribute__((callback(cb, user)))
#endif
{
    int acc = 0;
    int factor = cb(user);
    for (int i = 0; i < n; i++) {
        acc += arr[i] * factor;
    }
    return acc;
}

static int scale_cb(void *user) {
    return *(int *)user;
}

int main(void) {
    int arr[4] = {2, 4, 6, 8};
    Slice s = { arr, 4 };
    int a = sum_slice(s);
    int factor = 3;
    int b = apply_all(arr, 4, scale_cb, &factor);
    const char *_Static tag = "ok";
    printf("%s %d %d\n", tag, a, b);
    return (a == 20 && b == 60) ? 0 : 1;
}
