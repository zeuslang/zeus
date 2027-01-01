#include <stdarg.h>
#include <stdint.h>

extern int printf(const char *fmt, ...);

static int sum_ints(int n, ...) {
    va_list ap;
    va_start(ap, n);
    va_list copy;
    va_copy(copy, ap);
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += va_arg(ap, int);
    }
    int first = va_arg(copy, int);
    va_end(copy);
    va_end(ap);
    return total * 100 + first;
}

static void qsort_int(int *a, int lo, int hi) {
    if (lo >= hi) return;
    int pivot = a[(lo + hi) / 2];
    int i = lo, j = hi;
    while (i <= j) {
        while (a[i] < pivot) i++;
        while (a[j] > pivot) j--;
        if (i <= j) {
            int tmp = a[i];
            a[i] = a[j];
            a[j] = tmp;
            i++;
            j--;
        }
    }
    if (lo < j) qsort_int(a, lo, j);
    if (i < hi) qsort_int(a, i, hi);
}

int main(void) {
    int va_res = sum_ints(5, 3, 7, 11, 13, 17);
    int arr[8] = {42, -5, 19, 0, 100, 7, -5, 12};
    qsort_int(arr, 0, 7);
    printf("va=%d sorted=%d,%d,%d,%d,%d,%d,%d,%d\n",
           va_res, arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7]);
    return 0;
}
