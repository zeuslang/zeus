#include <stdint.h>
#include <stdio.h>

typedef struct TlsPair {
    int a;
    long long b;
} TlsPair;

static int g_target = 777;

_Thread_local int tl_init_i = 42;
_Thread_local int tl_zero_i;
static _Thread_local long long tl_static_ll = -123456789LL;
static _Thread_local double tl_fp = 3.5;
__thread unsigned int tl_gnu = 0x1234u;
_Thread_local TlsPair tl_pair = { 10, 200 };
_Thread_local int tl_arr[4] = { 1, 2, 3, 4 };
_Thread_local int *tl_ptr = &g_target;
_Thread_local char tl_big_tbss[128];

static int bump_block_tls(int delta) {
    static _Thread_local int local_init = 100;
    static _Thread_local int local_zero;
    local_init += delta;
    local_zero += delta * 2;
    return local_init + local_zero;
}

static void add_via_ptr(int *p, int v) {
    *p += v;
}

int main(void) {
    if (tl_init_i != 42 || tl_zero_i != 0 || tl_static_ll != -123456789LL) {
        return 1;
    }
    if (tl_gnu != 0x1234u || tl_pair.a != 10 || tl_pair.b != 200) {
        return 2;
    }
    if (*tl_ptr != 777) {
        return 3;
    }
    for (int i = 0; i < 128; i++) {
        if (tl_big_tbss[i] != 0) { return 4; }
    }

    tl_zero_i = 99;
    add_via_ptr(&tl_init_i, 8);
    add_via_ptr(&tl_zero_i, 1);
    tl_static_ll += 123456800LL;
    tl_fp *= 2.0;
    tl_gnu ^= 0x0034u;
    tl_pair.a += 5;
    tl_pair.b += 50;

    int arr_sum = 0;
    for (int i = 0; i < 4; i++) {
        tl_arr[i] *= 10;
        arr_sum += tl_arr[i];
    }

    int b1 = bump_block_tls(5);
    int b2 = bump_block_tls(7);

    printf("tls:%d:%d:%lld:%.1f:%x:%d:%lld:%d:%d:%d:%d\n",
           tl_init_i, tl_zero_i, tl_static_ll, tl_fp, tl_gnu,
           tl_pair.a, tl_pair.b, arr_sum, b1, b2, *tl_ptr);
    return 0;
}
