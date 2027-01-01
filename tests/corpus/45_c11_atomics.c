#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __STDC_NO_ATOMICS__
#error "__STDC_NO_ATOMICS__ must not be defined"
#endif

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "bool lock-free");
_Static_assert(ATOMIC_CHAR_LOCK_FREE == 2, "char lock-free");
_Static_assert(ATOMIC_SHORT_LOCK_FREE == 2, "short lock-free");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "int lock-free");
_Static_assert(ATOMIC_LONG_LOCK_FREE == 2, "long lock-free");
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, "llong lock-free");
_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2, "pointer lock-free");

typedef struct SmallPair {
    uint16_t a;
    uint16_t b;
} SmallPair;

typedef struct Node {
    _Atomic(int) refcount;
    _Atomic uint64_t flags;
} Node;

static _Atomic int g_counter = ATOMIC_VAR_INIT(10);
static atomic_flag g_flag = ATOMIC_FLAG_INIT;

static int test_generic_and_types(void) {
    _Atomic int ai = 7;
    _Atomic(long long) all = 99;
    int * _Atomic ap = NULL;
    _Atomic int *pa = &ai;
    int g1 = _Generic(ai, int: 1, default: 0);
    int g2 = _Generic(pa, _Atomic int *: 2, int *: 3, default: 0);
    int g3 = _Generic(ai = 8, int: 4, default: 0);
    int g4 = _Generic(++ai, int: 5, default: 0);
    int g5 = _Generic(ai++, int: 6, default: 0);
    (void)all;
    (void)ap;
    if (g1 != 1 || g2 != 2 || g3 != 4 || g4 != 5 || g5 != 6) {
        return 1;
    }
    if (ai != 7) {
        return 2;
    }
    if (sizeof(_Atomic(SmallPair)) != 4u || _Alignof(_Atomic(SmallPair)) < 4u) {
        return 3;
    }
    if (!atomic_is_lock_free(&ai) || !atomic_is_lock_free(&all)) {
        return 4;
    }
    return 0;
}

static int test_scalar_widths(void) {
    atomic_uchar a8;
    atomic_init(&a8, 0x10u);
    if (atomic_load(&a8) != 0x10u) { return 10; }
    if (atomic_fetch_add(&a8, 0x05u) != 0x10u || atomic_load(&a8) != 0x15u) { return 11; }
    if (atomic_fetch_or(&a8, 0xa0u) != 0x15u || atomic_load(&a8) != 0xb5u) { return 12; }
    if (atomic_fetch_and(&a8, 0x0fu) != 0xb5u || atomic_load(&a8) != 0x05u) { return 13; }
    if (atomic_fetch_xor(&a8, 0xffu) != 0x05u || atomic_load(&a8) != 0xfau) { return 14; }
    if (atomic_exchange(&a8, 0x33u) != 0xfau || atomic_load(&a8) != 0x33u) { return 15; }
    unsigned char exp8 = 0x32u;
    if (atomic_compare_exchange_strong(&a8, &exp8, 0x44u) || exp8 != 0x33u) { return 16; }
    if (!atomic_compare_exchange_strong(&a8, &exp8, 0x44u) || a8 != 0x44u) { return 17; }

    atomic_ushort a16 = 1000u;
    if (atomic_fetch_sub_explicit(&a16, 250u, memory_order_acq_rel) != 1000u) { return 20; }
    if (atomic_load_explicit(&a16, memory_order_acquire) != 750u) { return 21; }
    a16 |= 0x8000u;
    a16 ^= 0x0001u;
    if (a16 != (750u | 0x8000u ^ 1u)) { return 22; }

    atomic_uint a32 = 100u;
    if ((a32 += 50u) != 150u || a32 != 150u) { return 30; }
    if ((a32 *= 3u) != 450u || (a32 /= 9u) != 50u || (a32 <<= 2u) != 200u) { return 31; }
    if ((a32 >>= 1u) != 100u || (a32 %= 30u) != 10u) { return 32; }

    atomic_ullong a64 = 0x100000000ULL;
    if (atomic_fetch_add(&a64, 0x200000005ULL) != 0x100000000ULL) { return 40; }
    if (a64 != 0x300000005ULL) { return 41; }
    uint64_t exp64 = 0x300000005ULL;
    if (!atomic_compare_exchange_weak_explicit(&a64, &exp64, 0x55555555aaaaULL,
                                               memory_order_seq_cst,
                                               memory_order_relaxed)) {
        return 42;
    }
    if (a64 != 0x55555555aaaaULL) { return 43; }
    return 0;
}

static int test_ptr_float_bool_struct(void) {
    int arr[8] = {10, 20, 30, 40, 50, 60, 70, 80};
    int * _Atomic p = &arr[1];
#if defined(__clang__) || defined(__ZEUS__)
    /* GCC < 15 PR64843: GCC's <stdatomic.h> atomic_fetch_add on pointer adds bytes instead of elements */
    int *oldp = atomic_fetch_add(&p, 3);
    if (oldp != &arr[1] || p != &arr[4]) { return 50; }
    int *oldp2 = atomic_fetch_sub(&p, 2);
    if (oldp2 != &arr[4] || p != &arr[2]) { return 51; }
    if (*(++p) != 40 || *(p--) != 40 || *p != 30) { return 52; }
    (void)atomic_fetch_add(&p, 2);
    if (*p != 50) { return 53; }
#else
    p += 3;
    if (p != &arr[4]) { return 50; }
    p -= 2;
    if (p != &arr[2]) { return 51; }
    if (*(++p) != 40 || *(p--) != 40 || *p != 30) { return 52; }
    p += 2;
    if (*p != 50) { return 53; }
#endif

    _Atomic float af = 5.0f;
    if ((af += 3.5f) != 8.5f || af != 8.5f) { return 60; }
    float fexp = 8.5f;
    if (!atomic_compare_exchange_strong(&af, &fexp, 12.25f) || af != 12.25f) { return 61; }
    if (atomic_exchange(&af, 1.5f) != 12.25f || af != 1.5f) { return 62; }

    _Atomic double ad = 10.0;
    if ((ad -= 2.5) != 7.5 || ad != 7.5) { return 63; }
    if ((ad *= 2.0) != 15.0 || ad != 15.0) { return 64; }

    atomic_bool ab = false;
    if (ab++ != false || ab != true) { return 70; }
    if (++ab != true || ab != true) { return 71; }
    ab = false;
    if (ab != false) { return 72; }

    _Atomic(SmallPair) sp;
    SmallPair init_p = {11u, 22u};
    atomic_store(&sp, init_p);
    SmallPair got = atomic_load(&sp);
    if (got.a != 11u || got.b != 22u) { return 80; }
    SmallPair next_p = {33u, 44u};
    SmallPair prev = atomic_exchange(&sp, next_p);
    if (prev.a != 11u || prev.b != 22u) { return 81; }
    SmallPair exp_p = {33u, 44u};
    SmallPair fin_p = {55u, 66u};
    if (!atomic_compare_exchange_strong(&sp, &exp_p, fin_p)) { return 82; }
    got = atomic_load(&sp);
    if (got.a != 55u || got.b != 66u) { return 83; }

    Node n;
    atomic_init(&n.refcount, 1);
    atomic_init(&n.flags, 0ULL);
    n.refcount++;
    n.flags |= 0x42ULL;
    if (n.refcount != 2 || n.flags != 0x42ULL) { return 84; }
    return 0;
}

static int test_flag_and_fences(void) {
    if (atomic_flag_test_and_set(&g_flag)) { return 90; }
    if (!atomic_flag_test_and_set_explicit(&g_flag, memory_order_acquire)) { return 91; }
    atomic_flag_clear_explicit(&g_flag, memory_order_release);
    if (atomic_flag_test_and_set(&g_flag)) { return 92; }
    atomic_flag_clear(&g_flag);

    atomic_thread_fence(memory_order_relaxed);
    atomic_thread_fence(memory_order_acquire);
    atomic_thread_fence(memory_order_release);
    atomic_thread_fence(memory_order_acq_rel);
    atomic_thread_fence(memory_order_seq_cst);
    atomic_signal_fence(memory_order_seq_cst);

    g_counter += 32;
    if (kill_dependency(g_counter) != 42) { return 93; }
    return 0;
}

int main(void) {
    int r = test_generic_and_types();
    if (r != 0) { printf("FAIL %d\n", r); return r; }
    r = test_scalar_widths();
    if (r != 0) { printf("FAIL %d\n", r); return r; }
    r = test_ptr_float_bool_struct();
    if (r != 0) { printf("FAIL %d\n", r); return r; }
    r = test_flag_and_fences();
    if (r != 0) { printf("FAIL %d\n", r); return r; }
    printf("c11_atomics OK g=%d\n", (int)g_counter);
    return 0;
}
