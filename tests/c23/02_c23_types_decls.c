#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

/* 1-arg and 2-arg static_assert + alignof + alignas */
struct AlignedBox {
    alignas(16) int a;
    int b;
};
static_assert(alignof(struct AlignedBox) == 16);
static_assert(sizeof(bool) == 1, "bool is 1 byte");
static_assert(sizeof(nullptr_t) == sizeof(void *));

/* Fixed underlying enum types */
enum Color : uint8_t {
    COL_RED = 1,
    COL_GREEN = 2,
    COL_BLUE = 250
};
enum BigEnum : int64_t {
    BIG_NEG = -10000000000LL,
    BIG_POS = 50000000000LL
};
static_assert(sizeof(enum Color) == 1);
static_assert(sizeof(enum BigEnum) == 8);

/* constexpr objects usable in ICEs, case labels, array sizes, static initializers */
constexpr int K_BASE = 10;
constexpr int K_SIZE = K_BASE * 2 + 5;
constexpr double K_PI = 3.14159265;
static_assert(K_SIZE == 25);

static int g_arr[K_SIZE] = {};
static double g_pi_copy = K_PI;

/* Unnamed function parameters + standard [[...]] attributes */
[[nodiscard]] [[unsequenced]]
static int add_unnamed(int a, int, double, int b) {
    return a + b;
}

[[reproducible]] [[maybe_unused]]
static int classify_color(enum Color c) {
    int r = 0;
    switch (c) {
        case COL_RED:
            r += 10;
            [[fallthrough]];
        case COL_GREEN:
            r += 20;
            break;
        case COL_BLUE:
            r += 100;
            break;
        default:
            break;
    }
    return r;
}

[[deprecated("legacy helper")]]
static int old_helper(int x) { return x + 1; }

[[noreturn]]
static void die_now(void) { exit(42); }

static thread_local int tls_acc = 7;

int main(void) {
    /* bool / true / false */
    bool b1 = true;
    bool b2 = false;
    bool b3 = (bool)nullptr;

    /* nullptr / nullptr_t + _Generic */
    nullptr_t np = nullptr;
    int *ip = nullptr;
    void *vp = np;
    int g_np = _Generic(nullptr, nullptr_t: 11, void *: 22, default: 33);
    int cmp_np = (ip == nullptr) + (nullptr == vp) + (np == nullptr);
    int *tern_p = b1 ? nullptr : &g_arr[0];

    /* typeof & typeof_unqual */
    const int ci = 42;
    typeof(ci) ci2 = 55;
    typeof_unqual(ci) mut_i = ci2;
    mut_i += 5;
    typeof(int *) ptr_t = &mut_i;

    /* auto single-declarator type inference */
    auto a_int = 123;
    const auto a_dbl = 2.5 * 4.0;
    constexpr auto a_ce = 7 * 6;
    static_assert(a_ce == 42);
    auto a_ptr = ptr_t;

    /* local constexpr in switch/case & array size */
    constexpr int C_TAG = 3;
    int buf[C_TAG] = {};
    int sw_res = 0;
    switch (3) {
        case C_TAG: sw_res = 77; break;
        default: sw_res = 0; break;
    }

    /* Empty universal initializer {} for scalar, struct, array, compound literal */
    int empty_i = {};
    double empty_d = {};
    void *empty_p = {};
    struct AlignedBox empty_box = {};
    struct AlignedBox cl_box = (struct AlignedBox){};

    enum Color c = COL_BLUE;
    enum BigEnum be = BIG_POS;
    if (b2) { die_now(); }

    int u = add_unnamed(10, 999, 1.5, 32);
    int cl = classify_color(COL_RED) + classify_color(c);
    int dep = old_helper(4);
    tls_acc += 3;

    printf("bool=%d,%d,%d np=%d,%d,%d\n",
           (int)b1, (int)b2, (int)b3, g_np, cmp_np, tern_p == nullptr);
    printf("typeof=%d,%d auto=%d,%.1f,%d,%d\n",
           ci2, *ptr_t, a_int, a_dbl, a_ce, *a_ptr);
    printf("empty=%d,%.1f,%d,%d,%d,%d,%d\n",
           empty_i, empty_d, empty_p == nullptr, empty_box.a, cl_box.b, buf[0], g_arr[24]);
    printf("enum=%u,%lld ce=%.5f sw=%d attr=%d,%d,%d tls=%d\n",
           (unsigned)c, (long long)be, g_pi_copy, sw_res, u, cl, dep, tls_acc);
    return 0;
}
