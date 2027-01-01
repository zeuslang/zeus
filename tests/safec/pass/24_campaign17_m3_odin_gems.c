/* Campaign 17 M3: Odin-inspired ZB_DISTINCT, C11 <stdatomic.h> analyzer,
 * exhaustive switch (enum), and % len / & (pow2-1) static bounds short-circuits.
 * Must compile cleanly under BOTH `zeus -fsafe-c` AND Apple Clang `-std=c11 -Wall -Wextra -Werror -Wpedantic`!
 */
#include <safec.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/* ---------- 1. _Distinct / ZB_DISTINCT strong typedefs ---------- */
typedef ZB_DISTINCT uint64_t VmId;
typedef _Distinct uint64_t FdId;
typedef ZB_DISTINCT double Seconds;
typedef _Distinct uint16_t Port;

static VmId make_vm_id(uint64_t raw) {
    return (VmId)raw;
}

static FdId vm_to_fd(VmId id) {
    return (FdId)((uint64_t)id + 100u);
}

static Seconds add_seconds(Seconds a, Seconds b) {
    return a + b;
}

static Port next_port(Port p) {
    return p + 1;
}

/* ---------- 2. Valid C11 <stdatomic.h> patterns ---------- */
static _Atomic int g_ready = 0;
static _Atomic int g_fenced_flag = 0;
static _Atomic int g_cas_word = 0;
static _Atomic int g_dekker_x = 0;
static _Atomic int g_dekker_y = 0;

static void producer_rel_acq(int v) {
    atomic_store_explicit(&g_ready, v, memory_order_release);
}

static int consumer_rel_acq(void) {
    return atomic_load_explicit(&g_ready, memory_order_acquire);
}

static void producer_fenced(int v) {
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&g_fenced_flag, v, memory_order_relaxed);
}

static int consumer_fenced(void) {
    int v = atomic_load_explicit(&g_fenced_flag, memory_order_relaxed);
    atomic_thread_fence(memory_order_acquire);
    return v;
}

static int cas_inc_loop(void) {
    int cur = atomic_load_explicit(&g_cas_word, memory_order_relaxed);
    while (!atomic_compare_exchange_weak_explicit(&g_cas_word, &cur, cur + 1,
                                                  memory_order_acq_rel,
                                                  memory_order_relaxed)) {
    }
    return cur + 1;
}

static int dekker_side_a(void) {
    atomic_store_explicit(&g_dekker_x, 1, memory_order_seq_cst);
    return atomic_load_explicit(&g_dekker_y, memory_order_seq_cst);
}

static int dekker_side_b(void) {
    atomic_store_explicit(&g_dekker_y, 1, memory_order_seq_cst);
    return atomic_load_explicit(&g_dekker_x, memory_order_seq_cst);
}

static int read_escaped_atomic(_Atomic int *__single p) {
    return atomic_load_explicit(p, memory_order_seq_cst);
}

/* ---------- 3. Exhaustive switch (enum) ---------- */
typedef enum Color {
    COL_RED = 0,
    COL_GREEN = 1,
    COL_BLUE = 2
} Color;

static int color_weight_exhaustive(Color c) {
    switch (c) {
        case COL_RED:   return 10;
        case COL_GREEN: return 20;
        case COL_BLUE:  return 30;
    }
    return 0;
}

static int color_is_red_default(Color c) {
    switch (c) {
        case COL_RED: return 1;
        default:      return 0;
    }
}

/* ---------- 4. % len & (pow2 - 1) static bounds short-circuits ---------- */
__bounds_proven
int ring_lookup_mod_proven(const int *__counted_by(len) buf, size_t len, size_t h);
__bounds_proven
int ring_lookup_mod_proven(const int *__counted_by(len) buf, size_t len, size_t h) {
    if (len == 0u) { return -1; }
    size_t idx = h % len;
    return buf[idx] + buf[(h + 1u) % len];
}

__bounds_proven
int ring_lookup_mask_proven(const int *__counted_by(cap) buf, size_t cap, size_t h);
__bounds_proven
int ring_lookup_mask_proven(const int *__counted_by(cap) buf, size_t cap, size_t h) {
    if (cap == 0u) { return -1; }
    size_t mask = cap - 1u;
    size_t i1 = h & (cap - 1u);
    return buf[i1] + buf[h & mask];
}

int main(void) {
    VmId v0 = 0; /* representable literal */
    VmId v1 = make_vm_id(41u);
    VmId v2 = v1 + 1; /* same distinct type + representable literal */
    FdId fd = vm_to_fd(v2);
    Seconds s = add_seconds((Seconds)1.5, (Seconds)2.5);
    Port p = 80;
    Port p2 = next_port(p);

    producer_rel_acq(7);
    int r1 = consumer_rel_acq();
    producer_fenced(9);
    int r2 = consumer_fenced();
    int r3 = cas_inc_loop();
    int d1 = dekker_side_a();
    int d2 = dekker_side_b();

    _Atomic int shared_local = 55;
    int r4 = read_escaped_atomic(&shared_local);

    int cw = color_weight_exhaustive(COL_GREEN) + color_is_red_default(COL_RED);

    int ring[8] = { 3, 5, 7, 11, 13, 17, 19, 23 };
    int rm = ring_lookup_mod_proven(ring, 8u, 13u);
    int rk = ring_lookup_mask_proven(ring, 8u, 19u);

    printf("v=%llu,%llu fd=%llu s=%.1f p=%u at=%d,%d,%d,%d,%d,%d cw=%d rm=%d rk=%d\n",
           (unsigned long long)(uint64_t)v0,
           (unsigned long long)(uint64_t)v2,
           (unsigned long long)(uint64_t)fd,
           (double)s,
           (unsigned)(uint16_t)p2,
           r1, r2, r3, d1, d2, r4, cw, rm, rk);
    return 0;
}
