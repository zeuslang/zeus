/* Campaign 15: Safe C Audit Items (P1-9 pure getters + symbolic _Owned arrays,
 * P2-2 safe _Interface vtables, P2-3 __builtin_add_overflow DBM integration). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- P1-9 (ZEUS-046): Static read-only getters in binary & multi-arg expressions --- */
typedef struct Texture {
    uint32_t sample_count;
    uint32_t pixel_format;
} Texture;

static uint32_t tex_sample_count(Texture *__single t) {
    /* Non-const param, strictly read-only body -> inferred pure for [SC0112]! */
    return t->sample_count;
}

static const char *__null_terminated tag_label_ro(const Texture *__single t) {
    return (t->sample_count > 1u) ? "msaa" : "single";
}

static int test_p19_pure_getters(void) {
    Texture a = { 4u, 80u };
    Texture b = { 1u, 80u };
    int diff = (tex_sample_count(&a) != tex_sample_count(&b)) ? 1 : 0;
    uint32_t sum = tex_sample_count(&a) + tex_sample_count(&b);
    char out[32];
    (void)snprintf(out, sizeof(out), "%s:%s", tag_label_ro(&a), tag_label_ro(&b));
    return diff * 100 + (int)sum + (out[0] == 'm' ? 1 : 0);
}

/* --- P1-9 (ZEUS-045): Symbolic fixed-size _Owned arrays (pages[1024] + next) --- */
typedef struct DescPage {
    uint32_t id;
} DescPage;

typedef struct DescHeapNode {
    DescPage *_Owned _Nullable pages[1024];
    struct DescHeapNode *_Owned _Nullable next;
} DescHeapNode;

static void desc_heap_destroy(DescHeapNode *__single _Empties h) {
    for (size_t i = 0u; i < 1024u; i++) {
        DescPage *_Owned _Nullable p = _Take(h->pages[i]);
        if (p != NULL) { free(p); }
    }
    DescHeapNode *_Owned _Nullable nx = _Take(h->next);
    if (nx != NULL) {
        desc_heap_destroy(nx);
        free(nx);
    }
}

static int test_p19_symbolic_owned_array(size_t dyn_idx) {
    DescHeapNode h = { { NULL }, NULL };

    DescPage *_Owned _Nullable p0 = (DescPage *_Owned _Nullable)malloc(sizeof(DescPage));
    DescPage *_Owned _Nullable p1 = (DescPage *_Owned _Nullable)malloc(sizeof(DescPage));
    DescPage *_Owned _Nullable pd = (DescPage *_Owned _Nullable)malloc(sizeof(DescPage));
    if (p0 == NULL || p1 == NULL || pd == NULL) {
        if (p0 != NULL) { free(p0); }
        if (p1 != NULL) { free(p1); }
        if (pd != NULL) { free(pd); }
        return -1;
    }
    p0->id = 10u;
    p1->id = 20u;
    pd->id = 30u;

    h.pages[0] = _Take(p0);
    if (h.pages[17] == NULL) {
        h.pages[17] = _Take(p1);
    } else {
        free(p1);
    }
    size_t slot = dyn_idx & 1023u;
    if (h.pages[slot] == NULL) {
        h.pages[slot] = _Take(pd);
    } else {
        free(pd);
    }

    uint32_t acc = 0u;
    const DescPage *_Nullable rp0 = h.pages[0];
    if (rp0 != NULL) { acc += rp0->id; }
    const DescPage *_Nullable rp1 = h.pages[17];
    if (rp1 != NULL) { acc += rp1->id; }
    const DescPage *_Nullable rpd = h.pages[slot];
    if (rpd != NULL) { acc += rpd->id; }

    /* Constant-index _Take + overwrite on symbolic array */
    DescPage *_Owned _Nullable old0 = _Take(h.pages[0]);
    if (old0 != NULL) { free(old0); }
    DescPage *_Owned _Nullable rep0 = (DescPage *_Owned _Nullable)malloc(sizeof(DescPage));
    if (rep0 != NULL) {
        rep0->id = 5u;
        h.pages[0] = _Take(rep0);
        const DescPage *_Nullable nr0 = h.pages[0];
        if (nr0 != NULL) { acc += nr0->id; }
    }

    desc_heap_destroy(&h);
    return (int)acc;
}

/* --- P2-2: Safe _Interface fat-pointer vtables (0 void* casts, 0 __unsafe) --- */
typedef struct MmioVtable {
    int (*read)(void *ctx, uint64_t off);
    void (*write)(void *ctx, uint64_t off, int val);
} MmioVtable;

typedef struct _Interface MmioDev {
    const MmioVtable *vtable;
    void *ctx;
} MmioDev;

typedef struct UartImpl {
    int regs[4];
} UartImpl;

static int uart_read(UartImpl *__single u, uint64_t off) {
    return u->regs[off & 3u];
}

static void uart_write(UartImpl *__single u, uint64_t off, int val) {
    u->regs[off & 3u] = val;
}

typedef struct UartVtable {
    int (*read)(UartImpl *__single u, uint64_t off);
    void (*write)(UartImpl *__single u, uint64_t off, int val);
} UartVtable;

static const UartVtable k_uart_vt = { uart_read, uart_write };

typedef struct TimerImpl {
    int tick;
} TimerImpl;

static int timer_read(TimerImpl *__single t, uint64_t off) {
    return t->tick + (int)(off & 7u);
}

static void timer_write(TimerImpl *__single t, uint64_t off, int val) {
    t->tick = val + (int)(off & 7u);
}

typedef struct TimerVtable {
    int (*read)(TimerImpl *__single t, uint64_t off);
    void (*write)(TimerImpl *__single t, uint64_t off, int val);
} TimerVtable;

static const TimerVtable k_timer_vt = { timer_read, timer_write };

static int run_mmio_dev(MmioDev dev, uint64_t off, int v) {
    dev.vtable->write(dev.ctx, off, v);
    return dev.vtable->read(dev.ctx, off);
}

static int test_p22_interface(void) {
    UartImpl u = { { 0, 0, 0, 0 } };
    TimerImpl t = { 0 };
    MmioDev d1 = _Make_interface(MmioDev, &k_uart_vt, &u);
    MmioDev d2 = _Make_interface(MmioDev, &k_timer_vt, &t);
    int r1 = run_mmio_dev(d1, 2u, 41);
    int r2 = run_mmio_dev(d2, 3u, 10);
    return r1 + r2;
}

/* --- P2-3: __builtin_add_overflow DBM integration inside __bounds_proven --- */
__bounds_proven
static int copy_and_sum_proven(uint8_t *__counted_by(cap) dst, size_t cap,
                               size_t off, const uint8_t *__counted_by(n) src, size_t n) {
    size_t end = 0u;
    if (__builtin_add_overflow(off, n, &end) || end > cap) {
        return -1;
    }
    memcpy(dst + off, src, n);
    int total = 0;
    for (size_t i = 0u; i < n; i++) {
        total += (int)dst[off + i];
    }
    return total;
}

__bounds_proven
static int read_via_ov_var_proven(const uint8_t *__counted_by(cap) buf, size_t cap,
                                  size_t off, size_t n) {
    size_t end = 0u;
    bool ov = __builtin_add_overflow(off, n, &end);
    if (ov || end > cap) {
        return -1;
    }
    int acc = 0;
    for (size_t i = 0u; i < n; i++) {
        acc += (int)buf[off + i];
    }
    return acc;
}

static int test_p23_overflow_dbm(void) {
    uint8_t dst[16] = { 0 };
    uint8_t src[4] = { 3u, 4u, 5u, 6u };
    int s1 = copy_and_sum_proven(dst, 16u, 5u, src, 4u);
    int s2 = read_via_ov_var_proven(dst, 16u, 5u, 4u);
    int s3 = copy_and_sum_proven(dst, 16u, SIZE_MAX - 1u, src, 4u);
    return s1 + s2 + s3;
}

int main(void) {
    int r1 = test_p19_pure_getters();
    int r2 = test_p19_symbolic_owned_array(400u);
    int r3 = test_p22_interface();
    int r4 = test_p23_overflow_dbm();
    printf("c15:%d,%d,%d,%d\n", r1, r2, r3, r4);
    return 0;
}
