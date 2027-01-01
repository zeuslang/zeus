/* Campaign 17 M2: C3-inspired Clang-erasable contracts & safety closure.
 * Must compile cleanly with BOTH `zeus -fsafe-c` AND plain Apple Clang `-std=c11 -Wall -Wextra -Werror -Wpedantic`.
 */
#include <safec.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

/* ---------- 1. Verified _Pure ---------- */
_Pure static int pure_leaf(const int *__single p) {
    return *p * 3 + 1;
}

_Pure static int pure_sum(const int *__counted_by(n) a, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += pure_leaf(&a[i]);
    }
    return s;
}

/* ---------- 2. _Post + caller DBM seeding ---------- */
_Pre(n > 0)
_Post(_Result >= 0 && _Result < n)
static int clamp_index(int x, int n) {
    if (x < 0) { return 0; }
    if (x >= n) { return n - 1; }
    return x;
}

_Post(_Result >= 0 && _Result <= 7)
static int low_bucket(unsigned int v) {
    return (int)(v & 7u);
}

typedef struct {
    int len;
} BoxLen;

_Post(b->len > 0)
static void ensure_positive_len(BoxLen *__single b) {
    b->len = 4;
}

__bounds_proven
static int read_clamped_proven(const int *__counted_by(n) arr, int n, int raw_idx) {
    if (n <= 0) { return -1; }
    int idx = clamp_index(raw_idx, n);
    /* DBM knows 0 <= idx < n purely from clamp_index's _Post contract! */
    return arr[idx];
}

__bounds_proven
static int read_bucket_proven(const int *__counted_by(8) tbl, unsigned int key) {
    int b = low_bucket(key);
    return tbl[b];
}

/* ---------- 3. _Nodiscard ---------- */
_Nodiscard static int compute_code(int x) {
    return x + 10;
}

_Nodiscard static int must_use_add(int a, int b) {
    return a + b;
}

/* ---------- 4. _Deprecated / _Allow_deprecated ---------- */
_Deprecated("use new_scale instead")
static int legacy_scale(int x) {
    return x * 2;
}

_Allow_deprecated
static int call_legacy_wrapper(int x) {
#if !defined(__SAFE_C__) && (defined(__clang__) || defined(__GNUC__))
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    int r = legacy_scale(x);
#if !defined(__SAFE_C__) && (defined(__clang__) || defined(__GNUC__))
#pragma GCC diagnostic pop
#endif
    return r;
}

/* ---------- 5. _In / _Out / _Inout ---------- */
static void flow_combine(const int *__single _In src,
                         int *__single _Inout acc,
                         int *__single _Out dst) {
    int v = *src + *acc;
    *acc = v;
    *dst = v * 2;
    /* Reading *dst AFTER writing it is valid */
    if (*dst < 0) { *dst = 0; }
}

static void maybe_store(int *__single _Nullable _Out out, int v) {
    if (out != NULL) {
        *out = v;
    }
}

/* ---------- 6. _No_padding ---------- */
typedef struct _No_padding {
    uint64_t magic;
    uint32_t kind;
    uint16_t flags;
    uint16_t len;
} WireHdr;

typedef struct _No_padding {
    WireHdr hdr;
    uint64_t payload;
} WireFrame;

/* ---------- 7. _No_recurse ---------- */
_No_recurse static int nr_helper(int x) {
    return x * x + 1;
}

_No_recurse static int nr_sum_squares(int n) {
    int acc = 0;
    for (int i = 1; i <= n; i++) {
        acc += nr_helper(i);
    }
    return acc;
}

/* ---------- 8. _Must_init ---------- */
typedef struct _Must_init {
    int port;
    int retries;
} NetCfg;

typedef struct {
    _Must_init int id;
    int opt;
} JobReq;

static void netcfg_init(NetCfg *__single _Out cfg, int port) {
    cfg->port = port;
    cfg->retries = 3;
}

static const NetCfg g_default_cfg = { 8080, 5 };

int main(void) {
    int arr[4] = { 10, 20, 30, 40 };
    int ps = pure_sum(arr, 4);

    int c0 = read_clamped_proven(arr, 4, -5);
    int c1 = read_clamped_proven(arr, 4, 2);
    int c2 = read_clamped_proven(arr, 4, 99);

    int tbl[8] = { 1, 2, 4, 8, 16, 32, 64, 128 };
    int b0 = read_bucket_proven(tbl, 19u);

    BoxLen bl = { 0 };
    ensure_positive_len(&bl);

    int nc = compute_code(5);
    (void)compute_code(6); /* explicit (void) discard allowed */
    int mu = must_use_add(nc, 7);

    int dep = call_legacy_wrapper(9);

    int src = 5;
    int acc = 7;
    int dst; /* uninit local allowed when passed to _Out */
    flow_combine(&src, &acc, &dst);

    int opt_val = 0;
    maybe_store(&opt_val, 33);
    maybe_store(NULL, 99);

    WireFrame wf = { { 0x1234u, 1u, 2u, 16u }, 0x5678u };
    int nr = nr_sum_squares(4);

    NetCfg c_lit = { 443, 2 };
    NetCfg c_out;
    netcfg_init(&c_out, 9000);
    JobReq req = { .id = 77, .opt = 1 };

    printf("ps=%d c=%d,%d,%d b0=%d bl=%d mu=%d dep=%d acc=%d dst=%d opt=%d wf=%u nr=%d cfg=%d,%d,%d req=%d\n",
           ps, c0, c1, c2, b0, bl.len, mu, dep, acc, dst, opt_val,
           (unsigned)wf.hdr.len, nr, g_default_cfg.port, c_lit.port, c_out.port, req.id);
    return 0;
}
