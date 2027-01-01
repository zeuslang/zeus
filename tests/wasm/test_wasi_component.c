/* Native WASI Preview 2 Component test (compiled with --target=wasm32 --wasi=component --wit=calc.wit) */
#include "calc_bindings.h"

int32_t compute(int32_t a, int32_t b, op_t kind) {
    switch (kind) {
        case op_add: return a + b;
        case op_sub: return a - b;
        case op_mul: return a * b;
        default:     return 0;
    }
}

bool has_write(perm_t p) {
    return (p & perm_write) != 0u;
}

static zeus_wit_string_t g_greet_ret;

const zeus_wit_string_t *greet(const void *name_ptr, uint32_t name_len) {
    static const char prefix[] = "Hello, ";
    static const char suffix[] = "!";
    uint32_t pre_len = 7u;
    uint32_t suf_len = 1u;
    uint32_t tot = pre_len + name_len + suf_len;
    char *out = (char *)cabi_realloc((void *)0, 0u, 1u, (size_t)tot);
    for (uint32_t i = 0u; i < pre_len; i++) { out[i] = prefix[i]; }
    const char *src = (const char *)name_ptr;
    for (uint32_t i = 0u; i < name_len; i++) { out[pre_len + i] = src[i]; }
    out[pre_len + name_len] = suffix[0];
    g_greet_ret.ptr = out;
    g_greet_ret.len = tot;
    return &g_greet_ret;
}

static point_t g_sum_ret;

const point_t *sum_points(const void *pts_ptr, uint32_t pts_len) {
    const point_t *arr = (const point_t *)pts_ptr;
    int32_t sx = 0;
    int32_t sy = 0;
    for (uint32_t i = 0u; i < pts_len; i++) {
        sx += arr[i].x;
        sy += arr[i].y;
    }
    g_sum_ret.x = sx;
    g_sum_ret.y = sy;
    return &g_sum_ret;
}
