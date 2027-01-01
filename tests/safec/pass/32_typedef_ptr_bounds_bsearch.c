/* Safe C positive test:
 * 1. Typedef-pointer bounds attributes in declaration-specifier position:
 *    `png_colorp _Nullable __counted_by_or_null(num_palette) palette;`
 * 2. Built-in `bsearch` _Lifetime_bound contract on parameter 1 (`base`),
 *    allowing returning a borrow into `base` when `key` is a stack local.
 * 3. `(void)var;` idiom does not trigger false-positive [SC0018].
 */
#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct png_color_s {
    uint8_t red;
    uint8_t green;
    uint8_t blue;
} png_color;

typedef png_color *png_colorp;

typedef struct _View PngPalette {
    uint32_t num_palette;
    png_colorp _Nullable __counted_by_or_null(num_palette) palette;
} PngPalette;

static __bounds_proven uint32_t sum_palette(const PngPalette *info) {
    uint32_t acc = 0u;
    if (info->palette == NULL) {
        return 0u;
    }
    for (uint32_t i = 0u; i < info->num_palette; i++) {
        acc += (uint32_t)info->palette[i].red +
               (uint32_t)info->palette[i].green * 2u +
               (uint32_t)info->palette[i].blue * 3u;
    }
    return acc;
}

static __bounds_proven uint32_t sum_typedef_param(png_colorp __counted_by(n) colors, uint32_t n) {
    uint32_t total = 0u;
    for (uint32_t i = 0u; i < n; i++) {
        total += (uint32_t)colors[i].red;
    }
    return total;
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t va = 0u, vb = 0u;
    memcpy(&va, a, sizeof(va));
    memcpy(&vb, b, sizeof(vb));
    return (va > vb) - (va < vb);
}

static const void *_Nullable find_entry(const uint32_t *__counted_by(n) table,
                                        size_t n, uint32_t target) {
    uint32_t key = target;
    return bsearch(&key, table, n, sizeof(table[0]), cmp_u32);
}

static int check_void_cast_uninit(int flag) {
    int maybe_uninit;
    if (flag > 0) {
        maybe_uninit = flag * 3;
        return maybe_uninit;
    }
    (void)maybe_uninit;
    return 7;
}

int main(void) {
    png_color colors[3] = {
        { 1u, 2u, 3u },
        { 4u, 5u, 6u },
        { 7u, 8u, 9u }
    };
    PngPalette pal = { 3u, colors };
    uint32_t s1 = sum_palette(&pal);
    uint32_t s2 = sum_typedef_param(colors, 3u);

    static const uint32_t sorted_tbl[5] = { 10u, 20u, 30u, 40u, 50u };
    const void *_Nullable hit = find_entry(sorted_tbl, 5u, 30u);
    uint32_t found = 0u;
    if (hit != NULL) {
        memcpy(&found, hit, sizeof(found));
    }
    int v0 = check_void_cast_uninit(0);
    int v1 = check_void_cast_uninit(4);

    printf("sc_p0=%u,%u,%u,%d,%d\n", s1, s2, found, v0, v1);
    return 0;
}
