#include "core/arena.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Negative-control test harness proving ASan and Valgrind catch all 5 arena
 * memory-safety failure modes despite custom slab sub-allocation & reuse:
 *   1. oob_write    - 1-byte intra-arena out-of-bounds write into redzone
 *   2. oob_read     - 1-byte intra-arena out-of-bounds read from redzone
 *   3. uaf_reset    - use-after-zeus_arena_reset() dangling pointer read
 *   4. uninit_read  - conditional branch on uninitialized zeus_arena_alloc() memory
 *   5. leak         - leaked arena slab without zeus_arena_free()
 */

static volatile uint8_t g_sink = 0;

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <oob_write|oob_read|uaf_reset|uninit_read|leak|oob_write_unaligned>\n",
                argv[0]);
        return 2;
    }
    const char *mode = argv[1];

    if (strcmp(mode, "oob_write") == 0) {
        ZeusArena a;
        zeus_arena_init(&a, 4096u);
        uint8_t *p = (uint8_t *)zeus_arena_alloc_zero(&a, 16u);
        uint8_t *q = (uint8_t *)zeus_arena_alloc_zero(&a, 16u);
        if (!p || !q) return 3;
        p[16] = 0x42u; /* 1-byte OOB write into inter-allocation redzone */
        g_sink = q[0];
        zeus_arena_free(&a);
        return 0;
    }

    if (strcmp(mode, "oob_write_unaligned") == 0) {
        ZeusArena a;
        zeus_arena_init(&a, 4096u);
        uint8_t *p = (uint8_t *)zeus_arena_alloc_zero(&a, 13u);
        uint8_t *q = (uint8_t *)zeus_arena_alloc_zero(&a, 13u);
        if (!p || !q) return 3;
        p[13] = 0x42u; /* 1-byte OOB write at non-8-byte-aligned boundary */
        g_sink = q[0];
        zeus_arena_free(&a);
        return 0;
    }

    if (strcmp(mode, "oob_read") == 0) {
        ZeusArena a;
        zeus_arena_init(&a, 4096u);
        uint8_t *p = (uint8_t *)zeus_arena_alloc_zero(&a, 16u);
        uint8_t *q = (uint8_t *)zeus_arena_alloc_zero(&a, 16u);
        if (!p || !q) return 3;
        g_sink = p[16]; /* 1-byte OOB read from inter-allocation redzone */
        g_sink ^= q[0];
        zeus_arena_free(&a);
        return 0;
    }

    if (strcmp(mode, "uaf_reset") == 0) {
        ZeusArena a;
        zeus_arena_init(&a, 4096u);
        uint8_t *p = (uint8_t *)zeus_arena_alloc_zero(&a, 32u);
        if (!p) return 3;
        p[0] = 0x77u;
        zeus_arena_reset(&a);
        g_sink = p[0]; /* UAF after zeus_arena_reset() on retained slab */
        zeus_arena_free(&a);
        return 0;
    }

    if (strcmp(mode, "uninit_read") == 0) {
        ZeusArena a;
        zeus_arena_init(&a, 4096u);
        /* Prime and reset the slab first so a naive arena without Valgrind/poison
         * hooks would appear defined to Valgrind! */
        uint8_t *prime = (uint8_t *)zeus_arena_alloc_zero(&a, 64u);
        if (!prime) return 3;
        memset(prime, 0x11, 64u);
        zeus_arena_reset(&a);

        uint8_t *p = (uint8_t *)zeus_arena_alloc(&a, 32u);
        if (!p) return 3;
        /* Branch on uninitialized byte (triggers Valgrind uninit error; also check
         * 0xAA debug poison byte for non-Valgrind builds). */
        int hit = (p[0] == 0xAAu) ? 1 : 0;
        if (hit) {
            g_sink = 1u;
        } else {
            g_sink = 2u;
        }
        zeus_arena_free(&a);
        return hit ? 10 : 0;
    }

    if (strcmp(mode, "leak") == 0) {
        ZeusArena a;
        zeus_arena_init(&a, 4096u);
        uint8_t *p = (uint8_t *)zeus_arena_alloc_zero(&a, 64u);
        if (!p) return 3;
        p[0] = 1u;
        g_sink = p[0];
        /* Deliberately omit zeus_arena_free(&a) to verify leak detection. */
        return 0;
    }

    fprintf(stderr, "unknown mode: %s\n", mode);
    return 2;
}
