/* Adversarial fuzzer for .zbc bytecode verifier, .zsnap coroutine snapshot verifier,
 * and .wit parser + bindgen under ASan + UBSan (zero crashes, zero UB, zero leaks). */

#include "backend/wasm/wasm_wit.h"
#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "interp/interp.h"
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t xorshift64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void resign_container(uint8_t *buf, size_t len) {
    if (len < 20u) { return; }
    buf[12] = (uint8_t)(len & 0xffu);
    buf[13] = (uint8_t)((len >> 8) & 0xffu);
    buf[14] = (uint8_t)((len >> 16) & 0xffu);
    buf[15] = (uint8_t)((len >> 24) & 0xffu);
    uint32_t crc = zeus_crc32(0u, buf, 16u);
    crc = zeus_crc32(crc, buf + 20u, len - 20u);
    buf[16] = (uint8_t)(crc & 0xffu);
    buf[17] = (uint8_t)((crc >> 8) & 0xffu);
    buf[18] = (uint8_t)((crc >> 16) & 0xffu);
    buf[19] = (uint8_t)((crc >> 24) & 0xffu);
}

static ZeusStatus fuzz_yield(ZeusContext *c, void *u, const ZeusVal *a, size_t n, ZeusVal *o) {
    (void)u; (void)o;
    ZeusVal v = n > 0u ? a[0] : zeus_val_i64(0);
    return zeus_interp_yield(c, &v);
}

static void mutate_buf(uint8_t *dst, const uint8_t *seed, size_t seed_len, size_t *out_len,
                       bool keep_crc) {
    uint64_t r = xorshift64();
    uint32_t mode = (uint32_t)(r % 6u);
    size_t len = seed_len;
    memcpy(dst, seed, seed_len);

    if (mode == 0u) {
        /* Truncate to random length */
        len = (size_t)(xorshift64() % (seed_len + 1u));
    } else if (mode == 1u) {
        /* Pure random bytes */
        len = (size_t)(xorshift64() % 256u);
        for (size_t i = 0u; i < len; i++) { dst[i] = (uint8_t)xorshift64(); }
    } else if (mode == 2u) {
        /* Flip 1..4 random bytes & optionally resign CRC so verifier is hit deeply! */
        uint32_t nf = 1u + (uint32_t)(xorshift64() % 4u);
        for (uint32_t k = 0u; k < nf && len > 0u; k++) {
            size_t pos = (size_t)(xorshift64() % len);
            dst[pos] ^= (uint8_t)(1u << (xorshift64() & 7u));
        }
        if (keep_crc && len >= 20u) { resign_container(dst, len); }
    } else if (mode == 3u) {
        /* Smash a 32-bit word with boundary values (0, 1, 0x7fffffff, 0xffffffff) & resign */
        if (len >= 24u) {
            size_t pos = 20u + (size_t)(xorshift64() % (len - 23u));
            static const uint32_t k_vals[6] = {0u, 1u, 64u, 0x00100000u, 0x7fffffffu, 0xffffffffu};
            uint32_t v = k_vals[xorshift64() % 6u];
            dst[pos + 0u] = (uint8_t)(v & 0xffu);
            dst[pos + 1u] = (uint8_t)((v >> 8) & 0xffu);
            dst[pos + 2u] = (uint8_t)((v >> 16) & 0xffu);
            dst[pos + 3u] = (uint8_t)((v >> 24) & 0xffu);
            if (keep_crc) { resign_container(dst, len); }
        }
    } else if (mode == 4u) {
        /* Overwrite a random slice of 8 bytes & resign */
        if (len >= 32u) {
            size_t pos = 20u + (size_t)(xorshift64() % (len - 28u));
            for (size_t k = 0u; k < 8u; k++) { dst[pos + k] = (uint8_t)xorshift64(); }
            if (keep_crc) { resign_container(dst, len); }
        }
    } else {
        /* Duplicate/swap two bytes & resign */
        if (len >= 24u) {
            size_t a = 4u + (size_t)(xorshift64() % (len - 4u));
            size_t b = 4u + (size_t)(xorshift64() % (len - 4u));
            uint8_t t = dst[a]; dst[a] = dst[b]; dst[b] = t;
            if (keep_crc) { resign_container(dst, len); }
        }
    }
    *out_len = len;
}

int main(int argc, char **argv) {
    uint32_t iters = (argc >= 2) ? (uint32_t)strtoul(argv[1], NULL, 10) : 10000u;
    if (iters < 300u) { iters = 300u; }

    /* Build valid seed .zbc and seed .zsnap */
    static const char k_src[] =
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "extern void *calloc(size_t, size_t);\n"
        "extern void free(void *);\n"
        "extern int64_t f_yield(int64_t x);\n"
        "static int64_t g_v = 7;\n"
        "static int64_t *g_p = &g_v;\n"
        "int64_t run(int64_t n) {\n"
        "    int64_t *h = (int64_t *)calloc(1, sizeof(int64_t));\n"
        "    if (h) *h = n + 3;\n"
        "    int64_t r = f_yield(*g_p + (h ? *h : 0));\n"
        "    int64_t out = r + *g_p + (h ? *h : 0);\n"
        "    free(h);\n"
        "    return out;\n"
        "}\n";

    ZeusContext *c_seed = zeus_new();
    if (c_seed == NULL) { return 1; }
    zeus_interp_add_host_fn(c_seed, "f_yield", fuzz_yield, NULL);
    if (zeus_add_string(c_seed, "seed.c", k_src, sizeof(k_src) - 1u) != ZEUS_OK ||
        zeus_interp_finalize(c_seed) != ZEUS_OK) {
        zeus_free(c_seed);
        return 1;
    }

    uint8_t *seed_zbc = NULL;
    size_t seed_zbc_len = 0u;
    if (zeus_interp_save_bytecode(c_seed, &seed_zbc, &seed_zbc_len) != ZEUS_OK) {
        zeus_free(c_seed);
        return 1;
    }

    ZeusVal a = zeus_val_i64(5), y = zeus_val_void();
    ZeusInterpCoro *co_seed = zeus_interp_coro_new(c_seed, "run", &a, 1u);
    if (co_seed == NULL || zeus_interp_coro_resume(co_seed, NULL, &y) != ZEUS_ERR_YIELDED) {
        zeus_interp_coro_free(co_seed);
        zeus_free_buffer(seed_zbc);
        zeus_free(c_seed);
        return 1;
    }
    uint8_t *seed_zsnap = NULL;
    size_t seed_zsnap_len = 0u;
    if (zeus_interp_coro_snapshot(c_seed, co_seed, &seed_zsnap, &seed_zsnap_len) != ZEUS_OK) {
        zeus_interp_coro_free(co_seed);
        zeus_free_buffer(seed_zbc);
        zeus_free(c_seed);
        return 1;
    }
    zeus_interp_coro_free(co_seed);
    zeus_free(c_seed);

    static const char k_seed_wit[] =
        "package zeus:fuzz@0.1.0;\n"
        "interface ops {\n"
        "    record pt { x: s32, y: s32 }\n"
        "    enum mode { a, b, c }\n"
        "    flags f { r, w, x }\n"
        "    run: func(p: pt, s: string, xs: list<u8>) -> result<option<u64>, s32>;\n"
        "}\n"
        "world w { export ops; export ping: func(v: f64) -> bool; }\n";
    size_t seed_wit_len = sizeof(k_seed_wit) - 1u;

    size_t scratch_cap = seed_zbc_len + seed_zsnap_len + seed_wit_len + 512u;
    uint8_t *scratch = (uint8_t *)malloc(scratch_cap);
    if (scratch == NULL) { return 1; }

    uint32_t zbc_iters = iters / 2u;
    uint32_t zsnap_iters = iters / 4u;
    uint32_t wit_iters = iters - zbc_iters - zsnap_iters;

    /* 1. Fuzz .zbc loader + verifier (+ bounded sandboxed execution if verified!) */
    uint32_t zbc_loaded = 0u;
    for (uint32_t i = 0u; i < zbc_iters; i++) {
        size_t mlen = 0u;
        mutate_buf(scratch, seed_zbc, seed_zbc_len, &mlen, (i % 3u) != 0u);
        ZeusContext *vm = zeus_new();
        if (vm == NULL) { continue; }
        zeus_set_sandbox(vm, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
        zeus_interp_set_step_limit(vm, 500u);
        zeus_interp_set_heap_limit(vm, 64u * 1024u);
        zeus_interp_set_stack_limit(vm, 32u * 1024u);
        zeus_interp_set_reg_limit(vm, 2048u);
        zeus_interp_set_call_depth_limit(vm, 32u);
        if (zeus_interp_load_bytecode(vm, scratch, mlen) == ZEUS_OK) {
            zbc_loaded++;
            ZeusVal r = zeus_val_void();
            (void)zeus_interp_call(vm, "run", &a, 1u, &r);
        }
        zeus_free(vm);
    }

    /* 2. Fuzz .zsnap coroutine snapshot loader + verifier (+ bounded resume if accepted!) */
    uint32_t zsnap_loaded = 0u;
    ZeusContext *vm_snap = zeus_new();
    zeus_set_sandbox(vm_snap, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
    zeus_interp_set_step_limit(vm_snap, 500u);
    zeus_interp_set_heap_limit(vm_snap, 64u * 1024u);
    zeus_interp_set_stack_limit(vm_snap, 32u * 1024u);
    zeus_interp_set_reg_limit(vm_snap, 2048u);
    zeus_interp_set_call_depth_limit(vm_snap, 32u);
    zeus_interp_add_host_fn(vm_snap, "f_yield", fuzz_yield, NULL);
    if (zeus_interp_load_bytecode(vm_snap, seed_zbc, seed_zbc_len) != ZEUS_OK) {
        return 1;
    }
    for (uint32_t i = 0u; i < zsnap_iters; i++) {
        size_t slen = 0u;
        mutate_buf(scratch, seed_zsnap, seed_zsnap_len, &slen, (i % 3u) != 0u);
        ZeusInterpCoro *co = NULL;
        if (zeus_interp_coro_restore(vm_snap, scratch, slen, &co) == ZEUS_OK && co != NULL) {
            zsnap_loaded++;
            zeus_interp_coro_set_step_limit(co, 500u);
            ZeusVal rv = zeus_val_i64(1), out = zeus_val_void();
            (void)zeus_interp_coro_resume(co, &rv, &out);
            zeus_interp_coro_free(co);
        }
    }
    zeus_free(vm_snap);

    /* 3. Fuzz .wit parser + C header emitter */
    uint32_t wit_parsed = 0u;
    for (uint32_t i = 0u; i < wit_iters; i++) {
        size_t wlen = 0u;
        mutate_buf(scratch, (const uint8_t *)k_seed_wit, seed_wit_len, &wlen, false);
        ZeusArena arena;
        zeus_arena_init(&arena, 2048u);
        ZeusDiagList diags;
        zeus_diag_init(&diags, &arena);
        ZeusWitDoc doc;
        if (zeus_wit_parse(&arena, "fuzz.wit", (const char *)scratch, wlen, &doc, &diags)) {
            wit_parsed++;
            ZeusBuf hdr;
            zeus_buf_init(&hdr);
            (void)zeus_wit_emit_c_header(&doc, &hdr, &diags);
            zeus_buf_free(&hdr);
        }
        zeus_diag_free(&diags);
        zeus_arena_free(&arena);
    }

    printf("fuzz_zbc_snapshot: PASSED %u iters (zbc=%u/%u accepted, zsnap=%u/%u accepted, wit=%u/%u parsed, 0 crashes/UB/leaks)\n",
           iters, zbc_loaded, zbc_iters, zsnap_loaded, zsnap_iters, wit_parsed, wit_iters);

    free(scratch);
    zeus_free_buffer(seed_zbc);
    zeus_free_buffer(seed_zsnap);
    return 0;
}
