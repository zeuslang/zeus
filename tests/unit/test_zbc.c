#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

static double now_us(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

/* Recompute IEEE 802.3 CRC32 for crafted hostile .zbc payloads so we test verifier beyond CRC */
static uint32_t test_crc32(uint32_t seed, const uint8_t *data, size_t len) {
    uint32_t crc = ~seed;
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

static void resign_zbc(uint8_t *buf, size_t len) {
    buf[12] = (uint8_t)(len & 0xffu);
    buf[13] = (uint8_t)((len >> 8) & 0xffu);
    buf[14] = (uint8_t)((len >> 16) & 0xffu);
    buf[15] = (uint8_t)((len >> 24) & 0xffu);
    uint32_t crc = test_crc32(0u, buf, 16u);
    crc = test_crc32(crc, buf + 20u, len - 20u);
    buf[16] = (uint8_t)(crc & 0xffu);
    buf[17] = (uint8_t)((crc >> 8) & 0xffu);
    buf[18] = (uint8_t)((crc >> 16) & 0xffu);
    buf[19] = (uint8_t)((crc >> 24) & 0xffu);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static ZeusStatus host_mul_add(ZeusContext *ctx, void *ud, const ZeusVal *args, size_t argc,
                              ZeusVal *out) {
    (void)ctx;
    int64_t bias = *(const int64_t *)ud;
    if (argc < 2u) { return ZEUS_ERR_INVALID_ARG; }
    *out = zeus_val_i64(args[0].i64 * args[1].i64 + bias);
    return ZEUS_OK;
}

static int test_roundtrip_features(void) {
    static const char k_src[] =
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdarg.h>\n"
        "extern size_t strlen(const char *s);\n"
        "extern int64_t host_mul_add(int64_t a, int64_t b);\n"
        "typedef int (*OpFn)(int);\n"
        "static int op_dbl(int x) { return x * 2; }\n"
        "static int op_inc(int x) { return x + 7; }\n"
        "static OpFn g_ops[2] = { op_dbl, op_inc };\n"
        "static const char *g_msg = \"zeus_hello\";\n"
        "static int g_ctor_val = 0;\n"
        "static _Thread_local int g_tls = 11;\n"
        "__attribute__((constructor)) static void init_mod(void) { g_ctor_val = 100; }\n"
        "static int sum_va(int n, ...) {\n"
        "    va_list ap; va_start(ap, n);\n"
        "    int s = 0;\n"
        "    for (int i = 0; i < n; i++) s += va_arg(ap, int);\n"
        "    va_end(ap);\n"
        "    return s;\n"
        "}\n"
        "static int switch_test(int k) {\n"
        "    switch (k) {\n"
        "        case 0: return 10;\n"
        "        case 1: return 20;\n"
        "        case 2: return 30;\n"
        "        default: return 99;\n"
        "    }\n"
        "}\n"
        "int64_t run_all(int64_t x) {\n"
        "    int64_t h = host_mul_add(x, 3);\n"
        "    int v = g_ops[0]((int)x) + g_ops[1]((int)x);\n"
        "    int sl = (int)strlen(g_msg);\n"
        "    int sv = sum_va(4, 1, 2, 3, 4);\n"
        "    int sw = switch_test(1) + switch_test(2) + switch_test(9);\n"
        "    g_tls += 5;\n"
        "    return h + v + sl + sv + sw + g_ctor_val + g_tls;\n"
        "}\n";

    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    CHECK(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_add_string(c1, "feat.c", k_src, sizeof(k_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);

    uint8_t *bc = NULL;
    size_t bc_len = 0u;
    CHECK(zeus_interp_save_bytecode(c1, &bc, &bc_len) == ZEUS_OK);
    CHECK(bc != NULL && bc_len > 64u);
    CHECK(memcmp(bc, "ZEUB", 4u) == 0);
    zeus_free(c1);

    /* Load into a brand-new ZeusContext and execute */
    ZeusContext *c2 = zeus_new();
    CHECK(c2 != NULL);
    int64_t bias = 5;
    CHECK(zeus_interp_add_host_fn(c2, "host_mul_add", host_mul_add, &bias) == ZEUS_OK);
    CHECK(zeus_interp_load_bytecode(c2, bc, bc_len) == ZEUS_OK);
    CHECK(zeus_interp_run_constructors(c2) == ZEUS_OK);

    ZeusVal arg = zeus_val_i64(4);
    ZeusVal ret = zeus_val_void();
    CHECK(zeus_interp_call(c2, "run_all", &arg, 1u, &ret) == ZEUS_OK);
    /* h=4*3+5=17, v=(8+11)=19, sl=10, sv=10, sw=20+30+99=149, ctor=100, tls=16 => 321 */
    CHECK(ret.i64 == 321);

    /* Re-save from loaded module and reload again to verify roundtrip idempotence */
    uint8_t *bc2 = NULL;
    size_t bc2_len = 0u;
    CHECK(zeus_interp_save_bytecode(c2, &bc2, &bc2_len) == ZEUS_OK);
    CHECK(bc2 != NULL && bc2_len == bc_len);
    zeus_free_buffer(bc2);
    zeus_free(c2);
    zeus_free_buffer(bc);
    return 0;
}

static int test_safec_zbc_roundtrip(void) {
    static const char k_trap_src[] =
        "int bad_idx(int i) {\n"
        "    int arr[4] = {10, 20, 30, 40};\n"
        "    return arr[i];\n"
        "}\n";

    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    zeus_set_safe_c(c1, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    CHECK(zeus_add_string(c1, "sc_trap.c", k_trap_src, sizeof(k_trap_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);

    uint8_t *bc = NULL;
    size_t bc_len = 0u;
    CHECK(zeus_interp_save_bytecode(c1, &bc, &bc_len) == ZEUS_OK);
    zeus_free(c1);

    ZeusContext *c2 = zeus_new();
    CHECK(c2 != NULL);
    CHECK(zeus_interp_load_bytecode(c2, bc, bc_len) == ZEUS_OK);

    ZeusVal ok_arg = zeus_val_i64(2);
    ZeusVal ret = zeus_val_void();
    CHECK(zeus_interp_call(c2, "bad_idx", &ok_arg, 1u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 30);

    ZeusVal bad_arg = zeus_val_i64(5);
    CHECK(zeus_interp_call(c2, "bad_idx", &bad_arg, 1u, &ret) == ZEUS_ERR_TRAP);

    zeus_free(c2);
    zeus_free_buffer(bc);
    return 0;
}

static int test_adversarial_zbc(void) {
    static const char k_src[] =
        "int add(int a, int b) {\n"
        "    int s = a + b;\n"
        "    return (s << 1) + (s >> 1);\n"
        "}\n";

    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    CHECK(zeus_add_string(c1, "adv.c", k_src, sizeof(k_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);
    uint8_t *good = NULL;
    size_t good_len = 0u;
    CHECK(zeus_interp_save_bytecode(c1, &good, &good_len) == ZEUS_OK);
    zeus_free(c1);

    ZeusContext *vm = zeus_new();
    CHECK(vm != NULL);

    /* 1. NULL / empty / truncated */
    CHECK(zeus_interp_load_bytecode(vm, NULL, 0u) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_interp_load_bytecode(vm, good, 0u) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_interp_load_bytecode(vm, good, 12u) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_interp_load_bytecode(vm, good, good_len - 1u) == ZEUS_ERR_INVALID_ARG);

    uint8_t *mut = (uint8_t *)malloc(good_len);
    CHECK(mut != NULL);

    /* 2. Bad magic */
    memcpy(mut, good, good_len);
    mut[0] = 'X';
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 3. Bad CRC32 (flip one payload byte without resigning) */
    memcpy(mut, good, good_len);
    mut[good_len - 4u] ^= 0x01u;
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 4. Bad version (resigned!) */
    memcpy(mut, good, good_len);
    mut[4] = 99u;
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 5. Wrong ptr_size (resigned!) */
    memcpy(mut, good, good_len);
    mut[8] = (uint8_t)(sizeof(void *) == 8u ? 4u : 8u);
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 6. Integer-overflow func_count (resigned!) */
    memcpy(mut, good, good_len);
    wr_le32(mut + 24u, 0xffffffffu);
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 7. Overlapping sections (resigned!) */
    uint32_t sec_cnt = rd_le32(good + 20u);
    CHECK(sec_cnt >= 2u);
    memcpy(mut, good, good_len);
    wr_le32(mut + 32u + 16u + 4u, rd_le32(mut + 32u + 4u)); /* sec1.offset = sec0.offset */
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* Locate FUNC section offset to craft resigned bytecode-level exploits */
    uint32_t func_off = 0u;
    uint32_t strt_off = 0u, strt_sz = 0u;
    for (uint32_t i = 0u; i < sec_cnt; i++) {
        uint32_t tag = rd_le32(good + 32u + (size_t)i * 16u);
        uint32_t off = rd_le32(good + 32u + (size_t)i * 16u + 4u);
        uint32_t sz = rd_le32(good + 32u + (size_t)i * 16u + 8u);
        if (tag == 0x434e5546u) { func_off = off; } /* 'FUNC' */
        if (tag == 0x54525453u) { strt_off = off; strt_sz = sz; } /* 'STRT' */
    }
    CHECK(func_off > 0u && strt_off > 0u && strt_sz > 0u);

    /* 8. Non-NUL-terminated string table (resigned!) */
    memcpy(mut, good, good_len);
    mut[strt_off + strt_sz - 1u] = 'Z';
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* Function header layout:
     * +0 name_off(4), +4 file_off(4), +8 src_line(4), +12 ret_ty(1), +13 fflags(1), +14 pad(2),
     * +16 ret_abi(32), +48 param_cnt(4), +52 ctor(4), +56 dtor(4), +60 reg_cnt(4),
     * +64 frame_sz(4), +68 frame_al(4), +72 code_cnt(4), ..., +108 params (each 33 bytes)
     */
    uint32_t param_cnt = rd_le32(good + func_off + 48u);
    uint32_t reg_cnt = rd_le32(good + func_off + 60u);
    uint32_t code_cnt = rd_le32(good + func_off + 72u);
    size_t code_off = (size_t)func_off + 108u + (size_t)param_cnt * 33u;
    CHECK(code_cnt >= 2u);

    /* 9. Invalid opcode (op = 250) in resigned .zbc */
    memcpy(mut, good, good_len);
    mut[code_off] = 250u;
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 10. OOB dst register in resigned .zbc */
    memcpy(mut, good, good_len);
    wr_le32(mut + code_off + 4u, reg_cnt + 5u);
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 11. OOB jump target PC in resigned .zbc (BC_JMP = 85 -> patch inst 0 to invalid JMP) */
    memcpy(mut, good, good_len);
    mut[code_off + 0u] = 85u; /* BC_JMP? Better: scan for BC_SHL32_IMM or patch last inst! */
    /* Actually patch last instruction to BC_NOP (0) -> missing trailing terminator! */
    mut[code_off + (size_t)(code_cnt - 1u) * 16u] = 0u; /* BC_NOP */
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 12. Oversized reg_count = 0 (invalid) */
    memcpy(mut, good, good_len);
    wr_le32(mut + func_off + 60u, 0u);
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 13. Non-power-of-two frame_align */
    memcpy(mut, good, good_len);
    wr_le32(mut + func_off + 68u, 13u);
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 14. OOB code_count > payload size (OOM bomb) */
    memcpy(mut, good, good_len);
    wr_le32(mut + func_off + 72u, 0x00100000u);
    resign_zbc(mut, good_len);
    CHECK(zeus_interp_load_bytecode(vm, mut, good_len) == ZEUS_ERR_INVALID_ARG);

    /* 15. Verify valid buffer still loads and runs cleanly after all hostile rejections! */
    CHECK(zeus_interp_load_bytecode(vm, good, good_len) == ZEUS_OK);
    ZeusVal args[2] = { zeus_val_i64(10), zeus_val_i64(12) };
    ZeusVal ret = zeus_val_void();
    CHECK(zeus_interp_call(vm, "add", args, 2u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 55); /* (22<<1) + (22>>1) = 44 + 11 = 55 */

    free(mut);
    zeus_free(vm);
    zeus_free_buffer(good);
    return 0;
}

static int test_cold_latency(void) {
    static const char k_src[] =
        "int fib(int n) {\n"
        "    int a = 0, b = 1;\n"
        "    for (int i = 0; i < n; i++) { int t = a + b; a = b; b = t; }\n"
        "    return a;\n"
        "}\n";
    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    CHECK(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_add_string(c1, "fib.c", k_src, sizeof(k_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);
    uint8_t *bc = NULL;
    size_t bc_len = 0u;
    CHECK(zeus_interp_save_bytecode(c1, &bc, &bc_len) == ZEUS_OK);
    zeus_free(c1);

    /* Warmup */
    for (int w = 0; w < 10; w++) {
        ZeusContext *vm = zeus_new();
        CHECK(vm != NULL);
        CHECK(zeus_interp_load_bytecode(vm, bc, bc_len) == ZEUS_OK);
        ZeusVal a = zeus_val_i64(20);
        ZeusVal r = zeus_val_void();
        CHECK(zeus_interp_call(vm, "fib", &a, 1u, &r) == ZEUS_OK);
        CHECK(r.i64 == 6765);
        zeus_free(vm);
    }

    const int N = 200;
    double t0 = now_us();
    for (int i = 0; i < N; i++) {
        ZeusContext *vm = zeus_new();
        CHECK(vm != NULL);
        zeus_interp_set_stack_limit(vm, 64u * 1024u);
        zeus_interp_set_reg_limit(vm, 4096u);
        zeus_interp_set_call_depth_limit(vm, 64u);
        CHECK(zeus_interp_load_bytecode(vm, bc, bc_len) == ZEUS_OK);
        ZeusVal a = zeus_val_i64(20);
        ZeusVal r = zeus_val_void();
        CHECK(zeus_interp_call(vm, "fib", &a, 1u, &r) == ZEUS_OK);
        CHECK(r.i64 == 6765);
        zeus_free(vm);
    }
    double avg_us = (now_us() - t0) / (double)N;
    printf("test_zbc: cold load+verify+run latency = %.2f us (bytecode=%zu bytes)\n",
           avg_us, bc_len);
#if defined(NDEBUG) && !defined(__SANITIZE_ADDRESS__)
    double limit_us = (getenv("CI") != NULL) ? 100.0 : 25.0;
    CHECK(avg_us < limit_us);
#endif
    zeus_free_buffer(bc);
    return 0;
}

int main(void) {
    if (test_roundtrip_features() != 0) { return 1; }
    if (test_safec_zbc_roundtrip() != 0) { return 1; }
    if (test_adversarial_zbc() != 0) { return 1; }
    if (test_cold_latency() != 0) { return 1; }
    printf("test_zbc: ALL PASSED!\n");
    return 0;
}
