#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    (void)fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    CHECK(buf != NULL);
    if (sz > 0) { CHECK(fread(buf, 1u, (size_t)sz, f) == (size_t)sz); }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static uint32_t read_uleb(const uint8_t *buf, size_t len, size_t *pos) {
    uint32_t v = 0u;
    uint32_t shift = 0u;
    while (*pos < len) {
        uint8_t b = buf[(*pos)++];
        v |= (uint32_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0u) { break; }
        shift += 7u;
    }
    return v;
}

static bool find_bytes(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0u || hlen < nlen) { return false; }
    for (size_t i = 0u; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) { return true; }
    }
    return false;
}

static void compile_wasm_test(const char *src, uint32_t feats, const char *out_path) {
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_target(ctx, ZEUS_TARGET_WASM32) == ZEUS_OK);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    zeus_set_target_features(ctx, feats);
    zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
    CHECK(zeus_compile_string(ctx, "wasm_atomics.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_emit_object_file(ctx, out_path) == ZEUS_OK);
    zeus_free(ctx);
}

int main(void) {
    const char *src =
        "#include <stdint.h>\n"
        "unsigned char a8;\n"
        "unsigned short a16;\n"
        "unsigned int a32;\n"
        "unsigned long long a64;\n"
        "unsigned int test_all_atomics(void) {\n"
        "    __atomic_store_n(&a8, (unsigned char)10, __ATOMIC_SEQ_CST);\n"
        "    __atomic_store_n(&a16, (unsigned short)200, __ATOMIC_SEQ_CST);\n"
        "    __atomic_store_n(&a32, 3000u, __ATOMIC_SEQ_CST);\n"
        "    __atomic_store_n(&a64, 40000ULL, __ATOMIC_SEQ_CST);\n"
        "    __atomic_thread_fence(__ATOMIC_SEQ_CST);\n"
        "    unsigned char v8 = __atomic_load_n(&a8, __ATOMIC_SEQ_CST);\n"
        "    unsigned short v16 = __atomic_load_n(&a16, __ATOMIC_SEQ_CST);\n"
        "    unsigned int v32 = __atomic_load_n(&a32, __ATOMIC_SEQ_CST);\n"
        "    unsigned long long v64 = __atomic_load_n(&a64, __ATOMIC_SEQ_CST);\n"
        "    v8 = __atomic_fetch_add(&a8, 1, __ATOMIC_SEQ_CST);\n"
        "    v16 = __atomic_fetch_sub(&a16, 2, __ATOMIC_SEQ_CST);\n"
        "    v32 = __atomic_fetch_and(&a32, 0xffu, __ATOMIC_SEQ_CST);\n"
        "    v32 += __atomic_fetch_or(&a32, 0x100u, __ATOMIC_SEQ_CST);\n"
        "    v32 += __atomic_fetch_xor(&a32, 0x55u, __ATOMIC_SEQ_CST);\n"
        "    v32 += __atomic_exchange_n(&a32, 99u, __ATOMIC_SEQ_CST);\n"
        "    v64 += __atomic_fetch_add(&a64, 7ULL, __ATOMIC_SEQ_CST);\n"
        "    v64 += __atomic_fetch_sub(&a64, 3ULL, __ATOMIC_SEQ_CST);\n"
        "    v64 += __atomic_fetch_and(&a64, 0xffffULL, __ATOMIC_SEQ_CST);\n"
        "    v64 += __atomic_fetch_or(&a64, 0x10000ULL, __ATOMIC_SEQ_CST);\n"
        "    v64 += __atomic_fetch_xor(&a64, 0xaaULL, __ATOMIC_SEQ_CST);\n"
        "    v64 += __atomic_exchange_n(&a64, 123456ULL, __ATOMIC_SEQ_CST);\n"
        "    unsigned char e8 = 11;\n"
        "    (void)__atomic_compare_exchange_n(&a8, &e8, 22, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);\n"
        "    unsigned short e16 = 198;\n"
        "    (void)__atomic_compare_exchange_n(&a16, &e16, 333, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);\n"
        "    unsigned int e32 = 99u;\n"
        "    (void)__atomic_compare_exchange_n(&a32, &e32, 444u, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);\n"
        "    unsigned long long e64 = 123456ULL;\n"
        "    (void)__atomic_compare_exchange_n(&a64, &e64, 777ULL, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);\n"
        "    return (unsigned int)v8 + (unsigned int)v16 + v32 + (unsigned int)v64;\n"
        "}\n";

    /* 1. Shared-memory threads mode: verify memory flags == 0x03 and golden 0xFE opcodes */
    const char *thr_path = "/tmp/test_wasm_atomics_thr.wasm";
    compile_wasm_test(src, ZEUS_FEAT_WASM_THREADS, thr_path);
    size_t len = 0u;
    uint8_t *buf = read_all(thr_path, &len);
    CHECK(buf != NULL && len > 16u);
    CHECK(memcmp(buf, "\x00" "asm\x01\x00\x00\x00", 8u) == 0);

    size_t pos = 8u;
    bool saw_shared_mem = false;
    const uint8_t *code_sec = NULL;
    size_t code_len = 0u;
    while (pos < len) {
        uint8_t sec_id = buf[pos++];
        uint32_t sec_sz = read_uleb(buf, len, &pos);
        CHECK(pos + sec_sz <= len);
        if (sec_id == 5u /* WASM_SEC_MEMORY */) {
            size_t mp = pos;
            uint32_t mcnt = read_uleb(buf, pos + sec_sz, &mp);
            CHECK(mcnt == 1u);
            uint8_t flags = buf[mp++];
            uint32_t min_p = read_uleb(buf, pos + sec_sz, &mp);
            uint32_t max_p = read_uleb(buf, pos + sec_sz, &mp);
            CHECK(flags == 0x03u); /* shared + has_max */
            CHECK(min_p > 0u && max_p >= min_p);
            saw_shared_mem = true;
        } else if (sec_id == 10u /* WASM_SEC_CODE */) {
            code_sec = buf + pos;
            code_len = sec_sz;
        }
        pos += sec_sz;
    }
    CHECK(saw_shared_mem && code_sec != NULL && code_len > 0u);

    /* Golden 0xFE opcode byte sequences with natural alignment: */
    static const uint8_t k_fence[]      = { 0xfeu, 0x03u, 0x00u };
    static const uint8_t k_ld8[]        = { 0xfeu, 0x12u, 0x00u, 0x00u };
    static const uint8_t k_ld16[]       = { 0xfeu, 0x13u, 0x01u, 0x00u };
    static const uint8_t k_ld32[]       = { 0xfeu, 0x10u, 0x02u, 0x00u };
    static const uint8_t k_ld64[]       = { 0xfeu, 0x11u, 0x03u, 0x00u };
    static const uint8_t k_st8[]        = { 0xfeu, 0x19u, 0x00u, 0x00u };
    static const uint8_t k_st16[]       = { 0xfeu, 0x1au, 0x01u, 0x00u };
    static const uint8_t k_st32[]       = { 0xfeu, 0x17u, 0x02u, 0x00u };
    static const uint8_t k_st64[]       = { 0xfeu, 0x18u, 0x03u, 0x00u };
    static const uint8_t k_add8[]       = { 0xfeu, 0x20u, 0x00u, 0x00u };
    static const uint8_t k_sub16[]      = { 0xfeu, 0x28u, 0x01u, 0x00u };
    static const uint8_t k_and32[]      = { 0xfeu, 0x2cu, 0x02u, 0x00u };
    static const uint8_t k_or32[]       = { 0xfeu, 0x33u, 0x02u, 0x00u };
    static const uint8_t k_xor32[]      = { 0xfeu, 0x3au, 0x02u, 0x00u };
    static const uint8_t k_xchg32[]     = { 0xfeu, 0x41u, 0x02u, 0x00u };
    static const uint8_t k_add64[]      = { 0xfeu, 0x1fu, 0x03u, 0x00u };
    static const uint8_t k_sub64[]      = { 0xfeu, 0x26u, 0x03u, 0x00u };
    static const uint8_t k_and64[]      = { 0xfeu, 0x2du, 0x03u, 0x00u };
    static const uint8_t k_or64[]       = { 0xfeu, 0x34u, 0x03u, 0x00u };
    static const uint8_t k_xor64[]      = { 0xfeu, 0x3bu, 0x03u, 0x00u };
    static const uint8_t k_xchg64[]     = { 0xfeu, 0x42u, 0x03u, 0x00u };
    static const uint8_t k_cmpxchg8[]   = { 0xfeu, 0x4au, 0x00u, 0x00u };
    static const uint8_t k_cmpxchg16[]  = { 0xfeu, 0x4bu, 0x01u, 0x00u };
    static const uint8_t k_cmpxchg32[]  = { 0xfeu, 0x48u, 0x02u, 0x00u };
    static const uint8_t k_cmpxchg64[]  = { 0xfeu, 0x49u, 0x03u, 0x00u };

    CHECK(find_bytes(code_sec, code_len, k_fence, sizeof(k_fence)));
    CHECK(find_bytes(code_sec, code_len, k_ld8, sizeof(k_ld8)));
    CHECK(find_bytes(code_sec, code_len, k_ld16, sizeof(k_ld16)));
    CHECK(find_bytes(code_sec, code_len, k_ld32, sizeof(k_ld32)));
    CHECK(find_bytes(code_sec, code_len, k_ld64, sizeof(k_ld64)));
    CHECK(find_bytes(code_sec, code_len, k_st8, sizeof(k_st8)));
    CHECK(find_bytes(code_sec, code_len, k_st16, sizeof(k_st16)));
    CHECK(find_bytes(code_sec, code_len, k_st32, sizeof(k_st32)));
    CHECK(find_bytes(code_sec, code_len, k_st64, sizeof(k_st64)));
    CHECK(find_bytes(code_sec, code_len, k_add8, sizeof(k_add8)));
    CHECK(find_bytes(code_sec, code_len, k_sub16, sizeof(k_sub16)));
    CHECK(find_bytes(code_sec, code_len, k_and32, sizeof(k_and32)));
    CHECK(find_bytes(code_sec, code_len, k_or32, sizeof(k_or32)));
    CHECK(find_bytes(code_sec, code_len, k_xor32, sizeof(k_xor32)));
    CHECK(find_bytes(code_sec, code_len, k_xchg32, sizeof(k_xchg32)));
    CHECK(find_bytes(code_sec, code_len, k_add64, sizeof(k_add64)));
    CHECK(find_bytes(code_sec, code_len, k_sub64, sizeof(k_sub64)));
    CHECK(find_bytes(code_sec, code_len, k_and64, sizeof(k_and64)));
    CHECK(find_bytes(code_sec, code_len, k_or64, sizeof(k_or64)));
    CHECK(find_bytes(code_sec, code_len, k_xor64, sizeof(k_xor64)));
    CHECK(find_bytes(code_sec, code_len, k_xchg64, sizeof(k_xchg64)));
    CHECK(find_bytes(code_sec, code_len, k_cmpxchg8, sizeof(k_cmpxchg8)));
    CHECK(find_bytes(code_sec, code_len, k_cmpxchg16, sizeof(k_cmpxchg16)));
    CHECK(find_bytes(code_sec, code_len, k_cmpxchg32, sizeof(k_cmpxchg32)));
    CHECK(find_bytes(code_sec, code_len, k_cmpxchg64, sizeof(k_cmpxchg64)));
    free(buf);
    (void)remove(thr_path);

    /* 2. Default single-threaded mode: verify memory flags == 0x00 and no 0xFE fence */
    const char *st_path = "/tmp/test_wasm_atomics_st.wasm";
    compile_wasm_test(src, ZEUS_FEAT_NONE, st_path);
    buf = read_all(st_path, &len);
    CHECK(buf != NULL && len > 16u);
    pos = 8u;
    bool saw_unshared_mem = false;
    while (pos < len) {
        uint8_t sec_id = buf[pos++];
        uint32_t sec_sz = read_uleb(buf, len, &pos);
        if (sec_id == 5u) {
            size_t mp = pos;
            (void)read_uleb(buf, pos + sec_sz, &mp);
            CHECK(buf[mp] == 0x00u);
            saw_unshared_mem = true;
        } else if (sec_id == 10u) {
            CHECK(!find_bytes(buf + pos, sec_sz, k_fence, sizeof(k_fence)));
        }
        pos += sec_sz;
    }
    CHECK(saw_unshared_mem);
    free(buf);
    (void)remove(st_path);

    /* 3. WASM32 SIMD128 (0xFD) golden bytecode assertions + wait32/notify + import-memory */
    const char *simd_src =
        "#include <stdint.h>\n"
        "void v_i32(int32_t *d, const int32_t *a, const int32_t *b, int32_t k, int n) {\n"
        "    for (int i = 0; i < n; i++) d[i] = (a[i] * k + b[i]) ^ a[i];\n"
        "}\n"
        "int32_t v_dot(const int32_t *a, const int32_t *b, int n) {\n"
        "    int32_t s = 0;\n"
        "    for (int i = 0; i < n; i++) s += a[i] * b[i];\n"
        "    return s;\n"
        "}\n"
        "void v_f32(float *y, const float *x, float a, int n) {\n"
        "    for (int i = 0; i < n; i++) y[i] = a * x[i] + y[i];\n"
        "}\n"
        "void v_f64(double *y, const double *x, double a, int n) {\n"
        "    for (int i = 0; i < n; i++) y[i] = a * x[i] + y[i];\n"
        "}\n"
        "int v_wait_notify(int *p, int exp) {\n"
        "    int r = __builtin_wasm_memory_atomic_wait32(p, exp, -1LL);\n"
        "    unsigned int n = __builtin_wasm_memory_atomic_notify(p, 1u);\n"
        "    return r + (int)n;\n"
        "}\n";
    const char *simd_path = "/tmp/test_wasm_simd128.wasm";
    compile_wasm_test(simd_src, ZEUS_FEAT_WASM_THREADS | ZEUS_FEAT_WASM_IMPORT_MEM, simd_path);
    buf = read_all(simd_path, &len);
    CHECK(buf != NULL && len > 16u);
    pos = 8u;
    bool saw_imp_mem = false;
    bool saw_def_mem = false;
    code_sec = NULL;
    code_len = 0u;
    while (pos < len) {
        uint8_t sec_id = buf[pos++];
        uint32_t sec_sz = read_uleb(buf, len, &pos);
        CHECK(pos + sec_sz <= len);
        if (sec_id == 2u /* WASM_SEC_IMPORT */) {
            static const uint8_t k_mem_imp[] = { 0x06u, 'm','e','m','o','r','y', 0x02u, 0x03u };
            if (find_bytes(buf + pos, sec_sz, k_mem_imp, sizeof(k_mem_imp))) {
                saw_imp_mem = true;
            }
        } else if (sec_id == 5u /* WASM_SEC_MEMORY */) {
            saw_def_mem = true;
        } else if (sec_id == 10u /* WASM_SEC_CODE */) {
            code_sec = buf + pos;
            code_len = sec_sz;
        }
        pos += sec_sz;
    }
    CHECK(saw_imp_mem && !saw_def_mem && code_sec != NULL && code_len > 0u);
    {
        /* Golden 0xFD SIMD128 & 0xFE wait32/notify opcodes */
        static const uint8_t k_v128_load[]   = { 0xfdu, 0x00u, 0x00u };
        static const uint8_t k_v128_store[]  = { 0xfdu, 0x0bu, 0x00u };
        static const uint8_t k_i32x4_splat[] = { 0xfdu, 0x11u };
        static const uint8_t k_f32x4_splat[] = { 0xfdu, 0x13u };
        static const uint8_t k_f64x2_splat[] = { 0xfdu, 0x14u };
        static const uint8_t k_v128_xor[]    = { 0xfdu, 0x51u };
        static const uint8_t k_i32x4_add[]   = { 0xfdu, 0xaeu, 0x01u };
        static const uint8_t k_i32x4_mul[]   = { 0xfdu, 0xb5u, 0x01u };
        static const uint8_t k_f32x4_add[]   = { 0xfdu, 0xe4u, 0x01u };
        static const uint8_t k_f32x4_mul[]   = { 0xfdu, 0xe6u, 0x01u };
        static const uint8_t k_f64x2_add[]   = { 0xfdu, 0xf0u, 0x01u };
        static const uint8_t k_f64x2_mul[]   = { 0xfdu, 0xf2u, 0x01u };
        static const uint8_t k_i32x4_ext0[]  = { 0xfdu, 0x1bu, 0x00u };
        static const uint8_t k_wait32[]      = { 0xfeu, 0x01u, 0x02u, 0x00u };
        static const uint8_t k_notify[]      = { 0xfeu, 0x00u, 0x02u, 0x00u };
        CHECK(find_bytes(code_sec, code_len, k_v128_load, sizeof(k_v128_load)));
        CHECK(find_bytes(code_sec, code_len, k_v128_store, sizeof(k_v128_store)));
        CHECK(find_bytes(code_sec, code_len, k_i32x4_splat, sizeof(k_i32x4_splat)));
        CHECK(find_bytes(code_sec, code_len, k_f32x4_splat, sizeof(k_f32x4_splat)));
        CHECK(find_bytes(code_sec, code_len, k_f64x2_splat, sizeof(k_f64x2_splat)));
        CHECK(find_bytes(code_sec, code_len, k_v128_xor, sizeof(k_v128_xor)));
        CHECK(find_bytes(code_sec, code_len, k_i32x4_add, sizeof(k_i32x4_add)));
        CHECK(find_bytes(code_sec, code_len, k_i32x4_mul, sizeof(k_i32x4_mul)));
        CHECK(find_bytes(code_sec, code_len, k_f32x4_add, sizeof(k_f32x4_add)));
        CHECK(find_bytes(code_sec, code_len, k_f32x4_mul, sizeof(k_f32x4_mul)));
        CHECK(find_bytes(code_sec, code_len, k_f64x2_add, sizeof(k_f64x2_add)));
        CHECK(find_bytes(code_sec, code_len, k_f64x2_mul, sizeof(k_f64x2_mul)));
        CHECK(find_bytes(code_sec, code_len, k_i32x4_ext0, sizeof(k_i32x4_ext0)));
        CHECK(find_bytes(code_sec, code_len, k_wait32, sizeof(k_wait32)));
        CHECK(find_bytes(code_sec, code_len, k_notify, sizeof(k_notify)));
    }
    free(buf);
    (void)remove(simd_path);

    /* Verify -mno-simd128 suppresses 0xFD opcodes */
    const char *nosimd_path = "/tmp/test_wasm_nosimd.wasm";
    compile_wasm_test(simd_src, ZEUS_FEAT_WASM_NO_SIMD, nosimd_path);
    buf = read_all(nosimd_path, &len);
    CHECK(buf != NULL && len > 16u);
    pos = 8u;
    while (pos < len) {
        uint8_t sec_id = buf[pos++];
        uint32_t sec_sz = read_uleb(buf, len, &pos);
        if (sec_id == 10u) {
            static const uint8_t k_i32x4_add[] = { 0xfdu, 0xaeu, 0x01u };
            CHECK(!find_bytes(buf + pos, sec_sz, k_i32x4_add, sizeof(k_i32x4_add)));
        }
        pos += sec_sz;
    }
    free(buf);
    (void)remove(nosimd_path);

    printf("test_wasm_atomics: WASM32 shared-memory (0x03), 0xFE atomics/wait/notify & 0xFD SIMD128 PASSED!\n");
    return 0;
}
