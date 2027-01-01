#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;

#define TEST_ASSERT(cond)                                                                     \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                                          \
    do {                                                                                      \
        fn();                                                                                 \
        g_tests_run++;                                                                        \
    } while (0)

static void test_checked_math(void) {
    uint64_t out64 = 0;
    TEST_ASSERT(zeus_add_u64(10u, 20u, &out64) && out64 == 30u);
    TEST_ASSERT(!zeus_add_u64(UINT64_MAX, 1u, &out64));
    TEST_ASSERT(zeus_add_u64(UINT64_MAX - 5u, 5u, &out64) && out64 == UINT64_MAX);

    TEST_ASSERT(zeus_sub_u64(20u, 10u, &out64) && out64 == 10u);
    TEST_ASSERT(!zeus_sub_u64(9u, 10u, &out64));

    TEST_ASSERT(zeus_mul_u64(0u, UINT64_MAX, &out64) && out64 == 0u);
    TEST_ASSERT(zeus_mul_u64(1000u, 2000u, &out64) && out64 == 2000000u);
    TEST_ASSERT(!zeus_mul_u64(UINT64_MAX / 2u + 1u, 2u, &out64));

    TEST_ASSERT(zeus_align_up_u64(0u, 16u, &out64) && out64 == 0u);
    TEST_ASSERT(zeus_align_up_u64(1u, 16u, &out64) && out64 == 16u);
    TEST_ASSERT(zeus_align_up_u64(16u, 16u, &out64) && out64 == 16u);
    TEST_ASSERT(!zeus_align_up_u64(1u, 3u, &out64));
    TEST_ASSERT(!zeus_align_up_u64(1u, 0u, &out64));
    TEST_ASSERT(!zeus_align_up_u64(UINT64_MAX, 16u, &out64));

    size_t out_sz = 0;
    TEST_ASSERT(zeus_add_size(100u, 23u, &out_sz) && out_sz == 123u);
    TEST_ASSERT(!zeus_add_size(SIZE_MAX, 1u, &out_sz));
    TEST_ASSERT(!zeus_mul_size(SIZE_MAX, 2u, &out_sz));
    TEST_ASSERT(zeus_align_up_size(17u, 16u, &out_sz) && out_sz == 32u);
    TEST_ASSERT(!zeus_align_up_size(17u, 6u, &out_sz));
}

static void test_endian_and_bitcasts(void) {
    uint8_t raw[8];
    zeus_write_le16(raw, 0x1234u);
    TEST_ASSERT(raw[0] == 0x34u && raw[1] == 0x12u);
    TEST_ASSERT(zeus_read_le16(raw) == 0x1234u);

    zeus_write_le32(raw, 0x12345678u);
    TEST_ASSERT(raw[0] == 0x78u && raw[3] == 0x12u);
    TEST_ASSERT(zeus_read_le32(raw) == 0x12345678u);

    zeus_write_le64(raw, UINT64_C(0x0123456789abcdef));
    TEST_ASSERT(raw[0] == 0xefu && raw[7] == 0x01u);
    TEST_ASSERT(zeus_read_le64(raw) == UINT64_C(0x0123456789abcdef));

    uint32_t f32_bits = zeus_f32_to_u32(-1.5f);
    TEST_ASSERT(f32_bits == 0xbfc00000u);
    TEST_ASSERT(zeus_u32_to_f32(f32_bits) == -1.5f);

    uint64_t f64_bits = zeus_f64_to_u64(-0.0);
    TEST_ASSERT(f64_bits == UINT64_C(0x8000000000000000));
    TEST_ASSERT(zeus_f64_to_u64(zeus_u64_to_f64(f64_bits)) == f64_bits);
}

static void test_arena(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 256u);

    /* Non-power-of-two alignment rejected cleanly */
    TEST_ASSERT(zeus_arena_alloc_aligned(&arena, 16u, 3u) == NULL);

    /* Alignment checks up to 64 bytes */
    const size_t aligns[] = {1u, 2u, 4u, 8u, 16u, 32u, 64u};
    for (size_t i = 0; i < ZEUS_ARRAY_LEN(aligns); i++) {
        void *p = zeus_arena_alloc_zero_aligned(&arena, 17u, aligns[i]);
        TEST_ASSERT(p != NULL);
        TEST_ASSERT(((uintptr_t)p % aligns[i]) == 0u);
        const uint8_t *bytes = (const uint8_t *)p;
        for (size_t j = 0; j < 17u; j++) {
            TEST_ASSERT(bytes[j] == 0u);
        }
    }

    /* Oversized allocation larger than default slab */
    uint8_t *big = (uint8_t *)zeus_arena_alloc_zero_aligned(&arena, 4096u, 64u);
    TEST_ASSERT(big != NULL);
    TEST_ASSERT(((uintptr_t)big % 64u) == 0u);
    big[0] = 0xabu;
    big[4095] = 0xcdu;

    /* String helpers */
    char *s1 = zeus_arena_strdup(&arena, "hello zeus");
    TEST_ASSERT(s1 != NULL && strcmp(s1, "hello zeus") == 0);
    char *s2 = zeus_arena_strndup(&arena, "abcdef", 3u);
    TEST_ASSERT(s2 != NULL && strcmp(s2, "abc") == 0);

    /* Reset should keep first slab and release overflow slabs cleanly */
    zeus_arena_reset(&arena);
    TEST_ASSERT(arena.total_used == 0u);
    for (int i = 0; i < 500; i++) {
        int *x = ZEUS_ARENA_NEW(&arena, int);
        TEST_ASSERT(x != NULL && *x == 0);
        *x = i;
    }

    zeus_arena_free(&arena);
    TEST_ASSERT(arena.head == NULL && arena.total_allocated == 0u);
}

static void test_interner(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &arena);

    ZeusStr a1 = zeus_intern(&intern, "identifier_alpha");
    ZeusStr a2 = zeus_intern(&intern, "identifier_alpha");
    ZeusStr b1 = zeus_intern(&intern, "identifier_beta");
    ZeusStr empty1 = zeus_intern_n(&intern, "", 0u);
    ZeusStr empty2 = zeus_intern(&intern, "");

    TEST_ASSERT(a1.ptr != NULL && a1.ptr == a2.ptr);
    TEST_ASSERT(a1.len == 16u && a1.hash == a2.hash && a1.hash != 0u);
    TEST_ASSERT(b1.ptr != NULL && b1.ptr != a1.ptr);
    TEST_ASSERT(empty1.ptr != NULL && empty1.ptr == empty2.ptr && empty1.len == 0u);

    /* Embedded NUL bytes handled via explicit length */
    const char nul_a[5] = {'a', '\0', 'b', 'c', 'd'};
    const char nul_b[5] = {'a', '\0', 'b', 'c', 'e'};
    ZeusStr na1 = zeus_intern_n(&intern, nul_a, sizeof(nul_a));
    ZeusStr na2 = zeus_intern_n(&intern, nul_a, sizeof(nul_a));
    ZeusStr nb1 = zeus_intern_n(&intern, nul_b, sizeof(nul_b));
    TEST_ASSERT(na1.ptr == na2.ptr && na1.ptr != nb1.ptr && na1.len == 5u);

    /* Stress growth across multiple rehashes */
    char tmp[32];
    const char *first_ptrs[2500];
    for (size_t i = 0; i < 2500u; i++) {
        (void)snprintf(tmp, sizeof(tmp), "sym_%zu", i);
        ZeusStr s = zeus_intern(&intern, tmp);
        TEST_ASSERT(s.ptr != NULL);
        first_ptrs[i] = s.ptr;
    }
    for (size_t i = 0; i < 2500u; i++) {
        (void)snprintf(tmp, sizeof(tmp), "sym_%zu", i);
        ZeusStr s = zeus_intern(&intern, tmp);
        TEST_ASSERT(s.ptr == first_ptrs[i]);
    }

    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_buf(void) {
    ZeusBuf buf;
    zeus_buf_init(&buf);

    TEST_ASSERT(zeus_buf_push_u8(&buf, 0x11u));
    TEST_ASSERT(zeus_buf_push_le16(&buf, 0x2233u));
    TEST_ASSERT(zeus_buf_push_le32(&buf, 0x44556677u));
    TEST_ASSERT(zeus_buf_push_le64(&buf, UINT64_C(0x0102030405060708)));
    TEST_ASSERT(buf.len == 15u);

    TEST_ASSERT(zeus_buf_align_zero(&buf, 16u));
    TEST_ASSERT(buf.len == 16u && buf.data[15] == 0u);

    TEST_ASSERT(zeus_buf_patch_le32(&buf, 3u, 0xdeadbeefu));
    TEST_ASSERT(zeus_read_le32(buf.data + 3u) == 0xdeadbeefu);
    TEST_ASSERT(!zeus_buf_patch_le32(&buf, 14u, 0u));
    TEST_ASSERT(!zeus_buf_patch_le64(&buf, 12u, 0u));

    zeus_buf_clear(&buf);
    TEST_ASSERT(buf.len == 0u);
    TEST_ASSERT(zeus_buf_push_str(&buf, "zeus"));
    TEST_ASSERT(buf.len == 4u && memcmp(buf.data, "zeus", 4u) == 0);

    zeus_buf_free(&buf);
}

static void test_targets(void) {
    const ZeusTarget *host = zeus_target_get(ZEUS_TARGET_HOST);
    TEST_ASSERT(host != NULL);

    const ZeusTarget *arm_mac = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);
    const ZeusTarget *arm_lin = zeus_target_get(ZEUS_TARGET_ARM64_LINUX);
    const ZeusTarget *arm_win = zeus_target_get(ZEUS_TARGET_ARM64_WINDOWS);
    const ZeusTarget *wasm = zeus_target_get(ZEUS_TARGET_WASM32);
    TEST_ASSERT(arm_mac != NULL && arm_lin != NULL && arm_win != NULL && wasm != NULL);

    /* LP64 vs LLP64 vs ILP32 and OS ABI invariants */
    TEST_ASSERT(arm_mac->ptr_size == 8u && arm_mac->long_size == 8u);
    TEST_ASSERT(arm_mac->has_leading_underscore && arm_mac->varargs_on_stack && arm_mac->reserves_x18);

    TEST_ASSERT(arm_lin->ptr_size == 8u && arm_lin->long_size == 8u);
    TEST_ASSERT(!arm_lin->has_leading_underscore && !arm_lin->varargs_on_stack && arm_lin->reserves_x18);

    TEST_ASSERT(arm_win->ptr_size == 8u && arm_win->long_size == 4u && arm_win->wchar_size == 2u);
    TEST_ASSERT(!arm_win->has_leading_underscore && arm_win->needs_chkstk && arm_win->reserves_x18);

    TEST_ASSERT(wasm->ptr_size == 4u && wasm->long_size == 4u && wasm->obj_format == ZEUS_OBJ_WASM);

    ZeusTargetKind parsed = ZEUS_TARGET_HOST;
    TEST_ASSERT(zeus_target_parse_name("aarch64-apple-darwin", &parsed) &&
                parsed == ZEUS_TARGET_ARM64_DARWIN);
    TEST_ASSERT(zeus_target_parse_name("aarch64-linux-gnu", &parsed) &&
                parsed == ZEUS_TARGET_ARM64_LINUX);
    TEST_ASSERT(zeus_target_parse_name("aarch64-pc-windows-msvc", &parsed) &&
                parsed == ZEUS_TARGET_ARM64_WINDOWS);
    TEST_ASSERT(zeus_target_parse_name("wasm32-wasi", &parsed) &&
                parsed == ZEUS_TARGET_WASM32);
    TEST_ASSERT(!zeus_target_parse_name("mips-unknown", &parsed));
}

typedef struct DiagCapture {
    size_t seen;
    ZeusDiagSeverity last_sev;
} DiagCapture;

static void capture_diag_cb(const ZeusDiag *diag, void *userdata) {
    DiagCapture *cap = (DiagCapture *)userdata;
    cap->seen++;
    cap->last_sev = diag->severity;
}

static void test_context_lifecycle(void) {
    ZeusContext *c1 = zeus_new();
    ZeusContext *c2 = zeus_new();
    TEST_ASSERT(c1 != NULL && c2 != NULL && c1 != c2);

    DiagCapture cap = {0u, ZEUS_DIAG_NOTE};
    zeus_set_diag_cb(c1, capture_diag_cb, &cap);

    TEST_ASSERT(zeus_set_target_name(c1, "arm64-linux") == ZEUS_OK);
    TEST_ASSERT(zeus_get_target(c1) == ZEUS_TARGET_ARM64_LINUX);
    TEST_ASSERT(zeus_set_target_name(c2, "wasm32") == ZEUS_OK);
    TEST_ASSERT(zeus_get_target(c2) == ZEUS_TARGET_WASM32);
    /* Independent contexts do not share state */
    TEST_ASSERT(zeus_get_target(c1) == ZEUS_TARGET_ARM64_LINUX);

    TEST_ASSERT(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK);
    TEST_ASSERT(zeus_get_opt_level(c1) == ZEUS_OPT_O2);
    TEST_ASSERT(zeus_add_include_path(c1, "/usr/include") == ZEUS_OK);
    TEST_ASSERT(zeus_define_macro(c1, "FOO", "42") == ZEUS_OK);
    TEST_ASSERT(zeus_undef_macro(c1, "FOO") == ZEUS_OK);

    int dummy_var_1 = 1;
    int dummy_var_2 = 2;
    TEST_ASSERT(zeus_add_symbol(c1, "host_sym", &dummy_var_1) == ZEUS_OK);
    TEST_ASSERT(zeus_jit_get_symbol(c1, "host_sym") == &dummy_var_1);
    TEST_ASSERT(zeus_add_symbol(c1, "host_sym", &dummy_var_2) == ZEUS_OK);
    TEST_ASSERT(zeus_jit_get_symbol(c1, "host_sym") == &dummy_var_2);
    TEST_ASSERT(zeus_jit_get_symbol(c2, "host_sym") == NULL);

    /* Unknown target emits structured diagnostic without aborting */
    TEST_ASSERT(zeus_set_target_name(c1, "bogus-target") == ZEUS_ERR_INVALID_ARG);
    TEST_ASSERT(cap.seen == 1u && cap.last_sev == ZEUS_DIAG_ERROR);
    TEST_ASSERT(zeus_diag_count(c1) == 1u && zeus_error_count(c1) == 1u);
    TEST_ASSERT(zeus_diag_get(c1, 0u) != NULL);
    TEST_ASSERT(zeus_diag_get(c1, 1u) == NULL);

    zeus_free(c1);
    zeus_free(c2);
}

static void test_diag_multispan_window_and_mute(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList dl;
    zeus_diag_init(&dl, &arena);
    dl.color_mode = ZEUS_COLOR_NEVER;

    const char *src_short = "int r = vm_a + fd_b;\nint other = 42;\n";
    zeus_diag_register_source(&dl, "short.c", src_short, strlen(src_short));

    /* 1. Mute stack suppresses diagnostics and error count cleanly */
    zeus_diag_mute_push(&dl);
    zeus_diag_mute_push(&dl);
    ZeusSourceLoc mloc = {"short.c", 1u, 9u, 0u, 4u};
    zeus_diag_emit(&dl, ZEUS_DIAG_ERROR, mloc, "should be muted");
    TEST_ASSERT(dl.count == 0u && dl.error_count == 0u);
    zeus_diag_mute_pop(&dl);
    zeus_diag_emit(&dl, ZEUS_DIAG_ERROR, mloc, "still muted");
    TEST_ASSERT(dl.count == 0u && dl.error_count == 0u);
    zeus_diag_mute_pop(&dl);
    /* Extra pop is a safe no-op */
    zeus_diag_mute_pop(&dl);

    /* 2. Same-line multi-span ErrorCaret (^~~~ and ---- on one line) */
    ZeusSourceLoc p_loc = {"short.c", 1u, 9u, 0u, 4u};
    ZeusSourceLoc s_loc = {"short.c", 1u, 16u, 0u, 4u};
    zeus_diag_emit_span2(&dl, ZEUS_DIAG_ERROR, p_loc, s_loc, "rhs type",
                         "incompatible distinct types");
    TEST_ASSERT(dl.count == 1u && dl.error_count == 1u);
    TEST_ASSERT(dl.items[0].has_secondary);

    FILE *tmp = tmpfile();
    TEST_ASSERT(tmp != NULL);
    zeus_diag_print_ex(&dl.items[0], &dl, tmp);
    rewind(tmp);
    char out[2048];
    size_t n = fread(out, 1u, sizeof(out) - 1u, tmp);
    out[n] = '\0';
    fclose(tmp);
    TEST_ASSERT(strstr(out, "^~~~") != NULL);
    TEST_ASSERT(strstr(out, "----") != NULL);
    TEST_ASSERT(strstr(out, "rhs type") != NULL);

    /* 3. Cross-line multi-span diagnostic */
    ZeusSourceLoc p2 = {"short.c", 1u, 9u, 0u, 4u};
    ZeusSourceLoc s2 = {"short.c", 2u, 5u, 0u, 5u};
    zeus_diag_emitf_span2(&dl, ZEUS_DIAG_ERROR, p2, s2, "declared here",
                          "mismatch code %d", 212);
    TEST_ASSERT(dl.count == 2u);
    tmp = tmpfile();
    TEST_ASSERT(tmp != NULL);
    zeus_diag_print_ex(&dl.items[1], &dl, tmp);
    rewind(tmp);
    n = fread(out, 1u, sizeof(out) - 1u, tmp);
    out[n] = '\0';
    fclose(tmp);
    TEST_ASSERT(strstr(out, "declared here") != NULL);
    TEST_ASSERT(strstr(out, "-----") != NULL);

    /* 4. 80-column horizontal windowing with "..." prefix/suffix */
    char long_line[220];
    memset(long_line, 'a', 180u);
    memcpy(long_line + 95u, "TARGET", 6u);
    long_line[180] = '\n';
    long_line[181] = '\0';
    zeus_diag_register_source(&dl, "long.c", long_line, 181u);
    ZeusSourceLoc l_loc = {"long.c", 1u, 96u, 0u, 6u};
    zeus_diag_emit(&dl, ZEUS_DIAG_ERROR, l_loc, "deep error");
    tmp = tmpfile();
    TEST_ASSERT(tmp != NULL);
    zeus_diag_print_ex(&dl.items[2], &dl, tmp);
    rewind(tmp);
    n = fread(out, 1u, sizeof(out) - 1u, tmp);
    out[n] = '\0';
    fclose(tmp);
    TEST_ASSERT(strstr(out, "...") != NULL);
    TEST_ASSERT(strstr(out, "TARGET") != NULL);
    TEST_ASSERT(strstr(out, "^~~~~~") != NULL);
    /* Verify code snippet line width (after "    1 | ") does not exceed 80 columns */
    const char *bar = strstr(out, "    1 | ");
    TEST_ASSERT(bar != NULL);
    const char *nl = strchr(bar, '\n');
    TEST_ASSERT(nl != NULL);
    size_t code_cols = (size_t)(nl - (bar + 8));
    TEST_ASSERT(code_cols <= 80u);

    zeus_diag_free(&dl);
    zeus_arena_free(&arena);
}

static void test_diag_error_limit_and_no_orphan_notes(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList dl;
    zeus_diag_init(&dl, &arena);
    ZeusSourceLoc loc = {"lim.c", 1u, 1u, 0u, 1u};

    /* 1. Custom limit = 3: emits 3 errors + 3 paired notes + 1 fatal summary; 0 orphan notes */
    zeus_diag_set_error_limit(&dl, 3u);
    for (unsigned i = 0u; i < 10u; i++) {
        zeus_diag_emitf(&dl, ZEUS_DIAG_ERROR, loc, "err %u", i);
        zeus_diag_emitf(&dl, ZEUS_DIAG_NOTE, loc, "note %u", i);
    }
    TEST_ASSERT(dl.error_count == 3u);
    TEST_ASSERT(zeus_diag_limit_reached(&dl));
    /* Items must be: (E0, N0), (E1, N1), (E2, N2), (FATAL summary) => 7 total */
    TEST_ASSERT(dl.count == 7u);
    TEST_ASSERT(dl.items[5].severity == ZEUS_DIAG_NOTE);
    TEST_ASSERT(dl.items[6].severity == ZEUS_DIAG_FATAL);
    TEST_ASSERT(strstr(dl.items[6].message, "-ferror-limit=") != NULL);

    /* 2. Unlimited (0): emits all 100 errors + 100 notes with no truncation */
    zeus_diag_free(&dl);
    zeus_diag_init(&dl, &arena);
    zeus_diag_set_error_limit(&dl, 0u);
    for (unsigned i = 0u; i < 100u; i++) {
        zeus_diag_emitf(&dl, ZEUS_DIAG_ERROR, loc, "err %u", i);
        zeus_diag_emitf(&dl, ZEUS_DIAG_NOTE, loc, "note %u", i);
    }
    TEST_ASSERT(dl.error_count == 100u);
    TEST_ASSERT(!zeus_diag_limit_reached(&dl));
    TEST_ASSERT(dl.count == 200u);

    zeus_diag_free(&dl);
    zeus_arena_free(&arena);
}

int main(void) {
    RUN_TEST(test_checked_math);
    RUN_TEST(test_endian_and_bitcasts);
    RUN_TEST(test_arena);
    RUN_TEST(test_interner);
    RUN_TEST(test_buf);
    RUN_TEST(test_targets);
    RUN_TEST(test_context_lifecycle);
    RUN_TEST(test_diag_multispan_window_and_mute);
    RUN_TEST(test_diag_error_limit_and_no_orphan_notes);

    printf("test_core: %d/%d tests passed.\n", g_tests_run, g_tests_run);
    return 0;
}
