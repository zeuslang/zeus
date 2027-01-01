#include "backend/regalloc.h"
#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "frontend/lexer.h"
#include "frontend/parser.h"
#include "ir/ir.h"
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

static void test_lexer_basic_and_errors(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 4096u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    const char *src = "/* comment */ int x = 0x2a + '\\n'; // line\nconst char *s = \"hi\\t!\";";
    ZeusTokenList toks;
    TEST_ASSERT(zeus_lex("test.c", src, strlen(src), &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count == 0u);
    TEST_ASSERT(toks.count > 10u);
    TEST_ASSERT(toks.data[0].kind == TOK_KW_INT);
    TEST_ASSERT(toks.data[1].kind == TOK_IDENT && strcmp(toks.data[1].text.ptr, "x") == 0);
    TEST_ASSERT(toks.data[3].kind == TOK_INT_LIT && toks.data[3].int_val == 42u);
    TEST_ASSERT(toks.data[5].kind == TOK_CHAR_LIT && toks.data[5].int_val == (uint64_t)'\n');
    zeus_token_list_free(&toks);

    /* Unterminated comment & string must emit diagnostics without crashing */
    const char *bad = "int a = \"unterminated\n; /* never closed";
    TEST_ASSERT(!zeus_lex("bad.c", bad, strlen(bad), &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count >= 2u);
    zeus_token_list_free(&toks);

    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_parser_depth_cap(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 65536u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    /* Hostile deeply nested expression (600 parens > ZEUS_MAX_PARSE_DEPTH) */
    const size_t depth = 600u;
    size_t len = 32u + depth * 2u;
    char *src = (char *)malloc(len);
    TEST_ASSERT(src != NULL);
    size_t p = (size_t)snprintf(src, len, "int f(void) { return ");
    for (size_t i = 0u; i < depth; i++) { src[p++] = '('; }
    src[p++] = '1';
    for (size_t i = 0u; i < depth; i++) { src[p++] = ')'; }
    src[p++] = ';';
    src[p++] = '}';
    src[p] = '\0';

    ZeusTokenList toks;
    TEST_ASSERT(zeus_lex("deep.c", src, p, &arena, &intern, &diags, &toks));
    ZeusProgram prog;
    TEST_ASSERT(!zeus_parse(&toks, zeus_target_get(ZEUS_TARGET_ARM64_DARWIN),
                           &arena, &intern, &diags, &prog));
    TEST_ASSERT(diags.error_count > 0u);

    zeus_token_list_free(&toks);
    free(src);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_ir_build_and_verify(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 16384u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    const char *src =
        "int fib(int n) {\n"
        "  if (n <= 1) return n;\n"
        "  return fib(n - 1) + fib(n - 2);\n"
        "}\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_lex("fib.c", src, strlen(src), &arena, &intern, &diags, &toks));

    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);
    ZeusProgram prog;
    TEST_ASSERT(zeus_parse(&toks, target, &arena, &intern, &diags, &prog));
    zeus_token_list_free(&toks);

    ZeusIrModule mod;
    TEST_ASSERT(zeus_ir_build(&prog, target, &arena, &intern, &diags, &mod));
    TEST_ASSERT(zeus_ir_verify(&mod, &diags));
    TEST_ASSERT(diags.error_count == 0u);

    /* Intentionally corrupt a branch target and verify IR verifier catches it */
    mod.funcs->blocks[0].last_inst = ZEUS_IR_NONE;
    mod.funcs->blocks[0].first_inst = ZEUS_IR_NONE;
    TEST_ASSERT(!zeus_ir_verify(&mod, &diags));
    TEST_ASSERT(diags.error_count > 0u);

    zeus_ir_module_free(&mod);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_ir_verify_strict_checks(void) {
    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);

    /* 1. prev_inst symmetry */
    {
        ZeusArena ar; ZeusInterner it; ZeusDiagList dl;
        zeus_arena_init(&ar, 8192u); zeus_interner_init(&it, &ar); zeus_diag_init(&dl, &ar);
        const char *src = "int f(int a) { int b = a + 1; return b + 2; }\n";
        ZeusTokenList toks; ZeusProgram prog; ZeusIrModule mod;
        TEST_ASSERT(zeus_lex("p.c", src, strlen(src), &ar, &it, &dl, &toks));
        TEST_ASSERT(zeus_parse(&toks, target, &ar, &it, &dl, &prog));
        zeus_token_list_free(&toks);
        TEST_ASSERT(zeus_ir_build(&prog, target, &ar, &it, &dl, &mod));
        TEST_ASSERT(zeus_ir_verify(&mod, &dl));
        uint32_t second = mod.funcs->insts[mod.funcs->blocks[0].first_inst].next_inst;
        TEST_ASSERT(second != ZEUS_IR_NONE);
        mod.funcs->insts[second].prev_inst = ZEUS_IR_NONE; /* corrupt prev_inst */
        TEST_ASSERT(!zeus_ir_verify(&mod, &dl));
        zeus_ir_module_free(&mod); zeus_diag_free(&dl); zeus_interner_free(&it); zeus_arena_free(&ar);
    }

    /* 2. Synthetic IR tests for duplicate PHI pred, bad convert width, int/fp split,
     *    NULL call metadata, non-void store, non-bb0 alloca, OOB IR_ARG */
    for (int tc = 0; tc < 7; tc++) {
        ZeusArena ar; ZeusInterner it; ZeusDiagList dl;
        zeus_arena_init(&ar, 8192u); zeus_interner_init(&it, &ar); zeus_diag_init(&dl, &ar);
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&it, "bad_fn");
        fn.is_defined = true;
        fn.ret_type = IR_I32;
        fn.param_count = 1u;
        ZeusIrType pty = IR_I32;
        ZeusAbiType pabi;
        memset(&pabi, 0, sizeof(pabi));
        fn.param_types = &pty;
        fn.param_abis = &pabi;
        uint32_t b0 = zeus_ir_new_block(&fn);
        uint32_t b1 = zeus_ir_new_block(&fn);
        ZeusIrInst *c1 = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I32);
        c1->imm_u64 = 1u;
        uint32_t c1_id = c1->id;
        zeus_ir_append_inst(&fn, b0, c1_id);
        ZeusIrInst *c64 = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I64);
        c64->imm_u64 = 2u;
        uint32_t c64_id = c64->id;
        zeus_ir_append_inst(&fn, b0, c64_id);
        ZeusIrInst *al = zeus_ir_alloc_inst(&fn, IR_ALLOCA, IR_PTR);
        al->imm_u64 = 4u; al->a = 4u;
        uint32_t al_id = al->id;
        zeus_ir_append_inst(&fn, b0, al_id);
        ZeusIrInst *j0 = zeus_ir_alloc_inst(&fn, IR_JMP, IR_VOID);
        j0->a = b1;
        zeus_ir_append_inst(&fn, b0, j0->id);

        if (tc == 0) {
            /* Duplicate PHI predecessor bb0 */
            ZeusIrInst *phi = zeus_ir_alloc_inst(&fn, IR_PHI, IR_I32);
            uint32_t ap = zeus_ir_alloc_arg_pool(&fn, 4u);
            fn.arg_pool[ap + 0u] = b0; fn.arg_pool[ap + 1u] = c1_id;
            fn.arg_pool[ap + 2u] = b0; fn.arg_pool[ap + 3u] = c1_id;
            phi->arg_start = ap; phi->arg_count = 4u;
            zeus_ir_append_inst(&fn, b1, phi->id);
        } else if (tc == 1) {
            /* Invalid SEXT narrowing i64 -> i32 */
            ZeusIrInst *bad = zeus_ir_alloc_inst(&fn, IR_SEXT, IR_I32);
            bad->a = c64_id;
            zeus_ir_append_inst(&fn, b1, bad->id);
        } else if (tc == 2) {
            /* Int/float confusion: IR_FADD on IR_I32 */
            ZeusIrInst *bad = zeus_ir_alloc_inst(&fn, IR_FADD, IR_I32);
            bad->a = c1_id; bad->b = c1_id;
            zeus_ir_append_inst(&fn, b1, bad->id);
        } else if (tc == 3) {
            /* IR_CALL with NULL call metadata */
            ZeusIrInst *bad = zeus_ir_alloc_inst(&fn, IR_CALL, IR_I32);
            bad->sym = zeus_intern(&it, "ext");
            bad->call_ret_ptr = ZEUS_IR_NONE;
            bad->call = NULL;
            zeus_ir_append_inst(&fn, b1, bad->id);
        } else if (tc == 4) {
            /* Non-void IR_STORE */
            ZeusIrInst *bad = zeus_ir_alloc_inst(&fn, IR_STORE, IR_I32);
            bad->a = al_id; bad->b = c1_id;
            zeus_ir_append_inst(&fn, b1, bad->id);
        } else if (tc == 5) {
            /* IR_ALLOCA outside bb0 */
            ZeusIrInst *bad = zeus_ir_alloc_inst(&fn, IR_ALLOCA, IR_PTR);
            bad->imm_u64 = 4u; bad->a = 4u;
            zeus_ir_append_inst(&fn, b1, bad->id);
        } else {
            /* Out-of-bounds IR_ARG index */
            ZeusIrInst *bad = zeus_ir_alloc_inst(&fn, IR_ARG, IR_I32);
            bad->imm_u64 = 5u;
            zeus_ir_append_inst(&fn, b1, bad->id);
        }
        ZeusIrInst *ret = zeus_ir_alloc_inst(&fn, IR_RET, IR_VOID);
        ret->a = c1_id;
        zeus_ir_append_inst(&fn, b1, ret->id);

        TEST_ASSERT(!zeus_ir_verify_func(&fn, &dl));
        TEST_ASSERT(dl.error_count > 0u);
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
        zeus_diag_free(&dl); zeus_interner_free(&it); zeus_arena_free(&ar);
    }
}

static void test_opt_bisection_and_notes(void) {
    const char *src =
        "struct Pt { int x; int y; };\n"
        "static int helper(int a) { return a * 3 + 1; }\n"
        "int vec_sum(int *dst, const int *src, int n) {\n"
        "    struct Pt p = { 1, 2 };\n"
        "    for (int i = 0; i < n; i++) { dst[i] = src[i] + helper(p.x); }\n"
        "    return p.y;\n"
        "}\n";

    /* 1. --opt-fuel=0, --opt-fuel=4, and --disable-pass=gvn,autovec all pass --verify-ir */
    const int64_t fuels[] = { 0, 4, -1 };
    for (size_t fi = 0u; fi < 3u; fi++) {
        ZeusContext *ctx = zeus_new();
        TEST_ASSERT(ctx != NULL);
        TEST_ASSERT(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
        zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
        zeus_set_opt_fuel(ctx, fuels[fi]);
        if (fi == 2u) {
            TEST_ASSERT(zeus_set_disable_passes(ctx, "gvn,autovec") == ZEUS_OK);
        }
        TEST_ASSERT(zeus_compile_string(ctx, "bisect.c", src, strlen(src)) == ZEUS_OK);
        TEST_ASSERT(zeus_error_count(ctx) == 0u);
        zeus_free(ctx);
    }

    /* 2. --opt-notes emits note diagnostics for sroa/inline/autovec */
    {
        ZeusContext *ctx = zeus_new();
        TEST_ASSERT(ctx != NULL);
        TEST_ASSERT(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
        zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
        zeus_set_opt_notes(ctx, true);
        TEST_ASSERT(zeus_get_opt_notes(ctx));
        TEST_ASSERT(zeus_compile_string(ctx, "notes.c", src, strlen(src)) == ZEUS_OK);
        TEST_ASSERT(zeus_error_count(ctx) == 0u);
        bool saw_sroa = false, saw_inline = false, saw_autovec = false;
        size_t nd = zeus_diag_count(ctx);
        for (size_t i = 0u; i < nd; i++) {
            const ZeusDiag *d = zeus_diag_get(ctx, i);
            if (d != NULL && d->severity == ZEUS_DIAG_NOTE && d->message != NULL) {
                if (strstr(d->message, "opt-note [sroa]") != NULL) { saw_sroa = true; }
                if (strstr(d->message, "opt-note [inline]") != NULL) { saw_inline = true; }
                if (strstr(d->message, "opt-note [autovec]") != NULL) { saw_autovec = true; }
            }
        }
        TEST_ASSERT(saw_sroa && saw_inline && saw_autovec);
        zeus_free(ctx);
    }
}

static void test_regalloc_verify_checks(void) {
    const char *src =
        "int ext_fn(int x);\n"
        "int ra_test(int a, int b) {\n"
        "    int x = a + 7;\n"
        "    int y = b * 3;\n"
        "    int z = ext_fn(x);\n"
        "    return z + x + y;\n"
        "}\n";

    ZeusArena ar;
    ZeusInterner it;
    ZeusDiagList dl;
    zeus_arena_init(&ar, 65536u);
    zeus_interner_init(&it, &ar);
    zeus_diag_init(&dl, &ar);

    const ZeusTarget *t = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);
    ZeusTokenList toks;
    TEST_ASSERT(zeus_lex("ra_test.c", src, strlen(src), &ar, &it, &dl, &toks));
    ZeusProgram prog;
    TEST_ASSERT(zeus_parse(&toks, t, &ar, &it, &dl, &prog));
    ZeusIrModule mod;
    TEST_ASSERT(zeus_ir_build(&prog, t, &ar, &it, &dl, &mod));
    TEST_ASSERT(zeus_opt_module(&mod, ZEUS_OPT_O2, true, &dl));

    const ZeusIrFunc *fn = NULL;
    for (const ZeusIrFunc *f = mod.funcs; f != NULL; f = f->next) {
        if (f->is_defined && strcmp(f->name.ptr, "ra_test") == 0) { fn = f; break; }
    }
    TEST_ASSERT(fn != NULL);

    ZeusRegAlloc ra;
    TEST_ASSERT(zeus_regalloc_arm64(fn, t, 0u, NULL, &ra));
    TEST_ASSERT(zeus_regalloc_verify(fn, t, 0u, &ra, &dl));
    TEST_ASSERT(dl.error_count == 0u);

    /* Find two distinct call-crossing GP values (x and y) in callee-saved regs */
    uint32_t v1 = ZEUS_IR_NONE, v2 = ZEUS_IR_NONE;
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (ra.reg[i] >= 19 && ra.reg[i] <= 28 && !ra.is_fp[i]) {
            if (v1 == ZEUS_IR_NONE) { v1 = i; }
            else if (v2 == ZEUS_IR_NONE && ra.reg[i] != ra.reg[v1]) { v2 = i; break; }
        }
    }
    TEST_ASSERT(v1 != ZEUS_IR_NONE && v2 != ZEUS_IR_NONE);
    int8_t orig_r1 = ra.reg[v1];
    int8_t orig_r2 = ra.reg[v2];
    uint32_t orig_mask = ra.callee_gp_mask;

    /* 1. Reserved register x18 must fail */
    ra.reg[v1] = 18;
    TEST_ASSERT(!zeus_regalloc_verify(fn, t, 0u, &ra, &dl));
    ra.reg[v1] = orig_r1;

    /* 2. Missing callee_gp_mask bit must fail */
    ra.callee_gp_mask &= ~(1u << (uint32_t)orig_r1);
    TEST_ASSERT(!zeus_regalloc_verify(fn, t, 0u, &ra, &dl));
    ra.callee_gp_mask = orig_mask;

    /* 3. Caller-saved reg x12 across call must fail */
    ra.reg[v1] = 12;
    TEST_ASSERT(!zeus_regalloc_verify(fn, t, 0u, &ra, &dl));
    ra.reg[v1] = orig_r1;

    /* 4. Live-range register interference (v1 and v2 share same GP reg) must fail */
    ra.reg[v1] = orig_r2;
    TEST_ASSERT(!zeus_regalloc_verify(fn, t, 0u, &ra, &dl));
    ra.reg[v1] = orig_r1;

    /* 5. Live-range spill-slot interference must fail */
    uint32_t orig_sc = ra.spill_slot_count;
    ra.reg[v1] = -1;
    ra.reg[v2] = -1;
    ra.spill_slot_count = orig_sc + 1u;
    ra.spill_slot[v1] = orig_sc;
    ra.spill_slot[v2] = orig_sc;
    TEST_ASSERT(!zeus_regalloc_verify(fn, t, 0u, &ra, &dl));

    /* Clean restore verifies OK again */
    ra.reg[v1] = orig_r1;
    ra.reg[v2] = orig_r2;
    ra.spill_slot[v1] = UINT32_MAX;
    ra.spill_slot[v2] = UINT32_MAX;
    ra.spill_slot_count = orig_sc;
    dl.error_count = 0u;
    TEST_ASSERT(zeus_regalloc_verify(fn, t, 0u, &ra, &dl));

    zeus_regalloc_free(&ra);
    zeus_ir_module_free(&mod);
    zeus_token_list_free(&toks);
    zeus_diag_free(&dl);
    zeus_interner_free(&it);
    zeus_arena_free(&ar);
}

int main(void) {
    RUN_TEST(test_lexer_basic_and_errors);
    RUN_TEST(test_parser_depth_cap);
    RUN_TEST(test_ir_build_and_verify);
    RUN_TEST(test_ir_verify_strict_checks);
    RUN_TEST(test_opt_bisection_and_notes);
    RUN_TEST(test_regalloc_verify_checks);

    printf("test_frontend_ir: %d/%d tests passed.\n", g_tests_run, g_tests_run);
    return 0;
}
