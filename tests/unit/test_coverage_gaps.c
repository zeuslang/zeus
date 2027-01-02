#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "ir/ir.h"
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void silent_diag(const ZeusDiag *d, void *ud) {
    (void)d;
    (void)ud;
}

static void assert_ok(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL [test_coverage_gaps]: %s\n", msg);
        exit(1);
    }
}

/* 1. Streaming IR -> machine-code -O0 path (no globals, no -g, no --verify-ir, no warns)
 * Exercises ARM64 arm64_o0 (JIT + AOT) and x86_64 -O0 (SysV + Win64, int + leaf FP SSE2). */
static void test_fast_o0_paths(void) {
    /* Scalar integer + loop helpers exercised across ARM64 -O0 and x86_64 -O0 */
    static const char *k_fast_int =
        "static int f_alu(int a, int b, unsigned u, long l, unsigned long ul) {\n"
        "    int x = (a + b) - ((a - b) * 3);\n"
        "    int d = (b != 0) ? ((x / (b | 1)) + (x % (b | 1))) : 0;\n"
        "    unsigned ur = (u / 3u) + (u % 5u) + (u >> 2) + (u << 1);\n"
        "    int bw = ((x & d) | (x ^ d)) ^ (~a);\n"
        "    long lv = (l + (long)(bw << (b & 3)) + (long)(bw >> (a & 3))) - (long)(ul >> 3);\n"
        "    return (int)lv + (int)ur + (-a) + (+b) + (!b);\n"
        "}\n"
        "static int f_cmp_logic(int a, int b, unsigned u) {\n"
        "    int c1 = (a < b) + (a <= b) + (a > b) + (a >= b) + (a == b) + (a != b);\n"
        "    int c2 = (u < 10u) + (u <= 10u) + (u > 10u) + (u >= 10u);\n"
        "    int sc = ((a > 0) && (b > 0)) || ((u == 0u) && !(a == 0));\n"
        "    int t = (c1 > c2) ? (c1 + sc) : (c2 - sc);\n"
        "    return (c1, c2 + t + sc);\n"
        "}\n"
        "static int f_assign_inc(int a, int b) {\n"
        "    int acc = a + b;\n"
        "    acc += 5; acc -= 2; acc *= 3; acc /= 2; acc %= 997;\n"
        "    acc &= 0x7fff; acc |= 5; acc ^= 3; acc <<= 1; acc >>= 1;\n"
        "    int p = ++acc;\n"
        "    int q = acc--;\n"
        "    int r = --acc;\n"
        "    int s = acc++;\n"
        "    return p + q + r + s + acc;\n"
        "}\n"
        "static int f_loops(int a, int b) {\n"
        "    int k = 0;\n"
        "    if (a > b) { k = a - b; } else { k = b - a; }\n"
        "    for (int i = 0; i < 6; i++) {\n"
        "        if (i == 2) continue;\n"
        "        if (i == 5) break;\n"
        "        k += i * 7;\n"
        "    }\n"
        "    int w = 4;\n"
        "    while (w > 0) { k ^= (w * 11); w--; }\n"
        "    int dw = 0;\n"
        "    do { k += dw * 3; dw++; } while (dw < 3);\n"
        "    return k;\n"
        "}\n"
        "int fast_entry(int a, int b) {\n"
        "    int r1 = f_alu(a, b, (unsigned)(a + 17), (long)a * 5L, (unsigned long)(b + 9));\n"
        "    int r2 = f_cmp_logic(a, b, (unsigned)(a + 17));\n"
        "    int r3 = f_assign_inc(a, b);\n"
        "    int r4 = f_loops(a, b);\n"
        "    return r1 + r2 + r3 + r4;\n"
        "}\n";

    static const char *k_fast_fp =
        "double fast_fp_leaf(double a, double b, float fa, float fb) {\n"
        "    double s = a + b;\n"
        "    double d = a - b;\n"
        "    double m = s * d;\n"
        "    double q = (b != 0.0) ? (m / b) : 0.0;\n"
        "    float fs = fa + fb;\n"
        "    float fm = (fa - fb) * fs;\n"
        "    float fq = (fb != 0.0f) ? (fm / fb) : 0.0f;\n"
        "    double neg = -q + (+a);\n"
        "    int cmp = (a < b) + (a <= b) + (a > b) + (a >= b) + (a == b) + (a != b)\n"
        "            + (fa < fb) + (fa <= fb) + (fa > fb) + (fa >= fb) + (!fa);\n"
        "    int iv = (int)neg + (int)fq;\n"
        "    double back = (double)iv + (double)fq + (double)(float)neg;\n"
        "    if (a > b) { back += 1.5; } else { back -= 0.5; }\n"
        "    for (int i = 0; i < 4; i++) { back += (double)i * 0.25; }\n"
        "    return back + (double)cmp;\n"
        "}\n";

    /* 1A. ARM64 fast path vs -O2 reference via in-process JIT on ARM64 host */
    {
        ZeusContext *c0 = zeus_new();
        ZeusContext *c2 = zeus_new();
        assert_ok(c0 != NULL && c2 != NULL, "alloc fast ctxs");
        assert_ok(zeus_set_opt_level(c0, ZEUS_OPT_O0) == ZEUS_OK, "set O0");
        assert_ok(zeus_set_opt_level(c2, ZEUS_OPT_O2) == ZEUS_OK, "set O2");
        assert_ok(zeus_compile_string(c0, "fast_int.c", k_fast_int, strlen(k_fast_int)) == ZEUS_OK, "compile fast O0");
        assert_ok(zeus_compile_string(c2, "fast_int.c", k_fast_int, strlen(k_fast_int)) == ZEUS_OK, "compile fast O2");
        assert_ok(zeus_jit_finalize(c0) == ZEUS_OK, "jit finalize fast O0");
        assert_ok(zeus_jit_finalize(c2) == ZEUS_OK, "jit finalize fast O2");

        typedef int (*FastFn)(int, int);
        void *p0 = zeus_jit_get_symbol(c0, "fast_entry");
        void *p2 = zeus_jit_get_symbol(c2, "fast_entry");
        assert_ok(p0 != NULL && p2 != NULL, "jit lookup fast_entry");
        FastFn f0 = NULL, f2 = NULL;
        uintptr_t u0 = (uintptr_t)p0, u2 = (uintptr_t)p2;
        memcpy(&f0, &u0, sizeof(f0));
        memcpy(&f2, &u2, sizeof(f2));
        for (int a = -5; a <= 7; a += 3) {
            for (int b = -4; b <= 6; b += 2) {
                int r0 = f0(a, b);
                int r2 = f2(a, b);
                assert_ok(r0 == r2, "arm64 O0 == O2 result");
            }
        }
        zeus_free(c0);
        zeus_free(c2);
    }

    /* 1B. Emit x86_64 -O0 (SysV Darwin, SysV Linux, Win64) for int + leaf FP */
    static const ZeusTargetKind x64_tgts[3] = {
        ZEUS_TARGET_X86_64_DARWIN,
        ZEUS_TARGET_X86_64_LINUX,
        ZEUS_TARGET_X86_64_WINDOWS
    };
    for (size_t i = 0u; i < 3u; i++) {
        ZeusContext *cx = zeus_new();
        assert_ok(cx != NULL, "alloc x64 fast ctx");
        assert_ok(zeus_set_target(cx, x64_tgts[i]) == ZEUS_OK, "set x64 target");
        assert_ok(zeus_set_opt_level(cx, ZEUS_OPT_O0) == ZEUS_OK, "set x64 O0");
        assert_ok(zeus_compile_string(cx, "fast_int.c", k_fast_int, strlen(k_fast_int)) == ZEUS_OK,
                  "compile x64 fast_int");
        assert_ok(zeus_emit_asm_file(cx, "/tmp/zeus_cov_x64_fast.s") == ZEUS_OK, "emit x64 asm");
        (void)remove("/tmp/zeus_cov_x64_fast.s");
        zeus_free(cx);

        ZeusContext *cf = zeus_new();
        assert_ok(cf != NULL, "alloc x64 fp ctx");
        assert_ok(zeus_set_target(cf, x64_tgts[i]) == ZEUS_OK, "set x64 fp target");
        assert_ok(zeus_set_opt_level(cf, ZEUS_OPT_O0) == ZEUS_OK, "set x64 fp O0");
        assert_ok(zeus_compile_string(cf, "fast_fp.c", k_fast_fp, strlen(k_fast_fp)) == ZEUS_OK,
                  "compile x64 fast_fp");
        zeus_free(cf);
    }
}

/* 2. IR Verifier negative checks: deliberately malformed ZeusIrFunc must be rejected cleanly */
static void test_ir_verifier_negatives(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    zeus_diag_set_cb(&diags, silent_diag, NULL);

    /* Case A: empty block (missing terminator) */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_empty");
        fn.is_defined = true;
        (void)zeus_ir_new_block(&fn);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject block missing terminator");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    /* Case B: terminator in middle of block */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_mid_term");
        fn.is_defined = true;
        uint32_t b0 = zeus_ir_new_block(&fn);
        ZeusIrInst *r1 = zeus_ir_alloc_inst(&fn, IR_RET, IR_VOID);
        r1->a = ZEUS_IR_NONE;
        zeus_ir_append_inst(&fn, b0, r1->id);
        ZeusIrInst *c1 = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I32);
        zeus_ir_append_inst(&fn, b0, c1->id);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject mid-block terminator");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    /* Case C: out-of-range operand vreg in ALU inst */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_vreg");
        fn.is_defined = true;
        uint32_t b0 = zeus_ir_new_block(&fn);
        ZeusIrInst *add = zeus_ir_alloc_inst(&fn, IR_ADD, IR_I32);
        add->a = 9999u;
        add->b = 9999u;
        zeus_ir_append_inst(&fn, b0, add->id);
        ZeusIrInst *ret = zeus_ir_alloc_inst(&fn, IR_RET, IR_VOID);
        ret->a = ZEUS_IR_NONE;
        zeus_ir_append_inst(&fn, b0, ret->id);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject out-of-range vreg");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    /* Case D: mismatched ALU operand types (i32 + i64) */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_type_mismatch");
        fn.is_defined = true;
        uint32_t b0 = zeus_ir_new_block(&fn);
        ZeusIrInst *c32 = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I32);
        zeus_ir_append_inst(&fn, b0, c32->id);
        ZeusIrInst *c64 = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I64);
        zeus_ir_append_inst(&fn, b0, c64->id);
        ZeusIrInst *add = zeus_ir_alloc_inst(&fn, IR_ADD, IR_I32);
        add->a = c32->id;
        add->b = c64->id;
        zeus_ir_append_inst(&fn, b0, add->id);
        ZeusIrInst *ret = zeus_ir_alloc_inst(&fn, IR_RET, IR_VOID);
        ret->a = ZEUS_IR_NONE;
        zeus_ir_append_inst(&fn, b0, ret->id);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject mismatched ALU operand types");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    /* Case E: invalid branch target block */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_br_tgt");
        fn.is_defined = true;
        uint32_t b0 = zeus_ir_new_block(&fn);
        ZeusIrInst *jmp = zeus_ir_alloc_inst(&fn, IR_JMP, IR_VOID);
        jmp->a = 42u;
        zeus_ir_append_inst(&fn, b0, jmp->id);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject out-of-range jump target");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    /* Case F: IR_PHI after non-PHI instruction */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_phi_pos");
        fn.is_defined = true;
        uint32_t b0 = zeus_ir_new_block(&fn);
        ZeusIrInst *c = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I32);
        zeus_ir_append_inst(&fn, b0, c->id);
        ZeusIrInst *phi = zeus_ir_alloc_inst(&fn, IR_PHI, IR_I32);
        zeus_ir_append_inst(&fn, b0, phi->id);
        ZeusIrInst *ret = zeus_ir_alloc_inst(&fn, IR_RET, IR_VOID);
        ret->a = ZEUS_IR_NONE;
        zeus_ir_append_inst(&fn, b0, ret->id);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject PHI after non-PHI");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    /* Case G: IR_LOAD from non-pointer */
    {
        ZeusIrFunc fn;
        memset(&fn, 0, sizeof(fn));
        fn.name = zeus_intern(&intern, "bad_load_nonptr");
        fn.is_defined = true;
        uint32_t b0 = zeus_ir_new_block(&fn);
        ZeusIrInst *c = zeus_ir_alloc_inst(&fn, IR_CONST_I, IR_I32);
        zeus_ir_append_inst(&fn, b0, c->id);
        ZeusIrInst *ld = zeus_ir_alloc_inst(&fn, IR_LOAD, IR_I32);
        ld->a = c->id;
        zeus_ir_append_inst(&fn, b0, ld->id);
        ZeusIrInst *ret = zeus_ir_alloc_inst(&fn, IR_RET, IR_VOID);
        ret->a = ZEUS_IR_NONE;
        zeus_ir_append_inst(&fn, b0, ret->id);
        assert_ok(!zeus_ir_verify_func(&fn, &diags), "reject LOAD from non-pointer");
        free(fn.blocks); free(fn.insts); free(fn.arg_pool);
    }

    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

/* 3. Bug #1 regression (pe_link.c): COFF external symbol with empty name referenced by reloc */
static void test_pe_link_empty_ext_sym_regression(void) {
    /* Minimal synthetic ARM64 COFF object: 1 .text section (4 bytes), 1 reloc to sym 0,
     * sym 0 has storage class EXTERNAL (2) and empty name (all zeros + strx out of range). */
    uint8_t obj[20 + 40 + 4 + 10 + 18 + 4];
    memset(obj, 0, sizeof(obj));
    /* COFF header */
    zeus_write_le16(obj + 0, 0xaa64u); /* IMAGE_FILE_MACHINE_ARM64 */
    zeus_write_le16(obj + 2, 1u);      /* NumberOfSections */
    zeus_write_le32(obj + 8, 20u + 40u + 4u + 10u); /* PointerToSymbolTable */
    zeus_write_le32(obj + 12, 1u);     /* NumberOfSymbols */
    /* Section header (.text) */
    memcpy(obj + 20, ".text", 5u);
    zeus_write_le32(obj + 20 + 16, 4u);            /* SizeOfRawData */
    zeus_write_le32(obj + 20 + 20, 20u + 40u);     /* PointerToRawData */
    zeus_write_le32(obj + 20 + 24, 20u + 40u + 4u);/* PointerToRelocations */
    zeus_write_le16(obj + 20 + 32, 1u);            /* NumberOfRelocations */
    zeus_write_le32(obj + 20 + 36, 0x60000020u);   /* CODE|EXECUTE|READ */
    /* Relocation entry (sym_idx = 0, type = ARM64_BRANCH26 = 3) */
    zeus_write_le32(obj + 64 + 0, 0u);
    zeus_write_le32(obj + 64 + 4, 0u);
    zeus_write_le16(obj + 64 + 8, 3u);
    /* Symbol 0: z=0, strx=999 (out of strtab), section=0 (UNDEF), sclass=2 (EXTERNAL) */
    size_t sym_off = 20u + 40u + 4u + 10u;
    zeus_write_le32(obj + sym_off + 0, 0u);
    zeus_write_le32(obj + sym_off + 4, 999u);
    obj[sym_off + 16] = 2u;
    /* String table size = 4 */
    zeus_write_le32(obj + sym_off + 18, 4u);

    const char *p_obj = "/tmp/zeus_cov_bad_coff.obj";
    const char *p_exe = "/tmp/zeus_cov_bad_coff.exe";
    FILE *fp = fopen(p_obj, "wb");
    assert_ok(fp != NULL, "open bad coff");
    assert_ok(fwrite(obj, 1u, sizeof(obj), fp) == sizeof(obj), "write bad coff");
    fclose(fp);

    ZeusContext *ctx = zeus_new();
    assert_ok(ctx != NULL, "alloc pe ctx");
    zeus_set_diag_cb(ctx, silent_diag, NULL);
    assert_ok(zeus_set_target(ctx, ZEUS_TARGET_ARM64_WINDOWS) == ZEUS_OK, "set win target");
    const char *ins[1] = { p_obj };
    ZeusStatus st = zeus_link_output(ctx, p_exe, ins, 1u, NULL, 0u, ZEUS_LINK_NONE);
    assert_ok(st != ZEUS_OK, "corrupt empty-name COFF symbol must fail cleanly");
    zeus_free(ctx);
    (void)remove(p_obj);
    (void)remove(p_exe);
}

/* 4. Bug #5 regression: unreferenced extern must NOT emit N_UNDF or pull archive members */
static void test_no_unreferenced_extern_archive_pull(void) {
    const char *main_src =
        "extern void never_called_extern_symbol(void);\n"
        "extern int never_used_extern_global;\n"
        "int main(void) { return 0; }\n";
    const char *bad_member_src =
        "extern void nonexistent_objc_hook(void) __asm__(\"_objc_msgSend$missing\");\n"
        "void never_called_extern_symbol(void) { nonexistent_objc_hook(); }\n";

    ZeusContext *cm = zeus_new();
    ZeusContext *cb = zeus_new();
    ZeusContext *cl = zeus_new();
    assert_ok(cm != NULL && cb != NULL && cl != NULL, "alloc archive reg ctxs");
    assert_ok(zeus_set_target(cm, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "tgt cm");
    assert_ok(zeus_set_target(cb, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "tgt cb");
    assert_ok(zeus_set_target(cl, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "tgt cl");
    assert_ok(zeus_set_opt_level(cm, ZEUS_OPT_O2) == ZEUS_OK, "O2 cm");
    assert_ok(zeus_set_opt_level(cb, ZEUS_OPT_O2) == ZEUS_OK, "O2 cb");

    const char *p_main = "/tmp/zeus_cov_nr_main.o";
    const char *p_bad = "/tmp/zeus_cov_nr_bad.o";
    const char *p_ar = "/tmp/zeus_cov_nr.a";
    const char *p_exe = "/tmp/zeus_cov_nr_app";
    assert_ok(zeus_compile_string(cm, "main.c", main_src, strlen(main_src)) == ZEUS_OK, "compile main");
    assert_ok(zeus_compile_string(cb, "bad.c", bad_member_src, strlen(bad_member_src)) == ZEUS_OK, "compile bad");
    assert_ok(zeus_emit_object_file(cm, p_main) == ZEUS_OK, "emit main.o");
    assert_ok(zeus_emit_object_file(cb, p_bad) == ZEUS_OK, "emit bad.o");

    /* Verify main.o does NOT contain "never_called_extern_symbol" */
    FILE *fp = fopen(p_main, "rb");
    assert_ok(fp != NULL, "open main.o");
    (void)fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    assert_ok(buf != NULL && fread(buf, 1u, (size_t)sz, fp) == (size_t)sz, "read main.o");
    fclose(fp);
    const char *needle = "never_called_extern_symbol";
    size_t nlen = strlen(needle);
    for (size_t i = 0u; i + nlen <= (size_t)sz; i++) {
        assert_ok(memcmp(buf + i, needle, nlen) != 0, "unreferenced extern must not appear in .o");
    }
    free(buf);

    /* Archive bad.o and link main.o + lib.a: bad.o MUST NOT be pulled (otherwise _objc_msgSend$ fails link!) */
    const char *mems[1] = { p_bad };
    assert_ok(zeus_create_archive(cl, p_ar, mems, 1u) == ZEUS_OK, "create archive");
    const char *ins[2] = { p_main, p_ar };
    assert_ok(zeus_link_executable(cl, p_exe, ins, 2u, NULL, 0u) == ZEUS_OK,
              "archive member with unreferenced extern must not be pulled");

    (void)remove(p_main);
    (void)remove(p_bad);
    (void)remove(p_ar);
    (void)remove(p_exe);
    zeus_free(cm);
    zeus_free(cb);
    zeus_free(cl);
}

/* 5. Warning regressions (Bugs #2/#3/#4) + const_eval + API/JIT error & asm-emit coverage */
static void test_warnings_const_eval_and_api(void) {
    /* 5A. -Wconversion bitfields & promoted narrow unsigned shifts (must pass with -Werror) */
    const char *conv_ok =
        "#include <stdint.h>\n"
        "struct Bits { uint32_t tag : 4; int32_t s5 : 5; };\n"
        "uint8_t ok_conv(struct Bits b, uint8_t u8, uint32_t u32, int cond) {\n"
        "    uint8_t a = b.tag;\n"
        "    int8_t s = b.s5;\n"
        "    uint8_t hi = u8 >> 4;\n"
        "    uint8_t m = u32 & 0xffu;\n"
        "    uint8_t r = (uint8_t)(u32 % 100u);\n"
        "    uint8_t t = cond ? a : hi;\n"
        "    uint8_t o = (a | hi) ^ m;\n"
        "    uint8_t sh = u32 >> 24;\n"
        "    return (uint8_t)(t + o + sh + r + (uint8_t)s);\n"
        "}\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc conv_ok ctx");
        (void)zeus_add_system_include_path(ctx, ZEUS_BUILTIN_INCLUDE_DIR);
        zeus_set_warn_flags(ctx, ZEUS_WARN_ALL | ZEUS_WARN_EXTRA | ZEUS_WARN_CONVERSION | ZEUS_WARN_ERROR);
        assert_ok(zeus_compile_string(ctx, "conv_ok.c", conv_ok, strlen(conv_ok)) == ZEUS_OK,
                  "valid bitfield & narrow-shift conversions must pass -Wconversion -Werror");
        assert_ok(zeus_emit_asm_file(ctx, "/tmp/zeus_cov_arm64.s") == ZEUS_OK, "emit arm64 asm file");
        (void)remove("/tmp/zeus_cov_arm64.s");
        zeus_free(ctx);
    }

    /* 5B. -Wconversion must STILL reject truly narrowing bitfields/expressions */
    const char *conv_bad =
        "#include <stdint.h>\n"
        "struct Wide { uint32_t w : 12; };\n"
        "uint8_t bad_conv(struct Wide x) { uint8_t a = x.w; return a; }\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc conv_bad ctx");
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        (void)zeus_add_system_include_path(ctx, ZEUS_BUILTIN_INCLUDE_DIR);
        zeus_set_warn_flags(ctx, ZEUS_WARN_CONVERSION | ZEUS_WARN_ERROR);
        assert_ok(zeus_compile_string(ctx, "conv_bad.c", conv_bad, strlen(conv_bad)) != ZEUS_OK,
                  "12-bit bitfield to uint8_t must trigger -Wconversion -Werror");
        zeus_free(ctx);
    }

    /* 5C. Safe C -Wunused-parameter regression (Bug #2: param used in __counted_by + _Pre) */
    const char *sc_unused_ok =
        "__bounds_proven int pick(const int *__counted_by(n) a, int n, int idx)\n"
        "    _Pre(0 <= idx && idx < n) { return a[idx]; }\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc sc_unused ctx");
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_PROVEN);
        zeus_set_warn_flags(ctx, ZEUS_WARN_ALL | ZEUS_WARN_EXTRA | ZEUS_WARN_CONVERSION | ZEUS_WARN_ERROR);
        assert_ok(zeus_compile_string(ctx, "sc_unused.c", sc_unused_ok, strlen(sc_unused_ok)) == ZEUS_OK,
                  "Safe C param referenced by __counted_by/_Pre must not trigger -Wunused-parameter");
        zeus_free(ctx);
    }

    /* 5D. const_eval edge cases + C11 keywords (_Noreturn, restrict, auto, register, _Alignof) */
    const char *ce_src =
        "_Static_assert(((1 ? 10 : 20) + (0 ? 30 : 40)) == 50, \"ternary\");\n"
        "_Static_assert((1 && 2) == 1 && (0 || 3) == 1 && (!0) == 1, \"logical\");\n"
        "_Static_assert(((100 / 7) == 14) && ((100 % 7) == 2), \"divmod\");\n"
        "_Static_assert(((~0u) >> 24) == 0xffu, \"ushr\");\n"
        "_Static_assert((1u << 5) == 32u && (0xf0 & 0x3c) == 0x30 && (0xa | 0x5) == 0xf && (0xf ^ 0x6) == 0x9, \"bit\");\n"
        "_Static_assert(_Alignof(double) >= 4 && sizeof('a') == sizeof(int), \"align\");\n"
        "_Noreturn static void die_fn(void) { for (;;) {} }\n"
        "int use_kw(int *restrict p) {\n"
        "    auto int a = 3;\n"
        "    register int r = 4;\n"
        "    if (a + r == 999) { die_fn(); }\n"
        "    return *p + a + r;\n"
        "}\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc ce ctx");
        assert_ok(zeus_compile_string(ctx, "ce.c", ce_src, strlen(ce_src)) == ZEUS_OK, "const_eval + keywords");
        zeus_free(ctx);
    }

    /* 5E. JIT unresolved symbol error recovery + multi-string staging + ctors/dtors */
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc jit err ctx");
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        const char *u = "extern int totally_missing_jit_sym_xyz(void); int f(void) { return totally_missing_jit_sym_xyz(); }\n";
        assert_ok(zeus_compile_string(ctx, "u.c", u, strlen(u)) == ZEUS_OK, "compile unresolved for jit");
        assert_ok(zeus_jit_finalize(ctx) == ZEUS_ERR_JIT, "unresolved JIT symbol returns ZEUS_ERR_JIT cleanly");
        zeus_free(ctx);
    }
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc staged ctx");
        const char *s1 = "extern int g_val; static void __attribute__((constructor)) init_g(void) { g_val += 10; } int get_g(void) { return g_val; }\n";
        const char *s2 = "int g_val = 32;\n";
        assert_ok(zeus_add_string(ctx, "s1.c", s1, strlen(s1)) == ZEUS_OK, "add s1");
        assert_ok(zeus_add_string(ctx, "s2.c", s2, strlen(s2)) == ZEUS_OK, "add s2");
        assert_ok(zeus_compile_staged(ctx) == ZEUS_OK, "compile staged");
        assert_ok(zeus_jit_finalize(ctx) == ZEUS_OK, "jit finalize staged");
        assert_ok(zeus_jit_run_constructors(ctx) == ZEUS_OK, "jit run ctors");
        void *fp = zeus_jit_get_symbol(ctx, "get_g");
        assert_ok(fp != NULL, "lookup get_g");
        typedef int (*GetFn)(void);
        GetFn gfn = NULL;
        uintptr_t addr = (uintptr_t)fp;
        memcpy(&gfn, &addr, sizeof(gfn));
        assert_ok(gfn() == 42, "jit ctor initialized g_val to 42");
        assert_ok(zeus_jit_run_destructors(ctx) == ZEUS_OK, "jit run dtors");
        zeus_free(ctx);
    }

    /* 5F. Core edge cases: arena align=0/size=0, interner rehash (>1024 entries), invalid target name */
    {
        ZeusArena a;
        zeus_arena_init(&a, 256u);
        assert_ok(zeus_arena_alloc_aligned(&a, 0u, 0u) != NULL, "arena alloc 0,0");
        ZeusInterner in;
        zeus_interner_init(&in, &a);
        char kbuf[32];
        for (int i = 0; i < 1200; i++) {
            (void)snprintf(kbuf, sizeof(kbuf), "ident_stress_%d", i);
            ZeusStr s = zeus_intern(&in, kbuf);
            assert_ok(s.ptr != NULL && s.len > 0u, "intern stress");
        }
        zeus_interner_free(&in);
        zeus_arena_reset(&a);
        zeus_arena_free(&a);

        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc invalid tgt ctx");
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        assert_ok(zeus_set_target_name(ctx, "mips64-be-unknown") != ZEUS_OK, "reject unknown target");
        zeus_set_color_mode(ctx, ZEUS_COLOR_ALWAYS);
        zeus_set_color_mode(ctx, ZEUS_COLOR_NEVER);
        zeus_set_color_mode(ctx, ZEUS_COLOR_AUTO);
        zeus_free(ctx);
    }
}

/* 6. Safe C blind-spot coverage: printf/scanf format checks, locks, tags, dump-cfg, panic=msg, report-unsafe */
static void test_safec_coverage_gaps(void) {
    /* 6A. printf / scanf format validation under Safe C */
    const char *bad_fmt =
        "int printf(const char *, ...);\n"
        "int f(void) { return printf(\"%d %s\", \"wrong\", 42); }\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc sc fmt ctx");
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx, true);
        assert_ok(zeus_compile_string(ctx, "bad_fmt.c", bad_fmt, strlen(bad_fmt)) != ZEUS_OK,
                  "Safe C rejects mismatched printf format");
        zeus_free(ctx);
    }

    /* 6B. Safe C capability lock double-acquire & missing release */
    const char *bad_lock =
        "struct _Capability(\"mutex\") Mu { int x; };\n"
        "struct Mu g_mu;\n"
        "int g_val _Guarded_by(g_mu) = 0;\n"
        "void lock(struct Mu *m) _Acquires_lock(m);\n"
        "void unlock(struct Mu *m) _Releases_lock(m);\n"
        "int f(void) { lock(&g_mu); lock(&g_mu); return g_val; }\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc sc lock ctx");
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx, true);
        assert_ok(zeus_compile_string(ctx, "bad_lock.c", bad_lock, strlen(bad_lock)) != ZEUS_OK,
                  "Safe C rejects double lock / leaked lock");
        zeus_free(ctx);
    }

    /* 6C. Safe C panic=msg + report-unsafe + no-ownership + dump-safec-cfg */
    const char *sc_opts =
        "__unsafe int raw_cast(int *p) { return (int)(long)p; }\n"
        "int safe_idx(const int *__counted_by(n) a, int n, int i) { return a[i]; }\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc sc opts ctx");
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        zeus_set_safe_c(ctx,
                       ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_PANIC_MSG | ZEUS_SAFEC_REPORT_UNSAFE | ZEUS_SAFEC_NO_OWNERSHIP,
                       ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
        assert_ok(zeus_compile_string(ctx, "sc_opts.c", sc_opts, strlen(sc_opts)) == ZEUS_OK,
                  "Safe C panic=msg + report-unsafe + no-ownership compiles cleanly");
        zeus_free(ctx);
    }
}

/* 7. Const-eval builtins/floats, x86_64 -O0 FP/int paths, x86_64 switch-dup + AVX2/FMA/SSE2 SIMD */
static void test_x64_and_const_eval_coverage(void) {
    /* 7A. Constant evaluation of float exprs, bit-manipulation builtins, and nested offsetof */
    const char *ce_src =
        "struct Inner { char pad; int x; };\n"
        "struct Outer { char a; struct Inner in; };\n"
        "_Static_assert(__builtin_popcount(0x55u) == 4, \"popcount\");\n"
        "_Static_assert(__builtin_popcountll(0xf0f0f0f0f0f0f0f0ULL) == 32, \"popcountll\");\n"
        "_Static_assert(__builtin_clz(1u) == 31, \"clz\");\n"
        "_Static_assert(__builtin_clzll(1ULL) == 63, \"clzll\");\n"
        "_Static_assert(__builtin_ctz(8u) == 3, \"ctz\");\n"
        "_Static_assert(__builtin_ctzll(16ULL) == 4, \"ctzll\");\n"
        "_Static_assert(__builtin_bswap16(0x1234u) == 0x3412u, \"bswap16\");\n"
        "_Static_assert(__builtin_bswap32(0x12345678u) == 0x78563412u, \"bswap32\");\n"
        "_Static_assert(__builtin_bswap64(0x0102030405060708ULL) == 0x0807060504030201ULL, \"bswap64\");\n"
        "_Static_assert((int)(+3.5 + 2.5 - 1.0) == 5, \"f64 add/sub\");\n"
        "_Static_assert((int)(float)(1.25 * 4.0 / 2.0) == 2, \"f32 mul/div\");\n"
        "_Static_assert((int)(-(-4.0)) == 4, \"f64 neg\");\n"
        "_Static_assert((_Bool)(0.0) == 0 && (_Bool)(-2.5) == 1, \"f64 bool\");\n"
        "_Static_assert((unsigned long)&(((struct Outer *)0)->in.x) == 8ul, \"nested offsetof\");\n"
        "int main(void) { return 0; }\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc ce ctx");
        assert_ok(zeus_set_target(ctx, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "ce tgt");
        assert_ok(zeus_compile_string(ctx, "ce.c", ce_src, strlen(ce_src)) == ZEUS_OK, "compile ce");
        zeus_free(ctx);
    }

    /* 7B. x86_64 -O0 codegen (FP comparisons/branches, 64-bit/unsigned, loops, calls) */
    const char *x64_fast_src =
        "int leaf_helper(int a, int b) { return (a > b) ? (a - b) : (b - a); }\n"
        "int fp_branch_test(double a, double b, float c, float d, long long x, unsigned long long y) {\n"
        "    int r = 0;\n"
        "    if (a > b) { r += 1; }\n"
        "    if (a >= b) { r += 2; }\n"
        "    if (a < b) { r += 4; }\n"
        "    if (a <= b) { r += 8; }\n"
        "    if (a + 1.0 > b) { r += 16; }\n"
        "    if (a > b + 0.5) { r += 32; }\n"
        "    if (a + 1.0 > b + 0.5) { r += 64; }\n"
        "    if (c < d) { r += 128; }\n"
        "    if (a) { r += 256; }\n"
        "    if (!c) { r += 512; }\n"
        "    if (x + 1 > 5) { r += 1; }\n"
        "    if (x + 1 > y) { r += 2; }\n"
        "    if (x + 1 > y + 2) { r += 4; }\n"
        "    for (int i = 0; i < 4; i++) {\n"
        "        if (i == 2) { continue; }\n"
        "        r += leaf_helper(i, r);\n"
        "        if (r > 10000) { break; }\n"
        "    }\n"
        "    return r;\n"
        "}\n";
    {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc x64 fast ctx");
        assert_ok(zeus_set_target(ctx, ZEUS_TARGET_X86_64_DARWIN) == ZEUS_OK, "x64 fast tgt");
        assert_ok(zeus_set_opt_level(ctx, ZEUS_OPT_O0) == ZEUS_OK, "x64 fast O0");
        assert_ok(zeus_compile_string(ctx, "x64_fast.c", x64_fast_src, strlen(x64_fast_src)) == ZEUS_OK,
                  "compile x64_fast");
        zeus_free(ctx);
    }

    /* 7C. x86_64_codegen switch-duplication + AVX2/FMA3 + SSE2 pmuludq fallback + widening SIMD */
    const char *x64_opt_src =
        "int vm_loop(const unsigned char *ops, int n) {\n"
        "    int acc = 0;\n"
        "    int pc = 0;\n"
        "    while (pc < n) {\n"
        "        switch (ops[pc++]) {\n"
        "            case 0: acc += 1; break;  case 1: acc += 2; break;\n"
        "            case 2: acc += 3; break;  case 3: acc += 4; break;\n"
        "            case 4: acc += 5; break;  case 5: acc += 6; break;\n"
        "            case 6: acc += 7; break;  case 7: acc += 8; break;\n"
        "            case 8: acc += 9; break;  case 9: acc += 10; break;\n"
        "            case 10: acc -= 1; break; case 11: acc -= 2; break;\n"
        "            case 12: acc ^= 3; break; case 13: acc ^= 5; break;\n"
        "            case 14: acc |= 7; break; case 15: acc &= 255; break;\n"
        "            case 16: acc += 17; break; case 17: acc += 18; break;\n"
        "            default: acc += 99; break;\n"
        "        }\n"
        "    }\n"
        "    return acc;\n"
        "}\n"
        "void vec_ops(int *c, const int *a, const int *b, float *fc, const float *fa, const float *fb,\n"
        "             double *dc, const double *da, const double *db, int n) {\n"
        "    for (int i = 0; i < n; i++) { c[i] = a[i] * b[i] + 3; }\n"
        "    for (int i = 0; i < n; i++) { fc[i] = fa[i] * fb[i] + fc[i]; }\n"
        "    for (int i = 0; i < n; i++) { dc[i] = da[i] * db[i] + dc[i]; }\n"
        "}\n"
        "long long widen_dot(const int *a, const int *b, int n) {\n"
        "    long long s = 0;\n"
        "    for (int i = 0; i < n; i++) { s += (long long)a[i] * (long long)b[i]; }\n"
        "    return s;\n"
        "}\n";
    uint32_t feats[3] = {
        0u,
        ZEUS_FEAT_AVX2 | ZEUS_FEAT_FMA,
        ZEUS_FEAT_NO_SSE41
    };
    for (int fi = 0; fi < 3; fi++) {
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc x64 opt ctx");
        assert_ok(zeus_set_target(ctx, ZEUS_TARGET_X86_64_DARWIN) == ZEUS_OK, "x64 opt tgt");
        assert_ok(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "x64 opt O2");
        zeus_set_target_features(ctx, feats[fi]);
        assert_ok(zeus_get_target_features(ctx) == feats[fi], "get_target_features");
        assert_ok(zeus_compile_string(ctx, "x64_opt.c", x64_opt_src, strlen(x64_opt_src)) == ZEUS_OK,
                  "compile x64_opt");
        zeus_free(ctx);
    }

    /* 7D. In-memory ELF linking (arm64-linux & x86_64-linux, PIE + .so) with TLS, ctors, dtors, GOT */
    const char *elf_mem_src =
        "extern int puts(const char *);\n"
        "_Thread_local int tl_x = 11;\n"
        "_Thread_local int tl_y;\n"
        "int g_arr[4] = { 1, 2, 3, 4 };\n"
        "int *g_ptr = &g_arr[1];\n"
        "static int g_c = 0;\n"
        "__attribute__((constructor(200))) static void c2(void) { g_c += 2; }\n"
        "__attribute__((constructor(101))) static void c1(void) { g_c += 1; }\n"
        "__attribute__((destructor(200))) static void d2(void) { g_c -= 2; }\n"
        "__attribute__((destructor(101))) static void d1(void) { g_c -= 1; }\n"
        "int main(void) { puts(\"hi\"); return tl_x + tl_y + *g_ptr + g_c; }\n";
    ZeusTargetKind elf_tgts[2] = { ZEUS_TARGET_ARM64_LINUX, ZEUS_TARGET_X86_64_LINUX };
    for (int ti = 0; ti < 2; ti++) {
        for (int sh = 0; sh < 2; sh++) {
            char outp[128];
            (void)snprintf(outp, sizeof(outp), "/tmp/zeus_cov_elf_%d_%d", ti, sh);
            ZeusContext *ctx = zeus_new();
            assert_ok(ctx != NULL, "alloc elf mem ctx");
            assert_ok(zeus_set_target(ctx, elf_tgts[ti]) == ZEUS_OK, "elf mem tgt");
            assert_ok(zeus_set_opt_level(ctx, ZEUS_OPT_O1) == ZEUS_OK, "elf mem O1");
            assert_ok(zeus_compile_string(ctx, "elf_mem.c", elf_mem_src, strlen(elf_mem_src)) == ZEUS_OK,
                      "compile elf mem");
            assert_ok(zeus_link_output(ctx, outp, NULL, 0u, NULL, 0u,
                                      sh ? ZEUS_LINK_SHARED : ZEUS_LINK_NONE) == ZEUS_OK,
                      "in-memory elf link");
            (void)remove(outp);
            zeus_free(ctx);
        }
    }

    /* 7E. Mach-O linker with symtab-less archive (exercises macho_buf_defines_sym & enqueue_single_obj) */
    {
        const char *m_src = "extern int ar_helper(int); int main(void) { return ar_helper(5); }\n";
        const char *h_src = "int ar_helper(int x) { return x * 2; }\n";
        const char *p_m = "/tmp/zeus_cov_nosym_m.o";
        const char *p_h = "/tmp/zeus_cov_nosym_h.o";
        const char *p_a = "/tmp/zeus_cov_nosym.a";
        const char *p_e = "/tmp/zeus_cov_nosym_bin";
        ZeusContext *cm = zeus_new();
        ZeusContext *ch = zeus_new();
        ZeusContext *cl = zeus_new();
        assert_ok(cm != NULL && ch != NULL && cl != NULL, "nosym ctxs");
        assert_ok(zeus_set_target(cm, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "nosym tgt m");
        assert_ok(zeus_set_target(ch, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "nosym tgt h");
        assert_ok(zeus_set_target(cl, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "nosym tgt l");
        assert_ok(zeus_compile_string(cm, "m.c", m_src, strlen(m_src)) == ZEUS_OK, "comp m");
        assert_ok(zeus_compile_string(ch, "h.c", h_src, strlen(h_src)) == ZEUS_OK, "comp h");
        assert_ok(zeus_emit_object_file(cm, p_m) == ZEUS_OK, "emit m");
        assert_ok(zeus_emit_object_file(ch, p_h) == ZEUS_OK, "emit h");
        /* Write a minimal BSD ar without __.SYMDEF */
        FILE *fh = fopen(p_h, "rb");
        assert_ok(fh != NULL, "open h.o");
        (void)fseek(fh, 0, SEEK_END);
        long hsz = ftell(fh);
        rewind(fh);
        uint8_t *hbuf = (uint8_t *)malloc((size_t)hsz);
        assert_ok(hbuf != NULL && fread(hbuf, 1u, (size_t)hsz, fh) == (size_t)hsz, "read h.o");
        fclose(fh);
        FILE *fa = fopen(p_a, "wb");
        assert_ok(fa != NULL, "open nosym.a");
        (void)fwrite("!<arch>\n", 1u, 8u, fa);
        char hdr[61];
        (void)snprintf(hdr, sizeof(hdr), "%-16s%-12d%-6d%-6d%-8o%-10ld`\n",
                       "h.o", 0, 0, 0, 0100644, hsz);
        (void)fwrite(hdr, 1u, 60u, fa);
        (void)fwrite(hbuf, 1u, (size_t)hsz, fa);
        if ((hsz & 1L) != 0L) { (void)fputc('\n', fa); }
        fclose(fa);
        free(hbuf);

        const char *ins[2] = { p_m, p_a };
        assert_ok(zeus_link_executable(cl, p_e, ins, 2u, NULL, 0u) == ZEUS_OK,
                  "link with symtab-less Mach-O archive");
        (void)remove(p_m); (void)remove(p_h); (void)remove(p_a); (void)remove(p_e);
        zeus_free(cm); zeus_free(ch); zeus_free(cl);
    }

    /* 7F. x86_64 switch with 64-bit high base + small switch + indirect goto */
    {
        const char *sw64_src =
            "int sw64(long long v) {\n"
            "    switch (v) {\n"
            "        case 0x100000000LL: return 1;\n"
            "        case 0x100000001LL: return 2;\n"
            "        case 0x100000002LL: return 3;\n"
            "        case 0x100000003LL: return 4;\n"
            "        case 0x100000004LL: return 5;\n"
            "        default: return 0;\n"
            "    }\n"
            "}\n"
            "int sw_small(int v) {\n"
            "    int r = 0;\n"
            "    switch (v) { case 10: r = 1; break; case 11: r = 2; break; default: r = 3; break; }\n"
            "    return r;\n"
            "}\n";
        ZeusContext *ctx = zeus_new();
        assert_ok(ctx != NULL, "alloc sw64 ctx");
        assert_ok(zeus_set_target(ctx, ZEUS_TARGET_X86_64_DARWIN) == ZEUS_OK, "sw64 tgt");
        assert_ok(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "sw64 O2");
        assert_ok(zeus_compile_string(ctx, "sw64.c", sw64_src, strlen(sw64_src)) == ZEUS_OK, "comp sw64");
        zeus_free(ctx);
    }

    /* 7G. API coverage: zeus_add_file + zeus_compile_staged, zeus_emit_asm_file (x86_64/WASM32), getters */
    {
        const char *f1_p = "/tmp/zeus_cov_stage1.c";
        const char *f2_p = "/tmp/zeus_cov_stage2.c";
        const char *s_x64 = "/tmp/zeus_cov_x64.s";
        const char *s_wasm = "/tmp/zeus_cov_wasm.s";
        FILE *f1 = fopen(f1_p, "wb");
        FILE *f2 = fopen(f2_p, "wb");
        assert_ok(f1 != NULL && f2 != NULL, "create staged files");
        fputs("const char *g_msg = \"hello\"; int g_dat = 7; int g_bss; int helper_s(int x) { return x + g_dat; }\n", f1);
        fputs("extern int helper_s(int); int main(void) { return helper_s(3); }\n", f2);
        fclose(f1);
        fclose(f2);

        ZeusContext *c1 = zeus_new();
        assert_ok(c1 != NULL, "alloc stage1 ctx");
        assert_ok(zeus_set_target(c1, ZEUS_TARGET_X86_64_DARWIN) == ZEUS_OK, "stage x64 tgt");
        assert_ok(zeus_set_opt_level(c1, ZEUS_OPT_O1) == ZEUS_OK, "stage O1");
        assert_ok(zeus_get_opt_level(c1) == ZEUS_OPT_O1, "get_opt_level");
        zeus_set_dump_flags(c1, ZEUS_VERIFY_IR);
        assert_ok(zeus_get_dump_flags(c1) == ZEUS_VERIFY_IR, "get_dump_flags");
        zeus_set_debug_info(c1, false);
        assert_ok(!zeus_get_debug_info(c1), "get_debug_info");
        zeus_set_safe_c(c1, ZEUS_SAFEC_NONE, ZEUS_SAFEC_BOUNDS_DEFAULT);
        assert_ok(zeus_get_safe_c_flags(c1) == ZEUS_SAFEC_NONE, "get_safe_c_flags");
        assert_ok(zeus_get_safe_c_bounds_mode(c1) == ZEUS_SAFEC_BOUNDS_DEFAULT, "get_safe_c_bounds_mode");
        zeus_set_syntax_only(c1, false);
        assert_ok(!zeus_get_syntax_only(c1), "get_syntax_only");
        assert_ok(zeus_target_name(ZEUS_TARGET_ARM64_DARWIN) != NULL, "target_name");
        assert_ok(zeus_define_macro(c1, "TMP_DEF", "1") == ZEUS_OK, "def macro");
        assert_ok(zeus_undef_macro(c1, "TMP_DEF") == ZEUS_OK, "undef macro");
        /* Single staged file + asm emit on x86_64 (covers .rodata, .data, .bss, .text bytes) */
        assert_ok(zeus_add_file(c1, f1_p) == ZEUS_OK, "add_file 1");
        assert_ok(zeus_compile_staged(c1) == ZEUS_OK, "compile_staged 1");
        assert_ok(zeus_emit_asm_file(c1, s_x64) == ZEUS_OK, "emit_asm x64");
        /* Two staged files */
        assert_ok(zeus_add_file(c1, f1_p) == ZEUS_OK, "add_file 2a");
        assert_ok(zeus_add_file(c1, f2_p) == ZEUS_OK, "add_file 2b");
        assert_ok(zeus_compile_staged(c1) == ZEUS_OK, "compile_staged 2");
        zeus_free(c1);

        /* WASM32 asm emit */
        ZeusContext *cw = zeus_new();
        assert_ok(cw != NULL, "alloc wasm asm ctx");
        assert_ok(zeus_set_target(cw, ZEUS_TARGET_WASM32) == ZEUS_OK, "wasm tgt");
        assert_ok(zeus_compile_file(cw, f1_p) == ZEUS_OK, "compile wasm");
        assert_ok(zeus_emit_asm_file(cw, s_wasm) == ZEUS_OK, "emit_asm wasm");
        zeus_free(cw);

        (void)remove(f1_p); (void)remove(f2_p); (void)remove(s_x64); (void)remove(s_wasm);
    }
}

static void test_audit_jit_lexer_and_wasm(void) {
    /* 1. JIT .bss and .rodata honor _Alignas(64) */
    const char *jit_src =
        "#include <stdint.h>\n"
        "int pad_data[4] = {1, 2, 3, 4};\n"
        "_Alignas(64) int aligned_bss[16];\n"
        "_Alignas(64) const int aligned_ro[16] = {7};\n"
        "int check_align(void) {\n"
        "    uintptr_t b = (uintptr_t)&aligned_bss[0];\n"
        "    uintptr_t r = (uintptr_t)&aligned_ro[0];\n"
        "    return ((b & 63u) == 0u && (r & 63u) == 0u && aligned_ro[0] == 7 && pad_data[3] == 4) ? 42 : 0;\n"
        "}\n";
    ZeusContext *jctx = zeus_new();
    assert_ok(jctx != NULL, "jit align ctx");
    assert_ok(zeus_add_string(jctx, "jit_align.c", jit_src, strlen(jit_src)) == ZEUS_OK, "jit align add");
    assert_ok(zeus_jit_finalize(jctx) == ZEUS_OK, "jit align finalize");
    int (*fn)(void) = NULL;
    void *sym = zeus_jit_get_symbol(jctx, "check_align");
    assert_ok(sym != NULL, "jit align sym");
    memcpy(&fn, &sym, sizeof(fn));
    assert_ok(fn() == 42, "jit .bss/.rodata 64-byte alignment");
    zeus_free(jctx);

    /* 2. Malformed float literals (hex float missing p, exponent missing digits) rejected */
    const char *bad_f1 = "double x = 0x1.5;\n";
    const char *bad_f2 = "double y = 1.0e;\n";
    ZeusContext *fctx1 = zeus_new();
    assert_ok(zeus_compile_string(fctx1, "bad_f1.c", bad_f1, strlen(bad_f1)) != ZEUS_OK,
              "reject hex float without exponent");
    zeus_free(fctx1);
    ZeusContext *fctx2 = zeus_new();
    assert_ok(zeus_compile_string(fctx2, "bad_f2.c", bad_f2, strlen(bad_f2)) != ZEUS_OK,
              "reject float exponent without digits");
    zeus_free(fctx2);
}

int main(void) {
    test_fast_o0_paths();
    test_ir_verifier_negatives();
    test_pe_link_empty_ext_sym_regression();
    test_no_unreferenced_extern_archive_pull();
    test_warnings_const_eval_and_api();
    test_safec_coverage_gaps();
    test_x64_and_const_eval_coverage();
    test_audit_jit_lexer_and_wasm();
    printf("test_coverage_gaps: ALL 8 BLIND-SPOT & REGRESSION SUITES PASSED!\n");
    return 0;
}
