#include "repl/repl_internal.h"

#include "frontend/parser.h"
#include "ir/ir.h"
#include "opt/opt.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define M_RESET   "\x1b[0m"
#define M_DIM     "\x1b[2m"
#define M_BOLD    "\x1b[1m"
#define M_GREEN   "\x1b[32m"
#define M_YELLOW  "\x1b[33m"
#define M_CYAN    "\x1b[36m"
#define M_MAGENTA "\x1b[35m"

static void mcol(ZeusBuf *b, bool color, const char *ansi) {
    if (color) { (void)zeus_buf_push_str(b, ansi); }
}

#if defined(_WIN32)
#include <windows.h>
#endif

static FILE *open_repl_scratch_file(const ZeusRepl *r, char *tmp_path_out, size_t cap) {
    if (tmp_path_out != NULL && cap > 0u) { tmp_path_out[0] = '\0'; }
    if (r != NULL && (r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u) {
        return NULL;
    }
#if defined(_WIN32)
    char tdir[MAX_PATH];
    DWORD n = GetTempPathA((DWORD)sizeof(tdir), tdir);
    if (n == 0u || n >= sizeof(tdir)) { return NULL; }
    char tfile[MAX_PATH];
    if (GetTempFileNameA(tdir, "zeus", 0u, tfile) == 0u) { return NULL; }
    FILE *fp = fopen(tfile, "wb+");
    if (fp == NULL) {
        (void)remove(tfile);
        return NULL;
    }
    if (tmp_path_out != NULL && cap > 0u) {
        (void)snprintf(tmp_path_out, cap, "%s", tfile);
    }
    return fp;
#else
    return tmpfile();
#endif
}

static void close_repl_scratch_file(FILE *fp, const char *tmp_path) {
    if (fp != NULL) { fclose(fp); }
    if (tmp_path != NULL && tmp_path[0] != '\0') { (void)remove(tmp_path); }
}

static char *read_tmpfile_all(FILE *fp) {
    if (fp == NULL) { return NULL; }
    if (fflush(fp) != 0 || fseek(fp, 0, SEEK_END) != 0) { return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { return NULL; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (buf == NULL) { return NULL; }
    size_t nr = fread(buf, 1u, (size_t)sz, fp);
    buf[nr] = '\0';
    return buf;
}

static void trim_arg(const char *s, const char **out_start, size_t *out_len) {
    while (*s != '\0' && isspace((unsigned char)*s)) { s++; }
    size_t n = strlen(s);
    while (n > 0u && isspace((unsigned char)s[n - 1u])) { n--; }
    *out_start = s;
    *out_len = n;
}

static void format_elapsed_pretty(uint64_t us, ZeusBuf *b) {
    if (us < 1000u) {
        zeus_repl_buf_appendf(b, "%llu us", (unsigned long long)us);
    } else if (us < 1000000u) {
        zeus_repl_buf_appendf(b, "%.2f ms", (double)us / 1000.0);
    } else {
        zeus_repl_buf_appendf(b, "%.3f s", (double)us / 1000000.0);
    }
}

/* ---- :help [topic] ---- */

static void cmd_help(const char *arg, bool col, ZeusBuf *out) {
    const char *topic = NULL;
    size_t tlen = 0u;
    trim_arg(arg, &topic, &tlen);

    if (tlen > 0u && strncmp(topic, "safec", tlen) == 0) {
        mcol(out, col, M_BOLD);
        (void)zeus_buf_push_str(out, "Safe C Mode in ZEUS REPL\n");
        mcol(out, col, M_RESET);
        (void)zeus_buf_push_str(
            out,
            "  :safec on      Enable Safe C with runtime bounds checks\n"
            "  :safec proven  Enable Safe C with static proven-bounds mode\n"
            "  :safec off     Return to standard ISO C11\n"
            "  Null dereferences, OOB accesses, and traps are caught cleanly\n"
            "  without losing session variables or functions.\n");
        return;
    }
    if (tlen > 0u && strncmp(topic, "modes", tlen) == 0) {
        mcol(out, col, M_BOLD);
        (void)zeus_buf_push_str(out, "Execution Modes & Optimization\n");
        mcol(out, col, M_RESET);
        (void)zeus_buf_push_str(
            out,
            "  :mode interp   Pure ISO C11 bytecode VM (step limits, Ctrl+C safe, stdout capture)\n"
            "  :mode jit      Native W^X machine code JIT (near-clang -O2 speed)\n"
            "  :opt 0|1|2     Switch SSA optimization level live\n"
            "  Session variables persist across :mode switches seamlessly!\n");
        return;
    }
    if (tlen > 0u && strncmp(topic, "shortcuts", tlen) == 0) {
        mcol(out, col, M_BOLD);
        (void)zeus_buf_push_str(out, "Line Editor Shortcuts\n");
        mcol(out, col, M_RESET);
        (void)zeus_buf_push_str(
            out,
            "  Tab            Context-aware completion (symbols, struct ./-> fields, :cmds)\n"
            "  Right / Ctrl+E Accept ghost history autosuggestion (Alt+F: accept next word)\n"
            "  Up / Down      History navigation (prefix-filtered when line is non-empty)\n"
            "  Ctrl+R         Reverse incremental history search\n"
            "  Ctrl+A / E     Beginning / end of line       Alt+B / F   Word left / right\n"
            "  Ctrl+K / U / W Kill to EOL / BOL / prev word Ctrl+Y      Yank kill-ring\n"
            "  Ctrl+L         Clear screen                  Ctrl+C      Cancel / interrupt\n"
            "  Ctrl+D         Quit on empty line\n");
        return;
    }
    if (tlen > 0u && strncmp(topic, "inspect", tlen) == 0) {
        mcol(out, col, M_BOLD);
        (void)zeus_buf_push_str(out, "Inspection & Compiler Superpowers\n");
        mcol(out, col, M_RESET);
        (void)zeus_buf_push_str(
            out,
            "  <name>?        Inspect type, struct offsets/size, signature, or live value\n"
            "  <name>??       Show exact highlighted source definition from session\n"
            "  :asm <fn|expr> Show generated native machine code disassembly\n"
            "  :ir <fn|expr>  Show SSA IR (at current -O level)\n"
            "  :ast <expr>    Show parsed AST and inferred C11 type\n"
            "  :time <expr>   Evaluate once and report elapsed time & VM steps\n"
            "  :bench <expr>  Auto-calibrating microbenchmark (interp vs JIT side-by-side)\n");
        return;
    }

    mcol(out, col, M_BOLD);
    (void)zeus_buf_push_str(out, "ZEUS Interactive C11 / Safe C REPL");
    mcol(out, col, M_RESET);
    (void)zeus_buf_push_str(out, "  (both ':' and '\\' prefixes supported)\n\n");

    mcol(out, col, M_CYAN);
    (void)zeus_buf_push_str(out, "Execution & Compiler:\n");
    mcol(out, col, M_RESET);
    (void)zeus_buf_push_str(
        out,
        "  :mode [interp|jit]       Show or switch execution engine\n"
        "  :safec [on|off|proven]   Toggle Safe C checking live\n"
        "  :opt [0|1|2]             Set optimization level (-O0/-O1/-O2)\n"
        "  :asm <fn|expr>           Disassemble session function or expression\n"
        "  :ir <fn|expr>            Dump SSA IR for function or expression\n"
        "  :ast <expr>              Dump AST & inferred type of expression\n"
        "  :time <expr>             Time a single evaluation (+ bytecode steps)\n"
        "  :bench <expr>            Benchmark expression (interp vs JIT speedup)\n\n");

    mcol(out, col, M_CYAN);
    (void)zeus_buf_push_str(out, "Session & Introspection:\n");
    mcol(out, col, M_RESET);
    (void)zeus_buf_push_str(
        out,
        "  <name>? / <name>??       Inspect symbol/struct layout or show source\n"
        "  _, __, ___, _1.._100     Rolling typed result history variables\n"
        "  :vars  :funcs  :types    List session variables, functions, and types\n"
        "  :undo  :reset  :err      Undo last step, clear session, show last error\n"
        "  :load <f>  :reload [f]   Load or state-migrating hot-reload a C file\n"
        "  :save <f>                Export session to a standalone compilable .c\n"
        "  :edit [file|fn]  !<cmd>  Open $EDITOR / run host shell command\n"
        "  :history [N]  :clear     Show history / clear screen\n"
        "  :timer [auto|on|off]     Configure auto-timer (> 100ms in auto mode)\n"
        "  :help [safec|modes|shortcuts|inspect]    :quit / :q\n");
}

/* ---- :ir <fn|expr> ---- */

static ZeusStatus cmd_ir(ZeusRepl *r, const char *arg, ZeusReplResult *out) {
    const char *expr = NULL;
    size_t elen = 0u;
    trim_arg(arg, &expr, &elen);
    if (elen == 0u) {
        out->diag_str = zeus_repl_strdup("usage: :ir <fn|expr>\n");
        return ZEUS_ERR_INVALID_ARG;
    }

    char *expr_s = zeus_repl_strndup(expr, elen);
    if (expr_s == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    bool is_fn = (zeus_repl_find_func(r, expr_s) != NULL);
    ZeusBuf src;
    zeus_buf_init(&src);
    if (!is_fn) {
        (void)zeus_buf_push_str(&src, "long long __zeus_repl_ir_expr(void) {\n#line 1 \"<repl>\"\nreturn (long long)(");
        (void)zeus_buf_push_bytes(&src, expr_s, elen);
        (void)zeus_buf_push_str(&src, ");\n}\n");
    }

    ZeusArena a;
    zeus_arena_init(&a, 16u * 1024u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &a);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &a);
    ZeusProgram prog;
    memset(&prog, 0, sizeof(prog));

    bool ok = zeus_repl_parse_snippet_ast(r, is_fn ? NULL : (const char *)src.data,
                                         is_fn ? 0u : src.len, &a, &intern, &diags, &prog, expr_s);
    zeus_buf_free(&src);
    if (!ok) {
        ZeusBuf db;
        zeus_buf_init(&db);
        zeus_repl_format_diags_remapped(&diags, expr_s, r->cfg.color_enabled, &db);
        out->diag_str = zeus_repl_buf_detach(&db);
        free(expr_s);
        zeus_diag_free(&diags);
        zeus_interner_free(&intern);
        zeus_arena_free(&a);
        return ZEUS_ERR_COMPILE;
    }

    ZeusIrModule ir_mod;
    memset(&ir_mod, 0, sizeof(ir_mod));
    bool iok = zeus_ir_build(&prog, r->target, &a, &intern, &diags, &ir_mod);
    if (iok && r->cfg.opt_level >= ZEUS_OPT_O1) {
        iok = zeus_opt_module(&ir_mod, r->cfg.opt_level, false, &diags);
    }
    if (!iok) {
        ZeusBuf db;
        zeus_buf_init(&db);
        zeus_repl_format_diags_remapped(&diags, expr_s, r->cfg.color_enabled, &db);
        out->diag_str = zeus_repl_buf_detach(&db);
        free(expr_s);
        zeus_ir_module_free(&ir_mod);
        zeus_diag_free(&diags);
        zeus_interner_free(&intern);
        zeus_arena_free(&a);
        return ZEUS_ERR_COMPILE;
    }

    /* Filter to requested function only so output stays crisp! */
    const char *target_fn = is_fn ? expr_s : "__zeus_repl_ir_expr";
    ZeusIrFunc *saved_funcs = ir_mod.funcs;
    ZeusIrFunc *match = NULL;
    for (ZeusIrFunc *f = ir_mod.funcs; f != NULL; f = f->next) {
        if (f->name.ptr != NULL && strcmp(f->name.ptr, target_fn) == 0) {
            match = f;
            break;
        }
    }
    char tmp_path[512];
    FILE *tf = open_repl_scratch_file(r, tmp_path, sizeof(tmp_path));
    if (tf != NULL) {
        if (match != NULL) {
            ZeusIrFunc *orig_next = match->next;
            match->next = NULL;
            ir_mod.funcs = match;
            zeus_ir_dump(&ir_mod, tf);
            match->next = orig_next;
            ir_mod.funcs = saved_funcs;
        } else {
            zeus_ir_dump(&ir_mod, tf);
        }
        out->stdout_str = read_tmpfile_all(tf);
        close_repl_scratch_file(tf, tmp_path);
    }
    free(expr_s);
    zeus_ir_module_free(&ir_mod);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&a);
    return ZEUS_OK;
}

/* ---- :asm <fn|expr> ---- */

static ZeusStatus cmd_asm(ZeusRepl *r, const char *arg, ZeusReplResult *out) {
#if defined(ZEUS_INTERP_ONLY)
    (void)r;
    (void)arg;
    out->diag_str = zeus_repl_strdup(":asm is unavailable in interpreter-only build (libzeus_interp)\n");
    return ZEUS_ERR_UNSUPPORTED;
#else
    const char *expr = NULL;
    size_t elen = 0u;
    trim_arg(arg, &expr, &elen);
    if (elen == 0u) {
        out->diag_str = zeus_repl_strdup("usage: :asm <fn|expr>\n");
        return ZEUS_ERR_INVALID_ARG;
    }

    char *expr_s = zeus_repl_strndup(expr, elen);
    if (expr_s == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    bool is_fn = (zeus_repl_find_func(r, expr_s) != NULL);
    ZeusBuf src;
    zeus_buf_init(&src);
    zeus_repl_build_preamble(r, &src, NULL);
    if (!is_fn) {
        (void)zeus_buf_push_str(&src, "long long __zeus_repl_asm_expr(void) {\n#line 1 \"<repl>\"\nreturn (long long)(");
        (void)zeus_buf_push_bytes(&src, expr_s, elen);
        (void)zeus_buf_push_str(&src, ");\n}\n");
    }

    ZeusContext *ctx = zeus_repl_make_ctx(r, NULL);
    if (ctx == NULL) {
        free(expr_s);
        zeus_buf_free(&src);
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    zeus_diag_register_source(&ctx->diags, "<repl>", expr_s, elen);
    ZeusStatus st = zeus_compile_string(ctx, "<session>", (const char *)src.data, src.len);
    zeus_buf_free(&src);
    if (st != ZEUS_OK) {
        ZeusBuf db;
        zeus_buf_init(&db);
        zeus_repl_format_diags_remapped(&ctx->diags, expr_s, r->cfg.color_enabled, &db);
        out->diag_str = zeus_repl_buf_detach(&db);
        free(expr_s);
        zeus_free(ctx);
        return st;
    }
    free(expr_s);

    char tmp_path[512];
    FILE *tf = open_repl_scratch_file(r, tmp_path, sizeof(tmp_path));
    if (tf != NULL) {
        zeus_obj_dump(&ctx->obj, tf);
        char *all = read_tmpfile_all(tf);
        close_repl_scratch_file(tf, tmp_path);
        if (all != NULL) {
            /* Highlight assembly lightly if color is enabled */
            if (!r->cfg.color_enabled) {
                out->stdout_str = all;
            } else {
                ZeusBuf cb;
                zeus_buf_init(&cb);
                const char *p = all;
                while (*p != '\0') {
                    const char *nl = strchr(p, '\n');
                    size_t llen = nl != NULL ? (size_t)(nl - p) : strlen(p);
                    if (llen > 0u && p[llen - 1u] == ':') {
                        mcol(&cb, true, M_BOLD);
                        mcol(&cb, true, M_CYAN);
                        (void)zeus_buf_push_bytes(&cb, p, llen);
                        mcol(&cb, true, M_RESET);
                    } else if (llen > 0u && p[0] == ';') {
                        mcol(&cb, true, M_DIM);
                        (void)zeus_buf_push_bytes(&cb, p, llen);
                        mcol(&cb, true, M_RESET);
                    } else {
                        (void)zeus_buf_push_bytes(&cb, p, llen);
                    }
                    if (nl != NULL) { (void)zeus_buf_push_u8(&cb, '\n'); p = nl + 1; }
                    else { break; }
                }
                free(all);
                out->stdout_str = zeus_repl_buf_detach(&cb);
            }
        }
    }
    zeus_free(ctx);
    return ZEUS_OK;
#endif
}

/* ---- :ast <expr> ---- */

static ZeusStatus cmd_ast(ZeusRepl *r, const char *arg, ZeusReplResult *out) {
    const char *expr = NULL;
    size_t elen = 0u;
    trim_arg(arg, &expr, &elen);
    if (elen == 0u) {
        out->diag_str = zeus_repl_strdup("usage: :ast <expr>\n");
        return ZEUS_ERR_INVALID_ARG;
    }

    ZeusBuf src;
    zeus_buf_init(&src);
    (void)zeus_buf_push_str(&src, "void __zeus_repl_ast_probe(void) {\n#line 1 \"<repl>\"\n(void)(");
    (void)zeus_buf_push_bytes(&src, expr, elen);
    (void)zeus_buf_push_str(&src, ");\n}\n");

    ZeusArena a;
    zeus_arena_init(&a, 16u * 1024u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &a);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &a);
    ZeusProgram prog;
    memset(&prog, 0, sizeof(prog));

    bool ok = zeus_repl_parse_snippet_ast(r, (const char *)src.data, src.len,
                                         &a, &intern, &diags, &prog, expr);
    zeus_buf_free(&src);
    if (!ok) {
        ZeusBuf db;
        zeus_buf_init(&db);
        zeus_repl_format_diags_remapped(&diags, expr, r->cfg.color_enabled, &db);
        out->diag_str = zeus_repl_buf_detach(&db);
        zeus_diag_free(&diags);
        zeus_interner_free(&intern);
        zeus_arena_free(&a);
        return ZEUS_ERR_COMPILE;
    }

    ZeusFunc *probe = NULL;
    for (ZeusFunc *f = prog.funcs; f != NULL; f = f->next) {
        if (f->name.ptr != NULL && strcmp(f->name.ptr, "__zeus_repl_ast_probe") == 0) {
            probe = f;
            break;
        }
    }

    ZeusBuf res;
    zeus_buf_init(&res);
    if (probe != NULL && probe->body != NULL && probe->body->kind == STMT_BLOCK &&
        probe->body->block.first != NULL && probe->body->block.first->kind == STMT_EXPR &&
        probe->body->block.first->expr != NULL &&
        probe->body->block.first->expr->kind == EXPR_CAST &&
        probe->body->block.first->expr->cast.operand != NULL) {
        const ZeusType *ty = probe->body->block.first->expr->cast.operand->type;
        mcol(&res, r->cfg.color_enabled, M_CYAN);
        (void)zeus_buf_push_str(&res, "type: ");
        mcol(&res, r->cfg.color_enabled, M_RESET);
        zeus_repl_format_type_name(&res, ty);
        if (ty != NULL) {
            zeus_repl_buf_appendf(&res, " (sizeof=%llu, alignof=%u)\n",
                                 (unsigned long long)ty->size, ty->align);
        } else {
            (void)zeus_buf_push_u8(&res, '\n');
        }
    }

    char tmp_path[512];
    FILE *tf = open_repl_scratch_file(r, tmp_path, sizeof(tmp_path));
    if (tf != NULL && probe != NULL) {
        ZeusProgram one;
        memset(&one, 0, sizeof(one));
        ZeusFunc *orig_next = probe->next;
        probe->next = NULL;
        one.funcs = probe;
        one.func_count = 1u;
        zeus_ast_dump(&one, tf);
        probe->next = orig_next;
        char *dump = read_tmpfile_all(tf);
        close_repl_scratch_file(tf, tmp_path);
        if (dump != NULL) {
            (void)zeus_buf_push_str(&res, dump);
            free(dump);
        }
    } else if (tf != NULL) {
        close_repl_scratch_file(tf, tmp_path);
    }

    out->stdout_str = zeus_repl_buf_detach(&res);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&a);
    return ZEUS_OK;
}

/* ---- :bench <expr> (Auto-calibrating microbenchmark; interp vs JIT side-by-side) ---- */

static ZeusStatus cmd_bench(ZeusRepl *r, const char *arg, ZeusReplResult *out) {
    const char *expr = NULL;
    size_t elen = 0u;
    trim_arg(arg, &expr, &elen);
    if (elen == 0u) {
        out->diag_str = zeus_repl_strdup("usage: :bench <expr>\n");
        return ZEUS_ERR_INVALID_ARG;
    }

    ZeusBuf src;
    zeus_buf_init(&src);
    zeus_repl_build_preamble(r, &src, NULL);
    (void)zeus_buf_push_str(&src,
                           "volatile uint64_t __zeus_bench_sink = 0;\n"
                           "void __zeus_repl_bench_once(void) {\n#line 1 \"<repl>\"\n"
                           "__zeus_bench_sink ^= (uint64_t)(");
    (void)zeus_buf_push_bytes(&src, expr, elen);
    (void)zeus_buf_push_str(&src, ");\n}\n"
                                 "void __zeus_repl_bench_loop(uint64_t n) {\n"
                                 "for (uint64_t i = 0; i < n; i++) { __zeus_repl_bench_once(); }\n}\n");

    ZeusBuf report;
    zeus_buf_init(&report);
    bool col = r->cfg.color_enabled;

    /* 1. Benchmark in interpreter */
    double interp_ns = 0.0;
    {
        ZeusContext *ctx = zeus_repl_make_ctx(r, NULL);
        if (ctx == NULL) { zeus_buf_free(&src); zeus_buf_free(&report); return ZEUS_ERR_OUT_OF_MEMORY; }
        zeus_interp_set_step_limit(ctx, 500000000ULL);
        zeus_diag_register_source(&ctx->diags, "<repl>", expr, elen);
        ZeusStatus st = zeus_add_string(ctx, "<session>", (const char *)src.data, src.len);
        if (st == ZEUS_OK) { st = zeus_interp_finalize(ctx); }
        if (st != ZEUS_OK) {
            ZeusBuf db;
            zeus_buf_init(&db);
            zeus_repl_format_diags_remapped(&ctx->diags, expr, col, &db);
            out->diag_str = zeus_repl_buf_detach(&db);
            zeus_free(ctx);
            zeus_buf_free(&src);
            zeus_buf_free(&report);
            return st;
        }
        ZeusInterpFn fn_loop = zeus_interp_get_fn(ctx, "__zeus_repl_bench_loop");
        ZeusVal a1 = zeus_val_u64(1u);
        ZeusVal ret = zeus_val_void();
        /* Warmup + calibrate to ~25 ms */
        uint64_t iters = 1u;
        uint64_t elapsed = 0u;
        for (;;) {
            a1 = zeus_val_u64(iters);
            zeus_interp_reset_steps(ctx);
            uint64_t t0 = zeus_repl_now_us();
            st = zeus_interp_call_fn(ctx, fn_loop, &a1, 1u, &ret);
            elapsed = zeus_repl_now_us() - t0;
            if (st != ZEUS_OK) { break; }
            if (elapsed >= 20000u || iters >= 1000000u) { break; }
            if (elapsed < 100u) { iters *= 16u; }
            else {
                uint64_t next_i = (iters * 25000u) / elapsed;
                iters = next_i > iters ? next_i : iters * 2u;
                if (iters > 1000000u) { iters = 1000000u; }
            }
        }
        if (st != ZEUS_OK) {
            out->diag_str = zeus_repl_strdup("benchmark aborted (trap/limit/interrupt)\n");
            zeus_free(ctx);
            zeus_buf_free(&src);
            zeus_buf_free(&report);
            return st;
        }
        interp_ns = ((double)elapsed * 1000.0) / (double)iters;
        double ops_s = interp_ns > 0.0 ? (1e9 / interp_ns) : 0.0;
        mcol(&report, col, M_CYAN);
        (void)zeus_buf_push_str(&report, "interp");
        mcol(&report, col, M_RESET);
        zeus_repl_buf_appendf(&report, " (-O%d): ", (int)r->cfg.opt_level);
        mcol(&report, col, M_YELLOW);
        zeus_repl_buf_appendf(&report, "%.1f ns/call", interp_ns);
        mcol(&report, col, M_RESET);
        zeus_repl_buf_appendf(&report, "  (%.2f M ops/s, %llu iters)\n",
                             ops_s / 1e6, (unsigned long long)iters);
        zeus_free(ctx);
    }

    /* 2. Benchmark in native JIT side-by-side ONLY when unsandboxed AND JIT mode is active! */
#if !defined(ZEUS_INTERP_ONLY)
    if (r->cfg.sandbox_flags == ZEUS_SANDBOX_NONE && r->cfg.mode == ZEUS_REPL_JIT) {
        ZeusContext *jctx = zeus_repl_make_ctx(r, NULL);
        if (jctx != NULL) {
            ZeusStatus jst = zeus_compile_string(jctx, "<session>", (const char *)src.data, src.len);
            if (jst == ZEUS_OK) { jst = zeus_jit_finalize(jctx); }
            if (jst == ZEUS_OK) {
                void *sym = zeus_jit_get_symbol(jctx, "__zeus_repl_bench_loop");
                if (sym != NULL) {
                    typedef void (*BenchLoopFn)(uint64_t);
                    BenchLoopFn fn;
                    memcpy(&fn, &sym, sizeof(fn));
                    uint64_t iters = 16u;
                    uint64_t elapsed = 0u;
                    for (;;) {
                        uint64_t t0 = zeus_repl_now_us();
                        fn(iters);
                        elapsed = zeus_repl_now_us() - t0;
                        if (elapsed >= 20000u || iters >= 50000000u) { break; }
                        if (elapsed < 100u) { iters *= 16u; }
                        else {
                            uint64_t next_i = (iters * 25000u) / elapsed;
                            iters = next_i > iters ? next_i : iters * 2u;
                            if (iters > 50000000u) { iters = 50000000u; }
                        }
                    }
                    double jit_ns = ((double)elapsed * 1000.0) / (double)iters;
                    double ops_s = jit_ns > 0.0 ? (1e9 / jit_ns) : 0.0;
                    mcol(&report, col, M_GREEN);
                    (void)zeus_buf_push_str(&report, "jit   ");
                    mcol(&report, col, M_RESET);
                    zeus_repl_buf_appendf(&report, " (-O%d): ", (int)r->cfg.opt_level);
                    mcol(&report, col, M_YELLOW);
                    zeus_repl_buf_appendf(&report, "%.2f ns/call", jit_ns);
                    mcol(&report, col, M_RESET);
                    zeus_repl_buf_appendf(&report, "  (%.2f M ops/s, %llu iters)",
                                         ops_s / 1e6, (unsigned long long)iters);
                    if (jit_ns > 0.01 && interp_ns > 0.0) {
                        mcol(&report, col, M_BOLD);
                        zeus_repl_buf_appendf(&report, "  [%.1fx vs interp]", interp_ns / jit_ns);
                        mcol(&report, col, M_RESET);
                    }
                    (void)zeus_buf_push_u8(&report, '\n');
                }
            }
            zeus_free(jctx);
        }
    }
#endif

    zeus_buf_free(&src);
    out->stdout_str = zeus_repl_buf_detach(&report);
    out->suppress_timer = true;
    return ZEUS_OK;
}

/* ---- Magic Command Dispatcher ---- */

ZeusStatus zeus_repl_exec_magic(ZeusRepl *r, const char *line, ZeusReplResult *out) {
    if (r == NULL || line == NULL || out == NULL) { return ZEUS_ERR_INVALID_ARG; }
    const char *p = line + 1; /* skip ':' or '\' */
    while (*p == ' ' || *p == '\t') { p++; }
    const char *cmd_start = p;
    while (*p != '\0' && !isspace((unsigned char)*p)) { p++; }
    size_t clen = (size_t)(p - cmd_start);
    const char *arg = p;
    while (*arg == ' ' || *arg == '\t') { arg++; }

    char cmd[64];
    if (clen >= sizeof(cmd)) { clen = sizeof(cmd) - 1u; }
    memcpy(cmd, cmd_start, clen);
    cmd[clen] = '\0';

    bool col = r->cfg.color_enabled;
    ZeusBuf b;
    zeus_buf_init(&b);

    if (strcmp(cmd, "q") == 0 || strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0) {
        out->should_quit = true;
        out->suppress_timer = true;
        zeus_buf_free(&b);
        return ZEUS_OK;
    }

    if (strcmp(cmd, "h") == 0 || strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        cmd_help(arg, col, &b);
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "clear") == 0 || strcmp(cmd, "cls") == 0) {
        out->clear_screen = true;
        out->suppress_timer = true;
        zeus_buf_free(&b);
        return ZEUS_OK;
    }

    if (strcmp(cmd, "mode") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al == 0u) {
            zeus_repl_buf_appendf(&b, "mode: %s (-O%d%s)\n",
                                 r->cfg.mode == ZEUS_REPL_JIT ? "jit" : "interp",
                                 (int)r->cfg.opt_level,
                                 r->cfg.safec_enabled ? ", safec" : "");
            out->stdout_str = zeus_repl_buf_detach(&b);
            out->suppress_timer = true;
            return ZEUS_OK;
        }
        if (al == 6u && strncmp(a, "interp", 6u) == 0) {
            (void)zeus_repl_set_mode(r, ZEUS_REPL_INTERP);
            (void)zeus_buf_push_str(&b, "switched to mode: interp\n");
            out->stdout_str = zeus_repl_buf_detach(&b);
            out->suppress_timer = true;
            return ZEUS_OK;
        }
        if (al == 3u && strncmp(a, "jit", 3u) == 0) {
            ZeusStatus st = zeus_repl_set_mode(r, ZEUS_REPL_JIT);
            if (st != ZEUS_OK) {
                zeus_buf_free(&b);
                out->diag_str = zeus_repl_strdup("JIT mode is unavailable in interpreter-only build\n");
                return st;
            }
            (void)zeus_buf_push_str(&b, "switched to mode: jit (native W^X)\n");
            out->stdout_str = zeus_repl_buf_detach(&b);
            out->suppress_timer = true;
            return ZEUS_OK;
        }
        zeus_buf_free(&b);
        out->diag_str = zeus_repl_strdup("usage: :mode [interp|jit]\n");
        return ZEUS_ERR_INVALID_ARG;
    }

    if (strcmp(cmd, "safec") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al == 0u) {
            zeus_repl_buf_appendf(&b, "safec: %s%s\n",
                                 r->cfg.safec_enabled ? "on" : "off",
                                 r->cfg.safec_enabled
                                     ? (r->cfg.safec_bounds_mode == ZEUS_SAFEC_BOUNDS_PROVEN
                                            ? " (proven)" : " (runtime)")
                                     : "");
            out->stdout_str = zeus_repl_buf_detach(&b);
            out->suppress_timer = true;
            return ZEUS_OK;
        }
        if ((al == 2u && strncmp(a, "on", 2u) == 0) ||
            (al == 7u && strncmp(a, "runtime", 7u) == 0)) {
            zeus_repl_set_safec(r, true, ZEUS_SAFEC_BOUNDS_RUNTIME);
            (void)zeus_buf_push_str(&b, "Safe C enabled (runtime bounds)\n");
        } else if (al == 6u && strncmp(a, "proven", 6u) == 0) {
            zeus_repl_set_safec(r, true, ZEUS_SAFEC_BOUNDS_PROVEN);
            (void)zeus_buf_push_str(&b, "Safe C enabled (proven bounds)\n");
        } else if (al == 3u && strncmp(a, "off", 3u) == 0) {
            zeus_repl_set_safec(r, false, ZEUS_SAFEC_BOUNDS_DEFAULT);
            (void)zeus_buf_push_str(&b, "Safe C disabled (ISO C11)\n");
        } else {
            zeus_buf_free(&b);
            out->diag_str = zeus_repl_strdup("usage: :safec [on|off|proven|runtime]\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "opt") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al == 0u) {
            zeus_repl_buf_appendf(&b, "optimization level: -O%d\n", (int)r->cfg.opt_level);
        } else if (al == 1u && (a[0] == '0' || a[0] == '1' || a[0] == '2')) {
            r->cfg.opt_level = (ZeusOptLevel)(a[0] - '0');
            zeus_repl_buf_appendf(&b, "optimization level set to -O%d\n", (int)r->cfg.opt_level);
        } else {
            zeus_buf_free(&b);
            out->diag_str = zeus_repl_strdup("usage: :opt [0|1|2]\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "timer") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al == 0u) {
            const char *m = r->cfg.timer_mode == ZEUS_REPL_TIMER_ON ? "on"
                            : (r->cfg.timer_mode == ZEUS_REPL_TIMER_OFF ? "off" : "auto");
            zeus_repl_buf_appendf(&b, "timer: %s\n", m);
        } else if (al == 4u && strncmp(a, "auto", 4u) == 0) {
            r->cfg.timer_mode = ZEUS_REPL_TIMER_AUTO;
            (void)zeus_buf_push_str(&b, "timer: auto (> 100 ms)\n");
        } else if (al == 2u && strncmp(a, "on", 2u) == 0) {
            r->cfg.timer_mode = ZEUS_REPL_TIMER_ON;
            (void)zeus_buf_push_str(&b, "timer: on\n");
        } else if (al == 3u && strncmp(a, "off", 3u) == 0) {
            r->cfg.timer_mode = ZEUS_REPL_TIMER_OFF;
            (void)zeus_buf_push_str(&b, "timer: off\n");
        } else {
            zeus_buf_free(&b);
            out->diag_str = zeus_repl_strdup("usage: :timer [auto|on|off]\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "vars") == 0) {
        size_t shown = 0u;
        for (size_t i = 0u; i < r->var_count; i++) {
            if (r->vars[i].is_result_var) { continue; }
            const ZeusType *vt = zeus_repl_find_var_type(r, r->vars[i].name);
            mcol(&b, col, M_CYAN);
            (void)zeus_buf_push_str(&b, r->vars[i].type_decl);
            mcol(&b, col, M_RESET);
            (void)zeus_buf_push_u8(&b, ' ');
            mcol(&b, col, M_BOLD);
            (void)zeus_buf_push_str(&b, r->vars[i].name);
            mcol(&b, col, M_RESET);
            if (vt != NULL && r->vars[i].storage != NULL) {
                (void)zeus_buf_push_str(&b, " = ");
                zeus_repl_pretty_value(r, NULL, vt, r->vars[i].storage, r->vars[i].size, col, false, &b);
            }
            (void)zeus_buf_push_u8(&b, '\n');
            shown++;
        }
        if (shown == 0u) { (void)zeus_buf_push_str(&b, "(no session variables)\n"); }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "funcs") == 0) {
        size_t shown = 0u;
        for (size_t i = 0u; i < r->decl_count; i++) {
            if (!r->decls[i].is_func) { continue; }
            const ZeusFunc *fn = zeus_repl_find_func(r, r->decls[i].name);
            if (fn != NULL && fn->type != NULL) {
                ZeusBuf sig;
                zeus_buf_init(&sig);
                zeus_repl_format_type_decl(&sig, fn->type, r->decls[i].name, false, false);
                char *sig_s = zeus_repl_buf_detach(&sig);
                char *hl = zeus_repl_highlight(sig_s, strlen(sig_s), (size_t)-1, col);
                (void)zeus_buf_push_str(&b, hl != NULL ? hl : sig_s);
                free(hl);
                free(sig_s);
            } else {
                (void)zeus_buf_push_str(&b, r->decls[i].name);
            }
            (void)zeus_buf_push_u8(&b, '\n');
            shown++;
        }
        if (shown == 0u) { (void)zeus_buf_push_str(&b, "(no session functions)\n"); }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "types") == 0) {
        size_t shown = 0u;
        for (size_t i = 0u; i < r->decl_count; i++) {
            if (!r->decls[i].is_type) { continue; }
            mcol(&b, col, M_CYAN);
            (void)zeus_buf_push_str(&b, r->decls[i].name[0] != '\0' ? r->decls[i].name : "<anon>");
            mcol(&b, col, M_RESET);
            const ZeusType *tt = r->decls[i].name[0] != '\0'
                                    ? zeus_repl_find_tag_type(r, r->decls[i].name)
                                    : NULL;
            if (tt != NULL) {
                zeus_repl_buf_appendf(&b, "  (sizeof=%llu, alignof=%u)",
                                     (unsigned long long)tt->size, tt->align);
            }
            (void)zeus_buf_push_u8(&b, '\n');
            shown++;
        }
        if (shown == 0u) { (void)zeus_buf_push_str(&b, "(no session types)\n"); }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "err") == 0) {
        if (r->last_err != NULL && r->last_err[0] != '\0') {
            (void)zeus_buf_push_str(&b, r->last_err);
        } else {
            (void)zeus_buf_push_str(&b, "(no errors in this session)\n");
        }
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "undo") == 0) {
        ZeusStatus st = zeus_repl_undo(r);
        if (st != ZEUS_OK) {
            zeus_buf_free(&b);
            out->diag_str = zeus_repl_strdup("nothing to undo\n");
            return st;
        }
        (void)zeus_buf_push_str(&b, "undid last session change\n");
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "reset") == 0) {
        zeus_repl_reset(r);
        (void)zeus_buf_push_str(&b, "session reset\n");
        out->stdout_str = zeus_repl_buf_detach(&b);
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "load") == 0 || strcmp(cmd, "run") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        zeus_buf_free(&b);
        if (al == 0u) {
            out->diag_str = zeus_repl_strdup("usage: :load <file.c>\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        char *path = zeus_repl_strndup(a, al);
        ZeusStatus st = zeus_repl_load_file(r, path, out);
        free(path);
        return st;
    }

    if (strcmp(cmd, "reload") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        zeus_buf_free(&b);
        char *path = NULL;
        if (al > 0u) {
            path = zeus_repl_strndup(a, al);
        } else if (r->last_loaded_file != NULL) {
            path = zeus_repl_strdup(r->last_loaded_file);
        } else {
            out->diag_str = zeus_repl_strdup("usage: :reload <file.c>\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        ZeusStatus st = zeus_repl_reload_file(r, path, out);
        free(path);
        return st;
    }

    if (strcmp(cmd, "save") == 0) {
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al == 0u) {
            zeus_buf_free(&b);
            out->diag_str = zeus_repl_strdup("usage: :save <file.c>\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        char *path = zeus_repl_strndup(a, al);
        ZeusStatus st = zeus_repl_save_file(r, path);
        if (st == ZEUS_OK) {
            zeus_repl_buf_appendf(&b, "saved session to '%s'\n", path);
            out->stdout_str = zeus_repl_buf_detach(&b);
            out->suppress_timer = true;
        } else {
            zeus_buf_free(&b);
            out->diag_str = zeus_repl_strdup("failed to save session file\n");
        }
        free(path);
        return st;
    }

    if (strcmp(cmd, "edit") == 0) {
        zeus_buf_free(&b);
        if (r->cfg.edit_cb == NULL || (r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u) {
            out->diag_str = zeus_repl_strdup(":edit is not available in this environment\n");
            return ZEUS_ERR_UNSUPPORTED;
        }
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        char *target = al > 0u ? zeus_repl_strndup(a, al) : NULL;
        const char *init_src = NULL;
        const char *fname = NULL;
        if (target != NULL) {
            const ReplDeclItem *di = zeus_repl_find_decl(r, target);
            if (di != NULL) { init_src = di->source; }
            else { fname = target; }
        }
        char *edited = r->cfg.edit_cb(fname, init_src, r->cfg.edit_ud);
        free(target);
        if (edited == NULL) {
            out->suppress_timer = true;
            return ZEUS_OK;
        }
        ZeusStatus st = zeus_repl_eval(r, edited, strlen(edited), out);
        free(edited);
        return st;
    }

    if (strcmp(cmd, "history") == 0) {
        zeus_buf_free(&b);
        if (r->cfg.history_cb == NULL) {
            out->stdout_str = zeus_repl_strdup("(history not attached)\n");
            out->suppress_timer = true;
            return ZEUS_OK;
        }
        size_t n = 20u;
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al > 0u) {
            long v = strtol(a, NULL, 10);
            if (v > 0) { n = (size_t)v; }
        }
        char *htxt = NULL;
        r->cfg.history_cb(ZEUS_REPL_HIST_LIST, n, r->cfg.history_ud, &htxt);
        out->stdout_str = htxt != NULL ? htxt : zeus_repl_strdup("(empty history)\n");
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "clearhistory") == 0) {
        zeus_buf_free(&b);
        if (r->cfg.history_cb != NULL) {
            r->cfg.history_cb(ZEUS_REPL_HIST_CLEAR, 0u, r->cfg.history_ud, NULL);
        }
        out->stdout_str = zeus_repl_strdup("history cleared\n");
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "sh") == 0 || strcmp(cmd, "!") == 0) {
        zeus_buf_free(&b);
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u || r->cfg.shell_cb == NULL) {
            out->diag_str = zeus_repl_strdup("shell escape ':sh' is disabled in this environment\n");
            return ZEUS_ERR_UNSUPPORTED;
        }
        if (al == 0u) {
            out->diag_str = zeus_repl_strdup("usage: :sh <command>\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        char *scmd = zeus_repl_strndup(a, al);
        if (scmd != NULL) {
            (void)r->cfg.shell_cb(scmd, r->cfg.shell_ud);
            free(scmd);
        }
        out->suppress_timer = true;
        return ZEUS_OK;
    }

    if (strcmp(cmd, "time") == 0) {
        zeus_buf_free(&b);
        const char *a = NULL;
        size_t al = 0u;
        trim_arg(arg, &a, &al);
        if (al == 0u) {
            out->diag_str = zeus_repl_strdup("usage: :time <expr>\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        if (a[0] == ':' || a[0] == '\\') {
            out->diag_str = zeus_repl_strdup(":time cannot wrap another magic command\n");
            return ZEUS_ERR_INVALID_ARG;
        }
        ZeusStatus st = zeus_repl_eval(r, a, al, out);
        if (st == ZEUS_OK) {
            ZeusBuf tb;
            zeus_buf_init(&tb);
            if (out->stdout_str != NULL) {
                (void)zeus_buf_push_str(&tb, out->stdout_str);
                free(out->stdout_str);
            }
            mcol(&tb, col, M_DIM);
            (void)zeus_buf_push_str(&tb, "time: ");
            format_elapsed_pretty(out->elapsed_us, &tb);
            if (r->cfg.mode == ZEUS_REPL_INTERP && out->steps > 0u) {
                zeus_repl_buf_appendf(&tb, " (%llu bytecode steps)", (unsigned long long)out->steps);
            }
            mcol(&tb, col, M_RESET);
            (void)zeus_buf_push_u8(&tb, '\n');
            out->stdout_str = zeus_repl_buf_detach(&tb);
            out->suppress_timer = true;
        }
        return st;
    }

    if (strcmp(cmd, "ir") == 0) {
        zeus_buf_free(&b);
        out->suppress_timer = true;
        return cmd_ir(r, arg, out);
    }

    if (strcmp(cmd, "asm") == 0) {
        zeus_buf_free(&b);
        out->suppress_timer = true;
        return cmd_asm(r, arg, out);
    }

    if (strcmp(cmd, "ast") == 0) {
        zeus_buf_free(&b);
        out->suppress_timer = true;
        return cmd_ast(r, arg, out);
    }

    if (strcmp(cmd, "bench") == 0) {
        zeus_buf_free(&b);
        return cmd_bench(r, arg, out);
    }

    zeus_repl_buf_appendf(&b, "unknown command ':%s' (type :help for a list)\n", cmd);
    out->diag_str = zeus_repl_buf_detach(&b);
    return ZEUS_ERR_INVALID_ARG;
}
