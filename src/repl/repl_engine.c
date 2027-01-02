#include "repl/repl_internal.h"

#include "frontend/cpp.h"
#include "frontend/lexer.h"
#include "frontend/parser.h"
#include "ir/ir.h"
#include "opt/opt.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Compact, zero-disk-I/O in-memory prelude header (< 50 us parse time!) */
#define REPL_PRELUDE_TYPES \
    "#ifndef ZEUS_REPL_PRELUDE_INCLUDED\n" \
    "#define ZEUS_REPL_PRELUDE_INCLUDED\n" \
    "#ifndef __bool_true_false_are_defined\n" \
    "#define bool _Bool\n" \
    "#define true 1\n" \
    "#define false 0\n" \
    "#define __bool_true_false_are_defined 1\n" \
    "#endif\n" \
    "#ifndef NULL\n" \
    "#define NULL ((void *)0)\n" \
    "#endif\n" \
    "#ifndef offsetof\n" \
    "#define offsetof(type, member) __builtin_offsetof(type, member)\n" \
    "#endif\n" \
    "#if !defined(_STDDEF_H) && !defined(__STDDEF_H) && !defined(_SIZE_T) && !defined(__size_t_defined)\n" \
    "typedef __SIZE_TYPE__ size_t;\n" \
    "typedef __PTRDIFF_TYPE__ ptrdiff_t;\n" \
    "#define _SIZE_T\n" \
    "#define __size_t_defined\n" \
    "#endif\n" \
    "#if !defined(_STDINT_H) && !defined(_STDINT_H_) && !defined(__STDINT_H)\n" \
    "typedef signed char int8_t;\n" \
    "typedef short int16_t;\n" \
    "typedef int int32_t;\n" \
    "typedef long long int64_t;\n" \
    "typedef unsigned char uint8_t;\n" \
    "typedef unsigned short uint16_t;\n" \
    "typedef unsigned int uint32_t;\n" \
    "typedef unsigned long long uint64_t;\n" \
    "typedef __PTRDIFF_TYPE__ intptr_t;\n" \
    "typedef __SIZE_TYPE__ uintptr_t;\n" \
    "typedef long long intmax_t;\n" \
    "typedef unsigned long long uintmax_t;\n" \
    "#define _STDINT_H\n" \
    "#define _STDINT_H_\n" \
    "#endif\n" \
    "#ifndef INT_MAX\n" \
    "#define CHAR_BIT 8\n" \
    "#define INT_MAX 2147483647\n" \
    "#define INT_MIN (-2147483647 - 1)\n" \
    "#define UINT_MAX 4294967295U\n" \
    "#define LLONG_MAX 9223372036854775807LL\n" \
    "#define LLONG_MIN (-9223372036854775807LL - 1)\n" \
    "#define ULLONG_MAX 18446744073709551615ULL\n" \
    "#endif\n"

static const char REPL_PRELUDE_C11[] =
    REPL_PRELUDE_TYPES
    "#if !defined(EOF) && !defined(_STDIO_H_) && !defined(_STDIO_H)\n"
    "int printf(const char *fmt, ...);\n"
    "int snprintf(char *buf, size_t n, const char *fmt, ...);\n"
    "int puts(const char *s);\n"
    "int putchar(int c);\n"
    "#endif\n"
    "#if !defined(EXIT_SUCCESS) && !defined(_STDLIB_H_) && !defined(_STDLIB_H)\n"
    "void *malloc(size_t n);\n"
    "void *calloc(size_t nmemb, size_t size);\n"
    "void *realloc(void *ptr, size_t size);\n"
    "void free(void *ptr);\n"
    "int abs(int x);\n"
    "long labs(long x);\n"
    "long long llabs(long long x);\n"
    "int atoi(const char *s);\n"
    "long atol(const char *s);\n"
    "double atof(const char *s);\n"
    "void qsort(void *base, size_t nmemb, size_t size, int (*cmp)(const void *, const void *));\n"
    "void *bsearch(const void *key, const void *base, size_t nmemb, size_t size, int (*cmp)(const void *, const void *));\n"
    "#endif\n"
    "#if !defined(_STRING_H_) && !defined(_STRING_H) && !defined(memcpy)\n"
    "void *memcpy(void *dst, const void *src, size_t n);\n"
    "void *memmove(void *dst, const void *src, size_t n);\n"
    "void *memset(void *dst, int c, size_t n);\n"
    "int memcmp(const void *a, const void *b, size_t n);\n"
    "size_t strlen(const char *s);\n"
    "int strcmp(const char *a, const char *b);\n"
    "int strncmp(const char *a, const char *b, size_t n);\n"
    "char *strcpy(char *dst, const char *src);\n"
    "char *strncpy(char *dst, const char *src, size_t n);\n"
    "char *strchr(const char *s, int c);\n"
    "char *strstr(const char *haystack, const char *needle);\n"
    "#endif\n"
    "#if !defined(HUGE_VAL) && !defined(__MATH_H__) && !defined(_MATH_H)\n"
    "double sqrt(double x);\n"
    "float sqrtf(float x);\n"
    "double fabs(double x);\n"
    "float fabsf(float x);\n"
    "double sin(double x);\n"
    "double cos(double x);\n"
    "double tan(double x);\n"
    "double pow(double x, double y);\n"
    "double exp(double x);\n"
    "double log(double x);\n"
    "double log2(double x);\n"
    "double log10(double x);\n"
    "double floor(double x);\n"
    "double ceil(double x);\n"
    "double round(double x);\n"
    "double fmod(double x, double y);\n"
    "double atan2(double y, double x);\n"
    "double hypot(double x, double y);\n"
    "#endif\n"
    "#ifndef M_PI\n"
    "#define M_PI 3.14159265358979323846\n"
    "#endif\n"
    "#ifndef M_E\n"
    "#define M_E 2.71828182845904523536\n"
    "#endif\n"
    "#endif\n";

/* Safe C prelude omits unsafe/unannotated C string functions (strcpy/strncpy/atoi/etc.) */
static const char REPL_PRELUDE_SAFEC[] =
    REPL_PRELUDE_TYPES
    "#if !defined(EOF) && !defined(_STDIO_H_) && !defined(_STDIO_H)\n"
    "int printf(const char *fmt, ...);\n"
    "int puts(const char *s);\n"
    "int putchar(int c);\n"
    "#endif\n"
    "#if !defined(EXIT_SUCCESS) && !defined(_STDLIB_H_) && !defined(_STDLIB_H)\n"
    "int abs(int x);\n"
    "long labs(long x);\n"
    "long long llabs(long long x);\n"
    "#endif\n"
    "#if !defined(_STRING_H_) && !defined(_STRING_H) && !defined(memcpy)\n"
    "size_t strlen(const char *s);\n"
    "int strcmp(const char *a, const char *b);\n"
    "int strncmp(const char *a, const char *b, size_t n);\n"
    "#endif\n"
    "#if !defined(HUGE_VAL) && !defined(__MATH_H__) && !defined(_MATH_H)\n"
    "double sqrt(double x);\n"
    "float sqrtf(float x);\n"
    "double fabs(double x);\n"
    "float fabsf(float x);\n"
    "double sin(double x);\n"
    "double cos(double x);\n"
    "double tan(double x);\n"
    "double pow(double x, double y);\n"
    "double exp(double x);\n"
    "double log(double x);\n"
    "double log2(double x);\n"
    "double log10(double x);\n"
    "double floor(double x);\n"
    "double ceil(double x);\n"
    "double round(double x);\n"
    "double fmod(double x, double y);\n"
    "double atan2(double y, double x);\n"
    "double hypot(double x, double y);\n"
    "#endif\n"
    "#ifndef M_PI\n"
    "#define M_PI 3.14159265358979323846\n"
    "#endif\n"
    "#ifndef M_E\n"
    "#define M_E 2.71828182845904523536\n"
    "#endif\n"
    "#endif\n";

/* ---- Shared Utility Helpers ---- */

char *zeus_repl_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

char *zeus_repl_strndup(const char *s, size_t n) {
    if (s == NULL) { return NULL; }
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) {
        if (n > 0u) { memcpy(p, s, n); }
        p[n] = '\0';
    }
    return p;
}

uint64_t zeus_repl_now_us(void) {
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) == 0) { return 0u; }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

void zeus_repl_buf_appendf(ZeusBuf *buf, const char *fmt, ...) {
    char stack_tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack_tmp, sizeof(stack_tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) { return; }
    if ((size_t)n < sizeof(stack_tmp)) {
        (void)zeus_buf_push_bytes(buf, stack_tmp, (size_t)n);
        return;
    }
    char *heap_tmp = (char *)malloc((size_t)n + 1u);
    if (heap_tmp == NULL) { return; }
    va_start(ap, fmt);
    (void)vsnprintf(heap_tmp, (size_t)n + 1u, fmt, ap);
    va_end(ap);
    (void)zeus_buf_push_bytes(buf, heap_tmp, (size_t)n);
    free(heap_tmp);
}

char *zeus_repl_buf_detach(ZeusBuf *buf) {
    if (buf == NULL) { return NULL; }
    (void)zeus_buf_push_u8(buf, 0u);
    char *s = (char *)buf->data;
    buf->data = NULL;
    buf->len = 0u;
    buf->cap = 0u;
    return s;
}

static bool is_ident_start(char c) {
    return isalpha((unsigned char)c) || c == '_';
}

static bool is_ident_cont(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

/* ---- Session Heap Backing (Persists malloc/calloc/realloc/free across interp turns) ---- */

static ZeusStatus repl_host_malloc(ZeusContext *ctx, void *ud, const ZeusVal *args,
                                  size_t argc, ZeusVal *out_ret) {
    ZeusRepl *r = (ZeusRepl *)ud;
    if (r == NULL || argc < 1u) { return ZEUS_ERR_INVALID_ARG; }
    size_t sz = (size_t)args[0].u64;
    if (sz == 0u) { sz = 1u; }
    if (r->cfg.heap_limit > 0u &&
        (sz > r->cfg.heap_limit || r->heap_bytes_used > r->cfg.heap_limit - sz)) {
        if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
        return ZEUS_OK;
    }
    void *p = malloc(sz);
    if (p == NULL) {
        if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
        return ZEUS_OK;
    }
    if (r->heap_alloc_count == r->heap_alloc_cap) {
        size_t ncap = r->heap_alloc_cap == 0u ? 16u : r->heap_alloc_cap * 2u;
        ReplHeapAlloc *na = (ReplHeapAlloc *)realloc(r->heap_allocs, ncap * sizeof(ReplHeapAlloc));
        if (na == NULL) {
            free(p);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        r->heap_allocs = na;
        r->heap_alloc_cap = ncap;
    }
    r->heap_allocs[r->heap_alloc_count].ptr = p;
    r->heap_allocs[r->heap_alloc_count].size = sz;
    r->heap_alloc_count++;
    r->heap_bytes_used += sz;
    (void)zeus_interp_allow_host_region(ctx, p, sz, true);
    if (out_ret != NULL) { *out_ret = zeus_val_ptr(p); }
    return ZEUS_OK;
}

static ZeusStatus repl_host_calloc(ZeusContext *ctx, void *ud, const ZeusVal *args,
                                  size_t argc, ZeusVal *out_ret) {
    ZeusRepl *r = (ZeusRepl *)ud;
    if (r == NULL || argc < 2u) { return ZEUS_ERR_INVALID_ARG; }
    uint64_t a = args[0].u64;
    uint64_t b = args[1].u64;
    uint64_t tot = 0u;
    if (!zeus_mul_u64(a, b, &tot)) {
        if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
        return ZEUS_OK;
    }
    size_t sz = (size_t)tot;
    if (sz == 0u) { sz = 1u; }
    if (r->cfg.heap_limit > 0u &&
        (sz > r->cfg.heap_limit || r->heap_bytes_used > r->cfg.heap_limit - sz)) {
        if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
        return ZEUS_OK;
    }
    void *p = calloc(1u, sz);
    if (p == NULL) {
        if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
        return ZEUS_OK;
    }
    if (r->heap_alloc_count == r->heap_alloc_cap) {
        size_t ncap = r->heap_alloc_cap == 0u ? 16u : r->heap_alloc_cap * 2u;
        ReplHeapAlloc *na = (ReplHeapAlloc *)realloc(r->heap_allocs, ncap * sizeof(ReplHeapAlloc));
        if (na == NULL) {
            free(p);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        r->heap_allocs = na;
        r->heap_alloc_cap = ncap;
    }
    r->heap_allocs[r->heap_alloc_count].ptr = p;
    r->heap_allocs[r->heap_alloc_count].size = sz;
    r->heap_alloc_count++;
    r->heap_bytes_used += sz;
    (void)zeus_interp_allow_host_region(ctx, p, sz, true);
    if (out_ret != NULL) { *out_ret = zeus_val_ptr(p); }
    return ZEUS_OK;
}

static ZeusStatus repl_host_free(ZeusContext *ctx, void *ud, const ZeusVal *args,
                                size_t argc, ZeusVal *out_ret) {
    (void)out_ret;
    ZeusRepl *r = (ZeusRepl *)ud;
    if (r == NULL || argc < 1u) { return ZEUS_OK; }
    void *p = args[0].ptr;
    if (p == NULL) { return ZEUS_OK; }
    for (size_t i = 0u; i < r->heap_alloc_count; i++) {
        if (r->heap_allocs[i].ptr == p) {
            if (r->heap_bytes_used >= r->heap_allocs[i].size) {
                r->heap_bytes_used -= r->heap_allocs[i].size;
            }
            if (ctx != NULL) {
                (void)zeus_interp_revoke_host_region(ctx, p);
            }
            free(p);
            r->heap_allocs[i] = r->heap_allocs[r->heap_alloc_count - 1u];
            r->heap_alloc_count--;
            return ZEUS_OK;
        }
    }
    return ZEUS_OK;
}

static ZeusStatus repl_host_realloc(ZeusContext *ctx, void *ud, const ZeusVal *args,
                                   size_t argc, ZeusVal *out_ret) {
    ZeusRepl *r = (ZeusRepl *)ud;
    if (r == NULL || argc < 2u) { return ZEUS_ERR_INVALID_ARG; }
    void *oldp = args[0].ptr;
    size_t nsz = (size_t)args[1].u64;
    if (oldp == NULL) {
        ZeusVal a1 = zeus_val_u64((uint64_t)nsz);
        return repl_host_malloc(ctx, ud, &a1, 1u, out_ret);
    }
    if (nsz == 0u) {
        (void)repl_host_free(ctx, ud, args, 1u, NULL);
        if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
        return ZEUS_OK;
    }
    for (size_t i = 0u; i < r->heap_alloc_count; i++) {
        if (r->heap_allocs[i].ptr == oldp) {
            size_t osz = r->heap_allocs[i].size;
            size_t delta = nsz > osz ? (nsz - osz) : 0u;
            if (r->cfg.heap_limit > 0u && delta > 0u &&
                (delta > r->cfg.heap_limit || r->heap_bytes_used > r->cfg.heap_limit - delta)) {
                if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
                return ZEUS_OK;
            }
            if (ctx != NULL) {
                (void)zeus_interp_revoke_host_region(ctx, oldp);
            }
            void *np = realloc(oldp, nsz);
            if (np == NULL) {
                if (ctx != NULL) {
                    (void)zeus_interp_allow_host_region(ctx, oldp, osz, true);
                }
                if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
                return ZEUS_OK;
            }
            r->heap_allocs[i].ptr = np;
            r->heap_allocs[i].size = nsz;
            r->heap_bytes_used = (r->heap_bytes_used - osz) + nsz;
            (void)zeus_interp_allow_host_region(ctx, np, nsz, true);
            if (out_ret != NULL) { *out_ret = zeus_val_ptr(np); }
            return ZEUS_OK;
        }
    }
    if (out_ret != NULL) { *out_ret = zeus_val_ptr(NULL); }
    return ZEUS_OK;
}

/* ---- Snapshot / Undo Ring Management ---- */

static void free_var_slot(ReplVarSlot *v) {
    free(v->name);
    free(v->extern_decl);
    free(v->type_decl);
    free(v->source);
    free(v->storage);
    memset(v, 0, sizeof(*v));
}

static void free_decl_item(ReplDeclItem *d) {
    free(d->name);
    free(d->source);
    memset(d, 0, sizeof(*d));
}

static void free_snapshot(ReplSnapshot *sn) {
    for (size_t i = 0u; i < sn->preamble_count; i++) { free(sn->preambles[i]); }
    free(sn->preambles);
    for (size_t i = 0u; i < sn->decl_count; i++) { free_decl_item(&sn->decls[i]); }
    free(sn->decls);
    for (size_t i = 0u; i < sn->var_count; i++) { free_var_slot(&sn->vars[i]); }
    free(sn->vars);
    memset(sn, 0, sizeof(*sn));
}

static bool capture_snapshot(const ZeusRepl *r, ReplSnapshot *sn) {
    memset(sn, 0, sizeof(*sn));
    sn->anon_seq = r->anon_seq;
    sn->result_seq = r->result_seq;
    if (r->preamble_count > 0u) {
        sn->preambles = (char **)calloc(r->preamble_count, sizeof(char *));
        if (sn->preambles == NULL) { return false; }
        sn->preamble_count = r->preamble_count;
        for (size_t i = 0u; i < r->preamble_count; i++) {
            sn->preambles[i] = zeus_repl_strdup(r->preambles[i]);
            if (sn->preambles[i] == NULL) { free_snapshot(sn); return false; }
        }
    }
    if (r->decl_count > 0u) {
        sn->decls = (ReplDeclItem *)calloc(r->decl_count, sizeof(ReplDeclItem));
        if (sn->decls == NULL) { free_snapshot(sn); return false; }
        sn->decl_count = r->decl_count;
        for (size_t i = 0u; i < r->decl_count; i++) {
            sn->decls[i].name = zeus_repl_strdup(r->decls[i].name);
            sn->decls[i].source = zeus_repl_strdup(r->decls[i].source);
            sn->decls[i].is_func = r->decls[i].is_func;
            sn->decls[i].is_type = r->decls[i].is_type;
            if ((r->decls[i].name != NULL && sn->decls[i].name == NULL) ||
                (r->decls[i].source != NULL && sn->decls[i].source == NULL)) {
                free_snapshot(sn);
                return false;
            }
        }
    }
    if (r->var_count > 0u) {
        sn->vars = (ReplVarSlot *)calloc(r->var_count, sizeof(ReplVarSlot));
        if (sn->vars == NULL) { free_snapshot(sn); return false; }
        sn->var_count = r->var_count;
        for (size_t i = 0u; i < r->var_count; i++) {
            sn->vars[i].name = zeus_repl_strdup(r->vars[i].name);
            sn->vars[i].extern_decl = zeus_repl_strdup(r->vars[i].extern_decl);
            sn->vars[i].type_decl = zeus_repl_strdup(r->vars[i].type_decl);
            sn->vars[i].source = zeus_repl_strdup(r->vars[i].source);
            sn->vars[i].size = r->vars[i].size;
            sn->vars[i].align = r->vars[i].align;
            sn->vars[i].decl_name_off = r->vars[i].decl_name_off;
            sn->vars[i].is_result_var = r->vars[i].is_result_var;
            size_t alloc_sz = r->vars[i].size > 16u ? r->vars[i].size : 16u;
            sn->vars[i].storage = (uint8_t *)calloc(1u, alloc_sz);
            if ((r->vars[i].name != NULL && sn->vars[i].name == NULL) ||
                (r->vars[i].extern_decl != NULL && sn->vars[i].extern_decl == NULL) ||
                (r->vars[i].type_decl != NULL && sn->vars[i].type_decl == NULL) ||
                (r->vars[i].source != NULL && sn->vars[i].source == NULL) ||
                sn->vars[i].storage == NULL) {
                free_snapshot(sn);
                return false;
            }
            if (r->vars[i].storage != NULL) {
                memcpy(sn->vars[i].storage, r->vars[i].storage, alloc_sz);
            }
        }
    }
    return true;
}

static bool push_undo_snapshot(ZeusRepl *r) {
    if (r == NULL || r->suppress_undo) { return false; }
    ReplSnapshot sn;
    if (!capture_snapshot(r, &sn)) { return false; }
    if (r->undo_count == ZEUS_REPL_UNDO_MAX) {
        free_snapshot(&r->undo_ring[0]);
        memmove(&r->undo_ring[0], &r->undo_ring[1],
                (ZEUS_REPL_UNDO_MAX - 1u) * sizeof(ReplSnapshot));
        r->undo_count--;
    }
    r->undo_ring[r->undo_count++] = sn;
    return true;
}

static void discard_top_undo(ZeusRepl *r) {
    if (r->undo_count > 0u) {
        r->undo_count--;
        free_snapshot(&r->undo_ring[r->undo_count]);
    }
}

static void clear_session_data(ZeusRepl *r) {
    for (size_t i = 0u; i < r->preamble_count; i++) { free(r->preambles[i]); }
    free(r->preambles);
    r->preambles = NULL;
    r->preamble_count = 0u;
    r->preamble_cap = 0u;

    for (size_t i = 0u; i < r->decl_count; i++) { free_decl_item(&r->decls[i]); }
    free(r->decls);
    r->decls = NULL;
    r->decl_count = 0u;
    r->decl_cap = 0u;

    for (size_t i = 0u; i < r->var_count; i++) { free_var_slot(&r->vars[i]); }
    free(r->vars);
    r->vars = NULL;
    r->var_count = 0u;
    r->var_cap = 0u;

    r->anon_seq = 0u;
    r->result_seq = 0u;
    r->meta_valid = false;
}

static void restore_snapshot(ZeusRepl *r, ReplSnapshot *sn) {
    clear_session_data(r);
    r->preambles = sn->preambles;
    r->preamble_count = sn->preamble_count;
    r->preamble_cap = sn->preamble_count;
    r->decls = sn->decls;
    r->decl_count = sn->decl_count;
    r->decl_cap = sn->decl_count;
    r->vars = sn->vars;
    r->var_count = sn->var_count;
    r->var_cap = sn->var_count;
    r->anon_seq = sn->anon_seq;
    r->result_seq = sn->result_seq;
    memset(sn, 0, sizeof(*sn));
    r->meta_valid = false;
}

/* ---- Configuration & Lifecycle ---- */

ZeusReplConfig zeus_repl_config_default(void) {
    ZeusReplConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = ZEUS_REPL_INTERP;
    cfg.opt_level = ZEUS_OPT_O2;
    cfg.safec_enabled = false;
    cfg.safec_bounds_mode = ZEUS_SAFEC_BOUNDS_RUNTIME;
    cfg.sandbox_flags = ZEUS_SANDBOX_NONE;
    cfg.step_limit = 5000000ULL;
    cfg.heap_limit = 64u * 1024u * 1024u;
    cfg.stack_limit = 1u * 1024u * 1024u;
    cfg.call_depth_limit = 256u;
    cfg.color_enabled = false;
    cfg.preload_libc = true;
    cfg.timer_mode = ZEUS_REPL_TIMER_AUTO;
    return cfg;
}

ZeusRepl *zeus_repl_new(const ZeusReplConfig *cfg) {
    ZeusRepl *r = (ZeusRepl *)calloc(1u, sizeof(ZeusRepl));
    if (r == NULL) { return NULL; }
    r->cfg = (cfg != NULL) ? *cfg : zeus_repl_config_default();
#if defined(ZEUS_INTERP_ONLY)
    r->cfg.mode = ZEUS_REPL_INTERP;
#endif
    if (r->cfg.step_limit == 0u) { r->cfg.step_limit = 5000000ULL; }
    if (r->cfg.stack_limit == 0u) { r->cfg.stack_limit = 1u * 1024u * 1024u; }
    if (r->cfg.call_depth_limit == 0u) { r->cfg.call_depth_limit = 256u; }
    r->target = zeus_target_get(ZEUS_TARGET_HOST);
    zeus_arena_init(&r->str_arena, 4096u);
    zeus_arena_init(&r->meta_arena, 4096u);
    zeus_interner_init(&r->meta_interner, &r->meta_arena);
    return r;
}

void zeus_repl_free(ZeusRepl *r) {
    if (r == NULL) { return; }
    clear_session_data(r);
    for (size_t i = 0u; i < r->undo_count; i++) {
        free_snapshot(&r->undo_ring[i]);
    }
    for (size_t i = 0u; i < r->heap_alloc_count; i++) {
        free(r->heap_allocs[i].ptr);
    }
    free(r->heap_allocs);
    free(r->str_regions);
    free(r->str_region_lens);
    zeus_arena_free(&r->str_arena);

    for (size_t i = 0u; i < r->inc_path_count; i++) { free(r->inc_paths[i]); }
    free(r->inc_paths);
    for (size_t i = 0u; i < r->virt_hdr_count; i++) {
        free(r->virt_hdrs[i].name);
        free(r->virt_hdrs[i].src);
    }
    free(r->virt_hdrs);
    for (size_t i = 0u; i < r->host_sym_count; i++) { free(r->host_syms[i].name); }
    free(r->host_syms);
    for (size_t i = 0u; i < r->host_fn_count; i++) { free(r->host_fns[i].name); }
    free(r->host_fns);
    free(r->last_err);
    free(r->last_loaded_file);

    zeus_interner_free(&r->meta_interner);
    zeus_arena_free(&r->meta_arena);
    if (r->tag_arena_init) {
        zeus_interner_free(&r->tag_interner);
        zeus_arena_free(&r->tag_arena);
        r->tag_arena_init = false;
    }
    free(r);
}

void zeus_repl_result_free(ZeusReplResult *res) {
    if (res == NULL) { return; }
    free(res->value_str);
    free(res->type_str);
    free(res->stdout_str);
    free(res->diag_str);
    memset(res, 0, sizeof(*res));
}

void zeus_repl_interrupt(ZeusRepl *r) {
    if (r != NULL) { r->interrupted = 1; }
}

void zeus_repl_clear_interrupt(ZeusRepl *r) {
    if (r != NULL) { r->interrupted = 0; }
}

/* ---- Settings & Host Integration ---- */

ZeusStatus zeus_repl_add_include_path(ZeusRepl *r, const char *path) {
    if (r == NULL || path == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (r->inc_path_count == r->inc_path_cap) {
        size_t nc = r->inc_path_cap == 0u ? 8u : r->inc_path_cap * 2u;
        char **np = (char **)realloc(r->inc_paths, nc * sizeof(char *));
        if (np == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        r->inc_paths = np;
        r->inc_path_cap = nc;
    }
    r->inc_paths[r->inc_path_count++] = zeus_repl_strdup(path);
    return ZEUS_OK;
}

ZeusStatus zeus_repl_add_virtual_header(ZeusRepl *r, const char *name, const char *src, size_t len) {
    if (r == NULL || name == NULL || src == NULL) { return ZEUS_ERR_INVALID_ARG; }
    for (size_t i = 0u; i < r->virt_hdr_count; i++) {
        if (strcmp(r->virt_hdrs[i].name, name) == 0) {
            free(r->virt_hdrs[i].src);
            r->virt_hdrs[i].src = zeus_repl_strndup(src, len);
            r->virt_hdrs[i].len = len;
            return ZEUS_OK;
        }
    }
    if (r->virt_hdr_count == r->virt_hdr_cap) {
        size_t nc = r->virt_hdr_cap == 0u ? 8u : r->virt_hdr_cap * 2u;
        ReplVirtHdr *nv = (ReplVirtHdr *)realloc(r->virt_hdrs, nc * sizeof(ReplVirtHdr));
        if (nv == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        r->virt_hdrs = nv;
        r->virt_hdr_cap = nc;
    }
    r->virt_hdrs[r->virt_hdr_count].name = zeus_repl_strdup(name);
    r->virt_hdrs[r->virt_hdr_count].src = zeus_repl_strndup(src, len);
    r->virt_hdrs[r->virt_hdr_count].len = len;
    r->virt_hdr_count++;
    return ZEUS_OK;
}

ZeusStatus zeus_repl_add_host_symbol(ZeusRepl *r, const char *name, void *addr) {
    if (r == NULL || name == NULL) { return ZEUS_ERR_INVALID_ARG; }
    for (size_t i = 0u; i < r->host_sym_count; i++) {
        if (strcmp(r->host_syms[i].name, name) == 0) {
            r->host_syms[i].addr = addr;
            return ZEUS_OK;
        }
    }
    if (r->host_sym_count == r->host_sym_cap) {
        size_t nc = r->host_sym_cap == 0u ? 8u : r->host_sym_cap * 2u;
        ReplHostSym *ns = (ReplHostSym *)realloc(r->host_syms, nc * sizeof(ReplHostSym));
        if (ns == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        r->host_syms = ns;
        r->host_sym_cap = nc;
    }
    r->host_syms[r->host_sym_count].name = zeus_repl_strdup(name);
    r->host_syms[r->host_sym_count].addr = addr;
    r->host_sym_count++;
    return ZEUS_OK;
}

ZeusStatus zeus_repl_add_host_fn(ZeusRepl *r, const char *name, ZeusInterpHostFn fn, void *userdata) {
    if (r == NULL || name == NULL || fn == NULL) { return ZEUS_ERR_INVALID_ARG; }
    for (size_t i = 0u; i < r->host_fn_count; i++) {
        if (strcmp(r->host_fns[i].name, name) == 0) {
            r->host_fns[i].fn = fn;
            r->host_fns[i].userdata = userdata;
            return ZEUS_OK;
        }
    }
    if (r->host_fn_count == r->host_fn_cap) {
        size_t nc = r->host_fn_cap == 0u ? 8u : r->host_fn_cap * 2u;
        ReplHostFn *nf = (ReplHostFn *)realloc(r->host_fns, nc * sizeof(ReplHostFn));
        if (nf == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        r->host_fns = nf;
        r->host_fn_cap = nc;
    }
    r->host_fns[r->host_fn_count].name = zeus_repl_strdup(name);
    r->host_fns[r->host_fn_count].fn = fn;
    r->host_fns[r->host_fn_count].userdata = userdata;
    r->host_fn_count++;
    return ZEUS_OK;
}

ZeusReplMode zeus_repl_get_mode(const ZeusRepl *r) {
    return r != NULL ? r->cfg.mode : ZEUS_REPL_INTERP;
}

ZeusStatus zeus_repl_set_mode(ZeusRepl *r, ZeusReplMode mode) {
    if (r == NULL) { return ZEUS_ERR_INVALID_ARG; }
#if defined(ZEUS_INTERP_ONLY)
    if (mode == ZEUS_REPL_JIT) { return ZEUS_ERR_UNSUPPORTED; }
#endif
    r->cfg.mode = mode;
    return ZEUS_OK;
}

bool zeus_repl_get_safec(const ZeusRepl *r) {
    return r != NULL && r->cfg.safec_enabled;
}

ZeusSafeCBoundsMode zeus_repl_get_safec_bounds(const ZeusRepl *r) {
    return r != NULL ? r->cfg.safec_bounds_mode : ZEUS_SAFEC_BOUNDS_RUNTIME;
}

void zeus_repl_set_safec(ZeusRepl *r, bool enable, ZeusSafeCBoundsMode bounds) {
    if (r == NULL) { return; }
    r->cfg.safec_enabled = enable;
    if (bounds != ZEUS_SAFEC_BOUNDS_DEFAULT) { r->cfg.safec_bounds_mode = bounds; }
    r->meta_valid = false;
}

ZeusOptLevel zeus_repl_get_opt_level(const ZeusRepl *r) {
    return r != NULL ? r->cfg.opt_level : ZEUS_OPT_O2;
}

void zeus_repl_set_opt_level(ZeusRepl *r, ZeusOptLevel level) {
    if (r != NULL) { r->cfg.opt_level = level; }
}

ZeusReplTimerMode zeus_repl_get_timer_mode(const ZeusRepl *r) {
    return r != NULL ? r->cfg.timer_mode : ZEUS_REPL_TIMER_AUTO;
}

void zeus_repl_set_timer_mode(ZeusRepl *r, ZeusReplTimerMode mode) {
    if (r != NULL) { r->cfg.timer_mode = mode; }
}

bool zeus_repl_get_color(const ZeusRepl *r) {
    return r != NULL && r->cfg.color_enabled;
}

void zeus_repl_set_color(ZeusRepl *r, bool enable) {
    if (r != NULL) { r->cfg.color_enabled = enable; }
}

/* ---- Input Completeness & Auto-Indentation ---- */

ZeusReplIncomplete zeus_repl_check_complete(const ZeusRepl *r, const char *src, size_t len) {
    (void)r;
    if (src == NULL || len == 0u) { return ZEUS_REPL_COMPLETE; }

    /* Single-line magic commands are always complete unless trailing backslash */
    size_t s0 = 0u;
    while (s0 < len && (src[s0] == ' ' || src[s0] == '\t')) { s0++; }
    if (s0 < len && (src[s0] == ':' || src[s0] == '\\')) {
        if (len > 0u && src[len - 1u] == '\\') {
            return ZEUS_REPL_INCOMPLETE_CONTINUATION;
        }
        return ZEUS_REPL_COMPLETE;
    }

    int braces = 0;
    int parens = 0;
    int brackets = 0;
    bool in_str = false;
    bool in_chr = false;
    bool in_block_comment = false;
    bool in_line_comment = false;
    char last_sig = '\0';
    char prev_sig = '\0';

    for (size_t i = 0u; i < len; i++) {
        char c = src[i];
        char next = (i + 1u < len) ? src[i + 1u] : '\0';

        if (in_line_comment) {
            if (c == '\n') { in_line_comment = false; }
            continue;
        }
        if (in_block_comment) {
            if (c == '*' && next == '/') {
                in_block_comment = false;
                i++;
            }
            continue;
        }
        if (in_str) {
            if (c == '\\' && i + 1u < len) { i++; continue; }
            if (c == '"') { in_str = false; prev_sig = last_sig; last_sig = '"'; }
            continue;
        }
        if (in_chr) {
            if (c == '\\' && i + 1u < len) { i++; continue; }
            if (c == '\'') { in_chr = false; prev_sig = last_sig; last_sig = '\''; }
            continue;
        }

        if (c == '/' && next == '/') { in_line_comment = true; i++; continue; }
        if (c == '/' && next == '*') { in_block_comment = true; i++; continue; }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }

        if (c == '{') { braces++; }
        else if (c == '}') { if (braces > 0) { braces--; } }
        else if (c == '(') { parens++; }
        else if (c == ')') { if (parens > 0) { parens--; } }
        else if (c == '[') { brackets++; }
        else if (c == ']') { if (brackets > 0) { brackets--; } }

        if (!isspace((unsigned char)c)) {
            prev_sig = last_sig;
            last_sig = c;
        }
    }

    if (in_block_comment) { return ZEUS_REPL_INCOMPLETE_COMMENT; }
    if (in_str || in_chr) { return ZEUS_REPL_INCOMPLETE_STRING; }
    if (braces > 0) { return ZEUS_REPL_INCOMPLETE_BRACE; }
    if (parens > 0) { return ZEUS_REPL_INCOMPLETE_PAREN; }
    if (brackets > 0) { return ZEUS_REPL_INCOMPLETE_BRACKET; }

    /* Trailing line continuation backslash */
    size_t end = len;
    while (end > 0u && (src[end - 1u] == ' ' || src[end - 1u] == '\t' || src[end - 1u] == '\r')) {
        end--;
    }
    if (end > 0u && src[end - 1u] == '\\') {
        return ZEUS_REPL_INCOMPLETE_CONTINUATION;
    }

    /* Preprocessor directive lines don't trigger operator continuation */
    if (s0 < len && src[s0] == '#') { return ZEUS_REPL_COMPLETE; }

    /* Trailing binary operator (ignore ++ / -- / ? introspection suffix) */
    if (last_sig == ',' || last_sig == '=' || last_sig == '&' || last_sig == '|' ||
        last_sig == '^' || last_sig == '*' || last_sig == '/' || last_sig == '%' ||
        last_sig == '<' || last_sig == '>') {
        return ZEUS_REPL_INCOMPLETE_OPERATOR;
    }
    if ((last_sig == '+' && prev_sig != '+') || (last_sig == '-' && prev_sig != '-')) {
        return ZEUS_REPL_INCOMPLETE_OPERATOR;
    }
    return ZEUS_REPL_COMPLETE;
}

size_t zeus_repl_indent_level(const char *src, size_t len) {
    if (src == NULL || len == 0u) { return 0u; }
    size_t depth = 0u;
    bool in_str = false, in_chr = false, in_bc = false, in_lc = false;
    for (size_t i = 0u; i < len; i++) {
        char c = src[i];
        char next = (i + 1u < len) ? src[i + 1u] : '\0';
        if (in_lc) { if (c == '\n') { in_lc = false; } continue; }
        if (in_bc) { if (c == '*' && next == '/') { in_bc = false; i++; } continue; }
        if (in_str) { if (c == '\\' && i + 1u < len) { i++; continue; } if (c == '"') { in_str = false; } continue; }
        if (in_chr) { if (c == '\\' && i + 1u < len) { i++; continue; } if (c == '\'') { in_chr = false; } continue; }
        if (c == '/' && next == '/') { in_lc = true; i++; continue; }
        if (c == '/' && next == '*') { in_bc = true; i++; continue; }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }
        if (c == '{') { depth++; }
        else if (c == '}' && depth > 0u) { depth--; }
    }
    return depth;
}

/* ---- Session Preamble Builder & ZeusContext Factory ---- */

static void build_preamble_multi(const ZeusRepl *r, ZeusBuf *out,
                                 const char *const *exclude_vars, size_t exclude_var_count,
                                 const char *exclude_type_decl, const char *exclude_func_decl) {
    /* 1. User preprocessor directives (#include, #define, #undef, #pragma) first so
     *    user <stdio.h> etc. take precedence over our guarded fast prelude */
    for (size_t i = 0u; i < r->preamble_count; i++) {
        (void)zeus_buf_push_str(out, r->preambles[i]);
        (void)zeus_buf_push_u8(out, '\n');
    }
    /* 2. Fast in-memory prelude header (0 disk I/O) */
    if (r->cfg.preload_libc && (r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_DEFAULT_LIBC) == 0u) {
        (void)zeus_buf_push_str(out, "#include <zeus_repl_prelude.h>\n");
    } else {
        (void)zeus_buf_push_str(out,
                               "#include <stdint.h>\n#include <stddef.h>\n"
                               "#include <stdbool.h>\n#include <limits.h>\n");
    }
    /* 3. Type declarations first (so variables and function prototypes can reference them) */
    for (size_t i = 0u; i < r->decl_count; i++) {
        if (r->decls[i].is_type) {
            if (exclude_type_decl != NULL && exclude_type_decl[0] != '\0' &&
                r->decls[i].name != NULL && strcmp(r->decls[i].name, exclude_type_decl) == 0) {
                continue;
            }
            (void)zeus_buf_push_str(out, r->decls[i].source);
            (void)zeus_buf_push_u8(out, '\n');
        }
    }
    /* 4. Persistent session variable externs (tagged with <repl-vars> so single-threaded
     *    interactive REPL state is exempted from Safe C [SC0024] mutable-global ban while
     *    retaining full Safe C bounds/null/ownership checking on every use!) */
    bool emitted_repl_var = false;
    for (size_t i = 0u; i < r->var_count; i++) {
        bool excl = false;
        for (size_t ei = 0u; ei < exclude_var_count; ei++) {
            if (exclude_vars[ei] != NULL && strcmp(r->vars[i].name, exclude_vars[ei]) == 0) {
                excl = true;
                break;
            }
        }
        if (excl) { continue; }
        if (!emitted_repl_var) {
            (void)zeus_buf_push_str(out, "#line 1 \"<repl-vars>\"\n");
            emitted_repl_var = true;
        }
        (void)zeus_buf_push_str(out, r->vars[i].extern_decl);
        (void)zeus_buf_push_u8(out, '\n');
    }
    if (emitted_repl_var) {
        (void)zeus_buf_push_str(out, "#line 1 \"<session>\"\n");
    }
    /* 5. Session functions (can reference both types and persistent variables!) */
    for (size_t i = 0u; i < r->decl_count; i++) {
        if (!r->decls[i].is_type) {
            if (exclude_func_decl != NULL && exclude_func_decl[0] != '\0' &&
                r->decls[i].name != NULL && strcmp(r->decls[i].name, exclude_func_decl) == 0) {
                continue;
            }
            (void)zeus_buf_push_str(out, r->decls[i].source);
            (void)zeus_buf_push_u8(out, '\n');
        }
    }
}

static void build_preamble_ex(const ZeusRepl *r, ZeusBuf *out,
                              const char *exclude_var,
                              const char *exclude_type_decl,
                              const char *exclude_func_decl) {
    if (exclude_var != NULL) {
        build_preamble_multi(r, out, &exclude_var, 1u, exclude_type_decl, exclude_func_decl);
    } else {
        build_preamble_multi(r, out, NULL, 0u, exclude_type_decl, exclude_func_decl);
    }
}

void zeus_repl_build_preamble(const ZeusRepl *r, ZeusBuf *out, const char *exclude_var) {
    build_preamble_ex(r, out, exclude_var, NULL, NULL);
}

static void repl_add_host_sys_includes(const ZeusRepl *r, const char **arr, size_t *idx, size_t cap) {
    if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_FS_INCLUDES) != 0u) { return; }
    if (r->target == NULL) { return; }
    if (r->target->obj_format == ZEUS_OBJ_MACHO) {
        static const char *const k_sdk[] = {
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include",
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include"
        };
        for (size_t i = 0u; i < 2u; i++) {
            if (*idx < cap) { arr[(*idx)++] = k_sdk[i]; }
        }
    } else if (r->target->obj_format == ZEUS_OBJ_ELF) {
        if (r->target->arch == ZEUS_ARCH_ARM64 && *idx < cap) {
            arr[(*idx)++] = "/usr/include/aarch64-linux-gnu";
        } else if (r->target->arch == ZEUS_ARCH_X86_64 && *idx < cap) {
            arr[(*idx)++] = "/usr/include/x86_64-linux-gnu";
        }
        if (*idx < cap) { arr[(*idx)++] = "/usr/local/include"; }
        if (*idx < cap) { arr[(*idx)++] = "/usr/include"; }
    }
}

ZeusContext *zeus_repl_make_ctx(ZeusRepl *r, ZeusBuf *stdout_cap) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return NULL; }
    (void)zeus_set_opt_level(ctx, r->cfg.opt_level);
    zeus_set_sandbox(ctx, r->cfg.sandbox_flags);
    if (r->cfg.safec_enabled) {
        uint32_t sf = ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_NO_UNUSED_WARN;
        if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_FORBID_UNSAFE) != 0u) {
            sf |= ZEUS_SAFEC_FORBID_UNSAFE;
        }
        zeus_set_safe_c(ctx, sf, r->cfg.safec_bounds_mode);
    }
    zeus_interp_set_step_limit(ctx, r->cfg.step_limit);
    if (r->cfg.heap_limit > 0u) { zeus_interp_set_heap_limit(ctx, r->cfg.heap_limit); }
    zeus_interp_set_stack_limit(ctx, r->cfg.stack_limit);
    zeus_interp_set_call_depth_limit(ctx, r->cfg.call_depth_limit);
    zeus_set_color_mode(ctx, r->cfg.color_enabled ? ZEUS_COLOR_ALWAYS : ZEUS_COLOR_NEVER);

    /* Wire interrupt flag and optional stdout capture directly into interp module */
    ctx->interp.interrupt_flag = &r->interrupted;
    ctx->interp.stdout_capture = stdout_cap;

    /* Register fast in-memory prelude header */
    const char *prelude = r->cfg.safec_enabled ? REPL_PRELUDE_SAFEC : REPL_PRELUDE_C11;
    (void)zeus_add_virtual_header(ctx, "zeus_repl_prelude.h", prelude, strlen(prelude));

    /* Include paths & virtual headers */
    for (size_t i = 0u; i < r->inc_path_count; i++) {
        (void)zeus_add_include_path(ctx, r->inc_paths[i]);
    }
    {
        const char *sys_inc[8];
        size_t n_sys = 0u;
        repl_add_host_sys_includes(r, sys_inc, &n_sys, 8u);
        for (size_t i = 0u; i < n_sys; i++) {
            (void)zeus_add_system_include_path(ctx, sys_inc[i]);
        }
    }
    for (size_t i = 0u; i < r->virt_hdr_count; i++) {
        (void)zeus_add_virtual_header(ctx, r->virt_hdrs[i].name,
                                     r->virt_hdrs[i].src, r->virt_hdrs[i].len);
    }
    /* User host symbols & FFI functions */
    for (size_t i = 0u; i < r->host_sym_count; i++) {
        (void)zeus_add_symbol(ctx, r->host_syms[i].name, r->host_syms[i].addr);
    }
    for (size_t i = 0u; i < r->host_fn_count; i++) {
        (void)zeus_interp_add_host_fn(ctx, r->host_fns[i].name,
                                     r->host_fns[i].fn, r->host_fns[i].userdata);
    }
    /* Persistent session heap overrides (unless sandbox forbids default libc) */
    if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_DEFAULT_LIBC) == 0u) {
        (void)zeus_interp_add_host_fn(ctx, "malloc", repl_host_malloc, r);
        (void)zeus_interp_add_host_fn(ctx, "calloc", repl_host_calloc, r);
        (void)zeus_interp_add_host_fn(ctx, "realloc", repl_host_realloc, r);
        (void)zeus_interp_add_host_fn(ctx, "free", repl_host_free, r);
    }
    /* Bind persistent session variable backing buffers */
    for (size_t i = 0u; i < r->var_count; i++) {
        size_t reg_sz = r->vars[i].size > 16u ? r->vars[i].size : 16u;
        (void)zeus_add_symbol(ctx, r->vars[i].name, r->vars[i].storage);
        (void)zeus_interp_allow_host_region(ctx, r->vars[i].storage, reg_sz, true);
    }
    /* Allow all persistent string regions & live session heap regions */
    for (size_t i = 0u; i < r->str_region_count; i++) {
        (void)zeus_interp_allow_host_region(ctx, r->str_regions[i], r->str_region_lens[i], false);
    }
    for (size_t i = 0u; i < r->heap_alloc_count; i++) {
        (void)zeus_interp_allow_host_region(ctx, r->heap_allocs[i].ptr, r->heap_allocs[i].size, true);
    }
    return ctx;
}

/* ---- AST Parsing Helper ---- */

static bool parse_snippet_ast_ex(ZeusRepl *r, const char *extra_src, size_t extra_len,
                                 const char *exclude_var,
                                 const char *exclude_type_decl, const char *exclude_func_decl,
                                 ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                 ZeusProgram *out_prog, const char *user_src_for_diag) {
    ZeusBuf full;
    zeus_buf_init(&full);
    build_preamble_ex(r, &full, exclude_var, exclude_type_decl, exclude_func_decl);
    if (extra_src != NULL && extra_len > 0u) {
        (void)zeus_buf_push_bytes(&full, extra_src, extra_len);
        (void)zeus_buf_push_u8(&full, '\n');
    }
    (void)zeus_buf_push_u8(&full, 0u);

    if (user_src_for_diag != NULL) {
        zeus_diag_register_source(diags, "<repl>", user_src_for_diag, strlen(user_src_for_diag));
    }

    ZeusArena cpp_arena;
    zeus_arena_init(&cpp_arena, 16u * 1024u);

    /* Build CPP options */
    ZeusCppOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.no_fs_includes = (r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_FS_INCLUDES) != 0u;
    opts.safec_mode = r->cfg.safec_enabled;

    size_t n_inc = r->inc_path_count + 8u;
    const char **inc_arr = (const char **)zeus_arena_alloc(&cpp_arena, n_inc * sizeof(const char *));
    size_t idx = 0u;
    for (size_t i = 0u; i < r->inc_path_count; i++) { inc_arr[idx++] = r->inc_paths[i]; }
    opts.user_include_count = idx;
#ifdef ZEUS_BUILTIN_INCLUDE_DIR
    if (!opts.no_fs_includes) { inc_arr[idx++] = ZEUS_BUILTIN_INCLUDE_DIR; }
#endif
    repl_add_host_sys_includes(r, inc_arr, &idx, n_inc);
    opts.include_paths = inc_arr;
    opts.include_path_count = idx;

    /* Force-include embedded safec.h when Safe C is active */
    const char *fi_safec[1];
    if (r->cfg.safec_enabled) {
        fi_safec[0] = "safec.h";
        opts.force_includes = fi_safec;
        opts.force_include_count = 1u;
    }

    size_t n_vh = r->virt_hdr_count + 1u;
    ZeusCppVirtualHeader *vh_arr = (ZeusCppVirtualHeader *)zeus_arena_alloc(
        &cpp_arena, n_vh * sizeof(ZeusCppVirtualHeader));
    const char *prelude = r->cfg.safec_enabled ? REPL_PRELUDE_SAFEC : REPL_PRELUDE_C11;
    vh_arr[0].name = "zeus_repl_prelude.h";
    vh_arr[0].src = prelude;
    vh_arr[0].len = strlen(prelude);
    for (size_t i = 0u; i < r->virt_hdr_count; i++) {
        vh_arr[1u + i].name = r->virt_hdrs[i].name;
        vh_arr[1u + i].src = r->virt_hdrs[i].src;
        vh_arr[1u + i].len = r->virt_hdrs[i].len;
    }
    opts.virtual_headers = vh_arr;
    opts.virtual_header_count = n_vh;

    ZeusTokenList tokens;
    bool ok = zeus_preprocess("<session>", (const char *)full.data, full.len - 1u,
                             r->target, &opts, &cpp_arena, interner, diags, &tokens);
    if (ok) {
        for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
            if (tokens.files[fi] != NULL) {
                tokens.files[fi] = zeus_intern(interner, tokens.files[fi]).ptr;
            }
        }
        ok = zeus_parse_ex(&tokens, r->target, arena, interner, diags,
                          r->cfg.safec_enabled, out_prog);
    }
    zeus_token_list_free(&tokens);
    zeus_arena_free(&cpp_arena);
    zeus_buf_free(&full);
    return ok && diags->error_count == 0u;
}

bool zeus_repl_parse_snippet_ast(ZeusRepl *r, const char *extra_src, size_t extra_len,
                                ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                ZeusProgram *out_prog, const char *user_src_for_diag) {
    return parse_snippet_ast_ex(r, extra_src, extra_len, NULL, NULL, NULL,
                                arena, interner, diags, out_prog, user_src_for_diag);
}

bool zeus_repl_ensure_meta(ZeusRepl *r) {
    if (r == NULL) { return false; }
    if (r->meta_valid) { return true; }
    zeus_interner_free(&r->meta_interner);
    zeus_arena_reset(&r->meta_arena);
    zeus_interner_init(&r->meta_interner, &r->meta_arena);
    memset(&r->meta_prog, 0, sizeof(r->meta_prog));
    ZeusDiagList diags;
    zeus_diag_init(&diags, &r->meta_arena);
    bool ok = zeus_repl_parse_snippet_ast(r, NULL, 0u, &r->meta_arena,
                                         &r->meta_interner, &diags, &r->meta_prog, NULL);
    zeus_diag_free(&diags);
    r->meta_valid = ok;
    return ok;
}

const ZeusType *zeus_repl_find_var_type(ZeusRepl *r, const char *name) {
    if (!zeus_repl_ensure_meta(r) || name == NULL) { return NULL; }
    for (const ZeusGlobal *g = r->meta_prog.globals; g != NULL; g = g->next) {
        if (g->name.ptr != NULL && strcmp(g->name.ptr, name) == 0) {
            return g->type;
        }
    }
    return NULL;
}

const ZeusFunc *zeus_repl_find_func(ZeusRepl *r, const char *name) {
    if (!zeus_repl_ensure_meta(r) || name == NULL) { return NULL; }
    for (const ZeusFunc *f = r->meta_prog.funcs; f != NULL; f = f->next) {
        if (f->name.ptr != NULL && strcmp(f->name.ptr, name) == 0) {
            return f;
        }
    }
    return NULL;
}

const ZeusType *zeus_repl_find_tag_type(ZeusRepl *r, const char *name) {
    if (r == NULL || name == NULL) { return NULL; }
    /* Reset dedicated scratch arena on each call so repeated :types / <name>? never leak! */
    if (r->tag_arena_init) {
        zeus_interner_free(&r->tag_interner);
        zeus_arena_free(&r->tag_arena);
        r->tag_arena_init = false;
    }
    zeus_arena_init(&r->tag_arena, 8u * 1024u);
    zeus_interner_init(&r->tag_interner, &r->tag_arena);
    r->tag_arena_init = true;

    static const char *const prefixes[4] = { "", "struct ", "union ", "enum " };
    for (size_t i = 0u; i < 4u; i++) {
        char probe[256];
        int n = snprintf(probe, sizeof(probe), "extern %s%s __zeus_repl_ty_probe;",
                         prefixes[i], name);
        if (n <= 0 || (size_t)n >= sizeof(probe)) { continue; }
        ZeusDiagList diags;
        zeus_diag_init(&diags, &r->tag_arena);
        ZeusProgram prog;
        memset(&prog, 0, sizeof(prog));
        bool ok = zeus_repl_parse_snippet_ast(r, probe, (size_t)n, &r->tag_arena,
                                             &r->tag_interner, &diags, &prog, NULL);
        zeus_diag_free(&diags);
        if (ok) {
            for (const ZeusGlobal *g = prog.globals; g != NULL; g = g->next) {
                if (g->name.ptr != NULL && strcmp(g->name.ptr, "__zeus_repl_ty_probe") == 0) {
                    return g->type;
                }
            }
        }
    }
    return NULL;
}

static bool repl_ptr_in_span(uintptr_t p, const void *base, size_t len, size_t *out_avail) {
    if (base == NULL || len == 0u || p < (uintptr_t)base) { return false; }
    size_t off = (size_t)(p - (uintptr_t)base);
    if (off >= len) { return false; }
    *out_avail = len - off;
    return true;
}

bool zeus_repl_ptr_known_cstr(const ZeusRepl *r, const ZeusContext *ctx, const void *p,
                             size_t max_len, const char **out_str, size_t *out_len) {
    if (out_str != NULL) { *out_str = NULL; }
    if (out_len != NULL) { *out_len = 0u; }
    if (p == NULL) { return false; }
    uintptr_t up = (uintptr_t)p;
    size_t avail = 0u;
    bool found = false;

    if (ctx != NULL && ctx->has_interp) {
        if (zeus_interp_read_cstr(ctx, p, max_len, out_str, out_len)) {
            return true;
        }
    }
#if !defined(ZEUS_INTERP_ONLY)
    if (!found && ctx != NULL && ctx->has_jit && ctx->jit.data_mem != NULL) {
        if (repl_ptr_in_span(up, ctx->jit.data_mem, ctx->jit.data_map_size, &avail)) {
            found = true;
        }
    }
#endif
    if (!found && r != NULL) {
        for (size_t i = 0u; i < r->str_region_count; i++) {
            if (repl_ptr_in_span(up, r->str_regions[i], r->str_region_lens[i], &avail)) {
                found = true;
                break;
            }
        }
        for (size_t i = 0u; !found && i < r->heap_alloc_count; i++) {
            if (repl_ptr_in_span(up, r->heap_allocs[i].ptr, r->heap_allocs[i].size, &avail)) {
                found = true;
                break;
            }
        }
        for (size_t i = 0u; !found && i < r->var_count; i++) {
            if (repl_ptr_in_span(up, r->vars[i].storage, r->vars[i].size, &avail)) {
                found = true;
                break;
            }
        }
    }
    if (!found || avail == 0u) { return false; }
    size_t scan = (max_len > 0u && max_len < avail) ? max_len : avail;
    const uint8_t *nul = (const uint8_t *)memchr(p, '\0', scan);
    if (nul == NULL) { return false; }
    if (out_str != NULL) { *out_str = (const char *)p; }
    if (out_len != NULL) { *out_len = (size_t)(nul - (const uint8_t *)p); }
    return true;
}

ReplVarSlot *zeus_repl_find_var_slot(ZeusRepl *r, const char *name) {
    if (r == NULL || name == NULL) { return NULL; }
    for (size_t i = 0u; i < r->var_count; i++) {
        if (strcmp(r->vars[i].name, name) == 0) { return &r->vars[i]; }
    }
    return NULL;
}

const ReplDeclItem *zeus_repl_find_decl(const ZeusRepl *r, const char *name) {
    if (r == NULL || name == NULL) { return NULL; }
    for (size_t i = r->decl_count; i > 0u; i--) {
        if (r->decls[i - 1u].name != NULL && strcmp(r->decls[i - 1u].name, name) == 0) {
            return &r->decls[i - 1u];
        }
    }
    return NULL;
}

/* ---- Persistent Rodata String Relocation ---- */

static void *persist_bytes(ZeusRepl *r, const void *src, size_t len) {
    void *dst = zeus_arena_alloc(&r->str_arena, len);
    if (dst == NULL) { return NULL; }
    memcpy(dst, src, len);
    if (r->str_region_count == r->str_region_cap) {
        size_t nc = r->str_region_cap == 0u ? 16u : r->str_region_cap * 2u;
        void **nr = (void **)realloc(r->str_regions, nc * sizeof(void *));
        size_t *nl = (size_t *)realloc(r->str_region_lens, nc * sizeof(size_t));
        if (nr != NULL) { r->str_regions = nr; }
        if (nl != NULL) { r->str_region_lens = nl; }
        if (nr != NULL && nl != NULL) { r->str_region_cap = nc; }
    }
    if (r->str_region_count < r->str_region_cap) {
        r->str_regions[r->str_region_count] = dst;
        r->str_region_lens[r->str_region_count] = len;
        r->str_region_count++;
    }
    return dst;
}

static bool ptr_in_ephemeral_ctx(const ZeusContext *ctx, const void *p,
                                 const uint8_t **out_end) {
    if (ctx == NULL || p == NULL) { return false; }
    uintptr_t a = (uintptr_t)p;
    if (ctx->has_interp && ctx->interp.rodata_mem != NULL && ctx->interp.rodata_size > 0u) {
        uintptr_t lo = (uintptr_t)ctx->interp.rodata_mem;
        uintptr_t hi = lo + ctx->interp.rodata_size;
        if (a >= lo && a < hi) {
            *out_end = ctx->interp.rodata_mem + ctx->interp.rodata_size;
            return true;
        }
    }
#if !defined(ZEUS_INTERP_ONLY)
    if (ctx->has_jit && ctx->jit.data_mem != NULL && ctx->jit.data_map_size > 0u) {
        uintptr_t lo = (uintptr_t)ctx->jit.data_mem;
        uintptr_t hi = lo + ctx->jit.data_map_size;
        if (a >= lo && a < hi) {
            *out_end = ctx->jit.data_mem + ctx->jit.data_map_size;
            return true;
        }
    }
#endif
    return false;
}

static void relocate_rodata_ptrs(ZeusRepl *r, const ZeusContext *ctx,
                                 const ZeusType *ty, uint8_t *bytes, uint32_t depth) {
    if (ty == NULL || bytes == NULL || depth > 8u) { return; }
    if (ty->kind == TY_PTR) {
        void *p = NULL;
        memcpy(&p, bytes, sizeof(p));
        const uint8_t *end = NULL;
        if (ptr_in_ephemeral_ctx(ctx, p, &end)) {
            const uint8_t *cur = (const uint8_t *)p;
            size_t avail = (size_t)(end - cur);
            size_t copy_len = avail;
            if (ty->base != NULL &&
                (ty->base->kind == TY_CHAR || ty->base->kind == TY_SCHAR || ty->base->kind == TY_UCHAR)) {
                const uint8_t *nul = (const uint8_t *)memchr(cur, '\0', avail);
                if (nul != NULL) { copy_len = (size_t)(nul - cur) + 1u; }
            }
            if (copy_len > 0u && copy_len <= 1048576u) {
                void *np = persist_bytes(r, cur, copy_len);
                if (np != NULL) { memcpy(bytes, &np, sizeof(np)); }
            }
        }
        return;
    }
    if (ty->kind == TY_ARRAY && ty->base != NULL && ty->base->size > 0u) {
        uint64_t n = ty->array_len;
        if (n > 4096u) { n = 4096u; }
        for (uint64_t i = 0u; i < n; i++) {
            relocate_rodata_ptrs(r, ctx, ty->base, bytes + i * ty->base->size, depth + 1u);
        }
        return;
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (!f->is_bitfield && f->type != NULL) {
                relocate_rodata_ptrs(r, ctx, f->type, bytes + f->offset, depth + 1u);
            }
        }
    }
}

/* ---- Compilation & Execution Helper (interp or JIT) ---- */

static void save_last_err(ZeusRepl *r, const char *s) {
    free(r->last_err);
    r->last_err = (s != NULL && s[0] != '\0') ? zeus_repl_strdup(s) : NULL;
}

static ZeusStatus compile_and_run_void_fn(ZeusRepl *r, ZeusContext *ctx,
                                         const char *src, size_t src_len,
                                         const char *fn_name,
                                         const char *user_src_for_diag,
                                         ZeusBuf *stdout_cap,
                                         ZeusReplResult *out) {
    if (user_src_for_diag != NULL) {
        zeus_diag_register_source(&ctx->diags, "<repl>", user_src_for_diag, strlen(user_src_for_diag));
    }

    ZeusStatus st = ZEUS_OK;
    if (r->cfg.mode == ZEUS_REPL_INTERP) {
        st = zeus_add_string(ctx, "<session>", src, src_len);
        if (st == ZEUS_OK) { st = zeus_interp_finalize(ctx); }
        if (st == ZEUS_OK) {
            zeus_interp_reset_steps(ctx);
            ZeusVal ret = zeus_val_void();
            st = zeus_interp_call(ctx, fn_name, NULL, 0u, &ret);
            if (out != NULL) { out->steps = zeus_interp_get_steps_executed(ctx); }
        }
    } else {
#if !defined(ZEUS_INTERP_ONLY)
        st = zeus_compile_string(ctx, "<session>", src, src_len);
        if (st == ZEUS_OK) { st = zeus_jit_finalize(ctx); }
        if (st == ZEUS_OK) {
            void *sym = zeus_jit_get_symbol(ctx, fn_name);
            if (sym == NULL) {
                st = ZEUS_ERR_JIT;
            } else {
                typedef void (*VoidFn)(void);
                VoidFn fn_ptr;
                memcpy(&fn_ptr, &sym, sizeof(fn_ptr));
                fn_ptr();
                (void)fflush(stdout);
            }
        }
#else
        st = ZEUS_ERR_UNSUPPORTED;
#endif
    }

    if (stdout_cap != NULL && stdout_cap->len > 0u && out != NULL) {
        out->stdout_str = zeus_repl_buf_detach(stdout_cap);
        if (r->cfg.output_cb != NULL && out->stdout_str != NULL) {
            r->cfg.output_cb(out->stdout_str, strlen(out->stdout_str), r->cfg.output_ud);
        }
    }
    if (st != ZEUS_OK && out != NULL) {
        ZeusBuf db;
        zeus_buf_init(&db);
        zeus_repl_format_diags_remapped(&ctx->diags, user_src_for_diag, r->cfg.color_enabled, &db);
        if (db.len == 0u) {
            if (st == ZEUS_ERR_LIMIT) {
                (void)zeus_buf_push_str(&db, r->interrupted ? "interrupted\n" : "step/depth limit exceeded\n");
            } else if (st == ZEUS_ERR_TRAP) {
                (void)zeus_buf_push_str(&db, "runtime trap\n");
            } else if (st == ZEUS_ERR_UNSUPPORTED) {
                (void)zeus_buf_push_str(&db, "unsupported in current build/mode\n");
            } else {
                (void)zeus_buf_push_str(&db, "compilation/execution failed\n");
            }
        }
        out->diag_str = zeus_repl_buf_detach(&db);
        save_last_err(r, out->diag_str);
    }
    return st;
}

/* ---- Session Mutators (Preambles, Decls, Vars, Rolling _ Results) ---- */

static void upsert_decl(ZeusRepl *r, const char *name, const char *source,
                        bool is_func, bool is_type) {
    if (name != NULL && name[0] != '\0') {
        for (size_t i = 0u; i < r->decl_count; i++) {
            if (r->decls[i].name != NULL && strcmp(r->decls[i].name, name) == 0 &&
                r->decls[i].is_type == is_type) {
                free(r->decls[i].source);
                r->decls[i].source = zeus_repl_strdup(source);
                r->decls[i].is_func = is_func;
                r->meta_valid = false;
                return;
            }
        }
    }
    if (r->decl_count == r->decl_cap) {
        size_t nc = r->decl_cap == 0u ? 16u : r->decl_cap * 2u;
        ReplDeclItem *nd = (ReplDeclItem *)realloc(r->decls, nc * sizeof(ReplDeclItem));
        if (nd == NULL) { return; }
        r->decls = nd;
        r->decl_cap = nc;
    }
    r->decls[r->decl_count].name = zeus_repl_strdup(name != NULL ? name : "");
    r->decls[r->decl_count].source = zeus_repl_strdup(source);
    r->decls[r->decl_count].is_func = is_func;
    r->decls[r->decl_count].is_type = is_type;
    r->decl_count++;
    r->meta_valid = false;
}

static void upsert_var_slot(ZeusRepl *r, const char *name, const char *extern_decl,
                            const char *type_decl, const char *source,
                            uint8_t *storage, size_t size, size_t align,
                            bool is_result_var) {
    for (size_t i = 0u; i < r->var_count; i++) {
        if (strcmp(r->vars[i].name, name) == 0) {
            free_var_slot(&r->vars[i]);
            r->vars[i].name = zeus_repl_strdup(name);
            r->vars[i].extern_decl = zeus_repl_strdup(extern_decl);
            r->vars[i].type_decl = zeus_repl_strdup(type_decl);
            r->vars[i].source = zeus_repl_strdup(source != NULL ? source : "");
            r->vars[i].storage = storage;
            r->vars[i].size = size;
            r->vars[i].align = align;
            r->vars[i].is_result_var = is_result_var;
            r->meta_valid = false;
            return;
        }
    }
    if (r->var_count == r->var_cap) {
        size_t nc = r->var_cap == 0u ? 16u : r->var_cap * 2u;
        ReplVarSlot *nv = (ReplVarSlot *)realloc(r->vars, nc * sizeof(ReplVarSlot));
        if (nv == NULL) { free(storage); return; }
        r->vars = nv;
        r->var_cap = nc;
    }
    ReplVarSlot *v = &r->vars[r->var_count++];
    memset(v, 0, sizeof(*v));
    v->name = zeus_repl_strdup(name);
    v->extern_decl = zeus_repl_strdup(extern_decl);
    v->type_decl = zeus_repl_strdup(type_decl);
    v->source = zeus_repl_strdup(source != NULL ? source : "");
    v->storage = storage;
    v->size = size;
    v->align = align;
    v->decl_name_off = SIZE_MAX;
    v->is_result_var = is_result_var;
    r->meta_valid = false;
}

static char *rebuild_result_extern_decl(ZeusRepl *r, const char *old_name,
                                        const ReplVarSlot *slot, const char *new_name,
                                        size_t *out_off) {
    ZeusBuf eb;
    zeus_buf_init(&eb);
    if (out_off != NULL) { *out_off = SIZE_MAX; }
    /* O(1) fast path: splice new_name directly at the exact recorded declarator offset */
    if (slot->extern_decl != NULL && slot->decl_name_off != SIZE_MAX) {
        size_t dlen = strlen(slot->extern_decl);
        size_t olen = strlen(old_name);
        if (slot->decl_name_off <= dlen && olen <= dlen - slot->decl_name_off &&
            memcmp(slot->extern_decl + slot->decl_name_off, old_name, olen) == 0) {
            (void)zeus_buf_push_bytes(&eb, slot->extern_decl, slot->decl_name_off);
            (void)zeus_buf_push_str(&eb, new_name);
            (void)zeus_buf_push_str(&eb, slot->extern_decl + slot->decl_name_off + olen);
            if (out_off != NULL) { *out_off = slot->decl_name_off; }
            return zeus_repl_buf_detach(&eb);
        }
    }
    const ZeusType *vt = zeus_repl_find_var_type(r, old_name);
    if (vt != NULL) {
        (void)zeus_buf_push_str(&eb, "extern ");
        zeus_repl_format_type_decl(&eb, vt, new_name, true, r->cfg.safec_enabled);
        (void)zeus_buf_push_u8(&eb, ';');
        return zeus_repl_buf_detach(&eb);
    }
    /* Fallback: replace only the final standalone identifier token before ';' */
    zeus_repl_buf_appendf(&eb, "extern %s %s;", slot->type_decl, new_name);
    return zeus_repl_buf_detach(&eb);
}

static void record_result_history(ZeusRepl *r, const ZeusType *ty, const uint8_t *bytes, size_t sz) {
    if (ty == NULL || bytes == NULL || sz == 0u) { return; }
    /* Shift ___ <- __ <- _ using exact declarator offset (O(1), never strstr(" _")!) */
    ReplVarSlot *s2 = zeus_repl_find_var_slot(r, "__");
    if (s2 != NULL) {
        size_t alloc_sz = s2->size > 16u ? s2->size : 16u;
        uint8_t *copy = (uint8_t *)calloc(1u, alloc_sz);
        if (copy != NULL) {
            memcpy(copy, s2->storage, alloc_sz);
            size_t new_off = SIZE_MAX;
            char *ed = rebuild_result_extern_decl(r, "__", s2, "___", &new_off);
            if (ed != NULL) {
                upsert_var_slot(r, "___", ed, s2->type_decl, "", copy, s2->size, s2->align, true);
                ReplVarSlot *s3 = zeus_repl_find_var_slot(r, "___");
                if (s3 != NULL) { s3->decl_name_off = new_off; }
                free(ed);
            } else {
                free(copy);
            }
        }
    }
    ReplVarSlot *s1 = zeus_repl_find_var_slot(r, "_");
    if (s1 != NULL) {
        size_t alloc_sz = s1->size > 16u ? s1->size : 16u;
        uint8_t *copy = (uint8_t *)calloc(1u, alloc_sz);
        if (copy != NULL) {
            memcpy(copy, s1->storage, alloc_sz);
            size_t new_off = SIZE_MAX;
            char *ed = rebuild_result_extern_decl(r, "_", s1, "__", &new_off);
            if (ed != NULL) {
                upsert_var_slot(r, "__", ed, s1->type_decl, "", copy, s1->size, s1->align, true);
                ReplVarSlot *ns2 = zeus_repl_find_var_slot(r, "__");
                if (ns2 != NULL) { ns2->decl_name_off = new_off; }
                free(ed);
            } else {
                free(copy);
            }
        }
    }

    /* Format extern decl & type decl for _ and _<N>, capturing exact declarator offset via sentinel */
    ZeusBuf td, tmpl, ed1, edN;
    zeus_buf_init(&td);
    zeus_buf_init(&tmpl);
    zeus_buf_init(&ed1);
    zeus_buf_init(&edN);
    zeus_repl_format_type_name(&td, ty);
    (void)zeus_buf_push_str(&tmpl, "extern ");
    zeus_repl_format_type_decl(&tmpl, ty, "\x01", true, r->cfg.safec_enabled);
    (void)zeus_buf_push_u8(&tmpl, ';');
    size_t ed1_off = SIZE_MAX;
    const uint8_t *sent = (tmpl.data != NULL) ? (const uint8_t *)memchr(tmpl.data, '\x01', tmpl.len) : NULL;
    if (sent != NULL) {
        ed1_off = (size_t)(sent - tmpl.data);
        (void)zeus_buf_push_bytes(&ed1, tmpl.data, ed1_off);
        (void)zeus_buf_push_u8(&ed1, '_');
        (void)zeus_buf_push_bytes(&ed1, sent + 1, tmpl.len - ed1_off - 1u);
    } else {
        (void)zeus_buf_push_str(&ed1, "extern ");
        zeus_repl_format_type_decl(&ed1, ty, "_", true, r->cfg.safec_enabled);
        (void)zeus_buf_push_u8(&ed1, ';');
    }

    r->result_seq++;
    char nbuf[32];
    (void)snprintf(nbuf, sizeof(nbuf), "_%u", r->result_seq);
    if (sent != NULL) {
        (void)zeus_buf_push_bytes(&edN, tmpl.data, ed1_off);
        (void)zeus_buf_push_str(&edN, nbuf);
        (void)zeus_buf_push_bytes(&edN, sent + 1, tmpl.len - ed1_off - 1u);
    } else {
        (void)zeus_buf_push_str(&edN, "extern ");
        zeus_repl_format_type_decl(&edN, ty, nbuf, true, r->cfg.safec_enabled);
        (void)zeus_buf_push_u8(&edN, ';');
    }
    zeus_buf_free(&tmpl);

    char *td_s = zeus_repl_buf_detach(&td);
    char *ed1_s = zeus_repl_buf_detach(&ed1);
    char *edN_s = zeus_repl_buf_detach(&edN);

    size_t alloc_sz = sz > 16u ? sz : 16u;
    uint8_t *b1 = (uint8_t *)calloc(1u, alloc_sz);
    uint8_t *bN = (uint8_t *)calloc(1u, alloc_sz);
    if (b1 != NULL) {
        memcpy(b1, bytes, sz);
        upsert_var_slot(r, "_", ed1_s, td_s, "", b1, sz, ty->align, true);
        ReplVarSlot *ns1 = zeus_repl_find_var_slot(r, "_");
        if (ns1 != NULL) { ns1->decl_name_off = ed1_off; }
    }
    if (bN != NULL && r->result_seq <= ZEUS_REPL_HIST_VAL_MAX) {
        memcpy(bN, bytes, sz);
        upsert_var_slot(r, nbuf, edN_s, td_s, "", bN, sz, ty->align, true);
    } else {
        free(bN);
    }
    free(td_s);
    free(ed1_s);
    free(edN_s);
}

/* ---- Helper: Array Element-by-Element Copy (100% Pure C11 & Safe C) ---- */

static void emit_array_copy(ZeusBuf *out, const ZeusType *ty, const char *dst_expr,
                            const char *src_expr, uint32_t dim) {
    if (ty->kind == TY_ARRAY && ty->base != NULL && dim < 16u) {
        char idx[16];
        (void)snprintf(idx, sizeof(idx), "__mi%u", dim);
        zeus_repl_buf_appendf(out, "for (size_t %s = 0; %s < %lluULL; %s++) { ",
                             idx, idx, (unsigned long long)ty->array_len, idx);
        ZeusBuf ndst, nsrc;
        zeus_buf_init(&ndst);
        zeus_buf_init(&nsrc);
        zeus_repl_buf_appendf(&ndst, "%s[%s]", dst_expr, idx);
        zeus_repl_buf_appendf(&nsrc, "%s[%s]", src_expr, idx);
        (void)zeus_buf_push_u8(&ndst, '\0');
        (void)zeus_buf_push_u8(&nsrc, '\0');
        emit_array_copy(out, ty->base, (const char *)ndst.data, (const char *)nsrc.data, dim + 1u);
        zeus_buf_free(&ndst);
        zeus_buf_free(&nsrc);
        (void)zeus_buf_push_str(out, " }\n");
    } else {
        zeus_repl_buf_appendf(out, "%s = %s;", dst_expr, src_expr);
    }
}

/* ---- Helper: Extract Tag/Typedef Name From a Type Declaration ---- */

static void extract_type_decl_name(const char *src, char *out_name, size_t out_cap) {
    out_name[0] = '\0';
    const char *p = src;
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    if (strncmp(p, "typedef", 7u) == 0 && !is_ident_cont(p[7])) {
        /* Last identifier before ';' (skipping array brackets) */
        const char *semi = strrchr(p, ';');
        const char *q = (semi != NULL) ? semi : (p + strlen(p));
        while (q > p && (isspace((unsigned char)q[-1]) || q[-1] == ']' || isdigit((unsigned char)q[-1]) || q[-1] == '[')) {
            q--;
        }
        const char *end = q;
        while (q > p && is_ident_cont(q[-1])) { q--; }
        size_t n = (size_t)(end - q);
        if (n > 0u && n < out_cap) { memcpy(out_name, q, n); out_name[n] = '\0'; }
        return;
    }
    if ((strncmp(p, "struct", 6u) == 0 && !is_ident_cont(p[6])) ||
        (strncmp(p, "union", 5u) == 0 && !is_ident_cont(p[5])) ||
        (strncmp(p, "enum", 4u) == 0 && !is_ident_cont(p[4]))) {
        while (*p != '\0' && is_ident_cont(*p)) { p++; }
        while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
        const char *st = p;
        while (*p != '\0' && is_ident_cont(*p)) { p++; }
        size_t n = (size_t)(p - st);
        if (n > 0u && n < out_cap) { memcpy(out_name, st, n); out_name[n] = '\0'; }
    }
}

static void extract_fn_or_type_name(const char *src, char *out_name, size_t out_cap,
                                    bool *out_is_type) {
    out_name[0] = '\0';
    if (out_is_type != NULL) { *out_is_type = false; }
    const char *p = src;
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    if (strncmp(p, "typedef", 7u) == 0 && !is_ident_cont(p[7])) {
        if (out_is_type != NULL) { *out_is_type = true; }
        extract_type_decl_name(src, out_name, out_cap);
        return;
    }
    /* Scan top-level text to see if '(' precedes '{' or ';' (function declaration/definition
     * rather than a pure struct/union/enum type declaration). */
    const char *lp = NULL;
    const char *q = p;
    while (*q != '\0') {
        if (q[0] == '/' && q[1] == '/') {
            q += 2;
            while (*q != '\0' && *q != '\n') { q++; }
            continue;
        }
        if (q[0] == '/' && q[1] == '*') {
            q += 2;
            while (*q != '\0' && !(q[0] == '*' && q[1] == '/')) { q++; }
            if (*q != '\0') { q += 2; }
            continue;
        }
        if (*q == '"' || *q == '\'') {
            char qc = *q++;
            while (*q != '\0' && *q != qc) {
                if (*q == '\\' && q[1] != '\0') { q += 2; }
                else { q++; }
            }
            if (*q == qc) { q++; }
            continue;
        }
        if (*q == '{' || *q == ';') {
            break;
        }
        if (*q == '(') {
            const char *e = q;
            while (e > p && isspace((unsigned char)e[-1])) { e--; }
            const char *s = e;
            while (s > p && is_ident_cont(s[-1])) { s--; }
            size_t idl = (size_t)(e - s);
            if ((idl == 13u && memcmp(s, "__attribute__", 13u) == 0) ||
                (idl == 11u && memcmp(s, "__attribute", 11u) == 0) ||
                (idl == 8u && memcmp(s, "_Alignas", 8u) == 0)) {
                int depth = 0;
                do {
                    if (*q == '(') { depth++; }
                    else if (*q == ')') { depth--; }
                    q++;
                } while (*q != '\0' && depth > 0);
                continue;
            }
            lp = q;
            break;
        }
        q++;
    }
    if (lp == NULL) {
        if (out_is_type != NULL) { *out_is_type = true; }
        extract_type_decl_name(src, out_name, out_cap);
        return;
    }
    /* Function declaration/definition: extract identifier immediately preceding '(' */
    if (out_is_type != NULL) { *out_is_type = false; }
    const char *end = lp;
    while (end > p && isspace((unsigned char)end[-1])) { end--; }
    const char *st = end;
    while (st > p && is_ident_cont(st[-1])) { st--; }
    size_t n = (size_t)(end - st);
    if (n > 0u && n < out_cap && is_ident_start(st[0])) {
        memcpy(out_name, st, n);
        out_name[n] = '\0';
    }
}

/* ---- Core Evaluation Engine ---- */

static bool is_introspect_query(const char *s, size_t len, char *out_name, size_t name_cap,
                                bool *out_double_q) {
    if (len < 2u || s[len - 1u] != '?') { return false; }
    bool dbl = (len >= 3u && s[len - 2u] == '?');
    size_t nlen = len - (dbl ? 2u : 1u);
    while (nlen > 0u && isspace((unsigned char)s[nlen - 1u])) { nlen--; }
    if (nlen == 0u || nlen >= name_cap || !is_ident_start(s[0])) { return false; }
    for (size_t i = 1u; i < nlen; i++) {
        if (!is_ident_cont(s[i])) { return false; }
    }
    memcpy(out_name, s, nlen);
    out_name[nlen] = '\0';
    *out_double_q = dbl;
    return true;
}

static bool starts_with_kw(const char *s, const char *kw) {
    size_t klen = strlen(kw);
    return strncmp(s, kw, klen) == 0 && !is_ident_cont(s[klen]);
}

static bool has_top_level_unterminated_stmt_char(const char *s, size_t len) {
    if (len == 0u) { return false; }
    char last = s[len - 1u];
    return last != ';' && last != '}';
}

/* Fast O(1) filter: can `s` possibly begin a C11 declaration/function/typedef?
 * Avoids 2 wasted parses on every expression turn (`2 + 2`, `f(x)`, `x += 1`)! */
static bool could_start_decl(const ZeusRepl *r, const char *s) {
    if (!is_ident_start(s[0])) { return false; }
    size_t n = 1u;
    while (is_ident_cont(s[n])) { n++; }
    /* If first identifier is immediately followed by '(' or assignment/arith op,
     * it cannot be a C11 declaration (`f(x)`, `x = 1`, `x + 1`, `x++`, `p.a`, `p->a`). */
    size_t k = n;
    while (s[k] == ' ' || s[k] == '\t') { k++; }
    char nxt = s[k];
    if (nxt == '\0' || nxt == '(' || nxt == '[' || nxt == '.' || nxt == ';' ||
        nxt == '+' || nxt == '-' || nxt == '/' || nxt == '%' || nxt == '=' ||
        nxt == '<' || nxt == '>' || nxt == '&' || nxt == '|' || nxt == '^' ||
        nxt == '!' || nxt == '?' || nxt == ',' || nxt == ':') {
        /* Note: `_Static_assert(...)` / `_Alignas(...)` start with '_' and '('! */
        if (!(s[0] == '_' && nxt == '(')) { return false; }
    }
    /* If it's a known non-type statement keyword, skip decl probes too */
    static const char *const NON_DECL_KWS[] = {
        "if", "for", "while", "do", "switch", "return", "goto", "break", "continue",
        "sizeof", "true", "false", "NULL", NULL
    };
    for (size_t i = 0u; NON_DECL_KWS[i] != NULL; i++) {
        if (strlen(NON_DECL_KWS[i]) == n && memcmp(s, NON_DECL_KWS[i], n) == 0) {
            return false;
        }
    }
    /* If it matches an existing session variable or function (and not a type), skip decl probes! */
    for (size_t i = 0u; i < r->var_count; i++) {
        if (strlen(r->vars[i].name) == n && memcmp(s, r->vars[i].name, n) == 0) {
            return false;
        }
    }
    return true;
}

static ZeusStatus eval_variable_decls(ZeusRepl *r, const char *cand, const char *orig_trimmed,
                                     const ZeusStmt *first_stmt, ZeusReplResult *out) {
    /* Count top-level declared variables (also allows trailing init statements like
     * `char *p = malloc(16); strcpy(p, "hi");`!) */
    size_t nvars = 0u;
    bool has_trailing_stmts = false;
    for (const ZeusStmt *st = first_stmt; st != NULL; st = st->next) {
        if (st->kind == STMT_EMPTY) { continue; }
        if (st->kind == STMT_VAR_DECL && st->var_decl.var != NULL) {
            nvars++;
        } else {
            has_trailing_stmts = true;
        }
    }
    if (nvars == 0u) { return ZEUS_ERR_COMPILE; }

    /* Collect metadata & allocate backing storage for each variable */
    typedef struct PendingVar {
        const ZeusVar *var;
        bool has_init;
        char *anon_typedef;
        char *anon_name;
        char *extern_decl;
        char *type_decl;
        char *init_dst_sym;
        uint8_t *storage;
        size_t size;
        size_t align;
    } PendingVar;

    PendingVar *pvs = (PendingVar *)calloc(nvars, sizeof(PendingVar));
    if (pvs == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }

    size_t vi = 0u;
    bool any_init = has_trailing_stmts;
    for (const ZeusStmt *st = first_stmt; st != NULL; st = st->next) {
        if (st->kind != STMT_VAR_DECL || st->var_decl.var == NULL) { continue; }
        const ZeusVar *v = st->var_decl.var;
        const ZeusType *ty = v->type;
        if (ty == NULL || ty->size == 0u) {
            for (size_t k = 0u; k < vi; k++) {
                free(pvs[k].anon_typedef);
                free(pvs[k].anon_name);
                free(pvs[k].extern_decl);
                free(pvs[k].type_decl);
                free(pvs[k].init_dst_sym);
                free(pvs[k].storage);
            }
            free(pvs);
            return ZEUS_ERR_COMPILE;
        }
        size_t max_var_sz = (r->cfg.heap_limit > 0u) ? r->cfg.heap_limit
                                                     : (64u * 1024u * 1024u);
        if (ty->size > (uint64_t)max_var_sz) {
            for (size_t k = 0u; k < vi; k++) {
                free(pvs[k].anon_typedef);
                free(pvs[k].anon_name);
                free(pvs[k].extern_decl);
                free(pvs[k].type_decl);
                free(pvs[k].init_dst_sym);
                free(pvs[k].storage);
            }
            free(pvs);
            if (out != NULL) {
                out->diag_str = zeus_repl_strdup("variable size exceeds REPL storage/heap limit\n");
            }
            return ZEUS_ERR_LIMIT;
        }
        pvs[vi].var = v;
        pvs[vi].has_init = (st->var_decl.init != NULL) || has_trailing_stmts;
        if (pvs[vi].has_init) { any_init = true; }
        pvs[vi].size = (size_t)ty->size;
        pvs[vi].align = ty->align > 0u ? ty->align : 1u;
        size_t alloc_sz = pvs[vi].size > 16u ? pvs[vi].size : 16u;
        pvs[vi].storage = (uint8_t *)calloc(1u, alloc_sz);
        if (pvs[vi].storage == NULL) {
            for (size_t k = 0u; k < vi; k++) {
                free(pvs[k].anon_typedef);
                free(pvs[k].anon_name);
                free(pvs[k].extern_decl);
                free(pvs[k].type_decl);
                free(pvs[k].init_dst_sym);
                free(pvs[k].storage);
            }
            free(pvs);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }

        char dst_sym[64];
        (void)snprintf(dst_sym, sizeof(dst_sym), "__zeus_init_dst_%zu", vi);
        pvs[vi].init_dst_sym = zeus_repl_strdup(dst_sym);

        ZeusBuf td, ed;
        zeus_buf_init(&td);
        zeus_buf_init(&ed);
        zeus_repl_format_type_name(&td, ty);
        (void)zeus_buf_push_str(&ed, "extern ");
        zeus_repl_format_type_decl(&ed, ty, v->name.ptr, false, r->cfg.safec_enabled);
        (void)zeus_buf_push_u8(&ed, ';');
        pvs[vi].type_decl = zeus_repl_buf_detach(&td);
        pvs[vi].extern_decl = zeus_repl_buf_detach(&ed);
        vi++;
    }

    /* If any variable has an initializer, run __zeus_repl_init in active mode! */
    ZeusStatus st = ZEUS_OK;
    if (any_init) {
        ZeusBuf src, cap;
        zeus_buf_init(&src);
        zeus_buf_init(&cap);
        /* Build preamble excluding ALL variables being declared/redefined in this statement */
        const char **excl_names = (const char **)calloc(nvars, sizeof(const char *));
        if (excl_names != NULL) {
            for (size_t k = 0u; k < nvars; k++) { excl_names[k] = pvs[k].var->name.ptr; }
            build_preamble_multi(r, &src, excl_names, nvars, NULL, NULL);
            free(excl_names);
        } else {
            zeus_repl_build_preamble(r, &src, (nvars == 1u) ? pvs[0].var->name.ptr : NULL);
        }

        for (size_t k = 0u; k < nvars; k++) {
            if (!pvs[k].has_init) { continue; }
            (void)zeus_buf_push_str(&src, "extern ");
            zeus_repl_format_type_decl(&src, pvs[k].var->type, pvs[k].init_dst_sym,
                                      true, r->cfg.safec_enabled);
            (void)zeus_buf_push_str(&src, ";\n");
        }
        (void)zeus_buf_push_str(&src, "void __zeus_repl_init(void) {\n#line 1 \"<repl>\"\n");
        (void)zeus_buf_push_str(&src, cand);
        (void)zeus_buf_push_str(&src, "\n");
        for (size_t k = 0u; k < nvars; k++) {
            if (!pvs[k].has_init) { continue; }
            if (pvs[k].var->type->kind == TY_ARRAY) {
                emit_array_copy(&src, pvs[k].var->type, pvs[k].init_dst_sym,
                                pvs[k].var->name.ptr, 0u);
            } else {
                zeus_repl_buf_appendf(&src, "%s = %s;\n", pvs[k].init_dst_sym, pvs[k].var->name.ptr);
            }
        }
        (void)zeus_buf_push_str(&src, "}\n");

        ZeusContext *ctx = zeus_repl_make_ctx(r, &cap);
        if (ctx == NULL) {
            st = ZEUS_ERR_OUT_OF_MEMORY;
        } else {
            for (size_t k = 0u; k < nvars; k++) {
                size_t reg_sz = pvs[k].size > 16u ? pvs[k].size : 16u;
                (void)zeus_add_symbol(ctx, pvs[k].init_dst_sym, pvs[k].storage);
                (void)zeus_interp_allow_host_region(ctx, pvs[k].storage, reg_sz, true);
            }
            st = compile_and_run_void_fn(r, ctx, (const char *)src.data, src.len,
                                         "__zeus_repl_init", orig_trimmed, &cap, out);
            if (st == ZEUS_OK) {
                for (size_t k = 0u; k < nvars; k++) {
                    relocate_rodata_ptrs(r, ctx, pvs[k].var->type, pvs[k].storage, 0u);
                }
            }
            zeus_free(ctx);
        }
        zeus_buf_free(&src);
        zeus_buf_free(&cap);
    }

    if (st == ZEUS_OK) {
        (void)push_undo_snapshot(r);
        for (size_t k = 0u; k < nvars; k++) {
            upsert_var_slot(r, pvs[k].var->name.ptr, pvs[k].extern_decl, pvs[k].type_decl,
                            orig_trimmed, pvs[k].storage, pvs[k].size, pvs[k].align, false);
            pvs[k].storage = NULL; /* Ownership transferred */
        }
    }

    for (size_t k = 0u; k < nvars; k++) {
        free(pvs[k].anon_typedef);
        free(pvs[k].anon_name);
        free(pvs[k].extern_decl);
        free(pvs[k].type_decl);
        free(pvs[k].init_dst_sym);
        free(pvs[k].storage);
    }
    free(pvs);
    return st;
}

static ZeusStatus repl_eval_internal(ZeusRepl *r, const char *input, size_t len,
                                    bool allow_meta_cmds, ZeusReplResult *out) {
    if (r == NULL || input == NULL || out == NULL) { return ZEUS_ERR_INVALID_ARG; }
    memset(out, 0, sizeof(*out));
    if (r->eval_depth >= 8u) {
        out->status = ZEUS_ERR_LIMIT;
        out->diag_str = zeus_repl_strdup("REPL evaluation nesting limit exceeded\n");
        return ZEUS_ERR_LIMIT;
    }
    r->eval_depth++;
    r->interrupted = 0;

    /* Trim leading/trailing whitespace */
    size_t start = 0u;
    while (start < len && isspace((unsigned char)input[start])) { start++; }
    size_t end = len;
    while (end > start && isspace((unsigned char)input[end - 1u])) { end--; }
    if (start == end) {
        out->status = ZEUS_OK;
        out->suppress_timer = true;
        r->eval_depth--;
        return ZEUS_OK;
    }

    char *trimmed = zeus_repl_strndup(input + start, end - start);
    if (trimmed == NULL) {
        out->status = ZEUS_ERR_OUT_OF_MEMORY;
        r->eval_depth--;
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    size_t tlen = end - start;
    uint64_t t0 = zeus_repl_now_us();

    /* 1. Magic commands (:cmd or \cmd, including :sh / :! shell escape) — interactive only! */
    if (allow_meta_cmds && (trimmed[0] == ':' || trimmed[0] == '\\')) {
        ZeusStatus st = zeus_repl_exec_magic(r, trimmed, out);
        out->elapsed_us = zeus_repl_now_us() - t0;
        out->status = st;
        free(trimmed);
        r->eval_depth--;
        return st;
    }

    /* 2. Introspection (<name>? or <name>??) — interactive only! */
    char qname[128];
    bool qdbl = false;
    if (allow_meta_cmds && is_introspect_query(trimmed, tlen, qname, sizeof(qname), &qdbl)) {
        bool found = zeus_repl_introspect(r, qname, qdbl, out);
        out->elapsed_us = zeus_repl_now_us() - t0;
        out->suppress_timer = true;
        out->status = found ? ZEUS_OK : ZEUS_ERR_COMPILE;
        free(trimmed);
        r->eval_depth--;
        return out->status;
    }

    /* 4. Preprocessor directive (#include, #define, #undef, #pragma) */
    if (trimmed[0] == '#') {
        ZeusArena pa;
        zeus_arena_init(&pa, 8u * 1024u);
        ZeusInterner pi;
        zeus_interner_init(&pi, &pa);
        ZeusDiagList pd;
        zeus_diag_init(&pd, &pa);
        ZeusProgram prog;
        memset(&prog, 0, sizeof(prog));

        ZeusBuf probe;
        zeus_buf_init(&probe);
        (void)zeus_buf_push_str(&probe, "#line 1 \"<repl>\"\n");
        (void)zeus_buf_push_bytes(&probe, trimmed, tlen);
        (void)zeus_buf_push_str(&probe, "\nint __zeus_repl_pp_ok(void) { return 0; }\n");

        bool ok = zeus_repl_parse_snippet_ast(r, (const char *)probe.data, probe.len,
                                             &pa, &pi, &pd, &prog, trimmed);
        zeus_buf_free(&probe);
        if (!ok) {
            ZeusBuf db;
            zeus_buf_init(&db);
            zeus_repl_format_diags_remapped(&pd, trimmed, r->cfg.color_enabled, &db);
            out->diag_str = zeus_repl_buf_detach(&db);
            save_last_err(r, out->diag_str);
            out->status = ZEUS_ERR_COMPILE;
        } else {
            (void)push_undo_snapshot(r);
            if (r->preamble_count == r->preamble_cap) {
                size_t nc = r->preamble_cap == 0u ? 8u : r->preamble_cap * 2u;
                char **np = (char **)realloc(r->preambles, nc * sizeof(char *));
                if (np != NULL) { r->preambles = np; r->preamble_cap = nc; }
            }
            if (r->preamble_count < r->preamble_cap) {
                r->preambles[r->preamble_count++] = zeus_repl_strdup(trimmed);
            }
            r->meta_valid = false;
            out->status = ZEUS_OK;
        }
        zeus_diag_free(&pd);
        zeus_interner_free(&pi);
        zeus_arena_free(&pa);
        out->elapsed_us = zeus_repl_now_us() - t0;
        free(trimmed);
        r->eval_depth--;
        return out->status;
    }

    /* Candidate with optional auto-semicolon for single-line declarations like `int x = 42` */
    ZeusBuf cand_buf;
    zeus_buf_init(&cand_buf);
    (void)zeus_buf_push_bytes(&cand_buf, trimmed, tlen);
    bool added_semi = false;
    if (has_top_level_unterminated_stmt_char(trimmed, tlen)) {
        (void)zeus_buf_push_u8(&cand_buf, ';');
        added_semi = true;
    }
    (void)zeus_buf_push_u8(&cand_buf, 0u);
    const char *cand = (const char *)cand_buf.data;
    size_t cand_len = cand_buf.len - 1u;

    /* 5. Probe as Variable Declaration(s) inside a function body (handles BOTH constant AND
     *    runtime initializers like `int y = sq(x);` and incomplete arrays `int a[] = {1,2};`!) */
    bool maybe_decl = could_start_decl(r, trimmed);
    bool looks_like_top_type_or_fn =
        starts_with_kw(trimmed, "typedef") || starts_with_kw(trimmed, "_Static_assert") ||
        starts_with_kw(trimmed, "extern");

    if (maybe_decl && !looks_like_top_type_or_fn) {
        ZeusArena da;
        zeus_arena_init(&da, 16u * 1024u);
        ZeusInterner di;
        zeus_interner_init(&di, &da);
        ZeusDiagList dd;
        zeus_diag_init(&dd, &da);
        ZeusProgram dprog;
        memset(&dprog, 0, sizeof(dprog));

        ZeusBuf dprobe;
        zeus_buf_init(&dprobe);
        (void)zeus_buf_push_str(&dprobe, "void __zeus_repl_decl_probe(void) {\n#line 1 \"<repl>\"\n");
        (void)zeus_buf_push_bytes(&dprobe, cand, cand_len);
        (void)zeus_buf_push_str(&dprobe, "\n}\n");

        bool dok = zeus_repl_parse_snippet_ast(r, (const char *)dprobe.data, dprobe.len,
                                              &da, &di, &dd, &dprog, trimmed);
        zeus_buf_free(&dprobe);
        if (dok) {
            const ZeusFunc *pf = NULL;
            for (const ZeusFunc *f = dprog.funcs; f != NULL; f = f->next) {
                if (f->name.ptr != NULL && strcmp(f->name.ptr, "__zeus_repl_decl_probe") == 0) {
                    pf = f;
                    break;
                }
            }
            if (pf != NULL && pf->body != NULL && pf->body->kind == STMT_BLOCK) {
                const ZeusStmt *first_non_empty = pf->body->block.first;
                while (first_non_empty != NULL && first_non_empty->kind == STMT_EMPTY) {
                    first_non_empty = first_non_empty->next;
                }
                if (first_non_empty != NULL && first_non_empty->kind == STMT_VAR_DECL) {
                    /* Ensure anonymous struct/union variable declarations aren't broken */
                    bool has_anon_agg = false;
                    for (const ZeusStmt *s = pf->body->block.first; s != NULL; s = s->next) {
                        if (s->kind == STMT_VAR_DECL && s->var_decl.var != NULL &&
                            s->var_decl.var->type != NULL) {
                            const ZeusType *vt = s->var_decl.var->type;
                            if ((vt->kind == TY_STRUCT || vt->kind == TY_UNION) && vt->tag.len == 0u) {
                                has_anon_agg = true;
                            }
                        }
                    }
                    if (!has_anon_agg) {
                        ZeusStatus vst = eval_variable_decls(r, cand, trimmed,
                                                            pf->body->block.first, out);
                        zeus_diag_free(&dd);
                        zeus_interner_free(&di);
                        zeus_arena_free(&da);
                        zeus_buf_free(&cand_buf);
                        out->elapsed_us = zeus_repl_now_us() - t0;
                        out->status = vst;
                        free(trimmed);
                        r->eval_depth--;
                        return vst;
                    }
                }
            }
        }
        zeus_diag_free(&dd);
        zeus_interner_free(&di);
        zeus_arena_free(&da);
    }

    /* 6. Probe as Top-Level Function / Type Declaration (`struct`, `enum`, `typedef`, `int f(...) { ... }`) */
    if (maybe_decl) {
        ZeusArena ta;
        zeus_arena_init(&ta, 16u * 1024u);
        ZeusInterner ti;
        zeus_interner_init(&ti, &ta);
        ZeusDiagList td;
        zeus_diag_init(&td, &ta);
        ZeusProgram tprog;
        memset(&tprog, 0, sizeof(tprog));

        ZeusBuf tprobe;
        zeus_buf_init(&tprobe);
        (void)zeus_buf_push_str(&tprobe, "#line 1 \"<repl>\"\n");
        (void)zeus_buf_push_bytes(&tprobe, cand, cand_len);
        (void)zeus_buf_push_u8(&tprobe, '\n');

        char pre_name[128];
        bool pre_is_type = false;
        extract_fn_or_type_name(trimmed, pre_name, sizeof(pre_name), &pre_is_type);
        const char *excl_type = (pre_is_type && pre_name[0] != '\0') ? pre_name : NULL;
        const char *excl_func = (!pre_is_type && pre_name[0] != '\0') ? pre_name : NULL;
        bool tok = parse_snippet_ast_ex(r, (const char *)tprobe.data, tprobe.len,
                                        NULL, excl_type, excl_func,
                                        &ta, &ti, &td, &tprog, trimmed);
        zeus_buf_free(&tprobe);
        if (tok) {
            /* Find new functions or globals defined at "<repl>" */
            const ZeusFunc *new_fn = NULL;
            size_t new_fn_cnt = 0u;
            for (const ZeusFunc *f = tprog.funcs; f != NULL; f = f->next) {
                if (f->loc.filename != NULL && strcmp(f->loc.filename, "<repl>") == 0) {
                    new_fn = f;
                    new_fn_cnt++;
                }
            }
            bool is_type_only = (new_fn_cnt == 0u);
            char decl_name[128];
            decl_name[0] = '\0';
            if (new_fn != NULL && new_fn->name.ptr != NULL) {
                (void)snprintf(decl_name, sizeof(decl_name), "%s", new_fn->name.ptr);
            } else {
                extract_type_decl_name(trimmed, decl_name, sizeof(decl_name));
            }

            /* Validate full compilation (including Safe C & IR) BEFORE committing! */
            ZeusBuf vsrc, vcap;
            zeus_buf_init(&vsrc);
            zeus_buf_init(&vcap);
            /* Reuse build_preamble_ex so persistent session vars are tagged <repl-vars>
             * (exempting interactive session state from Safe C [SC0024]!). */
            build_preamble_ex(r, &vsrc, NULL,
                              is_type_only ? decl_name : NULL,
                              !is_type_only ? decl_name : NULL);
            (void)zeus_buf_push_str(&vsrc, "#line 1 \"<repl>\"\n");
            (void)zeus_buf_push_bytes(&vsrc, cand, cand_len);
            (void)zeus_buf_push_str(&vsrc, "\nvoid __zeus_repl_chk(void) {}\n");

            ZeusContext *vctx = zeus_repl_make_ctx(r, &vcap);
            ZeusStatus vst = (vctx != NULL)
                                ? compile_and_run_void_fn(r, vctx, (const char *)vsrc.data, vsrc.len,
                                                          "__zeus_repl_chk", trimmed, &vcap, out)
                                : ZEUS_ERR_OUT_OF_MEMORY;
            if (vctx != NULL) { zeus_free(vctx); }
            zeus_buf_free(&vsrc);
            zeus_buf_free(&vcap);

            if (vst == ZEUS_OK) {
                (void)push_undo_snapshot(r);
                upsert_decl(r, decl_name, cand, new_fn_cnt > 0u, is_type_only);
            }
            zeus_diag_free(&td);
            zeus_interner_free(&ti);
            zeus_arena_free(&ta);
            zeus_buf_free(&cand_buf);
            out->elapsed_us = zeus_repl_now_us() - t0;
            out->status = vst;
            free(trimmed);
            r->eval_depth--;
            return vst;
        }
        zeus_diag_free(&td);
        zeus_interner_free(&ti);
        zeus_arena_free(&ta);
    }

    /* 7. Probe as Value-Producing Expression (stripping single trailing ';') */
    size_t expr_len = tlen;
    if (expr_len > 0u && trimmed[expr_len - 1u] == ';') {
        expr_len--;
        while (expr_len > 0u && isspace((unsigned char)trimmed[expr_len - 1u])) { expr_len--; }
    }
    ZeusBuf expr_diag_buf;
    zeus_buf_init(&expr_diag_buf);

    if (expr_len > 0u) {
        ZeusArena ea;
        zeus_arena_init(&ea, 16u * 1024u);
        ZeusInterner ei;
        zeus_interner_init(&ei, &ea);
        ZeusDiagList ed;
        zeus_diag_init(&ed, &ea);
        ZeusProgram eprog;
        memset(&eprog, 0, sizeof(eprog));

        ZeusBuf eprobe;
        zeus_buf_init(&eprobe);
        (void)zeus_buf_push_str(&eprobe, "void __zeus_repl_probe(void) {\n#line 1 \"<repl>\"\n(void)(");
        (void)zeus_buf_push_bytes(&eprobe, trimmed, expr_len);
        (void)zeus_buf_push_str(&eprobe, ");\n}\n");

        bool eok = zeus_repl_parse_snippet_ast(r, (const char *)eprobe.data, eprobe.len,
                                              &ea, &ei, &ed, &eprog, trimmed);
        zeus_buf_free(&eprobe);
        if (eok) {
            const ZeusFunc *pf = NULL;
            for (const ZeusFunc *f = eprog.funcs; f != NULL; f = f->next) {
                if (f->name.ptr != NULL && strcmp(f->name.ptr, "__zeus_repl_probe") == 0) {
                    pf = f;
                    break;
                }
            }
            const ZeusType *ety = NULL;
            const ZeusExpr *inner_e = NULL;
            if (pf != NULL && pf->body != NULL && pf->body->kind == STMT_BLOCK &&
                pf->body->block.first != NULL && pf->body->block.first->kind == STMT_EXPR) {
                const ZeusExpr *ce = pf->body->block.first->expr;
                if (ce != NULL && ce->kind == EXPR_CAST && ce->cast.operand != NULL) {
                    inner_e = ce->cast.operand;
                    /* Unwrap implicit array-to-pointer decay (UN_ADDR with elem* type over TY_ARRAY) */
                    if (inner_e->kind == EXPR_UNARY && inner_e->unary.op == UN_ADDR &&
                        inner_e->type != NULL && inner_e->type->kind == TY_PTR &&
                        inner_e->type->base != NULL && inner_e->type->base->kind != TY_ARRAY &&
                        inner_e->unary.operand != NULL && inner_e->unary.operand->type != NULL &&
                        inner_e->unary.operand->type->kind == TY_ARRAY) {
                        inner_e = inner_e->unary.operand;
                    }
                    ety = inner_e->type;
                }
            }

            if (ety != NULL) {
                bool undo_pushed = push_undo_snapshot(r);
                ZeusBuf src, cap;
                zeus_buf_init(&src);
                zeus_buf_init(&cap);
                zeus_repl_build_preamble(r, &src, NULL);

                ZeusStatus rst = ZEUS_OK;
                if (ety->kind == TY_VOID) {
                    (void)zeus_buf_push_str(&src, "void __zeus_repl_run(void) {\n#line 1 \"<repl>\"\n(");
                    (void)zeus_buf_push_bytes(&src, trimmed, expr_len);
                    (void)zeus_buf_push_str(&src, ");\n}\n");
                    ZeusContext *ctx = zeus_repl_make_ctx(r, &cap);
                    rst = (ctx != NULL)
                              ? compile_and_run_void_fn(r, ctx, (const char *)src.data, src.len,
                                                        "__zeus_repl_run", trimmed, &cap, out)
                              : ZEUS_ERR_OUT_OF_MEMORY;
                    if (ctx != NULL) { zeus_free(ctx); }
                } else if (ety->kind == TY_FUNC) {
                    /* Function designator: print signature directly */
                    ZeusBuf tb, vb;
                    zeus_buf_init(&tb);
                    zeus_buf_init(&vb);
                    zeus_repl_format_type_name(&tb, ety);
                    zeus_repl_buf_appendf(&vb, "<function %.*s>", (int)expr_len, trimmed);
                    out->type_str = zeus_repl_buf_detach(&tb);
                    out->value_str = zeus_repl_buf_detach(&vb);
                    out->has_value = true;
                } else if (ety->kind == TY_ARRAY && ety->base != NULL) {
                    /* Capture pointer to first element and pretty-print array bytes */
                    void *arr_ptr = NULL;
                    (void)zeus_buf_push_str(&src, "extern ");
                    ZeusType ptr_ty;
                    memset(&ptr_ty, 0, sizeof(ptr_ty));
                    ptr_ty.kind = TY_PTR;
                    ptr_ty.base = ety->base;
                    ptr_ty.size = r->target->ptr_size;
                    ptr_ty.align = r->target->ptr_size;
                    zeus_repl_format_type_decl(&src, &ptr_ty, "__zeus_repl_res_ptr",
                                              true, r->cfg.safec_enabled);
                    (void)zeus_buf_push_str(&src, ";\nvoid __zeus_repl_run(void) {\n#line 1 \"<repl>\"\n"
                                                 "__zeus_repl_res_ptr = (");
                    (void)zeus_buf_push_bytes(&src, trimmed, expr_len);
                    (void)zeus_buf_push_str(&src, ");\n}\n");

                    ZeusContext *ctx = zeus_repl_make_ctx(r, &cap);
                    if (ctx == NULL) {
                        rst = ZEUS_ERR_OUT_OF_MEMORY;
                    } else {
                        (void)zeus_add_symbol(ctx, "__zeus_repl_res_ptr", &arr_ptr);
                        (void)zeus_interp_allow_host_region(ctx, &arr_ptr, sizeof(arr_ptr), true);
                        rst = compile_and_run_void_fn(r, ctx, (const char *)src.data, src.len,
                                                      "__zeus_repl_run", trimmed, &cap, out);
                        if (rst == ZEUS_OK && arr_ptr != NULL) {
                            bool is_ip = (r->cfg.mode == ZEUS_REPL_INTERP);
                            size_t arr_sz = (size_t)ety->size;
                            ZeusBuf tb, vb;
                            zeus_buf_init(&tb);
                            zeus_buf_init(&vb);
                            zeus_repl_format_type_name(&tb, ety);
                            if (!is_ip || zeus_interp_ptr_valid(ctx, arr_ptr, arr_sz, false)) {
                                zeus_repl_pretty_value(r, ctx, ety, arr_ptr, arr_sz,
                                                      r->cfg.color_enabled, is_ip, &vb);
                            } else {
                                zeus_repl_buf_appendf(&vb, "(%p) <invalid>", arr_ptr);
                            }
                            out->type_str = zeus_repl_buf_detach(&tb);
                            out->value_str = zeus_repl_buf_detach(&vb);
                            out->has_value = true;
                            /* Store decayed pointer into _ */
                            uint8_t pbytes[16];
                            memset(pbytes, 0, sizeof(pbytes));
                            memcpy(pbytes, &arr_ptr, sizeof(arr_ptr));
                            relocate_rodata_ptrs(r, ctx, &ptr_ty, pbytes, 0u);
                            record_result_history(r, &ptr_ty, pbytes, sizeof(arr_ptr));
                        }
                        zeus_free(ctx);
                    }
                } else {
                    size_t res_sz = (size_t)(ety->size > 0u ? ety->size : 8u);
                    size_t alloc_sz = res_sz > 16u ? res_sz : 16u;
                    uint8_t *res_buf = (uint8_t *)calloc(1u, alloc_sz);
                    if (res_buf == NULL) {
                        rst = ZEUS_ERR_OUT_OF_MEMORY;
                    } else {
                        (void)zeus_buf_push_str(&src, "extern ");
                        zeus_repl_format_type_decl(&src, ety, "__zeus_repl_res",
                                                  true, r->cfg.safec_enabled);
                        (void)zeus_buf_push_str(&src, ";\nvoid __zeus_repl_run(void) {\n#line 1 \"<repl>\"\n"
                                                     "__zeus_repl_res = (");
                        (void)zeus_buf_push_bytes(&src, trimmed, expr_len);
                        (void)zeus_buf_push_str(&src, ");\n}\n");

                        ZeusContext *ctx = zeus_repl_make_ctx(r, &cap);
                        if (ctx == NULL) {
                            rst = ZEUS_ERR_OUT_OF_MEMORY;
                        } else {
                            (void)zeus_add_symbol(ctx, "__zeus_repl_res", res_buf);
                            (void)zeus_interp_allow_host_region(ctx, res_buf, alloc_sz, true);
                            rst = compile_and_run_void_fn(r, ctx, (const char *)src.data, src.len,
                                                          "__zeus_repl_run", trimmed, &cap, out);
                            if (rst == ZEUS_OK) {
                                bool is_ip = (r->cfg.mode == ZEUS_REPL_INTERP);
                                ZeusBuf tb, vb;
                                zeus_buf_init(&tb);
                                zeus_buf_init(&vb);
                                zeus_repl_format_type_name(&tb, ety);
                                zeus_repl_pretty_value(r, ctx, ety, res_buf, res_sz,
                                                      r->cfg.color_enabled, is_ip, &vb);
                                out->type_str = zeus_repl_buf_detach(&tb);
                                out->value_str = zeus_repl_buf_detach(&vb);
                                out->has_value = true;
                                relocate_rodata_ptrs(r, ctx, ety, res_buf, 0u);
                                record_result_history(r, ety, res_buf, res_sz);
                            }
                            zeus_free(ctx);
                        }
                        free(res_buf);
                    }
                }
                if (rst != ZEUS_OK) {
                    /* Restore pre-run snapshot on compile/trap error so session is untouched */
                    if (undo_pushed && r->undo_count > 0u) {
                        r->undo_count--;
                        restore_snapshot(r, &r->undo_ring[r->undo_count]);
                    }
                }
                zeus_buf_free(&src);
                zeus_buf_free(&cap);
                zeus_buf_free(&expr_diag_buf);
                zeus_diag_free(&ed);
                zeus_interner_free(&ei);
                zeus_arena_free(&ea);
                zeus_buf_free(&cand_buf);
                out->elapsed_us = zeus_repl_now_us() - t0;
                out->status = rst;
                free(trimmed);
                r->eval_depth--;
                return rst;
            }
        } else {
            zeus_repl_format_diags_remapped(&ed, trimmed, r->cfg.color_enabled, &expr_diag_buf);
        }
        zeus_diag_free(&ed);
        zeus_interner_free(&ei);
        zeus_arena_free(&ea);
    }

    /* 8. Execute as Statement(s) (`for (...)`, `while (...)`, `{ ... }`, `a = 1; b = 2;`) */
    {
        bool undo_pushed = push_undo_snapshot(r);
        ZeusBuf src, cap;
        zeus_buf_init(&src);
        zeus_buf_init(&cap);
        zeus_repl_build_preamble(r, &src, NULL);
        (void)zeus_buf_push_str(&src, "void __zeus_repl_run(void) {\n#line 1 \"<repl>\"\n");
        (void)zeus_buf_push_bytes(&src, cand, cand_len);
        (void)zeus_buf_push_str(&src, "\n}\n");

        ZeusContext *ctx = zeus_repl_make_ctx(r, &cap);
        ZeusStatus sst = (ctx != NULL)
                            ? compile_and_run_void_fn(r, ctx, (const char *)src.data, src.len,
                                                      "__zeus_repl_run", trimmed, &cap, out)
                            : ZEUS_ERR_OUT_OF_MEMORY;
        if (ctx != NULL) { zeus_free(ctx); }
        zeus_buf_free(&src);
        zeus_buf_free(&cap);

        if (sst != ZEUS_OK) {
            /* Roll back snapshot */
            if (undo_pushed && r->undo_count > 0u) {
                r->undo_count--;
                restore_snapshot(r, &r->undo_ring[r->undo_count]);
            }
            /* If user typed a single expression (no ';' or '{'), prefer expression diag if clearer */
            if (!added_semi && out->diag_str != NULL && out->diag_str[0] != '\0') {
                /* keep statement diag */
            } else if (expr_diag_buf.len > 0u && strchr(trimmed, ';') == NULL &&
                       strchr(trimmed, '{') == NULL && !starts_with_kw(trimmed, "for") &&
                       !starts_with_kw(trimmed, "while") && !starts_with_kw(trimmed, "if") &&
                       !starts_with_kw(trimmed, "switch")) {
                free(out->diag_str);
                out->diag_str = zeus_repl_buf_detach(&expr_diag_buf);
                save_last_err(r, out->diag_str);
            }
        }
        zeus_buf_free(&expr_diag_buf);
        zeus_buf_free(&cand_buf);
        out->elapsed_us = zeus_repl_now_us() - t0;
        out->status = sst;
        free(trimmed);
        r->eval_depth--;
        return sst;
    }
}

ZeusStatus zeus_repl_eval(ZeusRepl *r, const char *input, size_t len, ZeusReplResult *out) {
    return repl_eval_internal(r, input, len, true, out);
}

/* ---- Undo / Reset / Load / Save ---- */

ZeusStatus zeus_repl_undo(ZeusRepl *r) {
    if (r == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (r->undo_count == 0u) { return ZEUS_ERR_LIMIT; }
    r->undo_count--;
    restore_snapshot(r, &r->undo_ring[r->undo_count]);
    return ZEUS_OK;
}

void zeus_repl_reset(ZeusRepl *r) {
    if (r == NULL) { return; }
    clear_session_data(r);
    for (size_t i = 0u; i < r->undo_count; i++) {
        free_snapshot(&r->undo_ring[i]);
    }
    r->undo_count = 0u;
    for (size_t i = 0u; i < r->heap_alloc_count; i++) {
        free(r->heap_allocs[i].ptr);
    }
    r->heap_alloc_count = 0u;
    r->heap_bytes_used = 0u;
    r->str_region_count = 0u;
    zeus_arena_reset(&r->str_arena);
    free(r->last_err);
    r->last_err = NULL;
    discard_top_undo(r);
}

ZeusStatus zeus_repl_load_file(ZeusRepl *r, const char *path, ZeusReplResult *out) {
    if (r == NULL || path == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u) {
        if (out != NULL) {
            out->status = ZEUS_ERR_UNSUPPORTED;
            out->diag_str = zeus_repl_strdup("file loading is disabled in sandbox mode\n");
        }
        return ZEUS_ERR_UNSUPPORTED;
    }
    if (r->load_depth >= 8u) {
        if (out != NULL) {
            out->status = ZEUS_ERR_LIMIT;
            out->diag_str = zeus_repl_strdup("file loading nesting limit exceeded\n");
        }
        return ZEUS_ERR_LIMIT;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        if (out != NULL) {
            ZeusBuf b;
            zeus_buf_init(&b);
            zeus_repl_buf_appendf(&b, "cannot open file '%s'\n", path);
            out->diag_str = zeus_repl_buf_detach(&b);
            out->status = ZEUS_ERR_IO;
        }
        return ZEUS_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    long fsz = ftell(fp);
    if (fsz < 0 || fsz > 16L * 1024L * 1024L) { fclose(fp); return ZEUS_ERR_LIMIT; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)fsz + 1u);
    if (buf == NULL) { fclose(fp); return ZEUS_ERR_OUT_OF_MEMORY; }
    size_t nread = fread(buf, 1u, (size_t)fsz, fp);
    fclose(fp);
    buf[nread] = '\0';

    r->load_depth++;
    /* Feed line-grouped complete chunks in C-only mode (never dispatch :magic / !shell!) */
    ZeusBuf chunk, all_out;
    zeus_buf_init(&chunk);
    zeus_buf_init(&all_out);
    ZeusStatus final_st = ZEUS_OK;
    size_t pos = 0u;
    while (pos < nread) {
        size_t nl = pos;
        while (nl < nread && buf[nl] != '\n') { nl++; }
        size_t line_end = (nl < nread) ? (nl + 1u) : nl;
        (void)zeus_buf_push_bytes(&chunk, buf + pos, line_end - pos);
        pos = line_end;

        if (zeus_repl_check_complete(r, (const char *)chunk.data, chunk.len) == ZEUS_REPL_COMPLETE) {
            ZeusReplResult sub;
            memset(&sub, 0, sizeof(sub));
            ZeusStatus st = repl_eval_internal(r, (const char *)chunk.data, chunk.len, false, &sub);
            if (sub.stdout_str != NULL) {
                (void)zeus_buf_push_str(&all_out, sub.stdout_str);
            }
            if (st != ZEUS_OK) {
                if (out != NULL && sub.diag_str != NULL) {
                    free(out->diag_str);
                    out->diag_str = zeus_repl_strdup(sub.diag_str);
                }
                zeus_repl_result_free(&sub);
                final_st = st;
                break;
            }
            zeus_repl_result_free(&sub);
            zeus_buf_clear(&chunk);
        }
    }
    if (final_st == ZEUS_OK && chunk.len > 0u) {
        ZeusReplResult sub;
        memset(&sub, 0, sizeof(sub));
        final_st = repl_eval_internal(r, (const char *)chunk.data, chunk.len, false, &sub);
        if (sub.stdout_str != NULL) { (void)zeus_buf_push_str(&all_out, sub.stdout_str); }
        if (final_st != ZEUS_OK && out != NULL && sub.diag_str != NULL) {
            free(out->diag_str);
            out->diag_str = zeus_repl_strdup(sub.diag_str);
        }
        zeus_repl_result_free(&sub);
    }
    r->load_depth--;
    if (out != NULL) {
        out->status = final_st;
        if (all_out.len > 0u) { out->stdout_str = zeus_repl_buf_detach(&all_out); }
    }
    if (final_st == ZEUS_OK) {
        free(r->last_loaded_file);
        r->last_loaded_file = zeus_repl_strdup(path);
    }
    zeus_buf_free(&all_out);
    zeus_buf_free(&chunk);
    free(buf);
    return final_st;
}

typedef struct ReplReloadSavedVar {
    char *name;
    const ZeusType *type;
    uint8_t *bytes;
    size_t size;
} ReplReloadSavedVar;

ZeusStatus zeus_repl_reload_file(ZeusRepl *r, const char *path, ZeusReplResult *out) {
    if (r == NULL || path == NULL || path[0] == '\0') { return ZEUS_ERR_INVALID_ARG; }
    if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u) {
        if (out != NULL) {
            out->status = ZEUS_ERR_UNSUPPORTED;
            out->diag_str = zeus_repl_strdup("file reloading is disabled in sandbox mode\n");
        }
        return ZEUS_ERR_UNSUPPORTED;
    }
    /* Verify file exists before mutating session */
    FILE *probe = fopen(path, "rb");
    if (probe == NULL) {
        if (out != NULL) {
            ZeusBuf b;
            zeus_buf_init(&b);
            zeus_repl_buf_appendf(&b, "cannot open file '%s'\n", path);
            out->diag_str = zeus_repl_buf_detach(&b);
            out->status = ZEUS_ERR_IO;
        }
        return ZEUS_ERR_IO;
    }
    fclose(probe);

    /* 1. Snapshot live variable bytes & cloned ZeusType descriptors */
    ZeusArena type_arena;
    zeus_arena_init(&type_arena, 4u * 1024u);
    (void)zeus_repl_ensure_meta(r);

    size_t saved_cnt = 0u;
    ReplReloadSavedVar *saved = r->var_count > 0u
                                    ? (ReplReloadSavedVar *)calloc(r->var_count, sizeof(ReplReloadSavedVar))
                                    : NULL;
    if (saved != NULL) {
        for (size_t i = 0u; i < r->var_count; i++) {
            if (r->vars[i].is_result_var || r->vars[i].name == NULL ||
                r->vars[i].storage == NULL || r->vars[i].size == 0u) {
                continue;
            }
            const ZeusType *ty = zeus_repl_find_var_type(r, r->vars[i].name);
            saved[saved_cnt].name = zeus_repl_strdup(r->vars[i].name);
            saved[saved_cnt].type = ty != NULL ? zeus_interp_clone_type(&type_arena, ty) : NULL;
            saved[saved_cnt].bytes = (uint8_t *)malloc(r->vars[i].size);
            if (saved[saved_cnt].bytes != NULL) {
                memcpy(saved[saved_cnt].bytes, r->vars[i].storage, r->vars[i].size);
                saved[saved_cnt].size = r->vars[i].size;
                saved_cnt++;
            } else {
                free(saved[saved_cnt].name);
            }
        }
    }

    /* 2. Capture atomic rollback snapshot (pre-reload state) */
    ReplSnapshot rollback_sn;
    bool have_rb = capture_snapshot(r, &rollback_sn);
    size_t saved_undo_count = r->undo_count;

    /* Clear decls and vars (keep preambles) so removed fields/changed types load cleanly */
    for (size_t i = 0u; i < r->decl_count; i++) {
        free(r->decls[i].name);
        free(r->decls[i].source);
    }
    r->decl_count = 0u;
    for (size_t i = 0u; i < r->var_count; i++) {
        free(r->vars[i].name);
        free(r->vars[i].extern_decl);
        free(r->vars[i].type_decl);
        free(r->vars[i].source);
        free(r->vars[i].storage);
    }
    r->var_count = 0u;
    r->meta_valid = false;

    /* 3. Load and validate the edited file (suppress intermediate undo pushes so we don't evict user ring!) */
    ZeusReplResult load_res;
    memset(&load_res, 0, sizeof(load_res));
    bool prev_sup = r->suppress_undo;
    r->suppress_undo = true;
    ZeusStatus st = zeus_repl_load_file(r, path, &load_res);
    r->suppress_undo = prev_sup;

    /* Discard any intermediate per-chunk undo snapshots pushed during load */
    while (r->undo_count > saved_undo_count) {
        discard_top_undo(r);
    }

    if (st != ZEUS_OK) {
        /* Atomic rollback to pre-reload state */
        if (have_rb) {
            clear_session_data(r);
            restore_snapshot(r, &rollback_sn);
            free_snapshot(&rollback_sn);
            r->meta_valid = false;
        }
        if (out != NULL) {
            out->status = st;
            out->diag_str = load_res.diag_str;
            load_res.diag_str = NULL;
        }
        zeus_repl_result_free(&load_res);
        for (size_t i = 0u; i < saved_cnt; i++) {
            free(saved[i].name);
            free(saved[i].bytes);
        }
        free(saved);
        zeus_arena_free(&type_arena);
        return st;
    }

    /* 4. Migrate saved variable state into the newly loaded variable slots */
    (void)zeus_repl_ensure_meta(r);
    ZeusDiagList mig_diags;
    zeus_diag_init(&mig_diags, &type_arena);
    size_t migrated = 0u;
    for (size_t i = 0u; i < saved_cnt; i++) {
        ReplVarSlot *ns = zeus_repl_find_var_slot(r, saved[i].name);
        if (ns == NULL || ns->storage == NULL || ns->size == 0u) { continue; }
        const ZeusType *new_ty = zeus_repl_find_var_type(r, saved[i].name);
        zeus_interp_migrate_value(saved[i].type, saved[i].bytes, saved[i].size,
                                 new_ty, ns->storage, ns->size,
                                 NULL, NULL, saved[i].name, &mig_diags);
        migrated++;
    }

    /* Push pre-reload snapshot onto undo ring so :undo can revert :reload */
    if (have_rb) {
        if (r->undo_count == ZEUS_REPL_UNDO_MAX) {
            free_snapshot(&r->undo_ring[0]);
            memmove(&r->undo_ring[0], &r->undo_ring[1],
                    (ZEUS_REPL_UNDO_MAX - 1u) * sizeof(ReplSnapshot));
            r->undo_count--;
        }
        r->undo_ring[r->undo_count++] = rollback_sn;
    }

    if (out != NULL) {
        ZeusBuf msg;
        zeus_buf_init(&msg);
        if (load_res.stdout_str != NULL) {
            (void)zeus_buf_push_str(&msg, load_res.stdout_str);
        }
        for (size_t di = 0u; di < mig_diags.count; di++) {
            const ZeusDiag *d = &mig_diags.items[di];
            const char *sev = (d->severity == ZEUS_DIAG_WARNING) ? "warning"
                            : (d->severity == ZEUS_DIAG_NOTE)    ? "note"
                                                                : "error";
            zeus_repl_buf_appendf(&msg, "%s: %s\n", sev, d->message != NULL ? d->message : "");
        }
        zeus_repl_buf_appendf(&msg, "reloaded '%s' (migrated %zu variable%s)\n",
                             path, migrated, migrated == 1u ? "" : "s");
        out->status = ZEUS_OK;
        out->stdout_str = zeus_repl_buf_detach(&msg);
        out->suppress_timer = true;
    }
    zeus_diag_free(&mig_diags);
    zeus_repl_result_free(&load_res);
    for (size_t i = 0u; i < saved_cnt; i++) {
        free(saved[i].name);
        free(saved[i].bytes);
    }
    free(saved);
    zeus_arena_free(&type_arena);
    return ZEUS_OK;
}

ZeusStatus zeus_repl_save_file(const ZeusRepl *r, const char *path) {
    if (r == NULL || path == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if ((r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u) { return ZEUS_ERR_UNSUPPORTED; }
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) { return ZEUS_ERR_IO; }

    fprintf(fp, "/* Saved ZEUS REPL session */\n");
    fprintf(fp, "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n"
                "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
                "#include <math.h>\n\n");
    for (size_t i = 0u; i < r->preamble_count; i++) {
        fprintf(fp, "%s\n", r->preambles[i]);
    }
    if (r->preamble_count > 0u) { fprintf(fp, "\n"); }
    for (size_t i = 0u; i < r->decl_count; i++) {
        if (r->decls[i].is_type) { fprintf(fp, "%s\n\n", r->decls[i].source); }
    }
    for (size_t i = 0u; i < r->var_count; i++) {
        if (r->vars[i].is_result_var) { continue; }
        /* Emit clean variable definition (with original source or zero-initialized decl) */
        if (r->vars[i].source != NULL && r->vars[i].source[0] != '\0') {
            fprintf(fp, "%s", r->vars[i].source);
            size_t sl = strlen(r->vars[i].source);
            if (sl > 0u && r->vars[i].source[sl - 1u] != ';') { fputc(';', fp); }
            fputc('\n', fp);
        } else if (strncmp(r->vars[i].extern_decl, "extern ", 7u) == 0) {
            fprintf(fp, "%s\n", r->vars[i].extern_decl + 7);
        }
    }
    if (r->var_count > 0u) { fprintf(fp, "\n"); }
    for (size_t i = 0u; i < r->decl_count; i++) {
        if (!r->decls[i].is_type) { fprintf(fp, "%s\n\n", r->decls[i].source); }
    }
    bool has_main = false;
    for (size_t i = 0u; i < r->decl_count; i++) {
        if (r->decls[i].is_func && r->decls[i].name != NULL &&
            strcmp(r->decls[i].name, "main") == 0) {
            has_main = true;
            break;
        }
    }
    if (!has_main) {
        fprintf(fp, "int main(void) {\n    return 0;\n}\n");
    }
    if (fclose(fp) != 0) { return ZEUS_ERR_IO; }
    return ZEUS_OK;
}
