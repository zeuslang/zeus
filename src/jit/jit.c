#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__linux__)
#define _GNU_SOURCE
#endif

#include "jit/jit.h"
#include "backend/arm64/arm64_enc.h"
#include "backend/riscv64/rv64_enc.h"
#include "core/zeus_core.h"
#include "emit/dwarf.h"

#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) || defined(__linux__)
#include <dlfcn.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif
#endif

#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <math.h>
#include <setjmp.h>
#include <stdio.h>
#include <windows.h>

static unsigned long long *zeus_win_printf_opts(void) {
    return __local_stdio_printf_options();
}

static unsigned long long *zeus_win_scanf_opts(void) {
    return __local_stdio_scanf_options();
}

static int zeus_win_fpclassify(double x) { return fpclassify(x); }
static int zeus_win_fpclassifyf(float x) { return fpclassify(x); }
static int zeus_win_isnan(double x) { return isnan(x); }
static int zeus_win_isnanf(float x) { return isnan(x); }
static int zeus_win_isinf(double x) { return isinf(x); }
static int zeus_win_isinff(float x) { return isinf(x); }

static void *win_lookup_crt_sym(const char *name) {
    /* On Windows UCRT, functions like printf/snprintf/fprintf are inline wrappers around
     * __stdio_common_vfprintf and are not directly exported from ucrtbase.dll. Bind common
     * ISO C11 libc/libm symbols directly to the host process's UCRT implementations! */
    struct WinSym {
        const char *name;
        uintptr_t addr;
    };
#define WSYM(fn) { #fn, (uintptr_t)(void (*)(void))(fn) }
#define WSYMA(nm, fn) { nm, (uintptr_t)(void (*)(void))(fn) }
    const struct WinSym tbl[] = {
        WSYMA("__local_stdio_printf_options", zeus_win_printf_opts),
        WSYMA("__local_stdio_scanf_options", zeus_win_scanf_opts),
        WSYM(printf), WSYM(fprintf), WSYM(sprintf), WSYM(snprintf),
        WSYM(vprintf), WSYM(vfprintf), WSYM(vsprintf), WSYM(vsnprintf),
        WSYM(scanf), WSYM(fscanf), WSYM(sscanf), WSYM(vsscanf),
        WSYMA("__mingw_printf", printf), WSYMA("__mingw_fprintf", fprintf),
        WSYMA("__mingw_sprintf", sprintf), WSYMA("__mingw_snprintf", snprintf),
        WSYMA("__mingw_vprintf", vprintf), WSYMA("__mingw_vfprintf", vfprintf),
        WSYMA("__mingw_vsprintf", vsprintf), WSYMA("__mingw_vsnprintf", vsnprintf),
        WSYMA("__mingw_scanf", scanf), WSYMA("__mingw_fscanf", fscanf),
        WSYMA("__mingw_sscanf", sscanf), WSYMA("__mingw_vsscanf", vsscanf),
        WSYM(puts), WSYM(putchar), WSYM(fputs), WSYM(fputc), WSYM(fgets),
        WSYM(fwrite), WSYM(fread), WSYM(fopen), WSYM(fclose), WSYM(fflush),
        WSYM(fseek), WSYM(ftell), WSYM(rewind), WSYM(feof), WSYM(ferror),
        WSYM(malloc), WSYM(calloc), WSYM(realloc), WSYM(free),
        WSYM(memcpy), WSYM(memmove), WSYM(memset), WSYM(memcmp), WSYM(memchr),
        WSYM(strlen), WSYM(strcmp), WSYM(strncmp), WSYM(strcpy), WSYM(strncpy),
        WSYM(strcat), WSYM(strncat), WSYM(strchr), WSYM(strrchr), WSYM(strstr),
        WSYM(strtol), WSYM(strtoll), WSYM(strtoul), WSYM(strtoull), WSYM(strtod),
        WSYM(atoi), WSYM(atol), WSYM(atoll), WSYM(atof),
        WSYM(qsort), WSYM(bsearch), WSYM(abs), WSYM(labs), WSYM(llabs), WSYM(exit), WSYM(atexit), WSYM(abort),
        WSYM(sin), WSYM(cos), WSYM(tan), WSYM(asin), WSYM(acos), WSYM(atan), WSYM(atan2),
        WSYM(sinf), WSYM(cosf), WSYM(tanf), WSYM(atan2f),
        WSYM(sqrt), WSYM(sqrtf), WSYM(fabs), WSYM(fabsf), WSYM(copysign), WSYM(copysignf),
        WSYM(floor), WSYM(floorf), WSYM(ceil), WSYM(ceilf), WSYM(round), WSYM(trunc),
        WSYM(fmod), WSYM(pow), WSYM(powf), WSYM(exp), WSYM(expf), WSYM(log), WSYM(logf),
        WSYM(log10), WSYM(log2), WSYM(ldexp), WSYM(frexp),
        WSYMA("__fpclassify", zeus_win_fpclassify),
        WSYMA("__fpclassifyf", zeus_win_fpclassifyf),
        WSYMA("__isnan", zeus_win_isnan),
        WSYMA("__isnanf", zeus_win_isnanf),
        WSYMA("__isinf", zeus_win_isinf),
        WSYMA("__isinff", zeus_win_isinff),
        WSYM(longjmp),
#ifdef __MINGW32__
#if defined(__aarch64__) || defined(_M_ARM64)
        WSYMA("__mingw_longjmp", __mingw_longjmp),
        WSYMA("_setjmpex", _setjmpex),
#endif
#endif
    };
#undef WSYMA
#undef WSYM
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(tbl); i++) {
        if (strcmp(tbl[i].name, name) == 0) {
            void *p = NULL;
            memcpy(&p, &tbl[i].addr, sizeof(p));
            return p;
        }
    }
    return NULL;
}
#endif

/* =========================================================================
 * Per-Thread JIT TLS Runtime (pthread_key_t on POSIX, TlsAlloc on Windows)
 * ========================================================================= */

typedef struct ZeusJitTlsState ZeusJitTlsState;
typedef struct ZeusJitTlvDesc ZeusJitTlvDesc;

typedef struct ZeusJitTlsBlock {
    ZeusJitTlsState *owner;
    struct ZeusJitTlsBlock *prev;
    struct ZeusJitTlsBlock *next;
    void *raw_alloc;
    uint8_t *data;
} ZeusJitTlsBlock;

struct ZeusJitTlvDesc {
    void *(*thunk)(ZeusJitTlvDesc *desc);
    ZeusJitTlsState *state;
    uint64_t offset;
};

struct ZeusJitTlsState {
    uint8_t *template_data;
    size_t tls_size;
    size_t tls_align;
    ZeusJitTlvDesc *descs;
    size_t desc_count;
    ZeusJitTlsBlock *head;
#if defined(_WIN32)
    DWORD key;
    CRITICAL_SECTION mu;
#elif defined(__APPLE__) || defined(__linux__)
    pthread_key_t key;
    pthread_mutex_t mu;
#endif
};

#if defined(__APPLE__) || defined(__linux__)
static void jit_tls_thread_destructor(void *ptr) {
    ZeusJitTlsBlock *blk = (ZeusJitTlsBlock *)ptr;
    if (blk == NULL || blk->owner == NULL) { return; }
    ZeusJitTlsState *st = blk->owner;
    (void)pthread_mutex_lock(&st->mu);
    if (blk->prev != NULL) { blk->prev->next = blk->next; }
    else if (st->head == blk) { st->head = blk->next; }
    if (blk->next != NULL) { blk->next->prev = blk->prev; }
    (void)pthread_mutex_unlock(&st->mu);
    free(blk->raw_alloc);
    free(blk);
}
#endif

#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
static void *zeus_jit_tlv_get_addr(ZeusJitTlvDesc *desc) {
    ZeusJitTlsState *st = desc->state;
    ZeusJitTlsBlock *blk = NULL;
#if defined(_WIN32)
    blk = (ZeusJitTlsBlock *)TlsGetValue(st->key);
#elif defined(__APPLE__) || defined(__linux__)
    blk = (ZeusJitTlsBlock *)pthread_getspecific(st->key);
#endif
    if (blk == NULL) {
        blk = (ZeusJitTlsBlock *)calloc(1u, sizeof(ZeusJitTlsBlock));
        if (blk == NULL) { return NULL; }
        size_t al = st->tls_align >= 16u ? st->tls_align : 16u;
        size_t alloc_sz = st->tls_size + al;
        void *raw = calloc(1u, alloc_sz);
        if (raw == NULL) {
            free(blk);
            return NULL;
        }
        uintptr_t p = ((uintptr_t)raw + (uintptr_t)(al - 1u)) & ~(uintptr_t)(al - 1u);
        blk->owner = st;
        blk->raw_alloc = raw;
        blk->data = (uint8_t *)p;
        if (st->tls_size > 0u && st->template_data != NULL) {
            memcpy(blk->data, st->template_data, st->tls_size);
        }
#if defined(_WIN32)
        EnterCriticalSection(&st->mu);
        blk->next = st->head;
        if (st->head != NULL) { st->head->prev = blk; }
        st->head = blk;
        LeaveCriticalSection(&st->mu);
        (void)TlsSetValue(st->key, blk);
#elif defined(__APPLE__) || defined(__linux__)
        (void)pthread_mutex_lock(&st->mu);
        blk->next = st->head;
        if (st->head != NULL) { st->head->prev = blk; }
        st->head = blk;
        (void)pthread_mutex_unlock(&st->mu);
        (void)pthread_setspecific(st->key, blk);
#endif
    }
    return blk->data + desc->offset;
}
#endif

static void jit_tls_state_free(ZeusJitTlsState *st) {
    if (st == NULL) { return; }
#if defined(_WIN32)
    (void)TlsFree(st->key);
    EnterCriticalSection(&st->mu);
    ZeusJitTlsBlock *cur = st->head;
    st->head = NULL;
    LeaveCriticalSection(&st->mu);
    while (cur != NULL) {
        ZeusJitTlsBlock *nxt = cur->next;
        free(cur->raw_alloc);
        free(cur);
        cur = nxt;
    }
    DeleteCriticalSection(&st->mu);
#elif defined(__APPLE__) || defined(__linux__)
    (void)pthread_key_delete(st->key);
    (void)pthread_mutex_lock(&st->mu);
    ZeusJitTlsBlock *cur = st->head;
    st->head = NULL;
    (void)pthread_mutex_unlock(&st->mu);
    while (cur != NULL) {
        ZeusJitTlsBlock *nxt = cur->next;
        free(cur->raw_alloc);
        free(cur);
        cur = nxt;
    }
    (void)pthread_mutex_destroy(&st->mu);
#endif
    free(st->template_data);
    free(st->descs);
    free(st);
}

#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
static ZeusJitTlsState *jit_tls_state_create(const ZeusObjImage *obj, size_t *out_tbss_off) {
    size_t tal = obj->tls_align >= 16u ? (size_t)obj->tls_align : 16u;
    size_t tbss_off = 0u;
    size_t tls_sz = 0u;
    if (!zeus_align_up_size(obj->tdata.len, tal, &tbss_off) ||
        !zeus_add_size(tbss_off, (size_t)obj->tbss_size, &tls_sz)) {
        return NULL;
    }
    if (tls_sz == 0u) { tls_sz = 16u; }
    ZeusJitTlsState *st = (ZeusJitTlsState *)calloc(1u, sizeof(ZeusJitTlsState));
    if (st == NULL) { return NULL; }
    st->template_data = (uint8_t *)calloc(1u, tls_sz);
    st->descs = (ZeusJitTlvDesc *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u,
                                        sizeof(ZeusJitTlvDesc));
    if (st->template_data == NULL || st->descs == NULL) {
        free(st->template_data);
        free(st->descs);
        free(st);
        return NULL;
    }
    if (obj->tdata.len > 0u) {
        memcpy(st->template_data, obj->tdata.data, obj->tdata.len);
    }
    st->tls_size = tls_sz;
    st->tls_align = tal;
    st->desc_count = obj->sym_count;
#if defined(_WIN32)
    st->key = TlsAlloc();
    if (st->key == TLS_OUT_OF_INDEXES) {
        free(st->template_data);
        free(st->descs);
        free(st);
        return NULL;
    }
    InitializeCriticalSection(&st->mu);
#elif defined(__APPLE__) || defined(__linux__)
    if (pthread_mutex_init(&st->mu, NULL) != 0) {
        free(st->template_data);
        free(st->descs);
        free(st);
        return NULL;
    }
    if (pthread_key_create(&st->key, jit_tls_thread_destructor) != 0) {
        (void)pthread_mutex_destroy(&st->mu);
        free(st->template_data);
        free(st->descs);
        free(st);
        return NULL;
    }
#endif
    *out_tbss_off = tbss_off;
    return st;
}
#endif

static void jit_unmap_region(void *ptr, size_t sz) {
    if (ptr == NULL) { return; }
#if defined(_WIN32)
    (void)sz;
    (void)VirtualFree(ptr, 0u, MEM_RELEASE);
#elif defined(__APPLE__) || defined(__linux__)
    if (sz > 0u) { (void)munmap(ptr, sz); }
#else
    (void)sz;
#endif
}

static void jit_unmap_code_and_data(uint8_t *code_mem, size_t code_map_size,
                                    uint8_t *data_mem, size_t data_map_size) {
#if defined(_WIN32)
    if (code_mem != NULL && data_mem != NULL &&
        data_mem == code_mem + code_map_size) {
        jit_unmap_region(code_mem, code_map_size + data_map_size);
        return;
    }
#endif
    jit_unmap_region(code_mem, code_map_size);
    jit_unmap_region(data_mem, data_map_size);
}

#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
static uint8_t *jit_alloc_near_code_macos_arm64(uint8_t *code_mem, size_t code_map_size,
                                                size_t data_map_size) {
    /* On Apple Silicon, MAP_JIT pages cannot be split into RW non-exec data, so allocate
     * data_mem via a separate non-MAP_JIT mmap hinted adjacent to code_mem so ADRP (+-4GiB)
     * stays in range even under ASLR / MAP_JIT VA separation. Never use MAP_FIXED. */
    void *hint = (void *)(code_mem + code_map_size);
    void *draw = mmap(hint, data_map_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (draw == MAP_FAILED) {
        return NULL;
    }
    uint64_t span = (uint64_t)code_map_size + (uint64_t)data_map_size + 4096u;
    uint64_t limit = (span < (UINT64_C(1) << 32)) ? ((UINT64_C(1) << 32) - span) : 0u;
    uintptr_t a = (uintptr_t)draw;
    uintptr_t b = (uintptr_t)code_mem;
    uint64_t dist = (a >= b) ? (uint64_t)(a - b) : (uint64_t)(b - a);
    if (dist < limit) {
        return (uint8_t *)draw;
    }
    static const size_t k_below_steps[] = {
        1u * 1024u * 1024u,
        16u * 1024u * 1024u,
        64u * 1024u * 1024u,
        256u * 1024u * 1024u
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_below_steps); i++) {
        size_t step = k_below_steps[i];
        if (step < data_map_size) { step = data_map_size; }
        if ((uintptr_t)code_mem <= step) { continue; }
        void *bhint = (void *)(code_mem - step);
        void *cand = mmap(bhint, data_map_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANON, -1, 0);
        if (cand == MAP_FAILED) { continue; }
        uintptr_t ca = (uintptr_t)cand;
        uint64_t cdist = (ca >= b) ? (uint64_t)(ca - b) : (uint64_t)(b - ca);
        if (cdist < limit) {
            (void)munmap(draw, data_map_size);
            return (uint8_t *)cand;
        }
        (void)munmap(cand, data_map_size);
    }
    return (uint8_t *)draw;
}
#endif

void zeus_jit_init(ZeusJitImage *jit) {
    ZEUS_ASSERT(jit != NULL);
    memset(jit, 0, sizeof(*jit));
}

void zeus_jit_free(ZeusJitImage *jit) {
    if (jit == NULL) {
        return;
    }
#if defined(_WIN32)
    if (jit->win_pdata != NULL) {
        (void)RtlDeleteFunctionTable((PRUNTIME_FUNCTION)jit->win_pdata);
        jit->win_pdata = NULL;
    }
#endif
    jit_unmap_code_and_data(jit->code_mem, jit->code_map_size,
                            jit->data_mem, jit->data_map_size);
#if defined(__linux__)
    if (jit->libm_handle != NULL) {
        (void)dlclose(jit->libm_handle);
        jit->libm_handle = NULL;
    }
    if (jit->libgcc_handle != NULL) {
        (void)dlclose(jit->libgcc_handle);
        jit->libgcc_handle = NULL;
    }
#elif defined(_WIN32)
    if (jit->libm_handle != NULL) {
        (void)FreeLibrary((HMODULE)jit->libm_handle);
        jit->libm_handle = NULL;
    }
    if (jit->libgcc_handle != NULL) {
        (void)FreeLibrary((HMODULE)jit->libgcc_handle);
        jit->libgcc_handle = NULL;
    }
#endif
    jit_tls_state_free((ZeusJitTlsState *)jit->tls_state);
    jit->tls_state = NULL;
    free(jit->exports);
    jit->code_mem = NULL;
    jit->code_map_size = 0u;
    jit->data_mem = NULL;
    jit->data_map_size = 0u;
    jit->exports = NULL;
    jit->export_count = 0u;
}

#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
static size_t host_page_size(void) {
#if defined(__APPLE__) || defined(__linux__)
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) {
        return (size_t)ps;
    }
#elif defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    if (si.dwPageSize > 0u) {
        return (size_t)si.dwPageSize;
    }
#endif
    return 16384u;
}

static bool signed_addr_diff(uintptr_t dst, uintptr_t src, int64_t *out) {
    if (dst >= src) {
        uint64_t d = (uint64_t)(dst - src);
        if (d > (uint64_t)INT64_MAX) { return false; }
        *out = (int64_t)d;
        return true;
    }
    uint64_t d = (uint64_t)(src - dst);
    if (d > (uint64_t)INT64_MAX) { return false; }
    *out = -(int64_t)d;
    return true;
}
#endif

bool zeus_jit_load(ZeusJitImage *jit, const ZeusObjImage *obj,
                  ZeusHostSymLookupFn host_lookup, void *lookup_userdata,
                  ZeusDiagList *diags) {
    ZEUS_ASSERT(jit != NULL && obj != NULL && diags != NULL);
    zeus_jit_free(jit);

#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    (void)host_lookup;
    (void)lookup_userdata;
    ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "JIT execution is not supported on this host OS yet");
    return false;
#else
    if (obj->target->arch != ZEUS_ARCH_ARM64 &&
        obj->target->arch != ZEUS_ARCH_X86_64 &&
        obj->target->arch != ZEUS_ARCH_RISCV64) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                      "in-process JIT supports ARM64, x86_64, and RISC-V 64 host targets only");
        return false;
    }

    size_t page_sz = host_page_size();

    /* Code region layout: [ .text | veneers/TLS trampolines (48B/sym) | GOT (8B/sym) | .rodata ] */
    size_t text_len = obj->text.len;
    size_t veneers_off = 0u;
    size_t max_veneers = 0u;
    size_t got_off = 0u;
    size_t max_got = 0u;
    size_t rodata_off = 0u;
    size_t code_needed = 0u;
    size_t code_map_size = 0u;
    size_t bss_off = 0u;
    size_t data_needed = 0u;
    size_t data_map_size = 0u;
    uint8_t *code_mem = NULL;
    uint8_t *data_mem = NULL;
    ZeusJitTlsState *tls_state = NULL;
    uintptr_t *sym_addrs = NULL;
    uintptr_t *veneer_addrs = NULL;
    uint8_t *sym_used = NULL;
    ZeusJitSym *exports = NULL;
#if defined(_WIN32)
    ZeusBuf win_pdata_buf, win_xdata_buf;
    zeus_buf_init(&win_pdata_buf);
    zeus_buf_init(&win_xdata_buf);
    size_t win_xdata_off = 0u;
    size_t win_pdata_off = 0u;
    size_t win_pdata_len = 0u;
#endif

    size_t ro_al = obj->rodata_align > 16u ? (size_t)obj->rodata_align : 16u;
    if ((ro_al & (ro_al - 1u)) != 0u) { ro_al = 64u; }
    if (ro_al > page_sz) { ro_al = page_sz; }
    size_t veneer_slots = obj->sym_count;
    for (uint32_t ri = 0u; ri < obj->reloc_count; ri++) {
        if (obj->relocs[ri].section == ZEUS_SEC_TEXT && obj->relocs[ri].addend != 0) {
            veneer_slots++;
        }
    }

    if (!zeus_align_up_size(text_len, 16u, &veneers_off) ||
        !zeus_mul_size(veneer_slots, 48u, &max_veneers) ||
        !zeus_add_size(veneers_off, max_veneers, &got_off) ||
        !zeus_align_up_size(got_off, 8u, &got_off) ||
        !zeus_mul_size(obj->sym_count, 8u, &max_got) ||
        !zeus_add_size(got_off, max_got, &rodata_off) ||
        !zeus_align_up_size(rodata_off, ro_al, &rodata_off) ||
        !zeus_add_size(rodata_off, obj->rodata.len, &code_needed)) {
        goto fail;
    }
#if defined(_WIN32)
    if (obj->func_count > 0u) {
        if (!zeus_align_up_size(code_needed, 4u, &win_xdata_off) ||
            !zeus_win_build_unwind(obj, 0u, (uint32_t)win_xdata_off, false,
                                  &win_pdata_buf, &win_xdata_buf, NULL) ||
            !zeus_add_size(win_xdata_off, win_xdata_buf.len, &win_pdata_off) ||
            !zeus_align_up_size(win_pdata_off, 4u, &win_pdata_off) ||
            !zeus_add_size(win_pdata_off, win_pdata_buf.len, &code_needed)) {
            goto fail;
        }
    }
#endif
    if (code_needed == 0u) { code_needed = 16u; }
    if (!zeus_align_up_size(code_needed, page_sz, &code_map_size)) {
        goto fail;
    }

    /* Check whether any defined symbol lives in .data/.bss or .tdata/.tbss (even if zero-sized) */
    bool need_data = (obj->data.len > 0u || obj->bss_size > 0u);
    bool need_tls = (obj->tdata.len > 0u || obj->tbss_size > 0u);
    if (!need_data || !need_tls) {
        for (uint32_t i = 0u; i < obj->sym_count; i++) {
            if (!obj->syms[i].is_defined) { continue; }
            if (obj->syms[i].section == ZEUS_SEC_DATA || obj->syms[i].section == ZEUS_SEC_BSS) {
                need_data = true;
            } else if (obj->syms[i].section == ZEUS_SEC_TDATA || obj->syms[i].section == ZEUS_SEC_TBSS) {
                need_tls = true;
            }
        }
    }

    /* Writable non-executable RW data region: [ .data | .bss ] */
    if (need_data) {
        size_t bss_al = obj->bss_align > 16u ? (size_t)obj->bss_align : 16u;
        if ((bss_al & (bss_al - 1u)) != 0u) { bss_al = 64u; }
        if (bss_al > page_sz) { bss_al = page_sz; }
        if (!zeus_align_up_size(obj->data.len, bss_al, &bss_off) ||
            !zeus_add_size(bss_off, (size_t)obj->bss_size, &data_needed) ||
            !zeus_align_up_size(data_needed > 0u ? data_needed : 16u, page_sz, &data_map_size)) {
            goto fail;
        }
    }

#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    void *raw = mmap(NULL, code_map_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    if (raw == MAP_FAILED) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "failed allocating JIT code region");
        goto fail;
    }
    code_mem = (uint8_t *)raw;
    if (need_data) {
        data_mem = jit_alloc_near_code_macos_arm64(code_mem, code_map_size, data_map_size);
        if (data_mem == NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "failed allocating JIT data region");
            goto fail;
        }
    }
#else
    /* Reserve a single contiguous VA range [code | data] so PC-relative relocations
     * (ADRP / RIP32 / PCREL_HI20) are guaranteed in range even under ASLR.
     * Code subrange is protected RX at finalize time while data subrange remains RW. */
    size_t total_map_size = 0u;
    if (!zeus_add_size(code_map_size, data_map_size, &total_map_size)) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "JIT allocation size overflow");
        goto fail;
    }
#if defined(_WIN32)
    void *raw = VirtualAlloc(NULL, total_map_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (raw == NULL) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "failed allocating JIT code/data region");
        goto fail;
    }
#else
    void *raw = mmap(NULL, total_map_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON, -1, 0);
    if (raw == MAP_FAILED) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "failed allocating JIT code/data region");
        goto fail;
    }
#endif
    code_mem = (uint8_t *)raw;
    if (need_data) {
        data_mem = code_mem + code_map_size;
    }
#endif

    if (data_mem != NULL && obj->data.len > 0u) {
        memcpy(data_mem, obj->data.data, obj->data.len);
    }

    size_t tbss_off_in_tls = 0u;
    if (need_tls) {
        tls_state = jit_tls_state_create(obj, &tbss_off_in_tls);
        if (tls_state == NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "failed allocating JIT TLS state");
            goto fail;
        }
    }
    sym_addrs = (uintptr_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u,
                                    sizeof(uintptr_t));
    veneer_addrs = (uintptr_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u,
                                       sizeof(uintptr_t));
    if (sym_addrs == NULL || veneer_addrs == NULL) {
        goto fail;
    }

    sym_used = (uint8_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u, 1u);
    if (sym_used == NULL) {
        goto fail;
    }
    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        if (obj->relocs[i].sym_idx < obj->sym_count) {
            sym_used[obj->relocs[i].sym_idx] = 1u;
        }
    }

    /* Resolve every symbol to its runtime virtual address */
    size_t export_count = 0u;
    bool ok = true;
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        if (s->is_defined) {
            if (s->section == ZEUS_SEC_TEXT) {
                sym_addrs[i] = (uintptr_t)(code_mem + s->offset);
            } else if (s->section == ZEUS_SEC_RODATA) {
                sym_addrs[i] = (uintptr_t)(code_mem + rodata_off + s->offset);
            } else if (s->section == ZEUS_SEC_DATA) {
                if (data_mem == NULL || s->offset > data_map_size) {
                    ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                                  "JIT link error: .data symbol offset out of bounds");
                    ok = false;
                    break;
                }
                sym_addrs[i] = (uintptr_t)(data_mem + s->offset);
            } else if (s->section == ZEUS_SEC_BSS) {
                if (data_mem == NULL || s->offset > data_map_size - bss_off) {
                    ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                                  "JIT link error: .bss symbol offset out of bounds");
                    ok = false;
                    break;
                }
                sym_addrs[i] = (uintptr_t)(data_mem + bss_off + s->offset);
            } else if (s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS) {
                if (tls_state == NULL) {
                    ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                                  "JIT link error: missing TLS state for thread-local symbol");
                    ok = false;
                    break;
                }
                ZeusJitTlvDesc *desc = &tls_state->descs[i];
                desc->thunk = zeus_jit_tlv_get_addr;
                desc->state = tls_state;
                desc->offset = (s->section == ZEUS_SEC_TDATA)
                                   ? s->offset
                                   : ((uint64_t)tbss_off_in_tls + s->offset);
                sym_addrs[i] = (uintptr_t)desc;
            }
            if (s->is_global) {
                export_count++;
            }
        } else if (sym_used[i]) {
            if (strcmp(s->name.ptr, "_tls_index") == 0) {
                sym_addrs[i] = (uintptr_t)code_mem;
                continue;
            }
            void *addr = NULL;
            if (host_lookup != NULL) {
                addr = host_lookup(s->name.ptr, lookup_userdata);
            }
            if (addr == NULL) {
#if defined(_WIN32)
                addr = win_lookup_crt_sym(s->name.ptr);
                static const char *const k_win_dlls[] = {
                    NULL, "ucrtbase.dll", "msvcrt.dll", "ntdll.dll", "kernel32.dll"
                };
                for (size_t di = 0u; di < ZEUS_ARRAY_LEN(k_win_dlls) && addr == NULL; di++) {
                    HMODULE hm = GetModuleHandleA(k_win_dlls[di]);
                    if (hm == NULL && di == 1u) {
                        if (jit->libm_handle == NULL) {
                            jit->libm_handle = (void *)LoadLibraryA("ucrtbase.dll");
                        }
                        hm = (HMODULE)jit->libm_handle;
                    }
                    if (hm != NULL) {
                        FARPROC fp = GetProcAddress(hm, s->name.ptr);
                        if (fp != NULL) {
                            uintptr_t fp_val = (uintptr_t)fp;
                            memcpy(&addr, &fp_val, sizeof(addr));
                        }
                    }
                }
                if (addr == NULL && strncmp(s->name.ptr, "pthread_", 8u) == 0) {
                    if (jit->libgcc_handle == NULL) {
                        jit->libgcc_handle = (void *)LoadLibraryA("libwinpthread-1.dll");
                    }
                    if (jit->libgcc_handle != NULL) {
                        FARPROC fp = GetProcAddress((HMODULE)jit->libgcc_handle, s->name.ptr);
                        if (fp != NULL) {
                            uintptr_t fp_val = (uintptr_t)fp;
                            memcpy(&addr, &fp_val, sizeof(addr));
                        }
                    }
                }
#else
                addr = dlsym(RTLD_DEFAULT, s->name.ptr);
#endif
            }
#ifdef __linux__
            if (addr == NULL) {
                if (jit->libm_handle == NULL) {
                    jit->libm_handle = dlopen("libm.so.6", RTLD_LAZY);
                }
                if (jit->libm_handle != NULL) {
                    addr = dlsym(jit->libm_handle, s->name.ptr);
                }
            }
            if (addr == NULL) {
                if (jit->libgcc_handle == NULL) {
                    jit->libgcc_handle = dlopen("libgcc_s.so.1", RTLD_LAZY);
                }
                if (jit->libgcc_handle != NULL) {
                    addr = dlsym(jit->libgcc_handle, s->name.ptr);
                }
            }
#endif
            if (addr == NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                               "JIT link error: undefined symbol '%s'", s->name.ptr);
                ok = false;
            } else {
                sym_addrs[i] = (uintptr_t)addr;
            }
        }
    }
    free(sym_used);
    sym_used = NULL;

    if (!ok) {
        goto fail;
    }

    /* Enter W^X write mode on Apple Silicon */
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    pthread_jit_write_protect_np(0);
#endif

    if (text_len > 0u) {
        memcpy(code_mem, obj->text.data, text_len);
    }
    if (obj->rodata.len > 0u) {
        memcpy(code_mem + rodata_off, obj->rodata.data, obj->rodata.len);
    }
    /* Populate read-only GOT table with exact 64-bit address of every symbol */
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        zeus_write_le64(code_mem + got_off + (size_t)i * 8u, (uint64_t)sym_addrs[i]);
    }

    /* Apply relocations */
    size_t next_veneer_off = veneers_off;
    for (uint32_t i = 0u; i < obj->reloc_count && ok; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if (r->sym_idx >= obj->sym_count) {
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                          "jit: relocation symbol index out of range");
            ok = false;
            break;
        }
        const char *rsym_name = obj->syms[r->sym_idx].name.ptr != NULL
                                    ? obj->syms[r->sym_idx].name.ptr
                                    : "<unnamed>";
        uintptr_t target = (uintptr_t)((uint64_t)sym_addrs[r->sym_idx] + (uint64_t)r->addend);

        if (r->section == ZEUS_SEC_DATA) {
            if (data_mem == NULL || r->offset + 8u > obj->data.len) {
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                              "jit: .data relocation out of bounds");
                ok = false;
                break;
            }
            if (r->kind == ZEUS_RELOC_ABS64) {
                zeus_write_le64(data_mem + r->offset, (uint64_t)target);
            }
            continue;
        }

        if (r->section == ZEUS_SEC_TDATA) {
            if (tls_state == NULL || r->offset + 8u > tls_state->tls_size) {
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                              "jit: .tdata relocation out of bounds");
                ok = false;
                break;
            }
            if (r->kind == ZEUS_RELOC_ABS64) {
                zeus_write_le64(tls_state->template_data + r->offset, (uint64_t)target);
            }
            continue;
        }

        if (r->section != ZEUS_SEC_TEXT || r->offset + 4u > text_len) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "JIT relocation out of bounds");
            ok = false;
            break;
        }

        uintptr_t place = (uintptr_t)(code_mem + r->offset);
        uint32_t existing = zeus_read_le32(code_mem + r->offset);

        switch (r->kind) {
            case ZEUS_RELOC_ARM64_CALL26: {
                int64_t delta = 0;
                bool in_range = signed_addr_diff(target, place, &delta) &&
                                (delta & 3) == 0 &&
                                delta >= -(INT64_C(1) << 27) &&
                                delta < (INT64_C(1) << 27);
                if (!in_range) {
                    uintptr_t vaddr = (r->addend == 0) ? veneer_addrs[r->sym_idx] : 0u;
                    if (vaddr == 0u) {
                        if (next_veneer_off + 16u > got_off) {
                            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                          "jit: ARM64 veneer pool exhausted");
                            ok = false;
                            break;
                        }
                        uint8_t *vptr = code_mem + next_veneer_off;
                        zeus_write_le32(vptr + 0u, arm64_ldr_lit64(ARM64_X16, 2));
                        zeus_write_le32(vptr + 4u, arm64_br(ARM64_X16));
                        zeus_write_le64(vptr + 8u, (uint64_t)target);
                        vaddr = (uintptr_t)vptr;
                        if (r->addend == 0) { veneer_addrs[r->sym_idx] = vaddr; }
                        next_veneer_off += 16u;
                    }
                    bool vok = signed_addr_diff(vaddr, place, &delta);
                    if (!vok || (delta & 3) != 0 ||
                        delta < -(INT64_C(1) << 27) || delta >= (INT64_C(1) << 27)) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: ARM64 veneer branch out of range");
                        ok = false;
                        break;
                    }
                }
                uint32_t branch_word = ((existing & 0xfc000000u) == 0x14000000u)
                                           ? arm64_b((int32_t)(delta / 4))
                                           : arm64_bl((int32_t)(delta / 4));
                zeus_write_le32(code_mem + r->offset, branch_word);
                break;
            }

            case ZEUS_RELOC_ARM64_ADRP21: {
                if (!obj->syms[r->sym_idx].is_defined &&
                    strcmp(rsym_name, "_tls_index") == 0) {
                    zeus_write_le32(code_mem + r->offset, 0xd503201fu); /* NOP */
                    break;
                }
                uintptr_t pc_page = place & ~(uintptr_t)0xfffu;
                uintptr_t sym_page = target & ~(uintptr_t)0xfffu;
                int64_t page_bytes = 0;
                if (!signed_addr_diff(sym_page, pc_page, &page_bytes)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: ARM64 ADRP21 address delta overflow for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                int64_t page_delta = page_bytes / 4096;
                if (page_delta < -(INT64_C(1) << 20) || page_delta >= (INT64_C(1) << 20)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: ARM64 ADRP21 relocation out of +-4GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                uint32_t rd = existing & 31u;
                zeus_write_le32(code_mem + r->offset, arm64_adrp(rd, (int32_t)page_delta));
                break;
            }

            case ZEUS_RELOC_ARM64_ADD_LO12: {
                uint32_t lo12 = (uint32_t)(target & 0xfffu);
                uint32_t rd = existing & 31u;
                uint32_t rn = (existing >> 5) & 31u;
                zeus_write_le32(code_mem + r->offset, arm64_add_imm(true, rd, rn, lo12, false));
                break;
            }

            case ZEUS_RELOC_ARM64_GOT_ADRP:
            case ZEUS_RELOC_ARM64_TLVP_PAGE21: {
                uintptr_t got_slot = (uintptr_t)(code_mem + got_off + (size_t)r->sym_idx * 8u);
                uintptr_t pc_page = place & ~(uintptr_t)0xfffu;
                uintptr_t slot_page = got_slot & ~(uintptr_t)0xfffu;
                int64_t page_bytes = 0;
                if (!signed_addr_diff(slot_page, pc_page, &page_bytes)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: ARM64 GOT/TLVP ADRP address delta overflow for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                int64_t page_delta = page_bytes / 4096;
                if (page_delta < -(INT64_C(1) << 20) || page_delta >= (INT64_C(1) << 20)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: ARM64 GOT/TLVP ADRP out of +-4GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                uint32_t rd = existing & 31u;
                zeus_write_le32(code_mem + r->offset, arm64_adrp(rd, (int32_t)page_delta));
                break;
            }

            case ZEUS_RELOC_ARM64_GOT_LD64:
            case ZEUS_RELOC_ARM64_TLVP_PAGEOFF12: {
                uintptr_t got_slot = (uintptr_t)(code_mem + got_off + (size_t)r->sym_idx * 8u);
                uint32_t lo12 = (uint32_t)(got_slot & 0xfffu);
                uint32_t rt = existing & 31u;
                uint32_t rn = (existing >> 5) & 31u;
                zeus_write_le32(code_mem + r->offset, arm64_ldr_uoff(8u, rt, rn, lo12));
                break;
            }

            case ZEUS_RELOC_ARM64_WIN_LD32_LO12: {
                /* NOP out Windows TEB sequence: ldr w9; ldr x10,[x18,#0x58]; ldr x10,[x10,x9,lsl#3] */
                if (r->offset + 12u > text_len) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: ARM64 Windows TLS relocation out of bounds");
                    ok = false;
                    break;
                }
                zeus_write_le32(code_mem + r->offset + 0u, 0xd503201fu);
                zeus_write_le32(code_mem + r->offset + 4u, 0xd503201fu);
                zeus_write_le32(code_mem + r->offset + 8u, 0xd503201fu);
                break;
            }

            case ZEUS_RELOC_ARM64_TLSLE_HI12:
            case ZEUS_RELOC_ARM64_SECREL_HI12: {
                if (r->kind == ZEUS_RELOC_ARM64_TLSLE_HI12) {
                    if (r->offset < 4u) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: ARM64 TLSLE relocation offset out of bounds");
                        ok = false;
                        break;
                    }
                    zeus_write_le32(code_mem + r->offset - 4u, 0xd503201fu); /* NOP mrs tpidr_el0 */
                }
                if (veneer_addrs[r->sym_idx] == 0u) {
                    if (next_veneer_off + 48u > got_off) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: ARM64 TLS trampoline pool exhausted");
                        ok = false;
                        break;
                    }
                    void *(*tlv_fn)(ZeusJitTlvDesc *) = zeus_jit_tlv_get_addr;
                    uint64_t tlv_fn_u64 = 0u;
                    memcpy(&tlv_fn_u64, &tlv_fn, sizeof(tlv_fn_u64));
                    uint8_t *vptr = code_mem + next_veneer_off;
                    zeus_write_le32(vptr +  0u, arm64_stp_pre(29u, 30u, 31u, -16));
                    zeus_write_le32(vptr +  4u, arm64_ldr_lit64(ARM64_X0, 7));  /* +4+28 = +32 */
                    zeus_write_le32(vptr +  8u, arm64_ldr_lit64(ARM64_X16, 8)); /* +8+32 = +40 */
                    zeus_write_le32(vptr + 12u, arm64_blr(ARM64_X16));
                    zeus_write_le32(vptr + 16u, arm64_mov_reg(true, ARM64_X9, ARM64_X0));
                    zeus_write_le32(vptr + 20u, arm64_ldp_post(29u, 30u, 31u, 16));
                    zeus_write_le32(vptr + 24u, arm64_ret());
                    zeus_write_le32(vptr + 28u, 0xd503201fu);
                    zeus_write_le64(vptr + 32u, (uint64_t)sym_addrs[r->sym_idx]);
                    zeus_write_le64(vptr + 40u, tlv_fn_u64);
                    veneer_addrs[r->sym_idx] = (uintptr_t)vptr;
                    next_veneer_off += 48u;
                }
                int64_t delta = 0;
                if (!signed_addr_diff(veneer_addrs[r->sym_idx], place, &delta) ||
                    (delta & 3) != 0 ||
                    delta < -(INT64_C(1) << 27) || delta >= (INT64_C(1) << 27)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: ARM64 TLS trampoline branch out of range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                zeus_write_le32(code_mem + r->offset, arm64_bl((int32_t)(delta / 4)));
                break;
            }

            case ZEUS_RELOC_ARM64_TLSLE_LO12:
            case ZEUS_RELOC_ARM64_SECREL_LO12:
                zeus_write_le32(code_mem + r->offset, 0xd503201fu); /* NOP */
                break;

            case ZEUS_RELOC_ABS64:
                if (r->offset > text_len || text_len - r->offset < 8u) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: ABS64 relocation out of bounds");
                    ok = false;
                    break;
                }
                zeus_write_le64(code_mem + r->offset, (uint64_t)target);
                break;

            case ZEUS_RELOC_X86_64_BRANCH32: {
                uintptr_t next_ip = place + 4u;
                int64_t delta = 0;
                bool in_range = signed_addr_diff(target, next_ip, &delta) &&
                                delta >= INT32_MIN && delta <= INT32_MAX;
                if (!in_range) {
                    uintptr_t vaddr = (r->addend == 0) ? veneer_addrs[r->sym_idx] : 0u;
                    if (vaddr == 0u) {
                        if (next_veneer_off + 16u > got_off) {
                            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                          "jit: x86_64 veneer pool exhausted");
                            ok = false;
                            break;
                        }
                        uint8_t *vptr = code_mem + next_veneer_off;
                        /* JMP [RIP + 0]; .quad target (14 bytes) */
                        vptr[0] = 0xffu; vptr[1] = 0x25u;
                        zeus_write_le32(vptr + 2u, 0u);
                        zeus_write_le64(vptr + 6u, (uint64_t)target);
                        vaddr = (uintptr_t)vptr;
                        if (r->addend == 0) { veneer_addrs[r->sym_idx] = vaddr; }
                        next_veneer_off += 16u;
                    }
                    bool vok = signed_addr_diff(vaddr, next_ip, &delta);
                    if (!vok || delta < INT32_MIN || delta > INT32_MAX) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: x86_64 veneer branch out of range");
                        ok = false;
                        break;
                    }
                }
                zeus_write_le32(code_mem + r->offset, (uint32_t)(int32_t)delta);
                break;
            }

            case ZEUS_RELOC_X86_64_RIP32: {
                uintptr_t next_ip = place + 4u;
                int64_t delta = 0;
                if (!signed_addr_diff(target, next_ip, &delta) ||
                    delta < INT32_MIN || delta > INT32_MAX) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: x86_64 RIP32 relocation out of +-2GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                zeus_write_le32(code_mem + r->offset, (uint32_t)(int32_t)delta);
                break;
            }

            case ZEUS_RELOC_X86_64_GOTPCREL:
            case ZEUS_RELOC_X86_64_TLVP: {
                uintptr_t got_slot = (uintptr_t)(code_mem + got_off + (size_t)r->sym_idx * 8u);
                uintptr_t next_ip = place + 4u;
                int64_t delta = 0;
                if (!signed_addr_diff(got_slot, next_ip, &delta) ||
                    delta < INT32_MIN || delta > INT32_MAX) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: x86_64 GOT/TLVP relocation out of +-2GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                zeus_write_le32(code_mem + r->offset, (uint32_t)(int32_t)delta);
                break;
            }

            case ZEUS_RELOC_X86_64_RIP32_LOAD32: {
                /* NOP out Windows x64 TEB sequence (19 bytes starting at r->offset - 2) */
                if (r->offset < 2u || r->offset + 17u > text_len) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: x86_64 Windows TLS relocation out of bounds");
                    ok = false;
                    break;
                }
                memset(code_mem + r->offset - 2u, 0x90, 19u);
                break;
            }

            case ZEUS_RELOC_X86_64_TPOFF32:
            case ZEUS_RELOC_X86_64_SECREL: {
                bool is_win = (r->kind == ZEUS_RELOC_X86_64_SECREL);
                size_t seq_off = is_win ? (r->offset - 3u) : (r->offset - 12u);
                size_t seq_len = is_win ? 7u : 16u;
                if ((is_win && r->offset < 3u) || (!is_win && r->offset < 12u) ||
                    seq_off + seq_len > text_len) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: x86_64 TLS relocation out of bounds");
                    ok = false;
                    break;
                }
                if (veneer_addrs[r->sym_idx] == 0u) {
                    if (next_veneer_off + 48u > got_off) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: x86_64 TLS trampoline pool exhausted");
                        ok = false;
                        break;
                    }
                    void *(*tlv_fn)(ZeusJitTlvDesc *) = zeus_jit_tlv_get_addr;
                    uint64_t tlv_fn_u64 = 0u;
                    memcpy(&tlv_fn_u64, &tlv_fn, sizeof(tlv_fn_u64));
                    uint8_t *vptr = code_mem + next_veneer_off;
                    if (!is_win) {
                        /* SysV: mov rdi, [rip+9]; jmp [rip+11]; 3x nop; .quad desc; .quad fn */
                        static const uint8_t sv[16] = {
                            0x48u, 0x8bu, 0x3du, 9u, 0u, 0u, 0u,
                            0xffu, 0x25u, 11u, 0u, 0u, 0u,
                            0x90u, 0x90u, 0x90u
                        };
                        memcpy(vptr, sv, 16u);
                        zeus_write_le64(vptr + 16u, (uint64_t)sym_addrs[r->sym_idx]);
                        zeus_write_le64(vptr + 24u, tlv_fn_u64);
                    } else {
                        /* Win64: sub rsp,0x28; mov rcx,[rip+13]; call [rip+15]; add rsp,0x28; ret; 2x nop; .quad desc; .quad fn */
                        static const uint8_t wv[24] = {
                            0x48u, 0x83u, 0xecu, 0x28u,
                            0x48u, 0x8bu, 0x0du, 13u, 0u, 0u, 0u,
                            0xffu, 0x15u, 15u, 0u, 0u, 0u,
                            0x48u, 0x83u, 0xc4u, 0x28u,
                            0xc3u, 0x90u, 0x90u
                        };
                        memcpy(vptr, wv, 24u);
                        zeus_write_le64(vptr + 24u, (uint64_t)sym_addrs[r->sym_idx]);
                        zeus_write_le64(vptr + 32u, tlv_fn_u64);
                    }
                    veneer_addrs[r->sym_idx] = (uintptr_t)vptr;
                    next_veneer_off += 48u;
                }
                uintptr_t call_next_ip = (uintptr_t)(code_mem + seq_off + 5u);
                int64_t delta = 0;
                if (!signed_addr_diff(veneer_addrs[r->sym_idx], call_next_ip, &delta) ||
                    delta < INT32_MIN || delta > INT32_MAX) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: x86_64 TLS trampoline branch out of range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                code_mem[seq_off] = 0xe8u; /* CALL rel32 */
                zeus_write_le32(code_mem + seq_off + 1u, (uint32_t)(int32_t)delta);
                memset(code_mem + seq_off + 5u, 0x90, seq_len - 5u);
                break;
            }

            case ZEUS_RELOC_RV64_CALL_PLT: {
                if (r->offset + 8u > text_len) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: RV64 CALL_PLT relocation out of bounds");
                    ok = false;
                    break;
                }
                int64_t delta = 0;
                bool in_range = signed_addr_diff(target, place, &delta) &&
                                zeus_rv64_in_pcrel32_range(delta);
                if (!in_range) {
                    uintptr_t vaddr = (r->addend == 0) ? veneer_addrs[r->sym_idx] : 0u;
                    if (vaddr == 0u) {
                        if (next_veneer_off + 24u > got_off) {
                            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                          "jit: RV64 veneer pool exhausted");
                            ok = false;
                            break;
                        }
                        uint8_t *vptr = code_mem + next_veneer_off;
                        /* auipc t1, 0; ld t1, 16(t1); jr t1; nop; .quad target (24B, 8B-aligned) */
                        zeus_write_le32(vptr +  0u, rv64_auipc(RV64_T1, 0u));
                        zeus_write_le32(vptr +  4u, rv64_ld(RV64_T1, RV64_T1, 16));
                        zeus_write_le32(vptr +  8u, rv64_jr(RV64_T1));
                        zeus_write_le32(vptr + 12u, rv64_nop());
                        zeus_write_le64(vptr + 16u, (uint64_t)target);
                        vaddr = (uintptr_t)vptr;
                        if (r->addend == 0) { veneer_addrs[r->sym_idx] = vaddr; }
                        next_veneer_off += 24u;
                    }
                    if (!signed_addr_diff(vaddr, place, &delta) ||
                        !zeus_rv64_in_pcrel32_range(delta)) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: RV64 veneer branch out of range");
                        ok = false;
                        break;
                    }
                }
                uint32_t hi = 0u;
                int32_t lo = 0;
                zeus_rv64_split_hi20_lo12(delta, &hi, &lo);
                (void)zeus_rv64_patch_u_imm20(code_mem + r->offset, hi);
                (void)zeus_rv64_patch_i_imm12(code_mem + r->offset + 4u, lo);
                break;
            }

            case ZEUS_RELOC_RV64_PCREL_HI20: {
                int64_t delta = 0;
                if (!signed_addr_diff(target, place, &delta) ||
                    !zeus_rv64_in_pcrel32_range(delta)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: RV64 PCREL_HI20 relocation out of +-2GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                uint32_t hi = 0u;
                int32_t lo = 0;
                zeus_rv64_split_hi20_lo12(delta, &hi, &lo);
                (void)zeus_rv64_patch_u_imm20(code_mem + r->offset, hi);
                break;
            }

            case ZEUS_RELOC_RV64_GOT_HI20: {
                uintptr_t got_slot = (uintptr_t)(code_mem + got_off + (size_t)r->sym_idx * 8u);
                int64_t delta = 0;
                if (!signed_addr_diff(got_slot, place, &delta) ||
                    !zeus_rv64_in_pcrel32_range(delta)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: RV64 GOT_HI20 relocation out of +-2GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                uint32_t hi = 0u;
                int32_t lo = 0;
                zeus_rv64_split_hi20_lo12(delta, &hi, &lo);
                (void)zeus_rv64_patch_u_imm20(code_mem + r->offset, hi);
                break;
            }

            case ZEUS_RELOC_RV64_PCREL_LO12_I:
            case ZEUS_RELOC_RV64_PCREL_LO12_S: {
                uint64_t auipc_off = (uint64_t)r->addend;
                if (auipc_off + 4u > text_len) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: RV64 PCREL_LO12 AUIPC offset out of bounds");
                    ok = false;
                    break;
                }
                const ZeusObjReloc *hi_r = NULL;
                if (i > 0u && obj->relocs[i - 1u].section == ZEUS_SEC_TEXT &&
                    obj->relocs[i - 1u].offset == auipc_off &&
                    (obj->relocs[i - 1u].kind == ZEUS_RELOC_RV64_PCREL_HI20 ||
                     obj->relocs[i - 1u].kind == ZEUS_RELOC_RV64_GOT_HI20)) {
                    hi_r = &obj->relocs[i - 1u];
                } else {
                    for (uint32_t k = 0u; k < obj->reloc_count; k++) {
                        if (obj->relocs[k].section == ZEUS_SEC_TEXT &&
                            obj->relocs[k].offset == auipc_off &&
                            (obj->relocs[k].kind == ZEUS_RELOC_RV64_PCREL_HI20 ||
                             obj->relocs[k].kind == ZEUS_RELOC_RV64_GOT_HI20)) {
                            hi_r = &obj->relocs[k];
                            break;
                        }
                    }
                }
                if (hi_r == NULL || hi_r->sym_idx >= obj->sym_count) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: RV64 PCREL_LO12 missing or invalid paired HI20 relocation");
                    ok = false;
                    break;
                }
                uintptr_t auipc_pc = (uintptr_t)(code_mem + auipc_off);
                uintptr_t dest = (hi_r->kind == ZEUS_RELOC_RV64_GOT_HI20)
                                     ? (uintptr_t)(code_mem + got_off + (size_t)hi_r->sym_idx * 8u)
                                     : (uintptr_t)((uint64_t)sym_addrs[hi_r->sym_idx] + (uint64_t)hi_r->addend);
                int64_t delta = 0;
                if (!signed_addr_diff(dest, auipc_pc, &delta) ||
                    !zeus_rv64_in_pcrel32_range(delta)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: RV64 PCREL_LO12 paired target out of +-2GiB range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                uint32_t hi = 0u;
                int32_t lo = 0;
                zeus_rv64_split_hi20_lo12(delta, &hi, &lo);
                if (r->kind == ZEUS_RELOC_RV64_PCREL_LO12_I) {
                    (void)zeus_rv64_patch_i_imm12(code_mem + r->offset, lo);
                } else {
                    (void)zeus_rv64_patch_s_imm12(code_mem + r->offset, lo);
                }
                break;
            }

            case ZEUS_RELOC_RV64_TPREL_HI20: {
                if (r->offset + 12u > text_len) {
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                  "jit: RV64 TPREL_HI20 relocation out of bounds");
                    ok = false;
                    break;
                }
                uint32_t dst_rd = (existing >> 7) & 31u;
                if (veneer_addrs[r->sym_idx] == 0u) {
                    if (next_veneer_off + 48u > got_off) {
                        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                      "jit: RV64 TLS trampoline pool exhausted");
                        ok = false;
                        break;
                    }
                    void *(*tlv_fn)(ZeusJitTlvDesc *) = zeus_jit_tlv_get_addr;
                    uint64_t tlv_fn_u64 = 0u;
                    memcpy(&tlv_fn_u64, &tlv_fn, sizeof(tlv_fn_u64));
                    uint8_t *vptr = code_mem + next_veneer_off;
                    /* auipc t1, 0; ld a0, 24(t1); ld t1, 32(t1); jr t1; nop; nop; .quad desc; .quad fn */
                    zeus_write_le32(vptr +  0u, rv64_auipc(RV64_T1, 0u));
                    zeus_write_le32(vptr +  4u, rv64_ld(RV64_A0, RV64_T1, 24));
                    zeus_write_le32(vptr +  8u, rv64_ld(RV64_T1, RV64_T1, 32));
                    zeus_write_le32(vptr + 12u, rv64_jr(RV64_T1));
                    zeus_write_le32(vptr + 16u, rv64_nop());
                    zeus_write_le32(vptr + 20u, rv64_nop());
                    zeus_write_le64(vptr + 24u, (uint64_t)sym_addrs[r->sym_idx]);
                    zeus_write_le64(vptr + 32u, tlv_fn_u64);
                    veneer_addrs[r->sym_idx] = (uintptr_t)vptr;
                    next_veneer_off += 48u;
                }
                int64_t delta = 0;
                if (!signed_addr_diff(veneer_addrs[r->sym_idx], place, &delta) ||
                    !zeus_rv64_in_pcrel32_range(delta)) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                                   "jit: RV64 TLS trampoline branch out of range for symbol '%s'",
                                   rsym_name);
                    ok = false;
                    break;
                }
                uint32_t hi = 0u;
                int32_t lo = 0;
                zeus_rv64_split_hi20_lo12(delta, &hi, &lo);
                zeus_write_le32(code_mem + r->offset + 0u, rv64_auipc(RV64_RA, hi));
                zeus_write_le32(code_mem + r->offset + 4u, rv64_jalr(RV64_RA, RV64_RA, lo));
                zeus_write_le32(code_mem + r->offset + 8u,
                               dst_rd == RV64_A0 ? rv64_nop() : rv64_mv(dst_rd, RV64_A0));
                break;
            }

            case ZEUS_RELOC_RV64_TPREL_ADD:
            case ZEUS_RELOC_RV64_TPREL_LO12_I:
                break; /* Already rewritten by ZEUS_RELOC_RV64_TPREL_HI20 */

            case ZEUS_RELOC_ARM64_TLSDESC_ADR_PAGE21:
            case ZEUS_RELOC_ARM64_TLSDESC_LD64_LO12:
            case ZEUS_RELOC_ARM64_TLSDESC_ADD_LO12:
            case ZEUS_RELOC_ARM64_TLSDESC_CALL:
            case ZEUS_RELOC_X86_64_TLSGD:
            case ZEUS_RELOC_RV64_TLS_GD_HI20: {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                              "jit: PIC dynamic TLS relocation unsupported in in-process JIT");
                ok = false;
                break;
            }

            default: {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                              "jit: unsupported relocation kind");
                ok = false;
                break;
            }
        }
    }

    /* Exit W^X write mode -> RX execute mode + flush ARM64 split I-cache */
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(code_mem, code_map_size);
#elif defined(__linux__) || (defined(__APPLE__) && defined(__x86_64__))
    if (ok && mprotect(code_mem, code_map_size, PROT_READ | PROT_EXEC) != 0) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "mprotect(PROT_READ|PROT_EXEC) failed");
        ok = false;
    }
    if (ok) {
        __builtin___clear_cache((char *)code_mem, (char *)(code_mem + code_map_size));
    }
#elif defined(_WIN32)
    if (ok && win_xdata_buf.len > 0u) {
        memcpy(code_mem + win_xdata_off, win_xdata_buf.data, win_xdata_buf.len);
    }
    if (ok && win_pdata_buf.len > 0u) {
        memcpy(code_mem + win_pdata_off, win_pdata_buf.data, win_pdata_buf.len);
    }
    DWORD old_prot = 0u;
    if (ok && !VirtualProtect(code_mem, code_map_size, PAGE_EXECUTE_READ, &old_prot)) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "VirtualProtect(PAGE_EXECUTE_READ) failed");
        ok = false;
    }
    if (ok) {
        (void)FlushInstructionCache(GetCurrentProcess(), code_mem, code_map_size);
        win_pdata_len = win_pdata_buf.len;
    }
    zeus_buf_free(&win_pdata_buf);
    zeus_buf_free(&win_xdata_buf);
#endif

    if (!ok) {
        goto fail;
    }

    if (export_count > 0u) {
        exports = (ZeusJitSym *)calloc(export_count, sizeof(ZeusJitSym));
        if (exports == NULL) {
            goto fail;
        }
        size_t out_idx = 0u;
        for (uint32_t i = 0u; i < obj->sym_count; i++) {
            const ZeusObjSym *s = &obj->syms[i];
            if (s->is_defined && s->is_global) {
                exports[out_idx].name = s->name;
                exports[out_idx].addr = (void *)sym_addrs[i];
                out_idx++;
            }
        }
    }

#if defined(_WIN32)
    if (win_pdata_len > 0u) {
        size_t entry_sz = (obj->target->arch == ZEUS_ARCH_ARM64) ? 8u : 12u;
        DWORD n_entries = (DWORD)(win_pdata_len / entry_sz);
        PRUNTIME_FUNCTION ptab = (PRUNTIME_FUNCTION)(code_mem + win_pdata_off);
        if (RtlAddFunctionTable(ptab, n_entries, (DWORD64)(uintptr_t)code_mem)) {
            jit->win_pdata = (void *)ptab;
        }
    }
#endif

    free(sym_addrs);
    free(veneer_addrs);

    jit->code_mem = code_mem;
    jit->code_map_size = code_map_size;
    jit->data_mem = data_mem;
    jit->data_map_size = data_map_size;
    jit->exports = exports;
    jit->export_count = export_count;
    jit->tls_state = tls_state;
    return true;

fail:
#if defined(_WIN32)
    if (jit->win_pdata != NULL) {
        (void)RtlDeleteFunctionTable((PRUNTIME_FUNCTION)jit->win_pdata);
        jit->win_pdata = NULL;
    }
    zeus_buf_free(&win_pdata_buf);
    zeus_buf_free(&win_xdata_buf);
#endif
    free(exports);
    free(sym_used);
    free(sym_addrs);
    free(veneer_addrs);
    jit_tls_state_free(tls_state);
    jit_unmap_code_and_data(code_mem, code_map_size, data_mem, data_map_size);
#if defined(__linux__)
    if (jit->libm_handle != NULL) {
        (void)dlclose(jit->libm_handle);
        jit->libm_handle = NULL;
    }
    if (jit->libgcc_handle != NULL) {
        (void)dlclose(jit->libgcc_handle);
        jit->libgcc_handle = NULL;
    }
#elif defined(_WIN32)
    if (jit->libm_handle != NULL) {
        (void)FreeLibrary((HMODULE)jit->libm_handle);
        jit->libm_handle = NULL;
    }
    if (jit->libgcc_handle != NULL) {
        (void)FreeLibrary((HMODULE)jit->libgcc_handle);
        jit->libgcc_handle = NULL;
    }
#endif
    return false;
#endif
}

void *zeus_jit_lookup(const ZeusJitImage *jit, const char *name) {
    if (jit == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0u; i < jit->export_count; i++) {
        if (strcmp(jit->exports[i].name.ptr, name) == 0) {
            return jit->exports[i].addr;
        }
    }
    return NULL;
}
