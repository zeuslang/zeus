#include "interp/interp.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Static AOT Trampoline Slot Pool (32 slots, ZERO runtime codegen, 100% iOS-safe)
 * Uses C11 _Thread_local per-thread slot state -> zero cross-thread data races!
 * ========================================================================= */

#define ZEUS_INTERP_TRAMP_SLOTS 32

typedef struct InterpTrampSlot {
    ZeusInterpModule *im;
    uint32_t func_idx;
    bool in_use;
    ZeusStatus last_status;
} InterpTrampSlot;

static _Thread_local InterpTrampSlot tls_tramps[ZEUS_INTERP_TRAMP_SLOTS];

static int64_t interp_tramp_dispatch(int slot, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    InterpTrampSlot *ts = &tls_tramps[slot];
    if (!ts->in_use || ts->im == NULL || ts->last_status != ZEUS_OK) { return 0; }
    ZeusVmReg args[4];
    memset(args, 0, sizeof(args));
    args[0].i64[0] = a0;
    args[1].i64[0] = a1;
    args[2].i64[0] = a2;
    args[3].i64[0] = a3;
    uint32_t n = ts->im->funcs[ts->func_idx].param_count;
    if (n > 4u) { n = 4u; }
    ZeusVmReg ret;
    memset(&ret, 0, sizeof(ret));
    ZeusStatus st = zeus_interp_exec_func_raw(ts->im, ts->func_idx, args, n, NULL, NULL, 0u, &ret);
    if (st != ZEUS_OK) {
        ts->last_status = st;
        return 0;
    }
    return ret.i64[0];
}

#define DEF_TRAMP(N) \
    static int64_t interp_tramp_##N(int64_t a0, int64_t a1, int64_t a2, int64_t a3) { \
        return interp_tramp_dispatch((N), a0, a1, a2, a3); \
    }

DEF_TRAMP(0)  DEF_TRAMP(1)  DEF_TRAMP(2)  DEF_TRAMP(3)
DEF_TRAMP(4)  DEF_TRAMP(5)  DEF_TRAMP(6)  DEF_TRAMP(7)
DEF_TRAMP(8)  DEF_TRAMP(9)  DEF_TRAMP(10) DEF_TRAMP(11)
DEF_TRAMP(12) DEF_TRAMP(13) DEF_TRAMP(14) DEF_TRAMP(15)
DEF_TRAMP(16) DEF_TRAMP(17) DEF_TRAMP(18) DEF_TRAMP(19)
DEF_TRAMP(20) DEF_TRAMP(21) DEF_TRAMP(22) DEF_TRAMP(23)
DEF_TRAMP(24) DEF_TRAMP(25) DEF_TRAMP(26) DEF_TRAMP(27)
DEF_TRAMP(28) DEF_TRAMP(29) DEF_TRAMP(30) DEF_TRAMP(31)

static const ZeusInterpTrampFn k_tramp_table[ZEUS_INTERP_TRAMP_SLOTS] = {
    interp_tramp_0,  interp_tramp_1,  interp_tramp_2,  interp_tramp_3,
    interp_tramp_4,  interp_tramp_5,  interp_tramp_6,  interp_tramp_7,
    interp_tramp_8,  interp_tramp_9,  interp_tramp_10, interp_tramp_11,
    interp_tramp_12, interp_tramp_13, interp_tramp_14, interp_tramp_15,
    interp_tramp_16, interp_tramp_17, interp_tramp_18, interp_tramp_19,
    interp_tramp_20, interp_tramp_21, interp_tramp_22, interp_tramp_23,
    interp_tramp_24, interp_tramp_25, interp_tramp_26, interp_tramp_27,
    interp_tramp_28, interp_tramp_29, interp_tramp_30, interp_tramp_31
};

ZeusInterpTrampFn zeus_interp_tramp_bind(ZeusInterpModule *im, uint32_t func_idx, int *out_slot) {
    for (int i = 0; i < ZEUS_INTERP_TRAMP_SLOTS; i++) {
        if (!tls_tramps[i].in_use) {
            tls_tramps[i].im = im;
            tls_tramps[i].func_idx = func_idx;
            tls_tramps[i].in_use = true;
            tls_tramps[i].last_status = ZEUS_OK;
            if (out_slot != NULL) { *out_slot = i; }
            return k_tramp_table[i];
        }
    }
    if (out_slot != NULL) { *out_slot = -1; }
    return NULL;
}

ZeusStatus zeus_interp_tramp_status(int slot) {
    if (slot >= 0 && slot < ZEUS_INTERP_TRAMP_SLOTS) {
        return tls_tramps[slot].last_status;
    }
    return ZEUS_OK;
}

void zeus_interp_tramp_release(int slot) {
    if (slot >= 0 && slot < ZEUS_INTERP_TRAMP_SLOTS) {
        tls_tramps[slot].in_use = false;
        tls_tramps[slot].im = NULL;
        tls_tramps[slot].func_idx = 0u;
        tls_tramps[slot].last_status = ZEUS_OK;
    }
}

/* Dedicated qsort/bsearch comparator trampolines with exact ISO C11 signature
 * int (*)(const void *, const void *) — zero function-pointer type punning! */
typedef int (*ZeusInterpCmpFn)(const void *, const void *);

static int interp_cmp_tramp_dispatch(int slot, const void *a, const void *b) {
    InterpTrampSlot *ts = &tls_tramps[slot];
    if (!ts->in_use || ts->im == NULL || ts->last_status != ZEUS_OK) { return 0; }
    ZeusVmReg args[2];
    memset(args, 0, sizeof(args));
    uintptr_t pa = (uintptr_t)a;
    uintptr_t pb = (uintptr_t)b;
    args[0].ptr = (void *)pa;
    args[1].ptr = (void *)pb;
    uint32_t n = ts->im->funcs[ts->func_idx].param_count;
    if (n > 2u) { n = 2u; }
    ZeusVmReg ret;
    memset(&ret, 0, sizeof(ret));
    ZeusStatus st = zeus_interp_exec_func_raw(ts->im, ts->func_idx, args, n, NULL, NULL, 0u, &ret);
    if (st != ZEUS_OK) {
        ts->last_status = st;
        return 0;
    }
    return (int)(int32_t)(uint32_t)ret.u64[0];
}

#define DEF_CMP_TRAMP(N) \
    static int interp_qsort_tramp_##N(const void *a, const void *b) { \
        return interp_cmp_tramp_dispatch((N), a, b); \
    }

DEF_CMP_TRAMP(0)  DEF_CMP_TRAMP(1)  DEF_CMP_TRAMP(2)  DEF_CMP_TRAMP(3)
DEF_CMP_TRAMP(4)  DEF_CMP_TRAMP(5)  DEF_CMP_TRAMP(6)  DEF_CMP_TRAMP(7)
DEF_CMP_TRAMP(8)  DEF_CMP_TRAMP(9)  DEF_CMP_TRAMP(10) DEF_CMP_TRAMP(11)
DEF_CMP_TRAMP(12) DEF_CMP_TRAMP(13) DEF_CMP_TRAMP(14) DEF_CMP_TRAMP(15)
DEF_CMP_TRAMP(16) DEF_CMP_TRAMP(17) DEF_CMP_TRAMP(18) DEF_CMP_TRAMP(19)
DEF_CMP_TRAMP(20) DEF_CMP_TRAMP(21) DEF_CMP_TRAMP(22) DEF_CMP_TRAMP(23)
DEF_CMP_TRAMP(24) DEF_CMP_TRAMP(25) DEF_CMP_TRAMP(26) DEF_CMP_TRAMP(27)
DEF_CMP_TRAMP(28) DEF_CMP_TRAMP(29) DEF_CMP_TRAMP(30) DEF_CMP_TRAMP(31)

static const ZeusInterpCmpFn k_cmp_tramp_table[ZEUS_INTERP_TRAMP_SLOTS] = {
    interp_qsort_tramp_0,  interp_qsort_tramp_1,  interp_qsort_tramp_2,  interp_qsort_tramp_3,
    interp_qsort_tramp_4,  interp_qsort_tramp_5,  interp_qsort_tramp_6,  interp_qsort_tramp_7,
    interp_qsort_tramp_8,  interp_qsort_tramp_9,  interp_qsort_tramp_10, interp_qsort_tramp_11,
    interp_qsort_tramp_12, interp_qsort_tramp_13, interp_qsort_tramp_14, interp_qsort_tramp_15,
    interp_qsort_tramp_16, interp_qsort_tramp_17, interp_qsort_tramp_18, interp_qsort_tramp_19,
    interp_qsort_tramp_20, interp_qsort_tramp_21, interp_qsort_tramp_22, interp_qsort_tramp_23,
    interp_qsort_tramp_24, interp_qsort_tramp_25, interp_qsort_tramp_26, interp_qsort_tramp_27,
    interp_qsort_tramp_28, interp_qsort_tramp_29, interp_qsort_tramp_30, interp_qsort_tramp_31
};

static ZeusInterpCmpFn interp_cmp_tramp_bind(ZeusInterpModule *im, uint32_t func_idx, int *out_slot) {
    if (zeus_interp_tramp_bind(im, func_idx, out_slot) == NULL || *out_slot < 0) {
        return NULL;
    }
    return k_cmp_tramp_table[*out_slot];
}

/* Pure ASCII C-locale character helpers (zero host <ctype.h> UB on out-of-range guest ints) */
static int interp_c_tolower(int c) { return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c; }
static int interp_c_toupper(int c) { return (c >= 'a' && c <= 'z') ? (c - ('a' - 'A')) : c; }
static int interp_c_isupper(int c) { return (c >= 'A' && c <= 'Z') ? 1 : 0; }
static int interp_c_islower(int c) { return (c >= 'a' && c <= 'z') ? 1 : 0; }
static int interp_c_isalpha(int c) { return (interp_c_isupper(c) || interp_c_islower(c)) ? 1 : 0; }
static int interp_c_isdigit(int c) { return (c >= '0' && c <= '9') ? 1 : 0; }
static int interp_c_isalnum(int c) { return (interp_c_isalpha(c) || interp_c_isdigit(c)) ? 1 : 0; }
static int interp_c_isspace(int c) {
    return (c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r') ? 1 : 0;
}
static int interp_c_isxdigit(int c) {
    return ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) ? 1 : 0;
}
static int interp_c_isprint(int c) { return (c >= 0x20 && c <= 0x7e) ? 1 : 0; }

/* Standard stream global data symbol lookup (macOS __stdoutp / Linux stdout) */
void *zeus_interp_ffi_lookup_data_sym(const char *name) {
    if (name == NULL) { return NULL; }
#if !defined(_WIN32)
    if (strcmp(name, "__stdinp") == 0 || strcmp(name, "stdin") == 0) {
        return (void *)(uintptr_t)(const void *)&stdin;
    }
    if (strcmp(name, "__stdoutp") == 0 || strcmp(name, "stdout") == 0) {
        return (void *)(uintptr_t)(const void *)&stdout;
    }
    if (strcmp(name, "__stderrp") == 0 || strcmp(name, "stderr") == 0) {
        return (void *)(uintptr_t)(const void *)&stderr;
    }
#endif
    return NULL;
}

/* =========================================================================
 * Pure ISO C11 printf/snprintf/vsnprintf formatter (zero -Wformat-nonliteral,
 * zero platform varargs ABI hacks, supports arbitrary arg counts!)
 * ========================================================================= */

#define ZEUS_INTERP_STDOUT_CAP_MAX (1024u * 1024u)
#define ZEUS_INTERP_MAX_GUEST_FILES 256u

static bool find_readable_region_avail(const ZeusInterpModule *im, uintptr_t p, size_t *out_avail);
static bool find_writable_region_avail(const ZeusInterpModule *im, uintptr_t p, size_t *out_avail);

typedef struct FmtOut {
    FILE *fp;
    ZeusBuf *cap_buf;
    char *buf;
    size_t cap;
    size_t count;
    bool trap_on_overflow;
    bool overflowed;
} FmtOut;

static void fmt_putc(FmtOut *o, char ch) {
    if (o->overflowed) { return; }
    if (o->cap_buf != NULL) {
        if (o->cap_buf->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
            (void)zeus_buf_push_u8(o->cap_buf, (uint8_t)(unsigned char)ch);
        }
    } else if (o->fp != NULL) {
        (void)fputc((unsigned char)ch, o->fp);
    } else if (o->buf != NULL) {
        if (o->count + 1u < o->cap) {
            o->buf[o->count] = ch;
        } else if (o->trap_on_overflow) {
            o->overflowed = true;
            return;
        }
    }
    o->count++;
}

static void fmt_puts_n(FmtOut *o, const char *s, size_t n) {
    for (size_t i = 0u; i < n && !o->overflowed; i++) { fmt_putc(o, s[i]); }
}

static void fmt_pad(FmtOut *o, char ch, int n) {
    for (int i = 0; i < n && !o->overflowed; i++) { fmt_putc(o, ch); }
}

#define ZEUS_INTERP_FMT_MAX_WIDTH 65536

typedef struct FmtArgStream {
    const ZeusInterpModule *im;
    const ZeusVmReg *args;
    uint32_t arg_count;
    uint32_t arg_idx;
    const uint8_t *va_ptr; /* Non-NULL for vsnprintf/vprintf */
    const uint8_t *va_end; /* End of active va_mem span for bounds safety */
    bool check_mem;
    bool va_oob;
    bool mem_err;
} FmtArgStream;

static void fmt_init_va(FmtArgStream *as, const ZeusInterpModule *im, const uint8_t *vap,
                        bool check_mem) {
    memset(as, 0, sizeof(*as));
    as->im = im;
    as->va_ptr = vap;
    as->check_mem = check_mem;
    if (vap != NULL) {
        const uint8_t *end = NULL;
        if (zeus_interp_find_va_end(im, vap, &end)) {
            as->va_end = end;
        } else if (zeus_interp_module_ptr_valid(im, vap, sizeof(void *), false)) {
            /* On AAPCS64 Linux (32-byte struct __va_list) and SysV x86_64 (array[1]),
             * va_list is passed by address; BC_VA_START stores the va_mem cursor in
             * the first pointer-sized slot of the guest va_list object. */
            const uint8_t *inner = NULL;
            memcpy(&inner, vap, sizeof(inner));
            if (inner == NULL) {
                as->va_ptr = NULL;
                as->va_end = NULL;
            } else if (zeus_interp_find_va_end(im, inner, &end)) {
                as->va_ptr = inner;
                as->va_end = end;
            } else {
                as->va_end = vap;
                as->va_oob = true;
            }
        } else {
            as->va_end = vap;
            as->va_oob = true;
        }
    }
}

static uint64_t fmt_next_u64(FmtArgStream *as) {
    if (as->va_ptr != NULL) {
        if (as->va_end == NULL || (uintptr_t)as->va_ptr + 8u > (uintptr_t)as->va_end ||
            (uintptr_t)as->va_ptr + 8u < (uintptr_t)as->va_ptr) {
            as->va_oob = true;
            return 0u;
        }
        uint64_t v = 0u;
        memcpy(&v, as->va_ptr, sizeof(v));
        as->va_ptr += 8;
        return v;
    }
    if (as->arg_idx < as->arg_count) {
        return as->args[as->arg_idx++].u64[0];
    }
    return 0u;
}

static double fmt_next_f64(FmtArgStream *as) {
    uint64_t bits = fmt_next_u64(as);
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    return d;
}

static void *fmt_next_ptr(FmtArgStream *as) {
    if (as->va_ptr != NULL) {
        if (as->va_end == NULL || (uintptr_t)as->va_ptr + 8u > (uintptr_t)as->va_end ||
            (uintptr_t)as->va_ptr + 8u < (uintptr_t)as->va_ptr) {
            as->va_oob = true;
            return NULL;
        }
        void *p = NULL;
        memcpy(&p, as->va_ptr, sizeof(p));
        as->va_ptr += 8;
        return p;
    }
    if (as->arg_idx < as->arg_count) {
        return as->args[as->arg_idx++].ptr;
    }
    return NULL;
}

static void fmt_emit_float_spec(FmtOut *o, char spec, bool left, bool plus, bool space,
                                bool alt, bool zero, int width, int prec, double val) {
    char tmp[512];
    int n = 0;
    int p = (prec < 0) ? 6 : prec;
    if (p > 64) { p = 64; }
    bool is_neg = (val < 0.0) || (val == 0.0 && signbit(val));
    double mag = is_neg ? -val : val;

    if (spec == 'f' || spec == 'F') {
        n = alt ? snprintf(tmp, sizeof(tmp), "%#.*f", p, mag)
                : snprintf(tmp, sizeof(tmp), "%.*f", p, mag);
    } else if (spec == 'e') {
        n = alt ? snprintf(tmp, sizeof(tmp), "%#.*e", p, mag)
                : snprintf(tmp, sizeof(tmp), "%.*e", p, mag);
    } else if (spec == 'E') {
        n = alt ? snprintf(tmp, sizeof(tmp), "%#.*E", p, mag)
                : snprintf(tmp, sizeof(tmp), "%.*E", p, mag);
    } else if (spec == 'g') {
        n = alt ? snprintf(tmp, sizeof(tmp), "%#.*g", p, mag)
                : snprintf(tmp, sizeof(tmp), "%.*g", p, mag);
    } else if (spec == 'G') {
        n = alt ? snprintf(tmp, sizeof(tmp), "%#.*G", p, mag)
                : snprintf(tmp, sizeof(tmp), "%.*G", p, mag);
    } else if (spec == 'a') {
        n = (prec < 0) ? snprintf(tmp, sizeof(tmp), "%a", mag)
                       : snprintf(tmp, sizeof(tmp), "%.*a", p, mag);
    } else {
        n = (prec < 0) ? snprintf(tmp, sizeof(tmp), "%A", mag)
                       : snprintf(tmp, sizeof(tmp), "%.*A", p, mag);
    }
    if (n < 0) { n = 0; }
    if ((size_t)n >= sizeof(tmp)) { n = (int)sizeof(tmp) - 1; }
    if (spec == 'F') {
        for (int i = 0; i < n; i++) {
            if (tmp[i] >= 'a' && tmp[i] <= 'z') { tmp[i] = (char)(tmp[i] - 'a' + 'A'); }
        }
    }

    const char *sign_s = is_neg ? "-" : (plus ? "+" : (space ? " " : ""));
    int slen = (int)strlen(sign_s);
    int pad = width - (slen + n);
    if (pad < 0) { pad = 0; }
    bool zpad = zero && !left && isfinite(val);
    if (!left && !zpad) { fmt_pad(o, ' ', pad); }
    fmt_puts_n(o, sign_s, (size_t)slen);
    if (zpad) { fmt_pad(o, '0', pad); }
    fmt_puts_n(o, tmp, (size_t)n);
    if (left) { fmt_pad(o, ' ', pad); }
}

static int interp_vformat(FmtOut *o, const char *fmt, FmtArgStream *as) {
    if (fmt == NULL) { return 0; }
    for (const char *p = fmt; *p != '\0' && !o->overflowed && !as->mem_err; ) {
        if (*p != '%') {
            fmt_putc(o, *p++);
            continue;
        }
        p++;
        if (*p == '%') { fmt_putc(o, '%'); p++; continue; }

        bool left = false, plus = false, space = false, alt = false, zero = false;
        for (;;) {
            if (*p == '-') { left = true; p++; }
            else if (*p == '+') { plus = true; p++; }
            else if (*p == ' ') { space = true; p++; }
            else if (*p == '#') { alt = true; p++; }
            else if (*p == '0') { zero = true; p++; }
            else { break; }
        }
        int width = 0;
        if (*p == '*') {
            int32_t w32 = (int32_t)fmt_next_u64(as);
            if (w32 < 0) {
                left = true;
                uint32_t uw = UINT32_C(0) - (uint32_t)w32;
                width = (uw > (uint32_t)ZEUS_INTERP_FMT_MAX_WIDTH)
                            ? ZEUS_INTERP_FMT_MAX_WIDTH
                            : (int)uw;
            } else {
                width = (w32 > ZEUS_INTERP_FMT_MAX_WIDTH) ? ZEUS_INTERP_FMT_MAX_WIDTH : (int)w32;
            }
            p++;
        } else {
            while (*p >= '0' && *p <= '9') {
                if (width < ZEUS_INTERP_FMT_MAX_WIDTH) {
                    width = width * 10 + (*p - '0');
                    if (width > ZEUS_INTERP_FMT_MAX_WIDTH) { width = ZEUS_INTERP_FMT_MAX_WIDTH; }
                }
                p++;
            }
        }
        int prec = -1;
        if (*p == '.') {
            p++;
            if (*p == '*') {
                int32_t p32 = (int32_t)fmt_next_u64(as);
                prec = (p32 > ZEUS_INTERP_FMT_MAX_WIDTH) ? ZEUS_INTERP_FMT_MAX_WIDTH : (int)p32;
                p++;
            } else {
                prec = 0;
                while (*p >= '0' && *p <= '9') {
                    if (prec < ZEUS_INTERP_FMT_MAX_WIDTH) {
                        prec = prec * 10 + (*p - '0');
                        if (prec > ZEUS_INTERP_FMT_MAX_WIDTH) { prec = ZEUS_INTERP_FMT_MAX_WIDTH; }
                    }
                    p++;
                }
            }
        }

        /* Length modifier: 0=default, 1=hh, 2=h, 3=l, 4=ll/j/z/t */
        int lmod = 0;
        if (*p == 'h') {
            p++;
            if (*p == 'h') { lmod = 1; p++; } else { lmod = 2; }
        } else if (*p == 'l') {
            p++;
            if (*p == 'l') { lmod = 4; p++; } else { lmod = 3; }
        } else if (*p == 'z' || *p == 't' || *p == 'j') {
            lmod = 4; p++;
        } else if (*p == 'L') {
            lmod = 5; p++;
        }

        char spec = *p;
        if (spec == '\0') { break; }
        p++;

        if (spec == 'c') {
            char ch = (char)(unsigned char)fmt_next_u64(as);
            int pad = width > 1 ? width - 1 : 0;
            if (!left) { fmt_pad(o, ' ', pad); }
            fmt_putc(o, ch);
            if (left) { fmt_pad(o, ' ', pad); }
        } else if (spec == 's') {
            const char *s = (const char *)fmt_next_ptr(as);
            size_t slen = 0u;
            if (s == NULL) {
                s = "(null)";
                slen = (prec >= 0 && (size_t)prec < 6u) ? (size_t)prec : 6u;
            } else if (as->check_mem) {
                if (prec == 0) {
                    slen = 0u;
                } else if (prec > 0) {
                    size_t avail = 0u;
                    if (!find_readable_region_avail(as->im, (uintptr_t)s, &avail)) {
                        as->mem_err = true;
                        break;
                    }
                    size_t scan_lim = ((size_t)prec < avail) ? (size_t)prec : avail;
                    while (slen < scan_lim && s[slen] != '\0') { slen++; }
                    if (slen == avail && slen < (size_t)prec) {
                        as->mem_err = true;
                        break;
                    }
                } else {
                    const char *vs = NULL;
                    if (!zeus_interp_module_read_cstr(as->im, s, 0u, &vs, &slen)) {
                        as->mem_err = true;
                        break;
                    }
                }
            } else {
                if (prec >= 0) {
                    while (slen < (size_t)prec && s[slen] != '\0') { slen++; }
                } else {
                    slen = strlen(s);
                }
            }
            int pad = width > (int)slen ? width - (int)slen : 0;
            if (!left) { fmt_pad(o, ' ', pad); }
            fmt_puts_n(o, s, slen);
            if (left) { fmt_pad(o, ' ', pad); }
        } else if (spec == 'd' || spec == 'i') {
            uint64_t raw = fmt_next_u64(as);
            int64_t sv = 0;
            if (lmod == 1) { sv = (int8_t)raw; }
            else if (lmod == 2) { sv = (int16_t)raw; }
            else if (lmod == 3) { sv = (long)raw; }
            else if (lmod == 4) { sv = (int64_t)raw; }
            else { sv = (int32_t)raw; }
            bool neg = sv < 0;
            uint64_t mag = neg ? ((uint64_t)(-(sv + 1)) + 1u) : (uint64_t)sv;

            char digits[32];
            int dlen = 0;
            if (mag == 0u && prec == 0) {
                dlen = 0;
            } else {
                do {
                    digits[dlen++] = (char)('0' + (mag % 10u));
                    mag /= 10u;
                } while (mag > 0u);
            }
            const char *sign_s = neg ? "-" : (plus ? "+" : (space ? " " : ""));
            int slen = (int)strlen(sign_s);
            int zprec = (prec > dlen) ? (prec - dlen) : 0;
            int body = slen + zprec + dlen;
            int pad = width > body ? width - body : 0;
            bool zpad = zero && !left && prec < 0;
            if (!left && !zpad) { fmt_pad(o, ' ', pad); }
            fmt_puts_n(o, sign_s, (size_t)slen);
            if (zpad) { fmt_pad(o, '0', pad); }
            fmt_pad(o, '0', zprec);
            for (int k = dlen - 1; k >= 0; k--) { fmt_putc(o, digits[k]); }
            if (left) { fmt_pad(o, ' ', pad); }
        } else if (spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X' || spec == 'p') {
            uint64_t raw = (spec == 'p') ? (uintptr_t)fmt_next_ptr(as) : fmt_next_u64(as);
            uint64_t uv = raw;
            if (spec != 'p') {
                if (lmod == 1) { uv = (uint8_t)raw; }
                else if (lmod == 2) { uv = (uint16_t)raw; }
                else if (lmod == 3) { uv = (unsigned long)raw; }
                else if (lmod == 4) { uv = raw; }
                else { uv = (uint32_t)raw; }
            }
            unsigned base = (spec == 'u') ? 10u : ((spec == 'o') ? 8u : 16u);
            const char *hex = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            char digits[32];
            int dlen = 0;
            if (uv == 0u && prec == 0 && spec != 'p') {
                dlen = 0;
            } else {
                uint64_t t = uv;
                do {
                    digits[dlen++] = hex[t % base];
                    t /= base;
                } while (t > 0u);
            }
            const char *pfx = "";
            if (spec == 'p') { pfx = "0x"; }
            else if (alt && uv != 0u) {
                if (spec == 'x') { pfx = "0x"; }
                else if (spec == 'X') { pfx = "0X"; }
                else if (spec == 'o') { pfx = "0"; }
            } else if (alt && spec == 'o' && prec == 0 && uv == 0u) {
                pfx = "0";
            }
            int plen = (int)strlen(pfx);
            int zprec = (prec > dlen) ? (prec - dlen) : 0;
            if (spec == 'o' && plen > 0 && zprec > 0) { zprec--; }
            int body = plen + zprec + dlen;
            int pad = width > body ? width - body : 0;
            bool zpad = zero && !left && prec < 0;
            if (!left && !zpad) { fmt_pad(o, ' ', pad); }
            fmt_puts_n(o, pfx, (size_t)plen);
            if (zpad) { fmt_pad(o, '0', pad); }
            fmt_pad(o, '0', zprec);
            for (int k = dlen - 1; k >= 0; k--) { fmt_putc(o, digits[k]); }
            if (left) { fmt_pad(o, ' ', pad); }
        } else if (spec == 'f' || spec == 'F' || spec == 'e' || spec == 'E' ||
                   spec == 'g' || spec == 'G' || spec == 'a' || spec == 'A') {
            double dv = 0.0;
#if (defined(__aarch64__) && defined(__linux__)) || (defined(__riscv) && defined(__linux__)) || (defined(__x86_64__) && !defined(_WIN32))
            if (lmod == 5 && sizeof(long double) == 16u) {
                long double ld = 0.0L;
                if (as->va_ptr != NULL) {
                    uintptr_t up = ((uintptr_t)as->va_ptr + 15u) & ~(uintptr_t)15u;
                    const uint8_t *ap = (const uint8_t *)up;
                    if (up < (uintptr_t)as->va_ptr || as->va_end == NULL ||
                        up > (uintptr_t)as->va_end || (uintptr_t)as->va_end - up < 16u) {
                        as->va_oob = true;
                        break;
                    }
                    memcpy(&ld, ap, sizeof(ld));
                    as->va_ptr = ap + 16;
                } else {
                    const void *lp = fmt_next_ptr(as);
                    if (lp != NULL) {
                        if (as->check_mem &&
                            !zeus_interp_module_ptr_valid(as->im, lp, sizeof(ld), false)) {
                            as->mem_err = true;
                            break;
                        }
                        memcpy(&ld, lp, sizeof(ld));
                    }
                }
                dv = (double)ld;
            } else {
                dv = fmt_next_f64(as);
            }
#else
            dv = fmt_next_f64(as);
#endif
            fmt_emit_float_spec(o, spec, left, plus, space, alt, zero, width, prec, dv);
        } else if (spec == 'n') {
            void *np = fmt_next_ptr(as);
            if (np != NULL && !as->check_mem) {
                if (lmod == 1) {
                    signed char cnt = (signed char)o->count;
                    memcpy(np, &cnt, sizeof(cnt));
                } else if (lmod == 2) {
                    short cnt = (short)o->count;
                    memcpy(np, &cnt, sizeof(cnt));
                } else if (lmod == 3) {
                    long cnt = (long)o->count;
                    memcpy(np, &cnt, sizeof(cnt));
                } else if (lmod == 4) {
                    long long cnt = (long long)o->count;
                    memcpy(np, &cnt, sizeof(cnt));
                } else {
                    int cnt = (int)o->count;
                    memcpy(np, &cnt, sizeof(cnt));
                }
            }
        } else {
            fmt_putc(o, '%');
            fmt_putc(o, spec);
        }
    }
    if (!o->overflowed && o->buf != NULL && o->cap > 0u) {
        size_t term = o->count < o->cap ? o->count : (o->cap - 1u);
        o->buf[term] = '\0';
    }
    return (int)o->count;
}

/* Convert ZeusVmReg <-> ZeusVal for user host callbacks */
static ZeusVal reg_to_val(const ZeusVmReg *r, ZeusIrType ty) {
    switch (ty) {
        case IR_F32: return zeus_val_f32(r->f32[0]);
        case IR_F64: return zeus_val_f64(r->f64[0]);
        case IR_PTR: return zeus_val_ptr(r->ptr);
        case IR_I8:  return zeus_val_i64((int8_t)r->u64[0]);
        case IR_I16: return zeus_val_i64((int16_t)r->u64[0]);
        case IR_I32: return zeus_val_i64((int32_t)r->u64[0]);
        case IR_I64: return zeus_val_i64(r->i64[0]);
        default:     return zeus_val_u64(r->u64[0]);
    }
}

static void val_to_reg(const ZeusVal *v, ZeusVmReg *r) {
    memset(r, 0, sizeof(*r));
    switch (v->kind) {
        case ZEUS_VAL_I64: r->i64[0] = v->i64; break;
        case ZEUS_VAL_U64: r->u64[0] = v->u64; break;
        case ZEUS_VAL_F32: r->f32[0] = v->f32; break;
        case ZEUS_VAL_F64: r->f64[0] = v->f64; break;
        case ZEUS_VAL_PTR: r->ptr = v->ptr; break;
        case ZEUS_VAL_VOID:
        default: break;
    }
}

/* Strip leading Darwin/glibc suffixes if any (e.g. "fopen$DARWIN_EXTSN") */
static const char *strip_sym_alias(const char *name, char *buf, size_t cap) {
    if (name == NULL) { return ""; }
    const char *dol = strchr(name, '$');
    if (dol == NULL) { return name; }
    size_t n = (size_t)(dol - name);
    if (n >= cap) { n = cap - 1u; }
    memcpy(buf, name, n);
    buf[n] = '\0';
    return buf;
}

static bool interp_heap_can_add(const ZeusInterpModule *im, size_t base_used, size_t add_sz) {
    if (im == NULL || im->heap_limit == 0u) { return true; }
    return add_sz <= im->heap_limit && base_used <= im->heap_limit - add_sz;
}

static bool interp_is_tracked_alloc(const ZeusInterpModule *im, uintptr_t addr) {
    if (im == NULL || addr == 0u || im->guest_allocs == NULL) { return false; }
    for (size_t i = im->guest_alloc_count; i > 0u; i--) {
        if ((uintptr_t)im->guest_allocs[i - 1u].ptr == addr) {
            return true;
        }
    }
    return false;
}

static size_t interp_find_alloc_charge(const ZeusInterpModule *im, uintptr_t addr) {
    if (im == NULL || addr == 0u || im->guest_allocs == NULL) { return 0u; }
    for (size_t i = im->guest_alloc_count; i > 0u; i--) {
        if ((uintptr_t)im->guest_allocs[i - 1u].ptr == addr) {
            return im->guest_allocs[i - 1u].charge;
        }
    }
    return 0u;
}

static size_t interp_alloc_charge(size_t sz) {
    return (sz == 0u) ? 32u : sz;
}

static bool interp_track_alloc(ZeusInterpModule *im, void *p, size_t sz) {
    if (im == NULL || p == NULL) { return false; }
    if (im->guest_alloc_count >= im->guest_alloc_cap) {
        size_t nc = im->guest_alloc_cap != 0u ? im->guest_alloc_cap * 2u : 32u;
        ZeusInterpAlloc *na = (ZeusInterpAlloc *)zeus_realloc_array(
            im->guest_allocs, nc, sizeof(ZeusInterpAlloc));
        if (na == NULL) { return false; }
        im->guest_allocs = na;
        im->guest_alloc_cap = nc;
    }
    size_t charge = interp_alloc_charge(sz);
    im->guest_allocs[im->guest_alloc_count].ptr = p;
    im->guest_allocs[im->guest_alloc_count].size = sz;
    im->guest_allocs[im->guest_alloc_count].charge = charge;
    im->guest_alloc_count++;
    im->guest_heap_used += charge;
    return true;
}

static void interp_untrack_alloc(ZeusInterpModule *im, uintptr_t addr) {
    if (im == NULL || addr == 0u || im->guest_allocs == NULL) { return; }
    for (size_t i = im->guest_alloc_count; i > 0u; i--) {
        if ((uintptr_t)im->guest_allocs[i - 1u].ptr == addr) {
            size_t old_ch = im->guest_allocs[i - 1u].charge;
            im->guest_heap_used = (im->guest_heap_used >= old_ch)
                                      ? (im->guest_heap_used - old_ch)
                                      : 0u;
            im->guest_allocs[i - 1u] = im->guest_allocs[--im->guest_alloc_count];
            return;
        }
    }
}

static bool interp_is_tracked_file(const ZeusInterpModule *im, const FILE *fp) {
    if (im == NULL || fp == NULL || im->guest_files == NULL) { return false; }
    for (size_t i = im->guest_file_count; i > 0u; i--) {
        if (im->guest_files[i - 1u] == fp) { return true; }
    }
    return false;
}

static bool interp_is_valid_file(const ZeusInterpModule *im, const FILE *fp) {
    if (fp == NULL) { return false; }
    if (fp == stdin || fp == stdout || fp == stderr) { return true; }
    return interp_is_tracked_file(im, fp);
}

static bool interp_track_file(ZeusInterpModule *im, FILE *fp) {
    if (im == NULL || fp == NULL) { return false; }
    if (im->guest_file_count >= im->guest_file_cap) {
        size_t nc = im->guest_file_cap != 0u ? im->guest_file_cap * 2u : 8u;
        FILE **nf = (FILE **)zeus_realloc_array(im->guest_files, nc, sizeof(FILE *));
        if (nf == NULL) { return false; }
        im->guest_files = nf;
        im->guest_file_cap = nc;
    }
    im->guest_files[im->guest_file_count++] = fp;
    return true;
}

static bool interp_untrack_file(ZeusInterpModule *im, const FILE *fp) {
    if (im == NULL || fp == NULL || im->guest_files == NULL) { return false; }
    for (size_t i = im->guest_file_count; i > 0u; i--) {
        if (im->guest_files[i - 1u] == fp) {
            im->guest_files[i - 1u] = im->guest_files[--im->guest_file_count];
            return true;
        }
    }
    return false;
}

static bool interp_is_io_or_env_fn(const char *fn) {
    static const char *const k_io_fns[] = {
        "printf", "fprintf", "vprintf", "vfprintf", "puts", "putchar",
        "fputs", "fputc", "fflush", "fwrite", "fread", "fopen", "fclose",
        "fseek", "ftell", "fgetc", "fgets", "feof", "ferror",
        "__acrt_iob_func", "getenv", "clock", "time", "_time64", "rand", "srand"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_io_fns); i++) {
        if (strcmp(fn, k_io_fns[i]) == 0) { return true; }
    }
    return false;
}

static bool interp_is_pure_mem_fn(const char *fn) {
    static const char *const k_pure_fns[] = {
        "malloc", "calloc", "realloc", "free",
        "memcpy", "___memcpy_chk", "memmove", "___memmove_chk",
        "memset", "___memset_chk", "memcmp", "bcmp", "memchr",
        "strlen", "strnlen", "strcmp", "strncmp", "strchr", "strrchr", "strstr",
        "strcpy", "___strcpy_chk", "strncpy", "___strncpy_chk",
        "strcat", "___strcat_chk", "strncat", "___strncat_chk",
        "snprintf", "___snprintf_chk", "vsnprintf", "___vsnprintf_chk",
        "atoi", "atol", "atoll", "atof",
        "strtol", "strtoll", "strtoul", "strtoull", "strtoimax", "strtoumax",
        "strtod", "strtof", "qsort", "bsearch",
        "isalpha", "isdigit", "isalnum", "isspace", "isxdigit",
        "isprint", "isupper", "islower", "tolower", "toupper",
        "sqrt", "sqrtf", "fabs", "fabsf", "floor", "floorf", "ceil", "ceilf",
        "trunc", "truncf", "round", "roundf",
        "sin", "sinf", "cos", "cosf", "tan", "tanf", "exp", "expf",
        "log", "logf", "pow", "powf", "fmod", "fmodf",
        "__isnan", "__isnand", "__isnanf", "__isnanl",
        "__isinf", "__isinfd", "__isinff", "__isinfl",
        "__isfinite", "__isfinited", "__isfinitef", "__isfinitel",
        "__finite", "__finitef", "__finitel",
        "__fpclassify", "__fpclassifyd", "__fpclassifyf", "__fpclassifyl",
        "__signbit", "__signbitd", "__signbitf", "__signbitl",
        "abs", "labs", "llabs", "imaxabs"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_pure_fns); i++) {
        if (strcmp(fn, k_pure_fns[i]) == 0) { return true; }
    }
    return false;
}

static ZeusStatus interp_invoke_host_cb(ZeusInterpModule *im, const ZeusBcCallSite *cs,
                                        const ZeusVmReg *args, ZeusVmReg *out_ret,
                                        ZeusInterpHostFn ctx_fn, ZeusVmHostFn vm_fn,
                                        void *userdata) {
    ZeusVal stack_vals[16];
    memset(stack_vals, 0, sizeof(stack_vals));
    ZeusVal *vargs = cs->arg_count <= 16u
                         ? stack_vals
                         : (ZeusVal *)calloc(cs->arg_count, sizeof(ZeusVal));
    if (cs->arg_count > 16u && vargs == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    for (uint32_t i = 0u; i < cs->arg_count; i++) {
        ZeusIrType aty = (cs->arg_abis != NULL)
                             ? (ZeusIrType)cs->arg_abis[i].scalar_ty
                             : IR_I64;
        if (cs->arg_abis != NULL && cs->arg_abis[i].kind != ABI_SCALAR) {
            aty = IR_PTR;
        }
        vargs[i] = reg_to_val(&args[i], aty);
    }
    ZeusVal rv = zeus_val_void();
    ZeusStatus st = (vm_fn != NULL)
                        ? vm_fn(im->owner_vm_inst, userdata, vargs, cs->arg_count, &rv)
                        : ctx_fn(im->owner_ctx, userdata, vargs, cs->arg_count, &rv);
    if (vargs != stack_vals) { free(vargs); }
    if (st != ZEUS_OK) { return st; }
    val_to_reg(&rv, out_ret);
    return ZEUS_OK;
}

static const ZeusVmHostSlot *vm_host_table_find(const ZeusVmHostTable *tab,
                                                const char *name, uint32_t hash) {
    if (tab == NULL || tab->slots == NULL || tab->cap == 0u || tab->count == 0u) {
        return NULL;
    }
    size_t mask = tab->cap - 1u;
    size_t slot = (size_t)hash & mask;
    for (;;) {
        const ZeusVmHostSlot *e = &tab->slots[slot];
        if (e->name == NULL) { return NULL; }
        if (e->hash == hash && strcmp(e->name, name) == 0) {
            return e;
        }
        slot = (slot + 1u) & mask;
    }
}

ZeusStatus zeus_interp_ffi_call(ZeusInterpModule *im, const char *sym_name,
                              const ZeusBcCallSite *cs, const ZeusVmReg *args,
                              void *ret_agg_ptr, ZeusVmReg *out_ret) {
    (void)ret_agg_ptr;
    memset(out_ret, 0, sizeof(*out_ret));
    if (sym_name == NULL) { return ZEUS_ERR_JIT; }

    uint32_t sh = (cs != NULL && cs->sym_hash != 0u) ? cs->sym_hash : zeus_interp_fnv1a(sym_name);

    /* 1a. Per-instance O(1) typed host callbacks (overrides program-level table) */
    if (im->vm_host_tab != NULL && im->vm_host_tab->count > 0u) {
        const ZeusVmHostSlot *e = vm_host_table_find(im->vm_host_tab, sym_name, sh);
        if (e != NULL) {
            return interp_invoke_host_cb(im, cs, args, out_ret, NULL, e->fn, e->userdata);
        }
    }

    /* 1b. Shared read-only ZeusVmProgram O(1) host callbacks (zero per-instance duplication) */
    if (im->prog_host_tab != NULL && im->prog_host_tab->count > 0u) {
        const ZeusVmHostSlot *e = vm_host_table_find(im->prog_host_tab, sym_name, sh);
        if (e != NULL) {
            return interp_invoke_host_cb(im, cs, args, out_ret, NULL, e->fn, e->userdata);
        }
    }

    /* 1c. User-registered typed host callbacks on ZeusContext (zeus_interp_add_host_fn) */
    for (const ZeusInterpHostEntry *e = im->host_fns; e != NULL; e = e->next) {
        if (strcmp(e->name, sym_name) == 0) {
            return interp_invoke_host_cb(im, cs, args, out_ret, e->fn, NULL, e->userdata);
        }
    }

    char alias_buf[128];
    const char *fn = strip_sym_alias(sym_name, alias_buf, sizeof(alias_buf));
    uint32_t n = cs->arg_count;

    /* Built-in SSA UBSan runtime diagnostic hook (only active when UBSan is enabled!) */
    if (im->ubsan_enabled &&
        (strcmp(sym_name, "__zeus_ubsan_fail") == 0 ||
         strncmp(sym_name, "__zeus_ubsan_fail.", 18u) == 0 ||
         strncmp(sym_name, "__zeus_ubsan_fail__tu", 21u) == 0) &&
        n >= 3u) {
        const char *ufile = "<unknown>";
        const char *ukind = "undefined behavior";
        size_t flen = 0u, klen = 0u;
        const char *s0 = NULL, *s2 = NULL;
        if (zeus_interp_module_read_cstr(im, args[0].ptr, 1024u, &s0, &flen) && s0 != NULL) {
            ufile = s0;
        }
        if (zeus_interp_module_read_cstr(im, args[2].ptr, 1024u, &s2, &klen) && s2 != NULL) {
            ukind = s2;
        }
        uint32_t uline = (uint32_t)args[1].u64[0];
        (void)snprintf(im->last_ubsan_msg, sizeof(im->last_ubsan_msg),
                       "UBSan runtime error: %s", ukind);
        if (im->diags != NULL) {
            ZeusSourceLoc loc = {ufile, uline, 0u, 0u, 0u};
            zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc, "runtime error: %s", ukind);
        }
        if ((im->sandbox_flags & ZEUS_SANDBOX_NO_IO) == 0u) {
            fprintf(stderr, "%s:%u: runtime error: %s\n", ufile, uline, ukind);
            (void)fflush(stderr);
        }
        return ZEUS_OK;
    }

    /* Sandbox policy checks (applied AFTER user-registered host_fns allowlist) */
    bool allow_pure_mem = (im->sandbox_flags & ZEUS_SANDBOX_PURE_MEM) != 0u;
    bool ptr_checked = (im->sandbox_flags != ZEUS_SANDBOX_NONE) ||
                       (im->active_coro != NULL && im->active_coro->restored_from_snapshot);
    if ((im->sandbox_flags & ZEUS_SANDBOX_NO_DEFAULT_LIBC) != 0u) {
        if (!(allow_pure_mem && interp_is_pure_mem_fn(fn))) {
            if (im->diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                               "interpreter sandbox: default libc call '%s' blocked", sym_name);
            }
            return ZEUS_ERR_TRAP;
        }
    }
    if ((im->sandbox_flags & ZEUS_SANDBOX_NO_IO) != 0u && interp_is_io_or_env_fn(fn)) {
        if (im->diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                           "interpreter sandbox: I/O call '%s' blocked", sym_name);
        }
        return ZEUS_ERR_TRAP;
    }

    /* 2. Formatted I/O */
    if (strcmp(fn, "printf") == 0 && n >= 1u) {
        const char *fmt = (const char *)args[0].ptr;
        if (ptr_checked && !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        FmtOut o = { im->stdout_capture != NULL ? NULL : stdout, im->stdout_capture, NULL, 0u, 0u, false, false };
        FmtArgStream as = { im, args, n, 1u, NULL, NULL, ptr_checked, false, false };
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "fprintf") == 0 && n >= 2u) {
        FILE *tfp = (FILE *)args[0].ptr;
        const char *fmt = (const char *)args[1].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!interp_is_valid_file(im, tfp) ||
                            !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL))) {
            return ZEUS_ERR_TRAP;
        }
        ZeusBuf *cb = (tfp == stdout && im->stdout_capture != NULL) ? im->stdout_capture : NULL;
        FmtOut o = { cb != NULL ? NULL : tfp, cb, NULL, 0u, 0u, false, false };
        FmtArgStream as = { im, args, n, 2u, NULL, NULL, ptr_checked, false, false };
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "sprintf") == 0 && n >= 2u) {
        char *dst = (char *)args[0].ptr;
        const char *fmt = (const char *)args[1].ptr;
        if (dst == NULL) { return ZEUS_ERR_TRAP; }
        size_t cap = (size_t)1u << 30;
        if (ptr_checked) {
            if (!find_writable_region_avail(im, (uintptr_t)dst, &cap) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, ptr_checked, false };
        FmtArgStream as = { im, args, n, 2u, NULL, NULL, ptr_checked, false, false };
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || o.overflowed) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "___sprintf_chk") == 0 && n >= 4u) {
        char *dst = (char *)args[0].ptr;
        const char *fmt = (const char *)args[3].ptr;
        if (dst == NULL) { return ZEUS_ERR_TRAP; }
        size_t cap = (size_t)1u << 30;
        if (ptr_checked) {
            if (!find_writable_region_avail(im, (uintptr_t)dst, &cap) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, ptr_checked, false };
        FmtArgStream as = { im, args, n, 4u, NULL, NULL, ptr_checked, false, false };
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || o.overflowed) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "snprintf") == 0 && n >= 3u) {
        char *dst = (char *)args[0].ptr;
        size_t cap = (size_t)args[1].u64[0];
        const char *fmt = (const char *)args[2].ptr;
        if (cap > 0u && dst == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            if ((cap > 0u && !zeus_interp_module_ptr_valid(im, dst, cap, true)) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, false, false };
        FmtArgStream as = { im, args, n, 3u, NULL, NULL, ptr_checked, false, false };
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "___snprintf_chk") == 0 && n >= 5u) {
        char *dst = (char *)args[0].ptr;
        size_t cap = (size_t)args[1].u64[0];
        const char *fmt = (const char *)args[4].ptr;
        if (cap > 0u && dst == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            if ((cap > 0u && !zeus_interp_module_ptr_valid(im, dst, cap, true)) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, false, false };
        FmtArgStream as = { im, args, n, 5u, NULL, NULL, ptr_checked, false, false };
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "vsnprintf") == 0 && n >= 4u) {
        char *dst = (char *)args[0].ptr;
        size_t cap = (size_t)args[1].u64[0];
        const char *fmt = (const char *)args[2].ptr;
        if (cap > 0u && dst == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            if ((cap > 0u && !zeus_interp_module_ptr_valid(im, dst, cap, true)) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, false, false };
        FmtArgStream as;
        fmt_init_va(&as, im, (const uint8_t *)args[3].ptr, ptr_checked);
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || (as.va_oob && ptr_checked)) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "___vsnprintf_chk") == 0 && n >= 6u) {
        char *dst = (char *)args[0].ptr;
        size_t cap = (size_t)args[1].u64[0];
        const char *fmt = (const char *)args[4].ptr;
        if (cap > 0u && dst == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            if ((cap > 0u && !zeus_interp_module_ptr_valid(im, dst, cap, true)) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, false, false };
        FmtArgStream as;
        fmt_init_va(&as, im, (const uint8_t *)args[5].ptr, ptr_checked);
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || (as.va_oob && ptr_checked)) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "vsprintf") == 0 && n >= 3u) {
        char *dst = (char *)args[0].ptr;
        const char *fmt = (const char *)args[1].ptr;
        if (dst == NULL) { return ZEUS_ERR_TRAP; }
        size_t cap = (size_t)1u << 30;
        if (ptr_checked) {
            if (!find_writable_region_avail(im, (uintptr_t)dst, &cap) ||
                !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
        }
        FmtOut o = { NULL, NULL, dst, cap, 0u, ptr_checked, false };
        FmtArgStream as;
        fmt_init_va(&as, im, (const uint8_t *)args[2].ptr, ptr_checked);
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || o.overflowed || (as.va_oob && ptr_checked)) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "vprintf") == 0 && n >= 2u) {
        const char *fmt = (const char *)args[0].ptr;
        if (ptr_checked && !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        FmtOut o = { im->stdout_capture != NULL ? NULL : stdout, im->stdout_capture, NULL, 0u, 0u, false, false };
        FmtArgStream as;
        fmt_init_va(&as, im, (const uint8_t *)args[1].ptr, ptr_checked);
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || (as.va_oob && ptr_checked)) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "vfprintf") == 0 && n >= 3u) {
        FILE *tfp = (FILE *)args[0].ptr;
        const char *fmt = (const char *)args[1].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!interp_is_valid_file(im, tfp) ||
                            !zeus_interp_module_read_cstr(im, fmt, 0u, NULL, NULL))) {
            return ZEUS_ERR_TRAP;
        }
        ZeusBuf *cb = (tfp == stdout && im->stdout_capture != NULL) ? im->stdout_capture : NULL;
        FmtOut o = { cb != NULL ? NULL : tfp, cb, NULL, 0u, 0u, false, false };
        FmtArgStream as;
        fmt_init_va(&as, im, (const uint8_t *)args[2].ptr, ptr_checked);
        out_ret->i64[0] = (int64_t)interp_vformat(&o, fmt, &as);
        if (as.mem_err || (as.va_oob && ptr_checked)) { return ZEUS_ERR_TRAP; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "puts") == 0 && n >= 1u) {
        const char *s = (const char *)args[0].ptr;
        if (s == NULL) { return ZEUS_ERR_TRAP; }
        size_t sl = 0u;
        if (ptr_checked) {
            if (!zeus_interp_module_read_cstr(im, s, 0u, NULL, &sl)) { return ZEUS_ERR_TRAP; }
        } else {
            sl = strlen(s);
        }
        if (im->stdout_capture != NULL) {
            if (im->stdout_capture->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
                size_t avail = ZEUS_INTERP_STDOUT_CAP_MAX - im->stdout_capture->len;
                (void)zeus_buf_push_bytes(im->stdout_capture, (const uint8_t *)s, sl < avail ? sl : avail);
                if (im->stdout_capture->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
                    (void)zeus_buf_push_u8(im->stdout_capture, (uint8_t)'\n');
                }
            }
            out_ret->i64[0] = (int64_t)(sl + 1u);
        } else {
            out_ret->i64[0] = (int64_t)puts(s);
        }
        return ZEUS_OK;
    }
    if (strcmp(fn, "putchar") == 0 && n >= 1u) {
        int ch = (int)(int32_t)args[0].i64[0];
        if (im->stdout_capture != NULL) {
            if (im->stdout_capture->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
                (void)zeus_buf_push_u8(im->stdout_capture, (uint8_t)(unsigned char)ch);
            }
            out_ret->i64[0] = (int64_t)(unsigned char)ch;
        } else {
            out_ret->i64[0] = (int64_t)putchar(ch);
        }
        return ZEUS_OK;
    }
    if (strcmp(fn, "fputs") == 0 && n >= 2u) {
        const char *s = (const char *)args[0].ptr;
        FILE *tfp = (FILE *)args[1].ptr;
        if (s == NULL || tfp == NULL) { return ZEUS_ERR_TRAP; }
        size_t sl = 0u;
        if (ptr_checked) {
            if (!interp_is_valid_file(im, tfp) ||
                !zeus_interp_module_read_cstr(im, s, 0u, NULL, &sl)) {
                return ZEUS_ERR_TRAP;
            }
        } else {
            sl = strlen(s);
        }
        if (tfp == stdout && im->stdout_capture != NULL) {
            if (im->stdout_capture->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
                size_t avail = ZEUS_INTERP_STDOUT_CAP_MAX - im->stdout_capture->len;
                (void)zeus_buf_push_bytes(im->stdout_capture, (const uint8_t *)s, sl < avail ? sl : avail);
            }
            out_ret->i64[0] = 0;
        } else {
            out_ret->i64[0] = (int64_t)fputs(s, tfp);
        }
        return ZEUS_OK;
    }
    if (strcmp(fn, "fputc") == 0 && n >= 2u) {
        int ch = (int)(int32_t)args[0].i64[0];
        FILE *tfp = (FILE *)args[1].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        if (tfp == stdout && im->stdout_capture != NULL) {
            if (im->stdout_capture->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
                (void)zeus_buf_push_u8(im->stdout_capture, (uint8_t)(unsigned char)ch);
            }
            out_ret->i64[0] = (int64_t)(unsigned char)ch;
        } else {
            out_ret->i64[0] = (int64_t)fputc(ch, tfp);
        }
        return ZEUS_OK;
    }
    if (strcmp(fn, "fflush") == 0 && n >= 1u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (ptr_checked) {
            if (tfp == NULL) {
                int rc = (im->stdout_capture != NULL) ? 0 : fflush(stdout);
                for (size_t i = 0u; i < im->guest_file_count; i++) {
                    if (im->guest_files[i] != NULL && fflush(im->guest_files[i]) != 0) { rc = EOF; }
                }
                out_ret->i64[0] = (int64_t)rc;
                return ZEUS_OK;
            }
            if (!interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        }
        out_ret->i64[0] = (tfp == stdout && im->stdout_capture != NULL) ? 0 : (int64_t)fflush(tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "fwrite") == 0 && n >= 4u) {
        FILE *tfp = (FILE *)args[3].ptr;
        size_t esz = (size_t)args[1].u64[0];
        size_t ecnt = (size_t)args[2].u64[0];
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        uint64_t tot = 0u;
        if (!zeus_mul_u64((uint64_t)esz, (uint64_t)ecnt, &tot) || tot > (uint64_t)SIZE_MAX) {
            return ZEUS_ERR_TRAP;
        }
        if (tot > 0u) {
            if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
            if (ptr_checked && !zeus_interp_module_ptr_valid(im, args[0].ptr, (size_t)tot, false)) {
                return ZEUS_ERR_TRAP;
            }
        }
        if (tfp == stdout && im->stdout_capture != NULL) {
            if (tot > 0u && im->stdout_capture->len < ZEUS_INTERP_STDOUT_CAP_MAX) {
                size_t avail = ZEUS_INTERP_STDOUT_CAP_MAX - im->stdout_capture->len;
                size_t take = ((size_t)tot < avail) ? (size_t)tot : avail;
                (void)zeus_buf_push_bytes(im->stdout_capture, (const uint8_t *)args[0].ptr, take);
            }
            out_ret->u64[0] = (uint64_t)ecnt;
        } else {
            out_ret->u64[0] = (tot > 0u) ? (uint64_t)fwrite(args[0].ptr, esz, ecnt, tfp) : 0u;
        }
        return ZEUS_OK;
    }
    if (strcmp(fn, "fread") == 0 && n >= 4u) {
        FILE *tfp = (FILE *)args[3].ptr;
        size_t esz = (size_t)args[1].u64[0];
        size_t ecnt = (size_t)args[2].u64[0];
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        uint64_t tot = 0u;
        if (!zeus_mul_u64((uint64_t)esz, (uint64_t)ecnt, &tot) || tot > (uint64_t)SIZE_MAX) {
            return ZEUS_ERR_TRAP;
        }
        if (tot > 0u) {
            if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
            if (ptr_checked && !zeus_interp_module_ptr_valid(im, args[0].ptr, (size_t)tot, true)) {
                return ZEUS_ERR_TRAP;
            }
        }
        out_ret->u64[0] = (tot > 0u) ? (uint64_t)fread(args[0].ptr, esz, ecnt, tfp) : 0u;
        return ZEUS_OK;
    }
    if (strcmp(fn, "fopen") == 0 && n >= 2u) {
        const char *path = (const char *)args[0].ptr;
        const char *mode = (const char *)args[1].ptr;
        if (path == NULL || mode == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            if (!zeus_interp_module_read_cstr(im, path, 0u, NULL, NULL) ||
                !zeus_interp_module_read_cstr(im, mode, 0u, NULL, NULL)) {
                return ZEUS_ERR_TRAP;
            }
            if (im->guest_file_count >= ZEUS_INTERP_MAX_GUEST_FILES) {
                out_ret->ptr = NULL;
                return ZEUS_OK;
            }
        }
        FILE *fp = fopen(path, mode);
        if (fp != NULL && !interp_track_file(im, fp)) {
            (void)fclose(fp);
            fp = NULL;
        }
        out_ret->ptr = fp;
        return ZEUS_OK;
    }
    if (strcmp(fn, "fclose") == 0 && n >= 1u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_tracked_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        (void)interp_untrack_file(im, tfp);
        out_ret->i64[0] = (int64_t)fclose(tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "fseek") == 0 && n >= 3u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        out_ret->i64[0] = (int64_t)fseek(tfp, (long)args[1].i64[0],
                                         (int)(int32_t)args[2].i64[0]);
        return ZEUS_OK;
    }
    if (strcmp(fn, "ftell") == 0 && n >= 1u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        out_ret->i64[0] = (int64_t)ftell(tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "fgetc") == 0 && n >= 1u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        out_ret->i64[0] = (int64_t)fgetc(tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "fgets") == 0 && n >= 3u) {
        char *dst = (char *)args[0].ptr;
        int32_t sz = (int32_t)args[1].i64[0];
        FILE *tfp = (FILE *)args[2].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        if (sz <= 0) {
            out_ret->ptr = NULL;
            return ZEUS_OK;
        }
        if (dst == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_ptr_valid(im, dst, (size_t)sz, true)) {
            return ZEUS_ERR_TRAP;
        }
        out_ret->ptr = fgets(dst, (int)sz, tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "feof") == 0 && n >= 1u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        out_ret->i64[0] = (int64_t)feof(tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "ferror") == 0 && n >= 1u) {
        FILE *tfp = (FILE *)args[0].ptr;
        if (tfp == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !interp_is_valid_file(im, tfp)) { return ZEUS_ERR_TRAP; }
        out_ret->i64[0] = (int64_t)ferror(tfp);
        return ZEUS_OK;
    }
    if (strcmp(fn, "__acrt_iob_func") == 0 && n >= 1u) {
        unsigned idx = (unsigned)args[0].u64[0];
        out_ret->ptr = (idx == 0u) ? (void *)stdin : ((idx == 1u) ? (void *)stdout : (void *)stderr);
        return ZEUS_OK;
    }

    /* 3. Heap & memory (tracked per-context so traps/step-limits never leak & heap_limit is enforced!) */
    if (strcmp(fn, "malloc") == 0 && n >= 1u) {
        size_t sz = (size_t)args[0].u64[0];
        size_t charge = interp_alloc_charge(sz);
        if (!interp_heap_can_add(im, im->guest_heap_used, charge)) {
            out_ret->ptr = NULL;
            return ZEUS_OK;
        }
        void *p = malloc(sz > 0u ? sz : 1u);
        if (p != NULL && !interp_track_alloc(im, p, sz)) {
            free(p);
            p = NULL;
        }
        out_ret->ptr = p;
        return ZEUS_OK;
    }
    if (strcmp(fn, "calloc") == 0 && n >= 2u) {
        uint64_t total_u64 = 0u;
        if (!zeus_mul_u64(args[0].u64[0], args[1].u64[0], &total_u64) ||
            total_u64 > (uint64_t)SIZE_MAX) {
            out_ret->ptr = NULL;
            return ZEUS_OK;
        }
        size_t total = (size_t)total_u64;
        size_t charge = interp_alloc_charge(total);
        if (!interp_heap_can_add(im, im->guest_heap_used, charge)) {
            out_ret->ptr = NULL;
            return ZEUS_OK;
        }
        void *p = (total > 0u) ? calloc((size_t)args[0].u64[0], (size_t)args[1].u64[0])
                               : calloc(1u, 1u);
        if (p != NULL && !interp_track_alloc(im, p, total)) {
            free(p);
            p = NULL;
        }
        out_ret->ptr = p;
        return ZEUS_OK;
    }
    if (strcmp(fn, "realloc") == 0 && n >= 2u) {
        void *old_p = args[0].ptr;
        uintptr_t old_addr = (uintptr_t)old_p;
        if (old_p != NULL && ptr_checked &&
            !interp_is_tracked_alloc(im, old_addr)) {
            if (im->diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                              "interpreter trap: realloc of untracked pointer");
            }
            return ZEUS_ERR_TRAP;
        }
        size_t nsz = (size_t)args[1].u64[0];
        if (nsz == 0u) {
            /* Normalize realloc(p, 0) cleanly without C23 UB */
            if (old_p != NULL) {
                interp_untrack_alloc(im, old_addr);
                free(old_p);
            }
            out_ret->ptr = NULL;
            return ZEUS_OK;
        }
        size_t old_ch = interp_find_alloc_charge(im, old_addr);
        size_t base_used = (im->guest_heap_used >= old_ch)
                               ? (im->guest_heap_used - old_ch)
                               : 0u;
        size_t new_ch = interp_alloc_charge(nsz);
        if (!interp_heap_can_add(im, base_used, new_ch)) {
            out_ret->ptr = NULL;
            return ZEUS_OK;
        }
        void *new_p = realloc(old_p, nsz);
        if (new_p != NULL) {
            interp_untrack_alloc(im, old_addr);
            if (!interp_track_alloc(im, new_p, nsz)) {
                free(new_p);
                new_p = NULL;
            }
        }
        out_ret->ptr = new_p;
        return ZEUS_OK;
    }
    if (strcmp(fn, "free") == 0 && n >= 1u) {
        if (args[0].ptr != NULL && ptr_checked &&
            !interp_is_tracked_alloc(im, (uintptr_t)args[0].ptr)) {
            if (im->diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                              "interpreter trap: free of untracked pointer");
            }
            return ZEUS_ERR_TRAP;
        }
        interp_untrack_alloc(im, (uintptr_t)args[0].ptr);
        free(args[0].ptr);
        return ZEUS_OK;
    }
    if ((strcmp(fn, "memcpy") == 0 || strcmp(fn, "___memcpy_chk") == 0) && n >= 3u) {
        size_t cnt = (size_t)args[2].u64[0];
        if (cnt > 0u && (args[0].ptr == NULL || args[1].ptr == NULL)) {
            return ZEUS_ERR_TRAP;
        }
        if (ptr_checked && cnt > 0u &&
            (!zeus_interp_module_ptr_valid(im, args[0].ptr, cnt, true) ||
             !zeus_interp_module_ptr_valid(im, args[1].ptr, cnt, false))) {
            return ZEUS_ERR_TRAP;
        }
        /* Use memmove so overlapping guest buffers never trigger host C11 UB / ASan abort */
        if (cnt > 0u) { (void)memmove(args[0].ptr, args[1].ptr, cnt); }
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if ((strcmp(fn, "memmove") == 0 || strcmp(fn, "___memmove_chk") == 0) && n >= 3u) {
        size_t cnt = (size_t)args[2].u64[0];
        if (cnt > 0u && (args[0].ptr == NULL || args[1].ptr == NULL)) {
            return ZEUS_ERR_TRAP;
        }
        if (ptr_checked && cnt > 0u &&
            (!zeus_interp_module_ptr_valid(im, args[0].ptr, cnt, true) ||
             !zeus_interp_module_ptr_valid(im, args[1].ptr, cnt, false))) {
            return ZEUS_ERR_TRAP;
        }
        if (cnt > 0u) { (void)memmove(args[0].ptr, args[1].ptr, cnt); }
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if ((strcmp(fn, "memset") == 0 || strcmp(fn, "___memset_chk") == 0) && n >= 3u) {
        size_t cnt = (size_t)args[2].u64[0];
        if (cnt > 0u && args[0].ptr == NULL) {
            return ZEUS_ERR_TRAP;
        }
        if (ptr_checked && cnt > 0u &&
            !zeus_interp_module_ptr_valid(im, args[0].ptr, cnt, true)) {
            return ZEUS_ERR_TRAP;
        }
        if (cnt > 0u) { (void)memset(args[0].ptr, (int)(int32_t)args[1].i64[0], cnt); }
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if ((strcmp(fn, "memcmp") == 0 || strcmp(fn, "bcmp") == 0) && n >= 3u) {
        size_t cnt = (size_t)args[2].u64[0];
        if (cnt > 0u && (args[0].ptr == NULL || args[1].ptr == NULL)) {
            return ZEUS_ERR_TRAP;
        }
        if (ptr_checked && cnt > 0u &&
            (!zeus_interp_module_ptr_valid(im, args[0].ptr, cnt, false) ||
             !zeus_interp_module_ptr_valid(im, args[1].ptr, cnt, false))) {
            return ZEUS_ERR_TRAP;
        }
        int cmp = (cnt > 0u) ? memcmp(args[0].ptr, args[1].ptr, cnt) : 0;
        out_ret->i64[0] = (fn[0] == 'b') ? (int64_t)(cmp != 0 ? 1 : 0) : (int64_t)cmp;
        return ZEUS_OK;
    }
    if (strcmp(fn, "memchr") == 0 && n >= 3u) {
        size_t cnt = (size_t)args[2].u64[0];
        if (cnt > 0u && args[0].ptr == NULL) {
            return ZEUS_ERR_TRAP;
        }
        if (ptr_checked && cnt > 0u &&
            !zeus_interp_module_ptr_valid(im, args[0].ptr, cnt, false)) {
            return ZEUS_ERR_TRAP;
        }
        const void *res = (cnt > 0u) ? memchr(args[0].ptr, (int)(int32_t)args[1].i64[0], cnt) : NULL;
        uintptr_t p = (uintptr_t)res;
        out_ret->ptr = (void *)p;
        return ZEUS_OK;
    }

    /* 4. Strings */
    if (strcmp(fn, "strlen") == 0 && n >= 1u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *cs_s = NULL;
            size_t cs_len = 0u;
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, &cs_s, &cs_len)) {
                return ZEUS_ERR_TRAP;
            }
            out_ret->u64[0] = (uint64_t)cs_len;
            return ZEUS_OK;
        }
        out_ret->u64[0] = (uint64_t)strlen((const char *)args[0].ptr);
        return ZEUS_OK;
    }
    if (strcmp(fn, "strnlen") == 0 && n >= 2u) {
        size_t maxlen = (size_t)args[1].u64[0];
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (maxlen == 0u) {
            out_ret->u64[0] = 0u;
            return ZEUS_OK;
        }
        const char *s0 = (const char *)args[0].ptr;
        if (ptr_checked) {
            size_t avail = 0u;
            if (!find_readable_region_avail(im, (uintptr_t)s0, &avail)) {
                return ZEUS_ERR_TRAP;
            }
            size_t scan = maxlen < avail ? maxlen : avail;
            size_t i = 0u;
            while (i < scan && s0[i] != '\0') { i++; }
            if (i < scan || maxlen <= avail) {
                out_ret->u64[0] = (uint64_t)i;
                return ZEUS_OK;
            }
            return ZEUS_ERR_TRAP;
        }
        size_t i = 0u;
        while (i < maxlen && s0[i] != '\0') { i++; }
        out_ret->u64[0] = (uint64_t)i;
        return ZEUS_OK;
    }
    if (strcmp(fn, "strcmp") == 0 && n >= 2u) {
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *s0 = NULL, *s1 = NULL;
            size_t l0 = 0u, l1 = 0u;
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, &s0, &l0) ||
                !zeus_interp_module_read_cstr(im, args[1].ptr, 0u, &s1, &l1)) {
                return ZEUS_ERR_TRAP;
            }
        }
        out_ret->i64[0] = (int64_t)strcmp((const char *)args[0].ptr, (const char *)args[1].ptr);
        return ZEUS_OK;
    }
    if (strcmp(fn, "strncmp") == 0 && n >= 3u) {
        size_t lim = (size_t)args[2].u64[0];
        if (lim == 0u) {
            out_ret->i64[0] = 0;
            return ZEUS_OK;
        }
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *s0 = NULL, *s1 = NULL;
            size_t l0 = 0u, l1 = 0u;
            if ((!zeus_interp_module_read_cstr(im, args[0].ptr, lim, &s0, &l0) &&
                 !zeus_interp_module_ptr_valid(im, args[0].ptr, lim, false)) ||
                (!zeus_interp_module_read_cstr(im, args[1].ptr, lim, &s1, &l1) &&
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, lim, false))) {
                return ZEUS_ERR_TRAP;
            }
        }
        out_ret->i64[0] = (int64_t)strncmp((const char *)args[0].ptr, (const char *)args[1].ptr, lim);
        return ZEUS_OK;
    }
    if ((strcmp(fn, "strcpy") == 0 || strcmp(fn, "___strcpy_chk") == 0) && n >= 2u) {
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        size_t l1 = 0u;
        if (ptr_checked) {
            const char *s1 = NULL;
            if (!zeus_interp_module_read_cstr(im, args[1].ptr, 0u, &s1, &l1) ||
                !zeus_interp_module_ptr_valid(im, args[0].ptr, l1 + 1u, true)) {
                return ZEUS_ERR_TRAP;
            }
        } else {
            l1 = strlen((const char *)args[1].ptr);
        }
        (void)memmove(args[0].ptr, args[1].ptr, l1 + 1u);
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if ((strcmp(fn, "strncpy") == 0 || strcmp(fn, "___strncpy_chk") == 0) && n >= 3u) {
        size_t lim = (size_t)args[2].u64[0];
        if (lim == 0u) {
            out_ret->ptr = args[0].ptr;
            return ZEUS_OK;
        }
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *s1 = NULL;
            size_t l1 = 0u;
            if (!zeus_interp_module_ptr_valid(im, args[0].ptr, lim, true) ||
                (!zeus_interp_module_read_cstr(im, args[1].ptr, lim, &s1, &l1) &&
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, lim, false))) {
                return ZEUS_ERR_TRAP;
            }
        }
        const char *src_s = (const char *)args[1].ptr;
        size_t sl = 0u;
        while (sl < lim && src_s[sl] != '\0') { sl++; }
        if (sl > 0u) { (void)memmove(args[0].ptr, src_s, sl); }
        if (sl < lim) { (void)memset((uint8_t *)args[0].ptr + sl, 0, lim - sl); }
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if ((strcmp(fn, "strcat") == 0 || strcmp(fn, "___strcat_chk") == 0) && n >= 2u) {
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        size_t l0 = 0u, l1 = 0u;
        if (ptr_checked) {
            uint64_t need = 0u;
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, &l0) ||
                !zeus_interp_module_read_cstr(im, args[1].ptr, 0u, NULL, &l1) ||
                !zeus_add_u64((uint64_t)l0, (uint64_t)l1, &need) ||
                !zeus_add_u64(need, 1u, &need) ||
                need > (uint64_t)SIZE_MAX ||
                !zeus_interp_module_ptr_valid(im, args[0].ptr, (size_t)need, true)) {
                return ZEUS_ERR_TRAP;
            }
        } else {
            l0 = strlen((const char *)args[0].ptr);
            l1 = strlen((const char *)args[1].ptr);
        }
        (void)memmove((uint8_t *)args[0].ptr + l0, args[1].ptr, l1 + 1u);
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if ((strcmp(fn, "strncat") == 0 || strcmp(fn, "___strncat_chk") == 0) && n >= 3u) {
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        size_t lim = (size_t)args[2].u64[0];
        size_t l0 = 0u, l1 = 0u;
        if (ptr_checked) {
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, &l0)) {
                return ZEUS_ERR_TRAP;
            }
            if (lim > 0u) {
                if (!zeus_interp_module_read_cstr(im, args[1].ptr, lim, NULL, &l1)) {
                    if (!zeus_interp_module_ptr_valid(im, args[1].ptr, lim, false)) {
                        return ZEUS_ERR_TRAP;
                    }
                    const char *s1 = (const char *)args[1].ptr;
                    l1 = 0u;
                    while (l1 < lim && s1[l1] != '\0') { l1++; }
                }
            }
            uint64_t need = 0u;
            if (!zeus_add_u64((uint64_t)l0, (uint64_t)l1, &need) ||
                !zeus_add_u64(need, 1u, &need) ||
                need > (uint64_t)SIZE_MAX ||
                !zeus_interp_module_ptr_valid(im, args[0].ptr, (size_t)need, true)) {
                return ZEUS_ERR_TRAP;
            }
        } else {
            l0 = strlen((const char *)args[0].ptr);
            const char *s1 = (const char *)args[1].ptr;
            while (l1 < lim && s1[l1] != '\0') { l1++; }
        }
        if (l1 > 0u) { (void)memmove((uint8_t *)args[0].ptr + l0, args[1].ptr, l1); }
        ((char *)args[0].ptr)[l0 + l1] = '\0';
        out_ret->ptr = args[0].ptr;
        return ZEUS_OK;
    }
    if (strcmp(fn, "strchr") == 0 && n >= 2u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *s0 = NULL;
            size_t l0 = 0u;
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, &s0, &l0)) { return ZEUS_ERR_TRAP; }
        }
        const char *res = strchr((const char *)args[0].ptr, (int)(int32_t)args[1].i64[0]);
        uintptr_t p = (uintptr_t)res;
        out_ret->ptr = (void *)p;
        return ZEUS_OK;
    }
    if (strcmp(fn, "strrchr") == 0 && n >= 2u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *s0 = NULL;
            size_t l0 = 0u;
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, &s0, &l0)) { return ZEUS_ERR_TRAP; }
        }
        const char *res = strrchr((const char *)args[0].ptr, (int)(int32_t)args[1].i64[0]);
        uintptr_t p = (uintptr_t)res;
        out_ret->ptr = (void *)p;
        return ZEUS_OK;
    }
    if (strcmp(fn, "strstr") == 0 && n >= 2u) {
        if (args[0].ptr == NULL || args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked) {
            const char *s0 = NULL, *s1 = NULL;
            size_t l0 = 0u, l1 = 0u;
            if (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, &s0, &l0) ||
                !zeus_interp_module_read_cstr(im, args[1].ptr, 0u, &s1, &l1)) {
                return ZEUS_ERR_TRAP;
            }
        }
        const char *res = strstr((const char *)args[0].ptr, (const char *)args[1].ptr);
        uintptr_t p = (uintptr_t)res;
        out_ret->ptr = (void *)p;
        return ZEUS_OK;
    }
    if (strcmp(fn, "strtol") == 0 && n >= 3u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL) ||
                            (args[1].ptr != NULL && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(char *), true)))) {
            return ZEUS_ERR_TRAP;
        }
        char *ep = NULL;
        out_ret->i64[0] = (int64_t)strtol((const char *)args[0].ptr,
                                          args[1].ptr != NULL ? &ep : NULL,
                                          (int)(int32_t)args[2].i64[0]);
        if (args[1].ptr != NULL) { memcpy(args[1].ptr, &ep, sizeof(ep)); }
        return ZEUS_OK;
    }
    if ((strcmp(fn, "strtoll") == 0 || strcmp(fn, "strtoimax") == 0) && n >= 3u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL) ||
                            (args[1].ptr != NULL && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(char *), true)))) {
            return ZEUS_ERR_TRAP;
        }
        char *ep = NULL;
        out_ret->i64[0] = (int64_t)strtoll((const char *)args[0].ptr,
                                           args[1].ptr != NULL ? &ep : NULL,
                                           (int)(int32_t)args[2].i64[0]);
        if (args[1].ptr != NULL) { memcpy(args[1].ptr, &ep, sizeof(ep)); }
        return ZEUS_OK;
    }
    if (strcmp(fn, "strtoul") == 0 && n >= 3u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL) ||
                            (args[1].ptr != NULL && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(char *), true)))) {
            return ZEUS_ERR_TRAP;
        }
        char *ep = NULL;
        out_ret->u64[0] = (uint64_t)strtoul((const char *)args[0].ptr,
                                            args[1].ptr != NULL ? &ep : NULL,
                                            (int)(int32_t)args[2].i64[0]);
        if (args[1].ptr != NULL) { memcpy(args[1].ptr, &ep, sizeof(ep)); }
        return ZEUS_OK;
    }
    if ((strcmp(fn, "strtoull") == 0 || strcmp(fn, "strtoumax") == 0) && n >= 3u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL) ||
                            (args[1].ptr != NULL && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(char *), true)))) {
            return ZEUS_ERR_TRAP;
        }
        char *ep = NULL;
        out_ret->u64[0] = (uint64_t)strtoull((const char *)args[0].ptr,
                                             args[1].ptr != NULL ? &ep : NULL,
                                             (int)(int32_t)args[2].i64[0]);
        if (args[1].ptr != NULL) { memcpy(args[1].ptr, &ep, sizeof(ep)); }
        return ZEUS_OK;
    }
    if (strcmp(fn, "strtod") == 0 && n >= 2u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL) ||
                            (args[1].ptr != NULL && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(char *), true)))) {
            return ZEUS_ERR_TRAP;
        }
        char *ep = NULL;
        out_ret->f64[0] = strtod((const char *)args[0].ptr, args[1].ptr != NULL ? &ep : NULL);
        if (args[1].ptr != NULL) { memcpy(args[1].ptr, &ep, sizeof(ep)); }
        return ZEUS_OK;
    }
    if (strcmp(fn, "strtof") == 0 && n >= 2u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && (!zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL) ||
                            (args[1].ptr != NULL && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(char *), true)))) {
            return ZEUS_ERR_TRAP;
        }
        char *ep = NULL;
        out_ret->f32[0] = strtof((const char *)args[0].ptr, args[1].ptr != NULL ? &ep : NULL);
        if (args[1].ptr != NULL) { memcpy(args[1].ptr, &ep, sizeof(ep)); }
        return ZEUS_OK;
    }
    if (strcmp(fn, "atoi") == 0 && n >= 1u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        out_ret->i64[0] = (int64_t)atoi((const char *)args[0].ptr);
        return ZEUS_OK;
    }
    if (strcmp(fn, "atol") == 0 && n >= 1u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        out_ret->i64[0] = (int64_t)atol((const char *)args[0].ptr);
        return ZEUS_OK;
    }
    if (strcmp(fn, "atoll") == 0 && n >= 1u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        out_ret->i64[0] = (int64_t)atoll((const char *)args[0].ptr);
        return ZEUS_OK;
    }
    if (strcmp(fn, "atof") == 0 && n >= 1u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        out_ret->f64[0] = atof((const char *)args[0].ptr);
        return ZEUS_OK;
    }

    /* 5. Sorting / searching with AOT static trampoline slot pool! */
    if (strcmp(fn, "qsort") == 0 && n >= 4u) {
        int32_t cfi = zeus_interp_func_from_tag(im, args[3].ptr);
        if (cfi < 0) {
            if (im->diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                              "interpreter trap: qsort comparator is not a valid guest function");
            }
            return ZEUS_ERR_TRAP;
        }
        size_t cnt = (size_t)args[1].u64[0];
        size_t esz = (size_t)args[2].u64[0];
        if (cnt > 0u && esz > 0u) {
            uint64_t total_u = 0u;
            if (!zeus_mul_u64((uint64_t)cnt, (uint64_t)esz, &total_u) ||
                total_u > (uint64_t)SIZE_MAX ||
                (ptr_checked &&
                 !zeus_interp_module_ptr_valid(im, args[0].ptr, (size_t)total_u, true))) {
                return ZEUS_ERR_TRAP;
            }
        }
        int slot = -1;
        ZeusInterpCmpFn cf = interp_cmp_tramp_bind(im, (uint32_t)cfi, &slot);
        if (cf == NULL) { return ZEUS_ERR_LIMIT; }
        if (cnt > 0u && esz > 0u) {
            qsort(args[0].ptr, cnt, esz, cf);
        }
        ZeusStatus cst = zeus_interp_tramp_status(slot);
        zeus_interp_tramp_release(slot);
        return cst;
    }
    if (strcmp(fn, "bsearch") == 0 && n >= 5u) {
        int32_t cfi = zeus_interp_func_from_tag(im, args[4].ptr);
        if (cfi < 0) {
            if (im->diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                              "interpreter trap: bsearch comparator is not a valid guest function");
            }
            return ZEUS_ERR_TRAP;
        }
        size_t cnt = (size_t)args[2].u64[0];
        size_t esz = (size_t)args[3].u64[0];
        if (cnt > 0u && esz > 0u) {
            uint64_t total_u = 0u;
            if (!zeus_mul_u64((uint64_t)cnt, (uint64_t)esz, &total_u) ||
                total_u > (uint64_t)SIZE_MAX ||
                (ptr_checked &&
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, (size_t)total_u, false))) {
                return ZEUS_ERR_TRAP;
            }
        }
        int slot = -1;
        ZeusInterpCmpFn cf = interp_cmp_tramp_bind(im, (uint32_t)cfi, &slot);
        if (cf == NULL) { return ZEUS_ERR_LIMIT; }
        if (cnt > 0u && esz > 0u) {
            out_ret->ptr = bsearch(args[0].ptr, args[1].ptr, cnt, esz, cf);
        }
        ZeusStatus cst = zeus_interp_tramp_status(slot);
        zeus_interp_tramp_release(slot);
        return cst;
    }

    /* 6. Math & integer stdlib (overflow-safe unsigned negation -> zero C11 UB on INT_MIN/LLONG_MIN!) */
    if (strcmp(fn, "abs") == 0 && n >= 1u) {
        int32_t v = (int32_t)args[0].i64[0];
        uint32_t uv = (v < 0) ? (UINT32_C(0) - (uint32_t)v) : (uint32_t)v;
        out_ret->i64[0] = (int64_t)(int32_t)uv;
        return ZEUS_OK;
    }
    if (strcmp(fn, "labs") == 0 && n >= 1u) {
        if (im->target != NULL && im->target->long_size == 4u) {
            int32_t v = (int32_t)args[0].i64[0];
            uint32_t uv = (v < 0) ? (UINT32_C(0) - (uint32_t)v) : (uint32_t)v;
            out_ret->i64[0] = (int64_t)(int32_t)uv;
        } else {
            int64_t v = args[0].i64[0];
            uint64_t uv = (v < 0) ? (UINT64_C(0) - (uint64_t)v) : (uint64_t)v;
            out_ret->i64[0] = (int64_t)uv;
        }
        return ZEUS_OK;
    }
    if ((strcmp(fn, "llabs") == 0 || strcmp(fn, "imaxabs") == 0) && n >= 1u) {
        int64_t v = args[0].i64[0];
        uint64_t uv = (v < 0) ? (UINT64_C(0) - (uint64_t)v) : (uint64_t)v;
        out_ret->i64[0] = (int64_t)uv;
        return ZEUS_OK;
    }
    if (strcmp(fn, "sin") == 0 && n >= 1u)   { out_ret->f64[0] = sin(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "cos") == 0 && n >= 1u)   { out_ret->f64[0] = cos(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "tan") == 0 && n >= 1u)   { out_ret->f64[0] = tan(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "asin") == 0 && n >= 1u)  { out_ret->f64[0] = asin(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "acos") == 0 && n >= 1u)  { out_ret->f64[0] = acos(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "atan") == 0 && n >= 1u)  { out_ret->f64[0] = atan(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "atan2") == 0 && n >= 2u) { out_ret->f64[0] = atan2(args[0].f64[0], args[1].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "sinh") == 0 && n >= 1u)  { out_ret->f64[0] = sinh(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "cosh") == 0 && n >= 1u)  { out_ret->f64[0] = cosh(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "tanh") == 0 && n >= 1u)  { out_ret->f64[0] = tanh(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "sqrt") == 0 && n >= 1u)  { out_ret->f64[0] = sqrt(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "fabs") == 0 && n >= 1u)  { out_ret->f64[0] = fabs(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "floor") == 0 && n >= 1u) { out_ret->f64[0] = floor(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "ceil") == 0 && n >= 1u)  { out_ret->f64[0] = ceil(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "round") == 0 && n >= 1u) { out_ret->f64[0] = round(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "trunc") == 0 && n >= 1u) { out_ret->f64[0] = trunc(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "fmod") == 0 && n >= 2u)  { out_ret->f64[0] = fmod(args[0].f64[0], args[1].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "pow") == 0 && n >= 2u)   { out_ret->f64[0] = pow(args[0].f64[0], args[1].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "exp") == 0 && n >= 1u)   { out_ret->f64[0] = exp(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "log") == 0 && n >= 1u)   { out_ret->f64[0] = log(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "log10") == 0 && n >= 1u) { out_ret->f64[0] = log10(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "log2") == 0 && n >= 1u)  { out_ret->f64[0] = log2(args[0].f64[0]); return ZEUS_OK; }
    if (strcmp(fn, "ldexp") == 0 && n >= 2u) { out_ret->f64[0] = ldexp(args[0].f64[0], (int)(int32_t)args[1].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "frexp") == 0 && n >= 2u) {
        if (args[1].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_ptr_valid(im, args[1].ptr, sizeof(int), true)) {
            return ZEUS_ERR_TRAP;
        }
        int exp_v = 0;
        out_ret->f64[0] = frexp(args[0].f64[0], &exp_v);
        memcpy(args[1].ptr, &exp_v, sizeof(exp_v));
        return ZEUS_OK;
    }
    if (strcmp(fn, "sqrtf") == 0 && n >= 1u) { out_ret->f32[0] = sqrtf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "fabsf") == 0 && n >= 1u) { out_ret->f32[0] = fabsf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "sinf") == 0 && n >= 1u)  { out_ret->f32[0] = sinf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "cosf") == 0 && n >= 1u)  { out_ret->f32[0] = cosf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "tanf") == 0 && n >= 1u)  { out_ret->f32[0] = tanf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "floorf") == 0 && n >= 1u){ out_ret->f32[0] = floorf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "ceilf") == 0 && n >= 1u) { out_ret->f32[0] = ceilf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "roundf") == 0 && n >= 1u){ out_ret->f32[0] = roundf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "truncf") == 0 && n >= 1u){ out_ret->f32[0] = truncf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "powf") == 0 && n >= 2u)  { out_ret->f32[0] = powf(args[0].f32[0], args[1].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "expf") == 0 && n >= 1u)  { out_ret->f32[0] = expf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "logf") == 0 && n >= 1u)  { out_ret->f32[0] = logf(args[0].f32[0]); return ZEUS_OK; }
    if (strcmp(fn, "atan2f") == 0 && n >= 2u){ out_ret->f32[0] = atan2f(args[0].f32[0], args[1].f32[0]); return ZEUS_OK; }
    if ((strcmp(fn, "__isnan") == 0 || strcmp(fn, "__isnand") == 0 ||
         strcmp(fn, "__isnanl") == 0) && n >= 1u) {
        out_ret->i64[0] = isnan(args[0].f64[0]) ? 1 : 0; return ZEUS_OK;
    }
    if (strcmp(fn, "__isnanf") == 0 && n >= 1u) {
        out_ret->i64[0] = isnan(args[0].f32[0]) ? 1 : 0; return ZEUS_OK;
    }
    if ((strcmp(fn, "__isinf") == 0 || strcmp(fn, "__isinfd") == 0 ||
         strcmp(fn, "__isinfl") == 0) && n >= 1u) {
        out_ret->i64[0] = isinf(args[0].f64[0]) ? 1 : 0; return ZEUS_OK;
    }
    if (strcmp(fn, "__isinff") == 0 && n >= 1u) {
        out_ret->i64[0] = isinf(args[0].f32[0]) ? 1 : 0; return ZEUS_OK;
    }
    if ((strcmp(fn, "__isfinite") == 0 || strcmp(fn, "__isfinited") == 0 ||
         strcmp(fn, "__isfinitel") == 0 || strcmp(fn, "__finite") == 0 ||
         strcmp(fn, "__finitel") == 0) && n >= 1u) {
        out_ret->i64[0] = isfinite(args[0].f64[0]) ? 1 : 0; return ZEUS_OK;
    }
    if ((strcmp(fn, "__isfinitef") == 0 || strcmp(fn, "__finitef") == 0) && n >= 1u) {
        out_ret->i64[0] = isfinite(args[0].f32[0]) ? 1 : 0; return ZEUS_OK;
    }
    if ((strcmp(fn, "__fpclassify") == 0 || strcmp(fn, "__fpclassifyd") == 0 ||
         strcmp(fn, "__fpclassifyl") == 0) && n >= 1u) {
        uint64_t bits = 0u;
        memcpy(&bits, &args[0].f64[0], sizeof(bits));
        uint64_t exp = (bits >> 52) & 0x7ffu;
        uint64_t frac = bits & UINT64_C(0xfffffffffffff);
        if (exp == 0x7ffu) { out_ret->i64[0] = (frac != 0u) ? FP_NAN : FP_INFINITE; }
        else if (exp == 0u) { out_ret->i64[0] = (frac != 0u) ? FP_SUBNORMAL : FP_ZERO; }
        else { out_ret->i64[0] = FP_NORMAL; }
        return ZEUS_OK;
    }
    if (strcmp(fn, "__fpclassifyf") == 0 && n >= 1u) {
        uint32_t bits = 0u;
        memcpy(&bits, &args[0].f32[0], sizeof(bits));
        uint32_t exp = (bits >> 23) & 0xffu;
        uint32_t frac = bits & 0x7fffffu;
        if (exp == 0xffu) { out_ret->i64[0] = (frac != 0u) ? FP_NAN : FP_INFINITE; }
        else if (exp == 0u) { out_ret->i64[0] = (frac != 0u) ? FP_SUBNORMAL : FP_ZERO; }
        else { out_ret->i64[0] = FP_NORMAL; }
        return ZEUS_OK;
    }
    if ((strcmp(fn, "__signbit") == 0 || strcmp(fn, "__signbitd") == 0 ||
         strcmp(fn, "__signbitl") == 0) && n >= 1u) {
        out_ret->i64[0] = signbit(args[0].f64[0]) ? 1 : 0; return ZEUS_OK;
    }
    if (strcmp(fn, "__signbitf") == 0 && n >= 1u) {
        out_ret->i64[0] = signbit(args[0].f32[0]) ? 1 : 0; return ZEUS_OK;
    }

    /* 7. ctype & misc (pure ASCII C-locale helpers -> zero host <ctype.h> UB) */
    if (strcmp(fn, "tolower") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_tolower((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "toupper") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_toupper((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isalpha") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_isalpha((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isdigit") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_isdigit((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isalnum") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_isalnum((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isspace") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_isspace((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isxdigit") == 0 && n >= 1u) { out_ret->i64[0] = interp_c_isxdigit((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isprint") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_isprint((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "isupper") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_isupper((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if (strcmp(fn, "islower") == 0 && n >= 1u)  { out_ret->i64[0] = interp_c_islower((int)(int32_t)args[0].i64[0]); return ZEUS_OK; }
    if ((strcmp(fn, "htons") == 0 || strcmp(fn, "ntohs") == 0) && n >= 1u) {
        uint16_t v = (uint16_t)args[0].u64[0];
        out_ret->u64[0] = (uint64_t)((uint16_t)((v >> 8) | (v << 8)));
        return ZEUS_OK;
    }
    if ((strcmp(fn, "htonl") == 0 || strcmp(fn, "ntohl") == 0) && n >= 1u) {
        uint32_t v = (uint32_t)args[0].u64[0];
        out_ret->u64[0] = (uint64_t)(((v & 0x000000ffu) << 24) |
                                     ((v & 0x0000ff00u) << 8)  |
                                     ((v & 0x00ff0000u) >> 8)  |
                                     ((v & 0xff000000u) >> 24));
        return ZEUS_OK;
    }
    if (strcmp(fn, "rand") == 0)                { out_ret->i64[0] = rand(); return ZEUS_OK; }
    if (strcmp(fn, "srand") == 0 && n >= 1u)    { srand((unsigned)args[0].u64[0]); return ZEUS_OK; }
    if (strcmp(fn, "getenv") == 0 && n >= 1u) {
        if (args[0].ptr == NULL) { return ZEUS_ERR_TRAP; }
        if (ptr_checked && !zeus_interp_module_read_cstr(im, args[0].ptr, 0u, NULL, NULL)) {
            return ZEUS_ERR_TRAP;
        }
        out_ret->ptr = getenv((const char *)args[0].ptr);
        return ZEUS_OK;
    }
    if (strcmp(fn, "clock") == 0)               { out_ret->i64[0] = (int64_t)clock(); return ZEUS_OK; }
    if ((strcmp(fn, "time") == 0 || strcmp(fn, "_time64") == 0) && n >= 1u) {
        if (args[0].ptr != NULL && ptr_checked &&
            !zeus_interp_module_ptr_valid(im, args[0].ptr, sizeof(time_t), true)) {
            return ZEUS_ERR_TRAP;
        }
        time_t tv = time(NULL);
        if (args[0].ptr != NULL) { memcpy(args[0].ptr, &tv, sizeof(tv)); }
        out_ret->i64[0] = (int64_t)tv;
        return ZEUS_OK;
    }
    if (strcmp(fn, "atexit") == 0 && n >= 1u) {
        int32_t dfi = zeus_interp_func_from_tag(im, args[0].ptr);
        if (dfi >= 0) {
            if (im->atexit_count >= im->atexit_cap) {
                uint32_t nc = im->atexit_cap != 0u ? im->atexit_cap * 2u : 8u;
                uint32_t *na = (uint32_t *)zeus_realloc_array(im->atexit_fns, (size_t)nc, sizeof(uint32_t));
                if (na == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
                im->atexit_fns = na;
                im->atexit_cap = nc;
            }
            im->atexit_fns[im->atexit_count++] = (uint32_t)dfi;
        }
        out_ret->i64[0] = 0;
        return ZEUS_OK;
    }
    if (strcmp(fn, "abort") == 0) {
        if (im->diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc, "interpreter trap: abort() called");
        }
        return ZEUS_ERR_TRAP;
    }
    if (strcmp(fn, "exit") == 0) {
        if (im->diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc, "interpreter trap: exit() called");
        }
        return ZEUS_ERR_TRAP;
    }

#if (defined(__aarch64__) || defined(__riscv)) && defined(__linux__)
    /* 8. ARM64 / RISC-V Linux IEEE-754 binary128 (long double) soft-float helpers */
    if (sizeof(long double) == 16u && strncmp(fn, "__", 2u) == 0) {
        long double la = 0.0L, lb = 0.0L, lr = 0.0L;
        if (n >= 2u && args[0].ptr != NULL && args[1].ptr != NULL && ret_agg_ptr != NULL &&
            (strcmp(fn, "__addtf3") == 0 || strcmp(fn, "__subtf3") == 0 ||
             strcmp(fn, "__multf3") == 0 || strcmp(fn, "__divtf3") == 0)) {
            if (ptr_checked &&
                (!zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, ret_agg_ptr, 16u, true))) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            memcpy(&lb, args[1].ptr, 16u);
            if (strcmp(fn, "__addtf3") == 0)      { lr = la + lb; }
            else if (strcmp(fn, "__subtf3") == 0) { lr = la - lb; }
            else if (strcmp(fn, "__multf3") == 0) { lr = la * lb; }
            else                                  { lr = la / lb; }
            memcpy(ret_agg_ptr, &lr, 16u);
            out_ret->ptr = ret_agg_ptr;
            return ZEUS_OK;
        }
        if (n >= 2u && args[0].ptr != NULL && args[1].ptr != NULL &&
            (strcmp(fn, "__eqtf2") == 0 || strcmp(fn, "__netf2") == 0 ||
             strcmp(fn, "__lttf2") == 0 || strcmp(fn, "__letf2") == 0 ||
             strcmp(fn, "__gttf2") == 0 || strcmp(fn, "__getf2") == 0)) {
            if (ptr_checked &&
                (!zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, 16u, false))) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            memcpy(&lb, args[1].ptr, 16u);
            if (strcmp(fn, "__eqtf2") == 0 || strcmp(fn, "__netf2") == 0) {
                out_ret->i64[0] = (la == lb) ? 0 : 1; return ZEUS_OK;
            }
            if (strcmp(fn, "__lttf2") == 0) { out_ret->i64[0] = (la < lb) ? -1 : 1; return ZEUS_OK; }
            if (strcmp(fn, "__letf2") == 0) { out_ret->i64[0] = (la <= lb) ? 0 : 1; return ZEUS_OK; }
            if (strcmp(fn, "__gttf2") == 0) { out_ret->i64[0] = (la > lb) ? 1 : -1; return ZEUS_OK; }
            if (strcmp(fn, "__getf2") == 0) { out_ret->i64[0] = (la >= lb) ? 0 : -1; return ZEUS_OK; }
        }
        if (n >= 1u && ret_agg_ptr != NULL &&
            (strcmp(fn, "__extenddftf2") == 0 || strcmp(fn, "__extendsftf2") == 0 ||
             strcmp(fn, "__floatsitf") == 0 || strcmp(fn, "__floatunsitf") == 0 ||
             strcmp(fn, "__floatditf") == 0 || strcmp(fn, "__floatunditf") == 0)) {
            if (ptr_checked && !zeus_interp_module_ptr_valid(im, ret_agg_ptr, 16u, true)) {
                return ZEUS_ERR_TRAP;
            }
            if (strcmp(fn, "__extenddftf2") == 0)      { lr = (long double)args[0].f64[0]; }
            else if (strcmp(fn, "__extendsftf2") == 0) { lr = (long double)args[0].f32[0]; }
            else if (strcmp(fn, "__floatsitf") == 0)   { lr = (long double)(int32_t)args[0].i64[0]; }
            else if (strcmp(fn, "__floatunsitf") == 0) { lr = (long double)(uint32_t)args[0].u64[0]; }
            else if (strcmp(fn, "__floatditf") == 0)   { lr = (long double)args[0].i64[0]; }
            else                                       { lr = (long double)args[0].u64[0]; }
            memcpy(ret_agg_ptr, &lr, 16u);
            out_ret->ptr = ret_agg_ptr;
            return ZEUS_OK;
        }
        if (n >= 1u && args[0].ptr != NULL &&
            (strcmp(fn, "__trunctfdf2") == 0 || strcmp(fn, "__trunctfsf2") == 0 ||
             strcmp(fn, "__fixtfsi") == 0 || strcmp(fn, "__fixunstfsi") == 0 ||
             strcmp(fn, "__fixtfdi") == 0 || strcmp(fn, "__fixunstfdi") == 0)) {
            if (ptr_checked && !zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false)) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            if (strcmp(fn, "__trunctfdf2") == 0) { out_ret->f64[0] = (double)la; return ZEUS_OK; }
            if (strcmp(fn, "__trunctfsf2") == 0) { out_ret->f32[0] = (float)la; return ZEUS_OK; }
            if (strcmp(fn, "__fixtfsi") == 0)    { out_ret->i64[0] = (int64_t)(int32_t)la; return ZEUS_OK; }
            if (strcmp(fn, "__fixunstfsi") == 0) { out_ret->u64[0] = (uint64_t)(uint32_t)la; return ZEUS_OK; }
            if (strcmp(fn, "__fixtfdi") == 0)    { out_ret->i64[0] = (int64_t)la; return ZEUS_OK; }
            if (strcmp(fn, "__fixunstfdi") == 0) { out_ret->u64[0] = (uint64_t)la; return ZEUS_OK; }
        }
    }
#elif defined(__x86_64__) && !defined(_WIN32)
    /* 8. x86_64 SysV 80-bit x87 extended-precision (long double) helpers */
    if (sizeof(long double) == 16u && strncmp(fn, "__zeus_f80_", 11u) == 0) {
        long double la = 0.0L, lb = 0.0L, lr = 0.0L;
        if (n >= 2u && args[0].ptr != NULL && args[1].ptr != NULL && ret_agg_ptr != NULL &&
            (strcmp(fn, "__zeus_f80_add") == 0 || strcmp(fn, "__zeus_f80_sub") == 0 ||
             strcmp(fn, "__zeus_f80_mul") == 0 || strcmp(fn, "__zeus_f80_div") == 0)) {
            if (ptr_checked &&
                (!zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, ret_agg_ptr, 16u, true))) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            memcpy(&lb, args[1].ptr, 16u);
            if (strcmp(fn, "__zeus_f80_add") == 0)      { lr = la + lb; }
            else if (strcmp(fn, "__zeus_f80_sub") == 0) { lr = la - lb; }
            else if (strcmp(fn, "__zeus_f80_mul") == 0) { lr = la * lb; }
            else                                        { lr = la / lb; }
            memcpy(ret_agg_ptr, &lr, 16u);
            out_ret->ptr = ret_agg_ptr;
            return ZEUS_OK;
        }
        if (n >= 1u && args[0].ptr != NULL && ret_agg_ptr != NULL &&
            strcmp(fn, "__zeus_f80_neg") == 0) {
            if (ptr_checked &&
                (!zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, ret_agg_ptr, 16u, true))) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            lr = -la;
            memcpy(ret_agg_ptr, &lr, 16u);
            out_ret->ptr = ret_agg_ptr;
            return ZEUS_OK;
        }
        if (n >= 2u && args[0].ptr != NULL && args[1].ptr != NULL &&
            strcmp(fn, "__zeus_f80_cmp") == 0) {
            if (ptr_checked &&
                (!zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false) ||
                 !zeus_interp_module_ptr_valid(im, args[1].ptr, 16u, false))) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            memcpy(&lb, args[1].ptr, 16u);
            if (la < lb)       { out_ret->i64[0] = -1; }
            else if (la == lb) { out_ret->i64[0] = 0; }
            else if (la > lb)  { out_ret->i64[0] = 1; }
            else               { out_ret->i64[0] = 2; }
            return ZEUS_OK;
        }
        if (n >= 1u && ret_agg_ptr != NULL &&
            (strcmp(fn, "__zeus_f80_from_f64") == 0 ||
             strcmp(fn, "__zeus_f80_from_i64") == 0 ||
             strcmp(fn, "__zeus_f80_from_u64") == 0)) {
            if (ptr_checked && !zeus_interp_module_ptr_valid(im, ret_agg_ptr, 16u, true)) {
                return ZEUS_ERR_TRAP;
            }
            if (strcmp(fn, "__zeus_f80_from_f64") == 0)      { lr = (long double)args[0].f64[0]; }
            else if (strcmp(fn, "__zeus_f80_from_i64") == 0) { lr = (long double)args[0].i64[0]; }
            else                                             { lr = (long double)args[0].u64[0]; }
            memcpy(ret_agg_ptr, &lr, 16u);
            out_ret->ptr = ret_agg_ptr;
            return ZEUS_OK;
        }
        if (n >= 1u && args[0].ptr != NULL &&
            (strcmp(fn, "__zeus_f80_to_f64") == 0 ||
             strcmp(fn, "__zeus_f80_to_i64") == 0 ||
             strcmp(fn, "__zeus_f80_to_u64") == 0)) {
            if (ptr_checked && !zeus_interp_module_ptr_valid(im, args[0].ptr, 16u, false)) {
                return ZEUS_ERR_TRAP;
            }
            memcpy(&la, args[0].ptr, 16u);
            if (strcmp(fn, "__zeus_f80_to_f64") == 0)      { out_ret->f64[0] = (double)la; return ZEUS_OK; }
            else if (strcmp(fn, "__zeus_f80_to_i64") == 0) { out_ret->i64[0] = (int64_t)la; return ZEUS_OK; }
            else                                           { out_ret->u64[0] = (uint64_t)la; return ZEUS_OK; }
        }
    }
#endif

    if (im->diags != NULL) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                       "interpreter: unresolved host function '%s'", sym_name);
    }
    return ZEUS_ERR_JIT;
}

static bool range_contains_bytes(uintptr_t base, size_t cap, uintptr_t p, size_t len) {
    if (base == 0u || cap == 0u || p < base) { return false; }
    size_t off = (size_t)(p - base);
    return off <= cap && len <= (cap - off);
}

static bool find_readable_region_avail(const ZeusInterpModule *im, uintptr_t p, size_t *out_avail) {
    if (im == NULL || p == 0u) { return false; }
    /* 1. Active guest stack */
    if (im->stack_mem != NULL && im->stack_top > 0u &&
        range_contains_bytes((uintptr_t)im->stack_mem, im->stack_top, p, 1u)) {
        *out_avail = im->stack_top - (size_t)(p - (uintptr_t)im->stack_mem);
        return true;
    }
    /* 2. Guest .rodata (+ hot-reload retained rodata strings) */
    if (im->rodata_mem != NULL && im->rodata_size > 0u &&
        range_contains_bytes((uintptr_t)im->rodata_mem, im->rodata_size, p, 1u)) {
        *out_avail = im->rodata_size - (size_t)(p - (uintptr_t)im->rodata_mem);
        return true;
    }
    for (size_t i = 0u; i < im->retained_rodata_count; i++) {
        uintptr_t base = (uintptr_t)im->retained_rodata[i].ptr;
        size_t sz = im->retained_rodata[i].size;
        if (sz > 0u && range_contains_bytes(base, sz, p, 1u)) {
            *out_avail = sz - (size_t)(p - base);
            return true;
        }
    }
    /* 3. Guest .data / .bss */
    if (im->data_mem != NULL && im->data_size > 0u &&
        range_contains_bytes((uintptr_t)im->data_mem, im->data_size, p, 1u)) {
        *out_avail = im->data_size - (size_t)(p - (uintptr_t)im->data_mem);
        return true;
    }
    /* 4. Guest .tls */
    if (im->tls_mem != NULL && im->tls_size > 0u &&
        range_contains_bytes((uintptr_t)im->tls_mem, im->tls_size, p, 1u)) {
        *out_avail = im->tls_size - (size_t)(p - (uintptr_t)im->tls_mem);
        return true;
    }
    /* 5. Active variadic buffer (read-only for aggregate va_arg) */
    if (im->va_mem != NULL && im->va_top > 0u &&
        range_contains_bytes((uintptr_t)im->va_mem, im->va_top, p, 1u)) {
        *out_avail = im->va_top - (size_t)(p - (uintptr_t)im->va_mem);
        return true;
    }
    /* 6. Tracked live guest heap allocations */
    for (size_t i = 0u; i < im->guest_alloc_count; i++) {
        uintptr_t base = (uintptr_t)im->guest_allocs[i].ptr;
        size_t sz = im->guest_allocs[i].size;
        if (sz > 0u && range_contains_bytes(base, sz, p, 1u)) {
            *out_avail = sz - (size_t)(p - base);
            return true;
        }
    }
    /* 7. Host-registered memory regions (select largest available span if overlapping) */
    size_t best_hr = 0u;
    for (size_t i = 0u; i < im->host_region_count; i++) {
        const ZeusInterpHostRegion *hr = &im->host_regions[i];
        if (hr->len > 0u && range_contains_bytes(hr->base, hr->len, p, 1u)) {
            size_t av = hr->len - (size_t)(p - hr->base);
            if (av > best_hr) { best_hr = av; }
        }
    }
    if (best_hr > 0u) {
        *out_avail = best_hr;
        return true;
    }
    return false;
}

static bool find_writable_region_avail(const ZeusInterpModule *im, uintptr_t p, size_t *out_avail) {
    if (im == NULL || p == 0u) { return false; }
    /* 1. Active guest stack (RW) */
    if (im->stack_mem != NULL && im->stack_top > 0u &&
        range_contains_bytes((uintptr_t)im->stack_mem, im->stack_top, p, 1u)) {
        *out_avail = im->stack_top - (size_t)(p - (uintptr_t)im->stack_mem);
        return true;
    }
    /* 2. Guest .data / .bss (RW) */
    if (im->data_mem != NULL && im->data_size > 0u &&
        range_contains_bytes((uintptr_t)im->data_mem, im->data_size, p, 1u)) {
        *out_avail = im->data_size - (size_t)(p - (uintptr_t)im->data_mem);
        return true;
    }
    /* 3. Guest .tls (RW) */
    if (im->tls_mem != NULL && im->tls_size > 0u &&
        range_contains_bytes((uintptr_t)im->tls_mem, im->tls_size, p, 1u)) {
        *out_avail = im->tls_size - (size_t)(p - (uintptr_t)im->tls_mem);
        return true;
    }
    /* 4. Tracked live guest heap allocations (RW) */
    for (size_t i = 0u; i < im->guest_alloc_count; i++) {
        uintptr_t base = (uintptr_t)im->guest_allocs[i].ptr;
        size_t sz = im->guest_allocs[i].size;
        if (sz > 0u && range_contains_bytes(base, sz, p, 1u)) {
            *out_avail = sz - (size_t)(p - base);
            return true;
        }
    }
    /* 5. Writable host-registered memory regions (select largest available span) */
    size_t best_hr = 0u;
    for (size_t i = 0u; i < im->host_region_count; i++) {
        const ZeusInterpHostRegion *hr = &im->host_regions[i];
        if (hr->writable && hr->len > 0u && range_contains_bytes(hr->base, hr->len, p, 1u)) {
            size_t av = hr->len - (size_t)(p - hr->base);
            if (av > best_hr) { best_hr = av; }
        }
    }
    if (best_hr > 0u) {
        *out_avail = best_hr;
        return true;
    }
    return false;
}

bool zeus_interp_module_ptr_valid(const ZeusInterpModule *im, const void *ptr, size_t len, bool write) {
    if (im == NULL || ptr == NULL) { return false; }
    uintptr_t p = (uintptr_t)ptr;
    /* 1. Active guest stack (RW) */
    if (im->stack_mem != NULL && im->stack_top > 0u &&
        range_contains_bytes((uintptr_t)im->stack_mem, im->stack_top, p, len)) {
        return true;
    }
    /* 2. Guest .data / .bss (RW) */
    if (im->data_mem != NULL && im->data_size > 0u &&
        range_contains_bytes((uintptr_t)im->data_mem, im->data_size, p, len)) {
        return true;
    }
    /* 3. Guest .tls (RW) */
    if (im->tls_mem != NULL && im->tls_size > 0u &&
        range_contains_bytes((uintptr_t)im->tls_mem, im->tls_size, p, len)) {
        return true;
    }
    /* 4. Guest .rodata (+ hot-reload retained rodata & va_mem, R only) */
    if (!write && im->rodata_mem != NULL && im->rodata_size > 0u &&
        range_contains_bytes((uintptr_t)im->rodata_mem, im->rodata_size, p, len)) {
        return true;
    }
    if (!write && im->va_mem != NULL && im->va_top > 0u &&
        range_contains_bytes((uintptr_t)im->va_mem, im->va_top, p, len)) {
        return true;
    }
    if (!write) {
        for (size_t i = 0u; i < im->retained_rodata_count; i++) {
            if (range_contains_bytes((uintptr_t)im->retained_rodata[i].ptr,
                                     im->retained_rodata[i].size, p, len)) {
                return true;
            }
        }
    }
    /* 5. Tracked live guest heap allocations (RW) */
    for (size_t i = 0u; i < im->guest_alloc_count; i++) {
        if (range_contains_bytes((uintptr_t)im->guest_allocs[i].ptr,
                                 im->guest_allocs[i].size, p, len)) {
            return true;
        }
    }
    /* 6. Host-registered regions (R or RW) */
    for (size_t i = 0u; i < im->host_region_count; i++) {
        const ZeusInterpHostRegion *hr = &im->host_regions[i];
        if ((!write || hr->writable) && range_contains_bytes(hr->base, hr->len, p, len)) {
            return true;
        }
    }
#if !defined(_WIN32)
    /* 7. Standard stream FILE* globals when I/O is permitted */
    if (!write && (im->sandbox_flags & ZEUS_SANDBOX_NO_IO) == 0u) {
        if (range_contains_bytes((uintptr_t)&stdin, sizeof(stdin), p, len) ||
            range_contains_bytes((uintptr_t)&stdout, sizeof(stdout), p, len) ||
            range_contains_bytes((uintptr_t)&stderr, sizeof(stderr), p, len)) {
            return true;
        }
    }
#endif
    return false;
}

bool zeus_interp_module_read_cstr(const ZeusInterpModule *im, const void *ptr, size_t max_len,
                                 const char **out_str, size_t *out_len) {
    if (out_str != NULL) { *out_str = NULL; }
    if (out_len != NULL) { *out_len = 0u; }
    if (im == NULL || ptr == NULL) { return false; }

    size_t avail = 0u;
    if (!find_readable_region_avail(im, (uintptr_t)ptr, &avail)) {
        return false;
    }
    const char *s = (const char *)ptr;
    for (size_t i = 0u; i < avail; i++) {
        if (s[i] == '\0') {
            if (out_str != NULL) { *out_str = s; }
            if (out_len != NULL) { *out_len = i; }
            return true;
        }
        if (max_len > 0u && i >= max_len) {
            return false;
        }
    }
    return false;
}

bool zeus_interp_module_write_bytes(const ZeusInterpModule *im, void *dst, const void *src, size_t len) {
    if (im == NULL || dst == NULL) { return false; }
    if (len == 0u) {
        return zeus_interp_module_ptr_valid(im, dst, 0u, true);
    }
    if (src == NULL || !zeus_interp_module_ptr_valid(im, dst, len, true)) {
        return false;
    }
    (void)memmove(dst, src, len);
    return true;
}

bool zeus_interp_module_write_cstr(const ZeusInterpModule *im, void *dst, size_t dst_cap,
                                  const char *src, size_t *out_written) {
    if (out_written != NULL) { *out_written = 0u; }
    if (im == NULL || dst == NULL || dst_cap == 0u || src == NULL) {
        return false;
    }
    if (!zeus_interp_module_ptr_valid(im, dst, dst_cap, true)) {
        return false;
    }
    size_t slen = strlen(src);
    bool fit = (slen < dst_cap);
    size_t n = fit ? slen : (dst_cap - 1u);
    if (n > 0u) {
        (void)memmove(dst, src, n);
    }
    ((char *)dst)[n] = '\0';
    if (out_written != NULL) { *out_written = n; }
    return fit;
}
