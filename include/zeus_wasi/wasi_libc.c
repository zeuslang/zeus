/*
 * ZEUS Bundled WASI (wasi_snapshot_preview1) Minimal C11 Runtime Shim
 * Zero dependencies; compiles cleanly with `zeus --target=wasm32`.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdbool.h>
#include <limits.h>
#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "ctype.h"
#include "math.h"
#include "errno.h"
#include "time.h"
#include "signal.h"
#include "setjmp.h"
#include "locale.h"

/* =========================================================================
 * WASI Preview 1 & Preview 2 Host Imports & Startup
 * ========================================================================= */

#ifdef __ZEUS_WASI_P2__

extern int32_t __wasi_p2_get_stdout(void)
    __attribute__((import_module("wasi:cli/stdout@0.2.0"), import_name("get-stdout")));
extern int32_t __wasi_p2_get_stderr(void)
    __attribute__((import_module("wasi:cli/stderr@0.2.0"), import_name("get-stderr")));
extern void __wasi_p2_stream_write(int32_t handle, const char *ptr, size_t len, void *retptr)
    __attribute__((import_module("wasi:io/streams@0.2.0"),
                   import_name("[method]output-stream.blocking-write-and-flush")));
extern void __wasi_p2_exit(int32_t is_err)
    __attribute__((import_module("wasi:cli/exit@0.2.0"), import_name("exit")));
extern void __wasi_p2_get_arguments(void *retptr)
    __attribute__((import_module("wasi:cli/environment@0.2.0"), import_name("get-arguments")));
extern uint64_t __wasi_p2_monotonic_now(void)
    __attribute__((import_module("wasi:clocks/monotonic-clock@0.2.0"), import_name("now")));

static void proc_exit(int32_t rval) {
    __wasi_p2_exit(rval != 0 ? 1 : 0);
}

static int32_t g_wasi_p2_stdout = -1;
static int32_t g_wasi_p2_stderr = -1;

static void wasi_write_all(int fd, const char *p, size_t n) {
    if (n == 0u) { return; }
    int32_t handle;
    if (fd == 2) {
        if (g_wasi_p2_stderr < 0) { g_wasi_p2_stderr = __wasi_p2_get_stderr(); }
        handle = g_wasi_p2_stderr;
    } else {
        if (g_wasi_p2_stdout < 0) { g_wasi_p2_stdout = __wasi_p2_get_stdout(); }
        handle = g_wasi_p2_stdout;
    }
    while (n > 0u) {
        /* WASI 0.2.0 output-stream.blocking-write-and-flush caps each write at 4096 bytes */
        size_t chunk = (n > 4096u) ? 4096u : n;
        uint64_t res_buf[2];
        res_buf[0] = 0u;
        res_buf[1] = 0u;
        __wasi_p2_stream_write(handle, p, chunk, (void *)res_buf);
        if (((const uint8_t *)res_buf)[0] != 0u) { break; }
        p += chunk;
        n -= chunk;
    }
}

static void *wasi_malloc_aligned(size_t size, size_t align);

__attribute__((export_name("cabi_realloc")))
void *cabi_realloc(void *old_ptr, size_t old_size, size_t align, size_t new_size) {
    if (align == 0u) { align = 1u; }
    /* Canonical ABI requires power-of-two alignment */
    if ((align & (align - 1u)) != 0u) { return (void *)0; }
    if (new_size == 0u) {
        if (old_ptr != (void *)0 && align <= 16u) { free(old_ptr); }
        return (void *)(uintptr_t)align;
    }
    if (align <= 16u) {
        if (old_ptr == (void *)0 || (uintptr_t)old_ptr <= 16u) {
            return malloc(new_size);
        }
        return realloc(old_ptr, new_size);
    }
    void *np = wasi_malloc_aligned(new_size, align);
    if (np == (void *)0) { return (void *)0; }
    if (old_ptr != (void *)0 && old_size > 0u && (uintptr_t)old_ptr > align) {
        size_t cp = (old_size < new_size) ? old_size : new_size;
        memcpy(np, old_ptr, cp);
    }
    return np;
}

#ifndef ZEUS_WASI_NO_START
#ifdef ZEUS_WASI_MAIN_ARGC
extern int main(int argc, char **argv);
static int __wasi_p2_invoke_main(void) {
    struct {
        struct { const char *ptr; size_t len; } *items;
        size_t count;
    } args_res;
    args_res.items = 0;
    args_res.count = 0u;
    __wasi_p2_get_arguments(&args_res);
    if (args_res.count == 0u || args_res.items == 0) {
        static char arg0[] = "app.wasm";
        static char *argv[2] = { arg0, (char *)0 };
        return main(1, argv);
    }
    if (args_res.count > ((size_t)-1) / sizeof(char *) - 1u ||
        args_res.count > (size_t)INT_MAX) {
        return 1;
    }
    char **argv = (char **)malloc((args_res.count + 1u) * sizeof(char *));
    if (argv == (char **)0) { return 1; }
    for (size_t i = 0u; i < args_res.count; i++) {
        size_t slen = args_res.items[i].len;
        if (slen == (size_t)-1) { return 1; }
        char *s = (char *)malloc(slen + 1u);
        if (s == (char *)0) { return 1; }
        if (slen > 0u) { memcpy(s, args_res.items[i].ptr, slen); }
        s[slen] = '\0';
        argv[i] = s;
    }
    argv[args_res.count] = (char *)0;
    return main((int)args_res.count, argv);
}
#else
extern int main(void);
static int __wasi_p2_invoke_main(void) {
    return main();
}
#endif

__attribute__((export_name("wasi:cli/run@0.2.0#run")))
int32_t __wasi_p2_cli_run(void) {
    return __wasi_p2_invoke_main() == 0 ? 0 : 1;
}

void _start(void) {
    int rc = __wasi_p2_invoke_main();
    if (rc != 0) { proc_exit(rc); }
}
#endif

#else /* WASI Preview 1 (wasi_snapshot_preview1, default) */

typedef struct WasiCiovec {
    uint32_t buf;
    uint32_t buf_len;
} WasiCiovec;

/* Always use explicit uint32_t WASI pointer args so signature is (i32,i32,i32,i32)->i32 on both wasm32 and wasm64 */
extern int32_t fd_write(int32_t fd, uint32_t iovs, uint32_t iovs_len, uint32_t nwritten);
extern void proc_exit(int32_t rval);

#ifndef ZEUS_WASI_NO_START
#ifdef ZEUS_WASI_MAIN_ARGC
extern int main(int argc, char **argv);
void _start(void) {
    static char arg0[] = "app.wasm";
    static char *argv[2] = { arg0, (char *)0 };
    int rc = main(1, argv);
    proc_exit(rc);
}
#else
extern int main(void);
void _start(void) {
    int rc = main();
    proc_exit(rc);
}
#endif
#endif

/* Low-address .data bounce buffer so WASI P1 32-bit fd_write works even on wasm64 > 4 GiB */
static WasiCiovec g_wasi_p1_iov = { 1u, 0u };
static uint32_t g_wasi_p1_nw = 1u;
static uint8_t g_wasi_p1_bounce[4096] = { 1u };

static void wasi_write_all(int fd, const char *p, size_t n) {
    while (n > 0u) {
        uintptr_t pa = (uintptr_t)p;
        size_t chunk = n;
        const char *src = p;
        bool use_bounce = (pa > (uintptr_t)0xFFFFFFFFu) || (n > (size_t)0xFFFFFFFFu) ||
                          (pa + n < pa) || ((pa + n) > (uintptr_t)0xFFFFFFFFu);
        if (use_bounce) {
            if (chunk > sizeof(g_wasi_p1_bounce)) { chunk = sizeof(g_wasi_p1_bounce); }
            memcpy(g_wasi_p1_bounce, p, chunk);
            src = (const char *)g_wasi_p1_bounce;
        } else if (chunk > (size_t)0x7FFFFFFFu) {
            chunk = (size_t)0x7FFFFFFFu;
        }
        g_wasi_p1_iov.buf = (uint32_t)(uintptr_t)src;
        g_wasi_p1_iov.buf_len = (uint32_t)chunk;
        g_wasi_p1_nw = 0u;
        int32_t rc = fd_write((int32_t)fd,
                              (uint32_t)(uintptr_t)&g_wasi_p1_iov, 1u,
                              (uint32_t)(uintptr_t)&g_wasi_p1_nw);
        if (rc != 0 || g_wasi_p1_nw == 0u || (size_t)g_wasi_p1_nw > chunk) { break; }
        p += g_wasi_p1_nw;
        n -= g_wasi_p1_nw;
    }
}

#endif /* __ZEUS_WASI_P2__ */

int errno = 0;

static FILE g_stdin_file  = { 0, 0, 0 };
static FILE g_stdout_file = { 1, 0, 0 };
static FILE g_stderr_file = { 2, 0, 0 };

FILE *stdin  = &g_stdin_file;
FILE *stdout = &g_stdout_file;
FILE *stderr = &g_stderr_file;

/* =========================================================================
 * Static .bss Free-List Heap Allocator (16 MiB, zero .wasm binary overhead)
 * ========================================================================= */

#ifndef ZEUS_WASI_HEAP_BYTES
#define ZEUS_WASI_HEAP_BYTES (16u * 1024u * 1024u)
#endif

typedef struct HeapBlk {
    size_t size; /* payload bytes (16-byte aligned) */
    uint32_t is_free;
    uint32_t pad;
    struct HeapBlk *next;
#if defined(__wasm64__) || __SIZEOF_POINTER__ == 8
    size_t pad_align; /* keeps sizeof(HeapBlk) == 32 (multiple of 16) on wasm64 */
#endif
} HeapBlk;

_Static_assert(sizeof(HeapBlk) % 16u == 0u, "HeapBlk must be a multiple of 16 bytes");

static _Alignas(16) uint8_t g_wasi_heap[ZEUS_WASI_HEAP_BYTES];
static HeapBlk *g_heap_head = (HeapBlk *)0;
static HeapBlk *g_heap_tail = (HeapBlk *)0;
static size_t g_heap_bump = 0u;

static size_t heap_align16(size_t n) {
    return (n + 15u) & ~(size_t)15u;
}

#ifdef __ZEUS_WASI_P2__
static void *wasi_malloc_aligned(size_t size, size_t align) {
    if (size == 0u) { size = 16u; }
    if (align < 16u) { align = 16u; }
    if (size > (size_t)ZEUS_WASI_HEAP_BYTES || align > (size_t)ZEUS_WASI_HEAP_BYTES) {
        errno = ENOMEM;
        return (void *)0;
    }
    uintptr_t base = (uintptr_t)(g_wasi_heap + g_heap_bump);
    uintptr_t aligned = (base + (align - 1u)) & ~(uintptr_t)(align - 1u);
    size_t pad = (size_t)(aligned - base);
    if (pad > (size_t)ZEUS_WASI_HEAP_BYTES - g_heap_bump ||
        size > (size_t)ZEUS_WASI_HEAP_BYTES - g_heap_bump - pad) {
        errno = ENOMEM;
        return (void *)0;
    }
    g_heap_bump += pad + size;
    return (void *)aligned;
}
#endif

void *malloc(size_t size) {
    if (size == 0u) { size = 16u; }
    if (size > (size_t)ZEUS_WASI_HEAP_BYTES - sizeof(HeapBlk) - 16u) {
        errno = ENOMEM;
        return (void *)0;
    }
    size = heap_align16(size);

    /* First-fit free list search with forward adjacent coalescing (blocks are in ascending order) */
    for (HeapBlk *b = g_heap_head; b != (HeapBlk *)0; b = b->next) {
        if (b->is_free) {
            while (b->next != (HeapBlk *)0 && b->next->is_free &&
                   (uint8_t *)b + sizeof(HeapBlk) + b->size == (uint8_t *)b->next) {
                HeapBlk *merged = b->next;
                b->size += sizeof(HeapBlk) + merged->size;
                b->next = merged->next;
                if (g_heap_tail == merged) { g_heap_tail = b; }
            }
            if (b->size >= size) {
                if (b->size >= size + sizeof(HeapBlk) + 32u) {
                    HeapBlk *rem = (HeapBlk *)((uint8_t *)b + sizeof(HeapBlk) + size);
                    rem->size = b->size - size - sizeof(HeapBlk);
                    rem->is_free = 1u;
                    rem->pad = 0u;
                    rem->next = b->next;
                    b->size = size;
                    b->next = rem;
                    if (g_heap_tail == b) { g_heap_tail = rem; }
                }
                b->is_free = 0u;
                return (uint8_t *)b + sizeof(HeapBlk);
            }
        }
    }

    size_t need = sizeof(HeapBlk) + size;
    g_heap_bump = heap_align16(g_heap_bump);
    if (need > (size_t)ZEUS_WASI_HEAP_BYTES - g_heap_bump) {
        errno = ENOMEM;
        return (void *)0;
    }
    HeapBlk *nb = (HeapBlk *)(g_wasi_heap + g_heap_bump);
    g_heap_bump += need;
    nb->size = size;
    nb->is_free = 0u;
    nb->pad = 0u;
    nb->next = (HeapBlk *)0;
    if (g_heap_tail != (HeapBlk *)0) {
        g_heap_tail->next = nb;
    } else {
        g_heap_head = nb;
    }
    g_heap_tail = nb;
    return (uint8_t *)nb + sizeof(HeapBlk);
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0u && size > ((size_t)-1) / nmemb) { return (void *)0; }
    size_t tot = nmemb * size;
    void *p = malloc(tot);
    if (p != (void *)0) { memset(p, 0, tot); }
    return p;
}

void free(void *ptr) {
    if (ptr == (void *)0) { return; }
    HeapBlk *b = (HeapBlk *)((uint8_t *)ptr - sizeof(HeapBlk));
    b->is_free = 1u;
}

void *realloc(void *ptr, size_t size) {
    if (ptr == (void *)0) { return malloc(size); }
    if (size == 0u) { free(ptr); return (void *)0; }
    HeapBlk *b = (HeapBlk *)((uint8_t *)ptr - sizeof(HeapBlk));
    if (b->size >= size) { return ptr; }
    void *np = malloc(size);
    if (np == (void *)0) { return (void *)0; }
    memcpy(np, ptr, b->size);
    free(ptr);
    return np;
}

void exit(int status) { proc_exit((int32_t)status); }
void abort(void) { proc_exit(134); }

_Noreturn void __wasi_assert_fail(const char *expr, const char *file, int line) {
    fprintf(stderr, "Assertion failed: %s (%s:%d)\n", expr, file, line);
    abort();
    for (;;) {}
}

void __zeus_ubsan_fail(const char *file, uint32_t line, const char *kind) {
    fprintf(stderr, "%s:%u: runtime error: %s\n",
            file != (const char *)0 ? file : "<unknown>",
            line,
            kind != (const char *)0 ? kind : "undefined behavior");
}

/* =========================================================================
 * Memory & String Functions
 * ========================================================================= */

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8u) {
        uint64_t v;
        uint8_t *vp = (uint8_t *)&v;
        for (int i = 0; i < 8; i++) { vp[i] = s[i]; }
        for (int i = 0; i < 8; i++) { d[i] = vp[i]; }
        d += 8u; s += 8u; n -= 8u;
    }
    while (n > 0u) { *d++ = *s++; n--; }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0u) { return dst; }
    if (d < s) {
        while (n-- > 0u) { *d++ = *s++; }
    } else {
        d += n; s += n;
        while (n-- > 0u) { *--d = *--s; }
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    while (n-- > 0u) { *d++ = b; }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; i++) {
        if (pa[i] != pb[i]) { return (int)pa[i] - (int)pb[i]; }
    }
    return 0;
}

void *memchr(const void *s, int c, size_t n) {
    const uint8_t *p = (const uint8_t *)s;
    uint8_t ch = (uint8_t)c;
    for (size_t i = 0u; i < n; i++) {
        if (p[i] == ch) { return (void *)(uintptr_t)(p + i); }
    }
    return (void *)0;
}

size_t strlen(const char *s) {
    size_t n = 0u;
    while (s[n] != '\0') { n++; }
    return n;
}

size_t strnlen(const char *s, size_t maxlen) {
    size_t n = 0u;
    while (n < maxlen && s[n] != '\0') { n++; }
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    return 0;
}

char *strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++) != '\0') {}
    return dst;
}

char *strncpy(char *dst, const char *src, size_t n) {
    size_t i = 0u;
    for (; i < n && src[i] != '\0'; i++) { dst[i] = src[i]; }
    for (; i < n; i++) { dst[i] = '\0'; }
    return dst;
}

char *strcat(char *dst, const char *src) {
    char *d = dst + strlen(dst);
    while ((*d++ = *src++) != '\0') {}
    return dst;
}

char *strncat(char *dst, const char *src, size_t n) {
    char *d = dst + strlen(dst);
    size_t i = 0u;
    while (i < n && src[i] != '\0') { d[i] = src[i]; i++; }
    d[i] = '\0';
    return dst;
}

char *strchr(const char *s, int c) {
    char ch = (char)c;
    for (;;) {
        if (*s == ch) { return (char *)(uintptr_t)s; }
        if (*s == '\0') { return (char *)0; }
        s++;
    }
}

char *strrchr(const char *s, int c) {
    char ch = (char)c;
    const char *last = (const char *)0;
    for (;;) {
        if (*s == ch) { last = s; }
        if (*s == '\0') { return (char *)(uintptr_t)last; }
        s++;
    }
}

char *strstr(const char *haystack, const char *needle) {
    if (*needle == '\0') { return (char *)(uintptr_t)haystack; }
    size_t nl = strlen(needle);
    for (; *haystack != '\0'; haystack++) {
        if (*haystack == *needle && strncmp(haystack, needle, nl) == 0) {
            return (char *)(uintptr_t)haystack;
        }
    }
    return (char *)0;
}

size_t strspn(const char *s, const char *accept) {
    size_t n = 0u;
    while (s[n] != '\0' && strchr(accept, (unsigned char)s[n]) != (char *)0) { n++; }
    return n;
}

size_t strcspn(const char *s, const char *reject) {
    size_t n = 0u;
    while (s[n] != '\0' && strchr(reject, (unsigned char)s[n]) == (char *)0) { n++; }
    return n;
}

char *strdup(const char *s) {
    size_t n = strlen(s) + 1u;
    char *p = (char *)malloc(n);
    if (p != (char *)0) { memcpy(p, s, n); }
    return p;
}

char *strerror(int errnum) {
    (void)errnum;
    static char msg[] = "error";
    return msg;
}

/* =========================================================================
 * ctype.h
 * ========================================================================= */

int isdigit(int c)  { return c >= '0' && c <= '9'; }
int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int isupper(int c)  { return c >= 'A' && c <= 'Z'; }
int islower(int c)  { return c >= 'a' && c <= 'z'; }
int isalpha(int c)  { return isupper(c) || islower(c); }
int isalnum(int c)  { return isalpha(c) || isdigit(c); }
int isspace(int c)  { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }
int isprint(int c)  { return c >= 0x20 && c <= 0x7e; }
int isgraph(int c)  { return c >= 0x21 && c <= 0x7e; }
int iscntrl(int c)  { return (c >= 0 && c < 0x20) || c == 0x7f; }
int ispunct(int c)  { return isgraph(c) && !isalnum(c); }
int tolower(int c)  { return isupper(c) ? (c + ('a' - 'A')) : c; }
int toupper(int c)  { return islower(c) ? (c - ('a' - 'A')) : c; }

/* =========================================================================
 * stdlib.h numeric, sorting, & RNG
 * ========================================================================= */

int abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
long long llabs(long long x) { return x < 0 ? -x : x; }

static int digit_val(int c) {
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'z') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'Z') { return c - 'A' + 10; }
    return 99;
}

unsigned long long strtoull(const char *s, char **endp, int base) {
    const char *p = s;
    while (isspace((unsigned char)*p)) { p++; }
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    else if (*p == '+') { p++; }
    if (base == 0) {
        if (*p == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
        else if (*p == '0') { base = 8; }
        else { base = 10; }
    } else if (base == 16 && *p == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }
    unsigned long long acc = 0u;
    const char *start = p;
    while (*p != '\0') {
        int d = digit_val((unsigned char)*p);
        if (d >= base) { break; }
        acc = acc * (unsigned long long)base + (unsigned long long)d;
        p++;
    }
    if (endp != (char **)0) { *endp = (char *)(uintptr_t)(p == start ? s : p); }
    return neg ? (0u - acc) : acc;
}

long long strtoll(const char *s, char **endp, int base) {
    return (long long)strtoull(s, endp, base);
}

intmax_t strtoimax(const char *s, char **endp, int base) {
    return (intmax_t)strtoll(s, endp, base);
}

uintmax_t strtoumax(const char *s, char **endp, int base) {
    return (uintmax_t)strtoull(s, endp, base);
}

intmax_t imaxabs(intmax_t v) {
    return v < 0 ? (intmax_t)(UINT64_C(0) - (uint64_t)v) : v;
}

unsigned long strtoul(const char *s, char **endp, int base) {
    return (unsigned long)strtoull(s, endp, base);
}

long strtol(const char *s, char **endp, int base) {
    return (long)strtoull(s, endp, base);
}

int atoi(const char *s) { return (int)strtol(s, (char **)0, 10); }
long atol(const char *s) { return strtol(s, (char **)0, 10); }
long long atoll(const char *s) { return strtoll(s, (char **)0, 10); }

double strtod(const char *s, char **endp) {
    const char *p = s;
    while (isspace((unsigned char)*p)) { p++; }
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    else if (*p == '+') { p++; }
    double val = 0.0;
    const char *start = p;
    bool any = false;
    while (isdigit((unsigned char)*p)) {
        val = val * 10.0 + (double)(*p - '0');
        p++;
        any = true;
    }
    if (*p == '.') {
        p++;
        double scale = 0.1;
        while (isdigit((unsigned char)*p)) {
            val += (double)(*p - '0') * scale;
            scale *= 0.1;
            p++;
            any = true;
        }
    }
    if (any && (*p == 'e' || *p == 'E')) {
        const char *ep = p + 1;
        bool eneg = false;
        if (*ep == '-') { eneg = true; ep++; }
        else if (*ep == '+') { ep++; }
        if (isdigit((unsigned char)*ep)) {
            int expv = 0;
            while (isdigit((unsigned char)*ep)) {
                if (expv < 1000) { expv = expv * 10 + (*ep - '0'); }
                ep++;
            }
            p = ep;
            double mul = 1.0;
            double base10 = eneg ? 0.1 : 10.0;
            int e = expv;
            while (e > 0) {
                if (e & 1) { mul *= base10; }
                base10 *= base10;
                e >>= 1;
            }
            val *= mul;
        }
    }
    if (endp != (char **)0) { *endp = (char *)(uintptr_t)(any ? p : s); }
    (void)start;
    return neg ? -val : val;
}

float strtof(const char *s, char **endp) { return (float)strtod(s, endp); }
double atof(const char *s) { return strtod(s, (char **)0); }

static void swap_bytes(uint8_t *a, uint8_t *b, size_t sz) {
    while (sz-- > 0u) {
        uint8_t t = *a; *a++ = *b; *b++ = t;
    }
}

void qsort(void *base, size_t nmemb, size_t size, int (*cmp)(const void *, const void *)) {
    if (nmemb <= 1u || size == 0u) { return; }
    /* Heap sort: O(N log N) worst case, O(1) stack space */
    uint8_t *arr = (uint8_t *)base;
    for (size_t start = nmemb / 2u; start > 0u; start--) {
        size_t root = start - 1u;
        while (root * 2u + 1u < nmemb) {
            size_t child = root * 2u + 1u;
            if (child + 1u < nmemb && cmp(arr + child * size, arr + (child + 1u) * size) < 0) {
                child++;
            }
            if (cmp(arr + root * size, arr + child * size) < 0) {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            } else {
                break;
            }
        }
    }
    for (size_t end = nmemb - 1u; end > 0u; end--) {
        swap_bytes(arr, arr + end * size, size);
        size_t root = 0u;
        while (root * 2u + 1u < end) {
            size_t child = root * 2u + 1u;
            if (child + 1u < end && cmp(arr + child * size, arr + (child + 1u) * size) < 0) {
                child++;
            }
            if (cmp(arr + root * size, arr + child * size) < 0) {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            } else {
                break;
            }
        }
    }
}

void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*cmp)(const void *, const void *)) {
    const uint8_t *arr = (const uint8_t *)base;
    size_t lo = 0u, hi = nmemb;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = cmp(key, arr + mid * size);
        if (c == 0) { return (void *)(uintptr_t)(arr + mid * size); }
        if (c < 0) { hi = mid; } else { lo = mid + 1u; }
    }
    return (void *)0;
}

static uint32_t g_rand_state = 1u;
void srand(unsigned int seed) { g_rand_state = seed != 0u ? (uint32_t)seed : 1u; }
int rand(void) {
    g_rand_state = g_rand_state * 1103515245u + 12345u;
    return (int)((g_rand_state >> 16) & 0x7fffu);
}
char *getenv(const char *name) { (void)name; return (char *)0; }

/* =========================================================================
 * math.h (portable pure C11 IEEE-754)
 * ========================================================================= */

double fabs(double x) { return x < 0.0 ? -x : x; }
float fabsf(float x) { return x < 0.0f ? -x : x; }
int __wasi_isnan(double x) { return x != x; }
int __wasi_isinf(double x) { return !__wasi_isnan(x) && __wasi_isnan(x - x); }
int __wasi_signbit(double x) {
    uint64_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return (int)(bits >> 63);
}
int __wasi_fpclassify(double x) {
    uint64_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    uint64_t exp_bits = (bits >> 52) & UINT64_C(0x7ff);
    uint64_t frac_bits = bits & UINT64_C(0x000fffffffffffff);
    if (exp_bits == UINT64_C(0x7ff)) {
        return frac_bits != 0u ? FP_NAN : FP_INFINITE;
    }
    if (exp_bits == 0u) {
        return frac_bits != 0u ? FP_SUBNORMAL : FP_ZERO;
    }
    return FP_NORMAL;
}

double floor(double x) {
    if (__wasi_isnan(x) || __wasi_isinf(x) || fabs(x) >= 4503599627370496.0) { return x; }
    int64_t i = (int64_t)x;
    double d = (double)i;
    return (x < d) ? (d - 1.0) : d;
}

double ceil(double x) {
    if (__wasi_isnan(x) || __wasi_isinf(x) || fabs(x) >= 4503599627370496.0) { return x; }
    int64_t i = (int64_t)x;
    double d = (double)i;
    return (x > d) ? (d + 1.0) : d;
}

double sqrt(double x) {
    if (x <= 0.0) { return x == 0.0 ? x : (0.0 / 0.0); }
    double r = x > 1.0 ? x * 0.5 : 1.0;
    for (int i = 0; i < 64; i++) {
        double nr = 0.5 * (r + x / r);
        if (nr == r) { break; }
        r = nr;
    }
    return r;
}

double fmod(double x, double y) {
    if (y == 0.0) { return 0.0 / 0.0; }
    double q = x / y;
    double t = q >= 0.0 ? floor(q) : ceil(q);
    return x - t * y;
}

double exp(double x) {
    if (x > 709.0) { return 1.0 / 0.0; }
    if (x < -709.0) { return 0.0; }
    /* Range reduction: x = k*ln2 + r */
    const double ln2 = 0.69314718055994530942;
    int k = (int)floor(x / ln2 + 0.5);
    double r = x - (double)k * ln2;
    double sum = 1.0, term = 1.0;
    for (int i = 1; i <= 24; i++) {
        term *= r / (double)i;
        sum += term;
    }
    double scale = 1.0;
    int ak = k < 0 ? -k : k;
    double base2 = k < 0 ? 0.5 : 2.0;
    while (ak > 0) {
        if (ak & 1) { scale *= base2; }
        base2 *= base2;
        ak >>= 1;
    }
    return sum * scale;
}

double log(double x) {
    if (x <= 0.0) { return x == 0.0 ? (-1.0 / 0.0) : (0.0 / 0.0); }
    const double ln2 = 0.69314718055994530942;
    int k = 0;
    while (x >= 2.0) { x *= 0.5; k++; }
    while (x < 1.0) { x *= 2.0; k--; }
    double t = (x - 1.0) / (x + 1.0);
    double t2 = t * t;
    double sum = 0.0, p = t;
    for (int i = 1; i <= 29; i += 2) {
        sum += p / (double)i;
        p *= t2;
    }
    return 2.0 * sum + (double)k * ln2;
}

double pow(double base, double e) {
    if (e == 0.0) { return 1.0; }
    if (base == 1.0) { return 1.0; }
    if (base == 0.0) { return e > 0.0 ? 0.0 : (1.0 / 0.0); }
    double ie = floor(e);
    if (e == ie && fabs(e) < 1e9) {
        long long n = (long long)ie;
        bool neg = n < 0;
        unsigned long long un = neg ? (unsigned long long)(-n) : (unsigned long long)n;
        double r = 1.0, b = base;
        while (un > 0u) {
            if (un & 1u) { r *= b; }
            b *= b;
            un >>= 1;
        }
        return neg ? (1.0 / r) : r;
    }
    return exp(e * log(base));
}

double sin(double x) {
    const double pi = 3.14159265358979323846;
    x = fmod(x, 2.0 * pi);
    if (x > pi) { x -= 2.0 * pi; }
    if (x < -pi) { x += 2.0 * pi; }
    double x2 = x * x, sum = x, term = x;
    for (int i = 1; i <= 12; i++) {
        term *= -x2 / (double)((2 * i) * (2 * i + 1));
        sum += term;
    }
    return sum;
}

double cos(double x) {
    const double pi = 3.14159265358979323846;
    return sin(x + 0.5 * pi);
}

time_t time(time_t *tloc) {
#ifdef __ZEUS_WASI_P2__
    time_t sec = (time_t)(__wasi_p2_monotonic_now() / 1000000000ULL);
    if (tloc != (time_t *)0) { *tloc = sec; }
    return sec;
#else
    if (tloc != (time_t *)0) { *tloc = 0; }
    return 0;
#endif
}
int timespec_get(struct timespec *ts, int base) {
    if (ts == (struct timespec *)0 || base != TIME_UTC) { return 0; }
#ifdef __ZEUS_WASI_P2__
    uint64_t ns = __wasi_p2_monotonic_now();
    ts->tv_sec = (time_t)(ns / 1000000000ULL);
    ts->tv_nsec = (long)(ns % 1000000000ULL);
#else
    ts->tv_sec = 0;
    ts->tv_nsec = 0;
#endif
    return base;
}
clock_t clock(void) {
#ifdef __ZEUS_WASI_P2__
    return (clock_t)(__wasi_p2_monotonic_now() / 1000ULL);
#else
    return 0;
#endif
}

/* =========================================================================
 * stdio.h Formatted I/O (vsnprintf, printf, fprintf, sprintf, sscanf)
 * ========================================================================= */

typedef struct FmtOut {
    char *buf;
    size_t cap;
    size_t len;
    int fd; /* >= 0 for streaming to WASI fd, -1 for buffer */
} FmtOut;

static void fmt_putc(FmtOut *o, char c) {
    if (o->fd >= 0) {
        if (o->len < o->cap) { o->buf[o->len++] = c; }
        if (o->len >= o->cap) {
            wasi_write_all(o->fd, o->buf, o->len);
            o->len = 0u;
        }
    } else {
        if (o->cap > 0u && o->len + 1u < o->cap) {
            o->buf[o->len] = c;
        }
        o->len++;
    }
}

static void fmt_puts_n(FmtOut *o, const char *s, size_t n) {
    for (size_t i = 0u; i < n; i++) { fmt_putc(o, s[i]); }
}

static int fmt_core(FmtOut *o, const char *fmt, va_list ap) {
    size_t total_written = 0u;
    size_t start_len = o->len;
    for (const char *p = fmt; *p != '\0'; p++) {
        if (*p != '%') {
            fmt_putc(o, *p);
            total_written++;
            continue;
        }
        p++;
        bool left = false, plus = false, space = false, zero = false, alt = false;
        for (;;) {
            if (*p == '-') { left = true; p++; }
            else if (*p == '+') { plus = true; p++; }
            else if (*p == ' ') { space = true; p++; }
            else if (*p == '0') { zero = true; p++; }
            else if (*p == '#') { alt = true; p++; }
            else { break; }
        }
        int width = 0;
        if (*p == '*') { width = va_arg(ap, int); p++; if (width < 0) { left = true; width = -width; } }
        else { while (isdigit((unsigned char)*p)) { width = width * 10 + (*p++ - '0'); } }
        int prec = -1;
        if (*p == '.') {
            p++;
            prec = 0;
            if (*p == '*') { prec = va_arg(ap, int); p++; if (prec < 0) { prec = -1; } }
            else { while (isdigit((unsigned char)*p)) { prec = prec * 10 + (*p++ - '0'); } }
        }
        int lmod = 0; /* 0=int, 1=l, 2=ll, 3=z, -1=h, -2=hh */
        if (*p == 'l') { p++; lmod = 1; if (*p == 'l') { p++; lmod = 2; } }
        else if (*p == 'z' || *p == 't') { p++; lmod = 3; }
        else if (*p == 'h') { p++; lmod = -1; if (*p == 'h') { p++; lmod = -2; } }
        else if (*p == 'L') { p++; }

        char spec = *p;
        if (spec == '\0') { break; }
        if (spec == '%') {
            fmt_putc(o, '%');
            total_written++;
            continue;
        }
        if (spec == 'c') {
            char ch = (char)va_arg(ap, int);
            int pad = width > 1 ? width - 1 : 0;
            if (!left) { for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; } }
            fmt_putc(o, ch); total_written++;
            if (left) { for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; } }
            continue;
        }
        if (spec == 's') {
            const char *s = va_arg(ap, const char *);
            if (s == (const char *)0) { s = "(null)"; }
            size_t sl = (prec >= 0) ? strnlen(s, (size_t)prec) : strlen(s);
            int pad = width > (int)sl ? width - (int)sl : 0;
            if (!left) { for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; } }
            fmt_puts_n(o, s, sl); total_written += sl;
            if (left) { for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; } }
            continue;
        }
        if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' ||
            spec == 'o' || spec == 'p') {
            bool is_signed = (spec == 'd' || spec == 'i');
            unsigned long long uv = 0u;
            bool neg = false;
            if (spec == 'p') {
                uv = (unsigned long long)(uintptr_t)va_arg(ap, void *);
                alt = true;
            } else if (is_signed) {
                long long sv = (lmod == 2) ? va_arg(ap, long long)
                             : (lmod == 1) ? (long long)va_arg(ap, long)
                             : (lmod == 3) ? (long long)va_arg(ap, ptrdiff_t)
                                           : (long long)va_arg(ap, int);
                if (sv < 0) { neg = true; uv = 0u - (unsigned long long)sv; }
                else { uv = (unsigned long long)sv; }
            } else {
                uv = (lmod == 2) ? va_arg(ap, unsigned long long)
                   : (lmod == 1) ? (unsigned long long)va_arg(ap, unsigned long)
                   : (lmod == 3) ? (unsigned long long)va_arg(ap, size_t)
                                 : (unsigned long long)va_arg(ap, unsigned int);
            }
            unsigned int base = (spec == 'x' || spec == 'X' || spec == 'p') ? 16u
                              : (spec == 'o') ? 8u : 10u;
            const char *digs = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            char tmp[64];
            int len = 0;
            if (uv == 0u && prec != 0) { tmp[len++] = '0'; }
            while (uv > 0u) {
                tmp[len++] = digs[uv % base];
                uv /= base;
            }
            char pfx[4];
            int plen = 0;
            if (neg) { pfx[plen++] = '-'; }
            else if (is_signed && plus) { pfx[plen++] = '+'; }
            else if (is_signed && space) { pfx[plen++] = ' '; }
            if (spec == 'p' || (alt && (spec == 'x' || spec == 'X') && !(len == 1 && tmp[0] == '0'))) {
                pfx[plen++] = '0';
                pfx[plen++] = (spec == 'X') ? 'X' : 'x';
            }
            int zpad = (prec > len) ? (prec - len) : 0;
            int body = plen + zpad + len;
            int pad = (width > body) ? (width - body) : 0;
            if (!left && (!zero || prec >= 0)) {
                for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; }
            }
            for (int i = 0; i < plen; i++) { fmt_putc(o, pfx[i]); total_written++; }
            if (!left && zero && prec < 0) {
                for (int i = 0; i < pad; i++) { fmt_putc(o, '0'); total_written++; }
            }
            for (int i = 0; i < zpad; i++) { fmt_putc(o, '0'); total_written++; }
            for (int i = len - 1; i >= 0; i--) { fmt_putc(o, tmp[i]); total_written++; }
            if (left) {
                for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; }
            }
            continue;
        }
        if (spec == 'f' || spec == 'F' || spec == 'g' || spec == 'G' || spec == 'e' || spec == 'E') {
            double v = va_arg(ap, double);
            if (__wasi_isnan(v)) { fmt_puts_n(o, "nan", 3u); total_written += 3u; continue; }
            bool neg = v < 0.0;
            if (neg) { v = -v; }
            if (__wasi_isinf(v)) {
                if (neg) { fmt_putc(o, '-'); total_written++; }
                fmt_puts_n(o, "inf", 3u); total_written += 3u;
                continue;
            }
            int p_digs = (prec >= 0) ? prec : 6;
            if (p_digs > 15) { p_digs = 15; }
            /* Compact decimal formatting */
            if (spec == 'g' || spec == 'G') {
                if (v == 0.0) {
                    if (neg) { fmt_putc(o, '-'); total_written++; }
                    fmt_putc(o, '0'); total_written++;
                    continue;
                }
                if (v == floor(v) && v < 1e15) {
                    char ibuf[32];
                    unsigned long long iv = (unsigned long long)v;
                    int il = 0;
                    while (iv > 0u) { ibuf[il++] = (char)('0' + (iv % 10u)); iv /= 10u; }
                    if (neg) { fmt_putc(o, '-'); total_written++; }
                    for (int i = il - 1; i >= 0; i--) { fmt_putc(o, ibuf[i]); total_written++; }
                    continue;
                }
            }
            int exp10 = 0;
            bool use_sci = (spec == 'e' || spec == 'E') ||
                           ((spec == 'g' || spec == 'G') && (v != 0.0 && (v >= 1e6 || v < 1e-4)));
            if (use_sci && v != 0.0) {
                while (v >= 10.0) { v *= 0.1; exp10++; }
                while (v < 1.0) { v *= 10.0; exp10--; }
            }
            double round_add = 0.5;
            for (int i = 0; i < p_digs; i++) { round_add *= 0.1; }
            v += round_add;
            unsigned long long ipart = (unsigned long long)v;
            double fpart = v - (double)ipart;
            char out[128];
            int ol = 0;
            if (neg) { out[ol++] = '-'; }
            else if (plus) { out[ol++] = '+'; }
            else if (space) { out[ol++] = ' '; }
            char ib[32];
            int il = 0;
            if (ipart == 0u) { ib[il++] = '0'; }
            while (ipart > 0u) { ib[il++] = (char)('0' + (ipart % 10u)); ipart /= 10u; }
            for (int i = il - 1; i >= 0; i--) { out[ol++] = ib[i]; }
            if (p_digs > 0) {
                out[ol++] = '.';
                int frac_start = ol;
                for (int i = 0; i < p_digs; i++) {
                    fpart *= 10.0;
                    int d = (int)fpart;
                    if (d > 9) { d = 9; }
                    out[ol++] = (char)('0' + d);
                    fpart -= (double)d;
                }
                if (spec == 'g' || spec == 'G') {
                    while (ol > frac_start && out[ol - 1] == '0') { ol--; }
                    if (ol == frac_start) { ol--; } /* drop trailing '.' */
                }
            }
            if (use_sci) {
                out[ol++] = (spec == 'E' || spec == 'G') ? 'E' : 'e';
                out[ol++] = (exp10 < 0) ? '-' : '+';
                int ae = exp10 < 0 ? -exp10 : exp10;
                if (ae >= 100) { out[ol++] = (char)('0' + (ae / 100)); ae %= 100; }
                out[ol++] = (char)('0' + (ae / 10));
                out[ol++] = (char)('0' + (ae % 10));
            }
            int pad = width > ol ? width - ol : 0;
            if (!left) { for (int i = 0; i < pad; i++) { fmt_putc(o, zero ? '0' : ' '); total_written++; } }
            fmt_puts_n(o, out, (size_t)ol); total_written += (size_t)ol;
            if (left) { for (int i = 0; i < pad; i++) { fmt_putc(o, ' '); total_written++; } }
            continue;
        }
    }
    if (o->fd >= 0 && o->len > 0u) {
        wasi_write_all(o->fd, o->buf, o->len);
        o->len = 0u;
    } else if (o->fd < 0 && o->cap > 0u) {
        size_t term = (o->len < o->cap) ? o->len : (o->cap - 1u);
        o->buf[term] = '\0';
    }
    (void)start_len;
    return (int)total_written;
}

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    FmtOut o = { buf, cap, 0u, -1 };
    return fmt_core(&o, fmt, ap);
}

int vsprintf(char *buf, const char *fmt, va_list ap) {
    return vsnprintf(buf, (size_t)0x3fffffffu, fmt, ap);
}

int vfprintf(FILE *fp, const char *fmt, va_list ap) {
    char tmp[512];
    FmtOut o = { tmp, sizeof(tmp), 0u, fp != (FILE *)0 ? fp->fd : 1 };
    return fmt_core(&o, fmt, ap);
}

int vprintf(const char *fmt, va_list ap) {
    return vfprintf(stdout, fmt, ap);
}

int snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}

int sprintf(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsprintf(buf, fmt, ap);
    va_end(ap);
    return r;
}

int fprintf(FILE *fp, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(fp, fmt, ap);
    va_end(ap);
    return r;
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return r;
}

int sscanf(const char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int matched = 0;
    const char *s = str;
    for (const char *f = fmt; *f != '\0'; f++) {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*s)) { s++; }
            continue;
        }
        if (*f != '%') {
            if (*s != *f) { break; }
            s++;
            continue;
        }
        f++;
        if (*f == 'd' || *f == 'i' || *f == 'u' || *f == 'x' || *f == 'X') {
            while (isspace((unsigned char)*s)) { s++; }
            char *end = (char *)0;
            int base = (*f == 'x' || *f == 'X') ? 16 : ((*f == 'i') ? 0 : 10);
            unsigned long v = strtoul(s, &end, base);
            if (end == s) { break; }
            if (*f == 'd' || *f == 'i') { *va_arg(ap, int *) = (int)v; }
            else { *va_arg(ap, unsigned int *) = (unsigned int)v; }
            s = end;
            matched++;
        } else if (*f == 'l' && f[1] == 'f') {
            f++;
            while (isspace((unsigned char)*s)) { s++; }
            char *end = (char *)0;
            double v = strtod(s, &end);
            if (end == s) { break; }
            *va_arg(ap, double *) = v;
            s = end;
            matched++;
        } else {
            break;
        }
    }
    va_end(ap);
    return matched;
}

int fputc(int c, FILE *fp) {
    char ch = (char)c;
    wasi_write_all(fp != (FILE *)0 ? fp->fd : 1, &ch, 1u);
    return (unsigned char)ch;
}

int putc(int c, FILE *fp) { return fputc(c, fp); }
int putchar(int c) { return fputc(c, stdout); }

int fputs(const char *s, FILE *fp) {
    size_t n = strlen(s);
    wasi_write_all(fp != (FILE *)0 ? fp->fd : 1, s, n);
    return 0;
}

int puts(const char *s) {
    fputs(s, stdout);
    fputc('\n', stdout);
    return 0;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *fp) {
    size_t tot = size * nmemb;
    if (tot == 0u) { return 0u; }
    wasi_write_all(fp != (FILE *)0 ? fp->fd : 1, (const char *)ptr, tot);
    return nmemb;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *fp) {
    (void)ptr; (void)size; (void)nmemb;
    if (fp != (FILE *)0) { fp->eof = 1; }
    return 0u;
}

int fflush(FILE *fp) { (void)fp; return 0; }
int ferror(FILE *fp) { return fp != (FILE *)0 ? fp->err : 0; }
int feof(FILE *fp) { return fp != (FILE *)0 ? fp->eof : 0; }
void clearerr(FILE *fp) { if (fp != (FILE *)0) { fp->err = 0; fp->eof = 0; } }
FILE *fopen(const char *path, const char *mode) { (void)path; (void)mode; return (FILE *)0; }
int fclose(FILE *fp) { (void)fp; return 0; }
int fseek(FILE *fp, long off, int whence) { (void)fp; (void)off; (void)whence; return -1; }
long ftell(FILE *fp) { (void)fp; return -1; }
void rewind(FILE *fp) { (void)fseek(fp, 0L, SEEK_SET); clearerr(fp); }
int remove(const char *path) { (void)path; return -1; }
int rename(const char *oldpath, const char *newpath) { (void)oldpath; (void)newpath; return -1; }
void perror(const char *s) { if (s != (const char *)0) { fprintf(stderr, "%s: error\n", s); } }
int fgetc(FILE *fp) { if (fp != (FILE *)0) { fp->eof = 1; } return EOF; }
int getc(FILE *fp) { return fgetc(fp); }
int getchar(void) { return fgetc(stdin); }
int ungetc(int c, FILE *fp) { (void)c; (void)fp; return EOF; }
char *fgets(char *s, int n, FILE *fp) { (void)s; (void)n; if (fp != (FILE *)0) { fp->eof = 1; } return (char *)0; }
FILE *freopen(const char *path, const char *mode, FILE *fp) { (void)path; (void)mode; (void)fp; return (FILE *)0; }
FILE *tmpfile(void) { return (FILE *)0; }
char *tmpnam(char *s) { (void)s; return (char *)0; }
int setvbuf(FILE *fp, char *buf, int mode, size_t size) { (void)fp; (void)buf; (void)mode; (void)size; return 0; }
int strcoll(const char *a, const char *b) { return strcmp(a, b); }
char *strpbrk(const char *s, const char *accept) {
    for (; *s != '\0'; s++) {
        for (const char *a = accept; *a != '\0'; a++) {
            if (*s == *a) { return (char *)(uintptr_t)s; }
        }
    }
    return (char *)0;
}
int system(const char *cmd) { (void)cmd; return -1; }

void (*signal(int sig, void (*func)(int)))(int) { (void)sig; (void)func; return SIG_DFL; }
int raise(int sig) { (void)sig; abort(); return 0; }

int setjmp(jmp_buf env) { (void)env; return 0; }
void longjmp(jmp_buf env, int val) { (void)env; (void)val; abort(); }

static char g_c_dot[] = ".";
static char g_c_empty[] = "";
static struct lconv g_c_lconv = {
    g_c_dot, g_c_empty, g_c_empty, g_c_empty, g_c_empty,
    g_c_empty, g_c_empty, g_c_empty, g_c_empty, g_c_empty,
    127, 127, 127, 127, 127, 127, 127, 127
};
char *setlocale(int category, const char *locale) {
    (void)category;
    if (locale == (const char *)0 || locale[0] == '\0' || strcmp(locale, "C") == 0 || strcmp(locale, "POSIX") == 0) {
        return (char *)(uintptr_t)"C";
    }
    return (char *)0;
}
struct lconv *localeconv(void) { return &g_c_lconv; }

double tan(double x) { return sin(x) / cos(x); }
double sinh(double x) { return 0.5 * (exp(x) - exp(-x)); }
double cosh(double x) { return 0.5 * (exp(x) + exp(-x)); }
double tanh(double x) {
    if (x > 20.0) { return 1.0; }
    if (x < -20.0) { return -1.0; }
    double e2 = exp(2.0 * x);
    return (e2 - 1.0) / (e2 + 1.0);
}
float sqrtf(float x) { return (float)sqrt((double)x); }
float sinf(float x) { return (float)sin((double)x); }
float cosf(float x) { return (float)cos((double)x); }
float tanf(float x) { return (float)tan((double)x); }
float floorf(float x) { return (float)floor((double)x); }
float ceilf(float x) { return (float)ceil((double)x); }
float powf(float b, float e) { return (float)pow((double)b, (double)e); }
float expf(float x) { return (float)exp((double)x); }
float logf(float x) { return (float)log((double)x); }
float atan2f(float y, float x) { return (float)atan2((double)y, (double)x); }
float truncf(float x) { return (float)trunc((double)x); }
float roundf(float x) { return (float)round((double)x); }
float copysignf(float x, float y) { return (float)copysign((double)x, (double)y); }
float fmodf(float x, float y) { return (float)fmod((double)x, (double)y); }
double atan(double x) {
    if (__wasi_isnan(x)) { return x; }
    int neg = x < 0.0;
    if (neg) { x = -x; }
    const double pi2 = 1.57079632679489661923;
    int inv = 0;
    if (x > 1.0) { x = 1.0 / x; inv = 1; }
    /* Reduce further via tan(pi/12) = 2 - sqrt(3) ~ 0.267949 */
    int shifted = 0;
    if (x > 0.2679491924311227) {
        const double sq3 = 1.73205080756887729353;
        x = (sq3 * x - 1.0) / (sq3 + x);
        shifted = 1;
    }
    double x2 = x * x, term = x, sum = x;
    for (int i = 3; i <= 25; i += 2) {
        term = -term * x2;
        sum += term / (double)i;
    }
    if (shifted) { sum += 0.52359877559829887308; } /* pi/6 */
    if (inv) { sum = pi2 - sum; }
    return neg ? -sum : sum;
}
double atan2(double y, double x) {
    const double pi = 3.14159265358979323846;
    if (x > 0.0) { return atan(y / x); }
    if (x < 0.0 && y >= 0.0) { return atan(y / x) + pi; }
    if (x < 0.0 && y < 0.0) { return atan(y / x) - pi; }
    if (y > 0.0) { return pi * 0.5; }
    if (y < 0.0) { return -pi * 0.5; }
    return 0.0;
}
double asin(double x) {
    if (x < -1.0 || x > 1.0) { return 0.0 / 0.0; }
    return atan2(x, sqrt(1.0 - x * x));
}
double acos(double x) {
    if (x < -1.0 || x > 1.0) { return 0.0 / 0.0; }
    return atan2(sqrt(1.0 - x * x), x);
}
double log2(double x) { return log(x) / 0.69314718055994530942; }
double log10(double x) { return log(x) / 2.30258509299404568402; }
double ldexp(double x, int e) {
    if (x == 0.0 || __wasi_isnan(x) || __wasi_isinf(x) || e == 0) { return x; }
    int ae = e < 0 ? -e : e;
    double b = e < 0 ? 0.5 : 2.0;
    while (ae > 0) {
        if (ae & 1) { x *= b; }
        b *= b;
        ae >>= 1;
    }
    return x;
}
double frexp(double x, int *e) {
    if (x == 0.0 || __wasi_isnan(x) || __wasi_isinf(x)) {
        if (e != (int *)0) { *e = 0; }
        return x;
    }
    int neg = x < 0.0;
    if (neg) { x = -x; }
    int k = 0;
    while (x >= 1.0) { x *= 0.5; k++; }
    while (x < 0.5) { x *= 2.0; k--; }
    if (e != (int *)0) { *e = k; }
    return neg ? -x : x;
}
double trunc(double x) { return x >= 0.0 ? floor(x) : ceil(x); }
double round(double x) { return x >= 0.0 ? floor(x + 0.5) : ceil(x - 0.5); }
double copysign(double x, double y) {
    uint64_t ux = 0u, uy = 0u;
    memcpy(&ux, &x, sizeof(ux));
    memcpy(&uy, &y, sizeof(uy));
    ux = (ux & 0x7fffffffffffffffULL) | (uy & 0x8000000000000000ULL);
    memcpy(&x, &ux, sizeof(x));
    return x;
}

double difftime(time_t t1, time_t t0) { return (double)(t1 - t0); }
static struct tm g_wasi_tm;
struct tm *gmtime(const time_t *timer) {
    time_t t = timer != (const time_t *)0 ? *timer : 0;
    int64_t days = t / 86400;
    int64_t rem = t % 86400;
    if (rem < 0) { rem += 86400; days--; }
    g_wasi_tm.tm_hour = (int)(rem / 3600);
    g_wasi_tm.tm_min = (int)((rem % 3600) / 60);
    g_wasi_tm.tm_sec = (int)(rem % 60);
    g_wasi_tm.tm_wday = (int)(((days + 4) % 7 + 7) % 7);
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint64_t doe = (uint64_t)(z - era * 146097);
    uint64_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint64_t mp = (5u * doy + 2u) / 153u;
    uint64_t d = doy - (153u * mp + 2u) / 5u + 1u;
    uint64_t m = mp < 10u ? mp + 3u : mp - 9u;
    if (m <= 2u) { y++; }
    g_wasi_tm.tm_year = (int)(y - 1900);
    g_wasi_tm.tm_mon = (int)(m - 1u);
    g_wasi_tm.tm_mday = (int)d;
    g_wasi_tm.tm_yday = (int)doy;
    g_wasi_tm.tm_isdst = 0;
    return &g_wasi_tm;
}
struct tm *localtime(const time_t *timer) { return gmtime(timer); }
time_t mktime(struct tm *tm) {
    if (tm == (struct tm *)0) { return (time_t)-1; }
    int64_t y = (int64_t)tm->tm_year + 1900;
    int64_t m = (int64_t)tm->tm_mon + 1;
    if (m <= 2) { y--; m += 12; }
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t doy = (153u * (uint64_t)(m - 3) + 2u) / 5u + (uint64_t)tm->tm_mday - 1u;
    uint64_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    int64_t days = era * 146097 + (int64_t)doe - 719468;
    return (time_t)(days * 86400 + tm->tm_hour * 3600 + tm->tm_min * 60 + tm->tm_sec);
}
size_t strftime(char *s, size_t maxsize, const char *fmt, const struct tm *tm) {
    if (maxsize == 0u || s == (char *)0 || fmt == (const char *)0 || tm == (const struct tm *)0) { return 0u; }
    int n = snprintf(s, maxsize, "%04d-%02d-%02d %02d:%02d:%02d",
                     tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday,
                     tm->tm_hour, tm->tm_min, tm->tm_sec);
    return (n > 0 && (size_t)n < maxsize) ? (size_t)n : 0u;
}
