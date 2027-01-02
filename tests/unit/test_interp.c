#include "zeus.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

typedef struct HostPoint {
    int32_t x;
    int32_t y;
    double weight;
} HostPoint;

typedef struct HostSumState {
    int64_t calls;
    int64_t scale;
} HostSumState;

static ZeusStatus host_scale_add(ZeusContext *ctx, void *userdata,
                                const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    (void)ctx;
    HostSumState *st = (HostSumState *)userdata;
    if (st == NULL || arg_count != 2u) { return ZEUS_ERR_INVALID_ARG; }
    st->calls++;
    *out_ret = zeus_val_i64((args[0].i64 + args[1].i64) * st->scale);
    return ZEUS_OK;
}

/* 1. Basic types, zero-marshalling host structs, host callbacks, both staged & compile_string */
static int test_basic_and_host_interop(void) {
    const char *src =
        "#include <stdint.h>\n"
        "typedef struct HostPoint { int32_t x; int32_t y; double weight; } HostPoint;\n"
        "extern int64_t host_scale_add(int64_t a, int64_t b);\n"
        "double mutate_point(HostPoint *p, float factor, int64_t a, int64_t b) {\n"
        "    int64_t s = host_scale_add(a, b);\n"
        "    p->x += (int32_t)s;\n"
        "    p->y *= 2;\n"
        "    p->weight = p->weight * (double)factor + 1.5;\n"
        "    return p->weight + (double)p->x + (double)p->y;\n"
        "}\n";

    for (int mode = 0; mode < 2; mode++) {
        ZeusContext *ctx = zeus_new();
        CHECK(ctx != NULL);
        CHECK(zeus_set_opt_level(ctx, mode == 0 ? ZEUS_OPT_O0 : ZEUS_OPT_O2) == ZEUS_OK);
        HostSumState st = {0, 3};
        CHECK(zeus_interp_add_host_fn(ctx, "host_scale_add", host_scale_add, &st) == ZEUS_OK);
        if (mode == 0) {
            CHECK(zeus_add_string(ctx, "pt.c", src, strlen(src)) == ZEUS_OK);
        } else {
            CHECK(zeus_compile_string(ctx, "pt.c", src, strlen(src)) == ZEUS_OK);
        }
        CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);

        HostPoint pt = {10, 7, 2.0};
        ZeusVal args[4] = {
            zeus_val_ptr(&pt),
            zeus_val_f32(2.5f),
            zeus_val_i64(4),
            zeus_val_i64(6)
        };
        ZeusVal ret = zeus_val_void();
        CHECK(zeus_interp_call(ctx, "mutate_point", args, 4u, &ret) == ZEUS_OK);
        CHECK(ret.kind == ZEUS_VAL_F64);
        CHECK(st.calls == 1);
        CHECK(pt.x == 40);      /* 10 + (4+6)*3 */
        CHECK(pt.y == 14);      /* 7 * 2 */
        CHECK(fabs(pt.weight - 6.5) < 1e-9);
        CHECK(fabs(ret.f64 - 60.5) < 1e-9);
        CHECK(zeus_interp_get_steps_executed(ctx) > 0u);
        zeus_free(ctx);
    }
    return 0;
}

/* 2. Constructors, destructors, atexit, fn pointers, and qsort AOT trampoline pool */
static int test_ctors_dtors_and_qsort_trampoline(void) {
    const char *src =
        "#include <stddef.h>\n"
        "extern void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));\n"
        "extern int atexit(void (*func)(void));\n"
        "static int g_log[8];\n"
        "static int g_pos = 0;\n"
        "static void push(int v) { if (g_pos < 8) g_log[g_pos++] = v; }\n"
        "__attribute__((constructor(101))) static void c1(void) { push(11); }\n"
        "__attribute__((constructor(102))) static void c2(void) { push(22); }\n"
        "__attribute__((destructor(101)))  static void d1(void) { push(88); }\n"
        "__attribute__((destructor(102)))  static void d2(void) { push(77); }\n"
        "static void on_exit_cb(void) { push(66); }\n"
        "static int cmp_desc(const void *a, const void *b) {\n"
        "    int x = *(const int *)a, y = *(const int *)b;\n"
        "    return (y > x) - (y < x);\n"
        "}\n"
        "static int add1(int x) { return x + 1; }\n"
        "static int mul3(int x) { return x * 3; }\n"
        "int run_test(int *out_log) {\n"
        "    atexit(on_exit_cb);\n"
        "    int arr[6] = { 3, 9, 1, 7, 4, 2 };\n"
        "    qsort(arr, 6, sizeof(int), cmp_desc);\n"
        "    int (*fns[2])(int) = { add1, mul3 };\n"
        "    int s = 0;\n"
        "    for (int i = 0; i < 6; i++) { s = s * 10 + arr[i]; }\n"
        "    s += fns[1](fns[0](5));\n"
        "    push(33);\n"
        "    for (int i = 0; i < g_pos; i++) { out_log[i] = g_log[i]; }\n"
        "    return s;\n"
        "}\n"
        "int read_log(int *out_log) {\n"
        "    for (int i = 0; i < g_pos; i++) { out_log[i] = g_log[i]; }\n"
        "    return g_pos;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_add_string(ctx, "ctor.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);
    CHECK(zeus_interp_run_constructors(ctx) == ZEUS_OK);

    int log_buf[8] = {0};
    ZeusVal a0 = zeus_val_ptr(log_buf);
    ZeusVal ret = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "run_test", &a0, 1u, &ret) == ZEUS_OK);
    /* Sorted descending: 974321 + mul3(add1(5)) = 974321 + 18 = 974339 */
    CHECK(ret.i64 == 974339);
    CHECK(log_buf[0] == 11 && log_buf[1] == 22 && log_buf[2] == 33);

    CHECK(zeus_interp_run_destructors(ctx) == ZEUS_OK);
    ZeusVal cnt_ret = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "read_log", &a0, 1u, &cnt_ret) == ZEUS_OK);
    CHECK(cnt_ret.i64 == 6);
    CHECK(log_buf[3] == 66 && log_buf[4] == 77 && log_buf[5] == 88);
    zeus_free(ctx);
    return 0;
}

/* 3. Step-limit enforcement on infinite loops (clean ZEUS_ERR_LIMIT, 0 leaks) */
static int test_step_limit(void) {
    const char *src =
        "int spin(int x) {\n"
        "    volatile int v = x;\n"
        "    while (v >= 0) { v = (v + 1) & 0x7fffffff; }\n"
        "    return v;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    zeus_interp_set_step_limit(ctx, 5000u);
    CHECK(zeus_interp_get_step_limit(ctx) == 5000u);
    CHECK(zeus_add_string(ctx, "spin.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);

    ZeusVal a0 = zeus_val_i64(1);
    ZeusVal ret = zeus_val_void();
    ZeusStatus st = zeus_interp_call(ctx, "spin", &a0, 1u, &ret);
    CHECK(st == ZEUS_ERR_LIMIT);
    CHECK(zeus_interp_get_steps_executed(ctx) > 5000u);
    CHECK(zeus_error_count(ctx) >= 1u);
    zeus_free(ctx);
    return 0;
}

/* 4. Safe C runtime traps inside zeus_interp return ZEUS_ERR_TRAP cleanly without aborting */
static int test_safec_clean_traps(void) {
    const char *src =
        "int read_idx(int idx) {\n"
        "    int arr[4] = { 10, 20, 30, 40 };\n"
        "    return arr[idx];\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_add_string(ctx, "safec_oob.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);

    /* In-bounds succeeds */
    ZeusVal ok_arg = zeus_val_i64(2);
    ZeusVal ret = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "read_idx", &ok_arg, 1u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 30);

    /* Out-of-bounds triggers IR_TRAP -> clean ZEUS_ERR_TRAP without crashing host! */
    ZeusVal bad_arg = zeus_val_i64(4);
    CHECK(zeus_interp_call(ctx, "read_idx", &bad_arg, 1u, &ret) == ZEUS_ERR_TRAP);

    /* Context remains healthy and reusable after trap! */
    ZeusVal ok_arg2 = zeus_val_i64(3);
    CHECK(zeus_interp_call(ctx, "read_idx", &ok_arg2, 1u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 40);

    zeus_free(ctx);
    return 0;
}

/* 5. Multi-threaded concurrent ZeusContext interpreter stress (TSan 0 races, LSan 0 leaks) */
typedef struct WorkerArg {
    int tid;
    int rc;
} WorkerArg;

static void *interp_worker(void *p) {
    WorkerArg *wa = (WorkerArg *)p;
    const char *src =
        "#include <stddef.h>\n"
        "extern void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));\n"
        "extern int atexit(void (*func)(void));\n"
        "static int cmp_i(const void *a, const void *b) {\n"
        "    int x = *(const int *)a, y = *(const int *)b;\n"
        "    return (x > y) - (x < y);\n"
        "}\n"
        "int compute(int seed) {\n"
        "    int buf[8];\n"
        "    for (int i = 0; i < 8; i++) { buf[i] = ((seed * 37 + i * 19) % 100); }\n"
        "    qsort(buf, 8, sizeof(int), cmp_i);\n"
        "    int sum = 0;\n"
        "    for (int i = 0; i < 8; i++) { sum += buf[i] * (i + 1); }\n"
        "    return sum;\n"
        "}\n";

    for (int iter = 0; iter < 5; iter++) {
        ZeusContext *ctx = zeus_new();
        if (ctx == NULL) { wa->rc = 1; return NULL; }
        zeus_set_opt_level(ctx, (iter & 1) ? ZEUS_OPT_O2 : ZEUS_OPT_O0);
        zeus_interp_set_step_limit(ctx, 100000u);
        if (zeus_add_string(ctx, "mt.c", src, strlen(src)) != ZEUS_OK ||
            zeus_interp_finalize(ctx) != ZEUS_OK) {
            zeus_free(ctx);
            wa->rc = 2;
            return NULL;
        }
        ZeusVal a = zeus_val_i64(wa->tid * 13 + iter);
        ZeusVal r = zeus_val_void();
        if (zeus_interp_call(ctx, "compute", &a, 1u, &r) != ZEUS_OK || r.i64 <= 0) {
            zeus_free(ctx);
            wa->rc = 3;
            return NULL;
        }
        zeus_free(ctx);
    }
    wa->rc = 0;
    return NULL;
}

static int test_multithreaded_concurrent(void) {
    pthread_t th[8];
    WorkerArg args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tid = i + 1;
        args[i].rc = -1;
        CHECK(pthread_create(&th[i], NULL, interp_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 8; i++) {
        CHECK(pthread_join(th[i], NULL) == 0);
        CHECK(args[i].rc == 0);
    }
    return 0;
}

/* 6. Exercise libc/libm/ctype/printf FFI & edge traps inside zeus_interp */
static int test_ffi_and_edge_coverage(void) {
    const char *src =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdarg.h>\n"
        "extern int snprintf(char *, size_t, const char *, ...);\n"
        "extern int sprintf(char *, const char *, ...);\n"
        "extern int vsnprintf(char *, size_t, const char *, va_list);\n"
        "extern int vsprintf(char *, const char *, va_list);\n"
        "extern void *malloc(size_t);\n"
        "extern void *calloc(size_t, size_t);\n"
        "extern void *realloc(void *, size_t);\n"
        "extern void free(void *);\n"
        "extern void *memcpy(void *, const void *, size_t);\n"
        "extern void *memmove(void *, const void *, size_t);\n"
        "extern void *memset(void *, int, size_t);\n"
        "extern int memcmp(const void *, const void *, size_t);\n"
        "extern int bcmp(const void *, const void *, size_t);\n"
        "extern void *memchr(const void *, int, size_t);\n"
        "extern size_t strlen(const char *);\n"
        "extern int strcmp(const char *, const char *);\n"
        "extern int strncmp(const char *, const char *, size_t);\n"
        "extern char *strcpy(char *, const char *);\n"
        "extern char *strncpy(char *, const char *, size_t);\n"
        "extern char *strcat(char *, const char *);\n"
        "extern char *strncat(char *, const char *, size_t);\n"
        "extern char *strchr(const char *, int);\n"
        "extern char *strrchr(const char *, int);\n"
        "extern char *strstr(const char *, const char *);\n"
        "extern long strtol(const char *, char **, int);\n"
        "extern long long strtoll(const char *, char **, int);\n"
        "extern unsigned long strtoul(const char *, char **, int);\n"
        "extern unsigned long long strtoull(const char *, char **, int);\n"
        "extern double strtod(const char *, char **);\n"
        "extern float strtof(const char *, char **);\n"
        "extern int atoi(const char *);\n"
        "extern long atol(const char *);\n"
        "extern long long atoll(const char *);\n"
        "extern double atof(const char *);\n"
        "extern void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));\n"
        "extern int abs(int);\n"
        "extern long labs(long);\n"
        "extern long long llabs(long long);\n"
        "extern double sin(double); extern double cos(double); extern double tan(double);\n"
        "extern double asin(double); extern double acos(double); extern double atan(double);\n"
        "extern double atan2(double, double); extern double sinh(double); extern double cosh(double);\n"
        "extern double tanh(double); extern double sqrt(double); extern double fabs(double);\n"
        "extern double floor(double); extern double ceil(double); extern double round(double);\n"
        "extern double trunc(double); extern double fmod(double, double); extern double pow(double, double);\n"
        "extern double exp(double); extern double log(double); extern double log10(double);\n"
        "extern double log2(double); extern double ldexp(double, int); extern double frexp(double, int *);\n"
        "extern float sqrtf(float); extern float fabsf(float); extern float sinf(float);\n"
        "extern float cosf(float); extern float tanf(float); extern float floorf(float);\n"
        "extern float ceilf(float); extern float roundf(float); extern float truncf(float);\n"
        "extern float powf(float, float); extern float expf(float);\n"
        "extern float logf(float); extern float atan2f(float, float);\n"
        "extern int tolower(int); extern int toupper(int); extern int isalpha(int);\n"
        "extern int isdigit(int); extern int isalnum(int); extern int isspace(int);\n"
        "extern int isxdigit(int); extern int isprint(int); extern int isupper(int); extern int islower(int);\n"
        "extern void srand(unsigned); extern int rand(void);\n"
        "extern char *getenv(const char *);\n"
        "typedef struct _IO_FILE FILE;\n"
        "extern FILE *fopen(const char *, const char *);\n"
        "extern int fclose(FILE *); extern int fflush(FILE *);\n"
        "extern size_t fwrite(const void *, size_t, size_t, FILE *);\n"
        "extern size_t fread(void *, size_t, size_t, FILE *);\n"
        "extern int fseek(FILE *, long, int); extern long ftell(FILE *);\n"
        "extern int fputs(const char *, FILE *); extern int fputc(int, FILE *);\n"
        "extern int fgetc(FILE *); extern char *fgets(char *, int, FILE *);\n"
        "extern int feof(FILE *); extern int ferror(FILE *);\n"
        "extern int fprintf(FILE *, const char *, ...);\n"
        "extern int vfprintf(FILE *, const char *, va_list);\n"
        "extern long clock(void); extern long long time(long long *);\n"
        "extern void abort(void); extern void exit(int);\n"
        "static int wrap_vf(FILE *fp, const char *fmt, ...) {\n"
        "    va_list ap; va_start(ap, fmt);\n"
        "    int n = vfprintf(fp, fmt, ap);\n"
        "    va_end(ap); return n;\n"
        "}\n"
        "static int cmp_i(const void *a, const void *b) {\n"
        "    int x = *(const int *)a, y = *(const int *)b;\n"
        "    return (x > y) - (x < y);\n"
        "}\n"
        "static int wrap_vsn(char *dst, size_t cap, const char *fmt, ...) {\n"
        "    va_list ap; va_start(ap, fmt);\n"
        "    int n = vsnprintf(dst, cap, fmt, ap);\n"
        "    va_end(ap); return n;\n"
        "}\n"
        "static int wrap_vs(char *dst, const char *fmt, ...) {\n"
        "    va_list ap; va_start(ap, fmt);\n"
        "    int n = vsprintf(dst, fmt, ap);\n"
        "    va_end(ap); return n;\n"
        "}\n"
        "int run_ffi_all(void) {\n"
        "    char buf[256];\n"
        "    int npos = 0;\n"
        "    int n1 = snprintf(buf, sizeof(buf), \"%+05d %-4u %#x %#X %#o %p %*.*s %c %% %n\",\n"
        "                      -7, 12u, 0x2au, 0x2bu, 9u, (void *)buf, 4, 2, \"abcd\", 'Z', &npos);\n"
        "    if (n1 <= 0 || npos <= 0) return -1;\n"
        "    char fbuf[256];\n"
        "    sprintf(fbuf, \"%+08.2f %#F %.2e %.2E %.3g %.3G %a %A %hhd %hd %ld %lld %zu\",\n"
        "            -3.25, 1.5, 12.5, 12.5, 0.25, 0.25, 1.5, 1.5,\n"
        "            (signed char)-2, (short)-3, 4L, 5LL, (size_t)6);\n"
        "    if (strlen(fbuf) < 10) return -2;\n"
        "    wrap_vsn(buf, sizeof(buf), \"%s=%d\", \"ok\", 42);\n"
        "    wrap_vs(buf, \"%d\", 99);\n"
        "    char *m = (char *)malloc(32);\n"
        "    memset(m, 'a', 16); m[16] = 0;\n"
        "    m = (char *)realloc(m, 64);\n"
        "    strcpy(m, \"hello\"); strncat(m, \" world!\", 6); strcat(m, \"!\");\n"
        "    char tmp[32]; strncpy(tmp, m, 31); tmp[31] = 0;\n"
        "    memmove(tmp + 1, tmp, 5); memcpy(tmp, m, 5);\n"
        "    if (strcmp(m, \"hello world!\") != 0 || strncmp(m, \"hello\", 5) != 0) { free(m); return -3; }\n"
        "    if (!strchr(m, 'w') || !strrchr(m, 'l') || !strstr(m, \"wor\") || !memchr(m, 'o', 12)) { free(m); return -4; }\n"
        "    if (memcmp(m, \"hello\", 5) != 0) { free(m); return -5; }\n"
        "    if (bcmp(m, \"hello\", 5) != 0 || bcmp(m, \"hell!\", 5) == 0) { free(m); return -5; }\n"
        "    free(m);\n"
        "    int *z = (int *)calloc(4, sizeof(int));\n"
        "    if (!z || z[0] != 0) { free(z); return -6; }\n"
        "    free(z);\n"
        "    char *ep = 0;\n"
        "    long v1 = strtol(\"-42\", &ep, 10) + atol(\"2\");\n"
        "    long long v2 = strtoll(\"100\", &ep, 10) + atoll(\"5\") + atoi(\"3\");\n"
        "    unsigned long v3 = strtoul(\"ff\", &ep, 16);\n"
        "    unsigned long long v4 = strtoull(\"10\", &ep, 16);\n"
        "    double vd = strtod(\"2.5\", &ep) + atof(\"1.5\") + (double)strtof(\"0.5\", &ep);\n"
        "    if (v1 != -40 || v2 != 108 || v3 != 255u || v4 != 16u || vd < 4.4 || vd > 4.6) return -7;\n"
        "    int sorted[5] = { 10, 20, 30, 40, 50 };\n"
        "    int key = 30;\n"
        "    int *found = (int *)bsearch(&key, sorted, 5, sizeof(int), cmp_i);\n"
        "    if (!found || *found != 30) return -8;\n"
        "    if (abs(-5) != 5 || labs(-6L) != 6L || llabs(-7LL) != 7LL) return -9;\n"
        "    int fe = 0;\n"
        "    double dm = sin(0.5) + cos(0.5) + tan(0.25) + asin(0.5) + acos(0.5) + atan(0.5) +\n"
        "                atan2(1.0, 2.0) + sinh(0.2) + cosh(0.2) + tanh(0.2) + sqrt(9.0) + fabs(-2.0) +\n"
        "                floor(2.7) + ceil(2.1) + round(2.6) + trunc(-2.9) + fmod(7.5, 2.0) +\n"
        "                pow(2.0, 3.0) + exp(0.0) + log(1.0) + log10(100.0) + log2(8.0) +\n"
        "                ldexp(1.5, 2) + frexp(8.0, &fe);\n"
        "    float fm = sqrtf(4.0f) + fabsf(-1.5f) + sinf(0.1f) + cosf(0.1f) + tanf(0.1f) +\n"
        "               floorf(1.9f) + ceilf(1.1f) + roundf(-2.5f) + truncf(-2.5f) +\n"
        "               powf(2.0f, 2.0f) + expf(0.0f) + logf(1.0f) +\n"
        "               atan2f(1.0f, 1.0f);\n"
        "    if (truncf(-2.5f) != -2.0f || roundf(-2.5f) != -3.0f) return -10;\n"
        "    if (dm < 20.0 || fm < 3.0f || fe != 4) return -10;\n"
        "    int ct = (tolower('A') == 'a') + (toupper('b') == 'B') + (isalpha('z') != 0) +\n"
        "             (isdigit('5') != 0) + (isalnum('7') != 0) + (isspace(' ') != 0) +\n"
        "             (isxdigit('f') != 0) + (isprint('!') != 0) + (isupper('Q') != 0) + (islower('q') != 0);\n"
        "    if (ct != 10) return -11;\n"
        "    srand(123u);\n"
        "    int rv = rand();\n"
        "    (void)getenv(\"NONEXISTENT_ZEUS_VAR_999\");\n"
        "    (void)clock(); (void)time(0);\n"
        "    FILE *fp = fopen(\"/tmp/zeus_interp_io_test.txt\", \"wb+\");\n"
        "    if (fp) {\n"
        "        fputs(\"hi\", fp); fputc('!', fp); fprintf(fp, \" %d\\n\", 7);\n"
        "        wrap_vf(fp, \"%s\", \"ok\");\n"
        "        fwrite(\"XY\", 1, 2, fp); fflush(fp);\n"
        "        long pos = ftell(fp); fseek(fp, 0, 0);\n"
        "        char rbuf[32]; int c0 = fgetc(fp);\n"
        "        char *line = fgets(rbuf, 16, fp);\n"
        "        size_t nr = fread(rbuf, 1, 4, fp);\n"
        "        int e1 = feof(fp); int e2 = ferror(fp);\n"
        "        fclose(fp);\n"
        "        if (pos < 5 || c0 != 'h' || !line || nr == 0 || e2 != 0 || e1 < 0) return -13;\n"
        "    }\n"
        "    return (rv >= 0) ? 1234 : -12;\n"
        "}\n"
        "int do_abort(void) { abort(); return 0; }\n"
        "int do_exit(void) { exit(2); return 0; }\n"
        "int div_zero(int a, int b) { return a / b; }\n"
        "int udiv_zero(unsigned a, unsigned b) { return (int)(a / b); }\n"
        "int srem_zero(int a, int b) { return a % b; }\n"
        "int urem_zero(unsigned a, unsigned b) { return (int)(a % b); }\n"
        "int null_fp(void) { int (*f)(void) = 0; return f(); }\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_add_string(ctx, "ffi_cov.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);

    ZeusVal ret = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "run_ffi_all", NULL, 0u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 1234);

    /* Division by zero & null function pointer calls trap cleanly without crashing host */
    ZeusVal dz[2] = { zeus_val_i64(10), zeus_val_i64(0) };
    CHECK(zeus_interp_call(ctx, "div_zero", dz, 2u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(ctx, "udiv_zero", dz, 2u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(ctx, "srem_zero", dz, 2u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(ctx, "urem_zero", dz, 2u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(ctx, "null_fp", NULL, 0u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(ctx, "do_abort", NULL, 0u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(ctx, "do_exit", NULL, 0u, &ret) == ZEUS_ERR_TRAP);
    zeus_free(ctx);

    /* Multi-TU staged interpreter build + compile_file -> interp_finalize */
    ZeusContext *mctx = zeus_new();
    CHECK(mctx != NULL);
    const char *tu1 = "int helper(int x) { return x * 4 + 1; }\n";
    const char *tu2 = "extern int helper(int x); int entry(int x) { return helper(x) + 2; }\n";
    CHECK(zeus_add_string(mctx, "tu1.c", tu1, strlen(tu1)) == ZEUS_OK);
    CHECK(zeus_add_string(mctx, "tu2.c", tu2, strlen(tu2)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(mctx) == ZEUS_OK);
    ZeusVal a5 = zeus_val_i64(5);
    CHECK(zeus_interp_call(mctx, "entry", &a5, 1u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 23);
    zeus_free(mctx);
    return 0;
}

/* 7. Function handles (zeus_interp_get_fn/call_fn) & strict sandbox policy + heap cap */
static int test_handles_and_sandbox(void) {
    /* 7a. Pre-resolved function handles */
    const char *src_fn =
        "int sq_sum(int n) {\n"
        "    int s = 0;\n"
        "    for (int i = 1; i <= n; i++) s += i * i;\n"
        "    return s;\n"
        "}\n";
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_add_string(ctx, "sq.c", src_fn, strlen(src_fn)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);
    ZeusInterpFn fn = zeus_interp_get_fn(ctx, "sq_sum");
    CHECK(fn != ZEUS_INTERP_FN_INVALID);
    CHECK(zeus_interp_get_fn(ctx, "nonexistent") == ZEUS_INTERP_FN_INVALID);
    ZeusVal arg = zeus_val_i64(10);
    ZeusVal ret = zeus_val_void();
    for (int i = 0; i < 50; i++) {
        CHECK(zeus_interp_call_fn(ctx, fn, &arg, 1u, &ret) == ZEUS_OK);
        CHECK(ret.i64 == 385);
    }
    zeus_free(ctx);

    /* 7b. Sandbox NO_IO blocks fopen/getenv/printf while allowing pure math/string + heap cap */
    const char *src_sb =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "extern void *malloc(size_t);\n"
        "extern void *calloc(size_t, size_t);\n"
        "extern void *realloc(void *, size_t);\n"
        "extern void free(void *);\n"
        "extern int puts(const char *);\n"
        "extern char *getenv(const char *);\n"
        "extern double sqrt(double);\n"
        "extern int64_t host_scale_add(int64_t a, int64_t b);\n"
        "int try_puts(void) { return puts(\"blocked\"); }\n"
        "int try_getenv(void) { return getenv(\"PATH\") != 0; }\n"
        "double try_math(double x) { return sqrt(x); }\n"
        "long long try_host(long long a, long long b) { return host_scale_add(a, b); }\n"
        "int try_heap_cap(void) {\n"
        "    void *p1 = malloc(512);\n"
        "    if (!p1) return -1;\n"
        "    void *p2 = malloc(600); /* exceeds 1024 cap -> NULL */\n"
        "    if (p2 != 0) { free(p1); free(p2); return -2; }\n"
        "    void *p3 = realloc(p1, 900); /* fits within 1024 */\n"
        "    if (!p3) { free(p1); return -3; }\n"
        "    void *p4 = realloc(p3, 2000); /* exceeds 1024 -> NULL, p3 stays valid */\n"
        "    if (p4 != 0) { free(p4); return -4; }\n"
        "    free(p3);\n"
        "    void *p5 = calloc(16, 32); /* 512 bytes after free -> succeeds */\n"
        "    if (!p5) return -5;\n"
        "    free(p5);\n"
        "    return 42;\n"
        "}\n";
    ZeusContext *sctx = zeus_new();
    CHECK(sctx != NULL);
    HostSumState hst = {0, 5};
    zeus_set_sandbox(sctx, ZEUS_SANDBOX_NO_IO);
    CHECK(zeus_get_sandbox(sctx) == ZEUS_SANDBOX_NO_IO);
    zeus_interp_set_heap_limit(sctx, 1024u);
    CHECK(zeus_interp_get_heap_limit(sctx) == 1024u);
    CHECK(zeus_interp_add_host_fn(sctx, "host_scale_add", host_scale_add, &hst) == ZEUS_OK);
    CHECK(zeus_add_string(sctx, "sb.c", src_sb, strlen(src_sb)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(sctx) == ZEUS_OK);

    CHECK(zeus_interp_call(sctx, "try_puts", NULL, 0u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(sctx, "try_getenv", NULL, 0u, &ret) == ZEUS_ERR_TRAP);
    ZeusVal d16 = zeus_val_f64(16.0);
    CHECK(zeus_interp_call(sctx, "try_math", &d16, 1u, &ret) == ZEUS_OK);
    CHECK(fabs(ret.f64 - 4.0) < 1e-9);
    ZeusVal ha[2] = { zeus_val_i64(2), zeus_val_i64(3) };
    CHECK(zeus_interp_call(sctx, "try_host", ha, 2u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 25);
    CHECK(zeus_interp_call(sctx, "try_heap_cap", NULL, 0u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 42);
    CHECK(zeus_interp_get_heap_used(sctx) == 0u);

    /* 7c. Allowlist-only mode (ZEUS_SANDBOX_NO_DEFAULT_LIBC): blocks even sqrt, allows host_fn */
    zeus_set_sandbox(sctx, ZEUS_SANDBOX_NO_DEFAULT_LIBC);
    CHECK(zeus_interp_call(sctx, "try_math", &d16, 1u, &ret) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_call(sctx, "try_host", ha, 2u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 25);
    zeus_free(sctx);

    /* 7d. ZEUS_SANDBOX_FORBID_UNSAFE rejects __unsafe blocks in Safe C mode at compile time */
    const char *src_unsafe =
        "int bad(int *p) {\n"
        "    int v = 0;\n"
        "    __unsafe { v = *p; }\n"
        "    return v;\n"
        "}\n";
    ZeusContext *uctx = zeus_new();
    CHECK(uctx != NULL);
    zeus_set_safe_c(uctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_sandbox(uctx, ZEUS_SANDBOX_FORBID_UNSAFE);
    CHECK(zeus_add_string(uctx, "unsafe_sb.c", src_unsafe, strlen(src_unsafe)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(uctx) == ZEUS_ERR_COMPILE);
    CHECK(zeus_error_count(uctx) >= 1u);
    zeus_free(uctx);
    return 0;
}

static int test_audit_regressions(void) {
    /* 8. Interpreter IR_UMULH/IR_SMULH constant use, SIMD v2i64/v16i8, C23 u8'A', nested union init */
    const char *src =
        "#include <stdint.h>\n"
        "uint64_t div10(uint64_t x) { return x / 10ULL; }\n"
        "uint64_t mulhi_const(uint64_t x) { return (uint64_t)(((__uint128_t)x * 100ULL) >> 64); }\n"
        "typedef long long v2i64 __attribute__((vector_size(16)));\n"
        "typedef signed char v16i8 __attribute__((vector_size(16)));\n"
        "long long vec_mul64(long long a, long long b) {\n"
        "    v2i64 va = { a, a + 1 };\n"
        "    v2i64 vb = { b, b + 2 };\n"
        "    v2i64 vc = va * vb;\n"
        "    return vc[0] + vc[1];\n"
        "}\n"
        "int vec_mul8(int a, int b) {\n"
        "    v16i8 va = { (signed char)a, (signed char)(a+1), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };\n"
        "    v16i8 vb = { (signed char)b, (signed char)(b+1), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };\n"
        "    v16i8 vc = va * vb;\n"
        "    return (int)vc[0] + (int)vc[1];\n"
        "}\n"
        "struct NestedU { int pad; union { uint64_t big; uint8_t small; } u; };\n"
        "uint64_t nested_union_clear(void) {\n"
        "    struct NestedU x = { .pad = 1, .u.big = 0x1122334455667788ULL, .u.small = 0x5au };\n"
        "    return x.u.big;\n"
        "}\n"
        "int u8_char_lit(void) { return u8'A'; }\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    CHECK(zeus_add_string(ctx, "audit_reg.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);

    ZeusVal ret = zeus_val_void();
    ZeusVal a1 = zeus_val_u64(1234567890ULL);
    CHECK(zeus_interp_call(ctx, "div10", &a1, 1u, &ret) == ZEUS_OK);
    CHECK(ret.u64 == 123456789ULL);

    ZeusVal a2 = zeus_val_u64(UINT64_MAX);
    CHECK(zeus_interp_call(ctx, "mulhi_const", &a2, 1u, &ret) == ZEUS_OK);
    CHECK(ret.u64 == 99ULL);

    ZeusVal vm[2] = { zeus_val_i64(7), zeus_val_i64(9) };
    CHECK(zeus_interp_call(ctx, "vec_mul64", vm, 2u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == (7 * 9 + 8 * 11));

    ZeusVal v8[2] = { zeus_val_i64(3), zeus_val_i64(5) };
    CHECK(zeus_interp_call(ctx, "vec_mul8", v8, 2u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == (3 * 5 + 4 * 6));

    CHECK(zeus_interp_call(ctx, "nested_union_clear", NULL, 0u, &ret) == ZEUS_OK);
    CHECK(ret.u64 == 0x5au);

    CHECK(zeus_interp_call(ctx, "u8_char_lit", NULL, 0u, &ret) == ZEUS_OK);
    CHECK(ret.i64 == 'A');

    zeus_free(ctx);
    return 0;
}

int main(void) {
    if (test_basic_and_host_interop() != 0) { return 1; }
    if (test_ctors_dtors_and_qsort_trampoline() != 0) { return 1; }
    if (test_step_limit() != 0) { return 1; }
    if (test_safec_clean_traps() != 0) { return 1; }
    if (test_multithreaded_concurrent() != 0) { return 1; }
    if (test_ffi_and_edge_coverage() != 0) { return 1; }
    if (test_handles_and_sandbox() != 0) { return 1; }
    if (test_audit_regressions() != 0) { return 1; }
    printf("test_interp: 8/8 suites passed (host interop, ctors/dtors/qsort tramp, step limit, Safe C clean traps, 8-thread concurrent, FFI/edge coverage, handles & strict sandbox, audit regressions)\n");
    return 0;
}
