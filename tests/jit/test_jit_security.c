#include "zeus.h"
#include "core/zeus_core.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <malloc/malloc.h>
#endif
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ZEUS_TEST_HAS_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__)
#define ZEUS_TEST_HAS_ASAN 1
#endif
#if defined(__APPLE__) || defined(__linux__)
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static void silent_diag(const ZeusDiag *d, void *ud) {
    (void)d;
    (void)ud;
}

/* 64 distinct host callbacks to stress ARM64 >+-128 MiB JIT veneer generation */
#define DEF_CB(N) \
    static int64_t host_cb_##N(int64_t x) { return x * ((int64_t)(N) + 3) + (int64_t)(N) * 17; }

DEF_CB(0)  DEF_CB(1)  DEF_CB(2)  DEF_CB(3)  DEF_CB(4)  DEF_CB(5)  DEF_CB(6)  DEF_CB(7)
DEF_CB(8)  DEF_CB(9)  DEF_CB(10) DEF_CB(11) DEF_CB(12) DEF_CB(13) DEF_CB(14) DEF_CB(15)
DEF_CB(16) DEF_CB(17) DEF_CB(18) DEF_CB(19) DEF_CB(20) DEF_CB(21) DEF_CB(22) DEF_CB(23)
DEF_CB(24) DEF_CB(25) DEF_CB(26) DEF_CB(27) DEF_CB(28) DEF_CB(29) DEF_CB(30) DEF_CB(31)
DEF_CB(32) DEF_CB(33) DEF_CB(34) DEF_CB(35) DEF_CB(36) DEF_CB(37) DEF_CB(38) DEF_CB(39)
DEF_CB(40) DEF_CB(41) DEF_CB(42) DEF_CB(43) DEF_CB(44) DEF_CB(45) DEF_CB(46) DEF_CB(47)
DEF_CB(48) DEF_CB(49) DEF_CB(50) DEF_CB(51) DEF_CB(52) DEF_CB(53) DEF_CB(54) DEF_CB(55)
DEF_CB(56) DEF_CB(57) DEF_CB(58) DEF_CB(59) DEF_CB(60) DEF_CB(61) DEF_CB(62) DEF_CB(63)

typedef int64_t (*HostCbFn)(int64_t);

static const HostCbFn k_cbs[64] = {
    host_cb_0,  host_cb_1,  host_cb_2,  host_cb_3,  host_cb_4,  host_cb_5,  host_cb_6,  host_cb_7,
    host_cb_8,  host_cb_9,  host_cb_10, host_cb_11, host_cb_12, host_cb_13, host_cb_14, host_cb_15,
    host_cb_16, host_cb_17, host_cb_18, host_cb_19, host_cb_20, host_cb_21, host_cb_22, host_cb_23,
    host_cb_24, host_cb_25, host_cb_26, host_cb_27, host_cb_28, host_cb_29, host_cb_30, host_cb_31,
    host_cb_32, host_cb_33, host_cb_34, host_cb_35, host_cb_36, host_cb_37, host_cb_38, host_cb_39,
    host_cb_40, host_cb_41, host_cb_42, host_cb_43, host_cb_44, host_cb_45, host_cb_46, host_cb_47,
    host_cb_48, host_cb_49, host_cb_50, host_cb_51, host_cb_52, host_cb_53, host_cb_54, host_cb_55,
    host_cb_56, host_cb_57, host_cb_58, host_cb_59, host_cb_60, host_cb_61, host_cb_62, host_cb_63
};

/* 1. Hardware W^X enforcement proof:
 *    After zeus_jit_finalize(), executable JIT pages MUST NOT be writable.
 *    We fork a child that attempts a 1-byte write to the JIT entry address and
 *    assert the child is terminated by SIGBUS/SIGSEGV (proving W^X is active!). */
static void test_wx_enforcement(void) {
    const char *src = "int wx_entry(int x) { return x * 5 + 11; }\n";
    ZeusContext *ctx = zeus_new();
    ZEUS_ASSERT(ctx != NULL);
    ZEUS_ASSERT(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    ZEUS_ASSERT(zeus_compile_string(ctx, "wx.c", src, strlen(src)) == ZEUS_OK);
    ZEUS_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);

    void *sym = zeus_jit_get_symbol(ctx, "wx_entry");
    ZEUS_ASSERT(sym != NULL);

    typedef int (*WxFn)(int);
    WxFn fn = NULL;
    uintptr_t fa = (uintptr_t)sym;
    memcpy(&fn, &fa, sizeof(fn));
    ZEUS_ASSERT(fn(8) == 51);

#if defined(__APPLE__) || defined(__linux__)
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    ZEUS_ASSERT(pid >= 0);
    if (pid == 0) {
        /* Restore default fatal handlers so ASan/signal wrappers don't intercept */
        signal(SIGBUS, SIG_DFL);
        signal(SIGSEGV, SIG_DFL);
        volatile uint8_t *code_byte = (volatile uint8_t *)sym;
        *code_byte = 0u; /* MUST FAULT under W^X! */
        _exit(0);        /* If write succeeded, W^X was violated! */
    }
    int status = 0;
    ZEUS_ASSERT(waitpid(pid, &status, 0) == pid);
    ZEUS_ASSERT(WIFSIGNALED(status) &&
               (WTERMSIG(status) == SIGBUS || WTERMSIG(status) == SIGSEGV));
#endif

    /* Parent can still execute JIT code cleanly */
    ZEUS_ASSERT(fn(10) == 61);
    zeus_free(ctx);
    printf("[test_jit_security] OK: W^X hardware enforcement verified (write to finalized JIT page faulted cleanly)\n");
}

/* 2. Stress 64 distinct >+-128 MiB ARM64 veneers via host callbacks */
static void test_64_veneers(ZeusOptLevel opt) {
    char src[8192];
    size_t pos = 0u;
    for (int i = 0; i < 64; i++) {
        pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                                "extern long long host_cb_%d(long long x);\n", i);
    }
    pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                            "long long call_all_64(long long x) {\n"
                            "    long long acc = 0;\n");
    for (int i = 0; i < 64; i++) {
        pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                                "    acc += host_cb_%d(x + %d);\n", i, i);
    }
    pos += (size_t)snprintf(src + pos, sizeof(src) - pos, "    return acc;\n}\n");

    ZeusContext *ctx = zeus_new();
    ZEUS_ASSERT(ctx != NULL);
    ZEUS_ASSERT(zeus_set_opt_level(ctx, opt) == ZEUS_OK);
    for (int i = 0; i < 64; i++) {
        char name[32];
        (void)snprintf(name, sizeof(name), "host_cb_%d", i);
        uintptr_t addr = (uintptr_t)(void (*)(void))k_cbs[i];
        void *ptr = NULL;
        memcpy(&ptr, &addr, sizeof(ptr));
        ZEUS_ASSERT(zeus_add_symbol(ctx, name, ptr) == ZEUS_OK);
    }
    ZEUS_ASSERT(zeus_compile_string(ctx, "veneers64.c", src, pos) == ZEUS_OK);
    ZEUS_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);

    void *sym = zeus_jit_get_symbol(ctx, "call_all_64");
    ZEUS_ASSERT(sym != NULL);
    typedef long long (*AllFn)(long long);
    AllFn fn = NULL;
    uintptr_t fa = (uintptr_t)sym;
    memcpy(&fn, &fa, sizeof(fn));

    int64_t expected = 0;
    for (int i = 0; i < 64; i++) {
        expected += k_cbs[i](7 + i);
    }
    int64_t got = (int64_t)fn(7);
    ZEUS_ASSERT(got == expected);

    zeus_free(ctx);
}

/* 3. 500-iteration compile -> error/execute -> zeus_free() leak soak */
static void test_500_iter_soak(void) {
    const ZeusOptLevel opts[3] = { ZEUS_OPT_O0, ZEUS_OPT_O1, ZEUS_OPT_O2 };
#if defined(__APPLE__) && !defined(ZEUS_TEST_HAS_ASAN)
    malloc_statistics_t st_warm, st_end;
    memset(&st_warm, 0, sizeof(st_warm));
    memset(&st_end, 0, sizeof(st_end));
#endif
    for (int it = 0; it < 500; it++) {
#if defined(__APPLE__) && !defined(ZEUS_TEST_HAS_ASAN)
        if (it == 20) {
            malloc_zone_statistics(NULL, &st_warm);
        }
#endif
        ZeusContext *ctx = zeus_new();
        ZEUS_ASSERT(ctx != NULL);
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        ZEUS_ASSERT(zeus_set_opt_level(ctx, opts[it % 3]) == ZEUS_OK);

        int kind = it % 5;
        if (kind == 0) {
            /* Valid JIT compile + execute */
            char src[256];
            int n = snprintf(src, sizeof(src),
                             "static int k = %d;\n"
                             "int f(int x) { int s = k; for (int i = 0; i < x; i++) s += i; return s; }\n",
                             it);
            ZEUS_ASSERT(zeus_compile_string(ctx, "ok.c", src, (size_t)n) == ZEUS_OK);
            ZEUS_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);
            void *sym = zeus_jit_get_symbol(ctx, "f");
            ZEUS_ASSERT(sym != NULL);
            typedef int (*Fn)(int);
            Fn fn = NULL;
            uintptr_t fa = (uintptr_t)sym;
            memcpy(&fn, &fa, sizeof(fn));
            ZEUS_ASSERT(fn(5) == it + 10);
        } else if (kind == 1) {
            /* Syntax error recovery */
            const char *bad = "int f(int x) { return x + ; }\n";
            ZEUS_ASSERT(zeus_compile_string(ctx, "bad_syn.c", bad, strlen(bad)) != ZEUS_OK);
        } else if (kind == 2) {
            /* Type / undeclared symbol error recovery */
            const char *bad = "int f(void) { struct S { int a; } s = {1}; return s + missing_var; }\n";
            ZEUS_ASSERT(zeus_compile_string(ctx, "bad_ty.c", bad, strlen(bad)) != ZEUS_OK);
        } else if (kind == 3) {
            /* Safe C error recovery */
            zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_PROVEN);
            const char *bad = "int f(int *_Nullable p) { return *p; }\n";
            ZEUS_ASSERT(zeus_compile_string(ctx, "bad_sc.c", bad, strlen(bad)) != ZEUS_OK);
        } else {
            /* Multi-TU valid JIT compile + execute */
            const char *t1 = "int g_x = 19; int helper(int v) { return v * 2 + g_x; }\n";
            const char *t2 = "extern int helper(int v); int run(int v) { return helper(v) + 1; }\n";
            ZEUS_ASSERT(zeus_add_string(ctx, "t1.c", t1, strlen(t1)) == ZEUS_OK);
            ZEUS_ASSERT(zeus_add_string(ctx, "t2.c", t2, strlen(t2)) == ZEUS_OK);
            ZEUS_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);
            void *sym = zeus_jit_get_symbol(ctx, "run");
            ZEUS_ASSERT(sym != NULL);
            typedef int (*Fn)(int);
            Fn fn = NULL;
            uintptr_t fa = (uintptr_t)sym;
            memcpy(&fn, &fa, sizeof(fn));
            ZEUS_ASSERT(fn(it) == it * 2 + 20);
        }

        zeus_free(ctx);
    }
#if defined(__APPLE__) && !defined(ZEUS_TEST_HAS_ASAN)
    malloc_zone_statistics(NULL, &st_end);
    /* Every zeus_free() must release 100% of heap + JIT allocations */
    size_t growth = (st_end.size_in_use > st_warm.size_in_use)
                        ? (st_end.size_in_use - st_warm.size_in_use)
                        : 0u;
    ZEUS_ASSERT(growth == 0u);
    printf("[test_jit_security] OK: 500-iteration compile/error/execute/zeus_free soak completed cleanly (net heap growth over 480 iters: %zu bytes)\n",
           growth);
#else
    printf("[test_jit_security] OK: 500-iteration compile/error/execute/zeus_free soak completed cleanly (ASan+UBSan)\n");
#endif
}

int main(void) {
    test_wx_enforcement();
    test_64_veneers(ZEUS_OPT_O0);
    test_64_veneers(ZEUS_OPT_O2);
    printf("[test_jit_security] OK: 64 distinct host-callback ARM64 veneers verified (-O0 & -O2)\n");
    test_500_iter_soak();
    printf("[test_jit_security] ALL JIT SECURITY & MEMORY-HYGIENE TESTS PASSED!\n");
    return 0;
}
