#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

#define NTHREADS 8
#define ITERS 20000

typedef struct TlsRec {
    int tag;
    uint64_t sum;
    int buf[4];
} TlsRec;

static int g_anchor = 1337;

_Thread_local int tl_tdata = 55;
_Thread_local int tl_tbss;
static _Thread_local uint64_t tl_u64 = 1000u;
__thread int tl_gnu = 77;
_Thread_local TlsRec tl_rec = { 9, 500u, { 1, 2, 3, 4 } };
_Thread_local int *tl_ptr = &g_anchor;

static int block_tls_step(int tid) {
    static _Thread_local int b_init = 25;
    static _Thread_local int b_zero;
    b_init += tid + 1;
    b_zero += 1;
    return b_init + b_zero;
}

static void mut_via_addr(int *p, int v) {
    *p += v;
}

typedef struct ThreadRes {
    int tid;
    int ok;
    uintptr_t addr_tdata;
    uintptr_t addr_tbss;
} ThreadRes;

static ThreadRes g_res[NTHREADS];
static _Atomic int g_entered = 0;
static _Atomic int g_done_barrier = 0;

static void run_thread_body(int tid) {
    ThreadRes *r = &g_res[tid];
    r->ok = 0;
    r->addr_tdata = (uintptr_t)&tl_tdata;
    r->addr_tbss = (uintptr_t)&tl_tbss;

    /* Barrier 1: ensure all NTHREADS are alive simultaneously with live TLS blocks */
    atomic_fetch_add(&g_entered, 1);
    while (atomic_load(&g_entered) < NTHREADS) {
    }

    /* Verify initial template values on every thread */
    if (tl_tdata != 55 || tl_tbss != 0 || tl_u64 != 1000u || tl_gnu != 77 ||
        tl_rec.tag != 9 || tl_rec.sum != 500u || tl_rec.buf[3] != 4 ||
        tl_ptr != &g_anchor || *tl_ptr != 1337) {
        atomic_fetch_add(&g_done_barrier, 1);
        return;
    }

    int last_b = 0;
    for (int i = 0; i < ITERS; i++) {
        tl_tdata += (tid + 1);
        mut_via_addr(&tl_tbss, tid + 2);
        tl_u64 += (uint64_t)(tid + 3);
        tl_gnu += 1;
        tl_rec.sum += (uint64_t)(tid + 1);
        if (i < 10) {
            last_b = block_tls_step(tid);
        }
    }

    int exp_tdata = 55 + ITERS * (tid + 1);
    int exp_tbss = ITERS * (tid + 2);
    uint64_t exp_u64 = 1000u + (uint64_t)ITERS * (uint64_t)(tid + 3);
    int exp_gnu = 77 + ITERS;
    uint64_t exp_rsum = 500u + (uint64_t)ITERS * (uint64_t)(tid + 1);
    int exp_b = 25 + 10 * (tid + 1) + 10;

    if (tl_tdata == exp_tdata && tl_tbss == exp_tbss && tl_u64 == exp_u64 &&
        tl_gnu == exp_gnu && tl_rec.sum == exp_rsum && last_b == exp_b &&
        *tl_ptr == 1337) {
        r->ok = 1;
    }

    /* Barrier 2: keep every thread's TLS block alive until all threads finish */
    atomic_fetch_add(&g_done_barrier, 1);
    while (atomic_load(&g_done_barrier) < NTHREADS) {
    }
}

#if defined(_WIN32)
static DWORD WINAPI win_worker(LPVOID arg) {
    int tid = *(int *)arg;
    run_thread_body(tid);
    return 0u;
}
#else
static void *posix_worker(void *arg) {
    int tid = *(int *)arg;
    run_thread_body(tid);
    return NULL;
}
#endif

int main(void) {
    /* Mutate main thread TLS first to ensure child threads still see clean initial template! */
    tl_tdata = -999;
    tl_tbss = 4242;
    tl_u64 = 999999u;
    tl_gnu = -1;
    tl_rec.sum = 0u;
    (void)block_tls_step(99);

    int tids[NTHREADS];
#if defined(_WIN32)
    HANDLE th[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        tids[i] = i;
        th[i] = CreateThread(NULL, 0, win_worker, &tids[i], 0, NULL);
        if (th[i] == NULL) { return 1; }
    }
    WaitForMultipleObjects(NTHREADS, th, TRUE, INFINITE);
    for (int i = 0; i < NTHREADS; i++) {
        CloseHandle(th[i]);
    }
#else
    pthread_t th[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        tids[i] = i;
        if (pthread_create(&th[i], NULL, posix_worker, &tids[i]) != 0) {
            return 1;
        }
    }
    for (int i = 0; i < NTHREADS; i++) {
        pthread_join(th[i], NULL);
    }
#endif

    /* Verify main thread TLS was completely undisturbed by worker threads */
    if (tl_tdata != -999 || tl_tbss != 4242 || tl_u64 != 999999u || tl_gnu != -1) {
        printf("FAIL main tls disturbed: %d %d %llu %d\n",
               tl_tdata, tl_tbss, (unsigned long long)tl_u64, tl_gnu);
        return 2;
    }

    /* Verify all 8 workers succeeded and got distinct TLS addresses */
    for (int i = 0; i < NTHREADS; i++) {
        if (!g_res[i].ok) {
            printf("FAIL worker %d\n", i);
            return 3;
        }
        if (g_res[i].addr_tdata == (uintptr_t)&tl_tdata ||
            g_res[i].addr_tbss == (uintptr_t)&tl_tbss) {
            printf("FAIL worker %d aliased main TLS!\n", i);
            return 4;
        }
        for (int j = i + 1; j < NTHREADS; j++) {
            if (g_res[i].addr_tdata == g_res[j].addr_tdata ||
                g_res[i].addr_tbss == g_res[j].addr_tbss) {
                printf("FAIL workers %d and %d aliased TLS!\n", i, j);
                return 5;
            }
        }
    }

    printf("tls_mt OK threads=%d iters=%d\n", NTHREADS, ITERS);
    return 0;
}
