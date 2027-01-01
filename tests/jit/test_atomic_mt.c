#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#define NUM_THREADS 8
#define ITERS 50000

static _Atomic uint64_t g_cnt_inc = 0;
static _Atomic uint64_t g_cnt_add = 0;
static _Atomic uint64_t g_cnt_cas = 0;
static _Atomic uint32_t g_bits = 0;

static atomic_flag g_spin = ATOMIC_FLAG_INIT;
static uint64_t g_protected_sum = 0;

typedef struct StackNode {
    struct StackNode *next;
    int id;
} StackNode;

static StackNode g_nodes[NUM_THREADS * 1024];
static _Atomic(StackNode *) g_stack_head = NULL;

static void spin_lock(atomic_flag *f) {
    while (atomic_flag_test_and_set_explicit(f, memory_order_acquire)) {
    }
}

static void spin_unlock(atomic_flag *f) {
    atomic_flag_clear_explicit(f, memory_order_release);
}

static void stack_push(StackNode *n) {
    StackNode *old = atomic_load_explicit(&g_stack_head, memory_order_relaxed);
    do {
        n->next = old;
    } while (!atomic_compare_exchange_weak_explicit(
        &g_stack_head, &old, n, memory_order_release, memory_order_relaxed));
}

static void *worker(void *arg) {
    int tid = *(int *)arg;
    for (int i = 0; i < ITERS; i++) {
        g_cnt_inc++;
        g_cnt_add += 3u;
        uint64_t cur = atomic_load_explicit(&g_cnt_cas, memory_order_relaxed);
        while (!atomic_compare_exchange_weak_explicit(
            &g_cnt_cas, &cur, cur + 1u, memory_order_acq_rel, memory_order_relaxed)) {
        }
    }
    atomic_fetch_or(&g_bits, (uint32_t)(1u << tid));

    for (int i = 0; i < 2000; i++) {
        spin_lock(&g_spin);
        g_protected_sum += (uint64_t)(tid + 1);
        spin_unlock(&g_spin);
    }

    for (int i = 0; i < 1024; i++) {
        StackNode *n = &g_nodes[tid * 1024 + i];
        n->id = tid * 1024 + i;
        stack_push(n);
    }
    return NULL;
}

int main(void) {
    pthread_t th[NUM_THREADS];
    int tids[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        tids[i] = i;
        if (pthread_create(&th[i], NULL, worker, &tids[i]) != 0) {
            return 1;
        }
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_join(th[i], NULL);
    }

    uint64_t exp_inc = (uint64_t)NUM_THREADS * (uint64_t)ITERS;
    uint64_t exp_add = exp_inc * 3u;
    uint64_t exp_prot = (uint64_t)(NUM_THREADS * (NUM_THREADS + 1) / 2) * 2000u;
    uint32_t exp_bits = (1u << NUM_THREADS) - 1u;

    int popped = 0;
    StackNode *p = atomic_load(&g_stack_head);
    while (p != NULL) {
        popped++;
        p = p->next;
    }

    if (g_cnt_inc != exp_inc || g_cnt_add != exp_add || g_cnt_cas != exp_inc ||
        g_bits != exp_bits || g_protected_sum != exp_prot ||
        popped != NUM_THREADS * 1024) {
        printf("FAIL inc=%llu add=%llu cas=%llu bits=0x%x prot=%llu popped=%d\n",
               (unsigned long long)g_cnt_inc, (unsigned long long)g_cnt_add,
               (unsigned long long)g_cnt_cas, (unsigned)g_bits,
               (unsigned long long)g_protected_sum, popped);
        return 2;
    }

    printf("atomic_mt OK threads=%d inc=%llu stack=%d\n",
           NUM_THREADS, (unsigned long long)g_cnt_inc, popped);
    return 0;
}
