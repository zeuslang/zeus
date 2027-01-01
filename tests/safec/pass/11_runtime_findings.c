#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#if defined(__APPLE__) || defined(__linux__)
#include <netdb.h>
#include <pthread.h>
#include <sys/time.h>
#endif

/* ZEUS-034: Walking legacy system struct nullable pointer fields (struct addrinfo::ai_next)
 * must not emit a spurious runtime null-check trap when reading NULL into _Nullable,
 * and assigning NULL to ai_next must be accepted without [SC0022]. */
#if defined(__APPLE__) || defined(__linux__)
static int walk_addrinfo(struct addrinfo *__single _Nullable head) {
    struct addrinfo *__single _Nullable cur = head;
    int n = 0;
    while (cur != NULL) {
        n += cur->ai_family;
        if (cur->ai_canonname != NULL) { n += 100; }
        cur = cur->ai_next;
    }
    return n;
}
#endif

/* ZEUS-036 / ZEUS-037: Full-array _Take(arr[i]) drain loop with cast/binary constant bound
 * `((size_t)(1u << 8))` and 770+ _Owned slots in a single aggregate (3x256 buckets + scalar) */
#define BAG_N ((size_t)(1u << 8))

struct Bag36 {
    int *_Owned _Nullable res[BAG_N];
    int *_Owned _Nullable views[BAG_N];
    int *_Owned _Nullable shaders[BAG_N];
    int *_Owned _Nullable extra;
};

static int bag36_run(void) {
    struct Bag36 *_Owned _Nullable b = (struct Bag36 *)calloc(1u, sizeof(struct Bag36));
    if (b == NULL) { return -1; }
    int *_Owned _Nullable v = (int *)malloc(sizeof(int));
    if (v == NULL) {
        free(b);
        return -1;
    }
    *v = 40;
    b->res[0] = _Take(v);
    int *_Owned _Nullable v2 = (int *)malloc(sizeof(int));
    if (v2 == NULL) {
        int *_Owned _Nullable t0 = _Take(b->res[0]);
        if (t0 != NULL) { free(t0); }
        free(b);
        return -1;
    }
    *v2 = 2;
    b->extra = _Take(v2);
    int sum = 0;
    for (size_t i = (size_t)0u; i < BAG_N; i += (size_t)1u) {
        int *_Owned _Nullable p = _Take(b->res[i]);
        if (p != NULL) { sum += *p; free(p); }
        int *_Owned _Nullable q = _Take(b->views[i]);
        if (q != NULL) { sum += *q; free(q); }
        int *_Owned _Nullable r = _Take(b->shaders[i]);
        if (r != NULL) { sum += *r; free(r); }
    }
    int *_Owned _Nullable ex = _Take(b->extra);
    if (ex != NULL) { sum += *ex; free(ex); }
    free(b);
    return sum;
}

int main(void) {
    int r_addr = 30;
#if defined(__APPLE__) || defined(__linux__)
    struct addrinfo tail = { 0 };
    tail.ai_family = 20;
    tail.ai_next = NULL;
    tail.ai_addr = NULL;
    tail.ai_canonname = NULL;

    struct addrinfo head = { 0 };
    head.ai_family = 10;
    __unsafe { head.ai_next = &tail; } /* simulate getaddrinfo() linked list */
    r_addr = walk_addrinfo(&head);

    /* ZEUS-035 + POSIX optional-NULL contracts */
    struct timespec ts = { 0, 1L };
    (void)nanosleep(&ts, NULL);
    struct timeval tv = { 0, 0 };
    (void)gettimeofday(&tv, NULL);
    pthread_mutex_t mtx;
    if (pthread_mutex_init(&mtx, NULL) == 0) {
        (void)pthread_mutex_lock(&mtx);
        (void)pthread_mutex_unlock(&mtx);
        (void)pthread_mutex_destroy(&mtx);
    }
#endif
    long parsed = strtol("123", NULL, 10);
    (void)fflush(NULL);
    int r_bag = bag36_run();
    printf("rt_findings:%d,%d,%ld\n", r_addr, r_bag, parsed);
    return (r_addr == 30 && r_bag == 42 && parsed == 123L) ? 0 : 1;
}
