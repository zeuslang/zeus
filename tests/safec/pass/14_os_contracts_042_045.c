#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <pthread/qos.h>
#endif

/* ZEUS-043: File-scope arrays of _Atomic elements are permitted under [SC0024]. */
static _Atomic(int *) g_atomic_ptrs[4];
static _Atomic int g_atomic_grid[2][2];

/* ZEUS-044: Read-only helper (even with internal __unsafe forge) can be called
 * multiple times in one call argument list without false-positive [SC0112]. */
static inline const char *__null_terminated cstr_from_buf44(
    const char *__counted_by(cap) buf, size_t cap) {
    for (size_t i = 0u; i < cap; i++) {
        if (buf[i] == '\0') {
            const char *__null_terminated res = "";
            __unsafe {
                res = __unsafe_forge_null_terminated(const char *, buf);
            }
            return res;
        }
    }
    return "";
}

/* ZEUS-045: _Take(st->rasts[bk]) and st->rasts[bk] = _Take(node) preserve the
 * local borrowed struct pointer `st` without false-positive [SC0001]. */
struct RastNode45 {
    uint32_t key;
    struct RastNode45 *_Owned _Nullable next;
};

struct StateTables45 {
    struct RastNode45 *_Owned _Nullable rasts[8];
    uint32_t count;
};

struct Ctx45 {
    struct StateTables45 *_Owned _Nullable states;
};

static uint32_t run_zeus045(void) {
    struct Ctx45 ctx = { NULL };
    struct StateTables45 *_Owned _Nullable tbl =
        (struct StateTables45 *)calloc(1u, sizeof(struct StateTables45));
    if (tbl == NULL) { return 0u; }
    ctx.states = _Take(tbl);

    struct RastNode45 *_Owned _Nullable n1 =
        (struct RastNode45 *)calloc(1u, sizeof(struct RastNode45));
    struct RastNode45 *_Owned _Nullable n2 =
        (struct RastNode45 *)calloc(1u, sizeof(struct RastNode45));
    if (n1 == NULL || n2 == NULL) {
        if (n1 != NULL) { free(n1); }
        if (n2 != NULL) { free(n2); }
        struct StateTables45 *_Owned _Nullable dt = _Take(ctx.states);
        if (dt != NULL) {
            for (size_t i = 0u; i < 8u; i++) {
                struct RastNode45 *_Owned _Nullable h = _Take(dt->rasts[i]);
                while (h != NULL) {
                    struct RastNode45 *_Owned _Nullable nx = _Take(h->next);
                    free(h);
                    h = _Take(nx);
                }
            }
            free(dt);
        }
        return 0u;
    }
    n1->key = 11u;
    n2->key = 31u;

    struct StateTables45 *__single _Nullable st = ctx.states;
    uint32_t sum = 0u;
    if (st != NULL) {
        size_t bk = 3u;
        n1->next = _Take(st->rasts[bk]);
        st->rasts[bk] = _Take(n1);
        st->count++;

        n2->next = _Take(st->rasts[bk]);
        st->rasts[bk] = _Take(n2);
        st->count++;

        /* Pop head via _Take(st->rasts[bk]) and re-link via st->rasts[bk] = _Take(nxt) */
        struct RastNode45 *_Owned _Nullable top = _Take(st->rasts[bk]);
        if (top != NULL) {
            sum += top->key;
            struct RastNode45 *_Owned _Nullable nxt = _Take(top->next);
            free(top);
            st->rasts[bk] = _Take(nxt);
        }
        sum += st->count;
    } else {
        free(n1);
        free(n2);
    }

    struct StateTables45 *_Owned _Nullable done = _Take(ctx.states);
    if (done != NULL) {
        for (size_t i = 0u; i < 8u; i++) {
            struct RastNode45 *_Owned _Nullable head = _Take(done->rasts[i]);
            while (head != NULL) {
                sum += head->key;
                struct RastNode45 *_Owned _Nullable nxt = _Take(head->next);
                free(head);
                head = _Take(nxt);
            }
        }
        free(done);
    }
    return sum;
}

int main(void) {
    /* ZEUS-042: Darwin <pthread/qos.h> contract */
    int qos_rc = 0;
#ifdef __APPLE__
    qos_rc = pthread_set_qos_class_self_np(QOS_CLASS_DEFAULT, 0);
#endif

    /* Declarative OS optional-NULL contracts */
    (void)time(NULL);
    long parsed = strtol("42", NULL, 10);

    /* ZEUS-043: atomic pointer & int arrays */
    atomic_store(&g_atomic_ptrs[0], (int *)NULL);
    int *p0 = atomic_load(&g_atomic_ptrs[0]);
    atomic_store(&g_atomic_grid[1][0], 7);
    int g10 = atomic_load(&g_atomic_grid[1][0]);

    /* ZEUS-044: multiple disjoint read-only helper calls in one argument list */
    char a[16] = "alpha";
    char b[16] = "beta";
    char out[40];
    (void)snprintf(out, sizeof(out), "%s:%s",
                   cstr_from_buf44(a, sizeof(a)),
                   cstr_from_buf44(b, sizeof(b)));
    int cmp_diff = strcmp(cstr_from_buf44(a, sizeof(a)), cstr_from_buf44(b, sizeof(b)));

    /* ZEUS-045 */
    uint32_t r45 = run_zeus045();

    const char *__null_terminated out_s = cstr_from_buf44(out, sizeof(out));
    printf("z42_45:%d,%ld,%d,%d,%s,%d,%u\n",
           qos_rc, parsed, p0 == NULL ? 1 : 0, g10, out_s, cmp_diff < 0 ? 1 : 0, r45);
    return (qos_rc == 0 && parsed == 42L && p0 == NULL && g10 == 7 &&
            strcmp(out_s, "alpha:beta") == 0 && cmp_diff < 0 && r45 == 44u) ? 0 : 1;
}
