/* Permanent regression tests for real-world C11/OSS bugs uncovered by CPython 3.14:
 *   1. Parenthesized string literals initializing char/uint8_t arrays inside structs (`_PyASCIIObject_INIT`)
 *   2. GNU `, ##__VA_ARGS__` variadic macro with both empty and non-empty args (`Parser/pegen.h`)
 *   3. ARM64 CCMP short-circuit fusion with large constants defined in skipped mid-block (`timemodule.c`)
 *   4. POSIX `<limits.h>` `#include_next` forwarding (standard macros + `SSIZE_MAX` on POSIX)
 */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct StaticAscii {
    int32_t len;
    uint8_t data[sizeof("__name__")];
} StaticAscii;

static const StaticAscii g_name = {
    .len = 8,
    .data = ("__name__")
};

static const StaticAscii g_nested = {
    .len = 5,
    .data = (("hello"))
};

static const char g_braced[8] = { ("world") };

static int sum_va(int base, int a, int b) {
    return base + a * 10 + b * 100;
}

#define CALL_VA(base, ...) sum_va(base, ##__VA_ARGS__)
#define CALL_ONE(base, ...) helper_one(base, ##__VA_ARGS__)

static int helper_one(int x) { return x * 7; }

/* Exact pattern from CPython Modules/timemodule.c init_timezone():
 * short-circuit range checks with large constants (>31) that trigger ARM64 CCMP fusion */
#define MAX_TZ (48 * 3600)

static int check_tz_range(long a, long b, volatile long *sink) {
    /* Force live values & register pressure before the CCMP range check */
    long x = -a;
    long y = -b;
    *sink = a + b;
    if (x < -MAX_TZ || x > MAX_TZ || y < -MAX_TZ || y > MAX_TZ) {
        return -1;
    }
    return (int)(x + y);
}

static int check_tz_shared_const(long a, long b) {
    long k = 172800L;
    if (a < -k || a > k) {
        return -10;
    }
    if (b < -k || b > k) {
        return -20;
    }
    return (int)(a + b + k);
}

/* Regression for WASM32 IR_LOAD expression-tree inliner deferring a load past an
 * intervening store when its sole consumer is itself an inlined pure expression. */
static int load_then_overwrite(int *p, int *q) {
    int old = *p;
    int next = (old + 17) * 3;
    *p = 0;
    *q = next;
    return *q;
}

int main(void) {
    /* 1. Parenthesized string literal initializers */
    if (g_name.len != 8 || memcmp(g_name.data, "__name__", 9) != 0) {
        printf("FAIL 1a: '%s'\n", (const char *)g_name.data);
        return 1;
    }
    if (g_nested.len != 5 || memcmp(g_nested.data, "hello", 6) != 0) {
        printf("FAIL 1b\n");
        return 2;
    }
    if (strcmp(g_braced, "world") != 0) {
        printf("FAIL 1c\n");
        return 3;
    }
    char local_arr[8] = ("local");
    if (strcmp(local_arr, "local") != 0) {
        printf("FAIL 1d\n");
        return 4;
    }

    /* 2. GNU , ##__VA_ARGS__ (empty and non-empty) */
    int v1 = CALL_VA(3, 4, 5);
    int v2 = CALL_ONE(6);
    if (v1 != 543 || v2 != 42) {
        printf("FAIL 2: v1=%d v2=%d\n", v1, v2);
        return 5;
    }

    /* 3. ARM64 CCMP large-constant range checks */
    volatile long sink = 0;
    int r1 = check_tz_range(-28800L, -25200L, &sink);
    int r2 = check_tz_range(28800L, 25200L, &sink);
    int r3 = check_tz_range(-200000L, 0L, &sink);
    int r4 = check_tz_range(0L, 200000L, &sink);
    int r5 = check_tz_shared_const(28800L, 25200L);
    int r6 = check_tz_shared_const(28800L, 200000L);
    if (r1 != 54000 || r2 != -54000 || r3 != -1 || r4 != -1 ||
        r5 != 226800 || r6 != -20) {
        printf("FAIL 3: %d %d %d %d %d %d\n", r1, r2, r3, r4, r5, r6);
        return 6;
    }

    /* 4. Standard limits.h sanity + C11 signedness of '\x80' matching `char` (CPython _pickle.c) */
    if (CHAR_BIT != 8 || INT_MAX != 2147483647) {
        printf("FAIL 4\n");
        return 7;
    }
    enum { PK_PROTO = '\x80', PK_STOP = '.' };
    char raw_op = (char)0x80;
    int pk_hit = 0;
    switch (raw_op) {
        case PK_PROTO: pk_hit = 1; break;
        case PK_STOP:  pk_hit = 2; break;
        default:       pk_hit = 0; break;
    }
    if (pk_hit != 1) {
        printf("FAIL 5: pk_hit=%d raw=%d enum=%d\n", pk_hit, (int)raw_op, (int)PK_PROTO);
        return 8;
    }

    int slot_p = 10, slot_q = 0;
    int lw = load_then_overwrite(&slot_p, &slot_q);
    if (lw != 81 || slot_p != 0 || slot_q != 81) {
        printf("FAIL 6: lw=%d p=%d q=%d\n", lw, slot_p, slot_q);
        return 9;
    }

    /* 7. GNU statement expression under __extension__ (glibc <bits/cpu-set.h> CPU_ISSET_S) */
    int se = (__extension__ ({ int tmp = slot_q + 9; tmp * 2; }));
    if (se != 180) {
        printf("FAIL 7: se=%d\n", se);
        return 10;
    }

    printf("56_cpython_oss_regressions: OK (%s %d %d %d)\n",
           (const char *)g_name.data, v1, r1, r5);
    return 0;
}
