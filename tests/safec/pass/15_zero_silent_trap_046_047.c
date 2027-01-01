#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(__wasi__) && !defined(_WIN32)
#include <netdb.h>
#include <sys/socket.h>
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

/* ZEUS-046 part 1: getaddrinfo(host, NULL, &hints, &res) and getaddrinfo(NULL, serv, ...)
 * must NOT emit an unconditional NT runtime trap when either optional string arg is NULL. */
static int lookup_ipv4_null_serv(const char *__null_terminated host) {
#if defined(__wasi__) || defined(_WIN32)
    return (host != NULL && host[0] != '\0') ? 1 : 0;
#else
    struct addrinfo hints = { 0 };
    hints.ai_family = AF_INET;
    hints.ai_flags = AI_NUMERICHOST;
    struct addrinfo *__single _Nullable res = NULL;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    int found = 0;
    if (rc == 0 && res != NULL) {
        found = 1;
        freeaddrinfo(res);
    }
    return found;
#endif
}

/* ZEUS-046 part 1b: snprintf(NULL, 0, ...) & strtok_r(NULL, ...) accept optional NULL. */
static int check_optional_nulls(void) {
    int n = snprintf(NULL, 0u, "val=%d", 42);
#if defined(__wasi__) || defined(_WIN32)
    int cnt = 3;
#else
    char buf[16] = "a,b,c";
    char *__single _Nullable save = NULL;
    char *__single _Nullable tok = strtok_r(buf, ",", &save);
    int cnt = 0;
    while (tok != NULL) {
        cnt++;
        tok = strtok_r(NULL, ",", &save);
    }
#endif
    return n * 10 + cnt;
}

/* ZEUS-046 part 2: __unsafe suppressing runtime checks (div/shift/bounds) must NOT
 * trigger a false-positive -Wunused-unsafe warning. */
static int runtime_unsafe_used(int a, int b, unsigned s) {
    int q = 0;
    __unsafe {
        q = a / b;
    }
    unsigned r = 0u;
    __unsafe {
        r = 1u << s;
    }
    return q + (int)r;
}

/* Dead branch under if (0) must NOT trigger -Wsafec-always-trap. */
static int dead_trap_no_warn(int x) {
    if (0) {
        int arr[2] = { 1, 2 };
        int *p = arr;
        p += 5;
        return *p;
    }
    return x + 1;
}

/* ZEUS-047: exact-length char[3] = "abc" is valid ISO C11 (no -Wexcess-initializers). */
static int exact_char_init(void) {
    char tag[3] = "abc";
    return (int)tag[0] + (int)tag[1] + (int)tag[2];
}

int main(void) {
    int r1 = lookup_ipv4_null_serv("127.0.0.1");
    int r2 = check_optional_nulls();
    int r3 = runtime_unsafe_used(42, 6, 3u);
    int r4 = dead_trap_no_warn(10);
    int r5 = exact_char_init();
    printf("c851:%d,%d,%d,%d,%d\n", r1, r2, r3, r4, r5);
    return 0;
}
