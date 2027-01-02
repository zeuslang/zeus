/* Safe C upstream #580 / #581 interoperability verification:
 *   - Leading and trailing _Pre() / _Post() contract positions
 *   - __has_attribute(safec_pre / safec_post / safec_lock_rank / require_explicit_initialization)
 *   - Clang require_explicit_initialization (GNU & [[clang::...]]) alias for _Must_init
 *   - 1-arg _Owned_by(dtor) on pointers AND 2-arg _Owned_by(dtor, sentinel) on integers
 */
#include <safec.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(__ZEUS__)
#if !__has_attribute(safec_pre) || !__has_attribute(safec_post) || \
    !__has_attribute(safec_lock_rank) || !__has_attribute(require_explicit_initialization) || \
    !__has_attribute(acquired_before) || !__has_attribute(acquired_after) || \
    !__has_attribute(locks_excluded)
#error "expected Safe C attributes to be reported by __has_attribute"
#endif
#endif

/* Leading and trailing _Pre/_Post */
_Pre(n > 0) _Post(0 <= _Result && _Result < n)
static int clamp_leading(int x, int n) {
    if (x < 0) { return 0; }
    if (x >= n) { return n - 1; }
    return x;
}

static int clamp_trailing(int x, int n) _Pre(n > 0) _Post(0 <= _Result && _Result < n);
static int clamp_trailing(int x, int n) {
    if (x < 0) { return 0; }
    if (x >= n) { return n - 1; }
    return x;
}

/* Clang require_explicit_initialization aliases (GNU + [[clang::...]]) */
struct ReqGnu {
#if defined(__ZEUS__) || (defined(__has_attribute) && __has_attribute(require_explicit_initialization))
    int id __attribute__((require_explicit_initialization));
#else
    int id;
#endif
    int opt;
};

struct ReqC23 {
#if defined(__ZEUS__)
    [[clang::require_explicit_initialization]] int code;
#else
    int code;
#endif
    int opt;
};

/* 1-arg _Owned_by(dtor) for pointers AND 2-arg _Owned_by(dtor, sentinel) for integer handles */
static _Atomic int g_closed_sum = 0;

static void close_fd_handle(int fd) {
    g_closed_sum += fd;
}

static void free_int_ptr(int *_Owned_by(free_int_ptr) _Nullable p) {
    if (p != NULL) {
        __unsafe { free(p); }
    }
}

typedef int _Owned_by(close_fd_handle, -1) CompatFd;

static int _Owned_by(close_fd_handle, -1) open_compat_fd(int v) {
    return v;
}

struct FdHolder {
    int _Owned_by(close_fd_handle, -1) fd;
};

static void consume_compat_fd(int _Owned_by(close_fd_handle, -1) fd) {
    if (fd >= 0) {
        close_fd_handle(fd);
    }
}

int main(void) {
    int arr[4] = { 10, 20, 30, 40 };
    int a = arr[clamp_leading(99, 4)];
    int b = arr[clamp_trailing(-5, 4)];

    struct ReqGnu rg = { .id = 7 };
    struct ReqC23 rc = { .code = 9 };

    int _Owned_by(close_fd_handle, -1) fd1 = open_compat_fd(5);
    CompatFd fd2 = 6;
    struct FdHolder holder = { -1 };
    holder.fd = open_compat_fd(8);

    consume_compat_fd(_Take_handle(fd1, -1));
    close_fd_handle(_Take_handle(fd2, -1));
    if (holder.fd >= 0) {
        close_fd_handle(_Take_handle(holder.fd, -1));
    }
    holder.fd = -1;

    int *_Owned_by(free_int_ptr) _Nullable p = NULL;
    free_int_ptr(_Take(p));

    printf("%d\n", a + b + rg.id + rc.code + g_closed_sum);
    return 0;
}
