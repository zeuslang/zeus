/* Safe C positive regression tests for:
 * 1. In-bounds memcpy/memmove/memset/memcmp on counted buffers and heap allocs
 * 2. strnlen() on non-NUL-terminated __counted_by(n) buffers
 * 3. Constant-condition CFG narrowing (if (1) / if (1 && p == NULL))
 * 4. Distinct constant-index chained writes (b[0] = b[1] = b[2] = 'x')
 * 5. Consecutive coupled struct pointer+count assignments (h->ptr = p; h->len = n;)
 */
#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct DynBuf {
    size_t len;
    unsigned char *_Owned _Nullable __counted_by(len) ptr;
};

static int grow_buf(struct DynBuf *b, size_t n) {
    unsigned char *_Owned _Nullable p = (unsigned char *)calloc(n, 1u);
    if (p == NULL) { return 0; }
    if (b->ptr != NULL && b->len <= n) {
        memcpy(p, b->ptr, b->len);
    }
    free(_Take(b->ptr));
    b->ptr = p;
    b->len = n;
    return 1;
}

static size_t bounded_strnlen_sum(const char *__counted_by(n) s, size_t n) {
    return strnlen(s, n);
}

static int const_cond_narrow(const int *_Nullable p) {
    if (1 && p == NULL) { return -1; }
    return *p;
}

static int const_cond_rebind(struct DynBuf *b) {
    if (b->ptr == NULL || b->len < 8u) { return -1; }
    const unsigned char *cursor = b->ptr + 4;
    if (!grow_buf(b, 32u)) { return -1; }
    if (1) {
        if (b->ptr == NULL) { return -1; }
        cursor = b->ptr + 4;
    }
    return (int)cursor[0];
}

int main(void) {
    /* 1. Coupled struct update + in-bounds memcpy/memmove/memset/memcmp */
    struct DynBuf b = {0u, NULL};
    if (!grow_buf(&b, 16u)) {
        free(_Take(b.ptr));
        return 1;
    }
    unsigned char *_Nullable bp = b.ptr;
    if (bp == NULL) {
        free(_Take(b.ptr));
        return 1;
    }
    memset(bp, 0x41, 8u);
    memmove(bp + 4, bp, 4u);
    int eq = (memcmp(bp, bp + 4, 4u) == 0) ? 1 : 0;
    int rebind = const_cond_rebind(&b);
    free(_Take(b.ptr));

    /* 2. strnlen on a non-NUL-terminated 3-byte counted slice */
    char raw[3] = {'a', 'b', 'c'};
    size_t slen = bounded_strnlen_sum(raw, 3u);

    /* 3. Constant-condition null narrowing */
    int v = 42;
    int n1 = const_cond_narrow(&v);
    int n2 = const_cond_narrow(NULL);

    /* 4. Chained constant-index writes */
    char *_Owned _Nullable ch = (char *)calloc(8u, 1u);
    if (ch == NULL) { return 1; }
    ch[0] = ch[1] = ch[2] = 'z';
    int ch_sum = (int)ch[0] + (int)ch[1] + (int)ch[2];
    free(ch);

    printf("reg=%d,%d,%zu,%d,%d,%d\n", eq, rebind, slen, n1, n2, ch_sum);
    return 0;
}
