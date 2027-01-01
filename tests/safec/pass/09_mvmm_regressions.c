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
#include <arpa/inet.h>
#include <dirent.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <libkern/OSByteOrder.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/mount.h>
#endif

/* ZEUS-020: out-parameter populating local __counted_by_or_null(n) + count */
static int alloc_buf_020(
    uint8_t *_Owned __counted_by_or_null(*out_len) _Nullable *__single out_buf,
    size_t *__single out_len) {
    if (*out_buf != NULL) { free(_Take(*out_buf)); }
    uint8_t *_Owned _Nullable p = (uint8_t *)malloc(128u);
    if (!p) { return -1; }
    p[0] = 7u;
    p[127] = 9u;
    _Set(*out_buf, *out_len, _Take(p), 128u);
    return 0;
}

static uint32_t consume_020(const uint8_t *__counted_by(len) buf, size_t len) {
    if (len < 128u) { return 0u; }
    return (uint32_t)buf[0] + (uint32_t)buf[127];
}

/* ZEUS-018: __bounds_proven while (i + 1u < len) with step 2 */
__bounds_proven
static uint32_t sum16_018(const uint8_t *__counted_by(len) data, size_t len) {
    uint32_t s = 0u;
    size_t i = 0u;
    while (i + 1u < len) {
        s += ((uint32_t)data[i] << 8u) | (uint32_t)data[i + 1u];
        i += 2u;
    }
    return s;
}

/* ZEUS-023: __bounds_proven off > len || N > len - off guard form */
__bounds_proven
static uint32_t rd_u32_023(const uint8_t *__counted_by(len) b, size_t len, size_t off) {
    if (off > len || 4u > len - off) { return 0u; }
    return (uint32_t)b[off] | ((uint32_t)b[off + 3u] << 24u);
}

/* ZEUS-027: *out = _Take(p) on _Owned struct pointer out-param after NULL guard */
typedef struct OwnedObj027 {
    int *_Owned _Nullable inner;
    int tag;
} OwnedObj027;

static int make_obj_027(OwnedObj027 *_Owned _Nullable *__single out) {
    if (*out != NULL) { return -1; }
    OwnedObj027 *_Owned _Nullable p = (OwnedObj027 *)calloc(1u, sizeof(OwnedObj027));
    if (!p) { return -1; }
    p->tag = 99;
    *out = _Take(p);
    return 0;
}

static void free_obj_027(OwnedObj027 *_Owned _Nullable obj) {
    if (obj != NULL) {
        if (obj->inner != NULL) { free(_Take(obj->inner)); }
        free(obj);
    }
}

/* ZEUS-032 item 2: ternary && / || nullability narrowing */
typedef struct Node032 {
    int f;
} Node032;

static int ternary_narrow_032(const Node032 *_Nullable p) {
    int a = (p != NULL && p->f != 0) ? p->f : -1;
    int b = (p == NULL || p->f == 0) ? -2 : p->f;
    return a + b;
}

/* ZEUS-024: suppressed [SC0001] inside __unsafe must not emit orphaned note: */
typedef struct Box024 {
    int *_Owned _Nullable a;
} Box024;

static void touch_box_024(Box024 *__single bx) {
    int *_Owned _Nullable tmp = _Take(bx->a);
    bx->a = _Take(tmp);
}
static int read_int_024(const int *__single x) { return *x; }

static int unsafe_no_orphan_note_024(Box024 *__single bx) {
    if (bx->a == NULL) { return 0; }
    int *p = bx->a;
    touch_box_024(bx);
    int r = 0;
    __unsafe {
        r = read_int_024(p);
    }
    return r;
}

/* ZEUS-022: >256 local variables in a single Safe C function (300 locals) */
#define DECL_10(base) \
    int v_##base##_0 = x + 0; int v_##base##_1 = x + 1; int v_##base##_2 = x + 2; \
    int v_##base##_3 = x + 3; int v_##base##_4 = x + 4; int v_##base##_5 = x + 5; \
    int v_##base##_6 = x + 6; int v_##base##_7 = x + 7; int v_##base##_8 = x + 8; \
    int v_##base##_9 = x + 9; \
    acc += v_##base##_0 + v_##base##_1 + v_##base##_2 + v_##base##_3 + v_##base##_4 + \
           v_##base##_5 + v_##base##_6 + v_##base##_7 + v_##base##_8 + v_##base##_9;

static int many_locals_022(int x) {
    int acc = 0;
    DECL_10(00) DECL_10(01) DECL_10(02) DECL_10(03) DECL_10(04)
    DECL_10(05) DECL_10(06) DECL_10(07) DECL_10(08) DECL_10(09)
    DECL_10(10) DECL_10(11) DECL_10(12) DECL_10(13) DECL_10(14)
    DECL_10(15) DECL_10(16) DECL_10(17) DECL_10(18) DECL_10(19)
    DECL_10(20) DECL_10(21) DECL_10(22) DECL_10(23) DECL_10(24)
    DECL_10(25) DECL_10(26) DECL_10(27) DECL_10(28) DECL_10(29)
    return acc;
}

/* ZEUS-014, 015, 019, 021, 029: macOS / POSIX built-in SDK contracts */
#if defined(__APPLE__) || defined(__linux__)
static int accept_null_015(int fd) { return accept(fd, NULL, NULL); }
static void fdopendir_021(int fd) {
    DIR *_Owned_by(closedir) _Nullable dp = fdopendir(fd);
    if (dp != NULL) { closedir(dp); }
}
static int posix_fs_021(int fd, int dfd, const struct timespec *__counted_by(2) ts) {
    int r = futimens(fd, ts);
    r += renameat(dfd, "a", dfd, "b");
    return r;
}
#endif

#if defined(__APPLE__)
static uint64_t swap64_014(uint64_t x) { return OSSwapInt64(OSSwapInt64(x)); }
static int darwin_syscalls_021_029(int fd, struct statfs *__single sfs,
                                   const void *__single addr, char *__single vec,
                                   uid_t *__single uid, gid_t *__single gid) {
    int r = 0;
    r += pthread_setname_np("zeus_sc");
    r += fstatfs(fd, sfs);
    r += clonefile("/nonexistent_zeus_a", "/nonexistent_zeus_b", 0u);
    r += mincore(addr, 0u, vec);
    r += getpeereid(fd, uid, gid);
    return r;
}
#endif

int main(void) {
    /* ZEUS-020 */
    size_t n = 0u;
    uint8_t *_Owned __counted_by_or_null(n) _Nullable p = NULL;
    if (alloc_buf_020(&p, &n) != 0) {
        if (p != NULL) { free(p); }
        return 1;
    }
    uint32_t c20 = (p != NULL) ? consume_020(p, n) : 0u;
    if (p != NULL) { free(p); }

    /* ZEUS-018 & ZEUS-023 */
    uint8_t bytes[6] = { 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u };
    uint32_t s18 = sum16_018(bytes, 6u);
    uint32_t r23 = rd_u32_023(bytes, 6u, 1u);

    /* ZEUS-027 */
    OwnedObj027 *_Owned _Nullable obj = NULL;
    int rc27 = make_obj_027(&obj);
    int tag27 = (obj != NULL) ? obj->tag : -1;
    free_obj_027(_Take(obj));

    /* ZEUS-032 item 2 */
    Node032 nd = { 17 };
    int t32a = ternary_narrow_032(&nd);
    int t32b = ternary_narrow_032(NULL);

    /* ZEUS-024 */
    Box024 bx = { NULL };
    bx.a = (int *)malloc(sizeof(int));
    int r24 = 0;
    if (bx.a != NULL) {
        *bx.a = 55;
        r24 = unsafe_no_orphan_note_024(&bx);
        free(_Take(bx.a));
    }

    /* ZEUS-022 */
    int r22 = many_locals_022(1);

    /* ZEUS-014, 015, 019, 021, 029 */
    int tok = (time(NULL) >= 0) ? 1 : 0;
    uint32_t sw = 0x1234u + 0x12345678u;
#if defined(__APPLE__) || defined(__linux__)
    (void)accept_null_015;
    (void)fdopendir_021;
    (void)posix_fs_021;
    sw = (uint32_t)htons(ntohs(0x1234u)) + htonl(ntohl(0x12345678u));
#endif
#if defined(__APPLE__)
    (void)darwin_syscalls_021_029;
    if (swap64_014(0x0123456789abcdefULL) != 0x0123456789abcdefULL) { return 2; }
#endif

    printf("c20=%u s18=%u r23=%u rc27=%d tag27=%d t32=%d,%d r24=%d r22=%d tok=%d sw=%u\n",
           c20, s18, r23, rc27, tag27, t32a, t32b, r24, r22, tok, sw);
    return 0;
}
