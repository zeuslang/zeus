#include <stdlib.h>
#include <string.h>

static void copy_buf(unsigned char *__counted_by(dst_n) dst, size_t dst_n,
                     const unsigned char *__counted_by(src_n) src, size_t src_n,
                     size_t len) {
    (void)dst_n;
    (void)src_n;
    memcpy(dst, src, len);
}

int main(void) {
    unsigned char *_Owned _Nullable dst = (unsigned char *)calloc(8u, 1u);
    unsigned char *_Owned _Nullable src = (unsigned char *)calloc(32u, 1u);
    if (dst == NULL || src == NULL) {
        free(dst);
        free(src);
        return 0;
    }
    volatile size_t n = 16u;
    copy_buf(dst, 8u, src, 32u, n);
    free(dst);
    free(src);
    return 0;
}
