#include <stdlib.h>
#include <string.h>

static int cmp_buf(const unsigned char *__counted_by(n) sig, size_t n) {
    unsigned char digest[20] = {0};
    (void)n;
    return memcmp(digest, sig, sizeof(digest)) == 0;
}

int main(void) {
    unsigned char *_Owned _Nullable sig = (unsigned char *)calloc(4u, 1u);
    if (sig == NULL) { return 0; }
    int r = cmp_buf(sig, 4u);
    free(sig);
    return r;
}
