#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef __ZEUS_WASI_P2__
#error test_wasi_p2.c requires -mwasi-p2 / --wasi=p2
#endif

/* Custom Component-Model-style WASM host import */
extern int64_t host_mix_hash(int64_t a, int64_t b)
    __attribute__((import_module("zeus:test/host@0.1.0"), import_name("mix-hash")));

/* Custom Component-Model-style WASM guest export (even on a static function!) */
__attribute__((export_name("zeus:test/guest@0.1.0#eval")))
static int64_t guest_eval_impl(int64_t x, int64_t y) {
    return host_mix_hash(x * 3 + 1, y * 5 + 2);
}

int main(int argc, char **argv) {
    /* Verify taking address of an imported function (&host_mix_hash) works via call_indirect! */
    int64_t (*volatile fn_ptr)(int64_t, int64_t) = &host_mix_hash;
    int64_t h = guest_eval_impl(10, 20);
    int64_t h_ind = fn_ptr(31, 102);

    /* Verify WASI P2 >4096-byte chunking & cached stdout handle */
    char big[5000];
    memset(big, 'Z', sizeof(big));
    size_t nw = fwrite(big, 1u, sizeof(big), stdout);
    fputc('\n', stdout);

    clock_t c0 = clock();
    time_t t0 = time((time_t *)0);
    printf("wasip2: ptr=%zu argc=%d", sizeof(void *), argc);
    for (int i = 0; i < argc; i++) {
        printf(" arg%d=%s", i, argv[i]);
    }
    printf(" hash=%lld ind=%d nw=%zu clk=%d tm=%d\n",
           (long long)h, (h_ind == h) ? 1 : 0, nw, (c0 > 0) ? 1 : 0, (t0 >= 0) ? 1 : 0);
    return (h == 102031 + (10 * 3 + 1) * 31 + (20 * 5 + 2) &&
            h_ind == h && nw == sizeof(big) && c0 > 0 && argc >= 2) ? 0 : 1;
}
