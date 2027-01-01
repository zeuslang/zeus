#include "zeus.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

static void silent_diag(const ZeusDiag *d, void *ud) {
    (void)d;
    (void)ud;
}

static const ZeusTargetKind k_targets[] = {
    ZEUS_TARGET_ARM64_DARWIN,
    ZEUS_TARGET_X86_64_DARWIN,
    ZEUS_TARGET_ARM64_LINUX,
    ZEUS_TARGET_ARM64_WINDOWS,
    ZEUS_TARGET_WASM32
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2u || size > 16384u) { return 0; }

    uint8_t cfg = data[0];
    const char *src = (const char *)(data + 1u);
    size_t src_len = size - 1u;

    ZeusTargetKind tgt = k_targets[cfg % (sizeof(k_targets) / sizeof(k_targets[0]))];
    ZeusOptLevel opt = (ZeusOptLevel)((cfg >> 3) % 3u);
    ZeusSafeCBoundsMode bm = ((cfg & 0x20u) != 0u)
                                ? ZEUS_SAFEC_BOUNDS_PROVEN
                                : ZEUS_SAFEC_BOUNDS_RUNTIME;
    bool dbg = ((cfg & 0x40u) != 0u);

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 0; }
    zeus_set_diag_cb(ctx, silent_diag, NULL);
    (void)zeus_set_target(ctx, tgt);
    (void)zeus_set_opt_level(ctx, opt);
    zeus_set_debug_info(ctx, dbg);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, bm);
    zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);

    if (zeus_compile_string(ctx, "<libfuzz_safec>", src, src_len) == ZEUS_OK) {
        (void)zeus_emit_object_file(ctx, "/dev/null");
    }
    zeus_free(ctx);
    return 0;
}
