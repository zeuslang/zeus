#include "zeus.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

static void silent_diag(const ZeusDiag *d, void *ud) {
    (void)d;
    (void)ud;
}

static const ZeusTargetKind k_targets[] = {
    ZEUS_TARGET_ARM64_DARWIN,
    ZEUS_TARGET_X86_64_DARWIN,
    ZEUS_TARGET_ARM64_LINUX,
    ZEUS_TARGET_X86_64_LINUX,
    ZEUS_TARGET_ARM64_WINDOWS,
    ZEUS_TARGET_X86_64_WINDOWS
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2u || size > 65536u) { return 0; }

    uint8_t cfg = data[0];
    const uint8_t *payload = data + 1u;
    size_t plen = size - 1u;

    ZeusTargetKind tgt = k_targets[cfg % (sizeof(k_targets) / sizeof(k_targets[0]))];
    uint32_t flags = ZEUS_LINK_NONE;
    if ((cfg & 0x10u) != 0u) { flags |= ZEUS_LINK_GC_SECTIONS; }
    if ((cfg & 0x20u) != 0u) { flags |= ZEUS_LINK_SHARED; }

    char in_path[128];
    char out_path[128];
    unsigned long pid = (unsigned long)getpid();
    (void)snprintf(in_path, sizeof(in_path), "/tmp/zeus_lf_in_%lu.o", pid);
    (void)snprintf(out_path, sizeof(out_path), "/tmp/zeus_lf_out_%lu.bin", pid);

    FILE *f = fopen(in_path, "wb");
    if (f == NULL) { return 0; }
    if (plen > 0u) { (void)fwrite(payload, 1u, plen, f); }
    (void)fclose(f);

    ZeusContext *ctx = zeus_new();
    if (ctx != NULL) {
        zeus_set_diag_cb(ctx, silent_diag, NULL);
        (void)zeus_set_target(ctx, tgt);
        const char *ins[1] = { in_path };
        (void)zeus_link_output(ctx, out_path, ins, 1u, NULL, 0u, flags);
        zeus_free(ctx);
    }

    (void)remove(in_path);
    (void)remove(out_path);
    return 0;
}
