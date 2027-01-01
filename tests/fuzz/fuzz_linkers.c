/* Deep adversarial binary fuzzer for ZEUS built-in linkers & archiver:
 * - macho_link (ARM64 + x86_64 Mach-O .o, BSD/GNU/thin .a, .tbd v4/v5, -g, -flto)
 * - elf_link   (ARM64 + x86_64 + RISCV64 ELF64 .o, .a, TLS, weak, ctors, -g, -flto)
 * - pe_link    (ARM64 + x86_64 COFF64 .obj, .lib/.a, TLS, ctors, -flto)
 * - ar         (zeus_ar_create on mutated .o inputs, GNU & BSD styles)
 *
 * Runs under ASan + UBSan: must achieve 0 crashes, 0 OOB, 0 UB, 0 leaks. */

#include "core/arena.h"
#include "core/diag.h"
#include "link/ar.h"
#include "link/macho_link.h"
#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static void silent_diag(const ZeusDiag *d, void *ud) {
    (void)d;
    (void)ud;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    rewind(f);
    if (sz < 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[(size_t)sz] = 0u;
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) { return; }
    if (len > 0u) { (void)fwrite(buf, 1u, len, f); }
    (void)fclose(f);
}

static bool build_seed_obj(ZeusTargetKind tgt, const char *src, const char *out_path,
                           bool with_debug, bool with_lto) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return false; }
    zeus_set_diag_cb(ctx, silent_diag, NULL);
    zeus_set_opt_level(ctx, ZEUS_OPT_O1);
    if (with_debug) { zeus_set_debug_info(ctx, true); }
    if (with_lto) { zeus_set_lto(ctx, true); }
    bool ok = (zeus_set_target(ctx, tgt) == ZEUS_OK &&
               zeus_compile_string(ctx, "seed.c", src, strlen(src)) == ZEUS_OK &&
               zeus_emit_object_file(ctx, out_path) == ZEUS_OK);
    zeus_free(ctx);
    return ok;
}

static void mutate_object_buf(uint8_t *mut_buf, size_t max_cap, const uint8_t *seed_buf,
                              size_t seed_len, int mode, size_t *out_len) {
    size_t len = 0u;
    if (mode == 0) {
        /* Random truncation of valid object */
        len = (size_t)(xorshift64() % (seed_len + 1u));
        if (len > 0u) { memcpy(mut_buf, seed_buf, len); }
    } else if (mode == 1) {
        /* 1..12 random bit flips inside valid object */
        len = seed_len;
        memcpy(mut_buf, seed_buf, len);
        int nflips = 1 + (int)(xorshift64() % 12u);
        for (int k = 0; k < nflips && len > 0u; k++) {
            size_t pos = (size_t)(xorshift64() % len);
            mut_buf[pos] ^= (uint8_t)(1u << (xorshift64() & 7u));
        }
    } else if (mode == 2) {
        /* 32-bit boundary smash (0, 1, 3, 71, 0x7fffffff, 0xfffffffe, 0xffffffff, 0x10000000) */
        static const uint32_t k_evil32[8] = {
            0u, 1u, 3u, 71u, 0x10000000u, 0x7fffffffu, 0xfffffffeu, 0xffffffffu
        };
        len = seed_len;
        memcpy(mut_buf, seed_buf, len);
        int nmut = 1 + (int)(xorshift64() % 4u);
        for (int k = 0; k < nmut && len >= 4u; k++) {
            size_t pos = (size_t)(xorshift64() % (len - 3u));
            uint32_t v = k_evil32[xorshift64() % 8u];
            mut_buf[pos + 0u] = (uint8_t)(v & 0xffu);
            mut_buf[pos + 1u] = (uint8_t)((v >> 8) & 0xffu);
            mut_buf[pos + 2u] = (uint8_t)((v >> 16) & 0xffu);
            mut_buf[pos + 3u] = (uint8_t)((v >> 24) & 0xffu);
        }
    } else if (mode == 3) {
        /* 64-bit wraparound & non-pow2 boundary smash (targets offset+width wrap, sh_addralign, bss) */
        static const uint64_t k_evil64[8] = {
            0u, 3u, 6u, UINT64_C(0x7fffffffffffffff), UINT64_C(0x8000000000000000),
            UINT64_C(0xfffffffffffffffc), UINT64_C(0xfffffffffffffffe), UINT64_C(0xffffffffffffffff)
        };
        len = seed_len;
        memcpy(mut_buf, seed_buf, len);
        int nmut = 1 + (int)(xorshift64() % 3u);
        for (int k = 0; k < nmut && len >= 8u; k++) {
            size_t pos = (size_t)(xorshift64() % (len - 7u));
            uint64_t v = k_evil64[xorshift64() % 8u];
            for (size_t b = 0u; b < 8u; b++) {
                mut_buf[pos + b] = (uint8_t)((v >> (b * 8u)) & 0xffu);
            }
        }
    } else if (mode == 4) {
        /* Corrupt BSD/GNU/thin archive wrapper with non-NUL numeric fields & extreme sizes */
        static const char *const k_ar_templates[5] = {
            "!<arch>\n#1/99999999999990           0     0     644     256       `\n",
            "!<arch>\n/9999999999999990           0     0     644     9999999999`\n",
            "!<arch>\n//              0           0     0     644     32        `\nlongname_no_nul_0123456789abcdef",
            "!<thin>\n/0              0           0     0     644     128       `\n",
            "!<arch>\n#1/16           0           0     0     644     12        `\nabcdef012345"
        };
        const char *tpl = k_ar_templates[xorshift64() % 5u];
        size_t hlen = strlen(tpl);
        if (hlen > max_cap) { hlen = max_cap; }
        memcpy(mut_buf, tpl, hlen);
        size_t extra = (size_t)(xorshift64() % 256u);
        if (hlen + extra > max_cap) { extra = max_cap - hlen; }
        for (size_t k = 0u; k < extra; k++) {
            mut_buf[hlen + k] = (uint8_t)(xorshift64() & 0xffu);
        }
        len = hlen + extra;
    } else if (mode == 5) {
        /* Smash trailing/middle byte run (e.g. non-NUL string tables, reloc tables) */
        len = seed_len;
        memcpy(mut_buf, seed_buf, len);
        if (len > 16u) {
            size_t pos = (size_t)(xorshift64() % (len - 16u));
            size_t run = 1u + (size_t)(xorshift64() % 64u);
            if (pos + run > len) { run = len - pos; }
            uint8_t fill = (xorshift64() & 1u) ? (uint8_t)'A' : (uint8_t)0xffu;
            memset(mut_buf + pos, fill, run);
        }
    } else {
        /* Pure random bytes (0..511B) */
        len = (size_t)(xorshift64() % 512u);
        if (len > max_cap) { len = max_cap; }
        for (size_t k = 0u; k < len; k++) {
            mut_buf[k] = (uint8_t)(xorshift64() & 0xffu);
        }
    }
    *out_len = len;
}

static void fuzz_tbd_parser(int iters) {
    static const char k_tbd_v4[] =
        "--- !tapi-tbd\n"
        "tbd-version: 4\n"
        "targets: [ arm64-macos, x86_64-macos ]\n"
        "install-name: '/usr/lib/libSystem.B.dylib'\n"
        "exports:\n"
        "  - targets: [ arm64-macos ]\n"
        "    symbols: [ _printf, _malloc, _free, _exit ]\n"
        "...\n";
    static const char k_tbd_v5[] =
        "{\"tapi_tbd_version\":5,\"main_library\":{\"install_names\":[{\"name\":\"/usr/lib/libSystem.B.dylib\"}],"
        "\"exported_symbols\":[{\"data\":{\"global\":[\"_printf\",\"_malloc\",\"_free\"]}}]}}";

    uint8_t buf[1024];
    char iname[256];
    uint32_t sc = 0u;
    for (int it = 0; it < iters; it++) {
        const char *seed = (it & 1) ? k_tbd_v4 : k_tbd_v5;
        size_t slen = strlen(seed);
        size_t len = 0u;
        mutate_object_buf(buf, sizeof(buf), (const uint8_t *)seed, slen, it % 7, &len);
        memset(iname, 0, sizeof(iname));
        sc = 0u;
        (void)zeus_macho_parse_tbd(buf, len, iname, sizeof(iname), &sc);
    }
    printf("[fuzz_linkers] macho .tbd v4/v5 parser: %d hostile inputs survived cleanly\n", iters);
}

static void fuzz_target_linker(ZeusTargetKind tgt, const char *label, int iters) {
    /* Rich seed exercising text, rodata, data, bss, TLS, weak syms, ctors, external calls, relocs */
    static const char k_main_src[] =
        "extern int lib_compute(int x);\n"
        "extern int lib_global;\n"
        "static _Thread_local int g_tls_main = 11;\n"
        "static int g_bss_main[8];\n"
        "int main(void) { return lib_compute(g_tls_main + lib_global + g_bss_main[0]); }\n";

    static const char k_lib_src[] =
        "static _Thread_local int g_tls_a = 5;\n"
        "static _Thread_local int g_tls_b;\n"
        "int lib_global = 42;\n"
        "static int g_bss[16];\n"
        "static const char g_msg[] = \"zeus-fuzz-seed\";\n"
        "static void __attribute__((constructor)) lib_ctor(void) { g_bss[0] = 3; }\n"
        "int __attribute__((weak)) weak_fn(int x) { return x + 1; }\n"
        "int lib_compute(int x) {\n"
        "    int (*fp)(int) = weak_fn;\n"
        "    return fp(x) + g_tls_a + g_tls_b + g_bss[0] + (int)g_msg[0];\n"
        "}\n";

    const char *main_path = "/tmp/zeus_fuzz_link_main.o";
    const char *seed_o_path = "/tmp/zeus_fuzz_link_seed.o";
    const char *seed_dbg_path = "/tmp/zeus_fuzz_link_seed_dbg.o";
    const char *seed_lto_path = "/tmp/zeus_fuzz_link_seed_lto.o";
    const char *seed_ar_gnu_path = "/tmp/zeus_fuzz_link_seed_gnu.a";
    const char *seed_ar_bsd_path = "/tmp/zeus_fuzz_link_seed_bsd.a";
    const char *mut_o_path = "/tmp/zeus_fuzz_link_mut.o";
    const char *mut_a_path = "/tmp/zeus_fuzz_link_mut.a";
    const char *ar_out_path = "/tmp/zeus_fuzz_link_ar_out.a";
    const char *out_path = "/tmp/zeus_fuzz_link_out.bin";

    if (!build_seed_obj(tgt, k_main_src, main_path, false, false) ||
        !build_seed_obj(tgt, k_lib_src, seed_o_path, false, false) ||
        !build_seed_obj(tgt, k_lib_src, seed_dbg_path, true, false) ||
        !build_seed_obj(tgt, k_lib_src, seed_lto_path, false, true)) {
        fprintf(stderr, "fuzz_linkers: failed building seeds for %s\n", label);
        exit(1);
    }

    /* Build real GNU and BSD .a archive seeds containing seed_o_path */
    {
        ZeusArena ar_arena;
        zeus_arena_init(&ar_arena, 65536u);
        ZeusDiagList diags;
        zeus_diag_init(&diags, &ar_arena);
        const char *mems[1] = { seed_o_path };
        ZeusArOptions ao;
        memset(&ao, 0, sizeof(ao));
        ao.out_path = seed_ar_gnu_path;
        ao.member_paths = mems;
        ao.member_count = 1u;
        ao.style = ZEUS_AR_GNU;
        ao.write_symtab = true;
        (void)zeus_ar_create(&ao, &diags);
        ao.out_path = seed_ar_bsd_path;
        ao.style = ZEUS_AR_BSD;
        (void)zeus_ar_create(&ao, &diags);
        zeus_diag_free(&diags);
        zeus_arena_free(&ar_arena);
    }

    size_t seed_lens[5] = {0};
    uint8_t *seeds[5] = {NULL};
    seeds[0] = read_file(seed_o_path, &seed_lens[0]);
    seeds[1] = read_file(seed_dbg_path, &seed_lens[1]);
    seeds[2] = read_file(seed_lto_path, &seed_lens[2]);
    seeds[3] = read_file(seed_ar_gnu_path, &seed_lens[3]);
    seeds[4] = read_file(seed_ar_bsd_path, &seed_lens[4]);

    size_t max_seed = 1024u;
    for (int i = 0; i < 5; i++) {
        if (seeds[i] == NULL || seed_lens[i] == 0u) {
            fprintf(stderr, "fuzz_linkers: missing seed %d for %s\n", i, label);
            exit(1);
        }
        if (seed_lens[i] > max_seed) { max_seed = seed_lens[i]; }
    }

    size_t mut_cap = max_seed + 512u;
    uint8_t *mut_buf = (uint8_t *)malloc(mut_cap);
    if (mut_buf == NULL) { abort(); }

    for (int it = 0; it < iters; it++) {
        int sidx = it % 5;
        int mode = (it / 5) % 7;
        size_t len = 0u;
        mutate_object_buf(mut_buf, mut_cap, seeds[sidx], seed_lens[sidx], mode, &len);

        bool is_ar = (sidx >= 3 || mode == 4);
        const char *mpath = is_ar ? mut_a_path : mut_o_path;
        write_file(mpath, mut_buf, len);

        /* Every 9th iteration, also fuzz zeus_ar_create() on the mutated object! */
        if ((it % 9) == 0 && !is_ar) {
            ZeusArena ar_arena;
            zeus_arena_init(&ar_arena, 65536u);
            ZeusDiagList diags;
            zeus_diag_init(&diags, &ar_arena);
            const char *mems[1] = { mpath };
            ZeusArOptions ao;
            memset(&ao, 0, sizeof(ao));
            ao.out_path = ar_out_path;
            ao.member_paths = mems;
            ao.member_count = 1u;
            ao.style = (it & 1) ? ZEUS_AR_BSD : ZEUS_AR_GNU;
            ao.write_symtab = true;
            (void)zeus_ar_create(&ao, &diags);
            zeus_diag_free(&diags);
            zeus_arena_free(&ar_arena);
        }

        ZeusContext *lctx = zeus_new();
        if (lctx == NULL) { abort(); }
        zeus_set_diag_cb(lctx, silent_diag, NULL);
        (void)zeus_set_target(lctx, tgt);

        /* Alternate single-mutated-input and valid-main + mutated-lib (forces deep reloc/TLS/GC passes!) */
        uint32_t flags = (it & 1) ? ZEUS_LINK_GC_SECTIONS : ZEUS_LINK_NONE;
        if ((it % 7) == 0) { flags |= ZEUS_LINK_SHARED; }
        if ((it % 3) == 0) {
            const char *ins[2] = { main_path, mpath };
            (void)zeus_link_output(lctx, out_path, ins, 2u, NULL, 0u, flags);
        } else {
            const char *ins[1] = { mpath };
            (void)zeus_link_output(lctx, out_path, ins, 1u, NULL, 0u, flags);
        }
        zeus_free(lctx);
    }

    free(mut_buf);
    for (int i = 0; i < 5; i++) { free(seeds[i]); }
    (void)remove(main_path);
    (void)remove(seed_o_path);
    (void)remove(seed_dbg_path);
    (void)remove(seed_lto_path);
    (void)remove(seed_ar_gnu_path);
    (void)remove(seed_ar_bsd_path);
    (void)remove(mut_o_path);
    (void)remove(mut_a_path);
    (void)remove(ar_out_path);
    (void)remove(out_path);
    printf("[fuzz_linkers] %s: %d deep hostile .o/.a/LTO/ar inputs survived cleanly (0 crashes, 0 ASan/UBSan)\n",
           label, iters);
}

int main(int argc, char **argv) {
    int iters = (argc >= 2) ? atoi(argv[1]) : 500;
    if (iters < 35) { iters = 35; }
    fuzz_tbd_parser(iters * 2);
    fuzz_target_linker(ZEUS_TARGET_ARM64_DARWIN, "macho_link (arm64-darwin)", iters);
    fuzz_target_linker(ZEUS_TARGET_X86_64_DARWIN, "macho_link (x86_64-darwin)", iters);
    fuzz_target_linker(ZEUS_TARGET_ARM64_LINUX, "elf_link (arm64-linux)", iters);
    fuzz_target_linker(ZEUS_TARGET_X86_64_LINUX, "elf_link (x86_64-linux)", iters);
    fuzz_target_linker(ZEUS_TARGET_RISCV64_LINUX, "elf_link (riscv64-linux)", iters);
    fuzz_target_linker(ZEUS_TARGET_ARM64_WINDOWS, "pe_link (arm64-windows)", iters);
    fuzz_target_linker(ZEUS_TARGET_X86_64_WINDOWS, "pe_link (x86_64-windows)", iters);
    return 0;
}
