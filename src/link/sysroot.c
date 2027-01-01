#include "link/sysroot.h"

#include "core/os.h"
#include "link/ar.h"
#include "link/def_import.h"
#include "link/elf_link.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SR_GETPID() zeus_os_getpid()

/* =========================================================================
 * Pure ISO C11 Streaming SHA-256 for Content-Addressed Cache Keys (o/<16-hex>/)
 * ========================================================================= */

typedef struct SrSha256 {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buf_len;
} SrSha256;

static const uint32_t k_sr_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t sr_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sr_sha256_block(SrSha256 *ctx, const uint8_t blk[64]) {
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; i++) {
        w[i] = ((uint32_t)blk[i * 4u] << 24) | ((uint32_t)blk[i * 4u + 1u] << 16) |
               ((uint32_t)blk[i * 4u + 2u] << 8) | (uint32_t)blk[i * 4u + 3u];
    }
    for (uint32_t i = 16u; i < 64u; i++) {
        uint32_t s0 = sr_rotr32(w[i - 15u], 7u) ^ sr_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = sr_rotr32(w[i - 2u], 17u) ^ sr_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (uint32_t i = 0u; i < 64u; i++) {
        uint32_t S1 = sr_rotr32(e, 6u) ^ sr_rotr32(e, 11u) ^ sr_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k_sr_sha256_k[i] + w[i];
        uint32_t S0 = sr_rotr32(a, 2u) ^ sr_rotr32(a, 13u) ^ sr_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sr_sha256_init(SrSha256 *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0u;
    ctx->buf_len = 0u;
}

static void sr_sha256_update(SrSha256 *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0u; i < len; i++) {
        ctx->buf[ctx->buf_len++] = p[i];
        if (ctx->buf_len == 64u) {
            sr_sha256_block(ctx, ctx->buf);
            ctx->bitlen += 512u;
            ctx->buf_len = 0u;
        }
    }
}

static void sr_sha256_hex16(SrSha256 *ctx, char out_hex[17]) {
    ctx->bitlen += (uint64_t)ctx->buf_len * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) { ctx->buf[ctx->buf_len++] = 0u; }
        sr_sha256_block(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 56u) { ctx->buf[ctx->buf_len++] = 0u; }
    for (int i = 7; i >= 0; i--) {
        ctx->buf[ctx->buf_len++] = (uint8_t)(ctx->bitlen >> ((unsigned)i * 8u));
    }
    sr_sha256_block(ctx, ctx->buf);
    static const char k_hex[17] = "0123456789abcdef";
    for (uint32_t i = 0u; i < 2u; i++) {
        uint32_t v = ctx->state[i];
        for (int b = 3; b >= 0; b--) {
            uint8_t byte = (uint8_t)(v >> ((unsigned)b * 8u));
            size_t pos = (size_t)i * 8u + (size_t)(3 - b) * 2u;
            out_hex[pos] = k_hex[byte >> 4];
            out_hex[pos + 1u] = k_hex[byte & 0xfu];
        }
    }
    out_hex[16] = '\0';
}

static void sr_hash_str(SrSha256 *ctx, const char *s) {
    if (s == NULL) { s = ""; }
    sr_sha256_update(ctx, s, strlen(s) + 1u);
}

static bool sr_hash_file(SrSha256 *ctx, const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    uint8_t chunk[4096];
    uint64_t total = 0u;
    for (;;) {
        size_t n = fread(chunk, 1u, sizeof(chunk), fp);
        if (n > 0u) {
            sr_sha256_update(ctx, chunk, n);
            total += (uint64_t)n;
        }
        if (n < sizeof(chunk)) { break; }
    }
    bool io_err = (ferror(fp) != 0);
    (void)fclose(fp);
    if (io_err) { return false; }
    uint8_t sep[8];
    for (unsigned i = 0u; i < 8u; i++) { sep[i] = (uint8_t)(total >> (i * 8u)); }
    sr_sha256_update(ctx, sep, sizeof(sep));
    return true;
}

static void sr_hash_optional_file(SrSha256 *ctx, const char *tag, const char *path) {
    sr_hash_str(ctx, tag);
    if (!sr_hash_file(ctx, path)) {
        sr_hash_str(ctx, "<absent>");
    }
}

typedef struct SrIncludeSet {
    char **paths;
    size_t count;
    size_t cap;
} SrIncludeSet;

static void sr_incset_free(SrIncludeSet *set) {
    if (set == NULL) { return; }
    for (size_t i = 0u; i < set->count; i++) {
        free(set->paths[i]);
    }
    free(set->paths);
    set->paths = NULL;
    set->count = 0u;
    set->cap = 0u;
}

static bool sr_incset_add(SrIncludeSet *set, const char *path) {
    if (set == NULL || path == NULL || path[0] == '\0') { return false; }
    for (size_t i = 0u; i < set->count; i++) {
        if (strcmp(set->paths[i], path) == 0) { return false; }
    }
    if (set->count >= 256u) { return false; }
    if (set->count == set->cap) {
        size_t ncap = (set->cap == 0u) ? 16u : (set->cap * 2u);
        if (ncap > 256u) { ncap = 256u; }
        char **arr = (char **)realloc(set->paths, ncap * sizeof(char *));
        if (arr == NULL) { return false; }
        set->paths = arr;
        set->cap = ncap;
    }
    size_t len = strlen(path);
    char *copy = (char *)malloc(len + 1u);
    if (copy == NULL) { return false; }
    memcpy(copy, path, len + 1u);
    set->paths[set->count++] = copy;
    return true;
}

static bool sr_is_safe_rel_include(const char *rel) {
    if (rel == NULL || rel[0] == '\0') { return false; }
    if (rel[0] == '/' || rel[0] == '\\') { return false; }
    size_t len = strlen(rel);
    if (len >= 512u) { return false; }
    const char *p = rel;
    while (*p != '\0') {
        if (*p == ':') { return false; }
        const char *seg = p;
        while (*p != '\0' && *p != '/' && *p != '\\') { p++; }
        size_t slen = (size_t)(p - seg);
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') { return false; }
        if (*p == '/' || *p == '\\') { p++; }
    }
    return true;
}

static bool sr_join_parent_dir(const char *base_file, const char *rel,
                               char *out, size_t out_cap) {
    if (base_file == NULL || rel == NULL || out == NULL || out_cap == 0u) {
        return false;
    }
    const char *last_sl = NULL;
    for (const char *p = base_file; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') { last_sl = p; }
    }
    if (last_sl == NULL) {
        int n = snprintf(out, out_cap, "%s", rel);
        return n > 0 && (size_t)n < out_cap;
    }
    size_t dlen = (size_t)(last_sl - base_file);
    int n = snprintf(out, out_cap, "%.*s/%s", (int)dlen, base_file, rel);
    return n > 0 && (size_t)n < out_cap;
}

/* Scan one chunk/line of C source, updating multi-line block comment state and
 * extracting a quoted `#include "..."` path when `at_line_start` is true. */
static bool sr_scan_include_line(const char *line, bool at_line_start,
                                 bool *in_block_comment,
                                 char *out_rel, size_t out_cap) {
    const char *p = line;
    bool found = false;

    if (at_line_start) {
        for (;;) {
            if (*in_block_comment) {
                while (*p != '\0') {
                    if (p[0] == '*' && p[1] == '/') {
                        *in_block_comment = false;
                        p += 2;
                        break;
                    }
                    p++;
                }
                if (*in_block_comment) { return false; }
                continue;
            }
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') { p++; }
            if (p[0] == '/' && p[1] == '*') {
                *in_block_comment = true;
                p += 2;
                continue;
            }
            break;
        }

        if (*p == '#') {
            const char *q = p + 1;
            while (*q == ' ' || *q == '\t') { q++; }
            if (strncmp(q, "include", 7u) == 0 &&
                (q[7] == ' ' || q[7] == '\t' || q[7] == '"')) {
                q += 7;
                while (*q == ' ' || *q == '\t') { q++; }
                if (*q == '"') {
                    q++;
                    const char *start = q;
                    while (*q != '\0' && *q != '"' && *q != '\n' && *q != '\r') { q++; }
                    if (*q == '"') {
                        size_t rlen = (size_t)(q - start);
                        if (rlen > 0u && rlen < out_cap) {
                            memcpy(out_rel, start, rlen);
                            out_rel[rlen] = '\0';
                            found = true;
                        }
                        p = q + 1;
                    }
                }
            }
        }
    }

    /* Advance through remainder of chunk to maintain accurate block-comment state. */
    while (*p != '\0') {
        if (*in_block_comment) {
            if (p[0] == '*' && p[1] == '/') {
                *in_block_comment = false;
                p += 2;
            } else {
                p++;
            }
            continue;
        }
        if (p[0] == '/' && p[1] == '/') {
            break;
        }
        if (p[0] == '/' && p[1] == '*') {
            *in_block_comment = true;
            p += 2;
            continue;
        }
        if (*p == '"' || *p == '\'') {
            char quote = *p++;
            while (*p != '\0' && *p != '\n') {
                if (*p == '\\' && p[1] != '\0') {
                    p += 2;
                    continue;
                }
                if (*p == quote) {
                    p++;
                    break;
                }
                p++;
            }
            continue;
        }
        p++;
    }

    return found;
}

static bool sr_hash_source_tree_rec(SrSha256 *ctx, const char *path,
                                    const char *rel_tag,
                                    SrIncludeSet *seen, unsigned depth) {
    if (depth > 8u) { return true; }
    if (!sr_incset_add(seen, path)) { return true; }

    sr_hash_str(ctx, rel_tag);
    if (!sr_hash_file(ctx, path)) {
        if (depth == 0u) { return false; }
        sr_hash_str(ctx, "<missing>");
        return true;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return depth > 0u;
    }

    SrIncludeSet children;
    memset(&children, 0, sizeof(children));
    char line[1024];
    bool in_block_comment = false;
    bool at_line_start = true;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char rel[512];
        if (sr_scan_include_line(line, at_line_start, &in_block_comment, rel, sizeof(rel)) &&
            sr_is_safe_rel_include(rel)) {
            (void)sr_incset_add(&children, rel);
        }
        size_t len = strlen(line);
        at_line_start = (len > 0u && line[len - 1u] == '\n');
    }
    (void)fclose(fp);

    for (size_t i = 0u; i < children.count; i++) {
        char child_path[1280];
        if (sr_join_parent_dir(path, children.paths[i], child_path, sizeof(child_path))) {
            (void)sr_hash_source_tree_rec(ctx, child_path, children.paths[i], seen, depth + 1u);
        }
    }

    sr_incset_free(&children);
    return true;
}

/* Hash `src_path` and every local `#include "..."` dependency (transitively,
 * in deterministic source order, with cycle & depth guards). */
static bool sr_hash_source_tree(SrSha256 *ctx, const char *src_path) {
    SrIncludeSet seen;
    memset(&seen, 0, sizeof(seen));
    bool ok = sr_hash_source_tree_rec(ctx, src_path, "<root>", &seen, 0u);
    sr_incset_free(&seen);
    return ok;
}

/* =========================================================================
 * Helpers (Strict ISO C11 + Minimal POSIX/Win32 stat/mkdir, Zero Globals)
 * ========================================================================= */

static void sr_err(ZeusDiagList *diags, const char *msg, const char *detail) {
    if (diags == NULL) { return; }
    ZeusSourceLoc loc = { detail != NULL ? detail : "<sysroot>", 0u, 0u, 0u, 0u };
    if (detail != NULL) {
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s: %s", msg, detail);
    } else {
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s", msg);
    }
}

static bool sr_file_exists(const char *path) {
    return zeus_os_is_regular_file(path, NULL);
}

static bool sr_cache_hit(const char *out_path) {
    uint64_t sz = 0u;
    if (!zeus_os_is_regular_file(out_path, &sz) || sz < 8u) {
        return false;
    }
    FILE *fp = fopen(out_path, "rb");
    if (fp == NULL) { return false; }
    uint8_t hdr[8];
    size_t n = fread(hdr, 1u, sizeof(hdr), fp);
    (void)fclose(fp);
    if (n < 8u) { return false; }
    /* ELF, Mach-O 64, ar/thin-ar, or COFF (x86_64 0x8664 / arm64 0xaa64) */
    if (hdr[0] == 0x7fu && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') { return true; }
    if (memcmp(hdr, "!<arch>\n", 8u) == 0 || memcmp(hdr, "!<thin>\n", 8u) == 0) { return true; }
    if (hdr[0] == 0xcfu && hdr[1] == 0xfau && hdr[2] == 0xedu && hdr[3] == 0xfeu) { return true; }
    if ((hdr[0] == 0x64u && hdr[1] == 0x86u) || (hdr[0] == 0x64u && hdr[1] == 0xaau)) { return true; }
    return false;
}

static bool sr_atomic_commit(const char *tmp_path, const char *dst_path) {
    if (rename(tmp_path, dst_path) == 0) {
        return true;
    }
#if defined(_WIN32)
    if (sr_cache_hit(dst_path)) {
        (void)remove(tmp_path);
        return true;
    }
    (void)remove(dst_path);
    if (rename(tmp_path, dst_path) == 0) {
        return true;
    }
#else
    if (sr_cache_hit(dst_path)) {
        (void)remove(tmp_path);
        return true;
    }
#endif
    (void)remove(tmp_path);
    return false;
}

static bool sr_make_content_dir(const char *cache_base, const char hex16[17],
                                char *out_dir, size_t out_cap) {
    int n = snprintf(out_dir, out_cap, "%s/o/%s", cache_base, hex16);
    if (n <= 0 || (size_t)n >= out_cap) { return false; }
    return true;
}

static bool sr_mkdir_p(const char *dir) {
    if (dir == NULL || dir[0] == '\0') { return false; }
    char tmp[1024];
    size_t len = strlen(dir);
    if (len >= sizeof(tmp)) { return false; }
    memcpy(tmp, dir, len + 1u);
    while (len > 1u && (tmp[len - 1u] == '/' || tmp[len - 1u] == '\\')) {
        tmp[--len] = '\0';
    }
    for (size_t i = 1u; i < len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char saved = tmp[i];
            tmp[i] = '\0';
            (void)zeus_os_mkdir(tmp);
            tmp[i] = saved;
        }
    }
    if (!zeus_os_mkdir(tmp)) {
        return zeus_os_is_dir(tmp);
    }
    return true;
}

static bool sr_is_valid_sysroot(const char *dir) {
    if (dir == NULL || dir[0] == '\0') { return false; }
    char probe[1024];
    (void)snprintf(probe, sizeof(probe), "%s/rt/zeus_rt.c", dir);
    if (sr_file_exists(probe)) { return true; }
    (void)snprintf(probe, sizeof(probe), "%s/musl/include/stdio.h", dir);
    if (sr_file_exists(probe)) { return true; }
    (void)snprintf(probe, sizeof(probe), "%s/mingw/include/stdio.h", dir);
    if (sr_file_exists(probe)) { return true; }
    (void)snprintf(probe, sizeof(probe), "%s/glibc/include/stdio.h", dir);
    if (sr_file_exists(probe)) { return true; }
    (void)snprintf(probe, sizeof(probe), "%s/darwin/include/stdio.h", dir);
    if (sr_file_exists(probe)) { return true; }
    return false;
}

static const char *sr_target_slug(ZeusTargetKind target, bool is_musl) {
    switch (target) {
        case ZEUS_TARGET_ARM64_LINUX:
            return is_musl ? "arm64-linux-musl" : "arm64-linux";
        case ZEUS_TARGET_X86_64_LINUX:
            return is_musl ? "x86_64-linux-musl" : "x86_64-linux";
        case ZEUS_TARGET_RISCV64_LINUX:
            return is_musl ? "riscv64-linux-musl" : "riscv64-linux";
        case ZEUS_TARGET_ARM64_WINDOWS:
            return "arm64-windows";
        case ZEUS_TARGET_X86_64_WINDOWS:
            return "x86_64-windows";
        case ZEUS_TARGET_ARM64_DARWIN:
            return "arm64-darwin";
        case ZEUS_TARGET_X86_64_DARWIN:
            return "x86_64-darwin";
        default:
            return "unknown";
    }
}

static const char *sr_glibc_arch_dir(ZeusTargetKind target) {
    switch (target) {
        case ZEUS_TARGET_ARM64_LINUX:   return "aarch64-linux-gnu";
        case ZEUS_TARGET_X86_64_LINUX:  return "x86_64-linux-gnu";
        case ZEUS_TARGET_RISCV64_LINUX: return "riscv64-linux-gnu";
        default:                        return NULL;
    }
}

static const char *sr_musl_arch_dir(ZeusTargetKind target) {
    switch (target) {
        case ZEUS_TARGET_ARM64_LINUX:   return "aarch64";
        case ZEUS_TARGET_X86_64_LINUX:  return "x86_64";
        case ZEUS_TARGET_RISCV64_LINUX: return "riscv64";
        default:                        return NULL;
    }
}

static const char *sr_mingw_arch_dir(ZeusTargetKind target) {
    switch (target) {
        case ZEUS_TARGET_ARM64_WINDOWS:  return "arm64";
        case ZEUS_TARGET_X86_64_WINDOWS: return "x86_64";
        default:                         return NULL;
    }
}

static void sr_copy_diags(const ZeusContext *src, ZeusDiagList *dst) {
    if (src == NULL || dst == NULL) { return; }
    size_t n = zeus_diag_count(src);
    for (size_t i = 0u; i < n; i++) {
        const ZeusDiag *d = zeus_diag_get(src, i);
        if (d != NULL) {
            zeus_diag_emitf(dst, d->severity, d->loc, "%s",
                            d->message != NULL ? d->message : "sysroot compile error");
        }
    }
}

static bool sr_compile_c_to_obj_ex(const char *src_path,
                                   const char *obj_path,
                                   ZeusTargetKind target,
                                   const char *const *inc_dirs,
                                   size_t inc_count,
                                   const char *const *def_names,
                                   const char *const *def_vals,
                                   size_t def_count,
                                   uint32_t target_features,
                                   ZeusDiagList *diags) {
    ZeusContext *c = zeus_new();
    if (c == NULL) {
        sr_err(diags, "sysroot: failed to allocate compiler context", src_path);
        return false;
    }
    bool ok = (zeus_set_target(c, target) == ZEUS_OK) &&
              (zeus_set_opt_level(c, ZEUS_OPT_O2) == ZEUS_OK);
    if (ok && target_features != 0u) {
        zeus_set_target_features(c, target_features);
    }
    for (size_t i = 0u; i < inc_count && ok; i++) {
        ok = (zeus_add_system_include_path(c, inc_dirs[i]) == ZEUS_OK);
    }
    for (size_t i = 0u; i < def_count && ok; i++) {
        ok = (zeus_define_macro(c, def_names[i], def_vals[i]) == ZEUS_OK);
    }
    if (ok) {
        ok = (zeus_compile_file(c, src_path) == ZEUS_OK) &&
             (zeus_emit_object_file(c, obj_path) == ZEUS_OK);
    }
    if (!ok) {
        sr_copy_diags(c, diags);
        sr_err(diags, "sysroot: failed to compile runtime object", src_path);
    }
    zeus_free(c);
    return ok;
}

static bool sr_compile_c_to_obj(const char *src_path,
                                const char *obj_path,
                                ZeusTargetKind target,
                                const char *const *inc_dirs,
                                size_t inc_count,
                                ZeusDiagList *diags) {
    return sr_compile_c_to_obj_ex(src_path, obj_path, target, inc_dirs, inc_count,
                                  NULL, NULL, 0u, 0u, diags);
}

static bool sr_pack_archive(const char *const *member_paths,
                            size_t member_count,
                            const char *ar_path,
                            ZeusDiagList *diags) {
    ZeusArOptions aopts;
    memset(&aopts, 0, sizeof(aopts));
    aopts.out_path = ar_path;
    aopts.member_paths = member_paths;
    aopts.member_count = member_count;
    aopts.style = ZEUS_AR_AUTO;
    aopts.write_symtab = true;
    return zeus_ar_create(&aopts, diags);
}

static bool sr_pack_single_archive(const char *obj_path,
                                   const char *ar_path,
                                   ZeusDiagList *diags) {
    const char *members[1];
    members[0] = obj_path;
    return sr_pack_archive(members, 1u, ar_path, diags);
}

/* =========================================================================
 * Public Sysroot API
 * ========================================================================= */

bool zeus_sysroot_cache_dir(char *out_dir, size_t out_cap) {
    if (out_dir == NULL || out_cap < 16u) { return false; }
    const char *env_cache = getenv("ZEUS_CACHE_DIR");
    if (env_cache != NULL && env_cache[0] != '\0') {
        int n = snprintf(out_dir, out_cap, "%s/sysroot", env_cache);
        return n > 0 && (size_t)n < out_cap;
    }
    const char *xdg = getenv("XDG_CACHE_HOME");
    if (xdg != NULL && xdg[0] != '\0') {
        int n = snprintf(out_dir, out_cap, "%s/zeus/sysroot", xdg);
        return n > 0 && (size_t)n < out_cap;
    }
    const char *home = getenv("HOME");
#if defined(_WIN32)
    if (home == NULL || home[0] == '\0') { home = getenv("LOCALAPPDATA"); }
    if (home == NULL || home[0] == '\0') { home = getenv("USERPROFILE"); }
    if (home == NULL || home[0] == '\0') { home = getenv("TEMP"); }
#endif
    if (home != NULL && home[0] != '\0') {
        int n = snprintf(out_dir, out_cap, "%s/.cache/zeus/sysroot", home);
        return n > 0 && (size_t)n < out_cap;
    }
    int n = snprintf(out_dir, out_cap, "/tmp/zeus-sysroot-cache");
    return n > 0 && (size_t)n < out_cap;
}

static bool sr_is_sep(char c) {
    return c == '/' || c == '\\';
}

/* Strip the final path component from `path` in-place (like dirname).
 * Returns false if `path` has no parent directory (already at root or bare name). */
static bool sr_parent_dir_in_place(char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    size_t len = strlen(path);

    /* Strip trailing separators unless at POSIX root "/" or Windows drive root "C:\" */
    while (len > 1u && sr_is_sep(path[len - 1u])) {
        if (len == 3u && path[1] == ':') { break; }
        path[--len] = '\0';
    }

    if (len == 1u && sr_is_sep(path[0])) { return false; }
    if (len == 3u && path[1] == ':' && sr_is_sep(path[2])) { return false; }

    size_t i = len;
    while (i > 0u && !sr_is_sep(path[i - 1u])) {
        i--;
    }
    if (i == 0u) {
        return false;
    }

    if (i == 1u) {
        path[1] = '\0';
        return true;
    }
    if (i == 3u && path[1] == ':') {
        path[3] = '\0';
        return true;
    }

    while (i > 1u && sr_is_sep(path[i - 1u])) {
        if (i == 3u && path[1] == ':') { break; }
        i--;
    }
    path[i] = '\0';
    return true;
}

static bool sr_discover_upward_from_exe(const char *exe_path,
                                        char *out_root,
                                        size_t out_cap) {
    if (exe_path == NULL || exe_path[0] == '\0') { return false; }
    char dir[1024];
    size_t len = strlen(exe_path);
    if (len >= sizeof(dir)) { return false; }
    memcpy(dir, exe_path, len + 1u);

    if (!sr_parent_dir_in_place(dir)) {
        return false;
    }

    static const char *const k_candidates[4] = {
        "lib/zeus/sysroot",
        "sysroot",
        "zeus_sysroot",
        "zeus-sysroot"
    };

    for (unsigned depth = 0u; depth < 16u; depth++) {
        size_t dlen = strlen(dir);
        bool has_trailing_sep = (dlen > 0u && sr_is_sep(dir[dlen - 1u]));
        for (size_t i = 0u; i < 4u; i++) {
            char cand[1200];
            int n = has_trailing_sep
                ? snprintf(cand, sizeof(cand), "%s%s", dir, k_candidates[i])
                : snprintf(cand, sizeof(cand), "%s/%s", dir, k_candidates[i]);
            if (n > 0 && (size_t)n < sizeof(cand) && sr_is_valid_sysroot(cand)) {
                int w = snprintf(out_root, out_cap, "%s", cand);
                return w > 0 && (size_t)w < out_cap;
            }
        }
        if (!sr_parent_dir_in_place(dir)) {
            break;
        }
    }
    return false;
}

bool zeus_sysroot_discover(const char *explicit_arg,
                           const char *argv0,
                           char *out_root,
                           size_t out_cap) {
    if (out_root == NULL || out_cap < 16u) { return false; }
    out_root[0] = '\0';

    /* 1. Explicit path (anything other than NULL / "" / "auto") */
    if (explicit_arg != NULL && explicit_arg[0] != '\0' && strcmp(explicit_arg, "auto") != 0) {
        if (sr_is_valid_sysroot(explicit_arg)) {
            int n = snprintf(out_root, out_cap, "%s", explicit_arg);
            return n > 0 && (size_t)n < out_cap;
        }
        return false;
    }

    /* 2. ZEUS_SYSROOT environment variable */
    const char *env_sr = getenv("ZEUS_SYSROOT");
    if (env_sr != NULL && env_sr[0] != '\0' && sr_is_valid_sysroot(env_sr)) {
        int n = snprintf(out_root, out_cap, "%s", env_sr);
        return n > 0 && (size_t)n < out_cap;
    }

    /* 3. Walk upward from canonical self-executable path (following symlinks),
     *    falling back to argv0 if OS self-exe query fails or finds nothing. */
    char self_exe[1024];
    if (zeus_os_self_exe_path(self_exe, sizeof(self_exe))) {
        if (sr_discover_upward_from_exe(self_exe, out_root, out_cap)) {
            return true;
        }
    }
    if (argv0 != NULL && argv0[0] != '\0') {
        if (sr_discover_upward_from_exe(argv0, out_root, out_cap)) {
            return true;
        }
    }

    /* 4. Relative to current working directory (common dev checkout layout) */
    {
        static const char *const k_cwd_rel[6] = {
            "./zeus_sysroot",
            "../zeus_sysroot",
            "../../zeus_sysroot",
            "./zeus-sysroot",
            "../zeus-sysroot",
            "../../zeus-sysroot"
        };
        for (size_t i = 0u; i < 6u; i++) {
            if (sr_is_valid_sysroot(k_cwd_rel[i])) {
                int w = snprintf(out_root, out_cap, "%s", k_cwd_rel[i]);
                return w > 0 && (size_t)w < out_cap;
            }
        }
    }

    /* 5. User cache sysroot (~/.cache/zeus/sysroot) */
    char cache_sr[1024];
    if (zeus_sysroot_cache_dir(cache_sr, sizeof(cache_sr)) && sr_is_valid_sysroot(cache_sr)) {
        int w = snprintf(out_root, out_cap, "%s", cache_sr);
        return w > 0 && (size_t)w < out_cap;
    }

    return false;
}

size_t zeus_sysroot_include_dirs(const char *sysroot_root,
                                 ZeusTargetKind target,
                                 bool is_musl,
                                 char out_dirs[][1024],
                                 size_t max_dirs) {
    if (sysroot_root == NULL || sysroot_root[0] == '\0' || out_dirs == NULL || max_dirs == 0u) {
        return 0u;
    }
    size_t cnt = 0u;
    if (target == ZEUS_TARGET_ARM64_LINUX ||
        target == ZEUS_TARGET_X86_64_LINUX || target == ZEUS_TARGET_RISCV64_LINUX) {
        if (!is_musl) {
            char probe[1024];
            (void)snprintf(probe, sizeof(probe), "%s/glibc/include/stdio.h", sysroot_root);
            if (sr_file_exists(probe)) {
                if (cnt < max_dirs) {
                    (void)snprintf(out_dirs[cnt], 1024u, "%s/glibc/include", sysroot_root);
                    cnt++;
                }
                return cnt;
            }
        }
        const char *arch = sr_musl_arch_dir(target);
        if (arch != NULL && cnt < max_dirs) {
            (void)snprintf(out_dirs[cnt], 1024u, "%s/musl/arch/%s", sysroot_root, arch);
            cnt++;
        }
        if (cnt < max_dirs) {
            (void)snprintf(out_dirs[cnt], 1024u, "%s/musl/include", sysroot_root);
            cnt++;
        }
        return cnt;
    }
    if (target == ZEUS_TARGET_ARM64_WINDOWS || target == ZEUS_TARGET_X86_64_WINDOWS) {
        if (cnt < max_dirs) {
            (void)snprintf(out_dirs[cnt], 1024u, "%s/mingw/include", sysroot_root);
            cnt++;
        }
        return cnt;
    }
    if (target == ZEUS_TARGET_ARM64_DARWIN || target == ZEUS_TARGET_X86_64_DARWIN) {
        char probe[1024];
        (void)snprintf(probe, sizeof(probe), "%s/darwin/include/stdio.h", sysroot_root);
        if (sr_file_exists(probe) && cnt < max_dirs) {
            (void)snprintf(out_dirs[cnt], 1024u, "%s/darwin/include", sysroot_root);
            cnt++;
        }
        return cnt;
    }
    return 0u;
}

bool zeus_sysroot_ensure_rt(const char *sysroot_root,
                            ZeusTargetKind target,
                            bool is_musl,
                            char *out_rt_path,
                            size_t out_rt_cap,
                            ZeusDiagList *diags) {
    if (sysroot_root == NULL || out_rt_path == NULL || out_rt_cap < 16u) {
        sr_err(diags, "sysroot: invalid arguments to ensure_rt", NULL);
        return false;
    }
    char src_rt[1024];
    (void)snprintf(src_rt, sizeof(src_rt), "%s/rt/zeus_rt.c", sysroot_root);
    if (!sr_file_exists(src_rt)) {
        sr_err(diags, "sysroot: missing pure-C11 runtime source", src_rt);
        return false;
    }

    char cache_base[1024];
    if (!zeus_sysroot_cache_dir(cache_base, sizeof(cache_base))) {
        sr_err(diags, "sysroot: failed to determine cache directory", NULL);
        return false;
    }

    /* Content-addressed key: (ZEUS_VERSION_STRING, target_slug, glibc_ver="", "rt", src_hash) */
    SrSha256 h;
    sr_sha256_init(&h);
    sr_hash_str(&h, ZEUS_VERSION_STRING);
    sr_hash_str(&h, sr_target_slug(target, is_musl));
    sr_hash_str(&h, "");
    sr_hash_str(&h, "rt");
    if (!sr_hash_source_tree(&h, src_rt)) {
        sr_err(diags, "sysroot: failed to hash runtime source", src_rt);
        return false;
    }
    char hex16[17];
    sr_sha256_hex16(&h, hex16);

    char tdir[1200];
    if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
        sr_err(diags, "sysroot: failed to create cache directory", tdir);
        return false;
    }

    char ar_path[1280];
    (void)snprintf(ar_path, sizeof(ar_path), "%s/libzeus_rt.a", tdir);

    if (!sr_cache_hit(ar_path)) {
        unsigned long pid = SR_GETPID();
        char tmp_obj[1344];
        char tmp_ar[1344];
        (void)snprintf(tmp_obj, sizeof(tmp_obj), "%s/zeus_rt.o.tmp.%lu", tdir, pid);
        (void)snprintf(tmp_ar, sizeof(tmp_ar), "%s.tmp.%lu", ar_path, pid);
        bool ok = sr_compile_c_to_obj(src_rt, tmp_obj, target, NULL, 0u, diags) &&
                  sr_pack_single_archive(tmp_obj, tmp_ar, diags);
        (void)remove(tmp_obj);
        if (!ok) {
            (void)remove(tmp_ar);
            return false;
        }
        if (!sr_atomic_commit(tmp_ar, ar_path)) {
            sr_err(diags, "sysroot: atomic rename failed for libzeus_rt.a", ar_path);
            return false;
        }
    }

    int w = snprintf(out_rt_path, out_rt_cap, "%s", ar_path);
    return w > 0 && (size_t)w < out_rt_cap;
}

bool zeus_sysroot_ensure_musl(const char *sysroot_root,
                              ZeusTargetKind target,
                              ZeusSysrootMuslArtifacts *out_arts,
                              ZeusDiagList *diags) {
    if (sysroot_root == NULL || out_arts == NULL) {
        sr_err(diags, "sysroot: invalid arguments to ensure_musl", NULL);
        return false;
    }
    memset(out_arts, 0, sizeof(*out_arts));

    const char *arch = sr_musl_arch_dir(target);
    if (arch == NULL) {
        sr_err(diags, "sysroot: musl target must be arm64/x86_64/riscv64 Linux", NULL);
        return false;
    }

    char src_crt1[1024];
    char src_libc[1024];
    (void)snprintf(src_crt1, sizeof(src_crt1), "%s/musl/zeus_crt1.c", sysroot_root);
    (void)snprintf(src_libc, sizeof(src_libc), "%s/musl/zeus_musl_libc.c", sysroot_root);
    if (!sr_file_exists(src_crt1) || !sr_file_exists(src_libc)) {
        sr_err(diags, "sysroot: missing musl C11 runtime sources under", sysroot_root);
        return false;
    }

    char cache_base[1024];
    if (!zeus_sysroot_cache_dir(cache_base, sizeof(cache_base))) {
        sr_err(diags, "sysroot: failed to determine cache directory", NULL);
        return false;
    }

    char inc_dirs[2][1024];
    size_t inc_cnt = zeus_sysroot_include_dirs(sysroot_root, target, true, inc_dirs, 2u);
    const char *inc_ptrs[2];
    for (size_t i = 0u; i < inc_cnt; i++) { inc_ptrs[i] = inc_dirs[i]; }

    /* Content-addressed key for musl crt1.o + libc.a */
    const char *slug = sr_target_slug(target, true);
    unsigned long pid = SR_GETPID();
    char hdr_probe[1200];

    /* 1. crt1.o */
    {
        SrSha256 h;
        sr_sha256_init(&h);
        sr_hash_str(&h, ZEUS_VERSION_STRING);
        sr_hash_str(&h, slug);
        sr_hash_str(&h, "");
        sr_hash_str(&h, "musl-crt1");
        if (!sr_hash_source_tree(&h, src_crt1)) {
            sr_err(diags, "sysroot: failed to hash musl crt1 source", src_crt1);
            return false;
        }
        static const char *const k_musl_arch_hdrs[3] = {
            "syscall_arch.h", "bits/syscall.h", "bits/alltypes.h"
        };
        for (size_t hi = 0u; hi < 3u; hi++) {
            (void)snprintf(hdr_probe, sizeof(hdr_probe), "%s/musl/arch/%s/%s",
                           sysroot_root, arch, k_musl_arch_hdrs[hi]);
            sr_hash_optional_file(&h, k_musl_arch_hdrs[hi], hdr_probe);
        }
        char hex16[17];
        sr_sha256_hex16(&h, hex16);

        char tdir[1000];
        if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
            sr_err(diags, "sysroot: failed to create musl cache directory", tdir);
            return false;
        }
        int cw = snprintf(out_arts->crt1_path, sizeof(out_arts->crt1_path), "%s/crt1.o", tdir);
        if (cw < 0 || (size_t)cw >= sizeof(out_arts->crt1_path)) {
            sr_err(diags, "sysroot: musl crt1.o path too long", tdir);
            return false;
        }
        if (!sr_cache_hit(out_arts->crt1_path)) {
            char tmp_crt1[1344];
            (void)snprintf(tmp_crt1, sizeof(tmp_crt1), "%s.tmp.%lu", out_arts->crt1_path, pid);
            if (!sr_compile_c_to_obj(src_crt1, tmp_crt1, target, inc_ptrs, inc_cnt, diags)) {
                (void)remove(tmp_crt1);
                return false;
            }
            if (!sr_atomic_commit(tmp_crt1, out_arts->crt1_path)) {
                sr_err(diags, "sysroot: atomic rename failed for crt1.o", out_arts->crt1_path);
                return false;
            }
        }
    }

    /* 2. libc.a (modular per-subsystem .o archive members for static size stripping) */
    {
        static const char *const k_musl_units[12] = {
            "errno", "syscall", "process", "io", "socket", "pthread",
            "malloc", "string", "ctype", "stdio", "stdlib", "math"
        };
        bool have_modular = true;
        char unit_srcs[12][1088];
        for (size_t ui = 0u; ui < 12u; ui++) {
            int sw = snprintf(unit_srcs[ui], sizeof(unit_srcs[ui]), "%s/musl/src/%s.c",
                              sysroot_root, k_musl_units[ui]);
            if (sw < 0 || (size_t)sw >= sizeof(unit_srcs[ui]) || !sr_file_exists(unit_srcs[ui])) {
                have_modular = false;
                break;
            }
        }

        SrSha256 h;
        sr_sha256_init(&h);
        sr_hash_str(&h, ZEUS_VERSION_STRING);
        sr_hash_str(&h, slug);
        sr_hash_str(&h, "");
        sr_hash_str(&h, have_modular ? "musl-libc-modular-v1" : "musl-libc");
        /* Hash zeus_musl_libc.c AND every `#include "src/..."` unit (transitively,
         * including nested `#include "musl_internal.h"`), plus explicit musl_internal.h. */
        if (!sr_hash_source_tree(&h, src_libc)) {
            sr_err(diags, "sysroot: failed to hash musl libc source", src_libc);
            return false;
        }
        (void)snprintf(hdr_probe, sizeof(hdr_probe), "%s/musl/src/musl_internal.h", sysroot_root);
        sr_hash_optional_file(&h, "musl/src/musl_internal.h", hdr_probe);

        static const char *const k_musl_arch_hdrs[3] = {
            "syscall_arch.h", "bits/syscall.h", "bits/alltypes.h"
        };
        for (size_t hi = 0u; hi < 3u; hi++) {
            (void)snprintf(hdr_probe, sizeof(hdr_probe), "%s/musl/arch/%s/%s",
                           sysroot_root, arch, k_musl_arch_hdrs[hi]);
            sr_hash_optional_file(&h, k_musl_arch_hdrs[hi], hdr_probe);
        }
        static const char *const k_musl_hdrs[18] = {
            "stdio.h", "stdlib.h", "string.h", "strings.h", "unistd.h",
            "errno.h", "fcntl.h", "pthread.h", "math.h", "ctype.h",
            "time.h", "limits.h", "sys/stat.h", "sys/mman.h", "sys/socket.h",
            "sys/syscall.h", "netinet/in.h", "arpa/inet.h"
        };
        for (size_t hi = 0u; hi < 18u; hi++) {
            (void)snprintf(hdr_probe, sizeof(hdr_probe), "%s/musl/include/%s",
                           sysroot_root, k_musl_hdrs[hi]);
            sr_hash_optional_file(&h, k_musl_hdrs[hi], hdr_probe);
        }
        char hex16[17];
        sr_sha256_hex16(&h, hex16);

        char tdir[1000];
        if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
            sr_err(diags, "sysroot: failed to create musl cache directory", tdir);
            return false;
        }
        int lw = snprintf(out_arts->libc_path, sizeof(out_arts->libc_path), "%s/libc.a", tdir);
        if (lw < 0 || (size_t)lw >= sizeof(out_arts->libc_path)) {
            sr_err(diags, "sysroot: musl libc.a path too long", tdir);
            return false;
        }
        if (!sr_cache_hit(out_arts->libc_path)) {
            char tmp_ar[1344];
            (void)snprintf(tmp_ar, sizeof(tmp_ar), "%s.tmp.%lu", out_arts->libc_path, pid);
            bool ok = true;
            if (have_modular) {
                char tmp_dir[1200];
                (void)snprintf(tmp_dir, sizeof(tmp_dir), "%s/musl_tmp_%lu", tdir, pid);
                ok = sr_mkdir_p(tmp_dir);
                char unit_objs[12][1344];
                const char *obj_ptrs[12];
                size_t compiled_cnt = 0u;
                for (size_t ui = 0u; ok && ui < 12u; ui++) {
                    (void)snprintf(unit_objs[ui], sizeof(unit_objs[ui]), "%s/%s.o",
                                   tmp_dir, k_musl_units[ui]);
                    obj_ptrs[ui] = unit_objs[ui];
                    if (!sr_compile_c_to_obj(unit_srcs[ui], unit_objs[ui], target,
                                             inc_ptrs, inc_cnt, diags)) {
                        ok = false;
                        break;
                    }
                    compiled_cnt++;
                }
                if (ok) {
                    ok = sr_pack_archive(obj_ptrs, 12u, tmp_ar, diags);
                }
                for (size_t ui = 0u; ui < compiled_cnt; ui++) {
                    (void)remove(unit_objs[ui]);
                }
                (void)remove(tmp_dir);
            } else {
                char tmp_obj[1344];
                (void)snprintf(tmp_obj, sizeof(tmp_obj), "%s/libc.o.tmp.%lu", tdir, pid);
                ok = sr_compile_c_to_obj(src_libc, tmp_obj, target, inc_ptrs, inc_cnt, diags) &&
                     sr_pack_single_archive(tmp_obj, tmp_ar, diags);
                (void)remove(tmp_obj);
            }
            if (!ok) {
                (void)remove(tmp_ar);
                return false;
            }
            if (!sr_atomic_commit(tmp_ar, out_arts->libc_path)) {
                sr_err(diags, "sysroot: atomic rename failed for libc.a", out_arts->libc_path);
                return false;
            }
        }
    }

    /* 3. libzeus_rt.a */
    return zeus_sysroot_ensure_rt(sysroot_root, target, true,
                                  out_arts->rt_path, sizeof(out_arts->rt_path), diags);
}

bool zeus_sysroot_ensure_mingw_crt(const char *sysroot_root,
                                   ZeusTargetKind target,
                                   bool optional,
                                   char *out_lib_path,
                                   size_t out_lib_cap,
                                   ZeusDiagList *diags) {
    if (sysroot_root == NULL || out_lib_path == NULL || out_lib_cap < 16u) {
        return false;
    }
    if (sr_mingw_arch_dir(target) == NULL) {
        return false;
    }
    static const char *const k_crt_units[7] = {
        "ucrt_stdio", "mingw_math", "mingw_getopt", "mingw_gettimeofday",
        "mingw_dirent", "crt2", "dllcrt2"
    };
    char unit_srcs[7][1088];
    size_t unit_cnt = 0u;
    const char *unit_names[7];
    for (size_t i = 0u; i < 7u; i++) {
        int sw = snprintf(unit_srcs[unit_cnt], sizeof(unit_srcs[unit_cnt]), "%s/mingw/crt/%s.c",
                          sysroot_root, k_crt_units[i]);
        if (sw > 0 && (size_t)sw < sizeof(unit_srcs[unit_cnt]) &&
            sr_file_exists(unit_srcs[unit_cnt])) {
            unit_names[unit_cnt] = k_crt_units[i];
            unit_cnt++;
        }
    }
    if (unit_cnt == 0u) {
        if (!optional) {
            sr_err(diags, "sysroot: missing mingw/crt/*.c sources under", sysroot_root);
        }
        return false;
    }

    char cache_base[1024];
    if (!zeus_sysroot_cache_dir(cache_base, sizeof(cache_base))) {
        sr_err(diags, "sysroot: failed to determine cache directory", NULL);
        return false;
    }

    char inc_dirs[2][1024];
    size_t inc_cnt = zeus_sysroot_include_dirs(sysroot_root, target, false, inc_dirs, 2u);
    const char *inc_ptrs[2];
    for (size_t i = 0u; i < inc_cnt; i++) { inc_ptrs[i] = inc_dirs[i]; }

    SrSha256 h;
    sr_sha256_init(&h);
    sr_hash_str(&h, ZEUS_VERSION_STRING);
    sr_hash_str(&h, sr_target_slug(target, false));
    sr_hash_str(&h, "");
    sr_hash_str(&h, "mingw-crt-v1");
    for (size_t i = 0u; i < unit_cnt; i++) {
        if (!sr_hash_source_tree(&h, unit_srcs[i])) {
            sr_err(diags, "sysroot: failed to hash mingw crt source", unit_srcs[i]);
            return false;
        }
    }
    char hex16[17];
    sr_sha256_hex16(&h, hex16);

    char tdir[1000];
    if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
        sr_err(diags, "sysroot: failed to create mingw crt cache directory", tdir);
        return false;
    }
    int lw = snprintf(out_lib_path, out_lib_cap, "%s/libmingw_zeus.a", tdir);
    if (lw < 0 || (size_t)lw >= out_lib_cap) {
        sr_err(diags, "sysroot: libmingw_zeus.a path too long", tdir);
        return false;
    }
    if (!sr_cache_hit(out_lib_path)) {
        unsigned long pid = SR_GETPID();
        char tmp_dir[1200];
        (void)snprintf(tmp_dir, sizeof(tmp_dir), "%s/mingw_tmp_%lu", tdir, pid);
        char unit_objs[7][1344];
        const char *obj_ptrs[7];
        char tmp_ar[1344];
        (void)snprintf(tmp_ar, sizeof(tmp_ar), "%s.tmp.%lu", out_lib_path, pid);
        bool ok = sr_mkdir_p(tmp_dir);
        size_t compiled_cnt = 0u;
        for (size_t i = 0u; ok && i < unit_cnt; i++) {
            (void)snprintf(unit_objs[i], sizeof(unit_objs[i]), "%s/%s.o",
                           tmp_dir, unit_names[i]);
            obj_ptrs[i] = unit_objs[i];
            if (!sr_compile_c_to_obj(unit_srcs[i], unit_objs[i], target,
                                     inc_ptrs, inc_cnt, diags)) {
                ok = false;
                break;
            }
            compiled_cnt++;
        }
        if (ok) {
            ok = sr_pack_archive(obj_ptrs, unit_cnt, tmp_ar, diags);
        }
        for (size_t i = 0u; i < compiled_cnt; i++) {
            (void)remove(unit_objs[i]);
        }
        (void)remove(tmp_dir);
        if (!ok) {
            (void)remove(tmp_ar);
            return false;
        }
        if (!sr_atomic_commit(tmp_ar, out_lib_path)) {
            sr_err(diags, "sysroot: atomic rename failed for libmingw_zeus.a", out_lib_path);
            return false;
        }
    }
    return true;
}

bool zeus_sysroot_ensure_win_implib(const char *sysroot_root,
                                    ZeusTargetKind target,
                                    const char *lib_name,
                                    bool optional,
                                    char *out_lib_path,
                                    size_t out_lib_cap,
                                    ZeusDiagList *diags) {
    if (sysroot_root == NULL || lib_name == NULL || lib_name[0] == '\0' ||
        out_lib_path == NULL || out_lib_cap < 16u) {
        return false;
    }
    const char *arch = sr_mingw_arch_dir(target);
    if (arch == NULL) { return false; }

    /* Normalize library name (lowercase, strip optional trailing ".dll"/".lib"/".def") */
    char base[128];
    size_t bl = strlen(lib_name);
    if (bl >= sizeof(base)) { return false; }
    for (size_t i = 0u; i < bl; i++) {
        base[i] = (char)tolower((unsigned char)lib_name[i]);
    }
    base[bl] = '\0';
    if (bl > 4u && (strcmp(base + bl - 4u, ".dll") == 0 ||
                    strcmp(base + bl - 4u, ".lib") == 0 ||
                    strcmp(base + bl - 4u, ".def") == 0)) {
        base[bl - 4u] = '\0';
    }

    char def_path[1200];
    bool found_def = false;
    (void)snprintf(def_path, sizeof(def_path), "%s/mingw/def/%s/%s.def", sysroot_root, arch, base);
    if (sr_file_exists(def_path)) {
        found_def = true;
    } else {
        /* Fallback to deduplicated common .def directory (zeus-sysroot v2) */
        (void)snprintf(def_path, sizeof(def_path), "%s/mingw/def/common/%s.def", sysroot_root, base);
        if (sr_file_exists(def_path)) {
            found_def = true;
        } else if (strncmp(base, "lib", 3u) == 0 && base[3] != '\0') {
            (void)snprintf(def_path, sizeof(def_path), "%s/mingw/def/%s/%s.def", sysroot_root, arch, base + 3);
            if (sr_file_exists(def_path)) {
                found_def = true;
            } else {
                (void)snprintf(def_path, sizeof(def_path), "%s/mingw/def/common/%s.def", sysroot_root, base + 3);
                if (sr_file_exists(def_path)) {
                    found_def = true;
                }
            }
        }
    }
    if (!found_def) {
        if (!optional) {
            sr_err(diags, "sysroot: missing mingw-w64 .def file", def_path);
        }
        return false;
    }

    char cache_base[1024];
    if (!zeus_sysroot_cache_dir(cache_base, sizeof(cache_base))) {
        sr_err(diags, "sysroot: failed to determine cache directory", NULL);
        return false;
    }

    SrSha256 h;
    sr_sha256_init(&h);
    sr_hash_str(&h, ZEUS_VERSION_STRING);
    sr_hash_str(&h, sr_target_slug(target, false));
    sr_hash_str(&h, "");
    sr_hash_str(&h, "implib");
    sr_hash_str(&h, base);
    if (!sr_hash_file(&h, def_path)) {
        sr_err(diags, "sysroot: failed to hash .def file", def_path);
        return false;
    }
    char hex16[17];
    sr_sha256_hex16(&h, hex16);

    char tdir[1200];
    if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
        sr_err(diags, "sysroot: failed to create implib cache directory", tdir);
        return false;
    }

    char lib_path[1360];
    int pw = snprintf(lib_path, sizeof(lib_path), "%s/lib%s.lib", tdir, base);
    if (pw < 0 || (size_t)pw >= sizeof(lib_path)) {
        sr_err(diags, "sysroot: implib path too long", tdir);
        return false;
    }
    if (!sr_cache_hit(lib_path)) {
        char tmp_lib[1424];
        (void)snprintf(tmp_lib, sizeof(tmp_lib), "%s.tmp.%lu", lib_path, SR_GETPID());
        bool is_x64 = (target == ZEUS_TARGET_X86_64_WINDOWS);
        if (!zeus_def_to_import_lib(def_path, tmp_lib, is_x64, NULL, NULL, diags)) {
            (void)remove(tmp_lib);
            return false;
        }
        if (!sr_atomic_commit(tmp_lib, lib_path)) {
            sr_err(diags, "sysroot: atomic rename failed for import .lib", lib_path);
            return false;
        }
    }

    int w = snprintf(out_lib_path, out_lib_cap, "%s", lib_path);
    return w > 0 && (size_t)w < out_lib_cap;
}

bool zeus_sysroot_ensure_glibc_stub(const char *sysroot_root,
                                    ZeusTargetKind target,
                                    const char *lib_name,
                                    uint32_t max_major,
                                    uint32_t max_minor,
                                    bool optional,
                                    char *out_so_path,
                                    size_t out_so_cap,
                                    ZeusDiagList *diags) {
    if (sysroot_root == NULL || lib_name == NULL || lib_name[0] == '\0' ||
        out_so_path == NULL || out_so_cap < 16u) {
        return false;
    }
    const char *arch = sr_glibc_arch_dir(target);
    if (arch == NULL) { return false; }

    uint32_t eff_maj = (max_major > 0u) ? max_major : 2u;
    uint32_t eff_min = (max_major > 0u) ? max_minor : 28u;
    bool fold_234 = (eff_maj > 2u) || (eff_maj == 2u && eff_min >= 34u);

    /* Normalize library name ("c"/"libc"/"libc.so.6" -> base="libc", soname="libc.so.6").
     * For glibc >= 2.34, fold libpthread/libdl/librt into libc.so.6! */
    const char *base = NULL;
    const char *soname = NULL;
    if (strcmp(lib_name, "c") == 0 || strcmp(lib_name, "libc") == 0 ||
        strcmp(lib_name, "libc.so") == 0 || strcmp(lib_name, "libc.so.6") == 0) {
        base = "libc"; soname = "libc.so.6";
    } else if (strcmp(lib_name, "m") == 0 || strcmp(lib_name, "libm") == 0 ||
               strcmp(lib_name, "libm.so") == 0 || strcmp(lib_name, "libm.so.6") == 0) {
        base = "libm"; soname = "libm.so.6";
    } else if (strcmp(lib_name, "pthread") == 0 || strcmp(lib_name, "libpthread") == 0 ||
               strcmp(lib_name, "libpthread.so") == 0 || strcmp(lib_name, "libpthread.so.0") == 0) {
        base = fold_234 ? "libc" : "libpthread";
        soname = fold_234 ? "libc.so.6" : "libpthread.so.0";
    } else if (strcmp(lib_name, "dl") == 0 || strcmp(lib_name, "libdl") == 0 ||
               strcmp(lib_name, "libdl.so") == 0 || strcmp(lib_name, "libdl.so.2") == 0) {
        base = fold_234 ? "libc" : "libdl";
        soname = fold_234 ? "libc.so.6" : "libdl.so.2";
    } else if (strcmp(lib_name, "rt") == 0 || strcmp(lib_name, "librt") == 0 ||
               strcmp(lib_name, "librt.so") == 0 || strcmp(lib_name, "librt.so.1") == 0) {
        base = fold_234 ? "libc" : "librt";
        soname = fold_234 ? "libc.so.6" : "librt.so.1";
    } else {
        return false;
    }

    char abilist_bufs[4][1200];
    const char *abilist_ptrs[4];
    size_t abilist_cnt = 0u;
    (void)snprintf(abilist_bufs[0], sizeof(abilist_bufs[0]),
                   "%s/glibc/abilists/%s/%s.abilist", sysroot_root, arch, base);
    if (!sr_file_exists(abilist_bufs[0])) {
        if (!optional) {
            sr_err(diags, "sysroot: missing glibc .abilist file", abilist_bufs[0]);
        }
        return false;
    }
    abilist_ptrs[abilist_cnt++] = abilist_bufs[0];

    /* When building libc.so.6 for glibc >= 2.34, also fold libpthread/libdl/librt abilists */
    if (fold_234 && strcmp(base, "libc") == 0) {
        static const char *const k_folded[3] = { "libpthread", "libdl", "librt" };
        for (size_t fi = 0u; fi < 3u; fi++) {
            (void)snprintf(abilist_bufs[abilist_cnt], sizeof(abilist_bufs[0]),
                           "%s/glibc/abilists/%s/%s.abilist", sysroot_root, arch, k_folded[fi]);
            if (sr_file_exists(abilist_bufs[abilist_cnt])) {
                abilist_ptrs[abilist_cnt] = abilist_bufs[abilist_cnt];
                abilist_cnt++;
            }
        }
    }

    char cache_base[1024];
    if (!zeus_sysroot_cache_dir(cache_base, sizeof(cache_base))) {
        sr_err(diags, "sysroot: failed to determine cache directory", NULL);
        return false;
    }

    char glibc_ver_str[32];
    (void)snprintf(glibc_ver_str, sizeof(glibc_ver_str), "%u.%u",
                   (unsigned)eff_maj, (unsigned)eff_min);

    SrSha256 h;
    sr_sha256_init(&h);
    sr_hash_str(&h, ZEUS_VERSION_STRING);
    sr_hash_str(&h, sr_target_slug(target, false));
    sr_hash_str(&h, glibc_ver_str);
    sr_hash_str(&h, "glibc-stub");
    sr_hash_str(&h, soname);
    for (size_t ai = 0u; ai < abilist_cnt; ai++) {
        if (!sr_hash_file(&h, abilist_ptrs[ai])) {
            sr_err(diags, "sysroot: failed to hash glibc .abilist file", abilist_ptrs[ai]);
            return false;
        }
    }
    char hex16[17];
    sr_sha256_hex16(&h, hex16);

    char tdir[1200];
    if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
        sr_err(diags, "sysroot: failed to create glibc stub cache directory", tdir);
        return false;
    }

    char so_path[1280];
    (void)snprintf(so_path, sizeof(so_path), "%s/%s", tdir, soname);
    if (!sr_cache_hit(so_path)) {
        char tmp_so[1344];
        (void)snprintf(tmp_so, sizeof(tmp_so), "%s.tmp.%lu", so_path, SR_GETPID());
        bool is_x64 = (target == ZEUS_TARGET_X86_64_LINUX);
        bool is_rv64 = (target == ZEUS_TARGET_RISCV64_LINUX);
        bool ok = (abilist_cnt > 1u)
                      ? zeus_elf_synthesize_stub_so_multi(abilist_ptrs, abilist_cnt,
                                                          "GLIBC_2.34", tmp_so,
                                                          is_x64, is_rv64,
                                                          eff_maj, eff_min, diags)
                      : zeus_elf_synthesize_stub_so(abilist_ptrs[0], tmp_so,
                                                    is_x64, is_rv64,
                                                    eff_maj, eff_min, diags);
        if (!ok) {
            (void)remove(tmp_so);
            return false;
        }
        if (!sr_atomic_commit(tmp_so, so_path)) {
            sr_err(diags, "sysroot: atomic rename failed for glibc stub", so_path);
            return false;
        }
    }

    int w = snprintf(out_so_path, out_so_cap, "%s", so_path);
    return w > 0 && (size_t)w < out_so_cap;
}

bool zeus_sysroot_ensure_glibc_nonshared(const char *sysroot_root,
                                         ZeusTargetKind target,
                                         uint32_t max_major,
                                         uint32_t max_minor,
                                         bool optional,
                                         char *out_obj_path,
                                         size_t out_obj_cap,
                                         ZeusDiagList *diags) {
    if (sysroot_root == NULL || sysroot_root[0] == '\0' ||
        out_obj_path == NULL || out_obj_cap < 16u) {
        return false;
    }
    if (sr_glibc_arch_dir(target) == NULL) {
        return false;
    }

    char src_ns[1200];
    int sn = snprintf(src_ns, sizeof(src_ns), "%s/glibc/crt/libc_nonshared.c", sysroot_root);
    if (sn <= 0 || (size_t)sn >= sizeof(src_ns) || !sr_file_exists(src_ns)) {
        if (!optional) {
            sr_err(diags, "sysroot: missing glibc libc_nonshared.c", src_ns);
        }
        return false;
    }

    uint32_t eff_maj = (max_major > 0u) ? max_major : 2u;
    uint32_t eff_min = (max_major > 0u) ? max_minor : 28u;
    uint32_t eff_minor_macro = (eff_maj > 2u) ? 99u : eff_min;

    char cache_base[1024];
    if (!zeus_sysroot_cache_dir(cache_base, sizeof(cache_base))) {
        sr_err(diags, "sysroot: failed to determine cache directory", NULL);
        return false;
    }

    char glibc_ver_str[32];
    (void)snprintf(glibc_ver_str, sizeof(glibc_ver_str), "%u.%u",
                   (unsigned)eff_maj, (unsigned)eff_min);

    SrSha256 h;
    sr_sha256_init(&h);
    sr_hash_str(&h, ZEUS_VERSION_STRING);
    sr_hash_str(&h, sr_target_slug(target, false));
    sr_hash_str(&h, glibc_ver_str);
    sr_hash_str(&h, "glibc-nonshared");
    if (!sr_hash_source_tree(&h, src_ns)) {
        sr_err(diags, "sysroot: failed to hash glibc libc_nonshared.c", src_ns);
        return false;
    }
    static const char *const k_glibc_hdrs[4] = {
        "sys/stat.h", "sys/types.h", "stddef.h", "stdint.h"
    };
    for (size_t hi = 0u; hi < 4u; hi++) {
        char hdr_path[1200];
        (void)snprintf(hdr_path, sizeof(hdr_path), "%s/glibc/include/%s",
                       sysroot_root, k_glibc_hdrs[hi]);
        sr_hash_optional_file(&h, k_glibc_hdrs[hi], hdr_path);
    }
    char hex16[17];
    sr_sha256_hex16(&h, hex16);

    char tdir[1200];
    if (!sr_make_content_dir(cache_base, hex16, tdir, sizeof(tdir)) || !sr_mkdir_p(tdir)) {
        sr_err(diags, "sysroot: failed to create glibc nonshared cache directory", tdir);
        return false;
    }

    char obj_path[1280];
    (void)snprintf(obj_path, sizeof(obj_path), "%s/libc_nonshared.o", tdir);
    if (!sr_cache_hit(obj_path)) {
        char inc_dirs[2][1024];
        size_t inc_cnt = zeus_sysroot_include_dirs(sysroot_root, target, false, inc_dirs, 2u);
        const char *inc_ptrs[2];
        for (size_t i = 0u; i < inc_cnt; i++) { inc_ptrs[i] = inc_dirs[i]; }

        char minor_str[16];
        (void)snprintf(minor_str, sizeof(minor_str), "%u", (unsigned)eff_minor_macro);
        const char *def_names[1] = { "__ZEUS_GLIBC_MINOR__" };
        const char *def_vals[1] = { minor_str };

        char tmp_obj[1344];
        (void)snprintf(tmp_obj, sizeof(tmp_obj), "%s.tmp.%lu", obj_path, SR_GETPID());
        if (!sr_compile_c_to_obj_ex(src_ns, tmp_obj, target, inc_ptrs, inc_cnt,
                                    def_names, def_vals, 1u, ZEUS_FEAT_PIC, diags)) {
            (void)remove(tmp_obj);
            return false;
        }
        if (!sr_atomic_commit(tmp_obj, obj_path)) {
            sr_err(diags, "sysroot: atomic rename failed for libc_nonshared.o", obj_path);
            return false;
        }
    }

    int w = snprintf(out_obj_path, out_obj_cap, "%s", obj_path);
    return w > 0 && (size_t)w < out_obj_cap;
}

bool zeus_sysroot_find_darwin_tbd(const char *sysroot_root,
                                  const char *name,
                                  bool is_framework,
                                  char *out_tbd_path,
                                  size_t out_tbd_cap) {
    if (sysroot_root == NULL || sysroot_root[0] == '\0' ||
        name == NULL || name[0] == '\0' ||
        out_tbd_path == NULL || out_tbd_cap < 16u) {
        return false;
    }
    char cand[1200];
    if (is_framework) {
        int n = snprintf(cand, sizeof(cand), "%s/darwin/frameworks/%s.tbd", sysroot_root, name);
        if (n > 0 && (size_t)n < sizeof(cand) && sr_file_exists(cand)) {
            int w = snprintf(out_tbd_path, out_tbd_cap, "%s", cand);
            return w > 0 && (size_t)w < out_tbd_cap;
        }
        return false;
    }
    /* Library lookup: lib<name>.tbd, plus standard macOS versioned aliases */
    const char *aliases[3] = { NULL, NULL, NULL };
    size_t n_al = 0u;
    if (strcmp(name, "objc") == 0) {
        aliases[n_al++] = "libobjc.A.tbd";
    } else if (strcmp(name, "System") == 0 || strcmp(name, "c") == 0 || strcmp(name, "m") == 0) {
        aliases[n_al++] = "libSystem.B.tbd";
    }
    for (size_t i = 0u; i < n_al; i++) {
        int n = snprintf(cand, sizeof(cand), "%s/darwin/lib/%s", sysroot_root, aliases[i]);
        if (n > 0 && (size_t)n < sizeof(cand) && sr_file_exists(cand)) {
            int w = snprintf(out_tbd_path, out_tbd_cap, "%s", cand);
            return w > 0 && (size_t)w < out_tbd_cap;
        }
    }
    int n = snprintf(cand, sizeof(cand), "%s/darwin/lib/lib%s.tbd", sysroot_root, name);
    if (n > 0 && (size_t)n < sizeof(cand) && sr_file_exists(cand)) {
        int w = snprintf(out_tbd_path, out_tbd_cap, "%s", cand);
        return w > 0 && (size_t)w < out_tbd_cap;
    }
    n = snprintf(cand, sizeof(cand), "%s/darwin/lib/%s.tbd", sysroot_root, name);
    if (n > 0 && (size_t)n < sizeof(cand) && sr_file_exists(cand)) {
        int w = snprintf(out_tbd_path, out_tbd_cap, "%s", cand);
        return w > 0 && (size_t)w < out_tbd_cap;
    }
    return false;
}
