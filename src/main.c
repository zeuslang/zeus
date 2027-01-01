#if !defined(_WIN32)
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__)
#define _GNU_SOURCE 1
#endif
#define _POSIX_C_SOURCE 200809L
#endif

#include "backend/wasm/wasm_wit.h"
#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/target.h"
#include "dap/dap_server.h"
#include "dap/debug_cli.h"
#include "link/ar.h"
#include "link/def_import.h"
#include "link/sysroot.h"
#include "lsp/lsp_server.h"
#include "zeus.h"
#include "repl/repl_tui.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <process.h>
#define CLI_GETPID() ((unsigned long)_getpid())
#else
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#define CLI_GETPID() ((unsigned long)getpid())
#endif

static void cli_resolve_self_exe(const char *argv0, char *out_buf, size_t out_cap) {
    if (out_buf == NULL || out_cap == 0u) { return; }
    out_buf[0] = '\0';
#if defined(_WIN32)
    DWORD n = GetModuleFileNameA(NULL, out_buf, (DWORD)out_cap);
    if (n > 0u && n < (DWORD)out_cap) {
        for (DWORD i = 0u; i < n; i++) {
            if (out_buf[i] == '\\') { out_buf[i] = '/'; }
        }
        return;
    }
#elif defined(__APPLE__)
    uint32_t sz = (uint32_t)out_cap;
    char tmp[1024];
    uint32_t tsz = (uint32_t)sizeof(tmp);
    if (_NSGetExecutablePath(tmp, &tsz) == 0) {
        char rp[1024];
        if (realpath(tmp, rp) != NULL && strlen(rp) < out_cap) {
            strcpy(out_buf, rp);
            return;
        }
        if (strlen(tmp) < out_cap) {
            strcpy(out_buf, tmp);
            return;
        }
    }
    (void)sz;
#elif defined(__linux__)
    ssize_t n = readlink("/proc/self/exe", out_buf, out_cap - 1u);
    if (n > 0) {
        out_buf[n] = '\0';
        return;
    }
#endif
    if (argv0 != NULL && argv0[0] != '\0') {
#if !defined(_WIN32) && !defined(__EMSCRIPTEN__) && !defined(__wasi__)
        char rp[1024];
        if (realpath(argv0, rp) != NULL && strlen(rp) < out_cap) {
            strcpy(out_buf, rp);
            return;
        }
#endif
        (void)snprintf(out_buf, out_cap, "%s", argv0);
    }
}

static bool cli_progname_eq(const char *argv0, const char *want) {
    if (argv0 == NULL || want == NULL) { return false; }
    const char *base = argv0;
    for (const char *p = argv0; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') { base = p + 1; }
    }
    size_t blen = strlen(base);
    if (blen > 4u &&
        (base[blen - 4u] == '.') &&
        (base[blen - 3u] == 'e' || base[blen - 3u] == 'E') &&
        (base[blen - 2u] == 'x' || base[blen - 2u] == 'X') &&
        (base[blen - 1u] == 'e' || base[blen - 1u] == 'E')) {
        blen -= 4u;
    }
    return strlen(want) == blen && memcmp(base, want, blen) == 0;
}

static uint64_t cli_now_us(void) {
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) == 0) { return 0u; }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000) + (uint64_t)(ts.tv_nsec / 1000);
}

static bool cli_is_dev_null(const char *path) {
    if (path == NULL) { return false; }
    if (strcmp(path, "/dev/null") == 0) { return true; }
#if defined(_WIN32)
    if (strcmp(path, "NUL") == 0 || strcmp(path, "nul") == 0) { return true; }
#endif
    return false;
}

static char *cli_make_tmp_obj_path(const char *final_out, size_t idx) {
    char buf[1024];
    int n;
    if (cli_is_dev_null(final_out)) {
        n = snprintf(buf, sizeof(buf), "/tmp/zeus_null_tmp_%lu_%zu.o", CLI_GETPID(), idx);
    } else {
        n = snprintf(buf, sizeof(buf), "%s.zeus_tmp_%zu.o", final_out, idx);
    }
    if (n <= 0 || (size_t)n >= sizeof(buf)) { return NULL; }
    char *cp = (char *)malloc((size_t)n + 1u);
    if (cp == NULL) { return NULL; }
    memcpy(cp, buf, (size_t)n + 1u);
    return cp;
}

typedef struct CliTimingOpts {
    bool show_text;
    bool export_json;
    const char *export_path; /* NULL => stderr */
    uint64_t start_us;
} CliTimingOpts;

static void cli_emit_timings(const ZeusContext *ctx, const ZeusContext *lctx,
                             const CliTimingOpts *topt) {
    if (topt == NULL || (!topt->show_text && !topt->export_json)) { return; }
    ZeusTimings t;
    memset(&t, 0, sizeof(t));
    if (ctx != NULL) { zeus_get_timings(ctx, &t); }
    if (lctx != NULL) {
        ZeusTimings lt;
        zeus_get_timings(lctx, &lt);
        t.preprocess_us += lt.preprocess_us;
        t.parse_us      += lt.parse_us;
        t.safec_us      += lt.safec_us;
        t.ir_build_us   += lt.ir_build_us;
        t.opt_us        += lt.opt_us;
        t.codegen_us    += lt.codegen_us;
        t.emit_us       += lt.emit_us;
        t.link_us       += lt.link_us;
    }
    uint64_t end_us = cli_now_us();
    uint64_t total_us = (end_us >= topt->start_us) ? (end_us - topt->start_us) : 0u;
    struct {
        const char *name;
        uint64_t us;
    } phases[8] = {
        { "preprocess", t.preprocess_us },
        { "parse",      t.parse_us },
        { "safec",      t.safec_us },
        { "ir_build",   t.ir_build_us },
        { "opt",        t.opt_us },
        { "codegen",    t.codegen_us },
        { "emit",       t.emit_us },
        { "link",       t.link_us }
    };
    if (topt->show_text) {
        fprintf(stderr, "=== zeus phase timings (total: %.3f ms) ===\n",
                (double)total_us / 1000.0);
        for (size_t i = 0u; i < 8u; i++) {
            double pct = (total_us > 0u) ? (100.0 * (double)phases[i].us / (double)total_us) : 0.0;
            fprintf(stderr, "  %-12s %8.3f ms (%5.1f%%)\n",
                    phases[i].name, (double)phases[i].us / 1000.0, pct);
        }
    }
    if (topt->export_json) {
        FILE *fp = stderr;
        bool opened = false;
        if (topt->export_path != NULL && topt->export_path[0] != '\0') {
            FILE *f = fopen(topt->export_path, "wb");
            if (f != NULL) { fp = f; opened = true; }
        }
        fprintf(fp, "{\"total_us\":%llu,\"total_ms\":%.3f,\"phases\":[",
                (unsigned long long)total_us, (double)total_us / 1000.0);
        for (size_t i = 0u; i < 8u; i++) {
            if (i > 0u) { fputc(',', fp); }
            fprintf(fp, "{\"name\":\"%s\",\"us\":%llu,\"ms\":%.3f}",
                    phases[i].name, (unsigned long long)phases[i].us,
                    (double)phases[i].us / 1000.0);
        }
        fprintf(fp, "]}\n");
        if (opened) { (void)fclose(fp); }
    }
}

static bool cli_load_entitlements(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "zeus: error: cannot open entitlements file '%s'\n", path);
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { (void)fclose(fp); return false; }
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > (1024L * 1024L)) {
        (void)fclose(fp);
        fprintf(stderr, "zeus: error: invalid entitlements file size '%s'\n", path);
        return false;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)fsz + 1u);
    if (buf == NULL) { (void)fclose(fp); return false; }
    size_t nr = fread(buf, 1u, (size_t)fsz, fp);
    (void)fclose(fp);
    if (nr != (size_t)fsz) {
        free(buf);
        fprintf(stderr, "zeus: error: failed reading entitlements file '%s'\n", path);
        return false;
    }
    buf[nr] = '\0';
    ZeusStatus st = zeus_set_entitlements(ctx, buf, nr);
    free(buf);
    return st == ZEUS_OK;
}

static void cli_diag_cb(const ZeusDiag *diag, void *userdata) {
    const ZeusContext *ctx = (const ZeusContext *)userdata;
    if (ctx != NULL) {
        zeus_print_diag(ctx, diag, stderr);
    } else {
        zeus_diag_print(diag, stderr);
    }
}

static void cli_finish_ctx(ZeusContext *ctx, bool diag_format_json) {
    if (ctx == NULL) { return; }
    if (diag_format_json) {
        size_t need = zeus_format_diags_json(ctx, NULL, 0u);
        char *jbuf = (char *)malloc(need + 1u);
        if (jbuf != NULL) {
            (void)zeus_format_diags_json(ctx, jbuf, need + 1u);
            fprintf(stderr, "%s\n", jbuf);
            free(jbuf);
        }
    }
    zeus_free(ctx);
}

static void cli_finish_two_ctxs(ZeusContext *ctx, ZeusContext *lctx, bool diag_format_json) {
    if (!diag_format_json || lctx == NULL || zeus_diag_count(lctx) == 0u) {
        if (lctx != NULL) { zeus_free(lctx); }
        cli_finish_ctx(ctx, diag_format_json);
        return;
    }
    if (ctx == NULL || zeus_diag_count(ctx) == 0u) {
        if (ctx != NULL) { zeus_free(ctx); }
        cli_finish_ctx(lctx, true);
        return;
    }
    size_t n1 = zeus_format_diags_json(ctx, NULL, 0u);
    size_t n2 = zeus_format_diags_json(lctx, NULL, 0u);
    char *b1 = (char *)malloc(n1 + 1u);
    char *b2 = (char *)malloc(n2 + 1u);
    if (b1 != NULL && b2 != NULL) {
        (void)zeus_format_diags_json(ctx, b1, n1 + 1u);
        (void)zeus_format_diags_json(lctx, b2, n2 + 1u);
        if (n1 > 2u && b1[n1 - 1u] == ']' && n2 > 2u && b2[0] == '[') {
            fprintf(stderr, "%.*s,%s\n", (int)(n1 - 1u), b1, b2 + 1);
        } else {
            fprintf(stderr, "%s\n", b2);
        }
    }
    free(b1);
    free(b2);
    zeus_free(lctx);
    zeus_free(ctx);
}

static bool has_suffix(const char *s, const char *suf) {
    size_t sl = strlen(s);
    size_t fl = strlen(suf);
    return sl >= fl && strcmp(s + sl - fl, suf) == 0;
}

static bool is_shared_lib_path(const char *p) {
    return has_suffix(p, ".dylib") || has_suffix(p, ".tbd") ||
           has_suffix(p, ".so") || has_suffix(p, ".dll") ||
           strstr(p, ".so.") != NULL;
}

static bool is_link_object_path(const char *p) {
    return has_suffix(p, ".o") || has_suffix(p, ".lo") || has_suffix(p, ".obj") ||
           has_suffix(p, ".a") || has_suffix(p, ".lib");
}

static bool is_asm_source_path(const char *p) {
    return has_suffix(p, ".S") || has_suffix(p, ".s");
}

static bool file_exists_readable(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    fclose(fp);
    return true;
}

static bool path_exists_on_disk(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
#if defined(_WIN32)
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return stat(path, &st) == 0;
#endif
}

static char *dup_str_heap(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

typedef struct CliStrVec {
    const char **items;
    size_t count;
    size_t cap;
} CliStrVec;

static bool cli_strvec_push(CliStrVec *v, const char *s) {
    if (v->count >= v->cap) {
        size_t ncap = 16u;
        if (v->cap != 0u && !zeus_mul_size(v->cap, 2u, &ncap)) { return false; }
        const char **next = (const char **)zeus_realloc_array(
            (void *)v->items, ncap, sizeof(const char *));
        if (next == NULL) { return false; }
        v->items = next;
        v->cap = ncap;
    }
    v->items[v->count++] = s;
    return true;
}

static void cli_strvec_free(CliStrVec *v) {
    free((void *)v->items);
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
}

typedef struct CliOwnedVec {
    char **items;
    size_t count;
    size_t cap;
} CliOwnedVec;

static bool cli_ownedvec_push(CliOwnedVec *v, char *s) {
    if (s == NULL) { return false; }
    if (v->count >= v->cap) {
        size_t ncap = 16u;
        if (v->cap != 0u && !zeus_mul_size(v->cap, 2u, &ncap)) { return false; }
        char **next = (char **)zeus_realloc_array(v->items, ncap, sizeof(char *));
        if (next == NULL) { return false; }
        v->items = next;
        v->cap = ncap;
    }
    v->items[v->count++] = s;
    return true;
}

static void cli_ownedvec_free(CliOwnedVec *v) {
    for (size_t i = 0u; i < v->count; i++) { free(v->items[i]); }
    free(v->items);
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
}

static char *resolve_darwin_framework(const char *name, const char *sysroot,
                                      const char *zeus_sysroot,
                                      const CliStrVec *fw_dirs) {
    char buf[1024];
    if (zeus_sysroot != NULL && zeus_sysroot[0] != '\0' &&
        zeus_sysroot_find_darwin_tbd(zeus_sysroot, name, true, buf, sizeof(buf))) {
        return dup_str_heap(buf);
    }
    if (fw_dirs != NULL) {
        for (size_t i = 0u; i < fw_dirs->count; i++) {
            const char *fd = fw_dirs->items[i];
            if (fd == NULL || fd[0] == '\0') { continue; }
            (void)snprintf(buf, sizeof(buf), "%s/%s.framework/%s.tbd", fd, name, name);
            if (file_exists_readable(buf)) { return dup_str_heap(buf); }
            (void)snprintf(buf, sizeof(buf), "%s/%s.framework/%s", fd, name, name);
            if (file_exists_readable(buf)) { return dup_str_heap(buf); }
        }
    }
    const char *env_sdk = getenv("SDKROOT");
    const char *roots[4];
    size_t nroots = 0u;
    if (sysroot != NULL && sysroot[0] != '\0') { roots[nroots++] = sysroot; }
    if (env_sdk != NULL && env_sdk[0] != '\0') { roots[nroots++] = env_sdk; }
    roots[nroots++] = "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk";
    roots[nroots++] = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk";
    for (size_t i = 0u; i < nroots; i++) {
        (void)snprintf(buf, sizeof(buf), "%s/System/Library/Frameworks/%s.framework/%s.tbd",
                       roots[i], name, name);
        if (file_exists_readable(buf)) { return dup_str_heap(buf); }
    }
    (void)snprintf(buf, sizeof(buf), "/System/Library/Frameworks/%s.framework/%s", name, name);
    return dup_str_heap(buf);
}

static int run_wit_bindgen_subcommand(int argc, char **argv) {
    const char *wit_path = NULL;
    const char *out_path = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strncmp(argv[i], "-o", 2u) == 0 && argv[i][2] != '\0') {
            out_path = argv[i] + 2;
        } else if (argv[i][0] != '-') {
            wit_path = argv[i];
        } else {
            fprintf(stderr, "zeus wit-bindgen: unknown option '%s'\n", argv[i]);
            return 1;
        }
    }
    if (wit_path == NULL) {
        fprintf(stderr, "zeus: error: usage: zeus wit-bindgen <world.wit> [-o <world.h>]\n");
        return 1;
    }
    uint8_t *src = NULL;
    size_t len = 0u;
    if (zeus_read_regular_file_limited(wit_path, false, 0u, 4u * 1024u * 1024u,
                                      false, &src, &len) != ZEUS_READ_FILE_OK || src == NULL) {
        fprintf(stderr, "zeus wit-bindgen: cannot read '%s'\n", wit_path);
        return 1;
    }
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    zeus_diag_set_cb(&diags, cli_diag_cb, NULL);
    ZeusWitDoc doc;
    bool ok = zeus_wit_parse(&arena, wit_path, (const char *)src, len, &doc, &diags);
    free(src);
    ZeusBuf hdr;
    zeus_buf_init(&hdr);
    if (ok) {
        ok = zeus_wit_emit_c_header(&doc, &hdr, &diags);
    }
    if (ok) {
        if (out_path != NULL && strcmp(out_path, "-") != 0) {
            FILE *fp = fopen(out_path, "wb");
            if (fp == NULL) {
                fprintf(stderr, "zeus wit-bindgen: cannot open '%s' for writing\n", out_path);
                ok = false;
            } else {
                if (hdr.len > 0u && fwrite(hdr.data, 1u, hdr.len, fp) != hdr.len) { ok = false; }
                if (fclose(fp) != 0) { ok = false; }
            }
        } else if (hdr.len > 0u) {
            (void)fwrite(hdr.data, 1u, hdr.len, stdout);
        }
    }
    zeus_buf_free(&hdr);
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    return ok ? 0 : 1;
}

static int run_ar_subcommand_at(int argc, char **argv, int start_idx) {
    ZeusArStyle style = ZEUS_AR_AUTO;
    bool write_symtab = true;
    bool is_thin = false;
    bool mode_list = false;
    int idx = start_idx;
    while (idx < argc) {
        if (strcmp(argv[idx], "--gnu") == 0) { style = ZEUS_AR_GNU; idx++; continue; }
        if (strcmp(argv[idx], "--bsd") == 0) { style = ZEUS_AR_BSD; idx++; continue; }
        if (strcmp(argv[idx], "--thin") == 0) { is_thin = true; idx++; continue; }
        if (strcmp(argv[idx], "--no-symtab") == 0) { write_symtab = false; idx++; continue; }
        break;
    }
    /* Optional ar-compatible flags token like rcs / -rcs / crs / rc / rcsT / t / -t */
    if (idx < argc && !has_suffix(argv[idx], ".a") && !has_suffix(argv[idx], ".lib")) {
        const char *fp = argv[idx];
        if (fp[0] == '-' && fp[1] != '-' && fp[1] != '\0') { fp++; }
        bool looks_flags = (fp[0] != '\0');
        for (const char *p = fp; *p != '\0'; p++) {
            if (*p != 'r' && *p != 'c' && *p != 's' && *p != 'S' &&
                *p != 'q' && *p != 'u' && *p != 'v' && *p != 'D' &&
                *p != 'T' && *p != 't') {
                looks_flags = false;
                break;
            }
        }
        if (looks_flags && idx + 1 < argc) {
            if (strchr(fp, 'S') != NULL) { write_symtab = false; }
            if (strchr(fp, 'T') != NULL) { is_thin = true; }
            if (strchr(fp, 't') != NULL) { mode_list = true; }
            idx++;
        }
    }
    if (idx >= argc) {
        fprintf(stderr, "zeus: error: usage: zeus ar [--gnu|--bsd|--thin] [rcsT|t] <out.a> <obj>...\n");
        return 1;
    }
    const char *out_ar = argv[idx++];
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    zeus_diag_set_cb(&diags, cli_diag_cb, NULL);
    bool ok = false;
    if (mode_list) {
        ok = zeus_ar_list(out_ar, stdout, &diags);
    } else {
        const char *const *members = (idx < argc) ? (const char *const *)(argv + idx) : NULL;
        size_t member_cnt = (idx < argc) ? (size_t)(argc - idx) : 0u;
        ZeusArOptions opts;
        memset(&opts, 0, sizeof(opts));
        opts.out_path = out_ar;
        opts.member_paths = members;
        opts.member_count = member_cnt;
        opts.style = style;
        opts.write_symtab = write_symtab;
        opts.is_thin = is_thin;
        ok = zeus_ar_create(&opts, &diags);
    }
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    return ok ? 0 : 1;
}

static int run_ranlib_subcommand_at(int argc, char **argv, int start_idx) {
    int idx = start_idx;
    while (idx < argc && argv[idx][0] == '-') {
        if (strcmp(argv[idx], "-h") == 0 || strcmp(argv[idx], "--help") == 0) {
            fputs("Usage: zeus ranlib <archive.a>...\n", stdout);
            return 0;
        }
        /* Accept standard no-op ranlib flags (-D, -U, -c, -s, -q) */
        idx++;
    }
    if (idx >= argc) {
        fprintf(stderr, "zeus: error: usage: zeus ranlib <archive.a>...\n");
        return 1;
    }
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    zeus_diag_set_cb(&diags, cli_diag_cb, NULL);
    bool ok = true;
    for (int i = idx; i < argc; i++) {
        if (!zeus_ar_ranlib(argv[i], &diags)) {
            ok = false;
            break;
        }
    }
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    return ok ? 0 : 1;
}

static int run_dlltool_subcommand_at(int argc, char **argv, int start_idx) {
    const char *def_path = NULL;
    const char *lib_path = NULL;
    const char *dll_name = NULL;
    bool is_x86_64 = true;
    for (int i = start_idx; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            fputs("Usage: zeus dlltool -d <input.def> -l <output.lib> [-D <name.dll>] [-m i386:x86-64|arm64]\n", stdout);
            return 0;
        }
        if ((strcmp(a, "-d") == 0 || strcmp(a, "--input-def") == 0) && i + 1 < argc) {
            def_path = argv[++i];
        } else if (strncmp(a, "--input-def=", 12u) == 0) {
            def_path = a + 12;
        } else if ((strcmp(a, "-l") == 0 || strcmp(a, "--output-lib") == 0) && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (strncmp(a, "--output-lib=", 13u) == 0) {
            lib_path = a + 13;
        } else if ((strcmp(a, "-D") == 0 || strcmp(a, "--dllname") == 0) && i + 1 < argc) {
            dll_name = argv[++i];
        } else if (strncmp(a, "--dllname=", 10u) == 0) {
            dll_name = a + 10;
        } else if ((strcmp(a, "-m") == 0 || strcmp(a, "--machine") == 0) && i + 1 < argc) {
            const char *m = argv[++i];
            if (strstr(m, "arm64") != NULL || strstr(m, "aarch64") != NULL) { is_x86_64 = false; }
            else { is_x86_64 = true; }
        } else if (strncmp(a, "--machine=", 10u) == 0) {
            const char *m = a + 10;
            if (strstr(m, "arm64") != NULL || strstr(m, "aarch64") != NULL) { is_x86_64 = false; }
            else { is_x86_64 = true; }
        } else if (strcmp(a, "-k") == 0 || strcmp(a, "--kill-at") == 0) {
            /* accepted compatibility flag */
        }
    }
    if (def_path == NULL || lib_path == NULL) {
        fprintf(stderr, "zeus: error: usage: zeus dlltool -d <input.def> -l <output.lib> [-D <name.dll>] [-m i386:x86-64|arm64]\n");
        return 1;
    }
    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    zeus_diag_set_cb(&diags, cli_diag_cb, NULL);
    bool ok = zeus_def_to_import_lib(def_path, lib_path, is_x86_64, dll_name, NULL, &diags);
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    return ok ? 0 : 1;
}

static const char *cli_target_triple(ZeusTargetKind kind);

static void print_cmake_toolchain(FILE *out, const char *argv0,
                                  ZeusTargetKind tk, bool is_musl, bool has_target,
                                  bool safec_on) {
    char exe[1024];
    cli_resolve_self_exe(argv0, exe, sizeof(exe));
    if (exe[0] == '\0') { (void)snprintf(exe, sizeof(exe), "zeus"); }

    fputs("# Generated by `zeus --print-cmake-toolchain`\n", out);
    fprintf(out, "set(ZEUS_EXECUTABLE \"%s\" CACHE FILEPATH \"Zeus compiler driver\")\n", exe);
    fputs("set(CMAKE_C_COMPILER \"${ZEUS_EXECUTABLE}\")\n", out);
    fputs("set(CMAKE_AR \"${ZEUS_EXECUTABLE}\")\n", out);
    fputs("set(CMAKE_RANLIB \"${ZEUS_EXECUTABLE}\")\n", out);
    fputs("set(CMAKE_C_ARCHIVE_CREATE \"<CMAKE_AR> ar rcs <TARGET> <OBJECTS>\")\n", out);
    fputs("set(CMAKE_C_ARCHIVE_APPEND \"<CMAKE_AR> ar rcs <TARGET> <OBJECTS>\")\n", out);
    fputs("set(CMAKE_C_ARCHIVE_FINISH \"<CMAKE_RANLIB> ranlib <TARGET>\")\n", out);
    if (has_target) {
        if (tk == ZEUS_TARGET_HOST) { tk = zeus_target_host_kind(); }
        const char *sys_name = "Linux";
        const char *sys_proc = "aarch64";
        const char *triple = is_musl ? NULL : cli_target_triple(tk);
        switch (tk) {
            case ZEUS_TARGET_ARM64_DARWIN:   sys_name = "Darwin";  sys_proc = "arm64";   break;
            case ZEUS_TARGET_X86_64_DARWIN:  sys_name = "Darwin";  sys_proc = "x86_64";  break;
            case ZEUS_TARGET_ARM64_LINUX:    sys_name = "Linux";   sys_proc = "aarch64"; break;
            case ZEUS_TARGET_X86_64_LINUX:   sys_name = "Linux";   sys_proc = "x86_64";  break;
            case ZEUS_TARGET_RISCV64_LINUX:  sys_name = "Linux";   sys_proc = "riscv64"; break;
            case ZEUS_TARGET_X86_64_WINDOWS: sys_name = "Windows"; sys_proc = "AMD64";   break;
            case ZEUS_TARGET_ARM64_WINDOWS:  sys_name = "Windows"; sys_proc = "ARM64";   break;
            case ZEUS_TARGET_WASM32:         sys_name = "Generic"; sys_proc = "wasm32";  break;
            case ZEUS_TARGET_WASM64:         sys_name = "Generic"; sys_proc = "wasm64";  break;
            case ZEUS_TARGET_HOST:           break;
        }
        if (is_musl) {
            triple = (tk == ZEUS_TARGET_ARM64_LINUX) ? "arm64-linux-musl"
                   : (tk == ZEUS_TARGET_X86_64_LINUX) ? "x86_64-linux-musl"
                   : "riscv64-linux-musl";
        }
        fprintf(out, "set(CMAKE_SYSTEM_NAME \"%s\")\n", sys_name);
        fprintf(out, "set(CMAKE_SYSTEM_PROCESSOR \"%s\")\n", sys_proc);
        fprintf(out, "set(CMAKE_C_COMPILER_TARGET \"%s\")\n", triple);
        if (safec_on) {
            fprintf(out, "set(CMAKE_C_FLAGS_INIT \"--target=%s -fsafe-c\")\n", triple);
        } else {
            fprintf(out, "set(CMAKE_C_FLAGS_INIT \"--target=%s\")\n", triple);
        }
        fputs("set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)\n", out);
    } else if (safec_on) {
        fputs("set(CMAKE_C_FLAGS_INIT \"-fsafe-c\")\n", out);
    }
}

static void print_usage(FILE *out) {
    fputs("Usage: zeus [options] <input.c|input.o>...\n"
          "\n"
          "General & Driver:\n"
          "  -h, --help                Show this help message\n"
          "  -V, --version, -v         Show Zeus version and default target\n"
          "  -dumpversion              Print Zeus version string\n"
          "  -dumpmachine              Print target triple\n"
          "  -O0, -O1, -O2, -Os        Set optimization level (default: -O1)\n"
          "  -std=<std>                Select C standard (c89/c99/c11/c17/c23, gnu*)\n"
          "  -g, -g0                   Emit / disable DWARF debug information\n"
          "  -E                        Preprocess only (emit C tokens to stdout or -o)\n"
          "  -S                        Compile to text assembly (.s)\n"
          "  -c                        Compile to object file without linking\n"
          "  -fsyntax-only             Check syntax and Safe C rules without codegen\n"
          "  -j [N|auto]               Compile multiple C files in parallel (default: 1)\n"
          "  -o <file>                 Write output to <file>\n"
          "  -x <lang>                 Specify input language (c, cpp-output, none)\n"
          "  @<file>                   Expand arguments from response file\n"
          "\n"
          "Preprocessor & Dependencies:\n"
          "  -I <dir>, -iquote <dir>   Add user header search path\n"
          "  -isystem <dir>            Add system header search path\n"
          "  -F <dir>, -iframework <d> Add user / system framework path (macOS)\n"
          "  -include <file>           Force-include header before input\n"
          "  -isysroot <dir>           Set SDK sysroot for system headers (macOS)\n"
          "  -nostdinc                 Disable default system include search paths\n"
          "  -D <name>[=<val>]         Define preprocessor macro\n"
          "  -U <name>                 Undefine preprocessor macro\n"
          "  -M, -MM, -MD, -MMD, -MP   Emit Makefile dependency rules\n"
          "  -MF <f>, -MT <t>, -MQ <t> Set dependency output file and target name(s)\n"
          "\n"
          "Warnings, Sanitizers & Diagnostics:\n"
          "  -W<warn>, -Werror[=<w>]   Enable warnings or promote warnings to errors\n"
          "  -w                        Suppress all warnings\n"
          "  -fsanitize=undefined|return\n"
          "                            Enable built-in SSA undefined-behavior checks\n"
          "  -fno-sanitize-recover=undefined\n"
          "                            Trap on sanitizer failure instead of continuing\n"
          "  -finstrument-functions    Emit __cyg_profile_func_enter/exit hooks\n"
          "  --diag-format=text|json   Set diagnostic format on stderr\n"
          "  -ferror-limit=<N>         Stop after N errors (0 = unlimited, default 64)\n"
          "  -f[no-]color-diagnostics  Force ANSI color diagnostics on or off\n"
          "  --timings                 Print per-phase compilation timings to stderr\n"
          "  --export-timings=json|<f> Export per-phase timings as JSON\n",
          out);
    fputs("\n"
          "Codegen, Linking & Execution:\n"
          "  -run                      Compile and execute via JIT (or run .zbc)\n"
          "  -run-interp               Compile and execute in bytecode VM\n"
          "  --emit-zbc                Compile C source to verified .zbc bytecode\n"
          "  --target=<triple>         Select target (arm64-darwin, arm64-linux,\n"
          "                            arm64-linux-musl, arm64-linux-gnu.2.28,\n"
          "                            arm64-windows, x86_64-darwin, x86_64-linux,\n"
          "                            x86_64-linux-musl, x86_64-linux-gnu.2.28,\n"
          "                            x86_64-windows, riscv64-linux,\n"
          "                            riscv64-linux-musl, wasm32, wasm64)\n"
          "  -arch <arm64|x86_64>      Select macOS target architecture\n"
          "  --sysroot=auto|<path>     Use zeus-sysroot (musl / mingw-w64 / glibc / darwin)\n"
          "  -shared, -dynamiclib      Build shared library (.dylib / .so / .dll)\n"
          "  -static                   Produce a statically linked ELF64 executable\n"
          "  -fPIC, -fPIE              Emit position-independent code\n"
          "  -fvisibility=default|hidden\n"
          "                            Set default ELF/Mach-O symbol visibility\n"
          "  -flto, -fno-lto           Enable / disable ThinLTO IR emission and linking\n"
          "  -rdynamic, --gc-sections  Export dynamic symbols / GC unused sections\n"
          "  -l<lib>, -l:<file>, -L<d> Pass library or search path to linker\n"
          "  -Wl,<arg>, -pthread       Pass linker option / enable pthread linking\n"
          "  --use-system-ld           Delegate final linking to host system linker\n"
          "  --entitlements <plist>    Embed macOS code-signing entitlements plist\n"
          "  -m[no-]sse3|ssse3|sse4.1|sse4.2|avx|avx2|fma\n"
          "                            Toggle x86_64 SIMD feature flags\n"
          "  -m[no-]crc|crypto|dotprod|fp16, -march=<arch>\n"
          "                            Toggle ARM64 architecture extensions\n"
          "  -ffp-contract=off|on|fast Control floating-point FMA contraction\n"
          "  --wasm-threads, --wasm-simd, --wasm-import-memory\n"
          "                            Configure WebAssembly target features\n"
          "  -mwasi-p2, -mwasi-component, --wit=<file>\n"
          "                            Target WASI Preview 2 or WIT Component Model\n"
          "\n"
          "Safe C (-fsafe-c):\n"
          "  -fsafe-c                  Enable Safe C memory and thread safety checks\n"
          "  -fsafe-c-bounds=M         Bounds mode: runtime (default) or proven\n"
          "  -fsafe-c-panic=M          Trap mode: trap (default) or msg\n"
          "  -fsafe-c-overflow=M       Integer overflow mode: trap|warn|off\n"
          "  -fsafe-c-contracts=<file> Load external declarative Safe C contract header\n"
          "  -fno-safe-c-link-check    Disable cross-TU Safe C contract symbols\n"
          "  -fno-safe-c-ownership     Disable ownership/borrow checks for this TU\n"
          "  -Rsafe-c-unsafe           Report __unsafe regions and legacy headers\n"
          "  -W[no-]unused-unsafe      Warn on redundant __unsafe regions\n"
          "\n"
          "Compiler Inspection:\n"
          "  --dump-tokens             Dump preprocessed token stream\n"
          "  --dump-ast                Dump parsed AST\n"
          "  --dump-ir                 Dump unoptimized SSA IR\n"
          "  --dump-ir-opt             Dump optimized SSA IR\n"
          "  --dump-asm                Dump emitted machine code\n"
          "  --verify-ir               Run IR verifier after every pass\n"
          "  --opt-fuel=N              Limit optimizer pass invocations (for pass bisection)\n"
          "  --disable-pass=<list>     Skip comma-separated optimizer pass name(s)\n"
          "  --dump-ir-after=<pass>    Dump SSA IR after named pass (or 'all')\n"
          "  --opt-notes               Emit optimizer fallback/decision notes\n"
          "  --dump-safec-cfg          Dump Safe C typed CFG and pointer kinds\n"
          "\n"
          "Tool Modes:\n"
          "  zeus --debug [opts] <file.c>... [-- args...]  Interactive source-level C debugger\n"
          "  zeus --repl                                   Interactive C REPL\n"
          "  zeus --lsp                                    Language Server Protocol server\n"
          "  zeus --dap                                    Debug Adapter Protocol server\n"
          "  zeus --wit-bindgen <world.wit> [-o <world.h>] Generate C11 WIT component header\n"
          "  zeus --ar [opts] <out.a> <obj>...             Create static/thin archive\n",
          out);
}

static ZeusStatus parse_define(ZeusContext *ctx, const char *arg) {
    const char *eq = strchr(arg, '=');
    if (eq == NULL) {
        return zeus_define_macro(ctx, arg, "1");
    }
    size_t name_len = (size_t)(eq - arg);
    if (name_len == 0) {
        return ZEUS_ERR_INVALID_ARG;
    }
    char *name = (char *)malloc(name_len + 1u);
    if (name == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    memcpy(name, arg, name_len);
    name[name_len] = '\0';
    ZeusStatus st = zeus_define_macro(ctx, name, eq + 1);
    free(name);
    return st;
}

static bool append_shell_quoted(ZeusBuf *b, const char *arg) {
#if defined(_WIN32)
    /* Windows CommandLineToArgvW / MSVCRT double-quote escaping (used with CreateProcessA) */
    if (!zeus_buf_push_u8(b, '"')) { return false; }
    for (const char *p = arg; *p != '\0'; ) {
        size_t bs = 0u;
        while (*p == '\\') { bs++; p++; }
        if (*p == '\0') {
            for (size_t k = 0u; k < bs * 2u; k++) {
                if (!zeus_buf_push_u8(b, '\\')) { return false; }
            }
            break;
        }
        if (*p == '"') {
            for (size_t k = 0u; k < bs * 2u + 1u; k++) {
                if (!zeus_buf_push_u8(b, '\\')) { return false; }
            }
            if (!zeus_buf_push_u8(b, '"')) { return false; }
            p++;
        } else {
            for (size_t k = 0u; k < bs; k++) {
                if (!zeus_buf_push_u8(b, '\\')) { return false; }
            }
            if (!zeus_buf_push_u8(b, (uint8_t)*p)) { return false; }
            p++;
        }
    }
    return zeus_buf_push_u8(b, '"');
#else
    if (!zeus_buf_push_u8(b, '\'')) { return false; }
    for (const char *p = arg; *p != '\0'; p++) {
        if (*p == '\'') {
            if (!zeus_buf_push_str(b, "'\\''")) { return false; }
        } else {
            if (!zeus_buf_push_u8(b, (uint8_t)*p)) { return false; }
        }
    }
    return zeus_buf_push_u8(b, '\'');
#endif
}

#if defined(_WIN32)
static int run_sys_link_cmd(char *cmdline) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return 1;
    }
    (void)WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD ec = 1;
    int rc = 1;
    if (GetExitCodeProcess(pi.hProcess, &ec)) {
        rc = (ec == 0) ? 0 : 1;
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return rc;
}
#endif

#if !defined(_WIN32) && !defined(__APPLE__)
static bool exe_exists_in_path(const char *name) {
    if (name == NULL || name[0] == '\0') { return false; }
    const char *path_env = getenv("PATH");
    if (path_env == NULL) { path_env = "/usr/local/bin:/usr/bin:/bin"; }
    const char *p = path_env;
    char cand[1024];
    while (*p != '\0') {
        const char *sep = strchr(p, ':');
        size_t dlen = (sep != NULL) ? (size_t)(sep - p) : strlen(p);
        if (dlen > 0u && dlen + 1u + strlen(name) + 1u < sizeof(cand)) {
            memcpy(cand, p, dlen);
            cand[dlen] = '/';
            memcpy(cand + dlen + 1u, name, strlen(name) + 1u);
            if (file_exists_readable(cand)) { return true; }
        }
        if (sep == NULL) { break; }
        p = sep + 1;
    }
    return false;
}
#endif

static bool assemble_asm_input(ZeusTargetKind tgt, const char *in_path, const char *out_path,
                               const char *sysroot, bool explicit_target,
                               const CliStrVec *asm_flags,
                               bool mode_md, bool mode_mmd, bool mode_mp,
                               const char *dep_file, const char *const *dep_targets,
                               const bool *dep_target_is_mq, size_t dep_target_count) {
    ZeusBuf cmd;
    zeus_buf_init(&cmd);

    bool ok = true;
#if defined(_WIN32)
    ok = zeus_buf_push_str(&cmd, "clang");
    if (ok && explicit_target && tgt != zeus_target_host_kind()) {
        const char *triple = NULL;
        switch (tgt) {
            case ZEUS_TARGET_ARM64_DARWIN:   triple = "arm64-apple-darwin"; break;
            case ZEUS_TARGET_X86_64_DARWIN:  triple = "x86_64-apple-darwin"; break;
            case ZEUS_TARGET_ARM64_LINUX:    triple = "aarch64-linux-gnu"; break;
            case ZEUS_TARGET_X86_64_LINUX:   triple = "x86_64-linux-gnu"; break;
            case ZEUS_TARGET_RISCV64_LINUX:  triple = "riscv64-linux-gnu"; break;
            case ZEUS_TARGET_ARM64_WINDOWS:  triple = "aarch64-w64-mingw32"; break;
            case ZEUS_TARGET_X86_64_WINDOWS: triple = "x86_64-w64-mingw32"; break;
            case ZEUS_TARGET_WASM32:         triple = "wasm32-wasi"; break;
            case ZEUS_TARGET_WASM64:         triple = "wasm64-wasi"; break;
            default: break;
        }
        if (triple != NULL) {
            ok = zeus_buf_push_str(&cmd, " -target ") && append_shell_quoted(&cmd, triple);
        }
    }
#elif defined(__APPLE__)
    ok = zeus_buf_push_str(&cmd, "cc");
    if (ok && tgt == ZEUS_TARGET_ARM64_DARWIN) {
        ok = zeus_buf_push_str(&cmd, " -arch arm64");
    } else if (ok && tgt == ZEUS_TARGET_X86_64_DARWIN) {
        ok = zeus_buf_push_str(&cmd, " -arch x86_64");
    } else if (ok && explicit_target) {
        const char *triple = NULL;
        switch (tgt) {
            case ZEUS_TARGET_ARM64_LINUX:    triple = "aarch64-linux-gnu"; break;
            case ZEUS_TARGET_X86_64_LINUX:   triple = "x86_64-linux-gnu"; break;
            case ZEUS_TARGET_RISCV64_LINUX:  triple = "riscv64-linux-gnu"; break;
            case ZEUS_TARGET_ARM64_WINDOWS:  triple = "aarch64-w64-mingw32"; break;
            case ZEUS_TARGET_X86_64_WINDOWS: triple = "x86_64-w64-mingw32"; break;
            case ZEUS_TARGET_WASM32:         triple = "wasm32-wasi"; break;
            case ZEUS_TARGET_WASM64:         triple = "wasm64-wasi"; break;
            default: break;
        }
        if (triple != NULL) {
            ok = zeus_buf_push_str(&cmd, " -target ") && append_shell_quoted(&cmd, triple);
        }
    }
#else
    if (!explicit_target || tgt == zeus_target_host_kind()) {
        ok = zeus_buf_push_str(&cmd, "cc");
    } else {
        const char *triple = NULL;
        switch (tgt) {
            case ZEUS_TARGET_ARM64_DARWIN:   triple = "arm64-apple-darwin"; break;
            case ZEUS_TARGET_X86_64_DARWIN:  triple = "x86_64-apple-darwin"; break;
            case ZEUS_TARGET_ARM64_LINUX:    triple = "aarch64-linux-gnu"; break;
            case ZEUS_TARGET_X86_64_LINUX:   triple = "x86_64-linux-gnu"; break;
            case ZEUS_TARGET_RISCV64_LINUX:  triple = "riscv64-linux-gnu"; break;
            case ZEUS_TARGET_ARM64_WINDOWS:  triple = "aarch64-w64-mingw32"; break;
            case ZEUS_TARGET_X86_64_WINDOWS: triple = "x86_64-w64-mingw32"; break;
            case ZEUS_TARGET_WASM32:         triple = "wasm32-wasi"; break;
            case ZEUS_TARGET_WASM64:         triple = "wasm64-wasi"; break;
            default: break;
        }
        char cross_gcc[128];
        cross_gcc[0] = '\0';
        if (triple != NULL) {
            (void)snprintf(cross_gcc, sizeof(cross_gcc), "%s-gcc", triple);
        }
        if (cross_gcc[0] != '\0' && exe_exists_in_path(cross_gcc)) {
            ok = zeus_buf_push_str(&cmd, cross_gcc);
        } else if (triple != NULL && exe_exists_in_path("clang")) {
            ok = zeus_buf_push_str(&cmd, "clang -target ") && append_shell_quoted(&cmd, triple);
        } else {
            ok = zeus_buf_push_str(&cmd, "cc");
        }
    }
#endif

    if (ok && sysroot != NULL && sysroot[0] != '\0') {
        ok = zeus_buf_push_str(&cmd, " -isysroot ") && append_shell_quoted(&cmd, sysroot);
    }

    if (asm_flags != NULL) {
        for (size_t i = 0u; i < asm_flags->count && ok; i++) {
            ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, asm_flags->items[i]);
        }
    }

    if (ok && mode_md) {
        ok = zeus_buf_push_str(&cmd, mode_mmd ? " -MMD" : " -MD");
        if (ok && mode_mp) { ok = zeus_buf_push_str(&cmd, " -MP"); }
        if (ok && dep_file != NULL) {
            ok = zeus_buf_push_str(&cmd, " -MF ") && append_shell_quoted(&cmd, dep_file);
        }
        for (size_t ti = 0u; ti < dep_target_count && ok; ti++) {
            const char *flag = (dep_target_is_mq != NULL && dep_target_is_mq[ti]) ? " -MQ " : " -MT ";
            ok = zeus_buf_push_str(&cmd, flag) && append_shell_quoted(&cmd, dep_targets[ti]);
        }
    }

    if (ok) {
        ok = zeus_buf_push_str(&cmd, " -c ") &&
             append_shell_quoted(&cmd, in_path) &&
             zeus_buf_push_str(&cmd, " -o ") &&
             append_shell_quoted(&cmd, out_path) &&
             zeus_buf_push_u8(&cmd, '\0');
    }

    int rc = 1;
    if (ok) {
#if defined(_WIN32)
        rc = run_sys_link_cmd((char *)cmd.data);
#else
        int s = system((const char *)cmd.data);
        rc = (s == 0) ? 0 : 1;
#endif
    }
    zeus_buf_free(&cmd);
    return rc == 0;
}

static void add_darwin_sdk_paths(ZeusContext *ctx, const char *sdk_root) {
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "%s/usr/include", sdk_root);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)zeus_add_system_include_path(ctx, buf);
    }
    n = snprintf(buf, sizeof(buf), "%s/System/Library/Frameworks", sdk_root);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)zeus_add_system_framework_path(ctx, buf);
    }
}

static void add_default_sys_includes(ZeusContext *ctx, const char *sysroot,
                                     const char *zeus_sysroot, bool is_musl) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
    (void)zeus_add_system_include_path(ctx, ZEUS_BUILTIN_INCLUDE_DIR);
#endif
    ZeusTargetKind tk = zeus_get_target(ctx);
    if (zeus_sysroot != NULL && zeus_sysroot[0] != '\0') {
        char sr_incs[2][1024];
        size_t n_sr = zeus_sysroot_include_dirs(zeus_sysroot, tk, is_musl, sr_incs, 2u);
        if (n_sr > 0u) {
            for (size_t i = 0u; i < n_sr; i++) {
                (void)zeus_add_system_include_path(ctx, sr_incs[i]);
            }
            return;
        }
    }
    if (tk == ZEUS_TARGET_ARM64_DARWIN || tk == ZEUS_TARGET_X86_64_DARWIN) {
        if (sysroot != NULL && sysroot[0] != '\0') {
            add_darwin_sdk_paths(ctx, sysroot);
            (void)zeus_add_system_framework_path(ctx, "/Library/Frameworks");
            return;
        }
        const char *env_sdk = getenv("SDKROOT");
        if (env_sdk != NULL && env_sdk[0] != '\0') {
            add_darwin_sdk_paths(ctx, env_sdk);
            (void)zeus_add_system_framework_path(ctx, "/Library/Frameworks");
            return;
        }
        static const char *const k_sdk_roots[] = {
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
        };
        char probe[1024];
        bool added_sdk = false;
        for (size_t si = 0u; si < ZEUS_ARRAY_LEN(k_sdk_roots); si++) {
            int n = snprintf(probe, sizeof(probe), "%s/usr/include/stdio.h", k_sdk_roots[si]);
            if (n > 0 && (size_t)n < sizeof(probe)) {
                FILE *pf = fopen(probe, "rb");
                if (pf != NULL) {
                    fclose(pf);
                    add_darwin_sdk_paths(ctx, k_sdk_roots[si]);
                    added_sdk = true;
                    break;
                }
            }
        }
        if (!added_sdk) {
            add_darwin_sdk_paths(ctx, k_sdk_roots[0]);
            add_darwin_sdk_paths(ctx, k_sdk_roots[1]);
        }
        (void)zeus_add_system_framework_path(ctx, "/Library/Frameworks");
    } else if (tk == ZEUS_TARGET_ARM64_LINUX || tk == ZEUS_TARGET_X86_64_LINUX ||
               tk == ZEUS_TARGET_RISCV64_LINUX) {
        if (sysroot != NULL && sysroot[0] != '\0') {
            char buf[1024];
            int n = snprintf(buf, sizeof(buf), "%s/usr/include", sysroot);
            if (n > 0 && (size_t)n < sizeof(buf)) {
                (void)zeus_add_system_include_path(ctx, buf);
            }
            return;
        }
        if (tk == ZEUS_TARGET_ARM64_LINUX) {
            (void)zeus_add_system_include_path(ctx, "/usr/include/aarch64-linux-gnu");
        } else if (tk == ZEUS_TARGET_RISCV64_LINUX) {
            (void)zeus_add_system_include_path(ctx, "/usr/riscv64-linux-gnu/include");
            (void)zeus_add_system_include_path(ctx, "/usr/include/riscv64-linux-gnu");
        } else {
            (void)zeus_add_system_include_path(ctx, "/usr/include/x86_64-linux-gnu");
        }
        (void)zeus_add_system_include_path(ctx, "/usr/local/include");
        (void)zeus_add_system_include_path(ctx, "/usr/include");
    } else if (tk == ZEUS_TARGET_ARM64_WINDOWS || tk == ZEUS_TARGET_X86_64_WINDOWS) {
        if (sysroot != NULL && sysroot[0] != '\0') {
            (void)zeus_add_system_include_path(ctx, sysroot);
            return;
        }
        const char *win_arch_inc = (tk == ZEUS_TARGET_ARM64_WINDOWS)
                                       ? "C:/llvm-mingw/aarch64-w64-mingw32/include"
                                       : "C:/llvm-mingw/x86_64-w64-mingw32/include";
        const char *win_candidates[2] = { "C:/llvm-mingw/include", win_arch_inc };
        char probe[1024];
        bool added_win = false;
        for (size_t wi = 0u; wi < 2u; wi++) {
            int n = snprintf(probe, sizeof(probe), "%s/stdio.h", win_candidates[wi]);
            if (n > 0 && (size_t)n < sizeof(probe)) {
                FILE *pf = fopen(probe, "rb");
                if (pf != NULL) {
                    fclose(pf);
                    (void)zeus_add_system_include_path(ctx, win_candidates[wi]);
                    added_win = true;
                }
            }
        }
        if (!added_win) {
            (void)zeus_add_system_include_path(ctx, win_candidates[0]);
            (void)zeus_add_system_include_path(ctx, win_candidates[1]);
        }
    }
}

typedef struct CliArgVec {
    char **items;
    size_t count;
    size_t cap;
} CliArgVec;

static bool argvec_push(CliArgVec *v, const char *s, size_t len) {
    if (v->count >= v->cap) {
        size_t nc = v->cap != 0u ? v->cap * 2u : 32u;
        char **ni = (char **)realloc(v->items, nc * sizeof(char *));
        if (ni == NULL) { return false; }
        v->items = ni;
        v->cap = nc;
    }
    char *copy = (char *)malloc(len + 1u);
    if (copy == NULL) { return false; }
    if (len > 0u) { memcpy(copy, s, len); }
    copy[len] = '\0';
    v->items[v->count++] = copy;
    return true;
}

static void argvec_free(CliArgVec *v) {
    for (size_t i = 0u; i < v->count; i++) { free(v->items[i]); }
    free(v->items);
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
}

static bool is_response_file_arg(const char *arg, const char *prev_arg) {
    if (arg == NULL || arg[0] != '@' || arg[1] == '\0') { return false; }
    if (strncmp(arg, "@rpath", 6u) == 0 ||
        strncmp(arg, "@loader_path", 12u) == 0 ||
        strncmp(arg, "@executable_path", 16u) == 0) {
        return false;
    }
    if (prev_arg != NULL &&
        (strcmp(prev_arg, "-install_name") == 0 ||
         strcmp(prev_arg, "-rpath") == 0)) {
        return false;
    }
    return true;
}

static bool expand_response_file(const char *path, CliArgVec *out,
                                 const char **stack, int depth, size_t *total_bytes) {
    if (depth >= 16) {
        fprintf(stderr, "zeus: error: response file nesting too deep ('@%s')\n", path);
        return false;
    }
    for (int si = 0; si < depth; si++) {
        if (strcmp(stack[si], path) == 0) {
            fprintf(stderr, "zeus: error: cyclic response file inclusion ('@%s')\n", path);
            return false;
        }
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "zeus: error: cannot open response file '%s'\n", path);
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return false; }
    long fsz = ftell(fp);
    if (fsz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return false; }
    size_t len = (size_t)fsz;
    const size_t k_max_rsp_bytes = 4u * 1024u * 1024u;
    if (len > k_max_rsp_bytes || *total_bytes > k_max_rsp_bytes - len) {
        fclose(fp);
        fprintf(stderr, "zeus: error: response file exceeds size limit ('@%s')\n", path);
        return false;
    }
    *total_bytes += len;
    char *buf = (char *)malloc(len + 1u);
    if (buf == NULL) { fclose(fp); return false; }
    if (len > 0u && fread(buf, 1u, len, fp) != len) { free(buf); fclose(fp); return false; }
    buf[len] = '\0';
    fclose(fp);

    stack[depth] = path;
    ZeusBuf tok;
    zeus_buf_init(&tok);
    size_t i = 0u;
    bool ok = true;
    while (i < len && ok) {
        while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) {
            i++;
        }
        if (i >= len) { break; }
        tok.len = 0u;
        char quote = '\0';
        while (i < len) {
            char c = buf[i];
            if (quote != '\0') {
                if (c == quote) { quote = '\0'; i++; continue; }
                if (c == '\\' && quote == '"' && i + 1u < len) {
                    i++;
                    if (!zeus_buf_push_u8(&tok, (uint8_t)buf[i++])) { ok = false; break; }
                    continue;
                }
                if (!zeus_buf_push_u8(&tok, (uint8_t)c)) { ok = false; break; }
                i++;
            } else {
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { break; }
                if (c == '\'' || c == '"') { quote = c; i++; continue; }
                if (c == '\\' && i + 1u < len) {
                    i++;
                    if (!zeus_buf_push_u8(&tok, (uint8_t)buf[i++])) { ok = false; break; }
                    continue;
                }
                if (!zeus_buf_push_u8(&tok, (uint8_t)c)) { ok = false; break; }
                i++;
            }
        }
        if (!ok) { break; }
        if (!zeus_buf_push_u8(&tok, 0u)) { ok = false; break; }
        const char *ts = (const char *)tok.data;
        if (out->count >= 65536u) {
            fprintf(stderr, "zeus: error: response file argument count limit exceeded\n");
            ok = false;
            break;
        }
        const char *prev_arg = (out->count > 0u) ? out->items[out->count - 1u] : NULL;
        if (is_response_file_arg(ts, prev_arg)) {
            ok = expand_response_file(ts + 1, out, stack, depth + 1, total_bytes);
        } else {
            ok = argvec_push(out, ts, tok.len - 1u);
        }
    }
    zeus_buf_free(&tok);
    free(buf);
    return ok;
}

static const char *cli_target_triple(ZeusTargetKind kind) {
    switch (kind) {
        case ZEUS_TARGET_ARM64_DARWIN:  return "arm64-apple-darwin";
        case ZEUS_TARGET_ARM64_LINUX:   return "aarch64-linux-gnu";
        case ZEUS_TARGET_ARM64_WINDOWS: return "aarch64-pc-windows-msvc";
        case ZEUS_TARGET_X86_64_DARWIN: return "x86_64-apple-darwin";
        case ZEUS_TARGET_X86_64_LINUX:  return "x86_64-linux-gnu";
        case ZEUS_TARGET_X86_64_WINDOWS:return "x86_64-pc-windows-msvc";
        case ZEUS_TARGET_RISCV64_LINUX: return "riscv64-linux-gnu";
        case ZEUS_TARGET_WASM32:        return "wasm32-wasi";
        case ZEUS_TARGET_WASM64:        return "wasm64-wasi";
        case ZEUS_TARGET_HOST:
        default:                        return zeus_target_name(kind);
    }
}

static void make_default_out_name(const char *input, const char *ext, char *buf, size_t cap) {
    const char *base = strrchr(input, '/');
    const char *bslash = strrchr(input, '\\');
    if (bslash != NULL && (base == NULL || bslash > base)) { base = bslash; }
    base = (base != NULL) ? base + 1 : input;
    size_t bl = strlen(base);
    if (bl >= 2u && (strcmp(base + bl - 2u, ".c") == 0 || strcmp(base + bl - 2u, ".i") == 0 ||
                     strcmp(base + bl - 2u, ".s") == 0 || strcmp(base + bl - 2u, ".S") == 0)) {
        bl -= 2u;
    }
    size_t el = strlen(ext);
    if (bl + el + 1u > cap) { bl = cap > el + 1u ? cap - el - 1u : 0u; }
    if (bl > 0u) { memcpy(buf, base, bl); }
    memcpy(buf + bl, ext, el + 1u);
}

static size_t cli_detect_cpu_count(void) {
#if defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD n = si.dwNumberOfProcessors;
    if (n < 1u) { return 1u; }
    if (n > 64u) { return 64u; }
    return (size_t)n;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1) { return 1u; }
    if (n > 64) { return 64u; }
    return (size_t)n;
#endif
}

static bool cli_parse_jobs_num(const char *s, size_t *out) {
    if (s == NULL || s[0] == '\0') { return false; }
    size_t val = 0u;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') { return false; }
        size_t d = (size_t)(*p - '0');
        if (val > (64u - d) / 10u) {
            for (const char *q = p + 1; *q != '\0'; q++) {
                if (*q < '0' || *q > '9') { return false; }
            }
            *out = 64u;
            return true;
        }
        val = val * 10u + d;
    }
    if (val == 0u) { return false; }
    *out = val;
    return true;
}

typedef struct CliMacroOp {
    bool is_undef;
    const char *arg;
} CliMacroOp;

typedef struct CliMacroOpVec {
    CliMacroOp *items;
    size_t count;
    size_t cap;
} CliMacroOpVec;

static bool cli_macroop_push(CliMacroOpVec *v, bool is_undef, const char *arg) {
    if (v->count >= v->cap) {
        size_t ncap = 16u;
        if (v->cap != 0u && !zeus_mul_size(v->cap, 2u, &ncap)) { return false; }
        CliMacroOp *next = (CliMacroOp *)zeus_realloc_array(v->items, ncap, sizeof(CliMacroOp));
        if (next == NULL) { return false; }
        v->items = next;
        v->cap = ncap;
    }
    v->items[v->count].is_undef = is_undef;
    v->items[v->count].arg = arg;
    v->count++;
    return true;
}

static void cli_macroop_free(CliMacroOpVec *v) {
    free(v->items);
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
}

typedef struct CliCompileCfg {
    ZeusTargetKind target;
    ZeusOptLevel opt_level;
    ZeusStdVersion std_ver;
    uint32_t dump_flags;
    int64_t opt_fuel;
    const char *opt_disable_passes;
    const char *opt_dump_ir_after;
    bool opt_notes;
    bool debug_info;
    bool lto;
    bool instrument_functions;
    ZeusVisibility vis;
    uint32_t target_features;
    const char *wasm_wit_path;
    uint32_t safec_flags;
    ZeusSafeCBoundsMode safec_bounds;
    uint32_t ubsan_flags;
    bool syntax_only;
    ZeusColorMode color_mode;
    size_t error_limit;
    bool track_deps;
    bool no_stdinc;
    const char *sysroot;
    const char *zeus_sysroot;
    bool is_musl;
    CliStrVec inc_dirs;
    CliStrVec sys_inc_dirs;
    CliStrVec fw_paths;
    CliStrVec sys_fw_paths;
    CliStrVec force_incs;
    CliStrVec safec_contracts;
    CliStrVec warn_flags;
    CliMacroOpVec macro_ops;
    CliStrVec asm_flags;
    CliStrVec link_fw_dirs;
} CliCompileCfg;

static void cli_compile_cfg_free(CliCompileCfg *c) {
    cli_strvec_free(&c->inc_dirs);
    cli_strvec_free(&c->sys_inc_dirs);
    cli_strvec_free(&c->fw_paths);
    cli_strvec_free(&c->sys_fw_paths);
    cli_strvec_free(&c->force_incs);
    cli_strvec_free(&c->safec_contracts);
    cli_strvec_free(&c->warn_flags);
    cli_macroop_free(&c->macro_ops);
    cli_strvec_free(&c->asm_flags);
    cli_strvec_free(&c->link_fw_dirs);
}

static void cli_sync_compile_cfg(CliCompileCfg *cfg, const ZeusContext *ctx,
                                 uint32_t dump_flags, uint32_t safec_flags,
                                 ZeusSafeCBoundsMode safec_bounds, bool syntax_only,
                                 ZeusColorMode color_mode, bool track_deps,
                                 bool no_stdinc, const char *sysroot,
                                 const char *zeus_sysroot, bool is_musl) {
    cfg->target = zeus_get_target(ctx);
    cfg->opt_level = zeus_get_opt_level(ctx);
    cfg->std_ver = zeus_get_std(ctx);
    cfg->dump_flags = dump_flags;
    cfg->debug_info = zeus_get_debug_info(ctx);
    cfg->lto = zeus_get_lto(ctx);
    cfg->instrument_functions = zeus_get_instrument_functions(ctx);
    cfg->vis = zeus_get_visibility(ctx);
    cfg->target_features = zeus_get_target_features(ctx);
    cfg->safec_flags = safec_flags;
    cfg->safec_bounds = safec_bounds;
    cfg->ubsan_flags = zeus_get_ubsan(ctx);
    cfg->syntax_only = syntax_only;
    cfg->color_mode = color_mode;
    cfg->error_limit = zeus_get_error_limit(ctx);
    cfg->track_deps = track_deps;
    cfg->no_stdinc = no_stdinc;
    cfg->sysroot = sysroot;
    cfg->zeus_sysroot = zeus_sysroot;
    cfg->is_musl = is_musl;
}

static bool cli_apply_compile_cfg(ZeusContext *wctx, const CliCompileCfg *cfg) {
    if (wctx == NULL || cfg == NULL) { return false; }
    if (zeus_set_target(wctx, cfg->target) != ZEUS_OK) { return false; }
    if (zeus_set_opt_level(wctx, cfg->opt_level) != ZEUS_OK) { return false; }
    zeus_set_std(wctx, cfg->std_ver);
    zeus_set_dump_flags(wctx, cfg->dump_flags);
    zeus_set_opt_fuel(wctx, cfg->opt_fuel);
    if (cfg->opt_disable_passes != NULL &&
        zeus_set_disable_passes(wctx, cfg->opt_disable_passes) != ZEUS_OK) {
        return false;
    }
    if (cfg->opt_dump_ir_after != NULL &&
        zeus_set_dump_ir_after(wctx, cfg->opt_dump_ir_after) != ZEUS_OK) {
        return false;
    }
    zeus_set_opt_notes(wctx, cfg->opt_notes);
    zeus_set_debug_info(wctx, cfg->debug_info);
    zeus_set_lto(wctx, cfg->lto);
    zeus_set_instrument_functions(wctx, cfg->instrument_functions);
    zeus_set_visibility(wctx, cfg->vis);
    zeus_set_target_features(wctx, cfg->target_features);
    if (cfg->wasm_wit_path != NULL &&
        zeus_set_wasm_wit_path(wctx, cfg->wasm_wit_path) != ZEUS_OK) {
        return false;
    }
    zeus_set_safe_c(wctx, cfg->safec_flags, cfg->safec_bounds);
    zeus_set_ubsan(wctx, cfg->ubsan_flags);
    zeus_set_syntax_only(wctx, cfg->syntax_only);
    zeus_set_color_mode(wctx, cfg->color_mode);
    zeus_set_error_limit(wctx, cfg->error_limit);
    zeus_set_track_deps(wctx, cfg->track_deps);
    for (size_t i = 0u; i < cfg->inc_dirs.count; i++) {
        if (zeus_add_include_path(wctx, cfg->inc_dirs.items[i]) != ZEUS_OK) { return false; }
    }
    for (size_t i = 0u; i < cfg->sys_inc_dirs.count; i++) {
        if (zeus_add_system_include_path(wctx, cfg->sys_inc_dirs.items[i]) != ZEUS_OK) { return false; }
    }
    for (size_t i = 0u; i < cfg->fw_paths.count; i++) {
        if (zeus_add_framework_path(wctx, cfg->fw_paths.items[i]) != ZEUS_OK) { return false; }
    }
    for (size_t i = 0u; i < cfg->sys_fw_paths.count; i++) {
        if (zeus_add_system_framework_path(wctx, cfg->sys_fw_paths.items[i]) != ZEUS_OK) { return false; }
    }
    for (size_t i = 0u; i < cfg->force_incs.count; i++) {
        if (zeus_add_force_include(wctx, cfg->force_incs.items[i]) != ZEUS_OK) { return false; }
    }
    for (size_t i = 0u; i < cfg->safec_contracts.count; i++) {
        if (zeus_add_safec_contracts_file(wctx, cfg->safec_contracts.items[i]) != ZEUS_OK) {
            return false;
        }
    }
    for (size_t i = 0u; i < cfg->warn_flags.count; i++) {
        (void)zeus_parse_warn_flag(wctx, cfg->warn_flags.items[i]);
    }
    for (size_t i = 0u; i < cfg->macro_ops.count; i++) {
        if (cfg->macro_ops.items[i].is_undef) {
            if (zeus_undef_macro(wctx, cfg->macro_ops.items[i].arg) != ZEUS_OK) { return false; }
        } else {
            if (parse_define(wctx, cfg->macro_ops.items[i].arg) != ZEUS_OK) { return false; }
        }
    }
    if (!cfg->no_stdinc) {
        add_default_sys_includes(wctx, cfg->sysroot, cfg->zeus_sysroot, cfg->is_musl);
    }
    return true;
}

typedef struct CliParJob {
    const char *in_path;
    const char *out_path; /* NULL => syntax-only */
    bool is_asm;
    bool emit_asm;        /* true => -S text assembly; false => -c object file */
    bool emit_dep;
    const char *dep_file;
    bool mode_mmd;
    bool mode_mp;
    const char *const *dep_targets;
    const bool *dep_target_is_mq;
    size_t dep_target_count;
    ZeusContext *wctx;
    bool failed;
} CliParJob;

typedef struct CliParPool {
    const CliCompileCfg *cfg;
    bool explicit_target;
    CliParJob *jobs;
    size_t job_count;
    size_t next_idx;
    size_t first_fail_idx;
#if defined(_WIN32)
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
} CliParPool;

static void cli_par_lock(CliParPool *p) {
#if defined(_WIN32)
    EnterCriticalSection(&p->mu);
#else
    (void)pthread_mutex_lock(&p->mu);
#endif
}

static void cli_par_unlock(CliParPool *p) {
#if defined(_WIN32)
    LeaveCriticalSection(&p->mu);
#else
    (void)pthread_mutex_unlock(&p->mu);
#endif
}

static void cli_par_exec_one(CliParPool *pool, CliParJob *job) {
    if (job->is_asm) {
        if (!assemble_asm_input(pool->cfg->target, job->in_path, job->out_path,
                                pool->cfg->sysroot, pool->explicit_target,
                                &pool->cfg->asm_flags, job->emit_dep, job->mode_mmd,
                                job->mode_mp, job->dep_file, job->dep_targets,
                                job->dep_target_is_mq, job->dep_target_count)) {
            job->failed = true;
        }
        return;
    }
    ZeusContext *wctx = zeus_new();
    if (wctx == NULL || !cli_apply_compile_cfg(wctx, pool->cfg)) {
        if (wctx != NULL) { zeus_free(wctx); }
        job->failed = true;
        return;
    }
    ZeusStatus st = zeus_compile_file(wctx, job->in_path);
    if (st == ZEUS_OK && job->out_path != NULL) {
        st = job->emit_asm ? zeus_emit_asm_file(wctx, job->out_path)
                           : zeus_emit_object_file(wctx, job->out_path);
    }
    if (st == ZEUS_OK && job->emit_dep) {
        char def_d[1024];
        make_default_out_name(job->out_path, ".d", def_d, sizeof(def_d));
        const char *dp = (job->dep_file != NULL) ? job->dep_file : def_d;
        const char *def_targets[1] = { job->out_path };
        bool def_mq[1] = { false };
        const char *const *tgts = (job->dep_target_count > 0u) ? job->dep_targets : def_targets;
        const bool *mqs = (job->dep_target_count > 0u) ? job->dep_target_is_mq : def_mq;
        size_t tcnt = (job->dep_target_count > 0u) ? job->dep_target_count : 1u;
        st = zeus_write_depfile_ex(wctx, dp, tgts, mqs, tcnt,
                                   job->in_path, job->mode_mp, job->mode_mmd);
    }
    job->wctx = wctx;
    job->failed = (st != ZEUS_OK);
}

#if defined(_WIN32)
static unsigned __stdcall cli_par_worker(void *arg)
#else
static void *cli_par_worker(void *arg)
#endif
{
    CliParPool *pool = (CliParPool *)arg;
    for (;;) {
        cli_par_lock(pool);
        if (pool->next_idx >= pool->job_count || pool->next_idx > pool->first_fail_idx) {
            cli_par_unlock(pool);
            break;
        }
        size_t idx = pool->next_idx++;
        cli_par_unlock(pool);

        CliParJob *job = &pool->jobs[idx];
        cli_par_exec_one(pool, job);
        if (job->failed) {
            cli_par_lock(pool);
            if (idx < pool->first_fail_idx) {
                pool->first_fail_idx = idx;
            }
            cli_par_unlock(pool);
        }
    }
#if defined(_WIN32)
    return 0u;
#else
    return NULL;
#endif
}

static bool cli_run_parallel_compile(const CliCompileCfg *cfg, bool explicit_target,
                                     CliParJob *jobs, size_t job_count,
                                     size_t parallel_jobs, bool diag_format_json) {
    if (job_count == 0u) { return true; }
    size_t nthreads = parallel_jobs;
    if (nthreads < 1u) { nthreads = 1u; }
    if (nthreads > job_count) { nthreads = job_count; }
    if (nthreads > 64u) { nthreads = 64u; }

    CliParPool pool;
    memset(&pool, 0, sizeof(pool));
    pool.cfg = cfg;
    pool.explicit_target = explicit_target;
    pool.jobs = jobs;
    pool.job_count = job_count;
    pool.next_idx = 0u;
    pool.first_fail_idx = SIZE_MAX;

#if defined(_WIN32)
    InitializeCriticalSection(&pool.mu);
    HANDLE threads[64];
    size_t spawned = 0u;
    for (size_t t = 0u; t < nthreads; t++) {
        uintptr_t h = _beginthreadex(NULL, 0u, cli_par_worker, &pool, 0u, NULL);
        if (h != 0u) {
            threads[spawned++] = (HANDLE)h;
        }
    }
    if (spawned == 0u) {
        (void)cli_par_worker(&pool);
    } else {
        for (size_t t = 0u; t < spawned; t++) {
            (void)WaitForSingleObject(threads[t], INFINITE);
            CloseHandle(threads[t]);
        }
    }
    DeleteCriticalSection(&pool.mu);
#else
    (void)pthread_mutex_init(&pool.mu, NULL);
    pthread_t threads[64];
    size_t spawned = 0u;
    for (size_t t = 0u; t < nthreads; t++) {
        if (pthread_create(&threads[spawned], NULL, cli_par_worker, &pool) == 0) {
            spawned++;
        }
    }
    if (spawned == 0u) {
        (void)cli_par_worker(&pool);
    } else {
        for (size_t t = 0u; t < spawned; t++) {
            (void)pthread_join(threads[t], NULL);
        }
    }
    (void)pthread_mutex_destroy(&pool.mu);
#endif

    /* Emit diagnostics in exact CLI input order (stopping at first failing TU to match -j1) */
    bool all_ok = true;
    ZeusBuf jall;
    zeus_buf_init(&jall);
    bool jhas_any = false;
    if (diag_format_json) {
        (void)zeus_buf_push_u8(&jall, '[');
    }
    for (size_t i = 0u; i < job_count; i++) {
        ZeusContext *wctx = jobs[i].wctx;
        if (wctx != NULL) {
            size_t dc = zeus_diag_count(wctx);
            if (!diag_format_json) {
                for (size_t d = 0u; d < dc; d++) {
                    zeus_print_diag(wctx, zeus_diag_get(wctx, d), stderr);
                }
            } else if (dc > 0u) {
                size_t need = zeus_format_diags_json(wctx, NULL, 0u);
                char *jb = (char *)malloc(need + 1u);
                if (jb != NULL) {
                    (void)zeus_format_diags_json(wctx, jb, need + 1u);
                    if (need > 2u && jb[0] == '[' && jb[need - 1u] == ']') {
                        if (jhas_any) { (void)zeus_buf_push_u8(&jall, ','); }
                        (void)zeus_buf_push_bytes(&jall, jb + 1, need - 2u);
                        jhas_any = true;
                    }
                    free(jb);
                }
            }
        }
        if (jobs[i].failed) {
            all_ok = false;
            break;
        }
    }
    if (diag_format_json && (jhas_any || !all_ok)) {
        (void)zeus_buf_push_str(&jall, "]\n");
        if (jall.len > 0u) {
            (void)fwrite(jall.data, 1u, jall.len, stderr);
        }
    }
    zeus_buf_free(&jall);

    for (size_t i = 0u; i < job_count; i++) {
        if (jobs[i].wctx != NULL) {
            zeus_free(jobs[i].wctx);
            jobs[i].wctx = NULL;
        }
    }
    return all_ok;
}

int main(int argc, char **argv) {
    CliArgVec exp_args;
    memset(&exp_args, 0, sizeof(exp_args));
    const char *rsp_stack[17];
    size_t rsp_total_bytes = 0u;
    for (int i = 0; i < argc; i++) {
        const char *prev_arg = (exp_args.count > 1u) ? exp_args.items[exp_args.count - 1u] : NULL;
        if (i > 0 && is_response_file_arg(argv[i], prev_arg)) {
            if (!expand_response_file(argv[i] + 1, &exp_args, rsp_stack, 0, &rsp_total_bytes)) {
                argvec_free(&exp_args);
                return 1;
            }
        } else if (!argvec_push(&exp_args, argv[i], strlen(argv[i]))) {
            argvec_free(&exp_args);
            return 1;
        }
    }
    argc = (int)exp_args.count;
    argv = exp_args.items;

    /* Multi-call symlink dispatch: zeus-ar / zeus-ranlib / zeus-dlltool / zeus-cc */
    if (argc >= 1) {
        if (cli_progname_eq(argv[0], "zeus-ar")) {
            int rc = run_ar_subcommand_at(argc, argv, 1);
            argvec_free(&exp_args);
            return rc;
        }
        if (cli_progname_eq(argv[0], "zeus-ranlib")) {
            int rc = run_ranlib_subcommand_at(argc, argv, 1);
            argvec_free(&exp_args);
            return rc;
        }
        if (cli_progname_eq(argv[0], "zeus-dlltool")) {
            int rc = run_dlltool_subcommand_at(argc, argv, 1);
            argvec_free(&exp_args);
            return rc;
        }
    }

    if (argc >= 2) {
        const char *a1 = argv[1];
        bool is_flag_ar = (strcmp(a1, "--ar") == 0);
        bool is_flag_ranlib = (strcmp(a1, "--ranlib") == 0);
        bool is_flag_dlltool = (strcmp(a1, "--dlltool") == 0);
        bool is_flag_wit = (strcmp(a1, "--wit-bindgen") == 0);
        bool is_flag_repl = (strcmp(a1, "--repl") == 0);
        bool is_flag_lsp = (strcmp(a1, "--lsp") == 0);
        bool is_flag_dap = (strcmp(a1, "--dap") == 0);
        bool is_flag_debug = (strcmp(a1, "--debug") == 0);
        /* Preserve legacy positional aliases ONLY when argv[1] does not exist on disk
         * so CC=zeus is 100% immune to colliding with files named debug/repl/lsp/dap/ar. */
        bool on_disk = (!is_flag_ar && !is_flag_ranlib && !is_flag_dlltool &&
                        !is_flag_wit && !is_flag_repl &&
                        !is_flag_lsp && !is_flag_dap && !is_flag_debug)
                           ? path_exists_on_disk(a1)
                           : false;
        if (!on_disk && strcmp(a1, "cc") == 0 && !cli_progname_eq(argv[0], "zeus-cc")) {
            /* Shift `zeus cc ...` -> `zeus ...` */
            for (int k = 1; k + 1 < argc; k++) { argv[k] = argv[k + 1]; }
            argc--;
        } else if (is_flag_ar || (!on_disk && strcmp(a1, "ar") == 0)) {
            int rc = run_ar_subcommand_at(argc, argv, 2);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_ranlib || (!on_disk && strcmp(a1, "ranlib") == 0)) {
            int rc = run_ranlib_subcommand_at(argc, argv, 2);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_dlltool || (!on_disk && strcmp(a1, "dlltool") == 0)) {
            int rc = run_dlltool_subcommand_at(argc, argv, 2);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_wit || (!on_disk && strcmp(a1, "wit-bindgen") == 0)) {
            int rc = run_wit_bindgen_subcommand(argc, argv);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_repl || (!on_disk && strcmp(a1, "repl") == 0)) {
            int rc = zeus_repl_tui_main(argc - 1, argv + 1);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_lsp || (!on_disk && strcmp(a1, "lsp") == 0)) {
            int rc = zeus_lsp_main(argc - 1, argv + 1);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_dap || (!on_disk && strcmp(a1, "dap") == 0)) {
            int rc = zeus_dap_main(argc - 1, argv + 1);
            argvec_free(&exp_args);
            return rc;
        } else if (is_flag_debug || (!on_disk && strcmp(a1, "debug") == 0)) {
            int rc = zeus_debug_cli_main(argc - 1, argv + 1);
            argvec_free(&exp_args);
            return rc;
        }
    }

    if (argc == 1) {
        fprintf(stderr, "zeus: error: no input files\n"
                        "Try 'zeus --help' for usage, or 'zeus repl' for the interactive REPL.\n");
        argvec_free(&exp_args);
        return 1;
    }

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) {
        fprintf(stderr, "zeus: fatal error: out of memory\n");
        argvec_free(&exp_args);
        return 1;
    }
    zeus_set_diag_cb(ctx, cli_diag_cb, ctx);

    bool mode_run = false;
    bool mode_run_interp = false;
    bool mode_emit_zbc = false;
    bool mode_preprocess = false;
    bool mode_asm = false;
    bool mode_compile_only = false;
    bool mode_syntax_only = false;
    bool mode_dumpmachine = false;
    bool mode_print_cmake = false;
    bool diag_format_json = false;
    bool mode_dep_only = false;
    bool mode_md = false;
    bool mode_mmd = false;
    bool mode_mp = false;
    bool no_stdinc = false;
    bool use_system_ld = false;
    bool flag_pthread = false;
    bool refused_no_bounds = false;
    bool explicit_target = false;
    bool is_musl_target = false;
    bool is_gnu_target = false;
    bool has_glibc_ver = false;
    uint32_t glibc_maj = 2u;
    uint32_t glibc_min = 28u;
    uint32_t safec_flags = ZEUS_SAFEC_NONE;
    ZeusSafeCBoundsMode safec_bounds = ZEUS_SAFEC_BOUNDS_DEFAULT;
    uint32_t link_flags = ZEUS_LINK_NONE;
    const char *sysroot = NULL;
    const char *zeus_sysroot_arg = NULL;
    char zeus_sysroot_resolved[1024];
    zeus_sysroot_resolved[0] = '\0';
    const char *out_path = NULL;
    const char *entitlements_path = NULL;
    CliTimingOpts topt;
    memset(&topt, 0, sizeof(topt));
    topt.start_us = cli_now_us();
    const char *dep_file = NULL;
    const char *dep_targets[32];
    bool dep_target_is_mq[32];
    size_t dep_target_count = 0u;
    uint32_t dump_flags = ZEUS_DUMP_NONE;
    ZeusColorMode color_mode = ZEUS_COLOR_AUTO;
    size_t parallel_jobs = 1u;

    const char **inputs = (const char **)calloc((size_t)(argc > 0 ? argc : 1), sizeof(const char *));
    size_t input_count = 0u;
    const char **ld_flags = (const char **)calloc((size_t)(argc > 0 ? argc : 1), sizeof(const char *));
    size_t ld_flag_count = 0u;
    CliCompileCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.opt_fuel = -1;
    int run_arg_start = argc;

    {
        const char *env_fuel = getenv("ZEUS_OPT_FUEL");
        if (env_fuel != NULL && env_fuel[0] != '\0') {
            char *ep = NULL;
            long long fv = strtoll(env_fuel, &ep, 10);
            if (ep != env_fuel && *ep == '\0' && fv >= 0) {
                cfg.opt_fuel = (int64_t)fv;
            }
        }
        const char *env_dis = getenv("ZEUS_DISABLE_PASS");
        if (env_dis != NULL && env_dis[0] != '\0') {
            cfg.opt_disable_passes = env_dis;
        }
        const char *env_dump = getenv("ZEUS_DUMP_IR_AFTER");
        if (env_dump != NULL && env_dump[0] != '\0') {
            cfg.opt_dump_ir_after = env_dump;
        }
        const char *env_notes = getenv("ZEUS_OPT_NOTES");
        if (env_notes != NULL && env_notes[0] != '\0' && strcmp(env_notes, "0") != 0) {
            cfg.opt_notes = true;
        }
    }

    if (inputs == NULL || ld_flags == NULL) {
        free(inputs);
        free(ld_flags);
        zeus_free(ctx);
        argvec_free(&exp_args);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if ((mode_run || mode_run_interp) && input_count > 0u) {
            if (has_suffix(arg, ".c")) {
                inputs[input_count++] = arg;
                continue;
            }
            run_arg_start = (strcmp(arg, "--") == 0) ? (i + 1) : i;
            break;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(stdout);
            cli_compile_cfg_free(&cfg);
            free(inputs);
            free(ld_flags);
            zeus_free(ctx);
            argvec_free(&exp_args);
            return 0;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0 || strcmp(arg, "-v") == 0) {
            printf("zeus %s (default target: %s)\n",
                   zeus_version(), zeus_target_name(zeus_get_target(ctx)));
            if (strcmp(arg, "-v") != 0 || argc == 2) {
                cli_compile_cfg_free(&cfg);
                free(inputs);
                free(ld_flags);
                zeus_free(ctx);
                argvec_free(&exp_args);
                return 0;
            }
            continue;
        }
        if (strcmp(arg, "-dumpversion") == 0) {
            printf("%s\n", zeus_version());
            cli_compile_cfg_free(&cfg);
            free(inputs);
            free(ld_flags);
            zeus_free(ctx);
            argvec_free(&exp_args);
            return 0;
        }
        if (strcmp(arg, "-dumpmachine") == 0) {
            mode_dumpmachine = true;
            continue;
        }
        if (strcmp(arg, "-O0") == 0) { (void)zeus_set_opt_level(ctx, ZEUS_OPT_O0); continue; }
        if (strcmp(arg, "-O1") == 0 || strcmp(arg, "-O") == 0 || strcmp(arg, "-Og") == 0) {
            (void)zeus_set_opt_level(ctx, ZEUS_OPT_O1);
            continue;
        }
        if (strcmp(arg, "-O2") == 0 || strcmp(arg, "-O3") == 0) {
            (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
            continue;
        }
        if (strcmp(arg, "-Os") == 0 || strcmp(arg, "-Oz") == 0) {
            (void)zeus_set_opt_level(ctx, ZEUS_OPT_OS);
            continue;
        }
        if (strcmp(arg, "-run") == 0) { mode_run = true; continue; }
        if (strcmp(arg, "-run-interp") == 0 || strcmp(arg, "--run-interp") == 0) {
            mode_run_interp = true;
            continue;
        }
        if (strcmp(arg, "--emit-zbc") == 0) {
            mode_emit_zbc = true;
            continue;
        }
        if (strcmp(arg, "-E") == 0) { mode_preprocess = true; continue; }
        if (strcmp(arg, "-S") == 0) { mode_asm = true; continue; }
        if (strcmp(arg, "-c") == 0) { mode_compile_only = true; continue; }
        if (strcmp(arg, "-j") == 0) {
            if (i + 1 < argc && strcmp(argv[i + 1], "auto") == 0) {
                i++;
                parallel_jobs = cli_detect_cpu_count();
            } else if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') {
                size_t jn = 1u;
                if (!cli_parse_jobs_num(argv[++i], &jn)) {
                    fprintf(stderr, "zeus: error: invalid argument to '-j'\n");
                    goto fail_cli;
                }
                parallel_jobs = jn;
            } else {
                parallel_jobs = cli_detect_cpu_count();
            }
            continue;
        }
        if (strncmp(arg, "-j", 2u) == 0 && arg[2] != '\0') {
            if (strcmp(arg + 2, "auto") == 0) {
                parallel_jobs = cli_detect_cpu_count();
            } else {
                size_t jn = 1u;
                if (!cli_parse_jobs_num(arg + 2, &jn)) {
                    fprintf(stderr, "zeus: error: invalid argument to '-j'\n");
                    goto fail_cli;
                }
                parallel_jobs = jn;
            }
            continue;
        }
        if (strcmp(arg, "-M") == 0) { mode_dep_only = true; mode_md = true; mode_mmd = false; continue; }
        if (strcmp(arg, "-MM") == 0) { mode_dep_only = true; mode_md = true; mode_mmd = true; continue; }
        if (strcmp(arg, "-MD") == 0) { mode_md = true; mode_mmd = false; continue; }
        if (strcmp(arg, "-MMD") == 0) { mode_md = true; mode_mmd = true; continue; }
        if (strcmp(arg, "-MP") == 0) { mode_mp = true; continue; }
        if (strncmp(arg, "-MF", 3u) == 0) {
            const char *f = arg[3] != '\0' ? arg + 3 : (i + 1 < argc ? argv[++i] : NULL);
            if (f == NULL) {
                fprintf(stderr, "zeus: error: missing argument to '-MF'\n");
                goto fail_cli;
            }
            dep_file = f;
            mode_md = true;
            continue;
        }
        if (strncmp(arg, "-MT", 3u) == 0 || strncmp(arg, "-MQ", 3u) == 0) {
            bool is_mq = (arg[2] == 'Q');
            const char *t = arg[3] != '\0' ? arg + 3 : (i + 1 < argc ? argv[++i] : NULL);
            if (t == NULL) {
                fprintf(stderr, "zeus: error: missing argument to '%s'\n", arg);
                goto fail_cli;
            }
            if (dep_target_count < 32u) {
                dep_targets[dep_target_count] = t;
                dep_target_is_mq[dep_target_count] = is_mq;
                dep_target_count++;
            }
            continue;
        }
        if (strcmp(arg, "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "zeus: error: missing argument to '-o'\n");
                goto fail_cli;
            }
            out_path = argv[++i];
            continue;
        }
        if (strncmp(arg, "-o", 2u) == 0 && arg[2] != '\0') {
            out_path = arg + 2;
            continue;
        }
        if (strncmp(arg, "-I", 2u) == 0) {
            const char *dir = arg[2] != '\0' ? arg + 2 : (i + 1 < argc ? argv[++i] : NULL);
            if (dir == NULL || zeus_add_include_path(ctx, dir) != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '-I' include path\n");
                goto fail_cli;
            }
            (void)cli_strvec_push(&cfg.inc_dirs, dir);
            (void)cli_strvec_push(&cfg.asm_flags, "-I");
            (void)cli_strvec_push(&cfg.asm_flags, dir);
            continue;
        }
        if (strncmp(arg, "-F", 2u) == 0) {
            const char *dir = arg[2] != '\0' ? arg + 2 : (i + 1 < argc ? argv[++i] : NULL);
            if (dir == NULL || zeus_add_framework_path(ctx, dir) != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '-F' framework path\n");
                goto fail_cli;
            }
            (void)cli_strvec_push(&cfg.fw_paths, dir);
            (void)cli_strvec_push(&cfg.link_fw_dirs, dir);
            (void)cli_strvec_push(&cfg.asm_flags, "-F");
            (void)cli_strvec_push(&cfg.asm_flags, dir);
            continue;
        }
        if (strcmp(arg, "-iframework") == 0 || strncmp(arg, "-iframework", 11u) == 0) {
            const char *dir = arg[11] != '\0' ? arg + 11 : (i + 1 < argc ? argv[++i] : NULL);
            if (dir == NULL || zeus_add_system_framework_path(ctx, dir) != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '-iframework' framework path\n");
                goto fail_cli;
            }
            (void)cli_strvec_push(&cfg.sys_fw_paths, dir);
            (void)cli_strvec_push(&cfg.link_fw_dirs, dir);
            (void)cli_strvec_push(&cfg.asm_flags, "-iframework");
            (void)cli_strvec_push(&cfg.asm_flags, dir);
            continue;
        }
        if (strcmp(arg, "-isystem") == 0 || strncmp(arg, "-isystem", 8u) == 0 ||
            strcmp(arg, "-iquote") == 0 || strncmp(arg, "-iquote", 7u) == 0) {
            bool is_iq = (strncmp(arg, "-iquote", 7u) == 0);
            const char *dir = is_iq
                                  ? (arg[7] != '\0' ? arg + 7 : (i + 1 < argc ? argv[++i] : NULL))
                                  : (arg[8] != '\0' ? arg + 8 : (i + 1 < argc ? argv[++i] : NULL));
            ZeusStatus ist = is_iq
                                ? zeus_add_include_path(ctx, dir)
                                : zeus_add_system_include_path(ctx, dir);
            if (dir == NULL || ist != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '%s' include path\n", arg);
                goto fail_cli;
            }
            (void)cli_strvec_push(is_iq ? &cfg.inc_dirs : &cfg.sys_inc_dirs, dir);
            (void)cli_strvec_push(&cfg.asm_flags, is_iq ? "-iquote" : "-isystem");
            (void)cli_strvec_push(&cfg.asm_flags, dir);
            continue;
        }
        if (strcmp(arg, "-include") == 0 || strncmp(arg, "-include", 8u) == 0) {
            const char *f = (arg[8] != '\0') ? (arg + 8) : (i + 1 < argc ? argv[++i] : NULL);
            if (f == NULL || zeus_add_force_include(ctx, f) != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '-include' file\n");
                goto fail_cli;
            }
            (void)cli_strvec_push(&cfg.force_incs, f);
            (void)cli_strvec_push(&cfg.asm_flags, "-include");
            (void)cli_strvec_push(&cfg.asm_flags, f);
            continue;
        }
        if (strncmp(arg, "-x", 2u) == 0) {
            const char *lang = (arg[2] != '\0') ? (arg + 2) : (i + 1 < argc ? argv[++i] : NULL);
            if (lang == NULL ||
                (strcmp(lang, "c") != 0 && strcmp(lang, "cpp-output") != 0 &&
                 strcmp(lang, "assembler") != 0 && strcmp(lang, "assembler-with-cpp") != 0 &&
                 strcmp(lang, "none") != 0)) {
                fprintf(stderr, "zeus: error: unsupported language '-x %s'\n",
                        lang != NULL ? lang : "");
                goto fail_cli;
            }
            continue;
        }
        if (strncmp(arg, "-D", 2u) == 0) {
            const char *def = arg[2] != '\0' ? arg + 2 : (i + 1 < argc ? argv[++i] : NULL);
            if (def == NULL || parse_define(ctx, def) != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '-D' macro definition\n");
                goto fail_cli;
            }
            (void)cli_macroop_push(&cfg.macro_ops, false, def);
            (void)cli_strvec_push(&cfg.asm_flags, "-D");
            (void)cli_strvec_push(&cfg.asm_flags, def);
            continue;
        }
        if (strncmp(arg, "-U", 2u) == 0) {
            const char *name = arg[2] != '\0' ? arg + 2 : (i + 1 < argc ? argv[++i] : NULL);
            if (name == NULL || zeus_undef_macro(ctx, name) != ZEUS_OK) {
                fprintf(stderr, "zeus: error: invalid '-U' macro name\n");
                goto fail_cli;
            }
            (void)cli_macroop_push(&cfg.macro_ops, true, name);
            (void)cli_strvec_push(&cfg.asm_flags, "-U");
            (void)cli_strvec_push(&cfg.asm_flags, name);
            continue;
        }
        if (strcmp(arg, "-isysroot") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "zeus: error: missing argument to '-isysroot'\n");
                goto fail_cli;
            }
            sysroot = argv[++i];
            continue;
        }
        if (strncmp(arg, "--sysroot=", 10u) == 0) {
            zeus_sysroot_arg = arg + 10;
            continue;
        }
        if (strcmp(arg, "--sysroot") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "zeus: error: missing argument to '--sysroot'\n");
                goto fail_cli;
            }
            zeus_sysroot_arg = argv[++i];
            continue;
        }
        if (strcmp(arg, "-static") == 0) {
            link_flags |= ZEUS_LINK_STATIC;
            continue;
        }
        if (strcmp(arg, "-nostdinc") == 0) {
            no_stdinc = true;
            (void)cli_strvec_push(&cfg.asm_flags, "-nostdinc");
            continue;
        }
        if (strcmp(arg, "-shared") == 0 || strcmp(arg, "-dynamiclib") == 0 ||
            strcmp(arg, "-bundle") == 0) {
            link_flags |= ZEUS_LINK_SHARED;
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | ZEUS_FEAT_PIC);
            continue;
        }
        if (strcmp(arg, "-undefined") == 0 && i + 1 < argc) {
            i++; /* e.g. -undefined dynamic_lookup (handled by flat lookup in macho_link) */
            continue;
        }
        if (strcmp(arg, "-rdynamic") == 0) {
            link_flags |= ZEUS_LINK_EXPORT_DYNAMIC;
            continue;
        }
        if (strcmp(arg, "-Xlinker") == 0 && i + 1 < argc) {
            const char *xarg = argv[++i];
            if (strcmp(xarg, "-export-dynamic") == 0 || strcmp(xarg, "--export-dynamic") == 0) {
                link_flags |= ZEUS_LINK_EXPORT_DYNAMIC;
            } else {
                ld_flags[ld_flag_count++] = xarg;
            }
            continue;
        }
        if (strcmp(arg, "-fPIC") == 0 || strcmp(arg, "-fpic") == 0 ||
            strcmp(arg, "-fPIE") == 0 || strcmp(arg, "-fpie") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | ZEUS_FEAT_PIC);
            continue;
        }
        if (strncmp(arg, "-fvisibility=", 13u) == 0) {
            const char *vv = arg + 13;
            if (strcmp(vv, "hidden") == 0 || strcmp(vv, "internal") == 0) {
                zeus_set_visibility(ctx, ZEUS_VIS_HIDDEN);
            } else if (strcmp(vv, "default") == 0 || strcmp(vv, "protected") == 0) {
                zeus_set_visibility(ctx, ZEUS_VIS_DEFAULT);
            } else {
                fprintf(stderr, "zeus: error: invalid -fvisibility value '%s'\n", vv);
                goto fail_cli;
            }
            continue;
        }
        if (strcmp(arg, "-arch") == 0 && i + 1 < argc) {
            const char *an = argv[++i];
            if (strcmp(an, "arm64") == 0 || strcmp(an, "aarch64") == 0) {
                (void)zeus_set_target(ctx, ZEUS_TARGET_ARM64_DARWIN);
                explicit_target = true;
            } else if (strcmp(an, "x86_64") == 0) {
                (void)zeus_set_target(ctx, ZEUS_TARGET_X86_64_DARWIN);
                explicit_target = true;
            } else {
                fprintf(stderr, "zeus: error: unsupported '-arch %s'\n", an);
                goto fail_cli;
            }
            continue;
        }
        if (strcmp(arg, "-m64") == 0 || strcmp(arg, "-pie") == 0 ||
            strcmp(arg, "-no-pie") == 0 || strcmp(arg, "-nopie") == 0) {
            continue;
        }
        if (strcmp(arg, "-flto") == 0 || strcmp(arg, "-flto=thin") == 0 ||
            strcmp(arg, "-flto=full") == 0 || strcmp(arg, "-flto=auto") == 0) {
            zeus_set_lto(ctx, true);
            continue;
        }
        if (strcmp(arg, "-fno-lto") == 0) {
            zeus_set_lto(ctx, false);
            continue;
        }
        if (strcmp(arg, "--wasm-threads") == 0 || strcmp(arg, "-matomics") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | ZEUS_FEAT_WASM_THREADS);
            continue;
        }
        if (strcmp(arg, "--wasm-simd") == 0 || strcmp(arg, "-msimd128") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) & ~(uint32_t)ZEUS_FEAT_WASM_NO_SIMD);
            continue;
        }
        if (strcmp(arg, "-mno-simd128") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_WASM_NO_SIMD);
            continue;
        }
        if (strcmp(arg, "--wasm-import-memory") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_WASM_IMPORT_MEM);
            continue;
        }
        if (strcmp(arg, "-mwasi-p2") == 0 || strcmp(arg, "--wasi=p2") == 0 ||
            strcmp(arg, "--wasi=wasip2") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_WASM_WASI_P2);
            continue;
        }
        if (strcmp(arg, "-mwasi-component") == 0 || strcmp(arg, "--wasi=component") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) |
                                         (uint32_t)(ZEUS_FEAT_WASM_WASI_P2 | ZEUS_FEAT_WASM_COMPONENT));
            continue;
        }
        if (strncmp(arg, "--wit=", 6u) == 0) {
            cfg.wasm_wit_path = arg + 6;
            if (zeus_set_wasm_wit_path(ctx, arg + 6) != ZEUS_OK) { goto fail_cli; }
            continue;
        }
        if (strcmp(arg, "--wit") == 0 && i + 1 < argc) {
            const char *wp = argv[++i];
            cfg.wasm_wit_path = wp;
            if (zeus_set_wasm_wit_path(ctx, wp) != ZEUS_OK) { goto fail_cli; }
            continue;
        }
        if (strcmp(arg, "--wasi=p1") == 0 || strcmp(arg, "--wasi=wasip1") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) & ~(uint32_t)ZEUS_FEAT_WASM_WASI_P2);
            continue;
        }
        if (strcmp(arg, "-msse3") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_SSE3);
            continue;
        }
        if (strcmp(arg, "-mno-sse3") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_NO_SSSE3 |
                                           (uint32_t)ZEUS_FEAT_NO_SSE41) &
                                          ~((uint32_t)ZEUS_FEAT_SSE3 | (uint32_t)ZEUS_FEAT_SSSE3 |
                                            (uint32_t)ZEUS_FEAT_SSE41 | (uint32_t)ZEUS_FEAT_SSE42 |
                                            (uint32_t)ZEUS_FEAT_AVX | (uint32_t)ZEUS_FEAT_AVX2));
            continue;
        }
        if (strcmp(arg, "-mssse3") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_SSE3 |
                                           (uint32_t)ZEUS_FEAT_SSSE3) &
                                          ~(uint32_t)ZEUS_FEAT_NO_SSSE3);
            continue;
        }
        if (strcmp(arg, "-mno-ssse3") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_NO_SSSE3 |
                                           (uint32_t)ZEUS_FEAT_NO_SSE41) &
                                          ~((uint32_t)ZEUS_FEAT_SSSE3 | (uint32_t)ZEUS_FEAT_SSE41 |
                                            (uint32_t)ZEUS_FEAT_SSE42 | (uint32_t)ZEUS_FEAT_AVX |
                                            (uint32_t)ZEUS_FEAT_AVX2));
            continue;
        }
        if (strcmp(arg, "-msse4.1") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_SSE3 |
                                           (uint32_t)ZEUS_FEAT_SSSE3 | (uint32_t)ZEUS_FEAT_SSE41) &
                                          ~((uint32_t)ZEUS_FEAT_NO_SSE41 | (uint32_t)ZEUS_FEAT_NO_SSSE3));
            continue;
        }
        if (strcmp(arg, "-mno-sse4.1") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_NO_SSE41) &
                                          ~((uint32_t)ZEUS_FEAT_SSE41 | (uint32_t)ZEUS_FEAT_SSE42 |
                                            (uint32_t)ZEUS_FEAT_AVX | (uint32_t)ZEUS_FEAT_AVX2));
            continue;
        }
        if (strcmp(arg, "-msse4.2") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_SSE3 |
                                           (uint32_t)ZEUS_FEAT_SSSE3 | (uint32_t)ZEUS_FEAT_SSE41 |
                                           (uint32_t)ZEUS_FEAT_SSE42) &
                                          ~((uint32_t)ZEUS_FEAT_NO_SSE41 | (uint32_t)ZEUS_FEAT_NO_SSSE3));
            continue;
        }
        if (strcmp(arg, "-mcrc") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_CRC32) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_NO_CRC32);
            continue;
        }
        if (strcmp(arg, "-mno-crc") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_NO_CRC32) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_CRC32);
            continue;
        }
        if (strcmp(arg, "-mcrypto") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_CRYPTO) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_NO_CRYPTO);
            continue;
        }
        if (strcmp(arg, "-mno-crypto") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_NO_CRYPTO) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_CRYPTO);
            continue;
        }
        if (strcmp(arg, "-mdotprod") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_DOTPROD) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_NO_DOTPROD);
            continue;
        }
        if (strcmp(arg, "-mno-dotprod") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_NO_DOTPROD) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_DOTPROD);
            continue;
        }
        if (strcmp(arg, "-mfp16") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_FP16) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_NO_FP16);
            continue;
        }
        if (strcmp(arg, "-mno-fp16") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_ARM64_NO_FP16) &
                                          ~(uint32_t)ZEUS_FEAT_ARM64_FP16);
            continue;
        }
        if (strncmp(arg, "-march=", 7u) == 0) {
            uint32_t tf = zeus_get_target_features(ctx);
            if (strstr(arg + 7, "+nocrc") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_NO_CRC32) & ~(uint32_t)ZEUS_FEAT_ARM64_CRC32;
            } else if (strstr(arg + 7, "+crc") != NULL || strstr(arg + 7, "armv8.1") != NULL ||
                       strstr(arg + 7, "armv8.2") != NULL || strstr(arg + 7, "armv8.3") != NULL ||
                       strstr(arg + 7, "armv8.4") != NULL || strstr(arg + 7, "armv9") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_CRC32) & ~(uint32_t)ZEUS_FEAT_ARM64_NO_CRC32;
            }
            if (strstr(arg + 7, "+nocrypto") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_NO_CRYPTO) & ~(uint32_t)ZEUS_FEAT_ARM64_CRYPTO;
            } else if (strstr(arg + 7, "+crypto") != NULL || strstr(arg + 7, "+aes") != NULL ||
                       strstr(arg + 7, "+sha2") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_CRYPTO) & ~(uint32_t)ZEUS_FEAT_ARM64_NO_CRYPTO;
            }
            if (strstr(arg + 7, "+nodotprod") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_NO_DOTPROD) & ~(uint32_t)ZEUS_FEAT_ARM64_DOTPROD;
            } else if (strstr(arg + 7, "+dotprod") != NULL || strstr(arg + 7, "armv8.4") != NULL ||
                       strstr(arg + 7, "armv9") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_DOTPROD) & ~(uint32_t)ZEUS_FEAT_ARM64_NO_DOTPROD;
            }
            if (strstr(arg + 7, "+nofp16") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_NO_FP16) & ~(uint32_t)ZEUS_FEAT_ARM64_FP16;
            } else if (strstr(arg + 7, "+fp16") != NULL) {
                tf = (tf | (uint32_t)ZEUS_FEAT_ARM64_FP16) & ~(uint32_t)ZEUS_FEAT_ARM64_NO_FP16;
            }
            zeus_set_target_features(ctx, tf);
            continue;
        }
        if (strcmp(arg, "-mno-sse4.2") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) &
                                          ~((uint32_t)ZEUS_FEAT_SSE42 | (uint32_t)ZEUS_FEAT_AVX |
                                            (uint32_t)ZEUS_FEAT_AVX2));
            continue;
        }
        if (strcmp(arg, "-msse") == 0 || strcmp(arg, "-msse2") == 0) {
            continue;
        }
        if (strcmp(arg, "-mlzcnt") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_LZCNT);
            continue;
        }
        if (strcmp(arg, "--gc-sections") == 0 || strcmp(arg, "-Wl,--gc-sections") == 0 ||
            strcmp(arg, "-Wl,-dead_strip") == 0) {
            link_flags |= ZEUS_LINK_GC_SECTIONS;
            continue;
        }
        if (strcmp(arg, "-L") == 0 && i + 1 < argc) {
            ld_flags[ld_flag_count++] = arg;
            ld_flags[ld_flag_count++] = argv[++i];
            continue;
        }
        if (strcmp(arg, "-l") == 0 && i + 1 < argc) {
            ld_flags[ld_flag_count++] = arg;
            ld_flags[ld_flag_count++] = argv[++i];
            continue;
        }
        if (strcmp(arg, "-install_name") == 0 && i + 1 < argc) {
            ld_flags[ld_flag_count++] = arg;
            ld_flags[ld_flag_count++] = argv[++i];
            continue;
        }
        if (strcmp(arg, "-rpath") == 0 && i + 1 < argc) {
            ld_flags[ld_flag_count++] = arg;
            ld_flags[ld_flag_count++] = argv[++i];
            continue;
        }
        if (strncmp(arg, "-l", 2u) == 0 || strncmp(arg, "-L", 2u) == 0 ||
            strncmp(arg, "-Wl,", 4u) == 0 || strcmp(arg, "-pthread") == 0) {
            if (strcmp(arg, "-pthread") == 0) { flag_pthread = true; }
            ld_flags[ld_flag_count++] = arg;
            continue;
        }
        if (strcmp(arg, "-framework") == 0 && i + 1 < argc) {
            ld_flags[ld_flag_count++] = arg;
            ld_flags[ld_flag_count++] = argv[++i];
            continue;
        }
        if (strcmp(arg, "-g0") == 0 || strcmp(arg, "-ggdb0") == 0) {
            zeus_set_debug_info(ctx, false);
            (void)cli_strvec_push(&cfg.asm_flags, arg);
            continue;
        }
        if (strcmp(arg, "-g") == 0 || strncmp(arg, "-g", 2u) == 0) {
            if (strncmp(arg, "-gno-", 5u) != 0) {
                zeus_set_debug_info(ctx, true);
            }
            (void)cli_strvec_push(&cfg.asm_flags, arg);
            continue;
        }
        if (strcmp(arg, "-mavx") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_SSE3 |
                                           (uint32_t)ZEUS_FEAT_SSSE3 | (uint32_t)ZEUS_FEAT_SSE41 |
                                           (uint32_t)ZEUS_FEAT_SSE42 | (uint32_t)ZEUS_FEAT_AVX) &
                                          ~((uint32_t)ZEUS_FEAT_NO_SSE41 | (uint32_t)ZEUS_FEAT_NO_SSSE3));
            continue;
        }
        if (strcmp(arg, "-mno-avx") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) &
                                          ~((uint32_t)ZEUS_FEAT_AVX | (uint32_t)ZEUS_FEAT_AVX2));
            continue;
        }
        if (strcmp(arg, "-mavx2") == 0) {
            zeus_set_target_features(ctx, (zeus_get_target_features(ctx) | (uint32_t)ZEUS_FEAT_SSE3 |
                                           (uint32_t)ZEUS_FEAT_SSSE3 | (uint32_t)ZEUS_FEAT_SSE41 |
                                           (uint32_t)ZEUS_FEAT_SSE42 | (uint32_t)ZEUS_FEAT_AVX |
                                           (uint32_t)ZEUS_FEAT_AVX2) &
                                          ~((uint32_t)ZEUS_FEAT_NO_SSE41 | (uint32_t)ZEUS_FEAT_NO_SSSE3));
            continue;
        }
        if (strcmp(arg, "-mno-avx2") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) & ~(uint32_t)ZEUS_FEAT_AVX2);
            continue;
        }
        if (strcmp(arg, "-mfma") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | ZEUS_FEAT_FMA);
            continue;
        }
        if (strcmp(arg, "-mno-fma") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) & ~(uint32_t)ZEUS_FEAT_FMA);
            continue;
        }
        if (strcmp(arg, "-ffp-contract=off") == 0 || strcmp(arg, "-ffp-contract=on") == 0) {
            /* Strict ISO C11: neither =off nor =on enables cross-statement FMA contraction */
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) | ZEUS_FEAT_NO_FP_CONTRACT);
            continue;
        }
        if (strcmp(arg, "-ffp-contract=fast") == 0) {
            zeus_set_target_features(ctx, zeus_get_target_features(ctx) & ~(uint32_t)ZEUS_FEAT_NO_FP_CONTRACT);
            continue;
        }
        if (strncmp(arg, "-ferror-limit=", 14u) == 0 ||
            strncmp(arg, "-fmax-errors=", 13u) == 0) {
            const char *val = (arg[2] == 'e') ? (arg + 14) : (arg + 13);
            if (val[0] == '\0') {
                fprintf(stderr, "zeus: error: invalid error limit '%s'\n", arg);
                goto fail_cli;
            }
            size_t lim = 0u;
            for (const char *p = val; *p != '\0'; p++) {
                if (*p < '0' || *p > '9') {
                    fprintf(stderr, "zeus: error: invalid error limit '%s'\n", arg);
                    goto fail_cli;
                }
                size_t digit = (size_t)(*p - '0');
                if (lim > (SIZE_MAX - digit) / 10u) {
                    fprintf(stderr, "zeus: error: invalid error limit '%s'\n", arg);
                    goto fail_cli;
                }
                lim = lim * 10u + digit;
            }
            zeus_set_error_limit(ctx, lim);
            continue;
        }
        if (strcmp(arg, "-fcolor-diagnostics") == 0 ||
            strcmp(arg, "-fdiagnostics-color=always") == 0 ||
            strcmp(arg, "-fdiagnostics-color") == 0) {
            color_mode = ZEUS_COLOR_ALWAYS;
            zeus_set_color_mode(ctx, color_mode);
            continue;
        }
        if (strcmp(arg, "-fno-color-diagnostics") == 0 ||
            strcmp(arg, "-fdiagnostics-color=never") == 0) {
            color_mode = ZEUS_COLOR_NEVER;
            zeus_set_color_mode(ctx, color_mode);
            continue;
        }
        if (strcmp(arg, "-fdiagnostics-color=auto") == 0) {
            color_mode = ZEUS_COLOR_AUTO;
            zeus_set_color_mode(ctx, color_mode);
            continue;
        }
        if (strcmp(arg, "--diag-format=json") == 0) {
            diag_format_json = true;
            zeus_set_diag_cb(ctx, NULL, NULL);
            continue;
        }
        if (strcmp(arg, "--diag-format=text") == 0) {
            diag_format_json = false;
            zeus_set_diag_cb(ctx, cli_diag_cb, ctx);
            continue;
        }
        if (strcmp(arg, "--diag-format") == 0 && i + 1 < argc) {
            const char *fmt = argv[++i];
            if (strcmp(fmt, "json") == 0) {
                diag_format_json = true;
                zeus_set_diag_cb(ctx, NULL, NULL);
            } else if (strcmp(fmt, "text") == 0) {
                diag_format_json = false;
                zeus_set_diag_cb(ctx, cli_diag_cb, ctx);
            } else {
                fprintf(stderr, "zeus: error: invalid --diag-format '%s' (expected text|json)\n", fmt);
                goto fail_cli;
            }
            continue;
        }
        if (strcmp(arg, "-fsafe-c") == 0) {
            safec_flags |= ZEUS_SAFEC_ENABLE;
            continue;
        }
        if (strcmp(arg, "-fsafe-c-bounds=runtime") == 0) {
            safec_bounds = ZEUS_SAFEC_BOUNDS_RUNTIME;
            continue;
        }
        if (strcmp(arg, "-fsafe-c-bounds=proven") == 0) {
            safec_bounds = ZEUS_SAFEC_BOUNDS_PROVEN;
            continue;
        }
        if (strncmp(arg, "-fsafe-c-bounds=", 16u) == 0) {
            fprintf(stderr, "zeus: error: invalid -fsafe-c-bounds mode '%s' (expected runtime|proven)\n",
                    arg + 16);
            goto fail_cli;
        }
        if (strcmp(arg, "-fsafe-c-panic=trap") == 0) {
            safec_flags &= ~(uint32_t)ZEUS_SAFEC_PANIC_MSG;
            continue;
        }
        if (strcmp(arg, "-fsafe-c-panic=msg") == 0) {
            safec_flags |= ZEUS_SAFEC_PANIC_MSG;
            continue;
        }
        if (strncmp(arg, "-fsafe-c-panic=", 15u) == 0) {
            fprintf(stderr, "zeus: error: invalid -fsafe-c-panic mode '%s' (expected trap|msg)\n",
                    arg + 15);
            goto fail_cli;
        }
        if (strcmp(arg, "-fsafe-c-overflow=trap") == 0 ||
            strcmp(arg, "-fsafe-c-overflow=checked") == 0) {
            safec_flags = (safec_flags & ~(uint32_t)ZEUS_SAFEC_OVERFLOW_WARN) |
                          (uint32_t)ZEUS_SAFEC_OVERFLOW_TRAP;
            continue;
        }
        if (strcmp(arg, "-fsafe-c-overflow=warn") == 0) {
            safec_flags = (safec_flags & ~(uint32_t)ZEUS_SAFEC_OVERFLOW_TRAP) |
                          (uint32_t)ZEUS_SAFEC_OVERFLOW_WARN;
            continue;
        }
        if (strcmp(arg, "-fsafe-c-overflow=off") == 0) {
            safec_flags &= ~((uint32_t)ZEUS_SAFEC_OVERFLOW_TRAP | (uint32_t)ZEUS_SAFEC_OVERFLOW_WARN);
            continue;
        }
        if (strncmp(arg, "-fsafe-c-overflow=", 18u) == 0) {
            fprintf(stderr, "zeus: error: invalid -fsafe-c-overflow mode '%s' (expected trap|warn|off)\n",
                    arg + 18);
            goto fail_cli;
        }
        if (strncmp(arg, "-fsafe-c-contracts=", 19u) == 0) {
            const char *cpath = arg + 19;
            if (cpath[0] == '\0') {
                fprintf(stderr, "zeus: error: missing file path for -fsafe-c-contracts=\n");
                goto fail_cli;
            }
            (void)cli_strvec_push(&cfg.safec_contracts, cpath);
            if (zeus_add_safec_contracts_file(ctx, cpath) != ZEUS_OK) {
                goto fail_cli;
            }
            continue;
        }
        if (strcmp(arg, "-finstrument-functions") == 0) {
            zeus_set_instrument_functions(ctx, true);
            continue;
        }
        if (strcmp(arg, "-fno-instrument-functions") == 0) {
            zeus_set_instrument_functions(ctx, false);
            continue;
        }
        if (strcmp(arg, "-fno-safe-c-link-check") == 0) {
            safec_flags |= ZEUS_SAFEC_NO_LINK_CHECK;
            continue;
        }
        if (strcmp(arg, "-fno-safe-c-ownership") == 0) {
            safec_flags |= ZEUS_SAFEC_NO_OWNERSHIP;
            continue;
        }
        if (strcmp(arg, "-fsyntax-only") == 0) {
            mode_syntax_only = true;
            continue;
        }
        if (strcmp(arg, "-fno-bounds-safety") == 0) {
            refused_no_bounds = true;
            continue;
        }
        if (strcmp(arg, "-Rsafe-c-unsafe") == 0) {
            safec_flags |= ZEUS_SAFEC_REPORT_UNSAFE;
            continue;
        }
        if (strcmp(arg, "-Wunused-unsafe") == 0) {
            safec_flags &= ~(uint32_t)ZEUS_SAFEC_NO_UNUSED_WARN;
            continue;
        }
        if (strcmp(arg, "-Wno-unused-unsafe") == 0) {
            safec_flags |= ZEUS_SAFEC_NO_UNUSED_WARN;
            continue;
        }
        if (strcmp(arg, "-w") == 0 || strncmp(arg, "-W", 2u) == 0) {
            (void)cli_strvec_push(&cfg.warn_flags, arg);
            (void)zeus_parse_warn_flag(ctx, arg);
            continue;
        }
        if (strcmp(arg, "-fsanitize=undefined") == 0) {
            zeus_set_ubsan(ctx, zeus_get_ubsan(ctx) | (uint32_t)ZEUS_UBSAN_ALL);
            continue;
        }
        if (strcmp(arg, "-fsanitize=return") == 0) {
            zeus_set_ubsan(ctx, zeus_get_ubsan(ctx) | (uint32_t)ZEUS_UBSAN_RETURN | (uint32_t)ZEUS_UBSAN_NO_RECOVER);
            continue;
        }
        if (strcmp(arg, "-fno-sanitize=undefined") == 0) {
            zeus_set_ubsan(ctx, ZEUS_UBSAN_NONE);
            continue;
        }
        if (strcmp(arg, "-fno-sanitize-recover=undefined") == 0 ||
            strcmp(arg, "-fno-sanitize-recover=all") == 0) {
            uint32_t uf = zeus_get_ubsan(ctx);
            if (uf == 0u) { uf = ZEUS_UBSAN_ALL; }
            zeus_set_ubsan(ctx, uf | (uint32_t)ZEUS_UBSAN_NO_RECOVER);
            continue;
        }
        if (strcmp(arg, "-fsanitize-recover=undefined") == 0 ||
            strcmp(arg, "-fsanitize-recover=all") == 0) {
            zeus_set_ubsan(ctx, zeus_get_ubsan(ctx) & ~(uint32_t)ZEUS_UBSAN_NO_RECOVER);
            continue;
        }
        if (strcmp(arg, "-fsanitize-trap") == 0 ||
            strcmp(arg, "-fsanitize-trap=undefined") == 0 ||
            strcmp(arg, "-fsanitize-trap=all") == 0 ||
            strcmp(arg, "-fsanitize-trap=signed-integer-overflow") == 0) {
            uint32_t uf = zeus_get_ubsan(ctx);
            zeus_set_ubsan(ctx, uf | (uint32_t)ZEUS_UBSAN_TRAP_ONLY | (uint32_t)ZEUS_UBSAN_NO_RECOVER);
            continue;
        }
        if (strcmp(arg, "-fno-sanitize-trap") == 0 ||
            strcmp(arg, "-fno-sanitize-trap=undefined") == 0 ||
            strcmp(arg, "-fno-sanitize-trap=all") == 0) {
            zeus_set_ubsan(ctx, zeus_get_ubsan(ctx) & ~(uint32_t)ZEUS_UBSAN_TRAP_ONLY);
            continue;
        }
        if (strncmp(arg, "-std=", 5u) == 0) {
            const char *sv = arg + 5;
            if (strcmp(sv, "c23") == 0 || strcmp(sv, "c2x") == 0 ||
                strcmp(sv, "gnu23") == 0 || strcmp(sv, "gnu2x") == 0 ||
                strcmp(sv, "iso9899:2024") == 0) {
                zeus_set_std(ctx, ZEUS_STD_C23);
            } else if (strcmp(sv, "c17") == 0 || strcmp(sv, "c18") == 0 ||
                       strcmp(sv, "gnu17") == 0 || strcmp(sv, "gnu18") == 0 ||
                       strcmp(sv, "iso9899:2017") == 0 || strcmp(sv, "iso9899:2018") == 0 ||
                       strcmp(sv, "c11") == 0 || strcmp(sv, "c1x") == 0 ||
                       strcmp(sv, "gnu11") == 0 || strcmp(sv, "gnu1x") == 0 ||
                       strcmp(sv, "iso9899:2011") == 0 ||
                       strcmp(sv, "c99") == 0 || strcmp(sv, "c9x") == 0 ||
                       strcmp(sv, "gnu99") == 0 || strcmp(sv, "gnu9x") == 0 ||
                       strcmp(sv, "iso9899:1999") == 0 || strcmp(sv, "iso9899:199x") == 0 ||
                       strcmp(sv, "c90") == 0 || strcmp(sv, "c89") == 0 ||
                       strcmp(sv, "gnu90") == 0 || strcmp(sv, "gnu89") == 0 ||
                       strcmp(sv, "iso9899:1990") == 0 || strcmp(sv, "iso9899:199409") == 0) {
                zeus_set_std(ctx, ZEUS_STD_C11);
            } else {
                fprintf(stderr, "zeus: error: unsupported language standard '%s'\n", arg);
                goto fail_cli;
            }
            continue;
        }
        if (strcmp(arg, "-fno-strict-aliasing") == 0) {
            safec_flags |= ZEUS_SAFEC_NO_STRICT_ALIASING;
            continue;
        }
        if (strcmp(arg, "-fstrict-aliasing") == 0) {
            safec_flags &= ~(uint32_t)ZEUS_SAFEC_NO_STRICT_ALIASING;
            continue;
        }
        if (strncmp(arg, "-fsafe-c", 8u) == 0 || strncmp(arg, "-fno-safe-c", 11u) == 0) {
            fprintf(stderr, "zeus: error: unknown Safe C option '%s'\n", arg);
            goto fail_cli;
        }
        if (strncmp(arg, "-f", 2u) == 0 ||
            strncmp(arg, "-mcpu=", 6u) == 0 ||
            strncmp(arg, "-mtune=", 7u) == 0 || strncmp(arg, "-mmacosx-version-min=", 21u) == 0 ||
            strcmp(arg, "-pipe") == 0 || strcmp(arg, "-ansi") == 0 ||
            strcmp(arg, "-pedantic") == 0 || strcmp(arg, "-pedantic-errors") == 0 ||
            strcmp(arg, "-Qunused-arguments") == 0) {
            continue;
        }
        if (strncmp(arg, "--target=", 9u) == 0 || strcmp(arg, "-target") == 0) {
            const char *tname = NULL;
            if (arg[1] == '-') {
                tname = arg + 9;
            } else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "zeus: error: missing argument to '-target'\n");
                    goto fail_cli;
                }
                tname = argv[++i];
            }
            if (zeus_set_target_name(ctx, tname) != ZEUS_OK) { goto fail_cli; }
            explicit_target = true;
            if (has_suffix(tname, "-musl")) {
                is_musl_target = true;
                link_flags |= ZEUS_LINK_STATIC;
            } else if (zeus_target_parse_glibc_version(tname, &glibc_maj, &glibc_min)) {
                is_gnu_target = true;
                has_glibc_ver = true;
            } else if (strstr(tname, "-linux-gnu") != NULL) {
                is_gnu_target = true;
            }
            continue;
        }
        if (strcmp(arg, "--print-cmake-toolchain") == 0) {
            mode_print_cmake = true;
            continue;
        }
        if (strcmp(arg, "--dump-tokens") == 0) { dump_flags |= ZEUS_DUMP_TOKENS; continue; }
        if (strcmp(arg, "--dump-ast") == 0) { dump_flags |= ZEUS_DUMP_AST; continue; }
        if (strcmp(arg, "--dump-ir") == 0) { dump_flags |= ZEUS_DUMP_IR; continue; }
        if (strcmp(arg, "--dump-ir-opt") == 0) { dump_flags |= ZEUS_DUMP_IR_OPT; continue; }
        if (strcmp(arg, "--dump-asm") == 0) { dump_flags |= ZEUS_DUMP_ASM; continue; }
        if (strcmp(arg, "--verify-ir") == 0) { dump_flags |= ZEUS_VERIFY_IR; continue; }
        if (strncmp(arg, "--opt-fuel=", 11u) == 0) {
            const char *val = arg + 11;
            char *ep = NULL;
            long long fv = strtoll(val, &ep, 10);
            if (val[0] == '\0' || ep == val || *ep != '\0' || fv < 0) {
                fprintf(stderr, "zeus: error: invalid argument to '--opt-fuel=': '%s'\n", val);
                goto fail_cli;
            }
            cfg.opt_fuel = (int64_t)fv;
            continue;
        }
        if (strncmp(arg, "--disable-pass=", 15u) == 0 && arg[15] != '\0') {
            cfg.opt_disable_passes = arg + 15;
            continue;
        }
        if (strncmp(arg, "--dump-ir-after=", 16u) == 0 && arg[16] != '\0') {
            cfg.opt_dump_ir_after = arg + 16;
            continue;
        }
        if (strcmp(arg, "--opt-notes") == 0) {
            cfg.opt_notes = true;
            continue;
        }
        if (strcmp(arg, "--dump-safec-cfg") == 0) { dump_flags |= ZEUS_DUMP_SAFEC_CFG; continue; }
        if (strcmp(arg, "--use-system-ld") == 0) { use_system_ld = true; continue; }
        if (strcmp(arg, "--timings") == 0) { topt.show_text = true; continue; }
        if (strcmp(arg, "--export-timings=json") == 0) {
            topt.export_json = true;
            topt.export_path = NULL;
            continue;
        }
        if (strncmp(arg, "--export-timings=", 17u) == 0 && arg[17] != '\0') {
            topt.export_json = true;
            topt.export_path = arg + 17;
            continue;
        }
        if (strncmp(arg, "--entitlements=", 15u) == 0 && arg[15] != '\0') {
            entitlements_path = arg + 15;
            continue;
        }
        if (strcmp(arg, "--entitlements") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "zeus: error: missing argument to '--entitlements'\n");
                goto fail_cli;
            }
            entitlements_path = argv[++i];
            continue;
        }
        if (strcmp(arg, "-") == 0) {
            inputs[input_count++] = arg;
            continue;
        }
        if (arg[0] == '-') {
            fprintf(stderr, "zeus: error: unknown option '%s'\n", arg);
            goto fail_cli;
        }
        inputs[input_count++] = arg;
    }

    if (mode_dumpmachine) {
        printf("%s\n", cli_target_triple(zeus_get_target(ctx)));
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        zeus_free(ctx);
        argvec_free(&exp_args);
        return 0;
    }
    if (mode_print_cmake) {
        print_cmake_toolchain(stdout, argv[0], zeus_get_target(ctx),
                              is_musl_target, explicit_target,
                              (safec_flags & ZEUS_SAFEC_ENABLE) != 0u);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        zeus_free(ctx);
        argvec_free(&exp_args);
        return 0;
    }

    zeus_set_dump_flags(ctx, dump_flags);
    zeus_set_opt_fuel(ctx, cfg.opt_fuel);
    if (cfg.opt_disable_passes != NULL &&
        zeus_set_disable_passes(ctx, cfg.opt_disable_passes) != ZEUS_OK) {
        goto fail_cli;
    }
    if (cfg.opt_dump_ir_after != NULL &&
        zeus_set_dump_ir_after(ctx, cfg.opt_dump_ir_after) != ZEUS_OK) {
        goto fail_cli;
    }
    zeus_set_opt_notes(ctx, cfg.opt_notes);
    if (topt.show_text || topt.export_json) {
        zeus_set_timings_enabled(ctx, true);
    }
    if (entitlements_path != NULL && !cli_load_entitlements(ctx, entitlements_path)) {
        goto fail_cli;
    }
    if ((safec_flags & ZEUS_SAFEC_ENABLE) != 0u && refused_no_bounds) {
        fprintf(stderr, "zeus: error: [SC0094] '-fno-bounds-safety' cannot be used with '-fsafe-c'\n");
        goto fail_cli;
    }
    zeus_set_safe_c(ctx, safec_flags, safec_bounds);
    zeus_set_syntax_only(ctx, mode_syntax_only);
    {
        ZeusTargetKind tk = zeus_get_target(ctx);
        bool is_x64 = (tk == ZEUS_TARGET_X86_64_DARWIN ||
                       tk == ZEUS_TARGET_X86_64_LINUX ||
                       tk == ZEUS_TARGET_X86_64_WINDOWS);
        if (!is_x64 && (zeus_get_target_features(ctx) & ZEUS_FEAT_AVX2) != 0u) {
            fprintf(stderr, "zeus: error: unsupported option '-mavx2' for target '%s'\n",
                    zeus_target_name(tk));
            goto fail_cli;
        }
    }
    if (flag_pthread && (zeus_get_target(ctx) == ZEUS_TARGET_WASM32 ||
                         zeus_get_target(ctx) == ZEUS_TARGET_WASM64)) {
        zeus_set_target_features(ctx, zeus_get_target_features(ctx) | ZEUS_FEAT_WASM_THREADS);
    }
    if (zeus_sysroot_arg != NULL || is_musl_target || has_glibc_ver) {
        if (!zeus_sysroot_discover(zeus_sysroot_arg, argv[0],
                                   zeus_sysroot_resolved, sizeof(zeus_sysroot_resolved))) {
            fprintf(stderr,
                    "zeus: error: unable to locate zeus-sysroot (pass --sysroot=<path> or set ZEUS_SYSROOT)\n");
            goto fail_cli;
        }
        (void)zeus_set_sysroot_dir(ctx, zeus_sysroot_resolved);
    } else {
        ZeusTargetKind cur_tk = zeus_get_target(ctx);
        ZeusTargetKind host_tk = zeus_target_host_kind();
        bool same_apple_host_sdk =
            ((host_tk == ZEUS_TARGET_ARM64_DARWIN || host_tk == ZEUS_TARGET_X86_64_DARWIN) &&
             (cur_tk == ZEUS_TARGET_ARM64_DARWIN || cur_tk == ZEUS_TARGET_X86_64_DARWIN));
        bool is_cross_native = (cur_tk != host_tk &&
                                !same_apple_host_sdk &&
                                cur_tk != ZEUS_TARGET_WASM32 &&
                                cur_tk != ZEUS_TARGET_WASM64 &&
                                sysroot == NULL);
        if (is_cross_native || (is_gnu_target && getenv("ZEUS_SYSROOT") != NULL)) {
            if (zeus_sysroot_discover("auto", argv[0],
                                      zeus_sysroot_resolved, sizeof(zeus_sysroot_resolved))) {
                (void)zeus_set_sysroot_dir(ctx, zeus_sysroot_resolved);
            }
        }
    }
    if (!no_stdinc) {
        add_default_sys_includes(ctx, sysroot,
                                 zeus_sysroot_resolved[0] != '\0' ? zeus_sysroot_resolved : NULL,
                                 is_musl_target);
    }

    if (mode_md || mode_mmd || mode_dep_only) {
        zeus_set_track_deps(ctx, true);
    }
    cli_sync_compile_cfg(&cfg, ctx, dump_flags, safec_flags, safec_bounds,
                         mode_syntax_only, color_mode,
                         (mode_md || mode_mmd || mode_dep_only),
                         no_stdinc, sysroot,
                         zeus_sysroot_resolved[0] != '\0' ? zeus_sysroot_resolved : NULL,
                         is_musl_target);
    if (input_count == 0u) {
        fprintf(stderr, "zeus: error: no input files\n");
        goto fail_cli;
    }

    if (mode_dep_only) {
        for (size_t idx = 0u; idx < input_count; idx++) {
            ZeusStatus st = zeus_preprocess_file(ctx, inputs[idx], "");
            if (st != ZEUS_OK) { goto fail_cli; }
            char def_t[1024];
            make_default_out_name(inputs[idx], ".o", def_t, sizeof(def_t));
            const char *dp = dep_file != NULL ? dep_file : out_path;
            const char *def_targets[1] = { def_t };
            bool def_mq[1] = { false };
            const char *const *tgts = dep_target_count > 0u ? dep_targets : def_targets;
            const bool *mqs = dep_target_count > 0u ? dep_target_is_mq : def_mq;
            size_t tcnt = dep_target_count > 0u ? dep_target_count : 1u;
            if (zeus_write_depfile_ex(ctx, dp, tgts, mqs, tcnt,
                                     inputs[idx], mode_mp, mode_mmd) != ZEUS_OK) {
                goto fail_cli;
            }
        }
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return 0;
    }

    if (mode_preprocess) {
        for (size_t idx = 0u; idx < input_count; idx++) {
            ZeusStatus st = zeus_preprocess_file(ctx, inputs[idx], out_path);
            if (st != ZEUS_OK) { goto fail_cli; }
            if (mode_md) {
                char def_d[1024], def_t[1024];
                make_default_out_name(inputs[idx], ".d", def_d, sizeof(def_d));
                make_default_out_name(inputs[idx], ".o", def_t, sizeof(def_t));
                const char *dp = dep_file != NULL ? dep_file : def_d;
                const char *def_targets[1] = { out_path != NULL ? out_path : def_t };
                bool def_mq[1] = { false };
                const char *const *tgts = dep_target_count > 0u ? dep_targets : def_targets;
                const bool *mqs = dep_target_count > 0u ? dep_target_is_mq : def_mq;
                size_t tcnt = dep_target_count > 0u ? dep_target_count : 1u;
                if (zeus_write_depfile_ex(ctx, dp, tgts, mqs, tcnt,
                                         inputs[idx], mode_mp, mode_mmd) != ZEUS_OK) {
                    goto fail_cli;
                }
            }
        }
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return 0;
    }

    if (mode_asm) {
        if (input_count > 1u && out_path != NULL) {
            fprintf(stderr, "zeus: error: cannot specify '-o' with '-S' and multiple inputs\n");
            goto fail_cli;
        }
        if (parallel_jobs > 1u && input_count > 1u) {
            CliParJob *jobs = (CliParJob *)calloc(input_count, sizeof(CliParJob));
            char **out_names = (char **)calloc(input_count, sizeof(char *));
            bool par_ok = (jobs != NULL && out_names != NULL);
            for (size_t idx = 0u; idx < input_count && par_ok; idx++) {
                char def_s[1024];
                make_default_out_name(inputs[idx], ".s", def_s, sizeof(def_s));
                out_names[idx] = dup_str_heap(def_s);
                if (out_names[idx] == NULL) { par_ok = false; break; }
                jobs[idx].in_path = inputs[idx];
                jobs[idx].out_path = out_names[idx];
                jobs[idx].emit_asm = true;
                jobs[idx].emit_dep = mode_md;
                jobs[idx].dep_file = dep_file;
                jobs[idx].mode_mmd = mode_mmd;
                jobs[idx].mode_mp = mode_mp;
                jobs[idx].dep_targets = dep_targets;
                jobs[idx].dep_target_is_mq = dep_target_is_mq;
                jobs[idx].dep_target_count = dep_target_count;
            }
            if (par_ok) {
                par_ok = cli_run_parallel_compile(&cfg, explicit_target, jobs, input_count,
                                                  parallel_jobs, diag_format_json);
            }
            if (out_names != NULL) {
                for (size_t idx = 0u; idx < input_count; idx++) { free(out_names[idx]); }
                free(out_names);
            }
            free(jobs);
            cli_compile_cfg_free(&cfg);
            free(inputs);
            free(ld_flags);
            cli_finish_ctx(ctx, false);
            argvec_free(&exp_args);
            return par_ok ? 0 : 1;
        }
        for (size_t idx = 0u; idx < input_count; idx++) {
            ZeusStatus st = zeus_compile_file(ctx, inputs[idx]);
            if (st != ZEUS_OK) { goto fail_cli; }
            char def_s[1024];
            make_default_out_name(inputs[idx], ".s", def_s, sizeof(def_s));
            const char *s_out = out_path != NULL ? out_path : def_s;
            if (!cli_is_dev_null(s_out)) {
                st = zeus_emit_asm_file(ctx, s_out);
                if (st != ZEUS_OK) { goto fail_cli; }
            }
            if (mode_md) {
                char def_d[1024];
                make_default_out_name(s_out, ".d", def_d, sizeof(def_d));
                const char *dp = dep_file != NULL ? dep_file : def_d;
                const char *def_targets[1] = { s_out };
                bool def_mq[1] = { false };
                const char *const *tgts = dep_target_count > 0u ? dep_targets : def_targets;
                const bool *mqs = dep_target_count > 0u ? dep_target_is_mq : def_mq;
                size_t tcnt = dep_target_count > 0u ? dep_target_count : 1u;
                if (zeus_write_depfile_ex(ctx, dp, tgts, mqs, tcnt,
                                         inputs[idx], mode_mp, mode_mmd) != ZEUS_OK) {
                    goto fail_cli;
                }
            }
        }
        cli_emit_timings(ctx, NULL, &topt);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return 0;
    }

    if (mode_syntax_only) {
        if (parallel_jobs > 1u && input_count > 1u) {
            CliParJob *jobs = (CliParJob *)calloc(input_count, sizeof(CliParJob));
            bool par_ok = (jobs != NULL);
            for (size_t idx = 0u; idx < input_count && par_ok; idx++) {
                jobs[idx].in_path = inputs[idx];
                jobs[idx].out_path = NULL;
            }
            if (par_ok) {
                par_ok = cli_run_parallel_compile(&cfg, explicit_target, jobs, input_count,
                                                  parallel_jobs, diag_format_json);
            }
            free(jobs);
            cli_compile_cfg_free(&cfg);
            free(inputs);
            free(ld_flags);
            cli_finish_ctx(ctx, false);
            argvec_free(&exp_args);
            return par_ok ? 0 : 1;
        }
        for (size_t idx = 0u; idx < input_count; idx++) {
            ZeusStatus st = zeus_compile_file(ctx, inputs[idx]);
            if (st != ZEUS_OK) { goto fail_cli; }
        }
        cli_emit_timings(ctx, NULL, &topt);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return 0;
    }

    if (mode_emit_zbc) {
        for (size_t idx = 0u; idx < input_count; idx++) {
            ZeusStatus st = zeus_add_file(ctx, inputs[idx]);
            if (st != ZEUS_OK) { goto fail_cli; }
        }
        ZeusStatus st = zeus_interp_finalize(ctx);
        if (st != ZEUS_OK) { goto fail_cli; }
        char def_zbc[1024];
        make_default_out_name(inputs[0], ".zbc", def_zbc, sizeof(def_zbc));
        const char *zbc_out = out_path != NULL ? out_path : def_zbc;
        st = zeus_interp_save_bytecode_file(ctx, zbc_out);
        if (st != ZEUS_OK) { goto fail_cli; }
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return 0;
    }

    if (mode_run_interp || (mode_run && input_count == 1u && has_suffix(inputs[0], ".zbc"))) {
        ZeusStatus st = ZEUS_OK;
        if (input_count == 1u && has_suffix(inputs[0], ".zbc")) {
            st = zeus_interp_load_bytecode_file(ctx, inputs[0]);
            if (st != ZEUS_OK) { goto fail_cli; }
        } else {
            for (size_t idx = 0u; idx < input_count; idx++) {
                st = zeus_add_file(ctx, inputs[idx]);
                if (st != ZEUS_OK) { goto fail_cli; }
            }
            st = zeus_interp_finalize(ctx);
            if (st != ZEUS_OK) { goto fail_cli; }
        }
        st = zeus_interp_run_constructors(ctx);
        if (st != ZEUS_OK) { goto fail_cli; }
        int extra = argc - run_arg_start;
        char **iv = (char **)calloc((size_t)extra + 2u, sizeof(char *));
        if (iv == NULL) { goto fail_cli; }
        iv[0] = (char *)(uintptr_t)inputs[0];
        for (int k = 0; k < extra; k++) {
            iv[k + 1] = argv[run_arg_start + k];
        }
        ZeusVal margs[2];
        margs[0] = zeus_val_i64(1 + extra);
        margs[1] = zeus_val_ptr(iv);
        ZeusVal mret = zeus_val_void();
        st = zeus_interp_call(ctx, "main", margs, 2u, &mret);
        int rc = (st == ZEUS_OK) ? (int)mret.i64 : 1;
        if (st == ZEUS_OK) {
            (void)zeus_interp_run_destructors(ctx);
        }
        free(iv);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return rc;
    }

    if (mode_run) {
        ZeusStatus st = (input_count > 1u)
                           ? zeus_compile_files(ctx, (const char *const *)inputs, input_count)
                           : zeus_compile_file(ctx, inputs[0]);
        if (st != ZEUS_OK) { goto fail_cli; }
        st = zeus_jit_finalize(ctx);
        if (st != ZEUS_OK) { goto fail_cli; }
        void *entry_ptr = zeus_jit_get_symbol(ctx, "main");
        if (entry_ptr == NULL) {
            fprintf(stderr, "zeus: error: JIT entry symbol 'main' not found\n");
            goto fail_cli;
        }
        (void)zeus_jit_run_constructors(ctx);
        typedef int (*MainFn)(int, char **);
        MainFn entry_fn = NULL;
        uintptr_t entry_addr = (uintptr_t)entry_ptr;
        memcpy(&entry_fn, &entry_addr, sizeof(entry_fn));

        int extra = argc - run_arg_start;
        char **jit_argv = (char **)calloc((size_t)extra + 2u, sizeof(char *));
        if (jit_argv == NULL) { goto fail_cli; }
        jit_argv[0] = (char *)(uintptr_t)inputs[0];
        for (int k = 0; k < extra; k++) {
            jit_argv[k + 1] = argv[run_arg_start + k];
        }
        int rc = entry_fn(1 + extra, jit_argv);
        (void)zeus_jit_run_destructors(ctx);
        free(jit_argv);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return rc;
    }

    if (mode_compile_only) {
        if (input_count > 1u && out_path != NULL) {
            fprintf(stderr, "zeus: error: cannot specify '-o' with '-c' and multiple inputs\n");
            goto fail_cli;
        }
        if (parallel_jobs > 1u && input_count > 1u) {
            CliParJob *jobs = (CliParJob *)calloc(input_count, sizeof(CliParJob));
            char **out_names = (char **)calloc(input_count, sizeof(char *));
            bool par_ok = (jobs != NULL && out_names != NULL);
            for (size_t idx = 0u; idx < input_count && par_ok; idx++) {
                char default_obj[1024];
                make_default_out_name(inputs[idx], ".o", default_obj, sizeof(default_obj));
                out_names[idx] = dup_str_heap(default_obj);
                if (out_names[idx] == NULL) { par_ok = false; break; }
                jobs[idx].in_path = inputs[idx];
                jobs[idx].out_path = out_names[idx];
                jobs[idx].is_asm = is_asm_source_path(inputs[idx]);
                jobs[idx].emit_dep = mode_md;
                jobs[idx].dep_file = dep_file;
                jobs[idx].mode_mmd = mode_mmd;
                jobs[idx].mode_mp = mode_mp;
                jobs[idx].dep_targets = dep_targets;
                jobs[idx].dep_target_is_mq = dep_target_is_mq;
                jobs[idx].dep_target_count = dep_target_count;
            }
            if (par_ok) {
                par_ok = cli_run_parallel_compile(&cfg, explicit_target, jobs, input_count,
                                                  parallel_jobs, diag_format_json);
            }
            if (out_names != NULL) {
                for (size_t idx = 0u; idx < input_count; idx++) { free(out_names[idx]); }
                free(out_names);
            }
            free(jobs);
            cli_compile_cfg_free(&cfg);
            free(inputs);
            free(ld_flags);
            cli_finish_ctx(ctx, false);
            argvec_free(&exp_args);
            return par_ok ? 0 : 1;
        }
        for (size_t idx = 0u; idx < input_count; idx++) {
            char default_obj[1024];
            make_default_out_name(inputs[idx], ".o", default_obj, sizeof(default_obj));
            const char *obj_out = out_path != NULL ? out_path : default_obj;
            if (is_asm_source_path(inputs[idx])) {
                if (!assemble_asm_input(zeus_get_target(ctx), inputs[idx], obj_out, sysroot,
                                        explicit_target, &cfg.asm_flags, mode_md, mode_mmd,
                                        mode_mp, dep_file, dep_targets, dep_target_is_mq,
                                        dep_target_count)) {
                    goto fail_cli;
                }
                continue;
            }
            ZeusStatus st = zeus_compile_file(ctx, inputs[idx]);
            if (st != ZEUS_OK) { goto fail_cli; }
            if (!cli_is_dev_null(obj_out)) {
                st = zeus_emit_object_file(ctx, obj_out);
                if (st != ZEUS_OK) { goto fail_cli; }
            }
            if (mode_md) {
                char def_d[1024];
                make_default_out_name(obj_out, ".d", def_d, sizeof(def_d));
                const char *dp = dep_file != NULL ? dep_file : def_d;
                const char *def_targets[1] = { obj_out };
                bool def_mq[1] = { false };
                const char *const *tgts = dep_target_count > 0u ? dep_targets : def_targets;
                const bool *mqs = dep_target_count > 0u ? dep_target_is_mq : def_mq;
                size_t tcnt = dep_target_count > 0u ? dep_target_count : 1u;
                if (zeus_write_depfile_ex(ctx, dp, tgts, mqs, tcnt,
                                         inputs[idx], mode_mp, mode_mmd) != ZEUS_OK) {
                    goto fail_cli;
                }
            }
        }
        cli_emit_timings(ctx, NULL, &topt);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return 0;
    }

    /* WASM32/WASM64 emits a complete standalone .wasm binary module directly (no external linker!) */
    if (zeus_get_target(ctx) == ZEUS_TARGET_WASM32 || zeus_get_target(ctx) == ZEUS_TARGET_WASM64) {
        const char *wasm_out = out_path != NULL ? out_path : "a.wasm";
        ZeusStatus st = zeus_compile_files(ctx, (const char *const *)inputs, input_count);
        if (st == ZEUS_OK && !cli_is_dev_null(wasm_out)) {
            st = zeus_emit_object_file(ctx, wasm_out);
        }
        cli_emit_timings(ctx, NULL, &topt);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return st == ZEUS_OK ? 0 : 1;
    }

    /* Full compile + link mode: use ZEUS's built-in native linkers (Mach-O, ELF, PE) by default,
     * falling back to system cc only when --use-system-ld or an unsupported flag is passed. */
    {
        const char *final_out = out_path != NULL ? out_path : "a.out";
        ZeusTargetKind tgt = zeus_get_target(ctx);
        bool is_darwin_link = (tgt == ZEUS_TARGET_ARM64_DARWIN || tgt == ZEUS_TARGET_X86_64_DARWIN);
        bool is_linux_link = (tgt == ZEUS_TARGET_ARM64_LINUX || tgt == ZEUS_TARGET_X86_64_LINUX ||
                              tgt == ZEUS_TARGET_RISCV64_LINUX);
        bool is_win_link = (tgt == ZEUS_TARGET_ARM64_WINDOWS || tgt == ZEUS_TARGET_X86_64_WINDOWS);
        bool can_native_link = !use_system_ld && (is_darwin_link || is_linux_link || is_win_link);
        CliStrVec extra_dylibs = { NULL, 0u, 0u };
        CliStrVec extra_archives = { NULL, 0u, 0u };
        CliStrVec lib_dirs = { NULL, 0u, 0u };
        CliStrVec rpath_list = { NULL, 0u, 0u };
        CliOwnedVec owned_strs = { NULL, 0u, 0u };
        const char *install_name = NULL;
        const char *out_implib = NULL;
        bool win_prefer_static = false;

        /* First collect -L library search dirs so -l flags can search them in order */
        for (size_t k = 0u; k < ld_flag_count; k++) {
            const char *f = ld_flags[k];
            if (strcmp(f, "-L") == 0 && k + 1u < ld_flag_count) {
                const char *d = ld_flags[++k];
                if (!cli_strvec_push(&lib_dirs, d)) { can_native_link = false; }
                (void)zeus_add_lib_path(ctx, d);
            } else if (strncmp(f, "-L", 2u) == 0 && f[2] != '\0') {
                if (!cli_strvec_push(&lib_dirs, f + 2)) { can_native_link = false; }
                (void)zeus_add_lib_path(ctx, f + 2);
            }
        }

        for (size_t k = 0u; k < ld_flag_count && can_native_link; k++) {
            const char *f = ld_flags[k];
            if (strcmp(f, "-L") == 0 && k + 1u < ld_flag_count) { k++; continue; }
            if (strncmp(f, "-L", 2u) == 0 && f[2] != '\0') { continue; }
            if (strcmp(f, "-install_name") == 0 && k + 1u < ld_flag_count) {
                install_name = ld_flags[++k];
                (void)zeus_set_install_name(ctx, install_name);
                continue;
            }
            if (strcmp(f, "-rpath") == 0 && k + 1u < ld_flag_count) {
                const char *rp = ld_flags[++k];
                if (!cli_strvec_push(&rpath_list, rp)) { can_native_link = false; break; }
                (void)zeus_add_rpath(ctx, rp);
                continue;
            }
            if (strcmp(f, "-framework") == 0 && k + 1u < ld_flag_count) {
                const char *fw = ld_flags[++k];
                if (!is_darwin_link) { can_native_link = false; break; }
                char *fw_path = resolve_darwin_framework(fw, sysroot,
                                                         zeus_sysroot_resolved[0] != '\0' ? zeus_sysroot_resolved : NULL,
                                                         &cfg.link_fw_dirs);
                if (fw_path != NULL && cli_ownedvec_push(&owned_strs, fw_path)) {
                    if (!cli_strvec_push(&extra_dylibs, fw_path)) { can_native_link = false; }
                } else {
                    free(fw_path);
                    can_native_link = false;
                }
                continue;
            }
            if (strncmp(f, "-Wl,", 4u) == 0) {
                /* Split comma-separated -Wl,tok1,tok2,... tokens dynamically */
                char *wcopy = dup_str_heap(f + 4);
                if (wcopy == NULL || !cli_ownedvec_push(&owned_strs, wcopy)) {
                    free(wcopy);
                    can_native_link = false;
                    continue;
                }
                CliStrVec wtoks = { NULL, 0u, 0u };
                char *wp = wcopy;
                for (;;) {
                    if (!cli_strvec_push(&wtoks, wp)) { can_native_link = false; break; }
                    char *comma = strchr(wp, ',');
                    if (comma == NULL) { break; }
                    *comma = '\0';
                    wp = comma + 1;
                }
                for (size_t wi = 0u; wi < wtoks.count && can_native_link; wi++) {
                    const char *w = wtoks.items[wi];
                    if (w[0] == '\0') { continue; }
                    if (strcmp(w, "-rpath") == 0 && wi + 1u < wtoks.count) {
                        const char *rp = wtoks.items[++wi];
                        if (!cli_strvec_push(&rpath_list, rp)) { can_native_link = false; break; }
                        (void)zeus_add_rpath(ctx, rp);
                    } else if (strncmp(w, "-rpath=", 7u) == 0) {
                        const char *rp = w + 7;
                        if (!cli_strvec_push(&rpath_list, rp)) { can_native_link = false; break; }
                        (void)zeus_add_rpath(ctx, rp);
                    } else if (strcmp(w, "-install_name") == 0 && wi + 1u < wtoks.count) {
                        install_name = wtoks.items[++wi];
                        (void)zeus_set_install_name(ctx, install_name);
                    } else if (strncmp(w, "-install_name=", 14u) == 0) {
                        install_name = w + 14;
                        (void)zeus_set_install_name(ctx, install_name);
                    } else if (strcmp(w, "--out-implib") == 0 && wi + 1u < wtoks.count) {
                        out_implib = wtoks.items[++wi];
                        (void)zeus_set_out_implib(ctx, out_implib);
                    } else if (strncmp(w, "--out-implib=", 13u) == 0) {
                        out_implib = w + 13;
                        (void)zeus_set_out_implib(ctx, out_implib);
                    } else if (strcmp(w, "-Bstatic") == 0 || strcmp(w, "-dn") == 0 || strcmp(w, "-static") == 0) {
                        win_prefer_static = true;
                    } else if (strcmp(w, "-Bdynamic") == 0 || strcmp(w, "-dy") == 0) {
                        win_prefer_static = false;
                    } else if ((strcmp(w, "--stack") == 0 || strcmp(w, "--subsystem") == 0) &&
                               wi + 1u < wtoks.count) {
                        wi++;
                    } else if (strncmp(w, "--stack=", 8u) == 0 ||
                               strncmp(w, "--subsystem=", 12u) == 0) {
                        /* accepted (pe_link reserves 8 MiB stack by default) */
                    } else if (strcmp(w, "-soname") == 0 && wi + 1u < wtoks.count) {
                        wi++;
                    } else if (strncmp(w, "-soname=", 8u) == 0 ||
                               strncmp(w, "--soname=", 9u) == 0) {
                        /* accepted */
                    } else if (strcmp(w, "--gc-sections") == 0 || strcmp(w, "-dead_strip") == 0) {
                        link_flags |= ZEUS_LINK_GC_SECTIONS;
                    } else if (strcmp(w, "--no-gc-sections") == 0) {
                        link_flags &= ~(uint32_t)ZEUS_LINK_GC_SECTIONS;
                    } else if (strcmp(w, "-export-dynamic") == 0 || strcmp(w, "--export-dynamic") == 0 ||
                               strcmp(w, "-E") == 0) {
                        link_flags |= ZEUS_LINK_EXPORT_DYNAMIC;
                    } else if (strcmp(w, "--as-needed") == 0 || strcmp(w, "--no-as-needed") == 0 ||
                               strcmp(w, "-Bsymbolic") == 0 || strcmp(w, "-Bsymbolic-functions") == 0 ||
                               strcmp(w, "--eh-frame-hdr") == 0 || strcmp(w, "--no-undefined") == 0 ||
                               strcmp(w, "--allow-shlib-undefined") == 0 ||
                               strcmp(w, "--start-group") == 0 || strcmp(w, "--end-group") == 0 ||
                               strcmp(w, "-(") == 0 || strcmp(w, "-)") == 0 ||
                               strcmp(w, "-search_paths_first") == 0 ||
                               strcmp(w, "-headerpad_max_install_names") == 0 ||
                               strcmp(w, "-O0") == 0 || strcmp(w, "-O1") == 0 || strcmp(w, "-O2") == 0 ||
                               strncmp(w, "--build-id", 10u) == 0 ||
                               strncmp(w, "--hash-style=", 13u) == 0 ||
                               strncmp(w, "-z", 2u) == 0) {
                        if (strcmp(w, "-z") == 0 && wi + 1u < wtoks.count) { wi++; }
                    } else if ((strcmp(w, "-exported_symbol") == 0 ||
                                strcmp(w, "-exported_symbols_list") == 0 ||
                                strcmp(w, "-undefined") == 0 ||
                                strcmp(w, "-macosx_version_min") == 0 ||
                                strcmp(w, "-syslibroot") == 0 ||
                                strcmp(w, "-compatibility_version") == 0 ||
                                strcmp(w, "-current_version") == 0 ||
                                strcmp(w, "-map") == 0) && wi + 1u < wtoks.count) {
                        wi++;
                    } else if (strncmp(w, "-exported_symbol=", 17u) == 0 ||
                               strncmp(w, "--version-script=", 17u) == 0 ||
                               strncmp(w, "-Map=", 5u) == 0) {
                        /* accepted */
                    } else if (strcmp(w, "-framework") == 0 && wi + 1u < wtoks.count) {
                        const char *fw = wtoks.items[++wi];
                        if (!is_darwin_link) { can_native_link = false; break; }
                        char *fw_path = resolve_darwin_framework(fw, sysroot,
                                                                 zeus_sysroot_resolved[0] != '\0' ? zeus_sysroot_resolved : NULL,
                                                                 &cfg.link_fw_dirs);
                        if (fw_path != NULL && cli_ownedvec_push(&owned_strs, fw_path)) {
                            if (!cli_strvec_push(&extra_dylibs, fw_path)) { can_native_link = false; }
                        } else {
                            free(fw_path);
                            can_native_link = false;
                        }
                    } else if (strcmp(w, "-sectcreate") == 0 && wi + 3u < wtoks.count &&
                               strcmp(wtoks.items[wi + 1u], "__TEXT") == 0 &&
                               strcmp(wtoks.items[wi + 2u], "__entitlements") == 0) {
                        entitlements_path = wtoks.items[wi + 3u];
                        wi += 3u;
                        if (!cli_load_entitlements(ctx, entitlements_path)) { can_native_link = false; break; }
                    } else if (strcmp(w, "-L") == 0 && wi + 1u < wtoks.count) {
                        const char *d = wtoks.items[++wi];
                        if (!cli_strvec_push(&lib_dirs, d)) { can_native_link = false; break; }
                        (void)zeus_add_lib_path(ctx, d);
                    } else if (strncmp(w, "-L", 2u) == 0 && w[2] != '\0') {
                        if (!cli_strvec_push(&lib_dirs, w + 2)) { can_native_link = false; break; }
                        (void)zeus_add_lib_path(ctx, w + 2);
                    } else {
                        can_native_link = false;
                    }
                }
                cli_strvec_free(&wtoks);
                continue;
            }
            if (strcmp(f, "-lm") == 0) {
                if (is_linux_link && !is_musl_target && (link_flags & ZEUS_LINK_STATIC) == 0u) {
                    if (zeus_sysroot_resolved[0] != '\0') {
                        char stub_so[1024];
                        ZeusArena sr_arena;
                        zeus_arena_init(&sr_arena, 4096u);
                        ZeusDiagList sr_diags;
                        zeus_diag_init(&sr_diags, &sr_arena);
                        bool got_stub = zeus_sysroot_ensure_glibc_stub(
                            zeus_sysroot_resolved, tgt, "libm", glibc_maj, glibc_min,
                            true, stub_so, sizeof(stub_so), &sr_diags);
                        zeus_diag_free(&sr_diags);
                        zeus_arena_free(&sr_arena);
                        if (got_stub) {
                            char *cp = dup_str_heap(stub_so);
                            if (cp == NULL || !cli_ownedvec_push(&owned_strs, cp) ||
                                !cli_strvec_push(&extra_dylibs, cp)) {
                                free(cp);
                                can_native_link = false;
                            }
                            continue;
                        }
                    }
                    if (!cli_strvec_push(&extra_dylibs, "libm.so.6")) {
                        can_native_link = false;
                    }
                }
                continue;
            }
            if (!is_win_link && (strcmp(f, "-lpthread") == 0 || strcmp(f, "-pthread") == 0 ||
                                 strcmp(f, "-ldl") == 0 || strcmp(f, "-lrt") == 0)) {
                /* glibc >= 2.34 merged libpthread, libdl, and librt directly into libc.so.6 */
                bool glibc_ge_234 = has_glibc_ver &&
                                    (glibc_maj > 2u || (glibc_maj == 2u && glibc_min >= 34u));
                if (is_linux_link && !is_musl_target && !glibc_ge_234 &&
                    (link_flags & ZEUS_LINK_STATIC) == 0u &&
                    zeus_sysroot_resolved[0] != '\0') {
                    const char *gname = (strcmp(f, "-ldl") == 0) ? "libdl"
                                      : (strcmp(f, "-lrt") == 0) ? "librt" : "libpthread";
                    char stub_so[1024];
                    ZeusArena sr_arena;
                    zeus_arena_init(&sr_arena, 4096u);
                    ZeusDiagList sr_diags;
                    zeus_diag_init(&sr_diags, &sr_arena);
                    bool got_stub = zeus_sysroot_ensure_glibc_stub(
                        zeus_sysroot_resolved, tgt, gname, glibc_maj, glibc_min,
                        true, stub_so, sizeof(stub_so), &sr_diags);
                    zeus_diag_free(&sr_diags);
                    zeus_arena_free(&sr_arena);
                    if (got_stub) {
                        char *cp = dup_str_heap(stub_so);
                        if (cp == NULL || !cli_ownedvec_push(&owned_strs, cp) ||
                            !cli_strvec_push(&extra_dylibs, cp)) {
                            free(cp);
                            can_native_link = false;
                        }
                    }
                }
                continue;
            }
            if (strcmp(f, "-lc") == 0) {
                continue; /* Re-exported by libSystem.B.dylib / libc.so.6 / ucrtbase.dll */
            }
            if (strcmp(f, "-l") == 0 || strncmp(f, "-l", 2u) == 0 ||
                (is_win_link && strcmp(f, "-pthread") == 0)) {
                const char *lname = (strcmp(f, "-pthread") == 0) ? "pthread"
                                  : (strcmp(f, "-l") == 0 && k + 1u < ld_flag_count)
                                        ? ld_flags[++k] : (f + 2);
                bool found = false;
                char pbuf[1024];
                if (lname[0] == ':' && lname[1] != '\0') {
                    /* GNU ld / LLD `-l:filename` exact-filename search */
                    const char *exact = lname + 1;
                    bool is_ar_like = has_suffix(exact, ".a") || has_suffix(exact, ".lib") ||
                                      has_suffix(exact, ".o") || has_suffix(exact, ".obj");
                    CliStrVec *dst = is_ar_like ? &extra_archives : &extra_dylibs;
                    for (size_t di = 0u; di < lib_dirs.count && !found; di++) {
                        (void)snprintf(pbuf, sizeof(pbuf), "%s/%s", lib_dirs.items[di], exact);
                        if (file_exists_readable(pbuf)) {
                            char *cp = dup_str_heap(pbuf);
                            if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                if (cli_strvec_push(dst, cp)) { found = true; }
                            } else {
                                free(cp);
                            }
                        }
                    }
                    if (!found && file_exists_readable(exact)) {
                        char *cp = dup_str_heap(exact);
                        if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                            if (cli_strvec_push(dst, cp)) { found = true; }
                        } else {
                            free(cp);
                        }
                    }
                    if (!found && is_linux_link) {
                        static const char *const k_arm64_ex[6] = {
                            "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
                            "/lib64", "/usr/lib64", "/lib", "/usr/lib"
                        };
                        static const char *const k_x64_ex[6] = {
                            "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
                            "/lib64", "/usr/lib64", "/lib", "/usr/lib"
                        };
                        static const char *const k_rv64_ex[6] = {
                            "/lib/riscv64-linux-gnu", "/usr/lib/riscv64-linux-gnu",
                            "/usr/riscv64-linux-gnu/lib", "/lib64", "/lib", "/usr/lib"
                        };
                        const char *const *sdirs =
                            (zeus_get_target(ctx) == ZEUS_TARGET_X86_64_LINUX) ? k_x64_ex
                            : (zeus_get_target(ctx) == ZEUS_TARGET_RISCV64_LINUX) ? k_rv64_ex
                            : k_arm64_ex;
                        for (int si = 0; si < 6 && !found; si++) {
                            (void)snprintf(pbuf, sizeof(pbuf), "%s/%s", sdirs[si], exact);
                            if (file_exists_readable(pbuf)) {
                                char *cp = dup_str_heap(pbuf);
                                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                    if (cli_strvec_push(dst, cp)) { found = true; }
                                } else {
                                    free(cp);
                                }
                            }
                        }
                    }
                    if (!found) {
                        fprintf(stderr, "zeus: error: cannot find -l:%s\n", exact);
                        cli_ownedvec_free(&owned_strs);
                        cli_strvec_free(&extra_dylibs);
                        cli_strvec_free(&extra_archives);
                        cli_strvec_free(&lib_dirs);
                        cli_strvec_free(&rpath_list);
                        cli_compile_cfg_free(&cfg);
                        free(inputs); free(ld_flags);
                        cli_finish_ctx(ctx, diag_format_json); argvec_free(&exp_args);
                        return 1;
                    }
                    continue;
                }
                for (size_t di = 0u; di < lib_dirs.count && !found; di++) {
                    const char *d = lib_dirs.items[di];
                    if (is_darwin_link) {
                        const char *exts[3] = { ".dylib", ".tbd", ".a" };
                        for (int ei = 0; ei < 3; ei++) {
                            (void)snprintf(pbuf, sizeof(pbuf), "%s/lib%s%s", d, lname, exts[ei]);
                            if (file_exists_readable(pbuf)) {
                                char *cp = dup_str_heap(pbuf);
                                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                    CliStrVec *dst = (ei == 2) ? &extra_archives : &extra_dylibs;
                                    if (cli_strvec_push(dst, cp)) { found = true; }
                                } else {
                                    free(cp);
                                }
                                break;
                            }
                        }
                    } else if (is_linux_link) {
                        const char *exts[2] = { ".so", ".a" };
                        for (int ei = 0; ei < 2; ei++) {
                            (void)snprintf(pbuf, sizeof(pbuf), "%s/lib%s%s", d, lname, exts[ei]);
                            if (file_exists_readable(pbuf)) {
                                char *cp = dup_str_heap(pbuf);
                                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                    CliStrVec *dst = (ei == 1) ? &extra_archives : &extra_dylibs;
                                    if (cli_strvec_push(dst, cp)) { found = true; }
                                } else {
                                    free(cp);
                                }
                                break;
                            }
                        }
                    } else if (is_win_link) {
                        static const char *const k_wpfx_dyn[5] = { "lib", "", "lib", "lib", "" };
                        static const char *const k_wsfx_dyn[5] = { ".lib", ".lib", ".dll.a", ".a", ".dll" };
                        static const char *const k_wpfx_sta[5] = { "lib", "lib", "", "lib", "" };
                        static const char *const k_wsfx_sta[5] = { ".a", ".lib", ".lib", ".dll.a", ".dll" };
                        const char *const *wpfx = win_prefer_static ? k_wpfx_sta : k_wpfx_dyn;
                        const char *const *wsfx = win_prefer_static ? k_wsfx_sta : k_wsfx_dyn;
                        for (int pi = 0; pi < 5; pi++) {
                            (void)snprintf(pbuf, sizeof(pbuf), "%s/%s%s%s",
                                           d, wpfx[pi], lname, wsfx[pi]);
                            if (file_exists_readable(pbuf)) {
                                char *cp = dup_str_heap(pbuf);
                                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                    CliStrVec *dst = (pi < 4) ? &extra_archives : &extra_dylibs;
                                    if (cli_strvec_push(dst, cp)) { found = true; }
                                } else {
                                    free(cp);
                                }
                                break;
                            }
                        }
                    }
                }
                if (!found && is_darwin_link && zeus_sysroot_resolved[0] != '\0') {
                    char tbd_path[1024];
                    if (zeus_sysroot_find_darwin_tbd(zeus_sysroot_resolved, lname, false,
                                                     tbd_path, sizeof(tbd_path))) {
                        char *cp = dup_str_heap(tbd_path);
                        if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                            if (cli_strvec_push(&extra_dylibs, cp)) { found = true; }
                        } else {
                            free(cp);
                        }
                    }
                }
                if (!found && is_win_link && zeus_sysroot_resolved[0] != '\0') {
                    /* Tier 2 sysroot: synthesize COFF import .lib on demand from mingw-w64 .def */
                    char imp_path[1024];
                    ZeusArena sr_arena;
                    zeus_arena_init(&sr_arena, 4096u);
                    ZeusDiagList sr_diags;
                    zeus_diag_init(&sr_diags, &sr_arena);
                    if (zeus_sysroot_ensure_win_implib(zeus_sysroot_resolved, tgt, lname, true,
                                                       imp_path, sizeof(imp_path), &sr_diags)) {
                        char *cp = dup_str_heap(imp_path);
                        if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                            if (cli_strvec_push(&extra_archives, cp)) { found = true; }
                        } else {
                            free(cp);
                        }
                    }
                    zeus_diag_free(&sr_diags);
                    zeus_arena_free(&sr_arena);
                }
                if (!found && is_win_link) {
                    /* Search standard Windows llvm-mingw / MinGW-w64 import & static library dirs */
                    const char *win_sys_dirs[2];
                    win_sys_dirs[0] = (zeus_get_target(ctx) == ZEUS_TARGET_X86_64_WINDOWS)
                                          ? "C:/llvm-mingw/x86_64-w64-mingw32/lib"
                                          : "C:/llvm-mingw/aarch64-w64-mingw32/lib";
                    win_sys_dirs[1] = "C:/llvm-mingw/lib";
                    static const char *const k_wpfx_dyn[5] = { "lib", "", "lib", "lib", "" };
                    static const char *const k_wsfx_dyn[5] = { ".lib", ".lib", ".dll.a", ".a", ".dll" };
                    static const char *const k_wpfx_sta[5] = { "lib", "lib", "", "lib", "" };
                    static const char *const k_wsfx_sta[5] = { ".a", ".lib", ".lib", ".dll.a", ".dll" };
                    const char *const *wpfx = win_prefer_static ? k_wpfx_sta : k_wpfx_dyn;
                    const char *const *wsfx = win_prefer_static ? k_wsfx_sta : k_wsfx_dyn;
                    for (int si = 0; si < 2 && !found; si++) {
                        for (int pi = 0; pi < 5 && !found; pi++) {
                            (void)snprintf(pbuf, sizeof(pbuf), "%s/%s%s%s",
                                           win_sys_dirs[si], wpfx[pi], lname, wsfx[pi]);
                            if (file_exists_readable(pbuf)) {
                                char *cp = dup_str_heap(pbuf);
                                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                    CliStrVec *dst = (pi < 4) ? &extra_archives : &extra_dylibs;
                                    if (cli_strvec_push(dst, cp)) { found = true; }
                                } else {
                                    free(cp);
                                }
                            }
                        }
                    }
                }
                if (!found && is_win_link) {
                    /* Allow standard Windows system DLLs like -lbcrypt, -lws2_32, -ladvapi32 */
                    (void)snprintf(pbuf, sizeof(pbuf), "%s.dll", lname);
                    char *cp = dup_str_heap(pbuf);
                    if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                        if (cli_strvec_push(&extra_dylibs, cp)) { found = true; }
                    } else {
                        free(cp);
                    }
                }
                if (!found && is_linux_link) {
                    static const char *const k_arm64_sysdirs[6] = {
                        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
                        "/lib64", "/usr/lib64", "/lib", "/usr/lib"
                    };
                    static const char *const k_x64_sysdirs[6] = {
                        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
                        "/lib64", "/usr/lib64", "/lib", "/usr/lib"
                    };
                    static const char *const k_rv64_sysdirs[6] = {
                        "/lib/riscv64-linux-gnu", "/usr/lib/riscv64-linux-gnu",
                        "/usr/riscv64-linux-gnu/lib", "/lib64", "/lib", "/usr/lib"
                    };
                    const char *const *sdirs =
                        (zeus_get_target(ctx) == ZEUS_TARGET_X86_64_LINUX) ? k_x64_sysdirs
                        : (zeus_get_target(ctx) == ZEUS_TARGET_RISCV64_LINUX) ? k_rv64_sysdirs
                        : k_arm64_sysdirs;
                    bool native_linux_host = false;
                    for (int si = 0; si < 6; si++) {
                        (void)snprintf(pbuf, sizeof(pbuf), "%s/libc.so.6", sdirs[si]);
                        if (file_exists_readable(pbuf)) { native_linux_host = true; break; }
                    }
                    const char *exts[2] = { ".so", ".a" };
                    for (int si = 0; si < 6 && !found; si++) {
                        for (int ei = 0; ei < 2 && !found; ei++) {
                            (void)snprintf(pbuf, sizeof(pbuf), "%s/lib%s%s", sdirs[si], lname, exts[ei]);
                            if (file_exists_readable(pbuf)) {
                                char *cp = dup_str_heap(pbuf);
                                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                                    CliStrVec *dst = (ei == 1) ? &extra_archives : &extra_dylibs;
                                    if (cli_strvec_push(dst, cp)) { found = true; }
                                } else {
                                    free(cp);
                                }
                            }
                        }
                    }
                    if (!found) {
                        if (native_linux_host) {
                            fprintf(stderr, "zeus: error: cannot find -l%s\n", lname);
                            cli_ownedvec_free(&owned_strs);
                            cli_strvec_free(&extra_dylibs);
                            cli_strvec_free(&extra_archives);
                            cli_strvec_free(&lib_dirs);
                            cli_strvec_free(&rpath_list);
                            cli_compile_cfg_free(&cfg);
                            free(inputs); free(ld_flags);
                            cli_finish_ctx(ctx, diag_format_json); argvec_free(&exp_args);
                            return 1;
                        }
                        (void)snprintf(pbuf, sizeof(pbuf), "lib%s.so", lname);
                        char *cp = dup_str_heap(pbuf);
                        if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                            if (cli_strvec_push(&extra_dylibs, cp)) { found = true; }
                        } else {
                            free(cp);
                        }
                    }
                }
                if (!found) { can_native_link = false; }
                continue;
            }
            can_native_link = false;
        }

        /* Tier 1 Linux musl static sysroot: build/cache crt1.o, libc.a, libzeus_rt.a */
        if (can_native_link && is_linux_link && zeus_sysroot_resolved[0] != '\0' &&
            (is_musl_target || (link_flags & ZEUS_LINK_STATIC) != 0u)) {
            link_flags |= ZEUS_LINK_STATIC;
            ZeusSysrootMuslArtifacts marts;
            ZeusArena sr_arena;
            zeus_arena_init(&sr_arena, 8192u);
            ZeusDiagList sr_diags;
            zeus_diag_init(&sr_diags, &sr_arena);
            if (!zeus_sysroot_ensure_musl(zeus_sysroot_resolved, tgt, &marts, &sr_diags)) {
                for (size_t di = 0u; di < sr_diags.count; di++) {
                    fprintf(stderr, "zeus: error: %s\n",
                            sr_diags.items[di].message != NULL ? sr_diags.items[di].message : "sysroot build failed");
                }
                zeus_diag_free(&sr_diags);
                zeus_arena_free(&sr_arena);
                cli_ownedvec_free(&owned_strs);
                cli_strvec_free(&rpath_list);
                cli_strvec_free(&lib_dirs);
                cli_strvec_free(&extra_archives);
                cli_strvec_free(&extra_dylibs);
                cli_compile_cfg_free(&cfg);
                free(inputs); free(ld_flags);
                cli_finish_ctx(ctx, diag_format_json); argvec_free(&exp_args);
                return 1;
            }
            zeus_diag_free(&sr_diags);
            zeus_arena_free(&sr_arena);
            const char *mfiles[3] = { marts.crt1_path, marts.libc_path, marts.rt_path };
            for (size_t mi = 0u; mi < 3u; mi++) {
                char *cp = dup_str_heap(mfiles[mi]);
                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                    (void)cli_strvec_push(&extra_archives, cp);
                } else {
                    free(cp);
                }
            }
        }

        /* Tier 3 Linux glibc dynamic sysroot: synthesize version-capped libc.so.6 stub,
         * auto-compile/cache glibc/crt/libc_nonshared.c, and cache libzeus_rt.a */
        if (can_native_link && is_linux_link && zeus_sysroot_resolved[0] != '\0' &&
            !is_musl_target && (link_flags & ZEUS_LINK_STATIC) == 0u) {
            ZeusArena sr_arena;
            zeus_arena_init(&sr_arena, 8192u);
            ZeusDiagList sr_diags;
            zeus_diag_init(&sr_diags, &sr_arena);
            char libc_stub[1024];
            if (zeus_sysroot_ensure_glibc_stub(zeus_sysroot_resolved, tgt, "libc",
                                               glibc_maj, glibc_min, true,
                                               libc_stub, sizeof(libc_stub), &sr_diags)) {
                char *cp = dup_str_heap(libc_stub);
                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                    (void)cli_strvec_push(&extra_dylibs, cp);
                } else {
                    free(cp);
                }
            }
            bool has_user_nonshared = false;
            for (size_t idx = 0u; idx < input_count; idx++) {
                const char *bn = inputs[idx];
                for (const char *p = bn; *p != '\0'; p++) {
                    if (*p == '/' || *p == '\\') { bn = p + 1; }
                }
                if (strcmp(bn, "libc_nonshared.c") == 0 ||
                    strcmp(bn, "libc_nonshared.o") == 0 ||
                    strcmp(bn, "libc_nonshared.a") == 0) {
                    has_user_nonshared = true;
                    break;
                }
            }
            if (!has_user_nonshared) {
                char nonshared_obj[1024];
                if (zeus_sysroot_ensure_glibc_nonshared(zeus_sysroot_resolved, tgt,
                                                        glibc_maj, glibc_min, true,
                                                        nonshared_obj, sizeof(nonshared_obj), &sr_diags)) {
                    char *ns_cp = dup_str_heap(nonshared_obj);
                    if (ns_cp != NULL && cli_ownedvec_push(&owned_strs, ns_cp)) {
                        (void)cli_strvec_push(&extra_archives, ns_cp);
                    } else {
                        free(ns_cp);
                    }
                } else if (sr_diags.error_count > 0u) {
                    for (size_t di = 0u; di < sr_diags.count; di++) {
                        fprintf(stderr, "zeus: error: %s\n",
                                sr_diags.items[di].message != NULL
                                    ? sr_diags.items[di].message
                                    : "sysroot libc_nonshared build failed");
                    }
                    zeus_diag_free(&sr_diags);
                    zeus_arena_free(&sr_arena);
                    cli_ownedvec_free(&owned_strs);
                    cli_strvec_free(&rpath_list);
                    cli_strvec_free(&lib_dirs);
                    cli_strvec_free(&extra_archives);
                    cli_strvec_free(&extra_dylibs);
                    cli_compile_cfg_free(&cfg);
                    free(inputs); free(ld_flags);
                    cli_finish_ctx(ctx, diag_format_json); argvec_free(&exp_args);
                    return 1;
                }
            }
            char rt_path[1024];
            if (zeus_sysroot_ensure_rt(zeus_sysroot_resolved, tgt, false,
                                       rt_path, sizeof(rt_path), &sr_diags)) {
                char *rt_cp = dup_str_heap(rt_path);
                if (rt_cp != NULL && cli_ownedvec_push(&owned_strs, rt_cp)) {
                    (void)cli_strvec_push(&extra_archives, rt_cp);
                } else {
                    free(rt_cp);
                }
            }
            zeus_diag_free(&sr_diags);
            zeus_arena_free(&sr_arena);
        }

        /* Tier 2 Windows mingw-w64 sysroot: build/cache libzeus_rt.a + libmingw_zeus.a + kernel32/ucrtbase .lib */
        bool has_sysroot_mingw_crt = false;
        if (can_native_link && is_win_link && zeus_sysroot_resolved[0] != '\0') {
            ZeusArena sr_arena;
            zeus_arena_init(&sr_arena, 8192u);
            ZeusDiagList sr_diags;
            zeus_diag_init(&sr_diags, &sr_arena);
            char rt_path[1024];
            if (!zeus_sysroot_ensure_rt(zeus_sysroot_resolved, tgt, false,
                                        rt_path, sizeof(rt_path), &sr_diags)) {
                for (size_t di = 0u; di < sr_diags.count; di++) {
                    fprintf(stderr, "zeus: error: %s\n",
                            sr_diags.items[di].message != NULL ? sr_diags.items[di].message : "sysroot rt build failed");
                }
                zeus_diag_free(&sr_diags);
                zeus_arena_free(&sr_arena);
                cli_ownedvec_free(&owned_strs);
                cli_strvec_free(&rpath_list);
                cli_strvec_free(&lib_dirs);
                cli_strvec_free(&extra_archives);
                cli_strvec_free(&extra_dylibs);
                cli_compile_cfg_free(&cfg);
                free(inputs); free(ld_flags);
                cli_finish_ctx(ctx, diag_format_json); argvec_free(&exp_args);
                return 1;
            }
            char *rt_cp = dup_str_heap(rt_path);
            if (rt_cp != NULL && cli_ownedvec_push(&owned_strs, rt_cp)) {
                (void)cli_strvec_push(&extra_archives, rt_cp);
            } else {
                free(rt_cp);
            }
            char mingw_crt_path[1024];
            if (zeus_sysroot_ensure_mingw_crt(zeus_sysroot_resolved, tgt, true,
                                              mingw_crt_path, sizeof(mingw_crt_path), &sr_diags)) {
                char *mc_cp = dup_str_heap(mingw_crt_path);
                if (mc_cp != NULL && cli_ownedvec_push(&owned_strs, mc_cp)) {
                    (void)cli_strvec_push(&extra_archives, mc_cp);
                    has_sysroot_mingw_crt = true;
                } else {
                    free(mc_cp);
                }
            }
            static const char *const k_def_win_libs[2] = { "kernel32", "ucrtbase" };
            for (size_t wi = 0u; wi < 2u; wi++) {
                char imp_path[1024];
                if (zeus_sysroot_ensure_win_implib(zeus_sysroot_resolved, tgt, k_def_win_libs[wi],
                                                   true, imp_path, sizeof(imp_path), &sr_diags)) {
                    char *cp = dup_str_heap(imp_path);
                    if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                        (void)cli_strvec_push(&extra_archives, cp);
                    } else {
                        free(cp);
                    }
                }
            }
            zeus_diag_free(&sr_diags);
            zeus_arena_free(&sr_arena);
        }

        if (can_native_link && is_win_link && !has_sysroot_mingw_crt) {
            /* Append MinGW-w64 extension archive (opendir/readdir/gettimeofday/etc.) on demand */
            const char *mingwex = (zeus_get_target(ctx) == ZEUS_TARGET_X86_64_WINDOWS)
                                      ? "C:/llvm-mingw/x86_64-w64-mingw32/lib/libmingwex.a"
                                      : "C:/llvm-mingw/aarch64-w64-mingw32/lib/libmingwex.a";
            if (file_exists_readable(mingwex)) {
                char *cp = dup_str_heap(mingwex);
                if (cp != NULL && cli_ownedvec_push(&owned_strs, cp)) {
                    (void)cli_strvec_push(&extra_archives, cp);
                } else {
                    free(cp);
                }
            }
        }

        if (can_native_link) {
            /* Fast path: single .c file links directly from in-memory ZeusObjImage (zero temp .o!) */
            if (input_count == 1u && extra_archives.count == 0u &&
                !is_link_object_path(inputs[0]) && !is_shared_lib_path(inputs[0]) &&
                !is_asm_source_path(inputs[0])) {
                ZeusStatus st = zeus_compile_file(ctx, inputs[0]);
                if (st == ZEUS_OK) {
                    if (mode_md) {
                        char def_d[1024];
                        make_default_out_name(final_out, ".d", def_d, sizeof(def_d));
                        const char *dp = dep_file != NULL ? dep_file : def_d;
                        const char *def_targets[1] = { final_out };
                        bool def_mq[1] = { false };
                        const char *const *tgts = dep_target_count > 0u ? dep_targets : def_targets;
                        const bool *mqs = dep_target_count > 0u ? dep_target_is_mq : def_mq;
                        size_t tcnt = dep_target_count > 0u ? dep_target_count : 1u;
                        (void)zeus_write_depfile_ex(ctx, dp, tgts, mqs, tcnt,
                                                   inputs[0], mode_mp, mode_mmd);
                    }
                    st = zeus_link_output(ctx, final_out, NULL, 0u,
                                         extra_dylibs.items, extra_dylibs.count, link_flags);
                }
                cli_emit_timings(ctx, NULL, &topt);
                cli_ownedvec_free(&owned_strs);
                cli_strvec_free(&rpath_list);
                cli_strvec_free(&lib_dirs);
                cli_strvec_free(&extra_archives);
                cli_strvec_free(&extra_dylibs);
                cli_compile_cfg_free(&cfg);
                free(inputs);
                free(ld_flags);
                cli_finish_ctx(ctx, diag_format_json);
                argvec_free(&exp_args);
                return st == ZEUS_OK ? 0 : 1;
            }

            /* Multi-file native link: compile .c/.S files to temp .o (in parallel when -j > 1),
             * then pass all .o/.a in exact CLI input order to the built-in linker. */
            const char **link_inputs = (const char **)calloc(input_count + extra_archives.count + 1u,
                                                             sizeof(const char *));
            size_t link_input_count = 0u;
            char **tmp_objs = (char **)calloc(input_count + 1u, sizeof(char *));
            size_t tmp_count = 0u;
            bool ok = (link_inputs != NULL && tmp_objs != NULL);
            size_t comp_count = 0u;
            for (size_t idx = 0u; idx < input_count; idx++) {
                if (!is_shared_lib_path(inputs[idx]) && !is_link_object_path(inputs[idx])) {
                    comp_count++;
                }
            }
            bool used_parallel = (ok && parallel_jobs > 1u && comp_count > 1u);
            if (used_parallel) {
                CliParJob *jobs = (CliParJob *)calloc(comp_count, sizeof(CliParJob));
                size_t jn = 0u;
                if (jobs == NULL) { ok = false; }
                for (size_t idx = 0u; idx < input_count && ok; idx++) {
                    const char *inp = inputs[idx];
                    if (is_shared_lib_path(inp)) {
                        if (!cli_strvec_push(&extra_dylibs, inp)) { ok = false; break; }
                    } else if (is_link_object_path(inp)) {
                        link_inputs[link_input_count++] = inp;
                    } else {
                        char *tobj = cli_make_tmp_obj_path(final_out, idx);
                        if (tobj == NULL) { ok = false; break; }
                        tmp_objs[tmp_count++] = tobj;
                        link_inputs[link_input_count++] = tobj;
                        jobs[jn].in_path = inp;
                        jobs[jn].out_path = tobj;
                        jobs[jn].is_asm = is_asm_source_path(inp);
                        jn++;
                    }
                }
                if (ok) {
                    ok = cli_run_parallel_compile(&cfg, explicit_target, jobs, jn,
                                                  parallel_jobs, diag_format_json);
                }
                free(jobs);
            } else {
                for (size_t idx = 0u; idx < input_count && ok; idx++) {
                    const char *inp = inputs[idx];
                    if (is_shared_lib_path(inp)) {
                        if (!cli_strvec_push(&extra_dylibs, inp)) { ok = false; break; }
                    } else if (is_link_object_path(inp)) {
                        link_inputs[link_input_count++] = inp;
                    } else if (is_asm_source_path(inp)) {
                        char *tobj = cli_make_tmp_obj_path(final_out, idx);
                        if (tobj == NULL) { ok = false; break; }
                        tmp_objs[tmp_count++] = tobj;
                        if (!assemble_asm_input(zeus_get_target(ctx), inp, tobj, sysroot,
                                                explicit_target, &cfg.asm_flags, false, false,
                                                false, NULL, NULL, NULL, 0u)) {
                            ok = false;
                            break;
                        }
                        link_inputs[link_input_count++] = tobj;
                    } else {
                        ZeusStatus st = zeus_compile_file(ctx, inp);
                        if (st != ZEUS_OK) { ok = false; break; }
                        char *tobj = cli_make_tmp_obj_path(final_out, idx);
                        if (tobj == NULL) { ok = false; break; }
                        tmp_objs[tmp_count++] = tobj;
                        st = zeus_emit_object_file(ctx, tobj);
                        if (st != ZEUS_OK) { ok = false; break; }
                        link_inputs[link_input_count++] = tobj;
                    }
                }
            }
            for (size_t ai = 0u; ai < extra_archives.count && ok; ai++) {
                link_inputs[link_input_count++] = extra_archives.items[ai];
            }
            /* Fresh empty context for pure path-based linking so last compiled ctx->obj isn't duplicated */
            ZeusStatus lst = ZEUS_ERR_LINK;
            ZeusContext *lctx = NULL;
            if (ok) {
                lctx = zeus_new();
                if (lctx != NULL) {
                    if (!diag_format_json) {
                        zeus_set_diag_cb(lctx, cli_diag_cb, lctx);
                    }
                    if (topt.show_text || topt.export_json) {
                        zeus_set_timings_enabled(lctx, true);
                    }
                    (void)zeus_set_target(lctx, zeus_get_target(ctx));
                    for (size_t di = 0u; di < lib_dirs.count; di++) {
                        (void)zeus_add_lib_path(lctx, lib_dirs.items[di]);
                    }
                    for (size_t ri = 0u; ri < rpath_list.count; ri++) {
                        (void)zeus_add_rpath(lctx, rpath_list.items[ri]);
                    }
                    if (install_name != NULL) { (void)zeus_set_install_name(lctx, install_name); }
                    if (out_implib != NULL) { (void)zeus_set_out_implib(lctx, out_implib); }
                    if (zeus_sysroot_resolved[0] != '\0') {
                        (void)zeus_set_sysroot_dir(lctx, zeus_sysroot_resolved);
                    }
                    if (entitlements_path != NULL && !cli_load_entitlements(lctx, entitlements_path)) {
                        ok = false;
                    }
                    if (ok) {
                        lst = zeus_link_output(lctx, final_out, link_inputs, link_input_count,
                                              extra_dylibs.items, extra_dylibs.count, link_flags);
                    }
                }
            }
            cli_emit_timings(ctx, lctx, &topt);
            for (size_t k = 0u; k < tmp_count; k++) {
                (void)remove(tmp_objs[k]);
                free(tmp_objs[k]);
            }
            free(tmp_objs);
            free(link_inputs);
            cli_ownedvec_free(&owned_strs);
            cli_strvec_free(&rpath_list);
            cli_strvec_free(&lib_dirs);
            cli_strvec_free(&extra_archives);
            cli_strvec_free(&extra_dylibs);
            cli_compile_cfg_free(&cfg);
            free(inputs);
            free(ld_flags);
            cli_finish_two_ctxs(ctx, lctx, diag_format_json && (!used_parallel || (lctx != NULL && zeus_diag_count(lctx) > 0u)));
            argvec_free(&exp_args);
            return (ok && lst == ZEUS_OK) ? 0 : 1;
        }
        cli_ownedvec_free(&owned_strs);
        cli_strvec_free(&rpath_list);
        cli_strvec_free(&lib_dirs);
        cli_strvec_free(&extra_archives);
        cli_strvec_free(&extra_dylibs);

        char **tmp_objs = (char **)calloc(input_count, sizeof(char *));
        size_t tmp_count = 0u;
        ZeusBuf cmd;
        zeus_buf_init(&cmd);
#if defined(_WIN32)
        const char *sys_cc = "clang";
#else
        const char *sys_cc = (zeus_get_target(ctx) == ZEUS_TARGET_X86_64_DARWIN)
                                 ? "cc -arch x86_64"
                                 : "cc";
#endif
        bool link_ok = zeus_buf_push_str(&cmd, sys_cc);

        if (link_ok && (link_flags & ZEUS_LINK_SHARED) != 0u) {
            link_ok = zeus_buf_push_str(&cmd, " -shared");
        }
        if (link_ok && (link_flags & ZEUS_LINK_EXPORT_DYNAMIC) != 0u) {
            link_ok = zeus_buf_push_str(&cmd, is_win_link ? " -Wl,--export-all-symbols" : " -rdynamic");
        }
        if (link_ok && (link_flags & ZEUS_LINK_GC_SECTIONS) != 0u) {
            link_ok = zeus_buf_push_str(&cmd, is_darwin_link ? " -Wl,-dead_strip" : " -Wl,--gc-sections");
        }

        if (link_ok && sysroot != NULL) {
            link_ok = zeus_buf_push_str(&cmd, " -isysroot ") && append_shell_quoted(&cmd, sysroot);
        }
        for (size_t fi = 0u; fi < cfg.link_fw_dirs.count && link_ok; fi++) {
            link_ok = zeus_buf_push_str(&cmd, " -F ") && append_shell_quoted(&cmd, cfg.link_fw_dirs.items[fi]);
        }

        size_t sys_comp_count = 0u;
        for (size_t idx = 0u; idx < input_count; idx++) {
            if (!is_link_object_path(inputs[idx]) && !is_shared_lib_path(inputs[idx])) {
                sys_comp_count++;
            }
        }
        if (link_ok && parallel_jobs > 1u && sys_comp_count > 1u) {
            CliParJob *jobs = (CliParJob *)calloc(sys_comp_count, sizeof(CliParJob));
            size_t jn = 0u;
            if (jobs == NULL) { link_ok = false; }
            for (size_t idx = 0u; idx < input_count && link_ok; idx++) {
                const char *inp = inputs[idx];
                if (is_link_object_path(inp) || is_shared_lib_path(inp)) {
                    link_ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, inp);
                } else {
                    size_t tlen = strlen(final_out) + 32u;
                    char *tobj = (char *)malloc(tlen);
                    if (tobj == NULL) { link_ok = false; break; }
                    (void)snprintf(tobj, tlen, "%s.zeus_tmp_%zu.o", final_out, idx);
                    tmp_objs[tmp_count++] = tobj;
                    jobs[jn].in_path = inp;
                    jobs[jn].out_path = tobj;
                    jobs[jn].is_asm = is_asm_source_path(inp);
                    jn++;
                    link_ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, tobj);
                }
            }
            if (link_ok) {
                link_ok = cli_run_parallel_compile(&cfg, explicit_target, jobs, jn,
                                                   parallel_jobs, diag_format_json);
            }
            free(jobs);
        } else {
            for (size_t idx = 0u; idx < input_count && link_ok; idx++) {
                const char *inp = inputs[idx];
                if (is_link_object_path(inp) || is_shared_lib_path(inp)) {
                    link_ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, inp);
                } else if (is_asm_source_path(inp)) {
                    size_t tlen = strlen(final_out) + 32u;
                    char *tobj = (char *)malloc(tlen);
                    if (tobj == NULL) { link_ok = false; break; }
                    (void)snprintf(tobj, tlen, "%s.zeus_tmp_%zu.o", final_out, idx);
                    tmp_objs[tmp_count++] = tobj;
                    if (!assemble_asm_input(zeus_get_target(ctx), inp, tobj, sysroot,
                                            explicit_target, &cfg.asm_flags, false, false,
                                            false, NULL, NULL, NULL, 0u)) {
                        link_ok = false;
                        break;
                    }
                    link_ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, tobj);
                } else {
                    ZeusStatus st = zeus_compile_file(ctx, inp);
                    if (st != ZEUS_OK) { link_ok = false; break; }
                    size_t tlen = strlen(final_out) + 32u;
                    char *tobj = (char *)malloc(tlen);
                    if (tobj == NULL) { link_ok = false; break; }
                    (void)snprintf(tobj, tlen, "%s.zeus_tmp_%zu.o", final_out, idx);
                    tmp_objs[tmp_count++] = tobj;
                    st = zeus_emit_object_file(ctx, tobj);
                    if (st != ZEUS_OK) { link_ok = false; break; }
                    link_ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, tobj);
                }
            }
        }

        for (size_t k = 0u; k < ld_flag_count && link_ok; k++) {
            link_ok = zeus_buf_push_u8(&cmd, ' ') && append_shell_quoted(&cmd, ld_flags[k]);
        }
        if (link_ok) {
            link_ok = zeus_buf_push_str(&cmd, " -o ") &&
                      append_shell_quoted(&cmd, final_out) &&
                      zeus_buf_push_u8(&cmd, '\0');
        }

        int rc = 1;
        if (link_ok) {
#if defined(_WIN32)
            rc = run_sys_link_cmd((char *)cmd.data);
#else
            int s = system((const char *)cmd.data);
            rc = (s == 0) ? 0 : 1;
#endif
        }

        for (size_t k = 0u; k < tmp_count; k++) {
            (void)remove(tmp_objs[k]);
            free(tmp_objs[k]);
        }
        free(tmp_objs);
        zeus_buf_free(&cmd);
        cli_compile_cfg_free(&cfg);
        free(inputs);
        free(ld_flags);
        cli_finish_ctx(ctx, diag_format_json);
        argvec_free(&exp_args);
        return rc;
    }

fail_cli:
    cli_compile_cfg_free(&cfg);
    free(inputs);
    free(ld_flags);
    cli_finish_ctx(ctx, diag_format_json);
    argvec_free(&exp_args);
    return 1;
}
