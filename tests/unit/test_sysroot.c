#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "core/arena.h"
#include "core/diag.h"
#include "core/os.h"
#include "core/target.h"
#include "link/def_import.h"
#include "link/elf_link.h"
#include "link/sysroot.h"
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#include <process.h>
#define TEST_GETPID() _getpid()
#define TEST_MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define TEST_GETPID() ((int)getpid())
#define TEST_MKDIR(p) mkdir((p), 0755)
#endif

static int g_failures = 0;

#define EXPECT(cond, msg)                                                           \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));       \
            g_failures++;                                                           \
        }                                                                           \
    } while (0)

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static uint8_t *read_all_bytes(const char *path, size_t *out_len) {
    *out_len = 0u;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    if (fseek(fp, 0, SEEK_END) != 0) { (void)fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { (void)fclose(fp); return NULL; }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (buf == NULL) { (void)fclose(fp); return NULL; }
    size_t n = (sz > 0) ? fread(buf, 1u, (size_t)sz, fp) : 0u;
    (void)fclose(fp);
    if (n != (size_t)sz) { free(buf); return NULL; }
    buf[n] = 0u;
    *out_len = n;
    return buf;
}

static bool write_text_file(const char *path, const char *text) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) { return false; }
    size_t len = strlen(text);
    bool ok = (fwrite(text, 1u, len, fp) == len);
    if (fclose(fp) != 0) { ok = false; }
    return ok;
}

static int run_cmd_status(const char *cmd) {
    int rc = system(cmd);
#if !defined(_WIN32)
    if (rc == -1) { return -1; }
    return WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
#else
    return rc;
#endif
}

static bool buf_contains_str(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0u || nlen > len) { return false; }
    for (size_t i = 0u; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) { return true; }
    }
    return false;
}

/* 1. Test Tier 2 .def -> COFF Short Import .lib Synthesizer */
static void test_def_import_synthesizer(const char *tmp_dir, const char *sysroot_dir) {
    char def_p[512];
    char lib_p[512];
    (void)snprintf(def_p, sizeof(def_p), "%s/sample.def", tmp_dir);
    (void)snprintf(lib_p, sizeof(lib_p), "%s/sample.lib", tmp_dir);

    const char *sample_def =
        "; Synthetic test module-definition file\n"
        "LIBRARY \"MYTEST.dll\"\n"
        "EXPORTS\n"
        "  FooFunc\n"
        "  BarData DATA ; inline comment\n"
        "  BazOrd @42 NONAME\n"
        "  AliasFn == FooFunc\n"
        "  StdcallFn@16\n"
        "  SecretFn PRIVATE\n"
        "  FooFunc ; duplicate ignored\n";
    EXPECT(write_text_file(def_p, sample_def), "write sample.def");

    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    uint32_t exp_cnt = 0u;
    bool ok = zeus_def_to_import_lib(def_p, lib_p, false, NULL, &exp_cnt, &diags);
    EXPECT(ok && diags.error_count == 0u, "synthesize ARM64 sample.lib from sample.def");
    EXPECT(exp_cnt == 5u, "5 unique non-PRIVATE exports (FooFunc, BarData, BazOrd, AliasFn, StdcallFn)");

    size_t len = 0u;
    uint8_t *bytes = read_all_bytes(lib_p, &len);
    EXPECT(bytes != NULL && len > 200u, "read generated sample.lib");
    if (bytes != NULL && len > 200u) {
        EXPECT(memcmp(bytes, "!<arch>\n", 8u) == 0, "COFF archive magic");
        /* Walk archive members and count valid ARM64 short import headers */
        uint32_t short_imps = 0u;
        uint32_t data_imps = 0u;
        uint32_t export_as_imps = 0u;
        size_t pos = 8u;
        while (pos + 60u <= len) {
            char sz_s[11];
            memcpy(sz_s, bytes + pos + 48, 10u);
            sz_s[10] = '\0';
            size_t msz = (size_t)strtoull(sz_s, NULL, 10);
            pos += 60u;
            if (msz > len - pos) { break; }
            const uint8_t *m = bytes + pos;
            if (msz >= 20u && rd_le16(m) == 0u && rd_le16(m + 2) == 0xffffu) {
                EXPECT(rd_le16(m + 6) == 0xaa64u, "short import Machine == ARM64");
                uint16_t itype = rd_le16(m + 18);
                if ((itype & 3u) == 1u) { data_imps++; }
                if (((itype >> 2) & 7u) == 4u) {
                    /* IMPORT_NAME_EXPORTAS: <local>\0<dll>\0<export_as>\0 */
                    const char *s0 = (const char *)(m + 20u);
                    size_t l0 = strlen(s0);
                    const char *s1 = s0 + l0 + 1u;
                    size_t l1 = strlen(s1);
                    const char *s2 = s1 + l1 + 1u;
                    EXPECT(strcmp(s0, "AliasFn") == 0, "EXPORTAS local sym is AliasFn");
                    EXPECT(strcmp(s1, "MYTEST.dll") == 0, "EXPORTAS dll is MYTEST.dll");
                    EXPECT(strcmp(s2, "FooFunc") == 0, "EXPORTAS target export is FooFunc");
                    export_as_imps++;
                }
                short_imps++;
            }
            pos += msz + (msz & 1u);
        }
        EXPECT(short_imps == 5u, "5 COFF Short Import members emitted");
        EXPECT(data_imps == 1u, "1 IMPORT_DATA member emitted (BarData)");
        EXPECT(export_as_imps == 1u, "1 IMPORT_NAME_EXPORTAS member emitted (AliasFn == FooFunc)");
        EXPECT(buf_contains_str(bytes, len, "MYTEST.dll"), "DLL name present in .lib");
        EXPECT(buf_contains_str(bytes, len, "StdcallFn"), "stdcall @16 stripped");
        EXPECT(!buf_contains_str(bytes, len, "SecretFn"), "PRIVATE export excluded");
    }
    free(bytes);

    /* Verify PE linker consumes IMPORT_NAME_EXPORTAS and emits real DLL export name in IAT */
    {
        char pe_src[512], pe_obj[512], pe_exe[512];
        (void)snprintf(pe_src, sizeof(pe_src), "%s/exportas_pe.c", tmp_dir);
        (void)snprintf(pe_obj, sizeof(pe_obj), "%s/exportas_pe.o", tmp_dir);
        (void)snprintf(pe_exe, sizeof(pe_exe), "%s/exportas_pe.exe", tmp_dir);
        const char *code = "extern int AliasFn(int x); int main(void) { return AliasFn(7); }\n";
        EXPECT(write_text_file(pe_src, code), "write exportas_pe.c");
        ZeusContext *pc = zeus_new();
        EXPECT(pc != NULL, "alloc pe ctx");
        if (pc != NULL) {
            EXPECT(zeus_set_target(pc, ZEUS_TARGET_ARM64_WINDOWS) == ZEUS_OK, "set arm64-windows");
            EXPECT(zeus_compile_file(pc, pe_src) == ZEUS_OK, "compile exportas_pe.c");
            EXPECT(zeus_emit_object_file(pc, pe_obj) == ZEUS_OK, "emit exportas_pe.o");
            zeus_free(pc);
        }
        ZeusContext *pl = zeus_new();
        EXPECT(pl != NULL, "alloc pe link ctx");
        if (pl != NULL) {
            EXPECT(zeus_set_target(pl, ZEUS_TARGET_ARM64_WINDOWS) == ZEUS_OK, "set arm64-windows link");
            const char *pins[2] = { pe_obj, lib_p };
            EXPECT(zeus_link_output(pl, pe_exe, pins, 2u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK,
                   "PE link with IMPORT_NAME_EXPORTAS .lib");
            zeus_free(pl);
        }
        size_t plen = 0u;
        uint8_t *pbytes = read_all_bytes(pe_exe, &plen);
        EXPECT(pbytes != NULL && plen > 256u, "read exportas_pe.exe");
        if (pbytes != NULL && plen > 256u) {
            EXPECT(buf_contains_str(pbytes, plen, "MYTEST.dll"), "PE imports MYTEST.dll");
            EXPECT(buf_contains_str(pbytes, plen, "FooFunc"), "PE ILT uses EXPORTAS target FooFunc");
        }
        free(pbytes);
        (void)remove(pe_src); (void)remove(pe_obj); (void)remove(pe_exe);
    }

    /* Test real mingw-w64 .def files if zeus-sysroot is present */
    if (sysroot_dir != NULL && sysroot_dir[0] != '\0') {
        char k32_def[1024];
        char k32_lib[512];
        (void)snprintf(k32_def, sizeof(k32_def), "%s/mingw/def/arm64/kernel32.def", sysroot_dir);
        (void)snprintf(k32_lib, sizeof(k32_lib), "%s/kernel32_arm64.lib", tmp_dir);
        uint32_t k32_cnt = 0u;
        EXPECT(zeus_def_to_import_lib(k32_def, k32_lib, false, NULL, &k32_cnt, &diags),
               "synthesize kernel32.lib from mingw-w64 arm64 kernel32.def");
        EXPECT(k32_cnt > 1000u, "kernel32.def has >1000 exports");

        char d3d_def[1024];
        char d3d_lib[512];
        (void)snprintf(d3d_def, sizeof(d3d_def), "%s/mingw/def/x86_64/d3d11.def", sysroot_dir);
        {
            FILE *probe = fopen(d3d_def, "rb");
            if (probe != NULL) {
                fclose(probe);
            } else {
                (void)snprintf(d3d_def, sizeof(d3d_def), "%s/mingw/def/common/d3d11.def", sysroot_dir);
            }
        }
        (void)snprintf(d3d_lib, sizeof(d3d_lib), "%s/d3d11_x64.lib", tmp_dir);
        uint32_t d3d_cnt = 0u;
        EXPECT(zeus_def_to_import_lib(d3d_def, d3d_lib, true, NULL, &d3d_cnt, &diags),
               "synthesize d3d11.lib from mingw-w64 d3d11.def");
        EXPECT(d3d_cnt >= 20u, "d3d11.def has >=20 exports");
        (void)remove(k32_lib);
        (void)remove(d3d_lib);
    }

    (void)remove(def_p);
    (void)remove(lib_p);
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
}

/* 2. Test pure-C11 libzeus_rt (128-bit div/mod + software IEEE-754 binary128 f128) via JIT */
static void test_pure_c11_rt_via_jit(const char *sysroot_dir) {
    if (sysroot_dir == NULL || sysroot_dir[0] == '\0') { return; }

    char rt_path[1024];
    (void)snprintf(rt_path, sizeof(rt_path), "%s/rt/zeus_rt.c", sysroot_dir);
    size_t rt_len = 0u;
    uint8_t *rt_src = read_all_bytes(rt_path, &rt_len);
    EXPECT(rt_src != NULL && rt_len > 1000u, "read rt/zeus_rt.c");
    if (rt_src == NULL) { return; }

    const char *harness =
        "\n"
        "int test_rt_entry(void) {\n"
        "    /* 128-bit unsigned div/mod: (2^100 + 123456789) / 97 */\n"
        "    ZeusU128 a = u128_make(123456789ULL, 1ULL << 36);\n"
        "    ZeusU128 b = u128_make(97ULL, 0ULL);\n"
        "    ZeusU128 rem;\n"
        "    ZeusU128 q = __udivmodti4(a, b, &rem);\n"
        "    ZeusU128 back = u128_add(__multi3(q, b), rem);\n"
        "    if (back.lo != a.lo || back.hi != a.hi) return 1;\n"
        "    if (rem.hi != 0ULL || rem.lo >= 97ULL) return 2;\n"
        "    /* Signed 128-bit div/mod */\n"
        "    ZeusU128 na = u128_neg(a);\n"
        "    ZeusU128 srem;\n"
        "    ZeusU128 sq = __divmodti4(na, b, &srem);\n"
        "    ZeusU128 nq = u128_neg(q);\n"
        "    ZeusU128 nr = u128_neg(rem);\n"
        "    if (sq.lo != nq.lo || sq.hi != nq.hi) return 3;\n"
        "    if (srem.lo != nr.lo || srem.hi != nr.hi) return 4;\n"
        "    /* Software binary128 (f128) arithmetic & conversions */\n"
        "    ZeusTfAbi f1 = __extenddftf2(1.5);\n"
        "    ZeusTfAbi f2 = __extenddftf2(2.25);\n"
        "    ZeusTfAbi fsum = __addtf3(f1, f2);\n"
        "    if (__trunctfdf2(fsum) != 3.75) return 5;\n"
        "    ZeusTfAbi fprod = __multf3(f1, f2);\n"
        "    if (__trunctfdf2(fprod) != 3.375) return 6;\n"
        "    ZeusTfAbi fquot = __divtf3(f2, f1);\n"
        "    if (__trunctfdf2(fquot) != 1.5) return 7;\n"
        "    if (__lttf2(f1, f2) >= 0) return 8;\n"
        "    if (__gttf2(f2, f1) <= 0) return 9;\n"
        "    if (__eqtf2(f1, f1) != 0) return 10;\n"
        "    if (__fixtfsi(__floatsitf(-42)) != -42) return 11;\n"
        "    if (__fixunstfdi(__floatunditf(1000000000000ULL)) != 1000000000000ULL) return 12;\n"
        "    return 0;\n"
        "}\n";

    size_t hlen = strlen(harness);
    char *combined = (char *)malloc(rt_len + hlen + 1u);
    EXPECT(combined != NULL, "alloc combined zeus_rt harness");
    if (combined != NULL) {
        memcpy(combined, rt_src, rt_len);
        memcpy(combined + rt_len, harness, hlen + 1u);
        ZeusContext *ctx = zeus_new();
        EXPECT(ctx != NULL, "zeus_new for rt JIT test");
        if (ctx != NULL) {
            (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
            (void)zeus_add_system_include_path(ctx, ZEUS_BUILTIN_INCLUDE_DIR);
#endif
            ZeusStatus st = zeus_compile_string(ctx, "zeus_rt_test.c", combined, rt_len + hlen);
            EXPECT(st == ZEUS_OK, "compile zeus_rt.c + test harness");
            if (st == ZEUS_OK) {
                st = zeus_jit_finalize(ctx);
                EXPECT(st == ZEUS_OK, "JIT finalize zeus_rt.c");
                if (st == ZEUS_OK) {
                    typedef int (*EntryFn)(void);
                    void *sym = zeus_jit_get_symbol(ctx, "test_rt_entry");
                    EXPECT(sym != NULL, "lookup test_rt_entry");
                    if (sym != NULL) {
                        EntryFn fn = NULL;
                        memcpy(&fn, &sym, sizeof(fn));
                        int rc = fn();
                        EXPECT(rc == 0, "zeus_rt 128-bit & binary128 self-test passed");
                    }
                }
            }
            zeus_free(ctx);
        }
        free(combined);
    }
    free(rt_src);
}

/* 3. Verify static ELF64 binary properties for Tier 1 Linux musl */
static void verify_static_elf64(const char *path, uint16_t expected_machine, const char *label) {
    size_t len = 0u;
    uint8_t *b = read_all_bytes(path, &len);
    EXPECT(b != NULL && len >= 128u, label);
    if (b == NULL || len < 128u) { free(b); return; }

    EXPECT(memcmp(b, "\x7f" "ELF", 4u) == 0, "ELF magic");
    EXPECT(b[4] == 2u && b[5] == 1u, "ELF64 little-endian");
    EXPECT(rd_le16(b + 16) == 2u, "e_type == ET_EXEC (static)");
    EXPECT(rd_le16(b + 18) == expected_machine, "e_machine matches target");
    uint64_t entry = rd_le64(b + 24);
    uint64_t phoff = rd_le64(b + 32);
    uint16_t phent = rd_le16(b + 54);
    uint16_t phnum = rd_le16(b + 56);
    EXPECT(entry >= UINT64_C(0x400000), "e_entry >= 0x400000");
    EXPECT(phnum >= 2u && phent == 56u, "valid ELF64 program headers");

    uint32_t load_cnt = 0u;
    uint32_t interp_cnt = 0u;
    uint32_t dynamic_cnt = 0u;
    for (uint16_t i = 0u; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * (uint64_t)phent;
        if (off + 56u > len) { break; }
        uint32_t ptype = rd_le32(b + off);
        if (ptype == 1u) { load_cnt++; }
        else if (ptype == 2u) { dynamic_cnt++; }
        else if (ptype == 3u) { interp_cnt++; }
    }
    EXPECT(load_cnt == 2u, "exactly 2 PT_LOAD segments (RX + RW)");
    EXPECT(interp_cnt == 0u, "0 PT_INTERP (statically linked)");
    EXPECT(dynamic_cnt == 0u, "0 PT_DYNAMIC (statically linked)");
    free(b);
}

/* 4. Verify PE32+ executable properties for Tier 2 Windows mingw-w64 */
static void verify_pe32plus(const char *path, uint16_t expected_machine, const char *label) {
    size_t len = 0u;
    uint8_t *b = read_all_bytes(path, &len);
    EXPECT(b != NULL && len >= 512u, label);
    if (b == NULL || len < 512u) { free(b); return; }

    EXPECT(b[0] == 'M' && b[1] == 'Z', "DOS MZ header");
    uint32_t pe_off = rd_le32(b + 60);
    EXPECT(pe_off + 24u + 24u <= len, "PE header within file bounds");
    if (pe_off + 48u <= len) {
        EXPECT(memcmp(b + pe_off, "PE\0\0", 4u) == 0, "PE\\0\\0 signature");
        EXPECT(rd_le16(b + pe_off + 4) == expected_machine, "COFF Machine matches target");
        EXPECT(rd_le16(b + pe_off + 24) == 0x020bu, "PE32+ Optional Header magic");
    }
    EXPECT(buf_contains_str(b, len, "KERNEL32.dll"), "imports KERNEL32.dll");
    EXPECT(buf_contains_str(b, len, "ucrtbase.dll"), "imports ucrtbase.dll");
    EXPECT(buf_contains_str(b, len, "d3d11.dll"), "imports d3d11.dll synthesized from .def");
    free(b);
}

/* 5. E2E CLI cross-compilation test across all 5 sysroot targets */
static void test_sysroot_cli_e2e(const char *tmp_dir, const char *sysroot_dir) {
    if (sysroot_dir == NULL || sysroot_dir[0] == '\0') { return; }

    char cache_dir[512];
    char linux_src[512];
    char win_src[512];
    (void)snprintf(cache_dir, sizeof(cache_dir), "%s/cache", tmp_dir);
    (void)TEST_MKDIR(cache_dir);
    (void)snprintf(linux_src, sizeof(linux_src), "%s/musl_app.c", tmp_dir);
    (void)snprintf(win_src, sizeof(win_src), "%s/win_app.c", tmp_dir);

    const char *linux_code =
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "int main(int argc, char **argv) {\n"
        "    unsigned __int128 v = ((unsigned __int128)1 << 80) + 777ULL;\n"
        "    unsigned long long rem = (unsigned long long)(v % 13ULL);\n"
        "    char *p = (char *)malloc(32);\n"
        "    if (!p) return 1;\n"
        "    snprintf(p, 32, \"argc=%d rem=%llu\\n\", argc, rem);\n"
        "    fputs(p, stdout);\n"
        "    free(p);\n"
        "    return argv[0] ? (int)rem : 1;\n"
        "}\n";
    EXPECT(write_text_file(linux_src, linux_code), "write musl_app.c");

    const char *win_code =
        "#include <stdio.h>\n"
        "#include <windows.h>\n"
        "extern long __stdcall D3D11CreateDevice(void *, int, void *, unsigned int,\n"
        "    const void *, unsigned int, unsigned int, void **, void *, void **);\n"
        "int main(void) {\n"
        "    DWORD pid = GetCurrentProcessId();\n"
        "    printf(\"pid=%lu fn=%p\\n\", (unsigned long)pid, (void *)&D3D11CreateDevice);\n"
        "    return 0;\n"
        "}\n";
    EXPECT(write_text_file(win_src, win_code), "write win_app.c");

    /* Tier 1 Linux static musl across ARM64, x86_64, RISC-V 64 */
    struct {
        const char *triple;
        const char *out_name;
        uint16_t em;
    } musl_cases[3] = {
        { "arm64-linux-musl",   "app_arm64_musl", 183u },
        { "x86_64-linux-musl",  "app_x64_musl",   62u  },
        { "riscv64-linux-musl", "app_rv64_musl",  243u }
    };
    for (size_t i = 0u; i < 3u; i++) {
        char out_p[512];
        char cmd[4096];
        (void)snprintf(out_p, sizeof(out_p), "%s/%s", tmp_dir, musl_cases[i].out_name);
        (void)snprintf(cmd, sizeof(cmd),
                       "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=%s --sysroot=\"%s\" \"%s\" -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, musl_cases[i].triple, sysroot_dir, linux_src, out_p);
        EXPECT(run_cmd_status(cmd) == 0, musl_cases[i].triple);
        verify_static_elf64(out_p, musl_cases[i].em, musl_cases[i].triple);
        /* Second invocation hits warm cache */
        EXPECT(run_cmd_status(cmd) == 0, "warm cache rebuild");
        (void)remove(out_p);
    }

    /* Tier 2 Windows mingw-w64 across ARM64 & x86_64 with -ld3d11 .def synthesis */
    struct {
        const char *triple;
        const char *out_name;
        uint16_t machine;
    } win_cases[2] = {
        { "arm64-windows",  "app_arm64.exe", 0xaa64u },
        { "x86_64-windows", "app_x64.exe",   0x8664u }
    };
    for (size_t i = 0u; i < 2u; i++) {
        char out_p[512];
        char cmd[4096];
        (void)snprintf(out_p, sizeof(out_p), "%s/%s", tmp_dir, win_cases[i].out_name);
        (void)snprintf(cmd, sizeof(cmd),
                       "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=%s --sysroot=\"%s\" \"%s\" -ld3d11 -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, win_cases[i].triple, sysroot_dir, win_src, out_p);
        EXPECT(run_cmd_status(cmd) == 0, win_cases[i].triple);
        verify_pe32plus(out_p, win_cases[i].machine, win_cases[i].triple);
        (void)remove(out_p);
    }

    (void)remove(linux_src);
    (void)remove(win_src);
}

/* 6. Test Tier 3 glibc .abilist -> dummy ELF64 .so stub synthesizer & version capping */
static void test_glibc_stub_synthesizer(const char *tmp_dir, const char *sysroot_dir) {
    if (sysroot_dir == NULL || sysroot_dir[0] == '\0') { return; }

    /* Verify versioned glibc triple parsing */
    ZeusTargetKind tk = ZEUS_TARGET_HOST;
    uint32_t vmaj = 0u, vmin = 0u;
    EXPECT(zeus_target_parse_name("arm64-linux-gnu.2.28", &tk) && tk == ZEUS_TARGET_ARM64_LINUX,
           "parse arm64-linux-gnu.2.28");
    EXPECT(zeus_target_parse_glibc_version("arm64-linux-gnu.2.28", &vmaj, &vmin) &&
           vmaj == 2u && vmin == 28u, "parse glibc version 2.28");
    EXPECT(zeus_target_parse_name("x86_64-linux-gnu.2.28", &tk) && tk == ZEUS_TARGET_X86_64_LINUX,
           "parse x86_64-linux-gnu.2.28");
    EXPECT(zeus_target_parse_glibc_version("x86_64-linux-gnu.2.28", &vmaj, &vmin) &&
           vmaj == 2u && vmin == 28u, "parse x86_64 glibc version 2.28");

    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    char abilist[1024];
    char out_so[512];

    /* ARM64 libc.abilist capped at 2.28: includes GLIBC_2.17 + GLIBC_2.28, excludes GLIBC_2.34 */
    (void)snprintf(abilist, sizeof(abilist), "%s/glibc/abilists/aarch64-linux-gnu/libc.abilist", sysroot_dir);
    (void)snprintf(out_so, sizeof(out_so), "%s/stub_arm64_libc.so.6", tmp_dir);
    EXPECT(zeus_elf_synthesize_stub_so(abilist, out_so, false, false, 2u, 28u, &diags) &&
           diags.error_count == 0u, "synthesize arm64 libc.so.6 stub (<= 2.28)");
    {
        size_t len = 0u;
        uint8_t *b = read_all_bytes(out_so, &len);
        EXPECT(b != NULL && len > 256u, "read arm64 libc.so.6 stub");
        if (b != NULL && len > 256u) {
            EXPECT(memcmp(b, "\x7f" "ELF", 4u) == 0 && b[4] == 2u, "ELF64 magic");
            EXPECT(rd_le16(b + 16) == 3u && rd_le16(b + 18) == 183u, "ET_DYN EM_AARCH64");
            EXPECT(buf_contains_str(b, len, "libc.so.6"), "DT_SONAME libc.so.6 present");
            EXPECT(buf_contains_str(b, len, "GLIBC_2.17"), "GLIBC_2.17 present");
            EXPECT(buf_contains_str(b, len, "GLIBC_2.28"), "GLIBC_2.28 present");
            EXPECT(!buf_contains_str(b, len, "GLIBC_2.34"), "GLIBC_2.34 excluded by 2.28 cap");
        }
        free(b);
    }
    (void)remove(out_so);

    /* x86_64 libm.abilist capped at 2.28: includes GLIBC_2.2.5 + GLIBC_2.27, excludes GLIBC_2.29 */
    (void)snprintf(abilist, sizeof(abilist), "%s/glibc/abilists/x86_64-linux-gnu/libm.abilist", sysroot_dir);
    (void)snprintf(out_so, sizeof(out_so), "%s/stub_x64_libm.so.6", tmp_dir);
    EXPECT(zeus_elf_synthesize_stub_so(abilist, out_so, true, false, 2u, 28u, &diags) &&
           diags.error_count == 0u, "synthesize x86_64 libm.so.6 stub (<= 2.28)");
    {
        size_t len = 0u;
        uint8_t *b = read_all_bytes(out_so, &len);
        EXPECT(b != NULL && len > 256u, "read x86_64 libm.so.6 stub");
        if (b != NULL && len > 256u) {
            EXPECT(rd_le16(b + 16) == 3u && rd_le16(b + 18) == 62u, "ET_DYN EM_X86_64");
            EXPECT(buf_contains_str(b, len, "libm.so.6"), "DT_SONAME libm.so.6 present");
            EXPECT(buf_contains_str(b, len, "GLIBC_2.2.5"), "GLIBC_2.2.5 present");
            EXPECT(buf_contains_str(b, len, "GLIBC_2.27"), "GLIBC_2.27 present");
            EXPECT(!buf_contains_str(b, len, "GLIBC_2.29"), "GLIBC_2.29 excluded by 2.28 cap");
        }
        free(b);
    }
    (void)remove(out_so);

    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
}

/* 7. Verify dynamic glibc ELF64 PIE binary has PT_INTERP, DT_NEEDED (no dup), and DT_VERNEED */
static void verify_glibc_elf64(const char *path, uint16_t expected_machine,
                               const char *expect_ver, const char *label) {
    size_t len = 0u;
    uint8_t *b = read_all_bytes(path, &len);
    EXPECT(b != NULL && len >= 256u, label);
    if (b == NULL || len < 256u) { free(b); return; }

    EXPECT(memcmp(b, "\x7f" "ELF", 4u) == 0 && b[4] == 2u && b[5] == 1u, "ELF64 LE magic");
    EXPECT(rd_le16(b + 16) == 3u, "e_type == ET_DYN (PIE)");
    EXPECT(rd_le16(b + 18) == expected_machine, "e_machine matches target");

    uint64_t phoff = rd_le64(b + 32);
    uint16_t phent = rd_le16(b + 54);
    uint16_t phnum = rd_le16(b + 56);
    bool has_interp = false, has_dynamic = false;
    uint64_t dyn_off = 0u, dyn_sz = 0u;
    for (uint16_t i = 0u; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * (uint64_t)phent;
        if (off + 56u > len) { break; }
        uint32_t pt = rd_le32(b + off);
        if (pt == 3u) { has_interp = true; }
        else if (pt == 2u) {
            has_dynamic = true;
            dyn_off = rd_le64(b + off + 8);
            dyn_sz = rd_le64(b + off + 32);
        }
    }
    EXPECT(has_interp && has_dynamic, "has PT_INTERP and PT_DYNAMIC");

    bool has_verneed = false, has_verneednum = false, has_versym = false;
    uint32_t needed_cnt = 0u;
    if (has_dynamic && dyn_off <= len && dyn_sz <= len - dyn_off) {
        for (uint64_t p = 0u; p + 16u <= dyn_sz; p += 16u) {
            uint64_t tag = rd_le64(b + dyn_off + p);
            uint64_t val = rd_le64(b + dyn_off + p + 8u);
            if (tag == 0u) { break; }
            if (tag == 1u) { needed_cnt++; }
            else if (tag == 0x6ffffff0u) { has_versym = (val != 0u); }
            else if (tag == 0x6ffffffeu) { has_verneed = (val != 0u); }
            else if (tag == 0x6fffffffu) { has_verneednum = (val >= 1u); }
        }
    }
    EXPECT(needed_cnt == 2u, "exactly 2 DT_NEEDED entries (libc.so.6 + libm.so.6, no duplicates)");
    EXPECT(has_versym && has_verneed && has_verneednum, "DT_VERSYM + DT_VERNEED + DT_VERNEEDNUM emitted");
    EXPECT(buf_contains_str(b, len, "libc.so.6"), "libc.so.6 in .dynstr");
    EXPECT(buf_contains_str(b, len, "libm.so.6"), "libm.so.6 in .dynstr");
    EXPECT(buf_contains_str(b, len, expect_ver), "expected GLIBC version string in .dynstr");
    EXPECT(!buf_contains_str(b, len, "GLIBC_2.29"), "GLIBC_2.29 absent");
    EXPECT(!buf_contains_str(b, len, "GLIBC_2.34"), "GLIBC_2.34 absent");
    free(b);
}

/* 8. Verify Darwin Mach-O cross-linked executable has LC_LOAD_DYLIB + LC_CODE_SIGNATURE */
static void verify_darwin_macho(const char *path, uint32_t expected_cpu, const char *label) {
    size_t len = 0u;
    uint8_t *b = read_all_bytes(path, &len);
    EXPECT(b != NULL && len >= 256u, label);
    if (b == NULL || len < 256u) { free(b); return; }

    EXPECT(rd_le32(b) == 0xfeedfacfu, "MH_MAGIC_64");
    EXPECT(rd_le32(b + 4) == expected_cpu, "Mach-O CPU type matches target");
    EXPECT(rd_le32(b + 12) == 2u, "MH_EXECUTE");

    uint32_t ncmds = rd_le32(b + 16);
    uint32_t sizeofcmds = rd_le32(b + 20);
    bool has_libsystem = false, has_cf = false, has_codesig = false;
    size_t pos = 32u;
    for (uint32_t i = 0u; i < ncmds && pos + 8u <= 32u + (size_t)sizeofcmds && pos + 8u <= len; i++) {
        uint32_t cmd = rd_le32(b + pos);
        uint32_t cmdsz = rd_le32(b + pos + 4);
        if (cmdsz < 8u || pos + cmdsz > len) { break; }
        if (cmd == 0xcu && cmdsz >= 24u) { /* LC_LOAD_DYLIB */
            uint32_t noff = rd_le32(b + pos + 8);
            if (noff < cmdsz) {
                const char *nm = (const char *)(b + pos + noff);
                if (strstr(nm, "libSystem.B.dylib") != NULL) { has_libsystem = true; }
                if (strstr(nm, "CoreFoundation") != NULL) { has_cf = true; }
            }
        } else if (cmd == 0x1du) { /* LC_CODE_SIGNATURE */
            has_codesig = true;
        }
        pos += cmdsz;
    }
    EXPECT(has_libsystem, "LC_LOAD_DYLIB libSystem.B.dylib");
    EXPECT(has_cf, "LC_LOAD_DYLIB CoreFoundation.framework");
    EXPECT(has_codesig, "LC_CODE_SIGNATURE ad-hoc signature present");
    free(b);
}

/* 9. Tier 3 E2E CLI cross-compilation test: glibc 2.28 (ARM64/x86_64) + Darwin (ARM64/x86_64) */
static void test_tier3_cli_e2e(const char *tmp_dir, const char *sysroot_dir) {
    if (sysroot_dir == NULL || sysroot_dir[0] == '\0') { return; }

    char cache_dir[512];
    char glibc_src[512];
    char darwin_src[512];
    (void)snprintf(cache_dir, sizeof(cache_dir), "%s/cache_t3", tmp_dir);
    (void)TEST_MKDIR(cache_dir);
    (void)snprintf(glibc_src, sizeof(glibc_src), "%s/glibc_app.c", tmp_dir);
    (void)snprintf(darwin_src, sizeof(darwin_src), "%s/darwin_app.c", tmp_dir);

    const char *glibc_code =
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <math.h>\n"
        "#include <errno.h>\n"
        "int main(void) {\n"
        "    errno = 0;\n"
        "    float e = expf(1.0f);\n"
        "    double s = sin(0.5);\n"
        "    char *buf = (char *)malloc(64);\n"
        "    if (!buf) return 1;\n"
        "    snprintf(buf, 64, \"e=%.2f s=%.2f\", (double)e, s);\n"
        "    puts(buf);\n"
        "    free(buf);\n"
        "    return 0;\n"
        "}\n";
    EXPECT(write_text_file(glibc_src, glibc_code), "write glibc_app.c");

    const char *darwin_code =
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <errno.h>\n"
        "#include <mach/mach_time.h>\n"
        "#include <CoreFoundation/CoreFoundation.h>\n"
        "int main(void) {\n"
        "    errno = 0;\n"
        "    uint64_t t = mach_absolute_time();\n"
        "    CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, \"zeus-darwin\", kCFStringEncodingUTF8);\n"
        "    if (!s) return 1;\n"
        "    CFIndex n = CFStringGetLength(s);\n"
        "    CFRelease(s);\n"
        "    if (t == 0 || n != 11) return 2;\n"
        "    fprintf(stdout, \"ok %ld\\n\", (long)n);\n"
        "    return 42;\n"
        "}\n";
    EXPECT(write_text_file(darwin_src, darwin_code), "write darwin_app.c");

    /* Tier 3A: Linux glibc 2.28 dynamic PIE (ARM64 + x86_64) */
    struct {
        const char *triple;
        const char *out_name;
        uint16_t em;
        const char *expect_ver;
    } glibc_cases[2] = {
        { "arm64-linux-gnu.2.28",  "app_arm64_glibc", 183u, "GLIBC_2.17" },
        { "x86_64-linux-gnu.2.28", "app_x64_glibc",   62u,  "GLIBC_2.27" }
    };
    for (size_t i = 0u; i < 2u; i++) {
        char out_p[512];
        char cmd[4096];
        (void)snprintf(out_p, sizeof(out_p), "%s/%s", tmp_dir, glibc_cases[i].out_name);
        (void)snprintf(cmd, sizeof(cmd),
                       "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=%s --sysroot=\"%s\" \"%s\" -lm -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, glibc_cases[i].triple, sysroot_dir, glibc_src, out_p);
        EXPECT(run_cmd_status(cmd) == 0, glibc_cases[i].triple);
        verify_glibc_elf64(out_p, glibc_cases[i].em, glibc_cases[i].expect_ver, glibc_cases[i].triple);
        (void)remove(out_p);
    }

    /* Tier 3B: Darwin Mach-O cross-link (ARM64 + x86_64) using ONLY zeus-sysroot/darwin */
    struct {
        const char *triple;
        const char *out_name;
        uint32_t cpu;
    } darwin_cases[2] = {
        { "arm64-darwin",  "app_arm64_darwin", 0x0100000cu },
        { "x86_64-darwin", "app_x64_darwin",   0x01000007u }
    };
    for (size_t i = 0u; i < 2u; i++) {
        char out_p[512];
        char cmd[4096];
        (void)snprintf(out_p, sizeof(out_p), "%s/%s", tmp_dir, darwin_cases[i].out_name);
        (void)snprintf(cmd, sizeof(cmd),
                       "SDKROOT=/nonexistent ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=%s --sysroot=\"%s\" \"%s\" -framework CoreFoundation -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, darwin_cases[i].triple, sysroot_dir, darwin_src, out_p);
        EXPECT(run_cmd_status(cmd) == 0, darwin_cases[i].triple);
        verify_darwin_macho(out_p, darwin_cases[i].cpu, darwin_cases[i].triple);
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
        if (i == 0u) {
            char run_cmd[768];
            (void)snprintf(run_cmd, sizeof(run_cmd), "\"%s\" >/dev/null", out_p);
            int rc = run_cmd_status(run_cmd);
            EXPECT(rc == 42, "live-executed arm64-darwin binary built purely from zeus-sysroot/darwin returned 42");
        }
#endif
        (void)remove(out_p);
    }

    /* Test Campaign 17 M1: content-addressed o/<16-hex>/ cache invalidation + glibc >= 2.34 folding */
    {
        char fake_sr[320], fake_rt_dir[384], fake_rt_src[448], fake_cache[320];
        (void)snprintf(fake_sr, sizeof(fake_sr), "%s/fake_sr", tmp_dir);
        (void)snprintf(fake_rt_dir, sizeof(fake_rt_dir), "%s/rt", fake_sr);
        (void)snprintf(fake_rt_src, sizeof(fake_rt_src), "%s/zeus_rt.c", fake_rt_dir);
        (void)snprintf(fake_cache, sizeof(fake_cache), "%s/cas_cache", tmp_dir);
        (void)TEST_MKDIR(fake_sr);
        (void)TEST_MKDIR(fake_rt_dir);
        (void)TEST_MKDIR(fake_cache);
#if !defined(_WIN32)
        const char *old_cache = getenv("ZEUS_CACHE_DIR");
        char saved_cache[1024];
        saved_cache[0] = '\0';
        if (old_cache != NULL) { (void)snprintf(saved_cache, sizeof(saved_cache), "%s", old_cache); }
        (void)setenv("ZEUS_CACHE_DIR", fake_cache, 1);

        ZeusArena ca;
        zeus_arena_init(&ca, 4096u);
        ZeusDiagList cd;
        zeus_diag_init(&cd, &ca);

        char rt1[1024], rt2[1024], rt3[1024];
        EXPECT(write_text_file(fake_rt_src, "int __zeus_cas_rt(void) { return 1; }\n"), "write v1 rt");
        EXPECT(zeus_sysroot_ensure_rt(fake_sr, ZEUS_TARGET_ARM64_LINUX, true, rt1, sizeof(rt1), &cd),
               "build content-addressed rt v1");
        EXPECT(strstr(rt1, "/o/") != NULL, "cache path uses o/<16-hex>/ layout");
        EXPECT(zeus_sysroot_ensure_rt(fake_sr, ZEUS_TARGET_ARM64_LINUX, true, rt2, sizeof(rt2), &cd),
               "warm hit content-addressed rt v1");
        EXPECT(strcmp(rt1, rt2) == 0, "identical content yields identical o/<16-hex>/ path");

        /* Change source content (even within same 1-second mtime tick!) -> MUST produce new hash dir! */
        EXPECT(write_text_file(fake_rt_src, "int __zeus_cas_rt(void) { return 2; }\n"), "write v2 rt");
        EXPECT(zeus_sysroot_ensure_rt(fake_sr, ZEUS_TARGET_ARM64_LINUX, true, rt3, sizeof(rt3), &cd),
               "build content-addressed rt v2");
        EXPECT(strstr(rt3, "/o/") != NULL, "v2 cache path uses o/<16-hex>/ layout");
        EXPECT(strcmp(rt1, rt3) != 0, "modified content produces distinct o/<16-hex>/ cache entry");

        /* Verify glibc >= 2.34 folds libpthread/libdl/librt into libc.so.6 */
        if (sysroot_dir != NULL && sysroot_dir[0] != '\0') {
            char pth_234[1024], c_234[1024];
            EXPECT(zeus_sysroot_ensure_glibc_stub(sysroot_dir, ZEUS_TARGET_ARM64_LINUX,
                                                  "pthread", 2u, 34u, false,
                                                  pth_234, sizeof(pth_234), &cd),
                   "glibc 2.34 ensure pthread stub folds to libc.so.6");
            EXPECT(zeus_sysroot_ensure_glibc_stub(sysroot_dir, ZEUS_TARGET_ARM64_LINUX,
                                                  "libc", 2u, 34u, false,
                                                  c_234, sizeof(c_234), &cd),
                   "glibc 2.34 ensure libc stub");
            EXPECT(strcmp(pth_234, c_234) == 0, "glibc 2.34 pthread stub resolves identically to libc.so.6");
            size_t slen = 0u;
            uint8_t *sb = read_all_bytes(c_234, &slen);
            EXPECT(sb != NULL && buf_contains_str(sb, slen, "pthread_create") &&
                   buf_contains_str(sb, slen, "dlopen"),
                   "glibc 2.34 folded libc.so.6 stub contains pthread_create & dlopen");
            free(sb);

            /* CLI E2E: arm64-linux-gnu.2.34 with -lpthread -ldl -lrt has ONLY libc.so.6 in DT_NEEDED */
            char fold_src[512], fold_bin[512], cmd[4096];
            (void)snprintf(fold_src, sizeof(fold_src), "%s/fold234.c", tmp_dir);
            (void)snprintf(fold_bin, sizeof(fold_bin), "%s/fold234_bin", tmp_dir);
            EXPECT(write_text_file(fold_src,
                                   "extern void *dlopen(const char *, int);\n"
                                   "int main(void) { return dlopen(0, 0) != 0 ? 1 : 0; }\n"),
                   "write fold234.c");
            (void)snprintf(cmd, sizeof(cmd),
                           "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=arm64-linux-gnu.2.34 --sysroot=\"%s\" "
                           "\"%s\" -lpthread -ldl -lrt -o \"%s\"",
                           cache_dir, ZEUS_BIN_PATH, sysroot_dir, fold_src, fold_bin);
            EXPECT(run_cmd_status(cmd) == 0, "link arm64-linux-gnu.2.34 with folded -lpthread -ldl -lrt");
            size_t flen = 0u;
            uint8_t *fb = read_all_bytes(fold_bin, &flen);
            EXPECT(fb != NULL && flen > 256u, "read fold234_bin");
            if (fb != NULL && flen > 256u) {
                EXPECT(buf_contains_str(fb, flen, "libc.so.6"), "folded binary needs libc.so.6");
                EXPECT(!buf_contains_str(fb, flen, "libpthread.so.0"), "no separate libpthread.so.0 in glibc 2.34");
                EXPECT(!buf_contains_str(fb, flen, "libdl.so.2"), "no separate libdl.so.2 in glibc 2.34");
                EXPECT(!buf_contains_str(fb, flen, "librt.so.1"), "no separate librt.so.1 in glibc 2.34");
            }
            free(fb);
            (void)remove(fold_src);
            (void)remove(fold_bin);
        }

        zeus_diag_free(&cd);
        zeus_arena_free(&ca);
        if (saved_cache[0] != '\0') { (void)setenv("ZEUS_CACHE_DIR", saved_cache, 1); }
        else { (void)unsetenv("ZEUS_CACHE_DIR"); }
#endif
    }

    (void)remove(glibc_src);
    (void)remove(darwin_src);
}

/* 10. Campaign 19 regression tests:
 *   - BUG-03: auto-compile/cache/link glibc/crt/libc_nonshared.c for *-linux-gnu*
 *   - BUG-04: target-aware built-in wchar_t / __WCHAR_TYPE__ / __DEFINED_wchar_t + musl headers
 *   - mingw/def/<arch>/ + mingw/def/common/ Windows import .def lookup */
static void test_c19_regressions(const char *tmp_dir, const char *sysroot_dir) {
    if (sysroot_dir == NULL || sysroot_dir[0] == '\0') { return; }

    char cache_dir[512];
    (void)snprintf(cache_dir, sizeof(cache_dir), "%s/cache_c19", tmp_dir);
    (void)TEST_MKDIR(cache_dir);

#if !defined(_WIN32)
    const char *old_cache = getenv("ZEUS_CACHE_DIR");
    char saved_cache[1024];
    saved_cache[0] = '\0';
    if (old_cache != NULL) { (void)snprintf(saved_cache, sizeof(saved_cache), "%s", old_cache); }
    (void)setenv("ZEUS_CACHE_DIR", cache_dir, 1);

    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    /* M1 (BUG-03): direct API caching, minor-version keying, and source-hash invalidation */
    {
        char ns_a64_28[1024], ns_a64_28_hit[1024], ns_a64_36[1024], ns_x64_28[1024], ns_rv_28[1024];
        EXPECT(zeus_sysroot_ensure_glibc_nonshared(sysroot_dir, ZEUS_TARGET_ARM64_LINUX,
                                                   2u, 28u, false,
                                                   ns_a64_28, sizeof(ns_a64_28), &diags) &&
               diags.error_count == 0u,
               "C19 M1: build & cache arm64 glibc 2.28 libc_nonshared.o");
        EXPECT(strstr(ns_a64_28, "/o/") != NULL && strstr(ns_a64_28, "libc_nonshared.o") != NULL,
               "C19 M1: libc_nonshared.o stored in content-addressed o/<16-hex>/ path");
        EXPECT(zeus_sysroot_ensure_glibc_nonshared(sysroot_dir, ZEUS_TARGET_ARM64_LINUX,
                                                   2u, 28u, false,
                                                   ns_a64_28_hit, sizeof(ns_a64_28_hit), &diags),
               "C19 M1: warm cache hit for arm64 glibc 2.28 libc_nonshared.o");
        EXPECT(strcmp(ns_a64_28, ns_a64_28_hit) == 0,
               "C19 M1: warm cache hit returns identical path");

        EXPECT(zeus_sysroot_ensure_glibc_nonshared(sysroot_dir, ZEUS_TARGET_ARM64_LINUX,
                                                   2u, 36u, false,
                                                   ns_a64_36, sizeof(ns_a64_36), &diags) &&
               diags.error_count == 0u,
               "C19 M1: build & cache arm64 glibc 2.36 libc_nonshared.o");
        EXPECT(strcmp(ns_a64_28, ns_a64_36) != 0,
               "C19 M1: glibc 2.28 and 2.36 produce distinct cached libc_nonshared.o keys");

        size_t l28 = 0u, l36 = 0u;
        uint8_t *b28 = read_all_bytes(ns_a64_28, &l28);
        uint8_t *b36 = read_all_bytes(ns_a64_36, &l36);
        EXPECT(b28 != NULL && l28 > 64u && b36 != NULL && l36 > 64u,
               "C19 M1: read cached libc_nonshared.o objects");
        if (b28 != NULL && b36 != NULL) {
            EXPECT(buf_contains_str(b28, l28, "atexit") &&
                   buf_contains_str(b28, l28, "at_quick_exit") &&
                   buf_contains_str(b28, l28, "pthread_atfork") &&
                   buf_contains_str(b28, l28, "__stack_chk_fail_local") &&
                   buf_contains_str(b28, l28, "_IO_stdin_used") &&
                   buf_contains_str(b28, l28, "__xstat"),
                   "C19 M1: glibc 2.28 libc_nonshared.o provides atexit/stat/__xstat/_IO_stdin_used");
            EXPECT(buf_contains_str(b36, l36, "atexit") &&
                   buf_contains_str(b36, l36, "_IO_stdin_used") &&
                   !buf_contains_str(b36, l36, "__xstat"),
                   "C19 M1: glibc 2.36 libc_nonshared.o provides atexit and omits legacy __xstat");
        }
        free(b28);
        free(b36);

        EXPECT(zeus_sysroot_ensure_glibc_nonshared(sysroot_dir, ZEUS_TARGET_X86_64_LINUX,
                                                   2u, 28u, false,
                                                   ns_x64_28, sizeof(ns_x64_28), &diags) &&
               strcmp(ns_x64_28, ns_a64_28) != 0,
               "C19 M1: build & cache x86_64 glibc 2.28 libc_nonshared.o with distinct key");
        EXPECT(zeus_sysroot_ensure_glibc_nonshared(sysroot_dir, ZEUS_TARGET_RISCV64_LINUX,
                                                   2u, 28u, false,
                                                   ns_rv_28, sizeof(ns_rv_28), &diags) &&
               strcmp(ns_rv_28, ns_a64_28) != 0,
               "C19 M1: build & cache riscv64 glibc 2.28 libc_nonshared.o with distinct key");

        /* Fake sysroot without libc_nonshared.c: optional=true returns false quietly */
        char empty_sr[512], dummy_out[1024];
        (void)snprintf(empty_sr, sizeof(empty_sr), "%s/empty_sr_c19", tmp_dir);
        (void)TEST_MKDIR(empty_sr);
        EXPECT(!zeus_sysroot_ensure_glibc_nonshared(empty_sr, ZEUS_TARGET_ARM64_LINUX,
                                                    2u, 28u, true,
                                                    dummy_out, sizeof(dummy_out), &diags) &&
               diags.error_count == 0u,
               "C19 M1: optional libc_nonshared skips quietly when source absent");

        /* CLI E2E: stat/fstat/lstat + atexit/at_quick_exit/pthread_atfork link with ZERO manual CRT flags */
        char ns_src[512], bin_28[512], bin_36[512], bin_x64[512], cmd[4096];
        (void)snprintf(ns_src, sizeof(ns_src), "%s/c19_nonshared_app.c", tmp_dir);
        (void)snprintf(bin_28, sizeof(bin_28), "%s/c19_ns_a64_28", tmp_dir);
        (void)snprintf(bin_36, sizeof(bin_36), "%s/c19_ns_a64_36", tmp_dir);
        (void)snprintf(bin_x64, sizeof(bin_x64), "%s/c19_ns_x64_28", tmp_dir);
        const char *ns_app =
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <sys/stat.h>\n"
            "extern int at_quick_exit(void (*)(void));\n"
            "extern int pthread_atfork(void (*)(void), void (*)(void), void (*)(void));\n"
            "extern void __stack_chk_fail_local(void);\n"
            "static void on_exit_cb(void) { puts(\"bye\"); }\n"
            "int main(void) {\n"
            "    struct stat st;\n"
            "    int r = stat(\"/\", &st) + fstat(0, &st) + lstat(\"/\", &st);\n"
            "    (void)atexit(on_exit_cb);\n"
            "    (void)at_quick_exit(on_exit_cb);\n"
            "    (void)pthread_atfork(0, 0, 0);\n"
            "    if (&__stack_chk_fail_local == 0) return 2;\n"
            "    return r == 0 ? 0 : 1;\n"
            "}\n";
        EXPECT(write_text_file(ns_src, ns_app), "C19 M1: write c19_nonshared_app.c");

        (void)snprintf(cmd, sizeof(cmd),
                       "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=arm64-linux-gnu.2.28 --sysroot=\"%s\" \"%s\" -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, sysroot_dir, ns_src, bin_28);
        EXPECT(run_cmd_status(cmd) == 0, "C19 M1: arm64-linux-gnu.2.28 auto-links stat/atexit/pthread_atfork");
        size_t blen = 0u;
        uint8_t *bb = read_all_bytes(bin_28, &blen);
        EXPECT(bb != NULL && blen > 256u, "C19 M1: read arm64-linux-gnu.2.28 binary");
        if (bb != NULL && blen > 256u) {
            EXPECT(buf_contains_str(bb, blen, "libc.so.6") &&
                   buf_contains_str(bb, blen, "__xstat") &&
                   buf_contains_str(bb, blen, "_IO_stdin_used") &&
                   !buf_contains_str(bb, blen, "libgcc_s.so.1") &&
                   !buf_contains_str(bb, blen, "GLIBC_2.33"),
                   "C19 M1: 2.28 binary binds __xstat, exports _IO_stdin_used, has no spurious libgcc_s");
        }
        free(bb);

        (void)snprintf(cmd, sizeof(cmd),
                       "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=arm64-linux-gnu.2.36 --sysroot=\"%s\" \"%s\" -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, sysroot_dir, ns_src, bin_36);
        EXPECT(run_cmd_status(cmd) == 0, "C19 M1: arm64-linux-gnu.2.36 auto-links stat/atexit/pthread_atfork");
        bb = read_all_bytes(bin_36, &blen);
        EXPECT(bb != NULL && blen > 256u, "C19 M1: read arm64-linux-gnu.2.36 binary");
        if (bb != NULL && blen > 256u) {
            EXPECT(buf_contains_str(bb, blen, "libc.so.6") &&
                   buf_contains_str(bb, blen, "GLIBC_2.33") &&
                   buf_contains_str(bb, blen, "_IO_stdin_used") &&
                   !buf_contains_str(bb, blen, "libgcc_s.so.1"),
                   "C19 M1: 2.36 binary uses GLIBC_2.33 stat, exports _IO_stdin_used, no spurious libgcc_s");
        }
        free(bb);

        (void)snprintf(cmd, sizeof(cmd),
                       "ZEUS_CACHE_DIR=\"%s\" \"%s\" --target=x86_64-linux-gnu.2.28 --sysroot=\"%s\" \"%s\" -o \"%s\"",
                       cache_dir, ZEUS_BIN_PATH, sysroot_dir, ns_src, bin_x64);
        EXPECT(run_cmd_status(cmd) == 0, "C19 M1: x86_64-linux-gnu.2.28 auto-links stat/atexit/pthread_atfork");

        (void)remove(ns_src);
        (void)remove(bin_28);
        (void)remove(bin_36);
        (void)remove(bin_x64);
    }

    /* M2 (BUG-04): target-aware wchar_t / __WCHAR_TYPE__ / __SIZEOF_WCHAR_T__ + musl headers */
    {
        char wsrc[512], wobj[512], cmd[4096];
        (void)snprintf(wsrc, sizeof(wsrc), "%s/c19_wchar_abi.c", tmp_dir);
        (void)snprintf(wobj, sizeof(wobj), "%s/c19_wchar_abi.o", tmp_dir);

        const char *musl_order1 =
            "#include <stddef.h>\n"
            "#include <stdlib.h>\n"
            "#include <stdatomic.h>\n"
            "_Static_assert(sizeof(wchar_t) == 4 && __SIZEOF_WCHAR_T__ == 4, \"4B\");\n"
            "_Static_assert(_Generic((wchar_t)0, unsigned int: 1, default: 0), \"uint\");\n"
            "_Static_assert(_Generic((__WCHAR_TYPE__)0, unsigned int: 1, default: 0), \"macro uint\");\n"
            "_Static_assert(_Generic(L'A', unsigned int: 1, default: 0), \"L uint\");\n"
            "_Static_assert(sizeof(atomic_wchar_t) == 4, \"atomic_wchar_t\");\n"
            "#if !(L'\\0' - 1 > 0)\n"
            "#error arm64-linux wchar_t must be unsigned\n"
            "#endif\n"
            "int main(void) { const wchar_t *s = L\"ok\"; return (int)s[0] - 'o'; }\n";
        EXPECT(write_text_file(wsrc, musl_order1), "C19 M2: write musl stddef+stdlib+stdatomic repro");
        (void)snprintf(cmd, sizeof(cmd),
                       "\"%s\" --target=arm64-linux-musl --sysroot=\"%s\" -std=c11 -Wall -Wextra -Werror -c \"%s\" -o \"%s\"",
                       ZEUS_BIN_PATH, sysroot_dir, wsrc, wobj);
        EXPECT(run_cmd_status(cmd) == 0, "C19 M2: arm64-linux-musl #include <stddef.h> + <stdlib.h> + <stdatomic.h>");

        const char *musl_order2 =
            "#include <stdlib.h>\n"
            "#include <stddef.h>\n"
            "_Static_assert(_Generic((wchar_t)0, unsigned int: 1, default: 0), \"uint\");\n"
            "int main(void) { return 0; }\n";
        EXPECT(write_text_file(wsrc, musl_order2), "C19 M2: write musl stdlib+stddef repro");
        EXPECT(run_cmd_status(cmd) == 0, "C19 M2: arm64-linux-musl #include <stdlib.h> + <stddef.h>");

        const char *multi_abi =
            "#include <stddef.h>\n"
            "#include <stdatomic.h>\n"
            "#if defined(EXP_UINT)\n"
            "_Static_assert(sizeof(wchar_t) == 4 && __SIZEOF_WCHAR_T__ == 4, \"4\");\n"
            "_Static_assert(_Generic((wchar_t)0, unsigned int: 1, default: 0), \"uint\");\n"
            "#elif defined(EXP_USHORT)\n"
            "_Static_assert(sizeof(wchar_t) == 2 && __SIZEOF_WCHAR_T__ == 2, \"2\");\n"
            "_Static_assert(_Generic((wchar_t)0, unsigned short: 1, default: 0), \"ushort\");\n"
            "#elif defined(EXP_INT)\n"
            "_Static_assert(sizeof(wchar_t) == 4 && __SIZEOF_WCHAR_T__ == 4, \"4\");\n"
            "_Static_assert(_Generic((wchar_t)0, int: 1, default: 0), \"int\");\n"
            "#endif\n"
            "int main(void) { return (int)sizeof(wchar_t); }\n";
        EXPECT(write_text_file(wsrc, multi_abi), "C19 M2: write multi-target wchar_t ABI test");
        struct {
            const char *triple;
            const char *expect_def;
        } wchar_cases[7] = {
            { "arm64-linux-gnu.2.28",  "EXP_UINT"   },
            { "arm64-windows",         "EXP_USHORT" },
            { "x86_64-windows",        "EXP_USHORT" },
            { "arm64-darwin",          "EXP_INT"    },
            { "x86_64-darwin",         "EXP_INT"    },
            { "x86_64-linux-musl",     "EXP_INT"    },
            { "riscv64-linux-musl",    "EXP_INT"    }
        };
        for (size_t wi = 0u; wi < 7u; wi++) {
            (void)snprintf(cmd, sizeof(cmd),
                           "\"%s\" --target=%s --sysroot=\"%s\" -D%s -std=c11 -Wall -Wextra -Werror -c \"%s\" -o \"%s\"",
                           ZEUS_BIN_PATH, wchar_cases[wi].triple, sysroot_dir,
                           wchar_cases[wi].expect_def, wsrc, wobj);
            EXPECT(run_cmd_status(cmd) == 0, wchar_cases[wi].triple);
        }
        (void)remove(wsrc);
        (void)remove(wobj);
    }

    /* M2 (mingw/def/common/ lookup): verify arch-specific + common fallback + precedence */
    {
        char imp_x64_d3d[1024], imp_a64_d3d[1024], imp_x64_k32[1024], imp_x64_lib[1024];
        EXPECT(zeus_sysroot_ensure_win_implib(sysroot_dir, ZEUS_TARGET_X86_64_WINDOWS,
                                              "d3d11", false,
                                              imp_x64_d3d, sizeof(imp_x64_d3d), &diags) &&
               diags.error_count == 0u,
               "C19 M2: x86_64-windows resolves d3d11 from mingw/def/common/");
        EXPECT(zeus_sysroot_ensure_win_implib(sysroot_dir, ZEUS_TARGET_ARM64_WINDOWS,
                                              "d3d11.dll", false,
                                              imp_a64_d3d, sizeof(imp_a64_d3d), &diags) &&
               diags.error_count == 0u,
               "C19 M2: arm64-windows resolves d3d11.dll from mingw/def/common/");
        EXPECT(zeus_sysroot_ensure_win_implib(sysroot_dir, ZEUS_TARGET_X86_64_WINDOWS,
                                              "kernel32", false,
                                              imp_x64_k32, sizeof(imp_x64_k32), &diags) &&
               diags.error_count == 0u,
               "C19 M2: x86_64-windows resolves kernel32 from mingw/def/x86_64/");
        EXPECT(zeus_sysroot_ensure_win_implib(sysroot_dir, ZEUS_TARGET_X86_64_WINDOWS,
                                              "libd3d11", false,
                                              imp_x64_lib, sizeof(imp_x64_lib), &diags) &&
               diags.error_count == 0u,
               "C19 M2: x86_64-windows resolves libd3d11 fallback from mingw/def/common/");

        /* Arch-specific .def takes precedence over common/ .def when both exist */
        char fsr[320], d_mingw[384], d_def[416], d_x64[448], d_com[448];
        char p_x64[512], p_com[512], out_lib[1024];
        (void)snprintf(fsr, sizeof(fsr), "%s/fake_mingw_sr", tmp_dir);
        (void)snprintf(d_mingw, sizeof(d_mingw), "%s/mingw", fsr);
        (void)snprintf(d_def, sizeof(d_def), "%s/def", d_mingw);
        (void)snprintf(d_x64, sizeof(d_x64), "%s/x86_64", d_def);
        (void)snprintf(d_com, sizeof(d_com), "%s/common", d_def);
        (void)TEST_MKDIR(fsr); (void)TEST_MKDIR(d_mingw);
        (void)TEST_MKDIR(d_def); (void)TEST_MKDIR(d_x64); (void)TEST_MKDIR(d_com);
        (void)snprintf(p_x64, sizeof(p_x64), "%s/mytest.def", d_x64);
        (void)snprintf(p_com, sizeof(p_com), "%s/mytest.def", d_com);
        EXPECT(write_text_file(p_x64, "LIBRARY \"mytest.dll\"\nEXPORTS\nArchOnlySym\n"),
               "C19 M2: write arch-specific mytest.def");
        EXPECT(write_text_file(p_com, "LIBRARY \"mytest.dll\"\nEXPORTS\nCommonOnlySym\n"),
               "C19 M2: write common mytest.def");
        EXPECT(zeus_sysroot_ensure_win_implib(fsr, ZEUS_TARGET_X86_64_WINDOWS,
                                              "mytest", false,
                                              out_lib, sizeof(out_lib), &diags),
               "C19 M2: resolve mytest on x86_64 (arch wins)");
        size_t llen = 0u;
        uint8_t *lb = read_all_bytes(out_lib, &llen);
        EXPECT(lb != NULL && buf_contains_str(lb, llen, "ArchOnlySym") &&
               !buf_contains_str(lb, llen, "CommonOnlySym"),
               "C19 M2: mingw/def/<arch>/ takes precedence over mingw/def/common/");
        free(lb);
        EXPECT(zeus_sysroot_ensure_win_implib(fsr, ZEUS_TARGET_ARM64_WINDOWS,
                                              "mytest", false,
                                              out_lib, sizeof(out_lib), &diags),
               "C19 M2: resolve mytest on arm64 (falls back to common/)");
        lb = read_all_bytes(out_lib, &llen);
        EXPECT(lb != NULL && buf_contains_str(lb, llen, "CommonOnlySym"),
               "C19 M2: arm64 falls back cleanly to mingw/def/common/");
        free(lb);
    }

    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    if (saved_cache[0] != '\0') { (void)setenv("ZEUS_CACHE_DIR", saved_cache, 1); }
    else { (void)unsetenv("ZEUS_CACHE_DIR"); }
#endif
}

/* 11. Campaign 21 regression test: modular musl/src units + musl_internal.h + helper
 *     header cache invalidation in zeus_sysroot_ensure_musl & glibc_nonshared */
static void test_c21_musl_cache_invalidation(const char *tmp_dir) {
#if !defined(_WIN32)
    char sr[320], d_rt[384], d_musl[384], d_src[416], d_arch[416], d_a64[448], d_inc[416];
    char d_glibc[384], d_gcrt[416], d_ginc[416], d_gsys[448], cache_dir[384];
    (void)snprintf(sr, sizeof(sr), "%s/c21_sr", tmp_dir);
    (void)snprintf(d_rt, sizeof(d_rt), "%s/rt", sr);
    (void)snprintf(d_musl, sizeof(d_musl), "%s/musl", sr);
    (void)snprintf(d_src, sizeof(d_src), "%s/src", d_musl);
    (void)snprintf(d_arch, sizeof(d_arch), "%s/arch", d_musl);
    (void)snprintf(d_a64, sizeof(d_a64), "%s/aarch64", d_arch);
    (void)snprintf(d_inc, sizeof(d_inc), "%s/include", d_musl);
    (void)snprintf(d_glibc, sizeof(d_glibc), "%s/glibc", sr);
    (void)snprintf(d_gcrt, sizeof(d_gcrt), "%s/crt", d_glibc);
    (void)snprintf(d_ginc, sizeof(d_ginc), "%s/include", d_glibc);
    (void)snprintf(d_gsys, sizeof(d_gsys), "%s/sys", d_ginc);
    (void)snprintf(cache_dir, sizeof(cache_dir), "%s/c21_cache", tmp_dir);

    (void)TEST_MKDIR(sr); (void)TEST_MKDIR(d_rt); (void)TEST_MKDIR(d_musl);
    (void)TEST_MKDIR(d_src); (void)TEST_MKDIR(d_arch); (void)TEST_MKDIR(d_a64);
    (void)TEST_MKDIR(d_inc); (void)TEST_MKDIR(d_glibc); (void)TEST_MKDIR(d_gcrt);
    (void)TEST_MKDIR(d_ginc); (void)TEST_MKDIR(d_gsys); (void)TEST_MKDIR(cache_dir);

    char p_rt[640], p_crt1[640], p_libc[640], p_int_h[640], p_errno[640], p_pth[640];
    char p_sc_h[640], p_pth_h[640], p_stdio_h[640];
    char p_gns[640], p_gstat_h[640], p_gtypes_h[640];
    (void)snprintf(p_rt, sizeof(p_rt), "%s/zeus_rt.c", d_rt);
    (void)snprintf(p_crt1, sizeof(p_crt1), "%s/zeus_crt1.c", d_musl);
    (void)snprintf(p_libc, sizeof(p_libc), "%s/zeus_musl_libc.c", d_musl);
    (void)snprintf(p_int_h, sizeof(p_int_h), "%s/musl_internal.h", d_src);
    (void)snprintf(p_errno, sizeof(p_errno), "%s/errno.c", d_src);
    (void)snprintf(p_pth, sizeof(p_pth), "%s/pthread.c", d_src);
    (void)snprintf(p_sc_h, sizeof(p_sc_h), "%s/syscall_arch.h", d_a64);
    (void)snprintf(p_pth_h, sizeof(p_pth_h), "%s/pthread.h", d_inc);
    (void)snprintf(p_stdio_h, sizeof(p_stdio_h), "%s/stdio.h", d_inc);
    (void)snprintf(p_gns, sizeof(p_gns), "%s/libc_nonshared.c", d_gcrt);
    (void)snprintf(p_gstat_h, sizeof(p_gstat_h), "%s/stat.h", d_gsys);
    (void)snprintf(p_gtypes_h, sizeof(p_gtypes_h), "%s/types.h", d_gsys);

    EXPECT(write_text_file(p_rt, "int __zeus_c21_rt(void) { return 0; }\n"), "C21: write rt");
    EXPECT(write_text_file(p_sc_h, "#define C21_SC_VER 1\n"), "C21: write syscall_arch.h");
    EXPECT(write_text_file(p_stdio_h, "/* minimal stdio.h */\n"), "C21: write stdio.h");
    EXPECT(write_text_file(p_pth_h, "#define C21_PTH_HDR_SYM __zeus_c21_ph_v1\n"),
           "C21: write pthread.h v1");
    EXPECT(write_text_file(p_crt1, "void _start(void) {}\n"), "C21: write zeus_crt1.c");
    EXPECT(write_text_file(p_int_h,
                           "#ifndef C21_MUSL_INT_H\n"
                           "#define C21_MUSL_INT_H\n"
                           "#define C21_INT_SYM __zeus_c21_int_v1\n"
                           "#endif\n"),
           "C21: write musl_internal.h v1");
    EXPECT(write_text_file(p_errno,
                           "#include \"musl_internal.h\"\n"
                           "int __zeus_c21_errno_v1(void) { return 1; }\n"),
           "C21: write src/errno.c v1");
    EXPECT(write_text_file(p_pth,
                           "#include \"musl_internal.h\"\n"
                           "#include <pthread.h>\n"
                           "int C21_INT_SYM(void) { return 11; }\n"
                           "int C21_PTH_HDR_SYM(void) { return 12; }\n"
                           "int __zeus_c21_pthread_v1(void) { return C21_INT_SYM() + C21_PTH_HDR_SYM(); }\n"),
           "C21: write src/pthread.c v1");
    EXPECT(write_text_file(p_libc,
                           "/*\n"
                           " * #include \"src/commented_out.c\"\n"
                           " */\n"
                           "// #include \"src/line_commented.c\"\n"
                           "#include \"src/errno.c\"\n"
                           "  #include \"src/pthread.c\"\n"),
           "C21: write zeus_musl_libc.c");

    const char *old_cache = getenv("ZEUS_CACHE_DIR");
    char saved_cache[1024];
    saved_cache[0] = '\0';
    if (old_cache != NULL) { (void)snprintf(saved_cache, sizeof(saved_cache), "%s", old_cache); }
    (void)setenv("ZEUS_CACHE_DIR", cache_dir, 1);

    ZeusArena arena;
    zeus_arena_init(&arena, 8192u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    ZeusSysrootMuslArtifacts a1, a2, a3, a4, a5, a6;
    EXPECT(zeus_sysroot_ensure_musl(sr, ZEUS_TARGET_ARM64_LINUX, &a1, &diags) &&
           diags.error_count == 0u,
           "C21 M1: initial modular musl build succeeds");
    EXPECT(strstr(a1.libc_path, "/o/") != NULL, "C21 M1: libc.a in o/<16-hex>/");

    size_t len = 0u;
    uint8_t *bytes = read_all_bytes(a1.libc_path, &len);
    EXPECT(bytes != NULL &&
           buf_contains_str(bytes, len, "__zeus_c21_errno_v1") &&
           buf_contains_str(bytes, len, "__zeus_c21_pthread_v1") &&
           buf_contains_str(bytes, len, "__zeus_c21_int_v1"),
           "C21 M1: v1 libc.a contains initial modular symbols");
    free(bytes);

    /* Warm cache hit must return identical paths */
    EXPECT(zeus_sysroot_ensure_musl(sr, ZEUS_TARGET_ARM64_LINUX, &a2, &diags) &&
           strcmp(a1.libc_path, a2.libc_path) == 0 &&
           strcmp(a1.crt1_path, a2.crt1_path) == 0 &&
           strcmp(a1.rt_path, a2.rt_path) == 0,
           "C21 M1: unchanged modular musl hits warm cache");

    /* Mutate ONLY musl/src/pthread.c (same byte length, same second!) -> MUST invalidate libc.a */
    EXPECT(write_text_file(p_pth,
                           "#include \"musl_internal.h\"\n"
                           "#include <pthread.h>\n"
                           "int C21_INT_SYM(void) { return 11; }\n"
                           "int C21_PTH_HDR_SYM(void) { return 12; }\n"
                           "int __zeus_c21_pthread_v2(void) { return C21_INT_SYM() + C21_PTH_HDR_SYM(); }\n"),
           "C21: mutate src/pthread.c v1 -> v2");
    EXPECT(zeus_sysroot_ensure_musl(sr, ZEUS_TARGET_ARM64_LINUX, &a3, &diags) &&
           diags.error_count == 0u,
           "C21 M1: rebuild after src/pthread.c edit succeeds");
    EXPECT(strcmp(a1.libc_path, a3.libc_path) != 0,
           "C21 M1: editing #included musl/src/pthread.c changes libc.a cache key");
    EXPECT(strcmp(a1.crt1_path, a3.crt1_path) == 0 && strcmp(a1.rt_path, a3.rt_path) == 0,
           "C21 M1: crt1.o and libzeus_rt.a stay warm when only musl/src/pthread.c changes");
    bytes = read_all_bytes(a3.libc_path, &len);
    EXPECT(bytes != NULL &&
           buf_contains_str(bytes, len, "__zeus_c21_pthread_v2") &&
           !buf_contains_str(bytes, len, "__zeus_c21_pthread_v1"),
           "C21 M1: rebuilt libc.a reflects updated musl/src/pthread.c symbol");
    free(bytes);

    /* Mutate ONLY musl/src/musl_internal.h -> MUST invalidate libc.a */
    EXPECT(write_text_file(p_int_h,
                           "#ifndef C21_MUSL_INT_H\n"
                           "#define C21_MUSL_INT_H\n"
                           "#define C21_INT_SYM __zeus_c21_int_v2\n"
                           "#endif\n"),
           "C21: mutate musl_internal.h v1 -> v2");
    EXPECT(zeus_sysroot_ensure_musl(sr, ZEUS_TARGET_ARM64_LINUX, &a4, &diags) &&
           diags.error_count == 0u,
           "C21 M1: rebuild after musl_internal.h edit succeeds");
    EXPECT(strcmp(a3.libc_path, a4.libc_path) != 0,
           "C21 M1: editing musl/src/musl_internal.h changes libc.a cache key");
    bytes = read_all_bytes(a4.libc_path, &len);
    EXPECT(bytes != NULL &&
           buf_contains_str(bytes, len, "__zeus_c21_int_v2") &&
           !buf_contains_str(bytes, len, "__zeus_c21_int_v1"),
           "C21 M1: rebuilt libc.a reflects updated musl_internal.h macro");
    free(bytes);

    /* Mutate ONLY musl/src/errno.c -> MUST invalidate libc.a */
    EXPECT(write_text_file(p_errno,
                           "#include \"musl_internal.h\"\n"
                           "int __zeus_c21_errno_v2(void) { return 2; }\n"),
           "C21: mutate src/errno.c v1 -> v2");
    EXPECT(zeus_sysroot_ensure_musl(sr, ZEUS_TARGET_ARM64_LINUX, &a5, &diags) &&
           diags.error_count == 0u,
           "C21 M1: rebuild after src/errno.c edit succeeds");
    EXPECT(strcmp(a4.libc_path, a5.libc_path) != 0,
           "C21 M1: editing musl/src/errno.c changes libc.a cache key");
    bytes = read_all_bytes(a5.libc_path, &len);
    EXPECT(bytes != NULL &&
           buf_contains_str(bytes, len, "__zeus_c21_errno_v2") &&
           !buf_contains_str(bytes, len, "__zeus_c21_errno_v1"),
           "C21 M1: rebuilt libc.a reflects updated musl/src/errno.c symbol");
    free(bytes);

    /* Mutate ONLY musl/include/pthread.h -> MUST invalidate libc.a */
    EXPECT(write_text_file(p_pth_h, "#define C21_PTH_HDR_SYM __zeus_c21_ph_v2\n"),
           "C21: mutate musl/include/pthread.h v1 -> v2");
    EXPECT(zeus_sysroot_ensure_musl(sr, ZEUS_TARGET_ARM64_LINUX, &a6, &diags) &&
           diags.error_count == 0u,
           "C21 M1: rebuild after musl/include/pthread.h edit succeeds");
    EXPECT(strcmp(a5.libc_path, a6.libc_path) != 0,
           "C21 M1: editing musl/include/pthread.h changes libc.a cache key");
    bytes = read_all_bytes(a6.libc_path, &len);
    EXPECT(bytes != NULL &&
           buf_contains_str(bytes, len, "__zeus_c21_ph_v2") &&
           !buf_contains_str(bytes, len, "__zeus_c21_ph_v1"),
           "C21 M1: rebuilt libc.a reflects updated musl/include/pthread.h macro");
    free(bytes);

    /* Verify glibc libc_nonshared.c invalidates when helper header sys/types.h changes */
    {
        char p_gstdio_h[640];
        (void)snprintf(p_gstdio_h, sizeof(p_gstdio_h), "%s/stdio.h", d_ginc);
        EXPECT(write_text_file(p_gstdio_h, "/* minimal glibc stdio.h */\n"),
               "C21: write glibc stdio.h");
    }
    EXPECT(write_text_file(p_gtypes_h, "#define C21_GTYPE_SYM __zeus_c21_gt_v1\n"),
           "C21: write glibc sys/types.h v1");
    EXPECT(write_text_file(p_gstat_h, "#include <sys/types.h>\n"),
           "C21: write glibc sys/stat.h");
    EXPECT(write_text_file(p_gns,
                           "#include <sys/stat.h>\n"
                           "int C21_GTYPE_SYM(void) { return 7; }\n"),
           "C21: write glibc libc_nonshared.c");
    char ns1[1024], ns2[1024];
    EXPECT(zeus_sysroot_ensure_glibc_nonshared(sr, ZEUS_TARGET_ARM64_LINUX, 2u, 28u, false,
                                               ns1, sizeof(ns1), &diags) &&
           diags.error_count == 0u,
           "C21 M1: build synthetic glibc libc_nonshared.o v1");
    EXPECT(write_text_file(p_gtypes_h, "#define C21_GTYPE_SYM __zeus_c21_gt_v2\n"),
           "C21: mutate glibc sys/types.h v1 -> v2");
    EXPECT(zeus_sysroot_ensure_glibc_nonshared(sr, ZEUS_TARGET_ARM64_LINUX, 2u, 28u, false,
                                               ns2, sizeof(ns2), &diags) &&
           diags.error_count == 0u,
           "C21 M1: rebuild synthetic glibc libc_nonshared.o v2");
    EXPECT(strcmp(ns1, ns2) != 0,
           "C21 M1: editing glibc/include/sys/types.h invalidates libc_nonshared.o cache");

    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    if (saved_cache[0] != '\0') { (void)setenv("ZEUS_CACHE_DIR", saved_cache, 1); }
    else { (void)unsetenv("ZEUS_CACHE_DIR"); }
#else
    (void)tmp_dir;
#endif
}

static void test_symlink_self_exe_discovery(const char *tmp_dir, const char *sysroot_dir) {
    char self_exe[1024];
    EXPECT(zeus_os_self_exe_path(self_exe, sizeof(self_exe)),
           "zeus_os_self_exe_path resolves canonical executable path");
    EXPECT(self_exe[0] != '\0', "zeus_os_self_exe_path returns non-empty path");

    if (sysroot_dir == NULL) {
        return;
    }

#if !defined(_WIN32)
    /* Bare argv0 ("zeus", no '/') from /tmp with ZEUS_SYSROOT unset must still
     * discover zeus-sysroot via canonical self-exe upward walk. */
    char saved_cwd[1024];
    bool have_cwd = (getcwd(saved_cwd, sizeof(saved_cwd)) != NULL);
    const char *prev_env = getenv("ZEUS_SYSROOT");
    char saved_env[1024];
    saved_env[0] = '\0';
    if (prev_env != NULL && strlen(prev_env) < sizeof(saved_env)) {
        memcpy(saved_env, prev_env, strlen(prev_env) + 1u);
    }
    (void)unsetenv("ZEUS_SYSROOT");
    if (have_cwd && chdir("/tmp") == 0) {
        char discovered[1024];
        bool ok = zeus_sysroot_discover("auto", "zeus", discovered, sizeof(discovered));
        EXPECT(ok, "zeus_sysroot_discover finds sysroot from /tmp with bare argv0='zeus'");
        EXPECT(discovered[0] == '/', "discovered sysroot path is canonical absolute path");
        if (chdir(saved_cwd) != 0) {}
    }
    if (saved_env[0] != '\0') { (void)setenv("ZEUS_SYSROOT", saved_env, 1); }

    /* Real symlink CLI driver test: symlink ZEUS_BIN_PATH into <tmp_dir>/symbin/zeus,
     * chdir to /tmp, unset ZEUS_SYSROOT, and cross-compile for x86_64-linux-musl
     * both via direct symlink invocation and via PATH lookup (bare argv[0]="zeus"). */
    char sym_dir[512];
    char sym_bin[600];
    char src_path[512];
    char out1[512];
    char out2[512];
    (void)snprintf(sym_dir, sizeof(sym_dir), "%s/symbin", tmp_dir);
    (void)snprintf(sym_bin, sizeof(sym_bin), "%s/zeus", sym_dir);
    (void)snprintf(src_path, sizeof(src_path), "%s/sym_musl.c", tmp_dir);
    (void)snprintf(out1, sizeof(out1), "%s/sym_out_direct", tmp_dir);
    (void)snprintf(out2, sizeof(out2), "%s/sym_out_path", tmp_dir);

    EXPECT(TEST_MKDIR(sym_dir) == 0, "create symlink test bin dir");
    EXPECT(symlink(ZEUS_BIN_PATH, sym_bin) == 0, "symlink ZEUS_BIN_PATH into temp dir");
    EXPECT(write_text_file(src_path,
                           "#include <stdio.h>\n"
                           "int main(void) { puts(\"sym-ok\"); return 0; }\n"),
           "write symlink musl test C source");

    char cmd[4096];
    (void)snprintf(cmd, sizeof(cmd),
                   "cd /tmp && env -u ZEUS_SYSROOT \"%s\" --target=x86_64-linux-musl \"%s\" -o \"%s\"",
                   sym_bin, src_path, out1);
    EXPECT(run_cmd_status(cmd) == 0,
           "direct symlink invocation from /tmp cross-compiles x86_64-linux-musl");

    size_t sz1 = 0u;
    uint8_t *elf1 = read_all_bytes(out1, &sz1);
    EXPECT(elf1 != NULL && sz1 > 64u &&
           elf1[0] == 0x7fu && elf1[1] == 'E' && elf1[2] == 'L' && elf1[3] == 'F' &&
           rd_le16(elf1 + 18) == 62u,
           "direct symlink invocation produced valid x86_64 ELF64 binary");
    free(elf1);

    (void)snprintf(cmd, sizeof(cmd),
                   "cd /tmp && env -u ZEUS_SYSROOT PATH=\"%s:$PATH\" zeus --target=x86_64-linux-musl \"%s\" -o \"%s\"",
                   sym_dir, src_path, out2);
    EXPECT(run_cmd_status(cmd) == 0,
           "PATH symlink invocation (bare argv[0]='zeus') from /tmp cross-compiles x86_64-linux-musl");

    size_t sz2 = 0u;
    uint8_t *elf2 = read_all_bytes(out2, &sz2);
    EXPECT(elf2 != NULL && sz2 > 64u &&
           elf2[0] == 0x7fu && elf2[1] == 'E' && elf2[2] == 'L' && elf2[3] == 'F' &&
           rd_le16(elf2 + 18) == 62u,
           "PATH symlink invocation produced valid x86_64 ELF64 binary");
    free(elf2);
#else
    (void)tmp_dir;
#endif
}

int main(void) {
    char tmp_dir[256];
    (void)snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/zeus_test_sysroot_%d", TEST_GETPID());
    (void)TEST_MKDIR(tmp_dir);

    /* Auto-discover zeus-sysroot via ZEUS_BIN_PATH */
    char sysroot_dir[1024];
    bool found = zeus_sysroot_discover("auto", ZEUS_BIN_PATH, sysroot_dir, sizeof(sysroot_dir));
    EXPECT(found, "zeus_sysroot_discover(\"auto\", ZEUS_BIN_PATH) finds zeus-sysroot");

    /* Invalid explicit path must fail cleanly */
    char bad_dir[1024];
    EXPECT(!zeus_sysroot_discover("/nonexistent/zeus_sysroot_xyz", ZEUS_BIN_PATH,
                                  bad_dir, sizeof(bad_dir)),
           "invalid explicit --sysroot path rejected");

    if (found) {
        char incs[2][1024];
        size_t n_musl = zeus_sysroot_include_dirs(sysroot_dir, ZEUS_TARGET_ARM64_LINUX, true, incs, 2u);
        EXPECT(n_musl == 2u, "musl target yields 2 include dirs (arch + include)");
        size_t n_win = zeus_sysroot_include_dirs(sysroot_dir, ZEUS_TARGET_ARM64_WINDOWS, false, incs, 2u);
        EXPECT(n_win == 1u, "mingw target yields 1 include dir");
        size_t n_glibc = zeus_sysroot_include_dirs(sysroot_dir, ZEUS_TARGET_ARM64_LINUX, false, incs, 2u);
        EXPECT(n_glibc == 1u, "glibc target yields 1 include dir");
        size_t n_darwin = zeus_sysroot_include_dirs(sysroot_dir, ZEUS_TARGET_ARM64_DARWIN, false, incs, 2u);
        EXPECT(n_darwin == 1u, "darwin target yields 1 include dir");
    }

    test_def_import_synthesizer(tmp_dir, found ? sysroot_dir : NULL);
    test_pure_c11_rt_via_jit(found ? sysroot_dir : NULL);
    test_sysroot_cli_e2e(tmp_dir, found ? sysroot_dir : NULL);
    test_glibc_stub_synthesizer(tmp_dir, found ? sysroot_dir : NULL);
    test_tier3_cli_e2e(tmp_dir, found ? sysroot_dir : NULL);
    test_c19_regressions(tmp_dir, found ? sysroot_dir : NULL);
    test_c21_musl_cache_invalidation(tmp_dir);
    test_symlink_self_exe_discovery(tmp_dir, found ? sysroot_dir : NULL);

    /* Clean up temp dir */
    char rm_cmd[512];
    (void)snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf \"%s\"", tmp_dir);
    if (system(rm_cmd) != 0) {}

    if (g_failures > 0) {
        fprintf(stderr, "test_sysroot: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_sysroot: ALL PASSED\n");
    return 0;
}
