#include "core/arena.h"
#include "core/diag.h"
#include "core/zeus_core.h"
#include "link/ar.h"
#include "link/elf_link.h"
#include "link/macho_link.h"
#include "link/pe_link.h"
#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#define MKDIR_ONE(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR_ONE(p) mkdir((p), 0755)
#endif

#ifndef ZEUS_BIN_PATH
#define ZEUS_BIN_PATH "build/debug/zeus"
#endif

static int g_fails = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            g_fails++;                                                        \
        }                                                                     \
    } while (0)

static bool write_text(const char *path, const char *txt) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) { return false; }
    size_t n = strlen(txt);
    bool ok = (n == 0u || fwrite(txt, 1u, n, fp) == n);
    if (fclose(fp) != 0) { ok = false; }
    return ok;
}

static char *read_text(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    size_t len = (size_t)sz;
    char *buf = (char *)malloc(len + 1u);
    if (buf == NULL) { fclose(fp); return NULL; }
    if (len > 0u && fread(buf, 1u, len, fp) != len) {
        free(buf); fclose(fp); return NULL;
    }
    buf[len] = '\0';
    fclose(fp);
    if (out_len != NULL) { *out_len = len; }
    return buf;
}

static bool buf_contains_bytes(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0u || nlen > len) { return false; }
    for (size_t i = 0u; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) { return true; }
    }
    return false;
}

static int run_cmd(const char *cmd) {
    return system(cmd);
}

static const char *get_zeus_bin(void) {
    const char *env = getenv("ZEUS_TEST_BIN");
    if (env != NULL && env[0] != '\0') { return env; }
    return ZEUS_BIN_PATH;
}

/* Check Mach-O 64 symbol n_type for a given symbol name */
static bool macho_find_sym_ntype(const uint8_t *buf, size_t len, const char *sym_name,
                                 uint8_t *out_ntype) {
    if (len < 32u || zeus_read_le32(buf) != 0xfeedfacfu) { return false; }
    uint32_t ncmds = zeus_read_le32(buf + 16u);
    uint32_t sizeofcmds = zeus_read_le32(buf + 20u);
    if (32u + (size_t)sizeofcmds > len) { return false; }
    size_t pos = 32u;
    for (uint32_t c = 0u; c < ncmds && pos + 8u <= 32u + (size_t)sizeofcmds; c++) {
        uint32_t cmd = zeus_read_le32(buf + pos);
        uint32_t cmdsz = zeus_read_le32(buf + pos + 4u);
        if (cmdsz < 8u || pos + cmdsz > 32u + (size_t)sizeofcmds) { break; }
        if (cmd == 0x2u && cmdsz >= 24u) {
            uint32_t symoff = zeus_read_le32(buf + pos + 8u);
            uint32_t nsyms = zeus_read_le32(buf + pos + 12u);
            uint32_t stroff = zeus_read_le32(buf + pos + 16u);
            uint32_t strsz = zeus_read_le32(buf + pos + 20u);
            if ((uint64_t)symoff + (uint64_t)nsyms * 16u > (uint64_t)len ||
                (uint64_t)stroff + (uint64_t)strsz > (uint64_t)len) {
                return false;
            }
            for (uint32_t i = 0u; i < nsyms; i++) {
                const uint8_t *ne = buf + symoff + (size_t)i * 16u;
                uint32_t strx = zeus_read_le32(ne);
                if (strx < strsz &&
                    strcmp((const char *)(buf + stroff + strx), sym_name) == 0) {
                    *out_ntype = ne[4];
                    return true;
                }
            }
        }
        pos += cmdsz;
    }
    return false;
}

/* Check ELF64 symbol st_other for a given symbol name */
static bool elf64_find_sym_other(const uint8_t *buf, size_t len, uint32_t target_sh_type,
                                 const char *sym_name, uint8_t *out_other) {
    if (len < 64u || memcmp(buf, "\x7f" "ELF", 4u) != 0 || buf[4] != 2u) { return false; }
    uint64_t shoff = zeus_read_le64(buf + 40u);
    uint16_t shentsize = zeus_read_le16(buf + 58u);
    uint16_t shnum = zeus_read_le16(buf + 60u);
    if (shentsize < 64u || shoff + (uint64_t)shnum * shentsize > (uint64_t)len) { return false; }
    for (uint16_t s = 0u; s < shnum; s++) {
        const uint8_t *sh = buf + shoff + (size_t)s * shentsize;
        if (zeus_read_le32(sh + 4u) != target_sh_type) { continue; }
        uint64_t off = zeus_read_le64(sh + 24u);
        uint64_t sz = zeus_read_le64(sh + 32u);
        uint32_t link = zeus_read_le32(sh + 40u);
        uint64_t entsz = zeus_read_le64(sh + 56u);
        if (entsz < 24u || link >= shnum || off + sz > (uint64_t)len) { continue; }
        const uint8_t *strsh = buf + shoff + (size_t)link * shentsize;
        uint64_t stroff = zeus_read_le64(strsh + 24u);
        uint64_t strsz = zeus_read_le64(strsh + 32u);
        if (stroff + strsz > (uint64_t)len) { continue; }
        uint64_t nsyms = sz / entsz;
        for (uint64_t i = 1u; i < nsyms; i++) {
            const uint8_t *se = buf + off + i * entsz;
            uint32_t st_name = zeus_read_le32(se);
            if (st_name < strsz &&
                strcmp((const char *)(buf + stroff + st_name), sym_name) == 0) {
                *out_other = se[5];
                return true;
            }
        }
    }
    return false;
}

static void test_depfiles_and_includes(const char *dir) {
    const char *zeus = get_zeus_bin();
    char inc_q[256], inc_sys[256], f_qh[512], f_sysh[512], f_force[256], f_src[256];
    char f_o[256], f_d1[256], f_d2[256], f_d3[256], cmd[4096];
    (void)snprintf(inc_q, sizeof(inc_q), "%s/inc_q", dir);
    (void)snprintf(inc_sys, sizeof(inc_sys), "%s/inc_sys", dir);
    (void)MKDIR_ONE(inc_q);
    (void)MKDIR_ONE(inc_sys);
    (void)snprintf(f_qh, sizeof(f_qh), "%s/user_q.h", inc_q);
    (void)snprintf(f_sysh, sizeof(f_sysh), "%s/sys_hdr.h", inc_sys);
    (void)snprintf(f_force, sizeof(f_force), "%s/force_inc.h", dir);
    (void)snprintf(f_src, sizeof(f_src), "%s/dep_main.c", dir);
    (void)snprintf(f_o, sizeof(f_o), "%s/dep_main.o", dir);
    (void)snprintf(f_d1, sizeof(f_d1), "%s/dep_mmd.d", dir);
    (void)snprintf(f_d2, sizeof(f_d2), "%s/dep_md.d", dir);
    (void)snprintf(f_d3, sizeof(f_d3), "%s/dep_mm.d", dir);

    CHECK(write_text(f_qh, "#define Q_VAL 10\n"), "write user_q.h");
    CHECK(write_text(f_sysh, "#define SYS_VAL 20\n"), "write sys_hdr.h");
    CHECK(write_text(f_force, "#define FORCE_VAL 12\n"), "write force_inc.h");
    CHECK(write_text(f_src,
                     "#include \"user_q.h\"\n"
                     "#include <sys_hdr.h>\n"
                     "int dep_sum(void) { return Q_VAL + SYS_VAL + FORCE_VAL; }\n"),
          "write dep_main.c");

    /* -MMD -MF -MQ '$obj/foo.o' -MP with -iquote, -isystem, -include, -pipe, -ffunction-sections, -fdata-sections */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O1 -pipe -ffunction-sections -fdata-sections -pthread "
                   "-iquote%s -isystem%s -include %s "
                   "-MMD -MP -MF %s -MQ '$obj/foo.o' -MT extra.o -c %s -o %s",
                   zeus, inc_q, inc_sys, f_force, f_d1, f_src, f_o);
    CHECK(run_cmd(cmd) == 0, "-MMD -MP -MF -MQ -MT compile succeeds");

    char *d1 = read_text(f_d1, NULL);
    CHECK(d1 != NULL, "read dep_mmd.d");
    if (d1 != NULL) {
        CHECK(strstr(d1, "$$obj/foo.o extra.o:") != NULL, "-MQ escapes $ -> $$ and supports multiple targets");
        CHECK(strstr(d1, "user_q.h") != NULL, "-MMD includes user header");
        CHECK(strstr(d1, "sys_hdr.h") == NULL, "-MMD excludes -isystem header");
        CHECK(strstr(d1, "user_q.h:\n") != NULL, "-MP emits phony target for user header");
        free(d1);
    }

    /* -MD includes -isystem headers */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O0 -iquote %s -isystem %s -include%s -MD -MF %s -c %s -o %s",
                   zeus, inc_q, inc_sys, f_force, f_d2, f_src, f_o);
    CHECK(run_cmd(cmd) == 0, "-MD compile succeeds");
    char *d2 = read_text(f_d2, NULL);
    CHECK(d2 != NULL, "read dep_md.d");
    if (d2 != NULL) {
        CHECK(strstr(d2, "user_q.h") != NULL && strstr(d2, "sys_hdr.h") != NULL,
              "-MD includes both user and system headers");
        free(d2);
    }

    /* -MM -MF dep-only mode */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -iquote %s -isystem %s -include %s -MM -MF %s %s",
                   zeus, inc_q, inc_sys, f_force, f_d3, f_src);
    CHECK(run_cmd(cmd) == 0, "-MM -MF succeeds");
    char *d3 = read_text(f_d3, NULL);
    CHECK(d3 != NULL, "read dep_mm.d");
    if (d3 != NULL) {
        CHECK(strstr(d3, "dep_main.o:") != NULL && strstr(d3, "user_q.h") != NULL &&
              strstr(d3, "sys_hdr.h") == NULL,
              "-MM emits default .o target and skips system headers");
        free(d3);
    }
}

static void test_response_files(const char *dir) {
    const char *zeus = get_zeus_bin();
    char f_src[256], f_rsp1[256], f_rsp2[256], f_cyc1[256], f_cyc2[256], f_exe[256], cmd[2048];
    (void)snprintf(f_src, sizeof(f_src), "%s/rsp_main.c", dir);
    (void)snprintf(f_rsp1, sizeof(f_rsp1), "%s/a.rsp", dir);
    (void)snprintf(f_rsp2, sizeof(f_rsp2), "%s/b.rsp", dir);
    (void)snprintf(f_cyc1, sizeof(f_cyc1), "%s/cyc1.rsp", dir);
    (void)snprintf(f_cyc2, sizeof(f_cyc2), "%s/cyc2.rsp", dir);
    (void)snprintf(f_exe, sizeof(f_exe), "%s/rsp_exe", dir);

    CHECK(write_text(f_src,
                     "int main(void) { return (RSP_A + RSP_B == 42) ? 0 : 1; }\n"),
          "write rsp_main.c");
    char buf1[1024], buf2[1024];
    (void)snprintf(buf1, sizeof(buf1), "-DRSP_A=19 @%s\n", f_rsp2);
    (void)snprintf(buf2, sizeof(buf2), "\"-DRSP_B=23\" -O2 %s -o %s\n", f_src, f_exe);
    CHECK(write_text(f_rsp1, buf1), "write a.rsp");
    CHECK(write_text(f_rsp2, buf2), "write b.rsp");

    (void)snprintf(cmd, sizeof(cmd), "%s @%s", zeus, f_rsp1);
    CHECK(run_cmd(cmd) == 0, "recursive @response file compile+link succeeds");
#if defined(__APPLE__) && defined(__aarch64__)
    CHECK(run_cmd(f_exe) == 0, "executable compiled via @response files exits 0");
#endif

    /* Cycle detection: cyc1 -> cyc2 -> cyc1 MUST fail cleanly without hanging */
    (void)snprintf(buf1, sizeof(buf1), "@%s\n", f_cyc2);
    (void)snprintf(buf2, sizeof(buf2), "@%s\n", f_cyc1);
    CHECK(write_text(f_cyc1, buf1), "write cyc1.rsp");
    CHECK(write_text(f_cyc2, buf2), "write cyc2.rsp");
    (void)snprintf(cmd, sizeof(cmd), "%s @%s 2>/dev/null", zeus, f_cyc1);
    CHECK(run_cmd(cmd) != 0, "cyclic @response file is rejected cleanly");
}

static void test_visibility_and_wl_flags(const char *dir) {
    const char *zeus = get_zeus_bin();
    char f_src[256], f_mo[256], f_mdylib[256], f_eo[256], f_eso[256], f_exe[256], cmd[2048];
    (void)snprintf(f_src, sizeof(f_src), "%s/vis.c", dir);
    (void)snprintf(f_mo, sizeof(f_mo), "%s/vis_macho.o", dir);
    (void)snprintf(f_mdylib, sizeof(f_mdylib), "%s/libvis.dylib", dir);
    (void)snprintf(f_eo, sizeof(f_eo), "%s/vis_elf.o", dir);
    (void)snprintf(f_eso, sizeof(f_eso), "%s/libvis.so", dir);
    (void)snprintf(f_exe, sizeof(f_exe), "%s/wl_exe", dir);

    CHECK(write_text(f_src,
                     "int hidden_by_flag(void) { return 11; }\n"
                     "__attribute__((visibility(\"default\"))) int visible_api(void) { return hidden_by_flag() + 31; }\n"
                     "__attribute__((visibility(\"hidden\"))) int explicit_hidden(void) { return 99; }\n"
                     "int hidden_var = 5;\n"
                     "__attribute__((visibility(\"default\"))) int visible_var = 7;\n"),
          "write vis.c");

    /* 1. Mach-O ARM64 object + dylib with -fvisibility=hidden and multi-token -Wl,... */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s --target=arm64-darwin -O2 -fvisibility=hidden -c %s -o %s",
                   zeus, f_src, f_mo);
    CHECK(run_cmd(cmd) == 0, "Mach-O -fvisibility=hidden -c succeeds");
    size_t mlen = 0u;
    uint8_t *mbuf = (uint8_t *)read_text(f_mo, &mlen);
    CHECK(mbuf != NULL, "read vis_macho.o");
    if (mbuf != NULL) {
        uint8_t nt = 0u;
        CHECK(macho_find_sym_ntype(mbuf, mlen, "_hidden_by_flag", &nt) && (nt & 0x10u) != 0u,
              "Mach-O _hidden_by_flag has N_PEXT");
        CHECK(macho_find_sym_ntype(mbuf, mlen, "_explicit_hidden", &nt) && (nt & 0x10u) != 0u,
              "Mach-O _explicit_hidden has N_PEXT");
        CHECK(macho_find_sym_ntype(mbuf, mlen, "_visible_api", &nt) && (nt & 0x10u) == 0u,
              "Mach-O _visible_api does NOT have N_PEXT");
        CHECK(macho_find_sym_ntype(mbuf, mlen, "_hidden_var", &nt) && (nt & 0x10u) != 0u,
              "Mach-O _hidden_var has N_PEXT");
        CHECK(macho_find_sym_ntype(mbuf, mlen, "_visible_var", &nt) && (nt & 0x10u) == 0u,
              "Mach-O _visible_var does NOT have N_PEXT");
        free(mbuf);
    }

    (void)snprintf(cmd, sizeof(cmd),
                   "%s --target=arm64-darwin -shared %s "
                   "-Wl,-install_name,@rpath/libvis.dylib,-rpath,/opt/zeus,--gc-sections,-exported_symbol,_visible_api "
                   "-o %s",
                   zeus, f_mo, f_mdylib);
    CHECK(run_cmd(cmd) == 0, "Mach-O dylib with multi-token -Wl,... succeeds");

    /* 2. ELF64 ARM64 object + .so with -fvisibility=hidden and multi-token -Wl,... */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s --target=arm64-linux -O2 -fPIC -fvisibility=hidden -c %s -o %s",
                   zeus, f_src, f_eo);
    CHECK(run_cmd(cmd) == 0, "ELF64 -fvisibility=hidden -c succeeds");
    size_t elen = 0u;
    uint8_t *ebuf = (uint8_t *)read_text(f_eo, &elen);
    CHECK(ebuf != NULL, "read vis_elf.o");
    if (ebuf != NULL) {
        uint8_t oth = 0u;
        CHECK(elf64_find_sym_other(ebuf, elen, 2u /* SHT_SYMTAB */, "hidden_by_flag", &oth) &&
              (oth & 3u) == 2u /* STV_HIDDEN */,
              "ELF64 hidden_by_flag has STV_HIDDEN");
        CHECK(elf64_find_sym_other(ebuf, elen, 2u, "explicit_hidden", &oth) &&
              (oth & 3u) == 2u,
              "ELF64 explicit_hidden has STV_HIDDEN");
        CHECK(elf64_find_sym_other(ebuf, elen, 2u, "visible_api", &oth) &&
              (oth & 3u) == 0u /* STV_DEFAULT */,
              "ELF64 visible_api has STV_DEFAULT");
        free(ebuf);
    }

    (void)snprintf(cmd, sizeof(cmd),
                   "%s --target=arm64-linux -shared -rdynamic %s "
                   "-Wl,-soname,libvis.so.1,--as-needed,-z,relro,-z,now,--gc-sections,-rpath,/usr/local/lib "
                   "-o %s",
                   zeus, f_eo, f_eso);
    CHECK(run_cmd(cmd) == 0, "ELF64 .so with multi-token -Wl,... succeeds");
    size_t slen = 0u;
    uint8_t *sbuf = (uint8_t *)read_text(f_eso, &slen);
    CHECK(sbuf != NULL, "read libvis.so");
    if (sbuf != NULL) {
        uint8_t oth = 0u;
        CHECK(elf64_find_sym_other(sbuf, slen, 11u /* SHT_DYNSYM */, "visible_api", &oth),
              "ELF64 .so .dynsym exports visible_api");
        CHECK(!elf64_find_sym_other(sbuf, slen, 11u /* SHT_DYNSYM */, "hidden_by_flag", &oth),
              "ELF64 .so .dynsym omits hidden_by_flag");
        CHECK(!elf64_find_sym_other(sbuf, slen, 11u /* SHT_DYNSYM */, "explicit_hidden", &oth),
              "ELF64 .so .dynsym omits explicit_hidden");
        free(sbuf);
    }

    /* Invalid -fvisibility value rejected cleanly */
    (void)snprintf(cmd, sizeof(cmd), "%s -fvisibility=bogus -c %s -o %s 2>/dev/null",
                   zeus, f_src, f_exe);
    CHECK(run_cmd(cmd) != 0, "invalid -fvisibility=bogus rejected cleanly");

    /* -Werror=<specific> must NOT promote unrelated warnings to errors (exposed by upstream Redis/Git) */
    char f_wsrc[256], f_wo[256];
    (void)snprintf(f_wsrc, sizeof(f_wsrc), "%s/werr_spec.c", dir);
    (void)snprintf(f_wo, sizeof(f_wo), "%s/werr_spec.o", dir);
    CHECK(write_text(f_wsrc, "int f(int x) { int unused_v = x + 1; return 7; }\n"), "write werr_spec.c");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -Wall -Werror=deprecated-declarations -c %s -o %s 2>/dev/null",
                   zeus, f_wsrc, f_wo);
    CHECK(run_cmd(cmd) == 0, "-Werror=deprecated-declarations does not promote -Wunused-variable");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -Wall -Werror=unused-variable -c %s -o %s 2>/dev/null",
                   zeus, f_wsrc, f_wo);
    CHECK(run_cmd(cmd) != 0, "-Werror=unused-variable promotes -Wunused-variable to error");
#if defined(__APPLE__) && defined(__aarch64__)
    /* macOS ARM64 <arpa/inet.h> htons/ntohl -> _OSSwapInt16/32 regression (exposed by upstream Git/Redis) */
    char f_net[256], f_netexe[256];
    (void)snprintf(f_net, sizeof(f_net), "%s/net_swap.c", dir);
    (void)snprintf(f_netexe, sizeof(f_netexe), "%s/net_swap_exe", dir);
    CHECK(write_text(f_net,
                     "#include <arpa/inet.h>\n"
                     "int main(void) {\n"
                     "    volatile uint16_t p = 0x1234u;\n"
                     "    volatile uint32_t v = 0x12345678u;\n"
                     "    return (htons(p) == 0x3412u && ntohl(v) == 0x78563412u) ? 0 : 1;\n"
                     "}\n"),
          "write net_swap.c");
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 %s -o %s", zeus, f_net, f_netexe);
    CHECK(run_cmd(cmd) == 0, "macOS ARM64 htons/ntohl compiles and links cleanly");
    CHECK(run_cmd(f_netexe) == 0, "macOS ARM64 htons/ntohl executes with exact swapped bytes");
#endif
}

static void test_thin_archives(const char *dir) {
    const char *zeus = get_zeus_bin();
    char f_lib[256], f_main[256];
    char o_lib_m[256], o_main_m[256], a_thin_m[256], exe_m[256];
    char o_lib_e[256], o_main_e[256], a_thin_e[256], exe_e[256];
    char o_lib_p[256], o_main_p[256], a_thin_p[256], exe_p[256];
    char cmd[2048];

    (void)snprintf(f_lib, sizeof(f_lib), "%s/thin_lib.c", dir);
    (void)snprintf(f_main, sizeof(f_main), "%s/thin_main.c", dir);
    CHECK(write_text(f_lib, "int thin_add(int a, int b) { return a + b + 10; }\n"), "write thin_lib.c");
    CHECK(write_text(f_main,
                     "extern int thin_add(int a, int b);\n"
                     "int main(void) { return thin_add(15, 17) == 42 ? 0 : 1; }\n"),
          "write thin_main.c");

    /* 1. Mach-O thin archive via `zeus --ar rcsT` + native link + execute */
    (void)snprintf(o_lib_m, sizeof(o_lib_m), "%s/thin_lib_m.o", dir);
    (void)snprintf(o_main_m, sizeof(o_main_m), "%s/thin_main_m.o", dir);
    (void)snprintf(a_thin_m, sizeof(a_thin_m), "%s/libthin_m.a", dir);
    (void)snprintf(exe_m, sizeof(exe_m), "%s/thin_exe_m", dir);
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-darwin -O2 -c %s -o %s", zeus, f_lib, o_lib_m);
    CHECK(run_cmd(cmd) == 0, "compile Mach-O thin_lib.o");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-darwin -O2 -c %s -o %s", zeus, f_main, o_main_m);
    CHECK(run_cmd(cmd) == 0, "compile Mach-O thin_main.o");
    (void)snprintf(cmd, sizeof(cmd), "%s --ar rcsT %s %s", zeus, a_thin_m, o_lib_m);
    CHECK(run_cmd(cmd) == 0, "create Mach-O thin archive via zeus --ar rcsT");

    size_t alen = 0u, olen = 0u;
    char *abuf = read_text(a_thin_m, &alen);
    char *obuf = read_text(o_lib_m, &olen);
    CHECK(abuf != NULL && alen >= 8u && memcmp(abuf, "!<thin>\n", 8u) == 0,
          "thin archive begins with !<thin>\\n");
    CHECK(abuf != NULL && obuf != NULL && alen < olen,
          "thin archive does not inline object bytes");
    free(abuf);
    free(obuf);

    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-darwin %s %s -o %s",
                   zeus, o_main_m, a_thin_m, exe_m);
    CHECK(run_cmd(cmd) == 0, "Mach-O linker links thin archive");
#if defined(__APPLE__) && defined(__aarch64__)
    CHECK(run_cmd(exe_m) == 0, "Mach-O executable linked from thin archive exits 0");
#endif

    /* 2. ELF64 thin archive via `zeus --ar --thin` + native ELF64 link */
    (void)snprintf(o_lib_e, sizeof(o_lib_e), "%s/thin_lib_e.o", dir);
    (void)snprintf(o_main_e, sizeof(o_main_e), "%s/thin_main_e.o", dir);
    (void)snprintf(a_thin_e, sizeof(a_thin_e), "%s/libthin_e.a", dir);
    (void)snprintf(exe_e, sizeof(exe_e), "%s/thin_exe_e", dir);
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -O2 -c %s -o %s", zeus, f_lib, o_lib_e);
    CHECK(run_cmd(cmd) == 0, "compile ELF64 thin_lib.o");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -O2 -c %s -o %s", zeus, f_main, o_main_e);
    CHECK(run_cmd(cmd) == 0, "compile ELF64 thin_main.o");
    (void)snprintf(cmd, sizeof(cmd), "%s --ar --thin %s %s", zeus, a_thin_e, o_lib_e);
    CHECK(run_cmd(cmd) == 0, "create ELF64 thin archive via zeus --ar --thin");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux %s %s -o %s",
                   zeus, o_main_e, a_thin_e, exe_e);
    CHECK(run_cmd(cmd) == 0, "ELF64 linker links thin archive");

    /* 3. PE/COFF64 thin archive + native PE link */
    (void)snprintf(o_lib_p, sizeof(o_lib_p), "%s/thin_lib_p.obj", dir);
    (void)snprintf(o_main_p, sizeof(o_main_p), "%s/thin_main_p.obj", dir);
    (void)snprintf(a_thin_p, sizeof(a_thin_p), "%s/libthin_p.a", dir);
    (void)snprintf(exe_p, sizeof(exe_p), "%s/thin_exe_p.exe", dir);
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-windows -O2 -c %s -o %s", zeus, f_lib, o_lib_p);
    CHECK(run_cmd(cmd) == 0, "compile COFF64 thin_lib.obj");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-windows -O2 -c %s -o %s", zeus, f_main, o_main_p);
    CHECK(run_cmd(cmd) == 0, "compile COFF64 thin_main.obj");
    (void)snprintf(cmd, sizeof(cmd), "%s --ar rcsT %s %s", zeus, a_thin_p, o_lib_p);
    CHECK(run_cmd(cmd) == 0, "create COFF64 thin archive");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-windows %s %s -o %s",
                   zeus, o_main_p, a_thin_p, exe_p);
    CHECK(run_cmd(cmd) == 0, "PE64 linker links thin archive");
    size_t plen = 0u;
    uint8_t *pbuf = (uint8_t *)read_text(exe_p, &plen);
    CHECK(pbuf != NULL && plen > 512u && buf_contains_bytes(pbuf, plen, "PE\0"),
          "PE64 executable linked from thin archive is valid PE");
    free(pbuf);
}

static void test_dumpmachine_and_map_flag(const char *dir) {
    const char *zeus = get_zeus_bin();
    char cmd[1024], out_host[256], out_linux[256];
    (void)snprintf(out_host, sizeof(out_host), "%s/dm_host.txt", dir);
    (void)snprintf(out_linux, sizeof(out_linux), "%s/dm_linux.txt", dir);

    (void)snprintf(cmd, sizeof(cmd), "%s -dumpmachine > %s", zeus, out_host);
    CHECK(run_cmd(cmd) == 0, "zeus -dumpmachine exits 0");
    size_t hlen = 0u;
    char *htxt = read_text(out_host, &hlen);
    CHECK(htxt != NULL && hlen > 3u && strchr(htxt, '-') != NULL,
          "zeus -dumpmachine outputs a target triple");
    free(htxt);

    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -dumpmachine > %s", zeus, out_linux);
    CHECK(run_cmd(cmd) == 0, "zeus --target=arm64-linux -dumpmachine exits 0");
    size_t llen = 0u;
    char *ltxt = read_text(out_linux, &llen);
    CHECK(ltxt != NULL && strstr(ltxt, "aarch64-linux-gnu") != NULL,
          "zeus --target=arm64-linux -dumpmachine outputs aarch64-linux-gnu");
    free(ltxt);

#if defined(__APPLE__) && defined(__aarch64__)
    char fpc_src[256], fpc_def[256], fpc_off[256], fpc_on[256], fpc_fast[256];
    (void)snprintf(fpc_src,  sizeof(fpc_src),  "%s/fp_contract.c",      dir);
    (void)snprintf(fpc_def,  sizeof(fpc_def),  "%s/fp_contract_def",    dir);
    (void)snprintf(fpc_off,  sizeof(fpc_off),  "%s/fp_contract_off",    dir);
    (void)snprintf(fpc_on,   sizeof(fpc_on),   "%s/fp_contract_on",     dir);
    (void)snprintf(fpc_fast, sizeof(fpc_fast), "%s/fp_contract_fast",   dir);
    write_text(fpc_src,
        "__attribute__((noinline)) double fma_probe(double a, double b, double c) {\n"
        "    double p = a * b;\n"
        "    return p + c;\n"
        "}\n"
        "int main(void) {\n"
        "    volatile double a = 1.0 + 0x1p-52;\n"
        "    volatile double b = 1.0 - 0x1p-52;\n"
        "    volatile double c = -1.0;\n"
        "    double r = fma_probe(a, b, c);\n"
        "    return (r == 0.0) ? 0 : 1;\n"
        "}\n");
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 %s -o %s", zeus, fpc_src, fpc_def);
    CHECK(run_cmd(cmd) == 0, "compile with strict C11 default -O2");
    CHECK(run_cmd(fpc_def) == 0, "strict C11 default -O2 prevents cross-stmt FMA contraction (r == 0.0)");

    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -ffp-contract=off %s -o %s", zeus, fpc_src, fpc_off);
    CHECK(run_cmd(cmd) == 0, "compile with -O2 -ffp-contract=off");
    CHECK(run_cmd(fpc_off) == 0, "-O2 -ffp-contract=off prevents FMA contraction (r == 0.0)");

    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -ffp-contract=on %s -o %s", zeus, fpc_src, fpc_on);
    CHECK(run_cmd(cmd) == 0, "compile with -O2 -ffp-contract=on");
    CHECK(run_cmd(fpc_on) == 0, "-O2 -ffp-contract=on prevents cross-stmt FMA contraction (r == 0.0)");

    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -ffp-contract=fast %s -o %s", zeus, fpc_src, fpc_fast);
    CHECK(run_cmd(cmd) == 0, "compile with -O2 -ffp-contract=fast");
    CHECK(run_cmd(fpc_fast) != 0, "-O2 -ffp-contract=fast contracts a*b+c to FMADD (r == -2^-104)");

    /* Non-Windows >= 4 KiB stack probing verification (Darwin ARM64/x86_64 + Linux ARM64/x86_64/RV64) */
    char sp_src[256], sp_a64[256], sp_x64[256], sp_la64[256], sp_lx64[256], sp_rv64[256], sp_bin[256], sp_nm[256];
    (void)snprintf(sp_src,  sizeof(sp_src),  "%s/stack_probe_64k.c",   dir);
    (void)snprintf(sp_a64,  sizeof(sp_a64),  "%s/sp_a64.o",            dir);
    (void)snprintf(sp_x64,  sizeof(sp_x64),  "%s/sp_x64.o",            dir);
    (void)snprintf(sp_la64, sizeof(sp_la64), "%s/sp_la64.o",           dir);
    (void)snprintf(sp_lx64, sizeof(sp_lx64), "%s/sp_lx64.o",           dir);
    (void)snprintf(sp_rv64, sizeof(sp_rv64), "%s/sp_rv64.o",           dir);
    (void)snprintf(sp_bin,  sizeof(sp_bin),  "%s/sp_bin",              dir);
    (void)snprintf(sp_nm,   sizeof(sp_nm),   "%s/sp_nm.txt",           dir);
    write_text(sp_src,
        "int big_frame(int a, int b) {\n"
        "    volatile char buf[65536];\n"
        "    buf[0] = (char)a;\n"
        "    buf[65535] = (char)b;\n"
        "    return (int)buf[0] + (int)buf[65535];\n"
        "}\n"
        "int main(void) { return big_frame(19, 23) == 42 ? 0 : 1; }\n");
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -c %s -o %s && nm -u %s > %s", zeus, sp_src, sp_a64, sp_a64, sp_nm);
    CHECK(run_cmd(cmd) == 0, "compile 64KiB stack probe on arm64-darwin");
    {
        char *nm_txt = read_text(sp_nm, NULL);
        CHECK(nm_txt != NULL && strstr(nm_txt, "___chkstk_darwin") != NULL,
              "arm64-darwin 64KiB frame references ___chkstk_darwin");
        free(nm_txt);
    }
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 %s -o %s && %s", zeus, sp_src, sp_bin, sp_bin);
    CHECK(run_cmd(cmd) == 0, "arm64-darwin 64KiB stack-probed AOT executes cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -run %s", zeus, sp_src);
    CHECK(run_cmd(cmd) == 0, "arm64-darwin 64KiB stack-probed JIT executes cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=x86_64-darwin -O2 -c %s -o %s && nm -u %s > %s",
                   zeus, sp_src, sp_x64, sp_x64, sp_nm);
    CHECK(run_cmd(cmd) == 0, "compile 64KiB stack probe on x86_64-darwin");
    {
        char *nm_txt = read_text(sp_nm, NULL);
        CHECK(nm_txt != NULL && strstr(nm_txt, "____chkstk_darwin") != NULL,
              "x86_64-darwin 64KiB frame references ____chkstk_darwin");
        free(nm_txt);
    }
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -O2 --verify-ir -c %s -o %s", zeus, sp_src, sp_la64);
    CHECK(run_cmd(cmd) == 0, "compile 64KiB inline stack probe on arm64-linux");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=x86_64-linux -O2 --verify-ir -c %s -o %s", zeus, sp_src, sp_lx64);
    CHECK(run_cmd(cmd) == 0, "compile 64KiB inline stack probe on x86_64-linux");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=riscv64-linux -O2 --verify-ir -c %s -o %s", zeus, sp_src, sp_rv64);
    CHECK(run_cmd(cmd) == 0, "compile 64KiB inline stack probe on riscv64-linux");
#endif
}

static void test_parallel_jobs(const char *dir) {
    const char *zeus = get_zeus_bin();
    char pdir[256], incdir[320], d_j1[320], d_j4[320], d_auto[320];
    char d_c1[320], d_c4[320];
    char f_hdr[384], f_a[384], f_b[384], f_c[384], f_m[384];
    char f_bad2[384], f_bad3[384], f_err1[384], f_err4[384];
    char app1[384], app4[384], app_auto[384];
    char cmd[4096];

    (void)snprintf(pdir, sizeof(pdir), "%s/par", dir);
    (void)snprintf(incdir, sizeof(incdir), "%s/inc", pdir);
    (void)snprintf(d_j1, sizeof(d_j1), "%s/j1", pdir);
    (void)snprintf(d_j4, sizeof(d_j4), "%s/j4", pdir);
    (void)snprintf(d_auto, sizeof(d_auto), "%s/jauto", pdir);
    (void)snprintf(d_c1, sizeof(d_c1), "%s/c1", pdir);
    (void)snprintf(d_c4, sizeof(d_c4), "%s/c4", pdir);
    (void)MKDIR_ONE(pdir);
    (void)MKDIR_ONE(incdir);
    (void)MKDIR_ONE(d_j1);
    (void)MKDIR_ONE(d_j4);
    (void)MKDIR_ONE(d_auto);
    (void)MKDIR_ONE(d_c1);
    (void)MKDIR_ONE(d_c4);

    (void)snprintf(f_hdr, sizeof(f_hdr), "%s/par_common.h", incdir);
    (void)snprintf(f_a, sizeof(f_a), "%s/tu_a.c", pdir);
    (void)snprintf(f_b, sizeof(f_b), "%s/tu_b.c", pdir);
    (void)snprintf(f_c, sizeof(f_c), "%s/tu_c.c", pdir);
    (void)snprintf(f_m, sizeof(f_m), "%s/tu_m.c", pdir);
    (void)snprintf(f_bad2, sizeof(f_bad2), "%s/tu_bad2.c", pdir);
    (void)snprintf(f_bad3, sizeof(f_bad3), "%s/tu_bad3.c", pdir);
    (void)snprintf(f_err1, sizeof(f_err1), "%s/err_j1.txt", pdir);
    (void)snprintf(f_err4, sizeof(f_err4), "%s/err_j4.txt", pdir);
    (void)snprintf(app1, sizeof(app1), "%s/app", d_j1);
    (void)snprintf(app4, sizeof(app4), "%s/app", d_j4);
    (void)snprintf(app_auto, sizeof(app_auto), "%s/app", d_auto);

    CHECK(write_text(f_hdr, "#define PAR_BIAS 7\n"), "write par_common.h");
    CHECK(write_text(f_a,
                     "#include \"par_common.h\"\n"
                     "static int local_helper(int x) { return x * 2 + PAR_BIAS; }\n"
                     "int fn_a(int x) { int unused_warn = 1; (void)unused_warn; return local_helper(x) + PAR_K; }\n"),
          "write tu_a.c");
    CHECK(write_text(f_b,
                     "#include \"par_common.h\"\n"
                     "static int local_helper(int x) { return x * 3 - PAR_BIAS; }\n"
                     "int fn_b(int x) { return local_helper(x); }\n"),
          "write tu_b.c");
    CHECK(write_text(f_c,
                     "static int local_helper(int x) { return x + 5; }\n"
                     "int fn_c(int x) { return local_helper(x); }\n"),
          "write tu_c.c");
    CHECK(write_text(f_m,
                     "extern int fn_a(int); extern int fn_b(int); extern int fn_c(int);\n"
                     "int main(void) { return (fn_a(3) + fn_b(4) + fn_c(5) == 31) ? 0 : 1; }\n"),
          "write tu_m.c");

    /* 1. Multi-TU compile+link determinism: -j4 == -j1 byte-for-byte across -O0, -O1, -O2 */
    static const char *const k_opts[3] = { "-O0", "-O1", "-O2" };
    for (int oi = 0; oi < 3; oi++) {
        (void)snprintf(cmd, sizeof(cmd),
                       "%s %s -I%s -DPAR_K=3 -j1 %s %s %s %s -o %s",
                       zeus, k_opts[oi], incdir, f_a, f_b, f_c, f_m, app1);
        CHECK(run_cmd(cmd) == 0, "multi-TU -j1 compile+link succeeds");
        (void)snprintf(cmd, sizeof(cmd),
                       "%s %s -I%s -DPAR_K=3 -j4 %s %s %s %s -o %s",
                       zeus, k_opts[oi], incdir, f_a, f_b, f_c, f_m, app4);
        CHECK(run_cmd(cmd) == 0, "multi-TU -j4 compile+link succeeds");

        size_t l1 = 0u, l4 = 0u;
        char *b1 = read_text(app1, &l1);
        char *b4 = read_text(app4, &l4);
        CHECK(b1 != NULL && b4 != NULL && l1 > 0u && l1 == l4 && memcmp(b1, b4, l1) == 0,
              "multi-TU -j4 executable is byte-for-byte identical to -j1");
        free(b1);
        free(b4);
#if !defined(_WIN32)
        CHECK(run_cmd(app4) == 0, "multi-TU -j4 executable exits 0");
#endif
    }

    /* 2. Multi-TU -j4 -c vs -j1 -c: every .o file is byte-for-byte identical */
    (void)snprintf(cmd, sizeof(cmd),
                   "ZBIN=\"$(cd \"$(dirname '%s')\" && pwd)/$(basename '%s')\"; "
                   "(cd '%s' && \"$ZBIN\" -O2 -I../inc -DPAR_K=3 -j1 -c ../tu_a.c ../tu_b.c ../tu_c.c ../tu_m.c)",
                   zeus, zeus, d_c1);
    CHECK(run_cmd(cmd) == 0, "multi-TU -j1 -c succeeds");
    (void)snprintf(cmd, sizeof(cmd),
                   "ZBIN=\"$(cd \"$(dirname '%s')\" && pwd)/$(basename '%s')\"; "
                   "(cd '%s' && \"$ZBIN\" -O2 -I../inc -DPAR_K=3 -j 4 -c ../tu_a.c ../tu_b.c ../tu_c.c ../tu_m.c)",
                   zeus, zeus, d_c4);
    CHECK(run_cmd(cmd) == 0, "multi-TU -j 4 -c succeeds");
    static const char *const k_objs[4] = { "tu_a.o", "tu_b.o", "tu_c.o", "tu_m.o" };
    for (int ki = 0; ki < 4; ki++) {
        char o1[512], o4[512];
        (void)snprintf(o1, sizeof(o1), "%s/%s", d_c1, k_objs[ki]);
        (void)snprintf(o4, sizeof(o4), "%s/%s", d_c4, k_objs[ki]);
        size_t l1 = 0u, l4 = 0u;
        char *b1 = read_text(o1, &l1);
        char *b4 = read_text(o4, &l4);
        CHECK(b1 != NULL && b4 != NULL && l1 > 0u && l1 == l4 && memcmp(b1, b4, l1) == 0,
              "multi-TU -j 4 -c .o matches -j1 -c byte-for-byte");
        free(b1);
        free(b4);
    }

    /* 3. -j / -j auto / -jauto (auto-detect CPU count) smoke test & determinism */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O2 -I%s -DPAR_K=3 -j %s %s %s %s -o %s",
                   zeus, incdir, f_a, f_b, f_c, f_m, app_auto);
    CHECK(run_cmd(cmd) == 0, "multi-TU -j (auto-detect) compile+link succeeds");
    {
        size_t l1 = 0u, la = 0u;
        char *b1 = read_text(app1, &l1);
        char *ba = read_text(app_auto, &la);
        CHECK(b1 != NULL && ba != NULL && l1 > 0u && l1 == la && memcmp(b1, ba, l1) == 0,
              "multi-TU -j (auto) executable is byte-for-byte identical to -j1");
        free(b1);
        free(ba);
    }
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O2 -I%s -DPAR_K=3 -j auto %s %s %s %s -o %s",
                   zeus, incdir, f_a, f_b, f_c, f_m, app_auto);
    CHECK(run_cmd(cmd) == 0, "multi-TU -j auto compile+link succeeds");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O2 -I%s -DPAR_K=3 -jauto %s %s %s %s -o %s",
                   zeus, incdir, f_a, f_b, f_c, f_m, app_auto);
    CHECK(run_cmd(cmd) == 0, "multi-TU -jauto compile+link succeeds");

    /* 4. Deterministic diagnostic ordering & clean failure on broken TU under -j4 */
    CHECK(write_text(f_bad2, "int broken_tu2(void) { return 1 + ; }\n"), "write tu_bad2.c");
    CHECK(write_text(f_bad3, "int broken_tu3(void) { int x = ; return x; }\n"), "write tu_bad3.c");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O1 -I%s -DPAR_K=3 -fno-color-diagnostics -j1 %s %s %s %s -o %s 2>%s",
                   zeus, incdir, f_a, f_b, f_bad2, f_bad3, app1, f_err1);
    CHECK(run_cmd(cmd) != 0, "-j1 fails cleanly on broken TU");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O1 -I%s -DPAR_K=3 -fno-color-diagnostics -j4 %s %s %s %s -o %s 2>%s",
                   zeus, incdir, f_a, f_b, f_bad2, f_bad3, app4, f_err4);
    CHECK(run_cmd(cmd) != 0, "-j4 fails cleanly on broken TU");
    {
        size_t e1 = 0u, e4 = 0u;
        char *s1 = read_text(f_err1, &e1);
        char *s4 = read_text(f_err4, &e4);
        CHECK(s1 != NULL && s4 != NULL && e1 > 0u && e1 == e4 && memcmp(s1, s4, e1) == 0,
              "-j4 stderr diagnostics match -j1 byte-for-byte");
        free(s1);
        free(s4);
    }

    /* 5. Parallel -j4 -fsyntax-only succeeds and matches -j1 diagnostics byte-for-byte */
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -fsyntax-only -I%s -DPAR_K=3 -j4 %s %s %s %s",
                   zeus, incdir, f_a, f_b, f_c, f_m);
    CHECK(run_cmd(cmd) == 0, "multi-TU -j4 -fsyntax-only succeeds");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -fsyntax-only -I%s -DPAR_K=3 -fno-color-diagnostics -j1 %s %s %s %s 2>%s",
                   zeus, incdir, f_a, f_b, f_bad2, f_bad3, f_err1);
    CHECK(run_cmd(cmd) != 0, "-j1 -fsyntax-only fails cleanly on broken TU");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -fsyntax-only -I%s -DPAR_K=3 -fno-color-diagnostics -j4 %s %s %s %s 2>%s",
                   zeus, incdir, f_a, f_b, f_bad2, f_bad3, f_err4);
    CHECK(run_cmd(cmd) != 0, "-j4 -fsyntax-only fails cleanly on broken TU");
    {
        size_t e1 = 0u, e4 = 0u;
        char *s1 = read_text(f_err1, &e1);
        char *s4 = read_text(f_err4, &e4);
        CHECK(s1 != NULL && s4 != NULL && e1 > 0u && e1 == e4 && memcmp(s1, s4, e1) == 0,
              "-j4 -fsyntax-only stderr diagnostics match -j1 byte-for-byte");
        free(s1);
        free(s4);
    }

    /* 6. Invalid -j0 / -jabc rejected cleanly */
    (void)snprintf(cmd, sizeof(cmd), "%s -j0 -c %s -o %s/bad.o 2>/dev/null", zeus, f_c, pdir);
    CHECK(run_cmd(cmd) != 0, "-j0 is rejected cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s -jabc -c %s -o %s/bad.o 2>/dev/null", zeus, f_c, pdir);
    CHECK(run_cmd(cmd) != 0, "-jabc is rejected cleanly");
}

static void test_flag_tool_modes_and_collisions(const char *dir) {
    const char *zeus = ZEUS_BIN_PATH;
    char tdir[512], cmd[2048], wit_f[512], wit_h[512], out_bin[512], dbg_f[512];
    (void)snprintf(tdir, sizeof(tdir), "%s/tools", dir);
    (void)MKDIR_ONE(tdir);

    /* 1. Flag-style --wit-bindgen works */
    (void)snprintf(wit_f, sizeof(wit_f), "%s/demo.wit", tdir);
    (void)snprintf(wit_h, sizeof(wit_h), "%s/demo.h", tdir);
    CHECK(write_text(wit_f,
                     "package test:demo@0.1.0;\n"
                     "world demo {\n"
                     "  export add: func(a: s32, b: s32) -> s32;\n"
                     "}\n"),
          "write demo.wit");
    (void)snprintf(cmd, sizeof(cmd), "%s --wit-bindgen %s -o %s", zeus, wit_f, wit_h);
    CHECK(run_cmd(cmd) == 0, "--wit-bindgen flag mode succeeds");
    {
        size_t hl = 0u;
        char *hb = read_text(wit_h, &hl);
        CHECK(hb != NULL && hl > 0u && strstr(hb, "add") != NULL,
              "--wit-bindgen emitted header");
        free(hb);
    }

    /* 2. Flag-style --repl, --lsp, --dap, --debug, --ar dispatch cleanly */
    (void)snprintf(cmd, sizeof(cmd), "printf ':quit\\n' | %s --repl --interp >/dev/null 2>&1", zeus);
    CHECK(run_cmd(cmd) == 0, "--repl flag mode exits cleanly on :quit");
    (void)snprintf(cmd, sizeof(cmd), "%s --lsp </dev/null >/dev/null 2>&1", zeus);
    CHECK(run_cmd(cmd) == 0, "--lsp flag mode exits cleanly on EOF");
    (void)snprintf(cmd, sizeof(cmd), "%s --dap </dev/null >/dev/null 2>&1", zeus);
    CHECK(run_cmd(cmd) == 0, "--dap flag mode exits cleanly on EOF");
    (void)snprintf(cmd, sizeof(cmd), "%s --debug --help >/dev/null 2>&1", zeus);
    CHECK(run_cmd(cmd) == 0, "--debug --help exits cleanly");

    /* 3. Legacy positional alias still works when no file of that name exists */
    (void)snprintf(cmd, sizeof(cmd), "printf ':quit\\n' | %s repl --interp >/dev/null 2>&1", zeus);
    CHECK(run_cmd(cmd) == 0, "legacy positional repl alias works when no file named repl exists");

    /* 4. Filename collision immunity: file literally named 'debug' compiles instead of launching debugger */
    (void)snprintf(dbg_f, sizeof(dbg_f), "%s/debug", tdir);
    (void)snprintf(out_bin, sizeof(out_bin), "%s/from_debug_file", tdir);
    CHECK(write_text(dbg_f, "int main(void) { return 0; }\n"), "write file literally named debug");
    (void)snprintf(cmd, sizeof(cmd),
                   "ZBIN='%s'; case \"$ZBIN\" in /*) ;; *) ZBIN=\"$(pwd)/$ZBIN\" ;; esac; (cd %s && \"$ZBIN\" debug -o from_debug_file) && %s",
                   zeus, tdir, out_bin);
    CHECK(run_cmd(cmd) == 0,
          "positional 'debug' on disk compiles as file instead of launching debugger");
}

static void test_instrument_functions(const char *dir) {
    const char *zeus = ZEUS_BIN_PATH;
    char idir[512], src[512], bin0[512], bin2[512], cmd[2048];
    (void)snprintf(idir, sizeof(idir), "%s/inst", dir);
    (void)MKDIR_ONE(idir);
    (void)snprintf(src, sizeof(src), "%s/prof.c", idir);
    (void)snprintf(bin0, sizeof(bin0), "%s/prof_o0", idir);
    (void)snprintf(bin2, sizeof(bin2), "%s/prof_o2", idir);

    CHECK(write_text(
              src,
              "#include <stdio.h>\n"
              "static int g_depth = 0;\n"
              "static int g_enters = 0;\n"
              "static int g_exits = 0;\n"
              "static void *g_log[16];\n"
              "static int g_ev[16];\n"
              "static int g_n = 0;\n"
              "__attribute__((no_instrument_function))\n"
              "void __cyg_profile_func_enter(void *fn, void *site) {\n"
              "    (void)site;\n"
              "    if (g_n < 16) { g_log[g_n] = fn; g_ev[g_n] = 1; g_n++; }\n"
              "    g_depth++; g_enters++;\n"
              "}\n"
              "__attribute__((no_instrument_function))\n"
              "void __cyg_profile_func_exit(void *fn, void *site) {\n"
              "    (void)site;\n"
              "    if (g_n < 16) { g_log[g_n] = fn; g_ev[g_n] = 2; g_n++; }\n"
              "    g_depth--; g_exits++;\n"
              "}\n"
              "__attribute__((no_instrument_function))\n"
              "static int uninst_add(int a, int b) { return a + b; }\n"
              "__attribute__((noinline))\n"
              "static int leaf(int x) {\n"
              "    if (x < 0) return -x;\n"
              "    return uninst_add(x, 10);\n"
              "}\n"
              "__attribute__((noinline))\n"
              "static int mid(int x) { return leaf(x) + leaf(-3); }\n"
              "int main(void) {\n"
              "    int r = mid(5);\n"
              "    if (r != 18) return 1;\n"
              "    /* Expected balanced enters: main, mid, leaf(5), leaf(-3) => 4 enters, 3 exits before main returns */\n"
              "    if (g_enters != 4 || g_exits != 3 || g_depth != 1) return 2;\n"
              "    if (g_ev[0] != 1 || g_ev[1] != 1 || g_ev[2] != 1 || g_ev[3] != 2 || g_ev[4] != 1 || g_ev[5] != 2 || g_ev[6] != 2) return 3;\n"
              "    if (g_log[1] != (void *)&mid || g_log[2] != (void *)&leaf || g_log[3] != (void *)&leaf) return 4;\n"
              "    return 0;\n"
              "}\n"),
          "write -finstrument-functions test");

    (void)snprintf(cmd, sizeof(cmd), "%s -O0 -finstrument-functions %s -o %s && %s",
                   zeus, src, bin0, bin0);
    CHECK(run_cmd(cmd) == 0, "-O0 -finstrument-functions enter/exit trace + no_instrument_function");
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -finstrument-functions %s -o %s && %s",
                   zeus, src, bin2, bin2);
    CHECK(run_cmd(cmd) == 0, "-O2 -finstrument-functions enter/exit trace + no_instrument_function");
}

static void test_m1_driver_gems(const char *dir) {
    const char *zeus = ZEUS_BIN_PATH;
    char gdir[512], src[512], bad_src[512], lib_src[512], lib_o[512], exact_a[512];
    char main_src[512], main_bin[512], tim_txt[512], tim_json[512], tim_file[512], cmd[2048];
    (void)snprintf(gdir, sizeof(gdir), "%s/m1_gems", dir);
    (void)MKDIR_ONE(gdir);
    (void)snprintf(src, sizeof(src), "%s/ok.c", gdir);
    (void)snprintf(bad_src, sizeof(bad_src), "%s/bad.c", gdir);
    (void)snprintf(lib_src, sizeof(lib_src), "%s/helper.c", gdir);
    (void)snprintf(lib_o, sizeof(lib_o), "%s/helper.o", gdir);
    (void)snprintf(exact_a, sizeof(exact_a), "%s/custom_exact_name.a", gdir);
    (void)snprintf(main_src, sizeof(main_src), "%s/use_exact.c", gdir);
    (void)snprintf(main_bin, sizeof(main_bin), "%s/use_exact_bin", gdir);
    (void)snprintf(tim_txt, sizeof(tim_txt), "%s/timings.txt", gdir);
    (void)snprintf(tim_json, sizeof(tim_json), "%s/timings.json", gdir);
    (void)snprintf(tim_file, sizeof(tim_file), "%s/timings_file.json", gdir);

    CHECK(write_text(src, "int add(int a, int b) { return a + b; }\nint main(void) { return add(2, -2); }\n"),
          "write ok.c");
    CHECK(write_text(bad_src, "int main(void) { return undefined_var_xyz; }\n"), "write bad.c");
    CHECK(write_text(lib_src, "int exact_helper(int x) { return x * 6; }\n"), "write helper.c");
    CHECK(write_text(main_src, "extern int exact_helper(int); int main(void) { return exact_helper(7) == 42 ? 0 : 1; }\n"),
          "write use_exact.c");

    /* 1. -o /dev/null no-emit fast-path (-c, -S, full link, multi-file link, and error propagation) */
    (void)snprintf(cmd, sizeof(cmd), "%s -c %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "-c -o /dev/null succeeds");
    (void)snprintf(cmd, sizeof(cmd), "%s -S %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "-S -o /dev/null succeeds");
    (void)snprintf(cmd, sizeof(cmd), "%s %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "compile+link -o /dev/null succeeds");
    (void)snprintf(cmd, sizeof(cmd), "%s %s %s -o /dev/null", zeus, lib_src, main_src);
    CHECK(run_cmd(cmd) == 0, "multi-file compile+link -o /dev/null succeeds");
    (void)snprintf(cmd, sizeof(cmd), "%s -c %s -o /dev/null 2>/dev/null", zeus, bad_src);
    CHECK(run_cmd(cmd) != 0, "-c -o /dev/null still fails on compile error");

    /* 2. -l:filename exact-filename library search */
    (void)snprintf(cmd, sizeof(cmd), "%s -c %s -o %s && %s ar rcs %s %s",
                   zeus, lib_src, lib_o, zeus, exact_a, lib_o);
    CHECK(run_cmd(cmd) == 0, "build custom_exact_name.a");
    (void)snprintf(cmd, sizeof(cmd), "%s %s -L%s -l:custom_exact_name.a -o %s && %s",
                   zeus, main_src, gdir, main_bin, main_bin);
    CHECK(run_cmd(cmd) == 0, "-l:custom_exact_name.a links and runs cleanly");

    /* 3. --timings and --export-timings=json / --export-timings=<file> */
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 --timings %s -o /dev/null 2>%s", zeus, src, tim_txt);
    CHECK(run_cmd(cmd) == 0, "--timings runs cleanly");
    char *txt = read_text(tim_txt, NULL);
    CHECK(txt != NULL && strstr(txt, "preprocess") != NULL && strstr(txt, "codegen") != NULL &&
          strstr(txt, "link") != NULL, "--timings outputs phase breakdown");
    free(txt);

    (void)snprintf(cmd, sizeof(cmd), "%s -O2 --export-timings=json %s -o /dev/null 2>%s", zeus, src, tim_json);
    CHECK(run_cmd(cmd) == 0, "--export-timings=json runs cleanly");
    char *js = read_text(tim_json, NULL);
    CHECK(js != NULL && strstr(js, "\"total_us\":") != NULL && strstr(js, "\"phases\":[") != NULL &&
          strstr(js, "\"name\":\"opt\"") != NULL, "--export-timings=json outputs valid phase JSON");
    free(js);

    (void)snprintf(cmd, sizeof(cmd), "%s -O1 --export-timings=%s -c %s -o /dev/null", zeus, tim_file, src);
    CHECK(run_cmd(cmd) == 0, "--export-timings=<file> runs cleanly");
    char *jf = read_text(tim_file, NULL);
    CHECK(jf != NULL && strstr(jf, "\"total_ms\":") != NULL && strstr(jf, "\"name\":\"parse\"") != NULL,
          "--export-timings=<file> writes phase JSON to file");
    free(jf);

    /* 4. -g0 disables DWARF debug info; bogus -std= and unknown -fsafe-c* are rejected cleanly */
    char o_g[512], o_g0[512], o_gg0[512];
    (void)snprintf(o_g, sizeof(o_g), "%s/dbg_on.o", gdir);
    (void)snprintf(o_g0, sizeof(o_g0), "%s/dbg_off.o", gdir);
    (void)snprintf(o_gg0, sizeof(o_gg0), "%s/dbg_override.o", gdir);
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -O1 -g -c %s -o %s", zeus, src, o_g);
    CHECK(run_cmd(cmd) == 0, "-g compiles cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -O1 -g0 -c %s -o %s", zeus, src, o_g0);
    CHECK(run_cmd(cmd) == 0, "-g0 compiles cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s --target=arm64-linux -O1 -g -g0 -c %s -o %s", zeus, src, o_gg0);
    CHECK(run_cmd(cmd) == 0, "-g -g0 compiles cleanly");
    {
        size_t lg = 0u, lg0 = 0u, lgg0 = 0u;
        uint8_t *bg = (uint8_t *)read_text(o_g, &lg);
        uint8_t *bg0 = (uint8_t *)read_text(o_g0, &lg0);
        uint8_t *bgg0 = (uint8_t *)read_text(o_gg0, &lgg0);
        CHECK(bg != NULL && buf_contains_bytes(bg, lg, ".debug_info"), "-g emits .debug_info");
        CHECK(bg0 != NULL && !buf_contains_bytes(bg0, lg0, ".debug_info"), "-g0 omits .debug_info");
        CHECK(bgg0 != NULL && !buf_contains_bytes(bgg0, lgg0, ".debug_info"), "-g -g0 omits .debug_info");
        free(bg);
        free(bg0);
        free(bgg0);
    }

    (void)snprintf(cmd, sizeof(cmd), "%s -std=c11 -c %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "-std=c11 accepted");
    (void)snprintf(cmd, sizeof(cmd), "%s -std=c17 -c %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "-std=c17 accepted");
    (void)snprintf(cmd, sizeof(cmd), "%s -std=c23 -c %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "-std=c23 accepted");
    (void)snprintf(cmd, sizeof(cmd), "%s -std=c++20 -c %s -o /dev/null 2>/dev/null", zeus, src);
    CHECK(run_cmd(cmd) != 0, "-std=c++20 rejected cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s -std=bogus -c %s -o /dev/null 2>/dev/null", zeus, src);
    CHECK(run_cmd(cmd) != 0, "-std=bogus rejected cleanly");

    (void)snprintf(cmd, sizeof(cmd), "%s -fsafe-c-typo -c %s -o /dev/null 2>/dev/null", zeus, src);
    CHECK(run_cmd(cmd) != 0, "unknown -fsafe-c-typo rejected cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s -fno-safe-c-typo -c %s -o /dev/null 2>/dev/null", zeus, src);
    CHECK(run_cmd(cmd) != 0, "unknown -fno-safe-c-typo rejected cleanly");
    (void)snprintf(cmd, sizeof(cmd), "%s -fno-strict-aliasing -ffunction-sections -c %s -o /dev/null", zeus, src);
    CHECK(run_cmd(cmd) == 0, "CC-compat -f* no-ops still accepted");
}

static void test_visibility_exports_and_toolchain_gems(const char *dir) {
    const char *zeus = "./build/zeus";
    char gdir[512];
    (void)snprintf(gdir, sizeof(gdir), "%s/vis_gems", dir);
    (void)MKDIR_ONE(gdir);
    char cmd[2048];

    /* 1. Explicit visibility("default") overrides -fvisibility=hidden in object & shared lib */
    char vsrc[512], vobj[512], vlib[512], nm_out[512];
    (void)snprintf(vsrc, sizeof(vsrc), "%s/vis_export.c", gdir);
    (void)snprintf(vobj, sizeof(vobj), "%s/vis_export.o", gdir);
#if defined(__APPLE__)
    (void)snprintf(vlib, sizeof(vlib), "%s/libvis_export.dylib", gdir);
#else
    (void)snprintf(vlib, sizeof(vlib), "%s/libvis_export.so", gdir);
#endif
    (void)snprintf(nm_out, sizeof(nm_out), "%s/nm.txt", gdir);
    CHECK(write_text(vsrc,
                     "__attribute__((visibility(\"default\"))) int vis_exported_fn(void) { return 42; }\n"
                     "void * __attribute__((visibility(\"default\"))) vis_exported_ptr(void) { return 0; }\n"
                     "int vis_default_hidden_fn(void) { return 7; }\n"
                     "__attribute__((visibility(\"hidden\"))) int vis_explicit_hidden_fn(void) { return 9; }\n"),
          "write vis_export.c");

    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -fvisibility=hidden -c %s -o %s", zeus, vsrc, vobj);
    CHECK(run_cmd(cmd) == 0, "-fvisibility=hidden object compile succeeds");
    (void)snprintf(cmd, sizeof(cmd), "%s -O2 -fvisibility=hidden -shared %s -o %s", zeus, vsrc, vlib);
    CHECK(run_cmd(cmd) == 0, "-fvisibility=hidden -shared link succeeds");

#if defined(__APPLE__)
    (void)snprintf(cmd, sizeof(cmd), "nm -gU %s > %s", vlib, nm_out);
#else
    (void)snprintf(cmd, sizeof(cmd), "nm -D --defined-only %s > %s", vlib, nm_out);
#endif
    CHECK(run_cmd(cmd) == 0, "nm lists exported symbols of shared lib");
    {
        char *nt = read_text(nm_out, NULL);
        CHECK(nt != NULL && strstr(nt, "vis_exported_fn") != NULL,
              "shared lib exports explicit visibility(\"default\") function");
        CHECK(nt != NULL && strstr(nt, "vis_exported_ptr") != NULL,
              "shared lib exports pointer-return visibility(\"default\") function");
        CHECK(nt != NULL && strstr(nt, "vis_default_hidden_fn") == NULL,
              "shared lib hides unannotated function under -fvisibility=hidden");
        CHECK(nt != NULL && strstr(nt, "vis_explicit_hidden_fn") == NULL,
              "shared lib hides explicit visibility(\"hidden\") function");
        free(nt);
    }

    /* 2. Single-dash -target <triple>, --print-cmake-toolchain, and argv[0] multi-call aliases */
    char t_elf[512], cmake_txt[512];
    (void)snprintf(t_elf, sizeof(t_elf), "%s/t_elf.o", gdir);
    (void)snprintf(cmake_txt, sizeof(cmake_txt), "%s/toolchain.cmake", gdir);
    (void)snprintf(cmd, sizeof(cmd), "%s -target x86_64-linux-gnu -O2 -c %s -o %s", zeus, vsrc, t_elf);
    CHECK(run_cmd(cmd) == 0, "-target x86_64-linux-gnu compiles cleanly");
    {
        size_t elen = 0u;
        uint8_t *eb = (uint8_t *)read_text(t_elf, &elen);
        CHECK(eb != NULL && elen >= 4u && eb[0] == 0x7fu && eb[1] == 'E' && eb[2] == 'L' && eb[3] == 'F',
              "-target x86_64-linux-gnu emits valid ELF object");
        free(eb);
    }

    (void)snprintf(cmd, sizeof(cmd), "%s -target arm64-linux-musl -fsafe-c --print-cmake-toolchain > %s",
                   zeus, cmake_txt);
    CHECK(run_cmd(cmd) == 0, "--print-cmake-toolchain succeeds");
    {
        char *ct = read_text(cmake_txt, NULL);
        CHECK(ct != NULL && strstr(ct, "CMAKE_C_COMPILER") != NULL &&
              strstr(ct, "arm64-linux-musl") != NULL && strstr(ct, "-fsafe-c") != NULL,
              "--print-cmake-toolchain emits complete CMake toolchain");
        free(ct);
    }

#if !defined(_WIN32)
    char link_cc[512], link_ar[512], link_rl[512], link_dt[512];
    char mc_obj[512], mc_ar[512], mc_list[512], mc_def[512], mc_lib[512];
    (void)snprintf(link_cc, sizeof(link_cc), "%s/zeus-cc", gdir);
    (void)snprintf(link_ar, sizeof(link_ar), "%s/zeus-ar", gdir);
    (void)snprintf(link_rl, sizeof(link_rl), "%s/zeus-ranlib", gdir);
    (void)snprintf(link_dt, sizeof(link_dt), "%s/zeus-dlltool", gdir);
    (void)snprintf(mc_obj, sizeof(mc_obj), "%s/mc.o", gdir);
    (void)snprintf(mc_ar, sizeof(mc_ar), "%s/libmc.a", gdir);
    (void)snprintf(mc_list, sizeof(mc_list), "%s/ar_t.txt", gdir);
    (void)snprintf(mc_def, sizeof(mc_def), "%s/mc.def", gdir);
    (void)snprintf(mc_lib, sizeof(mc_lib), "%s/mc.lib", gdir);
    (void)snprintf(cmd, sizeof(cmd),
                   "ln -sf \"$(pwd)/build/zeus\" %s && ln -sf \"$(pwd)/build/zeus\" %s && "
                   "ln -sf \"$(pwd)/build/zeus\" %s && ln -sf \"$(pwd)/build/zeus\" %s",
                   link_cc, link_ar, link_rl, link_dt);
    CHECK(run_cmd(cmd) == 0, "create zeus-{cc,ar,ranlib,dlltool} symlinks");
    (void)snprintf(cmd, sizeof(cmd), "%s -O1 -c %s -o %s", link_cc, vsrc, mc_obj);
    CHECK(run_cmd(cmd) == 0, "zeus-cc symlink compiles object");
    (void)snprintf(cmd, sizeof(cmd), "%s -rcs %s %s", link_ar, mc_ar, mc_obj);
    CHECK(run_cmd(cmd) == 0, "zeus-ar -rcs creates archive");
    (void)snprintf(cmd, sizeof(cmd), "%s -t %s > %s", link_ar, mc_ar, mc_list);
    CHECK(run_cmd(cmd) == 0, "zeus-ar -t lists archive members");
    {
        char *lt = read_text(mc_list, NULL);
        CHECK(lt != NULL && strstr(lt, "mc.o") != NULL, "zeus-ar -t lists mc.o");
        free(lt);
    }
    (void)snprintf(cmd, sizeof(cmd), "%s %s", link_rl, mc_ar);
    CHECK(run_cmd(cmd) == 0, "zeus-ranlib re-indexes archive");
    CHECK(write_text(mc_def, "LIBRARY mc.dll\nEXPORTS\n  mc_sym\n"), "write mc.def");
    (void)snprintf(cmd, sizeof(cmd), "%s -d %s -l %s -m arm64", link_dt, mc_def, mc_lib);
    CHECK(run_cmd(cmd) == 0, "zeus-dlltool synthesizes COFF import lib");
#endif

    /* 3. -fsanitize=undefined -fsanitize-trap=undefined zero-runtime trap check */
    char ub_src[512], ub_bin[512];
    (void)snprintf(ub_src, sizeof(ub_src), "%s/ub_trap.c", gdir);
    (void)snprintf(ub_bin, sizeof(ub_bin), "%s/ub_trap", gdir);
    CHECK(write_text(ub_src,
                     "#include <stdlib.h>\n"
                     "__attribute__((noinline)) int add_s(int a, int b) { return a + b; }\n"
                     "__attribute__((noinline)) int sub_s(int a, int b) { return a - b; }\n"
                     "int main(int argc, char **argv) {\n"
                     "    if (argc < 2) return (add_s(10, 20) == 30 && sub_s(5, 9) == -4) ? 0 : 1;\n"
                     "    return add_s(2147483647, atoi(argv[1]));\n"
                     "}\n"),
          "write ub_trap.c");
    (void)snprintf(cmd, sizeof(cmd),
                   "%s -O2 -fsanitize=undefined -fsanitize-trap=undefined %s -o %s",
                   zeus, ub_src, ub_bin);
    CHECK(run_cmd(cmd) == 0, "-fsanitize=undefined -fsanitize-trap=undefined compiles and links");
    (void)snprintf(cmd, sizeof(cmd), "%s", ub_bin);
    CHECK(run_cmd(cmd) == 0, "-fsanitize-trap=undefined normal path returns 0");
    (void)snprintf(cmd, sizeof(cmd), "%s 1 >/dev/null 2>&1", ub_bin);
    CHECK(run_cmd(cmd) != 0, "-fsanitize-trap=undefined overflowing add traps");

    /* 4. Safe C cross-TU complete struct layout & -fno-strict-aliasing link-check */
    char tu1[512], tu2[512], tu1o[512], tu2o[512], link_bin[512];
    (void)snprintf(tu1, sizeof(tu1), "%s/tu1.c", gdir);
    (void)snprintf(tu2, sizeof(tu2), "%s/tu2.c", gdir);
    (void)snprintf(tu1o, sizeof(tu1o), "%s/tu1.o", gdir);
    (void)snprintf(tu2o, sizeof(tu2o), "%s/tu2.o", gdir);
    (void)snprintf(link_bin, sizeof(link_bin), "%s/link_out", gdir);

    CHECK(write_text(tu1, "#include <safec.h>\nstruct Pair { int a; int b; };\n"
                          "int sum_pair(const struct Pair *p) { return p->a + p->b; }\n"),
          "write tu1.c");
    CHECK(write_text(tu2, "#include <safec.h>\nstruct Pair { double x; };\n"
                          "extern int sum_pair(const struct Pair *p);\n"
                          "int wrap_pair(const struct Pair *p) { return sum_pair(p); }\n"
                          "int main(void) { struct Pair p = { 1.0 }; return wrap_pair(&p); }\n"),
          "write tu2.c");
    (void)snprintf(cmd, sizeof(cmd), "%s -fsafe-c -c %s -o %s", zeus, tu1, tu1o);
    CHECK(run_cmd(cmd) == 0, "compile tu1.c");
    (void)snprintf(cmd, sizeof(cmd), "%s -fsafe-c -c %s -o %s", zeus, tu2, tu2o);
    CHECK(run_cmd(cmd) == 0, "compile tu2.c");
    (void)snprintf(cmd, sizeof(cmd), "%s %s %s -o %s 2>/dev/null", zeus, tu1o, tu2o, link_bin);
    CHECK(run_cmd(cmd) != 0, "Safe C cross-TU complete struct mismatch fails to link even with sibling export");

    CHECK(write_text(tu1, "#include <safec.h>\nint add_one(int x) { return x + 1; }\n"), "write sa tu1");
    CHECK(write_text(tu2, "#include <safec.h>\nextern int add_one(int x);\n"
                          "int f(float *p) { unsigned int *q = (unsigned int *)p; return (int)*q; }\n"
                          "int main(void) { return add_one(0) - 1; }\n"), "write sa tu2");
    (void)snprintf(cmd, sizeof(cmd), "%s -fsafe-c -c %s -o %s", zeus, tu1, tu1o);
    CHECK(run_cmd(cmd) == 0, "compile strict-aliasing tu1");
    (void)snprintf(cmd, sizeof(cmd), "%s -fsafe-c -fno-strict-aliasing -c %s -o %s", zeus, tu2, tu2o);
    CHECK(run_cmd(cmd) == 0, "compile -fno-strict-aliasing tu2");
    (void)snprintf(cmd, sizeof(cmd), "%s %s %s -o %s 2>/dev/null", zeus, tu1o, tu2o, link_bin);
    CHECK(run_cmd(cmd) != 0, "Safe C strict vs -fno-strict-aliasing TUs fail to link");
}

int main(void) {
    (void)MKDIR_ONE("build");
    const char *dir = "build/test_driver_cli_tmp";
    (void)MKDIR_ONE(dir);

    test_depfiles_and_includes(dir);
    test_response_files(dir);
    test_visibility_and_wl_flags(dir);
    test_thin_archives(dir);
    test_dumpmachine_and_map_flag(dir);
    test_parallel_jobs(dir);
    test_flag_tool_modes_and_collisions(dir);
    test_instrument_functions(dir);
    test_m1_driver_gems(dir);
    test_visibility_exports_and_toolchain_gems(dir);

    if (g_fails != 0) {
        fprintf(stderr, "test_driver_cli: %d FAILURE(S)\n", g_fails);
        return 1;
    }
    printf("test_driver_cli: depfiles (-M/-MM/-MD/-MMD/-MF/-MT/-MQ/-MP), @response (recursive+cycle), "
           "-fvisibility=hidden (Mach-O/ELF), -Wl,..., thin archives, -dumpmachine, -j parallel, "
           "--tool flags + collision immunity, -finstrument-functions ALL PASSED!\n");
    return 0;
}
