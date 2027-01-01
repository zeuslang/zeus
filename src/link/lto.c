#include "link/lto.h"
#include "backend/arm64/arm64_codegen.h"
#include "backend/riscv64/rv64_codegen.h"
#include "backend/x86_64/x86_64_codegen.h"
#include "core/arena.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "ir/ir_bc.h"
#include "opt/opt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * File & Archive Reading + Object LTO IR Section Extraction
 * ========================================================================= */

static bool lto_read_file(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return false; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return false; }
    size_t n = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(n > 0u ? n : 1u);
    if (buf == NULL) { fclose(fp); return false; }
    if (n > 0u && fread(buf, 1u, n, fp) != n) {
        free(buf);
        fclose(fp);
        return false;
    }
    fclose(fp);
    *out_buf = buf;
    *out_len = n;
    return true;
}

typedef struct LtoStrSet {
    ZeusStr *items;
    uint32_t count;
    uint32_t cap;
    uint32_t *htab;
    uint32_t hcap;
} LtoStrSet;

static uint32_t strset_hash_bytes(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static void strset_free(LtoStrSet *s) {
    free(s->items);
    free(s->htab);
    memset(s, 0, sizeof(*s));
}

static bool strset_rehash(LtoStrSet *s, uint32_t new_hcap) {
    uint32_t *nh = (uint32_t *)calloc(new_hcap, sizeof(uint32_t));
    if (nh == NULL) { return false; }
    uint32_t mask = new_hcap - 1u;
    for (uint32_t i = 0u; i < s->count; i++) {
        uint32_t pos = strset_hash_bytes(s->items[i].ptr, s->items[i].len) & mask;
        while (nh[pos] != 0u) { pos = (pos + 1u) & mask; }
        nh[pos] = i + 1u;
    }
    free(s->htab);
    s->htab = nh;
    s->hcap = new_hcap;
    return true;
}

static bool strset_contains(const LtoStrSet *s, const char *name) {
    if (name == NULL || s->count == 0u || s->htab == NULL) { return false; }
    size_t n = strlen(name);
    uint32_t mask = s->hcap - 1u;
    uint32_t pos = strset_hash_bytes(name, n) & mask;
    while (s->htab[pos] != 0u) {
        const ZeusStr *it = &s->items[s->htab[pos] - 1u];
        if (it->len == n && memcmp(it->ptr, name, n) == 0) {
            return true;
        }
        pos = (pos + 1u) & mask;
    }
    return false;
}

static bool strset_add(LtoStrSet *s, ZeusInterner *interner, const char *name, size_t len) {
    if (name == NULL || len == 0u) { return true; }
    ZeusStr sym = zeus_intern_n(interner, name, len);
    if (s->htab != NULL) {
        uint32_t mask = s->hcap - 1u;
        uint32_t pos = strset_hash_bytes(sym.ptr, sym.len) & mask;
        while (s->htab[pos] != 0u) {
            if (s->items[s->htab[pos] - 1u].ptr == sym.ptr) { return true; }
            pos = (pos + 1u) & mask;
        }
    }
    if (s->count >= s->cap) {
        uint32_t nc = s->cap != 0u ? s->cap * 2u : 32u;
        ZeusStr *ni = (ZeusStr *)zeus_realloc_array(s->items, nc, sizeof(ZeusStr));
        if (ni == NULL) { return false; }
        s->items = ni;
        s->cap = nc;
    }
    if (s->hcap == 0u || (s->count + 1u) * 2u > s->hcap) {
        uint32_t nhc = s->hcap != 0u ? s->hcap * 2u : 64u;
        if (!strset_rehash(s, nhc)) { return false; }
    }
    uint32_t idx = s->count++;
    s->items[idx] = sym;
    uint32_t mask = s->hcap - 1u;
    uint32_t pos = strset_hash_bytes(sym.ptr, sym.len) & mask;
    while (s->htab[pos] != 0u) { pos = (pos + 1u) & mask; }
    s->htab[pos] = idx + 1u;
    return true;
}

/* Strip leading '_' on Mach-O Darwin so symbol roots match IR symbol names */
static const char *strip_sym_prefix(const ZeusTarget *target, const char *name, size_t *out_len) {
    size_t len = strlen(name);
    if (target->obj_format == ZEUS_OBJ_MACHO && len > 1u && name[0] == '_') {
        name++;
        len--;
    }
    *out_len = len;
    return name;
}

/* Extract __LLVM,__zeus_ir from a 64-bit Mach-O object buffer */
static bool extract_macho_ir(const uint8_t *buf, size_t len,
                             const uint8_t **out_ir, size_t *out_ir_len,
                             LtoStrSet *undefs, const ZeusTarget *target, ZeusInterner *interner) {
    *out_ir = NULL;
    *out_ir_len = 0u;
    if (len < 32u || zeus_read_le32(buf) != 0xfeedfacfu) { return false; }
    uint32_t ncmds = zeus_read_le32(buf + 16u);
    uint32_t sizeofcmds = zeus_read_le32(buf + 20u);
    if ((size_t)sizeofcmds > len - 32u) { return false; }

    size_t off = 32u;
    size_t cmd_end = 32u + (size_t)sizeofcmds;
    for (uint32_t ci = 0u; ci < ncmds && off + 8u <= cmd_end; ci++) {
        uint32_t cmd = zeus_read_le32(buf + off);
        uint32_t cmdsize = zeus_read_le32(buf + off + 4u);
        if (cmdsize < 8u || cmdsize > cmd_end - off) { break; }
        if (cmd == 0x19u && cmdsize >= 72u) { /* LC_SEGMENT_64 */
            uint32_t nsects = zeus_read_le32(buf + off + 64u);
            size_t soff = off + 72u;
            for (uint32_t si = 0u; si < nsects && soff + 80u <= off + cmdsize; si++, soff += 80u) {
                char sectname[17], segname[17];
                memcpy(sectname, buf + soff, 16u); sectname[16] = '\0';
                memcpy(segname, buf + soff + 16u, 16u); segname[16] = '\0';
                if (strcmp(sectname, ZEUS_LTO_MACHO_SECT) == 0 &&
                    strcmp(segname, ZEUS_LTO_MACHO_SEG) == 0) {
                    uint64_t ssize = zeus_read_le64(buf + soff + 40u);
                    uint32_t sfoff = zeus_read_le32(buf + soff + 48u);
                    if (sfoff <= len && ssize <= len - sfoff) {
                        *out_ir = buf + sfoff;
                        *out_ir_len = (size_t)ssize;
                        return true;
                    }
                    /* Section header exists but truncated/corrupt -> return non-NULL sentinel */
                    *out_ir = buf;
                    *out_ir_len = 1u;
                    return true;
                }
            }
        } else if (cmd == 0x02u && cmdsize >= 24u && undefs != NULL) { /* LC_SYMTAB */
            uint32_t symoff = zeus_read_le32(buf + off + 8u);
            uint32_t nsyms = zeus_read_le32(buf + off + 12u);
            uint32_t stroff = zeus_read_le32(buf + off + 16u);
            uint32_t strsize = zeus_read_le32(buf + off + 20u);
            if (symoff <= len && (uint64_t)nsyms * 16u <= len - symoff &&
                stroff <= len && strsize <= len - stroff) {
                for (uint32_t si = 0u; si < nsyms; si++) {
                    const uint8_t *sym = buf + symoff + (size_t)si * 16u;
                    uint32_t strx = zeus_read_le32(sym);
                    uint8_t ntype = sym[4];
                    if ((ntype & 0x0eu) == 0u && (ntype & 0x01u) != 0u && strx < strsize) {
                        const char *sn = (const char *)(buf + stroff + strx);
                        size_t maxl = strsize - strx;
                        size_t sl = 0u;
                        while (sl < maxl && sn[sl] != '\0') { sl++; }
                        if (sl < maxl && sl > 0u) {
                            size_t pl = 0u;
                            const char *pn = strip_sym_prefix(target, sn, &pl);
                            (void)strset_add(undefs, interner, pn, pl);
                        }
                    }
                }
            }
        }
        off += cmdsize;
    }
    return false;
}

/* Extract .zeus.ir from an ELF64 relocatable object buffer */
static bool extract_elf_ir(const uint8_t *buf, size_t len,
                           const uint8_t **out_ir, size_t *out_ir_len,
                           LtoStrSet *undefs, ZeusInterner *interner) {
    *out_ir = NULL;
    *out_ir_len = 0u;
    if (len < 64u || buf[0] != 0x7fu || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F' ||
        buf[4] != 2u || buf[5] != 1u) {
        return false;
    }
    uint64_t shoff = zeus_read_le64(buf + 40u);
    uint16_t shentsize = zeus_read_le16(buf + 58u);
    uint16_t shnum = zeus_read_le16(buf + 60u);
    uint16_t shstrndx = zeus_read_le16(buf + 62u);
    if (shentsize < 64u || shnum == 0u || shstrndx >= shnum ||
        shoff > len || (uint64_t)shnum * shentsize > len - shoff) {
        return false;
    }
    const uint8_t *shstr_hdr = buf + shoff + (size_t)shstrndx * shentsize;
    uint64_t shstr_off = zeus_read_le64(shstr_hdr + 24u);
    uint64_t shstr_sz = zeus_read_le64(shstr_hdr + 32u);
    if (shstr_off > len || shstr_sz > len - shstr_off) { return false; }

    for (uint16_t si = 0u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        uint32_t sh_name = zeus_read_le32(sh);
        uint32_t sh_type = zeus_read_le32(sh + 4u);
        uint64_t sec_off = zeus_read_le64(sh + 24u);
        uint64_t sec_sz = zeus_read_le64(sh + 32u);
        if (sh_name < shstr_sz) {
            const char *sname = (const char *)(buf + shstr_off + sh_name);
            size_t rem = (size_t)(shstr_sz - sh_name);
            size_t sl = 0u;
            while (sl < rem && sname[sl] != '\0') { sl++; }
            if (sl < rem && strcmp(sname, ZEUS_LTO_ELF_SECT) == 0) {
                if (sec_off <= len && sec_sz <= len - sec_off) {
                    *out_ir = buf + sec_off;
                    *out_ir_len = (size_t)sec_sz;
                    return true;
                }
                *out_ir = buf;
                *out_ir_len = 1u;
                return true;
            }
        }
        if (sh_type == 2u && undefs != NULL && sec_off <= len && sec_sz <= len - sec_off) {
            uint32_t str_sh = zeus_read_le32(sh + 40u);
            if (str_sh < shnum) {
                const uint8_t *st_hdr = buf + shoff + (size_t)str_sh * shentsize;
                uint64_t st_off = zeus_read_le64(st_hdr + 24u);
                uint64_t st_sz = zeus_read_le64(st_hdr + 32u);
                if (st_off <= len && st_sz <= len - st_off) {
                    size_t nsyms = (size_t)(sec_sz / 24u);
                    for (size_t k = 1u; k < nsyms; k++) {
                        const uint8_t *sym = buf + sec_off + k * 24u;
                        uint32_t st_name = zeus_read_le32(sym);
                        uint8_t st_info = sym[4];
                        uint16_t st_shndx = zeus_read_le16(sym + 6u);
                        if (st_shndx == 0u && (st_info >> 4) != 0u && st_name < st_sz) {
                            const char *sn = (const char *)(buf + st_off + st_name);
                            size_t rem2 = (size_t)(st_sz - st_name);
                            size_t sl2 = 0u;
                            while (sl2 < rem2 && sn[sl2] != '\0') { sl2++; }
                            if (sl2 < rem2 && sl2 > 0u) {
                                (void)strset_add(undefs, interner, sn, sl2);
                            }
                        }
                    }
                }
            }
        }
    }
    return false;
}

/* Extract .zeusir from a COFF64 object buffer */
static bool extract_coff_ir(const uint8_t *buf, size_t len,
                            const uint8_t **out_ir, size_t *out_ir_len,
                            LtoStrSet *undefs, ZeusInterner *interner) {
    *out_ir = NULL;
    *out_ir_len = 0u;
    if (len < 20u) { return false; }
    uint16_t mach = zeus_read_le16(buf);
    if (mach != 0xaa64u && mach != 0x8664u) { return false; }
    uint16_t nsecs = zeus_read_le16(buf + 2u);
    uint32_t sym_off = zeus_read_le32(buf + 8u);
    uint32_t nsyms = zeus_read_le32(buf + 12u);
    uint16_t opt_sz = zeus_read_le16(buf + 16u);
    size_t sec_off = 20u + (size_t)opt_sz;
    if (sec_off > len || (uint64_t)nsecs * 40u > len - sec_off) { return false; }

    for (uint16_t si = 0u; si < nsecs; si++) {
        const uint8_t *sh = buf + sec_off + (size_t)si * 40u;
        char sname[9];
        memcpy(sname, sh, 8u);
        sname[8] = '\0';
        if (strcmp(sname, ZEUS_LTO_COFF_SECT) == 0) {
            uint32_t raw_sz = zeus_read_le32(sh + 16u);
            uint32_t raw_ptr = zeus_read_le32(sh + 20u);
            if (raw_ptr <= len && raw_sz <= len - raw_ptr) {
                *out_ir = buf + raw_ptr;
                *out_ir_len = raw_sz;
                return true;
            }
            *out_ir = buf;
            *out_ir_len = 1u;
            return true;
        }
    }
    if (undefs != NULL && sym_off > 0u && sym_off <= len &&
        (uint64_t)nsyms * 18u <= len - sym_off) {
        size_t str_off = (size_t)sym_off + (size_t)nsyms * 18u;
        uint32_t str_sz = (str_off + 4u <= len) ? zeus_read_le32(buf + str_off) : 0u;
        if (str_sz > len - str_off) { str_sz = (uint32_t)(len - str_off); }
        for (uint32_t si = 0u; si < nsyms; si++) {
            const uint8_t *sym = buf + sym_off + (size_t)si * 18u;
            int16_t sec_num = (int16_t)zeus_read_le16(sym + 12u);
            uint8_t sclass = sym[16];
            uint8_t naux = sym[17];
            if (sec_num == 0 && sclass == 2u) {
                char short_nm[9];
                const char *sn = NULL;
                size_t sl = 0u;
                if (zeus_read_le32(sym) == 0u) {
                    uint32_t off2 = zeus_read_le32(sym + 4u);
                    if (off2 < str_sz) {
                        sn = (const char *)(buf + str_off + off2);
                        size_t rem = str_sz - off2;
                        while (sl < rem && sn[sl] != '\0') { sl++; }
                        if (sl == rem) { sn = NULL; }
                    }
                } else {
                    memcpy(short_nm, sym, 8u);
                    short_nm[8] = '\0';
                    sn = short_nm;
                    sl = strlen(short_nm);
                }
                if (sn != NULL && sl > 0u) {
                    (void)strset_add(undefs, interner, sn, sl);
                }
            }
            si += naux;
        }
    }
    return false;
}

static bool extract_obj_ir(const ZeusTarget *target, const uint8_t *buf, size_t len,
                           const uint8_t **out_ir, size_t *out_ir_len,
                           LtoStrSet *undefs, ZeusInterner *interner) {
    if (target->obj_format == ZEUS_OBJ_MACHO) {
        return extract_macho_ir(buf, len, out_ir, out_ir_len, undefs, target, interner);
    }
    if (target->obj_format == ZEUS_OBJ_ELF) {
        return extract_elf_ir(buf, len, out_ir, out_ir_len, undefs, interner);
    }
    if (target->obj_format == ZEUS_OBJ_COFF) {
        return extract_coff_ir(buf, len, out_ir, out_ir_len, undefs, interner);
    }
    return false;
}

static size_t parse_dec_u64(const uint8_t *p, size_t n) {
    size_t v = 0u;
    for (size_t i = 0u; i < n; i++) {
        if (p[i] == ' ' || p[i] == '\0') { break; }
        if (p[i] < '0' || p[i] > '9') { return 0u; }
        v = v * 10u + (size_t)(p[i] - '0');
    }
    return v;
}

typedef struct LtoIrSlice {
    uint8_t *owned_buf; /* non-NULL if allocated separately */
    const uint8_t *ptr;
    size_t len;
    bool from_archive;
} LtoIrSlice;

static bool collect_archive_lto_slices(const ZeusTarget *target, const char *ar_path,
                                       const uint8_t *buf, size_t len,
                                       LtoIrSlice **slices, size_t *slice_cnt, size_t *slice_cap,
                                       bool *out_has_lto, bool *out_has_native,
                                       LtoStrSet *undefs, ZeusInterner *interner) {
    bool is_thin = (len >= 8u && memcmp(buf, "!<thin>\n", 8u) == 0);
    if (!is_thin && (len < 8u || memcmp(buf, "!<arch>\n", 8u) != 0)) {
        return false;
    }
    const uint8_t *gnu_long = NULL;
    size_t gnu_long_len = 0u;
    size_t pos = 8u;

    /* Extract directory of archive for resolving thin-archive relative member paths */
    char ar_dir[1024];
    ar_dir[0] = '\0';
    if (is_thin && ar_path != NULL) {
        const char *sl = strrchr(ar_path, '/');
        if (sl != NULL) {
            size_t dl = (size_t)(sl - ar_path);
            if (dl >= sizeof(ar_dir)) { dl = sizeof(ar_dir) - 1u; }
            memcpy(ar_dir, ar_path, dl);
            ar_dir[dl] = '\0';
        }
    }

    while (pos + 60u <= len) {
        const uint8_t *hdr = buf + pos;
        if (hdr[58] != '`' || hdr[59] != '\n') { break; }
        size_t msize = parse_dec_u64(hdr + 48u, 10u);
        size_t data_off = pos + 60u;

        char mname[256];
        size_t mname_len = 0u;
        size_t bsd_ext_len = 0u;
        if (memcmp(hdr, "#1/", 3u) == 0) {
            bsd_ext_len = parse_dec_u64(hdr + 3u, 13u);
            if (!is_thin && bsd_ext_len <= msize && data_off + bsd_ext_len <= len) {
                size_t cl = bsd_ext_len < sizeof(mname) - 1u ? bsd_ext_len : sizeof(mname) - 1u;
                memcpy(mname, buf + data_off, cl);
                mname[cl] = '\0';
                while (cl > 0u && mname[cl - 1u] == '\0') { cl--; }
                mname_len = cl;
            }
        } else if (hdr[0] == '/' && hdr[1] == '/' && hdr[2] == ' ') {
            if (data_off + msize <= len) {
                gnu_long = buf + data_off;
                gnu_long_len = msize;
            }
            pos = data_off + msize + (msize & 1u);
            continue;
        } else if (hdr[0] == '/' && hdr[1] >= '0' && hdr[1] <= '9') {
            size_t loff = parse_dec_u64(hdr + 1u, 15u);
            if (gnu_long != NULL && loff < gnu_long_len) {
                size_t cl = 0u;
                while (loff + cl < gnu_long_len && cl < sizeof(mname) - 1u &&
                       gnu_long[loff + cl] != '\n' && gnu_long[loff + cl] != '\0') {
                    mname[cl] = (char)gnu_long[loff + cl];
                    cl++;
                }
                if (cl > 0u && mname[cl - 1u] == '/') { cl--; }
                mname[cl] = '\0';
                mname_len = cl;
            }
        } else {
            size_t cl = 16u;
            while (cl > 0u && hdr[cl - 1u] == ' ') { cl--; }
            if (cl > 0u && hdr[cl - 1u] == '/') { cl--; }
            memcpy(mname, hdr, cl);
            mname[cl] = '\0';
            mname_len = cl;
        }

        /* Skip archive symbol tables */
        bool is_symtab = (mname_len == 0u ||
                          strcmp(mname, "/") == 0 ||
                          strcmp(mname, "/SYM64/") == 0 ||
                          strcmp(mname, "__.SYMDEF") == 0 ||
                          strcmp(mname, "__.SYMDEF SORTED") == 0);
        if (is_symtab) {
            if (data_off + msize > len) { break; }
            pos = data_off + msize + (msize & 1u);
            continue;
        }

        uint8_t *thin_buf = NULL;
        const uint8_t *mdata = NULL;
        size_t mlen = 0u;
        if (is_thin) {
            char fullp[1536];
            if (mname[0] == '/' || ar_dir[0] == '\0') {
                snprintf(fullp, sizeof(fullp), "%s", mname);
            } else {
                snprintf(fullp, sizeof(fullp), "%s/%s", ar_dir, mname);
            }
            if (lto_read_file(fullp, &thin_buf, &mlen)) {
                mdata = thin_buf;
            }
            pos = data_off; /* thin archives store no member body inline */
        } else {
            if (data_off + msize > len || bsd_ext_len > msize) { break; }
            mdata = buf + data_off + bsd_ext_len;
            mlen = msize - bsd_ext_len;
            pos = data_off + msize + (msize & 1u);
        }

        if (mdata != NULL && mlen > 0u) {
            const uint8_t *ir_ptr = NULL;
            size_t ir_len = 0u;
            if (extract_obj_ir(target, mdata, mlen, &ir_ptr, &ir_len, NULL, interner)) {
                *out_has_lto = true;
                if (*slice_cnt >= *slice_cap) {
                    size_t nc = *slice_cap != 0u ? *slice_cap * 2u : 16u;
                    LtoIrSlice *ns = (LtoIrSlice *)zeus_realloc_array(*slices, nc, sizeof(LtoIrSlice));
                    if (ns == NULL) { free(thin_buf); return false; }
                    *slices = ns;
                    *slice_cap = nc;
                }
                uint8_t *copy = (uint8_t *)malloc(ir_len > 0u ? ir_len : 1u);
                if (copy == NULL) { free(thin_buf); return false; }
                if (ir_len > 0u) { memcpy(copy, ir_ptr, ir_len); }
                (*slices)[*slice_cnt].owned_buf = copy;
                (*slices)[*slice_cnt].ptr = copy;
                (*slices)[*slice_cnt].len = ir_len;
                (*slices)[*slice_cnt].from_archive = true;
                (*slice_cnt)++;
            } else {
                *out_has_native = true;
                (void)extract_obj_ir(target, mdata, mlen, &ir_ptr, &ir_len, undefs, interner);
            }
        }
        free(thin_buf);
    }
    return true;
}

/* =========================================================================
 * Cross-TU IR Module Merger (Static Symbol Disambiguation + Decl Deduplication)
 * ========================================================================= */

typedef struct SymRename {
    ZeusStr old_name;
    ZeusStr new_name;
} SymRename;

static ZeusStr lookup_rename(const SymRename *ren, uint32_t cnt, ZeusStr s) {
    if (s.ptr == NULL) { return s; }
    for (uint32_t i = 0u; i < cnt; i++) {
        if (ren[i].old_name.ptr == s.ptr) { return ren[i].new_name; }
    }
    return s;
}

static ZeusStr make_lto_static_name(ZeusInterner *interner, uint32_t tu_idx, ZeusStr orig) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "__zeus_lto_%u_%.*s",
                     tu_idx, (int)(orig.len < 440u ? orig.len : 440u), orig.ptr);
    if (n < 0) { return orig; }
    return zeus_intern_n(interner, buf, (size_t)n);
}

static void lto_disambiguate_tu(ZeusIrModule *tu, uint32_t tu_idx, ZeusInterner *interner) {
    uint32_t blk_sym_cnt = 0u;
    for (ZeusIrFunc *f = tu->funcs; f != NULL; f = f->next) {
        if (!f->is_defined) { continue; }
        for (uint32_t bi = 0u; bi < f->block_count; bi++) {
            if (f->blocks[bi].addr_sym.ptr != NULL) { blk_sym_cnt++; }
        }
    }
    uint64_t cap64 = (uint64_t)tu->func_count + (uint64_t)tu->rodata_count +
                     (uint64_t)tu->global_count + (uint64_t)blk_sym_cnt + 16u;
    if (cap64 > UINT32_MAX) { return; }
    uint32_t cap = (uint32_t)cap64;
    SymRename *ren = (SymRename *)calloc(cap, sizeof(SymRename));
    uint32_t rcnt = 0u;
    if (ren == NULL) { return; }

    for (ZeusIrData *d = tu->rodata; d != NULL; d = d->next) {
        if (d->is_defined && d->is_static && rcnt < cap) {
            ZeusStr nn = make_lto_static_name(interner, tu_idx, d->name);
            ren[rcnt].old_name = d->name;
            ren[rcnt].new_name = nn;
            rcnt++;
            d->name = nn;
        }
    }
    for (ZeusIrData *d = tu->globals; d != NULL; d = d->next) {
        if (d->is_defined && d->is_static && rcnt < cap) {
            ZeusStr nn = make_lto_static_name(interner, tu_idx, d->name);
            ren[rcnt].old_name = d->name;
            ren[rcnt].new_name = nn;
            rcnt++;
            d->name = nn;
        }
    }
    for (ZeusIrFunc *f = tu->funcs; f != NULL; f = f->next) {
        if (f->is_defined && f->is_static && rcnt < cap) {
            ZeusStr nn = make_lto_static_name(interner, tu_idx, f->name);
            ren[rcnt].old_name = f->name;
            ren[rcnt].new_name = nn;
            rcnt++;
            f->name = nn;
        }
        if (f->is_defined) {
            for (uint32_t bi = 0u; bi < f->block_count; bi++) {
                if (f->blocks[bi].addr_sym.ptr != NULL && rcnt < cap) {
                    ZeusStr old_s = f->blocks[bi].addr_sym;
                    ZeusStr nn = make_lto_static_name(interner, tu_idx, old_s);
                    ren[rcnt].old_name = old_s;
                    ren[rcnt].new_name = nn;
                    rcnt++;
                    f->blocks[bi].addr_sym = nn;
                }
            }
        }
    }
    /* Rewrite all symbol references inside this TU */
    if (rcnt > 0u) {
        for (ZeusIrData *d = tu->rodata; d != NULL; d = d->next) {
            for (ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                r->sym = lookup_rename(ren, rcnt, r->sym);
            }
        }
        for (ZeusIrData *d = tu->globals; d != NULL; d = d->next) {
            for (ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                r->sym = lookup_rename(ren, rcnt, r->sym);
            }
        }
        for (ZeusIrFunc *f = tu->funcs; f != NULL; f = f->next) {
            if (!f->is_defined) { continue; }
            for (uint32_t ii = 0u; ii < f->inst_count; ii++) {
                ZeusIrInst *ins = &f->insts[ii];
                ZeusIrOp op = (ZeusIrOp)ins->op;
                if (op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR ||
                    op == IR_CALL || op == IR_BLOCK_ADDR) {
                    ins->sym = lookup_rename(ren, rcnt, ins->sym);
                }
            }
        }
    }
    free(ren);
}

static ZeusIrFunc *find_ir_func(ZeusIrModule *mod, ZeusStr name) {
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_static && f->name.ptr == name.ptr) { return f; }
    }
    return NULL;
}

static ZeusIrData *find_ir_global(ZeusIrModule *mod, ZeusStr name) {
    for (ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (!d->is_static && d->name.ptr == name.ptr) { return d; }
    }
    return NULL;
}

static bool lto_merge_into(ZeusIrModule *dst, ZeusIrModule *src, ZeusDiagList *diags) {
    bool ok = true;
    if (dst->src_filename == NULL && src->src_filename != NULL) {
        dst->src_filename = src->src_filename;
    }
    dst->target_features |= src->target_features;
    dst->emit_debug_info = dst->emit_debug_info || src->emit_debug_info;

    /* Append rodata (static names already disambiguated) */
    for (ZeusIrData *d = src->rodata; d != NULL;) {
        ZeusIrData *nxt = d->next;
        d->next = NULL;
        if (dst->rodata_tail == NULL) { dst->rodata = d; }
        else { dst->rodata_tail->next = d; }
        dst->rodata_tail = d;
        dst->rodata_count++;
        d = nxt;
    }
    src->rodata = src->rodata_tail = NULL;
    src->rodata_count = 0u;

    /* Merge globals: prefer defined over extern decl, strong over weak, reject duplicate strong */
    for (ZeusIrData *d = src->globals; d != NULL;) {
        ZeusIrData *nxt = d->next;
        d->next = NULL;
        ZeusIrData *ex = (!d->is_static) ? find_ir_global(dst, d->name) : NULL;
        if (ex != NULL) {
            if (ex->is_defined && !ex->is_weak && d->is_defined && !d->is_weak) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {"<lto>", 0u, 0u, 0u, 0u};
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "lto: duplicate symbol '%s'",
                                   d->name.ptr != NULL ? d->name.ptr : "");
                }
                ok = false;
            } else if ((!ex->is_defined && d->is_defined) ||
                       (ex->is_defined && ex->is_weak && d->is_defined && !d->is_weak)) {
                ZeusIrData *saved_next = ex->next;
                *ex = *d;
                ex->next = saved_next;
            }
        } else {
            if (dst->globals_tail == NULL) { dst->globals = d; }
            else { dst->globals_tail->next = d; }
            dst->globals_tail = d;
            dst->global_count++;
        }
        d = nxt;
    }
    src->globals = src->globals_tail = NULL;
    src->global_count = 0u;

    /* Merge functions: prefer defined over decl, strong over weak, reject duplicate strong */
    for (ZeusIrFunc *f = src->funcs; f != NULL;) {
        ZeusIrFunc *nxt = f->next;
        f->next = NULL;
        ZeusIrFunc *ex = (!f->is_static) ? find_ir_func(dst, f->name) : NULL;
        if (ex != NULL) {
            if (ex->is_defined && !ex->is_weak && f->is_defined && !f->is_weak) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {"<lto>", 0u, 0u, 0u, 0u};
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "lto: duplicate symbol '%s'",
                                   f->name.ptr != NULL ? f->name.ptr : "");
                }
                free(f->blocks);
                free(f->insts);
                free(f->inst_lines);
                free(f->trap_infos);
                free(f->arg_pool);
                f->blocks = NULL; f->insts = NULL; f->inst_lines = NULL; f->trap_infos = NULL; f->arg_pool = NULL;
                ok = false;
            } else if ((!ex->is_defined && f->is_defined) ||
                       (ex->is_defined && ex->is_weak && f->is_defined && !f->is_weak)) {
                free(ex->blocks);
                free(ex->insts);
                free(ex->inst_lines);
                free(ex->trap_infos);
                free(ex->arg_pool);
                ZeusIrFunc *saved_next = ex->next;
                *ex = *f;
                ex->next = saved_next;
            } else {
                free(f->blocks);
                free(f->insts);
                free(f->inst_lines);
                free(f->trap_infos);
                free(f->arg_pool);
                f->blocks = NULL; f->insts = NULL; f->inst_lines = NULL; f->trap_infos = NULL; f->arg_pool = NULL;
            }
        } else {
            if (dst->funcs_tail == NULL) { dst->funcs = f; }
            else { dst->funcs_tail->next = f; }
            dst->funcs_tail = f;
            dst->func_count++;
        }
        f = nxt;
    }
    src->funcs = src->funcs_tail = NULL;
    src->func_count = 0u;
    return ok;
}

/* =========================================================================
 * Whole-Program ThinLTO Passes:
 *   1. Internalization (non-root globals & functions -> is_static)
 *   2. Devirtualization (constant-target indirect calls & immutable static fnptrs -> direct calls)
 *   3. IPCP (interprocedural constant propagation across all call sites of static functions)
 *   4. Dead static global & rodata elimination
 * ========================================================================= */

static bool is_linker_root_name(const char *name) {
    if (name == NULL) { return false; }
    return strcmp(name, "main") == 0 ||
           strcmp(name, "_start") == 0 ||
           strcmp(name, "WinMain") == 0 ||
           strcmp(name, "wWinMain") == 0 ||
           strcmp(name, "DllMain") == 0;
}

static void lto_internalize(ZeusIrModule *mod, bool is_shared, const LtoStrSet *external_refs) {
    if (is_shared) { return; } /* Shared libraries must keep non-static symbols exported */
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined || f->is_static) { continue; }
        if (is_linker_root_name(f->name.ptr) || f->is_constructor || f->is_destructor ||
            strset_contains(external_refs, f->name.ptr)) {
            continue;
        }
        f->is_static = true;
    }
    for (ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (!d->is_defined || d->is_static) { continue; }
        if (strset_contains(external_refs, d->name.ptr)) { continue; }
        d->is_static = true;
    }
}

typedef struct LtoFnMapEntry {
    const char *name_ptr;
    const ZeusIrFunc *fn;
} LtoFnMapEntry;

typedef struct LtoFnPtrCand {
    const char *name_ptr;
    ZeusStr target;
    bool escaped;
} LtoFnPtrCand;

static size_t lto_next_pow2(size_t n) {
    size_t cap = 16u;
    while (cap < n && cap <= (SIZE_MAX >> 1)) {
        cap <<= 1;
    }
    return cap;
}

static const ZeusIrFunc *lto_fnmap_find(const LtoFnMapEntry *tab, size_t mask, ZeusStr key) {
    if (key.ptr == NULL) { return NULL; }
    size_t idx = (size_t)key.hash & mask;
    for (;;) {
        const char *k = tab[idx].name_ptr;
        if (k == NULL) { return NULL; }
        if (k == key.ptr) { return tab[idx].fn; }
        idx = (idx + 1u) & mask;
    }
}

static LtoFnPtrCand *lto_cand_find(LtoFnPtrCand *tab, size_t mask, ZeusStr key) {
    if (key.ptr == NULL) { return NULL; }
    size_t idx = (size_t)key.hash & mask;
    for (;;) {
        const char *k = tab[idx].name_ptr;
        if (k == NULL) { return NULL; }
        if (k == key.ptr) { return &tab[idx]; }
        idx = (idx + 1u) & mask;
    }
}

static void lto_cand_insert(LtoFnPtrCand *tab, size_t mask, ZeusStr name, ZeusStr target) {
    size_t idx = (size_t)name.hash & mask;
    for (;;) {
        if (tab[idx].name_ptr == NULL) {
            tab[idx].name_ptr = name.ptr;
            tab[idx].target = target;
            tab[idx].escaped = false;
            return;
        }
        if (tab[idx].name_ptr == name.ptr) {
            tab[idx].escaped = true;
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

static void lto_mark_val_escaped(LtoFnPtrCand *cand_tab, size_t cand_mask,
                                 const ZeusIrFunc *f, uint32_t val_id) {
    if (val_id >= f->inst_count) { return; }
    const ZeusIrInst *vi = &f->insts[val_id];
    if ((vi->op == IR_GLOBAL_ADDR || vi->op == IR_SYM_ADDR) && vi->sym.ptr != NULL) {
        LtoFnPtrCand *c = lto_cand_find(cand_tab, cand_mask, vi->sym);
        if (c != NULL) {
            c->escaped = true;
        }
    }
}

static bool lto_devirtualize(ZeusIrModule *mod) {
    /* 1. Index all defined functions in O(F) */
    size_t fn_cap = lto_next_pow2((size_t)mod->func_count * 2u + 8u);
    LtoFnMapEntry *fn_tab = (LtoFnMapEntry *)calloc(fn_cap, sizeof(LtoFnMapEntry));
    if (fn_tab == NULL) { return false; }
    size_t fn_mask = fn_cap - 1u;
    for (const ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined || f->name.ptr == NULL) { continue; }
        size_t idx = (size_t)f->name.hash & fn_mask;
        while (fn_tab[idx].name_ptr != NULL && fn_tab[idx].name_ptr != f->name.ptr) {
            idx = (idx + 1u) & fn_mask;
        }
        fn_tab[idx].name_ptr = f->name.ptr;
        fn_tab[idx].fn = f;
    }

    /* 2. Collect candidate static single-fnptr globals & rodata in O(D) */
    size_t max_data = (size_t)mod->global_count + (size_t)mod->rodata_count;
    LtoFnPtrCand *cand_tab = NULL;
    size_t cand_mask = 0u;
    size_t cand_count = 0u;
    if (max_data > 0u) {
        size_t cand_cap = lto_next_pow2(max_data * 2u + 8u);
        cand_tab = (LtoFnPtrCand *)calloc(cand_cap, sizeof(LtoFnPtrCand));
        if (cand_tab != NULL) {
            cand_mask = cand_cap - 1u;
            for (int pass = 0; pass < 2; pass++) {
                const ZeusIrData *head = (pass == 0) ? mod->globals : mod->rodata;
                for (const ZeusIrData *gd = head; gd != NULL; gd = gd->next) {
                    if (!gd->is_defined || !gd->is_static || gd->is_tls ||
                        gd->name.ptr == NULL ||
                        gd->relocs == NULL || gd->relocs->next != NULL ||
                        gd->relocs->offset != 0u || gd->relocs->addend != 0) {
                        continue;
                    }
                    if (lto_fnmap_find(fn_tab, fn_mask, gd->relocs->sym) != NULL) {
                        lto_cand_insert(cand_tab, cand_mask, gd->name, gd->relocs->sym);
                        cand_count++;
                    }
                }
            }
        }
    }

    /* 3. Single linear O(N) escape/store/volatile-load scan across all data relocs & functions */
    if (cand_count > 0u) {
        for (int pass = 0; pass < 2; pass++) {
            const ZeusIrData *head = (pass == 0) ? mod->globals : mod->rodata;
            for (const ZeusIrData *d = head; d != NULL; d = d->next) {
                for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                    LtoFnPtrCand *c = lto_cand_find(cand_tab, cand_mask, r->sym);
                    if (c != NULL) { c->escaped = true; }
                }
            }
        }
        for (const ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
            if (!f->is_defined) { continue; }
            for (uint32_t b = 0u; b < f->block_count; b++) {
                for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = f->insts[cur].next_inst) {
                    const ZeusIrInst *ui = &f->insts[cur];
                    ZeusIrOp op = (ZeusIrOp)ui->op;
                    if (op == IR_LOAD) {
                        /* Only non-volatile IR_PTR loads keep a fnptr global immutable */
                        if (ui->type != IR_PTR || ui->is_volatile) {
                            lto_mark_val_escaped(cand_tab, cand_mask, f, ui->a);
                        }
                    } else if (op == IR_PHI) {
                        for (uint32_t k = 0u; k < ui->arg_count; k += 2u) {
                            lto_mark_val_escaped(cand_tab, cand_mask, f,
                                                 f->arg_pool[ui->arg_start + k + 1u]);
                        }
                    } else if (op == IR_CALL) {
                        if (ui->sym.ptr == NULL) {
                            lto_mark_val_escaped(cand_tab, cand_mask, f, ui->a);
                        }
                        if (ui->call_ret_ptr != ZEUS_IR_NONE) {
                            lto_mark_val_escaped(cand_tab, cand_mask, f, ui->call_ret_ptr);
                        }
                        for (uint32_t k = 0u; k < ui->arg_count; k++) {
                            lto_mark_val_escaped(cand_tab, cand_mask, f,
                                                 f->arg_pool[ui->arg_start + k]);
                        }
                    } else if (op == IR_BR || op == IR_SWITCH ||
                               op == IR_INDIRECT_BR || op == IR_RET) {
                        lto_mark_val_escaped(cand_tab, cand_mask, f, ui->a);
                    } else if (op != IR_JMP && op != IR_ALLOCA && op != IR_ARG &&
                               op != IR_CONST_I && op != IR_CONST_F &&
                               op != IR_SYM_ADDR && op != IR_GLOBAL_ADDR &&
                               op != IR_TLS_ADDR && op != IR_BLOCK_ADDR &&
                               op != IR_FRAME_ADDR && op != IR_SRET_PTR && op != IR_FENCE &&
                               op != IR_NOP && op != IR_UNREACHABLE && op != IR_TRAP) {
                        lto_mark_val_escaped(cand_tab, cand_mask, f, ui->a);
                        lto_mark_val_escaped(cand_tab, cand_mask, f, ui->b);
                        lto_mark_val_escaped(cand_tab, cand_mask, f, ui->c);
                    }
                }
            }
        }
    }

    /* 4. Rewrite immutable fnptr loads & constant-target indirect calls in O(N) */
    bool changed = false;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined) { continue; }
        for (uint32_t b = 0u; b < f->block_count; b++) {
            for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = f->insts[cur].next_inst) {
                ZeusIrInst *ins = &f->insts[cur];
                /* 1. Replace loads of immutable static fnptr globals with IR_SYM_ADDR @target */
                if (cand_count > 0u && ins->op == IR_LOAD && ins->type == IR_PTR &&
                    !ins->is_volatile && ins->a < f->inst_count) {
                    const ZeusIrInst *ai = &f->insts[ins->a];
                    if ((ai->op == IR_GLOBAL_ADDR || ai->op == IR_SYM_ADDR) && ai->sym.ptr != NULL) {
                        const LtoFnPtrCand *c = lto_cand_find(cand_tab, cand_mask, ai->sym);
                        if (c != NULL && !c->escaped && c->target.ptr != NULL) {
                            ins->op = IR_SYM_ADDR;
                            ins->a = ZEUS_IR_NONE;
                            ins->b = ZEUS_IR_NONE;
                            ins->c = ZEUS_IR_NONE;
                            ins->sym = c->target;
                            changed = true;
                        }
                    }
                }
                /* 2. Replace indirect calls of known IR_SYM_ADDR @target with direct calls */
                if (ins->op == IR_CALL && ins->sym.ptr == NULL && ins->a < f->inst_count) {
                    uint32_t cal = ins->a;
                    uint32_t steps = 0u;
                    while (cal < f->inst_count && f->insts[cal].op == IR_COPY &&
                           f->insts[cal].a < f->inst_count && steps < f->inst_count) {
                        cal = f->insts[cal].a;
                        steps++;
                    }
                    if (cal < f->inst_count && f->insts[cal].op == IR_SYM_ADDR &&
                        f->insts[cal].sym.ptr != NULL) {
                        /* Only devirtualize when callee exists and param count/type matches */
                        const ZeusIrFunc *callee = lto_fnmap_find(fn_tab, fn_mask, f->insts[cal].sym);
                        if (callee != NULL && callee->is_defined &&
                            !callee->is_variadic && ins->call != NULL && !ins->call->is_variadic &&
                            callee->param_count == ins->arg_count &&
                            callee->ret_type == (ZeusIrType)ins->type) {
                            ins->sym = callee->name;
                            ins->a = ZEUS_IR_NONE;
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    free(cand_tab);
    free(fn_tab);
    return changed;
}

static bool lto_ipcp(ZeusIrModule *mod) {
    bool changed = false;
    for (ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined || !fn->is_static || fn->is_variadic ||
            fn->param_count == 0u || fn->param_count > 16u ||
            fn->is_constructor || fn->is_destructor) {
            continue;
        }
        /* Reject if address of fn is ever taken in data relocs or IR_SYM_ADDR */
        bool addr_taken = false;
        for (const ZeusIrData *d = mod->globals; d != NULL && !addr_taken; d = d->next) {
            for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                if (r->sym.ptr == fn->name.ptr) { addr_taken = true; break; }
            }
        }
        for (const ZeusIrData *d = mod->rodata; d != NULL && !addr_taken; d = d->next) {
            for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                if (r->sym.ptr == fn->name.ptr) { addr_taken = true; break; }
            }
        }
        if (addr_taken) { continue; }

        uint8_t p_state[16]; /* 0=unseen, 1=const, 2=varying */
        uint8_t p_op[16];
        uint64_t p_bits[16];
        memset(p_state, 0, sizeof(p_state));
        memset(p_op, 0, sizeof(p_op));
        memset(p_bits, 0, sizeof(p_bits));
        uint32_t call_sites = 0u;

        for (const ZeusIrFunc *cf = mod->funcs; cf != NULL && !addr_taken; cf = cf->next) {
            if (!cf->is_defined) { continue; }
            for (uint32_t b = 0u; b < cf->block_count && !addr_taken; b++) {
                for (uint32_t cur = cf->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = cf->insts[cur].next_inst) {
                    const ZeusIrInst *ins = &cf->insts[cur];
                    if ((ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR) &&
                        ins->sym.ptr == fn->name.ptr) {
                        addr_taken = true;
                        break;
                    }
                    if (ins->op == IR_CALL && ins->sym.ptr == fn->name.ptr) {
                        if (ins->arg_count != fn->param_count) {
                            addr_taken = true;
                            break;
                        }
                        call_sites++;
                        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                            if (p_state[pi] == 2u) { continue; }
                            if (fn->param_abis[pi].kind != ABI_SCALAR) {
                                p_state[pi] = 2u;
                                continue;
                            }
                            uint32_t av = cf->arg_pool[ins->arg_start + pi];
                            if (av >= cf->inst_count) { p_state[pi] = 2u; continue; }
                            const ZeusIrInst *ai = &cf->insts[av];
                            if ((ai->op == IR_CONST_I || ai->op == IR_CONST_F) &&
                                (ZeusIrType)ai->type == fn->param_types[pi]) {
                                uint64_t bits = ai->imm_u64;
                                if (ai->op == IR_CONST_F) { memcpy(&bits, &ai->imm_f64, 8u); }
                                if (p_state[pi] == 0u) {
                                    p_state[pi] = 1u;
                                    p_op[pi] = ai->op;
                                    p_bits[pi] = bits;
                                } else if (p_op[pi] != ai->op || p_bits[pi] != bits) {
                                    p_state[pi] = 2u;
                                }
                            } else {
                                p_state[pi] = 2u;
                            }
                        }
                    }
                }
            }
        }
        if (addr_taken || call_sites == 0u) { continue; }

        /* Substitute constant IR_ARG #pi inside fn directly with IR_CONST_I/IR_CONST_F */
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ARG && ins->imm_u64 < fn->param_count) {
                uint32_t pi = (uint32_t)ins->imm_u64;
                if (p_state[pi] == 1u) {
                    ins->op = p_op[pi];
                    ins->a = ZEUS_IR_NONE;
                    ins->b = ZEUS_IR_NONE;
                    ins->c = ZEUS_IR_NONE;
                    if (p_op[pi] == IR_CONST_F) {
                        memcpy(&ins->imm_f64, &p_bits[pi], sizeof(ins->imm_f64));
                        ins->imm_u64 = (ins->type == IR_F32)
                                           ? (uint64_t)zeus_f32_to_u32((float)ins->imm_f64)
                                           : p_bits[pi];
                    } else {
                        ins->imm_u64 = p_bits[pi];
                    }
                    changed = true;
                }
            }
        }
    }
    return changed;
}

static void lto_dead_data_elim(ZeusIrModule *mod, ZeusInterner *interner) {
    /* Mark all symbols referenced by any live defined function or non-static data item */
    LtoStrSet live;
    memset(&live, 0, sizeof(live));
    for (const ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined) { continue; }
        for (uint32_t b = 0u; b < f->block_count; b++) {
            for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = f->insts[cur].next_inst) {
                const ZeusIrInst *ins = &f->insts[cur];
                if ((ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR ||
                     ins->op == IR_TLS_ADDR) && ins->sym.ptr != NULL) {
                    (void)strset_add(&live, interner, ins->sym.ptr, ins->sym.len);
                }
            }
        }
    }
    for (const ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (d->is_defined && !d->is_static) {
            (void)strset_add(&live, interner, d->name.ptr, d->name.len);
        }
    }
    /* Transitive closure through data relocs */
    bool grew = true;
    while (grew) {
        grew = false;
        for (int pass = 0; pass < 2; pass++) {
            const ZeusIrData *head = (pass == 0) ? mod->globals : mod->rodata;
            for (const ZeusIrData *d = head; d != NULL; d = d->next) {
                if (!d->is_defined || !strset_contains(&live, d->name.ptr)) { continue; }
                for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                    if (r->sym.ptr != NULL && !strset_contains(&live, r->sym.ptr)) {
                        (void)strset_add(&live, interner, r->sym.ptr, r->sym.len);
                        grew = true;
                    }
                }
            }
        }
    }

    /* Sweep dead static globals & rodata */
    for (int pass = 0; pass < 2; pass++) {
        ZeusIrData **headp = (pass == 0) ? &mod->globals : &mod->rodata;
        ZeusIrData **tailp = (pass == 0) ? &mod->globals_tail : &mod->rodata_tail;
        uint32_t *cntp = (pass == 0) ? &mod->global_count : &mod->rodata_count;
        ZeusIrData *prev = NULL;
        ZeusIrData *cur = *headp;
        while (cur != NULL) {
            ZeusIrData *nxt = cur->next;
            if (cur->is_defined && cur->is_static && !strset_contains(&live, cur->name.ptr)) {
                if (prev == NULL) { *headp = nxt; }
                else { prev->next = nxt; }
                if (*tailp == cur) { *tailp = prev; }
                if (*cntp > 0u) { (*cntp)--; }
            } else {
                prev = cur;
            }
            cur = nxt;
        }
    }
    strset_free(&live);
}

/* =========================================================================
 * Public ThinLTO Link Driver Entry Point
 * ========================================================================= */

bool zeus_lto_process_inputs(const ZeusTarget *target, bool is_shared,
                            ZeusOptLevel opt_level,
                            const char *const *input_paths, size_t input_path_count,
                            const ZeusObjImage *const *in_mem_objs, size_t in_mem_obj_count,
                            ZeusLtoResult *out, ZeusDiagList *diags) {
    if (out == NULL || target == NULL) { return false; }
    memset(out, 0, sizeof(*out));

    zeus_arena_init(&out->arena, 256u * 1024u);
    zeus_interner_init(&out->interner, &out->arena);
    out->owns_storage = true;
    ZeusInterner *interner = &out->interner;
    ZeusArena *arena = &out->arena;

    LtoIrSlice *slices = NULL;
    size_t slice_cnt = 0u, slice_cap = 0u;
    const char **nat_paths = NULL;
    size_t nat_path_cnt = 0u;
    const ZeusObjImage **nat_objs = NULL;
    size_t nat_obj_cnt = 0u;
    LtoStrSet external_refs;
    memset(&external_refs, 0, sizeof(external_refs));
    bool ok = false;

    if (input_path_count > 0u) {
        nat_paths = (const char **)calloc(input_path_count, sizeof(const char *));
        if (nat_paths == NULL) { goto cleanup; }
    }
    nat_objs = (const ZeusObjImage **)calloc(in_mem_obj_count + 1u, sizeof(const ZeusObjImage *));
    if (nat_objs == NULL) { goto cleanup; }

    /* 1. Scan in-memory ZeusObjImage inputs */
    for (size_t i = 0u; i < in_mem_obj_count; i++) {
        const ZeusObjImage *obj = in_mem_objs[i];
        if (obj == NULL) { continue; }
        if (obj->lto_ir.len > 0u) {
            if (slice_cnt >= slice_cap) {
                size_t nc = slice_cap != 0u ? slice_cap * 2u : 16u;
                LtoIrSlice *ns = (LtoIrSlice *)zeus_realloc_array(slices, nc, sizeof(LtoIrSlice));
                if (ns == NULL) { goto cleanup; }
                slices = ns;
                slice_cap = nc;
            }
            slices[slice_cnt].owned_buf = NULL;
            slices[slice_cnt].ptr = obj->lto_ir.data;
            slices[slice_cnt].len = obj->lto_ir.len;
            slices[slice_cnt].from_archive = false;
            slice_cnt++;
        } else {
            nat_objs[nat_obj_cnt++] = obj;
            for (uint32_t si = 0u; si < obj->sym_count; si++) {
                if (!obj->syms[si].is_defined && obj->syms[si].name.ptr != NULL) {
                    (void)strset_add(&external_refs, interner,
                                     obj->syms[si].name.ptr, obj->syms[si].name.len);
                }
            }
        }
    }

    /* 2. Scan file inputs (.o/.obj/.a/.lib) */
    LtoStrSet seen_archives;
    memset(&seen_archives, 0, sizeof(seen_archives));
    for (size_t i = 0u; i < input_path_count; i++) {
        const char *path = input_paths[i];
        if (path == NULL) { continue; }
        uint8_t *fbuf = NULL;
        size_t flen = 0u;
        if (!lto_read_file(path, &fbuf, &flen)) {
            /* Let native linker emit the standard file-open diagnostic */
            nat_paths[nat_path_cnt++] = path;
            continue;
        }
        bool is_ar = (flen >= 8u &&
                      (memcmp(fbuf, "!<arch>\n", 8u) == 0 || memcmp(fbuf, "!<thin>\n", 8u) == 0));
        if (is_ar) {
            if (strset_contains(&seen_archives, path)) {
                free(fbuf);
                continue;
            }
            (void)strset_add(&seen_archives, interner, path, strlen(path));
            bool has_lto = false, has_nat = false;
            if (!collect_archive_lto_slices(target, path, fbuf, flen,
                                            &slices, &slice_cnt, &slice_cap,
                                            &has_lto, &has_nat, &external_refs, interner)) {
                strset_free(&seen_archives);
                free(fbuf);
                goto cleanup;
            }
            if (!has_lto || has_nat) {
                nat_paths[nat_path_cnt++] = path;
            }
            free(fbuf);
        } else {
            const uint8_t *ir_ptr = NULL;
            size_t ir_len = 0u;
            if (extract_obj_ir(target, fbuf, flen, &ir_ptr, &ir_len, NULL, interner)) {
                if (slice_cnt >= slice_cap) {
                    size_t nc = slice_cap != 0u ? slice_cap * 2u : 16u;
                    LtoIrSlice *ns = (LtoIrSlice *)zeus_realloc_array(slices, nc, sizeof(LtoIrSlice));
                    if (ns == NULL) { strset_free(&seen_archives); free(fbuf); goto cleanup; }
                    slices = ns;
                    slice_cap = nc;
                }
                uint8_t *copy = (uint8_t *)malloc(ir_len > 0u ? ir_len : 1u);
                if (copy == NULL) { strset_free(&seen_archives); free(fbuf); goto cleanup; }
                if (ir_len > 0u) { memcpy(copy, ir_ptr, ir_len); }
                slices[slice_cnt].owned_buf = copy;
                slices[slice_cnt].ptr = copy;
                slices[slice_cnt].len = ir_len;
                slices[slice_cnt].from_archive = false;
                slice_cnt++;
            } else {
                nat_paths[nat_path_cnt++] = path;
                (void)extract_obj_ir(target, fbuf, flen, &ir_ptr, &ir_len,
                                     &external_refs, interner);
            }
            free(fbuf);
        }
    }
    strset_free(&seen_archives);

    /* Fast path: zero LTO inputs -> return immediately with used_lto = false */
    if (slice_cnt == 0u) {
        free(nat_paths);
        free(nat_objs);
        ok = true;
        goto cleanup;
    }

    /* 3. Decode & verify every LTO IR slice strictly, merging direct objects first and
     *    extracting static archive members lazily on demand (standard Unix archive semantics). */
    ZeusIrModule merged;
    memset(&merged, 0, sizeof(merged));
    merged.target = target;
    merged.interner = interner;

    bool has_any_direct = false;
    for (size_t i = 0u; i < slice_cnt; i++) {
        if (!slices[i].from_archive) { has_any_direct = true; break; }
    }

    ZeusIrModule *decoded = (ZeusIrModule *)calloc(slice_cnt, sizeof(ZeusIrModule));
    uint8_t *used_slice = (uint8_t *)calloc(slice_cnt, sizeof(uint8_t));
    if (decoded == NULL || used_slice == NULL) {
        free(decoded); free(used_slice);
        free(nat_paths); free(nat_objs);
        goto cleanup;
    }

    for (size_t i = 0u; i < slice_cnt; i++) {
        if (!zeus_ir_bc_decode(slices[i].ptr, slices[i].len, target,
                              arena, interner, diags, &decoded[i])) {
            for (size_t k = 0u; k < i; k++) { zeus_ir_module_free(&decoded[k]); }
            free(decoded); free(used_slice);
            free(nat_paths); free(nat_objs);
            goto cleanup;
        }
    }

    /* Pass 3a: merge all direct .o slices unconditionally (or all slices if only archives given) */
    for (size_t i = 0u; i < slice_cnt; i++) {
        if (has_any_direct && slices[i].from_archive) { continue; }
        lto_disambiguate_tu(&decoded[i], (uint32_t)i, interner);
        if (!lto_merge_into(&merged, &decoded[i], diags)) {
            for (size_t k = 0u; k < slice_cnt; k++) {
                if (!used_slice[k] && k != i) { zeus_ir_module_free(&decoded[k]); }
            }
            zeus_ir_module_free(&merged);
            free(decoded); free(used_slice);
            free(nat_paths); free(nat_objs);
            goto cleanup;
        }
        used_slice[i] = 1u;
    }

    /* Pass 3b: fixpoint on-demand archive member extraction (incremental O(N)) */
    if (has_any_direct) {
        LtoStrSet defined_syms;
        LtoStrSet needed_syms;
        memset(&defined_syms, 0, sizeof(defined_syms));
        memset(&needed_syms, 0, sizeof(needed_syms));

        /* Seed defined & needed symbols from merged direct objects + native external_refs */
        for (const ZeusIrFunc *f = merged.funcs; f != NULL; f = f->next) {
            if (!f->is_static && f->name.ptr != NULL) {
                if (f->is_defined) {
                    (void)strset_add(&defined_syms, interner, f->name.ptr, f->name.len);
                } else {
                    (void)strset_add(&needed_syms, interner, f->name.ptr, f->name.len);
                }
            }
            if (f->is_defined) {
                for (uint32_t b = 0u; b < f->block_count; b++) {
                    for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                         cur = f->insts[cur].next_inst) {
                        const ZeusIrInst *ins = &f->insts[cur];
                        if ((ins->op == IR_CALL || ins->op == IR_SYM_ADDR ||
                             ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) &&
                            ins->sym.ptr != NULL) {
                            (void)strset_add(&needed_syms, interner,
                                             ins->sym.ptr, ins->sym.len);
                        }
                    }
                }
            }
        }
        for (const ZeusIrData *d = merged.globals; d != NULL; d = d->next) {
            if (!d->is_static && d->name.ptr != NULL) {
                if (d->is_defined) {
                    (void)strset_add(&defined_syms, interner, d->name.ptr, d->name.len);
                } else {
                    (void)strset_add(&needed_syms, interner, d->name.ptr, d->name.len);
                }
            }
            if (d->is_defined) {
                for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                    if (r->sym.ptr != NULL) {
                        (void)strset_add(&needed_syms, interner, r->sym.ptr, r->sym.len);
                    }
                }
            }
        }
        for (const ZeusIrData *d = merged.rodata; d != NULL; d = d->next) {
            if (d->is_defined) {
                for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                    if (r->sym.ptr != NULL) {
                        (void)strset_add(&needed_syms, interner, r->sym.ptr, r->sym.len);
                    }
                }
            }
        }
        for (uint32_t k = 0u; k < external_refs.count; k++) {
            (void)strset_add(&needed_syms, interner,
                             external_refs.items[k].ptr, external_refs.items[k].len);
        }

        bool ar_progress = true;
        while (ar_progress) {
            ar_progress = false;
            for (size_t i = 0u; i < slice_cnt; i++) {
                if (used_slice[i] || !slices[i].from_archive) { continue; }
                bool pull = false;
                for (const ZeusIrFunc *f = decoded[i].funcs; f != NULL && !pull; f = f->next) {
                    if (f->is_defined && !f->is_static && f->name.ptr != NULL &&
                        strset_contains(&needed_syms, f->name.ptr) &&
                        !strset_contains(&defined_syms, f->name.ptr)) {
                        pull = true;
                    }
                }
                for (const ZeusIrData *d = decoded[i].globals; d != NULL && !pull; d = d->next) {
                    if (d->is_defined && !d->is_static && d->name.ptr != NULL &&
                        strset_contains(&needed_syms, d->name.ptr) &&
                        !strset_contains(&defined_syms, d->name.ptr)) {
                        pull = true;
                    }
                }
                if (pull) {
                    /* Incrementally record newly defined & newly needed symbols from decoded[i] */
                    for (const ZeusIrFunc *f = decoded[i].funcs; f != NULL; f = f->next) {
                        if (!f->is_static && f->name.ptr != NULL) {
                            if (f->is_defined) {
                                (void)strset_add(&defined_syms, interner, f->name.ptr, f->name.len);
                            } else {
                                (void)strset_add(&needed_syms, interner, f->name.ptr, f->name.len);
                            }
                        }
                        if (f->is_defined) {
                            for (uint32_t b = 0u; b < f->block_count; b++) {
                                for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                                     cur = f->insts[cur].next_inst) {
                                    const ZeusIrInst *ins = &f->insts[cur];
                                    if ((ins->op == IR_CALL || ins->op == IR_SYM_ADDR ||
                                         ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) &&
                                        ins->sym.ptr != NULL) {
                                        (void)strset_add(&needed_syms, interner,
                                                         ins->sym.ptr, ins->sym.len);
                                    }
                                }
                            }
                        }
                    }
                    for (const ZeusIrData *d = decoded[i].globals; d != NULL; d = d->next) {
                        if (!d->is_static && d->name.ptr != NULL) {
                            if (d->is_defined) {
                                (void)strset_add(&defined_syms, interner, d->name.ptr, d->name.len);
                            } else {
                                (void)strset_add(&needed_syms, interner, d->name.ptr, d->name.len);
                            }
                        }
                        if (d->is_defined) {
                            for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                                if (r->sym.ptr != NULL) {
                                    (void)strset_add(&needed_syms, interner, r->sym.ptr, r->sym.len);
                                }
                            }
                        }
                    }
                    for (const ZeusIrData *d = decoded[i].rodata; d != NULL; d = d->next) {
                        if (d->is_defined) {
                            for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                                if (r->sym.ptr != NULL) {
                                    (void)strset_add(&needed_syms, interner, r->sym.ptr, r->sym.len);
                                }
                            }
                        }
                    }

                    lto_disambiguate_tu(&decoded[i], (uint32_t)i, interner);
                    if (!lto_merge_into(&merged, &decoded[i], diags)) {
                        strset_free(&defined_syms);
                        strset_free(&needed_syms);
                        for (size_t k = 0u; k < slice_cnt; k++) {
                            if (!used_slice[k] && k != i) { zeus_ir_module_free(&decoded[k]); }
                        }
                        zeus_ir_module_free(&merged);
                        free(decoded); free(used_slice);
                        free(nat_paths); free(nat_objs);
                        goto cleanup;
                    }
                    used_slice[i] = 1u;
                    ar_progress = true;
                }
            }
        }
        strset_free(&defined_syms);
        strset_free(&needed_syms);
    }

    for (size_t i = 0u; i < slice_cnt; i++) {
        if (!used_slice[i]) { zeus_ir_module_free(&decoded[i]); }
    }
    free(decoded);
    free(used_slice);

    /* 4. Run whole-program ThinLTO optimizations (internalize -> devirt -> IPCP -> -O2 -> sweep) */
    lto_internalize(&merged, is_shared, &external_refs);
    (void)lto_devirtualize(&merged);
    (void)lto_ipcp(&merged);

#if !defined(NDEBUG)
    bool verify_ir = true;
#else
    bool verify_ir = false;
#endif
    ZeusOptLevel eff_opt = (opt_level >= ZEUS_OPT_O1) ? opt_level : ZEUS_OPT_O2;
    if (!zeus_opt_module(&merged, eff_opt, verify_ir, diags)) {
        zeus_ir_module_free(&merged);
        free(nat_paths);
        free(nat_objs);
        goto cleanup;
    }
    /* Second LTO pass catches newly-exposed devirtualization/IPCP after cross-TU inlining! */
    if (lto_devirtualize(&merged) || lto_ipcp(&merged)) {
        if (!zeus_opt_module(&merged, eff_opt, verify_ir, diags)) {
            zeus_ir_module_free(&merged);
            free(nat_paths);
            free(nat_objs);
            goto cleanup;
        }
    }
    lto_dead_data_elim(&merged, interner);

    /* 5. Emit optimized native machine code into out->merged_obj */
    zeus_obj_init(&out->merged_obj, target);
    out->merged_obj.emit_debug_info = merged.emit_debug_info;
    out->merged_obj.target_features = merged.target_features;
    out->merged_obj.debug_filename = merged.src_filename;
    bool cg_ok = false;
    if (target->arch == ZEUS_ARCH_ARM64) {
        cg_ok = zeus_arm64_codegen(&merged, eff_opt, diags, &out->merged_obj);
    } else if (target->arch == ZEUS_ARCH_X86_64) {
        cg_ok = zeus_x86_64_codegen(&merged, eff_opt, diags, &out->merged_obj);
    } else if (target->arch == ZEUS_ARCH_RISCV64) {
        cg_ok = zeus_rv64_codegen(&merged, eff_opt, diags, &out->merged_obj);
    } else {
        if (diags != NULL) {
            ZeusSourceLoc loc = {"<lto>", 0u, 0u, 0u, 0u};
            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                           "LTO native codegen unsupported for target '%s'", target->name);
        }
    }
    zeus_ir_module_free(&merged);
    if (!cg_ok) {
        zeus_obj_free(&out->merged_obj);
        free(nat_paths);
        free(nat_objs);
        goto cleanup;
    }

    /* Put merged_obj FIRST in native_objs so any remaining .a resolves only truly undefined syms */
    for (size_t i = nat_obj_cnt; i > 0u; i--) {
        nat_objs[i] = nat_objs[i - 1u];
    }
    nat_objs[0] = &out->merged_obj;
    nat_obj_cnt++;

    out->used_lto = true;
    out->has_merged_obj = true;
    out->native_paths = nat_paths;
    out->native_path_count = nat_path_cnt;
    out->native_objs = nat_objs;
    out->native_obj_count = nat_obj_cnt;
    ok = true;

cleanup:
    for (size_t i = 0u; i < slice_cnt; i++) {
        free(slices[i].owned_buf);
    }
    free(slices);
    strset_free(&external_refs);
    if (!out->has_merged_obj && out->owns_storage) {
        zeus_interner_free(&out->interner);
        zeus_arena_free(&out->arena);
        out->owns_storage = false;
    }
    return ok;
}

void zeus_lto_result_free(ZeusLtoResult *res) {
    if (res == NULL) { return; }
    if (res->has_merged_obj) {
        zeus_obj_free(&res->merged_obj);
    }
    if (res->owns_storage) {
        zeus_interner_free(&res->interner);
        zeus_arena_free(&res->arena);
    }
    free(res->native_paths);
    free(res->native_objs);
    for (size_t i = 0u; i < res->owned_path_count; i++) {
        free(res->owned_paths[i]);
    }
    free(res->owned_paths);
    memset(res, 0, sizeof(*res));
}
