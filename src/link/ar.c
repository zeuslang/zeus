#include "link/ar.h"

#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t ar_rd16(const uint8_t *p) { return zeus_read_le16(p); }
static uint32_t ar_rd32(const uint8_t *p) { return zeus_read_le32(p); }
static uint64_t ar_rd64(const uint8_t *p) { return zeus_read_le64(p); }

static bool ar_range_ok(uint64_t off, uint64_t sz, size_t len) {
    return off <= (uint64_t)len && sz <= (uint64_t)len - off;
}

static void ar_err(ZeusDiagList *diags, const char *msg) {
    if (diags == NULL) { return; }
    ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
}

static void ar_err_path(ZeusDiagList *diags, const char *msg, const char *path) {
    if (diags == NULL) { return; }
    ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s '%s'", msg, path != NULL ? path : "");
}

static uint8_t *ar_read_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    size_t len = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(len > 0u ? len : 1u);
    if (buf == NULL) { fclose(fp); return NULL; }
    if (len > 0u && fread(buf, 1u, len, fp) != len) {
        free(buf); fclose(fp); return NULL;
    }
    fclose(fp);
    *out_len = len;
    return buf;
}

static const char *ar_basename(const char *path) {
    const char *s = path;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') { s = p + 1; }
    }
    return s;
}

typedef struct ArSymRec {
    char *name;
    uint32_t member_idx;
} ArSymRec;

typedef struct ArSymVec {
    ArSymRec *data;
    uint32_t count;
    uint32_t cap;
} ArSymVec;

static bool ar_symvec_push(ArSymVec *v, const char *name, uint32_t midx) {
    if (name == NULL || name[0] == '\0') { return true; }
    if (v->count >= v->cap) {
        uint32_t nc = v->cap != 0u ? v->cap * 2u : 64u;
        ArSymRec *nd = (ArSymRec *)zeus_realloc_array(v->data, (size_t)nc, sizeof(ArSymRec));
        if (nd == NULL) { return false; }
        v->data = nd;
        v->cap = nc;
    }
    size_t nlen = strlen(name);
    char *copy = (char *)malloc(nlen + 1u);
    if (copy == NULL) { return false; }
    memcpy(copy, name, nlen + 1u);
    v->data[v->count].name = copy;
    v->data[v->count].member_idx = midx;
    v->count++;
    return true;
}

static void ar_symvec_free(ArSymVec *v) {
    for (uint32_t i = 0u; i < v->count; i++) {
        free(v->data[i].name);
    }
    free(v->data);
    v->data = NULL;
    v->count = 0u;
    v->cap = 0u;
}

static int ar_sym_cmp(const void *a, const void *b) {
    const ArSymRec *sa = (const ArSymRec *)a;
    const ArSymRec *sb = (const ArSymRec *)b;
    int c = strcmp(sa->name, sb->name);
    if (c != 0) { return c; }
    return (sa->member_idx < sb->member_idx) ? -1 : (sa->member_idx > sb->member_idx ? 1 : 0);
}

/* Extract defined external symbols from Mach-O 64 object */
static bool ar_extract_macho64(const uint8_t *buf, size_t len, uint32_t midx, ArSymVec *syms) {
    if (len < 32u || ar_rd32(buf) != 0xfeedfacfu) { return true; }
    uint32_t ncmds = ar_rd32(buf + 16u);
    uint32_t sizeofcmds = ar_rd32(buf + 20u);
    if ((size_t)sizeofcmds > len - 32u) { return true; }
    size_t cmds_end = 32u + (size_t)sizeofcmds;
    size_t pos = 32u;
    for (uint32_t c = 0u; c < ncmds && cmds_end - pos >= 8u; c++) {
        uint32_t cmd = ar_rd32(buf + pos);
        uint32_t cmdsize = ar_rd32(buf + pos + 4u);
        if (cmdsize < 8u || (size_t)cmdsize > cmds_end - pos) { break; }
        if (cmd == 0x2u /* LC_SYMTAB */ && cmdsize >= 24u) {
            uint32_t symoff = ar_rd32(buf + pos + 8u);
            uint32_t nsyms = ar_rd32(buf + pos + 12u);
            uint32_t stroff = ar_rd32(buf + pos + 16u);
            uint32_t strsize = ar_rd32(buf + pos + 20u);
            if (!ar_range_ok((uint64_t)symoff, (uint64_t)nsyms * 16u, len) ||
                !ar_range_ok((uint64_t)stroff, (uint64_t)strsize, len)) {
                return true;
            }
            for (uint32_t i = 0u; i < nsyms; i++) {
                const uint8_t *nl = buf + symoff + (size_t)i * 16u;
                uint32_t n_strx = ar_rd32(nl);
                uint8_t n_type = nl[4];
                uint8_t n_sect = nl[5];
                uint64_t n_value = ar_rd64(nl + 8u);
                if ((n_type & 0xe0u) != 0u) { continue; } /* N_STAB */
                if ((n_type & 0x01u) == 0u) { continue; } /* N_EXT required */
                uint8_t kind = (uint8_t)(n_type & 0x0eu);
                bool defined = (kind == 0x0eu && n_sect != 0u) || /* N_SECT */
                               (kind == 0x02u) ||                 /* N_ABS */
                               (kind == 0x00u && n_value != 0u);  /* common */
                if (!defined || n_strx >= strsize) { continue; }
                const char *sn = (const char *)(buf + stroff + n_strx);
                if (memchr(sn, '\0', (size_t)(strsize - n_strx)) == NULL) { continue; }
                if (!ar_symvec_push(syms, sn, midx)) { return false; }
            }
        }
        pos += (size_t)cmdsize;
    }
    return true;
}

/* Extract defined external symbols from ELF64 relocatable object */
static bool ar_extract_elf64(const uint8_t *buf, size_t len, uint32_t midx, ArSymVec *syms) {
    if (len < 64u || memcmp(buf, "\x7f""ELF", 4u) != 0 || buf[4] != 2u || buf[5] != 1u) { return true; }
    uint64_t shoff = ar_rd64(buf + 40u);
    uint16_t shentsize = ar_rd16(buf + 58u);
    uint16_t shnum = ar_rd16(buf + 60u);
    uint64_t sh_bytes = 0u;
    if (shentsize < 64u || shoff == 0u ||
        !zeus_mul_u64((uint64_t)shnum, (uint64_t)shentsize, &sh_bytes) ||
        !ar_range_ok(shoff, sh_bytes, len)) {
        return true;
    }
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * (size_t)shentsize;
        uint32_t sh_type = ar_rd32(sh + 4u);
        if (sh_type != 2u /* SHT_SYMTAB */) { continue; }
        uint64_t off = ar_rd64(sh + 24u);
        uint64_t sz = ar_rd64(sh + 32u);
        uint32_t link = ar_rd32(sh + 40u);
        uint64_t entsz = ar_rd64(sh + 56u);
        if (entsz < 24u || link >= shnum || !ar_range_ok(off, sz, len)) { continue; }
        const uint8_t *strsh = buf + shoff + (size_t)link * (size_t)shentsize;
        uint64_t stroff = ar_rd64(strsh + 24u);
        uint64_t strsz = ar_rd64(strsh + 32u);
        if (!ar_range_ok(stroff, strsz, len)) { continue; }
        uint64_t nsyms = sz / entsz;
        for (uint64_t s = 1u; s < nsyms; s++) {
            const uint8_t *se = buf + off + s * entsz;
            uint32_t st_name = ar_rd32(se);
            uint8_t st_info = se[4];
            uint16_t st_shndx = ar_rd16(se + 6u);
            uint8_t bind = (uint8_t)(st_info >> 4);
            if ((bind != 1u /* STB_GLOBAL */ && bind != 2u /* STB_WEAK */) ||
                st_shndx == 0u /* SHN_UNDEF */) {
                continue;
            }
            if (st_name >= strsz) { continue; }
            const char *sn = (const char *)(buf + stroff + st_name);
            if (memchr(sn, '\0', (size_t)(strsz - st_name)) == NULL) { continue; }
            if (!ar_symvec_push(syms, sn, midx)) { return false; }
        }
    }
    return true;
}

/* Extract defined external symbols from COFF64 object */
static bool ar_extract_coff64(const uint8_t *buf, size_t len, uint32_t midx, ArSymVec *syms) {
    if (len < 20u) { return true; }
    uint16_t mach = ar_rd16(buf);
    if (mach != 0xaa64u && mach != 0x8664u) { return true; }
    uint32_t sym_off = ar_rd32(buf + 8u);
    uint32_t sym_cnt = ar_rd32(buf + 12u);
    uint64_t sym_bytes = (uint64_t)sym_cnt * 18u;
    if (sym_off == 0u || !ar_range_ok((uint64_t)sym_off, sym_bytes, len)) { return true; }
    uint64_t sym_end = (uint64_t)sym_off + sym_bytes;
    const uint8_t *strtab = ((uint64_t)len - sym_end >= 4u) ? (buf + sym_end) : NULL;
    uint32_t strtab_sz = (strtab != NULL) ? ar_rd32(strtab) : 0u;
    if (strtab != NULL && (uint64_t)strtab_sz > (uint64_t)len - sym_end) {
        strtab_sz = (uint32_t)((uint64_t)len - sym_end);
    }
    for (uint32_t i = 0u; i < sym_cnt; i++) {
        const uint8_t *se = buf + sym_off + (size_t)i * 18u;
        int16_t sec_num = (int16_t)ar_rd16(se + 12u);
        uint8_t sclass = se[16];
        uint8_t naux = se[17];
        uint32_t val = ar_rd32(se + 8u);
        bool defined = (sclass == 2u /* IMAGE_SYM_CLASS_EXTERNAL */) &&
                       (sec_num > 0 || (sec_num == 0 && val > 0u));
        if (defined) {
            char short_name[9];
            const char *sn = NULL;
            if (ar_rd32(se) == 0u) {
                uint32_t soff = ar_rd32(se + 4u);
                if (strtab != NULL && soff >= 4u && soff < strtab_sz &&
                    memchr(strtab + soff, '\0', (size_t)(strtab_sz - soff)) != NULL) {
                    sn = (const char *)(strtab + soff);
                }
            } else {
                memcpy(short_name, se, 8u);
                short_name[8] = '\0';
                sn = short_name;
            }
            if (sn != NULL && !ar_symvec_push(syms, sn, midx)) { return false; }
        }
        if (naux > 0u) {
            if (naux > sym_cnt - 1u - i) { break; }
            i += naux;
        }
    }
    return true;
}

static bool ar_push_hdr(ZeusBuf *out, const char *name_field, size_t payload_size) {
    if ((uint64_t)payload_size > 9999999999ULL) { return false; }
    char tmp[96];
    int n = snprintf(tmp, sizeof(tmp), "%-16.16s%-12u%-6u%-6u%-8o%-10llu`\n",
                     name_field, 0u, 0u, 0u, 0100644u, (unsigned long long)payload_size);
    if (n != 60) { return false; }
    return zeus_buf_push_bytes(out, tmp, 60u);
}

static bool ar_push_be32(ZeusBuf *b, uint32_t v) {
    uint8_t p[4];
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
    return zeus_buf_push_bytes(b, p, 4u);
}

bool zeus_ar_create(const ZeusArOptions *opts, ZeusDiagList *diags) {
    if (opts == NULL || opts->out_path == NULL || opts->out_path[0] == '\0') {
        ar_err(diags, "ar: missing output archive path");
        return false;
    }

    typedef struct ArMember {
        uint8_t *data;
        size_t len;
        const char *base_name;
        const char *thin_name;
        uint32_t gnu_name_off;
        size_t file_offset;
        size_t bsd_name_pad_len;
    } ArMember;

    ArMember *members = NULL;
    if (opts->member_count > 0u) {
        members = (ArMember *)calloc(opts->member_count, sizeof(ArMember));
        if (members == NULL) {
            ar_err(diags, "ar: out of memory");
            return false;
        }
    }

    ArSymVec syms;
    memset(&syms, 0, sizeof(syms));
    ZeusBuf gnu_longnames;
    ZeusBuf symtab;
    ZeusBuf out;
    zeus_buf_init(&gnu_longnames);
    zeus_buf_init(&symtab);
    zeus_buf_init(&out);
    bool ok = false;

    bool is_thin = opts->is_thin;
    ZeusArStyle style = is_thin ? ZEUS_AR_GNU : opts->style;
    for (size_t i = 0u; i < opts->member_count; i++) {
        const char *mp = opts->member_paths[i];
        members[i].data = ar_read_file(mp, &members[i].len);
        if (members[i].data == NULL) {
            ar_err_path(diags, "ar: cannot read input object", mp);
            goto cleanup;
        }
        members[i].base_name = ar_basename(mp);
        members[i].thin_name = mp;
        if (is_thin) {
            /* If member path shares the archive's directory prefix, store relative path */
            const char *out_sl = strrchr(opts->out_path, '/');
            if (out_sl != NULL) {
                size_t dlen = (size_t)(out_sl - opts->out_path) + 1u;
                if (strncmp(mp, opts->out_path, dlen) == 0 && mp[dlen] != '\0') {
                    members[i].thin_name = mp + dlen;
                }
            }
        }
        if (style == ZEUS_AR_AUTO && members[i].len >= 4u) {
            if (ar_rd32(members[i].data) == 0xfeedfacfu) {
                style = ZEUS_AR_BSD;
            } else if (memcmp(members[i].data, "\x7f""ELF", 4u) == 0 ||
                       ar_rd16(members[i].data) == 0xaa64u ||
                       ar_rd16(members[i].data) == 0x8664u) {
                style = ZEUS_AR_GNU;
            }
        }
        if (opts->write_symtab) {
            bool eok = true;
            if (members[i].len >= 4u && ar_rd32(members[i].data) == 0xfeedfacfu) {
                eok = ar_extract_macho64(members[i].data, members[i].len, (uint32_t)i, &syms);
            } else if (members[i].len >= 4u && memcmp(members[i].data, "\x7f""ELF", 4u) == 0) {
                eok = ar_extract_elf64(members[i].data, members[i].len, (uint32_t)i, &syms);
            } else {
                eok = ar_extract_coff64(members[i].data, members[i].len, (uint32_t)i, &syms);
            }
            if (!eok) { ar_err(diags, "ar: out of memory collecting symbols"); goto cleanup; }
        }
    }
    if (style == ZEUS_AR_AUTO) {
#if defined(__APPLE__)
        style = ZEUS_AR_BSD;
#else
        style = ZEUS_AR_GNU;
#endif
    }

    if (style == ZEUS_AR_BSD && syms.count > 1u) {
        qsort(syms.data, (size_t)syms.count, sizeof(ArSymRec), ar_sym_cmp);
    }

    /* Precompute member header sizes and GNU longnames table */
    if (style == ZEUS_AR_GNU) {
        for (size_t i = 0u; i < opts->member_count; i++) {
            const char *mname = is_thin ? members[i].thin_name : members[i].base_name;
            size_t nlen = strlen(mname);
            if (is_thin || nlen > 15u) {
                members[i].gnu_name_off = (uint32_t)gnu_longnames.len;
                if (!zeus_buf_push_bytes(&gnu_longnames, mname, nlen) ||
                    !zeus_buf_push_bytes(&gnu_longnames, "/\n", 2u)) {
                    goto cleanup;
                }
            }
        }
    } else {
        for (size_t i = 0u; i < opts->member_count; i++) {
            size_t nlen = strlen(members[i].base_name);
            if (nlen > 16u || strchr(members[i].base_name, ' ') != NULL) {
                /* BSD extended name: padded to multiple of 4 (or 8) with NULs */
                size_t pad = (nlen + 4u) & ~3u;
                members[i].bsd_name_pad_len = pad;
            }
        }
    }

    /* Compute symtab size so we know exact file_offset of every member */
    size_t pos = 8u; /* "!<arch>\n" */
    size_t symtab_payload_sz = 0u;
    size_t bsd_symname_len = 20u; /* "__.SYMDEF SORTED\0\0\0\0" */
    size_t bsd_strtab_sz = 0u;
    if (opts->write_symtab && syms.count > 0u) {
        if (style == ZEUS_AR_GNU) {
            symtab_payload_sz = 4u + (size_t)syms.count * 4u;
            for (uint32_t s = 0u; s < syms.count; s++) {
                symtab_payload_sz += strlen(syms.data[s].name) + 1u;
            }
            pos += 60u + symtab_payload_sz + (symtab_payload_sz & 1u);
        } else {
            for (uint32_t s = 0u; s < syms.count; s++) {
                bsd_strtab_sz += strlen(syms.data[s].name) + 1u;
            }
            bsd_strtab_sz = (bsd_strtab_sz + 7u) & ~7u;
            size_t ranlib_bytes = (size_t)syms.count * 8u;
            symtab_payload_sz = bsd_symname_len + 4u + ranlib_bytes + 4u + bsd_strtab_sz;
            pos += 60u + symtab_payload_sz + (symtab_payload_sz & 1u);
        }
    }
    if (style == ZEUS_AR_GNU && gnu_longnames.len > 0u) {
        pos += 60u + gnu_longnames.len + (gnu_longnames.len & 1u);
    }

    for (size_t i = 0u; i < opts->member_count; i++) {
        members[i].file_offset = pos;
        if (is_thin) {
            pos += 60u;
        } else {
            size_t payload = members[i].len + members[i].bsd_name_pad_len;
            pos += 60u + payload + (payload & 1u);
        }
    }

    /* Emit archive header */
    if (!zeus_buf_push_bytes(&out, is_thin ? "!<thin>\n" : "!<arch>\n", 8u)) { goto cleanup; }

    /* Emit symbol index member */
    if (opts->write_symtab && syms.count > 0u) {
        if (style == ZEUS_AR_GNU) {
            if (!ar_push_be32(&symtab, syms.count)) { goto cleanup; }
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!ar_push_be32(&symtab, (uint32_t)members[syms.data[s].member_idx].file_offset)) {
                    goto cleanup;
                }
            }
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!zeus_buf_push_bytes(&symtab, syms.data[s].name, strlen(syms.data[s].name) + 1u)) {
                    goto cleanup;
                }
            }
            if (!ar_push_hdr(&out, "/", symtab.len) ||
                !zeus_buf_push_bytes(&out, symtab.data, symtab.len) ||
                ((symtab.len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) {
                goto cleanup;
            }
        } else {
            static const char k_symdef[20] = "__.SYMDEF SORTED\0\0\0";
            if (!zeus_buf_push_bytes(&symtab, k_symdef, bsd_symname_len)) { goto cleanup; }
            uint32_t ranlib_sz = syms.count * 8u;
            if (!zeus_buf_push_le32(&symtab, ranlib_sz)) { goto cleanup; }
            uint32_t stroff = 0u;
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!zeus_buf_push_le32(&symtab, stroff) ||
                    !zeus_buf_push_le32(&symtab, (uint32_t)members[syms.data[s].member_idx].file_offset)) {
                    goto cleanup;
                }
                stroff += (uint32_t)(strlen(syms.data[s].name) + 1u);
            }
            if (!zeus_buf_push_le32(&symtab, (uint32_t)bsd_strtab_sz)) { goto cleanup; }
            size_t str_start = symtab.len;
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!zeus_buf_push_bytes(&symtab, syms.data[s].name, strlen(syms.data[s].name) + 1u)) {
                    goto cleanup;
                }
            }
            size_t str_written = symtab.len - str_start;
            if (str_written < bsd_strtab_sz &&
                !zeus_buf_push_zero(&symtab, bsd_strtab_sz - str_written)) {
                goto cleanup;
            }
            char nf[24];
            (void)snprintf(nf, sizeof(nf), "#1/%zu", bsd_symname_len);
            if (!ar_push_hdr(&out, nf, symtab.len) ||
                !zeus_buf_push_bytes(&out, symtab.data, symtab.len) ||
                ((symtab.len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) {
                goto cleanup;
            }
        }
    }

    /* Emit GNU longnames table if present */
    if (style == ZEUS_AR_GNU && gnu_longnames.len > 0u) {
        if (!ar_push_hdr(&out, "//", gnu_longnames.len) ||
            !zeus_buf_push_bytes(&out, gnu_longnames.data, gnu_longnames.len) ||
            ((gnu_longnames.len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) {
            goto cleanup;
        }
    }

    /* Emit all members */
    for (size_t i = 0u; i < opts->member_count; i++) {
        char nf[32];
        size_t nlen = strlen(members[i].base_name);
        if (style == ZEUS_AR_GNU) {
            if (!is_thin && nlen <= 15u) {
                (void)snprintf(nf, sizeof(nf), "%s/", members[i].base_name);
            } else {
                (void)snprintf(nf, sizeof(nf), "/%u", members[i].gnu_name_off);
            }
            if (is_thin) {
                if (!ar_push_hdr(&out, nf, members[i].len)) { goto cleanup; }
            } else if (!ar_push_hdr(&out, nf, members[i].len) ||
                (members[i].len > 0u && !zeus_buf_push_bytes(&out, members[i].data, members[i].len)) ||
                ((members[i].len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) {
                goto cleanup;
            }
        } else {
            size_t payload = members[i].len + members[i].bsd_name_pad_len;
            if (members[i].bsd_name_pad_len > 0u) {
                (void)snprintf(nf, sizeof(nf), "#1/%zu", members[i].bsd_name_pad_len);
            } else {
                (void)snprintf(nf, sizeof(nf), "%s", members[i].base_name);
            }
            if (!ar_push_hdr(&out, nf, payload)) { goto cleanup; }
            if (members[i].bsd_name_pad_len > 0u) {
                if (!zeus_buf_push_bytes(&out, members[i].base_name, nlen) ||
                    !zeus_buf_push_zero(&out, members[i].bsd_name_pad_len - nlen)) {
                    goto cleanup;
                }
            }
            if ((members[i].len > 0u && !zeus_buf_push_bytes(&out, members[i].data, members[i].len)) ||
                ((payload & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) {
                goto cleanup;
            }
        }
    }

    (void)remove(opts->out_path);
    FILE *fp = fopen(opts->out_path, "wb");
    if (fp == NULL) {
        ar_err_path(diags, "ar: cannot open output archive", opts->out_path);
        goto cleanup;
    }
    bool w_ok = (fwrite(out.data, 1u, out.len, fp) == out.len);
    if (fclose(fp) != 0) { w_ok = false; }
    if (!w_ok) {
        ar_err_path(diags, "ar: failed writing output archive", opts->out_path);
        goto cleanup;
    }
    ok = true;

cleanup:
    if (members != NULL) {
        for (size_t i = 0u; i < opts->member_count; i++) {
            free(members[i].data);
        }
        free(members);
    }
    ar_symvec_free(&syms);
    zeus_buf_free(&gnu_longnames);
    zeus_buf_free(&symtab);
    zeus_buf_free(&out);
    return ok;
}

typedef struct ArParsedMember {
    char *name;
    uint8_t *data;
    size_t len;
} ArParsedMember;

static bool ar_parse_existing(const uint8_t *buf, size_t len, bool *out_is_thin,
                              ArParsedMember **out_members, size_t *out_count,
                              ZeusDiagList *diags) {
    if (len < 8u) {
        ar_err(diags, "ar: file is too small to be a valid archive");
        return false;
    }
    bool is_thin = false;
    if (memcmp(buf, "!<thin>\n", 8u) == 0) {
        is_thin = true;
    } else if (memcmp(buf, "!<arch>\n", 8u) != 0) {
        ar_err(diags, "ar: invalid archive magic header");
        return false;
    }
    *out_is_thin = is_thin;

    const uint8_t *gnu_names = NULL;
    size_t gnu_names_len = 0u;
    ArParsedMember *list = NULL;
    size_t cnt = 0u;
    size_t cap = 0u;
    size_t pos = 8u;
    while (pos + 60u <= len) {
        const uint8_t *hdr = buf + pos;
        if (hdr[58] != '`' || hdr[59] != '\n') {
            ar_err(diags, "ar: corrupted archive member header");
            goto fail;
        }
        char sz_str[11];
        memcpy(sz_str, hdr + 48, 10u);
        sz_str[10] = '\0';
        size_t msz = (size_t)strtoull(sz_str, NULL, 10);
        size_t data_off = pos + 60u;
        bool is_gnu_symtab = (hdr[0] == '/' && hdr[1] == ' ') ||
                             (memcmp(hdr, "/SYM64/", 7u) == 0 && (hdr[7] == ' ' || hdr[7] == '\0'));
        bool is_gnu_long = (hdr[0] == '/' && hdr[1] == '/');
        bool is_bsd_symtab = (memcmp(hdr, "__.SYMDEF", 9u) == 0);

        char name_buf[512];
        name_buf[0] = '\0';
        size_t bsd_ext = 0u;
        if (hdr[0] == '#' && hdr[1] == '1' && hdr[2] == '/') {
            char nl_str[14];
            memcpy(nl_str, hdr + 3, 13u);
            nl_str[13] = '\0';
            bsd_ext = (size_t)strtoull(nl_str, NULL, 10);
            if (bsd_ext > msz || !ar_range_ok(data_off, msz, len)) {
                ar_err(diags, "ar: truncated BSD extended member name");
                goto fail;
            }
            size_t copy_n = bsd_ext < sizeof(name_buf) - 1u ? bsd_ext : sizeof(name_buf) - 1u;
            memcpy(name_buf, buf + data_off, copy_n);
            name_buf[copy_n] = '\0';
            if (strncmp(name_buf, "__.SYMDEF", 9u) == 0) {
                is_bsd_symtab = true;
            }
        } else if (hdr[0] == '/' && hdr[1] >= '0' && hdr[1] <= '9') {
            char off_str[16];
            memcpy(off_str, hdr + 1, 15u);
            off_str[15] = '\0';
            size_t noff = (size_t)strtoull(off_str, NULL, 10);
            if (gnu_names != NULL && noff < gnu_names_len) {
                size_t k = 0u;
                while (noff + k < gnu_names_len && k + 1u < sizeof(name_buf)) {
                    uint8_t ch = gnu_names[noff + k];
                    if (ch == '\n' || (ch == '/' && noff + k + 1u < gnu_names_len &&
                                       gnu_names[noff + k + 1u] == '\n')) {
                        break;
                    }
                    name_buf[k++] = (char)ch;
                }
                name_buf[k] = '\0';
            }
        } else if (!is_gnu_symtab && !is_gnu_long && !is_bsd_symtab) {
            size_t k = 16u;
            while (k > 0u && hdr[k - 1u] == ' ') { k--; }
            if (k > 0u && hdr[k - 1u] == '/') { k--; }
            memcpy(name_buf, hdr, k);
            name_buf[k] = '\0';
        }

        if (is_gnu_long) {
            if (!ar_range_ok(data_off, msz, len)) { goto fail; }
            gnu_names = buf + data_off;
            gnu_names_len = msz;
            pos = data_off + msz + (msz & 1u);
            continue;
        }
        if (is_gnu_symtab || is_bsd_symtab) {
            if (!ar_range_ok(data_off, msz, len)) { goto fail; }
            pos = data_off + msz + (msz & 1u);
            continue;
        }

        size_t payload_off = data_off + bsd_ext;
        size_t payload_len = (msz >= bsd_ext) ? (msz - bsd_ext) : 0u;
        if (!is_thin && !ar_range_ok(payload_off, payload_len, len)) {
            ar_err(diags, "ar: truncated archive member payload");
            goto fail;
        }

        if (cnt >= cap) {
            size_t nc = cap != 0u ? cap * 2u : 16u;
            ArParsedMember *nl = (ArParsedMember *)zeus_realloc_array(list, nc, sizeof(ArParsedMember));
            if (nl == NULL) { goto fail; }
            list = nl;
            cap = nc;
        }
        size_t nlen = strlen(name_buf);
        list[cnt].name = (char *)malloc(nlen + 1u);
        if (list[cnt].name == NULL) { goto fail; }
        memcpy(list[cnt].name, name_buf, nlen + 1u);
        list[cnt].len = payload_len;
        if (is_thin || payload_len == 0u) {
            list[cnt].data = NULL;
        } else {
            list[cnt].data = (uint8_t *)malloc(payload_len);
            if (list[cnt].data == NULL) {
                free(list[cnt].name);
                goto fail;
            }
            memcpy(list[cnt].data, buf + payload_off, payload_len);
        }
        cnt++;
        pos = is_thin ? data_off : (data_off + msz + (msz & 1u));
    }
    *out_members = list;
    *out_count = cnt;
    return true;

fail:
    for (size_t i = 0u; i < cnt; i++) {
        free(list[i].name);
        free(list[i].data);
    }
    free(list);
    return false;
}

bool zeus_ar_list(const char *ar_path, FILE *out, ZeusDiagList *diags) {
    if (ar_path == NULL || out == NULL) { return false; }
    size_t len = 0u;
    uint8_t *buf = ar_read_file(ar_path, &len);
    if (buf == NULL) {
        ar_err_path(diags, "ar: cannot read archive", ar_path);
        return false;
    }
    bool is_thin = false;
    ArParsedMember *members = NULL;
    size_t cnt = 0u;
    bool ok = ar_parse_existing(buf, len, &is_thin, &members, &cnt, diags);
    free(buf);
    if (!ok) { return false; }
    for (size_t i = 0u; i < cnt; i++) {
        fprintf(out, "%s\n", members[i].name);
        free(members[i].name);
        free(members[i].data);
    }
    free(members);
    return true;
}

bool zeus_ar_ranlib(const char *ar_path, ZeusDiagList *diags) {
    if (ar_path == NULL || ar_path[0] == '\0') {
        ar_err(diags, "ranlib: missing archive path");
        return false;
    }
    size_t len = 0u;
    uint8_t *buf = ar_read_file(ar_path, &len);
    if (buf == NULL) {
        ar_err_path(diags, "ranlib: cannot read archive", ar_path);
        return false;
    }
    bool is_thin = false;
    ArParsedMember *parsed = NULL;
    size_t cnt = 0u;
    bool ok = ar_parse_existing(buf, len, &is_thin, &parsed, &cnt, diags);
    free(buf);
    if (!ok) { return false; }
    if (is_thin) {
        /* Resolve thin member paths relative to archive directory and recreate */
        const char **mpaths = (cnt > 0u) ? (const char **)calloc(cnt, sizeof(const char *)) : NULL;
        char **owned = (cnt > 0u) ? (char **)calloc(cnt, sizeof(char *)) : NULL;
        if (cnt > 0u && (mpaths == NULL || owned == NULL)) {
            ok = false;
        }
        const char *sl = strrchr(ar_path, '/');
        size_t dir_len = sl != NULL ? (size_t)(sl - ar_path) + 1u : 0u;
        for (size_t i = 0u; ok && i < cnt; i++) {
            if (dir_len > 0u && parsed[i].name[0] != '/') {
                size_t pl = dir_len + strlen(parsed[i].name) + 1u;
                owned[i] = (char *)malloc(pl);
                if (owned[i] == NULL) { ok = false; break; }
                memcpy(owned[i], ar_path, dir_len);
                strcpy(owned[i] + dir_len, parsed[i].name);
                mpaths[i] = owned[i];
            } else {
                mpaths[i] = parsed[i].name;
            }
        }
        if (ok) {
            ZeusArOptions opts;
            memset(&opts, 0, sizeof(opts));
            opts.out_path = ar_path;
            opts.member_paths = mpaths;
            opts.member_count = cnt;
            opts.style = ZEUS_AR_GNU;
            opts.write_symtab = true;
            opts.is_thin = true;
            ok = zeus_ar_create(&opts, diags);
        }
        for (size_t i = 0u; i < cnt; i++) {
            free(owned != NULL ? owned[i] : NULL);
            free(parsed[i].name);
            free(parsed[i].data);
        }
        free(owned);
        free(mpaths);
        free(parsed);
        return ok;
    }

    /* Re-emit regular archive with sorted symbol table */
    ArSymVec syms;
    memset(&syms, 0, sizeof(syms));
    ZeusBuf gnu_longnames, symtab, out;
    zeus_buf_init(&gnu_longnames);
    zeus_buf_init(&symtab);
    zeus_buf_init(&out);
    uint32_t *gnu_offs = (cnt > 0u) ? (uint32_t *)calloc(cnt, sizeof(uint32_t)) : NULL;
    size_t *bsd_pads = (cnt > 0u) ? (size_t *)calloc(cnt, sizeof(size_t)) : NULL;
    size_t *file_offs = (cnt > 0u) ? (size_t *)calloc(cnt, sizeof(size_t)) : NULL;
    ZeusArStyle style = ZEUS_AR_AUTO;
    ok = false;
    if (cnt > 0u && (gnu_offs == NULL || bsd_pads == NULL || file_offs == NULL)) {
        ar_err(diags, "ranlib: out of memory");
        goto rl_cleanup;
    }

    for (size_t i = 0u; i < cnt; i++) {
        if (style == ZEUS_AR_AUTO && parsed[i].len >= 4u) {
            if (ar_rd32(parsed[i].data) == 0xfeedfacfu) { style = ZEUS_AR_BSD; }
            else if (memcmp(parsed[i].data, "\x7f""ELF", 4u) == 0 ||
                     ar_rd16(parsed[i].data) == 0xaa64u ||
                     ar_rd16(parsed[i].data) == 0x8664u) { style = ZEUS_AR_GNU; }
        }
        bool eok = true;
        if (parsed[i].len >= 4u && ar_rd32(parsed[i].data) == 0xfeedfacfu) {
            eok = ar_extract_macho64(parsed[i].data, parsed[i].len, (uint32_t)i, &syms);
        } else if (parsed[i].len >= 4u && memcmp(parsed[i].data, "\x7f""ELF", 4u) == 0) {
            eok = ar_extract_elf64(parsed[i].data, parsed[i].len, (uint32_t)i, &syms);
        } else if (parsed[i].len >= 20u) {
            eok = ar_extract_coff64(parsed[i].data, parsed[i].len, (uint32_t)i, &syms);
        }
        if (!eok) { goto rl_cleanup; }
    }
    if (style == ZEUS_AR_AUTO) {
#if defined(__APPLE__)
        style = ZEUS_AR_BSD;
#else
        style = ZEUS_AR_GNU;
#endif
    }
    if (style == ZEUS_AR_BSD && syms.count > 1u) {
        qsort(syms.data, (size_t)syms.count, sizeof(ArSymRec), ar_sym_cmp);
    }
    if (style == ZEUS_AR_GNU) {
        for (size_t i = 0u; i < cnt; i++) {
            size_t nl = strlen(parsed[i].name);
            if (nl > 15u) {
                gnu_offs[i] = (uint32_t)gnu_longnames.len;
                if (!zeus_buf_push_bytes(&gnu_longnames, parsed[i].name, nl) ||
                    !zeus_buf_push_bytes(&gnu_longnames, "/\n", 2u)) { goto rl_cleanup; }
            }
        }
    } else {
        for (size_t i = 0u; i < cnt; i++) {
            size_t nl = strlen(parsed[i].name);
            if (nl > 16u || strchr(parsed[i].name, ' ') != NULL) {
                bsd_pads[i] = (nl + 4u) & ~((size_t)3u);
            }
        }
    }

    size_t cur_off = 8u;
    size_t symtab_payload = 0u;
    size_t bsd_symname_len = 20u;
    size_t bsd_strtab_sz = 0u;
    if (syms.count > 0u) {
        if (style == ZEUS_AR_GNU) {
            symtab_payload = 4u + (size_t)syms.count * 4u;
            for (uint32_t s = 0u; s < syms.count; s++) {
                symtab_payload += strlen(syms.data[s].name) + 1u;
            }
        } else {
            for (uint32_t s = 0u; s < syms.count; s++) {
                bsd_strtab_sz += strlen(syms.data[s].name) + 1u;
            }
            bsd_strtab_sz = (bsd_strtab_sz + 7u) & ~((size_t)7u);
            symtab_payload = bsd_symname_len + 4u + (size_t)syms.count * 8u + 4u + bsd_strtab_sz;
        }
        cur_off += 60u + symtab_payload + (symtab_payload & 1u);
    }
    if (style == ZEUS_AR_GNU && gnu_longnames.len > 0u) {
        cur_off += 60u + gnu_longnames.len + (gnu_longnames.len & 1u);
    }
    for (size_t i = 0u; i < cnt; i++) {
        file_offs[i] = cur_off;
        size_t payload = parsed[i].len + (style == ZEUS_AR_BSD ? bsd_pads[i] : 0u);
        cur_off += 60u + payload + (payload & 1u);
    }

    if (!zeus_buf_push_bytes(&out, "!<arch>\n", 8u)) { goto rl_cleanup; }
    if (syms.count > 0u) {
        if (style == ZEUS_AR_GNU) {
            if (!ar_push_be32(&symtab, syms.count)) { goto rl_cleanup; }
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!ar_push_be32(&symtab, (uint32_t)file_offs[syms.data[s].member_idx])) { goto rl_cleanup; }
            }
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!zeus_buf_push_bytes(&symtab, syms.data[s].name, strlen(syms.data[s].name) + 1u)) {
                    goto rl_cleanup;
                }
            }
            if (!ar_push_hdr(&out, "/", symtab.len) ||
                !zeus_buf_push_bytes(&out, symtab.data, symtab.len) ||
                ((symtab.len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) { goto rl_cleanup; }
        } else {
            static const char k_symdef[20] = "__.SYMDEF SORTED\0\0\0";
            if (!zeus_buf_push_bytes(&symtab, k_symdef, bsd_symname_len) ||
                !zeus_buf_push_le32(&symtab, syms.count * 8u)) { goto rl_cleanup; }
            uint32_t stroff = 0u;
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!zeus_buf_push_le32(&symtab, stroff) ||
                    !zeus_buf_push_le32(&symtab, (uint32_t)file_offs[syms.data[s].member_idx])) {
                    goto rl_cleanup;
                }
                stroff += (uint32_t)(strlen(syms.data[s].name) + 1u);
            }
            if (!zeus_buf_push_le32(&symtab, (uint32_t)bsd_strtab_sz)) { goto rl_cleanup; }
            size_t str_start = symtab.len;
            for (uint32_t s = 0u; s < syms.count; s++) {
                if (!zeus_buf_push_bytes(&symtab, syms.data[s].name, strlen(syms.data[s].name) + 1u)) {
                    goto rl_cleanup;
                }
            }
            if (symtab.len - str_start < bsd_strtab_sz &&
                !zeus_buf_push_zero(&symtab, bsd_strtab_sz - (symtab.len - str_start))) {
                goto rl_cleanup;
            }
            char nf[24];
            (void)snprintf(nf, sizeof(nf), "#1/%zu", bsd_symname_len);
            if (!ar_push_hdr(&out, nf, symtab.len) ||
                !zeus_buf_push_bytes(&out, symtab.data, symtab.len) ||
                ((symtab.len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) { goto rl_cleanup; }
        }
    }
    if (style == ZEUS_AR_GNU && gnu_longnames.len > 0u) {
        if (!ar_push_hdr(&out, "//", gnu_longnames.len) ||
            !zeus_buf_push_bytes(&out, gnu_longnames.data, gnu_longnames.len) ||
            ((gnu_longnames.len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) { goto rl_cleanup; }
    }
    for (size_t i = 0u; i < cnt; i++) {
        char nf[32];
        size_t nl = strlen(parsed[i].name);
        if (style == ZEUS_AR_GNU) {
            if (nl <= 15u) { (void)snprintf(nf, sizeof(nf), "%s/", parsed[i].name); }
            else { (void)snprintf(nf, sizeof(nf), "/%u", gnu_offs[i]); }
            if (!ar_push_hdr(&out, nf, parsed[i].len) ||
                (parsed[i].len > 0u && !zeus_buf_push_bytes(&out, parsed[i].data, parsed[i].len)) ||
                ((parsed[i].len & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) { goto rl_cleanup; }
        } else {
            size_t payload = parsed[i].len + bsd_pads[i];
            if (bsd_pads[i] > 0u) { (void)snprintf(nf, sizeof(nf), "#1/%zu", bsd_pads[i]); }
            else { (void)snprintf(nf, sizeof(nf), "%s", parsed[i].name); }
            if (!ar_push_hdr(&out, nf, payload)) { goto rl_cleanup; }
            if (bsd_pads[i] > 0u) {
                if (!zeus_buf_push_bytes(&out, parsed[i].name, nl) ||
                    !zeus_buf_push_zero(&out, bsd_pads[i] - nl)) { goto rl_cleanup; }
            }
            if ((parsed[i].len > 0u && !zeus_buf_push_bytes(&out, parsed[i].data, parsed[i].len)) ||
                ((payload & 1u) != 0u && !zeus_buf_push_u8(&out, '\n'))) { goto rl_cleanup; }
        }
    }
    (void)remove(ar_path);
    FILE *fp = fopen(ar_path, "wb");
    if (fp == NULL) {
        ar_err_path(diags, "ranlib: cannot write archive", ar_path);
        goto rl_cleanup;
    }
    bool w_ok = (fwrite(out.data, 1u, out.len, fp) == out.len);
    if (fclose(fp) != 0) { w_ok = false; }
    ok = w_ok;

rl_cleanup:
    for (size_t i = 0u; i < cnt; i++) {
        free(parsed[i].name);
        free(parsed[i].data);
    }
    free(parsed);
    free(gnu_offs);
    free(bsd_pads);
    free(file_offs);
    ar_symvec_free(&syms);
    zeus_buf_free(&gnu_longnames);
    zeus_buf_free(&symtab);
    zeus_buf_free(&out);
    return ok;
}
