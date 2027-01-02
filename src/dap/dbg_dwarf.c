#include "dap/dbg_dwarf.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Safe Little-Endian & Allocation Helpers (strict ISO C11, zero UB)
 * ========================================================================= */

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32);
}

static bool rd_uleb(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out) {
    uint64_t res = 0u;
    unsigned shift = 0u;
    while (*pos < len) {
        uint8_t b = buf[(*pos)++];
        if (shift < 64u) {
            res |= (uint64_t)(b & 0x7fu) << shift;
        }
        if ((b & 0x80u) == 0u) {
            *out = res;
            return true;
        }
        shift += 7u;
        if (shift >= 70u) { return false; }
    }
    return false;
}

static bool rd_sleb(const uint8_t *buf, size_t len, size_t *pos, int64_t *out) {
    uint64_t res = 0u;
    unsigned shift = 0u;
    uint8_t b = 0u;
    while (*pos < len) {
        b = buf[(*pos)++];
        if (shift < 64u) {
            res |= (uint64_t)(b & 0x7fu) << shift;
        }
        shift += 7u;
        if ((b & 0x80u) == 0u) {
            if (shift < 64u && (b & 0x40u) != 0u) {
                res |= (~(uint64_t)0u) << shift;
            }
            *out = (int64_t)res;
            return true;
        }
        if (shift >= 70u) { return false; }
    }
    return false;
}

static char *dw_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static const char *dw_basename(const char *p) {
    if (p == NULL) { return ""; }
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = s1;
    if (s2 != NULL && (s == NULL || s2 > s)) { s = s2; }
    return s != NULL ? s + 1 : p;
}

static bool dw_paths_match(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    if (strcmp(a, b) == 0) { return true; }
    return strcmp(dw_basename(a), dw_basename(b)) == 0;
}

static uint8_t *dw_read_file(const char *path, size_t *out_len) {
    *out_len = 0u;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 256L * 1024L * 1024L) { fclose(fp); return NULL; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    uint8_t *data = (uint8_t *)malloc((size_t)sz);
    if (data == NULL) { fclose(fp); return NULL; }
    size_t nr = fread(data, 1u, (size_t)sz, fp);
    fclose(fp);
    if (nr != (size_t)sz) { free(data); return NULL; }
    *out_len = (size_t)sz;
    return data;
}

static uint32_t dw_add_file(DbgDwarf *dw, const char *dir, const char *name) {
    if (name == NULL || name[0] == '\0') { return 0u; }
    char full[1024];
    const char *use = name;
    if (dir != NULL && dir[0] != '\0' && name[0] != '/' &&
        !(isalpha((unsigned char)name[0]) && name[1] == ':')) {
        (void)snprintf(full, sizeof(full), "%s/%s", dir, name);
        use = full;
    }
    for (size_t i = 0u; i < dw->file_count; i++) {
        if (dw->files[i] != NULL && strcmp(dw->files[i], use) == 0) {
            return (uint32_t)(i + 1u);
        }
    }
    if (dw->file_count == dw->file_cap) {
        size_t ncap = dw->file_cap != 0u ? dw->file_cap * 2u : 16u;
        char **nf = (char **)realloc(dw->files, ncap * sizeof(char *));
        if (nf == NULL) { return 0u; }
        dw->files = nf;
        dw->file_cap = ncap;
    }
    dw->files[dw->file_count++] = dw_strdup(use);
    return (uint32_t)dw->file_count;
}

static void dw_add_line(DbgDwarf *dw, uint64_t addr, uint32_t file_idx,
                        uint32_t line, bool is_stmt, bool end_seq) {
    if (dw->line_count == dw->line_cap) {
        size_t ncap = dw->line_cap != 0u ? dw->line_cap * 2u : 64u;
        DbgLineEntry *nl = (DbgLineEntry *)realloc(dw->lines, ncap * sizeof(DbgLineEntry));
        if (nl == NULL) { return; }
        dw->lines = nl;
        dw->line_cap = ncap;
    }
    DbgLineEntry *e = &dw->lines[dw->line_count++];
    e->addr = addr;
    e->file_idx = file_idx;
    e->line = line;
    e->is_stmt = is_stmt;
    e->end_seq = end_seq;
}

static void dw_add_sym(DbgDwarf *dw, const char *name, uint64_t addr,
                       uint64_t size, bool is_func) {
    if (name == NULL || name[0] == '\0' || addr == 0u) { return; }
    if (dw->sym_count == dw->sym_cap) {
        size_t ncap = dw->sym_cap != 0u ? dw->sym_cap * 2u : 64u;
        DbgSym *ns = (DbgSym *)realloc(dw->syms, ncap * sizeof(DbgSym));
        if (ns == NULL) { return; }
        dw->syms = ns;
        dw->sym_cap = ncap;
    }
    DbgSym *s = &dw->syms[dw->sym_count++];
    s->name = dw_strdup(name);
    s->addr = addr;
    s->size = size;
    s->is_func = is_func;
}

static DbgType *dw_add_type(DbgDwarf *dw, uint64_t die_off, DbgTypeKind kind) {
    if (dw->type_count == dw->type_cap) {
        size_t ncap = dw->type_cap != 0u ? dw->type_cap * 2u : 32u;
        DbgType *nt = (DbgType *)realloc(dw->types, ncap * sizeof(DbgType));
        if (nt == NULL) { return NULL; }
        dw->types = nt;
        dw->type_cap = ncap;
    }
    DbgType *t = &dw->types[dw->type_count++];
    memset(t, 0, sizeof(*t));
    t->die_off = die_off;
    t->kind = kind;
    return t;
}

static DbgFunc *dw_add_func(DbgDwarf *dw) {
    if (dw->func_count == dw->func_cap) {
        size_t ncap = dw->func_cap != 0u ? dw->func_cap * 2u : 16u;
        DbgFunc *nf = (DbgFunc *)realloc(dw->funcs, ncap * sizeof(DbgFunc));
        if (nf == NULL) { return NULL; }
        dw->funcs = nf;
        dw->func_cap = ncap;
    }
    DbgFunc *f = &dw->funcs[dw->func_count++];
    memset(f, 0, sizeof(*f));
    return f;
}

static void dw_func_add_var(DbgFunc *f, const DbgVar *v) {
    if (f == NULL || v == NULL) { return; }
    if (f->var_count == f->var_cap) {
        size_t ncap = f->var_cap != 0u ? f->var_cap * 2u : 8u;
        DbgVar *nv = (DbgVar *)realloc(f->vars, ncap * sizeof(DbgVar));
        if (nv == NULL) { return; }
        f->vars = nv;
        f->var_cap = ncap;
    }
    f->vars[f->var_count++] = *v;
}

static void dw_add_global(DbgDwarf *dw, const DbgVar *v) {
    if (dw->global_count == dw->global_cap) {
        size_t ncap = dw->global_cap != 0u ? dw->global_cap * 2u : 8u;
        DbgVar *nv = (DbgVar *)realloc(dw->globals, ncap * sizeof(DbgVar));
        if (nv == NULL) { return; }
        dw->globals = nv;
        dw->global_cap = ncap;
    }
    dw->globals[dw->global_count++] = *v;
}

/* =========================================================================
 * Section Slice Carrier
 * ========================================================================= */

typedef struct DwSections {
    const uint8_t *debug_line;
    size_t debug_line_len;
    const uint8_t *debug_line_str;
    size_t debug_line_str_len;
    const uint8_t *debug_info;
    size_t debug_info_len;
    const uint8_t *debug_abbrev;
    size_t debug_abbrev_len;
    const uint8_t *debug_str;
    size_t debug_str_len;
    const uint8_t *debug_str_offs;
    size_t debug_str_offs_len;
    const uint8_t *debug_addr;
    size_t debug_addr_len;
    const uint8_t *eh_frame;
    size_t eh_frame_len;
    uint64_t eh_frame_vaddr;
} DwSections;

static const char *dw_lookup_strx(const DwSections *secs, size_t str_offs_base, uint64_t idx) {
    if (secs->debug_str == NULL || secs->debug_str_offs == NULL) { return NULL; }
    size_t off = str_offs_base + (size_t)idx * 4u;
    if (off + 4u > secs->debug_str_offs_len) { return NULL; }
    uint32_t soff = rd_u32(secs->debug_str_offs + off);
    if (soff >= secs->debug_str_len) { return NULL; }
    return (const char *)(secs->debug_str + soff);
}

static uint64_t dw_lookup_addrx(const DwSections *secs, size_t addr_base,
                                uint8_t addr_size, uint64_t idx) {
    if (secs->debug_addr == NULL) { return 0u; }
    size_t off = addr_base + (size_t)idx * (size_t)addr_size;
    if (off + addr_size > secs->debug_addr_len) { return 0u; }
    return (addr_size == 8u) ? rd_u64(secs->debug_addr + off) : rd_u32(secs->debug_addr + off);
}

/* =========================================================================
 * DWARF4/5 .debug_line Decoder
 * ========================================================================= */

static void dw_parse_debug_line(DbgDwarf *dw, const DwSections *secs) {
    const uint8_t *sec = secs->debug_line;
    size_t sec_len = secs->debug_line_len;
    size_t pos = 0u;
    while (pos + 12u <= sec_len) {
        uint32_t unit_len = rd_u32(sec + pos);
        pos += 4u;
        if (unit_len == 0u || unit_len == 0xffffffffu) { break; }
        if (pos + (size_t)unit_len > sec_len) { break; }
        size_t unit_end = pos + (size_t)unit_len;

        if (pos + 2u > unit_end) { pos = unit_end; continue; }
        uint16_t version = rd_u16(sec + pos);
        pos += 2u;

        uint8_t addr_size = 8u;
        if (version >= 5u) {
            if (pos + 2u > unit_end) { pos = unit_end; continue; }
            addr_size = sec[pos++];
            pos++; /* segment_selector_size */
        }

        if (pos + 4u > unit_end) { pos = unit_end; continue; }
        uint32_t hdr_len = rd_u32(sec + pos);
        pos += 4u;
        if (pos + (size_t)hdr_len > unit_end) { pos = unit_end; continue; }
        size_t prog_start = pos + (size_t)hdr_len;

        if (pos + 5u > prog_start) { pos = unit_end; continue; }
        uint8_t min_inst_len = sec[pos++];
        if (min_inst_len == 0u) { min_inst_len = 1u; }
        uint8_t max_ops_per_inst = 1u;
        if (version >= 4u) {
            max_ops_per_inst = sec[pos++];
            if (max_ops_per_inst == 0u) { max_ops_per_inst = 1u; }
        }
        uint8_t default_is_stmt = sec[pos++];
        int8_t line_base = (int8_t)sec[pos++];
        uint8_t line_range = sec[pos++];
        if (line_range == 0u) { line_range = 1u; }
        uint8_t opcode_base = sec[pos++];

        uint8_t std_lengths[32];
        memset(std_lengths, 0, sizeof(std_lengths));
        for (uint8_t op = 1u; op < opcode_base && pos < prog_start; op++) {
            uint8_t l = sec[pos++];
            if (op < 32u) { std_lengths[op] = l; }
        }

        /* Include directories & file table */
        const char *dirs[256];
        size_t dir_count = 0u;
        uint32_t file_map[512];
        size_t file_map_count = 0u;

        if (version < 5u) {
            while (pos < prog_start && sec[pos] != 0u) {
                const char *dstr = (const char *)(sec + pos);
                if (dir_count < 256u) { dirs[dir_count++] = dstr; }
                while (pos < prog_start && sec[pos] != 0u) { pos++; }
                if (pos < prog_start) { pos++; }
            }
            if (pos < prog_start && sec[pos] == 0u) { pos++; }

            while (pos < prog_start && sec[pos] != 0u) {
                const char *fname = (const char *)(sec + pos);
                while (pos < prog_start && sec[pos] != 0u) { pos++; }
                if (pos < prog_start) { pos++; }
                uint64_t dir_idx = 0u, mtime = 0u, fsz = 0u;
                (void)rd_uleb(sec, prog_start, &pos, &dir_idx);
                (void)rd_uleb(sec, prog_start, &pos, &mtime);
                (void)rd_uleb(sec, prog_start, &pos, &fsz);
                const char *dstr = (dir_idx > 0u && dir_idx <= dir_count) ? dirs[dir_idx - 1u] : NULL;
                uint32_t gidx = dw_add_file(dw, dstr, fname);
                if (file_map_count < 512u) { file_map[file_map_count++] = gidx; }
            }
        } else {
            /* Minimal DWARF 5 directory + file name table (form DW_FORM_string / line_strp) */
            if (pos < prog_start) {
                uint8_t df_cnt = sec[pos++];
                uint64_t df_forms[16];
                for (uint8_t i = 0u; i < df_cnt && i < 16u; i++) {
                    uint64_t ct = 0u, fm = 0u;
                    (void)rd_uleb(sec, prog_start, &pos, &ct);
                    (void)rd_uleb(sec, prog_start, &pos, &fm);
                    df_forms[i] = fm;
                }
                uint64_t dcnt = 0u;
                (void)rd_uleb(sec, prog_start, &pos, &dcnt);
                for (uint64_t i = 0u; i < dcnt && pos < prog_start; i++) {
                    const char *dstr = NULL;
                    for (uint8_t j = 0u; j < df_cnt && j < 16u; j++) {
                        if (df_forms[j] == 0x08u) {
                            dstr = (const char *)(sec + pos);
                            while (pos < prog_start && sec[pos] != 0u) { pos++; }
                            if (pos < prog_start) { pos++; }
                        } else if (df_forms[j] == 0x0eu) {
                            if (pos + 4u <= prog_start) {
                                uint32_t soff = rd_u32(sec + pos);
                                pos += 4u;
                                if (secs->debug_str != NULL && soff < secs->debug_str_len) {
                                    dstr = (const char *)(secs->debug_str + soff);
                                }
                            }
                        } else if (df_forms[j] == 0x1fu) {
                            if (pos + 4u <= prog_start) {
                                uint32_t soff = rd_u32(sec + pos);
                                pos += 4u;
                                if (secs->debug_line_str != NULL && soff < secs->debug_line_str_len) {
                                    dstr = (const char *)(secs->debug_line_str + soff);
                                }
                            }
                        } else if (df_forms[j] == 0x1au || df_forms[j] == 0x25u) {
                            uint64_t idx = 0u;
                            if (df_forms[j] == 0x25u) {
                                if (pos < prog_start) { idx = sec[pos++]; }
                            } else {
                                (void)rd_uleb(sec, prog_start, &pos, &idx);
                            }
                            dstr = dw_lookup_strx(secs, 8u, idx);
                        }
                    }
                    if (dir_count < 256u) { dirs[dir_count++] = dstr; }
                }
            }
            if (pos < prog_start) {
                uint8_t ff_cnt = sec[pos++];
                uint64_t ff_types[16], ff_forms[16];
                for (uint8_t i = 0u; i < ff_cnt && i < 16u; i++) {
                    (void)rd_uleb(sec, prog_start, &pos, &ff_types[i]);
                    (void)rd_uleb(sec, prog_start, &pos, &ff_forms[i]);
                }
                uint64_t fcnt = 0u;
                (void)rd_uleb(sec, prog_start, &pos, &fcnt);
                for (uint64_t i = 0u; i < fcnt && pos < prog_start; i++) {
                    const char *fname = NULL;
                    uint64_t didx = 0u;
                    for (uint8_t j = 0u; j < ff_cnt && j < 16u; j++) {
                        uint64_t fm = ff_forms[j];
                        if (fm == 0x08u) {
                            const char *s = (const char *)(sec + pos);
                            if (ff_types[j] == 1u) { fname = s; }
                            while (pos < prog_start && sec[pos] != 0u) { pos++; }
                            if (pos < prog_start) { pos++; }
                        } else if (fm == 0x0bu) {
                            uint64_t v = (pos < prog_start) ? sec[pos++] : 0u;
                            if (ff_types[j] == 2u) { didx = v; }
                        } else if (fm == 0x0fu) {
                            uint64_t v = 0u;
                            (void)rd_uleb(sec, prog_start, &pos, &v);
                            if (ff_types[j] == 2u) { didx = v; }
                        } else if (fm == 0x0eu) {
                            if (pos + 4u <= prog_start) {
                                uint32_t soff = rd_u32(sec + pos);
                                pos += 4u;
                                if (ff_types[j] == 1u && secs->debug_str != NULL &&
                                    soff < secs->debug_str_len) {
                                    fname = (const char *)(secs->debug_str + soff);
                                }
                            }
                        } else if (fm == 0x1fu) {
                            if (pos + 4u <= prog_start) {
                                uint32_t soff = rd_u32(sec + pos);
                                pos += 4u;
                                if (ff_types[j] == 1u && secs->debug_line_str != NULL &&
                                    soff < secs->debug_line_str_len) {
                                    fname = (const char *)(secs->debug_line_str + soff);
                                }
                            }
                        } else if (fm == 0x1au || fm == 0x25u) {
                            uint64_t idx = 0u;
                            if (fm == 0x25u) {
                                if (pos < prog_start) { idx = sec[pos++]; }
                            } else {
                                (void)rd_uleb(sec, prog_start, &pos, &idx);
                            }
                            if (ff_types[j] == 1u) { fname = dw_lookup_strx(secs, 8u, idx); }
                        } else if (fm == 0x06u) {
                            if (pos + 4u <= prog_start) { pos += 4u; }
                        } else if (fm == 0x05u) {
                            if (pos + 2u <= prog_start) { pos += 2u; }
                        } else if (fm == 0x07u) {
                            if (pos + 8u <= prog_start) { pos += 8u; }
                        } else if (fm == 0x1eu) {
                            if (pos + 16u <= prog_start) { pos += 16u; }
                        }
                    }
                    const char *dstr = (didx < dir_count) ? dirs[didx] : NULL;
                    uint32_t gidx = dw_add_file(dw, dstr, fname);
                    if (file_map_count < 512u) { file_map[file_map_count++] = gidx; }
                }
            }
        }

        /* Execute line number program */
        pos = prog_start;
        uint64_t reg_addr = 0u;
        uint32_t reg_file = 1u;
        int64_t reg_line = 1;
        bool reg_is_stmt = (default_is_stmt != 0u);
        (void)max_ops_per_inst;
        (void)addr_size;

        while (pos < unit_end) {
            uint8_t op = sec[pos++];
            if (op == 0u) {
                uint64_t ext_len = 0u;
                if (!rd_uleb(sec, unit_end, &pos, &ext_len)) { break; }
                if (pos + (size_t)ext_len > unit_end) { break; }
                size_t ext_end = pos + (size_t)ext_len;
                if (ext_len > 0u) {
                    uint8_t ext_op = sec[pos++];
                    if (ext_op == 1u) { /* DW_LNE_end_sequence */
                        uint32_t fidx = (version >= 5u)
                                            ? (reg_file < file_map_count ? file_map[reg_file] : 0u)
                                            : ((reg_file >= 1u && reg_file <= file_map_count)
                                                   ? file_map[reg_file - 1u]
                                                   : 0u);
                        dw_add_line(dw, reg_addr, fidx,
                                    reg_line > 0 ? (uint32_t)reg_line : 0u,
                                    reg_is_stmt, true);
                        reg_addr = 0u;
                        reg_file = 1u;
                        reg_line = 1;
                        reg_is_stmt = (default_is_stmt != 0u);
                    } else if (ext_op == 2u) { /* DW_LNE_set_address */
                        if (ext_end - pos == 8u) {
                            reg_addr = rd_u64(sec + pos);
                        } else if (ext_end - pos == 4u) {
                            reg_addr = rd_u32(sec + pos);
                        }
                    } else if (ext_op == 3u) { /* DW_LNE_define_file */
                        const char *fname = (const char *)(sec + pos);
                        while (pos < ext_end && sec[pos] != 0u) { pos++; }
                        if (pos < ext_end) { pos++; }
                        uint64_t didx = 0u, mt = 0u, sz = 0u;
                        (void)rd_uleb(sec, ext_end, &pos, &didx);
                        (void)rd_uleb(sec, ext_end, &pos, &mt);
                        (void)rd_uleb(sec, ext_end, &pos, &sz);
                        const char *dstr = (didx > 0u && didx <= dir_count) ? dirs[didx - 1u] : NULL;
                        uint32_t gidx = dw_add_file(dw, dstr, fname);
                        if (file_map_count < 512u) { file_map[file_map_count++] = gidx; }
                    }
                }
                pos = ext_end;
            } else if (op < opcode_base) {
                switch (op) {
                case 1u: { /* DW_LNS_copy */
                    uint32_t fidx = (version >= 5u)
                                        ? (reg_file < file_map_count ? file_map[reg_file] : 0u)
                                        : ((reg_file >= 1u && reg_file <= file_map_count)
                                               ? file_map[reg_file - 1u]
                                               : 0u);
                    dw_add_line(dw, reg_addr, fidx,
                                reg_line > 0 ? (uint32_t)reg_line : 0u,
                                reg_is_stmt, false);
                    break;
                }
                case 2u: { /* DW_LNS_advance_pc */
                    uint64_t adv = 0u;
                    if (rd_uleb(sec, unit_end, &pos, &adv)) {
                        reg_addr += adv * (uint64_t)min_inst_len;
                    }
                    break;
                }
                case 3u: { /* DW_LNS_advance_line */
                    int64_t adv = 0;
                    if (rd_sleb(sec, unit_end, &pos, &adv)) { reg_line += adv; }
                    break;
                }
                case 4u: { /* DW_LNS_set_file */
                    uint64_t f = 0u;
                    if (rd_uleb(sec, unit_end, &pos, &f)) { reg_file = (uint32_t)f; }
                    break;
                }
                case 5u: { /* DW_LNS_set_column */
                    uint64_t c = 0u;
                    (void)rd_uleb(sec, unit_end, &pos, &c);
                    break;
                }
                case 6u: /* DW_LNS_negate_stmt */
                    reg_is_stmt = !reg_is_stmt;
                    break;
                case 7u: /* DW_LNS_set_basic_block */
                    break;
                case 8u: { /* DW_LNS_const_add_pc */
                    uint8_t adj = (uint8_t)(255u - opcode_base);
                    reg_addr += (uint64_t)(adj / line_range) * (uint64_t)min_inst_len;
                    break;
                }
                case 9u: { /* DW_LNS_fixed_advance_pc */
                    if (pos + 2u <= unit_end) {
                        reg_addr += (uint64_t)rd_u16(sec + pos);
                        pos += 2u;
                    }
                    break;
                }
                default: {
                    uint8_t nops = op < 32u ? std_lengths[op] : 0u;
                    for (uint8_t k = 0u; k < nops; k++) {
                        uint64_t dummy = 0u;
                        (void)rd_uleb(sec, unit_end, &pos, &dummy);
                    }
                    break;
                }
                }
            } else {
                uint8_t adj = (uint8_t)(op - opcode_base);
                reg_addr += (uint64_t)(adj / line_range) * (uint64_t)min_inst_len;
                reg_line += (int64_t)line_base + (int64_t)(adj % line_range);
                uint32_t fidx = (version >= 5u)
                                    ? (reg_file < file_map_count ? file_map[reg_file] : 0u)
                                    : ((reg_file >= 1u && reg_file <= file_map_count)
                                           ? file_map[reg_file - 1u]
                                           : 0u);
                dw_add_line(dw, reg_addr, fidx,
                            reg_line > 0 ? (uint32_t)reg_line : 0u,
                            reg_is_stmt, false);
            }
        }
        pos = unit_end;
    }
    if (dw->line_count > 0u) { dw->has_dwarf = true; }
}

/* =========================================================================
 * DWARF4/5 .debug_abbrev + .debug_info Decoder
 * ========================================================================= */

typedef struct DwAbbrevAttr {
    uint64_t name;
    uint64_t form;
    int64_t implicit_const;
} DwAbbrevAttr;

typedef struct DwAbbrevDecl {
    uint64_t code;
    uint64_t tag;
    bool has_children;
    DwAbbrevAttr attrs[32];
    size_t attr_count;
} DwAbbrevDecl;

typedef struct DwAbbrevTable {
    DwAbbrevDecl *decls;
    size_t count;
    size_t cap;
} DwAbbrevTable;

static void dw_abbrev_free(DwAbbrevTable *t) {
    free(t->decls);
    memset(t, 0, sizeof(*t));
}

static bool dw_parse_abbrev_table(const uint8_t *sec, size_t sec_len, size_t off,
                                  DwAbbrevTable *out) {
    memset(out, 0, sizeof(*out));
    if (sec == NULL || off >= sec_len) { return false; }
    size_t pos = off;
    while (pos < sec_len) {
        uint64_t code = 0u;
        if (!rd_uleb(sec, sec_len, &pos, &code)) { break; }
        if (code == 0u) { break; }
        uint64_t tag = 0u;
        if (!rd_uleb(sec, sec_len, &pos, &tag)) { break; }
        if (pos >= sec_len) { break; }
        bool has_ch = (sec[pos++] != 0u);

        if (out->count == out->cap) {
            size_t ncap = out->cap != 0u ? out->cap * 2u : 32u;
            DwAbbrevDecl *nd = (DwAbbrevDecl *)realloc(out->decls, ncap * sizeof(DwAbbrevDecl));
            if (nd == NULL) { dw_abbrev_free(out); return false; }
            out->decls = nd;
            out->cap = ncap;
        }
        DwAbbrevDecl *d = &out->decls[out->count++];
        memset(d, 0, sizeof(*d));
        d->code = code;
        d->tag = tag;
        d->has_children = has_ch;

        for (;;) {
            uint64_t aname = 0u, aform = 0u;
            if (!rd_uleb(sec, sec_len, &pos, &aname)) { break; }
            if (!rd_uleb(sec, sec_len, &pos, &aform)) { break; }
            if (aname == 0u && aform == 0u) { break; }
            int64_t iconst = 0;
            if (aform == 0x21u) { /* DW_FORM_implicit_const */
                (void)rd_sleb(sec, sec_len, &pos, &iconst);
            }
            if (d->attr_count < 32u) {
                d->attrs[d->attr_count].name = aname;
                d->attrs[d->attr_count].form = aform;
                d->attrs[d->attr_count].implicit_const = iconst;
                d->attr_count++;
            }
        }
    }
    return true;
}

static const DwAbbrevDecl *dw_abbrev_find(const DwAbbrevTable *t, uint64_t code) {
    for (size_t i = 0u; i < t->count; i++) {
        if (t->decls[i].code == code) { return &t->decls[i]; }
    }
    return NULL;
}

typedef struct DwAttrVal {
    uint64_t uval;
    int64_t sval;
    const char *str;
    const uint8_t *block;
    size_t block_len;
    bool is_signed;
} DwAttrVal;

static bool dw_read_form(const uint8_t *sec, size_t end, size_t *pos,
                         uint64_t form, int64_t implicit_const,
                         uint8_t addr_size, size_t cu_off,
                         size_t str_offs_base, size_t addr_base,
                         const DwSections *secs, DwAttrVal *out) {
    memset(out, 0, sizeof(*out));
    switch (form) {
    case 0x01u: /* DW_FORM_addr */
        if (*pos + addr_size > end) { return false; }
        out->uval = (addr_size == 8u) ? rd_u64(sec + *pos) : rd_u32(sec + *pos);
        *pos += addr_size;
        return true;
    case 0x03u: { /* DW_FORM_block2 */
        if (*pos + 2u > end) { return false; }
        uint16_t n = rd_u16(sec + *pos);
        *pos += 2u;
        if (*pos + n > end) { return false; }
        out->block = sec + *pos;
        out->block_len = n;
        *pos += n;
        return true;
    }
    case 0x04u: { /* DW_FORM_block4 */
        if (*pos + 4u > end) { return false; }
        uint32_t n = rd_u32(sec + *pos);
        *pos += 4u;
        if (*pos + n > end) { return false; }
        out->block = sec + *pos;
        out->block_len = n;
        *pos += n;
        return true;
    }
    case 0x05u: /* DW_FORM_data2 */
        if (*pos + 2u > end) { return false; }
        out->uval = rd_u16(sec + *pos);
        out->sval = (int64_t)(int16_t)out->uval;
        *pos += 2u;
        return true;
    case 0x06u: /* DW_FORM_data4 */
        if (*pos + 4u > end) { return false; }
        out->uval = rd_u32(sec + *pos);
        out->sval = (int64_t)(int32_t)out->uval;
        *pos += 4u;
        return true;
    case 0x07u: /* DW_FORM_data8 */
        if (*pos + 8u > end) { return false; }
        out->uval = rd_u64(sec + *pos);
        out->sval = (int64_t)out->uval;
        *pos += 8u;
        return true;
    case 0x08u: { /* DW_FORM_string */
        out->str = (const char *)(sec + *pos);
        while (*pos < end && sec[*pos] != 0u) { (*pos)++; }
        if (*pos >= end) { out->str = NULL; return false; }
        (*pos)++;
        return true;
    }
    case 0x09u: /* DW_FORM_block */
    case 0x18u: { /* DW_FORM_exprloc */
        uint64_t n = 0u;
        if (!rd_uleb(sec, end, pos, &n) || n > (uint64_t)(end - *pos)) { return false; }
        out->block = sec + *pos;
        out->block_len = (size_t)n;
        *pos += (size_t)n;
        return true;
    }
    case 0x0au: { /* DW_FORM_block1 */
        if (*pos + 1u > end) { return false; }
        uint8_t n = sec[(*pos)++];
        if (*pos + n > end) { return false; }
        out->block = sec + *pos;
        out->block_len = n;
        *pos += n;
        return true;
    }
    case 0x0bu: /* DW_FORM_data1 */
    case 0x0cu: /* DW_FORM_flag */
        if (*pos + 1u > end) { return false; }
        out->uval = sec[(*pos)++];
        out->sval = (int64_t)out->uval;
        return true;
    case 0x0du: /* DW_FORM_sdata */
        out->is_signed = true;
        if (!rd_sleb(sec, end, pos, &out->sval)) { return false; }
        out->uval = (uint64_t)out->sval;
        return true;
    case 0x0eu: { /* DW_FORM_strp */
        if (*pos + 4u > end) { return false; }
        uint32_t soff = rd_u32(sec + *pos);
        *pos += 4u;
        if (secs->debug_str != NULL && soff < secs->debug_str_len &&
            memchr(secs->debug_str + soff, 0, secs->debug_str_len - soff) != NULL) {
            out->str = (const char *)(secs->debug_str + soff);
        }
        return true;
    }
    case 0x0fu: /* DW_FORM_udata */
        return rd_uleb(sec, end, pos, &out->uval);
    case 0x10u: /* DW_FORM_ref_addr */
    case 0x17u: /* DW_FORM_sec_offset */
        if (*pos + 4u > end) { return false; }
        out->uval = rd_u32(sec + *pos);
        *pos += 4u;
        return true;
    case 0x11u: /* DW_FORM_ref1 */
        if (*pos + 1u > end) { return false; }
        out->uval = (uint64_t)cu_off + sec[(*pos)++];
        return true;
    case 0x12u: /* DW_FORM_ref2 */
        if (*pos + 2u > end) { return false; }
        out->uval = (uint64_t)cu_off + rd_u16(sec + *pos);
        *pos += 2u;
        return true;
    case 0x13u: /* DW_FORM_ref4 */
        if (*pos + 4u > end) { return false; }
        out->uval = (uint64_t)cu_off + rd_u32(sec + *pos);
        *pos += 4u;
        return true;
    case 0x14u: /* DW_FORM_ref8 */
        if (*pos + 8u > end) { return false; }
        out->uval = (uint64_t)cu_off + rd_u64(sec + *pos);
        *pos += 8u;
        return true;
    case 0x15u: { /* DW_FORM_ref_udata */
        uint64_t v = 0u;
        if (!rd_uleb(sec, end, pos, &v)) { return false; }
        out->uval = (uint64_t)cu_off + v;
        return true;
    }
    case 0x16u: { /* DW_FORM_indirect */
        uint64_t real_form = 0u;
        uint32_t ind_hops = 0u;
        do {
            if (!rd_uleb(sec, end, pos, &real_form)) { return false; }
            ind_hops++;
            if (ind_hops > 16u) { return false; }
        } while (real_form == 0x16u);
        return dw_read_form(sec, end, pos, real_form, 0, addr_size, cu_off,
                            str_offs_base, addr_base, secs, out);
    }
    case 0x19u: /* DW_FORM_flag_present */
        out->uval = 1u;
        return true;
    case 0x1au: { /* DW_FORM_strx */
        uint64_t idx = 0u;
        if (!rd_uleb(sec, end, pos, &idx)) { return false; }
        out->str = dw_lookup_strx(secs, str_offs_base, idx);
        return true;
    }
    case 0x1bu: { /* DW_FORM_addrx */
        uint64_t idx = 0u;
        if (!rd_uleb(sec, end, pos, &idx)) { return false; }
        out->uval = dw_lookup_addrx(secs, addr_base, addr_size, idx);
        return true;
    }
    case 0x1fu: { /* DW_FORM_line_strp */
        if (*pos + 4u > end) { return false; }
        uint32_t soff = rd_u32(sec + *pos);
        *pos += 4u;
        if (secs->debug_line_str != NULL && soff < secs->debug_line_str_len &&
            memchr(secs->debug_line_str + soff, '\0', secs->debug_line_str_len - soff) != NULL) {
            out->str = (const char *)(secs->debug_line_str + soff);
        }
        return true;
    }
    case 0x20u: /* DW_FORM_ref_sig8 */
        if (*pos + 8u > end) { return false; }
        out->uval = rd_u64(sec + *pos);
        *pos += 8u;
        return true;
    case 0x21u: /* DW_FORM_implicit_const */
        out->sval = implicit_const;
        out->uval = (uint64_t)implicit_const;
        out->is_signed = true;
        return true;
    case 0x22u: /* DW_FORM_loclistx */
    case 0x23u: { /* DW_FORM_rnglistx */
        uint64_t v = 0u;
        return rd_uleb(sec, end, pos, &v);
    }
    case 0x25u: /* DW_FORM_strx1 */
        if (*pos + 1u > end) { return false; }
        out->str = dw_lookup_strx(secs, str_offs_base, sec[(*pos)++]);
        return true;
    case 0x26u: /* DW_FORM_strx2 */
        if (*pos + 2u > end) { return false; }
        out->str = dw_lookup_strx(secs, str_offs_base, rd_u16(sec + *pos));
        *pos += 2u;
        return true;
    case 0x28u: /* DW_FORM_strx4 */
        if (*pos + 4u > end) { return false; }
        out->str = dw_lookup_strx(secs, str_offs_base, rd_u32(sec + *pos));
        *pos += 4u;
        return true;
    case 0x29u: /* DW_FORM_addrx1 */
        if (*pos + 1u > end) { return false; }
        out->uval = dw_lookup_addrx(secs, addr_base, addr_size, sec[(*pos)++]);
        return true;
    case 0x2au: /* DW_FORM_addrx2 */
        if (*pos + 2u > end) { return false; }
        out->uval = dw_lookup_addrx(secs, addr_base, addr_size, rd_u16(sec + *pos));
        *pos += 2u;
        return true;
    case 0x2cu: /* DW_FORM_addrx4 */
        if (*pos + 4u > end) { return false; }
        out->uval = dw_lookup_addrx(secs, addr_base, addr_size, rd_u32(sec + *pos));
        *pos += 4u;
        return true;
    default:
        return false;
    }
}

static void dw_decode_loc_expr(const uint8_t *expr, size_t len, uint8_t addr_size,
                               const DwSections *secs, size_t addr_base,
                               DbgLocKind *out_kind, uint32_t *out_reg, int64_t *out_val) {
    *out_kind = DBG_LOC_NONE;
    *out_reg = 0u;
    *out_val = 0;
    if (expr == NULL || len == 0u) { return; }
    uint8_t op = expr[0];
    size_t pos = 1u;
    if (op == 0x91u) { /* DW_OP_fbreg */
        int64_t off = 0;
        if (rd_sleb(expr, len, &pos, &off)) {
            *out_kind = DBG_LOC_FBREG;
            *out_val = off;
        }
    } else if (op >= 0x50u && op <= 0x6fu) { /* DW_OP_reg0..31 */
        *out_kind = DBG_LOC_REG;
        *out_reg = (uint32_t)(op - 0x50u);
    } else if (op == 0x90u) { /* DW_OP_regx */
        uint64_t r = 0u;
        if (rd_uleb(expr, len, &pos, &r)) {
            *out_kind = DBG_LOC_REG;
            *out_reg = (uint32_t)r;
        }
    } else if (op >= 0x70u && op <= 0x8fu) { /* DW_OP_breg0..31 */
        int64_t off = 0;
        if (rd_sleb(expr, len, &pos, &off)) {
            *out_kind = DBG_LOC_BREG;
            *out_reg = (uint32_t)(op - 0x70u);
            *out_val = off;
        }
    } else if (op == 0x92u) { /* DW_OP_bregx */
        uint64_t r = 0u;
        int64_t off = 0;
        if (rd_uleb(expr, len, &pos, &r) && rd_sleb(expr, len, &pos, &off)) {
            *out_kind = DBG_LOC_BREG;
            *out_reg = (uint32_t)r;
            *out_val = off;
        }
    } else if (op == 0x9cu) { /* DW_OP_call_frame_cfa */
        *out_kind = DBG_LOC_CFA;
    } else if (op == 0x03u) { /* DW_OP_addr */
        if (pos + addr_size <= len) {
            *out_kind = DBG_LOC_ADDR;
            *out_val = (int64_t)((addr_size == 8u) ? rd_u64(expr + pos) : rd_u32(expr + pos));
        }
    } else if (op == 0xa1u) { /* DW_OP_addrx (DWARF 5) */
        uint64_t idx = 0u;
        if (rd_uleb(expr, len, &pos, &idx)) {
            uint64_t a = dw_lookup_addrx(secs, addr_base, addr_size, idx);
            if (a != 0u) {
                *out_kind = DBG_LOC_ADDR;
                *out_val = (int64_t)a;
            }
        }
    }
}

static void dw_parse_debug_info(DbgDwarf *dw, const DwSections *secs) {
    if (secs->debug_info == NULL || secs->debug_abbrev == NULL) { return; }
    const uint8_t *sec = secs->debug_info;
    size_t sec_len = secs->debug_info_len;
    size_t pos = 0u;

    while (pos + 11u <= sec_len) {
        size_t cu_off = pos;
        uint32_t unit_len = rd_u32(sec + pos);
        pos += 4u;
        if (unit_len == 0u || unit_len == 0xffffffffu) { break; }
        if (pos + (size_t)unit_len > sec_len) { break; }
        size_t cu_end = pos + (size_t)unit_len;

        uint16_t version = rd_u16(sec + pos);
        pos += 2u;
        uint32_t abbrev_off = 0u;
        uint8_t addr_size = 8u;
        if (version >= 5u) {
            if (pos + 6u > cu_end) { pos = cu_end; continue; }
            pos++; /* unit_type */
            addr_size = sec[pos++];
            abbrev_off = rd_u32(sec + pos);
            pos += 4u;
        } else {
            if (pos + 5u > cu_end) { pos = cu_end; continue; }
            abbrev_off = rd_u32(sec + pos);
            pos += 4u;
            addr_size = sec[pos++];
        }

        DwAbbrevTable abbrev;
        if (!dw_parse_abbrev_table(secs->debug_abbrev, secs->debug_abbrev_len,
                                   abbrev_off, &abbrev)) {
            pos = cu_end;
            continue;
        }

        /* Maintain simple parent stack for scopes (func, struct/union, array) */
        typedef struct ScopeEntry {
            uint64_t tag;
            size_t idx; /* index into funcs or types */
        } ScopeEntry;
        ScopeEntry stack[64];
        size_t depth = 0u;
        uint64_t cu_low_pc = 0u;
        size_t str_offs_base = 8u; /* DWARF 5 DWARF32 default header size */
        size_t addr_base = 8u;
        bool parse_ok = true;

        while (pos < cu_end && parse_ok) {
            size_t die_off = pos;
            uint64_t code = 0u;
            if (!rd_uleb(sec, cu_end, &pos, &code)) { break; }
            if (code == 0u) {
                if (depth > 0u) { depth--; }
                continue;
            }
            const DwAbbrevDecl *decl = dw_abbrev_find(&abbrev, code);
            if (decl == NULL) { break; }

            /* Collect common attributes for this DIE */
            const char *a_name = NULL;
            uint64_t a_low_pc = 0u, a_high_pc = 0u;
            bool a_high_pc_is_off = false;
            uint64_t a_type = 0u;
            uint64_t a_byte_size = 0u;
            uint64_t a_encoding = 0u;
            uint64_t a_decl_file = 0u, a_decl_line = 0u;
            uint64_t a_member_loc = 0u;
            uint64_t a_upper_bound = 0u, a_count = 0u;
            bool has_upper = false, has_count = false;
            const uint8_t *a_loc = NULL;
            size_t a_loc_len = 0u;
            const uint8_t *a_fb = NULL;
            size_t a_fb_len = 0u;
            bool a_has_const = false;
            int64_t a_const_val = 0;

            for (size_t ai = 0u; ai < decl->attr_count; ai++) {
                DwAttrVal v;
                if (!dw_read_form(sec, cu_end, &pos, decl->attrs[ai].form,
                                  decl->attrs[ai].implicit_const, addr_size, cu_off,
                                  str_offs_base, addr_base, secs, &v)) {
                    parse_ok = false;
                    break;
                }
                switch (decl->attrs[ai].name) {
                case 0x72u: str_offs_base = (size_t)v.uval; break;       /* DW_AT_str_offsets_base */
                case 0x73u: addr_base = (size_t)v.uval; break;           /* DW_AT_addr_base */
                case 0x03u: a_name = v.str; break;                       /* DW_AT_name */
                case 0x0bu: a_byte_size = v.uval; break;                 /* DW_AT_byte_size */
                case 0x11u: a_low_pc = v.uval; break;                    /* DW_AT_low_pc */
                case 0x12u:                                              /* DW_AT_high_pc */
                    a_high_pc = v.uval;
                    a_high_pc_is_off = (decl->attrs[ai].form != 0x01u &&
                                        decl->attrs[ai].form != 0x1bu &&
                                        decl->attrs[ai].form != 0x29u &&
                                        decl->attrs[ai].form != 0x2au &&
                                        decl->attrs[ai].form != 0x2cu);
                    break;
                case 0x1cu: a_has_const = true; a_const_val = v.sval; break; /* DW_AT_const_value */
                case 0x2fu: a_upper_bound = v.uval; has_upper = true; break; /* DW_AT_upper_bound */
                case 0x37u: a_count = v.uval; has_count = true; break;   /* DW_AT_count */
                case 0x38u:                                              /* DW_AT_data_member_location */
                    if (v.block != NULL && v.block_len >= 2u && v.block[0] == 0x23u) {
                        size_t bp = 1u;
                        (void)rd_uleb(v.block, v.block_len, &bp, &a_member_loc);
                    } else {
                        a_member_loc = v.uval;
                    }
                    break;
                case 0x3au: a_decl_file = v.uval; break;                 /* DW_AT_decl_file */
                case 0x3bu: a_decl_line = v.uval; break;                 /* DW_AT_decl_line */
                case 0x3eu: a_encoding = v.uval; break;                  /* DW_AT_encoding */
                case 0x02u: a_loc = v.block; a_loc_len = v.block_len; break; /* DW_AT_location */
                case 0x40u: a_fb = v.block; a_fb_len = v.block_len; break;   /* DW_AT_frame_base */
                case 0x49u: a_type = v.uval; break;                      /* DW_AT_type */
                default: break;
                }
            }
            if (!parse_ok) { break; }

            size_t pushed_idx = (size_t)-1;
            switch (decl->tag) {
            case 0x11u: /* DW_TAG_compile_unit */
                cu_low_pc = a_low_pc;
                (void)cu_low_pc;
                break;

            case 0x2eu: { /* DW_TAG_subprogram */
                if (a_low_pc != 0u && a_name != NULL) {
                    DbgFunc *fn = dw_add_func(dw);
                    if (fn != NULL) {
                        fn->name = dw_strdup(a_name);
                        fn->low_pc = a_low_pc;
                        fn->high_pc = a_high_pc_is_off ? (a_low_pc + a_high_pc) : a_high_pc;
                        fn->decl_file_idx = (uint32_t)a_decl_file;
                        fn->decl_line = (uint32_t)a_decl_line;
                        if (a_fb != NULL && a_fb_len > 0u) {
                            dw_decode_loc_expr(a_fb, a_fb_len, addr_size, secs, addr_base,
                                               &fn->fb_kind, &fn->fb_reg, &fn->fb_off);
                            fn->has_frame_base = (fn->fb_kind != DBG_LOC_NONE);
                        }
                        pushed_idx = dw->func_count - 1u;
                    }
                }
                break;
            }

            case 0x05u: /* DW_TAG_formal_parameter */
            case 0x34u: { /* DW_TAG_variable */
                if (a_name != NULL) {
                    DbgVar var;
                    memset(&var, 0, sizeof(var));
                    var.name = dw_strdup(a_name);
                    var.type_off = a_type;
                    var.is_param = (decl->tag == 0x05u);
                    if (a_loc != NULL && a_loc_len > 0u) {
                        dw_decode_loc_expr(a_loc, a_loc_len, addr_size, secs, addr_base,
                                           &var.loc_kind, &var.reg_num, &var.loc_val);
                    } else if (a_has_const) {
                        var.loc_kind = DBG_LOC_CONST;
                        var.loc_val = a_const_val;
                    }
                    /* Attach to nearest enclosing subprogram, or globals if top-level */
                    DbgFunc *enclosing_fn = NULL;
                    for (size_t k = depth; k > 0u; k--) {
                        if (stack[k - 1u].tag == 0x2eu &&
                            stack[k - 1u].idx < dw->func_count) {
                            enclosing_fn = &dw->funcs[stack[k - 1u].idx];
                            break;
                        }
                    }
                    if (enclosing_fn != NULL) {
                        dw_func_add_var(enclosing_fn, &var);
                    } else if (var.loc_kind == DBG_LOC_ADDR) {
                        var.is_global = true;
                        dw_add_global(dw, &var);
                    } else {
                        free(var.name);
                    }
                }
                break;
            }

            case 0x24u: { /* DW_TAG_base_type */
                DbgTypeKind tk = DBG_TY_INT;
                if (a_encoding == 0x02u) { tk = DBG_TY_BOOL; }
                else if (a_encoding == 0x04u) { tk = DBG_TY_FLOAT; }
                else if (a_encoding == 0x06u || a_encoding == 0x08u) { tk = DBG_TY_CHAR; }
                else if (a_encoding == 0x07u) { tk = DBG_TY_UINT; }
                else if (a_encoding == 0x05u) { tk = DBG_TY_INT; }
                DbgType *t = dw_add_type(dw, (uint64_t)die_off, tk);
                if (t != NULL) {
                    t->name = dw_strdup(a_name != NULL ? a_name : "int");
                    t->byte_size = (uint32_t)a_byte_size;
                }
                break;
            }
            case 0x0fu: { /* DW_TAG_pointer_type */
                DbgType *t = dw_add_type(dw, (uint64_t)die_off, DBG_TY_PTR);
                if (t != NULL) {
                    t->byte_size = a_byte_size != 0u ? (uint32_t)a_byte_size : (uint32_t)addr_size;
                    t->ref_type_off = a_type;
                }
                break;
            }
            case 0x16u: /* DW_TAG_typedef */
            case 0x26u: /* DW_TAG_const_type */
            case 0x35u: /* DW_TAG_volatile_type */
            case 0x37u: { /* DW_TAG_restrict_type */
                DbgType *t = dw_add_type(dw, (uint64_t)die_off, DBG_TY_TYPEDEF);
                if (t != NULL) {
                    t->name = dw_strdup(a_name);
                    t->ref_type_off = a_type;
                }
                break;
            }
            case 0x01u: { /* DW_TAG_array_type */
                DbgType *t = dw_add_type(dw, (uint64_t)die_off, DBG_TY_ARRAY);
                if (t != NULL) {
                    t->ref_type_off = a_type;
                    pushed_idx = dw->type_count - 1u;
                }
                break;
            }
            case 0x21u: { /* DW_TAG_subrange_type */
                if (depth > 0u && stack[depth - 1u].tag == 0x01u &&
                    stack[depth - 1u].idx < dw->type_count) {
                    DbgType *at = &dw->types[stack[depth - 1u].idx];
                    if (has_count) { at->array_len = a_count; }
                    else if (has_upper) { at->array_len = a_upper_bound + 1u; }
                }
                break;
            }
            case 0x13u: /* DW_TAG_structure_type */
            case 0x17u: { /* DW_TAG_union_type */
                DbgType *t = dw_add_type(dw, (uint64_t)die_off,
                                         decl->tag == 0x13u ? DBG_TY_STRUCT : DBG_TY_UNION);
                if (t != NULL) {
                    t->name = dw_strdup(a_name);
                    t->byte_size = (uint32_t)a_byte_size;
                    pushed_idx = dw->type_count - 1u;
                }
                break;
            }
            case 0x0du: { /* DW_TAG_member */
                if (depth > 0u &&
                    (stack[depth - 1u].tag == 0x13u || stack[depth - 1u].tag == 0x17u) &&
                    stack[depth - 1u].idx < dw->type_count && a_name != NULL) {
                    DbgType *st = &dw->types[stack[depth - 1u].idx];
                    DbgMember *nm = (DbgMember *)realloc(
                        st->members, (st->member_count + 1u) * sizeof(DbgMember));
                    if (nm != NULL) {
                        st->members = nm;
                        st->members[st->member_count].name = dw_strdup(a_name);
                        st->members[st->member_count].type_off = a_type;
                        st->members[st->member_count].offset = (uint32_t)a_member_loc;
                        st->member_count++;
                    }
                }
                break;
            }
            case 0x04u: { /* DW_TAG_enumeration_type */
                DbgType *t = dw_add_type(dw, (uint64_t)die_off, DBG_TY_ENUM);
                if (t != NULL) {
                    t->name = dw_strdup(a_name);
                    t->byte_size = a_byte_size != 0u ? (uint32_t)a_byte_size : 4u;
                    t->ref_type_off = a_type;
                }
                break;
            }
            default:
                break;
            }

            if (decl->has_children && depth < 64u) {
                stack[depth].tag = decl->tag;
                stack[depth].idx = pushed_idx;
                depth++;
            }
        }

        dw_abbrev_free(&abbrev);
        pos = cu_end;
    }
    if (dw->func_count > 0u) { dw->has_dwarf = true; }
}

/* =========================================================================
 * Full .eh_frame CFI Decoder (CFA + Saved Register Rules: RA, FP, SP)
 * ========================================================================= */

#define DW_CFA_MAX_REGS 34u
#define DW_CFA_MAX_STACK 8u

typedef struct DwCfaState {
    uint32_t cfa_reg;
    int64_t cfa_off;
    DbgCfaRegRule regs[DW_CFA_MAX_REGS];
} DwCfaState;

static void dw_arch_special_regs(DbgArch arch, uint32_t *out_fp, uint32_t *out_sp, uint32_t *out_ra) {
    if (arch == DBG_ARCH_X86_64) {
        *out_fp = 6u; *out_sp = 7u; *out_ra = 16u;
    } else if (arch == DBG_ARCH_RISCV64) {
        *out_fp = 8u; *out_sp = 2u; *out_ra = 1u;
    } else {
        /* ARM64 default */
        *out_fp = 29u; *out_sp = 31u; *out_ra = 30u;
    }
}

static void dw_add_cfa_row(DbgDwarf *dw, uint64_t pc_b, uint64_t pc_e,
                           uint32_t ra_reg, const DwCfaState *st) {
    if (pc_e <= pc_b) { return; }
    if (dw->cfa_count == dw->cfa_cap) {
        size_t ncap = dw->cfa_cap != 0u ? dw->cfa_cap * 2u : 32u;
        DbgCfaRow *nr = (DbgCfaRow *)realloc(dw->cfa_rows, ncap * sizeof(DbgCfaRow));
        if (nr == NULL) { return; }
        dw->cfa_rows = nr;
        dw->cfa_cap = ncap;
    }
    uint32_t fp_reg = 29u, sp_reg = 31u, def_ra = 30u;
    dw_arch_special_regs(dw->arch, &fp_reg, &sp_reg, &def_ra);
    uint32_t eff_ra = (ra_reg < DW_CFA_MAX_REGS) ? ra_reg : def_ra;

    DbgCfaRow *r = &dw->cfa_rows[dw->cfa_count++];
    memset(r, 0, sizeof(*r));
    r->pc_begin = pc_b;
    r->pc_end = pc_e;
    r->cfa_reg = st->cfa_reg;
    r->cfa_off = st->cfa_off;
    r->ra_reg = eff_ra;
    if (eff_ra < DW_CFA_MAX_REGS) { r->ra_rule = st->regs[eff_ra]; }
    if (fp_reg < DW_CFA_MAX_REGS) { r->fp_rule = st->regs[fp_reg]; }
    if (sp_reg < DW_CFA_MAX_REGS) { r->sp_rule = st->regs[sp_reg]; }
}

static bool dw_read_eh_ptr(const uint8_t *sec, size_t end, size_t *pos,
                           uint8_t enc, uint64_t sec_vaddr, uint64_t *out) {
    if (enc == 0xffu) { *out = 0u; return true; }
    uint64_t p_vaddr = sec_vaddr + (uint64_t)(*pos);
    int64_t sv = 0;
    uint64_t uv = 0u;
    bool is_signed = false;
    switch (enc & 0x0fu) {
    case 0x00u: case 0x04u:
        if (*pos + 8u > end) { return false; }
        uv = rd_u64(sec + *pos); *pos += 8u; break;
    case 0x01u:
        if (!rd_uleb(sec, end, pos, &uv)) { return false; }
        break;
    case 0x02u:
        if (*pos + 2u > end) { return false; }
        uv = rd_u16(sec + *pos); *pos += 2u; break;
    case 0x03u:
        if (*pos + 4u > end) { return false; }
        uv = rd_u32(sec + *pos); *pos += 4u; break;
    case 0x09u:
        if (!rd_sleb(sec, end, pos, &sv)) { return false; }
        is_signed = true; break;
    case 0x0au:
        if (*pos + 2u > end) { return false; }
        sv = (int16_t)rd_u16(sec + *pos); is_signed = true; *pos += 2u; break;
    case 0x0bu:
        if (*pos + 4u > end) { return false; }
        sv = (int32_t)rd_u32(sec + *pos); is_signed = true; *pos += 4u; break;
    case 0x0cu:
        if (*pos + 8u > end) { return false; }
        sv = (int64_t)rd_u64(sec + *pos); is_signed = true; *pos += 8u; break;
    default:
        return false;
    }
    uint8_t app = enc & 0x70u;
    if (app == 0x10u) { /* DW_EH_PE_pcrel */
        *out = is_signed ? (uint64_t)((int64_t)p_vaddr + sv) : (p_vaddr + uv);
    } else if (app == 0x30u) { /* DW_EH_PE_datarel */
        *out = is_signed ? (uint64_t)((int64_t)sec_vaddr + sv) : (sec_vaddr + uv);
    } else {
        *out = is_signed ? (uint64_t)sv : uv;
    }
    return true;
}

static void dw_exec_cfa_ops(DbgDwarf *dw, const uint8_t *ops, size_t len,
                            uint64_t code_align, int64_t data_align,
                            uint32_t ra_reg, uint8_t fde_enc, uint64_t eh_vaddr_base,
                            uint64_t pc_begin, uint64_t pc_end,
                            DwCfaState *st, const DwCfaState *init_st, bool emit_rows) {
    uint64_t cur_pc = pc_begin;
    DwCfaState stack[DW_CFA_MAX_STACK];
    size_t sp = 0u;
    size_t pos = 0u;

    while (pos < len) {
        uint8_t op = ops[pos++];
        uint8_t hi = op & 0xc0u;
        if (hi == 0x40u) { /* DW_CFA_advance_loc */
            uint64_t next_pc = cur_pc + (uint64_t)(op & 0x3fu) * code_align;
            if (emit_rows) { dw_add_cfa_row(dw, cur_pc, next_pc, ra_reg, st); }
            cur_pc = next_pc;
        } else if (hi == 0x80u) { /* DW_CFA_offset */
            uint32_t r = (uint32_t)(op & 0x3fu);
            uint64_t fact = 0u;
            if (rd_uleb(ops, len, &pos, &fact) && r < DW_CFA_MAX_REGS) {
                st->regs[r].kind = DBG_CFA_RULE_OFFSET;
                st->regs[r].offset = (int64_t)(fact * (uint64_t)data_align);
                st->regs[r].reg_num = 0u;
            }
        } else if (hi == 0xc0u) { /* DW_CFA_restore */
            uint32_t r = (uint32_t)(op & 0x3fu);
            if (r < DW_CFA_MAX_REGS && init_st != NULL) {
                st->regs[r] = init_st->regs[r];
            }
        } else {
            switch (op) {
            case 0x00u: break; /* DW_CFA_nop */
            case 0x01u: { /* DW_CFA_set_loc */
                uint64_t next_pc = 0u;
                if (dw_read_eh_ptr(ops, len, &pos, fde_enc, eh_vaddr_base, &next_pc)) {
                    if (emit_rows && next_pc > cur_pc) {
                        dw_add_cfa_row(dw, cur_pc, next_pc, ra_reg, st);
                    }
                    cur_pc = next_pc;
                }
                break;
            }
            case 0x02u: /* DW_CFA_advance_loc1 */
                if (pos + 1u <= len) {
                    uint64_t next_pc = cur_pc + (uint64_t)ops[pos++] * code_align;
                    if (emit_rows) { dw_add_cfa_row(dw, cur_pc, next_pc, ra_reg, st); }
                    cur_pc = next_pc;
                }
                break;
            case 0x03u: /* DW_CFA_advance_loc2 */
                if (pos + 2u <= len) {
                    uint64_t next_pc = cur_pc + (uint64_t)rd_u16(ops + pos) * code_align;
                    pos += 2u;
                    if (emit_rows) { dw_add_cfa_row(dw, cur_pc, next_pc, ra_reg, st); }
                    cur_pc = next_pc;
                }
                break;
            case 0x04u: /* DW_CFA_advance_loc4 */
                if (pos + 4u <= len) {
                    uint64_t next_pc = cur_pc + (uint64_t)rd_u32(ops + pos) * code_align;
                    pos += 4u;
                    if (emit_rows) { dw_add_cfa_row(dw, cur_pc, next_pc, ra_reg, st); }
                    cur_pc = next_pc;
                }
                break;
            case 0x05u: { /* DW_CFA_offset_extended */
                uint64_t r = 0u, fact = 0u;
                if (rd_uleb(ops, len, &pos, &r) && rd_uleb(ops, len, &pos, &fact) &&
                    r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_OFFSET;
                    st->regs[r].offset = (int64_t)(fact * (uint64_t)data_align);
                    st->regs[r].reg_num = 0u;
                }
                break;
            }
            case 0x06u: { /* DW_CFA_restore_extended */
                uint64_t r = 0u;
                if (rd_uleb(ops, len, &pos, &r) && r < DW_CFA_MAX_REGS && init_st != NULL) {
                    st->regs[r] = init_st->regs[r];
                }
                break;
            }
            case 0x07u: { /* DW_CFA_undefined */
                uint64_t r = 0u;
                if (rd_uleb(ops, len, &pos, &r) && r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_UNDEF;
                    st->regs[r].offset = 0;
                    st->regs[r].reg_num = 0u;
                }
                break;
            }
            case 0x08u: { /* DW_CFA_same_value */
                uint64_t r = 0u;
                if (rd_uleb(ops, len, &pos, &r) && r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_SAME_VALUE;
                    st->regs[r].offset = 0;
                    st->regs[r].reg_num = 0u;
                }
                break;
            }
            case 0x09u: { /* DW_CFA_register */
                uint64_t r = 0u, sr = 0u;
                if (rd_uleb(ops, len, &pos, &r) && rd_uleb(ops, len, &pos, &sr) &&
                    r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_REGISTER;
                    st->regs[r].offset = 0;
                    st->regs[r].reg_num = (uint32_t)sr;
                }
                break;
            }
            case 0x0au: /* DW_CFA_remember_state */
                if (sp < DW_CFA_MAX_STACK) { stack[sp++] = *st; }
                break;
            case 0x0bu: /* DW_CFA_restore_state */
                if (sp > 0u) { *st = stack[--sp]; }
                break;
            case 0x0cu: { /* DW_CFA_def_cfa */
                uint64_t r = 0u, o = 0u;
                if (rd_uleb(ops, len, &pos, &r) && rd_uleb(ops, len, &pos, &o)) {
                    st->cfa_reg = (uint32_t)r;
                    st->cfa_off = (int64_t)o;
                }
                break;
            }
            case 0x0du: { /* DW_CFA_def_cfa_register */
                uint64_t r = 0u;
                if (rd_uleb(ops, len, &pos, &r)) { st->cfa_reg = (uint32_t)r; }
                break;
            }
            case 0x0eu: { /* DW_CFA_def_cfa_offset */
                uint64_t o = 0u;
                if (rd_uleb(ops, len, &pos, &o)) { st->cfa_off = (int64_t)o; }
                break;
            }
            case 0x11u: { /* DW_CFA_offset_extended_sf */
                uint64_t r = 0u;
                int64_t fact = 0;
                if (rd_uleb(ops, len, &pos, &r) && rd_sleb(ops, len, &pos, &fact) &&
                    r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_OFFSET;
                    st->regs[r].offset = (int64_t)((uint64_t)fact * (uint64_t)data_align);
                    st->regs[r].reg_num = 0u;
                }
                break;
            }
            case 0x12u: { /* DW_CFA_def_cfa_sf */
                uint64_t r = 0u;
                int64_t fact = 0;
                if (rd_uleb(ops, len, &pos, &r) && rd_sleb(ops, len, &pos, &fact)) {
                    st->cfa_reg = (uint32_t)r;
                    st->cfa_off = (int64_t)((uint64_t)fact * (uint64_t)data_align);
                }
                break;
            }
            case 0x13u: { /* DW_CFA_def_cfa_offset_sf */
                int64_t fact = 0;
                if (rd_sleb(ops, len, &pos, &fact)) {
                    st->cfa_off = (int64_t)((uint64_t)fact * (uint64_t)data_align);
                }
                break;
            }
            case 0x14u: { /* DW_CFA_val_offset */
                uint64_t r = 0u, fact = 0u;
                if (rd_uleb(ops, len, &pos, &r) && rd_uleb(ops, len, &pos, &fact) &&
                    r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_VAL_OFFSET;
                    st->regs[r].offset = (int64_t)(fact * (uint64_t)data_align);
                    st->regs[r].reg_num = 0u;
                }
                break;
            }
            case 0x15u: { /* DW_CFA_val_offset_sf */
                uint64_t r = 0u;
                int64_t fact = 0;
                if (rd_uleb(ops, len, &pos, &r) && rd_sleb(ops, len, &pos, &fact) &&
                    r < DW_CFA_MAX_REGS) {
                    st->regs[r].kind = DBG_CFA_RULE_VAL_OFFSET;
                    st->regs[r].offset = (int64_t)((uint64_t)fact * (uint64_t)data_align);
                    st->regs[r].reg_num = 0u;
                }
                break;
            }
            case 0x0fu: case 0x10u: case 0x16u: { /* expression forms */
                uint64_t d1 = 0u, n = 0u;
                if (op != 0x0fu) { (void)rd_uleb(ops, len, &pos, &d1); }
                if (rd_uleb(ops, len, &pos, &n) && pos + (size_t)n <= len) { pos += (size_t)n; }
                break;
            }
            case 0x2du: break; /* DW_CFA_AARCH64_negate_ra_state */
            case 0x2eu: { /* DW_CFA_GNU_args_size */
                uint64_t dummy = 0u;
                (void)rd_uleb(ops, len, &pos, &dummy);
                break;
            }
            default:
                return;
            }
        }
    }
    if (emit_rows && cur_pc < pc_end) {
        dw_add_cfa_row(dw, cur_pc, pc_end, ra_reg, st);
    }
}

static void dw_parse_eh_frame(DbgDwarf *dw, const DwSections *secs) {
    if (secs->eh_frame == NULL || secs->eh_frame_len < 8u) { return; }
    const uint8_t *sec = secs->eh_frame;
    size_t len = secs->eh_frame_len;

    typedef struct CieInfo {
        size_t start;
        uint64_t code_align;
        int64_t data_align;
        uint32_t ra_reg;
        uint8_t fde_enc;
        bool has_aug_len;
        DwCfaState init_st;
    } CieInfo;
    CieInfo *cies = (CieInfo *)calloc(32u, sizeof(CieInfo));
    if (cies == NULL) { return; }
    size_t cie_count = 0u;

    uint32_t def_fp = 29u, def_sp = 31u, def_ra = 30u;
    dw_arch_special_regs(dw->arch, &def_fp, &def_sp, &def_ra);

    size_t pos = 0u;
    while (pos + 4u <= len) {
        size_t rec_start = pos;
        uint32_t rlen = rd_u32(sec + pos);
        pos += 4u;
        if (rlen == 0u || pos + (size_t)rlen > len) { break; }
        size_t rec_end = pos + (size_t)rlen;
        if (pos + 4u > rec_end) { break; }
        size_t id_pos = pos;
        uint32_t cid = rd_u32(sec + pos);
        pos += 4u;

        if (cid == 0u) { /* CIE */
            if (pos >= rec_end) { pos = rec_end; continue; }
            uint8_t ver = sec[pos++];
            const char *aug = (const char *)(sec + pos);
            while (pos < rec_end && sec[pos] != 0u) { pos++; }
            if (pos < rec_end) { pos++; }
            if (ver >= 4u && pos + 2u <= rec_end) { pos += 2u; }
            uint64_t calign = 1u;
            int64_t dalign = -8;
            uint64_t rareg = (uint64_t)def_ra;
            (void)rd_uleb(sec, rec_end, &pos, &calign);
            (void)rd_sleb(sec, rec_end, &pos, &dalign);
            if (ver == 1u) { if (pos < rec_end) { rareg = sec[pos++]; } }
            else { (void)rd_uleb(sec, rec_end, &pos, &rareg); }
            uint8_t fde_enc = 0x00u;
            bool has_z = (aug[0] == 'z');
            if (has_z) {
                uint64_t alen = 0u;
                (void)rd_uleb(sec, rec_end, &pos, &alen);
                size_t aend = pos + (size_t)alen;
                if (aend > rec_end) { aend = rec_end; }
                for (const char *ap = aug + 1; *ap != '\0' && pos < aend; ap++) {
                    if (*ap == 'R') { fde_enc = sec[pos++]; }
                    else if (*ap == 'L') { pos++; }
                    else if (*ap == 'P') {
                        uint8_t pe = sec[pos++];
                        uint64_t dummy = 0u;
                        (void)dw_read_eh_ptr(sec, aend, &pos, pe, secs->eh_frame_vaddr, &dummy);
                    }
                }
                pos = aend;
            }
            DwCfaState ist;
            memset(&ist, 0, sizeof(ist));
            ist.cfa_reg = def_sp;
            ist.cfa_off = 0;
            if (pos < rec_end) {
                dw_exec_cfa_ops(dw, sec + pos, rec_end - pos,
                                calign != 0u ? calign : 1u, dalign,
                                (uint32_t)rareg, fde_enc, secs->eh_frame_vaddr + (uint64_t)pos,
                                0u, 0u, &ist, NULL, false);
            }
            if (cie_count < 32u) {
                cies[cie_count].start = rec_start;
                cies[cie_count].code_align = calign != 0u ? calign : 1u;
                cies[cie_count].data_align = dalign;
                cies[cie_count].ra_reg = (uint32_t)rareg;
                cies[cie_count].fde_enc = fde_enc;
                cies[cie_count].has_aug_len = has_z;
                cies[cie_count].init_st = ist;
                cie_count++;
            }
        } else { /* FDE */
            size_t cie_off = (cid <= id_pos) ? (id_pos - (size_t)cid) : (size_t)-1;
            const CieInfo *cie = NULL;
            for (size_t i = 0u; i < cie_count; i++) {
                if (cies[i].start == cie_off) { cie = &cies[i]; break; }
            }
            if (cie != NULL) {
                uint64_t pc_b = 0u, pc_r = 0u;
                if (dw_read_eh_ptr(sec, rec_end, &pos, cie->fde_enc, secs->eh_frame_vaddr, &pc_b) &&
                    dw_read_eh_ptr(sec, rec_end, &pos, cie->fde_enc & 0x0fu, secs->eh_frame_vaddr, &pc_r)) {
                    if (cie->has_aug_len) {
                        uint64_t alen = 0u;
                        if (rd_uleb(sec, rec_end, &pos, &alen) && pos + (size_t)alen <= rec_end) {
                            pos += (size_t)alen;
                        }
                    }
                    DwCfaState st = cie->init_st;
                    dw_exec_cfa_ops(dw, sec + pos, rec_end - pos,
                                    cie->code_align, cie->data_align,
                                    cie->ra_reg, cie->fde_enc, secs->eh_frame_vaddr + (uint64_t)pos,
                                    pc_b, pc_b + pc_r, &st, &cie->init_st, true);
                }
            }
        }
        pos = rec_end;
    }
    free(cies);
}

/* =========================================================================
 * Container Parsers: Mach-O 64, ELF 64, PE32+
 * ========================================================================= */

static bool dw_parse_macho64(DbgDwarf *dw, const uint8_t *buf, size_t len,
                             DwSections *secs, bool load_syms) {
    if (len < 32u || rd_u32(buf) != 0xfeedfacfu) { return false; }
    dw->fmt = DBG_FMT_MACHO64;
    uint32_t cputype = rd_u32(buf + 4u);
    if (cputype == 0x0100000cu) { dw->arch = DBG_ARCH_ARM64; }
    else if (cputype == 0x01000007u) { dw->arch = DBG_ARCH_X86_64; }
    uint32_t ncmds = rd_u32(buf + 16u);
    uint32_t flags = rd_u32(buf + 24u);
    dw->is_pie = (flags & 0x200000u) != 0u; /* MH_PIE */

    size_t pos = 32u;
    for (uint32_t ci = 0u; ci < ncmds && pos + 8u <= len; ci++) {
        uint32_t cmd = rd_u32(buf + pos);
        uint32_t cmdsize = rd_u32(buf + pos + 4u);
        if (cmdsize < 8u || pos + cmdsize > len) { break; }

        if (cmd == 0x19u && cmdsize >= 72u) { /* LC_SEGMENT_64 */
            const char *segname = (const char *)(buf + pos + 8u);
            uint64_t vmaddr = rd_u64(buf + pos + 24u);
            uint32_t nsects = rd_u32(buf + pos + 64u);
            if (strncmp(segname, "__TEXT", 6u) == 0 && dw->link_base == 0u) {
                dw->link_base = vmaddr;
            }
            size_t spos = pos + 72u;
            for (uint32_t si = 0u; si < nsects && spos + 80u <= pos + cmdsize; si++, spos += 80u) {
                const char *sectname = (const char *)(buf + spos);
                uint64_t ssz = rd_u64(buf + spos + 40u);
                uint32_t soff = rd_u32(buf + spos + 48u);
                if (soff == 0u || ssz == 0u || (size_t)soff > len || ssz > (uint64_t)(len - (size_t)soff)) { continue; }
                char sn16[17];
                memcpy(sn16, sectname, 16u);
                sn16[16] = '\0';
                if (strcmp(sn16, "__debug_line") == 0) {
                    secs->debug_line = buf + soff;
                    secs->debug_line_len = (size_t)ssz;
                } else if (strcmp(sn16, "__debug_line_str") == 0) {
                    secs->debug_line_str = buf + soff;
                    secs->debug_line_str_len = (size_t)ssz;
                } else if (strcmp(sn16, "__debug_info") == 0) {
                    secs->debug_info = buf + soff;
                    secs->debug_info_len = (size_t)ssz;
                } else if (strcmp(sn16, "__debug_abbrev") == 0) {
                    secs->debug_abbrev = buf + soff;
                    secs->debug_abbrev_len = (size_t)ssz;
                } else if (strcmp(sn16, "__debug_str") == 0) {
                    secs->debug_str = buf + soff;
                    secs->debug_str_len = (size_t)ssz;
                } else if (strcmp(sn16, "__debug_str_offs") == 0) {
                    secs->debug_str_offs = buf + soff;
                    secs->debug_str_offs_len = (size_t)ssz;
                } else if (strcmp(sn16, "__debug_addr") == 0) {
                    secs->debug_addr = buf + soff;
                    secs->debug_addr_len = (size_t)ssz;
                } else if (strcmp(sn16, "__eh_frame") == 0 && secs->eh_frame == NULL) {
                    secs->eh_frame = buf + soff;
                    secs->eh_frame_len = (size_t)ssz;
                    secs->eh_frame_vaddr = rd_u64(buf + spos + 32u);
                }
            }
        } else if (cmd == 0x02u && cmdsize >= 24u && load_syms) { /* LC_SYMTAB */
            uint32_t symoff = rd_u32(buf + pos + 8u);
            uint32_t nsyms = rd_u32(buf + pos + 12u);
            uint32_t stroff = rd_u32(buf + pos + 16u);
            uint32_t strsize = rd_u32(buf + pos + 20u);
            if ((size_t)symoff + (size_t)nsyms * 16u <= len &&
                (size_t)stroff + (size_t)strsize <= len) {
                for (uint32_t i = 0u; i < nsyms; i++) {
                    size_t eo = (size_t)symoff + (size_t)i * 16u;
                    uint32_t n_strx = rd_u32(buf + eo);
                    uint8_t n_type = buf[eo + 4u];
                    uint8_t n_sect = buf[eo + 5u];
                    uint64_t n_val = rd_u64(buf + eo + 8u);
                    if ((n_type & 0xe0u) != 0u) { continue; } /* N_STAB */
                    if ((n_type & 0x0eu) != 0x0eu) { continue; } /* N_SECT */
                    if (n_strx >= strsize || n_val == 0u) { continue; }
                    if (memchr(buf + stroff + n_strx, '\0', (size_t)(strsize - n_strx)) == NULL) { continue; }
                    const char *name = (const char *)(buf + stroff + n_strx);
                    if (name[0] == '_') { name++; }
                    dw_add_sym(dw, name, n_val, 0u, n_sect == 1u);
                }
            }
        }
        pos += cmdsize;
    }
    return true;
}

static bool dw_parse_elf64(DbgDwarf *dw, const uint8_t *buf, size_t len, DwSections *secs) {
    if (len < 64u || buf[0] != 0x7fu || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
        return false;
    }
    if (buf[4] != 2u) { return false; } /* ELF64 only */
    dw->fmt = DBG_FMT_ELF64;
    uint16_t e_type = rd_u16(buf + 16u);
    uint16_t e_machine = rd_u16(buf + 18u);
    dw->is_pie = (e_type == 3u); /* ET_DYN */
    if (e_machine == 183u) { dw->arch = DBG_ARCH_ARM64; }
    else if (e_machine == 62u) { dw->arch = DBG_ARCH_X86_64; }
    else if (e_machine == 243u) { dw->arch = DBG_ARCH_RISCV64; }

    /* Program headers for link_base (first PT_LOAD vaddr) */
    uint64_t phoff = rd_u64(buf + 32u);
    uint16_t phentsize = rd_u16(buf + 54u);
    uint16_t phnum = rd_u16(buf + 56u);
    bool have_base = false;
    if (phoff <= (uint64_t)len && phentsize >= 56u) {
        for (uint16_t i = 0u; i < phnum; i++) {
            uint64_t disp = (uint64_t)i * (uint64_t)phentsize;
            if (disp > (uint64_t)len - phoff) { break; }
            size_t po = (size_t)(phoff + disp);
            if (len - po < 56u) { break; }
            uint32_t p_type = rd_u32(buf + po);
            if (p_type == 1u) { /* PT_LOAD */
                uint64_t vaddr = rd_u64(buf + po + 16u);
                if (!have_base || vaddr < dw->link_base) {
                    dw->link_base = vaddr;
                    have_base = true;
                }
            }
        }
    }

    /* Section headers */
    uint64_t shoff = rd_u64(buf + 40u);
    uint16_t shentsize = rd_u16(buf + 58u);
    uint16_t shnum = rd_u16(buf + 60u);
    uint16_t shstrndx = rd_u16(buf + 62u);
    if (shoff == 0u || shoff > (uint64_t)len || shnum == 0u || shentsize < 64u || shstrndx >= shnum) { return true; }
    uint64_t shstr_disp = (uint64_t)shstrndx * (uint64_t)shentsize;
    if (shstr_disp > (uint64_t)len - shoff || (uint64_t)len - (shoff + shstr_disp) < 64u) { return true; }
    size_t shstr_hdr = (size_t)(shoff + shstr_disp);
    uint64_t shstr_off = rd_u64(buf + shstr_hdr + 24u);
    uint64_t shstr_sz = rd_u64(buf + shstr_hdr + 32u);
    if (shstr_off > (uint64_t)len || shstr_sz > (uint64_t)len - shstr_off) { return true; }

    for (uint16_t i = 0u; i < shnum; i++) {
        uint64_t hdisp = (uint64_t)i * (uint64_t)shentsize;
        if (hdisp > (uint64_t)len - shoff || (uint64_t)len - (shoff + hdisp) < 64u) { break; }
        size_t ho = (size_t)(shoff + hdisp);
        uint32_t sh_name = rd_u32(buf + ho);
        uint32_t sh_type = rd_u32(buf + ho + 4u);
        uint64_t s_off = rd_u64(buf + ho + 24u);
        uint64_t s_sz = rd_u64(buf + ho + 32u);
        uint32_t s_link = rd_u32(buf + ho + 40u);
        uint64_t s_entsz = rd_u64(buf + ho + 56u);
        if ((uint64_t)sh_name >= shstr_sz ||
            memchr(buf + shstr_off + sh_name, '\0', (size_t)(shstr_sz - sh_name)) == NULL) { continue; }
        const char *sname = (const char *)(buf + shstr_off + sh_name);

        if (s_off <= (uint64_t)len && s_sz <= (uint64_t)len - s_off && s_sz > 0u) {
            if (strcmp(sname, ".debug_line") == 0) {
                secs->debug_line = buf + s_off;
                secs->debug_line_len = (size_t)s_sz;
            } else if (strcmp(sname, ".debug_line_str") == 0) {
                secs->debug_line_str = buf + s_off;
                secs->debug_line_str_len = (size_t)s_sz;
            } else if (strcmp(sname, ".debug_info") == 0) {
                secs->debug_info = buf + s_off;
                secs->debug_info_len = (size_t)s_sz;
            } else if (strcmp(sname, ".debug_abbrev") == 0) {
                secs->debug_abbrev = buf + s_off;
                secs->debug_abbrev_len = (size_t)s_sz;
            } else if (strcmp(sname, ".debug_str") == 0) {
                secs->debug_str = buf + s_off;
                secs->debug_str_len = (size_t)s_sz;
            } else if (strcmp(sname, ".debug_str_offsets") == 0) {
                secs->debug_str_offs = buf + s_off;
                secs->debug_str_offs_len = (size_t)s_sz;
            } else if (strcmp(sname, ".debug_addr") == 0) {
                secs->debug_addr = buf + s_off;
                secs->debug_addr_len = (size_t)s_sz;
            } else if (strcmp(sname, ".eh_frame") == 0) {
                secs->eh_frame = buf + s_off;
                secs->eh_frame_len = (size_t)s_sz;
                secs->eh_frame_vaddr = rd_u64(buf + ho + 16u);
            } else if (sh_type == 2u && s_entsz >= 24u && s_link < shnum) { /* SHT_SYMTAB */
                uint64_t ldisp = (uint64_t)s_link * (uint64_t)shentsize;
                if (ldisp <= (uint64_t)len - shoff && (uint64_t)len - (shoff + ldisp) >= 64u) {
                    size_t lho = (size_t)(shoff + ldisp);
                    uint64_t str_off = rd_u64(buf + lho + 24u);
                    uint64_t str_sz = rd_u64(buf + lho + 32u);
                    if (str_off <= (uint64_t)len && str_sz <= (uint64_t)len - str_off) {
                        size_t nsyms = (size_t)(s_sz / s_entsz);
                        for (size_t si = 0u; si < nsyms; si++) {
                            size_t eo = (size_t)s_off + si * (size_t)s_entsz;
                            uint32_t st_name = rd_u32(buf + eo);
                            uint8_t st_info = buf[eo + 4u];
                            uint16_t st_shndx = rd_u16(buf + eo + 6u);
                            uint64_t st_val = rd_u64(buf + eo + 8u);
                            uint64_t st_size = rd_u64(buf + eo + 16u);
                            if (st_shndx == 0u || (uint64_t)st_name >= str_sz || st_val == 0u) { continue; }
                            if (memchr(buf + str_off + st_name, '\0', (size_t)(str_sz - st_name)) == NULL) { continue; }
                            uint8_t st_type = st_info & 0x0fu;
                            if (st_type != 2u && st_type != 1u && st_type != 0u) { continue; }
                            const char *name = (const char *)(buf + str_off + st_name);
                            dw_add_sym(dw, name, st_val, st_size, st_type == 2u);
                        }
                    }
                }
            }
        }
    }
    return true;
}

static bool dw_parse_pe64(DbgDwarf *dw, const uint8_t *buf, size_t len, DwSections *secs) {
    if (len < 0x40u || buf[0] != 'M' || buf[1] != 'Z') { return false; }
    uint32_t pe_off = rd_u32(buf + 0x3cu);
    if ((size_t)pe_off + 24u > len) { return false; }
    if (buf[pe_off] != 'P' || buf[pe_off + 1u] != 'E' ||
        buf[pe_off + 2u] != 0u || buf[pe_off + 3u] != 0u) {
        return false;
    }
    dw->fmt = DBG_FMT_PE64;
    size_t coff = (size_t)pe_off + 4u;
    uint16_t machine = rd_u16(buf + coff);
    uint16_t nsects = rd_u16(buf + coff + 2u);
    uint32_t symtab_off = rd_u32(buf + coff + 8u);
    uint32_t nsyms = rd_u32(buf + coff + 12u);
    uint16_t opt_sz = rd_u16(buf + coff + 16u);
    if (machine == 0xaa64u) { dw->arch = DBG_ARCH_ARM64; }
    else if (machine == 0x8664u) { dw->arch = DBG_ARCH_X86_64; }

    size_t opt_off = coff + 20u;
    if (opt_sz >= 32u && opt_off + 32u <= len && rd_u16(buf + opt_off) == 0x20bu) {
        dw->link_base = rd_u64(buf + opt_off + 24u); /* ImageBase */
        if (opt_sz >= 72u && opt_off + 72u <= len) {
            uint16_t dll_chars = rd_u16(buf + opt_off + 70u);
            dw->is_pie = (dll_chars & 0x0040u) != 0u; /* DYNAMIC_BASE */
        }
    }

    const uint8_t *strtab = NULL;
    size_t strtab_len = 0u;
    if (symtab_off != 0u) {
        size_t st_off = (size_t)symtab_off + (size_t)nsyms * 18u;
        if (st_off + 4u <= len) {
            uint32_t st_sz = rd_u32(buf + st_off);
            if (st_off + (size_t)st_sz <= len) {
                strtab = buf + st_off;
                strtab_len = (size_t)st_sz;
            }
        }
    }

    size_t sh_off = opt_off + (size_t)opt_sz;
    uint32_t sect_rvas[64];
    memset(sect_rvas, 0, sizeof(sect_rvas));
    for (uint16_t i = 0u; i < nsects && sh_off + 40u <= len; i++, sh_off += 40u) {
        char sname_buf[9];
        memcpy(sname_buf, buf + sh_off, 8u);
        sname_buf[8] = '\0';
        const char *sname = sname_buf;
        if (sname_buf[0] == '/' && strtab != NULL) {
            size_t soff = (size_t)strtoul(sname_buf + 1, NULL, 10);
            if (soff < strtab_len && memchr(strtab + soff, '\0', strtab_len - soff) != NULL) {
                sname = (const char *)(strtab + soff);
            }
        }
        uint32_t v_sz = rd_u32(buf + sh_off + 8u);
        uint32_t v_addr = rd_u32(buf + sh_off + 12u);
        uint32_t raw_sz = rd_u32(buf + sh_off + 16u);
        uint32_t raw_ptr = rd_u32(buf + sh_off + 20u);
        if (i < 64u) { sect_rvas[i] = v_addr; }
        size_t use_sz = (v_sz != 0u && v_sz < raw_sz) ? (size_t)v_sz : (size_t)raw_sz;
        if (raw_ptr == 0u || use_sz == 0u || (size_t)raw_ptr + use_sz > len) { continue; }

        if (strcmp(sname, ".debug_line") == 0) {
            secs->debug_line = buf + raw_ptr;
            secs->debug_line_len = use_sz;
        } else if (strcmp(sname, ".debug_info") == 0) {
            secs->debug_info = buf + raw_ptr;
            secs->debug_info_len = use_sz;
        } else if (strcmp(sname, ".debug_abbrev") == 0) {
            secs->debug_abbrev = buf + raw_ptr;
            secs->debug_abbrev_len = use_sz;
        } else if (strcmp(sname, ".debug_str") == 0) {
            secs->debug_str = buf + raw_ptr;
            secs->debug_str_len = use_sz;
        } else if (strcmp(sname, ".debug_line_str") == 0) {
            secs->debug_line_str = buf + raw_ptr;
            secs->debug_line_str_len = use_sz;
        } else if (strcmp(sname, ".debug_str_offsets") == 0) {
            secs->debug_str_offs = buf + raw_ptr;
            secs->debug_str_offs_len = use_sz;
        } else if (strcmp(sname, ".debug_addr") == 0) {
            secs->debug_addr = buf + raw_ptr;
            secs->debug_addr_len = use_sz;
        } else if (strcmp(sname, ".eh_frame") == 0) {
            secs->eh_frame = buf + raw_ptr;
            secs->eh_frame_len = use_sz;
            secs->eh_frame_vaddr = dw->link_base + (uint64_t)v_addr;
        }
    }

    /* Optional COFF symbol table (MinGW / ZEUS PE) */
    if (symtab_off != 0u && nsyms > 0u &&
        (size_t)symtab_off + (size_t)nsyms * 18u <= len) {
        for (uint32_t i = 0u; i < nsyms; i++) {
            size_t eo = (size_t)symtab_off + (size_t)i * 18u;
            uint32_t val = rd_u32(buf + eo + 8u);
            int16_t sec_num = (int16_t)rd_u16(buf + eo + 12u);
            uint16_t sym_ty = rd_u16(buf + eo + 14u);
            uint8_t sclass = buf[eo + 16u];
            uint8_t naux = buf[eo + 17u];
            if (sec_num >= 1 && sec_num <= 64 && (sclass == 2u || sclass == 3u)) {
                char nbuf[9];
                const char *name = NULL;
                if (rd_u32(buf + eo) == 0u) {
                    uint32_t soff = rd_u32(buf + eo + 4u);
                    if (strtab != NULL && soff < strtab_len &&
                        memchr(strtab + soff, '\0', strtab_len - soff) != NULL) {
                        name = (const char *)(strtab + soff);
                    }
                } else {
                    memcpy(nbuf, buf + eo, 8u);
                    nbuf[8] = '\0';
                    name = nbuf;
                }
                if (name != NULL && name[0] != '.') {
                    uint64_t addr = dw->link_base + (uint64_t)sect_rvas[sec_num - 1] + (uint64_t)val;
                    dw_add_sym(dw, name, addr, 0u, (sym_ty & 0x20u) != 0u || sec_num == 1);
                }
            }
            if ((uint32_t)naux > nsyms - 1u - i) { break; }
            i += naux;
        }
    }
    return true;
}

/* =========================================================================
 * Sorting & Public API
 * ========================================================================= */

static int cmp_sym(const void *a, const void *b) {
    const DbgSym *sa = (const DbgSym *)a;
    const DbgSym *sb = (const DbgSym *)b;
    if (sa->addr < sb->addr) { return -1; }
    if (sa->addr > sb->addr) { return 1; }
    return 0;
}

static int cmp_line(const void *a, const void *b) {
    const DbgLineEntry *la = (const DbgLineEntry *)a;
    const DbgLineEntry *lb = (const DbgLineEntry *)b;
    if (la->addr < lb->addr) { return -1; }
    if (la->addr > lb->addr) { return 1; }
    if (la->end_seq != lb->end_seq) { return la->end_seq ? -1 : 1; }
    return 0;
}

static int cmp_cfa(const void *a, const void *b) {
    const DbgCfaRow *ca = (const DbgCfaRow *)a;
    const DbgCfaRow *cb = (const DbgCfaRow *)b;
    if (ca->pc_begin < cb->pc_begin) { return -1; }
    if (ca->pc_begin > cb->pc_begin) { return 1; }
    if (ca->pc_end < cb->pc_end) { return -1; }
    if (ca->pc_end > cb->pc_end) { return 1; }
    return 0;
}

bool dbg_dwarf_load(DbgDwarf *dw, const char *exe_path) {
    memset(dw, 0, sizeof(*dw));
    if (exe_path == NULL || exe_path[0] == '\0') { return false; }

    size_t len = 0u;
    uint8_t *buf = dw_read_file(exe_path, &len);
    if (buf == NULL) { return false; }

    DwSections secs;
    memset(&secs, 0, sizeof(secs));

    bool ok = false;
    if (len >= 4u && rd_u32(buf) == 0xfeedfacfu) {
        ok = dw_parse_macho64(dw, buf, len, &secs, true);
    } else if (len >= 4u && buf[0] == 0x7fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
        ok = dw_parse_elf64(dw, buf, len, &secs);
    } else if (len >= 2u && buf[0] == 'M' && buf[1] == 'Z') {
        ok = dw_parse_pe64(dw, buf, len, &secs);
    }

    if (!ok) {
        free(buf);
        return false;
    }

    /* On macOS, if executable has no inline __DWARF, probe <exe>.dSYM bundle */
    uint8_t *dsym_buf = NULL;
    if (dw->fmt == DBG_FMT_MACHO64 && secs.debug_line == NULL && secs.debug_info == NULL) {
        char dsym_path[1024];
        (void)snprintf(dsym_path, sizeof(dsym_path),
                       "%s.dSYM/Contents/Resources/DWARF/%s",
                       exe_path, dw_basename(exe_path));
        size_t dlen = 0u;
        dsym_buf = dw_read_file(dsym_path, &dlen);
        if (dsym_buf != NULL) {
            (void)dw_parse_macho64(dw, dsym_buf, dlen, &secs, false);
        }
    }

    if (secs.debug_line != NULL) {
        dw_parse_debug_line(dw, &secs);
    }
    if (secs.debug_info != NULL && secs.debug_abbrev != NULL) {
        dw_parse_debug_info(dw, &secs);
    }
    if (secs.eh_frame != NULL) {
        dw_parse_eh_frame(dw, &secs);
    }

    /* Merge DWARF subprograms into symbol list if missing */
    for (size_t i = 0u; i < dw->func_count; i++) {
        const DbgFunc *f = &dw->funcs[i];
        if (f->name != NULL && f->low_pc != 0u &&
            dbg_dwarf_find_sym_by_name(dw, f->name) == NULL) {
            uint64_t fsz = f->high_pc > f->low_pc ? (f->high_pc - f->low_pc) : 0u;
            dw_add_sym(dw, f->name, f->low_pc, fsz, true);
        }
    }

    if (dw->sym_count > 1u) {
        qsort(dw->syms, dw->sym_count, sizeof(DbgSym), cmp_sym);
    }
    if (dw->line_count > 1u) {
        qsort(dw->lines, dw->line_count, sizeof(DbgLineEntry), cmp_line);
    }
    if (dw->cfa_count > 1u) {
        qsort(dw->cfa_rows, dw->cfa_count, sizeof(DbgCfaRow), cmp_cfa);
    }

    free(dsym_buf);
    free(buf);
    return true;
}

void dbg_dwarf_free(DbgDwarf *dw) {
    if (dw == NULL) { return; }
    for (size_t i = 0u; i < dw->file_count; i++) { free(dw->files[i]); }
    free(dw->files);
    free(dw->lines);
    for (size_t i = 0u; i < dw->sym_count; i++) { free(dw->syms[i].name); }
    free(dw->syms);
    for (size_t i = 0u; i < dw->type_count; i++) {
        free(dw->types[i].name);
        for (size_t m = 0u; m < dw->types[i].member_count; m++) {
            free(dw->types[i].members[m].name);
        }
        free(dw->types[i].members);
    }
    free(dw->types);
    for (size_t i = 0u; i < dw->func_count; i++) {
        free(dw->funcs[i].name);
        for (size_t v = 0u; v < dw->funcs[i].var_count; v++) {
            free(dw->funcs[i].vars[v].name);
        }
        free(dw->funcs[i].vars);
    }
    free(dw->funcs);
    for (size_t i = 0u; i < dw->global_count; i++) { free(dw->globals[i].name); }
    free(dw->globals);
    free(dw->cfa_rows);
    memset(dw, 0, sizeof(*dw));
}

const DbgCfaRow *dbg_dwarf_lookup_cfa_row(const DbgDwarf *dw, uint64_t link_addr) {
    if (dw == NULL || dw->cfa_count == 0u) { return NULL; }
    size_t lo = 0u, hi = dw->cfa_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (dw->cfa_rows[mid].pc_begin <= link_addr) { lo = mid + 1u; }
        else { hi = mid; }
    }
    if (lo == 0u) { return NULL; }
    const DbgCfaRow *r = &dw->cfa_rows[lo - 1u];
    if (link_addr >= r->pc_begin && link_addr < r->pc_end) { return r; }
    return NULL;
}

bool dbg_dwarf_lookup_cfa(const DbgDwarf *dw, uint64_t link_addr,
                          uint32_t *out_reg, int64_t *out_off) {
    if (out_reg == NULL || out_off == NULL) { return false; }
    const DbgCfaRow *r = dbg_dwarf_lookup_cfa_row(dw, link_addr);
    if (r == NULL) { return false; }
    *out_reg = r->cfa_reg;
    *out_off = r->cfa_off;
    return true;
}

const DbgSym *dbg_dwarf_find_sym_by_name(const DbgDwarf *dw, const char *name) {
    if (dw == NULL || name == NULL) { return NULL; }
    for (size_t i = 0u; i < dw->sym_count; i++) {
        if (dw->syms[i].name != NULL && strcmp(dw->syms[i].name, name) == 0) {
            return &dw->syms[i];
        }
    }
    return NULL;
}

const DbgSym *dbg_dwarf_find_sym_by_addr(const DbgDwarf *dw, uint64_t link_addr,
                                         uint64_t *out_offset) {
    if (out_offset != NULL) { *out_offset = 0u; }
    if (dw == NULL || dw->sym_count == 0u) { return NULL; }
    size_t lo = 0u, hi = dw->sym_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (dw->syms[mid].addr <= link_addr) { lo = mid + 1u; }
        else { hi = mid; }
    }
    if (lo == 0u) { return NULL; }
    const DbgSym *s = &dw->syms[lo - 1u];
    uint64_t off = link_addr - s->addr;
    if (s->size > 0u && off >= s->size) { return NULL; }
    if (off > 0x100000u) { return NULL; }
    if (out_offset != NULL) { *out_offset = off; }
    return s;
}

const DbgFunc *dbg_dwarf_find_func_by_addr(const DbgDwarf *dw, uint64_t link_addr) {
    if (dw == NULL) { return NULL; }
    for (size_t i = 0u; i < dw->func_count; i++) {
        const DbgFunc *f = &dw->funcs[i];
        if (link_addr >= f->low_pc &&
            (f->high_pc > f->low_pc ? link_addr < f->high_pc : link_addr < f->low_pc + 0x10000u)) {
            return f;
        }
    }
    return NULL;
}

const DbgFunc *dbg_dwarf_find_func_by_name(const DbgDwarf *dw, const char *name) {
    if (dw == NULL || name == NULL) { return NULL; }
    for (size_t i = 0u; i < dw->func_count; i++) {
        if (dw->funcs[i].name != NULL && strcmp(dw->funcs[i].name, name) == 0) {
            return &dw->funcs[i];
        }
    }
    return NULL;
}

const DbgType *dbg_dwarf_find_type(const DbgDwarf *dw, uint64_t die_off) {
    if (dw == NULL || die_off == 0u) { return NULL; }
    for (size_t i = 0u; i < dw->type_count; i++) {
        if (dw->types[i].die_off == die_off) { return &dw->types[i]; }
    }
    return NULL;
}

const DbgVar *dbg_dwarf_find_global(const DbgDwarf *dw, const char *name) {
    if (dw == NULL || name == NULL) { return NULL; }
    for (size_t i = 0u; i < dw->global_count; i++) {
        if (dw->globals[i].name != NULL && strcmp(dw->globals[i].name, name) == 0) {
            return &dw->globals[i];
        }
    }
    return NULL;
}

const char *dbg_dwarf_file_name(const DbgDwarf *dw, uint32_t file_idx) {
    if (dw == NULL || file_idx == 0u || file_idx > dw->file_count) { return NULL; }
    return dw->files[file_idx - 1u];
}

bool dbg_dwarf_addr_to_line(const DbgDwarf *dw, uint64_t link_addr,
                            const char **out_file, uint32_t *out_line) {
    if (out_file != NULL) { *out_file = NULL; }
    if (out_line != NULL) { *out_line = 0u; }
    if (dw == NULL || dw->line_count == 0u) { return false; }

    size_t lo = 0u, hi = dw->line_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (dw->lines[mid].addr <= link_addr) { lo = mid + 1u; }
        else { hi = mid; }
    }
    if (lo == 0u) { return false; }
    const DbgLineEntry *e = &dw->lines[lo - 1u];
    if (e->end_seq || e->line == 0u) { return false; }
    if (out_file != NULL) { *out_file = dbg_dwarf_file_name(dw, e->file_idx); }
    if (out_line != NULL) { *out_line = e->line; }
    return true;
}

bool dbg_dwarf_line_to_addr(const DbgDwarf *dw, const char *file_or_null, uint32_t line,
                            uint64_t *out_link_addr, const char **out_file, uint32_t *out_line) {
    if (dw == NULL || dw->line_count == 0u || line == 0u) { return false; }
    const DbgLineEntry *best = NULL;
    for (size_t i = 0u; i < dw->line_count; i++) {
        const DbgLineEntry *e = &dw->lines[i];
        if (e->end_seq || e->line == 0u) { continue; }
        const char *fn = dbg_dwarf_file_name(dw, e->file_idx);
        if (file_or_null != NULL && file_or_null[0] != '\0' && !dw_paths_match(fn, file_or_null)) {
            continue;
        }
        if (e->line == line) {
            best = e;
            break;
        }
        if (e->line > line && (best == NULL || e->line < best->line)) {
            best = e;
        }
    }
    if (best == NULL) { return false; }
    if (out_link_addr != NULL) { *out_link_addr = best->addr; }
    if (out_file != NULL) { *out_file = dbg_dwarf_file_name(dw, best->file_idx); }
    if (out_line != NULL) { *out_line = best->line; }
    return true;
}
