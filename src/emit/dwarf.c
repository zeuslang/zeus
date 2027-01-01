#include "emit/dwarf.h"
#include "core/zeus_core.h"
#include "frontend/ast.h"

#include <stdlib.h>
#include <string.h>

void zeus_dwarf_relocs_init(ZeusDwarfRelocList *list) {
    memset(list, 0, sizeof(*list));
}

void zeus_dwarf_relocs_free(ZeusDwarfRelocList *list) {
    if (list == NULL) { return; }
    free(list->data);
    memset(list, 0, sizeof(*list));
}

static bool reloc_push(ZeusDwarfRelocList *list, uint32_t offset,
                       ZeusDwarfRelocKind kind, int64_t addend) {
    if (list == NULL) { return true; }
    if (list->count == list->cap) {
        size_t ncap = list->cap == 0u ? 16u : list->cap * 2u;
        ZeusDwarfReloc *nd = (ZeusDwarfReloc *)zeus_realloc_array(list->data, (size_t)ncap, sizeof(ZeusDwarfReloc));
        if (nd == NULL) { return false; }
        list->data = nd;
        list->cap = ncap;
    }
    list->data[list->count].offset = offset;
    list->data[list->count].kind = kind;
    list->data[list->count].addend = addend;
    list->count++;
    return true;
}

static bool push_uleb128(ZeusBuf *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0u) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
    } while (v != 0u);
    return true;
}

static bool push_sleb128(ZeusBuf *b, int64_t v) {
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        /* Arithmetic shift right via well-defined unsigned/signed conversion */
        int64_t next_v = (v >= 0) ? (v >> 7) : -(((-v - 1) >> 7) + 1);
        if ((next_v == 0 && (byte & 0x40u) == 0u) ||
            (next_v == -1 && (byte & 0x40u) != 0u)) {
            more = false;
        } else {
            byte |= 0x80u;
        }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
        v = next_v;
    }
    return true;
}

static bool push_cstr(ZeusBuf *b, const char *s) {
    size_t len = strlen(s);
    return zeus_buf_push_bytes(b, s, len + 1u);
}

static void split_filename(const char *path, const char **out_dir, size_t *out_dir_len,
                           const char **out_base) {
    if (path == NULL || path[0] == '\0') {
        *out_dir = NULL;
        *out_dir_len = 0u;
        *out_base = "<memory>";
        return;
    }
    const char *last_sep = NULL;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') { last_sep = p; }
    }
    if (last_sep == NULL || last_sep == path) {
        *out_dir = NULL;
        *out_dir_len = 0u;
        *out_base = path;
    } else {
        *out_dir = path;
        *out_dir_len = (size_t)(last_sep - path);
        *out_base = last_sep + 1;
    }
}

/* =========================================================================
 * DWARF 4 .debug_line
 * ========================================================================= */

bool zeus_dwarf_build_line(const ZeusObjImage *obj, uint64_t text_base_addr, bool is_relocatable,
                          ZeusBuf *out_line, ZeusDwarfRelocList *out_relocs) {
    if (obj == NULL || out_line == NULL) { return false; }
    if (obj->text.len == 0u) { return true; }

    const char *dir = NULL;
    size_t dir_len = 0u;
    const char *base = NULL;
    split_filename(obj->debug_filename, &dir, &dir_len, &base);

    size_t unit_len_off = out_line->len;
    if (!zeus_buf_push_le32(out_line, 0u)) { return false; } /* unit_length placeholder */
    size_t unit_start = out_line->len;

    if (!zeus_buf_push_le16(out_line, 4u)) { return false; } /* DWARF version 4 */
    size_t hdr_len_off = out_line->len;
    if (!zeus_buf_push_le32(out_line, 0u)) { return false; } /* header_length placeholder */
    size_t hdr_start = out_line->len;

    /* Standard DWARF 4 line header fields */
    static const uint8_t std_op_lens[12] = {
        0u, 1u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 1u
    };
    if (!zeus_buf_push_u8(out_line, 1u) ||   /* minimum_instruction_length */
        !zeus_buf_push_u8(out_line, 1u) ||   /* maximum_operations_per_instruction */
        !zeus_buf_push_u8(out_line, 1u) ||   /* default_is_stmt */
        !zeus_buf_push_u8(out_line, (uint8_t)(int8_t)-5) || /* line_base */
        !zeus_buf_push_u8(out_line, 14u) ||  /* line_range */
        !zeus_buf_push_u8(out_line, 13u) ||  /* opcode_base */
        !zeus_buf_push_bytes(out_line, std_op_lens, sizeof(std_op_lens))) {
        return false;
    }

    /* include_directories table */
    uint64_t dir_idx = 0u;
    if (dir != NULL && dir_len > 0u) {
        if (!zeus_buf_push_bytes(out_line, dir, dir_len) ||
            !zeus_buf_push_u8(out_line, 0u)) {
            return false;
        }
        dir_idx = 1u;
    }
    if (!zeus_buf_push_u8(out_line, 0u)) { return false; } /* end include_directories */

    /* file_names table (file 1) */
    if (!push_cstr(out_line, base) ||
        !push_uleb128(out_line, dir_idx) ||
        !push_uleb128(out_line, 0u) || /* mtime */
        !push_uleb128(out_line, 0u) || /* size */
        !zeus_buf_push_u8(out_line, 0u)) { /* end file_names */
        return false;
    }

    uint32_t hdr_len = (uint32_t)(out_line->len - hdr_start);
    if (!zeus_buf_patch_le32(out_line, hdr_len_off, hdr_len)) { return false; }

    /* Line number program:
     * DW_LNE_set_address (extended opcode 2, len 1 + addr_sz) -> text_base_addr + 0 */
    uint8_t addr_sz = (obj->target != NULL && obj->target->ptr_size == 4u) ? 4u : 8u;
    if (!zeus_buf_push_u8(out_line, 0u) ||
        !zeus_buf_push_u8(out_line, (uint8_t)(1u + addr_sz)) ||
        !zeus_buf_push_u8(out_line, 2u)) {
        return false;
    }
    uint32_t addr_off = (uint32_t)out_line->len;
    if (is_relocatable) {
        if ((addr_sz == 4u ? !zeus_buf_push_le32(out_line, 0u) : !zeus_buf_push_le64(out_line, 0u)) ||
            !reloc_push(out_relocs, addr_off, ZEUS_DW_RELOC_TEXT_ABS64, 0)) {
            return false;
        }
    } else {
        if (addr_sz == 4u) {
            if (!zeus_buf_push_le32(out_line, (uint32_t)text_base_addr)) { return false; }
        } else {
            if (!zeus_buf_push_le64(out_line, text_base_addr)) { return false; }
        }
    }

    uint32_t cur_pc = 0u;
    int64_t cur_line = 1;
    bool emitted_any = false;

    if (obj->line_count > 0u) {
        for (uint32_t i = 0u; i < obj->line_count; i++) {
            uint32_t pc = obj->lines[i].code_off;
            uint32_t ln = obj->lines[i].line;
            if (ln == 0u || pc > (uint32_t)obj->text.len) { continue; }
            if (emitted_any && pc < cur_pc) { continue; }
            if (emitted_any && (int64_t)ln == cur_line) { continue; }

            uint32_t dpc = pc - cur_pc;
            int64_t dln = (int64_t)ln - cur_line;
            if (dpc > 0u) {
                if (!zeus_buf_push_u8(out_line, 2u) || /* DW_LNS_advance_pc */
                    !push_uleb128(out_line, dpc)) {
                    return false;
                }
                cur_pc = pc;
            }
            if (dln != 0) {
                if (!zeus_buf_push_u8(out_line, 3u) || /* DW_LNS_advance_line */
                    !push_sleb128(out_line, dln)) {
                    return false;
                }
                cur_line = (int64_t)ln;
            }
            if (!zeus_buf_push_u8(out_line, 1u)) { return false; } /* DW_LNS_copy */
            emitted_any = true;
        }
    } else {
        for (uint32_t i = 0u; i < obj->func_count; i++) {
            uint32_t pc = obj->funcs[i].code_off;
            uint32_t ln = obj->funcs[i].src_line > 0u ? obj->funcs[i].src_line : 1u;
            if (emitted_any && pc < cur_pc) { continue; }
            uint32_t dpc = pc - cur_pc;
            int64_t dln = (int64_t)ln - cur_line;
            if (dpc > 0u) {
                if (!zeus_buf_push_u8(out_line, 2u) || !push_uleb128(out_line, dpc)) {
                    return false;
                }
                cur_pc = pc;
            }
            if (dln != 0) {
                if (!zeus_buf_push_u8(out_line, 3u) || !push_sleb128(out_line, dln)) {
                    return false;
                }
                cur_line = (int64_t)ln;
            }
            if (!zeus_buf_push_u8(out_line, 1u)) { return false; }
            emitted_any = true;
        }
    }

    if ((uint32_t)obj->text.len > cur_pc) {
        if (!zeus_buf_push_u8(out_line, 2u) ||
            !push_uleb128(out_line, (uint32_t)obj->text.len - cur_pc)) {
            return false;
        }
    }
    /* DW_LNE_end_sequence */
    if (!zeus_buf_push_u8(out_line, 0u) ||
        !zeus_buf_push_u8(out_line, 1u) ||
        !zeus_buf_push_u8(out_line, 1u)) {
        return false;
    }

    uint32_t unit_len = (uint32_t)(out_line->len - unit_start);
    return zeus_buf_patch_le32(out_line, unit_len_off, unit_len);
}

/* =========================================================================
 * C Type -> ZeusObjDbgType Interning (O(1) Open-Addressed Hash Deduplication)
 * ========================================================================= */

static uint32_t dbg_type_hash_val(const ZeusObjDbgType *t) {
    uint64_t h = UINT64_C(0x9e3779b97f4a7c15) ^ (uint64_t)t->kind;
    if (t->kind == ZEUS_DBG_TY_BASE) {
        h ^= ((uint64_t)t->byte_size << 8) ^ ((uint64_t)t->encoding << 24);
        if (t->name != NULL) {
            for (const unsigned char *p = (const unsigned char *)t->name; *p != 0u; p++) {
                h = (h ^ (uint64_t)(*p)) * UINT64_C(0x100000001b3);
            }
        }
    } else if (t->kind == ZEUS_DBG_TY_PTR) {
        h ^= ((uint64_t)t->base_idx << 16) ^ (uint64_t)t->byte_size;
    } else if (t->kind == ZEUS_DBG_TY_ARRAY) {
        h ^= ((uint64_t)t->base_idx << 16) ^ (t->array_len * UINT64_C(0xbf58476d1ce4e5b9)) ^
             (uint64_t)t->byte_size;
    } else {
        h ^= (uint64_t)(uintptr_t)t->ast_key;
    }
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    return (uint32_t)h;
}

static bool dbg_type_eq(const ZeusObjDbgType *a, const ZeusObjDbgType *b) {
    if (a->kind != b->kind) { return false; }
    switch (a->kind) {
        case ZEUS_DBG_TY_BASE:
            return a->byte_size == b->byte_size && a->encoding == b->encoding &&
                   a->name != NULL && b->name != NULL && strcmp(a->name, b->name) == 0;
        case ZEUS_DBG_TY_PTR:
            return a->base_idx == b->base_idx && a->byte_size == b->byte_size;
        case ZEUS_DBG_TY_ARRAY:
            return a->base_idx == b->base_idx && a->array_len == b->array_len &&
                   a->byte_size == b->byte_size;
        case ZEUS_DBG_TY_STRUCT:
        case ZEUS_DBG_TY_UNION:
            return a->ast_key != NULL && a->ast_key == b->ast_key;
    }
    return false;
}

static bool dbg_type_hash_ensure(ZeusObjImage *obj) {
    if (obj->dbg_type_hash != NULL &&
        (uint64_t)(obj->dbg_type_count + 1u) * 2u < (uint64_t)obj->dbg_type_hash_cap) {
        return true;
    }
    uint32_t ncap = (obj->dbg_type_hash_cap != 0u) ? (obj->dbg_type_hash_cap * 2u) : 128u;
    while ((uint64_t)(obj->dbg_type_count + 1u) * 2u >= (uint64_t)ncap) {
        if (ncap > (UINT32_MAX / 2u)) { return false; }
        ncap *= 2u;
    }
    uint32_t *ntab = (uint32_t *)calloc((size_t)ncap, sizeof(uint32_t));
    if (ntab == NULL) { return false; }
    uint32_t mask = ncap - 1u;
    for (uint32_t i = 0u; i < obj->dbg_type_count; i++) {
        uint32_t slot = dbg_type_hash_val(&obj->dbg_types[i]) & mask;
        while (ntab[slot] != 0u) { slot = (slot + 1u) & mask; }
        ntab[slot] = i + 1u;
    }
    free(obj->dbg_type_hash);
    obj->dbg_type_hash = ntab;
    obj->dbg_type_hash_cap = ncap;
    return true;
}

static uint32_t dbg_type_hash_find(const ZeusObjImage *obj, const ZeusObjDbgType *probe) {
    if (obj->dbg_type_hash == NULL || obj->dbg_type_hash_cap == 0u) {
        return UINT32_MAX;
    }
    uint32_t mask = obj->dbg_type_hash_cap - 1u;
    uint32_t slot = dbg_type_hash_val(probe) & mask;
    for (;;) {
        uint32_t ent = obj->dbg_type_hash[slot];
        if (ent == 0u) { return UINT32_MAX; }
        uint32_t idx = ent - 1u;
        if (dbg_type_eq(&obj->dbg_types[idx], probe)) {
            return idx;
        }
        slot = (slot + 1u) & mask;
    }
}

static void dbg_type_hash_insert(ZeusObjImage *obj, uint32_t idx) {
    if (!dbg_type_hash_ensure(obj)) { return; }
    uint32_t mask = obj->dbg_type_hash_cap - 1u;
    uint32_t slot = dbg_type_hash_val(&obj->dbg_types[idx]) & mask;
    while (obj->dbg_type_hash[slot] != 0u) {
        if (obj->dbg_type_hash[slot] == idx + 1u) { return; }
        slot = (slot + 1u) & mask;
    }
    obj->dbg_type_hash[slot] = idx + 1u;
}

static uint32_t intern_base_type(ZeusObjImage *obj, const char *name, uint32_t sz, uint32_t enc) {
    ZeusObjDbgType dt;
    memset(&dt, 0, sizeof(dt));
    dt.kind = ZEUS_DBG_TY_BASE;
    dt.name = name;
    dt.byte_size = sz;
    dt.encoding = enc;
    dt.base_idx = UINT32_MAX;
    uint32_t existing = dbg_type_hash_find(obj, &dt);
    if (existing != UINT32_MAX) { return existing; }
    uint32_t idx = zeus_obj_add_dbg_type(obj, &dt);
    if (idx != UINT32_MAX) { dbg_type_hash_insert(obj, idx); }
    return idx;
}

static const void *canonical_agg_key(const ZeusType *ty) {
    const ZeusType *c = ty;
    for (int hop = 0; hop < 16 && c->canon != NULL && c->canon != c; hop++) {
        c = c->canon;
    }
    if (c->fields != NULL) { return (const void *)c->fields; }
    if (c->tag.ptr != NULL && c->tag.len > 0u) { return (const void *)c->tag.ptr; }
    return (const void *)c;
}

static uint32_t intern_type_rec(ZeusObjImage *obj, const ZeusType *ty, int depth) {
    if (obj == NULL || ty == NULL || ty->kind == TY_VOID || depth > 32) {
        return UINT32_MAX;
    }
    switch (ty->kind) {
        case TY_BOOL:    return intern_base_type(obj, "_Bool", (uint32_t)ty->size, ZEUS_DW_ATE_BOOLEAN);
        case TY_CHAR:    return intern_base_type(obj, "char", 1u, ty->is_unsigned ? ZEUS_DW_ATE_UNSIGNED_CHAR : ZEUS_DW_ATE_SIGNED_CHAR);
        case TY_SCHAR:   return intern_base_type(obj, "signed char", 1u, ZEUS_DW_ATE_SIGNED_CHAR);
        case TY_UCHAR:   return intern_base_type(obj, "unsigned char", 1u, ZEUS_DW_ATE_UNSIGNED_CHAR);
        case TY_SHORT:   return intern_base_type(obj, "short", (uint32_t)ty->size, ZEUS_DW_ATE_SIGNED);
        case TY_USHORT:  return intern_base_type(obj, "unsigned short", (uint32_t)ty->size, ZEUS_DW_ATE_UNSIGNED);
        case TY_INT:     return intern_base_type(obj, "int", (uint32_t)ty->size, ZEUS_DW_ATE_SIGNED);
        case TY_UINT:    return intern_base_type(obj, "unsigned int", (uint32_t)ty->size, ZEUS_DW_ATE_UNSIGNED);
        case TY_LONG:    return intern_base_type(obj, "long", (uint32_t)ty->size, ZEUS_DW_ATE_SIGNED);
        case TY_ULONG:   return intern_base_type(obj, "unsigned long", (uint32_t)ty->size, ZEUS_DW_ATE_UNSIGNED);
        case TY_LLONG:   return intern_base_type(obj, "long long", (uint32_t)ty->size, ZEUS_DW_ATE_SIGNED);
        case TY_ULLONG:  return intern_base_type(obj, "unsigned long long", (uint32_t)ty->size, ZEUS_DW_ATE_UNSIGNED);
        case TY_INT128:  return intern_base_type(obj, "__int128", (uint32_t)ty->size, ZEUS_DW_ATE_SIGNED);
        case TY_UINT128: return intern_base_type(obj, "unsigned __int128", (uint32_t)ty->size, ZEUS_DW_ATE_UNSIGNED);
        case TY_F16:     return intern_base_type(obj, "_Float16", (uint32_t)ty->size, ZEUS_DW_ATE_FLOAT);
        case TY_FLOAT:   return intern_base_type(obj, "float", (uint32_t)ty->size, ZEUS_DW_ATE_FLOAT);
        case TY_DOUBLE:  return intern_base_type(obj, "double", (uint32_t)ty->size, ZEUS_DW_ATE_FLOAT);
        case TY_LDOUBLE: return intern_base_type(obj, "long double", (uint32_t)ty->size, ZEUS_DW_ATE_FLOAT);
        case TY_ENUM:    return intern_base_type(obj, "int", (uint32_t)(ty->size > 0u ? ty->size : 4u),
                                                 ty->is_unsigned ? ZEUS_DW_ATE_UNSIGNED : ZEUS_DW_ATE_SIGNED);
        case TY_NULLPTR:
            return intern_base_type(obj, "nullptr_t",
                                    (uint32_t)(ty->size > 0u ? ty->size : obj->target->ptr_size),
                                    ZEUS_DW_ATE_UNSIGNED);
        case TY_PTR: {
            /* Intern pointee first (struct/union cycles break at their hash-reserved slot)
             * and deduplicate pointers strictly by pointee index + pointer byte size. */
            uint32_t bi = (ty->base != NULL && ty->base->kind != TY_FUNC)
                              ? intern_type_rec(obj, ty->base, depth + 1)
                              : UINT32_MAX;
            ZeusObjDbgType dt;
            memset(&dt, 0, sizeof(dt));
            dt.kind = ZEUS_DBG_TY_PTR;
            dt.byte_size = (uint32_t)(ty->size > 0u ? ty->size : obj->target->ptr_size);
            dt.base_idx = bi;
            uint32_t existing = dbg_type_hash_find(obj, &dt);
            if (existing != UINT32_MAX) { return existing; }
            uint32_t idx = zeus_obj_add_dbg_type(obj, &dt);
            if (idx != UINT32_MAX) { dbg_type_hash_insert(obj, idx); }
            return idx;
        }
        case TY_ARRAY:
        case TY_VECTOR: {
            uint32_t bi = intern_type_rec(obj, ty->base, depth + 1);
            if (bi == UINT32_MAX) {
                bi = intern_base_type(obj, "unsigned char", 1u, ZEUS_DW_ATE_UNSIGNED_CHAR);
            }
            ZeusObjDbgType dt;
            memset(&dt, 0, sizeof(dt));
            dt.kind = ZEUS_DBG_TY_ARRAY;
            dt.byte_size = (uint32_t)ty->size;
            dt.base_idx = bi;
            dt.array_len = ty->array_len;
            uint32_t existing = dbg_type_hash_find(obj, &dt);
            if (existing != UINT32_MAX) { return existing; }
            uint32_t idx = zeus_obj_add_dbg_type(obj, &dt);
            if (idx != UINT32_MAX) { dbg_type_hash_insert(obj, idx); }
            return idx;
        }
        case TY_STRUCT:
        case TY_UNION: {
            const void *agg_key = canonical_agg_key(ty);
            ZeusObjDbgType dt;
            memset(&dt, 0, sizeof(dt));
            dt.kind = (ty->kind == TY_STRUCT) ? ZEUS_DBG_TY_STRUCT : ZEUS_DBG_TY_UNION;
            dt.name = (ty->tag.ptr != NULL) ? ty->tag.ptr : "";
            dt.byte_size = (uint32_t)ty->size;
            dt.base_idx = UINT32_MAX;
            dt.ast_key = agg_key;
            uint32_t existing = dbg_type_hash_find(obj, &dt);
            if (existing != UINT32_MAX) { return existing; }
            /* Reserve slot AND insert into hash BEFORE recursing into fields so
             * self-referential and mutually recursive struct graphs terminate in O(1)! */
            uint32_t idx = zeus_obj_add_dbg_type(obj, &dt);
            if (idx == UINT32_MAX) { return UINT32_MAX; }
            dbg_type_hash_insert(obj, idx);

            uint32_t mcnt = 0u;
            for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
                if (f->name.ptr != NULL && f->name.len > 0u) { mcnt++; }
            }
            if (mcnt > 0u) {
                uint32_t stack_mtys[64];
                uint32_t *mtys = (mcnt <= 64u)
                                     ? stack_mtys
                                     : (uint32_t *)malloc(sizeof(uint32_t) * mcnt);
                if (mtys != NULL) {
                    uint32_t k = 0u;
                    for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
                        if (f->name.ptr == NULL || f->name.len == 0u) { continue; }
                        uint32_t ft = intern_type_rec(obj, f->type, depth + 1);
                        if (ft == UINT32_MAX) {
                            ft = intern_base_type(obj, "int", 4u, ZEUS_DW_ATE_SIGNED);
                        }
                        mtys[k++] = ft;
                    }
                    uint32_t mstart = obj->dbg_member_count;
                    k = 0u;
                    for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
                        if (f->name.ptr == NULL || f->name.len == 0u) { continue; }
                        ZeusObjDbgMember dm;
                        dm.name = f->name.ptr;
                        dm.type_idx = mtys[k++];
                        dm.offset = (uint32_t)f->offset;
                        (void)zeus_obj_add_dbg_member(obj, &dm);
                    }
                    obj->dbg_types[idx].member_start = mstart;
                    obj->dbg_types[idx].member_count = k;
                    if (mtys != stack_mtys) { free(mtys); }
                }
            }
            return idx;
        }
        default:
            return UINT32_MAX;
    }
}

uint32_t zeus_dwarf_intern_type(ZeusObjImage *obj, const ZeusType *ty) {
    return intern_type_rec(obj, ty, 0);
}

/* =========================================================================
 * DWARF 4 .debug_abbrev + .debug_info
 * ========================================================================= */

typedef struct RefPatch {
    size_t info_off;
    uint32_t type_idx;
} RefPatch;

static bool push_ref_patch(RefPatch **arr, size_t *cnt, size_t *cap,
                           size_t info_off, uint32_t type_idx) {
    if (*cnt >= *cap) {
        size_t nc = (*cap != 0u) ? (*cap * 2u) : 32u;
        RefPatch *na = (RefPatch *)zeus_realloc_array(*arr, nc, sizeof(RefPatch));
        if (na == NULL) { return false; }
        *arr = na;
        *cap = nc;
    }
    (*arr)[*cnt].info_off = info_off;
    (*arr)[*cnt].type_idx = type_idx;
    (*cnt)++;
    return true;
}

static bool emit_exprloc_frame_base(ZeusBuf *out, uint32_t dwarf_reg, bool is_breg, int32_t off) {
    ZeusBuf ex;
    zeus_buf_init(&ex);
    bool ok = true;
    if (is_breg) {
        if (dwarf_reg < 32u) {
            ok = zeus_buf_push_u8(&ex, (uint8_t)(0x70u + dwarf_reg)) && push_sleb128(&ex, off);
        } else {
            ok = zeus_buf_push_u8(&ex, 0x92u) && push_uleb128(&ex, dwarf_reg) && push_sleb128(&ex, off);
        }
    } else {
        if (dwarf_reg < 32u) {
            ok = zeus_buf_push_u8(&ex, (uint8_t)(0x50u + dwarf_reg));
        } else {
            ok = zeus_buf_push_u8(&ex, 0x90u) && push_uleb128(&ex, dwarf_reg);
        }
    }
    ok = ok && push_uleb128(out, ex.len) &&
         (ex.len == 0u || zeus_buf_push_bytes(out, ex.data, ex.len));
    zeus_buf_free(&ex);
    return ok;
}

static bool emit_exprloc_var(ZeusBuf *out, const ZeusObjDbgVar *dv) {
    ZeusBuf ex;
    zeus_buf_init(&ex);
    bool ok = true;
    if (dv->loc_kind == ZEUS_DBG_LOC_FBREG) {
        ok = zeus_buf_push_u8(&ex, 0x91u) && push_sleb128(&ex, dv->loc_offset);
    } else if (dv->loc_kind == ZEUS_DBG_LOC_REG) {
        if (dv->dwarf_reg < 32u) {
            ok = zeus_buf_push_u8(&ex, (uint8_t)(0x50u + dv->dwarf_reg));
        } else {
            ok = zeus_buf_push_u8(&ex, 0x90u) && push_uleb128(&ex, dv->dwarf_reg);
        }
    } else if (dv->loc_kind == ZEUS_DBG_LOC_CONST_S) {
        ok = zeus_buf_push_u8(&ex, 0x11u) && push_sleb128(&ex, (int64_t)dv->const_val) &&
             zeus_buf_push_u8(&ex, 0x9fu); /* DW_OP_stack_value */
    } else if (dv->loc_kind == ZEUS_DBG_LOC_CONST_U) {
        ok = zeus_buf_push_u8(&ex, 0x10u) && push_uleb128(&ex, dv->const_val) &&
             zeus_buf_push_u8(&ex, 0x9fu); /* DW_OP_stack_value */
    } else if (dv->loc_kind == ZEUS_DBG_LOC_WASM_LOCAL) {
        /* WebAssembly DWARF DW_OP_WASM_location (0xed) local (0x00) <uleb idx> + DW_OP_stack_value */
        ok = zeus_buf_push_u8(&ex, 0xedu) && zeus_buf_push_u8(&ex, 0x00u) &&
             push_uleb128(&ex, dv->dwarf_reg) && zeus_buf_push_u8(&ex, 0x9fu);
    }
    ok = ok && push_uleb128(out, ex.len) &&
         (ex.len == 0u || zeus_buf_push_bytes(out, ex.data, ex.len));
    zeus_buf_free(&ex);
    return ok;
}

bool zeus_dwarf_build_info(const ZeusObjImage *obj, uint64_t text_base_addr, bool is_relocatable,
                          ZeusBuf *out_info, ZeusBuf *out_abbrev, ZeusDwarfRelocList *out_relocs) {
    if (obj == NULL || out_info == NULL || out_abbrev == NULL) { return false; }
    if (obj->text.len == 0u) { return true; }

    /* .debug_abbrev */
    /* Abbrev 1: DW_TAG_compile_unit (0x11), DW_CHILDREN_yes */
    if (!push_uleb128(out_abbrev, 1u) || !push_uleb128(out_abbrev, 0x11u) || !zeus_buf_push_u8(out_abbrev, 1u) ||
        !push_uleb128(out_abbrev, 0x25u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x13u) || !push_uleb128(out_abbrev, 0x05u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x10u) || !push_uleb128(out_abbrev, 0x17u) ||
        !push_uleb128(out_abbrev, 0x11u) || !push_uleb128(out_abbrev, 0x01u) ||
        !push_uleb128(out_abbrev, 0x12u) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 2: DW_TAG_subprogram (0x2e), DW_CHILDREN_yes (void return) */
    if (!push_uleb128(out_abbrev, 2u) || !push_uleb128(out_abbrev, 0x2eu) || !zeus_buf_push_u8(out_abbrev, 1u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3au) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x3bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x11u) || !push_uleb128(out_abbrev, 0x01u) ||
        !push_uleb128(out_abbrev, 0x12u) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x40u) || !push_uleb128(out_abbrev, 0x18u) ||
        !push_uleb128(out_abbrev, 0x3fu) || !push_uleb128(out_abbrev, 0x0cu) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 3: DW_TAG_subprogram (0x2e), DW_CHILDREN_yes (typed return) */
    if (!push_uleb128(out_abbrev, 3u) || !push_uleb128(out_abbrev, 0x2eu) || !zeus_buf_push_u8(out_abbrev, 1u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3au) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x3bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x11u) || !push_uleb128(out_abbrev, 0x01u) ||
        !push_uleb128(out_abbrev, 0x12u) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x40u) || !push_uleb128(out_abbrev, 0x18u) ||
        !push_uleb128(out_abbrev, 0x3fu) || !push_uleb128(out_abbrev, 0x0cu) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 4: DW_TAG_base_type (0x24), DW_CHILDREN_no */
    if (!push_uleb128(out_abbrev, 4u) || !push_uleb128(out_abbrev, 0x24u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3eu) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 5: DW_TAG_pointer_type (0x0f), DW_CHILDREN_no (typed pointer) */
    if (!push_uleb128(out_abbrev, 5u) || !push_uleb128(out_abbrev, 0x0fu) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 6: DW_TAG_pointer_type (0x0f), DW_CHILDREN_no (void *) */
    if (!push_uleb128(out_abbrev, 6u) || !push_uleb128(out_abbrev, 0x0fu) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 7: DW_TAG_structure_type (0x13), DW_CHILDREN_yes */
    if (!push_uleb128(out_abbrev, 7u) || !push_uleb128(out_abbrev, 0x13u) || !zeus_buf_push_u8(out_abbrev, 1u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 8: DW_TAG_union_type (0x17), DW_CHILDREN_yes */
    if (!push_uleb128(out_abbrev, 8u) || !push_uleb128(out_abbrev, 0x17u) || !zeus_buf_push_u8(out_abbrev, 1u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 9: DW_TAG_member (0x0d), DW_CHILDREN_no */
    if (!push_uleb128(out_abbrev, 9u) || !push_uleb128(out_abbrev, 0x0du) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !push_uleb128(out_abbrev, 0x38u) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 10: DW_TAG_array_type (0x01), DW_CHILDREN_yes */
    if (!push_uleb128(out_abbrev, 10u) || !push_uleb128(out_abbrev, 0x01u) || !zeus_buf_push_u8(out_abbrev, 1u) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 11: DW_TAG_subrange_type (0x21), DW_CHILDREN_no */
    if (!push_uleb128(out_abbrev, 11u) || !push_uleb128(out_abbrev, 0x21u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x37u) || !push_uleb128(out_abbrev, 0x07u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 12: DW_TAG_formal_parameter (0x05), DW_CHILDREN_no */
    if (!push_uleb128(out_abbrev, 12u) || !push_uleb128(out_abbrev, 0x05u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3au) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x3bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !push_uleb128(out_abbrev, 0x02u) || !push_uleb128(out_abbrev, 0x18u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 13: DW_TAG_variable (0x34), DW_CHILDREN_no */
    if (!push_uleb128(out_abbrev, 13u) || !push_uleb128(out_abbrev, 0x34u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3au) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x3bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !push_uleb128(out_abbrev, 0x02u) || !push_uleb128(out_abbrev, 0x18u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 14: DW_TAG_subprogram (0x2e), DW_CHILDREN_no (void return, no children) */
    if (!push_uleb128(out_abbrev, 14u) || !push_uleb128(out_abbrev, 0x2eu) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3au) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x3bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x11u) || !push_uleb128(out_abbrev, 0x01u) ||
        !push_uleb128(out_abbrev, 0x12u) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x40u) || !push_uleb128(out_abbrev, 0x18u) ||
        !push_uleb128(out_abbrev, 0x3fu) || !push_uleb128(out_abbrev, 0x0cu) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 15: DW_TAG_subprogram (0x2e), DW_CHILDREN_no (typed return, no children) */
    if (!push_uleb128(out_abbrev, 15u) || !push_uleb128(out_abbrev, 0x2eu) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x3au) || !push_uleb128(out_abbrev, 0x0bu) ||
        !push_uleb128(out_abbrev, 0x3bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x11u) || !push_uleb128(out_abbrev, 0x01u) ||
        !push_uleb128(out_abbrev, 0x12u) || !push_uleb128(out_abbrev, 0x06u) ||
        !push_uleb128(out_abbrev, 0x40u) || !push_uleb128(out_abbrev, 0x18u) ||
        !push_uleb128(out_abbrev, 0x3fu) || !push_uleb128(out_abbrev, 0x0cu) ||
        !push_uleb128(out_abbrev, 0x49u) || !push_uleb128(out_abbrev, 0x13u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 16: DW_TAG_structure_type (0x13), DW_CHILDREN_no (empty/opaque struct) */
    if (!push_uleb128(out_abbrev, 16u) || !push_uleb128(out_abbrev, 0x13u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }
    /* Abbrev 17: DW_TAG_union_type (0x17), DW_CHILDREN_no (empty/opaque union) */
    if (!push_uleb128(out_abbrev, 17u) || !push_uleb128(out_abbrev, 0x17u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !push_uleb128(out_abbrev, 0x03u) || !push_uleb128(out_abbrev, 0x08u) ||
        !push_uleb128(out_abbrev, 0x0bu) || !push_uleb128(out_abbrev, 0x06u) ||
        !zeus_buf_push_u8(out_abbrev, 0u) || !zeus_buf_push_u8(out_abbrev, 0u) ||
        !zeus_buf_push_u8(out_abbrev, 0u)) {
        return false;
    }

    /* .debug_info CU header */
    uint8_t addr_sz = (obj->target != NULL && obj->target->ptr_size == 4u) ? 4u : 8u;
    size_t cu_start = out_info->len;
    size_t unit_len_off = out_info->len;
    if (!zeus_buf_push_le32(out_info, 0u)) { return false; }
    size_t unit_start = out_info->len;
    if (!zeus_buf_push_le16(out_info, 4u) ||
        !zeus_buf_push_le32(out_info, 0u) ||
        !zeus_buf_push_u8(out_info, addr_sz)) {
        return false;
    }

    const char *fname = (obj->debug_filename != NULL && obj->debug_filename[0] != '\0')
                        ? obj->debug_filename : "<memory>";
    if (!push_uleb128(out_info, 1u) ||
        !push_cstr(out_info, "ZEUS C11 Compiler") ||
        !zeus_buf_push_le16(out_info, 0x001du) || /* DW_LANG_C11 */
        !push_cstr(out_info, fname) ||
        !zeus_buf_push_le32(out_info, 0u)) {
        return false;
    }
    uint32_t cu_low_off = (uint32_t)out_info->len;
    if (is_relocatable) {
        if ((addr_sz == 4u ? !zeus_buf_push_le32(out_info, 0u) : !zeus_buf_push_le64(out_info, 0u)) ||
            !reloc_push(out_relocs, cu_low_off, ZEUS_DW_RELOC_TEXT_ABS64, 0)) {
            return false;
        }
    } else if (addr_sz == 4u) {
        if (!zeus_buf_push_le32(out_info, (uint32_t)text_base_addr)) { return false; }
    } else {
        if (!zeus_buf_push_le64(out_info, text_base_addr)) { return false; }
    }
    if (!zeus_buf_push_le32(out_info, (uint32_t)obj->text.len)) { return false; }

    /* Emit Type DIEs and record CU-relative offsets for ref4 patching */
    uint32_t *type_die_off = NULL;
    RefPatch *patches = NULL;
    size_t patch_cnt = 0u, patch_cap = 0u;
    if (obj->dbg_type_count > 0u) {
        type_die_off = (uint32_t *)calloc(obj->dbg_type_count, sizeof(uint32_t));
        if (type_die_off == NULL) { return false; }
    }

    bool ok = true;
    for (uint32_t i = 0u; i < obj->dbg_type_count && ok; i++) {
        const ZeusObjDbgType *dt = &obj->dbg_types[i];
        type_die_off[i] = (uint32_t)(out_info->len - cu_start);
        if (dt->kind == ZEUS_DBG_TY_BASE) {
            ok = push_uleb128(out_info, 4u) &&
                 push_cstr(out_info, dt->name != NULL ? dt->name : "int") &&
                 zeus_buf_push_u8(out_info, (uint8_t)dt->encoding) &&
                 zeus_buf_push_le32(out_info, dt->byte_size);
        } else if (dt->kind == ZEUS_DBG_TY_PTR) {
            if (dt->base_idx < obj->dbg_type_count) {
                ok = push_uleb128(out_info, 5u) &&
                     push_ref_patch(&patches, &patch_cnt, &patch_cap, out_info->len, dt->base_idx) &&
                     zeus_buf_push_le32(out_info, 0u) &&
                     zeus_buf_push_le32(out_info, dt->byte_size);
            } else {
                ok = push_uleb128(out_info, 6u) && zeus_buf_push_le32(out_info, dt->byte_size);
            }
        } else if (dt->kind == ZEUS_DBG_TY_STRUCT || dt->kind == ZEUS_DBG_TY_UNION) {
            bool has_members = false;
            for (uint32_t m = 0u; m < dt->member_count; m++) {
                uint32_t mi = dt->member_start + m;
                if (mi >= obj->dbg_member_count) { break; }
                if (obj->dbg_members[mi].type_idx < obj->dbg_type_count) {
                    has_members = true;
                    break;
                }
            }
            uint64_t ab = (dt->kind == ZEUS_DBG_TY_STRUCT)
                              ? (has_members ? 7u : 16u)
                              : (has_members ? 8u : 17u);
            ok = push_uleb128(out_info, ab) &&
                 push_cstr(out_info, dt->name != NULL ? dt->name : "") &&
                 zeus_buf_push_le32(out_info, dt->byte_size);
            if (has_members) {
                for (uint32_t m = 0u; m < dt->member_count && ok; m++) {
                    uint32_t mi = dt->member_start + m;
                    if (mi >= obj->dbg_member_count) { break; }
                    const ZeusObjDbgMember *dm = &obj->dbg_members[mi];
                    if (dm->type_idx >= obj->dbg_type_count) { continue; }
                    ok = push_uleb128(out_info, 9u) &&
                         push_cstr(out_info, dm->name != NULL ? dm->name : "") &&
                         push_ref_patch(&patches, &patch_cnt, &patch_cap, out_info->len, dm->type_idx) &&
                         zeus_buf_push_le32(out_info, 0u) &&
                         zeus_buf_push_le32(out_info, dm->offset);
                }
                ok = ok && zeus_buf_push_u8(out_info, 0u);
            }
        } else if (dt->kind == ZEUS_DBG_TY_ARRAY) {
            if (dt->base_idx < obj->dbg_type_count) {
                ok = push_uleb128(out_info, 10u) &&
                     push_ref_patch(&patches, &patch_cnt, &patch_cap, out_info->len, dt->base_idx) &&
                     zeus_buf_push_le32(out_info, 0u) &&
                     push_uleb128(out_info, 11u) &&
                     zeus_buf_push_le64(out_info, dt->array_len) &&
                     zeus_buf_push_u8(out_info, 0u);
            }
        }
    }

    /* Subprogram DIEs + Formal Parameter / Local Variable child DIEs */
    for (uint32_t i = 0u; i < obj->func_count && ok; i++) {
        const ZeusObjFuncInfo *fi = &obj->funcs[i];
        if (fi->code_size == 0u || fi->sym_idx >= obj->sym_count) { continue; }
        const ZeusObjSym *sym = &obj->syms[fi->sym_idx];
        const char *sname = sym->name.ptr != NULL ? sym->name.ptr : "";
        bool has_ret = (fi->ret_type_idx < obj->dbg_type_count);
        bool has_children = false;
        for (uint32_t v = 0u; v < fi->var_count; v++) {
            uint32_t vi = fi->var_start + v;
            if (vi >= obj->dbg_var_count) { break; }
            const ZeusObjDbgVar *dv = &obj->dbg_vars[vi];
            if (dv->type_idx < obj->dbg_type_count && dv->loc_kind != ZEUS_DBG_LOC_NONE) {
                has_children = true;
                break;
            }
        }
        uint64_t sp_ab = has_children ? (has_ret ? 3u : 2u) : (has_ret ? 15u : 14u);
        ok = push_uleb128(out_info, sp_ab) &&
             push_cstr(out_info, sname) &&
             zeus_buf_push_u8(out_info, 1u) &&
             zeus_buf_push_le32(out_info, fi->src_line > 0u ? fi->src_line : 1u);
        if (!ok) { break; }
        uint32_t fn_low_off = (uint32_t)out_info->len;
        if (is_relocatable) {
            ok = (addr_sz == 4u ? zeus_buf_push_le32(out_info, 0u)
                                : zeus_buf_push_le64(out_info, 0u)) &&
                 reloc_push(out_relocs, fn_low_off, ZEUS_DW_RELOC_TEXT_ABS64, (int64_t)fi->code_off);
        } else if (addr_sz == 4u) {
            ok = zeus_buf_push_le32(out_info, (uint32_t)(text_base_addr + (uint64_t)fi->code_off));
        } else {
            ok = zeus_buf_push_le64(out_info, text_base_addr + (uint64_t)fi->code_off);
        }
        bool is_wasm = (obj->target != NULL && zeus_arch_is_wasm(obj->target->arch));
        if (is_wasm) {
            /* WebAssembly DWARF frame_base: DW_OP_WASM_location (0xed) global (0x01) idx=0 + stack_value (0x9f) */
            static const uint8_t k_wasm_fb[5] = { 4u, 0xedu, 0x01u, 0x00u, 0x9fu };
            ok = ok && zeus_buf_push_le32(out_info, fi->code_size) &&
                 zeus_buf_push_bytes(out_info, k_wasm_fb, sizeof(k_wasm_fb)) &&
                 zeus_buf_push_u8(out_info, sym->is_global ? 1u : 0u);
        } else {
            uint32_t fb_reg = fi->fb_dwarf_reg;
            bool fb_breg = fi->fb_is_breg;
            if (fb_reg == 0u && !fb_breg) {
                if (obj->target->arch == ZEUS_ARCH_ARM64) {
                    fb_reg = fi->has_fp ? 29u : 31u;
                } else if (obj->target->arch == ZEUS_ARCH_RISCV64) {
                    fb_reg = fi->has_fp ? 8u : 2u;
                } else {
                    fb_reg = fi->has_fp ? 6u : 7u;
                }
                fb_breg = !fi->has_fp;
            }
            ok = ok && zeus_buf_push_le32(out_info, fi->code_size) &&
                 emit_exprloc_frame_base(out_info, fb_reg, fb_breg, fi->fb_offset) &&
                 zeus_buf_push_u8(out_info, sym->is_global ? 1u : 0u);
        }
        if (ok && has_ret) {
            ok = push_ref_patch(&patches, &patch_cnt, &patch_cap, out_info->len, fi->ret_type_idx) &&
                 zeus_buf_push_le32(out_info, 0u);
        }

        if (has_children) {
            for (uint32_t v = 0u; v < fi->var_count && ok; v++) {
                uint32_t vi = fi->var_start + v;
                if (vi >= obj->dbg_var_count) { break; }
                const ZeusObjDbgVar *dv = &obj->dbg_vars[vi];
                if (dv->type_idx >= obj->dbg_type_count || dv->loc_kind == ZEUS_DBG_LOC_NONE) {
                    continue;
                }
                ok = push_uleb128(out_info, dv->is_param ? 12u : 13u) &&
                     push_cstr(out_info, dv->name != NULL ? dv->name : "") &&
                     zeus_buf_push_u8(out_info, 1u) &&
                     zeus_buf_push_le32(out_info, dv->decl_line > 0u ? dv->decl_line : 1u) &&
                     push_ref_patch(&patches, &patch_cnt, &patch_cap, out_info->len, dv->type_idx) &&
                     zeus_buf_push_le32(out_info, 0u) &&
                     emit_exprloc_var(out_info, dv);
            }
            ok = ok && zeus_buf_push_u8(out_info, 0u);
        }
    }

    /* End of CU children */
    ok = ok && zeus_buf_push_u8(out_info, 0u);

    /* Patch all DW_FORM_ref4 CU-relative type references */
    for (size_t p = 0u; p < patch_cnt && ok; p++) {
        uint32_t ti = patches[p].type_idx;
        if (ti < obj->dbg_type_count) {
            ok = zeus_buf_patch_le32(out_info, patches[p].info_off, type_die_off[ti]);
        }
    }

    free(type_die_off);
    free(patches);
    if (!ok) { return false; }

    uint32_t unit_len = (uint32_t)(out_info->len - unit_start);
    return zeus_buf_patch_le32(out_info, unit_len_off, unit_len);
}

/* =========================================================================
 * DWARF .eh_frame CFI Unwind Tables (ARM64 & x86_64)
 * ========================================================================= */

static bool eh_pad8(ZeusBuf *b) {
    while ((b->len & 7u) != 0u) {
        if (!zeus_buf_push_u8(b, 0u)) { return false; } /* DW_CFA_nop */
    }
    return true;
}

static bool eh_push_advance_loc(ZeusBuf *out_eh, uint32_t adv) {
    if (adv == 0u) {
        return true;
    }
    if (adv < 64u) {
        return zeus_buf_push_u8(out_eh, (uint8_t)(0x40u | adv));
    }
    if (adv <= 255u) {
        return zeus_buf_push_u8(out_eh, 0x02u) &&
               zeus_buf_push_u8(out_eh, (uint8_t)adv);
    }
    if (adv <= 65535u) {
        return zeus_buf_push_u8(out_eh, 0x03u) &&
               zeus_buf_push_le16(out_eh, (uint16_t)adv);
    }
    return zeus_buf_push_u8(out_eh, 0x04u) &&
           zeus_buf_push_le32(out_eh, adv);
}

bool zeus_dwarf_build_eh_frame(const ZeusObjImage *obj, uint64_t text_vaddr, uint64_t eh_vaddr,
                              bool is_relocatable, ZeusBuf *out_eh, ZeusDwarfRelocList *out_relocs) {
    if (obj == NULL || out_eh == NULL) { return false; }
    if (obj->func_count == 0u) { return true; }

    bool is_arm64 = (obj->target->arch == ZEUS_ARCH_ARM64);
    bool is_rv64 = (obj->target->arch == ZEUS_ARCH_RISCV64);
    uint64_t code_align = is_arm64 ? 4u : (is_rv64 ? 2u : 1u);
    uint64_t ra_reg = is_arm64 ? 30u : (is_rv64 ? 1u : 16u);

    /* 1. CIE (offset 0) */
    size_t cie_len_off = out_eh->len;
    if (!zeus_buf_push_le32(out_eh, 0u)) { return false; }
    size_t cie_start = out_eh->len;

    if (!zeus_buf_push_le32(out_eh, 0u) || /* CIE_id = 0 */
        !zeus_buf_push_u8(out_eh, 1u) ||   /* version = 1 */
        !push_cstr(out_eh, "zR") ||       /* augmentation: size + FDE encoding */
        !push_uleb128(out_eh, code_align) ||
        !push_sleb128(out_eh, -8) ||      /* data_alignment_factor = -8 */
        !push_uleb128(out_eh, ra_reg) ||
        !push_uleb128(out_eh, 1u) ||      /* augmentation_data_length = 1 */
        !zeus_buf_push_u8(out_eh, 0x1bu)) { /* DW_EH_PE_pcrel | DW_EH_PE_sdata4 */
        return false;
    }

    if (is_arm64) {
        /* DW_CFA_def_cfa(SP=31, offset=0) */
        if (!zeus_buf_push_u8(out_eh, 0x0cu) ||
            !push_uleb128(out_eh, 31u) ||
            !push_uleb128(out_eh, 0u)) {
            return false;
        }
    } else if (is_rv64) {
        /* DW_CFA_def_cfa(SP=2, offset=0) */
        if (!zeus_buf_push_u8(out_eh, 0x0cu) ||
            !push_uleb128(out_eh, 2u) ||
            !push_uleb128(out_eh, 0u)) {
            return false;
        }
    } else {
        /* DW_CFA_def_cfa(RSP=7, offset=8); DW_CFA_offset(RIP=16, factored=1 -> CFA-8) */
        if (!zeus_buf_push_u8(out_eh, 0x0cu) ||
            !push_uleb128(out_eh, 7u) ||
            !push_uleb128(out_eh, 8u) ||
            !zeus_buf_push_u8(out_eh, (uint8_t)(0x80u | 16u)) ||
            !push_uleb128(out_eh, 1u)) {
            return false;
        }
    }

    if (!eh_pad8(out_eh)) { return false; }
    if (!zeus_buf_patch_le32(out_eh, cie_len_off, (uint32_t)(out_eh->len - cie_start))) {
        return false;
    }

    /* 2. FDE per function */
    for (uint32_t i = 0u; i < obj->func_count; i++) {
        const ZeusObjFuncInfo *fi = &obj->funcs[i];
        if (fi->code_size == 0u) { continue; }

        size_t fde_len_off = out_eh->len;
        if (!zeus_buf_push_le32(out_eh, 0u)) { return false; }
        size_t fde_start = out_eh->len;

        /* CIE_pointer: byte offset from this field back to CIE at offset 0 */
        uint32_t cie_ptr = (uint32_t)(fde_start - cie_len_off);
        if (!zeus_buf_push_le32(out_eh, cie_ptr)) { return false; }

        /* pc_begin (sdata4 PC-relative) */
        uint32_t pc_begin_off = (uint32_t)out_eh->len;
        if (is_relocatable) {
            if (!zeus_buf_push_le32(out_eh, 0u) ||
                !reloc_push(out_relocs, pc_begin_off, ZEUS_DW_RELOC_TEXT_PREL32,
                            (int64_t)fi->code_off)) {
                return false;
            }
        } else {
            int64_t rel = (int64_t)(text_vaddr + (uint64_t)fi->code_off) -
                          (int64_t)(eh_vaddr + (uint64_t)pc_begin_off);
            if (!zeus_buf_push_le32(out_eh, (uint32_t)(int32_t)rel)) { return false; }
        }

        /* pc_range */
        if (!zeus_buf_push_le32(out_eh, fi->code_size)) { return false; }
        /* augmentation_data_length = 0 */
        if (!push_uleb128(out_eh, 0u)) { return false; }

        /* Emit CFI prologue instructions */
        uint32_t adv = fi->prolog_size / (uint32_t)code_align;
        if (fi->has_fp) {
            if (!eh_push_advance_loc(out_eh, adv)) { return false; }
            if (is_arm64) {
                /* CFA = x29 + cfa_off; x29 at [CFA - cfa_off]; x30 at [CFA - (cfa_off - 8)] */
                uint64_t cfa = fi->cfa_off >= 16u ? fi->cfa_off : 16u;
                if (!zeus_buf_push_u8(out_eh, 0x0cu) || /* DW_CFA_def_cfa */
                    !push_uleb128(out_eh, 29u) ||
                    !push_uleb128(out_eh, cfa) ||
                    !zeus_buf_push_u8(out_eh, (uint8_t)(0x80u | 29u)) || /* x29 */
                    !push_uleb128(out_eh, cfa / 8u) ||
                    !zeus_buf_push_u8(out_eh, (uint8_t)(0x80u | 30u)) || /* x30 */
                    !push_uleb128(out_eh, (cfa - 8u) / 8u)) {
                    return false;
                }
            } else if (is_rv64) {
                /* CFA = s0(x8) + cfa_off; ra(x1) at [s0 - 8] = [CFA - (cfa_off + 8)];
                 * s0(x8) at [s0 - 16] = [CFA - (cfa_off + 16)] (critical for variadic va_area == 64!) */
                uint64_t ra_fact = (fi->cfa_off + 8u) / 8u;
                uint64_t s0_fact = (fi->cfa_off + 16u) / 8u;
                if (!zeus_buf_push_u8(out_eh, 0x0cu) || /* DW_CFA_def_cfa */
                    !push_uleb128(out_eh, 8u) ||
                    !push_uleb128(out_eh, fi->cfa_off) ||
                    !zeus_buf_push_u8(out_eh, (uint8_t)(0x80u | 1u)) || /* ra */
                    !push_uleb128(out_eh, ra_fact) ||
                    !zeus_buf_push_u8(out_eh, (uint8_t)(0x80u | 8u)) || /* s0 */
                    !push_uleb128(out_eh, s0_fact)) {
                    return false;
                }
            } else {
                /* CFA = RBP + 16; RBP at [CFA - 16] (factored = 2) */
                if (!zeus_buf_push_u8(out_eh, 0x0cu) ||
                    !push_uleb128(out_eh, 6u) ||
                    !push_uleb128(out_eh, 16u) ||
                    !zeus_buf_push_u8(out_eh, (uint8_t)(0x80u | 6u)) ||
                    !push_uleb128(out_eh, 2u)) {
                    return false;
                }
            }
        } else if (fi->cfa_off > ((is_arm64 || is_rv64) ? 0u : 8u)) {
            if (!eh_push_advance_loc(out_eh, adv)) { return false; }
            /* DW_CFA_def_cfa_offset */
            if (!zeus_buf_push_u8(out_eh, 0x0eu) ||
                !push_uleb128(out_eh, fi->cfa_off)) {
                return false;
            }
        }

        if (!eh_pad8(out_eh)) { return false; }
        if (!zeus_buf_patch_le32(out_eh, fde_len_off, (uint32_t)(out_eh->len - fde_start))) {
            return false;
        }
    }

    /* Zero terminator (ELF/COFF .eh_frame only; Apple Mach-O ld64/ld-prime
     * rejects a trailing 0-length terminator in __TEXT,__eh_frame). */
    if (obj->target->obj_format == ZEUS_OBJ_MACHO) {
        return true;
    }
    return zeus_buf_push_le32(out_eh, 0u);
}

/* =========================================================================
 * Windows SEH .pdata & .xdata Unwind Tables (ARM64 & AMD64)
 * ========================================================================= */

static bool arm64_push_alloc_code(ZeusBuf *codes, uint32_t bytes) {
    uint32_t q = bytes / 16u;
    if (q == 0u) { return true; }
    if (q <= 31u) {
        /* alloc_s: 000xxxxx */
        return zeus_buf_push_u8(codes, (uint8_t)q);
    }
    if (q <= 2047u) {
        /* alloc_m: 11000xxx xxxxxxxx (big-endian) */
        uint8_t b0 = (uint8_t)(0xc0u | ((q >> 8) & 0x07u));
        uint8_t b1 = (uint8_t)(q & 0xffu);
        return zeus_buf_push_u8(codes, b0) && zeus_buf_push_u8(codes, b1);
    }
    /* alloc_l: 11100000 xxxxxxxx xxxxxxxx xxxxxxxx (big-endian) */
    return zeus_buf_push_u8(codes, 0xe0u) &&
           zeus_buf_push_u8(codes, (uint8_t)((q >> 16) & 0xffu)) &&
           zeus_buf_push_u8(codes, (uint8_t)((q >> 8) & 0xffu)) &&
           zeus_buf_push_u8(codes, (uint8_t)(q & 0xffu));
}

bool zeus_win_build_unwind(const ZeusObjImage *obj, uint32_t text_rva, uint32_t xdata_rva,
                          bool is_relocatable, ZeusBuf *out_pdata, ZeusBuf *out_xdata,
                          ZeusDwarfRelocList *out_pdata_relocs) {
    if (obj == NULL || out_pdata == NULL || out_xdata == NULL) { return false; }
    if (obj->func_count == 0u) { return true; }

    bool is_arm64 = (obj->target->arch == ZEUS_ARCH_ARM64);

    for (uint32_t i = 0u; i < obj->func_count; i++) {
        const ZeusObjFuncInfo *fi = &obj->funcs[i];
        if (fi->code_size == 0u) { continue; }

        if (!zeus_buf_align_zero(out_xdata, 4u)) { return false; }
        uint32_t xoff = (uint32_t)out_xdata->len;

        if (is_arm64) {
            /* Build ARM64 unwind code bytes in reverse prologue order */
            ZeusBuf codes;
            zeus_buf_init(&codes);
            bool cok = true;
            if (fi->has_fp) {
                if (fi->is_fast_frame) {
                    /* Prologue: stp x29, x30, [sp, -total]!; mov x29, sp */
                    uint32_t total = 16u + fi->frame_size;
                    uint32_t z = (total >= 8u && total <= 512u) ? (total / 8u - 1u) : 1u;
                    cok = zeus_buf_push_u8(&codes, 0xe1u) &&               /* set_fp */
                          zeus_buf_push_u8(&codes, (uint8_t)(0x80u | z));  /* save_fplr_x */
                } else {
                    /* Prologue: [sub sp,64]; stp x29,x30,[sp,-16]!; mov x29,sp; [sub sp,frame] */
                    if (fi->frame_size > 0u) {
                        cok = arm64_push_alloc_code(&codes, fi->frame_size);
                    }
                    if (cok) {
                        cok = zeus_buf_push_u8(&codes, 0xe1u) && /* set_fp */
                              zeus_buf_push_u8(&codes, 0x81u);   /* save_fplr_x(-16) */
                    }
                    if (cok && fi->win_va_home) {
                        cok = arm64_push_alloc_code(&codes, 64u);
                    }
                }
            } else if (fi->frame_size > 0u) {
                cok = arm64_push_alloc_code(&codes, fi->frame_size);
            }
            if (cok) {
                cok = zeus_buf_push_u8(&codes, 0xe4u); /* end */
            }
            while (cok && (codes.len & 3u) != 0u) {
                cok = zeus_buf_push_u8(&codes, 0xe3u); /* nop pad */
            }
            if (!cok) {
                zeus_buf_free(&codes);
                return false;
            }

            uint32_t code_words = (uint32_t)(codes.len / 4u);
            uint32_t fn_words = fi->code_size / 4u;
            if (fn_words > 0x3ffffu) { fn_words = 0x3ffffu; }
            if (code_words > 31u) { code_words = 31u; }
            /* Header: FunctionLength[17:0] | Vers=0 | X=0 | E=0 | EpilogCount=0 | CodeWords[31:27] */
            uint32_t hdr = (fn_words & 0x3ffffu) | ((code_words & 0x1fu) << 27);
            bool xok = zeus_buf_push_le32(out_xdata, hdr) &&
                       zeus_buf_push_bytes(out_xdata, codes.data, code_words * 4u);
            zeus_buf_free(&codes);
            if (!xok) { return false; }

            /* .pdata entry (8 bytes: BeginAddress, UnwindData) */
            uint32_t p_off = (uint32_t)out_pdata->len;
            if (is_relocatable) {
                if (!zeus_buf_push_le32(out_pdata, fi->code_off) ||
                    !zeus_buf_push_le32(out_pdata, xoff) ||
                    !reloc_push(out_pdata_relocs, p_off, ZEUS_DW_RELOC_COFF_TEXT_NB, 0) ||
                    !reloc_push(out_pdata_relocs, p_off + 4u, ZEUS_DW_RELOC_COFF_XDATA_NB, 0)) {
                    return false;
                }
            } else {
                if (!zeus_buf_push_le32(out_pdata, text_rva + fi->code_off) ||
                    !zeus_buf_push_le32(out_pdata, xdata_rva + xoff)) {
                    return false;
                }
            }
        } else {
            /* AMD64 UNWIND_INFO */
            uint16_t ucodes[8];
            uint32_t ncodes = 0u;
            uint8_t prolog = (uint8_t)(fi->prolog_size > 255u ? 255u : fi->prolog_size);
            uint8_t frame_reg = fi->has_fp ? 5u : 0u; /* 5 = RBP */
            /* Stack allocation unwind code applies to both framed and frameless functions */
            if (fi->frame_size > 0u) {
                if (fi->frame_size <= 128u && (fi->frame_size & 7u) == 0u) {
                    uint8_t info = (uint8_t)((fi->frame_size / 8u) - 1u);
                    ucodes[ncodes++] = (uint16_t)((uint32_t)prolog | (2u << 8) | ((uint32_t)info << 12));
                } else if ((fi->frame_size & 7u) == 0u && fi->frame_size / 8u <= 65535u) {
                    ucodes[ncodes++] = (uint16_t)((uint32_t)prolog | (1u << 8)); /* UWOP_ALLOC_LARGE info=0 */
                    ucodes[ncodes++] = (uint16_t)(fi->frame_size / 8u);
                } else {
                    /* UWOP_ALLOC_LARGE info=1: unscaled 32-bit allocation size in next 2 uint16 slots */
                    ucodes[ncodes++] = (uint16_t)((uint32_t)prolog | (1u << 8) | (1u << 12));
                    ucodes[ncodes++] = (uint16_t)(fi->frame_size & 0xffffu);
                    ucodes[ncodes++] = (uint16_t)((fi->frame_size >> 16) & 0xffffu);
                }
            }
            if (fi->has_fp) {
                /* Reverse order: [alloc], set_fpreg (at off 4), push rbp (at off 1) */
                uint8_t fp_off = prolog >= 4u ? 4u : prolog;
                ucodes[ncodes++] = (uint16_t)((uint32_t)fp_off | (3u << 8)); /* UWOP_SET_FPREG */
                uint8_t push_off = prolog >= 1u ? 1u : prolog;
                ucodes[ncodes++] = (uint16_t)((uint32_t)push_off | (0u << 8) | (5u << 12)); /* PUSH_NONVOL RBP */
            }
            if (!zeus_buf_push_u8(out_xdata, 1u) ||         /* Version=1, Flags=0 */
                !zeus_buf_push_u8(out_xdata, prolog) ||     /* SizeOfProlog */
                !zeus_buf_push_u8(out_xdata, (uint8_t)ncodes) ||
                !zeus_buf_push_u8(out_xdata, frame_reg)) {
                return false;
            }
            for (uint32_t ci = 0u; ci < ncodes; ci++) {
                if (!zeus_buf_push_le16(out_xdata, ucodes[ci])) { return false; }
            }
            if ((ncodes & 1u) != 0u) {
                if (!zeus_buf_push_le16(out_xdata, 0u)) { return false; }
            }

            /* .pdata entry (12 bytes: BeginAddress, EndAddress, UnwindData) */
            uint32_t p_off = (uint32_t)out_pdata->len;
            if (is_relocatable) {
                if (!zeus_buf_push_le32(out_pdata, fi->code_off) ||
                    !zeus_buf_push_le32(out_pdata, fi->code_off + fi->code_size) ||
                    !zeus_buf_push_le32(out_pdata, xoff) ||
                    !reloc_push(out_pdata_relocs, p_off, ZEUS_DW_RELOC_COFF_TEXT_NB, 0) ||
                    !reloc_push(out_pdata_relocs, p_off + 4u, ZEUS_DW_RELOC_COFF_TEXT_NB, 0) ||
                    !reloc_push(out_pdata_relocs, p_off + 8u, ZEUS_DW_RELOC_COFF_XDATA_NB, 0)) {
                    return false;
                }
            } else {
                if (!zeus_buf_push_le32(out_pdata, text_rva + fi->code_off) ||
                    !zeus_buf_push_le32(out_pdata, text_rva + fi->code_off + fi->code_size) ||
                    !zeus_buf_push_le32(out_pdata, xdata_rva + xoff)) {
                    return false;
                }
            }
        }
    }
    return true;
}
