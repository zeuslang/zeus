#include "frontend/ast.h"
#include "interp/interp.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Self-Contained Immutable ZeusType Deep Cloner (zero dangling AST/interner ptrs)
 * ========================================================================= */

typedef struct InterpTypeCloneMap {
    const ZeusType **ht_src;
    ZeusType **ht_dst;
    uint32_t ht_cap;
    uint32_t ht_count;
    const ZeusType *anc_src[65];
    ZeusType *anc_dst[65];
    uint32_t budget;
} InterpTypeCloneMap;

static bool clone_map_grow(InterpTypeCloneMap *map) {
    uint32_t new_cap = (map->ht_cap != 0u) ? (map->ht_cap * 2u) : 512u;
    const ZeusType **ns = (const ZeusType **)calloc(new_cap, sizeof(const ZeusType *));
    ZeusType **nd = (ZeusType **)calloc(new_cap, sizeof(ZeusType *));
    if (ns == NULL || nd == NULL) {
        free(ns);
        free(nd);
        return false;
    }
    uint32_t mask = new_cap - 1u;
    for (uint32_t i = 0u; i < map->ht_cap; i++) {
        if (map->ht_src[i] == NULL) { continue; }
        uint32_t h = (uint32_t)(((uintptr_t)map->ht_src[i] >> 4) * UINT32_C(2654435761)) & mask;
        while (ns[h] != NULL) { h = (h + 1u) & mask; }
        ns[h] = map->ht_src[i];
        nd[h] = map->ht_dst[i];
    }
    free(map->ht_src);
    free(map->ht_dst);
    map->ht_src = ns;
    map->ht_dst = nd;
    map->ht_cap = new_cap;
    return true;
}

static ZeusStr clone_zeus_str(ZeusArena *arena, ZeusStr s) {
    ZeusStr out;
    out.ptr = NULL;
    out.len = 0u;
    out.hash = s.hash;
    if (s.ptr != NULL && s.len > 0u) {
        char *dup = (char *)zeus_arena_alloc(arena, s.len + 1u);
        if (dup != NULL) {
            memcpy(dup, s.ptr, s.len);
            dup[s.len] = '\0';
            out.ptr = dup;
            out.len = s.len;
        }
    }
    return out;
}

static ZeusType *clone_type_rec(ZeusArena *arena, const ZeusType *src,
                               InterpTypeCloneMap *map, uint32_t depth) {
    if (src == NULL || depth > 64u) {
        return NULL;
    }
    const ZeusType *key = ((src->kind == TY_STRUCT || src->kind == TY_UNION) &&
                          src->canon != NULL)
                             ? src->canon
                             : src;
    bool preserve_const = src->is_const || key->is_const;
    for (uint32_t d = 0u; d < depth; d++) {
        if (map->anc_src[d] == key) {
            return map->anc_dst[d];
        }
    }
    if (map->ht_cap > 0u && !src->is_const) {
        uint32_t mask = map->ht_cap - 1u;
        uint32_t h = (uint32_t)(((uintptr_t)key >> 4) * UINT32_C(2654435761)) & mask;
        for (uint32_t probe = 0u; probe < map->ht_cap; probe++) {
            uint32_t slot = (h + probe) & mask;
            if (map->ht_src[slot] == NULL) { break; }
            if (map->ht_src[slot] == key) { return map->ht_dst[slot]; }
        }
    }
    if (map->budget == 0u) { return NULL; }
    map->budget--;

    ZeusType *t = ZEUS_ARENA_NEW(arena, ZeusType);
    if (t == NULL) { return NULL; }
    *t = *key;
    t->is_const = preserve_const;
    t->ptr_cache = NULL;
    t->canon = NULL;
    t->safec = NULL;
    if (key->kind == TY_STRUCT || key->kind == TY_UNION || key->kind == TY_ENUM) {
        t->field_hash = NULL;
        t->field_hash_mask = 0u;
        t->fields = NULL;
        t->tag = clone_zeus_str(arena, key->tag);
    } else if (key->kind == TY_FUNC) {
        t->param_types = NULL;
        t->param_count = 0u;
        t->ret = NULL;
    }

    map->anc_src[depth] = key;
    map->anc_dst[depth] = t;
    if (!src->is_const) {
        if (map->ht_cap == 0u || map->ht_count * 4u >= map->ht_cap * 3u) {
            (void)clone_map_grow(map);
        }
        if (map->ht_cap > 0u) {
            uint32_t mask = map->ht_cap - 1u;
            uint32_t h = (uint32_t)(((uintptr_t)key >> 4) * UINT32_C(2654435761)) & mask;
            for (uint32_t probe = 0u; probe < map->ht_cap; probe++) {
                uint32_t slot = (h + probe) & mask;
                if (map->ht_src[slot] == NULL) {
                    map->ht_src[slot] = key;
                    map->ht_dst[slot] = t;
                    map->ht_count++;
                    break;
                }
            }
        }
    }

    if (key->kind == TY_PTR || key->kind == TY_ARRAY) {
        t->base = clone_type_rec(arena, key->base, map, depth + 1u);
    } else if (key->kind == TY_STRUCT || key->kind == TY_UNION) {
        t->canon = t;
        ZeusField *fh = NULL;
        ZeusField *ft = NULL;
        for (const ZeusField *f = key->fields; f != NULL; f = f->next) {
            /* Keep both named fields and anonymous struct/union members */
            bool is_anon_agg = (f->name.ptr == NULL || f->name.len == 0u) &&
                               f->type != NULL &&
                               (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION);
            if ((f->name.ptr == NULL || f->name.len == 0u) && !is_anon_agg) {
                continue;
            }
            ZeusField *nf = ZEUS_ARENA_NEW(arena, ZeusField);
            if (nf == NULL) { break; }
            *nf = *f;
            nf->name = clone_zeus_str(arena, f->name);
            nf->type = clone_type_rec(arena, f->type, map, depth + 1u);
            nf->safec = NULL;
            nf->next = NULL;
            if (fh == NULL) { fh = nf; ft = nf; }
            else { ft->next = nf; ft = nf; }
        }
        t->fields = fh;
    } else if (key->kind == TY_ENUM) {
        t->canon = t;
    }
    return t;
}

ZeusType *zeus_interp_clone_type(ZeusArena *arena, const ZeusType *src) {
    if (arena == NULL || src == NULL) { return NULL; }
    InterpTypeCloneMap map;
    memset(&map, 0, sizeof(map));
    map.budget = 65536u;
    ZeusType *res = clone_type_rec(arena, src, &map, 0u);
    free(map.ht_src);
    free(map.ht_dst);
    return res;
}

/* =========================================================================
 * Type-Aware State-Migrating Hot-Reload Engine
 * ========================================================================= */

static bool ty_is_int_like(const ZeusType *t) {
    if (t == NULL) { return false; }
    switch (t->kind) {
        case TY_BOOL:
        case TY_CHAR:
        case TY_SCHAR:
        case TY_UCHAR:
        case TY_SHORT:
        case TY_USHORT:
        case TY_INT:
        case TY_UINT:
        case TY_LONG:
        case TY_ULONG:
        case TY_LLONG:
        case TY_ULLONG:
        case TY_ENUM:
            return true;
        default:
            return false;
    }
}

static bool ty_is_float_like(const ZeusType *t) {
    if (t == NULL) { return false; }
    return t->kind == TY_F16 || t->kind == TY_FLOAT || t->kind == TY_DOUBLE || t->kind == TY_LDOUBLE;
}

static bool ty_is_numeric(const ZeusType *t) {
    return ty_is_int_like(t) || ty_is_float_like(t);
}

static bool ty_is_ptr_like(const ZeusType *t) {
    if (t == NULL) { return false; }
    return t->kind == TY_PTR || t->kind == TY_NULLPTR;
}

static const char *ty_short_name(const ZeusType *t) {
    if (t == NULL) { return "<unknown>"; }
    switch (t->kind) {
        case TY_VOID:    return "void";
        case TY_BOOL:    return "_Bool";
        case TY_CHAR:    return "char";
        case TY_SCHAR:   return "signed char";
        case TY_UCHAR:   return "unsigned char";
        case TY_SHORT:   return "short";
        case TY_USHORT:  return "unsigned short";
        case TY_INT:     return "int";
        case TY_UINT:    return "unsigned int";
        case TY_LONG:    return "long";
        case TY_ULONG:   return "unsigned long";
        case TY_LLONG:   return "long long";
        case TY_ULLONG:  return "unsigned long long";
        case TY_INT128:  return "__int128";
        case TY_UINT128: return "unsigned __int128";
        case TY_F16:     return "_Float16";
        case TY_FLOAT:   return "float";
        case TY_DOUBLE:  return "double";
        case TY_LDOUBLE: return "long double";
        case TY_PTR:     return "pointer";
        case TY_NULLPTR: return "nullptr_t";
        case TY_ARRAY:   return "array";
        case TY_VECTOR:  return "vector";
        case TY_STRUCT:  return "struct";
        case TY_UNION:   return "union";
        case TY_ENUM:    return "enum";
        case TY_FUNC:    return "function";
        default:         return "<unknown>";
    }
}

static bool read_scalar_as_parts(const ZeusType *ty, const uint8_t *src, size_t sz,
                                 bool *out_is_float, bool *out_is_unsigned,
                                 int64_t *out_i64, uint64_t *out_u64, double *out_f64) {
    *out_is_float = false;
    *out_is_unsigned = false;
    *out_i64 = 0;
    *out_u64 = 0u;
    *out_f64 = 0.0;
    if (ty == NULL || src == NULL || sz == 0u) { return false; }

    if (ty_is_float_like(ty)) {
        *out_is_float = true;
        if (ty->kind == TY_F16 && sz >= 2u) {
            uint16_t h = zeus_read_le16(src);
            *out_f64 = (double)zeus_f16_bits_to_f32(h);
            return true;
        }
        if (ty->kind == TY_FLOAT && sz >= 4u) {
            float f = 0.0f;
            memcpy(&f, src, 4u);
            *out_f64 = (double)f;
            return true;
        }
        if (ty->kind == TY_LDOUBLE && ty->size == 16u && sz >= 16u &&
            sizeof(long double) == 16u) {
            long double ld = 0.0L;
            memcpy(&ld, src, 16u);
            *out_f64 = (double)ld;
            return true;
        }
        if (sz >= 8u) {
            double d = 0.0;
            memcpy(&d, src, 8u);
            *out_f64 = d;
            return true;
        }
        return false;
    }

    if (ty_is_int_like(ty)) {
        *out_is_unsigned = ty->is_unsigned || ty->kind == TY_BOOL;
        if (ty->size == 1u && sz >= 1u) {
            if (*out_is_unsigned) {
                uint8_t v = src[0];
                *out_u64 = v;
                *out_i64 = (int64_t)v;
            } else {
                int8_t v = 0;
                memcpy(&v, src, 1u);
                *out_i64 = (int64_t)v;
                *out_u64 = (uint64_t)*out_i64;
            }
            return true;
        }
        if (ty->size == 2u && sz >= 2u) {
            if (*out_is_unsigned) {
                uint16_t v = 0u;
                memcpy(&v, src, 2u);
                *out_u64 = v;
                *out_i64 = (int64_t)v;
            } else {
                int16_t v = 0;
                memcpy(&v, src, 2u);
                *out_i64 = (int64_t)v;
                *out_u64 = (uint64_t)*out_i64;
            }
            return true;
        }
        if (ty->size == 4u && sz >= 4u) {
            if (*out_is_unsigned) {
                uint32_t v = 0u;
                memcpy(&v, src, 4u);
                *out_u64 = v;
                *out_i64 = (int64_t)v;
            } else {
                int32_t v = 0;
                memcpy(&v, src, 4u);
                *out_i64 = (int64_t)v;
                *out_u64 = (uint64_t)*out_i64;
            }
            return true;
        }
        if (ty->size == 8u && sz >= 8u) {
            if (*out_is_unsigned) {
                uint64_t v = 0u;
                memcpy(&v, src, 8u);
                *out_u64 = v;
                *out_i64 = (int64_t)v;
            } else {
                int64_t v = 0;
                memcpy(&v, src, 8u);
                *out_i64 = v;
                *out_u64 = (uint64_t)v;
            }
            return true;
        }
    }
    return false;
}

static int64_t mig_safe_f64_to_i64(double fv) {
    if (isnan(fv)) { return 0; }
    if (fv >= 9223372036854775808.0) { return INT64_MAX; }
    if (fv < -9223372036854775808.0) { return INT64_MIN; }
    return (int64_t)fv;
}

static uint64_t mig_safe_f64_to_u64(double fv) {
    if (isnan(fv)) { return 0u; }
    if (fv < 0.0) { return (uint64_t)mig_safe_f64_to_i64(fv); }
    if (fv >= 18446744073709551616.0) { return UINT64_MAX; }
    return (uint64_t)fv;
}

static bool write_scalar_from_parts(const ZeusType *ty, uint8_t *dst, size_t sz,
                                    bool is_float, bool is_unsigned,
                                    int64_t sv, uint64_t uv, double fv) {
    if (ty == NULL || dst == NULL || sz == 0u) { return false; }

    if (ty_is_float_like(ty)) {
        double d = is_float ? fv : (is_unsigned ? (double)uv : (double)sv);
        if (ty->kind == TY_F16 && sz >= 2u) {
            zeus_write_le16(dst, zeus_f32_to_f16_bits((float)d));
            return true;
        }
        if (ty->kind == TY_FLOAT && sz >= 4u) {
            float f = (float)d;
            memcpy(dst, &f, 4u);
            return true;
        }
        if (ty->kind == TY_LDOUBLE && ty->size == 16u && sz >= 16u &&
            sizeof(long double) == 16u) {
            long double ld = (long double)d;
            memcpy(dst, &ld, 16u);
            return true;
        }
        if (sz >= 8u) {
            memcpy(dst, &d, 8u);
            return true;
        }
        return false;
    }

    if (ty_is_int_like(ty)) {
        if (ty->kind == TY_BOOL && sz >= 1u) {
            uint8_t b = is_float ? ((!isnan(fv) && fv != 0.0) ? 1u : 0u)
                                 : ((is_unsigned ? uv != 0u : sv != 0) ? 1u : 0u);
            dst[0] = b;
            return true;
        }
        uint64_t bits = 0u;
        if (is_float) {
            bits = ty->is_unsigned ? mig_safe_f64_to_u64(fv)
                                   : (uint64_t)mig_safe_f64_to_i64(fv);
        } else {
            bits = is_unsigned ? uv : (uint64_t)sv;
        }
        if (ty->size == 1u && sz >= 1u) {
            uint8_t v = (uint8_t)bits;
            memcpy(dst, &v, 1u);
            return true;
        }
        if (ty->size == 2u && sz >= 2u) {
            uint16_t v = (uint16_t)bits;
            memcpy(dst, &v, 2u);
            return true;
        }
        if (ty->size == 4u && sz >= 4u) {
            uint32_t v = (uint32_t)bits;
            memcpy(dst, &v, 4u);
            return true;
        }
        if (ty->size == 8u && sz >= 8u) {
            memcpy(dst, &bits, 8u);
            return true;
        }
    }
    return false;
}

static uint64_t read_bitfield_u64(const uint8_t *src, size_t src_sz, const ZeusField *f) {
    if (f == NULL || f->type == NULL || f->bit_width == 0u || f->bit_width > 64u ||
        f->bit_offset >= 64u || f->bit_offset + f->bit_width > 64u) {
        return 0u;
    }
    uint64_t raw = 0u;
    size_t unit_sz = (size_t)f->type->size;
    if (unit_sz > 8u) { unit_sz = 8u; }
    if (f->offset >= src_sz) { return 0u; }
    if (f->offset + unit_sz > src_sz) { unit_sz = src_sz - (size_t)f->offset; }
    memcpy(&raw, src + f->offset, unit_sz);
    uint64_t val = raw >> f->bit_offset;
    if (f->bit_width < 64u) {
        uint64_t mask = (UINT64_C(1) << f->bit_width) - 1u;
        val &= mask;
        if (!f->type->is_unsigned && f->type->kind != TY_BOOL &&
            (val & (UINT64_C(1) << (f->bit_width - 1u))) != 0u) {
            val |= ~mask;
        }
    }
    return val;
}

static void write_bitfield_u64(uint8_t *dst, size_t dst_sz, const ZeusField *f, uint64_t val) {
    if (f == NULL || f->type == NULL || f->bit_width == 0u || f->bit_width > 64u ||
        f->bit_offset >= 64u || f->bit_offset + f->bit_width > 64u) {
        return;
    }
    if (f->type->kind == TY_BOOL) {
        val = (val != 0u) ? 1u : 0u;
    }
    size_t unit_sz = (size_t)f->type->size;
    if (unit_sz > 8u) { unit_sz = 8u; }
    if (f->offset >= dst_sz) { return; }
    if (f->offset + unit_sz > dst_sz) { unit_sz = dst_sz - (size_t)f->offset; }
    uint64_t raw = 0u;
    memcpy(&raw, dst + f->offset, unit_sz);
    uint64_t mask = (f->bit_width < 64u) ? ((UINT64_C(1) << f->bit_width) - 1u) : UINT64_MAX;
    uint64_t shifted_mask = mask << f->bit_offset;
    raw = (raw & ~shifted_mask) | ((val & mask) << f->bit_offset);
    memcpy(dst + f->offset, &raw, unit_sz);
}

static void *retain_rodata_bytes(ZeusInterpModule *new_im, const uint8_t *bytes, size_t need) {
    if (new_im == NULL || bytes == NULL || need == 0u) { return NULL; }

    /* 1. Try deduplicating against new_im->rodata_mem first (zero extra allocs!) */
    if (new_im->rodata_mem != NULL && new_im->rodata_size >= need) {
        size_t lim = new_im->rodata_size - need;
        for (size_t i = 0u; i <= lim; i++) {
            if (new_im->rodata_mem[i] == bytes[0] &&
                memcmp(new_im->rodata_mem + i, bytes, need) == 0) {
                return new_im->rodata_mem + i;
            }
        }
    }
    /* 2. Check existing retained_rodata in new_im */
    for (size_t i = 0u; i < new_im->retained_rodata_count; i++) {
        if (new_im->retained_rodata[i].size == need &&
            memcmp(new_im->retained_rodata[i].ptr, bytes, need) == 0) {
            return new_im->retained_rodata[i].ptr;
        }
    }
    /* 3. Allocate a retained copy owned by new_im */
    uint8_t *copy = (uint8_t *)malloc(need);
    if (copy == NULL) { return NULL; }
    memcpy(copy, bytes, need);
    if (new_im->retained_rodata_count >= new_im->retained_rodata_cap) {
        size_t nc = new_im->retained_rodata_cap != 0u ? new_im->retained_rodata_cap * 2u : 8u;
        ZeusInterpAlloc *na = (ZeusInterpAlloc *)zeus_realloc_array(
            new_im->retained_rodata, nc, sizeof(ZeusInterpAlloc));
        if (na == NULL) { free(copy); return NULL; }
        new_im->retained_rodata = na;
        new_im->retained_rodata_cap = nc;
    }
    new_im->retained_rodata[new_im->retained_rodata_count].ptr = copy;
    new_im->retained_rodata[new_im->retained_rodata_count].size = need;
    new_im->retained_rodata[new_im->retained_rodata_count].charge = need;
    new_im->retained_rodata_count++;
    return copy;
}

static void *retain_rodata_cstr(ZeusInterpModule *new_im, const char *s, size_t max_avail) {
    if (new_im == NULL || s == NULL || max_avail == 0u) { return NULL; }
    size_t len = 0u;
    while (len < max_avail && s[len] != '\0') { len++; }
    if (len >= max_avail) { return NULL; }
    return retain_rodata_bytes(new_im, (const uint8_t *)s, len + 1u);
}

static bool ptr_in_range_incl(uintptr_t up, const void *base, size_t len) {
    if (base == NULL || len == 0u) { return false; }
    uintptr_t b = (uintptr_t)base;
    return up >= b && (up - b) <= len;
}

static bool ptr_points_into_old_im(const void *p, const ZeusInterpModule *old_im) {
    if (p == NULL || old_im == NULL) { return false; }
    uintptr_t up = (uintptr_t)p;
    if (ptr_in_range_incl(up, old_im->fn_tags, old_im->func_count)) { return true; }
    if (ptr_in_range_incl(up, old_im->bb_tags, old_im->total_bb_tags)) { return true; }
    if (ptr_in_range_incl(up, old_im->rodata_mem, old_im->rodata_size)) { return true; }
    if (ptr_in_range_incl(up, old_im->data_mem, old_im->data_size)) { return true; }
    if (ptr_in_range_incl(up, old_im->tls_mem, old_im->tls_size)) { return true; }
    for (size_t i = 0u; i < old_im->retained_rodata_count; i++) {
        if (ptr_in_range_incl(up, old_im->retained_rodata[i].ptr,
                              old_im->retained_rodata[i].size)) {
            return true;
        }
    }
    return false;
}

/* Resolve an interior byte offset in old_ty into a field/index path and re-resolve in new_ty */
static bool remap_interior_offset(const ZeusType *old_ty, size_t old_off,
                                  const ZeusType *new_ty, size_t *out_new_off, uint32_t depth) {
    if (depth > 24u || old_ty == NULL || new_ty == NULL) { return false; }
    if (old_off == 0u) {
        *out_new_off = 0u;
        return true;
    }
    if (old_ty->kind == TY_STRUCT && new_ty->kind == TY_STRUCT) {
        for (const ZeusField *of = old_ty->fields; of != NULL; of = of->next) {
            if (of->type == NULL || of->type->size == 0u) { continue; }
            if (old_off >= (size_t)of->offset && old_off < (size_t)(of->offset + of->type->size)) {
                size_t sub_off = old_off - (size_t)of->offset;
                if (of->name.ptr != NULL && of->name.len > 0u) {
                    for (const ZeusField *nf = new_ty->fields; nf != NULL; nf = nf->next) {
                        if (nf->name.ptr != NULL && strcmp(nf->name.ptr, of->name.ptr) == 0 &&
                            nf->type != NULL) {
                            size_t nsub = 0u;
                            if (remap_interior_offset(of->type, sub_off, nf->type, &nsub, depth + 1u)) {
                                *out_new_off = (size_t)nf->offset + nsub;
                                return true;
                            }
                            return false;
                        }
                    }
                    return false;
                }
            }
        }
        return false;
    }
    if (old_ty->kind == TY_ARRAY && new_ty->kind == TY_ARRAY &&
        old_ty->base != NULL && new_ty->base != NULL &&
        old_ty->base->size > 0u && new_ty->base->size > 0u) {
        size_t oesz = (size_t)old_ty->base->size;
        size_t nesz = (size_t)new_ty->base->size;
        size_t idx = old_off / oesz;
        size_t sub_off = old_off % oesz;
        if (new_ty->array_len > 0u && idx >= new_ty->array_len) { return false; }
        size_t nsub = 0u;
        if (remap_interior_offset(old_ty->base, sub_off, new_ty->base, &nsub, depth + 1u)) {
            *out_new_off = idx * nesz + nsub;
            return true;
        }
        return false;
    }
    return false;
}

static void *remap_pointer(void *p, const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                           ZeusDiagList *diags) {
    if (p == NULL || old_im == NULL || new_im == NULL) { return p; }
    uintptr_t up = (uintptr_t)p;

    /* 1. Function pointer tag in old_im -> remap by function name to new_im */
    int32_t old_fi = zeus_interp_func_from_tag(old_im, p);
    if (old_fi >= 0 && (uint32_t)old_fi < old_im->func_count) {
        const char *fname = old_im->funcs[old_fi].name;
        if (fname != NULL) {
            for (uint32_t i = 0u; i < new_im->func_count; i++) {
                if (new_im->funcs[i].name != NULL &&
                    strcmp(new_im->funcs[i].name, fname) == 0) {
                    return &new_im->fn_tags[i];
                }
            }
        }
        return NULL;
    }

    /* 2. Computed-goto label tag -> cannot be safely migrated across bytecode versions */
    if (ptr_in_range_incl(up, old_im->bb_tags, old_im->total_bb_tags)) {
        if (diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_WARNING, loc,
                          "hot-reload: nulled stale computed-goto label pointer");
        }
        return NULL;
    }

    /* 3. Pointer into old_im->rodata_mem -> retain exact rodata object span (binary-safe!) */
    if (old_im->rodata_mem != NULL && old_im->rodata_size > 0u) {
        uintptr_t rbase = (uintptr_t)old_im->rodata_mem;
        if (up >= rbase && up < rbase + old_im->rodata_size) {
            size_t ro_off = (size_t)(up - rbase);
            for (uint32_t si = 0u; si < old_im->rodata_span_count; si++) {
                size_t soff = old_im->rodata_spans[si].off;
                size_t slen = old_im->rodata_spans[si].len;
                if (ro_off >= soff && ro_off < soff + slen) {
                    size_t rem = (soff + slen) - ro_off;
                    return retain_rodata_bytes(new_im, (const uint8_t *)p, rem);
                }
            }
            size_t avail = old_im->rodata_size - ro_off;
            return retain_rodata_cstr(new_im, (const char *)p, avail);
        }
    }

    /* 4. Pointer into old_im->retained_rodata -> retain exact remaining bytes in new_im */
    for (size_t i = 0u; i < old_im->retained_rodata_count; i++) {
        uintptr_t rbase = (uintptr_t)old_im->retained_rodata[i].ptr;
        size_t rsz = old_im->retained_rodata[i].size;
        if (up >= rbase && up < rbase + rsz) {
            size_t rem = rsz - (size_t)(up - rbase);
            return retain_rodata_bytes(new_im, (const uint8_t *)p, rem);
        }
    }

    /* 5. Pointer into an old global variable (two-pass: strict interior BEFORE one-past-the-end,
     * so a pointer to &globals[i+1] contiguous with globals[i] never aliases globals[i] + size!) */
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t i = 0u; i < old_im->global_count; i++) {
            uintptr_t gbase = (uintptr_t)old_im->globals[i].addr;
            size_t gsz = old_im->globals[i].size;
            if (gbase == 0u || gsz == 0u || up < gbase) { continue; }
            size_t off = (size_t)(up - gbase);
            if (pass == 0) {
                if (off >= gsz) { continue; }
            } else {
                if (off != gsz) { continue; }
            }
            const char *gname = old_im->globals[i].name;
            if (gname != NULL && gname[0] != '.' && strncmp(gname, "__zeus_", 7u) != 0) {
                for (uint32_t j = 0u; j < new_im->global_count; j++) {
                    if (new_im->globals[j].name != NULL &&
                        strcmp(new_im->globals[j].name, gname) == 0 &&
                        new_im->globals[j].addr != NULL) {
                        if (off == 0u) {
                            return new_im->globals[j].addr;
                        }
                        if (off == gsz) {
                            return (uint8_t *)new_im->globals[j].addr + new_im->globals[j].size;
                        }
                        size_t noff = 0u;
                        if (old_im->globals[i].c_type != NULL && new_im->globals[j].c_type != NULL) {
                            if (remap_interior_offset(old_im->globals[i].c_type, off,
                                                      new_im->globals[j].c_type, &noff, 0u) &&
                                noff < new_im->globals[j].size) {
                                return (uint8_t *)new_im->globals[j].addr + noff;
                            }
                        } else if (off < new_im->globals[j].size) {
                            return (uint8_t *)new_im->globals[j].addr + off;
                        }
                        break;
                    }
                }
            }
            if (diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_WARNING, loc,
                               "hot-reload: nulled unmappable pointer into old global '%s'",
                               gname != NULL ? gname : "<anon>");
            }
            return NULL;
        }
    }

    /* 6. Mandatory catch-all: NEVER allow any unremapped pointer into freed old_im sections to survive */
    if (ptr_points_into_old_im(p, old_im)) {
        if (diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_WARNING, loc,
                          "hot-reload: nulled dangling pointer into old module memory");
        }
        return NULL;
    }

    /* 7. Live guest heap pointer or host pointer -> preserve verbatim! */
    return p;
}

static void remap_untyped_words(uint8_t *buf, size_t sz,
                                const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                                ZeusDiagList *diags) {
    if (buf == NULL || sz < sizeof(void *) || old_im == NULL || new_im == NULL) { return; }
    size_t step = sizeof(void *);
    for (size_t off = 0u; off + step <= sz; off += step) {
        void *p = NULL;
        memcpy(&p, buf + off, step);
        if (p != NULL && ptr_points_into_old_im(p, old_im)) {
            void *rp = remap_pointer(p, old_im, new_im, diags);
            memcpy(buf + off, &rp, step);
        }
    }
}

/* Recursively search named field inside struct/union (including anonymous inner structs/unions) */
static const ZeusField *find_named_field_rec(const ZeusType *agg, const char *name,
                                            uint64_t base_off, uint64_t *out_off, uint32_t depth) {
    if (agg == NULL || name == NULL || depth > 16u) { return NULL; }
    for (const ZeusField *f = agg->fields; f != NULL; f = f->next) {
        if (f->name.ptr != NULL && f->name.len > 0u) {
            if (strcmp(f->name.ptr, name) == 0) {
                *out_off = base_off + f->offset;
                return f;
            }
        } else if (f->type != NULL &&
                   (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            const ZeusField *inner = find_named_field_rec(f->type, name, base_off + f->offset,
                                                         out_off, depth + 1u);
            if (inner != NULL) { return inner; }
        }
    }
    return NULL;
}

static void warn_removed_fields_rec(const ZeusType *old_agg, const ZeusType *new_agg,
                                    const char *path_name, ZeusDiagList *diags, uint32_t depth) {
    if (old_agg == NULL || new_agg == NULL || diags == NULL || depth > 16u) { return; }
    for (const ZeusField *of = old_agg->fields; of != NULL; of = of->next) {
        if (of->name.ptr != NULL && of->name.len > 0u) {
            uint64_t dummy = 0u;
            if (find_named_field_rec(new_agg, of->name.ptr, 0u, &dummy, 0u) == NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_WARNING, loc,
                               "hot-reload: dropped removed field '%s.%s'",
                               path_name != NULL ? path_name : "<global>", of->name.ptr);
            }
        } else if (of->type != NULL &&
                   (of->type->kind == TY_STRUCT || of->type->kind == TY_UNION)) {
            warn_removed_fields_rec(of->type, new_agg, path_name, diags, depth + 1u);
        }
    }
}

static const ZeusField *find_matching_anon_union(const ZeusType *old_agg, const ZeusType *new_u,
                                                uint64_t base_off, uint64_t *out_off, uint32_t depth) {
    if (old_agg == NULL || new_u == NULL || depth > 16u) { return NULL; }
    for (const ZeusField *f = old_agg->fields; f != NULL; f = f->next) {
        if ((f->name.ptr == NULL || f->name.len == 0u) && f->type != NULL) {
            if (f->type->kind == TY_UNION) {
                /* Match if any member name in new_u exists in f->type */
                for (const ZeusField *nf = new_u->fields; nf != NULL; nf = nf->next) {
                    if (nf->name.ptr != NULL && nf->name.len > 0u) {
                        uint64_t dummy = 0u;
                        if (find_named_field_rec(f->type, nf->name.ptr, 0u, &dummy, 0u) != NULL) {
                            *out_off = base_off + f->offset;
                            return f;
                        }
                    }
                }
            } else if (f->type->kind == TY_STRUCT) {
                const ZeusField *inner = find_matching_anon_union(f->type, new_u,
                                                                 base_off + f->offset, out_off,
                                                                 depth + 1u);
                if (inner != NULL) { return inner; }
            }
        }
    }
    return NULL;
}

static void migrate_struct_fields_rec(const ZeusType *old_root, const uint8_t *old_bytes,
                                      size_t old_size, const ZeusType *new_agg, uint8_t *new_bytes,
                                      size_t new_size, uint64_t new_base_off,
                                      const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                                      const char *path_name, ZeusDiagList *diags, uint32_t depth) {
    if (depth > 24u || new_agg == NULL) { return; }
    for (const ZeusField *nf = new_agg->fields; nf != NULL; nf = nf->next) {
        if (nf->name.ptr == NULL || nf->name.len == 0u) {
            if (nf->type != NULL && nf->type->kind == TY_STRUCT) {
                migrate_struct_fields_rec(old_root, old_bytes, old_size, nf->type,
                                          new_bytes, new_size, new_base_off + nf->offset,
                                          old_im, new_im, path_name, diags, depth + 1u);
            } else if (nf->type != NULL && nf->type->kind == TY_UNION) {
                /* Anonymous union: migrate union storage ONCE (never iterate members as struct fields!) */
                uint64_t ou_off = 0u;
                const ZeusField *ou = find_matching_anon_union(old_root, nf->type, 0u, &ou_off, 0u);
                uint64_t nu_off = new_base_off + nf->offset;
                if (ou != NULL && ou->type != NULL &&
                    ou_off + ou->type->size <= old_size &&
                    nu_off + nf->type->size <= new_size) {
                    zeus_interp_migrate_value(ou->type, old_bytes + ou_off, (size_t)ou->type->size,
                                             nf->type, new_bytes + nu_off, (size_t)nf->type->size,
                                             old_im, new_im, path_name, diags);
                }
            }
            continue;
        }
        uint64_t old_off = 0u;
        const ZeusField *of = find_named_field_rec(old_root, nf->name.ptr, 0u, &old_off, 0u);
        if (of == NULL || of->type == NULL || nf->type == NULL) {
            /* Newly added field: keep new default/zero initializer */
            continue;
        }
        uint64_t dst_off = new_base_off + nf->offset;
        if (of->is_bitfield || nf->is_bitfield) {
            if (ty_is_int_like(of->type) && ty_is_int_like(nf->type)) {
                uint64_t v = 0u;
                if (of->is_bitfield) {
                    ZeusField tmp_of = *of;
                    tmp_of.offset = old_off;
                    v = read_bitfield_u64(old_bytes, old_size, &tmp_of);
                } else if (old_off + of->type->size <= old_size) {
                    bool isf = false, isu = false;
                    int64_t sv = 0;
                    uint64_t uv = 0u;
                    double fv = 0.0;
                    if (read_scalar_as_parts(of->type, old_bytes + old_off, (size_t)of->type->size,
                                             &isf, &isu, &sv, &uv, &fv)) {
                        v = isu ? uv : (uint64_t)sv;
                    }
                }
                if (nf->is_bitfield) {
                    ZeusField tmp_nf = *nf;
                    tmp_nf.offset = dst_off;
                    write_bitfield_u64(new_bytes, new_size, &tmp_nf, v);
                } else if (dst_off + nf->type->size <= new_size) {
                    (void)write_scalar_from_parts(nf->type, new_bytes + dst_off, (size_t)nf->type->size,
                                                  false, of->type->is_unsigned, (int64_t)v, v, 0.0);
                }
            }
            continue;
        }

        /* Handle trailing flexible array members (T data[]; where type->size == 0) */
        size_t of_sz = (size_t)of->type->size;
        size_t nf_sz = (size_t)nf->type->size;
        if (of_sz == 0u && nf_sz == 0u &&
            of->type->kind == TY_ARRAY && nf->type->kind == TY_ARRAY &&
            old_off < old_size && dst_off < new_size) {
            of_sz = old_size - (size_t)old_off;
            nf_sz = new_size - (size_t)dst_off;
        }
        if (old_off + of_sz > old_size || dst_off + nf_sz > new_size) {
            continue;
        }
        char sub_path[256];
        (void)snprintf(sub_path, sizeof(sub_path), "%s.%s",
                       path_name != NULL ? path_name : "<global>", nf->name.ptr);
        zeus_interp_migrate_value(of->type, old_bytes + old_off, of_sz,
                                 nf->type, new_bytes + dst_off, nf_sz,
                                 old_im, new_im, sub_path, diags);
    }
}

static void migrate_value_rec(const ZeusType *old_ty, const uint8_t *old_bytes, size_t old_size,
                              const ZeusType *new_ty, uint8_t *new_bytes, size_t new_size,
                              const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                              const char *path_name, ZeusDiagList *diags, uint32_t depth) {
    if (old_bytes == NULL || new_bytes == NULL || old_size == 0u || new_size == 0u || depth > 32u) {
        return;
    }
    const char *pname = path_name != NULL ? path_name : "<global>";
    if (old_ty == NULL || new_ty == NULL) {
        if (old_size == new_size) {
            memcpy(new_bytes, old_bytes, new_size);
            remap_untyped_words(new_bytes, new_size, old_im, new_im, diags);
        }
        return;
    }

    /* 1. Pointers: copy value (remapping function tags, rodata, and globals; preserving heap!) */
    if (ty_is_ptr_like(old_ty) && ty_is_ptr_like(new_ty)) {
        if (old_size >= sizeof(void *) && new_size >= sizeof(void *)) {
            void *p = NULL;
            memcpy(&p, old_bytes, sizeof(p));
            void *rp = remap_pointer(p, old_im, new_im, diags);
            memcpy(new_bytes, &rp, sizeof(rp));
        }
        return;
    }

    /* 2. 128-bit integer exact match */
    if ((old_ty->kind == TY_INT128 || old_ty->kind == TY_UINT128) &&
        (new_ty->kind == TY_INT128 || new_ty->kind == TY_UINT128)) {
        if (old_size == 16u && new_size == 16u) {
            memcpy(new_bytes, old_bytes, 16u);
        }
        return;
    }

    /* 3. Scalars / enums: identical copy or compatible numeric widening/narrowing */
    if (ty_is_numeric(old_ty) && ty_is_numeric(new_ty)) {
        if (old_ty->kind == new_ty->kind && old_size == new_size &&
            old_ty->is_unsigned == new_ty->is_unsigned) {
            memcpy(new_bytes, old_bytes, new_size);
            return;
        }
        bool isf = false, isu = false;
        int64_t sv = 0;
        uint64_t uv = 0u;
        double fv = 0.0;
        if (read_scalar_as_parts(old_ty, old_bytes, old_size, &isf, &isu, &sv, &uv, &fv) &&
            write_scalar_from_parts(new_ty, new_bytes, new_size, isf, isu, sv, uv, fv)) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_NOTE, loc,
                               "hot-reload: converted '%s' from %s to %s",
                               pname, ty_short_name(old_ty), ty_short_name(new_ty));
            }
            return;
        }
    }

    /* 4. Fixed-size arrays: element-wise migration up to min(old_len, new_len) */
    if (old_ty->kind == TY_ARRAY && new_ty->kind == TY_ARRAY &&
        old_ty->base != NULL && new_ty->base != NULL &&
        old_ty->base->size > 0u && new_ty->base->size > 0u) {
        uint64_t old_len = old_ty->array_len > 0u ? old_ty->array_len : (old_size / old_ty->base->size);
        uint64_t new_len = new_ty->array_len > 0u ? new_ty->array_len : (new_size / new_ty->base->size);
        uint64_t count = old_len < new_len ? old_len : new_len;
        size_t oesz = (size_t)old_ty->base->size;
        size_t nesz = (size_t)new_ty->base->size;

        /* Fast path for identical flat scalar arrays */
        if (ty_is_numeric(old_ty->base) && old_ty->base->kind == new_ty->base->kind &&
            old_ty->base->is_unsigned == new_ty->base->is_unsigned && oesz == nesz) {
            size_t copy_bytes = (size_t)count * nesz;
            if (copy_bytes <= old_size && copy_bytes <= new_size) {
                memcpy(new_bytes, old_bytes, copy_bytes);
            }
        } else {
            for (uint64_t i = 0u; i < count; i++) {
                size_t ooff = (size_t)(i * oesz);
                size_t noff = (size_t)(i * nesz);
                if (ooff + oesz > old_size || noff + nesz > new_size) { break; }
                migrate_value_rec(old_ty->base, old_bytes + ooff, oesz,
                                  new_ty->base, new_bytes + noff, nesz,
                                  old_im, new_im, pname, diags, depth + 1u);
            }
        }
        if (new_len < old_len && diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(diags, ZEUS_DIAG_WARNING, loc,
                           "hot-reload: array '%s' shrunk from %llu to %llu elements",
                           pname, (unsigned long long)old_len, (unsigned long long)new_len);
        }
        return;
    }

    /* 5. Structs: recursive field-by-field migration by field name */
    if (old_ty->kind == TY_STRUCT && new_ty->kind == TY_STRUCT) {
        migrate_struct_fields_rec(old_ty, old_bytes, old_size, new_ty, new_bytes, new_size, 0u,
                                  old_im, new_im, pname, diags, depth + 1u);
        warn_removed_fields_rec(old_ty, new_ty, pname, diags, 0u);
        return;
    }

    /* 6. Unions: copy common raw bytes safely, remap any embedded old_im pointers, & warn on removed fields */
    if (old_ty->kind == TY_UNION && new_ty->kind == TY_UNION) {
        size_t csz = old_size < new_size ? old_size : new_size;
        memcpy(new_bytes, old_bytes, csz);
        remap_untyped_words(new_bytes, csz, old_im, new_im, diags);
        warn_removed_fields_rec(old_ty, new_ty, pname, diags, 0u);
        return;
    }

    /* 7. Incompatible type change: leave new initializer intact and emit a clear warning */
    if (diags != NULL) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_WARNING, loc,
                       "hot-reload: incompatible type change for '%s' (%s -> %s); reinitialized",
                       pname, ty_short_name(old_ty), ty_short_name(new_ty));
    }
}

void zeus_interp_migrate_value(const ZeusType *old_ty, const uint8_t *old_bytes, size_t old_size,
                              const ZeusType *new_ty, uint8_t *new_bytes, size_t new_size,
                              const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                              const char *path_name, ZeusDiagList *diags) {
    migrate_value_rec(old_ty, old_bytes, old_size, new_ty, new_bytes, new_size,
                      old_im, new_im, path_name, diags, 0u);
}

void zeus_interp_migrate_module(const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                               ZeusDiagList *diags) {
    if (old_im == NULL || new_im == NULL) { return; }
    for (uint32_t ni = 0u; ni < new_im->global_count; ni++) {
        const ZeusInterpGlobalDesc *ng = &new_im->globals[ni];
        if (ng->name == NULL || ng->addr == NULL || ng->size == 0u) { continue; }
        /* Skip internal compiler-synthesized globals & top-level const globals (keep updated constants) */
        if (strncmp(ng->name, "__zeus_", 7u) == 0 || ng->name[0] == '.') { continue; }
        if (ng->c_type != NULL && ng->c_type->is_const) { continue; }

        const ZeusInterpGlobalDesc *og = NULL;
        for (uint32_t oi = 0u; oi < old_im->global_count; oi++) {
            if (old_im->globals[oi].name != NULL &&
                strcmp(old_im->globals[oi].name, ng->name) == 0) {
                og = &old_im->globals[oi];
                break;
            }
        }
        if (og == NULL || og->addr == NULL || og->size == 0u) { continue; }

        zeus_interp_migrate_value(og->c_type, (const uint8_t *)og->addr, og->size,
                                 ng->c_type, (uint8_t *)ng->addr, ng->size,
                                 old_im, new_im, ng->name, diags);
    }

    /* Remap any pointers to old_im (rodata, fn_tags, globals, bb_tags) stored inside live guest heap blocks */
    for (size_t i = 0u; i < old_im->guest_alloc_count; i++) {
        if (old_im->guest_allocs[i].ptr != NULL && old_im->guest_allocs[i].size >= sizeof(void *)) {
            remap_untyped_words((uint8_t *)old_im->guest_allocs[i].ptr,
                                old_im->guest_allocs[i].size, old_im, new_im, diags);
        }
    }
}
