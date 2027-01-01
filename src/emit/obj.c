#include "emit/obj.h"
#include "core/zeus_core.h"

#include <stdlib.h>
#include <string.h>

void zeus_obj_init(ZeusObjImage *obj, const ZeusTarget *target) {
    ZEUS_ASSERT(obj != NULL && target != NULL);
    memset(obj, 0, sizeof(*obj));
    obj->target = target;
    zeus_buf_init(&obj->text);
    zeus_buf_init(&obj->rodata);
    zeus_buf_init(&obj->data);
    zeus_buf_init(&obj->tdata);
    zeus_buf_init(&obj->lto_ir);
    obj->rodata_align = 64u;
    obj->data_align = 64u;
    obj->bss_align = 64u;
    obj->tls_align = 8u;
}

static bool obj_rehash_syms(ZeusObjImage *obj, uint32_t new_cap);

static bool obj_str_eq(ZeusStr a, ZeusStr b) {
    return a.ptr == b.ptr ||
           (a.len == b.len && a.hash == b.hash && memcmp(a.ptr, b.ptr, a.len) == 0);
}

void zeus_obj_reserve_syms(ZeusObjImage *obj, uint32_t expected_syms) {
    if (obj == NULL || expected_syms <= 32u) { return; }
    if (expected_syms > obj->sym_cap) {
        uint32_t cap = 64u;
        while (cap < expected_syms && cap < (1u << 24)) { cap *= 2u; }
        ZeusObjSym *next = (ZeusObjSym *)zeus_realloc_array(obj->syms, (size_t)cap, sizeof(ZeusObjSym));
        if (next != NULL) {
            obj->syms = next;
            obj->sym_cap = cap;
        }
    }
    uint32_t need_hcap = 64u;
    while ((uint64_t)need_hcap < (uint64_t)expected_syms * 2u + 1u && need_hcap < (1u << 25)) {
        need_hcap *= 2u;
    }
    if (need_hcap > obj->sym_hash_cap) {
        (void)obj_rehash_syms(obj, need_hcap);
    }
}

void zeus_obj_free(ZeusObjImage *obj) {
    if (obj == NULL) {
        return;
    }
    zeus_buf_free(&obj->text);
    zeus_buf_free(&obj->rodata);
    zeus_buf_free(&obj->data);
    zeus_buf_free(&obj->tdata);
    zeus_buf_free(&obj->lto_ir);
    free(obj->syms);
    free(obj->sym_hash);
    free(obj->relocs);
    free(obj->funcs);
    free(obj->lines);
    free(obj->inits);
    free(obj->dbg_types);
    free(obj->dbg_type_hash);
    free(obj->dbg_members);
    free(obj->dbg_vars);
    obj->syms = NULL;
    obj->sym_hash = NULL;
    obj->relocs = NULL;
    obj->funcs = NULL;
    obj->lines = NULL;
    obj->inits = NULL;
    obj->dbg_types = NULL;
    obj->dbg_type_hash = NULL;
    obj->dbg_members = NULL;
    obj->dbg_vars = NULL;
    obj->sym_count = 0u;
    obj->sym_cap = 0u;
    obj->sym_hash_cap = 0u;
    obj->reloc_count = 0u;
    obj->reloc_cap = 0u;
    obj->func_count = 0u;
    obj->func_cap = 0u;
    obj->line_count = 0u;
    obj->line_cap = 0u;
    obj->init_count = 0u;
    obj->init_cap = 0u;
    obj->dbg_type_count = 0u;
    obj->dbg_type_cap = 0u;
    obj->dbg_type_hash_cap = 0u;
    obj->dbg_member_count = 0u;
    obj->dbg_member_cap = 0u;
    obj->dbg_var_count = 0u;
    obj->dbg_var_cap = 0u;
}

static bool obj_rehash_syms(ZeusObjImage *obj, uint32_t new_cap) {
    if (new_cap == 0u || (new_cap & (new_cap - 1u)) != 0u) {
        return false;
    }
    uint32_t *slots = (uint32_t *)calloc(new_cap, sizeof(uint32_t));
    if (slots == NULL) {
        return false;
    }
    uint32_t mask = new_cap - 1u;
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        uint32_t pos = obj->syms[i].name.hash & mask;
        while (slots[pos] != 0u) {
            pos = (pos + 1u) & mask;
        }
        slots[pos] = i + 1u;
    }
    free(obj->sym_hash);
    obj->sym_hash = slots;
    obj->sym_hash_cap = new_cap;
    return true;
}

uint32_t zeus_obj_intern_sym(ZeusObjImage *obj, ZeusStr name) {
    ZEUS_ASSERT(obj != NULL && name.ptr != NULL);
    if (obj->sym_hash_cap == 0u ||
        ((uint64_t)obj->sym_count + 1u) * 2u >= (uint64_t)obj->sym_hash_cap) {
        if (obj->sym_hash_cap >= (UINT32_C(1) << 30)) {
            return UINT32_MAX;
        }
        uint32_t next_hcap = obj->sym_hash_cap != 0u ? obj->sym_hash_cap * 2u : 64u;
        if (!obj_rehash_syms(obj, next_hcap)) {
            return UINT32_MAX;
        }
    }
    uint32_t mask = obj->sym_hash_cap - 1u;
    uint32_t pos = name.hash & mask;
    while (obj->sym_hash[pos] != 0u) {
        uint32_t idx = obj->sym_hash[pos] - 1u;
        if (obj_str_eq(obj->syms[idx].name, name)) {
            return idx;
        }
        pos = (pos + 1u) & mask;
    }
    if (obj->sym_count >= obj->sym_cap) {
        if (obj->sym_cap >= (UINT32_MAX / 2u)) {
            return UINT32_MAX;
        }
        uint32_t next_cap = obj->sym_cap != 0u ? obj->sym_cap * 2u : 32u;
        ZeusObjSym *next = (ZeusObjSym *)zeus_realloc_array(obj->syms, (size_t)next_cap, sizeof(ZeusObjSym));
        if (next == NULL) {
            return UINT32_MAX;
        }
        obj->syms = next;
        obj->sym_cap = next_cap;
    }
    uint32_t idx = obj->sym_count++;
    memset(&obj->syms[idx], 0, sizeof(ZeusObjSym));
    obj->syms[idx].name = name;
    obj->syms[idx].section = ZEUS_SEC_NONE;
    obj->sym_hash[pos] = idx + 1u;
    return idx;
}

uint32_t zeus_obj_get_tls_index_sym(ZeusObjImage *obj) {
    static const char k_tls_index[] = "_tls_index";
    ZeusStr s;
    s.ptr = k_tls_index;
    s.len = 10u;
    s.hash = zeus_hash_bytes_inline(k_tls_index, 10u);
    return zeus_obj_intern_sym(obj, s);
}

uint32_t zeus_obj_get_tls_get_addr_sym(ZeusObjImage *obj) {
    static const char k_tga[] = "__tls_get_addr";
    ZeusStr s;
    s.ptr = k_tga;
    s.len = 14u;
    s.hash = zeus_hash_bytes_inline(k_tga, 14u);
    return zeus_obj_intern_sym(obj, s);
}

uint32_t zeus_obj_find_sym(const ZeusObjImage *obj, ZeusStr name) {
    ZEUS_ASSERT(obj != NULL && name.ptr != NULL);
    if (obj->sym_hash_cap == 0u) {
        return UINT32_MAX;
    }
    uint32_t mask = obj->sym_hash_cap - 1u;
    uint32_t pos = name.hash & mask;
    while (obj->sym_hash[pos] != 0u) {
        uint32_t idx = obj->sym_hash[pos] - 1u;
        if (obj_str_eq(obj->syms[idx].name, name)) {
            return idx;
        }
        pos = (pos + 1u) & mask;
    }
    return UINT32_MAX;
}

uint32_t zeus_obj_define_sym(ZeusObjImage *obj, ZeusStr name, ZeusSectionKind sec,
                            uint64_t offset, bool is_global) {
    uint32_t idx = zeus_obj_intern_sym(obj, name);
    if (idx == UINT32_MAX) {
        return UINT32_MAX;
    }
    obj->syms[idx].section = sec;
    obj->syms[idx].offset = offset;
    obj->syms[idx].is_defined = true;
    obj->syms[idx].is_global = is_global;
    return idx;
}

bool zeus_obj_add_reloc(ZeusObjImage *obj, ZeusSectionKind sec, uint64_t offset,
                       uint32_t sym_idx, ZeusRelocKind kind, int64_t addend) {
    ZEUS_ASSERT(obj != NULL);
    if (obj->reloc_count >= obj->reloc_cap) {
        uint32_t next_cap = obj->reloc_cap != 0u ? obj->reloc_cap * 2u : 64u;
        ZeusObjReloc *next = (ZeusObjReloc *)zeus_realloc_array(obj->relocs, (size_t)next_cap, sizeof(ZeusObjReloc));
        if (next == NULL) {
            return false;
        }
        obj->relocs = next;
        obj->reloc_cap = next_cap;
    }
    ZeusObjReloc *r = &obj->relocs[obj->reloc_count++];
    r->section = sec;
    r->offset = offset;
    r->sym_idx = sym_idx;
    r->kind = kind;
    r->addend = addend;
    return true;
}

bool zeus_obj_add_func_info(ZeusObjImage *obj, const ZeusObjFuncInfo *fi) {
    ZEUS_ASSERT(obj != NULL && fi != NULL);
    if (obj->func_count >= obj->func_cap) {
        uint32_t nc = obj->func_cap != 0u ? obj->func_cap * 2u : 32u;
        ZeusObjFuncInfo *nf = (ZeusObjFuncInfo *)zeus_realloc_array(obj->funcs, (size_t)nc, sizeof(ZeusObjFuncInfo));
        if (nf == NULL) { return false; }
        obj->funcs = nf;
        obj->func_cap = nc;
    }
    obj->funcs[obj->func_count++] = *fi;
    return true;
}

bool zeus_obj_add_line(ZeusObjImage *obj, uint32_t code_off, uint32_t line) {
    ZEUS_ASSERT(obj != NULL);
    if (line == 0u) { return true; }
    if (obj->line_count > 0u) {
        ZeusObjLineEntry *prev = &obj->lines[obj->line_count - 1u];
        if (prev->line == line) { return true; }
        if (prev->code_off == code_off) { prev->line = line; return true; }
    }
    if (obj->line_count >= obj->line_cap) {
        uint32_t nc = obj->line_cap != 0u ? obj->line_cap * 2u : 128u;
        ZeusObjLineEntry *nl = (ZeusObjLineEntry *)zeus_realloc_array(obj->lines, (size_t)nc, sizeof(ZeusObjLineEntry));
        if (nl == NULL) { return false; }
        obj->lines = nl;
        obj->line_cap = nc;
    }
    obj->lines[obj->line_count].code_off = code_off;
    obj->lines[obj->line_count].line = line;
    obj->line_count++;
    return true;
}

bool zeus_obj_add_init(ZeusObjImage *obj, uint32_t sym_idx, uint32_t priority, bool is_dtor) {
    ZEUS_ASSERT(obj != NULL);
    if (obj->init_count >= obj->init_cap) {
        uint32_t nc = obj->init_cap != 0u ? obj->init_cap * 2u : 8u;
        ZeusObjInitEntry *ni = (ZeusObjInitEntry *)zeus_realloc_array(obj->inits, (size_t)nc, sizeof(ZeusObjInitEntry));
        if (ni == NULL) { return false; }
        obj->inits = ni;
        obj->init_cap = nc;
    }
    obj->inits[obj->init_count].sym_idx = sym_idx;
    obj->inits[obj->init_count].priority = priority;
    obj->inits[obj->init_count].is_dtor = is_dtor;
    obj->init_count++;
    return true;
}

uint32_t zeus_obj_add_dbg_type(ZeusObjImage *obj, const ZeusObjDbgType *dt) {
    ZEUS_ASSERT(obj != NULL && dt != NULL);
    if (obj->dbg_type_count >= obj->dbg_type_cap) {
        uint32_t nc = obj->dbg_type_cap != 0u ? obj->dbg_type_cap * 2u : 32u;
        ZeusObjDbgType *nt = (ZeusObjDbgType *)zeus_realloc_array(obj->dbg_types, (size_t)nc, sizeof(ZeusObjDbgType));
        if (nt == NULL) { return UINT32_MAX; }
        obj->dbg_types = nt;
        obj->dbg_type_cap = nc;
    }
    uint32_t idx = obj->dbg_type_count++;
    obj->dbg_types[idx] = *dt;
    return idx;
}

bool zeus_obj_add_dbg_member(ZeusObjImage *obj, const ZeusObjDbgMember *dm) {
    ZEUS_ASSERT(obj != NULL && dm != NULL);
    if (obj->dbg_member_count >= obj->dbg_member_cap) {
        uint32_t nc = obj->dbg_member_cap != 0u ? obj->dbg_member_cap * 2u : 32u;
        ZeusObjDbgMember *nm = (ZeusObjDbgMember *)zeus_realloc_array(obj->dbg_members, (size_t)nc, sizeof(ZeusObjDbgMember));
        if (nm == NULL) { return false; }
        obj->dbg_members = nm;
        obj->dbg_member_cap = nc;
    }
    obj->dbg_members[obj->dbg_member_count++] = *dm;
    return true;
}

bool zeus_obj_add_dbg_var(ZeusObjImage *obj, const ZeusObjDbgVar *dv) {
    ZEUS_ASSERT(obj != NULL && dv != NULL);
    if (obj->dbg_var_count >= obj->dbg_var_cap) {
        uint32_t nc = obj->dbg_var_cap != 0u ? obj->dbg_var_cap * 2u : 64u;
        ZeusObjDbgVar *nv = (ZeusObjDbgVar *)zeus_realloc_array(obj->dbg_vars, (size_t)nc, sizeof(ZeusObjDbgVar));
        if (nv == NULL) { return false; }
        obj->dbg_vars = nv;
        obj->dbg_var_cap = nc;
    }
    obj->dbg_vars[obj->dbg_var_count++] = *dv;
    return true;
}

void zeus_obj_dump(const ZeusObjImage *obj, FILE *out) {
    ZEUS_ASSERT(obj != NULL && out != NULL);
    fprintf(out, "=== ObjImage (%s): text=%zu B, rodata=%zu B, syms=%u, relocs=%u ===\n",
            obj->target->name, obj->text.len, obj->rodata.len, obj->sym_count, obj->reloc_count);

    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        fprintf(out, "  sym[%u] %-20s sec=%d off=0x%llx def=%d global=%d\n",
                i, s->name.ptr, (int)s->section, (unsigned long long)s->offset,
                s->is_defined ? 1 : 0, s->is_global ? 1 : 0);
    }

    for (size_t off = 0u; off + 4u <= obj->text.len; off += 4u) {
        uint32_t word = zeus_read_le32(obj->text.data + off);
        fprintf(out, "  0x%04zx: %08x\n", off, word);
    }
}
