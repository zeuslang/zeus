#include "interp/interp.h"
#include "core/diag.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Embeddable libzeus_interp.a / libzeus_vm.a program & instance runtime:
 *   - ZeusVmProgram: immutable, read-only compiled bytecode + templates (safe to share
 *     concurrently across arbitrary threads with zero locking and zero mutable globals).
 *   - ZeusVmInstance: lightweight per-thread / per-call mutable execution sandbox (stack,
 *     regs, live .data/.tls copies, tracked guest heap, host regions, step budget, userdata).
 */

struct ZeusVmProgram {
    ZeusInterpModule proto;   /* Frozen read-only functions, bytecode, tags, relocs, rodata */
    uint8_t *rodata_init;     /* Clean pre-reloc .rodata template (only if rodata_has_inst_relocs) */
    uint8_t *data_init;       /* Clean pre-reloc .data template (length = proto.data_size) */
    uint8_t *tls_init;        /* Clean pre-reloc .tls template (length = proto.tls_size) */
    bool rodata_has_inst_relocs;
    ZeusArena host_arena;     /* Owns strdup'd names for shared read-only host FFI table */
    ZeusVmHostTable host_tab; /* Shared O(1) host FFI table (zero per-instance duplication) */
};

struct ZeusVmInstance {
    const ZeusVmProgram *prog;
    ZeusInterpModule im;
    ZeusArena inst_arena;
    ZeusArena diag_arena;
    ZeusDiagList diags;
    ZeusVmHostTable host_tab; /* Optional per-instance O(1) host FFI overrides */
    ZeusInterpHostRegion *host_regions;
    size_t host_region_count;
    size_t host_region_cap;
    void *userdata;
};

static ZeusStatus vm_host_table_put(ZeusVmHostTable *tab, ZeusArena *name_arena,
                                    const char *name, ZeusVmHostFn fn, void *userdata) {
    if (name == NULL || name[0] == '\0' || fn == NULL) { return ZEUS_ERR_INVALID_ARG; }
    uint32_t h = zeus_interp_fnv1a(name);
    /* Update existing entry in-place if already registered */
    if (tab->slots != NULL && tab->cap > 0u) {
        size_t mask = tab->cap - 1u;
        size_t slot = (size_t)h & mask;
        for (;;) {
            ZeusVmHostSlot *e = &tab->slots[slot];
            if (e->name == NULL) { break; }
            if (e->hash == h && strcmp(e->name, name) == 0) {
                e->fn = fn;
                e->userdata = userdata;
                return ZEUS_OK;
            }
            slot = (slot + 1u) & mask;
        }
    }
    /* Grow open-addressed table at 50% load factor for guaranteed O(1) probes */
    if (tab->slots == NULL || (tab->count + 1u) * 2u >= tab->cap) {
        size_t ncap = (tab->cap != 0u) ? (tab->cap * 2u) : 16u;
        if (ncap < tab->cap) { return ZEUS_ERR_OUT_OF_MEMORY; }
        ZeusVmHostSlot *nslots = (ZeusVmHostSlot *)calloc(ncap, sizeof(ZeusVmHostSlot));
        if (nslots == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        size_t nmask = ncap - 1u;
        for (size_t i = 0u; i < tab->cap; i++) {
            if (tab->slots[i].name == NULL) { continue; }
            size_t s = (size_t)tab->slots[i].hash & nmask;
            while (nslots[s].name != NULL) { s = (s + 1u) & nmask; }
            nslots[s] = tab->slots[i];
        }
        free(tab->slots);
        tab->slots = nslots;
        tab->cap = ncap;
    }
    const char *dup = zeus_arena_strdup(name_arena, name);
    if (dup == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    size_t mask = tab->cap - 1u;
    size_t slot = (size_t)h & mask;
    while (tab->slots[slot].name != NULL) { slot = (slot + 1u) & mask; }
    tab->slots[slot].name = dup;
    tab->slots[slot].hash = h;
    tab->slots[slot].fn = fn;
    tab->slots[slot].userdata = userdata;
    tab->count++;
    return ZEUS_OK;
}

static uint8_t *vm_alloc_aligned64(size_t sz, uint8_t **out_raw) {
    *out_raw = NULL;
    if (sz == 0u) { return NULL; }
    size_t alloc_sz = 0u;
    if (!zeus_add_size(sz, 64u, &alloc_sz)) { return NULL; }
    uint8_t *raw = (uint8_t *)calloc(1u, alloc_sz);
    if (raw == NULL) { return NULL; }
    uintptr_t p = (uintptr_t)raw;
    uintptr_t aligned = (p + 63u) & ~(uintptr_t)63u;
    *out_raw = raw;
    return (uint8_t *)aligned;
}

static void *vm_resolve_ptr_ref(const ZeusInterpModule *im, const ZeusInterpPtrRef *ref) {
    switch ((ZeusInterpPtrKind)ref->kind) {
        case ZEUS_PTR_NULL:
            return NULL;
        case ZEUS_PTR_RODATA:
            return (im->rodata_mem != NULL && ref->offset <= im->rodata_size)
                       ? (void *)(im->rodata_mem + ref->offset)
                       : NULL;
        case ZEUS_PTR_DATA:
            return (im->data_mem != NULL && ref->offset <= im->data_size)
                       ? (void *)(im->data_mem + ref->offset)
                       : NULL;
        case ZEUS_PTR_TLS:
            return (im->tls_mem != NULL && ref->offset <= im->tls_size)
                       ? (void *)(im->tls_mem + ref->offset)
                       : NULL;
        case ZEUS_PTR_FUNC:
            return (im->fn_tags != NULL && ref->target_idx < im->func_count)
                       ? (void *)&im->fn_tags[ref->target_idx]
                       : NULL;
        case ZEUS_PTR_BB:
            return (im->bb_tags != NULL && ref->target_idx < im->total_bb_tags)
                       ? (void *)&im->bb_tags[ref->target_idx]
                       : NULL;
        case ZEUS_PTR_EXT:
            return (ref->sym_name != NULL) ? zeus_interp_ffi_lookup_data_sym(ref->sym_name) : NULL;
    }
    return NULL;
}

static void vm_apply_instance_relocs(ZeusVmInstance *inst) {
    const ZeusInterpModule *pm = &inst->prog->proto;
    ZeusInterpModule *im = &inst->im;
    for (uint32_t i = 0u; i < pm->data_reloc_count; i++) {
        const ZeusInterpDataReloc *dr = &pm->data_relocs[i];
        uint8_t *sec_mem = NULL;
        size_t sec_sz = 0u;
        if (dr->section == 0u) {
            if (!im->owns_rodata) { continue; }
            sec_mem = im->rodata_mem;
            sec_sz = im->rodata_size;
        } else if (dr->section == 1u) {
            sec_mem = im->data_mem;
            sec_sz = im->data_size;
        } else if (dr->section == 2u) {
            sec_mem = im->tls_mem;
            sec_sz = im->tls_size;
        }
        if (sec_mem == NULL || dr->offset > sec_sz ||
            sizeof(uintptr_t) > sec_sz - dr->offset) {
            continue;
        }
        void *base = vm_resolve_ptr_ref(im, &dr->ref);
        uintptr_t val = (uintptr_t)base + (uintptr_t)dr->ref.addend;
        memcpy(sec_mem + dr->offset, &val, sizeof(val));
    }
}

static void vm_resolve_instance_ptr_pools(ZeusVmInstance *inst) {
    const ZeusInterpModule *pm = &inst->prog->proto;
    ZeusInterpModule *im = &inst->im;
    if (im->inst_ptr_pools == NULL) { return; }
    for (uint32_t fi = 0u; fi < pm->func_count; fi++) {
        const ZeusInterpFunc *fn = &pm->funcs[fi];
        void **pool = im->inst_ptr_pools[fi];
        if (pool == NULL || fn->ptr_pool_count == 0u || fn->ptr_refs == NULL) { continue; }
        for (uint32_t k = 0u; k < fn->ptr_pool_count; k++) {
            const ZeusInterpPtrRef *ref = &fn->ptr_refs[k];
            void *base = vm_resolve_ptr_ref(im, ref);
            pool[k] = (void *)((uintptr_t)base + (uintptr_t)ref->addend);
        }
    }
}

static ZeusStatus vm_program_finalize_proto(ZeusVmProgram *prog) {
    /* Check whether .rodata contains any relocations pointing to per-instance sections */
    for (uint32_t i = 0u; i < prog->proto.data_reloc_count; i++) {
        const ZeusInterpDataReloc *dr = &prog->proto.data_relocs[i];
        if (dr->section == 0u &&
            (dr->ref.kind == ZEUS_PTR_DATA || dr->ref.kind == ZEUS_PTR_TLS ||
             dr->ref.kind == ZEUS_PTR_EXT)) {
            prog->rodata_has_inst_relocs = true;
            break;
        }
    }

    /* Snapshot clean initial templates for .data, .tls, and (if needed) .rodata */
    if (prog->proto.data_size > 0u && prog->proto.data_mem != NULL) {
        prog->data_init = (uint8_t *)malloc(prog->proto.data_size);
        if (prog->data_init == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        memcpy(prog->data_init, prog->proto.data_mem, prog->proto.data_size);
    }
    if (prog->proto.tls_size > 0u && prog->proto.tls_mem != NULL) {
        prog->tls_init = (uint8_t *)malloc(prog->proto.tls_size);
        if (prog->tls_init == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        memcpy(prog->tls_init, prog->proto.tls_mem, prog->proto.tls_size);
    }
    if (prog->rodata_has_inst_relocs && prog->proto.rodata_size > 0u &&
        prog->proto.rodata_mem != NULL) {
        prog->rodata_init = (uint8_t *)malloc(prog->proto.rodata_size);
        if (prog->rodata_init == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        memcpy(prog->rodata_init, prog->proto.rodata_mem, prog->proto.rodata_size);
    }

    /* Prebuild immutable direct-threaded dispatch tables BEFORE publishing to threads */
    if (!zeus_interp_prebuild_threaded(&prog->proto)) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    return ZEUS_OK;
}

static void *vm_rebase_sym_addr(const ZeusInterpModule *src, const ZeusInterpModule *dst,
                                const ZeusInterpSymAddr *sym) {
    if (sym->is_func) {
        return (dst->fn_tags != NULL && sym->func_idx < dst->func_count)
                   ? (void *)&dst->fn_tags[sym->func_idx]
                   : NULL;
    }
    uintptr_t a = (uintptr_t)sym->addr;
    if (src->rodata_mem != NULL && src->rodata_size > 0u) {
        uintptr_t base = (uintptr_t)src->rodata_mem;
        if (a >= base && a - base <= src->rodata_size) {
            return (void *)(dst->rodata_mem + (a - base));
        }
    }
    if (src->data_mem != NULL && src->data_size > 0u) {
        uintptr_t base = (uintptr_t)src->data_mem;
        if (a >= base && a - base <= src->data_size) {
            return (void *)(dst->data_mem + (a - base));
        }
    }
    if (src->tls_mem != NULL && src->tls_size > 0u) {
        uintptr_t base = (uintptr_t)src->tls_mem;
        if (a >= base && a - base <= src->tls_size) {
            return (void *)(dst->tls_mem + (a - base));
        }
    }
    return sym->addr;
}

ZeusVmProgram *zeus_vm_program_from_module(const ZeusInterpModule *src, ZeusStatus *out_status) {
    if (out_status != NULL) { *out_status = ZEUS_ERR_INVALID_ARG; }
    if (src == NULL || src->funcs == NULL || src->func_count == 0u) { return NULL; }

    ZeusVmProgram *prog = (ZeusVmProgram *)calloc(1u, sizeof(ZeusVmProgram));
    if (prog == NULL) {
        if (out_status != NULL) { *out_status = ZEUS_ERR_OUT_OF_MEMORY; }
        return NULL;
    }
    zeus_arena_init(&prog->host_arena, 2048u);
    zeus_interp_init(&prog->proto);

    ZeusInterpModule *dst = &prog->proto;
    dst->target = src->target;
    dst->safec_enabled = src->safec_enabled;
    dst->ubsan_enabled = src->ubsan_enabled;
    dst->func_count = src->func_count;
    dst->total_bb_tags = src->total_bb_tags;

    /* Clone contiguous 64-byte aligned sections */
    if (src->rodata_size > 0u && src->rodata_mem != NULL) {
        dst->rodata_mem = vm_alloc_aligned64(src->rodata_size, &dst->rodata_raw);
        if (dst->rodata_mem == NULL) { goto oom; }
        memcpy(dst->rodata_mem, src->rodata_mem, src->rodata_size);
        dst->rodata_size = src->rodata_size;
    }
    if (src->data_size > 0u && src->data_mem != NULL) {
        dst->data_mem = vm_alloc_aligned64(src->data_size, &dst->data_raw);
        if (dst->data_mem == NULL) { goto oom; }
        memcpy(dst->data_mem, src->data_mem, src->data_size);
        dst->data_size = src->data_size;
    }
    if (src->tls_size > 0u && src->tls_mem != NULL) {
        dst->tls_mem = vm_alloc_aligned64(src->tls_size, &dst->tls_raw);
        if (dst->tls_mem == NULL) { goto oom; }
        memcpy(dst->tls_mem, src->tls_mem, src->tls_size);
        dst->tls_size = src->tls_size;
    }

    dst->fn_tags = (uint8_t *)calloc(src->func_count, 1u);
    if (dst->fn_tags == NULL) { goto oom; }
    if (src->total_bb_tags > 0u) {
        dst->bb_tags = (uint8_t *)calloc(src->total_bb_tags, 1u);
        if (dst->bb_tags == NULL) { goto oom; }
    }

    if (src->rodata_span_count > 0u && src->rodata_spans != NULL) {
        dst->rodata_spans = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusInterpRodataSpan,
                                                   src->rodata_span_count);
        if (dst->rodata_spans == NULL) { goto oom; }
        memcpy(dst->rodata_spans, src->rodata_spans,
               sizeof(ZeusInterpRodataSpan) * src->rodata_span_count);
        dst->rodata_span_count = src->rodata_span_count;
    }

    if (src->data_reloc_count > 0u && src->data_relocs != NULL) {
        dst->data_relocs = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusInterpDataReloc,
                                                  src->data_reloc_count);
        if (dst->data_relocs == NULL) { goto oom; }
        for (uint32_t i = 0u; i < src->data_reloc_count; i++) {
            dst->data_relocs[i] = src->data_relocs[i];
            if (src->data_relocs[i].ref.sym_name != NULL) {
                dst->data_relocs[i].ref.sym_name =
                    zeus_arena_strdup(&dst->arena, src->data_relocs[i].ref.sym_name);
                if (dst->data_relocs[i].ref.sym_name == NULL) { goto oom; }
            }
        }
        dst->data_reloc_count = src->data_reloc_count;
    }

    if (src->sym_count > 0u && src->syms != NULL) {
        dst->syms = (ZeusInterpSymAddr *)calloc(src->sym_count, sizeof(ZeusInterpSymAddr));
        if (dst->syms == NULL) { goto oom; }
        dst->sym_count = src->sym_count;
        dst->sym_cap = src->sym_count;
        for (uint32_t i = 0u; i < src->sym_count; i++) {
            dst->syms[i] = src->syms[i];
            if (src->syms[i].name != NULL) {
                dst->syms[i].name = zeus_arena_strdup(&dst->arena, src->syms[i].name);
                if (dst->syms[i].name == NULL) { goto oom; }
            }
            dst->syms[i].addr = vm_rebase_sym_addr(src, dst, &src->syms[i]);
        }
    }

    if (src->func_count > 0u) {
        dst->funcs = ZEUS_ARENA_NEW_ARRAY(&dst->arena, ZeusInterpFunc, src->func_count);
        if (dst->funcs == NULL) { goto oom; }
    }
    for (uint32_t fi = 0u; fi < src->func_count; fi++) {
        const ZeusInterpFunc *sf = &src->funcs[fi];
        ZeusInterpFunc *df = &dst->funcs[fi];
        *df = *sf;
        df->threaded_code = NULL;
        df->dbg_vars = NULL;
        df->dbg_var_count = 0u;
        if (sf->name != NULL) {
            df->name = zeus_arena_strdup(&dst->arena, sf->name);
            if (df->name == NULL) { goto oom; }
        }
        if (sf->src_file != NULL) {
            df->src_file = zeus_arena_strdup(&dst->arena, sf->src_file);
            if (df->src_file == NULL) { goto oom; }
        }
        if (sf->param_count > 0u) {
            if (sf->param_types != NULL) {
                df->param_types = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusIrType, sf->param_count);
                if (df->param_types == NULL) { goto oom; }
                memcpy(df->param_types, sf->param_types, sizeof(ZeusIrType) * sf->param_count);
            }
            if (sf->param_abis != NULL) {
                df->param_abis = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusAbiType, sf->param_count);
                if (df->param_abis == NULL) { goto oom; }
                memcpy(df->param_abis, sf->param_abis, sizeof(ZeusAbiType) * sf->param_count);
            }
        }
        if (sf->code_count > 0u && sf->code != NULL) {
            df->code = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusBcInst, sf->code_count);
            if (df->code == NULL) { goto oom; }
            memcpy(df->code, sf->code, sizeof(ZeusBcInst) * sf->code_count);
        }
        if (sf->code_lines != NULL && sf->code_count > 0u) {
            df->code_lines = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, uint32_t, sf->code_count);
            if (df->code_lines == NULL) { goto oom; }
            memcpy(df->code_lines, sf->code_lines, sizeof(uint32_t) * sf->code_count);
        }
        if (sf->const_u64_count > 0u && sf->const_u64 != NULL) {
            df->const_u64 = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, uint64_t, sf->const_u64_count);
            if (df->const_u64 == NULL) { goto oom; }
            memcpy(df->const_u64, sf->const_u64, sizeof(uint64_t) * sf->const_u64_count);
        }
        if (sf->ptr_pool_count > 0u && sf->ptr_refs != NULL) {
            df->ptr_refs = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusInterpPtrRef, sf->ptr_pool_count);
            df->ptr_pool = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, void *, sf->ptr_pool_count);
            if (df->ptr_refs == NULL || df->ptr_pool == NULL) { goto oom; }
            for (uint32_t k = 0u; k < sf->ptr_pool_count; k++) {
                df->ptr_refs[k] = sf->ptr_refs[k];
                if (sf->ptr_refs[k].sym_name != NULL) {
                    df->ptr_refs[k].sym_name =
                        zeus_arena_strdup(&dst->arena, sf->ptr_refs[k].sym_name);
                    if (df->ptr_refs[k].sym_name == NULL) { goto oom; }
                }
                void *base = vm_resolve_ptr_ref(dst, &df->ptr_refs[k]);
                if (base == NULL && df->ptr_refs[k].kind == ZEUS_PTR_EXT &&
                    sf->ptr_pool != NULL) {
                    df->ptr_pool[k] = sf->ptr_pool[k];
                } else {
                    df->ptr_pool[k] = (void *)((uintptr_t)base + (uintptr_t)df->ptr_refs[k].addend);
                }
            }
        } else {
            df->ptr_refs = NULL;
            df->ptr_pool = NULL;
        }
        if (sf->aux_u32_count > 0u && sf->aux_u32 != NULL) {
            df->aux_u32 = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, uint32_t, sf->aux_u32_count);
            if (df->aux_u32 == NULL) { goto oom; }
            memcpy(df->aux_u32, sf->aux_u32, sizeof(uint32_t) * sf->aux_u32_count);
        }
        if (sf->call_args_count > 0u && sf->call_args != NULL) {
            df->call_args = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, uint32_t, sf->call_args_count);
            if (df->call_args == NULL) { goto oom; }
            memcpy(df->call_args, sf->call_args, sizeof(uint32_t) * sf->call_args_count);
        }
        if (sf->call_count > 0u && sf->calls != NULL) {
            df->calls = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusBcCallSite, sf->call_count);
            if (df->calls == NULL) { goto oom; }
            for (uint32_t ci = 0u; ci < sf->call_count; ci++) {
                df->calls[ci] = sf->calls[ci];
                if (sf->calls[ci].sym_name != NULL) {
                    df->calls[ci].sym_name = zeus_arena_strdup(&dst->arena, sf->calls[ci].sym_name);
                }
                if (sf->calls[ci].arg_count > 0u && sf->calls[ci].arg_abis != NULL) {
                    df->calls[ci].arg_abis =
                        ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusAbiType, sf->calls[ci].arg_count);
                    memcpy(df->calls[ci].arg_abis, sf->calls[ci].arg_abis,
                           sizeof(ZeusAbiType) * sf->calls[ci].arg_count);
                }
            }
        }
        if (sf->switch_count > 0u && sf->switches != NULL) {
            df->switches = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusBcSwitchTable, sf->switch_count);
            for (uint32_t si = 0u; si < sf->switch_count; si++) {
                df->switches[si] = sf->switches[si];
                if (sf->switches[si].count > 0u && sf->switches[si].target_pcs != NULL) {
                    df->switches[si].target_pcs =
                        ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, uint32_t, sf->switches[si].count);
                    memcpy(df->switches[si].target_pcs, sf->switches[si].target_pcs,
                           sizeof(uint32_t) * sf->switches[si].count);
                }
            }
        }
        if (sf->bb_count > 0u && sf->bb_pcs != NULL) {
            df->bb_pcs = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, uint32_t, sf->bb_count);
            memcpy(df->bb_pcs, sf->bb_pcs, sizeof(uint32_t) * sf->bb_count);
        }
        if (sf->trap_info_count > 0u && sf->trap_infos != NULL) {
            df->trap_infos = ZEUS_ARENA_ALLOC_ARRAY(&dst->arena, ZeusBcTrapInfo, sf->trap_info_count);
            for (uint32_t ti = 0u; ti < sf->trap_info_count; ti++) {
                df->trap_infos[ti] = sf->trap_infos[ti];
                if (sf->trap_infos[ti].filename != NULL) {
                    df->trap_infos[ti].filename =
                        zeus_arena_strdup(&dst->arena, sf->trap_infos[ti].filename);
                }
                if (sf->trap_infos[ti].reason != NULL) {
                    df->trap_infos[ti].reason =
                        zeus_arena_strdup(&dst->arena, sf->trap_infos[ti].reason);
                }
            }
        }
    }

    /* Re-patch section relocations to point into dst's own cloned buffers */
    for (uint32_t i = 0u; i < dst->data_reloc_count; i++) {
        const ZeusInterpDataReloc *dr = &dst->data_relocs[i];
        uint8_t *sec_mem = NULL;
        size_t sec_sz = 0u;
        if (dr->section == 0u) { sec_mem = dst->rodata_mem; sec_sz = dst->rodata_size; }
        else if (dr->section == 1u) { sec_mem = dst->data_mem; sec_sz = dst->data_size; }
        else if (dr->section == 2u) { sec_mem = dst->tls_mem; sec_sz = dst->tls_size; }
        if (sec_mem == NULL || dr->offset > sec_sz ||
            sizeof(uintptr_t) > sec_sz - dr->offset) {
            continue;
        }
        void *base = vm_resolve_ptr_ref(dst, &dr->ref);
        uintptr_t val = (uintptr_t)base + (uintptr_t)dr->ref.addend;
        memcpy(sec_mem + dr->offset, &val, sizeof(val));
    }

    ZeusStatus st = vm_program_finalize_proto(prog);
    if (st != ZEUS_OK) {
        zeus_vm_program_free(prog);
        if (out_status != NULL) { *out_status = st; }
        return NULL;
    }
    if (out_status != NULL) { *out_status = ZEUS_OK; }
    return prog;

oom:
    zeus_vm_program_free(prog);
    if (out_status != NULL) { *out_status = ZEUS_ERR_OUT_OF_MEMORY; }
    return NULL;
}

ZeusVmProgram *zeus_vm_program_load_zbc(const uint8_t *buf, size_t len, ZeusStatus *out_status) {
    if (out_status != NULL) { *out_status = ZEUS_ERR_INVALID_ARG; }
    if (buf == NULL || len == 0u) { return NULL; }

    ZeusVmProgram *prog = (ZeusVmProgram *)calloc(1u, sizeof(ZeusVmProgram));
    if (prog == NULL) {
        if (out_status != NULL) { *out_status = ZEUS_ERR_OUT_OF_MEMORY; }
        return NULL;
    }

    ZeusArena tmp_arena;
    zeus_arena_init(&tmp_arena, 4096u);
    ZeusDiagList tmp_diags;
    zeus_diag_init(&tmp_diags, &tmp_arena);

    zeus_arena_init(&prog->host_arena, 2048u);
    zeus_interp_init(&prog->proto);
    ZeusStatus st = zeus_zbc_load(&prog->proto, buf, len, NULL, NULL, &tmp_diags);
    zeus_diag_free(&tmp_diags);
    zeus_arena_free(&tmp_arena);
    if (st != ZEUS_OK) {
        zeus_vm_program_free(prog);
        if (out_status != NULL) { *out_status = st; }
        return NULL;
    }

    st = vm_program_finalize_proto(prog);
    if (st != ZEUS_OK) {
        zeus_vm_program_free(prog);
        if (out_status != NULL) { *out_status = st; }
        return NULL;
    }

    if (out_status != NULL) { *out_status = ZEUS_OK; }
    return prog;
}

ZeusVmProgram *zeus_vm_program_load_zbc_file(const char *path, ZeusStatus *out_status) {
    if (out_status != NULL) { *out_status = ZEUS_ERR_INVALID_ARG; }
    if (path == NULL || path[0] == '\0') { return NULL; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        if (out_status != NULL) { *out_status = ZEUS_ERR_IO; }
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        (void)fclose(fp);
        if (out_status != NULL) { *out_status = ZEUS_ERR_IO; }
        return NULL;
    }
    long sz = ftell(fp);
    if (sz <= 0 || fseek(fp, 0, SEEK_SET) != 0) {
        (void)fclose(fp);
        if (out_status != NULL) { *out_status = ZEUS_ERR_IO; }
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (buf == NULL) {
        (void)fclose(fp);
        if (out_status != NULL) { *out_status = ZEUS_ERR_OUT_OF_MEMORY; }
        return NULL;
    }
    size_t nr = fread(buf, 1u, (size_t)sz, fp);
    (void)fclose(fp);
    if (nr != (size_t)sz) {
        free(buf);
        if (out_status != NULL) { *out_status = ZEUS_ERR_IO; }
        return NULL;
    }
    ZeusVmProgram *prog = zeus_vm_program_load_zbc(buf, (size_t)sz, out_status);
    free(buf);
    return prog;
}

ZeusStatus zeus_vm_program_save_zbc(const ZeusVmProgram *prog, uint8_t **out_buf, size_t *out_len) {
    if (prog == NULL || out_buf == NULL || out_len == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    return zeus_zbc_save(&prog->proto, out_buf, out_len, NULL);
}

void zeus_vm_program_free(ZeusVmProgram *prog) {
    if (prog == NULL) { return; }
    free(prog->host_tab.slots);
    zeus_arena_free(&prog->host_arena);
    free(prog->rodata_init);
    free(prog->data_init);
    free(prog->tls_init);
    zeus_interp_free(&prog->proto);
    free(prog);
}

ZeusStatus zeus_vm_program_add_host_fn(ZeusVmProgram *prog, const char *name,
                                      ZeusVmHostFn fn, void *userdata) {
    if (prog == NULL) { return ZEUS_ERR_INVALID_ARG; }
    return vm_host_table_put(&prog->host_tab, &prog->host_arena, name, fn, userdata);
}

ZeusStatus zeus_vm_program_add_host_fns(ZeusVmProgram *prog,
                                       const ZeusVmHostFnDesc *table, size_t count) {
    if (prog == NULL || (count > 0u && table == NULL)) {
        return ZEUS_ERR_INVALID_ARG;
    }
    for (size_t i = 0u; i < count; i++) {
        ZeusStatus st = zeus_vm_program_add_host_fn(prog, table[i].name,
                                                    table[i].fn, table[i].userdata);
        if (st != ZEUS_OK) { return st; }
    }
    return ZEUS_OK;
}

ZeusInterpFn zeus_vm_program_get_fn(const ZeusVmProgram *prog, const char *fn_name) {
    if (prog == NULL || fn_name == NULL) { return ZEUS_INTERP_FN_INVALID; }
    return (ZeusInterpFn)zeus_interp_find_func(&prog->proto, fn_name);
}

uint32_t zeus_vm_program_fn_count(const ZeusVmProgram *prog) {
    return prog != NULL ? prog->proto.func_count : 0u;
}

const char *zeus_vm_program_fn_name(const ZeusVmProgram *prog, uint32_t index) {
    if (prog == NULL || index >= prog->proto.func_count) { return NULL; }
    return prog->proto.funcs[index].name;
}

/* -------------------------------------------------------------------------
 * Per-thread / per-call mutable ZeusVmInstance
 * ------------------------------------------------------------------------- */

ZeusVmInstance *zeus_vm_instance_new(const ZeusVmProgram *prog) {
    if (prog == NULL) { return NULL; }
    ZeusVmInstance *inst = (ZeusVmInstance *)calloc(1u, sizeof(ZeusVmInstance));
    if (inst == NULL) { return NULL; }
    inst->prog = prog;

    zeus_arena_init(&inst->inst_arena, 8192u);
    zeus_arena_init(&inst->diag_arena, 2048u);
    zeus_diag_init(&inst->diags, &inst->diag_arena);
    zeus_interp_init(&inst->im);

    const ZeusInterpModule *pm = &prog->proto;
    ZeusInterpModule *im = &inst->im;
    im->shared_program = true;
    im->target = pm->target;
    im->funcs = pm->funcs;
    im->func_count = pm->func_count;
    im->fn_tags = pm->fn_tags;
    im->bb_tags = pm->bb_tags;
    im->total_bb_tags = pm->total_bb_tags;
    im->rodata_spans = pm->rodata_spans;
    im->rodata_span_count = pm->rodata_span_count;
    im->data_relocs = pm->data_relocs;
    im->data_reloc_count = pm->data_reloc_count;
    im->safec_enabled = pm->safec_enabled;
    im->ubsan_enabled = pm->ubsan_enabled;
    im->owner_vm_inst = inst;
    im->prog_host_tab = &prog->host_tab;
    im->diags = &inst->diags;

    /* Share .rodata zero-copy unless it contains per-instance relocs */
    im->rodata_size = pm->rodata_size;
    if (prog->rodata_has_inst_relocs && pm->rodata_size > 0u) {
        im->rodata_mem = vm_alloc_aligned64(pm->rodata_size, &im->rodata_raw);
        if (im->rodata_mem == NULL) {
            zeus_vm_instance_free(inst);
            return NULL;
        }
        im->owns_rodata = true;
        memcpy(im->rodata_mem, prog->rodata_init, pm->rodata_size);
    } else {
        im->rodata_mem = pm->rodata_mem;
        im->owns_rodata = false;
    }

    /* Clone private writable .data and .tls images */
    im->data_size = pm->data_size;
    if (pm->data_size > 0u) {
        im->data_mem = vm_alloc_aligned64(pm->data_size, &im->data_raw);
        if (im->data_mem == NULL) {
            zeus_vm_instance_free(inst);
            return NULL;
        }
        if (prog->data_init != NULL) {
            memcpy(im->data_mem, prog->data_init, pm->data_size);
        }
    }
    im->tls_size = pm->tls_size;
    if (pm->tls_size > 0u) {
        im->tls_mem = vm_alloc_aligned64(pm->tls_size, &im->tls_raw);
        if (im->tls_mem == NULL) {
            zeus_vm_instance_free(inst);
            return NULL;
        }
        if (prog->tls_init != NULL) {
            memcpy(im->tls_mem, prog->tls_init, pm->tls_size);
        }
    }

    /* Build per-instance ptr_pool slab so BC_ADDR_PTR points to THIS instance's .data/.tls */
    if (pm->func_count > 0u) {
        size_t total_ptrs = 0u;
        for (uint32_t fi = 0u; fi < pm->func_count; fi++) {
            total_ptrs += pm->funcs[fi].ptr_pool_count;
        }
        if (total_ptrs > 0u) {
            im->inst_ptr_pools = (void ***)calloc(pm->func_count, sizeof(void **));
            im->inst_ptr_slab = (void **)calloc(total_ptrs, sizeof(void *));
            if (im->inst_ptr_pools == NULL || im->inst_ptr_slab == NULL) {
                zeus_vm_instance_free(inst);
                return NULL;
            }
            size_t off = 0u;
            for (uint32_t fi = 0u; fi < pm->func_count; fi++) {
                uint32_t cnt = pm->funcs[fi].ptr_pool_count;
                if (cnt > 0u) {
                    im->inst_ptr_pools[fi] = im->inst_ptr_slab + off;
                    off += cnt;
                }
            }
        }
    }

    vm_apply_instance_relocs(inst);
    vm_resolve_instance_ptr_pools(inst);
    return inst;
}

void zeus_vm_instance_free(ZeusVmInstance *inst) {
    if (inst == NULL) { return; }
    zeus_interp_free(&inst->im);
    free(inst->host_tab.slots);
    free(inst->host_regions);
    zeus_diag_free(&inst->diags);
    zeus_arena_free(&inst->diag_arena);
    zeus_arena_free(&inst->inst_arena);
    free(inst);
}

ZeusStatus zeus_vm_instance_reset(ZeusVmInstance *inst) {
    if (inst == NULL || inst->prog == NULL) { return ZEUS_ERR_INVALID_ARG; }
    ZeusInterpModule *im = &inst->im;
    if (im->frame_top > 0u || im->active_coro != NULL || zeus_interp_vm_has_active_coro(im)) {
        return ZEUS_ERR_INVALID_ARG;
    }
    for (const ZeusInterpCoro *c = im->coros_head; c != NULL; c = c->next) {
        if (c->state == ZEUS_CORO_READY) {
            return ZEUS_ERR_INVALID_ARG;
        }
    }

    /* Free guest heap allocations, retained snapshot rodata, & close guest FILE* handles */
    if (im->guest_allocs != NULL) {
        for (size_t i = 0u; i < im->guest_alloc_count; i++) {
            free(im->guest_allocs[i].ptr);
        }
        im->guest_alloc_count = 0u;
    }
    im->guest_heap_used = 0u;
    if (im->retained_rodata != NULL) {
        for (size_t i = 0u; i < im->retained_rodata_count; i++) {
            free(im->retained_rodata[i].ptr);
        }
        im->retained_rodata_count = 0u;
    }
    if (im->guest_files != NULL) {
        for (size_t i = 0u; i < im->guest_file_count; i++) {
            if (im->guest_files[i] != NULL) { (void)fclose(im->guest_files[i]); }
        }
        im->guest_file_count = 0u;
    }
    im->atexit_count = 0u;
    im->jmp_count = 0u;
    im->va_span_count = 0u;
    im->stack_top = 0u;
    im->reg_top = 0u;
    im->va_top = 0u;
    im->steps_executed = 0u;
    im->mod_steps_executed = 0u;
    im->last_ubsan_msg[0] = '\0';

    /* Restore clean initial .data / .tls / (optional) .rodata templates */
    if (im->owns_rodata && im->rodata_mem != NULL && inst->prog->rodata_init != NULL) {
        memcpy(im->rodata_mem, inst->prog->rodata_init, im->rodata_size);
    }
    if (im->data_mem != NULL && inst->prog->data_init != NULL) {
        memcpy(im->data_mem, inst->prog->data_init, im->data_size);
    }
    if (im->tls_mem != NULL && inst->prog->tls_init != NULL) {
        memcpy(im->tls_mem, inst->prog->tls_init, im->tls_size);
    }
    vm_apply_instance_relocs(inst);
    zeus_vm_instance_clear_diags(inst);
    return ZEUS_OK;
}

void zeus_vm_instance_set_sandbox(ZeusVmInstance *inst, uint32_t sandbox_flags) {
    if (inst == NULL) { return; }
    inst->im.sandbox_flags = sandbox_flags;
}

uint32_t zeus_vm_instance_get_sandbox(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->im.sandbox_flags : ZEUS_SANDBOX_NONE;
}

void zeus_vm_instance_set_userdata(ZeusVmInstance *inst, void *userdata) {
    if (inst == NULL) { return; }
    inst->userdata = userdata;
}

void *zeus_vm_instance_get_userdata(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->userdata : NULL;
}

void zeus_vm_instance_set_step_limit(ZeusVmInstance *inst, uint64_t max_steps) {
    if (inst == NULL) { return; }
    inst->im.step_limit = max_steps;
}

uint64_t zeus_vm_instance_get_step_limit(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->im.step_limit : 0u;
}

uint64_t zeus_vm_instance_get_steps_executed(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->im.steps_executed : 0u;
}

void zeus_vm_instance_reset_steps(ZeusVmInstance *inst) {
    if (inst == NULL) { return; }
    inst->im.steps_executed = 0u;
}

void zeus_vm_instance_set_heap_limit(ZeusVmInstance *inst, size_t max_bytes) {
    if (inst == NULL) { return; }
    inst->im.heap_limit = max_bytes;
}

void zeus_vm_instance_set_trace_cb(ZeusVmInstance *inst, ZeusVmTraceFn cb, void *userdata) {
    if (inst == NULL) { return; }
    inst->im.trace_cb = cb;
    inst->im.trace_ud = userdata;
}

size_t zeus_vm_instance_get_heap_limit(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->im.heap_limit : 0u;
}

size_t zeus_vm_instance_get_heap_used(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->im.guest_heap_used : 0u;
}

void zeus_vm_instance_set_stack_limit(ZeusVmInstance *inst, size_t max_bytes) {
    if (inst == NULL) { return; }
    inst->im.stack_limit = max_bytes;
    if (inst->im.frame_top == 0u && inst->im.stack_raw != NULL &&
        inst->im.stack_cap != max_bytes) {
        free(inst->im.stack_raw);
        inst->im.stack_raw = NULL;
        inst->im.stack_mem = NULL;
        inst->im.stack_cap = 0u;
        inst->im.stack_top = 0u;
    }
}

void zeus_vm_instance_set_reg_limit(ZeusVmInstance *inst, uint32_t max_regs) {
    if (inst == NULL) { return; }
    inst->im.reg_limit = max_regs;
    if (inst->im.frame_top == 0u && inst->im.reg_mem != NULL &&
        inst->im.reg_cap != (size_t)max_regs) {
        free(inst->im.reg_mem);
        inst->im.reg_mem = NULL;
        inst->im.reg_cap = 0u;
        inst->im.reg_top = 0u;
    }
}

void zeus_vm_instance_set_call_depth_limit(ZeusVmInstance *inst, uint32_t max_depth) {
    if (inst == NULL) { return; }
    inst->im.call_depth_limit = max_depth;
    if (inst->im.frame_top == 0u && inst->im.frame_mem != NULL &&
        inst->im.frame_cap != max_depth) {
        free(inst->im.frame_mem);
        inst->im.frame_mem = NULL;
        inst->im.frame_cap = 0u;
    }
}

ZeusStatus zeus_vm_instance_add_host_fn(ZeusVmInstance *inst, const char *name,
                                      ZeusVmHostFn fn, void *userdata) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    ZeusStatus st = vm_host_table_put(&inst->host_tab, &inst->inst_arena, name, fn, userdata);
    if (st == ZEUS_OK) {
        inst->im.vm_host_tab = &inst->host_tab;
    }
    return st;
}

ZeusStatus zeus_vm_instance_add_host_fns(ZeusVmInstance *inst,
                                       const ZeusVmHostFnDesc *table, size_t count) {
    if (inst == NULL || (count > 0u && table == NULL)) {
        return ZEUS_ERR_INVALID_ARG;
    }
    for (size_t i = 0u; i < count; i++) {
        ZeusStatus st = zeus_vm_instance_add_host_fn(inst, table[i].name,
                                                     table[i].fn, table[i].userdata);
        if (st != ZEUS_OK) { return st; }
    }
    return ZEUS_OK;
}

ZeusStatus zeus_vm_instance_allow_host_region(ZeusVmInstance *inst, const void *base,
                                            size_t len, bool writable) {
    if (inst == NULL || base == NULL || len == 0u) { return ZEUS_ERR_INVALID_ARG; }
    uintptr_t ubase = (uintptr_t)base;
    if (len > (size_t)(UINTPTR_MAX - ubase)) { return ZEUS_ERR_INVALID_ARG; }
    if (inst->host_region_count >= inst->host_region_cap) {
        size_t nc = inst->host_region_cap != 0u ? inst->host_region_cap * 2u : 8u;
        ZeusInterpHostRegion *nr = (ZeusInterpHostRegion *)zeus_realloc_array(
            inst->host_regions, nc, sizeof(ZeusInterpHostRegion));
        if (nr == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        inst->host_regions = nr;
        inst->host_region_cap = nc;
    }
    inst->host_regions[inst->host_region_count].base = ubase;
    inst->host_regions[inst->host_region_count].len = len;
    inst->host_regions[inst->host_region_count].writable = writable;
    inst->host_region_count++;
    inst->im.host_regions = inst->host_regions;
    inst->im.host_region_count = inst->host_region_count;
    return ZEUS_OK;
}

ZeusStatus zeus_vm_instance_allow_slice(ZeusVmInstance *inst, ZeusInterpSlice slice, bool writable) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (slice.len == 0u) { return ZEUS_OK; }
    return zeus_vm_instance_allow_host_region(inst, slice.ptr, slice.len, writable);
}

bool zeus_vm_instance_revoke_host_region(ZeusVmInstance *inst, const void *base) {
    if (inst == NULL || base == NULL || inst->host_region_count == 0u) { return false; }
    uintptr_t ubase = (uintptr_t)base;
    bool removed = false;
    size_t i = 0u;
    while (i < inst->host_region_count) {
        if (inst->host_regions[i].base == ubase) {
            inst->host_regions[i] = inst->host_regions[--inst->host_region_count];
            removed = true;
        } else {
            i++;
        }
    }
    if (removed) {
        inst->im.host_regions = inst->host_regions;
        inst->im.host_region_count = inst->host_region_count;
    }
    return removed;
}

size_t zeus_vm_instance_host_region_mark(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->host_region_count : 0u;
}

void zeus_vm_instance_host_region_pop(ZeusVmInstance *inst, size_t mark) {
    if (inst == NULL || mark > inst->host_region_count) { return; }
    inst->host_region_count = mark;
    inst->im.host_region_count = mark;
}

void zeus_vm_instance_clear_host_regions(ZeusVmInstance *inst) {
    if (inst == NULL) { return; }
    free(inst->host_regions);
    inst->host_regions = NULL;
    inst->host_region_count = 0u;
    inst->host_region_cap = 0u;
    inst->im.host_regions = NULL;
    inst->im.host_region_count = 0u;
}

bool zeus_vm_instance_ptr_valid(const ZeusVmInstance *inst, const void *ptr, size_t len, bool write) {
    if (inst == NULL) { return false; }
    return zeus_interp_module_ptr_valid(&inst->im, ptr, len, write);
}

bool zeus_vm_instance_read_cstr(const ZeusVmInstance *inst, const void *ptr, size_t max_len,
                               const char **out_str, size_t *out_len) {
    if (out_str != NULL) { *out_str = NULL; }
    if (out_len != NULL) { *out_len = 0u; }
    if (inst == NULL) { return false; }
    return zeus_interp_module_read_cstr(&inst->im, ptr, max_len, out_str, out_len);
}

bool zeus_vm_instance_write_bytes(ZeusVmInstance *inst, void *dst, const void *src, size_t len) {
    if (inst == NULL) { return false; }
    return zeus_interp_module_write_bytes(&inst->im, dst, src, len);
}

bool zeus_vm_instance_write_cstr(ZeusVmInstance *inst, void *dst, size_t dst_cap,
                                const char *src, size_t *out_written) {
    if (out_written != NULL) { *out_written = 0u; }
    if (inst == NULL) { return false; }
    return zeus_interp_module_write_cstr(&inst->im, dst, dst_cap, src, out_written);
}

ZeusStatus zeus_vm_instance_run_constructors(ZeusVmInstance *inst) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_exec_ctors(&inst->im);
}

ZeusStatus zeus_vm_instance_run_destructors(ZeusVmInstance *inst) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_exec_dtors(&inst->im);
}

ZeusStatus zeus_vm_instance_call_fn(ZeusVmInstance *inst, ZeusInterpFn fn,
                                  const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (inst == NULL || fn < 0) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_exec_func(&inst->im, (uint32_t)fn, args, arg_count, out_ret);
}

ZeusStatus zeus_vm_instance_call(ZeusVmInstance *inst, const char *fn_name,
                               const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (inst == NULL || fn_name == NULL) { return ZEUS_ERR_INVALID_ARG; }
    int32_t fi = zeus_interp_find_func(&inst->im, fn_name);
    if (fi < 0) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_exec_func(&inst->im, (uint32_t)fi, args, arg_count, out_ret);
}

size_t zeus_vm_instance_diag_count(const ZeusVmInstance *inst) {
    return inst != NULL ? inst->diags.count : 0u;
}

const ZeusDiag *zeus_vm_instance_diag_get(const ZeusVmInstance *inst, size_t index) {
    if (inst == NULL || index >= inst->diags.count) {
        return NULL;
    }
    return &inst->diags.items[index];
}

size_t zeus_vm_instance_format_diags(const ZeusVmInstance *inst, char *buf, size_t cap) {
    return zeus_diag_list_format_text(inst != NULL ? &inst->diags : NULL, buf, cap);
}

size_t zeus_vm_instance_format_diags_json(const ZeusVmInstance *inst, char *buf, size_t cap) {
    return zeus_diag_list_format_json(inst != NULL ? &inst->diags : NULL, buf, cap);
}

void zeus_vm_instance_clear_diags(ZeusVmInstance *inst) {
    if (inst == NULL) { return; }
    zeus_diag_free(&inst->diags);
    zeus_arena_reset(&inst->diag_arena);
    zeus_diag_init(&inst->diags, &inst->diag_arena);
    inst->im.last_ubsan_msg[0] = '\0';
}

ZeusInterpCoro *zeus_vm_instance_coro_new(ZeusVmInstance *inst, const char *fn_name,
                                         const ZeusVal *args, size_t arg_count) {
    if (inst == NULL || fn_name == NULL) { return NULL; }
    int32_t fi = zeus_interp_find_func(&inst->im, fn_name);
    if (fi < 0) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&inst->diags, ZEUS_DIAG_ERROR, loc,
                        "interpreter: coroutine function '%s' not found", fn_name);
        return NULL;
    }
    return zeus_interp_vm_coro_new(NULL, &inst->im, (uint32_t)fi, args, arg_count);
}

ZeusInterpCoro *zeus_vm_instance_coro_new_fn(ZeusVmInstance *inst, ZeusInterpFn fn,
                                            const ZeusVal *args, size_t arg_count) {
    if (inst == NULL || fn < 0) { return NULL; }
    return zeus_interp_vm_coro_new(NULL, &inst->im, (uint32_t)fn, args, arg_count);
}

ZeusStatus zeus_vm_instance_yield(ZeusVmInstance *inst, const ZeusVal *yield_val) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_vm_yield(&inst->im, yield_val);
}

ZeusStatus zeus_vm_instance_coro_snapshot(ZeusVmInstance *inst, ZeusInterpCoro *coro,
                                         uint8_t **out_buf, size_t *out_len) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_vm_coro_snapshot(NULL, &inst->im, coro, out_buf, out_len);
}

ZeusStatus zeus_vm_instance_coro_restore(ZeusVmInstance *inst, const uint8_t *buf, size_t len,
                                        ZeusInterpCoro **out_coro) {
    if (inst == NULL) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_vm_coro_restore(NULL, &inst->im, buf, len, out_coro);
}
