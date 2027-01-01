#include "ir/ir_bc.h"
#include "core/zeus_core.h"

#include <stdlib.h>
#include <string.h>

/* Hard resource caps to prevent OOM / DoS on untrusted or corrupted LTO IR payloads */
#define BC_MAX_STRINGS     1048576u
#define BC_MAX_DATA_ITEMS  262144u
#define BC_MAX_DATA_BYTES  (64u * 1024u * 1024u)
#define BC_MAX_RELOCS      1048576u
#define BC_MAX_FUNCS       262144u
#define BC_MAX_PARAMS      4096u
#define BC_MAX_BLOCKS      262144u
#define BC_MAX_INSTS       2097152u
#define BC_MAX_ARG_POOL    4194304u

static uint32_t bc_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    uint32_t c = crc ^ 0xffffffffu;
    for (size_t i = 0u; i < len; i++) {
        c ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(c & 1u));
            c = (c >> 1) ^ (0xedb88320u & mask);
        }
    }
    return c ^ 0xffffffffu;
}

/* =========================================================================
 * Encoder String Table (open-addressed hash table over interned ZeusStr)
 * ========================================================================= */

typedef struct BcStrTab {
    ZeusStr *strs;
    uint32_t count;
    uint32_t cap;
    uint32_t *htab;
    uint32_t hcap;
} BcStrTab;

static void bc_strtab_init(BcStrTab *t) {
    memset(t, 0, sizeof(*t));
}

static void bc_strtab_free(BcStrTab *t) {
    free(t->strs);
    free(t->htab);
    memset(t, 0, sizeof(*t));
}

static uint32_t bc_hash_str(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static bool bc_strtab_grow_hash(BcStrTab *t, uint32_t new_hcap) {
    uint32_t *nh = (uint32_t *)calloc(new_hcap, sizeof(uint32_t));
    if (nh == NULL) { return false; }
    uint32_t mask = new_hcap - 1u;
    for (uint32_t i = 1u; i < t->count; i++) {
        uint32_t slot = bc_hash_str(t->strs[i].ptr, t->strs[i].len) & mask;
        while (nh[slot] != 0u) { slot = (slot + 1u) & mask; }
        nh[slot] = i;
    }
    free(t->htab);
    t->htab = nh;
    t->hcap = new_hcap;
    return true;
}

static bool bc_strtab_add(BcStrTab *t, ZeusStr s, uint32_t *out_idx) {
    if (s.ptr == NULL) {
        *out_idx = 0u;
        return true;
    }
    if (t->count == 0u) {
        t->cap = 64u;
        t->strs = (ZeusStr *)calloc(t->cap, sizeof(ZeusStr));
        if (t->strs == NULL) { return false; }
        t->count = 1u; /* index 0 = NULL sentinel */
        if (!bc_strtab_grow_hash(t, 128u)) { return false; }
    }
    uint32_t h = bc_hash_str(s.ptr, s.len);
    uint32_t mask = t->hcap - 1u;
    uint32_t slot = h & mask;
    while (t->htab[slot] != 0u) {
        uint32_t idx = t->htab[slot];
        if (t->strs[idx].len == s.len &&
            (t->strs[idx].ptr == s.ptr || memcmp(t->strs[idx].ptr, s.ptr, s.len) == 0)) {
            *out_idx = idx;
            return true;
        }
        slot = (slot + 1u) & mask;
    }
    if (t->count >= BC_MAX_STRINGS) { return false; }
    if (t->count >= t->cap) {
        uint32_t nc = t->cap * 2u;
        ZeusStr *ns = (ZeusStr *)zeus_realloc_array(t->strs, nc, sizeof(ZeusStr));
        if (ns == NULL) { return false; }
        t->strs = ns;
        t->cap = nc;
    }
    if ((t->count + 1u) * 2u >= t->hcap) {
        if (!bc_strtab_grow_hash(t, t->hcap * 2u)) { return false; }
        mask = t->hcap - 1u;
        slot = h & mask;
        while (t->htab[slot] != 0u) { slot = (slot + 1u) & mask; }
    }
    uint32_t idx = t->count++;
    t->strs[idx] = s;
    t->htab[slot] = idx;
    *out_idx = idx;
    return true;
}

static bool bc_push_uleb(ZeusBuf *b, uint32_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0u) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
    } while (v != 0u);
    return true;
}

static bool bc_encode_abi(ZeusBuf *b, const ZeusAbiType *a) {
    uint8_t flags = (uint8_t)((a->hfa_is_f64 ? 1u : 0u) |
                              (a->hfa_is_f128 ? 2u : 0u) |
                              (a->is_signed ? 4u : 0u) |
                              (a->rv_int_signed ? 8u : 0u));
    if (!zeus_buf_push_u8(b, a->kind) ||
        !zeus_buf_push_u8(b, a->scalar_ty) ||
        !zeus_buf_push_u8(b, flags)) {
        return false;
    }
    if (a->kind == ABI_SCALAR) {
        return bc_push_uleb(b, a->size) && bc_push_uleb(b, a->align);
    }
    return zeus_buf_push_u8(b, a->hfa_count) &&
           zeus_buf_push_u8(b, a->sysv_eb[0]) &&
           zeus_buf_push_u8(b, a->sysv_eb[1]) &&
           zeus_buf_push_u8(b, a->rv_fp_cnt) &&
           zeus_buf_push_u8(b, a->rv_int_cnt) &&
           zeus_buf_push_u8(b, a->rv_fp_sz[0]) &&
           zeus_buf_push_u8(b, a->rv_fp_sz[1]) &&
           zeus_buf_push_u8(b, a->rv_int_sz) &&
           bc_push_uleb(b, a->rv_fp_off[0]) &&
           bc_push_uleb(b, a->rv_fp_off[1]) &&
           bc_push_uleb(b, a->rv_int_off) &&
           bc_push_uleb(b, a->size) &&
           bc_push_uleb(b, a->align);
}

static bool bc_encode_data_list(ZeusBuf *b, BcStrTab *st, const ZeusIrData *head, uint32_t count) {
    if (!bc_push_uleb(b, count)) { return false; }
    uint32_t seen = 0u;
    for (const ZeusIrData *d = head; d != NULL; d = d->next, seen++) {
        uint32_t name_idx = 0u;
        if (!bc_strtab_add(st, d->name, &name_idx)) { return false; }
        uint8_t fl = (uint8_t)((d->is_static ? 1u : 0u) |
                               (d->is_defined ? 2u : 0u) |
                               (d->is_rodata ? 4u : 0u) |
                               (d->is_weak ? 8u : 0u) |
                               (d->is_tls ? 16u : 0u) |
                               (d->bytes != NULL ? 32u : 0u) |
                               (((uint32_t)d->visibility & 3u) << 6));
        if (!bc_push_uleb(b, name_idx) ||
            !bc_push_uleb(b, d->len) ||
            !bc_push_uleb(b, d->align) ||
            !zeus_buf_push_u8(b, fl)) {
            return false;
        }
        if (d->bytes != NULL && d->len > 0u) {
            if (!zeus_buf_push_bytes(b, d->bytes, d->len)) { return false; }
        }
        uint32_t rcnt = 0u;
        for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) { rcnt++; }
        if (!bc_push_uleb(b, rcnt)) { return false; }
        for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            uint32_t sym_idx = 0u;
            if (!bc_strtab_add(st, r->sym, &sym_idx)) { return false; }
            if (!zeus_buf_push_le64(b, r->offset) ||
                !bc_push_uleb(b, sym_idx) ||
                !zeus_buf_push_le64(b, (uint64_t)r->addend)) {
                return false;
            }
        }
    }
    return seen == count;
}

static bool bc_inst_uses_sym(ZeusIrOp op) {
    return op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR ||
           op == IR_BLOCK_ADDR || op == IR_CALL;
}

static bool bc_inst_uses_imm(ZeusIrOp op) {
    return op == IR_CONST_I || op == IR_CONST_F || op == IR_ARG || op == IR_ALLOCA ||
           op == IR_VLOAD || op == IR_VSTORE || op == IR_VEXT || op == IR_VSHIFT ||
           op == IR_VNEON || op == IR_ATOMIC_RMW;
}

bool zeus_ir_bc_encode(const ZeusIrModule *mod, ZeusBuf *out, ZeusDiagList *diags) {
    if (mod == NULL || out == NULL || mod->target == NULL) {
        return false;
    }

    BcStrTab st;
    bc_strtab_init(&st);
    ZeusBuf body;
    zeus_buf_init(&body);
    bool ok = false;

    ZeusStr src_s = { mod->src_filename, mod->src_filename != NULL ? (uint32_t)strlen(mod->src_filename) : 0u, 0u };
    uint32_t src_idx = 0u;
    if (!bc_strtab_add(&st, src_s, &src_idx) ||
        !bc_push_uleb(&body, src_idx)) {
        goto done;
    }

    if (!bc_encode_data_list(&body, &st, mod->rodata, mod->rodata_count) ||
        !bc_encode_data_list(&body, &st, mod->globals, mod->global_count)) {
        goto done;
    }

    if (!bc_push_uleb(&body, mod->func_count)) { goto done; }
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        uint32_t name_idx = 0u, wexp = 0u, wimod = 0u, winame = 0u;
        if (!bc_strtab_add(&st, fn->name, &name_idx) ||
            !bc_strtab_add(&st, fn->wasm_export_name, &wexp) ||
            !bc_strtab_add(&st, fn->wasm_import_module, &wimod) ||
            !bc_strtab_add(&st, fn->wasm_import_name, &winame)) {
            goto done;
        }
        uint16_t fl = (uint16_t)((fn->is_static ? 1u : 0u) |
                                 (fn->is_defined ? 2u : 0u) |
                                 (fn->is_variadic ? 4u : 0u) |
                                 (fn->is_weak ? 8u : 0u) |
                                 (fn->is_noinline ? 16u : 0u) |
                                 (fn->is_constructor ? 32u : 0u) |
                                 (fn->is_destructor ? 64u : 0u) |
                                 (fn->has_indirect_br ? 128u : 0u) |
                                 (fn->has_dyn_alloca ? 256u : 0u) |
                                 (((uint32_t)fn->visibility & 3u) << 9));
        if (!bc_push_uleb(&body, name_idx) ||
            !zeus_buf_push_u8(&body, (uint8_t)fn->ret_type) ||
            !bc_encode_abi(&body, &fn->ret_abi) ||
            !zeus_buf_push_le16(&body, fl) ||
            !bc_push_uleb(&body, fn->ctor_priority) ||
            !bc_push_uleb(&body, fn->dtor_priority) ||
            !bc_push_uleb(&body, fn->src_line) ||
            !bc_push_uleb(&body, wexp) ||
            !bc_push_uleb(&body, wimod) ||
            !bc_push_uleb(&body, winame) ||
            !bc_push_uleb(&body, fn->param_count)) {
            goto done;
        }
        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
            ZeusIrType pt = (fn->param_types != NULL) ? fn->param_types[pi] : IR_I64;
            ZeusAbiType pa;
            memset(&pa, 0, sizeof(pa));
            if (fn->param_abis != NULL) { pa = fn->param_abis[pi]; }
            if (!zeus_buf_push_u8(&body, (uint8_t)pt) || !bc_encode_abi(&body, &pa)) {
                goto done;
            }
        }
        if (!fn->is_defined) { continue; }

        if (!bc_push_uleb(&body, fn->block_count) ||
            !bc_push_uleb(&body, fn->inst_count) ||
            !bc_push_uleb(&body, fn->arg_pool_count)) {
            goto done;
        }
        for (uint32_t i = 0u; i < fn->arg_pool_count; i++) {
            if (!bc_push_uleb(&body, fn->arg_pool[i])) { goto done; }
        }
        for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
            uint32_t asym = 0u;
            if (!bc_strtab_add(&st, fn->blocks[bi].addr_sym, &asym) ||
                !zeus_buf_push_le32(&body, fn->blocks[bi].first_inst) ||
                !zeus_buf_push_le32(&body, fn->blocks[bi].last_inst) ||
                !bc_push_uleb(&body, asym)) {
                goto done;
            }
        }
        for (uint32_t ii = 0u; ii < fn->inst_count; ii++) {
            const ZeusIrInst *ins = &fn->insts[ii];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            bool has_sym = bc_inst_uses_sym(op) && ins->sym.ptr != NULL;
            bool has_imm = !bc_inst_uses_sym(op) && (bc_inst_uses_imm(op) || ins->imm_u64 != 0u);
            bool has_call = (op == IR_CALL && ins->call != NULL);
            uint8_t ifl = (uint8_t)((ins->is_volatile ? 1u : 0u) |
                                    (has_sym ? 2u : 0u) |
                                    (has_call ? 4u : 0u) |
                                    (has_imm ? 8u : 0u));
            uint32_t bid = (ins->block_id < fn->block_count) ? ins->block_id : ZEUS_IR_NONE;
            uint32_t prev_i = (ins->prev_inst < fn->inst_count) ? ins->prev_inst : ZEUS_IR_NONE;
            uint32_t next_i = (ins->next_inst < fn->inst_count) ? ins->next_inst : ZEUS_IR_NONE;
            if (!zeus_buf_push_u8(&body, ins->op) ||
                !zeus_buf_push_u8(&body, ins->type) ||
                !zeus_buf_push_u8(&body, ins->cmp) ||
                !zeus_buf_push_u8(&body, ifl) ||
                !zeus_buf_push_le32(&body, bid) ||
                !zeus_buf_push_le32(&body, prev_i) ||
                !zeus_buf_push_le32(&body, next_i) ||
                !zeus_buf_push_le32(&body, ins->a) ||
                !zeus_buf_push_le32(&body, ins->b) ||
                !zeus_buf_push_le32(&body, ins->c) ||
                !bc_push_uleb(&body, ins->arg_start) ||
                !bc_push_uleb(&body, ins->arg_count)) {
                goto done;
            }
            if (has_sym) {
                uint32_t sidx = 0u;
                if (!bc_strtab_add(&st, ins->sym, &sidx) || !bc_push_uleb(&body, sidx)) {
                    goto done;
                }
            } else if (has_imm) {
                uint64_t bits = ins->imm_u64;
                if (op == IR_CONST_F) {
                    memcpy(&bits, &ins->imm_f64, sizeof(bits));
                }
                if (!zeus_buf_push_le64(&body, bits)) { goto done; }
            }
            if (has_call) {
                const ZeusIrCallInfo *ci = ins->call;
                uint8_t cfl = (uint8_t)((ci->is_variadic ? 1u : 0u) |
                                        (ci->arg_abis != NULL ? 2u : 0u));
                if (!bc_encode_abi(&body, &ci->ret_abi) ||
                    !bc_push_uleb(&body, ci->fixed_arg_count) ||
                    !zeus_buf_push_u8(&body, cfl)) {
                    goto done;
                }
                if (ci->arg_abis != NULL) {
                    for (uint32_t ai = 0u; ai < ins->arg_count; ai++) {
                        if (!bc_encode_abi(&body, &ci->arg_abis[ai])) { goto done; }
                    }
                }
            }
        }
    }

    /* Assemble final payload: [28B header][string table][body] */
    ZeusBuf payload;
    zeus_buf_init(&payload);
    uint32_t str_count = (st.count == 0u) ? 1u : st.count;
    for (uint32_t si = 1u; si < str_count; si++) {
        if (st.strs[si].len > UINT32_MAX ||
            !bc_push_uleb(&payload, (uint32_t)st.strs[si].len) ||
            (st.strs[si].len > 0u && !zeus_buf_push_bytes(&payload, st.strs[si].ptr, st.strs[si].len))) {
            zeus_buf_free(&payload);
            goto done;
        }
    }
    if (body.len > 0u && !zeus_buf_push_bytes(&payload, body.data, body.len)) {
        zeus_buf_free(&payload);
        goto done;
    }
    if (payload.len > UINT32_MAX) {
        zeus_buf_free(&payload);
        goto done;
    }

    uint8_t hdr[28];
    hdr[0] = (uint8_t)ZEUS_IR_BC_MAGIC0;
    hdr[1] = (uint8_t)ZEUS_IR_BC_MAGIC1;
    hdr[2] = (uint8_t)ZEUS_IR_BC_MAGIC2;
    hdr[3] = (uint8_t)ZEUS_IR_BC_MAGIC3;
    zeus_write_le32(hdr + 4u, ZEUS_IR_BC_VERSION);
    hdr[8] = (uint8_t)mod->target->arch;
    hdr[9] = (uint8_t)mod->target->abi;
    hdr[10] = (uint8_t)mod->target->ptr_size;
    hdr[11] = (uint8_t)(mod->emit_debug_info ? 1u : 0u);
    zeus_write_le32(hdr + 12u, mod->target_features);
    zeus_write_le32(hdr + 16u, (uint32_t)payload.len);
    zeus_write_le32(hdr + 20u, 0u); /* CRC32 slot filled below */
    zeus_write_le32(hdr + 24u, str_count);

    uint32_t crc = bc_crc32_update(0u, hdr, 20u);
    crc = bc_crc32_update(crc, hdr + 24u, 4u);
    if (payload.len > 0u) {
        crc = bc_crc32_update(crc, payload.data, payload.len);
    }
    zeus_write_le32(hdr + 20u, crc);

    if (zeus_buf_push_bytes(out, hdr, sizeof(hdr)) &&
        (payload.len == 0u || zeus_buf_push_bytes(out, payload.data, payload.len))) {
        ok = true;
    }
    zeus_buf_free(&payload);

done:
    if (!ok && diags != NULL) {
        ZeusSourceLoc loc = {"<lto-ir>", 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "failed encoding LTO SSA IR payload");
    }
    zeus_buf_free(&body);
    bc_strtab_free(&st);
    return ok;
}

/* =========================================================================
 * Zero-Trust Bounds-Checked Decoder
 * ========================================================================= */

typedef struct BcReader {
    const uint8_t *data;
    size_t len;
    size_t pos;
} BcReader;

static bool bcr_u8(BcReader *r, uint8_t *out) {
    if (r->pos >= r->len) { return false; }
    *out = r->data[r->pos++];
    return true;
}

static bool bcr_le16(BcReader *r, uint16_t *out) {
    if (r->len - r->pos < 2u) { return false; }
    *out = zeus_read_le16(r->data + r->pos);
    r->pos += 2u;
    return true;
}

static bool bcr_le32(BcReader *r, uint32_t *out) {
    if (r->len - r->pos < 4u) { return false; }
    *out = zeus_read_le32(r->data + r->pos);
    r->pos += 4u;
    return true;
}

static bool bcr_le64(BcReader *r, uint64_t *out) {
    if (r->len - r->pos < 8u) { return false; }
    *out = zeus_read_le64(r->data + r->pos);
    r->pos += 8u;
    return true;
}

static bool bcr_uleb(BcReader *r, uint32_t *out) {
    uint32_t res = 0u;
    uint32_t shift = 0u;
    for (int i = 0; i < 5; i++) {
        uint8_t b = 0u;
        if (!bcr_u8(r, &b)) { return false; }
        if (i == 4 && (b & 0xf0u) != 0u) { return false; } /* > 32-bit overflow */
        res |= (uint32_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0u) {
            *out = res;
            return true;
        }
        shift += 7u;
    }
    return false;
}

static bool bcr_abi(BcReader *r, ZeusAbiType *out) {
    memset(out, 0, sizeof(*out));
    uint8_t flags = 0u;
    if (!bcr_u8(r, &out->kind) ||
        !bcr_u8(r, &out->scalar_ty) ||
        !bcr_u8(r, &flags)) {
        return false;
    }
    if (out->kind > ABI_X87_F80 || out->scalar_ty > IR_V4F64) { return false; }
    out->hfa_is_f64 = (flags & 1u) != 0u;
    out->hfa_is_f128 = (flags & 2u) != 0u;
    out->is_signed = (flags & 4u) != 0u;
    out->rv_int_signed = (flags & 8u) != 0u;
    if (out->kind == ABI_SCALAR) {
        return bcr_uleb(r, &out->size) && bcr_uleb(r, &out->align);
    }
    return bcr_u8(r, &out->hfa_count) &&
           bcr_u8(r, &out->sysv_eb[0]) &&
           bcr_u8(r, &out->sysv_eb[1]) &&
           bcr_u8(r, &out->rv_fp_cnt) &&
           bcr_u8(r, &out->rv_int_cnt) &&
           bcr_u8(r, &out->rv_fp_sz[0]) &&
           bcr_u8(r, &out->rv_fp_sz[1]) &&
           bcr_u8(r, &out->rv_int_sz) &&
           bcr_uleb(r, &out->rv_fp_off[0]) &&
           bcr_uleb(r, &out->rv_fp_off[1]) &&
           bcr_uleb(r, &out->rv_int_off) &&
           bcr_uleb(r, &out->size) &&
           bcr_uleb(r, &out->align);
}

static bool bc_dec_err(ZeusDiagList *diags, const char *msg) {
    if (diags != NULL) {
        ZeusSourceLoc loc = {"<lto-ir>", 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "corrupt LTO IR payload: %s", msg);
    }
    return false;
}

static bool bcr_data_list(BcReader *r, const ZeusTarget *target,
                          const ZeusStr *strs, uint32_t str_count,
                          ZeusArena *arena, ZeusIrData **out_head, ZeusIrData **out_tail,
                          uint32_t *out_count, ZeusDiagList *diags) {
    uint32_t count = 0u;
    if (!bcr_uleb(r, &count) || count > BC_MAX_DATA_ITEMS) {
        return bc_dec_err(diags, "invalid data item count");
    }
    uint64_t total_bytes = 0u;
    uint32_t total_relocs = 0u;
    for (uint32_t i = 0u; i < count; i++) {
        uint32_t name_idx = 0u, dlen = 0u, align = 0u;
        uint8_t fl = 0u;
        if (!bcr_uleb(r, &name_idx) || name_idx == 0u || name_idx >= str_count ||
            !bcr_uleb(r, &dlen) || !bcr_uleb(r, &align) || !bcr_u8(r, &fl)) {
            return bc_dec_err(diags, "truncated data record header");
        }
        if (dlen > BC_MAX_DATA_BYTES || total_bytes + dlen > BC_MAX_DATA_BYTES) {
            return bc_dec_err(diags, "data payload exceeds limit");
        }
        ZeusIrData *d = ZEUS_ARENA_NEW(arena, ZeusIrData);
        d->name = strs[name_idx];
        d->len = dlen;
        d->align = align;
        d->is_static = (fl & 1u) != 0u;
        d->is_defined = (fl & 2u) != 0u;
        d->is_rodata = (fl & 4u) != 0u;
        d->is_weak = (fl & 8u) != 0u;
        d->is_tls = (fl & 16u) != 0u;
        d->visibility = (uint8_t)((fl >> 6) & 3u);
        if ((fl & 32u) != 0u) {
            if (r->len - r->pos < dlen) {
                return bc_dec_err(diags, "truncated data bytes");
            }
            if (dlen > 0u) {
                uint8_t *copy = (uint8_t *)zeus_arena_alloc(arena, dlen);
                memcpy(copy, r->data + r->pos, dlen);
                r->pos += dlen;
                d->bytes = copy;
                total_bytes += dlen;
            }
        }
        uint32_t rcnt = 0u;
        if (!bcr_uleb(r, &rcnt) || rcnt > BC_MAX_RELOCS ||
            total_relocs + rcnt > BC_MAX_RELOCS) {
            return bc_dec_err(diags, "invalid data reloc count");
        }
        total_relocs += rcnt;
        ZeusIrDataReloc *rtail = NULL;
        for (uint32_t ri = 0u; ri < rcnt; ri++) {
            uint64_t off = 0u, add_u = 0u;
            uint32_t sidx = 0u;
            if (!bcr_le64(r, &off) || !bcr_uleb(r, &sidx) || sidx == 0u || sidx >= str_count ||
                !bcr_le64(r, &add_u)) {
                return bc_dec_err(diags, "truncated data reloc");
            }
            if (off > (uint64_t)d->len ||
                (d->is_defined && ((uint64_t)d->len - off) < (uint64_t)target->ptr_size)) {
                return bc_dec_err(diags, "data reloc offset out of bounds");
            }
            ZeusIrDataReloc *rel = ZEUS_ARENA_NEW(arena, ZeusIrDataReloc);
            rel->offset = off;
            rel->sym = strs[sidx];
            rel->addend = (int64_t)add_u;
            if (rtail == NULL) { d->relocs = rel; }
            else { rtail->next = rel; }
            rtail = rel;
        }
        if (*out_tail == NULL) { *out_head = d; }
        else { (*out_tail)->next = d; }
        *out_tail = d;
        (*out_count)++;
    }
    return true;
}

bool zeus_ir_bc_decode(const uint8_t *data, size_t len, const ZeusTarget *target,
                      ZeusArena *arena, ZeusInterner *interner,
                      ZeusDiagList *diags, ZeusIrModule *out_mod) {
    if (data == NULL || target == NULL || arena == NULL || interner == NULL || out_mod == NULL) {
        return false;
    }
    memset(out_mod, 0, sizeof(*out_mod));
    out_mod->target = target;
    out_mod->interner = interner;

    if (len < 28u) {
        return bc_dec_err(diags, "header shorter than 28 bytes");
    }
    if (data[0] != (uint8_t)ZEUS_IR_BC_MAGIC0 || data[1] != (uint8_t)ZEUS_IR_BC_MAGIC1 ||
        data[2] != (uint8_t)ZEUS_IR_BC_MAGIC2 || data[3] != (uint8_t)ZEUS_IR_BC_MAGIC3) {
        return bc_dec_err(diags, "bad magic (expected ZIR1)");
    }
    uint32_t version = zeus_read_le32(data + 4u);
    if (version != ZEUS_IR_BC_VERSION) {
        return bc_dec_err(diags, "unsupported IR bitcode version");
    }
    if ((ZeusArch)data[8] != target->arch || (ZeusAbiKind)data[9] != target->abi ||
        data[10] != (uint8_t)target->ptr_size) {
        return bc_dec_err(diags, "target architecture/ABI mismatch in LTO IR");
    }
    out_mod->emit_debug_info = (data[11] & 1u) != 0u;
    out_mod->target_features = zeus_read_le32(data + 12u);
    uint32_t payload_len = zeus_read_le32(data + 16u);
    uint32_t expected_crc = zeus_read_le32(data + 20u);
    uint32_t str_count = zeus_read_le32(data + 24u);

    if ((size_t)payload_len != len - 28u) {
        return bc_dec_err(diags, "payload length mismatch");
    }
    uint32_t actual_crc = bc_crc32_update(0u, data, 20u);
    actual_crc = bc_crc32_update(actual_crc, data + 24u, 4u);
    if (payload_len > 0u) {
        actual_crc = bc_crc32_update(actual_crc, data + 28u, payload_len);
    }
    if (actual_crc != expected_crc) {
        return bc_dec_err(diags, "CRC32 checksum mismatch");
    }
    if (str_count == 0u || str_count > BC_MAX_STRINGS) {
        return bc_dec_err(diags, "invalid string table count");
    }

    BcReader r = { data + 28u, payload_len, 0u };
    ZeusStr *strs = (ZeusStr *)calloc(str_count, sizeof(ZeusStr));
    if (strs == NULL) { return false; }

    bool ok = false;
    for (uint32_t si = 1u; si < str_count; si++) {
        uint32_t slen = 0u;
        if (!bcr_uleb(&r, &slen) || slen > r.len - r.pos) {
            (void)bc_dec_err(diags, "truncated string table entry");
            goto done;
        }
        strs[si] = zeus_intern_n(interner, (const char *)(r.data + r.pos), slen);
        r.pos += slen;
    }

    uint32_t src_idx = 0u;
    if (!bcr_uleb(&r, &src_idx) || src_idx >= str_count) {
        (void)bc_dec_err(diags, "invalid source filename index");
        goto done;
    }
    out_mod->src_filename = strs[src_idx].ptr;

    if (!bcr_data_list(&r, target, strs, str_count, arena,
                       &out_mod->rodata, &out_mod->rodata_tail, &out_mod->rodata_count, diags) ||
        !bcr_data_list(&r, target, strs, str_count, arena,
                       &out_mod->globals, &out_mod->globals_tail, &out_mod->global_count, diags)) {
        goto done;
    }

    uint32_t func_count = 0u;
    if (!bcr_uleb(&r, &func_count) || func_count > BC_MAX_FUNCS) {
        (void)bc_dec_err(diags, "invalid function count");
        goto done;
    }
    for (uint32_t fi = 0u; fi < func_count; fi++) {
        uint32_t name_idx = 0u, wexp = 0u, wimod = 0u, winame = 0u;
        uint8_t ret_ty = 0u;
        uint16_t fl = 0u;
        ZeusAbiType ret_abi;
        uint32_t ctor_p = 0u, dtor_p = 0u, src_line = 0u, pcnt = 0u;
        if (!bcr_uleb(&r, &name_idx) || name_idx == 0u || name_idx >= str_count ||
            !bcr_u8(&r, &ret_ty) || ret_ty > IR_V4F64 ||
            !bcr_abi(&r, &ret_abi) ||
            !bcr_le16(&r, &fl) ||
            !bcr_uleb(&r, &ctor_p) || !bcr_uleb(&r, &dtor_p) || !bcr_uleb(&r, &src_line) ||
            !bcr_uleb(&r, &wexp) || wexp >= str_count ||
            !bcr_uleb(&r, &wimod) || wimod >= str_count ||
            !bcr_uleb(&r, &winame) || winame >= str_count ||
            !bcr_uleb(&r, &pcnt) || pcnt > BC_MAX_PARAMS) {
            (void)bc_dec_err(diags, "invalid function header");
            goto done;
        }
        ZeusIrFunc *fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
        fn->name = strs[name_idx];
        fn->ret_type = (ZeusIrType)ret_ty;
        fn->ret_abi = ret_abi;
        fn->is_static = (fl & 1u) != 0u;
        fn->is_defined = (fl & 2u) != 0u;
        fn->is_variadic = (fl & 4u) != 0u;
        fn->is_weak = (fl & 8u) != 0u;
        fn->is_noinline = (fl & 16u) != 0u;
        fn->is_constructor = (fl & 32u) != 0u;
        fn->is_destructor = (fl & 64u) != 0u;
        fn->has_indirect_br = (fl & 128u) != 0u;
        fn->has_dyn_alloca = (fl & 256u) != 0u;
        fn->visibility = (uint8_t)((fl >> 9) & 3u);
        fn->ctor_priority = ctor_p;
        fn->dtor_priority = dtor_p;
        fn->src_line = src_line;
        fn->wasm_export_name = strs[wexp];
        fn->wasm_import_module = strs[wimod];
        fn->wasm_import_name = strs[winame];
        fn->param_count = pcnt;
        if (pcnt > 0u) {
            fn->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusIrType, pcnt);
            fn->param_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, pcnt);
            for (uint32_t pi = 0u; pi < pcnt; pi++) {
                uint8_t pt = 0u;
                if (!bcr_u8(&r, &pt) || pt > IR_V4F64 || !bcr_abi(&r, &fn->param_abis[pi])) {
                    (void)bc_dec_err(diags, "invalid function param");
                    goto done;
                }
                fn->param_types[pi] = (ZeusIrType)pt;
            }
        }

        if (out_mod->funcs_tail == NULL) { out_mod->funcs = fn; }
        else { out_mod->funcs_tail->next = fn; }
        out_mod->funcs_tail = fn;
        out_mod->func_count++;

        if (!fn->is_defined) { continue; }

        uint32_t nbb = 0u, ninst = 0u, nap = 0u;
        if (!bcr_uleb(&r, &nbb) || nbb > BC_MAX_BLOCKS ||
            !bcr_uleb(&r, &ninst) || ninst > BC_MAX_INSTS ||
            !bcr_uleb(&r, &nap) || nap > BC_MAX_ARG_POOL) {
            (void)bc_dec_err(diags, "invalid function body counts");
            goto done;
        }
        if (nap > 0u) {
            fn->arg_pool = (uint32_t *)malloc(sizeof(uint32_t) * nap);
            if (fn->arg_pool == NULL) { goto done; }
            fn->arg_pool_cap = nap;
            fn->arg_pool_count = nap;
            for (uint32_t i = 0u; i < nap; i++) {
                if (!bcr_uleb(&r, &fn->arg_pool[i])) {
                    (void)bc_dec_err(diags, "truncated arg_pool");
                    goto done;
                }
            }
        }
        if (nbb > 0u) {
            fn->blocks = (ZeusIrBlock *)calloc(nbb, sizeof(ZeusIrBlock));
            if (fn->blocks == NULL) { goto done; }
            fn->block_cap = nbb;
            fn->block_count = nbb;
            for (uint32_t bi = 0u; bi < nbb; bi++) {
                uint32_t asym = 0u;
                fn->blocks[bi].id = bi;
                if (!bcr_le32(&r, &fn->blocks[bi].first_inst) ||
                    !bcr_le32(&r, &fn->blocks[bi].last_inst) ||
                    !bcr_uleb(&r, &asym) || asym >= str_count) {
                    (void)bc_dec_err(diags, "truncated block entry");
                    goto done;
                }
                fn->blocks[bi].addr_sym = strs[asym];
                if ((fn->blocks[bi].first_inst != ZEUS_IR_NONE && fn->blocks[bi].first_inst >= ninst) ||
                    (fn->blocks[bi].last_inst != ZEUS_IR_NONE && fn->blocks[bi].last_inst >= ninst)) {
                    (void)bc_dec_err(diags, "block instruction link OOB");
                    goto done;
                }
            }
        }
        if (ninst > 0u) {
            fn->insts = (ZeusIrInst *)calloc(ninst, sizeof(ZeusIrInst));
            if (fn->insts == NULL) { goto done; }
            fn->inst_cap = ninst;
            fn->inst_count = ninst;
            for (uint32_t ii = 0u; ii < ninst; ii++) {
                ZeusIrInst *ins = &fn->insts[ii];
                uint8_t ifl = 0u;
                ins->id = ii;
                if (!bcr_u8(&r, &ins->op) || ins->op > IR_TRAP ||
                    !bcr_u8(&r, &ins->type) || ins->type > IR_V4F64 ||
                    !bcr_u8(&r, &ins->cmp) || ins->cmp > IR_CMP_UGE ||
                    !bcr_u8(&r, &ifl) ||
                    !bcr_le32(&r, &ins->block_id) ||
                    !bcr_le32(&r, &ins->prev_inst) ||
                    !bcr_le32(&r, &ins->next_inst) ||
                    !bcr_le32(&r, &ins->a) ||
                    !bcr_le32(&r, &ins->b) ||
                    !bcr_le32(&r, &ins->c) ||
                    !bcr_uleb(&r, &ins->arg_start) ||
                    !bcr_uleb(&r, &ins->arg_count)) {
                    (void)bc_dec_err(diags, "truncated/invalid instruction");
                    goto done;
                }
                ins->is_volatile = (ifl & 1u) != 0u;
                if ((ins->block_id != ZEUS_IR_NONE && ins->block_id >= nbb) ||
                    (ins->prev_inst != ZEUS_IR_NONE && ins->prev_inst >= ninst) ||
                    (ins->next_inst != ZEUS_IR_NONE && ins->next_inst >= ninst)) {
                    (void)bc_dec_err(diags, "instruction link OOB");
                    goto done;
                }
                if (ins->op != IR_BLOCK_ADDR &&
                    ((uint64_t)ins->arg_start + (uint64_t)ins->arg_count > (uint64_t)nap)) {
                    (void)bc_dec_err(diags, "instruction arg_pool slice OOB");
                    goto done;
                }
                if ((ifl & 2u) != 0u) {
                    uint32_t sidx = 0u;
                    if (!bcr_uleb(&r, &sidx) || sidx >= str_count) {
                        (void)bc_dec_err(diags, "invalid symbol index");
                        goto done;
                    }
                    ins->sym = strs[sidx];
                } else if ((ifl & 8u) != 0u) {
                    uint64_t bits = 0u;
                    if (!bcr_le64(&r, &bits)) {
                        (void)bc_dec_err(diags, "truncated immediate");
                        goto done;
                    }
                    if (ins->op == IR_CONST_F) {
                        memcpy(&ins->imm_f64, &bits, sizeof(ins->imm_f64));
                        ins->imm_u64 = (ins->type == IR_F32)
                                           ? (uint64_t)zeus_f32_to_u32((float)ins->imm_f64)
                                           : bits;
                    } else {
                        ins->imm_u64 = bits;
                    }
                }
                if ((ifl & 4u) != 0u) {
                    if (ins->op != IR_CALL) {
                        (void)bc_dec_err(diags, "call metadata on non-CALL inst");
                        goto done;
                    }
                    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
                    uint8_t cfl = 0u;
                    if (!bcr_abi(&r, &ci->ret_abi) ||
                        !bcr_uleb(&r, &ci->fixed_arg_count) ||
                        !bcr_u8(&r, &cfl)) {
                        (void)bc_dec_err(diags, "truncated call metadata");
                        goto done;
                    }
                    ci->is_variadic = (cfl & 1u) != 0u;
                    if ((cfl & 2u) != 0u && ins->arg_count > 0u) {
                        ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, ins->arg_count);
                        for (uint32_t ai = 0u; ai < ins->arg_count; ai++) {
                            if (!bcr_abi(&r, &ci->arg_abis[ai])) {
                                (void)bc_dec_err(diags, "truncated call arg ABI");
                                goto done;
                            }
                        }
                    }
                    ins->call = ci;
                } else if (ins->op == IR_CALL) {
                    (void)bc_dec_err(diags, "missing call metadata on IR_CALL");
                    goto done;
                }
            }

            /* Validate block linked lists are acyclic and consistent before zeus_ir_verify */
            for (uint32_t bi = 0u; bi < nbb; bi++) {
                uint32_t steps = 0u;
                uint32_t prev = ZEUS_IR_NONE;
                for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    if (steps++ > ninst || fn->insts[cur].block_id != bi ||
                        fn->insts[cur].prev_inst != prev) {
                        (void)bc_dec_err(diags, "corrupt block instruction chain");
                        goto done;
                    }
                    prev = cur;
                }
                if (prev != fn->blocks[bi].last_inst) {
                    (void)bc_dec_err(diags, "block last_inst mismatch");
                    goto done;
                }
            }
        }
    }

    if (r.pos != r.len) {
        (void)bc_dec_err(diags, "trailing garbage bytes in LTO IR payload");
        goto done;
    }

    if (!zeus_ir_verify(out_mod, diags)) {
        goto done;
    }
    ok = true;

done:
    free(strs);
    if (!ok) {
        zeus_ir_module_free(out_mod);
        memset(out_mod, 0, sizeof(*out_mod));
    }
    return ok;
}
