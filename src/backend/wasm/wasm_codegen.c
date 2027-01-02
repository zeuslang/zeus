#include "backend/wasm/wasm_codegen.h"
#include "core/buf.h"
#include "core/zeus_core.h"
#include "emit/dwarf.h"
#include "zeus.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * WebAssembly 1.0 Binary Encoding Constants
 * ========================================================================= */

#define WASM_TYPE_I32     0x7fu
#define WASM_TYPE_I64     0x7eu
#define WASM_TYPE_F32     0x7du
#define WASM_TYPE_F64     0x7cu
#define WASM_TYPE_V128    0x7bu
#define WASM_TYPE_FUNCREF 0x70u
#define WASM_TYPE_VOID    0x40u

#define WASM_SEC_CUSTOM   0u
#define WASM_SEC_TYPE     1u
#define WASM_SEC_IMPORT   2u
#define WASM_SEC_FUNCTION 3u
#define WASM_SEC_TABLE    4u
#define WASM_SEC_MEMORY   5u
#define WASM_SEC_GLOBAL   6u
#define WASM_SEC_EXPORT   7u
#define WASM_SEC_ELEMENT  9u
#define WASM_SEC_CODE     10u
#define WASM_SEC_DATA     11u
#define WASM_SEC_TAG      13u

#define WASM_OP_UNREACHABLE   0x00u
#define WASM_OP_NOP           0x01u
#define WASM_OP_BLOCK         0x02u
#define WASM_OP_LOOP          0x03u
#define WASM_OP_IF            0x04u
#define WASM_OP_ELSE          0x05u
#define WASM_OP_THROW         0x08u
#define WASM_OP_END           0x0bu
#define WASM_OP_BR            0x0cu
#define WASM_OP_BR_IF         0x0du
#define WASM_OP_BR_TABLE      0x0eu
#define WASM_OP_RETURN        0x0fu
#define WASM_OP_CALL          0x10u
#define WASM_OP_CALL_INDIRECT 0x11u
#define WASM_OP_DROP          0x1au
#define WASM_OP_SELECT        0x1bu
#define WASM_OP_TRY_TABLE     0x1fu
#define WASM_OP_LOCAL_GET     0x20u
#define WASM_OP_LOCAL_SET     0x21u
#define WASM_OP_LOCAL_TEE     0x22u
#define WASM_OP_GLOBAL_GET    0x23u
#define WASM_OP_GLOBAL_SET    0x24u

#define WASM_OP_I32_LOAD      0x28u
#define WASM_OP_I64_LOAD      0x29u
#define WASM_OP_F32_LOAD      0x2au
#define WASM_OP_F64_LOAD      0x2bu
#define WASM_OP_I32_LOAD8_S   0x2cu
#define WASM_OP_I32_LOAD8_U   0x2du
#define WASM_OP_I32_LOAD16_S  0x2eu
#define WASM_OP_I32_LOAD16_U  0x2fu
#define WASM_OP_I64_LOAD32_S  0x34u
#define WASM_OP_I64_LOAD32_U  0x35u
#define WASM_OP_I32_STORE     0x36u
#define WASM_OP_I64_STORE     0x37u
#define WASM_OP_F32_STORE     0x38u
#define WASM_OP_F64_STORE     0x39u
#define WASM_OP_I32_STORE8    0x3au
#define WASM_OP_I32_STORE16   0x3bu
#define WASM_OP_MEMORY_SIZE   0x3fu
#define WASM_OP_MEMORY_GROW   0x40u

#define WASM_OP_I32_CONST     0x41u
#define WASM_OP_I64_CONST     0x42u
#define WASM_OP_F32_CONST     0x43u
#define WASM_OP_F64_CONST     0x44u

#define WASM_OP_I32_EQZ       0x45u
#define WASM_OP_I32_EQ        0x46u
#define WASM_OP_I32_NE        0x47u
#define WASM_OP_I32_LT_S      0x48u
#define WASM_OP_I32_LT_U      0x49u
#define WASM_OP_I32_GT_S      0x4au
#define WASM_OP_I32_GT_U      0x4bu
#define WASM_OP_I32_LE_S      0x4cu
#define WASM_OP_I32_LE_U      0x4du
#define WASM_OP_I32_GE_S      0x4eu
#define WASM_OP_I32_GE_U      0x4fu

#define WASM_OP_I64_EQZ       0x50u
#define WASM_OP_I64_EQ        0x51u
#define WASM_OP_I64_NE        0x52u
#define WASM_OP_I64_LT_S      0x53u
#define WASM_OP_I64_LT_U      0x54u
#define WASM_OP_I64_GT_S      0x55u
#define WASM_OP_I64_GT_U      0x56u
#define WASM_OP_I64_LE_S      0x57u
#define WASM_OP_I64_LE_U      0x58u
#define WASM_OP_I64_GE_S      0x59u
#define WASM_OP_I64_GE_U      0x5au

#define WASM_OP_F32_EQ        0x5bu
#define WASM_OP_F32_NE        0x5cu
#define WASM_OP_F32_LT        0x5du
#define WASM_OP_F32_GT        0x5eu
#define WASM_OP_F32_LE        0x5fu
#define WASM_OP_F32_GE        0x60u

#define WASM_OP_F64_EQ        0x61u
#define WASM_OP_F64_NE        0x62u
#define WASM_OP_F64_LT        0x63u
#define WASM_OP_F64_GT        0x64u
#define WASM_OP_F64_LE        0x65u
#define WASM_OP_F64_GE        0x66u

#define WASM_OP_I32_CLZ       0x67u
#define WASM_OP_I32_CTZ       0x68u
#define WASM_OP_I32_POPCNT    0x69u
#define WASM_OP_I32_ADD       0x6au
#define WASM_OP_I32_SUB       0x6bu
#define WASM_OP_I32_MUL       0x6cu
#define WASM_OP_I32_DIV_S     0x6du
#define WASM_OP_I32_DIV_U     0x6eu
#define WASM_OP_I32_REM_S     0x6fu
#define WASM_OP_I32_REM_U     0x70u
#define WASM_OP_I32_AND       0x71u
#define WASM_OP_I32_OR        0x72u
#define WASM_OP_I32_XOR       0x73u
#define WASM_OP_I32_SHL       0x74u
#define WASM_OP_I32_SHR_S     0x75u
#define WASM_OP_I32_SHR_U     0x76u
#define WASM_OP_I32_ROTR      0x78u

#define WASM_OP_I64_CLZ       0x79u
#define WASM_OP_I64_CTZ       0x7au
#define WASM_OP_I64_POPCNT    0x7bu
#define WASM_OP_I64_ADD       0x7cu
#define WASM_OP_I64_SUB       0x7du
#define WASM_OP_I64_MUL       0x7eu
#define WASM_OP_I64_DIV_S     0x7fu
#define WASM_OP_I64_DIV_U     0x80u
#define WASM_OP_I64_REM_S     0x81u
#define WASM_OP_I64_REM_U     0x82u
#define WASM_OP_I64_AND       0x83u
#define WASM_OP_I64_OR        0x84u
#define WASM_OP_I64_XOR       0x85u
#define WASM_OP_I64_SHL       0x86u
#define WASM_OP_I64_SHR_S     0x87u
#define WASM_OP_I64_SHR_U     0x88u
#define WASM_OP_I64_ROTR      0x8au

#define WASM_OP_F32_ABS       0x8bu
#define WASM_OP_F32_NEG       0x8cu
#define WASM_OP_F32_SQRT      0x91u
#define WASM_OP_F32_ADD       0x92u
#define WASM_OP_F32_SUB       0x93u
#define WASM_OP_F32_MUL       0x94u
#define WASM_OP_F32_DIV       0x95u
#define WASM_OP_F32_MIN       0x96u
#define WASM_OP_F32_MAX       0x97u

#define WASM_OP_F64_ABS       0x99u
#define WASM_OP_F64_NEG       0x9au
#define WASM_OP_F64_SQRT      0x9fu
#define WASM_OP_F64_ADD       0xa0u
#define WASM_OP_F64_SUB       0xa1u
#define WASM_OP_F64_MUL       0xa2u
#define WASM_OP_F64_DIV       0xa3u
#define WASM_OP_F64_MIN       0xa4u
#define WASM_OP_F64_MAX       0xa5u

#define WASM_OP_I32_WRAP_I64        0xa7u
#define WASM_OP_I32_TRUNC_F32_S     0xa8u
#define WASM_OP_I32_TRUNC_F32_U     0xa9u
#define WASM_OP_I32_TRUNC_F64_S     0xaau
#define WASM_OP_I32_TRUNC_F64_U     0xabu
#define WASM_OP_I64_EXTEND_I32_S    0xacu
#define WASM_OP_I64_EXTEND_I32_U    0xadu
#define WASM_OP_I64_TRUNC_F32_S     0xaeu
#define WASM_OP_I64_TRUNC_F32_U     0xafu
#define WASM_OP_I64_TRUNC_F64_S     0xb0u
#define WASM_OP_I64_TRUNC_F64_U     0xb1u
#define WASM_OP_F32_CONVERT_I32_S   0xb2u
#define WASM_OP_F32_CONVERT_I32_U   0xb3u
#define WASM_OP_F32_CONVERT_I64_S   0xb4u
#define WASM_OP_F32_CONVERT_I64_U   0xb5u
#define WASM_OP_F32_DEMOTE_F64      0xb6u
#define WASM_OP_F64_CONVERT_I32_S   0xb7u
#define WASM_OP_F64_CONVERT_I32_U   0xb8u
#define WASM_OP_F64_CONVERT_I64_S   0xb9u
#define WASM_OP_F64_CONVERT_I64_U   0xbau
#define WASM_OP_F64_PROMOTE_F32     0xbbu

#define WASM_DATA_BASE       1024u
#define WASM_STACK_BYTES     (1024u * 1024u) /* 1 MiB shadow stack */

/* =========================================================================
 * LEB128 & WASM Encoding Helpers
 * ========================================================================= */

static bool push_uleb(ZeusBuf *b, uint32_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0u) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
    } while (v != 0u);
    return true;
}

static bool push_uleb64(ZeusBuf *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0u) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
    } while (v != 0u);
    return true;
}

static bool push_sleb32(ZeusBuf *b, int32_t v) {
    for (;;) {
        uint8_t byte = (uint8_t)((uint32_t)v & 0x7fu);
        v >>= 7;
        bool done = (v == 0 && (byte & 0x40u) == 0u) ||
                    (v == -1 && (byte & 0x40u) != 0u);
        if (!done) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
        if (done) { break; }
    }
    return true;
}

static bool push_sleb64(ZeusBuf *b, int64_t v) {
    for (;;) {
        uint8_t byte = (uint8_t)((uint64_t)v & 0x7fu);
        v >>= 7;
        bool done = (v == 0 && (byte & 0x40u) == 0u) ||
                    (v == -1 && (byte & 0x40u) != 0u);
        if (!done) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
        if (done) { break; }
    }
    return true;
}

static bool push_wasm_str(ZeusBuf *b, const char *s) {
    size_t n = strlen(s);
    return push_uleb(b, (uint32_t)n) && zeus_buf_push_bytes(b, s, n);
}

static bool push_section(ZeusBuf *out, uint8_t sec_id, const ZeusBuf *payload) {
    return zeus_buf_push_u8(out, sec_id) &&
           push_uleb(out, (uint32_t)payload->len) &&
           (payload->len == 0u || zeus_buf_push_bytes(out, payload->data, payload->len));
}

static bool wasm_ty_is_i64(ZeusIrType ty, bool ptr64) {
    return ty == IR_I64 || (ptr64 && ty == IR_PTR);
}

static uint8_t ir_to_wasm_valtype(ZeusIrType ty, bool ptr64) {
    switch (ty) {
        case IR_I64: return WASM_TYPE_I64;
        case IR_PTR: return ptr64 ? WASM_TYPE_I64 : WASM_TYPE_I32;
        case IR_F32: return WASM_TYPE_F32;
        case IR_F64: return WASM_TYPE_F64;
        case IR_V16I8:
        case IR_V8I16:
        case IR_V4I32:
        case IR_V2I64:
        case IR_V4F32:
        case IR_V2F64: return WASM_TYPE_V128;
        default:     return WASM_TYPE_I32; /* I8, I16, I32 */
    }
}

static uint32_t align_u32(uint32_t v, uint32_t al) {
    if (al <= 1u) { return v; }
    uint32_t m = al - 1u;
    return (v + m) & ~m;
}

/* =========================================================================
 * Module-Level Tables (Types, Functions, Imports, Data Symbols)
 * ========================================================================= */

typedef struct WasmSig {
    uint8_t *params;
    uint32_t param_count;
    uint8_t ret;  /* WASM_TYPE_VOID if no return */
    uint8_t ret2; /* Optional 2nd return value (for multi-value catch blocks) */
} WasmSig;

typedef struct WasmFuncInfo {
    const char *name;
    const ZeusIrFunc *ir_fn; /* NULL if imported */
    uint32_t wasm_idx;      /* global WASM func index (imports first, then defined) */
    uint32_t type_idx;
    uint32_t table_slot;    /* 1-based slot in funcref table for call_indirect (0 if none) */
    bool is_import;
    bool has_sret;
    bool is_variadic;
    bool is_static;
    const char *import_mod;
    const char *import_name;
    const char *export_name;
    ZeusBuf body;
    /* Debug metadata (populated only when out_obj->emit_debug_info is true) */
    uint32_t locals_hdr_len;
    uint32_t last_src_line;
    uint32_t *line_offs;
    uint32_t *line_nums;
    uint32_t line_count;
    uint32_t line_cap;
    uint32_t dbg_var_start;
    uint32_t dbg_var_count;
    const char **local_names;
    uint32_t local_name_cap;
} WasmFuncInfo;

typedef struct WasmDataSym {
    const char *name;
    uint64_t addr; /* linear memory address */
} WasmDataSym;

typedef struct WasmMod {
    const ZeusIrModule *ir;
    ZeusDiagList *diags;
    ZeusObjImage *out_obj;
    bool emit_debug;
    bool is64;
    uint8_t ptr_vt;
    bool use_wasi_p2;

    WasmSig *sigs;
    uint32_t sig_count;
    uint32_t sig_cap;

    WasmFuncInfo *funcs; /* ordered: [0..import_count-1] imports, [import_count..func_count-1] defined */
    uint32_t func_count;
    uint32_t import_count;
    uint32_t *func_ht;     /* open-addressing hash table: slot -> func_idx + 1 (0=empty) */
    uint32_t func_ht_mask;

    WasmDataSym *data_syms;
    uint32_t data_sym_count;
    uint32_t data_sym_cap;
    uint32_t *data_ht;     /* open-addressing hash table: slot -> data_sym_idx + 1 (0=empty) */
    uint32_t data_ht_mask;

    ZeusBuf data_seg;
    uint64_t data_end;
    uint64_t stack_top;
    uint64_t mem_pages;
    bool use_threads;
    bool import_mem;
    bool use_eh;
    uint32_t eh_tag_type_idx;
    uint32_t eh_catch_type_idx;
} WasmMod;

static void wasm_err(ZeusDiagList *diags, const char *msg) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
}

static uint32_t intern_sig2(WasmMod *wm, const uint8_t *params, uint32_t nparams,
                            uint8_t ret, uint8_t ret2) {
    for (uint32_t i = 0u; i < wm->sig_count; i++) {
        if (wm->sigs[i].param_count == nparams && wm->sigs[i].ret == ret &&
            wm->sigs[i].ret2 == ret2 &&
            (nparams == 0u || memcmp(wm->sigs[i].params, params, nparams) == 0)) {
            return i;
        }
    }
    if (wm->sig_count >= wm->sig_cap) {
        uint32_t nc = wm->sig_cap != 0u ? wm->sig_cap * 2u : 16u;
        WasmSig *ns = (WasmSig *)realloc(wm->sigs, (size_t)nc * sizeof(WasmSig));
        if (ns == NULL) { return UINT32_MAX; }
        wm->sigs = ns;
        wm->sig_cap = nc;
    }
    uint32_t idx = wm->sig_count++;
    wm->sigs[idx].param_count = nparams;
    wm->sigs[idx].ret = ret;
    wm->sigs[idx].ret2 = ret2;
    if (nparams > 0u) {
        wm->sigs[idx].params = (uint8_t *)malloc(nparams);
        if (wm->sigs[idx].params == NULL) { return UINT32_MAX; }
        memcpy(wm->sigs[idx].params, params, nparams);
    } else {
        wm->sigs[idx].params = NULL;
    }
    return idx;
}

static uint32_t intern_sig(WasmMod *wm, const uint8_t *params, uint32_t nparams, uint8_t ret) {
    return intern_sig2(wm, params, nparams, ret, WASM_TYPE_VOID);
}

static uint32_t wasm_str_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p != 0u; p++) {
        h ^= (uint32_t)*p;
        h *= 16777619u;
    }
    return h;
}

static bool wasm_rebuild_func_ht(WasmMod *wm) {
    free(wm->func_ht);
    wm->func_ht = NULL;
    wm->func_ht_mask = 0u;
    uint32_t cap = 64u;
    while (cap < wm->func_count * 2u) { cap *= 2u; }
    wm->func_ht = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (wm->func_ht == NULL) { return false; }
    wm->func_ht_mask = cap - 1u;
    for (uint32_t i = 0u; i < wm->func_count; i++) {
        uint32_t slot = wasm_str_hash(wm->funcs[i].name) & wm->func_ht_mask;
        while (wm->func_ht[slot] != 0u) {
            slot = (slot + 1u) & wm->func_ht_mask;
        }
        wm->func_ht[slot] = i + 1u;
    }
    return true;
}

static bool wasm_rebuild_data_ht(WasmMod *wm, uint32_t min_cap) {
    uint32_t cap = 64u;
    while (cap < min_cap) { cap *= 2u; }
    uint32_t *nt = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (nt == NULL) { return false; }
    uint32_t mask = cap - 1u;
    for (uint32_t i = 0u; i < wm->data_sym_count; i++) {
        uint32_t slot = wasm_str_hash(wm->data_syms[i].name) & mask;
        while (nt[slot] != 0u) { slot = (slot + 1u) & mask; }
        nt[slot] = i + 1u;
    }
    free(wm->data_ht);
    wm->data_ht = nt;
    wm->data_ht_mask = mask;
    return true;
}

static WasmFuncInfo *find_wasm_func_mut(WasmMod *wm, const char *name) {
    if (wm->func_ht != NULL) {
        uint32_t slot = wasm_str_hash(name) & wm->func_ht_mask;
        while (wm->func_ht[slot] != 0u) {
            WasmFuncInfo *fi = &wm->funcs[wm->func_ht[slot] - 1u];
            if (strcmp(fi->name, name) == 0) { return fi; }
            slot = (slot + 1u) & wm->func_ht_mask;
        }
        return NULL;
    }
    for (uint32_t i = 0u; i < wm->func_count; i++) {
        if (strcmp(wm->funcs[i].name, name) == 0) {
            return &wm->funcs[i];
        }
    }
    return NULL;
}

static const WasmFuncInfo *find_wasm_func(const WasmMod *wm, const char *name) {
    if (wm->func_ht != NULL) {
        uint32_t slot = wasm_str_hash(name) & wm->func_ht_mask;
        while (wm->func_ht[slot] != 0u) {
            const WasmFuncInfo *fi = &wm->funcs[wm->func_ht[slot] - 1u];
            if (strcmp(fi->name, name) == 0) { return fi; }
            slot = (slot + 1u) & wm->func_ht_mask;
        }
        return NULL;
    }
    for (uint32_t i = 0u; i < wm->func_count; i++) {
        if (strcmp(wm->funcs[i].name, name) == 0) {
            return &wm->funcs[i];
        }
    }
    return NULL;
}

static bool find_data_sym(const WasmMod *wm, const char *name, uint64_t *out_addr) {
    if (wm->data_ht != NULL) {
        uint32_t slot = wasm_str_hash(name) & wm->data_ht_mask;
        while (wm->data_ht[slot] != 0u) {
            const WasmDataSym *ds = &wm->data_syms[wm->data_ht[slot] - 1u];
            if (strcmp(ds->name, name) == 0) {
                *out_addr = ds->addr;
                return true;
            }
            slot = (slot + 1u) & wm->data_ht_mask;
        }
        return false;
    }
    for (uint32_t i = 0u; i < wm->data_sym_count; i++) {
        if (strcmp(wm->data_syms[i].name, name) == 0) {
            *out_addr = wm->data_syms[i].addr;
            return true;
        }
    }
    return false;
}

static bool add_data_sym(WasmMod *wm, const char *name, uint64_t addr) {
    if (wm->data_sym_count >= wm->data_sym_cap) {
        uint32_t nc = wm->data_sym_cap != 0u ? wm->data_sym_cap * 2u : 32u;
        WasmDataSym *nd = (WasmDataSym *)realloc(wm->data_syms, (size_t)nc * sizeof(WasmDataSym));
        if (nd == NULL) { return false; }
        wm->data_syms = nd;
        wm->data_sym_cap = nc;
    }
    uint32_t idx = wm->data_sym_count++;
    wm->data_syms[idx].name = name;
    wm->data_syms[idx].addr = addr;
    if (wm->data_ht == NULL || wm->data_sym_count * 2u > wm->data_ht_mask + 1u) {
        if (!wasm_rebuild_data_ht(wm, wm->data_sym_count * 2u)) { return false; }
    } else {
        uint32_t slot = wasm_str_hash(name) & wm->data_ht_mask;
        while (wm->data_ht[slot] != 0u) { slot = (slot + 1u) & wm->data_ht_mask; }
        wm->data_ht[slot] = idx + 1u;
    }
    return true;
}

static uint32_t sig_for_ir_func(WasmMod *wm, const ZeusIrFunc *fn, bool *out_sret) {
    bool sret = (fn->ret_abi.kind != ABI_SCALAR);
    if (out_sret != NULL) { *out_sret = sret; }
    uint32_t nparams = (sret ? 1u : 0u) + fn->param_count + (fn->is_variadic ? 1u : 0u);
    uint8_t pbuf[64];
    uint8_t *ps = (nparams <= 64u) ? pbuf : (uint8_t *)malloc(nparams);
    if (nparams > 64u && ps == NULL) { return UINT32_MAX; }
    uint32_t k = 0u;
    if (sret) { ps[k++] = wm->ptr_vt; }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        ps[k++] = (fn->param_abis[i].kind == ABI_SCALAR)
                      ? ir_to_wasm_valtype(fn->param_types[i], wm->is64)
                      : wm->ptr_vt;
    }
    if (fn->is_variadic) { ps[k++] = wm->ptr_vt; }
    uint8_t ret = (sret || fn->ret_type == IR_VOID) ? WASM_TYPE_VOID
                                                     : ir_to_wasm_valtype(fn->ret_type, wm->is64);
    uint32_t tidx = intern_sig(wm, ps, nparams, ret);
    if (ps != pbuf) { free(ps); }
    return tidx;
}

static uint32_t sig_for_ir_call(WasmMod *wm, const ZeusIrFunc *caller, const ZeusIrInst *ins,
                                bool *out_sret) {
    bool sret = (ins->call->ret_abi.kind != ABI_SCALAR);
    if (out_sret != NULL) { *out_sret = sret; }
    uint32_t fixed = ins->call->is_variadic ? ins->call->fixed_arg_count : ins->arg_count;
    uint32_t nparams = (sret ? 1u : 0u) + fixed + (ins->call->is_variadic ? 1u : 0u);
    uint8_t pbuf[64];
    uint8_t *ps = (nparams <= 64u) ? pbuf : (uint8_t *)malloc(nparams);
    if (nparams > 64u && ps == NULL) { return UINT32_MAX; }
    uint32_t k = 0u;
    if (sret) { ps[k++] = wm->ptr_vt; }
    for (uint32_t i = 0u; i < fixed; i++) {
        uint32_t arg_id = caller->arg_pool[ins->arg_start + i];
        ps[k++] = (ins->call->arg_abis[i].kind == ABI_SCALAR)
                      ? ir_to_wasm_valtype((ZeusIrType)caller->insts[arg_id].type, wm->is64)
                      : wm->ptr_vt;
    }
    if (ins->call->is_variadic) { ps[k++] = wm->ptr_vt; }
    uint8_t ret = (sret || ins->type == IR_VOID) ? WASM_TYPE_VOID
                                                  : ir_to_wasm_valtype((ZeusIrType)ins->type, wm->is64);
    uint32_t tidx = intern_sig(wm, ps, nparams, ret);
    if (ps != pbuf) { free(ps); }
    return tidx;
}

/* =========================================================================
 * Per-Function Codegen (Locals, Shadow Stack, Stackifier + br_table)
 * ========================================================================= */

typedef struct WasmLabel {
    uint8_t is_loop; /* 0 = forward block target, 1 = loop header, 2 = outer dispatch loop */
    uint32_t bb;
} WasmLabel;

typedef struct WasmFnGen {
    WasmMod *wm;
    const ZeusIrFunc *fn;
    WasmFuncInfo *finfo;
    ZeusBuf *code;

    uint32_t *val_local;   /* SSA inst id -> WASM local index */
    uint8_t *is_inline;    /* 1 if pure single-use same-block expr forwarded on operand stack */
    uint32_t *alloca_off;  /* IR_ALLOCA inst id -> offset from frame base */
    uint8_t *alloca_needs_local; /* 1 if IR_ALLOCA has any non-folded use */
    uint32_t frame_size;   /* shadow stack frame size (0 if no allocas/va/sret) */
    uint32_t call_va_off;  /* scratch area in frame for outgoing variadic arg packs */
    uint32_t call_va_size;

    uint32_t param_local_count;
    uint32_t extra_i32_count;
    uint32_t extra_i64_count;
    uint32_t extra_f32_count;
    uint32_t extra_f64_count;

    uint32_t loc_sret;
    uint32_t loc_va_in;
    uint32_t loc_fp;
    uint32_t loc_bb;
    uint32_t loc_tmp_ptr;
    uint32_t loc_tmp_ptr_b;
    uint32_t loc_tmp_i32;
    uint32_t loc_tmp_i32_b;
    uint32_t loc_tmp_i64;
    uint32_t loc_tmp_i64_b;
    uint32_t loc_tmp_i64_c;
    uint32_t loc_tmp_i64_d;

    bool has_backedge;
    bool use_structured_loops;
    bool has_setjmp;
    uint32_t total_targets;
    uint32_t cur_target;
    uint32_t *bb_target;
    WasmLabel *lbl_stack;
    uint32_t lbl_depth;
    uint32_t lbl_cap;
} WasmFnGen;

static bool is_wasm_setjmp_name(const char *s) {
    return s != NULL && (strcmp(s, "setjmp") == 0 || strcmp(s, "_setjmp") == 0);
}

static bool is_wasm_longjmp_name(const char *s) {
    return s != NULL && (strcmp(s, "longjmp") == 0 || strcmp(s, "_longjmp") == 0);
}

static bool is_valid_wasm_setjmp_call(const ZeusIrFunc *fn, const ZeusIrInst *ins) {
    if (ins == NULL || ins->op != IR_CALL || ins->a != ZEUS_IR_NONE ||
        !is_wasm_setjmp_name(ins->sym.ptr) || ins->arg_count != 1u ||
        ins->type != IR_I32 || ins->call == NULL) {
        return false;
    }
    uint32_t a0 = fn->arg_pool[ins->arg_start];
    return a0 < fn->inst_count && fn->insts[a0].type == IR_PTR;
}

static bool is_valid_wasm_longjmp_call(const ZeusIrFunc *fn, const ZeusIrInst *ins) {
    if (ins == NULL || ins->op != IR_CALL || ins->a != ZEUS_IR_NONE ||
        !is_wasm_longjmp_name(ins->sym.ptr) || ins->arg_count != 2u ||
        ins->call == NULL) {
        return false;
    }
    uint32_t a0 = fn->arg_pool[ins->arg_start + 0u];
    uint32_t a1 = fn->arg_pool[ins->arg_start + 1u];
    return a0 < fn->inst_count && a1 < fn->inst_count &&
           fn->insts[a0].type == IR_PTR &&
           (fn->insts[a1].type == IR_I32 || fn->insts[a1].type == IR_I16 ||
            fn->insts[a1].type == IR_I8 || fn->insts[a1].type == IR_I64);
}

static bool wasm_valid_utf8(const char *s) {
    if (s == NULL) { return false; }
    const unsigned char *p = (const unsigned char *)s;
    while (*p != 0u) {
        unsigned char c = *p++;
        if (c < 0x80u) { continue; }
        if ((c & 0xe0u) == 0xc0u) {
            unsigned char c1 = *p++;
            if ((c1 & 0xc0u) != 0x80u || c < 0xc2u) { return false; }
        } else if ((c & 0xf0u) == 0xe0u) {
            unsigned char c1 = *p++, c2 = *p++;
            if ((c1 & 0xc0u) != 0x80u || (c2 & 0xc0u) != 0x80u) { return false; }
            uint32_t cp = ((uint32_t)(c & 0x0fu) << 12) | ((uint32_t)(c1 & 0x3fu) << 6) | (uint32_t)(c2 & 0x3fu);
            if (cp < 0x800u || (cp >= 0xd800u && cp <= 0xdfffu)) { return false; }
        } else if ((c & 0xf8u) == 0xf0u) {
            unsigned char c1 = *p++, c2 = *p++, c3 = *p++;
            if ((c1 & 0xc0u) != 0x80u || (c2 & 0xc0u) != 0x80u || (c3 & 0xc0u) != 0x80u) { return false; }
            uint32_t cp = ((uint32_t)(c & 0x07u) << 18) | ((uint32_t)(c1 & 0x3fu) << 12) |
                          ((uint32_t)(c2 & 0x3fu) << 6) | (uint32_t)(c3 & 0x3fu);
            if (cp < 0x10000u || cp > 0x10ffffu) { return false; }
        } else {
            return false;
        }
    }
    return true;
}

static bool emit_op(ZeusBuf *b, uint8_t op) { return zeus_buf_push_u8(b, op); }

static bool emit_local_get(ZeusBuf *b, uint32_t idx) {
    return emit_op(b, WASM_OP_LOCAL_GET) && push_uleb(b, idx);
}

static bool emit_local_set(ZeusBuf *b, uint32_t idx) {
    return emit_op(b, WASM_OP_LOCAL_SET) && push_uleb(b, idx);
}

static bool emit_global_get(ZeusBuf *b, uint32_t idx) {
    return emit_op(b, WASM_OP_GLOBAL_GET) && push_uleb(b, idx);
}

static bool emit_global_set(ZeusBuf *b, uint32_t idx) {
    return emit_op(b, WASM_OP_GLOBAL_SET) && push_uleb(b, idx);
}

static bool emit_i32_const(ZeusBuf *b, int32_t v) {
    return emit_op(b, WASM_OP_I32_CONST) && push_sleb32(b, v);
}

static bool emit_i64_const(ZeusBuf *b, int64_t v) {
    return emit_op(b, WASM_OP_I64_CONST) && push_sleb64(b, v);
}

static bool emit_ptr_const(ZeusBuf *b, bool p64, uint64_t v) {
    return p64 ? emit_i64_const(b, (int64_t)v) : emit_i32_const(b, (int32_t)(uint32_t)v);
}

static bool emit_ptr_add(ZeusBuf *b, bool p64) {
    return emit_op(b, p64 ? WASM_OP_I64_ADD : WASM_OP_I32_ADD);
}

static bool emit_ptr_sub(ZeusBuf *b, bool p64) {
    return emit_op(b, p64 ? WASM_OP_I64_SUB : WASM_OP_I32_SUB);
}

static bool emit_ptr_and(ZeusBuf *b, bool p64) {
    return emit_op(b, p64 ? WASM_OP_I64_AND : WASM_OP_I32_AND);
}

static bool emit_ptr_eq(ZeusBuf *b, bool p64) {
    return emit_op(b, p64 ? WASM_OP_I64_EQ : WASM_OP_I32_EQ);
}

static bool emit_zero_valtype(ZeusBuf *b, uint8_t vt) {
    if (vt == WASM_TYPE_I64) { return emit_i64_const(b, 0); }
    if (vt == WASM_TYPE_F32) {
        return emit_op(b, WASM_OP_F32_CONST) && zeus_buf_push_le32(b, 0u);
    }
    if (vt == WASM_TYPE_F64) {
        return emit_op(b, WASM_OP_F64_CONST) && zeus_buf_push_le64(b, 0u);
    }
    return emit_i32_const(b, 0);
}

static bool emit_mem_op64(ZeusBuf *b, uint8_t op, uint64_t offset) {
    /* align_log2 = 0 (1-byte aligned) is universally safe for any C pointer */
    return emit_op(b, op) && push_uleb(b, 0u) && push_uleb64(b, offset);
}

static bool emit_mem_op(ZeusBuf *b, uint8_t op, uint32_t offset) {
    return emit_mem_op64(b, op, (uint64_t)offset);
}

static bool emit_ptr_load(ZeusBuf *b, bool p64, uint64_t offset) {
    return emit_mem_op64(b, p64 ? WASM_OP_I64_LOAD : WASM_OP_I32_LOAD, offset);
}

static bool emit_ptr_store(ZeusBuf *b, bool p64, uint64_t offset) {
    return emit_mem_op64(b, p64 ? WASM_OP_I64_STORE : WASM_OP_I32_STORE, offset);
}

static bool emit_sext_narrow(ZeusBuf *b, ZeusIrType ty) {
    if (ty == IR_I8) {
        return emit_i32_const(b, 24) && emit_op(b, WASM_OP_I32_SHL) &&
               emit_i32_const(b, 24) && emit_op(b, WASM_OP_I32_SHR_S);
    }
    if (ty == IR_I16) {
        return emit_i32_const(b, 16) && emit_op(b, WASM_OP_I32_SHL) &&
               emit_i32_const(b, 16) && emit_op(b, WASM_OP_I32_SHR_S);
    }
    return true;
}

static bool emit_zext_narrow(ZeusBuf *b, ZeusIrType ty) {
    if (ty == IR_I8) {
        return emit_i32_const(b, 0xff) && emit_op(b, WASM_OP_I32_AND);
    }
    if (ty == IR_I16) {
        return emit_i32_const(b, 0xffff) && emit_op(b, WASM_OP_I32_AND);
    }
    return true;
}

static bool emit_wasm_value_expr(const WasmFnGen *g, uint32_t id);

static bool emit_get_val(const WasmFnGen *g, uint32_t val_id) {
    const ZeusIrInst *ins = &g->fn->insts[val_id];
    if (ins->op == IR_CONST_I) {
        if (wasm_ty_is_i64((ZeusIrType)ins->type, g->wm->is64)) {
            return emit_i64_const(g->code, (int64_t)ins->imm_u64);
        }
        return emit_i32_const(g->code, (int32_t)(uint32_t)ins->imm_u64);
    }
    if (ins->op == IR_CONST_F) {
        if (ins->type == IR_F32) {
            float fv = (float)ins->imm_f64;
            uint32_t bits = 0u;
            memcpy(&bits, &fv, 4u);
            return emit_op(g->code, WASM_OP_F32_CONST) && zeus_buf_push_le32(g->code, bits);
        }
        uint64_t bits = 0u;
        memcpy(&bits, &ins->imm_f64, 8u);
        return emit_op(g->code, WASM_OP_F64_CONST) && zeus_buf_push_le64(g->code, bits);
    }
    if (g->is_inline != NULL && g->is_inline[val_id]) {
        return emit_wasm_value_expr(g, val_id);
    }
    return emit_local_get(g->code, g->val_local[val_id]);
}

static bool push_wasm_label(WasmFnGen *g, uint8_t is_loop, uint32_t bb) {
    if (g->lbl_depth >= g->lbl_cap) {
        uint32_t nc = g->lbl_cap != 0u ? g->lbl_cap * 2u : 64u;
        WasmLabel *nl = (WasmLabel *)realloc(g->lbl_stack, (size_t)nc * sizeof(WasmLabel));
        if (nl == NULL) { return false; }
        g->lbl_stack = nl;
        g->lbl_cap = nc;
    }
    g->lbl_stack[g->lbl_depth].is_loop = is_loop;
    g->lbl_stack[g->lbl_depth].bb = bb;
    g->lbl_depth++;
    return true;
}

static bool find_wasm_branch_depth(const WasmFnGen *g, uint32_t cur_bb, uint32_t target_bb,
                                   uint32_t *out_depth, bool *out_via_dispatch) {
    if (g->use_structured_loops) {
        uint8_t want_loop = (target_bb <= cur_bb) ? 1u : 0u;
        for (uint32_t d = 0u; d < g->lbl_depth; d++) {
            const WasmLabel *lb = &g->lbl_stack[g->lbl_depth - 1u - d];
            if (lb->is_loop == want_loop && lb->bb == target_bb) {
                *out_depth = d;
                *out_via_dispatch = false;
                return true;
            }
        }
        return false;
    }
    if (g->has_setjmp) {
        uint32_t ct = g->cur_target;
        uint32_t tt = g->bb_target[target_bb];
        if (tt > ct) {
            *out_depth = tt - ct - 1u;
            *out_via_dispatch = false;
            return true;
        }
        *out_depth = (g->total_targets - 1u - ct) + 2u; /* +2 skips try_table & block $catch */
        *out_via_dispatch = true;
        return true;
    }
    if (target_bb > cur_bb) {
        *out_depth = target_bb - cur_bb - 1u;
        *out_via_dispatch = false;
        return true;
    }
    *out_depth = (g->fn->block_count - 1u) - cur_bb;
    *out_via_dispatch = true;
    return true;
}

static bool has_wasm_phi_moves(const WasmFnGen *g, uint32_t pred_bb, uint32_t succ_bb) {
    for (uint32_t cur = g->fn->blocks[succ_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = g->fn->insts[cur].next_inst) {
        const ZeusIrInst *phi = &g->fn->insts[cur];
        if (phi->op != IR_PHI) { break; }
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (g->fn->arg_pool[phi->arg_start + k] == pred_bb) {
                uint32_t src_id = g->fn->arg_pool[phi->arg_start + k + 1u];
                if (src_id != ZEUS_IR_NONE && src_id != cur) {
                    const ZeusIrInst *sins = &g->fn->insts[src_id];
                    bool is_c = (sins->op == IR_CONST_I || sins->op == IR_CONST_F);
                    bool is_inl = (g->is_inline != NULL && g->is_inline[src_id] != 0u);
                    if (is_c || is_inl || g->val_local[cur] != g->val_local[src_id]) {
                        return true;
                    }
                }
                break;
            }
        }
    }
    return false;
}

static bool emit_memcpy_inline(const WasmFnGen *g, uint32_t dst_loc, uint32_t src_loc, uint32_t nbytes) {
    if (nbytes > 64u) {
        return emit_local_get(g->code, dst_loc) &&
               emit_local_get(g->code, src_loc) &&
               emit_ptr_const(g->code, g->wm->is64, nbytes) &&
               zeus_buf_push_u8(g->code, 0xfcu) &&
               push_uleb(g->code, 0x0au) &&
               zeus_buf_push_u8(g->code, 0x00u) &&
               zeus_buf_push_u8(g->code, 0x00u);
    }
    uint32_t off = 0u;
    while (off + 8u <= nbytes) {
        if (!emit_local_get(g->code, dst_loc) ||
            !emit_local_get(g->code, src_loc) ||
            !emit_mem_op(g->code, WASM_OP_I64_LOAD, off) ||
            !emit_mem_op(g->code, WASM_OP_I64_STORE, off)) {
            return false;
        }
        off += 8u;
    }
    while (off + 4u <= nbytes) {
        if (!emit_local_get(g->code, dst_loc) ||
            !emit_local_get(g->code, src_loc) ||
            !emit_mem_op(g->code, WASM_OP_I32_LOAD, off) ||
            !emit_mem_op(g->code, WASM_OP_I32_STORE, off)) {
            return false;
        }
        off += 4u;
    }
    while (off < nbytes) {
        if (!emit_local_get(g->code, dst_loc) ||
            !emit_local_get(g->code, src_loc) ||
            !emit_mem_op(g->code, WASM_OP_I32_LOAD8_U, off) ||
            !emit_mem_op(g->code, WASM_OP_I32_STORE8, off)) {
            return false;
        }
        off += 1u;
    }
    return true;
}

/* Parallel-copy PHI resolution for edge pred_bb -> succ_bb */
static bool emit_phi_moves(const WasmFnGen *g, uint32_t pred_bb, uint32_t succ_bb) {
    typedef struct PhiMv {
        uint32_t dst_loc;
        uint32_t src_id;
        uint32_t src_loc;
        bool src_is_const;
        uint8_t wtype;
    } PhiMv;

    PhiMv stack_buf[32];
    PhiMv *mvs = stack_buf;
    uint32_t cap = 32u;
    uint32_t cnt = 0u;

    for (uint32_t cur = g->fn->blocks[succ_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = g->fn->insts[cur].next_inst) {
        const ZeusIrInst *phi = &g->fn->insts[cur];
        if (phi->op != IR_PHI) { break; }
        uint32_t src_id = ZEUS_IR_NONE;
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (g->fn->arg_pool[phi->arg_start + k] == pred_bb) {
                src_id = g->fn->arg_pool[phi->arg_start + k + 1u];
                break;
            }
        }
        if (src_id == ZEUS_IR_NONE || src_id == cur) { continue; }
        bool is_c = (g->fn->insts[src_id].op == IR_CONST_I || g->fn->insts[src_id].op == IR_CONST_F);
        bool is_inl = (g->is_inline != NULL && g->is_inline[src_id] != 0u);
        uint32_t dst_loc = g->val_local[cur];
        uint32_t src_loc = (is_c || is_inl) ? UINT32_MAX : g->val_local[src_id];
        if (!is_c && !is_inl && dst_loc == src_loc) { continue; } /* Coalesced no-op! */
        if (cnt >= cap) {
            uint32_t nc = cap * 2u;
            PhiMv *nm = (mvs == stack_buf)
                            ? (PhiMv *)malloc((size_t)nc * sizeof(PhiMv))
                            : (PhiMv *)realloc(mvs, (size_t)nc * sizeof(PhiMv));
            if (nm == NULL) {
                if (mvs != stack_buf) { free(mvs); }
                return false;
            }
            if (mvs == stack_buf) { memcpy(nm, stack_buf, (size_t)cnt * sizeof(PhiMv)); }
            mvs = nm;
            cap = nc;
        }
        mvs[cnt].dst_loc = dst_loc;
        mvs[cnt].src_id = src_id;
        mvs[cnt].src_loc = src_loc;
        mvs[cnt].src_is_const = is_c;
        mvs[cnt].wtype = ir_to_wasm_valtype((ZeusIrType)phi->type, g->wm->is64);
        cnt++;
    }
    if (cnt == 0u) { return true; }

    /* Push all source values onto WASM's operand stack, then pop into destinations in reverse!
     * WASM's value stack solves arbitrary parallel-copy cycles in O(N) with ZERO scratch locals! */
    bool ok = true;
    for (uint32_t i = 0u; i < cnt && ok; i++) {
        ok = emit_get_val(g, mvs[i].src_id);
    }
    for (uint32_t i = cnt; i > 0u && ok; i--) {
        ok = emit_local_set(g->code, mvs[i - 1u].dst_loc);
    }
    if (mvs != stack_buf) { free(mvs); }
    return ok;
}

static bool emit_edge_jump_extra(const WasmFnGen *g, uint32_t cur_bb, uint32_t target_bb,
                                 uint32_t extra_depth) {
    if (!emit_phi_moves(g, cur_bb, target_bb)) { return false; }
    if (target_bb == cur_bb + 1u) {
        if (extra_depth == 0u) { return true; }
        /* Inside `if`: falling out of `if/else` reaches end of cur_bb -> cur_bb + 1! */
        return true;
    }
    uint32_t depth = 0u;
    bool via_dispatch = false;
    if (!find_wasm_branch_depth(g, cur_bb, target_bb, &depth, &via_dispatch)) { return false; }
    if (via_dispatch) {
        uint32_t disp_tgt = g->has_setjmp ? g->bb_target[target_bb] : target_bb;
        return emit_i32_const(g->code, (int32_t)disp_tgt) &&
               emit_local_set(g->code, g->loc_bb) &&
               emit_op(g->code, WASM_OP_BR) && push_uleb(g->code, depth + extra_depth);
    }
    return emit_op(g->code, WASM_OP_BR) && push_uleb(g->code, depth + extra_depth);
}

static bool emit_edge_jump(const WasmFnGen *g, uint32_t cur_bb, uint32_t target_bb) {
    return emit_edge_jump_extra(g, cur_bb, target_bb, 0u);
}

static bool is_wasm_pure_inlineable(ZeusIrOp op) {
    switch (op) {
        case IR_COPY:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
        case IR_BLOCK_ADDR:
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_SHL:
        case IR_LSHR:
        case IR_ASHR:
        case IR_ROTR:
        case IR_NEG:
        case IR_NOT:
        case IR_CLZ:
        case IR_CTZ:
        case IR_POPCNT:
        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FDIV:
        case IR_FNEG:
        case IR_ICMP:
        case IR_FCMP:
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
        case IR_FEXT:
        case IR_FTRUNC:
        case IR_SITOFP:
        case IR_UITOFP:
        case IR_SELECT:
        case IR_VSPLAT:
        case IR_VADD:
        case IR_VSUB:
        case IR_VMUL:
        case IR_VFDIV:
        case IR_VAND:
        case IR_VOR:
        case IR_VXOR:
        case IR_VSMIN:
        case IR_VSMAX:
        case IR_VUMIN:
        case IR_VUMAX:
        case IR_VCMP:
        case IR_VSELECT:
        case IR_VMOVMASK:
        case IR_VPACK:
        case IR_VSADDLP:
        case IR_VSMUL_SUM:
        case IR_VBITCAST:
            return true;
        default:
            return false;
    }
}

static uint32_t wasm_block_dispatch_target(const WasmMod *wm, const ZeusIrFunc *fn,
                                           uint32_t target_bb) {
    if (!wm->use_eh || is_wasm_setjmp_name(fn->name.ptr)) {
        return target_bb;
    }
    uint32_t tid = 0u;
    for (uint32_t b = 0u; b < target_bb && b < fn->block_count; b++) {
        tid++;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (is_valid_wasm_setjmp_call(fn, &fn->insts[cur])) {
                tid++;
            }
        }
    }
    return tid;
}

static bool emit_wasm_addr_base(const WasmFnGen *g, uint32_t ptr_id, uint32_t *out_off);

/* Emit pure value-producing instruction leaving its single result on top of WASM operand stack */
static bool emit_wasm_value_expr(const WasmFnGen *g, uint32_t id) {
    const ZeusIrInst *ins = &g->fn->insts[id];
    ZeusBuf *b = g->code;
    bool p64 = g->wm->is64;
    ZeusIrType ty = (ZeusIrType)ins->type;
    bool is64 = wasm_ty_is_i64(ty, p64);

    switch ((ZeusIrOp)ins->op) {
        case IR_BLOCK_ADDR: {
            uint32_t tgt = ins->arg_start;
            if (g->has_setjmp && g->bb_target != NULL && tgt < g->fn->block_count) {
                tgt = g->bb_target[tgt];
            }
            return emit_ptr_const(b, p64, (uint64_t)tgt);
        }
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR: {
            uint64_t addr = 0u;
            if (find_data_sym(g->wm, ins->sym.ptr, &addr)) {
                return emit_ptr_const(b, p64, addr);
            }
            const WasmFuncInfo *tf = find_wasm_func(g->wm, ins->sym.ptr);
            if (tf != NULL && tf->table_slot != 0u) {
                return emit_ptr_const(b, p64, (uint64_t)tf->table_slot);
            }
            wasm_err(g->wm->diags, p64 ? "wasm64: unresolved symbol address"
                                       : "wasm32: unresolved symbol address");
            return false;
        }
        case IR_COPY:
            return emit_get_val(g, ins->a);
        case IR_PTRTOINT:
            if (!emit_get_val(g, ins->a)) { return false; }
            if (p64) {
                if (ty == IR_I64) { return true; }
                return emit_op(b, WASM_OP_I32_WRAP_I64) && emit_zext_narrow(b, ty);
            }
            return (ty == IR_I64) ? emit_op(b, WASM_OP_I64_EXTEND_I32_U) : true;
        case IR_INTTOPTR: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->a)) { return false; }
            if (p64) {
                if (sty == IR_I64) { return true; }
                return emit_zext_narrow(b, sty) && emit_op(b, WASM_OP_I64_EXTEND_I32_U);
            }
            return (sty == IR_I64) ? emit_op(b, WASM_OP_I32_WRAP_I64) : true;
        }
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_SHL: {
            if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
            uint8_t op = 0u;
            switch ((ZeusIrOp)ins->op) {
                case IR_ADD: op = is64 ? WASM_OP_I64_ADD : WASM_OP_I32_ADD; break;
                case IR_SUB: op = is64 ? WASM_OP_I64_SUB : WASM_OP_I32_SUB; break;
                case IR_MUL: op = is64 ? WASM_OP_I64_MUL : WASM_OP_I32_MUL; break;
                case IR_AND: op = is64 ? WASM_OP_I64_AND : WASM_OP_I32_AND; break;
                case IR_OR:  op = is64 ? WASM_OP_I64_OR  : WASM_OP_I32_OR;  break;
                case IR_XOR: op = is64 ? WASM_OP_I64_XOR : WASM_OP_I32_XOR; break;
                case IR_SHL: op = is64 ? WASM_OP_I64_SHL : WASM_OP_I32_SHL; break;
                default: break;
            }
            return emit_op(b, op);
        }
        case IR_ASHR:
            return emit_get_val(g, ins->a) && emit_sext_narrow(b, ty) &&
                   emit_get_val(g, ins->b) && emit_sext_narrow(b, ty) &&
                   emit_op(b, is64 ? WASM_OP_I64_SHR_S : WASM_OP_I32_SHR_S);
        case IR_LSHR:
        case IR_ROTR: {
            uint8_t op = (ins->op == IR_LSHR) ? (is64 ? WASM_OP_I64_SHR_U : WASM_OP_I32_SHR_U)
                                              : (is64 ? WASM_OP_I64_ROTR  : WASM_OP_I32_ROTR);
            return emit_get_val(g, ins->a) && emit_zext_narrow(b, ty) &&
                   emit_get_val(g, ins->b) && emit_zext_narrow(b, ty) &&
                   emit_op(b, op);
        }
        case IR_NEG:
            return is64 ? (emit_i64_const(b, 0) && emit_get_val(g, ins->a) && emit_op(b, WASM_OP_I64_SUB))
                        : (emit_i32_const(b, 0) && emit_get_val(g, ins->a) && emit_op(b, WASM_OP_I32_SUB));
        case IR_NOT:
            return is64 ? (emit_get_val(g, ins->a) && emit_i64_const(b, -1) && emit_op(b, WASM_OP_I64_XOR))
                        : (emit_get_val(g, ins->a) && emit_i32_const(b, -1) && emit_op(b, WASM_OP_I32_XOR));
        case IR_CLZ:
        case IR_CTZ:
        case IR_POPCNT: {
            bool a64 = (g->fn->insts[ins->a].type == IR_I64);
            uint8_t op = (ins->op == IR_CLZ) ? (a64 ? WASM_OP_I64_CLZ : WASM_OP_I32_CLZ)
                       : (ins->op == IR_CTZ) ? (a64 ? WASM_OP_I64_CTZ : WASM_OP_I32_CTZ)
                                             : (a64 ? WASM_OP_I64_POPCNT : WASM_OP_I32_POPCNT);
            if (!emit_get_val(g, ins->a) || !emit_op(b, op)) { return false; }
            return (a64 && ty != IR_I64) ? emit_op(b, WASM_OP_I32_WRAP_I64) : true;
        }
        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FDIV: {
            bool f64 = (ty == IR_F64);
            uint8_t op = (ins->op == IR_FADD) ? (f64 ? WASM_OP_F64_ADD : WASM_OP_F32_ADD)
                       : (ins->op == IR_FSUB) ? (f64 ? WASM_OP_F64_SUB : WASM_OP_F32_SUB)
                       : (ins->op == IR_FMUL) ? (f64 ? WASM_OP_F64_MUL : WASM_OP_F32_MUL)
                                              : (f64 ? WASM_OP_F64_DIV : WASM_OP_F32_DIV);
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) && emit_op(b, op);
        }
        case IR_FNEG:
            return emit_get_val(g, ins->a) &&
                   emit_op(b, ty == IR_F64 ? WASM_OP_F64_NEG : WASM_OP_F32_NEG);
        case IR_ICMP: {
            ZeusIrType oty = (ZeusIrType)g->fn->insts[ins->a].type;
            bool o64 = wasm_ty_is_i64(oty, p64);
            bool is_signed = (ins->cmp == IR_CMP_SLT || ins->cmp == IR_CMP_SLE ||
                              ins->cmp == IR_CMP_SGT || ins->cmp == IR_CMP_SGE);
            if (!emit_get_val(g, ins->a)) { return false; }
            if (is_signed ? !emit_sext_narrow(b, oty) : !emit_zext_narrow(b, oty)) { return false; }
            if (!emit_get_val(g, ins->b)) { return false; }
            if (is_signed ? !emit_sext_narrow(b, oty) : !emit_zext_narrow(b, oty)) { return false; }
            uint8_t op = 0u;
            switch ((ZeusIrCmp)ins->cmp) {
                case IR_CMP_EQ:  op = o64 ? WASM_OP_I64_EQ   : WASM_OP_I32_EQ; break;
                case IR_CMP_NE:  op = o64 ? WASM_OP_I64_NE   : WASM_OP_I32_NE; break;
                case IR_CMP_SLT: op = o64 ? WASM_OP_I64_LT_S : WASM_OP_I32_LT_S; break;
                case IR_CMP_SLE: op = o64 ? WASM_OP_I64_LE_S : WASM_OP_I32_LE_S; break;
                case IR_CMP_SGT: op = o64 ? WASM_OP_I64_GT_S : WASM_OP_I32_GT_S; break;
                case IR_CMP_SGE: op = o64 ? WASM_OP_I64_GE_S : WASM_OP_I32_GE_S; break;
                case IR_CMP_ULT: op = o64 ? WASM_OP_I64_LT_U : WASM_OP_I32_LT_U; break;
                case IR_CMP_ULE: op = o64 ? WASM_OP_I64_LE_U : WASM_OP_I32_LE_U; break;
                case IR_CMP_UGT: op = o64 ? WASM_OP_I64_GT_U : WASM_OP_I32_GT_U; break;
                case IR_CMP_UGE: op = o64 ? WASM_OP_I64_GE_U : WASM_OP_I32_GE_U; break;
            }
            return emit_op(b, op);
        }
        case IR_FCMP: {
            bool f64 = (g->fn->insts[ins->a].type == IR_F64);
            if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
            uint8_t op = 0u;
            switch ((ZeusIrCmp)ins->cmp) {
                case IR_CMP_EQ:  op = f64 ? WASM_OP_F64_EQ : WASM_OP_F32_EQ; break;
                case IR_CMP_NE:  op = f64 ? WASM_OP_F64_NE : WASM_OP_F32_NE; break;
                case IR_CMP_SLT:
                case IR_CMP_ULT: op = f64 ? WASM_OP_F64_LT : WASM_OP_F32_LT; break;
                case IR_CMP_SLE:
                case IR_CMP_ULE: op = f64 ? WASM_OP_F64_LE : WASM_OP_F32_LE; break;
                case IR_CMP_SGT:
                case IR_CMP_UGT: op = f64 ? WASM_OP_F64_GT : WASM_OP_F32_GT; break;
                case IR_CMP_SGE:
                case IR_CMP_UGE: op = f64 ? WASM_OP_F64_GE : WASM_OP_F32_GE; break;
            }
            return emit_op(b, op);
        }
        case IR_SEXT: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (g->is_inline != NULL && g->is_inline[ins->a] != 0u &&
                g->fn->insts[ins->a].op == IR_LOAD) {
                uint32_t mem_off = 0u;
                if (sty == IR_I8 || sty == IR_I16) {
                    if (!emit_wasm_addr_base(g, g->fn->insts[ins->a].a, &mem_off) ||
                        !emit_mem_op(b, sty == IR_I8 ? WASM_OP_I32_LOAD8_S : WASM_OP_I32_LOAD16_S, mem_off)) {
                        return false;
                    }
                    return (ty == IR_I64) ? emit_op(b, WASM_OP_I64_EXTEND_I32_S) : true;
                }
                if (sty == IR_I32 && ty == IR_I64) {
                    return emit_wasm_addr_base(g, g->fn->insts[ins->a].a, &mem_off) &&
                           emit_mem_op(b, WASM_OP_I64_LOAD32_S, mem_off);
                }
            }
            if (!emit_get_val(g, ins->a) || !emit_sext_narrow(b, sty)) { return false; }
            return (ty == IR_I64 && sty != IR_I64) ? emit_op(b, WASM_OP_I64_EXTEND_I32_S) : true;
        }
        case IR_ZEXT: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (sty == IR_I32 && ty == IR_I64 && g->is_inline != NULL &&
                g->is_inline[ins->a] != 0u && g->fn->insts[ins->a].op == IR_LOAD) {
                uint32_t mem_off = 0u;
                return emit_wasm_addr_base(g, g->fn->insts[ins->a].a, &mem_off) &&
                       emit_mem_op(b, WASM_OP_I64_LOAD32_U, mem_off);
            }
            if (!emit_get_val(g, ins->a) || !emit_zext_narrow(b, sty)) { return false; }
            return (ty == IR_I64 && sty != IR_I64) ? emit_op(b, WASM_OP_I64_EXTEND_I32_U) : true;
        }
        case IR_TRUNC: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->a)) { return false; }
            if (sty == IR_I64 && ty != IR_I64 && !emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
            return emit_zext_narrow(b, ty);
        }
        case IR_FEXT:
            return emit_get_val(g, ins->a) && emit_op(b, WASM_OP_F64_PROMOTE_F32);
        case IR_FTRUNC:
            return emit_get_val(g, ins->a) && emit_op(b, WASM_OP_F32_DEMOTE_F64);
        case IR_SITOFP:
        case IR_UITOFP: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            bool is_s = (ins->op == IR_SITOFP);
            if (!emit_get_val(g, ins->a)) { return false; }
            if (is_s ? !emit_sext_narrow(b, sty) : !emit_zext_narrow(b, sty)) { return false; }
            uint8_t op = 0u;
            if (ty == IR_F32) {
                op = (sty == IR_I64) ? (is_s ? WASM_OP_F32_CONVERT_I64_S : WASM_OP_F32_CONVERT_I64_U)
                                     : (is_s ? WASM_OP_F32_CONVERT_I32_S : WASM_OP_F32_CONVERT_I32_U);
            } else {
                op = (sty == IR_I64) ? (is_s ? WASM_OP_F64_CONVERT_I64_S : WASM_OP_F64_CONVERT_I64_U)
                                     : (is_s ? WASM_OP_F64_CONVERT_I32_S : WASM_OP_F64_CONVERT_I32_U);
            }
            return emit_op(b, op);
        }
        case IR_LOAD: {
            uint32_t mem_off = 0u;
            if (!emit_wasm_addr_base(g, ins->a, &mem_off)) { return false; }
            uint8_t lop = WASM_OP_I32_LOAD;
            switch (ty) {
                case IR_I8:  lop = WASM_OP_I32_LOAD8_U; break;
                case IR_I16: lop = WASM_OP_I32_LOAD16_U; break;
                case IR_I32: lop = WASM_OP_I32_LOAD; break;
                case IR_PTR: lop = p64 ? WASM_OP_I64_LOAD : WASM_OP_I32_LOAD; break;
                case IR_I64: lop = WASM_OP_I64_LOAD; break;
                case IR_F32: lop = WASM_OP_F32_LOAD; break;
                case IR_F64: lop = WASM_OP_F64_LOAD; break;
                default: return false;
            }
            return emit_mem_op(b, lop, mem_off);
        }
        case IR_SELECT: {
            ZeusIrType cty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->b) || !emit_get_val(g, ins->c) || !emit_get_val(g, ins->a)) {
                return false;
            }
            if (wasm_ty_is_i64(cty, p64) && (!emit_i64_const(b, 0) || !emit_op(b, WASM_OP_I64_NE))) {
                return false;
            }
            return emit_op(b, WASM_OP_SELECT);
        }
        case IR_VSPLAT: {
            uint32_t sop = (ty == IR_V16I8) ? 0x0fu
                         : (ty == IR_V8I16) ? 0x10u
                         : (ty == IR_V4I32) ? 0x11u
                         : (ty == IR_V2I64) ? 0x12u
                         : (ty == IR_V4F32) ? 0x13u : 0x14u;
            return emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, sop);
        }
        case IR_VLOAD: {
            uint32_t mem_off = 0u;
            return emit_wasm_addr_base(g, ins->a, &mem_off) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0x00u) &&
                   push_uleb(b, 0u) && push_uleb64(b, (uint64_t)mem_off + ins->imm_u64);
        }
        case IR_VADD:
        case IR_VSUB:
        case IR_VMUL:
        case IR_VFDIV:
        case IR_VAND:
        case IR_VOR:
        case IR_VXOR:
        case IR_VSMIN:
        case IR_VSMAX:
        case IR_VUMIN:
        case IR_VUMAX: {
            if (ins->op == IR_VMUL && ty == IR_V16I8) {
                /* Emulate i8x16.mul via i16x8.extmul_low/high_i8x16_u + even-byte shuffle */
                static const uint8_t k_even_bytes[16] = {
                    0u, 2u, 4u, 6u, 8u, 10u, 12u, 14u, 16u, 18u, 20u, 22u, 24u, 26u, 28u, 30u
                };
                return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x9eu) &&
                       emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x9fu) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x0du) &&
                       zeus_buf_push_bytes(b, k_even_bytes, 16u);
            }
            if ((ins->op == IR_VSMIN || ins->op == IR_VSMAX ||
                 ins->op == IR_VUMIN || ins->op == IR_VUMAX) && ty == IR_V2I64) {
                /* Emulate i64x2 min/max via i64x2.lt_s / gt_s + v128.bitselect */
                bool is_min = (ins->op == IR_VSMIN || ins->op == IR_VUMIN);
                bool is_u = (ins->op == IR_VUMIN || ins->op == IR_VUMAX);
                static const uint8_t k_sign64[16] = {
                    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x80u,
                    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x80u
                };
                if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
                if (is_u) {
                    if (!emit_get_val(g, ins->a) ||
                        !emit_op(b, 0xfdu) || !push_uleb(b, 0x0cu) ||
                        !zeus_buf_push_bytes(b, k_sign64, 16u) ||
                        !emit_op(b, 0xfdu) || !push_uleb(b, 0x51u) ||
                        !emit_get_val(g, ins->b) ||
                        !emit_op(b, 0xfdu) || !push_uleb(b, 0x0cu) ||
                        !zeus_buf_push_bytes(b, k_sign64, 16u) ||
                        !emit_op(b, 0xfdu) || !push_uleb(b, 0x51u)) {
                        return false;
                    }
                } else {
                    if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
                }
                return emit_op(b, 0xfdu) && push_uleb(b, is_min ? 0xd8u : 0xd9u) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x52u);
            }
            uint32_t sop = 0u;
            if (ins->op == IR_VAND) { sop = 0x4eu; }
            else if (ins->op == IR_VOR) { sop = 0x50u; }
            else if (ins->op == IR_VXOR) { sop = 0x51u; }
            else if (ins->op == IR_VSMIN || ins->op == IR_VUMIN ||
                     ins->op == IR_VSMAX || ins->op == IR_VUMAX) {
                bool is_min = (ins->op == IR_VSMIN || ins->op == IR_VUMIN);
                bool is_u = (ins->op == IR_VUMIN || ins->op == IR_VUMAX);
                if (ty == IR_V16I8) { sop = is_min ? (is_u ? 0x77u : 0x76u) : (is_u ? 0x79u : 0x78u); }
                else if (ty == IR_V8I16) { sop = is_min ? (is_u ? 0x97u : 0x96u) : (is_u ? 0x99u : 0x98u); }
                else if (ty == IR_V4F32) { sop = is_min ? 0xe8u : 0xe9u; }
                else if (ty == IR_V2F64) { sop = is_min ? 0xf4u : 0xf5u; }
                else { sop = is_min ? (is_u ? 0xb7u : 0xb6u) : (is_u ? 0xb9u : 0xb8u); }
            } else if (ty == IR_V16I8) {
                sop = (ins->op == IR_VADD) ? 0x6eu : 0x71u;
            } else if (ty == IR_V8I16) {
                sop = (ins->op == IR_VADD) ? 0x8eu : (ins->op == IR_VSUB ? 0x91u : 0x95u);
            } else if (ty == IR_V4I32) {
                sop = (ins->op == IR_VADD) ? 0xaeu : (ins->op == IR_VSUB ? 0xb1u : 0xb5u);
            } else if (ty == IR_V2I64) {
                sop = (ins->op == IR_VADD) ? 0xceu : (ins->op == IR_VSUB ? 0xd1u : 0xd5u);
            } else if (ty == IR_V4F32) {
                sop = (ins->op == IR_VADD) ? 0xe4u : (ins->op == IR_VSUB ? 0xe5u : (ins->op == IR_VMUL ? 0xe6u : 0xe7u));
            } else {
                sop = (ins->op == IR_VADD) ? 0xf0u : (ins->op == IR_VSUB ? 0xf1u : (ins->op == IR_VMUL ? 0xf2u : 0xf3u));
            }
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, sop);
        }
        case IR_VCMP: {
            ZeusIrType op_ty = (ZeusIrType)g->fn->insts[ins->a].type;
            ZeusIrCmp cmp = (ZeusIrCmp)ins->cmp;
            if (op_ty == IR_V2I64) {
                bool is_u = (cmp == IR_CMP_ULT || cmp == IR_CMP_UGT ||
                             cmp == IR_CMP_ULE || cmp == IR_CMP_UGE);
                uint32_t sop = 0xd6u;
                switch (cmp) {
                    case IR_CMP_EQ: sop = 0xd6u; break;
                    case IR_CMP_NE: sop = 0xd7u; break;
                    case IR_CMP_SLT: case IR_CMP_ULT: sop = 0xd8u; break;
                    case IR_CMP_SGT: case IR_CMP_UGT: sop = 0xd9u; break;
                    case IR_CMP_SLE: case IR_CMP_ULE: sop = 0xdau; break;
                    case IR_CMP_SGE: case IR_CMP_UGE: sop = 0xdbu; break;
                }
                if (is_u) {
                    static const uint8_t k_sign64[16] = {
                        0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x80u,
                        0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x80u
                    };
                    return emit_get_val(g, ins->a) &&
                           emit_op(b, 0xfdu) && push_uleb(b, 0x0cu) &&
                           zeus_buf_push_bytes(b, k_sign64, 16u) &&
                           emit_op(b, 0xfdu) && push_uleb(b, 0x51u) &&
                           emit_get_val(g, ins->b) &&
                           emit_op(b, 0xfdu) && push_uleb(b, 0x0cu) &&
                           zeus_buf_push_bytes(b, k_sign64, 16u) &&
                           emit_op(b, 0xfdu) && push_uleb(b, 0x51u) &&
                           emit_op(b, 0xfdu) && push_uleb(b, sop);
                }
                return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                       emit_op(b, 0xfdu) && push_uleb(b, sop);
            }
            uint32_t sop = 0x37u;
            if (op_ty == IR_V16I8 || op_ty == IR_V8I16 || op_ty == IR_V4I32) {
                uint32_t base_op = (op_ty == IR_V16I8) ? 0x23u : (op_ty == IR_V8I16 ? 0x2du : 0x37u);
                switch (cmp) {
                    case IR_CMP_EQ:  sop = base_op + 0u; break;
                    case IR_CMP_NE:  sop = base_op + 1u; break;
                    case IR_CMP_SLT: sop = base_op + 2u; break;
                    case IR_CMP_ULT: sop = base_op + 3u; break;
                    case IR_CMP_SGT: sop = base_op + 4u; break;
                    case IR_CMP_UGT: sop = base_op + 5u; break;
                    case IR_CMP_SLE: sop = base_op + 6u; break;
                    case IR_CMP_ULE: sop = base_op + 7u; break;
                    case IR_CMP_SGE: sop = base_op + 8u; break;
                    case IR_CMP_UGE: sop = base_op + 9u; break;
                }
            } else if (op_ty == IR_V4F32) {
                switch (cmp) {
                    case IR_CMP_EQ:  sop = 0x41u; break;
                    case IR_CMP_NE:  sop = 0x42u; break;
                    case IR_CMP_SLT: case IR_CMP_ULT: sop = 0x43u; break;
                    case IR_CMP_SGT: case IR_CMP_UGT: sop = 0x44u; break;
                    case IR_CMP_SLE: case IR_CMP_ULE: sop = 0x45u; break;
                    case IR_CMP_SGE: case IR_CMP_UGE: sop = 0x46u; break;
                }
            } else {
                switch (cmp) {
                    case IR_CMP_EQ:  sop = 0x47u; break;
                    case IR_CMP_NE:  sop = 0x48u; break;
                    case IR_CMP_SLT: case IR_CMP_ULT: sop = 0x49u; break;
                    case IR_CMP_SGT: case IR_CMP_UGT: sop = 0x4au; break;
                    case IR_CMP_SLE: case IR_CMP_ULE: sop = 0x4bu; break;
                    case IR_CMP_SGE: case IR_CMP_UGE: sop = 0x4cu; break;
                }
            }
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, sop);
        }
        case IR_VSELECT:
            return emit_get_val(g, ins->b) && emit_get_val(g, ins->c) &&
                   emit_get_val(g, ins->a) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0x52u);
        case IR_VMOVMASK: {
            ZeusIrType aty = (ZeusIrType)g->fn->insts[ins->a].type;
            uint32_t sop = (aty == IR_V16I8) ? 0x64u
                         : (aty == IR_V8I16) ? 0x84u
                         : ((aty == IR_V2I64 || aty == IR_V2F64) ? 0xc4u : 0xa4u);
            return emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, sop);
        }
        case IR_VPACK:
            return emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, 0x14u) &&
                   emit_get_val(g, ins->b) && emit_op(b, 0xfdu) && push_uleb(b, 0x22u) &&
                   emit_op(b, 1u);
        case IR_VSADDLP: {
            return emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, 0xc7u) &&
                   emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, 0xc8u) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xceu);
        }
        case IR_VSMUL_SUM: {
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xdcu) &&
                   emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xddu) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xceu);
        }
        case IR_VBITCAST:
            return emit_get_val(g, ins->a);
        case IR_VSHUFFLE: {
            if (ins->cmp == 1u) {
                /* PSHUFB: bit 7 zeroes lane, bits [3:0] index table -> mask with 0x8f before swizzle */
                static const uint8_t k_pshufb_mask[16] = {
                    0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu,
                    0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu, 0x8fu
                };
                return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x0cu) &&
                       zeus_buf_push_bytes(b, k_pshufb_mask, 16u) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x4eu) &&
                       emit_op(b, 0xfdu) && push_uleb(b, 0x0eu);
            }
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0x0eu);
        }
        case IR_VEXT: {
            uint8_t sh = (uint8_t)(ins->imm_u64 & 15u);
            if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b) ||
                !emit_op(b, 0xfdu) || !push_uleb(b, 0x0du)) { return false; }
            for (uint8_t lane = 0u; lane < 16u; lane++) {
                if (!emit_op(b, (uint8_t)(lane + sh))) { return false; }
            }
            return true;
        }
        case IR_VSHIFT: {
            uint32_t sop = 0xabu;
            if (ins->type == IR_V16I8) {
                sop = ins->cmp == 0u ? 0x6bu : (ins->cmp == 2u ? 0x6cu : 0x6du);
            } else if (ins->type == IR_V8I16) {
                sop = ins->cmp == 0u ? 0x8bu : (ins->cmp == 2u ? 0x8cu : 0x8du);
            } else if (ins->type == IR_V4I32) {
                sop = ins->cmp == 0u ? 0xabu : (ins->cmp == 2u ? 0xacu : 0xadu);
            } else {
                sop = ins->cmp == 0u ? 0xcbu : (ins->cmp == 2u ? 0xccu : 0xcdu);
            }
            return emit_get_val(g, ins->a) && emit_i32_const(b, (int32_t)(ins->imm_u64 & 63u)) &&
                   emit_op(b, 0xfdu) && push_uleb(b, sop);
        }
        default:
            return false;
    }
}

static void resolve_wasm_addr(const WasmFnGen *g, uint32_t ptr_id,
                              uint32_t *out_base_id, uint32_t *out_alloca_id,
                              bool *out_use_const0, uint32_t *out_off) {
    uint32_t cur = ptr_id;
    uint32_t zero_off_base = ptr_id;
    uint32_t off = 0u;
    bool p64 = g->wm->is64;
    uint64_t max_addr = p64 ? UINT64_MAX : (uint64_t)UINT32_MAX;
    *out_alloca_id = ZEUS_IR_NONE;
    *out_use_const0 = false;

    for (uint32_t steps = 0u; steps < 8u && cur < g->fn->inst_count; steps++) {
        const ZeusIrInst *ins = &g->fn->insts[cur];
        if (ins->op == IR_ALLOCA) {
            uint32_t aoff = g->alloca_off[cur];
            if (ins->a <= 16u && aoff <= 0x00ffffffu && off <= 0x00ffffffu - aoff &&
                g->wm->stack_top <= max_addr - (uint64_t)(aoff + off)) {
                *out_alloca_id = cur;
                *out_base_id = ZEUS_IR_NONE;
                *out_off = off + aoff;
                return;
            }
            break;
        }
        if ((ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) &&
            (cur == ptr_id || (g->is_inline != NULL && g->is_inline[cur] != 0u))) {
            uint64_t daddr = 0u;
            if (find_data_sym(g->wm, ins->sym.ptr, &daddr) &&
                daddr <= 0x00ffffffu && off <= 0x00ffffffu - (uint32_t)daddr) {
                *out_use_const0 = true;
                *out_base_id = ZEUS_IR_NONE;
                *out_off = (uint32_t)daddr + off;
                return;
            }
            break;
        }
        if (g->is_inline == NULL || g->is_inline[cur] == 0u) {
            break;
        }
        if (ins->op == IR_COPY) {
            cur = ins->a;
            if (off == 0u) { zero_off_base = cur; }
            continue;
        }
        if (ins->op == IR_INTTOPTR) {
            if (ins->a < g->fn->inst_count &&
                (p64 ? (g->fn->insts[ins->a].type == IR_I64)
                     : (g->fn->insts[ins->a].type != IR_I64))) {
                cur = ins->a;
                if (off == 0u) { zero_off_base = cur; }
                continue;
            }
            break;
        }
        if (ins->op == IR_PTRTOINT) {
            if (p64 ? (ins->type == IR_I64) : (ins->type != IR_I64)) {
                cur = ins->a;
                if (off == 0u) { zero_off_base = cur; }
                continue;
            }
            break;
        }
        if (ins->op == IR_ADD &&
            (ins->type == IR_PTR || ins->type == (p64 ? IR_I64 : IR_I32))) {
            if (ins->b < g->fn->inst_count && g->fn->insts[ins->b].op == IR_CONST_I) {
                uint64_t cv = p64 ? g->fn->insts[ins->b].imm_u64
                                  : (g->fn->insts[ins->b].imm_u64 & UINT64_C(0xffffffff));
                if (cv <= 0x00ffffffu && off <= 0x00ffffffu - (uint32_t)cv) {
                    off += (uint32_t)cv;
                    cur = ins->a;
                    continue;
                }
            }
            if (ins->a < g->fn->inst_count && g->fn->insts[ins->a].op == IR_CONST_I) {
                uint64_t cv = p64 ? g->fn->insts[ins->a].imm_u64
                                  : (g->fn->insts[ins->a].imm_u64 & UINT64_C(0xffffffff));
                if (cv <= 0x00ffffffu && off <= 0x00ffffffu - (uint32_t)cv) {
                    off += (uint32_t)cv;
                    cur = ins->b;
                    continue;
                }
            }
            break;
        }
        break;
    }

    /* Do not fold IR_ADD constant addends into WASM memarg.offset unless anchored at a provably
     * non-wrapping base (IR_ALLOCA or static data symbol), because WASM memarg.offset addition
     * does not wrap modulo 2^32 / 2^64. */
    *out_base_id = zero_off_base;
    *out_off = 0u;
}

static bool emit_wasm_addr_base(const WasmFnGen *g, uint32_t ptr_id, uint32_t *out_off) {
    uint32_t base_id = ZEUS_IR_NONE;
    uint32_t alloca_id = ZEUS_IR_NONE;
    bool use_const0 = false;
    resolve_wasm_addr(g, ptr_id, &base_id, &alloca_id, &use_const0, out_off);
    if (alloca_id != ZEUS_IR_NONE) {
        return emit_local_get(g->code, g->loc_fp);
    }
    if (use_const0) {
        return emit_ptr_const(g->code, g->wm->is64, 0u);
    }
    return emit_get_val(g, base_id);
}

static bool wasm_record_line(WasmFuncInfo *fi, uint32_t off, uint32_t line) {
    if (line == 0u || line == fi->last_src_line) { return true; }
    if (fi->line_count == fi->line_cap) {
        uint32_t ncap = fi->line_cap == 0u ? 32u : fi->line_cap * 2u;
        uint32_t *no = (uint32_t *)zeus_realloc_array(fi->line_offs, (size_t)ncap, sizeof(uint32_t));
        uint32_t *nl = (uint32_t *)zeus_realloc_array(fi->line_nums, (size_t)ncap, sizeof(uint32_t));
        if (no == NULL || nl == NULL) {
            if (no != NULL) { fi->line_offs = no; }
            if (nl != NULL) { fi->line_nums = nl; }
            return false;
        }
        fi->line_offs = no;
        fi->line_nums = nl;
        fi->line_cap = ncap;
    }
    fi->line_offs[fi->line_count] = off;
    fi->line_nums[fi->line_count] = line;
    fi->line_count++;
    fi->last_src_line = line;
    return true;
}

static bool emit_wasm_inst(const WasmFnGen *g, uint32_t cur_bb, uint32_t id) {
    if (g->is_inline != NULL && g->is_inline[id]) {
        return true; /* Emitted directly on operand stack at its single consumer! */
    }
    const ZeusIrInst *ins = &g->fn->insts[id];
    ZeusBuf *b = g->code;
    if (g->wm->emit_debug && g->fn->inst_lines != NULL && id < g->fn->inst_lines_cap) {
        uint32_t ln = g->fn->inst_lines[id];
        if (ln > 0u && !wasm_record_line(g->finfo, (uint32_t)b->len, ln)) {
            return false;
        }
    }
    bool p64 = g->wm->is64;
    ZeusIrType ty = (ZeusIrType)ins->type;
    bool is64 = wasm_ty_is_i64(ty, p64);

    switch ((ZeusIrOp)ins->op) {
        case IR_NOP:
        case IR_PHI:
        case IR_CONST_I:
        case IR_CONST_F:
            return true;

        case IR_ALLOCA:
            return true; /* Initialized in function prologue so alloca addresses precede all IR_ARGs */

        case IR_ARG: {
            uint32_t idx = (uint32_t)ins->imm_u64;
            uint32_t ploc = (g->finfo->has_sret ? 1u : 0u) + idx;
            if (g->fn->param_abis[idx].kind == ABI_SCALAR) {
                if (g->val_local[id] == ploc) { return true; }
                return emit_local_get(b, ploc) && emit_local_set(b, g->val_local[id]);
            }
            /* Aggregate passed by pointer: copy into callee's alloca slot ins->a */
            return emit_get_val(g, ins->a) &&
                   emit_local_set(b, g->loc_tmp_ptr) &&
                   emit_memcpy_inline(g, g->loc_tmp_ptr, ploc, g->fn->param_abis[idx].size);
        }

        case IR_FRAME_ADDR:
            return (g->frame_size > 0u ? emit_local_get(b, g->loc_fp) : emit_global_get(b, 0u)) &&
                   emit_local_set(b, g->val_local[id]);

        case IR_SRET_PTR:
            return (g->finfo->has_sret ? emit_local_get(b, 0u) : emit_ptr_const(b, p64, 0u)) &&
                   emit_local_set(b, g->val_local[id]);

        case IR_BLOCK_ADDR: {
            uint32_t tgt = ins->arg_start;
            if (g->has_setjmp && g->bb_target != NULL && tgt < g->fn->block_count) {
                tgt = g->bb_target[tgt];
            }
            return emit_ptr_const(b, p64, (uint64_t)tgt) &&
                   emit_local_set(b, g->val_local[id]);
        }
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR: {
            uint64_t addr = 0u;
            if (find_data_sym(g->wm, ins->sym.ptr, &addr)) {
                return emit_ptr_const(b, p64, addr) && emit_local_set(b, g->val_local[id]);
            }
            const WasmFuncInfo *tf = find_wasm_func(g->wm, ins->sym.ptr);
            if (tf != NULL && tf->table_slot != 0u) {
                return emit_ptr_const(b, p64, (uint64_t)tf->table_slot) &&
                       emit_local_set(b, g->val_local[id]);
            }
            wasm_err(g->wm->diags, p64 ? "wasm64: unresolved symbol address"
                                       : "wasm32: unresolved symbol address");
            return false;
        }

        case IR_COPY: {
            const ZeusIrInst *sins = &g->fn->insts[ins->a];
            bool is_c = (sins->op == IR_CONST_I || sins->op == IR_CONST_F);
            bool is_inl = (g->is_inline != NULL && g->is_inline[ins->a] != 0u);
            if (!is_c && !is_inl && g->val_local[id] == g->val_local[ins->a]) {
                return true;
            }
            return emit_get_val(g, ins->a) && emit_local_set(b, g->val_local[id]);
        }

        case IR_PTRTOINT:
            if (!emit_get_val(g, ins->a)) { return false; }
            if (p64) {
                if (ty != IR_I64) {
                    if (!emit_op(b, WASM_OP_I32_WRAP_I64) || !emit_zext_narrow(b, ty)) {
                        return false;
                    }
                }
            } else if (ty == IR_I64) {
                if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
            }
            return emit_local_set(b, g->val_local[id]);

        case IR_INTTOPTR: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->a)) { return false; }
            if (p64) {
                if (sty != IR_I64) {
                    if (!emit_zext_narrow(b, sty) || !emit_op(b, WASM_OP_I64_EXTEND_I32_U)) {
                        return false;
                    }
                }
            } else if (sty == IR_I64) {
                if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
            }
            return emit_local_set(b, g->val_local[id]);
        }

        case IR_LOAD: {
            uint32_t mem_off = 0u;
            if (!emit_wasm_addr_base(g, ins->a, &mem_off)) { return false; }
            uint8_t lop = WASM_OP_I32_LOAD;
            switch (ty) {
                case IR_I8:  lop = WASM_OP_I32_LOAD8_U; break;
                case IR_I16: lop = WASM_OP_I32_LOAD16_U; break;
                case IR_I32: lop = WASM_OP_I32_LOAD; break;
                case IR_PTR: lop = p64 ? WASM_OP_I64_LOAD : WASM_OP_I32_LOAD; break;
                case IR_I64: lop = WASM_OP_I64_LOAD; break;
                case IR_F32: lop = WASM_OP_F32_LOAD; break;
                case IR_F64: lop = WASM_OP_F64_LOAD; break;
                default: return false;
            }
            return emit_mem_op(b, lop, mem_off) && emit_local_set(b, g->val_local[id]);
        }

        case IR_STORE: {
            ZeusIrType vty = (ZeusIrType)g->fn->insts[ins->b].type;
            uint32_t mem_off = 0u;
            if (!emit_wasm_addr_base(g, ins->a, &mem_off) || !emit_get_val(g, ins->b)) {
                return false;
            }
            uint8_t sop = WASM_OP_I32_STORE;
            switch (vty) {
                case IR_I8:  sop = WASM_OP_I32_STORE8; break;
                case IR_I16: sop = WASM_OP_I32_STORE16; break;
                case IR_I32: sop = WASM_OP_I32_STORE; break;
                case IR_PTR: sop = p64 ? WASM_OP_I64_STORE : WASM_OP_I32_STORE; break;
                case IR_I64: sop = WASM_OP_I64_STORE; break;
                case IR_F32: sop = WASM_OP_F32_STORE; break;
                case IR_F64: sop = WASM_OP_F64_STORE; break;
                default: return false;
            }
            return emit_mem_op(b, sop, mem_off);
        }

        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_SHL: {
            if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
            uint8_t op = 0u;
            switch ((ZeusIrOp)ins->op) {
                case IR_ADD: op = is64 ? WASM_OP_I64_ADD : WASM_OP_I32_ADD; break;
                case IR_SUB: op = is64 ? WASM_OP_I64_SUB : WASM_OP_I32_SUB; break;
                case IR_MUL: op = is64 ? WASM_OP_I64_MUL : WASM_OP_I32_MUL; break;
                case IR_AND: op = is64 ? WASM_OP_I64_AND : WASM_OP_I32_AND; break;
                case IR_OR:  op = is64 ? WASM_OP_I64_OR  : WASM_OP_I32_OR;  break;
                case IR_XOR: op = is64 ? WASM_OP_I64_XOR : WASM_OP_I32_XOR; break;
                case IR_SHL: op = is64 ? WASM_OP_I64_SHL : WASM_OP_I32_SHL; break;
                default: break;
            }
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_UMULH:
        case IR_SMULH: {
            /* 64x64 -> high64 via 4 32-bit partial products using scratch i64 locals */
            uint32_t la = g->loc_tmp_i64;
            uint32_t lb = g->loc_tmp_i64_b;
            uint32_t lp01 = g->loc_tmp_i64_c;
            uint32_t lp10 = g->loc_tmp_i64_d;
            if (!emit_get_val(g, ins->a) || !emit_local_set(b, la) ||
                !emit_get_val(g, ins->b) || !emit_local_set(b, lb)) { return false; }
            /* p01 = (a & 0xffffffff) * (b >> 32) */
            if (!emit_local_get(b, la) || !emit_i64_const(b, 0xffffffffLL) || !emit_op(b, WASM_OP_I64_AND) ||
                !emit_local_get(b, lb) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_op(b, WASM_OP_I64_MUL) || !emit_local_set(b, lp01)) { return false; }
            /* p10 = (a >> 32) * (b & 0xffffffff) */
            if (!emit_local_get(b, la) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_local_get(b, lb) || !emit_i64_const(b, 0xffffffffLL) || !emit_op(b, WASM_OP_I64_AND) ||
                !emit_op(b, WASM_OP_I64_MUL) || !emit_local_set(b, lp10)) { return false; }
            /* mid = (((a & 0xffffffff) * (b & 0xffffffff)) >> 32) + (p01 & 0xffffffff) + (p10 & 0xffffffff) */
            if (!emit_local_get(b, la) || !emit_i64_const(b, 0xffffffffLL) || !emit_op(b, WASM_OP_I64_AND) ||
                !emit_local_get(b, lb) || !emit_i64_const(b, 0xffffffffLL) || !emit_op(b, WASM_OP_I64_AND) ||
                !emit_op(b, WASM_OP_I64_MUL) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_local_get(b, lp01) || !emit_i64_const(b, 0xffffffffLL) || !emit_op(b, WASM_OP_I64_AND) ||
                !emit_op(b, WASM_OP_I64_ADD) ||
                !emit_local_get(b, lp10) || !emit_i64_const(b, 0xffffffffLL) || !emit_op(b, WASM_OP_I64_AND) ||
                !emit_op(b, WASM_OP_I64_ADD) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U)) {
                return false;
            }
            /* hi = (a >> 32) * (b >> 32) + (p01 >> 32) + (p10 >> 32) + (mid >> 32) */
            if (!emit_local_get(b, la) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_local_get(b, lb) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_op(b, WASM_OP_I64_MUL) || !emit_op(b, WASM_OP_I64_ADD) ||
                !emit_local_get(b, lp01) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_op(b, WASM_OP_I64_ADD) ||
                !emit_local_get(b, lp10) || !emit_i64_const(b, 32) || !emit_op(b, WASM_OP_I64_SHR_U) ||
                !emit_op(b, WASM_OP_I64_ADD)) {
                return false;
            }
            if (ins->op == IR_SMULH) {
                /* hi -= (a <s 0 ? b : 0) + (b <s 0 ? a : 0) */
                if (!emit_local_get(b, la) || !emit_i64_const(b, 63) || !emit_op(b, WASM_OP_I64_SHR_S) ||
                    !emit_local_get(b, lb) || !emit_op(b, WASM_OP_I64_AND) || !emit_op(b, WASM_OP_I64_SUB) ||
                    !emit_local_get(b, lb) || !emit_i64_const(b, 63) || !emit_op(b, WASM_OP_I64_SHR_S) ||
                    !emit_local_get(b, la) || !emit_op(b, WASM_OP_I64_AND) || !emit_op(b, WASM_OP_I64_SUB)) {
                    return false;
                }
            }
            return emit_local_set(b, g->val_local[id]);
        }

        case IR_SDIV:
        case IR_SREM:
        case IR_ASHR: {
            if (!emit_get_val(g, ins->a) || !emit_sext_narrow(b, ty) ||
                !emit_get_val(g, ins->b) || !emit_sext_narrow(b, ty)) {
                return false;
            }
            uint8_t op = (ins->op == IR_SDIV) ? (is64 ? WASM_OP_I64_DIV_S : WASM_OP_I32_DIV_S)
                       : (ins->op == IR_SREM) ? (is64 ? WASM_OP_I64_REM_S : WASM_OP_I32_REM_S)
                                              : (is64 ? WASM_OP_I64_SHR_S : WASM_OP_I32_SHR_S);
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_UDIV:
        case IR_UREM:
        case IR_LSHR:
        case IR_ROTR: {
            if (!emit_get_val(g, ins->a) || !emit_zext_narrow(b, ty) ||
                !emit_get_val(g, ins->b) || !emit_zext_narrow(b, ty)) {
                return false;
            }
            uint8_t op = (ins->op == IR_UDIV) ? (is64 ? WASM_OP_I64_DIV_U : WASM_OP_I32_DIV_U)
                       : (ins->op == IR_UREM) ? (is64 ? WASM_OP_I64_REM_U : WASM_OP_I32_REM_U)
                       : (ins->op == IR_LSHR) ? (is64 ? WASM_OP_I64_SHR_U : WASM_OP_I32_SHR_U)
                                              : (is64 ? WASM_OP_I64_ROTR  : WASM_OP_I32_ROTR);
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_NEG:
            if (is64) {
                return emit_i64_const(b, 0) && emit_get_val(g, ins->a) &&
                       emit_op(b, WASM_OP_I64_SUB) && emit_local_set(b, g->val_local[id]);
            }
            return emit_i32_const(b, 0) && emit_get_val(g, ins->a) &&
                   emit_op(b, WASM_OP_I32_SUB) && emit_local_set(b, g->val_local[id]);

        case IR_NOT:
            if (is64) {
                return emit_get_val(g, ins->a) && emit_i64_const(b, -1) &&
                       emit_op(b, WASM_OP_I64_XOR) && emit_local_set(b, g->val_local[id]);
            }
            return emit_get_val(g, ins->a) && emit_i32_const(b, -1) &&
                   emit_op(b, WASM_OP_I32_XOR) && emit_local_set(b, g->val_local[id]);

        case IR_VSPLAT: {
            uint32_t sop = (ty == IR_V16I8) ? 0x0fu
                         : (ty == IR_V8I16) ? 0x10u
                         : (ty == IR_V4I32) ? 0x11u
                         : (ty == IR_V2I64) ? 0x12u
                         : (ty == IR_V4F32) ? 0x13u : 0x14u;
            return emit_get_val(g, ins->a) &&
                   emit_op(b, 0xfdu) && push_uleb(b, sop) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_VLOAD: {
            uint32_t mem_off = 0u;
            return emit_wasm_addr_base(g, ins->a, &mem_off) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0x00u) && /* v128.load */
                   push_uleb(b, 0u) && push_uleb64(b, (uint64_t)mem_off + ins->imm_u64) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_VSTORE: {
            uint32_t mem_off = 0u;
            return emit_wasm_addr_base(g, ins->a, &mem_off) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0x0bu) && /* v128.store */
                   push_uleb(b, 0u) && push_uleb64(b, (uint64_t)mem_off + ins->imm_u64);
        }

        case IR_VADD:
        case IR_VSUB:
        case IR_VMUL:
        case IR_VFDIV:
        case IR_VAND:
        case IR_VOR:
        case IR_VXOR:
        case IR_VSMIN:
        case IR_VSMAX:
        case IR_VUMIN:
        case IR_VUMAX:
        case IR_VCMP:
        case IR_VSELECT:
        case IR_VMOVMASK:
        case IR_VPACK:
        case IR_VBITCAST:
        case IR_VSHUFFLE:
        case IR_VEXT:
        case IR_VSHIFT:
            return emit_wasm_value_expr(g, id) && emit_local_set(b, g->val_local[id]);

        case IR_VSADDLP: {
            return emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, 0xc7u) &&
                   emit_get_val(g, ins->a) && emit_op(b, 0xfdu) && push_uleb(b, 0xc8u) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xceu) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_VSMUL_SUM: {
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xdcu) &&
                   emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xddu) &&
                   emit_op(b, 0xfdu) && push_uleb(b, 0xceu) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_VREDUCE_ADD:
        case IR_VREDUCE_AND:
        case IR_VREDUCE_OR:
        case IR_VREDUCE_XOR:
        case IR_VREDUCE_SMIN:
        case IR_VREDUCE_SMAX:
        case IR_VREDUCE_UMIN:
        case IR_VREDUCE_UMAX: {
            uint32_t vl = g->val_local[ins->a];
            uint32_t dst = g->val_local[id];
            bool is_minmax = (ins->op == IR_VREDUCE_SMIN || ins->op == IR_VREDUCE_SMAX ||
                              ins->op == IR_VREDUCE_UMIN || ins->op == IR_VREDUCE_UMAX);
            bool is_unsigned = (ins->op == IR_VREDUCE_UMIN || ins->op == IR_VREDUCE_UMAX);
            if (ty == IR_F32 || ty == IR_F64) {
                uint32_t ext_op = (ty == IR_F32) ? 0x1fu : 0x21u;
                uint8_t nlanes = (ty == IR_F32) ? 4u : 2u;
                uint8_t comb = (ins->op == IR_VREDUCE_SMIN || ins->op == IR_VREDUCE_UMIN)
                                   ? (ty == IR_F32 ? WASM_OP_F32_MIN : WASM_OP_F64_MIN)
                               : (ins->op == IR_VREDUCE_SMAX || ins->op == IR_VREDUCE_UMAX)
                                   ? (ty == IR_F32 ? WASM_OP_F32_MAX : WASM_OP_F64_MAX)
                                   : (ty == IR_F32 ? WASM_OP_F32_ADD : WASM_OP_F64_ADD);
                if (!emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                    !emit_op(b, 0u)) {
                    return false;
                }
                for (uint8_t lane = 1u; lane < nlanes; lane++) {
                    if (!emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                        !emit_op(b, lane) || !emit_op(b, comb)) {
                        return false;
                    }
                }
                return emit_local_set(b, dst);
            }
            if (ty == IR_I64) {
                if (is_minmax) {
                    uint8_t cmp_op = (ins->op == IR_VREDUCE_SMIN) ? WASM_OP_I64_LT_S
                                   : (ins->op == IR_VREDUCE_SMAX) ? WASM_OP_I64_GT_S
                                   : (ins->op == IR_VREDUCE_UMIN) ? WASM_OP_I64_LT_U
                                                                  : WASM_OP_I64_GT_U;
                    return emit_local_get(b, vl) && emit_op(b, 0xfdu) && push_uleb(b, 0x1du) && emit_op(b, 0u) &&
                           emit_local_get(b, vl) && emit_op(b, 0xfdu) && push_uleb(b, 0x1du) && emit_op(b, 1u) &&
                           emit_local_get(b, vl) && emit_op(b, 0xfdu) && push_uleb(b, 0x1du) && emit_op(b, 0u) &&
                           emit_local_get(b, vl) && emit_op(b, 0xfdu) && push_uleb(b, 0x1du) && emit_op(b, 1u) &&
                           emit_op(b, cmp_op) && emit_op(b, WASM_OP_SELECT) &&
                           emit_local_set(b, dst);
                }
                uint8_t comb = (ins->op == IR_VREDUCE_ADD) ? WASM_OP_I64_ADD
                             : (ins->op == IR_VREDUCE_AND) ? WASM_OP_I64_AND
                             : (ins->op == IR_VREDUCE_OR)  ? WASM_OP_I64_OR
                                                           : WASM_OP_I64_XOR;
                return emit_local_get(b, vl) && emit_op(b, 0xfdu) && push_uleb(b, 0x1du) && emit_op(b, 0u) &&
                       emit_local_get(b, vl) && emit_op(b, 0xfdu) && push_uleb(b, 0x1du) && emit_op(b, 1u) &&
                       emit_op(b, comb) &&
                       emit_local_set(b, dst);
            }
            /* IR_I8 (16 lanes), IR_I16 (8 lanes), IR_I32 (4 lanes) -> i32 local */
            uint32_t ext_op = (ty == IR_I8)  ? (is_unsigned ? 0x16u : 0x15u)
                            : (ty == IR_I16) ? (is_unsigned ? 0x19u : 0x18u)
                                             : 0x1bu;
            uint8_t nlanes = (ty == IR_I8) ? 16u : (ty == IR_I16 ? 8u : 4u);
            if (is_minmax) {
                uint8_t cmp_op = (ins->op == IR_VREDUCE_SMIN) ? WASM_OP_I32_LT_S
                               : (ins->op == IR_VREDUCE_SMAX) ? WASM_OP_I32_GT_S
                               : (ins->op == IR_VREDUCE_UMIN) ? WASM_OP_I32_LT_U
                                                              : WASM_OP_I32_GT_U;
                if (!emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                    !emit_op(b, 0u) || !emit_local_set(b, dst)) {
                    return false;
                }
                for (uint8_t lane = 1u; lane < nlanes; lane++) {
                    if (!emit_local_get(b, dst) ||
                        !emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                        !emit_op(b, lane) ||
                        !emit_local_get(b, dst) ||
                        !emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                        !emit_op(b, lane) ||
                        !emit_op(b, cmp_op) || !emit_op(b, WASM_OP_SELECT) ||
                        !emit_local_set(b, dst)) {
                        return false;
                    }
                }
                return true;
            }
            uint8_t comb = (ins->op == IR_VREDUCE_ADD) ? WASM_OP_I32_ADD
                         : (ins->op == IR_VREDUCE_AND) ? WASM_OP_I32_AND
                         : (ins->op == IR_VREDUCE_OR)  ? WASM_OP_I32_OR
                                                       : WASM_OP_I32_XOR;
            if (!emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                !emit_op(b, 0u)) {
                return false;
            }
            for (uint8_t lane = 1u; lane < nlanes; lane++) {
                if (!emit_local_get(b, vl) || !emit_op(b, 0xfdu) || !push_uleb(b, ext_op) ||
                    !emit_op(b, lane) || !emit_op(b, comb)) {
                    return false;
                }
            }
            if (ty == IR_I8) {
                if (!emit_i32_const(b, 0xff) || !emit_op(b, WASM_OP_I32_AND)) { return false; }
            } else if (ty == IR_I16) {
                if (!emit_i32_const(b, 0xffff) || !emit_op(b, WASM_OP_I32_AND)) { return false; }
            }
            return emit_local_set(b, dst);
        }

        case IR_CLZ:
        case IR_CTZ:
        case IR_POPCNT: {
            ZeusIrType aty = (ZeusIrType)g->fn->insts[ins->a].type;
            bool a64 = (aty == IR_I64);
            if (!emit_get_val(g, ins->a)) { return false; }
            uint8_t op = (ins->op == IR_CLZ) ? (a64 ? WASM_OP_I64_CLZ : WASM_OP_I32_CLZ)
                       : (ins->op == IR_CTZ) ? (a64 ? WASM_OP_I64_CTZ : WASM_OP_I32_CTZ)
                                             : (a64 ? WASM_OP_I64_POPCNT : WASM_OP_I32_POPCNT);
            if (!emit_op(b, op)) { return false; }
            if (a64 && ty != IR_I64) {
                if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
            }
            return emit_local_set(b, g->val_local[id]);
        }

        case IR_BSWAP: {
            if (!emit_get_val(g, ins->a)) { return false; }
            if (ty == IR_I16) {
                return emit_local_set(b, g->loc_tmp_i32) &&
                       emit_local_get(b, g->loc_tmp_i32) && emit_i32_const(b, 8) &&
                       emit_op(b, WASM_OP_I32_SHL) && emit_i32_const(b, 0xff00) &&
                       emit_op(b, WASM_OP_I32_AND) &&
                       emit_local_get(b, g->loc_tmp_i32) && emit_i32_const(b, 8) &&
                       emit_op(b, WASM_OP_I32_SHR_U) && emit_i32_const(b, 0xff) &&
                       emit_op(b, WASM_OP_I32_AND) &&
                       emit_op(b, WASM_OP_I32_OR) && emit_local_set(b, g->val_local[id]);
            }
            if (ty == IR_I32) {
                uint32_t t = g->loc_tmp_i32;
                return emit_local_set(b, t) &&
                       emit_local_get(b, t) && emit_i32_const(b, 24) && emit_op(b, WASM_OP_I32_SHL) &&
                       emit_local_get(b, t) && emit_i32_const(b, 8) && emit_op(b, WASM_OP_I32_SHL) &&
                       emit_i32_const(b, 0x00ff0000) && emit_op(b, WASM_OP_I32_AND) && emit_op(b, WASM_OP_I32_OR) &&
                       emit_local_get(b, t) && emit_i32_const(b, 8) && emit_op(b, WASM_OP_I32_SHR_U) &&
                       emit_i32_const(b, 0x0000ff00) && emit_op(b, WASM_OP_I32_AND) && emit_op(b, WASM_OP_I32_OR) &&
                       emit_local_get(b, t) && emit_i32_const(b, 24) && emit_op(b, WASM_OP_I32_SHR_U) &&
                       emit_op(b, WASM_OP_I32_OR) && emit_local_set(b, g->val_local[id]);
            }
            /* 64-bit byte swap */
            uint32_t t = g->loc_tmp_i64;
            if (!emit_local_set(b, t)) { return false; }
            for (int byte = 0; byte < 8; byte++) {
                int sh = (7 - 2 * byte) * 8;
                if (!emit_local_get(b, t)) { return false; }
                if (sh > 0) {
                    if (!emit_i64_const(b, sh) || !emit_op(b, WASM_OP_I64_SHL)) { return false; }
                } else {
                    if (!emit_i64_const(b, -sh) || !emit_op(b, WASM_OP_I64_SHR_U)) { return false; }
                }
                if (!emit_i64_const(b, (int64_t)(UINT64_C(0xff) << ((7 - byte) * 8))) ||
                    !emit_op(b, WASM_OP_I64_AND)) {
                    return false;
                }
                if (byte > 0 && !emit_op(b, WASM_OP_I64_OR)) { return false; }
            }
            return emit_local_set(b, g->val_local[id]);
        }

        case IR_CRC32:
        case IR_VAES:
        case IR_VSHA256:
        case IR_VNEON:
            return false;

        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FDIV: {
            bool f64 = (ty == IR_F64);
            if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
            uint8_t op = (ins->op == IR_FADD) ? (f64 ? WASM_OP_F64_ADD : WASM_OP_F32_ADD)
                       : (ins->op == IR_FSUB) ? (f64 ? WASM_OP_F64_SUB : WASM_OP_F32_SUB)
                       : (ins->op == IR_FMUL) ? (f64 ? WASM_OP_F64_MUL : WASM_OP_F32_MUL)
                                              : (f64 ? WASM_OP_F64_DIV : WASM_OP_F32_DIV);
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_FNEG:
            return emit_get_val(g, ins->a) &&
                   emit_op(b, ty == IR_F64 ? WASM_OP_F64_NEG : WASM_OP_F32_NEG) &&
                   emit_local_set(b, g->val_local[id]);

        case IR_ICMP: {
            ZeusIrType oty = (ZeusIrType)g->fn->insts[ins->a].type;
            bool o64 = wasm_ty_is_i64(oty, p64);
            bool is_signed = (ins->cmp == IR_CMP_SLT || ins->cmp == IR_CMP_SLE ||
                              ins->cmp == IR_CMP_SGT || ins->cmp == IR_CMP_SGE);
            if (!emit_get_val(g, ins->a)) { return false; }
            if (is_signed ? !emit_sext_narrow(b, oty) : !emit_zext_narrow(b, oty)) { return false; }
            if (!emit_get_val(g, ins->b)) { return false; }
            if (is_signed ? !emit_sext_narrow(b, oty) : !emit_zext_narrow(b, oty)) { return false; }
            uint8_t op = 0u;
            switch ((ZeusIrCmp)ins->cmp) {
                case IR_CMP_EQ:  op = o64 ? WASM_OP_I64_EQ   : WASM_OP_I32_EQ; break;
                case IR_CMP_NE:  op = o64 ? WASM_OP_I64_NE   : WASM_OP_I32_NE; break;
                case IR_CMP_SLT: op = o64 ? WASM_OP_I64_LT_S : WASM_OP_I32_LT_S; break;
                case IR_CMP_SLE: op = o64 ? WASM_OP_I64_LE_S : WASM_OP_I32_LE_S; break;
                case IR_CMP_SGT: op = o64 ? WASM_OP_I64_GT_S : WASM_OP_I32_GT_S; break;
                case IR_CMP_SGE: op = o64 ? WASM_OP_I64_GE_S : WASM_OP_I32_GE_S; break;
                case IR_CMP_ULT: op = o64 ? WASM_OP_I64_LT_U : WASM_OP_I32_LT_U; break;
                case IR_CMP_ULE: op = o64 ? WASM_OP_I64_LE_U : WASM_OP_I32_LE_U; break;
                case IR_CMP_UGT: op = o64 ? WASM_OP_I64_GT_U : WASM_OP_I32_GT_U; break;
                case IR_CMP_UGE: op = o64 ? WASM_OP_I64_GE_U : WASM_OP_I32_GE_U; break;
            }
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_FCMP: {
            bool f64 = (g->fn->insts[ins->a].type == IR_F64);
            if (!emit_get_val(g, ins->a) || !emit_get_val(g, ins->b)) { return false; }
            uint8_t op = 0u;
            switch ((ZeusIrCmp)ins->cmp) {
                case IR_CMP_EQ:  op = f64 ? WASM_OP_F64_EQ : WASM_OP_F32_EQ; break;
                case IR_CMP_NE:  op = f64 ? WASM_OP_F64_NE : WASM_OP_F32_NE; break;
                case IR_CMP_SLT:
                case IR_CMP_ULT: op = f64 ? WASM_OP_F64_LT : WASM_OP_F32_LT; break;
                case IR_CMP_SLE:
                case IR_CMP_ULE: op = f64 ? WASM_OP_F64_LE : WASM_OP_F32_LE; break;
                case IR_CMP_SGT:
                case IR_CMP_UGT: op = f64 ? WASM_OP_F64_GT : WASM_OP_F32_GT; break;
                case IR_CMP_SGE:
                case IR_CMP_UGE: op = f64 ? WASM_OP_F64_GE : WASM_OP_F32_GE; break;
            }
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_SEXT: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (g->is_inline != NULL && g->is_inline[ins->a] != 0u &&
                g->fn->insts[ins->a].op == IR_LOAD) {
                uint32_t mem_off = 0u;
                if (sty == IR_I8 || sty == IR_I16) {
                    if (!emit_wasm_addr_base(g, g->fn->insts[ins->a].a, &mem_off) ||
                        !emit_mem_op(b, sty == IR_I8 ? WASM_OP_I32_LOAD8_S : WASM_OP_I32_LOAD16_S, mem_off)) {
                        return false;
                    }
                    if (ty == IR_I64 && !emit_op(b, WASM_OP_I64_EXTEND_I32_S)) { return false; }
                    return emit_local_set(b, g->val_local[id]);
                }
                if (sty == IR_I32 && ty == IR_I64) {
                    return emit_wasm_addr_base(g, g->fn->insts[ins->a].a, &mem_off) &&
                           emit_mem_op(b, WASM_OP_I64_LOAD32_S, mem_off) &&
                           emit_local_set(b, g->val_local[id]);
                }
            }
            if (!emit_get_val(g, ins->a) || !emit_sext_narrow(b, sty)) { return false; }
            if (ty == IR_I64 && sty != IR_I64) {
                if (!emit_op(b, WASM_OP_I64_EXTEND_I32_S)) { return false; }
            }
            return emit_local_set(b, g->val_local[id]);
        }

        case IR_ZEXT: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (sty == IR_I32 && ty == IR_I64 && g->is_inline != NULL &&
                g->is_inline[ins->a] != 0u && g->fn->insts[ins->a].op == IR_LOAD) {
                uint32_t mem_off = 0u;
                return emit_wasm_addr_base(g, g->fn->insts[ins->a].a, &mem_off) &&
                       emit_mem_op(b, WASM_OP_I64_LOAD32_U, mem_off) &&
                       emit_local_set(b, g->val_local[id]);
            }
            if (!emit_get_val(g, ins->a) || !emit_zext_narrow(b, sty)) { return false; }
            if (ty == IR_I64 && sty != IR_I64) {
                if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
            }
            return emit_local_set(b, g->val_local[id]);
        }

        case IR_TRUNC: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->a)) { return false; }
            if (sty == IR_I64 && ty != IR_I64) {
                if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
            }
            return emit_zext_narrow(b, ty) && emit_local_set(b, g->val_local[id]);
        }

        case IR_FEXT:
            return emit_get_val(g, ins->a) && emit_op(b, WASM_OP_F64_PROMOTE_F32) &&
                   emit_local_set(b, g->val_local[id]);

        case IR_FTRUNC:
            return emit_get_val(g, ins->a) && emit_op(b, WASM_OP_F32_DEMOTE_F64) &&
                   emit_local_set(b, g->val_local[id]);

        case IR_SITOFP:
        case IR_UITOFP: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            bool is_s = (ins->op == IR_SITOFP);
            if (!emit_get_val(g, ins->a)) { return false; }
            if (is_s ? !emit_sext_narrow(b, sty) : !emit_zext_narrow(b, sty)) { return false; }
            uint8_t op = 0u;
            if (ty == IR_F32) {
                op = (sty == IR_I64) ? (is_s ? WASM_OP_F32_CONVERT_I64_S : WASM_OP_F32_CONVERT_I64_U)
                                     : (is_s ? WASM_OP_F32_CONVERT_I32_S : WASM_OP_F32_CONVERT_I32_U);
            } else {
                op = (sty == IR_I64) ? (is_s ? WASM_OP_F64_CONVERT_I64_S : WASM_OP_F64_CONVERT_I64_U)
                                     : (is_s ? WASM_OP_F64_CONVERT_I32_S : WASM_OP_F64_CONVERT_I32_U);
            }
            return emit_op(b, op) && emit_local_set(b, g->val_local[id]);
        }

        case IR_FPTOSI:
        case IR_FPTOUI: {
            bool sf64 = (g->fn->insts[ins->a].type == IR_F64);
            bool is_s = (ins->op == IR_FPTOSI);
            if (!emit_get_val(g, ins->a)) { return false; }
            /* Use WebAssembly 2.0 saturating trunc_sat (0xFC 0x00..0x07) to match
             * Clang/LLVM WASM and native ARM64 fcvtzs/fcvtzu without trapping on Inf/NaN. */
            uint32_t subop = (ty == IR_I64 ? 4u : 0u) + (sf64 ? 2u : 0u) + (is_s ? 0u : 1u);
            return zeus_buf_push_u8(b, 0xfcu) && push_uleb(b, subop) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_CAS: {
            bool a64 = wasm_ty_is_i64(ty, p64);
            if (g->wm->use_threads) {
                uint32_t subop = (ty == IR_I8) ? 0x4au
                               : (ty == IR_I16) ? 0x4bu
                               : a64 ? 0x49u : 0x48u;
                uint32_t al = (ty == IR_I8) ? 0u : (ty == IR_I16) ? 1u : a64 ? 3u : 2u;
                return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) && emit_get_val(g, ins->c) &&
                       zeus_buf_push_u8(b, 0xfeu) && push_uleb(b, subop) &&
                       push_uleb(b, al) && push_uleb64(b, 0u) &&
                       emit_local_set(b, g->val_local[id]);
            }
            uint8_t ld_op = (ty == IR_I8) ? WASM_OP_I32_LOAD8_U
                          : (ty == IR_I16) ? WASM_OP_I32_LOAD16_U
                          : a64 ? WASM_OP_I64_LOAD : WASM_OP_I32_LOAD;
            uint8_t st_op = (ty == IR_I8) ? WASM_OP_I32_STORE8
                          : (ty == IR_I16) ? WASM_OP_I32_STORE16
                          : a64 ? WASM_OP_I64_STORE : WASM_OP_I32_STORE;
            /* old = *ptr; val_local[id] = old; */
            if (!emit_get_val(g, ins->a) || !emit_mem_op(b, ld_op, 0u) ||
                !emit_op(b, WASM_OP_LOCAL_TEE) || !push_uleb(b, g->val_local[id])) {
                return false;
            }
            /* compare old == expected (masked for 8/16-bit) */
            if (!emit_get_val(g, ins->b)) { return false; }
            if (ty == IR_I8) {
                if (!emit_i32_const(b, 0xff) || !emit_op(b, WASM_OP_I32_AND)) { return false; }
            } else if (ty == IR_I16) {
                if (!emit_i32_const(b, 0xffff) || !emit_op(b, WASM_OP_I32_AND)) { return false; }
            }
            if (!emit_op(b, a64 ? WASM_OP_I64_EQ : WASM_OP_I32_EQ) ||
                !emit_op(b, WASM_OP_IF) || !zeus_buf_push_u8(b, WASM_TYPE_VOID) ||
                !emit_get_val(g, ins->a) || !emit_get_val(g, ins->c) ||
                !emit_mem_op(b, st_op, 0u) ||
                !emit_op(b, WASM_OP_END)) {
                return false;
            }
            return true;
        }

        case IR_ATOMIC_LOAD: {
            bool a64 = wasm_ty_is_i64(ty, p64);
            if (g->wm->use_threads) {
                uint32_t subop = (ty == IR_I8) ? 0x12u
                               : (ty == IR_I16) ? 0x13u
                               : a64 ? 0x11u : 0x10u;
                uint32_t al = (ty == IR_I8) ? 0u : (ty == IR_I16) ? 1u : a64 ? 3u : 2u;
                return emit_get_val(g, ins->a) &&
                       zeus_buf_push_u8(b, 0xfeu) && push_uleb(b, subop) &&
                       push_uleb(b, al) && push_uleb64(b, 0u) &&
                       emit_local_set(b, g->val_local[id]);
            }
            uint8_t ld_op = (ty == IR_I8) ? WASM_OP_I32_LOAD8_U
                          : (ty == IR_I16) ? WASM_OP_I32_LOAD16_U
                          : a64 ? WASM_OP_I64_LOAD : WASM_OP_I32_LOAD;
            return emit_get_val(g, ins->a) && emit_mem_op(b, ld_op, 0u) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_ATOMIC_STORE: {
            ZeusIrType vty = (ZeusIrType)g->fn->insts[ins->b].type;
            bool a64 = wasm_ty_is_i64(vty, p64);
            if (g->wm->use_threads) {
                uint32_t subop = (vty == IR_I8) ? 0x19u
                               : (vty == IR_I16) ? 0x1au
                               : a64 ? 0x18u : 0x17u;
                uint32_t al = (vty == IR_I8) ? 0u : (vty == IR_I16) ? 1u : a64 ? 3u : 2u;
                return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                       zeus_buf_push_u8(b, 0xfeu) && push_uleb(b, subop) &&
                       push_uleb(b, al) && push_uleb64(b, 0u);
            }
            uint8_t st_op = (vty == IR_I8) ? WASM_OP_I32_STORE8
                          : (vty == IR_I16) ? WASM_OP_I32_STORE16
                          : a64 ? WASM_OP_I64_STORE : WASM_OP_I32_STORE;
            return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                   emit_mem_op(b, st_op, 0u);
        }

        case IR_ATOMIC_RMW: {
            bool a64 = wasm_ty_is_i64(ty, p64);
            if (g->wm->use_threads) {
                uint32_t base_op = 0x1eu; /* IR_RMW_ADD */
                switch (ins->cmp) {
                    case IR_RMW_ADD:  base_op = 0x1eu; break;
                    case IR_RMW_SUB:  base_op = 0x25u; break;
                    case IR_RMW_AND:  base_op = 0x2cu; break;
                    case IR_RMW_OR:   base_op = 0x33u; break;
                    case IR_RMW_XOR:  base_op = 0x3au; break;
                    case IR_RMW_XCHG: base_op = 0x41u; break;
                    default: break;
                }
                uint32_t off = a64 ? 1u : (ty == IR_I8) ? 2u : (ty == IR_I16) ? 3u : 0u;
                uint32_t al = (ty == IR_I8) ? 0u : (ty == IR_I16) ? 1u : a64 ? 3u : 2u;
                return emit_get_val(g, ins->a) && emit_get_val(g, ins->b) &&
                       zeus_buf_push_u8(b, 0xfeu) && push_uleb(b, base_op + off) &&
                       push_uleb(b, al) && push_uleb64(b, 0u) &&
                       emit_local_set(b, g->val_local[id]);
            }
            uint8_t ld_op = (ty == IR_I8) ? WASM_OP_I32_LOAD8_U
                          : (ty == IR_I16) ? WASM_OP_I32_LOAD16_U
                          : a64 ? WASM_OP_I64_LOAD : WASM_OP_I32_LOAD;
            uint8_t st_op = (ty == IR_I8) ? WASM_OP_I32_STORE8
                          : (ty == IR_I16) ? WASM_OP_I32_STORE16
                          : a64 ? WASM_OP_I64_STORE : WASM_OP_I32_STORE;
            /* old = *ptr; val_local[id] = old; *ptr = (rmw_op == XCHG ? val : old op val) */
            if (!emit_get_val(g, ins->a) || !emit_mem_op(b, ld_op, 0u) ||
                !emit_local_set(b, g->val_local[id])) {
                return false;
            }
            if (!emit_get_val(g, ins->a)) { return false; }
            if (ins->cmp == IR_RMW_XCHG) {
                if (!emit_get_val(g, ins->b)) { return false; }
            } else {
                uint8_t alu_op = WASM_OP_I32_ADD;
                switch (ins->cmp) {
                    case IR_RMW_ADD: alu_op = a64 ? WASM_OP_I64_ADD : WASM_OP_I32_ADD; break;
                    case IR_RMW_SUB: alu_op = a64 ? WASM_OP_I64_SUB : WASM_OP_I32_SUB; break;
                    case IR_RMW_AND: alu_op = a64 ? WASM_OP_I64_AND : WASM_OP_I32_AND; break;
                    case IR_RMW_OR:  alu_op = a64 ? WASM_OP_I64_OR  : WASM_OP_I32_OR;  break;
                    case IR_RMW_XOR: alu_op = a64 ? WASM_OP_I64_XOR : WASM_OP_I32_XOR; break;
                    default: break;
                }
                if (!emit_local_get(b, g->val_local[id]) || !emit_get_val(g, ins->b) ||
                    !emit_op(b, alu_op)) {
                    return false;
                }
            }
            return emit_mem_op(b, st_op, 0u);
        }

        case IR_ATOMIC_LOAD16:
        case IR_ATOMIC_STORE16:
        case IR_ATOMIC_CAS16:
            return false;

        case IR_FENCE:
            if (g->wm->use_threads) {
                return zeus_buf_push_u8(b, 0xfeu) &&
                       zeus_buf_push_u8(b, 0x03u) &&
                       zeus_buf_push_u8(b, 0x00u);
            }
            return true;

        case IR_CPUID:
            return emit_get_val(g, ins->a) && emit_i64_const(b, 0) && emit_mem_op(b, 0x37u, 0u) &&
                   emit_get_val(g, ins->a) && emit_i64_const(b, 0) && emit_mem_op(b, 0x37u, 8u);

        case IR_GS_LOAD:
            return ((ty == IR_I64) ? emit_i64_const(b, 0) : emit_i32_const(b, 0)) &&
                   emit_op(b, WASM_OP_LOCAL_SET) &&
                   push_uleb(b, g->val_local[id]);

        case IR_DYN_ALLOCA:
            return emit_global_get(b, 0u) &&
                   emit_get_val(g, ins->a) &&
                   emit_ptr_const(b, p64, 15u) &&
                   emit_ptr_add(b, p64) &&
                   emit_ptr_const(b, p64, (uint64_t)(int64_t)-16) &&
                   emit_ptr_and(b, p64) &&
                   emit_ptr_sub(b, p64) &&
                   emit_op(b, WASM_OP_LOCAL_TEE) &&
                   push_uleb(b, g->val_local[id]) &&
                   emit_global_set(b, 0u);

        case IR_SELECT: {
            ZeusIrType cty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->b) || !emit_get_val(g, ins->c) || !emit_get_val(g, ins->a)) {
                return false;
            }
            if (wasm_ty_is_i64(cty, p64)) {
                if (!emit_i64_const(b, 0) || !emit_op(b, WASM_OP_I64_NE)) { return false; }
            }
            return emit_op(b, WASM_OP_SELECT) && emit_local_set(b, g->val_local[id]);
        }

        case IR_VA_START:
            return emit_get_val(g, ins->a) &&
                   emit_local_get(b, g->loc_va_in) &&
                   emit_ptr_store(b, p64, 0u);

        case IR_VA_ARG: {
            bool is_byval = (ins->imm_u64 & (UINT64_C(1) << 63)) != 0u;
            uint64_t raw_sz = ins->imm_u64 & ~(UINT64_C(1) << 63);
            uint32_t step = align_u32((uint32_t)(raw_sz > 0u ? raw_sz : 8u), 8u);
            /* Load current va ptr into loc_tmp_ptr */
            if (!emit_get_val(g, ins->a) || !emit_ptr_load(b, p64, 0u) ||
                !emit_local_set(b, g->loc_tmp_ptr)) {
                return false;
            }
            /* Advance [ap] = ptr + step */
            if (!emit_get_val(g, ins->a) || !emit_local_get(b, g->loc_tmp_ptr) ||
                !emit_ptr_const(b, p64, (uint64_t)step) || !emit_ptr_add(b, p64) ||
                !emit_ptr_store(b, p64, 0u)) {
                return false;
            }
            if (is_byval) {
                return emit_local_get(b, g->loc_tmp_ptr) && emit_local_set(b, g->val_local[id]);
            }
            uint8_t lop = wasm_ty_is_i64(ty, p64) ? WASM_OP_I64_LOAD
                        : (ty == IR_F64) ? WASM_OP_F64_LOAD
                        : (ty == IR_F32) ? WASM_OP_F32_LOAD
                        : (ty == IR_I8)  ? WASM_OP_I32_LOAD8_U
                        : (ty == IR_I16) ? WASM_OP_I32_LOAD16_U
                                         : WASM_OP_I32_LOAD;
            return emit_local_get(b, g->loc_tmp_ptr) && emit_mem_op(b, lop, 0u) &&
                   emit_local_set(b, g->val_local[id]);
        }

        case IR_CALL: {
            if (ins->a == ZEUS_IR_NONE && ins->sym.ptr != NULL) {
                /* WASM Exception Handling longjmp(env, val) -> throw $longjmp_tag(env, val ? val : 1) */
                if (g->wm->use_eh && is_valid_wasm_longjmp_call(g->fn, ins)) {
                    uint32_t a0 = g->fn->arg_pool[ins->arg_start + 0u];
                    uint32_t a1 = g->fn->arg_pool[ins->arg_start + 1u];
                    if (!emit_get_val(g, a0) || !emit_get_val(g, a1)) { return false; }
                    if (g->fn->insts[a1].type == IR_I64) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    return emit_op(b, WASM_OP_LOCAL_TEE) && push_uleb(b, g->loc_tmp_i32) &&
                           emit_i32_const(b, 1) &&
                           emit_local_get(b, g->loc_tmp_i32) &&
                           emit_op(b, WASM_OP_SELECT) &&
                           emit_op(b, WASM_OP_THROW) && push_uleb(b, 0u);
                }
                /* Native WASM IEEE-754 hardware math (f64/f32 abs & sqrt) + branchless int abs
                 * (only when not locally defined in this module) */
                const WasmFuncInfo *inline_fi = find_wasm_func(g->wm, ins->sym.ptr);
                if (ins->arg_count == 1u && ins->call != NULL && !ins->call->is_variadic &&
                    ins->call->ret_abi.kind == ABI_SCALAR &&
                    (inline_fi == NULL || inline_fi->is_import) &&
                    (g->fn->name.ptr == NULL || strcmp(g->fn->name.ptr, ins->sym.ptr) != 0)) {
                    uint32_t a0 = g->fn->arg_pool[ins->arg_start];
                    if (a0 < g->fn->inst_count && g->fn->insts[a0].type == ty) {
                        if (ty == IR_F64 && strcmp(ins->sym.ptr, "fabs") == 0) {
                            return emit_get_val(g, a0) && emit_op(b, WASM_OP_F64_ABS) &&
                                   emit_local_set(b, g->val_local[id]);
                        }
                        if (ty == IR_F32 && strcmp(ins->sym.ptr, "fabsf") == 0) {
                            return emit_get_val(g, a0) && emit_op(b, WASM_OP_F32_ABS) &&
                                   emit_local_set(b, g->val_local[id]);
                        }
                        if (ty == IR_F64 && strcmp(ins->sym.ptr, "sqrt") == 0) {
                            return emit_get_val(g, a0) && emit_op(b, WASM_OP_F64_SQRT) &&
                                   emit_local_set(b, g->val_local[id]);
                        }
                        if (ty == IR_F32 && strcmp(ins->sym.ptr, "sqrtf") == 0) {
                            return emit_get_val(g, a0) && emit_op(b, WASM_OP_F32_SQRT) &&
                                   emit_local_set(b, g->val_local[id]);
                        }
                        if (ty == IR_I32 &&
                            (strcmp(ins->sym.ptr, "abs") == 0 || strcmp(ins->sym.ptr, "labs") == 0)) {
                            return emit_get_val(g, a0) &&
                                   emit_op(b, WASM_OP_LOCAL_TEE) && push_uleb(b, g->loc_tmp_i32) &&
                                   emit_i32_const(b, 0) &&
                                   emit_local_get(b, g->loc_tmp_i32) &&
                                   emit_op(b, WASM_OP_I32_SUB) &&
                                   emit_local_get(b, g->loc_tmp_i32) &&
                                   emit_i32_const(b, 0) &&
                                   emit_op(b, WASM_OP_I32_GE_S) &&
                                   emit_op(b, WASM_OP_SELECT) &&
                                   emit_local_set(b, g->val_local[id]);
                        }
                        if (ty == IR_I64 && strcmp(ins->sym.ptr, "llabs") == 0) {
                            return emit_get_val(g, a0) &&
                                   emit_op(b, WASM_OP_LOCAL_TEE) && push_uleb(b, g->loc_tmp_i64) &&
                                   emit_i64_const(b, 0) &&
                                   emit_local_get(b, g->loc_tmp_i64) &&
                                   emit_op(b, WASM_OP_I64_SUB) &&
                                   emit_local_get(b, g->loc_tmp_i64) &&
                                   emit_i64_const(b, 0) &&
                                   emit_op(b, WASM_OP_I64_GE_S) &&
                                   emit_op(b, WASM_OP_SELECT) &&
                                   emit_local_set(b, g->val_local[id]);
                        }
                    }
                }
                if (strcmp(ins->sym.ptr, "__builtin_wasm_memory_atomic_wait32") == 0 &&
                    ins->arg_count == 3u) {
                    uint32_t a0 = g->fn->arg_pool[ins->arg_start + 0u];
                    uint32_t a1 = g->fn->arg_pool[ins->arg_start + 1u];
                    uint32_t a2 = g->fn->arg_pool[ins->arg_start + 2u];
                    ZeusIrType t0 = (ZeusIrType)g->fn->insts[a0].type;
                    ZeusIrType t1 = (ZeusIrType)g->fn->insts[a1].type;
                    ZeusIrType t2 = (ZeusIrType)g->fn->insts[a2].type;
                    if (!emit_get_val(g, a0)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a1)) { return false; }
                    if (wasm_ty_is_i64(t1, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a2)) { return false; }
                    if (!wasm_ty_is_i64(t2, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_S)) { return false; }
                    }
                    if (!zeus_buf_push_u8(b, 0xfeu) || !push_uleb(b, 0x01u) ||
                        !push_uleb(b, 2u) || !push_uleb64(b, 0u)) {
                        return false;
                    }
                    if (ty == IR_VOID) { return emit_op(b, WASM_OP_DROP); }
                    return emit_local_set(b, g->val_local[id]);
                }
                if (strcmp(ins->sym.ptr, "__builtin_wasm_memory_atomic_notify") == 0 &&
                    ins->arg_count == 2u) {
                    uint32_t a0 = g->fn->arg_pool[ins->arg_start + 0u];
                    uint32_t a1 = g->fn->arg_pool[ins->arg_start + 1u];
                    ZeusIrType t0 = (ZeusIrType)g->fn->insts[a0].type;
                    ZeusIrType t1 = (ZeusIrType)g->fn->insts[a1].type;
                    if (!emit_get_val(g, a0)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a1)) { return false; }
                    if (wasm_ty_is_i64(t1, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!zeus_buf_push_u8(b, 0xfeu) || !push_uleb(b, 0x00u) ||
                        !push_uleb(b, 2u) || !push_uleb64(b, 0u)) {
                        return false;
                    }
                    if (ty == IR_VOID) { return emit_op(b, WASM_OP_DROP); }
                    return emit_local_set(b, g->val_local[id]);
                }
                if (strcmp(ins->sym.ptr, "__builtin_wasm_memory_size") == 0 && ins->arg_count == 1u) {
                    if (!emit_op(b, WASM_OP_MEMORY_SIZE) || !zeus_buf_push_u8(b, 0x00u)) { return false; }
                    if (p64 && !wasm_ty_is_i64(ty, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(ty, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    }
                    if (ty == IR_VOID) { return emit_op(b, WASM_OP_DROP); }
                    return emit_local_set(b, g->val_local[id]);
                }
                if (strcmp(ins->sym.ptr, "__builtin_wasm_memory_grow") == 0 && ins->arg_count == 2u) {
                    uint32_t a1 = g->fn->arg_pool[ins->arg_start + 1u];
                    if (!emit_get_val(g, a1)) { return false; }
                    ZeusIrType a1ty = (ZeusIrType)g->fn->insts[a1].type;
                    if (p64 && !wasm_ty_is_i64(a1ty, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(a1ty, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_op(b, WASM_OP_MEMORY_GROW) || !zeus_buf_push_u8(b, 0x00u)) { return false; }
                    if (p64 && !wasm_ty_is_i64(ty, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(ty, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_S)) { return false; }
                    }
                    if (ty == IR_VOID) { return emit_op(b, WASM_OP_DROP); }
                    return emit_local_set(b, g->val_local[id]);
                }
                if (strcmp(ins->sym.ptr, "__builtin_wasm_memory_copy") == 0 && ins->arg_count == 3u) {
                    uint32_t a0 = g->fn->arg_pool[ins->arg_start + 0u];
                    uint32_t a1 = g->fn->arg_pool[ins->arg_start + 1u];
                    uint32_t a2 = g->fn->arg_pool[ins->arg_start + 2u];
                    ZeusIrType t0 = (ZeusIrType)g->fn->insts[a0].type;
                    ZeusIrType t1 = (ZeusIrType)g->fn->insts[a1].type;
                    ZeusIrType t2 = (ZeusIrType)g->fn->insts[a2].type;
                    if (!emit_get_val(g, a0)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a1)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t1, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t1, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a2)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t2, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t2, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    return zeus_buf_push_u8(b, 0xfcu) && push_uleb(b, 0x0au) &&
                           zeus_buf_push_u8(b, 0x00u) && zeus_buf_push_u8(b, 0x00u);
                }
                if (strcmp(ins->sym.ptr, "__builtin_wasm_memory_fill") == 0 && ins->arg_count == 3u) {
                    uint32_t a0 = g->fn->arg_pool[ins->arg_start + 0u];
                    uint32_t a1 = g->fn->arg_pool[ins->arg_start + 1u];
                    uint32_t a2 = g->fn->arg_pool[ins->arg_start + 2u];
                    ZeusIrType t0 = (ZeusIrType)g->fn->insts[a0].type;
                    ZeusIrType t1 = (ZeusIrType)g->fn->insts[a1].type;
                    ZeusIrType t2 = (ZeusIrType)g->fn->insts[a2].type;
                    if (!emit_get_val(g, a0)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t0, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a1)) { return false; }
                    if (wasm_ty_is_i64(t1, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    if (!emit_get_val(g, a2)) { return false; }
                    if (p64 && !wasm_ty_is_i64(t2, p64)) {
                        if (!emit_op(b, WASM_OP_I64_EXTEND_I32_U)) { return false; }
                    } else if (!p64 && wasm_ty_is_i64(t2, p64)) {
                        if (!emit_op(b, WASM_OP_I32_WRAP_I64)) { return false; }
                    }
                    return zeus_buf_push_u8(b, 0xfcu) && push_uleb(b, 0x0bu) &&
                           zeus_buf_push_u8(b, 0x00u);
                }
            }
            bool sret = (ins->call->ret_abi.kind != ABI_SCALAR);
            uint32_t fixed = ins->call->is_variadic ? ins->call->fixed_arg_count : ins->arg_count;

            /* If variadic, pack extra args into [fp + call_va_off] */
            if (ins->call->is_variadic) {
                uint32_t voff = 0u;
                for (uint32_t k = fixed; k < ins->arg_count; k++) {
                    uint32_t aid = g->fn->arg_pool[ins->arg_start + k];
                    const ZeusAbiType *aabi = &ins->call->arg_abis[k];
                    if (aabi->kind == ABI_SCALAR) {
                        ZeusIrType aty = (ZeusIrType)g->fn->insts[aid].type;
                        if (!emit_local_get(b, g->loc_fp) ||
                            !emit_ptr_const(b, p64, (uint64_t)(g->call_va_off + voff)) ||
                            !emit_ptr_add(b, p64) ||
                            !emit_get_val(g, aid)) {
                            return false;
                        }
                        uint8_t sop = wasm_ty_is_i64(aty, p64) ? WASM_OP_I64_STORE
                                    : (aty == IR_F64) ? WASM_OP_F64_STORE
                                    : (aty == IR_F32) ? WASM_OP_F32_STORE
                                                      : WASM_OP_I32_STORE;
                        if (!emit_mem_op(b, sop, 0u)) { return false; }
                        voff += 8u;
                    } else {
                        if (!emit_local_get(b, g->loc_fp) ||
                            !emit_ptr_const(b, p64, (uint64_t)(g->call_va_off + voff)) ||
                            !emit_ptr_add(b, p64) ||
                            !emit_local_set(b, g->loc_tmp_ptr) ||
                            !emit_get_val(g, aid) ||
                            !emit_local_set(b, g->loc_tmp_ptr_b) ||
                            !emit_memcpy_inline(g, g->loc_tmp_ptr, g->loc_tmp_ptr_b, aabi->size)) {
                            return false;
                        }
                        voff += align_u32(aabi->size > 0u ? aabi->size : 8u, 8u);
                    }
                }
            }

            /* Resolve direct callee first so we can match exact WASM signature arity
             * (e.g. WASI _start calling main() when main is defined as main(int, char**)) */
            const WasmFuncInfo *callee = NULL;
            const WasmSig *csig = NULL;
            if (ins->a == ZEUS_IR_NONE) {
                callee = find_wasm_func(g->wm, ins->sym.ptr);
                if (callee == NULL) {
                    wasm_err(g->wm->diags, p64 ? "wasm64: call to unknown function"
                                               : "wasm32: call to unknown function");
                    return false;
                }
                csig = &g->wm->sigs[callee->type_idx];
            }

            uint32_t pushed = 0u;
            uint32_t max_non_va = UINT32_MAX;
            if (csig != NULL) {
                max_non_va = (callee->is_variadic && csig->param_count > 0u)
                                 ? (csig->param_count - 1u)
                                 : csig->param_count;
            }

            /* Push hidden sret pointer first if returning aggregate */
            if (sret && pushed < max_non_va) {
                if (!emit_get_val(g, ins->call_ret_ptr)) { return false; }
                pushed++;
            }
            /* Push fixed args (capped to callee signature for direct calls) */
            for (uint32_t k = 0u; k < fixed && pushed < max_non_va; k++) {
                uint32_t aid = g->fn->arg_pool[ins->arg_start + k];
                if (!emit_get_val(g, aid)) { return false; }
                pushed++;
            }
            /* Pad missing params with zeros if direct callee expects more args */
            if (csig != NULL) {
                while (pushed < max_non_va) {
                    if (!emit_zero_valtype(b, csig->params[pushed])) { return false; }
                    pushed++;
                }
            }
            /* Push va_ptr as final pointer arg if callee (or indirect call) is variadic */
            bool need_va_ptr = (callee != NULL) ? callee->is_variadic : ins->call->is_variadic;
            if (need_va_ptr) {
                if (ins->call->is_variadic) {
                    if (!emit_local_get(b, g->loc_fp) ||
                        !emit_ptr_const(b, p64, (uint64_t)g->call_va_off) ||
                        !emit_ptr_add(b, p64)) {
                        return false;
                    }
                } else {
                    if (!emit_ptr_const(b, p64, 0u)) { return false; }
                }
            }

            if (ins->a == ZEUS_IR_NONE) {
                if (!emit_op(b, WASM_OP_CALL) || !push_uleb(b, callee->wasm_idx)) {
                    return false;
                }
                bool want_val = (!sret && ty != IR_VOID);
                bool has_val = (csig->ret != WASM_TYPE_VOID);
                if (has_val && !want_val) {
                    return emit_op(b, WASM_OP_DROP);
                }
                if (!has_val && want_val) {
                    return emit_zero_valtype(b, ir_to_wasm_valtype(ty, p64)) &&
                           emit_local_set(b, g->val_local[id]);
                }
                if (want_val) {
                    return emit_local_set(b, g->val_local[id]);
                }
                return true;
            } else {
                uint32_t tidx = sig_for_ir_call(g->wm, g->fn, ins, NULL);
                if (tidx == UINT32_MAX || !emit_get_val(g, ins->a) ||
                    !emit_op(b, WASM_OP_CALL_INDIRECT) ||
                    !push_uleb(b, tidx) || !push_uleb(b, 0u)) {
                    return false;
                }
                if (!sret && ty != IR_VOID) {
                    return emit_local_set(b, g->val_local[id]);
                }
                return true;
            }
        }

        case IR_JMP:
            return emit_edge_jump(g, cur_bb, ins->a);

        case IR_BR: {
            ZeusIrType cty = (ZeusIrType)g->fn->insts[ins->a].type;
            if (!emit_get_val(g, ins->a)) { return false; }
            if (wasm_ty_is_i64(cty, p64)) {
                if (!emit_i64_const(b, 0) || !emit_op(b, WASM_OP_I64_NE)) { return false; }
            }
            bool t_phi = has_wasm_phi_moves(g, cur_bb, ins->b);
            bool f_phi = has_wasm_phi_moves(g, cur_bb, ins->c);

            /* Fast path 1: direct br_if to true arm, fall through to false arm! */
            if (!t_phi && !f_phi && ins->c == cur_bb + 1u && ins->b != cur_bb + 1u) {
                uint32_t depth = 0u;
                bool via_disp = false;
                if (find_wasm_branch_depth(g, cur_bb, ins->b, &depth, &via_disp) && !via_disp) {
                    return emit_op(b, WASM_OP_BR_IF) && push_uleb(b, depth);
                }
            }
            /* Fast path 2: i32.eqz + direct br_if to false arm, fall through to true arm! */
            if (!t_phi && !f_phi && ins->b == cur_bb + 1u && ins->c != cur_bb + 1u) {
                uint32_t depth = 0u;
                bool via_disp = false;
                if (find_wasm_branch_depth(g, cur_bb, ins->c, &depth, &via_disp) && !via_disp) {
                    return emit_op(b, WASM_OP_I32_EQZ) &&
                           emit_op(b, WASM_OP_BR_IF) && push_uleb(b, depth);
                }
            }
            /* Fast path 3: false arm is empty fallthrough -> single if ... end (no else!) */
            if (!f_phi && ins->c == cur_bb + 1u) {
                if (!emit_op(b, WASM_OP_IF) || !zeus_buf_push_u8(b, WASM_TYPE_VOID) ||
                    !emit_edge_jump_extra(g, cur_bb, ins->b, 1u) ||
                    !emit_op(b, WASM_OP_END)) {
                    return false;
                }
                return true;
            }
            /* Fast path 4: true arm is empty fallthrough -> i32.eqz + single if ... end */
            if (!t_phi && ins->b == cur_bb + 1u) {
                if (!emit_op(b, WASM_OP_I32_EQZ) ||
                    !emit_op(b, WASM_OP_IF) || !zeus_buf_push_u8(b, WASM_TYPE_VOID) ||
                    !emit_edge_jump_extra(g, cur_bb, ins->c, 1u) ||
                    !emit_op(b, WASM_OP_END)) {
                    return false;
                }
                return true;
            }
            /* General path: if { true } else { false } end */
            if (!emit_op(b, WASM_OP_IF) || !zeus_buf_push_u8(b, WASM_TYPE_VOID) ||
                !emit_edge_jump_extra(g, cur_bb, ins->b, 1u) ||
                !emit_op(b, WASM_OP_ELSE) ||
                !emit_edge_jump_extra(g, cur_bb, ins->c, 1u) ||
                !emit_op(b, WASM_OP_END)) {
                return false;
            }
            return true;
        }

        case IR_SWITCH: {
            ZeusIrType sty = (ZeusIrType)g->fn->insts[ins->a].type;
            bool s64 = (sty == IR_I64);
            uint64_t base = ins->imm_u64;
            uint32_t def_bb = ins->b;

            /* Fast path: emit native WASM `br_table` whenever all targets are direct & phi-free! */
            if (ins->arg_count >= 3u) {
                bool can_br_table = !has_wasm_phi_moves(g, cur_bb, def_bb);
                uint32_t def_depth = 0u;
                if (can_br_table && def_bb != cur_bb + 1u) {
                    uint32_t d = 0u;
                    bool via_disp = false;
                    if (find_wasm_branch_depth(g, cur_bb, def_bb, &d, &via_disp) && !via_disp) {
                        def_depth = d + 1u;
                    } else {
                        can_br_table = false;
                    }
                }
                for (uint32_t k = 0u; k < ins->arg_count && can_br_table; k++) {
                    uint32_t tgt = g->fn->arg_pool[ins->arg_start + k];
                    if (has_wasm_phi_moves(g, cur_bb, tgt)) {
                        can_br_table = false;
                        break;
                    }
                    if (tgt != cur_bb + 1u) {
                        uint32_t d = 0u;
                        bool via_disp = false;
                        if (!find_wasm_branch_depth(g, cur_bb, tgt, &d, &via_disp) || via_disp) {
                            can_br_table = false;
                        }
                    }
                }
                if (can_br_table) {
                    if (!emit_op(b, WASM_OP_BLOCK) || !zeus_buf_push_u8(b, WASM_TYPE_VOID)) {
                        return false;
                    }
                    if (!emit_get_val(g, ins->a)) { return false; }
                    if (s64) {
                        if (base != 0u) {
                            if (!emit_i64_const(b, (int64_t)base) || !emit_op(b, WASM_OP_I64_SUB)) {
                                return false;
                            }
                        }
                        if (!emit_op(b, WASM_OP_LOCAL_TEE) || !push_uleb(b, g->loc_tmp_i64) ||
                            !emit_i64_const(b, (int64_t)ins->arg_count) ||
                            !emit_op(b, WASM_OP_I64_GE_U) ||
                            !emit_op(b, WASM_OP_BR_IF) || !push_uleb(b, def_depth) ||
                            !emit_local_get(b, g->loc_tmp_i64) ||
                            !emit_op(b, WASM_OP_I32_WRAP_I64)) {
                            return false;
                        }
                    } else {
                        if (!emit_zext_narrow(b, sty)) { return false; }
                        if ((uint32_t)base != 0u) {
                            if (!emit_i32_const(b, (int32_t)(uint32_t)base) ||
                                !emit_op(b, WASM_OP_I32_SUB)) {
                                return false;
                            }
                        }
                    }
                    if (!emit_op(b, WASM_OP_BR_TABLE) || !push_uleb(b, ins->arg_count)) {
                        return false;
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t tgt = g->fn->arg_pool[ins->arg_start + k];
                        uint32_t td = 0u;
                        if (tgt != cur_bb + 1u) {
                            uint32_t d = 0u;
                            bool via_disp = false;
                            (void)find_wasm_branch_depth(g, cur_bb, tgt, &d, &via_disp);
                            td = d + 1u;
                        }
                        if (!push_uleb(b, td)) { return false; }
                    }
                    return push_uleb(b, def_depth) && emit_op(b, WASM_OP_END);
                }
            }

            /* Fallback path: linear if-chain (handles phi-moves & irreducible dispatch targets) */
            if (!emit_op(b, WASM_OP_BLOCK) || !zeus_buf_push_u8(b, WASM_TYPE_VOID)) { return false; }
            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                uint32_t tgt = g->fn->arg_pool[ins->arg_start + k];
                uint64_t val = base + (uint64_t)k;
                if (!emit_get_val(g, ins->a)) { return false; }
                if (s64) {
                    if (!emit_i64_const(b, (int64_t)val) || !emit_op(b, WASM_OP_I64_EQ)) {
                        return false;
                    }
                } else {
                    if (!emit_zext_narrow(b, sty) ||
                        !emit_i32_const(b, (int32_t)(uint32_t)val) ||
                        !emit_op(b, WASM_OP_I32_EQ)) {
                        return false;
                    }
                }
                if (!emit_op(b, WASM_OP_IF) || !zeus_buf_push_u8(b, WASM_TYPE_VOID)) {
                    return false;
                }
                if (tgt == cur_bb + 1u) {
                    if (!emit_phi_moves(g, cur_bb, tgt) ||
                        !emit_op(b, WASM_OP_BR) || !push_uleb(b, 1u)) {
                        return false;
                    }
                } else {
                    if (!emit_edge_jump_extra(g, cur_bb, tgt, 2u)) { return false; }
                }
                if (!emit_op(b, WASM_OP_END)) { return false; }
            }
            /* Default arm */
            if (def_bb == cur_bb + 1u) {
                if (!emit_phi_moves(g, cur_bb, def_bb)) { return false; }
            } else {
                if (!emit_edge_jump_extra(g, cur_bb, def_bb, 1u)) { return false; }
            }
            return emit_op(b, WASM_OP_END);
        }

        case IR_INDIRECT_BR: {
            uint32_t depth = 0u;
            bool via_dispatch = false;
            if (!find_wasm_branch_depth(g, cur_bb, 0u, &depth, &via_dispatch)) { return false; }
            return emit_get_val(g, ins->a) &&
                   (!p64 || emit_op(b, WASM_OP_I32_WRAP_I64)) &&
                   emit_local_set(b, g->loc_bb) &&
                   emit_op(b, WASM_OP_BR) && push_uleb(b, depth);
        }

        case IR_RET: {
            if (g->finfo->has_sret && ins->a != ZEUS_IR_NONE) {
                if (!emit_get_val(g, ins->a) ||
                    !emit_local_set(b, g->loc_tmp_ptr) ||
                    !emit_memcpy_inline(g, g->loc_sret, g->loc_tmp_ptr, g->fn->ret_abi.size)) {
                    return false;
                }
            }
            if (g->frame_size > 0u) {
                if (!emit_local_get(b, g->loc_fp) ||
                    !emit_ptr_const(b, p64, (uint64_t)g->frame_size) ||
                    !emit_ptr_add(b, p64) ||
                    !emit_global_set(b, 0u)) {
                    return false;
                }
            }
            if (!g->finfo->has_sret && g->fn->ret_type != IR_VOID) {
                if (ins->a != ZEUS_IR_NONE) {
                    if (!emit_get_val(g, ins->a)) { return false; }
                } else {
                    uint8_t rt = ir_to_wasm_valtype(g->fn->ret_type, p64);
                    if (rt == WASM_TYPE_I64) { if (!emit_i64_const(b, 0)) { return false; } }
                    else if (rt == WASM_TYPE_F32) {
                        if (!emit_op(b, WASM_OP_F32_CONST) || !zeus_buf_push_le32(b, 0u)) { return false; }
                    } else if (rt == WASM_TYPE_F64) {
                        if (!emit_op(b, WASM_OP_F64_CONST) || !zeus_buf_push_le64(b, 0u)) { return false; }
                    } else {
                        if (!emit_i32_const(b, 0)) { return false; }
                    }
                }
            }
            return emit_op(b, WASM_OP_RETURN);
        }

        case IR_UNREACHABLE:
        case IR_TRAP:
            return emit_op(b, WASM_OP_UNREACHABLE);
    }
    return false;
}

/* Analyze whether all loops in `fn` are reducible (single-entry & properly nested).
 * If true, populates `loop_end[hdr] = latch` (UINT32_MAX if not a loop header) so
 * emit_wasm_region can emit 100% native nested WASM `loop`/`block`/`br_if` with ZERO
 * $__bb dispatch loop! */
static bool analyze_reducible_loops(const ZeusIrFunc *fn, uint32_t *loop_end) {
    if (fn->has_indirect_br) { return false; }
    uint32_t nbb = fn->block_count;
    for (uint32_t b = 0u; b < nbb; b++) { loop_end[b] = UINT32_MAX; }

    /* Record max backedge latch for each loop header */
    for (uint32_t b = 0u; b < nbb; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *t = &fn->insts[last];
        if (t->op == IR_JMP && t->a <= b) {
            if (loop_end[t->a] == UINT32_MAX || b > loop_end[t->a]) { loop_end[t->a] = b; }
        } else if (t->op == IR_BR) {
            if (t->b <= b && (loop_end[t->b] == UINT32_MAX || b > loop_end[t->b])) { loop_end[t->b] = b; }
            if (t->c <= b && (loop_end[t->c] == UINT32_MAX || b > loop_end[t->c])) { loop_end[t->c] = b; }
        } else if (t->op == IR_SWITCH) {
            if (t->b <= b && (loop_end[t->b] == UINT32_MAX || b > loop_end[t->b])) { loop_end[t->b] = b; }
            for (uint32_t k = 0u; k < t->arg_count; k++) {
                uint32_t tgt = fn->arg_pool[t->arg_start + k];
                if (tgt <= b && (loop_end[tgt] == UINT32_MAX || b > loop_end[tgt])) { loop_end[tgt] = b; }
            }
        }
    }

    /* Check proper nesting of all loop ranges [h1..l1] and [h2..l2] */
    for (uint32_t h1 = 0u; h1 < nbb; h1++) {
        if (loop_end[h1] == UINT32_MAX) { continue; }
        uint32_t l1 = loop_end[h1];
        for (uint32_t h2 = h1 + 1u; h2 <= l1; h2++) {
            if (loop_end[h2] != UINT32_MAX && loop_end[h2] > l1) {
                return false; /* Overlapping loops -> fall back to $dispatch */
            }
        }
    }

    /* Check single-entry invariant: NO edge from outside [h..l] enters (h..l] */
    for (uint32_t b = 0u; b < nbb; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *t = &fn->insts[last];
        uint32_t tgts_buf[2];
        uint32_t nt = 0u;
        const uint32_t *extra = NULL;
        uint32_t nextra = 0u;
        if (t->op == IR_JMP) { tgts_buf[nt++] = t->a; }
        else if (t->op == IR_BR) { tgts_buf[nt++] = t->b; tgts_buf[nt++] = t->c; }
        else if (t->op == IR_SWITCH) {
            tgts_buf[nt++] = t->b;
            extra = &fn->arg_pool[t->arg_start];
            nextra = t->arg_count;
        }
        for (uint32_t ti = 0u; ti < nt + nextra; ti++) {
            uint32_t tgt = (ti < nt) ? tgts_buf[ti] : extra[ti - nt];
            for (uint32_t h = 0u; h < nbb; h++) {
                uint32_t l = loop_end[h];
                if (l == UINT32_MAX) { continue; }
                bool src_in = (b >= h && b <= l);
                bool dst_strict_in = (tgt > h && tgt <= l);
                if (!src_in && dst_strict_in) {
                    return false; /* Side entry into loop body -> irreducible! */
                }
            }
        }
    }
    return true;
}

static bool emit_wasm_region(WasmFnGen *g, uint32_t lo, uint32_t hi,
                             const uint32_t *loop_end, bool skip_outer_loop) {
    /* Collect top-level items (single blocks or child loops [h..l]) in [lo..hi] */
    uint32_t stack_starts[64];
    uint32_t stack_ends[64];
    uint8_t stack_is_loop[64];
    uint32_t cap = 64u, m = 0u;
    uint32_t *starts = stack_starts;
    uint32_t *ends = stack_ends;
    uint8_t *is_lp = stack_is_loop;
    bool ok = true;

    uint32_t b = lo;
    while (b <= hi) {
        if (m >= cap) {
            uint32_t nc = cap * 2u;
            uint32_t *ns = (starts == stack_starts) ? (uint32_t *)malloc(nc * sizeof(uint32_t))
                                                    : (uint32_t *)realloc(starts, nc * sizeof(uint32_t));
            uint32_t *ne = (ends == stack_ends) ? (uint32_t *)malloc(nc * sizeof(uint32_t))
                                                : (uint32_t *)realloc(ends, nc * sizeof(uint32_t));
            uint8_t *nl = (is_lp == stack_is_loop) ? (uint8_t *)malloc(nc)
                                                   : (uint8_t *)realloc(is_lp, nc);
            if (ns == NULL || ne == NULL || nl == NULL) {
                if (ns != stack_starts) { free(ns); }
                if (ne != stack_ends) { free(ne); }
                if (nl != stack_is_loop) { free(nl); }
                return false;
            }
            if (starts == stack_starts) {
                memcpy(ns, stack_starts, m * sizeof(uint32_t));
                memcpy(ne, stack_ends, m * sizeof(uint32_t));
                memcpy(nl, stack_is_loop, m);
            }
            starts = ns; ends = ne; is_lp = nl; cap = nc;
        }
        if (!(skip_outer_loop && b == lo) && loop_end[b] != UINT32_MAX && loop_end[b] <= hi) {
            starts[m] = b;
            ends[m] = loop_end[b];
            is_lp[m] = 1u;
            b = loop_end[b] + 1u;
        } else {
            starts[m] = b;
            ends[m] = b;
            is_lp[m] = 0u;
            b++;
        }
        m++;
    }

    /* Open forward blocks for items 1 .. m-1 in reverse order */
    for (uint32_t k = m; k > 1u && ok; k--) {
        ok = emit_op(g->code, WASM_OP_BLOCK) && zeus_buf_push_u8(g->code, WASM_TYPE_VOID) &&
             push_wasm_label(g, 0u, starts[k - 1u]);
    }

    for (uint32_t k = 0u; k < m && ok; k++) {
        if (k > 0u) {
            ok = emit_op(g->code, WASM_OP_END);
            if (g->lbl_depth > 0u) { g->lbl_depth--; }
        }
        if (!ok) { break; }
        if (is_lp[k]) {
            ok = emit_op(g->code, WASM_OP_LOOP) && zeus_buf_push_u8(g->code, WASM_TYPE_VOID) &&
                 push_wasm_label(g, 1u, starts[k]);
            if (ok) { ok = emit_wasm_region(g, starts[k], ends[k], loop_end, true); }
            if (ok) { ok = emit_op(g->code, WASM_OP_END); }
            if (g->lbl_depth > 0u) { g->lbl_depth--; }
        } else {
            uint32_t bb = starts[k];
            for (uint32_t cur = g->fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE && ok;
                 cur = g->fn->insts[cur].next_inst) {
                ok = emit_wasm_inst(g, bb, cur);
            }
        }
    }

    if (starts != stack_starts) { free(starts); free(ends); free(is_lp); }
    return ok;
}

typedef struct WasmValSortCtx {
    const uint32_t *start;
    const uint32_t *end;
} WasmValSortCtx;

static void wasm_sort_vals(uint32_t *order, uint32_t n, const uint32_t *iv_start,
                           const uint32_t *iv_end) {
    /* Iterative merge sort (O(N log N) worst case, zero global state, zero recursion) */
    if (n <= 1u) { return; }
    uint32_t *tmp = (uint32_t *)malloc((size_t)n * sizeof(uint32_t));
    if (tmp == NULL) {
        /* Insertion fallback on OOM */
        for (uint32_t i = 1u; i < n; i++) {
            uint32_t key = order[i];
            uint32_t ks = iv_start[key], ke = iv_end[key];
            uint32_t j = i;
            while (j > 0u) {
                uint32_t p = order[j - 1u];
                if (iv_start[p] < ks || (iv_start[p] == ks && iv_end[p] <= ke)) { break; }
                order[j] = p;
                j--;
            }
            order[j] = key;
        }
        return;
    }
    for (uint32_t width = 1u; width < n; width *= 2u) {
        for (uint32_t lo = 0u; lo < n; lo += 2u * width) {
            uint32_t mid = lo + width;
            if (mid > n) { mid = n; }
            uint32_t hi = lo + 2u * width;
            if (hi > n) { hi = n; }
            uint32_t i = lo, j = mid, k = lo;
            while (i < mid && j < hi) {
                uint32_t a = order[i], b = order[j];
                if (iv_start[a] < iv_start[b] ||
                    (iv_start[a] == iv_start[b] && iv_end[a] <= iv_end[b])) {
                    tmp[k++] = order[i++];
                } else {
                    tmp[k++] = order[j++];
                }
            }
            while (i < mid) { tmp[k++] = order[i++]; }
            while (j < hi) { tmp[k++] = order[j++]; }
        }
        memcpy(order, tmp, (size_t)n * sizeof(uint32_t));
    }
    free(tmp);
}

static uint32_t wasm_wtype_idx(uint8_t wt) {
    if (wt == WASM_TYPE_I32) { return 0u; }
    if (wt == WASM_TYPE_I64) { return 1u; }
    if (wt == WASM_TYPE_F32) { return 2u; }
    if (wt == WASM_TYPE_F64) { return 3u; }
    return 4u; /* WASM_TYPE_V128 */
}

static void wasm_mark_leaf_uses(const ZeusIrFunc *fn, const uint8_t *is_inline,
                                const uint32_t *val_idx, uint32_t u, uint32_t use_pos,
                                uint64_t *bb_use, const uint64_t *bb_def,
                                uint32_t *iv_start, uint32_t *iv_end, uint32_t depth) {
    if (u >= fn->inst_count || depth > 40u) { return; }
    if (is_inline[u] != 0u) {
        const ZeusIrInst *ins = &fn->insts[u];
        if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_BLOCK_ADDR &&
            ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR) {
            wasm_mark_leaf_uses(fn, is_inline, val_idx, ins->a, use_pos, bb_use, bb_def,
                                iv_start, iv_end, depth + 1u);
            if (ins->op != IR_BR && ins->op != IR_SWITCH && ins->op != IR_INDIRECT_BR &&
                ins->op != IR_LOAD && ins->op != IR_VLOAD && ins->op != IR_VSPLAT &&
                ins->op != IR_VSADDLP && ins->op != IR_VMOVMASK &&
                ins->op != IR_COPY && ins->op != IR_NEG && ins->op != IR_NOT &&
                ins->op != IR_FNEG && ins->op != IR_SEXT && ins->op != IR_ZEXT &&
                ins->op != IR_TRUNC && ins->op != IR_FEXT && ins->op != IR_FTRUNC &&
                ins->op != IR_SITOFP && ins->op != IR_UITOFP && ins->op != IR_PTRTOINT &&
                ins->op != IR_INTTOPTR && ins->op != IR_CLZ && ins->op != IR_CTZ &&
                ins->op != IR_POPCNT) {
                wasm_mark_leaf_uses(fn, is_inline, val_idx, ins->b, use_pos, bb_use, bb_def,
                                    iv_start, iv_end, depth + 1u);
            }
            if (ins->op == IR_SELECT || ins->op == IR_VSELECT) {
                wasm_mark_leaf_uses(fn, is_inline, val_idx, ins->c, use_pos, bb_use, bb_def,
                                    iv_start, iv_end, depth + 1u);
            }
        }
        return;
    }
    uint32_t vi = val_idx[u];
    if (vi == UINT32_MAX) { return; }
    if (use_pos < iv_start[vi]) { iv_start[vi] = use_pos; }
    if (use_pos > iv_end[vi]) { iv_end[vi] = use_pos; }
    if (bb_use != NULL && bb_def != NULL) {
        uint64_t bit = UINT64_C(1) << (vi & 63u);
        if ((bb_def[vi >> 6] & bit) == 0u) {
            bb_use[vi >> 6] |= bit;
        }
    }
}

/* Exact backward-dataflow liveness + PHI/COPY coalescing + greedy linear-scan slot coloring
 * for WASM locals. Cuts WASM local counts dramatically and eliminates coalesced PHI moves. */
static bool alloc_wasm_locals(WasmFnGen *g, const uint32_t *val_idx, uint32_t nvals,
                              uint32_t *out_n_slots) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t nbb = fn->block_count;
    out_n_slots[0] = 0u; out_n_slots[1] = 0u; out_n_slots[2] = 0u;
    out_n_slots[3] = 0u; out_n_slots[4] = 0u;
    if (nvals == 0u) { return true; }

    /* Fallback for extreme functions to guarantee sub-ms O(N) compilation */
    if (nvals > 8192u || nbb > 2048u) {
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            if (val_idx[i] == UINT32_MAX) { continue; }
            uint32_t wti = wasm_wtype_idx(ir_to_wasm_valtype((ZeusIrType)fn->insts[i].type, g->wm->is64));
            g->val_local[i] = out_n_slots[wti]++; /* relative slot within wti; fixed up by caller */
        }
        return true;
    }

    uint32_t words = (nvals + 63u) / 64u;
    size_t set_words = (size_t)nbb * (size_t)words;
    uint32_t *inst_pos = (uint32_t *)calloc(fn->inst_count > 0u ? fn->inst_count : 1u, sizeof(uint32_t));
    uint32_t *bb_first = (uint32_t *)calloc(nbb > 0u ? nbb : 1u, sizeof(uint32_t));
    uint32_t *bb_last = (uint32_t *)calloc(nbb > 0u ? nbb : 1u, sizeof(uint32_t));
    uint32_t *val_inst = (uint32_t *)malloc((size_t)nvals * sizeof(uint32_t));
    uint8_t *val_wti = (uint8_t *)malloc((size_t)nvals);
    uint32_t *iv_start = (uint32_t *)malloc((size_t)nvals * sizeof(uint32_t));
    uint32_t *iv_end = (uint32_t *)calloc((size_t)nvals, sizeof(uint32_t));
    uint32_t *hint = (uint32_t *)malloc((size_t)nvals * sizeof(uint32_t));
    uint32_t *order = (uint32_t *)malloc((size_t)nvals * sizeof(uint32_t));
    uint32_t *assigned = (uint32_t *)malloc((size_t)nvals * sizeof(uint32_t));
    uint64_t *bb_use = (uint64_t *)calloc(set_words > 0u ? set_words : 1u, sizeof(uint64_t));
    uint64_t *bb_def = (uint64_t *)calloc(set_words > 0u ? set_words : 1u, sizeof(uint64_t));
    uint64_t *live_in = (uint64_t *)calloc(set_words > 0u ? set_words : 1u, sizeof(uint64_t));
    uint64_t *live_out = (uint64_t *)calloc(set_words > 0u ? set_words : 1u, sizeof(uint64_t));
    uint32_t *slot_end[5] = { NULL, NULL, NULL, NULL, NULL };

    bool ok = (inst_pos != NULL && bb_first != NULL && bb_last != NULL && val_inst != NULL &&
               val_wti != NULL && iv_start != NULL && iv_end != NULL && hint != NULL &&
               order != NULL && assigned != NULL && bb_use != NULL && bb_def != NULL &&
               live_in != NULL && live_out != NULL);
    if (!ok) { goto done; }

    for (uint32_t vi = 0u; vi < nvals; vi++) {
        iv_start[vi] = UINT32_MAX;
        iv_end[vi] = 0u;
        hint[vi] = UINT32_MAX;
        assigned[vi] = UINT32_MAX;
        order[vi] = vi;
    }
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        uint32_t vi = val_idx[i];
        if (vi != UINT32_MAX) {
            val_inst[vi] = i;
            val_wti[vi] = (uint8_t)wasm_wtype_idx(ir_to_wasm_valtype((ZeusIrType)fn->insts[i].type, g->wm->is64));
        }
    }

    /* 1. Assign sequential 1-based instruction positions per block */
    uint32_t cur_pos = 1u;
    for (uint32_t b = 0u; b < nbb; b++) {
        bb_first[b] = cur_pos;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            inst_pos[cur] = cur_pos++;
        }
        bb_last[b] = (cur_pos > bb_first[b]) ? (cur_pos - 1u) : bb_first[b];
    }

    /* 2. Seed prologue allocas (def at pos 0 in block 0) */
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (fn->insts[i].op == IR_ALLOCA && val_idx[i] != UINT32_MAX) {
            uint32_t vi = val_idx[i];
            iv_start[vi] = 0u;
            bb_def[vi >> 6] |= (UINT64_C(1) << (vi & 63u));
        }
    }

    /* 3. Build bb_use / bb_def and record direct def/use positions & PHI/COPY affinities */
    for (uint32_t b = 0u; b < nbb; b++) {
        uint64_t *bu = &bb_use[(size_t)b * words];
        uint64_t *bd = &bb_def[(size_t)b * words];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (g->is_inline[cur] != 0u) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            uint32_t p = inst_pos[cur];
            uint32_t upos = 2u * p;
            uint32_t dpos = (ins->op == IR_PHI) ? (2u * bb_first[b])
                          : (ins->op == IR_ALLOCA) ? 0u
                                                   : (2u * p + 1u);
            if (ins->op == IR_PHI) {
                uint32_t pvi = val_idx[cur];
                if (pvi != UINT32_MAX) {
                    if (dpos < iv_start[pvi]) { iv_start[pvi] = dpos; }
                    if (dpos > iv_end[pvi]) { iv_end[pvi] = dpos; }
                    bd[pvi >> 6] |= (UINT64_C(1) << (pvi & 63u));
                }
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pred = fn->arg_pool[ins->arg_start + k];
                    uint32_t src = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pred < nbb && src < fn->inst_count) {
                        uint32_t pred_end = 2u * bb_last[pred] + 1u;
                        uint32_t svi = val_idx[src];
                        if (svi != UINT32_MAX) {
                            live_out[(size_t)pred * words + (svi >> 6)] |= (UINT64_C(1) << (svi & 63u));
                            if (pred_end < iv_start[svi]) { iv_start[svi] = pred_end; }
                            if (pred_end > iv_end[svi]) { iv_end[svi] = pred_end; }
                            if (pvi != UINT32_MAX && val_wti[svi] == val_wti[pvi]) {
                                if (hint[svi] == UINT32_MAX) { hint[svi] = pvi; }
                                if (hint[pvi] == UINT32_MAX) { hint[pvi] = svi; }
                            }
                        }
                    }
                }
                continue;
            }

            /* Record operand leaf uses (resolving through any is_inline trees!) */
            if (ins->op == IR_CALL) {
                if (ins->a != ZEUS_IR_NONE) {
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->a, upos, bu, bd, iv_start, iv_end, 0u);
                }
                if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->call_ret_ptr, upos, bu, bd, iv_start, iv_end, 0u);
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t aid = fn->arg_pool[ins->arg_start + k];
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, aid, upos, bu, bd, iv_start, iv_end, 0u);
                }
            } else if (ins->op == IR_ARG) {
                uint32_t idx = (uint32_t)ins->imm_u64;
                if (fn->param_abis[idx].kind != ABI_SCALAR && ins->a != ZEUS_IR_NONE) {
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->a, upos, bu, bd, iv_start, iv_end, 0u);
                }
            } else if (ins->op == IR_RET) {
                if (ins->a != ZEUS_IR_NONE) {
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->a, upos, bu, bd, iv_start, iv_end, 0u);
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR) {
                wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->a, upos, bu, bd, iv_start, iv_end, 0u);
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_NOP &&
                       ins->op != IR_UNREACHABLE && ins->op != IR_TRAP && ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_FRAME_ADDR && ins->op != IR_SRET_PTR && ins->op != IR_BLOCK_ADDR &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR &&
                       ins->op != IR_FENCE) {
                /* IR_CAS and IR_ATOMIC_RMW write val_local[cur] before finishing reads of a/b/c,
                 * so extend operand live ranges to dpos so they never share a local with cur! */
                uint32_t op_upos = (ins->op == IR_CAS || ins->op == IR_ATOMIC_RMW) ? dpos : upos;
                wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->a, op_upos, bu, bd, iv_start, iv_end, 0u);
                if (ins->op != IR_LOAD && ins->op != IR_ATOMIC_LOAD && ins->op != IR_GS_LOAD && ins->op != IR_COPY &&
                    ins->op != IR_NEG && ins->op != IR_NOT && ins->op != IR_FNEG &&
                    ins->op != IR_SEXT && ins->op != IR_ZEXT && ins->op != IR_TRUNC &&
                    ins->op != IR_FEXT && ins->op != IR_FTRUNC && ins->op != IR_SITOFP &&
                    ins->op != IR_UITOFP && ins->op != IR_FPTOSI && ins->op != IR_FPTOUI &&
                    ins->op != IR_PTRTOINT && ins->op != IR_INTTOPTR && ins->op != IR_CLZ &&
                    ins->op != IR_CTZ && ins->op != IR_POPCNT && ins->op != IR_BSWAP &&
                    ins->op != IR_VA_START && ins->op != IR_VA_ARG) {
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->b, op_upos, bu, bd, iv_start, iv_end, 0u);
                }
                if (ins->op == IR_SELECT || ins->op == IR_VSELECT || ins->op == IR_CAS) {
                    wasm_mark_leaf_uses(fn, g->is_inline, val_idx, ins->c, op_upos, bu, bd, iv_start, iv_end, 0u);
                }
            }

            /* Record def */
            uint32_t dvi = val_idx[cur];
            if (dvi != UINT32_MAX) {
                if (dpos < iv_start[dvi]) { iv_start[dvi] = dpos; }
                if (dpos > iv_end[dvi]) { iv_end[dvi] = dpos; }
                bd[dvi >> 6] |= (UINT64_C(1) << (dvi & 63u));
                if (ins->op == IR_COPY && ins->a < fn->inst_count && val_idx[ins->a] != UINT32_MAX) {
                    uint32_t avi = val_idx[ins->a];
                    if (val_wti[avi] == val_wti[dvi]) {
                        if (hint[dvi] == UINT32_MAX) { hint[dvi] = avi; }
                        if (hint[avi] == UINT32_MAX) { hint[avi] = dvi; }
                    }
                }
            }
        }
    }

    /* 4. Backward fixed-point liveness iteration */
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t bi = nbb; bi > 0u; bi--) {
            uint32_t b = bi - 1u;
            uint64_t *lo = &live_out[(size_t)b * words];
            uint32_t last = fn->blocks[b].last_inst;
            if (last != ZEUS_IR_NONE) {
                const ZeusIrInst *t = &fn->insts[last];
                if (t->op == IR_JMP && t->a < nbb) {
                    const uint64_t *si = &live_in[(size_t)t->a * words];
                    for (uint32_t w = 0u; w < words; w++) { lo[w] |= si[w]; }
                } else if (t->op == IR_BR) {
                    if (t->b < nbb) {
                        const uint64_t *si = &live_in[(size_t)t->b * words];
                        for (uint32_t w = 0u; w < words; w++) { lo[w] |= si[w]; }
                    }
                    if (t->c < nbb) {
                        const uint64_t *si = &live_in[(size_t)t->c * words];
                        for (uint32_t w = 0u; w < words; w++) { lo[w] |= si[w]; }
                    }
                } else if (t->op == IR_SWITCH) {
                    if (t->b < nbb) {
                        const uint64_t *si = &live_in[(size_t)t->b * words];
                        for (uint32_t w = 0u; w < words; w++) { lo[w] |= si[w]; }
                    }
                    for (uint32_t k = 0u; k < t->arg_count; k++) {
                        uint32_t tgt = fn->arg_pool[t->arg_start + k];
                        if (tgt < nbb) {
                            const uint64_t *si = &live_in[(size_t)tgt * words];
                            for (uint32_t w = 0u; w < words; w++) { lo[w] |= si[w]; }
                        }
                    }
                } else if (t->op == IR_INDIRECT_BR) {
                    for (uint32_t sb = 0u; sb < nbb; sb++) {
                        if (fn->blocks[sb].addr_sym.ptr != NULL) {
                            const uint64_t *si = &live_in[(size_t)sb * words];
                            for (uint32_t w = 0u; w < words; w++) { lo[w] |= si[w]; }
                        }
                    }
                }
            }
            uint64_t *li = &live_in[(size_t)b * words];
            const uint64_t *bu = &bb_use[(size_t)b * words];
            const uint64_t *bd = &bb_def[(size_t)b * words];
            for (uint32_t w = 0u; w < words; w++) {
                uint64_t nv = bu[w] | (lo[w] & ~bd[w]);
                if (nv != li[w]) {
                    li[w] = nv;
                    changed = true;
                }
            }
        }
    }

    /* 5. Expand live intervals from converged live_in / live_out bitsets */
    for (uint32_t b = 0u; b < nbb; b++) {
        uint32_t bstart = 2u * bb_first[b];
        uint32_t bend = 2u * bb_last[b] + 1u;
        const uint64_t *li = &live_in[(size_t)b * words];
        const uint64_t *lo = &live_out[(size_t)b * words];
        for (uint32_t w = 0u; w < words; w++) {
            uint64_t mask = li[w];
            while (mask != 0u) {
                uint32_t tz = 0u;
                uint64_t tmp = mask;
                while ((tmp & 1u) == 0u) { tmp >>= 1; tz++; }
                uint32_t vi = w * 64u + tz;
                if (vi < nvals) {
                    if (bstart < iv_start[vi]) { iv_start[vi] = bstart; }
                    if (bstart > iv_end[vi]) { iv_end[vi] = bstart; }
                }
                mask &= mask - 1u;
            }
            mask = lo[w];
            while (mask != 0u) {
                uint32_t tz = 0u;
                uint64_t tmp = mask;
                while ((tmp & 1u) == 0u) { tmp >>= 1; tz++; }
                uint32_t vi = w * 64u + tz;
                if (vi < nvals) {
                    if (bend > iv_end[vi]) { iv_end[vi] = bend; }
                    if ((li[w] & (UINT64_C(1) << tz)) != 0u && bstart < iv_start[vi]) {
                        iv_start[vi] = bstart;
                    }
                }
                mask &= mask - 1u;
            }
        }
    }
    for (uint32_t vi = 0u; vi < nvals; vi++) {
        if (iv_start[vi] == UINT32_MAX) { iv_start[vi] = 0u; iv_end[vi] = 0u; }
        if (iv_end[vi] < iv_start[vi]) { iv_end[vi] = iv_start[vi]; }
    }

    /* 6. Sort intervals by (start, end) and greedily color per WASM value type with hints */
    wasm_sort_vals(order, nvals, iv_start, iv_end);
    for (uint32_t t = 0u; t < 5u; t++) {
        slot_end[t] = (uint32_t *)malloc((size_t)nvals * sizeof(uint32_t));
        if (slot_end[t] == NULL) { ok = false; goto done; }
    }

    for (uint32_t k = 0u; k < nvals; k++) {
        uint32_t vi = order[k];
        uint32_t t = val_wti[vi];
        uint32_t st = iv_start[vi];
        uint32_t en = iv_end[vi];
        uint32_t chosen = UINT32_MAX;

        /* Prefer coalesced PHI/COPY hint slot if non-overlapping (disabled in setjmp funcs
         * so a longjmp never observes a reused local clobbered after setjmp!) */
        if (!g->has_setjmp) {
            uint32_t h = hint[vi];
            if (h != UINT32_MAX && assigned[h] != UINT32_MAX && val_wti[h] == t) {
                uint32_t hs = assigned[h];
                if (slot_end[t][hs] < st) {
                    chosen = hs;
                }
            }
            /* Otherwise reuse lowest-index expired slot (keeps LEB128 local indices < 128!) */
            if (chosen == UINT32_MAX) {
                for (uint32_t s = 0u; s < out_n_slots[t]; s++) {
                    if (slot_end[t][s] < st) {
                        chosen = s;
                        break;
                    }
                }
            }
        }
        if (chosen == UINT32_MAX) {
            chosen = out_n_slots[t]++;
        }
        slot_end[t][chosen] = en;
        assigned[vi] = chosen;
        g->val_local[val_inst[vi]] = chosen; /* relative slot within type t */
    }

done:
    for (uint32_t t = 0u; t < 5u; t++) { free(slot_end[t]); }
    free(inst_pos); free(bb_first); free(bb_last);
    free(val_inst); free(val_wti); free(iv_start); free(iv_end);
    free(hint); free(order); free(assigned);
    free(bb_use); free(bb_def); free(live_in); free(live_out);
    return ok;
}

static bool compile_wasm_func(WasmMod *wm, WasmFuncInfo *finfo) {
    const ZeusIrFunc *fn = finfo->ir_fn;
    /* Direct EH body for defined longjmp/_longjmp (handles indirect function-pointer calls!) */
    if (wm->use_eh && is_wasm_longjmp_name(fn->name.ptr) && fn->param_count == 2u) {
        return push_uleb(&finfo->body, 0u) && /* 0 extra locals */
               emit_local_get(&finfo->body, 0u) &&
               emit_local_get(&finfo->body, 1u) &&
               emit_i32_const(&finfo->body, 1) &&
               emit_local_get(&finfo->body, 1u) &&
               emit_op(&finfo->body, WASM_OP_SELECT) &&
               emit_op(&finfo->body, WASM_OP_THROW) && push_uleb(&finfo->body, 0u) &&
               emit_op(&finfo->body, WASM_OP_UNREACHABLE) &&
               emit_op(&finfo->body, WASM_OP_END);
    }

    WasmFnGen g;
    memset(&g, 0, sizeof(g));
    g.wm = wm;
    g.fn = fn;
    g.finfo = finfo;

    ZeusBuf body_code;
    zeus_buf_init(&body_code);
    g.code = &body_code;

    uint32_t ninst = fn->inst_count > 0u ? fn->inst_count : 1u;
    uint32_t nbb_alloc = fn->block_count > 0u ? fn->block_count : 1u;
    g.val_local = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    g.is_inline = (uint8_t *)calloc(ninst, 1u);
    g.alloca_off = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    g.alloca_needs_local = (uint8_t *)calloc(ninst, 1u);
    uint32_t *alloca_folded_uses = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    uint32_t *val_idx = (uint32_t *)malloc(ninst * sizeof(uint32_t));
    uint32_t *loop_end = (uint32_t *)malloc(nbb_alloc * sizeof(uint32_t));
    uint32_t *use_cnt = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    uint32_t *def_bb = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    uint32_t *use_bb = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    uint8_t *used_in_phi = (uint8_t *)calloc(ninst, 1u);
    uint8_t *tree_depth = (uint8_t *)calloc(ninst, 1u);
    if (g.val_local == NULL || g.is_inline == NULL || g.alloca_off == NULL ||
        g.alloca_needs_local == NULL || alloca_folded_uses == NULL || val_idx == NULL ||
        loop_end == NULL || use_cnt == NULL || def_bb == NULL || use_bb == NULL ||
        used_in_phi == NULL || tree_depth == NULL) {
        free(g.val_local); free(g.is_inline); free(g.alloca_off); free(g.alloca_needs_local);
        free(alloca_folded_uses); free(val_idx); free(loop_end);
        free(use_cnt); free(def_bb); free(use_bb); free(used_in_phi); free(tree_depth);
        zeus_buf_free(&body_code);
        return false;
    }

    /* 0. Compute single-use pure same-block expressions for operand-stack forwarding */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            def_bb[cur] = b;
            const ZeusIrInst *ins = &fn->insts[cur];
            uint32_t ops[3] = {
                ins->a, ins->b,
                (ins->op == IR_SELECT || ins->op == IR_VSELECT || ins->op == IR_CAS) ? ins->c : ZEUS_IR_NONE
            };
            if (ins->op == IR_JMP) { ops[0] = ZEUS_IR_NONE; }
            else if (ins->op == IR_BR) { ops[1] = ZEUS_IR_NONE; }
            else if (ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR) { ops[1] = ZEUS_IR_NONE; }
            else if (ins->op == IR_ALLOCA) { ops[0] = ZEUS_IR_NONE; }
            for (int k = 0; k < 3; k++) {
                uint32_t u = ops[k];
                if (u < fn->inst_count) { use_cnt[u]++; use_bb[u] = b; }
            }
            /* Instructions that read operands multiple times: never inline those operands! */
            if ((ins->op >= IR_VREDUCE_ADD && ins->op <= IR_VREDUCE_UMAX) &&
                ins->a < fn->inst_count) {
                used_in_phi[ins->a] = 1u;
            }
            if (ins->op == IR_VSADDLP || ins->op == IR_VA_ARG || ins->op == IR_SWITCH ||
                ins->op == IR_CPUID) {
                if (ins->a < fn->inst_count) { used_in_phi[ins->a] = 1u; }
            }
            if (ins->op == IR_VSMUL_SUM) {
                if (ins->a < fn->inst_count) { used_in_phi[ins->a] = 1u; }
                if (ins->b < fn->inst_count) { used_in_phi[ins->b] = 1u; }
            }
            if (ins->op == IR_CAS || ins->op == IR_ATOMIC_RMW) {
                if (ins->a < fn->inst_count) { used_in_phi[ins->a] = 1u; }
                if (ins->b < fn->inst_count) { used_in_phi[ins->b] = 1u; }
                if (ins->op == IR_CAS && ins->c < fn->inst_count) { used_in_phi[ins->c] = 1u; }
            }
            if (ins->op == IR_CALL) {
                if (ins->call_ret_ptr < fn->inst_count) {
                    use_cnt[ins->call_ret_ptr]++;
                    use_bb[ins->call_ret_ptr] = b;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k];
                    if (u < fn->inst_count) { use_cnt[u]++; use_bb[u] = b; }
                }
            } else if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k + 1u];
                    if (u < fn->inst_count) {
                        use_cnt[u]++;
                        used_in_phi[u] = 1u;
                    }
                }
            }
        }
    }
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->type == IR_VOID || !is_wasm_pure_inlineable((ZeusIrOp)ins->op)) { continue; }
            if (use_cnt[cur] == 1u && !used_in_phi[cur] && use_bb[cur] == def_bb[cur]) {
                uint8_t d = 1u;
                if (ins->a < fn->inst_count && g.is_inline[ins->a] && tree_depth[ins->a] + 1u > d) {
                    d = (uint8_t)(tree_depth[ins->a] + 1u);
                }
                if (ins->b < fn->inst_count && g.is_inline[ins->b] && tree_depth[ins->b] + 1u > d) {
                    d = (uint8_t)(tree_depth[ins->b] + 1u);
                }
                if ((ins->op == IR_SELECT || ins->op == IR_VSELECT) && ins->c < fn->inst_count && g.is_inline[ins->c] &&
                    tree_depth[ins->c] + 1u > d) {
                    d = (uint8_t)(tree_depth[ins->c] + 1u);
                }
                if (d <= 32u) {
                    g.is_inline[cur] = 1u;
                    tree_depth[cur] = d;
                }
            }
        }
    }

    /* Allow single-use non-volatile IR_LOAD / IR_VLOAD to stack-fold directly into its
     * sole same-block consumer tree whenever NO store/call/volatile intervenes between
     * the load and the eventual non-inlined root instruction that evaluates it!
     * Walking backwards ensures nested inlined loads already have final g.is_inline[]. */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].prev_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if ((ins->op != IR_LOAD && ins->op != IR_VLOAD) || ins->is_volatile ||
                use_cnt[cur] != 1u || used_in_phi[cur] != 0u || use_bb[cur] != b) {
                continue;
            }
            /* Follow the exact single-use consumer chain to its non-inlined root; abort
             * if any memory-writing / side-effecting op intervenes before that root! */
            bool safe_inline = false;
            uint32_t tracked = cur;
            uint32_t steps = 0u;
            for (uint32_t w = ins->next_inst; w != ZEUS_IR_NONE && steps < 16u;
                 w = fn->insts[w].next_inst, steps++) {
                const ZeusIrInst *ni = &fn->insts[w];
                bool used_by_w = false;
                if (ni->op == IR_CALL) {
                    if (ni->a == tracked || ni->call_ret_ptr == tracked) { used_by_w = true; }
                    for (uint32_t k = 0u; k < ni->arg_count && !used_by_w; k++) {
                        if (fn->arg_pool[ni->arg_start + k] == tracked) { used_by_w = true; }
                    }
                    if (used_by_w && ni->call->is_variadic) { break; }
                } else if (ni->op == IR_JMP || ni->op == IR_ALLOCA) {
                    used_by_w = false;
                } else if (ni->op == IR_BR || ni->op == IR_SWITCH || ni->op == IR_INDIRECT_BR ||
                           ni->op == IR_RET) {
                    used_by_w = (ni->a == tracked);
                } else {
                    used_by_w = (ni->a == tracked || ni->b == tracked ||
                                 ((ni->op == IR_SELECT || ni->op == IR_VSELECT || ni->op == IR_CAS) && ni->c == tracked));
                }
                if (used_by_w) {
                    if (g.is_inline[w] == 0u) {
                        uint8_t d = (ins->a < fn->inst_count && g.is_inline[ins->a])
                                        ? (uint8_t)(tree_depth[ins->a] + 1u)
                                        : 1u;
                        if (d <= 32u) {
                            tree_depth[cur] = d;
                            safe_inline = true;
                        }
                        break;
                    }
                    /* Consumer w is itself inlined: continue tracking w to its true root! */
                    if (tree_depth[w] >= 32u) { break; }
                    tracked = w;
                    continue;
                }
                if (ni->op == IR_STORE || ni->op == IR_VSTORE || ni->op == IR_CALL ||
                    zeus_ir_op_is_atomic(ni->op) || ni->op == IR_TRAP ||
                    ni->op == IR_VA_START || ni->op == IR_VA_ARG || ni->is_volatile) {
                    break;
                }
            }
            if (safe_inline) {
                g.is_inline[cur] = 1u;
            }
        }
    }

    /* 1. Compute shadow stack frame layout (allocas + outgoing variadic call buffer) with overflow checks */
    uint64_t cur_off64 = 0u;
    uint64_t max_va_bytes64 = 0u;
    bool frame_overflow = false;
    bool need_tmp_ptr = finfo->has_sret;
    bool need_tmp_ptr_b = false;
    bool need_tmp_i32 = false;
    bool need_tmp_i32_b = false;
    bool need_tmp_i64 = false;
    bool need_tmp_i64_mulh = false;
    bool need_fp = false;
    for (uint32_t b = 0u; b < fn->block_count && !frame_overflow; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && !frame_overflow;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ALLOCA) {
                uint64_t al = ins->a > 0u ? (uint64_t)ins->a : 8u;
                uint64_t sz = ins->imm_u64 > 0u ? ins->imm_u64 : 1u;
                uint64_t aligned = 0u;
                uint64_t next_off = 0u;
                if (al > 16u) {
                    if (!zeus_align_up_u64(cur_off64, 16u, &aligned) ||
                        !zeus_add_u64(aligned, sz, &next_off) ||
                        !zeus_add_u64(next_off, al - 1u, &next_off) ||
                        next_off > (uint64_t)WASM_STACK_BYTES) {
                        frame_overflow = true;
                        break;
                    }
                    g.alloca_off[cur] = (uint32_t)aligned;
                    cur_off64 = next_off;
                } else {
                    if (!zeus_align_up_u64(cur_off64, al, &aligned) ||
                        !zeus_add_u64(aligned, sz, &next_off) ||
                        next_off > (uint64_t)WASM_STACK_BYTES) {
                        frame_overflow = true;
                        break;
                    }
                    g.alloca_off[cur] = (uint32_t)aligned;
                    cur_off64 = next_off;
                }
                need_fp = true;
            } else if (ins->op == IR_FRAME_ADDR) {
                need_fp = true;
            } else if (ins->op == IR_ARG) {
                if (fn->param_abis[(uint32_t)ins->imm_u64].kind != ABI_SCALAR) {
                    need_tmp_ptr = true;
                }
            } else if (ins->op == IR_VA_ARG) {
                need_tmp_ptr = true;
            } else if (ins->op == IR_BSWAP) {
                if (ins->type == IR_I64) { need_tmp_i64 = true; }
                else { need_tmp_i32 = true; }
            } else if (ins->op == IR_CALL) {
                if (ins->a == ZEUS_IR_NONE && ins->sym.ptr != NULL) {
                    if (wm->use_eh && is_valid_wasm_longjmp_call(fn, ins)) {
                        need_tmp_i32 = true;
                    } else if (ins->arg_count == 1u &&
                               (strcmp(ins->sym.ptr, "abs") == 0 || strcmp(ins->sym.ptr, "labs") == 0)) {
                        need_tmp_i32 = true;
                    } else if (ins->arg_count == 1u && strcmp(ins->sym.ptr, "llabs") == 0) {
                        need_tmp_i64 = true;
                    }
                }
                if (ins->call->is_variadic) {
                    need_fp = true;
                    uint64_t vb = 0u;
                    for (uint32_t k = ins->call->fixed_arg_count; k < ins->arg_count; k++) {
                        const ZeusAbiType *a = &ins->call->arg_abis[k];
                        if (a->kind != ABI_SCALAR) {
                            need_tmp_ptr = true;
                            need_tmp_ptr_b = true;
                        }
                        uint64_t asz = 8u;
                        if (a->kind != ABI_SCALAR) {
                            if (!zeus_align_up_u64(a->size > 0u ? a->size : 8u, 8u, &asz)) {
                                frame_overflow = true;
                                break;
                            }
                        }
                        if (!zeus_add_u64(vb, asz, &vb) || vb > (uint64_t)WASM_STACK_BYTES) {
                            frame_overflow = true;
                            break;
                        }
                    }
                    if (vb > max_va_bytes64) { max_va_bytes64 = vb; }
                }
            } else if (ins->op == IR_JMP && ins->a <= b) {
                g.has_backedge = true;
            } else if (ins->op == IR_BR && (ins->b <= b || ins->c <= b)) {
                g.has_backedge = true;
            } else if (ins->op == IR_UMULH || ins->op == IR_SMULH) {
                need_tmp_i64 = true;
                need_tmp_i64_mulh = true;
            } else if (ins->op == IR_SWITCH) {
                if (fn->insts[ins->a].type == IR_I64) { need_tmp_i64 = true; }
                if (ins->b <= b) { g.has_backedge = true; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    if (fn->arg_pool[ins->arg_start + k] <= b) {
                        g.has_backedge = true;
                    }
                }
            } else if (ins->op == IR_INDIRECT_BR) {
                g.has_backedge = true;
            }
        }
    }
    if (!frame_overflow && max_va_bytes64 > 0u) {
        uint64_t va_off = 0u;
        uint64_t next_off = 0u;
        if (!zeus_align_up_u64(cur_off64, 8u, &va_off) ||
            !zeus_add_u64(va_off, max_va_bytes64, &next_off) ||
            next_off > (uint64_t)WASM_STACK_BYTES) {
            frame_overflow = true;
        } else {
            g.call_va_off = (uint32_t)va_off;
            g.call_va_size = (uint32_t)max_va_bytes64;
            cur_off64 = next_off;
        }
    }
    if (frame_overflow || !zeus_align_up_u64(cur_off64, 16u, &cur_off64) ||
        cur_off64 > (uint64_t)WASM_STACK_BYTES) {
        wasm_err(wm->diags, "wasm: function stack frame exceeds shadow stack limit");
        free(g.val_local); free(g.is_inline); free(g.alloca_off); free(g.alloca_needs_local);
        free(alloca_folded_uses); free(val_idx); free(loop_end);
        free(use_cnt); free(def_bb); free(use_bb); free(used_in_phi); free(tree_depth);
        zeus_buf_free(&body_code);
        return false;
    }
    uint32_t cur_off = (uint32_t)cur_off64;
    /* Detect setjmp call sites in this function (requires WASM EH try_table + dispatch) */
    uint32_t sj_cnt = 0u;
    if (wm->use_eh && !is_wasm_setjmp_name(fn->name.ptr)) {
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (is_valid_wasm_setjmp_call(fn, &fn->insts[cur])) {
                    sj_cnt++;
                }
            }
        }
    }
    uint32_t *sj_inst = NULL;
    uint32_t *sj_target = NULL;
    if (sj_cnt > 0u) {
        g.has_setjmp = true;
        need_fp = true;
        need_tmp_ptr = true;
        need_tmp_i32_b = true;
        if (cur_off < 16u) { cur_off = 16u; } /* Guarantee unique loc_fp across recursive activations! */
        g.bb_target = (uint32_t *)malloc(nbb_alloc * sizeof(uint32_t));
        sj_inst = (uint32_t *)malloc(sj_cnt * sizeof(uint32_t));
        sj_target = (uint32_t *)malloc(sj_cnt * sizeof(uint32_t));
        if (g.bb_target == NULL || sj_inst == NULL || sj_target == NULL) {
            free(g.bb_target); free(sj_inst); free(sj_target);
            free(g.val_local); free(g.is_inline); free(g.alloca_off); free(g.alloca_needs_local);
            free(alloca_folded_uses); free(val_idx); free(loop_end);
            free(use_cnt); free(def_bb); free(use_bb); free(used_in_phi); free(tree_depth);
            zeus_buf_free(&body_code);
            return false;
        }
        uint32_t tid = 0u, si = 0u;
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            g.bb_target[b] = tid++;
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (is_valid_wasm_setjmp_call(fn, &fn->insts[cur])) {
                    sj_inst[si] = cur;
                    sj_target[si] = tid++;
                    si++;
                }
            }
        }
        g.total_targets = tid;
    }

    g.frame_size = align_u32(cur_off, 16u);
    if (fn->has_dyn_alloca && g.frame_size == 0u) { g.frame_size = 16u; }
    if (g.frame_size > 0u) { need_fp = true; }

    /* Determine CFG structuring strategy early so we only allocate loc_bb if needed */
    uint32_t nbb = fn->block_count;
    if (g.has_setjmp) {
        g.use_structured_loops = false;
    } else if (nbb <= 1u) {
        g.use_structured_loops = true;
    } else if (!g.has_backedge || analyze_reducible_loops(fn, loop_end)) {
        if (!g.has_backedge) {
            for (uint32_t b = 0u; b < nbb; b++) { loop_end[b] = UINT32_MAX; }
        }
        g.use_structured_loops = true;
    } else {
        g.use_structured_loops = false;
    }
    bool need_bb = !g.use_structured_loops;

    /* Count which IR_ALLOCA instructions are completely folded into load/store offset=N */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_LOAD || ins->op == IR_STORE ||
                ins->op == IR_VLOAD || ins->op == IR_VSTORE) {
                uint32_t base_id = ZEUS_IR_NONE, aid = ZEUS_IR_NONE, off = 0u;
                bool use_c0 = false;
                resolve_wasm_addr(&g, ins->a, &base_id, &aid, &use_c0, &off);
                if (aid != ZEUS_IR_NONE && aid < fn->inst_count) {
                    alloca_folded_uses[aid]++;
                }
            }
        }
    }
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (fn->insts[i].op == IR_ALLOCA && use_cnt[i] > alloca_folded_uses[i]) {
            g.alloca_needs_local[i] = 1u;
        }
    }

    /* 2. Coalescing linear-scan WASM local allocation grouped cleanly by type */
    g.param_local_count = (finfo->has_sret ? 1u : 0u) + fn->param_count + (fn->is_variadic ? 1u : 0u);
    g.loc_sret = finfo->has_sret ? 0u : UINT32_MAX;
    g.loc_va_in = fn->is_variadic ? (g.param_local_count - 1u) : UINT32_MAX;

    uint32_t nvals = 0u;
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        val_idx[i] = UINT32_MAX;
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->type == IR_VOID || ins->op == IR_CONST_I || ins->op == IR_CONST_F ||
            ins->op == IR_NOP || g.is_inline[i] != 0u) {
            continue;
        }
        if (ins->op == IR_ARG && fn->param_abis[(uint32_t)ins->imm_u64].kind == ABI_SCALAR) {
            /* Direct parameter local reuse: zero prologue copy and zero extra local! */
            g.val_local[i] = (finfo->has_sret ? 1u : 0u) + (uint32_t)ins->imm_u64;
            continue;
        }
        if (ins->op == IR_ALLOCA && g.alloca_needs_local[i] == 0u) {
            continue;
        }
        val_idx[i] = nvals++;
    }

    uint32_t n_slots[5] = { 0u, 0u, 0u, 0u, 0u };
    bool ok = alloc_wasm_locals(&g, val_idx, nvals, n_slots);

    bool p64 = wm->is64;
    uint32_t fixed_ptr = (need_fp ? 1u : 0u) + (need_tmp_ptr ? 1u : 0u) + (need_tmp_ptr_b ? 1u : 0u);
    uint32_t fixed_i32 = (need_bb ? 1u : 0u) + (need_tmp_i32 ? 1u : 0u) + (need_tmp_i32_b ? 1u : 0u) +
                         (p64 ? 0u : fixed_ptr);
    uint32_t fixed_i64 = (need_tmp_i64 ? 1u : 0u) + (need_tmp_i64_mulh ? 3u : 0u) +
                         (p64 ? fixed_ptr : 0u);

    uint32_t n_i32 = fixed_i32 + n_slots[0];
    uint32_t n_i64 = fixed_i64 + n_slots[1];
    uint32_t n_f32 = n_slots[2];
    uint32_t n_f64 = n_slots[3];
    uint32_t n_v128 = n_slots[4];

    uint32_t base_i32 = g.param_local_count;
    uint32_t base_i64 = base_i32 + n_i32;
    uint32_t base_f32 = base_i64 + n_i64;
    uint32_t base_f64 = base_f32 + n_f32;
    uint32_t base_v128 = base_f64 + n_f64;

    uint32_t cur_i32 = base_i32;
    uint32_t cur_i64 = base_i64;
    g.loc_fp = need_fp ? (p64 ? cur_i64++ : cur_i32++) : UINT32_MAX;
    g.loc_tmp_ptr = need_tmp_ptr ? (p64 ? cur_i64++ : cur_i32++) : UINT32_MAX;
    g.loc_tmp_ptr_b = need_tmp_ptr_b ? (p64 ? cur_i64++ : cur_i32++) : UINT32_MAX;
    g.loc_bb = need_bb ? cur_i32++ : UINT32_MAX;
    g.loc_tmp_i32 = need_tmp_i32 ? cur_i32++ : UINT32_MAX;
    g.loc_tmp_i32_b = need_tmp_i32_b ? cur_i32++ : UINT32_MAX;
    g.loc_tmp_i64 = need_tmp_i64 ? cur_i64++ : UINT32_MAX;
    g.loc_tmp_i64_b = need_tmp_i64_mulh ? cur_i64++ : UINT32_MAX;
    g.loc_tmp_i64_c = need_tmp_i64_mulh ? cur_i64++ : UINT32_MAX;
    g.loc_tmp_i64_d = need_tmp_i64_mulh ? cur_i64++ : UINT32_MAX;

    uint32_t slot_base[5] = { cur_i32, cur_i64, base_f32, base_f64, base_v128 };
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (val_idx[i] != UINT32_MAX) {
            uint32_t wti = wasm_wtype_idx(ir_to_wasm_valtype((ZeusIrType)fn->insts[i].type, p64));
            g.val_local[i] = slot_base[wti] + g.val_local[i];
        }
    }

    /* 3. Emit shadow stack prologue + initialize only non-folded IR_ALLOCA pointer locals */
    if (ok && g.frame_size > 0u) {
        ok = emit_global_get(&body_code, 0u) &&
             emit_ptr_const(&body_code, p64, (uint64_t)g.frame_size) &&
             emit_ptr_sub(&body_code, p64) &&
             emit_op(&body_code, WASM_OP_LOCAL_TEE) && push_uleb(&body_code, g.loc_fp) &&
             emit_global_set(&body_code, 0u);
        for (uint32_t i = 0u; i < fn->inst_count && ok; i++) {
            if (fn->insts[i].op == IR_ALLOCA && g.alloca_needs_local[i] != 0u) {
                uint32_t al = fn->insts[i].a;
                if (al > 16u) {
                    uint64_t add_v = (uint64_t)g.alloca_off[i] + (uint64_t)(al - 1u);
                    uint64_t mask_v = ~(uint64_t)(al - 1u);
                    ok = emit_local_get(&body_code, g.loc_fp) &&
                         emit_ptr_const(&body_code, p64, add_v) &&
                         emit_ptr_add(&body_code, p64) &&
                         emit_ptr_const(&body_code, p64, mask_v) &&
                         emit_ptr_and(&body_code, p64) &&
                         emit_local_set(&body_code, g.val_local[i]);
                } else if (g.alloca_off[i] == 0u) {
                    ok = emit_local_get(&body_code, g.loc_fp) &&
                         emit_local_set(&body_code, g.val_local[i]);
                } else {
                    ok = emit_local_get(&body_code, g.loc_fp) &&
                         emit_ptr_const(&body_code, p64, (uint64_t)g.alloca_off[i]) &&
                         emit_ptr_add(&body_code, p64) &&
                         emit_local_set(&body_code, g.val_local[i]);
                }
            }
        }
    }

    /* 4. Emit structured CFG:
     *    - Prefer 100% native nested WASM `loop`/`block`/`br_if` whenever all loops are reducible!
     *    - Functions with `setjmp` emit a `try_table (catch $longjmp_tag $catch)` dispatch loop.
     *    - Fall back cleanly to general `loop $dispatch + br_table` for irreducible `goto` CFGs. */
    if (ok && g.has_setjmp) {
        uint32_t M = g.total_targets;
        uint32_t off_sp = 0u;
        uint32_t off_fp = 8u; /* Both wasm32 {sp:0,tgt:4,fp:8,si:12} and wasm64 {sp:0,fp:8,tgt:16,si:20} */
        uint32_t off_tgt = p64 ? 16u : 4u;
        uint32_t off_si = p64 ? 20u : 12u;
        ok = emit_op(&body_code, WASM_OP_LOOP) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID) &&
             emit_op(&body_code, WASM_OP_BLOCK) && push_sleb32(&body_code, (int32_t)wm->eh_catch_type_idx) &&
             emit_op(&body_code, WASM_OP_TRY_TABLE) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID) &&
             push_uleb(&body_code, 1u) && /* 1 catch clause */
             zeus_buf_push_u8(&body_code, 0x00u) && /* catch */
             push_uleb(&body_code, 0u) && /* tag 0 ($longjmp_tag) */
             push_uleb(&body_code, 0u);   /* label 0 ($catch) */
        for (uint32_t t = 0u; t < M && ok; t++) {
            ok = emit_op(&body_code, WASM_OP_BLOCK) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID);
        }
        ok = ok && emit_local_get(&body_code, g.loc_bb) &&
             emit_op(&body_code, WASM_OP_BR_TABLE) && push_uleb(&body_code, M);
        for (uint32_t t = 0u; t < M && ok; t++) {
            ok = push_uleb(&body_code, t);
        }
        ok = ok && push_uleb(&body_code, 0u);
        uint32_t si = 0u;
        for (uint32_t b = 0u; b < nbb && ok; b++) {
            ok = emit_op(&body_code, WASM_OP_END); /* opens block b */
            g.cur_target = g.bb_target[b];
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && ok;
                 cur = fn->insts[cur].next_inst) {
                if (si < sj_cnt && cur == sj_inst[si]) {
                    /* Inline setjmp(env): save { sp, resume_target, loc_fp, si } into env */
                    uint32_t env_id = fn->arg_pool[fn->insts[cur].arg_start];
                    ok = emit_get_val(&g, env_id) &&
                         emit_op(&body_code, WASM_OP_LOCAL_TEE) && push_uleb(&body_code, g.loc_tmp_ptr) &&
                         emit_global_get(&body_code, 0u) &&
                         emit_ptr_store(&body_code, p64, off_sp) &&
                         emit_local_get(&body_code, g.loc_tmp_ptr) &&
                         emit_i32_const(&body_code, (int32_t)sj_target[si]) &&
                         emit_mem_op(&body_code, WASM_OP_I32_STORE, off_tgt) &&
                         emit_local_get(&body_code, g.loc_tmp_ptr) &&
                         emit_local_get(&body_code, g.loc_fp) &&
                         emit_ptr_store(&body_code, p64, off_fp) &&
                         emit_local_get(&body_code, g.loc_tmp_ptr) &&
                         emit_i32_const(&body_code, (int32_t)si) &&
                         emit_mem_op(&body_code, WASM_OP_I32_STORE, off_si) &&
                         emit_i32_const(&body_code, 0) &&
                         emit_local_set(&body_code, g.val_local[cur]) &&
                         emit_op(&body_code, WASM_OP_END); /* closes post-setjmp target block! */
                    g.cur_target = sj_target[si];
                    si++;
                } else {
                    ok = emit_wasm_inst(&g, b, cur);
                }
            }
        }
        /* Close try_table & block $catch; handle caught (env, val) */
        ok = ok &&
             emit_op(&body_code, WASM_OP_END) && /* end try_table */
             emit_op(&body_code, WASM_OP_UNREACHABLE) &&
             emit_op(&body_code, WASM_OP_END) && /* end block $catch: stack = [env, val] */
             emit_local_set(&body_code, g.loc_tmp_i32_b) && /* val */
             emit_local_set(&body_code, g.loc_tmp_ptr) &&   /* env */
             emit_local_get(&body_code, g.loc_tmp_ptr) &&
             emit_ptr_load(&body_code, p64, off_fp) &&
             emit_local_get(&body_code, g.loc_fp) &&
             emit_ptr_eq(&body_code, p64) &&
             emit_op(&body_code, WASM_OP_IF) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID) &&
             /* Match! Restore $__stack_pointer = env[sp] */
             emit_local_get(&body_code, g.loc_tmp_ptr) &&
             emit_ptr_load(&body_code, p64, off_sp) &&
             emit_global_set(&body_code, 0u);
        if (ok && sj_cnt == 1u) {
            ok = emit_local_get(&body_code, g.loc_tmp_i32_b) &&
                 emit_local_set(&body_code, g.val_local[sj_inst[0]]);
        } else {
            for (uint32_t k = 0u; k < sj_cnt && ok; k++) {
                ok = emit_local_get(&body_code, g.loc_tmp_ptr) &&
                     emit_mem_op(&body_code, WASM_OP_I32_LOAD, off_si) &&
                     emit_i32_const(&body_code, (int32_t)k) &&
                     emit_op(&body_code, WASM_OP_I32_EQ) &&
                     emit_op(&body_code, WASM_OP_IF) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID) &&
                     emit_local_get(&body_code, g.loc_tmp_i32_b) &&
                     emit_local_set(&body_code, g.val_local[sj_inst[k]]) &&
                     emit_op(&body_code, WASM_OP_END);
            }
        }
        ok = ok &&
             emit_local_get(&body_code, g.loc_tmp_ptr) &&
             emit_mem_op(&body_code, WASM_OP_I32_LOAD, off_tgt) &&
             emit_local_set(&body_code, g.loc_bb) &&
             emit_op(&body_code, WASM_OP_BR) && push_uleb(&body_code, 1u) && /* loop $dispatch */
             emit_op(&body_code, WASM_OP_END) && /* end if */
             /* Belongs to an enclosing frame: re-throw (env, val) */
             emit_local_get(&body_code, g.loc_tmp_ptr) &&
             emit_local_get(&body_code, g.loc_tmp_i32_b) &&
             emit_op(&body_code, WASM_OP_THROW) && push_uleb(&body_code, 0u) &&
             emit_op(&body_code, WASM_OP_END); /* end loop $dispatch */
    } else if (ok && nbb == 1u) {
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE && ok;
             cur = fn->insts[cur].next_inst) {
            ok = emit_wasm_inst(&g, 0u, cur);
        }
    } else if (ok && nbb > 1u) {
        if (g.use_structured_loops) {
            ok = emit_wasm_region(&g, 0u, nbb - 1u, loop_end, false);
        } else {
            ok = emit_op(&body_code, WASM_OP_LOOP) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID);
            /* Open nbb nested blocks: block $b_{nbb-1} ... block $b_0 */
            for (uint32_t b = 0u; b < nbb && ok; b++) {
                ok = emit_op(&body_code, WASM_OP_BLOCK) && zeus_buf_push_u8(&body_code, WASM_TYPE_VOID);
            }
            /* br_table 0 1 2 ... (nbb-1) default 0 */
            ok = ok && emit_local_get(&body_code, g.loc_bb) &&
                 emit_op(&body_code, WASM_OP_BR_TABLE) && push_uleb(&body_code, nbb);
            for (uint32_t b = 0u; b < nbb && ok; b++) {
                ok = push_uleb(&body_code, b);
            }
            ok = ok && push_uleb(&body_code, 0u);
            for (uint32_t b = 0u; b < nbb && ok; b++) {
                ok = emit_op(&body_code, WASM_OP_END); /* closes $b_b -> starts body of block b! */
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && ok;
                     cur = fn->insts[cur].next_inst) {
                    ok = emit_wasm_inst(&g, b, cur);
                }
            }
            ok = ok && emit_op(&body_code, WASM_OP_END); /* closes loop $dispatch */
        }
    }

    /* Falloff trap so WASM type validator always approves non-void functions */
    if (ok && !finfo->has_sret && fn->ret_type != IR_VOID) {
        ok = emit_op(&body_code, WASM_OP_UNREACHABLE);
    }
    ok = ok && emit_op(&body_code, WASM_OP_END);

    /* 5. Wrap with compact local declarations vector -> finfo->body */
    if (ok) {
        uint32_t ngroups = (n_i32 > 0u ? 1u : 0u) + (n_i64 > 0u ? 1u : 0u) +
                           (n_f32 > 0u ? 1u : 0u) + (n_f64 > 0u ? 1u : 0u) +
                           (n_v128 > 0u ? 1u : 0u);
        ok = push_uleb(&finfo->body, ngroups);
        if (ok && n_i32 > 0u) {
            ok = push_uleb(&finfo->body, n_i32) && zeus_buf_push_u8(&finfo->body, WASM_TYPE_I32);
        }
        if (ok && n_i64 > 0u) {
            ok = push_uleb(&finfo->body, n_i64) && zeus_buf_push_u8(&finfo->body, WASM_TYPE_I64);
        }
        if (ok && n_f32 > 0u) {
            ok = push_uleb(&finfo->body, n_f32) && zeus_buf_push_u8(&finfo->body, WASM_TYPE_F32);
        }
        if (ok && n_f64 > 0u) {
            ok = push_uleb(&finfo->body, n_f64) && zeus_buf_push_u8(&finfo->body, WASM_TYPE_F64);
        }
        if (ok && n_v128 > 0u) {
            ok = push_uleb(&finfo->body, n_v128) && zeus_buf_push_u8(&finfo->body, WASM_TYPE_V128);
        }
        if (ok) {
            finfo->locals_hdr_len = (uint32_t)finfo->body.len;
            ok = zeus_buf_push_bytes(&finfo->body, body_code.data, body_code.len);
        }
    }

    /* Record DWARF variable locations and WASM "name" local names when -g is active */
    if (ok && wm->emit_debug && wm->out_obj != NULL && fn->dbg_var_count > 0u) {
        uint32_t total_locals = g.param_local_count + n_i32 + n_i64 + n_f32 + n_f64 + n_v128;
        if (total_locals > 0u) {
            finfo->local_names = (const char **)calloc((size_t)total_locals, sizeof(const char *));
            if (finfo->local_names != NULL) {
                finfo->local_name_cap = total_locals;
            }
        }
        finfo->dbg_var_start = wm->out_obj->dbg_var_count;
        for (uint32_t vi = 0u; vi < fn->dbg_var_count; vi++) {
            const ZeusIrDbgVar *iv = &fn->dbg_vars[vi];
            if (iv->name.ptr == NULL || iv->c_type == NULL) { continue; }
            uint32_t tidx = zeus_dwarf_intern_type(wm->out_obj, iv->c_type);
            if (tidx == UINT32_MAX) { continue; }
            ZeusObjDbgVar dv;
            memset(&dv, 0, sizeof(dv));
            dv.name = iv->name.ptr;
            dv.type_idx = tidx;
            dv.decl_line = iv->decl_line;
            dv.is_param = iv->is_param;
            if (iv->ssa_val < fn->inst_count) {
                const ZeusIrInst *vi_ins = &fn->insts[iv->ssa_val];
                if (g.val_local[iv->ssa_val] != UINT32_MAX) {
                    dv.loc_kind = ZEUS_DBG_LOC_WASM_LOCAL;
                    dv.dwarf_reg = g.val_local[iv->ssa_val];
                    if (finfo->local_names != NULL && dv.dwarf_reg < finfo->local_name_cap &&
                        finfo->local_names[dv.dwarf_reg] == NULL) {
                        finfo->local_names[dv.dwarf_reg] = iv->name.ptr;
                    }
                } else if (vi_ins->op == IR_CONST_I) {
                    dv.loc_kind = ZEUS_DBG_LOC_CONST_S;
                    dv.const_val = vi_ins->imm_u64;
                }
            }
            if (dv.loc_kind == ZEUS_DBG_LOC_NONE && iv->alloca_id < fn->inst_count &&
                fn->insts[iv->alloca_id].op == IR_ALLOCA) {
                dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                dv.loc_offset = (int32_t)g.alloca_off[iv->alloca_id];
            }
            if (dv.loc_kind == ZEUS_DBG_LOC_NONE && iv->is_param &&
                iv->param_idx < fn->param_count &&
                fn->param_abis[iv->param_idx].kind == ABI_SCALAR) {
                uint32_t ploc = (finfo->has_sret ? 1u : 0u) + iv->param_idx;
                dv.loc_kind = ZEUS_DBG_LOC_WASM_LOCAL;
                dv.dwarf_reg = ploc;
                if (finfo->local_names != NULL && ploc < finfo->local_name_cap &&
                    finfo->local_names[ploc] == NULL) {
                    finfo->local_names[ploc] = iv->name.ptr;
                }
            }
            if (dv.loc_kind != ZEUS_DBG_LOC_NONE) {
                if (zeus_obj_add_dbg_var(wm->out_obj, &dv)) {
                    finfo->dbg_var_count++;
                }
            }
        }
    }

    free(g.bb_target);
    free(sj_inst);
    free(sj_target);
    free(g.val_local);
    free(g.is_inline);
    free(g.alloca_off);
    free(g.alloca_needs_local);
    free(alloca_folded_uses);
    free(val_idx);
    free(g.lbl_stack);
    free(loop_end);
    free(use_cnt);
    free(def_bb);
    free(use_bb);
    free(used_in_phi);
    free(tree_depth);
    zeus_buf_free(&body_code);
    return ok;
}

/* =========================================================================
 * Module Assembly & Direct .wasm Binary Emission
 * ========================================================================= */

bool zeus_wasm_codegen(const ZeusIrModule *mod, ZeusDiagList *diags, ZeusObjImage *out_obj) {
    ZEUS_ASSERT(mod != NULL && diags != NULL && out_obj != NULL);

    WasmMod wm;
    memset(&wm, 0, sizeof(wm));
    wm.ir = mod;
    wm.diags = diags;
    wm.out_obj = out_obj;
    wm.emit_debug = out_obj->emit_debug_info;
    wm.is64 = (mod->target->arch == ZEUS_ARCH_WASM64);
    wm.ptr_vt = wm.is64 ? WASM_TYPE_I64 : WASM_TYPE_I32;
    wm.use_threads = (out_obj->target_features & ZEUS_FEAT_WASM_THREADS) != 0u;
    wm.import_mem = (out_obj->target_features & ZEUS_FEAT_WASM_IMPORT_MEM) != 0u;
    wm.use_wasi_p2 = (out_obj->target_features & (ZEUS_FEAT_WASM_WASI_P2 | ZEUS_FEAT_WASM_COMPONENT)) != 0u;
    bool is_component = (out_obj->target_features & ZEUS_FEAT_WASM_COMPONENT) != 0u;
    zeus_buf_init(&wm.data_seg);

    bool ok = false;
    ZeusBuf sec_type, sec_imp, sec_func, sec_tbl, sec_mem, sec_tag, sec_glob, sec_exp, sec_elem, sec_code, sec_data;
    zeus_buf_init(&sec_type); zeus_buf_init(&sec_imp);  zeus_buf_init(&sec_func);
    zeus_buf_init(&sec_tbl);  zeus_buf_init(&sec_mem);  zeus_buf_init(&sec_tag);
    zeus_buf_init(&sec_glob); zeus_buf_init(&sec_exp);  zeus_buf_init(&sec_elem);
    zeus_buf_init(&sec_code); zeus_buf_init(&sec_data);

    /* 0. Detect whether any non-stub function uses setjmp/longjmp (emits WASM EH Tag section ONLY when used!) */
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL && !wm.use_eh; fn = fn->next) {
        if (!fn->is_defined || is_wasm_setjmp_name(fn->name.ptr) || is_wasm_longjmp_name(fn->name.ptr)) {
            continue;
        }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->block_id == ZEUS_IR_NONE) { continue; }
            if (is_valid_wasm_setjmp_call(fn, ins) || is_valid_wasm_longjmp_call(fn, ins)) {
                wm.use_eh = true;
                break;
            }
            if ((ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR) &&
                is_wasm_longjmp_name(ins->sym.ptr)) {
                wm.use_eh = true;
                break;
            }
        }
    }
    if (wm.use_eh) {
        uint8_t eh_params[2] = { wm.ptr_vt, WASM_TYPE_I32 };
        wm.eh_tag_type_idx = intern_sig(&wm, eh_params, 2u, WASM_TYPE_VOID);
        wm.eh_catch_type_idx = intern_sig2(&wm, NULL, 0u, wm.ptr_vt, WASM_TYPE_I32);
        if (wm.eh_tag_type_idx == UINT32_MAX || wm.eh_catch_type_idx == UINT32_MAX) {
            goto cleanup;
        }
    }

    /* 1. Lay out static .rodata + .data + .bss starting at WASM_DATA_BASE (1024) with overflow checks */
    uint64_t cur_addr = WASM_DATA_BASE;
    for (const ZeusIrData *d = mod->rodata; d != NULL; d = d->next) {
        uint64_t al = (d->align > 0u && zeus_is_pow2_u64((uint64_t)d->align)) ? (uint64_t)d->align : 1u;
        uint64_t next_a = 0u;
        if (!zeus_align_up_u64(cur_addr, al, &next_a)) {
            wasm_err(diags, "wasm: linear memory layout overflow");
            goto cleanup;
        }
        if (!zeus_buf_push_zero(&wm.data_seg, (size_t)(next_a - cur_addr))) { goto cleanup; }
        cur_addr = next_a;
        if (!add_data_sym(&wm, d->name.ptr, cur_addr)) { goto cleanup; }
        if (d->bytes != NULL && d->len > 0u) {
            if (!zeus_buf_push_bytes(&wm.data_seg, d->bytes, d->len)) { goto cleanup; }
        } else if (d->len > 0u) {
            if (!zeus_buf_push_zero(&wm.data_seg, d->len)) { goto cleanup; }
        }
        if (!zeus_add_u64(cur_addr, (uint64_t)d->len, &cur_addr)) {
            wasm_err(diags, "wasm: linear memory layout overflow");
            goto cleanup;
        }
    }
    for (const ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (!d->is_defined || d->bytes == NULL) { continue; }
        uint64_t al = (d->align > 0u && zeus_is_pow2_u64((uint64_t)d->align)) ? (uint64_t)d->align : 8u;
        uint64_t next_a = 0u;
        if (!zeus_align_up_u64(cur_addr, al, &next_a)) {
            wasm_err(diags, "wasm: linear memory layout overflow");
            goto cleanup;
        }
        if (!zeus_buf_push_zero(&wm.data_seg, (size_t)(next_a - cur_addr))) { goto cleanup; }
        cur_addr = next_a;
        if (!add_data_sym(&wm, d->name.ptr, cur_addr)) { goto cleanup; }
        if (d->len > 0u && !zeus_buf_push_bytes(&wm.data_seg, d->bytes, d->len)) { goto cleanup; }
        if (!zeus_add_u64(cur_addr, (uint64_t)d->len, &cur_addr)) {
            wasm_err(diags, "wasm: linear memory layout overflow");
            goto cleanup;
        }
    }
    /* Zero-initialized .bss globals sit immediately after active data segment */
    for (const ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (!d->is_defined || d->bytes != NULL) { continue; }
        uint64_t al = (d->align > 0u && zeus_is_pow2_u64((uint64_t)d->align)) ? (uint64_t)d->align : 8u;
        if (!zeus_align_up_u64(cur_addr, al, &cur_addr)) {
            wasm_err(diags, "wasm: linear memory layout overflow");
            goto cleanup;
        }
        if (!add_data_sym(&wm, d->name.ptr, cur_addr)) { goto cleanup; }
        if (!zeus_add_u64(cur_addr, (uint64_t)d->len, &cur_addr)) {
            wasm_err(diags, "wasm: linear memory layout overflow");
            goto cleanup;
        }
    }
    if (!zeus_align_up_u64(cur_addr, 16u, &wm.data_end) ||
        !zeus_add_u64(wm.data_end, (uint64_t)WASM_STACK_BYTES, &wm.stack_top) ||
        !zeus_align_up_u64(wm.stack_top, 16u, &wm.stack_top) ||
        !zeus_add_u64(wm.stack_top, 65535u, &wm.mem_pages)) {
        wasm_err(diags, "wasm: linear memory size overflow");
        goto cleanup;
    }
    wm.mem_pages /= 65536u;
    if (!wm.is64 && wm.mem_pages > 65536u) {
        wasm_err(diags, "wasm32: linear memory exceeds 4 GiB (65536 pages) architectural limit");
        goto cleanup;
    }
    if (wm.mem_pages < (wm.use_threads ? 8u : 2u)) { wm.mem_pages = wm.use_threads ? 8u : 2u; }

    /* Standard WebAssembly linker symbols for freestanding linear-memory allocators */
    {
        uint64_t dummy = 0u;
        if (!find_data_sym(&wm, "__global_base", &dummy)) {
            if (!add_data_sym(&wm, "__global_base", (uint64_t)WASM_DATA_BASE)) { goto cleanup; }
        }
        if (!find_data_sym(&wm, "__data_end", &dummy)) {
            if (!add_data_sym(&wm, "__data_end", wm.data_end)) { goto cleanup; }
        }
        if (!find_data_sym(&wm, "__heap_base", &dummy)) {
            if (!add_data_sym(&wm, "__heap_base", wm.stack_top)) { goto cleanup; }
        }
    }

    /* 2. Collect imports (undefined functions actually called) & defined functions */
    uint32_t n_def = 0u;
    uint32_t n_imp = 0u;
    bool has_wasi_p2_run_export = false;
    bool has_cabi_realloc_export = false;
    bool has_main_def = false;
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (fn->is_defined) {
            n_def++;
            if (fn->name.ptr != NULL && strcmp(fn->name.ptr, "main") == 0) { has_main_def = true; }
            if (fn->name.ptr != NULL && strcmp(fn->name.ptr, "cabi_realloc") == 0) {
                has_cabi_realloc_export = true;
            }
            if (fn->wasm_export_name.ptr != NULL &&
                strcmp(fn->wasm_export_name.ptr, "wasi:cli/run@0.2.0#run") == 0) {
                has_wasi_p2_run_export = true;
            }
            if (fn->wasm_export_name.ptr != NULL &&
                strcmp(fn->wasm_export_name.ptr, "cabi_realloc") == 0) {
                has_cabi_realloc_export = true;
            }
        }
    }
    bool synth_wasi_p2_run = (wm.use_wasi_p2 && has_main_def && !has_wasi_p2_run_export);
    bool synth_cabi_realloc = (is_component && !wm.is64 && !has_cabi_realloc_export);
    if (synth_wasi_p2_run) { n_def++; }
    if (synth_cabi_realloc) {
        n_def++;
        if (wm.mem_pages < (wm.stack_top / 65536u) + 2u) {
            wm.mem_pages = (wm.stack_top / 65536u) + 2u;
        }
    }

    /* Scan IR_CALL sites to find actually-used external function imports */
    const char **imp_names = (const char **)calloc(64u + mod->func_count, sizeof(const char *));
    const ZeusIrFunc **imp_decls = (const ZeusIrFunc **)calloc(64u + mod->func_count, sizeof(const ZeusIrFunc *));
    const ZeusIrInst **imp_calls = (const ZeusIrInst **)calloc(64u + mod->func_count, sizeof(const ZeusIrInst *));
    const ZeusIrFunc **imp_callers = (const ZeusIrFunc **)calloc(64u + mod->func_count, sizeof(const ZeusIrFunc *));
    if (imp_names == NULL || imp_decls == NULL || imp_calls == NULL || imp_callers == NULL) {
        free(imp_names); free(imp_decls); free(imp_calls); free(imp_callers);
        goto cleanup;
    }
    /* Build O(1) lookup table for mod->funcs to avoid O(calls * funcs) scan */
    uint32_t fht_cap = 64u;
    while (fht_cap < (mod->func_count + 1u) * 2u) { fht_cap *= 2u; }
    uint32_t fht_mask = fht_cap - 1u;
    const ZeusIrFunc **fht = (const ZeusIrFunc **)calloc(fht_cap, sizeof(const ZeusIrFunc *));
    if (fht == NULL) {
        free(imp_names); free(imp_decls); free(imp_calls); free(imp_callers);
        goto cleanup;
    }
    for (const ZeusIrFunc *f2 = mod->funcs; f2 != NULL; f2 = f2->next) {
        uint32_t slot = wasm_str_hash(f2->name.ptr) & fht_mask;
        while (fht[slot] != NULL && strcmp(fht[slot]->name.ptr, f2->name.ptr) != 0) {
            slot = (slot + 1u) & fht_mask;
        }
        if (fht[slot] == NULL || f2->is_defined) {
            fht[slot] = f2;
        }
    }
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined) { continue; }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->block_id == ZEUS_IR_NONE || ins->op != IR_CALL || ins->a != ZEUS_IR_NONE) { continue; }
            const char *cname = ins->sym.ptr;
            if (strcmp(cname, "__builtin_wasm_memory_atomic_wait32") == 0 ||
                strcmp(cname, "__builtin_wasm_memory_atomic_notify") == 0 ||
                strcmp(cname, "__builtin_wasm_memory_size") == 0 ||
                strcmp(cname, "__builtin_wasm_memory_grow") == 0 ||
                strcmp(cname, "__builtin_wasm_memory_copy") == 0 ||
                strcmp(cname, "__builtin_wasm_memory_fill") == 0 ||
                (synth_cabi_realloc && strcmp(cname, "cabi_realloc") == 0) ||
                (wm.use_eh && (is_valid_wasm_setjmp_call(fn, ins) || is_valid_wasm_longjmp_call(fn, ins)))) {
                continue;
            }
            const ZeusIrFunc *decl = NULL;
            uint32_t slot = wasm_str_hash(cname) & fht_mask;
            while (fht[slot] != NULL) {
                if (strcmp(fht[slot]->name.ptr, cname) == 0) {
                    decl = fht[slot];
                    break;
                }
                slot = (slot + 1u) & fht_mask;
            }
            if (decl != NULL && decl->is_defined) { continue; }
            bool seen = false;
            for (uint32_t k = 0u; k < n_imp; k++) {
                if (strcmp(imp_names[k], cname) == 0) { seen = true; break; }
            }
            if (!seen && n_imp < 64u + mod->func_count) {
                imp_names[n_imp] = cname;
                imp_decls[n_imp] = decl;
                imp_calls[n_imp] = ins;
                imp_callers[n_imp] = fn;
                n_imp++;
            }
        }
    }
    free(fht);

    wm.import_count = n_imp;
    wm.func_count = n_imp + n_def;
    wm.funcs = (WasmFuncInfo *)calloc(wm.func_count > 0u ? wm.func_count : 1u, sizeof(WasmFuncInfo));
    if (wm.funcs == NULL) {
        free(imp_names); free(imp_decls); free(imp_calls); free(imp_callers);
        goto cleanup;
    }

    for (uint32_t i = 0u; i < n_imp; i++) {
        WasmFuncInfo *fi = &wm.funcs[i];
        fi->name = imp_names[i];
        fi->wasm_idx = i;
        fi->is_import = true;
        if (imp_decls[i] != NULL && imp_decls[i]->wasm_import_module.ptr != NULL) {
            fi->import_mod = imp_decls[i]->wasm_import_module.ptr;
        } else {
            fi->import_mod = (strcmp(fi->name, "fd_write") == 0 || strcmp(fi->name, "proc_exit") == 0)
                                 ? "wasi_snapshot_preview1"
                                 : "env";
        }
        fi->import_name = (imp_decls[i] != NULL && imp_decls[i]->wasm_import_name.ptr != NULL)
                              ? imp_decls[i]->wasm_import_name.ptr
                              : fi->name;
        if (imp_decls[i] != NULL) {
            fi->type_idx = sig_for_ir_func(&wm, imp_decls[i], &fi->has_sret);
            fi->is_variadic = imp_decls[i]->is_variadic;
        } else {
            fi->type_idx = sig_for_ir_call(&wm, imp_callers[i], imp_calls[i], &fi->has_sret);
            fi->is_variadic = imp_calls[i]->call->is_variadic;
        }
        if (fi->type_idx == UINT32_MAX) {
            free(imp_names); free(imp_decls); free(imp_calls); free(imp_callers);
            goto cleanup;
        }
    }
    free(imp_names); free(imp_decls); free(imp_calls); free(imp_callers);

    uint32_t di = n_imp;
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined) { continue; }
        WasmFuncInfo *fi = &wm.funcs[di];
        zeus_buf_init(&fi->body);
        fi->name = fn->name.ptr;
        fi->export_name = fn->wasm_export_name.ptr;
        fi->ir_fn = fn;
        fi->wasm_idx = di;
        fi->table_slot = 0u;
        fi->is_import = false;
        fi->is_variadic = fn->is_variadic;
        fi->is_static = fn->is_static;
        fi->type_idx = sig_for_ir_func(&wm, fn, &fi->has_sret);
        if (fi->type_idx == UINT32_MAX) { goto cleanup; }
        di++;
    }
    if (synth_wasi_p2_run) {
        WasmFuncInfo *fi = &wm.funcs[di];
        zeus_buf_init(&fi->body);
        fi->name = "__zeus_synth_wasi_p2_run";
        fi->export_name = "wasi:cli/run@0.2.0#run";
        fi->ir_fn = NULL;
        fi->wasm_idx = di;
        fi->is_import = false;
        fi->is_static = false;
        fi->type_idx = intern_sig(&wm, NULL, 0u, WASM_TYPE_I32);
        if (fi->type_idx == UINT32_MAX) { goto cleanup; }
        di++;
    }
    if (synth_cabi_realloc) {
        WasmFuncInfo *fi = &wm.funcs[di];
        zeus_buf_init(&fi->body);
        fi->name = "cabi_realloc";
        fi->export_name = "cabi_realloc";
        fi->ir_fn = NULL;
        fi->wasm_idx = di;
        fi->is_import = false;
        fi->is_static = false;
        uint8_t rp[4] = { WASM_TYPE_I32, WASM_TYPE_I32, WASM_TYPE_I32, WASM_TYPE_I32 };
        fi->type_idx = intern_sig(&wm, rp, 4u, WASM_TYPE_I32);
        if (fi->type_idx == UINT32_MAX) { goto cleanup; }
        di++;
    }
    if (!wasm_rebuild_func_ht(&wm)) { goto cleanup; }

    /* Assign funcref table slots ONLY to functions whose address is actually taken! */
    uint32_t next_table_slot = 1u; /* slot 0 reserved for NULL fn ptr */
    bool has_indirect_call = false;
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined) { continue; }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->block_id == ZEUS_IR_NONE) { continue; }
            if (ins->op == IR_CALL && ins->a != ZEUS_IR_NONE) {
                has_indirect_call = true;
            }
            if (ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR) { continue; }
            uint64_t dummy = 0u;
            if (find_data_sym(&wm, ins->sym.ptr, &dummy)) { continue; }
            WasmFuncInfo *fi = find_wasm_func_mut(&wm, ins->sym.ptr);
            if (fi != NULL && fi->table_slot == 0u) {
                fi->table_slot = next_table_slot++;
            }
        }
    }
    for (const ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (!d->is_defined || d->bytes == NULL || d->relocs == NULL) { continue; }
        for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            uint64_t dummy = 0u;
            if (find_data_sym(&wm, r->sym.ptr, &dummy)) { continue; }
            WasmFuncInfo *fi = find_wasm_func_mut(&wm, r->sym.ptr);
            if (fi != NULL && fi->table_slot == 0u) {
                fi->table_slot = next_table_slot++;
            }
        }
    }
    uint32_t n_table_funcs = next_table_slot - 1u;

    /* 3. Patch 32-bit (wasm32) or 64-bit (wasm64) pointer relocations inside active .data segment */
    for (const ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        if (!d->is_defined || d->bytes == NULL || d->relocs == NULL) { continue; }
        uint64_t base_addr = 0u;
        if (!find_data_sym(&wm, d->name.ptr, &base_addr)) { continue; }
        for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            uint64_t sym_val = 0u;
            if (find_data_sym(&wm, r->sym.ptr, &sym_val)) {
                sym_val = (uint64_t)((int64_t)sym_val + r->addend);
            } else {
                const WasmFuncInfo *tf = find_wasm_func(&wm, r->sym.ptr);
                if (tf != NULL && tf->table_slot != 0u) {
                    sym_val = (uint64_t)tf->table_slot;
                } else {
                    bool found_ba = false;
                    for (const ZeusIrFunc *ff = mod->funcs; ff != NULL && !found_ba; ff = ff->next) {
                        if (!ff->has_indirect_br) { continue; }
                        for (uint32_t bb = 0u; bb < ff->block_count; bb++) {
                            if (ff->blocks[bb].addr_sym.ptr == r->sym.ptr) {
                                sym_val = (uint64_t)wasm_block_dispatch_target(&wm, ff, bb);
                                found_ba = true;
                                break;
                            }
                        }
                    }
                    if (!found_ba) {
                        wasm_err(diags, wm.is64 ? "wasm64: unresolved symbol in global data initializer"
                                                : "wasm32: unresolved symbol in global data initializer");
                        goto cleanup;
                    }
                }
            }
            size_t seg_off = (size_t)((base_addr - (uint64_t)WASM_DATA_BASE) + r->offset);
            if (wm.is64) {
                if (seg_off + 8u <= wm.data_seg.len) {
                    zeus_write_le64(wm.data_seg.data + seg_off, sym_val);
                }
            } else {
                if (seg_off + 4u <= wm.data_seg.len) {
                    zeus_write_le32(wm.data_seg.data + seg_off, (uint32_t)sym_val);
                }
            }
        }
    }

    /* 4. Compile every defined function to WASM bytecode */
    for (uint32_t i = n_imp; i < wm.func_count; i++) {
        if (wm.funcs[i].ir_fn == NULL &&
            strcmp(wm.funcs[i].name, "cabi_realloc") == 0) {
            /* Synthesized bump-allocator cabi_realloc(old_ptr, old_size, align, new_size) -> ptr
             * Uses global 1 ($__cabi_heap_ptr) and grows linear memory safely:
             *  - validates align is a power of 2 (normalizing 0 -> 1)
             *  - traps on 32-bit unsigned wraparound of aligned_ptr or end_ptr
             *  - computes memory byte size and page growth in i64 (avoids 65536 << 16 wrap)
             *  - traps if memory.grow fails (-1) without advancing $__cabi_heap_ptr
             *  - copies min(old_size, new_size) bytes via memory.copy when old_ptr != 0 */
            ZeusBuf *sb = &wm.funcs[i].body;
            /* 2 local decl groups:
             *   3 x i32: local 4 = aligned_ptr, local 5 = end_ptr, local 6 = copy_len
             *   2 x i64: local 7 = mem_bytes,   local 8 = end_i64 */
            if (!push_uleb(sb, 2u) ||
                !push_uleb(sb, 3u) || !zeus_buf_push_u8(sb, WASM_TYPE_I32) ||
                !push_uleb(sb, 2u) || !zeus_buf_push_u8(sb, WASM_TYPE_I64)) {
                goto cleanup;
            }
            /* if (align == 0) align = 1 */
            if (!emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 2u) ||
                !emit_op(sb, WASM_OP_I32_EQZ) || !emit_op(sb, WASM_OP_IF) ||
                !zeus_buf_push_u8(sb, 0x40u) || !emit_i32_const(sb, 1) ||
                !emit_op(sb, WASM_OP_LOCAL_SET) || !push_uleb(sb, 2u) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            /* if ((align & (align - 1)) != 0) unreachable */
            if (!emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 2u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 2u) ||
                !emit_i32_const(sb, 1) || !emit_op(sb, WASM_OP_I32_SUB) ||
                !emit_op(sb, WASM_OP_I32_AND) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_UNREACHABLE) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            /* local 4 = (global.get 1 + (align - 1)) & ~(align - 1);
             * if (aligned_ptr <u global.get 1) unreachable */
            if (!emit_op(sb, WASM_OP_GLOBAL_GET) || !push_uleb(sb, 1u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 2u) ||
                !emit_i32_const(sb, 1) || !emit_op(sb, WASM_OP_I32_SUB) ||
                !emit_op(sb, WASM_OP_I32_ADD) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 2u) ||
                !emit_i32_const(sb, 1) || !emit_op(sb, WASM_OP_I32_SUB) ||
                !emit_i32_const(sb, -1) || !emit_op(sb, WASM_OP_I32_XOR) ||
                !emit_op(sb, WASM_OP_I32_AND) ||
                !emit_op(sb, WASM_OP_LOCAL_TEE) || !push_uleb(sb, 4u) ||
                !emit_op(sb, WASM_OP_GLOBAL_GET) || !push_uleb(sb, 1u) ||
                !emit_op(sb, WASM_OP_I32_LT_U) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_UNREACHABLE) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            /* local 5 = aligned_ptr + new_size;
             * if (end_ptr <u aligned_ptr) unreachable */
            if (!emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 4u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 3u) ||
                !emit_op(sb, WASM_OP_I32_ADD) ||
                !emit_op(sb, WASM_OP_LOCAL_TEE) || !push_uleb(sb, 5u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 4u) ||
                !emit_op(sb, WASM_OP_I32_LT_U) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_UNREACHABLE) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            /* local 8 = (u64)end_ptr; local 7 = ((u64)memory.size) << 16;
             * if (end_i64 >u mem_bytes) {
             *     pages = (i32)(((end_i64 - mem_bytes) + 65535) >> 16);
             *     if (memory.grow(pages) == -1) unreachable;
             * } */
            if (!emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 5u) ||
                !emit_op(sb, WASM_OP_I64_EXTEND_I32_U) ||
                !emit_op(sb, WASM_OP_LOCAL_TEE) || !push_uleb(sb, 8u) ||
                !emit_op(sb, WASM_OP_MEMORY_SIZE) || !push_uleb(sb, 0u) ||
                !emit_op(sb, WASM_OP_I64_EXTEND_I32_U) ||
                !emit_i64_const(sb, 16) || !emit_op(sb, WASM_OP_I64_SHL) ||
                !emit_op(sb, WASM_OP_LOCAL_TEE) || !push_uleb(sb, 7u) ||
                !emit_op(sb, WASM_OP_I64_GT_U) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 8u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 7u) ||
                !emit_op(sb, WASM_OP_I64_SUB) ||
                !emit_i64_const(sb, 65535) || !emit_op(sb, WASM_OP_I64_ADD) ||
                !emit_i64_const(sb, 16) || !emit_op(sb, WASM_OP_I64_SHR_U) ||
                !emit_op(sb, WASM_OP_I32_WRAP_I64) ||
                !emit_op(sb, WASM_OP_MEMORY_GROW) || !push_uleb(sb, 0u) ||
                !emit_i32_const(sb, -1) || !emit_op(sb, WASM_OP_I32_EQ) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_UNREACHABLE) ||
                !emit_op(sb, WASM_OP_END) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            /* if (old_ptr != 0) {
             *     copy_len = (old_size <u new_size) ? old_size : new_size;
             *     if (copy_len != 0) { memory.copy(aligned_ptr, old_ptr, copy_len); }
             * } */
            if (!emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 0u) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 1u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 3u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 1u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 3u) ||
                !emit_op(sb, WASM_OP_I32_LT_U) ||
                !emit_op(sb, WASM_OP_SELECT) ||
                !emit_op(sb, WASM_OP_LOCAL_TEE) || !push_uleb(sb, 6u) ||
                !emit_op(sb, WASM_OP_IF) || !zeus_buf_push_u8(sb, 0x40u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 4u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 0u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 6u) ||
                !zeus_buf_push_u8(sb, 0xfcu) || !push_uleb(sb, 0x0au) ||
                !zeus_buf_push_u8(sb, 0x00u) || !zeus_buf_push_u8(sb, 0x00u) ||
                !emit_op(sb, WASM_OP_END) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            /* global.set 1 = local 5; return local 4 */
            if (!emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 5u) ||
                !emit_op(sb, WASM_OP_GLOBAL_SET) || !push_uleb(sb, 1u) ||
                !emit_op(sb, WASM_OP_LOCAL_GET) || !push_uleb(sb, 4u) ||
                !emit_op(sb, WASM_OP_END)) {
                goto cleanup;
            }
            continue;
        }
        if (wm.funcs[i].ir_fn == NULL) {
            /* Synthesized WASI P2 `wasi:cli/run@0.2.0#run` wrapper calling `main` */
            const WasmFuncInfo *mf = find_wasm_func(&wm, "main");
            if (mf == NULL) { goto cleanup; }
            const WasmSig *msig = &wm.sigs[mf->type_idx];
            ZeusBuf *sb = &wm.funcs[i].body;
            if (!push_uleb(sb, 0u)) { goto cleanup; }
            for (uint32_t pi = 0u; pi < msig->param_count; pi++) {
                if (!emit_zero_valtype(sb, msig->params[pi])) { goto cleanup; }
            }
            if (!emit_op(sb, WASM_OP_CALL) || !push_uleb(sb, mf->wasm_idx)) { goto cleanup; }
            if (msig->ret == WASM_TYPE_I32) {
                if (!emit_i32_const(sb, 0) || !emit_op(sb, WASM_OP_I32_NE)) { goto cleanup; }
            } else {
                if (msig->ret != WASM_TYPE_VOID && !emit_op(sb, WASM_OP_DROP)) { goto cleanup; }
                if (!emit_i32_const(sb, 0)) { goto cleanup; }
            }
            if (!emit_op(sb, WASM_OP_END)) { goto cleanup; }
            continue;
        }
        if (!compile_wasm_func(&wm, &wm.funcs[i])) { goto cleanup; }
    }

    /* 5. Serialize all WASM binary sections */
    /* Type section */
    if (!push_uleb(&sec_type, wm.sig_count)) { goto cleanup; }
    for (uint32_t i = 0u; i < wm.sig_count; i++) {
        const WasmSig *s = &wm.sigs[i];
        if (!zeus_buf_push_u8(&sec_type, 0x60u) ||
            !push_uleb(&sec_type, s->param_count) ||
            (s->param_count > 0u && !zeus_buf_push_bytes(&sec_type, s->params, s->param_count))) {
            goto cleanup;
        }
        if (s->ret == WASM_TYPE_VOID) {
            if (!push_uleb(&sec_type, 0u)) { goto cleanup; }
        } else if (s->ret2 != WASM_TYPE_VOID) {
            if (!push_uleb(&sec_type, 2u) ||
                !zeus_buf_push_u8(&sec_type, s->ret) ||
                !zeus_buf_push_u8(&sec_type, s->ret2)) {
                goto cleanup;
            }
        } else {
            if (!push_uleb(&sec_type, 1u) || !zeus_buf_push_u8(&sec_type, s->ret)) { goto cleanup; }
        }
    }

    /* Import section (imported functions + optional imported shared/unshared memory) */
    uint32_t n_imp_entries = n_imp + (wm.import_mem ? 1u : 0u);
    uint64_t max_pages = wm.mem_pages > 256u ? wm.mem_pages : 256u;
    uint8_t mem_flags = (uint8_t)((wm.is64 ? 0x04u : 0x00u) | (wm.use_threads ? 0x03u : 0x00u));
    if (n_imp_entries > 0u) {
        if (!push_uleb(&sec_imp, n_imp_entries)) { goto cleanup; }
        for (uint32_t i = 0u; i < n_imp; i++) {
            if (!push_wasm_str(&sec_imp, wm.funcs[i].import_mod) ||
                !push_wasm_str(&sec_imp, wm.funcs[i].import_name) ||
                !zeus_buf_push_u8(&sec_imp, 0x00u) || /* func import */
                !push_uleb(&sec_imp, wm.funcs[i].type_idx)) {
                goto cleanup;
            }
        }
        if (wm.import_mem) {
            if (!push_wasm_str(&sec_imp, "env") ||
                !push_wasm_str(&sec_imp, "memory") ||
                !zeus_buf_push_u8(&sec_imp, 0x02u) || /* memory import */
                !zeus_buf_push_u8(&sec_imp, mem_flags) ||
                !push_uleb64(&sec_imp, wm.mem_pages) ||
                (wm.use_threads && !push_uleb64(&sec_imp, max_pages))) {
                goto cleanup;
            }
        }
    }

    /* Function section */
    if (n_def > 0u) {
        if (!push_uleb(&sec_func, n_def)) { goto cleanup; }
        for (uint32_t i = n_imp; i < wm.func_count; i++) {
            if (!push_uleb(&sec_func, wm.funcs[i].type_idx)) { goto cleanup; }
        }
    }

    /* Table section (only emitted if any function address is taken or call_indirect exists) */
    bool emit_table = (n_table_funcs > 0u || has_indirect_call);
    if (emit_table) {
        if (!push_uleb(&sec_tbl, 1u) ||
            !zeus_buf_push_u8(&sec_tbl, WASM_TYPE_FUNCREF) ||
            !zeus_buf_push_u8(&sec_tbl, wm.is64 ? 0x04u : 0x00u) || /* table64 / table32 min only */
            !push_uleb64(&sec_tbl, (uint64_t)(1u + n_table_funcs))) {
            goto cleanup;
        }
    }

    /* Memory section (omitted when memory 0 is imported via --wasm-import-memory) */
    if (!wm.import_mem) {
        if (!push_uleb(&sec_mem, 1u) ||
            !zeus_buf_push_u8(&sec_mem, mem_flags) ||
            !push_uleb64(&sec_mem, wm.mem_pages) ||
            (wm.use_threads && !push_uleb64(&sec_mem, max_pages))) {
            goto cleanup;
        }
    }

    /* Tag section (WASM EH proposal, section 13: ONLY emitted when setjmp/longjmp is used!) */
    if (wm.use_eh) {
        if (!push_uleb(&sec_tag, 1u) ||
            !zeus_buf_push_u8(&sec_tag, 0x00u) || /* exception attribute */
            !push_uleb(&sec_tag, wm.eh_tag_type_idx)) {
            goto cleanup;
        }
    }

    /* Global section: global 0 = $__stack_pointer = stack_top
     * [+ global 1 = $__cabi_heap_ptr when synth_cabi_realloc]
     * + immutable global $__heap_base = stack_top */
    uint32_t heap_base_glob_idx = synth_cabi_realloc ? 2u : 1u;
    uint32_t n_globs = heap_base_glob_idx + 1u;
    if (!push_uleb(&sec_glob, n_globs) ||
        !zeus_buf_push_u8(&sec_glob, wm.ptr_vt) ||
        !zeus_buf_push_u8(&sec_glob, 0x01u) || /* mutable */
        !emit_ptr_const(&sec_glob, wm.is64, wm.stack_top) ||
        !emit_op(&sec_glob, WASM_OP_END)) {
        goto cleanup;
    }
    if (synth_cabi_realloc) {
        if (!zeus_buf_push_u8(&sec_glob, WASM_TYPE_I32) ||
            !zeus_buf_push_u8(&sec_glob, 0x01u) ||
            !emit_i32_const(&sec_glob, (int32_t)wm.stack_top) ||
            !emit_op(&sec_glob, WASM_OP_END)) {
            goto cleanup;
        }
    }
    if (!zeus_buf_push_u8(&sec_glob, wm.ptr_vt) ||
        !zeus_buf_push_u8(&sec_glob, 0x00u) || /* immutable */
        !emit_ptr_const(&sec_glob, wm.is64, wm.stack_top) ||
        !emit_op(&sec_glob, WASM_OP_END)) {
        goto cleanup;
    }

    /* Export section: "memory" [+ "__stack_pointer" in threads mode] [+ "__heap_base"] + defined funcs.
     * Validate UTF-8 and reject duplicate export names so we never emit spec-invalid .wasm binaries! */
    for (uint32_t i = 0u; i < n_imp; i++) {
        if (!wasm_valid_utf8(wm.funcs[i].import_mod) || !wasm_valid_utf8(wm.funcs[i].import_name)) {
            wasm_err(diags, "wasm: import module/name is not valid UTF-8");
            goto cleanup;
        }
    }
    bool export_heap_base = true;
    for (uint32_t i = n_imp; i < wm.func_count; i++) {
        if (wm.funcs[i].is_static && wm.funcs[i].export_name == NULL) { continue; }
        const char *ename = wm.funcs[i].export_name != NULL ? wm.funcs[i].export_name : wm.funcs[i].name;
        if (strcmp(ename, "__heap_base") == 0) { export_heap_base = false; }
    }
    uint32_t n_exp = 1u + (wm.use_threads ? 1u : 0u) + (export_heap_base ? 1u : 0u);
    for (uint32_t i = n_imp; i < wm.func_count; i++) {
        if (!wm.funcs[i].is_static || wm.funcs[i].export_name != NULL) { n_exp++; }
    }
    {
        const char **seen_exp = (const char **)calloc(n_exp > 0u ? n_exp : 1u, sizeof(const char *));
        if (seen_exp == NULL) { goto cleanup; }
        uint32_t seen_cnt = 0u;
        seen_exp[seen_cnt++] = "memory";
        if (wm.use_threads) { seen_exp[seen_cnt++] = "__stack_pointer"; }
        if (export_heap_base) { seen_exp[seen_cnt++] = "__heap_base"; }
        for (uint32_t i = n_imp; i < wm.func_count; i++) {
            if (wm.funcs[i].is_static && wm.funcs[i].export_name == NULL) { continue; }
            const char *ename = wm.funcs[i].export_name != NULL ? wm.funcs[i].export_name : wm.funcs[i].name;
            if (!wasm_valid_utf8(ename)) {
                free(seen_exp);
                wasm_err(diags, "wasm: export name is not valid UTF-8");
                goto cleanup;
            }
            for (uint32_t j = 0u; j < seen_cnt; j++) {
                if (strcmp(seen_exp[j], ename) == 0) {
                    free(seen_exp);
                    ZeusSourceLoc zloc = {NULL, 0u, 0u, 0u, 0u};
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, zloc,
                                   "wasm: duplicate export name '%s'", ename);
                    goto cleanup;
                }
            }
            seen_exp[seen_cnt++] = ename;
        }
        free(seen_exp);
    }
    if (!push_uleb(&sec_exp, n_exp) ||
        !push_wasm_str(&sec_exp, "memory") ||
        !zeus_buf_push_u8(&sec_exp, 0x02u) || /* memory export */
        !push_uleb(&sec_exp, 0u)) {
        goto cleanup;
    }
    if (wm.use_threads) {
        if (!push_wasm_str(&sec_exp, "__stack_pointer") ||
            !zeus_buf_push_u8(&sec_exp, 0x03u) || /* global export */
            !push_uleb(&sec_exp, 0u)) {
            goto cleanup;
        }
    }
    if (export_heap_base) {
        if (!push_wasm_str(&sec_exp, "__heap_base") ||
            !zeus_buf_push_u8(&sec_exp, 0x03u) || /* global export */
            !push_uleb(&sec_exp, heap_base_glob_idx)) {
            goto cleanup;
        }
    }
    for (uint32_t i = n_imp; i < wm.func_count; i++) {
        if (wm.funcs[i].is_static && wm.funcs[i].export_name == NULL) { continue; }
        const char *ename = wm.funcs[i].export_name != NULL ? wm.funcs[i].export_name : wm.funcs[i].name;
        if (!push_wasm_str(&sec_exp, ename) ||
            !zeus_buf_push_u8(&sec_exp, 0x00u) || /* func export */
            !push_uleb(&sec_exp, wm.funcs[i].wasm_idx)) {
            goto cleanup;
        }
    }

    /* Element section: populate funcref table[1..n_table_funcs] in O(N) slot order (including imports!) */
    if (n_table_funcs > 0u) {
        uint32_t *slot_to_widx = (uint32_t *)malloc((size_t)(n_table_funcs + 1u) * sizeof(uint32_t));
        if (slot_to_widx == NULL) { goto cleanup; }
        memset(slot_to_widx, 0, (size_t)(n_table_funcs + 1u) * sizeof(uint32_t));
        for (uint32_t i = 0u; i < wm.func_count; i++) {
            uint32_t sl = wm.funcs[i].table_slot;
            if (sl >= 1u && sl <= n_table_funcs) {
                slot_to_widx[sl] = wm.funcs[i].wasm_idx;
            }
        }
        bool elem_ok = push_uleb(&sec_elem, 1u) &&
                       push_uleb(&sec_elem, 0u) && /* active segment, table 0 */
                       emit_ptr_const(&sec_elem, wm.is64, 1u) &&
                       emit_op(&sec_elem, WASM_OP_END) &&
                       push_uleb(&sec_elem, n_table_funcs);
        for (uint32_t slot = 1u; slot <= n_table_funcs && elem_ok; slot++) {
            elem_ok = push_uleb(&sec_elem, slot_to_widx[slot]);
        }
        free(slot_to_widx);
        if (!elem_ok) { goto cleanup; }
    }

    /* Code section (and record exact Code-section-relative DWARF PCs when -g is active) */
    if (n_def > 0u) {
        if (!push_uleb(&sec_code, n_def)) { goto cleanup; }
        for (uint32_t i = n_imp; i < wm.func_count; i++) {
            if (!push_uleb(&sec_code, (uint32_t)wm.funcs[i].body.len)) { goto cleanup; }
            uint32_t body_off = (uint32_t)sec_code.len;
            if (!zeus_buf_push_bytes(&sec_code, wm.funcs[i].body.data, wm.funcs[i].body.len)) {
                goto cleanup;
            }
            if (wm.emit_debug && wm.funcs[i].ir_fn != NULL) {
                const WasmFuncInfo *fi = &wm.funcs[i];
                const ZeusIrFunc *ir_fn = fi->ir_fn;
                uint32_t code_start = body_off + fi->locals_hdr_len;
                uint32_t code_sz = (fi->body.len >= fi->locals_hdr_len)
                                       ? (uint32_t)(fi->body.len - fi->locals_hdr_len)
                                       : 0u;
                uint32_t sidx = zeus_obj_define_sym(out_obj, ir_fn->name, ZEUS_SEC_TEXT,
                                                    (uint64_t)code_start, !fi->is_static);
                ZeusObjFuncInfo ofi;
                memset(&ofi, 0, sizeof(ofi));
                ofi.sym_idx = sidx;
                ofi.code_off = code_start;
                ofi.code_size = code_sz;
                ofi.src_line = ir_fn->src_line;
                ofi.ret_type_idx = (ir_fn->c_ret_type != NULL)
                                       ? zeus_dwarf_intern_type(out_obj, ir_fn->c_ret_type)
                                       : UINT32_MAX;
                ofi.var_start = fi->dbg_var_start;
                ofi.var_count = fi->dbg_var_count;
                (void)zeus_obj_add_func_info(out_obj, &ofi);
                if (fi->line_count > 0u) {
                    for (uint32_t li = 0u; li < fi->line_count; li++) {
                        (void)zeus_obj_add_line(out_obj, code_start + fi->line_offs[li], fi->line_nums[li]);
                    }
                } else if (ir_fn->src_line > 0u) {
                    (void)zeus_obj_add_line(out_obj, code_start, ir_fn->src_line);
                }
            }
        }
    }

    /* Data section */
    if (wm.data_seg.len > 0u) {
        if (!push_uleb(&sec_data, 1u) ||
            !push_uleb(&sec_data, 0u) || /* active segment, memory 0 */
            !emit_ptr_const(&sec_data, wm.is64, (uint64_t)WASM_DATA_BASE) ||
            !emit_op(&sec_data, WASM_OP_END) ||
            !push_uleb(&sec_data, (uint32_t)wm.data_seg.len) ||
            !zeus_buf_push_bytes(&sec_data, wm.data_seg.data, wm.data_seg.len)) {
            goto cleanup;
        }
    }

    /* Build optional custom debug sections ("name", .debug_abbrev, .debug_info, .debug_line) */
    ZeusBuf sec_name, sec_dw_abbrev, sec_dw_info, sec_dw_line;
    zeus_buf_init(&sec_name);
    zeus_buf_init(&sec_dw_abbrev);
    zeus_buf_init(&sec_dw_info);
    zeus_buf_init(&sec_dw_line);
    if (wm.emit_debug && sec_code.len > 0u) {
        /* 1. Standard WASM "name" custom section (subsection 1: functions, subsection 2: locals) */
        ZeusBuf sub_fn, sub_loc;
        zeus_buf_init(&sub_fn);
        zeus_buf_init(&sub_loc);
        bool dbg_ok = push_uleb(&sub_fn, wm.func_count);
        for (uint32_t i = 0u; i < wm.func_count && dbg_ok; i++) {
            const char *nm = wm.funcs[i].name != NULL ? wm.funcs[i].name : "";
            dbg_ok = push_uleb(&sub_fn, wm.funcs[i].wasm_idx) && push_wasm_str(&sub_fn, nm);
        }
        uint32_t fn_with_locals = 0u;
        for (uint32_t i = n_imp; i < wm.func_count; i++) {
            for (uint32_t l = 0u; l < wm.funcs[i].local_name_cap; l++) {
                if (wm.funcs[i].local_names[l] != NULL) { fn_with_locals++; break; }
            }
        }
        if (dbg_ok && fn_with_locals > 0u) {
            dbg_ok = push_uleb(&sub_loc, fn_with_locals);
            for (uint32_t i = n_imp; i < wm.func_count && dbg_ok; i++) {
                uint32_t lcnt = 0u;
                for (uint32_t l = 0u; l < wm.funcs[i].local_name_cap; l++) {
                    if (wm.funcs[i].local_names[l] != NULL) { lcnt++; }
                }
                if (lcnt == 0u) { continue; }
                dbg_ok = push_uleb(&sub_loc, wm.funcs[i].wasm_idx) && push_uleb(&sub_loc, lcnt);
                for (uint32_t l = 0u; l < wm.funcs[i].local_name_cap && dbg_ok; l++) {
                    if (wm.funcs[i].local_names[l] != NULL) {
                        dbg_ok = push_uleb(&sub_loc, l) && push_wasm_str(&sub_loc, wm.funcs[i].local_names[l]);
                    }
                }
            }
        }
        if (dbg_ok) {
            const char *mod_nm = out_obj->debug_filename != NULL ? out_obj->debug_filename : "module";
            const char *sl = strrchr(mod_nm, '/');
            if (sl != NULL && sl[1] != '\0') { mod_nm = sl + 1; }
            ZeusBuf sub_mod;
            zeus_buf_init(&sub_mod);
            dbg_ok = push_wasm_str(&sub_mod, mod_nm) &&
                     push_wasm_str(&sec_name, "name") &&
                     zeus_buf_push_u8(&sec_name, 0u) && /* module name subsection */
                     push_uleb(&sec_name, (uint32_t)sub_mod.len) &&
                     zeus_buf_push_bytes(&sec_name, sub_mod.data, sub_mod.len) &&
                     zeus_buf_push_u8(&sec_name, 1u) && /* function name subsection */
                     push_uleb(&sec_name, (uint32_t)sub_fn.len) &&
                     zeus_buf_push_bytes(&sec_name, sub_fn.data, sub_fn.len);
            zeus_buf_free(&sub_mod);
            if (dbg_ok && sub_loc.len > 0u) {
                dbg_ok = zeus_buf_push_u8(&sec_name, 2u) && /* local name subsection */
                         push_uleb(&sec_name, (uint32_t)sub_loc.len) &&
                         zeus_buf_push_bytes(&sec_name, sub_loc.data, sub_loc.len);
            }
        }
        zeus_buf_free(&sub_fn);
        zeus_buf_free(&sub_loc);

        /* 2. Standard WebAssembly DWARF4 custom sections (.debug_abbrev, .debug_info, .debug_line) */
        ZeusBuf raw_abbrev, raw_info, raw_line;
        zeus_buf_init(&raw_abbrev);
        zeus_buf_init(&raw_info);
        zeus_buf_init(&raw_line);
        ZeusObjImage dw_view = *out_obj;
        dw_view.text = sec_code;
        if (dbg_ok &&
            zeus_dwarf_build_line(&dw_view, 0u, false, &raw_line, NULL) &&
            zeus_dwarf_build_info(&dw_view, 0u, false, &raw_info, &raw_abbrev, NULL)) {
            if (raw_abbrev.len > 0u) {
                dbg_ok = push_wasm_str(&sec_dw_abbrev, ".debug_abbrev") &&
                         zeus_buf_push_bytes(&sec_dw_abbrev, raw_abbrev.data, raw_abbrev.len);
            }
            if (dbg_ok && raw_info.len > 0u) {
                dbg_ok = push_wasm_str(&sec_dw_info, ".debug_info") &&
                         zeus_buf_push_bytes(&sec_dw_info, raw_info.data, raw_info.len);
            }
            if (dbg_ok && raw_line.len > 0u) {
                dbg_ok = push_wasm_str(&sec_dw_line, ".debug_line") &&
                         zeus_buf_push_bytes(&sec_dw_line, raw_line.data, raw_line.len);
            }
        }
        zeus_buf_free(&raw_abbrev);
        zeus_buf_free(&raw_info);
        zeus_buf_free(&raw_line);
        if (!dbg_ok) {
            zeus_buf_free(&sec_name); zeus_buf_free(&sec_dw_abbrev);
            zeus_buf_free(&sec_dw_info); zeus_buf_free(&sec_dw_line);
            goto cleanup;
        }
    }

    /* 6. Emit final .wasm binary into out_obj->text */
    static const uint8_t k_wasm_hdr[8] = { 0x00u, 0x61u, 0x73u, 0x6du, 0x01u, 0x00u, 0x00u, 0x00u };
    if (!zeus_buf_push_bytes(&out_obj->text, k_wasm_hdr, 8u) ||
        !push_section(&out_obj->text, WASM_SEC_TYPE, &sec_type) ||
        (n_imp_entries > 0u && !push_section(&out_obj->text, WASM_SEC_IMPORT, &sec_imp)) ||
        (n_def > 0u && !push_section(&out_obj->text, WASM_SEC_FUNCTION, &sec_func)) ||
        (emit_table && !push_section(&out_obj->text, WASM_SEC_TABLE, &sec_tbl)) ||
        (!wm.import_mem && !push_section(&out_obj->text, WASM_SEC_MEMORY, &sec_mem)) ||
        (wm.use_eh && !push_section(&out_obj->text, WASM_SEC_TAG, &sec_tag)) ||
        !push_section(&out_obj->text, WASM_SEC_GLOBAL, &sec_glob) ||
        !push_section(&out_obj->text, WASM_SEC_EXPORT, &sec_exp) ||
        (n_table_funcs > 0u && !push_section(&out_obj->text, WASM_SEC_ELEMENT, &sec_elem)) ||
        (n_def > 0u && !push_section(&out_obj->text, WASM_SEC_CODE, &sec_code)) ||
        (wm.data_seg.len > 0u && !push_section(&out_obj->text, WASM_SEC_DATA, &sec_data)) ||
        (sec_dw_abbrev.len > 0u && !push_section(&out_obj->text, WASM_SEC_CUSTOM, &sec_dw_abbrev)) ||
        (sec_dw_info.len > 0u && !push_section(&out_obj->text, WASM_SEC_CUSTOM, &sec_dw_info)) ||
        (sec_dw_line.len > 0u && !push_section(&out_obj->text, WASM_SEC_CUSTOM, &sec_dw_line)) ||
        (sec_name.len > 0u && !push_section(&out_obj->text, WASM_SEC_CUSTOM, &sec_name))) {
        zeus_buf_free(&sec_name); zeus_buf_free(&sec_dw_abbrev);
        zeus_buf_free(&sec_dw_info); zeus_buf_free(&sec_dw_line);
        goto cleanup;
    }
    zeus_buf_free(&sec_name); zeus_buf_free(&sec_dw_abbrev);
    zeus_buf_free(&sec_dw_info); zeus_buf_free(&sec_dw_line);

    ok = true;

cleanup:
    zeus_buf_free(&sec_type); zeus_buf_free(&sec_imp);  zeus_buf_free(&sec_func);
    zeus_buf_free(&sec_tbl);  zeus_buf_free(&sec_mem);  zeus_buf_free(&sec_tag);
    zeus_buf_free(&sec_glob); zeus_buf_free(&sec_exp);  zeus_buf_free(&sec_elem);
    zeus_buf_free(&sec_code); zeus_buf_free(&sec_data);
    zeus_buf_free(&wm.data_seg);
    for (uint32_t i = 0u; i < wm.sig_count; i++) { free(wm.sigs[i].params); }
    free(wm.sigs);
    if (wm.funcs != NULL) {
        for (uint32_t i = wm.import_count; i < wm.func_count; i++) {
            zeus_buf_free(&wm.funcs[i].body);
            free(wm.funcs[i].line_offs);
            free(wm.funcs[i].line_nums);
            free(wm.funcs[i].local_names);
        }
        free(wm.funcs);
    }
    free(wm.func_ht);
    free(wm.data_ht);
    free(wm.data_syms);
    return ok;
}
