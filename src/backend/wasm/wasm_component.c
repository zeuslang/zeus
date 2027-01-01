#include "backend/wasm/wasm_component.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Native Zero-Dep WebAssembly Component Model Binary Emitter (0x0d 0x00 0x01 0x00)
 * Pure ISO C11, zero external `wasm-tools` dependency.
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

static bool push_sleb(ZeusBuf *b, int64_t v) {
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        v >>= 7;
        if ((v == 0 && (byte & 0x40u) == 0u) || (v == -1 && (byte & 0x40u) != 0u)) {
            more = false;
        } else {
            byte |= 0x80u;
        }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
    }
    return true;
}

static bool push_name(ZeusBuf *b, const char *s) {
    size_t n = strlen(s);
    return push_uleb(b, (uint32_t)n) && zeus_buf_push_bytes(b, s, n);
}

static bool push_externname(ZeusBuf *b, const char *s) {
    return zeus_buf_push_u8(b, 0x00u) && push_name(b, s);
}

static bool push_sec(ZeusBuf *dst, uint8_t sec_id, const ZeusBuf *payload) {
    return zeus_buf_push_u8(dst, sec_id) &&
           push_uleb(dst, (uint32_t)payload->len) &&
           (payload->len == 0u || zeus_buf_push_bytes(dst, payload->data, payload->len));
}

/* =========================================================================
 * Minimal Core WASM Import/Export Scanner
 * ========================================================================= */

typedef struct CoreImpFlags {
    bool has_stdout;
    bool has_stderr;
    bool has_streams_write;
    bool has_exit;
    bool has_get_args;
    bool has_mono_now;
    bool has_memory_exp;
    bool has_realloc_exp;
    bool has_wasi_run_exp;
} CoreImpFlags;

static bool read_uleb_buf(const uint8_t *buf, size_t len, size_t *pos, uint32_t *out) {
    uint32_t res = 0u;
    uint32_t shift = 0u;
    while (*pos < len && shift < 35u) {
        uint8_t b = buf[(*pos)++];
        res |= (uint32_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0u) { *out = res; return true; }
        shift += 7u;
    }
    return false;
}

static bool scan_core_wasm(const uint8_t *core, size_t len, CoreImpFlags *f) {
    memset(f, 0, sizeof(*f));
    if (len < 8u || memcmp(core, "\x00\x61\x73\x6d\x01\x00\x00\x00", 8u) != 0) {
        return false;
    }
    size_t pos = 8u;
    while (pos < len) {
        uint8_t sid = core[pos++];
        uint32_t slen = 0u;
        if (!read_uleb_buf(core, len, &pos, &slen) || slen > len - pos) { return false; }
        size_t s_end = pos + slen;

        if (sid == 2u) { /* Import section */
            uint32_t cnt = 0u;
            if (!read_uleb_buf(core, s_end, &pos, &cnt)) { return false; }
            for (uint32_t i = 0u; i < cnt; i++) {
                uint32_t mlen = 0u, nlen = 0u;
                if (!read_uleb_buf(core, s_end, &pos, &mlen) || mlen > s_end - pos) { return false; }
                const char *mptr = (const char *)(core + pos);
                pos += mlen;
                if (!read_uleb_buf(core, s_end, &pos, &nlen) || nlen > s_end - pos) { return false; }
                const char *nptr = (const char *)(core + pos);
                pos += nlen;
                if (pos >= s_end) { return false; }
                uint8_t kind = core[pos++];
                if (kind == 0x00u) {
                    uint32_t tidx = 0u;
                    if (!read_uleb_buf(core, s_end, &pos, &tidx)) { return false; }
#define STR_EQ_LEN(ptr_, len_, lit_) ((len_) == (sizeof(lit_) - 1u) && memcmp((ptr_), (lit_), sizeof(lit_) - 1u) == 0)
                    if (STR_EQ_LEN(mptr, mlen, "wasi:cli/stdout@0.2.0") &&
                        STR_EQ_LEN(nptr, nlen, "get-stdout")) {
                        f->has_stdout = true;
                    } else if (STR_EQ_LEN(mptr, mlen, "wasi:cli/stderr@0.2.0") &&
                               STR_EQ_LEN(nptr, nlen, "get-stderr")) {
                        f->has_stderr = true;
                    } else if (STR_EQ_LEN(mptr, mlen, "wasi:io/streams@0.2.0")) {
                        f->has_streams_write = true;
                    } else if (STR_EQ_LEN(mptr, mlen, "wasi:cli/exit@0.2.0")) {
                        f->has_exit = true;
                    } else if (STR_EQ_LEN(mptr, mlen, "wasi:cli/environment@0.2.0")) {
                        f->has_get_args = true;
                    } else if (STR_EQ_LEN(mptr, mlen, "wasi:clocks/monotonic-clock@0.2.0")) {
                        f->has_mono_now = true;
                    }
#undef STR_EQ_LEN
                } else {
                    pos = s_end;
                    break;
                }
            }
        } else if (sid == 7u) { /* Export section */
            uint32_t cnt = 0u;
            if (!read_uleb_buf(core, s_end, &pos, &cnt)) { return false; }
            for (uint32_t i = 0u; i < cnt; i++) {
                uint32_t nlen = 0u;
                if (!read_uleb_buf(core, s_end, &pos, &nlen) || nlen > s_end - pos) { return false; }
                const char *nptr = (const char *)(core + pos);
                pos += nlen;
                if (pos >= s_end) { return false; }
                uint8_t kind = core[pos++];
                uint32_t idx = 0u;
                if (!read_uleb_buf(core, s_end, &pos, &idx)) { return false; }
                if (kind == 0x02u && nlen == 6u && memcmp(nptr, "memory", 6u) == 0) {
                    f->has_memory_exp = true;
                } else if (kind == 0x00u && nlen == 12u && memcmp(nptr, "cabi_realloc", 12u) == 0) {
                    f->has_realloc_exp = true;
                } else if (kind == 0x00u && nlen == 22u &&
                           memcmp(nptr, "wasi:cli/run@0.2.0#run", 22u) == 0) {
                    f->has_wasi_run_exp = true;
                }
            }
        }
        pos = s_end;
    }
    return true;
}

/* =========================================================================
 * Tiny Core Shim & Fixup Modules for Memory-Dependent Lowered Imports
 * ========================================================================= */

typedef struct ShimEntry {
    const char *exp_name;
    uint32_t param_count;
    uint8_t params[8];
    uint32_t result_count;
    uint8_t results[2];
} ShimEntry;

static bool build_shim_core_module(const ShimEntry *entries, uint32_t cnt, ZeusBuf *out) {
    zeus_buf_init(out);
    if (!zeus_buf_push_bytes(out, "\x00\x61\x73\x6d\x01\x00\x00\x00", 8u)) { return false; }

    /* Section 1: Type section */
    ZeusBuf s_type, s_func, s_tab, s_exp, s_code;
    zeus_buf_init(&s_type); zeus_buf_init(&s_func); zeus_buf_init(&s_tab);
    zeus_buf_init(&s_exp);  zeus_buf_init(&s_code);

    bool ok = push_uleb(&s_type, cnt);
    for (uint32_t i = 0u; i < cnt && ok; i++) {
        ok = zeus_buf_push_u8(&s_type, 0x60u) && push_uleb(&s_type, entries[i].param_count);
        for (uint32_t p = 0u; p < entries[i].param_count && ok; p++) {
            ok = zeus_buf_push_u8(&s_type, entries[i].params[p]);
        }
        ok = ok && push_uleb(&s_type, entries[i].result_count);
        for (uint32_t r = 0u; r < entries[i].result_count && ok; r++) {
            ok = zeus_buf_push_u8(&s_type, entries[i].results[r]);
        }
    }

    /* Section 3: Function section (func i has type i) */
    ok = ok && push_uleb(&s_func, cnt);
    for (uint32_t i = 0u; i < cnt && ok; i++) { ok = push_uleb(&s_func, i); }

    /* Section 4: Table section (1 funcref table of size cnt..cnt) */
    ok = ok && push_uleb(&s_tab, 1u) && zeus_buf_push_u8(&s_tab, 0x70u) &&
         zeus_buf_push_u8(&s_tab, 0x01u) && push_uleb(&s_tab, cnt) && push_uleb(&s_tab, cnt);

    /* Section 7: Export section (table "$t" + each wrapper func) */
    ok = ok && push_uleb(&s_exp, cnt + 1u) &&
         push_name(&s_exp, "$t") && zeus_buf_push_u8(&s_exp, 0x01u) && push_uleb(&s_exp, 0u);
    for (uint32_t i = 0u; i < cnt && ok; i++) {
        ok = push_name(&s_exp, entries[i].exp_name) &&
             zeus_buf_push_u8(&s_exp, 0x00u) && push_uleb(&s_exp, i);
    }

    /* Section 10: Code section (each wrapper calls table[i]) */
    ok = ok && push_uleb(&s_code, cnt);
    for (uint32_t i = 0u; i < cnt && ok; i++) {
        ZeusBuf body;
        zeus_buf_init(&body);
        ok = push_uleb(&body, 0u); /* 0 locals */
        for (uint32_t p = 0u; p < entries[i].param_count && ok; p++) {
            ok = zeus_buf_push_u8(&body, 0x20u) && push_uleb(&body, p); /* local.get p */
        }
        ok = ok && zeus_buf_push_u8(&body, 0x41u) && push_sleb(&body, (int64_t)i) && /* i32.const i */
             zeus_buf_push_u8(&body, 0x11u) && push_uleb(&body, i) && push_uleb(&body, 0u) && /* call_indirect type i table 0 */
             zeus_buf_push_u8(&body, 0x0bu); /* end */
        ok = ok && push_uleb(&s_code, (uint32_t)body.len) &&
             zeus_buf_push_bytes(&s_code, body.data, body.len);
        zeus_buf_free(&body);
    }

    ok = ok && push_sec(out, 1u, &s_type) && push_sec(out, 3u, &s_func) &&
         push_sec(out, 4u, &s_tab) && push_sec(out, 7u, &s_exp) && push_sec(out, 10u, &s_code);

    zeus_buf_free(&s_type); zeus_buf_free(&s_func); zeus_buf_free(&s_tab);
    zeus_buf_free(&s_exp);  zeus_buf_free(&s_code);
    return ok;
}

static bool build_fixup_core_module(const ShimEntry *entries, uint32_t cnt, ZeusBuf *out) {
    zeus_buf_init(out);
    if (!zeus_buf_push_bytes(out, "\x00\x61\x73\x6d\x01\x00\x00\x00", 8u)) { return false; }

    ZeusBuf s_type, s_imp, s_elem;
    zeus_buf_init(&s_type); zeus_buf_init(&s_imp); zeus_buf_init(&s_elem);

    bool ok = push_uleb(&s_type, cnt);
    for (uint32_t i = 0u; i < cnt && ok; i++) {
        ok = zeus_buf_push_u8(&s_type, 0x60u) && push_uleb(&s_type, entries[i].param_count);
        for (uint32_t p = 0u; p < entries[i].param_count && ok; p++) {
            ok = zeus_buf_push_u8(&s_type, entries[i].params[p]);
        }
        ok = ok && push_uleb(&s_type, entries[i].result_count);
        for (uint32_t r = 0u; r < entries[i].result_count && ok; r++) {
            ok = zeus_buf_push_u8(&s_type, entries[i].results[r]);
        }
    }

    /* Section 2: Import table ("", "$t") + each real function ("", exp_name) */
    ok = ok && push_uleb(&s_imp, cnt + 1u) &&
         push_name(&s_imp, "") && push_name(&s_imp, "$t") &&
         zeus_buf_push_u8(&s_imp, 0x01u) && zeus_buf_push_u8(&s_imp, 0x70u) &&
         zeus_buf_push_u8(&s_imp, 0x01u) && push_uleb(&s_imp, cnt) && push_uleb(&s_imp, cnt);
    for (uint32_t i = 0u; i < cnt && ok; i++) {
        ok = push_name(&s_imp, "") && push_name(&s_imp, entries[i].exp_name) &&
             zeus_buf_push_u8(&s_imp, 0x00u) && push_uleb(&s_imp, i);
    }

    /* Section 9: Active element segment filling table[0..cnt-1] with imported funcs 0..cnt-1 */
    ok = ok && push_uleb(&s_elem, 1u) &&
         zeus_buf_push_u8(&s_elem, 0x00u) && /* active, table 0 */
         zeus_buf_push_u8(&s_elem, 0x41u) && push_sleb(&s_elem, 0) && zeus_buf_push_u8(&s_elem, 0x0bu) &&
         push_uleb(&s_elem, cnt);
    for (uint32_t i = 0u; i < cnt && ok; i++) { ok = push_uleb(&s_elem, i); }

    ok = ok && push_sec(out, 1u, &s_type) && push_sec(out, 2u, &s_imp) && push_sec(out, 9u, &s_elem);
    zeus_buf_free(&s_type); zeus_buf_free(&s_imp); zeus_buf_free(&s_elem);
    return ok;
}

/* =========================================================================
 * WASI Preview 2 `wasi:cli/command@0.2.0` Component Wrapper
 * ========================================================================= */

typedef struct CompIdx {
    uint32_t core_mods;
    uint32_t core_insts;
    uint32_t core_funcs;
    uint32_t core_mems;
    uint32_t core_tabs;
    uint32_t comp_types;
    uint32_t comp_insts;
    uint32_t comp_funcs;
} CompIdx;

static bool emit_core_module_sec(ZeusBuf *comp, CompIdx *idx, const uint8_t *bytes, size_t len,
                                 uint32_t *out_mod) {
    ZeusBuf p;
    p.data = (uint8_t *)(uintptr_t)bytes;
    p.len = len;
    p.cap = len;
    if (!push_sec(comp, 1u, &p)) { return false; }
    *out_mod = idx->core_mods++;
    return true;
}

static bool emit_alias_core_export(ZeusBuf *comp, CompIdx *idx, uint8_t core_sort,
                                   uint32_t core_inst, const char *name, uint32_t *out_idx) {
    ZeusBuf p;
    zeus_buf_init(&p);
    bool ok = push_uleb(&p, 1u) &&
              zeus_buf_push_u8(&p, 0x00u) && zeus_buf_push_u8(&p, core_sort) &&
              zeus_buf_push_u8(&p, 0x01u) && push_uleb(&p, core_inst) && push_name(&p, name) &&
              push_sec(comp, 6u, &p);
    zeus_buf_free(&p);
    if (!ok) { return false; }
    if (core_sort == 0x00u) { *out_idx = idx->core_funcs++; }
    else if (core_sort == 0x01u) { *out_idx = idx->core_tabs++; }
    else if (core_sort == 0x02u) { *out_idx = idx->core_mems++; }
    return true;
}

static bool emit_alias_comp_export(ZeusBuf *comp, CompIdx *idx, uint8_t comp_sort,
                                   uint32_t comp_inst, const char *name, uint32_t *out_idx) {
    ZeusBuf p;
    zeus_buf_init(&p);
    bool ok = push_uleb(&p, 1u) &&
              zeus_buf_push_u8(&p, comp_sort) &&
              zeus_buf_push_u8(&p, 0x00u) && push_uleb(&p, comp_inst) && push_name(&p, name) &&
              push_sec(comp, 6u, &p);
    zeus_buf_free(&p);
    if (!ok) { return false; }
    if (comp_sort == 0x01u) { *out_idx = idx->comp_funcs++; }
    else if (comp_sort == 0x03u) { *out_idx = idx->comp_types++; }
    return true;
}

static bool emit_canon_lower(ZeusBuf *comp, CompIdx *idx, uint32_t comp_func,
                             bool use_utf8, bool has_mem, uint32_t mem_idx,
                             bool has_realloc, uint32_t realloc_idx, uint32_t *out_core_fn) {
    ZeusBuf p;
    zeus_buf_init(&p);
    uint32_t nopt = (use_utf8 ? 1u : 0u) + (has_mem ? 1u : 0u) + (has_realloc ? 1u : 0u);
    bool ok = push_uleb(&p, 1u) && zeus_buf_push_u8(&p, 0x01u) && zeus_buf_push_u8(&p, 0x00u) &&
              push_uleb(&p, comp_func) && push_uleb(&p, nopt);
    if (ok && use_utf8)    { ok = zeus_buf_push_u8(&p, 0x00u); }
    if (ok && has_mem)     { ok = zeus_buf_push_u8(&p, 0x03u) && push_uleb(&p, mem_idx); }
    if (ok && has_realloc) { ok = zeus_buf_push_u8(&p, 0x04u) && push_uleb(&p, realloc_idx); }
    ok = ok && push_sec(comp, 8u, &p);
    zeus_buf_free(&p);
    if (!ok) { return false; }
    *out_core_fn = idx->core_funcs++;
    return true;
}

static bool emit_canon_lift(ZeusBuf *comp, CompIdx *idx, uint32_t core_func,
                            uint32_t comp_fn_type, bool use_utf8,
                            bool has_mem, uint32_t mem_idx,
                            bool has_realloc, uint32_t realloc_idx, uint32_t *out_comp_fn) {
    ZeusBuf p;
    zeus_buf_init(&p);
    uint32_t nopt = (use_utf8 ? 1u : 0u) + (has_mem ? 1u : 0u) + (has_realloc ? 1u : 0u);
    bool ok = push_uleb(&p, 1u) && zeus_buf_push_u8(&p, 0x00u) && zeus_buf_push_u8(&p, 0x00u) &&
              push_uleb(&p, core_func) && push_uleb(&p, nopt);
    if (ok && use_utf8)    { ok = zeus_buf_push_u8(&p, 0x00u); }
    if (ok && has_mem)     { ok = zeus_buf_push_u8(&p, 0x03u) && push_uleb(&p, mem_idx); }
    if (ok && has_realloc) { ok = zeus_buf_push_u8(&p, 0x04u) && push_uleb(&p, realloc_idx); }
    ok = ok && push_uleb(&p, comp_fn_type) && push_sec(comp, 8u, &p);
    zeus_buf_free(&p);
    if (!ok) { return false; }
    *out_comp_fn = idx->comp_funcs++;
    return true;
}

static bool wrap_wasi_cli_command(const uint8_t *core_wasm, size_t core_len,
                                  const CoreImpFlags *flags, ZeusBuf *comp,
                                  ZeusDiagList *diags) {
    if (!flags->has_wasi_run_exp) {
        if (diags != NULL) {
            ZeusSourceLoc loc = {"<wasm-component>", 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                          "wasi component: core module missing 'wasi:cli/run@0.2.0#run' export");
        }
        return false;
    }

    CompIdx idx;
    memset(&idx, 0, sizeof(idx));

    /* Emit Component header */
    if (!zeus_buf_push_bytes(comp, "\x00\x61\x73\x6d\x0d\x00\x01\x00", 8u)) { return false; }

    /* 1. Embed main core module (core mod 0) */
    uint32_t main_mod = 0u;
    if (!emit_core_module_sec(comp, &idx, core_wasm, core_len, &main_mod)) { return false; }

    /* 2. Import only the WASI 0.2.0 interfaces needed by this core module */
    bool need_streams = flags->has_streams_write || flags->has_stdout || flags->has_stderr;
    bool need_error = flags->has_streams_write;
    uint32_t ty_io_error = 0u, ty_out_stream = 0u;
    uint32_t fn_write_flush = 0u, fn_get_stdout = 0u, fn_get_stderr = 0u;
    uint32_t fn_exit = 0u, fn_get_args = 0u, fn_mono_now = 0u;

    if (need_error) {
        /* Type: instance { export "error": (type (sub resource)) } */
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 1u) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "error") &&
                  zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x01u) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_err = idx.comp_types++;

        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:io/error@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_err) &&
             push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_err = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x03u, inst_err, "error", &ty_io_error)) { return false; }
    }

    if (need_streams) {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = true;
        if (flags->has_streams_write) {
            /* Full streams instance with error + output-stream + stream-error + blocking-write-and-flush */
            ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 11u) &&
                 /* 0: alias outer 1 ty_io_error -> local type 0 */
                 zeus_buf_push_u8(&t, 0x02u) && zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x02u) &&
                 push_uleb(&t, 1u) && push_uleb(&t, ty_io_error) &&
                 /* 1: export "error" (type (eq 0)) -> local type 1 */
                 zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "error") &&
                 zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x00u) && push_uleb(&t, 0u) &&
                 /* 2: export "output-stream" (type (sub resource)) -> local type 2 */
                 zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "output-stream") &&
                 zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x01u) &&
                 /* 3: type (own 1) -> local type 3 */
                 zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x69u) && push_uleb(&t, 1u) &&
                 /* 4: type (variant ("last-operation-failed" 3) ("closed")) -> local type 4 */
                 zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x71u) && push_uleb(&t, 2u) &&
                 push_name(&t, "last-operation-failed") && zeus_buf_push_u8(&t, 0x01u) && push_sleb(&t, 3) && zeus_buf_push_u8(&t, 0x00u) &&
                 push_name(&t, "closed") && zeus_buf_push_u8(&t, 0x00u) && zeus_buf_push_u8(&t, 0x00u) &&
                 /* 5: export "stream-error" (type (eq 4)) -> local type 5 */
                 zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "stream-error") &&
                 zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x00u) && push_uleb(&t, 4u) &&
                 /* 6: type (borrow 2) -> local type 6 */
                 zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x68u) && push_uleb(&t, 2u) &&
                 /* 7: type (list u8) -> local type 7 */
                 zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x70u) && zeus_buf_push_u8(&t, 0x7du) &&
                 /* 8: type (result _ 5) -> local type 8 */
                 zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x6au) && zeus_buf_push_u8(&t, 0x00u) &&
                 zeus_buf_push_u8(&t, 0x01u) && push_sleb(&t, 5) &&
                 /* 9: type (func (param "self" 6) (param "contents" 7) (result 8)) -> local type 9 */
                 zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 2u) &&
                 push_name(&t, "self") && push_sleb(&t, 6) &&
                 push_name(&t, "contents") && push_sleb(&t, 7) &&
                 zeus_buf_push_u8(&t, 0x00u) && push_sleb(&t, 8) &&
                 /* 10: export "[method]output-stream.blocking-write-and-flush" (func 9) */
                 zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "[method]output-stream.blocking-write-and-flush") &&
                 zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 9u) &&
                 push_sec(comp, 7u, &t);
        } else {
            ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 1u) &&
                 zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "output-stream") &&
                 zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x01u) &&
                 push_sec(comp, 7u, &t);
        }
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_str = idx.comp_types++;

        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:io/streams@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_str) &&
             push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_str = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x03u, inst_str, "output-stream", &ty_out_stream)) {
            return false;
        }
        if (flags->has_streams_write) {
            if (!emit_alias_comp_export(comp, &idx, 0x01u, inst_str,
                                        "[method]output-stream.blocking-write-and-flush", &fn_write_flush)) {
                return false;
            }
        }
    }

    if (flags->has_stdout) {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 5u) &&
                  zeus_buf_push_u8(&t, 0x02u) && zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x02u) &&
                  push_uleb(&t, 1u) && push_uleb(&t, ty_out_stream) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "output-stream") &&
                  zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x00u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x69u) && push_uleb(&t, 1u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x00u) && push_sleb(&t, 2) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "get-stdout") &&
                  zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 3u) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_so = idx.comp_types++;
        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:cli/stdout@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_so) && push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_so = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x01u, inst_so, "get-stdout", &fn_get_stdout)) { return false; }
    }

    if (flags->has_stderr) {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 5u) &&
                  zeus_buf_push_u8(&t, 0x02u) && zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x02u) &&
                  push_uleb(&t, 1u) && push_uleb(&t, ty_out_stream) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "output-stream") &&
                  zeus_buf_push_u8(&t, 0x03u) && zeus_buf_push_u8(&t, 0x00u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x69u) && push_uleb(&t, 1u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x00u) && push_sleb(&t, 2) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "get-stderr") &&
                  zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 3u) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_se = idx.comp_types++;
        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:cli/stderr@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_se) && push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_se = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x01u, inst_se, "get-stderr", &fn_get_stderr)) { return false; }
    }

    if (flags->has_exit) {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 3u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x6au) && zeus_buf_push_u8(&t, 0x00u) && zeus_buf_push_u8(&t, 0x00u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 1u) &&
                  push_name(&t, "status") && push_sleb(&t, 0) && zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "exit") &&
                  zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 1u) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_ex = idx.comp_types++;
        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:cli/exit@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_ex) && push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_ex = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x01u, inst_ex, "exit", &fn_exit)) { return false; }
    }

    if (flags->has_get_args) {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 3u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x70u) && zeus_buf_push_u8(&t, 0x73u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x00u) && push_sleb(&t, 0) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "get-arguments") &&
                  zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 1u) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_env = idx.comp_types++;
        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:cli/environment@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_env) && push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_env = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x01u, inst_env, "get-arguments", &fn_get_args)) { return false; }
    }

    if (flags->has_mono_now) {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x42u) && push_uleb(&t, 2u) &&
                  zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x00u) && zeus_buf_push_u8(&t, 0x77u) &&
                  zeus_buf_push_u8(&t, 0x04u) && push_externname(&t, "now") &&
                  zeus_buf_push_u8(&t, 0x01u) && push_uleb(&t, 0u) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
        uint32_t it_clk = idx.comp_types++;
        ZeusBuf imp; zeus_buf_init(&imp);
        ok = push_uleb(&imp, 1u) && push_externname(&imp, "wasi:clocks/monotonic-clock@0.2.0") &&
             zeus_buf_push_u8(&imp, 0x05u) && push_uleb(&imp, it_clk) && push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) { return false; }
        uint32_t inst_clk = idx.comp_insts++;
        if (!emit_alias_comp_export(comp, &idx, 0x01u, inst_clk, "now", &fn_mono_now)) { return false; }
    }

    /* 3. Lower direct (no-memory) WASI functions + create shim for memory-dependent ones */
    uint32_t cf_stdout = 0u, cf_stderr = 0u, cf_exit = 0u, cf_now = 0u;
    if (flags->has_stdout && !emit_canon_lower(comp, &idx, fn_get_stdout, false, false, 0u, false, 0u, &cf_stdout)) { return false; }
    if (flags->has_stderr && !emit_canon_lower(comp, &idx, fn_get_stderr, false, false, 0u, false, 0u, &cf_stderr)) { return false; }
    if (flags->has_exit && !emit_canon_lower(comp, &idx, fn_exit, false, false, 0u, false, 0u, &cf_exit)) { return false; }
    if (flags->has_mono_now && !emit_canon_lower(comp, &idx, fn_mono_now, false, false, 0u, false, 0u, &cf_now)) { return false; }

    ShimEntry shims[2];
    uint32_t shim_cnt = 0u;
    int shim_write_idx = -1, shim_args_idx = -1;
    if (flags->has_streams_write) {
        shim_write_idx = (int)shim_cnt;
        shims[shim_cnt].exp_name = "w";
        shims[shim_cnt].param_count = 4u;
        shims[shim_cnt].params[0] = 0x7fu; shims[shim_cnt].params[1] = 0x7fu;
        shims[shim_cnt].params[2] = 0x7fu; shims[shim_cnt].params[3] = 0x7fu;
        shims[shim_cnt].result_count = 0u;
        shim_cnt++;
    }
    if (flags->has_get_args) {
        shim_args_idx = (int)shim_cnt;
        shims[shim_cnt].exp_name = "a";
        shims[shim_cnt].param_count = 1u;
        shims[shim_cnt].params[0] = 0x7fu;
        shims[shim_cnt].result_count = 0u;
        shim_cnt++;
    }

    uint32_t shim_tab = 0u, cf_shim_write = 0u, cf_shim_args = 0u;
    if (shim_cnt > 0u) {
        ZeusBuf smod;
        if (!build_shim_core_module(shims, shim_cnt, &smod)) { zeus_buf_free(&smod); return false; }
        uint32_t shim_mod_idx = 0u;
        bool ok = emit_core_module_sec(comp, &idx, smod.data, smod.len, &shim_mod_idx);
        zeus_buf_free(&smod);
        if (!ok) { return false; }

        /* Instantiate shim module with 0 args */
        ZeusBuf ci; zeus_buf_init(&ci);
        ok = push_uleb(&ci, 1u) && zeus_buf_push_u8(&ci, 0x00u) &&
             push_uleb(&ci, shim_mod_idx) && push_uleb(&ci, 0u) && push_sec(comp, 2u, &ci);
        zeus_buf_free(&ci);
        if (!ok) { return false; }
        uint32_t shim_inst = idx.core_insts++;
        if (!emit_alias_core_export(comp, &idx, 0x01u, shim_inst, "$t", &shim_tab)) { return false; }
        if (shim_write_idx >= 0 && !emit_alias_core_export(comp, &idx, 0x00u, shim_inst, "w", &cf_shim_write)) { return false; }
        if (shim_args_idx >= 0 && !emit_alias_core_export(comp, &idx, 0x00u, shim_inst, "a", &cf_shim_args)) { return false; }
    }

    /* 4. Build inline core import instances for each imported WASI module & instantiate main core module */
    const char *arg_names[6];
    uint32_t arg_insts[6];
    uint32_t arg_cnt = 0u;

#define ADD_CORE_IMP_INST(MOD_NAME_, EXP_NAME_, CFN_)                                         \
    do {                                                                                      \
        ZeusBuf ci_; zeus_buf_init(&ci_);                                                       \
        bool ok_ = push_uleb(&ci_, 1u) && zeus_buf_push_u8(&ci_, 0x01u) && push_uleb(&ci_, 1u) && \
                   push_name(&ci_, (EXP_NAME_)) && zeus_buf_push_u8(&ci_, 0x00u) &&            \
                   push_uleb(&ci_, (CFN_)) && push_sec(comp, 2u, &ci_);                       \
        zeus_buf_free(&ci_);                                                                   \
        if (!ok_) { return false; }                                                           \
        arg_names[arg_cnt] = (MOD_NAME_);                                                     \
        arg_insts[arg_cnt] = idx.core_insts++;                                                \
        arg_cnt++;                                                                            \
    } while (0)

    if (flags->has_stdout)        { ADD_CORE_IMP_INST("wasi:cli/stdout@0.2.0", "get-stdout", cf_stdout); }
    if (flags->has_stderr)        { ADD_CORE_IMP_INST("wasi:cli/stderr@0.2.0", "get-stderr", cf_stderr); }
    if (flags->has_streams_write) { ADD_CORE_IMP_INST("wasi:io/streams@0.2.0", "[method]output-stream.blocking-write-and-flush", cf_shim_write); }
    if (flags->has_exit)          { ADD_CORE_IMP_INST("wasi:cli/exit@0.2.0", "exit", cf_exit); }
    if (flags->has_get_args)      { ADD_CORE_IMP_INST("wasi:cli/environment@0.2.0", "get-arguments", cf_shim_args); }
    if (flags->has_mono_now)      { ADD_CORE_IMP_INST("wasi:clocks/monotonic-clock@0.2.0", "now", cf_now); }
#undef ADD_CORE_IMP_INST

    /* Instantiate main core module */
    {
        ZeusBuf ci; zeus_buf_init(&ci);
        bool ok = push_uleb(&ci, 1u) && zeus_buf_push_u8(&ci, 0x00u) &&
                  push_uleb(&ci, main_mod) && push_uleb(&ci, arg_cnt);
        for (uint32_t i = 0u; i < arg_cnt && ok; i++) {
            ok = push_name(&ci, arg_names[i]) && zeus_buf_push_u8(&ci, 0x12u) && push_uleb(&ci, arg_insts[i]);
        }
        ok = ok && push_sec(comp, 2u, &ci);
        zeus_buf_free(&ci);
        if (!ok) { return false; }
    }
    uint32_t main_inst = idx.core_insts++;

    /* 5. If shims were used, alias memory + cabi_realloc, lower real WASI fns, and run fixup module */
    if (shim_cnt > 0u) {
        uint32_t core_mem = 0u, core_realloc = 0u;
        if (!emit_alias_core_export(comp, &idx, 0x02u, main_inst, "memory", &core_mem)) { return false; }
        if (flags->has_get_args) {
            if (!emit_alias_core_export(comp, &idx, 0x00u, main_inst, "cabi_realloc", &core_realloc)) {
                return false;
            }
        }

        uint32_t real_write = 0u, real_args = 0u;
        if (flags->has_streams_write &&
            !emit_canon_lower(comp, &idx, fn_write_flush, false, true, core_mem, false, 0u, &real_write)) {
            return false;
        }
        if (flags->has_get_args &&
            !emit_canon_lower(comp, &idx, fn_get_args, true, true, core_mem, true, core_realloc, &real_args)) {
            return false;
        }

        ZeusBuf fmod;
        if (!build_fixup_core_module(shims, shim_cnt, &fmod)) { zeus_buf_free(&fmod); return false; }
        uint32_t fix_mod_idx = 0u;
        bool ok = emit_core_module_sec(comp, &idx, fmod.data, fmod.len, &fix_mod_idx);
        zeus_buf_free(&fmod);
        if (!ok) { return false; }

        /* Inline core instance supplying "$t" + real lowered functions */
        ZeusBuf args_ci; zeus_buf_init(&args_ci);
        ok = push_uleb(&args_ci, 1u) && zeus_buf_push_u8(&args_ci, 0x01u) &&
             push_uleb(&args_ci, shim_cnt + 1u) &&
             push_name(&args_ci, "$t") && zeus_buf_push_u8(&args_ci, 0x01u) && push_uleb(&args_ci, shim_tab);
        if (ok && flags->has_streams_write) {
            ok = push_name(&args_ci, "w") && zeus_buf_push_u8(&args_ci, 0x00u) && push_uleb(&args_ci, real_write);
        }
        if (ok && flags->has_get_args) {
            ok = push_name(&args_ci, "a") && zeus_buf_push_u8(&args_ci, 0x00u) && push_uleb(&args_ci, real_args);
        }
        ok = ok && push_sec(comp, 2u, &args_ci);
        zeus_buf_free(&args_ci);
        if (!ok) { return false; }
        uint32_t fix_args_inst = idx.core_insts++;

        ZeusBuf fix_ci; zeus_buf_init(&fix_ci);
        ok = push_uleb(&fix_ci, 1u) && zeus_buf_push_u8(&fix_ci, 0x00u) &&
             push_uleb(&fix_ci, fix_mod_idx) && push_uleb(&fix_ci, 1u) &&
             push_name(&fix_ci, "") && zeus_buf_push_u8(&fix_ci, 0x12u) && push_uleb(&fix_ci, fix_args_inst) &&
             push_sec(comp, 2u, &fix_ci);
        zeus_buf_free(&fix_ci);
        if (!ok) { return false; }
        idx.core_insts++;
    }

    /* 6. Alias `wasi:cli/run@0.2.0#run`, canon lift to `func() -> result`, export `wasi:cli/run@0.2.0` */
    uint32_t core_run = 0u;
    if (!emit_alias_core_export(comp, &idx, 0x00u, main_inst, "wasi:cli/run@0.2.0#run", &core_run)) {
        return false;
    }

    /* Types: t_res = result, t_run = func() -> t_res */
    uint32_t ty_res = idx.comp_types++;
    uint32_t ty_run = idx.comp_types++;
    {
        ZeusBuf t; zeus_buf_init(&t);
        bool ok = push_uleb(&t, 2u) &&
                  zeus_buf_push_u8(&t, 0x6au) && zeus_buf_push_u8(&t, 0x00u) && zeus_buf_push_u8(&t, 0x00u) &&
                  zeus_buf_push_u8(&t, 0x40u) && push_uleb(&t, 0u) &&
                  zeus_buf_push_u8(&t, 0x00u) && push_sleb(&t, (int64_t)ty_res) &&
                  push_sec(comp, 7u, &t);
        zeus_buf_free(&t);
        if (!ok) { return false; }
    }

    uint32_t comp_run_fn = 0u;
    if (!emit_canon_lift(comp, &idx, core_run, ty_run, false, false, 0u, false, 0u, &comp_run_fn)) {
        return false;
    }

    /* Wrap `run` into component instance and export as "wasi:cli/run@0.2.0" */
    uint32_t run_inst = idx.comp_insts++;
    {
        ZeusBuf ci; zeus_buf_init(&ci);
        bool ok = push_uleb(&ci, 1u) && zeus_buf_push_u8(&ci, 0x01u) && push_uleb(&ci, 1u) &&
                  push_externname(&ci, "run") && zeus_buf_push_u8(&ci, 0x01u) && push_uleb(&ci, comp_run_fn) &&
                  push_sec(comp, 5u, &ci);
        zeus_buf_free(&ci);
        if (!ok) { return false; }
    }
    {
        ZeusBuf ex; zeus_buf_init(&ex);
        bool ok = push_uleb(&ex, 1u) && push_externname(&ex, "wasi:cli/run@0.2.0") &&
                  zeus_buf_push_u8(&ex, 0x05u) && push_uleb(&ex, run_inst) && zeus_buf_push_u8(&ex, 0x00u) &&
                  push_sec(comp, 11u, &ex);
        zeus_buf_free(&ex);
        if (!ok) { return false; }
    }
    return true;
}

/* =========================================================================
 * Custom WIT World Component Wrapper (`--wasi=component --wit=world.wit`)
 * ========================================================================= */

static bool emit_wit_valtype(ZeusBuf *comp, CompIdx *idx, const uint32_t *named_ids,
                             const ZeusWitType *ty, ZeusBuf *vt_out) {
    if (ty == NULL) { return false; }
    switch (ty->kind) {
        case WIT_TY_ALIAS:
            return emit_wit_valtype(comp, idx, named_ids, ty->elem, vt_out);
        case WIT_TY_BOOL:   return zeus_buf_push_u8(vt_out, 0x7fu);
        case WIT_TY_S8:     return zeus_buf_push_u8(vt_out, 0x7eu);
        case WIT_TY_U8:     return zeus_buf_push_u8(vt_out, 0x7du);
        case WIT_TY_S16:    return zeus_buf_push_u8(vt_out, 0x7cu);
        case WIT_TY_U16:    return zeus_buf_push_u8(vt_out, 0x7bu);
        case WIT_TY_S32:    return zeus_buf_push_u8(vt_out, 0x7au);
        case WIT_TY_U32:    return zeus_buf_push_u8(vt_out, 0x79u);
        case WIT_TY_S64:    return zeus_buf_push_u8(vt_out, 0x78u);
        case WIT_TY_U64:    return zeus_buf_push_u8(vt_out, 0x77u);
        case WIT_TY_F32:    return zeus_buf_push_u8(vt_out, 0x76u);
        case WIT_TY_F64:    return zeus_buf_push_u8(vt_out, 0x75u);
        case WIT_TY_CHAR:   return zeus_buf_push_u8(vt_out, 0x74u);
        case WIT_TY_STRING: return zeus_buf_push_u8(vt_out, 0x73u);
        case WIT_TY_RECORD:
        case WIT_TY_ENUM:
        case WIT_TY_FLAGS:
            if (ty->type_id == UINT32_MAX) { return false; }
            return push_sleb(vt_out, (int64_t)named_ids[ty->type_id]);
        case WIT_TY_LIST: {
            ZeusBuf el_vt; zeus_buf_init(&el_vt);
            if (!emit_wit_valtype(comp, idx, named_ids, ty->elem, &el_vt)) {
                zeus_buf_free(&el_vt); return false;
            }
            ZeusBuf t; zeus_buf_init(&t);
            bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x70u) &&
                      zeus_buf_push_bytes(&t, el_vt.data, el_vt.len) && push_sec(comp, 7u, &t);
            zeus_buf_free(&t); zeus_buf_free(&el_vt);
            if (!ok) { return false; }
            uint32_t tid = idx->comp_types++;
            return push_sleb(vt_out, (int64_t)tid);
        }
        case WIT_TY_OPTION: {
            ZeusBuf el_vt; zeus_buf_init(&el_vt);
            if (!emit_wit_valtype(comp, idx, named_ids, ty->elem, &el_vt)) {
                zeus_buf_free(&el_vt); return false;
            }
            ZeusBuf t; zeus_buf_init(&t);
            bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x6bu) &&
                      zeus_buf_push_bytes(&t, el_vt.data, el_vt.len) && push_sec(comp, 7u, &t);
            zeus_buf_free(&t); zeus_buf_free(&el_vt);
            if (!ok) { return false; }
            uint32_t tid = idx->comp_types++;
            return push_sleb(vt_out, (int64_t)tid);
        }
        case WIT_TY_RESULT: {
            ZeusBuf ok_vt, er_vt;
            zeus_buf_init(&ok_vt); zeus_buf_init(&er_vt);
            bool ok = true;
            if (ty->elem != NULL) { ok = emit_wit_valtype(comp, idx, named_ids, ty->elem, &ok_vt); }
            if (ok && ty->err != NULL) { ok = emit_wit_valtype(comp, idx, named_ids, ty->err, &er_vt); }
            ZeusBuf t; zeus_buf_init(&t);
            ok = ok && push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x6au);
            if (ok) {
                if (ty->elem != NULL) { ok = zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_bytes(&t, ok_vt.data, ok_vt.len); }
                else { ok = zeus_buf_push_u8(&t, 0x00u); }
            }
            if (ok) {
                if (ty->err != NULL) { ok = zeus_buf_push_u8(&t, 0x01u) && zeus_buf_push_bytes(&t, er_vt.data, er_vt.len); }
                else { ok = zeus_buf_push_u8(&t, 0x00u); }
            }
            ok = ok && push_sec(comp, 7u, &t);
            zeus_buf_free(&t); zeus_buf_free(&ok_vt); zeus_buf_free(&er_vt);
            if (!ok) { return false; }
            uint32_t tid = idx->comp_types++;
            return push_sleb(vt_out, (int64_t)tid);
        }
        default:
            return false;
    }
}

static bool emit_wit_func_type(ZeusBuf *comp, CompIdx *idx, const uint32_t *named_ids,
                               const ZeusWitFunc *fn, uint32_t *out_ty) {
    ZeusBuf params_enc;
    zeus_buf_init(&params_enc);
    bool ok = push_uleb(&params_enc, fn->param_count);
    for (uint32_t i = 0u; i < fn->param_count && ok; i++) {
        ok = push_name(&params_enc, fn->params[i].name) &&
             emit_wit_valtype(comp, idx, named_ids, fn->params[i].type, &params_enc);
    }
    ZeusBuf res_enc;
    zeus_buf_init(&res_enc);
    if (ok) {
        if (fn->result != NULL && fn->result->kind != WIT_TY_VOID) {
            ok = zeus_buf_push_u8(&res_enc, 0x00u) &&
                 emit_wit_valtype(comp, idx, named_ids, fn->result, &res_enc);
        } else {
            ok = zeus_buf_push_u8(&res_enc, 0x01u) && push_uleb(&res_enc, 0u);
        }
    }
    ZeusBuf t; zeus_buf_init(&t);
    ok = ok && push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x40u) &&
         zeus_buf_push_bytes(&t, params_enc.data, params_enc.len) &&
         zeus_buf_push_bytes(&t, res_enc.data, res_enc.len) &&
         push_sec(comp, 7u, &t);
    zeus_buf_free(&t); zeus_buf_free(&params_enc); zeus_buf_free(&res_enc);
    if (!ok) { return false; }
    *out_ty = idx->comp_types++;
    return true;
}

static bool func_needs_mem_realloc(const ZeusWitFunc *fn, bool *out_mem, bool *out_realloc) {
    *out_mem = false;
    *out_realloc = false;
    uint32_t total_flat_params = 0u;
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        ZeusWitLayout l;
        if (!zeus_wit_type_layout(fn->params[i].type, &l)) { return false; }
        if (l.needs_memory) { *out_mem = true; }
        if (l.needs_realloc) { *out_realloc = true; }
        if (l.flat_count > 16u || total_flat_params > 16u - l.flat_count) {
            total_flat_params = 17u;
        } else {
            total_flat_params += l.flat_count;
        }
    }
    if (total_flat_params > 16u) {
        *out_mem = true;
        *out_realloc = true;
    }
    if (fn->result != NULL && fn->result->kind != WIT_TY_VOID) {
        ZeusWitLayout l;
        if (!zeus_wit_type_layout(fn->result, &l)) { return false; }
        if (l.needs_memory || l.flat_count > 1u) { *out_mem = true; }
        if (l.needs_realloc) { *out_realloc = true; }
    }
    return true;
}

static bool wrap_custom_wit_world(const uint8_t *core_wasm, size_t core_len,
                                  const CoreImpFlags *flags, const ZeusWitDoc *wit,
                                  ZeusBuf *comp, ZeusDiagList *diags) {
    CompIdx idx;
    memset(&idx, 0, sizeof(idx));

    if (!zeus_buf_push_bytes(comp, "\x00\x61\x73\x6d\x0d\x00\x01\x00", 8u)) { return false; }

    /* 1. Embed main core module */
    uint32_t main_mod = 0u;
    if (!emit_core_module_sec(comp, &idx, core_wasm, core_len, &main_mod)) { return false; }

    /* 2. Emit all named WIT types (records, enums, flags) in declaration order */
    uint32_t *named_ids = wit->named_type_count > 0u
                              ? (uint32_t *)calloc(wit->named_type_count, sizeof(uint32_t))
                              : NULL;
    if (wit->named_type_count > 0u && named_ids == NULL) { return false; }

    for (uint32_t i = 0u; i < wit->named_type_count; i++) {
        const ZeusWitType *nt = wit->named_types[i];
        if (nt->kind == WIT_TY_RECORD) {
            ZeusBuf fields_enc; zeus_buf_init(&fields_enc);
            bool ok = push_uleb(&fields_enc, nt->field_count);
            for (uint32_t f = 0u; f < nt->field_count && ok; f++) {
                ok = push_name(&fields_enc, nt->fields[f].name) &&
                     emit_wit_valtype(comp, &idx, named_ids, nt->fields[f].type, &fields_enc);
            }
            ZeusBuf t; zeus_buf_init(&t);
            ok = ok && push_uleb(&t, 1u) && zeus_buf_push_u8(&t, 0x72u) &&
                 zeus_buf_push_bytes(&t, fields_enc.data, fields_enc.len) && push_sec(comp, 7u, &t);
            zeus_buf_free(&t); zeus_buf_free(&fields_enc);
            if (!ok) { free(named_ids); return false; }
            named_ids[i] = idx.comp_types++;
        } else if (nt->kind == WIT_TY_ENUM || nt->kind == WIT_TY_FLAGS) {
            ZeusBuf t; zeus_buf_init(&t);
            uint8_t op = (nt->kind == WIT_TY_ENUM) ? 0x6du : 0x6eu;
            bool ok = push_uleb(&t, 1u) && zeus_buf_push_u8(&t, op) && push_uleb(&t, nt->case_count);
            for (uint32_t c = 0u; c < nt->case_count && ok; c++) {
                ok = push_name(&t, nt->cases[c]);
            }
            ok = ok && push_sec(comp, 7u, &t);
            zeus_buf_free(&t);
            if (!ok) { free(named_ids); return false; }
            named_ids[i] = idx.comp_types++;
        }
    }

    /* Export named types (required by Component Model when exported funcs reference named records/enums) */
    for (uint32_t i = 0u; i < wit->named_type_count; i++) {
        const ZeusWitType *nt = wit->named_types[i];
        if (nt->kind != WIT_TY_RECORD && nt->kind != WIT_TY_ENUM && nt->kind != WIT_TY_FLAGS) {
            continue;
        }
        ZeusBuf ex; zeus_buf_init(&ex);
        bool ok = push_uleb(&ex, 1u) && push_externname(&ex, nt->name) &&
                  zeus_buf_push_u8(&ex, 0x03u) && push_uleb(&ex, named_ids[i]) &&
                  zeus_buf_push_u8(&ex, 0x00u) && push_sec(comp, 11u, &ex);
        zeus_buf_free(&ex);
        if (!ok) { free(named_ids); return false; }
        /* Exporting a type introduces a new type index in the component! */
        named_ids[i] = idx.comp_types++;
    }

    /* 3. Lower any top-level world imports (scalar/direct) into `$root` core instance */
    uint32_t root_imp_cap = 0u;
    for (uint32_t i = 0u; i < wit->world_func_count; i++) {
        if (!wit->world_funcs[i].is_export) { root_imp_cap++; }
    }
    const char **root_imp_names = root_imp_cap > 0u
                                      ? (const char **)calloc(root_imp_cap, sizeof(const char *))
                                      : NULL;
    uint32_t *root_imp_cfns = root_imp_cap > 0u
                                  ? (uint32_t *)calloc(root_imp_cap, sizeof(uint32_t))
                                  : NULL;
    if (root_imp_cap > 0u && (root_imp_names == NULL || root_imp_cfns == NULL)) {
        free(root_imp_names);
        free(root_imp_cfns);
        free(named_ids);
        return false;
    }

    uint32_t root_imp_cnt = 0u;
    for (uint32_t i = 0u; i < wit->world_func_count; i++) {
        const ZeusWitFunc *fn = &wit->world_funcs[i];
        if (fn->is_export) { continue; }
        bool need_mem = false, need_realloc = false;
        if (!func_needs_mem_realloc(fn, &need_mem, &need_realloc)) {
            free(root_imp_names); free(root_imp_cfns); free(named_ids); return false;
        }
        if (need_mem || need_realloc) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                               "wasm component: world import '%s' requires linear memory/cabi_realloc "
                               "(indirect, string, list, or >16-flat-param world imports are unsupported)",
                               fn->name);
            }
            free(root_imp_names); free(root_imp_cfns); free(named_ids); return false;
        }
        uint32_t fty = 0u;
        if (!emit_wit_func_type(comp, &idx, named_ids, fn, &fty)) {
            free(root_imp_names); free(root_imp_cfns); free(named_ids); return false;
        }
        ZeusBuf imp; zeus_buf_init(&imp);
        bool ok = push_uleb(&imp, 1u) && push_externname(&imp, fn->name) &&
                  zeus_buf_push_u8(&imp, 0x01u) && push_uleb(&imp, fty) && push_sec(comp, 10u, &imp);
        zeus_buf_free(&imp);
        if (!ok) {
            free(root_imp_names); free(root_imp_cfns); free(named_ids); return false;
        }
        uint32_t cfn_idx = idx.comp_funcs++;
        uint32_t core_fn = 0u;
        if (!emit_canon_lower(comp, &idx, cfn_idx, false, false, 0u, false, 0u, &core_fn)) {
            free(root_imp_names); free(root_imp_cfns); free(named_ids); return false;
        }
        root_imp_names[root_imp_cnt] = fn->name;
        root_imp_cfns[root_imp_cnt] = core_fn;
        root_imp_cnt++;
    }

    uint32_t root_core_inst = 0u;
    if (root_imp_cnt > 0u) {
        ZeusBuf ci; zeus_buf_init(&ci);
        bool ok = push_uleb(&ci, 1u) && zeus_buf_push_u8(&ci, 0x01u) && push_uleb(&ci, root_imp_cnt);
        for (uint32_t i = 0u; i < root_imp_cnt && ok; i++) {
            ok = push_name(&ci, root_imp_names[i]) && zeus_buf_push_u8(&ci, 0x00u) && push_uleb(&ci, root_imp_cfns[i]);
        }
        ok = ok && push_sec(comp, 2u, &ci);
        zeus_buf_free(&ci);
        if (!ok) {
            free(root_imp_names); free(root_imp_cfns); free(named_ids); return false;
        }
        root_core_inst = idx.core_insts++;
    }
    free(root_imp_names);
    free(root_imp_cfns);

    /* 4. Instantiate main core module */
    {
        ZeusBuf ci; zeus_buf_init(&ci);
        bool ok = push_uleb(&ci, 1u) && zeus_buf_push_u8(&ci, 0x00u) &&
                  push_uleb(&ci, main_mod) && push_uleb(&ci, root_imp_cnt > 0u ? 1u : 0u);
        if (ok && root_imp_cnt > 0u) {
            ok = push_name(&ci, "$root") && zeus_buf_push_u8(&ci, 0x12u) && push_uleb(&ci, root_core_inst);
        }
        ok = ok && push_sec(comp, 2u, &ci);
        zeus_buf_free(&ci);
        if (!ok) { free(named_ids); return false; }
    }
    uint32_t main_inst = idx.core_insts++;

    /* Alias core memory & cabi_realloc if present */
    uint32_t core_mem = 0u, core_realloc = 0u;
    if (flags->has_memory_exp) {
        if (!emit_alias_core_export(comp, &idx, 0x02u, main_inst, "memory", &core_mem)) {
            free(named_ids); return false;
        }
    }
    if (flags->has_realloc_exp) {
        if (!emit_alias_core_export(comp, &idx, 0x00u, main_inst, "cabi_realloc", &core_realloc)) {
            free(named_ids); return false;
        }
    }

    /* 5. Lift & export every exported top-level world function */
    for (uint32_t i = 0u; i < wit->world_func_count; i++) {
        const ZeusWitFunc *fn = &wit->world_funcs[i];
        if (!fn->is_export) { continue; }
        bool need_mem = false, need_realloc = false;
        if (!func_needs_mem_realloc(fn, &need_mem, &need_realloc)) { free(named_ids); return false; }
        if ((need_mem && !flags->has_memory_exp) || (need_realloc && !flags->has_realloc_exp)) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                              "wasm component: function requires 'memory'/'cabi_realloc' export");
            }
            free(named_ids);
            return false;
        }
        uint32_t core_fn = 0u, fty = 0u, comp_fn = 0u;
        if (!emit_alias_core_export(comp, &idx, 0x00u, main_inst, fn->name, &core_fn) ||
            !emit_wit_func_type(comp, &idx, named_ids, fn, &fty) ||
            !emit_canon_lift(comp, &idx, core_fn, fty, need_mem, need_mem, core_mem,
                             need_realloc, core_realloc, &comp_fn)) {
            free(named_ids);
            return false;
        }
        ZeusBuf ex; zeus_buf_init(&ex);
        bool ok = push_uleb(&ex, 1u) && push_externname(&ex, fn->name) &&
                  zeus_buf_push_u8(&ex, 0x01u) && push_uleb(&ex, comp_fn) &&
                  zeus_buf_push_u8(&ex, 0x00u) && push_sec(comp, 11u, &ex);
        zeus_buf_free(&ex);
        if (!ok) { free(named_ids); return false; }
        /* Exporting a component function appends a new entry to the component func index space */
        idx.comp_funcs++;
    }

    /* 6. Lift & export every exported WIT interface */
    for (uint32_t ii = 0u; ii < wit->iface_count; ii++) {
        const ZeusWitIface *ifc = &wit->ifaces[ii];
        if (!ifc->is_export) { continue; }
        uint32_t *lifted = ifc->func_count > 0u
                               ? (uint32_t *)calloc(ifc->func_count, sizeof(uint32_t))
                               : NULL;
        if (ifc->func_count > 0u && lifted == NULL) { free(named_ids); return false; }

        char iface_full[256];
        if (wit->package_ns != NULL && wit->package_name != NULL) {
            if (wit->package_ver != NULL) {
                (void)snprintf(iface_full, sizeof(iface_full), "%s:%s/%s@%s",
                               wit->package_ns, wit->package_name, ifc->name, wit->package_ver);
            } else {
                (void)snprintf(iface_full, sizeof(iface_full), "%s:%s/%s",
                               wit->package_ns, wit->package_name, ifc->name);
            }
        } else {
            (void)snprintf(iface_full, sizeof(iface_full), "%s", ifc->name);
        }

        for (uint32_t fi = 0u; fi < ifc->func_count; fi++) {
            const ZeusWitFunc *fn = &ifc->funcs[fi];
            char core_sym[512];
            (void)snprintf(core_sym, sizeof(core_sym), "%s#%s", iface_full, fn->name);
            bool need_mem = false, need_realloc = false;
            if (!func_needs_mem_realloc(fn, &need_mem, &need_realloc)) {
                free(lifted); free(named_ids); return false;
            }
            if ((need_mem && !flags->has_memory_exp) || (need_realloc && !flags->has_realloc_exp)) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "wasm component: exported interface function '%s#%s' requires "
                                   "'memory'/'cabi_realloc' export",
                                   iface_full, fn->name);
                }
                free(lifted); free(named_ids); return false;
            }
            uint32_t core_fn = 0u, fty = 0u;
            if (!emit_alias_core_export(comp, &idx, 0x00u, main_inst, core_sym, &core_fn) ||
                !emit_wit_func_type(comp, &idx, named_ids, fn, &fty) ||
                !emit_canon_lift(comp, &idx, core_fn, fty, need_mem, need_mem, core_mem,
                                 need_realloc, core_realloc, &lifted[fi])) {
                free(lifted); free(named_ids); return false;
            }
        }

        uint32_t ci_idx = idx.comp_insts++;
        ZeusBuf ci; zeus_buf_init(&ci);
        bool ok = push_uleb(&ci, 1u) && zeus_buf_push_u8(&ci, 0x01u) && push_uleb(&ci, ifc->func_count);
        for (uint32_t fi = 0u; fi < ifc->func_count && ok; fi++) {
            ok = push_externname(&ci, ifc->funcs[fi].name) &&
                 zeus_buf_push_u8(&ci, 0x01u) && push_uleb(&ci, lifted[fi]);
        }
        ok = ok && push_sec(comp, 5u, &ci);
        zeus_buf_free(&ci);
        free(lifted);
        if (!ok) { free(named_ids); return false; }

        ZeusBuf ex; zeus_buf_init(&ex);
        ok = push_uleb(&ex, 1u) && push_externname(&ex, iface_full) &&
             zeus_buf_push_u8(&ex, 0x05u) && push_uleb(&ex, ci_idx) &&
             zeus_buf_push_u8(&ex, 0x00u) && push_sec(comp, 11u, &ex);
        zeus_buf_free(&ex);
        if (!ok) { free(named_ids); return false; }
        idx.comp_insts++;
    }

    free(named_ids);
    return true;
}

bool zeus_wasm_wrap_component(const uint8_t *core_wasm, size_t core_len,
                             const ZeusWitDoc *wit, ZeusBuf *out_comp,
                             ZeusDiagList *diags) {
    if (core_wasm == NULL || core_len < 8u || out_comp == NULL) {
        return false;
    }
    CoreImpFlags flags;
    if (!scan_core_wasm(core_wasm, core_len, &flags)) {
        if (diags != NULL) {
            ZeusSourceLoc loc = {"<wasm-component>", 0u, 0u, 0u, 0u};
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                          "wasm component: invalid core wasm32 binary");
        }
        return false;
    }
    if (wit != NULL) {
        return wrap_custom_wit_world(core_wasm, core_len, &flags, wit, out_comp, diags);
    }
    return wrap_wasi_cli_command(core_wasm, core_len, &flags, out_comp, diags);
}
