#include "interp/interp.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * IEEE 802.3 CRC32 (256-entry const LUT, zero mutable globals)
 * ========================================================================= */

static const uint32_t k_crc32_tab[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
};

uint32_t zeus_crc32(uint32_t seed, const uint8_t *data, size_t len) {
    uint32_t crc = ~seed;
    if (data != NULL) {
        for (size_t i = 0u; i < len; i++) {
            crc = k_crc32_tab[(crc ^ data[i]) & 0xffu] ^ (crc >> 8);
        }
    }
    return ~crc;
}

/* =========================================================================
 * Deterministic, Address-Independent 128-bit Module Fingerprint
 * ========================================================================= */

static bool classify_raw_ptr_fallback(const ZeusInterpModule *im, const void *p,
                                      ZeusInterpPtrRef *out_ref);

static void fp_mix_byte_at(uint64_t h[2], uint8_t b, size_t idx) {
    h[0] ^= (uint64_t)b;
    h[0] *= UINT64_C(0x100000001b3);
    h[1] ^= (uint64_t)b ^ ((uint64_t)idx * UINT64_C(0x9e3779b97f4a7c15));
    h[1] = (h[1] << 13) | (h[1] >> 51);
    h[1] *= UINT64_C(0xbf58476d1ce4e5b9);
}

static void fp_mix_bytes(uint64_t h[2], const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0u; i < len; i++) {
        fp_mix_byte_at(h, p[i], i);
    }
}

static void fp_mix_u64(uint64_t h[2], uint64_t v) {
    uint8_t b[8];
    zeus_write_le64(b, v);
    fp_mix_bytes(h, b, 8u);
}

static void fp_mix_str(uint64_t h[2], const char *s) {
    if (s == NULL) {
        fp_mix_u64(h, UINT64_MAX);
    } else {
        size_t n = strlen(s);
        fp_mix_u64(h, (uint64_t)n);
        fp_mix_bytes(h, s, n);
    }
}

static void fp_mix_abi_type(uint64_t h[2], const ZeusAbiType *a) {
    uint8_t flags = (uint8_t)((a->hfa_is_f64 ? 1u : 0u) |
                              (a->hfa_is_f128 ? 2u : 0u) |
                              (a->is_signed ? 4u : 0u) |
                              (a->rv_int_signed ? 8u : 0u));
    uint8_t enc[32];
    enc[0] = a->kind;
    enc[1] = a->scalar_ty;
    enc[2] = a->hfa_count;
    enc[3] = flags;
    enc[4] = a->sysv_eb[0];
    enc[5] = a->sysv_eb[1];
    enc[6] = a->rv_fp_cnt;
    enc[7] = a->rv_int_cnt;
    enc[8] = a->rv_fp_sz[0];
    enc[9] = a->rv_fp_sz[1];
    enc[10] = a->rv_int_sz;
    enc[11] = 0u;
    zeus_write_le32(enc + 12, a->rv_fp_off[0]);
    zeus_write_le32(enc + 16, a->rv_fp_off[1]);
    zeus_write_le32(enc + 20, a->rv_int_off);
    zeus_write_le32(enc + 24, a->size);
    zeus_write_le32(enc + 28, a->align);
    fp_mix_bytes(h, enc, 32u);
}

static void fp_mix_ptr_ref(uint64_t h[2], const ZeusInterpPtrRef *ref) {
    fp_mix_u64(h, (uint64_t)ref->kind);
    fp_mix_u64(h, (uint64_t)ref->target_idx);
    fp_mix_u64(h, ref->offset);
    fp_mix_u64(h, (uint64_t)ref->addend);
    if (ref->kind == (uint8_t)ZEUS_PTR_EXT) {
        fp_mix_str(h, ref->sym_name);
    }
}

void zeus_interp_module_fingerprint(const ZeusInterpModule *im, uint64_t out_fp[2]) {
    out_fp[0] = UINT64_C(0xcbf29ce484222325);
    out_fp[1] = UINT64_C(0x84222325cbf29ce4);
    if (im == NULL) { return; }

    fp_mix_u64(out_fp, (uint64_t)sizeof(void *));
    fp_mix_u64(out_fp, (uint64_t)im->func_count);
    fp_mix_u64(out_fp, (uint64_t)im->total_bb_tags);
    fp_mix_u64(out_fp, (uint64_t)im->rodata_size);
    fp_mix_u64(out_fp, (uint64_t)im->data_size);
    fp_mix_u64(out_fp, (uint64_t)im->tls_size);
    fp_mix_u64(out_fp, (uint64_t)im->rodata_span_count);

    /* Stream-hash non-relocated bytes of rodata_mem in-place (zero heap allocation!) */
    if (im->rodata_mem != NULL && im->rodata_size > 0u) {
        bool has_ro_relocs = false;
        if (im->data_relocs != NULL) {
            for (uint32_t i = 0u; i < im->data_reloc_count; i++) {
                if (im->data_relocs[i].section == 0u) {
                    has_ro_relocs = true;
                    break;
                }
            }
        }
        if (!has_ro_relocs) {
            fp_mix_bytes(out_fp, im->rodata_mem, im->rodata_size);
        } else {
            uint8_t chunk[1024];
            size_t off = 0u;
            while (off < im->rodata_size) {
                size_t clen = im->rodata_size - off;
                if (clen > sizeof(chunk)) { clen = sizeof(chunk); }
                memcpy(chunk, im->rodata_mem + off, clen);
                uint64_t cstart = (uint64_t)off;
                uint64_t cend = cstart + (uint64_t)clen;
                for (uint32_t i = 0u; i < im->data_reloc_count; i++) {
                    const ZeusInterpDataReloc *dr = &im->data_relocs[i];
                    if (dr->section == 0u &&
                        dr->offset <= (uint64_t)im->rodata_size &&
                        (uint64_t)im->rodata_size - dr->offset >= (uint64_t)sizeof(void *)) {
                        uint64_t rstart = dr->offset;
                        uint64_t rend = rstart + (uint64_t)sizeof(void *);
                        if (rstart < cend && rend > cstart) {
                            uint64_t zs = (rstart > cstart) ? rstart : cstart;
                            uint64_t ze = (rend < cend) ? rend : cend;
                            memset(chunk + (size_t)(zs - cstart), 0, (size_t)(ze - zs));
                        }
                    }
                }
                for (size_t k = 0u; k < clen; k++) {
                    fp_mix_byte_at(out_fp, chunk[k], off + k);
                }
                off += clen;
            }
        }
    }

    /* Hash data/rodata/tls relocation descriptors */
    fp_mix_u64(out_fp, (uint64_t)im->data_reloc_count);
    if (im->data_relocs != NULL) {
        for (uint32_t i = 0u; i < im->data_reloc_count; i++) {
            const ZeusInterpDataReloc *dr = &im->data_relocs[i];
            fp_mix_u64(out_fp, (uint64_t)dr->section);
            fp_mix_u64(out_fp, dr->offset);
            fp_mix_ptr_ref(out_fp, &dr->ref);
        }
    }

    for (uint32_t fi = 0u; fi < im->func_count; fi++) {
        const ZeusInterpFunc *fn = &im->funcs[fi];
        fp_mix_str(out_fp, fn->name);
        fp_mix_u64(out_fp, (uint64_t)fn->ret_type);
        fp_mix_abi_type(out_fp, &fn->ret_abi);
        fp_mix_u64(out_fp, (uint64_t)fn->param_count);
        fp_mix_u64(out_fp, (uint64_t)(fn->is_defined ? 1u : 0u));
        fp_mix_u64(out_fp, (uint64_t)fn->reg_count);
        fp_mix_u64(out_fp, (uint64_t)fn->frame_size);
        fp_mix_u64(out_fp, (uint64_t)fn->frame_align);
        fp_mix_u64(out_fp, (uint64_t)fn->code_count);
        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
            if (fn->param_types != NULL) {
                fp_mix_u64(out_fp, (uint64_t)fn->param_types[pi]);
            }
            if (fn->param_abis != NULL) {
                fp_mix_abi_type(out_fp, &fn->param_abis[pi]);
            }
        }
        if (fn->code != NULL) {
            for (uint32_t ci = 0u; ci < fn->code_count; ci++) {
                const ZeusBcInst *ins = &fn->code[ci];
                uint8_t enc[16];
                enc[0] = ins->op;
                enc[1] = ins->type;
                enc[2] = ins->cmp;
                enc[3] = ins->flags;
                zeus_write_le32(enc + 4, ins->dst);
                zeus_write_le32(enc + 8, ins->a);
                zeus_write_le32(enc + 12, ins->b);
                fp_mix_bytes(out_fp, enc, 16u);
            }
        }
        fp_mix_u64(out_fp, (uint64_t)fn->const_u64_count);
        if (fn->const_u64 != NULL) {
            for (uint32_t ki = 0u; ki < fn->const_u64_count; ki++) {
                fp_mix_u64(out_fp, fn->const_u64[ki]);
            }
        }
        fp_mix_u64(out_fp, (uint64_t)fn->ptr_pool_count);
        for (uint32_t pi = 0u; pi < fn->ptr_pool_count; pi++) {
            ZeusInterpPtrRef pref;
            if (fn->ptr_refs != NULL) {
                pref = fn->ptr_refs[pi];
            } else if (fn->ptr_pool != NULL &&
                       classify_raw_ptr_fallback(im, fn->ptr_pool[pi], &pref)) {
                /* classified */
            } else {
                memset(&pref, 0, sizeof(pref));
            }
            fp_mix_ptr_ref(out_fp, &pref);
        }
        fp_mix_u64(out_fp, (uint64_t)fn->aux_u32_count);
        if (fn->aux_u32 != NULL) {
            for (uint32_t ai = 0u; ai < fn->aux_u32_count; ai++) {
                fp_mix_u64(out_fp, (uint64_t)fn->aux_u32[ai]);
            }
        }
        fp_mix_u64(out_fp, (uint64_t)fn->call_count);
        if (fn->calls != NULL) {
            for (uint32_t ci = 0u; ci < fn->call_count; ci++) {
                const ZeusBcCallSite *cs = &fn->calls[ci];
                fp_mix_u64(out_fp, (uint64_t)(uint32_t)cs->direct_fn_idx);
                fp_mix_str(out_fp, cs->sym_name);
                fp_mix_u64(out_fp, (uint64_t)cs->indirect_reg);
                fp_mix_u64(out_fp, (uint64_t)cs->ret_ptr_reg);
                fp_mix_u64(out_fp, (uint64_t)cs->arg_start);
                fp_mix_u64(out_fp, (uint64_t)cs->arg_count);
                fp_mix_u64(out_fp, (uint64_t)cs->fixed_arg_count);
                fp_mix_u64(out_fp, (uint64_t)(cs->is_variadic ? 1u : 0u));
                fp_mix_u64(out_fp, (uint64_t)cs->ret_type);
                fp_mix_abi_type(out_fp, &cs->ret_abi);
                bool has_arg_abis = (cs->arg_abis != NULL && cs->arg_count > 0u);
                fp_mix_u64(out_fp, has_arg_abis ? 1u : 0u);
                if (has_arg_abis) {
                    for (uint32_t ak = 0u; ak < cs->arg_count; ak++) {
                        fp_mix_abi_type(out_fp, &cs->arg_abis[ak]);
                    }
                }
            }
        }
        fp_mix_u64(out_fp, (uint64_t)fn->call_args_count);
        if (fn->call_args != NULL) {
            for (uint32_t ai = 0u; ai < fn->call_args_count; ai++) {
                fp_mix_u64(out_fp, (uint64_t)fn->call_args[ai]);
            }
        }
        fp_mix_u64(out_fp, (uint64_t)fn->switch_count);
        if (fn->switches != NULL) {
            for (uint32_t si = 0u; si < fn->switch_count; si++) {
                const ZeusBcSwitchTable *st = &fn->switches[si];
                fp_mix_u64(out_fp, st->min_val);
                fp_mix_u64(out_fp, (uint64_t)st->count);
                fp_mix_u64(out_fp, (uint64_t)st->default_pc);
                if (st->target_pcs != NULL) {
                    for (uint32_t ti = 0u; ti < st->count; ti++) {
                        fp_mix_u64(out_fp, (uint64_t)st->target_pcs[ti]);
                    }
                }
            }
        }
        fp_mix_u64(out_fp, (uint64_t)fn->bb_count);
        if (fn->bb_pcs != NULL) {
            for (uint32_t bi = 0u; bi < fn->bb_count; bi++) {
                fp_mix_u64(out_fp, (uint64_t)fn->bb_pcs[bi]);
            }
        }
    }
}

/* =========================================================================
 * Strict Zero-Trust Bytecode Verifier (zeus_zbc_verify)
 * ========================================================================= */

#define ZBC_MAX_FUNCS        65536u
#define ZBC_MAX_BB_TAGS      (1024u * 1024u)
#define ZBC_MAX_CODE_INSTS   (4u * 1024u * 1024u)
#define ZBC_MAX_REGS         (4u * 1024u * 1024u)
#define ZBC_MAX_FRAME_SIZE   (64u * 1024u * 1024u)
#define ZBC_MAX_PARAMS       4096u
#define ZBC_MAX_CALL_ARGS    4096u
#define ZBC_MAX_SWITCH_CASES (1024u * 1024u)

static bool verify_fail(ZeusDiagList *diags, const char *fn_name, const char *msg) {
    if (diags != NULL) {
        ZeusSourceLoc loc = {fn_name != NULL ? fn_name : "<zbc>", 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
    }
    return false;
}

static bool valid_ir_type(uint8_t ty) {
    return ty <= (uint8_t)IR_V2F64;
}

static bool valid_scalar_ir_type(uint8_t ty) {
    return ty >= (uint8_t)IR_I8 && ty <= (uint8_t)IR_PTR;
}

static bool valid_abi_type(const ZeusAbiType *abi) {
    if (abi->kind > (uint8_t)ABI_X87_F80) { return false; }
    if (!valid_ir_type(abi->scalar_ty)) { return false; }
    if (abi->size > (64u * 1024u * 1024u)) { return false; }
    if (abi->kind == (uint8_t)ABI_STRUCT_HFA && abi->hfa_count > 4u) { return false; }
    return true;
}

static bool is_bc_terminator(uint8_t op) {
    switch ((ZeusBcOp)op) {
        case BC_JMP:
        case BC_BR:
        case BC_SWITCH:
        case BC_INDIRECT_BR:
        case BC_RET:
        case BC_TRAP:
        case BC_UNREACHABLE:
            return true;
        default:
            return false;
    }
}

bool zeus_zbc_verify(const ZeusInterpModule *im, ZeusDiagList *diags) {
    if (im == NULL) {
        return verify_fail(diags, NULL, "zbc verify: null module");
    }
    if (im->func_count > ZBC_MAX_FUNCS) {
        return verify_fail(diags, NULL, "zbc verify: function count exceeds limit");
    }
    if (im->total_bb_tags > ZBC_MAX_BB_TAGS) {
        return verify_fail(diags, NULL, "zbc verify: bb tag count exceeds limit");
    }
    if (im->func_count > 0u && (im->funcs == NULL || im->fn_tags == NULL)) {
        return verify_fail(diags, NULL, "zbc verify: missing function table");
    }
    if (im->total_bb_tags > 0u && im->bb_tags == NULL) {
        return verify_fail(diags, NULL, "zbc verify: missing bb tag table");
    }

    for (uint32_t si = 0u; si < im->rodata_span_count; si++) {
        uint64_t end = 0u;
        if (!zeus_add_u64((uint64_t)im->rodata_spans[si].off,
                         (uint64_t)im->rodata_spans[si].len, &end) ||
            end > (uint64_t)im->rodata_size) {
            return verify_fail(diags, NULL, "zbc verify: rodata span out of bounds");
        }
    }

    for (uint32_t fi = 0u; fi < im->func_count; fi++) {
        const ZeusInterpFunc *fn = &im->funcs[fi];
        const char *fname = fn->name != NULL ? fn->name : "<anon>";

        if (!valid_ir_type((uint8_t)fn->ret_type) || !valid_abi_type(&fn->ret_abi)) {
            return verify_fail(diags, fname, "zbc verify: invalid function return type/ABI");
        }
        if (fn->param_count > ZBC_MAX_PARAMS) {
            return verify_fail(diags, fname, "zbc verify: parameter count exceeds limit");
        }
        if (fn->param_count > 0u && (fn->param_types == NULL || fn->param_abis == NULL)) {
            return verify_fail(diags, fname, "zbc verify: missing parameter tables");
        }
        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
            if (!valid_ir_type((uint8_t)fn->param_types[pi]) || !valid_abi_type(&fn->param_abis[pi])) {
                return verify_fail(diags, fname, "zbc verify: invalid parameter type/ABI");
            }
        }

        if (!fn->is_defined) {
            if (fn->code_count != 0u) {
                return verify_fail(diags, fname, "zbc verify: undefined function has bytecode");
            }
            continue;
        }

        if (fn->code_count == 0u || fn->code_count > ZBC_MAX_CODE_INSTS || fn->code == NULL) {
            return verify_fail(diags, fname, "zbc verify: invalid function code count");
        }
        if (fn->reg_count == 0u || fn->reg_count > ZBC_MAX_REGS) {
            return verify_fail(diags, fname, "zbc verify: invalid function register count");
        }
        if (fn->frame_size > ZBC_MAX_FRAME_SIZE) {
            return verify_fail(diags, fname, "zbc verify: frame size exceeds limit");
        }
        if (fn->frame_align == 0u || !zeus_is_pow2_u64((uint64_t)fn->frame_align) ||
            fn->frame_align > 4096u) {
            return verify_fail(diags, fname, "zbc verify: invalid frame alignment");
        }

        uint64_t bb_end = 0u;
        if (!zeus_add_u64((uint64_t)fn->bb_tag_base, (uint64_t)fn->bb_count, &bb_end) ||
            bb_end > (uint64_t)im->total_bb_tags) {
            return verify_fail(diags, fname, "zbc verify: bb_tag range out of bounds");
        }
        if (fn->bb_count > 0u && fn->bb_pcs == NULL) {
            return verify_fail(diags, fname, "zbc verify: missing bb_pcs table");
        }
        for (uint32_t bi = 0u; bi < fn->bb_count; bi++) {
            if (fn->bb_pcs[bi] >= fn->code_count) {
                return verify_fail(diags, fname, "zbc verify: bb_pc out of bounds");
            }
        }

        /* Trailing instruction MUST be a terminator so VM loop never runs past code[] */
        if (!is_bc_terminator(fn->code[fn->code_count - 1u].op)) {
            return verify_fail(diags, fname, "zbc verify: bytecode missing trailing terminator");
        }

        /* Verify switch tables */
        if (fn->switch_count > 0u && fn->switches == NULL) {
            return verify_fail(diags, fname, "zbc verify: missing switch table");
        }
        for (uint32_t si = 0u; si < fn->switch_count; si++) {
            const ZeusBcSwitchTable *st = &fn->switches[si];
            if (st->count > ZBC_MAX_SWITCH_CASES) {
                return verify_fail(diags, fname, "zbc verify: switch table too large");
            }
            if (st->default_pc >= fn->code_count) {
                return verify_fail(diags, fname, "zbc verify: switch default_pc out of bounds");
            }
            if (st->count > 0u && st->target_pcs == NULL) {
                return verify_fail(diags, fname, "zbc verify: missing switch target_pcs");
            }
            for (uint32_t ci = 0u; ci < st->count; ci++) {
                if (st->target_pcs[ci] >= fn->code_count) {
                    return verify_fail(diags, fname, "zbc verify: switch case target_pc out of bounds");
                }
            }
        }

        /* Verify call sites */
        if (fn->call_count > 0u && fn->calls == NULL) {
            return verify_fail(diags, fname, "zbc verify: missing call site table");
        }
        for (uint32_t ci = 0u; ci < fn->call_count; ci++) {
            const ZeusBcCallSite *cs = &fn->calls[ci];
            if (cs->direct_fn_idx >= 0) {
                if ((uint32_t)cs->direct_fn_idx >= im->func_count ||
                    !im->funcs[cs->direct_fn_idx].is_defined) {
                    return verify_fail(diags, fname, "zbc verify: call direct_fn_idx out of bounds");
                }
            } else if (cs->direct_fn_idx != -1) {
                return verify_fail(diags, fname, "zbc verify: invalid call direct_fn_idx");
            }
            if (cs->indirect_reg != ZEUS_IR_NONE && cs->indirect_reg >= fn->reg_count) {
                return verify_fail(diags, fname, "zbc verify: call indirect_reg out of bounds");
            }
            if (cs->ret_ptr_reg != ZEUS_IR_NONE && cs->ret_ptr_reg >= fn->reg_count) {
                return verify_fail(diags, fname, "zbc verify: call ret_ptr_reg out of bounds");
            }
            if (cs->arg_count > ZBC_MAX_CALL_ARGS || cs->fixed_arg_count > cs->arg_count) {
                return verify_fail(diags, fname, "zbc verify: invalid call arg count");
            }
            uint64_t aend = 0u;
            if (!zeus_add_u64((uint64_t)cs->arg_start, (uint64_t)cs->arg_count, &aend) ||
                aend > (uint64_t)fn->call_args_count) {
                return verify_fail(diags, fname, "zbc verify: call_args span out of bounds");
            }
            if (cs->arg_count > 0u && fn->call_args == NULL) {
                return verify_fail(diags, fname, "zbc verify: missing call_args array");
            }
            for (uint32_t ak = 0u; ak < cs->arg_count; ak++) {
                if (fn->call_args[cs->arg_start + ak] >= fn->reg_count) {
                    return verify_fail(diags, fname, "zbc verify: call arg register out of bounds");
                }
            }
            if (!valid_ir_type((uint8_t)cs->ret_type) || !valid_abi_type(&cs->ret_abi)) {
                return verify_fail(diags, fname, "zbc verify: invalid call return type/ABI");
            }
            if (cs->direct_fn_idx >= 0) {
                const ZeusInterpFunc *callee = &im->funcs[cs->direct_fn_idx];
                if (callee->ret_abi.kind == ABI_SCALAR) {
                    if (cs->ret_type != callee->ret_type) {
                        return verify_fail(diags, fname, "zbc verify: direct call ret_type mismatch");
                    }
                } else if (cs->ret_type != IR_VOID) {
                    return verify_fail(diags, fname, "zbc verify: aggregate direct call must have IR_VOID type");
                }
            }
            if (cs->arg_abis != NULL) {
                for (uint32_t ak = 0u; ak < cs->arg_count; ak++) {
                    if (!valid_abi_type(&cs->arg_abis[ak])) {
                        return verify_fail(diags, fname, "zbc verify: invalid call arg ABI");
                    }
                }
            }
        }

        /* Verify every single bytecode instruction */
        uint32_t rc = fn->reg_count;
        uint32_t cc = fn->code_count;
        for (uint32_t pc = 0u; pc < cc; pc++) {
            const ZeusBcInst *ins = &fn->code[pc];
            if (ins->op >= (uint8_t)BC_OP_COUNT) {
                return verify_fail(diags, fname, "zbc verify: unknown bytecode opcode");
            }
            if (!valid_ir_type(ins->type)) {
                return verify_fail(diags, fname, "zbc verify: invalid instruction IR type");
            }
            switch ((ZeusBcOp)ins->op) {
                case BC_TRAP:
                    if (ins->cmp == 1u &&
                        (fn->trap_infos == NULL || ins->a >= fn->trap_info_count)) {
                        return verify_fail(diags, fname, "zbc verify: BC_TRAP info index OOB");
                    }
                    break;

                case BC_NOP:
                case BC_FENCE:
                case BC_UNREACHABLE:
                case BC_DEBUG_LINE:
                    break;

                case BC_FRAME_ADDR:
                    if (ins->dst >= rc) {
                        return verify_fail(diags, fname, "zbc verify: FRAME_ADDR dst reg OOB");
                    }
                    break;

                case BC_ALLOCA:
                    if (ins->dst >= rc || ins->a > fn->frame_size) {
                        return verify_fail(diags, fname, "zbc verify: ALLOCA reg/offset OOB");
                    }
                    break;

                case BC_CONST_U64:
                case BC_CONST_F64:
                    if (ins->dst >= rc || ins->a >= fn->const_u64_count) {
                        return verify_fail(diags, fname, "zbc verify: CONST reg/pool OOB");
                    }
                    break;

                case BC_ADDR_PTR:
                    if (ins->dst >= rc || ins->a >= fn->ptr_pool_count) {
                        return verify_fail(diags, fname, "zbc verify: ADDR_PTR reg/pool OOB");
                    }
                    break;

                case BC_ARG_SCALAR:
                    if (ins->dst >= rc) {
                        return verify_fail(diags, fname, "zbc verify: ARG_SCALAR dst reg OOB");
                    }
                    break;

                case BC_ARG_AGG:
                    if (ins->dst >= rc || ins->b >= fn->const_u64_count) {
                        return verify_fail(diags, fname, "zbc verify: ARG_AGG reg/const OOB");
                    }
                    break;

                case BC_VA_START:
                    if (ins->a >= rc) {
                        return verify_fail(diags, fname, "zbc verify: VA_START reg OOB");
                    }
                    break;

                case BC_VA_ARG:
                    if (!valid_scalar_ir_type(ins->type)) {
                        return verify_fail(diags, fname, "zbc verify: VA_ARG requires scalar IR type");
                    }
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= fn->const_u64_count) {
                        return verify_fail(diags, fname, "zbc verify: VA_ARG reg/const OOB");
                    }
                    break;

                case BC_VLOAD:
                case BC_VSTORE:
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= fn->const_u64_count) {
                        return verify_fail(diags, fname, "zbc verify: VLOAD/VSTORE reg/const OOB");
                    }
                    break;

                case BC_LOAD:
                case BC_ATOMIC_LOAD:
                    if (!valid_scalar_ir_type(ins->type)) {
                        return verify_fail(diags, fname, "zbc verify: LOAD/ATOMIC_LOAD requires scalar IR type");
                    }
                    if (ins->dst >= rc || ins->a >= rc) {
                        return verify_fail(diags, fname, "zbc verify: load reg OOB");
                    }
                    break;

                case BC_MOV:
                case BC_MOV64:
                case BC_DYN_ALLOCA:
                case BC_LOAD8:
                case BC_LOAD16:
                case BC_LOAD32:
                case BC_LOAD64:
                case BC_LOAD_PTR:
                case BC_NEG:
                case BC_NOT:
                case BC_CLZ:
                case BC_CTZ:
                case BC_BSWAP:
                case BC_POPCNT:
                case BC_FNEG:
                case BC_SEXT:
                case BC_ZEXT:
                case BC_TRUNC:
                case BC_FEXT:
                case BC_FTRUNC:
                case BC_SITOFP:
                case BC_UITOFP:
                case BC_FPTOSI:
                case BC_FPTOUI:
                case BC_PTRTOINT:
                case BC_INTTOPTR:
                case BC_VSPLAT:
                case BC_VSADDLP:
                case BC_VMOVMASK:
                case BC_VREDUCE_ADD:
                case BC_VREDUCE_AND:
                case BC_VREDUCE_OR:
                case BC_VREDUCE_XOR:
                case BC_VREDUCE_SMIN:
                case BC_VREDUCE_SMAX:
                case BC_VREDUCE_UMIN:
                case BC_VREDUCE_UMAX:
                case BC_VBITCAST:
                case BC_VSHIFT:
                    if (ins->dst >= rc || ins->a >= rc) {
                        return verify_fail(diags, fname, "zbc verify: unary/load reg OOB");
                    }
                    break;
                case BC_VSHUFFLE:
                case BC_VEXT:
                case BC_CRC32:
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= rc) {
                        return verify_fail(diags, fname, "zbc verify: binary vec reg OOB");
                    }
                    break;

                case BC_STORE:
                case BC_ATOMIC_STORE:
                    if (!valid_scalar_ir_type(ins->type)) {
                        return verify_fail(diags, fname, "zbc verify: STORE/ATOMIC_STORE requires scalar IR type");
                    }
                    if (ins->a >= rc || ins->b >= rc) {
                        return verify_fail(diags, fname, "zbc verify: store reg OOB");
                    }
                    break;

                case BC_STORE8:
                case BC_STORE16:
                case BC_STORE32:
                case BC_STORE64:
                case BC_STORE_PTR:
                case BC_ATOMIC_LOAD16:
                case BC_ATOMIC_STORE16:
                    if (ins->a >= rc || ins->b >= rc) {
                        return verify_fail(diags, fname, "zbc verify: store reg OOB");
                    }
                    break;

                case BC_ATOMIC_RMW:
                    if (!valid_scalar_ir_type(ins->type)) {
                        return verify_fail(diags, fname, "zbc verify: ATOMIC_RMW requires scalar IR type");
                    }
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= rc) {
                        return verify_fail(diags, fname, "zbc verify: ATOMIC_RMW reg OOB");
                    }
                    break;

                case BC_ADD: case BC_SUB: case BC_MUL:
                case BC_SDIV: case BC_UDIV: case BC_SREM: case BC_UREM:
                case BC_AND: case BC_OR: case BC_XOR:
                case BC_SHL: case BC_LSHR: case BC_ASHR: case BC_ROTR:
                case BC_FADD: case BC_FSUB: case BC_FMUL: case BC_FDIV:
                case BC_ICMP: case BC_FCMP:
                case BC_VADD: case BC_VSUB: case BC_VMUL: case BC_VFDIV:
                case BC_VAND: case BC_VOR: case BC_VXOR:
                case BC_VSMIN: case BC_VSMAX: case BC_VUMIN: case BC_VUMAX:
                case BC_VCMP: case BC_VPACK:
                case BC_VSMUL_SUM:
                case BC_ADD64: case BC_SUB64: case BC_MUL64:
                case BC_UMULH64: case BC_SMULH64:
                case BC_AND64: case BC_OR64: case BC_XOR64:
                case BC_SHL64: case BC_LSHR64: case BC_ASHR64:
                case BC_ADD32: case BC_SUB32: case BC_MUL32:
                case BC_AND32: case BC_OR32: case BC_XOR32:
                case BC_SHL32: case BC_LSHR32: case BC_ASHR32:
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= rc) {
                        return verify_fail(diags, fname, "zbc verify: binary op reg OOB");
                    }
                    break;

                case BC_ADD64_IMM:
                case BC_MUL64_IMM:
                case BC_AND64_IMM:
                case BC_XOR64_IMM:
                case BC_ADD32_IMM:
                case BC_MUL32_IMM:
                    if (ins->dst >= rc || ins->a >= rc) {
                        return verify_fail(diags, fname, "zbc verify: imm op reg OOB");
                    }
                    break;

                case BC_SHL64_IMM:
                case BC_LSHR64_IMM:
                case BC_ASHR64_IMM:
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= 64u) {
                        return verify_fail(diags, fname, "zbc verify: 64-bit shift imm OOB");
                    }
                    break;

                case BC_SHL32_IMM:
                case BC_LSHR32_IMM:
                case BC_ASHR32_IMM:
                    if (ins->dst >= rc || ins->a >= rc || ins->b >= 32u) {
                        return verify_fail(diags, fname, "zbc verify: 32-bit shift imm OOB");
                    }
                    break;

                case BC_CAS:
                    if (!valid_scalar_ir_type(ins->type)) {
                        return verify_fail(diags, fname, "zbc verify: CAS requires scalar IR type");
                    }
                    /* fallthrough */
                case BC_SELECT:
                case BC_VSELECT:
                case BC_ATOMIC_CAS16: {
                    if (ins->dst >= rc || ins->a >= rc ||
                        ins->b >= fn->aux_u32_count || fn->aux_u32_count - ins->b < 2u ||
                        fn->aux_u32 == NULL) {
                        return verify_fail(diags, fname, "zbc verify: aux3 reg/pool OOB");
                    }
                    if (fn->aux_u32[ins->b] >= rc || fn->aux_u32[ins->b + 1u] >= rc) {
                        return verify_fail(diags, fname, "zbc verify: aux3 operand reg OOB");
                    }
                    break;
                }

                case BC_CALL:
                    if (ins->a >= fn->call_count) {
                        return verify_fail(diags, fname, "zbc verify: CALL site index OOB");
                    }
                    if (ins->type != (uint8_t)fn->calls[ins->a].ret_type) {
                        return verify_fail(diags, fname, "zbc verify: CALL type mismatch with call site");
                    }
                    if (ins->dst >= rc) {
                        return verify_fail(diags, fname, "zbc verify: CALL dst reg OOB");
                    }
                    break;

                case BC_JMP:
                    if (ins->a >= cc) {
                        return verify_fail(diags, fname, "zbc verify: JMP target PC OOB");
                    }
                    break;

                case BC_BR:
                    if (ins->dst >= rc || ins->a >= cc || ins->b >= cc) {
                        return verify_fail(diags, fname, "zbc verify: BR reg/target PC OOB");
                    }
                    break;

                case BC_BR_ICMP64:
                case BC_BR_ICMP32:
                case BC_FOR_STEP64:
                case BC_FOR_STEP32:
                case BC_FOR_SLT64:
                case BC_FOR_SLE64:
                case BC_FOR_SLT32:
                case BC_FOR_SLE32:
                    if (ins->dst >= cc || ins->a >= rc || ins->b >= rc) {
                        return verify_fail(diags, fname, "zbc verify: fused branch target/reg OOB");
                    }
                    break;

                case BC_SWITCH:
                    if (ins->dst >= rc || ins->a >= fn->switch_count) {
                        return verify_fail(diags, fname, "zbc verify: SWITCH reg/table OOB");
                    }
                    break;

                case BC_INDIRECT_BR:
                    if (ins->dst >= rc) {
                        return verify_fail(diags, fname, "zbc verify: INDIRECT_BR reg OOB");
                    }
                    break;

                case BC_RET:
                    if (ins->dst != 0u && ins->a >= rc) {
                        return verify_fail(diags, fname, "zbc verify: RET value reg OOB");
                    }
                    break;

                default:
                    return verify_fail(diags, fname, "zbc verify: unhandled opcode");
            }
        }
    }

    return true;
}

/* =========================================================================
 * .zbc Binary Container Format (Little-Endian, Versioned, CRC32-Checked)
 * =========================================================================
 *
 * Header (32 bytes):
 *   [0..3]   magic        = "ZEUB"
 *   [4..5]   version      = 1 (u16)
 *   [6..7]   flags        = bit0: safec, bit1: ubsan, bit2: has_debug (u16)
 *   [8]      ptr_size     = sizeof(void*) (4 or 8)
 *   [9]      target_kind  = ZeusTargetKind
 *   [10..11] reserved     = 0
 *   [12..15] total_size   = total file bytes (u32)
 *   [16..19] crc32        = CRC32 of header[0..16] + payload[20..total_size]
 *   [20..23] section_cnt  = number of section directory entries (u32)
 *   [24..27] func_count   = total function count (u32)
 *   [28..31] total_bbs    = total bb tags (u32)
 *
 * Section Directory (section_cnt * 16 bytes starting at offset 32):
 *   u32 tag, u32 offset, u32 size, u32 count
 */

#define ZBC_VERSION      1u
#define ZBC_HEADER_SIZE  32u
#define ZBC_SEC_ENT_SIZE 16u
#define ZBC_MAX_SECTIONS 16u

#define ZBC_FLAG_SAFEC     (1u << 0)
#define ZBC_FLAG_UBSAN     (1u << 1)
#define ZBC_FLAG_HAS_DEBUG (1u << 2)

#define ZBC_TAG(a, b, c, d) \
    ((uint32_t)(uint8_t)(a) | ((uint32_t)(uint8_t)(b) << 8) | \
     ((uint32_t)(uint8_t)(c) << 16) | ((uint32_t)(uint8_t)(d) << 24))

#define ZBC_SEC_STRT ZBC_TAG('S', 'T', 'R', 'T')
#define ZBC_SEC_RODA ZBC_TAG('R', 'O', 'D', 'A')
#define ZBC_SEC_ROSP ZBC_TAG('R', 'O', 'S', 'P')
#define ZBC_SEC_DATA ZBC_TAG('D', 'A', 'T', 'A')
#define ZBC_SEC_TLSD ZBC_TAG('T', 'L', 'S', 'D')
#define ZBC_SEC_RELO ZBC_TAG('R', 'E', 'L', 'O')
#define ZBC_SEC_GLOB ZBC_TAG('G', 'L', 'O', 'B')
#define ZBC_SEC_FUNC ZBC_TAG('F', 'U', 'N', 'C')
#define ZBC_SEC_IMPT ZBC_TAG('I', 'M', 'P', 'T')

#define ZBC_STR_NONE UINT32_MAX

typedef struct ZbcStrTab {
    ZeusBuf buf;
    uint32_t *offs;
    uint32_t count;
    uint32_t cap;
} ZbcStrTab;

static void strtab_init(ZbcStrTab *st) {
    zeus_buf_init(&st->buf);
    st->offs = NULL;
    st->count = 0u;
    st->cap = 0u;
}

static void strtab_free(ZbcStrTab *st) {
    zeus_buf_free(&st->buf);
    free(st->offs);
    st->offs = NULL;
    st->count = 0u;
    st->cap = 0u;
}

static bool strtab_add(ZbcStrTab *st, const char *s, uint32_t *out_off) {
    if (s == NULL) {
        *out_off = ZBC_STR_NONE;
        return true;
    }
    size_t slen = strlen(s);
    for (uint32_t i = 0u; i < st->count; i++) {
        uint32_t o = st->offs[i];
        const char *existing = (const char *)(st->buf.data + o);
        if (strcmp(existing, s) == 0) {
            *out_off = o;
            return true;
        }
    }
    if (st->buf.len > (size_t)UINT32_MAX - slen - 1u) { return false; }
    uint32_t off = (uint32_t)st->buf.len;
    if (!zeus_buf_push_bytes(&st->buf, s, slen + 1u)) { return false; }
    if (st->count >= st->cap) {
        uint32_t nc = st->cap != 0u ? st->cap * 2u : 64u;
        uint32_t *no = (uint32_t *)zeus_realloc_array(st->offs, (size_t)nc, sizeof(uint32_t));
        if (no == NULL) { return false; }
        st->offs = no;
        st->cap = nc;
    }
    st->offs[st->count++] = off;
    *out_off = off;
    return true;
}

static bool write_abi_type(ZeusBuf *b, const ZeusAbiType *a) {
    uint8_t flags = (uint8_t)((a->hfa_is_f64 ? 1u : 0u) |
                              (a->hfa_is_f128 ? 2u : 0u) |
                              (a->is_signed ? 4u : 0u) |
                              (a->rv_int_signed ? 8u : 0u));
    return zeus_buf_push_u8(b, a->kind) &&
           zeus_buf_push_u8(b, a->scalar_ty) &&
           zeus_buf_push_u8(b, a->hfa_count) &&
           zeus_buf_push_u8(b, flags) &&
           zeus_buf_push_u8(b, a->sysv_eb[0]) &&
           zeus_buf_push_u8(b, a->sysv_eb[1]) &&
           zeus_buf_push_u8(b, a->rv_fp_cnt) &&
           zeus_buf_push_u8(b, a->rv_int_cnt) &&
           zeus_buf_push_u8(b, a->rv_fp_sz[0]) &&
           zeus_buf_push_u8(b, a->rv_fp_sz[1]) &&
           zeus_buf_push_u8(b, a->rv_int_sz) &&
           zeus_buf_push_u8(b, 0u) &&
           zeus_buf_push_le32(b, a->rv_fp_off[0]) &&
           zeus_buf_push_le32(b, a->rv_fp_off[1]) &&
           zeus_buf_push_le32(b, a->rv_int_off) &&
           zeus_buf_push_le32(b, a->size) &&
           zeus_buf_push_le32(b, a->align);
}

static bool write_ptr_ref(ZeusBuf *b, ZbcStrTab *st, const ZeusInterpPtrRef *ref) {
    uint32_t sym_off = ZBC_STR_NONE;
    if (ref->kind == (uint8_t)ZEUS_PTR_EXT) {
        if (!strtab_add(st, ref->sym_name, &sym_off)) { return false; }
    }
    return zeus_buf_push_u8(b, ref->kind) &&
           zeus_buf_push_u8(b, 0u) &&
           zeus_buf_push_le16(b, 0u) &&
           zeus_buf_push_le32(b, ref->target_idx) &&
           zeus_buf_push_le64(b, ref->offset) &&
           zeus_buf_push_le64(b, (uint64_t)ref->addend) &&
           zeus_buf_push_le32(b, sym_off);
}

static bool classify_raw_ptr_fallback(const ZeusInterpModule *im, const void *p,
                                      ZeusInterpPtrRef *out_ref) {
    memset(out_ref, 0, sizeof(*out_ref));
    if (p == NULL) {
        out_ref->kind = (uint8_t)ZEUS_PTR_NULL;
        return true;
    }
    uintptr_t up = (uintptr_t)p;
    if (im->rodata_mem != NULL &&
        up >= (uintptr_t)im->rodata_mem &&
        up <= (uintptr_t)im->rodata_mem + im->rodata_size) {
        out_ref->kind = (uint8_t)ZEUS_PTR_RODATA;
        out_ref->offset = (uint64_t)(up - (uintptr_t)im->rodata_mem);
        return true;
    }
    if (im->data_mem != NULL &&
        up >= (uintptr_t)im->data_mem &&
        up <= (uintptr_t)im->data_mem + im->data_size) {
        out_ref->kind = (uint8_t)ZEUS_PTR_DATA;
        out_ref->offset = (uint64_t)(up - (uintptr_t)im->data_mem);
        return true;
    }
    if (im->tls_mem != NULL &&
        up >= (uintptr_t)im->tls_mem &&
        up <= (uintptr_t)im->tls_mem + im->tls_size) {
        out_ref->kind = (uint8_t)ZEUS_PTR_TLS;
        out_ref->offset = (uint64_t)(up - (uintptr_t)im->tls_mem);
        return true;
    }
    if (im->fn_tags != NULL &&
        up >= (uintptr_t)im->fn_tags &&
        up < (uintptr_t)im->fn_tags + im->func_count) {
        out_ref->kind = (uint8_t)ZEUS_PTR_FUNC;
        out_ref->target_idx = (uint32_t)(up - (uintptr_t)im->fn_tags);
        return true;
    }
    if (im->bb_tags != NULL &&
        up >= (uintptr_t)im->bb_tags &&
        up < (uintptr_t)im->bb_tags + im->total_bb_tags) {
        out_ref->kind = (uint8_t)ZEUS_PTR_BB;
        out_ref->target_idx = (uint32_t)(up - (uintptr_t)im->bb_tags);
        return true;
    }
    return false;
}

typedef struct ZbcSecBuild {
    uint32_t tag;
    uint32_t count;
    ZeusBuf data;
} ZbcSecBuild;

static void add_import_name(ZbcStrTab *st, uint32_t **imps, uint32_t *cnt, uint32_t *cap,
                            const char *name) {
    if (name == NULL || name[0] == '\0') { return; }
    uint32_t off = ZBC_STR_NONE;
    if (!strtab_add(st, name, &off) || off == ZBC_STR_NONE) { return; }
    for (uint32_t i = 0u; i < *cnt; i++) {
        if ((*imps)[i] == off) { return; }
    }
    if (*cnt >= *cap) {
        uint32_t nc = *cap != 0u ? (*cap) * 2u : 16u;
        uint32_t *ni = (uint32_t *)zeus_realloc_array(*imps, (size_t)nc, sizeof(uint32_t));
        if (ni == NULL) { return; }
        *imps = ni;
        *cap = nc;
    }
    (*imps)[(*cnt)++] = off;
}

ZeusStatus zeus_zbc_save(const ZeusInterpModule *im, uint8_t **out_buf, size_t *out_len,
                        ZeusDiagList *diags) {
    if (im == NULL || out_buf == NULL || out_len == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    *out_buf = NULL;
    *out_len = 0u;

    if (!zeus_zbc_verify(im, diags)) {
        return ZEUS_ERR_INVALID_ARG;
    }

    ZbcStrTab strtab;
    strtab_init(&strtab);

    ZbcSecBuild secs[9];
    memset(secs, 0, sizeof(secs));
    const uint32_t k_tags[9] = {
        ZBC_SEC_RODA, ZBC_SEC_ROSP, ZBC_SEC_DATA, ZBC_SEC_TLSD,
        ZBC_SEC_RELO, ZBC_SEC_GLOB, ZBC_SEC_FUNC, ZBC_SEC_IMPT, ZBC_SEC_STRT
    };
    for (int i = 0; i < 9; i++) {
        secs[i].tag = k_tags[i];
        zeus_buf_init(&secs[i].data);
    }

    uint32_t *imp_offs = NULL;
    uint32_t imp_cnt = 0u, imp_cap = 0u;
    bool ok = true;
    bool has_debug = false;

    /* 0. RODA (copy with relocated pointer slots zeroed for clean determinism) */
    if (im->rodata_mem != NULL && im->rodata_size > 0u) {
        ok = zeus_buf_push_bytes(&secs[0].data, im->rodata_mem, im->rodata_size);
        if (ok) {
            for (uint32_t i = 0u; i < im->data_reloc_count; i++) {
                const ZeusInterpDataReloc *dr = &im->data_relocs[i];
                if (dr->section == 0u && dr->offset + sizeof(void *) <= im->rodata_size) {
                    memset(secs[0].data.data + dr->offset, 0, sizeof(void *));
                }
            }
        }
        secs[0].count = (uint32_t)im->rodata_size;
    }

    /* 1. ROSP (rodata spans) */
    if (ok && im->rodata_span_count > 0u) {
        secs[1].count = im->rodata_span_count;
        for (uint32_t i = 0u; i < im->rodata_span_count && ok; i++) {
            ok = zeus_buf_push_le64(&secs[1].data, (uint64_t)im->rodata_spans[i].off) &&
                 zeus_buf_push_le64(&secs[1].data, (uint64_t)im->rodata_spans[i].len);
        }
    }

    /* 2. DATA (with relocated pointer slots zeroed) */
    if (ok && im->data_mem != NULL && im->data_size > 0u) {
        ok = zeus_buf_push_bytes(&secs[2].data, im->data_mem, im->data_size);
        if (ok) {
            for (uint32_t i = 0u; i < im->data_reloc_count; i++) {
                const ZeusInterpDataReloc *dr = &im->data_relocs[i];
                if (dr->section == 1u && dr->offset + sizeof(void *) <= im->data_size) {
                    memset(secs[2].data.data + dr->offset, 0, sizeof(void *));
                }
            }
        }
        secs[2].count = (uint32_t)im->data_size;
    }

    /* 3. TLSD (with relocated pointer slots zeroed) */
    if (ok && im->tls_mem != NULL && im->tls_size > 0u) {
        ok = zeus_buf_push_bytes(&secs[3].data, im->tls_mem, im->tls_size);
        if (ok) {
            for (uint32_t i = 0u; i < im->data_reloc_count; i++) {
                const ZeusInterpDataReloc *dr = &im->data_relocs[i];
                if (dr->section == 2u && dr->offset + sizeof(void *) <= im->tls_size) {
                    memset(secs[3].data.data + dr->offset, 0, sizeof(void *));
                }
            }
        }
        secs[3].count = (uint32_t)im->tls_size;
    }

    /* 4. RELO (data/rodata/tls relocations) */
    if (ok && im->data_reloc_count > 0u) {
        secs[4].count = im->data_reloc_count;
        for (uint32_t i = 0u; i < im->data_reloc_count && ok; i++) {
            const ZeusInterpDataReloc *dr = &im->data_relocs[i];
            if (dr->ref.kind == (uint8_t)ZEUS_PTR_EXT) {
                add_import_name(&strtab, &imp_offs, &imp_cnt, &imp_cap, dr->ref.sym_name);
            }
            ok = zeus_buf_push_u8(&secs[4].data, dr->section) &&
                 zeus_buf_push_u8(&secs[4].data, 0u) &&
                 zeus_buf_push_le16( &secs[4].data, 0u) &&
                 zeus_buf_push_le64(&secs[4].data, dr->offset) &&
                 write_ptr_ref(&secs[4].data, &strtab, &dr->ref);
        }
    }

    /* 5. GLOB (global descriptors) */
    if (ok && im->global_count > 0u) {
        uint32_t gwritten = 0u;
        for (uint32_t i = 0u; i < im->global_count && ok; i++) {
            const ZeusInterpGlobalDesc *gd = &im->globals[i];
            uint64_t goff = 0u;
            bool valid_g = false;
            if (gd->is_tls && im->tls_mem != NULL &&
                (uintptr_t)gd->addr >= (uintptr_t)im->tls_mem &&
                (uintptr_t)gd->addr <= (uintptr_t)im->tls_mem + im->tls_size) {
                goff = (uint64_t)((uintptr_t)gd->addr - (uintptr_t)im->tls_mem);
                valid_g = true;
            } else if (!gd->is_tls && im->data_mem != NULL &&
                       (uintptr_t)gd->addr >= (uintptr_t)im->data_mem &&
                       (uintptr_t)gd->addr <= (uintptr_t)im->data_mem + im->data_size) {
                goff = (uint64_t)((uintptr_t)gd->addr - (uintptr_t)im->data_mem);
                valid_g = true;
            }
            if (!valid_g) { continue; }
            uint32_t name_off = ZBC_STR_NONE;
            ok = strtab_add(&strtab, gd->name, &name_off) &&
                 zeus_buf_push_le32(&secs[5].data, name_off) &&
                 zeus_buf_push_u8(&secs[5].data, gd->is_tls ? 1u : 0u) &&
                 zeus_buf_push_u8(&secs[5].data, 0u) &&
                 zeus_buf_push_le16(&secs[5].data, 0u) &&
                 zeus_buf_push_le64(&secs[5].data, goff) &&
                 zeus_buf_push_le64(&secs[5].data, (uint64_t)gd->size);
            gwritten++;
        }
        secs[5].count = gwritten;
    }

    /* 6. FUNC (functions + bytecode + pools + calls + switches + bb_pcs + optional debug lines) */
    secs[6].count = im->func_count;
    for (uint32_t fi = 0u; fi < im->func_count && ok; fi++) {
        const ZeusInterpFunc *fn = &im->funcs[fi];
        uint32_t name_off = ZBC_STR_NONE;
        uint32_t file_off = ZBC_STR_NONE;
        if (!strtab_add(&strtab, fn->name, &name_off) ||
            !strtab_add(&strtab, fn->src_file, &file_off)) {
            ok = false;
            break;
        }
        if (!fn->is_defined && fn->name != NULL) {
            add_import_name(&strtab, &imp_offs, &imp_cnt, &imp_cap, fn->name);
        }
        bool fn_has_lines = (fn->code_lines != NULL && fn->code_count > 0u);
        bool fn_has_traps = (fn->trap_infos != NULL && fn->trap_info_count > 0u);
        if (fn_has_lines) { has_debug = true; }

        uint8_t fflags = (uint8_t)((fn->is_defined ? 1u : 0u) |
                                   (fn->is_static ? 2u : 0u) |
                                   (fn->is_variadic ? 4u : 0u) |
                                   (fn->is_constructor ? 8u : 0u) |
                                   (fn->is_destructor ? 16u : 0u) |
                                   (fn_has_lines ? 32u : 0u) |
                                   (fn_has_traps ? 64u : 0u));
        ZeusBuf *fb = &secs[6].data;
        ok = zeus_buf_push_le32(fb, name_off) &&
             zeus_buf_push_le32(fb, file_off) &&
             zeus_buf_push_le32(fb, fn->src_line) &&
             zeus_buf_push_u8(fb, (uint8_t)fn->ret_type) &&
             zeus_buf_push_u8(fb, fflags) &&
             zeus_buf_push_le16(fb, 0u) &&
             write_abi_type(fb, &fn->ret_abi) &&
             zeus_buf_push_le32(fb, fn->param_count) &&
             zeus_buf_push_le32(fb, fn->ctor_priority) &&
             zeus_buf_push_le32(fb, fn->dtor_priority) &&
             zeus_buf_push_le32(fb, fn->reg_count) &&
             zeus_buf_push_le32(fb, fn->frame_size) &&
             zeus_buf_push_le32(fb, fn->frame_align) &&
             zeus_buf_push_le32(fb, fn->code_count) &&
             zeus_buf_push_le32(fb, fn->const_u64_count) &&
             zeus_buf_push_le32(fb, fn->ptr_pool_count) &&
             zeus_buf_push_le32(fb, fn->aux_u32_count) &&
             zeus_buf_push_le32(fb, fn->call_count) &&
             zeus_buf_push_le32(fb, fn->call_args_count) &&
             zeus_buf_push_le32(fb, fn->switch_count) &&
             zeus_buf_push_le32(fb, fn->bb_tag_base) &&
             zeus_buf_push_le32(fb, fn->bb_count);

        for (uint32_t pi = 0u; pi < fn->param_count && ok; pi++) {
            ok = zeus_buf_push_u8(fb, (uint8_t)fn->param_types[pi]) &&
                 write_abi_type(fb, &fn->param_abis[pi]);
        }
        if (!fn->is_defined) { continue; }

        for (uint32_t ci = 0u; ci < fn->code_count && ok; ci++) {
            const ZeusBcInst *ins = &fn->code[ci];
            ok = zeus_buf_push_u8(fb, ins->op) &&
                 zeus_buf_push_u8(fb, ins->type) &&
                 zeus_buf_push_u8(fb, ins->cmp) &&
                 zeus_buf_push_u8(fb, ins->flags) &&
                 zeus_buf_push_le32(fb, ins->dst) &&
                 zeus_buf_push_le32(fb, ins->a) &&
                 zeus_buf_push_le32(fb, ins->b);
        }
        for (uint32_t ki = 0u; ki < fn->const_u64_count && ok; ki++) {
            ok = zeus_buf_push_le64(fb, fn->const_u64[ki]);
        }
        for (uint32_t pi = 0u; pi < fn->ptr_pool_count && ok; pi++) {
            ZeusInterpPtrRef pref;
            if (fn->ptr_refs != NULL) {
                pref = fn->ptr_refs[pi];
            } else if (!classify_raw_ptr_fallback(im, fn->ptr_pool[pi], &pref)) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                                  "zbc save: cannot serialize unmapped pointer in ptr_pool");
                }
                ok = false;
                break;
            }
            if (pref.kind == (uint8_t)ZEUS_PTR_EXT) {
                add_import_name(&strtab, &imp_offs, &imp_cnt, &imp_cap, pref.sym_name);
            }
            ok = write_ptr_ref(fb, &strtab, &pref);
        }
        for (uint32_t ai = 0u; ai < fn->aux_u32_count && ok; ai++) {
            ok = zeus_buf_push_le32(fb, fn->aux_u32[ai]);
        }
        for (uint32_t ci = 0u; ci < fn->call_count && ok; ci++) {
            const ZeusBcCallSite *cs = &fn->calls[ci];
            uint32_t sym_off = ZBC_STR_NONE;
            if (!strtab_add(&strtab, cs->sym_name, &sym_off)) { ok = false; break; }
            if (cs->direct_fn_idx < 0 && cs->sym_name != NULL) {
                add_import_name(&strtab, &imp_offs, &imp_cnt, &imp_cap, cs->sym_name);
            }
            uint8_t cflags = (uint8_t)((cs->is_variadic ? 1u : 0u) |
                                       (cs->arg_abis != NULL ? 2u : 0u));
            ok = zeus_buf_push_le32(fb, (uint32_t)cs->direct_fn_idx) &&
                 zeus_buf_push_le32(fb, sym_off) &&
                 zeus_buf_push_le32(fb, cs->indirect_reg) &&
                 zeus_buf_push_le32(fb, cs->ret_ptr_reg) &&
                 zeus_buf_push_le32(fb, cs->arg_start) &&
                 zeus_buf_push_le32(fb, cs->arg_count) &&
                 zeus_buf_push_le32(fb, cs->fixed_arg_count) &&
                 zeus_buf_push_u8(fb, cflags) &&
                 zeus_buf_push_u8(fb, (uint8_t)cs->ret_type) &&
                 zeus_buf_push_le16(fb, 0u) &&
                 write_abi_type(fb, &cs->ret_abi);
            if (ok && cs->arg_abis != NULL) {
                for (uint32_t ak = 0u; ak < cs->arg_count && ok; ak++) {
                    ok = write_abi_type(fb, &cs->arg_abis[ak]);
                }
            }
        }
        for (uint32_t ai = 0u; ai < fn->call_args_count && ok; ai++) {
            ok = zeus_buf_push_le32(fb, fn->call_args[ai]);
        }
        for (uint32_t si = 0u; si < fn->switch_count && ok; si++) {
            const ZeusBcSwitchTable *st = &fn->switches[si];
            ok = zeus_buf_push_le64(fb, st->min_val) &&
                 zeus_buf_push_le32(fb, st->count) &&
                 zeus_buf_push_le32(fb, st->default_pc);
            for (uint32_t ci = 0u; ci < st->count && ok; ci++) {
                ok = zeus_buf_push_le32(fb, st->target_pcs[ci]);
            }
        }
        for (uint32_t bi = 0u; bi < fn->bb_count && ok; bi++) {
            ok = zeus_buf_push_le32(fb, fn->bb_pcs[bi]);
        }
        if (ok && fn_has_lines) {
            for (uint32_t ci = 0u; ci < fn->code_count && ok; ci++) {
                ok = zeus_buf_push_le32(fb, fn->code_lines[ci]);
            }
        }
        if (ok && fn_has_traps) {
            ok = zeus_buf_push_le32(fb, fn->trap_info_count);
            for (uint32_t ti = 0u; ti < fn->trap_info_count && ok; ti++) {
                uint32_t tf_off = ZBC_STR_NONE;
                uint32_t tr_off = ZBC_STR_NONE;
                if (!strtab_add(&strtab, fn->trap_infos[ti].filename, &tf_off) ||
                    !strtab_add(&strtab, fn->trap_infos[ti].reason, &tr_off)) {
                    ok = false;
                    break;
                }
                ok = zeus_buf_push_le32(fb, tf_off) &&
                     zeus_buf_push_le32(fb, tr_off) &&
                     zeus_buf_push_le32(fb, fn->trap_infos[ti].line) &&
                     zeus_buf_push_le32(fb, fn->trap_infos[ti].col);
            }
        }
    }

    /* 7. IMPT (import symbol table) */
    if (ok && imp_cnt > 0u) {
        secs[7].count = imp_cnt;
        for (uint32_t i = 0u; i < imp_cnt && ok; i++) {
            ok = zeus_buf_push_le32(&secs[7].data, imp_offs[i]);
        }
    }

    /* 8. STRT (string table) */
    if (ok && strtab.buf.len > 0u) {
        ok = zeus_buf_push_bytes(&secs[8].data, strtab.buf.data, strtab.buf.len);
        secs[8].count = strtab.count;
    }

    free(imp_offs);
    strtab_free(&strtab);

    /* Assemble final container */
    uint32_t present_cnt = 0u;
    for (int i = 0; i < 9; i++) {
        if (secs[i].data.len > 0u || secs[i].tag == ZBC_SEC_FUNC) {
            present_cnt++;
        }
    }

    ZeusBuf out;
    zeus_buf_init(&out);
    if (ok) {
        uint16_t hflags = (uint16_t)((im->safec_enabled ? ZBC_FLAG_SAFEC : 0u) |
                                     (im->ubsan_enabled ? ZBC_FLAG_UBSAN : 0u) |
                                     (has_debug ? ZBC_FLAG_HAS_DEBUG : 0u));
        uint8_t tgt_k = (im->target != NULL) ? (uint8_t)im->target->kind : (uint8_t)ZEUS_TARGET_HOST;
        ok = zeus_buf_push_bytes(&out, "ZEUB", 4u) &&
             zeus_buf_push_le16(&out, ZBC_VERSION) &&
             zeus_buf_push_le16(&out, hflags) &&
             zeus_buf_push_u8(&out, (uint8_t)sizeof(void *)) &&
             zeus_buf_push_u8(&out, tgt_k) &&
             zeus_buf_push_le16(&out, 0u) &&
             zeus_buf_push_le32(&out, 0u) && /* total_size patched below */
             zeus_buf_push_le32(&out, 0u) && /* crc32 patched below */
             zeus_buf_push_le32(&out, present_cnt) &&
             zeus_buf_push_le32(&out, im->func_count) &&
             zeus_buf_push_le32(&out, im->total_bb_tags);

        /* Reserve section directory */
        size_t dir_off = out.len;
        if (ok) {
            ok = zeus_buf_push_zero(&out, (size_t)present_cnt * ZBC_SEC_ENT_SIZE);
        }

        uint32_t di = 0u;
        for (int i = 0; i < 9 && ok; i++) {
            if (secs[i].data.len == 0u && secs[i].tag != ZBC_SEC_FUNC) { continue; }
            ok = zeus_buf_align_zero(&out, 4u);
            if (!ok) { break; }
            if (out.len > (size_t)UINT32_MAX || secs[i].data.len > (size_t)UINT32_MAX) {
                ok = false;
                break;
            }
            uint32_t soff = (uint32_t)out.len;
            uint32_t ssz = (uint32_t)secs[i].data.len;
            if (ssz > 0u) {
                ok = zeus_buf_push_bytes(&out, secs[i].data.data, ssz);
            }
            if (ok) {
                size_t ent = dir_off + (size_t)di * ZBC_SEC_ENT_SIZE;
                zeus_write_le32(out.data + ent + 0u, secs[i].tag);
                zeus_write_le32(out.data + ent + 4u, soff);
                zeus_write_le32(out.data + ent + 8u, ssz);
                zeus_write_le32(out.data + ent + 12u, secs[i].count);
                di++;
            }
        }
    }

    for (int i = 0; i < 9; i++) {
        zeus_buf_free(&secs[i].data);
    }

    if (!ok || out.len > (size_t)UINT32_MAX) {
        zeus_buf_free(&out);
        return ZEUS_ERR_OUT_OF_MEMORY;
    }

    zeus_write_le32(out.data + 12u, (uint32_t)out.len);
    uint32_t crc = zeus_crc32(0u, out.data, 16u);
    crc = zeus_crc32(crc, out.data + 20u, out.len - 20u);
    zeus_write_le32(out.data + 16u, crc);

    *out_buf = out.data;
    *out_len = out.len;
    return ZEUS_OK;
}

/* =========================================================================
 * Zero-Trust .zbc Reader & Relocator
 * ========================================================================= */

typedef struct ZbcReader {
    const uint8_t *base;
    size_t pos;
    size_t end;
} ZbcReader;

static bool rd_u8(ZbcReader *r, uint8_t *out) {
    if (r->pos >= r->end) { return false; }
    *out = r->base[r->pos++];
    return true;
}

static bool rd_u16(ZbcReader *r, uint16_t *out) {
    if (r->end - r->pos < 2u) { return false; }
    *out = zeus_read_le16(r->base + r->pos);
    r->pos += 2u;
    return true;
}

static bool rd_u32(ZbcReader *r, uint32_t *out) {
    if (r->end - r->pos < 4u) { return false; }
    *out = zeus_read_le32(r->base + r->pos);
    r->pos += 4u;
    return true;
}

static bool rd_u64(ZbcReader *r, uint64_t *out) {
    if (r->end - r->pos < 8u) { return false; }
    *out = zeus_read_le64(r->base + r->pos);
    r->pos += 8u;
    return true;
}

static bool rd_abi_type(ZbcReader *r, ZeusAbiType *a) {
    memset(a, 0, sizeof(*a));
    uint8_t flags = 0u, pad = 0u;
    if (!rd_u8(r, &a->kind) || !rd_u8(r, &a->scalar_ty) ||
        !rd_u8(r, &a->hfa_count) || !rd_u8(r, &flags) ||
        !rd_u8(r, &a->sysv_eb[0]) || !rd_u8(r, &a->sysv_eb[1]) ||
        !rd_u8(r, &a->rv_fp_cnt) || !rd_u8(r, &a->rv_int_cnt) ||
        !rd_u8(r, &a->rv_fp_sz[0]) || !rd_u8(r, &a->rv_fp_sz[1]) ||
        !rd_u8(r, &a->rv_int_sz) || !rd_u8(r, &pad) ||
        !rd_u32(r, &a->rv_fp_off[0]) || !rd_u32(r, &a->rv_fp_off[1]) ||
        !rd_u32(r, &a->rv_int_off) || !rd_u32(r, &a->size) || !rd_u32(r, &a->align)) {
        return false;
    }
    a->hfa_is_f64 = (flags & 1u) != 0u;
    a->hfa_is_f128 = (flags & 2u) != 0u;
    a->is_signed = (flags & 4u) != 0u;
    a->rv_int_signed = (flags & 8u) != 0u;
    return valid_abi_type(a);
}

static bool rd_str_arena(ZeusArena *arena, const uint8_t *strtab, size_t strtab_len,
                         uint32_t off, const char **out_str) {
    if (off == ZBC_STR_NONE) {
        *out_str = NULL;
        return true;
    }
    if (strtab == NULL || (size_t)off >= strtab_len) { return false; }
    const char *s = (const char *)(strtab + off);
    size_t max_n = strtab_len - (size_t)off;
    size_t slen = 0u;
    while (slen < max_n && s[slen] != '\0') { slen++; }
    if (slen >= max_n) { return false; }
    char *dup = (char *)zeus_arena_alloc(arena, slen + 1u);
    if (dup == NULL) { return false; }
    if (slen > 0u) { memcpy(dup, s, slen); }
    dup[slen] = '\0';
    *out_str = dup;
    return true;
}

static bool rd_ptr_ref(ZbcReader *r, ZeusArena *arena, const uint8_t *strtab, size_t strtab_len,
                       ZeusInterpPtrRef *out_ref) {
    memset(out_ref, 0, sizeof(*out_ref));
    uint8_t pad8 = 0u;
    uint16_t pad16 = 0u;
    uint64_t add_u = 0u;
    uint32_t sym_off = ZBC_STR_NONE;
    if (!rd_u8(r, &out_ref->kind) || !rd_u8(r, &pad8) || !rd_u16(r, &pad16) ||
        !rd_u32(r, &out_ref->target_idx) || !rd_u64(r, &out_ref->offset) ||
        !rd_u64(r, &add_u) || !rd_u32(r, &sym_off)) {
        return false;
    }
    out_ref->addend = (int64_t)add_u;
    if (out_ref->kind > (uint8_t)ZEUS_PTR_EXT) { return false; }
    if (out_ref->kind == (uint8_t)ZEUS_PTR_EXT) {
        if (sym_off == ZBC_STR_NONE) { return false; }
        if (!rd_str_arena(arena, strtab, strtab_len, sym_off, &out_ref->sym_name)) {
            return false;
        }
    }
    return true;
}

static bool resolve_section_offset(uint64_t off, int64_t addend, uint64_t sec_size,
                                   size_t *out_eff) {
    if (off > sec_size) { return false; }
    uint64_t eff = 0u;
    if (addend >= 0) {
        uint64_t ua = (uint64_t)addend;
        if (!zeus_add_u64(off, ua, &eff) || eff > sec_size) {
            return false;
        }
    } else {
        /* Two's-complement magnitude without signed negation UB on INT64_MIN */
        uint64_t mag = UINT64_C(0) - (uint64_t)addend;
        if (mag > off) { return false; }
        eff = off - mag;
    }
    if (eff > (uint64_t)SIZE_MAX) { return false; }
    *out_eff = (size_t)eff;
    return true;
}

static bool resolve_loaded_ptr_ref(const ZeusInterpModule *im, const ZeusInterpPtrRef *ref,
                                   ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                                   void **out_ptr) {
    *out_ptr = NULL;
    switch ((ZeusInterpPtrKind)ref->kind) {
        case ZEUS_PTR_NULL:
            if (ref->offset != 0u || ref->addend != 0) { return false; }
            *out_ptr = NULL;
            return true;

        case ZEUS_PTR_RODATA: {
            size_t eff = 0u;
            if (!resolve_section_offset(ref->offset, ref->addend, (uint64_t)im->rodata_size, &eff)) {
                return false;
            }
            if (im->rodata_mem == NULL) {
                if (eff != 0u) { return false; }
                *out_ptr = NULL;
                return true;
            }
            *out_ptr = im->rodata_mem + eff;
            return true;
        }

        case ZEUS_PTR_DATA: {
            size_t eff = 0u;
            if (!resolve_section_offset(ref->offset, ref->addend, (uint64_t)im->data_size, &eff)) {
                return false;
            }
            if (im->data_mem == NULL) {
                if (eff != 0u) { return false; }
                *out_ptr = NULL;
                return true;
            }
            *out_ptr = im->data_mem + eff;
            return true;
        }

        case ZEUS_PTR_TLS: {
            size_t eff = 0u;
            if (!resolve_section_offset(ref->offset, ref->addend, (uint64_t)im->tls_size, &eff)) {
                return false;
            }
            if (im->tls_mem == NULL) {
                if (eff != 0u) { return false; }
                *out_ptr = NULL;
                return true;
            }
            *out_ptr = im->tls_mem + eff;
            return true;
        }

        case ZEUS_PTR_FUNC:
            if (ref->offset != 0u || ref->addend != 0 ||
                ref->target_idx >= im->func_count || im->fn_tags == NULL) {
                return false;
            }
            *out_ptr = &im->fn_tags[ref->target_idx];
            return true;

        case ZEUS_PTR_BB:
            if (ref->offset != 0u || ref->addend != 0 ||
                ref->target_idx >= im->total_bb_tags || im->bb_tags == NULL) {
                return false;
            }
            *out_ptr = &im->bb_tags[ref->target_idx];
            return true;

        case ZEUS_PTR_EXT: {
            if (ref->sym_name == NULL || ref->offset != 0u) { return false; }
            void *addr = NULL;
            if (host_sym_cb != NULL) {
                addr = host_sym_cb(ref->sym_name, host_sym_ud);
            }
            if (addr == NULL &&
                (im->sandbox_flags & (ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_DEFAULT_LIBC)) == 0u) {
                addr = zeus_interp_ffi_lookup_data_sym(ref->sym_name);
            }
            if (ref->addend != 0) {
                if (addr == NULL || im->host_regions == NULL || im->host_region_count == 0u) {
                    return false;
                }
                uintptr_t base = (uintptr_t)addr;
                uintptr_t eff = 0u;
                if (ref->addend > 0) {
                    uint64_t ua = (uint64_t)ref->addend;
                    if (ua > (uint64_t)(UINTPTR_MAX - base)) { return false; }
                    eff = base + (uintptr_t)ua;
                } else {
                    uint64_t mag = UINT64_C(0) - (uint64_t)ref->addend;
                    if (mag > (uint64_t)base) { return false; }
                    eff = base - (uintptr_t)mag;
                }
                bool in_region = false;
                for (size_t hi = 0u; hi < im->host_region_count; hi++) {
                    uintptr_t hb = im->host_regions[hi].base;
                    size_t hl = im->host_regions[hi].len;
                    if (hl > 0u && base >= hb && (base - hb) <= hl &&
                        eff >= hb && (eff - hb) <= hl) {
                        in_region = true;
                        break;
                    }
                }
                if (!in_region) { return false; }
                addr = (void *)eff;
            }
            *out_ptr = addr;
            return true;
        }

        default:
            return false;
    }
}

typedef struct ZbcSecDir {
    uint32_t tag;
    uint32_t offset;
    uint32_t size;
    uint32_t count;
} ZbcSecDir;

static const ZbcSecDir *find_sec(const ZbcSecDir *dirs, uint32_t cnt, uint32_t tag) {
    for (uint32_t i = 0u; i < cnt; i++) {
        if (dirs[i].tag == tag) { return &dirs[i]; }
    }
    return NULL;
}

ZeusStatus zeus_zbc_load(ZeusInterpModule *im, const uint8_t *buf, size_t len,
                        ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                        ZeusDiagList *diags) {
    if (im == NULL || buf == NULL || len < ZBC_HEADER_SIZE) {
        verify_fail(diags, NULL, "zbc load: invalid or truncated header");
        return ZEUS_ERR_INVALID_ARG;
    }
    if (memcmp(buf, "ZEUB", 4u) != 0) {
        verify_fail(diags, NULL, "zbc load: bad magic (expected 'ZEUB')");
        return ZEUS_ERR_INVALID_ARG;
    }
    uint16_t ver = zeus_read_le16(buf + 4u);
    uint16_t hflags = zeus_read_le16(buf + 6u);
    uint8_t ptr_sz = buf[8];
    uint8_t tgt_k = buf[9];
    uint32_t total_sz = zeus_read_le32(buf + 12u);
    uint32_t want_crc = zeus_read_le32(buf + 16u);
    uint32_t sec_cnt = zeus_read_le32(buf + 20u);
    uint32_t func_cnt = zeus_read_le32(buf + 24u);
    uint32_t total_bbs = zeus_read_le32(buf + 28u);

    if (ver != ZBC_VERSION) {
        verify_fail(diags, NULL, "zbc load: unsupported bytecode version");
        return ZEUS_ERR_INVALID_ARG;
    }
    if (ptr_sz != (uint8_t)sizeof(void *)) {
        verify_fail(diags, NULL, "zbc load: pointer width mismatch");
        return ZEUS_ERR_INVALID_ARG;
    }
    if ((size_t)total_sz != len) {
        verify_fail(diags, NULL, "zbc load: total_size mismatch");
        return ZEUS_ERR_INVALID_ARG;
    }
    uint32_t got_crc = zeus_crc32(0u, buf, 16u);
    got_crc = zeus_crc32(got_crc, buf + 20u, len - 20u);
    if (got_crc != want_crc) {
        verify_fail(diags, NULL, "zbc load: CRC32 checksum mismatch");
        return ZEUS_ERR_INVALID_ARG;
    }
    if (sec_cnt == 0u || sec_cnt > ZBC_MAX_SECTIONS) {
        verify_fail(diags, NULL, "zbc load: invalid section count");
        return ZEUS_ERR_INVALID_ARG;
    }
    if (func_cnt > ZBC_MAX_FUNCS || total_bbs > ZBC_MAX_BB_TAGS) {
        verify_fail(diags, NULL, "zbc load: function or bb count exceeds limit");
        return ZEUS_ERR_INVALID_ARG;
    }

    uint64_t dir_end = 0u;
    if (!zeus_mul_u64((uint64_t)sec_cnt, (uint64_t)ZBC_SEC_ENT_SIZE, &dir_end) ||
        !zeus_add_u64((uint64_t)ZBC_HEADER_SIZE, dir_end, &dir_end) ||
        dir_end > (uint64_t)len) {
        verify_fail(diags, NULL, "zbc load: section directory out of bounds");
        return ZEUS_ERR_INVALID_ARG;
    }

    ZbcSecDir dirs[ZBC_MAX_SECTIONS];
    for (uint32_t i = 0u; i < sec_cnt; i++) {
        size_t off = ZBC_HEADER_SIZE + (size_t)i * ZBC_SEC_ENT_SIZE;
        dirs[i].tag = zeus_read_le32(buf + off + 0u);
        dirs[i].offset = zeus_read_le32(buf + off + 4u);
        dirs[i].size = zeus_read_le32(buf + off + 8u);
        dirs[i].count = zeus_read_le32(buf + off + 12u);

        uint64_t send = 0u;
        if ((uint64_t)dirs[i].offset < dir_end ||
            !zeus_add_u64((uint64_t)dirs[i].offset, (uint64_t)dirs[i].size, &send) ||
            send > (uint64_t)len) {
            verify_fail(diags, NULL, "zbc load: section range out of bounds");
            return ZEUS_ERR_INVALID_ARG;
        }
        /* Reject duplicate tags and overlapping sections */
        for (uint32_t j = 0u; j < i; j++) {
            if (dirs[j].tag == dirs[i].tag) {
                verify_fail(diags, NULL, "zbc load: duplicate section tag");
                return ZEUS_ERR_INVALID_ARG;
            }
            uint64_t s1 = dirs[i].offset, e1 = (uint64_t)dirs[i].offset + dirs[i].size;
            uint64_t s2 = dirs[j].offset, e2 = (uint64_t)dirs[j].offset + dirs[j].size;
            if (dirs[i].size > 0u && dirs[j].size > 0u && s1 < e2 && s2 < e1) {
                verify_fail(diags, NULL, "zbc load: overlapping sections");
                return ZEUS_ERR_INVALID_ARG;
            }
        }
    }

    const ZbcSecDir *s_strt = find_sec(dirs, sec_cnt, ZBC_SEC_STRT);
    const ZbcSecDir *s_roda = find_sec(dirs, sec_cnt, ZBC_SEC_RODA);
    const ZbcSecDir *s_rosp = find_sec(dirs, sec_cnt, ZBC_SEC_ROSP);
    const ZbcSecDir *s_data = find_sec(dirs, sec_cnt, ZBC_SEC_DATA);
    const ZbcSecDir *s_tlsd = find_sec(dirs, sec_cnt, ZBC_SEC_TLSD);
    const ZbcSecDir *s_relo = find_sec(dirs, sec_cnt, ZBC_SEC_RELO);
    const ZbcSecDir *s_glob = find_sec(dirs, sec_cnt, ZBC_SEC_GLOB);
    const ZbcSecDir *s_func = find_sec(dirs, sec_cnt, ZBC_SEC_FUNC);
    const ZbcSecDir *s_impt = find_sec(dirs, sec_cnt, ZBC_SEC_IMPT);

    if (s_func == NULL || s_func->count != func_cnt) {
        verify_fail(diags, NULL, "zbc load: missing or mismatched FUNC section");
        return ZEUS_ERR_INVALID_ARG;
    }
    {
        uint64_t min_func_sz = 0u;
        if (!zeus_mul_u64((uint64_t)func_cnt, 108u, &min_func_sz) ||
            min_func_sz > (uint64_t)s_func->size) {
            verify_fail(diags, NULL, "zbc load: FUNC section too small for func_count");
            return ZEUS_ERR_INVALID_ARG;
        }
    }

    const uint8_t *strtab = (s_strt != NULL && s_strt->size > 0u) ? (buf + s_strt->offset) : NULL;
    size_t strtab_len = (s_strt != NULL) ? (size_t)s_strt->size : 0u;
    if (strtab_len > 0u && strtab[strtab_len - 1u] != 0u) {
        verify_fail(diags, NULL, "zbc load: string table not NUL-terminated");
        return ZEUS_ERR_INVALID_ARG;
    }
    if (s_impt != NULL) {
        uint64_t expect = 0u;
        if (!zeus_mul_u64((uint64_t)s_impt->count, 4u, &expect) || expect != (uint64_t)s_impt->size) {
            verify_fail(diags, NULL, "zbc load: malformed IMPT section");
            return ZEUS_ERR_INVALID_ARG;
        }
        for (uint32_t i = 0u; i < s_impt->count; i++) {
            uint32_t ioff = zeus_read_le32(buf + s_impt->offset + (size_t)i * 4u);
            if (ioff >= strtab_len) {
                verify_fail(diags, NULL, "zbc load: IMPT string offset out of bounds");
                return ZEUS_ERR_INVALID_ARG;
            }
        }
    }

    /* Check static data cap before allocating */
    uint64_t ro_sz = s_roda != NULL ? (uint64_t)s_roda->size : 0u;
    uint64_t da_sz = s_data != NULL ? (uint64_t)s_data->size : 0u;
    uint64_t tl_sz = s_tlsd != NULL ? (uint64_t)s_tlsd->size : 0u;
    uint64_t static_total = 0u;
    uint64_t static_cap = (im->heap_limit > 0u) ? (uint64_t)im->heap_limit
                                                : (UINT64_C(256) * 1024u * 1024u);
    if (!zeus_add_u64(ro_sz, da_sz, &static_total) ||
        !zeus_add_u64(static_total, tl_sz, &static_total) ||
        static_total > static_cap) {
        verify_fail(diags, NULL, "zbc load: static data size exceeds limit");
        return ZEUS_ERR_LIMIT;
    }

    /* Build into a fresh temporary module so failure leaves `im` completely untouched (atomic) */
    ZeusInterpModule tmp;
    zeus_interp_init(&tmp);
    zeus_arena_init(&tmp.arena, 8u * 1024u);
    tmp.target = zeus_target_get((ZeusTargetKind)tgt_k);
    if (tmp.target == NULL) { tmp.target = zeus_target_get(ZEUS_TARGET_HOST); }
    tmp.diags = diags;
    tmp.sandbox_flags = im->sandbox_flags;
    tmp.safec_enabled = ((hflags & ZBC_FLAG_SAFEC) != 0u) || im->safec_enabled;
    tmp.ubsan_enabled = ((hflags & ZBC_FLAG_UBSAN) != 0u) || im->ubsan_enabled;
    tmp.heap_limit = im->heap_limit;
    tmp.stack_limit = im->stack_limit;
    tmp.reg_limit = im->reg_limit;
    tmp.call_depth_limit = im->call_depth_limit;
    tmp.host_regions = im->host_regions;
    tmp.host_region_count = im->host_region_count;
    tmp.interrupt_flag = im->interrupt_flag;
    tmp.stdout_capture = im->stdout_capture;
    tmp.debug_active = im->debug_active;
    tmp.debug_hook = im->debug_hook;
    tmp.debug_ud = im->debug_ud;

    tmp.func_count = func_cnt;
    if (func_cnt > 0u) {
        tmp.funcs = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusInterpFunc, func_cnt);
        tmp.fn_tags = (uint8_t *)calloc(func_cnt, 1u);
        if (tmp.funcs == NULL || tmp.fn_tags == NULL) {
            zeus_interp_free(&tmp);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
    }
    tmp.total_bb_tags = total_bbs;
    if (total_bbs > 0u) {
        tmp.bb_tags = (uint8_t *)calloc(total_bbs, 1u);
        if (tmp.bb_tags == NULL) {
            zeus_interp_free(&tmp);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
    }

    /* Allocate & copy rodata, data, tls (64B aligned) */
    if (ro_sz > 0u) {
        tmp.rodata_raw = (uint8_t *)calloc(1u, (size_t)ro_sz + 64u);
        if (tmp.rodata_raw == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
        tmp.rodata_mem = (uint8_t *)(((uintptr_t)tmp.rodata_raw + 63u) & ~(uintptr_t)63u);
        tmp.rodata_size = (size_t)ro_sz;
        memcpy(tmp.rodata_mem, buf + s_roda->offset, (size_t)ro_sz);
    }
    if (da_sz > 0u) {
        tmp.data_raw = (uint8_t *)calloc(1u, (size_t)da_sz + 64u);
        if (tmp.data_raw == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
        tmp.data_mem = (uint8_t *)(((uintptr_t)tmp.data_raw + 63u) & ~(uintptr_t)63u);
        tmp.data_size = (size_t)da_sz;
        memcpy(tmp.data_mem, buf + s_data->offset, (size_t)da_sz);
    }
    if (tl_sz > 0u) {
        tmp.tls_raw = (uint8_t *)calloc(1u, (size_t)tl_sz + 64u);
        if (tmp.tls_raw == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
        tmp.tls_mem = (uint8_t *)(((uintptr_t)tmp.tls_raw + 63u) & ~(uintptr_t)63u);
        tmp.tls_size = (size_t)tl_sz;
        memcpy(tmp.tls_mem, buf + s_tlsd->offset, (size_t)tl_sz);
    }

    /* Load ROSP */
    if (s_rosp != NULL) {
        uint64_t need = 0u;
        uint64_t alloc_bytes = 0u;
        if (!zeus_mul_u64((uint64_t)s_rosp->count, 16u, &need) || need != (uint64_t)s_rosp->size ||
            !zeus_mul_u64((uint64_t)s_rosp->count, (uint64_t)sizeof(ZeusInterpRodataSpan), &alloc_bytes) ||
            alloc_bytes > (uint64_t)SIZE_MAX) {
            verify_fail(diags, NULL, "zbc load: malformed ROSP section");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
        if (s_rosp->count > 0u) {
            tmp.rodata_spans = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusInterpRodataSpan, s_rosp->count);
            if (tmp.rodata_spans == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            ZbcReader rr = { buf, s_rosp->offset, (size_t)s_rosp->offset + s_rosp->size };
            for (uint32_t i = 0u; i < s_rosp->count; i++) {
                uint64_t soff = 0u, slen = 0u;
                uint64_t send = 0u;
                if (!rd_u64(&rr, &soff) || !rd_u64(&rr, &slen) ||
                    !zeus_add_u64(soff, slen, &send) || send > ro_sz) {
                    verify_fail(diags, NULL, "zbc load: rodata span out of bounds");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
                tmp.rodata_spans[i].off = (size_t)soff;
                tmp.rodata_spans[i].len = (size_t)slen;
            }
            tmp.rodata_span_count = s_rosp->count;
        }
    }

    /* Load GLOB */
    if (s_glob != NULL) {
        uint64_t need = 0u;
        if (!zeus_mul_u64((uint64_t)s_glob->count, 24u, &need) || need != (uint64_t)s_glob->size) {
            verify_fail(diags, NULL, "zbc load: malformed GLOB section");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
    }
    if (s_glob != NULL && s_glob->count > 0u) {
        tmp.globals = (ZeusInterpGlobalDesc *)calloc(s_glob->count, sizeof(ZeusInterpGlobalDesc));
        if (tmp.globals == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
        tmp.global_cap = s_glob->count;
        ZbcReader gr = { buf, s_glob->offset, (size_t)s_glob->offset + s_glob->size };
        for (uint32_t i = 0u; i < s_glob->count; i++) {
            uint32_t noff = 0u;
            uint8_t is_tls = 0u, p8 = 0u;
            uint16_t p16 = 0u;
            uint64_t goff = 0u, gsz = 0u, gend = 0u;
            const char *gname = NULL;
            if (!rd_u32(&gr, &noff) || !rd_u8(&gr, &is_tls) || !rd_u8(&gr, &p8) ||
                !rd_u16(&gr, &p16) || !rd_u64(&gr, &goff) || !rd_u64(&gr, &gsz) ||
                !rd_str_arena(&tmp.arena, strtab, strtab_len, noff, &gname) ||
                !zeus_add_u64(goff, gsz, &gend)) {
                verify_fail(diags, NULL, "zbc load: malformed global descriptor");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            uint64_t sec_lim = (is_tls != 0u) ? tl_sz : da_sz;
            uint8_t *sec_mem = (is_tls != 0u) ? tmp.tls_mem : tmp.data_mem;
            if (gend > sec_lim || (gsz > 0u && sec_mem == NULL)) {
                verify_fail(diags, NULL, "zbc load: global descriptor out of bounds");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            tmp.globals[i].name = gname;
            tmp.globals[i].addr = sec_mem != NULL ? (sec_mem + (size_t)goff) : NULL;
            tmp.globals[i].size = (size_t)gsz;
            tmp.globals[i].is_tls = (is_tls != 0u);
            tmp.globals[i].c_type = NULL;
            tmp.global_count++;
        }
    }

    /* Load & apply RELO */
    if (s_relo != NULL) {
        uint64_t need = 0u;
        uint64_t alloc_bytes = 0u;
        if (!zeus_mul_u64((uint64_t)s_relo->count, 40u, &need) || need != (uint64_t)s_relo->size ||
            !zeus_mul_u64((uint64_t)s_relo->count, (uint64_t)sizeof(ZeusInterpDataReloc), &alloc_bytes) ||
            alloc_bytes > (uint64_t)SIZE_MAX) {
            verify_fail(diags, NULL, "zbc load: malformed RELO section");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
    }
    if (s_relo != NULL && s_relo->count > 0u) {
        tmp.data_relocs = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusInterpDataReloc, s_relo->count);
        if (tmp.data_relocs == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
        ZbcReader rr = { buf, s_relo->offset, (size_t)s_relo->offset + s_relo->size };
        for (uint32_t i = 0u; i < s_relo->count; i++) {
            ZeusInterpDataReloc *dr = &tmp.data_relocs[i];
            uint8_t p8 = 0u;
            uint16_t p16 = 0u;
            if (!rd_u8(&rr, &dr->section) || !rd_u8(&rr, &p8) || !rd_u16(&rr, &p16) ||
                !rd_u64(&rr, &dr->offset) ||
                !rd_ptr_ref(&rr, &tmp.arena, strtab, strtab_len, &dr->ref)) {
                verify_fail(diags, NULL, "zbc load: malformed relocation record");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            uint8_t *sec_mem = NULL;
            size_t sec_sz = 0u;
            if (dr->section == 0u) { sec_mem = tmp.rodata_mem; sec_sz = tmp.rodata_size; }
            else if (dr->section == 1u) { sec_mem = tmp.data_mem; sec_sz = tmp.data_size; }
            else if (dr->section == 2u) { sec_mem = tmp.tls_mem; sec_sz = tmp.tls_size; }
            else {
                verify_fail(diags, NULL, "zbc load: invalid relocation section");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            uint64_t rend = 0u;
            if (sec_mem == NULL || !zeus_add_u64(dr->offset, (uint64_t)sizeof(void *), &rend) ||
                rend > (uint64_t)sec_sz) {
                verify_fail(diags, NULL, "zbc load: relocation offset out of bounds");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            void *target = NULL;
            if (!resolve_loaded_ptr_ref(&tmp, &dr->ref, host_sym_cb, host_sym_ud, &target)) {
                verify_fail(diags, NULL, "zbc load: invalid relocation target");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            memcpy(sec_mem + (size_t)dr->offset, &target, sizeof(target));
            tmp.data_reloc_count++;
        }
        if (rr.pos != rr.end) {
            verify_fail(diags, NULL, "zbc load: trailing bytes in RELO section");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
    }

    /* Load FUNC */
    ZbcReader fr = { buf, s_func->offset, (size_t)s_func->offset + s_func->size };
    for (uint32_t fi = 0u; fi < func_cnt; fi++) {
        ZeusInterpFunc *fn = &tmp.funcs[fi];
        uint32_t name_off = 0u, file_off = 0u;
        uint8_t ret_ty = 0u, fflags = 0u;
        uint16_t pad16 = 0u;
        if (!rd_u32(&fr, &name_off) || !rd_u32(&fr, &file_off) || !rd_u32(&fr, &fn->src_line) ||
            !rd_u8(&fr, &ret_ty) || !rd_u8(&fr, &fflags) || !rd_u16(&fr, &pad16) ||
            !valid_ir_type(ret_ty) || !rd_abi_type(&fr, &fn->ret_abi) ||
            !rd_u32(&fr, &fn->param_count) || !rd_u32(&fr, &fn->ctor_priority) ||
            !rd_u32(&fr, &fn->dtor_priority) || !rd_u32(&fr, &fn->reg_count) ||
            !rd_u32(&fr, &fn->frame_size) || !rd_u32(&fr, &fn->frame_align) ||
            !rd_u32(&fr, &fn->code_count) || !rd_u32(&fr, &fn->const_u64_count) ||
            !rd_u32(&fr, &fn->ptr_pool_count) || !rd_u32(&fr, &fn->aux_u32_count) ||
            !rd_u32(&fr, &fn->call_count) || !rd_u32(&fr, &fn->call_args_count) ||
            !rd_u32(&fr, &fn->switch_count) || !rd_u32(&fr, &fn->bb_tag_base) ||
            !rd_u32(&fr, &fn->bb_count)) {
            verify_fail(diags, NULL, "zbc load: truncated function header");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
        if (!rd_str_arena(&tmp.arena, strtab, strtab_len, name_off, &fn->name) ||
            !rd_str_arena(&tmp.arena, strtab, strtab_len, file_off, &fn->src_file)) {
            verify_fail(diags, NULL, "zbc load: invalid function name/file string offset");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
        fn->ret_type = (ZeusIrType)ret_ty;
        fn->is_defined = (fflags & 1u) != 0u;
        fn->is_static = (fflags & 2u) != 0u;
        fn->is_variadic = (fflags & 4u) != 0u;
        fn->is_constructor = (fflags & 8u) != 0u;
        fn->is_destructor = (fflags & 16u) != 0u;
        bool has_lines = (fflags & 32u) != 0u;
        bool has_traps = (fflags & 64u) != 0u;

        if (fn->param_count > ZBC_MAX_PARAMS ||
            (uint64_t)fn->param_count * 33u > (uint64_t)(fr.end - fr.pos)) {
            verify_fail(diags, fn->name, "zbc load: param_count exceeds limit or payload size");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }
        if (fn->param_count > 0u) {
            fn->param_types = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusIrType, fn->param_count);
            fn->param_abis = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusAbiType, fn->param_count);
            if (fn->param_types == NULL || fn->param_abis == NULL) {
                zeus_interp_free(&tmp);
                return ZEUS_ERR_OUT_OF_MEMORY;
            }
            for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                uint8_t pt = 0u;
                if (!rd_u8(&fr, &pt) || !valid_ir_type(pt) || !rd_abi_type(&fr, &fn->param_abis[pi])) {
                    verify_fail(diags, fn->name, "zbc load: malformed parameter metadata");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
                fn->param_types[pi] = (ZeusIrType)pt;
            }
        }
        if (!fn->is_defined) {
            if (fn->code_count != 0u || fn->const_u64_count != 0u || fn->ptr_pool_count != 0u ||
                fn->aux_u32_count != 0u || fn->call_count != 0u || fn->call_args_count != 0u ||
                fn->switch_count != 0u || fn->bb_count != 0u) {
                verify_fail(diags, fn->name, "zbc load: undefined function carries non-empty tables");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            continue;
        }

        /* Bound counts against remaining bytes BEFORE allocating to block OOM bombs */
        size_t rem = fr.end - fr.pos;
        uint64_t tmp_alloc_sz = 0u;
        if (fn->code_count == 0u || fn->code_count > ZBC_MAX_CODE_INSTS ||
            (uint64_t)fn->code_count * 16u > (uint64_t)rem ||
            (uint64_t)fn->const_u64_count * 8u > (uint64_t)rem ||
            (uint64_t)fn->ptr_pool_count * 28u > (uint64_t)rem ||
            (uint64_t)fn->aux_u32_count * 4u > (uint64_t)rem ||
            (uint64_t)fn->call_count * 64u > (uint64_t)rem ||
            (uint64_t)fn->call_args_count * 4u > (uint64_t)rem ||
            (uint64_t)fn->switch_count * 16u > (uint64_t)rem ||
            (uint64_t)fn->bb_count * 4u > (uint64_t)rem ||
            !zeus_mul_u64((uint64_t)fn->code_count, (uint64_t)sizeof(ZeusBcInst), &tmp_alloc_sz) ||
            tmp_alloc_sz > (uint64_t)SIZE_MAX ||
            !zeus_mul_u64((uint64_t)fn->ptr_pool_count, (uint64_t)sizeof(ZeusInterpPtrRef), &tmp_alloc_sz) ||
            tmp_alloc_sz > (uint64_t)SIZE_MAX ||
            !zeus_mul_u64((uint64_t)fn->call_count, (uint64_t)sizeof(ZeusBcCallSite), &tmp_alloc_sz) ||
            tmp_alloc_sz > (uint64_t)SIZE_MAX) {
            verify_fail(diags, fn->name, "zbc load: function section counts exceed payload size");
            zeus_interp_free(&tmp);
            return ZEUS_ERR_INVALID_ARG;
        }

        fn->code = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusBcInst, fn->code_count);
        if (fn->code == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
        for (uint32_t ci = 0u; ci < fn->code_count; ci++) {
            ZeusBcInst *ins = &fn->code[ci];
            if (!rd_u8(&fr, &ins->op) || !rd_u8(&fr, &ins->type) ||
                !rd_u8(&fr, &ins->cmp) || !rd_u8(&fr, &ins->flags) ||
                !rd_u32(&fr, &ins->dst) || !rd_u32(&fr, &ins->a) || !rd_u32(&fr, &ins->b)) {
                verify_fail(diags, fn->name, "zbc load: truncated bytecode stream");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
        }

        if (fn->const_u64_count > 0u) {
            fn->const_u64 = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, uint64_t, fn->const_u64_count);
            if (fn->const_u64 == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t ki = 0u; ki < fn->const_u64_count; ki++) {
                if (!rd_u64(&fr, &fn->const_u64[ki])) {
                    verify_fail(diags, fn->name, "zbc load: truncated const_u64 pool");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
            }
        }

        if (fn->ptr_pool_count > 0u) {
            fn->ptr_pool = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, void *, fn->ptr_pool_count);
            fn->ptr_refs = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusInterpPtrRef, fn->ptr_pool_count);
            if (fn->ptr_pool == NULL || fn->ptr_refs == NULL) {
                zeus_interp_free(&tmp);
                return ZEUS_ERR_OUT_OF_MEMORY;
            }
            for (uint32_t pi = 0u; pi < fn->ptr_pool_count; pi++) {
                if (!rd_ptr_ref(&fr, &tmp.arena, strtab, strtab_len, &fn->ptr_refs[pi]) ||
                    !resolve_loaded_ptr_ref(&tmp, &fn->ptr_refs[pi], host_sym_cb, host_sym_ud,
                                            &fn->ptr_pool[pi])) {
                    verify_fail(diags, fn->name, "zbc load: invalid ptr_pool entry");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
            }
        }

        if (fn->aux_u32_count > 0u) {
            fn->aux_u32 = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, uint32_t, fn->aux_u32_count);
            if (fn->aux_u32 == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t ai = 0u; ai < fn->aux_u32_count; ai++) {
                if (!rd_u32(&fr, &fn->aux_u32[ai])) {
                    verify_fail(diags, fn->name, "zbc load: truncated aux_u32 pool");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
            }
        }

        if (fn->call_count > 0u) {
            fn->calls = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusBcCallSite, fn->call_count);
            if (fn->calls == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t ci = 0u; ci < fn->call_count; ci++) {
                ZeusBcCallSite *cs = &fn->calls[ci];
                uint32_t dfi_u = 0u, sym_off = ZBC_STR_NONE;
                uint8_t cflags = 0u, crt = 0u;
                uint16_t cp16 = 0u;
                if (!rd_u32(&fr, &dfi_u) || !rd_u32(&fr, &sym_off) ||
                    !rd_u32(&fr, &cs->indirect_reg) || !rd_u32(&fr, &cs->ret_ptr_reg) ||
                    !rd_u32(&fr, &cs->arg_start) || !rd_u32(&fr, &cs->arg_count) ||
                    !rd_u32(&fr, &cs->fixed_arg_count) || !rd_u8(&fr, &cflags) ||
                    !rd_u8(&fr, &crt) || !rd_u16(&fr, &cp16) ||
                    !valid_ir_type(crt) || !rd_abi_type(&fr, &cs->ret_abi) ||
                    !rd_str_arena(&tmp.arena, strtab, strtab_len, sym_off, &cs->sym_name)) {
                    verify_fail(diags, fn->name, "zbc load: malformed call site");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
                cs->direct_fn_idx = (int32_t)dfi_u;
                cs->is_variadic = (cflags & 1u) != 0u;
                cs->sym_hash = (cs->sym_name != NULL) ? zeus_interp_fnv1a(cs->sym_name) : 0u;
                cs->ret_type = (ZeusIrType)crt;
                bool has_arg_abis = (cflags & 2u) != 0u;
                if (has_arg_abis && cs->arg_count > 0u) {
                    if (cs->arg_count > ZBC_MAX_CALL_ARGS ||
                        (uint64_t)cs->arg_count * 32u > (uint64_t)(fr.end - fr.pos)) {
                        verify_fail(diags, fn->name, "zbc load: call arg_abis count OOB");
                        zeus_interp_free(&tmp);
                        return ZEUS_ERR_INVALID_ARG;
                    }
                    cs->arg_abis = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusAbiType, cs->arg_count);
                    if (cs->arg_abis == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
                    for (uint32_t ak = 0u; ak < cs->arg_count; ak++) {
                        if (!rd_abi_type(&fr, &cs->arg_abis[ak])) {
                            verify_fail(diags, fn->name, "zbc load: malformed call arg ABI");
                            zeus_interp_free(&tmp);
                            return ZEUS_ERR_INVALID_ARG;
                        }
                    }
                }
            }
        }

        if (fn->call_args_count > 0u) {
            fn->call_args = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, uint32_t, fn->call_args_count);
            if (fn->call_args == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t ai = 0u; ai < fn->call_args_count; ai++) {
                if (!rd_u32(&fr, &fn->call_args[ai])) {
                    verify_fail(diags, fn->name, "zbc load: truncated call_args");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
            }
        }

        if (fn->switch_count > 0u) {
            fn->switches = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusBcSwitchTable, fn->switch_count);
            if (fn->switches == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t si = 0u; si < fn->switch_count; si++) {
                ZeusBcSwitchTable *st = &fn->switches[si];
                if (!rd_u64(&fr, &st->min_val) || !rd_u32(&fr, &st->count) ||
                    !rd_u32(&fr, &st->default_pc)) {
                    verify_fail(diags, fn->name, "zbc load: truncated switch table");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
                if (st->count > ZBC_MAX_SWITCH_CASES ||
                    (uint64_t)st->count * 4u > (uint64_t)(fr.end - fr.pos)) {
                    verify_fail(diags, fn->name, "zbc load: switch case count OOB");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
                if (st->count > 0u) {
                    st->target_pcs = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, uint32_t, st->count);
                    if (st->target_pcs == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
                    for (uint32_t ci = 0u; ci < st->count; ci++) {
                        if (!rd_u32(&fr, &st->target_pcs[ci])) {
                            verify_fail(diags, fn->name, "zbc load: truncated switch cases");
                            zeus_interp_free(&tmp);
                            return ZEUS_ERR_INVALID_ARG;
                        }
                    }
                }
            }
        }

        if (fn->bb_count > 0u) {
            fn->bb_pcs = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, uint32_t, fn->bb_count);
            if (fn->bb_pcs == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t bi = 0u; bi < fn->bb_count; bi++) {
                if (!rd_u32(&fr, &fn->bb_pcs[bi])) {
                    verify_fail(diags, fn->name, "zbc load: truncated bb_pcs");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
            }
        }

        if (has_lines) {
            if ((uint64_t)fn->code_count * 4u > (uint64_t)(fr.end - fr.pos)) {
                verify_fail(diags, fn->name, "zbc load: truncated debug line table");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            fn->code_lines = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, uint32_t, fn->code_count);
            if (fn->code_lines == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
            for (uint32_t ci = 0u; ci < fn->code_count; ci++) {
                if (!rd_u32(&fr, &fn->code_lines[ci])) {
                    verify_fail(diags, fn->name, "zbc load: truncated code_lines");
                    zeus_interp_free(&tmp);
                    return ZEUS_ERR_INVALID_ARG;
                }
            }
        }

        if (has_traps) {
            uint32_t tcnt = 0u;
            if (!rd_u32(&fr, &tcnt) || tcnt > ZBC_MAX_CODE_INSTS ||
                (uint64_t)tcnt * 16u > (uint64_t)(fr.end - fr.pos)) {
                verify_fail(diags, fn->name, "zbc load: truncated or oversized trap_info table");
                zeus_interp_free(&tmp);
                return ZEUS_ERR_INVALID_ARG;
            }
            if (tcnt > 0u) {
                fn->trap_infos = ZEUS_ARENA_NEW_ARRAY(&tmp.arena, ZeusBcTrapInfo, tcnt);
                if (fn->trap_infos == NULL) { zeus_interp_free(&tmp); return ZEUS_ERR_OUT_OF_MEMORY; }
                for (uint32_t ti = 0u; ti < tcnt; ti++) {
                    uint32_t tf_off = ZBC_STR_NONE, tr_off = ZBC_STR_NONE;
                    if (!rd_u32(&fr, &tf_off) || !rd_u32(&fr, &tr_off) ||
                        !rd_u32(&fr, &fn->trap_infos[ti].line) ||
                        !rd_u32(&fr, &fn->trap_infos[ti].col) ||
                        !rd_str_arena(&tmp.arena, strtab, strtab_len, tf_off, &fn->trap_infos[ti].filename) ||
                        !rd_str_arena(&tmp.arena, strtab, strtab_len, tr_off, &fn->trap_infos[ti].reason)) {
                        verify_fail(diags, fn->name, "zbc load: malformed trap_info entry");
                        zeus_interp_free(&tmp);
                        return ZEUS_ERR_INVALID_ARG;
                    }
                }
                fn->trap_info_count = tcnt;
            }
        }
    }

    if (fr.pos != fr.end) {
        verify_fail(diags, NULL, "zbc load: trailing bytes in FUNC section");
        zeus_interp_free(&tmp);
        return ZEUS_ERR_INVALID_ARG;
    }

    /* Mandatory zero-trust bytecode verification BEFORE committing to `im`! */
    if (!zeus_zbc_verify(&tmp, diags)) {
        zeus_interp_free(&tmp);
        return ZEUS_ERR_INVALID_ARG;
    }

    /* Atomic swap into `im` */
    zeus_interp_free(im);
    *im = tmp;
    return ZEUS_OK;
}
