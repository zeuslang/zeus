#ifndef ZEUS_IR_H
#define ZEUS_IR_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/target.h"
#include "frontend/ast.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define ZEUS_IR_NONE UINT32_MAX

typedef enum ZeusIrType {
    IR_VOID = 0,
    IR_I8,
    IR_I16,
    IR_I32,
    IR_I64,
    IR_F32,
    IR_F64,
    IR_PTR,
    IR_V16I8,
    IR_V8I16,
    IR_V4I32,
    IR_V2I64,
    IR_V4F32,
    IR_V2F64,
    IR_V32I8,
    IR_V16I16,
    IR_V8I32,
    IR_V4I64,
    IR_V8F32,
    IR_V4F64
} ZeusIrType;

typedef enum ZeusAbiClassKind {
    ABI_SCALAR = 0,
    ABI_STRUCT_REGS,     /* <= 16B non-HFA struct/union in 1-2 GP regs */
    ABI_STRUCT_HFA,      /* 1-4 floats/doubles/f128s in FP regs v0..v7 */
    ABI_STRUCT_INDIRECT, /* > 16B non-HFA struct/union via pointer / x8 */
    ABI_X87_F80          /* x86_64 SysV 80-bit x87 long double (stack arg, st(0) ret) */
} ZeusAbiClassKind;

typedef struct ZeusAbiType {
    uint8_t kind;         /* ZeusAbiClassKind */
    uint8_t scalar_ty;    /* ZeusIrType */
    uint8_t hfa_count;    /* 1..4 for ABI_STRUCT_HFA */
    bool hfa_is_f64;      /* true=double, false=float */
    bool hfa_is_f128;     /* true=128-bit IEEE quad (ARM64 Linux long double) */
    bool is_signed;       /* true for signed scalar integer types (for caller signext ABI) */
    uint8_t sysv_eb[2];   /* x86_64 SysV eightbyte classes: 0=none, 1=INTEGER, 2=SSE */
    uint8_t rv_fp_cnt;    /* RV64 LP64D: 0, 1, or 2 hardware-FP struct fields */
    uint8_t rv_int_cnt;   /* RV64 LP64D: 0 or 1 integer field paired with 1 FP field */
    uint8_t rv_fp_sz[2];  /* 4=float, 8=double */
    uint8_t rv_int_sz;    /* 1, 2, 4, or 8 */
    bool rv_int_signed;
    uint32_t rv_fp_off[2];
    uint32_t rv_int_off;
    uint32_t size;
    uint32_t align;
} ZeusAbiType;

typedef enum ZeusIrOp {
    IR_NOP = 0,
    IR_CONST_I,
    IR_CONST_F,
    IR_SYM_ADDR,
    IR_GLOBAL_ADDR,
    IR_TLS_ADDR,
    IR_BLOCK_ADDR,
    IR_ARG,
    IR_ALLOCA,
    IR_LOAD,
    IR_STORE,

    /* Integer ALU */
    IR_ADD,
    IR_SUB,
    IR_MUL,
    IR_UMULH,
    IR_SMULH,
    IR_SDIV,
    IR_UDIV,
    IR_SREM,
    IR_UREM,
    IR_AND,
    IR_OR,
    IR_XOR,
    IR_SHL,
    IR_LSHR,
    IR_ASHR,
    IR_ROTR,
    IR_NEG,
    IR_NOT,
    IR_CLZ,
    IR_CTZ,
    IR_BSWAP,
    IR_POPCNT,
    IR_FRAME_ADDR,
    IR_SRET_PTR,

    /* Floating-point ALU */
    IR_FADD,
    IR_FSUB,
    IR_FMUL,
    IR_FDIV,
    IR_FNEG,

    /* Comparisons */
    IR_ICMP,
    IR_FCMP,

    /* Conversions */
    IR_SEXT,
    IR_ZEXT,
    IR_TRUNC,
    IR_FEXT,
    IR_FTRUNC,
    IR_SITOFP,
    IR_UITOFP,
    IR_FPTOSI,
    IR_FPTOUI,
    IR_PTRTOINT,
    IR_INTTOPTR,

    /* Calls, SSA & Varargs */
    IR_PHI,
    IR_COPY,
    IR_SELECT,
    IR_CALL,
    IR_CAS,
    IR_ATOMIC_LOAD,
    IR_ATOMIC_STORE,
    IR_ATOMIC_RMW,
    IR_ATOMIC_LOAD16,
    IR_ATOMIC_STORE16,
    IR_ATOMIC_CAS16,
    IR_FENCE,
    IR_CPUID,
    IR_GS_LOAD,
    IR_DYN_ALLOCA,
    IR_VA_START,
    IR_VA_ARG,

    /* SIMD 128-bit vector ops (lowered to ARM64 NEON / x86_64 SSE2 / WASM SIMD128) */
    IR_VSPLAT,
    IR_VLOAD,
    IR_VSTORE,
    IR_VADD,
    IR_VSUB,
    IR_VMUL,
    IR_VFDIV,
    IR_VAND,
    IR_VOR,
    IR_VXOR,
    IR_VSMIN,
    IR_VSMAX,
    IR_VUMIN,
    IR_VUMAX,
    IR_VCMP,         /* lane-wise compare (cmp = IR_CMP_*), V4I32/V4F32 -> V4I32, V2I64/V2F64 -> V2I64 */
    IR_VSELECT,      /* (a=mask, b=true_vec, c=false_vec) -> bitwise select */
    IR_VMOVMASK,     /* a=vec(V4I32/V2I64) -> IR_I32 MSB bitmask (nonzero iff any MSB set) */
    IR_VPACK,        /* a=f64_lo, b=f64_hi -> IR_V2F64 {a, b} */
    IR_VSADDLP,      /* V4I32 -> V2I64: pairwise signed widening add */
    IR_VSMUL_SUM,    /* V4I32, V4I32 -> V2I64: 4x(s32*s32->s64) summed into 2x i64 lanes */
    IR_VREDUCE_ADD,
    IR_VREDUCE_AND,
    IR_VREDUCE_OR,
    IR_VREDUCE_XOR,
    IR_VREDUCE_SMIN,
    IR_VREDUCE_SMAX,
    IR_VREDUCE_UMIN,
    IR_VREDUCE_UMAX,
    IR_VBITCAST,     /* same-byte-size vector bitcast (16B<->16B or 32B<->32B) */
    IR_VSHUFFLE,     /* (a=table, b=indices, cmp=0:TBL/zero-if>=16, cmp=1:PSHUFB/zero-if-bit7) */
    IR_VEXT,         /* (a=lo_vec, b=hi_vec, imm_u64=byte_shift 0..15) -> byte extract */
    IR_VSHIFT,       /* (a=vec, imm_u64=shift_bits, cmp=0:SHL, 1:LSHR, 2:ASHR) */
    IR_CRC32,        /* (a=crc:i32, b=data:i32|i64, cmp=0..3:b/h/w/d, 4..7:cb/ch/cw/cd) -> i32 */
    IR_VAES,         /* (a=data:v16i8, b=key:v16i8|NONE, cmp=0:aese, 1:aesd, 2:aesmc, 3:aesimc) */
    IR_VSHA256,      /* (a, b, c|NONE : v4i32, cmp=0:h, 1:h2, 2:su0, 3:su1) */
    IR_VNEON,        /* ARM64 64-bit / widening / narrowing NEON op (cmp=ZeusIrVneonOp, imm_u64=elem/shift) */

    /* Terminators */
    IR_JMP,
    IR_BR,
    IR_SWITCH,
    IR_INDIRECT_BR,
    IR_RET,
    IR_UNREACHABLE,
    IR_TRAP
} ZeusIrOp;

typedef enum ZeusIrCmp {
    IR_CMP_EQ = 0,
    IR_CMP_NE,
    IR_CMP_SLT,
    IR_CMP_SLE,
    IR_CMP_SGT,
    IR_CMP_SGE,
    IR_CMP_ULT,
    IR_CMP_ULE,
    IR_CMP_UGT,
    IR_CMP_UGE
} ZeusIrCmp;

typedef enum ZeusIrMemOrder {
    IR_MO_RELAXED = 0,
    IR_MO_CONSUME = 1,
    IR_MO_ACQUIRE = 2,
    IR_MO_RELEASE = 3,
    IR_MO_ACQ_REL = 4,
    IR_MO_SEQ_CST = 5
} ZeusIrMemOrder;

typedef enum ZeusIrAtomicRmwOp {
    IR_RMW_XCHG = 0,
    IR_RMW_ADD = 1,
    IR_RMW_SUB = 2,
    IR_RMW_AND = 3,
    IR_RMW_OR = 4,
    IR_RMW_XOR = 5
} ZeusIrAtomicRmwOp;

/* Immutable per-call ABI metadata allocated in arena ONLY for IR_CALL (<3% of insts) */
typedef struct ZeusIrCallInfo {
    ZeusAbiType *arg_abis;     /* Optional per-arg ABI info (length = arg_count) */
    ZeusAbiType ret_abi;       /* ABI info for call return value */
    uint32_t fixed_arg_count;
    bool is_variadic;
} ZeusIrCallInfo;

typedef struct ZeusIrInst {
    uint8_t op;               /* ZeusIrOp */
    uint8_t type;             /* ZeusIrType */
    uint8_t cmp;              /* ZeusIrCmp */
    bool is_volatile;

    uint32_t id;
    uint32_t block_id;
    uint32_t prev_inst;
    uint32_t next_inst;

    uint32_t a;
    uint32_t b;
    union {
        uint32_t c;
        uint32_t call_ret_ptr; /* IR_CALL only: caller alloca receiving aggregate return, or ZEUS_IR_NONE */
    };
    uint32_t arg_start;
    uint32_t arg_count;

    union {
        struct {
            uint64_t imm_u64;
            double imm_f64;
        };
        ZeusStr sym;           /* IR_SYM_ADDR, IR_GLOBAL_ADDR, IR_CALL */
    };
    const ZeusIrCallInfo *call; /* Non-NULL only for IR_CALL */
} ZeusIrInst;

_Static_assert(sizeof(ZeusIrInst) == 64u, "ZeusIrInst must fit in a single 64-byte cache line");

typedef struct ZeusIrBlock {
    uint32_t id;
    uint32_t first_inst;
    uint32_t last_inst;
    ZeusStr addr_sym; /* Non-NULL if block address can be taken via &&label */
} ZeusIrBlock;

typedef struct ZeusIrTrapInfo {
    const char *reason;
    ZeusSourceLoc loc;
    bool reported;
} ZeusIrTrapInfo;

typedef struct ZeusIrDbgVar {
    ZeusStr name;
    const ZeusType *c_type;
    uint32_t decl_line;
    uint32_t alloca_id;
    uint32_t ssa_val;
    uint32_t param_idx;
    bool is_param;
} ZeusIrDbgVar;

typedef struct ZeusIrFunc {
    ZeusStr name;
    ZeusIrType ret_type;
    ZeusAbiType ret_abi;
    const ZeusType *c_ret_type; /* Optional AST return type when -g is active */
    ZeusIrType *param_types;
    ZeusAbiType *param_abis;
    uint32_t param_count;
    bool is_static;
    bool is_defined;
    bool is_variadic;
    bool is_weak;
    uint8_t visibility; /* 0 = unset, 1 = default, 2 = hidden */
    bool is_noinline;
    bool is_constructor;
    bool is_destructor;
    bool force_emit;
    uint32_t ctor_priority;
    uint32_t dtor_priority;
    ZeusStr wasm_export_name;
    ZeusStr wasm_import_module;
    ZeusStr wasm_import_name;
    bool has_indirect_br;
    bool has_dyn_alloca;
    const char *src_filename;
    uint32_t src_line;

    ZeusIrDbgVar *dbg_vars;
    uint32_t dbg_var_count;

    ZeusIrBlock *blocks;
    uint32_t block_count;
    uint32_t block_cap;

    ZeusIrInst *insts;
    uint32_t inst_count;
    uint32_t inst_cap;

    uint32_t *inst_lines; /* Optional side array (allocated only when -g is active) */
    uint32_t inst_lines_cap;

    ZeusIrTrapInfo *trap_infos; /* Optional Safe C trap metadata for -Wsafec-always-trap */
    uint32_t trap_info_count;
    uint32_t trap_info_cap;

    uint32_t *arg_pool;
    uint32_t arg_pool_count;
    uint32_t arg_pool_cap;

    struct ZeusIrFunc *next;
} ZeusIrFunc;

typedef struct ZeusIrDataReloc {
    uint64_t offset;
    ZeusStr sym;
    int64_t addend;
    struct ZeusIrDataReloc *next;
} ZeusIrDataReloc;

typedef struct ZeusIrData {
    ZeusStr name;
    const uint8_t *bytes; /* NULL for zero-initialized .bss */
    const ZeusType *c_type; /* Optional AST type for interpreter hot-reload & DAP */
    uint32_t len;
    uint32_t align;
    bool is_static;
    bool is_defined;
    bool is_rodata;
    bool is_weak;
    uint8_t visibility; /* 0 = unset, 1 = default, 2 = hidden */
    bool is_tls;
    bool heap_owned; /* true if allocated via malloc() by an opt pass (freed in zeus_ir_module_free) */
    ZeusIrDataReloc *relocs;
    struct ZeusIrData *next;
} ZeusIrData;

typedef struct ZeusIrModule {
    const ZeusTarget *target;
    ZeusInterner *interner;
    uint32_t target_features;
    bool emit_debug_info;
    bool safec_enabled;
    const char *src_filename;
    ZeusIrFunc *funcs;
    ZeusIrFunc *funcs_tail;
    uint32_t func_count;

    ZeusIrData *rodata;
    ZeusIrData *rodata_tail;
    uint32_t rodata_count;

    ZeusIrData *globals;
    ZeusIrData *globals_tail;
    uint32_t global_count;
    bool preserve_trap_info; /* Keep distinct Safe C IR_TRAP (file:line, reason) separate for interp */
    bool memset_ci_init;
    ZeusAbiType memset_arg_abis[3];
    ZeusIrCallInfo memset_call_info;
} ZeusIrModule;

static inline bool zeus_ir_op_is_terminator(ZeusIrOp op) {
    return op == IR_JMP || op == IR_BR || op == IR_SWITCH ||
           op == IR_INDIRECT_BR || op == IR_RET ||
           op == IR_UNREACHABLE || op == IR_TRAP;
}

static inline bool zeus_ir_op_is_atomic(ZeusIrOp op) {
    return op == IR_CAS || op == IR_ATOMIC_LOAD || op == IR_ATOMIC_STORE ||
           op == IR_ATOMIC_RMW || op == IR_ATOMIC_LOAD16 ||
           op == IR_ATOMIC_STORE16 || op == IR_ATOMIC_CAS16 || op == IR_FENCE ||
           op == IR_CPUID || op == IR_GS_LOAD;
}

static inline bool zeus_ir_op_is_sym_addr(ZeusIrOp op) {
    return op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR;
}

static inline bool zeus_ir_type_is_int(ZeusIrType ty) {
    return ty == IR_I8 || ty == IR_I16 || ty == IR_I32 || ty == IR_I64;
}

static inline bool zeus_ir_type_is_float(ZeusIrType ty) {
    return ty == IR_F32 || ty == IR_F64;
}

static inline bool zeus_ir_type_is_vec256(ZeusIrType ty) {
    return ty == IR_V32I8 || ty == IR_V16I16 || ty == IR_V8I32 || ty == IR_V4I64 ||
           ty == IR_V8F32 || ty == IR_V4F64;
}

static inline bool zeus_ir_type_is_vec128(ZeusIrType ty) {
    return ty == IR_V16I8 || ty == IR_V8I16 || ty == IR_V4I32 || ty == IR_V2I64 ||
           ty == IR_V4F32 || ty == IR_V2F64;
}

static inline bool zeus_ir_type_is_vec(ZeusIrType ty) {
    return zeus_ir_type_is_vec128(ty) || zeus_ir_type_is_vec256(ty);
}

typedef enum ZeusIrVneonOp {
    IR_VNEON_DUP64    = 0,  /* a=scalar, imm=eb(1,2,4,8) -> f64 */
    IR_VNEON_GET_LOW  = 1,  /* a=v128 -> f64 */
    IR_VNEON_GET_HIGH = 2,  /* a=v128 -> f64 */
    IR_VNEON_COMBINE  = 3,  /* a=f64(lo), b=f64(hi) -> v128 */
    IR_VNEON_SMLAL    = 4,  /* a=acc:v128, b=f64, c=f64, imm=src_eb(1,2,4) -> v128 */
    IR_VNEON_UMLAL    = 5,  /* a=acc:v128, b=f64, c=f64, imm=src_eb(1,2,4) -> v128 */
    IR_VNEON_SMULL    = 6,  /* a=f64, b=f64, imm=src_eb(1,2,4) -> v128 */
    IR_VNEON_UMULL    = 7,  /* a=f64, b=f64, imm=src_eb(1,2,4) -> v128 */
    IR_VNEON_XTN      = 8,  /* a=v128, imm=dst_eb(1,2,4) -> f64 */
    IR_VNEON_SQXTN    = 9,  /* a=v128, imm=dst_eb(1,2,4) -> f64 */
    IR_VNEON_UQXTN    = 10, /* a=v128, imm=dst_eb(1,2,4) -> f64 */
    IR_VNEON_SQXTUN   = 11, /* a=v128, imm=dst_eb(1,2,4) -> f64 */
    IR_VNEON_SSHLL    = 12, /* a=f64, imm=(src_eb<<8)|shift -> v128 */
    IR_VNEON_USHLL    = 13, /* a=f64, imm=(src_eb<<8)|shift -> v128 */
    IR_VNEON_SHRN     = 14, /* a=v128, imm=(dst_eb<<8)|shift -> f64 */
    IR_VNEON_SQRSHRUN = 15, /* a=v128, imm=(dst_eb<<8)|shift -> f64 */
    IR_VNEON_SDOT     = 16, /* a=acc:v4i32, b=v16i8, c=v16i8 -> v4i32 */
    IR_VNEON_UDOT     = 17, /* a=acc:v4i32, b=v16i8, c=v16i8 -> v4i32 */
    IR_VNEON_SDOT64   = 18, /* a=acc:f64, b=f64, c=f64 -> f64 */
    IR_VNEON_UDOT64   = 19, /* a=acc:f64, b=f64, c=f64 -> f64 */
    IR_VNEON_FSQRTQ   = 20, /* a=v4f32|v2f64 -> same */
    IR_VNEON_FMAXQ    = 21, /* a=v4f32|v2f64, b=same -> same */
    IR_VNEON_FCVTZS   = 22, /* a=v4f32, imm=is_unsigned -> v4i32 */
    IR_VNEON_SQADDQ   = 23, /* a=v128, b=v128, imm=(is_unsigned<<8)|eb -> v128 */
    IR_VNEON_FRINTP64 = 24, /* a=f64 (float32x2_t) -> f64 */
    IR_VNEON_FRINTPQ  = 25, /* a=v4f32|v2f64 -> same */
    IR_VNEON_SSHL64   = 26, /* a=f64, b=f64, imm=is_unsigned -> f64 */
    IR_VNEON_RSHRN    = 27, /* a=v128, imm=(dst_eb<<8)|shift -> f64 */
    IR_VNEON_FCVTL_F32_F16     = 28, /* a=f64|v128 -> v4f32 (fcvtl.4s vd, vn.4h) */
    IR_VNEON_FCVTL2_F32_F16    = 29, /* a=v128 -> v4f32 (fcvtl2.4s vd, vn.8h) */
    IR_VNEON_FCVTN_F16_F32     = 30, /* a=v4f32 -> f64 (fcvtn.4h vd, vn.4s) */
    IR_VNEON_FCVTN2_F16_F32    = 31, /* a=f64(lo), b=v4f32(hi) -> v8i16 (fcvtn2.8h vd, vn.4s) */
    IR_VNEON_F16_BINOP         = 32, /* a,b: v8i16|f64, imm=0:fadd,1:fsub,2:fmul,3:fdiv,4:fmax,5:fmin */
    IR_VNEON_F16_FMA           = 33, /* a=acc,b,c: v8i16|f64, imm=0:fmla,1:fmls */
    IR_VNEON_F16_UNOP          = 34, /* a: v8i16|f64, imm=0:fneg,1:fabs,2:fsqrt */
    IR_VNEON_SCALAR_F16_TO_F32 = 35, /* a=i16 (f16 bits) -> f32 */
    IR_VNEON_SCALAR_F32_TO_F16 = 36, /* a=f32 -> i16 (f16 bits) */
    IR_VNEON_GET_LANE          = 37  /* a=v128|f64, imm=lane -> scalar lane */
} ZeusIrVneonOp;

static inline uint32_t zeus_ir_type_bits(ZeusIrType ty, const ZeusTarget *target) {
    switch (ty) {
        case IR_I8: return 8u;
        case IR_I16: return 16u;
        case IR_I32:
        case IR_F32: return 32u;
        case IR_I64:
        case IR_F64: return 64u;
        case IR_PTR: return target != NULL ? (uint32_t)target->ptr_size * 8u : 64u;
        case IR_V16I8:
        case IR_V8I16:
        case IR_V4I32:
        case IR_V2I64:
        case IR_V4F32:
        case IR_V2F64: return 128u;
        case IR_V32I8:
        case IR_V16I16:
        case IR_V8I32:
        case IR_V4I64:
        case IR_V8F32:
        case IR_V4F64: return 256u;
        default: return 0u;
    }
}

ZeusAbiType zeus_classify_abi_type(const ZeusType *ty, const ZeusTarget *target);

/* IR mutation helpers (used by builder and optimizer passes) */
uint32_t zeus_ir_new_block(ZeusIrFunc *fn);
ZeusIrInst *zeus_ir_alloc_inst(ZeusIrFunc *fn, ZeusIrOp op, ZeusIrType ty);
void zeus_ir_append_inst(ZeusIrFunc *fn, uint32_t bb_id, uint32_t inst_id);
void zeus_ir_prepend_inst(ZeusIrFunc *fn, uint32_t bb_id, uint32_t inst_id);
void zeus_ir_insert_before(ZeusIrFunc *fn, uint32_t target_inst_id, uint32_t new_inst_id);
void zeus_ir_unlink_inst(ZeusIrFunc *fn, uint32_t inst_id);
uint32_t zeus_ir_alloc_arg_pool(ZeusIrFunc *fn, uint32_t count);

bool zeus_ir_build(const ZeusProgram *prog, const ZeusTarget *target,
                  ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                  ZeusIrModule *out_mod);
bool zeus_ir_build_ex(const ZeusProgram *prog, const ZeusTarget *target,
                     ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                     bool emit_debug_info, ZeusIrModule *out_mod);
bool zeus_ir_build_safec(const ZeusProgram *prog, const ZeusTarget *target,
                        ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                        bool emit_debug_info, uint32_t safec_flags,
                        ZeusIrModule *out_mod);
bool zeus_ir_build_full(const ZeusProgram *prog, const ZeusTarget *target,
                       ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                       bool emit_debug_info, uint32_t safec_flags, uint32_t ubsan_flags,
                       ZeusIrModule *out_mod);
bool zeus_ir_build_ext(const ZeusProgram *prog, const ZeusTarget *target,
                      ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                      bool emit_debug_info, uint32_t safec_flags, uint32_t ubsan_flags,
                      const ZeusSafeCContractTable *user_contracts, bool instrument_functions,
                      ZeusIrModule *out_mod);
void zeus_ir_module_free(ZeusIrModule *mod);

/* Per-function streaming IR builder for -O0: reuses a single ZeusIrFunc and scratch arena
 * across all functions in a translation unit (O(largest_func) peak memory). */
typedef struct ZeusIrStream {
    const ZeusTarget *target;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    ZeusIrModule mod;
    ZeusIrFunc func;
    ZeusArena scratch;
    uint32_t clit_counter;
    bool emitted_atomic_locks;
} ZeusIrStream;

void zeus_ir_stream_init(ZeusIrStream *st, const ZeusTarget *target,
                        ZeusInterner *interner, ZeusDiagList *diags);
void zeus_ir_stream_free(ZeusIrStream *st);
bool zeus_ir_stream_lower_func(ZeusIrStream *st, const ZeusFunc *ast_fn,
                              const ZeusGlobal *local_globals,
                              const ZeusIrFunc **out_fn,
                              const ZeusIrData **out_globals,
                              const ZeusIrData **out_rodata);
bool zeus_ir_stream_lower_globals(ZeusIrStream *st, const ZeusGlobal *globals,
                                 const ZeusIrData **out_globals,
                                 const ZeusIrData **out_rodata);

/* Per-function streaming AST -> ZeusIrModule builder for -O1/-O2:
 * lowers each function body into ZeusIrModule immediately while parser recycles FuncAstArena. */
typedef struct ZeusIrModStream {
    const ZeusTarget *target;
    ZeusArena *arena;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    ZeusIrModule *mod;
    bool emit_debug_info;
    uint32_t clit_counter;
    bool emitted_atomic_locks;
    bool had_error;
} ZeusIrModStream;

void zeus_ir_mod_stream_init(ZeusIrModStream *st, const ZeusTarget *target, ZeusArena *arena,
                            ZeusInterner *interner, ZeusDiagList *diags,
                            bool emit_debug_info, ZeusIrModule *out_mod);
bool zeus_ir_mod_stream_lower_func(ZeusIrModStream *st, const ZeusFunc *ast_fn,
                                  const ZeusGlobal *local_globals);
bool zeus_ir_mod_stream_lower_globals(ZeusIrModStream *st, const ZeusGlobal *globals);
bool zeus_ir_mod_stream_finish(ZeusIrModStream *st, const ZeusProgram *prog);

bool zeus_ir_verify_func(const ZeusIrFunc *fn, ZeusDiagList *diags);
bool zeus_ir_verify(const ZeusIrModule *mod, ZeusDiagList *diags);
void zeus_ir_dump_func(const ZeusIrFunc *fn, FILE *out);
void zeus_ir_dump(const ZeusIrModule *mod, FILE *out);
bool zeus_ir_eval_const_cond(const ZeusIrFunc *fn, const ZeusTarget *target,
                             uint32_t id, uint64_t *out);
void zeus_ir_check_always_traps(ZeusIrModule *mod, ZeusDiagList *diags);

const char *zeus_ir_type_name(ZeusIrType ty);
const char *zeus_ir_op_name(ZeusIrOp op);
const char *zeus_ir_cmp_name(ZeusIrCmp cmp);

#endif /* ZEUS_IR_H */
