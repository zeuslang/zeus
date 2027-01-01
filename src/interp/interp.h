#ifndef ZEUS_INTERP_H
#define ZEUS_INTERP_H

#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "ir/ir.h"
#include "zeus.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 16-byte uniform VM register holding any scalar or 128-bit SIMD vector */
typedef union ZeusVmReg {
    uint64_t u64[2];
    int64_t i64[2];
    uint32_t u32[4];
    int32_t i32[4];
    uint16_t u16[8];
    int16_t i16[8];
    uint8_t u8[16];
    int8_t i8[16];
    float f32[4];
    double f64[2];
    void *ptr;
} ZeusVmReg;

_Static_assert(sizeof(ZeusVmReg) == 16u, "ZeusVmReg must be 16 bytes");

/* Flat 3-address register bytecode opcodes */
typedef enum ZeusBcOp {
    BC_NOP = 0,
    BC_MOV,           /* dst = reg[a] (full 16 bytes) */
    BC_CONST_U64,     /* dst.u64[0] = const_pool[a] */
    BC_CONST_F64,     /* dst.f64[0] = const_f64_pool[a] (or f32 if type==IR_F32) */
    BC_ADDR_PTR,      /* dst.ptr = ptr_pool[a] */
    BC_ALLOCA,        /* dst.ptr = frame_sp + a (fixed frame offset) */
    BC_DYN_ALLOCA,    /* dst.ptr = dyn_alloca(reg[a].u64[0]) */
    BC_ARG_SCALAR,    /* dst = incoming arg[a] */
    BC_ARG_AGG,       /* memcpy(reg[b].ptr, incoming arg[a].ptr, flags_or_const) */
    BC_FRAME_ADDR,    /* dst.ptr = frame_sp */

    BC_LOAD,          /* dst = *(type*)reg[a].ptr */
    BC_STORE,         /* *(type*)reg[a].ptr = reg[b] */

    /* Integer ALU */
    BC_ADD,
    BC_SUB,
    BC_MUL,
    BC_SDIV,
    BC_UDIV,
    BC_SREM,
    BC_UREM,
    BC_AND,
    BC_OR,
    BC_XOR,
    BC_SHL,
    BC_LSHR,
    BC_ASHR,
    BC_ROTR,
    BC_NEG,
    BC_NOT,
    BC_CLZ,
    BC_CTZ,
    BC_BSWAP,
    BC_POPCNT,

    /* Floating-point ALU */
    BC_FADD,
    BC_FSUB,
    BC_FMUL,
    BC_FDIV,
    BC_FNEG,

    /* Comparisons */
    BC_ICMP,          /* dst.u64[0] = icmp(cmp, type, reg[a], reg[b]) */
    BC_FCMP,          /* dst.u64[0] = fcmp(cmp, type, reg[a], reg[b]) */

    /* Conversions */
    BC_SEXT,
    BC_ZEXT,
    BC_TRUNC,
    BC_FEXT,
    BC_FTRUNC,
    BC_SITOFP,
    BC_UITOFP,
    BC_FPTOSI,
    BC_FPTOUI,
    BC_PTRTOINT,
    BC_INTTOPTR,

    /* Select, Calls, Varargs, Atomics */
    BC_SELECT,        /* dst = reg[a].u64[0] ? reg[b] : reg[c] (uses aux_pool[b] -> {b_reg, c_reg}) */
    BC_CALL,          /* call_sites[a]; dst = result */
    BC_VA_START,      /* *(void**)reg[a].ptr = frame_va_ptr */
    BC_VA_ARG,        /* dst = va_arg(reg[a].ptr, const_pool[b]) */

    BC_CAS,
    BC_ATOMIC_LOAD,
    BC_ATOMIC_STORE,
    BC_ATOMIC_RMW,
    BC_ATOMIC_LOAD16,
    BC_ATOMIC_STORE16,
    BC_ATOMIC_CAS16,
    BC_FENCE,

    /* SIMD 128-bit */
    BC_VSPLAT,
    BC_VLOAD,         /* dst = *(16B*)(reg[a].ptr + (int64_t)const_pool[b]) */
    BC_VSTORE,        /* *(16B*)(reg[a].ptr + (int64_t)const_pool[b]) = reg[dst] */
    BC_VADD,
    BC_VSUB,
    BC_VMUL,
    BC_VFDIV,
    BC_VAND,
    BC_VOR,
    BC_VXOR,
    BC_VSMIN,
    BC_VSMAX,
    BC_VUMIN,
    BC_VUMAX,
    BC_VCMP,          /* flags = src_vty, cmp = ZeusIrCmp */
    BC_VSELECT,       /* dst = (reg[a] & reg[b]) | (~reg[a] & reg[c]) via aux_pool[b] */
    BC_VMOVMASK,      /* flags = src_vty */
    BC_VPACK,         /* dst.f64[0] = reg[a].f64[0], dst.f64[1] = reg[b].f64[0] */
    BC_VSADDLP,
    BC_VSMUL_SUM,
    BC_VREDUCE_ADD,
    BC_VREDUCE_AND,
    BC_VREDUCE_OR,
    BC_VREDUCE_XOR,
    BC_VREDUCE_SMIN,
    BC_VREDUCE_SMAX,
    BC_VREDUCE_UMIN,
    BC_VREDUCE_UMAX,
    BC_VBITCAST,
    BC_VSHUFFLE,
    BC_VEXT,
    BC_VSHIFT,
    BC_CRC32,         /* dst.u32 = crc32(a.u32, b.u32|u64, cmp=0..7) */

    /* Control Flow & Traps */
    BC_JMP,           /* pc = a */
    BC_BR,            /* pc = reg[dst].u64[0] ? a : b */
    BC_BR_ICMP64,     /* if (icmp64(cmp, reg[a], reg[b])) pc = dst */
    BC_BR_ICMP32,     /* if (icmp32(cmp, reg[a], reg[b])) pc = dst */
    BC_FOR_STEP64,    /* reg[a] += (int8_t)flags; if (icmp64(cmp, reg[a], reg[b])) pc = dst */
    BC_FOR_STEP32,    /* reg[a] += (int8_t)flags; if (icmp32(cmp, reg[a], reg[b])) pc = dst */
    BC_FOR_SLT64,
    BC_FOR_SLE64,
    BC_FOR_SLT32,
    BC_FOR_SLE32,
    BC_SWITCH,        /* switch_tables[a] on reg[dst] */
    BC_INDIRECT_BR,   /* indirect_br on reg[dst].ptr */
    BC_RET,           /* return reg[a] (or void if dst == 0, agg if flags != 0) */
    BC_TRAP,          /* clean ZEUS_ERR_TRAP without aborting host */
    BC_UNREACHABLE,
    BC_DEBUG_LINE,    /* debug hook stop-point (emitted ONLY when emit_debug_info is true) */

    /* Specialized fast-path scalar ops (zero mask/type switch in hot loops) */
    BC_MOV64,         /* dst.u64[0] = reg[a].u64[0] */
    BC_LOAD8,
    BC_LOAD16,
    BC_LOAD32,
    BC_LOAD64,
    BC_LOAD_PTR,
    BC_STORE8,
    BC_STORE16,
    BC_STORE32,
    BC_STORE64,
    BC_STORE_PTR,
    BC_ADD64,
    BC_SUB64,
    BC_MUL64,
    BC_UMULH64,
    BC_SMULH64,
    BC_AND64,
    BC_OR64,
    BC_XOR64,
    BC_SHL64,
    BC_LSHR64,
    BC_ASHR64,
    BC_ADD64_IMM,     /* dst.u64[0] = reg[a].u64[0] + (uint64_t)(int64_t)(int32_t)b */
    BC_MUL64_IMM,     /* dst.u64[0] = reg[a].u64[0] * (uint64_t)(int64_t)(int32_t)b */
    BC_AND64_IMM,
    BC_XOR64_IMM,
    BC_SHL64_IMM,
    BC_LSHR64_IMM,
    BC_ASHR64_IMM,
    BC_ADD32,
    BC_SUB32,
    BC_MUL32,
    BC_AND32,
    BC_OR32,
    BC_XOR32,
    BC_SHL32,
    BC_LSHR32,
    BC_ASHR32,
    BC_ADD32_IMM,
    BC_MUL32_IMM,
    BC_SHL32_IMM,
    BC_LSHR32_IMM,
    BC_ASHR32_IMM,
    BC_OP_COUNT
} ZeusBcOp;

typedef struct ZeusBcInst {
    uint8_t op;    /* ZeusBcOp */
    uint8_t type;  /* ZeusIrType (result or operand width) */
    uint8_t cmp;   /* ZeusIrCmp / ZeusIrAtomicRmwOp / ZeusIrMemOrder */
    uint8_t flags; /* Auxiliary small flags (e.g. src_type or is_agg) */
    uint32_t dst;
    uint32_t a;
    uint32_t b;
} ZeusBcInst;

_Static_assert(sizeof(ZeusBcInst) == 16u, "ZeusBcInst must be 16 bytes");

typedef struct ZeusBcCallSite {
    int32_t direct_fn_idx;   /* >= 0 for direct interpreted func, -1 for host/indirect */
    const char *sym_name;    /* Non-NULL for direct symbol call (host or unresolved) */
    uint32_t sym_hash;       /* Precomputed FNV-1a 32-bit hash of sym_name (0 if NULL) */
    uint32_t indirect_reg;   /* Register holding fn ptr when indirect */
    uint32_t ret_ptr_reg;    /* Caller alloca reg for aggregate return, or UINT32_MAX */
    uint32_t arg_start;      /* Offset into fn->call_args[] */
    uint32_t arg_count;
    uint32_t fixed_arg_count;
    bool is_variadic;
    ZeusIrType ret_type;
    ZeusAbiType ret_abi;
    ZeusAbiType *arg_abis;    /* Length = arg_count (in mod->arena) */
} ZeusBcCallSite;

typedef struct ZeusBcSwitchTable {
    uint64_t min_val;
    uint32_t count;
    uint32_t default_pc;
    uint32_t *target_pcs; /* Length = count (in mod->arena) */
} ZeusBcSwitchTable;

typedef struct ZeusBcTrapInfo {
    const char *filename;
    const char *reason;
    uint32_t line;
    uint32_t col;
} ZeusBcTrapInfo;

typedef struct ZeusInterpDbgVar {
    const char *name;
    const ZeusType *c_type; /* Deep-cloned immutable type descriptor in im->arena */
    uint32_t decl_line;
    uint32_t frame_off;    /* Byte offset inside frame_sp, or UINT32_MAX if SSA reg */
    uint32_t reg_idx;      /* VM register index if frame_off == UINT32_MAX */
    bool is_param;
} ZeusInterpDbgVar;

typedef enum ZeusInterpDebugEvent {
    ZEUS_DBG_EV_LINE = 0,
    ZEUS_DBG_EV_TRAP = 1,
    ZEUS_DBG_EV_LIMIT = 2
} ZeusInterpDebugEvent;

typedef enum ZeusInterpDebugAction {
    ZEUS_DBG_ACT_CONTINUE = 0,
    ZEUS_DBG_ACT_TERMINATE = 1
} ZeusInterpDebugAction;

typedef struct ZeusInterpDebugFrame {
    uint32_t func_idx;
    const char *func_name;
    const char *src_file;
    uint32_t line;
    uint32_t pc;
    const uint8_t *frame_sp;
    const ZeusVmReg *regs;
} ZeusInterpDebugFrame;

typedef struct ZeusInterpModule ZeusInterpModule;

typedef ZeusInterpDebugAction (*ZeusInterpDebugHook)(
    ZeusInterpModule *im, ZeusInterpDebugEvent ev,
    const char *trap_msg,
    const ZeusInterpDebugFrame *frames, uint32_t frame_count,
    void *userdata);

typedef enum ZeusInterpPtrKind {
    ZEUS_PTR_NULL   = 0,
    ZEUS_PTR_RODATA = 1,
    ZEUS_PTR_DATA   = 2,
    ZEUS_PTR_TLS    = 3,
    ZEUS_PTR_FUNC   = 4,
    ZEUS_PTR_BB     = 5,
    ZEUS_PTR_EXT    = 6
} ZeusInterpPtrKind;

typedef struct ZeusInterpPtrRef {
    uint8_t kind;        /* ZeusInterpPtrKind */
    uint32_t target_idx; /* func_idx or bb_idx for FUNC/BB */
    uint64_t offset;     /* byte offset for RODATA/DATA/TLS */
    int64_t addend;      /* signed addend */
    const char *sym_name;/* external symbol name for ZEUS_PTR_EXT */
} ZeusInterpPtrRef;

typedef struct ZeusInterpDataReloc {
    uint8_t section;     /* 0=rodata, 1=data, 2=tls */
    uint64_t offset;     /* byte offset within section */
    ZeusInterpPtrRef ref; /* target reference */
} ZeusInterpDataReloc;

typedef struct ZeusInterpFunc {
    const char *name;
    ZeusIrType ret_type;
    ZeusAbiType ret_abi;
    ZeusIrType *param_types;
    ZeusAbiType *param_abis;
    uint32_t param_count;
    bool is_defined;
    bool is_static;
    bool is_variadic;
    bool is_constructor;
    bool is_destructor;
    uint32_t ctor_priority;
    uint32_t dtor_priority;

    uint32_t reg_count;     /* Number of virtual registers (last reg is scratch) */
    uint32_t frame_size;    /* Fixed alloca byte frame size (frame_align aligned) */
    uint32_t frame_align;   /* Max alloca alignment in function (>= 16) */

    ZeusBcInst *code;
    uint32_t code_count;
    void *threaded_code;    /* Optional lazy direct-threaded cache (ZEUS_INTERP_THREADED) */

    uint64_t *const_u64;
    uint32_t const_u64_count;

    void **ptr_pool;
    ZeusInterpPtrRef *ptr_refs;
    uint32_t ptr_pool_count;

    uint32_t *aux_u32;      /* For 3-operand ops (SELECT, CAS, ATOMIC_CAS16, etc.) */
    uint32_t aux_u32_count;

    ZeusBcCallSite *calls;
    uint32_t call_count;
    uint32_t *call_args;    /* Flat reg indices for all call sites */
    uint32_t call_args_count;

    ZeusBcSwitchTable *switches;
    uint32_t switch_count;

    /* Block address lookup for computed goto (IR_BLOCK_ADDR / IR_INDIRECT_BR) */
    uint32_t bb_tag_base;
    uint32_t bb_count;
    uint32_t *bb_pcs;       /* bb_id -> bytecode pc */

    /* Optional Safe C / runtime trap location & reason table (indexed by BC_TRAP cmp==1 a) */
    ZeusBcTrapInfo *trap_infos;
    uint32_t trap_info_count;

    /* Optional source debug metadata (populated ONLY when emit_debug_info is true) */
    const char *src_file;
    uint32_t src_line;
    uint32_t *code_lines;       /* Parallel to code[] (length = code_count), NULL when !debug */
    ZeusInterpDbgVar *dbg_vars;  /* Local variables & parameters (in im->arena) */
    uint32_t dbg_var_count;
} ZeusInterpFunc;

typedef struct ZeusInterpHostEntry {
    const char *name;
    ZeusInterpHostFn fn;
    void *userdata;
    struct ZeusInterpHostEntry *next;
} ZeusInterpHostEntry;

typedef struct ZeusVmHostSlot {
    const char *name;
    uint32_t hash;
    ZeusVmHostFn fn;
    void *userdata;
} ZeusVmHostSlot;

typedef struct ZeusVmHostTable {
    ZeusVmHostSlot *slots; /* Power-of-2 open-addressed table (name == NULL => empty) */
    size_t count;
    size_t cap;
} ZeusVmHostTable;

static inline uint32_t zeus_interp_fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != 0u; p++) {
            h ^= (uint32_t)(*p);
            h *= 16777619u;
        }
    }
    return h != 0u ? h : 1u;
}

typedef struct ZeusInterpAlloc {
    void *ptr;
    size_t size;
    size_t charge; /* Charged bytes toward heap_limit (min 32B for 0-byte allocs) */
} ZeusInterpAlloc;

typedef struct ZeusInterpRodataSpan {
    size_t off;
    size_t len;
} ZeusInterpRodataSpan;

typedef struct ZeusInterpJmpEntry {
    uint64_t handle;
    const ZeusInterpCoro *coro;
    uint32_t frame_idx;
    uint64_t frame_id;
    uint32_t func_idx;
    uint32_t resume_pc;
    uint32_t dst_reg;
    size_t stack_top;
    size_t reg_top;
    size_t va_top;
    uint32_t va_span_count;
} ZeusInterpJmpEntry;

typedef struct ZeusInterpVaSpan {
    const uint8_t *base;
    const uint8_t *end;
} ZeusInterpVaSpan;

typedef struct ZeusInterpHostRegion {
    uintptr_t base;
    size_t len;
    bool writable;
} ZeusInterpHostRegion;

typedef struct ZeusInterpSymAddr {
    const char *name;
    void *addr;
    bool is_func;
    uint32_t func_idx;
} ZeusInterpSymAddr;

typedef struct ZeusInterpGlobalDesc {
    const char *name;
    void *addr;
    size_t size;
    bool is_tls;
    const ZeusType *c_type; /* Deep-cloned immutable type descriptor in im->arena */
} ZeusInterpGlobalDesc;

typedef struct ZeusInterpModule {
    ZeusArena arena;
    const ZeusTarget *target;

    ZeusInterpFunc *funcs;
    uint32_t func_count;

    /* Contiguous real host-memory sections for rodata, data/bss, tls (64B aligned) */
    uint8_t *rodata_raw;
    uint8_t *rodata_mem;
    size_t rodata_size;
    uint8_t *data_raw;
    uint8_t *data_mem;
    size_t data_size;
    uint8_t *tls_raw;
    uint8_t *tls_mem;
    size_t tls_size;

    /* Unique per-context tag arrays for function pointers and block labels */
    uint8_t *fn_tags;
    uint8_t *bb_tags;
    uint32_t total_bb_tags;

    /* Flat symbol table for lookups (globals, rodata, tls, functions) */
    ZeusInterpSymAddr *syms;
    uint32_t sym_count;
    uint32_t sym_cap;

    /* Global variable descriptors with immutable ZeusType metadata (hot-reload & DAP) */
    ZeusInterpGlobalDesc *globals;
    uint32_t global_count;
    uint32_t global_cap;

    /* Retained rodata strings/blobs copied across hot-reloads (freed in zeus_interp_free) */
    ZeusInterpAlloc *retained_rodata;
    size_t retained_rodata_count;
    size_t retained_rodata_cap;

    /* Per-object rodata spans (in im->arena) for exact hot-reload retention */
    ZeusInterpRodataSpan *rodata_spans;
    uint32_t rodata_span_count;

    /* Data/rodata/tls relocation records (in im->arena) for .zbc serialization */
    ZeusInterpDataReloc *data_relocs;
    uint32_t data_reloc_count;

    /* VM-private setjmp handle table & active variadic arg spans (never trusted from guest mem) */
    ZeusInterpJmpEntry *jmp_entries;
    uint32_t jmp_count;
    uint32_t jmp_cap;
    uint64_t next_jmp_handle;
    uint64_t next_frame_id;

    ZeusInterpVaSpan *va_spans;
    uint32_t va_span_count;
    uint32_t va_span_cap;

    /* Lazy-allocated execution buffers (zero global state; freed in zeus_interp_free) */
    uint8_t *stack_raw;
    uint8_t *stack_mem;
    size_t stack_cap;
    size_t stack_top;
    ZeusVmReg *reg_mem;
    size_t reg_cap;
    size_t reg_top;
    uint8_t *va_mem;
    size_t va_cap;
    size_t va_top;
    void *frame_mem;
    uint32_t frame_cap;
    uint32_t frame_top;

    /* Execution gas / step tracking, configurable VM limits & sandbox policy */
    uint64_t step_limit;
    uint64_t steps_executed;
    uint64_t mod_step_limit;
    uint64_t mod_steps_executed;
    bool using_coro_step_budget;
    uint32_t sandbox_flags;
    bool safec_enabled;
    bool ubsan_enabled;
    size_t heap_limit;
    size_t guest_heap_used;
    size_t stack_limit;
    uint32_t reg_limit;
    uint32_t call_depth_limit;

    /* Host-registered valid memory regions (owned by ZeusContext) */
    const ZeusInterpHostRegion *host_regions;
    size_t host_region_count;

    /* Optional async-interrupt flag & stdout capture buffer (REPL / embedder) */
    const volatile int *interrupt_flag;
    ZeusBuf *stdout_capture;

    /* Dynamic atexit callbacks registered during interpreted execution */
    uint32_t *atexit_fns;
    uint32_t atexit_count;
    uint32_t atexit_cap;

    /* Guest heap allocations tracked for zero-leak sandbox cleanup & heap cap */
    ZeusInterpAlloc *guest_allocs;
    size_t guest_alloc_count;
    size_t guest_alloc_cap;

    /* Guest FILE* handles opened via fopen (validated under sandbox & closed in zeus_interp_free) */
    FILE **guest_files;
    size_t guest_file_count;
    size_t guest_file_cap;

    /* Back-pointer to owning ZeusContext / ZeusVmInstance (for host callbacks & diagnostics) */
    ZeusContext *owner_ctx;
    const ZeusInterpHostEntry *host_fns;
    ZeusVmInstance *owner_vm_inst;
    const ZeusVmHostTable *vm_host_tab;   /* Per-instance O(1) host overrides (checked first) */
    const ZeusVmHostTable *prog_host_tab; /* Shared read-only ZeusVmProgram O(1) host table */
    ZeusDiagList *diags;

    /* Shared immutable ZeusVmProgram backing (true for ZeusVmInstance; false for ZeusContext) */
    bool shared_program;
    bool owns_rodata;
    void ***inst_ptr_pools; /* Optional per-instance ptr_pool overrides [func_count] */
    void **inst_ptr_slab;   /* Contiguous backing slab for inst_ptr_pools */

    /* Cooperative coroutines attached to this module */
    ZeusInterpCoro *active_coro;
    ZeusInterpCoro *coros_head;

    /* Optional bytecode debugger hook (zero overhead when debug_active is false) */
    bool debug_active;
    ZeusInterpDebugHook debug_hook;
    void *debug_ud;

    /* Optional lightweight function enter/exit profiler trace hook (0 overhead when NULL) */
    ZeusVmTraceFn trace_cb;
    void *trace_ud;
    char last_ubsan_msg[256];
} ZeusInterpModule;

/* Host symbol address resolver callback (for data relocs & IR_SYM_ADDR) */
typedef void *(*ZeusInterpHostSymFn)(const char *name, void *userdata);

void zeus_interp_init(ZeusInterpModule *im);
void zeus_interp_free(ZeusInterpModule *im);
bool zeus_interp_prebuild_threaded(ZeusInterpModule *im);

bool zeus_interp_lower_module(ZeusInterpModule *im, const ZeusIrModule *ir,
                             ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                             ZeusDiagList *diags);

int32_t zeus_interp_find_func(const ZeusInterpModule *im, const char *name);
int32_t zeus_interp_func_from_tag(const ZeusInterpModule *im, const void *ptr);

ZeusStatus zeus_interp_exec_func(ZeusInterpModule *im, uint32_t func_idx,
                               const ZeusVal *args, size_t arg_count, ZeusVal *out_ret);
ZeusStatus zeus_interp_exec_func_raw(ZeusInterpModule *im, uint32_t func_idx,
                                   const ZeusVmReg *args, uint32_t arg_count,
                                   void *ret_agg_ptr, const uint8_t *va_buf, size_t va_len,
                                   ZeusVmReg *out_ret);
ZeusStatus zeus_interp_exec_ctors(ZeusInterpModule *im);
ZeusStatus zeus_interp_exec_dtors(ZeusInterpModule *im);

/* Host FFI & static AOT trampoline slot pool (zero runtime codegen) */
void *zeus_interp_ffi_lookup_data_sym(const char *name);
ZeusStatus zeus_interp_ffi_call(ZeusInterpModule *im, const char *sym_name,
                              const ZeusBcCallSite *cs, const ZeusVmReg *args,
                              void *ret_agg_ptr, ZeusVmReg *out_ret);

/* Bind/release static AOT C trampoline slot for passing interpreted fn ptr to host C */
typedef int64_t (*ZeusInterpTrampFn)(int64_t, int64_t, int64_t, int64_t);
ZeusInterpTrampFn zeus_interp_tramp_bind(ZeusInterpModule *im, uint32_t func_idx, int *out_slot);
ZeusStatus zeus_interp_tramp_status(int slot);
void zeus_interp_tramp_release(int slot);

/* Lookup active variadic buffer end pointer for a va_list cursor */
bool zeus_interp_find_va_end(const ZeusInterpModule *im, const uint8_t *vp, const uint8_t **out_end);

/* Guest/host pointer range validation & bounded transfer helpers for FFI callbacks */
bool zeus_interp_module_ptr_valid(const ZeusInterpModule *im, const void *ptr, size_t len, bool write);
bool zeus_interp_module_read_cstr(const ZeusInterpModule *im, const void *ptr, size_t max_len,
                                 const char **out_str, size_t *out_len);
bool zeus_interp_module_write_bytes(const ZeusInterpModule *im, void *dst, const void *src, size_t len);
bool zeus_interp_module_write_cstr(const ZeusInterpModule *im, void *dst, size_t dst_cap,
                                  const char *src, size_t *out_written);

/* Shared VM frame & coroutine layout (internal to src/interp/) */
typedef struct ZeusInterpVmFrame {
    uint32_t func_idx;
    uint64_t frame_id;
    uint32_t pc;
    uint32_t call_dst_reg;
    size_t reg_base;
    size_t stack_base;
    size_t saved_stack_top;
    size_t saved_reg_top;
    size_t saved_va_top;
    uint32_t saved_va_span_count;
    void *ret_agg_ptr;
    const ZeusVmReg *incoming_args;
    uint32_t incoming_argc;
    const uint8_t *va_ptr;
    const uint8_t *va_end;
} ZeusInterpVmFrame;

struct ZeusInterpCoro {
    ZeusContext *ctx;
    ZeusInterpModule *im;
    uint32_t func_idx;
    ZeusInterpCoroState state;
    ZeusStatus last_status;

    ZeusVmReg *init_args;
    uint32_t init_arg_count;

    uint8_t *stack_raw;
    uint8_t *stack_mem;
    size_t stack_cap;
    size_t stack_top;

    ZeusVmReg *reg_mem;
    size_t reg_cap;
    size_t reg_top;

    uint8_t *va_mem;
    size_t va_cap;
    size_t va_top;

    ZeusInterpVaSpan *va_spans;
    uint32_t va_span_count;
    uint32_t va_span_cap;

    void *frame_mem;
    uint32_t frame_cap;
    uint32_t frame_top;

    bool yield_requested;
    bool step_paused;
    bool pending_free;
    bool restored_from_snapshot;
    uint32_t yield_dst_reg;
    ZeusIrType yield_ret_type;
    ZeusVal yield_val;
    uint32_t c_nesting;

    /* Per-coroutine isolated step budget (when step_limit > 0) */
    uint64_t step_limit;
    uint64_t steps_executed;

    struct ZeusInterpCoro *prev;
    struct ZeusInterpCoro *next;
};

/* Shared VM limits & internal coroutine VM lifecycle helpers */
#define ZEUS_INTERP_MAX_JMP_ENTRIES 4096u

ZeusInterpCoro *zeus_interp_vm_coro_new(ZeusContext *ctx, ZeusInterpModule *im, uint32_t func_idx,
                                      const ZeusVal *args, size_t arg_count);
void zeus_interp_vm_coro_free(ZeusInterpCoro *coro);
ZeusInterpCoroState zeus_interp_vm_coro_state(const ZeusInterpCoro *coro);
ZeusStatus zeus_interp_vm_coro_resume(ZeusInterpCoro *coro, const ZeusVal *resume_val,
                                    ZeusVal *out_val);
ZeusStatus zeus_interp_vm_yield(ZeusInterpModule *im, const ZeusVal *yield_val);
void zeus_interp_vm_coro_set_step_limit(ZeusInterpCoro *coro, uint64_t max_steps);
uint64_t zeus_interp_vm_coro_get_step_limit(const ZeusInterpCoro *coro);
uint64_t zeus_interp_vm_coro_get_steps_executed(const ZeusInterpCoro *coro);
void zeus_interp_vm_coro_reset_steps(ZeusInterpCoro *coro);
void zeus_interp_vm_detach_all_coros(ZeusInterpModule *im);
bool zeus_interp_vm_has_active_coro(const ZeusInterpModule *im);
bool zeus_interp_vm_coro_alloc_buffers(ZeusInterpModule *im, ZeusInterpCoro *coro,
                                      size_t min_stack, size_t min_regs, size_t min_va,
                                      uint32_t min_frames);
bool zeus_interp_vm_jmp_register(ZeusInterpModule *im, const ZeusInterpJmpEntry *ent);
void zeus_interp_vm_link_coro(ZeusInterpModule *im, ZeusInterpCoro *coro);

/* Direct in-memory freeze from a finalized ZeusInterpModule (zero .zbc round-trip) */
ZeusVmProgram *zeus_vm_program_from_module(const ZeusInterpModule *src, ZeusStatus *out_status);

/* CRC32, .zbc binary bytecode format & zero-trust verifier (interp_zbc.c) */
uint32_t zeus_crc32(uint32_t seed, const uint8_t *data, size_t len);
void zeus_interp_module_fingerprint(const ZeusInterpModule *im, uint64_t out_fp[2]);
bool zeus_zbc_verify(const ZeusInterpModule *im, ZeusDiagList *diags);
ZeusStatus zeus_zbc_save(const ZeusInterpModule *im, uint8_t **out_buf, size_t *out_len,
                        ZeusDiagList *diags);
ZeusStatus zeus_zbc_load(ZeusInterpModule *im, const uint8_t *buf, size_t len,
                        ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                        ZeusDiagList *diags);

/* Durable coroutine checkpoint & restore (interp_snapshot.c) */
ZeusStatus zeus_interp_vm_coro_snapshot(ZeusContext *ctx, ZeusInterpModule *im, ZeusInterpCoro *coro,
                                      uint8_t **out_buf, size_t *out_len);
ZeusStatus zeus_interp_vm_coro_restore(ZeusContext *ctx, ZeusInterpModule *im,
                                     const uint8_t *buf, size_t len,
                                     ZeusInterpCoro **out_coro);

/* Immutable ZeusType cloning & type-aware state migration (interp_migrate.c) */
ZeusType *zeus_interp_clone_type(ZeusArena *arena, const ZeusType *src);
void zeus_interp_migrate_value(const ZeusType *old_ty, const uint8_t *old_bytes, size_t old_size,
                              const ZeusType *new_ty, uint8_t *new_bytes, size_t new_size,
                              const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                              const char *path_name, ZeusDiagList *diags);
void zeus_interp_migrate_module(const ZeusInterpModule *old_im, ZeusInterpModule *new_im,
                               ZeusDiagList *diags);

#endif /* ZEUS_INTERP_H */
