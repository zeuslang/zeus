#ifndef ZEUS_DEBUG_NATIVE_H
#define ZEUS_DEBUG_NATIVE_H

#include "core/buf.h"
#include "dap/dbg_dwarf.h"
#include "dap/dbg_target.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct DbgNativeOpts {
    const char *exe_path;
    uint64_t attach_pid;
    const char *remote_addr; /* host:port for GDB RSP */
    const char *const *prog_args;
    size_t prog_arg_count;
    const char *const *ex_cmds;
    size_t ex_count;
} DbgNativeOpts;

typedef struct NatFrame {
    uint64_t pc;
    uint64_t fp;
    uint64_t sp;
    uint64_t lr;
    uint64_t cfa;
    uint64_t ret_addr; /* exact return address into this frame's caller (for frames[i>0]) */
    uint64_t link_pc;
    const DbgFunc *dfunc;
    const char *sym_name;
    uint64_t sym_off;
    const char *src_file;
    uint32_t src_line;
} NatFrame;

typedef struct NatVal {
    bool is_lvalue;
    bool in_reg;
    bool is_float;
    bool is_unsigned;
    bool is_ptr;
    uint64_t addr;         /* target virtual address if is_lvalue && !in_reg */
    uint64_t raw_u64;      /* scalar value / register value / pointer value */
    double fval;           /* floating-point value when is_float */
    const DbgType *type;   /* DWARF type when available */
    char type_name[64];    /* display type name fallback */
} NatVal;

typedef struct NatSession {
    DbgDwarf dw;
    DbgTarget *target;
    uint64_t slide;
    bool has_dw;
    NatFrame frames[64];
    size_t frame_count;
    DbgRegs regs;
} NatSession;

/* Returns true if file magic looks like a native Mach-O / ELF / PE executable. */
bool zeus_debug_is_native_binary(const char *path);

/* Run interactive native debugger session. Returns process exit code or 0/1. */
int zeus_debug_native_run(const DbgNativeOpts *opts);

/* Shared native session engine (used by both `zeus debug` and `zeus dap`). */
void nat_session_unwind(NatSession *s);
uint64_t nat_session_caller_ret_addr(const NatSession *s);
uint64_t nat_session_resolve_func_entry(const NatSession *s, const char *name);
bool nat_session_resolve_var(const NatSession *s, size_t frame_idx, const DbgVar *var,
                             uint64_t *out_addr, uint64_t *out_val, bool *out_in_reg);

const DbgType *nat_unwrap_type(const DbgDwarf *dw, uint64_t die_off);
uint32_t nat_type_size(const DbgDwarf *dw, const DbgType *t);
void nat_type_label(const DbgDwarf *dw, uint64_t die_off, char *buf, size_t cap);
void nat_format_value(const NatSession *s, const DbgType *t, uint64_t addr,
                      bool in_reg, uint64_t reg_val, int depth, ZeusBuf *out);
void nat_format_natval(const NatSession *s, const NatVal *v, ZeusBuf *out,
                       char *type_buf, size_t type_cap);

bool nat_eval_expr(const NatSession *s, size_t frame_idx, const char *expr, NatVal *out_val);
bool nat_eval_cond_truthy(const NatSession *s, size_t frame_idx, const char *expr,
                          bool *out_truthy);

bool nat_step_source(NatSession *s, bool step_over, DbgStopInfo *out_stop);
bool nat_step_out(NatSession *s, DbgStopInfo *out_stop);

#endif /* ZEUS_DEBUG_NATIVE_H */
