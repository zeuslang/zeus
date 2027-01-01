#ifndef ZEUS_DBG_TARGET_H
#define ZEUS_DBG_TARGET_H

#include "dap/dbg_dwarf.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum DbgStopKind {
    DBG_STOP_NONE       = 0,
    DBG_STOP_BREAKPOINT = 1,
    DBG_STOP_WATCHPOINT = 2,
    DBG_STOP_STEP       = 3,
    DBG_STOP_SIGNAL     = 4,
    DBG_STOP_EXITED     = 5,
    DBG_STOP_ERROR      = 6
} DbgStopKind;

typedef struct DbgStopInfo {
    DbgStopKind kind;
    int code;          /* signal number or process exit status */
    uint64_t tid;      /* stopped thread id */
    uint64_t wp_addr;  /* watchpoint address if DBG_STOP_WATCHPOINT */
    char reason[128];
} DbgStopInfo;

typedef struct DbgRegs {
    DbgArch arch;
    uint64_t pc;
    uint64_t sp;
    uint64_t fp;
    uint64_t lr;
    uint64_t flags;
    uint64_t gpr[32]; /* ARM64: x0..x30,sp; x86_64: DWARF 0..15; RV64: x0..x31 */
} DbgRegs;

typedef struct DbgTarget DbgTarget;

DbgTarget *dbg_target_new(DbgArch arch_hint);
void dbg_target_free(DbgTarget *t);

/* Launch native executable (stopped at entry / dyld / main breakpoint ready). */
bool dbg_target_launch(DbgTarget *t, const char *exe_path,
                       const char *const *prog_args, size_t prog_arg_count,
                       char *err_buf, size_t err_cap);

/* Attach to running process by PID. */
bool dbg_target_attach(DbgTarget *t, uint64_t pid, char *err_buf, size_t err_cap);

/* Connect to GDB Remote Serial Protocol stub (host:port, e.g. qemu -g 1234 or gdbserver). */
bool dbg_target_connect_remote(DbgTarget *t, const char *host_port,
                               char *err_buf, size_t err_cap);

/* Query runtime load base / ASLR slide for exe_path. */
bool dbg_target_get_load_base(DbgTarget *t, const char *exe_path, uint64_t *out_load_base);
DbgArch dbg_target_arch(const DbgTarget *t);
uint64_t dbg_target_pid(const DbgTarget *t);
bool dbg_target_is_alive(const DbgTarget *t);
const char *dbg_target_backend_name(const DbgTarget *t);

/* Memory & register access (addresses are runtime virtual addresses). */
bool dbg_target_read_mem(DbgTarget *t, uint64_t addr, void *buf, size_t len);
bool dbg_target_write_mem(DbgTarget *t, uint64_t addr, const void *buf, size_t len);
bool dbg_target_read_regs(DbgTarget *t, DbgRegs *out);
bool dbg_target_write_regs(DbgTarget *t, const DbgRegs *regs);

/* Software breakpoints & hardware write watchpoints. */
bool dbg_target_set_sw_bp(DbgTarget *t, uint64_t addr);
bool dbg_target_clear_sw_bp(DbgTarget *t, uint64_t addr);
bool dbg_target_has_sw_bp(const DbgTarget *t, uint64_t addr);
bool dbg_target_set_hw_wp(DbgTarget *t, uint64_t addr, size_t size);
bool dbg_target_clear_hw_wp(DbgTarget *t, uint64_t addr, size_t size);

/* Optional inferior stdout callback & stdio isolation (used by zeus dap so
 * inferior output never corrupts DAP Content-Length framing on stdout). */
typedef void (*DbgOutputCb)(const char *data, size_t len, void *userdata);
void dbg_target_set_output_cb(DbgTarget *t, DbgOutputCb cb, void *userdata);
void dbg_target_set_quiet_stdio(DbgTarget *t, bool quiet);

/* Execution control. */
bool dbg_target_continue(DbgTarget *t, DbgStopInfo *out_stop);
bool dbg_target_single_step(DbgTarget *t, DbgStopInfo *out_stop);

/* Threads. */
size_t dbg_target_list_threads(DbgTarget *t, uint64_t *out_tids, size_t max_tids);
bool dbg_target_select_thread(DbgTarget *t, uint64_t tid);
uint64_t dbg_target_current_thread(const DbgTarget *t);

/* Teardown. */
void dbg_target_kill(DbgTarget *t);
void dbg_target_detach(DbgTarget *t);

#endif /* ZEUS_DBG_TARGET_H */
