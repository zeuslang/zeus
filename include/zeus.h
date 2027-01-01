#ifndef ZEUS_H
#define ZEUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEUS_VERSION_MAJOR 0
#define ZEUS_VERSION_MINOR 1
#define ZEUS_VERSION_PATCH 0
#define ZEUS_VERSION_STRING "0.1.0"

typedef struct ZeusContext ZeusContext;

typedef enum ZeusStatus {
    ZEUS_OK = 0,
    ZEUS_ERR_INVALID_ARG = 1,
    ZEUS_ERR_OUT_OF_MEMORY = 2,
    ZEUS_ERR_IO = 3,
    ZEUS_ERR_LIMIT = 4,
    ZEUS_ERR_COMPILE = 5,
    ZEUS_ERR_LINK = 6,
    ZEUS_ERR_JIT = 7,
    ZEUS_ERR_UNSUPPORTED = 8,
    ZEUS_ERR_TRAP = 9,
    ZEUS_ERR_YIELDED = 10
} ZeusStatus;

typedef enum ZeusTargetKind {
    ZEUS_TARGET_HOST = 0,
    ZEUS_TARGET_ARM64_DARWIN = 1,
    ZEUS_TARGET_ARM64_LINUX = 2,
    ZEUS_TARGET_ARM64_WINDOWS = 3,
    ZEUS_TARGET_X86_64_DARWIN = 4,
    ZEUS_TARGET_X86_64_LINUX = 5,
    ZEUS_TARGET_X86_64_WINDOWS = 6,
    ZEUS_TARGET_WASM32 = 7,
    ZEUS_TARGET_RISCV64_LINUX = 8,
    ZEUS_TARGET_WASM64 = 9
} ZeusTargetKind;

typedef enum ZeusOptLevel {
    ZEUS_OPT_O0 = 0,
    ZEUS_OPT_O1 = 1,
    ZEUS_OPT_O2 = 2,
    ZEUS_OPT_OS = 3
} ZeusOptLevel;

typedef enum ZeusStdVersion {
    ZEUS_STD_C11 = 0,
    ZEUS_STD_C23 = 1
} ZeusStdVersion;

typedef enum ZeusDumpFlags {
    ZEUS_DUMP_NONE = 0,
    ZEUS_DUMP_TOKENS = 1u << 0,
    ZEUS_DUMP_AST = 1u << 1,
    ZEUS_DUMP_IR = 1u << 2,
    ZEUS_DUMP_IR_OPT = 1u << 3,
    ZEUS_DUMP_ASM = 1u << 4,
    ZEUS_VERIFY_IR = 1u << 5,
    ZEUS_DUMP_SAFEC_CFG = 1u << 6
} ZeusDumpFlags;

typedef enum ZeusDiagSeverity {
    ZEUS_DIAG_NOTE = 0,
    ZEUS_DIAG_WARNING = 1,
    ZEUS_DIAG_ERROR = 2,
    ZEUS_DIAG_FATAL = 3
} ZeusDiagSeverity;

typedef struct ZeusSourceLoc {
    const char *filename;
    uint32_t line;
    uint32_t col;
    uint32_t offset;
    uint32_t length;
} ZeusSourceLoc;

typedef struct ZeusDiagSpan {
    ZeusSourceLoc loc;
    const char *label;
} ZeusDiagSpan;

typedef struct ZeusDiag {
    ZeusDiagSeverity severity;
    ZeusSourceLoc loc;
    const char *message;
    bool has_secondary;
    ZeusDiagSpan secondary;
} ZeusDiag;

typedef void (*ZeusDiagFn)(const ZeusDiag *diag, void *userdata);

/* Context lifecycle (zero global state; safe to use independent contexts on separate threads) */
ZeusContext *zeus_new(void);
void zeus_free(ZeusContext *ctx);

/* Configuration */
ZeusStatus zeus_set_target(ZeusContext *ctx, ZeusTargetKind target);
ZeusStatus zeus_set_target_name(ZeusContext *ctx, const char *triple);
ZeusTargetKind zeus_get_target(const ZeusContext *ctx);
const char *zeus_target_name(ZeusTargetKind target);

ZeusStatus zeus_set_opt_level(ZeusContext *ctx, ZeusOptLevel level);
ZeusOptLevel zeus_get_opt_level(const ZeusContext *ctx);

void zeus_set_std(ZeusContext *ctx, ZeusStdVersion std_ver);
ZeusStdVersion zeus_get_std(const ZeusContext *ctx);

void zeus_set_dump_flags(ZeusContext *ctx, uint32_t flags);
uint32_t zeus_get_dump_flags(const ZeusContext *ctx);
void zeus_set_opt_fuel(ZeusContext *ctx, int64_t fuel);
ZeusStatus zeus_set_disable_passes(ZeusContext *ctx, const char *pass_list);
ZeusStatus zeus_set_dump_ir_after(ZeusContext *ctx, const char *pass_name);
void zeus_set_opt_notes(ZeusContext *ctx, bool enable);
bool zeus_get_opt_notes(const ZeusContext *ctx);
void zeus_set_debug_info(ZeusContext *ctx, bool enable);
bool zeus_get_debug_info(const ZeusContext *ctx);
void zeus_set_lto(ZeusContext *ctx, bool enable);
bool zeus_get_lto(const ZeusContext *ctx);
void zeus_set_instrument_functions(ZeusContext *ctx, bool enable);
bool zeus_get_instrument_functions(const ZeusContext *ctx);

typedef enum ZeusVisibility {
    ZEUS_VIS_DEFAULT = 0,
    ZEUS_VIS_HIDDEN  = 1
} ZeusVisibility;

void zeus_set_visibility(ZeusContext *ctx, ZeusVisibility vis);
ZeusVisibility zeus_get_visibility(const ZeusContext *ctx);

typedef enum ZeusTargetFeatures {
    ZEUS_FEAT_NONE            = 0u,
    ZEUS_FEAT_AVX2            = 1u << 0,
    ZEUS_FEAT_FMA             = 1u << 1,
    ZEUS_FEAT_PIC             = 1u << 2,
    ZEUS_FEAT_WASM_THREADS    = 1u << 3,
    ZEUS_FEAT_SSE41           = 1u << 4,
    ZEUS_FEAT_NO_SSE41        = 1u << 5,
    ZEUS_FEAT_LZCNT           = 1u << 6,
    ZEUS_FEAT_WASM_NO_SIMD    = 1u << 7,
    ZEUS_FEAT_WASM_IMPORT_MEM = 1u << 8,
    ZEUS_FEAT_WASM_WASI_P2    = 1u << 9,
    ZEUS_FEAT_WASM_COMPONENT  = 1u << 10,
    ZEUS_FEAT_NO_FP_CONTRACT  = 1u << 11,
    ZEUS_FEAT_SSE3            = 1u << 12,
    ZEUS_FEAT_SSSE3           = 1u << 13,
    ZEUS_FEAT_NO_SSSE3        = 1u << 14,
    ZEUS_FEAT_SSE42           = 1u << 15,
    ZEUS_FEAT_AVX             = 1u << 16,
    ZEUS_FEAT_ARM64_CRC32      = 1u << 17,
    ZEUS_FEAT_ARM64_NO_CRC32   = 1u << 18,
    ZEUS_FEAT_ARM64_CRYPTO     = 1u << 19,
    ZEUS_FEAT_ARM64_NO_CRYPTO  = 1u << 20,
    ZEUS_FEAT_ARM64_DOTPROD    = 1u << 21,
    ZEUS_FEAT_ARM64_NO_DOTPROD = 1u << 22,
    ZEUS_FEAT_ARM64_FP16       = 1u << 23,
    ZEUS_FEAT_ARM64_NO_FP16    = 1u << 24
} ZeusTargetFeatures;

void zeus_set_target_features(ZeusContext *ctx, uint32_t features);
uint32_t zeus_get_target_features(const ZeusContext *ctx);
ZeusStatus zeus_set_wasm_wit_path(ZeusContext *ctx, const char *wit_path);

/* Opt-in Safe C extension (-fsafe-c) */
typedef enum ZeusSafeCBoundsMode {
    ZEUS_SAFEC_BOUNDS_DEFAULT = 0,
    ZEUS_SAFEC_BOUNDS_RUNTIME = 1,
    ZEUS_SAFEC_BOUNDS_PROVEN  = 2
} ZeusSafeCBoundsMode;

typedef enum ZeusSafeCFlags {
    ZEUS_SAFEC_NONE           = 0u,
    ZEUS_SAFEC_ENABLE         = 1u << 0,
    ZEUS_SAFEC_NO_OWNERSHIP   = 1u << 1,
    ZEUS_SAFEC_NO_LINK_CHECK  = 1u << 2,
    ZEUS_SAFEC_PANIC_MSG      = 1u << 3,
    ZEUS_SAFEC_REPORT_UNSAFE  = 1u << 4,
    ZEUS_SAFEC_NO_UNUSED_WARN = 1u << 5,
    ZEUS_SAFEC_FORBID_UNSAFE  = 1u << 6,
    ZEUS_SAFEC_OVERFLOW_TRAP      = 1u << 7,
    ZEUS_SAFEC_OVERFLOW_WARN      = 1u << 8,
    ZEUS_SAFEC_NO_STRICT_ALIASING = 1u << 9
} ZeusSafeCFlags;

void zeus_set_safe_c(ZeusContext *ctx, uint32_t flags, ZeusSafeCBoundsMode bounds_mode);
uint32_t zeus_get_safe_c_flags(const ZeusContext *ctx);
ZeusSafeCBoundsMode zeus_get_safe_c_bounds_mode(const ZeusContext *ctx);

/* Lightweight built-in SSA-IR Undefined Behavior Sanitizer (-fsanitize=undefined) */
typedef enum ZeusUbsanFlags {
    ZEUS_UBSAN_NONE        = 0u,
    ZEUS_UBSAN_ENABLE      = 1u << 0,
    ZEUS_UBSAN_NO_RECOVER  = 1u << 1,
    ZEUS_UBSAN_SIGNED_OVF  = 1u << 2,
    ZEUS_UBSAN_SHIFT       = 1u << 3,
    ZEUS_UBSAN_DIV_ZERO    = 1u << 4,
    ZEUS_UBSAN_NULL_DEREF  = 1u << 5,
    ZEUS_UBSAN_ALIGN       = 1u << 6,
    ZEUS_UBSAN_UNREACHABLE = 1u << 7,
    ZEUS_UBSAN_RETURN      = 1u << 8, /* opt-in: trap on falling off non-void C function */
    ZEUS_UBSAN_TRAP_ONLY   = 1u << 9, /* -fsanitize-trap=undefined: bare hardware trap, zero runtime */
    ZEUS_UBSAN_ALL         = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) |
                            (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7)
} ZeusUbsanFlags;

void zeus_set_ubsan(ZeusContext *ctx, uint32_t flags);
uint32_t zeus_get_ubsan(const ZeusContext *ctx);
void zeus_set_syntax_only(ZeusContext *ctx, bool enable);
bool zeus_get_syntax_only(const ZeusContext *ctx);
ZeusStatus zeus_add_safec_types_path(ZeusContext *ctx, const char *path);
ZeusStatus zeus_add_safec_contracts_file(ZeusContext *ctx, const char *path);
ZeusStatus zeus_add_safec_contracts_string(ZeusContext *ctx, const char *name,
                                         const char *src, size_t len);

typedef enum ZeusColorMode {
    ZEUS_COLOR_AUTO   = 0,
    ZEUS_COLOR_NEVER  = 1,
    ZEUS_COLOR_ALWAYS = 2
} ZeusColorMode;

typedef enum ZeusWarnFlags {
    ZEUS_WARN_NONE               = 0u,
    ZEUS_WARN_UNUSED_VAR         = 1u << 0,
    ZEUS_WARN_UNUSED_PARAM       = 1u << 1,
    ZEUS_WARN_UNINIT             = 1u << 2,
    ZEUS_WARN_SHADOW             = 1u << 3,
    ZEUS_WARN_FORMAT             = 1u << 4,
    ZEUS_WARN_RETURN_TYPE        = 1u << 5,
    ZEUS_WARN_SIGN_COMPARE       = 1u << 6,
    ZEUS_WARN_CONVERSION         = 1u << 7,
    ZEUS_WARN_EXCESS_INIT        = 1u << 8,
    ZEUS_WARN_SAFEC_ALWAYS_TRAP  = 1u << 9,
    ZEUS_WARN_MISSING_PROTOTYPES = 1u << 10,
    ZEUS_WARN_STRICT_PROTOTYPES  = 1u << 11,
    ZEUS_WARN_UNDEF              = 1u << 12,
    ZEUS_WARN_CAST_QUAL          = 1u << 13,
    ZEUS_WARN_REDUNDANT_CAST     = 1u << 14,
    ZEUS_WARN_UNUSED_FUNCTION    = 1u << 15,
    ZEUS_WARN_DUPLICATED_BRANCHES = 1u << 18,
    ZEUS_WARN_UNUSED_RESULT      = 1u << 19,
    ZEUS_WARN_ALL                = (1u << 0) | (1u << 2) | (1u << 4) | (1u << 5) | (1u << 8),
    ZEUS_WARN_EXTRA              = (1u << 1) | (1u << 6) | (1u << 18),
    ZEUS_WARN_ERROR              = 1u << 16,
    ZEUS_WARN_SUPPRESS_ALL       = 1u << 17
} ZeusWarnFlags;

void zeus_set_diag_cb(ZeusContext *ctx, ZeusDiagFn cb, void *userdata);
void zeus_set_color_mode(ZeusContext *ctx, ZeusColorMode mode);
void zeus_set_error_limit(ZeusContext *ctx, size_t max_errors);
size_t zeus_get_error_limit(const ZeusContext *ctx);
void zeus_set_track_deps(ZeusContext *ctx, bool enable);
void zeus_set_warn_flags(ZeusContext *ctx, uint32_t warn_flags);
uint32_t zeus_get_warn_flags(const ZeusContext *ctx);
bool zeus_parse_warn_flag(ZeusContext *ctx, const char *flag);
void zeus_print_diag(const ZeusContext *ctx, const ZeusDiag *diag, void *file_stream);
size_t zeus_format_diags(const ZeusContext *ctx, char *buf, size_t cap);
size_t zeus_format_diags_json(const ZeusContext *ctx, char *buf, size_t cap);
size_t zeus_diag_count(const ZeusContext *ctx);
size_t zeus_error_count(const ZeusContext *ctx);
const ZeusDiag *zeus_diag_get(const ZeusContext *ctx, size_t index);
void zeus_clear_diags(ZeusContext *ctx);

ZeusStatus zeus_add_include_path(ZeusContext *ctx, const char *path);
ZeusStatus zeus_add_system_include_path(ZeusContext *ctx, const char *path);
ZeusStatus zeus_add_framework_path(ZeusContext *ctx, const char *dir);
ZeusStatus zeus_add_system_framework_path(ZeusContext *ctx, const char *dir);
ZeusStatus zeus_add_force_include(ZeusContext *ctx, const char *path);
ZeusStatus zeus_add_virtual_header(ZeusContext *ctx, const char *name, const char *src, size_t len);
void zeus_clear_virtual_headers(ZeusContext *ctx);
ZeusStatus zeus_add_lib_path(ZeusContext *ctx, const char *path);
ZeusStatus zeus_add_rpath(ZeusContext *ctx, const char *rpath);
ZeusStatus zeus_set_install_name(ZeusContext *ctx, const char *install_name);
ZeusStatus zeus_set_out_implib(ZeusContext *ctx, const char *implib_path);
ZeusStatus zeus_set_sysroot_dir(ZeusContext *ctx, const char *sysroot_dir);
ZeusStatus zeus_set_entitlements(ZeusContext *ctx, const char *xml, size_t len);

/* Optional per-context compilation & link phase profiler (--timings / --export-timings=json) */
typedef struct ZeusTimings {
    uint64_t preprocess_us;
    uint64_t parse_us;
    uint64_t safec_us;
    uint64_t ir_build_us;
    uint64_t opt_us;
    uint64_t codegen_us;
    uint64_t emit_us;
    uint64_t link_us;
} ZeusTimings;

void zeus_set_timings_enabled(ZeusContext *ctx, bool enable);
bool zeus_get_timings_enabled(const ZeusContext *ctx);
void zeus_get_timings(const ZeusContext *ctx, ZeusTimings *out);
void zeus_reset_timings(ZeusContext *ctx);
ZeusStatus zeus_define_macro(ZeusContext *ctx, const char *name, const char *value);
ZeusStatus zeus_undef_macro(ZeusContext *ctx, const char *name);
ZeusStatus zeus_add_symbol(ZeusContext *ctx, const char *name, void *addr);

typedef enum ZeusLinkFlags {
    ZEUS_LINK_NONE           = 0u,
    ZEUS_LINK_SHARED         = 1u << 0,
    ZEUS_LINK_GC_SECTIONS    = 1u << 1,
    ZEUS_LINK_EXPORT_DYNAMIC = 1u << 2,
    ZEUS_LINK_STATIC         = 1u << 3
} ZeusLinkFlags;

/* Compilation, AOT object emission, native linking, and in-process JIT */
ZeusStatus zeus_compile_string(ZeusContext *ctx, const char *filename, const char *src, size_t len);
ZeusStatus zeus_compile_file(ZeusContext *ctx, const char *path);
ZeusStatus zeus_compile_files(ZeusContext *ctx, const char *const *paths, size_t count);
ZeusStatus zeus_add_string(ZeusContext *ctx, const char *filename, const char *src, size_t len);
ZeusStatus zeus_add_file(ZeusContext *ctx, const char *path);
ZeusStatus zeus_compile_staged(ZeusContext *ctx);
ZeusStatus zeus_preprocess_file(ZeusContext *ctx, const char *path, const char *out_path);
ZeusStatus zeus_emit_object_file(ZeusContext *ctx, const char *out_path);
ZeusStatus zeus_emit_asm_file(ZeusContext *ctx, const char *out_path);
ZeusStatus zeus_write_depfile(const ZeusContext *ctx, const char *dep_path,
                            const char *target_name, const char *src_path, bool emit_phony);
ZeusStatus zeus_write_depfile_ex(const ZeusContext *ctx, const char *dep_path,
                               const char *const *targets, const bool *target_is_mq,
                               size_t target_count, const char *src_path,
                               bool emit_phony, bool skip_system_headers);
ZeusStatus zeus_link_executable(ZeusContext *ctx, const char *out_path,
                              const char *const *input_paths, size_t input_path_count,
                              const char *const *extra_dylibs, size_t extra_dylib_count);
ZeusStatus zeus_link_output(ZeusContext *ctx, const char *out_path,
                          const char *const *input_paths, size_t input_path_count,
                          const char *const *extra_libs, size_t extra_lib_count,
                          uint32_t link_flags);
ZeusStatus zeus_create_archive(ZeusContext *ctx, const char *out_path,
                             const char *const *member_paths, size_t member_count);
ZeusStatus zeus_jit_finalize(ZeusContext *ctx);
ZeusStatus zeus_jit_run_constructors(ZeusContext *ctx);
ZeusStatus zeus_jit_run_destructors(ZeusContext *ctx);
void *zeus_jit_get_symbol(const ZeusContext *ctx, const char *name);

/* iOS-safe SSA-IR bytecode interpreter (zero MAP_JIT / zero PROT_EXEC mappings) */
typedef enum ZeusValKind {
    ZEUS_VAL_VOID = 0,
    ZEUS_VAL_I64  = 1,
    ZEUS_VAL_U64  = 2,
    ZEUS_VAL_F32  = 3,
    ZEUS_VAL_F64  = 4,
    ZEUS_VAL_PTR  = 5
} ZeusValKind;

typedef struct ZeusVal {
    ZeusValKind kind;
    union {
        int64_t i64;
        uint64_t u64;
        float f32;
        double f64;
    };
#if defined(__SAFE_C__)
    void *_Nullable [[clang::annotate_type("safec_unchecked")]] ptr;
#else
    void *ptr;
#endif
} ZeusVal;

static inline ZeusVal zeus_val_void(void) {
    ZeusVal v;
    v.kind = ZEUS_VAL_VOID;
    v.u64 = 0u;
    v.ptr = NULL;
    return v;
}
static inline ZeusVal zeus_val_i64(int64_t x) {
    ZeusVal v;
    v.kind = ZEUS_VAL_I64;
    v.i64 = x;
    v.ptr = NULL;
    return v;
}
static inline ZeusVal zeus_val_u64(uint64_t x) {
    ZeusVal v;
    v.kind = ZEUS_VAL_U64;
    v.u64 = x;
    v.ptr = NULL;
    return v;
}
static inline ZeusVal zeus_val_f32(float x) {
    ZeusVal v;
    v.kind = ZEUS_VAL_F32;
    v.u64 = 0u;
    v.f32 = x;
    v.ptr = NULL;
    return v;
}
static inline ZeusVal zeus_val_f64(double x) {
    ZeusVal v;
    v.kind = ZEUS_VAL_F64;
    v.f64 = x;
    v.ptr = NULL;
    return v;
}
#if defined(__SAFE_C__)
static inline ZeusVal zeus_val_ptr(void *_Nullable p) {
#else
static inline ZeusVal zeus_val_ptr(void *p) {
#endif
    ZeusVal v;
    v.kind = ZEUS_VAL_PTR;
    v.u64 = 0u;
    v.ptr = p;
    return v;
}

typedef enum ZeusSandboxFlags {
    ZEUS_SANDBOX_NONE            = 0u,
    ZEUS_SANDBOX_NO_IO           = 1u << 0,
    ZEUS_SANDBOX_NO_DEFAULT_LIBC = 1u << 1,
    ZEUS_SANDBOX_FORBID_UNSAFE   = 1u << 2,
    ZEUS_SANDBOX_NO_FS_INCLUDES  = 1u << 3,
    ZEUS_SANDBOX_PURE_MEM        = 1u << 4, /* Allow bounds-checked mem/str/tracked-heap/math under NO_DEFAULT_LIBC */
    ZEUS_SANDBOX_STRICT          = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3)
} ZeusSandboxFlags;

void zeus_set_sandbox(ZeusContext *ctx, uint32_t sandbox_flags);
uint32_t zeus_get_sandbox(const ZeusContext *ctx);

typedef int32_t ZeusInterpFn;
#define ZEUS_INTERP_FN_INVALID ((ZeusInterpFn)-1)

typedef ZeusStatus (*ZeusInterpHostFn)(ZeusContext *ctx, void *userdata,
                                     const ZeusVal *args, size_t arg_count,
                                     ZeusVal *out_ret);

ZeusStatus zeus_interp_finalize(ZeusContext *ctx);
ZeusStatus zeus_interp_run_constructors(ZeusContext *ctx);
ZeusStatus zeus_interp_run_destructors(ZeusContext *ctx);
ZeusInterpFn zeus_interp_get_fn(const ZeusContext *ctx, const char *fn_name);
ZeusStatus zeus_interp_call_fn(ZeusContext *ctx, ZeusInterpFn fn,
                             const ZeusVal *args, size_t arg_count, ZeusVal *out_ret);
ZeusStatus zeus_interp_call(ZeusContext *ctx, const char *fn_name,
                          const ZeusVal *args, size_t arg_count, ZeusVal *out_ret);
ZeusStatus zeus_interp_eval_i64(ZeusContext *ctx, const char *expr, int64_t *out_val);
void zeus_interp_set_step_limit(ZeusContext *ctx, uint64_t max_steps);
uint64_t zeus_interp_get_step_limit(const ZeusContext *ctx);
uint64_t zeus_interp_get_steps_executed(const ZeusContext *ctx);
void zeus_interp_reset_steps(ZeusContext *ctx);
void zeus_interp_set_heap_limit(ZeusContext *ctx, size_t max_bytes);
size_t zeus_interp_get_heap_limit(const ZeusContext *ctx);
size_t zeus_interp_get_heap_used(const ZeusContext *ctx);
void zeus_interp_set_stack_limit(ZeusContext *ctx, size_t max_bytes);
size_t zeus_interp_get_stack_limit(const ZeusContext *ctx);
void zeus_interp_set_reg_limit(ZeusContext *ctx, uint32_t max_regs);
uint32_t zeus_interp_get_reg_limit(const ZeusContext *ctx);
void zeus_interp_set_call_depth_limit(ZeusContext *ctx, uint32_t max_depth);
uint32_t zeus_interp_get_call_depth_limit(const ZeusContext *ctx);
ZeusStatus zeus_interp_add_host_fn(ZeusContext *ctx, const char *name,
                                 ZeusInterpHostFn fn, void *userdata);

typedef struct ZeusInterpHostFnDesc {
    const char *name;
    ZeusInterpHostFn fn;
    void *userdata;
} ZeusInterpHostFnDesc;

ZeusStatus zeus_interp_add_host_fns(ZeusContext *ctx,
                                  const ZeusInterpHostFnDesc *table, size_t count);

/* Resumable cooperative coroutines / async yield (zero OS threads, 100% iOS-safe) */
typedef struct ZeusInterpCoro ZeusInterpCoro;

typedef enum ZeusInterpCoroState {
    ZEUS_CORO_READY = 0,
    ZEUS_CORO_RUNNING = 1,
    ZEUS_CORO_SUSPENDED = 2,
    ZEUS_CORO_DONE = 3,
    ZEUS_CORO_FAULTED = 4
} ZeusInterpCoroState;

ZeusInterpCoro *zeus_interp_coro_new(ZeusContext *ctx, const char *fn_name,
                                   const ZeusVal *args, size_t arg_count);
ZeusInterpCoro *zeus_interp_coro_new_fn(ZeusContext *ctx, ZeusInterpFn fn,
                                      const ZeusVal *args, size_t arg_count);
void zeus_interp_coro_free(ZeusInterpCoro *coro);
ZeusInterpCoroState zeus_interp_coro_state(const ZeusInterpCoro *coro);
ZeusStatus zeus_interp_coro_resume(ZeusInterpCoro *coro, const ZeusVal *resume_val,
                                 ZeusVal *out_val);
ZeusStatus zeus_interp_yield(ZeusContext *ctx, const ZeusVal *yield_val);
void zeus_interp_coro_set_step_limit(ZeusInterpCoro *coro, uint64_t max_steps);
uint64_t zeus_interp_coro_get_step_limit(const ZeusInterpCoro *coro);
uint64_t zeus_interp_coro_get_steps_executed(const ZeusInterpCoro *coro);
void zeus_interp_coro_reset_steps(ZeusInterpCoro *coro);

/* Type-aware state-migrating hot-reload for live interpreter sessions */
ZeusStatus zeus_interp_hot_reload_string(ZeusContext *ctx, const char *filename,
                                       const char *src, size_t len);
ZeusStatus zeus_interp_hot_reload_file(ZeusContext *ctx, const char *path);

/* Verified .zbc binary bytecode serialization & durable coroutine snapshots */
void zeus_free_buffer(void *buf);
ZeusStatus zeus_interp_save_bytecode(ZeusContext *ctx, uint8_t **out_buf, size_t *out_len);
ZeusStatus zeus_interp_save_bytecode_file(ZeusContext *ctx, const char *path);
ZeusStatus zeus_interp_load_bytecode(ZeusContext *ctx, const uint8_t *buf, size_t len);
ZeusStatus zeus_interp_load_bytecode_file(ZeusContext *ctx, const char *path);

ZeusStatus zeus_interp_coro_snapshot(ZeusContext *ctx, ZeusInterpCoro *coro,
                                   uint8_t **out_buf, size_t *out_len);
ZeusStatus zeus_interp_coro_restore(ZeusContext *ctx, const uint8_t *buf, size_t len,
                                  ZeusInterpCoro **out_coro);

/* Host FFI pointer-validation & bounded transfer helpers */
typedef struct ZeusInterpSlice {
    void *ptr;
    size_t len;
} ZeusInterpSlice;

ZeusStatus zeus_interp_allow_host_region(ZeusContext *ctx, const void *base, size_t len, bool writable);
ZeusStatus zeus_interp_allow_slice(ZeusContext *ctx, ZeusInterpSlice slice, bool writable);
bool zeus_interp_revoke_host_region(ZeusContext *ctx, const void *base);
size_t zeus_interp_host_region_mark(const ZeusContext *ctx);
void zeus_interp_host_region_pop(ZeusContext *ctx, size_t mark);
void zeus_interp_clear_host_regions(ZeusContext *ctx);
bool zeus_interp_ptr_valid(const ZeusContext *ctx, const void *ptr, size_t len, bool write);
bool zeus_interp_read_cstr(const ZeusContext *ctx, const void *ptr, size_t max_len,
                          const char **out_str, size_t *out_len);
bool zeus_interp_write_bytes(ZeusContext *ctx, void *dst, const void *src, size_t len);
bool zeus_interp_write_cstr(ZeusContext *ctx, void *dst, size_t dst_cap,
                           const char *src, size_t *out_written);

/* Embeddable libzeus_interp: immutable shareable ZeusVmProgram + per-thread ZeusVmInstance */
typedef struct ZeusVmProgram ZeusVmProgram;
typedef struct ZeusVmInstance ZeusVmInstance;

typedef ZeusStatus (*ZeusVmHostFn)(ZeusVmInstance *inst, void *userdata,
                                 const ZeusVal *args, size_t arg_count,
                                 ZeusVal *out_ret);

typedef struct ZeusVmHostFnDesc {
    const char *name;
    ZeusVmHostFn fn;
    void *userdata;
} ZeusVmHostFnDesc;

ZeusVmProgram *zeus_vm_program_from_ctx(ZeusContext *ctx);
ZeusVmProgram *zeus_vm_program_load_zbc(const uint8_t *buf, size_t len, ZeusStatus *out_status);
ZeusVmProgram *zeus_vm_program_load_zbc_file(const char *path, ZeusStatus *out_status);
ZeusStatus zeus_vm_program_save_zbc(const ZeusVmProgram *prog, uint8_t **out_buf, size_t *out_len);
void zeus_vm_program_free(ZeusVmProgram *prog);
ZeusInterpFn zeus_vm_program_get_fn(const ZeusVmProgram *prog, const char *fn_name);
uint32_t zeus_vm_program_fn_count(const ZeusVmProgram *prog);
const char *zeus_vm_program_fn_name(const ZeusVmProgram *prog, uint32_t index);
/* Register shared read-only host FFI callbacks once on ZeusVmProgram before spawning instances
 * (O(1) hash dispatch, zero per-instance duplication; instance-level registrations override). */
ZeusStatus zeus_vm_program_add_host_fn(ZeusVmProgram *prog, const char *name,
                                      ZeusVmHostFn fn, void *userdata);
ZeusStatus zeus_vm_program_add_host_fns(ZeusVmProgram *prog,
                                       const ZeusVmHostFnDesc *table, size_t count);

ZeusVmInstance *zeus_vm_instance_new(const ZeusVmProgram *prog);
void zeus_vm_instance_free(ZeusVmInstance *inst);
ZeusStatus zeus_vm_instance_reset(ZeusVmInstance *inst);

void zeus_vm_instance_set_sandbox(ZeusVmInstance *inst, uint32_t sandbox_flags);
uint32_t zeus_vm_instance_get_sandbox(const ZeusVmInstance *inst);
void zeus_vm_instance_set_userdata(ZeusVmInstance *inst, void *userdata);
void *zeus_vm_instance_get_userdata(const ZeusVmInstance *inst);
void zeus_vm_instance_set_step_limit(ZeusVmInstance *inst, uint64_t max_steps);
uint64_t zeus_vm_instance_get_step_limit(const ZeusVmInstance *inst);
uint64_t zeus_vm_instance_get_steps_executed(const ZeusVmInstance *inst);
void zeus_vm_instance_reset_steps(ZeusVmInstance *inst);
void zeus_vm_instance_set_heap_limit(ZeusVmInstance *inst, size_t max_bytes);
size_t zeus_vm_instance_get_heap_limit(const ZeusVmInstance *inst);
size_t zeus_vm_instance_get_heap_used(const ZeusVmInstance *inst);
void zeus_vm_instance_set_stack_limit(ZeusVmInstance *inst, size_t max_bytes);
void zeus_vm_instance_set_reg_limit(ZeusVmInstance *inst, uint32_t max_regs);
void zeus_vm_instance_set_call_depth_limit(ZeusVmInstance *inst, uint32_t max_depth);

/* Opt-in lightweight VM function enter/exit profiler trace hook (0 overhead when cb == NULL) */
typedef enum ZeusVmTraceEvent {
    ZEUS_VM_TRACE_ENTER = 0,
    ZEUS_VM_TRACE_EXIT  = 1
} ZeusVmTraceEvent;

typedef void (*ZeusVmTraceFn)(ZeusVmInstance *inst, ZeusVmTraceEvent ev,
                              uint32_t func_idx, const char *func_name,
                              uint32_t depth, uint64_t steps_executed,
                              void *userdata);

void zeus_vm_instance_set_trace_cb(ZeusVmInstance *inst, ZeusVmTraceFn cb, void *userdata);

ZeusStatus zeus_vm_instance_add_host_fn(ZeusVmInstance *inst, const char *name,
                                      ZeusVmHostFn fn, void *userdata);
ZeusStatus zeus_vm_instance_add_host_fns(ZeusVmInstance *inst,
                                       const ZeusVmHostFnDesc *table, size_t count);
ZeusStatus zeus_vm_instance_allow_host_region(ZeusVmInstance *inst, const void *base,
                                            size_t len, bool writable);
ZeusStatus zeus_vm_instance_allow_slice(ZeusVmInstance *inst, ZeusInterpSlice slice, bool writable);
bool zeus_vm_instance_revoke_host_region(ZeusVmInstance *inst, const void *base);
size_t zeus_vm_instance_host_region_mark(const ZeusVmInstance *inst);
void zeus_vm_instance_host_region_pop(ZeusVmInstance *inst, size_t mark);
void zeus_vm_instance_clear_host_regions(ZeusVmInstance *inst);
bool zeus_vm_instance_ptr_valid(const ZeusVmInstance *inst, const void *ptr, size_t len, bool write);
bool zeus_vm_instance_read_cstr(const ZeusVmInstance *inst, const void *ptr, size_t max_len,
                               const char **out_str, size_t *out_len);
bool zeus_vm_instance_write_bytes(ZeusVmInstance *inst, void *dst, const void *src, size_t len);
bool zeus_vm_instance_write_cstr(ZeusVmInstance *inst, void *dst, size_t dst_cap,
                                const char *src, size_t *out_written);

ZeusStatus zeus_vm_instance_run_constructors(ZeusVmInstance *inst);
ZeusStatus zeus_vm_instance_run_destructors(ZeusVmInstance *inst);
ZeusStatus zeus_vm_instance_call_fn(ZeusVmInstance *inst, ZeusInterpFn fn,
                                  const ZeusVal *args, size_t arg_count, ZeusVal *out_ret);
ZeusStatus zeus_vm_instance_call(ZeusVmInstance *inst, const char *fn_name,
                               const ZeusVal *args, size_t arg_count, ZeusVal *out_ret);

size_t zeus_vm_instance_diag_count(const ZeusVmInstance *inst);
const ZeusDiag *zeus_vm_instance_diag_get(const ZeusVmInstance *inst, size_t index);
size_t zeus_vm_instance_format_diags(const ZeusVmInstance *inst, char *buf, size_t cap);
size_t zeus_vm_instance_format_diags_json(const ZeusVmInstance *inst, char *buf, size_t cap);
void zeus_vm_instance_clear_diags(ZeusVmInstance *inst);

/* Resumable cooperative coroutines & durable snapshots on ZeusVmInstance */
ZeusInterpCoro *zeus_vm_instance_coro_new(ZeusVmInstance *inst, const char *fn_name,
                                         const ZeusVal *args, size_t arg_count);
ZeusInterpCoro *zeus_vm_instance_coro_new_fn(ZeusVmInstance *inst, ZeusInterpFn fn,
                                            const ZeusVal *args, size_t arg_count);
ZeusStatus zeus_vm_instance_yield(ZeusVmInstance *inst, const ZeusVal *yield_val);
ZeusStatus zeus_vm_instance_coro_snapshot(ZeusVmInstance *inst, ZeusInterpCoro *coro,
                                         uint8_t **out_buf, size_t *out_len);
ZeusStatus zeus_vm_instance_coro_restore(ZeusVmInstance *inst, const uint8_t *buf, size_t len,
                                        ZeusInterpCoro **out_coro);

/* Version */
const char *zeus_version(void);

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_H */
