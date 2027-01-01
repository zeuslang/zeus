#ifndef ZEUS_INTERNAL_H
#define ZEUS_INTERNAL_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#if !defined(ZEUS_INTERP_ONLY)
#include "emit/obj.h"
#include "jit/jit.h"
#endif
#include "interp/interp.h"
#include "safec/sc_meta.h"
#include "zeus.h"

typedef struct ZeusIncludePath {
    const char *path;
    bool is_system;
    struct ZeusIncludePath *next;
} ZeusIncludePath;

typedef struct ZeusVirtualHeader {
    char *name;
    char *src;
    size_t len;
    struct ZeusVirtualHeader *next;
} ZeusVirtualHeader;

typedef struct ZeusMacroDef {
    ZeusStr name;
    const char *value; /* NULL means -U (undef) */
    struct ZeusMacroDef *next;
} ZeusMacroDef;

typedef struct ZeusHostSymbol {
    ZeusStr name;
    void *addr;
    struct ZeusHostSymbol *next;
} ZeusHostSymbol;

typedef struct ZeusStagedUnit {
    const char *filename;
    const char *src;
    size_t len;
    struct ZeusStagedUnit *next;
} ZeusStagedUnit;

struct ZeusContext {
    ZeusArena session_arena;
    ZeusArena func_arena;
    ZeusInterner interner;
    ZeusDiagList diags;

    const ZeusTarget *target;
    ZeusOptLevel opt_level;
    ZeusStdVersion std_version;
    uint32_t dump_flags;
    int64_t opt_fuel;
    const char *opt_disable_passes;
    const char *opt_dump_ir_after;
    bool opt_notes;
    uint32_t target_features;
    const char *wasm_wit_path;
    bool emit_debug_info;
    bool lto_enabled;
    bool instrument_functions;
    ZeusVisibility default_vis;

    uint32_t safec_flags;
    ZeusSafeCBoundsMode safec_bounds_mode;
    uint32_t ubsan_flags;
    bool syntax_only;
    ZeusIncludePath *safec_types_head;
    ZeusIncludePath *safec_types_tail;
    ZeusSafeCContractTable safec_contracts;

    ZeusIncludePath *include_head;
    ZeusIncludePath *include_tail;
    ZeusIncludePath *sys_include_head;
    ZeusIncludePath *sys_include_tail;
    ZeusIncludePath *force_inc_head;
    ZeusIncludePath *force_inc_tail;
    ZeusVirtualHeader *virt_hdr_head;
    ZeusVirtualHeader *virt_hdr_tail;
    ZeusIncludePath *dep_head;
    ZeusIncludePath *dep_tail;
    bool track_deps;

    ZeusIncludePath *lib_path_head;
    ZeusIncludePath *lib_path_tail;
    ZeusIncludePath *rpath_head;
    ZeusIncludePath *rpath_tail;
    const char *install_name;
    const char *out_implib;
    const char *sysroot_dir;
    const char *entitlements_xml;
    size_t entitlements_len;

    bool timings_enabled;
    ZeusTimings timings;

    ZeusMacroDef *macro_head;
    ZeusMacroDef *macro_tail;

    ZeusHostSymbol *host_sym_head;

    ZeusStagedUnit *staged_head;
    ZeusStagedUnit *staged_tail;
    size_t staged_count;

#if !defined(ZEUS_INTERP_ONLY)
    bool has_obj;
    ZeusObjImage obj;

    bool has_jit;
    ZeusJitImage jit;
#endif

    /* iOS-safe bytecode interpreter state (zero MAP_JIT / PROT_EXEC) */
    ZeusInterpHostEntry *interp_host_head;
    ZeusInterpHostRegion *interp_host_regions;
    size_t interp_host_region_count;
    size_t interp_host_region_cap;
    uint64_t interp_step_limit;
    size_t interp_heap_limit;
    size_t interp_stack_limit;
    uint32_t interp_reg_limit;
    uint32_t interp_call_depth_limit;
    uint32_t sandbox_flags;
    bool has_interp;
    ZeusInterpModule interp;

    /* Lightweight source provenance so zeus_compile_string/file -> zeus_interp_finalize works
     * with ZERO overhead on AOT RSS or -O0 JIT latency */
    const char *last_interp_fname;
    const char *last_interp_src;
    size_t last_interp_src_len;
    char *last_interp_src_heap;
    const char **last_interp_files;
    size_t last_interp_file_count;
};

#endif /* ZEUS_INTERNAL_H */
