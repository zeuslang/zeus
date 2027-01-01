#ifndef ZEUS_LINK_LTO_H
#define ZEUS_LINK_LTO_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/target.h"
#include "emit/obj.h"
#include "zeus.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ZeusLtoResult {
    bool used_lto;
    bool has_merged_obj;
    bool owns_storage;
    ZeusArena arena;
    ZeusInterner interner;
    ZeusObjImage merged_obj;

    /* Filtered input lists for the native linker (non-LTO paths + [merged_obj, non-LTO in_mem]) */
    const char **native_paths;
    size_t native_path_count;
    const ZeusObjImage **native_objs;
    size_t native_obj_count;

    /* Owned temporary paths/buffers freed by zeus_lto_result_free */
    char **owned_paths;
    size_t owned_path_count;
} ZeusLtoResult;

/* Inspect all linker inputs (.o/.obj/.a and in-memory ZeusObjImages) for embedded ZIR1 ThinLTO
 * IR sections. If none exist, sets out->used_lto = false and returns true with zero overhead.
 * If any exist, verifies CRC32/bounds strictly, merges all LTO TUs, runs whole-program LTO
 * (internalization, devirtualization, IPCP, cross-TU inlining, dead function/global elim,
 * full -O2 optimization) and emits native machine code into out->merged_obj. */
bool zeus_lto_process_inputs(const ZeusTarget *target, bool is_shared,
                            ZeusOptLevel opt_level,
                            const char *const *input_paths, size_t input_path_count,
                            const ZeusObjImage *const *in_mem_objs, size_t in_mem_obj_count,
                            ZeusLtoResult *out, ZeusDiagList *diags);

void zeus_lto_result_free(ZeusLtoResult *res);

#endif /* ZEUS_LINK_LTO_H */
