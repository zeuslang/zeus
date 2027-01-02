#ifndef ZEUS_LSP_INDEX_H
#define ZEUS_LSP_INDEX_H

#include "core/arena.h"
#include "frontend/ast.h"
#include "frontend/lexer.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * Incremental Header / File Content Cache (mtime + size validated per epoch)
 * ========================================================================= */

typedef bool (*LspOpenDocOverlayFn)(const char *norm_path, const char **out_buf,
                                    size_t *out_len, void *userdata);

typedef struct LspFileCacheEntry {
    char *path;
    uint32_t hash;
    uint32_t checked_epoch;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t file_size;
    char *buf;
    size_t len;
    bool exists;
} LspFileCacheEntry;

typedef struct LspFileCache {
    LspFileCacheEntry *slots;
    size_t count;
    size_t cap;
    uint32_t epoch;
    uint64_t stat_hits;
    uint64_t read_misses;
    LspOpenDocOverlayFn overlay_cb;
    void *overlay_ud;
} LspFileCache;

void lsp_file_cache_init(LspFileCache *fc, LspOpenDocOverlayFn overlay_cb, void *overlay_ud);
void lsp_file_cache_free(LspFileCache *fc);
void lsp_file_cache_next_epoch(LspFileCache *fc);
void lsp_file_cache_invalidate(LspFileCache *fc, const char *path);

/* ZeusCppOptions.file_cache_cb compatible callback (userdata = LspFileCache *) */
bool lsp_file_cache_cpp_cb(const char *path, const char **out_buf, size_t *out_len,
                           bool *out_not_found, void *userdata);

/* =========================================================================
 * Cross-TU Workspace Symbol & Reference Index
 * ========================================================================= */

typedef enum LspSymKind {
    LSP_SK_FUNC = 1,
    LSP_SK_GLOBAL = 2,
    LSP_SK_STRUCT = 3,
    LSP_SK_UNION = 4,
    LSP_SK_ENUM = 5,
    LSP_SK_TYPEDEF = 6,
    LSP_SK_FIELD = 7,
    LSP_SK_ENUM_CONST = 8
} LspSymKind;

typedef struct LspIndexLoc {
    const char *fs_path;
    uint32_t line; /* 1-based */
    uint32_t col;  /* 1-based */
    uint32_t len;  /* identifier byte length */
    bool is_def;
} LspIndexLoc;

typedef struct LspIndexSym {
    const char *name;
    const char *owner_tag; /* Non-NULL for LSP_SK_FIELD */
    const char *fs_path;
    uint32_t line;
    uint32_t col;
    uint32_t len;
    LspSymKind kind;
    bool is_definition;
    bool is_static;
    uint32_t tu_id;
} LspIndexSym;

typedef struct LspIndexRef {
    const char *name;
    const char *owner_tag; /* Non-NULL for LSP_SK_FIELD */
    const char *fs_path;
    uint32_t line;
    uint32_t col;
    uint32_t len;
    LspSymKind kind;
    bool is_def;
    uint32_t tu_id;
} LspIndexRef;

typedef struct LspTuSlice {
    char *tu_path;
    uint32_t tu_id;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t file_size;
    ZeusArena arena;
    LspIndexSym *syms;
    size_t sym_count;
    size_t sym_cap;
    LspIndexRef *refs;
    size_t ref_count;
    size_t ref_cap;
} LspTuSlice;

typedef struct LspNameBucket {
    const char *name;
    uint32_t hash;
    uint32_t first_idx;
    uint32_t count;
} LspNameBucket;

typedef struct LspWorkspaceIndex {
    LspTuSlice **tus;
    size_t tu_count;
    size_t tu_cap;
    uint32_t next_tu_id;

    /* Flat rebuilt hash lookup tables (rebuilt lazily when dirty == true) */
    bool dirty;
    LspIndexSym *flat_syms;
    size_t flat_sym_count;
    LspNameBucket *sym_buckets;
    size_t sym_bucket_cap;

    LspIndexRef *flat_refs;
    size_t flat_ref_count;
    LspNameBucket *ref_buckets;
    size_t ref_bucket_cap;
} LspWorkspaceIndex;

void lsp_index_init(LspWorkspaceIndex *idx);
void lsp_index_free(LspWorkspaceIndex *idx);

/* Extract symbols & resolved references from a parsed TU into its compact slice
 * (replaces any prior slice for tu_path; caller can immediately free prog & toks!). */
void lsp_index_update_tu(LspWorkspaceIndex *idx, const char *tu_path,
                         const ZeusProgram *prog, const ZeusTokenList *toks,
                         const char *const *sys_dirs, size_t sys_dir_count);
void lsp_index_remove_tu(LspWorkspaceIndex *idx, const char *tu_path);

bool lsp_index_tu_is_fresh(const LspWorkspaceIndex *idx, const char *tu_path);

/* Cross-TU definition (prefers is_definition == true) & declaration lookups */
bool lsp_index_find_def(LspWorkspaceIndex *idx, const char *name, const char *owner_tag,
                        LspSymKind prefer_kind, bool prefer_definition, LspIndexLoc *out_loc);

/* Cross-TU reference query (deduplicated by path+line+col; only_tu_path != NULL restricts static syms) */
size_t lsp_index_find_refs(LspWorkspaceIndex *idx, const char *name, const char *owner_tag,
                           LspSymKind kind, const char *only_tu_path, bool include_decl,
                           LspIndexLoc *out_locs, size_t max_locs);

/* Workspace symbol substring search (case-insensitive) */
size_t lsp_index_search_symbols(LspWorkspaceIndex *idx, const char *query,
                                LspIndexSym *out_syms, size_t max_syms);

/* Discover .c source files recursively under root_dir (for projects without compile_commands.json) */
size_t lsp_index_discover_c_files(const char *root_dir, char ***out_paths, size_t max_files);

/* Helper: collect local variable / parameter references inside one function AST */
size_t lsp_collect_local_refs(const ZeusFunc *fn, const ZeusVar *target, bool include_decl,
                              LspIndexLoc *out_locs, size_t max_locs);

#endif /* ZEUS_LSP_INDEX_H */
