#ifndef ZEUS_CPP_H
#define ZEUS_CPP_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/target.h"
#include "frontend/token.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

typedef struct ZeusCppDefine {
    const char *name;
    const char *value; /* NULL means -U (undef) */
} ZeusCppDefine;

typedef struct ZeusCppVirtualHeader {
    const char *name;
    const char *src;
    size_t len;
} ZeusCppVirtualHeader;

typedef struct ZeusCppOptions {
    const char *const *include_paths;
    size_t include_path_count;
    size_t user_include_count; /* prefix of include_paths that are user (-I) dirs */
    const ZeusCppDefine *defines;
    size_t define_count;
    const char *const *force_includes;
    size_t force_include_count;
    const ZeusCppVirtualHeader *virtual_headers;
    size_t virtual_header_count;
    bool no_fs_includes; /* Sandbox: never open/stat host filesystem for #include/__has_include */
    bool safec_mode;
    bool c23_mode;
    bool splice_in_place; /* Caller grants permission to splice `src` buffer in-place */
    uint32_t target_features;
    void (*on_include_cb)(const char *path, bool is_system, void *userdata);
    void *on_include_ud;
    /* Optional external header/file cache (e.g. incremental LSP server cache).
     * Returns true if cache answered (sets *out_not_found=true if absent, or returns
     * borrowed read-only *out_buf / *out_len valid for the duration of preprocessing). */
    bool (*file_cache_cb)(const char *path, const char **out_buf, size_t *out_len,
                          bool *out_not_found, void *userdata);
    void *file_cache_ud;
    const char *const *framework_paths;
    size_t framework_path_count;
    size_t user_framework_count; /* prefix of framework_paths that are user (-F) dirs */
} ZeusCppOptions;

typedef struct ZeusCppStream ZeusCppStream;

ZeusCppStream *zeus_cpp_stream_new(const char *filename, const char *src, size_t len,
                                 const ZeusTarget *target, const ZeusCppOptions *opts,
                                 ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                 ZeusTokenList *out_tokens);
ZeusCppStream *zeus_cpp_stream_new_file(const char *filename, FILE *fp, size_t file_len,
                                      const ZeusTarget *target, const ZeusCppOptions *opts,
                                      ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                      ZeusTokenList *out_tokens);
bool zeus_cpp_stream_next_chunk(ZeusCppStream *st, ZeusTokenList *out_tokens, size_t target_tokens);
bool zeus_cpp_stream_had_error(const ZeusCppStream *st);
void zeus_cpp_stream_free(ZeusCppStream *st);

typedef struct ZeusFastChunkLexer {
    const char *src;
    size_t len;
    size_t pos;
    uint32_t line;
    size_t line_start;
    uint32_t file_id;
    const char *interned_file;
    ZeusArena *arena;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    bool done;
    bool fallback;
} ZeusFastChunkLexer;

void zeus_fast_lex_init(ZeusFastChunkLexer *lx, const char *filename, const char *src, size_t len,
                       ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                       ZeusTokenList *out_tokens);

bool zeus_fast_lex_next_chunk(ZeusFastChunkLexer *lx, ZeusTokenList *out_tokens,
                             size_t target_tokens);

bool zeus_preprocess(const char *filename, const char *src, size_t len,
                    const ZeusTarget *target, const ZeusCppOptions *opts,
                    ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                    ZeusTokenList *out_tokens);

bool zeus_tokens_emit_preprocessed(const ZeusTokenList *tokens, FILE *out);

#endif /* ZEUS_CPP_H */
