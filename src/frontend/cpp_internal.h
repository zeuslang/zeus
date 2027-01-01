#ifndef ZEUS_CPP_INTERNAL_H
#define ZEUS_CPP_INTERNAL_H

#include "frontend/cpp.h"
#include "core/buf.h"
#include "core/zeus_core.h"
#include "frontend/lexer.h"
#include "safec/sc_meta.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Internal namespace prefixing: keep static-archive exports strictly zeus_* */
#define cpp_consume_macro_token_slow zeus_cpp_consume_macro_token_slow
#define cpp_define_macro_obj zeus_cpp_define_macro_obj
#define cpp_define_simple_num zeus_cpp_define_simple_num
#define cpp_define_str zeus_cpp_define_str
#define cpp_define_u64 zeus_cpp_define_u64
#define cpp_init_predefined zeus_cpp_init_predefined
#define cpp_undef_macro zeus_cpp_undef_macro
#define embed_collect_paren_args zeus_embed_collect_paren_args
#define embed_resolve_and_read zeus_embed_resolve_and_read
#define eval_if_line zeus_eval_if_line
#define eval_if_line_val zeus_eval_if_line_val
#define expand_one_macro zeus_expand_one_macro
#define expand_token_list zeus_expand_token_list
#define is_macro_or_builtin_defined zeus_is_macro_or_builtin_defined
#define is_protected_safec_macro zeus_is_protected_safec_macro
#define pp_lex_buffer zeus_pp_lex_buffer
#define pp_macros_identical zeus_pp_macros_identical
#define pp_tok_is_punct zeus_pp_tok_is_punct
#define resolve_include_path zeus_resolve_include_path
#define resolve_include_path_ex zeus_resolve_include_path_ex
#define stringify_tokens zeus_stringify_tokens


#define CPP_MACRO_BUCKETS 16384u
#define CPP_INC_BUCKETS   512u
#define CPP_TOK_SLAB_CAP  2048u

typedef enum PpTokKind {
    PP_EOF = 0,
    PP_IDENT,
    PP_NUMBER,
    PP_STR,
    PP_CHAR,
    PP_PUNCT,
    PP_PRAGMA_PACK,
    PP_PRAGMA_SAFEC,
    PP_PRAGMA_VIS,
    PP_END_MACRO,
    PP_PLACEMARKER
} PpTokKind;

typedef struct HideSet {
    ZeusStr name;
    struct HideSet *next;
} HideSet;

typedef struct PpMacro PpMacro;

typedef struct PpTok {
    uint8_t kind;
    uint8_t tok_kind; /* Cached ZeusTokenKind for PP_PUNCT (0 = fallback) */
    bool at_bol;
    bool has_space;
    bool no_expand;   /* C11 6.10.3.4 blue-paint: permanently non-expandable */
    uint32_t raw_len;
    ZeusSourceLoc loc;
    const char *raw;
    ZeusStr ident;
    HideSet *hideset;
    PpMacro *end_macro; /* For PP_END_MACRO sentinel */
    uint32_t trace_id;  /* Index into out_tokens->macro_traces (UINT32_MAX = none) */
    struct PpTok *next;
} PpTok;

struct PpMacro {
    ZeusStr name;
    ZeusSourceLoc def_loc;
    bool is_func_like;
    bool is_variadic;
    bool is_expanding; /* Active on C11 6.10.3.4 rescan stack */
    ZeusStr va_name;
    ZeusStr *params;
    uint32_t param_count;
    PpTok *body;
    bool is_builtin_file;
    bool is_builtin_line;
    bool is_builtin_counter;
    uint8_t fast_state; /* 0 = unchecked, 1 = cached obj fast_toks, 2 = uncacheable,
                         * 3 = 1-arg paren identity #define F(X) (X),
                         * 4 = const-body func macro #define F(...) <const fast_toks> */
    uint8_t fast_len;
    bool fast_has_brace;
    uint32_t fast_epoch;
    uint32_t def_trace_id;
    ZeusToken *fast_toks; /* Lazily allocated only when fast_state == 1 */
    struct PpMacro *next;
};

typedef struct CondFrame {
    bool parent_active;
    bool cur_active;
    bool branch_taken;
    bool saw_else;
    ZeusSourceLoc loc;
} CondFrame;

typedef struct OnceFile {
    const char *path;
    struct OnceFile *next;
} OnceFile;

typedef struct GuardFile {
    const char *path;
    ZeusStr guard;
    struct GuardFile *next;
} GuardFile;

typedef struct MacroPushEntry {
    ZeusStr name;
    PpMacro *saved; /* NULL if macro was undefined at push time */
    struct MacroPushEntry *next;
} MacroPushEntry;

typedef struct IncCacheEntry {
    const char *inc_name;
    const char *resolved;
    bool is_sys;
    int inc_dir_idx;
    struct IncCacheEntry *next;
} IncCacheEntry;

typedef struct CachedFile {
    const char *path;
    char *heap_buf; /* Owned malloc buffer (freed once guarded or on cpp teardown) */
    const char *spliced;
    size_t spliced_len;
    uint32_t *splices;
    uint32_t splice_count;
    uint32_t active_depth;
    struct CachedFile *next;
    struct CachedFile *all_next;
} CachedFile;

typedef struct NegPathEntry {
    const char *path;
    struct NegPathEntry *next;
} NegPathEntry;

typedef struct CppState {
    const ZeusTarget *target;
    const ZeusCppOptions *opts;
    ZeusArena *arena;
    ZeusArena ephem_arena;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    ZeusTokenList *out_tokens_for_trace;

    PpMacro **buckets;
    uint64_t macro_bits[CPP_MACRO_BUCKETS / 64u]; /* 2KB L1 exact bucket occupancy bitset */
    uint64_t single_macro_bits[2];                /* 16B L1 exact 1-char macro occupancy bitmap */
    uint64_t kw_bits[8];                          /* 64B L1 512-bit C11 keyword bloom filter */
    PpTok *tok_slab;
    uint32_t tok_slab_left;
    PpTok *ephem_tok_slab;
    uint32_t ephem_tok_left;
    bool use_ephem;
    OnceFile *once_files;
    GuardFile **guard_buckets;
    IncCacheEntry **inc_buckets;
    CachedFile **file_buckets;
    CachedFile *all_cached_files;
    NegPathEntry **neg_buckets;
    MacroPushEntry *macro_stack;

    ZeusStr kw_va_args;
    ZeusStr kw_va_opt;
    ZeusStr kw_defined;
    ZeusStr kw_has_include;
    ZeusStr kw_has_include_next;
    ZeusStr kw_has_embed;
    ZeusStr kw_has_builtin;
    ZeusStr kw_has_attribute;
    ZeusStr kw_has_feature;
    ZeusStr kw_has_extension;
    ZeusStr kw_has_c_attribute;
    ZeusStr kw_has_declspec_attribute;
    ZeusStr kw_pragma;

    uint32_t include_depth;
    uint32_t macro_depth;
    uint32_t expanded_tokens;
    uint32_t macro_epoch;
    uint32_t counter_val;
    int cur_inc_dir_idx;
    uint32_t cur_file_id;
    uint8_t cur_file_flags;
    bool streaming_file;
    bool c23_mode;
    bool token_limit_hit;
    bool had_error;
} CppState;

typedef struct IfVal {
    int64_t val;
    bool is_unsigned;
} IfVal;

bool cpp_consume_macro_token_slow(CppState *cpp, ZeusSourceLoc loc);

static inline bool cpp_consume_macro_token(CppState *cpp, ZeusSourceLoc loc) {
    if (cpp->expanded_tokens >= ZEUS_MAX_MACRO_TOKENS) {
        return cpp_consume_macro_token_slow(cpp, loc);
    }
    cpp->expanded_tokens++;
    return true;
}

static inline ZeusArena *pp_scratch_arena(CppState *cpp) {
    return cpp->use_ephem ? &cpp->ephem_arena : cpp->arena;
}

static inline PpTok *pp_alloc_tok(CppState *cpp) {
    PpTok *t;
    if (cpp->use_ephem) {
        if (cpp->ephem_tok_left == 0u) {
            cpp->ephem_tok_slab = (PpTok *)zeus_arena_alloc_aligned(
                &cpp->ephem_arena, sizeof(PpTok) * 256u, _Alignof(PpTok));
            ZEUS_ASSERT(cpp->ephem_tok_slab != NULL);
            cpp->ephem_tok_left = 256u;
        }
        cpp->ephem_tok_left--;
        t = cpp->ephem_tok_slab++;
    } else {
        if (cpp->tok_slab_left == 0u) {
            cpp->tok_slab = (PpTok *)zeus_arena_alloc_aligned(
                cpp->arena, sizeof(PpTok) * CPP_TOK_SLAB_CAP, _Alignof(PpTok));
            ZEUS_ASSERT(cpp->tok_slab != NULL);
            cpp->tok_slab_left = CPP_TOK_SLAB_CAP;
        }
        cpp->tok_slab_left--;
        t = cpp->tok_slab++;
    }
    t->no_expand = false;
    t->end_macro = NULL;
    t->trace_id = UINT32_MAX;
    return t;
}

static inline PpTok *pp_clone_tok(CppState *cpp, const PpTok *src) {
    PpTok *copy = pp_alloc_tok(cpp);
    *copy = *src;
    copy->next = NULL;
    return copy;
}

static inline bool pp_tok_is_char(const PpTok *t, char ch) {
    return t != NULL && t->kind == PP_PUNCT && t->raw_len == 1u && t->raw[0] == ch;
}


static inline PpMacro *cpp_find_macro(const CppState *cpp, ZeusStr name) {
    uint32_t b = name.hash & (CPP_MACRO_BUCKETS - 1u);
    if ((cpp->macro_bits[b >> 6] & (UINT64_C(1) << (b & 63u))) == 0u) {
        return NULL;
    }
    for (PpMacro *m = cpp->buckets[b]; m != NULL; m = m->next) {
        if (m->name.ptr == name.ptr) {
            return m;
        }
    }
    return NULL;
}

static inline PpMacro *cpp_find_macro_raw(const CppState *cpp, const char *s, size_t len, uint32_t hash) {
    uint32_t b = hash & (CPP_MACRO_BUCKETS - 1u);
    if ((cpp->macro_bits[b >> 6] & (UINT64_C(1) << (b & 63u))) == 0u) {
        return NULL;
    }
    for (PpMacro *m = cpp->buckets[b]; m != NULL; m = m->next) {
        if (m->name.hash == hash && m->name.len == (uint32_t)len &&
            zeus_bytes_eq_inline(m->name.ptr, s, len)) {
            return m;
        }
    }
    return NULL;
}


/* cpp.c internal helpers */
bool is_protected_safec_macro(const char *name);
bool pp_tok_is_punct(const PpTok *t, const char *s);
PpTok *pp_lex_buffer(CppState *cpp, const char *filename, const char *src, size_t raw_len);
char *resolve_include_path_ex(CppState *cpp, const char *cur_file,
                              const char *inc_name, bool is_angled, bool is_next,
                              int start_dir_idx, size_t *out_len, char **out_contents,
                              bool *out_is_sys, int *out_dir_idx);
char *resolve_include_path(CppState *cpp, const char *cur_file,
                           const char *inc_name, bool is_angled,
                           size_t *out_len, char **out_contents, bool *out_is_sys);
PpTok *embed_collect_paren_args(CppState *cpp, PpTok **io_p);
ZeusReadFileStatus embed_resolve_and_read(CppState *cpp, const char *filename,
                                          const char *emb_name, bool is_angled,
                                          bool has_limit, uint64_t limit_val,
                                          size_t max_budget, bool probe_only,
                                          uint8_t **out_data, size_t *out_len);

/* cpp_macro.c internal helpers */
bool pp_macros_identical(const PpMacro *a, const PpMacro *b);
PpMacro *cpp_define_macro_obj(CppState *cpp, ZeusStr name);
void cpp_undef_macro(CppState *cpp, ZeusStr name);
void cpp_define_str(CppState *cpp, const char *name, const char *val);
void cpp_define_simple_num(CppState *cpp, const char *name, const char *val_lit);
void cpp_define_u64(CppState *cpp, const char *name, uint64_t val);
void cpp_init_predefined(CppState *cpp);
PpTok *stringify_tokens(CppState *cpp, const PpTok *toks, ZeusSourceLoc loc);
PpTok *expand_one_macro(CppState *cpp, PpMacro *m, PpTok *inv_tok, PpTok **rest_in,
                        PpTok **out_tail);
PpTok *expand_token_list(CppState *cpp, PpTok *input);

/* cpp_eval.c internal helpers */
bool is_macro_or_builtin_defined(CppState *cpp, ZeusStr name);
bool eval_if_line(CppState *cpp, const char *cur_file, PpTok *line_toks, ZeusSourceLoc loc);
IfVal eval_if_line_val(CppState *cpp, const char *cur_file, PpTok *line_toks, ZeusSourceLoc loc);

#endif /* ZEUS_CPP_INTERNAL_H */
