#ifndef ZEUS_REPL_INTERNAL_H
#define ZEUS_REPL_INTERNAL_H

#include "api/zeus_internal.h"
#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/target.h"
#include "frontend/ast.h"
#include "zeus_repl.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZEUS_REPL_UNDO_MAX 32u
#define ZEUS_REPL_HIST_VAL_MAX 100u

typedef struct ReplStrItem {
    char *text;
} ReplStrItem;

typedef struct ReplDeclItem {
    char *name;       /* Tag, typedef, or function name (may be empty for unnamed decls) */
    char *source;     /* Exact user-entered source text */
    bool is_func;
    bool is_type;
} ReplDeclItem;

typedef struct ReplVarSlot {
    char *name;
    char *extern_decl; /* e.g. "extern int x;" or "extern struct Vec2 p;" */
    char *type_decl;   /* e.g. "int" or "struct Vec2" */
    char *source;      /* Original user declaration source */
    uint8_t *storage;  /* Host-owned 16B-aligned persistent live bytes */
    size_t size;
    size_t align;
    size_t decl_name_off; /* Exact byte offset of declarator identifier in extern_decl, or SIZE_MAX */
    bool is_result_var; /* true for _, __, ___, _1.._N */
} ReplVarSlot;

typedef struct ReplHeapAlloc {
    void *ptr;
    size_t size;
} ReplHeapAlloc;

typedef struct ReplVirtHdr {
    char *name;
    char *src;
    size_t len;
} ReplVirtHdr;

typedef struct ReplHostSym {
    char *name;
    void *addr;
} ReplHostSym;

typedef struct ReplHostFn {
    char *name;
    ZeusInterpHostFn fn;
    void *userdata;
} ReplHostFn;

typedef struct ReplSnapshot {
    char **preambles;
    size_t preamble_count;
    ReplDeclItem *decls;
    size_t decl_count;
    ReplVarSlot *vars;
    size_t var_count;
    uint32_t anon_seq;
    uint32_t result_seq;
} ReplSnapshot;

struct ZeusRepl {
    ZeusReplConfig cfg;
    const ZeusTarget *target;
    volatile int interrupted;

    /* Session state */
    char **preambles;
    size_t preamble_count;
    size_t preamble_cap;

    ReplDeclItem *decls;
    size_t decl_count;
    size_t decl_cap;

    ReplVarSlot *vars;
    size_t var_count;
    size_t var_cap;

    uint32_t anon_seq;
    uint32_t result_seq;

    /* Persistent string/rodata pool (for session const char * survival) */
    ZeusArena str_arena;
    void **str_regions;
    size_t *str_region_lens;
    size_t str_region_count;
    size_t str_region_cap;

    /* Session-lifetime guest heap allocations (interp mode) */
    ReplHeapAlloc *heap_allocs;
    size_t heap_alloc_count;
    size_t heap_alloc_cap;
    size_t heap_bytes_used;

    /* Host configuration passed through to every evaluation ZeusContext */
    char **inc_paths;
    size_t inc_path_count;
    size_t inc_path_cap;

    ReplVirtHdr *virt_hdrs;
    size_t virt_hdr_count;
    size_t virt_hdr_cap;

    ReplHostSym *host_syms;
    size_t host_sym_count;
    size_t host_sym_cap;

    ReplHostFn *host_fns;
    size_t host_fn_count;
    size_t host_fn_cap;

    /* Undo ring (deep copies of declarations + variable storage bytes) */
    ReplSnapshot undo_ring[ZEUS_REPL_UNDO_MAX];
    size_t undo_count;
    bool suppress_undo;

    /* Recursion guards for :time / :load */
    uint32_t eval_depth;
    uint32_t load_depth;

    /* Last error string for :err and last loaded file for :reload */
    char *last_err;
    char *last_loaded_file;

    /* Cached AST metadata from latest valid session state (for completion & introspection) */
    bool meta_valid;
    ZeusArena meta_arena;
    ZeusInterner meta_interner;
    ZeusProgram meta_prog;
    ZeusArena tag_arena;
    ZeusInterner tag_interner;
    bool tag_arena_init;
};

/* Shared internal utilities (prefixed zeus_repl_ for strict SDK symbol hygiene!) */
char *zeus_repl_strdup(const char *s);
char *zeus_repl_strndup(const char *s, size_t n);
uint64_t zeus_repl_now_us(void);
void zeus_repl_buf_appendf(ZeusBuf *buf, const char *fmt, ...) ZEUS_PRINTF_LIKE(2, 3);
char *zeus_repl_buf_detach(ZeusBuf *buf);

/* Engine internals used by magic / pretty / complete */
void zeus_repl_build_preamble(const ZeusRepl *r, ZeusBuf *out, const char *exclude_var);
ZeusContext *zeus_repl_make_ctx(ZeusRepl *r, ZeusBuf *stdout_cap);
bool zeus_repl_parse_snippet_ast(ZeusRepl *r, const char *extra_src, size_t extra_len,
                                ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                ZeusProgram *out_prog, const char *user_src_for_diag);
bool zeus_repl_ensure_meta(ZeusRepl *r);
const ZeusType *zeus_repl_find_var_type(ZeusRepl *r, const char *name);
const ZeusType *zeus_repl_find_tag_type(ZeusRepl *r, const char *name);
const ZeusFunc *zeus_repl_find_func(ZeusRepl *r, const char *name);
ReplVarSlot *zeus_repl_find_var_slot(ZeusRepl *r, const char *name);
const ReplDeclItem *zeus_repl_find_decl(const ZeusRepl *r, const char *name);
bool zeus_repl_ptr_known_cstr(const ZeusRepl *r, const ZeusContext *ctx, const void *p,
                             size_t max_len, const char **out_str, size_t *out_len);

/* Type & value formatting (repl_pretty.c) */
void zeus_repl_format_type_decl(ZeusBuf *out, const ZeusType *ty, const char *var_name,
                               bool strip_top_qual, bool safec_nullable_ptr);
void zeus_repl_format_type_name(ZeusBuf *out, const ZeusType *ty);
void zeus_repl_pretty_value(const ZeusRepl *r, const ZeusContext *ctx, const ZeusType *ty,
                           const void *data, size_t data_size, bool color, bool is_interp,
                           ZeusBuf *out);
bool zeus_repl_introspect(ZeusRepl *r, const char *name, bool show_source, ZeusReplResult *out);

/* Magic commands (repl_magic.c) */
ZeusStatus zeus_repl_exec_magic(ZeusRepl *r, const char *line, ZeusReplResult *out);
ZeusStatus zeus_repl_reload_file(ZeusRepl *r, const char *path, ZeusReplResult *out);

/* Syntax highlighting & caret diagnostic formatting (repl_highlight.c) */
void zeus_repl_format_diags_remapped(const ZeusDiagList *diags, const char *user_src,
                                    bool color, ZeusBuf *out);

#endif /* ZEUS_REPL_INTERNAL_H */
