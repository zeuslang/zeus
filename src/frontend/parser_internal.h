#ifndef ZEUS_PARSER_INTERNAL_H
#define ZEUS_PARSER_INTERNAL_H

#include "frontend/parser.h"
#include "core/zeus_core.h"
#include "frontend/const_eval.h"

#include <string.h>

/* Internal namespace prefixing: keep static-archive exports strictly zeus_* */
#define add_global zeus_add_global
#define apply_pragma_pack zeus_apply_pragma_pack
#define apply_pragma_vis zeus_apply_pragma_vis
#define apply_pragma_safec zeus_apply_pragma_safec
#define check_assign_types zeus_check_assign_types
#define clone_type zeus_clone_type
#define clone_type_deep zeus_clone_type_deep
#define composite_type zeus_composite_type
#define cur_token_origin zeus_cur_token_origin
#define decay_expr_slow zeus_decay_expr_slow
#define declare_local_var zeus_declare_local_var
#define define_enum_const zeus_define_enum_const
#define define_tag zeus_define_tag
#define define_typedef zeus_define_typedef
#define enter_depth_slow zeus_enter_depth_slow
#define expect_slow zeus_expect_slow
#define expr_promoted_type zeus_expr_promoted_type
#define find_or_add_label zeus_find_or_add_label
#define get_builtin_va_list_type zeus_get_builtin_va_list_type
#define int_fits_type zeus_int_fits_type
#define is_auto_inferred_type zeus_is_auto_inferred_type
#define is_null_ptr_const zeus_is_null_ptr_const
#define is_typename_start zeus_is_typename_start
#define lookup_enum_const zeus_lookup_enum_const
#define lookup_func zeus_lookup_func
#define lookup_tag zeus_lookup_tag
#define lookup_tag_cur_scope zeus_lookup_tag_cur_scope
#define lookup_typedef zeus_lookup_typedef
#define lookup_var_or_global zeus_lookup_var_or_global
#define make_array_type zeus_make_array_type
#define make_cast zeus_make_cast
#define make_prim_type zeus_make_prim_type
#define make_ptr_type zeus_make_ptr_type
#define make_ptr_type_unqual zeus_make_ptr_type_unqual
#define make_vector_type zeus_make_vector_type
#define parse_assign zeus_parse_assign
#define parse_attributes_ext_slow zeus_parse_attributes_ext_slow
#define parse_auto_inferred_init zeus_parse_auto_inferred_init
#define parse_block zeus_parse_block
#define parse_const_int_expr zeus_parse_const_int_expr
#define parse_decl_spec zeus_parse_decl_spec
#define parse_declarator zeus_parse_declarator
#define parse_error zeus_parse_error
#define parse_expr zeus_parse_expr
#define parse_initializer zeus_parse_initializer
#define parse_optional_asm_label zeus_parse_optional_asm_label
#define parse_safec_bounds_quals_slow zeus_parse_safec_bounds_quals_slow
#define parse_static_assert zeus_parse_static_assert
#define parse_ternary zeus_parse_ternary
#define parse_type_name zeus_parse_type_name
#define parser_check_discarded_result zeus_parser_check_discarded_result
#define parser_check_duplicated_if zeus_parser_check_duplicated_if
#define parser_check_duplicated_ternary zeus_parser_check_duplicated_ternary
#define parser_check_func_warnings zeus_parser_check_func_warnings
#define pop_scope zeus_pop_scope
#define ptrmap_put zeus_ptrmap_put
#define push_scope zeus_push_scope
#define record_const_metadata zeus_record_const_metadata
#define refresh_tag_type zeus_refresh_tag_type
#define safec_add_notice zeus_safec_add_notice
#define safec_add_unsafe_region zeus_safec_add_unsafe_region
#define safec_apply_attrs_to_decl zeus_safec_apply_attrs_to_decl
#define safec_apply_attrs_to_func zeus_safec_apply_attrs_to_func
#define safec_apply_attrs_to_type zeus_safec_apply_attrs_to_type
#define safec_clone_type_meta zeus_safec_clone_type_meta
#define safec_ensure_func_meta zeus_safec_ensure_func_meta
#define safec_ensure_type_meta zeus_safec_ensure_type_meta
#define safec_merge_parsed_attrs zeus_safec_merge_parsed_attrs
#define safec_resolve_expr_range zeus_safec_resolve_expr_range
#define safec_resolve_func_forward_refs zeus_safec_resolve_func_forward_refs
#define safec_resolve_global_lock_orders zeus_safec_resolve_global_lock_orders
#define safec_resolve_struct_forward_refs zeus_safec_resolve_struct_forward_refs
#define token_macro_from_system_header zeus_token_macro_from_system_header
#define unqual_type zeus_unqual_type


#define PARSER_LOCAL_BUCKETS 256u

struct Scope;

typedef struct ScopeVar {
    const char *name_ptr;
    uint32_t name_hash;
    struct Scope *scope;
    ZeusVar *var;
    ZeusGlobal *global;
    ZeusFunc *func;
    struct ScopeVar *next;
    struct ScopeVar *hash_next;
} ScopeVar;

typedef struct ScopeTypedef {
    ZeusStr name;
    ZeusType *type;
    struct ScopeTypedef *next;
} ScopeTypedef;

typedef struct ScopeEnum {
    ZeusStr name;
    int64_t value;
    ZeusType *type; /* non-NULL for C23 enums with fixed underlying type */
    struct ScopeEnum *next;
} ScopeEnum;

typedef struct ScopeTag {
    ZeusStr name;
    ZeusType *type;
    struct ScopeTag *next;
} ScopeTag;

typedef struct Scope {
    ScopeVar *vars;
    ScopeTypedef *typedefs;
    ScopeEnum *enums;
    ScopeTag *tags;
    uint32_t typedef_cnt;
    uint32_t enum_cnt;
    struct Scope *parent;
} Scope;

typedef struct LabelRec {
    ZeusStr name;
    ZeusSourceLoc loc;
    bool defined;
    bool used;
    struct LabelRec *next;
} LabelRec;

typedef struct ParsedSafeCAttrs {
    bool has_any;
    bool is_unsafe;
    uint8_t ptr_kind;
    uint8_t nullability;
    uint8_t bounds_kind;
    uint8_t param_flow;
    bool is_noescape;
    bool is_lifetime_bound;
    bool is_inits;
    bool is_inits_on_zero;
    bool is_consumes_on_nonnull;
    bool is_owned_handle;
    int64_t owned_sentinel;
    bool has_lock_rank;
    int64_t lock_rank;
    bool is_until_next_call;
    bool is_zeroed;
    bool is_send;
    bool is_view;
    bool is_interface;
    bool is_private;
    bool is_capability;
    bool is_no_padding;
    bool is_must_init;
    bool is_distinct;
    bool is_packed;
    bool is_null_terminated;
    bool bounds_proven;
    bool bounds_unproven;
    bool no_bounds_checks;

    uint32_t bounds_tok_start;
    uint32_t bounds_tok_end;
    ZeusSourceLoc bounds_loc;
    int64_t terminated_val;

    ZeusStr owned_by_fn;
    ZeusStr pool_ref_name;
    ZeusStr tagged_by_field;
    ZeusStr capability_name;

    bool is_malloc_attr;
    bool has_dealloc;
    ZeusStr dealloc_fn;
    uint32_t dealloc_arg_idx;

    bool has_alloc_size;
    uint32_t alloc_size_arg1;
    uint32_t alloc_size_arg2;

    bool has_alloc_align;
    uint32_t alloc_align_arg;

    bool has_format;
    bool format_is_scanf;
    uint32_t format_str_idx;
    uint32_t format_va_idx;

    bool has_callback;
    uint32_t callback_fn_idx;
    uint32_t callback_user_idx;
    ZeusStr callback_fn_name;
    ZeusStr callback_user_name;

    bool is_pure;
    bool is_const_fn;
    bool is_warn_unused;
    bool is_unavailable;
    ZeusStr unavailable_msg;
    bool is_deprecated;
    ZeusStr deprecated_msg;
    bool allow_deprecated;
    bool is_no_recurse;

    bool is_no_sanitize;
    bool is_no_stack_protector;
    bool has_section;

    bool has_guarded_by;
    uint32_t guarded_tok_start;
    uint32_t guarded_tok_end;
    ZeusSourceLoc guarded_loc;

    bool has_pt_guarded_by;
    uint32_t pt_guarded_tok_start;
    uint32_t pt_guarded_tok_end;

    ZeusSafeCExprItem *pre_conds;
    ZeusSafeCExprItem *post_conds;
    ZeusSafeCExprItem *requires_locks;
    ZeusSafeCExprItem *acquires_locks;
    ZeusSafeCExprItem *releases_locks;
    ZeusSafeCExprItem *excludes_locks;
    ZeusSafeCExprItem *acquired_before_locks;
    ZeusSafeCExprItem *acquired_after_locks;
    ZeusSafeCExprItem *when_vals;

    bool has_unknown_attr;
    ZeusStr unknown_attr_name;
    ZeusSourceLoc unknown_attr_loc;
} ParsedSafeCAttrs;

typedef struct ParsedAttrs {
    uint32_t align;
    bool is_weak;
    uint8_t visibility; /* 0 = unset, 1 = default, 2 = hidden */
    bool is_noinline;
    bool is_no_instrument;
    bool is_gnu_inline;
    bool is_unused;
    bool is_noreturn;
    bool is_warn_unused;
    bool is_constructor;
    bool is_destructor;
    bool is_packed;
    bool is_transparent_union;
    uint32_t ctor_priority;
    uint32_t dtor_priority;
    ZeusStr wasm_export_name;
    ZeusStr wasm_import_module;
    ZeusStr wasm_import_name;
    uint8_t vec_attr_kind; /* 0 = none, 1 = ext_vector_type(N), 2 = vector_size(B) */
    uint64_t vec_attr_val;
    ZeusSourceLoc vec_attr_loc;
    ParsedSafeCAttrs sc;
} ParsedAttrs;

typedef struct DeclSpec {
    ZeusType *type;
    bool is_typedef;
    bool is_static;
    bool is_extern;
    bool is_auto;
    bool is_constexpr;
    bool is_register;
    bool is_tls;
    bool is_inline;
    bool is_noreturn;
    bool is_warn_unused;
    bool is_weak;
    uint8_t visibility; /* 0 = unset, 1 = default, 2 = hidden */
    bool is_noinline;
    bool is_no_instrument;
    bool is_gnu_inline;
    bool is_unused;
    bool is_constructor;
    bool is_destructor;
    bool is_packed;
    bool is_transparent_union;
    uint32_t ctor_priority;
    uint32_t dtor_priority;
    ZeusStr wasm_export_name;
    ZeusStr wasm_import_module;
    ZeusStr wasm_import_name;
    uint32_t alignas_val;
    bool has_alignas;
    uint32_t alignas_explicit;
    uint8_t vec_attr_kind; /* 0 = none, 1 = ext_vector_type(N), 2 = vector_size(B) */
    uint64_t vec_attr_val;
    ZeusSourceLoc vec_attr_loc;
    ParsedSafeCAttrs sc;
} DeclSpec;

typedef struct ParamInfo {
    ZeusType *type;
    ZeusStr name;
    ZeusSourceLoc loc;
    bool is_unused;
    ParsedSafeCAttrs *sc;
} ParamInfo;

typedef struct PtrMapEntry {
    const char *key;
    uint32_t hash;
    void *val;
} PtrMapEntry;

typedef struct PtrMap {
    PtrMapEntry *slots;
    uint32_t cap;
    uint32_t count;
} PtrMap;


typedef struct SwitchCaseSet {
    ZeusStmt *stmt;
    uint32_t case_count;
    int64_t *ht_vals;
    uint8_t *ht_used;
    uint32_t ht_cap;
    struct SwitchCaseSet *prev;
} SwitchCaseSet;

typedef struct Parser {
    const ZeusTokenList *tok_list;
    const ZeusToken *tokens;
    size_t count;
    size_t pos;

    const ZeusTarget *target;
    ZeusArena *arena;
    ZeusArena *decl_arena;
    ZeusArena *body_arena;
    ZeusFastEmitFuncCb fast_cb;
    void *fast_ud;
    bool stream_active;
    bool stream_allow_globals;
    ZeusInterner *interner;
    ZeusDiagList *diags;

    /* Builtin canonical types */
    ZeusType *ty_void;
    ZeusType *ty_bool;
    ZeusType *ty_char;
    ZeusType *ty_schar;
    ZeusType *ty_uchar;
    ZeusType *ty_short;
    ZeusType *ty_ushort;
    ZeusType *ty_int;
    ZeusType *ty_uint;
    ZeusType *ty_long;
    ZeusType *ty_ulong;
    ZeusType *ty_llong;
    ZeusType *ty_ullong;
    ZeusType *ty_i128;
    ZeusType *ty_u128;
    ZeusType *ty_f16;
    ZeusType *ty_float;
    ZeusType *ty_double;
    ZeusType *ty_ldouble;
    ZeusType *ty_nullptr;
    ZeusType *ty_auto;
    ZeusType *ty_va_list;
    ZeusFunc *sys_bzero_fn;
    ZeusFunc *sys_bcopy_fn;

    ZeusFunc *func_head;
    ZeusFunc *func_tail;
    uint32_t func_count;

    ZeusGlobal *global_head;
    ZeusGlobal *global_tail;
    uint32_t global_count;
    uint32_t anon_counter;
    uint32_t next_distinct_id;

    ZeusTypeDecl *type_decl_head;
    ZeusTypeDecl *type_decl_tail;
    ZeusEnumConstDecl *enum_decl_head;
    ZeusEnumConstDecl *enum_decl_tail;
    bool record_type_decls;

    PtrMap func_map;
    PtrMap global_var_map;
    PtrMap global_typedef_map;
    PtrMap global_enum_map;
    PtrMap global_tag_map;

    ZeusFunc *cur_func;
    Scope *cur_scope;
    Scope *global_scope;
    ScopeVar *local_var_buckets[PARSER_LOCAL_BUCKETS];
    uint32_t local_typedef_count;
    uint32_t local_enum_count;
    LabelRec *cur_labels;
    ZeusStmt *cur_switch;
    SwitchCaseSet *cur_switch_set;
    uint32_t loop_depth;
    uint32_t switch_depth;
    uint32_t struct_depth;
    uint32_t parse_depth;
    uint32_t cur_pack;
    uint32_t pack_stack[32];
    uint32_t pack_sp;
    uint8_t cur_vis;
    uint8_t vis_stack[32];
    uint32_t vis_sp;
    ParsedAttrs *cur_decl_attrs;
    bool safec_mode;
    bool c23_mode;
    bool assume_nonnull;
    uint32_t cur_unsafe_region;
    size_t token_limit;
    size_t eff_limit;
    ZeusToken synthetic_eof;
    ZeusSafeCProgMeta *safec_prog;
    ZeusField *resolve_struct_fields;
    bool builtins_registered;
    bool had_error;
} Parser;

/* ---------- Helpers ---------- */

/* parser.c internal helpers */
void ptrmap_put(ZeusArena *arena, PtrMap *m, ZeusStr name, void *val);
void parse_error(Parser *p, ZeusSourceLoc loc, const char *msg);
bool expect_slow(Parser *p, const char *what);
bool enter_depth_slow(Parser *p);
void push_scope(Parser *p);
void pop_scope(Parser *p);
ScopeVar *lookup_var_or_global(const Parser *p, ZeusStr name);
ZeusType *lookup_typedef(const Parser *p, ZeusStr name);
bool lookup_enum_const(const Parser *p, ZeusStr name, int64_t *out_val, ZeusType **out_ty);
ZeusType *lookup_tag_cur_scope(const Parser *p, ZeusStr name);
ZeusType *lookup_tag(const Parser *p, ZeusStr name);
void define_tag(Parser *p, ZeusStr name, ZeusType *ty);
void define_typedef(Parser *p, ZeusStr name, ZeusType *ty, ZeusSourceLoc loc);
void define_enum_const(Parser *p, ZeusStr name, int64_t val, ZeusType *ety, ZeusSourceLoc loc);
ZeusVar *declare_local_var(Parser *p, ZeusStr name, ZeusType *type, ZeusSourceLoc loc, bool is_param, uint32_t param_idx);
ZeusGlobal *add_global(Parser *p, ZeusStr name, ZeusType *type, ZeusSourceLoc loc, bool is_static, bool is_extern, bool is_tls, bool register_in_scope);
ZeusFunc *lookup_func(Parser *p, ZeusStr name);
LabelRec *find_or_add_label(Parser *p, ZeusStr name, ZeusSourceLoc loc);

/* parser_safec.c internal helpers */
uint8_t cur_token_origin(const Parser *p, const ZeusToken *t);
bool token_macro_from_system_header(const Parser *p, const ZeusToken *t);
uint32_t safec_add_unsafe_region(Parser *p, ZeusSourceLoc loc, const char *kind, uint8_t origin);
void safec_add_notice(Parser *p, ZeusSourceLoc loc, ZeusStr name, uint8_t kind, uint8_t origin);
void apply_pragma_safec(Parser *p);
ZeusSafeCTypeMeta *safec_ensure_type_meta(ZeusArena *arena, ZeusType *ty);
ZeusSafeCTypeMeta *safec_clone_type_meta(ZeusArena *arena, ZeusType *ty);
ZeusSafeCFuncMeta *safec_ensure_func_meta(ZeusArena *arena, ZeusFunc *fn);
void safec_merge_parsed_attrs(ParsedSafeCAttrs *dst, const ParsedSafeCAttrs *src);
void parse_attributes_ext_slow(Parser *p, ParsedAttrs *attrs);
ZeusStr parse_optional_asm_label(Parser *p);
bool parse_safec_bounds_quals_slow(Parser *p, ParsedSafeCAttrs *sc);
ZeusExpr *safec_resolve_expr_range(Parser *p, uint32_t tok_start, uint32_t tok_end);
void safec_apply_attrs_to_type(Parser *p, ZeusType *ty, const ParsedSafeCAttrs *sc);
void safec_apply_attrs_to_decl(Parser *p, ZeusSafeCDeclMeta **slot, const ParsedSafeCAttrs *sc, ZeusSourceLoc loc, uint8_t origin);
void safec_apply_attrs_to_func(Parser *p, ZeusFunc *fn, const ParsedSafeCAttrs *sc, uint8_t origin);
void safec_resolve_struct_forward_refs(Parser *p, ZeusType *st, bool defer_unresolved);
void safec_resolve_func_forward_refs(Parser *p, ZeusFunc *fn, const ParamInfo *params, uint32_t param_count);
void safec_resolve_global_lock_orders(Parser *p);

/* parser_type.c internal helpers */
ZeusType *make_prim_type(ZeusArena *arena, ZeusTypeKind kind, uint64_t size, uint32_t align, bool is_unsigned);
ZeusType *clone_type(ZeusArena *arena, const ZeusType *src);
ZeusType *refresh_tag_type(ZeusType *ty);
ZeusType *clone_type_deep(ZeusArena *arena, const ZeusType *src);
ZeusType *make_ptr_type(Parser *p, ZeusType *base);
ZeusType *make_ptr_type_unqual(Parser *p, ZeusType *base);
ZeusType *make_array_type(Parser *p, ZeusType *base, uint64_t len, bool is_incomplete, ZeusSourceLoc loc);
ZeusType *make_vector_type(Parser *p, ZeusType *base, uint8_t attr_kind, uint64_t attr_val, ZeusSourceLoc loc);
ZeusType *get_builtin_va_list_type(Parser *p);
ZeusType *composite_type(Parser *p, ZeusType *a, ZeusType *b);
bool is_typename_start(const Parser *p, const ZeusToken *t);
bool parse_const_int_expr(Parser *p, int64_t *out_val);
void parse_static_assert(Parser *p);
void apply_pragma_pack(Parser *p);
void apply_pragma_vis(Parser *p);
bool int_fits_type(int64_t val, bool val_is_unsigned, const ZeusType *ty);
bool parse_decl_spec(Parser *p, DeclSpec *out);
ZeusType *parse_declarator(Parser *p, ZeusType *base, ZeusStr *out_name, ParamInfo **out_params, uint32_t *out_param_count, bool allow_abstract);
ZeusType *parse_type_name(Parser *p);

/* parser_expr.c internal helpers */
ZeusExpr *make_cast(Parser *p, ZeusExpr *expr, ZeusType *target_ty);
void check_assign_types(Parser *p, ZeusSourceLoc loc, const ZeusType *dst, const ZeusType *src, const ZeusExpr *src_expr);
ZeusType *unqual_type(Parser *p, ZeusType *ty);
ZeusExpr *decay_expr_slow(Parser *p, ZeusExpr *e);
ZeusType *expr_promoted_type(Parser *p, const ZeusExpr *e);
ZeusInit *parse_initializer(Parser *p, ZeusType *ty);
bool is_null_ptr_const(const ZeusExpr *e);
ZeusExpr *parse_ternary(Parser *p);
ZeusExpr *parse_assign(Parser *p);
ZeusExpr *parse_expr(Parser *p);

/* parser_stmt.c internal helpers */
bool is_auto_inferred_type(const Parser *p, const ZeusType *ty);
ZeusInit *parse_auto_inferred_init(Parser *p, ZeusSourceLoc loc, ZeusType **io_ty);
void record_const_metadata(Parser *p, ZeusSourceLoc loc, bool is_constexpr, const ZeusType *ty, const ZeusInit *init, ZeusVar *var, ZeusGlobal *g);
ZeusStmt *parse_block(Parser *p);
void parser_check_func_warnings(Parser *p, const ZeusFunc *fn);
void parser_check_duplicated_if(Parser *p, uint32_t if_tok_idx,
                                uint32_t then_start, uint32_t then_end,
                                uint32_t else_start, uint32_t else_end,
                                ZeusSourceLoc loc,
                                const ZeusStmt *then_s, const ZeusStmt *else_s);
void parser_check_duplicated_ternary(Parser *p, uint32_t q_tok_idx,
                                     uint32_t then_start, uint32_t then_end,
                                     uint32_t else_start, uint32_t else_end,
                                     ZeusSourceLoc loc,
                                     const ZeusExpr *then_e, const ZeusExpr *else_e);
void parser_check_discarded_result(Parser *p, const ZeusExpr *e);

extern const uint8_t zeus_tok_kind_len[128];

static inline ZeusSourceLoc tok_loc(const Parser *p, const ZeusToken *t) {
    ZeusSourceLoc loc = zeus_token_loc(p->tok_list, t);
    if (t->kind == TOK_IDENT && t->text.ptr != NULL) {
        loc.length = t->text.len;
    } else {
        uint8_t kl = zeus_tok_kind_len[t->kind & 0x7fu];
        loc.length = kl != 0u ? (uint32_t)kl : 1u;
    }
    return loc;
}


static inline ZeusType *get_size_t_type(const Parser *p) {
    if (p->target->ptr_size == 4u) { return p->ty_uint; }
    return (p->target->long_size == 8u) ? p->ty_ulong : p->ty_ullong;
}

static inline ZeusType *get_ptrdiff_t_type(const Parser *p) {
    if (p->target->ptr_size == 4u) { return p->ty_int; }
    return (p->target->long_size == 8u) ? p->ty_long : p->ty_llong;
}


static inline const ZeusToken *peek(const Parser *p) {
    if (p->pos < p->eff_limit) {
        return &p->tokens[p->pos];
    }
    return &p->synthetic_eof;
}

static inline const ZeusToken *peek_at(const Parser *p, size_t offset) {
    if (p->pos + offset < p->eff_limit) {
        return &p->tokens[p->pos + offset];
    }
    return &p->synthetic_eof;
}

static inline const ZeusToken *advance(Parser *p) {
    if (p->pos < p->eff_limit) {
        const ZeusToken *t = &p->tokens[p->pos];
        if (t->kind != TOK_EOF) {
            p->pos++;
        }
        return t;
    }
    return &p->synthetic_eof;
}

static inline bool match(Parser *p, ZeusTokenKind kind) {
    if (p->pos < p->eff_limit && p->tokens[p->pos].kind == kind) {
        if (kind != TOK_EOF) {
            p->pos++;
        }
        return true;
    }
    return false;
}

static inline bool tok_is_ident_str(const ZeusToken *t, const char *s) {
    return t->kind == TOK_IDENT && t->text.ptr != NULL &&
           t->text.ptr[0] == s[0] && strcmp(t->text.ptr, s) == 0;
}


static inline bool expect(Parser *p, ZeusTokenKind kind, const char *what) {
    if (p->pos < p->eff_limit && p->tokens[p->pos].kind == kind) {
        if (kind != TOK_EOF) {
            p->pos++;
        }
        return true;
    }
    return expect_slow(p, what);
}


static inline bool enter_depth(Parser *p) {
    if (p->parse_depth >= ZEUS_MAX_PARSE_DEPTH) {
        return enter_depth_slow(p);
    }
    p->parse_depth++;
    return true;
}

static inline void leave_depth(Parser *p) {
    ZEUS_ASSERT(p->parse_depth > 0u);
    p->parse_depth--;
}

/* ---------- Scope Management ---------- */

static inline void push_local_scope_var(Parser *p, ScopeVar *sv, ZeusStr name) {
    sv->name_ptr = name.ptr;
    sv->name_hash = name.hash;
    sv->scope = p->cur_scope;
    sv->next = p->cur_scope->vars;
    p->cur_scope->vars = sv;
    uint32_t b = name.hash & (PARSER_LOCAL_BUCKETS - 1u);
    sv->hash_next = p->local_var_buckets[b];
    p->local_var_buckets[b] = sv;
}


static inline void init_parsed_attrs(const Parser *p, ParsedAttrs *a) {
    if (p->safec_mode) {
        memset(a, 0, sizeof(*a));
    } else {
        memset(a, 0, offsetof(ParsedAttrs, sc) + sizeof(a->sc.has_any));
    }
}

static inline void init_decl_spec(const Parser *p, DeclSpec *ds) {
    if (p->safec_mode) {
        memset(ds, 0, sizeof(*ds));
    } else {
        memset(ds, 0, offsetof(DeclSpec, sc) + sizeof(ds->sc.has_any));
    }
}


static inline void parse_attributes_ext(Parser *p, ParsedAttrs *attrs) {
    const ZeusToken *pt = peek(p);
    if ((pt->kind == TOK_LBRACKET && peek_at(p, 1u)->kind == TOK_LBRACKET) ||
        (pt->kind == TOK_IDENT && pt->text.ptr != NULL && pt->text.ptr[0] == '_' &&
         (pt->text.ptr[1] == '_' || p->target->os == ZEUS_OS_WINDOWS))) {
        parse_attributes_ext_slow(p, attrs);
    }
}

static inline void skip_attributes(Parser *p) {
    parse_attributes_ext(p, NULL);
}


static inline bool is_nullability_qual_tok(const ZeusToken *t, uint8_t *out_null) {
    if (t->kind != TOK_IDENT || t->text.ptr == NULL || t->text.ptr[0] != '_' ||
        (t->text.ptr[1] != 'N' && t->text.ptr[1] != '_')) {
        return false;
    }
    if (tok_is_ident_str(t, "_Nullable") || tok_is_ident_str(t, "__nullable")) {
        if (out_null != NULL) { *out_null = SC_NULL_NULLABLE; }
        return true;
    }
    if (tok_is_ident_str(t, "_Nonnull") || tok_is_ident_str(t, "__nonnull")) {
        if (out_null != NULL) { *out_null = SC_NULL_NONNULL; }
        return true;
    }
    if (tok_is_ident_str(t, "_Null_unspecified") ||
        tok_is_ident_str(t, "__null_unspecified")) {
        if (out_null != NULL) { *out_null = SC_NULL_UNSPEC; }
        return true;
    }
    return false;
}


static inline bool parse_safec_bounds_quals(Parser *p, ParsedSafeCAttrs *sc) {
    const ZeusToken *t = peek(p);
    if (t->kind != TOK_IDENT || t->text.ptr == NULL || t->text.ptr[0] != '_') {
        return false;
    }
    return parse_safec_bounds_quals_slow(p, sc);
}


static inline ZeusExpr *decay_expr(Parser *p, ZeusExpr *e) {
    ZEUS_ASSERT(e != NULL);
    if (e->type == NULL ||
        (e->type->kind != TY_ARRAY && e->type->kind != TY_FUNC)) {
        return e;
    }
    return decay_expr_slow(p, e);
}


#endif /* ZEUS_PARSER_INTERNAL_H */
