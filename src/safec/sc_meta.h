#ifndef ZEUS_SAFEC_META_H
#define ZEUS_SAFEC_META_H

#include "core/intern.h"
#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct ZeusExpr ZeusExpr;
typedef struct ZeusField ZeusField;
typedef struct ZeusVar ZeusVar;
typedef struct ZeusDiagList ZeusDiagList;

/* Header / source origin classification stored in ZeusTokenList.file_flags[] */
typedef enum ZeusFileOriginFlags {
    ZEUS_FILE_USER          = 0u,
    ZEUS_FILE_SYSTEM        = 1u << 0,
    ZEUS_FILE_LEGACY        = 1u << 1,
    ZEUS_FILE_TYPES         = 1u << 2,
    ZEUS_FILE_BUILTIN_SAFEC = 1u << 3
} ZeusFileOriginFlags;

/* Sub-kinds of TOK_PRAGMA_SAFEC (encoded in ZeusToken.int_suffix) */
typedef enum ZeusSafeCPragmaKind {
    SC_PRAGMA_LEGACY               = 0u,
    SC_PRAGMA_TYPES                = 1u,
    SC_PRAGMA_ASSUME_NONNULL_BEGIN = 2u,
    SC_PRAGMA_ASSUME_NONNULL_END   = 3u,
    SC_PRAGMA_UNKNOWN              = 4u
} ZeusSafeCPragmaKind;

typedef enum ZeusSafeCPtrKind {
    SC_PTR_DEFAULT = 0,
    SC_PTR_OWNED,
    SC_PTR_STATIC,
    SC_PTR_UNCHECKED,
    SC_PTR_EMPTIES,
    SC_PTR_IN_POOL,
    SC_PTR_IN_POOL_OF,
    SC_PTR_RESETS_POOL
} ZeusSafeCPtrKind;

typedef enum ZeusSafeCNullability {
    SC_NULL_UNSPEC = 0,
    SC_NULL_NONNULL,
    SC_NULL_NULLABLE
} ZeusSafeCNullability;

typedef enum ZeusSafeCBoundsKind {
    SC_BND_DEFAULT = 0,
    SC_BND_SINGLE,
    SC_BND_BIDI,
    SC_BND_INDEXABLE,
    SC_BND_UNSAFE_INDEXABLE,
    SC_BND_COUNTED_BY,
    SC_BND_COUNTED_BY_OR_NULL,
    SC_BND_SIZED_BY,
    SC_BND_SIZED_BY_OR_NULL,
    SC_BND_ENDED_BY,
    SC_BND_TERMINATED_BY
} ZeusSafeCBoundsKind;

typedef enum ZeusSafeCParamFlow {
    SC_FLOW_NONE = 0,
    SC_FLOW_IN,
    SC_FLOW_OUT,
    SC_FLOW_INOUT
} ZeusSafeCParamFlow;

typedef enum ZeusSafeCIntrinsicKind {
    SC_INTR_FORGE_SINGLE = 0,
    SC_INTR_FORGE_BIDI,
    SC_INTR_FORGE_NT,
    SC_INTR_NT_TO_INDEXABLE,
    SC_INTR_UNSAFE_NT_TO_INDEXABLE,
    SC_INTR_UNSAFE_NT_FROM_INDEXABLE,
    SC_INTR_MAKE_INTERFACE,
    SC_INTR_COUNTED_BY_REF
} ZeusSafeCIntrinsicKind;

/* Bitflags stored in ZeusStmt.safec_flags and ZeusExpr.safec_flags */
enum ZeusSafeCStmtFlags {
    SC_STMT_UNSAFE = 1u << 0
};

enum ZeusSafeCExprFlags {
    SC_EXPR_BOUNDS_PROVEN    = 1u << 0,
    SC_EXPR_NEEDS_NULL_TRAP  = 1u << 1,
    SC_EXPR_IN_UNSAFE        = 1u << 2,
    SC_EXPR_NO_BOUNDS_CHECKS = 1u << 3,
    SC_EXPR_FAM_ACCESS       = 1u << 4,
    SC_EXPR_LOCK_ACQUIRE     = 1u << 5,
    SC_EXPR_LOCK_RELEASE     = 1u << 6,
    SC_EXPR_OVERFLOW_PROVEN  = 1u << 7
};

typedef struct ZeusSafeCExprItem {
    uint32_t tok_start;
    uint32_t tok_end;
    ZeusSourceLoc loc;
    ZeusExpr *expr;
    ZeusStr name;
    int64_t const_val;
    bool has_const_val;
    struct ZeusSafeCExprItem *next;
} ZeusSafeCExprItem;

typedef struct ZeusSafeCTypeMeta {
    uint8_t ptr_kind;          /* ZeusSafeCPtrKind */
    uint8_t nullability;       /* ZeusSafeCNullability */
    uint8_t bounds_kind;       /* ZeusSafeCBoundsKind */
    uint8_t param_flow;        /* ZeusSafeCParamFlow (_In / _Out / _Inout) */
    bool is_noescape;
    bool is_lifetime_bound;
    bool is_inits;
    bool is_inits_on_zero;
    bool is_consumes_on_nonnull;
    bool is_owned_handle;
    int64_t owned_sentinel;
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
    uint32_t distinct_id;
    ZeusStr distinct_name;
    bool is_restated_types;
    bool is_aligned_typedef;
    bool is_packed;
    bool is_null_terminated;
    bool is_static_array_param;
    bool is_decayed_sized_array_param;
    uint64_t decayed_array_len;

    uint32_t bounds_tok_start;
    uint32_t bounds_tok_end;
    ZeusSourceLoc bounds_loc;
    ZeusExpr *bounds_expr;
    int64_t terminated_val;
    int32_t bounds_ref_param;  /* >= 0 if resolved to sibling param index */
    ZeusField *bounds_ref_field;

    ZeusStr owned_by_fn;
    ZeusStr pool_ref_name;
    int32_t pool_ref_param;    /* >= 0 if _In_pool_of(param) */
    ZeusStr tagged_by_field;
    ZeusStr capability_name;
} ZeusSafeCTypeMeta;

typedef struct ZeusSafeCFuncMeta {
    bool is_unsafe;
    bool bounds_proven;
    bool bounds_unproven;
    bool no_bounds_checks;

    bool is_malloc_attr;
    bool has_dealloc;
    ZeusStr dealloc_fn;
    uint32_t dealloc_arg_idx; /* 1-based */

    bool has_alloc_size;
    uint32_t alloc_size_arg1; /* 1-based, 0 = none */
    uint32_t alloc_size_arg2; /* 1-based, 0 = none */

    bool has_alloc_align;
    uint32_t alloc_align_arg; /* 1-based */

    bool has_format;
    bool format_is_scanf;
    uint32_t format_str_idx;  /* 1-based */
    uint32_t format_va_idx;   /* 1-based */

    bool has_callback;
    uint32_t callback_fn_idx;   /* 1-based */
    uint32_t callback_user_idx; /* 1-based */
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

    bool has_unknown_attr;
    ZeusStr unknown_attr_name;
    ZeusSourceLoc unknown_attr_loc;

    /* Redeclaration mismatch tracking (populated by parser, checked by sc_subset) */
    bool redecl_promise_mismatch;
    bool redecl_alloc_size_mismatch;
    bool redecl_lock_mismatch;
    bool redecl_pre_mismatch;
    bool redecl_post_mismatch;
    ZeusSourceLoc redecl_mismatch_loc;

    ZeusSafeCExprItem *pre_conds;
    ZeusSafeCExprItem *post_conds;
    ZeusVar *post_result_var;
    ZeusSafeCExprItem *requires_locks;
    ZeusSafeCExprItem *acquires_locks;
    ZeusSafeCExprItem *releases_locks;
    ZeusSafeCExprItem *excludes_locks;

    uint32_t unsafe_region_id; /* UINT32_MAX if not an __unsafe function */
} ZeusSafeCFuncMeta;

typedef struct ZeusSafeCDeclMeta {
    bool is_unsafe;
    bool no_bounds_checks;
    bool is_send;
    bool is_zeroed;
    bool is_empties;
    bool is_inits;
    bool is_inits_on_zero;
    bool has_lock_rank;
    int64_t lock_rank;
    bool is_resets_pool;
    bool is_noescape;
    bool is_lifetime_bound;
    bool is_until_next_call;
    bool is_packed;
    bool is_no_padding;
    bool is_must_init;
    bool is_deprecated;
    ZeusStr deprecated_msg;
    bool allow_deprecated;
    bool has_section;

    bool has_guarded_by;
    ZeusStr guarded_by_name;
    uint32_t guarded_by_tok_start;
    uint32_t guarded_by_tok_end;
    ZeusSourceLoc guarded_by_loc;
    ZeusExpr *guarded_by_expr;

    bool has_pt_guarded_by;
    ZeusStr pt_guarded_by_name;
    uint32_t pt_guarded_by_tok_start;
    uint32_t pt_guarded_by_tok_end;
    ZeusExpr *pt_guarded_by_expr;

    ZeusSafeCExprItem *acquired_before_locks;
    ZeusSafeCExprItem *acquired_after_locks;

    bool has_when;
    ZeusSafeCExprItem *when_vals;

    bool has_unknown_attr;
    ZeusStr unknown_attr_name;
    ZeusSourceLoc unknown_attr_loc;

    uint32_t unsafe_region_id; /* UINT32_MAX if none */
} ZeusSafeCDeclMeta;

typedef struct ZeusSafeCUnsafeRegion {
    uint32_t id;
    ZeusSourceLoc loc;
    const char *kind; /* "function", "block", "stmt", "decl" */
    bool used;
    bool is_system_or_legacy;
} ZeusSafeCUnsafeRegion;

typedef struct ZeusSafeCParseNotice {
    ZeusSourceLoc loc;
    ZeusStr name;
    uint8_t kind; /* 0 = unknown_pragma, 1 = unknown_attr, 2 = desig_override, 3 = range_desig, 4 = aligned_typedef, 5 = legacy_header, 6 = bad_types_restate */
    uint8_t origin_flags;
    uint32_t unsafe_region_id;
    struct ZeusSafeCParseNotice *next;
} ZeusSafeCParseNotice;

typedef struct ZeusSafeCProgMeta {
    ZeusSafeCUnsafeRegion *unsafe_regions;
    uint32_t unsafe_region_count;
    uint32_t unsafe_region_cap;
    ZeusSafeCParseNotice *notices;
    ZeusSafeCParseNotice *notices_tail;
} ZeusSafeCProgMeta;

/* Declarative external Safe C contract entries (-fsafe-c-contracts=<path.h>),
 * arena-backed per ZeusContext (0 mutable globals). */
#define SC_CONTRACT_FLAG_ALLOW          (1u << 0)
#define SC_CONTRACT_FLAG_PURE           (1u << 1)
#define SC_CONTRACT_FLAG_NO_FREE        (1u << 2)
#define SC_CONTRACT_FLAG_READS_ONLY     (1u << 3)
#define SC_CONTRACT_FLAG_RET_NULLABLE   (1u << 4)
#define SC_CONTRACT_FLAG_REQUIRE_UNSAFE (1u << 5)

#define SC_CONTRACT_PARAM_NONE            0u
#define SC_CONTRACT_PARAM_COUNTED_BY      1u
#define SC_CONTRACT_PARAM_SIZED_BY        2u
#define SC_CONTRACT_PARAM_NULL_TERMINATED 3u

typedef struct ZeusSafeCContractParam {
    uint8_t ptr_idx;     /* 0-based pointer parameter index */
    uint8_t kind;        /* SC_CONTRACT_PARAM_* */
    int16_t count_param; /* 0-based sibling count param index, or -1 if none/const */
    struct ZeusSafeCContractParam *next;
} ZeusSafeCContractParam;

typedef struct ZeusSafeCUserContract {
    ZeusStr name;
    uint32_t null_arg_mask;
    uint32_t flags;          /* SC_CONTRACT_FLAG_* */
    ZeusStr owned_by_fn;     /* non-NULL if return is _Owned_by(owned_by_fn) */
    bool is_dealloc;
    uint8_t dealloc_arg_idx; /* 0-based param index freed by this deallocator */
    ZeusSafeCContractParam *param_bounds;
    struct ZeusSafeCUserContract *next;
} ZeusSafeCUserContract;

typedef struct ZeusSafeCContractTable {
    ZeusSafeCUserContract **buckets;
    uint32_t bucket_count;
    uint32_t entry_count;
} ZeusSafeCContractTable;

const ZeusSafeCUserContract *zeus_safec_user_contract_find(const ZeusSafeCContractTable *tab,
                                                           const char *name);
bool zeus_safec_parse_contracts_text(ZeusSafeCContractTable *tab, ZeusArena *arena,
                                     ZeusInterner *interner, ZeusDiagList *diags,
                                     const char *filename, const char *src, size_t len);

#endif /* ZEUS_SAFEC_META_H */
