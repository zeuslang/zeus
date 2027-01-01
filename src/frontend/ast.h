#ifndef ZEUS_AST_H
#define ZEUS_AST_H

#include "core/intern.h"
#include "zeus.h"
#include "safec/sc_meta.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ZeusType ZeusType;
typedef struct ZeusField ZeusField;
typedef struct ZeusFieldSlot ZeusFieldSlot;
typedef struct ZeusExpr ZeusExpr;
typedef struct ZeusStmt ZeusStmt;
typedef struct ZeusInit ZeusInit;
typedef struct ZeusInitItem ZeusInitItem;
typedef struct ZeusVar ZeusVar;
typedef struct ZeusGlobal ZeusGlobal;
typedef struct ZeusFunc ZeusFunc;

typedef enum ZeusTypeKind {
    TY_VOID = 0,
    TY_BOOL,
    TY_CHAR,
    TY_SCHAR,
    TY_UCHAR,
    TY_SHORT,
    TY_USHORT,
    TY_INT,
    TY_UINT,
    TY_LONG,
    TY_ULONG,
    TY_LLONG,
    TY_ULLONG,
    TY_INT128,
    TY_UINT128,
    TY_F16,
    TY_FLOAT,
    TY_DOUBLE,
    TY_LDOUBLE,
    TY_PTR,
    TY_NULLPTR,
    TY_ARRAY,
    TY_VECTOR,
    TY_STRUCT,
    TY_UNION,
    TY_ENUM,
    TY_FUNC
} ZeusTypeKind;

struct ZeusField {
    ZeusStr name; /* Empty ptr if anonymous struct/union or unnamed padding bitfield */
    ZeusType *type;
    ZeusSourceLoc loc;
    uint64_t offset;
    bool is_bitfield;
    bool is_packed;
    bool is_packed_bf;
    uint32_t explicit_align;
    uint32_t bit_offset;
    uint32_t bit_width;
    ZeusSafeCDeclMeta *safec;
    ZeusField *next;
};

struct ZeusFieldSlot {
    const char *name_ptr;
    ZeusField *field;
    uint64_t total_offset;
};

typedef struct ZeusEnumConst {
    ZeusStr name;
    int64_t value;
    struct ZeusEnumConst *next;
} ZeusEnumConst;

struct ZeusType {
    ZeusTypeKind kind;
    uint32_t align;
    uint64_t size;
    bool is_unsigned : 1;
    bool is_const : 1;
    bool is_volatile : 1;
    bool is_restrict : 1;
    bool is_atomic : 1;
    bool is_incomplete : 1;
    bool is_complete : 1;
    bool is_packed : 1;
    bool is_transparent_union : 1;
    bool is_variadic : 1;
    bool is_unspecified_params : 1;
    uint8_t origin_flags;        /* ZeusFileOriginFlags where defined */
    const ZeusType *canon;       /* Canonical tag type for qualified clones */
    ZeusSafeCTypeMeta *safec;    /* NULL when -fsafe-c is off */
    ZeusType *ptr_cache;         /* Cached unqualified pointer-to-this (decl_arena only) */
    ZeusType *base;              /* Pointee/element type (TY_PTR/ARRAY/VECTOR) or underlying int (TY_ENUM) */

    union {
        /* For TY_ARRAY and TY_VECTOR */
        uint64_t array_len;
        /* For TY_STRUCT, TY_UNION, TY_ENUM */
        struct {
            ZeusStr tag;
            ZeusField *fields;
            ZeusEnumConst *enum_consts;
            ZeusFieldSlot *field_hash;
            uint32_t field_count;
            uint32_t enum_const_count;
            uint32_t field_hash_mask;
        };
        /* For TY_FUNC */
        struct {
            ZeusType *ret;
            ZeusType **param_types;
            uint32_t param_count;
        };
    };
};

struct ZeusVar {
    ZeusStr name;
    ZeusType *type;
    ZeusSourceLoc loc;
    uint32_t id;       /* Unique local variable ID within its function */
    bool is_param;
    bool is_register;
    bool is_unused_attr;
    bool is_constexpr;
    bool has_const_val;
    bool has_const_fval;
    bool const_is_unsigned;
    uint8_t origin_flags;
    uint32_t param_idx;
    uint64_t const_val;
    double const_fval;
    ZeusGlobal *static_global; /* Non-NULL if function-local `static` variable */
    ZeusSafeCDeclMeta *safec;  /* NULL when -fsafe-c is off */
    ZeusVar *next_local;       /* Intrusive list of non-param locals in ZeusFunc */
};

typedef enum ZeusInitKind {
    INIT_EXPR = 0,
    INIT_LIST,
    INIT_STR
} ZeusInitKind;

struct ZeusInitItem {
    uint64_t offset;      /* Byte offset within aggregate */
    ZeusField *field;      /* Non-NULL for struct/union member */
    uint64_t index;       /* Element index for array */
    ZeusInit *value;
    ZeusInitItem *next;
};

struct ZeusInit {
    ZeusInitKind kind;
    ZeusType *type;
    ZeusSourceLoc loc;
    ZeusExpr *expr;        /* INIT_EXPR */
    ZeusStr str_val;       /* INIT_STR */
    ZeusInitItem *items;   /* INIT_LIST */
    uint32_t item_count;
};

struct ZeusGlobal {
    ZeusStr name;
    ZeusType *type;
    ZeusSourceLoc loc;
    ZeusSourceLoc decl_loc; /* First declaration location (e.g. header extern) */
    ZeusInit *init;
    bool is_static;
    bool is_extern;
    bool is_defined;
    bool is_weak;
    uint8_t visibility; /* 0 = unset/inherit, 1 = default, 2 = hidden */
    bool is_tls;
    bool is_emitted;
    bool is_constexpr;
    bool has_const_val;
    bool has_const_fval;
    bool const_is_unsigned;
    uint8_t origin_flags;
    uint64_t const_val;
    double const_fval;
    ZeusSafeCDeclMeta *safec;
    ZeusGlobal *next;
};

typedef enum ZeusExprKind {
    EXPR_INT_LIT = 0,
    EXPR_FLOAT_LIT,
    EXPR_STR_LIT,
    EXPR_VAR,
    EXPR_GLOBAL,
    EXPR_FUNC_REF,
    EXPR_UNARY,
    EXPR_BINARY,
    EXPR_ASSIGN,
    EXPR_TERNARY,
    EXPR_CAST,
    EXPR_CALL,
    EXPR_COMMA,
    EXPR_POST_INC,
    EXPR_POST_DEC,
    EXPR_MEMBER,
    EXPR_COMPOUND_LIT,
    EXPR_VA_ARG,
    EXPR_LABEL_ADDR,
    EXPR_SAFEC_TAKE,
    EXPR_SAFEC_INTRINSIC,
    EXPR_STMT_EXPR
} ZeusExprKind;

typedef enum ZeusUnaryOp {
    UN_POS = 0,
    UN_NEG,
    UN_BITNOT,
    UN_LOGNOT,
    UN_DEREF,
    UN_ADDR,
    UN_PRE_INC,
    UN_PRE_DEC
} ZeusUnaryOp;

typedef enum ZeusBinOp {
    BIN_ADD = 0,
    BIN_SUB,
    BIN_MUL,
    BIN_DIV,
    BIN_MOD,
    BIN_SHL,
    BIN_SHR,
    BIN_BITAND,
    BIN_BITOR,
    BIN_BITXOR,
    BIN_EQ,
    BIN_NE,
    BIN_LT,
    BIN_LE,
    BIN_GT,
    BIN_GE,
    BIN_LOGAND,
    BIN_LOGOR
} ZeusBinOp;

struct ZeusExpr {
    ZeusExprKind kind;
    uint8_t expect_hint; /* 0 = none, 1 = expect true, 2 = expect false */
    uint8_t safec_flags; /* ZeusSafeCExprFlags bitmask */
    ZeusSourceLoc loc;
    ZeusType *type;

    union {
        uint64_t int_val;
        double float_val;
        ZeusStr str_val;
        ZeusVar *var;
        ZeusGlobal *global;
        ZeusFunc *func_ref;
        struct {
            ZeusUnaryOp op;
            ZeusExpr *operand;
            bool is_decay; /* true when synthesized by implicit array-to-pointer decay */
        } unary;
        struct {
            ZeusBinOp op;
            ZeusExpr *lhs;
            ZeusExpr *rhs;
        } binary;
        struct {
            bool is_compound;
            ZeusBinOp op;
            ZeusExpr *lhs;
            ZeusExpr *rhs;
        } assign;
        struct {
            ZeusExpr *cond;
            ZeusExpr *then_expr;
            ZeusExpr *else_expr;
        } ternary;
        struct {
            ZeusExpr *operand;
            bool is_implicit;
        } cast;
        struct {
            ZeusExpr *callee;
            ZeusExpr **args;
            uint32_t arg_count;
        } call;
        struct {
            ZeusExpr *lhs;
            ZeusExpr *rhs;
        } comma;
        struct {
            ZeusExpr *base;
            ZeusField *field;
            uint64_t total_offset;   /* Accumulated offset through anonymous struct/union */
            uint32_t field_line;     /* Exact line of the member identifier token */
            uint32_t field_col;      /* Exact column of the member identifier token */
            bool is_arrow;
        } member;
        struct {
            ZeusInit *init;
            ZeusVar *temp_var;
        } compound_lit;
        struct {
            ZeusExpr *ap;
        } va_arg_expr;
        struct {
            ZeusStr name;
            ZeusFunc *owner_func;
        } label_addr;
        struct {
            ZeusExpr *lval;
        } safec_take;
        struct {
            uint8_t intr_kind; /* ZeusSafeCIntrinsicKind */
            ZeusExpr *arg0;
            ZeusExpr *arg1;
            ZeusExpr *arg2;
        } safec_intr;
        struct {
            ZeusStmt *block;
            ZeusExpr *result;
        } stmt_expr;
    };
};

typedef struct ZeusSwitchCase {
    int64_t value;
    bool is_default;
    ZeusStmt *case_stmt;
    struct ZeusSwitchCase *next;
} ZeusSwitchCase;

typedef enum ZeusStmtKind {
    STMT_EMPTY = 0,
    STMT_EXPR,
    STMT_BLOCK,
    STMT_VAR_DECL,
    STMT_IF,
    STMT_WHILE,
    STMT_DO_WHILE,
    STMT_FOR,
    STMT_SWITCH,
    STMT_CASE,
    STMT_DEFAULT,
    STMT_LABEL,
    STMT_GOTO,
    STMT_GOTO_EXPR,
    STMT_RETURN,
    STMT_BREAK,
    STMT_CONTINUE,
    STMT_ASM_BARRIER,
    STMT_ASM_CPUID
} ZeusStmtKind;

typedef struct ZeusAsmCpuid {
    ZeusExpr *in_eax;
    ZeusExpr *in_ecx;
    ZeusExpr *out_eax;
    ZeusExpr *out_ebx;
    ZeusExpr *out_ecx;
    ZeusExpr *out_edx;
} ZeusAsmCpuid;

struct ZeusStmt {
    ZeusStmtKind kind;
    uint32_t unsafe_region_id; /* UINT32_MAX unless SC_STMT_UNSAFE */
    ZeusSourceLoc loc;
    ZeusStmt *next;
    uint8_t safec_flags;       /* ZeusSafeCStmtFlags bitmask */

    union {
        ZeusExpr *expr;
        struct {
            ZeusStmt *first;
        } block;
        struct {
            ZeusVar *var;
            ZeusInit *init;
        } var_decl;
        struct {
            ZeusExpr *cond;
            ZeusStmt *then_stmt;
            ZeusStmt *else_stmt;
        } if_stmt;
        struct {
            uint8_t kind; /* 0 = compiler memory barrier, 1 = hardware seq_cst fence, 2 = cpu yield/pause */
        } asm_barrier;
        ZeusAsmCpuid *asm_cpuid;
        struct {
            ZeusExpr *cond;
            ZeusStmt *body;
        } loop;
        struct {
            ZeusStmt *init;
            ZeusExpr *cond;
            ZeusExpr *post;
            ZeusStmt *body;
        } for_stmt;
        struct {
            ZeusExpr *cond;
            ZeusStmt *body;
            ZeusSwitchCase *cases;
            bool has_default;
        } switch_stmt;
        struct {
            int64_t value;
            ZeusStmt *body;
        } case_stmt;
        struct {
            ZeusStr name;
            ZeusStmt *body;
        } label_stmt;
        struct {
            ZeusStr target;
        } goto_stmt;
        struct {
            ZeusExpr *target;
        } goto_expr;
        struct {
            ZeusExpr *value;
        } ret;
    };
};

struct ZeusFunc {
    uint32_t id;
    ZeusStr name;
    ZeusStr asm_name; /* Optional __asm__("sym") override */
    ZeusType *type;
    ZeusSourceLoc loc;
    ZeusSourceLoc decl_loc; /* First declaration/prototype location (e.g. header) */
    ZeusVar **params;
    uint32_t param_count;
    uint32_t local_count;
    ZeusVar *locals_head;
    ZeusVar *locals_tail;
    ZeusStmt *body;
    bool is_static;
    bool is_extern;
    bool is_inline;
    bool is_tu_local_inline;
    bool has_ext_decl;
    bool has_prototype;
    bool is_noreturn;
    bool is_warn_unused;
    bool is_defined;
    bool is_weak;
    uint8_t visibility; /* 0 = unset/inherit, 1 = default, 2 = hidden */
    bool is_noinline;
    bool is_no_instrument;
    bool is_unused;
    bool is_constructor;
    bool is_destructor;
    bool force_emit;
    uint32_t ctor_priority;
    uint32_t dtor_priority;
    ZeusStr wasm_export_name;
    ZeusStr wasm_import_module;
    ZeusStr wasm_import_name;
    bool has_computed_goto;
    uint8_t origin_flags;
    ZeusSafeCFuncMeta *safec;
    ZeusFunc *next;
};

typedef struct ZeusTypeDecl {
    ZeusStr name;
    ZeusType *type;
    ZeusSourceLoc loc;
    bool is_typedef;
    struct ZeusTypeDecl *next;
} ZeusTypeDecl;

typedef struct ZeusEnumConstDecl {
    ZeusStr name;
    int64_t value;
    ZeusSourceLoc loc;
    struct ZeusEnumConstDecl *next;
} ZeusEnumConstDecl;

typedef struct ZeusProgram {
    ZeusFunc *funcs;
    uint32_t func_count;
    ZeusGlobal *globals;
    uint32_t global_count;
    ZeusTypeDecl *type_decls;
    ZeusEnumConstDecl *enum_decls;
    ZeusSafeCProgMeta *safec;
} ZeusProgram;

static inline bool zeus_type_is_int128(const ZeusType *ty) {
    return ty != NULL && (ty->kind == TY_INT128 || ty->kind == TY_UINT128);
}

static inline bool zeus_type_is_integer(const ZeusType *ty) {
    return ty != NULL && ((ty->kind >= TY_BOOL && ty->kind <= TY_UINT128) || ty->kind == TY_ENUM);
}

static inline bool zeus_type_is_float(const ZeusType *ty) {
    return ty != NULL && (ty->kind == TY_F16 || ty->kind == TY_FLOAT ||
                          ty->kind == TY_DOUBLE || ty->kind == TY_LDOUBLE);
}

static inline bool zeus_type_is_arith(const ZeusType *ty) {
    return zeus_type_is_integer(ty) || zeus_type_is_float(ty);
}

static inline bool zeus_type_is_scalar(const ZeusType *ty) {
    return zeus_type_is_arith(ty) ||
           (ty != NULL && (ty->kind == TY_PTR || ty->kind == TY_NULLPTR));
}

static inline bool zeus_type_is_aggregate(const ZeusType *ty) {
    return ty != NULL && (ty->kind == TY_STRUCT || ty->kind == TY_UNION ||
                          ty->kind == TY_ARRAY || ty->kind == TY_VECTOR);
}

#endif /* ZEUS_AST_H */
