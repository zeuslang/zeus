#ifndef ZEUS_WASM_WIT_H
#define ZEUS_WASM_WIT_H

#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum ZeusWitTypeKind {
    WIT_TY_VOID = 0,
    WIT_TY_BOOL,
    WIT_TY_U8,
    WIT_TY_U16,
    WIT_TY_U32,
    WIT_TY_U64,
    WIT_TY_S8,
    WIT_TY_S16,
    WIT_TY_S32,
    WIT_TY_S64,
    WIT_TY_F32,
    WIT_TY_F64,
    WIT_TY_CHAR,
    WIT_TY_STRING,
    WIT_TY_LIST,
    WIT_TY_OPTION,
    WIT_TY_RESULT,
    WIT_TY_RECORD,
    WIT_TY_ENUM,
    WIT_TY_FLAGS,
    WIT_TY_ALIAS
} ZeusWitTypeKind;

typedef struct ZeusWitType ZeusWitType;

typedef struct ZeusWitField {
    const char *name;
    const ZeusWitType *type;
    uint32_t offset;
} ZeusWitField;

struct ZeusWitType {
    ZeusWitTypeKind kind;
    const char *name;       /* Non-NULL for named record/enum/flags/alias */
    const ZeusWitType *elem; /* Element for list/option, ok type for result, target for alias */
    const ZeusWitType *err;  /* Error type for result (may be NULL) */
    ZeusWitField *fields;    /* Fields for record */
    uint32_t field_count;
    const char **cases;     /* Case names for enum/flags */
    uint32_t case_count;
    uint32_t type_id;       /* Index in ZeusWitDoc.named_types (or UINT32_MAX) */
};

typedef struct ZeusWitParam {
    const char *name;
    const ZeusWitType *type;
} ZeusWitParam;

typedef struct ZeusWitFunc {
    const char *name;
    const char *iface_name; /* NULL for top-level world func, else interface name */
    ZeusWitParam *params;
    uint32_t param_count;
    const ZeusWitType *result; /* NULL for void */
    bool is_export;
} ZeusWitFunc;

typedef struct ZeusWitIface {
    const char *name;
    ZeusWitFunc *funcs;
    uint32_t func_count;
    bool is_export;
} ZeusWitIface;

typedef struct ZeusWitDoc {
    const char *package_ns;   /* e.g. "zeus" */
    const char *package_name; /* e.g. "calc" */
    const char *package_ver;  /* e.g. "0.1.0" or NULL */
    const char *world_name;   /* e.g. "calculator" */

    ZeusWitType **named_types;
    uint32_t named_type_count;

    ZeusWitFunc *world_funcs;
    uint32_t world_func_count;

    ZeusWitIface *ifaces;
    uint32_t iface_count;
} ZeusWitDoc;

/* Core WASM flat valtypes for Canonical ABI: 0x7F=i32, 0x7E=i64, 0x7D=f32, 0x7C=f64 */
typedef struct ZeusWitLayout {
    uint32_t size;
    uint32_t align;
    uint32_t flat_count;
    uint8_t flat_types[16];
    bool needs_memory;
    bool needs_realloc;
} ZeusWitLayout;

bool zeus_wit_parse(ZeusArena *arena, const char *filename, const char *src, size_t len,
                   ZeusWitDoc *out, ZeusDiagList *diags);

bool zeus_wit_type_layout(const ZeusWitType *ty, ZeusWitLayout *out);

bool zeus_wit_emit_c_header(const ZeusWitDoc *doc, ZeusBuf *out, ZeusDiagList *diags);

#endif /* ZEUS_WASM_WIT_H */
