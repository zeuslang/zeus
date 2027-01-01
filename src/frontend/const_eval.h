#ifndef ZEUS_CONST_EVAL_H
#define ZEUS_CONST_EVAL_H

#include "core/diag.h"
#include "frontend/ast.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct ZeusU128 {
    uint64_t lo;
    uint64_t hi;
} ZeusU128;

/* Evaluate an AST expression as a C11 compile-time integer constant expression. */
bool zeus_eval_const_int(const ZeusExpr *expr, ZeusDiagList *diags, int64_t *out_val);

/* Evaluate an AST expression as an integer constant, optionally folding const-qualified
 * integer variables with compile-time constant initializers (e.g. static const int N = 20). */
bool zeus_eval_const_int_ex(const ZeusExpr *expr, ZeusDiagList *diags,
                           bool fold_const_vars, int64_t *out_val);

/* Evaluate an AST expression as a 128-bit compile-time integer constant expression. */
bool zeus_eval_const_i128(const ZeusExpr *expr, ZeusDiagList *diags, ZeusU128 *out_val, bool *out_unsigned);

/* Evaluate an AST expression as a compile-time floating-point constant expression. */
bool zeus_eval_const_f64(const ZeusExpr *expr, ZeusDiagList *diags, double *out_val);

/* Return true if expr is a pure compile-time constant (int, float, or string literal). */
bool zeus_expr_is_constant(const ZeusExpr *expr);

/* Check C11 type compatibility (used for _Generic, redeclarations, casts). */
bool zeus_types_compatible(const ZeusType *a, const ZeusType *b);

/* Look up a struct/union field by interned name (recursing into anonymous struct/union members). */
ZeusField *zeus_find_field(const ZeusType *record_ty, ZeusStr name, uint64_t *out_offset);

#endif /* ZEUS_CONST_EVAL_H */
