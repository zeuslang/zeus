#ifndef ZEUS_WASM_CODEGEN_H
#define ZEUS_WASM_CODEGEN_H

#include "core/diag.h"
#include "emit/obj.h"
#include "ir/ir.h"

#include <stdbool.h>

/* Compiles an entire SSA IR module into a self-contained WebAssembly (wasm32) binary
 * module stored in out_obj->text. */
bool zeus_wasm_codegen(const ZeusIrModule *mod, ZeusDiagList *diags, ZeusObjImage *out_obj);

#endif /* ZEUS_WASM_CODEGEN_H */
