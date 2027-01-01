#ifndef ZEUS_RV64_CODEGEN_H
#define ZEUS_RV64_CODEGEN_H

#include "core/diag.h"
#include "emit/obj.h"
#include "ir/ir.h"
#include "zeus.h"

#include <stdbool.h>

/* Compiles an SSA IR module to RV64GC (RV64IMAFD) machine code using the LP64D ABI. */
bool zeus_rv64_codegen(const ZeusIrModule *mod, ZeusOptLevel opt_level,
                      ZeusDiagList *diags, ZeusObjImage *out_obj);

/* Streaming single-function / data emission for low-RSS -O0 compilation. */
bool zeus_rv64_stream_emit_data(const ZeusIrData *rodata, const ZeusIrData *globals,
                               ZeusObjImage *out_obj);
bool zeus_rv64_stream_emit_func(const ZeusIrFunc *fn, const ZeusTarget *target,
                               ZeusOptLevel opt_level, ZeusDiagList *diags,
                               ZeusObjImage *out_obj);

#endif /* ZEUS_RV64_CODEGEN_H */
