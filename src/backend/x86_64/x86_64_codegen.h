#ifndef ZEUS_X86_64_CODEGEN_H
#define ZEUS_X86_64_CODEGEN_H

#include "core/diag.h"
#include "emit/obj.h"
#include "ir/ir.h"
#include "zeus.h"

#include <stdbool.h>

/* Compiles an SSA IR module to x86_64 machine code (SysV Darwin/Linux + Win64 ABI). */
bool zeus_x86_64_codegen(const ZeusIrModule *mod, ZeusOptLevel opt_level,
                        ZeusDiagList *diags, ZeusObjImage *out_obj);

/* Streaming single-function / data emission for low-RSS -O0 compilation. */
bool zeus_x86_64_stream_emit_data(const ZeusIrData *rodata, const ZeusIrData *globals,
                                 ZeusObjImage *out_obj);
bool zeus_x86_64_stream_emit_func(const ZeusIrFunc *fn, const ZeusTarget *target,
                                 ZeusOptLevel opt_level, ZeusDiagList *diags,
                                 ZeusObjImage *out_obj);

#endif /* ZEUS_X86_64_CODEGEN_H */
