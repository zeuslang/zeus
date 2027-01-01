#ifndef ZEUS_ARM64_CODEGEN_H
#define ZEUS_ARM64_CODEGEN_H

#include "core/diag.h"
#include "emit/obj.h"
#include "ir/ir.h"
#include "zeus.h"

#include <stdbool.h>

bool zeus_arm64_codegen(const ZeusIrModule *mod, ZeusOptLevel opt_level,
                       ZeusDiagList *diags, ZeusObjImage *out_obj);

/* Per-function streaming ARM64 codegen for -O0: reuses regalloc/fixup pool across functions. */
typedef struct ZeusArm64Stream ZeusArm64Stream;

ZeusArm64Stream *zeus_arm64_stream_new(void);
void zeus_arm64_stream_free(ZeusArm64Stream *st);
bool zeus_arm64_stream_emit_data(const ZeusIrData *rodata, const ZeusIrData *globals,
                                ZeusObjImage *out_obj);
bool zeus_arm64_stream_emit_func(ZeusArm64Stream *st, const ZeusIrFunc *fn,
                                const ZeusTarget *target, ZeusOptLevel opt_level,
                                ZeusDiagList *diags, ZeusObjImage *out_obj);

#endif /* ZEUS_ARM64_CODEGEN_H */
