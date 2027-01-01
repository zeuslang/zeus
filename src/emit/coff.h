#ifndef ZEUS_COFF_H
#define ZEUS_COFF_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>

/* Pure ISO C11, zero-dependency Windows PE/COFF 64-bit object emitter (ARM64 + AMD64). */
bool zeus_emit_coff(const ZeusObjImage *obj, const char *out_path, ZeusDiagList *diags);

#endif /* ZEUS_COFF_H */
