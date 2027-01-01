#ifndef ZEUS_MACHO_H
#define ZEUS_MACHO_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>

bool zeus_emit_macho(const ZeusObjImage *obj, const char *out_path, ZeusDiagList *diags);

#endif /* ZEUS_MACHO_H */
