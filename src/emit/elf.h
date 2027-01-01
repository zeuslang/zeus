#ifndef ZEUS_ELF_H
#define ZEUS_ELF_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>

/* Emit an ELF 64 relocatable object file (.o) for ARM64 Linux or x86_64 Linux. */
bool zeus_emit_elf(const ZeusObjImage *obj, const char *out_path, ZeusDiagList *diags);

#endif /* ZEUS_ELF_H */
