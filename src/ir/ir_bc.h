#ifndef ZEUS_IR_BC_H
#define ZEUS_IR_BC_H

#include "core/buf.h"
#include "ir/ir.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZEUS_IR_BC_MAGIC0 'Z'
#define ZEUS_IR_BC_MAGIC1 'I'
#define ZEUS_IR_BC_MAGIC2 'R'
#define ZEUS_IR_BC_MAGIC3 '1'
#define ZEUS_IR_BC_VERSION 1u

/* Section names used to embed ZIR1 ThinLTO IR bitcode inside native objects */
#define ZEUS_LTO_MACHO_SEG  "__LLVM"
#define ZEUS_LTO_MACHO_SECT "__zeus_ir"
#define ZEUS_LTO_ELF_SECT   ".zeus.ir"
#define ZEUS_LTO_COFF_SECT  ".zeusir"

/* Encode an ZeusIrModule into a compact, versioned, CRC32-checked "ZIR1" payload. */
bool zeus_ir_bc_encode(const ZeusIrModule *mod, ZeusBuf *out, ZeusDiagList *diags);

/* Strictly verify and decode a "ZIR1" payload into a fresh ZeusIrModule.
 * Never aborts or exits on malformed/corrupted input; emits ZEUS_DIAG_ERROR on failure. */
bool zeus_ir_bc_decode(const uint8_t *data, size_t len, const ZeusTarget *target,
                      ZeusArena *arena, ZeusInterner *interner,
                      ZeusDiagList *diags, ZeusIrModule *out_mod);

#endif /* ZEUS_IR_BC_H */
