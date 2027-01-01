#ifndef ZEUS_WASM_COMPONENT_H
#define ZEUS_WASM_COMPONENT_H

#include "backend/wasm/wasm_wit.h"
#include "core/buf.h"
#include "core/diag.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Wraps a compiled core wasm32 module into a valid WebAssembly Component Model binary
 * (0x00 0x61 0x73 0x6d 0x0d 0x00 0x01 0x00) with zero external tools.
 * If `wit` is NULL, wraps as a WASI Preview 2 `wasi:cli/command@0.2.0` component.
 * If `wit` is non-NULL, wraps according to the parsed WIT world/interfaces. */
bool zeus_wasm_wrap_component(const uint8_t *core_wasm, size_t core_len,
                             const ZeusWitDoc *wit, ZeusBuf *out_comp,
                             ZeusDiagList *diags);

#endif /* ZEUS_WASM_COMPONENT_H */
