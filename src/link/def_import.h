#ifndef ZEUS_DEF_IMPORT_H
#define ZEUS_DEF_IMPORT_H

#include "core/diag.h"

#include <stdbool.h>
#include <stdint.h>

/*
 * Tier 2 Windows `.def` -> COFF Short Import Library (`.lib`) Synthesizer.
 *
 * Parses a standard module-definition (.def) file (e.g. mingw-w64 kernel32.def,
 * ucrtbase.def, d3d11.def) and emits a standard COFF Short Import archive
 * (`!<arch>\n` + Linker Member 1 + Linker Member 2 + `IMPORT_OBJECT_HEADER`
 * members) consumable by ZEUS's built-in PE linker, MSVC link.exe, and lld-link.
 *
 * Zero external dependencies, zero mutable global state, strict ISO C11.
 */

/* Synthesize a COFF Short Import `.lib` file at `lib_path` from `def_path`.
 * - `is_x86_64`: false -> IMAGE_FILE_MACHINE_ARM64 (0xAA64), true -> AMD64 (0x8664)
 * - `default_dll_name`: optional fallback DLL name (e.g. "kernel32.dll") used
 *   if the .def file omits a `LIBRARY` / `NAME` directive.
 * - `out_export_count`: optional output receiving the number of exported symbols. */
bool zeus_def_to_import_lib(const char *def_path,
                            const char *lib_path,
                            bool is_x86_64,
                            const char *default_dll_name,
                            uint32_t *out_export_count,
                            ZeusDiagList *diags);

#endif /* ZEUS_DEF_IMPORT_H */
