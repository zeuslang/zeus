#ifndef ZEUS_PE_LINK_H
#define ZEUS_PE_LINK_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct ZeusPeLinkOptions {
    const char *out_path;
    const char *const *input_paths;        /* .o / .obj / .a / .lib files */
    size_t input_path_count;
    const ZeusObjImage *const *in_mem_objs; /* optional in-memory ZeusObjImage objects */
    size_t in_mem_obj_count;
    const char *const *extra_dlls;         /* optional extra DLL/lib names */
    size_t extra_dll_count;
    const char *const *lib_paths;          /* optional -L search directories */
    size_t lib_path_count;
    const char *out_implib;                /* optional companion .lib path when is_dll == true */
    bool is_x86_64;                        /* false = ARM64 Windows, true = x86_64 Windows */
    bool is_dll;                           /* false = .exe, true = .dll (-shared) */
    bool gc_sections;                      /* true = drop unreachable input objects (--gc-sections) */
} ZeusPeLinkOptions;

/* Native zero-dependency PE32+/COFF executable & DLL linker for ARM64 & x86_64 Windows
 * (no external lld-link/link.exe/clang/CRT .lib required). */
bool zeus_link_pe(const ZeusPeLinkOptions *opts, ZeusDiagList *diags);

#endif /* ZEUS_PE_LINK_H */
