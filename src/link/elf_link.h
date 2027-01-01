#ifndef ZEUS_ELF_LINK_H
#define ZEUS_ELF_LINK_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct ZeusElfLinkOptions {
    const char *out_path;
    const char *const *input_paths;        /* .o or .a files */
    size_t input_path_count;
    const ZeusObjImage *const *in_mem_objs; /* optional in-memory ZeusObjImage objects */
    size_t in_mem_obj_count;
    const char *const *extra_libs;         /* optional DT_NEEDED sonames (e.g. "libm.so.6") */
    size_t extra_lib_count;
    bool is_x86_64;                        /* true = x86_64 Linux */
    bool is_riscv64;                       /* true = RISC-V 64-bit Linux (LP64D) */
    bool is_shared;                        /* false = PIE/static executable, true = shared library (.so) */
    bool is_static;                        /* true = static ET_EXEC (no PT_INTERP / PT_DYNAMIC) */
    bool gc_sections;                      /* true = drop unreachable input objects (--gc-sections) */
    bool export_dynamic;                   /* true = export defined globals in .dynsym (-rdynamic) */
} ZeusElfLinkOptions;

/* Native zero-dependency ELF64 dynamic PIE / shared-object linker for ARM64 & x86_64 Linux
 * (no external ld/gcc/crt1.o required). */
bool zeus_link_elf(const ZeusElfLinkOptions *opts, ZeusDiagList *diags);

/* Synthesize a minimal ELF64 ET_DYN shared-object stub (.dynsym, .dynstr,
 * DT_SONAME, SHT_GNU_VERSYM, SHT_GNU_VERDEF) from one or more glibc .abilist files
 * (supporting exact object sizes `<VER> <SYM> D <SIZE>`), filtering GLIBC_<maj>.<min>
 * symbols to versions <= (max_major, max_minor) (pass max_major == 0 to disable capping). */
bool zeus_elf_synthesize_stub_so(const char *abilist_path,
                                 const char *out_so_path,
                                 bool is_x86_64,
                                 bool is_riscv64,
                                 uint32_t max_major,
                                 uint32_t max_minor,
                                 ZeusDiagList *diags);

/* Multi-abilist variant used when folding libpthread/libdl/librt into libc.so.6 for glibc >= 2.34.
 * `abilist_paths[0]` is primary (determines DT_SONAME); secondary files merge any symbols not
 * already defined in the primary file (using `folded_ver` if non-NULL). */
bool zeus_elf_synthesize_stub_so_multi(const char *const *abilist_paths,
                                       size_t abilist_count,
                                       const char *folded_ver,
                                       const char *out_so_path,
                                       bool is_x86_64,
                                       bool is_riscv64,
                                       uint32_t max_major,
                                       uint32_t max_minor,
                                       ZeusDiagList *diags);

#endif /* ZEUS_ELF_LINK_H */
