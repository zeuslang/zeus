#ifndef ZEUS_MACHO_LINK_H
#define ZEUS_MACHO_LINK_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct ZeusMachoLinkOptions {
    const char *out_path;
    const char *const *input_paths;        /* .o or .a files */
    size_t input_path_count;
    const ZeusObjImage *const *in_mem_objs; /* optional in-memory ZeusObjImage objects */
    size_t in_mem_obj_count;
    const char *const *extra_dylibs;       /* optional extra dylib/.tbd paths beyond libSystem.B.dylib */
    size_t extra_dylib_count;
    const char *const *rpaths;             /* optional LC_RPATH entries (-Wl,-rpath,<dir>) */
    size_t rpath_count;
    bool is_x86_64;                        /* false = ARM64 (default), true = x86_64 */
    bool is_dylib;                         /* false = MH_EXECUTE, true = MH_DYLIB (-shared) */
    bool gc_sections;                      /* true = drop unreachable input objects (--gc-sections) */
    const char *install_name;              /* optional LC_ID_DYLIB name when is_dylib == true */
    const char *sysroot_dir;               /* optional zeus-sysroot root for darwin/lib/libSystem.B.tbd */
    const char *entitlements_xml;          /* optional XML plist bytes for CSSLOT_ENTITLEMENTS */
    size_t entitlements_len;               /* byte length of entitlements_xml (0 if unused) */
} ZeusMachoLinkOptions;

/* Parse an Apple .tbd (v4 YAML or v5 JSON) stub buffer, extracting install-name and symbol count. */
bool zeus_macho_parse_tbd(const uint8_t *buf, size_t len, char *out_install_name,
                         size_t out_cap, uint32_t *out_sym_count);

/* Native zero-dependency Mach-O (ARM64 & x86_64) executable & dylib linker with
 * LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, and pure-C11 SHA-256 ad-hoc LC_CODE_SIGNATURE. */
bool zeus_link_macho(const ZeusMachoLinkOptions *opts, ZeusDiagList *diags);

/* Legacy alias preserved for existing callers/tests (links ARM64 Mach-O executable). */
bool zeus_link_macho_arm64(const ZeusMachoLinkOptions *opts, ZeusDiagList *diags);

#endif /* ZEUS_MACHO_LINK_H */
