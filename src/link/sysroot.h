#ifndef ZEUS_SYSROOT_H
#define ZEUS_SYSROOT_H

#include "core/diag.h"
#include "zeus.h"

#include <stdbool.h>
#include <stddef.h>

/*
 * ZEUS Bundled Sysroot Discovery & On-Demand Cached Runtime Builder
 *
 * - Tier 1 (Linux static musl): arm64-linux-musl, x86_64-linux-musl, riscv64-linux-musl
 *   Builds & caches crt1.o, libc.a, and libzeus_rt.a on demand in-process.
 * - Tier 2 (Windows mingw-w64 UCRT): arm64-windows, x86_64-windows
 *   Provides mingw-w64 headers, caches libzeus_rt.a, and synthesizes COFF Short
 *   Import `.lib` archives directly from `.def` files on demand.
 * - Tier 3 (Linux glibc + Darwin): arm64-linux-gnu.2.28, x86_64-linux-gnu.2.28,
 *   arm64-darwin, x86_64-darwin
 *   Synthesizes minimal ELF64 `.so` stubs (DT_SONAME + SHT_GNU_VERDEF) from glibc
 *   `.abilist` tables for exact DT_VERNEED emission, and resolves open Darwin
 *   headers + Apple v4 `.tbd` stubs for zero-SDK Mach-O cross-linking.
 *
 * Zero external tool invocations, zero mutable global state, strict ISO C11.
 */

typedef struct ZeusSysrootMuslArtifacts {
    char crt1_path[1024];
    char libc_path[1024];
    char rt_path[1024];
} ZeusSysrootMuslArtifacts;

/* Discover a valid zeus-sysroot directory.
 * - `explicit_arg`: NULL, "auto", or an explicit directory path.
 * - `argv0`: optional executable path (argv[0]) for relative sibling lookup.
 * Returns true and writes canonical path to `out_root` if found. */
bool zeus_sysroot_discover(const char *explicit_arg,
                           const char *argv0,
                           char *out_root,
                           size_t out_cap);

/* Return the cache directory for compiled sysroot artifacts. */
bool zeus_sysroot_cache_dir(char *out_dir, size_t out_cap);

/* Populate up to `max_dirs` system include paths for `target` under `sysroot_root`.
 * - Linux musl:   `<root>/musl/arch/<arch>`, `<root>/musl/include`
 * - Linux glibc:  `<root>/glibc/include` (falls back to musl headers if glibc/ absent)
 * - Windows:      `<root>/mingw/include`
 * - Darwin:       `<root>/darwin/include`
 * Returns number of include paths written (0..max_dirs). */
size_t zeus_sysroot_include_dirs(const char *sysroot_root,
                                 ZeusTargetKind target,
                                 bool is_musl,
                                 char out_dirs[][1024],
                                 size_t max_dirs);

/* Ensure cached pure-C11 `libzeus_rt.a` exists for `target`. */
bool zeus_sysroot_ensure_rt(const char *sysroot_root,
                            ZeusTargetKind target,
                            bool is_musl,
                            char *out_rt_path,
                            size_t out_rt_cap,
                            ZeusDiagList *diags);

/* Ensure cached Tier 1 Linux musl `crt1.o`, `libc.a`, and `libzeus_rt.a` exist. */
bool zeus_sysroot_ensure_musl(const char *sysroot_root,
                              ZeusTargetKind target,
                              ZeusSysrootMuslArtifacts *out_arts,
                              ZeusDiagList *diags);

/* Ensure cached Tier 2 Windows COFF import `.lib` exists for DLL/library `lib_name`
 * (e.g. "kernel32", "ucrtbase", "d3d11", "ws2_32") synthesized from
 * `<root>/mingw/def/<arch>/<lib>.def` or `<root>/mingw/def/common/<lib>.def`.
 * Returns false (without emitting error if `optional` is true) when `.def` does not exist. */
bool zeus_sysroot_ensure_win_implib(const char *sysroot_root,
                                    ZeusTargetKind target,
                                    const char *lib_name,
                                    bool optional,
                                    char *out_lib_path,
                                    size_t out_lib_cap,
                                    ZeusDiagList *diags);

/* Ensure cached Tier 2 Windows mingw-w64 pure-C11 CRT archive (`libmingw_zeus.a`)
 * exists for `target`, compiled modularly from `<root>/mingw/crt/` units. */
bool zeus_sysroot_ensure_mingw_crt(const char *sysroot_root,
                                   ZeusTargetKind target,
                                   bool optional,
                                   char *out_lib_path,
                                   size_t out_lib_cap,
                                   ZeusDiagList *diags);

/* Ensure cached Tier 3 Linux glibc dummy ELF64 `.so` stub exists for `lib_name`
 * (e.g. "c"/"libc", "m"/"libm", "pthread"/"libpthread", "dl"/"libdl", "rt"/"librt")
 * synthesized from `<root>/glibc/abilists/<arch>-linux-gnu/lib<base>.abilist`
 * capped at `GLIBC_<max_major>.<max_minor>` (default 2.28 when max_major == 0). */
bool zeus_sysroot_ensure_glibc_stub(const char *sysroot_root,
                                    ZeusTargetKind target,
                                    const char *lib_name,
                                    uint32_t max_major,
                                    uint32_t max_minor,
                                    bool optional,
                                    char *out_so_path,
                                    size_t out_so_cap,
                                    ZeusDiagList *diags);

/* Ensure cached Tier 3 Linux glibc `libc_nonshared.o` exists for `target`, compiled from
 * `<root>/glibc/crt/libc_nonshared.c` with `-D__ZEUS_GLIBC_MINOR__=<minor>`
 * (default 2.28 when max_major == 0) into a content-addressed cache slot.
 * Returns false (without emitting error if `optional` is true) when source does not exist. */
bool zeus_sysroot_ensure_glibc_nonshared(const char *sysroot_root,
                                         ZeusTargetKind target,
                                         uint32_t max_major,
                                         uint32_t max_minor,
                                         bool optional,
                                         char *out_obj_path,
                                         size_t out_obj_cap,
                                         ZeusDiagList *diags);

/* Resolve a Tier 3 Darwin `.tbd` stub path inside `<sysroot_root>/darwin/`:
 * - `is_framework == true`: `<root>/darwin/frameworks/<name>.tbd`
 * - `is_framework == false`: `<root>/darwin/lib/lib<name>.tbd` (plus `objc` -> `libobjc.A.tbd`,
 *   `System` -> `libSystem.B.tbd`). */
bool zeus_sysroot_find_darwin_tbd(const char *sysroot_root,
                                  const char *name,
                                  bool is_framework,
                                  char *out_tbd_path,
                                  size_t out_tbd_cap);

#endif /* ZEUS_SYSROOT_H */
