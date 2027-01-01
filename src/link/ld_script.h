#ifndef ZEUS_LD_SCRIPT_H
#define ZEUS_LD_SCRIPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Compact GNU Linker Script (`GROUP` / `INPUT` / `AS_NEEDED`) Parser
 *
 * Parses ASCII GNU ld scripts (such as Linux `/usr/lib/libc.so`, `libpthread.so`,
 * `libgcc_s.so`) into a structured entry list for ELF linkers and symbol scanners.
 * Strict ISO C11, zero external dependencies, zero mutable global state.
 */

typedef struct ZeusLdScriptEntry {
    char *path;        /* raw path or library name (stripped of `-l` / `-l:` prefix when is_lib) */
    bool is_lib;       /* true if `-lfoo` or `-l:filename` */
    bool is_exact;     /* true if `-l:filename` (exact filename match, no lib prefix / ext) */
    bool as_needed;    /* true if nested inside `AS_NEEDED(...)` */
    bool from_group;   /* true if inside `GROUP(...)`, false if `INPUT(...)` */
} ZeusLdScriptEntry;

typedef struct ZeusLdScript {
    ZeusLdScriptEntry *entries;
    uint32_t entry_count;
    uint32_t entry_cap;
    char **search_dirs;
    uint32_t search_dir_count;
    uint32_t search_dir_cap;
    char *output_format;
} ZeusLdScript;

/* Returns true if `buf[0..len)` looks like a printable ASCII GNU linker script
 * (not an ELF binary or ar archive). */
bool zeus_ld_script_is_ascii(const uint8_t *buf, size_t len);

/* Parse a GNU linker script buffer into `*out`. Returns true if at least one
 * recognized GNU ld directive (`GROUP`, `INPUT`, `OUTPUT_FORMAT`, `SEARCH_DIR`,
 * `TARGET`, `EXTERN`, `ENTRY`) was parsed without OOM. Caller must call
 * `zeus_ld_script_free(out)`. */
bool zeus_ld_script_parse(const uint8_t *buf, size_t len, ZeusLdScript *out);

void zeus_ld_script_free(ZeusLdScript *script);

#endif /* ZEUS_LD_SCRIPT_H */
