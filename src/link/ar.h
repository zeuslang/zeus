#ifndef ZEUS_LINK_AR_H
#define ZEUS_LINK_AR_H

#include "core/diag.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

typedef enum ZeusArStyle {
    ZEUS_AR_AUTO = 0,
    ZEUS_AR_GNU  = 1,
    ZEUS_AR_BSD  = 2
} ZeusArStyle;

typedef struct ZeusArOptions {
    const char *out_path;
    const char *const *member_paths;
    size_t member_count;
    ZeusArStyle style;
    bool write_symtab; /* true for 's' / default */
    bool is_thin;      /* true for GNU thin archive ("!<thin>\n") */
} ZeusArOptions;

/* Create a deterministic static library (.a) from object files with symbol index. */
bool zeus_ar_create(const ZeusArOptions *opts, ZeusDiagList *diags);

/* List member names in an existing regular or thin archive (.a). */
bool zeus_ar_list(const char *ar_path, FILE *out, ZeusDiagList *diags);

/* Re-index an existing static archive (.a) in place with a deterministic symbol table. */
bool zeus_ar_ranlib(const char *ar_path, ZeusDiagList *diags);

#endif /* ZEUS_LINK_AR_H */
