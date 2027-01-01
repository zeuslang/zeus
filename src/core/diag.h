#ifndef ZEUS_DIAG_H
#define ZEUS_DIAG_H

#include "core/arena.h"
#include "core/zeus_core.h"
#include "zeus.h"

#include <stddef.h>
#include <stdio.h>

typedef struct ZeusDiagSource {
    const char *filename;
    const char *buf;
    size_t len;
} ZeusDiagSource;

typedef struct ZeusDiagList {
    ZeusArena *arena;
    ZeusDiag *items;
    size_t count;
    size_t cap;
    size_t error_count;
    size_t max_errors;
    bool limit_exceeded;
    ZeusDiagFn callback;
    void *userdata;
    ZeusColorMode color_mode;
    uint32_t warn_flags;
    uint32_t warn_error_flags;
    uint32_t warn_disabled_flags;
    ZeusDiagSource *sources;
    size_t source_count;
    size_t source_cap;
    const char **sys_dirs;
    size_t sys_dir_count;
    size_t sys_dir_cap;
    bool no_fs_read;
    uint32_t mute_depth;
} ZeusDiagList;

void zeus_diag_init(ZeusDiagList *list, ZeusArena *arena);
void zeus_diag_free(ZeusDiagList *list);
void zeus_diag_set_cb(ZeusDiagList *list, ZeusDiagFn cb, void *userdata);
void zeus_diag_set_error_limit(ZeusDiagList *list, size_t max_errors);
void zeus_diag_register_source(ZeusDiagList *list, const char *filename,
                              const char *buf, size_t len);
void zeus_diag_clear_sources(ZeusDiagList *list);
void zeus_diag_add_system_dir(ZeusDiagList *list, const char *dir);

void zeus_diag_emit(ZeusDiagList *list, ZeusDiagSeverity severity, ZeusSourceLoc loc, const char *msg);
void zeus_diag_emitf(ZeusDiagList *list, ZeusDiagSeverity severity, ZeusSourceLoc loc,
                    const char *fmt, ...) ZEUS_PRINTF_LIKE(4, 5);
void zeus_diag_emit_span2(ZeusDiagList *list, ZeusDiagSeverity severity,
                          ZeusSourceLoc primary_loc, ZeusSourceLoc secondary_loc,
                          const char *secondary_label, const char *msg);
void zeus_diag_emitf_span2(ZeusDiagList *list, ZeusDiagSeverity severity,
                           ZeusSourceLoc primary_loc, ZeusSourceLoc secondary_loc,
                           const char *secondary_label, const char *fmt, ...) ZEUS_PRINTF_LIKE(6, 7);
void zeus_diag_mute_push(ZeusDiagList *list);
void zeus_diag_mute_pop(ZeusDiagList *list);
/* Emit a gated user-code warning if flag is enabled (promotes to error under -Werror) */
bool zeus_diag_warnf(ZeusDiagList *list, uint32_t warn_bit, const char *flag_name,
                    ZeusSourceLoc loc, const char *fmt, ...) ZEUS_PRINTF_LIKE(5, 6);
/* Emit a default-on user-code warning unless suppressed via -w or -Wno-<flag> */
bool zeus_diag_warnf_default(ZeusDiagList *list, uint32_t warn_bit, const char *flag_name,
                            ZeusSourceLoc loc, const char *fmt, ...) ZEUS_PRINTF_LIKE(5, 6);

bool zeus_diag_limit_reached(const ZeusDiagList *list);
void zeus_diag_print(const ZeusDiag *diag, FILE *out);
void zeus_diag_print_ex(const ZeusDiag *diag, const ZeusDiagList *list, FILE *out);
size_t zeus_diag_list_format_text(const ZeusDiagList *list, char *buf, size_t cap);
size_t zeus_diag_list_format_json(const ZeusDiagList *list, char *buf, size_t cap);

#endif /* ZEUS_DIAG_H */
