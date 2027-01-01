#include "safec/sc_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void sc_mark_unsafe_used(ScContext *sc, uint32_t region_id) {
    if (sc == NULL || sc->prog == NULL || sc->prog->safec == NULL) { return; }
    if (region_id < sc->prog->safec->unsafe_region_count) {
        sc->prog->safec->unsafe_regions[region_id].used = true;
    }
}

bool sc_error(ScContext *sc, uint32_t code, ZeusSourceLoc loc, bool even_in_unsafe,
              const char *msg, const char *fix_note) {
    if (sc == NULL) { return false; }
    if (sc->in_unsafe && !even_in_unsafe) {
        sc_mark_unsafe_used(sc, sc->active_unsafe_id);
        return false;
    }
    zeus_diag_emitf(sc->diags, ZEUS_DIAG_ERROR, loc, "[SC%04u] %s",
                   (unsigned)code, msg != NULL ? msg : "Safe C violation");
    if (fix_note != NULL && fix_note[0] != '\0') {
        zeus_diag_emit(sc->diags, ZEUS_DIAG_NOTE, loc, fix_note);
    }
    sc->had_error = true;
    return true;
}

bool sc_errorf(ScContext *sc, uint32_t code, ZeusSourceLoc loc, bool even_in_unsafe,
               const char *fix_note, const char *fmt, ...) {
    if (sc == NULL) { return false; }
    if (sc->in_unsafe && !even_in_unsafe) {
        sc_mark_unsafe_used(sc, sc->active_unsafe_id);
        return false;
    }
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    zeus_diag_emitf(sc->diags, ZEUS_DIAG_ERROR, loc, "[SC%04u] %s", (unsigned)code, buf);
    if (fix_note != NULL && fix_note[0] != '\0') {
        zeus_diag_emit(sc->diags, ZEUS_DIAG_NOTE, loc, fix_note);
    }
    sc->had_error = true;
    return true;
}

bool sc_errorf_span2(ScContext *sc, uint32_t code, ZeusSourceLoc loc,
                     ZeusSourceLoc sec_loc, const char *sec_label,
                     bool even_in_unsafe, const char *fix_note, const char *fmt, ...) {
    if (sc == NULL) { return false; }
    if (sc->in_unsafe && !even_in_unsafe) {
        sc_mark_unsafe_used(sc, sc->active_unsafe_id);
        return false;
    }
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    zeus_diag_emitf_span2(sc->diags, ZEUS_DIAG_ERROR, loc, sec_loc, sec_label,
                          "[SC%04u] %s", (unsigned)code, buf);
    if (fix_note != NULL && fix_note[0] != '\0') {
        zeus_diag_emit(sc->diags, ZEUS_DIAG_NOTE, loc, fix_note);
    }
    sc->had_error = true;
    return true;
}

void sc_note(ScContext *sc, ZeusSourceLoc loc, const char *fmt, ...) {
    if (sc == NULL) { return; }
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    zeus_diag_emit(sc->diags, ZEUS_DIAG_NOTE, loc, buf);
}

void sc_emit_unsafe_audit_and_forbid(ScContext *sc) {
    if (sc == NULL || sc->prog == NULL || sc->prog->safec == NULL) { return; }
    const ZeusSafeCProgMeta *pm = sc->prog->safec;

    /* Strict sandbox mode: forbid all non-system __unsafe escape hatches */
    if ((sc->flags & ZEUS_SAFEC_FORBID_UNSAFE) != 0u) {
        for (uint32_t i = 0u; i < pm->unsafe_region_count; i++) {
            const ZeusSafeCUnsafeRegion *r = &pm->unsafe_regions[i];
            if (r->is_system_or_legacy) { continue; }
            sc_errorf(sc, 8001u, r->loc, true,
                      "remove __unsafe or disable ZEUS_SANDBOX_FORBID_UNSAFE",
                      "__unsafe %s is forbidden in sandboxed Safe C mode",
                      r->kind != NULL ? r->kind : "region");
        }
    }

    /* -Rsafe-c-unsafe: audit remarks for every __unsafe region & legacy header */
    if ((sc->flags & ZEUS_SAFEC_REPORT_UNSAFE) != 0u) {
        for (uint32_t i = 0u; i < pm->unsafe_region_count; i++) {
            const ZeusSafeCUnsafeRegion *r = &pm->unsafe_regions[i];
            if (r->is_system_or_legacy) { continue; }
            zeus_diag_emitf(sc->diags, ZEUS_DIAG_NOTE, r->loc,
                           "safe-c audit: __unsafe %s boundary",
                           r->kind != NULL ? r->kind : "region");
        }
        for (const ZeusSafeCParseNotice *n = pm->notices; n != NULL; n = n->next) {
            if (n->kind == 5u) {
                zeus_diag_emitf(sc->diags, ZEUS_DIAG_NOTE, n->loc,
                               "safe-c audit: legacy header '%s'",
                               n->name.ptr != NULL ? n->name.ptr : "<header>");
            }
        }
    }
}

void zeus_safec_emit_unused_unsafe_warnings(const ZeusProgram *prog, ZeusDiagList *diags,
                                            uint32_t safec_flags) {
    if (prog == NULL || prog->safec == NULL || diags == NULL) { return; }
    if (diags->error_count > 0u || (safec_flags & ZEUS_SAFEC_NO_UNUSED_WARN) != 0u) {
        return;
    }
    const ZeusSafeCProgMeta *pm = prog->safec;
    for (uint32_t i = 0u; i < pm->unsafe_region_count; i++) {
        const ZeusSafeCUnsafeRegion *r = &pm->unsafe_regions[i];
        if (r->is_system_or_legacy || r->used) { continue; }
        zeus_diag_emitf(diags, ZEUS_DIAG_WARNING, r->loc,
                       "unused __unsafe %s (no Safe C check was suppressed) [-Wunused-unsafe]",
                       r->kind != NULL ? r->kind : "region");
    }
}
