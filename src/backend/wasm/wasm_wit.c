#include "backend/wasm/wasm_wit.h"
#include "core/zeus_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Minimal Zero-Dep .wit Parser (Strict ISO C11, Untrusted-Input Safe)
 * ========================================================================= */

#define WIT_MAX_DEPTH     64u
#define WIT_MAX_TYPES     1024u
#define WIT_MAX_FUNCS     1024u
#define WIT_MAX_IFACES    256u
#define WIT_MAX_FIELDS    256u
#define WIT_MAX_PARAMS    64u
#define WIT_MAX_IDENT_LEN 256u

typedef struct WitParser {
    ZeusArena *arena;
    ZeusDiagList *diags;
    const char *filename;
    const char *src;
    size_t len;
    size_t pos;
    uint32_t line;
    uint32_t depth;

    ZeusWitDoc *doc;
    ZeusWitType *named_types_arr[WIT_MAX_TYPES];
    ZeusWitFunc world_funcs_arr[WIT_MAX_FUNCS];
    ZeusWitIface ifaces_arr[WIT_MAX_IFACES];
    bool failed;
} WitParser;

static void wit_err(WitParser *p, const char *msg) {
    if (p->failed) { return; }
    p->failed = true;
    if (p->diags != NULL) {
        ZeusSourceLoc loc = {p->filename != NULL ? p->filename : "<wit>", p->line, 1u, 0u, 0u};
        zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, loc, msg);
    }
}

static void wit_skip_ws(WitParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r') {
            p->pos++;
        } else if (c == '\n') {
            p->pos++;
            p->line++;
        } else if (c == '/' && p->pos + 1u < p->len && p->src[p->pos + 1u] == '/') {
            p->pos += 2u;
            while (p->pos < p->len && p->src[p->pos] != '\n') { p->pos++; }
        } else if (c == '/' && p->pos + 1u < p->len && p->src[p->pos + 1u] == '*') {
            p->pos += 2u;
            uint32_t nest = 1u;
            while (p->pos < p->len && nest > 0u) {
                if (p->src[p->pos] == '\n') { p->line++; p->pos++; }
                else if (p->src[p->pos] == '/' && p->pos + 1u < p->len && p->src[p->pos + 1u] == '*') {
                    nest++; p->pos += 2u;
                } else if (p->src[p->pos] == '*' && p->pos + 1u < p->len && p->src[p->pos + 1u] == '/') {
                    nest--; p->pos += 2u;
                } else {
                    p->pos++;
                }
            }
            if (nest > 0u) {
                wit_err(p, "wit: unterminated block comment");
                return;
            }
        } else {
            break;
        }
    }
}

static bool wit_peek_char(WitParser *p, char ch) {
    wit_skip_ws(p);
    return !p->failed && p->pos < p->len && p->src[p->pos] == ch;
}

static bool wit_consume_char(WitParser *p, char ch) {
    wit_skip_ws(p);
    if (p->failed || p->pos >= p->len || p->src[p->pos] != ch) { return false; }
    p->pos++;
    return true;
}

static bool wit_expect_char(WitParser *p, char ch, const char *msg) {
    if (!wit_consume_char(p, ch)) {
        wit_err(p, msg);
        return false;
    }
    return true;
}

static bool wit_consume_arrow(WitParser *p) {
    wit_skip_ws(p);
    if (p->failed || p->pos + 1u >= p->len) { return false; }
    if (p->src[p->pos] == '-' && p->src[p->pos + 1u] == '>') {
        p->pos += 2u;
        return true;
    }
    return false;
}

static bool is_wit_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_wit_ident_cont(char c) {
    return is_wit_ident_start(c) || (c >= '0' && c <= '9') || c == '-';
}

static const char *wit_parse_ident(WitParser *p) {
    wit_skip_ws(p);
    if (p->failed || p->pos >= p->len) {
        wit_err(p, "wit: expected identifier");
        return NULL;
    }
    if (p->src[p->pos] == '%') { p->pos++; }
    if (p->pos >= p->len || !is_wit_ident_start(p->src[p->pos])) {
        wit_err(p, "wit: expected identifier");
        return NULL;
    }
    size_t start = p->pos;
    while (p->pos < p->len && is_wit_ident_cont(p->src[p->pos])) {
        p->pos++;
        if (p->pos - start > WIT_MAX_IDENT_LEN) {
            wit_err(p, "wit: identifier too long");
            return NULL;
        }
    }
    size_t n = p->pos - start;
    char *s = (char *)zeus_arena_alloc(p->arena, n + 1u);
    if (s == NULL) { wit_err(p, "wit: out of memory"); return NULL; }
    memcpy(s, p->src + start, n);
    s[n] = '\0';
    return s;
}

static bool wit_match_kw(WitParser *p, const char *kw) {
    wit_skip_ws(p);
    if (p->failed) { return false; }
    size_t klen = strlen(kw);
    if (p->pos + klen > p->len) { return false; }
    if (memcmp(p->src + p->pos, kw, klen) != 0) { return false; }
    if (p->pos + klen < p->len && is_wit_ident_cont(p->src[p->pos + klen])) {
        return false;
    }
    p->pos += klen;
    return true;
}

static const char *wit_parse_version(WitParser *p) {
    wit_skip_ws(p);
    size_t start = p->pos;
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if ((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' ||
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            p->pos++;
            if (p->pos - start > 64u) { wit_err(p, "wit: version string too long"); return NULL; }
        } else {
            break;
        }
    }
    if (p->pos == start) { wit_err(p, "wit: expected version after '@'"); return NULL; }
    size_t n = p->pos - start;
    char *s = (char *)zeus_arena_alloc(p->arena, n + 1u);
    if (s == NULL) { wit_err(p, "wit: out of memory"); return NULL; }
    memcpy(s, p->src + start, n);
    s[n] = '\0';
    return s;
}

static ZeusWitType *wit_new_type(WitParser *p, ZeusWitTypeKind kind) {
    ZeusWitType *t = ZEUS_ARENA_NEW(p->arena, ZeusWitType);
    if (t == NULL) { wit_err(p, "wit: out of memory"); return NULL; }
    memset(t, 0, sizeof(*t));
    t->kind = kind;
    t->type_id = UINT32_MAX;
    return t;
}

static ZeusWitType *wit_find_named_type(WitParser *p, const char *name) {
    for (uint32_t i = 0u; i < p->doc->named_type_count; i++) {
        if (p->named_types_arr[i]->name != NULL && strcmp(p->named_types_arr[i]->name, name) == 0) {
            return p->named_types_arr[i];
        }
    }
    return NULL;
}

static bool wit_register_type(WitParser *p, ZeusWitType *t) {
    if (p->doc->named_type_count >= WIT_MAX_TYPES) {
        wit_err(p, "wit: too many type definitions");
        return false;
    }
    if (t->name != NULL && wit_find_named_type(p, t->name) != NULL) {
        wit_err(p, "wit: duplicate type definition");
        return false;
    }
    t->type_id = p->doc->named_type_count;
    p->named_types_arr[p->doc->named_type_count++] = t;
    return true;
}

static const ZeusWitType *wit_parse_type(WitParser *p) {
    if (p->failed) { return NULL; }
    if (p->depth >= WIT_MAX_DEPTH) {
        wit_err(p, "wit: type nesting depth exceeded");
        return NULL;
    }
    p->depth++;
    const char *id = wit_parse_ident(p);
    if (id == NULL) { p->depth--; return NULL; }

    ZeusWitType *res = NULL;
    if (strcmp(id, "bool") == 0)        { res = wit_new_type(p, WIT_TY_BOOL); }
    else if (strcmp(id, "u8") == 0)     { res = wit_new_type(p, WIT_TY_U8); }
    else if (strcmp(id, "u16") == 0)    { res = wit_new_type(p, WIT_TY_U16); }
    else if (strcmp(id, "u32") == 0)    { res = wit_new_type(p, WIT_TY_U32); }
    else if (strcmp(id, "u64") == 0)    { res = wit_new_type(p, WIT_TY_U64); }
    else if (strcmp(id, "s8") == 0)     { res = wit_new_type(p, WIT_TY_S8); }
    else if (strcmp(id, "s16") == 0)    { res = wit_new_type(p, WIT_TY_S16); }
    else if (strcmp(id, "s32") == 0)    { res = wit_new_type(p, WIT_TY_S32); }
    else if (strcmp(id, "s64") == 0)    { res = wit_new_type(p, WIT_TY_S64); }
    else if (strcmp(id, "f32") == 0)    { res = wit_new_type(p, WIT_TY_F32); }
    else if (strcmp(id, "f64") == 0)    { res = wit_new_type(p, WIT_TY_F64); }
    else if (strcmp(id, "char") == 0)   { res = wit_new_type(p, WIT_TY_CHAR); }
    else if (strcmp(id, "string") == 0) { res = wit_new_type(p, WIT_TY_STRING); }
    else if (strcmp(id, "list") == 0) {
        if (!wit_expect_char(p, '<', "wit: expected '<' after 'list'")) { p->depth--; return NULL; }
        const ZeusWitType *el = wit_parse_type(p);
        if (el == NULL || !wit_expect_char(p, '>', "wit: expected '>' after list element type")) {
            p->depth--; return NULL;
        }
        res = wit_new_type(p, WIT_TY_LIST);
        if (res != NULL) { res->elem = el; }
    } else if (strcmp(id, "option") == 0) {
        if (!wit_expect_char(p, '<', "wit: expected '<' after 'option'")) { p->depth--; return NULL; }
        const ZeusWitType *el = wit_parse_type(p);
        if (el == NULL || !wit_expect_char(p, '>', "wit: expected '>' after option type")) {
            p->depth--; return NULL;
        }
        res = wit_new_type(p, WIT_TY_OPTION);
        if (res != NULL) { res->elem = el; }
    } else if (strcmp(id, "result") == 0) {
        res = wit_new_type(p, WIT_TY_RESULT);
        if (res != NULL && wit_consume_char(p, '<')) {
            if (!wit_match_kw(p, "_")) {
                res->elem = wit_parse_type(p);
                if (p->failed) { p->depth--; return NULL; }
            }
            if (wit_consume_char(p, ',')) {
                if (!wit_match_kw(p, "_")) {
                    res->err = wit_parse_type(p);
                    if (p->failed) { p->depth--; return NULL; }
                }
            }
            if (!wit_expect_char(p, '>', "wit: expected '>' after result type")) {
                p->depth--; return NULL;
            }
        }
    } else {
        ZeusWitType *found = wit_find_named_type(p, id);
        if (found == NULL) {
            wit_err(p, "wit: unknown type name");
            p->depth--;
            return NULL;
        }
        res = found;
    }

    p->depth--;
    return res;
}

static bool wit_parse_type_decl(WitParser *p) {
    if (wit_match_kw(p, "record")) {
        const char *name = wit_parse_ident(p);
        if (name == NULL || !wit_expect_char(p, '{', "wit: expected '{' after record name")) {
            return false;
        }
        ZeusWitField ftmp[WIT_MAX_FIELDS];
        uint32_t fcnt = 0u;
        while (!p->failed && !wit_peek_char(p, '}')) {
            if (fcnt >= WIT_MAX_FIELDS) { wit_err(p, "wit: too many record fields"); return false; }
            const char *fn = wit_parse_ident(p);
            if (fn == NULL || !wit_expect_char(p, ':', "wit: expected ':' after record field")) {
                return false;
            }
            const ZeusWitType *ft = wit_parse_type(p);
            if (ft == NULL) { return false; }
            ftmp[fcnt].name = fn;
            ftmp[fcnt].type = ft;
            ftmp[fcnt].offset = 0u;
            fcnt++;
            if (!wit_consume_char(p, ',')) { break; }
        }
        if (!wit_expect_char(p, '}', "wit: expected '}' closing record")) { return false; }
        ZeusWitType *rt = wit_new_type(p, WIT_TY_RECORD);
        if (rt == NULL) { return false; }
        rt->name = name;
        rt->field_count = fcnt;
        if (fcnt > 0u) {
            rt->fields = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusWitField, fcnt);
            if (rt->fields == NULL) { wit_err(p, "wit: out of memory"); return false; }
            memcpy(rt->fields, ftmp, (size_t)fcnt * sizeof(ZeusWitField));
        }
        return wit_register_type(p, rt);
    }

    if (wit_match_kw(p, "enum") || wit_match_kw(p, "flags")) {
        /* Determine which keyword matched by checking p->src just before */
        bool is_flags = (p->pos >= 5u && memcmp(p->src + p->pos - 5u, "flags", 5u) == 0);
        const char *name = wit_parse_ident(p);
        if (name == NULL || !wit_expect_char(p, '{', "wit: expected '{' after enum/flags name")) {
            return false;
        }
        const char *ctmp[WIT_MAX_FIELDS];
        uint32_t ccnt = 0u;
        while (!p->failed && !wit_peek_char(p, '}')) {
            if (ccnt >= WIT_MAX_FIELDS) { wit_err(p, "wit: too many enum/flags cases"); return false; }
            const char *cn = wit_parse_ident(p);
            if (cn == NULL) { return false; }
            ctmp[ccnt++] = cn;
            if (!wit_consume_char(p, ',')) { break; }
        }
        if (!wit_expect_char(p, '}', "wit: expected '}' closing enum/flags")) { return false; }
        if (ccnt == 0u) { wit_err(p, "wit: enum/flags must have at least one case"); return false; }
        ZeusWitType *et = wit_new_type(p, is_flags ? WIT_TY_FLAGS : WIT_TY_ENUM);
        if (et == NULL) { return false; }
        et->name = name;
        et->case_count = ccnt;
        et->cases = ZEUS_ARENA_NEW_ARRAY(p->arena, const char *, ccnt);
        if (et->cases == NULL) { wit_err(p, "wit: out of memory"); return false; }
        memcpy(et->cases, ctmp, (size_t)ccnt * sizeof(const char *));
        return wit_register_type(p, et);
    }

    if (wit_match_kw(p, "type")) {
        const char *name = wit_parse_ident(p);
        if (name == NULL || !wit_expect_char(p, '=', "wit: expected '=' in type alias")) {
            return false;
        }
        const ZeusWitType *target = wit_parse_type(p);
        if (target == NULL || !wit_expect_char(p, ';', "wit: expected ';' after type alias")) {
            return false;
        }
        ZeusWitType *at = wit_new_type(p, WIT_TY_ALIAS);
        if (at == NULL) { return false; }
        at->name = name;
        at->elem = target;
        return wit_register_type(p, at);
    }
    return false;
}

static bool wit_parse_func_sig(WitParser *p, const char *fname, const char *iface_name,
                               bool is_export, ZeusWitFunc *out) {
    memset(out, 0, sizeof(*out));
    out->name = fname;
    out->iface_name = iface_name;
    out->is_export = is_export;

    if (!wit_match_kw(p, "func")) {
        wit_err(p, "wit: expected 'func'");
        return false;
    }
    if (!wit_expect_char(p, '(', "wit: expected '(' after 'func'")) { return false; }

    ZeusWitParam ptmp[WIT_MAX_PARAMS];
    uint32_t pcnt = 0u;
    while (!p->failed && !wit_peek_char(p, ')')) {
        if (pcnt >= WIT_MAX_PARAMS) { wit_err(p, "wit: too many function parameters"); return false; }
        const char *pn = wit_parse_ident(p);
        if (pn == NULL || !wit_expect_char(p, ':', "wit: expected ':' after parameter name")) {
            return false;
        }
        const ZeusWitType *pt = wit_parse_type(p);
        if (pt == NULL) { return false; }
        ptmp[pcnt].name = pn;
        ptmp[pcnt].type = pt;
        pcnt++;
        if (!wit_consume_char(p, ',')) { break; }
    }
    if (!wit_expect_char(p, ')', "wit: expected ')' after parameters")) { return false; }

    if (wit_consume_arrow(p)) {
        if (wit_consume_char(p, '(')) {
            if (!wit_expect_char(p, ')', "wit: multi-value tuple returns unsupported in minimal WIT")) {
                return false;
            }
            out->result = NULL;
        } else {
            out->result = wit_parse_type(p);
            if (p->failed) { return false; }
        }
    }
    if (!wit_expect_char(p, ';', "wit: expected ';' after function signature")) { return false; }

    out->param_count = pcnt;
    if (pcnt > 0u) {
        out->params = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusWitParam, pcnt);
        if (out->params == NULL) { wit_err(p, "wit: out of memory"); return false; }
        memcpy(out->params, ptmp, (size_t)pcnt * sizeof(ZeusWitParam));
    }
    return true;
}

static bool wit_parse_iface_body(WitParser *p, const char *iface_name, bool is_export,
                                 ZeusWitIface *out) {
    memset(out, 0, sizeof(*out));
    out->name = iface_name;
    out->is_export = is_export;

    if (!wit_expect_char(p, '{', "wit: expected '{' opening interface")) { return false; }
    ZeusWitFunc ftmp[WIT_MAX_FUNCS];
    uint32_t fcnt = 0u;
    while (!p->failed && !wit_peek_char(p, '}')) {
        if (wit_peek_char(p, 'r') || wit_peek_char(p, 'e') ||
            wit_peek_char(p, 'f') || wit_peek_char(p, 't')) {
            size_t save = p->pos;
            uint32_t sline = p->line;
            if (wit_parse_type_decl(p)) { continue; }
            if (p->failed) { return false; }
            p->pos = save;
            p->line = sline;
        }
        if (fcnt >= WIT_MAX_FUNCS) { wit_err(p, "wit: too many interface functions"); return false; }
        const char *fn = wit_parse_ident(p);
        if (fn == NULL || !wit_expect_char(p, ':', "wit: expected ':' after interface item")) {
            return false;
        }
        if (!wit_parse_func_sig(p, fn, iface_name, is_export, &ftmp[fcnt])) { return false; }
        fcnt++;
    }
    if (!wit_expect_char(p, '}', "wit: expected '}' closing interface")) { return false; }
    out->func_count = fcnt;
    if (fcnt > 0u) {
        out->funcs = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusWitFunc, fcnt);
        if (out->funcs == NULL) { wit_err(p, "wit: out of memory"); return false; }
        memcpy(out->funcs, ftmp, (size_t)fcnt * sizeof(ZeusWitFunc));
    }
    return true;
}

static bool wit_parse_world(WitParser *p) {
    const char *wname = wit_parse_ident(p);
    if (wname == NULL || !wit_expect_char(p, '{', "wit: expected '{' opening world")) {
        return false;
    }
    p->doc->world_name = wname;
    while (!p->failed && !wit_peek_char(p, '}')) {
        if (wit_match_kw(p, "import") || wit_match_kw(p, "export")) {
            bool is_exp = (p->pos >= 6u && memcmp(p->src + p->pos - 6u, "export", 6u) == 0);
            const char *iname = wit_parse_ident(p);
            if (iname == NULL) { return false; }
            if (wit_consume_char(p, ':')) {
                if (wit_match_kw(p, "interface")) {
                    if (p->doc->iface_count >= WIT_MAX_IFACES) {
                        wit_err(p, "wit: too many interfaces");
                        return false;
                    }
                    if (!wit_parse_iface_body(p, iname, is_exp,
                                              &p->ifaces_arr[p->doc->iface_count])) {
                        return false;
                    }
                    p->doc->iface_count++;
                } else {
                    if (p->doc->world_func_count >= WIT_MAX_FUNCS) {
                        wit_err(p, "wit: too many world functions");
                        return false;
                    }
                    if (!wit_parse_func_sig(p, iname, NULL, is_exp,
                                            &p->world_funcs_arr[p->doc->world_func_count])) {
                        return false;
                    }
                    p->doc->world_func_count++;
                }
            } else {
                /* `export iface-name;` referencing a top-level interface declared earlier in this doc */
                if (!wit_expect_char(p, ';', "wit: expected ';' after interface import/export")) {
                    return false;
                }
                bool found = false;
                for (uint32_t i = 0u; i < p->doc->iface_count; i++) {
                    if (strcmp(p->ifaces_arr[i].name, iname) == 0) {
                        p->ifaces_arr[i].is_export = is_exp;
                        for (uint32_t j = 0u; j < p->ifaces_arr[i].func_count; j++) {
                            p->ifaces_arr[i].funcs[j].is_export = is_exp;
                        }
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    wit_err(p, "wit: unknown interface referenced in world");
                    return false;
                }
            }
            continue;
        }
        if (wit_parse_type_decl(p)) { continue; }
        if (!p->failed) { wit_err(p, "wit: unexpected token inside world"); }
        return false;
    }
    return wit_expect_char(p, '}', "wit: expected '}' closing world");
}

bool zeus_wit_parse(ZeusArena *arena, const char *filename, const char *src, size_t len,
                   ZeusWitDoc *out, ZeusDiagList *diags) {
    if (arena == NULL || src == NULL || out == NULL) { return false; }
    memset(out, 0, sizeof(*out));
    WitParser *p = (WitParser *)calloc(1u, sizeof(WitParser));
    if (p == NULL) { return false; }
    p->arena = arena;
    p->diags = diags;
    p->filename = filename;
    p->src = src;
    p->len = len;
    p->line = 1u;
    p->doc = out;

    while (!p->failed) {
        wit_skip_ws(p);
        if (p->failed || p->pos >= p->len) { break; }

        if (wit_match_kw(p, "package")) {
            out->package_ns = wit_parse_ident(p);
            if (out->package_ns == NULL ||
                !wit_expect_char(p, ':', "wit: expected ':' in package declaration")) { break; }
            out->package_name = wit_parse_ident(p);
            if (out->package_name == NULL) { break; }
            if (wit_consume_char(p, '@')) {
                out->package_ver = wit_parse_version(p);
                if (out->package_ver == NULL) { break; }
            }
            if (!wit_expect_char(p, ';', "wit: expected ';' after package declaration")) { break; }
        } else if (wit_match_kw(p, "interface")) {
            const char *iname = wit_parse_ident(p);
            if (iname == NULL) { break; }
            if (out->iface_count >= WIT_MAX_IFACES) { wit_err(p, "wit: too many interfaces"); break; }
            if (!wit_parse_iface_body(p, iname, true, &p->ifaces_arr[out->iface_count])) { break; }
            out->iface_count++;
        } else if (wit_match_kw(p, "world")) {
            if (!wit_parse_world(p)) { break; }
        } else {
            wit_err(p, "wit: expected 'package', 'interface', or 'world'");
            break;
        }
    }

    bool ok = !p->failed;
    if (ok) {
        if (out->named_type_count > 0u) {
            out->named_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusWitType *, out->named_type_count);
            if (out->named_types == NULL) { ok = false; }
            else { memcpy(out->named_types, p->named_types_arr, (size_t)out->named_type_count * sizeof(ZeusWitType *)); }
        }
        if (ok && out->world_func_count > 0u) {
            out->world_funcs = ZEUS_ARENA_NEW_ARRAY(arena, ZeusWitFunc, out->world_func_count);
            if (out->world_funcs == NULL) { ok = false; }
            else { memcpy(out->world_funcs, p->world_funcs_arr, (size_t)out->world_func_count * sizeof(ZeusWitFunc)); }
        }
        if (ok && out->iface_count > 0u) {
            out->ifaces = ZEUS_ARENA_NEW_ARRAY(arena, ZeusWitIface, out->iface_count);
            if (out->ifaces == NULL) { ok = false; }
            else { memcpy(out->ifaces, p->ifaces_arr, (size_t)out->iface_count * sizeof(ZeusWitIface)); }
        }
    }
    free(p);
    return ok;
}

/* =========================================================================
 * Canonical ABI Layout Calculator (Exact Spec Alignment & Flat Types)
 * ========================================================================= */

static bool wit_layout_rec(const ZeusWitType *ty, ZeusWitLayout *out, uint32_t depth) {
    memset(out, 0, sizeof(*out));
    if (ty == NULL || ty->kind == WIT_TY_VOID) {
        out->align = 1u;
        return true;
    }
    if (depth > WIT_MAX_DEPTH) { return false; }

    switch (ty->kind) {
        case WIT_TY_ALIAS:
            return wit_layout_rec(ty->elem, out, depth + 1u);
        case WIT_TY_BOOL:
        case WIT_TY_U8:
        case WIT_TY_S8:
            out->size = 1u; out->align = 1u;
            out->flat_count = 1u; out->flat_types[0] = 0x7fu; /* i32 */
            return true;
        case WIT_TY_U16:
        case WIT_TY_S16:
            out->size = 2u; out->align = 2u;
            out->flat_count = 1u; out->flat_types[0] = 0x7fu;
            return true;
        case WIT_TY_U32:
        case WIT_TY_S32:
        case WIT_TY_CHAR:
            out->size = 4u; out->align = 4u;
            out->flat_count = 1u; out->flat_types[0] = 0x7fu;
            return true;
        case WIT_TY_U64:
        case WIT_TY_S64:
            out->size = 8u; out->align = 8u;
            out->flat_count = 1u; out->flat_types[0] = 0x7eu; /* i64 */
            return true;
        case WIT_TY_F32:
            out->size = 4u; out->align = 4u;
            out->flat_count = 1u; out->flat_types[0] = 0x7du; /* f32 */
            return true;
        case WIT_TY_F64:
            out->size = 8u; out->align = 8u;
            out->flat_count = 1u; out->flat_types[0] = 0x7cu; /* f64 */
            return true;
        case WIT_TY_STRING:
        case WIT_TY_LIST:
            out->size = 8u; out->align = 4u;
            out->flat_count = 2u;
            out->flat_types[0] = 0x7fu; /* ptr */
            out->flat_types[1] = 0x7fu; /* len */
            out->needs_memory = true;
            out->needs_realloc = true;
            return true;
        case WIT_TY_ENUM: {
            uint32_t sz = (ty->case_count <= 256u) ? 1u : ((ty->case_count <= 65536u) ? 2u : 4u);
            out->size = sz; out->align = sz;
            out->flat_count = 1u; out->flat_types[0] = 0x7fu;
            return true;
        }
        case WIT_TY_FLAGS: {
            if (ty->case_count == 0u) {
                out->size = 0u; out->align = 1u;
                out->flat_count = 0u;
                return true;
            }
            if (ty->case_count <= 32u) {
                uint32_t sz = (ty->case_count <= 8u) ? 1u : ((ty->case_count <= 16u) ? 2u : 4u);
                out->size = sz; out->align = sz;
                out->flat_count = 1u; out->flat_types[0] = 0x7fu;
                return true;
            }
            uint32_t nwords = (ty->case_count + 31u) / 32u;
            if ((uint64_t)nwords * 4u > UINT32_MAX) { return false; }
            out->size = nwords * 4u;
            out->align = 4u;
            if (nwords <= 16u) {
                out->flat_count = nwords;
                for (uint32_t i = 0u; i < nwords; i++) {
                    out->flat_types[i] = 0x7fu;
                }
            } else {
                out->flat_count = 17u; /* spills to memory */
            }
            return true;
        }
        case WIT_TY_OPTION: {
            ZeusWitLayout el;
            if (!wit_layout_rec(ty->elem, &el, depth + 1u)) { return false; }
            uint32_t al = el.align > 1u ? el.align : 1u;
            uint64_t off = 0u, end = 0u, tot = 0u;
            if (!zeus_align_up_u64(1u, al, &off) || !zeus_add_u64(off, el.size, &end) ||
                !zeus_align_up_u64(end, al, &tot) || tot > UINT32_MAX) {
                return false;
            }
            out->size = (uint32_t)tot;
            out->align = al;
            out->needs_memory = el.needs_memory;
            out->needs_realloc = el.needs_realloc;
            if (1u + el.flat_count <= 16u) {
                out->flat_types[0] = 0x7fu;
                for (uint32_t i = 0u; i < el.flat_count; i++) {
                    out->flat_types[1u + i] = el.flat_types[i];
                }
                out->flat_count = 1u + el.flat_count;
            } else {
                out->flat_count = 17u; /* spills to memory */
            }
            return true;
        }
        case WIT_TY_RESULT: {
            ZeusWitLayout okl, errl;
            memset(&okl, 0, sizeof(okl));
            memset(&errl, 0, sizeof(errl));
            okl.align = 1u; errl.align = 1u;
            if (ty->elem != NULL && !wit_layout_rec(ty->elem, &okl, depth + 1u)) { return false; }
            if (ty->err != NULL && !wit_layout_rec(ty->err, &errl, depth + 1u)) { return false; }
            uint32_t al = okl.align > errl.align ? okl.align : errl.align;
            uint32_t psz = okl.size > errl.size ? okl.size : errl.size;
            uint64_t off = 0u, end = 0u, tot = 0u;
            if (psz == 0u) {
                tot = 1u;
            } else if (!zeus_align_up_u64(1u, al, &off) || !zeus_add_u64(off, psz, &end) ||
                       !zeus_align_up_u64(end, al, &tot) || tot > UINT32_MAX) {
                return false;
            }
            out->size = (uint32_t)tot;
            out->align = al;
            out->needs_memory = okl.needs_memory || errl.needs_memory;
            out->needs_realloc = okl.needs_realloc || errl.needs_realloc;
            uint32_t max_fc = okl.flat_count > errl.flat_count ? okl.flat_count : errl.flat_count;
            if (1u + max_fc <= 16u) {
                out->flat_types[0] = 0x7fu;
                for (uint32_t i = 0u; i < max_fc; i++) {
                    uint8_t a = i < okl.flat_count ? okl.flat_types[i] : 0u;
                    uint8_t b = i < errl.flat_count ? errl.flat_types[i] : 0u;
                    if (a == 0u) { out->flat_types[1u + i] = b; }
                    else if (b == 0u || a == b) { out->flat_types[1u + i] = a; }
                    else if ((a == 0x7fu && b == 0x7du) || (a == 0x7du && b == 0x7fu)) {
                        out->flat_types[1u + i] = 0x7fu;
                    } else {
                        out->flat_types[1u + i] = 0x7eu;
                    }
                }
                out->flat_count = 1u + max_fc;
            } else {
                out->flat_count = 17u;
            }
            return true;
        }
        case WIT_TY_RECORD: {
            uint64_t cur = 0u;
            uint32_t max_al = 1u;
            uint32_t fc = 0u;
            for (uint32_t i = 0u; i < ty->field_count; i++) {
                ZeusWitLayout fl;
                if (!wit_layout_rec(ty->fields[i].type, &fl, depth + 1u)) { return false; }
                if (fl.align > max_al) { max_al = fl.align; }
                if (!zeus_align_up_u64(cur, fl.align, &cur) || cur > UINT32_MAX) { return false; }
                ty->fields[i].offset = (uint32_t)cur;
                if (!zeus_add_u64(cur, fl.size, &cur) || cur > UINT32_MAX) { return false; }
                out->needs_memory = out->needs_memory || fl.needs_memory;
                out->needs_realloc = out->needs_realloc || fl.needs_realloc;
                if (fc + fl.flat_count <= 16u) {
                    for (uint32_t k = 0u; k < fl.flat_count; k++) {
                        out->flat_types[fc++] = fl.flat_types[k];
                    }
                } else {
                    fc = 17u;
                }
            }
            uint64_t tot = 0u;
            if (!zeus_align_up_u64(cur, max_al, &tot) || tot > UINT32_MAX) { return false; }
            out->size = (uint32_t)tot;
            out->align = max_al;
            out->flat_count = fc;
            return true;
        }
        default:
            return false;
    }
}

bool zeus_wit_type_layout(const ZeusWitType *ty, ZeusWitLayout *out) {
    return wit_layout_rec(ty, out, 0u);
}

/* =========================================================================
 * C11 / Safe C Guest Header Generator (`zeus wit-bindgen`)
 * ========================================================================= */

static void emit_c_ident(ZeusBuf *out, const char *wit_name) {
    if (wit_name == NULL) { return; }
    for (const char *p = wit_name; *p != '\0'; p++) {
        char c = (*p == '-') ? '_' : *p;
        (void)zeus_buf_push_u8(out, (uint8_t)c);
    }
}

static void emit_c_type_name(ZeusBuf *out, const ZeusWitType *ty) {
    if (ty == NULL || ty->kind == WIT_TY_VOID) {
        (void)zeus_buf_push_str(out, "void");
        return;
    }
    switch (ty->kind) {
        case WIT_TY_ALIAS:
            if (ty->name != NULL) { emit_c_ident(out, ty->name); (void)zeus_buf_push_str(out, "_t"); }
            else { emit_c_type_name(out, ty->elem); }
            break;
        case WIT_TY_BOOL:   (void)zeus_buf_push_str(out, "bool"); break;
        case WIT_TY_U8:     (void)zeus_buf_push_str(out, "uint8_t"); break;
        case WIT_TY_U16:    (void)zeus_buf_push_str(out, "uint16_t"); break;
        case WIT_TY_U32:    (void)zeus_buf_push_str(out, "uint32_t"); break;
        case WIT_TY_U64:    (void)zeus_buf_push_str(out, "uint64_t"); break;
        case WIT_TY_S8:     (void)zeus_buf_push_str(out, "int8_t"); break;
        case WIT_TY_S16:    (void)zeus_buf_push_str(out, "int16_t"); break;
        case WIT_TY_S32:    (void)zeus_buf_push_str(out, "int32_t"); break;
        case WIT_TY_S64:    (void)zeus_buf_push_str(out, "int64_t"); break;
        case WIT_TY_F32:    (void)zeus_buf_push_str(out, "float"); break;
        case WIT_TY_F64:    (void)zeus_buf_push_str(out, "double"); break;
        case WIT_TY_CHAR:   (void)zeus_buf_push_str(out, "uint32_t"); break;
        case WIT_TY_STRING: (void)zeus_buf_push_str(out, "zeus_wit_string_t"); break;
        case WIT_TY_LIST:   (void)zeus_buf_push_str(out, "zeus_wit_list_t"); break;
        case WIT_TY_RECORD:
        case WIT_TY_ENUM:
        case WIT_TY_FLAGS:
            emit_c_ident(out, ty->name);
            (void)zeus_buf_push_str(out, "_t");
            break;
        case WIT_TY_OPTION:
        case WIT_TY_RESULT:
            (void)zeus_buf_push_str(out, "void *");
            break;
        default:
            (void)zeus_buf_push_str(out, "uint32_t");
            break;
    }
}

static void emit_flat_c_type(ZeusBuf *out, uint8_t wasm_vt) {
    switch (wasm_vt) {
        case 0x7fu: (void)zeus_buf_push_str(out, "uint32_t"); break;
        case 0x7eu: (void)zeus_buf_push_str(out, "uint64_t"); break;
        case 0x7du: (void)zeus_buf_push_str(out, "float"); break;
        case 0x7cu: (void)zeus_buf_push_str(out, "double"); break;
        default:    (void)zeus_buf_push_str(out, "uint32_t"); break;
    }
}

static void emit_c_func_decl(ZeusBuf *out, const ZeusWitDoc *doc, const ZeusWitFunc *fn) {
    /* Compute Canonical ABI lowered signature:
     * - params: flattened if total flat params <= 16, else single pointer `const void *params_ptr`
     * - result: scalar direct return if flat_count <= 1, else out-pointer `void *retptr` as last param! */
    ZeusWitLayout res_lay;
    memset(&res_lay, 0, sizeof(res_lay));
    bool has_res = (fn->result != NULL && fn->result->kind != WIT_TY_VOID);
    if (has_res) { (void)zeus_wit_type_layout(fn->result, &res_lay); }
    bool indirect_ret = has_res && (res_lay.flat_count > 1u);

    char sym_buf[512];
    if (fn->iface_name != NULL && doc->package_ns != NULL && doc->package_name != NULL) {
        if (doc->package_ver != NULL) {
            (void)snprintf(sym_buf, sizeof(sym_buf), "%s:%s/%s@%s#%s",
                           doc->package_ns, doc->package_name, fn->iface_name,
                           doc->package_ver, fn->name);
        } else {
            (void)snprintf(sym_buf, sizeof(sym_buf), "%s:%s/%s#%s",
                           doc->package_ns, doc->package_name, fn->iface_name, fn->name);
        }
    } else if (fn->iface_name != NULL) {
        (void)snprintf(sym_buf, sizeof(sym_buf), "%s#%s", fn->iface_name, fn->name);
    } else {
        (void)snprintf(sym_buf, sizeof(sym_buf), "%s", fn->name);
    }

    if (fn->is_export) {
        (void)zeus_buf_push_str(out, "__attribute__((export_name(\"");
        (void)zeus_buf_push_str(out, sym_buf);
        (void)zeus_buf_push_str(out, "\")))\n");
    } else {
        const char *imod = (fn->iface_name != NULL) ? fn->iface_name : "$root";
        (void)zeus_buf_push_str(out, "extern ");
        (void)zeus_buf_push_str(out, "__attribute__((import_module(\"");
        (void)zeus_buf_push_str(out, imod);
        (void)zeus_buf_push_str(out, "\"), import_name(\"");
        (void)zeus_buf_push_str(out, fn->name);
        (void)zeus_buf_push_str(out, "\")))\n");
    }

    if (!has_res || (indirect_ret && !fn->is_export)) {
        (void)zeus_buf_push_str(out, "void ");
    } else if (indirect_ret && fn->is_export) {
        if (fn->result->kind == WIT_TY_STRING) {
            (void)zeus_buf_push_str(out, "const zeus_wit_string_t *");
        } else if (fn->result->kind == WIT_TY_LIST) {
            (void)zeus_buf_push_str(out, "const zeus_wit_list_t *");
        } else if (fn->result->kind == WIT_TY_RECORD || fn->result->kind == WIT_TY_FLAGS) {
            (void)zeus_buf_push_str(out, "const ");
            emit_c_ident(out, fn->result->name);
            (void)zeus_buf_push_str(out, "_t *");
        } else {
            (void)zeus_buf_push_str(out, "const void *");
        }
    } else {
        emit_c_type_name(out, fn->result);
        (void)zeus_buf_push_u8(out, ' ');
    }

    if (fn->iface_name != NULL) {
        emit_c_ident(out, fn->iface_name);
        (void)zeus_buf_push_u8(out, '_');
    }
    emit_c_ident(out, fn->name);
    (void)zeus_buf_push_u8(out, '(');

    uint32_t total_flat_params = 0u;
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        ZeusWitLayout pl;
        memset(&pl, 0, sizeof(pl));
        if (zeus_wit_type_layout(fn->params[i].type, &pl)) {
            if (pl.flat_count > 16u || total_flat_params > 16u - pl.flat_count) {
                total_flat_params = 17u;
            } else {
                total_flat_params += pl.flat_count;
            }
        }
    }

    uint32_t emitted = 0u;
    if (total_flat_params > 16u) {
        (void)zeus_buf_push_str(out, "const void *params_ptr");
        emitted = 1u;
    } else {
        for (uint32_t i = 0u; i < fn->param_count; i++) {
            ZeusWitLayout pl;
            memset(&pl, 0, sizeof(pl));
            (void)zeus_wit_type_layout(fn->params[i].type, &pl);
            if (pl.flat_count == 1u) {
                if (emitted++ > 0u) { (void)zeus_buf_push_str(out, ", "); }
                emit_c_type_name(out, fn->params[i].type);
                (void)zeus_buf_push_u8(out, ' ');
                emit_c_ident(out, fn->params[i].name);
            } else if (fn->params[i].type->kind == WIT_TY_STRING ||
                       fn->params[i].type->kind == WIT_TY_LIST) {
                if (emitted++ > 0u) { (void)zeus_buf_push_str(out, ", "); }
                (void)zeus_buf_push_str(out, "const void *");
                emit_c_ident(out, fn->params[i].name);
                (void)zeus_buf_push_str(out, "_ptr, uint32_t ");
                emit_c_ident(out, fn->params[i].name);
                (void)zeus_buf_push_str(out, "_len");
            } else {
                for (uint32_t k = 0u; k < pl.flat_count; k++) {
                    if (emitted++ > 0u) { (void)zeus_buf_push_str(out, ", "); }
                    emit_flat_c_type(out, pl.flat_types[k]);
                    (void)zeus_buf_push_u8(out, ' ');
                    emit_c_ident(out, fn->params[i].name);
                    char suf[16];
                    (void)snprintf(suf, sizeof(suf), "_%u", k);
                    (void)zeus_buf_push_str(out, suf);
                }
            }
        }
    }
    if (indirect_ret && !fn->is_export) {
        if (emitted++ > 0u) { (void)zeus_buf_push_str(out, ", "); }
        if (fn->result->kind == WIT_TY_STRING) {
            (void)zeus_buf_push_str(out, "zeus_wit_string_t *ret_out");
        } else if (fn->result->kind == WIT_TY_LIST) {
            (void)zeus_buf_push_str(out, "zeus_wit_list_t *ret_out");
        } else if (fn->result->kind == WIT_TY_RECORD || fn->result->kind == WIT_TY_FLAGS) {
            emit_c_ident(out, fn->result->name);
            (void)zeus_buf_push_str(out, "_t *ret_out");
        } else {
            (void)zeus_buf_push_str(out, "void *ret_out");
        }
    }
    if (emitted == 0u) {
        (void)zeus_buf_push_str(out, "void");
    }
    (void)zeus_buf_push_str(out, ");\n\n");
}

bool zeus_wit_emit_c_header(const ZeusWitDoc *doc, ZeusBuf *out, ZeusDiagList *diags) {
    (void)diags;
    if (doc == NULL || out == NULL) { return false; }

    (void)zeus_buf_push_str(out, "/* Auto-generated by `zeus wit-bindgen` — strict ISO C11 / Safe C */\n");
    (void)zeus_buf_push_str(out, "#ifndef ZEUS_WIT_BINDINGS_H\n#define ZEUS_WIT_BINDINGS_H\n\n");
    (void)zeus_buf_push_str(out, "#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n\n");
    (void)zeus_buf_push_str(out,
        "typedef struct zeus_wit_string_t {\n"
        "    const char *ptr;\n"
        "    uint32_t len;\n"
        "} zeus_wit_string_t;\n\n"
        "typedef struct zeus_wit_list_t {\n"
        "    void *ptr;\n"
        "    uint32_t len;\n"
        "} zeus_wit_list_t;\n\n"
        "extern void *cabi_realloc(void *old_ptr, size_t old_size, size_t align, size_t new_size);\n\n");

    for (uint32_t i = 0u; i < doc->named_type_count; i++) {
        const ZeusWitType *t = doc->named_types[i];
        if (t->kind == WIT_TY_RECORD) {
            (void)zeus_buf_push_str(out, "typedef struct ");
            emit_c_ident(out, t->name);
            (void)zeus_buf_push_str(out, "_t {\n");
            for (uint32_t f = 0u; f < t->field_count; f++) {
                (void)zeus_buf_push_str(out, "    ");
                emit_c_type_name(out, t->fields[f].type);
                (void)zeus_buf_push_u8(out, ' ');
                emit_c_ident(out, t->fields[f].name);
                (void)zeus_buf_push_str(out, ";\n");
            }
            (void)zeus_buf_push_str(out, "} ");
            emit_c_ident(out, t->name);
            (void)zeus_buf_push_str(out, "_t;\n\n");
        } else if (t->kind == WIT_TY_ENUM) {
            const char *base = (t->case_count <= 256u) ? "uint8_t" : "uint32_t";
            (void)zeus_buf_push_str(out, "typedef ");
            (void)zeus_buf_push_str(out, base);
            (void)zeus_buf_push_u8(out, ' ');
            emit_c_ident(out, t->name);
            (void)zeus_buf_push_str(out, "_t;\nenum {\n");
            for (uint32_t c = 0u; c < t->case_count; c++) {
                (void)zeus_buf_push_str(out, "    ");
                emit_c_ident(out, t->name);
                (void)zeus_buf_push_u8(out, '_');
                emit_c_ident(out, t->cases[c]);
                char nbuf[32];
                (void)snprintf(nbuf, sizeof(nbuf), " = %u%s\n", c, (c + 1u < t->case_count) ? "," : "");
                (void)zeus_buf_push_str(out, nbuf);
            }
            (void)zeus_buf_push_str(out, "};\n\n");
        } else if (t->kind == WIT_TY_FLAGS) {
            if (t->case_count <= 32u) {
                const char *base = (t->case_count <= 8u) ? "uint8_t"
                                 : ((t->case_count <= 16u) ? "uint16_t" : "uint32_t");
                (void)zeus_buf_push_str(out, "typedef ");
                (void)zeus_buf_push_str(out, base);
                (void)zeus_buf_push_u8(out, ' ');
                emit_c_ident(out, t->name);
                (void)zeus_buf_push_str(out, "_t;\n");
                for (uint32_t c = 0u; c < t->case_count; c++) {
                    (void)zeus_buf_push_str(out, "#define ");
                    emit_c_ident(out, t->name);
                    (void)zeus_buf_push_u8(out, '_');
                    emit_c_ident(out, t->cases[c]);
                    char nbuf[32];
                    (void)snprintf(nbuf, sizeof(nbuf), " (1u << %u)\n", c);
                    (void)zeus_buf_push_str(out, nbuf);
                }
            } else {
                uint32_t nwords = (t->case_count + 31u) / 32u;
                char wbuf[64];
                (void)zeus_buf_push_str(out, "typedef struct ");
                emit_c_ident(out, t->name);
                (void)snprintf(wbuf, sizeof(wbuf), "_t {\n    uint32_t words[%u];\n} ", nwords);
                (void)zeus_buf_push_str(out, wbuf);
                emit_c_ident(out, t->name);
                (void)zeus_buf_push_str(out, "_t;\n");
                for (uint32_t c = 0u; c < t->case_count; c++) {
                    (void)zeus_buf_push_str(out, "#define ");
                    emit_c_ident(out, t->name);
                    (void)zeus_buf_push_u8(out, '_');
                    emit_c_ident(out, t->cases[c]);
                    (void)snprintf(wbuf, sizeof(wbuf), "_WORD (%uu)\n", c / 32u);
                    (void)zeus_buf_push_str(out, wbuf);
                    (void)zeus_buf_push_str(out, "#define ");
                    emit_c_ident(out, t->name);
                    (void)zeus_buf_push_u8(out, '_');
                    emit_c_ident(out, t->cases[c]);
                    (void)snprintf(wbuf, sizeof(wbuf), "_BIT (1u << %u)\n", c % 32u);
                    (void)zeus_buf_push_str(out, wbuf);
                }
            }
            (void)zeus_buf_push_u8(out, '\n');
        } else if (t->kind == WIT_TY_ALIAS) {
            (void)zeus_buf_push_str(out, "typedef ");
            emit_c_type_name(out, t->elem);
            (void)zeus_buf_push_u8(out, ' ');
            emit_c_ident(out, t->name);
            (void)zeus_buf_push_str(out, "_t;\n\n");
        }
    }

    for (uint32_t i = 0u; i < doc->world_func_count; i++) {
        emit_c_func_decl(out, doc, &doc->world_funcs[i]);
    }
    for (uint32_t i = 0u; i < doc->iface_count; i++) {
        for (uint32_t j = 0u; j < doc->ifaces[i].func_count; j++) {
            emit_c_func_decl(out, doc, &doc->ifaces[i].funcs[j]);
        }
    }

    (void)zeus_buf_push_str(out, "#endif /* ZEUS_WIT_BINDINGS_H */\n");
    return true;
}
