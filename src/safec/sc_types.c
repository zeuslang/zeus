#include "safec/sc_internal.h"

#include <string.h>

ZeusSafeCPtrKind sc_type_ptr_kind(const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL) { return SC_PTR_DEFAULT; }
    return (ZeusSafeCPtrKind)ty->safec->ptr_kind;
}

ZeusSafeCNullability sc_type_nullability(const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL) { return SC_NULL_UNSPEC; }
    return (ZeusSafeCNullability)ty->safec->nullability;
}

ZeusSafeCBoundsKind sc_type_bounds_kind(const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL) { return SC_BND_DEFAULT; }
    return (ZeusSafeCBoundsKind)ty->safec->bounds_kind;
}

ZeusSafeCParamFlow sc_type_param_flow(const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL) { return SC_FLOW_NONE; }
    return (ZeusSafeCParamFlow)ty->safec->param_flow;
}

bool sc_type_is_nullable(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_PTR) { return false; }
    if (ty->safec == NULL) { return false; }
    if (ty->safec->nullability == SC_NULL_NULLABLE) { return true; }
    if (ty->safec->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
        ty->safec->bounds_kind == SC_BND_SIZED_BY_OR_NULL) {
        return true;
    }
    return false;
}

bool sc_type_is_owned_handle(const ZeusType *ty) {
    return ty != NULL && ty->safec != NULL && ty->safec->is_owned_handle;
}

bool sc_type_is_owned(const ZeusType *ty) {
    if (ty == NULL) { return false; }
    if (ty->kind == TY_PTR && sc_type_ptr_kind(ty) == SC_PTR_OWNED) { return true; }
    return sc_type_is_owned_handle(ty);
}

bool sc_type_is_null_terminated(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_PTR) { return false; }
    if (ty->safec != NULL) {
        if (ty->safec->is_null_terminated) { return true; }
        if (ty->safec->bounds_kind == SC_BND_TERMINATED_BY && ty->safec->terminated_val == 0) {
            return true;
        }
        if (ty->safec->bounds_kind != SC_BND_DEFAULT) {
            return false;
        }
    }
    /* Safe C default: unannotated `const char *` is __null_terminated */
    return ty->base != NULL && ty->base->kind == TY_CHAR && ty->base->is_const;
}

bool sc_type_contains_pointer(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed on deep types */
    if (ty->kind == TY_PTR) { return true; }
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) { return sc_type_contains_pointer(ty->base, depth + 1u); }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (sc_type_contains_pointer(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

bool sc_type_contains_owned(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed on deep types */
    if (sc_type_is_owned(ty)) { return true; }
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) { return sc_type_contains_owned(ty->base, depth + 1u); }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (sc_type_contains_owned(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

bool sc_type_contains_interface(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed on deep types */
    if (sc_type_is_interface(ty)) { return true; }
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) {
        return sc_type_contains_interface(ty->base, depth + 1u);
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (sc_type_contains_interface(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

bool sc_type_contains_atomic_or_lock(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed on deep types */
    if (ty->is_atomic || sc_type_is_capability(ty)) { return true; }
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) { return sc_type_contains_atomic_or_lock(ty->base, depth + 1u); }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (sc_type_contains_atomic_or_lock(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

bool sc_type_is_view(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_STRUCT) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->is_view) ||
           (c->safec != NULL && c->safec->is_view);
}

bool sc_type_is_interface(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_STRUCT) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->is_interface) ||
           (c->safec != NULL && c->safec->is_interface);
}

bool sc_type_is_private(const ZeusType *ty) {
    if (ty == NULL || (ty->kind != TY_STRUCT && ty->kind != TY_UNION)) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->is_private) ||
           (c->safec != NULL && c->safec->is_private);
}

static bool type_tag_is_os_mutex(const ZeusType *c) {
    if (c == NULL || (c->kind != TY_STRUCT && c->kind != TY_UNION && c->kind != TY_ENUM)) {
        return false;
    }
    if (c->tag.ptr != NULL) {
        const char *t = c->tag.ptr;
        if (strcmp(t, "_opaque_pthread_mutex_t") == 0 ||
            strcmp(t, "_opaque_pthread_rwlock_t") == 0 ||
            strcmp(t, "pthread_mutex_t") == 0 ||
            strcmp(t, "pthread_rwlock_t") == 0 ||
            strcmp(t, "__pthread_mutex_s") == 0 ||
            strcmp(t, "__pthread_rwlock_arch_t") == 0 ||
            strcmp(t, "os_unfair_lock_s") == 0 ||
            strcmp(t, "mtx_t") == 0) {
            return true;
        }
    }
    /* glibc pthread_mutex_t / pthread_rwlock_t are anonymous unions whose first field
     * is `struct __pthread_mutex_s __data` / `struct __pthread_rwlock_arch_t __data`. */
    if (c->kind == TY_UNION && c->fields != NULL && c->fields->type != NULL) {
        const ZeusType *fc = c->fields->type->canon != NULL
                                 ? c->fields->type->canon : c->fields->type;
        if ((fc->kind == TY_STRUCT || fc->kind == TY_UNION) && fc->tag.ptr != NULL &&
            (strcmp(fc->tag.ptr, "__pthread_mutex_s") == 0 ||
             strcmp(fc->tag.ptr, "__pthread_rwlock_arch_t") == 0)) {
            return true;
        }
    }
    return false;
}

bool sc_type_is_capability(const ZeusType *ty) {
    if (ty == NULL) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->is_capability) ||
           (c->safec != NULL && c->safec->is_capability) ||
           type_tag_is_os_mutex(c);
}

bool sc_type_is_no_padding(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_STRUCT) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->is_no_padding) ||
           (c->safec != NULL && c->safec->is_no_padding);
}

bool sc_type_is_must_init(const ZeusType *ty) {
    if (ty == NULL) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->is_must_init) ||
           (c->safec != NULL && c->safec->is_must_init);
}

bool sc_type_is_tagged_union(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_UNION) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    return (ty->safec != NULL && ty->safec->tagged_by_field.ptr != NULL) ||
           (c->safec != NULL && c->safec->tagged_by_field.ptr != NULL);
}

bool sc_type_has_fam(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_STRUCT) { return false; }
    const ZeusField *last = NULL;
    for (const ZeusField *f = ty->fields; f != NULL; f = f->next) { last = f; }
    return last != NULL && last->type != NULL && last->type->kind == TY_ARRAY &&
           last->type->is_incomplete;
}

bool sc_func_is_system_or_legacy(const ZeusFunc *fn) {
    if (fn == NULL) { return true; }
    return (fn->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u;
}

bool sc_global_is_system_or_legacy(const ZeusGlobal *g) {
    if (g == NULL) { return true; }
    return (g->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u;
}

bool sc_libc_returns_nullable(const char *name) {
    if (name == NULL) { return false; }
    static const char *const k_nullable[] = {
        "malloc", "calloc", "realloc", "aligned_alloc", "strdup", "strndup",
        "fopen", "freopen", "fdopen", "popen", "tmpfile", "opendir", "fdopendir", "readdir",
        "getenv", "strchr", "strrchr", "strstr", "strpbrk", "memchr", "bsearch",
        "fgets", "getcwd", "realpath", "dlsym", "dlopen"
    };
    for (size_t i = 0u; i < sizeof(k_nullable) / sizeof(k_nullable[0]); i++) {
        if (strcmp(name, k_nullable[i]) == 0) { return true; }
    }
    return false;
}

const char *sc_libc_dealloc_family(const char *name) {
    if (name == NULL) { return NULL; }
    if (strcmp(name, "malloc") == 0 || strcmp(name, "calloc") == 0 ||
        strcmp(name, "realloc") == 0 || strcmp(name, "aligned_alloc") == 0 ||
        strcmp(name, "strdup") == 0 || strcmp(name, "strndup") == 0) {
        return "free";
    }
    if (strcmp(name, "fopen") == 0 || strcmp(name, "freopen") == 0 ||
        strcmp(name, "fdopen") == 0 || strcmp(name, "tmpfile") == 0) {
        return "fclose";
    }
    if (strcmp(name, "popen") == 0) { return "pclose"; }
    if (strcmp(name, "opendir") == 0 || strcmp(name, "fdopendir") == 0) { return "closedir"; }
    return NULL;
}

bool sc_libc_is_allocator(const char *name) {
    return sc_libc_dealloc_family(name) != NULL;
}

bool sc_libc_is_pure(const char *name) {
    if (name == NULL) { return false; }
    if ((strncmp(name, "__builtin_zeus_v", 16u) == 0 &&
         strcmp(name, "__builtin_zeus_vstore") != 0) ||
        strncmp(name, "__builtin_arm_crc32", 19u) == 0 ||
        strncmp(name, "__builtin_aarch64_crc32", 23u) == 0) {
        return true;
    }
    static const char *const k_pure[] = {
        "abs", "labs", "llabs", "div", "ldiv", "lldiv", "imaxabs", "imaxdiv",
        "isalpha", "isalnum", "isblank", "iscntrl", "isdigit", "isgraph",
        "islower", "isprint", "ispunct", "isspace", "isupper", "isxdigit",
        "tolower", "toupper", "isascii", "toascii",
        "strlen", "strnlen", "strcmp", "strncmp", "memcmp", "strchr", "strrchr",
        "strstr", "strspn", "strcspn", "strpbrk", "memchr",
        "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "sinh", "cosh", "tanh",
        "exp", "exp2", "expm1", "log", "log10", "log2", "log1p", "pow", "sqrt", "cbrt",
        "hypot", "ceil", "floor", "trunc", "round", "nearbyint", "rint", "fabs", "fmod",
        "fma", "fmax", "fmin", "fdim", "copysign", "nan", "nextafter",
        "sinf", "cosf", "tanf", "asinf", "acosf", "atanf", "atan2f", "sinhf", "coshf",
        "tanhf", "expf", "exp2f", "expm1f", "logf", "log10f", "log2f", "log1pf", "powf",
        "sqrtf", "cbrtf", "hypotf", "ceilf", "floorf", "truncf", "roundf", "fabsf",
        "fmodf", "fmaf", "fmaxf", "fminf", "copysignf", "isnan", "isinf", "isfinite",
        "_OSSwapInt16", "_OSSwapInt32", "_OSSwapInt64"
    };
    for (size_t i = 0u; i < sizeof(k_pure) / sizeof(k_pure[0]); i++) {
        if (strcmp(name, k_pure[i]) == 0) { return true; }
    }
    return false;
}

/* =========================================================================
 * External Declarative Safe C Contract Table (-fsafe-c-contracts=<path.h>)
 * Arena-backed per ZeusContext (zero mutable globals).
 * ========================================================================= */

static uint32_t sc_contract_hash_str(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

const ZeusSafeCUserContract *zeus_safec_user_contract_find(const ZeusSafeCContractTable *tab,
                                                           const char *name) {
    if (tab == NULL || tab->buckets == NULL || tab->bucket_count == 0u ||
        name == NULL || name[0] == '\0') {
        return NULL;
    }
    uint32_t idx = sc_contract_hash_str(name) & (tab->bucket_count - 1u);
    for (const ZeusSafeCUserContract *e = tab->buckets[idx]; e != NULL; e = e->next) {
        if (e->name.ptr != NULL && strcmp(e->name.ptr, name) == 0) {
            return e;
        }
    }
    return NULL;
}

static ZeusSafeCUserContract *sc_contract_get_or_add(ZeusSafeCContractTable *tab,
                                                     ZeusArena *arena,
                                                     ZeusInterner *interner,
                                                     const char *name, size_t nlen) {
    if (tab == NULL || arena == NULL || interner == NULL || name == NULL || nlen == 0u) {
        return NULL;
    }
    ZeusStr interned = zeus_intern_n(interner, name, nlen);
    if (interned.ptr == NULL) { return NULL; }
    if (tab->buckets == NULL || tab->bucket_count == 0u) {
        tab->bucket_count = 64u;
        tab->buckets = ZEUS_ARENA_NEW_ARRAY(arena, ZeusSafeCUserContract *, tab->bucket_count);
    } else if (tab->entry_count * 2u >= tab->bucket_count && tab->bucket_count < (1u << 16)) {
        uint32_t ncap = tab->bucket_count * 2u;
        ZeusSafeCUserContract **nb = ZEUS_ARENA_NEW_ARRAY(arena, ZeusSafeCUserContract *, ncap);
        for (uint32_t i = 0u; i < tab->bucket_count; i++) {
            ZeusSafeCUserContract *cur = tab->buckets[i];
            while (cur != NULL) {
                ZeusSafeCUserContract *nx = cur->next;
                uint32_t ni = sc_contract_hash_str(cur->name.ptr) & (ncap - 1u);
                cur->next = nb[ni];
                nb[ni] = cur;
                cur = nx;
            }
        }
        tab->buckets = nb;
        tab->bucket_count = ncap;
    }
    uint32_t idx = sc_contract_hash_str(interned.ptr) & (tab->bucket_count - 1u);
    for (ZeusSafeCUserContract *e = tab->buckets[idx]; e != NULL; e = e->next) {
        if (e->name.ptr == interned.ptr) { return e; }
    }
    ZeusSafeCUserContract *e = ZEUS_ARENA_NEW(arena, ZeusSafeCUserContract);
    e->name = interned;
    e->next = tab->buckets[idx];
    tab->buckets[idx] = e;
    tab->entry_count++;
    return e;
}

typedef struct ScContractParser {
    const char *src;
    size_t len;
    size_t pos;
    uint32_t line;
} ScContractParser;

static bool sc_cp_is_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool sc_cp_is_ident_cont(char c) {
    return sc_cp_is_ident_start(c) || (c >= '0' && c <= '9');
}

static void sc_cp_skip_ws_comments(ScContractParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v') {
            p->pos++;
        } else if (c == '\n') {
            p->pos++;
            p->line++;
        } else if (c == '/' && p->pos + 1u < p->len && p->src[p->pos + 1u] == '/') {
            p->pos += 2u;
            while (p->pos < p->len && p->src[p->pos] != '\n') { p->pos++; }
        } else if (c == '/' && p->pos + 1u < p->len && p->src[p->pos + 1u] == '*') {
            p->pos += 2u;
            while (p->pos + 1u < p->len &&
                   !(p->src[p->pos] == '*' && p->src[p->pos + 1u] == '/')) {
                if (p->src[p->pos] == '\n') { p->line++; }
                p->pos++;
            }
            if (p->pos + 1u < p->len) { p->pos += 2u; }
        } else if (c == '#') {
            /* Skip preprocessor directives (#ifndef/#define/#endif/#include) in contract headers */
            while (p->pos < p->len) {
                if (p->src[p->pos] == '\\' && p->pos + 1u < p->len &&
                    p->src[p->pos + 1u] == '\n') {
                    p->pos += 2u;
                    p->line++;
                    continue;
                }
                if (p->src[p->pos] == '\n') {
                    p->pos++;
                    p->line++;
                    break;
                }
                p->pos++;
            }
        } else {
            break;
        }
    }
}

static bool sc_cp_read_ident(ScContractParser *p, const char **out_s, size_t *out_len) {
    sc_cp_skip_ws_comments(p);
    if (p->pos >= p->len || !sc_cp_is_ident_start(p->src[p->pos])) { return false; }
    size_t start = p->pos++;
    while (p->pos < p->len && sc_cp_is_ident_cont(p->src[p->pos])) { p->pos++; }
    *out_s = p->src + start;
    *out_len = p->pos - start;
    return true;
}

static bool sc_cp_match_char(ScContractParser *p, char ch) {
    sc_cp_skip_ws_comments(p);
    if (p->pos < p->len && p->src[p->pos] == ch) {
        p->pos++;
        return true;
    }
    return false;
}

static bool sc_cp_eval_expr(ScContractParser *p, uint32_t *out_val);

static bool sc_cp_eval_atom(ScContractParser *p, uint32_t *out_val) {
    sc_cp_skip_ws_comments(p);
    if (p->pos >= p->len) { return false; }
    if (p->src[p->pos] == '(') {
        p->pos++;
        if (!sc_cp_eval_expr(p, out_val)) { return false; }
        return sc_cp_match_char(p, ')');
    }
    if (p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
        uint64_t v = 0u;
        if (p->src[p->pos] == '0' && p->pos + 1u < p->len &&
            (p->src[p->pos + 1u] == 'x' || p->src[p->pos + 1u] == 'X')) {
            p->pos += 2u;
            while (p->pos < p->len) {
                char c = p->src[p->pos];
                uint32_t d = 16u;
                if (c >= '0' && c <= '9') { d = (uint32_t)(c - '0'); }
                else if (c >= 'a' && c <= 'f') { d = 10u + (uint32_t)(c - 'a'); }
                else if (c >= 'A' && c <= 'F') { d = 10u + (uint32_t)(c - 'A'); }
                else { break; }
                v = (v << 4) | d;
                p->pos++;
            }
        } else {
            while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
                v = v * 10u + (uint64_t)(p->src[p->pos] - '0');
                p->pos++;
            }
        }
        while (p->pos < p->len &&
               (p->src[p->pos] == 'u' || p->src[p->pos] == 'U' ||
                p->src[p->pos] == 'l' || p->src[p->pos] == 'L')) {
            p->pos++;
        }
        *out_val = (uint32_t)v;
        return true;
    }
    const char *id = NULL;
    size_t ilen = 0u;
    if (sc_cp_read_ident(p, &id, &ilen)) {
        if (ilen == 11u && memcmp(id, "SC_OS_ALLOW", 11u) == 0) { *out_val = SC_CONTRACT_FLAG_ALLOW; return true; }
        if (ilen == 10u && memcmp(id, "SC_OS_PURE", 10u) == 0) { *out_val = SC_CONTRACT_FLAG_PURE; return true; }
        if (ilen == 13u && memcmp(id, "SC_OS_NO_FREE", 13u) == 0) { *out_val = SC_CONTRACT_FLAG_NO_FREE; return true; }
        if (ilen == 16u && memcmp(id, "SC_OS_READS_ONLY", 16u) == 0) { *out_val = SC_CONTRACT_FLAG_READS_ONLY; return true; }
        if (ilen == 18u && memcmp(id, "SC_OS_RET_NULLABLE", 18u) == 0) { *out_val = SC_CONTRACT_FLAG_RET_NULLABLE; return true; }
        if (ilen == 20u && memcmp(id, "SC_OS_REQUIRE_UNSAFE", 20u) == 0) { *out_val = SC_CONTRACT_FLAG_REQUIRE_UNSAFE; return true; }
        if (ilen == 19u && memcmp(id, "SC_PARAM_COUNTED_BY", 19u) == 0) { *out_val = SC_CONTRACT_PARAM_COUNTED_BY; return true; }
        if (ilen == 17u && memcmp(id, "SC_PARAM_SIZED_BY", 17u) == 0) { *out_val = SC_CONTRACT_PARAM_SIZED_BY; return true; }
        if (ilen == 24u && memcmp(id, "SC_PARAM_NULL_TERMINATED", 24u) == 0) { *out_val = SC_CONTRACT_PARAM_NULL_TERMINATED; return true; }
        if (ilen == 4u && memcmp(id, "NONE", 4u) == 0) { *out_val = 0u; return true; }
        return false;
    }
    return false;
}

static bool sc_cp_eval_shift(ScContractParser *p, uint32_t *out_val) {
    uint32_t v = 0u;
    if (!sc_cp_eval_atom(p, &v)) { return false; }
    for (;;) {
        sc_cp_skip_ws_comments(p);
        if (p->pos + 1u < p->len && p->src[p->pos] == '<' && p->src[p->pos + 1u] == '<') {
            p->pos += 2u;
            uint32_t r = 0u;
            if (!sc_cp_eval_atom(p, &r)) { return false; }
            v = (r < 32u) ? (v << r) : 0u;
        } else if (p->pos + 1u < p->len && p->src[p->pos] == '>' && p->src[p->pos + 1u] == '>') {
            p->pos += 2u;
            uint32_t r = 0u;
            if (!sc_cp_eval_atom(p, &r)) { return false; }
            v = (r < 32u) ? (v >> r) : 0u;
        } else {
            break;
        }
    }
    *out_val = v;
    return true;
}

static bool sc_cp_eval_expr(ScContractParser *p, uint32_t *out_val) {
    uint32_t v = 0u;
    if (!sc_cp_eval_shift(p, &v)) { return false; }
    for (;;) {
        sc_cp_skip_ws_comments(p);
        if (p->pos < p->len && p->src[p->pos] == '|') {
            p->pos++;
            uint32_t r = 0u;
            if (!sc_cp_eval_shift(p, &r)) { return false; }
            v |= r;
        } else if (p->pos < p->len && p->src[p->pos] == '&') {
            p->pos++;
            uint32_t r = 0u;
            if (!sc_cp_eval_shift(p, &r)) { return false; }
            v &= r;
        } else {
            break;
        }
    }
    *out_val = v;
    return true;
}

bool zeus_safec_parse_contracts_text(ZeusSafeCContractTable *tab, ZeusArena *arena,
                                     ZeusInterner *interner, ZeusDiagList *diags,
                                     const char *filename, const char *src, size_t len) {
    if (tab == NULL || arena == NULL || interner == NULL || src == NULL) {
        return false;
    }
    ScContractParser p;
    p.src = src;
    p.len = len;
    p.pos = 0u;
    p.line = 1u;

    for (;;) {
        sc_cp_skip_ws_comments(&p);
        if (p.pos >= p.len) { break; }
        /* Allow optional trailing semicolons between macro invocations */
        if (p.src[p.pos] == ';') { p.pos++; continue; }

        uint32_t entry_line = p.line;
        const char *macro = NULL;
        size_t mlen = 0u;
        if (!sc_cp_read_ident(&p, &macro, &mlen)) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                "unexpected token in Safe C contract header");
            }
            return false;
        }
        bool is_basic = (mlen == 14u && memcmp(macro, "SC_OS_CONTRACT", 14u) == 0) ||
                        (mlen == 11u && memcmp(macro, "SC_CONTRACT", 11u) == 0);
        bool is_owned = (mlen == 17u && memcmp(macro, "SC_CONTRACT_OWNED", 17u) == 0);
        bool is_dealloc = (mlen == 19u && memcmp(macro, "SC_CONTRACT_DEALLOC", 19u) == 0);
        bool is_pbounds = (mlen == 24u && memcmp(macro, "SC_CONTRACT_PARAM_BOUNDS", 24u) == 0);
        if (!is_basic && !is_owned && !is_dealloc && !is_pbounds) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                "unknown contract directive '%.*s' in Safe C contract header",
                                (int)mlen, macro);
            }
            return false;
        }
        if (!sc_cp_match_char(&p, '(')) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "expected '(' after contract directive");
            }
            return false;
        }
        const char *fname = NULL;
        size_t flen = 0u;
        if (!sc_cp_read_ident(&p, &fname, &flen) || !sc_cp_match_char(&p, ',')) {
            if (diags != NULL) {
                ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "expected function name in contract directive");
            }
            return false;
        }
        ZeusSafeCUserContract *ent = sc_contract_get_or_add(tab, arena, interner, fname, flen);
        if (ent == NULL) { return false; }

        if (is_basic) {
            uint32_t nmask = 0u, fl = 0u;
            if (!sc_cp_eval_expr(&p, &nmask) || !sc_cp_match_char(&p, ',') ||
                !sc_cp_eval_expr(&p, &fl) || !sc_cp_match_char(&p, ')')) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "malformed SC_CONTRACT(name, null_mask, flags)");
                }
                return false;
            }
            ent->null_arg_mask |= nmask;
            ent->flags |= fl;
        } else if (is_owned) {
            const char *dtor = NULL;
            size_t dlen = 0u;
            uint32_t nmask = 0u, fl = 0u;
            if (!sc_cp_read_ident(&p, &dtor, &dlen) || !sc_cp_match_char(&p, ',') ||
                !sc_cp_eval_expr(&p, &nmask) || !sc_cp_match_char(&p, ',') ||
                !sc_cp_eval_expr(&p, &fl) || !sc_cp_match_char(&p, ')')) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "malformed SC_CONTRACT_OWNED(name, dtor, null_mask, flags)");
                }
                return false;
            }
            ent->owned_by_fn = zeus_intern_n(interner, dtor, dlen);
            ent->null_arg_mask |= nmask;
            ent->flags |= fl;
        } else if (is_dealloc) {
            uint32_t aidx = 0u, nmask = 0u, fl = 0u;
            if (!sc_cp_eval_expr(&p, &aidx) || !sc_cp_match_char(&p, ',') ||
                !sc_cp_eval_expr(&p, &nmask) || !sc_cp_match_char(&p, ',') ||
                !sc_cp_eval_expr(&p, &fl) || !sc_cp_match_char(&p, ')')) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "malformed SC_CONTRACT_DEALLOC(name, arg_idx, null_mask, flags)");
                }
                return false;
            }
            ent->is_dealloc = true;
            ent->dealloc_arg_idx = (uint8_t)(aidx < 64u ? aidx : 0u);
            ent->null_arg_mask |= nmask;
            ent->flags |= fl;
        } else {
            /* SC_CONTRACT_PARAM_BOUNDS(name, ptr_idx, kind, count_param) */
            uint32_t pidx = 0u, pkind = 0u, cparam = 0u;
            bool neg_c = false;
            if (!sc_cp_eval_expr(&p, &pidx) || !sc_cp_match_char(&p, ',') ||
                !sc_cp_eval_expr(&p, &pkind) || !sc_cp_match_char(&p, ',')) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "malformed SC_CONTRACT_PARAM_BOUNDS");
                }
                return false;
            }
            sc_cp_skip_ws_comments(&p);
            if (p.pos < p.len && p.src[p.pos] == '-') {
                neg_c = true;
                p.pos++;
            }
            if (!sc_cp_eval_expr(&p, &cparam) || !sc_cp_match_char(&p, ')')) {
                if (diags != NULL) {
                    ZeusSourceLoc loc = {filename, entry_line, 1u, 0u, 0u};
                    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "malformed SC_CONTRACT_PARAM_BOUNDS count arg");
                }
                return false;
            }
            ZeusSafeCContractParam *pb = ZEUS_ARENA_NEW(arena, ZeusSafeCContractParam);
            pb->ptr_idx = (uint8_t)(pidx < 64u ? pidx : 0u);
            pb->kind = (uint8_t)pkind;
            pb->count_param = neg_c ? (int16_t)-1 : (int16_t)cparam;
            pb->next = ent->param_bounds;
            ent->param_bounds = pb;
        }
    }
    return true;
}
