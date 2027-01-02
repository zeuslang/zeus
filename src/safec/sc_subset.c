#include "safec/sc_internal.h"
#include "safec/sc_os_contracts_gen.h"
#include "frontend/const_eval.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * 104 Banned Libc Functions (safe-c-docs/library.md)
 * First 10 are banned EVEN INSIDE __unsafe (unbounded string corruption).
 * ========================================================================= */

typedef struct BannedLibcEntry {
    const char *name;
    const char *replacement;
    bool even_in_unsafe;
} BannedLibcEntry;

static const BannedLibcEntry k_banned_libc[] = {
    /* 1..10: Unbounded string/buffer functions — banned EVEN in __unsafe */
    {"gets", "use fgets(buf, sizeof(buf), stdin)", true},
    {"strcpy", "use snprintf or bounded memcpy with explicit length", true},
    {"strcat", "use snprintf or bounded length-tracked buffer append", true},
    {"sprintf", "use snprintf(buf, sizeof(buf), ...)", true},
    {"vsprintf", "use vsnprintf(buf, sizeof(buf), ...)", true},
    {"stpcpy", "use snprintf or explicit bounded copy", true},
    {"wcscpy", "use swprintf or explicit bounded wide copy", true},
    {"wcscat", "use swprintf or explicit bounded wide append", true},
    {"getpw", "use getpwuid_r", true},
    {"getwd", "use getcwd(buf, sizeof(buf))", true},

    /* 11..104: Unsafe / non-reentrant / legacy libc & POSIX functions */
    {"strncpy", "use snprintf or explicit bounded memcpy + NUL terminator", false},
    {"strncat", "use snprintf or explicit bounded length-tracked append", false},
    {"stpncpy", "use explicit bounded copy with NUL termination", false},
    {"wcsncpy", "use explicit bounded wide copy", false},
    {"wcsncat", "use explicit bounded wide append", false},
    {"strtok", "use strtok_r with an explicit caller state pointer", false},
    {"atoi", "use strtol with endptr and errno validation", false},
    {"atol", "use strtol with endptr and errno validation", false},
    {"atoll", "use strtoll with endptr and errno validation", false},
    {"atof", "use strtod with endptr and errno validation", false},
    {"atoq", "use strtoll with endptr and errno validation", false},
    {"rand", "use arc4random / getrandom or an explicit PRNG state", false},
    {"srand", "use arc4random / getrandom or an explicit PRNG state", false},
    {"rand_r", "use arc4random / getrandom or an explicit PRNG state", false},
    {"random", "use arc4random / getrandom or an explicit PRNG state", false},
    {"srandom", "use arc4random / getrandom or an explicit PRNG state", false},
    {"drand48", "use an explicit PRNG state", false},
    {"erand48", "use an explicit PRNG state", false},
    {"lrand48", "use an explicit PRNG state", false},
    {"nrand48", "use an explicit PRNG state", false},
    {"mrand48", "use an explicit PRNG state", false},
    {"jrand48", "use an explicit PRNG state", false},
    {"srand48", "use an explicit PRNG state", false},
    {"seed48", "use an explicit PRNG state", false},
    {"lcong48", "use an explicit PRNG state", false},
    {"initstate", "use an explicit PRNG state", false},
    {"setstate", "use an explicit PRNG state", false},
    {"localtime", "use localtime_r with a caller-owned struct tm", false},
    {"gmtime", "use gmtime_r with a caller-owned struct tm", false},
    {"ctime", "use ctime_r or strftime", false},
    {"asctime", "use asctime_r or strftime", false},
    {"strerror", "use strerror_r with a caller-owned buffer", false},
    {"setjmp", "use explicit error return values instead of setjmp/longjmp", false},
    {"_setjmp", "use explicit error return values instead of setjmp/longjmp", false},
    {"sigsetjmp", "use explicit error return values instead of sigsetjmp", false},
    {"longjmp", "use explicit error return values instead of setjmp/longjmp", false},
    {"_longjmp", "use explicit error return values instead of setjmp/longjmp", false},
    {"siglongjmp", "use explicit error return values instead of siglongjmp", false},
    {"setbuf", "use setvbuf with explicit mode and buffer size", false},
    {"setbuffer", "use setvbuf with explicit mode and buffer size", false},
    {"setlinebuf", "use setvbuf(fp, NULL, _IOLBF, 0)", false},
    {"tmpnam", "use mkstemp with a mutable template", false},
    {"tempnam", "use mkstemp with a mutable template", false},
    {"mktemp", "use mkstemp", false},
    {"inet_ntoa", "use inet_ntop with an explicit destination buffer", false},
    {"gethostbyname", "use getaddrinfo", false},
    {"gethostbyaddr", "use getnameinfo", false},
    {"gethostbyname2", "use getaddrinfo", false},
    {"gethostent", "use getaddrinfo", false},
    {"getnetbyname", "use getaddrinfo", false},
    {"getnetbyaddr", "use getaddrinfo", false},
    {"getprotobyname", "use getprotobyname_r or numeric protocol constants", false},
    {"getprotobynumber", "use getprotobynumber_r", false},
    {"getservbyname", "use getaddrinfo", false},
    {"getservbyport", "use getnameinfo", false},
    {"getpwnam", "use getpwnam_r", false},
    {"getpwuid", "use getpwuid_r", false},
    {"getpwent", "use getpwuid_r / getpwnam_r", false},
    {"getgrnam", "use getgrnam_r", false},
    {"getgrgid", "use getgrgid_r", false},
    {"getgrent", "use getgrgid_r / getgrnam_r", false},
    {"getlogin", "use getlogin_r", false},
    {"ttyname", "use ttyname_r", false},
    {"readdir", "use readdir_r or synchronized directory iteration in __unsafe", false},
    {"crypt", "use a modern password KDF (Argon2/scrypt)", false},
    {"encrypt", "use a modern AEAD cipher", false},
    {"setkey", "use a modern AEAD cipher", false},
    {"ecvt", "use snprintf", false},
    {"fcvt", "use snprintf", false},
    {"gcvt", "use snprintf", false},
    {"qecvt", "use snprintf", false},
    {"qfcvt", "use snprintf", false},
    {"qgcvt", "use snprintf", false},
    {"a64l", "use explicit base64 decoding", false},
    {"l64a", "use explicit base64 encoding", false},
    {"alloca", "use a fixed-size stack array or heap allocation", false},
    {"__builtin_alloca", "use a fixed-size stack array or heap allocation", false},
    {"__alloca", "use a fixed-size stack array or heap allocation", false},
    {"valloc", "use aligned_alloc or calloc", false},
    {"pvalloc", "use aligned_alloc or calloc", false},
    {"cfree", "use free", false},
    {"system", "use posix_spawn or execve with explicit argv", false},
    {"popen", "use pipe + posix_spawn with explicit argv", false},
    {"mkstemp64", "use mkstemp", false},
    {"realpath", "use realpath inside __unsafe with PATH_MAX buffer", false},
    {"dirname", "use explicit path-slice parsing without mutating static storage", false},
    {"basename", "use explicit path-slice parsing without mutating static storage", false},
    {"putenv", "use setenv with owned strings", false},
    {"setenv", "avoid mutating process-global environment concurrently", false},
    {"unsetenv", "avoid mutating process-global environment concurrently", false},
    {"clearenv", "avoid mutating process-global environment concurrently", false},
    {"makecontext", "avoid deprecated ucontext APIs", false},
    {"swapcontext", "avoid deprecated ucontext APIs", false},
    {"getcontext", "avoid deprecated ucontext APIs", false},
    {"setcontext", "avoid deprecated ucontext APIs", false},
    {"bcopy", "use memmove", false},
    {"bzero", "use memset", false},
    {"bcmp", "use memcmp", false},
    {"index", "use strchr", false},
    {"rindex", "use strrchr", false}
};

static const BannedLibcEntry *find_banned_libc(const char *name) {
    if (name == NULL) { return NULL; }
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_banned_libc); i++) {
        if (strcmp(name, k_banned_libc[i].name) == 0) {
            return &k_banned_libc[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Allowlisted Standard C & POSIX Libc Functions (SafeCLibraryCalls.def)
 * ========================================================================= */

static const char *normalize_libc_alias(const char *name) {
    if (name == NULL) { return NULL; }
    if (strncmp(name, "__isoc99_", 9u) == 0) { return name + 9; }
    if (strncmp(name, "__isoc23_", 9u) == 0) { return name + 9; }
    if (strncmp(name, "__mingw_", 8u) == 0) { return name + 8; }
    return name;
}

static bool is_allowlisted_libc(const ScContext *sc, const char *name) {
    name = normalize_libc_alias(name);
    if (name == NULL) { return false; }
    if (sc != NULL && sc->user_contracts != NULL) {
        const ZeusSafeCUserContract *uc = zeus_safec_user_contract_find(sc->user_contracts, name);
        if (uc != NULL) {
            if ((uc->flags & SC_CONTRACT_FLAG_REQUIRE_UNSAFE) != 0u) { return false; }
            if ((uc->flags & SC_CONTRACT_FLAG_ALLOW) != 0u) { return true; }
        }
    }
    const ZeusSafeCOsContract *c = zeus_safec_os_contract_find(name);
    return c != NULL && (c->flags & SC_OS_ALLOW) != 0u;
}

static bool is_madvise_nondestructive_const(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL) {
        e = e->cast.operand;
    }
    if (e->kind == EXPR_INT_LIT) {
        /* MADV_NORMAL(0), MADV_RANDOM(1), MADV_SEQUENTIAL(2), MADV_WILLNEED(3) are non-destructive */
        return e->int_val <= 3u;
    }
    return false;
}

static bool is_reserved_compiler_builtin(const char *name) {
    if (name == NULL) { return false; }
    static const char *const k_raw_builtins[] = {
        "__builtin_memcpy", "__builtin_memmove", "__builtin_memset",
        "__builtin_strcpy", "__builtin_strncpy", "__builtin_strcat", "__builtin_strncat",
        "__builtin_alloca", "__alloca", "__builtin_frame_address", "__builtin_sponentry",
        "__sync_val_compare_and_swap", "__sync_bool_compare_and_swap",
        "__sync_fetch_and_add", "__sync_fetch_and_sub", "__sync_fetch_and_and",
        "__sync_fetch_and_or", "__sync_fetch_and_xor",
        "__sync_add_and_fetch", "__sync_sub_and_fetch", "__sync_and_and_fetch",
        "__sync_or_and_fetch", "__sync_xor_and_fetch",
        "__sync_lock_test_and_set", "__sync_lock_release", "__sync_synchronize"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_raw_builtins); i++) {
        if (strcmp(name, k_raw_builtins[i]) == 0) { return true; }
    }
    return false;
}

/* =========================================================================
 * Callback Static Pairing State
 * ========================================================================= */

typedef struct CbCastInfo {
    const ZeusFunc *fn;
    const ZeusType *target_ptr_ty; /* T * that void *user is cast to */
    uint32_t user_param_idx;
    bool has_conflict;
    ZeusSourceLoc loc;
    struct CbCastInfo *next;
} CbCastInfo;

#define SC_RESTRICT_MAX_DEREFS 6u
#define SC_RESTRICT_MAX_UNIONS 4u
#define SC_RESTRICT_MAX_BINDINGS 64u

typedef struct RestrictUnionStep {
    const ZeusType *union_ty; /* canonical TY_UNION */
    const ZeusField *arm;     /* union arm field selected */
    int64_t union_offset;     /* byte offset of union from BaseAddr (before dyn term) */
} RestrictUnionStep;

typedef struct RestrictPtrRef {
    const void *root;        /* ZeusVar * or ZeusGlobal * */
    bool is_addr_of;         /* true: &obj / array decay `arr`; false: pointer value `p` */
    uint8_t deref_count;     /* pointer-valued loads from root (e.g. p->child, *pp) */
    int64_t deref_offsets[SC_RESTRICT_MAX_DEREFS];
    int64_t byte_offset;     /* exact constant byte offset from BaseAddr */
    uint64_t access_size;    /* known size of pointed-to subobject (0 = unknown/void) */
    bool has_dyn;            /* true if + dyn_idx * dyn_stride term is present */
    bool has_unknown_offset; /* true if non-affine / multiple dyn terms / overflow */
    const ZeusExpr *dyn_idx;
    int64_t dyn_stride;      /* signed element stride (+elem_sz or -elem_sz) */
    uint8_t union_count;
    RestrictUnionStep unions[SC_RESTRICT_MAX_UNIONS];
} RestrictPtrRef;

typedef struct RestrictBinding {
    const ZeusVar *var;
    bool is_restrict;
    bool has_ref;
    RestrictPtrRef ref;
    const ZeusVar *src_var;
    bool src_is_addr_of;
    bool self_mutated;
    bool other_mutated;
    ZeusSourceLoc decl_loc;
    ZeusSourceLoc self_mut_loc;
    ZeusSourceLoc other_mut_loc;
    const char *other_name;
    bool reported;
    uint32_t scope_depth;
} RestrictBinding;

typedef struct SubsetState {
    ScContext *sc;
    const ZeusFunc *cur_fn;
    CbCastInfo *cb_casts;
    const ZeusType **checked_records;
    uint32_t checked_count;
    uint32_t checked_cap;
    const ZeusType **active_records;
    uint32_t active_count;
    uint32_t active_cap;
    uint8_t *fn_pure_cache; /* 0=unknown, 1=impure/visiting, 2=verified read-only helper */
    uint32_t fn_pure_cap;
    bool allow_deprecated;
    RestrictBinding restrict_bindings[SC_RESTRICT_MAX_BINDINGS];
    uint32_t restrict_count;
    uint32_t restrict_depth;
} SubsetState;

static bool types_same_unqual(const ZeusType *a, const ZeusType *b) {
    if (a == b) { return true; }
    if (a == NULL || b == NULL) { return false; }
    if (a->kind != b->kind) { return false; }
    if (a->kind == TY_PTR) {
        return types_same_unqual(a->base, b->base);
    }
    if (a->kind == TY_ARRAY || a->kind == TY_VECTOR) {
        return a->array_len == b->array_len && types_same_unqual(a->base, b->base);
    }
    if (a->kind == TY_STRUCT || a->kind == TY_UNION || a->kind == TY_ENUM) {
        const ZeusType *ca = a->canon != NULL ? a->canon : a;
        const ZeusType *cb = b->canon != NULL ? b->canon : b;
        return ca == cb;
    }
    if (a->kind == TY_FUNC) {
        if (a->param_count != b->param_count || a->is_variadic != b->is_variadic) { return false; }
        if (!types_same_unqual(a->ret, b->ret)) { return false; }
        for (uint32_t i = 0u; i < a->param_count; i++) {
            if (!types_same_unqual(a->param_types[i], b->param_types[i])) { return false; }
        }
        return true;
    }
    return a->size == b->size && a->is_unsigned == b->is_unsigned;
}

static bool ptr_promises_equal(const ZeusType *a, const ZeusType *b) {
    if (a == NULL || b == NULL) { return true; }
    bool ah = sc_type_is_owned_handle(a);
    bool bh = sc_type_is_owned_handle(b);
    if (ah != bh) { return false; }
    if (ah && bh) {
        const char *oa = (a->safec != NULL) ? a->safec->owned_by_fn.ptr : NULL;
        const char *ob = (b->safec != NULL) ? b->safec->owned_by_fn.ptr : NULL;
        if ((oa == NULL) != (ob == NULL) || (oa != NULL && strcmp(oa, ob) != 0)) {
            return false;
        }
        int64_t sa = (a->safec != NULL) ? a->safec->owned_sentinel : 0;
        int64_t sb = (b->safec != NULL) ? b->safec->owned_sentinel : 0;
        if (sa != sb) { return false; }
    }
    if (a->kind != TY_PTR || b->kind != TY_PTR) { return true; }
    if (sc_type_ptr_kind(a) != sc_type_ptr_kind(b)) { return false; }
    if (sc_type_is_nullable(a) != sc_type_is_nullable(b)) { return false; }
    if (sc_type_bounds_kind(a) != sc_type_bounds_kind(b)) { return false; }
    if (sc_type_is_null_terminated(a) != sc_type_is_null_terminated(b)) { return false; }
    const ZeusSafeCTypeMeta *ma = a->safec;
    const ZeusSafeCTypeMeta *mb = b->safec;
    const char *oa = (ma != NULL) ? ma->owned_by_fn.ptr : NULL;
    const char *ob = (mb != NULL) ? mb->owned_by_fn.ptr : NULL;
    if ((oa == NULL) != (ob == NULL) || (oa != NULL && strcmp(oa, ob) != 0)) {
        return false;
    }
    if ((ma != NULL && ma->is_send) != (mb != NULL && mb->is_send)) { return false; }
    if ((ma != NULL && ma->is_noescape) != (mb != NULL && mb->is_noescape)) { return false; }
    if ((ma != NULL && ma->is_lifetime_bound) != (mb != NULL && mb->is_lifetime_bound)) { return false; }
    if ((ma != NULL && ma->is_until_next_call) != (mb != NULL && mb->is_until_next_call)) {
        return false;
    }
    if ((ma != NULL && ma->is_inits) != (mb != NULL && mb->is_inits)) { return false; }
    if ((ma != NULL && ma->is_inits_on_zero) != (mb != NULL && mb->is_inits_on_zero)) { return false; }
    if ((ma != NULL && ma->is_consumes_on_nonnull) != (mb != NULL && mb->is_consumes_on_nonnull)) { return false; }
    if (a->is_restrict != b->is_restrict) { return false; }
    int32_t ba = (ma != NULL) ? ma->bounds_ref_param : -1;
    int32_t bb = (mb != NULL) ? mb->bounds_ref_param : -1;
    if (ba != bb) { return false; }
    int32_t pa = (ma != NULL) ? ma->pool_ref_param : -1;
    int32_t pb = (mb != NULL) ? mb->pool_ref_param : -1;
    if (pa != pb) { return false; }
    if (sc_type_bounds_kind(a) == SC_BND_TERMINATED_BY) {
        int64_t ta = (ma != NULL) ? ma->terminated_val : 0;
        int64_t tb = (mb != NULL) ? mb->terminated_val : 0;
        if (ta != tb) { return false; }
    }
    return true;
}

static bool func_promises_compatible(const ZeusType *dst, const ZeusType *src) {
    if (dst == NULL || src == NULL) { return true; }
    if (dst->kind == TY_PTR) { dst = dst->base; }
    if (src->kind == TY_PTR) { src = src->base; }
    if (dst == NULL || src == NULL || dst->kind != TY_FUNC || src->kind != TY_FUNC) {
        return true;
    }
    if (!ptr_promises_equal(dst->ret, src->ret)) { return false; }
    if (dst->param_count != src->param_count || dst->is_variadic != src->is_variadic) {
        return false;
    }
    for (uint32_t i = 0u; i < dst->param_count; i++) {
        if (!ptr_promises_equal(dst->param_types[i], src->param_types[i])) {
            return false;
        }
    }
    return true;
}

static bool type_contains_bool(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed */
    if (ty->kind == TY_BOOL) { return true; }
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) { return type_contains_bool(ty->base, depth + 1u); }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (type_contains_bool(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

static bool type_contains_tagged_union(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed */
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->kind == TY_ARRAY || c->kind == TY_VECTOR) { return type_contains_tagged_union(c->base, depth + 1u); }
    if (c->kind == TY_UNION) { return sc_type_is_tagged_union(ty) || sc_type_is_tagged_union(c); }
    if (c->kind == TY_STRUCT) {
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (type_contains_tagged_union(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

static bool type_contains_private(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL) { return false; }
    if (depth > 32u) { return true; } /* fail-closed */
    if (sc_type_is_private(ty)) { return true; }
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) { return type_contains_private(ty->base, depth + 1u); }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (type_contains_private(f->type, depth + 1u)) { return true; }
        }
    }
    return false;
}

static bool is_bytes_struct(const ZeusType *ty) {
    return ty != NULL && ty->kind == TY_STRUCT && ty->align == 1u &&
           !sc_type_contains_pointer(ty, 0u) && !type_contains_bool(ty, 0u) &&
           !type_contains_private(ty, 0u) && !sc_type_contains_atomic_or_lock(ty, 0u) &&
           !type_contains_tagged_union(ty, 0u) && !sc_type_has_fam(ty);
}

static bool expr_is_null_terminated(const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 32u) { return false; }
    if (e->type != NULL && sc_type_is_null_terminated(e->type)) { return true; }
    while (e != NULL && e->kind == EXPR_CAST && e->cast.is_implicit) {
        if (e->type != NULL && sc_type_is_null_terminated(e->type)) { return true; }
        e = e->cast.operand;
    }
    if (e == NULL) { return false; }
    if (e->kind == EXPR_STR_LIT) { return true; }
    if (e->type != NULL && sc_type_is_null_terminated(e->type)) { return true; }
    if (e->kind == EXPR_TERNARY) {
        return expr_is_null_terminated(e->ternary.then_expr, depth + 1u) &&
               expr_is_null_terminated(e->ternary.else_expr, depth + 1u);
    }
    return false;
}

static bool is_byte_char_type(const ZeusType *ty);

static bool expr_fixed_char_array_len(const ZeusExpr *e, uint32_t depth, uint64_t *out_len) {
    if (e == NULL || depth > 32u) { return false; }
    while (e != NULL && e->kind == EXPR_CAST && e->cast.operand != NULL &&
           (e->cast.is_implicit ||
            (e->type != NULL && e->type->kind == TY_PTR && e->type->base != NULL &&
             is_byte_char_type(e->type->base) &&
             e->cast.operand->type != NULL && e->cast.operand->type->kind == TY_PTR &&
             e->cast.operand->type->base != NULL &&
             is_byte_char_type(e->cast.operand->type->base)))) {
        e = e->cast.operand;
    }
    if (e == NULL) { return false; }
    if (e->kind == EXPR_TERNARY) {
        uint64_t l1 = 0u;
        uint64_t l2 = 0u;
        if (expr_fixed_char_array_len(e->ternary.then_expr, depth + 1u, &l1) &&
            expr_fixed_char_array_len(e->ternary.else_expr, depth + 1u, &l2)) {
            *out_len = (l1 < l2) ? l1 : l2;
            return true;
        }
        return false;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR &&
        e->unary.operand != NULL && e->unary.operand->type != NULL) {
        const ZeusType *ot = e->unary.operand->type;
        if (ot->kind == TY_ARRAY && !ot->is_incomplete && is_byte_char_type(ot->base)) {
            *out_len = ot->array_len;
            return true;
        }
    }
    if (e->type != NULL && e->type->kind == TY_ARRAY && !e->type->is_incomplete &&
        is_byte_char_type(e->type->base)) {
        *out_len = e->type->array_len;
        return true;
    }
    return false;
}

static bool eval_printf_const_prec(const ZeusExpr *e, uint32_t depth, int64_t *out_val) {
    if (e == NULL || depth > 16u) { return false; }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL &&
        zeus_type_is_integer(e->type) && zeus_type_is_integer(e->cast.operand->type)) {
        int64_t v = 0;
        if (!eval_printf_const_prec(e->cast.operand, depth + 1u, &v)) { return false; }
        *out_val = v;
        return true;
    }
    if (e->kind == EXPR_INT_LIT) {
        if (e->type != NULL && e->type->is_unsigned) {
            if (e->int_val > (uint64_t)INT64_MAX) { return false; }
            *out_val = (int64_t)e->int_val;
            return true;
        }
        *out_val = (int64_t)e->int_val;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG) {
        int64_t v = 0;
        if (!eval_printf_const_prec(e->unary.operand, depth + 1u, &v) || v == INT64_MIN) {
            return false;
        }
        *out_val = -v;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_POS) {
        return eval_printf_const_prec(e->unary.operand, depth + 1u, out_val);
    }
    return false;
}

static bool type_has_explicit_safec_contract(const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL) { return false; }
    const ZeusSafeCTypeMeta *m = ty->safec;
    return m->ptr_kind != SC_PTR_DEFAULT ||
           m->nullability != SC_NULL_UNSPEC ||
           m->bounds_kind != SC_BND_DEFAULT ||
           m->is_null_terminated ||
           m->is_noescape ||
           m->is_lifetime_bound ||
           m->is_until_next_call ||
           m->is_send ||
           m->is_zeroed;
}

static bool func_has_safec_contract(const ZeusFunc *fn) {
    if (fn == NULL) { return false; }
    if (fn->safec != NULL) {
        const ZeusSafeCFuncMeta *fm = fn->safec;
        if (fm->bounds_proven || fm->is_malloc_attr || fm->has_dealloc ||
            fm->has_alloc_size || fm->has_format || fm->has_callback ||
            fm->pre_conds != NULL || fm->requires_locks != NULL ||
            fm->acquires_locks != NULL || fm->releases_locks != NULL ||
            fm->excludes_locks != NULL) {
            return true;
        }
    }
    if (fn->type != NULL && fn->type->kind == TY_FUNC) {
        if (type_has_explicit_safec_contract(fn->type->ret)) { return true; }
        for (uint32_t i = 0u; i < fn->type->param_count; i++) {
            if (type_has_explicit_safec_contract(fn->type->param_types[i])) { return true; }
        }
    }
    return false;
}

static bool is_byte_char_type(const ZeusType *ty) {
    return ty != NULL && (ty->kind == TY_CHAR || ty->kind == TY_UCHAR || ty->kind == TY_SCHAR);
}

/* Standard POSIX/BSD/Linux/Windows `struct in6_addr` embeds a 16-byte pure integer-array union
 * (`__u6_addr` / `__in6_u` / `u` with uint8_t[16], uint16_t[8], uint32_t[4]). Recognize it
 * cleanly so standard `IN6_IS_ADDR_V4MAPPED` / `IN6_IS_ADDR_*` macros do not emit [SC0146]/[SC0118]. */
static bool is_in6_addr_byte_word_union(const ZeusType *ut) {
    if (ut == NULL) { return false; }
    const ZeusType *c = ut->canon != NULL ? ut->canon : ut;
    if (c->kind != TY_UNION || c->size != 16u || c->fields == NULL) { return false; }
    if (sc_type_contains_pointer(c, 0u)) { return false; }
    for (const ZeusField *sf = c->fields; sf != NULL; sf = sf->next) {
        if (sf->type == NULL || sf->type->kind != TY_ARRAY || sf->type->size != 16u) {
            return false;
        }
        const ZeusType *el = sf->type->base;
        if (el == NULL || !zeus_type_is_integer(el) || !el->is_unsigned ||
            (el->size != 1u && el->size != 2u && el->size != 4u)) {
            return false;
        }
    }
    return true;
}

static bool expr_enclosing_is_in6_addr(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind == EXPR_MEMBER && e->member.base != NULL && e->member.base->type != NULL) {
        const ZeusType *bt = e->member.base->type;
        if (e->member.is_arrow && bt->kind == TY_PTR) { bt = bt->base; }
        if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
        if (bt != NULL && bt->kind == TY_STRUCT && bt->tag.ptr != NULL &&
            strcmp(bt->tag.ptr, "in6_addr") == 0) {
            return true;
        }
    }
    return false;
}

static bool is_in6_addr_const_word_cast(const ZeusType *db, const ZeusExpr *op) {
    if (db == NULL || op == NULL || !db->is_const || !zeus_type_is_integer(db) || !db->is_unsigned) {
        return false;
    }
    if (db->size != 1u && db->size != 2u && db->size != 4u) { return false; }
    const ZeusExpr *cur = op;
    uint32_t depth = 0u;
    while (cur != NULL && depth < 12u) {
        depth++;
        if (cur->kind == EXPR_CAST) { cur = cur->cast.operand; continue; }
        if (cur->kind == EXPR_UNARY && (cur->unary.op == UN_ADDR || cur->unary.op == UN_DEREF)) {
            cur = cur->unary.operand;
            continue;
        }
        if (cur->kind == EXPR_BINARY && (cur->binary.op == BIN_ADD || cur->binary.op == BIN_SUB)) {
            const ZeusExpr *pe = (cur->binary.lhs != NULL && cur->binary.lhs->type != NULL &&
                                  (cur->binary.lhs->type->kind == TY_PTR ||
                                   cur->binary.lhs->type->kind == TY_ARRAY))
                                     ? cur->binary.lhs : cur->binary.rhs;
            cur = pe;
            continue;
        }
        if (cur->kind == EXPR_MEMBER && cur->member.base != NULL && cur->member.base->type != NULL) {
            const ZeusType *bt = cur->member.base->type;
            if (cur->member.is_arrow && bt->kind == TY_PTR) { bt = bt->base; }
            if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
            if (is_in6_addr_byte_word_union(bt) && expr_enclosing_is_in6_addr(cur->member.base)) {
                return true;
            }
            if (bt != NULL && bt->kind == TY_STRUCT && bt->tag.ptr != NULL &&
                strcmp(bt->tag.ptr, "in6_addr") == 0) {
                return true;
            }
        }
        break;
    }
    return false;
}

static bool is_fresh_alloc_expr(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind != EXPR_CALL || e->call.callee == NULL) { return false; }
    if (e->call.callee->kind == EXPR_FUNC_REF && e->call.callee->func_ref != NULL) {
        const ZeusFunc *cf = e->call.callee->func_ref;
        if (cf->name.ptr != NULL &&
            (strcmp(cf->name.ptr, "malloc") == 0 ||
             strcmp(cf->name.ptr, "calloc") == 0 ||
             strcmp(cf->name.ptr, "realloc") == 0 ||
             strcmp(cf->name.ptr, "aligned_alloc") == 0)) {
            return true;
        }
        if (cf->safec != NULL && cf->safec->is_malloc_attr) {
            return true;
        }
        if (cf->type != NULL && cf->type->ret != NULL &&
            sc_type_ptr_kind(cf->type->ret) == SC_PTR_IN_POOL) {
            return true;
        }
    }
    /* Custom allocators and struct-stored allocator function pointers (e.g. hooks->allocate(sz))
     * annotated to return void *_Owned / void *_Owned_by(...) / void *_In_pool. */
    if (e->type != NULL && e->type->kind == TY_PTR &&
        e->type->base != NULL && e->type->base->kind == TY_VOID &&
        (sc_type_is_owned(e->type) ||
         sc_type_ptr_kind(e->type) == SC_PTR_IN_POOL ||
         sc_type_ptr_kind(e->type) == SC_PTR_IN_POOL_OF)) {
        return true;
    }
    return false;
}

static bool is_null_zero_lit(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) { return true; }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL) {
        return is_null_zero_lit(e->cast.operand);
    }
    return false;
}

/* =========================================================================
 * Evaluation-Order UB Checker (`order` rule, field-sensitive on s.f / p->f)
 * ========================================================================= */

#define SC_EVAL_MAX_FIELDS 8u
#define SC_EVAL_MAX_ACCESS 48u

typedef struct EvalAccess {
    uint32_t var_id;
    bool via_deref;      /* false: direct var/s.f/arr; true: pointed-to memory (*p, p->f) */
    bool has_const_idx;  /* true when deref index is a known compile-time constant (e.g. b[0]) */
    int64_t const_idx;
    uint8_t field_count; /* 0 = whole object/deref; >0 = struct/union field chain */
    uint8_t union_mask;  /* bit i = fields[i] is a member of a union */
    uint8_t deref_mask;  /* bit i (i > 0) = fields[i] reached via -> from fields[i-1] */
    const ZeusField *fields[SC_EVAL_MAX_FIELDS];
} EvalAccess;

typedef struct EvalTouch {
    EvalAccess reads[SC_EVAL_MAX_ACCESS];
    uint32_t read_count;
    EvalAccess writes[SC_EVAL_MAX_ACCESS];
    uint32_t write_count;
    bool has_impure_call;
    bool has_ro_call;
    bool reads_memory;
} EvalTouch;

static bool eval_access_equal(const EvalAccess *a, const EvalAccess *b) {
    if (a->var_id != b->var_id || a->via_deref != b->via_deref ||
        a->has_const_idx != b->has_const_idx ||
        (a->has_const_idx && a->const_idx != b->const_idx) ||
        a->field_count != b->field_count || a->union_mask != b->union_mask ||
        a->deref_mask != b->deref_mask) {
        return false;
    }
    for (uint8_t i = 0u; i < a->field_count; i++) {
        if (a->fields[i] != b->fields[i]) { return false; }
    }
    return true;
}

static bool eval_access_overlaps(const EvalAccess *a, const EvalAccess *b) {
    if (a->var_id != b->var_id || a->via_deref != b->via_deref) {
        return false;
    }
    if (a->has_const_idx && b->has_const_idx && a->const_idx != b->const_idx) {
        return false;
    }
    uint8_t min_fc = a->field_count < b->field_count ? a->field_count : b->field_count;
    for (uint8_t i = 0u; i < min_fc; i++) {
        uint8_t bit = (uint8_t)(1u << i);
        bool da = (a->deref_mask & bit) != 0u;
        bool db = (b->deref_mask & bit) != 0u;
        if (a->fields[i] == b->fields[i] && da == db) {
            continue;
        }
        /* Diverged at step i: union arms alias, and any subsequent pointer dereference
         * (e.g. p->next->val vs p->val) may alias via pointer cycles. */
        if (((a->union_mask | b->union_mask) & bit) != 0u || da != db) {
            return true;
        }
        uint8_t after_mask = (uint8_t)((i + 1u < 8u) ? (0xffu << (i + 1u)) : 0u);
        if (((a->deref_mask | b->deref_mask) & after_mask) != 0u) {
            return true;
        }
        return false;
    }
    if (a->field_count == b->field_count) {
        return true;
    }
    /* One path is a strict prefix of the other: if the longer path dereferences a pointer
     * stored in the shorter prefix (e.g. emitter->doc vs emitter->doc->nodes.start), they
     * refer to distinct storage layers (addr_base handles writes to the pointer itself). */
    const EvalAccess *longer = (a->field_count > b->field_count) ? a : b;
    if ((longer->deref_mask & (uint8_t)(1u << min_fc)) != 0u) {
        return false;
    }
    return true;
}

static void touch_add_access(EvalAccess *arr, uint32_t *cnt, const EvalAccess *acc) {
    for (uint32_t i = 0u; i < *cnt; i++) {
        if (eval_access_equal(&arr[i], acc)) { return; }
    }
    if (*cnt < SC_EVAL_MAX_ACCESS) {
        arr[(*cnt)++] = *acc;
    }
}

/* Extract a field-sensitive access path for an lvalue expression (`x`, `s.a.b`, `p->a.b`,
 * `a->b->c.d`, `(*p).a`, `arr[i]`). Also sets *out_addr_base to the outermost expression whose
 * value must be evaluated to compute the lvalue's address (e.g. `p` for `p->a`, `a->b` for
 * `a->b->c.d`, or `p + i` for `p[i]`), or NULL for direct local member chains. */
static bool extract_eval_access(const ZeusExpr *e, EvalAccess *out,
                                const ZeusExpr **out_addr_base) {
    if (out_addr_base != NULL) { *out_addr_base = NULL; }
    if (e == NULL || out == NULL) { return false; }
    const ZeusField *rev[SC_EVAL_MAX_FIELDS];
    bool rev_union[SC_EVAL_MAX_FIELDS];
    bool rev_deref[SC_EVAL_MAX_FIELDS];
    uint8_t rcnt = 0u;
    bool overflow = false;
    bool saw_deref = false;
    const ZeusExpr *cur = e;

    while (cur != NULL) {
        if (cur->kind == EXPR_CAST && cur->cast.is_implicit) {
            cur = cur->cast.operand;
            continue;
        }
        if (cur->kind == EXPR_VAR && cur->var != NULL) {
            memset(out, 0, sizeof(*out));
            out->var_id = cur->var->id;
            if (!overflow && rcnt > 0u) {
                out->via_deref = rev_deref[rcnt - 1u];
                out->field_count = rcnt;
                for (uint8_t i = 0u; i < rcnt; i++) {
                    uint8_t idx = (uint8_t)(rcnt - 1u - i);
                    out->fields[i] = rev[idx];
                    if (rev_union[idx]) { out->union_mask |= (uint8_t)(1u << i); }
                    if (i > 0u && rev_deref[idx]) { out->deref_mask |= (uint8_t)(1u << i); }
                }
            } else if (overflow) {
                out->via_deref = saw_deref;
            }
            return true;
        }
        if (cur->kind == EXPR_MEMBER) {
            const ZeusExpr *base = cur->member.base;
            const ZeusType *bt = (base != NULL) ? base->type : NULL;
            if (cur->member.is_arrow && bt != NULL && bt->kind == TY_PTR) { bt = bt->base; }
            if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
            if (cur->member.is_arrow) {
                saw_deref = true;
                if (out_addr_base != NULL && *out_addr_base == NULL) {
                    *out_addr_base = base;
                }
            }
            if (bt != NULL && (bt->kind == TY_STRUCT || bt->kind == TY_UNION) &&
                cur->member.field != NULL) {
                if (rcnt < SC_EVAL_MAX_FIELDS) {
                    rev[rcnt] = cur->member.field;
                    rev_union[rcnt] = (bt->kind == TY_UNION);
                    rev_deref[rcnt] = cur->member.is_arrow;
                    rcnt++;
                } else {
                    overflow = true;
                }
            } else {
                overflow = true;
            }
            cur = base;
            continue;
        }
        if (cur->kind == EXPR_UNARY && cur->unary.op == UN_DEREF) {
            saw_deref = true;
            if (out_addr_base != NULL && *out_addr_base == NULL) {
                *out_addr_base = cur->unary.operand;
            }
            const ZeusExpr *op = cur->unary.operand;
            while (op != NULL && op->kind == EXPR_CAST && op->cast.is_implicit) {
                op = op->cast.operand;
            }
            if (op != NULL && op->kind == EXPR_MEMBER && !overflow && rcnt > 0u) {
                rev_deref[rcnt - 1u] = true;
                cur = op;
                continue;
            }
            if (op != NULL && op->kind == EXPR_VAR && op->var != NULL) {
                memset(out, 0, sizeof(*out));
                out->var_id = op->var->id;
                out->via_deref = (op->var->type == NULL || op->var->type->kind != TY_ARRAY);
                out->has_const_idx = true;
                out->const_idx = 0;
                if (!overflow && rcnt > 0u) {
                    out->field_count = rcnt;
                    for (uint8_t i = 0u; i < rcnt; i++) {
                        uint8_t idx = (uint8_t)(rcnt - 1u - i);
                        out->fields[i] = rev[idx];
                        if (rev_union[idx]) { out->union_mask |= (uint8_t)(1u << i); }
                        if (i > 0u && rev_deref[idx]) { out->deref_mask |= (uint8_t)(1u << i); }
                    }
                }
                return true;
            }
            /* Pointer arithmetic deref `a[i]` / `p[i]` / `*(p + i)` */
            if (op != NULL && op->kind == EXPR_BINARY &&
                (op->binary.op == BIN_ADD || op->binary.op == BIN_SUB)) {
                bool lhs_is_ptr = (op->binary.lhs != NULL && op->binary.lhs->type != NULL &&
                                   op->binary.lhs->type->kind == TY_PTR);
                const ZeusExpr *pe = lhs_is_ptr ? op->binary.lhs : op->binary.rhs;
                const ZeusExpr *ie = lhs_is_ptr ? op->binary.rhs : op->binary.lhs;
                while (pe != NULL && pe->kind == EXPR_CAST && pe->cast.is_implicit) {
                    pe = pe->cast.operand;
                }
                while (ie != NULL && ie->kind == EXPR_CAST && ie->cast.is_implicit) {
                    ie = ie->cast.operand;
                }
                bool has_ci = (ie != NULL && ie->kind == EXPR_INT_LIT);
                int64_t ci = 0;
                if (has_ci) {
                    ci = (op->binary.op == BIN_SUB) ? -(int64_t)ie->int_val : (int64_t)ie->int_val;
                }
                if (pe != NULL && pe->kind == EXPR_VAR && pe->var != NULL) {
                    memset(out, 0, sizeof(*out));
                    out->var_id = pe->var->id;
                    out->via_deref = (pe->var->type == NULL || pe->var->type->kind != TY_ARRAY);
                    out->has_const_idx = has_ci;
                    out->const_idx = ci;
                    return true;
                }
                if (pe != NULL && pe->kind == EXPR_MEMBER) {
                    EvalAccess base_acc;
                    if (extract_eval_access(pe, &base_acc, NULL)) {
                        *out = base_acc;
                        out->has_const_idx = has_ci;
                        out->const_idx = ci;
                        return true;
                    }
                }
            }
            return false;
        }
        break;
    }
    return false;
}

static void collect_lval_write(const ZeusExpr *lv, EvalAccess *arr, uint32_t *cnt) {
    EvalAccess acc;
    if (extract_eval_access(lv, &acc, NULL)) {
        touch_add_access(arr, cnt, &acc);
        return;
    }
    while (lv != NULL) {
        if (lv->kind == EXPR_VAR && lv->var != NULL) {
            memset(&acc, 0, sizeof(acc));
            acc.var_id = lv->var->id;
            touch_add_access(arr, cnt, &acc);
            return;
        }
        if (lv->kind == EXPR_MEMBER) { lv = lv->member.base; continue; }
        if (lv->kind == EXPR_UNARY && lv->unary.op == UN_DEREF) {
            lv = lv->unary.operand;
            continue;
        }
        if (lv->kind == EXPR_BINARY && (lv->binary.op == BIN_ADD || lv->binary.op == BIN_SUB)) {
            lv = lv->binary.lhs;
            continue;
        }
        if (lv->kind == EXPR_CAST) { lv = lv->cast.operand; continue; }
        break;
    }
}

/* Record the pointee region a non-const pointer argument to an impure call may mutate.
 * Passing pointer `p` by value can mutate `*p` (via_deref=true), NOT the local variable `p` itself.
 * Passing `&s.f` can only mutate `s.f`; passing an array `a` can mutate `a`. */
static void collect_call_arg_mut(const ZeusExpr *arg, EvalAccess *arr, uint32_t *cnt) {
    while (arg != NULL && arg->kind == EXPR_CAST && arg->cast.is_implicit) {
        arg = arg->cast.operand;
    }
    if (arg == NULL) { return; }
    if (arg->kind == EXPR_UNARY && arg->unary.op == UN_ADDR) {
        collect_lval_write(arg->unary.operand, arr, cnt);
        return;
    }
    if (arg->kind == EXPR_VAR && arg->var != NULL) {
        EvalAccess acc;
        memset(&acc, 0, sizeof(acc));
        acc.var_id = arg->var->id;
        acc.via_deref = (arg->var->type == NULL || arg->var->type->kind != TY_ARRAY);
        touch_add_access(arr, cnt, &acc);
        return;
    }
    if (arg->kind == EXPR_MEMBER) {
        /* Passing `p->child` (a pointer field) to an impure callee can mutate memory reachable
         * through `p->child`, NOT the local variable `p` itself! */
        EvalAccess acc;
        if (extract_eval_access(arg, &acc, NULL)) {
            if (arg->type != NULL && arg->type->kind == TY_PTR) {
                /* Mutating *p->child does not overwrite the pointer field p->child itself,
                 * nor the pointer variable p; only an array field `p->buf` decays to &p->buf[0]. */
                if (!acc.via_deref) {
                    acc.via_deref = true;
                }
            }
            touch_add_access(arr, cnt, &acc);
        }
        return;
    }
    if (arg->kind == EXPR_BINARY && (arg->binary.op == BIN_ADD || arg->binary.op == BIN_SUB)) {
        const ZeusExpr *pe = (arg->binary.lhs != NULL && arg->binary.lhs->type != NULL &&
                              arg->binary.lhs->type->kind == TY_PTR)
                                 ? arg->binary.lhs : arg->binary.rhs;
        collect_call_arg_mut(pe, arr, cnt);
    }
}

/* ZEUS-044: Check if a defined Safe C helper function is strictly read-only / side-effect-free
 * (no writes through pointers or to globals/statics, no impure calls, no atomics/asm/locks) so
 * multiple disjoint calls like `mvmm_cstr_from_buf(a, sizeof(a)), mvmm_cstr_from_buf(b, sizeof(b))`
 * in one argument list do not trigger false-positive [SC0112]. */
static bool lval_is_pure_local_var(const ZeusExpr *lv) {
    while (lv != NULL) {
        if (lv->kind == EXPR_VAR && lv->var != NULL) {
            return lv->var->static_global == NULL &&
                   (lv->var->type == NULL || (!lv->var->type->is_volatile && !lv->var->type->is_atomic));
        }
        if (lv->kind == EXPR_MEMBER && !lv->member.is_arrow) {
            lv = lv->member.base;
            continue;
        }
        return false;
    }
    return false;
}

static bool ptr_is_pure_local_var(const ZeusExpr *p) {
    while (p != NULL) {
        if (p->kind == EXPR_CAST) { p = p->cast.operand; continue; }
        if (p->kind == EXPR_UNARY && p->unary.op == UN_ADDR) {
            return lval_is_pure_local_var(p->unary.operand);
        }
        if (p->kind == EXPR_BINARY && (p->binary.op == BIN_ADD || p->binary.op == BIN_SUB)) {
            if (p->binary.lhs != NULL && p->binary.lhs->type != NULL &&
                (p->binary.lhs->type->kind == TY_PTR || p->binary.lhs->type->kind == TY_ARRAY)) {
                p = p->binary.lhs;
                continue;
            }
            p = p->binary.rhs;
            continue;
        }
        if (p->kind == EXPR_VAR && p->var != NULL && p->var->type != NULL &&
            p->var->type->kind == TY_ARRAY) {
            return lval_is_pure_local_var(p);
        }
        if (p->kind == EXPR_MEMBER && !p->member.is_arrow &&
            p->type != NULL && p->type->kind == TY_ARRAY) {
            return lval_is_pure_local_var(p);
        }
        return false;
    }
    return false;
}

static bool func_is_readonly_helper(SubsetState *st, const ZeusFunc *cf, uint32_t call_depth);
static bool ro_init_ok(SubsetState *st, const ZeusInit *init, uint32_t ast_depth, uint32_t call_depth);

static bool ro_expr_ok(SubsetState *st, const ZeusExpr *e, uint32_t ast_depth, uint32_t call_depth) {
    if (e == NULL || ast_depth > 48u) { return e == NULL; }
    if (e->type != NULL && (e->type->is_volatile || e->type->is_atomic)) { return false; }
    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_VAR:
        case EXPR_GLOBAL:
        case EXPR_FUNC_REF:
            return true;
        case EXPR_CAST:
            return ro_expr_ok(st, e->cast.operand, ast_depth + 1u, call_depth);
        case EXPR_UNARY:
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                return lval_is_pure_local_var(e->unary.operand) &&
                       ro_expr_ok(st, e->unary.operand, ast_depth + 1u, call_depth);
            }
            return ro_expr_ok(st, e->unary.operand, ast_depth + 1u, call_depth);
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            return lval_is_pure_local_var(e->unary.operand) &&
                   ro_expr_ok(st, e->unary.operand, ast_depth + 1u, call_depth);
        case EXPR_ASSIGN:
            return lval_is_pure_local_var(e->assign.lhs) &&
                   ro_expr_ok(st, e->assign.lhs, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->assign.rhs, ast_depth + 1u, call_depth);
        case EXPR_MEMBER:
            return ro_expr_ok(st, e->member.base, ast_depth + 1u, call_depth);
        case EXPR_COMPOUND_LIT:
            return ro_init_ok(st, e->compound_lit.init, ast_depth + 1u, call_depth);
        case EXPR_BINARY:
            return ro_expr_ok(st, e->binary.lhs, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->binary.rhs, ast_depth + 1u, call_depth);
        case EXPR_TERNARY:
            return ro_expr_ok(st, e->ternary.cond, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->ternary.then_expr, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->ternary.else_expr, ast_depth + 1u, call_depth);
        case EXPR_COMMA:
            return ro_expr_ok(st, e->comma.lhs, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->comma.rhs, ast_depth + 1u, call_depth);
        case EXPR_SAFEC_INTRINSIC:
            return ro_expr_ok(st, e->safec_intr.arg0, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->safec_intr.arg1, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, e->safec_intr.arg2, ast_depth + 1u, call_depth);
        case EXPR_CALL: {
            if (e->call.callee == NULL || e->call.callee->kind != EXPR_FUNC_REF ||
                e->call.callee->func_ref == NULL) {
                return false;
            }
            const ZeusFunc *callee = e->call.callee->func_ref;
            bool is_local_memop = (callee->name.ptr != NULL &&
                                   (strcmp(callee->name.ptr, "memcpy") == 0 ||
                                    strcmp(callee->name.ptr, "memset") == 0) &&
                                   e->call.arg_count >= 2u &&
                                   ptr_is_pure_local_var(e->call.args[0]));
            const ZeusSafeCUserContract *uc =
                (st != NULL && st->sc != NULL && st->sc->user_contracts != NULL && callee->name.ptr != NULL)
                    ? zeus_safec_user_contract_find(st->sc->user_contracts, callee->name.ptr)
                    : NULL;
            bool uc_pure = (uc != NULL && (uc->flags & (SC_CONTRACT_FLAG_PURE | SC_CONTRACT_FLAG_READS_ONLY)) != 0u);
            bool pure_callee = is_local_memop || uc_pure ||
                               (callee->safec != NULL &&
                                (callee->safec->is_pure || callee->safec->is_const_fn)) ||
                               sc_libc_is_pure(callee->name.ptr) ||
                               func_is_readonly_helper(st, callee, call_depth + 1u);
            if (!pure_callee) { return false; }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                if (!ro_expr_ok(st, e->call.args[i], ast_depth + 1u, call_depth)) { return false; }
            }
            return true;
        }
        default:
            return false;
    }
}

static bool ro_init_ok(SubsetState *st, const ZeusInit *init, uint32_t ast_depth, uint32_t call_depth) {
    if (init == NULL || ast_depth > 48u) { return init == NULL; }
    if (init->kind == INIT_EXPR) { return ro_expr_ok(st, init->expr, ast_depth + 1u, call_depth); }
    if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            if (!ro_init_ok(st, it->value, ast_depth + 1u, call_depth)) { return false; }
        }
        return true;
    }
    return false;
}

static bool ro_stmt_ok(SubsetState *st, const ZeusStmt *s, uint32_t ast_depth, uint32_t call_depth) {
    if (s == NULL || ast_depth > 48u) { return s == NULL; }
    switch (s->kind) {
        case STMT_EMPTY:
        case STMT_BREAK:
        case STMT_CONTINUE:
        case STMT_GOTO:
            return true;
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                if (!ro_stmt_ok(st, c, ast_depth + 1u, call_depth)) { return false; }
            }
            return true;
        case STMT_VAR_DECL:
            if (s->var_decl.var != NULL && s->var_decl.var->static_global != NULL) { return false; }
            return ro_init_ok(st, s->var_decl.init, ast_depth + 1u, call_depth);
        case STMT_EXPR:
            return ro_expr_ok(st, s->expr, ast_depth + 1u, call_depth);
        case STMT_RETURN:
            return ro_expr_ok(st, s->ret.value, ast_depth + 1u, call_depth);
        case STMT_IF:
            return ro_expr_ok(st, s->if_stmt.cond, ast_depth + 1u, call_depth) &&
                   ro_stmt_ok(st, s->if_stmt.then_stmt, ast_depth + 1u, call_depth) &&
                   ro_stmt_ok(st, s->if_stmt.else_stmt, ast_depth + 1u, call_depth);
        case STMT_WHILE:
        case STMT_DO_WHILE:
            return ro_expr_ok(st, s->loop.cond, ast_depth + 1u, call_depth) &&
                   ro_stmt_ok(st, s->loop.body, ast_depth + 1u, call_depth);
        case STMT_FOR:
            return ro_stmt_ok(st, s->for_stmt.init, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, s->for_stmt.cond, ast_depth + 1u, call_depth) &&
                   ro_expr_ok(st, s->for_stmt.post, ast_depth + 1u, call_depth) &&
                   ro_stmt_ok(st, s->for_stmt.body, ast_depth + 1u, call_depth);
        case STMT_SWITCH:
            return ro_expr_ok(st, s->switch_stmt.cond, ast_depth + 1u, call_depth) &&
                   ro_stmt_ok(st, s->switch_stmt.body, ast_depth + 1u, call_depth);
        case STMT_CASE:
        case STMT_DEFAULT:
            return ro_stmt_ok(st, s->case_stmt.body, ast_depth + 1u, call_depth);
        case STMT_LABEL:
            return ro_stmt_ok(st, s->label_stmt.body, ast_depth + 1u, call_depth);
        default:
            return false;
    }
}

static bool func_is_readonly_helper(SubsetState *st, const ZeusFunc *cf, uint32_t call_depth) {
    if (st == NULL || cf == NULL || call_depth > 8u) { return false; }
    if (!cf->is_defined || cf->body == NULL ||
        (!cf->is_static && sc_func_is_system_or_legacy(cf))) {
        return false;
    }
    if (cf->safec != NULL &&
        (cf->safec->acquires_locks != NULL ||
         cf->safec->releases_locks != NULL)) {
        return false;
    }
    if (st->fn_pure_cache == NULL && st->sc != NULL && st->sc->prog != NULL &&
        st->sc->prog->func_count > 0u) {
        st->fn_pure_cap = st->sc->prog->func_count;
        st->fn_pure_cache = ZEUS_ARENA_NEW_ARRAY(st->sc->arena, uint8_t, st->fn_pure_cap);
    }
    if (st->fn_pure_cache != NULL && cf->id < st->fn_pure_cap &&
        st->fn_pure_cache[cf->id] != 0u) {
        return st->fn_pure_cache[cf->id] == 2u;
    }
    /* Mark visiting (impure) first to break recursion cycles safely */
    if (st->fn_pure_cache != NULL && cf->id < st->fn_pure_cap) {
        st->fn_pure_cache[cf->id] = 1u;
    }
    const ZeusType *ft = cf->type;
    if (ft == NULL || ft->kind != TY_FUNC || ft->is_variadic) { return false; }
    /* Disallow _Owned / _Empties / _Resets_pool params (consuming/mutating contracts).
     * Non-const plain pointer params are allowed for static helpers because ro_stmt_ok
     * strictly verifies that zero writes occur through any pointer or global (P1-9 / ZEUS-046). */
    for (uint32_t i = 0u; i < ft->param_count; i++) {
        const ZeusType *pt = ft->param_types[i];
        if (pt != NULL && pt->kind == TY_PTR) {
            if (sc_type_is_owned(pt) ||
                sc_type_ptr_kind(pt) == SC_PTR_EMPTIES ||
                sc_type_ptr_kind(pt) == SC_PTR_RESETS_POOL) {
                return false;
            }
            if (!cf->is_static && (pt->base == NULL || !pt->base->is_const)) {
                return false;
            }
        }
    }
    bool ok = ro_stmt_ok(st, cf->body, 0u, call_depth);
    if (st->fn_pure_cache != NULL && cf->id < st->fn_pure_cap) {
        st->fn_pure_cache[cf->id] = ok ? 2u : 1u;
    }
    return ok;
}

static void collect_eval_touch(SubsetState *st, const ZeusExpr *e, EvalTouch *t) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_VAR:
            if (e->var != NULL) {
                EvalAccess acc;
                memset(&acc, 0, sizeof(acc));
                acc.var_id = e->var->id;
                touch_add_access(t->reads, &t->read_count, &acc);
            }
            break;
        case EXPR_GLOBAL:
            t->reads_memory = true;
            break;
        case EXPR_UNARY:
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                collect_lval_write(e->unary.operand, t->writes, &t->write_count);
                collect_eval_touch(st, e->unary.operand, t);
            } else if (e->unary.op == UN_ADDR) {
                const ZeusExpr *addr_base = NULL;
                EvalAccess acc;
                if (extract_eval_access(e->unary.operand, &acc, &addr_base)) {
                    touch_add_access(t->reads, &t->read_count, &acc);
                    if (addr_base != NULL) { collect_eval_touch(st, addr_base, t); }
                } else {
                    collect_lval_write(e->unary.operand, t->reads, &t->read_count);
                }
            } else if (e->unary.op == UN_DEREF) {
                t->reads_memory = true;
                EvalAccess acc;
                if (extract_eval_access(e, &acc, NULL)) {
                    touch_add_access(t->reads, &t->read_count, &acc);
                }
                collect_eval_touch(st, e->unary.operand, t);
            } else {
                collect_eval_touch(st, e->unary.operand, t);
            }
            break;
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            collect_lval_write(e->unary.operand, t->writes, &t->write_count);
            collect_eval_touch(st, e->unary.operand, t);
            break;
        case EXPR_SAFEC_TAKE:
            collect_lval_write(e->safec_take.lval, t->writes, &t->write_count);
            collect_eval_touch(st, e->safec_take.lval, t);
            t->has_impure_call = true;
            break;
        case EXPR_ASSIGN:
            collect_lval_write(e->assign.lhs, t->writes, &t->write_count);
            if (e->assign.is_compound) {
                collect_eval_touch(st, e->assign.lhs, t);
            } else {
                const ZeusExpr *addr_base = NULL;
                EvalAccess acc;
                if (extract_eval_access(e->assign.lhs, &acc, &addr_base)) {
                    if (addr_base != NULL) { collect_eval_touch(st, addr_base, t); }
                } else {
                    collect_eval_touch(st, e->assign.lhs, t);
                }
            }
            collect_eval_touch(st, e->assign.rhs, t);
            break;
        case EXPR_MEMBER: {
            if (e->member.is_arrow) { t->reads_memory = true; }
            const ZeusExpr *addr_base = NULL;
            EvalAccess acc;
            if (extract_eval_access(e, &acc, &addr_base)) {
                touch_add_access(t->reads, &t->read_count, &acc);
                if (addr_base != NULL) {
                    collect_eval_touch(st, addr_base, t);
                }
            } else {
                collect_eval_touch(st, e->member.base, t);
            }
            break;
        }
        case EXPR_BINARY:
            collect_eval_touch(st, e->binary.lhs, t);
            collect_eval_touch(st, e->binary.rhs, t);
            break;
        case EXPR_TERNARY:
            collect_eval_touch(st, e->ternary.cond, t);
            collect_eval_touch(st, e->ternary.then_expr, t);
            collect_eval_touch(st, e->ternary.else_expr, t);
            break;
        case EXPR_CAST:
            collect_eval_touch(st, e->cast.operand, t);
            break;
        case EXPR_COMMA:
            collect_eval_touch(st, e->comma.lhs, t);
            collect_eval_touch(st, e->comma.rhs, t);
            break;
        case EXPR_CALL: {
            bool is_explicit_pure = false;
            bool is_ro_helper = false;
            if (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref != NULL) {
                const ZeusFunc *cf = e->call.callee->func_ref;
                const ZeusSafeCUserContract *uc =
                    (st != NULL && st->sc != NULL && st->sc->user_contracts != NULL && cf->name.ptr != NULL)
                        ? zeus_safec_user_contract_find(st->sc->user_contracts, cf->name.ptr)
                        : NULL;
                if ((cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) ||
                    sc_libc_is_pure(cf->name.ptr) ||
                    (uc != NULL && (uc->flags & SC_CONTRACT_FLAG_PURE) != 0u)) {
                    is_explicit_pure = true;
                } else if ((uc != NULL && (uc->flags & SC_CONTRACT_FLAG_READS_ONLY) != 0u) ||
                           func_is_readonly_helper(st, cf, 0u)) {
                    is_ro_helper = true;
                }
            }
            if (is_ro_helper) {
                t->has_ro_call = true;
            } else if (!is_explicit_pure) {
                t->has_impure_call = true;
            }
            bool is_pure = is_explicit_pure || is_ro_helper;
            collect_eval_touch(st, e->call.callee, t);
            const ZeusFunc *cf_call = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                         ? e->call.callee->func_ref : NULL;
            const ZeusType *ft_call = (cf_call != NULL) ? cf_call->type : NULL;
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                collect_eval_touch(st, e->call.args[i], t);
                const ZeusType *pt = (ft_call != NULL && ft_call->kind == TY_FUNC &&
                                     i < ft_call->param_count)
                                        ? ft_call->param_types[i] : e->call.args[i]->type;
                if (!is_pure && pt != NULL && pt->kind == TY_PTR &&
                    (pt->base == NULL || !pt->base->is_const)) {
                    collect_call_arg_mut(e->call.args[i], t->writes, &t->write_count);
                }
            }
            break;
        }
        case EXPR_SAFEC_INTRINSIC:
            collect_eval_touch(st, e->safec_intr.arg0, t);
            collect_eval_touch(st, e->safec_intr.arg1, t);
            collect_eval_touch(st, e->safec_intr.arg2, t);
            break;
        default:
            break;
    }
}

static bool touches_conflict(const EvalTouch *a, const EvalTouch *b, bool in_call_args) {
    (void)in_call_args;
    if (a->has_impure_call && b->has_impure_call) { return true; }
    if (a->has_impure_call && b->has_ro_call) { return true; }
    /* P1-9 (ZEUS-046): Two read-only / pure getters never mutate memory and cannot conflict
     * with each other in any expression (e.g. `getter(a) != getter(b)` or multi-getter calls). */
    for (uint32_t i = 0u; i < a->write_count; i++) {
        for (uint32_t j = 0u; j < b->read_count; j++) {
            if (eval_access_overlaps(&a->writes[i], &b->reads[j])) { return true; }
        }
        for (uint32_t j = 0u; j < b->write_count; j++) {
            if (eval_access_overlaps(&a->writes[i], &b->writes[j])) { return true; }
        }
    }
    return false;
}

static void check_unsequenced_pair(SubsetState *st, ZeusSourceLoc loc,
                                   const ZeusExpr *e1, const ZeusExpr *e2,
                                   bool in_call_args) {
    EvalTouch t1, t2;
    memset(&t1, 0, sizeof(t1));
    memset(&t2, 0, sizeof(t2));
    collect_eval_touch(st, e1, &t1);
    collect_eval_touch(st, e2, &t2);
    if (touches_conflict(&t1, &t2, in_call_args) || touches_conflict(&t2, &t1, in_call_args)) {
        (void)sc_error(st->sc, 112u, loc, false,
                       "unsequenced modification and access in the same expression (evaluation order is unspecified)",
                       "evaluate the mutating or _Take() subexpression in a separate statement before use");
    }
}

/* Campaign 22 (C19-1): For simple assignment `lhs = rhs` (ISO C11 6.5.16p3), evaluating
 * `lhs` only computes its lvalue designation and does NOT read the stored value of a plain
 * variable or non-arrow struct member chain. Collect only subexpressions actually evaluated
 * to locate `lhs` (e.g., pointer in `p->f`, index/base in `a[i]` / `*p`). */
static void collect_assign_lhs_addr_touch(SubsetState *st, const ZeusExpr *lhs, EvalTouch *t) {
    while (lhs != NULL) {
        if (lhs->kind == EXPR_VAR || lhs->kind == EXPR_GLOBAL) {
            return;
        }
        if (lhs->kind == EXPR_CAST) {
            lhs = lhs->cast.operand;
            continue;
        }
        if (lhs->kind == EXPR_MEMBER) {
            if (lhs->member.is_arrow) {
                t->reads_memory = true;
                collect_eval_touch(st, lhs->member.base, t);
                return;
            }
            lhs = lhs->member.base;
            continue;
        }
        if (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF) {
            collect_eval_touch(st, lhs->unary.operand, t);
            return;
        }
        collect_eval_touch(st, lhs, t);
        return;
    }
}

static bool same_direct_lval(const ZeusExpr *a, const ZeusExpr *b) {
    while (a != NULL && a->kind == EXPR_CAST && a->cast.is_implicit) { a = a->cast.operand; }
    while (b != NULL && b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
    if (a == NULL || b == NULL || a->kind != b->kind) { return false; }
    if (a->kind == EXPR_VAR) {
        return a->var != NULL && b->var != NULL && a->var->id == b->var->id;
    }
    if (a->kind == EXPR_MEMBER && !a->member.is_arrow && !b->member.is_arrow) {
        return a->member.field == b->member.field &&
               same_direct_lval(a->member.base, b->member.base);
    }
    return false;
}

static bool direct_lval_overlaps(const ZeusExpr *a, const ZeusExpr *b) {
    while (a != NULL && a->kind == EXPR_CAST && a->cast.is_implicit) { a = a->cast.operand; }
    while (b != NULL && b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
    if (a == NULL || b == NULL) { return false; }
    EvalAccess ea, eb;
    if (extract_eval_access(a, &ea, NULL) && extract_eval_access(b, &eb, NULL)) {
        return eval_access_overlaps(&ea, &eb);
    }
    if (same_direct_lval(a, b)) { return true; }
    for (const ZeusExpr *cur = a; cur != NULL && cur->kind == EXPR_MEMBER && !cur->member.is_arrow; ) {
        cur = cur->member.base;
        while (cur != NULL && cur->kind == EXPR_CAST && cur->cast.is_implicit) { cur = cur->cast.operand; }
        if (same_direct_lval(cur, b)) { return true; }
    }
    for (const ZeusExpr *cur = b; cur != NULL && cur->kind == EXPR_MEMBER && !cur->member.is_arrow; ) {
        cur = cur->member.base;
        while (cur != NULL && cur->kind == EXPR_CAST && cur->cast.is_implicit) { cur = cur->cast.operand; }
        if (same_direct_lval(a, cur)) { return true; }
    }
    return false;
}

/* Check whether `e` contains a side effect targeting `lhs` that is NOT sequenced before
 * the value computation of `e` (so it would conflict with an enclosing `lhs = e` store).
 * Per ISO C11 6.5.2.2p10, arguments and function calls are sequenced before the call's
 * return value computation, so `head = passthrough(_Take(head))` is well-defined. */
static bool expr_has_unsequenced_write_to_lval(const ZeusExpr *e, const ZeusExpr *lhs,
                                               uint32_t depth) {
    if (e == NULL || lhs == NULL || depth > 64u) { return false; }
    switch (e->kind) {
        case EXPR_CALL:
            return false;
        case EXPR_COMMA:
            return expr_has_unsequenced_write_to_lval(e->comma.rhs, lhs, depth + 1u);
        case EXPR_TERNARY:
            return expr_has_unsequenced_write_to_lval(e->ternary.then_expr, lhs, depth + 1u) ||
                   expr_has_unsequenced_write_to_lval(e->ternary.else_expr, lhs, depth + 1u);
        case EXPR_BINARY:
            return expr_has_unsequenced_write_to_lval(e->binary.lhs, lhs, depth + 1u) ||
                   expr_has_unsequenced_write_to_lval(e->binary.rhs, lhs, depth + 1u);
        case EXPR_UNARY:
            if ((e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) &&
                direct_lval_overlaps(lhs, e->unary.operand)) {
                return true;
            }
            return expr_has_unsequenced_write_to_lval(e->unary.operand, lhs, depth + 1u);
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            if (direct_lval_overlaps(lhs, e->unary.operand)) { return true; }
            return expr_has_unsequenced_write_to_lval(e->unary.operand, lhs, depth + 1u);
        case EXPR_SAFEC_TAKE:
            if (direct_lval_overlaps(lhs, e->safec_take.lval)) { return true; }
            return expr_has_unsequenced_write_to_lval(e->safec_take.lval, lhs, depth + 1u);
        case EXPR_ASSIGN:
            if (direct_lval_overlaps(lhs, e->assign.lhs)) { return true; }
            return expr_has_unsequenced_write_to_lval(e->assign.lhs, lhs, depth + 1u) ||
                   expr_has_unsequenced_write_to_lval(e->assign.rhs, lhs, depth + 1u);
        case EXPR_CAST:
            return expr_has_unsequenced_write_to_lval(e->cast.operand, lhs, depth + 1u);
        case EXPR_MEMBER:
            return expr_has_unsequenced_write_to_lval(e->member.base, lhs, depth + 1u);
        case EXPR_SAFEC_INTRINSIC:
            return expr_has_unsequenced_write_to_lval(e->safec_intr.arg0, lhs, depth + 1u) ||
                   expr_has_unsequenced_write_to_lval(e->safec_intr.arg1, lhs, depth + 1u) ||
                   expr_has_unsequenced_write_to_lval(e->safec_intr.arg2, lhs, depth + 1u);
        default:
            return false;
    }
}

static void check_unsequenced_assign(SubsetState *st, ZeusSourceLoc loc,
                                     const ZeusExpr *lhs, const ZeusExpr *rhs,
                                     bool is_compound) {
    if (is_compound) {
        check_unsequenced_pair(st, loc, lhs, rhs, false);
        return;
    }
    EvalTouch t_lhs, t_rhs;
    memset(&t_lhs, 0, sizeof(t_lhs));
    memset(&t_rhs, 0, sizeof(t_rhs));
    collect_assign_lhs_addr_touch(st, lhs, &t_lhs);
    collect_eval_touch(st, rhs, &t_rhs);
    if (touches_conflict(&t_lhs, &t_rhs, false) || touches_conflict(&t_rhs, &t_lhs, false) ||
        expr_has_unsequenced_write_to_lval(rhs, lhs, 0u)) {
        (void)sc_error(st->sc, 112u, loc, false,
                       "unsequenced modification and access in the same expression (evaluation order is unspecified)",
                       "evaluate the mutating or _Take() subexpression in a separate statement before use");
    }
}

/* =========================================================================
 * printf / scanf Format String Verification
 * ========================================================================= */

typedef enum FmtLenMod {
    FMT_LEN_NONE = 0,
    FMT_LEN_HH,
    FMT_LEN_H,
    FMT_LEN_L,
    FMT_LEN_LL,
    FMT_LEN_J,
    FMT_LEN_Z,
    FMT_LEN_T,
    FMT_LEN_CAP_L
} FmtLenMod;

static bool parse_fmt_len_mod(const char *fmt, size_t flen, size_t *io_i, FmtLenMod *out_mod) {
    size_t i = *io_i;
    *out_mod = FMT_LEN_NONE;
    if (i >= flen) { return true; }
    if (fmt[i] == 'h') {
        i++;
        if (i < flen && fmt[i] == 'h') { i++; *out_mod = FMT_LEN_HH; }
        else { *out_mod = FMT_LEN_H; }
    } else if (fmt[i] == 'l') {
        i++;
        if (i < flen && fmt[i] == 'l') { i++; *out_mod = FMT_LEN_LL; }
        else { *out_mod = FMT_LEN_L; }
    } else if (fmt[i] == 'j') {
        i++; *out_mod = FMT_LEN_J;
    } else if (fmt[i] == 'z') {
        i++; *out_mod = FMT_LEN_Z;
    } else if (fmt[i] == 't') {
        i++; *out_mod = FMT_LEN_T;
    } else if (fmt[i] == 'L') {
        i++; *out_mod = FMT_LEN_CAP_L;
    }
    *io_i = i;
    return true;
}

static bool scanf_pointee_matches(const ZeusTarget *target, FmtLenMod lm, char conv,
                                  const ZeusType *pt) {
    if (pt == NULL || pt->is_const || pt->kind == TY_PTR || pt->kind == TY_BOOL) {
        return false;
    }
    uint64_t psz = (target != NULL && target->ptr_size > 0u) ? (uint64_t)target->ptr_size : 8u;
    if (conv == 'd' || conv == 'i') {
        if (!zeus_type_is_integer(pt)) { return false; }
        switch (lm) {
            case FMT_LEN_NONE: return pt->kind == TY_INT;
            case FMT_LEN_HH:   return pt->kind == TY_SCHAR || pt->kind == TY_CHAR;
            case FMT_LEN_H:    return pt->kind == TY_SHORT;
            case FMT_LEN_L:    return pt->kind == TY_LONG;
            case FMT_LEN_LL:   return pt->kind == TY_LLONG;
            case FMT_LEN_J:    return pt->size == 8u && !pt->is_unsigned;
            case FMT_LEN_Z:    return pt->size == psz;
            case FMT_LEN_T:    return pt->size == psz && !pt->is_unsigned;
            case FMT_LEN_CAP_L: return false;
        }
        return false;
    }
    if (conv == 'u' || conv == 'o' || conv == 'x' || conv == 'X') {
        if (!zeus_type_is_integer(pt)) { return false; }
        switch (lm) {
            case FMT_LEN_NONE: return pt->kind == TY_UINT;
            case FMT_LEN_HH:   return pt->kind == TY_UCHAR;
            case FMT_LEN_H:    return pt->kind == TY_USHORT;
            case FMT_LEN_L:    return pt->kind == TY_ULONG;
            case FMT_LEN_LL:   return pt->kind == TY_ULLONG;
            case FMT_LEN_J:    return pt->size == 8u && pt->is_unsigned;
            case FMT_LEN_Z:    return pt->size == psz && pt->is_unsigned;
            case FMT_LEN_T:    return pt->size == psz;
            case FMT_LEN_CAP_L: return false;
        }
        return false;
    }
    if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' ||
        conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
        switch (lm) {
            case FMT_LEN_NONE:  return pt->kind == TY_FLOAT;
            case FMT_LEN_L:     return pt->kind == TY_DOUBLE;
            case FMT_LEN_CAP_L: return pt->kind == TY_LDOUBLE;
            default:            return false;
        }
    }
    return false;
}

static bool extract_scanf_char_dest_cap(const ZeusExpr *ae, uint64_t *out_cap) {
    while (ae != NULL && ae->kind == EXPR_CAST && ae->cast.is_implicit) {
        ae = ae->cast.operand;
    }
    if (ae != NULL && ae->kind == EXPR_UNARY && ae->unary.op == UN_ADDR &&
        ae->unary.operand != NULL && ae->unary.operand->type != NULL) {
        const ZeusType *ot = ae->unary.operand->type;
        if (ot->kind == TY_ARRAY && !ot->is_incomplete && is_byte_char_type(ot->base)) {
            *out_cap = ot->array_len;
            return true;
        }
        if (is_byte_char_type(ot)) {
            *out_cap = 1u;
            return true;
        }
    }
    return false;
}

static void check_printf_scanf_call(SubsetState *st, const ZeusExpr *call,
                                    bool is_scanf, uint32_t fmt_idx, uint32_t first_va_idx) {
    if (fmt_idx >= call->call.arg_count) { return; }
    const ZeusExpr *fmt_e = call->call.args[fmt_idx];
    while (fmt_e != NULL && fmt_e->kind == EXPR_CAST && fmt_e->cast.is_implicit) {
        fmt_e = fmt_e->cast.operand;
    }
    if (fmt_e == NULL || fmt_e->kind != EXPR_STR_LIT || fmt_e->str_val.ptr == NULL) {
        /* Allow v*printf/v*scanf wrappers annotated with __attribute__((format(...)))
         * to forward their own verified format parameter (first_va_idx == 0 means va_list). */
        if (first_va_idx == 0u && fmt_e != NULL && fmt_e->kind == EXPR_VAR &&
            fmt_e->var != NULL && st->cur_fn != NULL && st->cur_fn->safec != NULL &&
            st->cur_fn->safec->has_format && st->cur_fn->safec->format_is_scanf == is_scanf &&
            st->cur_fn->safec->format_str_idx > 0u) {
            uint32_t fi_enc = st->cur_fn->safec->format_str_idx - 1u;
            if (fi_enc < st->cur_fn->param_count && st->cur_fn->params != NULL &&
                st->cur_fn->params[fi_enc] == fmt_e->var) {
                return;
            }
        }
        (void)sc_error(st->sc, 160u, call->loc, false,
                       "format string in printf/scanf call must be a string literal",
                       "pass a compile-time string literal format (e.g. printf(\"%s\", msg))");
        return;
    }

    const char *fmt = fmt_e->str_val.ptr;
    size_t flen = fmt_e->str_val.len;
    uint32_t arg_i = first_va_idx;

    for (size_t i = 0u; i < flen; i++) {
        if (fmt[i] != '%') { continue; }
        i++;
        if (i >= flen) {
            (void)sc_error(st->sc, 164u, call->loc, false,
                           "incomplete '%' format specifier at end of format string",
                           "escape a literal percent sign as '%%'");
            return;
        }
        if (fmt[i] == '%') { continue; }

        bool suppressed = false;
        bool has_width = false;
        uint64_t width_val = 0u;
        bool width_overflow = false;
        bool has_star_prec = false;
        const ZeusExpr *star_prec_arg = NULL;
        bool has_const_prec = false;
        uint64_t const_prec_val = 0u;
        bool const_prec_overflow = false;

        if (is_scanf) {
            /* Optional assignment suppression '*' */
            if (fmt[i] == '*') {
                suppressed = true;
                i++;
            }
            if (i < flen && fmt[i] == '$') {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "positional format specifiers ('$') are not permitted in Safe C",
                               "use standard sequential ISO C11 format specifiers");
                return;
            }
            /* Optional maximum field width */
            while (i < flen && fmt[i] >= '0' && fmt[i] <= '9') {
                has_width = true;
                uint64_t digit = (uint64_t)(fmt[i] - '0');
                if (width_val > 100000000u) {
                    width_overflow = true;
                } else {
                    width_val = width_val * 10u + digit;
                }
                i++;
            }
            if (i < flen && fmt[i] == '$') {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "positional format specifiers ('$') are not permitted in Safe C",
                               "use standard sequential ISO C11 format specifiers");
                return;
            }
            if (width_overflow) {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "format field width exceeds Safe C limit",
                               "use a bounded field width");
                return;
            }
        } else {
            /* printf flags */
            while (i < flen && (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' ||
                                fmt[i] == '#' || fmt[i] == '0' || fmt[i] == '\'')) {
                i++;
            }
            if (i < flen && fmt[i] == '$') {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "positional format specifiers ('$') are not permitted in Safe C",
                               "use standard sequential ISO C11 format specifiers");
                return;
            }
            /* Width */
            if (i < flen && fmt[i] == '*') {
                i++;
                size_t look = i;
                while (look < flen && fmt[look] >= '0' && fmt[look] <= '9') { look++; }
                if (look < flen && fmt[look] == '$') {
                    (void)sc_error(st->sc, 164u, call->loc, false,
                                   "positional format specifiers ('$') are not permitted in Safe C",
                                   "use standard sequential ISO C11 format specifiers");
                    return;
                }
                if (first_va_idx > 0u) {
                    if (arg_i >= call->call.arg_count ||
                        !zeus_type_is_integer(call->call.args[arg_i]->type)) {
                        (void)sc_error(st->sc, 164u, call->loc, false,
                                       "format specifier '*' requires an integer width argument",
                                       "pass an int width before the formatted value");
                    }
                    if (arg_i < call->call.arg_count) { arg_i++; }
                }
            } else {
                while (i < flen && fmt[i] >= '0' && fmt[i] <= '9') {
                    has_width = true;
                    uint64_t digit = (uint64_t)(fmt[i] - '0');
                    if (width_val > 100000000u) {
                        width_overflow = true;
                    } else {
                        width_val = width_val * 10u + digit;
                    }
                    i++;
                }
                if (i < flen && fmt[i] == '$') {
                    (void)sc_error(st->sc, 164u, call->loc, false,
                                   "positional format specifiers ('$') are not permitted in Safe C",
                                   "use standard sequential ISO C11 format specifiers");
                    return;
                }
                if (width_overflow) {
                    (void)sc_error(st->sc, 164u, call->loc, false,
                                   "format field width exceeds Safe C limit",
                                   "use a bounded field width");
                    return;
                }
            }
            /* Precision */
            if (i < flen && fmt[i] == '.') {
                i++;
                if (i < flen && fmt[i] == '*') {
                    has_star_prec = true;
                    i++;
                    size_t look = i;
                    while (look < flen && fmt[look] >= '0' && fmt[look] <= '9') { look++; }
                    if (look < flen && fmt[look] == '$') {
                        (void)sc_error(st->sc, 164u, call->loc, false,
                                       "positional format specifiers ('$') are not permitted in Safe C",
                                       "use standard sequential ISO C11 format specifiers");
                        return;
                    }
                    if (first_va_idx > 0u) {
                        if (arg_i >= call->call.arg_count ||
                            !zeus_type_is_integer(call->call.args[arg_i]->type)) {
                            (void)sc_error(st->sc, 164u, call->loc, false,
                                           "format precision '.*' requires an integer argument",
                                           "pass an int length argument before the value");
                        }
                        if (arg_i < call->call.arg_count) {
                            star_prec_arg = call->call.args[arg_i];
                            arg_i++;
                        }
                    }
                } else {
                    has_const_prec = true;
                    while (i < flen && fmt[i] >= '0' && fmt[i] <= '9') {
                        uint64_t digit = (uint64_t)(fmt[i] - '0');
                        if (const_prec_val > 100000000u) {
                            const_prec_overflow = true;
                        } else {
                            const_prec_val = const_prec_val * 10u + digit;
                        }
                        i++;
                    }
                    if (i < flen && fmt[i] == '$') {
                        (void)sc_error(st->sc, 164u, call->loc, false,
                                       "positional format specifiers ('$') are not permitted in Safe C",
                                       "use standard sequential ISO C11 format specifiers");
                        return;
                    }
                    if (const_prec_overflow) {
                        (void)sc_error(st->sc, 164u, call->loc, false,
                                       "format precision exceeds Safe C limit",
                                       "use a bounded precision");
                        return;
                    }
                }
            }
        }

        /* Length modifier */
        FmtLenMod len_mod = FMT_LEN_NONE;
        (void)parse_fmt_len_mod(fmt, flen, &i, &len_mod);
        if (i >= flen) {
            (void)sc_error(st->sc, 164u, call->loc, false,
                           "incomplete format specifier at end of format string",
                           "specify a valid ISO C11 conversion character");
            return;
        }
        char conv = fmt[i];

        if (conv == 'n') {
            (void)sc_error(st->sc, 161u, call->loc, false,
                           "'%n' format specifier is forbidden in Safe C",
                           "use the return value of snprintf/printf instead of %n");
            return;
        }

        if (is_scanf) {
            /* Handle scanset %[...] */
            if (conv == '[') {
                size_t scan_i = i + 1u;
                if (scan_i < flen && fmt[scan_i] == '^') { scan_i++; }
                if (scan_i < flen && fmt[scan_i] == ']') { scan_i++; }
                while (scan_i < flen && fmt[scan_i] != ']') { scan_i++; }
                if (scan_i >= flen) {
                    (void)sc_error(st->sc, 164u, call->loc, false,
                                   "unterminated '%[' scanset in scanf format string",
                                   "close the scanset with ']'");
                    return;
                }
                i = scan_i;
            }
            bool valid_scanf_conv =
                (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'o' ||
                 conv == 'x' || conv == 'X' || conv == 'f' || conv == 'F' ||
                 conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' ||
                 conv == 'a' || conv == 'A' || conv == 'c' || conv == 's' || conv == '[');
            if (!valid_scanf_conv) {
                if (conv == 'p') {
                    (void)sc_error(st->sc, 165u, call->loc, false,
                                   "'%p' in scanf can forge arbitrary pointers and is forbidden in Safe C",
                                   "do not read raw pointer addresses with scanf");
                } else {
                    (void)sc_error(st->sc, 164u, call->loc, false,
                                   "unsupported or unrecognized scanf format specifier in Safe C",
                                   "use standard ISO C11 scanf specifiers");
                }
                return;
            }
            if (suppressed) {
                continue; /* '*' assignment suppression does not consume an argument */
            }
            if (first_va_idx == 0u) {
                continue; /* vscanf/vfscanf/vsscanf: format checked */
            }
            if (arg_i >= call->call.arg_count) {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "too few arguments for format string",
                               "provide one matching argument per format specifier");
                return;
            }
            const ZeusExpr *ae = call->call.args[arg_i++];
            const ZeusType *at = ae->type;
            if (at == NULL || at->kind != TY_PTR || at->base == NULL) {
                (void)sc_error(st->sc, 165u, ae->loc, false,
                               "scanf argument must be a pointer to a destination variable",
                               "pass &var for scalar scanf destinations");
                continue;
            }
            if (at->base->is_const) {
                (void)sc_error(st->sc, 165u, ae->loc, false,
                               "scanf destination cannot be const-qualified",
                               "pass a mutable destination variable to scanf");
                continue;
            }
            if (at->base->kind == TY_PTR) {
                (void)sc_error(st->sc, 165u, ae->loc, false,
                               "scanf cannot write into a pointer variable (pointer forgery risk)",
                               "read into an integer or bounded char array instead");
                continue;
            }
            if (conv == 's' || conv == '[' || conv == 'c') {
                if (len_mod != FMT_LEN_NONE || !is_byte_char_type(at->base)) {
                    (void)sc_error(st->sc, 165u, ae->loc, false,
                                   "scanf '%s'/'%['/'%c' requires a non-wide char buffer destination",
                                   "pass a bounded char array matching the specifier");
                    continue;
                }
                uint64_t dst_cap = 0u;
                bool has_cap = extract_scanf_char_dest_cap(ae, &dst_cap);
                if (conv == 's' || conv == '[') {
                    if (!has_width || width_val == 0u) {
                        (void)sc_error(st->sc, 165u, ae->loc, false,
                                       "unbounded '%s' in scanf can overflow the destination buffer",
                                       "specify an explicit maximum field width (e.g. \"%31s\" for char buf[32])");
                    } else if (!has_cap || width_val >= dst_cap) {
                        (void)sc_error(st->sc, 165u, ae->loc, false,
                                       "scanf field width exceeds destination array size minus NUL terminator",
                                       "pass a bounded char array with width <= sizeof(buf) - 1");
                    }
                } else {
                    uint64_t need = has_width ? width_val : 1u;
                    if ((has_width && width_val == 0u) || !has_cap || need > dst_cap) {
                        (void)sc_error(st->sc, 165u, ae->loc, false,
                                       "scanf '%c' width exceeds destination size",
                                       "pass &ch for '%c' or a bounded char array with width <= sizeof(buf)");
                    }
                }
            } else if (!scanf_pointee_matches(st->sc->target, len_mod, conv, at->base)) {
                (void)sc_error(st->sc, 165u, ae->loc, false,
                               "scanf destination type does not match length modifier and conversion specifier",
                               "match the destination variable type exactly to the scanf specifier");
            }
        } else {
            bool valid_printf_conv =
                (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'o' ||
                 conv == 'x' || conv == 'X' || conv == 'c' || conv == 'f' ||
                 conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' ||
                 conv == 'G' || conv == 'a' || conv == 'A' || conv == 's' || conv == 'p');
            if (!valid_printf_conv) {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "unsupported or unrecognized printf format specifier in Safe C",
                               "use standard ISO C11 printf specifiers");
                return;
            }
            if (first_va_idx == 0u) {
                /* vprintf/vsnprintf: checked format literal, allowlist, and no %n */
                continue;
            }
            if (arg_i >= call->call.arg_count) {
                (void)sc_error(st->sc, 164u, call->loc, false,
                               "too few arguments for format string",
                               "provide one matching argument per format specifier");
                return;
            }
            const ZeusExpr *ae = call->call.args[arg_i++];
            const ZeusType *at = ae->type;
            if (conv == 's') {
                if (len_mod != FMT_LEN_NONE || at == NULL || at->kind != TY_PTR ||
                    at->base == NULL || !is_byte_char_type(at->base)) {
                    (void)sc_error(st->sc, 162u, ae->loc, false,
                                   "'%s' requires a null-terminated char pointer",
                                   "pass a const char * or __null_terminated string");
                } else if (has_star_prec) {
                    ZeusSafeCBoundsKind bk = sc_type_bounds_kind(at);
                    uint64_t arr_len = 0u;
                    bool is_fixed_arr = expr_fixed_char_array_len(ae, 0u, &arr_len);
                    bool is_nt = expr_is_null_terminated(ae, 0u);
                    bool is_bounded = is_nt || is_fixed_arr ||
                                      bk == SC_BND_COUNTED_BY || bk == SC_BND_SIZED_BY ||
                                      bk == SC_BND_COUNTED_BY_OR_NULL || bk == SC_BND_SIZED_BY_OR_NULL ||
                                      bk == SC_BND_BIDI || bk == SC_BND_INDEXABLE;
                    if (bk == SC_BND_UNSAFE_INDEXABLE || !is_bounded) {
                        (void)sc_error(st->sc, 163u, ae->loc, false,
                                       "'%.*s' cannot be used with an unbounded pointer",
                                       "annotate the buffer with __counted_by(n) or __null_terminated");
                    } else if (is_fixed_arr && !is_nt && star_prec_arg != NULL) {
                        int64_t prec_v = 0;
                        if (eval_printf_const_prec(star_prec_arg, 0u, &prec_v)) {
                            if (prec_v < 0 || (uint64_t)prec_v > arr_len) {
                                (void)sc_error(st->sc, 163u, star_prec_arg->loc, false,
                                               "'%.*s' precision exceeds fixed-size char array bound",
                                               "pass a non-negative precision <= sizeof(buf)");
                            }
                        }
                    }
                } else if (has_const_prec) {
                    uint64_t arr_len = 0u;
                    if (expr_is_null_terminated(ae, 0u)) {
                        /* valid null-terminated string */
                    } else if (expr_fixed_char_array_len(ae, 0u, &arr_len)) {
                        if (const_prec_val > arr_len) {
                            (void)sc_error(st->sc, 163u, ae->loc, false,
                                           "'%.Ns' precision exceeds fixed-size char array bound",
                                           "use a precision <= sizeof(buf)");
                        }
                    } else {
                        (void)sc_error(st->sc, 162u, ae->loc, false,
                                       "'%s' requires a null-terminated char pointer",
                                       "pass a string literal, const char *, or __null_terminated pointer");
                    }
                } else if (!expr_is_null_terminated(ae, 0u)) {
                    (void)sc_error(st->sc, 162u, ae->loc, false,
                                   "'%s' requires a null-terminated char pointer",
                                   "pass a string literal, const char *, or __null_terminated pointer");
                }
            } else if (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'o' ||
                       conv == 'x' || conv == 'X' || conv == 'c') {
                if (!zeus_type_is_integer(at)) {
                    (void)sc_error(st->sc, 164u, ae->loc, false,
                                   "integer format specifier does not match argument type",
                                   "pass an integer expression matching the format specifier");
                }
            } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' ||
                       conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
                if (!zeus_type_is_float(at)) {
                    (void)sc_error(st->sc, 164u, ae->loc, false,
                                   "floating-point format specifier does not match argument type",
                                   "pass a float/double expression matching the format specifier");
                }
            } else if (conv == 'p') {
                if (at == NULL || at->kind != TY_PTR) {
                    (void)sc_error(st->sc, 164u, ae->loc, false,
                                   "'%p' format specifier requires a pointer argument",
                                   "cast pointer to (const void *)");
                }
            }
        }
    }
}

/* =========================================================================
 * Type, Struct, Union, and FAM Validation
 * ========================================================================= */

static bool record_list_contains(const ZeusType *const *arr, uint32_t cnt, const ZeusType *c) {
    for (uint32_t i = 0u; i < cnt; i++) {
        if (arr[i] == c) { return true; }
    }
    return false;
}

static void record_list_push(ZeusArena *arena, const ZeusType ***arr_p, uint32_t *cnt_p,
                             uint32_t *cap_p, const ZeusType *c) {
    if (*cnt_p >= *cap_p) {
        if (*cap_p > UINT32_MAX / 2u) { return; }
        uint32_t ncap = (*cap_p != 0u) ? (*cap_p * 2u) : 32u;
        const ZeusType **na = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusType *, ncap);
        if (na == NULL) { return; }
        if (*cnt_p > 0u) {
            memcpy(na, *arr_p, sizeof(const ZeusType *) * (*cnt_p));
        }
        *arr_p = na;
        *cap_p = ncap;
    }
    (*arr_p)[(*cnt_p)++] = c;
}

static bool type_has_restrict_elem(const ZeusType *ty) {
    while (ty != NULL && ty->kind == TY_ARRAY) {
        if (ty->is_restrict) { return true; }
        ty = ty->base;
    }
    return ty != NULL && ty->is_restrict;
}

/* =========================================================================
 * ISO C11 `restrict` Call-Site & Local Aliasing Verification ([SC0224])
 * Zero new syntax; flags only provable/direct aliasing (0% false positives).
 * ========================================================================= */

static bool restrict_same_simple_expr(const ZeusExpr *a, const ZeusExpr *b, uint32_t depth) {
    if (depth > 8u) { return false; }
    while (a != NULL && a->kind == EXPR_CAST && a->cast.is_implicit) { a = a->cast.operand; }
    while (b != NULL && b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
    if (a == NULL || b == NULL || a->kind != b->kind) { return false; }
    switch (a->kind) {
        case EXPR_INT_LIT:
            return a->int_val == b->int_val;
        case EXPR_VAR:
            return a->var != NULL && a->var == b->var;
        case EXPR_GLOBAL:
            return a->global != NULL && a->global == b->global;
        case EXPR_MEMBER:
            return a->member.is_arrow == b->member.is_arrow &&
                   a->member.field == b->member.field &&
                   restrict_same_simple_expr(a->member.base, b->member.base, depth + 1u);
        case EXPR_BINARY:
            return a->binary.op == b->binary.op &&
                   restrict_same_simple_expr(a->binary.lhs, b->binary.lhs, depth + 1u) &&
                   restrict_same_simple_expr(a->binary.rhs, b->binary.rhs, depth + 1u);
        default:
            return false;
    }
}

static const RestrictBinding *restrict_find_binding(const SubsetState *st, const ZeusVar *v) {
    if (st == NULL || v == NULL) { return NULL; }
    for (uint32_t i = st->restrict_count; i > 0u; i--) {
        if (st->restrict_bindings[i - 1u].var == v) {
            return &st->restrict_bindings[i - 1u];
        }
    }
    return NULL;
}

static bool restrict_add_i64(int64_t a, int64_t b, int64_t *out) {
    if (b > 0 && a > INT64_MAX - b) { return false; }
    if (b < 0 && a < INT64_MIN - b) { return false; }
    *out = a + b;
    return true;
}

static bool restrict_mul_i64(int64_t a, int64_t b, int64_t *out) {
    if (a == 0 || b == 0) { *out = 0; return true; }
    if (a == INT64_MIN || b == INT64_MIN) {
        if ((a == INT64_MIN && b == 1) || (b == INT64_MIN && a == 1)) {
            *out = INT64_MIN;
            return true;
        }
        return false;
    }
    uint64_t ua = (a < 0) ? (uint64_t)(-a) : (uint64_t)a;
    uint64_t ub = (b < 0) ? (uint64_t)(-b) : (uint64_t)b;
    uint64_t prod = 0u;
    if (!zeus_mul_u64(ua, ub, &prod)) { return false; }
    bool neg = (a < 0) != (b < 0);
    if (neg) {
        if (prod > (uint64_t)INT64_MAX + 1u) { return false; }
        *out = (prod == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)prod;
    } else {
        if (prod > (uint64_t)INT64_MAX) { return false; }
        *out = (int64_t)prod;
    }
    return true;
}

static bool restrict_expr_uses_var(const ZeusExpr *e, const ZeusVar *v, uint32_t depth) {
    if (e == NULL || v == NULL || depth > 8u) { return false; }
    while (e != NULL && e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e == NULL) { return false; }
    switch (e->kind) {
        case EXPR_VAR:
            return e->var == v;
        case EXPR_MEMBER:
            return restrict_expr_uses_var(e->member.base, v, depth + 1u);
        case EXPR_BINARY:
            return restrict_expr_uses_var(e->binary.lhs, v, depth + 1u) ||
                   restrict_expr_uses_var(e->binary.rhs, v, depth + 1u);
        case EXPR_UNARY:
            return restrict_expr_uses_var(e->unary.operand, v, depth + 1u);
        default:
            return false;
    }
}

static bool restrict_record_union_steps_rec(const ZeusType *rec_ty, const ZeusField *target,
                                            int64_t base_off, RestrictPtrRef *out,
                                            uint32_t depth) {
    if (rec_ty == NULL || target == NULL || out == NULL || depth > 16u) { return false; }
    const ZeusType *c = rec_ty->canon != NULL ? rec_ty->canon : rec_ty;
    if (c->kind != TY_STRUCT && c->kind != TY_UNION) { return false; }
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f == target) {
            if (c->kind == TY_UNION && out->union_count < SC_RESTRICT_MAX_UNIONS) {
                RestrictUnionStep *us = &out->unions[out->union_count++];
                us->union_ty = c;
                us->arm = f;
                us->union_offset = base_off;
            }
            return true;
        }
        if (f->name.ptr == NULL && f->type != NULL && f->type != c &&
            (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            int64_t sub_off = 0;
            if (f->offset <= (uint64_t)INT64_MAX &&
                restrict_add_i64(base_off, (int64_t)f->offset, &sub_off)) {
                uint8_t saved = out->union_count;
                if (c->kind == TY_UNION && out->union_count < SC_RESTRICT_MAX_UNIONS) {
                    RestrictUnionStep *us = &out->unions[out->union_count++];
                    us->union_ty = c;
                    us->arm = f;
                    us->union_offset = base_off;
                }
                if (restrict_record_union_steps_rec(f->type, target, sub_off, out, depth + 1u)) {
                    return true;
                }
                out->union_count = saved;
            }
        }
    }
    return false;
}

static bool restrict_extract_ref_rec(const SubsetState *st, const ZeusExpr *e,
                                     RestrictPtrRef *out, uint32_t depth);

static bool restrict_extract_lval_addr(const SubsetState *st, const ZeusExpr *op,
                                       RestrictPtrRef *out, uint32_t depth) {
    if (op == NULL || out == NULL || depth > 24u) { return false; }
    while (op != NULL && op->kind == EXPR_CAST && op->cast.is_implicit) { op = op->cast.operand; }
    if (op == NULL) { return false; }

    /* &p[i] / &arr[i] -> UN_ADDR(UN_DEREF(ptr + i)) */
    if (op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
        if (!restrict_extract_ref_rec(st, op->unary.operand, out, depth + 1u)) {
            return false;
        }
        if (op->type != NULL && op->type->size > 0u) {
            out->access_size = op->type->size;
        }
        return true;
    }
    if (op->kind == EXPR_VAR && op->var != NULL) {
        memset(out, 0, sizeof(*out));
        out->root = (const void *)op->var;
        out->is_addr_of = true;
        out->access_size = (op->type != NULL) ? op->type->size : 0u;
        return true;
    }
    if (op->kind == EXPR_GLOBAL && op->global != NULL) {
        memset(out, 0, sizeof(*out));
        out->root = (const void *)op->global;
        out->is_addr_of = true;
        out->access_size = (op->type != NULL) ? op->type->size : 0u;
        return true;
    }
    if (op->kind == EXPR_MEMBER && op->member.field != NULL && op->member.base != NULL) {
        const ZeusExpr *base = op->member.base;
        if (op->member.is_arrow) {
            if (!restrict_extract_ref_rec(st, base, out, depth + 1u)) {
                return false;
            }
        } else {
            if (!restrict_extract_lval_addr(st, base, out, depth + 1u)) {
                return false;
            }
        }
        const ZeusType *bt = base->type;
        if (op->member.is_arrow && bt != NULL && bt->kind == TY_PTR) { bt = bt->base; }
        if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
        if (!out->has_unknown_offset && bt != NULL) {
            (void)restrict_record_union_steps_rec(bt, op->member.field, out->byte_offset, out, 0u);
        }
        uint64_t foff = op->member.total_offset;
        if (foff > (uint64_t)INT64_MAX ||
            !restrict_add_i64(out->byte_offset, (int64_t)foff, &out->byte_offset)) {
            out->has_unknown_offset = true;
        }
        out->access_size = (op->type != NULL) ? op->type->size : 0u;
        return true;
    }
    return false;
}

static bool restrict_extract_ref_rec(const SubsetState *st, const ZeusExpr *e,
                                     RestrictPtrRef *out, uint32_t depth) {
    if (e == NULL || out == NULL || depth > 24u) { return false; }
    uint64_t explicit_cast_elem_sz = 0u;
    while (e != NULL && e->kind == EXPR_CAST) {
        if (!e->cast.is_implicit && e->type != NULL && e->type->kind == TY_PTR &&
            e->type->base != NULL && e->type->base->size > 0u) {
            if (explicit_cast_elem_sz == 0u || e->type->base->size < explicit_cast_elem_sz) {
                explicit_cast_elem_sz = e->type->base->size;
            }
        }
        e = e->cast.operand;
    }
    if (e == NULL) { return false; }

    bool ok = false;
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR && e->unary.operand != NULL) {
        ok = restrict_extract_lval_addr(st, e->unary.operand, out, depth + 1u);
    } else if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB)) {
        const ZeusExpr *pe = NULL;
        const ZeusExpr *ie = NULL;
        if (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
            (e->binary.lhs->type->kind == TY_PTR || e->binary.lhs->type->kind == TY_ARRAY)) {
            pe = e->binary.lhs;
            ie = e->binary.rhs;
        } else if (e->binary.op == BIN_ADD && e->binary.rhs != NULL &&
                   e->binary.rhs->type != NULL &&
                   (e->binary.rhs->type->kind == TY_PTR || e->binary.rhs->type->kind == TY_ARRAY)) {
            pe = e->binary.rhs;
            ie = e->binary.lhs;
        }
        if (pe == NULL || !restrict_extract_ref_rec(st, pe, out, depth + 1u)) {
            return false;
        }
        uint64_t elem_sz = 1u;
        if (pe->type != NULL && pe->type->base != NULL && pe->type->base->size > 0u) {
            elem_sz = pe->type->base->size;
        }
        int64_t cval = 0;
        if (ie != NULL && zeus_eval_const_int(ie, NULL, &cval)) {
            int64_t delta = 0;
            int64_t prod = 0;
            if (elem_sz > (uint64_t)INT64_MAX ||
                (e->binary.op == BIN_SUB && cval == INT64_MIN)) {
                out->has_unknown_offset = true;
            } else {
                delta = (e->binary.op == BIN_SUB) ? -cval : cval;
                if (!restrict_mul_i64(delta, (int64_t)elem_sz, &prod) ||
                    !restrict_add_i64(out->byte_offset, prod, &out->byte_offset)) {
                    out->has_unknown_offset = true;
                }
            }
        } else {
            if (out->has_dyn || out->has_unknown_offset || elem_sz > (uint64_t)INT64_MAX) {
                out->has_unknown_offset = true;
                out->dyn_idx = NULL;
            } else {
                out->has_dyn = true;
                out->dyn_idx = ie;
                out->dyn_stride = (e->binary.op == BIN_SUB)
                                      ? -(int64_t)elem_sz : (int64_t)elem_sz;
            }
        }
        out->access_size = elem_sz;
        ok = true;
    } else if (e->kind == EXPR_VAR && e->var != NULL) {
        if (e->var->type != NULL && e->var->type->kind == TY_ARRAY) {
            memset(out, 0, sizeof(*out));
            out->root = (const void *)e->var;
            out->is_addr_of = true;
            out->access_size = (e->var->type->base != NULL) ? e->var->type->base->size : 0u;
            ok = true;
        } else {
            const RestrictBinding *b = restrict_find_binding(st, e->var);
            if (b != NULL && b->has_ref) {
                *out = b->ref;
                ok = true;
            } else {
                memset(out, 0, sizeof(*out));
                out->root = (const void *)e->var;
                out->is_addr_of = false;
                out->access_size = (e->var->type != NULL && e->var->type->kind == TY_PTR &&
                                    e->var->type->base != NULL)
                                       ? e->var->type->base->size : 0u;
                ok = true;
            }
        }
    } else if (e->kind == EXPR_GLOBAL && e->global != NULL) {
        memset(out, 0, sizeof(*out));
        out->root = (const void *)e->global;
        out->is_addr_of = (e->global->type != NULL && e->global->type->kind == TY_ARRAY);
        out->access_size = (e->global->type != NULL && e->global->type->base != NULL)
                               ? e->global->type->base->size : 0u;
        ok = true;
    } else if (e->kind == EXPR_MEMBER && e->member.field != NULL) {
        if (e->type != NULL && e->type->kind == TY_ARRAY) {
            /* Decaying array member `s.arr` / `p->arr` / `w->lanes` -> `&member[0]` */
            if (restrict_extract_lval_addr(st, e, out, depth + 1u)) {
                out->access_size = (e->type->base != NULL) ? e->type->base->size : 0u;
                ok = true;
            }
        } else if (e->type != NULL && e->type->kind == TY_PTR) {
            /* Pointer-valued member load `s.ptr` / `p->child`: advance deref level */
            RestrictPtrRef slot;
            if (restrict_extract_lval_addr(st, e, &slot, depth + 1u) &&
                !slot.has_dyn && !slot.has_unknown_offset &&
                slot.deref_count < SC_RESTRICT_MAX_DEREFS) {
                *out = slot;
                out->deref_offsets[out->deref_count++] = slot.byte_offset;
                out->byte_offset = 0;
                out->union_count = 0u;
                out->access_size = (e->type->base != NULL) ? e->type->base->size : 0u;
                ok = true;
            }
        }
    } else if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF &&
               e->type != NULL && e->type->kind == TY_PTR) {
        /* Pointer-valued dereference `*pp`: advance deref level */
        RestrictPtrRef slot;
        if (restrict_extract_ref_rec(st, e->unary.operand, &slot, depth + 1u) &&
            !slot.has_dyn && !slot.has_unknown_offset &&
            slot.deref_count < SC_RESTRICT_MAX_DEREFS) {
            *out = slot;
            out->deref_offsets[out->deref_count++] = slot.byte_offset;
            out->byte_offset = 0;
            out->union_count = 0u;
            out->access_size = (e->type->base != NULL) ? e->type->base->size : 0u;
            ok = true;
        }
    }

    if (ok && explicit_cast_elem_sz > 0u &&
        (out->access_size == 0u || explicit_cast_elem_sz < out->access_size)) {
        out->access_size = explicit_cast_elem_sz;
    }
    return ok;
}

static bool restrict_refs_provably_alias(const RestrictPtrRef *a, uint64_t ext_a,
                                         const RestrictPtrRef *b, uint64_t ext_b) {
    if (a->root == NULL || b->root == NULL || a->root != b->root) { return false; }
    if (a->is_addr_of != b->is_addr_of) { return false; }
    if (a->deref_count != b->deref_count) { return false; }
    for (uint8_t k = 0u; k < a->deref_count; k++) {
        if (a->deref_offsets[k] != b->deref_offsets[k]) {
            return false;
        }
    }
    if (a->has_unknown_offset || b->has_unknown_offset) { return false; }
    if (a->has_dyn != b->has_dyn) { return false; }
    if (a->has_dyn) {
        if (a->dyn_stride != b->dyn_stride ||
            a->dyn_idx == NULL || b->dyn_idx == NULL ||
            !restrict_same_simple_expr(a->dyn_idx, b->dyn_idx, 0u)) {
            return false;
        }
    }

    /* Distinct arms of the same union at the same offset alias even when nested
     * struct subfields have non-overlapping byte ranges. */
    for (uint8_t i = 0u; i < a->union_count; i++) {
        for (uint8_t j = 0u; j < b->union_count; j++) {
            if (a->unions[i].union_ty == b->unions[j].union_ty &&
                a->unions[i].union_offset == b->unions[j].union_offset &&
                a->unions[i].arm != b->unions[j].arm) {
                return true;
            }
        }
    }

    /* Exact affine byte-interval overlap (identical dyn terms cancel out). */
    if (a->byte_offset == b->byte_offset) { return true; }
    uint64_t sz_a = ext_a > 0u ? ext_a : a->access_size;
    uint64_t sz_b = ext_b > 0u ? ext_b : b->access_size;
    if (a->byte_offset < b->byte_offset && sz_a > 0u) {
        uint64_t diff = (uint64_t)b->byte_offset - (uint64_t)a->byte_offset;
        if (diff < sz_a) { return true; }
    }
    if (b->byte_offset < a->byte_offset && sz_b > 0u) {
        uint64_t diff = (uint64_t)a->byte_offset - (uint64_t)b->byte_offset;
        if (diff < sz_b) { return true; }
    }
    return false;
}

static uint64_t restrict_call_param_byte_extent(const ZeusExpr *call_e, const ZeusType *pt,
                                                const char *cname, uint32_t param_idx,
                                                bool *out_explicit_zero) {
    if (out_explicit_zero != NULL) { *out_explicit_zero = false; }
    if (call_e == NULL || pt == NULL || pt->kind != TY_PTR) { return 0u; }
    if (cname != NULL &&
        (strcmp(cname, "memcpy") == 0 || strcmp(cname, "__builtin___memcpy_chk") == 0) &&
        param_idx < 2u && call_e->call.arg_count >= 3u) {
        int64_t n = 0;
        if (zeus_eval_const_int(call_e->call.args[2], NULL, &n) && n >= 0) {
            if (n == 0 && out_explicit_zero != NULL) { *out_explicit_zero = true; }
            return (uint64_t)n;
        }
    }
    if (pt->safec != NULL && pt->safec->bounds_ref_param >= 0 &&
        (uint32_t)pt->safec->bounds_ref_param < call_e->call.arg_count) {
        ZeusSafeCBoundsKind bk = (ZeusSafeCBoundsKind)pt->safec->bounds_kind;
        if (bk == SC_BND_COUNTED_BY || bk == SC_BND_COUNTED_BY_OR_NULL ||
            bk == SC_BND_SIZED_BY || bk == SC_BND_SIZED_BY_OR_NULL) {
            int64_t n = 0;
            if (zeus_eval_const_int(call_e->call.args[(uint32_t)pt->safec->bounds_ref_param],
                                    NULL, &n) && n >= 0) {
                if (n == 0) {
                    if (out_explicit_zero != NULL) { *out_explicit_zero = true; }
                    return 0u;
                }
                uint64_t elem_sz = 1u;
                if ((bk == SC_BND_COUNTED_BY || bk == SC_BND_COUNTED_BY_OR_NULL) &&
                    pt->base != NULL && pt->base->size > 0u) {
                    elem_sz = pt->base->size;
                }
                uint64_t total = 0u;
                if (zeus_mul_u64((uint64_t)n, elem_sz, &total)) { return total; }
            }
        }
    }
    return 0u;
}

static void check_restrict_call_aliasing(SubsetState *st, const ZeusExpr *call_e,
                                         const ZeusType *callee_ft, const char *cname) {
    if (st == NULL || call_e == NULL || callee_ft == NULL || callee_ft->kind != TY_FUNC) {
        return;
    }
    uint32_t n = call_e->call.arg_count < callee_ft->param_count
                     ? call_e->call.arg_count : callee_ft->param_count;
    if (n < 2u) { return; }

    bool is_memcpy_like = (cname != NULL &&
                           (strcmp(cname, "memcpy") == 0 ||
                            strcmp(cname, "__builtin___memcpy_chk") == 0));

    for (uint32_t i = 0u; i < n; i++) {
        const ZeusType *pi = callee_ft->param_types[i];
        if (pi == NULL || pi->kind != TY_PTR) { continue; }
        bool ri_qual = type_has_restrict_elem(pi) || (is_memcpy_like && i < 2u);
        for (uint32_t j = i + 1u; j < n; j++) {
            const ZeusType *pj = callee_ft->param_types[j];
            if (pj == NULL || pj->kind != TY_PTR) { continue; }
            bool rj_qual = type_has_restrict_elem(pj) || (is_memcpy_like && j < 2u);
            if (!ri_qual && !rj_qual) { continue; }
            /* ISO C11 6.7.3.1p4: aliasing read-only `const T *restrict` args is legal */
            if (pi->base != NULL && pi->base->is_const &&
                pj->base != NULL && pj->base->is_const) {
                continue;
            }
            const ZeusExpr *ai = call_e->call.args[i];
            const ZeusExpr *aj = call_e->call.args[j];
            if (is_null_zero_lit(ai) || is_null_zero_lit(aj)) { continue; }

            bool zero_i = false;
            bool zero_j = false;
            uint64_t ext_i = restrict_call_param_byte_extent(call_e, pi, cname, i, &zero_i);
            uint64_t ext_j = restrict_call_param_byte_extent(call_e, pj, cname, j, &zero_j);
            if (zero_i || zero_j) { continue; }

            RestrictPtrRef ref_i, ref_j;
            if (!restrict_extract_ref_rec(st, ai, &ref_i, 0u) ||
                !restrict_extract_ref_rec(st, aj, &ref_j, 0u)) {
                continue;
            }
            if (restrict_refs_provably_alias(&ref_i, ext_i, &ref_j, ext_j)) {
                (void)sc_errorf_span2(
                    st->sc, 224u, ai->loc, aj->loc,
                    "aliases this argument", false,
                    "pass pointers to disjoint objects or non-overlapping slices, or remove 'restrict'",
                    "call to '%s' passes aliasing arguments %u and %u to 'restrict'-qualified parameter",
                    cname != NULL ? cname : "<fn>", i + 1u, j + 1u);
            }
        }
    }
}

static void restrict_invalidate_var(SubsetState *st, const ZeusVar *v) {
    if (st == NULL || v == NULL) { return; }
    for (uint32_t i = 0u; i < st->restrict_count; i++) {
        RestrictBinding *b = &st->restrict_bindings[i];
        if (b->var == v || b->src_var == v ||
            (b->has_ref && !b->ref.is_addr_of && b->ref.root == (const void *)v) ||
            (b->has_ref && b->ref.has_dyn && restrict_expr_uses_var(b->ref.dyn_idx, v, 0u))) {
            b->has_ref = false;
            b->src_var = NULL;
        }
    }
}

static void restrict_invalidate_derefs(SubsetState *st) {
    if (st == NULL) { return; }
    for (uint32_t i = 0u; i < st->restrict_count; i++) {
        RestrictBinding *b = &st->restrict_bindings[i];
        if (b->has_ref && b->ref.deref_count > 0u) {
            b->has_ref = false;
            b->src_var = NULL;
        }
    }
}

static void restrict_record_ptr_decl(SubsetState *st, const ZeusVar *v, const ZeusExpr *init_e) {
    if (st == NULL || v == NULL || v->type == NULL || v->type->kind != TY_PTR) { return; }
    if (st->restrict_count >= SC_RESTRICT_MAX_BINDINGS) { return; }
    RestrictBinding b;
    memset(&b, 0, sizeof(b));
    b.var = v;
    b.is_restrict = type_has_restrict_elem(v->type);
    b.decl_loc = v->loc;
    b.scope_depth = st->restrict_depth;
    if (init_e != NULL && !is_null_zero_lit(init_e)) {
        b.has_ref = restrict_extract_ref_rec(st, init_e, &b.ref, 0u);
        const ZeusExpr *raw = init_e;
        while (raw != NULL && raw->kind == EXPR_CAST) { raw = raw->cast.operand; }
        if (raw != NULL && raw->kind == EXPR_VAR && raw->var != NULL) {
            b.src_var = raw->var;
            b.src_is_addr_of = (raw->var->type != NULL && raw->var->type->kind == TY_ARRAY);
        } else if (raw != NULL && raw->kind == EXPR_UNARY && raw->unary.op == UN_ADDR &&
                   raw->unary.operand != NULL && raw->unary.operand->kind == EXPR_VAR &&
                   raw->unary.operand->var != NULL) {
            b.src_var = raw->unary.operand->var;
            b.src_is_addr_of = true;
        }
    }
    st->restrict_bindings[st->restrict_count++] = b;
}

static void restrict_check_local_mut_report(SubsetState *st, RestrictBinding *b,
                                            ZeusSourceLoc mut_loc) {
    if (b == NULL || !b->is_restrict || b->reported) { return; }
    if (b->self_mutated && b->other_mutated) {
        b->reported = true;
        (void)sc_errorf_span2(
            st->sc, 224u, mut_loc, b->decl_loc,
            "declared 'restrict' here", false,
            "mutate through only one pointer in the block, use disjoint offsets, or remove 'restrict'",
            "local 'restrict' pointer '%s' aliases '%s' while both are mutated in the same block",
            (b->var != NULL && b->var->name.ptr != NULL) ? b->var->name.ptr : "<ptr>",
            b->other_name != NULL ? b->other_name : "<alias>");
    }
}

static void restrict_record_lval_mutation(SubsetState *st, const ZeusExpr *lv, ZeusSourceLoc loc) {
    if (st == NULL || lv == NULL || st->restrict_count == 0u) { return; }
    const ZeusExpr *raw = lv;
    while (raw != NULL && raw->kind == EXPR_CAST && raw->cast.is_implicit) {
        raw = raw->cast.operand;
    }
    if (raw == NULL) { return; }

    /* Case 1: Direct variable write `v = ...` */
    if (raw->kind == EXPR_VAR && raw->var != NULL) {
        if (raw->var->type != NULL && raw->var->type->kind == TY_PTR) {
            restrict_invalidate_var(st, raw->var);
            return;
        }
        /* Invalidate any binding whose dynamic index references `raw->var` (e.g. i++) */
        for (uint32_t i = 0u; i < st->restrict_count; i++) {
            RestrictBinding *b = &st->restrict_bindings[i];
            if (b->has_ref && b->ref.has_dyn &&
                restrict_expr_uses_var(b->ref.dyn_idx, raw->var, 0u)) {
                b->has_ref = false;
                b->src_var = NULL;
            }
        }
        /* Scalar/struct local `x` mutated directly while `int *restrict q = &x;` is active */
        RestrictPtrRef wref;
        bool have_wref = restrict_extract_lval_addr(st, raw, &wref, 0u);
        for (uint32_t i = 0u; i < st->restrict_count; i++) {
            RestrictBinding *b = &st->restrict_bindings[i];
            if (!b->is_restrict || !b->has_ref || !b->ref.is_addr_of) { continue; }
            if (have_wref && restrict_refs_provably_alias(&b->ref, 0u, &wref, 0u)) {
                b->other_mutated = true;
                b->other_mut_loc = loc;
                b->other_name = raw->var->name.ptr;
                restrict_check_local_mut_report(st, b, loc);
            }
        }
        return;
    }

    /* Case 2: Write through pointer (`*p`, `p[i]`, `p->f`, `arr[i]`) or direct member (`s.f`) */
    const ZeusExpr *ptr_expr = NULL;
    const ZeusVar *direct_ptr_var = NULL;
    const ZeusExpr *cur = raw;
    while (cur != NULL) {
        if (cur->kind == EXPR_CAST && cur->cast.is_implicit) { cur = cur->cast.operand; continue; }
        if (cur->kind == EXPR_MEMBER) {
            if (cur->member.is_arrow) {
                ptr_expr = cur->member.base;
                break;
            }
            cur = cur->member.base;
            continue;
        }
        if (cur->kind == EXPR_UNARY && cur->unary.op == UN_DEREF) {
            ptr_expr = cur->unary.operand;
            break;
        }
        if (cur->kind == EXPR_VAR && cur->var != NULL) {
            /* Direct non-arrow struct/union member write `s.f = ...` */
            if (raw->type != NULL && raw->type->kind == TY_PTR) {
                restrict_invalidate_derefs(st);
            }
            RestrictPtrRef wref;
            bool have_wref = restrict_extract_lval_addr(st, raw, &wref, 0u);
            for (uint32_t i = 0u; i < st->restrict_count; i++) {
                RestrictBinding *b = &st->restrict_bindings[i];
                if (!b->is_restrict || !b->has_ref || !b->ref.is_addr_of) { continue; }
                if (have_wref && restrict_refs_provably_alias(&b->ref, 0u, &wref, 0u)) {
                    b->other_mutated = true;
                    b->other_mut_loc = loc;
                    b->other_name = cur->var->name.ptr;
                    restrict_check_local_mut_report(st, b, loc);
                }
            }
            return;
        }
        break;
    }

    if (ptr_expr == NULL) { return; }
    if (raw->type != NULL && raw->type->kind == TY_PTR) {
        restrict_invalidate_derefs(st);
    }
    const ZeusExpr *pu = ptr_expr;
    while (pu != NULL && pu->kind == EXPR_CAST && pu->cast.is_implicit) { pu = pu->cast.operand; }
    if (pu != NULL && pu->kind == EXPR_VAR && pu->var != NULL) {
        direct_ptr_var = pu->var;
    } else if (pu != NULL && pu->kind == EXPR_BINARY &&
               (pu->binary.op == BIN_ADD || pu->binary.op == BIN_SUB)) {
        const ZeusExpr *base_p = (pu->binary.lhs != NULL && pu->binary.lhs->type != NULL &&
                                  (pu->binary.lhs->type->kind == TY_PTR ||
                                   pu->binary.lhs->type->kind == TY_ARRAY))
                                     ? pu->binary.lhs : pu->binary.rhs;
        while (base_p != NULL && base_p->kind == EXPR_CAST && base_p->cast.is_implicit) {
            base_p = base_p->cast.operand;
        }
        if (base_p != NULL && base_p->kind == EXPR_VAR && base_p->var != NULL) {
            direct_ptr_var = base_p->var;
        }
    }

    RestrictPtrRef wref;
    bool have_wref = restrict_extract_lval_addr(st, raw, &wref, 0u);

    for (uint32_t i = 0u; i < st->restrict_count; i++) {
        RestrictBinding *b = &st->restrict_bindings[i];
        if (!b->is_restrict) { continue; }
        if (direct_ptr_var != NULL && direct_ptr_var == b->var) {
            b->self_mutated = true;
            b->self_mut_loc = loc;
            restrict_check_local_mut_report(st, b, loc);
            continue;
        }
        if (direct_ptr_var != NULL && direct_ptr_var != b->var &&
            b->has_ref && have_wref &&
            restrict_refs_provably_alias(&b->ref, 0u, &wref, 0u)) {
            b->other_mutated = true;
            b->other_mut_loc = loc;
            b->other_name = direct_ptr_var->name.ptr;
            restrict_check_local_mut_report(st, b, loc);
        }
    }
}

static void restrict_record_call_mutations(SubsetState *st, const ZeusExpr *call_e,
                                           const ZeusType *callee_ft, const ZeusFunc *cf) {
    if (st == NULL || call_e == NULL || st->restrict_count == 0u) { return; }
    if (cf != NULL && cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) {
        return;
    }
    if (cf != NULL && cf->name.ptr != NULL && sc_libc_is_pure(cf->name.ptr)) {
        return;
    }
    for (uint32_t ai = 0u; ai < call_e->call.arg_count; ai++) {
        const ZeusType *pt = (callee_ft != NULL && callee_ft->kind == TY_FUNC &&
                              ai < callee_ft->param_count)
                                 ? callee_ft->param_types[ai] : call_e->call.args[ai]->type;
        if (pt == NULL || pt->kind != TY_PTR || (pt->base != NULL && pt->base->is_const)) {
            continue;
        }
        const ZeusExpr *ae = call_e->call.args[ai];
        const ZeusExpr *pu = ae;
        while (pu != NULL && pu->kind == EXPR_CAST && pu->cast.is_implicit) { pu = pu->cast.operand; }
        const ZeusVar *dv = (pu != NULL && pu->kind == EXPR_VAR) ? pu->var : NULL;
        RestrictPtrRef aref;
        bool have_aref = restrict_extract_ref_rec(st, ae, &aref, 0u);
        for (uint32_t i = 0u; i < st->restrict_count; i++) {
            RestrictBinding *b = &st->restrict_bindings[i];
            if (!b->is_restrict) { continue; }
            if (dv != NULL && dv == b->var) {
                b->self_mutated = true;
                b->self_mut_loc = ae->loc;
                restrict_check_local_mut_report(st, b, ae->loc);
            } else if (dv != NULL && dv != b->var && b->has_ref && have_aref &&
                       restrict_refs_provably_alias(&b->ref, 0u, &aref, 0u)) {
                b->other_mutated = true;
                b->other_mut_loc = ae->loc;
                b->other_name = dv->name.ptr;
                restrict_check_local_mut_report(st, b, ae->loc);
            }
        }
    }
}

static bool struct_has_padding(const ZeusType *c, uint64_t *out_pad_bytes,
                               const char **out_pad_field, bool *out_is_tail, uint32_t depth) {
    if (c == NULL || c->kind != TY_STRUCT || !c->is_complete || depth > 32u) { return false; }
    uint64_t expected_bits = 0u;
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f->type == NULL) { continue; }
        if (f->is_bitfield) {
            uint64_t f_bit = f->offset * 8u + (uint64_t)f->bit_offset;
            if (f_bit > expected_bits) {
                if (out_pad_bytes != NULL) { *out_pad_bytes = (f_bit - expected_bits + 7u) / 8u; }
                if (out_pad_field != NULL) { *out_pad_field = f->name.ptr; }
                if (out_is_tail != NULL) { *out_is_tail = false; }
                return true;
            }
            expected_bits = f_bit + (uint64_t)f->bit_width;
        } else {
            uint64_t f_bit = f->offset * 8u;
            if (f_bit > expected_bits) {
                if (out_pad_bytes != NULL) { *out_pad_bytes = (f_bit - expected_bits + 7u) / 8u; }
                if (out_pad_field != NULL) { *out_pad_field = f->name.ptr; }
                if (out_is_tail != NULL) { *out_is_tail = false; }
                return true;
            }
            if (f->type->kind == TY_STRUCT) {
                const ZeusType *fc = f->type->canon != NULL ? f->type->canon : f->type;
                if (struct_has_padding(fc, out_pad_bytes, out_pad_field, out_is_tail, depth + 1u)) {
                    return true;
                }
            }
            expected_bits = f_bit + f->type->size * 8u;
        }
    }
    if (c->size * 8u > expected_bits) {
        if (out_pad_bytes != NULL) { *out_pad_bytes = (c->size * 8u - expected_bits + 7u) / 8u; }
        if (out_pad_field != NULL) { *out_pad_field = NULL; }
        if (out_is_tail != NULL) { *out_is_tail = true; }
        return true;
    }
    return false;
}

static void check_struct_or_union_type(SubsetState *st, const ZeusType *ty, ZeusSourceLoc loc) {
    if (ty == NULL) { return; }
    if (ty->kind == TY_PTR || ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) {
        check_struct_or_union_type(st, ty->base, loc);
        return;
    }
    if (ty->kind == TY_FUNC) {
        check_struct_or_union_type(st, ty->ret, loc);
        for (uint32_t i = 0u; i < ty->param_count; i++) {
            check_struct_or_union_type(st, ty->param_types[i], loc);
        }
        return;
    }
    if (ty->kind != TY_STRUCT && ty->kind != TY_UNION) { return; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (((ty->origin_flags | c->origin_flags) & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) {
        return;
    }

    /* Check _No_padding even if canonical struct was previously checked via a non-_No_padding alias */
    if (c->kind == TY_STRUCT && c->is_complete && sc_type_is_no_padding(ty)) {
        uint64_t pad_bytes = 0u;
        const char *pad_field = NULL;
        bool is_tail = false;
        if (struct_has_padding(c, &pad_bytes, &pad_field, &is_tail, 0u)) {
            if (is_tail) {
                (void)sc_errorf(st->sc, 209u, loc, false,
                                "reorder fields by descending alignment or add explicit reserved padding fields",
                                "_No_padding struct '%s' has %llu byte(s) of hidden tail padding",
                                c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                                (unsigned long long)pad_bytes);
            } else {
                (void)sc_errorf(st->sc, 209u, loc, false,
                                "reorder fields by descending alignment or add explicit reserved padding fields",
                                "_No_padding struct '%s' has %llu byte(s) of hidden padding before field '%s'",
                                c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                                (unsigned long long)pad_bytes,
                                pad_field != NULL ? pad_field : "<anon>");
            }
        }
    }

    /* Cycle guard for self-referential struct/union pointers */
    if (record_list_contains(st->active_records, st->active_count, c)) {
        return;
    }
    /* Avoid redundant work/duplicate errors when already validated outside __unsafe */
    if (!st->sc->in_unsafe && record_list_contains(st->checked_records, st->checked_count, c)) {
        return;
    }
    if (!st->sc->in_unsafe) {
        record_list_push(st->sc->arena, &st->checked_records, &st->checked_count,
                         &st->checked_cap, c);
    }
    uint32_t saved_active = st->active_count;
    record_list_push(st->sc->arena, &st->active_records, &st->active_count,
                     &st->active_cap, c);

    if (c->kind == TY_UNION) {
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (f->type != NULL) {
                if (sc_type_contains_pointer(f->type, 0u)) {
                    (void)sc_errorf(st->sc, 145u, loc, false,
                                    "move pointer fields outside the union or use separate struct fields",
                                    "union '%s' contains pointer member '%s' which can forge pointers",
                                    c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                                    f->name.ptr != NULL ? f->name.ptr : "<anon>");
                }
                if (type_contains_bool(f->type, 0u)) {
                    (void)sc_errorf(st->sc, 145u, loc, false,
                                    "use uint8_t or int instead of _Bool inside a union",
                                    "union '%s' contains _Bool member '%s' which has trap representations",
                                    c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                                    f->name.ptr != NULL ? f->name.ptr : "<anon>");
                }
                if (type_has_restrict_elem(f->type)) {
                    (void)sc_error(st->sc, 104u, loc, false,
                                   "'restrict' qualifier is an unchecked aliasing promise not permitted in Safe C",
                                   "remove 'restrict'");
                }
                check_struct_or_union_type(st, f->type, loc);
            }
            if (f->safec != NULL && f->safec->has_unknown_attr) {
                (void)sc_errorf(st->sc, 102u, f->safec->unknown_attr_loc, false,
                                "remove unsupported attribute or wrap in __unsafe",
                                "attribute '%s' is not in the Safe C allowlist",
                                f->safec->unknown_attr_name.ptr != NULL ? f->safec->unknown_attr_name.ptr : "");
            }
        }
        st->active_count = saved_active;
        return;
    }

    /* TY_STRUCT checks */
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f->type == NULL) { continue; }
        /* Flexible array member must have __counted_by */
        if (f->type->kind == TY_ARRAY && f->type->is_incomplete) {
            ZeusSafeCBoundsKind bk = sc_type_bounds_kind(f->type);
            if (bk != SC_BND_COUNTED_BY && bk != SC_BND_SIZED_BY) {
                (void)sc_errorf(st->sc, 125u, loc, false,
                                "annotate flexible array member with __counted_by(len_field)",
                                "flexible array member '%s' in struct '%s' lacks __counted_by annotation",
                                f->name.ptr != NULL ? f->name.ptr : "",
                                c->tag.ptr != NULL ? c->tag.ptr : "<anon>");
            }
        }
        /* Forbid nesting a FAM struct inside another struct */
        if (f->type->kind == TY_STRUCT && sc_type_has_fam(f->type)) {
            (void)sc_errorf(st->sc, 126u, loc, false,
                            "store a pointer to the flexible-array struct instead of embedding it by value",
                            "struct '%s' embeds flexible-array struct '%s'",
                            c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                            f->type->tag.ptr != NULL ? f->type->tag.ptr : "<anon>");
        }
        if (type_has_restrict_elem(f->type)) {
            (void)sc_error(st->sc, 104u, loc, false,
                           "'restrict' qualifier is an unchecked aliasing promise not permitted in Safe C",
                           "remove 'restrict'");
        }
        if (f->safec != NULL && f->safec->has_unknown_attr) {
            (void)sc_errorf(st->sc, 102u, f->safec->unknown_attr_loc, false,
                            "remove unsupported attribute or wrap in __unsafe",
                            "attribute '%s' is not in the Safe C allowlist",
                            f->safec->unknown_attr_name.ptr != NULL ? f->safec->unknown_attr_name.ptr : "");
        }
        check_struct_or_union_type(st, f->type, loc);
    }
    st->active_count = saved_active;
}

/* =========================================================================
 * Expression & Statement Walker
 * ========================================================================= */

static void check_stmt(SubsetState *st, const ZeusStmt *s);

static void check_expr(SubsetState *st, const ZeusExpr *e, bool is_direct_callee,
                       bool allow_void_ptr_arg, bool allow_fam_cast_dest);

static void check_fnptr_promise_assign(SubsetState *st, const ZeusType *dst,
                                       const ZeusExpr *src_expr, ZeusSourceLoc loc);

static bool init_list_is_all_null_zero(const ZeusInit *init) {
    if (init == NULL) { return true; }
    if (init->kind == INIT_EXPR) {
        return is_null_zero_lit(init->expr);
    }
    if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            if (!init_list_is_all_null_zero(it->value)) { return false; }
        }
        return true;
    }
    return false;
}

static bool iface_expr_same(const ZeusExpr *a, const ZeusExpr *b, uint32_t depth) {
    if (a == NULL || b == NULL || depth > 16u) { return false; }
    while (a->kind == EXPR_CAST && a->cast.is_implicit) { a = a->cast.operand; }
    while (b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
    if (a->kind != b->kind) { return false; }
    switch (a->kind) {
        case EXPR_VAR:
            return a->var != NULL && a->var == b->var;
        case EXPR_GLOBAL:
            return a->global != NULL && a->global == b->global;
        case EXPR_MEMBER:
            return a->member.is_arrow == b->member.is_arrow &&
                   a->member.field == b->member.field &&
                   iface_expr_same(a->member.base, b->member.base, depth + 1u);
        case EXPR_UNARY:
            return a->unary.op == b->unary.op &&
                   iface_expr_same(a->unary.operand, b->unary.operand, depth + 1u);
        default:
            return false;
    }
}

/* Extract the _Interface struct expression `base` and whether it's field 0 (vtable) or 1 (ctx). */
static bool extract_iface_field(const ZeusExpr *e, const ZeusExpr **out_base,
                                const ZeusType **out_iface_st, uint32_t *out_field_idx) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind != EXPR_MEMBER || e->member.base == NULL || e->member.field == NULL) {
        return false;
    }
    const ZeusType *bt = e->member.base->type;
    if (e->member.is_arrow) {
        if (bt == NULL || bt->kind != TY_PTR) { return false; }
        bt = bt->base;
    }
    if (bt == NULL || !sc_type_is_interface(bt)) { return false; }
    const ZeusType *c = bt->canon != NULL ? bt->canon : bt;
    if (c->fields == NULL || c->fields->next == NULL) { return false; }
    if (e->member.field == c->fields) {
        *out_base = e->member.base;
        *out_iface_st = c;
        *out_field_idx = 0u;
        return true;
    }
    if (e->member.field == c->fields->next) {
        *out_base = e->member.base;
        *out_iface_st = c;
        *out_field_idx = 1u;
        return true;
    }
    return false;
}

/* P2-2: Statically verify _Make_interface(IfaceT, &concrete_vtable, &impl) structural
 * vtable compatibility and Impl* receiver type/const soundness. */
static void check_make_interface(SubsetState *st, const ZeusExpr *e) {
    const ZeusType *ity = e->type;
    if (ity == NULL || !sc_type_is_interface(ity)) {
        (void)sc_error(st->sc, 195u, e->loc, false,
                       "_Make_interface() target type must be a 'struct _Interface'",
                       "annotate the fat-pointer struct with _Interface");
        return;
    }
    const ZeusType *ic = ity->canon != NULL ? ity->canon : ity;
    const ZeusField *f_vt = ic->fields;
    const ZeusField *f_ctx = (f_vt != NULL) ? f_vt->next : NULL;
    if (f_vt == NULL || f_ctx == NULL || f_ctx->next != NULL ||
        f_vt->type == NULL || f_vt->type->kind != TY_PTR ||
        f_vt->type->base == NULL || f_vt->type->base->kind != TY_STRUCT ||
        f_ctx->type == NULL || f_ctx->type->kind != TY_PTR ||
        f_ctx->type->base == NULL || f_ctx->type->base->kind != TY_VOID ||
        sc_type_is_owned(f_ctx->type)) {
        (void)sc_error(st->sc, 195u, e->loc, false,
                       "struct _Interface must have exactly two fields: { const Vtable *vtable; [const] void *ctx; }",
                       "define the _Interface struct with a vtable pointer followed by a non-_Owned void * ctx");
        return;
    }
    const ZeusExpr *vt_arg = e->safec_intr.arg0;
    const ZeusExpr *im_arg = e->safec_intr.arg1;
    if (vt_arg == NULL || im_arg == NULL ||
        vt_arg->type == NULL || vt_arg->type->kind != TY_PTR ||
        vt_arg->type->base == NULL || vt_arg->type->base->kind != TY_STRUCT ||
        im_arg->type == NULL || im_arg->type->kind != TY_PTR ||
        im_arg->type->base == NULL) {
        (void)sc_error(st->sc, 195u, e->loc, false,
                       "_Make_interface() requires a vtable struct pointer and an implementation pointer",
                       "pass (&concrete_vtable, &impl)");
        return;
    }
    if (sc_type_is_owned(im_arg->type)) {
        (void)sc_error(st->sc, 195u, im_arg->loc, false,
                       "_Make_interface() borrows impl without taking ownership; pass a non-_Owned pointer",
                       "keep the _Owned pointer in a local variable and pass it as a borrow");
        return;
    }
    const ZeusType *ev = f_vt->type->base->canon != NULL ? f_vt->type->base->canon : f_vt->type->base;
    const ZeusType *cv = vt_arg->type->base->canon != NULL ? vt_arg->type->base->canon : vt_arg->type->base;
    const ZeusType *impl_base = im_arg->type->base;
    bool ctx_is_const = f_ctx->type->base->is_const;

    const ZeusField *ef = ev->fields;
    const ZeusField *cf = cv->fields;
    uint32_t m_idx = 0u;
    while (ef != NULL && cf != NULL) {
        m_idx++;
        const ZeusType *eft = (ef->type != NULL && ef->type->kind == TY_PTR &&
                               ef->type->base != NULL && ef->type->base->kind == TY_FUNC)
                                  ? ef->type->base : NULL;
        const ZeusType *cft = (cf->type != NULL && cf->type->kind == TY_PTR &&
                               cf->type->base != NULL && cf->type->base->kind == TY_FUNC)
                                  ? cf->type->base : NULL;
        if (eft == NULL || cft == NULL || eft->param_count == 0u ||
            eft->param_count != cft->param_count || eft->is_variadic != cft->is_variadic ||
            !types_same_unqual(eft->ret, cft->ret)) {
            (void)sc_errorf(st->sc, 195u, e->loc, false,
                            "match every vtable function pointer return type and parameter list",
                            "_Make_interface() vtable method %u signature does not match interface vtable",
                            m_idx);
            return;
        }
        const ZeusType *ep0 = eft->param_types[0];
        const ZeusType *cp0 = cft->param_types[0];
        if (ep0 == NULL || ep0->kind != TY_PTR || ep0->base == NULL || ep0->base->kind != TY_VOID ||
            cp0 == NULL || cp0->kind != TY_PTR || cp0->base == NULL) {
            (void)sc_errorf(st->sc, 195u, e->loc, false,
                            "first parameter of every _Interface method must be a receiver pointer",
                            "_Make_interface() method %u has invalid receiver parameter type",
                            m_idx);
            return;
        }
        if (cp0->base->kind != TY_VOID) {
            if (!types_same_unqual(cp0->base, impl_base)) {
                (void)sc_errorf(st->sc, 195u, im_arg->loc, false,
                                "pass a pointer matching the concrete vtable's receiver type",
                                "_Make_interface() implementation pointer type does not match method %u receiver",
                                m_idx);
                return;
            }
        }
        if ((impl_base->is_const || ctx_is_const) && !cp0->base->is_const) {
            char hint_buf[160];
            (void)snprintf(hint_buf, sizeof(hint_buf),
                           "declare method %u receiver as 'const Impl *' or pass a mutable implementation",
                           m_idx);
            (void)sc_errorf(st->sc, 195u, im_arg->loc, false,
                            hint_buf,
                            "_Make_interface() would discard 'const' qualifier on method %u receiver",
                            m_idx);
            return;
        }
        for (uint32_t pi = 1u; pi < eft->param_count; pi++) {
            if (!types_same_unqual(eft->param_types[pi], cft->param_types[pi])) {
                (void)sc_errorf(st->sc, 195u, e->loc, false,
                                "match non-receiver parameter types across erased and concrete vtables",
                                "_Make_interface() method %u parameter %u type mismatch",
                                m_idx, pi + 1u);
                return;
            }
        }
        ef = ef->next;
        cf = cf->next;
    }
    if (ef != NULL || cf != NULL || m_idx == 0u) {
        (void)sc_error(st->sc, 195u, e->loc, false,
                       "_Make_interface() concrete vtable method count does not match interface vtable",
                       "ensure both vtable structs declare the same number of methods (>= 1)");
    }
}

static uint32_t distinct_id_of(const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL || !ty->safec->is_distinct) { return 0u; }
    return ty->safec->distinct_id;
}

static const char *distinct_name_of(const ZeusType *ty) {
    if (ty != NULL && ty->safec != NULL && ty->safec->is_distinct &&
        ty->safec->distinct_name.ptr != NULL) {
        return ty->safec->distinct_name.ptr;
    }
    return "<underlying type>";
}

static bool distinct_types_compatible(const ZeusType *a, const ZeusType *b, uint32_t depth) {
    if (a == NULL || b == NULL || depth > 8u) { return true; }
    if (distinct_id_of(a) != distinct_id_of(b)) { return false; }
    if (a->kind == TY_PTR && b->kind == TY_PTR) {
        if (a->base == NULL || b->base == NULL ||
            a->base->kind == TY_VOID || b->base->kind == TY_VOID) {
            return true;
        }
        return distinct_types_compatible(a->base, b->base, depth + 1u);
    }
    if ((a->kind == TY_ARRAY || a->kind == TY_VECTOR) &&
        (b->kind == TY_ARRAY || b->kind == TY_VECTOR)) {
        return distinct_types_compatible(a->base, b->base, depth + 1u);
    }
    return true;
}

static bool int_const_fits_distinct(int64_t val, bool val_unsigned, const ZeusType *dst) {
    if (dst == NULL || !zeus_type_is_integer(dst)) { return false; }
    if (dst->kind == TY_BOOL) { return val == 0 || val == 1; }
    uint64_t bits = dst->size * 8u;
    if (bits >= 64u) {
        if (dst->is_unsigned) { return val_unsigned || val >= 0; }
        if (val_unsigned) { return (uint64_t)val <= (uint64_t)INT64_MAX; }
        return true;
    }
    if (dst->is_unsigned) {
        if (!val_unsigned && val < 0) { return false; }
        uint64_t umax = (UINT64_C(1) << bits) - 1u;
        return (uint64_t)val <= umax;
    }
    int64_t smax = (int64_t)((UINT64_C(1) << (bits - 1u)) - 1u);
    int64_t smin = -smax - 1;
    if (val_unsigned) { return (uint64_t)val <= (uint64_t)smax; }
    return val >= smin && val <= smax;
}

static bool expr_is_pure_const_lit(const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 16u) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (distinct_id_of(e->type) != 0u) { return false; }
    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
            return true;
        case EXPR_UNARY:
            if (e->unary.op == UN_POS || e->unary.op == UN_NEG ||
                e->unary.op == UN_BITNOT || e->unary.op == UN_LOGNOT) {
                return expr_is_pure_const_lit(e->unary.operand, depth + 1u);
            }
            return false;
        case EXPR_BINARY:
            return expr_is_pure_const_lit(e->binary.lhs, depth + 1u) &&
                   expr_is_pure_const_lit(e->binary.rhs, depth + 1u);
        default:
            return false;
    }
}

static bool expr_is_representable_lit_for(const ZeusExpr *e, const ZeusType *dst_ty) {
    if (e == NULL || dst_ty == NULL) { return false; }
    const ZeusExpr *u = e;
    while (u != NULL && u->kind == EXPR_CAST && u->cast.is_implicit) { u = u->cast.operand; }
    if (u == NULL || distinct_id_of(u->type) != 0u) { return false; }
    if (dst_ty->kind == TY_PTR) {
        return is_null_zero_lit(u);
    }
    if (zeus_type_is_float(dst_ty)) {
        return expr_is_pure_const_lit(u, 0u);
    }
    if (zeus_type_is_integer(dst_ty)) {
        if (!expr_is_pure_const_lit(u, 0u)) { return false; }
        if (u->kind == EXPR_INT_LIT) {
            bool is_u = (u->type != NULL && u->type->is_unsigned);
            return int_const_fits_distinct((int64_t)u->int_val, is_u, dst_ty);
        }
        int64_t cv = 0;
        if (zeus_eval_const_int(u, NULL, &cv)) {
            bool is_u = (u->type != NULL && u->type->is_unsigned);
            return int_const_fits_distinct(cv, is_u, dst_ty);
        }
    }
    return false;
}

static const ZeusType *expr_effective_distinct_type(const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 16u) { return NULL; }
    while (e != NULL && e->kind == EXPR_CAST && e->cast.is_implicit) {
        e = e->cast.operand;
    }
    if (e == NULL) { return NULL; }
    if (distinct_id_of(e->type) != 0u) { return e->type; }
    if (e->kind == EXPR_UNARY &&
        (e->unary.op == UN_POS || e->unary.op == UN_NEG || e->unary.op == UN_BITNOT)) {
        const ZeusType *ot = expr_effective_distinct_type(e->unary.operand, depth + 1u);
        if (distinct_id_of(ot) != 0u) { return ot; }
    }
    if (e->kind == EXPR_BINARY &&
        e->binary.op != BIN_EQ && e->binary.op != BIN_NE &&
        e->binary.op != BIN_LT && e->binary.op != BIN_LE &&
        e->binary.op != BIN_GT && e->binary.op != BIN_GE &&
        e->binary.op != BIN_LOGAND && e->binary.op != BIN_LOGOR) {
        const ZeusType *lt = expr_effective_distinct_type(e->binary.lhs, depth + 1u);
        const ZeusType *rt = expr_effective_distinct_type(e->binary.rhs, depth + 1u);
        uint32_t dl = distinct_id_of(lt);
        uint32_t dr = distinct_id_of(rt);
        if (dl != 0u && (dl == dr || (dr == 0u && expr_is_representable_lit_for(e->binary.rhs, lt)))) {
            return lt;
        }
        if (dr != 0u && dl == 0u && expr_is_representable_lit_for(e->binary.lhs, rt)) {
            return rt;
        }
    }
    return e->type;
}

static void check_distinct_assign(SubsetState *st, const ZeusType *dst_ty,
                                  const ZeusExpr *src_expr, ZeusSourceLoc loc) {
    if (dst_ty == NULL || src_expr == NULL) { return; }
    const ZeusType *src_ty = NULL;
    if (src_expr->kind == EXPR_CAST && !src_expr->cast.is_implicit) {
        src_ty = src_expr->type;
    } else {
        src_ty = expr_effective_distinct_type(src_expr, 0u);
    }
    if (src_ty == NULL) { return; }
    if (distinct_types_compatible(dst_ty, src_ty, 0u)) { return; }
    if (distinct_id_of(dst_ty) != 0u && distinct_id_of(src_ty) == 0u &&
        expr_is_representable_lit_for(src_expr, dst_ty)) {
        return;
    }
    if (dst_ty->kind == TY_PTR && is_null_zero_lit(src_expr)) {
        return;
    }
    const char *dst_name = distinct_name_of(dst_ty);
    char hint_buf[160];
    (void)snprintf(hint_buf, sizeof(hint_buf),
                   "use an explicit cast (e.g. '(%s)expr') to convert across _Distinct types",
                   dst_name);
    (void)sc_errorf(st->sc, 212u, loc, false,
                    hint_buf,
                    "cannot implicitly convert '%s' to distinct type '%s'",
                    distinct_name_of(src_ty), dst_name);
}

static void check_init(SubsetState *st, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        check_fnptr_promise_assign(st, init->type, init->expr, init->loc);
        check_distinct_assign(st, init->type, init->expr, init->loc);
        check_expr(st, init->expr, false, false, false);
    } else if (init->kind == INIT_LIST) {
        if (init->type != NULL && sc_type_is_interface(init->type) &&
            !init_list_is_all_null_zero(init)) {
            (void)sc_error(st->sc, 195u, init->loc, false,
                           "cannot forge a struct _Interface with a raw brace initializer outside __unsafe",
                           "use _Make_interface(IfaceT, &vtable, &impl) to construct a type-checked interface");
        }
        if (init->type != NULL && init->type->kind == TY_STRUCT) {
            const ZeusType *sc_ty = init->type->canon != NULL ? init->type->canon : init->type;
            for (const ZeusField *f = sc_ty->fields; f != NULL; f = f->next) {
                bool f_must = (f->safec != NULL && f->safec->is_must_init) ||
                              sc_type_is_must_init(f->type);
                if (!f_must) { continue; }
                bool found = false;
                for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
                    if (it->field == f) { found = true; break; }
                }
                if (!found) {
                    (void)sc_errorf(st->sc, 211u, init->loc, false,
                                    "explicitly initialize every _Must_init field in the struct initializer",
                                    "initializer for struct '%s' omits _Must_init field '%s'",
                                    sc_ty->tag.ptr != NULL ? sc_ty->tag.ptr : "<anon>",
                                    f->name.ptr != NULL ? f->name.ptr : "<anon>");
                }
            }
        }
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            if (it->value != NULL && it->value->kind == INIT_EXPR) {
                const ZeusType *ft = (it->field != NULL) ? it->field->type : it->value->type;
                check_fnptr_promise_assign(st, ft, it->value->expr, it->value->loc);
                check_distinct_assign(st, ft, it->value->expr, it->value->loc);
            }
            check_init(st, it->value);
        }
    }
}

static bool is_static_callback_void_param_cast(SubsetState *st, const ZeusExpr *cast_e) {
    if (st->cur_fn == NULL || !st->cur_fn->is_static || cast_e == NULL ||
        cast_e->kind != EXPR_CAST || cast_e->cast.operand == NULL) {
        return false;
    }
    const ZeusExpr *op = cast_e->cast.operand;
    if (op->kind != EXPR_VAR || op->var == NULL || !op->var->is_param) {
        return false;
    }
    if (op->type == NULL || op->type->kind != TY_PTR || op->type->base == NULL ||
        op->type->base->kind != TY_VOID) {
        return false;
    }
    if (cast_e->type == NULL || cast_e->type->kind != TY_PTR || cast_e->type->base == NULL ||
        cast_e->type->base->kind == TY_VOID) {
        return false;
    }
    /* Record this static callback's void * -> T * cast for end-of-TU pairing check */
    for (CbCastInfo *c = st->cb_casts; c != NULL; c = c->next) {
        if (c->fn == st->cur_fn && c->user_param_idx == op->var->param_idx) {
            if (!types_same_unqual(c->target_ptr_ty, cast_e->type)) {
                c->has_conflict = true;
                (void)sc_error(st->sc, 175u, cast_e->loc, false,
                               "static callback casts 'void *' parameter to multiple incompatible pointer types",
                               "cast callback userdata parameter to a single concrete pointer type");
            }
            return true;
        }
    }
    CbCastInfo *nc = ZEUS_ARENA_NEW(st->sc->arena, CbCastInfo);
    nc->fn = st->cur_fn;
    nc->target_ptr_ty = cast_e->type;
    nc->user_param_idx = op->var->param_idx;
    nc->loc = cast_e->loc;
    nc->next = st->cb_casts;
    st->cb_casts = nc;
    return true;
}

static void check_fnptr_promise_assign(SubsetState *st, const ZeusType *dst,
                                       const ZeusExpr *src_expr, ZeusSourceLoc loc) {
    if (dst == NULL || src_expr == NULL || src_expr->type == NULL) { return; }
    if (dst->kind != TY_PTR || dst->base == NULL || dst->base->kind != TY_FUNC) { return; }
    const ZeusType *src = src_expr->type;
    if (src->kind == TY_FUNC || (src->kind == TY_PTR && src->base != NULL && src->base->kind == TY_FUNC)) {
        if (!func_promises_compatible(dst, src)) {
            (void)sc_error(st->sc, 130u, loc, false,
                           "function pointer conversion drops or changes Safe C ownership/bounds/nullability promises",
                           "match _Owned, _Nullable, and __counted_by annotations on both function signatures");
        }
    }
}

static void check_cast(SubsetState *st, const ZeusExpr *e, bool allow_void_ptr_arg) {
    const ZeusExpr *op = e->cast.operand;
    if (op == NULL || e->type == NULL || op->type == NULL) { return; }
    const ZeusType *dst = e->type;
    const ZeusType *src = op->type;

    if (dst->kind != TY_PTR && src->kind != TY_PTR) {
        return; /* scalar numeric cast (float->int checked at runtime in S1) */
    }
    /* Function-to-function-pointer decay or fn-ptr cast */
    if (dst->kind == TY_PTR && dst->base != NULL && dst->base->kind == TY_FUNC) {
        if (src->kind == TY_FUNC || (src->kind == TY_PTR && src->base != NULL && src->base->kind == TY_FUNC)) {
            if (!func_promises_compatible(dst, src)) {
                (void)sc_error(st->sc, 130u, e->loc, false,
                               "function pointer conversion drops or changes Safe C ownership/bounds/nullability promises",
                               "match _Owned, _Nullable, and __counted_by annotations on both function signatures");
            }
            return;
        }
    }
    /* Integer -> Pointer */
    if (dst->kind == TY_PTR && src->kind != TY_PTR) {
        if (is_null_zero_lit(op)) { return; }
        (void)sc_error(st->sc, 115u, e->loc, false,
                       "integer-to-pointer cast is forbidden in Safe C",
                       "use typed pointers or NULL instead of forging addresses from integers");
        return;
    }
    /* Pointer -> Integer (allow void discard and _Bool truth test) */
    if (dst->kind != TY_PTR && src->kind == TY_PTR) {
        if (dst->kind == TY_VOID || dst->kind == TY_BOOL) { return; }
        (void)sc_error(st->sc, 116u, e->loc, false,
                       "pointer-to-integer cast is forbidden in Safe C",
                       "compare pointers directly or use ptrdiff_t pointer subtraction within the same buffer");
        return;
    }

    /* Pointer -> Pointer */
    const ZeusType *db = dst->base;
    const ZeusType *sb = src->base;
    if (db == NULL || sb == NULL) { return; }

    /* Dropping const qualifier is forbidden */
    if (sb->is_const && !db->is_const && !is_null_zero_lit(op)) {
        (void)sc_error(st->sc, 121u, e->loc, false,
                       "cast discards 'const' qualifier from pointer target type",
                       "keep the destination pointer const-qualified");
        return;
    }

    /* T * -> void * */
    if (db->kind == TY_VOID) {
        if (sb->kind == TY_VOID) { return; }
        if (db->is_const || allow_void_ptr_arg) { return; }
        if (sc_type_contains_pointer(sb, 0u)) {
            (void)sc_error(st->sc, 117u, e->loc, false,
                           "cannot convert pointer to pointer-holding type into mutable 'void *'",
                           "use 'const void *' for read-only inspection or typed functions");
        }
        return;
    }

    /* void * -> T * */
    if (sb->kind == TY_VOID) {
        if (is_null_zero_lit(op)) { return; }
        if (is_fresh_alloc_expr(op)) {
            /* Check over-aligned (> 16B) malloc target */
            if (db->align > 16u &&
                !(op->kind == EXPR_CALL && op->call.callee != NULL &&
                  op->call.callee->kind == EXPR_FUNC_REF &&
                  strcmp(op->call.callee->func_ref->name.ptr, "aligned_alloc") == 0)) {
                (void)sc_error(st->sc, 120u, e->loc, false,
                               "malloc/calloc does not guarantee alignment > 16 bytes for this type",
                               "use aligned_alloc(alignof(T), size) for over-aligned types");
            }
            /* Check realloc on pointer-holding type */
            if (op->kind == EXPR_CALL && op->call.callee != NULL &&
                op->call.callee->kind == EXPR_FUNC_REF &&
                strcmp(op->call.callee->func_ref->name.ptr, "realloc") == 0 &&
                sc_type_contains_pointer(db, 0u)) {
                (void)sc_error(st->sc, 119u, e->loc, false,
                               "realloc cannot be used on pointer-holding types (uninitialized tail bytes)",
                               "allocate a new zeroed array with calloc, copy elements, and free the old buffer");
            }
            return;
        }
        if (is_static_callback_void_param_cast(st, e)) {
            return;
        }
        if (is_in6_addr_const_word_cast(db, op)) {
            return;
        }
        (void)sc_error(st->sc, 118u, e->loc, false,
                       "cannot cast 'void *' to a typed pointer in Safe C",
                       "only fresh allocator returns and verified static callback userdata parameters may cast from void *");
        return;
    }

    /* T1 * -> T2 * */
    if (types_same_unqual(db, sb)) {
        return;
    }
    /* Casting non-allocator buffer to a FAM struct is forbidden */
    if (db->kind == TY_STRUCT && sc_type_has_fam(db)) {
        (void)sc_error(st->sc, 127u, e->loc, false,
                       "cannot cast buffer pointer to a flexible-array-member struct",
                       "allocate flexible-array structs directly via calloc/malloc");
        return;
    }
    /* Allow pointer-free byte views (char * / unsigned char *) or alignment-1 bytesStruct,
     * forbidding casts from _Private, _Capability, _Atomic, _Bool, or _Tagged_by types. */
    bool no_sa = ((st->sc->flags & ZEUS_SAFEC_NO_STRICT_ALIASING) != 0u);
    if (!sc_type_contains_pointer(db, 0u) && !sc_type_contains_pointer(sb, 0u) &&
        !type_contains_private(sb, 0u) && !type_contains_private(db, 0u) &&
        !sc_type_contains_atomic_or_lock(sb, 0u) && !sc_type_contains_atomic_or_lock(db, 0u) &&
        !type_contains_bool(sb, 0u) && !type_contains_bool(db, 0u) &&
        !type_contains_tagged_union(sb, 0u) && !type_contains_tagged_union(db, 0u) &&
        ((db->align <= sb->align && (is_byte_char_type(db) || is_bytes_struct(db))) ||
         no_sa)) {
        return;
    }
    (void)sc_error(st->sc, 118u, e->loc, false,
                   "incompatible pointer type cast is forbidden in Safe C",
                   "avoid type-punning casts; use memcpy for byte reinterpretation or char/uint8_t byte views");
}

/* Extract canonical root object identity for unrelated pointer sub/cmp detection.
 * Returns non-NULL pointer identity (ZeusVar* or ZeusGlobal*) if rooted at a known object. */
static const void *ptr_expr_object_root(const ZeusExpr *e) {
    while (e != NULL) {
        if (e->kind == EXPR_CAST) { e = e->cast.operand; continue; }
        if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
            if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_UNARY &&
                e->unary.operand->unary.op == UN_DEREF) {
                /* &a[i] -> UN_ADDR(UN_DEREF(a + i)) */
                e = e->unary.operand->unary.operand;
                continue;
            }
            e = e->unary.operand;
            continue;
        }
        if (e->kind == EXPR_MEMBER) { e = e->member.base; continue; }
        if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB)) {
            if (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR) {
                e = e->binary.lhs;
                continue;
            }
            if (e->binary.rhs->type != NULL && e->binary.rhs->type->kind == TY_PTR) {
                e = e->binary.rhs;
                continue;
            }
        }
        if (e->kind == EXPR_VAR && e->var != NULL) {
            /* Only treat non-pointer objects (arrays/structs/scalars whose address was taken)
             * as distinct roots — two local pointers could alias the same buffer! */
            if (e->var->type != NULL && e->var->type->kind != TY_PTR) {
                return (const void *)e->var;
            }
            return NULL;
        }
        if (e->kind == EXPR_GLOBAL && e->global != NULL) {
            if (e->global->type != NULL && e->global->type->kind != TY_PTR) {
                return (const void *)e->global;
            }
            return NULL;
        }
        break;
    }
    return NULL;
}

static void check_discarded_nodiscard(SubsetState *st, const ZeusExpr *e) {
    if (e == NULL) { return; }
    while (e != NULL) {
        if (e->kind == EXPR_CAST && e->cast.is_implicit) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_COMMA) {
            e = e->comma.rhs;
        } else {
            break;
        }
    }
    if (e == NULL) { return; }
    if (e->kind == EXPR_TERNARY) {
        check_discarded_nodiscard(st, e->ternary.then_expr);
        check_discarded_nodiscard(st, e->ternary.else_expr);
        return;
    }
    if (e->kind != EXPR_CALL || e->type == NULL || e->type->kind == TY_VOID) {
        return;
    }
    const ZeusExpr *ce = e->call.callee;
    while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) {
        ce = ce->cast.operand;
    }
    const ZeusFunc *cf = (ce != NULL && ce->kind == EXPR_FUNC_REF) ? ce->func_ref : NULL;
    if (cf != NULL && (cf->is_warn_unused || (cf->safec != NULL && cf->safec->is_warn_unused))) {
        (void)sc_errorf(st->sc, 203u, e->loc, false,
                        "assign/check the return value or explicitly cast the call to (void)",
                        "ignoring return value of _Nodiscard function '%s'",
                        cf->name.ptr != NULL ? cf->name.ptr : "<fn>");
    }
}

static bool expr_derefs_null_terminated(const ZeusExpr *lhs) {
    if (lhs == NULL || lhs->kind != EXPR_UNARY || lhs->unary.op != UN_DEREF) { return false; }
    const ZeusExpr *p = lhs->unary.operand;
    while (p != NULL) {
        if (p->kind == EXPR_CAST) { p = p->cast.operand; continue; }
        if (p->kind == EXPR_BINARY && (p->binary.op == BIN_ADD || p->binary.op == BIN_SUB)) {
            p = (p->binary.lhs->type != NULL && p->binary.lhs->type->kind == TY_PTR)
                    ? p->binary.lhs : p->binary.rhs;
            continue;
        }
        break;
    }
    if (p == NULL || p->type == NULL || p->type->kind != TY_PTR) { return false; }
    if (p->type->safec != NULL &&
        (p->type->safec->is_null_terminated ||
         (p->type->safec->bounds_kind == SC_BND_TERMINATED_BY &&
          p->type->safec->terminated_val == 0))) {
        return true;
    }
    return false;
}

static void check_stmt(SubsetState *st, const ZeusStmt *s);

static void check_expr(SubsetState *st, const ZeusExpr *e, bool is_direct_callee,
                       bool allow_void_ptr_arg, bool allow_fam_cast_dest) {
    (void)allow_fam_cast_dest;
    if (e == NULL) { return; }

    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_VAR:
        case EXPR_GLOBAL:
            break;

        case EXPR_FUNC_REF: {
            const ZeusFunc *fn = e->func_ref;
            if (!is_direct_callee && fn != NULL) {
                if (fn->safec != NULL && fn->safec->pre_conds != NULL) {
                    (void)sc_errorf(st->sc, 54u, e->loc, false,
                                    "wrap the _Pre()-annotated function in a checked helper without _Pre()",
                                    "cannot take address of function '%s' which carries a _Pre() precondition",
                                    fn->name.ptr != NULL ? fn->name.ptr : "");
                }
                if (fn->safec != NULL &&
                    (fn->safec->requires_locks != NULL ||
                     fn->safec->acquires_locks != NULL ||
                     fn->safec->releases_locks != NULL)) {
                    (void)sc_errorf(st->sc, 132u, e->loc, false,
                                    "call lock-contract functions directly instead of through function pointers",
                                    "cannot take address of function '%s' which carries _Requires_lock/_Acquires_lock/_Releases_lock contracts",
                                    fn->name.ptr != NULL ? fn->name.ptr : "");
                }
                if (!fn->is_defined && sc_func_is_system_or_legacy(fn)) {
                    (void)sc_errorf(st->sc, 131u, e->loc, false,
                                    "wrap the library function in a local static wrapper function",
                                    "cannot take address of library function '%s' directly",
                                    fn->name.ptr != NULL ? fn->name.ptr : "");
                }
            }
            break;
        }

        case EXPR_LABEL_ADDR:
            (void)sc_error(st->sc, 100u, e->loc, false,
                           "labels-as-values ('&&label') are not in Safe C",
                           "use a switch statement instead of computed goto");
            break;

        case EXPR_VA_ARG:
            (void)sc_error(st->sc, 142u, e->loc, false,
                           "va_arg() is not permitted in Safe C outside __unsafe",
                           "use typed parameters or a tagged array instead of variadic arguments");
            check_expr(st, e->va_arg_expr.ap, false, false, false);
            break;

        case EXPR_SAFEC_TAKE:
            check_expr(st, e->safec_take.lval, false, false, false);
            break;

        case EXPR_SAFEC_INTRINSIC: {
            uint8_t ik = e->safec_intr.intr_kind;
            if (ik == SC_INTR_MAKE_INTERFACE) {
                check_make_interface(st, e);
                check_expr(st, e->safec_intr.arg0, false, false, false);
                check_expr(st, e->safec_intr.arg1, false, false, false);
                break;
            }
            if (ik == SC_INTR_COUNTED_BY_REF) {
                (void)sc_error(st->sc, 32u, e->loc, false,
                               "wrap __builtin_counted_by_ref() mutation in __unsafe or read via *__builtin_counted_by_ref() / const pointer",
                               "taking a mutable pointer to a __counted_by count via __builtin_counted_by_ref() is not allowed outside __unsafe");
                check_expr(st, e->safec_intr.arg0, false, false, false);
                break;
            }
            if (ik == SC_INTR_FORGE_SINGLE || ik == SC_INTR_FORGE_BIDI ||
                ik == SC_INTR_FORGE_NT || ik == SC_INTR_UNSAFE_NT_TO_INDEXABLE ||
                ik == SC_INTR_UNSAFE_NT_FROM_INDEXABLE) {
                (void)sc_error(st->sc, 109u, e->loc, false,
                               "__unsafe_forge_* / __unsafe_null_terminated_* intrinsic is only allowed inside __unsafe",
                               "use __null_terminated_to_indexable() or wrap the trust boundary in __unsafe { ... }");
            }
            check_expr(st, e->safec_intr.arg0, false, false, false);
            check_expr(st, e->safec_intr.arg1, false, false, false);
            check_expr(st, e->safec_intr.arg2, false, false, false);
            break;
        }

        case EXPR_UNARY:
            if (e->unary.op == UN_DEREF && e->unary.operand != NULL &&
                e->unary.operand->kind == EXPR_SAFEC_INTRINSIC &&
                e->unary.operand->safec_intr.intr_kind == SC_INTR_COUNTED_BY_REF) {
                /* Read-only deref `*__builtin_counted_by_ref(x)` does not mutate the count */
                check_expr(st, e->unary.operand->safec_intr.arg0, false, false, false);
                break;
            }
            if (e->unary.op == UN_ADDR && e->unary.operand != NULL) {
                const ZeusExpr *op = e->unary.operand;
                if (op->kind == EXPR_MEMBER && op->member.base != NULL &&
                    op->member.base->type != NULL) {
                    const ZeusType *bt = op->member.base->type;
                    if (op->member.is_arrow && bt->kind == TY_PTR) { bt = bt->base; }
                    /* Packed member address check */
                    if (bt != NULL && bt->safec != NULL && bt->safec->is_packed) {
                        (void)sc_error(st->sc, 110u, e->loc, false,
                                       "taking the address of a member in a packed struct produces an unaligned pointer",
                                       "copy the packed field to a local variable first");
                    }
                    /* Union alias check: &u.m forbidden if sibling differs in type
                     * (exempt standard POSIX `struct in6_addr` pure byte/word view union,
                     * and numeric pointer-free unions under -fno-strict-aliasing). */
                    bool allow_no_sa_union = ((st->sc->flags & ZEUS_SAFEC_NO_STRICT_ALIASING) != 0u) &&
                                             bt != NULL &&
                                             !sc_type_contains_pointer(bt, 0u) &&
                                             !type_contains_bool(bt, 0u) &&
                                             !sc_type_contains_atomic_or_lock(bt, 0u) &&
                                             !type_contains_tagged_union(bt, 0u);
                    if (bt != NULL && bt->kind == TY_UNION && op->member.field != NULL &&
                        !allow_no_sa_union &&
                        !(is_in6_addr_byte_word_union(bt) &&
                          expr_enclosing_is_in6_addr(op->member.base))) {
                        for (const ZeusField *sf = bt->fields; sf != NULL; sf = sf->next) {
                            if (sf != op->member.field &&
                                !types_same_unqual(sf->type, op->member.field->type)) {
                                (void)sc_error(st->sc, 146u, e->loc, false,
                                               "cannot take the address of a union member with differently typed siblings",
                                               "copy the union field to a local variable instead");
                                break;
                            }
                        }
                    }
                }
            }
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_UNARY &&
                    e->unary.operand->unary.op == UN_DEREF &&
                    e->unary.operand->unary.operand != NULL &&
                    e->unary.operand->unary.operand->kind == EXPR_SAFEC_INTRINSIC &&
                    e->unary.operand->unary.operand->safec_intr.intr_kind == SC_INTR_COUNTED_BY_REF) {
                    (void)sc_error(st->sc, 33u, e->loc, false,
                                   "cannot modify __counted_by count via __builtin_counted_by_ref() outside __unsafe",
                                   "update count and pointer together with _Set() or wrap in __unsafe");
                }
                if (expr_derefs_null_terminated(e->unary.operand)) {
                    (void)sc_error(st->sc, 34u, e->loc, false,
                                   "modifying a __null_terminated element via ++/-- may overwrite the NUL terminator",
                                   "use a __counted_by buffer for mutable strings or write only '\\0'");
                }
                restrict_record_lval_mutation(st, e->unary.operand, e->loc);
            }
            check_expr(st, e->unary.operand, false, false, false);
            break;

        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_UNARY &&
                e->unary.operand->unary.op == UN_DEREF &&
                e->unary.operand->unary.operand != NULL &&
                e->unary.operand->unary.operand->kind == EXPR_SAFEC_INTRINSIC &&
                e->unary.operand->unary.operand->safec_intr.intr_kind == SC_INTR_COUNTED_BY_REF) {
                (void)sc_error(st->sc, 33u, e->loc, false,
                               "cannot modify __counted_by count via __builtin_counted_by_ref() outside __unsafe",
                               "update count and pointer together with _Set() or wrap in __unsafe");
            }
            if (expr_derefs_null_terminated(e->unary.operand)) {
                (void)sc_error(st->sc, 34u, e->loc, false,
                               "modifying a __null_terminated element via ++/-- may overwrite the NUL terminator",
                               "use a __counted_by buffer for mutable strings or write only '\\0'");
            }
            restrict_record_lval_mutation(st, e->unary.operand, e->loc);
            check_expr(st, e->unary.operand, false, false, false);
            break;

        case EXPR_BINARY:
            if (e->binary.op != BIN_LOGAND && e->binary.op != BIN_LOGOR) {
                check_unsequenced_pair(st, e->loc, e->binary.lhs, e->binary.rhs, false);
                const ZeusType *dl_ty = expr_effective_distinct_type(e->binary.lhs, 0u);
                const ZeusType *dr_ty = expr_effective_distinct_type(e->binary.rhs, 0u);
                uint32_t dl = distinct_id_of(dl_ty);
                uint32_t dr = distinct_id_of(dr_ty);
                if (dl != dr) {
                    bool lit_ok = (dl != 0u && dr == 0u &&
                                   expr_is_representable_lit_for(e->binary.rhs, dl_ty)) ||
                                  (dr != 0u && dl == 0u &&
                                   expr_is_representable_lit_for(e->binary.lhs, dr_ty));
                    if (!lit_ok) {
                        (void)sc_errorf_span2(
                            st->sc, 212u, e->binary.lhs->loc, e->binary.rhs->loc,
                            "incompatible _Distinct operand here", false,
                            "cast both operands explicitly to the same type before combining them",
                            "cannot implicitly combine distinct types '%s' and '%s'",
                            distinct_name_of(dl_ty), distinct_name_of(dr_ty));
                    }
                }
            }
            /* Parser lowers pointer subtraction `p - q` into `((ptrdiff_t)p - (ptrdiff_t)q) / sizeof(T)`
             * using implicit EXPR_CAST(ptr -> ptrdiff_t). Allow valid same-object subtraction while
             * rejecting unrelated-object subtraction with [SC0112]! */
            if (e->binary.op == BIN_SUB &&
                e->binary.lhs->kind == EXPR_CAST && e->binary.lhs->cast.is_implicit &&
                e->binary.lhs->cast.operand != NULL &&
                e->binary.lhs->cast.operand->type != NULL &&
                e->binary.lhs->cast.operand->type->kind == TY_PTR &&
                e->binary.rhs->kind == EXPR_CAST && e->binary.rhs->cast.is_implicit &&
                e->binary.rhs->cast.operand != NULL &&
                e->binary.rhs->cast.operand->type != NULL &&
                e->binary.rhs->cast.operand->type->kind == TY_PTR) {
                const ZeusExpr *pl = e->binary.lhs->cast.operand;
                const ZeusExpr *pr = e->binary.rhs->cast.operand;
                const void *rl = ptr_expr_object_root(pl);
                const void *rr = ptr_expr_object_root(pr);
                if (rl != NULL && rr != NULL && rl != rr) {
                    (void)sc_error(st->sc, 112u, e->loc, false,
                                   "pointer subtraction between unrelated objects is undefined behavior",
                                   "only subtract pointers within the same array or buffer");
                }
                check_expr(st, pl, false, false, false);
                check_expr(st, pr, false, false, false);
                break;
            }
            if ((e->binary.op == BIN_SUB || e->binary.op == BIN_LT || e->binary.op == BIN_LE ||
                 e->binary.op == BIN_GT || e->binary.op == BIN_GE) &&
                e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR &&
                e->binary.rhs->type != NULL && e->binary.rhs->type->kind == TY_PTR) {
                const void *rl = ptr_expr_object_root(e->binary.lhs);
                const void *rr = ptr_expr_object_root(e->binary.rhs);
                if (rl != NULL && rr != NULL && rl != rr) {
                    (void)sc_error(st->sc, 112u, e->loc, false,
                                   "pointer subtraction or relational comparison between unrelated objects is undefined behavior",
                                   "only subtract or order pointers within the same array or buffer");
                }
            }
            check_expr(st, e->binary.lhs, false, false, false);
            check_expr(st, e->binary.rhs, false, false, false);
            break;

        case EXPR_ASSIGN:
            check_unsequenced_assign(st, e->loc, e->assign.lhs, e->assign.rhs,
                                     e->assign.is_compound);
            if (e->assign.lhs != NULL) {
                const ZeusExpr *ib = NULL;
                const ZeusType *ist = NULL;
                uint32_t fidx = 0u;
                if (extract_iface_field(e->assign.lhs, &ib, &ist, &fidx)) {
                    (void)sc_error(st->sc, 195u, e->loc, false,
                                   "cannot directly modify fields of a struct _Interface outside __unsafe",
                                   "assign a whole _Interface value created via _Make_interface()");
                }
            }
            if (!e->assign.is_compound && e->assign.lhs != NULL) {
                check_fnptr_promise_assign(st, e->assign.lhs->type, e->assign.rhs, e->loc);
                check_distinct_assign(st, e->assign.lhs->type, e->assign.rhs, e->loc);
            } else if (e->assign.is_compound && e->assign.lhs != NULL &&
                       distinct_id_of(e->assign.lhs->type) != 0u) {
                check_distinct_assign(st, e->assign.lhs->type, e->assign.rhs, e->loc);
            }
            if (e->assign.lhs != NULL && e->assign.lhs->type != NULL &&
                e->assign.lhs->type->kind == TY_STRUCT && sc_type_has_fam(e->assign.lhs->type)) {
                (void)sc_error(st->sc, 126u, e->loc, false,
                               "cannot copy-assign a flexible-array-member struct by value",
                               "copy fixed fields and the counted trailing array explicitly");
            }
            if (e->assign.lhs != NULL && e->assign.lhs->kind == EXPR_UNARY &&
                e->assign.lhs->unary.op == UN_DEREF &&
                e->assign.lhs->unary.operand != NULL &&
                e->assign.lhs->unary.operand->kind == EXPR_SAFEC_INTRINSIC &&
                e->assign.lhs->unary.operand->safec_intr.intr_kind == SC_INTR_COUNTED_BY_REF) {
                (void)sc_error(st->sc, 33u, e->loc, false,
                               "update count and pointer together with _Set() or wrap in __unsafe",
                               "cannot modify __counted_by count via __builtin_counted_by_ref() outside __unsafe");
            }
            if (expr_derefs_null_terminated(e->assign.lhs)) {
                bool is_zero_write = (!e->assign.is_compound && e->assign.rhs != NULL &&
                                      e->assign.rhs->kind == EXPR_INT_LIT &&
                                      e->assign.rhs->int_val == 0u);
                if (!is_zero_write) {
                    (void)sc_error(st->sc, 34u, e->loc, false,
                                   "writing a non-NUL value through a __null_terminated pointer can overwrite the NUL terminator",
                                   "convert to a bounded buffer with __null_terminated_to_indexable() or use a __counted_by(n) buffer");
                }
            }
            check_expr(st, e->assign.lhs, false, false, false);
            check_expr(st, e->assign.rhs, false, false, false);
            restrict_record_lval_mutation(st, e->assign.lhs, e->loc);
            break;

        case EXPR_TERNARY:
            check_expr(st, e->ternary.cond, false, false, false);
            check_fnptr_promise_assign(st, e->type, e->ternary.then_expr, e->ternary.then_expr->loc);
            check_fnptr_promise_assign(st, e->type, e->ternary.else_expr, e->ternary.else_expr->loc);
            {
                const ZeusType *tt = expr_effective_distinct_type(e->ternary.then_expr, 0u);
                const ZeusType *et = expr_effective_distinct_type(e->ternary.else_expr, 0u);
                uint32_t dt = distinct_id_of(tt);
                uint32_t de = distinct_id_of(et);
                if (dt != de) {
                    bool lit_ok = (dt != 0u && de == 0u &&
                                   expr_is_representable_lit_for(e->ternary.else_expr, tt)) ||
                                  (de != 0u && dt == 0u &&
                                   expr_is_representable_lit_for(e->ternary.then_expr, et));
                    if (!lit_ok) {
                        (void)sc_errorf(st->sc, 212u, e->loc, false,
                                        "use matching _Distinct types or explicit casts in ternary arms",
                                        "ternary branches mix distinct types '%s' and '%s'",
                                        distinct_name_of(tt), distinct_name_of(et));
                    }
                }
            }
            check_expr(st, e->ternary.then_expr, false, false, false);
            check_expr(st, e->ternary.else_expr, false, false, false);
            break;

        case EXPR_COMMA:
            check_discarded_nodiscard(st, e->comma.lhs);
            check_expr(st, e->comma.lhs, false, false, false);
            check_expr(st, e->comma.rhs, false, false, false);
            break;

        case EXPR_MEMBER: {
            if (e->member.base != NULL && e->member.base->type != NULL) {
                const ZeusType *bt = e->member.base->type;
                if (e->member.is_arrow && bt->kind == TY_PTR) { bt = bt->base; }
                if (sc_type_is_private(bt) ||
                    (e->member.field != NULL && sc_type_is_private(e->member.field->type))) {
                    (void)sc_errorf(st->sc, 170u, e->loc, false,
                                    "access _Private struct/field only through accessor functions or inside __unsafe",
                                    "cannot access _Private field '%s' of struct '%s' outside __unsafe",
                                    e->member.field != NULL && e->member.field->name.ptr != NULL
                                        ? e->member.field->name.ptr : "",
                                    bt->tag.ptr != NULL ? bt->tag.ptr : "<anon>");
                }
                if (sc_type_is_capability(bt)) {
                    (void)sc_errorf(st->sc, 27u, e->loc, false,
                                    "access _Capability lock fields only inside __unsafe lock/unlock primitives",
                                    "cannot access field '%s' of _Capability struct '%s' outside __unsafe",
                                    e->member.field != NULL && e->member.field->name.ptr != NULL
                                        ? e->member.field->name.ptr : "",
                                    bt->tag.ptr != NULL ? bt->tag.ptr : "<anon>");
                }
            }
            check_expr(st, e->member.base, false, false, false);
            break;
        }

        case EXPR_CAST:
            check_struct_or_union_type(st, e->type, e->loc);
            check_cast(st, e, allow_void_ptr_arg);
            check_expr(st, e->cast.operand, false, allow_void_ptr_arg, false);
            break;

        case EXPR_COMPOUND_LIT:
            check_struct_or_union_type(st, e->type, e->loc);
            check_init(st, e->compound_lit.init);
            break;

        case EXPR_STMT_EXPR:
            check_stmt(st, e->stmt_expr.block);
            check_expr(st, e->stmt_expr.result, false, allow_void_ptr_arg, false);
            break;

        case EXPR_CALL: {
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref
                                    : NULL;
            const char *raw_cname = (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : NULL;
            const char *cname = normalize_libc_alias(raw_cname);

            /* 1. Banned libc & memory-unmapping OS checks */
            const ZeusSafeCUserContract *uc =
                (cname != NULL && st->sc != NULL && st->sc->user_contracts != NULL)
                    ? zeus_safec_user_contract_find(st->sc->user_contracts, cname)
                    : NULL;
            if (cname != NULL) {
                bool is_local_static = (cf != NULL && cf->is_static && cf->is_defined);
                const BannedLibcEntry *ban = is_local_static ? NULL : find_banned_libc(cname);
                const ZeusSafeCOsContract *osc = is_local_static ? NULL : zeus_safec_os_contract_find(cname);
                bool req_unsafe = !is_local_static &&
                                  ((uc != NULL && (uc->flags & SC_CONTRACT_FLAG_REQUIRE_UNSAFE) != 0u) ||
                                   (osc != NULL && (osc->flags & SC_OS_REQUIRE_UNSAFE) != 0u));
                if (ban != NULL) {
                    (void)sc_errorf(st->sc, 150u, e->loc, ban->even_in_unsafe,
                                    ban->replacement,
                                    "call to banned unsafe library function '%s'", cname);
                } else if (!is_local_static && strcmp(cname, "munmap") == 0) {
                    /* ZEUS-036: unmapping virtual memory can create dangling pointers -> requires __unsafe */
                    (void)sc_errorf(st->sc, 158u, e->loc, false,
                                    "wrap munmap() inside __unsafe { ... } after ensuring no live Safe C pointers alias the mapping",
                                    "call to memory-unmapping OS function 'munmap' requires __unsafe");
                } else if (!is_local_static && strcmp(cname, "madvise") == 0) {
                    if (e->call.arg_count < 3u || !is_madvise_nondestructive_const(e->call.args[2])) {
                        (void)sc_errorf(st->sc, 158u, e->loc, false,
                                        "wrap destructive madvise() (MADV_DONTNEED/MADV_FREE/dynamic advice) inside __unsafe { ... }",
                                        "call to destructive memory-unmapping OS function 'madvise' requires __unsafe");
                    }
                } else if (req_unsafe) {
                    (void)sc_errorf(st->sc, 158u, e->loc, false,
                                    "wrap calls to this unsafe OS/library function inside __unsafe { ... }",
                                    "call to contract-restricted function '%s' requires __unsafe", cname);
                } else if (!is_local_static && is_reserved_compiler_builtin(cname)) {
                    (void)sc_errorf(st->sc, 107u, e->loc, false,
                                    "use typed Safe C operations or standard library calls instead of raw compiler builtins",
                                    "compiler builtin '%s' is not permitted in Safe C outside __unsafe",
                                    cname);
                } else if (cf != NULL && !cf->is_defined &&
                           (cf->origin_flags & ZEUS_FILE_SYSTEM) != 0u &&
                           (cf->origin_flags & (ZEUS_FILE_TYPES | ZEUS_FILE_LEGACY)) == 0u &&
                           !is_allowlisted_libc(st->sc, cname)) {
                    (void)sc_errorf(st->sc, 155u, e->loc, false,
                                    "add a #pragma clang safe_c types overlay or -fsafe-c-contracts= header declaring safe contracts for this function",
                                    "call to unverified external library function '%s'", cname);
                } else if (cf != NULL &&
                           (cf->origin_flags & ZEUS_FILE_LEGACY) != 0u &&
                           (cf->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_TYPES)) == 0u &&
                           !func_has_safec_contract(cf) &&
                           !is_allowlisted_libc(st->sc, cname)) {
                    (void)sc_errorf(st->sc, 155u, e->loc, false,
                                    "wrap calls to legacy header functions in __unsafe { ... } or pass -fsafe-c-contracts=<pkg>_safec.h",
                                    "call to legacy header function '%s' requires __unsafe", cname);
                }
                if (cf != NULL && cf->safec != NULL && cf->safec->is_unavailable) {
                    (void)sc_errorf(st->sc, 150u, e->loc, false,
                                    cf->safec->unavailable_msg.ptr != NULL
                                        ? cf->safec->unavailable_msg.ptr
                                        : "replace with a safe alternative",
                                    "call to unavailable function '%s'", cname);
                }
                if (cf != NULL && cf->safec != NULL && cf->safec->is_deprecated &&
                    !st->allow_deprecated && (cf->origin_flags & ZEUS_FILE_SYSTEM) == 0u) {
                    const char *dmsg = cf->safec->deprecated_msg.ptr;
                    (void)sc_errorf(st->sc, 204u, e->loc, false,
                                    (dmsg != NULL && dmsg[0] != '\0')
                                        ? dmsg
                                        : "replace with the recommended API or mark caller _Allow_deprecated",
                                    "call to _Deprecated function '%s'%s%s",
                                    cname,
                                    (dmsg != NULL && dmsg[0] != '\0') ? ": " : "",
                                    (dmsg != NULL && dmsg[0] != '\0') ? dmsg : "");
                }
            }

            /* 2. printf / scanf format checks & variadic restriction */
            bool is_checked_vararg = false;
            if (cname != NULL) {
                if (strcmp(cname, "printf") == 0) {
                    check_printf_scanf_call(st, e, false, 0u, 1u); is_checked_vararg = true;
                } else if (strcmp(cname, "fprintf") == 0 || strcmp(cname, "dprintf") == 0) {
                    check_printf_scanf_call(st, e, false, 1u, 2u); is_checked_vararg = true;
                } else if (strcmp(cname, "snprintf") == 0) {
                    check_printf_scanf_call(st, e, false, 2u, 3u); is_checked_vararg = true;
                } else if (strcmp(cname, "vprintf") == 0) {
                    check_printf_scanf_call(st, e, false, 0u, 0u); is_checked_vararg = true;
                } else if (strcmp(cname, "vfprintf") == 0 || strcmp(cname, "vdprintf") == 0) {
                    check_printf_scanf_call(st, e, false, 1u, 0u); is_checked_vararg = true;
                } else if (strcmp(cname, "vsnprintf") == 0) {
                    check_printf_scanf_call(st, e, false, 2u, 0u); is_checked_vararg = true;
                } else if (strcmp(cname, "scanf") == 0) {
                    check_printf_scanf_call(st, e, true, 0u, 1u); is_checked_vararg = true;
                } else if (strcmp(cname, "fscanf") == 0 || strcmp(cname, "sscanf") == 0) {
                    check_printf_scanf_call(st, e, true, 1u, 2u); is_checked_vararg = true;
                } else if (strcmp(cname, "open") == 0 || strcmp(cname, "openat") == 0 ||
                           strcmp(cname, "fcntl") == 0) {
                    is_checked_vararg = true;
                }
            }
            if (cf != NULL && cf->safec != NULL && cf->safec->has_format && !is_checked_vararg) {
                uint32_t fi = cf->safec->format_str_idx > 0u ? cf->safec->format_str_idx - 1u : 0u;
                uint32_t vi = cf->safec->format_va_idx > 0u ? cf->safec->format_va_idx - 1u : 0u;
                check_printf_scanf_call(st, e, cf->safec->format_is_scanf, fi, vi);
                is_checked_vararg = true;
            }
            /* Reject arbitrary variadic calls */
            if (cf != NULL && cf->type != NULL && cf->type->is_variadic &&
                e->call.arg_count > cf->type->param_count && !is_checked_vararg &&
                !(cf->safec != NULL && cf->safec->is_unsafe) &&
                !(cname != NULL && (strncmp(cname, "__c11_atomic_", 13u) == 0 ||
                                    strncmp(cname, "__atomic_", 9u) == 0 ||
                                    strncmp(cname, "__builtin_", 10u) == 0))) {
                (void)sc_errorf(st->sc, 140u, e->loc, false,
                                "use fixed-arity functions or pass a typed counted array instead of '...'",
                                "calling variadic function '%s' with extra arguments is not permitted in Safe C",
                                cname != NULL ? cname : "<fn>");
            }

            /* 3. memcpy/memset whole-FAM, tagged-union, and _Private struct checks */
            if (cname != NULL &&
                (strcmp(cname, "memcpy") == 0 || strcmp(cname, "memmove") == 0 ||
                 strcmp(cname, "memset") == 0) &&
                e->call.arg_count >= 1u) {
                const ZeusExpr *dst_a = e->call.args[0];
                while (dst_a != NULL && dst_a->kind == EXPR_CAST) { dst_a = dst_a->cast.operand; }
                if (dst_a != NULL && dst_a->type != NULL && dst_a->type->kind == TY_PTR &&
                    dst_a->type->base != NULL) {
                    const ZeusType *db = dst_a->type->base;
                    if (sc_type_has_fam(db)) {
                        (void)sc_error(st->sc, 128u, e->loc, false,
                                       "cannot byte-overwrite a flexible-array-member struct with memcpy/memset",
                                       "copy individual fields and the counted trailing array separately");
                    }
                    if (type_contains_tagged_union(db, 0u)) {
                        (void)sc_error(st->sc, 41u, e->loc, false,
                                       "cannot byte-overwrite a tagged-union struct with memcpy/memset",
                                       "assign the tag and active union member explicitly");
                    }
                    if (type_contains_private(db, 0u)) {
                        (void)sc_error(st->sc, 170u, e->loc, false,
                                       "cannot byte-overwrite a _Private struct with memcpy/memset outside __unsafe",
                                       "use accessor functions or wrap the implementation in __unsafe");
                    }
                    if (sc_type_is_interface(db)) {
                        (void)sc_error(st->sc, 195u, e->loc, false,
                                       "cannot byte-overwrite a struct _Interface with memcpy/memset outside __unsafe",
                                       "assign a whole _Interface value created via _Make_interface()");
                    }
                }
            }

            /* 3b. strnlen(s, maxlen): accept __null_terminated OR bounded buffers; reject unbounded single ptrs */
            if (cname != NULL && strcmp(cname, "strnlen") == 0 && e->call.arg_count >= 2u) {
                const ZeusExpr *sa = e->call.args[0];
                const ZeusExpr *na = e->call.args[1];
                const ZeusType *sat = (sa != NULL) ? sa->type : NULL;
                ZeusSafeCBoundsKind bk = sc_type_bounds_kind(sat);
                uint64_t arr_len = 0u;
                bool is_fixed_arr = expr_fixed_char_array_len(sa, 0u, &arr_len);
                bool is_nt = expr_is_null_terminated(sa, 0u);
                bool is_bounded = is_nt || is_fixed_arr ||
                                  bk == SC_BND_COUNTED_BY || bk == SC_BND_SIZED_BY ||
                                  bk == SC_BND_COUNTED_BY_OR_NULL || bk == SC_BND_SIZED_BY_OR_NULL ||
                                  bk == SC_BND_ENDED_BY || bk == SC_BND_BIDI || bk == SC_BND_INDEXABLE;
                int64_t max_const = -1;
                bool has_max_const = eval_printf_const_prec(na, 0u, &max_const);
                if (!is_bounded && !(has_max_const && max_const >= 0 && max_const <= 1)) {
                    (void)sc_error(st->sc, 163u, sa->loc, false,
                                   "strnlen() requires a __null_terminated string or bounded buffer (__counted_by/__sized_by/array)",
                                   "annotate the pointer with __null_terminated or __counted_by(maxlen)");
                }
            }

            /* 4. Unsequenced argument evaluation order (`order` rule) */
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                for (uint32_t j = i + 1u; j < e->call.arg_count; j++) {
                    check_unsequenced_pair(st, e->loc, e->call.args[i], e->call.args[j], true);
                }
            }

            /* 5. Determine which arguments allow void * (free/realloc/callback user arg/_Interface ctx) */
            bool is_free_like = (cname != NULL && (strcmp(cname, "free") == 0 ||
                                                   strcmp(cname, "realloc") == 0));
            uint32_t cb_user_idx = UINT32_MAX;
            if (cf != NULL && cf->safec != NULL && cf->safec->has_callback) {
                if (cf->safec->callback_user_idx > 0u) { cb_user_idx = cf->safec->callback_user_idx - 1u; }
            }
            bool is_verified_iface_call = false;
            if (cf == NULL && e->call.callee != NULL) {
                const ZeusExpr *ce = e->call.callee;
                while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) {
                    ce = ce->cast.operand;
                }
                if (ce != NULL && ce->kind == EXPR_MEMBER && ce->member.is_arrow &&
                    ce->member.base != NULL) {
                    const ZeusExpr *ib = NULL;
                    const ZeusType *ist = NULL;
                    uint32_t fidx = 0u;
                    if (extract_iface_field(ce->member.base, &ib, &ist, &fidx) && fidx == 0u) {
                        bool ctx_ok = false;
                        if (e->call.arg_count >= 1u) {
                            const ZeusExpr *aib = NULL;
                            const ZeusType *aist = NULL;
                            uint32_t afidx = 0u;
                            if (extract_iface_field(e->call.args[0], &aib, &aist, &afidx) &&
                                afidx == 1u && aist == ist && iface_expr_same(ib, aib, 0u)) {
                                ctx_ok = true;
                            }
                        }
                        if (ctx_ok) {
                            is_verified_iface_call = true;
                        } else {
                            (void)sc_error(st->sc, 196u, e->loc, false,
                                           "_Interface vtable dispatch must pass the matching ctx field of the same _Interface instance",
                                           "call dev.vtable->method(dev.ctx, ...) using the same interface value");
                        }
                    }
                }
            }

            check_expr(st, e->call.callee, true, false, false);
            const ZeusType *callee_ft = NULL;
            if (cf != NULL && cf->type != NULL && cf->type->kind == TY_FUNC) {
                callee_ft = cf->type;
            } else if (e->call.callee != NULL && e->call.callee->type != NULL) {
                const ZeusType *ct = e->call.callee->type;
                if (ct->kind == TY_FUNC) { callee_ft = ct; }
                else if (ct->kind == TY_PTR && ct->base != NULL && ct->base->kind == TY_FUNC) {
                    callee_ft = ct->base;
                }
            }
            check_restrict_call_aliasing(st, e, callee_ft, cname);
            restrict_record_call_mutations(st, e, callee_ft, cf);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                bool allow_vp = (is_free_like && i == 0u) || (i == cb_user_idx) ||
                                (is_verified_iface_call && i == 0u);
                if (callee_ft != NULL && i < callee_ft->param_count) {
                    const ZeusType *pt = callee_ft->param_types[i];
                    if (pt != NULL && pt->kind == TY_PTR && pt->base != NULL &&
                        pt->base->kind == TY_VOID && sc_type_is_owned(pt)) {
                        /* Custom deallocator / allocator hook taking void *_Owned */
                        allow_vp = true;
                    }
                    check_fnptr_promise_assign(st, pt,
                                               e->call.args[i], e->call.args[i]->loc);
                    check_distinct_assign(st, pt, e->call.args[i], e->call.args[i]->loc);
                    ZeusSafeCParamFlow pflow = sc_type_param_flow(pt);
                    if (pflow == SC_FLOW_OUT || pflow == SC_FLOW_INOUT) {
                        const ZeusExpr *raw_arg = e->call.args[i];
                        while (raw_arg != NULL && raw_arg->kind == EXPR_CAST &&
                               raw_arg->cast.is_implicit) {
                            raw_arg = raw_arg->cast.operand;
                        }
                        if (raw_arg != NULL && raw_arg->type != NULL &&
                            raw_arg->type->kind == TY_PTR && raw_arg->type->base != NULL &&
                            raw_arg->type->base->is_const) {
                            (void)sc_errorf(st->sc, 206u, e->call.args[i]->loc, false,
                                            "pass a pointer to non-const storage for an _Out/_Inout parameter",
                                            "cannot pass pointer to const data to %s parameter %u of '%s'",
                                            pflow == SC_FLOW_OUT ? "_Out" : "_Inout",
                                            i + 1u,
                                            cname != NULL ? cname : "<fn>");
                        }
                    }
                    /* ZEUS-032: Diagnose passing an unannotated legacy or __single char *
                     * into a __null_terminated parameter (including unannotated const char *),
                     * which would otherwise silently compile and trap with 1-byte __single NUL bounds. */
                    bool param_contract_nt = false;
                    if (uc != NULL) {
                        for (const ZeusSafeCContractParam *pb = uc->param_bounds; pb != NULL; pb = pb->next) {
                            if (pb->ptr_idx == i && pb->kind == SC_CONTRACT_PARAM_NULL_TERMINATED) {
                                param_contract_nt = true;
                                break;
                            }
                        }
                    }
                    if ((pt != NULL && sc_type_is_null_terminated(pt)) || param_contract_nt) {
                        const ZeusExpr *raw = e->call.args[i];
                        while (raw != NULL && raw->kind == EXPR_CAST && raw->cast.is_implicit) {
                            raw = raw->cast.operand;
                        }
                        if (raw != NULL && raw->kind != EXPR_STR_LIT &&
                            !(raw->kind == EXPR_INT_LIT && raw->int_val == 0u) &&
                            raw->type != NULL && raw->type->kind == TY_PTR &&
                            !sc_type_is_null_terminated(raw->type)) {
                            ZeusSafeCBoundsKind rbk = sc_type_bounds_kind(raw->type);
                            bool is_legacy_single = false;
                            if (rbk == SC_BND_SINGLE) {
                                is_legacy_single = true;
                            } else if (rbk == SC_BND_DEFAULT) {
                                if (raw->kind == EXPR_MEMBER && raw->member.base != NULL &&
                                    raw->member.base->type != NULL) {
                                    const ZeusType *bt = raw->member.base->type;
                                    if (raw->member.is_arrow && bt->kind == TY_PTR) { bt = bt->base; }
                                    const ZeusType *bc = (bt != NULL && bt->canon != NULL) ? bt->canon : bt;
                                    if (bt != NULL &&
                                        (((bt->origin_flags | bc->origin_flags) & ZEUS_FILE_LEGACY) != 0u)) {
                                        is_legacy_single = true;
                                    }
                                } else if (raw->kind == EXPR_CALL && raw->call.callee != NULL &&
                                           raw->call.callee->kind == EXPR_FUNC_REF &&
                                           raw->call.callee->func_ref != NULL &&
                                           (raw->call.callee->func_ref->origin_flags & ZEUS_FILE_LEGACY) != 0u) {
                                    is_legacy_single = true;
                                }
                            }
                            if (is_legacy_single) {
                                (void)sc_errorf(
                                    st->sc, 111u, e->call.args[i]->loc, false,
                                    "use 'const void *' + __unsafe_forge_bidi_indexable() for length-delimited legacy buffers, or __unsafe_forge_null_terminated() inside __unsafe",
                                    "passing legacy/single 'char *' to __null_terminated parameter %u of '%s' (unannotated 'const char *' defaults to __null_terminated)",
                                    i + 1u,
                                    (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : "<fn>");
                            }
                        }
                    }
                }
                const ZeusExpr *arg_e = e->call.args[i];
                if (i == 0u && raw_cname != NULL &&
                    (strncmp(raw_cname, "__builtin_zeus_vload_", 21u) == 0 ||
                     strcmp(raw_cname, "__builtin_zeus_vstore") == 0)) {
                    /* Unaligned SIMD load/store intrinsics accept (const __m128i *) / (__m256i *)
                     * casts over plain pointer-free data buffers without strict-aliasing UB. */
                    const ZeusExpr *inner = arg_e;
                    if (inner != NULL && inner->kind == EXPR_CAST &&
                        inner->type != NULL && inner->type->kind == TY_PTR &&
                        inner->type->base != NULL && inner->type->base->kind == TY_VOID) {
                        inner = inner->cast.operand;
                    }
                    if (inner != NULL && inner->kind == EXPR_CAST &&
                        inner->type != NULL && inner->type->kind == TY_PTR &&
                        inner->type->base != NULL && inner->type->base->kind == TY_VECTOR &&
                        inner->cast.operand != NULL && inner->cast.operand->type != NULL &&
                        (inner->cast.operand->type->kind == TY_PTR ||
                         inner->cast.operand->type->kind == TY_ARRAY) &&
                        inner->cast.operand->type->base != NULL) {
                        const ZeusType *sb = inner->cast.operand->type->base;
                        if (!sc_type_contains_pointer(sb, 0u) && !type_contains_private(sb, 0u) &&
                            !sc_type_contains_atomic_or_lock(sb, 0u) && !type_contains_bool(sb, 0u) &&
                            !type_contains_tagged_union(sb, 0u)) {
                            arg_e = inner->cast.operand;
                        }
                    }
                }
                check_expr(st, arg_e, false, allow_vp, false);
            }
            break;
        }
    }
}

static void check_stmt(SubsetState *st, const ZeusStmt *s) {
    if (s == NULL) { return; }

    bool saved_u = st->sc->in_unsafe;
    uint32_t saved_id = st->sc->active_unsafe_id;
    if ((s->safec_flags & SC_STMT_UNSAFE) != 0u) {
        st->sc->in_unsafe = true;
        st->sc->active_unsafe_id = s->unsafe_region_id;
    }

    switch (s->kind) {
        case STMT_EMPTY:
            break;
        case STMT_ASM_BARRIER:
        case STMT_ASM_CPUID:
            (void)sc_error(st->sc, 100u, s->loc, false,
                           "inline assembly is not in Safe C",
                           "use C11 <stdatomic.h> fences or wrap in __unsafe { ... }");
            break;
        case STMT_EXPR:
            check_discarded_nodiscard(st, s->expr);
            check_expr(st, s->expr, false, false, false);
            break;
        case STMT_BLOCK: {
            uint32_t saved_rcnt = st->restrict_count;
            st->restrict_depth++;
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                check_stmt(st, c);
            }
            st->restrict_count = saved_rcnt;
            st->restrict_depth--;
            break;
        }
        case STMT_VAR_DECL: {
            const ZeusVar *v = s->var_decl.var;
            if (v != NULL) {
                if (v->is_register) {
                    (void)sc_error(st->sc, 105u, v->loc, false,
                                   "'register' storage class is not permitted in Safe C",
                                   "remove 'register'");
                }
                if (v->type != NULL) {
                    check_struct_or_union_type(st, v->type, v->loc);
                }
                if (v->safec != NULL && v->safec->has_unknown_attr) {
                    (void)sc_errorf(st->sc, 102u, v->safec->unknown_attr_loc, false,
                                    "remove unsupported attribute or wrap in __unsafe",
                                    "attribute '%s' is not in the Safe C allowlist",
                                    v->safec->unknown_attr_name.ptr != NULL
                                        ? v->safec->unknown_attr_name.ptr : "");
                }
            }
            if (v != NULL && s->var_decl.init != NULL && s->var_decl.init->kind == INIT_EXPR) {
                check_fnptr_promise_assign(st, v->type, s->var_decl.init->expr, s->loc);
                check_distinct_assign(st, v->type, s->var_decl.init->expr, s->loc);
            }
            check_init(st, s->var_decl.init);
            if (v != NULL && v->type != NULL && v->type->kind == TY_PTR) {
                const ZeusExpr *ie = (s->var_decl.init != NULL && s->var_decl.init->kind == INIT_EXPR)
                                         ? s->var_decl.init->expr : NULL;
                restrict_record_ptr_decl(st, v, ie);
            }
            break;
        }
        case STMT_IF: {
            check_expr(st, s->if_stmt.cond, false, false, false);
            bool saved_self[SC_RESTRICT_MAX_BINDINGS];
            bool saved_other[SC_RESTRICT_MAX_BINDINGS];
            uint32_t snap_n = st->restrict_count;
            for (uint32_t k = 0u; k < snap_n; k++) {
                saved_self[k] = st->restrict_bindings[k].self_mutated;
                saved_other[k] = st->restrict_bindings[k].other_mutated;
            }
            check_stmt(st, s->if_stmt.then_stmt);
            if (s->if_stmt.else_stmt != NULL) {
                bool then_self[SC_RESTRICT_MAX_BINDINGS];
                bool then_other[SC_RESTRICT_MAX_BINDINGS];
                for (uint32_t k = 0u; k < snap_n && k < st->restrict_count; k++) {
                    then_self[k] = st->restrict_bindings[k].self_mutated;
                    then_other[k] = st->restrict_bindings[k].other_mutated;
                    st->restrict_bindings[k].self_mutated = saved_self[k];
                    st->restrict_bindings[k].other_mutated = saved_other[k];
                }
                check_stmt(st, s->if_stmt.else_stmt);
                for (uint32_t k = 0u; k < snap_n && k < st->restrict_count; k++) {
                    st->restrict_bindings[k].self_mutated =
                        st->restrict_bindings[k].self_mutated || then_self[k];
                    st->restrict_bindings[k].other_mutated =
                        st->restrict_bindings[k].other_mutated || then_other[k];
                }
            }
            break;
        }
        case STMT_WHILE:
        case STMT_DO_WHILE:
            check_expr(st, s->loop.cond, false, false, false);
            check_stmt(st, s->loop.body);
            break;
        case STMT_FOR:
            for (const ZeusStmt *is = s->for_stmt.init; is != NULL; is = is->next) {
                check_stmt(st, is);
            }
            check_expr(st, s->for_stmt.cond, false, false, false);
            check_discarded_nodiscard(st, s->for_stmt.post);
            check_expr(st, s->for_stmt.post, false, false, false);
            check_stmt(st, s->for_stmt.body);
            break;
        case STMT_SWITCH: {
            check_expr(st, s->switch_stmt.cond, false, false, false);
            /* Exhaustive switch (enum) in Safe C unless standard C11 default: is present */
            if (!s->switch_stmt.has_default && s->switch_stmt.cond != NULL) {
                const ZeusExpr *ce = s->switch_stmt.cond;
                while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) {
                    ce = ce->cast.operand;
                }
                /* Defer tagged-union tag field switches to sc_tags.c ([SC0190]) */
                bool is_tagged_union_tag = false;
                if (ce != NULL && ce->kind == EXPR_MEMBER && ce->member.field != NULL &&
                    ce->member.base != NULL && ce->member.base->type != NULL) {
                    const ZeusType *bt = ce->member.base->type;
                    if (ce->member.is_arrow && bt->kind == TY_PTR) { bt = bt->base; }
                    if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
                    if (bt != NULL && bt->kind == TY_STRUCT) {
                        for (const ZeusField *f = bt->fields; f != NULL; f = f->next) {
                            if (f->type != NULL && sc_type_is_tagged_union(f->type) &&
                                f->type->safec != NULL &&
                                f->type->safec->tagged_by_field.ptr == ce->member.field->name.ptr) {
                                is_tagged_union_tag = true;
                                break;
                            }
                        }
                    }
                }
                if (!is_tagged_union_tag && ce != NULL && ce->type != NULL &&
                    ce->type->kind == TY_ENUM) {
                    const ZeusType *ec_ty = ce->type->canon != NULL ? ce->type->canon : ce->type;
                    for (const ZeusEnumConst *ec = ec_ty->enum_consts; ec != NULL; ec = ec->next) {
                        bool covered = false;
                        for (const ZeusSwitchCase *scase = s->switch_stmt.cases;
                             scase != NULL; scase = scase->next) {
                            if (!scase->is_default && scase->value == ec->value) {
                                covered = true;
                                break;
                            }
                        }
                        if (!covered) {
                            (void)sc_errorf(st->sc, 213u, s->loc, false,
                                            "handle every enumerator in 'switch' or add a 'default:' branch",
                                            "non-exhaustive switch on enum '%s': missing enumerator '%s'",
                                            ec_ty->tag.ptr != NULL ? ec_ty->tag.ptr : "<anon>",
                                            ec->name.ptr != NULL ? ec->name.ptr : "");
                            break;
                        }
                    }
                }
            }
            check_stmt(st, s->switch_stmt.body);
            break;
        }
        case STMT_CASE:
        case STMT_DEFAULT:
            check_stmt(st, s->case_stmt.body);
            break;
        case STMT_LABEL:
            check_stmt(st, s->label_stmt.body);
            break;
        case STMT_GOTO:
        case STMT_BREAK:
        case STMT_CONTINUE:
            break;
        case STMT_GOTO_EXPR:
            (void)sc_error(st->sc, 100u, s->loc, false,
                           "computed goto ('goto *ptr') is not in Safe C",
                           "use a switch statement instead of computed goto");
            break;
        case STMT_RETURN:
            if (st->cur_fn != NULL && st->cur_fn->type != NULL && s->ret.value != NULL) {
                check_fnptr_promise_assign(st, st->cur_fn->type->ret, s->ret.value, s->loc);
                check_distinct_assign(st, st->cur_fn->type->ret, s->ret.value, s->loc);
            }
            check_expr(st, s->ret.value, false, false, false);
            break;
    }

    st->sc->in_unsafe = saved_u;
    st->sc->active_unsafe_id = saved_id;
}

/* =========================================================================
 * End-of-TU Callback Pairing Verification
 * ========================================================================= */

static bool cb_user_arg_matches(const ZeusExpr *paired_user_arg, const ZeusType *target_ptr_ty) {
    if (paired_user_arg == NULL || target_ptr_ty == NULL) { return false; }
    const ZeusExpr *ua = paired_user_arg;
    while (ua != NULL && ua->kind == EXPR_CAST && ua->cast.is_implicit) {
        ua = ua->cast.operand;
    }
    if (ua == NULL || ua->type == NULL || ua->type->kind != TY_PTR) {
        return false;
    }
    if (!types_same_unqual(ua->type, target_ptr_ty)) {
        return false;
    }
    if (ua->type->base != NULL && ua->type->base->is_const &&
        target_ptr_ty->base != NULL && !target_ptr_ty->base->is_const) {
        return false;
    }
    return true;
}

static void verify_cb_uses_in_stmt(SubsetState *st, const ZeusStmt *s, const CbCastInfo *cb);
static void verify_cb_uses_in_init(SubsetState *st, const ZeusInit *init, const CbCastInfo *cb);

static void verify_cb_uses_in_expr(SubsetState *st, const ZeusExpr *e, const CbCastInfo *cb,
                                   const ZeusExpr *paired_user_arg) {
    if (e == NULL) { return; }
    if (e->kind == EXPR_FUNC_REF && e->func_ref == cb->fn) {
        if (paired_user_arg != NULL) {
            if (cb_user_arg_matches(paired_user_arg, cb->target_ptr_ty)) {
                return;
            }
            (void)sc_errorf(st->sc, 176u, e->loc, false,
                            "pass a userdata pointer matching the type cast inside the callback",
                            "callback '%s' expects userdata pointer of a different type",
                            cb->fn->name.ptr != NULL ? cb->fn->name.ptr : "");
            return;
        }
        (void)sc_errorf(st->sc, 176u, e->loc, false,
                        "only pass this static callback to a function annotated with __attribute__((callback(cb, user)))",
                        "callback '%s' casts 'void *' userdata but is used outside a checked callback() call",
                        cb->fn->name.ptr != NULL ? cb->fn->name.ptr : "");
        return;
    }
    switch (e->kind) {
        case EXPR_CALL: {
            const ZeusExpr *callee = e->call.callee;
            while (callee != NULL && callee->kind == EXPR_CAST && callee->cast.is_implicit) {
                callee = callee->cast.operand;
            }
            if (callee != NULL && callee->kind == EXPR_FUNC_REF && callee->func_ref == cb->fn) {
                /* Direct call to static void*-casting callback: verify userdata arg matches */
                bool ok = (cb->user_param_idx < e->call.arg_count &&
                           cb_user_arg_matches(e->call.args[cb->user_param_idx], cb->target_ptr_ty));
                if (!ok) {
                    (void)sc_errorf(st->sc, 176u, e->loc, false,
                                    "pass a userdata pointer matching the type cast inside the callback",
                                    "direct call to callback '%s' passes incompatible userdata pointer type",
                                    cb->fn->name.ptr != NULL ? cb->fn->name.ptr : "");
                }
                for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                    verify_cb_uses_in_expr(st, e->call.args[i], cb, NULL);
                }
                break;
            }
            const ZeusFunc *cf = (callee != NULL && callee->kind == EXPR_FUNC_REF)
                                    ? callee->func_ref : NULL;
            uint32_t fi = UINT32_MAX, ui = UINT32_MAX;
            if (cf != NULL && cf->safec != NULL && cf->safec->has_callback) {
                if (cf->safec->callback_fn_idx > 0u) { fi = cf->safec->callback_fn_idx - 1u; }
                if (cf->safec->callback_user_idx > 0u) { ui = cf->safec->callback_user_idx - 1u; }
            }
            verify_cb_uses_in_expr(st, e->call.callee, cb, NULL);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                const ZeusExpr *paired = (i == fi && ui < e->call.arg_count) ? e->call.args[ui] : NULL;
                verify_cb_uses_in_expr(st, e->call.args[i], cb, paired);
            }
            break;
        }
        case EXPR_UNARY: {
            const ZeusExpr *pass_paired =
                (e->unary.op == UN_ADDR || e->unary.op == UN_DEREF) ? paired_user_arg : NULL;
            verify_cb_uses_in_expr(st, e->unary.operand, cb, pass_paired);
            break;
        }
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            verify_cb_uses_in_expr(st, e->unary.operand, cb, NULL);
            break;
        case EXPR_BINARY:
            verify_cb_uses_in_expr(st, e->binary.lhs, cb, NULL);
            verify_cb_uses_in_expr(st, e->binary.rhs, cb, NULL);
            break;
        case EXPR_ASSIGN:
            verify_cb_uses_in_expr(st, e->assign.lhs, cb, NULL);
            verify_cb_uses_in_expr(st, e->assign.rhs, cb, NULL);
            break;
        case EXPR_CAST:
            verify_cb_uses_in_expr(st, e->cast.operand, cb,
                                   e->cast.is_implicit ? paired_user_arg : NULL);
            break;
        case EXPR_TERNARY:
            verify_cb_uses_in_expr(st, e->ternary.cond, cb, NULL);
            verify_cb_uses_in_expr(st, e->ternary.then_expr, cb, paired_user_arg);
            verify_cb_uses_in_expr(st, e->ternary.else_expr, cb, paired_user_arg);
            break;
        case EXPR_COMMA:
            verify_cb_uses_in_expr(st, e->comma.lhs, cb, NULL);
            verify_cb_uses_in_expr(st, e->comma.rhs, cb, paired_user_arg);
            break;
        case EXPR_MEMBER:
            verify_cb_uses_in_expr(st, e->member.base, cb, NULL);
            break;
        case EXPR_COMPOUND_LIT:
            verify_cb_uses_in_init(st, e->compound_lit.init, cb);
            break;
        case EXPR_STMT_EXPR:
            verify_cb_uses_in_stmt(st, e->stmt_expr.block, cb);
            verify_cb_uses_in_expr(st, e->stmt_expr.result, cb, NULL);
            break;
        case EXPR_SAFEC_TAKE:
            verify_cb_uses_in_expr(st, e->safec_take.lval, cb, NULL);
            break;
        case EXPR_SAFEC_INTRINSIC:
            verify_cb_uses_in_expr(st, e->safec_intr.arg0, cb, NULL);
            verify_cb_uses_in_expr(st, e->safec_intr.arg1, cb, NULL);
            verify_cb_uses_in_expr(st, e->safec_intr.arg2, cb, NULL);
            break;
        case EXPR_VA_ARG:
            verify_cb_uses_in_expr(st, e->va_arg_expr.ap, cb, NULL);
            break;
        default:
            break;
    }
}

static void verify_cb_uses_in_init(SubsetState *st, const ZeusInit *init, const CbCastInfo *cb) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        verify_cb_uses_in_expr(st, init->expr, cb, NULL);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            verify_cb_uses_in_init(st, it->value, cb);
        }
    }
}

static void verify_cb_uses_in_stmt(SubsetState *st, const ZeusStmt *s, const CbCastInfo *cb) {
    if (s == NULL) { return; }
    bool saved_u = st->sc->in_unsafe;
    uint32_t saved_id = st->sc->active_unsafe_id;
    if ((s->safec_flags & SC_STMT_UNSAFE) != 0u) {
        st->sc->in_unsafe = true;
        st->sc->active_unsafe_id = s->unsafe_region_id;
    }
    switch (s->kind) {
        case STMT_EXPR: verify_cb_uses_in_expr(st, s->expr, cb, NULL); break;
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                verify_cb_uses_in_stmt(st, c, cb);
            }
            break;
        case STMT_VAR_DECL:
            verify_cb_uses_in_init(st, s->var_decl.init, cb);
            break;
        case STMT_IF:
            verify_cb_uses_in_expr(st, s->if_stmt.cond, cb, NULL);
            verify_cb_uses_in_stmt(st, s->if_stmt.then_stmt, cb);
            verify_cb_uses_in_stmt(st, s->if_stmt.else_stmt, cb);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            verify_cb_uses_in_expr(st, s->loop.cond, cb, NULL);
            verify_cb_uses_in_stmt(st, s->loop.body, cb);
            break;
        case STMT_FOR:
            for (const ZeusStmt *is = s->for_stmt.init; is != NULL; is = is->next) {
                verify_cb_uses_in_stmt(st, is, cb);
            }
            verify_cb_uses_in_expr(st, s->for_stmt.cond, cb, NULL);
            verify_cb_uses_in_expr(st, s->for_stmt.post, cb, NULL);
            verify_cb_uses_in_stmt(st, s->for_stmt.body, cb);
            break;
        case STMT_SWITCH:
            verify_cb_uses_in_expr(st, s->switch_stmt.cond, cb, NULL);
            verify_cb_uses_in_stmt(st, s->switch_stmt.body, cb);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            verify_cb_uses_in_stmt(st, s->case_stmt.body, cb);
            break;
        case STMT_LABEL:
            verify_cb_uses_in_stmt(st, s->label_stmt.body, cb);
            break;
        case STMT_RETURN:
            verify_cb_uses_in_expr(st, s->ret.value, cb, NULL);
            break;
        default:
            break;
    }
    st->sc->in_unsafe = saved_u;
    st->sc->active_unsafe_id = saved_id;
}

/* =========================================================================
 * Entry Point: sc_subset_check
 * ========================================================================= */

void sc_subset_check(ScContext *sc) {
    if (sc == NULL || sc->prog == NULL) { return; }

    SubsetState st;
    memset(&st, 0, sizeof(st));
    st.sc = sc;

    /* 1. Check parser-recorded Rule 0 notices (unknown pragmas, unknown attrs, aligned typedef) */
    if (sc->prog->safec != NULL) {
        for (const ZeusSafeCParseNotice *n = sc->prog->safec->notices; n != NULL; n = n->next) {
            if ((n->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) { continue; }
            bool saved_u = sc->in_unsafe;
            uint32_t saved_id = sc->active_unsafe_id;
            if (n->unsafe_region_id != UINT32_MAX) {
                sc->in_unsafe = true;
                sc->active_unsafe_id = n->unsafe_region_id;
            }
            if (n->kind == 0u) {
                (void)sc_errorf(sc, 101u, n->loc, false,
                                "remove unknown #pragma or move legacy code to a legacy header",
                                "#pragma '%s' is not in the Safe C allowlist",
                                n->name.ptr != NULL ? n->name.ptr : "");
            } else if (n->kind == 1u) {
                (void)sc_errorf(sc, 102u, n->loc, false,
                                "remove unsupported attribute or wrap in __unsafe",
                                "attribute '%s' is not in the Safe C allowlist",
                                n->name.ptr != NULL ? n->name.ptr : "");
            } else if (n->kind == 4u) {
                (void)sc_errorf(sc, 103u, n->loc, false,
                                "use _Alignas on variables or struct fields instead of aligned typedefs",
                                "aligned typedef '%s' alters pointer alignment promises unsafely",
                                n->name.ptr != NULL ? n->name.ptr : "");
            }
            sc->in_unsafe = saved_u;
            sc->active_unsafe_id = saved_id;
        }
    }

    /* 1b. Check top-level type declarations if recorded */
    for (const ZeusTypeDecl *td = sc->prog->type_decls; td != NULL; td = td->next) {
        if (td->type != NULL) {
            check_struct_or_union_type(&st, td->type, td->loc);
        }
    }

    /* 2. Check globals */
    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        if (sc_global_is_system_or_legacy(g)) { continue; }
        bool saved_u = sc->in_unsafe;
        uint32_t saved_id = sc->active_unsafe_id;
        if (g->safec != NULL && g->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = g->safec->unsafe_region_id;
        }
        if (g->type != NULL) {
            check_struct_or_union_type(&st, g->type, g->loc);
        }
        if (g->safec != NULL && g->safec->has_unknown_attr) {
            (void)sc_errorf(sc, 102u, g->safec->unknown_attr_loc, false,
                            "remove unsupported attribute or mark declaration __unsafe",
                            "attribute '%s' is not in the Safe C allowlist",
                            g->safec->unknown_attr_name.ptr != NULL ? g->safec->unknown_attr_name.ptr : "");
        }
        if (g->safec != NULL && g->safec->has_section) {
            (void)sc_error(sc, 106u, g->loc, false,
                           "section() attribute requires __unsafe",
                           "mark the declaration __unsafe or remove section()");
        }
        if (g->init != NULL) {
            check_init(&st, g->init);
        } else if (!g->is_extern &&
                   (sc_type_is_must_init(g->type) ||
                    (g->safec != NULL && g->safec->is_must_init))) {
            (void)sc_errorf(sc, 211u, g->loc, false,
                            "provide an explicit initializer for this _Must_init global",
                            "_Must_init global '%s' lacks an explicit initializer",
                            g->name.ptr != NULL ? g->name.ptr : "");
        }
        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_id;
    }

    /* 3. Check functions */
    for (const ZeusFunc *fn = sc->prog->funcs; fn != NULL; fn = fn->next) {
        if (sc_func_is_system_or_legacy(fn)) { continue; }

        bool saved_u = sc->in_unsafe;
        uint32_t saved_id = sc->active_unsafe_id;
        if (fn->safec != NULL && fn->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = fn->safec->unsafe_region_id;
        }
        st.cur_fn = fn;
        st.allow_deprecated = (fn->safec != NULL &&
                               (fn->safec->allow_deprecated || fn->safec->is_deprecated));

        /* Forbid passing or returning flexible-array-member structs by value */
        if (fn->type != NULL && fn->type->kind == TY_FUNC) {
            if (fn->type->ret != NULL && fn->type->ret->kind == TY_STRUCT &&
                sc_type_has_fam(fn->type->ret)) {
                (void)sc_error(sc, 125u, fn->loc, false,
                               "cannot return a flexible-array-member struct by value",
                               "return an _Owned pointer to the flexible-array struct instead");
            }
            for (uint32_t i = 0u; i < fn->type->param_count; i++) {
                const ZeusType *pt = fn->type->param_types[i];
                if (pt != NULL && pt->kind == TY_STRUCT && sc_type_has_fam(pt)) {
                    (void)sc_error(sc, 125u, fn->loc, false,
                                   "cannot pass a flexible-array-member struct by value",
                                   "pass a pointer to the flexible-array struct instead");
                }
            }
        }

        /* Reject user definitions of reserved libc/compiler function names */
        if (fn->is_defined && fn->name.ptr != NULL) {
            if (strncmp(fn->name.ptr, "__builtin_", 10u) == 0) {
                (void)sc_errorf(sc, 152u, fn->loc, false,
                                "rename function to avoid colliding with compiler builtins",
                                "cannot define reserved compiler function '%s'", fn->name.ptr);
            } else if (!fn->is_static &&
                       (find_banned_libc(fn->name.ptr) != NULL ||
                        is_allowlisted_libc(sc, fn->name.ptr)) &&
                       strcmp(fn->name.ptr, "main") != 0 &&
                       strcmp(fn->name.ptr, "__safec_panic_at") != 0) {
                (void)sc_errorf(sc, 151u, fn->loc, false,
                                "choose a non-standard function name",
                                "cannot redefine standard library function '%s'", fn->name.ptr);
            }
        }

        /* Redeclaration consistency checks */
        if (fn->safec != NULL) {
            if (fn->safec->redecl_promise_mismatch) {
                (void)sc_errorf(sc, 133u, fn->safec->redecl_mismatch_loc, false,
                                "put pure/const/malloc/noreturn attributes on the first declaration",
                                "redeclaration of '%s' alters function promise attributes",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            if (fn->safec->redecl_alloc_size_mismatch) {
                (void)sc_errorf(sc, 134u, fn->safec->redecl_mismatch_loc, false,
                                "put alloc_size consistently on all declarations",
                                "redeclaration of '%s' alters alloc_size attribute",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            if (fn->safec->redecl_lock_mismatch) {
                (void)sc_errorf(sc, 135u, fn->safec->redecl_mismatch_loc, false,
                                "put _Requires_lock/_Acquires_lock/_Releases_lock/_Excludes on the first declaration",
                                "redeclaration of '%s' adds or alters lock annotations",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            if (fn->safec->redecl_pre_mismatch) {
                (void)sc_errorf(sc, 54u, fn->safec->redecl_mismatch_loc, false,
                                "put _Pre() on the first declaration",
                                "redeclaration of '%s' adds or alters _Pre() precondition",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            if (fn->safec->pre_conds != NULL && fn->name.ptr != NULL &&
                strcmp(fn->name.ptr, "main") == 0) {
                (void)sc_error(sc, 54u, fn->loc, false,
                               "'main' cannot have a _Pre() precondition because the runtime calls it without proving it",
                               "validate argc/argv inside main() instead of using _Pre()");
            }
            if (fn->safec->redecl_post_mismatch) {
                (void)sc_errorf(sc, 54u, fn->safec->redecl_mismatch_loc, false,
                                "put _Post() on the first declaration",
                                "redeclaration of '%s' adds or alters _Post() postcondition",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            if (fn->safec->has_unknown_attr) {
                (void)sc_errorf(sc, 102u, fn->safec->unknown_attr_loc, false,
                                "remove unsupported attribute or mark function __unsafe",
                                "attribute '%s' is not in the Safe C allowlist",
                                fn->safec->unknown_attr_name.ptr != NULL
                                    ? fn->safec->unknown_attr_name.ptr : "");
            }
            if (fn->safec->no_bounds_checks || fn->safec->is_no_sanitize ||
                fn->safec->is_no_stack_protector || fn->safec->has_section) {
                (void)sc_error(sc, 106u, fn->loc, false,
                               "_No_bounds_checks / no_sanitize / section / no_stack_protector requires __unsafe",
                               "mark the function __unsafe or remove the hardening opt-out attribute");
            }
            if (fn->is_defined && fn->safec->is_malloc_attr) {
                (void)sc_error(sc, 47u, fn->loc, false,
                               "remove __attribute__((malloc)), use alloc_size, or mark the allocator __unsafe",
                               "__attribute__((malloc)) on function definition promises fresh memory without verification");
            }
        }
        if (fn->is_constructor || fn->is_destructor) {
            (void)sc_error(sc, 106u, fn->loc, false,
                           "constructor/destructor attributes require __unsafe",
                           "mark the function __unsafe or initialize explicitly from main()");
        }
        if (fn->is_defined && fn->type != NULL && fn->type->is_variadic &&
            !(fn->safec != NULL && fn->safec->has_format && !fn->safec->format_is_scanf)) {
            (void)sc_errorf(sc, 141u, fn->loc, false,
                            "use a fixed parameter list or add __attribute__((format(printf, ...)))",
                            "variadic function definition '%s' is not permitted in Safe C outside __unsafe",
                            fn->name.ptr != NULL ? fn->name.ptr : "");
        }

        /* Check parameter and return types recursively */
        if (fn->type != NULL) {
            check_struct_or_union_type(&st, fn->type, fn->loc);
            for (uint32_t i = 0u; i < fn->type->param_count; i++) {
                const ZeusType *pt = fn->type->param_types[i];
                if (pt == NULL) { continue; }
                ZeusSafeCParamFlow pflow = sc_type_param_flow(pt);
                if ((pflow == SC_FLOW_OUT || pflow == SC_FLOW_INOUT) &&
                    pt->kind == TY_PTR && pt->base != NULL && pt->base->is_const) {
                    const ZeusVar *pv = (i < fn->param_count && fn->params != NULL)
                                            ? fn->params[i] : NULL;
                    ZeusSourceLoc ploc = (pv != NULL && pv->loc.line > 0u) ? pv->loc : fn->loc;
                    (void)sc_errorf(sc, 206u, ploc, false,
                                    "remove 'const' from pointee type or use _In",
                                    "%s parameter '%s' of '%s' cannot point to const data",
                                    pflow == SC_FLOW_OUT ? "_Out" : "_Inout",
                                    (pv != NULL && pv->name.ptr != NULL) ? pv->name.ptr : "",
                                    fn->name.ptr != NULL ? fn->name.ptr : "");
                }
                if (!sc->in_unsafe && pt->kind == TY_PTR && pt->safec != NULL &&
                    pt->safec->is_decayed_sized_array_param &&
                    pt->safec->bounds_kind == SC_BND_DEFAULT &&
                    pt->safec->decayed_array_len > 0u) {
                    const ZeusVar *pv = (i < fn->param_count && fn->params != NULL)
                                            ? fn->params[i] : NULL;
                    ZeusSourceLoc wloc = (pv != NULL && pv->loc.line > 0u) ? pv->loc : fn->loc;
                    const char *pname = (pv != NULL && pv->name.ptr != NULL) ? pv->name.ptr : "";
                    zeus_diag_emitf(sc->diags, ZEUS_DIAG_WARNING, wloc,
                                    "array parameter '%s' decays to a single-element pointer in Safe C (size %llu is ignored); use '*__counted_by(%llu)' or '[static %llu]'",
                                    pname,
                                    (unsigned long long)pt->safec->decayed_array_len,
                                    (unsigned long long)pt->safec->decayed_array_len,
                                    (unsigned long long)pt->safec->decayed_array_len);
                }
            }
        }

        if (fn->is_defined && fn->body != NULL) {
            check_stmt(&st, fn->body);
        }

        st.cur_fn = NULL;
        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_id;
    }

    /* 4. End-of-TU callback(cb, user) static pairing check (functions + globals) */
    for (const CbCastInfo *cb = st.cb_casts; cb != NULL; cb = cb->next) {
        for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
            if (g->init == NULL || sc_global_is_system_or_legacy(g)) {
                continue;
            }
            bool saved_u = sc->in_unsafe;
            uint32_t saved_id = sc->active_unsafe_id;
            if (g->safec != NULL && g->safec->is_unsafe) {
                sc->in_unsafe = true;
                sc->active_unsafe_id = g->safec->unsafe_region_id;
            }
            verify_cb_uses_in_init(&st, g->init, cb);
            sc->in_unsafe = saved_u;
            sc->active_unsafe_id = saved_id;
        }
        for (const ZeusFunc *fn = sc->prog->funcs; fn != NULL; fn = fn->next) {
            if (!fn->is_defined || fn->body == NULL || sc_func_is_system_or_legacy(fn)) {
                continue;
            }
            bool saved_u = sc->in_unsafe;
            uint32_t saved_id = sc->active_unsafe_id;
            if (fn->safec != NULL && fn->safec->is_unsafe) {
                sc->in_unsafe = true;
                sc->active_unsafe_id = fn->safec->unsafe_region_id;
            }
            verify_cb_uses_in_stmt(&st, fn->body, cb);
            sc->in_unsafe = saved_u;
            sc->active_unsafe_id = saved_id;
        }
    }
}
