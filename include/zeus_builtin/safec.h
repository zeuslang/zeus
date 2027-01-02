/*
 * safec.h — Portable Safe C annotation header for Zeus (-fsafe-c) and standard C11.
 *
 * When compiled with `zeus -fsafe-c` (or another Safe C compiler defining __SAFE_C__),
 * these macros expand to Safe C type/declaration/statement annotations checked by
 * the compiler. When compiled with any plain ISO C11 compiler, every annotation
 * expands cleanly to nothing (or plain C11), preserving full C ABI and portability.
 */
#ifndef ZEUS_SAFEC_H
#define ZEUS_SAFEC_H

#if defined(__SAFE_C__)

/* Prevent non-Apple glibc inline headers from exposing raw unsafe internals */
#if !defined(__APPLE__)
#ifndef __NO_CTYPE
#define __NO_CTYPE 1
#endif
#ifndef __NO_INLINE__
#define __NO_INLINE__ 1
#endif
#endif

/* ---------- Escape Hatch ---------- */
#define __unsafe [[clang::suppress("safe-c")]]

/* ---------- Nullability ---------- */
#ifndef _Nonnull
#define _Nonnull _Nonnull
#endif
#ifndef _Nullable
#define _Nullable _Nullable
#endif
#ifndef _Null_unspecified
#define _Null_unspecified _Null_unspecified
#endif

/* ---------- Spatial Bounds ---------- */
#ifndef __single
#define __single __single
#endif
#ifndef __bidi_indexable
#define __bidi_indexable __bidi_indexable
#endif
#ifndef __indexable
#define __indexable __indexable
#endif
#ifndef __unsafe_indexable
#define __unsafe_indexable __unsafe_indexable
#endif
#ifndef __counted_by
#define __counted_by(n) __counted_by(n)
#endif
#ifndef __counted_by_or_null
#define __counted_by_or_null(n) __counted_by_or_null(n)
#endif
#ifndef __sized_by
#define __sized_by(n) __sized_by(n)
#endif
#ifndef __sized_by_or_null
#define __sized_by_or_null(n) __sized_by_or_null(n)
#endif
#ifndef __ended_by
#define __ended_by(e) __ended_by(e)
#endif
#ifndef __terminated_by
#define __terminated_by(v) __terminated_by(v)
#endif
#ifndef __null_terminated
#define __null_terminated __terminated_by(0)
#endif

/* ---------- Ownership & Lifetimes ---------- */
#define _Owned _Owned
#define _Owned_handle(dtor, sentinel) _Owned(dtor, sentinel)
#define __ZEUS_SC_OWNED_BY_1(f) [[clang::annotate_type("safec_owned_by", #f)]]
#define __ZEUS_SC_OWNED_BY_2(dtor, sentinel) _Owned(dtor, sentinel)
#define __ZEUS_SC_OWNED_BY_PICK(_1, _2, NAME, ...) NAME
#define _Owned_by(...) __ZEUS_SC_OWNED_BY_PICK(__VA_ARGS__, __ZEUS_SC_OWNED_BY_2, __ZEUS_SC_OWNED_BY_1, 0)(__VA_ARGS__)
#define _Take(lv) __builtin_safec_take(lv)
#define _Take_handle(lv, sentinel) _Take(lv)
#define _Empties [[clang::annotate_type("safec_empties")]]
#define _Inits [[clang::annotate_type("safec_inits")]]
#define _Inits_on_zero [[clang::annotate_type("safec_inits_on_zero")]]
#define _Consumes_on_nonnull [[clang::annotate_type("safec_consumes_on_nonnull")]]
#define _Static [[clang::annotate_type("safec_static")]]
#define _Unchecked [[clang::annotate_type("safec_unchecked")]]
#define _Noescape [[clang::annotate_type("safec_noescape")]]
#define _Lifetime_bound __attribute__((lifetimebound))
#define _Until_next_call [[clang::annotate_type("safec_until_next_call")]]

/* ---------- Structs, Tagged Unions & Safe Interfaces ---------- */
#define _View __attribute__((annotate("safec_view")))
#define _Interface __attribute__((annotate("safec_interface")))
#define _Make_interface(IfaceT, vt_ptr, impl_ptr) \
    __builtin_safec_make_interface(IfaceT, vt_ptr, impl_ptr)
#define _Private __attribute__((annotate("safec_private")))
#define _Tagged_union(f) __attribute__((annotate("safec_tagged_by:" #f)))
#define _Tagged_by(f) _Tagged_union(f)
#define _When(...) __attribute__((safec_when(__VA_ARGS__)))

/* ---------- Typed Arena Pools ---------- */
#define _In_pool [[clang::annotate_type("safec_in_pool")]]
#define _In_pool_of(p) [[clang::annotate_type("safec_in_pool_of", #p)]]
#define _Resets_pool [[clang::annotate_type("safec_resets_pool")]]
#define _Zeroed [[clang::annotate_type("safec_zeroed")]]

/* ---------- Threads & Locks ---------- */
#define _Capability(x) __attribute__((capability(x)))
#define _Guarded_by(m) __attribute__((guarded_by(m)))
#define _Pt_guarded_by(m) __attribute__((pt_guarded_by(m)))
#define _Requires_lock(...) __attribute__((requires_capability(__VA_ARGS__)))
#define _Acquires_lock(...) __attribute__((acquire_capability(__VA_ARGS__)))
#define _Releases_lock(...) __attribute__((release_capability(__VA_ARGS__)))
#define _Requires(...) _Requires_lock(__VA_ARGS__)
#define _Acquires(...) _Acquires_lock(__VA_ARGS__)
#define _Releases(...) _Releases_lock(__VA_ARGS__)
#define _Excludes(...) __attribute__((locks_excluded(__VA_ARGS__)))
#define _Acquired_before(...) __attribute__((acquired_before(__VA_ARGS__)))
#define _Acquired_after(...) __attribute__((acquired_after(__VA_ARGS__)))
#define _Lock_rank(n) __attribute__((safec_lock_rank(n)))
#define _Send [[clang::annotate_type("safec_send")]]

/* ---------- Static Bounds Proving & Contracts ---------- */
#define __bounds_proven __attribute__((annotate("safec_bounds_proven")))
#define __bounds_unproven __attribute__((annotate("safec_bounds_unproven")))
#define _No_bounds_checks __attribute__((annotate("safec_no_bounds_checks")))
#define _Pre(cond) __attribute__((safec_pre(cond)))
#define _Post(cond) __attribute__((safec_post(cond)))
#define _Pure __attribute__((pure))
#define _Nodiscard __attribute__((warn_unused_result))
#define _Must_use __attribute__((warn_unused_result))
#define _Deprecated(msg) __attribute__((deprecated(msg)))
#define _Allow_deprecated __attribute__((annotate("safec_allow_deprecated")))
#define _In [[clang::annotate_type("safec_in")]]
#define _Out [[clang::annotate_type("safec_out")]]
#define _Inout [[clang::annotate_type("safec_inout")]]
#define _No_padding __attribute__((annotate("safec_no_padding")))
#define _No_recurse __attribute__((annotate("safec_no_recurse")))
#define _Must_init __attribute__((annotate("safec_must_init")))
#define _Distinct __attribute__((annotate("safec_distinct")))
#define ZB_DISTINCT _Distinct

/* Atomic coupled pointer + count update */
#define _Set(p, n, np, nn) ((void)((p) = (np), (n) = (nn)))

/* Hoisted-check slice declaration */
#define _Slice(T, name, base, start, n) \
    T *__counted_by(n) name = ((base) + (start))

#else /* !defined(__SAFE_C__) — Plain ISO C11 fallback */

#define __unsafe
#if defined(__clang__)
#if defined(__has_warning)
#if __has_warning("-Wnullability-extension")
#pragma clang diagnostic ignored "-Wnullability-extension"
#endif
#if __has_warning("-Wnullability-completeness")
#pragma clang diagnostic ignored "-Wnullability-completeness"
#endif
#endif
#else
#ifndef _Nonnull
#define _Nonnull
#endif
#ifndef _Nullable
#define _Nullable
#endif
#ifndef _Null_unspecified
#define _Null_unspecified
#endif
#endif

#ifndef __single
#define __single
#endif
#ifndef __bidi_indexable
#define __bidi_indexable
#endif
#ifndef __indexable
#define __indexable
#endif
#ifndef __unsafe_indexable
#define __unsafe_indexable
#endif
#ifndef __counted_by
#define __counted_by(n)
#endif
#ifndef __counted_by_or_null
#define __counted_by_or_null(n)
#endif
#ifndef __sized_by
#define __sized_by(n)
#endif
#ifndef __sized_by_or_null
#define __sized_by_or_null(n)
#endif
#ifndef __ended_by
#define __ended_by(e)
#endif
#ifndef __terminated_by
#define __terminated_by(v)
#endif
#ifndef __null_terminated
#define __null_terminated
#endif

#ifndef __unsafe_forge_single
#define __unsafe_forge_single(T, p) ((T)(p))
#endif
#ifndef __unsafe_forge_bidi_indexable
#define __unsafe_forge_bidi_indexable(T, p, sz) ((T)(p))
#endif
#ifndef __unsafe_forge_null_terminated
#define __unsafe_forge_null_terminated(T, p) ((T)(p))
#endif
#ifndef __null_terminated_to_indexable
#define __null_terminated_to_indexable(p) (p)
#endif
#ifndef __unsafe_null_terminated_to_indexable
#define __unsafe_null_terminated_to_indexable(p) (p)
#endif
#ifndef __unsafe_null_terminated_from_indexable
#define __unsafe_null_terminated_from_indexable(p) (p)
#endif

#define _Owned
#define _Owned_handle(dtor, sentinel)
#define _Owned_by(...)
#if defined(__ZEUS__)
#define _Take(lv) __builtin_safec_take(lv)
#endif
#if !defined(ZEUS_SAFEC_FORCE_ISO_C11_TAKE) && (defined(__GNUC__) || defined(__clang__))
#ifndef _Take
#define _Take(lv) __extension__ ({ __typeof__(lv) __zeus_take_v = (lv); (lv) = 0; __zeus_take_v; })
#endif
#define _Take_handle(lv, sentinel) \
    __extension__ ({ __typeof__(lv) __zeus_take_v = (lv); (lv) = (sentinel); __zeus_take_v; })
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
/* Strict ISO C11 / MSVC (/std:c11) move helpers with zero GNU extensions */
static inline char __zeus_sc_take_c(char *p, char s) { char v = *p; *p = s; return v; }
static inline signed char __zeus_sc_take_sc(signed char *p, signed char s) { signed char v = *p; *p = s; return v; }
static inline unsigned char __zeus_sc_take_uc(unsigned char *p, unsigned char s) { unsigned char v = *p; *p = s; return v; }
static inline short __zeus_sc_take_sh(short *p, short s) { short v = *p; *p = s; return v; }
static inline unsigned short __zeus_sc_take_ush(unsigned short *p, unsigned short s) { unsigned short v = *p; *p = s; return v; }
static inline int __zeus_sc_take_i(int *p, int s) { int v = *p; *p = s; return v; }
static inline unsigned int __zeus_sc_take_u(unsigned int *p, unsigned int s) { unsigned int v = *p; *p = s; return v; }
static inline long __zeus_sc_take_l(long *p, long s) { long v = *p; *p = s; return v; }
static inline unsigned long __zeus_sc_take_ul(unsigned long *p, unsigned long s) { unsigned long v = *p; *p = s; return v; }
static inline long long __zeus_sc_take_ll(long long *p, long long s) { long long v = *p; *p = s; return v; }
static inline unsigned long long __zeus_sc_take_ull(unsigned long long *p, unsigned long long s) { unsigned long long v = *p; *p = s; return v; }
static inline void *__zeus_sc_take_ptr(void *slot, void *s) {
    void *v = (void *)0;
    unsigned char *dst = (unsigned char *)&v;
    unsigned char *src = (unsigned char *)slot;
    const unsigned char *rep = (const unsigned char *)&s;
    for (unsigned int i = 0u; i < (unsigned int)sizeof(v); i++) {
        dst[i] = src[i];
        src[i] = rep[i];
    }
    return v;
}
#define _Take_handle(lv, sentinel)                          \
    _Generic(&(lv),                                         \
        char *:               __zeus_sc_take_c,             \
        signed char *:        __zeus_sc_take_sc,            \
        unsigned char *:      __zeus_sc_take_uc,            \
        short *:              __zeus_sc_take_sh,            \
        unsigned short *:     __zeus_sc_take_ush,           \
        int *:                __zeus_sc_take_i,             \
        unsigned int *:       __zeus_sc_take_u,             \
        long *:               __zeus_sc_take_l,             \
        unsigned long *:      __zeus_sc_take_ul,            \
        long long *:          __zeus_sc_take_ll,            \
        unsigned long long *: __zeus_sc_take_ull,           \
        default:              __zeus_sc_take_ptr            \
    )(&(lv), (sentinel))
#ifndef _Take
#define _Take(lv) _Take_handle((lv), 0)
#endif
#else
#ifndef _Take
#define _Take(lv) (lv)
#endif
#define _Take_handle(lv, sentinel) (lv)
#endif
#define _Empties
#define _Inits
#define _Inits_on_zero
#define _Consumes_on_nonnull
#define _Static
#define _Unchecked
#define _Noescape
#if defined(__clang__) && (defined(__cplusplus) || defined(__APPLE__) || __clang_major__ >= 19) && defined(__has_attribute)
#if __has_attribute(lifetimebound)
#define _Lifetime_bound __attribute__((lifetimebound))
#else
#define _Lifetime_bound
#endif
#else
#define _Lifetime_bound
#endif
#define _Until_next_call

#define _View
#define _Interface
#define _Make_interface(IfaceT, vt_ptr, impl_ptr) \
    ((IfaceT){ (const void *)(vt_ptr), (impl_ptr) })
#define _Private
#define _Tagged_union(f)
#define _Tagged_by(f)
#define _When(...)

#define _In_pool
#define _In_pool_of(p)
#define _Resets_pool
#define _Zeroed

#define _Capability(x)
#define _Guarded_by(m)
#define _Pt_guarded_by(m)
#define _Requires_lock(...)
#define _Acquires_lock(...)
#define _Releases_lock(...)
#define _Requires(...)
#define _Acquires(...)
#define _Releases(...)
#define _Excludes(...)
#define _Acquired_before(...)
#define _Acquired_after(...)
#define _Lock_rank(n)
#define _Send

#define __bounds_proven
#define __bounds_unproven
#define _No_bounds_checks
#define _Pre(cond)
#define _Post(cond)
#if defined(__GNUC__) || defined(__clang__) || defined(__ZEUS__)
#define _Pure __attribute__((pure))
#define _Nodiscard __attribute__((warn_unused_result))
#define _Must_use __attribute__((warn_unused_result))
#define _Deprecated(msg) __attribute__((deprecated(msg)))
#else
#define _Pure
#define _Nodiscard
#define _Must_use
#define _Deprecated(msg)
#endif
#define _Allow_deprecated
#define _In
#define _Out
#define _Inout
#define _No_padding
#define _No_recurse
#define _Must_init
#define _Distinct
#define ZB_DISTINCT

#define _Set(p, n, np, nn) ((void)((p) = (np), (n) = (nn)))
#define _Slice(T, name, base, start, n) T *name = ((base) + (start))

#endif /* defined(__SAFE_C__) */

#endif /* ZEUS_SAFEC_H */
