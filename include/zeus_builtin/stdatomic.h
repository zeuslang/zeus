#ifndef ZEUS_BUILTIN_STDATOMIC_H
#define ZEUS_BUILTIN_STDATOMIC_H

#include <stddef.h>
#include <stdint.h>

/* ISO C11 7.17 lock-free capability constants (1/2/4/8-byte scalars & ptrs) */
#define ATOMIC_BOOL_LOCK_FREE      2
#define ATOMIC_CHAR_LOCK_FREE      2
#define ATOMIC_CHAR16_T_LOCK_FREE  2
#define ATOMIC_CHAR32_T_LOCK_FREE  2
#define ATOMIC_WCHAR_T_LOCK_FREE   2
#define ATOMIC_SHORT_LOCK_FREE     2
#define ATOMIC_INT_LOCK_FREE       2
#define ATOMIC_LONG_LOCK_FREE      2
#define ATOMIC_LLONG_LOCK_FREE     2
#define ATOMIC_POINTER_LOCK_FREE   2

/* ISO C11 7.17.3 memory ordering enumeration */
typedef enum memory_order {
    memory_order_relaxed = __ATOMIC_RELAXED,
    memory_order_consume = __ATOMIC_CONSUME,
    memory_order_acquire = __ATOMIC_ACQUIRE,
    memory_order_release = __ATOMIC_RELEASE,
    memory_order_acq_rel = __ATOMIC_ACQ_REL,
    memory_order_seq_cst = __ATOMIC_SEQ_CST
} memory_order;

/* ISO C11 7.17.2 initialization & dependency helpers */
#define ATOMIC_VAR_INIT(v) (v)
#define atomic_init(obj, val) __c11_atomic_init((obj), (val))
#define kill_dependency(expr) (expr)

/* ISO C11 7.17.4 fences */
#define atomic_thread_fence(ord) __atomic_thread_fence(ord)
#define atomic_signal_fence(ord) __atomic_signal_fence(ord)

/* ISO C11 7.17.5 lock-free query */
#define atomic_is_lock_free(obj) __c11_atomic_is_lock_free(sizeof(*(obj)))

/* ISO C11 7.17.6 atomic scalar typedefs */
#define __ZEUS_DEF_ATOMIC_TY(raw_ty, alias_name) typedef _Atomic(raw_ty) alias_name

__ZEUS_DEF_ATOMIC_TY(_Bool, atomic_bool);
__ZEUS_DEF_ATOMIC_TY(char, atomic_char);
__ZEUS_DEF_ATOMIC_TY(signed char, atomic_schar);
__ZEUS_DEF_ATOMIC_TY(unsigned char, atomic_uchar);
__ZEUS_DEF_ATOMIC_TY(short, atomic_short);
__ZEUS_DEF_ATOMIC_TY(unsigned short, atomic_ushort);
__ZEUS_DEF_ATOMIC_TY(int, atomic_int);
__ZEUS_DEF_ATOMIC_TY(unsigned int, atomic_uint);
__ZEUS_DEF_ATOMIC_TY(long, atomic_long);
__ZEUS_DEF_ATOMIC_TY(unsigned long, atomic_ulong);
__ZEUS_DEF_ATOMIC_TY(long long, atomic_llong);
__ZEUS_DEF_ATOMIC_TY(unsigned long long, atomic_ullong);
__ZEUS_DEF_ATOMIC_TY(uint_least16_t, atomic_char16_t);
__ZEUS_DEF_ATOMIC_TY(uint_least32_t, atomic_char32_t);
__ZEUS_DEF_ATOMIC_TY(wchar_t, atomic_wchar_t);
__ZEUS_DEF_ATOMIC_TY(int_least8_t, atomic_int_least8_t);
__ZEUS_DEF_ATOMIC_TY(uint_least8_t, atomic_uint_least8_t);
__ZEUS_DEF_ATOMIC_TY(int_least16_t, atomic_int_least16_t);
__ZEUS_DEF_ATOMIC_TY(uint_least16_t, atomic_uint_least16_t);
__ZEUS_DEF_ATOMIC_TY(int_least32_t, atomic_int_least32_t);
__ZEUS_DEF_ATOMIC_TY(uint_least32_t, atomic_uint_least32_t);
__ZEUS_DEF_ATOMIC_TY(int_least64_t, atomic_int_least64_t);
__ZEUS_DEF_ATOMIC_TY(uint_least64_t, atomic_uint_least64_t);
__ZEUS_DEF_ATOMIC_TY(int_fast8_t, atomic_int_fast8_t);
__ZEUS_DEF_ATOMIC_TY(uint_fast8_t, atomic_uint_fast8_t);
__ZEUS_DEF_ATOMIC_TY(int_fast16_t, atomic_int_fast16_t);
__ZEUS_DEF_ATOMIC_TY(uint_fast16_t, atomic_uint_fast16_t);
__ZEUS_DEF_ATOMIC_TY(int_fast32_t, atomic_int_fast32_t);
__ZEUS_DEF_ATOMIC_TY(uint_fast32_t, atomic_uint_fast32_t);
__ZEUS_DEF_ATOMIC_TY(int_fast64_t, atomic_int_fast64_t);
__ZEUS_DEF_ATOMIC_TY(uint_fast64_t, atomic_uint_fast64_t);
__ZEUS_DEF_ATOMIC_TY(intptr_t, atomic_intptr_t);
__ZEUS_DEF_ATOMIC_TY(uintptr_t, atomic_uintptr_t);
__ZEUS_DEF_ATOMIC_TY(size_t, atomic_size_t);
__ZEUS_DEF_ATOMIC_TY(ptrdiff_t, atomic_ptrdiff_t);
__ZEUS_DEF_ATOMIC_TY(intmax_t, atomic_intmax_t);
__ZEUS_DEF_ATOMIC_TY(uintmax_t, atomic_uintmax_t);

#undef __ZEUS_DEF_ATOMIC_TY

/* ISO C11 7.17.7 generic atomic operations */
#define atomic_store_explicit(p, v, ord)      __c11_atomic_store((p), (v), (ord))
#define atomic_store(p, v)                    __c11_atomic_store((p), (v), memory_order_seq_cst)

#define atomic_load_explicit(p, ord)          __c11_atomic_load((p), (ord))
#define atomic_load(p)                        __c11_atomic_load((p), memory_order_seq_cst)

#define atomic_exchange_explicit(p, v, ord)   __c11_atomic_exchange((p), (v), (ord))
#define atomic_exchange(p, v)                 __c11_atomic_exchange((p), (v), memory_order_seq_cst)

#define atomic_compare_exchange_strong_explicit(p, exp, des, ok_ord, fail_ord) \
    __c11_atomic_compare_exchange_strong((p), (exp), (des), (ok_ord), (fail_ord))
#define atomic_compare_exchange_strong(p, exp, des) \
    __c11_atomic_compare_exchange_strong((p), (exp), (des), memory_order_seq_cst, memory_order_seq_cst)

#define atomic_compare_exchange_weak_explicit(p, exp, des, ok_ord, fail_ord) \
    __c11_atomic_compare_exchange_weak((p), (exp), (des), (ok_ord), (fail_ord))
#define atomic_compare_exchange_weak(p, exp, des) \
    __c11_atomic_compare_exchange_weak((p), (exp), (des), memory_order_seq_cst, memory_order_seq_cst)

#define atomic_fetch_add_explicit(p, v, ord)  __c11_atomic_fetch_add((p), (v), (ord))
#define atomic_fetch_add(p, v)                __c11_atomic_fetch_add((p), (v), memory_order_seq_cst)

#define atomic_fetch_sub_explicit(p, v, ord)  __c11_atomic_fetch_sub((p), (v), (ord))
#define atomic_fetch_sub(p, v)                __c11_atomic_fetch_sub((p), (v), memory_order_seq_cst)

#define atomic_fetch_or_explicit(p, v, ord)   __c11_atomic_fetch_or((p), (v), (ord))
#define atomic_fetch_or(p, v)                 __c11_atomic_fetch_or((p), (v), memory_order_seq_cst)

#define atomic_fetch_xor_explicit(p, v, ord)  __c11_atomic_fetch_xor((p), (v), (ord))
#define atomic_fetch_xor(p, v)                __c11_atomic_fetch_xor((p), (v), memory_order_seq_cst)

#define atomic_fetch_and_explicit(p, v, ord)  __c11_atomic_fetch_and((p), (v), (ord))
#define atomic_fetch_and(p, v)                __c11_atomic_fetch_and((p), (v), memory_order_seq_cst)

/* ISO C11 7.17.8 atomic flag type and operations */
typedef struct atomic_flag {
    _Atomic(_Bool) _zeus_flag;
} atomic_flag;

#define ATOMIC_FLAG_INIT { 0 }

static inline _Bool atomic_flag_test_and_set_explicit(volatile atomic_flag *f, memory_order ord) {
    return __atomic_test_and_set(&f->_zeus_flag, ord);
}

static inline _Bool atomic_flag_test_and_set(volatile atomic_flag *f) {
    return __atomic_test_and_set(&f->_zeus_flag, memory_order_seq_cst);
}

static inline void atomic_flag_clear_explicit(volatile atomic_flag *f, memory_order ord) {
    __atomic_clear(&f->_zeus_flag, ord);
}

static inline void atomic_flag_clear(volatile atomic_flag *f) {
    __atomic_clear(&f->_zeus_flag, memory_order_seq_cst);
}

#endif /* ZEUS_BUILTIN_STDATOMIC_H */
