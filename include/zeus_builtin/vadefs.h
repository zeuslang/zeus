#ifndef _INC_VADEFS
#define _INC_VADEFS

#ifndef _VA_LIST_DEFINED
#define _VA_LIST_DEFINED
typedef __builtin_va_list va_list;
#endif

#ifndef __GNUC_VA_LIST
#define __GNUC_VA_LIST
typedef __builtin_va_list __gnuc_va_list;
#endif

#define _crt_va_start(v, l) __builtin_va_start((v), (l))
#define _crt_va_arg(v, t)   __builtin_va_arg((v), t)
#define _crt_va_end(v)      __builtin_va_end((v))
#define _crt_va_copy(d, s)  __builtin_va_copy((d), (s))

#endif /* _INC_VADEFS */
