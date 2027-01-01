#ifndef _ZEUS_MM_MALLOC_H
#define _ZEUS_MM_MALLOC_H

#include <stddef.h>
#include <stdlib.h>

#ifdef _WIN32
extern void *_aligned_malloc(size_t, size_t);
extern void _aligned_free(void *);

static __inline void *_mm_malloc(size_t __size, size_t __align) {
    return _aligned_malloc(__size, __align);
}

static __inline void _mm_free(void *__ptr) {
    _aligned_free(__ptr);
}
#else
extern int posix_memalign(void **, size_t, size_t);

static __inline void *_mm_malloc(size_t __size, size_t __align) {
    if (__align == 1u) {
        return malloc(__size);
    }
    if ((__align & (__align - 1u)) == 0u && __align < sizeof(void *)) {
        __align = sizeof(void *);
    }
    void *__ptr = NULL;
    if (posix_memalign(&__ptr, __align, __size) == 0) {
        return __ptr;
    }
    return NULL;
}

static __inline void _mm_free(void *__ptr) {
    free(__ptr);
}
#endif

#endif /* _ZEUS_MM_MALLOC_H */
