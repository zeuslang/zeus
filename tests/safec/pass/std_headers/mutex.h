/* safe-c-std compatible mutex header (mutex.h) */
#ifndef SAFEC_STD_MUTEX_H
#define SAFEC_STD_MUTEX_H

#include <stdatomic.h>

typedef struct _Capability("mutex") ScMutex {
    _Atomic int state;
} ScMutex;

__unsafe static inline void sc_mutex_lock(ScMutex *m) _Acquires_lock(m) {
    int expected = 0;
    while (!atomic_compare_exchange_weak(&m->state, &expected, 1)) {
        expected = 0;
    }
}

__unsafe static inline void sc_mutex_unlock(ScMutex *m) _Releases_lock(m) {
    atomic_store(&m->state, 0);
}

#endif
