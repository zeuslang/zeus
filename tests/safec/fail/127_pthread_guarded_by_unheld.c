/* EXPECT: SC0026 */
#include <pthread.h>
#include <safec.h>

typedef struct {
    pthread_mutex_t mu;
    int count _Guarded_by(mu);
} SafeCounter;

int unheld_read(SafeCounter *__single c) {
    return c->count; /* must fail [SC0026]: c->mu not held! */
}
