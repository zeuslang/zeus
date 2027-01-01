/* safe-c-std compatible thread/send job header (thread.h) */
#ifndef SAFEC_STD_THREAD_H
#define SAFEC_STD_THREAD_H

#include <stdlib.h>

typedef struct WorkItem {
    int a;
    int b;
    int *_Owned _Nullable out_box;
} WorkItem;

typedef int (*WorkFn)(WorkItem *_Owned item);

static inline int sc_run_send_task(WorkFn fn, WorkItem *_Owned _Send item) {
    return fn(item);
}

#endif
