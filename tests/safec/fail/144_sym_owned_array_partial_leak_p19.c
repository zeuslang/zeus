/* EXPECT: [SC0004] */
/* Campaign 15 P1-9: partial _Take of 1 element in symbolic pages[1024] still leaks remaining elements! */
#include <stddef.h>
#include <stdlib.h>

typedef struct Page15 { int v; } Page15;
typedef struct Heap15 {
    Page15 *_Owned _Nullable pages[1024];
    struct Heap15 *_Owned _Nullable next;
} Heap15;

int bad_partial_leak(void) {
    Heap15 h = { { NULL }, NULL };
    Page15 *_Owned _Nullable a = (Page15 *_Owned _Nullable)malloc(sizeof(Page15));
    Page15 *_Owned _Nullable b = (Page15 *_Owned _Nullable)malloc(sizeof(Page15));
    if (a == NULL || b == NULL) {
        if (a != NULL) { free(a); }
        if (b != NULL) { free(b); }
        return 0;
    }
    h.pages[0] = _Take(a);
    if (h.pages[1] == NULL) {
        h.pages[1] = _Take(b);
    } else {
        free(b);
    }
    Page15 *_Owned _Nullable only0 = _Take(h.pages[0]);
    if (only0 != NULL) { free(only0); }
    return 1; /* leaks h.pages[1]! */
}
