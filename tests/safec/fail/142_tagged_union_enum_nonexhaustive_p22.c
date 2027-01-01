/* EXPECT: [SC0190] */
/* Campaign 13 P2-2: switch over enum _Tagged_union missing an enum variant must fail [SC0190]. */
#include <safec.h>

typedef enum Kind {
    K_EMPTY = 0,
    K_INT   = 1,
    K_DBL   = 2
} Kind;

typedef struct Val {
    Kind tag;
    union _Tagged_union(tag) {
        int i _When(K_INT);
        double d _When(K_DBL);
    } u;
} Val;

int bad_switch(const Val *__single v) {
    switch (v->tag) {
        case K_INT: return v->u.i;
        case K_DBL: return (int)v->u.d;
    }
    return 0; /* Missing K_EMPTY without default:! */
}
