/* EXPECT: [SC0001] */
#include <safec.h>

struct Limits { int max; };

static int use_lim(const struct Limits *p) { return p->max; }

int bad_fallback_in_loop(const struct Limits *_Nullable lim, int n) {
    for (int i = 0; i < n; i++) {
        struct Limits fallback = { i };
        if (!lim) { lim = &fallback; }
    }
    if (lim) { return use_lim(lim); }
    return 0;
}
