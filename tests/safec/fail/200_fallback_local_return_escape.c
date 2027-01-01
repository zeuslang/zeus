/* EXPECT: [SC0011] */
#include <safec.h>

struct Limits { int max; };

const struct Limits *bad_return_fallback(const struct Limits *_Nullable lim) {
    struct Limits fallback = { 100 };
    if (!lim) { lim = &fallback; }
    return lim;
}
