/* safe-c-std compatible tagged-union Result header (result.h) */
#ifndef SAFEC_STD_RESULT_H
#define SAFEC_STD_RESULT_H

enum ResTag { RES_OK = 1, RES_ERR = 2 };

typedef struct IntResult {
    enum ResTag tag;
    union _Tagged_union(tag) {
        int ok _When(RES_OK);
        int err _When(RES_ERR);
    } u;
} IntResult;

static inline IntResult res_ok(int v) {
    IntResult r = { .tag = RES_OK, .u = { .ok = v } };
    return r;
}

static inline IntResult res_err(int code) {
    IntResult r = { .tag = RES_ERR, .u = { .err = code } };
    return r;
}

static inline int res_unwrap_or(const IntResult *r, int fallback) {
    switch (r->tag) {
        case RES_OK: return r->u.ok;
        case RES_ERR: return fallback;
    }
    return fallback;
}

#endif
