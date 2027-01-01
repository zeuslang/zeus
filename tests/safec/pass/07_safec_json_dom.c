/* Real-world Safe C JSON Parser, DOM & Evaluator:
 * - _Tagged_union / _When tagged union for JSON values
 * - _Owned / _Take / recursive teardown with zero leaks
 * - __counted_by(len) slices & __bounds_proven hot scanner loops (0 runtime traps)
 * - _Nullable flow narrowing
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum JKind {
    J_NULL = 0,
    J_BOOL = 1,
    J_INT  = 2,
    J_STR  = 3,
    J_ARR  = 4,
    J_OBJ  = 5
};

typedef struct JVal JVal;

typedef struct JNode {
    int32_t key_hash;
    JVal *_Owned _Nullable val;
    struct JNode *_Owned _Nullable next;
} JNode;

struct JVal {
    enum JKind tag;
    union _Tagged_union(tag) {
        int32_t null_dummy _When(J_NULL);
        int32_t bool_val   _When(J_BOOL);
        int64_t int_val    _When(J_INT);
        uint32_t str_hash  _When(J_STR);
        int32_t count      _When(J_ARR, J_OBJ);
    } u;
    JNode *_Owned _Nullable children;
};

/* __bounds_proven hot loop #1: skip ASCII whitespace with zero runtime bounds checks */
__bounds_proven
__attribute__((noinline)) static int32_t skip_ws_proven(const char *__counted_by(len) src, int32_t len, int32_t pos)
    _Pre(0 <= pos && pos <= len)
{
    int32_t i = pos;
    while (i < len) {
        char c = src[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            i++;
        } else {
            break;
        }
    }
    return i;
}

/* __bounds_proven hot loop #2: FNV-1a hash of a JSON string token slice */
__bounds_proven
__attribute__((noinline)) static uint32_t hash_range_proven(const char *__counted_by(len) src, int32_t len,
                                  int32_t start, int32_t end)
    _Pre(0 <= start && start <= end && end <= len)
{
    uint32_t h = 2166136261u;
    for (int32_t i = start; i < end; i++) {
        h ^= (uint32_t)(unsigned char)src[i];
        h *= 16777619u;
    }
    return h;
}

/* __bounds_proven hot loop #3: parse unsigned decimal digits */
__bounds_proven
__attribute__((noinline)) static int64_t parse_digits_proven(const char *__counted_by(len) src, int32_t len,
                                   int32_t start, int32_t end)
    _Pre(0 <= start && start <= end && end <= len)
{
    int64_t acc = 0;
    for (int32_t i = start; i < end; i++) {
        char c = src[i];
        if (c < '0' || c > '9') {
            break;
        }
        acc = acc * 10 + (int64_t)(c - '0');
    }
    return acc;
}

static void jval_free(JVal *_Owned _Nullable v) {
    if (!v) {
        return;
    }
    JNode *_Owned _Nullable cur = _Take(v->children);
    while (cur) {
        JVal *_Owned _Nullable cv = _Take(cur->val);
        JNode *_Owned _Nullable nxt = _Take(cur->next);
        jval_free(_Take(cv));
        free(cur);
        cur = _Take(nxt);
    }
    free(v);
}

static JVal *_Owned _Nullable jval_new_null(void) {
    JVal *_Owned _Nullable v = malloc(sizeof(JVal));
    if (!v) { return NULL; }
    v->tag = J_NULL;
    v->u.null_dummy = 0;
    v->children = NULL;
    return _Take(v);
}

static JVal *_Owned _Nullable jval_new_bool(int32_t b) {
    JVal *_Owned _Nullable v = malloc(sizeof(JVal));
    if (!v) { return NULL; }
    v->tag = J_BOOL;
    v->u.bool_val = b;
    v->children = NULL;
    return _Take(v);
}

static JVal *_Owned _Nullable jval_new_int(int64_t x) {
    JVal *_Owned _Nullable v = malloc(sizeof(JVal));
    if (!v) { return NULL; }
    v->tag = J_INT;
    v->u.int_val = x;
    v->children = NULL;
    return _Take(v);
}

static JVal *_Owned _Nullable jval_new_str(uint32_t h) {
    JVal *_Owned _Nullable v = malloc(sizeof(JVal));
    if (!v) { return NULL; }
    v->tag = J_STR;
    v->u.str_hash = h;
    v->children = NULL;
    return _Take(v);
}

static int32_t scan_string_end(const char *__counted_by(len) src, int32_t len, int32_t pos) {
    int32_t i = pos;
    if (i < 0) { return -1; }
    while (i < len) {
        char c = src[i];
        if (c == '\\' && i + 1 < len) {
            i += 2;
            continue;
        }
        if (c == '"') {
            return i;
        }
        i++;
    }
    return -1;
}

static JVal *_Owned _Nullable parse_value(const char *__counted_by(len) src, int32_t len,
                                          int32_t *pos_io, int32_t depth);

static JVal *_Owned _Nullable parse_array(const char *__counted_by(len) src, int32_t len,
                                          int32_t *pos_io, int32_t depth) {
    int32_t p = *pos_io + 1;
    if (p < 0 || p > len) { return NULL; }
    p = skip_ws_proven(src, len, p);
    if (p < 0) { return NULL; }
    JVal *_Owned _Nullable arr = malloc(sizeof(JVal));
    if (!arr) { return NULL; }
    arr->tag = J_ARR;
    arr->u.count = 0;
    arr->children = NULL;

    if (p < len && src[p] == ']') {
        *pos_io = p + 1;
        return _Take(arr);
    }
    int32_t cnt = 0;
    while (p >= 0 && p < len) {
        *pos_io = p;
        JVal *_Owned _Nullable elem = parse_value(src, len, pos_io, depth + 1);
        if (!elem) {
            jval_free(_Take(arr));
            return NULL;
        }
        JNode *_Owned _Nullable nd = malloc(sizeof(JNode));
        if (!nd) {
            jval_free(_Take(elem));
            jval_free(_Take(arr));
            return NULL;
        }
        nd->key_hash = cnt;
        nd->val = _Take(elem);
        nd->next = _Take(arr->children);
        arr->children = _Take(nd);
        cnt++;

        p = *pos_io;
        if (p < 0 || p > len) {
            jval_free(_Take(arr));
            return NULL;
        }
        p = skip_ws_proven(src, len, p);
        if (p >= 0 && p < len && src[p] == ',') {
            p++;
            if (p >= 0 && p <= len) { p = skip_ws_proven(src, len, p); }
            continue;
        }
        if (p >= 0 && p < len && src[p] == ']') {
            arr->tag = J_ARR;
            arr->u.count = cnt;
            *pos_io = p + 1;
            return _Take(arr);
        }
        jval_free(_Take(arr));
        return NULL;
    }
    jval_free(_Take(arr));
    return NULL;
}

static JVal *_Owned _Nullable parse_object(const char *__counted_by(len) src, int32_t len,
                                           int32_t *pos_io, int32_t depth) {
    int32_t p = *pos_io + 1;
    if (p < 0 || p > len) { return NULL; }
    p = skip_ws_proven(src, len, p);
    if (p < 0) { return NULL; }
    JVal *_Owned _Nullable obj = malloc(sizeof(JVal));
    if (!obj) { return NULL; }
    obj->tag = J_OBJ;
    obj->u.count = 0;
    obj->children = NULL;

    if (p < len && src[p] == '}') {
        *pos_io = p + 1;
        return _Take(obj);
    }
    int32_t cnt = 0;
    while (p >= 0 && p < len) {
        if (src[p] != '"') {
            jval_free(_Take(obj));
            return NULL;
        }
        int32_t ks = p + 1;
        int32_t ke = scan_string_end(src, len, ks);
        if (ks < 0 || ke < 0 || ks > ke || ke > len) {
            jval_free(_Take(obj));
            return NULL;
        }
        uint32_t kh = hash_range_proven(src, len, ks, ke);
        p = ke + 1;
        if (p < 0 || p > len) { jval_free(_Take(obj)); return NULL; }
        p = skip_ws_proven(src, len, p);
        if (p < 0 || p >= len || src[p] != ':') {
            jval_free(_Take(obj));
            return NULL;
        }
        p++;
        if (p < 0 || p > len) { jval_free(_Take(obj)); return NULL; }
        p = skip_ws_proven(src, len, p);
        if (p < 0) { jval_free(_Take(obj)); return NULL; }
        *pos_io = p;
        JVal *_Owned _Nullable val = parse_value(src, len, pos_io, depth + 1);
        if (!val) {
            jval_free(_Take(obj));
            return NULL;
        }
        JNode *_Owned _Nullable nd = malloc(sizeof(JNode));
        if (!nd) {
            jval_free(_Take(val));
            jval_free(_Take(obj));
            return NULL;
        }
        nd->key_hash = (int32_t)kh;
        nd->val = _Take(val);
        nd->next = _Take(obj->children);
        obj->children = _Take(nd);
        cnt++;

        p = *pos_io;
        if (p < 0 || p > len) { jval_free(_Take(obj)); return NULL; }
        p = skip_ws_proven(src, len, p);
        if (p >= 0 && p < len && src[p] == ',') {
            p++;
            if (p >= 0 && p <= len) { p = skip_ws_proven(src, len, p); }
            continue;
        }
        if (p >= 0 && p < len && src[p] == '}') {
            obj->tag = J_OBJ;
            obj->u.count = cnt;
            *pos_io = p + 1;
            return _Take(obj);
        }
        jval_free(_Take(obj));
        return NULL;
    }
    jval_free(_Take(obj));
    return NULL;
}

static JVal *_Owned _Nullable parse_value(const char *__counted_by(len) src, int32_t len,
                                          int32_t *pos_io, int32_t depth) {
    if (depth > 32) { return NULL; }
    int32_t p = *pos_io;
    if (p < 0 || p > len) { return NULL; }
    p = skip_ws_proven(src, len, p);
    if (p < 0 || p >= len) { return NULL; }
    char c = src[p];
    if (c == '[') {
        *pos_io = p;
        return parse_array(src, len, pos_io, depth);
    }
    if (c == '{') {
        *pos_io = p;
        return parse_object(src, len, pos_io, depth);
    }
    if (c == '"') {
        int32_t s0 = p + 1;
        int32_t s1 = scan_string_end(src, len, s0);
        if (s0 < 0 || s1 < 0 || s0 > s1 || s1 > len) { return NULL; }
        uint32_t h = hash_range_proven(src, len, s0, s1);
        *pos_io = s1 + 1;
        return jval_new_str(h);
    }
    if (c == 't' && p <= len - 4 && src[p + 1] == 'r' && src[p + 2] == 'u' && src[p + 3] == 'e') {
        *pos_io = p + 4;
        return jval_new_bool(1);
    }
    if (c == 'f' && p <= len - 5 && src[p + 1] == 'a' && src[p + 2] == 'l' &&
        src[p + 3] == 's' && src[p + 4] == 'e') {
        *pos_io = p + 5;
        return jval_new_bool(0);
    }
    if (c == 'n' && p <= len - 4 && src[p + 1] == 'u' && src[p + 2] == 'l' && src[p + 3] == 'l') {
        *pos_io = p + 4;
        return jval_new_null();
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        int32_t neg = 0;
        if (c == '-') { neg = 1; p++; }
        int32_t d0 = p;
        while (p >= 0 && p < len && src[p] >= '0' && src[p] <= '9') { p++; }
        if (p == d0 || d0 < 0 || p < d0 || p > len) { return NULL; }
        int64_t mag = parse_digits_proven(src, len, d0, p);
        *pos_io = p;
        return jval_new_int(neg ? -mag : mag);
    }
    return NULL;
}

static int64_t jval_checksum(const JVal *v) {
    int64_t acc = 0;
    switch (v->tag) {
        case J_NULL:
            return 17;
        case J_BOOL:
            return v->u.bool_val ? 31 : 29;
        case J_INT:
            return v->u.int_val * 3 + 5;
        case J_STR:
            return (int64_t)(v->u.str_hash & 0xffffu);
        case J_ARR:
            acc = (int64_t)v->u.count * 101;
            break;
        case J_OBJ:
            acc = (int64_t)v->u.count * 211;
            break;
    }
    const JNode *_Nullable cur = v->children;
    while (cur) {
        const JVal *_Nullable cv = cur->val;
        if (cv) {
            acc += (int64_t)(cur->key_hash & 0xff) + jval_checksum(cv);
        }
        cur = cur->next;
    }
    return acc;
}

int main(void) {
    const char doc[] =
        "{\"project\":\"zeus\",\"safe\":true,\"legacy\":false,\"none\":null,"
        "\"scores\":[10,-25,42,100,0],\"nested\":{\"a\":[1,2,3],\"b\":-7}}";
    int32_t len = (int32_t)(sizeof(doc) - 1u);
    int32_t pos = 0;
    JVal *_Owned _Nullable root = parse_value(doc, len, &pos, 0);
    if (!root) {
        printf("PARSE_ERR\n");
        return 1;
    }
    int64_t chk = jval_checksum(root);
    jval_free(_Take(root));
    printf("json_dom: pos=%d/%d chk=%lld\n", pos, len, (long long)chk);
    return pos == len ? 0 : 1;
}
