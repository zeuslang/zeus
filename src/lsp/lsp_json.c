#include "lsp/lsp_json.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdalign.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

#define ZEUS_JSON_MAX_DEPTH 128u
#define ZEUS_JSONRPC_MAX_MSG (32u * 1024u * 1024u)
#define ZEUS_JSONRPC_MAX_HEADERS 64u
#define ZEUS_JSONRPC_MAX_HDR_LINE 8192u

typedef struct JsonParser {
    ZeusArena *arena;
    const char *src;
    size_t len;
    size_t pos;
    uint32_t depth;
} JsonParser;

static void jp_skip_ws(JsonParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static bool jp_parse_hex4(JsonParser *p, uint32_t *out) {
    if (p->pos + 4u > p->len) { return false; }
    uint32_t v = 0u;
    for (size_t i = 0u; i < 4u; i++) {
        char c = p->src[p->pos + i];
        uint32_t d = 0u;
        if (c >= '0' && c <= '9') { d = (uint32_t)(c - '0'); }
        else if (c >= 'a' && c <= 'f') { d = (uint32_t)(c - 'a' + 10); }
        else if (c >= 'A' && c <= 'F') { d = (uint32_t)(c - 'A' + 10); }
        else { return false; }
        v = (v << 4) | d;
    }
    p->pos += 4u;
    *out = v;
    return true;
}

static bool jp_buf_push_utf8(ZeusBuf *b, uint32_t cp) {
    if (cp < 0x80u) {
        return zeus_buf_push_u8(b, (uint8_t)cp);
    }
    if (cp < 0x800u) {
        return zeus_buf_push_u8(b, (uint8_t)(0xC0u | (cp >> 6))) &&
               zeus_buf_push_u8(b, (uint8_t)(0x80u | (cp & 0x3Fu)));
    }
    if (cp < 0x10000u) {
        return zeus_buf_push_u8(b, (uint8_t)(0xE0u | (cp >> 12))) &&
               zeus_buf_push_u8(b, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               zeus_buf_push_u8(b, (uint8_t)(0x80u | (cp & 0x3Fu)));
    }
    if (cp <= 0x10FFFFu) {
        return zeus_buf_push_u8(b, (uint8_t)(0xF0u | (cp >> 18))) &&
               zeus_buf_push_u8(b, (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu))) &&
               zeus_buf_push_u8(b, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               zeus_buf_push_u8(b, (uint8_t)(0x80u | (cp & 0x3Fu)));
    }
    return false;
}

static bool jp_parse_string_raw(JsonParser *p, const char **out_ptr, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') { return false; }
    p->pos++;
    ZeusBuf b;
    zeus_buf_init(&b);
    while (p->pos < p->len) {
        char c = p->src[p->pos++];
        if (c == '"') {
            char *dst = (char *)zeus_arena_alloc(p->arena, b.len + 1u);
            if (dst == NULL) { zeus_buf_free(&b); return false; }
            if (b.len > 0u) { memcpy(dst, b.data, b.len); }
            dst[b.len] = '\0';
            *out_ptr = dst;
            *out_len = b.len;
            zeus_buf_free(&b);
            return true;
        }
        if (c == '\\') {
            if (p->pos >= p->len) { zeus_buf_free(&b); return false; }
            char e = p->src[p->pos++];
            switch (e) {
                case '"':  if (!zeus_buf_push_u8(&b, '"'))  { zeus_buf_free(&b); return false; } break;
                case '\\': if (!zeus_buf_push_u8(&b, '\\')) { zeus_buf_free(&b); return false; } break;
                case '/':  if (!zeus_buf_push_u8(&b, '/'))  { zeus_buf_free(&b); return false; } break;
                case 'b':  if (!zeus_buf_push_u8(&b, '\b')) { zeus_buf_free(&b); return false; } break;
                case 'f':  if (!zeus_buf_push_u8(&b, '\f')) { zeus_buf_free(&b); return false; } break;
                case 'n':  if (!zeus_buf_push_u8(&b, '\n')) { zeus_buf_free(&b); return false; } break;
                case 'r':  if (!zeus_buf_push_u8(&b, '\r')) { zeus_buf_free(&b); return false; } break;
                case 't':  if (!zeus_buf_push_u8(&b, '\t')) { zeus_buf_free(&b); return false; } break;
                case 'u': {
                    uint32_t cp = 0u;
                    if (!jp_parse_hex4(p, &cp)) { zeus_buf_free(&b); return false; }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        /* High surrogate: must be followed by valid \uDC00..\uDFFF low surrogate */
                        if (p->pos + 6u <= p->len &&
                            p->src[p->pos] == '\\' && p->src[p->pos + 1u] == 'u') {
                            size_t saved_pos = p->pos;
                            p->pos += 2u;
                            uint32_t lo = 0u;
                            if (!jp_parse_hex4(p, &lo)) {
                                zeus_buf_free(&b);
                                return false;
                            }
                            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                            } else {
                                /* Unpaired high surrogate followed by non-surrogate \uXXXX */
                                p->pos = saved_pos;
                                cp = 0xFFFDu;
                            }
                        } else {
                            cp = 0xFFFDu;
                        }
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        /* Lone low surrogate -> U+FFFD replacement character (valid UTF-8) */
                        cp = 0xFFFDu;
                    }
                    if (!jp_buf_push_utf8(&b, cp)) { zeus_buf_free(&b); return false; }
                    break;
                }
                default:
                    zeus_buf_free(&b);
                    return false;
            }
        } else if ((unsigned char)c < 0x20u) {
            zeus_buf_free(&b);
            return false;
        } else {
            if (!zeus_buf_push_u8(&b, (uint8_t)c)) { zeus_buf_free(&b); return false; }
        }
    }
    zeus_buf_free(&b);
    return false;
}

static ZeusJsonVal *jp_parse_val(JsonParser *p);

static ZeusJsonVal *jp_parse_array(JsonParser *p) {
    if (p->depth >= ZEUS_JSON_MAX_DEPTH) { return NULL; }
    p->depth++;
    p->pos++; /* '[' */
    ZeusJsonVal *arr = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
    if (arr == NULL) { p->depth--; return NULL; }
    arr->kind = ZEUS_JSON_ARRAY;
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        p->depth--;
        return arr;
    }
    for (;;) {
        jp_skip_ws(p);
        ZeusJsonVal *elem = jp_parse_val(p);
        if (elem == NULL) { p->depth--; return NULL; }
        ZeusJsonElem *node = ZEUS_ARENA_NEW(p->arena, ZeusJsonElem);
        if (node == NULL) { p->depth--; return NULL; }
        node->val = elem;
        if (arr->arr.tail == NULL) { arr->arr.head = node; arr->arr.tail = node; }
        else { arr->arr.tail->next = node; arr->arr.tail = node; }
        arr->arr.count++;
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            p->depth--;
            return arr;
        }
        p->depth--;
        return NULL;
    }
}

static ZeusJsonVal *jp_parse_object(JsonParser *p) {
    if (p->depth >= ZEUS_JSON_MAX_DEPTH) { return NULL; }
    p->depth++;
    p->pos++; /* '{' */
    ZeusJsonVal *obj = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
    if (obj == NULL) { p->depth--; return NULL; }
    obj->kind = ZEUS_JSON_OBJECT;
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        p->depth--;
        return obj;
    }
    for (;;) {
        jp_skip_ws(p);
        const char *kptr = NULL;
        size_t klen = 0u;
        if (!jp_parse_string_raw(p, &kptr, &klen)) { p->depth--; return NULL; }
        jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') { p->depth--; return NULL; }
        p->pos++;
        jp_skip_ws(p);
        ZeusJsonVal *val = jp_parse_val(p);
        if (val == NULL) { p->depth--; return NULL; }
        ZeusJsonKV *kv = ZEUS_ARENA_NEW(p->arena, ZeusJsonKV);
        if (kv == NULL) { p->depth--; return NULL; }
        kv->key = kptr;
        kv->key_len = klen;
        kv->val = val;
        if (obj->obj.tail == NULL) { obj->obj.head = kv; obj->obj.tail = kv; }
        else { obj->obj.tail->next = kv; obj->obj.tail = kv; }
        obj->obj.count++;
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            p->depth--;
            return obj;
        }
        p->depth--;
        return NULL;
    }
}

static ZeusJsonVal *jp_parse_number(JsonParser *p) {
    size_t start = p->pos;
    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '-') { p->pos++; }
    if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) { return NULL; }
    while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) { p->pos++; }
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) { return NULL; }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) { p->pos++; }
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) { p->pos++; }
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) { return NULL; }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) { p->pos++; }
    }
    size_t nlen = p->pos - start;
    char tmp[128];
    if (nlen >= sizeof(tmp)) { return NULL; }
    memcpy(tmp, p->src + start, nlen);
    tmp[nlen] = '\0';

    ZeusJsonVal *v = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
    if (v == NULL) { return NULL; }
    v->kind = ZEUS_JSON_NUM;
    v->num.is_int = !is_float;
    if (!is_float) {
        errno = 0;
        long long iv = strtoll(tmp, NULL, 10);
        if (errno == ERANGE) {
            double dv = strtod(tmp, NULL);
            if (!isfinite(dv)) { return NULL; }
            v->num.is_int = false;
            v->num.fval = dv;
            v->num.ival = (dv >= 0.0) ? INT64_MAX : INT64_MIN;
        } else {
            v->num.ival = (int64_t)iv;
            v->num.fval = (double)v->num.ival;
        }
    } else {
        double dv = strtod(tmp, NULL);
        if (!isfinite(dv)) { return NULL; }
        v->num.fval = dv;
        if (dv >= 9223372036854775808.0) {
            v->num.ival = INT64_MAX;
        } else if (dv < -9223372036854775808.0) {
            v->num.ival = INT64_MIN;
        } else {
            v->num.ival = (int64_t)dv;
        }
    }
    return v;
}

static ZeusJsonVal *jp_parse_val(JsonParser *p) {
    jp_skip_ws(p);
    if (p->pos >= p->len) { return NULL; }
    char c = p->src[p->pos];
    if (c == '{') { return jp_parse_object(p); }
    if (c == '[') { return jp_parse_array(p); }
    if (c == '"') {
        const char *s = NULL;
        size_t sl = 0u;
        if (!jp_parse_string_raw(p, &s, &sl)) { return NULL; }
        ZeusJsonVal *v = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
        if (v == NULL) { return NULL; }
        v->kind = ZEUS_JSON_STR;
        v->str.ptr = s;
        v->str.len = sl;
        return v;
    }
    if (c == 't' && p->pos + 4u <= p->len && memcmp(p->src + p->pos, "true", 4u) == 0) {
        p->pos += 4u;
        ZeusJsonVal *v = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
        if (v == NULL) { return NULL; }
        v->kind = ZEUS_JSON_BOOL;
        v->bval = true;
        return v;
    }
    if (c == 'f' && p->pos + 5u <= p->len && memcmp(p->src + p->pos, "false", 5u) == 0) {
        p->pos += 5u;
        ZeusJsonVal *v = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
        if (v == NULL) { return NULL; }
        v->kind = ZEUS_JSON_BOOL;
        v->bval = false;
        return v;
    }
    if (c == 'n' && p->pos + 4u <= p->len && memcmp(p->src + p->pos, "null", 4u) == 0) {
        p->pos += 4u;
        ZeusJsonVal *v = ZEUS_ARENA_NEW(p->arena, ZeusJsonVal);
        if (v == NULL) { return NULL; }
        v->kind = ZEUS_JSON_NULL;
        return v;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return jp_parse_number(p);
    }
    return NULL;
}

bool zeus_json_parse(ZeusArena *arena, const char *src, size_t len, ZeusJsonVal **out_val) {
    if (out_val != NULL) { *out_val = NULL; }
    if (arena == NULL || src == NULL || out_val == NULL) { return false; }
    JsonParser p;
    p.arena = arena;
    p.src = src;
    p.len = len;
    p.pos = 0u;
    p.depth = 0u;
    ZeusJsonVal *v = jp_parse_val(&p);
    if (v == NULL) { return false; }
    jp_skip_ws(&p);
    if (p.pos != p.len) { return false; }
    *out_val = v;
    return true;
}

const ZeusJsonVal *zeus_json_obj_get(const ZeusJsonVal *obj, const char *key) {
    if (obj == NULL || obj->kind != ZEUS_JSON_OBJECT || key == NULL) { return NULL; }
    size_t klen = strlen(key);
    for (const ZeusJsonKV *kv = obj->obj.head; kv != NULL; kv = kv->next) {
        if (kv->key_len == klen && memcmp(kv->key, key, klen) == 0) {
            return kv->val;
        }
    }
    return NULL;
}

const char *zeus_json_get_str(const ZeusJsonVal *obj, const char *key) {
    const ZeusJsonVal *v = zeus_json_obj_get(obj, key);
    if (v != NULL && v->kind == ZEUS_JSON_STR && v->str.ptr != NULL) {
        /* Reject embedded NUL bytes (\u0000) so C-string callers never truncate paths/URIs */
        if (v->str.len > 0u && memchr(v->str.ptr, '\0', v->str.len) != NULL) {
            return NULL;
        }
        return v->str.ptr;
    }
    return NULL;
}

int64_t zeus_json_get_i64(const ZeusJsonVal *obj, const char *key, int64_t def) {
    const ZeusJsonVal *v = zeus_json_obj_get(obj, key);
    if (v != NULL && v->kind == ZEUS_JSON_NUM) { return v->num.ival; }
    return def;
}

bool zeus_json_get_bool(const ZeusJsonVal *obj, const char *key, bool def) {
    const ZeusJsonVal *v = zeus_json_obj_get(obj, key);
    if (v != NULL && v->kind == ZEUS_JSON_BOOL) { return v->bval; }
    return def;
}

size_t zeus_json_arr_len(const ZeusJsonVal *arr) {
    if (arr == NULL || arr->kind != ZEUS_JSON_ARRAY) { return 0u; }
    return arr->arr.count;
}

const ZeusJsonVal *zeus_json_arr_get(const ZeusJsonVal *arr, size_t idx) {
    if (arr == NULL || arr->kind != ZEUS_JSON_ARRAY || idx >= arr->arr.count) { return NULL; }
    const ZeusJsonElem *e = arr->arr.head;
    for (size_t i = 0u; i < idx && e != NULL; i++) { e = e->next; }
    return e != NULL ? e->val : NULL;
}

bool zeus_json_buf_strn(ZeusBuf *b, const char *s, size_t len) {
    if (!zeus_buf_push_u8(b, '"')) { return false; }
    if (s != NULL) {
        for (size_t i = 0u; i < len; i++) {
            unsigned char c = (unsigned char)s[i];
            if (c == '"') { if (!zeus_buf_push_str(b, "\\\"")) { return false; } }
            else if (c == '\\') { if (!zeus_buf_push_str(b, "\\\\")) { return false; } }
            else if (c == '\b') { if (!zeus_buf_push_str(b, "\\b")) { return false; } }
            else if (c == '\f') { if (!zeus_buf_push_str(b, "\\f")) { return false; } }
            else if (c == '\n') { if (!zeus_buf_push_str(b, "\\n")) { return false; } }
            else if (c == '\r') { if (!zeus_buf_push_str(b, "\\r")) { return false; } }
            else if (c == '\t') { if (!zeus_buf_push_str(b, "\\t")) { return false; } }
            else if (c < 0x20u) {
                char hex[8];
                (void)snprintf(hex, sizeof(hex), "\\u%04x", (unsigned)c);
                if (!zeus_buf_push_str(b, hex)) { return false; }
            } else {
                if (!zeus_buf_push_u8(b, c)) { return false; }
            }
        }
    }
    return zeus_buf_push_u8(b, '"');
}

bool zeus_json_buf_str(ZeusBuf *b, const char *s) {
    return zeus_json_buf_strn(b, s != NULL ? s : "", s != NULL ? strlen(s) : 0u);
}

bool zeus_json_buf_i64(ZeusBuf *b, int64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
    return n > 0 && zeus_buf_push_bytes(b, tmp, (size_t)n);
}

bool zeus_json_buf_u64(ZeusBuf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    return n > 0 && zeus_buf_push_bytes(b, tmp, (size_t)n);
}

bool zeus_json_buf_bool(ZeusBuf *b, bool v) {
    return zeus_buf_push_str(b, v ? "true" : "false");
}

bool zeus_json_buf_key(ZeusBuf *b, const char *key) {
    return zeus_json_buf_str(b, key) && zeus_buf_push_u8(b, ':');
}

bool zeus_json_buf_val(ZeusBuf *b, const ZeusJsonVal *v) {
    if (v == NULL || v->kind == ZEUS_JSON_NULL) {
        return zeus_buf_push_str(b, "null");
    }
    switch (v->kind) {
        case ZEUS_JSON_BOOL:
            return zeus_json_buf_bool(b, v->bval);
        case ZEUS_JSON_NUM:
            if (v->num.is_int) { return zeus_json_buf_i64(b, v->num.ival); }
            if (!isfinite(v->num.fval)) { return zeus_buf_push_str(b, "null"); }
            {
                char tmp[64];
                int n = snprintf(tmp, sizeof(tmp), "%.17g", v->num.fval);
                return n > 0 && zeus_buf_push_bytes(b, tmp, (size_t)n);
            }
        case ZEUS_JSON_STR:
            return zeus_json_buf_strn(b, v->str.ptr, v->str.len);
        case ZEUS_JSON_ARRAY:
            if (!zeus_buf_push_u8(b, '[')) { return false; }
            for (const ZeusJsonElem *e = v->arr.head; e != NULL; e = e->next) {
                if (e != v->arr.head && !zeus_buf_push_u8(b, ',')) { return false; }
                if (!zeus_json_buf_val(b, e->val)) { return false; }
            }
            return zeus_buf_push_u8(b, ']');
        case ZEUS_JSON_OBJECT:
            if (!zeus_buf_push_u8(b, '{')) { return false; }
            for (const ZeusJsonKV *kv = v->obj.head; kv != NULL; kv = kv->next) {
                if (kv != v->obj.head && !zeus_buf_push_u8(b, ',')) { return false; }
                if (!zeus_json_buf_strn(b, kv->key, kv->key_len) ||
                    !zeus_buf_push_u8(b, ':') ||
                    !zeus_json_buf_val(b, kv->val)) {
                    return false;
                }
            }
            return zeus_buf_push_u8(b, '}');
        default:
            return zeus_buf_push_str(b, "null");
    }
}

void zeus_jsonrpc_init_stdio(void) {
#if defined(_WIN32)
    (void)_setmode(_fileno(stdin), _O_BINARY);
    (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
}

static bool ascii_strncaseeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

bool zeus_jsonrpc_read_message(FILE *in, ZeusBuf *out_body) {
    if (in == NULL || out_body == NULL) { return false; }
    zeus_buf_clear(out_body);

    size_t content_len = 0u;
    bool have_len = false;
    char line[1024];
    uint32_t hdr_count = 0u;

    for (;;) {
        size_t pos = 0u;
        size_t raw_len = 0u;
        bool saw_cr = false;
        int ch = 0;
        while ((ch = fgetc(in)) != EOF) {
            if (ch == '\n') { break; }
            if (saw_cr) {
                /* Mid-line \r not immediately followed by \n is invalid framing */
                return false;
            }
            if (ch == '\r') {
                saw_cr = true;
                continue;
            }
            raw_len++;
            if (raw_len > ZEUS_JSONRPC_MAX_HDR_LINE) {
                return false;
            }
            if (pos + 1u < sizeof(line)) {
                line[pos++] = (char)ch;
            }
        }
        if (ch == EOF && pos == 0u && !saw_cr) {
            return false;
        }
        if (ch != '\n') {
            return false;
        }
        line[pos] = '\0';
        if (pos == 0u) {
            if (have_len) { break; }
            if (++hdr_count > ZEUS_JSONRPC_MAX_HEADERS) { return false; }
            continue;
        }
        if (++hdr_count > ZEUS_JSONRPC_MAX_HEADERS) { return false; }
        if (pos >= 15u && ascii_strncaseeq(line, "Content-Length:", 15u)) {
            if (raw_len >= sizeof(line)) { return false; }
            const char *p = line + 15u;
            while (*p == ' ' || *p == '\t') { p++; }
            if (!isdigit((unsigned char)*p)) { return false; }
            errno = 0;
            char *endp = NULL;
            unsigned long long v = strtoull(p, &endp, 10);
            if (errno == ERANGE || endp == p || v > (unsigned long long)ZEUS_JSONRPC_MAX_MSG) {
                return false;
            }
            while (*endp == ' ' || *endp == '\t') { endp++; }
            if (*endp != '\0') { return false; }
            if (have_len && content_len != (size_t)v) { return false; }
            content_len = (size_t)v;
            have_len = true;
        }
    }

    if (!have_len) { return false; }
    if (!zeus_buf_reserve(out_body, content_len + 1u)) { return false; }
    size_t got = 0u;
    while (got < content_len) {
        size_t nr = fread(out_body->data + got, 1u, content_len - got, in);
        if (nr == 0u) { return false; }
        got += nr;
    }
    out_body->len = content_len;
    out_body->data[content_len] = '\0';
    return true;
}

bool zeus_jsonrpc_write_message(FILE *out, const char *json, size_t len) {
    if (out == NULL || json == NULL) { return false; }
    if (fprintf(out, "Content-Length: %zu\r\n\r\n", len) < 0) { return false; }
    if (len > 0u && fwrite(json, 1u, len, out) != len) { return false; }
    return fflush(out) == 0;
}
