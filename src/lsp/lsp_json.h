#ifndef ZEUS_LSP_JSON_H
#define ZEUS_LSP_JSON_H

#include "core/arena.h"
#include "core/buf.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum ZeusJsonKind {
    ZEUS_JSON_NULL = 0,
    ZEUS_JSON_BOOL,
    ZEUS_JSON_NUM,
    ZEUS_JSON_STR,
    ZEUS_JSON_ARRAY,
    ZEUS_JSON_OBJECT
} ZeusJsonKind;

typedef struct ZeusJsonVal ZeusJsonVal;

typedef struct ZeusJsonKV {
    const char *key;
    size_t key_len;
    ZeusJsonVal *val;
    struct ZeusJsonKV *next;
} ZeusJsonKV;

typedef struct ZeusJsonElem {
    ZeusJsonVal *val;
    struct ZeusJsonElem *next;
} ZeusJsonElem;

struct ZeusJsonVal {
    ZeusJsonKind kind;
    union {
        bool bval;
        struct {
            double fval;
            int64_t ival;
            bool is_int;
        } num;
        struct {
            const char *ptr;
            size_t len;
        } str;
        struct {
            ZeusJsonElem *head;
            ZeusJsonElem *tail;
            size_t count;
        } arr;
        struct {
            ZeusJsonKV *head;
            ZeusJsonKV *tail;
            size_t count;
        } obj;
    };
};

/* Parse JSON text into arena-backed DOM (max nesting depth 128) */
bool zeus_json_parse(ZeusArena *arena, const char *src, size_t len, ZeusJsonVal **out_val);

/* Accessor helpers */
const ZeusJsonVal *zeus_json_obj_get(const ZeusJsonVal *obj, const char *key);
const char *zeus_json_get_str(const ZeusJsonVal *obj, const char *key);
int64_t zeus_json_get_i64(const ZeusJsonVal *obj, const char *key, int64_t def);
bool zeus_json_get_bool(const ZeusJsonVal *obj, const char *key, bool def);
size_t zeus_json_arr_len(const ZeusJsonVal *arr);
const ZeusJsonVal *zeus_json_arr_get(const ZeusJsonVal *arr, size_t idx);

/* JSON serialization helpers into ZeusBuf */
bool zeus_json_buf_strn(ZeusBuf *b, const char *s, size_t len);
bool zeus_json_buf_str(ZeusBuf *b, const char *s);
bool zeus_json_buf_i64(ZeusBuf *b, int64_t v);
bool zeus_json_buf_u64(ZeusBuf *b, uint64_t v);
bool zeus_json_buf_bool(ZeusBuf *b, bool v);
bool zeus_json_buf_val(ZeusBuf *b, const ZeusJsonVal *v);
bool zeus_json_buf_key(ZeusBuf *b, const char *key);

/* Content-Length framed stdio JSON-RPC / DAP transport */
void zeus_jsonrpc_init_stdio(void);
bool zeus_jsonrpc_read_message(FILE *in, ZeusBuf *out_body);
bool zeus_jsonrpc_write_message(FILE *out, const char *json, size_t len);

#endif /* ZEUS_LSP_JSON_H */
