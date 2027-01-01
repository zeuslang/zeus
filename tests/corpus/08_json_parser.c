#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    J_NULL,
    J_BOOL,
    J_NUM,
    J_STR,
    J_ARR,
    J_OBJ
} JKind;

typedef struct JVal JVal;
typedef struct JField {
    char *key;
    JVal *val;
} JField;

struct JVal {
    JKind kind;
    union {
        bool b;
        double num;
        char *str;
        struct { JVal **items; size_t len; size_t cap; } arr;
        struct { JField *fields; size_t len; size_t cap; } obj;
    } u;
};

typedef struct {
    const char *s;
    size_t pos;
    int errors;
} JParser;

static void skip_ws(JParser *p) {
    while (p->s[p->pos] == ' ' || p->s[p->pos] == '\t' ||
           p->s[p->pos] == '\n' || p->s[p->pos] == '\r') {
        p->pos++;
    }
}

static JVal *jnew(JKind kind) {
    JVal *v = (JVal *)calloc(1u, sizeof(JVal));
    v->kind = kind;
    return v;
}

static char *parse_str_raw(JParser *p) {
    if (p->s[p->pos] != '"') { p->errors++; return NULL; }
    p->pos++;
    size_t cap = 32u, len = 0u;
    char *out = (char *)malloc(cap);
    while (p->s[p->pos] != '\0' && p->s[p->pos] != '"') {
        char c = p->s[p->pos++];
        if (c == '\\') {
            char e = p->s[p->pos++];
            switch (e) {
                case 'n': c = '\n'; break;
                case 't': c = '\t'; break;
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                default: c = e; break;
            }
        }
        if (len + 2u > cap) {
            cap *= 2u;
            out = (char *)realloc(out, cap);
        }
        out[len++] = c;
    }
    if (p->s[p->pos] == '"') { p->pos++; } else { p->errors++; }
    out[len] = '\0';
    return out;
}

static JVal *parse_value(JParser *p);

static JVal *parse_array(JParser *p) {
    JVal *v = jnew(J_ARR);
    p->pos++; /* '[' */
    skip_ws(p);
    if (p->s[p->pos] == ']') { p->pos++; return v; }
    for (;;) {
        skip_ws(p);
        JVal *elem = parse_value(p);
        if (v->u.arr.len >= v->u.arr.cap) {
            v->u.arr.cap = v->u.arr.cap ? v->u.arr.cap * 2u : 4u;
            v->u.arr.items = (JVal **)realloc(v->u.arr.items, v->u.arr.cap * sizeof(JVal *));
        }
        v->u.arr.items[v->u.arr.len++] = elem;
        skip_ws(p);
        if (p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->s[p->pos] == ']') { p->pos++; break; }
        p->errors++;
        break;
    }
    return v;
}

static JVal *parse_object(JParser *p) {
    JVal *v = jnew(J_OBJ);
    p->pos++; /* '{' */
    skip_ws(p);
    if (p->s[p->pos] == '}') { p->pos++; return v; }
    for (;;) {
        skip_ws(p);
        char *key = parse_str_raw(p);
        skip_ws(p);
        if (p->s[p->pos] == ':') { p->pos++; } else { p->errors++; }
        skip_ws(p);
        JVal *val = parse_value(p);
        if (v->u.obj.len >= v->u.obj.cap) {
            v->u.obj.cap = v->u.obj.cap ? v->u.obj.cap * 2u : 4u;
            v->u.obj.fields = (JField *)realloc(v->u.obj.fields, v->u.obj.cap * sizeof(JField));
        }
        v->u.obj.fields[v->u.obj.len].key = key;
        v->u.obj.fields[v->u.obj.len].val = val;
        v->u.obj.len++;
        skip_ws(p);
        if (p->s[p->pos] == ',') { p->pos++; continue; }
        if (p->s[p->pos] == '}') { p->pos++; break; }
        p->errors++;
        break;
    }
    return v;
}

static JVal *parse_value(JParser *p) {
    skip_ws(p);
    char c = p->s[p->pos];
    if (c == '{') { return parse_object(p); }
    if (c == '[') { return parse_array(p); }
    if (c == '"') {
        JVal *v = jnew(J_STR);
        v->u.str = parse_str_raw(p);
        return v;
    }
    if (strncmp(p->s + p->pos, "true", 4u) == 0) {
        p->pos += 4u;
        JVal *v = jnew(J_BOOL);
        v->u.b = true;
        return v;
    }
    if (strncmp(p->s + p->pos, "false", 5u) == 0) {
        p->pos += 5u;
        JVal *v = jnew(J_BOOL);
        v->u.b = false;
        return v;
    }
    if (strncmp(p->s + p->pos, "null", 4u) == 0) {
        p->pos += 4u;
        return jnew(J_NULL);
    }
    char *endp = NULL;
    double d = strtod(p->s + p->pos, &endp);
    if (endp == p->s + p->pos) {
        p->errors++;
        return jnew(J_NULL);
    }
    p->pos = (size_t)(endp - p->s);
    JVal *v = jnew(J_NUM);
    v->u.num = d;
    return v;
}

static double sum_numbers(const JVal *v) {
    if (!v) { return 0.0; }
    switch (v->kind) {
        case J_NUM: return v->u.num;
        case J_ARR: {
            double s = 0.0;
            for (size_t i = 0u; i < v->u.arr.len; i++) {
                s += sum_numbers(v->u.arr.items[i]);
            }
            return s;
        }
        case J_OBJ: {
            double s = 0.0;
            for (size_t i = 0u; i < v->u.obj.len; i++) {
                s += sum_numbers(v->u.obj.fields[i].val);
            }
            return s;
        }
        default: return 0.0;
    }
}

static void dump_json(const JVal *v) {
    switch (v->kind) {
        case J_NULL: printf("null"); break;
        case J_BOOL: printf("%s", v->u.b ? "true" : "false"); break;
        case J_NUM:  printf("%.2f", v->u.num); break;
        case J_STR:  printf("\"%s\"", v->u.str); break;
        case J_ARR:
            printf("[");
            for (size_t i = 0u; i < v->u.arr.len; i++) {
                if (i) { printf(","); }
                dump_json(v->u.arr.items[i]);
            }
            printf("]");
            break;
        case J_OBJ:
            printf("{");
            for (size_t i = 0u; i < v->u.obj.len; i++) {
                if (i) { printf(","); }
                printf("\"%s\":", v->u.obj.fields[i].key);
                dump_json(v->u.obj.fields[i].val);
            }
            printf("}");
            break;
    }
}

static void free_json(JVal *v) {
    if (!v) { return; }
    if (v->kind == J_STR) { free(v->u.str); }
    else if (v->kind == J_ARR) {
        for (size_t i = 0u; i < v->u.arr.len; i++) { free_json(v->u.arr.items[i]); }
        free(v->u.arr.items);
    } else if (v->kind == J_OBJ) {
        for (size_t i = 0u; i < v->u.obj.len; i++) {
            free(v->u.obj.fields[i].key);
            free_json(v->u.obj.fields[i].val);
        }
        free(v->u.obj.fields);
    }
    free(v);
}

int main(void) {
    const char *doc =
        "{\n"
        "  \"compiler\": \"ZEUS\",\n"
        "  \"version\": 1.5,\n"
        "  \"fast\": true,\n"
        "  \"empty\": null,\n"
        "  \"targets\": [\"arm64\", \"x86_64\", \"wasm32\"],\n"
        "  \"scores\": [10, 20.5, -3.25, {\"bonus\": 100.75, \"nested\": [1, 2, 3]}],\n"
        "  \"escaped\": \"hello\\t\\\"world\\\"\\\\ok\"\n"
        "}";
    JParser p = {doc, 0u, 0};
    JVal *root = parse_value(&p);
    printf("errors=%d sum=%.2f\n", p.errors, sum_numbers(root));
    dump_json(root);
    printf("\n");
    free_json(root);
    return p.errors;
}
