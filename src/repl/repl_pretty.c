#include "repl/repl_internal.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ANSI color escapes (emitted only when color == true) */
#define C_RESET   "\x1b[0m"
#define C_DIM     "\x1b[2m"
#define C_BOLD    "\x1b[1m"
#define C_RED     "\x1b[31m"
#define C_GREEN   "\x1b[32m"
#define C_YELLOW  "\x1b[33m"
#define C_BLUE    "\x1b[34m"
#define C_MAGENTA "\x1b[35m"
#define C_CYAN    "\x1b[36m"

static void col_push(ZeusBuf *out, bool color, const char *ansi) {
    if (color) { (void)zeus_buf_push_str(out, ansi); }
}

/* ---- C11 Type & Declarator Formatter (Recursive Inside-Out) ---- */

static void format_decl_rec(const ZeusType *ty, const char *inner, bool strip_qual,
                            bool safec_nullable_ptr, ZeusBuf *out) {
    if (ty == NULL) {
        (void)zeus_buf_push_str(out, "void");
        if (inner != NULL && inner[0] != '\0') {
            (void)zeus_buf_push_u8(out, ' ');
            (void)zeus_buf_push_str(out, inner);
        }
        return;
    }

    if (ty->kind == TY_PTR) {
        ZeusBuf sub;
        zeus_buf_init(&sub);
        bool need_parens = (ty->base != NULL &&
                            (ty->base->kind == TY_ARRAY || ty->base->kind == TY_FUNC));
        if (need_parens) { (void)zeus_buf_push_u8(&sub, '('); }
        (void)zeus_buf_push_u8(&sub, '*');
        if (!strip_qual && ty->is_const) { (void)zeus_buf_push_str(&sub, "const "); }
        if (!strip_qual && ty->is_volatile) { (void)zeus_buf_push_str(&sub, "volatile "); }
        if (!strip_qual && ty->is_restrict) { (void)zeus_buf_push_str(&sub, "restrict "); }
        if (safec_nullable_ptr) { (void)zeus_buf_push_str(&sub, "_Nullable "); }
        if (inner != NULL && inner[0] != '\0') { (void)zeus_buf_push_str(&sub, inner); }
        if (need_parens) { (void)zeus_buf_push_u8(&sub, ')'); }
        char *sub_s = zeus_repl_buf_detach(&sub);
        format_decl_rec(ty->base, sub_s, false, false, out);
        free(sub_s);
        return;
    }

    if (ty->kind == TY_VECTOR) {
        if (!strip_qual) {
            if (ty->is_const) { (void)zeus_buf_push_str(out, "const "); }
            if (ty->is_volatile) { (void)zeus_buf_push_str(out, "volatile "); }
        }
        format_decl_rec(ty->base, "", true, false, out);
        zeus_repl_buf_appendf(out, " __attribute__((ext_vector_type(%llu)))",
                              (unsigned long long)ty->array_len);
        if (inner != NULL && inner[0] != '\0') {
            (void)zeus_buf_push_u8(out, ' ');
            (void)zeus_buf_push_str(out, inner);
        }
        return;
    }

    if (ty->kind == TY_ARRAY) {
        ZeusBuf sub;
        zeus_buf_init(&sub);
        if (inner != NULL && inner[0] != '\0') { (void)zeus_buf_push_str(&sub, inner); }
        if (ty->is_incomplete) {
            (void)zeus_buf_push_str(&sub, "[]");
        } else {
            zeus_repl_buf_appendf(&sub, "[%llu]", (unsigned long long)ty->array_len);
        }
        char *sub_s = zeus_repl_buf_detach(&sub);
        format_decl_rec(ty->base, sub_s, strip_qual, false, out);
        free(sub_s);
        return;
    }

    if (ty->kind == TY_FUNC) {
        ZeusBuf sub;
        zeus_buf_init(&sub);
        if (inner != NULL && inner[0] != '\0') { (void)zeus_buf_push_str(&sub, inner); }
        (void)zeus_buf_push_u8(&sub, '(');
        if (ty->param_count == 0u) {
            (void)zeus_buf_push_str(&sub, ty->is_unspecified_params ? "" : "void");
        } else {
            for (uint32_t i = 0u; i < ty->param_count; i++) {
                if (i > 0u) { (void)zeus_buf_push_str(&sub, ", "); }
                zeus_repl_format_type_name(&sub, ty->param_types[i]);
            }
            if (ty->is_variadic) { (void)zeus_buf_push_str(&sub, ", ..."); }
        }
        (void)zeus_buf_push_u8(&sub, ')');
        char *sub_s = zeus_repl_buf_detach(&sub);
        format_decl_rec(ty->ret, sub_s, false, false, out);
        free(sub_s);
        return;
    }

    /* Base / tag type specifiers */
    if (!strip_qual) {
        if (ty->is_const) { (void)zeus_buf_push_str(out, "const "); }
        if (ty->is_volatile) { (void)zeus_buf_push_str(out, "volatile "); }
    }
    switch (ty->kind) {
        case TY_VOID:    (void)zeus_buf_push_str(out, "void"); break;
        case TY_BOOL:    (void)zeus_buf_push_str(out, "bool"); break;
        case TY_CHAR:    (void)zeus_buf_push_str(out, "char"); break;
        case TY_SCHAR:   (void)zeus_buf_push_str(out, "signed char"); break;
        case TY_UCHAR:   (void)zeus_buf_push_str(out, "unsigned char"); break;
        case TY_SHORT:   (void)zeus_buf_push_str(out, "short"); break;
        case TY_USHORT:  (void)zeus_buf_push_str(out, "unsigned short"); break;
        case TY_INT:     (void)zeus_buf_push_str(out, "int"); break;
        case TY_UINT:    (void)zeus_buf_push_str(out, "unsigned int"); break;
        case TY_LONG:    (void)zeus_buf_push_str(out, "long"); break;
        case TY_ULONG:   (void)zeus_buf_push_str(out, "unsigned long"); break;
        case TY_LLONG:   (void)zeus_buf_push_str(out, "long long"); break;
        case TY_ULLONG:  (void)zeus_buf_push_str(out, "unsigned long long"); break;
        case TY_INT128:  (void)zeus_buf_push_str(out, "__int128"); break;
        case TY_UINT128: (void)zeus_buf_push_str(out, "unsigned __int128"); break;
        case TY_F16:     (void)zeus_buf_push_str(out, "_Float16"); break;
        case TY_FLOAT:   (void)zeus_buf_push_str(out, "float"); break;
        case TY_DOUBLE:  (void)zeus_buf_push_str(out, "double"); break;
        case TY_LDOUBLE: (void)zeus_buf_push_str(out, "long double"); break;
        case TY_STRUCT:
            (void)zeus_buf_push_str(out, "struct");
            if (ty->tag.len > 0u) {
                (void)zeus_buf_push_u8(out, ' ');
                (void)zeus_buf_push_bytes(out, ty->tag.ptr, ty->tag.len);
            }
            break;
        case TY_UNION:
            (void)zeus_buf_push_str(out, "union");
            if (ty->tag.len > 0u) {
                (void)zeus_buf_push_u8(out, ' ');
                (void)zeus_buf_push_bytes(out, ty->tag.ptr, ty->tag.len);
            }
            break;
        case TY_ENUM:
            (void)zeus_buf_push_str(out, "enum");
            if (ty->tag.len > 0u) {
                (void)zeus_buf_push_u8(out, ' ');
                (void)zeus_buf_push_bytes(out, ty->tag.ptr, ty->tag.len);
            } else {
                (void)zeus_buf_push_str(out, " <anon>");
            }
            break;
        default:
            (void)zeus_buf_push_str(out, "int");
            break;
    }

    if (inner != NULL && inner[0] != '\0') {
        if (inner[0] != '*' && inner[0] != '(' && inner[0] != '[') {
            (void)zeus_buf_push_u8(out, ' ');
        } else if (inner[0] == '*' || inner[0] == '(') {
            (void)zeus_buf_push_u8(out, ' ');
        }
        (void)zeus_buf_push_str(out, inner);
    }
}

void zeus_repl_format_type_decl(ZeusBuf *out, const ZeusType *ty, const char *var_name,
                               bool strip_top_qual, bool safec_nullable_ptr) {
    format_decl_rec(ty, var_name, strip_top_qual, safec_nullable_ptr, out);
}

void zeus_repl_format_type_name(ZeusBuf *out, const ZeusType *ty) {
    format_decl_rec(ty, NULL, false, false, out);
}

/* ---- 128-bit Decimal Formatting (Pure ISO C11, Zero __int128 Host Dependency) ---- */

static void format_u128_dec(uint64_t lo, uint64_t hi, ZeusBuf *out) {
    if (hi == 0u) {
        zeus_repl_buf_appendf(out, "%llu", (unsigned long long)lo);
        return;
    }
    char digits[48];
    size_t nd = 0u;
    uint64_t a = hi;
    uint64_t b = lo;
    while (a != 0u || b != 0u) {
        /* Divide (a:b) by 10 using 32-bit limbs */
        uint32_t w[4];
        w[0] = (uint32_t)(a >> 32);
        w[1] = (uint32_t)(a & 0xffffffffu);
        w[2] = (uint32_t)(b >> 32);
        w[3] = (uint32_t)(b & 0xffffffffu);
        uint64_t rem = 0u;
        for (size_t i = 0u; i < 4u; i++) {
            uint64_t cur = (rem << 32) | w[i];
            w[i] = (uint32_t)(cur / 10u);
            rem = cur % 10u;
        }
        digits[nd++] = (char)('0' + rem);
        a = ((uint64_t)w[0] << 32) | w[1];
        b = ((uint64_t)w[2] << 32) | w[3];
    }
    while (nd > 0u) { (void)zeus_buf_push_u8(out, (uint8_t)digits[--nd]); }
}

static void format_i128_dec(uint64_t lo, uint64_t hi, ZeusBuf *out) {
    if ((hi & (1ULL << 63)) != 0u) {
        (void)zeus_buf_push_u8(out, '-');
        uint64_t nlo = ~lo + 1u;
        uint64_t nhi = ~hi + (nlo == 0u ? 1u : 0u);
        format_u128_dec(nlo, nhi, out);
    } else {
        format_u128_dec(lo, hi, out);
    }
}

/* ---- Escaped String & Optional JSON Colorizer ---- */

static void push_escaped_char(ZeusBuf *out, unsigned char c, bool in_str) {
    switch (c) {
        case '\n': (void)zeus_buf_push_str(out, "\\n"); break;
        case '\r': (void)zeus_buf_push_str(out, "\\r"); break;
        case '\t': (void)zeus_buf_push_str(out, "\\t"); break;
        case '\0': (void)zeus_buf_push_str(out, "\\0"); break;
        case '\\': (void)zeus_buf_push_str(out, "\\\\"); break;
        case '"':  (void)zeus_buf_push_str(out, in_str ? "\\\"" : "\""); break;
        case '\'': (void)zeus_buf_push_str(out, in_str ? "'" : "\\'"); break;
        default:
            if (c >= 0x20u && c < 0x7fu) {
                (void)zeus_buf_push_u8(out, c);
            } else {
                zeus_repl_buf_appendf(out, "\\x%02x", (unsigned)c);
            }
            break;
    }
}

static bool looks_like_json(const char *s, size_t len) {
    if (len < 2u) { return false; }
    size_t a = 0u, b = len;
    while (a < b && isspace((unsigned char)s[a])) { a++; }
    while (b > a && isspace((unsigned char)s[b - 1u])) { b--; }
    if (b - a < 2u) { return false; }
    return (s[a] == '{' && s[b - 1u] == '}') || (s[a] == '[' && s[b - 1u] == ']');
}

static void pretty_json_string(const char *s, size_t len, bool color, ZeusBuf *out) {
    col_push(out, color, C_DIM);
    (void)zeus_buf_push_u8(out, '"');
    col_push(out, color, C_RESET);
    size_t lim = len > 512u ? 512u : len;
    for (size_t i = 0u; i < lim; i++) {
        char c = s[i];
        if (c == '"') {
            /* Check whether this string is followed by ':' (JSON key) */
            size_t j = i + 1u;
            while (j < lim && s[j] != '"') {
                if (s[j] == '\\' && j + 1u < lim) { j++; }
                j++;
            }
            size_t k = (j < lim) ? (j + 1u) : lim;
            while (k < lim && isspace((unsigned char)s[k])) { k++; }
            bool is_key = (k < lim && s[k] == ':');
            col_push(out, color, is_key ? C_CYAN : C_GREEN);
            size_t end = (j < lim) ? (j + 1u) : lim;
            (void)zeus_buf_push_bytes(out, s + i, end - i);
            col_push(out, color, C_RESET);
            i = end - 1u;
        } else if (isdigit((unsigned char)c) ||
                   (c == '-' && i + 1u < lim && isdigit((unsigned char)s[i + 1u]))) {
            size_t j = i + 1u;
            while (j < lim && (isdigit((unsigned char)s[j]) || s[j] == '.' ||
                               s[j] == 'e' || s[j] == 'E' || s[j] == '+' || s[j] == '-')) {
                j++;
            }
            col_push(out, color, C_YELLOW);
            (void)zeus_buf_push_bytes(out, s + i, j - i);
            col_push(out, color, C_RESET);
            i = j - 1u;
        } else if ((i + 4u <= lim && strncmp(s + i, "true", 4u) == 0) ||
                   (i + 4u <= lim && strncmp(s + i, "null", 4u) == 0)) {
            col_push(out, color, C_MAGENTA);
            (void)zeus_buf_push_bytes(out, s + i, 4u);
            col_push(out, color, C_RESET);
            i += 3u;
        } else if (i + 5u <= lim && strncmp(s + i, "false", 5u) == 0) {
            col_push(out, color, C_MAGENTA);
            (void)zeus_buf_push_bytes(out, s + i, 5u);
            col_push(out, color, C_RESET);
            i += 4u;
        } else {
            push_escaped_char(out, (unsigned char)c, false);
        }
    }
    if (len > lim) { (void)zeus_buf_push_str(out, "..."); }
    col_push(out, color, C_DIM);
    (void)zeus_buf_push_u8(out, '"');
    col_push(out, color, C_RESET);
}

static void pretty_cstr(const char *s, size_t len, bool color, ZeusBuf *out) {
    if (color && looks_like_json(s, len)) {
        pretty_json_string(s, len, color, out);
        return;
    }
    col_push(out, color, C_GREEN);
    (void)zeus_buf_push_u8(out, '"');
    size_t lim = len > 256u ? 256u : len;
    for (size_t i = 0u; i < lim; i++) {
        push_escaped_char(out, (unsigned char)s[i], true);
    }
    if (len > lim) { (void)zeus_buf_push_str(out, "..."); }
    (void)zeus_buf_push_u8(out, '"');
    col_push(out, color, C_RESET);
}

/* ---- Recursive Value Pretty-Printer ---- */

static void pretty_indent(ZeusBuf *out, uint32_t indent) {
    for (uint32_t i = 0u; i < indent; i++) { (void)zeus_buf_push_str(out, "  "); }
}

static void pretty_rec(const ZeusRepl *r, const ZeusContext *ctx, const ZeusType *ty,
                       const uint8_t *data, size_t data_size, bool color, bool is_interp,
                       uint32_t depth, uint32_t indent, ZeusBuf *out) {
    if (ty == NULL || data == NULL) {
        (void)zeus_buf_push_str(out, "<null>");
        return;
    }
    if (depth > 4u) {
        col_push(out, color, C_DIM);
        (void)zeus_buf_push_str(out, "{...}");
        col_push(out, color, C_RESET);
        return;
    }

    switch (ty->kind) {
        case TY_VOID:
            col_push(out, color, C_DIM);
            (void)zeus_buf_push_str(out, "(void)");
            col_push(out, color, C_RESET);
            return;

        case TY_BOOL: {
            bool b = (data_size >= 1u && data[0] != 0u);
            col_push(out, color, C_MAGENTA);
            (void)zeus_buf_push_str(out, b ? "true" : "false");
            col_push(out, color, C_RESET);
            return;
        }

        case TY_CHAR:
        case TY_SCHAR:
        case TY_UCHAR: {
            unsigned char u = data_size >= 1u ? data[0] : 0u;
            int iv = (ty->kind == TY_UCHAR || ty->is_unsigned) ? (int)u : (int)(signed char)u;
            col_push(out, color, C_GREEN);
            (void)zeus_buf_push_u8(out, '\'');
            push_escaped_char(out, u, false);
            (void)zeus_buf_push_u8(out, '\'');
            col_push(out, color, C_RESET);
            col_push(out, color, C_DIM);
            zeus_repl_buf_appendf(out, " (%d)", iv);
            col_push(out, color, C_RESET);
            return;
        }

        case TY_SHORT:
        case TY_INT:
        case TY_LONG:
        case TY_LLONG:
        case TY_ENUM: {
            int64_t v = 0;
            if (ty->size == 2u && data_size >= 2u) {
                int16_t t; memcpy(&t, data, 2u); v = t;
            } else if (ty->size == 4u && data_size >= 4u) {
                int32_t t; memcpy(&t, data, 4u); v = t;
            } else if (ty->size >= 8u && data_size >= 8u) {
                memcpy(&v, data, 8u);
            }
            col_push(out, color, C_YELLOW);
            zeus_repl_buf_appendf(out, "%lld", (long long)v);
            col_push(out, color, C_RESET);
            return;
        }

        case TY_USHORT:
        case TY_UINT:
        case TY_ULONG:
        case TY_ULLONG: {
            uint64_t v = 0u;
            if (ty->size == 2u && data_size >= 2u) {
                uint16_t t; memcpy(&t, data, 2u); v = t;
            } else if (ty->size == 4u && data_size >= 4u) {
                uint32_t t; memcpy(&t, data, 4u); v = t;
            } else if (ty->size >= 8u && data_size >= 8u) {
                memcpy(&v, data, 8u);
            }
            col_push(out, color, C_YELLOW);
            zeus_repl_buf_appendf(out, "%llu", (unsigned long long)v);
            col_push(out, color, C_RESET);
            return;
        }

        case TY_INT128:
        case TY_UINT128: {
            uint64_t lo = 0u, hi = 0u;
            if (data_size >= 16u) {
                memcpy(&lo, data, 8u);
                memcpy(&hi, data + 8u, 8u);
            }
            col_push(out, color, C_YELLOW);
            if (ty->kind == TY_INT128) { format_i128_dec(lo, hi, out); }
            else { format_u128_dec(lo, hi, out); }
            col_push(out, color, C_RESET);
            return;
        }

        case TY_F16: {
            float f = 0.0f;
            if (data_size >= 2u) { f = zeus_f16_bits_to_f32(zeus_read_le16(data)); }
            col_push(out, color, C_YELLOW);
            if (isnan((double)f)) { (void)zeus_buf_push_str(out, "NaN"); }
            else if (isinf((double)f)) { (void)zeus_buf_push_str(out, f < 0.0f ? "-Inf" : "Inf"); }
            else { zeus_repl_buf_appendf(out, "%.5g", (double)f); }
            col_push(out, color, C_RESET);
            return;
        }

        case TY_FLOAT: {
            float f = 0.0f;
            if (data_size >= sizeof(f)) { memcpy(&f, data, sizeof(f)); }
            col_push(out, color, C_YELLOW);
            if (isnan((double)f)) { (void)zeus_buf_push_str(out, "NaN"); }
            else if (isinf((double)f)) { (void)zeus_buf_push_str(out, f < 0.0f ? "-Inf" : "Inf"); }
            else { zeus_repl_buf_appendf(out, "%.9g", (double)f); }
            col_push(out, color, C_RESET);
            return;
        }

        case TY_DOUBLE:
        case TY_LDOUBLE: {
            double d = 0.0;
            if (data_size >= sizeof(d)) { memcpy(&d, data, sizeof(d)); }
            col_push(out, color, C_YELLOW);
            if (isnan(d)) { (void)zeus_buf_push_str(out, "NaN"); }
            else if (isinf(d)) { (void)zeus_buf_push_str(out, d < 0.0 ? "-Inf" : "Inf"); }
            else { zeus_repl_buf_appendf(out, "%.15g", d); }
            col_push(out, color, C_RESET);
            return;
        }

        case TY_NULLPTR:
            col_push(out, color, C_MAGENTA);
            (void)zeus_buf_push_str(out, "nullptr");
            col_push(out, color, C_RESET);
            return;

        case TY_PTR: {
            void *p = NULL;
            if (data_size >= sizeof(p)) { memcpy(&p, data, sizeof(p)); }
            if (p == NULL) {
                col_push(out, color, C_MAGENTA);
                (void)zeus_buf_push_str(out, "NULL");
                col_push(out, color, C_RESET);
                return;
            }
            if (ty->base != NULL &&
                (ty->base->kind == TY_CHAR || ty->base->kind == TY_SCHAR || ty->base->kind == TY_UCHAR)) {
                const char *cs = NULL;
                size_t clen = 0u;
                bool ok_str = false;
                if (is_interp && ctx != NULL) {
                    ok_str = zeus_interp_read_cstr(ctx, p, 4096u, &cs, &clen);
                } else {
                    ok_str = zeus_repl_ptr_known_cstr(r, ctx, p, 4096u, &cs, &clen);
                }
                if (ok_str && cs != NULL) {
                    pretty_cstr(cs, clen, color, out);
                    return;
                }
                col_push(out, color, C_CYAN);
                zeus_repl_buf_appendf(out, "0x%llx", (unsigned long long)(uintptr_t)p);
                if (is_interp && ctx != NULL) {
                    col_push(out, color, C_RED);
                    (void)zeus_buf_push_str(out, " <invalid>");
                }
                col_push(out, color, C_RESET);
                return;
            }
            col_push(out, color, C_CYAN);
            zeus_repl_buf_appendf(out, "0x%llx", (unsigned long long)(uintptr_t)p);
            col_push(out, color, C_RESET);
            if (depth < 2u && ty->base != NULL && ty->base->kind != TY_VOID &&
                ty->base->kind != TY_FUNC && ty->base->size > 0u && ty->base->size <= 256u) {
                bool valid = (!is_interp || ctx == NULL)
                                 ? false /* avoid blind deref of arbitrary raw ptrs in JIT mode */
                                 : zeus_interp_ptr_valid(ctx, p, (size_t)ty->base->size, false);
                if (valid) {
                    col_push(out, color, C_DIM);
                    (void)zeus_buf_push_str(out, " -> ");
                    col_push(out, color, C_RESET);
                    pretty_rec(r, ctx, ty->base, (const uint8_t *)p, (size_t)ty->base->size,
                               color, is_interp, depth + 1u, indent, out);
                }
            }
            return;
        }

        case TY_ARRAY:
        case TY_VECTOR: {
            if (ty->base == NULL || ty->base->size == 0u) {
                (void)zeus_buf_push_str(out, "[]");
                return;
            }
            /* Printable char array -> render as string literal! */
            if (ty->kind == TY_ARRAY &&
                (ty->base->kind == TY_CHAR || ty->base->kind == TY_SCHAR || ty->base->kind == TY_UCHAR) &&
                ty->array_len > 0u && data_size >= (size_t)ty->array_len) {
                const uint8_t *nul = (const uint8_t *)memchr(data, '\0', (size_t)ty->array_len);
                if (nul != NULL) {
                    size_t slen = (size_t)(nul - data);
                    bool printable = true;
                    for (size_t i = 0u; i < slen; i++) {
                        unsigned char c = data[i];
                        if (c < 0x20u && c != '\n' && c != '\r' && c != '\t') {
                            printable = false;
                            break;
                        }
                    }
                    if (printable) {
                        pretty_cstr((const char *)data, slen, color, out);
                        return;
                    }
                }
            }
            (void)zeus_buf_push_u8(out, '[');
            uint64_t show = ty->array_len > 32u ? 32u : ty->array_len;
            for (uint64_t i = 0u; i < show; i++) {
                if (i > 0u) { (void)zeus_buf_push_str(out, ", "); }
                uint64_t off = i * ty->base->size;
                if (off + ty->base->size <= data_size) {
                    pretty_rec(r, ctx, ty->base, data + off, (size_t)ty->base->size,
                               color, is_interp, depth + 1u, indent, out);
                }
            }
            if (ty->array_len > show) {
                col_push(out, color, C_DIM);
                zeus_repl_buf_appendf(out, ", ... (+%llu more)",
                                     (unsigned long long)(ty->array_len - show));
                col_push(out, color, C_RESET);
            }
            (void)zeus_buf_push_u8(out, ']');
            return;
        }

        case TY_STRUCT:
        case TY_UNION: {
            bool multi = (ty->field_count > 4u);
            if (!multi) {
                for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
                    if (f->type != NULL && (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
                        multi = true;
                        break;
                    }
                }
            }
            (void)zeus_buf_push_str(out, multi ? "{\n" : "{ ");
            uint32_t fi = 0u;
            for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
                if (f->name.len == 0u || f->type == NULL) { continue; }
                if (fi > 0u) { (void)zeus_buf_push_str(out, multi ? ",\n" : ", "); }
                if (multi) { pretty_indent(out, indent + 1u); }
                col_push(out, color, C_CYAN);
                (void)zeus_buf_push_u8(out, '.');
                (void)zeus_buf_push_bytes(out, f->name.ptr, f->name.len);
                col_push(out, color, C_RESET);
                (void)zeus_buf_push_str(out, " = ");

                if (f->is_bitfield && f->offset < data_size) {
                    uint64_t raw = 0u;
                    size_t avail = data_size - (size_t)f->offset;
                    if (avail > 8u) { avail = 8u; }
                    memcpy(&raw, data + f->offset, avail);
                    uint64_t val = (raw >> f->bit_offset);
                    if (f->bit_width < 64u) { val &= ((1ULL << f->bit_width) - 1ULL); }
                    col_push(out, color, C_YELLOW);
                    if (!f->type->is_unsigned && f->bit_width > 0u && f->bit_width < 64u &&
                        (val & (1ULL << (f->bit_width - 1u))) != 0u) {
                        uint64_t sext = val | (~0ULL << f->bit_width);
                        zeus_repl_buf_appendf(out, "%lld", (long long)(int64_t)sext);
                    } else {
                        zeus_repl_buf_appendf(out, "%llu", (unsigned long long)val);
                    }
                    col_push(out, color, C_RESET);
                } else if (f->offset + f->type->size <= data_size) {
                    pretty_rec(r, ctx, f->type, data + f->offset, (size_t)f->type->size,
                               color, is_interp, depth + 1u, indent + 1u, out);
                } else {
                    (void)zeus_buf_push_str(out, "<?>");
                }
                fi++;
            }
            if (multi) {
                (void)zeus_buf_push_u8(out, '\n');
                pretty_indent(out, indent);
                (void)zeus_buf_push_u8(out, '}');
            } else {
                (void)zeus_buf_push_str(out, " }");
            }
            return;
        }

        default:
            (void)zeus_buf_push_str(out, "<value>");
            return;
    }
}

void zeus_repl_pretty_value(const ZeusRepl *r, const ZeusContext *ctx, const ZeusType *ty,
                           const void *data, size_t data_size, bool color, bool is_interp,
                           ZeusBuf *out) {
    pretty_rec(r, ctx, ty, (const uint8_t *)data, data_size, color, is_interp, 0u, 0u, out);
}

/* ---- <name>? and <name>?? Introspection ---- */

bool zeus_repl_introspect(ZeusRepl *r, const char *name, bool show_source, ZeusReplResult *out) {
    if (r == NULL || name == NULL || out == NULL) { return false; }
    bool col = r->cfg.color_enabled;
    ZeusBuf b;
    zeus_buf_init(&b);

    /* <name>?? -> print exact session source definition (syntax highlighted) */
    if (show_source) {
        const ReplDeclItem *di = zeus_repl_find_decl(r, name);
        const ReplVarSlot *vs = zeus_repl_find_var_slot(r, name);
        const char *src = NULL;
        if (di != NULL && di->source != NULL && di->source[0] != '\0') {
            src = di->source;
        } else if (vs != NULL && vs->source != NULL && vs->source[0] != '\0') {
            src = vs->source;
        }
        if (src != NULL) {
            char *hl = zeus_repl_highlight(src, strlen(src), (size_t)-1, col);
            if (hl != NULL) {
                (void)zeus_buf_push_str(&b, hl);
                free(hl);
            } else {
                (void)zeus_buf_push_str(&b, src);
            }
            (void)zeus_buf_push_u8(&b, '\n');
            out->stdout_str = zeus_repl_buf_detach(&b);
            return true;
        }
        zeus_repl_buf_appendf(&b, "no session source definition found for '%s'\n", name);
        out->diag_str = zeus_repl_buf_detach(&b);
        return false;
    }

    /* <name>? -> variable, function, or struct/union/enum/typedef metadata */
    ReplVarSlot *vs = zeus_repl_find_var_slot(r, name);
    if (vs != NULL) {
        const ZeusType *vt = zeus_repl_find_var_type(r, name);
        col_push(&b, col, C_BOLD);
        (void)zeus_buf_push_str(&b, name);
        col_push(&b, col, C_RESET);
        (void)zeus_buf_push_str(&b, " : ");
        col_push(&b, col, C_CYAN);
        (void)zeus_buf_push_str(&b, vs->type_decl);
        col_push(&b, col, C_RESET);
        zeus_repl_buf_appendf(&b, "  (sizeof = %zu, alignof = %zu, addr = %p)\n",
                             vs->size, vs->align, (const void *)vs->storage);
        if (vt != NULL && vs->storage != NULL) {
            (void)zeus_buf_push_str(&b, "  value = ");
            zeus_repl_pretty_value(r, NULL, vt, vs->storage, vs->size, col, false, &b);
            (void)zeus_buf_push_u8(&b, '\n');
        }
        out->stdout_str = zeus_repl_buf_detach(&b);
        return true;
    }

    const ZeusFunc *fn = zeus_repl_find_func(r, name);
    if (fn != NULL && fn->type != NULL) {
        col_push(&b, col, C_DIM);
        (void)zeus_buf_push_str(&b, "function ");
        col_push(&b, col, C_RESET);
        ZeusBuf sig;
        zeus_buf_init(&sig);
        zeus_repl_format_type_decl(&sig, fn->type, name, false, false);
        char *sig_s = zeus_repl_buf_detach(&sig);
        char *hl = zeus_repl_highlight(sig_s, strlen(sig_s), (size_t)-1, col);
        (void)zeus_buf_push_str(&b, hl != NULL ? hl : sig_s);
        free(hl);
        free(sig_s);
        (void)zeus_buf_push_u8(&b, '\n');
        out->stdout_str = zeus_repl_buf_detach(&b);
        return true;
    }

    const ZeusType *tt = zeus_repl_find_tag_type(r, name);
    if (tt != NULL) {
        ZeusBuf tn;
        zeus_buf_init(&tn);
        zeus_repl_format_type_name(&tn, tt);
        char *tn_s = zeus_repl_buf_detach(&tn);
        col_push(&b, col, C_CYAN);
        (void)zeus_buf_push_str(&b, tn_s);
        col_push(&b, col, C_RESET);
        zeus_repl_buf_appendf(&b, "  (sizeof = %llu, alignof = %u)\n",
                             (unsigned long long)tt->size, tt->align);
        free(tn_s);
        if ((tt->kind == TY_STRUCT || tt->kind == TY_UNION) && tt->fields != NULL) {
            for (const ZeusField *f = tt->fields; f != NULL; f = f->next) {
                if (f->type == NULL) { continue; }
                ZeusBuf ft;
                zeus_buf_init(&ft);
                zeus_repl_format_type_name(&ft, f->type);
                char *ft_s = zeus_repl_buf_detach(&ft);
                col_push(&b, col, C_DIM);
                zeus_repl_buf_appendf(&b, "  +%3llu ", (unsigned long long)f->offset);
                col_push(&b, col, C_RESET);
                col_push(&b, col, C_CYAN);
                (void)zeus_buf_push_str(&b, ft_s);
                col_push(&b, col, C_RESET);
                if (f->name.len > 0u) {
                    (void)zeus_buf_push_u8(&b, ' ');
                    (void)zeus_buf_push_bytes(&b, f->name.ptr, f->name.len);
                }
                if (f->is_bitfield) {
                    zeus_repl_buf_appendf(&b, " : %u", f->bit_width);
                }
                col_push(&b, col, C_DIM);
                zeus_repl_buf_appendf(&b, "  (%llu B)\n", (unsigned long long)f->type->size);
                col_push(&b, col, C_RESET);
                free(ft_s);
            }
        }
        out->stdout_str = zeus_repl_buf_detach(&b);
        return true;
    }

    zeus_repl_buf_appendf(&b, "unknown symbol '%s'\n", name);
    out->diag_str = zeus_repl_buf_detach(&b);
    return false;
}
