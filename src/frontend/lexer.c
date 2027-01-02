#include "frontend/lexer.h"
#include "core/buf.h"
#include "core/zeus_core.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

typedef struct Lexer {
    const char *filename;
    uint32_t file_id;
    const char *src;
    size_t len;
    size_t pos;
    uint32_t line;
    uint32_t col;
    ZeusArena *arena;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    bool had_error;
} Lexer;

static bool is_ident_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

static bool is_ident_cont(unsigned char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

static bool is_hex_digit(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static uint32_t hex_value(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return (uint32_t)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (uint32_t)(c - 'a' + 10);
    }
    return (uint32_t)(c - 'A' + 10);
}

static bool lex_at_end(const Lexer *lx) {
    return lx->pos >= lx->len;
}

static unsigned char lex_peek(const Lexer *lx, size_t ahead) {
    if (lx->pos + ahead >= lx->len) {
        return 0u;
    }
    return (unsigned char)lx->src[lx->pos + ahead];
}

static unsigned char lex_advance(Lexer *lx) {
    if (lx->pos >= lx->len) {
        return 0u;
    }
    unsigned char c = (unsigned char)lx->src[lx->pos++];
    if (c == '\n') {
        lx->line++;
        lx->col = 1u;
    } else {
        lx->col++;
    }
    return c;
}

static ZeusSourceLoc lex_loc(const Lexer *lx, size_t start_pos, uint32_t start_line,
                            uint32_t start_col) {
    ZeusSourceLoc loc;
    loc.filename = lx->filename;
    loc.line = start_line;
    loc.col = start_col;
    loc.offset = (uint32_t)(start_pos <= UINT32_MAX ? start_pos : UINT32_MAX);
    size_t tok_len = lx->pos >= start_pos ? lx->pos - start_pos : 0u;
    loc.length = (uint32_t)(tok_len <= UINT32_MAX ? tok_len : UINT32_MAX);
    return loc;
}

uint32_t zeus_token_list_add_file(ZeusTokenList *list, const char *filename) {
    const char *fn = filename != NULL ? filename : "<unknown>";
    if (list->file_count > 0u) {
        if (list->files[0] == fn) {
            return 0u;
        }
        uint32_t last = list->file_count - 1u;
        if (list->files[last] == fn) {
            return last;
        }
        for (uint32_t i = 0u; i < list->file_count; i++) {
            if (list->files[i] == fn || strcmp(list->files[i], fn) == 0) {
                return i;
            }
        }
    }
    if (list->file_count >= list->file_cap) {
        uint32_t ncap = list->file_cap != 0u ? list->file_cap * 2u : 16u;
        const char **nf = (const char **)realloc((void *)list->files, sizeof(const char *) * ncap);
        ZEUS_ASSERT(nf != NULL);
        list->files = nf;
        uint8_t *nff = (uint8_t *)realloc(list->file_flags, sizeof(uint8_t) * ncap);
        ZEUS_ASSERT(nff != NULL);
        memset(nff + list->file_cap, 0, sizeof(uint8_t) * (ncap - list->file_cap));
        list->file_flags = nff;
        list->file_cap = ncap;
    }
    uint32_t id = list->file_count++;
    list->files[id] = fn;
    list->file_flags[id] = 0u;
    return id;
}

bool zeus_token_list_reserve(ZeusTokenList *list, size_t min_cap) {
    if (list->cap >= min_cap) {
        return true;
    }
    size_t new_cap = 0u;
    if (list->cap == 0u && min_cap > 4096u) {
        new_cap = (min_cap + 4095u) & ~(size_t)4095u;
    } else {
        new_cap = list->cap != 0u ? list->cap : 256u;
        while (new_cap < min_cap) {
            if (!zeus_mul_size(new_cap, 2u, &new_cap)) {
                return false;
            }
        }
    }
    size_t bytes = 0u;
    if (!zeus_mul_size(new_cap, sizeof(ZeusToken), &bytes)) {
        return false;
    }
    ZeusToken *next = (ZeusToken *)realloc(list->data, bytes);
    if (next == NULL) {
        return false;
    }
    list->data = next;
    list->cap = new_cap;
    return true;
}

bool zeus_token_list_push(ZeusTokenList *list, ZeusToken tok) {
    if (list->count >= list->cap) {
        if (!zeus_token_list_reserve(list, list->count + 1u)) {
            return false;
        }
    }
    list->data[list->count++] = tok;
    return true;
}

static void skip_ws_and_comments(Lexer *lx) {
    for (;;) {
        while (!lex_at_end(lx)) {
            unsigned char c = lex_peek(lx, 0u);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f') {
                (void)lex_advance(lx);
            } else if (c == '\\' && lex_peek(lx, 1u) == '\n') {
                (void)lex_advance(lx);
                (void)lex_advance(lx);
            } else if (c == '\\' && lex_peek(lx, 1u) == '\r' && lex_peek(lx, 2u) == '\n') {
                (void)lex_advance(lx);
                (void)lex_advance(lx);
                (void)lex_advance(lx);
            } else {
                break;
            }
        }

        if (lex_peek(lx, 0u) == '/' && lex_peek(lx, 1u) == '/') {
            (void)lex_advance(lx);
            (void)lex_advance(lx);
            while (!lex_at_end(lx) && lex_peek(lx, 0u) != '\n') {
                (void)lex_advance(lx);
            }
            continue;
        }

        if (lex_peek(lx, 0u) == '/' && lex_peek(lx, 1u) == '*') {
            size_t start_pos = lx->pos;
            uint32_t start_line = lx->line;
            uint32_t start_col = lx->col;
            (void)lex_advance(lx);
            (void)lex_advance(lx);
            bool closed = false;
            while (!lex_at_end(lx)) {
                if (lex_peek(lx, 0u) == '*' && lex_peek(lx, 1u) == '/') {
                    (void)lex_advance(lx);
                    (void)lex_advance(lx);
                    closed = true;
                    break;
                }
                (void)lex_advance(lx);
            }
            if (!closed) {
                zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                              lex_loc(lx, start_pos, start_line, start_col),
                              "unterminated block comment");
                lx->had_error = true;
            }
            continue;
        }

        break;
    }
}

ZeusTokenKind zeus_lookup_keyword(const char *s, size_t len) {
    return zeus_lookup_keyword_inline(s, len);
}

static ZeusTokenKind lookup_keyword(const char *s, size_t len) {
    return zeus_lookup_keyword(s, len);
}

static void push_utf8_cp(ZeusBuf *buf, uint32_t cp) {
    if (cp < 0x80u) {
        (void)zeus_buf_push_u8(buf, (uint8_t)cp);
    } else if (cp < 0x800u) {
        (void)zeus_buf_push_u8(buf, (uint8_t)(0xc0u | (cp >> 6)));
        (void)zeus_buf_push_u8(buf, (uint8_t)(0x80u | (cp & 0x3fu)));
    } else if (cp < 0x10000u) {
        (void)zeus_buf_push_u8(buf, (uint8_t)(0xe0u | (cp >> 12)));
        (void)zeus_buf_push_u8(buf, (uint8_t)(0x80u | ((cp >> 6) & 0x3fu)));
        (void)zeus_buf_push_u8(buf, (uint8_t)(0x80u | (cp & 0x3fu)));
    } else {
        (void)zeus_buf_push_u8(buf, (uint8_t)(0xf0u | ((cp >> 18) & 0x07u)));
        (void)zeus_buf_push_u8(buf, (uint8_t)(0x80u | ((cp >> 12) & 0x3fu)));
        (void)zeus_buf_push_u8(buf, (uint8_t)(0x80u | ((cp >> 6) & 0x3fu)));
        (void)zeus_buf_push_u8(buf, (uint8_t)(0x80u | (cp & 0x3fu)));
    }
}

static bool read_escape_char(Lexer *lx, uint32_t *out_val) {
    if (lex_at_end(lx)) {
        return false;
    }
    unsigned char c = lex_advance(lx);
    switch (c) {
        case 'a': *out_val = '\a'; return true;
        case 'b': *out_val = '\b'; return true;
        case 'f': *out_val = '\f'; return true;
        case 'n': *out_val = '\n'; return true;
        case 'r': *out_val = '\r'; return true;
        case 't': *out_val = '\t'; return true;
        case 'v': *out_val = '\v'; return true;
        case '\\': *out_val = '\\'; return true;
        case '\'': *out_val = '\''; return true;
        case '"': *out_val = '"'; return true;
        case '?': *out_val = '?'; return true;
        case 'x': {
            if (!is_hex_digit(lex_peek(lx, 0u))) {
                return false;
            }
            uint32_t v = 0u;
            while (is_hex_digit(lex_peek(lx, 0u))) {
                v = (v << 4) | hex_value(lex_advance(lx));
            }
            *out_val = v;
            return true;
        }
        default:
            if (c >= '0' && c <= '7') {
                uint32_t v = (uint32_t)(c - '0');
                for (int i = 0; i < 2; i++) {
                    unsigned char next = lex_peek(lx, 0u);
                    if (next >= '0' && next <= '7') {
                        v = (v << 3) | (uint32_t)(lex_advance(lx) - '0');
                    } else {
                        break;
                    }
                }
                *out_val = v;
                return true;
            }
            return false;
    }
}

static ZeusToken lex_number(Lexer *lx, size_t start_pos, uint32_t start_line, uint32_t start_col) {
    ZeusToken tok;
    memset(&tok, 0, sizeof(tok));

    bool is_hex = false;
    bool is_bin = false;
    bool is_oct = false;
    bool is_float = false;

    if (lex_peek(lx, 0u) == '0' &&
        (lex_peek(lx, 1u) == 'x' || lex_peek(lx, 1u) == 'X')) {
        is_hex = true;
        (void)lex_advance(lx);
        (void)lex_advance(lx);
        bool had_d = false;
        while (is_hex_digit(lex_peek(lx, 0u)) ||
               (had_d && lex_peek(lx, 0u) == '\'' && is_hex_digit(lex_peek(lx, 1u)))) {
            had_d = is_hex_digit(lex_peek(lx, 0u));
            (void)lex_advance(lx);
        }
        if (lex_peek(lx, 0u) == '.' || lex_peek(lx, 0u) == 'p' || lex_peek(lx, 0u) == 'P') {
            is_float = true;
        }
    } else if (lex_peek(lx, 0u) == '0' &&
               (lex_peek(lx, 1u) == 'b' || lex_peek(lx, 1u) == 'B')) {
        is_bin = true;
        (void)lex_advance(lx);
        (void)lex_advance(lx);
        bool had_d = false;
        while (lex_peek(lx, 0u) == '0' || lex_peek(lx, 0u) == '1' ||
               (had_d && lex_peek(lx, 0u) == '\'' &&
                (lex_peek(lx, 1u) == '0' || lex_peek(lx, 1u) == '1'))) {
            had_d = (lex_peek(lx, 0u) == '0' || lex_peek(lx, 0u) == '1');
            (void)lex_advance(lx);
        }
    } else {
        if (lex_peek(lx, 0u) == '0' &&
            ((lex_peek(lx, 1u) >= '0' && lex_peek(lx, 1u) <= '9') ||
             (lex_peek(lx, 1u) == '\'' && lex_peek(lx, 2u) >= '0' && lex_peek(lx, 2u) <= '9'))) {
            is_oct = true;
        }
        bool had_d = false;
        while ((lex_peek(lx, 0u) >= '0' && lex_peek(lx, 0u) <= '9') ||
               (had_d && lex_peek(lx, 0u) == '\'' &&
                lex_peek(lx, 1u) >= '0' && lex_peek(lx, 1u) <= '9')) {
            had_d = (lex_peek(lx, 0u) >= '0' && lex_peek(lx, 0u) <= '9');
            (void)lex_advance(lx);
        }
        if (lex_peek(lx, 0u) == '.' || lex_peek(lx, 0u) == 'e' || lex_peek(lx, 0u) == 'E') {
            is_float = true;
        }
    }

    if (is_float) {
        if (lex_peek(lx, 0u) == '.') {
            (void)lex_advance(lx);
            bool had_d = false;
            while (is_hex
                       ? (is_hex_digit(lex_peek(lx, 0u)) ||
                          (had_d && lex_peek(lx, 0u) == '\'' && is_hex_digit(lex_peek(lx, 1u))))
                       : ((lex_peek(lx, 0u) >= '0' && lex_peek(lx, 0u) <= '9') ||
                          (had_d && lex_peek(lx, 0u) == '\'' &&
                           lex_peek(lx, 1u) >= '0' && lex_peek(lx, 1u) <= '9'))) {
                had_d = is_hex ? is_hex_digit(lex_peek(lx, 0u))
                               : (lex_peek(lx, 0u) >= '0' && lex_peek(lx, 0u) <= '9');
                (void)lex_advance(lx);
            }
        }
        unsigned char exp_ch = lex_peek(lx, 0u);
        bool has_exp = (is_hex && (exp_ch == 'p' || exp_ch == 'P')) ||
                       (!is_hex && (exp_ch == 'e' || exp_ch == 'E'));
        if (is_hex && !has_exp) {
            zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                          lex_loc(lx, start_pos, start_line, start_col),
                          "hexadecimal floating-point constant requires an exponent");
            lx->had_error = true;
        }
        if (has_exp) {
            (void)lex_advance(lx);
            if (lex_peek(lx, 0u) == '+' || lex_peek(lx, 0u) == '-') {
                (void)lex_advance(lx);
            }
            bool any_exp_d = false;
            bool had_d = false;
            while ((lex_peek(lx, 0u) >= '0' && lex_peek(lx, 0u) <= '9') ||
                   (had_d && lex_peek(lx, 0u) == '\'' &&
                    lex_peek(lx, 1u) >= '0' && lex_peek(lx, 1u) <= '9')) {
                had_d = (lex_peek(lx, 0u) >= '0' && lex_peek(lx, 0u) <= '9');
                if (had_d) { any_exp_d = true; }
                (void)lex_advance(lx);
            }
            if (!any_exp_d) {
                zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                              lex_loc(lx, start_pos, start_line, start_col),
                              "exponent has no digits");
                lx->had_error = true;
            }
        }

        size_t num_len = lx->pos - start_pos;
        char *tmp = (char *)zeus_arena_alloc(lx->arena, num_len + 1u);
        if (tmp != NULL) {
            size_t w = 0u;
            for (size_t i = 0u; i < num_len; i++) {
                char ch = lx->src[start_pos + i];
                if (ch != '\'') { tmp[w++] = ch; }
            }
            tmp[w] = '\0';
        }

        unsigned char suf = lex_peek(lx, 0u);
        if (suf == 'f' || suf == 'F') {
            tok.is_float32 = true;
            (void)lex_advance(lx);
        } else if (suf == 'l' || suf == 'L') {
            tok.int_suffix = 1u; /* 'l'/'L' suffix -> long double */
            (void)lex_advance(lx);
        }

        if (tmp != NULL) {
            errno = 0;
            tok.float_val = tok.is_float32 ? (double)strtof(tmp, NULL) : strtod(tmp, NULL);
        }

        tok.kind = TOK_FLOAT_LIT;
        tok.file_id = lx->file_id & ZEUS_TOK_FILE_ID_MASK;
        tok.line_col = zeus_pack_line_col(start_line, start_col);
        return tok;
    }

    size_t digits_end = lx->pos;
    uint64_t val = 0u;
    uint64_t base = is_hex ? 16u : (is_bin ? 2u : (is_oct ? 8u : 10u));
    size_t scan = (is_hex || is_bin) ? start_pos + 2u : start_pos;
    bool overflow = false;

    if ((is_hex || is_bin) && scan == digits_end) {
        zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                      lex_loc(lx, start_pos, start_line, start_col),
                      "invalid integer literal");
        lx->had_error = true;
    } else {
        for (size_t i = scan; i < digits_end; i++) {
            unsigned char ch = (unsigned char)lx->src[i];
            if (ch == '\'') { continue; }
            if (is_oct && (ch == '8' || ch == '9')) {
                zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                              lex_loc(lx, start_pos, start_line, start_col),
                              "invalid digit in octal integer literal");
                lx->had_error = true;
                break;
            }
            uint64_t d = is_hex ? (uint64_t)hex_value(ch) : (uint64_t)(ch - '0');
            uint64_t prod = 0u;
            uint64_t next = 0u;
            if (!zeus_mul_u64(val, base, &prod) || !zeus_add_u64(prod, d, &next)) {
                overflow = true;
                break;
            }
            val = next;
        }
    }

    if (overflow) {
        zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                      lex_loc(lx, start_pos, start_line, start_col),
                      "integer literal overflows 64-bit unsigned range");
        lx->had_error = true;
    }

    /* Parse integer suffixes: u/U, l/L, ll/LL in any standard order */
    uint8_t suf = INT_SUF_NONE;
    for (;;) {
        unsigned char c = lex_peek(lx, 0u);
        if ((c == 'u' || c == 'U') && (suf & INT_SUF_U) == 0u) {
            suf |= INT_SUF_U;
            (void)lex_advance(lx);
        } else if ((c == 'l' || c == 'L') && (suf & (INT_SUF_L | INT_SUF_LL)) == 0u) {
            (void)lex_advance(lx);
            if (lex_peek(lx, 0u) == c) {
                (void)lex_advance(lx);
                suf |= INT_SUF_LL;
            } else {
                suf |= INT_SUF_L;
            }
        } else {
            break;
        }
    }

    tok.kind = TOK_INT_LIT;
    tok.int_val = val;
    tok.int_suffix = suf & 7u;
    tok.is_hex_or_oct = (is_hex || is_oct || is_bin) ? 1u : 0u;
    tok.file_id = lx->file_id & ZEUS_TOK_FILE_ID_MASK;
    tok.line_col = zeus_pack_line_col(start_line, start_col);
    return tok;
}

static ZeusToken lex_char_lit(Lexer *lx, size_t start_pos, uint32_t start_line, uint32_t start_col,
                             uint8_t prefix) {
    ZeusToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.kind = TOK_CHAR_LIT;
    tok.int_suffix = prefix & 7u;

    (void)lex_advance(lx); /* opening ' */
    if (lex_at_end(lx) || lex_peek(lx, 0u) == '\'' || lex_peek(lx, 0u) == '\n') {
        zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                      lex_loc(lx, start_pos, start_line, start_col),
                      "empty or unterminated character literal");
        lx->had_error = true;
        if (lex_peek(lx, 0u) == '\'') {
            (void)lex_advance(lx);
        }
        tok.file_id = lx->file_id & ZEUS_TOK_FILE_ID_MASK;
        tok.line_col = zeus_pack_line_col(start_line, start_col);
        return tok;
    }

    uint64_t char_val = 0u;
    bool closed = false;
    while (!lex_at_end(lx) && lex_peek(lx, 0u) != '\n') {
        unsigned char c = lex_peek(lx, 0u);
        if (c == '\'') {
            (void)lex_advance(lx);
            closed = true;
            break;
        }
        if (c == '\\') {
            (void)lex_advance(lx);
            unsigned char nxt = lex_peek(lx, 0u);
            if (nxt == 'u' || nxt == 'U') {
                (void)lex_advance(lx);
                int ndig = (nxt == 'u') ? 4 : 8;
                uint32_t cp = 0u;
                bool ok_ucn = true;
                for (int d = 0; d < ndig; d++) {
                    if (!is_hex_digit(lex_peek(lx, 0u))) { ok_ucn = false; break; }
                    cp = (cp << 4) | hex_value(lex_advance(lx));
                }
                if (!ok_ucn || cp > 0x10ffffu) {
                    zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                                  lex_loc(lx, start_pos, start_line, start_col),
                                  "invalid universal character name in character literal");
                    lx->had_error = true;
                    break;
                }
                char_val = (prefix != 0u) ? (uint64_t)cp : ((char_val << 8) | (uint64_t)(cp & 0xffu));
            } else {
                uint32_t esc_val = 0u;
                if (!read_escape_char(lx, &esc_val)) {
                    zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                                  lex_loc(lx, start_pos, start_line, start_col),
                                  "invalid escape sequence in character literal");
                    lx->had_error = true;
                    break;
                }
                char_val = (prefix != 0u) ? (uint64_t)esc_val
                                          : ((char_val << 8) | (uint64_t)(esc_val & 0xffu));
            }
        } else if (prefix != 0u && c >= 0x80u) {
            /* Decode UTF-8 multi-byte codepoint for L'...', u'...', U'...' */
            uint32_t b0 = lex_advance(lx);
            uint32_t cp = b0;
            if ((b0 & 0xe0u) == 0xc0u && !lex_at_end(lx)) {
                uint32_t b1 = lex_advance(lx);
                cp = ((b0 & 0x1fu) << 6) | (b1 & 0x3fu);
            } else if ((b0 & 0xf0u) == 0xe0u && !lex_at_end(lx)) {
                uint32_t b1 = lex_advance(lx);
                uint32_t b2 = !lex_at_end(lx) ? lex_advance(lx) : 0u;
                cp = ((b0 & 0x0fu) << 12) | ((b1 & 0x3fu) << 6) | (b2 & 0x3fu);
            } else if ((b0 & 0xf8u) == 0xf0u && !lex_at_end(lx)) {
                uint32_t b1 = lex_advance(lx);
                uint32_t b2 = !lex_at_end(lx) ? lex_advance(lx) : 0u;
                uint32_t b3 = !lex_at_end(lx) ? lex_advance(lx) : 0u;
                cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3fu) << 12) | ((b2 & 0x3fu) << 6) | (b3 & 0x3fu);
            }
            char_val = (uint64_t)cp;
        } else {
            uint8_t byte_val = lex_advance(lx);
            char_val = (prefix != 0u) ? (uint64_t)byte_val : ((char_val << 8) | (uint64_t)byte_val);
        }
    }

    if (!closed) {
        zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                      lex_loc(lx, start_pos, start_line, start_col),
                      "unterminated character literal");
        lx->had_error = true;
    }

    tok.int_val = char_val;
    tok.file_id = lx->file_id & ZEUS_TOK_FILE_ID_MASK;
    tok.line_col = zeus_pack_line_col(start_line, start_col);
    return tok;
}

static ZeusToken lex_string_lit(Lexer *lx, size_t start_pos, uint32_t start_line, uint32_t start_col,
                               bool is_wide) {
    ZeusToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.kind = TOK_STR_LIT;

    ZeusBuf buf;
    zeus_buf_init(&buf);

    (void)lex_advance(lx); /* opening " */
    bool closed = false;
    while (!lex_at_end(lx)) {
        unsigned char c = lex_peek(lx, 0u);
        if (c == '"') {
            (void)lex_advance(lx);
            closed = true;
            break;
        }
        if (c == '\n') {
            break;
        }
        if (c == '\\') {
            (void)lex_advance(lx);
            unsigned char nxt = lex_peek(lx, 0u);
            if (nxt == 'u' || nxt == 'U') {
                (void)lex_advance(lx);
                int ndig = (nxt == 'u') ? 4 : 8;
                uint32_t cp = 0u;
                bool ok_ucn = true;
                for (int d = 0; d < ndig; d++) {
                    if (!is_hex_digit(lex_peek(lx, 0u))) { ok_ucn = false; break; }
                    cp = (cp << 4) | hex_value(lex_advance(lx));
                }
                if (!ok_ucn || cp > 0x10ffffu) {
                    zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                                  lex_loc(lx, start_pos, start_line, start_col),
                                  "invalid universal character name in string literal");
                    lx->had_error = true;
                    break;
                }
                push_utf8_cp(&buf, cp);
            } else {
                uint32_t esc = 0u;
                if (!read_escape_char(lx, &esc)) {
                    zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                                  lex_loc(lx, start_pos, start_line, start_col),
                                  "invalid escape sequence in string literal");
                    lx->had_error = true;
                    break;
                }
                if (is_wide) {
                    push_utf8_cp(&buf, esc);
                } else {
                    (void)zeus_buf_push_u8(&buf, (uint8_t)(esc & 0xffu));
                }
            }
        } else {
            (void)zeus_buf_push_u8(&buf, lex_advance(lx));
        }
    }

    if (!closed) {
        zeus_diag_emit(lx->diags, ZEUS_DIAG_ERROR,
                      lex_loc(lx, start_pos, start_line, start_col),
                      "unterminated string literal");
        lx->had_error = true;
    }

    tok.text = zeus_intern_n(lx->interner,
                            buf.data != NULL ? (const char *)buf.data : "",
                            buf.len);
    zeus_buf_free(&buf);
    tok.file_id = lx->file_id & ZEUS_TOK_FILE_ID_MASK;
    tok.line_col = zeus_pack_line_col(start_line, start_col);
    return tok;
}

bool zeus_lex(const char *filename, const char *src, size_t len,
             ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
             ZeusTokenList *out_tokens) {
    ZEUS_ASSERT(src != NULL);
    ZEUS_ASSERT(arena != NULL);
    ZEUS_ASSERT(interner != NULL);
    ZEUS_ASSERT(diags != NULL);
    ZEUS_ASSERT(out_tokens != NULL);

    memset(out_tokens, 0, sizeof(*out_tokens));
    uint32_t fid = zeus_token_list_add_file(out_tokens, filename);

    Lexer lx;
    lx.filename = filename;
    lx.file_id = fid;
    lx.src = src;
    lx.len = len;
    lx.pos = 0u;
    lx.line = 1u;
    lx.col = 1u;
    lx.arena = arena;
    lx.interner = interner;
    lx.diags = diags;
    lx.had_error = false;

    for (;;) {
        skip_ws_and_comments(&lx);
        size_t start_pos = lx.pos;
        uint32_t start_line = lx.line;
        uint32_t start_col = lx.col;

        if (lex_at_end(&lx)) {
            ZeusToken eof_tok;
            memset(&eof_tok, 0, sizeof(eof_tok));
            eof_tok.kind = TOK_EOF;
            eof_tok.file_id = lx.file_id & ZEUS_TOK_FILE_ID_MASK;
            eof_tok.line_col = zeus_pack_line_col(start_line, start_col);
            if (!zeus_token_list_push(out_tokens, eof_tok)) {
                return false;
            }
            break;
        }

        unsigned char c = lex_peek(&lx, 0u);
        ZeusToken tok;
        memset(&tok, 0, sizeof(tok));

        if (c == 'u' && lex_peek(&lx, 1u) == '8' &&
            (lex_peek(&lx, 2u) == '"' || lex_peek(&lx, 2u) == '\'')) {
            (void)lex_advance(&lx);
            (void)lex_advance(&lx);
            tok = lex_peek(&lx, 0u) == '"'
                      ? lex_string_lit(&lx, start_pos, start_line, start_col, false)
                      : lex_char_lit(&lx, start_pos, start_line, start_col, 0u);
        } else if ((c == 'L' || c == 'u' || c == 'U') &&
                   (lex_peek(&lx, 1u) == '"' || lex_peek(&lx, 1u) == '\'')) {
            uint8_t pfx = (c == 'L') ? 1u : (c == 'u' ? 2u : 3u);
            (void)lex_advance(&lx);
            tok = lex_peek(&lx, 0u) == '"'
                      ? lex_string_lit(&lx, start_pos, start_line, start_col, true)
                      : lex_char_lit(&lx, start_pos, start_line, start_col, pfx);
            if (tok.kind == TOK_STR_LIT) {
                tok.int_suffix = pfx & 7u;
            }
        } else if (is_ident_start(c)) {
            while (is_ident_cont(lex_peek(&lx, 0u))) {
                (void)lex_advance(&lx);
            }
            size_t id_len = lx.pos - start_pos;
            tok.kind = lookup_keyword(lx.src + start_pos, id_len);
            if (tok.kind == TOK_IDENT) {
                tok.text = zeus_intern_n(lx.interner, lx.src + start_pos, id_len);
                if (tok.text.ptr == NULL) {
                    return false;
                }
            }
            tok.file_id = lx.file_id & ZEUS_TOK_FILE_ID_MASK;
            tok.line_col = zeus_pack_line_col(start_line, start_col);
        } else if ((c >= '0' && c <= '9') ||
                   (c == '.' && lex_peek(&lx, 1u) >= '0' && lex_peek(&lx, 1u) <= '9')) {
            tok = lex_number(&lx, start_pos, start_line, start_col);
        } else if (c == '\'') {
            tok = lex_char_lit(&lx, start_pos, start_line, start_col, 0u);
        } else if (c == '"') {
            tok = lex_string_lit(&lx, start_pos, start_line, start_col, false);
        } else {
            (void)lex_advance(&lx);
            unsigned char n1 = lex_peek(&lx, 0u);
            unsigned char n2 = lex_peek(&lx, 1u);
            switch (c) {
                case '(': tok.kind = TOK_LPAREN; break;
                case ')': tok.kind = TOK_RPAREN; break;
                case '[': tok.kind = TOK_LBRACKET; break;
                case ']': tok.kind = TOK_RBRACKET; break;
                case '{': tok.kind = TOK_LBRACE; break;
                case '}': tok.kind = TOK_RBRACE; break;
                case ',': tok.kind = TOK_COMMA; break;
                case ';': tok.kind = TOK_SEMI; break;
                case ':':
                    if (n1 == '>') { (void)lex_advance(&lx); tok.kind = TOK_RBRACKET; }
                    else { tok.kind = TOK_COLON; }
                    break;
                case '?': tok.kind = TOK_QUESTION; break;
                case '~': tok.kind = TOK_TILDE; break;
                case '.':
                    if (n1 == '.' && n2 == '.') {
                        (void)lex_advance(&lx);
                        (void)lex_advance(&lx);
                        tok.kind = TOK_ELLIPSIS;
                    } else {
                        tok.kind = TOK_DOT;
                    }
                    break;
                case '+':
                    if (n1 == '+') { (void)lex_advance(&lx); tok.kind = TOK_INC; }
                    else if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_PLUS_ASSIGN; }
                    else { tok.kind = TOK_PLUS; }
                    break;
                case '-':
                    if (n1 == '-') { (void)lex_advance(&lx); tok.kind = TOK_DEC; }
                    else if (n1 == '>') { (void)lex_advance(&lx); tok.kind = TOK_ARROW; }
                    else if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_MINUS_ASSIGN; }
                    else { tok.kind = TOK_MINUS; }
                    break;
                case '*':
                    if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_STAR_ASSIGN; }
                    else { tok.kind = TOK_STAR; }
                    break;
                case '/':
                    if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_SLASH_ASSIGN; }
                    else { tok.kind = TOK_SLASH; }
                    break;
                case '%':
                    if (n1 == '>') { (void)lex_advance(&lx); tok.kind = TOK_RBRACE; }
                    else if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_PERCENT_ASSIGN; }
                    else { tok.kind = TOK_PERCENT; }
                    break;
                case '&':
                    if (n1 == '&') { (void)lex_advance(&lx); tok.kind = TOK_LAND; }
                    else if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_AMP_ASSIGN; }
                    else { tok.kind = TOK_AMP; }
                    break;
                case '|':
                    if (n1 == '|') { (void)lex_advance(&lx); tok.kind = TOK_LOR; }
                    else if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_PIPE_ASSIGN; }
                    else { tok.kind = TOK_PIPE; }
                    break;
                case '^':
                    if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_CARET_ASSIGN; }
                    else { tok.kind = TOK_CARET; }
                    break;
                case '!':
                    if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_NE; }
                    else { tok.kind = TOK_BANG; }
                    break;
                case '=':
                    if (n1 == '=') { (void)lex_advance(&lx); tok.kind = TOK_EQ; }
                    else { tok.kind = TOK_ASSIGN; }
                    break;
                case '<':
                    if (n1 == ':') {
                        (void)lex_advance(&lx);
                        tok.kind = TOK_LBRACKET;
                    } else if (n1 == '%') {
                        (void)lex_advance(&lx);
                        tok.kind = TOK_LBRACE;
                    } else if (n1 == '<') {
                        (void)lex_advance(&lx);
                        if (lex_peek(&lx, 0u) == '=') {
                            (void)lex_advance(&lx);
                            tok.kind = TOK_SHL_ASSIGN;
                        } else {
                            tok.kind = TOK_SHL;
                        }
                    } else if (n1 == '=') {
                        (void)lex_advance(&lx);
                        tok.kind = TOK_LE;
                    } else {
                        tok.kind = TOK_LT;
                    }
                    break;
                case '>':
                    if (n1 == '>') {
                        (void)lex_advance(&lx);
                        if (lex_peek(&lx, 0u) == '=') {
                            (void)lex_advance(&lx);
                            tok.kind = TOK_SHR_ASSIGN;
                        } else {
                            tok.kind = TOK_SHR;
                        }
                    } else if (n1 == '=') {
                        (void)lex_advance(&lx);
                        tok.kind = TOK_GE;
                    } else {
                        tok.kind = TOK_GT;
                    }
                    break;
                case '#':
                    if (n1 == '#') {
                        (void)lex_advance(&lx);
                        tok.kind = TOK_HASHHASH;
                    } else {
                        tok.kind = TOK_HASH;
                    }
                    break;
                default:
                    zeus_diag_emitf(lx.diags, ZEUS_DIAG_ERROR,
                                   lex_loc(&lx, start_pos, start_line, start_col),
                                   "unexpected character 0x%02x", (unsigned)c);
                    lx.had_error = true;
                    continue;
            }
            tok.file_id = lx.file_id & ZEUS_TOK_FILE_ID_MASK;
            tok.line_col = zeus_pack_line_col(start_line, start_col);
        }

        if (!zeus_token_list_push(out_tokens, tok)) {
            return false;
        }
        if (zeus_diag_limit_reached(lx.diags)) {
            break;
        }
    }

    return !lx.had_error;
}

bool zeus_lex_pp_token(const char *raw, size_t len, ZeusSourceLoc loc,
                      ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                      ZeusToken *out_tok) {
    ZEUS_ASSERT(raw != NULL && out_tok != NULL);
    Lexer lx;
    lx.filename = loc.filename;
    lx.file_id = 0u;
    lx.src = raw;
    lx.len = len;
    lx.pos = 0u;
    lx.line = loc.line;
    lx.col = loc.col;
    lx.arena = arena;
    lx.interner = interner;
    lx.diags = diags;
    lx.had_error = false;

    skip_ws_and_comments(&lx);
    if (lex_at_end(&lx)) {
        return false;
    }

    size_t start_pos = lx.pos;
    unsigned char c = lex_peek(&lx, 0u);
    memset(out_tok, 0, sizeof(*out_tok));

    if (c == 'u' && lex_peek(&lx, 1u) == '8' &&
        (lex_peek(&lx, 2u) == '"' || lex_peek(&lx, 2u) == '\'')) {
        (void)lex_advance(&lx);
        (void)lex_advance(&lx);
        *out_tok = lex_peek(&lx, 0u) == '"'
                       ? lex_string_lit(&lx, start_pos, loc.line, loc.col, false)
                       : lex_char_lit(&lx, start_pos, loc.line, loc.col, 0u);
    } else if ((c == 'L' || c == 'u' || c == 'U') &&
               (lex_peek(&lx, 1u) == '"' || lex_peek(&lx, 1u) == '\'')) {
        uint8_t pfx = (c == 'L') ? 1u : (c == 'u' ? 2u : 3u);
        (void)lex_advance(&lx);
        *out_tok = lex_peek(&lx, 0u) == '"'
                       ? lex_string_lit(&lx, start_pos, loc.line, loc.col, true)
                       : lex_char_lit(&lx, start_pos, loc.line, loc.col, pfx);
        if (out_tok->kind == TOK_STR_LIT) {
            out_tok->int_suffix = pfx & 7u;
        }
    } else if (is_ident_start(c)) {
        while (is_ident_cont(lex_peek(&lx, 0u))) {
            (void)lex_advance(&lx);
        }
        size_t id_len = lx.pos - start_pos;
        out_tok->kind = zeus_lookup_keyword(lx.src + start_pos, id_len);
        if (out_tok->kind == TOK_IDENT) {
            out_tok->text = zeus_intern_n(lx.interner, lx.src + start_pos, id_len);
            if (out_tok->text.ptr == NULL) { return false; }
        }
    } else if ((c >= '0' && c <= '9') ||
               (c == '.' && lex_peek(&lx, 1u) >= '0' && lex_peek(&lx, 1u) <= '9')) {
        *out_tok = lex_number(&lx, start_pos, loc.line, loc.col);
        if (!lx.had_error && lx.pos != lx.len) {
            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                           "invalid suffix or digit in numeric constant '%.*s'",
                           (int)len, raw);
            lx.had_error = true;
        }
    } else if (c == '\'') {
        *out_tok = lex_char_lit(&lx, start_pos, loc.line, loc.col, 0u);
    } else if (c == '"') {
        *out_tok = lex_string_lit(&lx, start_pos, loc.line, loc.col, false);
    } else {
        size_t diag_mark = diags != NULL ? diags->count : 0u;
        ZeusTokenList tmp;
        bool ok = zeus_lex(loc.filename, raw, len, arena, interner, diags, &tmp);
        if (diags != NULL) {
            for (size_t di = diag_mark; di < diags->count; di++) {
                diags->items[di].loc.line = loc.line;
                diags->items[di].loc.col = loc.col;
            }
        }
        if (!ok || tmp.count == 0u || tmp.data[0].kind == TOK_EOF) {
            zeus_token_list_free(&tmp);
            return false;
        }
        *out_tok = tmp.data[0];
        out_tok->line_col = zeus_pack_line_col(loc.line, loc.col);
        zeus_token_list_free(&tmp);
        return true;
    }

    out_tok->line_col = zeus_pack_line_col(loc.line, loc.col);
    return !lx.had_error;
}

uint32_t zeus_token_list_add_macro_trace(ZeusTokenList *list, const char *macro_name,
                                        ZeusSourceLoc def_loc, ZeusSourceLoc call_loc,
                                        uint32_t parent) {
    if (list == NULL || macro_name == NULL) { return UINT32_MAX; }
    if (list->macro_trace_count >= list->macro_trace_cap) {
        uint32_t ncap = list->macro_trace_cap != 0u ? list->macro_trace_cap * 2u : 32u;
        ZeusMacroTrace *nt = (ZeusMacroTrace *)zeus_realloc_array(list->macro_traces, (size_t)ncap,
                                                               sizeof(ZeusMacroTrace));
        if (nt == NULL) { return UINT32_MAX; }
        list->macro_traces = nt;
        list->macro_trace_cap = ncap;
    }
    uint32_t id = list->macro_trace_count++;
    list->macro_traces[id].macro_name = macro_name;
    list->macro_traces[id].def_loc = def_loc;
    list->macro_traces[id].call_loc = call_loc;
    list->macro_traces[id].parent = parent;
    return id;
}

void zeus_token_list_mark_trace(ZeusTokenList *list, uint32_t start_tok,
                               uint32_t end_tok, uint32_t trace_id) {
    if (list == NULL || trace_id == UINT32_MAX || end_tok <= start_tok) { return; }
    if (list->trace_range_count > 0u) {
        ZeusTokTraceRange *last = &list->trace_ranges[list->trace_range_count - 1u];
        if (last->trace_id == trace_id && last->end_tok == start_tok) {
            last->end_tok = end_tok;
            return;
        }
    }
    if (list->trace_range_count >= list->trace_range_cap) {
        uint32_t ncap = list->trace_range_cap != 0u ? list->trace_range_cap * 2u : 64u;
        ZeusTokTraceRange *nr = (ZeusTokTraceRange *)zeus_realloc_array(list->trace_ranges,
                                                                     (size_t)ncap,
                                                                     sizeof(ZeusTokTraceRange));
        if (nr == NULL) { return; }
        list->trace_ranges = nr;
        list->trace_range_cap = ncap;
    }
    uint32_t idx = list->trace_range_count++;
    list->trace_ranges[idx].start_tok = start_tok;
    list->trace_ranges[idx].end_tok = end_tok;
    list->trace_ranges[idx].trace_id = trace_id;
}

uint32_t zeus_token_list_find_trace(const ZeusTokenList *list, uint32_t tok_idx) {
    if (list == NULL || list->trace_range_count == 0u) { return UINT32_MAX; }
    uint32_t lo = 0u, hi = list->trace_range_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        const ZeusTokTraceRange *r = &list->trace_ranges[mid];
        if (tok_idx < r->start_tok) {
            hi = mid;
        } else if (tok_idx >= r->end_tok) {
            lo = mid + 1u;
        } else {
            return r->trace_id;
        }
    }
    return UINT32_MAX;
}

void zeus_token_list_free(ZeusTokenList *list) {
    if (list == NULL) {
        return;
    }
    free(list->data);
    free((void *)list->files);
    free(list->file_flags);
    free(list->macro_traces);
    free(list->trace_ranges);
    list->data = NULL;
    list->count = 0u;
    list->cap = 0u;
    list->files = NULL;
    list->file_flags = NULL;
    list->file_count = 0u;
    list->file_cap = 0u;
    list->macro_traces = NULL;
    list->macro_trace_count = 0u;
    list->macro_trace_cap = 0u;
    list->trace_ranges = NULL;
    list->trace_range_count = 0u;
    list->trace_range_cap = 0u;
}

const char *zeus_token_kind_name(ZeusTokenKind kind) {
    switch (kind) {
        case TOK_EOF: return "EOF";
        case TOK_IDENT: return "IDENT";
        case TOK_INT_LIT: return "INT";
        case TOK_FLOAT_LIT: return "FLOAT";
        case TOK_CHAR_LIT: return "CHAR";
        case TOK_STR_LIT: return "STR";
        case TOK_KW_AUTO: return "auto";
        case TOK_KW_BREAK: return "break";
        case TOK_KW_CASE: return "case";
        case TOK_KW_CHAR: return "char";
        case TOK_KW_CONST: return "const";
        case TOK_KW_CONTINUE: return "continue";
        case TOK_KW_DEFAULT: return "default";
        case TOK_KW_DO: return "do";
        case TOK_KW_DOUBLE: return "double";
        case TOK_KW_ELSE: return "else";
        case TOK_KW_ENUM: return "enum";
        case TOK_KW_EXTERN: return "extern";
        case TOK_KW_FLOAT: return "float";
        case TOK_KW_FOR: return "for";
        case TOK_KW_GOTO: return "goto";
        case TOK_KW_IF: return "if";
        case TOK_KW_INLINE: return "inline";
        case TOK_KW_INT: return "int";
        case TOK_KW_LONG: return "long";
        case TOK_KW_REGISTER: return "register";
        case TOK_KW_RESTRICT: return "restrict";
        case TOK_KW_RETURN: return "return";
        case TOK_KW_SHORT: return "short";
        case TOK_KW_SIGNED: return "signed";
        case TOK_KW_SIZEOF: return "sizeof";
        case TOK_KW_STATIC: return "static";
        case TOK_KW_STRUCT: return "struct";
        case TOK_KW_SWITCH: return "switch";
        case TOK_KW_TYPEDEF: return "typedef";
        case TOK_KW_UNION: return "union";
        case TOK_KW_UNSIGNED: return "unsigned";
        case TOK_KW_VOID: return "void";
        case TOK_KW_VOLATILE: return "volatile";
        case TOK_KW_WHILE: return "while";
        case TOK_KW_ALIGNAS: return "_Alignas";
        case TOK_KW_ALIGNOF: return "_Alignof";
        case TOK_KW_ATOMIC: return "_Atomic";
        case TOK_KW_BOOL: return "_Bool";
        case TOK_KW_GENERIC: return "_Generic";
        case TOK_KW_NORETURN: return "_Noreturn";
        case TOK_KW_STATIC_ASSERT: return "_Static_assert";
        case TOK_KW_THREAD_LOCAL: return "_Thread_local";
        case TOK_KW_TRUE: return "true";
        case TOK_KW_FALSE: return "false";
        case TOK_KW_NULLPTR: return "nullptr";
        case TOK_KW_TYPEOF: return "typeof";
        case TOK_KW_TYPEOF_UNQUAL: return "typeof_unqual";
        case TOK_KW_CONSTEXPR: return "constexpr";
        case TOK_LPAREN: return "(";
        case TOK_RPAREN: return ")";
        case TOK_LBRACKET: return "[";
        case TOK_RBRACKET: return "]";
        case TOK_LBRACE: return "{";
        case TOK_RBRACE: return "}";
        case TOK_COMMA: return ",";
        case TOK_SEMI: return ";";
        case TOK_COLON: return ":";
        case TOK_QUESTION: return "?";
        case TOK_DOT: return ".";
        case TOK_ARROW: return "->";
        case TOK_ELLIPSIS: return "...";
        case TOK_PLUS: return "+";
        case TOK_MINUS: return "-";
        case TOK_STAR: return "*";
        case TOK_SLASH: return "/";
        case TOK_PERCENT: return "%";
        case TOK_AMP: return "&";
        case TOK_PIPE: return "|";
        case TOK_CARET: return "^";
        case TOK_TILDE: return "~";
        case TOK_BANG: return "!";
        case TOK_LT: return "<";
        case TOK_GT: return ">";
        case TOK_ASSIGN: return "=";
        case TOK_INC: return "++";
        case TOK_DEC: return "--";
        case TOK_SHL: return "<<";
        case TOK_SHR: return ">>";
        case TOK_LE: return "<=";
        case TOK_GE: return ">=";
        case TOK_EQ: return "==";
        case TOK_NE: return "!=";
        case TOK_LAND: return "&&";
        case TOK_LOR: return "||";
        case TOK_PLUS_ASSIGN: return "+=";
        case TOK_MINUS_ASSIGN: return "-=";
        case TOK_STAR_ASSIGN: return "*=";
        case TOK_SLASH_ASSIGN: return "/=";
        case TOK_PERCENT_ASSIGN: return "%=";
        case TOK_AMP_ASSIGN: return "&=";
        case TOK_PIPE_ASSIGN: return "|=";
        case TOK_CARET_ASSIGN: return "^=";
        case TOK_SHL_ASSIGN: return "<<=";
        case TOK_SHR_ASSIGN: return ">>=";
        case TOK_HASH: return "#";
        case TOK_HASHHASH: return "##";
        case TOK_PRAGMA_PACK: return "#pragma pack";
        case TOK_PRAGMA_SAFEC: return "#pragma safec";
        case TOK_PRAGMA_VIS: return "#pragma GCC visibility";
        default: return "KW";
    }
}

void zeus_tokens_dump(const ZeusTokenList *list, FILE *out) {
    ZEUS_ASSERT(list != NULL && out != NULL);
    for (size_t i = 0; i < list->count; i++) {
        const ZeusToken *t = &list->data[i];
        ZeusSourceLoc loc = zeus_token_loc(list, t);
        fprintf(out, "%4u:%-3u %-8s", loc.line, loc.col, zeus_token_kind_name((ZeusTokenKind)t->kind));
        if (t->kind == TOK_IDENT && t->text.ptr != NULL) {
            fprintf(out, " %s", t->text.ptr);
        } else if (t->kind == TOK_INT_LIT || t->kind == TOK_CHAR_LIT) {
            fprintf(out, " %llu", (unsigned long long)t->int_val);
        } else if (t->kind == TOK_FLOAT_LIT) {
            fprintf(out, " %g", t->float_val);
        } else if (t->kind == TOK_STR_LIT && t->text.ptr != NULL) {
            fprintf(out, " \"%s\"", t->text.ptr);
        }
        fputc('\n', out);
    }
}
