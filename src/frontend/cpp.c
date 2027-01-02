#include "frontend/cpp_internal.h"
#include "frontend/builtin_headers.h"

/* Strict ISO C11 SWAR 8-byte newline scanner for large block comments (e.g. SQLite banners). */
static void count_newlines_swar(const char *base, const char *p, const char *end,
                                uint32_t *line, size_t *line_start) {
    const uint64_t nl_mask = UINT64_C(0x0a0a0a0a0a0a0a0a);
    const uint64_t lo_ones = UINT64_C(0x0101010101010101);
    const uint64_t hi_bits = UINT64_C(0x8080808080808080);
    uint32_t nl_cnt = 0u;
    const char *last_hit_p = NULL;
    while (p + 8 <= end) {
        uint64_t w = 0u;
        memcpy(&w, p, 8u);
        uint64_t x = w ^ nl_mask;
        uint64_t hit = (x - lo_ones) & ~x & hi_bits;
        if (hit != 0u) {
            nl_cnt += (uint32_t)(((hit >> 7) * lo_ones) >> 56);
            last_hit_p = p;
        }
        p += 8;
    }
    const char *tail_nl = NULL;
    while (p < end) {
        if (*p == '\n') {
            nl_cnt++;
            tail_nl = p;
        }
        p++;
    }
    if (nl_cnt != 0u) {
        *line += nl_cnt;
        if (tail_nl != NULL) {
            *line_start = (size_t)(tail_nl - base) + 1u;
        } else if (last_hit_p != NULL) {
            for (size_t k = 8u; k-- > 0u;) {
                if (last_hit_p[k] == '\n') {
                    *line_start = (size_t)((last_hit_p + k) - base) + 1u;
                    break;
                }
            }
        }
    }
}

/* Single-pass SWAR scanner for C block comments: locates block-comment end while counting newlines. */
static bool scan_block_comment_swar(const char *s, size_t len, size_t cstart, size_t next_sp,
                                    uint32_t *line, size_t *line_start, size_t *out_after) {
    const uint64_t nl_mask = UINT64_C(0x0a0a0a0a0a0a0a0a);
    const uint64_t sl_mask = UINT64_C(0x2f2f2f2f2f2f2f2f);
    const uint64_t lo_ones = UINT64_C(0x0101010101010101);
    const uint64_t hi_bits = UINT64_C(0x8080808080808080);
    size_t limit = len < next_sp ? len : next_sp;
    size_t p = cstart;
    uint32_t nl_cnt = 0u;
    size_t last_nl_word = SIZE_MAX;
    size_t last_nl_byte = SIZE_MAX;

    while (p + 8u <= limit) {
        uint64_t w = 0u;
        memcpy(&w, s + p, 8u);
        uint64_t xs = w ^ sl_mask;
        uint64_t hit_sl = (xs - lo_ones) & ~xs & hi_bits;
        if (hit_sl != 0u) {
            for (size_t k = 0u; k < 8u; k++) {
                char ch = s[p + k];
                if (ch == '\n') {
                    nl_cnt++;
                    last_nl_byte = p + k;
                    last_nl_word = SIZE_MAX;
                } else if (ch == '/' && (p + k) > cstart && s[p + k - 1u] == '*') {
                    if (nl_cnt != 0u) {
                        *line += nl_cnt;
                        if (last_nl_byte != SIZE_MAX) {
                            *line_start = last_nl_byte + 1u;
                        } else if (last_nl_word != SIZE_MAX) {
                            for (size_t j = 8u; j-- > 0u;) {
                                if (s[last_nl_word + j] == '\n') {
                                    *line_start = last_nl_word + j + 1u;
                                    break;
                                }
                            }
                        }
                    }
                    *out_after = p + k + 1u;
                    return true;
                }
            }
            p += 8u;
            continue;
        }
        uint64_t xn = w ^ nl_mask;
        uint64_t hit_nl = (xn - lo_ones) & ~xn & hi_bits;
        if (hit_nl != 0u) {
            nl_cnt += (uint32_t)(((hit_nl >> 7) * lo_ones) >> 56);
            last_nl_word = p;
            last_nl_byte = SIZE_MAX;
        }
        p += 8u;
    }
    while (p < limit) {
        char ch = s[p];
        if (ch == '\n') {
            nl_cnt++;
            last_nl_byte = p;
            last_nl_word = SIZE_MAX;
        } else if (ch == '/' && p > cstart && s[p - 1u] == '*') {
            if (nl_cnt != 0u) {
                *line += nl_cnt;
                if (last_nl_byte != SIZE_MAX) {
                    *line_start = last_nl_byte + 1u;
                } else if (last_nl_word != SIZE_MAX) {
                    for (size_t j = 8u; j-- > 0u;) {
                        if (s[last_nl_word + j] == '\n') {
                            *line_start = last_nl_word + j + 1u;
                            break;
                        }
                    }
                }
            }
            *out_after = p + 1u;
            return true;
        }
        p++;
    }
    return false;
}

/* Fast unambiguous single-character punctuator lookup table (0 = multi-char or non-punct) */
static const uint8_t k_single_punct[256] = {
    ['('] = TOK_LPAREN,   [')'] = TOK_RPAREN,
    ['['] = TOK_LBRACKET, [']'] = TOK_RBRACKET,
    ['{'] = TOK_LBRACE,   ['}'] = TOK_RBRACE,
    [','] = TOK_COMMA,    [';'] = TOK_SEMI,
    ['?'] = TOK_QUESTION, ['~'] = TOK_TILDE
};

/* Fast character class table:
 * bit 0 = identifier start, bit 1 = identifier cont, bit 2 = digit, bit 3 = horiz ws */
static const uint8_t k_fast_cc[256] = {
    [' '] = 8u, ['\t'] = 8u, ['\r'] = 8u, ['\v'] = 8u, ['\f'] = 8u,
    ['0'] = 6u, ['1'] = 6u, ['2'] = 6u, ['3'] = 6u, ['4'] = 6u,
    ['5'] = 6u, ['6'] = 6u, ['7'] = 6u, ['8'] = 6u, ['9'] = 6u,
    ['A'] = 3u, ['B'] = 3u, ['C'] = 3u, ['D'] = 3u, ['E'] = 3u, ['F'] = 3u, ['G'] = 3u,
    ['H'] = 3u, ['I'] = 3u, ['J'] = 3u, ['K'] = 3u, ['L'] = 3u, ['M'] = 3u, ['N'] = 3u,
    ['O'] = 3u, ['P'] = 3u, ['Q'] = 3u, ['R'] = 3u, ['S'] = 3u, ['T'] = 3u, ['U'] = 3u,
    ['V'] = 3u, ['W'] = 3u, ['X'] = 3u, ['Y'] = 3u, ['Z'] = 3u, ['_'] = 3u, ['$'] = 3u,
    ['a'] = 3u, ['b'] = 3u, ['c'] = 3u, ['d'] = 3u, ['e'] = 3u, ['f'] = 3u, ['g'] = 3u,
    ['h'] = 3u, ['i'] = 3u, ['j'] = 3u, ['k'] = 3u, ['l'] = 3u, ['m'] = 3u, ['n'] = 3u,
    ['o'] = 3u, ['p'] = 3u, ['q'] = 3u, ['r'] = 3u, ['s'] = 3u, ['t'] = 3u, ['u'] = 3u,
    ['v'] = 3u, ['w'] = 3u, ['x'] = 3u, ['y'] = 3u, ['z'] = 3u
};


static uint32_t cpp_parse_u32(const char *s, size_t len) {
    if (s == NULL) {
        return 0u;
    }
    uint64_t val = 0u;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            break;
        }
        uint64_t d = (uint64_t)(c - '0');
        if (val > ((uint64_t)UINT32_MAX - d) / 10u) {
            return UINT32_MAX;
        }
        val = val * 10u + d;
    }
    return (uint32_t)val;
}

bool cpp_consume_macro_token_slow(CppState *cpp, ZeusSourceLoc loc) {
    if (!cpp->token_limit_hit) {
        cpp->token_limit_hit = true;
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, loc,
                      "maximum macro expansion token limit exceeded");
        cpp->had_error = true;
    }
    return false;
}


bool is_protected_safec_macro(const char *name) {
    if (name == NULL || name[0] == '\0') { return false; }
    static const char *const k_protected[] = {
        "_Owned", "_Owned_handle", "_Owned_by", "_Take", "_Static", "_Unchecked",
        "_Noescape", "_Empties", "_Inits", "_Inits_on_zero", "_Consumes_on_nonnull",
        "_Until_next_call", "_View", "_Interface", "_Make_interface", "_Private",
        "_Tagged_union", "_When", "_Guarded_by", "_Pt_guarded_by", "_Requires_lock", "_Acquires_lock",
        "_Releases_lock", "_Requires", "_Acquires", "_Releases", "_Excludes",
        "_Acquired_before", "_Acquired_after", "_Lock_rank", "_Capability", "_In_pool", "_In_pool_of",
        "_Resets_pool", "_Zeroed", "_Send", "_Pre", "_Post", "_Pure", "_Nodiscard", "_Must_use",
        "_Deprecated", "_Allow_deprecated", "_In", "_Out", "_Inout", "_No_padding",
        "_No_recurse", "_Must_init", "_Distinct", "__bounds_proven",
        "_No_bounds_checks", "__unsafe", "__counted_by", "__counted_by_or_null",
        "__sized_by", "__sized_by_or_null", "__ended_by", "__terminated_by",
        "__null_terminated", "__single", "__indexable", "__bidi_indexable",
        "__unsafe_indexable", "_Nullable", "_Nonnull", "_Null_unspecified",
        "_Set", "_Slice", "__unsafe_forge_single", "__unsafe_forge_bidi_indexable",
        "__unsafe_forge_null_terminated", "__null_terminated_to_indexable",
        "__SAFE_C__", "_LIBC_COUNT", "_LIBC_SIZE", "_LIBC_CSTR", "_LIBC_BOUNDS_H_"
    };
    for (size_t i = 0u; i < sizeof(k_protected) / sizeof(k_protected[0]); i++) {
        if (strcmp(name, k_protected[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* ---------- HideSet helpers (Prosser algorithm) ---------- */


static bool cpp_hex_val(unsigned char c, uint32_t *out) {
    if (c >= '0' && c <= '9') { *out = (uint32_t)(c - '0'); return true; }
    if (c >= 'a' && c <= 'f') { *out = (uint32_t)(c - 'a' + 10); return true; }
    if (c >= 'A' && c <= 'F') { *out = (uint32_t)(c - 'A' + 10); return true; }
    return false;
}

static bool cpp_is_ucn_at(const char *s, size_t len, size_t pos, uint32_t *out_cp, size_t *out_adv) {
    if (pos + 5u >= len || s[pos] != '\\') { return false; }
    size_t digits = 0u;
    if (s[pos + 1u] == 'u') { digits = 4u; }
    else if (s[pos + 1u] == 'U') { digits = 8u; }
    else { return false; }
    if (pos + 2u + digits > len) { return false; }
    uint32_t cp = 0u;
    for (size_t i = 0u; i < digits; i++) {
        uint32_t d = 0u;
        if (!cpp_hex_val((unsigned char)s[pos + 2u + i], &d)) { return false; }
        cp = (cp << 4) | d;
    }
    if (cp > 0x10ffffu || (cp >= 0xd800u && cp <= 0xdfffu)) { return false; }
    if (out_cp != NULL) { *out_cp = cp; }
    if (out_adv != NULL) { *out_adv = 2u + digits; }
    return true;
}

/* C11 6.4.3: Scan identifier containing UTF-8 bytes (>= 0x80) or UCNs (\uXXXX / \UXXXXXXXX)
 * and canonicalize UCNs into UTF-8 before interning. */
static ZeusStr cpp_scan_ext_ident(ZeusInterner *interner, const char *s, size_t len,
                                 size_t start, size_t *io_pos) {
    char stack_buf[256];
    stack_buf[0] = '\0';
    char *buf = stack_buf;
    size_t cap = sizeof(stack_buf);
    size_t w = 0u;
    size_t pos = start;
    while (pos < len) {
        unsigned char ch = (unsigned char)s[pos];
        uint32_t cp = 0u;
        size_t adv = 0u;
        if ((k_fast_cc[ch] & 2u) != 0u || ch >= 0x80u) {
            if (w + 1u >= cap) {
                size_t ncap = cap * 2u;
                char *nb = (char *)malloc(ncap);
                ZEUS_ASSERT(nb != NULL);
                memcpy(nb, buf, w);
                if (buf != stack_buf) { free(buf); }
                buf = nb;
                cap = ncap;
            }
            buf[w++] = (char)ch;
            pos++;
        } else if (ch == '\\' && cpp_is_ucn_at(s, len, pos, &cp, &adv)) {
            if (w + 4u >= cap) {
                size_t ncap = cap * 2u;
                char *nb = (char *)malloc(ncap);
                ZEUS_ASSERT(nb != NULL);
                memcpy(nb, buf, w);
                if (buf != stack_buf) { free(buf); }
                buf = nb;
                cap = ncap;
            }
            if (cp < 0x80u) {
                buf[w++] = (char)cp;
            } else if (cp < 0x800u) {
                buf[w++] = (char)(0xc0u | (cp >> 6));
                buf[w++] = (char)(0x80u | (cp & 0x3fu));
            } else if (cp < 0x10000u) {
                buf[w++] = (char)(0xe0u | (cp >> 12));
                buf[w++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
                buf[w++] = (char)(0x80u | (cp & 0x3fu));
            } else {
                buf[w++] = (char)(0xf0u | (cp >> 18));
                buf[w++] = (char)(0x80u | ((cp >> 12) & 0x3fu));
                buf[w++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
                buf[w++] = (char)(0x80u | (cp & 0x3fu));
            }
            pos += adv;
        } else {
            break;
        }
    }
    *io_pos = pos;
    ZeusStr res = zeus_intern_n(interner, buf, w);
    if (buf != stack_buf) { free(buf); }
    return res;
}


bool pp_tok_is_punct(const PpTok *t, const char *s) {
    if (t == NULL || t->kind != PP_PUNCT) {
        return false;
    }
    size_t n = strlen(s);
    if (t->raw_len == n && memcmp(t->raw, s, n) == 0) {
        return true;
    }
    /* C11 6.4.6p3 digraph equivalents for '#' and '##' */
    if (n == 1u && s[0] == '#' && t->raw_len == 2u && memcmp(t->raw, "%:", 2u) == 0) {
        return true;
    }
    if (n == 2u && s[0] == '#' && s[1] == '#' && t->raw_len == 4u &&
        memcmp(t->raw, "%:%:", 4u) == 0) {
        return true;
    }
    return false;
}

/* In-place Translation Phases 1-2 (splice backslash-newlines) on a mutable buffer */
static const char *splice_lines_in_place(ZeusArena *arena, char *buf, size_t len, size_t *out_len,
                                         uint32_t **out_splices, uint32_t *out_splice_count) {
    /* Strip leading UTF-8 BOM (EF BB BF) emitted by Windows editors / PowerShell */
    if (len >= 3u && (unsigned char)buf[0] == 0xefu &&
        (unsigned char)buf[1] == 0xbbu && (unsigned char)buf[2] == 0xbfu) {
        buf += 3;
        len -= 3u;
    }
    char *first_splice = NULL;
    size_t scan = 0u;
    while (scan < len) {
        char *bs = (char *)memchr(buf + scan, '\\', len - scan);
        if (bs == NULL) { break; }
        size_t p = (size_t)(bs - buf);
        if ((p + 1u < len && buf[p + 1u] == '\n') ||
            (p + 2u < len && buf[p + 1u] == '\r' && buf[p + 2u] == '\n')) {
            first_splice = bs;
            break;
        }
        scan = p + 1u;
    }
    if (first_splice == NULL) {
        *out_len = len;
        *out_splices = NULL;
        *out_splice_count = 0u;
        return buf;
    }
    uint32_t *splices = NULL;
    uint32_t splice_count = 0u;
    uint32_t splice_cap = 0u;

    size_t i = (size_t)(first_splice - buf);
    size_t w = i;
    while (i < len) {
        char *bs = (char *)memchr(buf + i, '\\', len - i);
        if (bs == NULL) {
            size_t rem = len - i;
            if (rem > 0u && w != i) { memmove(buf + w, buf + i, rem); }
            w += rem;
            break;
        }
        size_t chunk = (size_t)(bs - (buf + i));
        if (chunk > 0u) {
            if (w != i) { memmove(buf + w, buf + i, chunk); }
            w += chunk;
            i += chunk;
        }
        if (i + 1u < len && buf[i + 1u] == '\n') {
            if (splice_count >= splice_cap) {
                uint32_t ncap = splice_cap != 0u ? splice_cap * 2u : 32u;
                uint32_t *ns = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, ncap);
                if (splice_count > 0u) { memcpy(ns, splices, sizeof(uint32_t) * splice_count); }
                splices = ns;
                splice_cap = ncap;
            }
            splices[splice_count++] = (uint32_t)w;
            i += 2u;
            continue;
        }
        if (i + 2u < len && buf[i + 1u] == '\r' && buf[i + 2u] == '\n') {
            if (splice_count >= splice_cap) {
                uint32_t ncap = splice_cap != 0u ? splice_cap * 2u : 32u;
                uint32_t *ns = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, ncap);
                if (splice_count > 0u) { memcpy(ns, splices, sizeof(uint32_t) * splice_count); }
                splices = ns;
                splice_cap = ncap;
            }
            splices[splice_count++] = (uint32_t)w;
            i += 3u;
            continue;
        }
        buf[w++] = buf[i++];
    }
    buf[w] = '\0';
    *out_len = w;
    *out_splices = splices;
    *out_splice_count = splice_count;
    return buf;
}

/* Preprocess Translation Phases 1-2 (splice backslash-newlines) into arena buffer */
static const char *splice_lines(ZeusArena *arena, const char *src, size_t len, size_t *out_len,
                                uint32_t **out_splices, uint32_t *out_splice_count) {
    /* Strip leading UTF-8 BOM (EF BB BF) emitted by Windows editors / PowerShell */
    if (len >= 3u && (unsigned char)src[0] == 0xefu &&
        (unsigned char)src[1] == 0xbbu && (unsigned char)src[2] == 0xbfu) {
        src += 3;
        len -= 3u;
    }
    /* Fast path: scan with memchr for any actual `\\\n` or `\\\r\n` before allocating! */
    const char *first_splice = NULL;
    size_t scan = 0u;
    while (scan < len) {
        const char *bs = (const char *)memchr(src + scan, '\\', len - scan);
        if (bs == NULL) { break; }
        size_t p = (size_t)(bs - src);
        if ((p + 1u < len && src[p + 1u] == '\n') ||
            (p + 2u < len && src[p + 1u] == '\r' && src[p + 2u] == '\n')) {
            first_splice = bs;
            break;
        }
        scan = p + 1u;
    }
    if (first_splice == NULL) {
        *out_len = len;
        *out_splices = NULL;
        *out_splice_count = 0u;
        return src;
    }
    char *dst = (char *)zeus_arena_alloc_aligned(arena, len + 2u, 1u);
    ZEUS_ASSERT(dst != NULL);
    uint32_t *splices = NULL;
    uint32_t splice_count = 0u;
    uint32_t splice_cap = 0u;

    size_t i = (size_t)(first_splice - src);
    if (i > 0u) {
        memcpy(dst, src, i);
    }
    size_t w = i;
    while (i < len) {
        const char *bs = (const char *)memchr(src + i, '\\', len - i);
        if (bs == NULL) {
            size_t rem = len - i;
            memcpy(dst + w, src + i, rem);
            w += rem;
            break;
        }
        size_t chunk = (size_t)(bs - (src + i));
        if (chunk > 0u) {
            memcpy(dst + w, src + i, chunk);
            w += chunk;
            i += chunk;
        }
        if (i + 1u < len && src[i + 1u] == '\n') {
            if (splice_count >= splice_cap) {
                uint32_t ncap = splice_cap != 0u ? splice_cap * 2u : 32u;
                uint32_t *ns = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, ncap);
                if (splice_count > 0u) { memcpy(ns, splices, sizeof(uint32_t) * splice_count); }
                splices = ns;
                splice_cap = ncap;
            }
            splices[splice_count++] = (uint32_t)w;
            i += 2u;
            continue;
        }
        if (i + 2u < len && src[i + 1u] == '\r' && src[i + 2u] == '\n') {
            if (splice_count >= splice_cap) {
                uint32_t ncap = splice_cap != 0u ? splice_cap * 2u : 32u;
                uint32_t *ns = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, ncap);
                if (splice_count > 0u) { memcpy(ns, splices, sizeof(uint32_t) * splice_count); }
                splices = ns;
                splice_cap = ncap;
            }
            splices[splice_count++] = (uint32_t)w;
            i += 3u;
            continue;
        }
        dst[w++] = src[i++];
    }
    dst[w] = '\0';
    *out_len = w;
    *out_splices = splices;
    *out_splice_count = splice_count;
    return dst;
}

PpTok *pp_lex_buffer(CppState *cpp, const char *filename, const char *src, size_t raw_len) {
    size_t len = 0u;
    uint32_t *splices = NULL;
    uint32_t splice_count = 0u;
    uint32_t splice_idx = 0u;
    const char *s = splice_lines(cpp->arena, src, raw_len, &len, &splices, &splice_count);
    const char *interned_file = filename != NULL ? zeus_arena_strdup(cpp->arena, filename) : "<mem>";

    PpTok head;
    memset(&head, 0, sizeof(head));
    PpTok *tail = &head;

    size_t pos = 0u;
    size_t line_start = 0u;
    uint32_t line = 1u;
    bool at_bol = true;
    bool has_space = false;

    while (pos < len) {
        if (splice_idx < splice_count) {
            while (splice_idx < splice_count && (size_t)splices[splice_idx] <= pos) {
                line++;
                splice_idx++;
            }
        }
        unsigned char c = (unsigned char)s[pos];

        if ((k_fast_cc[c] & 8u) != 0u) {
            pos++;
            while (pos < len && (k_fast_cc[(unsigned char)s[pos]] & 8u) != 0u) {
                pos++;
            }
            has_space = true;
            continue;
        }
        if (c == '\n') {
            pos++;
            line++;
            line_start = pos;
            at_bol = true;
            has_space = true;
            continue;
        }

        /* Comments */
        if (c == '/' && pos + 1u < len) {
            if (s[pos + 1u] == '/') {
                pos += 2u;
                const char *nl = (const char *)memchr(s + pos, '\n', len - pos);
                pos = nl != NULL ? (size_t)(nl - s) : len;
                has_space = true;
                continue;
            }
            if (s[pos + 1u] == '*') {
                ZeusSourceLoc cloc = {interned_file, line, (uint32_t)(pos - line_start + 1u),
                                     (uint32_t)pos, 2u};
                size_t cstart = pos + 2u;
                size_t scan = cstart + 1u;
                bool closed = false;
                while (scan < len) {
                    const char *slash = (const char *)memchr(s + scan, '/', len - scan);
                    if (slash == NULL) {
                        break;
                    }
                    size_t slp = (size_t)(slash - s);
                    if (s[slp - 1u] == '*') {
                        count_newlines_swar(s, s + cstart, s + (slp - 1u), &line, &line_start);
                        pos = slp + 1u;
                        closed = true;
                        break;
                    }
                    scan = slp + 1u;
                }
                if (!closed) {
                    pos = len;
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, cloc, "unterminated block comment");
                    cpp->had_error = true;
                }
                has_space = true;
                continue;
            }
        }

        size_t start = pos;
        uint32_t start_line = line;
        uint32_t start_col = (uint32_t)(start - line_start + 1u);
        PpTok *tok = pp_alloc_tok(cpp);
        tok->tok_kind = 0u;
        tok->at_bol = at_bol;
        tok->has_space = has_space;
        tok->hideset = NULL;
        tok->next = NULL;
        at_bol = false;
        has_space = false;

        if (((k_fast_cc[c] & 1u) != 0u || c >= 0x80u ||
             (c == '\\' && cpp_is_ucn_at(s, len, pos, NULL, NULL))) &&
            !((c == 'L' || c == 'u' || c == 'U') && pos + 1u < len &&
              (s[pos + 1u] == '"' || s[pos + 1u] == '\'' ||
               (c == 'u' && s[pos + 1u] == '8' && pos + 2u < len &&
                (s[pos + 2u] == '"' || s[pos + 2u] == '\''))))) {
            if ((k_fast_cc[c] & 1u) != 0u) {
                pos++;
                while (pos < len && (k_fast_cc[(unsigned char)s[pos]] & 2u) != 0u) {
                    pos++;
                }
            }
            if (pos == start || (pos < len && ((unsigned char)s[pos] >= 0x80u ||
                                               (s[pos] == '\\' && cpp_is_ucn_at(s, len, pos, NULL, NULL))))) {
                tok->ident = cpp_scan_ext_ident(cpp->interner, s, len, start, &pos);
            } else {
                tok->ident = zeus_intern_n(cpp->interner, s + start, pos - start);
            }
            tok->kind = PP_IDENT;
        } else if ((k_fast_cc[c] & 4u) != 0u ||
                   (c == '.' && pos + 1u < len && (k_fast_cc[(unsigned char)s[pos + 1u]] & 4u) != 0u)) {
            pos++;
            while (pos < len) {
                unsigned char ch = (unsigned char)s[pos];
                if ((k_fast_cc[ch] & 2u) != 0u || ch == '.') {
                    if ((ch == 'e' || ch == 'E' || ch == 'p' || ch == 'P') &&
                        pos + 1u < len && (s[pos + 1u] == '+' || s[pos + 1u] == '-')) {
                        pos += 2u;
                    } else {
                        pos++;
                    }
                } else if (cpp->c23_mode && ch == '\'' && pos + 1u < len &&
                           (k_fast_cc[(unsigned char)s[pos + 1u]] & 2u) != 0u) {
                    pos += 2u;
                } else {
                    break;
                }
            }
            tok->kind = PP_NUMBER;
            tok->ident.ptr = NULL;
            tok->ident.len = 0u;
            tok->ident.hash = 0u;
        } else if ((c == '"' || c == '\'') ||
                   ((c == 'L' || c == 'u' || c == 'U') && pos + 1u < len &&
                    (s[pos + 1u] == '"' || s[pos + 1u] == '\'')) ||
                   (c == 'u' && pos + 2u < len && s[pos + 1u] == '8' &&
                    (s[pos + 2u] == '"' || s[pos + 2u] == '\''))) {
            if (c == 'u' && pos + 2u < len && s[pos + 1u] == '8' &&
                (s[pos + 2u] == '"' || s[pos + 2u] == '\'')) {
                pos += 2u;
            } else if (c != '"' && c != '\'') {
                pos++;
            }
            char quote = s[pos++];
            while (pos < len && s[pos] != quote && s[pos] != '\n') {
                if (s[pos] == '\\' && pos + 1u < len) {
                    pos += 2u;
                } else {
                    pos++;
                }
            }
            if (pos < len && s[pos] == quote) {
                pos++;
            }
            tok->kind = quote == '"' ? PP_STR : PP_CHAR;
            tok->ident.ptr = NULL;
            tok->ident.len = 0u;
            tok->ident.hash = 0u;
        } else {
            tok->kind = PP_PUNCT;
            tok->ident.ptr = NULL;
            tok->ident.len = 0u;
            tok->ident.hash = 0u;
            size_t step = 1u;
            ZeusTokenKind pk = TOK_EOF;
            switch (c) {
                case '(': pk = TOK_LPAREN; break;
                case ')': pk = TOK_RPAREN; break;
                case '[': pk = TOK_LBRACKET; break;
                case ']': pk = TOK_RBRACKET; break;
                case '{': pk = TOK_LBRACE; break;
                case '}': pk = TOK_RBRACE; break;
                case ',': pk = TOK_COMMA; break;
                case ';': pk = TOK_SEMI; break;
                case ':':
                    if (pos + 1u < len && s[pos + 1u] == '>') { step = 2u; pk = TOK_RBRACKET; }
                    else { pk = TOK_COLON; }
                    break;
                case '?': pk = TOK_QUESTION; break;
                case '~': pk = TOK_TILDE; break;
                default: {
                    char c1 = (pos + 1u < len) ? s[pos + 1u] : '\0';
                    if (c == '<' && c1 == ':') { step = 2u; pk = TOK_LBRACKET; }
                    else if (c == '<' && c1 == '%') { step = 2u; pk = TOK_LBRACE; }
                    else if (c == '%' && c1 == '>') { step = 2u; pk = TOK_RBRACE; }
                    else if (c == '%' && c1 == ':') {
                        if (pos + 3u < len && s[pos + 2u] == '%' && s[pos + 3u] == ':') { step = 4u; }
                        else { step = 2u; }
                    } else if (c1 == '=') {
                        switch (c) {
                            case '=': step = 2u; pk = TOK_EQ; break;
                            case '!': step = 2u; pk = TOK_NE; break;
                            case '<': step = 2u; pk = TOK_LE; break;
                            case '>': step = 2u; pk = TOK_GE; break;
                            case '+': step = 2u; pk = TOK_PLUS_ASSIGN; break;
                            case '-': step = 2u; pk = TOK_MINUS_ASSIGN; break;
                            case '*': step = 2u; pk = TOK_STAR_ASSIGN; break;
                            case '/': step = 2u; pk = TOK_SLASH_ASSIGN; break;
                            case '%': step = 2u; pk = TOK_PERCENT_ASSIGN; break;
                            case '&': step = 2u; pk = TOK_AMP_ASSIGN; break;
                            case '|': step = 2u; pk = TOK_PIPE_ASSIGN; break;
                            case '^': step = 2u; pk = TOK_CARET_ASSIGN; break;
                            default: break;
                        }
                    } else if (c == '-' && c1 == '>') { step = 2u; pk = TOK_ARROW; }
                    else if (c == '-' && c1 == '-') { step = 2u; pk = TOK_DEC; }
                    else if (c == '+' && c1 == '+') { step = 2u; pk = TOK_INC; }
                    else if (c == '#' && c1 == '#') { step = 2u; }
                    else if (c == '&' && c1 == '&') { step = 2u; pk = TOK_LAND; }
                    else if (c == '|' && c1 == '|') { step = 2u; pk = TOK_LOR; }
                    else if (c == '<' && c1 == '<') {
                        if (pos + 2u < len && s[pos + 2u] == '=') { step = 3u; pk = TOK_SHL_ASSIGN; }
                        else { step = 2u; pk = TOK_SHL; }
                    } else if (c == '>' && c1 == '>') {
                        if (pos + 2u < len && s[pos + 2u] == '=') { step = 3u; pk = TOK_SHR_ASSIGN; }
                        else { step = 2u; pk = TOK_SHR; }
                    } else if (c == '.' && c1 == '.' && pos + 2u < len && s[pos + 2u] == '.') {
                        step = 3u; pk = TOK_ELLIPSIS;
                    } else {
                        switch (c) {
                            case '.': pk = TOK_DOT; break;
                            case '+': pk = TOK_PLUS; break;
                            case '-': pk = TOK_MINUS; break;
                            case '*': pk = TOK_STAR; break;
                            case '/': pk = TOK_SLASH; break;
                            case '%': pk = TOK_PERCENT; break;
                            case '&': pk = TOK_AMP; break;
                            case '|': pk = TOK_PIPE; break;
                            case '^': pk = TOK_CARET; break;
                            case '!': pk = TOK_BANG; break;
                            case '=': pk = TOK_ASSIGN; break;
                            case '<': pk = TOK_LT; break;
                            case '>': pk = TOK_GT; break;
                            default: break;
                        }
                    }
                    break;
                }
            }
            tok->tok_kind = (uint8_t)pk;
            pos += step;
        }

        tok->raw = s + start;
        tok->raw_len = (uint32_t)(pos - start);
        tok->loc.filename = interned_file;
        tok->loc.line = start_line;
        tok->loc.col = start_col;
        tok->loc.offset = (uint32_t)start;
        tok->loc.length = tok->raw_len;

        tail->next = tok;
        tail = tok;
    }

    return head.next;
}

/* ---------- Macro Table ---------- */


static bool is_marked_once(const CppState *cpp, const char *path) {
    for (const OnceFile *cur = cpp->once_files; cur != NULL; cur = cur->next) {
        if (strcmp(cur->path, path) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_guarded_skip(const CppState *cpp, const char *path) {
    if (is_marked_once(cpp, path)) {
        return true;
    }
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    for (const GuardFile *cur = cpp->guard_buckets[h]; cur != NULL; cur = cur->next) {
        if (strcmp(cur->path, path) == 0) {
            return cpp_find_macro(cpp, cur->guard) != NULL;
        }
    }
    return false;
}

static void register_include_guard(CppState *cpp, const char *path, ZeusStr guard) {
    if (path == NULL || guard.ptr == NULL) { return; }
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    for (GuardFile *cur = cpp->guard_buckets[h]; cur != NULL; cur = cur->next) {
        if (strcmp(cur->path, path) == 0) {
            cur->guard = guard;
            return;
        }
    }
    GuardFile *g = ZEUS_ARENA_NEW(cpp->arena, GuardFile);
    g->path = zeus_arena_strdup(cpp->arena, path);
    g->guard = guard;
    g->next = cpp->guard_buckets[h];
    cpp->guard_buckets[h] = g;
}

static CachedFile *find_cached_file(const CppState *cpp, const char *path) {
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    for (CachedFile *cf = cpp->file_buckets[h]; cf != NULL; cf = cf->next) {
        if (strcmp(cf->path, path) == 0) {
            return cf;
        }
    }
    return NULL;
}

static CachedFile *put_cached_file_heap(CppState *cpp, const char *path, char *raw, size_t raw_len) {
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    CachedFile *cf = ZEUS_ARENA_NEW(cpp->arena, CachedFile);
    cf->path = path;
    cf->heap_buf = raw;
    cf->spliced = splice_lines_in_place(cpp->arena, raw, raw_len, &cf->spliced_len,
                                        &cf->splices, &cf->splice_count);
    cf->next = cpp->file_buckets[h];
    cpp->file_buckets[h] = cf;
    cf->all_next = cpp->all_cached_files;
    cpp->all_cached_files = cf;
    return cf;
}

static CachedFile *put_cached_file_borrowed(CppState *cpp, const char *path,
                                            const char *raw, size_t raw_len) {
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    CachedFile *cf = ZEUS_ARENA_NEW(cpp->arena, CachedFile);
    cf->path = path;
    cf->heap_buf = NULL; /* Owned by external file_cache_cb (never freed by cpp_free_state) */
    cf->spliced = splice_lines(cpp->arena, raw, raw_len, &cf->spliced_len,
                               &cf->splices, &cf->splice_count);
    cf->next = cpp->file_buckets[h];
    cpp->file_buckets[h] = cf;
    cf->all_next = cpp->all_cached_files;
    cpp->all_cached_files = cf;
    return cf;
}

static bool is_neg_cached_path(const CppState *cpp, const char *path) {
    if (cpp->neg_buckets == NULL) { return false; }
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    for (const NegPathEntry *e = cpp->neg_buckets[h]; e != NULL; e = e->next) {
        if (strcmp(e->path, path) == 0) { return true; }
    }
    return false;
}

static void put_neg_cached_path(CppState *cpp, const char *path) {
    if (cpp->neg_buckets == NULL) {
        cpp->neg_buckets = ZEUS_ARENA_NEW_ARRAY(cpp->arena, NegPathEntry *, CPP_INC_BUCKETS);
        if (cpp->neg_buckets == NULL) { return; }
    }
    uint32_t h = zeus_hash_bytes_inline(path, strlen(path)) & (CPP_INC_BUCKETS - 1u);
    NegPathEntry *e = ZEUS_ARENA_NEW(cpp->arena, NegPathEntry);
    e->path = zeus_arena_strdup(cpp->arena, path);
    e->next = cpp->neg_buckets[h];
    cpp->neg_buckets[h] = e;
}

static void mark_once(CppState *cpp, const char *path) {
    if (path == NULL || is_marked_once(cpp, path)) {
        return;
    }
    OnceFile *n = ZEUS_ARENA_NEW(cpp->arena, OnceFile);
    n->path = zeus_arena_strdup(cpp->arena, path);
    n->next = cpp->once_files;
    cpp->once_files = n;
}

static char *read_file_to_heap(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    /* Fast path for small headers (< 16 KiB, ~95% of OS system headers):
     * avoids 2x fseek + ftell syscalls per header! */
    char stack_buf[16384];
    size_t first = fread(stack_buf, 1u, sizeof(stack_buf), fp);
    if (first < sizeof(stack_buf)) {
        bool err = ferror(fp) != 0;
        fclose(fp);
        if (err) { return NULL; }
        char *buf = (char *)malloc(first + 1u);
        if (buf == NULL) { return NULL; }
        if (first > 0u) { memcpy(buf, stack_buf, first); }
        buf[first] = '\0';
        *out_len = first;
        return buf;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0 || (size_t)sz < first || fseek(fp, (long)first, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    size_t len = (size_t)sz;
    char *buf = (char *)malloc(len + 1u);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    memcpy(buf, stack_buf, first);
    size_t rem = len - first;
    if (rem > 0u && fread(buf + first, 1u, rem, fp) != rem) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    buf[len] = '\0';
    fclose(fp);
    *out_len = len;
    return buf;
}

/* Normalize './', '../', and Windows '\' separators so #pragma once & MI-opt match equivalent paths. */
static void normalize_inc_path(const char *in, char *out, size_t out_cap) {
    const char *segs[128];
    size_t seg_lens[128];
    uint32_t seg_cnt = 0u;
    bool is_abs = (in[0] == '/' || in[0] == '\\');
    bool has_drive = (in[0] != '\0' && in[1] == ':' &&
                      ((in[0] >= 'A' && in[0] <= 'Z') || (in[0] >= 'a' && in[0] <= 'z')));
    const char *p = in;
    while (*p != '\0') {
        while (*p == '/' || *p == '\\') { p++; }
        if (*p == '\0') { break; }
        const char *start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') { p++; }
        size_t slen = (size_t)(p - start);
        if (slen == 1u && start[0] == '.') {
            continue;
        }
        if (slen == 2u && start[0] == '.' && start[1] == '.') {
            uint32_t min_keep = has_drive ? 1u : 0u;
            if (seg_cnt > min_keep && !(seg_lens[seg_cnt - 1u] == 2u &&
                                        segs[seg_cnt - 1u][0] == '.' && segs[seg_cnt - 1u][1] == '.')) {
                seg_cnt--;
                continue;
            }
            if (is_abs || has_drive) { continue; }
        }
        if (seg_cnt < 128u) {
            segs[seg_cnt] = start;
            seg_lens[seg_cnt] = slen;
            seg_cnt++;
        }
    }
    size_t w = 0u;
    if (is_abs && w + 1u < out_cap) { out[w++] = '/'; }
    for (uint32_t i = 0u; i < seg_cnt; i++) {
        if (i > 0u && w + 1u < out_cap) { out[w++] = '/'; }
        size_t n = seg_lens[i];
        if (w + n >= out_cap) { n = out_cap - 1u - w; }
        memcpy(out + w, segs[i], n);
        w += n;
    }
    if (w == 0u && out_cap > 1u) { out[w++] = '.'; }
    out[w] = '\0';
}

static bool path_needs_normalize(const char *p) {
    if (p[0] == '.' && (p[1] == '/' || p[1] == '\\' || p[1] == '\0' ||
                        (p[1] == '.' && (p[2] == '/' || p[2] == '\\' || p[2] == '\0')))) {
        return true;
    }
    for (; *p != '\0'; p++) {
        if (*p == '\\' || (*p == '/' && (p[1] == '/' || p[1] == '.'))) {
            return true;
        }
    }
    return false;
}

static char *try_resolve_candidate(CppState *cpp, const char *candidate,
                                   size_t *out_len, char **out_contents) {
    char norm_buf[1024];
    const char *norm = candidate;
    if (path_needs_normalize(candidate)) {
        normalize_inc_path(candidate, norm_buf, sizeof(norm_buf));
        norm = norm_buf;
    }
    if (is_guarded_skip(cpp, norm)) {
        if (out_len != NULL) { *out_len = 0u; }
        if (out_contents != NULL) { *out_contents = NULL; }
        return zeus_arena_strdup(cpp->arena, norm);
    }
    CachedFile *cf = find_cached_file(cpp, norm);
    if (cf != NULL && cf->spliced != NULL) {
        if (out_len != NULL) { *out_len = cf->spliced_len; }
        if (out_contents != NULL) { *out_contents = (char *)(uintptr_t)cf->spliced; }
        return (char *)(uintptr_t)cf->path;
    }
    if (is_neg_cached_path(cpp, norm)) {
        return NULL;
    }
    if (cpp->opts != NULL && cpp->opts->file_cache_cb != NULL) {
        const char *cbuf = NULL;
        size_t clen = 0u;
        bool cnot_found = false;
        if (cpp->opts->file_cache_cb(norm, &cbuf, &clen, &cnot_found, cpp->opts->file_cache_ud)) {
            if (cnot_found) {
                put_neg_cached_path(cpp, norm);
                return NULL;
            }
            if (out_contents == NULL) {
                return zeus_arena_strdup(cpp->arena, norm);
            }
            if (cbuf != NULL) {
                char *owned = zeus_arena_strdup(cpp->arena, norm);
                CachedFile *ncf = put_cached_file_borrowed(cpp, owned, cbuf, clen);
                *out_len = ncf->spliced_len;
                *out_contents = (char *)(uintptr_t)ncf->spliced;
                return owned;
            }
        }
    }
    if (out_contents == NULL) {
        FILE *fp = fopen(norm, "rb");
        if (fp != NULL) {
            fclose(fp);
            return zeus_arena_strdup(cpp->arena, norm);
        }
        put_neg_cached_path(cpp, norm);
        return NULL;
    }
    char *data = read_file_to_heap(norm, out_len);
    if (data != NULL) {
        char *owned = zeus_arena_strdup(cpp->arena, norm);
        CachedFile *ncf = put_cached_file_heap(cpp, owned, data, *out_len);
        *out_len = ncf->spliced_len;
        *out_contents = (char *)(uintptr_t)ncf->spliced;
        return owned;
    }
    put_neg_cached_path(cpp, norm);
    return NULL;
}

#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
static bool is_zeus_builtin_header(const CppState *cpp, const char *inc_name) {
    if (inc_name == NULL) { return false; }
    switch (inc_name[0]) {
        case 'f': return strcmp(inc_name, "float.h") == 0;
        case 'i': return strcmp(inc_name, "intrin.h") == 0 ||
                         strcmp(inc_name, "inttypes.h") == 0 ||
                         strcmp(inc_name, "iso646.h") == 0;
        case 'l': return strcmp(inc_name, "limits.h") == 0;
        case 'm':
            return strcmp(inc_name, "mm_malloc.h") == 0 ||
                   (cpp != NULL && cpp->target != NULL && cpp->target->os == ZEUS_OS_WINDOWS &&
                    strcmp(inc_name, "math.h") == 0);
        case 's':
            return strcmp(inc_name, "safec.h") == 0 ||
                   strcmp(inc_name, "stdalign.h") == 0 || strcmp(inc_name, "stdarg.h") == 0 ||
                   strcmp(inc_name, "stdatomic.h") == 0 || strcmp(inc_name, "stdbool.h") == 0 ||
                   strcmp(inc_name, "stdckdint.h") == 0 ||
                   strcmp(inc_name, "stddef.h") == 0 || strcmp(inc_name, "stdint.h") == 0 ||
                   strcmp(inc_name, "stdnoreturn.h") == 0;
        case 't': return strcmp(inc_name, "threads.h") == 0;
        case 'u': return strcmp(inc_name, "uchar.h") == 0;
        case 'v': return strcmp(inc_name, "vadefs.h") == 0;
        case 'z': return strcmp(inc_name, "zeus_pure_mem.h") == 0;
        default: return false;
    }
}
#endif

static char *try_resolve_memory_header(CppState *cpp, const char *vpath,
                                       const char *src, size_t len,
                                       size_t *out_len, char **out_contents) {
    if (is_guarded_skip(cpp, vpath)) {
        if (out_len != NULL) { *out_len = 0u; }
        if (out_contents != NULL) { *out_contents = NULL; }
        return zeus_arena_strdup(cpp->arena, vpath);
    }
    CachedFile *cf = find_cached_file(cpp, vpath);
    if (cf != NULL && cf->spliced != NULL) {
        if (out_len != NULL) { *out_len = cf->spliced_len; }
        if (out_contents != NULL) { *out_contents = (char *)(uintptr_t)cf->spliced; }
        return (char *)(uintptr_t)cf->path;
    }
    if (out_contents == NULL) {
        return zeus_arena_strdup(cpp->arena, vpath);
    }
    char *copy = (char *)malloc(len + 1u);
    if (copy == NULL) { return NULL; }
    if (len > 0u) { memcpy(copy, src, len); }
    copy[len] = '\0';
    char *owned = zeus_arena_strdup(cpp->arena, vpath);
    CachedFile *ncf = put_cached_file_heap(cpp, owned, copy, len);
    if (out_len != NULL) { *out_len = ncf->spliced_len; }
    *out_contents = (char *)(uintptr_t)ncf->spliced;
    return owned;
}

static const ZeusEmbeddedHeader *find_embedded_for_inc(const char *inc_name) {
    if (inc_name == NULL || inc_name[0] == '\0') { return NULL; }
    const char *lookup = inc_name;
    if (strncmp(inc_name, "<builtin>/", 10u) == 0) {
        lookup = inc_name + 10u;
    }
    return zeus_find_embedded_header(lookup);
}

static bool is_system_framework_dir(const char *dir) {
    if (dir == NULL) { return false; }
    return strstr(dir, "/System/Library/Frameworks") != NULL ||
           strstr(dir, "/System/Library/SubFrameworks") != NULL ||
           strstr(dir, "/Library/Frameworks") != NULL ||
           strstr(dir, ".sdk/") != NULL ||
           strstr(dir, "/SDKs/") != NULL;
}

static bool is_under_configured_sys_dir(const CppState *cpp, const char *path) {
    if (path == NULL) { return false; }
    if (strncmp(path, "<builtin>/", 10u) == 0) { return true; }
    if (cpp->opts != NULL) {
        for (size_t i = cpp->opts->user_include_count; i < cpp->opts->include_path_count; i++) {
            const char *dir = cpp->opts->include_paths[i];
            if (dir == NULL || dir[0] == '\0') { continue; }
            size_t dlen = strlen(dir);
            while (dlen > 1u && (dir[dlen - 1u] == '/' || dir[dlen - 1u] == '\\')) { dlen--; }
            if (strncmp(path, dir, dlen) == 0 &&
                (path[dlen] == '/' || path[dlen] == '\\' || path[dlen] == '\0')) {
                return true;
            }
        }
        if (cpp->opts->framework_paths != NULL) {
            for (size_t i = 0u; i < cpp->opts->framework_path_count; i++) {
                const char *dir = cpp->opts->framework_paths[i];
                if (dir == NULL || dir[0] == '\0') { continue; }
                if (i < cpp->opts->user_framework_count && !is_system_framework_dir(dir)) { continue; }
                size_t dlen = strlen(dir);
                while (dlen > 1u && (dir[dlen - 1u] == '/' || dir[dlen - 1u] == '\\')) { dlen--; }
                if (strncmp(path, dir, dlen) == 0 &&
                    (path[dlen] == '/' || path[dlen] == '\\' || path[dlen] == '\0')) {
                    return true;
                }
            }
        }
    }
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
    {
        const char *bdir = ZEUS_BUILTIN_INCLUDE_DIR;
        size_t blen = strlen(bdir);
        while (blen > 1u && (bdir[blen - 1u] == '/' || bdir[blen - 1u] == '\\')) { blen--; }
        if (strncmp(path, bdir, blen) == 0 &&
            (path[blen] == '/' || path[blen] == '\\' || path[blen] == '\0')) {
            return true;
        }
    }
#endif
    return false;
}

char *resolve_include_path_ex(CppState *cpp, const char *cur_file,
                                     const char *inc_name, bool is_angled, bool is_next,
                                     int start_dir_idx, size_t *out_len, char **out_contents,
                                     bool *out_is_sys, int *out_dir_idx) {
    char candidate[1024];
    if (out_is_sys != NULL) { *out_is_sys = is_angled; }
    if (out_dir_idx != NULL) { *out_dir_idx = -1; }

    /* -2. In-memory host-registered virtual headers (always checked FIRST, zero FS I/O) */
    if (!is_next && inc_name != NULL && cpp->opts != NULL && cpp->opts->virtual_header_count > 0u) {
        for (size_t i = 0u; i < cpp->opts->virtual_header_count; i++) {
            const ZeusCppVirtualHeader *vh = &cpp->opts->virtual_headers[i];
            if (vh->name != NULL && strcmp(vh->name, inc_name) == 0) {
                char vpath[1024];
                int vn = snprintf(vpath, sizeof(vpath), "<virtual>/%s", vh->name);
                if (vn > 0 && (size_t)vn < sizeof(vpath)) {
                    char *res = try_resolve_memory_header(cpp, vpath, vh->src != NULL ? vh->src : "",
                                                          vh->len, out_len, out_contents);
                    if (res != NULL) {
                        if (out_is_sys != NULL) { *out_is_sys = false; }
                        if (out_dir_idx != NULL) { *out_dir_idx = -2; }
                        return res;
                    }
                }
            }
        }
    }

    /* -1. Strict filesystem-include sandbox: NEVER open/stat host filesystem!
     * Only resolve embedded freestanding C11 headers + embedded safec.h in memory. */
    if (cpp->opts != NULL && cpp->opts->no_fs_includes) {
        if (!is_next) {
            const ZeusEmbeddedHeader *eh = find_embedded_for_inc(inc_name);
            if (eh != NULL) {
                char bpath[256];
                int bn = snprintf(bpath, sizeof(bpath), "<builtin>/%s", eh->name);
                if (bn > 0 && (size_t)bn < sizeof(bpath)) {
                    char *res = try_resolve_memory_header(cpp, bpath, eh->data, eh->len,
                                                          out_len, out_contents);
                    if (res != NULL) {
                        if (out_is_sys != NULL) { *out_is_sys = true; }
                        if (out_dir_idx != NULL) { *out_dir_idx = -3; }
                        return res;
                    }
                }
            }
        }
        return NULL;
    }

    /* Explicit <builtin>/... force-include resolves directly in memory even outside sandbox */
    if (!is_next && inc_name != NULL && strncmp(inc_name, "<builtin>/", 10u) == 0) {
        const ZeusEmbeddedHeader *eh = find_embedded_for_inc(inc_name);
        if (eh != NULL) {
            char *res = try_resolve_memory_header(cpp, inc_name, eh->data, eh->len,
                                                  out_len, out_contents);
            if (res != NULL) {
                if (out_is_sys != NULL) { *out_is_sys = true; }
                if (out_dir_idx != NULL) { *out_dir_idx = -3; }
                return res;
            }
        }
        return NULL;
    }

    if (inc_name != NULL && inc_name[0] == '/') {
        char *r = try_resolve_candidate(cpp, inc_name, out_len, out_contents);
        if (r != NULL && out_is_sys != NULL) {
            *out_is_sys = is_under_configured_sys_dir(cpp, r);
        }
        return r;
    }

    size_t inc_len = (inc_name != NULL) ? strlen(inc_name) : 0u;
    uint32_t inc_h = (is_angled && !is_next && inc_name != NULL)
                         ? (zeus_hash_bytes_inline(inc_name, inc_len) & (CPP_INC_BUCKETS - 1u))
                         : 0u;

    /* 0. O(1) hash cache for angled system includes (not used for #include_next) */
    if (is_angled && !is_next && inc_name != NULL) {
        for (const IncCacheEntry *e = cpp->inc_buckets[inc_h]; e != NULL; e = e->next) {
            if (strcmp(e->inc_name, inc_name) == 0) {
                if (out_is_sys != NULL) { *out_is_sys = e->is_sys; }
                if (out_dir_idx != NULL) { *out_dir_idx = e->inc_dir_idx; }
                if (is_guarded_skip(cpp, e->resolved)) {
                    if (out_len != NULL) { *out_len = 0u; }
                    if (out_contents != NULL) { *out_contents = NULL; }
                    return (char *)(uintptr_t)e->resolved;
                }
                CachedFile *cf = find_cached_file(cpp, e->resolved);
                if (cf != NULL && cf->spliced != NULL) {
                    if (out_len != NULL) { *out_len = cf->spliced_len; }
                    if (out_contents != NULL) { *out_contents = (char *)(uintptr_t)cf->spliced; }
                    return (char *)(uintptr_t)cf->path;
                }
                return try_resolve_candidate(cpp, e->resolved, out_len, out_contents);
            }
        }
    }

    /* 1. For "header.h", search current file's directory first (skipped for #include_next) */
    if (!is_angled && !is_next && cur_file != NULL) {
        bool cur_is_sys = ((cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u);
        const char *slash = strrchr(cur_file, '/');
        const char *bslash = strrchr(cur_file, '\\');
        if (bslash != NULL && (slash == NULL || bslash > slash)) { slash = bslash; }
        if (slash != NULL) {
            size_t dir_len = (size_t)(slash - cur_file);
            if (dir_len + 1u + inc_len + 1u < sizeof(candidate)) {
                memcpy(candidate, cur_file, dir_len);
                candidate[dir_len] = '/';
                memcpy(candidate + dir_len + 1u, inc_name, inc_len + 1u);
                char *res = try_resolve_candidate(cpp, candidate, out_len, out_contents);
                if (res != NULL) {
                    if (out_is_sys != NULL) { *out_is_sys = cur_is_sys; }
                    if (out_dir_idx != NULL) { *out_dir_idx = cur_is_sys ? start_dir_idx : -1; }
                    return res;
                }
            }
        } else {
            char *res = try_resolve_candidate(cpp, inc_name, out_len, out_contents);
            if (res != NULL) {
                if (out_is_sys != NULL) { *out_is_sys = cur_is_sys; }
                if (out_dir_idx != NULL) { *out_dir_idx = cur_is_sys ? start_dir_idx : -1; }
                return res;
            }
        }
    }

    /* 2. Search configured -I and -isystem paths */
    bool searched_builtin = false;
    size_t begin_idx = (is_next && start_dir_idx >= 0) ? (size_t)(start_dir_idx + 1) : 0u;
    if (cpp->opts != NULL) {
        for (size_t i = begin_idx; i < cpp->opts->include_path_count; i++) {
            const char *dir = cpp->opts->include_paths[i];
            if (dir == NULL) { continue; }
            bool is_builtin_dir = false;
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
            if (strcmp(dir, ZEUS_BUILTIN_INCLUDE_DIR) == 0) {
                searched_builtin = true;
                is_builtin_dir = true;
                if (!is_zeus_builtin_header(cpp, inc_name)) { continue; }
            }
#endif
            size_t dir_len = strlen(dir);
            if (dir_len + 1u + inc_len + 1u < sizeof(candidate)) {
                memcpy(candidate, dir, dir_len);
                candidate[dir_len] = '/';
                memcpy(candidate + dir_len + 1u, inc_name, inc_len + 1u);
                char *res = try_resolve_candidate(cpp, candidate, out_len, out_contents);
                if (res != NULL) {
                    bool is_sys_dir = (i >= cpp->opts->user_include_count) || is_builtin_dir;
                    if (out_is_sys != NULL) { *out_is_sys = is_sys_dir; }
                    if (out_dir_idx != NULL) { *out_dir_idx = (int)i; }
                    if (is_angled && !is_next) {
                        IncCacheEntry *ent = ZEUS_ARENA_NEW(cpp->arena, IncCacheEntry);
                        ent->inc_name = zeus_arena_strdup(cpp->arena, inc_name);
                        ent->resolved = res;
                        ent->is_sys = is_sys_dir;
                        ent->inc_dir_idx = (int)i;
                        ent->next = cpp->inc_buckets[inc_h];
                        cpp->inc_buckets[inc_h] = ent;
                    }
                    return res;
                }
            }
            /* Relocatable binary fallback: when ZEUS_BUILTIN_INCLUDE_DIR does not exist
             * on the host filesystem (e.g. Homebrew/tarball install or moved tree), serve
             * the in-memory embedded freestanding header at this exact priority slot so it
             * still precedes sysroot headers (e.g. MinGW vadefs.h) and preserves #include_next. */
            if (is_builtin_dir) {
                const ZeusEmbeddedHeader *eh = find_embedded_for_inc(inc_name);
                if (eh != NULL) {
                    char bpath[256];
                    int bn = snprintf(bpath, sizeof(bpath), "<builtin>/%s", eh->name);
                    if (bn > 0 && (size_t)bn < sizeof(bpath)) {
                        char *res = try_resolve_memory_header(cpp, bpath, eh->data, eh->len,
                                                              out_len, out_contents);
                        if (res != NULL) {
                            if (out_is_sys != NULL) { *out_is_sys = true; }
                            if (out_dir_idx != NULL) { *out_dir_idx = (int)i; }
                            if (is_angled && !is_next) {
                                IncCacheEntry *ent = ZEUS_ARENA_NEW(cpp->arena, IncCacheEntry);
                                ent->inc_name = zeus_arena_strdup(cpp->arena, inc_name);
                                ent->resolved = res;
                                ent->is_sys = true;
                                ent->inc_dir_idx = (int)i;
                                ent->next = cpp->inc_buckets[inc_h];
                                cpp->inc_buckets[inc_h] = ent;
                            }
                            return res;
                        }
                    }
                }
            }
        }
    }

    /* 2b. macOS framework header search (<Framework/Header.h> or "Framework/Header.h") */
    if (inc_name != NULL) {
        const char *fw_slash = strchr(inc_name, '/');
        if (fw_slash != NULL && fw_slash > inc_name && fw_slash[1] != '\0') {
            size_t fw_name_len = (size_t)(fw_slash - inc_name);
            const char *sub_hdr = fw_slash + 1;
            size_t fw_base = (cpp->opts != NULL ? cpp->opts->include_path_count : 0u) + 1u;

            /* Sub-framework lookup when including from inside an umbrella .framework */
            if (!is_next && cur_file != NULL && fw_name_len < sizeof(candidate)) {
                const char *scan = cur_file;
                while ((scan = strstr(scan, ".framework/")) != NULL) {
                    size_t root_len = (size_t)(scan - cur_file) + 10u; /* include ".framework" */
                    if (root_len < sizeof(candidate)) {
                        int n = snprintf(candidate, sizeof(candidate),
                                         "%.*s/Frameworks/%.*s.framework/Headers/%s",
                                         (int)root_len, cur_file,
                                         (int)fw_name_len, inc_name, sub_hdr);
                        if (n > 0 && (size_t)n < sizeof(candidate)) {
                            char *res = try_resolve_candidate(cpp, candidate, out_len, out_contents);
                            if (res != NULL) {
                                bool is_sys_fw = ((cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u) ||
                                                 is_system_framework_dir(res);
                                if (out_is_sys != NULL) { *out_is_sys = is_sys_fw; }
                                if (out_dir_idx != NULL) { *out_dir_idx = start_dir_idx; }
                                if (is_angled) {
                                    IncCacheEntry *ent = ZEUS_ARENA_NEW(cpp->arena, IncCacheEntry);
                                    ent->inc_name = zeus_arena_strdup(cpp->arena, inc_name);
                                    ent->resolved = res;
                                    ent->is_sys = is_sys_fw;
                                    ent->inc_dir_idx = start_dir_idx;
                                    ent->next = cpp->inc_buckets[inc_h];
                                    cpp->inc_buckets[inc_h] = ent;
                                }
                                return res;
                            }
                        }
                    }
                    scan += 11;
                }
            }

            /* Search configured -F / -iframework / default SDK framework directories */
            if (cpp->opts != NULL && cpp->opts->framework_paths != NULL &&
                cpp->opts->framework_path_count > 0u && fw_name_len < sizeof(candidate)) {
                size_t fw_begin = (is_next && begin_idx > fw_base) ? (begin_idx - fw_base) : 0u;
                for (size_t i = fw_begin; i < cpp->opts->framework_path_count; i++) {
                    const char *dir = cpp->opts->framework_paths[i];
                    if (dir == NULL || dir[0] == '\0') { continue; }
                    size_t dlen = strlen(dir);
                    while (dlen > 1u && (dir[dlen - 1u] == '/' || dir[dlen - 1u] == '\\')) {
                        dlen--;
                    }
                    if (dlen >= sizeof(candidate)) { continue; }
                    int n = snprintf(candidate, sizeof(candidate),
                                     "%.*s/%.*s.framework/Headers/%s",
                                     (int)dlen, dir,
                                     (int)fw_name_len, inc_name, sub_hdr);
                    if (n > 0 && (size_t)n < sizeof(candidate)) {
                        char *res = try_resolve_candidate(cpp, candidate, out_len, out_contents);
                        if (res != NULL) {
                            bool is_sys_fw = (i >= cpp->opts->user_framework_count) ||
                                             is_system_framework_dir(dir);
                            if (out_is_sys != NULL) { *out_is_sys = is_sys_fw; }
                            if (out_dir_idx != NULL) { *out_dir_idx = (int)(fw_base + i); }
                            if (is_angled && !is_next) {
                                IncCacheEntry *ent = ZEUS_ARENA_NEW(cpp->arena, IncCacheEntry);
                                ent->inc_name = zeus_arena_strdup(cpp->arena, inc_name);
                                ent->resolved = res;
                                ent->is_sys = is_sys_fw;
                                ent->inc_dir_idx = (int)(fw_base + i);
                                ent->next = cpp->inc_buckets[inc_h];
                                cpp->inc_buckets[inc_h] = ent;
                            }
                            return res;
                        }
                    }
                }
            }
        }
    }

    /* 3. Bundled ZEUS freestanding headers (skip if already searched via -I or past it in #include_next) */
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
    size_t builtin_sentinel = cpp->opts != NULL ? cpp->opts->include_path_count : 0u;
    if (!searched_builtin && (!is_next || begin_idx <= builtin_sentinel)) {
        int n = snprintf(candidate, sizeof(candidate), "%s/%s", ZEUS_BUILTIN_INCLUDE_DIR, inc_name);
        if (n > 0 && (size_t)n < sizeof(candidate)) {
            char *res = try_resolve_candidate(cpp, candidate, out_len, out_contents);
            if (res != NULL) {
                if (out_is_sys != NULL) { *out_is_sys = true; }
                if (out_dir_idx != NULL) { *out_dir_idx = (int)builtin_sentinel; }
                if (is_angled && !is_next) {
                    IncCacheEntry *ent = ZEUS_ARENA_NEW(cpp->arena, IncCacheEntry);
                    ent->inc_name = zeus_arena_strdup(cpp->arena, inc_name);
                    ent->resolved = res;
                    ent->is_sys = true;
                    ent->inc_dir_idx = (int)builtin_sentinel;
                    ent->next = cpp->inc_buckets[inc_h];
                    cpp->inc_buckets[inc_h] = ent;
                }
                return res;
            }
        }
    }
#else
    (void)searched_builtin;
#endif

    /* 3b. In-memory embedded freestanding headers fallback (for relocatable .app / iOS bundles
     * where ZEUS_BUILTIN_INCLUDE_DIR does not exist on the target machine's filesystem). */
    size_t emb_sentinel = cpp->opts != NULL ? cpp->opts->include_path_count : 0u;
    if (!is_next || begin_idx <= emb_sentinel) {
        const ZeusEmbeddedHeader *eh = find_embedded_for_inc(inc_name);
        if (eh != NULL) {
            char bpath[256];
            int bn = snprintf(bpath, sizeof(bpath), "<builtin>/%s", eh->name);
            if (bn > 0 && (size_t)bn < sizeof(bpath)) {
                char *res = try_resolve_memory_header(cpp, bpath, eh->data, eh->len,
                                                      out_len, out_contents);
                if (res != NULL) {
                    if (out_is_sys != NULL) { *out_is_sys = true; }
                    if (out_dir_idx != NULL) { *out_dir_idx = (int)emb_sentinel; }
                    return res;
                }
            }
        }
    }

    return NULL;
}

/* ---------- Single-Pass Streaming Preprocessor & Directive Engine ---------- */

typedef struct PpCursor {
    const char *s;
    size_t len;
    size_t pos;
    size_t line_start;
    uint32_t line;
    int64_t line_delta;
    const char *filename;
    const uint32_t *splices;
    uint32_t splice_count;
    uint32_t splice_idx;
    bool at_bol;
    bool has_space;
} PpCursor;


char *resolve_include_path(CppState *cpp, const char *cur_file,
                           const char *inc_name, bool is_angled,
                           size_t *out_len, char **out_contents, bool *out_is_sys) {
    return resolve_include_path_ex(cpp, cur_file, inc_name, is_angled, false, -1,
                                   out_len, out_contents, out_is_sys, NULL);
}

static uint32_t pp_cur_adj_line(const PpCursor *cur, uint32_t raw_line) {
    int64_t adj = (int64_t)raw_line + cur->line_delta;
    return adj > 0 ? (uint32_t)adj : 1u;
}

static void pp_cur_sync_splices(PpCursor *cur) {
    while (cur->splice_idx < cur->splice_count && (size_t)cur->splices[cur->splice_idx] <= cur->pos) {
        cur->line++;
        cur->splice_idx++;
    }
}

static void pp_cur_skip_ws_comments(CppState *cpp, PpCursor *cur, bool stop_at_nl) {
    const char *s = cur->s;
    size_t len = cur->len;
    while (cur->pos < len) {
        if (cur->splice_idx < cur->splice_count) {
            pp_cur_sync_splices(cur);
        }
        unsigned char c = (unsigned char)s[cur->pos];
        if ((k_fast_cc[c] & 8u) != 0u) {
            cur->pos++;
            while (cur->pos + 8u <= len) {
                uint64_t sw = 0u;
                memcpy(&sw, s + cur->pos, 8u);
                if (sw != UINT64_C(0x2020202020202020)) { break; }
                cur->pos += 8u;
            }
            while (cur->pos < len && (k_fast_cc[(unsigned char)s[cur->pos]] & 8u) != 0u) {
                cur->pos++;
            }
            cur->has_space = true;
            continue;
        }
        if (c == '\n') {
            if (stop_at_nl) { return; }
            cur->pos++;
            cur->line++;
            cur->line_start = cur->pos;
            cur->at_bol = true;
            cur->has_space = true;
            continue;
        }
        if (c == '/' && cur->pos + 1u < len) {
            if (s[cur->pos + 1u] == '/') {
                cur->pos += 2u;
                const char *nl = (const char *)memchr(s + cur->pos, '\n', len - cur->pos);
                cur->pos = nl != NULL ? (size_t)(nl - s) : len;
                cur->has_space = true;
                continue;
            }
            if (s[cur->pos + 1u] == '*') {
                ZeusSourceLoc cloc = {cur->filename, pp_cur_adj_line(cur, cur->line),
                                     (uint32_t)(cur->pos - cur->line_start + 1u),
                                     (uint32_t)cur->pos, 2u};
                size_t cstart = cur->pos + 2u;
                size_t scan = cstart + 1u;
                bool closed = false;
                while (scan < len) {
                    const char *slash = (const char *)memchr(s + scan, '/', len - scan);
                    if (slash == NULL) { break; }
                    size_t slp = (size_t)(slash - s);
                    if (s[slp - 1u] == '*') {
                        count_newlines_swar(s, s + cstart, s + (slp - 1u),
                                            &cur->line, &cur->line_start);
                        cur->pos = slp + 1u;
                        closed = true;
                        break;
                    }
                    scan = slp + 1u;
                }
                if (!closed) {
                    cur->pos = len;
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, cloc, "unterminated block comment");
                    cpp->had_error = true;
                }
                cur->has_space = true;
                continue;
            }
        }
        break;
    }
}

static inline size_t swar_find_nl(const char *s, size_t pos, size_t lim) {
    while (pos + 8u <= lim) {
        uint64_t w = 0u;
        memcpy(&w, s + pos, 8u);
        uint64_t x = w ^ UINT64_C(0x0a0a0a0a0a0a0a0a);
        if (((x - UINT64_C(0x0101010101010101)) & ~x & UINT64_C(0x8080808080808080)) != 0u) {
            break;
        }
        pos += 8u;
    }
    while (pos < lim && s[pos] != '\n') { pos++; }
    return pos;
}

static inline size_t swar_find_nl_or_slash(const char *s, size_t pos, size_t lim, bool *has_slash) {
    *has_slash = false;
    while (pos + 8u <= lim) {
        uint64_t w = 0u;
        memcpy(&w, s + pos, 8u);
        uint64_t xn = w ^ UINT64_C(0x0a0a0a0a0a0a0a0a);
        uint64_t xs = w ^ UINT64_C(0x2f2f2f2f2f2f2f2f);
        uint64_t hit = (((xn - UINT64_C(0x0101010101010101)) & ~xn) |
                        ((xs - UINT64_C(0x0101010101010101)) & ~xs)) &
                       UINT64_C(0x8080808080808080);
        if (hit != 0u) { break; }
        pos += 8u;
    }
    while (pos < lim) {
        char ch = s[pos];
        if (ch == '\n') { return pos; }
        if (ch == '/') { *has_slash = true; return pos; }
        pos++;
    }
    return pos;
}

static void pp_cur_skip_inactive_line(CppState *cpp, PpCursor *cur) {
    const char *s = cur->s;
    size_t len = cur->len;
    bool has_slash = false;
    size_t line_end = swar_find_nl_or_slash(s, cur->pos, len, &has_slash);
    if (!has_slash) {
        if (line_end < len) {
            cur->pos = line_end + 1u;
            cur->line++;
            cur->line_start = cur->pos;
            cur->at_bol = true;
            cur->has_space = false;
        } else {
            cur->pos = len;
        }
        return;
    }
    while (cur->pos < len) {
        char c = s[cur->pos];
        if (c == '\n') {
            cur->pos++;
            cur->line++;
            cur->line_start = cur->pos;
            cur->at_bol = true;
            cur->has_space = false;
            return;
        }
        if (c == '/' && cur->pos + 1u < len) {
            if (s[cur->pos + 1u] == '/' || s[cur->pos + 1u] == '*') {
                pp_cur_skip_ws_comments(cpp, cur, true);
                continue;
            }
        }
        if (c == '"' || c == '\'') {
            char q = c;
            cur->pos++;
            while (cur->pos < len && s[cur->pos] != q && s[cur->pos] != '\n') {
                if (s[cur->pos] == '\\' && cur->pos + 1u < len && s[cur->pos + 1u] != '\n') {
                    cur->pos += 2u;
                } else {
                    cur->pos++;
                }
            }
            if (cur->pos < len && s[cur->pos] == q) { cur->pos++; }
            continue;
        }
        cur->pos++;
    }
}

static inline size_t pp_scan_punct(const char *s, size_t len, size_t pos, ZeusTokenKind *out_pk) {
    unsigned char c = (unsigned char)s[pos];
    char c1 = (pos + 1u < len) ? s[pos + 1u] : '\0';
    size_t step = 1u;
    ZeusTokenKind pk = TOK_EOF;
    switch (c) {
        case '=':
            if (c1 == '=') { step = 2u; pk = TOK_EQ; } else { pk = TOK_ASSIGN; }
            break;
        case '-':
            if (c1 == '>') { step = 2u; pk = TOK_ARROW; }
            else if (c1 == '-') { step = 2u; pk = TOK_DEC; }
            else if (c1 == '=') { step = 2u; pk = TOK_MINUS_ASSIGN; }
            else { pk = TOK_MINUS; }
            break;
        case '+':
            if (c1 == '+') { step = 2u; pk = TOK_INC; }
            else if (c1 == '=') { step = 2u; pk = TOK_PLUS_ASSIGN; }
            else { pk = TOK_PLUS; }
            break;
        case '.':
            if (c1 == '.' && pos + 2u < len && s[pos + 2u] == '.') { step = 3u; pk = TOK_ELLIPSIS; }
            else { pk = TOK_DOT; }
            break;
        case '*':
            if (c1 == '=') { step = 2u; pk = TOK_STAR_ASSIGN; } else { pk = TOK_STAR; }
            break;
        case '&':
            if (c1 == '&') { step = 2u; pk = TOK_LAND; }
            else if (c1 == '=') { step = 2u; pk = TOK_AMP_ASSIGN; }
            else { pk = TOK_AMP; }
            break;
        case '|':
            if (c1 == '|') { step = 2u; pk = TOK_LOR; }
            else if (c1 == '=') { step = 2u; pk = TOK_PIPE_ASSIGN; }
            else { pk = TOK_PIPE; }
            break;
        case '!':
            if (c1 == '=') { step = 2u; pk = TOK_NE; } else { pk = TOK_BANG; }
            break;
        case '<':
            if (c1 == '=') { step = 2u; pk = TOK_LE; }
            else if (c1 == '<') {
                if (pos + 2u < len && s[pos + 2u] == '=') { step = 3u; pk = TOK_SHL_ASSIGN; }
                else { step = 2u; pk = TOK_SHL; }
            } else if (c1 == ':') { step = 2u; pk = TOK_LBRACKET; }
            else if (c1 == '%') { step = 2u; pk = TOK_LBRACE; }
            else { pk = TOK_LT; }
            break;
        case '>':
            if (c1 == '=') { step = 2u; pk = TOK_GE; }
            else if (c1 == '>') {
                if (pos + 2u < len && s[pos + 2u] == '=') { step = 3u; pk = TOK_SHR_ASSIGN; }
                else { step = 2u; pk = TOK_SHR; }
            } else { pk = TOK_GT; }
            break;
        case '/':
            if (c1 == '=') { step = 2u; pk = TOK_SLASH_ASSIGN; } else { pk = TOK_SLASH; }
            break;
        case '%':
            if (c1 == '=') { step = 2u; pk = TOK_PERCENT_ASSIGN; }
            else if (c1 == '>') { step = 2u; pk = TOK_RBRACE; }
            else if (c1 == ':') {
                if (pos + 3u < len && s[pos + 2u] == '%' && s[pos + 3u] == ':') { step = 4u; }
                else { step = 2u; }
            } else { pk = TOK_PERCENT; }
            break;
        case '^':
            if (c1 == '=') { step = 2u; pk = TOK_CARET_ASSIGN; } else { pk = TOK_CARET; }
            break;
        case ':':
            if (c1 == '>') { step = 2u; pk = TOK_RBRACKET; } else { pk = TOK_COLON; }
            break;
        case '#':
            if (c1 == '#') { step = 2u; }
            break;
        case '(': pk = TOK_LPAREN; break;
        case ')': pk = TOK_RPAREN; break;
        case '[': pk = TOK_LBRACKET; break;
        case ']': pk = TOK_RBRACKET; break;
        case '{': pk = TOK_LBRACE; break;
        case '}': pk = TOK_RBRACE; break;
        case ',': pk = TOK_COMMA; break;
        case ';': pk = TOK_SEMI; break;
        case '?': pk = TOK_QUESTION; break;
        case '~': pk = TOK_TILDE; break;
        default: break;
    }
    *out_pk = pk;
    return step;
}

static PpTok *pp_cur_lex_one(CppState *cpp, PpCursor *cur, bool stop_at_nl) {
    pp_cur_skip_ws_comments(cpp, cur, stop_at_nl);
    if (cur->pos >= cur->len || (stop_at_nl && cur->s[cur->pos] == '\n')) {
        return NULL;
    }
    const char *s = cur->s;
    size_t len = cur->len;
    size_t start = cur->pos;
    uint32_t start_line = cur->line;
    uint32_t start_col = (uint32_t)(start - cur->line_start + 1u);
    unsigned char c = (unsigned char)s[cur->pos];

    PpTok *tok = pp_alloc_tok(cpp);
    tok->tok_kind = 0u;
    tok->at_bol = cur->at_bol;
    tok->has_space = cur->has_space;
    tok->hideset = NULL;
    tok->next = NULL;
    cur->at_bol = false;
    cur->has_space = false;

    if (((k_fast_cc[c] & 1u) != 0u || c >= 0x80u ||
         (c == '\\' && cpp_is_ucn_at(s, len, cur->pos, NULL, NULL))) &&
        !((c == 'L' || c == 'u' || c == 'U') && cur->pos + 1u < len &&
          (s[cur->pos + 1u] == '"' || s[cur->pos + 1u] == '\'' ||
           (c == 'u' && s[cur->pos + 1u] == '8' && cur->pos + 2u < len &&
            (s[cur->pos + 2u] == '"' || s[cur->pos + 2u] == '\''))))) {
        if ((k_fast_cc[c] & 1u) != 0u) {
            cur->pos++;
            while (cur->pos < len && (k_fast_cc[(unsigned char)s[cur->pos]] & 2u) != 0u) {
                cur->pos++;
            }
        }
        if (cur->pos == start || (cur->pos < len && ((unsigned char)s[cur->pos] >= 0x80u ||
            (s[cur->pos] == '\\' && cpp_is_ucn_at(s, len, cur->pos, NULL, NULL))))) {
            tok->ident = cpp_scan_ext_ident(cpp->interner, s, len, start, &cur->pos);
        } else {
            tok->ident = zeus_intern_n(cpp->interner, s + start, cur->pos - start);
        }
        tok->kind = PP_IDENT;
    } else if ((k_fast_cc[c] & 4u) != 0u ||
               (c == '.' && cur->pos + 1u < len && (k_fast_cc[(unsigned char)s[cur->pos + 1u]] & 4u) != 0u)) {
        cur->pos++;
        while (cur->pos < len) {
            unsigned char ch = (unsigned char)s[cur->pos];
            if ((k_fast_cc[ch] & 2u) != 0u || ch == '.') {
                if ((ch == 'e' || ch == 'E' || ch == 'p' || ch == 'P') &&
                    cur->pos + 1u < len && (s[cur->pos + 1u] == '+' || s[cur->pos + 1u] == '-')) {
                    cur->pos += 2u;
                } else {
                    cur->pos++;
                }
            } else if (cpp->c23_mode && ch == '\'' && cur->pos + 1u < len &&
                       (k_fast_cc[(unsigned char)s[cur->pos + 1u]] & 2u) != 0u) {
                cur->pos += 2u;
            } else {
                break;
            }
        }
        tok->kind = PP_NUMBER;
        tok->ident.ptr = NULL;
        tok->ident.len = 0u;
        tok->ident.hash = 0u;
    } else if ((c == '"' || c == '\'') ||
               ((c == 'L' || c == 'u' || c == 'U') && cur->pos + 1u < len &&
                (s[cur->pos + 1u] == '"' || s[cur->pos + 1u] == '\'')) ||
               (c == 'u' && cur->pos + 2u < len && s[cur->pos + 1u] == '8' &&
                (s[cur->pos + 2u] == '"' || s[cur->pos + 2u] == '\''))) {
        if (c == 'u' && cur->pos + 2u < len && s[cur->pos + 1u] == '8' &&
            (s[cur->pos + 2u] == '"' || s[cur->pos + 2u] == '\'')) {
            cur->pos += 2u;
        } else if (c != '"' && c != '\'') {
            cur->pos++;
        }
        char quote = s[cur->pos++];
        while (cur->pos < len && s[cur->pos] != quote && s[cur->pos] != '\n') {
            if (s[cur->pos] == '\\' && cur->pos + 1u < len) {
                cur->pos += 2u;
            } else {
                cur->pos++;
            }
        }
        if (cur->pos < len && s[cur->pos] == quote) {
            cur->pos++;
        }
        tok->kind = quote == '"' ? PP_STR : PP_CHAR;
        tok->ident.ptr = NULL;
        tok->ident.len = 0u;
        tok->ident.hash = 0u;
    } else {
        ZeusTokenKind pk = TOK_EOF;
        size_t step = pp_scan_punct(s, len, cur->pos, &pk);
        tok->kind = PP_PUNCT;
        tok->tok_kind = (uint8_t)pk;
        tok->ident.ptr = NULL;
        tok->ident.len = 0u;
        tok->ident.hash = 0u;
        cur->pos += step;
    }

    tok->raw = s + start;
    tok->raw_len = (uint32_t)(cur->pos - start);
    tok->loc.filename = cur->filename;
    tok->loc.line = pp_cur_adj_line(cur, start_line);
    tok->loc.col = start_col;
    tok->loc.offset = (uint32_t)start;
    tok->loc.length = tok->raw_len;
    return tok;
}

static PpTok *pp_cur_lex_line(CppState *cpp, PpCursor *cur) {
    PpTok head;
    head.next = NULL;
    PpTok *tail = &head;
    for (;;) {
        PpTok *t = pp_cur_lex_one(cpp, cur, true);
        if (t == NULL) { break; }
        tail->next = t;
        tail = t;
    }
    if (cur->pos < cur->len && cur->s[cur->pos] == '\n') {
        cur->pos++;
        cur->line++;
        cur->line_start = cur->pos;
        cur->at_bol = true;
        cur->has_space = false;
    }
    return head.next;
}

static bool pp_cur_ensure_func_args(CppState *cpp, PpCursor *cur, PpTok *inv) {
    PpTok *la = inv->next;
    while (la != NULL && la->kind == PP_END_MACRO) { la = la->next; }
    if (la == NULL) {
        PpCursor saved = *cur;
        pp_cur_skip_ws_comments(cpp, cur, false);
        if (cur->pos >= cur->len || cur->s[cur->pos] != '(') {
            *cur = saved;
            return false;
        }
        PpTok *lp = pp_cur_lex_one(cpp, cur, false);
        if (lp == NULL) { *cur = saved; return false; }
        PpTok *end_tail = inv;
        while (end_tail->next != NULL) { end_tail = end_tail->next; }
        end_tail->next = lp;
        PpTok *tail = lp;
        int depth = 1;
        while (depth > 0) {
            PpTok *t = pp_cur_lex_one(cpp, cur, false);
            if (t == NULL) { break; }
            if (pp_tok_is_char(t, '(')) { depth++; }
            else if (pp_tok_is_char(t, ')')) { depth--; }
            tail->next = t;
            tail = t;
        }
        return true;
    }
    if (!pp_tok_is_char(la, '(')) {
        return false;
    }
    int depth = 0;
    PpTok *tail = la;
    for (PpTok *p = la; p != NULL; p = p->next) {
        tail = p;
        if (pp_tok_is_char(p, '(')) { depth++; }
        else if (pp_tok_is_char(p, ')')) {
            depth--;
            if (depth == 0) { return true; }
        }
    }
    while (depth > 0) {
        PpTok *t = pp_cur_lex_one(cpp, cur, false);
        if (t == NULL) { break; }
        if (pp_tok_is_char(t, '(')) { depth++; }
        else if (pp_tok_is_char(t, ')')) { depth--; }
        tail->next = t;
        tail = t;
    }
    return true;
}

static bool pp_cur_skip_empty_func_args(CppState *cpp, PpCursor *cur, const PpMacro *m) {
    PpCursor saved = *cur;
    pp_cur_skip_ws_comments(cpp, cur, false);
    if (cur->pos >= cur->len || cur->s[cur->pos] != '(') {
        *cur = saved;
        return false;
    }
    cur->pos++;
    cur->at_bol = false;
    const char *s = cur->s;
    size_t len = cur->len;
    int depth = 1;
    uint32_t commas = 0u;
    bool has_tok = false;
    while (cur->pos < len && depth > 0) {
        unsigned char ch = (unsigned char)s[cur->pos];
        if (ch == '(') {
            depth++;
            cur->pos++;
            cur->at_bol = false;
            has_tok = true;
        } else if (ch == ')') {
            depth--;
            cur->pos++;
            cur->at_bol = false;
            if (depth > 0) { has_tok = true; }
        } else if (ch == ',' && depth == 1) {
            commas++;
            cur->pos++;
            cur->at_bol = false;
            has_tok = true;
        } else if (ch == '"' || ch == '\'') {
            char q = (char)ch;
            cur->pos++;
            cur->at_bol = false;
            has_tok = true;
            while (cur->pos < len && s[cur->pos] != q && s[cur->pos] != '\n') {
                if (s[cur->pos] == '\\' && cur->pos + 1u < len) { cur->pos += 2u; }
                else { cur->pos++; }
            }
            if (cur->pos >= len || s[cur->pos] != q) {
                *cur = saved;
                return false;
            }
            cur->pos++;
        } else if (ch == '/' && cur->pos + 1u < len &&
                   (s[cur->pos + 1u] == '/' || s[cur->pos + 1u] == '*')) {
            pp_cur_skip_ws_comments(cpp, cur, false);
        } else if (ch == '\n') {
            cur->pos++;
            cur->line++;
            cur->line_start = cur->pos;
            cur->at_bol = true;
            if (cur->splice_idx < cur->splice_count) { pp_cur_sync_splices(cur); }
        } else if (cur->at_bol &&
                   (ch == '#' || (ch == '%' && cur->pos + 1u < len && s[cur->pos + 1u] == ':'))) {
            *cur = saved;
            return false;
        } else if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\v' || ch == '\f') {
            cur->pos++;
        } else {
            cur->pos++;
            cur->at_bol = false;
            has_tok = true;
        }
    }
    if (depth != 0) {
        *cur = saved;
        return false;
    }
    uint32_t arg_cnt = (commas == 0u && !has_tok && m->param_count == 0u) ? 0u : (commas + 1u);
    if (m->is_variadic) {
        if (arg_cnt < m->param_count) { *cur = saved; return false; }
    } else {
        if (arg_cnt != m->param_count) { *cur = saved; return false; }
    }
    cur->has_space = true;
    return true;
}

static bool fast_convert_pp_tok(const PpTok *t, uint32_t file_id, bool c23_mode,
                                ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                ZeusToken *out);

static void emit_pp_tok_to_list_fast(CppState *cpp, const PpTok *t, const char *hint_file,
                                     uint32_t hint_fid, ZeusTokenList *out_tokens) {
    if (out_tokens->count >= out_tokens->cap) {
        if (!zeus_token_list_reserve(out_tokens, out_tokens->count + 1024u)) {
            cpp->had_error = true;
            return;
        }
    }
    ZeusToken *dst = &out_tokens->data[out_tokens->count];
    uint32_t fid = (t->loc.filename == hint_file)
                       ? hint_fid
                       : zeus_token_list_add_file(out_tokens, t->loc.filename);
    if (!fast_convert_pp_tok(t, fid, cpp->c23_mode, cpp->arena, cpp->interner, cpp->diags, dst)) {
        cpp->had_error = true;
        return;
    }
    uint32_t tok_idx = (uint32_t)out_tokens->count;
    out_tokens->count++;
    if (t->trace_id != UINT32_MAX) {
        zeus_token_list_mark_trace(out_tokens, tok_idx, tok_idx + 1u, t->trace_id);
    }
}

static void emit_pp_tok_to_list(CppState *cpp, const PpTok *t, ZeusTokenList *out_tokens) {
    emit_pp_tok_to_list_fast(cpp, t, NULL, 0u, out_tokens);
}

static void cpp_handle_pragma(CppState *cpp, const char *filename, ZeusSourceLoc dir_loc,
                              PpTok *args, ZeusTokenList *out_tokens) {
    if (args != NULL && args->kind == PP_IDENT && strcmp(args->ident.ptr, "once") == 0) {
        mark_once(cpp, filename);
    } else if (args != NULL && args->kind == PP_IDENT &&
               strcmp(args->ident.ptr, "push_macro") == 0 &&
               args->next != NULL && pp_tok_is_punct(args->next, "(") &&
               args->next->next != NULL && args->next->next->kind == PP_STR &&
               args->next->next->raw_len >= 2u) {
        const PpTok *st = args->next->next;
        ZeusStr mname = zeus_intern_n(cpp->interner, st->raw + 1u, st->raw_len - 2u);
        PpMacro *existing = cpp_find_macro(cpp, mname);
        MacroPushEntry *ent = ZEUS_ARENA_NEW(cpp->arena, MacroPushEntry);
        ent->name = mname;
        if (existing != NULL) {
            PpMacro *copy = ZEUS_ARENA_NEW(cpp->arena, PpMacro);
            *copy = *existing;
            copy->next = NULL;
            ent->saved = copy;
        }
        ent->next = cpp->macro_stack;
        cpp->macro_stack = ent;
    } else if (args != NULL && args->kind == PP_IDENT &&
               strcmp(args->ident.ptr, "pop_macro") == 0 &&
               args->next != NULL && pp_tok_is_punct(args->next, "(") &&
               args->next->next != NULL && args->next->next->kind == PP_STR &&
               args->next->next->raw_len >= 2u) {
        const PpTok *st = args->next->next;
        ZeusStr mname = zeus_intern_n(cpp->interner, st->raw + 1u, st->raw_len - 2u);
        MacroPushEntry **pp = &cpp->macro_stack;
        while (*pp != NULL && (*pp)->name.ptr != mname.ptr) {
            pp = &(*pp)->next;
        }
        if (*pp != NULL) {
            MacroPushEntry *ent = *pp;
            *pp = ent->next;
            if (ent->saved != NULL) {
                PpMacro *dst = cpp_define_macro_obj(cpp, mname);
                PpMacro *next_link = dst->next;
                *dst = *ent->saved;
                dst->next = next_link;
            } else {
                cpp_undef_macro(cpp, mname);
            }
        }
    } else if (args != NULL && args->kind == PP_IDENT &&
               strcmp(args->ident.ptr, "pack") == 0 &&
               args->next != NULL && pp_tok_is_punct(args->next, "(")) {
        PpTok *a = args->next->next;
        uint8_t mode = 0u; /* 0 = set, 1 = push, 2 = pop */
        uint32_t val = 0u;
        if (a != NULL && a->kind == PP_IDENT && strcmp(a->ident.ptr, "push") == 0) {
            mode = 1u;
            a = a->next;
            if (a != NULL && pp_tok_is_punct(a, ",")) { a = a->next; }
            if (a != NULL && a->kind == PP_NUMBER) {
                val = cpp_parse_u32(a->raw, a->raw_len);
            }
        } else if (a != NULL && a->kind == PP_IDENT && strcmp(a->ident.ptr, "pop") == 0) {
            mode = 2u;
        } else if (a != NULL && a->kind == PP_NUMBER) {
            mode = 0u;
            val = cpp_parse_u32(a->raw, a->raw_len);
        }
        if (val > 0x3fffffffu) {
            val = 0x3fffffffu;
        }
        PpTok pt;
        memset(&pt, 0, sizeof(pt));
        pt.kind = PP_PRAGMA_PACK;
        pt.loc = dir_loc;
        pt.raw_len = (val << 2) | (uint32_t)mode;
        emit_pp_tok_to_list(cpp, &pt, out_tokens);
    } else if (args != NULL && args->kind == PP_IDENT &&
               strcmp(args->ident.ptr, "GCC") == 0 &&
               args->next != NULL && args->next->kind == PP_IDENT &&
               strcmp(args->next->ident.ptr, "visibility") == 0 &&
               args->next->next != NULL && args->next->next->kind == PP_IDENT) {
        const PpTok *act = args->next->next;
        if (strcmp(act->ident.ptr, "push") == 0 &&
            act->next != NULL && pp_tok_is_punct(act->next, "(") &&
            act->next->next != NULL && act->next->next->kind == PP_IDENT) {
            const char *vn = act->next->next->ident.ptr;
            uint32_t vv = 0u;
            if (strcmp(vn, "default") == 0) { vv = 1u; }
            else if (strcmp(vn, "hidden") == 0 || strcmp(vn, "internal") == 0) { vv = 2u; }
            else if (strcmp(vn, "protected") == 0) { vv = 3u; }
            if (vv != 0u) {
                PpTok pt;
                memset(&pt, 0, sizeof(pt));
                pt.kind = PP_PRAGMA_VIS;
                pt.loc = dir_loc;
                pt.raw_len = (vv << 2) | 1u;
                emit_pp_tok_to_list(cpp, &pt, out_tokens);
            }
        } else if (strcmp(act->ident.ptr, "pop") == 0) {
            PpTok pt;
            memset(&pt, 0, sizeof(pt));
            pt.kind = PP_PRAGMA_VIS;
            pt.loc = dir_loc;
            pt.raw_len = 2u;
            emit_pp_tok_to_list(cpp, &pt, out_tokens);
        }
    } else if (args != NULL && args->kind == PP_IDENT &&
               (strcmp(args->ident.ptr, "clang") == 0 || strcmp(args->ident.ptr, "zeus") == 0) &&
               args->next != NULL && args->next->kind == PP_IDENT) {
        const PpTok *sub = args->next;
        if (strcmp(sub->ident.ptr, "safe_c") == 0 && sub->next != NULL &&
            sub->next->kind == PP_IDENT) {
            const PpTok *mode_tok = sub->next;
            if (strcmp(mode_tok->ident.ptr, "legacy") == 0) {
                if (cpp->include_depth == 0u) {
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                  "[SC0091] #pragma clang safe_c legacy is only permitted inside header files");
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_NOTE, dir_loc,
                                  "move legacy C declarations to a header or wrap specific code in __unsafe { ... }");
                    cpp->had_error = true;
                } else {
                    cpp->cur_file_flags |= ZEUS_FILE_LEGACY;
                    if (out_tokens->file_flags != NULL && cpp->cur_file_id < out_tokens->file_count) {
                        out_tokens->file_flags[cpp->cur_file_id] |= ZEUS_FILE_LEGACY;
                    }
                    PpTok pt;
                    memset(&pt, 0, sizeof(pt));
                    pt.kind = PP_PRAGMA_SAFEC;
                    pt.loc = dir_loc;
                    pt.raw_len = (uint32_t)SC_PRAGMA_LEGACY;
                    pt.ident = zeus_intern(cpp->interner, filename != NULL ? filename : "<mem>");
                    emit_pp_tok_to_list(cpp, &pt, out_tokens);
                }
            } else if (strcmp(mode_tok->ident.ptr, "types") == 0) {
                cpp->cur_file_flags |= ZEUS_FILE_TYPES;
                if (out_tokens->file_flags != NULL && cpp->cur_file_id < out_tokens->file_count) {
                    out_tokens->file_flags[cpp->cur_file_id] |= ZEUS_FILE_TYPES;
                }
                PpTok pt;
                memset(&pt, 0, sizeof(pt));
                pt.kind = PP_PRAGMA_SAFEC;
                pt.loc = dir_loc;
                pt.raw_len = (uint32_t)SC_PRAGMA_TYPES;
                pt.ident = zeus_intern(cpp->interner, filename != NULL ? filename : "<mem>");
                emit_pp_tok_to_list(cpp, &pt, out_tokens);
            } else if (cpp->opts != NULL && cpp->opts->safec_mode &&
                       (cpp->cur_file_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u) {
                PpTok pt;
                memset(&pt, 0, sizeof(pt));
                pt.kind = PP_PRAGMA_SAFEC;
                pt.loc = dir_loc;
                pt.raw_len = (uint32_t)SC_PRAGMA_UNKNOWN;
                pt.ident = mode_tok->ident;
                emit_pp_tok_to_list(cpp, &pt, out_tokens);
            }
        } else if (strcmp(sub->ident.ptr, "assume_nonnull") == 0 && sub->next != NULL &&
                   sub->next->kind == PP_IDENT) {
            const PpTok *be = sub->next;
            if (strcmp(be->ident.ptr, "begin") == 0 || strcmp(be->ident.ptr, "end") == 0) {
                PpTok pt;
                memset(&pt, 0, sizeof(pt));
                pt.kind = PP_PRAGMA_SAFEC;
                pt.loc = dir_loc;
                pt.raw_len = (strcmp(be->ident.ptr, "begin") == 0)
                                 ? (uint32_t)SC_PRAGMA_ASSUME_NONNULL_BEGIN
                                 : (uint32_t)SC_PRAGMA_ASSUME_NONNULL_END;
                emit_pp_tok_to_list(cpp, &pt, out_tokens);
            }
        } else if (cpp->opts != NULL && cpp->opts->safec_mode &&
                   (cpp->cur_file_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u &&
                   strcmp(sub->ident.ptr, "diagnostic") != 0) {
            PpTok pt;
            memset(&pt, 0, sizeof(pt));
            pt.kind = PP_PRAGMA_SAFEC;
            pt.loc = dir_loc;
            pt.raw_len = (uint32_t)SC_PRAGMA_UNKNOWN;
            pt.ident = sub->ident;
            emit_pp_tok_to_list(cpp, &pt, out_tokens);
        }
    } else if (cpp->opts != NULL && cpp->opts->safec_mode &&
               (cpp->cur_file_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u &&
               args != NULL && args->kind == PP_IDENT &&
               strcmp(args->ident.ptr, "STDC") != 0 &&
               strcmp(args->ident.ptr, "GCC") != 0) {
        PpTok pt;
        memset(&pt, 0, sizeof(pt));
        pt.kind = PP_PRAGMA_SAFEC;
        pt.loc = dir_loc;
        pt.raw_len = (uint32_t)SC_PRAGMA_UNKNOWN;
        pt.ident = args->ident;
        emit_pp_tok_to_list(cpp, &pt, out_tokens);
    }
}

/* C11 6.10.9: Destringize `_Pragma("...")` string literal and execute as `#pragma ...` */
static void cpp_exec_pragma_op(CppState *cpp, const char *filename, ZeusSourceLoc loc,
                               const PpTok *str_tok, ZeusTokenList *out_tokens) {
    if (str_tok == NULL || str_tok->kind != PP_STR || str_tok->raw_len < 2u) {
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, loc, "_Pragma expects a string literal");
        cpp->had_error = true;
        return;
    }
    const char *raw = str_tok->raw;
    size_t rlen = str_tok->raw_len;
    size_t i = 0u;
    if (rlen >= 4u && raw[0] == 'u' && raw[1] == '8' && raw[2] == '"') { i = 3u; }
    else if (rlen >= 3u && (raw[0] == 'L' || raw[0] == 'u' || raw[0] == 'U') && raw[1] == '"') { i = 2u; }
    else if (raw[0] == '"') { i = 1u; }
    else { return; }
    size_t end = (rlen > i && raw[rlen - 1u] == '"') ? rlen - 1u : rlen;
    char *buf = (char *)zeus_arena_alloc_aligned(cpp->arena, (end - i) + 2u, 1u);
    size_t w = 0u;
    while (i < end) {
        if (raw[i] == '\\' && i + 1u < end && (raw[i + 1u] == '"' || raw[i + 1u] == '\\')) {
            buf[w++] = raw[i + 1u];
            i += 2u;
        } else {
            buf[w++] = raw[i++];
        }
    }
    buf[w] = '\0';
    PpTok *ptoks = pp_lex_buffer(cpp, filename, buf, w);
    cpp_handle_pragma(cpp, filename, loc, ptoks, out_tokens);
}

static PpTok *cpp_consume_pragma_op(CppState *cpp, const char *filename,
                                    PpTok *pragma_tok, ZeusTokenList *out_tokens) {
    PpTok *lp = pragma_tok->next;
    while (lp != NULL && lp->kind == PP_END_MACRO) {
        lp->end_macro->is_expanding = false;
        lp = lp->next;
    }
    if (lp == NULL || !pp_tok_is_char(lp, '(')) {
        cpp_exec_pragma_op(cpp, filename, pragma_tok->loc, NULL, out_tokens);
        return lp;
    }
    PpTok *p = lp->next;
    int depth = 1;
    PpTok arg_head;
    arg_head.next = NULL;
    PpTok *arg_tail = &arg_head;
    while (p != NULL && depth > 0) {
        if (p->kind == PP_END_MACRO) {
            p->end_macro->is_expanding = false;
            p = p->next;
            continue;
        }
        if (pp_tok_is_char(p, '(')) {
            depth++;
        } else if (pp_tok_is_char(p, ')')) {
            depth--;
            if (depth == 0) { break; }
        }
        PpTok *cl = pp_clone_tok(cpp, p);
        arg_tail->next = cl;
        arg_tail = cl;
        p = p->next;
    }
    PpTok *after = (p != NULL) ? p->next : NULL;
    PpTok *exp_arg = arg_head.next != NULL ? expand_token_list(cpp, arg_head.next) : NULL;
    cpp_exec_pragma_op(cpp, filename, pragma_tok->loc, exp_arg, out_tokens);
    return after;
}

/* Dedicated compact register-resident hot token scanner so clang keeps all cursor &
 * output pointers in registers and inlines zeus_hash_bytes_inline + zeus_intern_n_fast. */
static void cpp_scan_hot_tokens(CppState *cpp, PpCursor *cur, uint32_t cur_file_id,
                                ZeusTokenList *out_tokens, size_t max_out_count,
                                size_t soft_stop, bool stop_on_rbrace, bool stop_on_lbrace,
                                uint32_t *io_brace_depth) {
    const char *s = cur->s;
    size_t len = cur->len;
    size_t stop = (soft_stop < len) ? soft_stop : len;
    size_t pos = cur->pos;
    uint32_t line = cur->line;
    size_t line_start = cur->line_start;
    bool at_bol = cur->at_bol;
    bool has_space = cur->has_space;
    size_t next_sp = (cur->splice_idx < cur->splice_count)
                         ? (size_t)cur->splices[cur->splice_idx]
                         : len + 1u;
    ZeusToken *out_base = out_tokens->data;
    ZeusToken *out_p = out_base + out_tokens->count;
    size_t lim_cnt = (max_out_count > 0u && max_out_count < out_tokens->cap)
                         ? max_out_count
                         : out_tokens->cap;
    ZeusToken *out_end = out_base + lim_cnt;
    const uint64_t *mbits = cpp->macro_bits;
    const uint64_t *smbits = cpp->single_macro_bits;
    const uint64_t *kwbits = cpp->kw_bits;
    uint32_t m_epoch = cpp->macro_epoch;
    ZeusInterner *interner = cpp->interner;
    uint32_t bd = (io_brace_depth != NULL) ? *io_brace_depth : 0u;
    ZeusToken base_tok = {0};
    base_tok.file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;

    for (;;) {
        if (pos >= stop) {
            break;
        }
        while (pos < stop) {
            unsigned char wc = (unsigned char)s[pos];
            if (wc == ' ') {
                pos++;
                if (pos < len && s[pos] == ' ') {
                    pos++;
                    while (pos + 8u <= len) {
                        uint64_t sw = 0u;
                        memcpy(&sw, s + pos, 8u);
                        if (sw != UINT64_C(0x2020202020202020)) { break; }
                        pos += 8u;
                    }
                    while (pos < len && s[pos] == ' ') { pos++; }
                }
                has_space = true;
            } else if ((k_fast_cc[wc] & 8u) != 0u) {
                pos++;
                has_space = true;
            } else if (wc == '\n') {
                if (pos >= next_sp) { goto done; }
                pos++;
                line++;
                line_start = pos;
                at_bol = true;
                has_space = true;
            } else if (wc == '/' && pos + 1u < len) {
                char nc = s[pos + 1u];
                if (nc == '/') {
                    if (pos + 1u >= next_sp) { goto done; }
                    size_t npos = pos + 2u;
                    size_t lim = next_sp < len ? next_sp : len;
                    while (npos + 8u <= lim) {
                        uint64_t w = 0u;
                        memcpy(&w, s + npos, 8u);
                        uint64_t x = w ^ UINT64_C(0x0a0a0a0a0a0a0a0a);
                        if (((x - UINT64_C(0x0101010101010101)) & ~x &
                             UINT64_C(0x8080808080808080)) != 0u) {
                            break;
                        }
                        npos += 8u;
                    }
                    while (npos < lim && s[npos] != '\n') { npos++; }
                    if (npos >= next_sp) { goto done; }
                    pos = npos;
                    has_space = true;
                } else if (nc == '*') {
                    if (pos + 1u >= next_sp) { goto done; }
                    uint32_t bl = line;
                    size_t bls = line_start;
                    size_t after = 0u;
                    if (!scan_block_comment_swar(s, len, pos + 2u, next_sp, &bl, &bls, &after)) {
                        goto done;
                    }
                    line = bl;
                    line_start = bls;
                    pos = after;
                    has_space = true;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if (pos >= stop || pos >= next_sp || out_p >= out_end) {
            break;
        }
        unsigned char c = (unsigned char)s[pos];
        if (at_bol && (c == '#' || (c == '%' && pos + 1u < len && s[pos + 1u] == ':'))) {
            break;
        }

        uint32_t col = (uint32_t)(pos - line_start + 1u);
        uint32_t packed_lc = zeus_pack_line_col(line, col);

        uint8_t sp_tok = k_single_punct[c];
        if (sp_tok != 0u) {
            uint32_t tok_sp = has_space ? 1u : 0u;
            pos++;
            at_bol = false;
            has_space = false;
            ZeusToken t = base_tok;
            t.kind = sp_tok;
            t.has_space = tok_sp & 1u;
            t.line_col = packed_lc;
            *out_p++ = t;
            if (io_brace_depth != NULL) {
                if (sp_tok == TOK_LBRACE) {
                    bd++;
                } else if (sp_tok == TOK_RBRACE) {
                    bd--;
                    if (bd == 0u) { break; }
                }
            } else if ((stop_on_lbrace && sp_tok == TOK_LBRACE) ||
                       (stop_on_rbrace && sp_tok == TOK_RBRACE)) {
                break;
            }
            continue;
        }

        if ((k_fast_cc[c] & 1u) != 0u) {
            if ((c == 'L' || c == 'u' || c == 'U') && pos + 1u < len &&
                (s[pos + 1u] == '"' || s[pos + 1u] == '\'' ||
                 (c == 'u' && s[pos + 1u] == '8' && pos + 2u < len &&
                  (s[pos + 2u] == '"' || s[pos + 2u] == '\'')))) {
                break;
            }
            size_t start = pos;
            size_t ipos = pos + 1u;
            while (ipos < len && (k_fast_cc[(unsigned char)s[ipos]] & 2u) != 0u) {
                ipos++;
            }
            if (ipos < len && ((unsigned char)s[ipos] >= 0x80u || s[ipos] == '\\')) {
                break;
            }
            size_t n = ipos - start;
            /* Ultra-fast 1-char identifier path (i, j, k, p, n, x, s, a, b, ...):
             * skips hashing, macro bucket probe, keyword lookup, and interner hash table! */
            if (n == 1u && c < 128u &&
                (smbits[c >> 6] & (UINT64_C(1) << (c & 63u))) == 0u) {
                uint32_t tok_sp = has_space ? 1u : 0u;
                pos = ipos;
                at_bol = false;
                has_space = false;
                ZeusToken t = base_tok;
                t.kind = TOK_IDENT;
                t.has_space = tok_sp & 1u;
                t.line_col = packed_lc;
                if (interner->single_char[c].ptr != NULL) {
                    t.text = interner->single_char[c];
                } else {
                    t.text = zeus_intern_n(interner, s + start, 1u);
                }
                *out_p++ = t;
                continue;
            }
            if (c == '_' && n == 7u && memcmp(s + start, "_Pragma", 7u) == 0) {
                break;
            }
            uint32_t h = zeus_hash_bytes_inline(s + start, n);
            uint32_t mb = h & (CPP_MACRO_BUCKETS - 1u);
            if ((mbits[mb >> 6] & (UINT64_C(1) << (mb & 63u))) != 0u) {
                PpMacro *m = cpp_find_macro_raw(cpp, s + start, n, h);
                if (m != NULL) {
                    if (m->is_func_like &&
                        (m->body == NULL ||
                         (m->fast_state == 3u && m->fast_epoch == m_epoch) ||
                         (m->fast_state == 4u && m->fast_epoch == m_epoch &&
                          out_p + m->fast_len <= out_end &&
                          !(io_brace_depth != NULL && m->fast_has_brace)))) {
                        /* Fast inline handling of empty / identity (X) / const-body func-like macros
                         * (assert(...), testcase(...), ALWAYS(...), NEVER(...), LIKELY(...)) */
                        size_t sp = ipos;
                        uint32_t sline = line;
                        size_t sls = line_start;
                        bool sat_bol = false;
                        while (sp < len && sp < next_sp &&
                               ((k_fast_cc[(unsigned char)s[sp]] & 8u) != 0u || s[sp] == '\n')) {
                            if (s[sp] == '\n') { sline++; sls = sp + 1u; sat_bol = true; }
                            sp++;
                        }
                        if (sp < len && sp < next_sp && s[sp] == '(') {
                            if (m->fast_state == 3u) {
                                /* #define F(X) (X): drop 'F' and leave '(...)' in stream iff
                                 * the single argument has balanced parens, no top-level comma,
                                 * and no embedded directives/quotes/escapes. */
                                size_t scan = sp + 1u;
                                bool sbol = false;
                                uint32_t depth = 1u;
                                bool id_ok = true;
                                while (scan < len && scan < next_sp && depth > 0u) {
                                    unsigned char sc = (unsigned char)s[scan];
                                    if (sc == '(') { depth++; scan++; sbol = false; }
                                    else if (sc == ')') { depth--; scan++; sbol = false; }
                                    else if (sc == ',' && depth == 1u) { id_ok = false; break; }
                                    else if (sc == '\n') { sbol = true; scan++; }
                                    else if (sbol && (sc == '#' || (sc == '%' && scan + 1u < len && s[scan + 1u] == ':'))) {
                                        id_ok = false; break;
                                    } else if (sc == '"' || sc == '\'' || sc == '\\' ||
                                               (sc == '/' && scan + 1u < len &&
                                                (s[scan + 1u] == '/' || s[scan + 1u] == '*'))) {
                                        id_ok = false; break;
                                    } else {
                                        if ((k_fast_cc[sc] & 8u) == 0u) { sbol = false; }
                                        scan++;
                                    }
                                }
                                if (id_ok && depth == 0u) {
                                    pos = sp;
                                    line = sline;
                                    line_start = sls;
                                    at_bol = false;
                                    /* Preserve leading space before '(' */
                                    continue;
                                }
                                break;
                            }
                            sp++;
                            sat_bol = false;
                            uint32_t depth = 1u;
                            uint32_t commas = 0u;
                            bool has_tok = false;
                            bool fast_ok = true;
                            while (sp < len && sp < next_sp && depth > 0u) {
                                unsigned char sc = (unsigned char)s[sp];
                                if (sc == '(') { depth++; sp++; sat_bol = false; has_tok = true; }
                                else if (sc == ')') {
                                    depth--;
                                    sp++;
                                    sat_bol = false;
                                    if (depth > 0u) { has_tok = true; }
                                } else if (sc == ',' && depth == 1u) {
                                    commas++;
                                    sp++;
                                    sat_bol = false;
                                    has_tok = true;
                                } else if (sc == '\n') {
                                    sline++; sls = sp + 1u; sat_bol = true; sp++;
                                } else if (sat_bol &&
                                           (sc == '#' || (sc == '%' && sp + 1u < len && s[sp + 1u] == ':'))) {
                                    fast_ok = false;
                                    break;
                                } else if ((k_fast_cc[sc] & 8u) != 0u) {
                                    sp++;
                                } else if (sc == '"' || sc == '\'' || sc == '\\' ||
                                           (sc == '/' && sp + 1u < len &&
                                            (s[sp + 1u] == '/' || s[sp + 1u] == '*'))) {
                                    fast_ok = false;
                                    break;
                                } else {
                                    sp++;
                                    sat_bol = false;
                                    has_tok = true;
                                }
                            }
                            if (fast_ok && depth == 0u) {
                                uint32_t arg_cnt = (commas == 0u && !has_tok && m->param_count == 0u)
                                                       ? 0u
                                                       : (commas + 1u);
                                bool arity_ok = m->is_variadic
                                                    ? (arg_cnt >= m->param_count)
                                                    : (arg_cnt == m->param_count);
                                if (arity_ok) {
                                    if (m->fast_state == 4u) {
                                        uint8_t flen = m->fast_len;
                                        uint32_t tok_sp = has_space ? 1u : 0u;
                                        uint32_t start_tok = (uint32_t)(out_p - out_base);
                                        for (uint8_t k = 0u; k < flen; k++) {
                                            out_p[k] = m->fast_toks[k];
                                            if (k == 0u) { out_p[k].has_space = tok_sp & 1u; }
                                            out_p[k].file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                                            out_p[k].line_col = packed_lc;
                                        }
                                        out_p += flen;
                                        if (m->def_loc.filename != NULL) {
                                            if (m->def_trace_id == UINT32_MAX) {
                                                ZeusSourceLoc cloc = {
                                                    cur->filename, line, col, (uint32_t)start, (uint32_t)n
                                                };
                                                m->def_trace_id = zeus_token_list_add_macro_trace(
                                                    out_tokens, m->name.ptr, m->def_loc, cloc, UINT32_MAX);
                                            }
                                            zeus_token_list_mark_trace(out_tokens, start_tok, start_tok + flen,
                                                                      m->def_trace_id);
                                        }
                                        has_space = false;
                                    } else {
                                        has_space = true;
                                    }
                                    pos = sp;
                                    line = sline;
                                    line_start = sls;
                                    at_bol = false;
                                    continue;
                                }
                            }
                        }
                        break;
                    }
                    if (!m->is_func_like && !m->is_builtin_file &&
                        !m->is_builtin_line && !m->is_builtin_counter) {
                        if (m->body == NULL) {
                            pos = ipos;
                            at_bol = false;
                            has_space = false;
                            continue;
                        }
                        if (m->fast_state == 1u && m->fast_epoch == m_epoch &&
                            out_p + m->fast_len <= out_end &&
                            !(io_brace_depth != NULL && m->fast_has_brace)) {
                            uint8_t flen = m->fast_len;
                            uint32_t tok_sp = has_space ? 1u : 0u;
                            uint32_t start_tok = (uint32_t)(out_p - out_base);
                            for (uint8_t k = 0u; k < flen; k++) {
                                out_p[k] = m->fast_toks[k];
                                if (k == 0u) { out_p[k].has_space = tok_sp & 1u; }
                                out_p[k].file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                                out_p[k].line_col = packed_lc;
                            }
                            out_p += flen;
                            if (m->def_loc.filename != NULL) {
                                if (m->def_trace_id == UINT32_MAX) {
                                    ZeusSourceLoc cloc = {
                                        cur->filename, line, col, (uint32_t)start, (uint32_t)n
                                    };
                                    m->def_trace_id = zeus_token_list_add_macro_trace(
                                        out_tokens, m->name.ptr, m->def_loc, cloc, UINT32_MAX);
                                }
                                zeus_token_list_mark_trace(out_tokens, start_tok, start_tok + flen,
                                                          m->def_trace_id);
                            }
                            pos = ipos;
                            at_bol = false;
                            has_space = false;
                            continue;
                        }
                    }
                    break;
                }
            }
            uint32_t tok_sp = has_space ? 1u : 0u;
            pos = ipos;
            at_bol = false;
            has_space = false;
            ZeusTokenKind kw = TOK_IDENT;
            if ((kwbits[(h >> 6) & 7u] & (UINT64_C(1) << (h & 63u))) != 0u) {
                kw = zeus_lookup_keyword_c23_inline(s + start, n, cpp->c23_mode);
            }
            ZeusToken t = base_tok;
            t.kind = (uint8_t)kw;
            t.has_space = tok_sp & 1u;
            t.line_col = packed_lc;
            if (kw == TOK_IDENT) {
                if (n == 1u && (unsigned char)s[start] < 128u &&
                    interner->single_char[(unsigned char)s[start]].ptr != NULL) {
                    t.text = interner->single_char[(unsigned char)s[start]];
                } else if (interner->cap != 0u) {
                    size_t mask = interner->cap - 1u;
                    size_t idx = (size_t)h & mask;
                    const ZeusInternEntry *e = &interner->entries[idx];
                    if (e->hash == h && e->len == (uint32_t)n &&
                        zeus_bytes_eq_inline(e->ptr, s + start, n)) {
                        ZeusStr hit = {e->ptr, e->len, e->hash};
                        t.text = hit;
                    } else if (e->hash != 0u) {
                        const ZeusInternEntry *e2 = &interner->entries[(idx + 1u) & mask];
                        if (e2->hash == h && e2->len == (uint32_t)n &&
                            zeus_bytes_eq_inline(e2->ptr, s + start, n)) {
                            ZeusStr hit = {e2->ptr, e2->len, e2->hash};
                            t.text = hit;
                        } else {
                            t.text = zeus_intern_n_hashed(interner, s + start, n, h);
                        }
                    } else {
                        t.text = zeus_intern_n_hashed(interner, s + start, n, h);
                    }
                } else {
                    t.text = zeus_intern_n_hashed(interner, s + start, n, h);
                }
            }
            *out_p++ = t;
            continue;
        }

        if ((k_fast_cc[c] & 4u) != 0u) {
            if (c >= '1' && c <= '9') {
                size_t ipos = pos + 1u;
                uint64_t val = (uint64_t)(c - '0');
                while (ipos < len && s[ipos] >= '0' && s[ipos] <= '9') {
                    val = val * 10u + (uint64_t)(s[ipos] - '0');
                    ipos++;
                }
                if (ipos - pos <= 18u) {
                    uint8_t suf = 0u;
                    size_t spos = ipos;
                    if (spos < len && (s[spos] == 'u' || s[spos] == 'U')) { suf |= INT_SUF_U; spos++; }
                    if (spos < len && (s[spos] == 'l' || s[spos] == 'L')) {
                        char lc = s[spos++];
                        if (spos < len && s[spos] == lc) { suf |= INT_SUF_LL; spos++; }
                        else { suf |= INT_SUF_L; }
                        if ((suf & INT_SUF_U) == 0u && spos < len && (s[spos] == 'u' || s[spos] == 'U')) {
                            suf |= INT_SUF_U; spos++;
                        }
                    }
                    if (spos >= len ||
                        ((k_fast_cc[(unsigned char)s[spos]] & 2u) == 0u && s[spos] != '.' &&
                         !(cpp->c23_mode && s[spos] == '\''))) {
                        uint32_t tok_sp = has_space ? 1u : 0u;
                        pos = spos;
                        at_bol = false;
                        has_space = false;
                        out_p->kind = TOK_INT_LIT;
                        out_p->int_suffix = (uint8_t)(suf & 7u);
                        out_p->is_hex_or_oct = 0u;
                        out_p->is_float32 = 0u;
                        out_p->has_space = tok_sp & 1u;
                        out_p->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                        out_p->line_col = packed_lc;
                        out_p->int_val = val;
                        out_p++;
                        continue;
                    }
                }
            } else if (pos + 2u < len && (s[pos + 1u] == 'x' || s[pos + 1u] == 'X')) {
                size_t ipos = pos + 2u;
                uint64_t val = 0u;
                while (ipos < len) {
                    unsigned char hc = (unsigned char)s[ipos];
                    uint64_t d;
                    if (hc >= '0' && hc <= '9') { d = (uint64_t)(hc - '0'); }
                    else if (hc >= 'a' && hc <= 'f') { d = (uint64_t)(hc - 'a' + 10u); }
                    else if (hc >= 'A' && hc <= 'F') { d = (uint64_t)(hc - 'A' + 10u); }
                    else { break; }
                    val = (val << 4) | d;
                    ipos++;
                }
                if (ipos > pos + 2u && ipos - (pos + 2u) <= 16u) {
                    uint8_t suf = 0u;
                    size_t spos = ipos;
                    if (spos < len && (s[spos] == 'u' || s[spos] == 'U')) { suf |= INT_SUF_U; spos++; }
                    if (spos < len && (s[spos] == 'l' || s[spos] == 'L')) {
                        char lc = s[spos++];
                        if (spos < len && s[spos] == lc) { suf |= INT_SUF_LL; spos++; }
                        else { suf |= INT_SUF_L; }
                        if ((suf & INT_SUF_U) == 0u && spos < len && (s[spos] == 'u' || s[spos] == 'U')) {
                            suf |= INT_SUF_U; spos++;
                        }
                    }
                    if (spos >= len ||
                        ((k_fast_cc[(unsigned char)s[spos]] & 2u) == 0u && s[spos] != '.' &&
                         !(cpp->c23_mode && s[spos] == '\''))) {
                        uint32_t tok_sp = has_space ? 1u : 0u;
                        pos = spos;
                        at_bol = false;
                        has_space = false;
                        out_p->kind = TOK_INT_LIT;
                        out_p->int_suffix = (uint8_t)(suf & 7u);
                        out_p->is_hex_or_oct = 1u;
                        out_p->is_float32 = 0u;
                        out_p->has_space = tok_sp & 1u;
                        out_p->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                        out_p->line_col = packed_lc;
                        out_p->int_val = val;
                        out_p++;
                        continue;
                    }
                }
            } else {
                uint8_t suf = 0u;
                size_t spos = pos + 1u;
                if (spos < len && (s[spos] == 'u' || s[spos] == 'U')) { suf |= INT_SUF_U; spos++; }
                if (spos < len && (s[spos] == 'l' || s[spos] == 'L')) {
                    char lc = s[spos++];
                    if (spos < len && s[spos] == lc) { suf |= INT_SUF_LL; spos++; }
                    else { suf |= INT_SUF_L; }
                    if ((suf & INT_SUF_U) == 0u && spos < len && (s[spos] == 'u' || s[spos] == 'U')) {
                        suf |= INT_SUF_U; spos++;
                    }
                }
                if (spos >= len || ((k_fast_cc[(unsigned char)s[spos]] & 2u) == 0u &&
                                    s[spos] != '.' && s[spos] != '\'')) {
                    uint32_t tok_sp = has_space ? 1u : 0u;
                    pos = spos;
                    at_bol = false;
                    has_space = false;
                    out_p->kind = TOK_INT_LIT;
                    out_p->int_suffix = (uint8_t)(suf & 7u);
                    out_p->is_hex_or_oct = 0u;
                    out_p->is_float32 = 0u;
                    out_p->has_space = tok_sp & 1u;
                    out_p->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                    out_p->line_col = packed_lc;
                    out_p->int_val = 0u;
                    out_p++;
                    continue;
                }
            }
            break;
        }

        if (c == '"') {
            size_t ipos = pos + 1u;
            while (ipos < len && s[ipos] != '"' && s[ipos] != '\\' && s[ipos] != '\n') {
                ipos++;
            }
            if (ipos < len && s[ipos] == '"') {
                size_t slen = ipos - (pos + 1u);
                uint32_t tok_sp = has_space ? 1u : 0u;
                out_p->kind = TOK_STR_LIT;
                out_p->int_suffix = 0u;
                out_p->is_hex_or_oct = 0u;
                out_p->is_float32 = 0u;
                out_p->has_space = tok_sp & 1u;
                out_p->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                out_p->line_col = packed_lc;
                out_p->text = zeus_intern_n(interner, s + pos + 1u, slen);
                out_p++;
                pos = ipos + 1u;
                at_bol = false;
                has_space = false;
                continue;
            }
            break;
        }
        if (c == '\'') {
            if (pos + 2u < len && s[pos + 1u] != '\\' && s[pos + 1u] != '\'' &&
                s[pos + 1u] != '\n' && s[pos + 2u] == '\'') {
                uint32_t tok_sp = has_space ? 1u : 0u;
                out_p->kind = TOK_CHAR_LIT;
                out_p->int_suffix = 0u;
                out_p->is_hex_or_oct = 0u;
                out_p->is_float32 = 0u;
                out_p->has_space = tok_sp & 1u;
                out_p->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                out_p->line_col = packed_lc;
                out_p->int_val = (uint64_t)(unsigned char)s[pos + 1u];
                out_p++;
                pos += 3u;
                at_bol = false;
                has_space = false;
                continue;
            }
            break;
        }

        if (c == '.' && pos + 1u < len && (k_fast_cc[(unsigned char)s[pos + 1u]] & 4u) != 0u) {
            break;
        }
        if (c >= 0x80u || c == '\\' || c == '#') {
            break;
        }
        ZeusTokenKind pk = TOK_EOF;
        size_t step = 1u;
        char c1 = (pos + 1u < len) ? s[pos + 1u] : '\0';
        switch (c) {
            case '=': if (c1 == '=') { step = 2u; pk = TOK_EQ; } else { pk = TOK_ASSIGN; } break;
            case '-':
                if (c1 == '>') { step = 2u; pk = TOK_ARROW; }
                else if (c1 == '-') { step = 2u; pk = TOK_DEC; }
                else if (c1 == '=') { step = 2u; pk = TOK_MINUS_ASSIGN; }
                else { pk = TOK_MINUS; }
                break;
            case '+':
                if (c1 == '+') { step = 2u; pk = TOK_INC; }
                else if (c1 == '=') { step = 2u; pk = TOK_PLUS_ASSIGN; }
                else { pk = TOK_PLUS; }
                break;
            case '*': if (c1 == '=') { step = 2u; pk = TOK_STAR_ASSIGN; } else { pk = TOK_STAR; } break;
            case '&':
                if (c1 == '&') { step = 2u; pk = TOK_LAND; }
                else if (c1 == '=') { step = 2u; pk = TOK_AMP_ASSIGN; }
                else { pk = TOK_AMP; }
                break;
            case '|':
                if (c1 == '|') { step = 2u; pk = TOK_LOR; }
                else if (c1 == '=') { step = 2u; pk = TOK_PIPE_ASSIGN; }
                else { pk = TOK_PIPE; }
                break;
            case '!': if (c1 == '=') { step = 2u; pk = TOK_NE; } else { pk = TOK_BANG; } break;
            case '.':
                if (c1 == '.' && pos + 2u < len && s[pos + 2u] == '.') {
                    step = 3u; pk = TOK_ELLIPSIS;
                } else { pk = TOK_DOT; }
                break;
            case ':': if (c1 == '>') { step = 2u; pk = TOK_RBRACKET; } else { pk = TOK_COLON; } break;
            case '<':
                if (c1 == '=') { step = 2u; pk = TOK_LE; }
                else if (c1 == '<') {
                    if (pos + 2u < len && s[pos + 2u] == '=') { step = 3u; pk = TOK_SHL_ASSIGN; }
                    else { step = 2u; pk = TOK_SHL; }
                } else if (c1 == ':') { step = 2u; pk = TOK_LBRACKET; }
                else if (c1 == '%') { step = 2u; pk = TOK_LBRACE; }
                else { pk = TOK_LT; }
                break;
            case '>':
                if (c1 == '=') { step = 2u; pk = TOK_GE; }
                else if (c1 == '>') {
                    if (pos + 2u < len && s[pos + 2u] == '=') { step = 3u; pk = TOK_SHR_ASSIGN; }
                    else { step = 2u; pk = TOK_SHR; }
                } else { pk = TOK_GT; }
                break;
            case '/': if (c1 == '=') { step = 2u; pk = TOK_SLASH_ASSIGN; } else { pk = TOK_SLASH; } break;
            case '^': if (c1 == '=') { step = 2u; pk = TOK_CARET_ASSIGN; } else { pk = TOK_CARET; } break;
            case '%':
                if (c1 == '=') { step = 2u; pk = TOK_PERCENT_ASSIGN; }
                else if (c1 == '>') { step = 2u; pk = TOK_RBRACE; }
                else if (c1 != ':') { pk = TOK_PERCENT; }
                break;
            default: break;
        }
        if (pk != TOK_EOF) {
            if (io_brace_depth != NULL && (pk == TOK_LBRACE || pk == TOK_RBRACE)) {
                break;
            }
            uint32_t tok_sp = has_space ? 1u : 0u;
            pos += step;
            at_bol = false;
            has_space = false;
            out_p->kind = (uint8_t)pk;
            out_p->int_suffix = 0u;
            out_p->is_hex_or_oct = 0u;
            out_p->is_float32 = 0u;
            out_p->has_space = tok_sp & 1u;
            out_p->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            out_p->line_col = packed_lc;
            out_p++;
            continue;
        }
        break;
    }

done:
    if (io_brace_depth != NULL) { *io_brace_depth = bd; }
    cur->pos = pos;
    cur->line = line;
    cur->line_start = line_start;
    cur->at_bol = at_bol;
    cur->has_space = has_space;
    out_tokens->count = (size_t)(out_p - out_base);
}

static void process_source_stream(CppState *cpp, const char *filename, const char *src,
                                  size_t raw_len, bool pre_spliced,
                                  ZeusTokenList *out_tokens);

static void cpp_check_header_guard(CppState *cpp, const char *dir, PpTok *args,
                                   bool *guard_active, ZeusStr *guard_name) {
    if (strcmp(dir, "ifndef") == 0 && args != NULL && args->kind == PP_IDENT &&
        args->next == NULL) {
        *guard_active = true;
        *guard_name = args->ident;
    } else if (strcmp(dir, "if") == 0 && args != NULL && pp_tok_is_punct(args, "!") &&
               args->next != NULL && args->next->kind == PP_IDENT &&
               args->next->ident.ptr == cpp->kw_defined.ptr) {
        PpTok *a2 = args->next->next;
        if (a2 != NULL && a2->kind == PP_IDENT && a2->next == NULL) {
            *guard_active = true;
            *guard_name = a2->ident;
        } else if (a2 != NULL && pp_tok_is_punct(a2, "(") && a2->next != NULL &&
                   a2->next->kind == PP_IDENT && a2->next->next != NULL &&
                   pp_tok_is_punct(a2->next->next, ")") &&
                   a2->next->next->next == NULL) {
            *guard_active = true;
            *guard_name = a2->next->ident;
        }
    }
}

static void cpp_handle_define_dir(CppState *cpp, const char *filename, ZeusSourceLoc dir_loc,
                                  PpTok *args) {
    if (args == NULL || args->kind != PP_IDENT) {
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                      "expected macro name after #define");
        cpp->had_error = true;
        return;
    }
    if (cpp->opts != NULL && cpp->opts->safec_mode &&
        (cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u &&
        (cpp->cur_file_flags & ZEUS_FILE_BUILTIN_SAFEC) == 0u &&
        is_protected_safec_macro(args->ident.ptr)) {
        /* System headers (e.g. macOS <ptrcheck.h> / <sys/cdefs.h>) erase __counted_by,
         * __sized_by, __single, __null_terminated, _Nullable, etc. when not Apple Clang.
         * Under -fsafe-c, keep ZEUS's native Safe C macros intact! */
        const char *nm = args->ident.ptr;
        if (strcmp(nm, "_LIBC_COUNT") != 0 && strcmp(nm, "_LIBC_SIZE") != 0 &&
            strcmp(nm, "_LIBC_CSTR") != 0 && strcmp(nm, "_LIBC_BOUNDS_H_") != 0) {
            return;
        }
    }
    if (cpp->opts != NULL && cpp->opts->safec_mode &&
        (cpp->cur_file_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_BUILTIN_SAFEC)) == 0u &&
        is_protected_safec_macro(args->ident.ptr)) {
        zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                       "[SC0090] cannot redefine protected Safe C macro '%s'",
                       args->ident.ptr);
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_NOTE, dir_loc,
                      "Safe C annotations are protected and cannot be overridden via #define");
        cpp->had_error = true;
        return;
    }
    (void)filename;
    /* System headers (e.g. glibc <sys/cdefs.h>) emit `#define __attribute__(xyz)`
       to erase GNU attributes when !defined(__GNUC__). ZEUS natively parses
       __attribute__, so ignore empty system-header erasure of __attribute__. */
    if (args->ident.len == 13u && memcmp(args->ident.ptr, "__attribute__", 13u) == 0 &&
        (cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u) {
        PpTok *scan = args->next;
        if (scan != NULL && pp_tok_is_punct(scan, "(") && !scan->has_space) {
            scan = scan->next;
            while (scan != NULL && !pp_tok_is_punct(scan, ")")) {
                scan = scan->next;
            }
            if (scan != NULL && pp_tok_is_punct(scan, ")")) {
                scan = scan->next;
            }
        }
        if (scan == NULL) {
            return;
        }
    }
    PpMacro *prev_m = cpp_find_macro(cpp, args->ident);
    PpMacro prev_copy;
    bool had_prev = (prev_m != NULL && !prev_m->is_builtin_file &&
                     !prev_m->is_builtin_line && !prev_m->is_builtin_counter);
    if (had_prev) { prev_copy = *prev_m; }
    PpMacro *m = cpp_define_macro_obj(cpp, args->ident);
    m->def_loc = args->loc;
    if (m->def_loc.filename != NULL) {
        m->def_loc.filename = zeus_intern(cpp->interner, m->def_loc.filename).ptr;
    }
    m->def_loc.length = args->ident.len;
    PpTok *p = args->next;
    if (p != NULL && pp_tok_is_punct(p, "(") && !p->has_space) {
        m->is_func_like = true;
        p = p->next;
        ZeusStr params[128];
        uint32_t pcount = 0u;
        while (p != NULL && !pp_tok_is_punct(p, ")")) {
            if (pp_tok_is_punct(p, "...")) {
                m->is_variadic = true;
                p = p->next;
                break;
            }
            if (p->kind != PP_IDENT) {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, p->loc,
                              "expected parameter name in macro definition");
                cpp->had_error = true;
                break;
            }
            if (p->next != NULL && pp_tok_is_punct(p->next, "...")) {
                m->is_variadic = true;
                m->va_name = p->ident;
                p = p->next->next;
                break;
            }
            if (pcount < ZEUS_ARRAY_LEN(params)) {
                params[pcount++] = p->ident;
            }
            p = p->next;
            if (p != NULL && pp_tok_is_punct(p, ",")) {
                p = p->next;
            }
        }
        if (p != NULL && pp_tok_is_punct(p, ")")) {
            p = p->next;
        }
        if (pcount > 0u) {
            m->params = ZEUS_ARENA_NEW_ARRAY(cpp->arena, ZeusStr, pcount);
            memcpy(m->params, params, sizeof(ZeusStr) * pcount);
            m->param_count = pcount;
        }
    }
    m->body = p;
    if (m->body != NULL) {
        m->body->has_space = false;
        if (cpp->include_depth > 0u || cpp->streaming_file) {
            for (PpTok *bt = m->body; bt != NULL; bt = bt->next) {
                if (bt->kind == PP_IDENT && bt->ident.ptr != NULL) {
                    bt->raw = bt->ident.ptr;
                } else if (bt->raw != NULL && bt->raw_len > 0u) {
                    bt->raw = zeus_arena_strndup(cpp->arena, bt->raw, bt->raw_len);
                }
            }
        }
    }
    if (had_prev && !pp_macros_identical(&prev_copy, m)) {
        bool is_sys = ((cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u);
        if (!is_sys) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "macro '%s' redefined with different definition",
                           args->ident.ptr);
            cpp->had_error = true;
        }
    }
}

static void cpp_handle_include_dir(CppState *cpp, const char *filename, ZeusSourceLoc dir_loc,
                                   PpTok *args, bool is_next, ZeusTokenList *out_tokens) {
    if (cpp->include_depth >= ZEUS_MAX_INCLUDE_DEPTH) {
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                      "maximum #include nesting depth exceeded");
        cpp->had_error = true;
        return;
    }
    PpTok *inc_tok = args;
    if (inc_tok != NULL && inc_tok->kind != PP_STR && !pp_tok_is_punct(inc_tok, "<")) {
        inc_tok = expand_token_list(cpp, args);
    }
    char inc_name[512];
    bool is_angled = false;
    if (inc_tok != NULL && inc_tok->kind == PP_STR && inc_tok->raw_len >= 2u) {
        size_t n = (size_t)inc_tok->raw_len - 2u;
        if (n >= sizeof(inc_name)) { n = sizeof(inc_name) - 1u; }
        memcpy(inc_name, inc_tok->raw + 1u, n);
        inc_name[n] = '\0';
    } else if (inc_tok != NULL && pp_tok_is_punct(inc_tok, "<")) {
        is_angled = true;
        size_t w = 0u;
        for (PpTok *p = inc_tok->next; p != NULL && !pp_tok_is_punct(p, ">"); p = p->next) {
            if (w + p->raw_len < sizeof(inc_name) - 1u) {
                memcpy(inc_name + w, p->raw, p->raw_len);
                w += p->raw_len;
            }
        }
        inc_name[w] = '\0';
    } else {
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                      "expected \"filename\" or <filename> after #include");
        cpp->had_error = true;
        return;
    }

    if (cpp->use_ephem) {
        cpp->use_ephem = false;
        cpp->ephem_tok_left = 0u;
        zeus_arena_reset(&cpp->ephem_arena);
    }

    size_t inc_len = 0u;
    char *inc_src = NULL;
    bool inc_is_sys = is_angled;
    int inc_dir_idx = -1;
    char *resolved = resolve_include_path_ex(cpp, filename, inc_name, is_angled, is_next,
                                             cpp->cur_inc_dir_idx, &inc_len, &inc_src,
                                             &inc_is_sys, &inc_dir_idx);
    if (resolved == NULL) {
        zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                       "cannot find included file '%s'", inc_name);
        cpp->had_error = true;
        return;
    }
    if (cpp->opts != NULL && cpp->opts->on_include_cb != NULL) {
        cpp->opts->on_include_cb(resolved, inc_is_sys, cpp->opts->on_include_ud);
    }
    if (inc_src == NULL || is_marked_once(cpp, resolved)) {
        return;
    }

    int saved_dir_idx = cpp->cur_inc_dir_idx;
    uint32_t saved_fid = cpp->cur_file_id;
    uint8_t saved_fflags = cpp->cur_file_flags;

    uint8_t child_flags = (inc_is_sys ||
                           (resolved != NULL && strncmp(resolved, "<builtin>/", 10u) == 0))
                              ? (uint8_t)ZEUS_FILE_SYSTEM
                              : (uint8_t)ZEUS_FILE_USER;
    if ((strcmp(inc_name, "safec.h") == 0 && inc_is_sys) ||
        (resolved != NULL && strcmp(resolved, "<builtin>/safec.h") == 0)) {
        child_flags |= ZEUS_FILE_SYSTEM | ZEUS_FILE_BUILTIN_SAFEC;
    }
    cpp->cur_inc_dir_idx = inc_dir_idx;
    cpp->cur_file_flags = child_flags;
    cpp->include_depth++;
    CachedFile *inc_cf = find_cached_file(cpp, resolved);
    if (inc_cf != NULL) { inc_cf->active_depth++; }
    process_source_stream(cpp, resolved, inc_src, inc_len, true, out_tokens);
    if (inc_cf != NULL && inc_cf->active_depth > 0u) { inc_cf->active_depth--; }
    cpp->include_depth--;
    cpp->cur_inc_dir_idx = saved_dir_idx;
    cpp->cur_file_id = saved_fid;
    cpp->cur_file_flags = saved_fflags;
    if (inc_cf != NULL && inc_cf->active_depth == 0u && inc_cf->heap_buf != NULL &&
        is_guarded_skip(cpp, resolved)) {
        free(inc_cf->heap_buf);
        inc_cf->heap_buf = NULL;
        inc_cf->spliced = NULL;
        inc_cf->spliced_len = 0u;
    }
}

PpTok *embed_collect_paren_args(CppState *cpp, PpTok **io_p) {
    PpTok *p = *io_p;
    if (p == NULL || !pp_tok_is_punct(p, "(")) { return NULL; }
    p = p->next;
    PpTok head;
    head.next = NULL;
    PpTok *tail = &head;
    int depth = 1;
    while (p != NULL && depth > 0) {
        if (pp_tok_is_punct(p, "(")) {
            depth++;
        } else if (pp_tok_is_punct(p, ")")) {
            depth--;
            if (depth == 0) {
                p = p->next;
                break;
            }
        }
        PpTok *cp = pp_alloc_tok(cpp);
        *cp = *p;
        cp->next = NULL;
        tail->next = cp;
        tail = cp;
        p = p->next;
    }
    *io_p = p;
    return head.next;
}

ZeusReadFileStatus embed_resolve_and_read(CppState *cpp, const char *filename,
                                                const char *emb_name, bool is_angled,
                                                bool has_limit, uint64_t limit_val,
                                                size_t max_budget, bool probe_only,
                                                uint8_t **out_data, size_t *out_len) {
    if (out_data != NULL) { *out_data = NULL; }
    if (out_len != NULL) { *out_len = 0u; }

    /* 1. Virtual headers (allowed even in ZEUS_SANDBOX_NO_FS_INCLUDES mode, still budget-capped!) */
    if (cpp->opts != NULL && cpp->opts->virtual_headers != NULL) {
        for (size_t vi = 0u; vi < cpp->opts->virtual_header_count; vi++) {
            const ZeusCppVirtualHeader *vh = &cpp->opts->virtual_headers[vi];
            if (vh->name != NULL && strcmp(vh->name, emb_name) == 0) {
                uint64_t want = (has_limit && limit_val < (uint64_t)vh->len)
                                    ? limit_val
                                    : (uint64_t)vh->len;
                if (probe_only) {
                    if (out_len != NULL) { *out_len = (size_t)want; }
                    return ZEUS_READ_FILE_OK;
                }
                if (want > (uint64_t)max_budget) {
                    return ZEUS_READ_FILE_TOO_LARGE;
                }
                size_t ulen = (size_t)want;
                uint8_t *buf = (uint8_t *)malloc(ulen > 0u ? ulen : 1u);
                if (buf == NULL) { return ZEUS_READ_FILE_IO_ERR; }
                if (ulen > 0u && vh->src != NULL) {
                    memcpy(buf, vh->src, ulen);
                }
                if (out_data != NULL) { *out_data = buf; } else { free(buf); }
                if (out_len != NULL) { *out_len = ulen; }
                return ZEUS_READ_FILE_OK;
            }
        }
    }

    if (cpp->opts != NULL && cpp->opts->no_fs_includes) {
        return ZEUS_READ_FILE_NOT_FOUND;
    }

    /* 2. Filesystem regular-file search (current file directory first for "...", then include paths) */
    char candidate[1024];
    ZeusReadFileStatus st = ZEUS_READ_FILE_NOT_FOUND;
    if (!is_angled && filename != NULL) {
        const char *sl = strrchr(filename, '/');
        const char *bsl = strrchr(filename, '\\');
        if (bsl != NULL && (sl == NULL || bsl > sl)) { sl = bsl; }
        if (sl != NULL) {
            size_t dlen = (size_t)(sl - filename);
            if (dlen + 1u + strlen(emb_name) < sizeof(candidate)) {
                memcpy(candidate, filename, dlen);
                candidate[dlen] = '/';
                strcpy(candidate + dlen + 1u, emb_name);
                st = zeus_read_regular_file_limited(candidate, has_limit, limit_val,
                                                   max_budget, probe_only, out_data, out_len);
                if (st != ZEUS_READ_FILE_NOT_FOUND) { return st; }
            }
        }
    }
    if (!is_angled) {
        st = zeus_read_regular_file_limited(emb_name, has_limit, limit_val,
                                           max_budget, probe_only, out_data, out_len);
        if (st != ZEUS_READ_FILE_NOT_FOUND) { return st; }
    }
    if (cpp->opts != NULL) {
        for (size_t i = 0u; i < cpp->opts->include_path_count; i++) {
            const char *dir = cpp->opts->include_paths[i];
            if (dir == NULL || dir[0] == '\0') { continue; }
            (void)snprintf(candidate, sizeof(candidate), "%s/%s", dir, emb_name);
            st = zeus_read_regular_file_limited(candidate, has_limit, limit_val,
                                               max_budget, probe_only, out_data, out_len);
            if (st != ZEUS_READ_FILE_NOT_FOUND) { return st; }
        }
    }
    return ZEUS_READ_FILE_NOT_FOUND;
}

static void cpp_handle_embed_dir(CppState *cpp, const char *filename, ZeusSourceLoc dir_loc,
                                 PpTok *args, ZeusTokenList *out_tokens) {
    PpTok *tok = args;
    if (tok != NULL && tok->kind != PP_STR && !pp_tok_is_punct(tok, "<")) {
        tok = expand_token_list(cpp, args);
    }
    char emb_name[512];
    bool is_angled = false;
    PpTok *params = NULL;
    if (tok != NULL && tok->kind == PP_STR && tok->raw_len >= 2u) {
        size_t n = (size_t)tok->raw_len - 2u;
        if (n >= sizeof(emb_name)) { n = sizeof(emb_name) - 1u; }
        memcpy(emb_name, tok->raw + 1u, n);
        emb_name[n] = '\0';
        params = tok->next;
    } else if (tok != NULL && pp_tok_is_punct(tok, "<")) {
        is_angled = true;
        size_t w = 0u;
        PpTok *p = tok->next;
        while (p != NULL && !pp_tok_is_punct(p, ">")) {
            if (w + p->raw_len < sizeof(emb_name) - 1u) {
                memcpy(emb_name + w, p->raw, p->raw_len);
                w += p->raw_len;
            }
            p = p->next;
        }
        emb_name[w] = '\0';
        if (p == NULL || !pp_tok_is_punct(p, ">")) {
            zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                          "unterminated '<filename>' in #embed");
            cpp->had_error = true;
            return;
        }
        params = p->next;
    } else {
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                      "expected \"filename\" or <filename> after #embed");
        cpp->had_error = true;
        return;
    }

    /* Always macro-expand #embed parameters per C23 §6.10.3.1 */
    if (params != NULL) {
        params = expand_token_list(cpp, params);
    }

    /* Parse optional C23 embed parameters: limit(...), prefix(...), suffix(...), if_empty(...) */
    bool has_limit = false;
    bool has_prefix = false;
    bool has_suffix = false;
    bool has_if_empty = false;
    uint64_t limit_val = 0u;
    PpTok *prefix_toks = NULL;
    PpTok *suffix_toks = NULL;
    PpTok *if_empty_toks = NULL;
    PpTok *pp = params;
    while (pp != NULL) {
        if (pp->kind != PP_IDENT || pp->ident.ptr == NULL) {
            zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                          "expected #embed parameter name");
            cpp->had_error = true;
            return;
        }
        const char *pn = pp->ident.ptr;
        pp = pp->next;
        if (pp == NULL || !pp_tok_is_punct(pp, "(")) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "expected '(' after #embed parameter '%s'", pn);
            cpp->had_error = true;
            return;
        }
        PpTok *pargs = embed_collect_paren_args(cpp, &pp);
        if (strcmp(pn, "limit") == 0 || strcmp(pn, "__limit__") == 0) {
            if (has_limit) {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                              "duplicate #embed parameter 'limit'");
                cpp->had_error = true;
                return;
            }
            IfVal iv = eval_if_line_val(cpp, filename, pargs, dir_loc);
            if (!iv.is_unsigned && iv.val < 0) {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                              "#embed limit() must be non-negative");
                cpp->had_error = true;
                return;
            }
            has_limit = true;
            limit_val = (uint64_t)iv.val;
        } else if (strcmp(pn, "prefix") == 0 || strcmp(pn, "__prefix__") == 0) {
            if (has_prefix) {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                              "duplicate #embed parameter 'prefix'");
                cpp->had_error = true;
                return;
            }
            has_prefix = true;
            prefix_toks = pargs;
        } else if (strcmp(pn, "suffix") == 0 || strcmp(pn, "__suffix__") == 0) {
            if (has_suffix) {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                              "duplicate #embed parameter 'suffix'");
                cpp->had_error = true;
                return;
            }
            has_suffix = true;
            suffix_toks = pargs;
        } else if (strcmp(pn, "if_empty") == 0 || strcmp(pn, "__if_empty__") == 0) {
            if (has_if_empty) {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                              "duplicate #embed parameter 'if_empty'");
                cpp->had_error = true;
                return;
            }
            has_if_empty = true;
            if_empty_toks = pargs;
        } else {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "unknown #embed parameter '%s'", pn);
            cpp->had_error = true;
            return;
        }
    }

    /* Enforce cumulative per-TU token budget against ZEUS_MAX_MACRO_TOKENS (2 tokens per byte) */
    size_t rem_toks = (cpp->expanded_tokens < ZEUS_MAX_MACRO_TOKENS)
                          ? (size_t)(ZEUS_MAX_MACRO_TOKENS - cpp->expanded_tokens)
                          : 0u;
    size_t max_budget = rem_toks / 2u;

    uint8_t *raw_bytes = NULL;
    size_t raw_len = 0u;
    ZeusReadFileStatus rst = embed_resolve_and_read(cpp, filename, emb_name, is_angled,
                                                   has_limit, limit_val, max_budget, false,
                                                   &raw_bytes, &raw_len);
    if (rst != ZEUS_READ_FILE_OK) {
        if (rst == ZEUS_READ_FILE_TOO_LARGE) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "#embed '%s' exceeds maximum token budget", emb_name);
        } else if (rst == ZEUS_READ_FILE_NOT_REGULAR) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "#embed '%s' is not a regular file", emb_name);
        } else if (cpp->opts != NULL && cpp->opts->no_fs_includes) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "#embed '%s' disabled in sandbox mode", emb_name);
        } else {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "cannot find #embed file '%s'", emb_name);
        }
        cpp->had_error = true;
        return;
    }

    uint32_t fid = cpp->cur_file_id;
    uint32_t packed_lc = zeus_pack_line_col(dir_loc.line, dir_loc.col);
    if (raw_len == 0u) {
        if (if_empty_toks != NULL) {
            PpTok *exp = expand_token_list(cpp, if_empty_toks);
            if (!cpp->had_error) {
                for (const PpTok *et = exp; et != NULL; et = et->next) {
                    emit_pp_tok_to_list_fast(cpp, et, filename, fid, out_tokens);
                }
            }
        }
    } else {
        if (prefix_toks != NULL) {
            PpTok *exp = expand_token_list(cpp, prefix_toks);
            if (cpp->had_error) {
                free(raw_bytes);
                return;
            }
            for (const PpTok *et = exp; et != NULL; et = et->next) {
                emit_pp_tok_to_list_fast(cpp, et, filename, fid, out_tokens);
            }
        }
        size_t need_toks = 0u;
        if (cpp->had_error || cpp->expanded_tokens >= ZEUS_MAX_MACRO_TOKENS ||
            !zeus_mul_size(raw_len, 2u, &need_toks) ||
            need_toks > (size_t)(ZEUS_MAX_MACRO_TOKENS - cpp->expanded_tokens)) {
            if (!cpp->had_error) {
                zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                               "#embed '%s' exceeds maximum token budget", emb_name);
                cpp->had_error = true;
            }
            free(raw_bytes);
            return;
        }
        cpp->expanded_tokens += (uint32_t)need_toks;
        if (out_tokens->count + need_toks > out_tokens->cap) {
            if (!zeus_token_list_reserve(out_tokens, out_tokens->count + need_toks + 64u)) {
                free(raw_bytes);
                cpp->had_error = true;
                return;
            }
        }
        for (size_t bi = 0u; bi < raw_len; bi++) {
            if (bi > 0u) {
                ZeusToken *ct = &out_tokens->data[out_tokens->count++];
                memset(ct, 0, sizeof(*ct));
                ct->kind = (uint8_t)TOK_COMMA;
                ct->file_id = fid & ZEUS_TOK_FILE_ID_MASK;
                ct->line_col = packed_lc;
            }
            ZeusToken *nt = &out_tokens->data[out_tokens->count++];
            memset(nt, 0, sizeof(*nt));
            nt->kind = (uint8_t)TOK_INT_LIT;
            nt->file_id = fid & ZEUS_TOK_FILE_ID_MASK;
            nt->line_col = packed_lc;
            nt->int_val = (uint64_t)raw_bytes[bi];
        }
        if (suffix_toks != NULL) {
            PpTok *exp = expand_token_list(cpp, suffix_toks);
            if (!cpp->had_error) {
                for (const PpTok *et = exp; et != NULL; et = et->next) {
                    emit_pp_tok_to_list_fast(cpp, et, filename, fid, out_tokens);
                }
            }
        }
    }
    free(raw_bytes);
}

typedef struct StreamRunState {
    const char *filename;
    const char *interned_file;
    uint32_t cur_file_id;
    PpCursor cur;
    CondFrame conds[256];
    uint32_t cond_depth;
    PpTok *pending;
    bool guard_checked;
    bool guard_active;
    ZeusStr guard_name;
    /* Chunk boundary tracking (used only when chunk_target > 0) */
    uint32_t brace_depth;
    uint32_t paren_depth;
    bool saw_fn_paren;
    bool saw_eq;
    bool saw_typedef;
    uint8_t prev_kind;
    const char *prev_ident;
    /* Streaming FILE* refill state (used only by zeus_cpp_stream_new_file) */
    FILE *file_fp;
    char *file_buf;
    size_t file_buf_cap;
    uint32_t *file_splices;
    uint32_t file_splices_cap;
    bool file_eof;
    bool done;
} StreamRunState;

static bool stream_refill_file_buf(StreamRunState *st, PpCursor *cur) {
    if (st->file_fp == NULL || st->file_eof) {
        return false;
    }
    size_t keep_from = cur->pos;
    if (cur->pos >= cur->line_start && cur->pos - cur->line_start < 32768u) {
        keep_from = cur->line_start;
    }
    size_t keep_len = (keep_from < cur->len) ? (cur->len - keep_from) : 0u;

    /* Preserve remaining splice offsets shifted left by keep_from */
    uint32_t new_sp_cnt = 0u;
    if (st->file_splices != NULL && cur->splice_idx < cur->splice_count) {
        for (uint32_t k = cur->splice_idx; k < cur->splice_count; k++) {
            if ((size_t)st->file_splices[k] >= keep_from) {
                st->file_splices[new_sp_cnt++] = st->file_splices[k] - (uint32_t)keep_from;
            }
        }
    }

    if (keep_len + 65536u >= st->file_buf_cap) {
        size_t ncap = st->file_buf_cap != 0u ? st->file_buf_cap * 2u : (256u * 1024u);
        while (ncap < keep_len + 65536u + 16u) { ncap *= 2u; }
        char *nb = (char *)realloc(st->file_buf, ncap + 16u);
        if (nb == NULL) { return false; }
        st->file_buf = nb;
        st->file_buf_cap = ncap;
    }
    if (keep_len > 0u && keep_from > 0u) {
        memmove(st->file_buf, st->file_buf + keep_from, keep_len);
    }
    cur->pos -= keep_from;
    cur->line_start = (cur->line_start >= keep_from) ? (cur->line_start - keep_from) : 0u;

    size_t want = st->file_buf_cap - keep_len;
    size_t got = fread(st->file_buf + keep_len, 1u, want, st->file_fp);
    if (got < want) {
        st->file_eof = true;
    }
    size_t total = keep_len + got;

    /* Splice only the newly read region (backing up 2 bytes in case `\` or `\r` straddled) */
    size_t scan_start = keep_len;
    if (scan_start > 0u && (st->file_buf[scan_start - 1u] == '\\' ||
                            st->file_buf[scan_start - 1u] == '\r')) {
        scan_start--;
        if (scan_start > 0u && st->file_buf[scan_start - 1u] == '\\') {
            scan_start--;
        }
    }
    size_t i = scan_start;
    size_t w = scan_start;
    while (i < total) {
        char *bs = (char *)memchr(st->file_buf + i, '\\', total - i);
        if (bs == NULL) {
            size_t rem = total - i;
            if (rem > 0u && w != i) { memmove(st->file_buf + w, st->file_buf + i, rem); }
            w += rem;
            break;
        }
        size_t chunk = (size_t)(bs - (st->file_buf + i));
        if (chunk > 0u) {
            if (w != i) { memmove(st->file_buf + w, st->file_buf + i, chunk); }
            w += chunk;
            i += chunk;
        }
        if (i + 1u < total && st->file_buf[i + 1u] == '\n') {
            if (new_sp_cnt >= st->file_splices_cap) {
                uint32_t ncap = st->file_splices_cap != 0u ? st->file_splices_cap * 2u : 256u;
                uint32_t *ns = (uint32_t *)realloc(st->file_splices, sizeof(uint32_t) * ncap);
                if (ns == NULL) { return false; }
                st->file_splices = ns;
                st->file_splices_cap = ncap;
            }
            st->file_splices[new_sp_cnt++] = (uint32_t)w;
            i += 2u;
            continue;
        }
        if (i + 2u < total && st->file_buf[i + 1u] == '\r' && st->file_buf[i + 2u] == '\n') {
            if (new_sp_cnt >= st->file_splices_cap) {
                uint32_t ncap = st->file_splices_cap != 0u ? st->file_splices_cap * 2u : 256u;
                uint32_t *ns = (uint32_t *)realloc(st->file_splices, sizeof(uint32_t) * ncap);
                if (ns == NULL) { return false; }
                st->file_splices = ns;
                st->file_splices_cap = ncap;
            }
            st->file_splices[new_sp_cnt++] = (uint32_t)w;
            i += 3u;
            continue;
        }
        st->file_buf[w++] = st->file_buf[i++];
    }
    st->file_buf[w] = '\0';
    cur->s = st->file_buf;
    cur->len = w;
    cur->splices = st->file_splices;
    cur->splice_count = new_sp_cnt;
    cur->splice_idx = 0u;
    return true;
}

static bool cpp_is_non_fn_paren_ident(const char *s) {
    if (s == NULL) { return false; }
    if (s[0] == '_') {
        return strcmp(s, "__attribute__") == 0 || strcmp(s, "__attribute") == 0 ||
               strcmp(s, "__asm__") == 0 || strcmp(s, "__asm") == 0 ||
               strcmp(s, "__typeof__") == 0 || strcmp(s, "__typeof") == 0;
    }
    if (s[0] == 'a') {
        return strcmp(s, "asm") == 0 || strcmp(s, "alignas") == 0;
    }
    if (s[0] == 't') {
        return strcmp(s, "typeof") == 0;
    }
    return false;
}

static bool cpp_chunk_update_depth(StreamRunState *st, const ZeusTokenList *out, size_t from) {
    bool last_boundary = false;
    uint32_t bd = st->brace_depth;
    uint32_t pd = st->paren_depth;
    bool sfp = st->saw_fn_paren;
    bool seq = st->saw_eq;
    bool std = st->saw_typedef;
    const ZeusToken *data = out->data;
    size_t cnt = out->count;
    for (size_t i = from; i < cnt; i++) {
        uint8_t k = (uint8_t)data[i].kind;
        if (bd > 0u) {
            if (k == TOK_LBRACE) {
                bd++;
                last_boundary = false;
            } else if (k == TOK_RBRACE) {
                bd--;
                if (bd == 0u && pd == 0u && sfp && !seq && !std) {
                    sfp = false;
                    seq = false;
                    std = false;
                    last_boundary = true;
                } else {
                    last_boundary = false;
                }
            } else {
                last_boundary = false;
            }
            continue;
        }
        last_boundary = false;
        if (k == TOK_LBRACE) {
            bd++;
        } else if (k == TOK_LPAREN) {
            if (pd == 0u) {
                uint8_t pk = (i > from) ? (uint8_t)data[i - 1u].kind : st->prev_kind;
                const char *pi = (i > from)
                                     ? ((data[i - 1u].kind == TOK_IDENT) ? data[i - 1u].text.ptr : NULL)
                                     : st->prev_ident;
                if (pk != TOK_KW_ALIGNAS && pk != TOK_KW_SIZEOF && pk != TOK_KW_ALIGNOF &&
                    pk != TOK_KW_STATIC_ASSERT &&
                    !(pk == TOK_IDENT && cpp_is_non_fn_paren_ident(pi))) {
                    sfp = true;
                }
            }
            pd++;
        } else if (k == TOK_RPAREN) {
            if (pd > 0u) { pd--; }
        } else if (pd == 0u) {
            if (k == TOK_SEMI) {
                sfp = false;
                seq = false;
                std = false;
                last_boundary = true;
            } else if (k == TOK_ASSIGN) {
                seq = true;
            } else if (k == TOK_KW_TYPEDEF) {
                std = true;
            }
        }
    }
    if (cnt > from) {
        st->prev_kind = (uint8_t)data[cnt - 1u].kind;
        st->prev_ident = (data[cnt - 1u].kind == TOK_IDENT) ? data[cnt - 1u].text.ptr : NULL;
    }
    st->brace_depth = bd;
    st->paren_depth = pd;
    st->saw_fn_paren = sfp;
    st->saw_eq = seq;
    st->saw_typedef = std;
    return last_boundary;
}

static void stream_run_init(CppState *cpp, StreamRunState *st, const char *filename,
                            const char *src, size_t raw_len, bool pre_spliced,
                            bool splice_in_place, ZeusTokenList *out_tokens) {
    memset(st, 0, sizeof(*st));
    size_t len = raw_len;
    uint32_t *splices = NULL;
    uint32_t splice_count = 0u;
    const char *s = src;
    if (pre_spliced) {
        CachedFile *cf = filename != NULL ? find_cached_file(cpp, filename) : NULL;
        if (cf != NULL) {
            s = cf->spliced;
            len = cf->spliced_len;
            splices = cf->splices;
            splice_count = cf->splice_count;
        }
    } else if (splice_in_place) {
        s = splice_lines_in_place(cpp->arena, (char *)(uintptr_t)src, raw_len, &len,
                                  &splices, &splice_count);
    } else {
        s = splice_lines(cpp->arena, src, raw_len, &len, &splices, &splice_count);
    }
    const char *interned_file = filename != NULL
                                    ? zeus_intern(cpp->interner, filename).ptr
                                    : zeus_intern(cpp->interner, "<mem>").ptr;
    uint32_t cur_file_id = zeus_token_list_add_file(out_tokens, interned_file);
    cpp->cur_file_id = cur_file_id;
    if (out_tokens->file_flags != NULL && cur_file_id < out_tokens->file_count) {
        out_tokens->file_flags[cur_file_id] |= cpp->cur_file_flags;
    }
    st->filename = filename;
    st->interned_file = interned_file;
    st->cur_file_id = cur_file_id;
    st->cur.s = s;
    st->cur.len = len;
    st->cur.pos = 0u;
    st->cur.line_start = 0u;
    st->cur.line = 1u;
    st->cur.line_delta = 0;
    st->cur.filename = interned_file;
    st->cur.splices = splices;
    st->cur.splice_count = splice_count;
    st->cur.splice_idx = 0u;
    st->cur.at_bol = true;
    st->cur.has_space = false;
}

static void stream_run_step(CppState *cpp, StreamRunState *st,
                            ZeusTokenList *out_tokens, size_t chunk_target) {
    const char *filename = st->filename;
    const char *s = st->cur.s;
    size_t len = st->cur.len;
    uint32_t cur_file_id = st->cur_file_id;
    PpCursor cur = st->cur;
    CondFrame *conds = st->conds;
    uint32_t cond_depth = st->cond_depth;
    PpTok *pending = st->pending;
    bool guard_checked = st->guard_checked;
    bool guard_active = st->guard_active;
    ZeusStr guard_name = st->guard_name;
    size_t scanned_to = out_tokens->count;
    bool paused = false;

    while (!cpp->had_error) {
        if (st->file_fp != NULL && !st->file_eof && pending == NULL &&
            (len - cur.pos) < 32768u) {
            if (stream_refill_file_buf(st, &cur)) {
                s = cur.s;
                len = cur.len;
            }
        }
        if (chunk_target > 0u && out_tokens->count > scanned_to) {
            bool is_bnd = cpp_chunk_update_depth(st, out_tokens, scanned_to);
            scanned_to = out_tokens->count;
            if (is_bnd && pending == NULL && out_tokens->count >= chunk_target &&
                st->brace_depth == 0u && st->paren_depth == 0u) {
                paused = true;
                break;
            }
        }
        if (pending != NULL) {
            PpTok *tok = pending;
            if (tok->kind == PP_END_MACRO) {
                tok->end_macro->is_expanding = false;
                pending = tok->next;
                continue;
            }
            if (tok->kind == PP_IDENT && !tok->no_expand) {
                if (tok->ident.ptr == cpp->kw_pragma.ptr) {
                    if (pp_cur_ensure_func_args(cpp, &cur, tok)) {
                        bool saved_ephem = cpp->use_ephem;
                        cpp->use_ephem = false;
                        pending = cpp_consume_pragma_op(cpp, filename, tok, out_tokens);
                        cpp->use_ephem = saved_ephem;
                        continue;
                    }
                }
                PpMacro *m = cpp_find_macro(cpp, tok->ident);
                if (m != NULL) {
                    if (m->is_expanding) {
                        tok->no_expand = true;
                    } else if (!m->is_func_like || pp_cur_ensure_func_args(cpp, &cur, tok)) {
                        PpTok *rest = tok->next;
                        PpTok *rep_tail = NULL;
                        PpTok *rep = expand_one_macro(cpp, m, tok, &rest, &rep_tail);
                        if (rep != NULL) {
                            rep_tail->next = rest;
                            pending = rep;
                        } else {
                            pending = rest;
                        }
                        continue;
                    }
                }
            }
            emit_pp_tok_to_list_fast(cpp, tok, cur.filename, cur_file_id, out_tokens);
            pending = tok->next;
            continue;
        }
        if (cpp->use_ephem) {
            cpp->use_ephem = false;
            cpp->ephem_tok_left = 0u;
            zeus_arena_reset(&cpp->ephem_arena);
        }

        bool active = (cond_depth == 0u) || conds[cond_depth - 1u].cur_active;

        if (!active) {
            /* Fast inactive-block skip: scan straight across non-directive lines without
             * re-entering the outer loop or calling pp_cur_skip_ws_comments per line. */
            size_t next_sp = (cur.splice_idx < cur.splice_count)
                                 ? (size_t)cur.splices[cur.splice_idx]
                                 : len + 1u;
            size_t pos = cur.pos;
            while (pos < len) {
                while (pos < len && (k_fast_cc[(unsigned char)s[pos]] & 8u) != 0u) { pos++; }
                if (st->file_fp != NULL && !st->file_eof && (len - pos) < 4096u) {
                    break;
                }
                if (pos >= len) { break; }
                unsigned char wc = (unsigned char)s[pos];
                if (cur.at_bol && (wc == '#' || (wc == '%' && pos + 1u < len && s[pos + 1u] == ':'))) {
                    break;
                }
                if (wc == '\n' && pos < next_sp) {
                    pos++;
                    cur.line++;
                    cur.line_start = pos;
                    cur.at_bol = true;
                    continue;
                }
                if (pos >= next_sp) {
                    cur.pos = pos;
                    pp_cur_skip_ws_comments(cpp, &cur, false);
                    pos = cur.pos;
                    next_sp = (cur.splice_idx < cur.splice_count)
                                  ? (size_t)cur.splices[cur.splice_idx]
                                  : len + 1u;
                    if (pos < len && cur.at_bol &&
                        (s[pos] == '#' || (s[pos] == '%' && pos + 1u < len && s[pos + 1u] == ':'))) {
                        break;
                    }
                    if (st->file_fp != NULL && !st->file_eof && (len - pos) < 4096u) {
                    break;
                }
                if (pos >= len) { break; }
                }
                bool has_slash = false;
                size_t line_end = swar_find_nl_or_slash(s, pos, next_sp < len ? next_sp : len, &has_slash);
                if (!has_slash && line_end < next_sp) {
                    if (line_end < len) {
                        pos = line_end + 1u;
                        cur.line++;
                        cur.line_start = pos;
                        cur.at_bol = true;
                    } else {
                        pos = len;
                    }
                    continue;
                }
                cur.pos = pos;
                pp_cur_skip_ws_comments(cpp, &cur, false);
                pos = cur.pos;
                next_sp = (cur.splice_idx < cur.splice_count)
                              ? (size_t)cur.splices[cur.splice_idx]
                              : len + 1u;
                if (st->file_fp != NULL && !st->file_eof && (len - pos) < 4096u) {
                    break;
                }
                if (pos >= len) { break; }
                if (cur.at_bol && (s[pos] == '#' || (s[pos] == '%' && pos + 1u < len && s[pos + 1u] == ':'))) {
                    break;
                }
                pp_cur_skip_inactive_line(cpp, &cur);
                pos = cur.pos;
                next_sp = (cur.splice_idx < cur.splice_count)
                              ? (size_t)cur.splices[cur.splice_idx]
                              : len + 1u;
            }
            cur.pos = pos;
            if (st->file_fp != NULL && !st->file_eof && (len - cur.pos) < 4096u) {
                continue;
            }
            if (cur.pos >= cur.len) { break; }
        } else {
            if (guard_checked && !guard_active && cur.line_delta == 0 &&
                out_tokens->count < out_tokens->cap &&
                (st->file_fp == NULL || st->file_eof || (len - cur.pos) >= 8192u) &&
                (chunk_target == 0u || out_tokens->count < chunk_target || st->brace_depth > 0u)) {
                size_t hot_lim = (chunk_target > 0u && out_tokens->count < chunk_target)
                                     ? chunk_target
                                     : 0u;
                bool stop_rb = (chunk_target > 0u && out_tokens->count >= chunk_target);
                size_t soft_stop = (st->file_fp != NULL && !st->file_eof && cur.len > 4096u)
                                       ? (cur.len - 4096u)
                                       : cur.len;
                bool fast_bd = (chunk_target > 0u && st->brace_depth > 0u &&
                                out_tokens->count == scanned_to);
                bool stop_lb = (chunk_target > 0u && st->brace_depth == 0u);
                uint32_t bd_val = st->brace_depth;
                cpp_scan_hot_tokens(cpp, &cur, cur_file_id, out_tokens, hot_lim, soft_stop,
                                    stop_rb, stop_lb, fast_bd ? &bd_val : NULL);
                if (fast_bd) {
                    if (bd_val > 0u) {
                        st->brace_depth = bd_val;
                        scanned_to = out_tokens->count;
                    } else if (out_tokens->count > scanned_to) {
                        /* Only the closing '}' token dropped bd from 1 -> 0 */
                        st->brace_depth = 1u;
                        scanned_to = out_tokens->count - 1u;
                    }
                }
                if (chunk_target > 0u && out_tokens->count > scanned_to) {
                    bool is_bnd = cpp_chunk_update_depth(st, out_tokens, scanned_to);
                    scanned_to = out_tokens->count;
                    if (is_bnd && out_tokens->count >= chunk_target &&
                        st->brace_depth == 0u && st->paren_depth == 0u) {
                        paused = true;
                        break;
                    }
                }
                if (st->file_fp != NULL && !st->file_eof && (len - cur.pos) < 8192u) {
                    continue;
                }
                if (cur.pos >= len) { break; }
            }

            /* Fast inline whitespace/newline/comment skip using local register `pos` */
            size_t next_sp = (cur.splice_idx < cur.splice_count)
                                 ? (size_t)cur.splices[cur.splice_idx]
                                 : len + 1u;
            size_t pos = cur.pos;
            while (pos < len) {
                unsigned char wc = (unsigned char)s[pos];
                if ((k_fast_cc[wc] & 8u) != 0u) {
                    pos++;
                    while (pos + 8u <= len) {
                        uint64_t sw = 0u;
                        memcpy(&sw, s + pos, 8u);
                        if (sw != UINT64_C(0x2020202020202020)) { break; }
                        pos += 8u;
                    }
                    cur.has_space = true;
                } else if (wc == '\n' && pos < next_sp) {
                    pos++;
                    cur.line++;
                    cur.line_start = pos;
                    cur.at_bol = true;
                    cur.has_space = true;
                } else if (wc == '/' && pos + 1u < len && pos + 1u < next_sp) {
                    char nc = s[pos + 1u];
                    if (nc == '/') {
                        size_t lim = next_sp < len ? next_sp : len;
                        size_t npos = swar_find_nl(s, pos + 2u, lim);
                        if (npos >= next_sp) { break; }
                        pos = npos;
                        cur.has_space = true;
                    } else if (nc == '*') {
                        size_t after = 0u;
                        if (!scan_block_comment_swar(s, len, pos + 2u, next_sp,
                                                     &cur.line, &cur.line_start, &after)) {
                            break;
                        }
                        pos = after;
                        cur.has_space = true;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            cur.pos = pos;
            if (cur.pos < len &&
                ((s[cur.pos] == '/' && cur.pos + 1u < len &&
                  (s[cur.pos + 1u] == '/' || s[cur.pos + 1u] == '*')) ||
                 s[cur.pos] == '\n' || cur.pos >= next_sp)) {
                pp_cur_skip_ws_comments(cpp, &cur, false);
            }
            if (cur.pos >= cur.len) { break; }
        }

        /* Directive line starts with '#' or digraph '%:' at beginning of line */
        if (cur.at_bol &&
            (cur.s[cur.pos] == '#' ||
             (cur.s[cur.pos] == '%' && cur.pos + 1u < cur.len && cur.s[cur.pos + 1u] == ':'))) {
            size_t hash_len = (cur.s[cur.pos] == '#') ? 1u : 2u;
            uint32_t raw_dir_line = cur.line;
            ZeusSourceLoc dir_loc = {cur.filename, pp_cur_adj_line(&cur, raw_dir_line),
                                    (uint32_t)(cur.pos - cur.line_start + 1u),
                                    (uint32_t)cur.pos, (uint32_t)hash_len};
            cur.pos += hash_len;
            cur.at_bol = false;
            cur.has_space = false;

            /* Fast zero-alloc directive skip inside inactive #if/#ifdef branches */
            if (!active) {
                while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 8u) != 0u) {
                    cur.pos++;
                }
                if (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 1u) != 0u) {
                    size_t ds = cur.pos;
                    while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 2u) != 0u) {
                        cur.pos++;
                    }
                    size_t dn = cur.pos - ds;
                    const char *dp = s + ds;
                    if ((dn == 2u && dp[0] == 'i' && dp[1] == 'f') ||
                        (dn == 5u && memcmp(dp, "ifdef", 5u) == 0) ||
                        (dn == 6u && memcmp(dp, "ifndef", 6u) == 0)) {
                        if (cond_depth >= 256u) {
                            zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                          "maximum #if nesting depth exceeded");
                            cpp->had_error = true;
                            break;
                        }
                        CondFrame *f = &conds[cond_depth++];
                        f->parent_active = false;
                        f->cur_active = false;
                        f->branch_taken = false;
                        f->saw_else = false;
                        f->loc = dir_loc;
                        pp_cur_skip_inactive_line(cpp, &cur);
                        continue;
                    }
                    if (dn == 5u && memcmp(dp, "endif", 5u) == 0 && cond_depth > 0u) {
                        cond_depth--;
                        pp_cur_skip_inactive_line(cpp, &cur);
                        continue;
                    }
                    if (dn == 4u && memcmp(dp, "else", 4u) == 0 &&
                        cond_depth > 0u && !conds[cond_depth - 1u].saw_else) {
                        if (guard_active && cond_depth == 1u) { guard_active = false; }
                        CondFrame *f = &conds[cond_depth - 1u];
                        f->saw_else = true;
                        f->cur_active = f->parent_active && !f->branch_taken;
                        f->branch_taken = true;
                        pp_cur_skip_inactive_line(cpp, &cur);
                        continue;
                    }
                    if (((dn == 4u && memcmp(dp, "elif", 4u) == 0) ||
                         (cpp->c23_mode && ((dn == 7u && memcmp(dp, "elifdef", 7u) == 0) ||
                                            (dn == 8u && memcmp(dp, "elifndef", 8u) == 0)))) &&
                        cond_depth > 0u && !conds[cond_depth - 1u].saw_else) {
                        CondFrame *f = &conds[cond_depth - 1u];
                        if (!f->parent_active || f->branch_taken) {
                            if (guard_active && cond_depth == 1u) { guard_active = false; }
                            f->cur_active = false;
                            pp_cur_skip_inactive_line(cpp, &cur);
                            continue;
                        }
                        cur.pos = ds; /* Fall through to full #elif/#elifdef/#elifndef evaluation */
                    } else if (!(dn == 4u && (memcmp(dp, "else", 4u) == 0 || memcmp(dp, "elif", 4u) == 0)) &&
                               !(cpp->c23_mode && ((dn == 7u && memcmp(dp, "elifdef", 7u) == 0) ||
                                                   (dn == 8u && memcmp(dp, "elifndef", 8u) == 0))) &&
                               !(dn == 5u && memcmp(dp, "endif", 5u) == 0)) {
                        pp_cur_skip_inactive_line(cpp, &cur);
                        continue;
                    } else {
                        cur.pos = ds; /* Let error path emit diagnostic */
                    }
                } else if (cur.pos < len && s[cur.pos] != '/') {
                    pp_cur_skip_inactive_line(cpp, &cur);
                    continue;
                }
            } else if (guard_checked && !(guard_active && cond_depth == 0u)) {
                /* Fast zero-alloc path for active #endif / #else / #ifdef / #ifndef */
                size_t save_pos = cur.pos;
                while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 8u) != 0u) {
                    cur.pos++;
                }
                if (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 1u) != 0u) {
                    size_t ds = cur.pos;
                    while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 2u) != 0u) {
                        cur.pos++;
                    }
                    size_t dn = cur.pos - ds;
                    const char *dp = s + ds;
                    if (dn == 5u && memcmp(dp, "endif", 5u) == 0 && cond_depth > 0u) {
                        cond_depth--;
                        pp_cur_skip_inactive_line(cpp, &cur);
                        continue;
                    }
                    if (dn == 4u && memcmp(dp, "else", 4u) == 0 &&
                        cond_depth > 0u && !conds[cond_depth - 1u].saw_else) {
                        if (guard_active && cond_depth == 1u) { guard_active = false; }
                        CondFrame *f = &conds[cond_depth - 1u];
                        f->saw_else = true;
                        f->cur_active = f->parent_active && !f->branch_taken;
                        f->branch_taken = true;
                        pp_cur_skip_inactive_line(cpp, &cur);
                        continue;
                    }
                    if ((dn == 5u && memcmp(dp, "ifdef", 5u) == 0) ||
                        (dn == 6u && memcmp(dp, "ifndef", 6u) == 0)) {
                        while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 8u) != 0u) {
                            cur.pos++;
                        }
                        if (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 1u) != 0u &&
                            cond_depth < 256u) {
                            size_t is = cur.pos;
                            while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 2u) != 0u) {
                                cur.pos++;
                            }
                            size_t in = cur.pos - is;
                            /* Ensure not an extended UCN/UTF-8 ident or builtin __has_include */
                            bool plain_id = (cur.pos >= len ||
                                             ((unsigned char)s[cur.pos] < 0x80u && s[cur.pos] != '\\'));
                            if (plain_id &&
                                !(in == 13u && memcmp(s + is, "__has_include", 13u) == 0) &&
                                !(in == 18u && memcmp(s + is, "__has_include_next", 18u) == 0) &&
                                !(in == 11u && memcmp(s + is, "__has_embed", 11u) == 0) &&
                                !(in == 13u && memcmp(s + is, "__has_builtin", 13u) == 0) &&
                                !(in == 15u && memcmp(s + is, "__has_attribute", 15u) == 0) &&
                                !(in == 13u && memcmp(s + is, "__has_feature", 13u) == 0) &&
                                !(in == 15u && memcmp(s + is, "__has_extension", 15u) == 0) &&
                                !(in == 17u && memcmp(s + is, "__has_c_attribute", 17u) == 0) &&
                                !(in == 24u && memcmp(s + is, "__has_declspec_attribute", 24u) == 0)) {
                                uint32_t ih = zeus_hash_bytes_inline(s + is, in);
                                bool def = (cpp_find_macro_raw(cpp, s + is, in, ih) != NULL);
                                bool taken = (dp[2] == 'n') ? !def : def;
                                CondFrame *f = &conds[cond_depth++];
                                f->parent_active = true;
                                f->cur_active = taken;
                                f->branch_taken = taken;
                                f->saw_else = false;
                                f->loc = dir_loc;
                                pp_cur_skip_inactive_line(cpp, &cur);
                                continue;
                            }
                        }
                    }
                    if (dn == 6u && memcmp(dp, "define", 6u) == 0) {
                        /* Fast path for object-like `#define NAME` or `#define NAME NUMBER` */
                        while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 8u) != 0u) {
                            cur.pos++;
                        }
                        if (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 1u) != 0u) {
                            size_t ns = cur.pos;
                            while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 2u) != 0u) {
                                cur.pos++;
                            }
                            size_t nn = cur.pos - ns;
                            bool name_plain = (cur.pos >= len ||
                                               ((unsigned char)s[cur.pos] < 0x80u &&
                                                s[cur.pos] != '\\' && s[cur.pos] != '('));
                            if (name_plain) {
                                size_t after_name = cur.pos;
                                while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 8u) != 0u) {
                                    cur.pos++;
                                }
                                bool is_empty = (cur.pos >= len || s[cur.pos] == '\n' ||
                                                 (s[cur.pos] == '/' && cur.pos + 1u < len && s[cur.pos + 1u] == '/'));
                                bool is_num = false;
                                size_t vs = cur.pos, vn = 0u;
                                if (!is_empty && cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 4u) != 0u) {
                                    while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 2u) != 0u) {
                                        cur.pos++;
                                    }
                                    vn = cur.pos - vs;
                                    size_t after_num = cur.pos;
                                    while (cur.pos < len && (k_fast_cc[(unsigned char)s[cur.pos]] & 8u) != 0u) {
                                        cur.pos++;
                                    }
                                    if (cur.pos >= len || s[cur.pos] == '\n' ||
                                        (s[cur.pos] == '/' && cur.pos + 1u < len && s[cur.pos + 1u] == '/')) {
                                        if (after_num >= len || s[after_num] != '.') {
                                            is_num = true;
                                        }
                                    }
                                }
                                if (is_empty || is_num) {
                                    uint32_t nh = zeus_hash_bytes_inline(s + ns, nn);
                                    ZeusStr mname = zeus_intern_n_fast(cpp->interner, s + ns, nn, nh);
                                    if (!(cpp->opts != NULL && cpp->opts->safec_mode &&
                                          is_protected_safec_macro(mname.ptr))) {
                                        PpMacro *prev_m = cpp_find_macro(cpp, mname);
                                        PpMacro prev_copy;
                                        bool had_prev = (prev_m != NULL && !prev_m->is_builtin_file &&
                                                         !prev_m->is_builtin_line && !prev_m->is_builtin_counter);
                                        if (had_prev) { prev_copy = *prev_m; }
                                        PpMacro *m = cpp_define_macro_obj(cpp, mname);
                                        m->def_loc = dir_loc;
                                        m->def_loc.col = (uint32_t)(ns - cur.line_start) + 1u;
                                        m->def_loc.length = (uint32_t)nn;
                                        if (m->def_loc.filename != NULL) {
                                            m->def_loc.filename = zeus_intern(cpp->interner, m->def_loc.filename).ptr;
                                        }
                                        if (is_num) {
                                            PpTok *bt = pp_alloc_tok(cpp);
                                            bt->kind = PP_NUMBER;
                                            bt->tok_kind = 0u;
                                            bt->at_bol = false;
                                            bt->has_space = false;
                                            bt->raw = (cpp->include_depth > 0u || cpp->streaming_file)
                                                          ? zeus_arena_strndup(cpp->arena, s + vs, vn)
                                                          : (s + vs);
                                            bt->raw_len = (uint32_t)vn;
                                            bt->loc = dir_loc;
                                            bt->ident.ptr = NULL;
                                            bt->ident.len = 0u;
                                            bt->ident.hash = 0u;
                                            bt->hideset = NULL;
                                            bt->next = NULL;
                                            m->body = bt;
                                        }
                                        if (had_prev && !pp_macros_identical(&prev_copy, m)) {
                                            bool is_sys = ((cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u);
                                            if (!is_sys) {
                                                zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                                               "macro '%s' redefined with different definition",
                                                               mname.ptr);
                                                cpp->had_error = true;
                                            }
                                        }
                                        (void)after_name;
                                        pp_cur_skip_inactive_line(cpp, &cur);
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                cur.pos = save_pos;
            }

            {
                size_t p_peek = cur.pos;
                while (p_peek < len && (k_fast_cc[(unsigned char)s[p_peek]] & 8u) != 0u) { p_peek++; }
                bool is_define_dir = (p_peek + 6u <= len && memcmp(s + p_peek, "define", 6u) == 0 &&
                                      (p_peek + 6u == len || (k_fast_cc[(unsigned char)s[p_peek + 6u]] & 2u) == 0u));
                if (!is_define_dir) {
                    cpp->use_ephem = true;
                }
            }
            PpTok *line_toks = pp_cur_lex_line(cpp, &cur);
            if (line_toks == NULL) {
                continue; /* null directive '#' */
            }
            if (line_toks->kind == PP_NUMBER) {
                if (active) {
                    uint32_t new_line = cpp_parse_u32(line_toks->raw, line_toks->raw_len);
                    cur.line_delta = (int64_t)new_line - (int64_t)(raw_dir_line + 1u);
                    if (line_toks->next != NULL && line_toks->next->kind == PP_STR &&
                        line_toks->next->raw_len >= 2u) {
                        size_t flen = line_toks->next->raw_len - 2u;
                        char *fbuf = (char *)zeus_arena_alloc_aligned(cpp->arena, flen + 1u, 1u);
                        memcpy(fbuf, line_toks->next->raw + 1u, flen);
                        fbuf[flen] = '\0';
                        cur.filename = fbuf;
                        cur_file_id = zeus_token_list_add_file(out_tokens, fbuf);
                    }
                }
                continue;
            }
            if (line_toks->kind != PP_IDENT) {
                if (active) {
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                  "invalid preprocessing directive");
                    cpp->had_error = true;
                }
                continue;
            }

            const char *dir = line_toks->ident.ptr;
            PpTok *args = line_toks->next;

            if (!guard_checked) {
                guard_checked = true;
                cpp_check_header_guard(cpp, dir, args, &guard_active, &guard_name);
            } else if (guard_active && cond_depth == 0u) {
                guard_active = false;
            }

            if (strcmp(dir, "ifdef") == 0 || strcmp(dir, "ifndef") == 0 || strcmp(dir, "if") == 0) {
                if (cond_depth >= 256u) {
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                  "maximum #if nesting depth exceeded");
                    cpp->had_error = true;
                    break;
                }
                bool taken = false;
                if (active) {
                    if (strcmp(dir, "if") == 0) {
                        taken = eval_if_line(cpp, filename, args, dir_loc);
                    } else {
                        if (args == NULL || args->kind != PP_IDENT) {
                            zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                          "expected macro name in #ifdef/#ifndef");
                            cpp->had_error = true;
                        } else {
                            bool def = is_macro_or_builtin_defined(cpp, args->ident);
                            taken = (dir[2] == 'n') ? !def : def;
                        }
                    }
                }
                CondFrame *f = &conds[cond_depth++];
                f->parent_active = active;
                f->cur_active = active && taken;
                f->branch_taken = taken;
                f->saw_else = false;
                f->loc = dir_loc;
                continue;
            }

            if (strcmp(dir, "elif") == 0) {
                if (guard_active && cond_depth == 1u) { guard_active = false; }
                if (cond_depth == 0u || conds[cond_depth - 1u].saw_else) {
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc, "unexpected #elif");
                    cpp->had_error = true;
                    continue;
                }
                CondFrame *f = &conds[cond_depth - 1u];
                if (!f->parent_active || f->branch_taken) {
                    f->cur_active = false;
                } else {
                    bool taken = eval_if_line(cpp, filename, args, dir_loc);
                    f->cur_active = taken;
                    f->branch_taken = taken;
                }
                continue;
            }

            if (cpp->c23_mode && (strcmp(dir, "elifdef") == 0 || strcmp(dir, "elifndef") == 0)) {
                if (guard_active && cond_depth == 1u) { guard_active = false; }
                if (cond_depth == 0u || conds[cond_depth - 1u].saw_else) {
                    zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc, "unexpected #%s", dir);
                    cpp->had_error = true;
                    continue;
                }
                CondFrame *f = &conds[cond_depth - 1u];
                if (!f->parent_active || f->branch_taken) {
                    f->cur_active = false;
                } else {
                    if (args == NULL || args->kind != PP_IDENT) {
                        zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                       "expected macro name in #%s", dir);
                        cpp->had_error = true;
                        f->cur_active = false;
                    } else {
                        bool def = is_macro_or_builtin_defined(cpp, args->ident);
                        bool taken = (dir[4] == 'n') ? !def : def;
                        f->cur_active = taken;
                        f->branch_taken = taken;
                    }
                }
                continue;
            }

            if (strcmp(dir, "else") == 0) {
                if (guard_active && cond_depth == 1u) { guard_active = false; }
                if (cond_depth == 0u || conds[cond_depth - 1u].saw_else) {
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc, "unexpected #else");
                    cpp->had_error = true;
                    continue;
                }
                CondFrame *f = &conds[cond_depth - 1u];
                f->saw_else = true;
                f->cur_active = f->parent_active && !f->branch_taken;
                f->branch_taken = true;
                continue;
            }

            if (strcmp(dir, "endif") == 0) {
                if (cond_depth == 0u) {
                    zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, dir_loc, "unexpected #endif");
                    cpp->had_error = true;
                } else {
                    cond_depth--;
                }
                continue;
            }

            if (!active) {
                continue;
            }

            if (strcmp(dir, "define") == 0) {
                cpp_handle_define_dir(cpp, filename, dir_loc, args);
                continue;
            }

            if (strcmp(dir, "undef") == 0) {
                if (args != NULL && args->kind == PP_IDENT) {
                    if (cpp->opts != NULL && cpp->opts->safec_mode &&
                        (cpp->cur_file_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_BUILTIN_SAFEC)) == 0u &&
                        is_protected_safec_macro(args->ident.ptr)) {
                        zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                                       "[SC0090] cannot undefine protected Safe C macro '%s'",
                                       args->ident.ptr);
                        zeus_diag_emit(cpp->diags, ZEUS_DIAG_NOTE, dir_loc,
                                      "Safe C annotations are protected and cannot be disabled via #undef");
                        cpp->had_error = true;
                    } else {
                        cpp_undef_macro(cpp, args->ident);
                    }
                }
                continue;
            }

            if (strcmp(dir, "include") == 0) {
                cpp_handle_include_dir(cpp, filename, dir_loc, args, false, out_tokens);
                continue;
            }

            if (strcmp(dir, "include_next") == 0) {
                cpp_handle_include_dir(cpp, filename, dir_loc, args, true, out_tokens);
                continue;
            }

            if (cpp->c23_mode && strcmp(dir, "embed") == 0) {
                cpp_handle_embed_dir(cpp, filename, dir_loc, args, out_tokens);
                continue;
            }

            if (strcmp(dir, "pragma") == 0) {
                cpp_handle_pragma(cpp, filename, dir_loc, args, out_tokens);
                continue;
            }

            if (strcmp(dir, "error") == 0) {
                PpTok *msg = stringify_tokens(cpp, args, dir_loc);
                zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc, "#error %.*s",
                               (int)msg->raw_len, msg->raw);
                cpp->had_error = true;
                continue;
            }

            if (strcmp(dir, "warning") == 0) {
                bool is_sys = ((cpp->cur_file_flags & ZEUS_FILE_SYSTEM) != 0u);
                if (!is_sys) {
                    PpTok *msg = stringify_tokens(cpp, args, dir_loc);
                    zeus_diag_emitf(cpp->diags, ZEUS_DIAG_WARNING, dir_loc, "#warning %.*s",
                                   (int)msg->raw_len, msg->raw);
                }
                continue;
            }

            if (strcmp(dir, "line") == 0) {
                PpTok *exp = expand_token_list(cpp, args);
                if (exp != NULL && exp->kind == PP_NUMBER) {
                    uint32_t new_line = cpp_parse_u32(exp->raw, exp->raw_len);
                    cur.line_delta = (int64_t)new_line - (int64_t)(raw_dir_line + 1u);
                    if (exp->next != NULL && exp->next->kind == PP_STR &&
                        exp->next->raw_len >= 2u) {
                        size_t flen = exp->next->raw_len - 2u;
                        char *fbuf = (char *)zeus_arena_alloc_aligned(cpp->arena, flen + 1u, 1u);
                        memcpy(fbuf, exp->next->raw + 1u, flen);
                        fbuf[flen] = '\0';
                        cur.filename = fbuf;
                        cur_file_id = zeus_token_list_add_file(out_tokens, fbuf);
                    }
                }
                continue;
            }

            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, dir_loc,
                           "unknown preprocessing directive '#%s'", dir);
            cpp->had_error = true;
            continue;
        }

        /* Active non-directive token: ZERO-PpTok direct emission into out_tokens! */
        if (!guard_checked) {
            guard_checked = true;
        } else if (guard_active && cond_depth == 0u) {
            guard_active = false;
        }

        size_t start = cur.pos;
        uint32_t start_line = cur.line;
        uint32_t start_col = (uint32_t)(start - cur.line_start + 1u);
        unsigned char c = (unsigned char)s[cur.pos];
        bool tok_at_bol = cur.at_bol;
        bool tok_has_space = cur.has_space;
        cur.at_bol = false;
        cur.has_space = false;

        if (out_tokens->count >= out_tokens->cap) {
            if (!zeus_token_list_reserve(out_tokens, out_tokens->count + 1024u)) {
                cpp->had_error = true;
                break;
            }
        }
        ZeusToken *dst = &out_tokens->data[out_tokens->count];
        uint32_t adj_line = pp_cur_adj_line(&cur, start_line);
        uint32_t packed_lc = zeus_pack_line_col(adj_line, start_col);

        uint8_t sp_tok = k_single_punct[c];
        if (sp_tok != 0u) {
            cur.pos++;
            dst->kind = sp_tok;
            dst->int_suffix = 0u;
            dst->is_hex_or_oct = 0u;
            dst->is_float32 = 0u;
            dst->has_space = tok_has_space ? 1u : 0u;
            dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            dst->line_col = packed_lc;
            out_tokens->count++;
            continue;
        }

        if (((k_fast_cc[c] & 1u) != 0u &&
             !((c == 'L' || c == 'u' || c == 'U') && cur.pos + 1u < len &&
               (s[cur.pos + 1u] == '"' || s[cur.pos + 1u] == '\'' ||
                (c == 'u' && s[cur.pos + 1u] == '8' && cur.pos + 2u < len &&
                 (s[cur.pos + 2u] == '"' || s[cur.pos + 2u] == '\''))))) ||
            c >= 0x80u || (c == '\\' && cpp_is_ucn_at(s, len, cur.pos, NULL, NULL))) {
            bool is_ext_ident = false;
            if ((k_fast_cc[c] & 1u) != 0u) {
                size_t ipos = cur.pos + 1u;
                while (ipos < len && (k_fast_cc[(unsigned char)s[ipos]] & 2u) != 0u) {
                    ipos++;
                }
                cur.pos = ipos;
                if (ipos < len && ((unsigned char)s[ipos] >= 0x80u ||
                    (s[ipos] == '\\' && cpp_is_ucn_at(s, len, ipos, NULL, NULL)))) {
                    is_ext_ident = true;
                }
            } else {
                is_ext_ident = true;
            }
            if (is_ext_ident) {
                ZeusSourceLoc tloc = {cur.filename, adj_line, start_col, (uint32_t)start, 0u};
                ZeusStr eid = cpp_scan_ext_ident(cpp->interner, s, len, start, &cur.pos);
                tloc.length = (uint32_t)(cur.pos - start);
                PpMacro *em = cpp_find_macro(cpp, eid);
                if (em != NULL) {
                    PpTok *inv = pp_alloc_tok(cpp);
                    inv->kind = PP_IDENT;
                    inv->tok_kind = 0u;
                    inv->at_bol = tok_at_bol;
                    inv->has_space = tok_has_space;
                    inv->raw = eid.ptr;
                    inv->raw_len = eid.len;
                    inv->loc = tloc;
                    inv->ident = eid;
                    inv->hideset = NULL;
                    inv->no_expand = false;
                    inv->end_macro = NULL;
                    inv->next = NULL;
                    if (!em->is_func_like || pp_cur_ensure_func_args(cpp, &cur, inv)) {
                        PpTok *rest = inv->next;
                        PpTok *rep_tail = NULL;
                        PpTok *rep = expand_one_macro(cpp, em, inv, &rest, &rep_tail);
                        if (rep != NULL) {
                            rep_tail->next = rest;
                            pending = rep;
                        } else {
                            pending = rest;
                        }
                        continue;
                    }
                }
                dst->kind = TOK_IDENT;
                dst->int_suffix = 0u;
                dst->is_hex_or_oct = 0u;
                dst->is_float32 = 0u;
                dst->has_space = tok_has_space ? 1u : 0u;
                dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                dst->line_col = packed_lc;
                dst->text = eid;
                out_tokens->count++;
                continue;
            }
            size_t n = cur.pos - start;
            if (c == '_' && n == 7u && memcmp(s + start, "_Pragma", 7u) == 0) {
                ZeusSourceLoc tloc = {cur.filename, adj_line, start_col, (uint32_t)start, (uint32_t)n};
                PpTok inv;
                memset(&inv, 0, sizeof(inv));
                inv.loc = tloc;
                if (pp_cur_ensure_func_args(cpp, &cur, &inv)) {
                    (void)cpp_consume_pragma_op(cpp, filename, &inv, out_tokens);
                    continue;
                }
            }
            uint32_t h = zeus_hash_bytes_inline(s + start, n);
            uint32_t mb = h & (CPP_MACRO_BUCKETS - 1u);
            PpMacro *m = ((cpp->macro_bits[mb >> 6] & (UINT64_C(1) << (mb & 63u))) != 0u)
                             ? cpp_find_macro_raw(cpp, s + start, n, h)
                             : NULL;
            if (m != NULL) {
                /* Zero-allocation fast path for empty / identity (X) / const-body func-like macros */
                if (m->is_func_like) {
                    if (m->body == NULL) {
                        if (pp_cur_skip_empty_func_args(cpp, &cur, m)) {
                            continue;
                        }
                    } else if (m->fast_state == 0u || m->fast_epoch != cpp->macro_epoch) {
                        m->fast_epoch = cpp->macro_epoch;
                        /* Classify: 3 = `#define F(X) (X)`, 4 = const-body with zero param uses */
                        if (!m->is_variadic && m->param_count == 1u &&
                            m->body->next != NULL && m->body->next->next != NULL &&
                            m->body->next->next->next == NULL &&
                            pp_tok_is_punct(m->body, "(") &&
                            m->body->next->kind == PP_IDENT &&
                            m->body->next->ident.ptr == m->params[0].ptr &&
                            pp_tok_is_punct(m->body->next->next, ")")) {
                            m->fast_state = 3u;
                        } else {
                            ZeusSourceLoc tloc = {cur.filename, adj_line, start_col, (uint32_t)start, (uint32_t)n};
                            ZeusStr va_ident = (m->va_name.ptr != NULL) ? m->va_name : cpp->kw_va_args;
                            ZeusToken tmp_fast[6];
                            uint8_t k = 0u;
                            bool ok = true;
                            for (const PpTok *bt = m->body; bt != NULL; bt = bt->next) {
                                if (k >= 6u || bt->kind == PP_PRAGMA_PACK || bt->kind == PP_PRAGMA_SAFEC || bt->kind == PP_PRAGMA_VIS) { ok = false; break; }
                                if (bt->kind == PP_PUNCT && (pp_tok_is_punct(bt, "#") || pp_tok_is_punct(bt, "##"))) {
                                    ok = false; break;
                                }
                                if (bt->kind == PP_IDENT) {
                                    if (bt->ident.ptr == cpp->kw_pragma.ptr ||
                                        (m->is_variadic &&
                                         (bt->ident.ptr == va_ident.ptr ||
                                          bt->ident.ptr == cpp->kw_va_opt.ptr)) ||
                                        cpp_find_macro(cpp, bt->ident) != NULL) {
                                        ok = false; break;
                                    }
                                    for (uint32_t pi = 0u; pi < m->param_count; pi++) {
                                        if (bt->ident.ptr == m->params[pi].ptr) { ok = false; break; }
                                    }
                                    if (!ok) { break; }
                                    ZeusTokenKind bkw = zeus_lookup_keyword_c23_inline(
                                        bt->ident.ptr, bt->ident.len, cpp->c23_mode);
                                    ZeusToken *ct = &tmp_fast[k++];
                                    memset(ct, 0, sizeof(*ct));
                                    ct->kind = (uint8_t)bkw;
                                    ct->has_space = bt->has_space ? 1u : 0u;
                                    if (bkw == TOK_IDENT) { ct->text = bt->ident; }
                                } else {
                                    PpTok tmp = *bt;
                                    tmp.loc = tloc;
                                    if (!fast_convert_pp_tok(&tmp, cur_file_id, cpp->c23_mode,
                                                             cpp->arena, cpp->interner, cpp->diags,
                                                             &tmp_fast[k])) {
                                        ok = false; break;
                                    }
                                    k++;
                                }
                            }
                            if (ok && k > 0u) {
                                m->fast_toks = ZEUS_ARENA_ALLOC_ARRAY(cpp->arena, ZeusToken, k);
                                memcpy(m->fast_toks, tmp_fast, sizeof(ZeusToken) * k);
                                m->fast_len = k;
                                m->fast_has_brace = false;
                                for (uint8_t bk = 0u; bk < k; bk++) {
                                    if (tmp_fast[bk].kind == TOK_LBRACE || tmp_fast[bk].kind == TOK_RBRACE) {
                                        m->fast_has_brace = true; break;
                                    }
                                }
                                m->fast_state = 4u;
                            } else {
                                m->fast_state = 2u;
                            }
                        }
                    }
                }
                /* Zero-allocation cached fast path for 0..6-token object-like macros */
                if (!m->is_func_like && !m->is_builtin_file && !m->is_builtin_line &&
                    !m->is_builtin_counter) {
                    if (m->body == NULL) {
                        continue;
                    }
                    if (m->fast_state == 0u || m->fast_epoch != cpp->macro_epoch) {
                        ZeusSourceLoc tloc = {cur.filename, adj_line, start_col, (uint32_t)start, (uint32_t)n};
                        ZeusToken tmp_fast[6];
                        uint8_t k = 0u;
                        bool ok = true;
                        for (const PpTok *bt = m->body; bt != NULL; bt = bt->next) {
                            if (k >= 6u || bt->kind == PP_PRAGMA_PACK || bt->kind == PP_PRAGMA_SAFEC || bt->kind == PP_PRAGMA_VIS) { ok = false; break; }
                            if (bt->kind == PP_IDENT) {
                                if (bt->ident.ptr == cpp->kw_pragma.ptr ||
                                    cpp_find_macro(cpp, bt->ident) != NULL) {
                                    ok = false;
                                    break;
                                }
                                ZeusTokenKind bkw = zeus_lookup_keyword_c23_inline(
                                    bt->ident.ptr, bt->ident.len, cpp->c23_mode);
                                ZeusToken *ct = &tmp_fast[k++];
                                memset(ct, 0, sizeof(*ct));
                                ct->kind = (uint8_t)bkw;
                                ct->has_space = bt->has_space ? 1u : 0u;
                                if (bkw == TOK_IDENT) { ct->text = bt->ident; }
                            } else if (bt->kind == PP_PUNCT &&
                                       ((bt->raw_len == 1u && bt->raw[0] == '#') ||
                                        (bt->raw_len == 2u && bt->raw[0] == '#' && bt->raw[1] == '#'))) {
                                ok = false;
                                break;
                            } else {
                                PpTok tmp = *bt;
                                tmp.loc = tloc;
                                if (!fast_convert_pp_tok(&tmp, cur_file_id, cpp->c23_mode,
                                                         cpp->arena, cpp->interner,
                                                         cpp->diags, &tmp_fast[k++])) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        m->fast_epoch = cpp->macro_epoch;
                        if (ok && k > 0u) {
                            m->fast_toks = ZEUS_ARENA_ALLOC_ARRAY(cpp->arena, ZeusToken, k);
                            memcpy(m->fast_toks, tmp_fast, sizeof(ZeusToken) * k);
                            m->fast_len = k;
                            m->fast_has_brace = false;
                            for (uint8_t bk = 0u; bk < k; bk++) {
                                if (tmp_fast[bk].kind == TOK_LBRACE ||
                                    tmp_fast[bk].kind == TOK_RBRACE) {
                                    m->fast_has_brace = true;
                                    break;
                                }
                            }
                            m->fast_state = 1u;
                        } else {
                            m->fast_state = 2u;
                        }
                    }
                    if (m->fast_state == 1u) {
                        uint8_t flen = m->fast_len;
                        if (out_tokens->count + flen > out_tokens->cap) {
                            if (!zeus_token_list_reserve(out_tokens, out_tokens->count + 1024u)) {
                                cpp->had_error = true;
                                break;
                            }
                        }
                        uint32_t start_tok = (uint32_t)out_tokens->count;
                        ZeusToken *out_p = &out_tokens->data[out_tokens->count];
                        for (uint8_t k = 0u; k < flen; k++) {
                            out_p[k] = m->fast_toks[k];
                            if (k == 0u) { out_p[k].has_space = tok_has_space ? 1u : 0u; }
                            out_p[k].file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                            out_p[k].line_col = packed_lc;
                        }
                        out_tokens->count += flen;
                        if (m->def_loc.filename != NULL) {
                            if (m->def_trace_id == UINT32_MAX) {
                                ZeusSourceLoc cloc = {
                                    cur.filename, adj_line, start_col, (uint32_t)start, (uint32_t)n
                                };
                                m->def_trace_id = zeus_token_list_add_macro_trace(
                                    out_tokens, m->name.ptr, m->def_loc, cloc, UINT32_MAX);
                            }
                            zeus_token_list_mark_trace(out_tokens, start_tok, start_tok + flen,
                                                      m->def_trace_id);
                        }
                        continue;
                    }
                }
                cpp->use_ephem = true;
                ZeusSourceLoc tloc = {cur.filename, adj_line, start_col, (uint32_t)start, (uint32_t)n};
                PpTok *inv = pp_alloc_tok(cpp);
                inv->kind = PP_IDENT;
                inv->tok_kind = 0u;
                inv->at_bol = tok_at_bol;
                inv->has_space = tok_has_space;
                inv->raw = s + start;
                inv->raw_len = (uint32_t)n;
                inv->loc = tloc;
                inv->ident = m->name;
                inv->hideset = NULL;
                inv->no_expand = false;
                inv->end_macro = NULL;
                inv->next = NULL;
                if (!m->is_func_like || pp_cur_ensure_func_args(cpp, &cur, inv)) {
                    PpTok *rest = inv->next;
                    PpTok *rep_tail = NULL;
                    PpTok *rep = expand_one_macro(cpp, m, inv, &rest, &rep_tail);
                    if (rep != NULL) {
                        rep_tail->next = rest;
                        pending = rep;
                    } else {
                        pending = rest;
                    }
                    continue;
                }
            }
            ZeusTokenKind kw = (n >= 2u && n <= 14u && ((c >= 'a' && c <= 'w') || c == '_'))
                                  ? zeus_lookup_keyword_c23_inline(s + start, n, cpp->c23_mode)
                                  : TOK_IDENT;
            dst->kind = (uint8_t)kw;
            dst->int_suffix = 0u;
            dst->is_hex_or_oct = 0u;
            dst->is_float32 = 0u;
            dst->has_space = tok_has_space ? 1u : 0u;
            dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            dst->line_col = packed_lc;
            if (kw == TOK_IDENT) {
                dst->text = zeus_intern_n_fast(cpp->interner, s + start, n, h);
            }
            out_tokens->count++;
            continue;
        }

        ZeusSourceLoc tloc = {cur.filename, adj_line, start_col, (uint32_t)start, 0u};

        if ((k_fast_cc[c] & 4u) != 0u ||
            (c == '.' && cur.pos + 1u < len && (k_fast_cc[(unsigned char)s[cur.pos + 1u]] & 4u) != 0u)) {
            if (c >= '1' && c <= '9') {
                uint64_t val = (uint64_t)(c - '0');
                cur.pos++;
                while (cur.pos < len && s[cur.pos] >= '0' && s[cur.pos] <= '9') {
                    val = val * 10u + (uint64_t)(s[cur.pos] - '0');
                    cur.pos++;
                }
                size_t n = cur.pos - start;
                if (n <= 18u && (cur.pos >= len ||
                    ((k_fast_cc[(unsigned char)s[cur.pos]] & 2u) == 0u && s[cur.pos] != '.' &&
                     !(cpp->c23_mode && s[cur.pos] == '\'')))) {
                    dst->kind = TOK_INT_LIT;
                    dst->int_suffix = 0u;
                    dst->is_hex_or_oct = 0u;
                    dst->is_float32 = 0u;
                    dst->has_space = tok_has_space ? 1u : 0u;
                    dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                    dst->line_col = packed_lc;
                    dst->int_val = val;
                    out_tokens->count++;
                    continue;
                }
            } else if (c == '0' && (cur.pos + 1u >= len ||
                       ((k_fast_cc[(unsigned char)s[cur.pos + 1u]] & 2u) == 0u &&
                        s[cur.pos + 1u] != '.' &&
                        !(cpp->c23_mode && s[cur.pos + 1u] == '\'')))) {
                cur.pos++;
                dst->kind = TOK_INT_LIT;
                dst->int_suffix = 0u;
                dst->is_hex_or_oct = 0u;
                dst->is_float32 = 0u;
                dst->has_space = tok_has_space ? 1u : 0u;
                dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                dst->line_col = packed_lc;
                dst->int_val = 0u;
                out_tokens->count++;
                continue;
            }
            cur.pos = start + 1u;
            while (cur.pos < len) {
                unsigned char ch = (unsigned char)s[cur.pos];
                if ((k_fast_cc[ch] & 2u) != 0u || ch == '.') {
                    if ((ch == 'e' || ch == 'E' || ch == 'p' || ch == 'P') &&
                        cur.pos + 1u < len && (s[cur.pos + 1u] == '+' || s[cur.pos + 1u] == '-')) {
                        cur.pos += 2u;
                    } else {
                        cur.pos++;
                    }
                } else if (cpp->c23_mode && ch == '\'' && cur.pos + 1u < len &&
                           (k_fast_cc[(unsigned char)s[cur.pos + 1u]] & 2u) != 0u) {
                    cur.pos += 2u;
                } else {
                    break;
                }
            }
            tloc.length = (uint32_t)(cur.pos - start);
            memset(dst, 0, sizeof(*dst));
            if (!zeus_lex_pp_token(s + start, cur.pos - start, tloc, cpp->arena, cpp->interner,
                                  cpp->diags, dst)) {
                cpp->had_error = true;
                break;
            }
            dst->has_space = tok_has_space ? 1u : 0u;
            dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            dst->line_col = packed_lc;
            out_tokens->count++;
            continue;
        }

        if ((c == '"' || c == '\'') ||
            ((c == 'L' || c == 'u' || c == 'U') && cur.pos + 1u < len &&
             (s[cur.pos + 1u] == '"' || s[cur.pos + 1u] == '\'')) ||
            (c == 'u' && cur.pos + 2u < len && s[cur.pos + 1u] == '8' &&
             (s[cur.pos + 2u] == '"' || s[cur.pos + 2u] == '\''))) {
            bool has_prefix = (c != '"' && c != '\'');
            if (c == 'u' && cur.pos + 2u < len && s[cur.pos + 1u] == '8' &&
                (s[cur.pos + 2u] == '"' || s[cur.pos + 2u] == '\'')) {
                cur.pos += 2u;
            } else if (has_prefix) {
                cur.pos++;
            }
            char quote = s[cur.pos++];
            bool has_bs = false;
            while (cur.pos < len && s[cur.pos] != quote && s[cur.pos] != '\n') {
                if (s[cur.pos] == '\\' && cur.pos + 1u < len) {
                    has_bs = true;
                    cur.pos += 2u;
                } else {
                    cur.pos++;
                }
            }
            bool closed_q = (cur.pos < len && s[cur.pos] == quote);
            if (closed_q) { cur.pos++; }
            size_t n = cur.pos - start;
            tloc.length = (uint32_t)n;
            if (!has_prefix && !has_bs && closed_q && quote == '"') {
                dst->kind = TOK_STR_LIT;
                dst->int_suffix = 0u;
                dst->is_hex_or_oct = 0u;
                dst->is_float32 = 0u;
                dst->has_space = tok_has_space ? 1u : 0u;
                dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                dst->line_col = packed_lc;
                dst->text = zeus_intern_n(cpp->interner, s + start + 1u, n - 2u);
                out_tokens->count++;
                continue;
            }
            if (!has_prefix && !has_bs && closed_q && quote == '\'' && n == 3u) {
                dst->kind = TOK_CHAR_LIT;
                dst->int_suffix = 0u;
                dst->is_hex_or_oct = 0u;
                dst->is_float32 = 0u;
                dst->has_space = tok_has_space ? 1u : 0u;
                dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
                dst->line_col = packed_lc;
                dst->int_val = (uint64_t)(unsigned char)s[start + 1u];
                out_tokens->count++;
                continue;
            }
            memset(dst, 0, sizeof(*dst));
            if (!zeus_lex_pp_token(s + start, n, tloc, cpp->arena, cpp->interner, cpp->diags, dst)) {
                cpp->had_error = true;
                break;
            }
            dst->has_space = tok_has_space ? 1u : 0u;
            dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            dst->line_col = packed_lc;
            out_tokens->count++;
            continue;
        }

        ZeusTokenKind pk = TOK_EOF;
        size_t step = pp_scan_punct(s, len, cur.pos, &pk);
        cur.pos += step;
        tloc.length = (uint32_t)step;
        if (pk != TOK_EOF) {
            dst->kind = (uint8_t)pk;
            dst->int_suffix = 0u;
            dst->is_hex_or_oct = 0u;
            dst->is_float32 = 0u;
            dst->has_space = tok_has_space ? 1u : 0u;
            dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            dst->line_col = packed_lc;
            out_tokens->count++;
        } else {
            memset(dst, 0, sizeof(*dst));
            if (!zeus_lex_pp_token(s + start, step, tloc, cpp->arena, cpp->interner, cpp->diags, dst)) {
                cpp->had_error = true;
                break;
            }
            dst->has_space = tok_has_space ? 1u : 0u;
            dst->file_id = cur_file_id & ZEUS_TOK_FILE_ID_MASK;
            dst->line_col = packed_lc;
            out_tokens->count++;
        }
    }

    if (chunk_target > 0u && out_tokens->count > scanned_to) {
        (void)cpp_chunk_update_depth(st, out_tokens, scanned_to);
    }

    st->cur = cur;
    st->cond_depth = cond_depth;
    st->pending = pending;
    st->guard_checked = guard_checked;
    st->guard_active = guard_active;
    st->guard_name = guard_name;

    if (!paused) {
        st->done = true;
        if (cond_depth > 0u && !cpp->had_error) {
            zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, conds[cond_depth - 1u].loc,
                          "unterminated #if/#ifdef directive");
            cpp->had_error = true;
        } else if (guard_active && cond_depth == 0u && !cpp->had_error && filename != NULL) {
            register_include_guard(cpp, filename, guard_name);
        }
    }
}

static void process_source_stream(CppState *cpp, const char *filename, const char *src,
                                  size_t raw_len, bool pre_spliced,
                                  ZeusTokenList *out_tokens) {
    StreamRunState st;
    bool sip = (!pre_spliced && cpp->include_depth == 0u &&
                cpp->opts != NULL && cpp->opts->splice_in_place);
    stream_run_init(cpp, &st, filename, src, raw_len, pre_spliced, sip, out_tokens);
    stream_run_step(cpp, &st, out_tokens, 0u);
}

static bool fast_convert_pp_tok(const PpTok *t, uint32_t file_id, bool c23_mode,
                                ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                ZeusToken *out) {
    uint32_t lc = zeus_pack_line_col(t->loc.line, t->loc.col);
    uint32_t sp = t->has_space ? 1u : 0u;
    if (t->kind == PP_PUNCT && t->tok_kind != (uint8_t)TOK_EOF) {
        out->kind = t->tok_kind;
        out->int_suffix = 0u;
        out->is_hex_or_oct = 0u;
        out->is_float32 = 0u;
        out->has_space = sp & 1u;
        out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
        out->line_col = lc;
        return true;
    }

    if (t->kind == PP_IDENT) {
        out->int_suffix = 0u;
        out->is_hex_or_oct = 0u;
        out->is_float32 = 0u;
        out->has_space = sp & 1u;
        out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
        out->line_col = lc;
        out->kind = (uint8_t)zeus_lookup_keyword_c23_inline(t->ident.ptr, t->ident.len, c23_mode);
        if (out->kind == TOK_IDENT) {
            out->text = t->ident;
        }
        return true;
    }

    if (t->kind == PP_NUMBER && t->raw_len > 0u) {
        const char *s = t->raw;
        uint32_t n = t->raw_len;
        if (s[0] >= '1' && s[0] <= '9' && n <= 18u) {
            uint64_t val = 0u;
            uint32_t i = 0u;
            while (i < n && s[i] >= '0' && s[i] <= '9') {
                val = val * 10u + (uint64_t)(s[i] - '0');
                i++;
            }
            if (i == n) {
                out->kind = TOK_INT_LIT;
                out->int_suffix = 0u;
                out->is_hex_or_oct = 0u;
                out->is_float32 = 0u;
                out->has_space = sp & 1u;
                out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
                out->line_col = lc;
                out->int_val = val;
                return true;
            }
        } else if (n == 1u && s[0] == '0') {
            out->kind = TOK_INT_LIT;
            out->int_suffix = 0u;
            out->is_hex_or_oct = 0u;
            out->is_float32 = 0u;
            out->has_space = sp & 1u;
            out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
            out->line_col = lc;
            out->int_val = 0u;
            return true;
        }
    }

    memset(out, 0, sizeof(*out));
    out->has_space = sp & 1u;
    out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
    out->line_col = lc;

    if (t->kind == PP_PRAGMA_PACK) {
        out->kind = TOK_PRAGMA_PACK;
        out->int_suffix = (uint8_t)(t->raw_len & 3u);
        out->int_val = (uint64_t)(t->raw_len >> 2);
        return true;
    }

    if (t->kind == PP_PRAGMA_SAFEC) {
        out->kind = TOK_PRAGMA_SAFEC;
        out->int_suffix = (uint8_t)(t->raw_len & 7u);
        out->text = t->ident;
        return true;
    }

    if (t->kind == PP_PRAGMA_VIS) {
        out->kind = TOK_PRAGMA_VIS;
        out->int_suffix = (uint8_t)(t->raw_len & 3u);
        out->int_val = (uint64_t)(t->raw_len >> 2);
        return true;
    }

    if (t->kind == PP_PUNCT) {
        const char *s = t->raw;
        uint32_t n = t->raw_len;
        if (n == 1u) {
            switch (s[0]) {
                case '(': out->kind = TOK_LPAREN; return true;
                case ')': out->kind = TOK_RPAREN; return true;
                case '[': out->kind = TOK_LBRACKET; return true;
                case ']': out->kind = TOK_RBRACKET; return true;
                case '{': out->kind = TOK_LBRACE; return true;
                case '}': out->kind = TOK_RBRACE; return true;
                case ',': out->kind = TOK_COMMA; return true;
                case ';': out->kind = TOK_SEMI; return true;
                case ':': out->kind = TOK_COLON; return true;
                case '?': out->kind = TOK_QUESTION; return true;
                case '.': out->kind = TOK_DOT; return true;
                case '+': out->kind = TOK_PLUS; return true;
                case '-': out->kind = TOK_MINUS; return true;
                case '*': out->kind = TOK_STAR; return true;
                case '/': out->kind = TOK_SLASH; return true;
                case '%': out->kind = TOK_PERCENT; return true;
                case '&': out->kind = TOK_AMP; return true;
                case '|': out->kind = TOK_PIPE; return true;
                case '^': out->kind = TOK_CARET; return true;
                case '~': out->kind = TOK_TILDE; return true;
                case '!': out->kind = TOK_BANG; return true;
                case '<': out->kind = TOK_LT; return true;
                case '>': out->kind = TOK_GT; return true;
                case '=': out->kind = TOK_ASSIGN; return true;
                case '#': out->kind = TOK_HASH; return true;
                default: break;
            }
        } else if (n == 2u) {
            char c0 = s[0], c1 = s[1];
            if (c1 == '=') {
                switch (c0) {
                    case '=': out->kind = TOK_EQ; return true;
                    case '!': out->kind = TOK_NE; return true;
                    case '<': out->kind = TOK_LE; return true;
                    case '>': out->kind = TOK_GE; return true;
                    case '+': out->kind = TOK_PLUS_ASSIGN; return true;
                    case '-': out->kind = TOK_MINUS_ASSIGN; return true;
                    case '*': out->kind = TOK_STAR_ASSIGN; return true;
                    case '/': out->kind = TOK_SLASH_ASSIGN; return true;
                    case '%': out->kind = TOK_PERCENT_ASSIGN; return true;
                    case '&': out->kind = TOK_AMP_ASSIGN; return true;
                    case '|': out->kind = TOK_PIPE_ASSIGN; return true;
                    case '^': out->kind = TOK_CARET_ASSIGN; return true;
                    default: break;
                }
            } else if (c0 == '+' && c1 == '+') { out->kind = TOK_INC; return true; }
            else if (c0 == '-' && c1 == '-') { out->kind = TOK_DEC; return true; }
            else if (c0 == '-' && c1 == '>') { out->kind = TOK_ARROW; return true; }
            else if (c0 == '<' && c1 == '<') { out->kind = TOK_SHL; return true; }
            else if (c0 == '>' && c1 == '>') { out->kind = TOK_SHR; return true; }
            else if (c0 == '&' && c1 == '&') { out->kind = TOK_LAND; return true; }
            else if (c0 == '|' && c1 == '|') { out->kind = TOK_LOR; return true; }
            else if (c0 == '#' && c1 == '#') { out->kind = TOK_HASHHASH; return true; }
        } else if (n == 3u) {
            if (s[0] == '.' && s[1] == '.' && s[2] == '.') { out->kind = TOK_ELLIPSIS; return true; }
            if (s[0] == '<' && s[1] == '<' && s[2] == '=') { out->kind = TOK_SHL_ASSIGN; return true; }
            if (s[0] == '>' && s[1] == '>' && s[2] == '=') { out->kind = TOK_SHR_ASSIGN; return true; }
        }
        if (!zeus_lex_pp_token(t->raw, t->raw_len, t->loc, arena, interner, diags, out)) {
            return false;
        }
        out->has_space = sp & 1u;
        out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
        out->line_col = lc;
        return true;
    }

    if (t->kind == PP_NUMBER && t->raw_len > 0u) {
        /* Fast path for plain decimal integers (e.g. 0, 1, 42, 499, 100u) */
        const char *s = t->raw;
        uint32_t n = t->raw_len;
        if (s[0] >= '1' && s[0] <= '9' && n <= 18u) {
            uint64_t val = 0u;
            uint32_t i = 0u;
            while (i < n && s[i] >= '0' && s[i] <= '9') {
                val = val * 10u + (uint64_t)(s[i] - '0');
                i++;
            }
            if (i == n) {
                out->kind = TOK_INT_LIT;
                out->int_val = val;
                return true;
            }
        } else if (n == 1u && s[0] == '0') {
            out->kind = TOK_INT_LIT;
            out->int_val = 0u;
            return true;
        }
    }

    if (!zeus_lex_pp_token(t->raw, t->raw_len, t->loc, arena, interner, diags, out)) {
        return false;
    }
    out->has_space = sp & 1u;
    out->file_id = file_id & ZEUS_TOK_FILE_ID_MASK;
    out->line_col = lc;
    return true;
}

/* Single-pass direct lexer fast path for files without '#' directives, '\', or -D macros.
 * Falls back cleanly (returns false with out_tokens->count reset to 0) on any edge case
 * (predefined macro like __LINE__, string/char escapes, wide literals, etc.). */
static bool fast_lex_chunk_impl(ZeusFastChunkLexer *lx, ZeusTokenList *out, size_t stop_at_tokens) {
    const char *s = lx->src;
    size_t len = lx->len;
    size_t pos = lx->pos;
    uint32_t line = lx->line;
    size_t line_start = lx->line_start;
    uint32_t fid = lx->file_id;
    const char *interned_file = lx->interned_file;
    ZeusArena *arena = lx->arena;
    ZeusInterner *interner = lx->interner;
    ZeusDiagList *diags = lx->diags;
    int brace_depth = 0;

    out->count = 0u;
    if (out->cap == 0u) {
        size_t init_cap = stop_at_tokens > 0u ? (stop_at_tokens + 1024u) : (len / 3u + 64u);
        if (!zeus_token_list_reserve(out, init_cap)) {
            lx->fallback = true;
            return false;
        }
    }
    ZeusToken *out_base = out->data;
    ZeusToken *out_p = out_base;
    ZeusToken *out_end = out_base + out->cap;
    bool has_space = false;
    ZeusToken base_tok = {0};
    base_tok.file_id = fid & ZEUS_TOK_FILE_ID_MASK;

    while (pos < len) {
        unsigned char c = (unsigned char)s[pos];
        if (c == ' ') {
            pos++;
            if (pos < len && s[pos] == ' ') {
                pos++;
                while (pos + 8u <= len) {
                    uint64_t sw = 0u;
                    memcpy(&sw, s + pos, 8u);
                    if (sw != UINT64_C(0x2020202020202020)) { break; }
                    pos += 8u;
                }
                while (pos < len && s[pos] == ' ') { pos++; }
            }
            has_space = true;
            continue;
        }
        if ((k_fast_cc[c] & 8u) != 0u) {
            pos++;
            has_space = true;
            continue;
        }
        if (c == '\n') {
            pos++;
            line++;
            line_start = pos;
            has_space = true;
            continue;
        }
        if (c == '/' && pos + 1u < len) {
            if (s[pos + 1u] == '/') {
                pos += 2u;
                while (pos < len && s[pos] != '\n') { pos++; }
                has_space = true;
                continue;
            }
            if (s[pos + 1u] == '*') {
                pos += 2u;
                bool closed = false;
                while (pos + 1u < len) {
                    if (s[pos] == '*' && s[pos + 1u] == '/') {
                        pos += 2u;
                        closed = true;
                        break;
                    }
                    if (s[pos] == '\n') { line++; line_start = pos + 1u; }
                    pos++;
                }
                if (!closed) { out->count = 0u; lx->fallback = true; return false; }
                has_space = true;
                continue;
            }
        }

        if (out_p >= out_end) {
            out->count = (size_t)(out_p - out_base);
            if (!zeus_token_list_reserve(out, out->count + 4096u)) { lx->fallback = true; return false; }
            out_base = out->data;
            out_p = out_base + out->count;
            out_end = out_base + out->cap;
        }
        ZeusToken *tok = out_p;
        size_t start = pos;
        uint32_t col = (uint32_t)(start - line_start + 1u);
        uint32_t packed_lc = zeus_pack_line_col(line, col);
        uint32_t tok_sp = has_space ? 1u : 0u;
        has_space = false;

        uint8_t sp_tok = k_single_punct[c];
        if (sp_tok != 0u) {
            pos++;
            ZeusToken t = base_tok;
            t.kind = sp_tok;
            t.has_space = tok_sp & 1u;
            t.line_col = packed_lc;
            *out_p++ = t;
            if (stop_at_tokens > 0u) {
                if (sp_tok == TOK_LBRACE) {
                    brace_depth++;
                } else if (sp_tok == TOK_RBRACE) {
                    if (brace_depth > 0) { brace_depth--; }
                    if (brace_depth == 0 && (size_t)(out_p - out_base) >= stop_at_tokens) {
                        break;
                    }
                } else if (sp_tok == TOK_SEMI && brace_depth == 0 &&
                           (size_t)(out_p - out_base) >= stop_at_tokens) {
                    break;
                }
            }
            continue;
        }

        if ((k_fast_cc[c] & 1u) != 0u) {
            pos++;
            while (pos < len && (k_fast_cc[(unsigned char)s[pos]] & 2u) != 0u) {
                pos++;
            }
            size_t n = pos - start;
            if (n == 1u) {
                if (pos < len && (s[pos] == '"' || s[pos] == '\'')) {
                    out->count = 0u;
                    return false;
                }
                ZeusToken t = base_tok;
                t.kind = TOK_IDENT;
                t.has_space = tok_sp & 1u;
                t.line_col = packed_lc;
                if (c < 128u && interner->single_char[c].ptr != NULL) {
                    t.text = interner->single_char[c];
                } else {
                    t.text = zeus_intern_n_hashed(interner, s + start, 1u, 0u);
                }
                *out_p++ = t;
                continue;
            }
            if (pos < len && (s[pos] == '"' || s[pos] == '\'')) {
                out->count = 0u;
                return false;
            }
            /* Fast first-char + length pre-filter: skip keyword switch for obvious non-keywords */
            ZeusTokenKind kw = TOK_IDENT;
            if (n <= 14u && (c == '_' || (c >= 'a' && c <= 'w'))) {
                kw = zeus_lookup_keyword_inline(s + start, n);
            }
            if (kw == TOK_IDENT) {
                if ((c == '_' && (s[start + 1u] == '_' ||
                                  (s[start + 1u] >= 'A' && s[start + 1u] <= 'Z'))) ||
                    (c == 'T' && n >= 7u && memcmp(s + start, "TARGET_", 7u) == 0) ||
                    (c == 'W' && n >= 12u && memcmp(s + start, "WINPTHREADS_", 12u) == 0)) {
                    out->count = 0u;
                    return false;
                }
            }
            ZeusToken t = base_tok;
            t.kind = (uint8_t)kw;
            t.has_space = tok_sp & 1u;
            t.line_col = packed_lc;
            if (kw == TOK_IDENT) {
                uint32_t h = zeus_hash_bytes_inline(s + start, n);
                if (interner->cap != 0u) {
                    size_t mask = interner->cap - 1u;
                    size_t idx = (size_t)h & mask;
                    const ZeusInternEntry *e = &interner->entries[idx];
                    if (e->hash == h && e->len == (uint32_t)n &&
                        zeus_bytes_eq_inline(e->ptr, s + start, n)) {
                        ZeusStr hit = {e->ptr, e->len, e->hash};
                        t.text = hit;
                    } else if (e->hash != 0u) {
                        const ZeusInternEntry *e2 = &interner->entries[(idx + 1u) & mask];
                        if (e2->hash == h && e2->len == (uint32_t)n &&
                            zeus_bytes_eq_inline(e2->ptr, s + start, n)) {
                            ZeusStr hit = {e2->ptr, e2->len, e2->hash};
                            t.text = hit;
                        } else {
                            t.text = zeus_intern_n_hashed(interner, s + start, n, h);
                        }
                    } else {
                        t.text = zeus_intern_n_hashed(interner, s + start, n, h);
                    }
                } else {
                    t.text = zeus_intern_n_hashed(interner, s + start, n, h);
                }
            }
            *out_p++ = t;
            continue;
        }

        *tok = base_tok;
        tok->has_space = tok_sp & 1u;
        tok->line_col = packed_lc;

        if ((k_fast_cc[c] & 4u) != 0u) {
            if (c >= '1' && c <= '9') {
                uint64_t val = (uint64_t)(c - '0');
                pos++;
                while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
                    val = val * 10u + (uint64_t)(s[pos] - '0');
                    pos++;
                }
                size_t n = pos - start;
                if (n <= 18u && (pos >= len ||
                    ((k_fast_cc[(unsigned char)s[pos]] & 2u) == 0u && s[pos] != '.'))) {
                    tok->kind = TOK_INT_LIT;
                    tok->int_val = val;
                    out_p++;
                    continue;
                }
            } else if (pos + 2u < len && (s[pos + 1u] == 'x' || s[pos + 1u] == 'X')) {
                size_t ipos = pos + 2u;
                uint64_t val = 0u;
                while (ipos < len) {
                    unsigned char hc = (unsigned char)s[ipos];
                    uint64_t d;
                    if (hc >= '0' && hc <= '9') { d = (uint64_t)(hc - '0'); }
                    else if (hc >= 'a' && hc <= 'f') { d = (uint64_t)(hc - 'a' + 10u); }
                    else if (hc >= 'A' && hc <= 'F') { d = (uint64_t)(hc - 'A' + 10u); }
                    else { break; }
                    val = (val << 4) | d;
                    ipos++;
                }
                if (ipos > pos + 2u && ipos - (pos + 2u) <= 16u &&
                    (ipos >= len || ((k_fast_cc[(unsigned char)s[ipos]] & 2u) == 0u && s[ipos] != '.'))) {
                    pos = ipos;
                    tok->kind = TOK_INT_LIT;
                    tok->int_val = val;
                    tok->is_hex_or_oct = 1u;
                    out_p++;
                    continue;
                }
            } else if (pos + 1u >= len ||
                       ((k_fast_cc[(unsigned char)s[pos + 1u]] & 2u) == 0u && s[pos + 1u] != '.')) {
                pos++;
                tok->kind = TOK_INT_LIT;
                tok->int_val = 0u;
                out_p++;
                continue;
            }
            /* Complex number literal (hex/octal/float/suffix): scan pp-number and lex directly */
            pos = start + 1u;
            while (pos < len) {
                unsigned char ch = (unsigned char)s[pos];
                if ((ch == 'e' || ch == 'E' || ch == 'p' || ch == 'P') &&
                    pos + 1u < len && (s[pos + 1u] == '+' || s[pos + 1u] == '-')) {
                    pos += 2u;
                } else if ((k_fast_cc[ch] & 2u) != 0u || ch == '.') {
                    pos++;
                } else {
                    break;
                }
            }
            ZeusSourceLoc dloc = {interned_file, line, col,
                                 (uint32_t)(start <= UINT32_MAX ? start : UINT32_MAX),
                                 (uint32_t)(pos - start)};
            if (!zeus_lex_pp_token(s + start, pos - start, dloc, arena, interner, diags, tok)) {
                out->count = 0u;
                return false;
            }
            tok->has_space = tok_sp & 1u;
            tok->file_id = fid & ZEUS_TOK_FILE_ID_MASK;
            tok->line_col = packed_lc;
            out_p++;
            continue;
        }

        if (c == '"' || c == '\'') {
            pos++;
            while (pos < len && s[pos] != (char)c && s[pos] != '\n') { pos++; }
            if (pos >= len || s[pos] != (char)c) { out->count = 0u; return false; }
            pos++;
            if (c == '"') {
                tok->kind = TOK_STR_LIT;
                tok->text = zeus_intern_n(interner, s + start + 1u, (pos - start) - 2u);
            } else {
                if (pos - start != 3u) { out->count = 0u; return false; }
                tok->kind = TOK_CHAR_LIT;
                tok->int_val = (uint64_t)(unsigned char)s[start + 1u];
            }
            out_p++;
            continue;
        }

        /* Punctuators */
        pos++;
        unsigned char n1 = pos < len ? (unsigned char)s[pos] : 0u;
        switch (c) {
            case '(': tok->kind = TOK_LPAREN; break;
            case ')': tok->kind = TOK_RPAREN; break;
            case '[': tok->kind = TOK_LBRACKET; break;
            case ']': tok->kind = TOK_RBRACKET; break;
            case '{': tok->kind = TOK_LBRACE; break;
            case '}': tok->kind = TOK_RBRACE; break;
            case ',': tok->kind = TOK_COMMA; break;
            case ';': tok->kind = TOK_SEMI; break;
            case ':':
                if (n1 == '>') { out->count = 0u; return false; }
                tok->kind = TOK_COLON;
                break;
            case '?': tok->kind = TOK_QUESTION; break;
            case '~': tok->kind = TOK_TILDE; break;
            case '.':
                if (n1 >= '0' && n1 <= '9') { out->count = 0u; return false; }
                if (n1 == '.' && pos + 1u < len && s[pos + 1u] == '.') {
                    pos += 2u; tok->kind = TOK_ELLIPSIS;
                } else { tok->kind = TOK_DOT; }
                break;
            case '+':
                if (n1 == '+') { pos++; tok->kind = TOK_INC; }
                else if (n1 == '=') { pos++; tok->kind = TOK_PLUS_ASSIGN; }
                else { tok->kind = TOK_PLUS; }
                break;
            case '-':
                if (n1 == '-') { pos++; tok->kind = TOK_DEC; }
                else if (n1 == '>') { pos++; tok->kind = TOK_ARROW; }
                else if (n1 == '=') { pos++; tok->kind = TOK_MINUS_ASSIGN; }
                else { tok->kind = TOK_MINUS; }
                break;
            case '*':
                if (n1 == '=') { pos++; tok->kind = TOK_STAR_ASSIGN; }
                else { tok->kind = TOK_STAR; }
                break;
            case '/':
                if (n1 == '=') { pos++; tok->kind = TOK_SLASH_ASSIGN; }
                else { tok->kind = TOK_SLASH; }
                break;
            case '%':
                if (n1 == ':' || n1 == '>') { out->count = 0u; return false; }
                if (n1 == '=') { pos++; tok->kind = TOK_PERCENT_ASSIGN; }
                else { tok->kind = TOK_PERCENT; }
                break;
            case '&':
                if (n1 == '&') { pos++; tok->kind = TOK_LAND; }
                else if (n1 == '=') { pos++; tok->kind = TOK_AMP_ASSIGN; }
                else { tok->kind = TOK_AMP; }
                break;
            case '|':
                if (n1 == '|') { pos++; tok->kind = TOK_LOR; }
                else if (n1 == '=') { pos++; tok->kind = TOK_PIPE_ASSIGN; }
                else { tok->kind = TOK_PIPE; }
                break;
            case '^':
                if (n1 == '=') { pos++; tok->kind = TOK_CARET_ASSIGN; }
                else { tok->kind = TOK_CARET; }
                break;
            case '!':
                if (n1 == '=') { pos++; tok->kind = TOK_NE; }
                else { tok->kind = TOK_BANG; }
                break;
            case '=':
                if (n1 == '=') { pos++; tok->kind = TOK_EQ; }
                else { tok->kind = TOK_ASSIGN; }
                break;
            case '<':
                if (n1 == ':' || n1 == '%') { out->count = 0u; return false; }
                if (n1 == '<') {
                    pos++;
                    if (pos < len && s[pos] == '=') { pos++; tok->kind = TOK_SHL_ASSIGN; }
                    else { tok->kind = TOK_SHL; }
                } else if (n1 == '=') { pos++; tok->kind = TOK_LE; }
                else { tok->kind = TOK_LT; }
                break;
            case '>':
                if (n1 == '>') {
                    pos++;
                    if (pos < len && s[pos] == '=') { pos++; tok->kind = TOK_SHR_ASSIGN; }
                    else { tok->kind = TOK_SHR; }
                } else if (n1 == '=') { pos++; tok->kind = TOK_GE; }
                else { tok->kind = TOK_GT; }
                break;
            default:
                out->count = 0u;
                return false;
        }
        out_p++;
    }

    out->count = (size_t)(out_p - out_base);
    lx->pos = pos;
    lx->line = line;
    lx->line_start = line_start;
    if (pos >= len) {
        lx->done = true;
    }
    ZeusToken eof_tok;
    memset(&eof_tok, 0, sizeof(eof_tok));
    eof_tok.kind = TOK_EOF;
    eof_tok.file_id = fid & ZEUS_TOK_FILE_ID_MASK;
    eof_tok.line_col = zeus_pack_line_col(line, 1u);
    return zeus_token_list_push(out, eof_tok);
}

void zeus_fast_lex_init(ZeusFastChunkLexer *lx, const char *filename, const char *src, size_t len,
                       ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                       ZeusTokenList *out_tokens) {
    memset(lx, 0, sizeof(*lx));
    memset(out_tokens, 0, sizeof(*out_tokens));
    const char *interned_file = (filename != NULL) ? zeus_intern(interner, filename).ptr : "<mem>";
    lx->src = src;
    lx->len = len;
    lx->pos = 0u;
    lx->line = 1u;
    lx->line_start = 0u;
    lx->interned_file = interned_file;
    lx->file_id = zeus_token_list_add_file(out_tokens, interned_file) & ZEUS_TOK_FILE_ID_MASK;
    lx->arena = arena;
    lx->interner = interner;
    lx->diags = diags;
    lx->done = (len == 0u);
    lx->fallback = false;
}

bool zeus_fast_lex_next_chunk(ZeusFastChunkLexer *lx, ZeusTokenList *out_tokens,
                             size_t target_tokens) {
    if (lx->done) {
        out_tokens->count = 0u;
        ZeusToken eof_tok;
        memset(&eof_tok, 0, sizeof(eof_tok));
        eof_tok.kind = TOK_EOF;
        eof_tok.file_id = lx->file_id & ZEUS_TOK_FILE_ID_MASK;
        eof_tok.line_col = zeus_pack_line_col(lx->line, 1u);
        return zeus_token_list_push(out_tokens, eof_tok);
    }
    if (!fast_lex_chunk_impl(lx, out_tokens, target_tokens)) {
        lx->fallback = true;
        return false;
    }
    return true;
}

static bool fast_lex_direct(const char *filename, const char *s, size_t len,
                            ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                            ZeusTokenList *out) {
    ZeusFastChunkLexer lx;
    memset(&lx, 0, sizeof(lx));
    const char *interned_file = filename != NULL ? zeus_arena_strdup(arena, filename) : "<mem>";
    lx.src = s;
    lx.len = len;
    lx.pos = 0u;
    lx.line = 1u;
    lx.line_start = 0u;
    lx.interned_file = interned_file;
    lx.file_id = zeus_token_list_add_file(out, interned_file) & ZEUS_TOK_FILE_ID_MASK;
    lx.arena = arena;
    lx.interner = interner;
    lx.diags = diags;
    return fast_lex_chunk_impl(&lx, out, 0u);
}

static void cpp_init_state(CppState *cpp, const ZeusTarget *target, const ZeusCppOptions *opts,
                           ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                           ZeusTokenList *out_tokens) {
    memset(cpp, 0, sizeof(*cpp));
    cpp->cur_inc_dir_idx = -1;
    cpp->target = target;
    cpp->opts = opts;
    cpp->c23_mode = (opts != NULL && opts->c23_mode);
    cpp->arena = arena;
    zeus_arena_init(&cpp->ephem_arena, 64u * 1024u);
    cpp->interner = interner;
    cpp->diags = diags;
    cpp->out_tokens_for_trace = out_tokens;
    cpp->buckets = ZEUS_ARENA_NEW_ARRAY(arena, PpMacro *, CPP_MACRO_BUCKETS);
    cpp->guard_buckets = ZEUS_ARENA_NEW_ARRAY(arena, GuardFile *, CPP_INC_BUCKETS);
    cpp->inc_buckets = ZEUS_ARENA_NEW_ARRAY(arena, IncCacheEntry *, CPP_INC_BUCKETS);
    cpp->file_buckets = ZEUS_ARENA_NEW_ARRAY(arena, CachedFile *, CPP_INC_BUCKETS);
    cpp->neg_buckets = NULL;
    ZEUS_ASSERT(cpp->buckets != NULL && cpp->guard_buckets != NULL &&
               cpp->inc_buckets != NULL && cpp->file_buckets != NULL);
    cpp->kw_va_args = zeus_intern(interner, "__VA_ARGS__");
    cpp->kw_va_opt = zeus_intern(interner, "__VA_OPT__");
    cpp->kw_defined = zeus_intern(interner, "defined");
    cpp->kw_has_include = zeus_intern(interner, "__has_include");
    cpp->kw_has_include_next = zeus_intern(interner, "__has_include_next");
    cpp->kw_has_embed = zeus_intern(interner, "__has_embed");
    cpp->kw_has_builtin = zeus_intern(interner, "__has_builtin");
    cpp->kw_has_attribute = zeus_intern(interner, "__has_attribute");
    cpp->kw_has_feature = zeus_intern(interner, "__has_feature");
    cpp->kw_has_extension = zeus_intern(interner, "__has_extension");
    cpp->kw_has_c_attribute = zeus_intern(interner, "__has_c_attribute");
    cpp->kw_has_declspec_attribute = zeus_intern(interner, "__has_declspec_attribute");
    cpp->kw_pragma = zeus_intern(interner, "_Pragma");
    cpp_init_predefined(cpp);
}

static void cpp_run_force_includes(CppState *cpp, const char *filename,
                                   const ZeusCppOptions *opts, ZeusTokenList *out_tokens) {
    if (opts == NULL || opts->force_include_count == 0u) { return; }
    for (size_t fi = 0u; fi < opts->force_include_count && !cpp->had_error; fi++) {
        const char *inc_name = opts->force_includes[fi];
        if (inc_name == NULL || inc_name[0] == '\0') { continue; }
        size_t inc_len = 0u;
        char *inc_src = NULL;
        bool inc_is_sys = false;
        char *resolved = NULL;
        if (!opts->no_fs_includes && strncmp(inc_name, "<builtin>/", 10u) != 0) {
            resolved = try_resolve_candidate(cpp, inc_name, &inc_len, &inc_src);
        }
        if (resolved == NULL) {
            resolved = resolve_include_path(cpp, filename, inc_name, false,
                                            &inc_len, &inc_src, &inc_is_sys);
        }
        /* Relocatable bundle fallback: if a build-time ".../safec.h" path isn't on disk,
         * resolve embedded <builtin>/safec.h cleanly in memory. */
        if (resolved == NULL && !opts->no_fs_includes) {
            size_t ilen = strlen(inc_name);
            if (ilen >= 8u && strcmp(inc_name + ilen - 8u, "/safec.h") == 0) {
                resolved = resolve_include_path(cpp, filename, "<builtin>/safec.h", true,
                                                &inc_len, &inc_src, &inc_is_sys);
            }
        }
        if (resolved == NULL) {
            ZeusSourceLoc loc = {filename, 1u, 1u, 0u, 0u};
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, loc,
                           "cannot find -include file '%s'", inc_name);
            cpp->had_error = true;
            break;
        }
        if (opts->on_include_cb != NULL) {
            opts->on_include_cb(resolved, inc_is_sys, opts->on_include_ud);
        }
        if (inc_src != NULL && !is_marked_once(cpp, resolved)) {
            uint8_t saved_ff = cpp->cur_file_flags;
            int saved_idx = cpp->cur_inc_dir_idx;
            uint8_t fi_flags = inc_is_sys ? (uint8_t)ZEUS_FILE_SYSTEM : (uint8_t)ZEUS_FILE_USER;
            if (strcmp(resolved, "<builtin>/safec.h") == 0) {
                fi_flags |= ZEUS_FILE_SYSTEM | ZEUS_FILE_BUILTIN_SAFEC;
            }
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
            size_t bdir_len = strlen(ZEUS_BUILTIN_INCLUDE_DIR);
            if (strncmp(resolved, ZEUS_BUILTIN_INCLUDE_DIR, bdir_len) == 0 &&
                strstr(resolved, "safec.h") != NULL) {
                fi_flags |= ZEUS_FILE_SYSTEM | ZEUS_FILE_BUILTIN_SAFEC;
            }
#else
            if (inc_is_sys && strstr(resolved, "safec.h") != NULL) {
                fi_flags |= ZEUS_FILE_SYSTEM | ZEUS_FILE_BUILTIN_SAFEC;
            }
#endif
            cpp->cur_file_flags = fi_flags;
            cpp->cur_inc_dir_idx = -1;
            cpp->include_depth++;
            process_source_stream(cpp, resolved, inc_src, inc_len, true, out_tokens);
            cpp->include_depth--;
            cpp->cur_file_flags = saved_ff;
            cpp->cur_inc_dir_idx = saved_idx;
        }
    }
}

static void cpp_free_state(CppState *cpp);

struct ZeusCppStream {
    CppState cpp;
    StreamRunState run;
    size_t start_errors;
    bool first_chunk;
    bool emitted_final_eof;
};

ZeusCppStream *zeus_cpp_stream_new(const char *filename, const char *src, size_t len,
                                 const ZeusTarget *target, const ZeusCppOptions *opts,
                                 ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                 ZeusTokenList *out_tokens) {
    ZEUS_ASSERT(src != NULL && target != NULL && arena != NULL && interner != NULL &&
               diags != NULL && out_tokens != NULL);
    ZeusCppStream *st = (ZeusCppStream *)calloc(1u, sizeof(ZeusCppStream));
    if (st == NULL) { return NULL; }
    st->start_errors = diags->error_count;
    st->first_chunk = true;
    memset(out_tokens, 0, sizeof(*out_tokens));
    size_t init_cap = len > 65536u ? 24576u : (len / 8u + 4096u);
    (void)zeus_token_list_reserve(out_tokens, init_cap);

    cpp_init_state(&st->cpp, target, opts, arena, interner, diags, out_tokens);
    cpp_run_force_includes(&st->cpp, filename, opts, out_tokens);
    bool sip = (opts != NULL && opts->splice_in_place);
    stream_run_init(&st->cpp, &st->run, filename, src, len, false, sip, out_tokens);
    if (out_tokens->count > 0u) {
        (void)cpp_chunk_update_depth(&st->run, out_tokens, 0u);
    }
    return st;
}

ZeusCppStream *zeus_cpp_stream_new_file(const char *filename, FILE *fp, size_t file_len,
                                      const ZeusTarget *target, const ZeusCppOptions *opts,
                                      ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                      ZeusTokenList *out_tokens) {
    ZEUS_ASSERT(fp != NULL && target != NULL && arena != NULL && interner != NULL &&
               diags != NULL && out_tokens != NULL);
    ZeusCppStream *st = (ZeusCppStream *)calloc(1u, sizeof(ZeusCppStream));
    if (st == NULL) { return NULL; }
    st->start_errors = diags->error_count;
    st->first_chunk = true;
    memset(out_tokens, 0, sizeof(*out_tokens));
    size_t init_cap = file_len > 65536u ? 24576u : (file_len / 8u + 4096u);
    (void)zeus_token_list_reserve(out_tokens, init_cap);
    if (file_len > 256u * 1024u) {
        zeus_interner_reserve(interner, 32768u);
    }

    cpp_init_state(&st->cpp, target, opts, arena, interner, diags, out_tokens);
    st->cpp.streaming_file = true;
    cpp_run_force_includes(&st->cpp, filename, opts, out_tokens);

    size_t fcap = 256u * 1024u;
    st->run.file_buf = (char *)malloc(fcap + 16u);
    if (st->run.file_buf == NULL) {
        cpp_free_state(&st->cpp);
        free(st);
        return NULL;
    }
    st->run.file_buf_cap = fcap;
    st->run.file_fp = fp;
    st->run.file_eof = false;

    const char *interned_file = filename != NULL
                                    ? zeus_intern(interner, filename).ptr
                                    : zeus_intern(interner, "<mem>").ptr;
    uint32_t cur_file_id = zeus_token_list_add_file(out_tokens, interned_file);
    st->cpp.cur_file_id = cur_file_id;
    if (out_tokens->file_flags != NULL && cur_file_id < out_tokens->file_count) {
        out_tokens->file_flags[cur_file_id] |= st->cpp.cur_file_flags;
    }
    st->run.filename = filename;
    st->run.interned_file = interned_file;
    st->run.cur_file_id = cur_file_id;
    st->run.cur.s = st->run.file_buf;
    st->run.cur.len = 0u;
    st->run.cur.pos = 0u;
    st->run.cur.line_start = 0u;
    st->run.cur.line = 1u;
    st->run.cur.line_delta = 0;
    st->run.cur.filename = interned_file;
    st->run.cur.at_bol = true;
    st->run.cur.has_space = false;
    (void)stream_refill_file_buf(&st->run, &st->run.cur);

    if (out_tokens->count > 0u) {
        (void)cpp_chunk_update_depth(&st->run, out_tokens, 0u);
    }
    return st;
}

bool zeus_cpp_stream_next_chunk(ZeusCppStream *st, ZeusTokenList *out_tokens, size_t target_tokens) {
    if (st == NULL || out_tokens == NULL) { return false; }
    if (st->first_chunk) {
        st->first_chunk = false;
    } else {
        out_tokens->count = 0u;
        out_tokens->trace_range_count = 0u;
    }
    if (st->cpp.had_error) { return false; }
    if (st->run.done || st->emitted_final_eof) {
        st->emitted_final_eof = true;
        ZeusToken eof_tok;
        memset(&eof_tok, 0, sizeof(eof_tok));
        eof_tok.kind = TOK_EOF;
        eof_tok.file_id = st->run.cur_file_id & ZEUS_TOK_FILE_ID_MASK;
        return zeus_token_list_push(out_tokens, eof_tok);
    }
    size_t chunk_sz = target_tokens > 0u ? target_tokens : 16384u;
    stream_run_step(&st->cpp, &st->run, out_tokens, chunk_sz);
    if (st->cpp.had_error || st->cpp.diags->error_count > st->start_errors) {
        st->cpp.had_error = true;
        return false;
    }
    ZeusToken eof_tok;
    memset(&eof_tok, 0, sizeof(eof_tok));
    eof_tok.kind = TOK_EOF;
    eof_tok.file_id = st->run.cur_file_id & ZEUS_TOK_FILE_ID_MASK;
    if (!zeus_token_list_push(out_tokens, eof_tok)) {
        st->cpp.had_error = true;
        return false;
    }
    return true;
}

bool zeus_cpp_stream_had_error(const ZeusCppStream *st) {
    if (st == NULL) { return true; }
    return st->cpp.had_error || (st->cpp.diags->error_count > st->start_errors);
}

static void cpp_free_state(CppState *cpp) {
    if (cpp == NULL) { return; }
    for (CachedFile *cf = cpp->all_cached_files; cf != NULL; cf = cf->all_next) {
        free(cf->heap_buf);
        cf->heap_buf = NULL;
        cf->spliced = NULL;
    }
    cpp->all_cached_files = NULL;
    zeus_arena_free(&cpp->ephem_arena);
}

void zeus_cpp_stream_free(ZeusCppStream *st) {
    if (st == NULL) { return; }
    free(st->run.file_buf);
    free(st->run.file_splices);
    cpp_free_state(&st->cpp);
    free(st);
}

bool zeus_preprocess(const char *filename, const char *src, size_t len,
                    const ZeusTarget *target, const ZeusCppOptions *opts,
                    ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                    ZeusTokenList *out_tokens) {
    ZEUS_ASSERT(src != NULL && target != NULL && arena != NULL && interner != NULL &&
               diags != NULL && out_tokens != NULL);
    size_t start_errors = diags->error_count;

    memset(out_tokens, 0, sizeof(*out_tokens));
    if (len > 1024u) {
        (void)zeus_token_list_reserve(out_tokens, len / 10u + 4096u);
    }

    if ((opts == NULL || (!opts->safec_mode && !opts->c23_mode &&
                          opts->define_count == 0u && opts->force_include_count == 0u)) &&
        (len == 0u || (memchr(src, '#', len) == NULL && memchr(src, '\\', len) == NULL))) {
        if (fast_lex_direct(filename, src, len, arena, interner, diags, out_tokens)) {
            return true;
        }
    }

    CppState cpp;
    cpp_init_state(&cpp, target, opts, arena, interner, diags, out_tokens);
    cpp_run_force_includes(&cpp, filename, opts, out_tokens);

    if (!cpp.had_error) {
        process_source_stream(&cpp, filename, src, len, false, out_tokens);
    }
    cpp_free_state(&cpp);

    ZeusToken eof_tok;
    memset(&eof_tok, 0, sizeof(eof_tok));
    eof_tok.kind = TOK_EOF;
    const char *ifn = filename != NULL ? zeus_intern(interner, filename).ptr : "<mem>";
    eof_tok.file_id = zeus_token_list_add_file(out_tokens, ifn) & ZEUS_TOK_FILE_ID_MASK;
    if (!zeus_token_list_push(out_tokens, eof_tok)) {
        return false;
    }

    return !cpp.had_error && diags->error_count == start_errors;
}

static void emit_escaped_cstr(FILE *out, const char *s, size_t len, char quote) {
    (void)fputc(quote, out);
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\\') { fputs("\\\\", out); }
        else if (c == (unsigned char)quote) { fputc('\\', out); fputc(quote, out); }
        else if (c == '\n') { fputs("\\n", out); }
        else if (c == '\r') { fputs("\\r", out); }
        else if (c == '\t') { fputs("\\t", out); }
        else if (c < 0x20u || c >= 0x7fu) { fprintf(out, "\\x%02x", (unsigned)c); }
        else { fputc((int)c, out); }
    }
    (void)fputc(quote, out);
}

static bool pp_tok_is_word(const ZeusToken *t) {
    ZeusTokenKind k = (ZeusTokenKind)t->kind;
    if (k == TOK_IDENT || k == TOK_INT_LIT || k == TOK_FLOAT_LIT) { return true; }
    const char *s = zeus_token_kind_name(k);
    if (s == NULL || s[0] == '\0') { return false; }
    unsigned char c = (unsigned char)s[0];
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static char pp_tok_first_char(const ZeusToken *t) {
    switch ((ZeusTokenKind)t->kind) {
        case TOK_IDENT: return (t->text.ptr != NULL && t->text.len > 0u) ? t->text.ptr[0] : 'a';
        case TOK_INT_LIT:
        case TOK_FLOAT_LIT: return '0';
        case TOK_CHAR_LIT: return '\'';
        case TOK_STR_LIT: return '"';
        default: {
            const char *s = zeus_token_kind_name((ZeusTokenKind)t->kind);
            return (s != NULL && s[0] != '\0') ? s[0] : '\0';
        }
    }
}

static char pp_tok_last_char(const ZeusToken *t) {
    switch ((ZeusTokenKind)t->kind) {
        case TOK_IDENT:
            return (t->text.ptr != NULL && t->text.len > 0u) ? t->text.ptr[t->text.len - 1u] : 'a';
        case TOK_INT_LIT:
        case TOK_FLOAT_LIT: return '0';
        case TOK_CHAR_LIT: return '\'';
        case TOK_STR_LIT: return '"';
        default: {
            const char *s = zeus_token_kind_name((ZeusTokenKind)t->kind);
            if (s == NULL || s[0] == '\0') { return '\0'; }
            return s[strlen(s) - 1u];
        }
    }
}

static bool pp_tokens_need_space(const ZeusToken *prev, const ZeusToken *cur) {
    if (prev == NULL || cur == NULL) { return false; }
    if (pp_tok_is_word(prev) && pp_tok_is_word(cur)) { return true; }
    if (prev->kind == TOK_IDENT &&
        (cur->kind == TOK_STR_LIT || cur->kind == TOK_CHAR_LIT)) {
        return true;
    }
    if ((prev->kind == TOK_INT_LIT || prev->kind == TOK_FLOAT_LIT) &&
        (cur->kind == TOK_DOT || cur->kind == TOK_PLUS || cur->kind == TOK_MINUS)) {
        return true;
    }
    if (prev->kind == TOK_DOT &&
        (cur->kind == TOK_DOT || cur->kind == TOK_ELLIPSIS ||
         cur->kind == TOK_INT_LIT || cur->kind == TOK_FLOAT_LIT)) {
        return true;
    }
    char a = pp_tok_last_char(prev);
    char b = pp_tok_first_char(cur);
    switch (a) {
        case '+': return b == '+' || b == '=';
        case '-': return b == '-' || b == '=' || b == '>';
        case '*': return b == '=';
        case '/': return b == '=' || b == '*' || b == '/';
        case '%': return b == '=' || b == '>' || b == ':';
        case '&': return b == '&' || b == '=';
        case '|': return b == '|' || b == '=';
        case '^': return b == '=';
        case '!': return b == '=';
        case '=': return b == '=';
        case '<': return b == '<' || b == '=' || b == ':' || b == '%';
        case '>': return b == '>' || b == '=';
        case ':': return b == '>';
        case '#': return b == '#';
        default: return false;
    }
}

bool zeus_tokens_emit_preprocessed(const ZeusTokenList *tokens, FILE *out) {
    if (tokens == NULL || out == NULL) { return false; }
    uint32_t cur_fid = UINT32_MAX;
    uint32_t cur_line = 0u;
    bool line_has_tok = false;
    const ZeusToken *prev_tok = NULL;

    for (size_t i = 0u; i < tokens->count; i++) {
        const ZeusToken *t = &tokens->data[i];
        if (t->kind == TOK_EOF) { break; }
        uint32_t fid = t->file_id;
        uint32_t line = t->line_col >> 10;
        if (fid != cur_fid || line < cur_line || (cur_line > 0u && line > cur_line + 8u)) {
            if (line_has_tok) { fputc('\n', out); line_has_tok = false; prev_tok = NULL; }
            const char *fn = (fid < tokens->file_count && tokens->files[fid] != NULL)
                                 ? tokens->files[fid] : "<mem>";
            fprintf(out, "# %u ", line > 0u ? line : 1u);
            emit_escaped_cstr(out, fn, strlen(fn), '"');
            fputc('\n', out);
            cur_fid = fid;
            cur_line = line;
        } else if (line > cur_line) {
            for (uint32_t k = cur_line; k < line; k++) { fputc('\n', out); }
            cur_line = line;
            line_has_tok = false;
            prev_tok = NULL;
        }

        if (t->kind == TOK_PRAGMA_SAFEC) {
            continue;
        }
        if (t->kind == TOK_PRAGMA_VIS) {
            if (line_has_tok) { fputc('\n', out); line_has_tok = false; prev_tok = NULL; }
            if (t->int_suffix == 1u) {
                const char *vn = (t->int_val == 2u) ? "hidden"
                               : (t->int_val == 3u) ? "protected" : "default";
                fprintf(out, "#pragma GCC visibility push(%s)\n", vn);
            } else {
                fputs("#pragma GCC visibility pop\n", out);
            }
            continue;
        }
        if (t->kind == TOK_PRAGMA_PACK) {
            if (line_has_tok) { fputc('\n', out); line_has_tok = false; prev_tok = NULL; }
            if (t->int_suffix == 0u) {
                if (t->int_val == 0u) { fputs("#pragma pack()\n", out); }
                else { fprintf(out, "#pragma pack(%llu)\n", (unsigned long long)t->int_val); }
            } else if (t->int_suffix == 1u) {
                if (t->int_val == 0u) { fputs("#pragma pack(push)\n", out); }
                else { fprintf(out, "#pragma pack(push, %llu)\n", (unsigned long long)t->int_val); }
            } else {
                fputs("#pragma pack(pop)\n", out);
            }
            continue;
        }

        if (line_has_tok && (t->has_space != 0u || pp_tokens_need_space(prev_tok, t))) {
            fputc(' ', out);
        }
        switch (t->kind) {
            case TOK_IDENT:
                if (t->text.ptr != NULL) { fwrite(t->text.ptr, 1u, t->text.len, out); }
                break;
            case TOK_INT_LIT:
                if (t->is_hex_or_oct) {
                    fprintf(out, "0x%llx", (unsigned long long)t->int_val);
                } else {
                    fprintf(out, "%llu", (unsigned long long)t->int_val);
                }
                if ((t->int_suffix & INT_SUF_U) != 0u) { fputc('U', out); }
                if ((t->int_suffix & INT_SUF_LL) != 0u) { fputs("LL", out); }
                else if ((t->int_suffix & INT_SUF_L) != 0u) { fputc('L', out); }
                break;
            case TOK_FLOAT_LIT: {
                char fbuf[64];
                (void)snprintf(fbuf, sizeof(fbuf), "%.17g", t->float_val);
                fputs(fbuf, out);
                if (strchr(fbuf, '.') == NULL && strchr(fbuf, 'e') == NULL &&
                    strchr(fbuf, 'E') == NULL && strchr(fbuf, 'n') == NULL &&
                    strchr(fbuf, 'i') == NULL) {
                    fputs(".0", out);
                }
                if (t->is_float32) { fputc('f', out); }
                else if (t->int_suffix == 1u) { fputc('L', out); }
                break;
            }
            case TOK_CHAR_LIT: {
                if (t->int_suffix == 1u) {
                    fprintf(out, "L'\\x%llx'", (unsigned long long)t->int_val);
                } else if (t->int_suffix == 2u) {
                    fprintf(out, "u'\\x%llx'", (unsigned long long)(t->int_val & 0xffffu));
                } else if (t->int_suffix == 3u) {
                    fprintf(out, "U'\\x%llx'", (unsigned long long)(t->int_val & 0xffffffffu));
                } else if (t->int_val > 0xffu) {
                    char mb[8];
                    size_t mn = 0u;
                    uint64_t v = t->int_val;
                    uint8_t rev[8];
                    size_t rn = 0u;
                    while (v != 0u && rn < 8u) {
                        rev[rn++] = (uint8_t)(v & 0xffu);
                        v >>= 8u;
                    }
                    while (rn > 0u) { mb[mn++] = (char)rev[--rn]; }
                    emit_escaped_cstr(out, mb, mn, '\'');
                } else {
                    char ch = (char)(t->int_val & 0xffu);
                    emit_escaped_cstr(out, &ch, 1u, '\'');
                }
                break;
            }
            case TOK_STR_LIT:
                emit_escaped_cstr(out, t->text.ptr != NULL ? t->text.ptr : "", t->text.len, '"');
                break;
            default:
                fputs(zeus_token_kind_name((ZeusTokenKind)t->kind), out);
                break;
        }
        line_has_tok = true;
        prev_tok = t;
    }
    if (line_has_tok) { fputc('\n', out); }
    return ferror(out) == 0;
}
