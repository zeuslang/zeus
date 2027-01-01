#ifndef ZEUS_TOKEN_H
#define ZEUS_TOKEN_H

#include "core/intern.h"
#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum ZeusTokenKind {
    TOK_EOF = 0,
    TOK_IDENT,
    TOK_INT_LIT,
    TOK_FLOAT_LIT,
    TOK_CHAR_LIT,
    TOK_STR_LIT,

    /* C11 Keywords */
    TOK_KW_AUTO,
    TOK_KW_BREAK,
    TOK_KW_CASE,
    TOK_KW_CHAR,
    TOK_KW_CONST,
    TOK_KW_CONTINUE,
    TOK_KW_DEFAULT,
    TOK_KW_DO,
    TOK_KW_DOUBLE,
    TOK_KW_ELSE,
    TOK_KW_ENUM,
    TOK_KW_EXTERN,
    TOK_KW_FLOAT,
    TOK_KW_FOR,
    TOK_KW_GOTO,
    TOK_KW_IF,
    TOK_KW_INLINE,
    TOK_KW_INT,
    TOK_KW_LONG,
    TOK_KW_REGISTER,
    TOK_KW_RESTRICT,
    TOK_KW_RETURN,
    TOK_KW_SHORT,
    TOK_KW_SIGNED,
    TOK_KW_SIZEOF,
    TOK_KW_STATIC,
    TOK_KW_STRUCT,
    TOK_KW_SWITCH,
    TOK_KW_TYPEDEF,
    TOK_KW_UNION,
    TOK_KW_UNSIGNED,
    TOK_KW_VOID,
    TOK_KW_VOLATILE,
    TOK_KW_WHILE,
    TOK_KW_ALIGNAS,
    TOK_KW_ALIGNOF,
    TOK_KW_ATOMIC,
    TOK_KW_BOOL,
    TOK_KW_GENERIC,
    TOK_KW_NORETURN,
    TOK_KW_STATIC_ASSERT,
    TOK_KW_THREAD_LOCAL,

    /* Opt-in ISO C23 Keywords (only recognized under -std=c23 / -std=c2x) */
    TOK_KW_TRUE,
    TOK_KW_FALSE,
    TOK_KW_NULLPTR,
    TOK_KW_TYPEOF,
    TOK_KW_TYPEOF_UNQUAL,
    TOK_KW_CONSTEXPR,

    /* Punctuators & Operators */
    TOK_LPAREN,      /* ( */
    TOK_RPAREN,      /* ) */
    TOK_LBRACKET,    /* [ */
    TOK_RBRACKET,    /* ] */
    TOK_LBRACE,      /* { */
    TOK_RBRACE,      /* } */
    TOK_COMMA,       /* , */
    TOK_SEMI,        /* ; */
    TOK_COLON,       /* : */
    TOK_QUESTION,    /* ? */
    TOK_DOT,         /* . */
    TOK_ARROW,       /* -> */
    TOK_ELLIPSIS,    /* ... */

    TOK_PLUS,        /* + */
    TOK_MINUS,       /* - */
    TOK_STAR,        /* * */
    TOK_SLASH,       /* / */
    TOK_PERCENT,     /* % */
    TOK_AMP,         /* & */
    TOK_PIPE,        /* | */
    TOK_CARET,       /* ^ */
    TOK_TILDE,       /* ~ */
    TOK_BANG,        /* ! */
    TOK_LT,          /* < */
    TOK_GT,          /* > */
    TOK_ASSIGN,      /* = */

    TOK_INC,         /* ++ */
    TOK_DEC,         /* -- */
    TOK_SHL,         /* << */
    TOK_SHR,         /* >> */
    TOK_LE,          /* <= */
    TOK_GE,          /* >= */
    TOK_EQ,          /* == */
    TOK_NE,          /* != */
    TOK_LAND,        /* && */
    TOK_LOR,         /* || */

    TOK_PLUS_ASSIGN,    /* += */
    TOK_MINUS_ASSIGN,   /* -= */
    TOK_STAR_ASSIGN,    /* *= */
    TOK_SLASH_ASSIGN,   /* /= */
    TOK_PERCENT_ASSIGN, /* %= */
    TOK_AMP_ASSIGN,     /* &= */
    TOK_PIPE_ASSIGN,    /* |= */
    TOK_CARET_ASSIGN,   /* ^= */
    TOK_SHL_ASSIGN,     /* <<= */
    TOK_SHR_ASSIGN,     /* >>= */

    /* Preprocessing punctuators preserved for -E / object-like macros */
    TOK_HASH,           /* # */
    TOK_HASHHASH,       /* ## */

    /* Internal compiler directives forwarded from CPP */
    TOK_PRAGMA_PACK,    /* int_suffix: 0=set(int_val), 1=push(int_val), 2=pop */
    TOK_PRAGMA_SAFEC,   /* int_suffix: ZeusSafeCPragmaKind; text: pragma/file name */
    TOK_PRAGMA_VIS      /* int_suffix: 1=push(int_val: 1=default,2=hidden,3=protected), 2=pop */
} ZeusTokenKind;

typedef enum ZeusIntSuffix {
    INT_SUF_NONE = 0,
    INT_SUF_U = 1u << 0,
    INT_SUF_L = 1u << 1,
    INT_SUF_LL = 1u << 2
} ZeusIntSuffix;

#define ZEUS_TOK_FILE_ID_MASK 0x3ffffu

typedef struct ZeusToken {
    unsigned int kind : 8;           /* ZeusTokenKind (< 128) */
    unsigned int int_suffix : 3;     /* Bitmask of ZeusIntSuffix */
    unsigned int is_hex_or_oct : 1;  /* Affects C11 integer literal typing */
    unsigned int is_float32 : 1;     /* 'f'/'F' suffix on float literal */
    unsigned int has_space : 1;      /* Preceded by whitespace (for -E emission) */
    unsigned int file_id : 18;       /* Index into ZeusTokenList.files[] */
    uint32_t line_col;               /* (line << 10) | (col & 0x3ffu) */
    union {
        ZeusStr text;         /* Interned identifier or decoded string literal */
        uint64_t int_val;    /* For TOK_INT_LIT / TOK_CHAR_LIT */
        double float_val;    /* For TOK_FLOAT_LIT */
    };
} ZeusToken;

_Static_assert(sizeof(ZeusToken) == 24u, "ZeusToken must remain 24 bytes");

typedef struct ZeusMacroTrace {
    const char *macro_name;
    ZeusSourceLoc def_loc;
    ZeusSourceLoc call_loc;
    uint32_t parent; /* UINT32_MAX if outermost */
} ZeusMacroTrace;

typedef struct ZeusTokTraceRange {
    uint32_t start_tok;
    uint32_t end_tok;
    uint32_t trace_id;
} ZeusTokTraceRange;

typedef struct ZeusTokenList {
    ZeusToken *data;
    size_t count;
    size_t cap;
    const char **files;
    uint8_t *file_flags; /* Parallel to files[]: ZeusFileOriginFlags bitmask */
    uint32_t file_count;
    uint32_t file_cap;
    ZeusMacroTrace *macro_traces;
    uint32_t macro_trace_count;
    uint32_t macro_trace_cap;
    ZeusTokTraceRange *trace_ranges;
    uint32_t trace_range_count;
    uint32_t trace_range_cap;
} ZeusTokenList;

uint32_t zeus_token_list_add_macro_trace(ZeusTokenList *list, const char *macro_name,
                                        ZeusSourceLoc def_loc, ZeusSourceLoc call_loc,
                                        uint32_t parent);
void zeus_token_list_mark_trace(ZeusTokenList *list, uint32_t start_tok,
                               uint32_t end_tok, uint32_t trace_id);
uint32_t zeus_token_list_find_trace(const ZeusTokenList *list, uint32_t tok_idx);

static inline uint32_t zeus_pack_line_col(uint32_t line, uint32_t col) {
    uint32_t c = col <= 0x3ffu ? col : 0x3ffu;
    return (line << 10) | c;
}

static inline ZeusSourceLoc zeus_token_loc(const ZeusTokenList *list, const ZeusToken *tok) {
    const char *fn = (list != NULL && tok->file_id < list->file_count)
                         ? list->files[tok->file_id]
                         : "<unknown>";
    ZeusSourceLoc loc = {fn, tok->line_col >> 10, tok->line_col & 0x3ffu, 0u, 0u};
    return loc;
}

const char *zeus_token_kind_name(ZeusTokenKind kind);

#endif /* ZEUS_TOKEN_H */
