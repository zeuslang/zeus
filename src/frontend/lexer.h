#ifndef ZEUS_LEXER_H
#define ZEUS_LEXER_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "frontend/token.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

bool zeus_lex(const char *filename, const char *src, size_t len,
             ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
             ZeusTokenList *out_tokens);

bool zeus_lex_pp_token(const char *raw, size_t len, ZeusSourceLoc loc,
                      ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                      ZeusToken *out_tok);

static inline ZeusTokenKind zeus_lookup_keyword_inline(const char *s, size_t len) {
    switch (len) {
        case 2u:
            if (s[0] == 'i' && s[1] == 'f') { return TOK_KW_IF; }
            if (s[0] == 'd' && s[1] == 'o') { return TOK_KW_DO; }
            return TOK_IDENT;
        case 3u:
            if (s[0] == 'i' && s[1] == 'n' && s[2] == 't') { return TOK_KW_INT; }
            if (s[0] == 'f' && s[1] == 'o' && s[2] == 'r') { return TOK_KW_FOR; }
            return TOK_IDENT;
        case 4u:
            switch (s[0]) {
                case 'a': if (memcmp(s, "auto", 4u) == 0) { return TOK_KW_AUTO; } break;
                case 'c':
                    if (memcmp(s, "char", 4u) == 0) { return TOK_KW_CHAR; }
                    if (memcmp(s, "case", 4u) == 0) { return TOK_KW_CASE; }
                    break;
                case 'e':
                    if (memcmp(s, "else", 4u) == 0) { return TOK_KW_ELSE; }
                    if (memcmp(s, "enum", 4u) == 0) { return TOK_KW_ENUM; }
                    break;
                case 'g': if (memcmp(s, "goto", 4u) == 0) { return TOK_KW_GOTO; } break;
                case 'l': if (memcmp(s, "long", 4u) == 0) { return TOK_KW_LONG; } break;
                case 'v': if (memcmp(s, "void", 4u) == 0) { return TOK_KW_VOID; } break;
                default: break;
            }
            return TOK_IDENT;
        case 5u:
            switch (s[0]) {
                case 'b': if (memcmp(s, "break", 5u) == 0) { return TOK_KW_BREAK; } break;
                case 'c': if (memcmp(s, "const", 5u) == 0) { return TOK_KW_CONST; } break;
                case 'f': if (memcmp(s, "float", 5u) == 0) { return TOK_KW_FLOAT; } break;
                case 's': if (memcmp(s, "short", 5u) == 0) { return TOK_KW_SHORT; } break;
                case 'u': if (memcmp(s, "union", 5u) == 0) { return TOK_KW_UNION; } break;
                case 'w': if (memcmp(s, "while", 5u) == 0) { return TOK_KW_WHILE; } break;
                case '_': if (memcmp(s, "_Bool", 5u) == 0) { return TOK_KW_BOOL; } break;
                default: break;
            }
            return TOK_IDENT;
        case 6u:
            switch (s[0]) {
                case 'd': if (memcmp(s, "double", 6u) == 0) { return TOK_KW_DOUBLE; } break;
                case 'e': if (memcmp(s, "extern", 6u) == 0) { return TOK_KW_EXTERN; } break;
                case 'i': if (memcmp(s, "inline", 6u) == 0) { return TOK_KW_INLINE; } break;
                case 'r': if (memcmp(s, "return", 6u) == 0) { return TOK_KW_RETURN; } break;
                case 's':
                    if (memcmp(s, "static", 6u) == 0) { return TOK_KW_STATIC; }
                    if (memcmp(s, "struct", 6u) == 0) { return TOK_KW_STRUCT; }
                    if (memcmp(s, "sizeof", 6u) == 0) { return TOK_KW_SIZEOF; }
                    if (memcmp(s, "signed", 6u) == 0) { return TOK_KW_SIGNED; }
                    if (memcmp(s, "switch", 6u) == 0) { return TOK_KW_SWITCH; }
                    break;
                default: break;
            }
            return TOK_IDENT;
        case 7u:
            if (s[0] == 'd' && memcmp(s, "default", 7u) == 0) { return TOK_KW_DEFAULT; }
            if (s[0] == 't' && memcmp(s, "typedef", 7u) == 0) { return TOK_KW_TYPEDEF; }
            if (s[0] == '_' && memcmp(s, "_Atomic", 7u) == 0) { return TOK_KW_ATOMIC; }
            return TOK_IDENT;
        case 8u:
            switch (s[0]) {
                case 'c': if (memcmp(s, "continue", 8u) == 0) { return TOK_KW_CONTINUE; } break;
                case 'r':
                    if (memcmp(s, "register", 8u) == 0) { return TOK_KW_REGISTER; }
                    if (memcmp(s, "restrict", 8u) == 0) { return TOK_KW_RESTRICT; }
                    break;
                case 'u': if (memcmp(s, "unsigned", 8u) == 0) { return TOK_KW_UNSIGNED; } break;
                case 'v': if (memcmp(s, "volatile", 8u) == 0) { return TOK_KW_VOLATILE; } break;
                case '_':
                    if (memcmp(s, "_Alignas", 8u) == 0) { return TOK_KW_ALIGNAS; }
                    if (memcmp(s, "_Alignof", 8u) == 0) { return TOK_KW_ALIGNOF; }
                    if (memcmp(s, "_Generic", 8u) == 0) { return TOK_KW_GENERIC; }
                    break;
                default: break;
            }
            return TOK_IDENT;
        case 9u:
            if (s[0] == '_' && memcmp(s, "_Noreturn", 9u) == 0) { return TOK_KW_NORETURN; }
            return TOK_IDENT;
        case 13u:
            if (s[0] == '_' && memcmp(s, "_Thread_local", 13u) == 0) { return TOK_KW_THREAD_LOCAL; }
            return TOK_IDENT;
        case 14u:
            if (s[0] == '_' && memcmp(s, "_Static_assert", 14u) == 0) { return TOK_KW_STATIC_ASSERT; }
            return TOK_IDENT;
        default:
            return TOK_IDENT;
    }
}

ZeusTokenKind zeus_lookup_keyword(const char *s, size_t len);

static inline ZeusTokenKind zeus_lookup_keyword_c23_inline(const char *s, size_t len, bool c23_mode) {
    ZeusTokenKind kw = zeus_lookup_keyword_inline(s, len);
    if (kw != TOK_IDENT || !c23_mode) {
        return kw;
    }
    switch (len) {
        case 4u:
            if (s[0] == 'b' && memcmp(s, "bool", 4u) == 0) { return TOK_KW_BOOL; }
            if (s[0] == 't' && memcmp(s, "true", 4u) == 0) { return TOK_KW_TRUE; }
            return TOK_IDENT;
        case 5u:
            if (s[0] == 'f' && memcmp(s, "false", 5u) == 0) { return TOK_KW_FALSE; }
            return TOK_IDENT;
        case 6u:
            if (s[0] == 't' && memcmp(s, "typeof", 6u) == 0) { return TOK_KW_TYPEOF; }
            return TOK_IDENT;
        case 7u:
            if (s[0] == 'n' && memcmp(s, "nullptr", 7u) == 0) { return TOK_KW_NULLPTR; }
            if (s[0] == 'a') {
                if (memcmp(s, "alignas", 7u) == 0) { return TOK_KW_ALIGNAS; }
                if (memcmp(s, "alignof", 7u) == 0) { return TOK_KW_ALIGNOF; }
            }
            return TOK_IDENT;
        case 9u:
            if (s[0] == 'c' && memcmp(s, "constexpr", 9u) == 0) { return TOK_KW_CONSTEXPR; }
            return TOK_IDENT;
        case 12u:
            if (s[0] == 't' && memcmp(s, "thread_local", 12u) == 0) { return TOK_KW_THREAD_LOCAL; }
            return TOK_IDENT;
        case 13u:
            if (s[0] == 's' && memcmp(s, "static_assert", 13u) == 0) { return TOK_KW_STATIC_ASSERT; }
            if (s[0] == 't' && memcmp(s, "typeof_unqual", 13u) == 0) { return TOK_KW_TYPEOF_UNQUAL; }
            return TOK_IDENT;
        default:
            return TOK_IDENT;
    }
}
uint32_t zeus_token_list_add_file(ZeusTokenList *list, const char *filename);
bool zeus_token_list_reserve(ZeusTokenList *list, size_t min_cap);
bool zeus_token_list_push(ZeusTokenList *list, ZeusToken tok);
void zeus_token_list_free(ZeusTokenList *list);
void zeus_tokens_dump(const ZeusTokenList *list, FILE *out);

#endif /* ZEUS_LEXER_H */
