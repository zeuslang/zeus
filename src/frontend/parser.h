#ifndef ZEUS_PARSER_H
#define ZEUS_PARSER_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/target.h"
#include "frontend/ast.h"
#include "frontend/token.h"

#include <stdbool.h>
#include <stdio.h>

typedef bool (*ZeusFastEmitFuncCb)(const ZeusFunc *fn, const ZeusGlobal *local_globals, void *userdata);
typedef bool (*ZeusChunkRefillCb)(ZeusTokenList *tokens, void *userdata);

bool zeus_parse(const ZeusTokenList *tokens, const ZeusTarget *target,
               ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
               ZeusProgram *out_prog);

bool zeus_parse_ex(const ZeusTokenList *tokens, const ZeusTarget *target,
                  ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                  bool safec_mode, ZeusProgram *out_prog);

bool zeus_parse_std(const ZeusTokenList *tokens, const ZeusTarget *target,
                   ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                   bool safec_mode, bool c23_mode, ZeusProgram *out_prog);

/* IDE/LSP parse variant: also records top-level struct/union/enum/typedef & enum const decls */
bool zeus_parse_ide(const ZeusTokenList *tokens, const ZeusTarget *target,
                   ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                   bool safec_mode, bool c23_mode, ZeusProgram *out_prog);

/* Streaming parse for -O0: emits each function body via cb immediately after parsing
 * and resets a small L1-resident body arena between functions.
 * When allow_globals is true, top-level globals/static locals/block-scope externs are
 * supported in streaming mode (local globals are passed to cb and then unlinked). */
bool zeus_parse_streaming(const ZeusTokenList *tokens, const ZeusTarget *target,
                         ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                         ZeusFastEmitFuncCb cb, void *cb_ud, bool allow_globals,
                         bool *out_stream_ok, ZeusProgram *out_prog);

bool zeus_parse_streaming_chunked(ZeusTokenList *tokens, const ZeusTarget *target,
                                 ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                 ZeusFastEmitFuncCb cb, void *cb_ud,
                                 ZeusChunkRefillCb refill_cb, void *refill_ud,
                                 bool allow_globals, bool *out_stream_ok, ZeusProgram *out_prog);

void zeus_ast_dump(const ZeusProgram *prog, FILE *out);

#endif /* ZEUS_PARSER_H */
