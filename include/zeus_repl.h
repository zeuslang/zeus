#ifndef ZEUS_REPL_H
#define ZEUS_REPL_H

#include "zeus.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ZeusRepl ZeusRepl;

typedef enum ZeusReplMode {
    ZEUS_REPL_INTERP = 0,
    ZEUS_REPL_JIT = 1
} ZeusReplMode;

typedef enum ZeusReplTimerMode {
    ZEUS_REPL_TIMER_AUTO = 0, /* Print elapsed time when > 100 ms */
    ZEUS_REPL_TIMER_ON = 1,   /* Always print elapsed time */
    ZEUS_REPL_TIMER_OFF = 2   /* Never print elapsed time */
} ZeusReplTimerMode;

typedef enum ZeusReplIncomplete {
    ZEUS_REPL_COMPLETE = 0,
    ZEUS_REPL_INCOMPLETE_BRACE = 1,
    ZEUS_REPL_INCOMPLETE_PAREN = 2,
    ZEUS_REPL_INCOMPLETE_BRACKET = 3,
    ZEUS_REPL_INCOMPLETE_STRING = 4,
    ZEUS_REPL_INCOMPLETE_COMMENT = 5,
    ZEUS_REPL_INCOMPLETE_CONTINUATION = 6,
    ZEUS_REPL_INCOMPLETE_OPERATOR = 7
} ZeusReplIncomplete;

/* Optional callbacks provided by a host app or terminal TUI.
 * Keeping shell/editor/history hooks as callbacks ensures libzeus_interp.a
 * has zero fork/system/termios dependencies (100% iOS / App Store safe). */
typedef void (*ZeusReplOutputFn)(const char *text, size_t len, void *userdata);
typedef int (*ZeusReplShellFn)(const char *cmd, void *userdata);
typedef char *(*ZeusReplEditFn)(const char *filename, const char *initial_src, void *userdata);
typedef void (*ZeusReplHistoryFn)(int action, size_t count, void *userdata, char **out_text);

enum {
    ZEUS_REPL_HIST_LIST = 0,
    ZEUS_REPL_HIST_CLEAR = 1
};

typedef struct ZeusReplConfig {
    ZeusReplMode mode;
    ZeusOptLevel opt_level;
    bool safec_enabled;
    ZeusSafeCBoundsMode safec_bounds_mode;
    uint32_t sandbox_flags;
    uint64_t step_limit;
    size_t heap_limit;
    size_t stack_limit;
    uint32_t call_depth_limit;
    bool color_enabled;
    bool preload_libc;
    ZeusReplTimerMode timer_mode;

    ZeusReplOutputFn output_cb;
    void *output_ud;
    ZeusReplShellFn shell_cb;
    void *shell_ud;
    ZeusReplEditFn edit_cb;
    void *edit_ud;
    ZeusReplHistoryFn history_cb;
    void *history_ud;
} ZeusReplConfig;

typedef struct ZeusReplResult {
    ZeusStatus status;
    bool has_value;
    char *value_str;
    char *type_str;
    char *stdout_str;
    char *diag_str;
    uint64_t elapsed_us;
    uint64_t steps;
    bool should_quit;
    bool clear_screen;
    bool suppress_timer;
} ZeusReplResult;

typedef struct ZeusReplCompletion {
    char *text;
    char *detail;
} ZeusReplCompletion;

typedef struct ZeusReplCompletions {
    ZeusReplCompletion *items;
    size_t count;
    size_t replace_start;
    size_t replace_end;
} ZeusReplCompletions;

/* Configuration & Lifecycle */
ZeusReplConfig zeus_repl_config_default(void);
ZeusRepl *zeus_repl_new(const ZeusReplConfig *cfg);
void zeus_repl_free(ZeusRepl *r);
void zeus_repl_result_free(ZeusReplResult *res);

/* Input completeness & indentation */
ZeusReplIncomplete zeus_repl_check_complete(const ZeusRepl *r, const char *src, size_t len);
size_t zeus_repl_indent_level(const char *src, size_t len);

/* Evaluation & Session Control */
ZeusStatus zeus_repl_eval(ZeusRepl *r, const char *input, size_t len, ZeusReplResult *out);
ZeusStatus zeus_repl_undo(ZeusRepl *r);
void zeus_repl_reset(ZeusRepl *r);
ZeusStatus zeus_repl_load_file(ZeusRepl *r, const char *path, ZeusReplResult *out);
ZeusStatus zeus_repl_save_file(const ZeusRepl *r, const char *path);

/* Async-signal-safe interruption (e.g. from SIGINT handler) */
void zeus_repl_interrupt(ZeusRepl *r);
void zeus_repl_clear_interrupt(ZeusRepl *r);

/* Host integration */
ZeusStatus zeus_repl_add_include_path(ZeusRepl *r, const char *path);
ZeusStatus zeus_repl_add_virtual_header(ZeusRepl *r, const char *name, const char *src, size_t len);
ZeusStatus zeus_repl_add_host_symbol(ZeusRepl *r, const char *name, void *addr);
ZeusStatus zeus_repl_add_host_fn(ZeusRepl *r, const char *name, ZeusInterpHostFn fn, void *userdata);

/* Live settings */
ZeusReplMode zeus_repl_get_mode(const ZeusRepl *r);
ZeusStatus zeus_repl_set_mode(ZeusRepl *r, ZeusReplMode mode);
bool zeus_repl_get_safec(const ZeusRepl *r);
ZeusSafeCBoundsMode zeus_repl_get_safec_bounds(const ZeusRepl *r);
void zeus_repl_set_safec(ZeusRepl *r, bool enable, ZeusSafeCBoundsMode bounds);
ZeusOptLevel zeus_repl_get_opt_level(const ZeusRepl *r);
void zeus_repl_set_opt_level(ZeusRepl *r, ZeusOptLevel level);
ZeusReplTimerMode zeus_repl_get_timer_mode(const ZeusRepl *r);
void zeus_repl_set_timer_mode(ZeusRepl *r, ZeusReplTimerMode mode);
bool zeus_repl_get_color(const ZeusRepl *r);
void zeus_repl_set_color(ZeusRepl *r, bool enable);

/* Live syntax highlighting & context-aware completion */
char *zeus_repl_highlight(const char *src, size_t len, size_t cursor_pos, bool color_enabled);
void zeus_repl_complete(ZeusRepl *r, const char *line, size_t len, size_t cursor_pos,
                       ZeusReplCompletions *out);
void zeus_repl_completions_free(ZeusReplCompletions *c);

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_REPL_H */
