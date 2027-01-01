#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif !defined(_WIN32)
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#endif

#include "repl/repl_tui.h"
#include "repl/repl_history.h"
#include "core/buf.h"
#include "zeus_repl.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004u
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200u
#endif
#endif

#define T_RESET   "\x1b[0m"
#define T_DIM     "\x1b[2m"
#define T_BOLD    "\x1b[1m"
#define T_RED     "\x1b[31m"
#define T_GREEN   "\x1b[32m"
#define T_YELLOW  "\x1b[33m"
#define T_CYAN    "\x1b[36m"
#define T_MAGENTA "\x1b[35m"

/* Process-level signal bridge strictly inside CLI TUI (never linked into libzeus/libzeus_interp!) */
static ZeusRepl *volatile g_sig_repl = NULL;
static volatile sig_atomic_t g_sigint_seen = 0;
static volatile sig_atomic_t g_sigwinch_seen = 0;

static bool ed_read_byte(unsigned char *out);

#if !defined(_WIN32)
static struct termios g_orig_termios;
static volatile sig_atomic_t g_raw_active = 0;

static void tui_disable_raw(void) {
    if (g_raw_active) {
        static const char bp_off[] = "\x1b[?2004l";
        ssize_t unused = write(STDOUT_FILENO, bp_off, sizeof(bp_off) - 1u);
        (void)unused;
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &g_orig_termios);
        g_raw_active = 0;
    }
}

static bool tui_enable_raw(void) {
    if (g_raw_active != 0) { return true; }
    if (!isatty(STDIN_FILENO)) { return false; }
    if (tcgetattr(STDIN_FILENO, &g_orig_termios) != 0) { return false; }
    struct termios raw = g_orig_termios;
    raw.c_iflag &= (tcflag_t)~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag |= (tcflag_t)(OPOST);
    raw.c_cflag |= (tcflag_t)(CS8);
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | IEXTEN | ISIG);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) { return false; }
    g_raw_active = 1;
    static const char bp_on[] = "\x1b[?2004h";
    ssize_t unused = write(STDOUT_FILENO, bp_on, sizeof(bp_on) - 1u);
    (void)unused;
    return true;
}

static void tui_sigint_handler(int sig) {
    (void)sig;
    g_sigint_seen = 1;
    ZeusRepl *r = g_sig_repl;
    if (r != NULL) { zeus_repl_interrupt(r); }
}

static void tui_sigwinch_handler(int sig) {
    (void)sig;
    g_sigwinch_seen = 1;
}

static void tui_sigterm_handler(int sig) {
    (void)sig;
    tui_disable_raw();
    _exit(130);
}

static size_t tui_term_cols(void) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        return (size_t)ws.ws_col;
    }
    return 80u;
}
#else
static HANDLE g_win_in = INVALID_HANDLE_VALUE;
static HANDLE g_win_out = INVALID_HANDLE_VALUE;
static DWORD g_orig_in_mode = 0;
static DWORD g_orig_out_mode = 0;
static DWORD g_saved_tty_out_mode = 0;
static UINT g_saved_out_cp = 0;
static UINT g_saved_in_cp = 0;
static bool g_win_vt_out_saved = false;
static volatile sig_atomic_t g_raw_active = 0;

static void tui_win_enable_vt_out(void) {
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hout == INVALID_HANDLE_VALUE || hout == NULL) { return; }
    DWORD mode = 0;
    if (!GetConsoleMode(hout, &mode)) { return; }
    if (!g_win_vt_out_saved) {
        g_saved_tty_out_mode = mode;
        g_saved_out_cp = GetConsoleOutputCP();
        g_saved_in_cp = GetConsoleCP();
        g_win_vt_out_saved = true;
    }
    (void)SetConsoleMode(hout, mode | (DWORD)ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    (void)SetConsoleOutputCP(CP_UTF8);
    (void)SetConsoleCP(CP_UTF8);
}

static void tui_win_restore_vt_out(void) {
    if (g_win_vt_out_saved) {
        HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hout != INVALID_HANDLE_VALUE && hout != NULL) {
            (void)SetConsoleMode(hout, g_saved_tty_out_mode);
        }
        if (g_saved_out_cp != 0u) {
            (void)SetConsoleOutputCP(g_saved_out_cp);
            g_saved_out_cp = 0u;
        }
        if (g_saved_in_cp != 0u) {
            (void)SetConsoleCP(g_saved_in_cp);
            g_saved_in_cp = 0u;
        }
        g_win_vt_out_saved = false;
    }
}

static void tui_disable_raw(void) {
    if (g_raw_active) {
        fputs("\x1b[?2004l", stdout);
        (void)fflush(stdout);
        if (g_win_in != INVALID_HANDLE_VALUE && g_win_in != NULL) {
            (void)SetConsoleMode(g_win_in, g_orig_in_mode);
        }
        if (g_win_out != INVALID_HANDLE_VALUE && g_win_out != NULL) {
            (void)SetConsoleMode(g_win_out, g_orig_out_mode);
        }
        g_raw_active = 0;
    }
}

static bool tui_enable_raw(void) {
    if (g_raw_active != 0) { return true; }
    if (_isatty(_fileno(stdin)) == 0) { return false; }
    g_win_in = GetStdHandle(STD_INPUT_HANDLE);
    g_win_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (g_win_in == INVALID_HANDLE_VALUE || g_win_in == NULL) { return false; }
    if (!GetConsoleMode(g_win_in, &g_orig_in_mode)) { return false; }
    bool has_out_mode = (g_win_out != INVALID_HANDLE_VALUE && g_win_out != NULL &&
                         GetConsoleMode(g_win_out, &g_orig_out_mode));
    DWORD raw_in = (g_orig_in_mode & ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT |
                                              ENABLE_PROCESSED_INPUT)) |
                   (DWORD)ENABLE_VIRTUAL_TERMINAL_INPUT;
    if (!SetConsoleMode(g_win_in, raw_in)) { return false; }
    if (has_out_mode) {
        (void)SetConsoleMode(g_win_out, g_orig_out_mode | (DWORD)ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
    g_raw_active = 1;
    fputs("\x1b[?2004h", stdout);
    (void)fflush(stdout);
    return true;
}

static BOOL WINAPI tui_win_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) {
        g_sigint_seen = 1;
        ZeusRepl *r = g_sig_repl;
        if (r != NULL) { zeus_repl_interrupt(r); }
        return TRUE;
    }
    if (ctrl_type == CTRL_CLOSE_EVENT) {
        /* Async-thread-safe restoration: use Win32 console APIs only (never stdio stdout!) */
        if (g_raw_active) {
            if (g_win_out != INVALID_HANDLE_VALUE && g_win_out != NULL) {
                DWORD nw = 0;
                (void)WriteConsoleA(g_win_out, "\x1b[?2004l", 8, &nw, NULL);
                (void)SetConsoleMode(g_win_out, g_orig_out_mode);
            }
            if (g_win_in != INVALID_HANDLE_VALUE && g_win_in != NULL) {
                (void)SetConsoleMode(g_win_in, g_orig_in_mode);
            }
            g_raw_active = 0;
        }
        tui_win_restore_vt_out();
    }
    return FALSE;
}

static size_t tui_term_cols(void) {
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (hout != INVALID_HANDLE_VALUE && hout != NULL &&
        GetConsoleScreenBufferInfo(hout, &csbi)) {
        int cols = (int)(csbi.srWindow.Right - csbi.srWindow.Left + 1);
        if (cols > 0) { return (size_t)cols; }
    }
    return 80u;
}
#endif

bool zeus_repl_stdin_is_tty(void) {
#if !defined(_WIN32)
    return isatty(STDIN_FILENO) != 0;
#else
    if (_isatty(_fileno(stdin)) == 0) { return false; }
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return hin != INVALID_HANDLE_VALUE && hin != NULL && GetConsoleMode(hin, &mode) != 0;
#endif
}

/* ---- Callbacks for :edit, !<cmd>, :history ---- */

typedef struct TuiCtx {
    ZeusReplHistory hist;
    bool is_tty;
    bool color;
} TuiCtx;

static int tui_shell_cb(const char *cmd, void *ud) {
    TuiCtx *tc = (TuiCtx *)ud;
    bool was_raw = (g_raw_active != 0);
    if (tc != NULL && tc->is_tty && was_raw) { tui_disable_raw(); }
    int rc = system(cmd);
    if (tc != NULL && tc->is_tty && was_raw) { (void)tui_enable_raw(); }
    return rc;
}

static char *tui_edit_cb(const char *filename, const char *initial_src, void *ud) {
    TuiCtx *tc = (TuiCtx *)ud;
    char tmp_path[512];
    bool is_tmp = false;
    const char *target_path = filename;

    if (target_path == NULL || target_path[0] == '\0') {
#if !defined(_WIN32)
        (void)snprintf(tmp_path, sizeof(tmp_path), "/tmp/zeus_repl_edit_XXXXXX");
        int fd = mkstemp(tmp_path);
        if (fd < 0) { return NULL; }
        FILE *fp = fdopen(fd, "wb");
        if (fp == NULL) { close(fd); (void)remove(tmp_path); return NULL; }
        if (initial_src != NULL) { fputs(initial_src, fp); fputc('\n', fp); }
        fclose(fp);
        target_path = tmp_path;
        is_tmp = true;
#else
        char tdir[MAX_PATH];
        DWORD n = GetTempPathA((DWORD)sizeof(tdir), tdir);
        if (n == 0u || n >= sizeof(tdir)) { return NULL; }
        if (GetTempFileNameA(tdir, "zeus", 0u, tmp_path) == 0u) { return NULL; }
        FILE *fp = fopen(tmp_path, "wb");
        if (fp == NULL) { (void)remove(tmp_path); return NULL; }
        if (initial_src != NULL) { fputs(initial_src, fp); fputc('\n', fp); }
        fclose(fp);
        target_path = tmp_path;
        is_tmp = true;
#endif
    }

    const char *editor = getenv("VISUAL");
    if (editor == NULL || editor[0] == '\0') { editor = getenv("EDITOR"); }
#if defined(_WIN32)
    if (editor == NULL || editor[0] == '\0') { editor = "notepad.exe"; }
#else
    if (editor == NULL || editor[0] == '\0') { editor = "vi"; }
#endif

    ZeusBuf cmd;
    zeus_buf_init(&cmd);
#if defined(_WIN32)
    (void)zeus_buf_push_str(&cmd, "\"");
    for (const char *p = editor; *p != '\0'; p++) {
        if (*p != '"') { (void)zeus_buf_push_u8(&cmd, (uint8_t)*p); }
    }
    (void)zeus_buf_push_str(&cmd, "\" \"");
    for (const char *p = target_path; *p != '\0'; p++) {
        if (*p != '"') { (void)zeus_buf_push_u8(&cmd, (uint8_t)*p); }
    }
    (void)zeus_buf_push_str(&cmd, "\"");
    (void)zeus_buf_push_u8(&cmd, 0u);

    bool was_raw = (g_raw_active != 0);
    if (tc != NULL && tc->is_tty && was_raw) { tui_disable_raw(); }
    int rc = -1;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (CreateProcessA(NULL, (LPSTR)cmd.data, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        (void)WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD ec = 1;
        if (GetExitCodeProcess(pi.hProcess, &ec)) { rc = (int)ec; }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    if (tc != NULL && tc->is_tty && was_raw) { (void)tui_enable_raw(); }
    zeus_buf_free(&cmd);
#else
    (void)zeus_buf_push_str(&cmd, editor);
    (void)zeus_buf_push_str(&cmd, " '");
    for (const char *p = target_path; *p != '\0'; p++) {
        if (*p == '\'') { (void)zeus_buf_push_str(&cmd, "'\\''"); }
        else { (void)zeus_buf_push_u8(&cmd, (uint8_t)*p); }
    }
    (void)zeus_buf_push_str(&cmd, "'");
    (void)zeus_buf_push_u8(&cmd, 0u);

    bool was_raw = (g_raw_active != 0);
    if (tc != NULL && tc->is_tty && was_raw) { tui_disable_raw(); }
    int rc = system((const char *)cmd.data);
    if (tc != NULL && tc->is_tty && was_raw) { (void)tui_enable_raw(); }
    zeus_buf_free(&cmd);
#endif

    char *result = NULL;
    if (rc == 0) {
        FILE *fp = fopen(target_path, "rb");
        if (fp != NULL) {
            if (fseek(fp, 0, SEEK_END) == 0) {
                long sz = ftell(fp);
                if (sz > 0 && sz < 4L * 1024L * 1024L) {
                    rewind(fp);
                    result = (char *)malloc((size_t)sz + 1u);
                    if (result != NULL) {
                        size_t nr = fread(result, 1u, (size_t)sz, fp);
                        result[nr] = '\0';
                    }
                }
            }
            fclose(fp);
        }
    }
    if (is_tmp) { (void)remove(target_path); }
    return result;
}

static void tui_history_cb(int action, size_t count, void *ud, char **out_text) {
    TuiCtx *tc = (TuiCtx *)ud;
    if (tc == NULL) { return; }
    if (action == ZEUS_REPL_HIST_CLEAR) {
        zeus_repl_history_clear(&tc->hist);
        (void)zeus_repl_history_save(&tc->hist);
    } else if (action == ZEUS_REPL_HIST_LIST && out_text != NULL) {
        *out_text = zeus_repl_history_format(&tc->hist, count);
    }
}

/* ---- Built-In 50-Line Interactive Output Pager ---- */

static void tui_print_paged(const char *text, bool is_tty, bool color) {
    (void)color;
    if (text == NULL || text[0] == '\0') { return; }
    if (!is_tty) {
        fputs(text, stdout);
        (void)fflush(stdout);
        return;
    }

    size_t total_lines = 0u;
    for (const char *p = text; *p != '\0'; p++) {
        if (*p == '\n') { total_lines++; }
    }
    if (total_lines <= 50u) {
        fputs(text, stdout);
        (void)fflush(stdout);
        return;
    }

    bool was_raw = (g_raw_active != 0);
    if (!was_raw) { (void)tui_enable_raw(); }
    const char *p = text;
    size_t lines_left = 48u;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        if (nl != NULL) {
            (void)fwrite(p, 1u, (size_t)(nl - p + 1), stdout);
            p = nl + 1;
        } else {
            fputs(p, stdout);
            break;
        }
        if (lines_left > 0u) { lines_left--; }
        if (lines_left == 0u && *p != '\0') {
            if (color) { fputs(T_DIM, stdout); }
            fputs("-- more (Space: page, Enter: line, q: quit) --", stdout);
            if (color) { fputs(T_RESET, stdout); }
            (void)fflush(stdout);
            unsigned char ch = 0u;
            bool got_ch = ed_read_byte(&ch);
            fputs("\r\x1b[2K", stdout);
            (void)fflush(stdout);
            if (!got_ch || ch == 'q' || ch == 'Q' || ch == 3u) { break; }
            lines_left = (ch == '\r' || ch == '\n') ? 1u : 48u;
        }
    }
    if (!was_raw) { tui_disable_raw(); }
    (void)fflush(stdout);
}

/* ---- Result Printer ---- */

static void tui_print_result(const ZeusRepl *r, const ZeusReplResult *res, bool is_tty) {
    bool col = zeus_repl_get_color(r);
    if (res->clear_screen && is_tty) {
        fputs("\x1b[2J\x1b[H", stdout);
        (void)fflush(stdout);
    }
    if (res->stdout_str != NULL && res->stdout_str[0] != '\0') {
        tui_print_paged(res->stdout_str, is_tty, col);
    }
    if (res->has_value && res->value_str != NULL) {
        if (is_tty) {
            if (col) { fputs(T_DIM, stdout); }
            fputs("=> ", stdout);
            if (col) { fputs(T_RESET, stdout); }
            fputs(res->value_str, stdout);
            if (res->type_str != NULL && res->type_str[0] != '\0') {
                if (col) { fputs(T_DIM, stdout); }
                fprintf(stdout, " : %s", res->type_str);
                if (col) { fputs(T_RESET, stdout); }
            }
            fputc('\n', stdout);
        } else {
            fputs(res->value_str, stdout);
            fputc('\n', stdout);
        }
        (void)fflush(stdout);
    }
    if (res->diag_str != NULL && res->diag_str[0] != '\0') {
        fputs(res->diag_str, is_tty ? stdout : stderr);
        (void)fflush(is_tty ? stdout : stderr);
    }
    ZeusReplTimerMode tm = zeus_repl_get_timer_mode(r);
    bool show_t = !res->suppress_timer &&
                  (tm == ZEUS_REPL_TIMER_ON ||
                   (tm == ZEUS_REPL_TIMER_AUTO && res->elapsed_us >= 100000ULL));
    if (show_t && is_tty) {
        if (col) { fputs(T_DIM, stdout); }
        if (res->elapsed_us < 1000u) {
            fprintf(stdout, "(%llu us)\n", (unsigned long long)res->elapsed_us);
        } else if (res->elapsed_us < 1000000u) {
            fprintf(stdout, "(%.1f ms)\n", (double)res->elapsed_us / 1000.0);
        } else {
            fprintf(stdout, "(%.2f s)\n", (double)res->elapsed_us / 1000000.0);
        }
        if (col) { fputs(T_RESET, stdout); }
        (void)fflush(stdout);
    }
}

/* ---- Raw-Mode Interactive Line Editor (Zero External Dependencies) ---- */

static size_t utf8_display_width(const char *s, size_t n) {
    size_t w = 0u;
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c & 0xc0u) != 0x80u) { w++; }
    }
    return w;
}

static size_t utf8_prev_char(const char *s, size_t pos) {
    if (pos == 0u) { return 0u; }
    pos--;
    while (pos > 0u && (((unsigned char)s[pos]) & 0xc0u) == 0x80u) { pos--; }
    return pos;
}

static size_t utf8_next_char(const char *s, size_t len, size_t pos) {
    if (pos >= len) { return len; }
    pos++;
    while (pos < len && (((unsigned char)s[pos]) & 0xc0u) == 0x80u) { pos++; }
    return pos;
}

static void build_prompt(const ZeusRepl *r, bool continuation, bool color,
                         char *out_vis, size_t vis_cap, size_t *out_plain_len) {
    if (continuation) {
        *out_plain_len = 4u;
        if (color) { (void)snprintf(out_vis, vis_cap, T_DIM "... " T_RESET); }
        else { (void)snprintf(out_vis, vis_cap, "... "); }
        return;
    }
    bool jit = (zeus_repl_get_mode(r) == ZEUS_REPL_JIT);
    bool sc = zeus_repl_get_safec(r);
    const char *badge = jit ? (sc ? "jit+safe" : "jit") : (sc ? "safe" : "interp");
    const char *bcol = jit ? (sc ? T_MAGENTA : T_YELLOW) : (sc ? T_GREEN : T_CYAN);
    *out_plain_len = 8u + strlen(badge); /* "zeus[" (5) + badge + "]> " (3) */
    if (color) {
        (void)snprintf(out_vis, vis_cap, T_BOLD "zeus" T_RESET "%s[%s]" T_RESET "> ", bcol, badge);
    } else {
        (void)snprintf(out_vis, vis_cap, "zeus[%s]> ", badge);
    }
}

typedef struct EditorBuf {
    char *data;
    size_t len;
    size_t cap;
    size_t cursor;
    char *kill_ring;
} EditorBuf;

static void ed_init(EditorBuf *e) {
    memset(e, 0, sizeof(*e));
    e->cap = 128u;
    e->data = (char *)calloc(1u, e->cap);
}

static void ed_free(EditorBuf *e) {
    free(e->data);
    free(e->kill_ring);
    memset(e, 0, sizeof(*e));
}

static bool ed_reserve(EditorBuf *e, size_t need) {
    if (need >= SIZE_MAX - 1u) { return false; }
    if (need + 1u <= e->cap) { return e->data != NULL; }
    size_t nc = e->cap == 0u ? 128u : e->cap;
    while (nc < need + 1u) {
        if (nc > SIZE_MAX / 2u) { nc = need + 1u; break; }
        nc *= 2u;
    }
    char *nd = (char *)realloc(e->data, nc);
    if (nd == NULL) { return false; }
    e->data = nd;
    e->cap = nc;
    return true;
}

static void ed_clear(EditorBuf *e) {
    e->len = 0u;
    e->cursor = 0u;
    if (e->data != NULL) { e->data[0] = '\0'; }
}

static void ed_set(EditorBuf *e, const char *s) {
    size_t n = s != NULL ? strlen(s) : 0u;
    if (!ed_reserve(e, n)) { return; }
    if (n > 0u) { memcpy(e->data, s, n); }
    e->data[n] = '\0';
    e->len = n;
    e->cursor = n;
}

static void ed_insert(EditorBuf *e, const char *s, size_t n) {
    if (n == 0u || n > SIZE_MAX - e->len) { return; }
    if (!ed_reserve(e, e->len + n)) { return; }
    memmove(e->data + e->cursor + n, e->data + e->cursor, e->len - e->cursor + 1u);
    memcpy(e->data + e->cursor, s, n);
    e->len += n;
    e->cursor += n;
}

static void ed_delete_range(EditorBuf *e, size_t a, size_t b, bool save_kill) {
    if (a >= b || b > e->len) { return; }
    size_t n = b - a;
    if (save_kill) {
        free(e->kill_ring);
        e->kill_ring = (char *)malloc(n + 1u);
        if (e->kill_ring != NULL) {
            memcpy(e->kill_ring, e->data + a, n);
            e->kill_ring[n] = '\0';
        }
    }
    memmove(e->data + a, e->data + b, e->len - b + 1u);
    e->len -= n;
    e->cursor = a;
}

static void ed_redraw_line(const ZeusRepl *r, const ZeusReplHistory *hist,
                           const EditorBuf *e, bool continuation, bool color) {
    char prompt[128];
    size_t plen = 0u;
    build_prompt(r, continuation, color, prompt, sizeof(prompt), &plen);

    /* Render only the active line (last line after '\n' in single-line redraw) */
    size_t lstart = e->len;
    while (lstart > 0u && e->data[lstart - 1u] != '\n') { lstart--; }
    const char *line = e->data + lstart;
    size_t llen = e->len - lstart;
    size_t lcur = (e->cursor >= lstart) ? (e->cursor - lstart) : 0u;

    const char *ghost = NULL;
    if (!continuation && lstart == 0u && lcur == llen && llen > 0u) {
        ghost = zeus_repl_history_ghost(hist, line, llen);
    }

    size_t cols = tui_term_cols();
    size_t line_w = utf8_display_width(line, llen);
    char *hl = zeus_repl_highlight(line, llen, lcur, color);
    fputs("\r\x1b[2K", stdout);
    fputs(prompt, stdout);
    fputs(hl != NULL ? hl : line, stdout);
    free(hl);
    if (ghost != NULL && ghost[0] != '\0' && cols > plen + line_w + 1u) {
        size_t max_ghost = cols - (plen + line_w) - 1u;
        size_t glen = strlen(ghost);
        if (glen > max_ghost) { glen = max_ghost; }
        if (glen > 0u) {
            if (color) { fputs(T_DIM, stdout); }
            (void)fwrite(ghost, 1u, glen, stdout);
            if (color) { fputs(T_RESET, stdout); }
        }
    }

    size_t target_col = plen + utf8_display_width(line, lcur);
    fprintf(stdout, "\r\x1b[%zuG", target_col + 1u);
    (void)fflush(stdout);
}

static void ed_print_completions(const ZeusReplCompletions *c, bool color) {
    fputc('\n', stdout);
    size_t cols = tui_term_cols();
    size_t maxw = 8u;
    for (size_t i = 0u; i < c->count; i++) {
        size_t w = strlen(c->items[i].text);
        if (c->items[i].detail != NULL && c->items[i].detail[0] != '\0') {
            w += 3u + strlen(c->items[i].detail);
        }
        if (w > maxw) { maxw = w; }
    }
    size_t col_w = maxw + 2u;
    if (col_w > cols) { col_w = cols; }
    size_t per_row = cols / col_w;
    if (per_row == 0u) { per_row = 1u; }

    size_t show = c->count > 40u ? 40u : c->count;
    for (size_t i = 0u; i < show; i++) {
        size_t printed = strlen(c->items[i].text);
        fputs(c->items[i].text, stdout);
        if (c->items[i].detail != NULL && c->items[i].detail[0] != '\0') {
            if (color) { fputs(T_DIM, stdout); }
            fprintf(stdout, " (%s)", c->items[i].detail);
            if (color) { fputs(T_RESET, stdout); }
            printed += 3u + strlen(c->items[i].detail);
        }
        if ((i + 1u) % per_row == 0u || i + 1u == show) {
            fputc('\n', stdout);
        } else {
            for (size_t sp = printed; sp < col_w; sp++) { fputc(' ', stdout); }
        }
    }
    if (c->count > show) {
        if (color) { fputs(T_DIM, stdout); }
        fprintf(stdout, "... (%zu more)\n", c->count - show);
        if (color) { fputs(T_RESET, stdout); }
    }
}

static bool ed_read_byte(unsigned char *out) {
#if !defined(_WIN32)
    for (;;) {
        ssize_t n = read(STDIN_FILENO, out, 1u);
        if (n == 1) { return true; }
        if (n < 0 && errno == EINTR) {
            if (g_sigwinch_seen) { g_sigwinch_seen = 0; }
            continue;
        }
        return false;
    }
#else
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    if (hin == INVALID_HANDLE_VALUE || hin == NULL) { return false; }
    for (;;) {
        DWORD nread = 0;
        if (!ReadFile(hin, out, 1u, &nread, NULL)) {
            if (GetLastError() == ERROR_OPERATION_ABORTED) { continue; }
            return false;
        }
        if (nread == 1u) { return true; }
        if (g_sigwinch_seen) { g_sigwinch_seen = 0; continue; }
        return false;
    }
#endif
}

static bool ed_reverse_search(ZeusReplHistory *hist, EditorBuf *e, bool color) {
    char query[128];
    size_t qlen = 0u;
    query[0] = '\0';
    size_t match_idx = hist->count > 0u ? (hist->count - 1u) : (size_t)-1;
    char *saved = (char *)malloc(e->len + 1u);
    if (saved != NULL) { memcpy(saved, e->data, e->len + 1u); }

    for (;;) {
        const char *matched = (match_idx != (size_t)-1 && match_idx < hist->count)
                                  ? hist->entries[match_idx]
                                  : "";
        fputs("\r\x1b[2K", stdout);
        if (color) { fputs(T_CYAN, stdout); }
        fprintf(stdout, "(reverse-i-search)'%s': ", query);
        if (color) { fputs(T_RESET, stdout); }
        if (qlen > 0u && matched[0] != '\0') {
            const char *hit = strstr(matched, query);
            if (hit != NULL) {
                (void)fwrite(matched, 1u, (size_t)(hit - matched), stdout);
                if (color) { fputs(T_BOLD T_YELLOW, stdout); }
                (void)fwrite(hit, 1u, qlen, stdout);
                if (color) { fputs(T_RESET, stdout); }
                fputs(hit + qlen, stdout);
            } else {
                fputs(matched, stdout);
            }
        } else {
            fputs(matched, stdout);
        }
        (void)fflush(stdout);

        unsigned char ch = 0u;
        if (!ed_read_byte(&ch)) { free(saved); return false; }
        if (ch == '\r' || ch == '\n') {
            if (match_idx != (size_t)-1 && match_idx < hist->count) {
                ed_set(e, hist->entries[match_idx]);
            }
            free(saved);
            return true;
        }
        if (ch == 7u || ch == 27u || ch == 3u) { /* Ctrl+G / Esc / Ctrl+C cancels */
            if (saved != NULL) { ed_set(e, saved); }
            free(saved);
            return true;
        }
        if (ch == 18u) { /* Ctrl+R: cycle older */
            if (match_idx != (size_t)-1 && match_idx > 0u) {
                size_t nxt = zeus_repl_history_reverse_search(hist, match_idx - 1u, query);
                if (nxt != (size_t)-1) { match_idx = nxt; }
            }
            continue;
        }
        if (ch == 127u || ch == 8u) {
            if (qlen > 0u) {
                query[--qlen] = '\0';
                match_idx = zeus_repl_history_reverse_search(
                    hist, hist->count > 0u ? (hist->count - 1u) : 0u, query);
            }
            continue;
        }
        if (ch >= 32u && ch < 127u && qlen + 1u < sizeof(query)) {
            query[qlen++] = (char)ch;
            query[qlen] = '\0';
            match_idx = zeus_repl_history_reverse_search(
                hist, hist->count > 0u ? (hist->count - 1u) : 0u, query);
        }
    }
}

/* Read one complete (possibly multi-line) REPL input in raw mode.
 * Returns false on EOF (Ctrl+D on empty line) or double empty Ctrl+C. */
static bool ed_read_input(ZeusRepl *r, ZeusReplHistory *hist, EditorBuf *e, bool color) {
    ed_clear(e);
    size_t hist_pos = hist->count;
    char *hist_prefix = NULL;
    size_t hist_prefix_len = 0u;
    bool in_paste = false;
    int empty_ctrl_c = 0;

    bool continuation = false;
    ed_redraw_line(r, hist, e, continuation, color);

    for (;;) {
        unsigned char ch = 0u;
        if (!ed_read_byte(&ch)) {
            free(hist_prefix);
            return false;
        }

        /* Inside bracketed paste: collect verbatim until \x1b[201~ */
        if (in_paste) {
            if (ch == 27u) {
                unsigned char seq[5];
                size_t si = 0u;
                while (si < 5u && ed_read_byte(&seq[si])) {
                    si++;
                    if (si == 1u && seq[0] != '[') { break; }
                    if (si == 5u && memcmp(seq, "[201~", 5u) == 0) {
                        in_paste = false;
                        continuation = (strchr(e->data, '\n') != NULL);
                        ed_redraw_line(r, hist, e, continuation, color);
                        break;
                    }
                }
                continue;
            }
            if (ch == '\r' || ch == '\n') {
                char nl = '\n';
                ed_insert(e, &nl, 1u);
                fputc('\n', stdout);
                continuation = true;
                ed_redraw_line(r, hist, e, continuation, color);
            } else if (ch != 0u) {
                char bc = (char)ch;
                ed_insert(e, &bc, 1u);
            }
            continue;
        }

        if (ch != 3u) { empty_ctrl_c = 0; }

        /* Enter / Return */
        if (ch == '\r' || ch == '\n') {
            fputc('\n', stdout);
            (void)fflush(stdout);
            ZeusReplIncomplete inc = zeus_repl_check_complete(r, e->data, e->len);
            if (inc != ZEUS_REPL_COMPLETE) {
                char nl = '\n';
                ed_insert(e, &nl, 1u);
                size_t ind = zeus_repl_indent_level(e->data, e->len);
                for (size_t k = 0u; k < ind; k++) { ed_insert(e, "    ", 4u); }
                continuation = true;
                ed_redraw_line(r, hist, e, continuation, color);
                continue;
            }
            free(hist_prefix);
            return true;
        }

        /* Ctrl+C */
        if (ch == 3u) {
            if (e->len > 0u) {
                fputs("^C\n", stdout);
                ed_clear(e);
                continuation = false;
                hist_pos = hist->count;
                free(hist_prefix);
                hist_prefix = NULL;
                hist_prefix_len = 0u;
                ed_redraw_line(r, hist, e, continuation, color);
                continue;
            }
            empty_ctrl_c++;
            if (empty_ctrl_c >= 2) {
                fputs("\n", stdout);
                free(hist_prefix);
                return false;
            }
            fputs("^C\n", stdout);
            if (color) { fputs(T_DIM, stdout); }
            fputs("(press Ctrl+C again, Ctrl+D, or :q to quit)\n", stdout);
            if (color) { fputs(T_RESET, stdout); }
            ed_redraw_line(r, hist, e, false, color);
            continue;
        }

        /* Ctrl+D: EOF on empty line, Delete char otherwise */
        if (ch == 4u) {
            if (e->len == 0u) {
                fputc('\n', stdout);
                free(hist_prefix);
                return false;
            }
            if (e->cursor < e->len) {
                size_t nxt = utf8_next_char(e->data, e->len, e->cursor);
                ed_delete_range(e, e->cursor, nxt, false);
                ed_redraw_line(r, hist, e, continuation, color);
            }
            continue;
        }

        /* Ctrl+A (Home) */
        if (ch == 1u) {
            size_t ls = e->cursor;
            while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
            e->cursor = ls;
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Ctrl+E (End or accept ghost) */
        if (ch == 5u) {
            if (!continuation && e->cursor == e->len && e->len > 0u) {
                const char *g = zeus_repl_history_ghost(hist, e->data, e->len);
                if (g != NULL && g[0] != '\0') {
                    ed_insert(e, g, strlen(g));
                    ed_redraw_line(r, hist, e, continuation, color);
                    continue;
                }
            }
            e->cursor = e->len;
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Ctrl+K (kill to EOL) */
        if (ch == 11u) {
            ed_delete_range(e, e->cursor, e->len, true);
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Ctrl+U (kill to BOL) */
        if (ch == 21u) {
            size_t ls = e->cursor;
            while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
            ed_delete_range(e, ls, e->cursor, true);
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Ctrl+W (kill previous word) */
        if (ch == 23u) {
            size_t ls = e->cursor;
            while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
            size_t p = e->cursor;
            while (p > ls && isspace((unsigned char)e->data[p - 1u])) { p--; }
            while (p > ls && !isspace((unsigned char)e->data[p - 1u])) { p--; }
            ed_delete_range(e, p, e->cursor, true);
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Ctrl+Y (yank kill-ring) */
        if (ch == 25u) {
            if (e->kill_ring != NULL) {
                ed_insert(e, e->kill_ring, strlen(e->kill_ring));
                ed_redraw_line(r, hist, e, continuation, color);
            }
            continue;
        }

        /* Ctrl+L (clear screen) */
        if (ch == 12u) {
            fputs("\x1b[2J\x1b[H", stdout);
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Ctrl+R (reverse incremental search) */
        if (ch == 18u) {
            if (!ed_reverse_search(hist, e, color)) {
                free(hist_prefix);
                return false;
            }
            continuation = (strchr(e->data, '\n') != NULL);
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Tab (context-aware completion) */
        if (ch == '\t') {
            ZeusReplCompletions comp;
            zeus_repl_complete(r, e->data, e->len, e->cursor, &comp);
            if (comp.count == 1u) {
                ed_delete_range(e, comp.replace_start, comp.replace_end, false);
                ed_insert(e, comp.items[0].text, strlen(comp.items[0].text));
            } else if (comp.count > 1u) {
                /* Compute longest common prefix */
                size_t lcp = strlen(comp.items[0].text);
                for (size_t i = 1u; i < comp.count; i++) {
                    size_t k = 0u;
                    while (k < lcp && comp.items[i].text[k] == comp.items[0].text[k]) { k++; }
                    lcp = k;
                }
                size_t cur_w = comp.replace_end - comp.replace_start;
                if (lcp > cur_w) {
                    ed_delete_range(e, comp.replace_start, comp.replace_end, false);
                    ed_insert(e, comp.items[0].text, lcp);
                } else {
                    ed_print_completions(&comp, color);
                }
            }
            zeus_repl_completions_free(&comp);
            ed_redraw_line(r, hist, e, continuation, color);
            continue;
        }

        /* Backspace */
        if (ch == 127u || ch == 8u) {
            size_t ls = e->cursor;
            while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
            if (e->cursor > ls) {
                size_t prev = utf8_prev_char(e->data, e->cursor);
                ed_delete_range(e, prev, e->cursor, false);
                ed_redraw_line(r, hist, e, continuation, color);
            }
            continue;
        }

        /* Escape sequences (Arrows, Home/End, Delete, Alt+B/F/P/N, Bracketed Paste) */
        if (ch == 27u) {
            unsigned char b1 = 0u;
            if (!ed_read_byte(&b1)) { continue; }
            if (b1 == 'b' || b1 == 'B') { /* Alt+B: word left */
                size_t ls = e->cursor;
                while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
                size_t p = e->cursor;
                while (p > ls && !isalnum((unsigned char)e->data[p - 1u])) { p--; }
                while (p > ls && isalnum((unsigned char)e->data[p - 1u])) { p--; }
                e->cursor = p;
                ed_redraw_line(r, hist, e, continuation, color);
                continue;
            }
            if (b1 == 'f' || b1 == 'F') { /* Alt+F: word right OR accept next ghost word */
                if (!continuation && e->cursor == e->len && e->len > 0u) {
                    const char *g = zeus_repl_history_ghost(hist, e->data, e->len);
                    if (g != NULL && g[0] != '\0') {
                        size_t k = 0u;
                        while (g[k] != '\0' && isspace((unsigned char)g[k])) { k++; }
                        while (g[k] != '\0' && !isspace((unsigned char)g[k])) { k++; }
                        ed_insert(e, g, k);
                        ed_redraw_line(r, hist, e, continuation, color);
                        continue;
                    }
                }
                size_t p = e->cursor;
                while (p < e->len && !isalnum((unsigned char)e->data[p])) { p++; }
                while (p < e->len && isalnum((unsigned char)e->data[p])) { p++; }
                e->cursor = p;
                ed_redraw_line(r, hist, e, continuation, color);
                continue;
            }
            if (b1 == 'p' || b1 == 'P' || b1 == 'n' || b1 == 'N') {
                /* Alt+P / Alt+N prefix history navigation */
                bool up = (b1 == 'p' || b1 == 'P');
                if (hist_prefix == NULL) {
                    hist_prefix = (char *)malloc(e->len + 1u);
                    if (hist_prefix != NULL) {
                        memcpy(hist_prefix, e->data, e->len + 1u);
                        hist_prefix_len = e->len;
                    } else {
                        hist_prefix_len = 0u;
                    }
                }
                size_t idx = up ? zeus_repl_history_prefix_prev(hist, hist_pos, hist_prefix, hist_prefix_len)
                                : zeus_repl_history_prefix_next(hist, hist_pos, hist_prefix, hist_prefix_len);
                if (idx != (size_t)-1) {
                    hist_pos = idx;
                    ed_set(e, hist->entries[idx]);
                } else if (!up) {
                    hist_pos = hist->count;
                    ed_set(e, hist_prefix != NULL ? hist_prefix : "");
                }
                ed_redraw_line(r, hist, e, continuation, color);
                continue;
            }
            if (b1 == '[') {
                unsigned char b2 = 0u;
                if (!ed_read_byte(&b2)) { continue; }
                if (b2 == 'A' || b2 == 'B') { /* Up / Down history */
                    bool up = (b2 == 'A');
                    if (hist_pos == hist->count && hist_prefix == NULL) {
                        hist_prefix = (char *)malloc(e->len + 1u);
                        if (hist_prefix != NULL) {
                            memcpy(hist_prefix, e->data, e->len + 1u);
                            hist_prefix_len = e->len;
                        } else {
                            hist_prefix_len = 0u;
                        }
                    }
                    size_t idx = up ? zeus_repl_history_prefix_prev(hist, hist_pos, hist_prefix, hist_prefix_len)
                                    : zeus_repl_history_prefix_next(hist, hist_pos, hist_prefix, hist_prefix_len);
                    if (idx != (size_t)-1) {
                        hist_pos = idx;
                        ed_set(e, hist->entries[idx]);
                        continuation = (strchr(e->data, '\n') != NULL);
                    } else if (!up) {
                        hist_pos = hist->count;
                        ed_set(e, hist_prefix != NULL ? hist_prefix : "");
                        continuation = false;
                    }
                    ed_redraw_line(r, hist, e, continuation, color);
                    continue;
                }
                if (b2 == 'C') { /* Right arrow: move right OR accept ghost at EOL */
                    if (!continuation && e->cursor == e->len && e->len > 0u) {
                        const char *g = zeus_repl_history_ghost(hist, e->data, e->len);
                        if (g != NULL && g[0] != '\0') {
                            ed_insert(e, g, strlen(g));
                            ed_redraw_line(r, hist, e, continuation, color);
                            continue;
                        }
                    }
                    if (e->cursor < e->len) {
                        e->cursor = utf8_next_char(e->data, e->len, e->cursor);
                    }
                    ed_redraw_line(r, hist, e, continuation, color);
                    continue;
                }
                if (b2 == 'D') { /* Left arrow */
                    size_t ls = e->cursor;
                    while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
                    if (e->cursor > ls) {
                        e->cursor = utf8_prev_char(e->data, e->cursor);
                    }
                    ed_redraw_line(r, hist, e, continuation, color);
                    continue;
                }
                if (b2 == 'H') { /* Home */
                    size_t ls = e->cursor;
                    while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
                    e->cursor = ls;
                    ed_redraw_line(r, hist, e, continuation, color);
                    continue;
                }
                if (b2 == 'F') { /* End */
                    e->cursor = e->len;
                    ed_redraw_line(r, hist, e, continuation, color);
                    continue;
                }
                if (b2 >= '0' && b2 <= '9') {
                    unsigned char tail[8];
                    size_t ti = 0u;
                    tail[ti++] = b2;
                    while (ti < sizeof(tail) - 1u) {
                        unsigned char bx = 0u;
                        if (!ed_read_byte(&bx)) { break; }
                        tail[ti++] = bx;
                        if (bx == '~' || (bx >= 'A' && bx <= 'Z')) { break; }
                    }
                    if (ti == 2u && tail[0] == '3' && tail[1] == '~') { /* Delete */
                        if (e->cursor < e->len) {
                            size_t nxt = utf8_next_char(e->data, e->len, e->cursor);
                            ed_delete_range(e, e->cursor, nxt, false);
                            ed_redraw_line(r, hist, e, continuation, color);
                        }
                    } else if (ti == 4u && memcmp(tail, "200~", 4u) == 0) {
                        in_paste = true;
                    } else if (ti >= 4u && tail[ti - 1u] == 'D') { /* Ctrl+Left */
                        size_t ls = e->cursor;
                        while (ls > 0u && e->data[ls - 1u] != '\n') { ls--; }
                        size_t p = e->cursor;
                        while (p > ls && !isalnum((unsigned char)e->data[p - 1u])) { p--; }
                        while (p > ls && isalnum((unsigned char)e->data[p - 1u])) { p--; }
                        e->cursor = p;
                        ed_redraw_line(r, hist, e, continuation, color);
                    } else if (ti >= 4u && tail[ti - 1u] == 'C') { /* Ctrl+Right */
                        size_t p = e->cursor;
                        while (p < e->len && !isalnum((unsigned char)e->data[p])) { p++; }
                        while (p < e->len && isalnum((unsigned char)e->data[p])) { p++; }
                        e->cursor = p;
                        ed_redraw_line(r, hist, e, continuation, color);
                    }
                }
            }
            continue;
        }

        /* Printable ASCII or UTF-8 bytes */
        if (ch >= 32u) {
            char bc = (char)ch;
            ed_insert(e, &bc, 1u);
            free(hist_prefix);
            hist_prefix = NULL;
            hist_prefix_len = 0u;
            hist_pos = hist->count;
            ed_redraw_line(r, hist, e, continuation, color);
        }
    }
}

/* ---- Startup RC File Loader ---- */

static void load_startup_rc(ZeusRepl *r) {
    char path[1024];
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg != NULL && xdg[0] != '\0') {
        (void)snprintf(path, sizeof(path), "%s/zeus/init.c", xdg);
        FILE *fp = fopen(path, "rb");
        if (fp != NULL) {
            fclose(fp);
            ZeusReplResult res;
            memset(&res, 0, sizeof(res));
            (void)zeus_repl_load_file(r, path, &res);
            zeus_repl_result_free(&res);
            return;
        }
    }
    const char *home = getenv("HOME");
#if defined(_WIN32)
    if (home == NULL || home[0] == '\0') { home = getenv("USERPROFILE"); }
    if (home != NULL && home[0] != '\0') {
        (void)snprintf(path, sizeof(path), "%s\\.zeusrc.c", home);
        FILE *fp = fopen(path, "rb");
        if (fp != NULL) {
            fclose(fp);
            ZeusReplResult res;
            memset(&res, 0, sizeof(res));
            (void)zeus_repl_load_file(r, path, &res);
            zeus_repl_result_free(&res);
        }
    }
#else
    if (home != NULL && home[0] != '\0') {
        (void)snprintf(path, sizeof(path), "%s/.zeusrc.c", home);
        FILE *fp = fopen(path, "rb");
        if (fp != NULL) {
            fclose(fp);
            ZeusReplResult res;
            memset(&res, 0, sizeof(res));
            (void)zeus_repl_load_file(r, path, &res);
            zeus_repl_result_free(&res);
        }
    }
#endif
}

/* ---- Main CLI Entrypoint (`zeus repl [flags]` or bare `zeus` on a TTY) ---- */

static void print_repl_usage(FILE *out) {
    fprintf(out,
            "Usage: zeus repl [options]\n\n"
            "Options:\n"
            "  --interp               Start in Safe C bytecode interpreter mode (default)\n"
            "  --jit                  Start in native W^X JIT mode\n"
            "  -fsafe-c               Enable Safe C checking\n"
            "  -fsafe-c-bounds=MODE   Set Safe C bounds mode (runtime|proven)\n"
            "  -O0, -O1, -O2          Set optimization level (default: -O2)\n"
            "  -I <dir>               Add include search directory\n"
            "  -e <expr>              Evaluate expression/command and exit (repeatable)\n"
            "  --no-init              Skip loading ~/.zeusrc.c / $XDG_CONFIG_HOME/zeus/init.c\n"
            "  --no-color             Disable ANSI color output\n"
            "  --history <path>       Use custom history file path\n"
            "  -h, --help             Show this help\n");
}

int zeus_repl_tui_main(int argc, char **argv) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    bool is_tty = zeus_repl_stdin_is_tty();
    const char *no_color_env = getenv("NO_COLOR");
    bool no_color = (no_color_env != NULL && no_color_env[0] != '\0');
    bool force_color = false;
    bool no_init = false;
    const char *hist_path = NULL;
    const char *inc_paths[64];
    size_t inc_count = 0u;
    const char *eval_exprs[64];
    size_t eval_count = 0u;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_repl_usage(stdout);
            return 0;
        }
        if (strcmp(a, "--jit") == 0) { cfg.mode = ZEUS_REPL_JIT; continue; }
        if (strcmp(a, "--interp") == 0) { cfg.mode = ZEUS_REPL_INTERP; continue; }
        if (strcmp(a, "-fsafe-c") == 0) { cfg.safec_enabled = true; continue; }
        if (strcmp(a, "-fsafe-c-bounds=proven") == 0) {
            cfg.safec_enabled = true;
            cfg.safec_bounds_mode = ZEUS_SAFEC_BOUNDS_PROVEN;
            continue;
        }
        if (strcmp(a, "-fsafe-c-bounds=runtime") == 0) {
            cfg.safec_enabled = true;
            cfg.safec_bounds_mode = ZEUS_SAFEC_BOUNDS_RUNTIME;
            continue;
        }
        if (strcmp(a, "-O0") == 0) { cfg.opt_level = ZEUS_OPT_O0; continue; }
        if (strcmp(a, "-O1") == 0) { cfg.opt_level = ZEUS_OPT_O1; continue; }
        if (strcmp(a, "-O2") == 0) { cfg.opt_level = ZEUS_OPT_O2; continue; }
        if (strcmp(a, "--no-init") == 0) { no_init = true; continue; }
        if (strcmp(a, "--no-color") == 0) { no_color = true; continue; }
        if (strcmp(a, "--color") == 0) { force_color = true; no_color = false; continue; }
        if (strcmp(a, "--history") == 0 && i + 1 < argc) { hist_path = argv[++i]; continue; }
        if (strcmp(a, "-I") == 0 && i + 1 < argc) {
            if (inc_count < 64u) { inc_paths[inc_count++] = argv[++i]; }
            continue;
        }
        if (strncmp(a, "-I", 2u) == 0 && a[2] != '\0') {
            if (inc_count < 64u) { inc_paths[inc_count++] = a + 2; }
            continue;
        }
        if (strcmp(a, "-e") == 0 && i + 1 < argc) {
            if (eval_count < 64u) { eval_exprs[eval_count++] = argv[++i]; }
            continue;
        }
        fprintf(stderr, "zeus repl: unknown option '%s'\n", a);
        return 1;
    }

    bool color = force_color || (is_tty && !no_color && eval_count == 0u);
    cfg.color_enabled = color;

    TuiCtx tc;
    memset(&tc, 0, sizeof(tc));
    tc.is_tty = is_tty && (eval_count == 0u);
    tc.color = color;
    zeus_repl_history_init(&tc.hist, hist_path);
    if (tc.is_tty) { (void)zeus_repl_history_load(&tc.hist); }

    cfg.shell_cb = tui_shell_cb;
    cfg.shell_ud = &tc;
    cfg.edit_cb = tui_edit_cb;
    cfg.edit_ud = &tc;
    cfg.history_cb = tui_history_cb;
    cfg.history_ud = &tc;

    ZeusRepl *r = zeus_repl_new(&cfg);
    if (r == NULL) {
        zeus_repl_history_free(&tc.hist);
        return 1;
    }
    for (size_t i = 0u; i < inc_count; i++) {
        (void)zeus_repl_add_include_path(r, inc_paths[i]);
    }
    if (!no_init) { load_startup_rc(r); }

    /* One-shot `-e <expr>` mode */
    if (eval_count > 0u) {
        int rc = 0;
        for (size_t i = 0u; i < eval_count; i++) {
            ZeusReplResult res;
            memset(&res, 0, sizeof(res));
            ZeusStatus st = zeus_repl_eval(r, eval_exprs[i], strlen(eval_exprs[i]), &res);
            tui_print_result(r, &res, false);
            zeus_repl_result_free(&res);
            if (st != ZEUS_OK) { rc = 1; break; }
        }
        zeus_repl_free(r);
        zeus_repl_history_free(&tc.hist);
        return rc;
    }

    /* Non-TTY piped mode */
    if (!is_tty) {
        ZeusBuf acc;
        zeus_buf_init(&acc);
        char line[4096];
        int rc = 0;
        while (fgets(line, (int)sizeof(line), stdin) != NULL) {
            (void)zeus_buf_push_str(&acc, line);
            if (zeus_repl_check_complete(r, (const char *)acc.data, acc.len) == ZEUS_REPL_COMPLETE) {
                ZeusReplResult res;
                memset(&res, 0, sizeof(res));
                ZeusStatus st = zeus_repl_eval(r, (const char *)acc.data, acc.len, &res);
                tui_print_result(r, &res, false);
                bool quit = res.should_quit;
                zeus_repl_result_free(&res);
                zeus_buf_clear(&acc);
                if (st != ZEUS_OK) { rc = 1; }
                if (quit) { break; }
            }
        }
        if (acc.len > 0u) {
            ZeusReplResult res;
            memset(&res, 0, sizeof(res));
            ZeusStatus st = zeus_repl_eval(r, (const char *)acc.data, acc.len, &res);
            tui_print_result(r, &res, false);
            zeus_repl_result_free(&res);
            if (st != ZEUS_OK) { rc = 1; }
        }
        zeus_buf_free(&acc);
        zeus_repl_free(r);
        zeus_repl_history_free(&tc.hist);
        return rc;
    }

    /* Interactive TTY mode */
    g_sig_repl = r;
#if !defined(_WIN32)
    struct sigaction sa_int, sa_winch, sa_term;
    memset(&sa_int, 0, sizeof(sa_int));
    sa_int.sa_handler = tui_sigint_handler;
    (void)sigaction(SIGINT, &sa_int, NULL);
    memset(&sa_winch, 0, sizeof(sa_winch));
    sa_winch.sa_handler = tui_sigwinch_handler;
    (void)sigaction(SIGWINCH, &sa_winch, NULL);
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = tui_sigterm_handler;
    (void)sigaction(SIGTERM, &sa_term, NULL);
#else
    tui_win_enable_vt_out();
    (void)SetConsoleCtrlHandler(tui_win_ctrl_handler, TRUE);
#endif

    if (color) { fputs(T_BOLD, stdout); }
    fprintf(stdout, "ZEUS %s", zeus_version());
    if (color) { fputs(T_RESET, stdout); }
    fprintf(stdout, " — C11/Safe C REPL (%s%s, -O%d). Type :help for commands, :q to quit.\n",
            zeus_repl_get_mode(r) == ZEUS_REPL_JIT ? "jit" : "interp",
            zeus_repl_get_safec(r) ? "+safec" : "",
            (int)zeus_repl_get_opt_level(r));
    (void)fflush(stdout);

    EditorBuf ed;
    ed_init(&ed);
    for (;;) {
        if (!tui_enable_raw()) { break; }
        bool got = ed_read_input(r, &tc.hist, &ed, zeus_repl_get_color(r));
        tui_disable_raw();
        if (!got) { break; }

        if (ed.len > 0u) {
            zeus_repl_history_add(&tc.hist, ed.data);
            g_sigint_seen = 0;
            zeus_repl_clear_interrupt(r);
            ZeusReplResult res;
            memset(&res, 0, sizeof(res));
            (void)zeus_repl_eval(r, ed.data, ed.len, &res);
            tui_print_result(r, &res, true);
            bool quit = res.should_quit;
            zeus_repl_result_free(&res);
            if (quit) { break; }
        }
    }
    ed_free(&ed);
    (void)zeus_repl_history_save(&tc.hist);
    g_sig_repl = NULL;
#if defined(_WIN32)
    (void)SetConsoleCtrlHandler(tui_win_ctrl_handler, FALSE);
    tui_win_restore_vt_out();
#endif

    zeus_repl_free(r);
    zeus_repl_history_free(&tc.hist);
    return 0;
}
