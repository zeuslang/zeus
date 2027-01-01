#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#include <util.h>
#else
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include <pty.h>
#endif

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static bool read_until_after(int fd, char *buf, size_t cap, size_t *len,
                             const char *after, const char *needle, int timeout_ms) {
    int elapsed = 0;
    while (elapsed < timeout_ms) {
        if (*len > 0u) {
            const char *p = (after != NULL) ? strstr(buf, after) : buf;
            if (p != NULL) {
                if (after != NULL) { p += strlen(after); }
                if (strstr(p, needle) != NULL) { return true; }
            }
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
        if (pr > 0 && (pfd.revents & POLLIN) != 0) {
            if (*len + 1u >= cap) { return false; }
            ssize_t n = read(fd, buf + *len, cap - *len - 1u);
            if (n > 0) {
                *len += (size_t)n;
                buf[*len] = '\0';
            } else if (n == 0) {
                break;
            }
        } else {
            elapsed += 50;
        }
    }
    if (*len > 0u) {
        const char *p = (after != NULL) ? strstr(buf, after) : buf;
        if (p != NULL) {
            if (after != NULL) { p += strlen(after); }
            return strstr(p, needle) != NULL;
        }
    }
    return false;
}

static bool read_until(int fd, char *buf, size_t cap, size_t *len,
                       const char *needle, int timeout_ms) {
    return read_until_after(fd, buf, cap, len, NULL, needle, timeout_ms);
}

static void send_all(int fd, const char *s) {
    size_t n = strlen(s);
    size_t off = 0u;
    while (off < n) {
        ssize_t w = write(fd, s + off, n - off);
        if (w <= 0) { break; }
        off += (size_t)w;
    }
}

static void test_pty_session(const char *zeus_bin) {
    const char *hist_path = "/tmp/zeus_repl_pty_test_hist.txt";
    const char *save_path = "/tmp/zeus_repl_pty_test_save.c";
    (void)remove(hist_path);
    (void)remove(save_path);

    int master_fd = -1;
    struct winsize ws = { 24, 100, 0, 0 };
    pid_t pid = forkpty(&master_fd, NULL, NULL, &ws);
    assert(pid >= 0);

    if (pid == 0) {
        (void)setenv("NO_COLOR", "1", 1);
        execl(zeus_bin, zeus_bin, "--repl", "--no-init", "--no-color",
              "--history", hist_path, (char *)NULL);
        _exit(127);
    }

    char out[65536];
    size_t olen = 0u;
    out[0] = '\0';

    /* 1. Wait for startup banner & prompt */
    assert(read_until(master_fd, out, sizeof(out), &olen, "zeus[interp]> ", 5000));

    /* 2. Bracketed paste of a multi-line function (must NOT prematurely submit!) */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, "\x1b[200~int dbl(int n) {\n    return n * 2;\n}\x1b[201~\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "}", "zeus[interp]> ", 5000));

    /* 3. Tab completion (`db<Tab>(21)\r`) */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, "db\t(21)\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "=> 42 : int", "zeus[interp]> ", 5000));

    /* 4. Emacs editing: type "100 + 23", Ctrl+A, Ctrl+K, Ctrl+Y, Enter -> 123 */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, "100 + 23\x01\x0b\x19\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "=> 123 : int", "zeus[interp]> ", 5000));

    /* 5. Ctrl+R reverse search for "dbl(21)" */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, "\x12" "21\r\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "=> 42 : int", "zeus[interp]> ", 5000));

    /* 6a. Infinite loop hits step limit cleanly and returns to prompt */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, "while (1) {}\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "step limit", "zeus[interp]> ", 5000));

    /* 6b. Real Ctrl+C (0x03 via PTY ISIG -> SIGINT -> zeus_repl_interrupt) interrupts slow loop! */
    olen = 0u; out[0] = '\0';
    send_all(master_fd,
             "double _s = 0.0; for (int i = 0; i < 1200000; i++) { "
             "_s += sin((double)i) + cos((double)i) + pow(1.01, (double)(i & 31)) + exp(0.1); }\r");
    assert(read_until(master_fd, out, sizeof(out), &olen, "exp(0.1); }", 5000));
    usleep(30000);
    send_all(master_fd, "\x03");
    if (!read_until_after(master_fd, out, sizeof(out), &olen, "interrupted", "zeus[interp]> ", 5000)) {
        fprintf(stderr, "DEBUG 6b out: [%s]\n", out);
        assert(0);
    }

    /* Verify session state survived both step limit and Ctrl+C! */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, "dbl(7)\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "=> 14 : int", "zeus[interp]> ", 5000));

    /* 7. Magic commands :ir, :asm, :bench, :save */
    olen = 0u; out[0] = '\0';
    send_all(master_fd, ":ir dbl\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "@dbl(", "zeus[interp]> ", 5000));

    olen = 0u; out[0] = '\0';
    send_all(master_fd, ":save /tmp/zeus_repl_pty_test_save.c\r");
    assert(read_until_after(master_fd, out, sizeof(out), &olen, "saved session", "zeus[interp]> ", 5000));

    /* 8. Clean quit via :q */
    send_all(master_fd, ":q\r");
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(master_fd);

    /* Verify saved file and history file were created */
    FILE *fp = fopen(save_path, "rb");
    assert(fp != NULL);
    fclose(fp);
    fp = fopen(hist_path, "rb");
    assert(fp != NULL);
    fclose(fp);
    (void)remove(hist_path);
    (void)remove(save_path);

    printf("  [ok] PTY interactive test (bracketed paste, Tab, Emacs kill/yank, Ctrl+R, SIGINT, :ir, :save, :q)\n");
}

int main(int argc, char **argv) {
    const char *zeus_bin = (argc > 1) ? argv[1] : "./build/zeus";
    printf("[test_repl_tui] Running PTY integration test against %s...\n", zeus_bin);
    test_pty_session(zeus_bin);
    printf("[test_repl_tui] ALL PASSED!\n");
    return 0;
}
