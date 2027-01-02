#if !defined(_WIN32)
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__)
#define _GNU_SOURCE 1
#endif
#define _POSIX_C_SOURCE 200809L
#endif

#include "dap/dbg_target.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
typedef int dbg_sock_t;
#define DBG_INVALID_SOCK (-1)
#define dbg_close_sock(s) ((void)(s))
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
typedef int dbg_sock_t;
#define DBG_INVALID_SOCK (-1)
#define dbg_close_sock close
#endif

#if defined(__linux__)
#include <dirent.h>
#include <elf.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#if defined(__aarch64__) || defined(__riscv)
#include <asm/ptrace.h>
#endif
#endif

/* =========================================================================
 * Internal Data Structures
 * ========================================================================= */

typedef enum DbgBackendKind {
    DBG_BE_NONE   = 0,
    DBG_BE_RSP    = 1, /* GDB Remote Serial Protocol (macOS debugserver, QEMU, gdbserver) */
    DBG_BE_PTRACE = 2, /* Direct Linux ptrace */
    DBG_BE_WIN32  = 3  /* Direct Windows Debug API */
} DbgBackendKind;

typedef struct DbgSwBpSlot {
    uint64_t addr;
    uint8_t saved[4];
    size_t len;
    bool active;
} DbgSwBpSlot;

typedef struct DbgHwWpSlot {
    uint64_t addr;
    size_t size;
    bool active;
} DbgHwWpSlot;

typedef struct DbgRspRegMap {
    bool probed;
    int gpr_off[32];  /* byte offset in 'g' packet (-1 = unavailable) */
    int pc_off;
    int sp_off;
    int fp_off;
    int lr_off;
    int flags_off;
    int gpr_idx[32];  /* RSP register index for 'p<hex>' packet (-1 = unavailable) */
    int pc_idx;
    int sp_idx;
    int fp_idx;
    int lr_idx;
    int flags_idx;
    int gpr_sz[32];
    int pc_sz;
    int sp_sz;
    int fp_sz;
    int lr_sz;
    int flags_sz;
} DbgRspRegMap;

struct DbgTarget {
    DbgBackendKind backend;
    DbgArch arch;
    uint64_t pid;
    uint64_t cur_tid;
    bool alive;
    bool attached;
    uint64_t cached_load_base;

    /* GDB RSP state */
    dbg_sock_t sock;
    bool no_ack;
    bool use_vcont;
    int spawn_pid; /* debugserver child pid on macOS */
    DbgRspRegMap regmap;

    /* Software breakpoint & hardware watchpoint tables (used by ptrace & Win32) */
    DbgSwBpSlot bps[256];
    size_t bp_count;
    DbgHwWpSlot wps[4];
    int last_hit_wp;

    /* Optional stdout capture callback & stdio isolation (used by zeus dap) */
    DbgOutputCb output_cb;
    void *output_ud;
    bool quiet_stdio;

#if defined(__linux__)
    uint64_t pt_tids[256];
    bool pt_tid_stopped[256];
    size_t pt_tid_count;
#endif
#if defined(_WIN32)
    HANDLE h_proc;
    HANDLE h_thread;
    DWORD last_tid;
    bool has_pending_event;
    DWORD win_tids[256];
    HANDLE win_handles[256];
    size_t win_thread_count;
#endif
};

/* =========================================================================
 * Utility Helpers
 * ========================================================================= */

#if !defined(_WIN32)
static void dbg_sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    (void)nanosleep(&ts, NULL);
}
#endif

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return 10 + (c - 'a'); }
    if (c >= 'A' && c <= 'F') { return 10 + (c - 'A'); }
    return -1;
}

static size_t hex_decode(const char *hex, uint8_t *out, size_t max_bytes) {
    size_t n = 0u;
    while (n < max_bytes && hex[0] != '\0' && hex[1] != '\0') {
        int hi = hex_nibble(hex[0]);
        int lo = hex_nibble(hex[1]);
        if (hi < 0 || lo < 0) { break; }
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

static void hex_encode(const uint8_t *src, size_t len, char *dst) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0u; i < len; i++) {
        dst[i * 2u] = kHex[(src[i] >> 4) & 0xfu];
        dst[i * 2u + 1u] = kHex[src[i] & 0xfu];
    }
    dst[len * 2u] = '\0';
}

static uint64_t rd_le_val(const uint8_t *p, int sz) {
    uint64_t v = 0u;
    int n = (sz == 4 || sz == 8) ? sz : 8;
    for (int i = 0; i < n; i++) {
        v |= ((uint64_t)p[i]) << (unsigned)(i * 8);
    }
    return v;
}

static void wr_le_val(uint8_t *p, int sz, uint64_t v) {
    int n = (sz == 4 || sz == 8) ? sz : 8;
    for (int i = 0; i < n; i++) {
        p[i] = (uint8_t)((v >> (unsigned)(i * 8)) & 0xffu);
    }
}

/* =========================================================================
 * Universal GDB Remote Serial Protocol (RSP) Client
 * ========================================================================= */

static bool rsp_send_raw(dbg_sock_t s, const void *buf, size_t len) {
#if defined(_WIN32)
    (void)s; (void)buf; (void)len;
    return false;
#else
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0u;
    while (sent < len) {
        ssize_t r = send(s, p + sent, len - sent, 0);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) { continue; }
            return false;
        }
        sent += (size_t)r;
    }
    return true;
#endif
}

static int rsp_recv_byte(dbg_sock_t s) {
#if defined(_WIN32)
    (void)s;
    return -1;
#else
    uint8_t b = 0u;
    for (;;) {
        ssize_t r = recv(s, &b, 1u, 0);
        if (r == 1) { return (int)b; }
        if (r < 0 && errno == EINTR) { continue; }
        return -1;
    }
#endif
}

static bool rsp_send_pkt(DbgTarget *t, const char *payload) {
    size_t plen = strlen(payload);
    uint8_t csum = 0u;
    for (size_t i = 0u; i < plen; i++) {
        csum = (uint8_t)(csum + (uint8_t)payload[i]);
    }
    char *wire = (char *)malloc(plen + 5u);
    if (wire == NULL) { return false; }
    wire[0] = '$';
    memcpy(wire + 1, payload, plen);
    (void)snprintf(wire + 1u + plen, 4u, "#%02x", (unsigned)csum);

    bool ok = false;
    for (int tries = 0; tries < 4; tries++) {
        if (!rsp_send_raw(t->sock, wire, plen + 4u)) { break; }
        if (t->no_ack) { ok = true; break; }
        int ack = rsp_recv_byte(t->sock);
        if (ack == '+') { ok = true; break; }
        if (ack < 0) { break; }
    }
    free(wire);
    return ok;
}

static bool rsp_recv_pkt(DbgTarget *t, char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    if (out_len != NULL) { *out_len = 0u; }

    for (;;) {
        int ch = rsp_recv_byte(t->sock);
        if (ch < 0) { return false; }
        if (ch != '$') { continue; }

        size_t cap = 256u;
        size_t len = 0u;
        char *buf = (char *)malloc(cap);
        if (buf == NULL) { return false; }

        uint8_t csum = 0u;
        bool esc = false;
        for (;;) {
            ch = rsp_recv_byte(t->sock);
            if (ch < 0) { free(buf); return false; }
            if (ch == '#' && !esc) { break; }
            csum = (uint8_t)(csum + (uint8_t)ch);
            if (ch == '}' && !esc) {
                esc = true;
                continue;
            }
            if (esc) {
                ch ^= 0x20;
                esc = false;
            }
            if (len + 2u > cap) {
                cap *= 2u;
                char *nb = (char *)realloc(buf, cap);
                if (nb == NULL) { free(buf); return false; }
                buf = nb;
            }
            buf[len++] = (char)ch;
        }
        buf[len] = '\0';
        int c1 = rsp_recv_byte(t->sock);
        int c2 = rsp_recv_byte(t->sock);
        if (c1 < 0 || c2 < 0) { free(buf); return false; }

        if (!t->no_ack) {
            int h1 = hex_nibble((char)c1);
            int h2 = hex_nibble((char)c2);
            uint8_t got = (uint8_t)((h1 << 4) | h2);
            if (h1 < 0 || h2 < 0 || got != csum) {
                (void)rsp_send_raw(t->sock, "-", 1u);
                free(buf);
                continue;
            }
            (void)rsp_send_raw(t->sock, "+", 1u);
        }

        /* Handle inline console stdout packet ('O<hex>') while waiting for stop reply */
        if (len >= 3u && buf[0] == 'O' && hex_nibble(buf[1]) >= 0 && hex_nibble(buf[2]) >= 0 &&
            strcmp(buf, "OK") != 0) {
            size_t blen = (len - 1u) / 2u;
            uint8_t *txt = (uint8_t *)malloc(blen + 1u);
            if (txt != NULL) {
                size_t dn = hex_decode(buf + 1, txt, blen);
                if (t->output_cb != NULL) {
                    t->output_cb((const char *)txt, dn, t->output_ud);
                } else if (!t->quiet_stdio) {
                    (void)fwrite(txt, 1u, dn, stdout);
                    fflush(stdout);
                }
                free(txt);
            }
            free(buf);
            continue;
        }

        *out_buf = buf;
        if (out_len != NULL) { *out_len = len; }
        return true;
    }
}

static bool rsp_xfer(DbgTarget *t, const char *req, char **out_reply) {
    if (!rsp_send_pkt(t, req)) { return false; }
    return rsp_recv_pkt(t, out_reply, NULL);
}

#if !defined(_WIN32)
static void rsp_init_regmap_defaults(DbgTarget *t) {
    DbgRspRegMap *m = &t->regmap;
    for (int i = 0; i < 32; i++) { m->gpr_off[i] = -1; m->gpr_idx[i] = -1; m->gpr_sz[i] = 8; }
    m->pc_off = m->sp_off = m->fp_off = m->lr_off = m->flags_off = -1;
    m->pc_idx = m->sp_idx = m->fp_idx = m->lr_idx = m->flags_idx = -1;
    m->pc_sz = m->sp_sz = m->fp_sz = m->lr_sz = 8;
    m->flags_sz = 4;

    if (t->arch == DBG_ARCH_ARM64) {
        for (int i = 0; i < 31; i++) { m->gpr_off[i] = i * 8; m->gpr_idx[i] = i; m->gpr_sz[i] = 8; }
        m->gpr_off[31] = 31 * 8; m->gpr_idx[31] = 31; m->gpr_sz[31] = 8;
        m->fp_off = 29 * 8; m->fp_idx = 29;
        m->lr_off = 30 * 8; m->lr_idx = 30;
        m->sp_off = 31 * 8; m->sp_idx = 31;
        m->pc_off = 32 * 8; m->pc_idx = 32;
        m->flags_off = 33 * 8; m->flags_idx = 33;
        m->flags_sz = 4;
    } else if (t->arch == DBG_ARCH_X86_64) {
        static const int kGdbForDwarf[16] = {
            0, 3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        };
        for (int d = 0; d < 16; d++) {
            m->gpr_off[d] = kGdbForDwarf[d] * 8;
            m->gpr_idx[d] = kGdbForDwarf[d];
            m->gpr_sz[d] = 8;
        }
        m->fp_off = 6 * 8; m->fp_idx = 6;
        m->sp_off = 7 * 8; m->sp_idx = 7;
        m->pc_off = 16 * 8; m->pc_idx = 16;
        m->flags_off = 17 * 8; m->flags_idx = 17;
        m->flags_sz = 4;
    } else if (t->arch == DBG_ARCH_RISCV64) {
        for (int i = 0; i < 32; i++) { m->gpr_off[i] = i * 8; m->gpr_idx[i] = i; m->gpr_sz[i] = 8; }
        m->lr_off = 1 * 8; m->lr_idx = 1;
        m->sp_off = 2 * 8; m->sp_idx = 2;
        m->fp_off = 8 * 8; m->fp_idx = 8;
        m->pc_off = 32 * 8; m->pc_idx = 32;
    }
}

static void rsp_probe_reginfo(DbgTarget *t) {
    rsp_init_regmap_defaults(t);
    DbgRspRegMap m;
    for (int i = 0; i < 32; i++) { m.gpr_off[i] = -1; m.gpr_idx[i] = -1; m.gpr_sz[i] = 8; }
    m.pc_off = m.sp_off = m.fp_off = m.lr_off = m.flags_off = -1;
    m.pc_idx = m.sp_idx = m.fp_idx = m.lr_idx = m.flags_idx = -1;
    m.pc_sz = m.sp_sz = m.fp_sz = m.lr_sz = 8;
    m.flags_sz = 4;
    m.probed = false;

    int found = 0;
    for (int idx = 0; idx < 128; idx++) {
        char cmd[32];
        (void)snprintf(cmd, sizeof(cmd), "qRegisterInfo%x", (unsigned)idx);
        char *rep = NULL;
        if (!rsp_xfer(t, cmd, &rep) || rep == NULL || rep[0] == '\0' || rep[0] == 'E') {
            free(rep);
            break;
        }
        char rname[64];
        rname[0] = '\0';
        int bits = 64, off = -1, dwarf_num = -1;
        char *p = rep;
        while (*p != '\0') {
            char *semi = strchr(p, ';');
            if (semi != NULL) { *semi = '\0'; }
            if (strncmp(p, "name:", 5u) == 0) {
                (void)snprintf(rname, sizeof(rname), "%s", p + 5);
            } else if (strncmp(p, "bitsize:", 8u) == 0) {
                bits = atoi(p + 8);
            } else if (strncmp(p, "offset:", 7u) == 0) {
                off = atoi(p + 7);
            } else if (strncmp(p, "dwarf:", 6u) == 0) {
                dwarf_num = atoi(p + 6);
            }
            if (semi == NULL) { break; }
            p = semi + 1;
        }
        free(rep);
        if (off < 0 || rname[0] == '\0') { continue; }
        int bytes = bits / 8;
        if (bytes != 4 && bytes != 8) { continue; }
        found++;

        if (strcmp(rname, "pc") == 0 || strcmp(rname, "rip") == 0) {
            m.pc_off = off; m.pc_idx = idx; m.pc_sz = bytes;
            if (strcmp(rname, "rip") == 0) { t->arch = DBG_ARCH_X86_64; }
        } else if (strcmp(rname, "sp") == 0 || strcmp(rname, "rsp") == 0) {
            m.sp_off = off; m.sp_idx = idx; m.sp_sz = bytes;
            if (dwarf_num >= 0 && dwarf_num < 32) {
                m.gpr_off[dwarf_num] = off; m.gpr_idx[dwarf_num] = idx; m.gpr_sz[dwarf_num] = bytes;
            }
        } else if (strcmp(rname, "fp") == 0 || strcmp(rname, "x29") == 0 || strcmp(rname, "rbp") == 0) {
            m.fp_off = off; m.fp_idx = idx; m.fp_sz = bytes;
            if (dwarf_num >= 0 && dwarf_num < 32) {
                m.gpr_off[dwarf_num] = off; m.gpr_idx[dwarf_num] = idx; m.gpr_sz[dwarf_num] = bytes;
            }
        } else if (strcmp(rname, "lr") == 0 || strcmp(rname, "x30") == 0 || strcmp(rname, "ra") == 0) {
            m.lr_off = off; m.lr_idx = idx; m.lr_sz = bytes;
            if (dwarf_num >= 0 && dwarf_num < 32) {
                m.gpr_off[dwarf_num] = off; m.gpr_idx[dwarf_num] = idx; m.gpr_sz[dwarf_num] = bytes;
            }
        } else if (strcmp(rname, "cpsr") == 0 || strcmp(rname, "rflags") == 0 || strcmp(rname, "eflags") == 0) {
            m.flags_off = off; m.flags_idx = idx; m.flags_sz = bytes;
        } else if (dwarf_num >= 0 && dwarf_num < 32) {
            m.gpr_off[dwarf_num] = off;
            m.gpr_idx[dwarf_num] = idx;
            m.gpr_sz[dwarf_num] = bytes;
        }
    }
    if (found > 0 && m.pc_off >= 0) {
        m.probed = true;
        t->regmap = m;
    }
}
#endif

static bool rsp_read_single_reg(DbgTarget *t, int reg_idx, int sz, uint64_t *out) {
    if (reg_idx < 0) { return false; }
    char req[32];
    (void)snprintf(req, sizeof(req), "p%x", (unsigned)reg_idx);
    char *rep = NULL;
    if (!rsp_xfer(t, req, &rep) || rep == NULL || rep[0] == '\0' || rep[0] == 'E') {
        free(rep);
        return false;
    }
    uint8_t raw[8];
    memset(raw, 0, sizeof(raw));
    size_t got = hex_decode(rep, raw, sizeof(raw));
    free(rep);
    if (got == 0u) { return false; }
    *out = rd_le_val(raw, sz <= (int)got ? sz : (int)got);
    return true;
}

static void rsp_parse_stop_reply(DbgTarget *t, const char *rep, DbgStopInfo *out, bool from_step) {
    memset(out, 0, sizeof(*out));
    if (rep == NULL || rep[0] == '\0') {
        out->kind = DBG_STOP_ERROR;
        (void)snprintf(out->reason, sizeof(out->reason), "empty stop reply");
        return;
    }
    if (rep[0] == 'W') {
        out->kind = DBG_STOP_EXITED;
        out->code = (int)strtol(rep + 1, NULL, 16);
        t->alive = false;
        (void)snprintf(out->reason, sizeof(out->reason), "exited with code %d", out->code);
        return;
    }
    if (rep[0] == 'X') {
        out->kind = DBG_STOP_EXITED;
        out->code = (int)strtol(rep + 1, NULL, 16);
        t->alive = false;
        (void)snprintf(out->reason, sizeof(out->reason), "terminated by signal %d", out->code);
        return;
    }
    if (rep[0] == 'S' || rep[0] == 'T') {
        char sighex[3] = { rep[1], rep[2], '\0' };
        int sig = (int)strtol(sighex, NULL, 16);
        out->code = sig;
        out->kind = (sig == 5) ? DBG_STOP_BREAKPOINT : DBG_STOP_SIGNAL;

        /* Scan key:val pairs in T packets (thread, watch, reason, Mach metype/medata/description) */
        uint64_t metype = 0u, medata0 = 0u, medata1 = 0u;
        int medata_cnt = 0;
        bool desc_is_wp = false;
        const char *p = (rep[0] == 'T' && strlen(rep) >= 3u) ? rep + 3 : "";
        while (*p != '\0') {
            const char *semi = strchr(p, ';');
            size_t flen = semi != NULL ? (size_t)(semi - p) : strlen(p);
            if (flen > 7u && strncmp(p, "thread:", 7u) == 0) {
                out->tid = (uint64_t)strtoull(p + 7, NULL, 16);
                t->cur_tid = out->tid;
            } else if ((flen > 6u && strncmp(p, "watch:", 6u) == 0) ||
                       (flen > 7u && strncmp(p, "rwatch:", 7u) == 0) ||
                       (flen > 7u && strncmp(p, "awatch:", 7u) == 0)) {
                const char *col = strchr(p, ':');
                out->kind = DBG_STOP_WATCHPOINT;
                if (col != NULL) { out->wp_addr = (uint64_t)strtoull(col + 1, NULL, 16); }
            } else if (flen > 7u && strncmp(p, "reason:", 7u) == 0) {
                if (strncmp(p + 7, "watchpoint", 10u) == 0) {
                    out->kind = DBG_STOP_WATCHPOINT;
                } else if (strncmp(p + 7, "trace", 5u) == 0) {
                    out->kind = DBG_STOP_STEP;
                } else if (strncmp(p + 7, "breakpoint", 10u) == 0) {
                    out->kind = DBG_STOP_BREAKPOINT;
                }
            } else if (flen > 7u && strncmp(p, "metype:", 7u) == 0) {
                metype = (uint64_t)strtoull(p + 7, NULL, 16);
            } else if (flen > 7u && strncmp(p, "medata:", 7u) == 0) {
                uint64_t mv = (uint64_t)strtoull(p + 7, NULL, 16);
                if (medata_cnt == 0) { medata0 = mv; }
                else if (medata_cnt == 1) { medata1 = mv; }
                medata_cnt++;
            } else if (flen > 12u && strncmp(p, "description:", 12u) == 0) {
                uint8_t dbuf[128];
                size_t dlen = hex_decode(p + 12, dbuf, sizeof(dbuf) - 1u);
                dbuf[dlen] = '\0';
                if (strstr((const char *)dbuf, "watchpoint") != NULL) {
                    desc_is_wp = true;
                }
            }
            if (semi == NULL) { break; }
            p = semi + 1;
        }
        if (sig == 5 && out->kind == DBG_STOP_BREAKPOINT) {
            bool has_active_wp = false;
            bool exact_wp_match = false;
            uint64_t matched_wp = 0u;
            for (int wi = 0; wi < 4; wi++) {
                if (t->wps[wi].active) {
                    has_active_wp = true;
                    if (matched_wp == 0u) { matched_wp = t->wps[wi].addr; }
                    if (medata_cnt >= 2 && medata1 != 0u &&
                        medata1 >= t->wps[wi].addr &&
                        medata1 < t->wps[wi].addr + t->wps[wi].size) {
                        matched_wp = t->wps[wi].addr;
                        exact_wp_match = true;
                    }
                }
            }
            /* Apple x86_64 debugserver reports DR0-DR3 hardware watchpoints as
             * EXC_BREAKPOINT (metype=6) + EXC_I386_SGL (medata[0]=1) without
             * a 'watch:' or 'reason:watchpoint' key. Single-stepping (TF) emits
             * the same EXC_I386_SGL stop, so only classify as watchpoint during
             * single-step when description or medata[1] explicitly matches a watchpoint. */
            if (desc_is_wp ||
                (has_active_wp && metype == 6u && medata_cnt >= 1 && medata0 == 1u &&
                 (!from_step || exact_wp_match))) {
                out->kind = DBG_STOP_WATCHPOINT;
                if (out->wp_addr == 0u) {
                    out->wp_addr = (medata_cnt >= 2 && medata1 != 0u) ? medata1 : matched_wp;
                }
            }
        }
        (void)snprintf(out->reason, sizeof(out->reason), "signal %d", sig);
        return;
    }
    out->kind = DBG_STOP_ERROR;
    (void)snprintf(out->reason, sizeof(out->reason), "unexpected reply: %.60s", rep);
}

#if !defined(_WIN32)
static bool rsp_handshake(DbgTarget *t) {
    char *rep = NULL;
    if (rsp_xfer(t, "QStartNoAckMode", &rep)) {
        if (rep != NULL && strcmp(rep, "OK") == 0) { t->no_ack = true; }
        free(rep);
        rep = NULL;
    }
    if (rsp_xfer(t, "qSupported:multiprocess+;swbreak+;hwbreak+", &rep)) {
        free(rep);
        rep = NULL;
    }
    if (rsp_xfer(t, "vCont?", &rep)) {
        if (rep != NULL && strstr(rep, ";c") != NULL) { t->use_vcont = true; }
        free(rep);
        rep = NULL;
    }
    if (rsp_xfer(t, "qProcessInfo", &rep)) {
        if (rep != NULL) {
            const char *pp = strstr(rep, "pid:");
            if (pp != NULL) { t->pid = (uint64_t)strtoull(pp + 4, NULL, 16); }
            if (strstr(rep, "cputype:100000c") != NULL) { t->arch = DBG_ARCH_ARM64; }
            else if (strstr(rep, "cputype:1000007") != NULL) { t->arch = DBG_ARCH_X86_64; }
        }
        free(rep);
        rep = NULL;
    }
    rsp_probe_reginfo(t);
    /* Query initial stop status / current thread */
    if (rsp_xfer(t, "?", &rep)) {
        DbgStopInfo st;
        rsp_parse_stop_reply(t, rep, &st, false);
        free(rep);
    }
    t->alive = true;
    return true;
}
#endif

static bool rsp_connect_tcp(DbgTarget *t, const char *host, uint16_t port,
                            int retries, char *err_buf, size_t err_cap) {
#if defined(_WIN32)
    (void)t; (void)host; (void)port; (void)retries;
    if (err_buf != NULL) {
        (void)snprintf(err_buf, err_cap, "remote RSP over TCP is not enabled in Win32 zero-dep build");
    }
    return false;
#else
    char port_s[16];
    (void)snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || res == NULL) {
        if (err_buf != NULL) {
            (void)snprintf(err_buf, err_cap, "cannot resolve %s:%u", host, (unsigned)port);
        }
        return false;
    }

    dbg_sock_t sock = DBG_INVALID_SOCK;
    for (int attempt = 0; attempt < retries; attempt++) {
        sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (sock == DBG_INVALID_SOCK) { break; }
        if (connect(sock, res->ai_addr, (socklen_t)res->ai_addrlen) == 0) {
            int one = 1;
            (void)setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
            break;
        }
        dbg_close_sock(sock);
        sock = DBG_INVALID_SOCK;
        dbg_sleep_ms(25u);
    }
    freeaddrinfo(res);

    if (sock == DBG_INVALID_SOCK) {
        if (err_buf != NULL) {
            (void)snprintf(err_buf, err_cap, "failed to connect to %s:%u", host, (unsigned)port);
        }
        return false;
    }
    t->sock = sock;
    t->backend = DBG_BE_RSP;
    return rsp_handshake(t);
#endif
}

#if defined(__APPLE__)
static const char *find_macos_debugserver(DbgArch arch, bool *out_use_arch_x64) {
    if (out_use_arch_x64 != NULL) { *out_use_arch_x64 = false; }
#if defined(__aarch64__)
    if (arch == DBG_ARCH_X86_64) {
        static const char *const kRosettaPaths[] = {
            "/Library/Apple/usr/libexec/oah/debugserver",
            "/usr/libexec/rosetta/debugserver"
        };
        for (size_t i = 0u; i < sizeof(kRosettaPaths) / sizeof(kRosettaPaths[0]); i++) {
            if (access(kRosettaPaths[i], X_OK) == 0) { return kRosettaPaths[i]; }
        }
        if (out_use_arch_x64 != NULL) { *out_use_arch_x64 = true; }
    }
#else
    (void)arch;
#endif
    static const char *const kPaths[] = {
        "/Library/Developer/CommandLineTools/Library/PrivateFrameworks/LLDB.framework/Resources/debugserver",
        "/Applications/Xcode.app/Contents/SharedFrameworks/LLDB.framework/Resources/debugserver",
        "/System/Library/PrivateFrameworks/LLDB.framework/Resources/debugserver"
    };
    for (size_t i = 0u; i < sizeof(kPaths) / sizeof(kPaths[0]); i++) {
        if (access(kPaths[i], X_OK) == 0) { return kPaths[i]; }
    }
    return NULL;
}

static uint16_t pick_free_local_port(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { return 0u; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    uint16_t port = 0u;
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        socklen_t alen = sizeof(addr);
        if (getsockname(s, (struct sockaddr *)&addr, &alen) == 0) {
            port = ntohs(addr.sin_port);
        }
    }
    close(s);
    return port;
}
#endif

/* =========================================================================
 * Direct Linux ptrace Backend
 * ========================================================================= */

#if defined(__linux__)
static bool ptrace_read_mem_impl(pid_t pid, uint64_t addr, void *buf, size_t len) {
    uint8_t *dst = (uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        uint64_t aligned = (addr + off) & ~(uint64_t)7u;
        size_t skip = (size_t)((addr + off) - aligned);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, NULL);
        if (word == -1 && errno != 0) { return false; }
        uint8_t tmp[sizeof(long)];
        memcpy(tmp, &word, sizeof(long));
        size_t take = sizeof(long) - skip;
        if (take > len - off) { take = len - off; }
        memcpy(dst + off, tmp + skip, take);
        off += take;
    }
    return true;
}

static bool ptrace_write_mem_impl(pid_t pid, uint64_t addr, const void *buf, size_t len) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        uint64_t aligned = (addr + off) & ~(uint64_t)7u;
        size_t skip = (size_t)((addr + off) - aligned);
        size_t take = sizeof(long) - skip;
        if (take > len - off) { take = len - off; }
        long word = 0;
        if (skip != 0u || take != sizeof(long)) {
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, NULL);
            if (word == -1 && errno != 0) { return false; }
        }
        uint8_t tmp[sizeof(long)];
        memcpy(tmp, &word, sizeof(long));
        memcpy(tmp + skip, src + off, take);
        memcpy(&word, tmp, sizeof(long));
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)aligned, (void *)(uintptr_t)word) != 0) {
            return false;
        }
        off += take;
    }
    return true;
}

static pid_t pt_active_tid(const DbgTarget *t) {
    return (t->cur_tid != 0u) ? (pid_t)t->cur_tid : (pid_t)t->pid;
}

static int pt_find_tid_idx(const DbgTarget *t, uint64_t tid) {
    for (size_t i = 0u; i < t->pt_tid_count; i++) {
        if (t->pt_tids[i] == tid) { return (int)i; }
    }
    return -1;
}

static void pt_add_tid(DbgTarget *t, uint64_t tid, bool stopped) {
    if (tid == 0u) { return; }
    int idx = pt_find_tid_idx(t, tid);
    if (idx >= 0) {
        t->pt_tid_stopped[idx] = stopped;
        return;
    }
    if (t->pt_tid_count < 256u) {
        t->pt_tids[t->pt_tid_count] = tid;
        t->pt_tid_stopped[t->pt_tid_count] = stopped;
        t->pt_tid_count++;
    }
}

static void pt_remove_tid(DbgTarget *t, uint64_t tid) {
    int idx = pt_find_tid_idx(t, tid);
    if (idx < 0) { return; }
    size_t u = (size_t)idx;
    if (u + 1u < t->pt_tid_count) {
        t->pt_tids[u] = t->pt_tids[t->pt_tid_count - 1u];
        t->pt_tid_stopped[u] = t->pt_tid_stopped[t->pt_tid_count - 1u];
    }
    t->pt_tid_count--;
    if (t->cur_tid == tid) {
        t->cur_tid = (t->pt_tid_count > 0u) ? t->pt_tids[0] : t->pid;
    }
}

static void pt_apply_hw_wps_to_tid(DbgTarget *t, pid_t tid);

static void pt_sync_proc_threads(DbgTarget *t, bool attach_new) {
    if (t == NULL || t->pid == 0u) { return; }
    char tdir[64];
    (void)snprintf(tdir, sizeof(tdir), "/proc/%llu/task", (unsigned long long)t->pid);
    DIR *dp = opendir(tdir);
    if (dp == NULL) { return; }
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') { continue; }
        uint64_t tid = (uint64_t)strtoull(de->d_name, NULL, 10);
        if (tid == 0u || pt_find_tid_idx(t, tid) >= 0) { continue; }
        if (attach_new) {
            if (ptrace(PTRACE_ATTACH, (pid_t)tid, NULL, NULL) == 0) {
                int st = 0;
                (void)waitpid((pid_t)tid, &st, __WALL);
                (void)ptrace(PTRACE_SETOPTIONS, (pid_t)tid, NULL,
                             (void *)(uintptr_t)PTRACE_O_TRACECLONE);
                pt_add_tid(t, tid, true);
            }
        } else {
            pt_add_tid(t, tid, true);
        }
    }
    closedir(dp);
}

static void pt_stop_other_threads(DbgTarget *t, pid_t stopped_tid) {
    for (size_t i = 0u; i < t->pt_tid_count; i++) {
        pid_t tid = (pid_t)t->pt_tids[i];
        if (tid == stopped_tid || t->pt_tid_stopped[i]) { continue; }
        (void)syscall(SYS_tgkill, (pid_t)t->pid, tid, SIGSTOP);
    }
    for (size_t i = 0u; i < t->pt_tid_count; ) {
        pid_t tid = (pid_t)t->pt_tids[i];
        if (tid == stopped_tid || t->pt_tid_stopped[i]) { i++; continue; }
        int st = 0;
        pid_t r = waitpid(tid, &st, __WALL);
        if (r < 0) {
            if (errno == EINTR) { continue; }
            pt_remove_tid(t, (uint64_t)tid);
            continue;
        }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            pt_remove_tid(t, (uint64_t)tid);
            continue;
        }
        t->pt_tid_stopped[i] = true;
        i++;
    }
}

static bool ptrace_get_regs_impl(DbgTarget *t, DbgRegs *out) {
    memset(out, 0, sizeof(*out));
    out->arch = t->arch;
    struct user_regs_struct ur;
    memset(&ur, 0, sizeof(ur));
    struct iovec iov;
    iov.iov_base = &ur;
    iov.iov_len = sizeof(ur);
    if (ptrace(PTRACE_GETREGSET, pt_active_tid(t), (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
        return false;
    }
#if defined(__aarch64__)
    for (int i = 0; i < 31; i++) { out->gpr[i] = (uint64_t)ur.regs[i]; }
    out->gpr[31] = (uint64_t)ur.sp;
    out->fp = (uint64_t)ur.regs[29];
    out->lr = (uint64_t)ur.regs[30];
    out->sp = (uint64_t)ur.sp;
    out->pc = (uint64_t)ur.pc;
    out->flags = (uint64_t)ur.pstate;
    return true;
#elif defined(__x86_64__)
    out->gpr[0] = (uint64_t)ur.rax; out->gpr[1] = (uint64_t)ur.rdx;
    out->gpr[2] = (uint64_t)ur.rcx; out->gpr[3] = (uint64_t)ur.rbx;
    out->gpr[4] = (uint64_t)ur.rsi; out->gpr[5] = (uint64_t)ur.rdi;
    out->gpr[6] = (uint64_t)ur.rbp; out->gpr[7] = (uint64_t)ur.rsp;
    out->gpr[8] = (uint64_t)ur.r8;  out->gpr[9] = (uint64_t)ur.r9;
    out->gpr[10] = (uint64_t)ur.r10; out->gpr[11] = (uint64_t)ur.r11;
    out->gpr[12] = (uint64_t)ur.r12; out->gpr[13] = (uint64_t)ur.r13;
    out->gpr[14] = (uint64_t)ur.r14; out->gpr[15] = (uint64_t)ur.r15;
    out->fp = (uint64_t)ur.rbp;
    out->sp = (uint64_t)ur.rsp;
    out->pc = (uint64_t)ur.rip;
    out->flags = (uint64_t)ur.eflags;
    return true;
#elif defined(__riscv)
    out->pc = (uint64_t)ur.pc;
    out->gpr[1] = (uint64_t)ur.ra; out->lr = (uint64_t)ur.ra;
    out->gpr[2] = (uint64_t)ur.sp; out->sp = (uint64_t)ur.sp;
    out->gpr[8] = (uint64_t)ur.s0; out->fp = (uint64_t)ur.s0;
    return true;
#else
    return false;
#endif
}

static bool ptrace_set_pc_impl(DbgTarget *t, uint64_t new_pc) {
    struct user_regs_struct ur;
    memset(&ur, 0, sizeof(ur));
    struct iovec iov;
    iov.iov_base = &ur;
    iov.iov_len = sizeof(ur);
    pid_t tid = pt_active_tid(t);
    if (ptrace(PTRACE_GETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) {
        return false;
    }
#if defined(__aarch64__) || defined(__riscv)
    ur.pc = new_pc;
#elif defined(__x86_64__)
    ur.rip = new_pc;
#endif
    return ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0;
}
#endif

#if defined(_WIN32)
static HANDLE win_find_thread_handle(const DbgTarget *t, DWORD tid) {
    for (size_t i = 0u; i < t->win_thread_count; i++) {
        if (t->win_tids[i] == tid) { return t->win_handles[i]; }
    }
    return t->h_thread;
}

static void win_add_thread(DbgTarget *t, DWORD tid, HANDLE h_src) {
    if (tid == 0u) { return; }
    for (size_t i = 0u; i < t->win_thread_count; i++) {
        if (t->win_tids[i] == tid) { return; }
    }
    if (t->win_thread_count >= 256u) { return; }
    HANDLE h_dup = NULL;
    if (h_src != NULL) {
        (void)DuplicateHandle(GetCurrentProcess(), h_src, GetCurrentProcess(), &h_dup,
                              0, FALSE, DUPLICATE_SAME_ACCESS);
    } else {
        h_dup = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
    }
    if (h_dup != NULL) {
        t->win_tids[t->win_thread_count] = tid;
        t->win_handles[t->win_thread_count] = h_dup;
        t->win_thread_count++;
    }
}

static void win_remove_thread(DbgTarget *t, DWORD tid) {
    for (size_t i = 0u; i < t->win_thread_count; i++) {
        if (t->win_tids[i] == tid) {
            if (t->win_handles[i] != NULL) { CloseHandle(t->win_handles[i]); }
            if (i + 1u < t->win_thread_count) {
                t->win_tids[i] = t->win_tids[t->win_thread_count - 1u];
                t->win_handles[i] = t->win_handles[t->win_thread_count - 1u];
            }
            t->win_thread_count--;
            if (t->cur_tid == (uint64_t)tid && t->win_thread_count > 0u) {
                t->cur_tid = (uint64_t)t->win_tids[0];
                t->h_thread = t->win_handles[0];
            }
            return;
        }
    }
}

static void win_sync_snapshot_threads(DbgTarget *t) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) { return; }
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == (DWORD)t->pid) {
                win_add_thread(t, te.th32ThreadID, NULL);
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}
#endif

/* =========================================================================
 * Software Breakpoint Helpers (ptrace & Win32)
 * ========================================================================= */

static size_t arch_sw_bp_bytes(DbgArch arch, uint8_t out[4]) {
    if (arch == DBG_ARCH_X86_64) {
        out[0] = 0xccu;
        return 1u;
    }
    if (arch == DBG_ARCH_RISCV64) {
        out[0] = 0x73u; out[1] = 0x00u; out[2] = 0x10u; out[3] = 0x00u; /* EBREAK */
        return 4u;
    }
#if defined(_WIN32)
    /* Windows ARM64 kernel maps BRK #0xF000 (0xd43e0000) to EXCEPTION_BREAKPOINT */
    out[0] = 0x00u; out[1] = 0x00u; out[2] = 0x3eu; out[3] = 0xd4u;
#else
    /* Linux/POSIX ARM64: BRK #0 (0xd4200000) -> SIGTRAP */
    out[0] = 0x00u; out[1] = 0x00u; out[2] = 0x20u; out[3] = 0xd4u;
#endif
    return 4u;
}

static DbgSwBpSlot *find_sw_bp(DbgTarget *t, uint64_t addr) {
    for (size_t i = 0u; i < t->bp_count; i++) {
        if (t->bps[i].active && t->bps[i].addr == addr) { return &t->bps[i]; }
    }
    return NULL;
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

DbgTarget *dbg_target_new(DbgArch arch_hint) {
    DbgTarget *t = (DbgTarget *)calloc(1u, sizeof(DbgTarget));
    if (t == NULL) { return NULL; }
    t->arch = arch_hint;
    if (t->arch == DBG_ARCH_UNKNOWN) {
#if defined(__aarch64__) || defined(_M_ARM64)
        t->arch = DBG_ARCH_ARM64;
#elif defined(__x86_64__) || defined(_M_X64)
        t->arch = DBG_ARCH_X86_64;
#elif defined(__riscv)
        t->arch = DBG_ARCH_RISCV64;
#endif
    }
    t->sock = DBG_INVALID_SOCK;
    t->spawn_pid = -1;
    t->last_hit_wp = -1;
    return t;
}

void dbg_target_set_output_cb(DbgTarget *t, DbgOutputCb cb, void *userdata) {
    if (t == NULL) { return; }
    t->output_cb = cb;
    t->output_ud = userdata;
}

void dbg_target_set_quiet_stdio(DbgTarget *t, bool quiet) {
    if (t == NULL) { return; }
    t->quiet_stdio = quiet;
}

bool dbg_target_has_sw_bp(const DbgTarget *t, uint64_t addr) {
    if (t == NULL || addr == 0u) { return false; }
    for (size_t i = 0u; i < t->bp_count; i++) {
        if (t->bps[i].active && t->bps[i].addr == addr) { return true; }
    }
    return false;
}

void dbg_target_free(DbgTarget *t) {
    if (t == NULL) { return; }
    if (t->alive) {
        if (t->attached) { dbg_target_detach(t); }
        else { dbg_target_kill(t); }
    }
    if (t->sock != DBG_INVALID_SOCK) {
        dbg_close_sock(t->sock);
        t->sock = DBG_INVALID_SOCK;
    }
#if !defined(_WIN32)
    if (t->spawn_pid > 0) {
        int st = 0;
        (void)waitpid((pid_t)t->spawn_pid, &st, WNOHANG);
        t->spawn_pid = -1;
    }
#else
    for (size_t i = 0u; i < t->win_thread_count; i++) {
        if (t->win_handles[i] != NULL) { CloseHandle(t->win_handles[i]); }
    }
    t->win_thread_count = 0u;
    if (t->h_thread != NULL) { CloseHandle(t->h_thread); }
    if (t->h_proc != NULL) { CloseHandle(t->h_proc); }
#endif
    free(t);
}

bool dbg_target_launch(DbgTarget *t, const char *exe_path,
                       const char *const *prog_args, size_t prog_arg_count,
                       char *err_buf, size_t err_cap) {
    if (t == NULL || exe_path == NULL) { return false; }

#if defined(__APPLE__)
    bool use_arch_x64 = false;
    const char *ds = find_macos_debugserver(t->arch, &use_arch_x64);
    if (ds == NULL) {
        if (err_buf != NULL) {
            (void)snprintf(err_buf, err_cap,
                           "macOS debugserver not found (install Xcode Command Line Tools)");
        }
        return false;
    }
    uint16_t port = pick_free_local_port();
    if (port == 0u) {
        if (err_buf != NULL) { (void)snprintf(err_buf, err_cap, "cannot allocate local TCP port"); }
        return false;
    }
    char host_port[64];
    (void)snprintf(host_port, sizeof(host_port), "127.0.0.1:%u", (unsigned)port);

    pid_t pid = fork();
    if (pid < 0) {
        if (err_buf != NULL) { (void)snprintf(err_buf, err_cap, "fork() failed"); }
        return false;
    }
    if (pid == 0) {
        /* Silence debugserver's own stderr banner (and stdout in DAP mode) */
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (t->quiet_stdio) { (void)dup2(devnull, STDOUT_FILENO); }
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char **argv = (char **)calloc(prog_arg_count + 8u, sizeof(char *));
        if (argv == NULL) { _exit(127); }
        size_t k = 0u;
        if (use_arch_x64) {
            argv[k++] = (char *)(uintptr_t)"/usr/bin/arch";
            argv[k++] = (char *)(uintptr_t)"-x86_64";
        }
        argv[k++] = (char *)(uintptr_t)ds;
        argv[k++] = host_port;
        argv[k++] = (char *)(uintptr_t)exe_path;
        for (size_t i = 0u; i < prog_arg_count; i++) {
            argv[k++] = (char *)(uintptr_t)prog_args[i];
        }
        argv[k] = NULL;
        (void)execv(argv[0], argv);
        _exit(127);
    }
    t->spawn_pid = (int)pid;
    return rsp_connect_tcp(t, "127.0.0.1", port, 80, err_buf, err_cap);

#elif defined(__linux__)
    pid_t pid = fork();
    if (pid < 0) {
        if (err_buf != NULL) { (void)snprintf(err_buf, err_cap, "fork() failed"); }
        return false;
    }
    if (pid == 0) {
        if (t->quiet_stdio) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                (void)dup2(devnull, STDIN_FILENO);
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) { _exit(126); }
        char **argv = (char **)calloc(prog_arg_count + 2u, sizeof(char *));
        if (argv == NULL) { _exit(127); }
        argv[0] = (char *)(uintptr_t)exe_path;
        for (size_t i = 0u; i < prog_arg_count; i++) {
            argv[i + 1u] = (char *)(uintptr_t)prog_args[i];
        }
        argv[prog_arg_count + 1u] = NULL;
        (void)execv(exe_path, argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        if (err_buf != NULL) { (void)snprintf(err_buf, err_cap, "failed to start tracee"); }
        return false;
    }
    t->backend = DBG_BE_PTRACE;
    t->pid = (uint64_t)pid;
    t->cur_tid = (uint64_t)pid;
    t->alive = true;
    (void)ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)(uintptr_t)PTRACE_O_TRACECLONE);
    pt_add_tid(t, (uint64_t)pid, true);
    return true;

#elif defined(_WIN32)
    /* Build command line string */
    size_t clen = strlen(exe_path) + 4u;
    for (size_t i = 0u; i < prog_arg_count; i++) { clen += strlen(prog_args[i]) + 4u; }
    char *cmdline = (char *)malloc(clen + 1u);
    if (cmdline == NULL) { return false; }
    size_t pos = (size_t)snprintf(cmdline, clen + 1u, "\"%s\"", exe_path);
    for (size_t i = 0u; i < prog_arg_count; i++) {
        pos += (size_t)snprintf(cmdline + pos, clen + 1u - pos, " \"%s\"", prog_args[i]);
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    HANDLE h_nul = INVALID_HANDLE_VALUE;
    BOOL inherit_handles = FALSE;
    if (t->quiet_stdio) {
        SECURITY_ATTRIBUTES sa;
        memset(&sa, 0, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        h_nul = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h_nul != INVALID_HANDLE_VALUE) {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = h_nul;
            si.hStdOutput = h_nul;
            si.hStdError = h_nul;
            inherit_handles = TRUE;
        }
    }
    BOOL ok = CreateProcessA(exe_path, cmdline, NULL, NULL, inherit_handles,
                             DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    if (h_nul != INVALID_HANDLE_VALUE) { CloseHandle(h_nul); }
    free(cmdline);
    if (!ok) {
        if (err_buf != NULL) {
            (void)snprintf(err_buf, err_cap, "CreateProcess failed (err=%lu)",
                           (unsigned long)GetLastError());
        }
        return false;
    }
    t->backend = DBG_BE_WIN32;
    t->pid = (uint64_t)pi.dwProcessId;
    t->cur_tid = (uint64_t)pi.dwThreadId;
    t->h_proc = pi.hProcess;
    t->h_thread = pi.hThread;
    win_add_thread(t, pi.dwThreadId, pi.hThread);
    t->alive = true;

    /* Pump until initial CREATE_PROCESS_DEBUG_EVENT + loader breakpoint */
    DEBUG_EVENT ev;
    while (WaitForDebugEvent(&ev, 5000u)) {
        t->last_tid = ev.dwThreadId;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            t->cached_load_base = (uint64_t)(uintptr_t)ev.u.CreateProcessInfo.lpBaseOfImage;
            if (ev.u.CreateProcessInfo.hFile != NULL) {
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            continue;
        }
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (ev.u.LoadDll.hFile != NULL) { CloseHandle(ev.u.LoadDll.hFile); }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            continue;
        }
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
            ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
            t->has_pending_event = true;
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    return true;
#else
    (void)prog_args; (void)prog_arg_count;
    if (err_buf != NULL) { (void)snprintf(err_buf, err_cap, "native launch unsupported on host"); }
    return false;
#endif
}

bool dbg_target_attach(DbgTarget *t, uint64_t pid, char *err_buf, size_t err_cap) {
    if (t == NULL || pid == 0u) { return false; }
    t->attached = true;

#if defined(__APPLE__)
    bool use_arch_x64 = false;
    const char *ds = find_macos_debugserver(t->arch, &use_arch_x64);
    if (ds == NULL) {
        if (err_buf != NULL) { (void)snprintf(err_buf, err_cap, "macOS debugserver not found"); }
        return false;
    }
    uint16_t port = pick_free_local_port();
    char host_port[64], att_arg[64];
    (void)snprintf(host_port, sizeof(host_port), "127.0.0.1:%u", (unsigned)port);
    (void)snprintf(att_arg, sizeof(att_arg), "--attach=%llu", (unsigned long long)pid);
    pid_t child = fork();
    if (child < 0) { return false; }
    if (child == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (t->quiet_stdio) { (void)dup2(devnull, STDOUT_FILENO); }
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char *argv[6];
        size_t k = 0u;
        if (use_arch_x64) {
            argv[k++] = (char *)(uintptr_t)"/usr/bin/arch";
            argv[k++] = (char *)(uintptr_t)"-x86_64";
        }
        argv[k++] = (char *)(uintptr_t)ds;
        argv[k++] = host_port;
        argv[k++] = att_arg;
        argv[k] = NULL;
        (void)execv(argv[0], argv);
        _exit(127);
    }
    t->spawn_pid = (int)child;
    t->pid = pid;
    return rsp_connect_tcp(t, "127.0.0.1", port, 80, err_buf, err_cap);

#elif defined(__linux__)
    if (ptrace(PTRACE_ATTACH, (pid_t)pid, NULL, NULL) != 0) {
        if (err_buf != NULL) {
            (void)snprintf(err_buf, err_cap, "ptrace(ATTACH, %llu) failed: %s",
                           (unsigned long long)pid, strerror(errno));
        }
        return false;
    }
    int status = 0;
    if (waitpid((pid_t)pid, &status, 0) < 0) { return false; }
    t->backend = DBG_BE_PTRACE;
    t->pid = pid;
    t->cur_tid = pid;
    t->alive = true;
    (void)ptrace(PTRACE_SETOPTIONS, (pid_t)pid, NULL, (void *)(uintptr_t)PTRACE_O_TRACECLONE);
    pt_add_tid(t, pid, true);
    pt_sync_proc_threads(t, true);
    return true;

#elif defined(_WIN32)
    if (!DebugActiveProcess((DWORD)pid)) {
        if (err_buf != NULL) {
            (void)snprintf(err_buf, err_cap, "DebugActiveProcess(%llu) failed (err=%lu)",
                           (unsigned long long)pid, (unsigned long)GetLastError());
        }
        return false;
    }
    t->backend = DBG_BE_WIN32;
    t->pid = pid;
    t->h_proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, (DWORD)pid);
    t->alive = true;

    /* Pump until initial CREATE_PROCESS_DEBUG_EVENT + attach breakpoint */
    DEBUG_EVENT ev;
    while (WaitForDebugEvent(&ev, 5000u)) {
        t->last_tid = ev.dwThreadId;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            t->cached_load_base = (uint64_t)(uintptr_t)ev.u.CreateProcessInfo.lpBaseOfImage;
            if (ev.u.CreateProcessInfo.hThread != NULL && t->h_thread == NULL) {
                DuplicateHandle(GetCurrentProcess(), ev.u.CreateProcessInfo.hThread,
                                GetCurrentProcess(), &t->h_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
                t->cur_tid = (uint64_t)ev.dwThreadId;
            }
            win_add_thread(t, ev.dwThreadId, ev.u.CreateProcessInfo.hThread);
            if (ev.u.CreateProcessInfo.hFile != NULL) {
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            continue;
        }
        if (ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
            win_add_thread(t, ev.dwThreadId, ev.u.CreateThread.hThread);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            continue;
        }
        if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
            win_remove_thread(t, ev.dwThreadId);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            continue;
        }
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (ev.u.LoadDll.hFile != NULL) { CloseHandle(ev.u.LoadDll.hFile); }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            continue;
        }
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
            ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
            t->has_pending_event = true;
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    return true;
#else
    (void)err_buf; (void)err_cap;
    return false;
#endif
}

bool dbg_target_connect_remote(DbgTarget *t, const char *host_port,
                               char *err_buf, size_t err_cap) {
    if (t == NULL || host_port == NULL) { return false; }
    char host[256];
    uint16_t port = 1234u;
    const char *colon = strrchr(host_port, ':');
    if (colon != NULL) {
        size_t hlen = (size_t)(colon - host_port);
        if (hlen == 0u) { (void)snprintf(host, sizeof(host), "127.0.0.1"); }
        else {
            if (hlen >= sizeof(host)) { hlen = sizeof(host) - 1u; }
            memcpy(host, host_port, hlen);
            host[hlen] = '\0';
        }
        port = (uint16_t)strtoul(colon + 1, NULL, 10);
    } else {
        (void)snprintf(host, sizeof(host), "127.0.0.1");
        port = (uint16_t)strtoul(host_port, NULL, 10);
    }
    return rsp_connect_tcp(t, host, port, 10, err_buf, err_cap);
}

bool dbg_target_get_load_base(DbgTarget *t, const char *exe_path, uint64_t *out_load_base) {
    if (t == NULL || out_load_base == NULL) { return false; }
    if (t->cached_load_base != 0u) {
        *out_load_base = t->cached_load_base;
        return true;
    }
    if (t->backend == DBG_BE_RSP) {
        char *rep = NULL;
        /* Apple debugserver JSON query for loaded images (main executable is first image) */
        if (rsp_xfer(t, "jGetLoadedDynamicLibrariesInfos:{\"fetch_all_solibs\":true}", &rep) &&
            rep != NULL) {
            const char *la = strstr(rep, "\"load_address\":");
            if (la != NULL) {
                uint64_t base = (uint64_t)strtoull(la + 15, NULL, 0);
                if (base != 0u) {
                    t->cached_load_base = base;
                    *out_load_base = base;
                    free(rep);
                    return true;
                }
            }
            free(rep);
            rep = NULL;
        }
        /* Standard GDB RSP qOffsets (QEMU user-mode / gdbserver PIE load base) */
        if (rsp_xfer(t, "qOffsets", &rep) && rep != NULL) {
            const char *tp = strstr(rep, "TextSeg=");
            if (tp != NULL) { tp += 8; }
            else {
                tp = strstr(rep, "Text=");
                if (tp != NULL) { tp += 5; }
            }
            if (tp != NULL) {
                uint64_t base = (uint64_t)strtoull(tp, NULL, 16);
                if (base != 0u) {
                    t->cached_load_base = base;
                    *out_load_base = base;
                    free(rep);
                    return true;
                }
            }
            free(rep);
            rep = NULL;
        }
        return false;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE && t->pid != 0u) {
        char mpath[64];
        (void)snprintf(mpath, sizeof(mpath), "/proc/%llu/maps", (unsigned long long)t->pid);
        FILE *fp = fopen(mpath, "r");
        if (fp == NULL) { return false; }
        char line[1024];
        const char *bname = exe_path != NULL ? strrchr(exe_path, '/') : NULL;
        bname = bname != NULL ? bname + 1 : (exe_path != NULL ? exe_path : "");
        uint64_t first_base = 0u;
        while (fgets(line, sizeof(line), fp) != NULL) {
            unsigned long long start = 0u;
            if (sscanf(line, "%llx-", &start) == 1) {
                if (first_base == 0u) { first_base = (uint64_t)start; }
                if (bname[0] != '\0' && strstr(line, bname) != NULL) {
                    t->cached_load_base = (uint64_t)start;
                    *out_load_base = (uint64_t)start;
                    fclose(fp);
                    return true;
                }
            }
        }
        fclose(fp);
        if (first_base != 0u) {
            t->cached_load_base = first_base;
            *out_load_base = first_base;
            return true;
        }
    }
#else
    (void)exe_path;
#endif
    return false;
}

DbgArch dbg_target_arch(const DbgTarget *t) { return t != NULL ? t->arch : DBG_ARCH_UNKNOWN; }
uint64_t dbg_target_pid(const DbgTarget *t) { return t != NULL ? t->pid : 0u; }
uint64_t dbg_target_current_thread(const DbgTarget *t) { return t != NULL ? t->cur_tid : 0u; }
bool dbg_target_is_alive(const DbgTarget *t) { return t != NULL && t->alive; }

const char *dbg_target_backend_name(const DbgTarget *t) {
    if (t == NULL) { return "none"; }
    switch (t->backend) {
    case DBG_BE_RSP:
#if defined(__APPLE__)
        if (t->spawn_pid > 0) { return "macOS debugserver (RSP)"; }
#endif
        return "GDB RSP";
    case DBG_BE_PTRACE: return "Linux ptrace";
    case DBG_BE_WIN32:  return "Win32 Debug API";
    default:            return "none";
    }
}

bool dbg_target_read_mem(DbgTarget *t, uint64_t addr, void *buf, size_t len) {
    if (t == NULL || buf == NULL || len == 0u || !t->alive) { return false; }
    if (t->backend == DBG_BE_RSP) {
        uint8_t *dst = (uint8_t *)buf;
        size_t off = 0u;
        while (off < len) {
            size_t chunk = len - off;
            if (chunk > 512u) { chunk = 512u; }
            char req[64];
            (void)snprintf(req, sizeof(req), "m%llx,%zx",
                           (unsigned long long)(addr + off), chunk);
            char *rep = NULL;
            if (!rsp_xfer(t, req, &rep) || rep == NULL || rep[0] == 'E' || rep[0] == '\0') {
                free(rep);
                return false;
            }
            size_t got = hex_decode(rep, dst + off, chunk);
            free(rep);
            if (got == 0u) { return false; }
            off += got;
        }
        return true;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        return ptrace_read_mem_impl((pid_t)t->pid, addr, buf, len);
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32 && t->h_proc != NULL) {
        SIZE_T nr = 0;
        return ReadProcessMemory(t->h_proc, (LPCVOID)(uintptr_t)addr, buf, len, &nr) && nr == len;
    }
#endif
    return false;
}

bool dbg_target_write_mem(DbgTarget *t, uint64_t addr, const void *buf, size_t len) {
    if (t == NULL || buf == NULL || len == 0u || !t->alive) { return false; }
    if (t->backend == DBG_BE_RSP) {
        const uint8_t *src = (const uint8_t *)buf;
        size_t off = 0u;
        while (off < len) {
            size_t chunk = len - off;
            if (chunk > 256u) { chunk = 256u; }
            char req[600];
            int hdr = snprintf(req, sizeof(req), "M%llx,%zx:",
                               (unsigned long long)(addr + off), chunk);
            hex_encode(src + off, chunk, req + hdr);
            char *rep = NULL;
            bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
            free(rep);
            if (!ok) { return false; }
            off += chunk;
        }
        return true;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        return ptrace_write_mem_impl((pid_t)t->pid, addr, buf, len);
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32 && t->h_proc != NULL) {
        SIZE_T nw = 0;
        BOOL ok = WriteProcessMemory(t->h_proc, (LPVOID)(uintptr_t)addr, buf, len, &nw) && nw == len;
        if (ok) { FlushInstructionCache(t->h_proc, (LPCVOID)(uintptr_t)addr, len); }
        return ok != FALSE;
    }
#endif
    return false;
}

bool dbg_target_read_regs(DbgTarget *t, DbgRegs *out) {
    if (t == NULL || out == NULL || !t->alive) { return false; }
    memset(out, 0, sizeof(*out));
    out->arch = t->arch;

    if (t->backend == DBG_BE_RSP) {
        const DbgRspRegMap *m = &t->regmap;
        char *rep = NULL;
        if (rsp_xfer(t, "g", &rep) && rep != NULL && rep[0] != '\0' && rep[0] != 'E') {
            size_t blen = strlen(rep) / 2u;
            uint8_t *raw = (uint8_t *)malloc(blen + 8u);
            if (raw == NULL) { free(rep); return false; }
            size_t nbytes = hex_decode(rep, raw, blen);
            free(rep);

            for (int i = 0; i < 32; i++) {
                if (m->gpr_off[i] >= 0 && (size_t)(m->gpr_off[i] + m->gpr_sz[i]) <= nbytes) {
                    out->gpr[i] = rd_le_val(raw + m->gpr_off[i], m->gpr_sz[i]);
                }
            }
            if (m->pc_off >= 0 && (size_t)(m->pc_off + m->pc_sz) <= nbytes) {
                out->pc = rd_le_val(raw + m->pc_off, m->pc_sz);
            }
            if (m->sp_off >= 0 && (size_t)(m->sp_off + m->sp_sz) <= nbytes) {
                out->sp = rd_le_val(raw + m->sp_off, m->sp_sz);
            }
            if (m->fp_off >= 0 && (size_t)(m->fp_off + m->fp_sz) <= nbytes) {
                out->fp = rd_le_val(raw + m->fp_off, m->fp_sz);
            }
            if (m->lr_off >= 0 && (size_t)(m->lr_off + m->lr_sz) <= nbytes) {
                out->lr = rd_le_val(raw + m->lr_off, m->lr_sz);
            }
            if (m->flags_off >= 0 && (size_t)(m->flags_off + m->flags_sz) <= nbytes) {
                out->flags = rd_le_val(raw + m->flags_off, m->flags_sz);
            }
            if (t->arch == DBG_ARCH_ARM64) {
#if defined(__APPLE__)
                const uint64_t pac_mask = 0x00007fffffffffffULL;
#else
                const uint64_t pac_mask = 0x0000ffffffffffffULL;
#endif
                out->pc &= pac_mask;
                out->lr &= pac_mask;
                out->fp &= pac_mask;
                out->sp &= pac_mask;
                out->gpr[29] &= pac_mask;
                out->gpr[30] &= pac_mask;
                out->gpr[31] &= pac_mask;
            }
            free(raw);
            return true;
        }
        free(rep);

        /* Fallback for stubs like Apple debugserver that use per-register 'p<hex>' */
        bool any = false;
        if (rsp_read_single_reg(t, m->pc_idx, m->pc_sz, &out->pc)) { any = true; }
        (void)rsp_read_single_reg(t, m->sp_idx, m->sp_sz, &out->sp);
        (void)rsp_read_single_reg(t, m->fp_idx, m->fp_sz, &out->fp);
        (void)rsp_read_single_reg(t, m->lr_idx, m->lr_sz, &out->lr);
        (void)rsp_read_single_reg(t, m->flags_idx, m->flags_sz, &out->flags);
        for (int i = 0; i < 32; i++) {
            if (m->gpr_idx[i] >= 0) {
                (void)rsp_read_single_reg(t, m->gpr_idx[i], m->gpr_sz[i], &out->gpr[i]);
            }
        }
        if (t->arch == DBG_ARCH_ARM64) {
#if defined(__APPLE__)
            const uint64_t pac_mask = 0x00007fffffffffffULL;
#else
            const uint64_t pac_mask = 0x0000ffffffffffffULL;
#endif
            out->pc &= pac_mask;
            out->lr &= pac_mask;
            out->fp &= pac_mask;
            out->sp &= pac_mask;
            out->gpr[29] &= pac_mask;
            out->gpr[30] &= pac_mask;
            out->gpr[31] &= pac_mask;
        }
        return any;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        return ptrace_get_regs_impl(t, out);
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32) {
        HANDLE hth = win_find_thread_handle(t, (DWORD)t->cur_tid);
        if (hth == NULL) { return false; }
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(hth, &ctx)) { return false; }
#if defined(_M_ARM64)
        for (int i = 0; i < 29; i++) { out->gpr[i] = ctx.X[i]; }
        out->gpr[29] = ctx.Fp; out->fp = ctx.Fp;
        out->gpr[30] = ctx.Lr; out->lr = ctx.Lr;
        out->gpr[31] = ctx.Sp; out->sp = ctx.Sp;
        out->pc = ctx.Pc;
        out->flags = ctx.Cpsr;
#elif defined(_M_X64)
        out->gpr[0] = ctx.Rax; out->gpr[1] = ctx.Rdx; out->gpr[2] = ctx.Rcx; out->gpr[3] = ctx.Rbx;
        out->gpr[4] = ctx.Rsi; out->gpr[5] = ctx.Rdi; out->gpr[6] = ctx.Rbp; out->gpr[7] = ctx.Rsp;
        out->gpr[8] = ctx.R8;  out->gpr[9] = ctx.R9;  out->gpr[10] = ctx.R10; out->gpr[11] = ctx.R11;
        out->gpr[12] = ctx.R12; out->gpr[13] = ctx.R13; out->gpr[14] = ctx.R14; out->gpr[15] = ctx.R15;
        out->fp = ctx.Rbp; out->sp = ctx.Rsp; out->pc = ctx.Rip; out->flags = ctx.EFlags;
#endif
        return true;
    }
#endif
    return false;
}

bool dbg_target_write_regs(DbgTarget *t, const DbgRegs *regs) {
    if (t == NULL || regs == NULL || !t->alive) { return false; }
    if (t->backend == DBG_BE_RSP) {
        char *rep = NULL;
        if (!rsp_xfer(t, "g", &rep) || rep == NULL || rep[0] == 'E') { free(rep); return false; }
        size_t blen = strlen(rep) / 2u;
        uint8_t *raw = (uint8_t *)malloc(blen + 8u);
        if (raw == NULL) { free(rep); return false; }
        size_t nbytes = hex_decode(rep, raw, blen);
        free(rep);

        const DbgRspRegMap *m = &t->regmap;
        if (m->pc_off >= 0 && (size_t)(m->pc_off + m->pc_sz) <= nbytes) {
            wr_le_val(raw + m->pc_off, m->pc_sz, regs->pc);
        }
        char *cmd = (char *)malloc(nbytes * 2u + 2u);
        if (cmd == NULL) { free(raw); return false; }
        cmd[0] = 'G';
        hex_encode(raw, nbytes, cmd + 1);
        free(raw);
        bool ok = rsp_xfer(t, cmd, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
        free(cmd);
        free(rep);
        return ok;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        return ptrace_set_pc_impl(t, regs->pc);
    }
#endif
    return false;
}

bool dbg_target_set_sw_bp(DbgTarget *t, uint64_t addr) {
    if (t == NULL || !t->alive || addr == 0u) { return false; }
    if (find_sw_bp(t, addr) != NULL) { return true; }
    if (t->bp_count >= 256u) { return false; }
    if (t->backend == DBG_BE_RSP) {
        char req[64];
        unsigned kind = (t->arch == DBG_ARCH_X86_64) ? 1u : 4u;
        (void)snprintf(req, sizeof(req), "Z0,%llx,%u", (unsigned long long)addr, kind);
        char *rep = NULL;
        bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
        free(rep);
        if (!ok) { return false; }
        DbgSwBpSlot *s = &t->bps[t->bp_count++];
        memset(s, 0, sizeof(*s));
        s->addr = addr;
        s->len = kind;
        s->active = true;
        return true;
    }
    uint8_t trap[4];
    size_t tlen = arch_sw_bp_bytes(t->arch, trap);
    uint8_t orig[4];
    if (!dbg_target_read_mem(t, addr, orig, tlen)) { return false; }
    if (!dbg_target_write_mem(t, addr, trap, tlen)) { return false; }
    DbgSwBpSlot *s = &t->bps[t->bp_count++];
    s->addr = addr;
    memcpy(s->saved, orig, tlen);
    s->len = tlen;
    s->active = true;
    return true;
}

bool dbg_target_clear_sw_bp(DbgTarget *t, uint64_t addr) {
    if (t == NULL || !t->alive) { return false; }
    DbgSwBpSlot *s = find_sw_bp(t, addr);
    if (t->backend == DBG_BE_RSP) {
        char req[64];
        unsigned kind = (t->arch == DBG_ARCH_X86_64) ? 1u : 4u;
        (void)snprintf(req, sizeof(req), "z0,%llx,%u", (unsigned long long)addr, kind);
        char *rep = NULL;
        bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
        free(rep);
        if (s != NULL) { s->active = false; }
        return ok;
    }
    if (s == NULL) { return true; }
    (void)dbg_target_write_mem(t, addr, s->saved, s->len);
    s->active = false;
    return true;
}

#if (defined(__linux__) && defined(__x86_64__)) || (defined(_WIN32) && defined(_M_X64))
static uint64_t x86_wp_len_bits(size_t sz) {
    if (sz == 1u) { return 0u; }
    if (sz == 2u) { return 1u; }
    if (sz == 8u) { return 2u; }
    return 3u; /* 4 bytes */
}
#endif

#if defined(__linux__)
#if defined(__x86_64__)
static inline uintptr_t x86_dr_off(unsigned idx) {
    return (uintptr_t)(offsetof(struct user, u_debugreg) +
                       (size_t)idx * sizeof(((struct user *)0)->u_debugreg[0]));
}
#endif

static void pt_apply_hw_wps_to_tid(DbgTarget *t, pid_t tid) {
#if defined(__aarch64__) && defined(NT_ARM_HW_WATCH)
    struct user_hwdebug_state hw;
    memset(&hw, 0, sizeof(hw));
    struct iovec iov = { &hw, sizeof(hw) };
    if (ptrace(PTRACE_GETREGSET, tid, (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov) != 0) {
        return;
    }
    unsigned nslots = hw.dbg_info & 0xffu;
    if (nslots == 0u || nslots > 4u) { nslots = (nslots == 0u) ? 1u : 4u; }
    for (unsigned i = 0u; i < nslots; i++) {
        if (t->wps[i].active) {
            uint64_t addr = t->wps[i].addr;
            size_t sz = t->wps[i].size;
            uint64_t aligned = addr & ~(uint64_t)7u;
            unsigned off = (unsigned)(addr & 7u);
            uint32_t bas = (uint32_t)(((1u << sz) - 1u) << off) & 0xffu;
            hw.dbg_regs[i].addr = aligned;
            hw.dbg_regs[i].ctrl = 1u | (2u << 1) | (2u << 3) | (bas << 5);
        } else {
            hw.dbg_regs[i].addr = 0u;
            hw.dbg_regs[i].ctrl = 0u;
        }
    }
    iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) +
                  (size_t)nslots * sizeof(hw.dbg_regs[0]);
    (void)ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov);
#elif defined(__x86_64__)
    uint64_t dr7 = 0u;
    for (unsigned i = 0u; i < 4u; i++) {
        if (t->wps[i].active) {
            (void)ptrace(PTRACE_POKEUSER, tid,
                         (void *)x86_dr_off(i),
                         (void *)(uintptr_t)t->wps[i].addr);
            unsigned shift = 16u + i * 4u;
            uint64_t cfg = 1ULL | (x86_wp_len_bits(t->wps[i].size) << 2);
            dr7 |= (cfg << shift) | (1ULL << (i * 2u));
        } else {
            (void)ptrace(PTRACE_POKEUSER, tid,
                         (void *)x86_dr_off(i), NULL);
        }
    }
    (void)ptrace(PTRACE_POKEUSER, tid,
                 (void *)x86_dr_off(7u),
                 (void *)(uintptr_t)dr7);
    (void)ptrace(PTRACE_POKEUSER, tid,
                 (void *)x86_dr_off(6u), NULL);
#else
    (void)t; (void)tid;
#endif
}
#endif

bool dbg_target_set_hw_wp(DbgTarget *t, uint64_t addr, size_t size) {
    if (t == NULL || !t->alive || addr == 0u) { return false; }
    if (t->backend == DBG_BE_RSP) {
        char req[64];
        size_t sz = (size == 1u || size == 2u || size == 4u || size == 8u) ? size : 4u;
        (void)snprintf(req, sizeof(req), "Z2,%llx,%zx", (unsigned long long)addr, sz);
        char *rep = NULL;
        bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
        free(rep);
        if (ok) {
            for (int wi = 0; wi < 4; wi++) {
                if (!t->wps[wi].active) {
                    t->wps[wi].addr = addr;
                    t->wps[wi].size = sz;
                    t->wps[wi].active = true;
                    break;
                }
            }
        }
        return ok;
    }
#if defined(__linux__) && defined(__aarch64__) && defined(NT_ARM_HW_WATCH)
    if (t->backend == DBG_BE_PTRACE) {
        struct user_hwdebug_state hw;
        memset(&hw, 0, sizeof(hw));
        struct iovec iov = { &hw, sizeof(hw) };
        if (ptrace(PTRACE_GETREGSET, (pid_t)t->pid, (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov) != 0) {
            return false;
        }
        unsigned nslots = hw.dbg_info & 0xffu;
        if (nslots == 0u || nslots > 4u) { nslots = (nslots == 0u) ? 1u : 4u; }
        size_t sz = (size == 1u || size == 2u || size == 4u || size == 8u) ? size : 4u;
        uint64_t aligned = addr & ~(uint64_t)7u;
        unsigned off = (unsigned)(addr & 7u);
        uint32_t bas = (uint32_t)(((1u << sz) - 1u) << off) & 0xffu;
        /* E=1 (bit 0), PAC=2 EL0 (bits 2:1), LSC=2 store (bits 4:3), BAS (bits 12:5) */
        uint32_t ctrl = 1u | (2u << 1) | (2u << 3) | (bas << 5);
        for (unsigned i = 0u; i < nslots; i++) {
            if ((hw.dbg_regs[i].ctrl & 1u) == 0u) {
                hw.dbg_regs[i].addr = aligned;
                hw.dbg_regs[i].ctrl = ctrl;
                iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) +
                              (size_t)(i + 1u) * sizeof(hw.dbg_regs[0]);
                if (ptrace(PTRACE_SETREGSET, pt_active_tid(t),
                           (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov) == 0) {
                    t->wps[i].addr = addr;
                    t->wps[i].size = sz;
                    t->wps[i].active = true;
                    for (size_t ti = 0u; ti < t->pt_tid_count; ti++) {
                        if ((pid_t)t->pt_tids[ti] != pt_active_tid(t)) {
                            pt_apply_hw_wps_to_tid(t, (pid_t)t->pt_tids[ti]);
                        }
                    }
                    return true;
                }
                return false;
            }
        }
    }
#elif defined(__linux__) && defined(__x86_64__)
    if (t->backend == DBG_BE_PTRACE) {
        size_t sz = (size == 1u || size == 2u || size == 4u || size == 8u) ? size : 4u;
        errno = 0;
        long dr7_l = ptrace(PTRACE_PEEKUSER, (pid_t)t->pid,
                            (void *)x86_dr_off(7u), NULL);
        if (dr7_l == -1 && errno != 0) { return false; }
        uint64_t dr7 = (uint64_t)dr7_l;
        for (unsigned i = 0u; i < 4u; i++) {
            if (!t->wps[i].active && (dr7 & (1ULL << (i * 2u))) == 0u) {
                if (ptrace(PTRACE_POKEUSER, (pid_t)t->pid,
                           (void *)x86_dr_off(i),
                           (void *)(uintptr_t)addr) != 0) {
                    return false;
                }
                unsigned shift = 16u + i * 4u;
                uint64_t cfg = 1ULL | (x86_wp_len_bits(sz) << 2); /* R/W=01 (write) */
                dr7 &= ~(0xfULL << shift);
                dr7 |= (cfg << shift);
                dr7 |= (1ULL << (i * 2u)); /* local enable L0..L3 */
                if (ptrace(PTRACE_POKEUSER, (pid_t)t->pid,
                           (void *)x86_dr_off(7u),
                           (void *)(uintptr_t)dr7) != 0) {
                    return false;
                }
                (void)ptrace(PTRACE_POKEUSER, (pid_t)t->pid,
                             (void *)x86_dr_off(6u), NULL);
                t->wps[i].addr = addr;
                t->wps[i].size = sz;
                t->wps[i].active = true;
                for (size_t ti = 0u; ti < t->pt_tid_count; ti++) {
                    if ((pid_t)t->pt_tids[ti] != (pid_t)t->pid) {
                        pt_apply_hw_wps_to_tid(t, (pid_t)t->pt_tids[ti]);
                    }
                }
                return true;
            }
        }
    }
#elif defined(_WIN32)
    if (t->backend == DBG_BE_WIN32 && t->h_thread != NULL) {
        size_t sz = (size == 1u || size == 2u || size == 4u || size == 8u) ? size : 4u;
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(t->h_thread, &ctx)) { return false; }
#if defined(_M_ARM64)
        unsigned nslots = (unsigned)(sizeof(ctx.Wcr) / sizeof(ctx.Wcr[0]));
        if (nslots > 4u) { nslots = 4u; }
        uint64_t aligned = addr & ~(uint64_t)7u;
        unsigned off = (unsigned)(addr & 7u);
        uint32_t bas = (uint32_t)(((1u << sz) - 1u) << off) & 0xffu;
        /* E=1 (bit 0), PAC=2 EL0 (bits 2:1), LSC=2 store (bits 4:3), BAS (bits 12:5) */
        DWORD ctrl = (DWORD)(1u | (2u << 1) | (2u << 3) | (bas << 5));
        for (unsigned i = 0u; i < nslots; i++) {
            if (!t->wps[i].active && (ctx.Wcr[i] & 1u) == 0u) {
                ctx.Wvr[i] = (DWORD64)aligned;
                ctx.Wcr[i] = ctrl;
                if (SetThreadContext(t->h_thread, &ctx)) {
                    t->wps[i].addr = addr;
                    t->wps[i].size = sz;
                    t->wps[i].active = true;
                    return true;
                }
                return false;
            }
        }
#elif defined(_M_X64)
        DWORD64 *drs[4] = { &ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3 };
        for (unsigned i = 0u; i < 4u; i++) {
            if (!t->wps[i].active && (ctx.Dr7 & (1ULL << (i * 2u))) == 0u) {
                *drs[i] = (DWORD64)addr;
                unsigned shift = 16u + i * 4u;
                uint64_t cfg = 1ULL | (x86_wp_len_bits(sz) << 2);
                ctx.Dr7 &= ~(0xfULL << shift);
                ctx.Dr7 |= (cfg << shift);
                ctx.Dr7 |= (1ULL << (i * 2u));
                ctx.Dr6 &= ~0xfULL;
                if (SetThreadContext(t->h_thread, &ctx)) {
                    t->wps[i].addr = addr;
                    t->wps[i].size = sz;
                    t->wps[i].active = true;
                    return true;
                }
                return false;
            }
        }
#endif
    }
#endif
    return false;
}

bool dbg_target_clear_hw_wp(DbgTarget *t, uint64_t addr, size_t size) {
    if (t == NULL || !t->alive) { return false; }
    if (t->backend == DBG_BE_RSP) {
        char req[64];
        size_t sz = (size == 1u || size == 2u || size == 4u || size == 8u) ? size : 4u;
        (void)snprintf(req, sizeof(req), "z2,%llx,%zx", (unsigned long long)addr, sz);
        char *rep = NULL;
        bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
        free(rep);
        if (ok) {
            for (int wi = 0; wi < 4; wi++) {
                if (t->wps[wi].active && t->wps[wi].addr == addr &&
                    (size == 0u || t->wps[wi].size == sz)) {
                    t->wps[wi].active = false;
                    break;
                }
            }
        }
        return ok;
    }
#if defined(__linux__) && defined(__aarch64__) && defined(NT_ARM_HW_WATCH)
    if (t->backend == DBG_BE_PTRACE) {
        (void)size;
        struct user_hwdebug_state hw;
        memset(&hw, 0, sizeof(hw));
        struct iovec iov = { &hw, sizeof(hw) };
        if (ptrace(PTRACE_GETREGSET, (pid_t)t->pid, (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov) != 0) {
            return false;
        }
        unsigned nslots = hw.dbg_info & 0xffu;
        if (nslots == 0u || nslots > 4u) { nslots = (nslots == 0u) ? 1u : 4u; }
        uint64_t aligned = addr & ~(uint64_t)7u;
        for (unsigned i = 0u; i < nslots; i++) {
            if ((hw.dbg_regs[i].ctrl & 1u) != 0u && hw.dbg_regs[i].addr == aligned) {
                hw.dbg_regs[i].addr = 0u;
                hw.dbg_regs[i].ctrl = 0u;
                iov.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) +
                              (size_t)(i + 1u) * sizeof(hw.dbg_regs[0]);
                if (ptrace(PTRACE_SETREGSET, pt_active_tid(t),
                           (void *)(uintptr_t)NT_ARM_HW_WATCH, &iov) == 0) {
                    t->wps[i].active = false;
                    if (t->last_hit_wp == (int)i) { t->last_hit_wp = -1; }
                    for (size_t ti = 0u; ti < t->pt_tid_count; ti++) {
                        if ((pid_t)t->pt_tids[ti] != pt_active_tid(t)) {
                            pt_apply_hw_wps_to_tid(t, (pid_t)t->pt_tids[ti]);
                        }
                    }
                    return true;
                }
                return false;
            }
        }
    }
#elif defined(__linux__) && defined(__x86_64__)
    if (t->backend == DBG_BE_PTRACE) {
        (void)size;
        errno = 0;
        long dr7_l = ptrace(PTRACE_PEEKUSER, (pid_t)t->pid,
                            (void *)x86_dr_off(7u), NULL);
        if (dr7_l == -1 && errno != 0) { return false; }
        uint64_t dr7 = (uint64_t)dr7_l;
        for (unsigned i = 0u; i < 4u; i++) {
            if (t->wps[i].active && t->wps[i].addr == addr) {
                unsigned shift = 16u + i * 4u;
                dr7 &= ~(1ULL << (i * 2u));
                dr7 &= ~(0xfULL << shift);
                (void)ptrace(PTRACE_POKEUSER, (pid_t)t->pid,
                             (void *)x86_dr_off(i), NULL);
                (void)ptrace(PTRACE_POKEUSER, (pid_t)t->pid,
                             (void *)x86_dr_off(7u),
                             (void *)(uintptr_t)dr7);
                t->wps[i].active = false;
                if (t->last_hit_wp == (int)i) { t->last_hit_wp = -1; }
                for (size_t ti = 0u; ti < t->pt_tid_count; ti++) {
                    if ((pid_t)t->pt_tids[ti] != (pid_t)t->pid) {
                        pt_apply_hw_wps_to_tid(t, (pid_t)t->pt_tids[ti]);
                    }
                }
                return true;
            }
        }
    }
#elif defined(_WIN32)
    if (t->backend == DBG_BE_WIN32 && t->h_thread != NULL) {
        (void)size;
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(t->h_thread, &ctx)) { return false; }
#if defined(_M_ARM64)
        unsigned nslots = (unsigned)(sizeof(ctx.Wcr) / sizeof(ctx.Wcr[0]));
        if (nslots > 4u) { nslots = 4u; }
        uint64_t aligned = addr & ~(uint64_t)7u;
        for (unsigned i = 0u; i < nslots; i++) {
            if ((t->wps[i].active && (t->wps[i].addr == addr || (t->wps[i].addr & ~(uint64_t)7u) == aligned)) ||
                ((ctx.Wcr[i] & 1u) != 0u && ctx.Wvr[i] == aligned)) {
                ctx.Wvr[i] = 0u;
                ctx.Wcr[i] = 0u;
                if (SetThreadContext(t->h_thread, &ctx)) {
                    t->wps[i].active = false;
                    if (t->last_hit_wp == (int)i) { t->last_hit_wp = -1; }
                    return true;
                }
                return false;
            }
        }
#elif defined(_M_X64)
        DWORD64 *drs[4] = { &ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3 };
        for (unsigned i = 0u; i < 4u; i++) {
            if (t->wps[i].active && t->wps[i].addr == addr) {
                unsigned shift = 16u + i * 4u;
                ctx.Dr7 &= ~(1ULL << (i * 2u));
                ctx.Dr7 &= ~(0xfULL << shift);
                *drs[i] = 0u;
                if (SetThreadContext(t->h_thread, &ctx)) {
                    t->wps[i].active = false;
                    if (t->last_hit_wp == (int)i) { t->last_hit_wp = -1; }
                    return true;
                }
                return false;
            }
        }
#endif
    }
#endif
    return false;
}

static bool rsp_raw_z0(DbgTarget *t, bool insert, uint64_t addr) {
    char req[64];
    unsigned kind = (t->arch == DBG_ARCH_X86_64) ? 1u : 4u;
    (void)snprintf(req, sizeof(req), "%c0,%llx,%u", insert ? 'Z' : 'z',
                   (unsigned long long)addr, kind);
    char *rep = NULL;
    bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
    free(rep);
    return ok;
}

bool dbg_target_single_step(DbgTarget *t, DbgStopInfo *out_stop) {
    if (t == NULL || out_stop == NULL || !t->alive) { return false; }
    memset(out_stop, 0, sizeof(*out_stop));
    if (t->backend == DBG_BE_RSP) {
        DbgRegs regs;
        DbgSwBpSlot *bp = NULL;
        if (dbg_target_read_regs(t, &regs)) {
            bp = find_sw_bp(t, regs.pc);
            if (bp != NULL) { (void)rsp_raw_z0(t, false, bp->addr); }
        }
        char *rep = NULL;
        char cmd_buf[64];
        const char *cmd = "s";
        if (t->use_vcont) {
            if (t->cur_tid != 0u) {
                (void)snprintf(cmd_buf, sizeof(cmd_buf), "vCont;s:%llx",
                               (unsigned long long)t->cur_tid);
                cmd = cmd_buf;
            } else {
                cmd = "vCont;s";
            }
        } else if (t->cur_tid != 0u) {
            char hc[64];
            (void)snprintf(hc, sizeof(hc), "Hc%llx", (unsigned long long)t->cur_tid);
            char *hrep = NULL;
            (void)rsp_xfer(t, hc, &hrep);
            free(hrep);
        }
        bool ok = rsp_xfer(t, cmd, &rep);
        if (bp != NULL && ok && rep != NULL && rep[0] != 'W' && rep[0] != 'X') {
            (void)rsp_raw_z0(t, true, bp->addr);
        }
        if (!ok) {
            out_stop->kind = DBG_STOP_ERROR;
            return false;
        }
        rsp_parse_stop_reply(t, rep, out_stop, true);
        if (out_stop->tid != 0u && t->alive) {
            (void)dbg_target_select_thread(t, out_stop->tid);
        }
        if (out_stop->kind == DBG_STOP_BREAKPOINT) { out_stop->kind = DBG_STOP_STEP; }
        free(rep);
        return true;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        pid_t step_tid = pt_active_tid(t);
        DbgRegs regs;
        DbgSwBpSlot *bp = NULL;
        if (dbg_target_read_regs(t, &regs)) {
            bp = find_sw_bp(t, regs.pc);
            if (bp != NULL) { (void)dbg_target_write_mem(t, bp->addr, bp->saved, bp->len); }
        }
        if (ptrace(PTRACE_SINGLESTEP, step_tid, NULL, NULL) != 0) {
            out_stop->kind = DBG_STOP_ERROR;
            return false;
        }
        int st = 0;
        if (waitpid(step_tid, &st, __WALL) < 0) { return false; }
        if (bp != NULL) {
            uint8_t trap[4];
            size_t tlen = arch_sw_bp_bytes(t->arch, trap);
            (void)dbg_target_write_mem(t, bp->addr, trap, tlen);
        }
        out_stop->tid = (uint64_t)step_tid;
        if (WIFEXITED(st)) {
            if (step_tid == (pid_t)t->pid) {
                out_stop->kind = DBG_STOP_EXITED;
                out_stop->code = WEXITSTATUS(st);
                t->alive = false;
            } else {
                pt_remove_tid(t, (uint64_t)step_tid);
                out_stop->kind = DBG_STOP_STEP;
            }
        } else if (WIFSIGNALED(st)) {
            if (step_tid == (pid_t)t->pid) {
                out_stop->kind = DBG_STOP_EXITED;
                out_stop->code = WTERMSIG(st);
                t->alive = false;
            } else {
                pt_remove_tid(t, (uint64_t)step_tid);
                out_stop->kind = DBG_STOP_STEP;
            }
        } else if (WIFSTOPPED(st)) {
            int sig = WSTOPSIG(st);
            out_stop->code = sig;
            out_stop->kind = (sig == SIGTRAP) ? DBG_STOP_STEP : DBG_STOP_SIGNAL;
        }
        return true;
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32 && t->h_thread != NULL) {
        DbgRegs regs;
        DbgSwBpSlot *bp = NULL;
        if (dbg_target_read_regs(t, &regs)) {
            bp = find_sw_bp(t, regs.pc);
            if (bp != NULL) { (void)dbg_target_write_mem(t, bp->addr, bp->saved, bp->len); }
        }
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(t->h_thread, &ctx)) {
#if defined(_M_ARM64)
            ctx.Cpsr |= 0x00200000u; /* MDSCR/PSTATE single-step bit */
#elif defined(_M_X64)
            ctx.EFlags |= 0x100u;    /* Trap Flag */
#endif
            SetThreadContext(t->h_thread, &ctx);
        }
        if (t->has_pending_event) {
            ContinueDebugEvent((DWORD)t->pid, t->last_tid, DBG_CONTINUE);
            t->has_pending_event = false;
        }
        DEBUG_EVENT ev;
        while (WaitForDebugEvent(&ev, INFINITE)) {
            t->last_tid = ev.dwThreadId;
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                out_stop->kind = DBG_STOP_EXITED;
                out_stop->code = (int)ev.u.ExitProcess.dwExitCode;
                t->alive = false;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                break;
            }
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                t->has_pending_event = true;
                out_stop->kind = DBG_STOP_STEP;
                break;
            }
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile != NULL) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        if (bp != NULL && t->alive) {
            uint8_t trap[4];
            size_t tlen = arch_sw_bp_bytes(t->arch, trap);
            (void)dbg_target_write_mem(t, bp->addr, trap, tlen);
        }
        return true;
    }
#endif
    return false;
}

bool dbg_target_continue(DbgTarget *t, DbgStopInfo *out_stop) {
    if (t == NULL || out_stop == NULL || !t->alive) { return false; }
    memset(out_stop, 0, sizeof(*out_stop));
    if (t->backend == DBG_BE_RSP) {
        /* If sitting on an active software breakpoint, step over it first */
        DbgRegs regs;
        if (dbg_target_read_regs(t, &regs) && find_sw_bp(t, regs.pc) != NULL) {
            DbgStopInfo step_st;
            if (!dbg_target_single_step(t, &step_st)) { return false; }
            if (!t->alive || (step_st.kind != DBG_STOP_STEP && step_st.kind != DBG_STOP_BREAKPOINT)) {
                *out_stop = step_st;
                return true;
            }
        }
        char *rep = NULL;
        if (!t->use_vcont) {
            char *hrep = NULL;
            (void)rsp_xfer(t, "Hc-1", &hrep);
            free(hrep);
        }
        const char *cmd = t->use_vcont ? "vCont;c" : "c";
        if (!rsp_xfer(t, cmd, &rep)) {
            out_stop->kind = DBG_STOP_ERROR;
            return false;
        }
        rsp_parse_stop_reply(t, rep, out_stop, false);
        if (out_stop->tid != 0u && t->alive) {
            (void)dbg_target_select_thread(t, out_stop->tid);
        }
        free(rep);
        return true;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        /* If an ARM64 watchpoint just fired and is still armed, step past the store */
        if (t->last_hit_wp >= 0 && t->last_hit_wp < 4 && t->wps[t->last_hit_wp].active) {
            uint64_t wp_a = t->wps[t->last_hit_wp].addr;
            size_t wp_s = t->wps[t->last_hit_wp].size;
            t->last_hit_wp = -1;
            (void)dbg_target_clear_hw_wp(t, wp_a, wp_s);
            DbgStopInfo step_st;
            bool sok = dbg_target_single_step(t, &step_st);
            if (sok && t->alive) { (void)dbg_target_set_hw_wp(t, wp_a, wp_s); }
            if (!sok || !t->alive ||
                (step_st.kind != DBG_STOP_STEP && step_st.kind != DBG_STOP_BREAKPOINT)) {
                *out_stop = step_st;
                return sok;
            }
        }
        /* If currently sitting on a software breakpoint, step active thread over it first */
        DbgRegs regs;
        if (dbg_target_read_regs(t, &regs) && find_sw_bp(t, regs.pc) != NULL) {
            DbgStopInfo step_st;
            if (!dbg_target_single_step(t, &step_st)) { return false; }
            if (!t->alive || (step_st.kind != DBG_STOP_STEP && step_st.kind != DBG_STOP_BREAKPOINT)) {
                *out_stop = step_st;
                return true;
            }
        }
        /* Resume all tracked stopped threads */
        if (t->pt_tid_count == 0u) { pt_add_tid(t, t->pid, true); }
        bool resumed_any = false;
        for (size_t i = 0u; i < t->pt_tid_count; i++) {
            if (t->pt_tid_stopped[i]) {
                if (ptrace(PTRACE_CONT, (pid_t)t->pt_tids[i], NULL, NULL) == 0) {
                    t->pt_tid_stopped[i] = false;
                    resumed_any = true;
                }
            } else {
                resumed_any = true;
            }
        }
        if (!resumed_any) {
            out_stop->kind = DBG_STOP_ERROR;
            return false;
        }
        for (;;) {
            int st = 0;
            pid_t wpid = waitpid(-1, &st, __WALL);
            if (wpid < 0) {
                if (errno == EINTR) { continue; }
                return false;
            }
            if (WIFEXITED(st)) {
                if (wpid == (pid_t)t->pid) {
                    out_stop->kind = DBG_STOP_EXITED;
                    out_stop->code = WEXITSTATUS(st);
                    t->alive = false;
                    return true;
                }
                pt_remove_tid(t, (uint64_t)wpid);
                continue;
            }
            if (WIFSIGNALED(st)) {
                if (wpid == (pid_t)t->pid) {
                    out_stop->kind = DBG_STOP_EXITED;
                    out_stop->code = WTERMSIG(st);
                    t->alive = false;
                    return true;
                }
                pt_remove_tid(t, (uint64_t)wpid);
                continue;
            }
            if (WIFSTOPPED(st)) {
                int sig = WSTOPSIG(st);
                int ev = (st >> 16) & 0xffff;
                if (sig == SIGTRAP && ev == PTRACE_EVENT_CLONE) {
                    unsigned long new_tid = 0u;
                    if (ptrace(PTRACE_GETEVENTMSG, wpid, NULL, &new_tid) == 0 && new_tid != 0u) {
                        pt_add_tid(t, (uint64_t)new_tid, false);
                    }
                    (void)ptrace(PTRACE_CONT, wpid, NULL, NULL);
                    continue;
                }
                int idx = pt_find_tid_idx(t, (uint64_t)wpid);
                if (idx < 0 && sig == SIGSTOP) {
                    /* Initial stop of a newly cloned thread before/after PTRACE_EVENT_CLONE */
                    pt_add_tid(t, (uint64_t)wpid, true);
                    (void)ptrace(PTRACE_SETOPTIONS, wpid, NULL,
                                 (void *)(uintptr_t)PTRACE_O_TRACECLONE);
                    pt_apply_hw_wps_to_tid(t, wpid);
                    idx = pt_find_tid_idx(t, (uint64_t)wpid);
                    if (idx >= 0) { t->pt_tid_stopped[idx] = false; }
                    (void)ptrace(PTRACE_CONT, wpid, NULL, NULL);
                    continue;
                }
                if (idx < 0) {
                    pt_add_tid(t, (uint64_t)wpid, true);
                    (void)ptrace(PTRACE_SETOPTIONS, wpid, NULL,
                                 (void *)(uintptr_t)PTRACE_O_TRACECLONE);
                } else {
                    t->pt_tid_stopped[idx] = true;
                }
                if (sig == SIGSTOP && idx >= 0) {
                    /* New cloned thread that was pre-registered by PTRACE_EVENT_CLONE */
                    pt_apply_hw_wps_to_tid(t, wpid);
                    t->pt_tid_stopped[idx] = false;
                    (void)ptrace(PTRACE_CONT, wpid, NULL, NULL);
                    continue;
                }

                /* Real stop on wpid: stop all sibling threads so full process is inspectable */
                t->cur_tid = (uint64_t)wpid;
                out_stop->tid = (uint64_t)wpid;
                out_stop->code = sig;
                pt_stop_other_threads(t, wpid);

                if (sig == SIGTRAP) {
                    siginfo_t si;
                    memset(&si, 0, sizeof(si));
                    bool is_wp = (ptrace(PTRACE_GETSIGINFO, wpid, NULL, &si) == 0 &&
                                  si.si_code == 4 /* TRAP_HWBKPT */);
                    uint64_t wp_addr = (uint64_t)(uintptr_t)si.si_addr;
#if defined(__x86_64__)
                    errno = 0;
                    long dr6_l = ptrace(PTRACE_PEEKUSER, wpid,
                                        (void *)x86_dr_off(6u), NULL);
                    if (errno == 0 && (dr6_l & 0xfL) != 0) {
                        is_wp = true;
                        for (unsigned wi = 0u; wi < 4u; wi++) {
                            if ((dr6_l & (1L << wi)) != 0) {
                                wp_addr = t->wps[wi].active
                                              ? t->wps[wi].addr
                                              : (uint64_t)ptrace(PTRACE_PEEKUSER, wpid,
                                                                 (void *)x86_dr_off(wi),
                                                                 NULL);
                                break;
                            }
                        }
                        (void)ptrace(PTRACE_POKEUSER, wpid,
                                     (void *)x86_dr_off(6u), NULL);
                    }
#endif
                    if (is_wp) {
                        out_stop->kind = DBG_STOP_WATCHPOINT;
                        out_stop->wp_addr = wp_addr;
#if defined(__aarch64__)
                        for (int wi = 0; wi < 4; wi++) {
                            if (t->wps[wi].active &&
                                (t->wps[wi].addr & ~(uint64_t)7u) == (wp_addr & ~(uint64_t)7u)) {
                                t->last_hit_wp = wi;
                                break;
                            }
                        }
#endif
                    } else {
                        /* On x86_64, INT3 advances RIP by 1; rewind to breakpoint address */
                        if (t->arch == DBG_ARCH_X86_64 && dbg_target_read_regs(t, &regs) &&
                            find_sw_bp(t, regs.pc - 1u) != NULL) {
                            (void)ptrace_set_pc_impl(t, regs.pc - 1u);
                        }
                        out_stop->kind = DBG_STOP_BREAKPOINT;
                    }
                } else {
                    out_stop->kind = DBG_STOP_SIGNAL;
                }
                return true;
            }
        }
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32) {
#if defined(_M_ARM64)
        /* If an ARM64 watchpoint just fired and is still armed, step past the store */
        if (t->last_hit_wp >= 0 && t->last_hit_wp < 4 && t->wps[t->last_hit_wp].active) {
            uint64_t wp_a = t->wps[t->last_hit_wp].addr;
            size_t wp_s = t->wps[t->last_hit_wp].size;
            t->last_hit_wp = -1;
            (void)dbg_target_clear_hw_wp(t, wp_a, wp_s);
            DbgStopInfo step_st;
            bool sok = dbg_target_single_step(t, &step_st);
            if (sok && t->alive) { (void)dbg_target_set_hw_wp(t, wp_a, wp_s); }
            if (!sok || !t->alive) {
                *out_stop = step_st;
                return sok;
            }
        }
#endif
        DbgRegs regs;
        if (dbg_target_read_regs(t, &regs) && find_sw_bp(t, regs.pc) != NULL) {
            DbgStopInfo step_st;
            if (!dbg_target_single_step(t, &step_st) || !t->alive) {
                *out_stop = step_st;
                return true;
            }
        }
        if (t->has_pending_event) {
            ContinueDebugEvent((DWORD)t->pid, t->last_tid, DBG_CONTINUE);
            t->has_pending_event = false;
        }
        DEBUG_EVENT ev;
        while (WaitForDebugEvent(&ev, INFINITE)) {
            t->last_tid = ev.dwThreadId;
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                out_stop->kind = DBG_STOP_EXITED;
                out_stop->code = (int)ev.u.ExitProcess.dwExitCode;
                t->alive = false;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                break;
            }
            if (ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
                win_add_thread(t, ev.dwThreadId, ev.u.CreateThread.hThread);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
                win_remove_thread(t, ev.dwThreadId);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                t->has_pending_event = true;
                t->cur_tid = (uint64_t)ev.dwThreadId;
                out_stop->tid = (uint64_t)ev.dwThreadId;
                DWORD ec = ev.u.Exception.ExceptionRecord.ExceptionCode;
                if (ec == EXCEPTION_BREAKPOINT) {
                    /* Windows advances PC past the trap instruction: +1 on x86_64 (INT3),
                     * +4 on ARM64 (BRK #0xF000). Rewind PC to the breakpoint address. */
                    uint64_t step_back = (t->arch == DBG_ARCH_X86_64) ? 1u : 4u;
                    bool matched_sw = false;
                    if (dbg_target_read_regs(t, &regs) &&
                        find_sw_bp(t, regs.pc - step_back) != NULL) {
                        matched_sw = true;
                        CONTEXT ctx;
                        memset(&ctx, 0, sizeof(ctx));
                        ctx.ContextFlags = CONTEXT_CONTROL;
                        if (GetThreadContext(t->h_thread, &ctx)) {
#if defined(_M_ARM64)
                            ctx.Pc -= 4u;
#elif defined(_M_X64)
                            ctx.Rip -= 1u;
#endif
                            SetThreadContext(t->h_thread, &ctx);
                        }
                    }
                    bool is_hw_wp = false;
#if defined(_M_ARM64)
                    /* Windows ARM64 may surface hardware watchpoints as EXCEPTION_BREAKPOINT
                     * when no software breakpoint matches PC. */
                    if (!matched_sw && find_sw_bp(t, regs.pc) == NULL) {
                        for (int wi = 0; wi < 4; wi++) {
                            if (t->wps[wi].active) {
                                is_hw_wp = true;
                                out_stop->kind = DBG_STOP_WATCHPOINT;
                                out_stop->wp_addr = t->wps[wi].addr;
                                t->last_hit_wp = wi;
                                break;
                            }
                        }
                    }
#endif
                    if (!is_hw_wp) {
                        (void)matched_sw;
                        out_stop->kind = DBG_STOP_BREAKPOINT;
                    }
                } else if (ec == EXCEPTION_SINGLE_STEP) {
                    bool is_wp = false;
                    uint64_t wp_addr = 0u;
#if defined(_M_X64)
                    CONTEXT dctx;
                    memset(&dctx, 0, sizeof(dctx));
                    dctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (t->h_thread != NULL && GetThreadContext(t->h_thread, &dctx) &&
                        (dctx.Dr6 & 0xfULL) != 0u) {
                        DWORD64 drs[4] = { dctx.Dr0, dctx.Dr1, dctx.Dr2, dctx.Dr3 };
                        for (int wi = 0; wi < 4; wi++) {
                            if ((dctx.Dr6 & (1ULL << (unsigned)wi)) != 0u) {
                                is_wp = true;
                                wp_addr = t->wps[wi].active ? t->wps[wi].addr : (uint64_t)drs[wi];
                                break;
                            }
                        }
                        dctx.Dr6 &= ~0xfULL;
                        SetThreadContext(t->h_thread, &dctx);
                    }
#elif defined(_M_ARM64)
                    for (int wi = 0; wi < 4; wi++) {
                        if (t->wps[wi].active) {
                            is_wp = true;
                            wp_addr = t->wps[wi].addr;
                            t->last_hit_wp = wi;
                            break;
                        }
                    }
#endif
                    if (is_wp) {
                        out_stop->kind = DBG_STOP_WATCHPOINT;
                        out_stop->wp_addr = wp_addr;
                    } else {
                        out_stop->kind = DBG_STOP_STEP;
                    }
                } else {
                    out_stop->kind = DBG_STOP_SIGNAL;
                    out_stop->code = (int)ec;
                }
                break;
            }
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile != NULL) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        return true;
    }
#endif
    return false;
}

size_t dbg_target_list_threads(DbgTarget *t, uint64_t *out_tids, size_t max_tids) {
    if (t == NULL || out_tids == NULL || max_tids == 0u || !t->alive) { return 0u; }
    if (t->backend == DBG_BE_RSP) {
        size_t count = 0u;
        const char *req = "qfThreadInfo";
        for (int round = 0; round < 32 && count < max_tids; round++) {
            char *rep = NULL;
            if (!rsp_xfer(t, req, &rep) || rep == NULL || rep[0] != 'm') {
                free(rep);
                break;
            }
            char *p = rep + 1;
            while (*p != '\0' && count < max_tids) {
                char *end = NULL;
                uint64_t tid = (uint64_t)strtoull(p, &end, 16);
                if (end == p) { break; }
                out_tids[count++] = tid;
                p = (*end == ',') ? end + 1 : end;
            }
            free(rep);
            req = "qsThreadInfo";
        }
        return count;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        pt_sync_proc_threads(t, false);
        size_t n = t->pt_tid_count < max_tids ? t->pt_tid_count : max_tids;
        for (size_t i = 0u; i < n; i++) { out_tids[i] = t->pt_tids[i]; }
        return n;
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32) {
        if (t->win_thread_count == 0u) { win_sync_snapshot_threads(t); }
        size_t n = t->win_thread_count < max_tids ? t->win_thread_count : max_tids;
        for (size_t i = 0u; i < n; i++) { out_tids[i] = (uint64_t)t->win_tids[i]; }
        return n;
    }
#endif
    if (t->cur_tid != 0u) {
        out_tids[0] = t->cur_tid;
        return 1u;
    }
    return 0u;
}

bool dbg_target_select_thread(DbgTarget *t, uint64_t tid) {
    if (t == NULL || !t->alive) { return false; }
    if (t->backend == DBG_BE_RSP) {
        char req[64];
        (void)snprintf(req, sizeof(req), "Hg%llx", (unsigned long long)tid);
        char *rep = NULL;
        bool ok = rsp_xfer(t, req, &rep) && rep != NULL && strcmp(rep, "OK") == 0;
        free(rep);
        if (ok) { t->cur_tid = tid; }
        return ok;
    }
#if defined(__linux__)
    if (t->backend == DBG_BE_PTRACE) {
        if (pt_find_tid_idx(t, tid) < 0 && tid != t->pid) { return false; }
        t->cur_tid = tid;
        return true;
    }
#endif
#if defined(_WIN32)
    if (t->backend == DBG_BE_WIN32) {
        HANDLE hth = win_find_thread_handle(t, (DWORD)tid);
        if (hth == NULL) { return false; }
        t->cur_tid = tid;
        t->h_thread = hth;
        return true;
    }
#endif
    t->cur_tid = tid;
    return true;
}

void dbg_target_kill(DbgTarget *t) {
    if (t == NULL || !t->alive) { return; }
    if (t->backend == DBG_BE_RSP) {
        (void)rsp_send_pkt(t, "k");
    }
#if defined(__linux__)
    else if (t->backend == DBG_BE_PTRACE && t->pid != 0u) {
        (void)kill((pid_t)t->pid, SIGKILL);
        for (size_t i = 0u; i < t->pt_tid_count; i++) {
            (void)ptrace(PTRACE_KILL, (pid_t)t->pt_tids[i], NULL, NULL);
        }
        int st = 0;
        (void)waitpid((pid_t)t->pid, &st, __WALL);
        t->pt_tid_count = 0u;
    }
#endif
#if defined(_WIN32)
    else if (t->backend == DBG_BE_WIN32 && t->h_proc != NULL) {
        TerminateProcess(t->h_proc, 1u);
    }
#endif
    t->alive = false;
}

void dbg_target_detach(DbgTarget *t) {
    if (t == NULL || !t->alive) { return; }
    if (t->backend == DBG_BE_RSP) {
        char *rep = NULL;
        (void)rsp_xfer(t, "D", &rep);
        free(rep);
    }
#if defined(__linux__)
    else if (t->backend == DBG_BE_PTRACE && t->pid != 0u) {
        for (size_t i = 0u; i < t->bp_count; i++) {
            if (t->bps[i].active) {
                (void)dbg_target_write_mem(t, t->bps[i].addr, t->bps[i].saved, t->bps[i].len);
            }
        }
        for (size_t i = 0u; i < t->pt_tid_count; i++) {
            (void)ptrace(PTRACE_DETACH, (pid_t)t->pt_tids[i], NULL, NULL);
        }
        if (t->pt_tid_count == 0u) {
            (void)ptrace(PTRACE_DETACH, (pid_t)t->pid, NULL, NULL);
        }
        t->pt_tid_count = 0u;
    }
#endif
#if defined(_WIN32)
    else if (t->backend == DBG_BE_WIN32) {
        DebugActiveProcessStop((DWORD)t->pid);
    }
#endif
    t->alive = false;
}
