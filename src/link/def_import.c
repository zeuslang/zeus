#include "link/def_import.h"

#include "core/buf.h"
#include "core/zeus_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * COFF Short Import Library (.lib) Synthesizer from Module-Definition (.def)
 * ========================================================================= */

#define DEF_MACHINE_AMD64  0x8664u
#define DEF_MACHINE_ARM64  0xaa64u

/* IMPORT_OBJECT_HEADER::Type bitfields (PE/COFF spec):
 *   bits [1:0]: Import Type (0 = CODE, 1 = DATA, 2 = CONST)
 *   bits [4:2]: Name Type   (0 = ORDINAL, 1 = NAME, 2 = NAME_NOPREFIX, 3 = NAME_UNDECORATE,
 *                            4 = NAME_EXPORTAS) */
#define DEF_IMPORT_CODE         0u
#define DEF_IMPORT_DATA         1u
#define DEF_IMPORT_ORDINAL      0u
#define DEF_IMPORT_NAME         1u
#define DEF_IMPORT_NAME_EXPORTAS 4u

typedef struct DefExport {
    char *sym;
    char *export_as; /* non-NULL for `foo == bar` (IMPORT_NAME_EXPORTAS) */
    uint16_t ordinal;
    bool has_ordinal;
    bool noname;
    bool is_data;
} DefExport;

typedef struct DefSymRef {
    const char *name;
    uint32_t member_idx; /* 0-based index into exports[] */
} DefSymRef;

static void def_err(ZeusDiagList *diags, const char *msg, const char *detail) {
    if (diags == NULL) { return; }
    ZeusSourceLoc loc = { detail != NULL ? detail : "<def>", 0u, 0u, 0u, 0u };
    if (detail != NULL) {
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s: %s", msg, detail);
    } else {
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s", msg);
    }
}

static char *def_strndup(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1u);
    if (p == NULL) { return NULL; }
    if (n > 0u) { memcpy(p, s, n); }
    p[n] = '\0';
    return p;
}

static bool def_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool def_push_be32(ZeusBuf *b, uint32_t v) {
    uint8_t d[4];
    d[0] = (uint8_t)(v >> 24);
    d[1] = (uint8_t)(v >> 16);
    d[2] = (uint8_t)(v >> 8);
    d[3] = (uint8_t)(v);
    return zeus_buf_push_bytes(b, d, 4u);
}

static bool def_push_ar_hdr(ZeusBuf *b, const char *name, size_t sz) {
    char hdr[60];
    memset(hdr, ' ', sizeof(hdr));
    size_t nlen = strlen(name);
    if (nlen > 16u) { nlen = 16u; }
    memcpy(hdr, name, nlen);
    hdr[16] = '0';       /* mtime */
    hdr[28] = '0';       /* uid */
    hdr[34] = '0';       /* gid */
    memcpy(hdr + 40, "100644", 6u);
    char szbuf[16];
    int n = snprintf(szbuf, sizeof(szbuf), "%zu", sz);
    if (n <= 0 || n > 10) { return false; }
    memcpy(hdr + 48, szbuf, (size_t)n);
    hdr[58] = '`';
    hdr[59] = '\n';
    return zeus_buf_push_bytes(b, hdr, sizeof(hdr));
}

static uint32_t def_hash_str(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

static int def_cmp_symref(const void *a, const void *b) {
    const DefSymRef *sa = (const DefSymRef *)a;
    const DefSymRef *sb = (const DefSymRef *)b;
    return strcmp(sa->name, sb->name);
}

/* Strip stdcall `@N` suffix when present (e.g. `Foo@12` -> `Foo`) on 64-bit targets. */
static size_t def_strip_stdcall(const char *s, size_t n) {
    if (n < 3u) { return n; }
    size_t at = n;
    for (size_t i = n; i > 0u; i--) {
        if (s[i - 1u] == '@') { at = i - 1u; break; }
    }
    if (at == n || at == 0u || at + 1u >= n) { return n; }
    for (size_t i = at + 1u; i < n; i++) {
        if (!isdigit((unsigned char)s[i])) { return n; }
    }
    /* Keep C++ mangled names (starting with '?' or '@') untouched */
    if (s[0] == '?' || s[0] == '@') { return n; }
    return at;
}

/* Read one token from `*pp` up to whitespace, `;`, or end-of-line.
 * Supports double-quoted tokens (`"KERNEL32.dll"`). */
static bool def_next_tok(const char **pp, const char *end,
                         const char **out_start, size_t *out_len) {
    const char *p = *pp;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r')) { p++; }
    if (p >= end || *p == ';' || *p == '\n') {
        *pp = p;
        return false;
    }
    if (*p == '"') {
        p++;
        const char *st = p;
        while (p < end && *p != '"' && *p != '\n' && *p != '\r') { p++; }
        *out_start = st;
        *out_len = (size_t)(p - st);
        if (p < end && *p == '"') { p++; }
        *pp = p;
        return true;
    }
    const char *st = p;
    while (p < end && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != ';') {
        p++;
    }
    *out_start = st;
    *out_len = (size_t)(p - st);
    *pp = p;
    return true;
}

static bool def_parse_exports(const uint8_t *buf, size_t len,
                              const char *default_dll_name,
                              char *dll_out, size_t dll_cap,
                              DefExport **out_exps, uint32_t *out_cnt) {
    DefExport *exps = NULL;
    uint32_t cnt = 0u;
    uint32_t cap = 0u;
    uint32_t *ht = NULL;
    uint32_t ht_cap = 0u;
    bool in_exports = false;
    bool ok = true;

    dll_out[0] = '\0';
    if (default_dll_name != NULL && default_dll_name[0] != '\0') {
        (void)snprintf(dll_out, dll_cap, "%s", default_dll_name);
    }

    const char *p = (const char *)buf;
    const char *end = p + len;
    while (p < end && ok) {
        const char *line = p;
        while (p < end && *p != '\n') { p++; }
        const char *lend = p;
        if (p < end && *p == '\n') { p++; }

        const char *q = line;
        while (q < lend && (*q == ' ' || *q == '\t' || *q == '\r')) { q++; }
        if (q >= lend || *q == ';' || *q == '#') { continue; }

        const char *t0 = NULL;
        size_t l0 = 0u;
        if (!def_next_tok(&q, lend, &t0, &l0) || l0 == 0u) { continue; }

        char kw[64];
        if (l0 < sizeof(kw)) {
            memcpy(kw, t0, l0);
            kw[l0] = '\0';
        } else {
            kw[0] = '\0';
        }

        if (!in_exports) {
            if (def_ieq(kw, "LIBRARY") || def_ieq(kw, "NAME")) {
                const char *t1 = NULL;
                size_t l1 = 0u;
                if (def_next_tok(&q, lend, &t1, &l1) && l1 > 0u && l1 + 1u < dll_cap) {
                    memcpy(dll_out, t1, l1);
                    dll_out[l1] = '\0';
                }
                continue;
            }
            if (def_ieq(kw, "EXPORTS")) {
                in_exports = true;
                continue;
            }
            continue;
        }
        /* Inside EXPORTS: only all-caps section keywords (not PascalCase Win32 APIs like HeapSize!)
         * terminate the EXPORTS block. */
        if (strcmp(kw, "SECTIONS") == 0 || strcmp(kw, "SEGMENTS") == 0 ||
            strcmp(kw, "IMPORTS") == 0 || strcmp(kw, "HEAPSIZE") == 0 ||
            strcmp(kw, "STACKSIZE") == 0 || strcmp(kw, "VERSION") == 0 ||
            strcmp(kw, "DESCRIPTION") == 0 || strcmp(kw, "BASE") == 0) {
            in_exports = false;
            continue;
        }
        if (strcmp(kw, "EXPORTS") == 0) {
            continue;
        }

        /* Parse export entry:
         *   name [= internal | == alias] [@ordinal [NONAME]] [DATA] [PRIVATE] [CONSTANT] */
        const char *sym_s = t0;
        size_t sym_l = l0;
        const char *exp_as_s = NULL;
        size_t exp_as_l = 0u;
        bool expect_export_as = false;

        /* Handle inline `foo=bar` or `foo==bar` without spaces */
        const char *eq_in = (const char *)memchr(sym_s, '=', sym_l);
        if (eq_in != NULL) {
            size_t eq_off = (size_t)(eq_in - sym_s);
            if (eq_off + 1u < sym_l && sym_s[eq_off + 1u] == '=') {
                size_t rhs_off = eq_off + 2u;
                if (rhs_off < sym_l) {
                    exp_as_s = sym_s + rhs_off;
                    exp_as_l = def_strip_stdcall(exp_as_s, sym_l - rhs_off);
                } else {
                    expect_export_as = true;
                }
            }
            sym_l = eq_off;
        }
        sym_l = def_strip_stdcall(sym_s, sym_l);
        if (sym_l == 0u) { continue; }

        bool is_data = false;
        bool is_private = false;
        bool noname = false;
        bool has_ordinal = false;
        uint16_t ordinal = 0u;

        const char *tk = NULL;
        size_t tl = 0u;
        while (def_next_tok(&q, lend, &tk, &tl)) {
            if (tl == 0u) { continue; }
            if (expect_export_as) {
                exp_as_s = tk;
                exp_as_l = def_strip_stdcall(tk, tl);
                expect_export_as = false;
                continue;
            }
            if (tl >= 2u && tk[0] == '=' && tk[1] == '=') {
                /* `alias == target` or `alias ==target` -> IMPORT_NAME_EXPORTAS */
                if (tl > 2u) {
                    exp_as_s = tk + 2;
                    exp_as_l = def_strip_stdcall(exp_as_s, tl - 2u);
                } else if (def_next_tok(&q, lend, &tk, &tl) && tl > 0u) {
                    exp_as_s = tk;
                    exp_as_l = def_strip_stdcall(tk, tl);
                }
                continue;
            }
            if (tl == 1u && tk[0] == '=') {
                /* Skip RHS target token of `alias = internal` */
                (void)def_next_tok(&q, lend, &tk, &tl);
                continue;
            }
            if (tk[0] == '@' && tl > 1u && isdigit((unsigned char)tk[1])) {
                unsigned long ov = strtoul(tk + 1, NULL, 10);
                if (ov > 0ul && ov <= 65535ul) {
                    has_ordinal = true;
                    ordinal = (uint16_t)ov;
                }
                continue;
            }
            if (tl < sizeof(kw)) {
                memcpy(kw, tk, tl);
                kw[tl] = '\0';
                if (def_ieq(kw, "DATA") || def_ieq(kw, "CONSTANT")) {
                    is_data = true;
                } else if (def_ieq(kw, "NONAME")) {
                    noname = true;
                } else if (def_ieq(kw, "PRIVATE")) {
                    is_private = true;
                }
            }
        }
        if (is_private) { continue; }

        char *sym = def_strndup(sym_s, sym_l);
        if (sym == NULL) { ok = false; break; }
        char *export_as = NULL;
        if (exp_as_s != NULL && exp_as_l > 0u) {
            export_as = def_strndup(exp_as_s, exp_as_l);
            if (export_as == NULL) { free(sym); ok = false; break; }
        }

        /* Deduplicate via open-addressed hash table */
        if (ht_cap == 0u || (cnt + 1u) * 2u >= ht_cap) {
            uint32_t nc = (ht_cap != 0u) ? (ht_cap * 2u) : 256u;
            uint32_t *nht = (uint32_t *)calloc(nc, sizeof(uint32_t));
            if (nht == NULL) { free(sym); free(export_as); ok = false; break; }
            uint32_t nmask = nc - 1u;
            for (uint32_t i = 0u; i < cnt; i++) {
                uint32_t pos = def_hash_str(exps[i].sym) & nmask;
                while (nht[pos] != 0u) { pos = (pos + 1u) & nmask; }
                nht[pos] = i + 1u;
            }
            free(ht);
            ht = nht;
            ht_cap = nc;
        }
        uint32_t mask = ht_cap - 1u;
        uint32_t pos = def_hash_str(sym) & mask;
        bool dup = false;
        while (ht[pos] != 0u) {
            if (strcmp(exps[ht[pos] - 1u].sym, sym) == 0) {
                dup = true;
                break;
            }
            pos = (pos + 1u) & mask;
        }
        if (dup) {
            free(sym);
            free(export_as);
            continue;
        }

        if (cnt >= cap) {
            uint32_t nc = (cap != 0u) ? (cap * 2u) : 128u;
            DefExport *ne = (DefExport *)zeus_realloc_array(exps, (size_t)nc, sizeof(DefExport));
            if (ne == NULL) { free(sym); free(export_as); ok = false; break; }
            exps = ne;
            cap = nc;
        }
        exps[cnt].sym = sym;
        exps[cnt].export_as = export_as;
        exps[cnt].ordinal = ordinal;
        exps[cnt].has_ordinal = has_ordinal;
        exps[cnt].noname = noname;
        exps[cnt].is_data = is_data;
        ht[pos] = cnt + 1u;
        cnt++;
    }

    free(ht);
    if (!ok) {
        for (uint32_t i = 0u; i < cnt; i++) {
            free(exps[i].sym);
            free(exps[i].export_as);
        }
        free(exps);
        return false;
    }

    /* Ensure DLL name ends with .dll when bare name was given in LIBRARY */
    if (dll_out[0] != '\0' && strchr(dll_out, '.') == NULL) {
        size_t dl = strlen(dll_out);
        if (dl + 5u <= dll_cap) {
            memcpy(dll_out + dl, ".dll", 5u);
        }
    }

    *out_exps = exps;
    *out_cnt = cnt;
    return true;
}

bool zeus_def_to_import_lib(const char *def_path,
                            const char *lib_path,
                            bool is_x86_64,
                            const char *default_dll_name,
                            uint32_t *out_export_count,
                            ZeusDiagList *diags) {
    if (def_path == NULL || lib_path == NULL) {
        def_err(diags, "def_import: invalid NULL path", NULL);
        return false;
    }

    FILE *fp = fopen(def_path, "rb");
    if (fp == NULL) {
        def_err(diags, "def_import: failed to open .def file", def_path);
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        (void)fclose(fp);
        def_err(diags, "def_import: failed to seek .def file", def_path);
        return false;
    }
    long fsz = ftell(fp);
    if (fsz < 0 || fsz > (64L * 1024L * 1024L)) {
        (void)fclose(fp);
        def_err(diags, "def_import: .def file size out of range", def_path);
        return false;
    }
    rewind(fp);
    uint8_t *def_bytes = (uint8_t *)malloc((size_t)fsz + 1u);
    if (def_bytes == NULL) {
        (void)fclose(fp);
        def_err(diags, "def_import: out of memory reading .def", def_path);
        return false;
    }
    size_t nread = (fsz > 0) ? fread(def_bytes, 1u, (size_t)fsz, fp) : 0u;
    (void)fclose(fp);
    if (nread != (size_t)fsz) {
        free(def_bytes);
        def_err(diags, "def_import: short read on .def", def_path);
        return false;
    }
    def_bytes[nread] = 0u;

    /* Derive fallback DLL name from def_path basename if caller didn't pass one */
    char fallback_dll[256];
    fallback_dll[0] = '\0';
    if (default_dll_name != NULL && default_dll_name[0] != '\0') {
        (void)snprintf(fallback_dll, sizeof(fallback_dll), "%s", default_dll_name);
    } else {
        const char *base = def_path;
        for (const char *s = def_path; *s != '\0'; s++) {
            if (*s == '/' || *s == '\\') { base = s + 1; }
        }
        size_t bl = strlen(base);
        if (bl > 4u && def_ieq(base + bl - 4u, ".def")) { bl -= 4u; }
        if (bl + 5u < sizeof(fallback_dll)) {
            memcpy(fallback_dll, base, bl);
            memcpy(fallback_dll + bl, ".dll", 5u);
        }
    }

    char dll_name[256];
    DefExport *exps = NULL;
    uint32_t exp_cnt = 0u;
    if (!def_parse_exports(def_bytes, nread, fallback_dll,
                           dll_name, sizeof(dll_name), &exps, &exp_cnt)) {
        free(def_bytes);
        def_err(diags, "def_import: out of memory parsing .def", def_path);
        return false;
    }
    free(def_bytes);

    if (dll_name[0] == '\0') {
        for (uint32_t i = 0u; i < exp_cnt; i++) {
            free(exps[i].sym);
            free(exps[i].export_as);
        }
        free(exps);
        def_err(diags, "def_import: missing LIBRARY name in .def", def_path);
        return false;
    }

    const uint16_t machine = is_x86_64 ? DEF_MACHINE_AMD64 : DEF_MACHINE_ARM64;
    const size_t dll_len = strlen(dll_name);

    /* Build symbol table entries: for each export, register `sym` and `__imp_<sym>`
     * (except DATA exports where only `__imp_<sym>` is strictly required, though
     * registering both `sym` and `__imp_<sym>` matches pe_link & MSVC tooling cleanly). */
    ZeusBuf str_pool;
    zeus_buf_init(&str_pool);
    uint32_t sym_total = exp_cnt * 2u;
    size_t *name_offs = (sym_total > 0u) ? (size_t *)malloc((size_t)sym_total * sizeof(size_t)) : NULL;
    uint32_t *sym_midx = (sym_total > 0u) ? (uint32_t *)malloc((size_t)sym_total * sizeof(uint32_t)) : NULL;
    uint32_t *mem_offs = (exp_cnt > 0u) ? (uint32_t *)malloc((size_t)exp_cnt * sizeof(uint32_t)) : NULL;
    DefSymRef *sorted = (sym_total > 0u) ? (DefSymRef *)malloc((size_t)sym_total * sizeof(DefSymRef)) : NULL;
    ZeusBuf ar;
    zeus_buf_init(&ar);

    bool ok = true;
    if ((sym_total > 0u && (name_offs == NULL || sym_midx == NULL || sorted == NULL)) ||
        (exp_cnt > 0u && mem_offs == NULL)) {
        ok = false;
    }

    for (uint32_t i = 0u; i < exp_cnt && ok; i++) {
        size_t slen = strlen(exps[i].sym);
        name_offs[i * 2u] = str_pool.len;
        sym_midx[i * 2u] = i;
        ok = zeus_buf_push_bytes(&str_pool, exps[i].sym, slen + 1u);
        if (!ok) { break; }
        name_offs[i * 2u + 1u] = str_pool.len;
        sym_midx[i * 2u + 1u] = i;
        ok = zeus_buf_push_bytes(&str_pool, "__imp_", 6u) &&
             zeus_buf_push_bytes(&str_pool, exps[i].sym, slen + 1u);
    }

    if (ok && sym_total > 0u) {
        for (uint32_t k = 0u; k < sym_total; k++) {
            sorted[k].name = (const char *)(str_pool.data + name_offs[k]);
            sorted[k].member_idx = sym_midx[k];
        }
        qsort(sorted, sym_total, sizeof(DefSymRef), def_cmp_symref);
    }

    /* Compute exact archive member offsets:
     *   [0..8):        "!<arch>\n"
     *   Member 1 "/":  4 + 4*sym_total + str_pool.len
     *   Member 2 "/":  4 + 4*exp_cnt + 4 + 2*sym_total + str_pool.len
     *   Import members: 60 + 20 + slen + 1 + dll_len + 1 [+ export_as_len + 1] (even-padded) */
    size_t m1_sz = 4u + (size_t)sym_total * 4u + str_pool.len;
    size_t m2_sz = 4u + (size_t)exp_cnt * 4u + 4u + (size_t)sym_total * 2u + str_pool.len;
    uint64_t cur_off = 8u + 60u + m1_sz + (m1_sz & 1u) + 60u + m2_sz + (m2_sz & 1u);
    for (uint32_t i = 0u; i < exp_cnt && ok; i++) {
        if (cur_off > UINT32_MAX) { ok = false; break; }
        mem_offs[i] = (uint32_t)cur_off;
        bool use_export_as = (exps[i].export_as != NULL && !(exps[i].has_ordinal && exps[i].noname));
        size_t extra_exp = use_export_as ? (strlen(exps[i].export_as) + 1u) : 0u;
        size_t msz = 20u + strlen(exps[i].sym) + 1u + dll_len + 1u + extra_exp;
        cur_off += 60u + msz + (msz & 1u);
    }

    /* Emit Archive Magic + First Linker Member ("/") */
    if (ok) {
        ok = zeus_buf_push_bytes(&ar, "!<arch>\n", 8u) &&
             def_push_ar_hdr(&ar, "/", m1_sz) &&
             def_push_be32(&ar, sym_total);
    }
    for (uint32_t i = 0u; i < sym_total && ok; i++) {
        ok = def_push_be32(&ar, mem_offs[sym_midx[i]]);
    }
    if (ok && str_pool.len > 0u) {
        ok = zeus_buf_push_bytes(&ar, str_pool.data, str_pool.len);
    }
    if (ok && (m1_sz & 1u) != 0u) {
        ok = zeus_buf_push_u8(&ar, (uint8_t)'\n');
    }

    /* Emit Second Linker Member ("/") with sorted symbols (MSVC/COFF spec) */
    if (ok) {
        ok = def_push_ar_hdr(&ar, "/", m2_sz) &&
             zeus_buf_push_le32(&ar, exp_cnt);
    }
    for (uint32_t i = 0u; i < exp_cnt && ok; i++) {
        ok = zeus_buf_push_le32(&ar, mem_offs[i]);
    }
    if (ok) {
        ok = zeus_buf_push_le32(&ar, sym_total);
    }
    for (uint32_t k = 0u; k < sym_total && ok; k++) {
        ok = zeus_buf_push_le16(&ar, (uint16_t)(sorted[k].member_idx + 1u));
    }
    for (uint32_t k = 0u; k < sym_total && ok; k++) {
        ok = zeus_buf_push_bytes(&ar, sorted[k].name, strlen(sorted[k].name) + 1u);
    }
    if (ok && (m2_sz & 1u) != 0u) {
        ok = zeus_buf_push_u8(&ar, (uint8_t)'\n');
    }

    /* Emit Short COFF Import Members */
    for (uint32_t i = 0u; i < exp_cnt && ok; i++) {
        size_t slen = strlen(exps[i].sym);
        bool use_export_as = (exps[i].export_as != NULL && !(exps[i].has_ordinal && exps[i].noname));
        size_t elen = use_export_as ? strlen(exps[i].export_as) : 0u;
        uint32_t data_sz = (uint32_t)(slen + 1u + dll_len + 1u + (use_export_as ? (elen + 1u) : 0u));
        size_t msz = 20u + (size_t)data_sz;
        uint16_t imp_type = exps[i].is_data ? DEF_IMPORT_DATA : DEF_IMPORT_CODE;
        uint16_t name_type = (exps[i].has_ordinal && exps[i].noname)
                                 ? DEF_IMPORT_ORDINAL
                                 : (use_export_as ? DEF_IMPORT_NAME_EXPORTAS : DEF_IMPORT_NAME);
        uint16_t type_word = (uint16_t)(imp_type | (name_type << 2));
        uint16_t hint_or_ord = exps[i].has_ordinal ? exps[i].ordinal : (uint16_t)(i & 0xffffu);
        char mname[24];
        (void)snprintf(mname, sizeof(mname), "imp_%u.obj/", i);
        ok = def_push_ar_hdr(&ar, mname, msz) &&
             zeus_buf_push_le16(&ar, 0u) &&          /* Sig1 = IMAGE_FILE_MACHINE_UNKNOWN */
             zeus_buf_push_le16(&ar, 0xffffu) &&     /* Sig2 = IMPORT_OBJECT_HDR_SIG2 */
             zeus_buf_push_le16(&ar, 0u) &&          /* Version */
             zeus_buf_push_le16(&ar, machine) &&
             zeus_buf_push_le32(&ar, 0u) &&          /* TimeDateStamp */
             zeus_buf_push_le32(&ar, data_sz) &&
             zeus_buf_push_le16(&ar, hint_or_ord) &&
             zeus_buf_push_le16(&ar, type_word) &&
             zeus_buf_push_bytes(&ar, exps[i].sym, slen + 1u) &&
             zeus_buf_push_bytes(&ar, dll_name, dll_len + 1u) &&
             (!use_export_as || zeus_buf_push_bytes(&ar, exps[i].export_as, elen + 1u));
        if (ok && (msz & 1u) != 0u) {
            ok = zeus_buf_push_u8(&ar, (uint8_t)'\n');
        }
    }

    if (ok) {
        (void)remove(lib_path);
        FILE *ofp = fopen(lib_path, "wb");
        if (ofp == NULL) {
            def_err(diags, "def_import: failed to open output .lib for writing", lib_path);
            ok = false;
        } else {
            if (fwrite(ar.data, 1u, ar.len, ofp) != ar.len) {
                def_err(diags, "def_import: write error on output .lib", lib_path);
                ok = false;
            }
            if (fclose(ofp) != 0) {
                def_err(diags, "def_import: close error on output .lib", lib_path);
                ok = false;
            }
        }
    } else {
        def_err(diags, "def_import: out of memory building COFF import library", lib_path);
    }

    if (ok && out_export_count != NULL) {
        *out_export_count = exp_cnt;
    }

    for (uint32_t i = 0u; i < exp_cnt; i++) {
        free(exps[i].sym);
        free(exps[i].export_as);
    }
    free(exps);
    free(name_offs);
    free(sym_midx);
    free(mem_offs);
    free(sorted);
    zeus_buf_free(&str_pool);
    zeus_buf_free(&ar);
    return ok;
}
