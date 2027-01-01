#include "link/ld_script.h"

#include "core/zeus_core.h"

#include <stdlib.h>
#include <string.h>

#define LDS_MAX_ENTRIES     512u
#define LDS_MAX_SEARCH_DIRS 64u
#define LDS_MAX_DEPTH       16u

static char *lds_strdup(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p == NULL) { return NULL; }
    memcpy(p, s, n + 1u);
    return p;
}

bool zeus_ld_script_is_ascii(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 5u || len > (256u * 1024u)) { return false; }
    if (len >= 4u && memcmp(buf, "\x7f" "ELF", 4u) == 0) { return false; }
    if (len >= 8u && (memcmp(buf, "!<arch>\n", 8u) == 0 ||
                      memcmp(buf, "!<thin>\n", 8u) == 0)) { return false; }
    size_t scan = len < 4096u ? len : 4096u;
    for (size_t i = 0u; i < scan; i++) {
        uint8_t c = buf[i];
        if (c == 0u || (c < 0x20u && c != '\t' && c != '\n' && c != '\r' && c != '\f')) {
            return false;
        }
    }
    return true;
}

static size_t lds_skip_ws(const char *s, size_t len, size_t pos) {
    while (pos < len) {
        char c = s[pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == ',') {
            pos++;
            continue;
        }
        if (c == '/' && pos + 1u < len && s[pos + 1u] == '*') {
            pos += 2u;
            while (pos + 1u < len && !(s[pos] == '*' && s[pos + 1u] == '/')) { pos++; }
            pos = (pos + 1u < len) ? (pos + 2u) : len;
            continue;
        }
        if (c == '#') {
            while (pos < len && s[pos] != '\n') { pos++; }
            continue;
        }
        break;
    }
    return pos;
}

static size_t lds_read_tok(const char *s, size_t len, size_t pos,
                           char *out, size_t out_cap) {
    pos = lds_skip_ws(s, len, pos);
    if (pos >= len) { out[0] = '\0'; return pos; }
    if (s[pos] == '(' || s[pos] == ')' || s[pos] == ';') {
        if (out_cap >= 2u) { out[0] = s[pos]; out[1] = '\0'; }
        return pos + 1u;
    }
    if (s[pos] == '"') {
        pos++;
        size_t w = 0u;
        while (pos < len && s[pos] != '"') {
            if (w + 1u < out_cap) { out[w++] = s[pos]; }
            pos++;
        }
        if (pos < len && s[pos] == '"') { pos++; }
        out[w] = '\0';
        return pos;
    }
    size_t w = 0u;
    while (pos < len) {
        char c = s[pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
            c == ',' || c == '(' || c == ')' || c == ';' || c == '#' ||
            (c == '/' && pos + 1u < len && s[pos + 1u] == '*')) {
            break;
        }
        if (w + 1u < out_cap) { out[w++] = c; }
        pos++;
    }
    out[w] = '\0';
    return pos;
}

static bool lds_push_entry(ZeusLdScript *out, const char *tok,
                           bool as_needed, bool from_group) {
    if (tok[0] == '\0' || out->entry_count >= LDS_MAX_ENTRIES) { return true; }
    bool is_lib = false;
    bool is_exact = false;
    const char *raw = tok;
    if (tok[0] == '-' && tok[1] == 'l' && tok[2] != '\0') {
        is_lib = true;
        if (tok[2] == ':' && tok[3] != '\0') {
            is_exact = true;
            raw = tok + 3;
        } else {
            raw = tok + 2;
        }
    }
    if (out->entry_count >= out->entry_cap) {
        uint32_t nc = out->entry_cap != 0u ? out->entry_cap * 2u : 16u;
        ZeusLdScriptEntry *ne = (ZeusLdScriptEntry *)zeus_realloc_array(
            out->entries, (size_t)nc, sizeof(ZeusLdScriptEntry));
        if (ne == NULL) { return false; }
        out->entries = ne;
        out->entry_cap = nc;
    }
    char *dup = lds_strdup(raw);
    if (dup == NULL) { return false; }
    ZeusLdScriptEntry *e = &out->entries[out->entry_count++];
    e->path = dup;
    e->is_lib = is_lib;
    e->is_exact = is_exact;
    e->as_needed = as_needed;
    e->from_group = from_group;
    return true;
}

static bool lds_push_search_dir(ZeusLdScript *out, const char *dir) {
    if (dir[0] == '\0' || out->search_dir_count >= LDS_MAX_SEARCH_DIRS) { return true; }
    if (out->search_dir_count >= out->search_dir_cap) {
        uint32_t nc = out->search_dir_cap != 0u ? out->search_dir_cap * 2u : 8u;
        char **nd = (char **)zeus_realloc_array(out->search_dirs, (size_t)nc, sizeof(char *));
        if (nd == NULL) { return false; }
        out->search_dirs = nd;
        out->search_dir_cap = nc;
    }
    char *dup = lds_strdup(dir);
    if (dup == NULL) { return false; }
    out->search_dirs[out->search_dir_count++] = dup;
    return true;
}

static size_t lds_skip_parens(const char *s, size_t len, size_t pos) {
    char tok[64];
    uint32_t depth = 1u;
    while (pos < len && depth > 0u) {
        pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
        if (tok[0] == '\0') { break; }
        if (strcmp(tok, "(") == 0) { depth++; }
        else if (strcmp(tok, ")") == 0) { depth--; }
    }
    return pos;
}

static bool lds_parse_file_list(const char *s, size_t len, size_t *io_pos,
                                bool as_needed, bool from_group, uint32_t depth,
                                ZeusLdScript *out) {
    if (depth >= LDS_MAX_DEPTH) { return false; }
    char tok[512];
    while (*io_pos < len) {
        *io_pos = lds_read_tok(s, len, *io_pos, tok, sizeof(tok));
        if (tok[0] == '\0' || strcmp(tok, ")") == 0) { return true; }
        if (strcmp(tok, ";") == 0) { continue; }
        if (strcmp(tok, "AS_NEEDED") == 0) {
            *io_pos = lds_read_tok(s, len, *io_pos, tok, sizeof(tok));
            if (strcmp(tok, "(") != 0) { continue; }
            if (!lds_parse_file_list(s, len, io_pos, true, from_group, depth + 1u, out)) {
                return false;
            }
            continue;
        }
        if (strcmp(tok, "(") == 0) {
            if (!lds_parse_file_list(s, len, io_pos, as_needed, from_group, depth + 1u, out)) {
                return false;
            }
            continue;
        }
        if (!lds_push_entry(out, tok, as_needed, from_group)) { return false; }
    }
    return true;
}

bool zeus_ld_script_parse(const uint8_t *buf, size_t len, ZeusLdScript *out) {
    if (out == NULL) { return false; }
    memset(out, 0, sizeof(*out));
    if (buf == NULL || len == 0u) { return false; }

    const char *s = (const char *)buf;
    size_t pos = 0u;
    bool parsed_any = false;
    char tok[512];
    while (pos < len) {
        pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
        if (tok[0] == '\0') { break; }
        if (strcmp(tok, ";") == 0) { continue; }
        if (strcmp(tok, "GROUP") == 0 || strcmp(tok, "INPUT") == 0) {
            bool is_grp = (strcmp(tok, "GROUP") == 0);
            pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
            if (strcmp(tok, "(") != 0) { continue; }
            parsed_any = true;
            if (!lds_parse_file_list(s, len, &pos, false, is_grp, 0u, out)) {
                zeus_ld_script_free(out);
                return false;
            }
        } else if (strcmp(tok, "SEARCH_DIR") == 0) {
            pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
            if (strcmp(tok, "(") != 0) { continue; }
            parsed_any = true;
            pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
            if (tok[0] != '\0' && strcmp(tok, ")") != 0) {
                if (!lds_push_search_dir(out, tok)) { zeus_ld_script_free(out); return false; }
                pos = lds_skip_parens(s, len, pos);
            }
        } else if (strcmp(tok, "OUTPUT_FORMAT") == 0) {
            pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
            if (strcmp(tok, "(") != 0) { continue; }
            parsed_any = true;
            pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
            if (tok[0] != '\0' && strcmp(tok, ")") != 0) {
                if (out->output_format == NULL) {
                    out->output_format = lds_strdup(tok);
                    if (out->output_format == NULL) { zeus_ld_script_free(out); return false; }
                }
                pos = lds_skip_parens(s, len, pos);
            }
        } else if (strcmp(tok, "TARGET") == 0 || strcmp(tok, "EXTERN") == 0 ||
                   strcmp(tok, "ENTRY") == 0) {
            parsed_any = true;
            pos = lds_read_tok(s, len, pos, tok, sizeof(tok));
            if (strcmp(tok, "(") == 0) { pos = lds_skip_parens(s, len, pos); }
        }
    }
    if (!parsed_any) {
        zeus_ld_script_free(out);
        return false;
    }
    return true;
}

void zeus_ld_script_free(ZeusLdScript *script) {
    if (script == NULL) { return; }
    for (uint32_t i = 0u; i < script->entry_count; i++) {
        free(script->entries[i].path);
    }
    free(script->entries);
    for (uint32_t i = 0u; i < script->search_dir_count; i++) {
        free(script->search_dirs[i]);
    }
    free(script->search_dirs);
    free(script->output_format);
    memset(script, 0, sizeof(*script));
}
