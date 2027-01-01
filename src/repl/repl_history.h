#ifndef ZEUS_REPL_HISTORY_H
#define ZEUS_REPL_HISTORY_H

#include <stdbool.h>
#include <stddef.h>

#define ZEUS_REPL_HISTORY_MAX 2000u

typedef struct ZeusReplHistory {
    char **entries;
    size_t count;
    size_t cap;
    size_t max_entries;
    char *path;
} ZeusReplHistory;

void zeus_repl_history_init(ZeusReplHistory *h, const char *path);
void zeus_repl_history_free(ZeusReplHistory *h);
char *zeus_repl_history_default_path(void);

bool zeus_repl_history_load(ZeusReplHistory *h);
bool zeus_repl_history_save(const ZeusReplHistory *h);
void zeus_repl_history_add(ZeusReplHistory *h, const char *entry);
void zeus_repl_history_clear(ZeusReplHistory *h);

/* Prefix-filtered navigation: returns index into h->entries, or (size_t)-1 if none */
size_t zeus_repl_history_prefix_prev(const ZeusReplHistory *h, size_t from_idx,
                                    const char *prefix, size_t prefix_len);
size_t zeus_repl_history_prefix_next(const ZeusReplHistory *h, size_t from_idx,
                                    const char *prefix, size_t prefix_len);

/* Reverse substring search (Ctrl+R): returns index <= from_idx, or (size_t)-1 if none */
size_t zeus_repl_history_reverse_search(const ZeusReplHistory *h, size_t from_idx,
                                       const char *needle);

/* Fish-style ghost autosuggestion: returns pointer to suffix inside h->entries[i], or NULL */
const char *zeus_repl_history_ghost(const ZeusReplHistory *h, const char *line, size_t len);

/* Format last `limit` entries into a malloc'd string for `:history [N]` */
char *zeus_repl_history_format(const ZeusReplHistory *h, size_t limit);

#endif /* ZEUS_REPL_HISTORY_H */
