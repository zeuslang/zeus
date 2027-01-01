#pragma clang safe_c legacy
#include <stddef.h>

typedef struct LegacyStrBuf {
    char *msl;
    size_t msl_len;
} LegacyStrBuf;

LegacyStrBuf make_legacy_str_buf(void);
