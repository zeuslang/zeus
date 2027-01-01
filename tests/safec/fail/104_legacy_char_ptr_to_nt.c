/* EXPECT: [SC0111] */
/* ZEUS-032 item 1: Reject passing legacy char * to unannotated const char * (__null_terminated) */
#include "legacy_char_hdr.h"

static int copy_str(const char *_Nullable raw_ptr, size_t raw_len) {
    return (raw_ptr != NULL && raw_len > 0u) ? 1 : 0;
}

int main(void) {
    LegacyStrBuf res = { NULL, 0u };
    __unsafe { res = make_legacy_str_buf(); }
    return copy_str(res.msl, res.msl_len);
}
