#ifndef ZEUS_BUF_H
#define ZEUS_BUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ZeusBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
} ZeusBuf;

void zeus_buf_init(ZeusBuf *buf);
void zeus_buf_free(ZeusBuf *buf);
void zeus_buf_clear(ZeusBuf *buf);

bool zeus_buf_reserve(ZeusBuf *buf, size_t additional);
bool zeus_buf_push_bytes(ZeusBuf *buf, const void *src, size_t len);
bool zeus_buf_push_zero(ZeusBuf *buf, size_t len);
bool zeus_buf_push_u8(ZeusBuf *buf, uint8_t v);
bool zeus_buf_push_le16(ZeusBuf *buf, uint16_t v);
bool zeus_buf_push_le32(ZeusBuf *buf, uint32_t v);
bool zeus_buf_push_le64(ZeusBuf *buf, uint64_t v);
bool zeus_buf_push_str(ZeusBuf *buf, const char *s);
bool zeus_buf_align_zero(ZeusBuf *buf, size_t align);

bool zeus_buf_patch_le32(ZeusBuf *buf, size_t offset, uint32_t v);
bool zeus_buf_patch_le64(ZeusBuf *buf, size_t offset, uint64_t v);

#endif /* ZEUS_BUF_H */
