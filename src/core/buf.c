#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdlib.h>
#include <string.h>

#define ZEUS_BUF_INIT_CAP 64u

void zeus_buf_init(ZeusBuf *buf) {
    ZEUS_ASSERT(buf != NULL);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

void zeus_buf_free(ZeusBuf *buf) {
    if (buf == NULL) {
        return;
    }
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

void zeus_buf_clear(ZeusBuf *buf) {
    ZEUS_ASSERT(buf != NULL);
    buf->len = 0;
}

bool zeus_buf_reserve(ZeusBuf *buf, size_t additional) {
    ZEUS_ASSERT(buf != NULL);
    size_t needed = 0;
    if (!zeus_add_size(buf->len, additional, &needed)) {
        return false;
    }
    if (needed <= buf->cap) {
        return true;
    }

    size_t new_cap = buf->cap != 0 ? buf->cap : ZEUS_BUF_INIT_CAP;
    while (new_cap < needed) {
        size_t doubled = 0;
        if (!zeus_mul_size(new_cap, 2u, &doubled)) {
            new_cap = needed;
            break;
        }
        new_cap = doubled;
    }

    uint8_t *next = (uint8_t *)realloc(buf->data, new_cap);
    if (next == NULL) {
        return false;
    }
    buf->data = next;
    buf->cap = new_cap;
    return true;
}

bool zeus_buf_push_bytes(ZeusBuf *buf, const void *src, size_t len) {
    if (len == 0) {
        return true;
    }
    ZEUS_ASSERT(src != NULL);
    if (!zeus_buf_reserve(buf, len)) {
        return false;
    }
    memcpy(buf->data + buf->len, src, len);
    buf->len += len;
    return true;
}

bool zeus_buf_push_zero(ZeusBuf *buf, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!zeus_buf_reserve(buf, len)) {
        return false;
    }
    memset(buf->data + buf->len, 0, len);
    buf->len += len;
    return true;
}

bool zeus_buf_push_u8(ZeusBuf *buf, uint8_t v) {
    if (!zeus_buf_reserve(buf, 1u)) {
        return false;
    }
    buf->data[buf->len++] = v;
    return true;
}

bool zeus_buf_push_le16(ZeusBuf *buf, uint16_t v) {
    uint8_t tmp[2];
    zeus_write_le16(tmp, v);
    return zeus_buf_push_bytes(buf, tmp, sizeof(tmp));
}

bool zeus_buf_push_le32(ZeusBuf *buf, uint32_t v) {
    uint8_t tmp[4];
    zeus_write_le32(tmp, v);
    return zeus_buf_push_bytes(buf, tmp, sizeof(tmp));
}

bool zeus_buf_push_le64(ZeusBuf *buf, uint64_t v) {
    uint8_t tmp[8];
    zeus_write_le64(tmp, v);
    return zeus_buf_push_bytes(buf, tmp, sizeof(tmp));
}

bool zeus_buf_push_str(ZeusBuf *buf, const char *s) {
    ZEUS_ASSERT(s != NULL);
    return zeus_buf_push_bytes(buf, s, strlen(s));
}

bool zeus_buf_align_zero(ZeusBuf *buf, size_t align) {
    size_t aligned = 0;
    if (!zeus_align_up_size(buf->len, align, &aligned)) {
        return false;
    }
    return zeus_buf_push_zero(buf, aligned - buf->len);
}

bool zeus_buf_patch_le32(ZeusBuf *buf, size_t offset, uint32_t v) {
    ZEUS_ASSERT(buf != NULL);
    size_t end = 0;
    if (!zeus_add_size(offset, 4u, &end) || end > buf->len) {
        return false;
    }
    zeus_write_le32(buf->data + offset, v);
    return true;
}

bool zeus_buf_patch_le64(ZeusBuf *buf, size_t offset, uint64_t v) {
    ZEUS_ASSERT(buf != NULL);
    size_t end = 0;
    if (!zeus_add_size(offset, 8u, &end) || end > buf->len) {
        return false;
    }
    zeus_write_le64(buf->data + offset, v);
    return true;
}
