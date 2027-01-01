/* EXPECT: SC0011 */
#include <stddef.h>
#include <stdint.h>
#include <safec.h>

typedef int (*EscapeFn)(void *_Unchecked _Nullable ctx,
                        const uint8_t *__counted_by(len) buf, size_t len);

int bad_escape(EscapeFn fn, void *_Unchecked _Nullable ctx) {
    uint8_t stack_buf[8] = { 0 };
    return fn(ctx, stack_buf, 8u); /* must still fail [SC0011]: missing _Noescape! */
}
