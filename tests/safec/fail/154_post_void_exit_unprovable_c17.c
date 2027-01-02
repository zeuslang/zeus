/* EXPECT: [SC0054] */
#include <safec.h>

typedef struct { int len; } Buf;

_Post(b->len > 0)
static void bad_void_post(Buf *__single b, int flag) {
    if (flag) {
        b->len = 8;
    }
    /* Implicit void exit without guaranteeing b->len > 0 on else path */
}

int main(void) {
    Buf b = { 0 };
    bad_void_post(&b, 0);
    return b.len;
}
