/* ZEUS-044 negative test: two mutating helper calls in one argument list MUST still fail [SC0112]. */
#include <stddef.h>

static int bump_buf(char *__counted_by(cap) buf, size_t cap) {
    if (cap > 0u) { buf[0] = 'x'; }
    return (int)cap;
}

static int take2(int a, int b) {
    return a + b;
}

int main(void) {
    char a[4] = "aaa";
    char b[4] = "bbb";
    return take2(bump_buf(a, sizeof(a)), bump_buf(b, sizeof(b)));
}
