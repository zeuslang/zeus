/* ZEUS-044 negative test: read-only helper + mutating helper on the SAME buffer MUST still fail [SC0112]. */
#include <stddef.h>

static const char *__null_terminated cstr_view(const char *__counted_by(cap) buf, size_t cap) {
    for (size_t i = 0u; i < cap; i++) {
        if (buf[i] == '\0') {
            const char *__null_terminated res = "";
            __unsafe { res = __unsafe_forge_null_terminated(const char *, buf); }
            return res;
        }
    }
    return "";
}

static int mutate_first(char *__counted_by(cap) buf, size_t cap) {
    if (cap > 0u) { buf[0] = 'Z'; }
    return 1;
}

static int sink(const char *__null_terminated s, int k) {
    return (int)s[0] + k;
}

int main(void) {
    char a[8] = "hello";
    return sink(cstr_view(a, sizeof(a)), mutate_first(a, sizeof(a)));
}
