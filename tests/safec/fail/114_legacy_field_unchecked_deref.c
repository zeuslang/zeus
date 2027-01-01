/* EXPECT: [SC0020] */
/* ZEUS-034 soundness: Unchecked dereference of legacy system struct nullable field must fail [SC0020]. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif
#include <netdb.h>
#include <stddef.h>

int bad_deref(struct addrinfo *__single node) {
    return node->ai_next->ai_family;
}
