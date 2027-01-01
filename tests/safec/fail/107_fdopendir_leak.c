/* EXPECT: [SC0003] */
/* ZEUS-021 soundness: fdopendir returns _Owned_by(closedir) _Nullable and leaks if unclosed */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>

void leak_fdopendir(int fd) {
    DIR *_Owned_by(closedir) _Nullable dp = fdopendir(fd);
    (void)dp;
}
