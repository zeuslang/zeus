#ifndef ZEUS_OS_H
#define ZEUS_OS_H

#include "core/zeus_core.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Isolated host-OS primitives for libzeus (macOS, Linux, Windows, Emscripten, WASI).
 * Keeping platform headers strictly inside src/core/os.c keeps core compiler,
 * frontend, IR, optimizer, and linker modules pure ISO C11 with zero scattered
 * platform #ifdefs.
 */

bool zeus_os_is_tty(FILE *stream);
bool zeus_os_is_regular_file(const char *path, uint64_t *out_size);
bool zeus_os_is_dir(const char *path);
bool zeus_os_mkdir(const char *path);
unsigned long zeus_os_getpid(void);
bool zeus_os_self_exe_path(char *out_path, size_t out_cap);

#endif /* ZEUS_OS_H */
