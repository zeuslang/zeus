#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#elif !defined(_WIN32) && !defined(__wasi__)
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "core/os.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <direct.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>
#include <windows.h>
#elif !defined(__wasi__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

bool zeus_os_is_tty(FILE *stream) {
    if (stream == NULL) { return false; }
#if defined(_WIN32)
    return _isatty(_fileno(stream)) != 0;
#elif defined(__EMSCRIPTEN__) || defined(__wasi__)
    return false;
#elif defined(__APPLE__) || defined(__linux__) || defined(__unix__)
    return isatty(fileno(stream)) != 0;
#else
    return false;
#endif
}

bool zeus_os_is_regular_file(const char *path, uint64_t *out_size) {
    if (out_size != NULL) { *out_size = 0u; }
    if (path == NULL || path[0] == '\0') { return false; }
#if defined(__wasi__)
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    if (out_size != NULL) {
        if (fseek(fp, 0, SEEK_END) == 0) {
            long sz = ftell(fp);
            if (sz > 0) { *out_size = (uint64_t)sz; }
        }
    }
    (void)fclose(fp);
    return true;
#else
    struct stat st;
    if (stat(path, &st) != 0 || (st.st_mode & S_IFREG) == 0) {
        return false;
    }
    if (out_size != NULL) {
        *out_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;
    }
    return true;
#endif
}

bool zeus_os_is_dir(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
#if defined(__wasi__)
    return false;
#else
    struct stat st;
    return stat(path, &st) == 0 && (st.st_mode & S_IFDIR) != 0;
#endif
}

bool zeus_os_mkdir(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
#if defined(_WIN32)
    return _mkdir(path) == 0 || errno == EEXIST;
#elif defined(__wasi__)
    return false;
#else
    return mkdir(path, 0755) == 0 || errno == EEXIST;
#endif
}

unsigned long zeus_os_getpid(void) {
#if defined(_WIN32)
    return (unsigned long)_getpid();
#elif defined(__wasi__)
    return 1ul;
#else
    return (unsigned long)getpid();
#endif
}

bool zeus_os_self_exe_path(char *out_path, size_t out_cap) {
    if (out_path == NULL || out_cap < 2u) { return false; }
    out_path[0] = '\0';
#if defined(__APPLE__)
    char stack_buf[4096];
    char *raw = stack_buf;
    char *heap_raw = NULL;
    uint32_t sz = (uint32_t)sizeof(stack_buf);
    if (_NSGetExecutablePath(raw, &sz) != 0) {
        if (sz == 0u || sz > 65536u) { return false; }
        heap_raw = (char *)malloc((size_t)sz);
        if (heap_raw == NULL) { return false; }
        raw = heap_raw;
        if (_NSGetExecutablePath(raw, &sz) != 0) {
            free(heap_raw);
            return false;
        }
    }
    char *resolved = realpath(raw, NULL);
    const char *src = (resolved != NULL) ? resolved : raw;
    size_t len = strlen(src);
    bool ok = (len > 0u && len + 1u <= out_cap);
    if (ok) {
        memcpy(out_path, src, len + 1u);
    }
    free(resolved);
    free(heap_raw);
    return ok;
#elif defined(__linux__)
    char raw[4096];
    ssize_t n = readlink("/proc/self/exe", raw, sizeof(raw) - 1u);
    if (n <= 0 || (size_t)n >= sizeof(raw)) { return false; }
    raw[(size_t)n] = '\0';
    char *resolved = realpath(raw, NULL);
    const char *src = (resolved != NULL) ? resolved : raw;
    size_t len = strlen(src);
    bool ok = (len > 0u && len + 1u <= out_cap);
    if (ok) {
        memcpy(out_path, src, len + 1u);
    }
    free(resolved);
    return ok;
#elif defined(_WIN32)
    wchar_t wbuf[4096];
    DWORD wlen = GetModuleFileNameW(NULL, wbuf, (DWORD)(sizeof(wbuf) / sizeof(wbuf[0])));
    if (wlen == 0u || wlen >= (DWORD)(sizeof(wbuf) / sizeof(wbuf[0]))) {
        char abuf[4096];
        DWORD alen = GetModuleFileNameA(NULL, abuf, (DWORD)sizeof(abuf));
        if (alen == 0u || alen >= (DWORD)sizeof(abuf) || (size_t)alen + 1u > out_cap) {
            return false;
        }
        memcpy(out_path, abuf, (size_t)alen + 1u);
        return true;
    }
    int max_out = (out_cap > 65536u) ? 65535 : (int)(out_cap - 1u);
    int n = WideCharToMultiByte(CP_UTF8, 0u, wbuf, (int)wlen,
                                out_path, max_out, NULL, NULL);
    if (n <= 0 || (size_t)n >= out_cap) {
        out_path[0] = '\0';
        return false;
    }
    out_path[(size_t)n] = '\0';
    return true;
#else
    return false;
#endif
}

ZeusReadFileStatus zeus_read_regular_file_limited(const char *path, bool has_limit,
                                                  uint64_t limit_bytes, size_t max_budget,
                                                  bool probe_only, uint8_t **out_data,
                                                  size_t *out_len) {
    if (out_data != NULL) { *out_data = NULL; }
    if (out_len != NULL) { *out_len = 0u; }
    if (path == NULL || path[0] == '\0') { return ZEUS_READ_FILE_NOT_FOUND; }

#if defined(_WIN32)
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            return ZEUS_READ_FILE_NOT_FOUND;
        }
        return ZEUS_READ_FILE_IO_ERR;
    }
    if (GetFileType(h) != FILE_TYPE_DISK) {
        CloseHandle(h);
        return ZEUS_READ_FILE_NOT_REGULAR;
    }
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0) {
        CloseHandle(h);
        return ZEUS_READ_FILE_IO_ERR;
    }
    uint64_t fsz = (uint64_t)li.QuadPart;
    uint64_t want = (has_limit && limit_bytes < fsz) ? limit_bytes : fsz;
    if (probe_only) {
        CloseHandle(h);
        if (out_len != NULL) { *out_len = (want > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)want; }
        return ZEUS_READ_FILE_OK;
    }
    if (want > (uint64_t)max_budget) {
        CloseHandle(h);
        return ZEUS_READ_FILE_TOO_LARGE;
    }
    size_t ulen = (size_t)want;
    uint8_t *buf = (uint8_t *)malloc(ulen > 0u ? ulen : 1u);
    if (buf == NULL) {
        CloseHandle(h);
        return ZEUS_READ_FILE_IO_ERR;
    }
    size_t got = 0u;
    while (got < ulen) {
        DWORD chunk = (ulen - got > 0x40000000u) ? 0x40000000u : (DWORD)(ulen - got);
        DWORD nr = 0u;
        if (!ReadFile(h, buf + got, chunk, &nr, NULL)) {
            free(buf);
            CloseHandle(h);
            return ZEUS_READ_FILE_IO_ERR;
        }
        if (nr == 0u) { break; }
        got += (size_t)nr;
    }
    CloseHandle(h);
    if (out_data != NULL) { *out_data = buf; } else { free(buf); }
    if (out_len != NULL) { *out_len = got; }
    return ZEUS_READ_FILE_OK;
#elif defined(__wasi__)
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return ZEUS_READ_FILE_NOT_FOUND; }
    if (fseek(fp, 0, SEEK_END) != 0) {
        (void)fclose(fp);
        return ZEUS_READ_FILE_IO_ERR;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        (void)fclose(fp);
        return ZEUS_READ_FILE_IO_ERR;
    }
    rewind(fp);
    uint64_t fsz = (uint64_t)sz;
    uint64_t want = (has_limit && limit_bytes < fsz) ? limit_bytes : fsz;
    if (probe_only) {
        (void)fclose(fp);
        if (out_len != NULL) { *out_len = (want > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)want; }
        return ZEUS_READ_FILE_OK;
    }
    if (want > (uint64_t)max_budget) {
        (void)fclose(fp);
        return ZEUS_READ_FILE_TOO_LARGE;
    }
    size_t ulen = (size_t)want;
    uint8_t *buf = (uint8_t *)malloc(ulen > 0u ? ulen : 1u);
    if (buf == NULL) {
        (void)fclose(fp);
        return ZEUS_READ_FILE_IO_ERR;
    }
    size_t got = (ulen > 0u) ? fread(buf, 1u, ulen, fp) : 0u;
    bool io_err = (ferror(fp) != 0);
    (void)fclose(fp);
    if (io_err) {
        free(buf);
        return ZEUS_READ_FILE_IO_ERR;
    }
    if (out_data != NULL) { *out_data = buf; } else { free(buf); }
    if (out_len != NULL) { *out_len = got; }
    return ZEUS_READ_FILE_OK;
#else
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) { return ZEUS_READ_FILE_NOT_FOUND; }
        if (errno == ENXIO || errno == EISDIR) { return ZEUS_READ_FILE_NOT_REGULAR; }
        return ZEUS_READ_FILE_IO_ERR;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return ZEUS_READ_FILE_IO_ERR;
    }
    if (!S_ISREG(st.st_mode)) {
        (void)close(fd);
        return ZEUS_READ_FILE_NOT_REGULAR;
    }
    uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;
    uint64_t want = (has_limit && limit_bytes < fsz) ? limit_bytes : fsz;
    if (probe_only) {
        (void)close(fd);
        if (out_len != NULL) { *out_len = (want > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)want; }
        return ZEUS_READ_FILE_OK;
    }
    if (want > (uint64_t)max_budget) {
        (void)close(fd);
        return ZEUS_READ_FILE_TOO_LARGE;
    }
    size_t ulen = (size_t)want;
    uint8_t *buf = (uint8_t *)malloc(ulen > 0u ? ulen : 1u);
    if (buf == NULL) {
        (void)close(fd);
        return ZEUS_READ_FILE_IO_ERR;
    }
    size_t got = 0u;
    while (got < ulen) {
        ssize_t n = read(fd, buf + got, ulen - got);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            free(buf);
            (void)close(fd);
            return ZEUS_READ_FILE_IO_ERR;
        }
        if (n == 0) { break; }
        got += (size_t)n;
    }
    (void)close(fd);
    if (out_data != NULL) { *out_data = buf; } else { free(buf); }
    if (out_len != NULL) { *out_len = got; }
    return ZEUS_READ_FILE_OK;
#endif
}
