#include "core/target.h"
#include "core/zeus_core.h"

#include <string.h>

static const ZeusTarget k_targets[] = {
    {
        .kind = ZEUS_TARGET_ARM64_DARWIN,
        .name = "arm64-darwin",
        .arch = ZEUS_ARCH_ARM64,
        .os = ZEUS_OS_DARWIN,
        .abi = ZEUS_ABI_ARM64_DARWIN,
        .obj_format = ZEUS_OBJ_MACHO,
        .ptr_size = 8u,
        .long_size = 8u,
        .wchar_size = 4u,
        .long_double_size = 8u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = true,
        .has_leading_underscore = true,
        .has_red_zone = false,
        .varargs_on_stack = true,
        .needs_chkstk = false,
        .reserves_x18 = true,
    },
    {
        .kind = ZEUS_TARGET_ARM64_LINUX,
        .name = "arm64-linux",
        .arch = ZEUS_ARCH_ARM64,
        .os = ZEUS_OS_LINUX,
        .abi = ZEUS_ABI_ARM64_LINUX,
        .obj_format = ZEUS_OBJ_ELF,
        .ptr_size = 8u,
        .long_size = 8u,
        .wchar_size = 4u,
        .long_double_size = 16u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = false,
        .wchar_is_signed = false,
        .has_leading_underscore = false,
        .has_red_zone = false,
        .varargs_on_stack = false,
        .needs_chkstk = false,
        .reserves_x18 = true,
    },
    {
        .kind = ZEUS_TARGET_ARM64_WINDOWS,
        .name = "arm64-windows",
        .arch = ZEUS_ARCH_ARM64,
        .os = ZEUS_OS_WINDOWS,
        .abi = ZEUS_ABI_ARM64_WIN64,
        .obj_format = ZEUS_OBJ_COFF,
        .ptr_size = 8u,
        .long_size = 4u,
        .wchar_size = 2u,
        .long_double_size = 8u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = false,
        .has_leading_underscore = false,
        .has_red_zone = false,
        .varargs_on_stack = false,
        .needs_chkstk = true,
        .reserves_x18 = true,
    },
    {
        .kind = ZEUS_TARGET_X86_64_DARWIN,
        .name = "x86_64-darwin",
        .arch = ZEUS_ARCH_X86_64,
        .os = ZEUS_OS_DARWIN,
        .abi = ZEUS_ABI_X86_64_SYSV,
        .obj_format = ZEUS_OBJ_MACHO,
        .ptr_size = 8u,
        .long_size = 8u,
        .wchar_size = 4u,
        .long_double_size = 16u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = true,
        .has_leading_underscore = true,
        .has_red_zone = true,
        .varargs_on_stack = false,
        .needs_chkstk = false,
        .reserves_x18 = false,
    },
    {
        .kind = ZEUS_TARGET_X86_64_LINUX,
        .name = "x86_64-linux",
        .arch = ZEUS_ARCH_X86_64,
        .os = ZEUS_OS_LINUX,
        .abi = ZEUS_ABI_X86_64_SYSV,
        .obj_format = ZEUS_OBJ_ELF,
        .ptr_size = 8u,
        .long_size = 8u,
        .wchar_size = 4u,
        .long_double_size = 16u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = true,
        .has_leading_underscore = false,
        .has_red_zone = true,
        .varargs_on_stack = false,
        .needs_chkstk = false,
        .reserves_x18 = false,
    },
    {
        .kind = ZEUS_TARGET_X86_64_WINDOWS,
        .name = "x86_64-windows",
        .arch = ZEUS_ARCH_X86_64,
        .os = ZEUS_OS_WINDOWS,
        .abi = ZEUS_ABI_X86_64_WIN64,
        .obj_format = ZEUS_OBJ_COFF,
        .ptr_size = 8u,
        .long_size = 4u,
        .wchar_size = 2u,
        .long_double_size = 8u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = false,
        .has_leading_underscore = false,
        .has_red_zone = false,
        .varargs_on_stack = false,
        .needs_chkstk = true,
        .reserves_x18 = false,
    },
    {
        .kind = ZEUS_TARGET_WASM32,
        .name = "wasm32",
        .arch = ZEUS_ARCH_WASM32,
        .os = ZEUS_OS_WASI,
        .abi = ZEUS_ABI_WASM32,
        .obj_format = ZEUS_OBJ_WASM,
        .ptr_size = 4u,
        .long_size = 4u,
        .wchar_size = 4u,
        .long_double_size = 8u,
        .max_align = 8u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = true,
        .has_leading_underscore = false,
        .has_red_zone = false,
        .varargs_on_stack = false,
        .needs_chkstk = false,
        .reserves_x18 = false,
    },
    {
        .kind = ZEUS_TARGET_RISCV64_LINUX,
        .name = "riscv64-linux",
        .arch = ZEUS_ARCH_RISCV64,
        .os = ZEUS_OS_LINUX,
        .abi = ZEUS_ABI_RISCV64_LP64D,
        .obj_format = ZEUS_OBJ_ELF,
        .ptr_size = 8u,
        .long_size = 8u,
        .wchar_size = 4u,
        .long_double_size = 16u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = false,
        .wchar_is_signed = true,
        .has_leading_underscore = false,
        .has_red_zone = false,
        .varargs_on_stack = false,
        .needs_chkstk = false,
        .reserves_x18 = false,
    },
    {
        .kind = ZEUS_TARGET_WASM64,
        .name = "wasm64",
        .arch = ZEUS_ARCH_WASM64,
        .os = ZEUS_OS_WASI,
        .abi = ZEUS_ABI_WASM64,
        .obj_format = ZEUS_OBJ_WASM,
        .ptr_size = 8u,
        .long_size = 8u,
        .wchar_size = 4u,
        .long_double_size = 8u,
        .max_align = 16u,
        .stack_align = 16u,
        .char_is_signed = true,
        .wchar_is_signed = true,
        .has_leading_underscore = false,
        .has_red_zone = false,
        .varargs_on_stack = false,
        .needs_chkstk = false,
        .reserves_x18 = false,
    },
};

ZeusTargetKind zeus_target_host_kind(void) {
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    return ZEUS_TARGET_ARM64_DARWIN;
#elif defined(__linux__) && defined(__aarch64__)
    return ZEUS_TARGET_ARM64_LINUX;
#elif defined(_WIN32) && (defined(_M_ARM64) || defined(__aarch64__))
    return ZEUS_TARGET_ARM64_WINDOWS;
#elif defined(__APPLE__) && defined(__x86_64__)
    return ZEUS_TARGET_X86_64_DARWIN;
#elif defined(__linux__) && defined(__x86_64__)
    return ZEUS_TARGET_X86_64_LINUX;
#elif defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    return ZEUS_TARGET_X86_64_WINDOWS;
#elif defined(__linux__) && defined(__riscv) && (__riscv_xlen == 64)
    return ZEUS_TARGET_RISCV64_LINUX;
#elif defined(__wasm64__)
    return ZEUS_TARGET_WASM64;
#elif defined(__wasm32__) || defined(__wasm__)
    return ZEUS_TARGET_WASM32;
#else
    return ZEUS_TARGET_ARM64_LINUX;
#endif
}

const ZeusTarget *zeus_target_get(ZeusTargetKind kind) {
    if (kind == ZEUS_TARGET_HOST) {
        kind = zeus_target_host_kind();
    }
    for (size_t i = 0; i < ZEUS_ARRAY_LEN(k_targets); i++) {
        if (k_targets[i].kind == kind) {
            return &k_targets[i];
        }
    }
    return NULL;
}

bool zeus_target_parse_glibc_version(const char *name, uint32_t *out_maj, uint32_t *out_min) {
    if (name == NULL) { return false; }
    const char *gnu = strstr(name, "-linux-gnu.");
    if (gnu == NULL) { return false; }
    const char *p = gnu + 11;
    if (*p < '0' || *p > '9') { return false; }
    uint32_t maj = 0u, min = 0u;
    while (*p >= '0' && *p <= '9') {
        maj = maj * 10u + (uint32_t)(*p - '0');
        p++;
    }
    if (*p != '.') { return false; }
    p++;
    if (*p < '0' || *p > '9') { return false; }
    while (*p >= '0' && *p <= '9') {
        min = min * 10u + (uint32_t)(*p - '0');
        p++;
    }
    if (*p != '\0') { return false; }
    if (out_maj != NULL) { *out_maj = maj; }
    if (out_min != NULL) { *out_min = min; }
    return true;
}

bool zeus_target_parse_name(const char *name, ZeusTargetKind *out_kind) {
    if (name == NULL || out_kind == NULL) {
        return false;
    }
    char base[128];
    const char *gnu_dot = strstr(name, "-linux-gnu.");
    if (gnu_dot != NULL) {
        uint32_t maj = 0u, min = 0u;
        if (!zeus_target_parse_glibc_version(name, &maj, &min)) {
            return false;
        }
        size_t blen = (size_t)((gnu_dot + 10) - name);
        if (blen >= sizeof(base)) { return false; }
        memcpy(base, name, blen);
        base[blen] = '\0';
        name = base;
    }
    if (strcmp(name, "host") == 0) {
        *out_kind = ZEUS_TARGET_HOST;
        return true;
    }
    if (strcmp(name, "arm64-darwin") == 0 || strcmp(name, "aarch64-darwin") == 0 ||
        strcmp(name, "arm64-apple-darwin") == 0 || strcmp(name, "aarch64-apple-darwin") == 0) {
        *out_kind = ZEUS_TARGET_ARM64_DARWIN;
        return true;
    }
    if (strcmp(name, "arm64-linux") == 0 || strcmp(name, "aarch64-linux") == 0 ||
        strcmp(name, "arm64-linux-gnu") == 0 || strcmp(name, "aarch64-linux-gnu") == 0 ||
        strcmp(name, "arm64-linux-musl") == 0 || strcmp(name, "aarch64-linux-musl") == 0) {
        *out_kind = ZEUS_TARGET_ARM64_LINUX;
        return true;
    }
    if (strcmp(name, "arm64-windows") == 0 || strcmp(name, "aarch64-windows") == 0 ||
        strcmp(name, "aarch64-pc-windows-msvc") == 0 ||
        strcmp(name, "arm64-windows-gnu") == 0 || strcmp(name, "aarch64-w64-mingw32") == 0) {
        *out_kind = ZEUS_TARGET_ARM64_WINDOWS;
        return true;
    }
    if (strcmp(name, "x86_64-darwin") == 0 || strcmp(name, "x86_64-apple-darwin") == 0) {
        *out_kind = ZEUS_TARGET_X86_64_DARWIN;
        return true;
    }
    if (strcmp(name, "x86_64-linux") == 0 || strcmp(name, "x86_64-linux-gnu") == 0 ||
        strcmp(name, "x86_64-linux-musl") == 0) {
        *out_kind = ZEUS_TARGET_X86_64_LINUX;
        return true;
    }
    if (strcmp(name, "x86_64-windows") == 0 || strcmp(name, "x86_64-pc-windows-msvc") == 0 ||
        strcmp(name, "x86_64-windows-gnu") == 0 || strcmp(name, "x86_64-w64-mingw32") == 0) {
        *out_kind = ZEUS_TARGET_X86_64_WINDOWS;
        return true;
    }
    if (strcmp(name, "wasm32") == 0 || strcmp(name, "wasm32-wasi") == 0 ||
        strcmp(name, "wasm32-unknown-wasi") == 0) {
        *out_kind = ZEUS_TARGET_WASM32;
        return true;
    }
    if (strcmp(name, "riscv64-linux") == 0 || strcmp(name, "riscv64-linux-gnu") == 0 ||
        strcmp(name, "riscv64-unknown-linux-gnu") == 0 ||
        strcmp(name, "riscv64-linux-musl") == 0 || strcmp(name, "riscv64-unknown-linux-musl") == 0 ||
        strcmp(name, "riscv64") == 0) {
        *out_kind = ZEUS_TARGET_RISCV64_LINUX;
        return true;
    }
    if (strcmp(name, "wasm64") == 0 || strcmp(name, "wasm64-wasi") == 0 ||
        strcmp(name, "wasm64-unknown-wasi") == 0) {
        *out_kind = ZEUS_TARGET_WASM64;
        return true;
    }
    return false;
}
