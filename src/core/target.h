#ifndef ZEUS_TARGET_H
#define ZEUS_TARGET_H

#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum ZeusArch {
    ZEUS_ARCH_ARM64 = 1,
    ZEUS_ARCH_X86_64 = 2,
    ZEUS_ARCH_WASM32 = 3,
    ZEUS_ARCH_RISCV64 = 4,
    ZEUS_ARCH_WASM64 = 5
} ZeusArch;

static inline bool zeus_arch_is_wasm(ZeusArch arch) {
    return arch == ZEUS_ARCH_WASM32 || arch == ZEUS_ARCH_WASM64;
}

typedef enum ZeusOs {
    ZEUS_OS_DARWIN = 1,
    ZEUS_OS_LINUX = 2,
    ZEUS_OS_WINDOWS = 3,
    ZEUS_OS_WASI = 4
} ZeusOs;

typedef enum ZeusAbiKind {
    ZEUS_ABI_ARM64_DARWIN = 1,
    ZEUS_ABI_ARM64_LINUX = 2,
    ZEUS_ABI_ARM64_WIN64 = 3,
    ZEUS_ABI_X86_64_SYSV = 4,
    ZEUS_ABI_X86_64_WIN64 = 5,
    ZEUS_ABI_WASM32 = 6,
    ZEUS_ABI_RISCV64_LP64D = 7,
    ZEUS_ABI_WASM64 = 8
} ZeusAbiKind;

typedef enum ZeusObjFormat {
    ZEUS_OBJ_MACHO = 1,
    ZEUS_OBJ_ELF = 2,
    ZEUS_OBJ_COFF = 3,
    ZEUS_OBJ_WASM = 4
} ZeusObjFormat;

typedef struct ZeusTarget {
    ZeusTargetKind kind;
    const char *name;
    ZeusArch arch;
    ZeusOs os;
    ZeusAbiKind abi;
    ZeusObjFormat obj_format;

    uint8_t ptr_size;
    uint8_t long_size;
    uint8_t wchar_size;
    uint8_t long_double_size;
    uint8_t max_align;
    uint8_t stack_align;

    bool char_is_signed;
    bool wchar_is_signed;
    bool has_leading_underscore;
    bool has_red_zone;
    bool varargs_on_stack;
    bool needs_chkstk;
    bool reserves_x18;
} ZeusTarget;

ZeusTargetKind zeus_target_host_kind(void);
const ZeusTarget *zeus_target_get(ZeusTargetKind kind);
bool zeus_target_parse_name(const char *name, ZeusTargetKind *out_kind);

/* Parse an optional glibc version suffix from a target triple such as
 * "arm64-linux-gnu.2.28" or "x86_64-linux-gnu.2.28". Returns true if a
 * version suffix was present, writing (major, minor) to out_maj/out_min. */
bool zeus_target_parse_glibc_version(const char *name, uint32_t *out_maj, uint32_t *out_min);

#endif /* ZEUS_TARGET_H */
