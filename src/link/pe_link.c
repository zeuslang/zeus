#include "link/pe_link.h"
#include "link/lto.h"
#include "backend/arm64/arm64_enc.h"
#include "backend/x86_64/x86_64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"
#include "emit/dwarf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Windows PE32+ & COFF Constants (Pure ISO C11, Zero Host Header Dependency)
 * ========================================================================= */

#define PE_MACHINE_AMD64           0x8664u
#define PE_MACHINE_ARM64           0xaa64u

#define PE_SEC_ALIGN               0x1000u
#define PE_FILE_ALIGN              0x200u
#define PE_IMAGE_BASE_EXE          UINT64_C(0x140000000)
#define PE_IMAGE_BASE_DLL          UINT64_C(0x180000000)

#define PE_SCN_CNT_CODE            0x00000020u
#define PE_SCN_CNT_INIT_DATA       0x00000040u
#define PE_SCN_CNT_UNINIT_DATA     0x00000080u
#define PE_SCN_LNK_NRELOC_OVFL     0x01000000u
#define PE_SCN_MEM_DISCARDABLE     0x02000000u
#define PE_SCN_MEM_EXECUTE         0x20000000u
#define PE_SCN_MEM_READ            0x40000000u
#define PE_SCN_MEM_WRITE           0x80000000u

#define PE_SYM_CLASS_EXTERNAL      2u
#define PE_SYM_CLASS_STATIC        3u
#define PE_SYM_CLASS_WEAK_EXT      105u

/* ARM64 COFF Relocations */
#define PE_REL_ARM64_ADDR32NB      0x0002u
#define PE_REL_ARM64_BRANCH26      0x0003u
#define PE_REL_ARM64_PAGEBASE_21   0x0004u
#define PE_REL_ARM64_PAGEOFF_12A   0x0006u
#define PE_REL_ARM64_PAGEOFF_12L   0x0007u
#define PE_REL_ARM64_SECREL_LOW12A 0x0009u
#define PE_REL_ARM64_SECREL_HIGH12A 0x000au
#define PE_REL_ARM64_ADDR64        0x000eu
#define PE_REL_ARM64_REL32         0x0011u

/* AMD64 COFF Relocations */
#define PE_REL_AMD64_ADDR64        0x0001u
#define PE_REL_AMD64_ADDR32NB      0x0003u
#define PE_REL_AMD64_REL32         0x0004u
#define PE_REL_AMD64_REL32_1       0x0005u
#define PE_REL_AMD64_REL32_2       0x0006u
#define PE_REL_AMD64_REL32_3       0x0007u
#define PE_REL_AMD64_REL32_4       0x0008u
#define PE_REL_AMD64_REL32_5       0x0009u
#define PE_REL_AMD64_SECREL        0x000bu

/* Base relocation type */
#define PE_REL_BASED_DIR64         10u

/* =========================================================================
 * Helpers
 * ========================================================================= */

static uint16_t pe_rd16(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t pe_rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t pe_rd64(const uint8_t *p) {
    return (uint64_t)pe_rd32(p) | ((uint64_t)pe_rd32(p + 4) << 32);
}

static uint64_t pe_align(uint64_t v, uint64_t al) {
    if (al <= 1u) { return v; }
    uint64_t m = al - 1u;
    return (v + m) & ~m;
}

static uint32_t pe_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h != 0u ? h : 1u;
}

static char *pe_strdup(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static bool pe_push_name8(ZeusBuf *b, const char *s) {
    uint8_t tmp[8];
    memset(tmp, 0, sizeof(tmp));
    size_t n = strlen(s);
    if (n > 8u) { n = 8u; }
    memcpy(tmp, s, n);
    return zeus_buf_push_bytes(b, tmp, 8u);
}

static void pe_err(ZeusDiagList *diags, const char *msg) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
}

static void pe_err_sym(ZeusDiagList *diags, const char *prefix, const char *sym) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s '%s'", prefix, sym);
}

static uint8_t *pe_read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    buf[(size_t)sz] = 0u;
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static const char *pe_default_dll_for_sym(const char *name) {
    static const char *const k_kernel32[] = {
        "AcquireSRWLockExclusive", "CloseHandle", "CreateFileA", "CreateFileW",
        "CreateProcessA", "CreateThread", "DeleteCriticalSection", "DeleteFileA",
        "EnterCriticalSection", "ExitProcess", "ExitThread", "FlushInstructionCache",
        "FreeLibrary", "GetCommandLineA", "GetCommandLineW", "GetCurrentProcess",
        "GetCurrentProcessId", "GetCurrentThread", "GetCurrentThreadId",
        "GetEnvironmentVariableA", "GetExitCodeProcess", "GetFileSizeEx", "GetLastError",
        "GetModuleFileNameA", "GetModuleHandleA", "GetModuleHandleW", "GetProcAddress",
        "GetProcessHeap", "GetStdHandle", "GetSystemInfo", "GetSystemTimeAsFileTime",
        "GetTickCount", "GetTickCount64", "HeapAlloc", "HeapFree", "HeapReAlloc",
        "InitializeCriticalSection", "LeaveCriticalSection", "LoadLibraryA",
        "LoadLibraryW", "QueryPerformanceCounter", "QueryPerformanceFrequency",
        "ReadFile", "ReleaseSRWLockExclusive", "RtlAddFunctionTable", "RtlCaptureContext",
        "RtlDeleteFunctionTable", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
        "SetEnvironmentVariableA", "SetLastError", "Sleep", "TlsAlloc", "TlsFree",
        "TlsGetValue", "TlsSetValue", "UnhandledExceptionFilter", "VirtualAlloc",
        "VirtualFree", "VirtualProtect", "VirtualQuery", "WaitForMultipleObjects",
        "WaitForSingleObject", "WriteFile"
    };
    for (size_t i = 0u; i < sizeof(k_kernel32) / sizeof(k_kernel32[0]); i++) {
        if (strcmp(name, k_kernel32[i]) == 0) { return "kernel32.dll"; }
    }
    static const char *const k_ntdll[] = {
        "_setjmp", "_setjmpex", "RtlUnwind", "RtlUnwindEx", "__C_specific_handler"
    };
    for (size_t i = 0u; i < sizeof(k_ntdll) / sizeof(k_ntdll[0]); i++) {
        if (strcmp(name, k_ntdll[i]) == 0) { return "ntdll.dll"; }
    }
    return "ucrtbase.dll";
}

/* =========================================================================
 * Internal Data Structures
 * ========================================================================= */

typedef enum PeSec {
    PSEC_NONE = 0,
    PSEC_TEXT = 1,
    PSEC_RDATA = 2,
    PSEC_DATA = 3,
    PSEC_BSS = 4,
    PSEC_PDATA = 5,
    PSEC_CRT_XCU = 6,
    PSEC_TLS = 7
} PeSec;

typedef struct PeCtorRef {
    uint32_t obj_idx;
    uint32_t sym_idx;
} PeCtorRef;

typedef struct PeSecMap {
    PeSec dst;
    uint64_t merged_off;
    uint64_t size;
    bool is_comdat;
} PeSecMap;

typedef struct PeObjSym {
    char *name;
    PeSec sec;
    uint64_t off;
    uint32_t gsym_idx;
    bool is_defined;
    bool is_ext;
} PeObjSym;

typedef struct PeObj {
    PeSecMap *sec_maps; /* 1-indexed */
    uint32_t sec_count;
    PeObjSym *syms;
    uint32_t sym_count;
} PeObj;

typedef struct PeReloc {
    PeSec sec;
    uint64_t off;
    uint32_t obj_idx;
    uint32_t sym_idx;
    uint16_t rtype;
    int64_t addend;
} PeReloc;

typedef struct PeGlobalSym {
    char *name;
    uint32_t hash;
    PeSec sec;
    uint64_t off;
    bool is_defined;
    bool is_common;
    bool is_weak;
    bool is_hidden;
    uint64_t common_size;
    char *import_dll;    /* NULL unless imported */
    char *import_name;   /* actual DLL export name (usually == name) */
    uint32_t dll_idx;    /* index in dlls[] */
    uint32_t iat_slot;   /* index within dlls[dll_idx].syms */
    uint32_t thunk_idx;  /* index in thunks[] if called/referenced directly */
    bool is_imp_ptr;     /* true if name starts with "__imp_" -> resolves to IAT slot directly */
    uint32_t imp_target_gi; /* if is_imp_ptr, gsym_idx of underlying imported symbol */
} PeGlobalSym;

typedef struct PeDllImport {
    char *dll_name;
    uint32_t *gsyms;
    uint32_t count;
    uint32_t cap;
    uint32_t ilt_rva;
    uint32_t iat_rva;
    uint32_t name_rva;
} PeDllImport;

typedef struct PeImpHint {
    char *sym_name;
    char *dll_name;
    char *export_name; /* optional IMPORT_NAME_EXPORTAS target export name */
    uint32_t hash;
} PeImpHint;

typedef struct PeArMember {
    uint8_t *data;
    size_t size;
    bool loaded;
} PeArMember;

typedef struct PeLinker {
    ZeusDiagList *diags;
    bool is_x86_64;
    bool is_dll;

    ZeusBuf text;
    ZeusBuf rdata;
    ZeusBuf data;
    ZeusBuf pdata;
    ZeusBuf tls_data;
    uint64_t bss_size;
    uint32_t tls_align;

    PeObj *objs;
    uint32_t obj_count;
    uint32_t obj_cap;

    PeReloc *relocs;
    uint32_t reloc_count;
    uint32_t reloc_cap;

    PeGlobalSym *gsyms;
    uint32_t gsym_count;
    uint32_t gsym_cap;
    uint32_t *gsym_ht;
    uint32_t gsym_ht_cap;

    PeDllImport *dlls;
    uint32_t dll_count;
    uint32_t dll_cap;

    uint32_t *thunks; /* gsym_idx per import jump thunk */
    uint32_t thunk_count;
    uint32_t thunk_cap;

    uint32_t *base_relocs; /* RVAs of DIR64 slots in .data */
    uint32_t base_reloc_count;
    uint32_t base_reloc_cap;

    PeImpHint *imp_hints; /* from short/long import archives (.lib/.a) & DLL export tables */
    uint32_t imp_hint_count;
    uint32_t imp_hint_cap;
    uint32_t *imp_hint_ht;
    uint32_t imp_hint_ht_cap;
    bool sys_dlls_scanned;
    bool sys_dlls_loaded;
    bool has_opaque_dll;
    const char *const *extra_dlls;
    size_t extra_dll_count;
    const char *const *lib_paths;
    size_t lib_path_count;

    PeArMember *ar_members;
    uint32_t ar_count;
    uint32_t ar_cap;

    PeCtorRef *ctors;
    uint32_t ctor_count;
    uint32_t ctor_cap;
} PeLinker;

static bool pe_add_ctor(PeLinker *lk, uint32_t obj_idx, uint32_t sym_idx) {
    if (lk->ctor_count >= lk->ctor_cap) {
        uint32_t nc = lk->ctor_cap != 0u ? lk->ctor_cap * 2u : 8u;
        PeCtorRef *p = (PeCtorRef *)zeus_realloc_array(lk->ctors, (size_t)nc, sizeof(PeCtorRef));
        if (p == NULL) { return false; }
        lk->ctors = p;
        lk->ctor_cap = nc;
    }
    lk->ctors[lk->ctor_count].obj_idx = obj_idx;
    lk->ctors[lk->ctor_count].sym_idx = sym_idx;
    lk->ctor_count++;
    return true;
}

static void pe_init(PeLinker *lk, ZeusDiagList *diags, bool is_x86_64, bool is_dll) {
    memset(lk, 0, sizeof(*lk));
    lk->diags = diags;
    lk->is_x86_64 = is_x86_64;
    lk->is_dll = is_dll;
    zeus_buf_init(&lk->text);
    zeus_buf_init(&lk->rdata);
    zeus_buf_init(&lk->data);
    zeus_buf_init(&lk->pdata);
    zeus_buf_init(&lk->tls_data);
    lk->tls_align = 16u;
}

static void pe_free(PeLinker *lk) {
    zeus_buf_free(&lk->text);
    zeus_buf_free(&lk->rdata);
    zeus_buf_free(&lk->data);
    zeus_buf_free(&lk->pdata);
    zeus_buf_free(&lk->tls_data);
    for (uint32_t i = 0u; i < lk->obj_count; i++) {
        for (uint32_t j = 0u; j < lk->objs[i].sym_count; j++) {
            free(lk->objs[i].syms[j].name);
        }
        free(lk->objs[i].syms);
        free(lk->objs[i].sec_maps);
    }
    free(lk->objs);
    free(lk->relocs);
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        free(lk->gsyms[i].name);
        free(lk->gsyms[i].import_dll);
        free(lk->gsyms[i].import_name);
    }
    free(lk->gsyms);
    free(lk->gsym_ht);
    for (uint32_t i = 0u; i < lk->dll_count; i++) {
        free(lk->dlls[i].dll_name);
        free(lk->dlls[i].gsyms);
    }
    free(lk->dlls);
    free(lk->thunks);
    free(lk->base_relocs);
    for (uint32_t i = 0u; i < lk->imp_hint_count; i++) {
        free(lk->imp_hints[i].sym_name);
        free(lk->imp_hints[i].dll_name);
        free(lk->imp_hints[i].export_name);
    }
    free(lk->imp_hints);
    free(lk->imp_hint_ht);
    for (uint32_t i = 0u; i < lk->ar_count; i++) {
        free(lk->ar_members[i].data);
    }
    free(lk->ar_members);
    free(lk->ctors);
}

static bool pe_gsym_rehash(PeLinker *lk, uint32_t nc) {
    uint32_t *ht = (uint32_t *)calloc(nc, sizeof(uint32_t));
    if (ht == NULL) { return false; }
    uint32_t mask = nc - 1u;
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        uint32_t pos = lk->gsyms[i].hash & mask;
        while (ht[pos] != 0u) { pos = (pos + 1u) & mask; }
        ht[pos] = i + 1u;
    }
    free(lk->gsym_ht);
    lk->gsym_ht = ht;
    lk->gsym_ht_cap = nc;
    return true;
}

static uint32_t pe_gsym_find(const PeLinker *lk, const char *name) {
    if (lk->gsym_ht_cap == 0u) { return UINT32_MAX; }
    uint32_t h = pe_hash(name);
    uint32_t mask = lk->gsym_ht_cap - 1u;
    uint32_t pos = h & mask;
    while (lk->gsym_ht[pos] != 0u) {
        uint32_t idx = lk->gsym_ht[pos] - 1u;
        if (lk->gsyms[idx].hash == h && strcmp(lk->gsyms[idx].name, name) == 0) {
            return idx;
        }
        pos = (pos + 1u) & mask;
    }
    return UINT32_MAX;
}

static uint32_t pe_gsym_intern(PeLinker *lk, const char *name) {
    uint32_t ex = pe_gsym_find(lk, name);
    if (ex != UINT32_MAX) { return ex; }
    if (lk->gsym_ht_cap == 0u || (lk->gsym_count + 1u) * 2u >= lk->gsym_ht_cap) {
        uint32_t nc = lk->gsym_ht_cap != 0u ? lk->gsym_ht_cap * 2u : 128u;
        if (!pe_gsym_rehash(lk, nc)) { return UINT32_MAX; }
    }
    if (lk->gsym_count >= lk->gsym_cap) {
        uint32_t nc = lk->gsym_cap != 0u ? lk->gsym_cap * 2u : 64u;
        PeGlobalSym *ng = (PeGlobalSym *)zeus_realloc_array(lk->gsyms, (size_t)nc, sizeof(PeGlobalSym));
        if (ng == NULL) { return UINT32_MAX; }
        lk->gsyms = ng;
        lk->gsym_cap = nc;
    }
    uint32_t idx = lk->gsym_count++;
    PeGlobalSym *gs = &lk->gsyms[idx];
    memset(gs, 0, sizeof(*gs));
    gs->name = pe_strdup(name);
    if (gs->name == NULL) { return UINT32_MAX; }
    gs->hash = pe_hash(name);
    gs->dll_idx = UINT32_MAX;
    gs->iat_slot = UINT32_MAX;
    gs->thunk_idx = UINT32_MAX;
    gs->imp_target_gi = UINT32_MAX;

    uint32_t mask = lk->gsym_ht_cap - 1u;
    uint32_t pos = gs->hash & mask;
    while (lk->gsym_ht[pos] != 0u) { pos = (pos + 1u) & mask; }
    lk->gsym_ht[pos] = idx + 1u;
    return idx;
}

static bool pe_register_def(PeLinker *lk, uint32_t gi, PeSec sec, uint64_t off, bool is_weak) {
    PeGlobalSym *gs = &lk->gsyms[gi];
    if (gs->is_defined && !gs->is_common) {
        if (is_weak) { return true; }
        if (gs->is_weak) {
            gs->is_weak = false;
            gs->sec = sec;
            gs->off = off;
            return true;
        }
        pe_err_sym(lk->diags, "pe_link: duplicate symbol", gs->name);
        return false;
    }
    gs->is_defined = true;
    gs->is_common = false;
    gs->is_weak = is_weak;
    gs->sec = sec;
    gs->off = off;
    return true;
}

static uint32_t pe_alloc_obj(PeLinker *lk) {
    if (lk->obj_count >= lk->obj_cap) {
        uint32_t nc = lk->obj_cap != 0u ? lk->obj_cap * 2u : 16u;
        PeObj *no = (PeObj *)zeus_realloc_array(lk->objs, (size_t)nc, sizeof(PeObj));
        if (no == NULL) { return UINT32_MAX; }
        lk->objs = no;
        lk->obj_cap = nc;
    }
    uint32_t idx = lk->obj_count++;
    memset(&lk->objs[idx], 0, sizeof(PeObj));
    return idx;
}

static bool pe_add_reloc(PeLinker *lk, const PeReloc *r) {
    if (lk->reloc_count >= lk->reloc_cap) {
        uint32_t nc = lk->reloc_cap != 0u ? lk->reloc_cap * 2u : 256u;
        PeReloc *nr = (PeReloc *)zeus_realloc_array(lk->relocs, (size_t)nc, sizeof(PeReloc));
        if (nr == NULL) { return false; }
        lk->relocs = nr;
        lk->reloc_cap = nc;
    }
    lk->relocs[lk->reloc_count++] = *r;
    return true;
}

static bool pe_add_base_reloc(PeLinker *lk, uint32_t rva) {
    if (lk->base_reloc_count >= lk->base_reloc_cap) {
        uint32_t nc = lk->base_reloc_cap != 0u ? lk->base_reloc_cap * 2u : 64u;
        uint32_t *nb = (uint32_t *)zeus_realloc_array(lk->base_relocs, (size_t)nc, sizeof(uint32_t));
        if (nb == NULL) { return false; }
        lk->base_relocs = nb;
        lk->base_reloc_cap = nc;
    }
    lk->base_relocs[lk->base_reloc_count++] = rva;
    return true;
}

static const PeImpHint *pe_find_imp_hint_entry(const PeLinker *lk, const char *name) {
    if (lk->imp_hint_ht_cap == 0u) { return NULL; }
    uint32_t h = pe_hash(name);
    uint32_t mask = lk->imp_hint_ht_cap - 1u;
    uint32_t pos = h & mask;
    while (lk->imp_hint_ht[pos] != 0u) {
        uint32_t idx = lk->imp_hint_ht[pos] - 1u;
        if (lk->imp_hints[idx].hash == h && strcmp(lk->imp_hints[idx].sym_name, name) == 0) {
            return &lk->imp_hints[idx];
        }
        pos = (pos + 1u) & mask;
    }
    return NULL;
}

static const char *pe_find_imp_hint(const PeLinker *lk, const char *name) {
    const PeImpHint *e = pe_find_imp_hint_entry(lk, name);
    return (e != NULL) ? e->dll_name : NULL;
}

static bool pe_scan_dll_exports_bytes(PeLinker *lk, const uint8_t *buf, size_t len,
                                      const char *fallback_dll);
static void pe_scan_system_dlls_once(PeLinker *lk);

static const char *pe_lookup_dll_for_sym(PeLinker *lk, const char *name) {
    const char *alias = NULL;
    if (strcmp(name, "__mingw_longjmp") == 0) { alias = "longjmp"; }
    else if (strcmp(name, "__mingw_setjmp") == 0) { alias = "_setjmp"; }
    else if (strcmp(name, "atexit") == 0) { alias = "_crt_atexit"; }

    const char *hit = pe_find_imp_hint(lk, name);
    if (hit == NULL && alias != NULL) { hit = pe_find_imp_hint(lk, alias); }
    if (hit != NULL) { return hit; }
    if (!lk->sys_dlls_scanned) {
        pe_scan_system_dlls_once(lk);
        hit = pe_find_imp_hint(lk, name);
        if (hit == NULL && alias != NULL) { hit = pe_find_imp_hint(lk, alias); }
        if (hit != NULL) { return hit; }
    }
    if (strcmp(name, "__msvcrt_iswctype") == 0) { return "ucrtbase.dll"; }
    if (lk->sys_dlls_loaded && !lk->has_opaque_dll &&
        strcmp(name, "__intrinsic_setjmpex") != 0 &&
        strcmp(name, "__intrinsic_setjmp") != 0) {
        return NULL;
    }
    return pe_default_dll_for_sym(name);
}

static uint32_t pe_ensure_import(PeLinker *lk, uint32_t gi) {
    PeGlobalSym *gs = &lk->gsyms[gi];
    if (gs->dll_idx != UINT32_MAX) { return gs->dll_idx; }
    const char *dll = pe_lookup_dll_for_sym(lk, gs->name);
    if (dll == NULL) {
        pe_err_sym(lk->diags, "pe_link: undefined symbol", gs->name);
        return UINT32_MAX;
    }
    uint32_t di = UINT32_MAX;
    for (uint32_t i = 0u; i < lk->dll_count; i++) {
        if (strcmp(lk->dlls[i].dll_name, dll) == 0) { di = i; break; }
    }
    if (di == UINT32_MAX) {
        if (lk->dll_count >= lk->dll_cap) {
            uint32_t nc = lk->dll_cap != 0u ? lk->dll_cap * 2u : 8u;
            PeDllImport *nd = (PeDllImport *)zeus_realloc_array(lk->dlls, (size_t)nc, sizeof(PeDllImport));
            if (nd == NULL) { return UINT32_MAX; }
            lk->dlls = nd;
            lk->dll_cap = nc;
        }
        di = lk->dll_count++;
        memset(&lk->dlls[di], 0, sizeof(PeDllImport));
        lk->dlls[di].dll_name = pe_strdup(dll);
        if (lk->dlls[di].dll_name == NULL) { return UINT32_MAX; }
    }
    PeDllImport *d = &lk->dlls[di];
    if (d->count >= d->cap) {
        uint32_t nc = d->cap != 0u ? d->cap * 2u : 32u;
        uint32_t *ng = (uint32_t *)zeus_realloc_array(d->gsyms, (size_t)nc, sizeof(uint32_t));
        if (ng == NULL) { return UINT32_MAX; }
        d->gsyms = ng;
        d->cap = nc;
    }
    uint32_t slot = d->count++;
    d->gsyms[slot] = gi;
    gs->dll_idx = di;
    gs->iat_slot = slot;
    gs->import_dll = pe_strdup(dll);
    const char *exp_name = gs->name;
    const PeImpHint *hint = pe_find_imp_hint_entry(lk, gs->name);
    if (hint != NULL && hint->export_name != NULL && hint->export_name[0] != '\0') {
        exp_name = hint->export_name;
    } else if (strcmp(gs->name, "__mingw_longjmp") == 0) { exp_name = "longjmp"; }
    else if (strcmp(gs->name, "__mingw_setjmp") == 0) { exp_name = "_setjmp"; }
    else if (strcmp(gs->name, "atexit") == 0 && strcmp(dll, "ucrtbase.dll") == 0) {
        exp_name = "_crt_atexit";
    } else if (strcmp(gs->name, "__msvcrt_iswctype") == 0) {
        exp_name = "iswctype";
    }
    gs->import_name = pe_strdup(exp_name);
    return di;
}

static uint32_t pe_ensure_thunk(PeLinker *lk, uint32_t gi) {
    if (pe_ensure_import(lk, gi) == UINT32_MAX) { return UINT32_MAX; }
    PeGlobalSym *gs = &lk->gsyms[gi];
    if (gs->thunk_idx != UINT32_MAX) { return gs->thunk_idx; }
    if (lk->thunk_count >= lk->thunk_cap) {
        uint32_t nc = lk->thunk_cap != 0u ? lk->thunk_cap * 2u : 32u;
        uint32_t *nt = (uint32_t *)zeus_realloc_array(lk->thunks, (size_t)nc, sizeof(uint32_t));
        if (nt == NULL) { return UINT32_MAX; }
        lk->thunks = nt;
        lk->thunk_cap = nc;
    }
    uint32_t idx = lk->thunk_count++;
    lk->thunks[idx] = gi;
    gs->thunk_idx = idx;
    return idx;
}

/* =========================================================================
 * Input Ingestion: In-Memory ZeusObjImage & On-Disk COFF .o/.obj/.lib
 * ========================================================================= */

static bool pe_ingest_in_mem(PeLinker *lk, const ZeusObjImage *obj) {
    uint32_t obj_idx = pe_alloc_obj(lk);
    if (obj_idx == UINT32_MAX) { return false; }
    PeObj *lo = &lk->objs[obj_idx];
    lo->sec_count = 6u;
    lo->sec_maps = (PeSecMap *)calloc(7u, sizeof(PeSecMap));
    if (lo->sec_maps == NULL) { return false; }

    if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
    lo->sec_maps[ZEUS_SEC_TEXT].dst = PSEC_TEXT;
    lo->sec_maps[ZEUS_SEC_TEXT].merged_off = lk->text.len;
    lo->sec_maps[ZEUS_SEC_TEXT].size = obj->text.len;
    if (obj->text.len > 0u && !zeus_buf_push_bytes(&lk->text, obj->text.data, obj->text.len)) {
        return false;
    }

    if (!zeus_buf_align_zero(&lk->rdata, 64u)) { return false; }
    lo->sec_maps[ZEUS_SEC_RODATA].dst = PSEC_RDATA;
    lo->sec_maps[ZEUS_SEC_RODATA].merged_off = lk->rdata.len;
    lo->sec_maps[ZEUS_SEC_RODATA].size = obj->rodata.len;
    if (obj->rodata.len > 0u && !zeus_buf_push_bytes(&lk->rdata, obj->rodata.data, obj->rodata.len)) {
        return false;
    }

    if (!zeus_buf_align_zero(&lk->data, 64u)) { return false; }
    lo->sec_maps[ZEUS_SEC_DATA].dst = PSEC_DATA;
    lo->sec_maps[ZEUS_SEC_DATA].merged_off = lk->data.len;
    lo->sec_maps[ZEUS_SEC_DATA].size = obj->data.len;
    if (obj->data.len > 0u && !zeus_buf_push_bytes(&lk->data, obj->data.data, obj->data.len)) {
        return false;
    }

    lk->bss_size = pe_align(lk->bss_size, 64u);
    lo->sec_maps[ZEUS_SEC_BSS].dst = PSEC_BSS;
    lo->sec_maps[ZEUS_SEC_BSS].merged_off = lk->bss_size;
    lo->sec_maps[ZEUS_SEC_BSS].size = obj->bss_size;
    lk->bss_size += obj->bss_size;

    if (obj->tdata.len > 0u || obj->tbss_size > 0u) {
        uint32_t tal = obj->tls_align > 16u ? obj->tls_align : 16u;
        if (tal > lk->tls_align) { lk->tls_align = tal; }
        if (obj->tdata.len > 0u) {
            if (!zeus_buf_align_zero(&lk->tls_data, (size_t)tal)) { return false; }
            lo->sec_maps[ZEUS_SEC_TDATA].dst = PSEC_TLS;
            lo->sec_maps[ZEUS_SEC_TDATA].merged_off = lk->tls_data.len;
            lo->sec_maps[ZEUS_SEC_TDATA].size = obj->tdata.len;
            if (!zeus_buf_push_bytes(&lk->tls_data, obj->tdata.data, obj->tdata.len)) { return false; }
        }
        if (obj->tbss_size > 0u) {
            if (!zeus_buf_align_zero(&lk->tls_data, (size_t)tal)) { return false; }
            lo->sec_maps[ZEUS_SEC_TBSS].dst = PSEC_TLS;
            lo->sec_maps[ZEUS_SEC_TBSS].merged_off = lk->tls_data.len;
            lo->sec_maps[ZEUS_SEC_TBSS].size = obj->tbss_size;
            if (!zeus_buf_push_zero(&lk->tls_data, (size_t)obj->tbss_size)) { return false; }
        }
    }

    lo->sym_count = obj->sym_count;
    lo->syms = (PeObjSym *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u, sizeof(PeObjSym));
    if (lo->syms == NULL) { return false; }
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        PeObjSym *ls = &lo->syms[i];
        ls->name = pe_strdup(s->name.ptr);
        if (ls->name == NULL) { return false; }
        ls->is_defined = s->is_defined;
        ls->is_ext = s->is_global || !s->is_defined;
        ls->gsym_idx = UINT32_MAX;
        if (s->is_defined && s->section >= ZEUS_SEC_TEXT && s->section <= ZEUS_SEC_TBSS) {
            ls->sec = lo->sec_maps[s->section].dst;
            ls->off = lo->sec_maps[s->section].merged_off + s->offset;
        }
        if (ls->is_ext) {
            uint32_t gi = pe_gsym_intern(lk, ls->name);
            if (gi == UINT32_MAX) { return false; }
            ls->gsym_idx = gi;
            if (ls->is_defined && !pe_register_def(lk, gi, ls->sec, ls->off, s->is_weak)) {
                return false;
            }
            if (ls->is_defined && s->is_hidden) { lk->gsyms[gi].is_hidden = true; }
        }
    }

    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if ((r->section < ZEUS_SEC_TEXT || r->section > ZEUS_SEC_DATA) &&
            r->section != ZEUS_SEC_TDATA) { continue; }
        PeReloc pr;
        memset(&pr, 0, sizeof(pr));
        pr.sec = lo->sec_maps[r->section].dst;
        pr.off = lo->sec_maps[r->section].merged_off + r->offset;
        pr.obj_idx = obj_idx;
        pr.sym_idx = r->sym_idx;
        pr.addend = r->addend;

        if (!lk->is_x86_64) {
            switch (r->kind) {
                case ZEUS_RELOC_ARM64_CALL26:
                    pr.rtype = PE_REL_ARM64_BRANCH26;
                    break;
                case ZEUS_RELOC_ARM64_ADRP21:
                case ZEUS_RELOC_ARM64_GOT_ADRP:
                    pr.rtype = PE_REL_ARM64_PAGEBASE_21;
                    break;
                case ZEUS_RELOC_ARM64_ADD_LO12:
                    pr.rtype = PE_REL_ARM64_PAGEOFF_12A;
                    break;
                case ZEUS_RELOC_ARM64_GOT_LD64:
                    if (pr.sec == PSEC_TEXT && pr.off <= lk->text.len &&
                        lk->text.len - pr.off >= 4u) {
                        uint32_t ex = pe_rd32(lk->text.data + pr.off);
                        uint32_t rd = ex & 31u;
                        uint32_t rn = (ex >> 5) & 31u;
                        zeus_write_le32(lk->text.data + pr.off,
                                       arm64_add_imm(true, rd, rn, 0u, false));
                    }
                    pr.rtype = PE_REL_ARM64_PAGEOFF_12A;
                    break;
                case ZEUS_RELOC_ABS64:
                    pr.rtype = PE_REL_ARM64_ADDR64;
                    break;
                case ZEUS_RELOC_ARM64_WIN_LD32_LO12:
                    pr.rtype = PE_REL_ARM64_PAGEOFF_12L;
                    break;
                case ZEUS_RELOC_ARM64_SECREL_HI12:
                    pr.rtype = PE_REL_ARM64_SECREL_HIGH12A;
                    break;
                case ZEUS_RELOC_ARM64_SECREL_LO12:
                    pr.rtype = PE_REL_ARM64_SECREL_LOW12A;
                    break;
                default:
                    pe_err(lk->diags, "pe_link: unsupported ARM64 in-memory relocation");
                    return false;
            }
        } else {
            switch (r->kind) {
                case ZEUS_RELOC_X86_64_BRANCH32:
                case ZEUS_RELOC_X86_64_RIP32:
                case ZEUS_RELOC_X86_64_RIP32_LOAD32:
                    pr.rtype = PE_REL_AMD64_REL32;
                    break;
                case ZEUS_RELOC_X86_64_SECREL:
                    pr.rtype = PE_REL_AMD64_SECREL;
                    break;
                case ZEUS_RELOC_X86_64_GOTPCREL:
                    if (pr.sec == PSEC_TEXT && pr.off >= 2u && pr.off <= lk->text.len &&
                        lk->text.data[pr.off - 2u] == 0x8bu) {
                        lk->text.data[pr.off - 2u] = 0x8du; /* MOV -> LEA */
                    }
                    pr.rtype = PE_REL_AMD64_REL32;
                    break;
                case ZEUS_RELOC_ABS64:
                    pr.rtype = PE_REL_AMD64_ADDR64;
                    break;
                default:
                    pe_err(lk->diags, "pe_link: unsupported x86_64 in-memory relocation");
                    return false;
            }
        }
        if (!pe_add_reloc(lk, &pr)) { return false; }
    }

    if (obj->init_count > 0u) {
        ZeusObjInitEntry *ctors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        if (ctors == NULL) { return false; }
        uint32_t ctor_cnt = 0u;
        for (uint32_t i = 0u; i < obj->init_count; i++) {
            if (!obj->inits[i].is_dtor && obj->inits[i].sym_idx < obj->sym_count) {
                ctors[ctor_cnt++] = obj->inits[i];
            }
        }
        for (uint32_t i = 1u; i < ctor_cnt; i++) {
            ZeusObjInitEntry key = ctors[i];
            uint32_t j = i;
            while (j > 0u && ctors[j - 1u].priority > key.priority) {
                ctors[j] = ctors[j - 1u];
                j--;
            }
            ctors[j] = key;
        }
        for (uint32_t i = 0u; i < ctor_cnt; i++) {
            if (!pe_add_ctor(lk, obj_idx, ctors[i].sym_idx)) { free(ctors); return false; }
        }
        free(ctors);
    }
    return true;
}

static PeSec classify_coff_sec(const char *name, uint32_t chars) {
    if (strncmp(name, ".CRT$XC", 7u) == 0) { return PSEC_CRT_XCU; }
    if (strncmp(name, ".tls", 4u) == 0) { return PSEC_TLS; }
    if (strncmp(name, ".debug", 6u) == 0 || strncmp(name, ".drectve", 8u) == 0 ||
        strncmp(name, ".llvm", 5u) == 0) {
        return PSEC_NONE;
    }
    if (strncmp(name, ".pdata", 6u) == 0) { return PSEC_PDATA; }
    if (strncmp(name, ".xdata", 6u) == 0) { return PSEC_RDATA; }
    if ((chars & PE_SCN_MEM_DISCARDABLE) != 0u) { return PSEC_NONE; }
    if ((chars & PE_SCN_CNT_UNINIT_DATA) != 0u || strncmp(name, ".bss", 4u) == 0) {
        return PSEC_BSS;
    }
    if ((chars & PE_SCN_MEM_EXECUTE) != 0u || strncmp(name, ".text", 5u) == 0) {
        return PSEC_TEXT;
    }
    if ((chars & PE_SCN_MEM_WRITE) != 0u || strncmp(name, ".data", 5u) == 0) {
        return PSEC_DATA;
    }
    if ((chars & PE_SCN_CNT_INIT_DATA) != 0u || strncmp(name, ".rdata", 6u) == 0) {
        return PSEC_RDATA;
    }
    return PSEC_NONE;
}

static bool pe_ingest_coff_bytes(PeLinker *lk, const uint8_t *buf, size_t len, const char *label) {
    if (len < 20u) {
        pe_err_sym(lk->diags, "pe_link: truncated COFF object:", label);
        return false;
    }
    uint16_t machine = pe_rd16(buf + 0);
    uint16_t nsecs = pe_rd16(buf + 2);
    uint32_t sym_off = pe_rd32(buf + 8);
    uint32_t nsyms = pe_rd32(buf + 12);
    uint16_t opt_sz = pe_rd16(buf + 16);
    uint16_t want_m = lk->is_x86_64 ? PE_MACHINE_AMD64 : PE_MACHINE_ARM64;
    if (machine != want_m) {
        pe_err_sym(lk->diags, "pe_link: incompatible COFF machine type in", label);
        return false;
    }
    size_t sec_hdr_off = 20u + (size_t)opt_sz;
    if (sec_hdr_off + (size_t)nsecs * 40u > len) {
        pe_err_sym(lk->diags, "pe_link: truncated COFF section headers in", label);
        return false;
    }

    size_t strtab_off = (size_t)sym_off + (size_t)nsyms * 18u;
    uint32_t strtab_sz = (strtab_off + 4u <= len) ? pe_rd32(buf + strtab_off) : 0u;
    if (strtab_off + strtab_sz > len) { strtab_sz = 0u; }

    uint32_t obj_idx = pe_alloc_obj(lk);
    if (obj_idx == UINT32_MAX) { return false; }
    PeObj *lo = &lk->objs[obj_idx];
    lo->sec_count = nsecs;
    lo->sec_maps = (PeSecMap *)calloc((size_t)nsecs + 1u, sizeof(PeSecMap));
    if (lo->sec_maps == NULL) { return false; }

    /* Pass 1: merge sections */
    for (uint32_t si = 0u; si < nsecs; si++) {
        const uint8_t *sh = buf + sec_hdr_off + (size_t)si * 40u;
        char sname[9];
        memcpy(sname, sh, 8u); sname[8] = '\0';
        const char *real_name = sname;
        if (sname[0] == '/' && strtab_sz > 4u) {
            uint32_t off_s = (uint32_t)strtoul(sname + 1, NULL, 10);
            if (off_s < strtab_sz &&
                memchr(buf + strtab_off + off_s, '\0', (size_t)(strtab_sz - off_s)) != NULL) {
                real_name = (const char *)(buf + strtab_off + off_s);
            }
        }
        uint32_t raw_sz = pe_rd32(sh + 16);
        uint32_t raw_ptr = pe_rd32(sh + 20);
        uint32_t chars = pe_rd32(sh + 36);
        uint32_t nrel = pe_rd16(sh + 32);
        PeSec dst = classify_coff_sec(real_name, chars);
        if (dst == PSEC_RDATA && nrel > 0u && strncmp(real_name, ".xdata", 6u) != 0) {
            dst = PSEC_DATA; /* Writable if pointer relocs need DIR64 base relocation */
        }

        PeSecMap *sm = &lo->sec_maps[si + 1u];
        sm->dst = dst;
        sm->size = raw_sz;
        sm->is_comdat = (chars & 0x00001000u) != 0u; /* IMAGE_SCN_LNK_COMDAT */
        if (dst == PSEC_NONE || dst == PSEC_CRT_XCU || raw_sz == 0u) { continue; }
        uint32_t align_code = (chars >> 20) & 0xfu;
        size_t coff_al = (align_code >= 1u && align_code <= 14u)
                             ? ((size_t)1u << (align_code - 1u)) : 1u;
        if (coff_al > 4096u) { coff_al = 4096u; }
        if (dst == PSEC_BSS) {
            size_t bss_al = coff_al > 64u ? coff_al : 64u;
            lk->bss_size = pe_align(lk->bss_size, bss_al);
            sm->merged_off = lk->bss_size;
            lk->bss_size += raw_sz;
        } else {
            if ((size_t)raw_ptr + (size_t)raw_sz > len) {
                pe_err_sym(lk->diags, "pe_link: section data out of bounds in", label);
                return false;
            }
            ZeusBuf *tb = (dst == PSEC_TEXT) ? &lk->text
                       : (dst == PSEC_RDATA ? &lk->rdata
                       : (dst == PSEC_PDATA ? &lk->pdata
                       : (dst == PSEC_TLS ? &lk->tls_data : &lk->data)));
            size_t al = (dst == PSEC_TEXT || dst == PSEC_TLS) ? 16u : (dst == PSEC_PDATA ? 4u : 64u);
            if (coff_al > al) { al = coff_al; }
            if (!zeus_buf_align_zero(tb, al)) { return false; }
            sm->merged_off = tb->len;
            if (!zeus_buf_push_bytes(tb, buf + raw_ptr, raw_sz)) { return false; }
        }
    }

    /* Pass 2: parse COFF symbol table (18 bytes/entry) */
    if (nsyms > 0u) {
        if ((size_t)sym_off + (size_t)nsyms * 18u > len) { return false; }
        lo->sym_count = nsyms;
        lo->syms = (PeObjSym *)calloc(nsyms, sizeof(PeObjSym));
        if (lo->syms == NULL) { return false; }

        for (uint32_t i = 0u; i < nsyms; i++) {
            const uint8_t *se = buf + sym_off + (size_t)i * 18u;
            uint32_t z = pe_rd32(se + 0);
            uint32_t strx = pe_rd32(se + 4);
            uint32_t val = pe_rd32(se + 8);
            int16_t sec_num = (int16_t)pe_rd16(se + 12);
            uint8_t sclass = se[16];
            uint8_t naux = se[17];

            char short_name[9];
            const char *sname = "";
            if (z != 0u) {
                memcpy(short_name, se, 8u); short_name[8] = '\0';
                sname = short_name;
            } else if (strx < strtab_sz &&
                       memchr(buf + strtab_off + strx, '\0', (size_t)(strtab_sz - strx)) != NULL) {
                sname = (const char *)(buf + strtab_off + strx);
            }

            PeObjSym *ls = &lo->syms[i];
            ls->gsym_idx = UINT32_MAX;
            ls->name = pe_strdup(sname);
            if (ls->name == NULL) { return false; }

            bool is_ext = (sclass == PE_SYM_CLASS_EXTERNAL || sclass == PE_SYM_CLASS_WEAK_EXT) &&
                          sname[0] != '\0';
            ls->is_ext = is_ext;

            if (sec_num >= 1 && (uint32_t)sec_num <= nsecs) {
                const PeSecMap *sm = &lo->sec_maps[(uint32_t)sec_num];
                if (sm->dst != PSEC_NONE) {
                    ls->is_defined = true;
                    ls->sec = sm->dst;
                    ls->off = sm->merged_off + val;
                }
            } else if (sec_num == 0 && is_ext && val > 0u) {
                /* Tentative/common symbol */
                uint32_t gi = pe_gsym_intern(lk, sname);
                if (gi == UINT32_MAX) { return false; }
                ls->gsym_idx = gi;
                PeGlobalSym *gs = &lk->gsyms[gi];
                if (!gs->is_defined) {
                    gs->is_common = true;
                    if (val > gs->common_size) { gs->common_size = val; }
                }
                if ((uint32_t)naux > nsyms - 1u - i) { break; }
                i += naux;
                continue;
            }

            if (is_ext) {
                uint32_t gi = pe_gsym_intern(lk, sname);
                if (gi == UINT32_MAX) { return false; }
                ls->gsym_idx = gi;
                bool sym_weak = (sclass == PE_SYM_CLASS_WEAK_EXT) ||
                                (sec_num >= 1 && (uint32_t)sec_num <= nsecs &&
                                 lo->sec_maps[(uint32_t)sec_num].is_comdat);
                if (ls->is_defined &&
                    !pe_register_def(lk, gi, ls->sec, ls->off, sym_weak)) {
                    return false;
                }
            }
            if ((uint32_t)naux > nsyms - 1u - i) { break; }
            i += naux;
        }

        /* Pass 2b: resolve COFF Weak External aliases (IMAGE_SYM_CLASS_WEAK_EXTERNAL + 1 aux) */
        for (uint32_t i = 0u; i < nsyms; i++) {
            const uint8_t *se = buf + sym_off + (size_t)i * 18u;
            int16_t sec_num = (int16_t)pe_rd16(se + 12);
            uint8_t sclass = se[16];
            uint8_t naux = se[17];
            if (sclass == PE_SYM_CLASS_WEAK_EXT && sec_num == 0 && naux >= 1u && i + 1u < nsyms) {
                const uint8_t *aux = buf + sym_off + (size_t)(i + 1u) * 18u;
                uint32_t tag_idx = pe_rd32(aux + 0);
                PeObjSym *ls = &lo->syms[i];
                if (tag_idx < nsyms && lo->syms[tag_idx].is_defined &&
                    ls->gsym_idx != UINT32_MAX) {
                    ls->is_defined = true;
                    ls->sec = lo->syms[tag_idx].sec;
                    ls->off = lo->syms[tag_idx].off;
                    if (!pe_register_def(lk, ls->gsym_idx, ls->sec, ls->off, true)) {
                        return false;
                    }
                }
            }
            if ((uint32_t)naux > nsyms - 1u - i) { break; }
            i += naux;
        }
    }

    /* Pass 3: parse COFF relocations (10 bytes/entry, handling NRELOC_OVFL!) */
    for (uint32_t si = 0u; si < nsecs; si++) {
        const uint8_t *sh = buf + sec_hdr_off + (size_t)si * 40u;
        uint32_t rel_ptr = pe_rd32(sh + 24);
        uint32_t nrel = pe_rd16(sh + 32);
        uint32_t chars = pe_rd32(sh + 36);
        const PeSecMap *sm = &lo->sec_maps[si + 1u];
        if (nrel == 0u || sm->dst == PSEC_NONE) { continue; }
        uint32_t start_ri = 0u;
        if ((chars & PE_SCN_LNK_NRELOC_OVFL) != 0u && nrel == 0xffffu) {
            if ((size_t)rel_ptr + 10u > len) { return false; }
            nrel = pe_rd32(buf + rel_ptr);
            start_ri = 1u;
        }
        if ((size_t)rel_ptr + (size_t)nrel * 10u > len) {
            pe_err_sym(lk->diags, "pe_link: COFF relocations out of bounds in", label);
            return false;
        }
        if (sm->dst == PSEC_CRT_XCU) {
            for (uint32_t ri = start_ri; ri < nrel; ri++) {
                const uint8_t *re = buf + rel_ptr + (size_t)ri * 10u;
                uint32_t sym_idx = pe_rd32(re + 4);
                if (sym_idx < lo->sym_count && !pe_add_ctor(lk, obj_idx, sym_idx)) {
                    return false;
                }
            }
            continue;
        }
        ZeusBuf *sbuf = (sm->dst == PSEC_TEXT) ? &lk->text
                     : (sm->dst == PSEC_RDATA ? &lk->rdata
                     : (sm->dst == PSEC_PDATA ? &lk->pdata
                     : (sm->dst == PSEC_TLS ? &lk->tls_data : &lk->data)));
        for (uint32_t ri = start_ri; ri < nrel; ri++) {
            const uint8_t *re = buf + rel_ptr + (size_t)ri * 10u;
            uint32_t vaddr = pe_rd32(re + 0);
            uint32_t sym_idx = pe_rd32(re + 4);
            uint16_t rtype = pe_rd16(re + 8);
            PeReloc pr;
            memset(&pr, 0, sizeof(pr));
            pr.sec = sm->dst;
            pr.off = sm->merged_off + vaddr;
            pr.obj_idx = obj_idx;
            pr.sym_idx = sym_idx;
            pr.rtype = rtype;
            /* Read inline addend stored in section bytes / ARM64 instruction immediates */
            if ((!lk->is_x86_64 && rtype == PE_REL_ARM64_ADDR64) ||
                (lk->is_x86_64 && rtype == PE_REL_AMD64_ADDR64)) {
                if (pr.off <= sbuf->len && sbuf->len - pr.off >= 8u) {
                    pr.addend = (int64_t)pe_rd64(sbuf->data + pr.off);
                }
            } else if ((lk->is_x86_64 && ((rtype >= PE_REL_AMD64_REL32 && rtype <= PE_REL_AMD64_REL32_5) ||
                                          rtype == PE_REL_AMD64_SECREL)) ||
                       (!lk->is_x86_64 && (rtype == PE_REL_ARM64_REL32 || rtype == PE_REL_ARM64_ADDR32NB)) ||
                       (lk->is_x86_64 && rtype == PE_REL_AMD64_ADDR32NB)) {
                if (pr.off <= sbuf->len && sbuf->len - pr.off >= 4u) {
                    pr.addend = (int64_t)(int32_t)pe_rd32(sbuf->data + pr.off);
                }
            } else if (!lk->is_x86_64 && pr.off <= sbuf->len && sbuf->len - pr.off >= 4u) {
                uint32_t insn = pe_rd32(sbuf->data + pr.off);
                if (rtype == PE_REL_ARM64_PAGEBASE_21) {
                    /* PE/COFF ARM64 spec: ADRP's signed 21-bit immediate stores a byte addend */
                    uint32_t imm21 = (((insn >> 5) & 0x7ffffu) << 2) | ((insn >> 29) & 3u);
                    pr.addend = (imm21 & 0x100000u) != 0u
                                    ? (int64_t)(int32_t)(imm21 | 0xffe00000u)
                                    : (int64_t)imm21;
                } else if (rtype == PE_REL_ARM64_PAGEOFF_12A) {
                    uint32_t imm12 = (insn >> 10) & 0xfffu;
                    if ((insn & (1u << 22)) != 0u) { imm12 <<= 12; }
                    pr.addend = (int64_t)imm12;
                } else if (rtype == PE_REL_ARM64_PAGEOFF_12L) {
                    uint32_t sz = (insn >> 30) & 3u;
                    uint32_t shift = (sz == 0u && (insn & 0x04800000u) == 0x04800000u) ? 4u : sz;
                    uint32_t imm12 = (insn >> 10) & 0xfffu;
                    pr.addend = (int64_t)((uint64_t)imm12 << shift);
                } else if (rtype == PE_REL_ARM64_BRANCH26) {
                    uint32_t imm26 = insn & 0x03ffffffu;
                    int64_t sext = (imm26 & 0x02000000u) != 0u
                                       ? (int64_t)(int32_t)(imm26 | 0xfc000000u)
                                       : (int64_t)imm26;
                    pr.addend = sext * 4;
                } else if (rtype == PE_REL_ARM64_SECREL_LOW12A) {
                    pr.addend = (int64_t)((insn >> 10) & 0xfffu);
                } else if (rtype == PE_REL_ARM64_SECREL_HIGH12A) {
                    pr.addend = (int64_t)(((uint64_t)((insn >> 10) & 0xfffu)) << 12);
                }
            }
            if (!pe_add_reloc(lk, &pr)) { return false; }
        }
    }
    return true;
}

static bool pe_imp_hint_rehash(PeLinker *lk, uint32_t nc) {
    uint32_t *ht = (uint32_t *)calloc(nc, sizeof(uint32_t));
    if (ht == NULL) { return false; }
    uint32_t mask = nc - 1u;
    for (uint32_t i = 0u; i < lk->imp_hint_count; i++) {
        uint32_t pos = lk->imp_hints[i].hash & mask;
        while (ht[pos] != 0u) { pos = (pos + 1u) & mask; }
        ht[pos] = i + 1u;
    }
    free(lk->imp_hint_ht);
    lk->imp_hint_ht = ht;
    lk->imp_hint_ht_cap = nc;
    return true;
}

static bool pe_add_imp_hint_ex(PeLinker *lk, const char *sym, const char *dll,
                               const char *export_name) {
    if (sym == NULL || sym[0] == '\0' || dll == NULL || dll[0] == '\0') { return true; }
    if (pe_find_imp_hint(lk, sym) != NULL) { return true; } /* first hint wins */
    if (lk->imp_hint_ht_cap == 0u || (lk->imp_hint_count + 1u) * 2u >= lk->imp_hint_ht_cap) {
        uint32_t nc = lk->imp_hint_ht_cap != 0u ? lk->imp_hint_ht_cap * 2u : 256u;
        if (!pe_imp_hint_rehash(lk, nc)) { return false; }
    }
    if (lk->imp_hint_count >= lk->imp_hint_cap) {
        uint32_t nc = lk->imp_hint_cap != 0u ? lk->imp_hint_cap * 2u : 128u;
        PeImpHint *nh = (PeImpHint *)zeus_realloc_array(lk->imp_hints, (size_t)nc, sizeof(PeImpHint));
        if (nh == NULL) { return false; }
        lk->imp_hints = nh;
        lk->imp_hint_cap = nc;
    }
    uint32_t idx = lk->imp_hint_count;
    char *sn = pe_strdup(sym);
    char *dn = pe_strdup(dll);
    char *en = (export_name != NULL && export_name[0] != '\0') ? pe_strdup(export_name) : NULL;
    if (sn == NULL || dn == NULL || (export_name != NULL && export_name[0] != '\0' && en == NULL)) {
        free(sn); free(dn); free(en); return false;
    }
    uint32_t h = pe_hash(sym);
    lk->imp_hints[idx].sym_name = sn;
    lk->imp_hints[idx].dll_name = dn;
    lk->imp_hints[idx].export_name = en;
    lk->imp_hints[idx].hash = h;
    lk->imp_hint_count++;
    uint32_t mask = lk->imp_hint_ht_cap - 1u;
    uint32_t pos = h & mask;
    while (lk->imp_hint_ht[pos] != 0u) { pos = (pos + 1u) & mask; }
    lk->imp_hint_ht[pos] = idx + 1u;
    return true;
}

static bool pe_add_imp_hint(PeLinker *lk, const char *sym, const char *dll) {
    return pe_add_imp_hint_ex(lk, sym, dll, NULL);
}

static const char *pe_path_basename(const char *path) {
    const char *p = path;
    for (const char *q = path; *q != '\0'; q++) {
        if (*q == '/' || *q == '\\') { p = q + 1; }
    }
    return p;
}

static bool pe_rva_to_off(const uint8_t *buf, size_t len, size_t sh_off, uint16_t nsec,
                          uint32_t rva, size_t *out_off) {
    for (uint16_t s = 0u; s < nsec; s++) {
        size_t o = sh_off + (size_t)s * 40u;
        if (o + 40u > len) { break; }
        uint32_t vsz = pe_rd32(buf + o + 8u);
        uint32_t va  = pe_rd32(buf + o + 12u);
        uint32_t rsz = pe_rd32(buf + o + 16u);
        uint32_t ptr = pe_rd32(buf + o + 20u);
        uint32_t span = (vsz > rsz) ? vsz : rsz;
        if (rva >= va && (rva - va) < span) {
            uint64_t foff = (uint64_t)ptr + (uint64_t)(rva - va);
            if (foff < len) {
                *out_off = (size_t)foff;
                return true;
            }
        }
    }
    return false;
}

static bool pe_scan_dll_exports_bytes(PeLinker *lk, const uint8_t *buf, size_t len,
                                      const char *fallback_dll) {
    if (len < 0x40u || buf[0] != 'M' || buf[1] != 'Z') { return false; }
    uint32_t pe_off = pe_rd32(buf + 0x3cu);
    if ((uint64_t)pe_off + 24u > len || memcmp(buf + pe_off, "PE\0\0", 4u) != 0) { return false; }
    uint16_t nsec = pe_rd16(buf + pe_off + 6u);
    uint16_t opt_sz = pe_rd16(buf + pe_off + 20u);
    size_t opt_off = (size_t)pe_off + 24u;
    size_t sh_off = opt_off + (size_t)opt_sz;
    if (sh_off > len || opt_sz < 112u) { return false; }
    uint16_t magic = pe_rd16(buf + opt_off);
    size_t dd_off = 0u;
    uint32_t ndd = 0u;
    if (magic == 0x020bu && opt_sz >= 120u) { /* PE32+ */
        ndd = pe_rd32(buf + opt_off + 108u);
        dd_off = opt_off + 112u;
    } else if (magic == 0x010bu && opt_sz >= 104u) { /* PE32 */
        ndd = pe_rd32(buf + opt_off + 92u);
        dd_off = opt_off + 96u;
    } else {
        return false;
    }
    if (ndd == 0u || dd_off + 8u > len) { return true; }
    uint32_t exp_rva = pe_rd32(buf + dd_off);
    uint32_t exp_sz  = pe_rd32(buf + dd_off + 4u);
    if (exp_rva == 0u || exp_sz < 40u) { return true; }

    size_t exp_off = 0u;
    if (!pe_rva_to_off(buf, len, sh_off, nsec, exp_rva, &exp_off) || exp_off + 40u > len) {
        return true;
    }
    uint32_t name_rva  = pe_rd32(buf + exp_off + 12u);
    uint32_t num_names = pe_rd32(buf + exp_off + 24u);
    uint32_t names_rva = pe_rd32(buf + exp_off + 32u);
    if (num_names > 65536u) { num_names = 65536u; }

    const char *dll_name = fallback_dll;
    size_t dn_off = 0u;
    if (name_rva != 0u && pe_rva_to_off(buf, len, sh_off, nsec, name_rva, &dn_off)) {
        if (memchr(buf + dn_off, '\0', len - dn_off) != NULL && buf[dn_off] != '\0') {
            dll_name = (const char *)(buf + dn_off);
        }
    }
    if (dll_name == NULL || dll_name[0] == '\0') { return true; }

    size_t nt_off = 0u;
    if (num_names == 0u || !pe_rva_to_off(buf, len, sh_off, nsec, names_rva, &nt_off) ||
        nt_off + (size_t)num_names * 4u > len) {
        return true;
    }
    for (uint32_t i = 0u; i < num_names; i++) {
        uint32_t srva = pe_rd32(buf + nt_off + (size_t)i * 4u);
        size_t soff = 0u;
        if (!pe_rva_to_off(buf, len, sh_off, nsec, srva, &soff)) { continue; }
        const void *nul = memchr(buf + soff, '\0', len - soff);
        if (nul == NULL || (size_t)((const uint8_t *)nul - (buf + soff)) == 0u) { continue; }
        if (!pe_add_imp_hint(lk, (const char *)(buf + soff), dll_name)) { return false; }
    }
    return true;
}

static bool pe_enqueue_archive(PeLinker *lk, const uint8_t *buf, size_t len,
                               const char *ar_path, bool is_thin);

static bool pe_try_scan_dll_file(PeLinker *lk, const char *path, const char *fallback_name) {
    size_t flen = 0u;
    uint8_t *fbytes = pe_read_file(path, &flen);
    if (fbytes == NULL) { return false; }
    bool scanned = false;
    if (flen >= 8u && (memcmp(fbytes, "!<arch>\n", 8u) == 0 ||
                       memcmp(fbytes, "!<thin>\n", 8u) == 0)) {
        scanned = pe_enqueue_archive(lk, fbytes, flen, path, memcmp(fbytes, "!<thin>\n", 8u) == 0);
    } else if (flen >= 0x40u && fbytes[0] == 'M' && fbytes[1] == 'Z') {
        scanned = pe_scan_dll_exports_bytes(lk, fbytes, flen, fallback_name);
    }
    free(fbytes);
    return scanned;
}

static void pe_scan_system_dlls_once(PeLinker *lk) {
    if (lk->sys_dlls_scanned) { return; }
    lk->sys_dlls_scanned = true;
    const char *sysroot = getenv("SystemRoot");
    if (sysroot == NULL || sysroot[0] == '\0') { sysroot = getenv("WINDIR"); }

    /* 1. Scan any user-requested extra DLLs / -l libs first (higher priority than System32) */
    for (size_t i = 0u; i < lk->extra_dll_count; i++) {
        const char *lib = lk->extra_dlls[i];
        if (lib == NULL || lib[0] == '\0') { continue; }
        bool found_lib = false;
        char pbuf[1024];
        /* Direct path first */
        if (pe_try_scan_dll_file(lk, lib, pe_path_basename(lib))) { found_lib = true; }
        /* Search -L directories for <lib>.lib, lib<lib>.a, lib<lib>.dll.a, <lib>.dll */
        for (size_t li = 0u; li < lk->lib_path_count; li++) {
            const char *dir = lk->lib_paths[li];
            if (dir == NULL || dir[0] == '\0') { continue; }
            static const char *const k_pfx[5] = { "", "", "lib", "lib", "" };
            static const char *const k_sfx[5] = { "", ".lib", ".dll.a", ".a", ".dll" };
            for (int k = 0; k < 5; k++) {
                (void)snprintf(pbuf, sizeof(pbuf), "%s/%s%s%s", dir, k_pfx[k], lib, k_sfx[k]);
                if (pe_try_scan_dll_file(lk, pbuf, pe_path_basename(pbuf))) { found_lib = true; }
            }
        }
        /* Search System32/<lib>.dll if running on Windows */
        if (sysroot != NULL && sysroot[0] != '\0') {
            bool has_ext = (strstr(lib, ".dll") != NULL || strstr(lib, ".DLL") != NULL);
            if (has_ext) {
                (void)snprintf(pbuf, sizeof(pbuf), "%s/System32/%s", sysroot, lib);
            } else {
                (void)snprintf(pbuf, sizeof(pbuf), "%s/System32/%s.dll", sysroot, lib);
            }
            if (pe_try_scan_dll_file(lk, pbuf, pe_path_basename(pbuf))) { found_lib = true; }
        }
        if (!found_lib) {
            lk->has_opaque_dll = true;
        }
    }

    /* 2. Scan standard Windows System32 DLL export tables dynamically (zero hardcoded limit!) */
    if (sysroot != NULL && sysroot[0] != '\0') {
        static const char *const k_sys_dlls[] = {
            "ucrtbase.dll", "kernel32.dll", "advapi32.dll", "ws2_32.dll",
            "bcrypt.dll", "user32.dll", "ntdll.dll"
        };
        bool loaded_ucrt = false;
        bool loaded_k32 = false;
        char pbuf[1024];
        for (size_t i = 0u; i < sizeof(k_sys_dlls) / sizeof(k_sys_dlls[0]); i++) {
            (void)snprintf(pbuf, sizeof(pbuf), "%s/System32/%s", sysroot, k_sys_dlls[i]);
            if (pe_try_scan_dll_file(lk, pbuf, k_sys_dlls[i])) {
                if (i == 0u) { loaded_ucrt = true; }
                else if (i == 1u) { loaded_k32 = true; }
            }
        }
        lk->sys_dlls_loaded = loaded_ucrt && loaded_k32;
    }
}

static bool pe_coff_has_ctors(const uint8_t *buf, size_t len) {
    if (len < 20u) { return false; }
    uint16_t m = pe_rd16(buf);
    if (m != PE_MACHINE_ARM64 && m != PE_MACHINE_AMD64) { return false; }
    uint16_t nsecs = pe_rd16(buf + 2);
    uint32_t sym_off = pe_rd32(buf + 8);
    uint32_t nsyms = pe_rd32(buf + 12);
    uint16_t opt_sz = pe_rd16(buf + 16);
    uint64_t sec_hdr_off = 20u + (uint64_t)opt_sz;
    if (sec_hdr_off > (uint64_t)len || (uint64_t)nsecs * 40u > (uint64_t)len - sec_hdr_off) {
        return false;
    }
    uint64_t strtab_off64 = (uint64_t)sym_off + (uint64_t)nsyms * 18u;
    size_t strtab_off = (strtab_off64 <= (uint64_t)len) ? (size_t)strtab_off64 : len;
    uint32_t strtab_sz = (len - strtab_off >= 4u) ? pe_rd32(buf + strtab_off) : 0u;
    if ((size_t)strtab_sz > len - strtab_off) { strtab_sz = 0u; }
    for (uint16_t si = 0u; si < nsecs; si++) {
        const uint8_t *sh = buf + (size_t)sec_hdr_off + (size_t)si * 40u;
        uint32_t raw_sz = pe_rd32(sh + 16);
        uint16_t nrel = pe_rd16(sh + 32);
        if (raw_sz == 0u && nrel == 0u) { continue; }
        char sname[9];
        memcpy(sname, sh, 8u);
        sname[8] = '\0';
        const char *real_name = sname;
        if (sname[0] == '/' && strtab_sz > 4u) {
            uint32_t off_s = (uint32_t)strtoul(sname + 1, NULL, 10);
            if (off_s < strtab_sz &&
                memchr(buf + strtab_off + off_s, '\0', (size_t)(strtab_sz - off_s)) != NULL) {
                real_name = (const char *)(buf + strtab_off + off_s);
            }
        }
        if (strncmp(real_name, ".CRT$XC", 7u) == 0 ||
            strncmp(real_name, ".CRT$XI", 7u) == 0 ||
            strncmp(real_name, ".CRT$XP", 7u) == 0 ||
            strncmp(real_name, ".CRT$XT", 7u) == 0 ||
            strncmp(real_name, ".ctors", 6u) == 0 ||
            strncmp(real_name, ".dtors", 6u) == 0) {
            return true;
        }
    }
    return false;
}

static bool pe_coff_defines_sym(const uint8_t *buf, size_t len, const char *target_sym,
                                const PeLinker *lk_undef) {
    if (len < 20u) { return false; }
    uint16_t m = pe_rd16(buf);
    if (m != PE_MACHINE_ARM64 && m != PE_MACHINE_AMD64) { return false; }
    uint32_t sym_off = pe_rd32(buf + 8);
    uint32_t nsyms = pe_rd32(buf + 12);
    uint64_t strtab_off64 = (uint64_t)sym_off + (uint64_t)nsyms * 18u;
    if (strtab_off64 > (uint64_t)len) { return false; }
    size_t strtab_off = (size_t)strtab_off64;
    uint32_t strtab_sz = (len - strtab_off >= 4u) ? pe_rd32(buf + strtab_off) : 0u;
    if ((size_t)strtab_sz > len - strtab_off) { strtab_sz = 0u; }
    for (uint32_t i = 0u; i < nsyms; i++) {
        const uint8_t *se = buf + sym_off + (size_t)i * 18u;
        uint32_t val = pe_rd32(se + 8);
        int16_t sec_num = (int16_t)pe_rd16(se + 12);
        uint8_t sclass = se[16];
        uint8_t naux = se[17];
        bool is_ext_class = (sclass == PE_SYM_CLASS_EXTERNAL || sclass == PE_SYM_CLASS_WEAK_EXT);
        bool is_common_def = (sec_num == 0 && val > 0u);
        bool is_weak_alias = (sclass == PE_SYM_CLASS_WEAK_EXT && sec_num == 0 && naux >= 1u);
        if (is_ext_class && (sec_num >= 1 || is_common_def || is_weak_alias)) {
            char sn[9];
            const char *sname = "";
            if (pe_rd32(se) != 0u) { memcpy(sn, se, 8u); sn[8] = '\0'; sname = sn; }
            else {
                uint32_t so = pe_rd32(se + 4);
                if (so < strtab_sz &&
                    memchr(buf + strtab_off + so, '\0', (size_t)(strtab_sz - so)) != NULL) {
                    sname = (const char *)(buf + strtab_off + so);
                }
            }
            if (target_sym != NULL) {
                if (strcmp(sname, target_sym) == 0) { return true; }
            } else if (lk_undef != NULL) {
                uint32_t gi = pe_gsym_find(lk_undef, sname);
                if (gi != UINT32_MAX && !lk_undef->gsyms[gi].is_defined &&
                    (!is_common_def || !lk_undef->gsyms[gi].is_common)) {
                    return true;
                }
            }
        }
        i += naux;
    }
    return false;
}

static bool pe_enqueue_member(PeLinker *lk, const uint8_t *data, size_t sz) {
    if (lk->ar_count >= lk->ar_cap) {
        uint32_t nc = lk->ar_cap != 0u ? lk->ar_cap * 2u : 32u;
        PeArMember *nm = (PeArMember *)zeus_realloc_array(lk->ar_members, (size_t)nc, sizeof(PeArMember));
        if (nm == NULL) { return false; }
        lk->ar_members = nm;
        lk->ar_cap = nc;
    }
    uint8_t *cp = (uint8_t *)malloc(sz);
    if (cp == NULL) { return false; }
    memcpy(cp, data, sz);
    lk->ar_members[lk->ar_count].data = cp;
    lk->ar_members[lk->ar_count].size = sz;
    lk->ar_members[lk->ar_count].loaded = false;
    lk->ar_count++;
    return true;
}

/* Inspect a COFF member to see if it is a long-format import library stub (.idata$7 / .idata$5) */
static bool pe_parse_long_imp_member(PeLinker *lk, const uint8_t *buf, size_t len,
                                     const char *archive_dll, char *out_dll_buf, size_t out_dll_cap,
                                     bool *out_is_imp_stub) {
    *out_is_imp_stub = false;
    if (len < 20u) { return true; }
    uint16_t m = pe_rd16(buf);
    if (m != PE_MACHINE_ARM64 && m != PE_MACHINE_AMD64) { return true; }
    uint16_t nsec = pe_rd16(buf + 2u);
    uint32_t sym_off = pe_rd32(buf + 8u);
    uint32_t nsyms = pe_rd32(buf + 12u);
    uint16_t opt_sz = pe_rd16(buf + 16u);
    size_t sh_off = 20u + (size_t)opt_sz;
    if (sh_off + (size_t)nsec * 40u > len) { return true; }

    bool has_idata = false;
    bool has_non_idata_code_or_data = false;
    const char *member_dll = NULL;
    for (uint16_t s = 0u; s < nsec; s++) {
        const uint8_t *sh = buf + sh_off + (size_t)s * 40u;
        if (memcmp(sh, ".idata$", 7u) == 0) {
            has_idata = true;
            if (sh[7] == '7') {
                uint32_t rsz = pe_rd32(sh + 16u);
                uint32_t rptr = pe_rd32(sh + 20u);
                if (rsz >= 5u && (size_t)rptr + rsz <= len) {
                    const uint8_t *p = buf + rptr;
                    const void *nul = memchr(p, '\0', rsz);
                    size_t slen = (nul != NULL) ? (size_t)((const uint8_t *)nul - p) : rsz;
                    if (slen >= 4u && slen < out_dll_cap && p[0] >= 0x20u && p[0] < 0x7fu) {
                        memcpy(out_dll_buf, p, slen);
                        out_dll_buf[slen] = '\0';
                        member_dll = out_dll_buf;
                    }
                }
            }
        } else if (memcmp(sh, ".text", 5u) != 0 && memcmp(sh, ".rdata", 6u) != 0 &&
                   memcmp(sh, ".data", 5u) != 0 && memcmp(sh, ".bss", 4u) != 0) {
            /* Ignore metadata sections like .drectve/.debug */
        } else if (pe_rd32(sh + 16u) > 16u) {
            /* Long import thunk .text is tiny (6..16 bytes); larger .text/.data is a real static object */
            has_non_idata_code_or_data = true;
        }
    }
    if (!has_idata || has_non_idata_code_or_data) { return true; }
    *out_is_imp_stub = true;

    const char *dll = (member_dll != NULL) ? member_dll : archive_dll;
    if (dll == NULL || dll[0] == '\0') { return true; }
    size_t strtab_off = (size_t)sym_off + (size_t)nsyms * 18u;
    if (strtab_off > len) { return true; }
    uint32_t strtab_sz = (strtab_off + 4u <= len) ? pe_rd32(buf + strtab_off) : 0u;
    if (strtab_off + strtab_sz > len) { strtab_sz = 0u; }

    for (uint32_t i = 0u; i < nsyms; i++) {
        const uint8_t *se = buf + sym_off + (size_t)i * 18u;
        int16_t sec_num = (int16_t)pe_rd16(se + 12u);
        uint8_t sclass = se[16];
        uint8_t naux = se[17];
        if ((sclass == PE_SYM_CLASS_EXTERNAL || sclass == PE_SYM_CLASS_WEAK_EXT) && sec_num >= 1) {
            char sn[9];
            const char *sname = "";
            if (pe_rd32(se) != 0u) { memcpy(sn, se, 8u); sn[8] = '\0'; sname = sn; }
            else {
                uint32_t so = pe_rd32(se + 4u);
                if (so < strtab_sz &&
                    memchr(buf + strtab_off + so, '\0', (size_t)(strtab_sz - so)) != NULL) {
                    sname = (const char *)(buf + strtab_off + so);
                }
            }
            if (strncmp(sname, "__imp_", 6u) == 0 && sname[6] != '\0') {
                if (!pe_add_imp_hint(lk, sname + 6u, dll)) { return false; }
            } else if (sname[0] != '\0' && strncmp(sname, "_head_", 6u) != 0 &&
                       strncmp(sname, "__NULL_IMPORT", 13u) != 0 &&
                       strstr(sname, "_iname") == NULL) {
                if (!pe_add_imp_hint(lk, sname, dll)) { return false; }
            }
        }
        if ((uint32_t)naux > nsyms - 1u - i) { break; }
        i += naux;
    }
    return true;
}

static bool pe_enqueue_archive(PeLinker *lk, const uint8_t *buf, size_t len,
                               const char *ar_path, bool is_thin) {
    if (is_thin) {
        const uint8_t *longnames = NULL;
        size_t longnames_len = 0u;
        size_t tpos = 8u;
        while (tpos <= len && len - tpos >= 60u) {
            const uint8_t *hdr = buf + tpos;
            char sz_str[11];
            memcpy(sz_str, hdr + 48, 10u); sz_str[10] = '\0';
            size_t msz = (size_t)strtoull(sz_str, NULL, 10);
            tpos += 60u;
            bool is_symtab = (hdr[0] == '/' && hdr[1] == ' ') ||
                             (hdr[0] == '/' && hdr[1] == 'S' && hdr[2] == 'Y' && hdr[3] == 'M');
            bool is_longnames = (hdr[0] == '/' && hdr[1] == '/' && hdr[2] == ' ');
            if (is_symtab || is_longnames) {
                if (msz > len - tpos) { break; }
                if (is_longnames) { longnames = buf + tpos; longnames_len = msz; }
                tpos += msz + (msz & 1u);
                continue;
            }
            char mname[512];
            mname[0] = '\0';
            if (hdr[0] == '/' && hdr[1] >= '0' && hdr[1] <= '9') {
                char off_str[16];
                memcpy(off_str, hdr + 1, 15u);
                off_str[15] = '\0';
                size_t loff = (size_t)strtoull(off_str, NULL, 10);
                if (longnames != NULL && loff < longnames_len) {
                    size_t k = 0u;
                    while (loff + k < longnames_len && k + 1u < sizeof(mname) &&
                           longnames[loff + k] != '\n' && longnames[loff + k] != '\0') {
                        mname[k] = (char)longnames[loff + k];
                        k++;
                    }
                    while (k > 0u && (mname[k - 1u] == '/' || mname[k - 1u] == '\r')) { k--; }
                    mname[k] = '\0';
                }
            } else {
                size_t k = 16u;
                while (k > 0u && (hdr[k - 1u] == ' ' || hdr[k - 1u] == '/')) { k--; }
                if (k >= sizeof(mname)) { k = sizeof(mname) - 1u; }
                memcpy(mname, hdr, k);
                mname[k] = '\0';
            }
            if (mname[0] != '\0') {
                char full_p[1024];
                if (mname[0] == '/' || (mname[0] != '\0' && mname[1] == ':') || ar_path == NULL) {
                    (void)snprintf(full_p, sizeof(full_p), "%s", mname);
                } else {
                    const char *sl = strrchr(ar_path, '/');
                    if (sl != NULL) {
                        (void)snprintf(full_p, sizeof(full_p), "%.*s/%s",
                                       (int)(sl - ar_path), ar_path, mname);
                    } else {
                        (void)snprintf(full_p, sizeof(full_p), "%s", mname);
                    }
                }
                size_t mlen = 0u;
                uint8_t *mbuf = pe_read_file(full_p, &mlen);
                if (mbuf == NULL) {
                    pe_err_sym(lk->diags, "pe_link: failed to read thin archive member", full_p);
                    return false;
                }
                bool ok = true;
                if (mlen >= 20u && (pe_rd16(mbuf) == PE_MACHINE_ARM64 || pe_rd16(mbuf) == PE_MACHINE_AMD64)) {
                    ok = pe_enqueue_member(lk, mbuf, mlen);
                }
                free(mbuf);
                if (!ok) { return false; }
            }
        }
        return true;
    }
    /* Pass 1: discover archive-wide DLL name from any long-import .idata$7 member */
    char archive_dll[256];
    archive_dll[0] = '\0';
    size_t pos = 8u;
    while (pos <= len && len - pos >= 60u) {
        const uint8_t *hdr = buf + pos;
        char sz_str[11];
        memcpy(sz_str, hdr + 48, 10u); sz_str[10] = '\0';
        size_t msz = (size_t)strtoull(sz_str, NULL, 10);
        pos += 60u;
        if (msz > len - pos) { break; }
        const uint8_t *mdata = buf + pos;
        if (msz >= 20u && (pe_rd16(mdata) == PE_MACHINE_ARM64 || pe_rd16(mdata) == PE_MACHINE_AMD64)) {
            bool dummy = false;
            char tmp_dll[256];
            tmp_dll[0] = '\0';
            (void)pe_parse_long_imp_member(lk, mdata, msz, NULL, tmp_dll, sizeof(tmp_dll), &dummy);
            if (tmp_dll[0] != '\0' && archive_dll[0] == '\0') {
                (void)snprintf(archive_dll, sizeof(archive_dll), "%s", tmp_dll);
            }
        }
        pos += msz + (msz & 1u);
    }

    /* Pass 2: parse short IMPORT_OBJECT_HEADER, long .idata$ stubs, and regular COFF members */
    pos = 8u;
    while (pos <= len && len - pos >= 60u) {
        const uint8_t *hdr = buf + pos;
        char sz_str[11];
        memcpy(sz_str, hdr + 48, 10u); sz_str[10] = '\0';
        size_t msz = (size_t)strtoull(sz_str, NULL, 10);
        pos += 60u;
        if (msz > len - pos) { break; }
        const uint8_t *mdata = buf + pos;
        if (msz >= 20u && pe_rd16(mdata) == 0u && pe_rd16(mdata + 2) == 0xffffu) {
            /* Short COFF IMPORT_OBJECT_HEADER: sym\0dll\0[export_as\0] starting at +20 */
            uint16_t type_word = pe_rd16(mdata + 18);
            uint16_t name_type = (uint16_t)((type_word >> 2) & 7u);
            const char *sym = (const char *)(mdata + 20);
            size_t max_sl = msz - 20u;
            size_t sl = 0u;
            while (sl < max_sl && sym[sl] != '\0') { sl++; }
            if (20u + sl + 1u < msz) {
                const char *dll = (const char *)(mdata + 20u + sl + 1u);
                size_t dll_rem = msz - (20u + sl + 1u);
                const void *dll_nul = memchr(dll, '\0', dll_rem);
                if (dll_nul != NULL) {
                    const char *export_name = NULL;
                    if (name_type == 4u) { /* IMPORT_NAME_EXPORTAS */
                        size_t dl = (size_t)((const char *)dll_nul - dll);
                        size_t exp_off = 20u + sl + 1u + dl + 1u;
                        if (exp_off < msz && memchr(mdata + exp_off, '\0', msz - exp_off) != NULL) {
                            export_name = (const char *)(mdata + exp_off);
                        }
                    }
                    const char *clean_sym = (strncmp(sym, "__imp_", 6u) == 0) ? (sym + 6u) : sym;
                    if (!pe_add_imp_hint_ex(lk, clean_sym, dll, export_name)) { return false; }
                }
            }
        } else if (msz >= 20u && (pe_rd16(mdata) == PE_MACHINE_ARM64 || pe_rd16(mdata) == PE_MACHINE_AMD64)) {
            bool is_imp_stub = false;
            char tmp_dll[256];
            tmp_dll[0] = '\0';
            if (!pe_parse_long_imp_member(lk, mdata, msz, archive_dll, tmp_dll, sizeof(tmp_dll),
                                          &is_imp_stub)) {
                return false;
            }
            if (!is_imp_stub) {
                if (!pe_enqueue_member(lk, mdata, msz)) { return false; }
            }
        }
        pos += msz + (msz & 1u);
    }
    return true;
}

static bool pe_resolve_archives(PeLinker *lk) {
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 0u; i < lk->ar_count; i++) {
            if (lk->ar_members[i].loaded) { continue; }
            if (pe_coff_defines_sym(lk->ar_members[i].data, lk->ar_members[i].size, NULL, lk)) {
                lk->ar_members[i].loaded = true;
                if (!pe_ingest_coff_bytes(lk, lk->ar_members[i].data,
                                          lk->ar_members[i].size, "<archive>")) {
                    return false;
                }
                changed = true;
            }
        }
    }
    return true;
}

/* =========================================================================
 * Architecture Patchers & Synthesized Windows ARM64 Runtime Helpers
 * ========================================================================= */

static void pe_patch_arm64_adrp(uint8_t *slot, uint64_t pc_rva, uint64_t tgt_rva) {
    uint64_t pc_pg = pc_rva & ~UINT64_C(0xfff);
    uint64_t tgt_pg = tgt_rva & ~UINT64_C(0xfff);
    int64_t delta = ((int64_t)(tgt_pg - pc_pg)) >> 12;
    uint32_t insn = pe_rd32(slot);
    uint32_t immlo = (uint32_t)(delta & 3) << 29;
    uint32_t immhi = (uint32_t)((delta >> 2) & 0x7ffff) << 5;
    zeus_write_le32(slot, (insn & 0x9f00001fu) | immlo | immhi);
}

static void pe_patch_arm64_lo12(uint8_t *slot, uint64_t tgt_rva, bool is_ldst) {
    uint32_t insn = pe_rd32(slot);
    uint32_t shift = 0u;
    if (is_ldst) {
        uint32_t sz = (insn >> 30) & 3u;
        if (sz == 0u && (insn & 0x04800000u) == 0x04800000u) { shift = 4u; }
        else { shift = sz; }
    }
    uint32_t imm12 = (uint32_t)((tgt_rva & 0xfffu) >> shift) & 0xfffu;
    zeus_write_le32(slot, (insn & ~(0xfffu << 10)) | (imm12 << 10));
}

static bool pe_patch_arm64_branch26(uint8_t *slot, uint64_t pc_rva, uint64_t tgt_rva) {
    int64_t diff = (int64_t)(tgt_rva - pc_rva);
    if ((diff & 3) != 0 || diff < -(INT64_C(1) << 27) || diff >= (INT64_C(1) << 27)) {
        return false;
    }
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03ffffff);
    zeus_write_le32(slot, (pe_rd32(slot) & 0xfc000000u) | imm26);
    return true;
}

/* Helper to emit synthesized ARM64 code + record a direct-call/ADRP fixup against a global symbol */
typedef struct SynthFixup {
    uint64_t text_off;
    uint32_t gsym_idx;
    uint16_t rtype;
    bool is_data;
} SynthFixup;

typedef struct SynthCtx {
    PeLinker *lk;
    SynthFixup *fixups;
    uint32_t cnt;
    uint32_t cap;
} SynthCtx;

static bool synth_add_fixup(SynthCtx *sc, uint64_t text_off, uint32_t gi, uint16_t rtype) {
    if (sc->cnt >= sc->cap) {
        uint32_t nc = sc->cap != 0u ? sc->cap * 2u : 32u;
        SynthFixup *nf = (SynthFixup *)zeus_realloc_array(sc->fixups, (size_t)nc, sizeof(SynthFixup));
        if (nf == NULL) { return false; }
        sc->fixups = nf;
        sc->cap = nc;
    }
    sc->fixups[sc->cnt].text_off = text_off;
    sc->fixups[sc->cnt].gsym_idx = gi;
    sc->fixups[sc->cnt].rtype = rtype;
    sc->fixups[sc->cnt].is_data = false;
    sc->cnt++;
    return true;
}

static bool synth_add_data_ptr(SynthCtx *sc, uint64_t data_off, uint32_t gi) {
    if (!synth_add_fixup(sc, data_off, gi, PE_REL_ARM64_ADDR64)) { return false; }
    sc->fixups[sc->cnt - 1u].is_data = true;
    return true;
}

static bool synth_w32(PeLinker *lk, uint32_t w) {
    return zeus_buf_push_le32(&lk->text, w);
}

static bool synth_call_arm64(SynthCtx *sc, const char *target_sym, bool is_tail) {
    uint32_t gi = pe_gsym_intern(sc->lk, target_sym);
    if (gi == UINT32_MAX) { return false; }
    uint64_t off = sc->lk->text.len;
    if (!synth_w32(sc->lk, is_tail ? arm64_b(0) : arm64_bl(0))) { return false; }
    return synth_add_fixup(sc, off, gi, PE_REL_ARM64_BRANCH26);
}

/* Shared MinGW/POSIX/Win32 symbol aliases and .rdata FP constants (ARM64 + x86_64) */
static const char *const k_pe_symbol_aliases[][2] = {
    { "__mingw_vfprintf",  "vfprintf" },
    { "__mingw_vprintf",   "vprintf" },
    { "__mingw_fprintf",   "fprintf" },
    { "__mingw_printf",    "printf" },
    { "__mingw_vsnprintf", "vsnprintf" },
    { "__mingw_vsprintf",  "vsprintf" },
    { "__mingw_snprintf",  "snprintf" },
    { "__mingw_sprintf",   "sprintf" },
    { "__mingw_vsscanf",   "vsscanf" },
    { "__mingw_sscanf",    "sscanf" },
    { "__mingw_strtod",    "strtod" },
    { "_setjmpex",         "__intrinsic_setjmpex" },
    { "open",              "_open" },
    { "close",             "_close" },
    { "read",              "_read" },
    { "write",             "_write" },
    { "lseek",             "_lseek" },
    { "fileno",            "_fileno" },
    { "isatty",            "_isatty" },
    { "strdup",            "_strdup" },
    { "unlink",            "_unlink" },
    { "stat64i32",         "_stat64i32" },
    { "fstat64i32",        "_fstat64i32" },
    { "stat64",            "_stat64" },
    { "fstat64",           "_fstat64" },
    { "stat",              "_stat64i32" },
    { "fstat",             "_fstat64i32" },
    { "mkdir",             "_mkdir" },
    { "rmdir",             "_rmdir" },
    { "chdir",             "_chdir" },
    { "getcwd",            "_getcwd" },
    { "access",            "_access" },
    { "chmod",             "_chmod" },
    { "dup",               "_dup" },
    { "dup2",              "_dup2" },
    { "putenv",            "_putenv" },
    { "stricmp",           "_stricmp" },
    { "strnicmp",          "_strnicmp" },
    { "strcasecmp",        "_stricmp" },
    { "strncasecmp",       "_strnicmp" },
    { "wcsdup",            "_wcsdup" },
    { "tzset",             "_tzset" },
    { "getpid",            "_getpid" },
    { "fdopen",            "_fdopen" },
    { "popen",             "_popen" },
    { "pclose",            "_pclose" },
    { "umask",             "_umask" },
    { "setmode",           "_setmode" },
    { "filelength",        "_filelength" },
    { "chsize",            "_chsize" },
    { "tell",              "_tell" }
};

static bool synth_pe_fp_consts(SynthCtx *sc) {
    PeLinker *lk = sc->lk;
    static const struct { const char *name; uint64_t bits; } k_fp_consts[] = {
        { "_HUGE",   UINT64_C(0x7ff0000000000000) },
        { "__QNANF", UINT64_C(0x7ff8000000000000) },
        { "__INFL",  UINT64_C(0x7ff0000000000000) },
        { "__INFF",  UINT64_C(0x000000007f800000) }
    };
    for (size_t k = 0u; k < sizeof(k_fp_consts) / sizeof(k_fp_consts[0]); k++) {
        char imp_name[64];
        (void)snprintf(imp_name, sizeof(imp_name), "__imp_%s", k_fp_consts[k].name);
        uint32_t gi = pe_gsym_find(lk, k_fp_consts[k].name);
        uint32_t igi = pe_gsym_find(lk, imp_name);
        if ((gi != UINT32_MAX && !lk->gsyms[gi].is_defined) ||
            (igi != UINT32_MAX && !lk->gsyms[igi].is_defined)) {
            if (gi == UINT32_MAX) {
                gi = pe_gsym_intern(lk, k_fp_consts[k].name);
                if (gi == UINT32_MAX) { return false; }
            }
            if (!lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->rdata, 8u) ||
                    !pe_register_def(lk, gi, PSEC_RDATA, lk->rdata.len, false) ||
                    !zeus_buf_push_le64(&lk->rdata, k_fp_consts[k].bits)) {
                    return false;
                }
            }
            if (igi != UINT32_MAX && !lk->gsyms[igi].is_defined) {
                if (!zeus_buf_align_zero(&lk->data, 8u)) { return false; }
                uint64_t doff = lk->data.len;
                if (!pe_register_def(lk, igi, PSEC_DATA, doff, false) ||
                    !zeus_buf_push_le64(&lk->data, 0u) ||
                    !synth_add_data_ptr(sc, doff, gi)) {
                    return false;
                }
            }
        }
    }
    /* Synthesize Control Flow Guard (CFG) dummy function pointers for MinGW static libs (e.g. libpthread.a) */
    {
        uint32_t chk_gi = pe_gsym_find(lk, "__guard_check_icall_fptr");
        if (chk_gi != UINT32_MAX && !lk->gsyms[chk_gi].is_defined) {
            uint32_t nop_gi = pe_gsym_intern(lk, "__zeus_guard_check_icall_nop");
            if (nop_gi == UINT32_MAX || !zeus_buf_align_zero(&lk->text, 16u) ||
                !pe_register_def(lk, nop_gi, PSEC_TEXT, lk->text.len, false)) { return false; }
            if (lk->is_x86_64) {
                if (!zeus_buf_push_u8(&lk->text, 0xc3u)) { return false; } /* ret */
            } else {
                if (!synth_w32(lk, arm64_ret())) { return false; }
            }
            if (!zeus_buf_align_zero(&lk->data, 8u)) { return false; }
            uint64_t doff = lk->data.len;
            if (!pe_register_def(lk, chk_gi, PSEC_DATA, doff, false) ||
                !zeus_buf_push_le64(&lk->data, 0u) ||
                !synth_add_data_ptr(sc, doff, nop_gi)) { return false; }
        }
        uint32_t dsp_gi = pe_gsym_find(lk, "__guard_dispatch_icall_fptr");
        if (dsp_gi != UINT32_MAX && !lk->gsyms[dsp_gi].is_defined) {
            uint32_t jmp_gi = pe_gsym_intern(lk, "__zeus_guard_dispatch_icall_nop");
            if (jmp_gi == UINT32_MAX || !zeus_buf_align_zero(&lk->text, 16u) ||
                !pe_register_def(lk, jmp_gi, PSEC_TEXT, lk->text.len, false)) { return false; }
            if (lk->is_x86_64) {
                static const uint8_t jmp_rax[2] = { 0xffu, 0xe0u };
                if (!zeus_buf_push_bytes(&lk->text, jmp_rax, 2u)) { return false; }
            } else {
                if (!synth_w32(lk, 0xd61f01e0u)) { return false; } /* br x15 */
            }
            if (!zeus_buf_align_zero(&lk->data, 8u)) { return false; }
            uint64_t doff = lk->data.len;
            if (!pe_register_def(lk, dsp_gi, PSEC_DATA, doff, false) ||
                !zeus_buf_push_le64(&lk->data, 0u) ||
                !synth_add_data_ptr(sc, doff, jmp_gi)) { return false; }
        }
        uint32_t tlsu_gi = pe_gsym_find(lk, "_tls_used");
        if (tlsu_gi != UINT32_MAX && !lk->gsyms[tlsu_gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->data, 8u) ||
                !pe_register_def(lk, tlsu_gi, PSEC_DATA, lk->data.len, false) ||
                !zeus_buf_push_zero(&lk->data, 40u)) { return false; }
        }
    }
    return true;
}

static bool synthesize_arm64_helpers(SynthCtx *sc, uint32_t main_gi, uint64_t *out_start_off) {
    PeLinker *lk = sc->lk;

    /* 1. __chkstk / __chkstk_ms / ___chkstk_ms: native ARM64 Win64 stack probe.
     * Override weak no-op stubs (e.g. libzeus_rt.a) so large frames (>4 KiB) always
     * probe Windows guard pages sequentially instead of faulting with 0xC0000005. */
    {
        static const char *const k_chk[3] = { "__chkstk", "__chkstk_ms", "___chkstk_ms" };
        uint64_t probe_off = UINT64_MAX;
        for (int k = 0; k < 3; k++) {
            uint32_t chk_gi = pe_gsym_find(lk, k_chk[k]);
            if (chk_gi != UINT32_MAX &&
                (!lk->gsyms[chk_gi].is_defined || lk->gsyms[chk_gi].is_weak)) {
                if (probe_off == UINT64_MAX) {
                    if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
                    probe_off = lk->text.len;
                    /* x15 = 16-byte chunks; probe stack downwards in 4KiB steps preserving x0..x15, sp, x29, x30 */
                    bool ok = synth_w32(lk, arm64_lsl_imm(true, 16u, 15u, 4u)) &&       /* lsl x16, x15, #4 */
                              synth_w32(lk, 0xcb3063f0u) &&                              /* sub x16, sp, x16, uxtx */
                              synth_w32(lk, arm64_add_imm(true, 17u, 31u, 0u, false)) && /* mov x17, sp */
                              /* loop (+12): */
                              synth_w32(lk, arm64_sub_imm(true, 17u, 17u, 1u, true)) &&  /* sub x17, x17, #4096 */
                              synth_w32(lk, arm64_cmp_reg(true, 17u, 16u)) &&            /* cmp x17, x16 */
                              synth_w32(lk, arm64_b_cond(ARM64_COND_CC, 3)) &&           /* b.lo done (+12) */
                              synth_w32(lk, arm64_ldr_uoff(8u, 31u, 17u, 0u)) &&         /* ldr xzr, [x17] */
                              synth_w32(lk, arm64_b(-4)) &&                              /* b loop (-16) */
                              /* done (+32): */
                              synth_w32(lk, arm64_ldr_uoff(8u, 31u, 16u, 0u)) &&         /* ldr xzr, [x16] */
                              synth_w32(lk, arm64_ret());                                /* ret */
                    if (!ok) { return false; }
                }
                if (!pe_register_def(lk, chk_gi, PSEC_TEXT, probe_off, false)) { return false; }
            }
        }
    }

    /* 2. __local_stdio_printf_options / __local_stdio_scanf_options (return &bss_zero_u64) */
    const char *opt_syms[2] = { "__local_stdio_printf_options", "__local_stdio_scanf_options" };
    for (int k = 0; k < 2; k++) {
        uint32_t ogi = pe_gsym_find(lk, opt_syms[k]);
        if (ogi != UINT32_MAX && !lk->gsyms[ogi].is_defined) {
            lk->bss_size = pe_align(lk->bss_size, 8u);
            uint32_t bgi = pe_gsym_intern(lk, k == 0 ? "__zeus_pe_printf_opts" : "__zeus_pe_scanf_opts");
            if (bgi == UINT32_MAX || !pe_register_def(lk, bgi, PSEC_BSS, lk->bss_size, false)) {
                return false;
            }
            lk->bss_size += 8u;
            if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
            if (!pe_register_def(lk, ogi, PSEC_TEXT, lk->text.len, false)) { return false; }
            uint64_t o0 = lk->text.len;
            if (!synth_w32(lk, arm64_adrp(0u, 0)) || !synth_add_fixup(sc, o0, bgi, PE_REL_ARM64_PAGEBASE_21) ||
                !synth_w32(lk, arm64_add_imm(true, 0u, 0u, 0u, false)) ||
                !synth_add_fixup(sc, o0 + 4u, bgi, PE_REL_ARM64_PAGEOFF_12A) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }

    /* 2b. MinGW/Win32 compatibility shims: __mingw_* stdio/strtod aliases, _setjmpex,
     * POSIX->UCRT aliases, _HUGE (+Inf double in .rdata), and _Interlocked* intrinsics. */
    for (size_t k = 0u; k < sizeof(k_pe_symbol_aliases) / sizeof(k_pe_symbol_aliases[0]); k++) {
        uint32_t gi = pe_gsym_find(lk, k_pe_symbol_aliases[k][0]);
        if (gi == UINT32_MAX) {
            char imp_nm[96];
            (void)snprintf(imp_nm, sizeof(imp_nm), "__imp_%s", k_pe_symbol_aliases[k][0]);
            if (pe_gsym_find(lk, imp_nm) != UINT32_MAX) {
                gi = pe_gsym_intern(lk, k_pe_symbol_aliases[k][0]);
            }
        }
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) ||
                !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                !synth_call_arm64(sc, k_pe_symbol_aliases[k][1], true)) {
                return false;
            }
        }
    }
    if (!synth_pe_fp_consts(sc)) { return false; }
    /* Synthesize Win32/COM _Interlocked* compiler intrinsics if referenced externally */
    {
        static const char *const k_inc32[] = { "_InterlockedIncrement", "InterlockedIncrement" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_inc32[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_add_imm(false, 3u, 3u, 1u, false)) ||
                    !synth_w32(lk, arm64_stlxr(4u, 4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -3)) ||
                    !synth_w32(lk, arm64_mov_reg(false, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_dec32[] = { "_InterlockedDecrement", "InterlockedDecrement" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_dec32[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_sub_imm(false, 3u, 3u, 1u, false)) ||
                    !synth_w32(lk, arm64_stlxr(4u, 4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -3)) ||
                    !synth_w32(lk, arm64_mov_reg(false, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_xchg32[] = { "_InterlockedExchange", "InterlockedExchange" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_xchg32[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_stlxr(4u, 4u, 1u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -2)) ||
                    !synth_w32(lk, arm64_mov_reg(false, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_xadd32[] = { "_InterlockedExchangeAdd", "InterlockedExchangeAdd" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_xadd32[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_add_reg(false, 5u, 3u, 1u)) ||
                    !synth_w32(lk, arm64_stlxr(4u, 4u, 5u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -3)) ||
                    !synth_w32(lk, arm64_mov_reg(false, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_cas32[] = { "_InterlockedCompareExchange", "InterlockedCompareExchange" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t cas_gi = pe_gsym_find(lk, k_cas32[k]);
            if (cas_gi != UINT32_MAX && !lk->gsyms[cas_gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, cas_gi, PSEC_TEXT, lk->text.len, false)) {
                    return false;
                }
                /* long _InterlockedCompareExchange(volatile long *x0, long w1, long w2) */
                bool ok = synth_w32(lk, arm64_ldaxr(4u, 3u, 0u)) &&             /* ldaxr w3, [x0] */
                          synth_w32(lk, arm64_cmp_reg(false, 3u, 2u)) &&        /* cmp w3, w2 */
                          synth_w32(lk, arm64_b_cond(ARM64_COND_NE, 3)) &&      /* b.ne done (+12) */
                          synth_w32(lk, arm64_stlxr(4u, 4u, 1u, 0u)) &&         /* stlxr w4, w1, [x0] */
                          synth_w32(lk, arm64_cbnz(false, 4u, -4)) &&           /* cbnz w4, loop (-16) */
                          synth_w32(lk, arm64_mov_reg(false, 0u, 3u)) &&        /* mov w0, w3 */
                          synth_w32(lk, arm64_ret());                           /* ret */
                if (!ok) { return false; }
            }
        }
        static const char *const k_inc64[] = { "_InterlockedIncrement64", "InterlockedIncrement64" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_inc64[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(8u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_add_imm(true, 3u, 3u, 1u, false)) ||
                    !synth_w32(lk, arm64_stlxr(8u, 4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -3)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_dec64[] = { "_InterlockedDecrement64", "InterlockedDecrement64" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_dec64[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(8u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_sub_imm(true, 3u, 3u, 1u, false)) ||
                    !synth_w32(lk, arm64_stlxr(8u, 4u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -3)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_xchg64[] = {
            "_InterlockedExchange64", "InterlockedExchange64",
            "_InterlockedExchangePointer", "InterlockedExchangePointer"
        };
        for (size_t k = 0u; k < 4u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_xchg64[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(8u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_stlxr(8u, 4u, 1u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -2)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_xadd64[] = { "_InterlockedExchangeAdd64", "InterlockedExchangeAdd64" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_xadd64[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(8u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_add_reg(true, 5u, 3u, 1u)) ||
                    !synth_w32(lk, arm64_stlxr(8u, 4u, 5u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -3)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
        static const char *const k_cas64[] = {
            "_InterlockedCompareExchange64", "InterlockedCompareExchange64",
            "_InterlockedCompareExchangePointer", "InterlockedCompareExchangePointer"
        };
        for (size_t k = 0u; k < 4u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_cas64[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false) ||
                    !synth_w32(lk, arm64_ldaxr(8u, 3u, 0u)) ||
                    !synth_w32(lk, arm64_cmp_reg(true, 3u, 2u)) ||
                    !synth_w32(lk, arm64_b_cond(ARM64_COND_NE, 3)) ||
                    !synth_w32(lk, arm64_stlxr(8u, 4u, 1u, 0u)) ||
                    !synth_w32(lk, arm64_cbnz(false, 4u, -4)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 0u, 3u)) ||
                    !synth_w32(lk, arm64_ret())) { return false; }
            }
        }
    }

    /* 3. UCRT stdio wrappers (ucrtbase.dll exports __stdio_common_v*, not printf/snprintf directly!) */
    /* 3a. vfprintf(fp, fmt, ap) -> __stdio_common_vfprintf(0, fp, fmt, 0, ap) */
    {
        uint32_t gi = pe_gsym_find(lk, "vfprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_mov_reg(true, 4u, 2u)) ||
                !synth_w32(lk, arm64_movz(true, 3u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vfprintf", true)) {
                return false;
            }
        }
    }
    /* 3b. vprintf(fmt, ap) -> __stdio_common_vfprintf(0, __acrt_iob_func(1), fmt, 0, ap) */
    {
        uint32_t gi = pe_gsym_find(lk, "vprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -32)) ||
                !synth_w32(lk, arm64_stp_off(0u, 1u, 31u, 16)) ||
                !synth_w32(lk, arm64_movz(false, 0u, 1u, 0u)) ||
                !synth_call_arm64(sc, "__acrt_iob_func", false) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_ldp_off(2u, 4u, 31u, 16)) ||
                !synth_w32(lk, arm64_movz(true, 3u, 0u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vfprintf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 32)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }
    /* 3c. fprintf(fp, fmt, ...) */
    {
        uint32_t gi = pe_gsym_find(lk, "fprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            /* Frame 80B: [sp+0..15]=x29/x30, [sp+16..79]=x0..x7 (va_list = sp+32) */
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_stp_off(2u, 3u, 31u, 32)) ||
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_add_imm(true, 4u, 31u, 32u, false)) ||
                !synth_w32(lk, arm64_movz(true, 3u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vfprintf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }
    /* 3d. printf(fmt, ...) */
    {
        uint32_t gi = pe_gsym_find(lk, "printf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            /* Frame 80B: [sp+0..15]=x29/x30, [sp+16]=x0(fmt), [sp+24..79]=x1..x7 (va_list = sp+24) */
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_stp_off(0u, 1u, 31u, 16)) ||
                !synth_w32(lk, arm64_stp_off(2u, 3u, 31u, 32)) ||
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_movz(false, 0u, 1u, 0u)) ||
                !synth_call_arm64(sc, "__acrt_iob_func", false) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_ldr_uoff(8u, 2u, 31u, 16u)) || /* ldr x2, [sp, #16] (fmt) */
                !synth_w32(lk, arm64_movz(true, 3u, 0u, 0u)) ||
                !synth_w32(lk, arm64_add_imm(true, 4u, 31u, 24u, false)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vfprintf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }
    /* 3e. vsnprintf(buf, cnt, fmt, ap) -> __stdio_common_vsprintf(2, buf, cnt, fmt, 0, ap) */
    {
        uint32_t gi = pe_gsym_find(lk, "vsnprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_mov_reg(true, 5u, 3u)) ||
                !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 3u, 2u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 2u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vsprintf", true)) {
                return false;
            }
        }
    }
    /* 3f. vsprintf(buf, fmt, ap) -> __stdio_common_vsprintf(1, buf, -1, fmt, 0, ap) */
    {
        uint32_t gi = pe_gsym_find(lk, "vsprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_mov_reg(true, 5u, 2u)) ||
                !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 3u, 1u)) ||
                !synth_w32(lk, arm64_movn(true, 2u, 0u, 0u)) || /* x2 = -1 */
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 1u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vsprintf", true)) {
                return false;
            }
        }
    }
    /* 3g. snprintf(buf, cnt, fmt, ...) */
    {
        uint32_t gi = pe_gsym_find(lk, "snprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_str_uoff(8u, 3u, 31u, 40u)) || /* [sp+40] = x3 */
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_add_imm(true, 5u, 31u, 40u, false)) ||
                !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 3u, 2u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 2u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vsprintf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }
    /* 3g2. swprintf / _snwprintf / vswprintf / _vsnwprintf -> __stdio_common_vswprintf */
    {
        static const char *const k_vsw[] = { "vswprintf", "_vsnwprintf" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_vsw[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                    return false;
                }
                if (!synth_w32(lk, arm64_mov_reg(true, 5u, 3u)) ||
                    !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 3u, 2u)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                    !synth_w32(lk, arm64_movz(true, 0u, 2u, 0u)) ||
                    !synth_call_arm64(sc, "__stdio_common_vswprintf", true)) {
                    return false;
                }
            }
        }
        static const char *const k_sw[] = { "swprintf", "_snwprintf" };
        for (size_t k = 0u; k < 2u; k++) {
            uint32_t gi = pe_gsym_find(lk, k_sw[k]);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(&lk->text, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                    return false;
                }
                if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                    !synth_w32(lk, arm64_str_uoff(8u, 3u, 31u, 40u)) ||
                    !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                    !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                    !synth_w32(lk, arm64_add_imm(true, 5u, 31u, 40u, false)) ||
                    !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 3u, 2u)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                    !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                    !synth_w32(lk, arm64_movz(true, 0u, 2u, 0u)) ||
                    !synth_call_arm64(sc, "__stdio_common_vswprintf", false) ||
                    !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                    !synth_w32(lk, arm64_ret())) {
                    return false;
                }
            }
        }
    }
    /* 3h. sprintf(buf, fmt, ...) */
    {
        uint32_t gi = pe_gsym_find(lk, "sprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_stp_off(2u, 3u, 31u, 32)) ||
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_add_imm(true, 5u, 31u, 32u, false)) ||
                !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 3u, 1u)) ||
                !synth_w32(lk, arm64_movn(true, 2u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 1u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vsprintf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }
    /* 3i. vsscanf / sscanf */
    {
        uint32_t gi = pe_gsym_find(lk, "vsscanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_mov_reg(true, 5u, 2u)) ||
                !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 3u, 1u)) ||
                !synth_w32(lk, arm64_movn(true, 2u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vsscanf", true)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "sscanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_stp_off(2u, 3u, 31u, 32)) ||
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_add_imm(true, 5u, 31u, 32u, false)) ||
                !synth_w32(lk, arm64_movz(true, 4u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 3u, 1u)) ||
                !synth_w32(lk, arm64_movn(true, 2u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vsscanf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
        /* 3j. fscanf(fp, fmt, ...) & scanf(fmt, ...) -> __stdio_common_vfscanf(0, fp, fmt, 0, ap) */
        gi = pe_gsym_find(lk, "fscanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_stp_off(2u, 3u, 31u, 32)) ||
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_add_imm(true, 4u, 31u, 32u, false)) ||
                !synth_w32(lk, arm64_movz(true, 3u, 0u, 0u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 2u, 1u)) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vfscanf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "scanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(&lk->text, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, lk->text.len, false)) {
                return false;
            }
            if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -80)) ||
                !synth_w32(lk, arm64_stp_off(0u, 1u, 31u, 16)) ||
                !synth_w32(lk, arm64_stp_off(2u, 3u, 31u, 32)) ||
                !synth_w32(lk, arm64_stp_off(4u, 5u, 31u, 48)) ||
                !synth_w32(lk, arm64_stp_off(6u, 7u, 31u, 64)) ||
                !synth_w32(lk, arm64_movz(false, 0u, 0u, 0u)) || /* stdin = 0 */
                !synth_call_arm64(sc, "__acrt_iob_func", false) ||
                !synth_w32(lk, arm64_mov_reg(true, 1u, 0u)) ||
                !synth_w32(lk, arm64_ldr_uoff(8u, 2u, 31u, 16u)) ||
                !synth_w32(lk, arm64_movz(true, 3u, 0u, 0u)) ||
                !synth_w32(lk, arm64_add_imm(true, 4u, 31u, 24u, false)) ||
                !synth_w32(lk, arm64_movz(true, 0u, 0u, 0u)) ||
                !synth_call_arm64(sc, "__stdio_common_vfscanf", false) ||
                !synth_w32(lk, arm64_ldp_post(29u, 30u, 31u, 80)) ||
                !synth_w32(lk, arm64_ret())) {
                return false;
            }
        }
    }

    /* 4. _zeus_pe_start: configure narrow argv/env -> call main(argc, argv) -> call exit(rc) */
    if (!lk->is_dll) {
        if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
        *out_start_off = lk->text.len;
        if (!synth_w32(lk, arm64_stp_pre(29u, 30u, 31u, -32)) ||
            !synth_w32(lk, arm64_add_imm(true, 29u, 31u, 0u, false)) ||
            !synth_w32(lk, arm64_movz(false, 0u, 1u, 0u)) ||
            !synth_call_arm64(sc, "_configure_narrow_argv", false) ||
            !synth_call_arm64(sc, "_initialize_narrow_environment", false)) {
            return false;
        }
        for (uint32_t ci = 0u; ci < lk->ctor_count; ci++) {
            PeReloc cr;
            memset(&cr, 0, sizeof(cr));
            cr.sec = PSEC_TEXT;
            cr.off = lk->text.len;
            cr.obj_idx = lk->ctors[ci].obj_idx;
            cr.sym_idx = lk->ctors[ci].sym_idx;
            cr.rtype = PE_REL_ARM64_BRANCH26;
            if (!pe_add_reloc(lk, &cr) || !synth_w32(lk, arm64_bl(0))) { return false; }
        }
        if (!synth_call_arm64(sc, "__p___argc", false) ||
            !synth_w32(lk, arm64_ldr_uoff(4u, 0u, 0u, 0u)) ||   /* ldr w0, [x0] */
            !synth_w32(lk, arm64_str_uoff(4u, 0u, 31u, 16u)) || /* str w0, [sp, #16] */
            !synth_call_arm64(sc, "__p___argv", false) ||
            !synth_w32(lk, arm64_ldr_uoff(8u, 1u, 0u, 0u)) ||   /* ldr x1, [x0] (argv) */
            !synth_w32(lk, arm64_ldr_uoff(4u, 0u, 31u, 16u)) || /* ldr w0, [sp, #16] (argc) */
            !synth_add_fixup(sc, lk->text.len, main_gi, PE_REL_ARM64_BRANCH26) ||
            !synth_w32(lk, arm64_bl(0)) ||
            !synth_call_arm64(sc, "exit", false) ||
            !synth_w32(lk, 0xd4200000u)) {                      /* brk #0 */
            return false;
        }
    }
    return true;
}

static bool synth_call_x64(SynthCtx *sc, const char *name) {
    uint32_t gi = pe_gsym_intern(sc->lk, name);
    size_t doff = 0u;
    if (gi == UINT32_MAX || !x64_call_rel32(&sc->lk->text, 0, &doff)) { return false; }
    return synth_add_fixup(sc, doff, gi, PE_REL_AMD64_REL32);
}

static bool synth_jmp_x64(SynthCtx *sc, const char *name) {
    uint32_t gi = pe_gsym_intern(sc->lk, name);
    size_t doff = 0u;
    if (gi == UINT32_MAX || !x64_jmp_rel32(&sc->lk->text, 0, &doff)) { return false; }
    return synth_add_fixup(sc, doff, gi, PE_REL_AMD64_REL32);
}

static bool synthesize_x64_helpers(SynthCtx *sc, uint32_t main_gi, uint64_t *out_start_off) {
    PeLinker *lk = sc->lk;
    ZeusBuf *b = &lk->text;

    /* 0. __chkstk / __chkstk_ms / ___chkstk_ms: Win64 stack probe (rax = byte size, preserves all regs) */
    {
        static const char *const k_chk[3] = { "__chkstk", "__chkstk_ms", "___chkstk_ms" };
        static const uint8_t chk_code[] = {
            0x51u,                                     /* push rcx */
            0x50u,                                     /* push rax */
            0x48u, 0x3du, 0x00u, 0x10u, 0x00u, 0x00u, /* cmp rax, 0x1000 */
            0x48u, 0x8du, 0x4cu, 0x24u, 0x18u,        /* lea rcx, [rsp+24] */
            0x72u, 0x18u,                              /* jb done (+24) */
            /* loop: */
            0x48u, 0x81u, 0xe9u, 0x00u, 0x10u, 0x00u, 0x00u, /* sub rcx, 0x1000 */
            0x48u, 0x85u, 0x09u,                       /* test [rcx], rcx */
            0x48u, 0x2du, 0x00u, 0x10u, 0x00u, 0x00u, /* sub rax, 0x1000 */
            0x48u, 0x3du, 0x00u, 0x10u, 0x00u, 0x00u, /* cmp rax, 0x1000 */
            0x77u, 0xe8u,                              /* ja loop (-24) */
            /* done: */
            0x48u, 0x29u, 0xc1u,                       /* sub rcx, rax */
            0x48u, 0x85u, 0x09u,                       /* test [rcx], rcx */
            0x58u,                                     /* pop rax */
            0x59u,                                     /* pop rcx */
            0xc3u                                      /* ret */
        };
        uint64_t probe_off = UINT64_MAX;
        for (int k = 0; k < 3; k++) {
            uint32_t cgi = pe_gsym_find(lk, k_chk[k]);
            if (cgi != UINT32_MAX &&
                (!lk->gsyms[cgi].is_defined || lk->gsyms[cgi].is_weak)) {
                if (probe_off == UINT64_MAX) {
                    if (!zeus_buf_align_zero(b, 16u)) { return false; }
                    probe_off = b->len;
                    if (!zeus_buf_push_bytes(b, chk_code, sizeof(chk_code))) { return false; }
                }
                if (!pe_register_def(lk, cgi, PSEC_TEXT, probe_off, false)) {
                    return false;
                }
            }
        }
    }

    /* 1. __local_stdio_printf_options / __local_stdio_scanf_options (return &bss_zero_u64) */
    const char *opt_syms[2] = { "__local_stdio_printf_options", "__local_stdio_scanf_options" };
    for (int k = 0; k < 2; k++) {
        uint32_t ogi = pe_gsym_find(lk, opt_syms[k]);
        if (ogi != UINT32_MAX && !lk->gsyms[ogi].is_defined) {
            lk->bss_size = pe_align(lk->bss_size, 8u);
            uint32_t bgi = pe_gsym_intern(lk, k == 0 ? "__zeus_pe_printf_opts" : "__zeus_pe_scanf_opts");
            if (bgi == UINT32_MAX || !pe_register_def(lk, bgi, PSEC_BSS, lk->bss_size, false)) {
                return false;
            }
            lk->bss_size += 8u;
            size_t doff = 0u;
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, ogi, PSEC_TEXT, b->len, false) ||
                !x64_lea_rip(b, X64_RAX, 0, &doff) ||
                !synth_add_fixup(sc, doff, bgi, PE_REL_AMD64_REL32) ||
                !x64_ret(b)) {
                return false;
            }
        }
    }

    /* 1b. MinGW/Win32 compatibility shims: __mingw_* stdio/strtod, _setjmpex, POSIX aliases,
     * .rdata FP constants (_HUGE/__QNANF/__INFL/__INFF + __imp_*), _Interlocked* intrinsics. */
    for (size_t k = 0u; k < sizeof(k_pe_symbol_aliases) / sizeof(k_pe_symbol_aliases[0]); k++) {
        uint32_t gi = pe_gsym_find(lk, k_pe_symbol_aliases[k][0]);
        if (gi == UINT32_MAX) {
            char imp_nm[96];
            (void)snprintf(imp_nm, sizeof(imp_nm), "__imp_%s", k_pe_symbol_aliases[k][0]);
            if (pe_gsym_find(lk, imp_nm) != UINT32_MAX) {
                gi = pe_gsym_intern(lk, k_pe_symbol_aliases[k][0]);
            }
        }
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) ||
                !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !synth_jmp_x64(sc, k_pe_symbol_aliases[k][1])) {
                return false;
            }
        }
    }
    if (!synth_pe_fp_consts(sc)) { return false; }
    /* Synthesize Win32/COM _Interlocked* compiler intrinsics (x86_64) */
    {
        static const uint8_t inc32_code[] = {
            0xb8u, 0x01u, 0x00u, 0x00u, 0x00u, /* mov eax, 1 */
            0xf0u, 0x0fu, 0xc1u, 0x01u,        /* lock xadd dword ptr [rcx], eax */
            0xffu, 0xc0u,                      /* inc eax */
            0xc3u                              /* ret */
        };
        static const uint8_t dec32_code[] = {
            0xb8u, 0xffu, 0xffu, 0xffu, 0xffu, /* mov eax, -1 */
            0xf0u, 0x0fu, 0xc1u, 0x01u,        /* lock xadd dword ptr [rcx], eax */
            0xffu, 0xc8u,                      /* dec eax */
            0xc3u                              /* ret */
        };
        static const uint8_t xchg32_code[] = {
            0x89u, 0xd0u,                      /* mov eax, edx */
            0x87u, 0x01u,                      /* xchg dword ptr [rcx], eax */
            0xc3u                              /* ret */
        };
        static const uint8_t xadd32_code[] = {
            0x89u, 0xd0u,                      /* mov eax, edx */
            0xf0u, 0x0fu, 0xc1u, 0x01u,        /* lock xadd dword ptr [rcx], eax */
            0xc3u                              /* ret */
        };
        static const uint8_t cas32_code[] = {
            0x44u, 0x89u, 0xc0u,               /* mov eax, r8d */
            0xf0u, 0x0fu, 0xb1u, 0x11u,        /* lock cmpxchg dword ptr [rcx], edx */
            0xc3u                              /* ret */
        };
        static const uint8_t inc64_code[] = {
            0x48u, 0xc7u, 0xc0u, 0x01u, 0x00u, 0x00u, 0x00u, /* mov rax, 1 */
            0xf0u, 0x48u, 0x0fu, 0xc1u, 0x01u,               /* lock xadd qword ptr [rcx], rax */
            0x48u, 0xffu, 0xc0u,                             /* inc rax */
            0xc3u
        };
        static const uint8_t dec64_code[] = {
            0x48u, 0xc7u, 0xc0u, 0xffu, 0xffu, 0xffu, 0xffu, /* mov rax, -1 */
            0xf0u, 0x48u, 0x0fu, 0xc1u, 0x01u,               /* lock xadd qword ptr [rcx], rax */
            0x48u, 0xffu, 0xc8u,                             /* dec rax */
            0xc3u
        };
        static const uint8_t xchg64_code[] = {
            0x48u, 0x89u, 0xd0u,               /* mov rax, rdx */
            0x48u, 0x87u, 0x01u,               /* xchg qword ptr [rcx], rax */
            0xc3u
        };
        static const uint8_t xadd64_code[] = {
            0x48u, 0x89u, 0xd0u,               /* mov rax, rdx */
            0xf0u, 0x48u, 0x0fu, 0xc1u, 0x01u, /* lock xadd qword ptr [rcx], rax */
            0xc3u
        };
        static const uint8_t cas64_code[] = {
            0x4cu, 0x89u, 0xc0u,               /* mov rax, r8 */
            0xf0u, 0x48u, 0x0fu, 0xb1u, 0x11u, /* lock cmpxchg qword ptr [rcx], rdx */
            0xc3u
        };
        const struct { const char *name; const uint8_t *code; size_t len; } k_x64_il[] = {
            { "_InterlockedIncrement",             inc32_code,  sizeof(inc32_code)  },
            { "InterlockedIncrement",              inc32_code,  sizeof(inc32_code)  },
            { "_InterlockedDecrement",             dec32_code,  sizeof(dec32_code)  },
            { "InterlockedDecrement",              dec32_code,  sizeof(dec32_code)  },
            { "_InterlockedExchange",              xchg32_code, sizeof(xchg32_code) },
            { "InterlockedExchange",               xchg32_code, sizeof(xchg32_code) },
            { "_InterlockedExchangeAdd",           xadd32_code, sizeof(xadd32_code) },
            { "InterlockedExchangeAdd",            xadd32_code, sizeof(xadd32_code) },
            { "_InterlockedCompareExchange",       cas32_code,  sizeof(cas32_code)  },
            { "InterlockedCompareExchange",        cas32_code,  sizeof(cas32_code)  },
            { "_InterlockedIncrement64",           inc64_code,  sizeof(inc64_code)  },
            { "InterlockedIncrement64",            inc64_code,  sizeof(inc64_code)  },
            { "_InterlockedDecrement64",           dec64_code,  sizeof(dec64_code)  },
            { "InterlockedDecrement64",            dec64_code,  sizeof(dec64_code)  },
            { "_InterlockedExchange64",            xchg64_code, sizeof(xchg64_code) },
            { "InterlockedExchange64",             xchg64_code, sizeof(xchg64_code) },
            { "_InterlockedExchangePointer",       xchg64_code, sizeof(xchg64_code) },
            { "InterlockedExchangePointer",        xchg64_code, sizeof(xchg64_code) },
            { "_InterlockedExchangeAdd64",         xadd64_code, sizeof(xadd64_code) },
            { "InterlockedExchangeAdd64",          xadd64_code, sizeof(xadd64_code) },
            { "_InterlockedCompareExchange64",     cas64_code,  sizeof(cas64_code)  },
            { "InterlockedCompareExchange64",      cas64_code,  sizeof(cas64_code)  },
            { "_InterlockedCompareExchangePointer",cas64_code,  sizeof(cas64_code)  },
            { "InterlockedCompareExchangePointer", cas64_code,  sizeof(cas64_code)  }
        };
        for (size_t k = 0u; k < sizeof(k_x64_il) / sizeof(k_x64_il[0]); k++) {
            uint32_t gi = pe_gsym_find(lk, k_x64_il[k].name);
            if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                if (!zeus_buf_align_zero(b, 16u) ||
                    !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                    !zeus_buf_push_bytes(b, k_x64_il[k].code, k_x64_il[k].len)) {
                    return false;
                }
            }
        }
    }

    /* 2. x86_64 Win64 UCRT stdio wrappers (ucrtbase.dll exports __stdio_common_v*, not printf!) */
    {
        uint32_t gi = pe_gsym_find(lk, "printf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_RCX, X64_RSP, 8) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_RSP, 16) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 24) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_ri32(b, X64_RCX, 1u) ||
                !synth_call_x64(sc, "__acrt_iob_func") ||
                !x64_mov_rr(b, true, X64_RDX, X64_RAX) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_load_mem(b, 8u, false, X64_R8, X64_RSP, 0x40) ||
                !x64_mov_ri32(b, X64_R9, 0u) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x48) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vfprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "fprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_RSP, 16) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 24) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_load_mem(b, 8u, false, X64_R8, X64_RSP, 0x48) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_mov_ri32(b, X64_R9, 0u) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x50) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vfprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "vprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_RCX, X64_RSP, 8) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_RSP, 16) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_ri32(b, X64_RCX, 1u) ||
                !synth_call_x64(sc, "__acrt_iob_func") ||
                !x64_mov_rr(b, true, X64_RDX, X64_RAX) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_load_mem(b, 8u, false, X64_R8, X64_RSP, 0x40) ||
                !x64_mov_ri32(b, X64_R9, 0u) ||
                !x64_load_mem(b, 8u, false, X64_RAX, X64_RSP, 0x48) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vfprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "vfprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 0x20) ||
                !x64_mov_rr(b, true, X64_R8, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_mov_ri32(b, X64_R9, 0u) ||
                !synth_call_x64(sc, "__stdio_common_vfprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "snprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_rr(b, true, X64_R9, X64_R8) ||
                !x64_mov_rr(b, true, X64_R8, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri32(b, X64_RCX, 2u) ||
                !x64_mov_ri32(b, X64_RAX, 0u) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x58) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x28) ||
                !synth_call_x64(sc, "__stdio_common_vsprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "vsnprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 0x28) ||
                !x64_mov_rr(b, true, X64_R9, X64_R8) ||
                !x64_mov_rr(b, true, X64_R8, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri32(b, X64_RCX, 2u) ||
                !x64_mov_ri32(b, X64_RAX, 0u) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vsprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        {
            static const char *const k_sw[] = { "swprintf", "_snwprintf" };
            for (size_t k = 0u; k < 2u; k++) {
                gi = pe_gsym_find(lk, k_sw[k]);
                if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                    if (!zeus_buf_align_zero(b, 16u) ||
                        !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                        !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                        !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                        !x64_mov_rr(b, true, X64_R9, X64_R8) ||
                        !x64_mov_rr(b, true, X64_R8, X64_RDX) ||
                        !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                        !x64_mov_ri32(b, X64_RCX, 2u) ||
                        !x64_mov_ri32(b, X64_RAX, 0u) ||
                        !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                        !x64_lea_mem(b, X64_RAX, X64_RSP, 0x58) ||
                        !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x28) ||
                        !synth_call_x64(sc, "__stdio_common_vswprintf") ||
                        !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                        !x64_ret(b)) {
                        return false;
                    }
                }
            }
            static const char *const k_vsw[] = { "vswprintf", "_vsnwprintf" };
            for (size_t k = 0u; k < 2u; k++) {
                gi = pe_gsym_find(lk, k_vsw[k]);
                if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
                    if (!zeus_buf_align_zero(b, 16u) ||
                        !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                        !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                        !x64_store_mem(b, 8u, X64_R9, X64_RSP, 0x28) ||
                        !x64_mov_rr(b, true, X64_R9, X64_R8) ||
                        !x64_mov_rr(b, true, X64_R8, X64_RDX) ||
                        !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                        !x64_mov_ri32(b, X64_RCX, 2u) ||
                        !x64_mov_ri32(b, X64_RAX, 0u) ||
                        !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                        !synth_call_x64(sc, "__stdio_common_vswprintf") ||
                        !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                        !x64_ret(b)) {
                        return false;
                    }
                }
            }
        }
        gi = pe_gsym_find(lk, "sprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 24) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_rr(b, true, X64_R9, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri64(b, X64_R8, UINT64_MAX) ||
                !x64_mov_ri32(b, X64_RCX, 1u) ||
                !x64_mov_ri32(b, X64_RAX, 0u) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x50) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x28) ||
                !synth_call_x64(sc, "__stdio_common_vsprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "vsprintf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 0x28) ||
                !x64_mov_rr(b, true, X64_R9, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri64(b, X64_R8, UINT64_MAX) ||
                !x64_mov_ri32(b, X64_RCX, 1u) ||
                !x64_mov_ri32(b, X64_RAX, 0u) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vsprintf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "vsscanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 0x28) ||
                !x64_mov_rr(b, true, X64_R9, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri64(b, X64_R8, UINT64_MAX) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_mov_ri32(b, X64_RAX, 0u) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vsscanf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "sscanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 24) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_rr(b, true, X64_R9, X64_RDX) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_mov_ri64(b, X64_R8, UINT64_MAX) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_mov_ri32(b, X64_RAX, 0u) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x50) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x28) ||
                !synth_call_x64(sc, "__stdio_common_vsscanf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "fscanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_RSP, 16) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 24) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_rr(b, true, X64_RDX, X64_RCX) ||
                !x64_load_mem(b, 8u, false, X64_R8, X64_RSP, 0x48) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_mov_ri32(b, X64_R9, 0u) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x50) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vfscanf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
        gi = pe_gsym_find(lk, "scanf");
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined) {
            if (!zeus_buf_align_zero(b, 16u) || !pe_register_def(lk, gi, PSEC_TEXT, b->len, false) ||
                !x64_store_mem(b, 8u, X64_RCX, X64_RSP, 8) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_RSP, 16) ||
                !x64_store_mem(b, 8u, X64_R8, X64_RSP, 24) ||
                !x64_store_mem(b, 8u, X64_R9, X64_RSP, 32) ||
                !x64_sub_ri32(b, true, X64_RSP, 0x38) ||
                !x64_mov_ri32(b, X64_RCX, 0u) || /* stdin = 0 */
                !synth_call_x64(sc, "__acrt_iob_func") ||
                !x64_mov_rr(b, true, X64_RDX, X64_RAX) ||
                !x64_mov_ri32(b, X64_RCX, 0u) ||
                !x64_load_mem(b, 8u, false, X64_R8, X64_RSP, 0x40) ||
                !x64_mov_ri32(b, X64_R9, 0u) ||
                !x64_lea_mem(b, X64_RAX, X64_RSP, 0x48) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0x20) ||
                !synth_call_x64(sc, "__stdio_common_vfscanf") ||
                !x64_add_ri32(b, true, X64_RSP, 0x38) ||
                !x64_ret(b)) {
                return false;
            }
        }
    }

    if (lk->is_dll) { return true; }
    if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
    *out_start_off = lk->text.len;
    /* Minimal x86_64 Windows CRT startup (32B shadow space + 16B stack alignment):
     * sub rsp, 0x28; mov ecx, 1; call _configure_narrow_argv; call _initialize_narrow_environment;
     * call __p___argc; mov eax, [rax]; mov [rsp+0x20], eax; call __p___argv; mov rdx, [rax];
     * mov ecx, [rsp+0x20]; call main; mov ecx, eax; call exit; int3 */
    static const uint8_t p1[] = { 0x48u, 0x83u, 0xecu, 0x28u, 0xb9u, 1u, 0u, 0u, 0u, 0xe8u, 0,0,0,0 };
    uint32_t gi_cfg = pe_gsym_intern(lk, "_configure_narrow_argv");
    uint32_t gi_env = pe_gsym_intern(lk, "_initialize_narrow_environment");
    uint32_t gi_ac  = pe_gsym_intern(lk, "__p___argc");
    uint32_t gi_av  = pe_gsym_intern(lk, "__p___argv");
    uint32_t gi_ex  = pe_gsym_intern(lk, "exit");
    if (gi_cfg == UINT32_MAX || gi_env == UINT32_MAX || gi_ac == UINT32_MAX ||
        gi_av == UINT32_MAX || gi_ex == UINT32_MAX) { return false; }

    uint64_t base = lk->text.len;
    if (!zeus_buf_push_bytes(&lk->text, p1, sizeof(p1)) ||
        !synth_add_fixup(sc, base + 10u, gi_cfg, PE_REL_AMD64_REL32)) { return false; }
    static const uint8_t p2[] = { 0xe8u, 0,0,0,0 };
    if (!synth_add_fixup(sc, lk->text.len + 1u, gi_env, PE_REL_AMD64_REL32) ||
        !zeus_buf_push_bytes(&lk->text, p2, sizeof(p2))) { return false; }
    for (uint32_t ci = 0u; ci < lk->ctor_count; ci++) {
        PeReloc cr;
        memset(&cr, 0, sizeof(cr));
        cr.sec = PSEC_TEXT;
        cr.off = lk->text.len + 1u;
        cr.obj_idx = lk->ctors[ci].obj_idx;
        cr.sym_idx = lk->ctors[ci].sym_idx;
        cr.rtype = PE_REL_AMD64_REL32;
        if (!pe_add_reloc(lk, &cr) || !zeus_buf_push_bytes(&lk->text, p2, sizeof(p2))) {
            return false;
        }
    }
    if (!synth_add_fixup(sc, lk->text.len + 1u, gi_ac, PE_REL_AMD64_REL32) ||
        !zeus_buf_push_bytes(&lk->text, p2, sizeof(p2))) { return false; }
    static const uint8_t p3[] = { 0x8bu, 0x00u, 0x89u, 0x44u, 0x24u, 0x20u, 0xe8u, 0,0,0,0 };
    if (!synth_add_fixup(sc, lk->text.len + 7u, gi_av, PE_REL_AMD64_REL32) ||
        !zeus_buf_push_bytes(&lk->text, p3, sizeof(p3))) { return false; }
    static const uint8_t p4[] = { 0x48u, 0x8bu, 0x10u, 0x8bu, 0x4cu, 0x24u, 0x20u, 0xe8u, 0,0,0,0 };
    if (!synth_add_fixup(sc, lk->text.len + 8u, main_gi, PE_REL_AMD64_REL32) ||
        !zeus_buf_push_bytes(&lk->text, p4, sizeof(p4))) { return false; }
    static const uint8_t p5[] = { 0x89u, 0xc1u, 0xe8u, 0,0,0,0, 0xccu };
    if (!synth_add_fixup(sc, lk->text.len + 3u, gi_ex, PE_REL_AMD64_REL32) ||
        !zeus_buf_push_bytes(&lk->text, p5, sizeof(p5))) { return false; }
    return true;
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t va = *(const uint32_t *)a;
    uint32_t vb = *(const uint32_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static int cmp_pdata_entry(const void *a, const void *b) {
    uint32_t va = pe_rd32((const uint8_t *)a);
    uint32_t vb = pe_rd32((const uint8_t *)b);
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

/* =========================================================================
 * Main Native PE32+/COFF Linker
 * ========================================================================= */

typedef struct PeExportEnt {
    const char *name;
    PeSec sec;
    uint64_t off;
} PeExportEnt;

static int cmp_pe_export(const void *a, const void *b) {
    const PeExportEnt *ea = (const PeExportEnt *)a;
    const PeExportEnt *eb = (const PeExportEnt *)b;
    return strcmp(ea->name, eb->name);
}

static bool pe_is_internal_export(const char *name) {
    return strcmp(name, "DllMain") == 0 ||
           strcmp(name, "_DllMainCRTStartup") == 0 ||
           strcmp(name, "_tls_index") == 0 ||
           strcmp(name, "_tls_used") == 0 ||
           strcmp(name, "__chkstk") == 0 ||
           strcmp(name, "__chkstk_ms") == 0 ||
           strcmp(name, "___chkstk_ms") == 0 ||
           strncmp(name, "__local_stdio_", 14u) == 0 ||
           strncmp(name, "__zeus_", 7u) == 0;
}

static bool pe_push_ar_hdr(ZeusBuf *b, const char *name, size_t sz) {
    if ((uint64_t)sz > 9999999999ULL) { return false; }
    char hdr[96];
    int n = snprintf(hdr, sizeof(hdr), "%-16.16s%-12u%-6u%-6u%-8o%-10u`\n",
                     name, 0u, 0u, 0u, 0100644u, (unsigned)sz);
    if (n != 60) { return false; }
    return zeus_buf_push_bytes(b, hdr, 60u);
}

static bool pe_push_be32(ZeusBuf *b, uint32_t v) {
    uint8_t bytes[4];
    bytes[0] = (uint8_t)((v >> 24) & 0xffu);
    bytes[1] = (uint8_t)((v >> 16) & 0xffu);
    bytes[2] = (uint8_t)((v >> 8) & 0xffu);
    bytes[3] = (uint8_t)(v & 0xffu);
    return zeus_buf_push_bytes(b, bytes, 4u);
}

static bool pe_write_implib(const char *lib_path, const char *dll_basename, bool is_x86_64,
                            const PeExportEnt *exps, uint32_t exp_count) {
    ZeusBuf ar, sym_names;
    zeus_buf_init(&ar);
    zeus_buf_init(&sym_names);
    uint32_t *mem_offs = (uint32_t *)calloc(exp_count, sizeof(uint32_t));
    if (mem_offs == NULL) { zeus_buf_free(&ar); zeus_buf_free(&sym_names); return false; }

    bool ok = true;
    for (uint32_t i = 0u; i < exp_count && ok; i++) {
        ok = zeus_buf_push_bytes(&sym_names, exps[i].name, strlen(exps[i].name) + 1u) &&
             zeus_buf_push_bytes(&sym_names, "__imp_", 6u) &&
             zeus_buf_push_bytes(&sym_names, exps[i].name, strlen(exps[i].name) + 1u);
    }
    uint32_t total_syms = exp_count * 2u;
    size_t symtab_sz = 4u + (size_t)total_syms * 4u + sym_names.len;
    size_t cur_off = 8u + 60u + symtab_sz + (symtab_sz & 1u);
    size_t dll_len = strlen(dll_basename);

    for (uint32_t i = 0u; i < exp_count; i++) {
        mem_offs[i] = (uint32_t)cur_off;
        size_t msz = 20u + strlen(exps[i].name) + 1u + dll_len + 1u;
        cur_off += 60u + msz + (msz & 1u);
    }

    ok = ok && zeus_buf_push_bytes(&ar, "!<arch>\n", 8u) &&
         pe_push_ar_hdr(&ar, "/", symtab_sz) &&
         pe_push_be32(&ar, total_syms);
    for (uint32_t i = 0u; i < exp_count && ok; i++) {
        ok = pe_push_be32(&ar, mem_offs[i]) && pe_push_be32(&ar, mem_offs[i]);
    }
    ok = ok && zeus_buf_push_bytes(&ar, sym_names.data, sym_names.len);
    if (ok && (symtab_sz & 1u) != 0u) { ok = zeus_buf_push_u8(&ar, (uint8_t)'\n'); }

    uint16_t machine = is_x86_64 ? PE_MACHINE_AMD64 : PE_MACHINE_ARM64;
    for (uint32_t i = 0u; i < exp_count && ok; i++) {
        size_t slen = strlen(exps[i].name);
        uint32_t data_sz = (uint32_t)(slen + 1u + dll_len + 1u);
        size_t msz = 20u + (size_t)data_sz;
        uint16_t itype = (uint16_t)(((exps[i].sec == PSEC_TEXT) ? 0u : 1u) | (1u << 2));
        char mname[24];
        (void)snprintf(mname, sizeof(mname), "imp_%u.obj/", i);
        ok = pe_push_ar_hdr(&ar, mname, msz) &&
             zeus_buf_push_le16(&ar, 0u) &&          /* Sig1 = IMAGE_FILE_MACHINE_UNKNOWN */
             zeus_buf_push_le16(&ar, 0xffffu) &&     /* Sig2 = IMPORT_OBJECT_HDR_SIG2 */
             zeus_buf_push_le16(&ar, 0u) &&          /* Version */
             zeus_buf_push_le16(&ar, machine) &&
             zeus_buf_push_le32(&ar, 0u) &&          /* TimeDateStamp */
             zeus_buf_push_le32(&ar, data_sz) &&
             zeus_buf_push_le16(&ar, (uint16_t)i) && /* Hint */
             zeus_buf_push_le16(&ar, itype) &&
             zeus_buf_push_bytes(&ar, exps[i].name, slen + 1u) &&
             zeus_buf_push_bytes(&ar, dll_basename, dll_len + 1u);
        if (ok && (msz & 1u) != 0u) { ok = zeus_buf_push_u8(&ar, (uint8_t)'\n'); }
    }

    if (ok) {
        (void)remove(lib_path);
        FILE *fp = fopen(lib_path, "wb");
        if (fp == NULL) {
            ok = false;
        } else {
            ok = (fwrite(ar.data, 1u, ar.len, fp) == ar.len);
            if (fclose(fp) != 0) { ok = false; }
        }
    }
    free(mem_offs);
    zeus_buf_free(&sym_names);
    zeus_buf_free(&ar);
    return ok;
}

bool zeus_link_pe(const ZeusPeLinkOptions *opts, ZeusDiagList *diags) {
    ZEUS_ASSERT(opts != NULL && opts->out_path != NULL && diags != NULL);

    ZeusLtoResult lto_res;
    memset(&lto_res, 0, sizeof(lto_res));
    ZeusPeLinkOptions eff_opts = *opts;
    const ZeusTarget *lto_tgt = zeus_target_get(opts->is_x86_64 ? ZEUS_TARGET_X86_64_WINDOWS
                                                              : ZEUS_TARGET_ARM64_WINDOWS);
    if (!zeus_lto_process_inputs(lto_tgt, opts->is_dll, ZEUS_OPT_O2,
                                opts->input_paths, opts->input_path_count,
                                opts->in_mem_objs, opts->in_mem_obj_count,
                                &lto_res, diags)) {
        zeus_lto_result_free(&lto_res);
        return false;
    }
    if (lto_res.used_lto) {
        eff_opts.input_paths = lto_res.native_paths;
        eff_opts.input_path_count = lto_res.native_path_count;
        eff_opts.in_mem_objs = lto_res.native_objs;
        eff_opts.in_mem_obj_count = lto_res.native_obj_count;
        opts = &eff_opts;
    }

    PeLinker lk;
    pe_init(&lk, diags, opts->is_x86_64, opts->is_dll);
    lk.extra_dlls = opts->extra_dlls;
    lk.extra_dll_count = opts->extra_dll_count;
    lk.lib_paths = opts->lib_paths;
    lk.lib_path_count = opts->lib_path_count;
    const uint64_t image_base = opts->is_dll ? PE_IMAGE_BASE_DLL : PE_IMAGE_BASE_EXE;
    const uint64_t thunk_sz = opts->is_x86_64 ? 6u : 12u;

    SynthCtx synth;
    memset(&synth, 0, sizeof(synth));
    synth.lk = &lk;

    bool ok = false;
    ZeusBuf out, thunks_buf, idata_buf, edata_buf, reloc_buf;
    ZeusBuf dw_line_buf, dw_info_buf, dw_abbrev_buf, dbg_strtab;
    zeus_buf_init(&out);
    zeus_buf_init(&thunks_buf);
    zeus_buf_init(&idata_buf);
    zeus_buf_init(&edata_buf);
    zeus_buf_init(&reloc_buf);
    zeus_buf_init(&dw_line_buf);
    zeus_buf_init(&dw_info_buf);
    zeus_buf_init(&dw_abbrev_buf);
    zeus_buf_init(&dbg_strtab);
    PeExportEnt *exps = NULL;
    uint32_t exp_count = 0u;

    /* 1. Ingest all in-memory objects and on-disk .o/.obj/.a/.lib/.dll files */
    for (size_t i = 0u; i < opts->in_mem_obj_count; i++) {
        if (!pe_ingest_in_mem(&lk, opts->in_mem_objs[i])) { goto cleanup; }
    }
    bool do_obj_gc = opts->gc_sections && !opts->is_dll && (opts->input_path_count > 1u);
    for (size_t i = 0u; i < opts->input_path_count; i++) {
        size_t flen = 0u;
        uint8_t *fbytes = pe_read_file(opts->input_paths[i], &flen);
        if (fbytes == NULL) {
            pe_err_sym(diags, "pe_link: failed to read input file", opts->input_paths[i]);
            goto cleanup;
        }
        bool res = false;
        if (flen >= 8u && (memcmp(fbytes, "!<arch>\n", 8u) == 0 ||
                           memcmp(fbytes, "!<thin>\n", 8u) == 0)) {
            res = pe_enqueue_archive(&lk, fbytes, flen, opts->input_paths[i],
                                     memcmp(fbytes, "!<thin>\n", 8u) == 0);
        } else if (flen >= 0x40u && fbytes[0] == 'M' && fbytes[1] == 'Z') {
            res = pe_scan_dll_exports_bytes(&lk, fbytes, flen, pe_path_basename(opts->input_paths[i]));
        } else if (do_obj_gc &&
                   !pe_coff_defines_sym(fbytes, flen, "main", NULL) &&
                   !pe_coff_has_ctors(fbytes, flen)) {
            res = pe_enqueue_member(&lk, fbytes, flen);
        } else {
            res = pe_ingest_coff_bytes(&lk, fbytes, flen, opts->input_paths[i]);
        }
        free(fbytes);
        if (!res) { goto cleanup; }
    }
    if (lk.ar_count > 0u && !pe_resolve_archives(&lk)) { goto cleanup; }

    /* Finalize tentative/common symbols into .bss */
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        PeGlobalSym *gs = &lk.gsyms[i];
        if (!gs->is_defined && gs->is_common) {
            lk.bss_size = pe_align(lk.bss_size, 16u);
            gs->is_defined = true;
            gs->sec = PSEC_BSS;
            gs->off = lk.bss_size;
            lk.bss_size += gs->common_size;
        }
    }

    /* Reject unresolved Safe C cross-TU contract symbols (never auto-import from DLLs!) */
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        const PeGlobalSym *gs = &lk.gsyms[i];
        if (!gs->is_defined && gs->name != NULL &&
            strncmp(gs->name, "__safec_sig_", 12u) == 0) {
            pe_err_sym(diags,
                       "pe_link: Safe C cross-TU contract mismatch (undefined contract symbol)",
                       gs->name);
            goto cleanup;
        }
    }

    /* Synthesize _tls_index and reserve 40-byte IMAGE_TLS_DIRECTORY64 in .data when TLS is used */
    bool has_tls = (lk.tls_data.len > 0u);
    uint64_t tls_idx_data_off = 0u;
    uint64_t tls_dir_data_off = 0u;
    {
        uint32_t tidx_gi = pe_gsym_find(&lk, "_tls_index");
        if (has_tls || (tidx_gi != UINT32_MAX && !lk.gsyms[tidx_gi].is_defined)) {
            if (tidx_gi == UINT32_MAX || !lk.gsyms[tidx_gi].is_defined) {
                if (!zeus_buf_align_zero(&lk.data, 4u)) { goto cleanup; }
                tls_idx_data_off = lk.data.len;
                if (!zeus_buf_push_le32(&lk.data, 0u)) { goto cleanup; }
                tidx_gi = pe_gsym_intern(&lk, "_tls_index");
                if (tidx_gi == UINT32_MAX ||
                    !pe_register_def(&lk, tidx_gi, PSEC_DATA, tls_idx_data_off, false)) {
                    goto cleanup;
                }
            } else {
                tls_idx_data_off = lk.gsyms[tidx_gi].off;
            }
            if (has_tls) {
                if (!zeus_buf_align_zero(&lk.data, 8u)) { goto cleanup; }
                tls_dir_data_off = lk.data.len;
                if (!zeus_buf_push_zero(&lk.data, 40u)) { goto cleanup; }
            }
        }
    }

    uint32_t main_gi = UINT32_MAX;
    uint64_t start_text_off = 0u;
    bool has_dll_entry = false;
    if (!opts->is_dll) {
        main_gi = pe_gsym_find(&lk, "main");
        if (main_gi == UINT32_MAX || !lk.gsyms[main_gi].is_defined ||
            lk.gsyms[main_gi].sec != PSEC_TEXT) {
            pe_err(diags, "pe_link: undefined entry point 'main'");
            goto cleanup;
        }
    } else {
        uint32_t dm_gi = pe_gsym_find(&lk, "DllMain");
        if (dm_gi == UINT32_MAX) { dm_gi = pe_gsym_find(&lk, "_DllMainCRTStartup"); }
        if (dm_gi != UINT32_MAX && lk.gsyms[dm_gi].is_defined && lk.gsyms[dm_gi].sec == PSEC_TEXT) {
            start_text_off = lk.gsyms[dm_gi].off;
            has_dll_entry = true;
        } else {
            if (!zeus_buf_align_zero(&lk.text, 16u)) { goto cleanup; }
            start_text_off = lk.text.len;
            if (!opts->is_x86_64) {
                if (!synth_w32(&lk, arm64_movz(false, 0u, 1u, 0u)) || !synth_w32(&lk, arm64_ret())) {
                    goto cleanup;
                }
            } else {
                if (!x64_mov_ri32(&lk.text, X64_RAX, 1u) || !x64_ret(&lk.text)) {
                    goto cleanup;
                }
            }
            has_dll_entry = true;
        }
    }

    /* 2. Synthesize Windows ARM64/x86_64 startup, __chkstk, and UCRT stdio helpers */
    if (!opts->is_x86_64) {
        if (!synthesize_arm64_helpers(&synth, main_gi, &start_text_off)) { goto cleanup; }
    } else {
        if (!synthesize_x64_helpers(&synth, main_gi, &start_text_off)) { goto cleanup; }
    }

    /* 3. Resolve undefined external symbols into DLL imports & jump thunks */
    for (uint32_t i = 0u; i < lk.reloc_count; i++) {
        const PeReloc *r = &lk.relocs[i];
        const PeObj *lo = &lk.objs[r->obj_idx];
        if (r->sym_idx >= lo->sym_count) {
            pe_err(diags, "pe_link: relocation symbol index out of range");
            goto cleanup;
        }
        const PeObjSym *ls = &lo->syms[r->sym_idx];
        if (!ls->is_ext) { continue; }
        uint32_t gi = ls->gsym_idx;
        if (gi >= lk.gsym_count) {
            pe_err(diags, "pe_link: relocation external symbol index out of range");
            goto cleanup;
        }
        PeGlobalSym *gs = &lk.gsyms[gi];
        if (gs->is_defined) { continue; }

        if (strncmp(gs->name, "__imp_", 6u) == 0) {
            uint32_t tgi = pe_gsym_intern(&lk, gs->name + 6u);
            if (tgi == UINT32_MAX) { goto cleanup; }
            gs = &lk.gsyms[gi]; /* re-fetch after possible realloc */
            if (lk.gsyms[tgi].is_defined) {
                /* Target is locally defined or synthesized: allocate an 8-byte pointer slot
                 * in .data with a DIR64 base relocation pointing to image_base + sym_rva. */
                if (!zeus_buf_align_zero(&lk.data, 8u)) { goto cleanup; }
                uint64_t doff = lk.data.len;
                if (!pe_register_def(&lk, gi, PSEC_DATA, doff, false) ||
                    !zeus_buf_push_le64(&lk.data, 0u) ||
                    !synth_add_data_ptr(&synth, doff, tgi)) {
                    goto cleanup;
                }
                lk.gsyms[gi].is_hidden = true;
            } else {
                gs->is_imp_ptr = true;
                gs->imp_target_gi = tgi;
                if (pe_ensure_import(&lk, tgi) == UINT32_MAX) {
                    goto cleanup;
                }
            }
        } else {
            if (pe_ensure_thunk(&lk, gi) == UINT32_MAX) { goto cleanup; }
        }
    }
    for (uint32_t i = 0u; i < synth.cnt; i++) {
        uint32_t gi = synth.fixups[i].gsym_idx;
        if (!lk.gsyms[gi].is_defined && pe_ensure_thunk(&lk, gi) == UINT32_MAX) {
            goto cleanup;
        }
    }
    /* Windows loader skips LdrpHandleTlsData on DLLs with an empty import table;
     * ensure any TLS-bearing DLL imports at least one kernel32.dll symbol. */
    if (opts->is_dll && has_tls && lk.dll_count == 0u) {
        uint32_t kgi = pe_gsym_intern(&lk, "GetCurrentProcessId");
        if (kgi == UINT32_MAX || pe_ensure_import(&lk, kgi) == UINT32_MAX) {
            goto cleanup;
        }
    }

    /* 4. Compute PE32+ RVA & File Layout */
    const ZeusObjImage *in_mem_unwind = (opts->in_mem_obj_count == 1u &&
                                        lk.pdata.len == 0u && opts->in_mem_objs[0]->func_count > 0u)
                                           ? opts->in_mem_objs[0] : NULL;
    uint32_t in_mem_xdata_off = 0u;
    if (in_mem_unwind != NULL) {
        if (!zeus_buf_align_zero(&lk.rdata, 4u)) { goto cleanup; }
        in_mem_xdata_off = (uint32_t)lk.rdata.len;
        ZeusBuf tmp_p, tmp_x;
        zeus_buf_init(&tmp_p);
        zeus_buf_init(&tmp_x);
        bool uok = zeus_win_build_unwind(in_mem_unwind, 0u, 0u, false, &tmp_p, &tmp_x, NULL);
        if (uok && tmp_p.len > 0u && tmp_x.len > 0u) {
            uok = zeus_buf_push_bytes(&lk.rdata, tmp_x.data, tmp_x.len) &&
                  zeus_buf_push_bytes(&lk.pdata, tmp_p.data, tmp_p.len);
        }
        zeus_buf_free(&tmp_p);
        zeus_buf_free(&tmp_x);
        if (!uok) { goto cleanup; }
    }
    /* Collect DLL exports before computing section count */
    if (opts->is_dll && lk.gsym_count > 0u) {
        exps = (PeExportEnt *)calloc(lk.gsym_count, sizeof(PeExportEnt));
        if (exps == NULL) { goto cleanup; }
        for (uint32_t i = 0u; i < lk.gsym_count; i++) {
            const PeGlobalSym *gs = &lk.gsyms[i];
            if (!gs->is_defined || gs->is_hidden || gs->name == NULL || pe_is_internal_export(gs->name)) { continue; }
            if (gs->sec == PSEC_TEXT || gs->sec == PSEC_RDATA ||
                gs->sec == PSEC_DATA || gs->sec == PSEC_BSS) {
                exps[exp_count].name = gs->name;
                exps[exp_count].sec = gs->sec;
                exps[exp_count].off = gs->off;
                exp_count++;
            }
        }
        if (exp_count > 1u) {
            qsort(exps, exp_count, sizeof(PeExportEnt), cmp_pe_export);
        }
    }
    bool has_edata = (opts->is_dll && exp_count > 0u);
    bool has_pdata = (lk.pdata.len > 0u);
    const ZeusObjImage *in_mem_dbg = (opts->in_mem_obj_count == 1u &&
                                     opts->in_mem_objs[0]->emit_debug_info &&
                                     opts->in_mem_objs[0]->text.len > 0u)
                                        ? opts->in_mem_objs[0] : NULL;
    bool has_dwarf = (in_mem_dbg != NULL);
    uint32_t n_pe_secs = 5u + (has_edata ? 1u : 0u) + (has_pdata ? 1u : 0u) +
                         (has_tls ? 1u : 0u) + (has_dwarf ? 3u : 0u);
    uint32_t headers_raw_sz = (uint32_t)pe_align(128u + 4u + 20u + 240u + (uint64_t)n_pe_secs * 40u,
                                                 PE_FILE_ALIGN);
    uint32_t cur_rva = PE_SEC_ALIGN; /* 0x1000 */
    uint32_t cur_file = headers_raw_sz;

    /* .text (+ import jump thunks at the end of .text) */
    uint32_t text_rva = cur_rva;
    uint32_t text_file = cur_file;
    uint64_t thunks_off_in_text = pe_align(lk.text.len, 16u);
    uint64_t text_vsz = thunks_off_in_text + (uint64_t)lk.thunk_count * thunk_sz;
    if (text_vsz == 0u) { text_vsz = 16u; }
    uint32_t text_raw = (uint32_t)pe_align(text_vsz, PE_FILE_ALIGN);
    cur_rva += (uint32_t)pe_align(text_vsz, PE_SEC_ALIGN);
    cur_file += text_raw;

    /* .rdata */
    uint32_t rdata_rva = cur_rva;
    uint32_t rdata_file = cur_file;
    uint64_t rdata_vsz = lk.rdata.len > 0u ? lk.rdata.len : 16u;
    uint32_t rdata_raw = (uint32_t)pe_align(rdata_vsz, PE_FILE_ALIGN);
    cur_rva += (uint32_t)pe_align(rdata_vsz, PE_SEC_ALIGN);
    cur_file += rdata_raw;

    /* .data (+ .bss zero-extended via VirtualSize > SizeOfRawData) */
    uint32_t data_rva = cur_rva;
    uint32_t data_file = cur_file;
    uint64_t bss_off_in_data = pe_align(lk.data.len, 64u);
    uint64_t data_vsz = bss_off_in_data + lk.bss_size;
    if (data_vsz == 0u) { data_vsz = 16u; }
    uint32_t data_raw = (uint32_t)pe_align(lk.data.len > 0u ? lk.data.len : 16u, PE_FILE_ALIGN);
    uint32_t bss_rva = data_rva + (uint32_t)bss_off_in_data;
    cur_rva += (uint32_t)pe_align(data_vsz, PE_SEC_ALIGN);
    cur_file += data_raw;

    /* 5. Build .idata (Import Directory Table + ILT + IAT + Hint/Names + DLL names) */
    uint32_t idata_rva = cur_rva;
    uint32_t idata_file = cur_file;
    uint32_t idt_sz = (lk.dll_count + 1u) * 20u;
    uint32_t iat_total_rva = 0u;
    uint32_t iat_total_sz = 0u;

    if (lk.dll_count > 0u) {
        /* Layout inside .idata:
         * [0..idt_sz) = IMAGE_IMPORT_DESCRIPTOR[dll_count + 1]
         * [iat_off..) = contiguous IAT arrays (FirstThunk, 8B each + 8B NULL terminator per DLL)
         * [ilt_off..) = ILT arrays (OriginalFirstThunk, 8B each + 8B NULL terminator per DLL)
         * [str_off..) = DLL names + IMAGE_IMPORT_BY_NAME (2B hint + C string + 2B align) */
        uint32_t id_cur = (uint32_t)pe_align(idt_sz, 8u);
        iat_total_rva = idata_rva + id_cur;
        for (uint32_t d = 0u; d < lk.dll_count; d++) {
            lk.dlls[d].iat_rva = idata_rva + id_cur;
            id_cur += (lk.dlls[d].count + 1u) * 8u;
        }
        iat_total_sz = (idata_rva + id_cur) - iat_total_rva;

        for (uint32_t d = 0u; d < lk.dll_count; d++) {
            lk.dlls[d].ilt_rva = idata_rva + id_cur;
            id_cur += (lk.dlls[d].count + 1u) * 8u;
        }

        if (!zeus_buf_push_zero(&idata_buf, id_cur)) { goto cleanup; }

        for (uint32_t d = 0u; d < lk.dll_count; d++) {
            PeDllImport *dll = &lk.dlls[d];
            dll->name_rva = idata_rva + (uint32_t)idata_buf.len;
            if (!zeus_buf_push_bytes(&idata_buf, dll->dll_name, strlen(dll->dll_name) + 1u)) {
                goto cleanup;
            }
            if (!zeus_buf_align_zero(&idata_buf, 2u)) { goto cleanup; }

            for (uint32_t s = 0u; s < dll->count; s++) {
                const PeGlobalSym *gs = &lk.gsyms[dll->gsyms[s]];
                uint32_t hn_rva = idata_rva + (uint32_t)idata_buf.len;
                if (!zeus_buf_push_le16(&idata_buf, 0u) || /* Hint = 0 */
                    !zeus_buf_push_bytes(&idata_buf, gs->import_name, strlen(gs->import_name) + 1u) ||
                    !zeus_buf_align_zero(&idata_buf, 2u)) {
                    goto cleanup;
                }
                uint64_t ilt_off = (dll->ilt_rva - idata_rva) + (uint64_t)s * 8u;
                uint64_t iat_off = (dll->iat_rva - idata_rva) + (uint64_t)s * 8u;
                zeus_write_le64(idata_buf.data + ilt_off, (uint64_t)hn_rva);
                zeus_write_le64(idata_buf.data + iat_off, (uint64_t)hn_rva);
            }

            uint8_t *desc = idata_buf.data + (size_t)d * 20u;
            zeus_write_le32(desc + 0, dll->ilt_rva);  /* OriginalFirstThunk */
            zeus_write_le32(desc + 4, 0u);            /* TimeDateStamp */
            zeus_write_le32(desc + 8, 0u);            /* ForwarderChain */
            zeus_write_le32(desc + 12, dll->name_rva);
            zeus_write_le32(desc + 16, dll->iat_rva); /* FirstThunk */
        }
    } else {
        if (!zeus_buf_push_zero(&idata_buf, 20u)) { goto cleanup; }
    }
    uint64_t idata_vsz = idata_buf.len;
    uint32_t idata_raw = (uint32_t)pe_align(idata_vsz, PE_FILE_ALIGN);
    cur_rva += (uint32_t)pe_align(idata_vsz, PE_SEC_ALIGN);
    cur_file += idata_raw;

    /* Optional .edata (DLL Export Directory, IMAGE_DIRECTORY_ENTRY_EXPORT) */
    uint32_t edata_rva = 0u, edata_file = 0u, edata_raw = 0u;
    uint64_t edata_vsz = 0u;
    const char *dll_basename = pe_path_basename(opts->out_path);
    if (has_edata) {
        edata_rva = cur_rva;
        edata_file = cur_file;
        uint32_t eat_off = 40u;
        uint32_t npt_off = eat_off + exp_count * 4u;
        uint32_t ord_off = npt_off + exp_count * 4u;
        uint32_t str_off = (uint32_t)pe_align(ord_off + exp_count * 2u, 4u);
        if (!zeus_buf_push_zero(&edata_buf, str_off)) { goto cleanup; }

        uint32_t dll_name_rva = edata_rva + (uint32_t)edata_buf.len;
        if (!zeus_buf_push_bytes(&edata_buf, dll_basename, strlen(dll_basename) + 1u)) {
            goto cleanup;
        }
        uint32_t exp_sec_rvas[5] = { 0u, text_rva, rdata_rva, data_rva, bss_rva };
        for (uint32_t i = 0u; i < exp_count; i++) {
            uint32_t sym_rva = exp_sec_rvas[exps[i].sec] + (uint32_t)exps[i].off;
            uint32_t nm_rva = edata_rva + (uint32_t)edata_buf.len;
            if (!zeus_buf_push_bytes(&edata_buf, exps[i].name, strlen(exps[i].name) + 1u)) {
                goto cleanup;
            }
            zeus_write_le32(edata_buf.data + eat_off + (size_t)i * 4u, sym_rva);
            zeus_write_le32(edata_buf.data + npt_off + (size_t)i * 4u, nm_rva);
            zeus_write_le16(edata_buf.data + ord_off + (size_t)i * 2u, (uint16_t)i);
        }
        zeus_write_le32(edata_buf.data + 0u,  0u);
        zeus_write_le32(edata_buf.data + 4u,  0u);
        zeus_write_le16(edata_buf.data + 8u,  0u);
        zeus_write_le16(edata_buf.data + 10u, 0u);
        zeus_write_le32(edata_buf.data + 12u, dll_name_rva);
        zeus_write_le32(edata_buf.data + 16u, 1u);
        zeus_write_le32(edata_buf.data + 20u, exp_count);
        zeus_write_le32(edata_buf.data + 24u, exp_count);
        zeus_write_le32(edata_buf.data + 28u, edata_rva + eat_off);
        zeus_write_le32(edata_buf.data + 32u, edata_rva + npt_off);
        zeus_write_le32(edata_buf.data + 36u, edata_rva + ord_off);

        edata_vsz = edata_buf.len;
        edata_raw = (uint32_t)pe_align(edata_vsz, PE_FILE_ALIGN);
        cur_rva += (uint32_t)pe_align(edata_vsz, PE_SEC_ALIGN);
        cur_file += edata_raw;
    }

    /* Optional .pdata (SEH Exception Table) */
    uint32_t pdata_rva = 0u, pdata_file = 0u, pdata_raw = 0u;
    uint64_t pdata_vsz = 0u;
    if (has_pdata) {
        if (in_mem_unwind != NULL) {
            lk.rdata.len = in_mem_xdata_off;
            lk.pdata.len = 0u;
            if (!zeus_win_build_unwind(in_mem_unwind, text_rva, rdata_rva,
                                      false, &lk.pdata, &lk.rdata, NULL)) {
                goto cleanup;
            }
        }
        pdata_rva = cur_rva;
        pdata_file = cur_file;
        pdata_vsz = lk.pdata.len;
        pdata_raw = (uint32_t)pe_align(pdata_vsz, PE_FILE_ALIGN);
        cur_rva += (uint32_t)pe_align(pdata_vsz, PE_SEC_ALIGN);
        cur_file += pdata_raw;
    }

    /* Optional .tls (Thread-Local Storage template) */
    uint32_t tls_rva = 0u, tls_file = 0u, tls_raw = 0u;
    uint64_t tls_vsz = 0u;
    uint32_t tls_dir_rva = 0u;
    if (has_tls) {
        tls_rva = cur_rva;
        tls_file = cur_file;
        tls_vsz = lk.tls_data.len;
        tls_raw = (uint32_t)pe_align(tls_vsz, PE_FILE_ALIGN);
        cur_rva += (uint32_t)pe_align(tls_vsz, PE_SEC_ALIGN);
        cur_file += tls_raw;

        /* Populate 40-byte IMAGE_TLS_DIRECTORY64 in .data & register 3 DIR64 base relocations */
        tls_dir_rva = data_rva + (uint32_t)tls_dir_data_off;
        uint32_t tidx_gi = pe_gsym_find(&lk, "_tls_index");
        uint32_t tidx_rva = data_rva + (uint32_t)tls_idx_data_off;
        if (tidx_gi != UINT32_MAX && lk.gsyms[tidx_gi].is_defined) {
            uint32_t tmp_rvas[6] = { 0u, text_rva, rdata_rva, data_rva, bss_rva, pdata_rva };
            if (lk.gsyms[tidx_gi].sec <= PSEC_PDATA) {
                tidx_rva = tmp_rvas[lk.gsyms[tidx_gi].sec] + (uint32_t)lk.gsyms[tidx_gi].off;
            }
        }
        uint8_t *td = lk.data.data + tls_dir_data_off;
        uint32_t tls_chars = 0x00500000u; /* IMAGE_SCN_ALIGN_16BYTES */
        if (lk.tls_align >= 64u) { tls_chars = 0x00700000u; }
        else if (lk.tls_align >= 32u) { tls_chars = 0x00600000u; }
        zeus_write_le64(td + 0u, image_base + (uint64_t)tls_rva);
        zeus_write_le64(td + 8u, image_base + (uint64_t)tls_rva + tls_vsz);
        zeus_write_le64(td + 16u, image_base + (uint64_t)tidx_rva);
        zeus_write_le64(td + 24u, 0u); /* AddressOfCallBacks */
        zeus_write_le32(td + 32u, 0u); /* SizeOfZeroFill */
        zeus_write_le32(td + 36u, tls_chars);
        if (!pe_add_base_reloc(&lk, tls_dir_rva + 0u) ||
            !pe_add_base_reloc(&lk, tls_dir_rva + 8u) ||
            !pe_add_base_reloc(&lk, tls_dir_rva + 16u)) {
            goto cleanup;
        }
    }

    uint32_t sec_rva[8] = { 0u, text_rva, rdata_rva, data_rva, bss_rva, pdata_rva, 0u, tls_rva };

    /* 6. Emit import jump thunks (ARM64: 12B ADRP+LDR+BR; x86_64: 6B JMP [RIP+disp32]) */
    for (uint32_t i = 0u; i < lk.thunk_count; i++) {
        const PeGlobalSym *gs = &lk.gsyms[lk.thunks[i]];
        uint64_t t_rva = (uint64_t)text_rva + thunks_off_in_text + (uint64_t)i * thunk_sz;
        uint64_t iat_entry_rva = (uint64_t)lk.dlls[gs->dll_idx].iat_rva + (uint64_t)gs->iat_slot * 8u;
        if (!opts->is_x86_64) {
            uint8_t code[12];
            zeus_write_le32(code + 0, 0x90000010u); /* ADRP x16, iat@PAGE */
            zeus_write_le32(code + 4, 0xf9400210u); /* LDR  x16, [x16, iat@LO12] */
            zeus_write_le32(code + 8, 0xd61f0200u); /* BR   x16 */
            pe_patch_arm64_adrp(code + 0, t_rva, iat_entry_rva);
            pe_patch_arm64_lo12(code + 4, iat_entry_rva, true);
            if (!zeus_buf_push_bytes(&thunks_buf, code, 12u)) { goto cleanup; }
        } else {
            uint8_t code[6];
            code[0] = 0xffu; code[1] = 0x25u;
            zeus_write_le32(code + 2, (uint32_t)(int32_t)((int64_t)iat_entry_rva - (int64_t)(t_rva + 6u)));
            if (!zeus_buf_push_bytes(&thunks_buf, code, 6u)) { goto cleanup; }
        }
    }

    /* 7. Patch synthesized helper fixups */
    for (uint32_t i = 0u; i < synth.cnt; i++) {
        const SynthFixup *sf = &synth.fixups[i];
        const PeGlobalSym *gs = &lk.gsyms[sf->gsym_idx];
        uint64_t tgt_rva = gs->is_defined
                               ? ((uint64_t)sec_rva[gs->sec] + gs->off)
                               : ((uint64_t)text_rva + thunks_off_in_text + (uint64_t)gs->thunk_idx * thunk_sz);
        if (sf->is_data) {
            uint64_t d_rva = (uint64_t)sec_rva[PSEC_DATA] + sf->text_off;
            zeus_write_le64(lk.data.data + sf->text_off, image_base + tgt_rva);
            if (!pe_add_base_reloc(&lk, (uint32_t)d_rva)) { goto cleanup; }
            continue;
        }
        uint64_t pc_rva = (uint64_t)text_rva + sf->text_off;
        uint8_t *slot = lk.text.data + sf->text_off;
        if (!opts->is_x86_64) {
            if (sf->rtype == PE_REL_ARM64_BRANCH26) {
                if (!pe_patch_arm64_branch26(slot, pc_rva, tgt_rva)) {
                    pe_err(diags, "pe_link: synthesized ARM64 branch out of range");
                    goto cleanup;
                }
            } else if (sf->rtype == PE_REL_ARM64_PAGEBASE_21) {
                pe_patch_arm64_adrp(slot, pc_rva, tgt_rva);
            } else if (sf->rtype == PE_REL_ARM64_PAGEOFF_12A) {
                pe_patch_arm64_lo12(slot, tgt_rva, false);
            }
        } else {
            int64_t rel = (int64_t)tgt_rva - (int64_t)(pc_rva + 4u);
            zeus_write_le32(slot, (uint32_t)(int32_t)rel);
        }
    }

    /* 8. Apply all COFF relocations & record DIR64 base relocations */
    for (uint32_t i = 0u; i < lk.reloc_count; i++) {
        const PeReloc *r = &lk.relocs[i];
        const PeObj *lo = &lk.objs[r->obj_idx];
        const PeObjSym *ls = &lo->syms[r->sym_idx];
        uint64_t tgt_rva = 0u;
        uint64_t tgt_sec_rva = tls_rva;
        if (ls->is_ext) {
            if (ls->gsym_idx >= lk.gsym_count) {
                pe_err(diags, "pe_link: relocation external symbol index out of range");
                goto cleanup;
            }
            const PeGlobalSym *gs = &lk.gsyms[ls->gsym_idx];
            if (gs->is_defined) {
                tgt_rva = (uint64_t)sec_rva[gs->sec] + gs->off;
                tgt_sec_rva = (uint64_t)(gs->sec == PSEC_BSS ? data_rva : sec_rva[gs->sec]);
            } else if (gs->is_imp_ptr) {
                if (gs->imp_target_gi >= lk.gsym_count) {
                    pe_err(diags, "pe_link: invalid __imp_ target symbol");
                    goto cleanup;
                }
                const PeGlobalSym *tgs = &lk.gsyms[gs->imp_target_gi];
                if (tgs->dll_idx < lk.dll_count) {
                    tgt_rva = (uint64_t)lk.dlls[tgs->dll_idx].iat_rva + (uint64_t)tgs->iat_slot * 8u;
                    tgt_sec_rva = (uint64_t)idata_rva;
                } else {
                    pe_err(diags, "pe_link: unresolved __imp_ target DLL");
                    goto cleanup;
                }
            } else {
                tgt_rva = (uint64_t)text_rva + thunks_off_in_text + (uint64_t)gs->thunk_idx * thunk_sz;
                tgt_sec_rva = (uint64_t)text_rva;
            }
        } else {
            tgt_rva = (uint64_t)sec_rva[ls->sec] + ls->off;
            tgt_sec_rva = (uint64_t)(ls->sec == PSEC_BSS ? data_rva : sec_rva[ls->sec]);
        }

        ZeusBuf *sbuf = (r->sec == PSEC_TEXT) ? &lk.text
                     : (r->sec == PSEC_RDATA ? &lk.rdata
                     : (r->sec == PSEC_PDATA ? &lk.pdata
                     : (r->sec == PSEC_TLS ? &lk.tls_data : &lk.data)));
        uint64_t pc_rva = (uint64_t)sec_rva[r->sec] + r->off;
        if (r->off > sbuf->len || sbuf->len - r->off < 4u) {
            pe_err(diags, "pe_link: relocation offset out of section bounds");
            goto cleanup;
        }
        uint8_t *slot = sbuf->data + r->off;

        if (!opts->is_x86_64) {
            switch (r->rtype) {
                case PE_REL_ARM64_BRANCH26:
                    if (!pe_patch_arm64_branch26(slot, pc_rva, tgt_rva + (uint64_t)r->addend)) {
                        pe_err(diags, "pe_link: ARM64 branch26 out of +-128MiB range");
                        goto cleanup;
                    }
                    break;
                case PE_REL_ARM64_PAGEBASE_21:
                    pe_patch_arm64_adrp(slot, pc_rva, tgt_rva + (uint64_t)r->addend);
                    break;
                case PE_REL_ARM64_PAGEOFF_12A:
                    pe_patch_arm64_lo12(slot, tgt_rva + (uint64_t)r->addend, false);
                    break;
                case PE_REL_ARM64_PAGEOFF_12L:
                    pe_patch_arm64_lo12(slot, tgt_rva + (uint64_t)r->addend, true);
                    break;
                case PE_REL_ARM64_SECREL_HIGH12A: {
                    uint64_t secrel = (tgt_rva - tgt_sec_rva) + (uint64_t)r->addend;
                    uint32_t hi12 = (uint32_t)((secrel >> 12) & 0xfffu);
                    zeus_write_le32(slot, (pe_rd32(slot) & ~(0xfffu << 10)) | (hi12 << 10));
                    break;
                }
                case PE_REL_ARM64_SECREL_LOW12A: {
                    uint64_t secrel = (tgt_rva - tgt_sec_rva) + (uint64_t)r->addend;
                    uint32_t lo12 = (uint32_t)(secrel & 0xfffu);
                    zeus_write_le32(slot, (pe_rd32(slot) & ~(0xfffu << 10)) | (lo12 << 10));
                    break;
                }
                case PE_REL_ARM64_ADDR64:
                    if (r->off > sbuf->len || sbuf->len - r->off < 8u) { goto cleanup; }
                    zeus_write_le64(slot, image_base + (tgt_rva + (uint64_t)r->addend));
                    if (!pe_add_base_reloc(&lk, (uint32_t)pc_rva)) { goto cleanup; }
                    break;
                case PE_REL_ARM64_ADDR32NB:
                    zeus_write_le32(slot, (uint32_t)(tgt_rva + (uint64_t)r->addend));
                    break;
                case PE_REL_ARM64_REL32:
                    zeus_write_le32(slot, (uint32_t)((tgt_rva + (uint64_t)r->addend) - (pc_rva + 4u)));
                    break;
                default:
                    pe_err(diags, "pe_link: unsupported ARM64 COFF relocation");
                    goto cleanup;
            }
        } else {
            switch (r->rtype) {
                case PE_REL_AMD64_REL32:
                case PE_REL_AMD64_REL32_1:
                case PE_REL_AMD64_REL32_2:
                case PE_REL_AMD64_REL32_3:
                case PE_REL_AMD64_REL32_4:
                case PE_REL_AMD64_REL32_5: {
                    uint64_t extra = (uint64_t)(r->rtype - PE_REL_AMD64_REL32);
                    uint64_t rel = (tgt_rva + (uint64_t)r->addend) - (pc_rva + 4u + extra);
                    zeus_write_le32(slot, (uint32_t)rel);
                    break;
                }
                case PE_REL_AMD64_ADDR64:
                    if (r->off > sbuf->len || sbuf->len - r->off < 8u) { goto cleanup; }
                    zeus_write_le64(slot, image_base + (tgt_rva + (uint64_t)r->addend));
                    if (!pe_add_base_reloc(&lk, (uint32_t)pc_rva)) { goto cleanup; }
                    break;
                case PE_REL_AMD64_ADDR32NB:
                    zeus_write_le32(slot, (uint32_t)(tgt_rva + (uint64_t)r->addend));
                    break;
                case PE_REL_AMD64_SECREL: {
                    uint32_t secrel = (uint32_t)((tgt_rva - tgt_sec_rva) + (uint64_t)r->addend);
                    zeus_write_le32(slot, secrel);
                    break;
                }
                default:
                    pe_err(diags, "pe_link: unsupported AMD64 COFF relocation");
                    goto cleanup;
            }
        }
    }

    /* Sort .pdata entries by BeginAddress (required by Windows SEH binary search) */
    if (has_pdata) {
        size_t ent_sz = opts->is_x86_64 ? 12u : 8u;
        size_t n_ent = lk.pdata.len / ent_sz;
        if (n_ent > 1u) {
            qsort(lk.pdata.data, n_ent, ent_sz, cmp_pdata_entry);
        }
    }

    /* 9. Build .reloc Base Relocation Table (grouped by 4 KiB page) */
    uint32_t reloc_rva = cur_rva;
    uint32_t reloc_file = cur_file;
    if (lk.base_reloc_count > 1u) {
        qsort(lk.base_relocs, lk.base_reloc_count, sizeof(uint32_t), cmp_u32);
    }
    {
        uint32_t i = 0u;
        while (i < lk.base_reloc_count) {
            uint32_t page = lk.base_relocs[i] & ~0xfffu;
            uint32_t j = i;
            while (j < lk.base_reloc_count && (lk.base_relocs[j] & ~0xfffu) == page) { j++; }
            uint32_t cnt = j - i;
            bool pad = (cnt & 1u) != 0u;
            uint32_t blk_sz = 8u + (cnt + (pad ? 1u : 0u)) * 2u;
            if (!zeus_buf_push_le32(&reloc_buf, page) || !zeus_buf_push_le32(&reloc_buf, blk_sz)) {
                goto cleanup;
            }
            for (uint32_t k = i; k < j; k++) {
                uint16_t ent = (uint16_t)((PE_REL_BASED_DIR64 << 12) | (lk.base_relocs[k] & 0xfffu));
                if (!zeus_buf_push_le16(&reloc_buf, ent)) { goto cleanup; }
            }
            if (pad && !zeus_buf_push_le16(&reloc_buf, 0u)) { goto cleanup; }
            i = j;
        }
        if (reloc_buf.len == 0u) {
            /* Minimal empty block so Windows ASLR loader sees valid .reloc */
            if (!zeus_buf_push_le32(&reloc_buf, 0u) || !zeus_buf_push_le32(&reloc_buf, 8u)) {
                goto cleanup;
            }
        }
    }
    uint64_t reloc_vsz = reloc_buf.len;
    uint32_t reloc_raw = (uint32_t)pe_align(reloc_vsz, PE_FILE_ALIGN);
    cur_rva += (uint32_t)pe_align(reloc_vsz, PE_SEC_ALIGN);
    cur_file += reloc_raw;

    uint32_t dw_line_rva = 0u, dw_line_file = 0u, dw_line_raw = 0u;
    uint32_t dw_info_rva = 0u, dw_info_file = 0u, dw_info_raw = 0u;
    uint32_t dw_abbr_rva = 0u, dw_abbr_file = 0u, dw_abbr_raw = 0u;
    uint32_t pe_symtab_off = 0u;
    if (has_dwarf) {
        if (!zeus_dwarf_build_line(in_mem_dbg, image_base + text_rva, false, &dw_line_buf, NULL) ||
            !zeus_dwarf_build_info(in_mem_dbg, image_base + text_rva, false, &dw_info_buf, &dw_abbrev_buf, NULL) ||
            !zeus_buf_push_le32(&dbg_strtab, 4u) ||
            !zeus_buf_push_bytes(&dbg_strtab, ".debug_line", 12u) ||
            !zeus_buf_push_bytes(&dbg_strtab, ".debug_info", 12u) ||
            !zeus_buf_push_bytes(&dbg_strtab, ".debug_abbrev", 14u)) {
            goto cleanup;
        }
        zeus_write_le32(dbg_strtab.data, (uint32_t)dbg_strtab.len);

        dw_line_rva = cur_rva;
        dw_line_file = cur_file;
        dw_line_raw = (uint32_t)pe_align(dw_line_buf.len > 0u ? dw_line_buf.len : 16u, PE_FILE_ALIGN);
        cur_rva += (uint32_t)pe_align(dw_line_buf.len > 0u ? dw_line_buf.len : 16u, PE_SEC_ALIGN);
        cur_file += dw_line_raw;

        dw_info_rva = cur_rva;
        dw_info_file = cur_file;
        dw_info_raw = (uint32_t)pe_align(dw_info_buf.len > 0u ? dw_info_buf.len : 16u, PE_FILE_ALIGN);
        cur_rva += (uint32_t)pe_align(dw_info_buf.len > 0u ? dw_info_buf.len : 16u, PE_SEC_ALIGN);
        cur_file += dw_info_raw;

        dw_abbr_rva = cur_rva;
        dw_abbr_file = cur_file;
        dw_abbr_raw = (uint32_t)pe_align(dw_abbrev_buf.len > 0u ? dw_abbrev_buf.len : 16u, PE_FILE_ALIGN);
        cur_rva += (uint32_t)pe_align(dw_abbrev_buf.len > 0u ? dw_abbrev_buf.len : 16u, PE_SEC_ALIGN);
        cur_file += dw_abbr_raw;

        pe_symtab_off = cur_file;
    }
    uint32_t size_of_image = cur_rva;

    /* 10. Emit PE32+ File: DOS Header + PE Header + Optional Header + Section Headers + Payloads */
    /* DOS Header (64B) + zero stub (64B) = 128B */
    uint8_t dos[128];
    memset(dos, 0, sizeof(dos));
    dos[0] = 'M'; dos[1] = 'Z';
    zeus_write_le32(dos + 60, 128u); /* e_lfanew */
    if (!zeus_buf_push_bytes(&out, dos, sizeof(dos))) { goto cleanup; }

    /* PE Signature + COFF File Header (24B) */
    uint16_t chars = 0x0022u | (opts->is_dll ? 0x2000u : 0u);
    if (!zeus_buf_push_bytes(&out, "PE\0\0", 4u) ||
        !zeus_buf_push_le16(&out, opts->is_x86_64 ? PE_MACHINE_AMD64 : PE_MACHINE_ARM64) ||
        !zeus_buf_push_le16(&out, (uint16_t)n_pe_secs) ||
        !zeus_buf_push_le32(&out, 0u) || /* TimeDateStamp = 0 (deterministic) */
        !zeus_buf_push_le32(&out, pe_symtab_off) || /* PointerToSymbolTable (for PE DWARF long section names) */
        !zeus_buf_push_le32(&out, 0u) || /* NumberOfSymbols */
        !zeus_buf_push_le16(&out, 240u) ||
        !zeus_buf_push_le16(&out, chars)) {
        goto cleanup;
    }

    /* Optional Header PE32+ (240B) */
    uint32_t entry_rva = (!opts->is_dll || has_dll_entry) ? (text_rva + (uint32_t)start_text_off) : 0u;
    if (!zeus_buf_push_le16(&out, 0x020bu) ||       /* Magic = PE32+ */
        !zeus_buf_push_u8(&out, 14u) ||             /* MajorLinkerVersion */
        !zeus_buf_push_u8(&out, 0u) ||              /* MinorLinkerVersion */
        !zeus_buf_push_le32(&out, text_raw) ||      /* SizeOfCode */
        !zeus_buf_push_le32(&out, rdata_raw + data_raw + idata_raw + edata_raw + pdata_raw + tls_raw + reloc_raw) ||
        !zeus_buf_push_le32(&out, (uint32_t)lk.bss_size) ||
        !zeus_buf_push_le32(&out, entry_rva) ||
        !zeus_buf_push_le32(&out, text_rva) ||      /* BaseOfCode */
        !zeus_buf_push_le64(&out, image_base) ||
        !zeus_buf_push_le32(&out, PE_SEC_ALIGN) ||
        !zeus_buf_push_le32(&out, PE_FILE_ALIGN) ||
        !zeus_buf_push_le16(&out, 6u) || !zeus_buf_push_le16(&out, 0u) || /* OS ver 6.0 */
        !zeus_buf_push_le16(&out, 0u) || !zeus_buf_push_le16(&out, 0u) || /* Image ver */
        !zeus_buf_push_le16(&out, 6u) || !zeus_buf_push_le16(&out, 0u) || /* Subsystem ver 6.0 */
        !zeus_buf_push_le32(&out, 0u) ||            /* Win32VersionValue */
        !zeus_buf_push_le32(&out, size_of_image) ||
        !zeus_buf_push_le32(&out, headers_raw_sz) ||
        !zeus_buf_push_le32(&out, 0u) ||            /* CheckSum */
        !zeus_buf_push_le16(&out, 3u) ||            /* IMAGE_SUBSYSTEM_WINDOWS_CUI */
        !zeus_buf_push_le16(&out, 0x8160u) ||       /* HIGH_ENTROPY|DYNAMIC_BASE|NX|TS_AWARE */
        !zeus_buf_push_le64(&out, UINT64_C(0x800000)) || /* SizeOfStackReserve = 8 MiB */
        !zeus_buf_push_le64(&out, UINT64_C(0x10000)) ||  /* SizeOfStackCommit = 64 KiB */
        !zeus_buf_push_le64(&out, UINT64_C(0x100000)) || /* SizeOfHeapReserve */
        !zeus_buf_push_le64(&out, UINT64_C(0x1000)) ||   /* SizeOfHeapCommit */
        !zeus_buf_push_le32(&out, 0u) ||            /* LoaderFlags */
        !zeus_buf_push_le32(&out, 16u)) {           /* NumberOfRvaAndSizes */
        goto cleanup;
    }

    /* 16 Data Directories (128 bytes) */
    for (uint32_t d = 0u; d < 16u; d++) {
        uint32_t drva = 0u, dsz = 0u;
        if (d == 0u && has_edata) { drva = edata_rva; dsz = (uint32_t)edata_vsz; }
        else if (d == 1u && lk.dll_count > 0u) { drva = idata_rva; dsz = idt_sz; }
        else if (d == 3u && has_pdata) { drva = pdata_rva; dsz = (uint32_t)pdata_vsz; }
        else if (d == 5u) { drva = reloc_rva; dsz = (uint32_t)reloc_vsz; }
        else if (d == 9u && has_tls) { drva = tls_dir_rva; dsz = 40u; }
        else if (d == 12u && iat_total_sz > 0u) { drva = iat_total_rva; dsz = iat_total_sz; }
        if (!zeus_buf_push_le32(&out, drva) || !zeus_buf_push_le32(&out, dsz)) { goto cleanup; }
    }

    /* Section Headers (40B each) */
    struct {
        const char *name; uint32_t vsz; uint32_t rva; uint32_t raw; uint32_t foff; uint32_t ch;
    } shdrs[12];
    uint32_t si_cnt = 0u;
    shdrs[si_cnt].name = ".text";  shdrs[si_cnt].vsz = (uint32_t)text_vsz;  shdrs[si_cnt].rva = text_rva;
    shdrs[si_cnt].raw = text_raw;  shdrs[si_cnt].foff = text_file;
    shdrs[si_cnt].ch = PE_SCN_CNT_CODE | PE_SCN_MEM_EXECUTE | PE_SCN_MEM_READ; si_cnt++;
    shdrs[si_cnt].name = ".rdata"; shdrs[si_cnt].vsz = (uint32_t)rdata_vsz; shdrs[si_cnt].rva = rdata_rva;
    shdrs[si_cnt].raw = rdata_raw; shdrs[si_cnt].foff = rdata_file;
    shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_READ; si_cnt++;
    shdrs[si_cnt].name = ".data";  shdrs[si_cnt].vsz = (uint32_t)data_vsz;  shdrs[si_cnt].rva = data_rva;
    shdrs[si_cnt].raw = data_raw;  shdrs[si_cnt].foff = data_file;
    shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_READ | PE_SCN_MEM_WRITE; si_cnt++;
    shdrs[si_cnt].name = ".idata"; shdrs[si_cnt].vsz = (uint32_t)idata_vsz; shdrs[si_cnt].rva = idata_rva;
    shdrs[si_cnt].raw = idata_raw; shdrs[si_cnt].foff = idata_file;
    shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_READ | PE_SCN_MEM_WRITE; si_cnt++;
    if (has_edata) {
        shdrs[si_cnt].name = ".edata"; shdrs[si_cnt].vsz = (uint32_t)edata_vsz; shdrs[si_cnt].rva = edata_rva;
        shdrs[si_cnt].raw = edata_raw; shdrs[si_cnt].foff = edata_file;
        shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_READ; si_cnt++;
    }
    if (has_pdata) {
        shdrs[si_cnt].name = ".pdata"; shdrs[si_cnt].vsz = (uint32_t)pdata_vsz; shdrs[si_cnt].rva = pdata_rva;
        shdrs[si_cnt].raw = pdata_raw; shdrs[si_cnt].foff = pdata_file;
        shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_READ; si_cnt++;
    }
    if (has_tls) {
        shdrs[si_cnt].name = ".tls"; shdrs[si_cnt].vsz = (uint32_t)tls_vsz; shdrs[si_cnt].rva = tls_rva;
        shdrs[si_cnt].raw = tls_raw; shdrs[si_cnt].foff = tls_file;
        shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_READ | PE_SCN_MEM_WRITE; si_cnt++;
    }
    shdrs[si_cnt].name = ".reloc"; shdrs[si_cnt].vsz = (uint32_t)reloc_vsz; shdrs[si_cnt].rva = reloc_rva;
    shdrs[si_cnt].raw = reloc_raw; shdrs[si_cnt].foff = reloc_file;
    shdrs[si_cnt].ch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_DISCARDABLE | PE_SCN_MEM_READ; si_cnt++;
    if (has_dwarf) {
        uint32_t dch = PE_SCN_CNT_INIT_DATA | PE_SCN_MEM_DISCARDABLE | PE_SCN_MEM_READ;
        shdrs[si_cnt].name = "/4";  shdrs[si_cnt].vsz = (uint32_t)dw_line_buf.len;   shdrs[si_cnt].rva = dw_line_rva;
        shdrs[si_cnt].raw = dw_line_raw; shdrs[si_cnt].foff = dw_line_file; shdrs[si_cnt].ch = dch; si_cnt++;
        shdrs[si_cnt].name = "/16"; shdrs[si_cnt].vsz = (uint32_t)dw_info_buf.len;   shdrs[si_cnt].rva = dw_info_rva;
        shdrs[si_cnt].raw = dw_info_raw; shdrs[si_cnt].foff = dw_info_file; shdrs[si_cnt].ch = dch; si_cnt++;
        shdrs[si_cnt].name = "/28"; shdrs[si_cnt].vsz = (uint32_t)dw_abbrev_buf.len; shdrs[si_cnt].rva = dw_abbr_rva;
        shdrs[si_cnt].raw = dw_abbr_raw; shdrs[si_cnt].foff = dw_abbr_file; shdrs[si_cnt].ch = dch; si_cnt++;
    }
    if (si_cnt != n_pe_secs) {
        pe_err(diags, "pe_link: internal section count mismatch");
        goto cleanup;
    }
    for (uint32_t i = 0u; i < si_cnt; i++) {
        if (!pe_push_name8(&out, shdrs[i].name) ||
            !zeus_buf_push_le32(&out, shdrs[i].vsz) ||
            !zeus_buf_push_le32(&out, shdrs[i].rva) ||
            !zeus_buf_push_le32(&out, shdrs[i].raw) ||
            !zeus_buf_push_le32(&out, shdrs[i].foff) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le16(&out, 0u) || !zeus_buf_push_le16(&out, 0u) ||
            !zeus_buf_push_le32(&out, shdrs[i].ch)) {
            goto cleanup;
        }
    }

    /* Section Payloads */
    if (!zeus_buf_push_zero(&out, text_file - out.len) ||
        (lk.text.len > 0u && !zeus_buf_push_bytes(&out, lk.text.data, lk.text.len)) ||
        !zeus_buf_push_zero(&out, (size_t)(text_file + thunks_off_in_text) - out.len) ||
        (thunks_buf.len > 0u && !zeus_buf_push_bytes(&out, thunks_buf.data, thunks_buf.len)) ||
        !zeus_buf_push_zero(&out, rdata_file - out.len) ||
        (lk.rdata.len > 0u && !zeus_buf_push_bytes(&out, lk.rdata.data, lk.rdata.len)) ||
        !zeus_buf_push_zero(&out, data_file - out.len) ||
        (lk.data.len > 0u && !zeus_buf_push_bytes(&out, lk.data.data, lk.data.len)) ||
        !zeus_buf_push_zero(&out, idata_file - out.len) ||
        !zeus_buf_push_bytes(&out, idata_buf.data, idata_buf.len) ||
        (has_edata && (!zeus_buf_push_zero(&out, edata_file - out.len) ||
                       !zeus_buf_push_bytes(&out, edata_buf.data, edata_buf.len))) ||
        (has_pdata && (!zeus_buf_push_zero(&out, pdata_file - out.len) ||
                       !zeus_buf_push_bytes(&out, lk.pdata.data, lk.pdata.len))) ||
        (has_tls && (!zeus_buf_push_zero(&out, tls_file - out.len) ||
                     !zeus_buf_push_bytes(&out, lk.tls_data.data, lk.tls_data.len))) ||
        !zeus_buf_push_zero(&out, reloc_file - out.len) ||
        !zeus_buf_push_bytes(&out, reloc_buf.data, reloc_buf.len) ||
        !zeus_buf_push_zero(&out, (size_t)(reloc_file + reloc_raw) - out.len) ||
        (has_dwarf && (!zeus_buf_push_zero(&out, dw_line_file - out.len) ||
                       !zeus_buf_push_bytes(&out, dw_line_buf.data, dw_line_buf.len) ||
                       !zeus_buf_push_zero(&out, dw_info_file - out.len) ||
                       !zeus_buf_push_bytes(&out, dw_info_buf.data, dw_info_buf.len) ||
                       !zeus_buf_push_zero(&out, dw_abbr_file - out.len) ||
                       !zeus_buf_push_bytes(&out, dw_abbrev_buf.data, dw_abbrev_buf.len) ||
                       !zeus_buf_push_zero(&out, pe_symtab_off - out.len) ||
                       !zeus_buf_push_bytes(&out, dbg_strtab.data, dbg_strtab.len)))) {
        goto cleanup;
    }

    /* 11. Write PE32+ executable atomically (skip disk write for /dev/null or NUL) */
    bool is_null_out = (strcmp(opts->out_path, "/dev/null") == 0 ||
                        strcmp(opts->out_path, "NUL") == 0 ||
                        strcmp(opts->out_path, "nul") == 0);
    if (!is_null_out) {
        (void)remove(opts->out_path);
        FILE *fp = fopen(opts->out_path, "wb");
        if (fp == NULL) {
            pe_err_sym(diags, "pe_link: failed to open output for writing:", opts->out_path);
            goto cleanup;
        }
        bool w_ok = (fwrite(out.data, 1u, out.len, fp) == out.len);
        if (fclose(fp) != 0) { w_ok = false; }
        if (!w_ok) {
            pe_err_sym(diags, "pe_link: write error on", opts->out_path);
            goto cleanup;
        }
    }

    /* 12. Emit companion COFF short-import .lib when building a DLL */
    if (has_edata) {
        char auto_lib[1024];
        const char *lib_path = opts->out_implib;
        if (lib_path == NULL || lib_path[0] == '\0') {
            size_t olen = strlen(opts->out_path);
            if (olen >= 4u && olen + 1u < sizeof(auto_lib) &&
                (strcmp(opts->out_path + olen - 4u, ".dll") == 0 ||
                 strcmp(opts->out_path + olen - 4u, ".DLL") == 0)) {
                memcpy(auto_lib, opts->out_path, olen - 4u);
                memcpy(auto_lib + olen - 4u, ".lib", 5u);
                lib_path = auto_lib;
            }
        }
        if (lib_path != NULL && lib_path[0] != '\0') {
            if (!pe_write_implib(lib_path, dll_basename, opts->is_x86_64, exps, exp_count)) {
                pe_err_sym(diags, "pe_link: failed writing companion import library", lib_path);
                goto cleanup;
            }
        }
    }
    ok = true;

cleanup:
    free(exps);
    free(synth.fixups);
    zeus_buf_free(&out);
    zeus_buf_free(&thunks_buf);
    zeus_buf_free(&idata_buf);
    zeus_buf_free(&edata_buf);
    zeus_buf_free(&reloc_buf);
    zeus_buf_free(&dw_line_buf);
    zeus_buf_free(&dw_info_buf);
    zeus_buf_free(&dw_abbrev_buf);
    zeus_buf_free(&dbg_strtab);
    pe_free(&lk);
    zeus_lto_result_free(&lto_res);
    return ok;
}
