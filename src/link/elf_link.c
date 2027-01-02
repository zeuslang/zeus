#include "link/elf_link.h"
#include "link/ld_script.h"
#include "link/lto.h"
#include "backend/riscv64/rv64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"
#include "emit/dwarf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) || defined(__linux__) || defined(__unix__)
#include <sys/stat.h>
#endif

/* =========================================================================
 * ELF64 Constants (Pure ISO C11, Zero Host <elf.h> Dependency)
 * ========================================================================= */

#define EL_PAGE_ARM64            0x10000u /* 64 KiB: works on 4 KiB & 64 KiB Linux kernels */
#define EL_PAGE_X86_64           0x1000u
#define EL_PAGE_RISCV64          0x1000u

#define EL_ET_REL                1u
#define EL_ET_EXEC               2u
#define EL_ET_DYN                3u
#define EL_EM_X86_64             62u
#define EL_EM_AARCH64            183u
#define EL_EM_RISCV              243u
#define EL_EF_RISCV_RVC          0x0001u
#define EL_EF_RISCV_FLOAT_DOUBLE 0x0004u

#define EL_PT_LOAD               1u
#define EL_PT_DYNAMIC            2u
#define EL_PT_INTERP             3u
#define EL_PT_NOTE               4u
#define EL_PT_PHDR               6u
#define EL_PT_TLS                7u
#define EL_PT_GNU_STACK          0x6474e551u

#define EL_PF_X                  1u
#define EL_PF_W                  2u
#define EL_PF_R                  4u

#define EL_SHT_NULL              0u
#define EL_SHT_PROGBITS          1u
#define EL_SHT_SYMTAB            2u
#define EL_SHT_STRTAB            3u
#define EL_SHT_RELA              4u
#define EL_SHT_HASH              5u
#define EL_SHT_DYNAMIC           6u
#define EL_SHT_NOTE              7u
#define EL_SHT_NOBITS            8u
#define EL_SHT_DYNSYM            11u
#define EL_SHT_INIT_ARRAY        14u
#define EL_SHT_FINI_ARRAY        15u
#define EL_SHT_GNU_VERDEF        0x6ffffffdu
#define EL_SHT_GNU_VERNEED       0x6ffffffeu
#define EL_SHT_GNU_VERSYM        0x6fffffffu

#define EL_SHF_WRITE             0x1u
#define EL_SHF_ALLOC             0x2u
#define EL_SHF_EXECINSTR         0x4u
#define EL_SHF_TLS               0x400u

#define EL_SHN_UNDEF             0u
#define EL_SHN_ABS               0xfff1u
#define EL_SHN_COMMON            0xfff2u

#define EL_STB_LOCAL             0u
#define EL_STB_GLOBAL            1u
#define EL_STB_WEAK              2u

#define EL_STT_NOTYPE            0u
#define EL_STT_OBJECT            1u
#define EL_STT_FUNC              2u
#define EL_STT_SECTION           3u
#define EL_STT_TLS               6u
#define EL_STT_GNU_IFUNC         10u

#define EL_DT_NULL               0u
#define EL_DT_NEEDED             1u
#define EL_DT_HASH               4u
#define EL_DT_STRTAB             5u
#define EL_DT_SYMTAB             6u
#define EL_DT_RELA               7u
#define EL_DT_RELASZ             8u
#define EL_DT_RELAENT            9u
#define EL_DT_STRSZ              10u
#define EL_DT_SYMENT             11u
#define EL_DT_SONAME             14u
#define EL_DT_INIT_ARRAY         25u
#define EL_DT_FINI_ARRAY         26u
#define EL_DT_INIT_ARRAYSZ       27u
#define EL_DT_FINI_ARRAYSZ       28u
#define EL_DT_FLAGS              30u
#define EL_DT_VERSYM             0x6ffffff0u
#define EL_DT_FLAGS_1            0x6ffffffbu
#define EL_DT_VERNEED            0x6ffffffeu
#define EL_DT_VERNEEDNUM         0x6fffffffu
#define EL_DF_BIND_NOW           0x8u
#define EL_DF_1_NOW              0x1u
#define EL_DF_1_PIE              0x08000000u

/* AArch64 relocations */
#define R_AARCH64_ABS64              257u
#define R_AARCH64_PREL64             260u
#define R_AARCH64_PREL32             261u
#define R_AARCH64_ADR_PREL_PG_HI21   275u
#define R_AARCH64_ADD_ABS_LO12_NC    277u
#define R_AARCH64_LDST8_ABS_LO12_NC  278u
#define R_AARCH64_JUMP26             282u
#define R_AARCH64_CALL26             283u
#define R_AARCH64_LDST16_ABS_LO12_NC 284u
#define R_AARCH64_LDST32_ABS_LO12_NC 285u
#define R_AARCH64_LDST64_ABS_LO12_NC 286u
#define R_AARCH64_LDST128_ABS_LO12_NC 299u
#define R_AARCH64_ADR_GOT_PAGE       311u
#define R_AARCH64_LD64_GOT_LO12_NC   312u
#define R_AARCH64_TLSLE_ADD_TPREL_HI12    549u
#define R_AARCH64_TLSLE_ADD_TPREL_LO12_NC 551u
#define R_AARCH64_TLSDESC_ADR_PAGE21      562u
#define R_AARCH64_TLSDESC_LD64_LO12       563u
#define R_AARCH64_TLSDESC_ADD_LO12        564u
#define R_AARCH64_TLSDESC_CALL            569u
#define R_AARCH64_COPY                    1024u
#define R_AARCH64_GLOB_DAT                1025u
#define R_AARCH64_RELATIVE                1027u
#define R_AARCH64_TLSDESC                 1031u
#define R_AARCH64_IRELATIVE               1032u

/* x86_64 relocations */
#define R_X86_64_64                  1u
#define R_X86_64_PC32                2u
#define R_X86_64_PLT32               4u
#define R_X86_64_COPY                5u
#define R_X86_64_GLOB_DAT            6u
#define R_X86_64_RELATIVE            8u
#define R_X86_64_GOTPCREL            9u
#define R_X86_64_DTPMOD64            16u
#define R_X86_64_DTPOFF64            17u
#define R_X86_64_TLSGD               19u
#define R_X86_64_TPOFF32             23u
#define R_X86_64_IRELATIVE           37u
#define R_X86_64_GOTPCRELX           41u
#define R_X86_64_REX_GOTPCRELX       42u

/* RISC-V 64-bit relocations */
#define R_RISCV_NONE                 0u
#define R_RISCV_64                   2u
#define R_RISCV_RELATIVE             3u
#define R_RISCV_COPY                 4u
#define R_RISCV_JUMP_SLOT            5u
#define R_RISCV_TLS_DTPMOD64         7u
#define R_RISCV_TLS_DTPREL64         9u
#define R_RISCV_BRANCH               16u
#define R_RISCV_JAL                  17u
#define R_RISCV_CALL                 18u
#define R_RISCV_CALL_PLT             19u
#define R_RISCV_GOT_HI20             20u
#define R_RISCV_TLS_GD_HI20          22u
#define R_RISCV_PCREL_HI20           23u
#define R_RISCV_PCREL_LO12_I         24u
#define R_RISCV_PCREL_LO12_S         25u
#define R_RISCV_HI20                 26u
#define R_RISCV_LO12_I               27u
#define R_RISCV_LO12_S               28u
#define R_RISCV_TPREL_HI20           29u
#define R_RISCV_TPREL_LO12_I         30u
#define R_RISCV_TPREL_LO12_S         31u
#define R_RISCV_TPREL_ADD            32u
#define R_RISCV_ADD8                 33u
#define R_RISCV_ADD16                34u
#define R_RISCV_ADD32                35u
#define R_RISCV_ADD64                36u
#define R_RISCV_SUB8                 37u
#define R_RISCV_SUB16                38u
#define R_RISCV_SUB32                39u
#define R_RISCV_SUB64                40u
#define R_RISCV_ALIGN                43u
#define R_RISCV_RELAX                51u
#define R_RISCV_SUB6                 52u
#define R_RISCV_SET6                 53u
#define R_RISCV_SET8                 54u
#define R_RISCV_SET16                55u
#define R_RISCV_SET32                56u
#define R_RISCV_32_PCREL             57u
#define R_RISCV_IRELATIVE            58u

/* =========================================================================
 * Helpers
 * ========================================================================= */

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static uint64_t align64(uint64_t v, uint64_t al) {
    if (al <= 1u || !zeus_is_pow2_u64(al)) { return v; }
    uint64_t out = v;
    if (!zeus_align_up_u64(v, al, &out)) { return v; }
    return out;
}

static uint32_t fnv_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h != 0u ? h : 1u;
}

static uint32_t elf_sysv_hash(const char *name) {
    uint32_t h = 0u;
    for (const uint8_t *p = (const uint8_t *)name; *p != 0u; p++) {
        h = (h << 4) + (uint32_t)*p;
        uint32_t g = h & 0xf0000000u;
        if (g != 0u) { h ^= g >> 24; }
        h &= ~g;
    }
    return h;
}

static char *el_strdup(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static void el_err(ZeusDiagList *diags, const char *msg) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
}

static void el_err_sym(ZeusDiagList *diags, const char *prefix, const char *sym) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s '%s'", prefix, sym);
}

static uint8_t *el_read_file(const char *path, size_t *out_len) {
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

/* =========================================================================
 * Internal Data Structures
 * ========================================================================= */

typedef enum ElSec {
    ESEC_NONE = 0,
    ESEC_TEXT = 1,
    ESEC_RODATA = 2,
    ESEC_DATA = 3,
    ESEC_BSS = 4,
    ESEC_INIT_ARRAY = 5,
    ESEC_FINI_ARRAY = 6,
    ESEC_TDATA = 7,
    ESEC_TBSS = 8
} ElSec;

typedef struct ElSecMap {
    ElSec dst;
    uint64_t merged_off;
    uint64_t size;
} ElSecMap;

typedef struct ElObjSym {
    char *name;
    ElSec sec;
    uint64_t off;
    uint32_t gsym_idx;
    bool is_defined;
    bool is_ext;
} ElObjSym;

typedef struct ElObj {
    ElSecMap *sec_maps;
    uint32_t sec_count;
    ElObjSym *syms;
    uint32_t sym_count;
} ElObj;

typedef struct ElReloc {
    ElSec sec;
    uint64_t off;
    uint32_t obj_idx;
    uint32_t sym_idx;
    uint32_t rtype;
    int64_t addend;
} ElReloc;

typedef struct ElGlobalSym {
    char *name;
    uint32_t hash;
    ElSec sec;
    uint64_t off;
    bool is_defined;
    bool is_common;
    bool is_weak;
    bool is_hidden;
    bool is_strong_ref;
    bool is_tls;
    bool is_ifunc;
    bool force_dynsym;
    bool is_copy_reloc;
    bool is_copy_alias;
    uint64_t sym_size;
    uint64_t common_size;
    uint32_t common_align;
    uint32_t dynsym_idx; /* 1-based index in .dynsym, or 0 if not in .dynsym */
    uint32_t got_idx;    /* index in gots[], or UINT32_MAX */
    uint32_t plt_idx;    /* index in plts[], or UINT32_MAX */
} ElGlobalSym;

typedef struct ElPlt {
    uint32_t gsym_idx;
    uint32_t got_idx;
} ElPlt;

typedef struct ElTlsGot {
    bool is_global;
    uint32_t hash;
    uint32_t gsym_idx;
    uint32_t obj_idx;
    uint32_t sym_idx;
    int64_t addend;
} ElTlsGot;

typedef struct ElDynRela {
    uint64_t offset; /* vaddr */
    uint32_t sym_idx;
    uint32_t rtype;
    int64_t addend;
} ElDynRela;

typedef struct ElArMember {
    uint8_t *data;
    size_t size;
    bool loaded;
} ElArMember;

typedef enum ElArch {
    EL_ARCH_ARM64 = 0,
    EL_ARCH_X86_64 = 1,
    EL_ARCH_RISCV64 = 2
} ElArch;

typedef struct ElfLinker {
    ZeusDiagList *diags;
    ElArch arch;
    bool is_x86_64;
    bool is_riscv64;
    bool is_shared;

    ZeusBuf text;
    ZeusBuf rodata;
    ZeusBuf data;
    ZeusBuf init_array;
    ZeusBuf fini_array;
    ZeusBuf tdata;
    uint64_t bss_size;
    uint64_t tbss_size;
    uint64_t tls_align;

    ElObj *objs;
    uint32_t obj_count;
    uint32_t obj_cap;

    ElReloc *relocs;
    uint32_t reloc_count;
    uint32_t reloc_cap;

    ElGlobalSym *gsyms;
    uint32_t gsym_count;
    uint32_t gsym_cap;
    uint32_t *gsym_ht;
    uint32_t gsym_ht_cap;

    uint32_t *gots; /* gsym_idx per GOT slot */
    uint32_t got_count;
    uint32_t got_cap;

    ElTlsGot *tls_gots; /* 16-byte TLS GOT descriptors (TLSDESC / TLSGD) */
    uint32_t tls_got_count;
    uint32_t tls_got_cap;
    uint32_t *tls_got_ht; /* stores tls_got_idx + 1 */
    uint32_t tls_got_ht_cap;

    ElPlt *plts;
    uint32_t plt_count;
    uint32_t plt_cap;

    ElDynRela *dyn_relas;
    uint32_t dyn_rela_count;
    uint32_t dyn_rela_cap;

    ElArMember *ar_members;
    uint32_t ar_count;
    uint32_t ar_cap;
} ElfLinker;

static void el_init(ElfLinker *lk, ZeusDiagList *diags, ElArch arch, bool is_shared) {
    memset(lk, 0, sizeof(*lk));
    lk->diags = diags;
    lk->arch = arch;
    lk->is_x86_64 = (arch == EL_ARCH_X86_64);
    lk->is_riscv64 = (arch == EL_ARCH_RISCV64);
    lk->is_shared = is_shared;
    zeus_buf_init(&lk->text);
    zeus_buf_init(&lk->rodata);
    zeus_buf_init(&lk->data);
    zeus_buf_init(&lk->init_array);
    zeus_buf_init(&lk->fini_array);
    zeus_buf_init(&lk->tdata);
    lk->tls_align = 8u;
}

static void el_free(ElfLinker *lk) {
    zeus_buf_free(&lk->text);
    zeus_buf_free(&lk->rodata);
    zeus_buf_free(&lk->data);
    zeus_buf_free(&lk->init_array);
    zeus_buf_free(&lk->fini_array);
    zeus_buf_free(&lk->tdata);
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
    }
    free(lk->gsyms);
    free(lk->gsym_ht);
    free(lk->gots);
    free(lk->tls_gots);
    free(lk->tls_got_ht);
    free(lk->plts);
    free(lk->dyn_relas);
    for (uint32_t i = 0u; i < lk->ar_count; i++) {
        free(lk->ar_members[i].data);
    }
    free(lk->ar_members);
}

static bool el_gsym_rehash(ElfLinker *lk, uint32_t nc) {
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

static uint32_t el_gsym_find(const ElfLinker *lk, const char *name) {
    if (lk->gsym_ht_cap == 0u) { return UINT32_MAX; }
    uint32_t h = fnv_hash(name);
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

static uint32_t el_gsym_intern(ElfLinker *lk, const char *name) {
    uint32_t ex = el_gsym_find(lk, name);
    if (ex != UINT32_MAX) { return ex; }
    if (lk->gsym_ht_cap == 0u || (lk->gsym_count + 1u) * 2u >= lk->gsym_ht_cap) {
        uint32_t nc = lk->gsym_ht_cap != 0u ? lk->gsym_ht_cap * 2u : 128u;
        if (!el_gsym_rehash(lk, nc)) { return UINT32_MAX; }
    }
    if (lk->gsym_count >= lk->gsym_cap) {
        uint32_t nc = lk->gsym_cap != 0u ? lk->gsym_cap * 2u : 64u;
        ElGlobalSym *ng = (ElGlobalSym *)zeus_realloc_array(lk->gsyms, (size_t)nc, sizeof(ElGlobalSym));
        if (ng == NULL) { return UINT32_MAX; }
        lk->gsyms = ng;
        lk->gsym_cap = nc;
    }
    uint32_t idx = lk->gsym_count++;
    ElGlobalSym *gs = &lk->gsyms[idx];
    memset(gs, 0, sizeof(*gs));
    gs->name = el_strdup(name);
    if (gs->name == NULL) { return UINT32_MAX; }
    gs->hash = fnv_hash(name);
    gs->got_idx = UINT32_MAX;
    gs->plt_idx = UINT32_MAX;

    uint32_t mask = lk->gsym_ht_cap - 1u;
    uint32_t pos = gs->hash & mask;
    while (lk->gsym_ht[pos] != 0u) { pos = (pos + 1u) & mask; }
    lk->gsym_ht[pos] = idx + 1u;
    return idx;
}

static uint32_t el_alloc_obj(ElfLinker *lk) {
    if (lk->obj_count >= lk->obj_cap) {
        uint32_t nc = lk->obj_cap != 0u ? lk->obj_cap * 2u : 16u;
        ElObj *no = (ElObj *)zeus_realloc_array(lk->objs, (size_t)nc, sizeof(ElObj));
        if (no == NULL) { return UINT32_MAX; }
        lk->objs = no;
        lk->obj_cap = nc;
    }
    uint32_t idx = lk->obj_count++;
    memset(&lk->objs[idx], 0, sizeof(ElObj));
    return idx;
}

static bool el_add_reloc(ElfLinker *lk, const ElReloc *r) {
    if (lk->reloc_count >= lk->reloc_cap) {
        uint32_t nc = lk->reloc_cap != 0u ? lk->reloc_cap * 2u : 256u;
        ElReloc *nr = (ElReloc *)zeus_realloc_array(lk->relocs, (size_t)nc, sizeof(ElReloc));
        if (nr == NULL) { return false; }
        lk->relocs = nr;
        lk->reloc_cap = nc;
    }
    lk->relocs[lk->reloc_count++] = *r;
    return true;
}

static uint32_t el_get_got(ElfLinker *lk, uint32_t gsym_idx) {
    ElGlobalSym *gs = &lk->gsyms[gsym_idx];
    if (gs->got_idx != UINT32_MAX) { return gs->got_idx; }
    if (lk->got_count >= lk->got_cap) {
        uint32_t nc = lk->got_cap != 0u ? lk->got_cap * 2u : 32u;
        uint32_t *ng = (uint32_t *)zeus_realloc_array(lk->gots, (size_t)nc, sizeof(uint32_t));
        if (ng == NULL) { return UINT32_MAX; }
        lk->gots = ng;
        lk->got_cap = nc;
    }
    uint32_t idx = lk->got_count++;
    lk->gots[idx] = gsym_idx;
    gs->got_idx = idx;
    return idx;
}

static uint32_t el_tls_got_hash(bool is_global, uint32_t gsym_idx,
                                uint32_t obj_idx, uint32_t sym_idx, int64_t addend) {
    uint64_t a = (uint64_t)addend;
    uint32_t h = is_global ? 0x9e3779b9u : 0x85ebca6bu;
    if (is_global) {
        h ^= gsym_idx;
        h *= 16777619u;
    } else {
        h ^= obj_idx;
        h *= 16777619u;
        h ^= sym_idx;
        h *= 16777619u;
    }
    h ^= (uint32_t)(a & 0xffffffffu);
    h *= 16777619u;
    h ^= (uint32_t)(a >> 32);
    h *= 16777619u;
    h ^= (h >> 16);
    return h != 0u ? h : 1u;
}

static bool el_tls_got_rehash(ElfLinker *lk, uint32_t nc) {
    uint32_t *ht = (uint32_t *)calloc(nc, sizeof(uint32_t));
    if (ht == NULL) { return false; }
    uint32_t mask = nc - 1u;
    for (uint32_t i = 0u; i < lk->tls_got_count; i++) {
        uint32_t pos = lk->tls_gots[i].hash & mask;
        while (ht[pos] != 0u) { pos = (pos + 1u) & mask; }
        ht[pos] = i + 1u;
    }
    free(lk->tls_got_ht);
    lk->tls_got_ht = ht;
    lk->tls_got_ht_cap = nc;
    return true;
}

static uint32_t el_get_tls_got(ElfLinker *lk, bool is_global, uint32_t gsym_idx,
                               uint32_t obj_idx, uint32_t sym_idx, int64_t addend) {
    uint32_t h = el_tls_got_hash(is_global, gsym_idx, obj_idx, sym_idx, addend);
    if (lk->tls_got_ht_cap != 0u) {
        uint32_t mask = lk->tls_got_ht_cap - 1u;
        uint32_t pos = h & mask;
        while (lk->tls_got_ht[pos] != 0u) {
            uint32_t idx = lk->tls_got_ht[pos] - 1u;
            const ElTlsGot *tg = &lk->tls_gots[idx];
            if (tg->hash == h && tg->is_global == is_global && tg->addend == addend) {
                if (is_global) {
                    if (tg->gsym_idx == gsym_idx) { return idx; }
                } else {
                    if (tg->obj_idx == obj_idx && tg->sym_idx == sym_idx) { return idx; }
                }
            }
            pos = (pos + 1u) & mask;
        }
    }
    if (lk->tls_got_ht_cap == 0u || (lk->tls_got_count + 1u) * 2u >= lk->tls_got_ht_cap) {
        uint32_t nc = lk->tls_got_ht_cap != 0u ? lk->tls_got_ht_cap * 2u : 32u;
        if (!el_tls_got_rehash(lk, nc)) { return UINT32_MAX; }
    }
    if (lk->tls_got_count >= lk->tls_got_cap) {
        uint32_t nc = lk->tls_got_cap != 0u ? lk->tls_got_cap * 2u : 16u;
        ElTlsGot *nt = (ElTlsGot *)zeus_realloc_array(lk->tls_gots, (size_t)nc, sizeof(ElTlsGot));
        if (nt == NULL) { return UINT32_MAX; }
        lk->tls_gots = nt;
        lk->tls_got_cap = nc;
    }
    uint32_t idx = lk->tls_got_count++;
    lk->tls_gots[idx].is_global = is_global;
    lk->tls_gots[idx].hash = h;
    lk->tls_gots[idx].gsym_idx = gsym_idx;
    lk->tls_gots[idx].obj_idx = obj_idx;
    lk->tls_gots[idx].sym_idx = sym_idx;
    lk->tls_gots[idx].addend = addend;
    uint32_t mask = lk->tls_got_ht_cap - 1u;
    uint32_t pos = h & mask;
    while (lk->tls_got_ht[pos] != 0u) { pos = (pos + 1u) & mask; }
    lk->tls_got_ht[pos] = idx + 1u;
    return idx;
}

static uint32_t el_rv_hi20_hash(ElSec sec, uint64_t off) {
    uint32_t h = (uint32_t)sec * 2654435761u;
    h ^= (uint32_t)(off & 0xffffffffu);
    h *= 16777619u;
    h ^= (uint32_t)(off >> 32);
    h *= 16777619u;
    h ^= (h >> 16);
    return h != 0u ? h : 1u;
}

static uint32_t el_get_plt(ElfLinker *lk, uint32_t gsym_idx) {
    ElGlobalSym *gs = &lk->gsyms[gsym_idx];
    if (gs->plt_idx != UINT32_MAX) { return gs->plt_idx; }
    uint32_t gi = el_get_got(lk, gsym_idx);
    if (gi == UINT32_MAX) { return UINT32_MAX; }
    if (lk->plt_count >= lk->plt_cap) {
        uint32_t nc = lk->plt_cap != 0u ? lk->plt_cap * 2u : 32u;
        ElPlt *np = (ElPlt *)zeus_realloc_array(lk->plts, (size_t)nc, sizeof(ElPlt));
        if (np == NULL) { return UINT32_MAX; }
        lk->plts = np;
        lk->plt_cap = nc;
    }
    uint32_t idx = lk->plt_count++;
    lk->plts[idx].gsym_idx = gsym_idx;
    lk->plts[idx].got_idx = gi;
    gs->plt_idx = idx;
    return idx;
}

static bool el_add_dyn_rela(ElfLinker *lk, uint64_t offset, uint32_t sym_idx,
                            uint32_t rtype, int64_t addend) {
    if (lk->dyn_rela_count >= lk->dyn_rela_cap) {
        uint32_t nc = lk->dyn_rela_cap != 0u ? lk->dyn_rela_cap * 2u : 64u;
        ElDynRela *nr = (ElDynRela *)zeus_realloc_array(lk->dyn_relas, (size_t)nc, sizeof(ElDynRela));
        if (nr == NULL) { return false; }
        lk->dyn_relas = nr;
        lk->dyn_rela_cap = nc;
    }
    ElDynRela *dr = &lk->dyn_relas[lk->dyn_rela_count++];
    dr->offset = offset;
    dr->sym_idx = sym_idx;
    dr->rtype = rtype;
    dr->addend = addend;
    return true;
}

static bool el_register_def(ElfLinker *lk, uint32_t gi, ElSec sec, uint64_t off, bool is_weak) {
    ElGlobalSym *gs = &lk->gsyms[gi];
    if (gs->is_defined && !gs->is_common) {
        if (is_weak) { return true; }
        if (gs->is_weak) {
            gs->is_weak = false;
            gs->sec = sec;
            gs->off = off;
            return true;
        }
        el_err_sym(lk->diags, "elf_link: duplicate symbol", gs->name);
        return false;
    }
    gs->is_defined = true;
    gs->is_common = false;
    gs->is_weak = is_weak;
    gs->sec = sec;
    gs->off = off;
    return true;
}

/* =========================================================================
 * Input Ingestion: In-Memory ZeusObjImage
 * ========================================================================= */

static bool el_ingest_in_mem(ElfLinker *lk, const ZeusObjImage *obj) {
    uint32_t obj_idx = el_alloc_obj(lk);
    if (obj_idx == UINT32_MAX) { return false; }
    ElObj *lo = &lk->objs[obj_idx];
    lo->sec_count = 7u;
    lo->sec_maps = (ElSecMap *)calloc(7u, sizeof(ElSecMap));
    if (lo->sec_maps == NULL) { return false; }

    if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
    lo->sec_maps[ZEUS_SEC_TEXT].dst = ESEC_TEXT;
    lo->sec_maps[ZEUS_SEC_TEXT].merged_off = lk->text.len;
    lo->sec_maps[ZEUS_SEC_TEXT].size = obj->text.len;
    if (obj->text.len > 0u && !zeus_buf_push_bytes(&lk->text, obj->text.data, obj->text.len)) {
        return false;
    }

    if (!zeus_buf_align_zero(&lk->rodata, 64u)) { return false; }
    lo->sec_maps[ZEUS_SEC_RODATA].dst = ESEC_RODATA;
    lo->sec_maps[ZEUS_SEC_RODATA].merged_off = lk->rodata.len;
    lo->sec_maps[ZEUS_SEC_RODATA].size = obj->rodata.len;
    if (obj->rodata.len > 0u && !zeus_buf_push_bytes(&lk->rodata, obj->rodata.data, obj->rodata.len)) {
        return false;
    }

    if (!zeus_buf_align_zero(&lk->data, 64u)) { return false; }
    lo->sec_maps[ZEUS_SEC_DATA].dst = ESEC_DATA;
    lo->sec_maps[ZEUS_SEC_DATA].merged_off = lk->data.len;
    lo->sec_maps[ZEUS_SEC_DATA].size = obj->data.len;
    if (obj->data.len > 0u && !zeus_buf_push_bytes(&lk->data, obj->data.data, obj->data.len)) {
        return false;
    }

    uint64_t aligned_bss = 0u, next_bss = 0u;
    if (obj->bss_size > (UINT64_C(1) << 30) ||
        !zeus_align_up_u64(lk->bss_size, 64u, &aligned_bss) ||
        !zeus_add_u64(aligned_bss, obj->bss_size, &next_bss) ||
        next_bss > (UINT64_C(1) << 30)) {
        el_err(lk->diags, "elf_link: bss section size overflow");
        return false;
    }
    lo->sec_maps[ZEUS_SEC_BSS].dst = ESEC_BSS;
    lo->sec_maps[ZEUS_SEC_BSS].merged_off = aligned_bss;
    lo->sec_maps[ZEUS_SEC_BSS].size = obj->bss_size;
    lk->bss_size = next_bss;

    uint64_t tal = obj->tls_align > 8u ? (uint64_t)obj->tls_align : 8u;
    if (!zeus_is_pow2_u64(tal) || tal > 4096u) {
        el_err(lk->diags, "elf_link: invalid TLS alignment");
        return false;
    }
    if ((obj->tdata.len > 0u || obj->tbss_size > 0u) && tal > lk->tls_align) {
        lk->tls_align = tal;
    }
    if (obj->tdata.len > 0u) {
        if (!zeus_buf_align_zero(&lk->tdata, (size_t)tal)) { return false; }
        lo->sec_maps[ZEUS_SEC_TDATA].dst = ESEC_TDATA;
        lo->sec_maps[ZEUS_SEC_TDATA].merged_off = lk->tdata.len;
        lo->sec_maps[ZEUS_SEC_TDATA].size = obj->tdata.len;
        if (!zeus_buf_push_bytes(&lk->tdata, obj->tdata.data, obj->tdata.len)) { return false; }
    }
    if (obj->tbss_size > 0u) {
        uint64_t aligned_tbss = 0u, next_tbss = 0u;
        if (obj->tbss_size > (UINT64_C(1) << 30) ||
            !zeus_align_up_u64(lk->tbss_size, tal, &aligned_tbss) ||
            !zeus_add_u64(aligned_tbss, obj->tbss_size, &next_tbss) ||
            next_tbss > (UINT64_C(1) << 30)) {
            el_err(lk->diags, "elf_link: tbss section size overflow");
            return false;
        }
        lo->sec_maps[ZEUS_SEC_TBSS].dst = ESEC_TBSS;
        lo->sec_maps[ZEUS_SEC_TBSS].merged_off = aligned_tbss;
        lo->sec_maps[ZEUS_SEC_TBSS].size = obj->tbss_size;
        lk->tbss_size = next_tbss;
    }

    uint32_t text_sec_sym = obj->sym_count;
    lo->sym_count = obj->sym_count + 1u;
    lo->syms = (ElObjSym *)calloc(lo->sym_count, sizeof(ElObjSym));
    if (lo->syms == NULL) { return false; }
    lo->syms[text_sec_sym].name = el_strdup(".text");
    if (lo->syms[text_sec_sym].name == NULL) { return false; }
    lo->syms[text_sec_sym].is_defined = true;
    lo->syms[text_sec_sym].is_ext = false;
    lo->syms[text_sec_sym].gsym_idx = UINT32_MAX;
    lo->syms[text_sec_sym].sec = ESEC_TEXT;
    lo->syms[text_sec_sym].off = lo->sec_maps[ZEUS_SEC_TEXT].merged_off;

    uint8_t *sym_ref = (uint8_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u, 1u);
    if (sym_ref == NULL) { return false; }
    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        if (obj->relocs[i].sym_idx < obj->sym_count) {
            sym_ref[obj->relocs[i].sym_idx] = 1u;
        }
    }
    for (uint32_t i = 0u; i < obj->init_count; i++) {
        if (obj->inits[i].sym_idx < obj->sym_count) {
            sym_ref[obj->inits[i].sym_idx] = 1u;
        }
    }

    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        ElObjSym *ls = &lo->syms[i];
        ls->name = el_strdup(s->name.ptr);
        if (ls->name == NULL) { free(sym_ref); return false; }
        ls->is_defined = s->is_defined;
        ls->is_ext = s->is_global || (!s->is_defined && sym_ref[i] != 0u);
        ls->gsym_idx = UINT32_MAX;
        if (s->is_defined && s->section >= ZEUS_SEC_TEXT && s->section <= ZEUS_SEC_TBSS) {
            ls->sec = lo->sec_maps[s->section].dst;
            ls->off = lo->sec_maps[s->section].merged_off + s->offset;
        }
        if (ls->is_ext) {
            uint32_t gi = el_gsym_intern(lk, ls->name);
            if (gi == UINT32_MAX) { free(sym_ref); return false; }
            ls->gsym_idx = gi;
            if (s->is_tls) { lk->gsyms[gi].is_tls = true; }
            if (ls->is_defined && !el_register_def(lk, gi, ls->sec, ls->off, s->is_weak)) {
                free(sym_ref);
                return false;
            }
            if (ls->is_defined && s->is_hidden) { lk->gsyms[gi].is_hidden = true; }
            if (!ls->is_defined && !s->is_weak && sym_ref[i] != 0u) {
                lk->gsyms[gi].is_strong_ref = true;
            }
        }
    }
    free(sym_ref);

    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if ((r->section < ZEUS_SEC_TEXT || r->section > ZEUS_SEC_DATA) &&
            r->section != ZEUS_SEC_TDATA) { continue; }
        ElReloc er;
        memset(&er, 0, sizeof(er));
        er.sec = lo->sec_maps[r->section].dst;
        er.off = lo->sec_maps[r->section].merged_off + r->offset;
        er.obj_idx = obj_idx;
        er.sym_idx = r->sym_idx;
        er.addend = r->addend;

        bool is_local_def = (r->sym_idx < lo->sym_count) &&
                            !lo->syms[r->sym_idx].is_ext && lo->syms[r->sym_idx].is_defined;
        switch (r->kind) {
            case ZEUS_RELOC_ARM64_CALL26:   er.rtype = R_AARCH64_CALL26; break;
            case ZEUS_RELOC_ARM64_ADRP21:   er.rtype = R_AARCH64_ADR_PREL_PG_HI21; break;
            case ZEUS_RELOC_ARM64_ADD_LO12: er.rtype = R_AARCH64_ADD_ABS_LO12_NC; break;
            case ZEUS_RELOC_ARM64_GOT_ADRP:
                er.rtype = is_local_def ? R_AARCH64_ADR_PREL_PG_HI21 : R_AARCH64_ADR_GOT_PAGE;
                break;
            case ZEUS_RELOC_ARM64_GOT_LD64:
                if (is_local_def) {
                    if (er.sec == ESEC_TEXT && er.off <= lk->text.len &&
                        lk->text.len - er.off >= 4u) {
                        uint32_t insn = rd32(lk->text.data + er.off);
                        uint32_t rd = insn & 31u;
                        uint32_t rn = (insn >> 5) & 31u;
                        zeus_write_le32(lk->text.data + er.off, 0x91000000u | (rn << 5) | rd);
                    }
                    er.rtype = R_AARCH64_ADD_ABS_LO12_NC;
                } else {
                    er.rtype = R_AARCH64_LD64_GOT_LO12_NC;
                }
                break;
            case ZEUS_RELOC_X86_64_BRANCH32:
                er.rtype = R_X86_64_PLT32;
                er.addend -= 4;
                break;
            case ZEUS_RELOC_X86_64_RIP32:
                er.rtype = R_X86_64_PC32;
                er.addend -= 4;
                break;
            case ZEUS_RELOC_X86_64_GOTPCREL:
                if (is_local_def) {
                    if (er.sec == ESEC_TEXT && er.off >= 2u && er.off <= lk->text.len &&
                        lk->text.data[er.off - 2u] == 0x8bu) {
                        lk->text.data[er.off - 2u] = 0x8du;
                    }
                    er.rtype = R_X86_64_PC32;
                    er.addend -= 4;
                } else {
                    er.rtype = R_X86_64_GOTPCREL;
                    er.addend = -4;
                }
                break;
            case ZEUS_RELOC_ABS64:
                er.rtype = lk->is_x86_64 ? R_X86_64_64
                         : (lk->is_riscv64 ? R_RISCV_64 : R_AARCH64_ABS64);
                break;
            case ZEUS_RELOC_RV64_CALL_PLT:
                er.rtype = R_RISCV_CALL_PLT;
                break;
            case ZEUS_RELOC_RV64_PCREL_HI20:
                er.rtype = R_RISCV_PCREL_HI20;
                break;
            case ZEUS_RELOC_RV64_GOT_HI20:
                if (is_local_def) {
                    if (er.sec == ESEC_TEXT && er.off <= lk->text.len &&
                        lk->text.len - er.off >= 8u) {
                        uint32_t lo_w = rd32(lk->text.data + er.off + 4u);
                        uint32_t rd = (lo_w >> 7) & 31u;
                        uint32_t rs1 = (lo_w >> 15) & 31u;
                        zeus_write_le32(lk->text.data + er.off + 4u, rv64_addi(rd, rs1, 0));
                    }
                    er.rtype = R_RISCV_PCREL_HI20;
                } else {
                    er.rtype = R_RISCV_GOT_HI20;
                }
                break;
            case ZEUS_RELOC_RV64_TLS_GD_HI20:
                er.rtype = R_RISCV_TLS_GD_HI20;
                break;
            case ZEUS_RELOC_RV64_PCREL_LO12_I:
                er.sym_idx = text_sec_sym;
                er.rtype = R_RISCV_PCREL_LO12_I;
                break;
            case ZEUS_RELOC_RV64_PCREL_LO12_S:
                er.sym_idx = text_sec_sym;
                er.rtype = R_RISCV_PCREL_LO12_S;
                break;
            case ZEUS_RELOC_RV64_TPREL_HI20:
                er.rtype = R_RISCV_TPREL_HI20;
                break;
            case ZEUS_RELOC_RV64_TPREL_ADD:
                er.rtype = R_RISCV_TPREL_ADD;
                break;
            case ZEUS_RELOC_RV64_TPREL_LO12_I:
                er.rtype = R_RISCV_TPREL_LO12_I;
                break;
            case ZEUS_RELOC_ARM64_TLSLE_HI12:
                er.rtype = R_AARCH64_TLSLE_ADD_TPREL_HI12;
                break;
            case ZEUS_RELOC_ARM64_TLSLE_LO12:
                er.rtype = R_AARCH64_TLSLE_ADD_TPREL_LO12_NC;
                break;
            case ZEUS_RELOC_ARM64_TLSDESC_ADR_PAGE21:
                er.rtype = R_AARCH64_TLSDESC_ADR_PAGE21;
                break;
            case ZEUS_RELOC_ARM64_TLSDESC_LD64_LO12:
                er.rtype = R_AARCH64_TLSDESC_LD64_LO12;
                break;
            case ZEUS_RELOC_ARM64_TLSDESC_ADD_LO12:
                er.rtype = R_AARCH64_TLSDESC_ADD_LO12;
                break;
            case ZEUS_RELOC_ARM64_TLSDESC_CALL:
                er.rtype = R_AARCH64_TLSDESC_CALL;
                break;
            case ZEUS_RELOC_X86_64_TPOFF32:
                er.rtype = R_X86_64_TPOFF32;
                break;
            case ZEUS_RELOC_X86_64_TLSGD:
                er.rtype = R_X86_64_TLSGD;
                er.addend -= 4;
                break;
            default:
                el_err(lk->diags, "elf_link: unsupported in-memory relocation kind");
                return false;
        }
        if (!el_add_reloc(lk, &er)) { return false; }
    }

    if (obj->init_count > 0u) {
        ZeusObjInitEntry *ctors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        ZeusObjInitEntry *dtors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        if (ctors == NULL || dtors == NULL) { free(ctors); free(dtors); return false; }
        uint32_t ctor_cnt = 0u, dtor_cnt = 0u;
        for (uint32_t i = 0u; i < obj->init_count; i++) {
            if (obj->inits[i].sym_idx >= obj->sym_count) { continue; }
            if (obj->inits[i].is_dtor) { dtors[dtor_cnt++] = obj->inits[i]; }
            else { ctors[ctor_cnt++] = obj->inits[i]; }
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
        for (uint32_t i = 1u; i < dtor_cnt; i++) {
            ZeusObjInitEntry key = dtors[i];
            uint32_t j = i;
            while (j > 0u && dtors[j - 1u].priority > key.priority) {
                dtors[j] = dtors[j - 1u];
                j--;
            }
            dtors[j] = key;
        }
        uint32_t a64_rt = lk->is_x86_64 ? R_X86_64_64
                        : (lk->is_riscv64 ? R_RISCV_64 : R_AARCH64_ABS64);
        for (uint32_t i = 0u; i < ctor_cnt; i++) {
            uint64_t off = lk->init_array.len;
            if (!zeus_buf_push_le64(&lk->init_array, 0u)) { free(ctors); free(dtors); return false; }
            ElReloc er;
            memset(&er, 0, sizeof(er));
            er.sec = ESEC_INIT_ARRAY;
            er.off = off;
            er.obj_idx = obj_idx;
            er.sym_idx = ctors[i].sym_idx;
            er.rtype = a64_rt;
            if (!el_add_reloc(lk, &er)) { free(ctors); free(dtors); return false; }
        }
        for (uint32_t i = 0u; i < dtor_cnt; i++) {
            uint64_t off = lk->fini_array.len;
            if (!zeus_buf_push_le64(&lk->fini_array, 0u)) { free(ctors); free(dtors); return false; }
            ElReloc er;
            memset(&er, 0, sizeof(er));
            er.sec = ESEC_FINI_ARRAY;
            er.off = off;
            er.obj_idx = obj_idx;
            er.sym_idx = dtors[i].sym_idx;
            er.rtype = a64_rt;
            if (!el_add_reloc(lk, &er)) { free(ctors); free(dtors); return false; }
        }
        free(ctors);
        free(dtors);
    }
    return true;
}

/* =========================================================================
 * Input Ingestion: On-Disk ELF64 ET_REL (.o) & Archives (.a)
 * ========================================================================= */

static ElSec classify_elf_sec(const char *name, uint32_t sh_type, uint64_t sh_flags) {
    if ((sh_flags & EL_SHF_ALLOC) == 0u) { return ESEC_NONE; }
    if ((sh_flags & EL_SHF_TLS) != 0u) {
        return (sh_type == EL_SHT_NOBITS) ? ESEC_TBSS : ESEC_TDATA;
    }
    if (sh_type == EL_SHT_INIT_ARRAY || strncmp(name, ".init_array", 11u) == 0) {
        return ESEC_INIT_ARRAY;
    }
    if (sh_type == EL_SHT_FINI_ARRAY || strncmp(name, ".fini_array", 11u) == 0) {
        return ESEC_FINI_ARRAY;
    }
    if (sh_type == EL_SHT_NOBITS) { return ESEC_BSS; }
    if ((sh_flags & EL_SHF_EXECINSTR) != 0u) { return ESEC_TEXT; }
    if ((sh_flags & EL_SHF_WRITE) != 0u || strncmp(name, ".data.rel.ro", 12u) == 0) {
        return ESEC_DATA;
    }
    return ESEC_RODATA;
}

static bool el_range_ok(uint64_t off, uint64_t sz, size_t len) {
    return off <= (uint64_t)len && sz <= (uint64_t)len - off;
}

static bool el_ingest_elf_bytes(ElfLinker *lk, const uint8_t *buf, size_t len, const char *label) {
    if (len < 64u || memcmp(buf, "\x7f" "ELF", 4u) != 0 || buf[4] != 2u || buf[5] != 1u) {
        el_err_sym(lk->diags, "elf_link: not a 64-bit little-endian ELF file:", label);
        return false;
    }
    uint16_t e_type = rd16(buf + 16);
    uint16_t e_machine = rd16(buf + 18);
    uint16_t want_m = lk->is_x86_64 ? EL_EM_X86_64
                    : (lk->is_riscv64 ? EL_EM_RISCV : EL_EM_AARCH64);
    if (e_type != EL_ET_REL || e_machine != want_m) {
        el_err_sym(lk->diags, "elf_link: incompatible ELF ET_REL architecture:", label);
        return false;
    }
    uint64_t shoff = rd64(buf + 40);
    uint16_t shentsize = rd16(buf + 58);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    if (shentsize < 64u || shnum == 0u || shstrndx >= shnum ||
        !el_range_ok(shoff, (uint64_t)shnum * shentsize, len)) {
        el_err_sym(lk->diags, "elf_link: truncated ELF section headers in", label);
        return false;
    }

    const uint8_t *shstr_sh = buf + shoff + (size_t)shstrndx * shentsize;
    uint64_t shstr_off = rd64(shstr_sh + 24);
    uint64_t shstr_sz = rd64(shstr_sh + 32);
    if (!el_range_ok(shstr_off, shstr_sz, len)) { return false; }

    uint32_t obj_idx = el_alloc_obj(lk);
    if (obj_idx == UINT32_MAX) { return false; }
    ElObj *lo = &lk->objs[obj_idx];
    lo->sec_count = shnum;
    lo->sec_maps = (ElSecMap *)calloc(shnum, sizeof(ElSecMap));
    if (lo->sec_maps == NULL) { return false; }

    /* Detect .rodata sections that have relocations -> place in writable ESEC_DATA for PIE! */
    uint8_t *sec_has_relocs = (uint8_t *)calloc(shnum, 1u);
    if (sec_has_relocs == NULL) { return false; }
    uint32_t symtab_si = UINT32_MAX;
    for (uint32_t si = 0u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        uint32_t stype = rd32(sh + 4);
        if (stype == EL_SHT_RELA) {
            uint32_t tgt = rd32(sh + 44);
            if (tgt < shnum) { sec_has_relocs[tgt] = 1u; }
        } else if (stype == EL_SHT_SYMTAB) {
            symtab_si = si;
        }
    }

    /* Pass 1: merge all ALLOC sections */
    for (uint32_t si = 1u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        uint32_t name_off = rd32(sh + 0);
        uint32_t stype = rd32(sh + 4);
        uint64_t sflags = rd64(sh + 8);
        uint64_t soff = rd64(sh + 24);
        uint64_t ssz = rd64(sh + 32);
        uint64_t sal = rd64(sh + 48);
        const char *sname = (name_off < shstr_sz &&
                             memchr(buf + shstr_off + name_off, '\0',
                                    (size_t)(shstr_sz - name_off)) != NULL)
                                ? (const char *)(buf + shstr_off + name_off)
                                : "";
        ElSec dst = classify_elf_sec(sname, stype, sflags);
        if (dst == ESEC_RODATA && sec_has_relocs[si] != 0u) {
            dst = ESEC_DATA;
        }
        if (dst != ESEC_NONE && sal != 0u && !zeus_is_pow2_u64(sal)) {
            free(sec_has_relocs);
            el_err_sym(lk->diags, "elf_link: invalid non-power-of-two section alignment in", label);
            return false;
        }
        if (dst == ESEC_TDATA || dst == ESEC_TBSS) {
            if (sal < 1u) { sal = 1u; }
            if (sal > 4096u) { sal = 4096u; }
            if (sal > lk->tls_align) { lk->tls_align = sal; }
        } else if (dst == ESEC_INIT_ARRAY || dst == ESEC_FINI_ARRAY) { sal = 8u; }
        else if (sal < 64u && dst != ESEC_TEXT) { sal = 64u; }
        else if (sal < 4u) { sal = 4u; }
        if (sal > 4096u) { sal = 4096u; }

        lo->sec_maps[si].dst = dst;
        lo->sec_maps[si].size = ssz;
        if (dst == ESEC_NONE || ssz == 0u) { continue; }
        if (dst == ESEC_BSS) {
            uint64_t aligned = 0u, next_bss = 0u;
            if (ssz > (UINT64_C(1) << 30) ||
                !zeus_align_up_u64(lk->bss_size, sal, &aligned) ||
                !zeus_add_u64(aligned, ssz, &next_bss) ||
                next_bss > (UINT64_C(1) << 30)) {
                free(sec_has_relocs);
                el_err_sym(lk->diags, "elf_link: bss section size overflow in", label);
                return false;
            }
            lo->sec_maps[si].merged_off = aligned;
            lk->bss_size = next_bss;
        } else if (dst == ESEC_TBSS) {
            uint64_t aligned = 0u, next_tbss = 0u;
            if (ssz > (UINT64_C(1) << 30) ||
                !zeus_align_up_u64(lk->tbss_size, sal, &aligned) ||
                !zeus_add_u64(aligned, ssz, &next_tbss) ||
                next_tbss > (UINT64_C(1) << 30)) {
                free(sec_has_relocs);
                el_err_sym(lk->diags, "elf_link: tbss section size overflow in", label);
                return false;
            }
            lo->sec_maps[si].merged_off = aligned;
            lk->tbss_size = next_tbss;
        } else {
            if (!el_range_ok(soff, ssz, len)) {
                free(sec_has_relocs);
                el_err_sym(lk->diags, "elf_link: section data out of bounds in", label);
                return false;
            }
            ZeusBuf *tb = (dst == ESEC_TEXT) ? &lk->text
                       : (dst == ESEC_RODATA ? &lk->rodata
                       : (dst == ESEC_TDATA ? &lk->tdata
                       : (dst == ESEC_INIT_ARRAY ? &lk->init_array
                       : (dst == ESEC_FINI_ARRAY ? &lk->fini_array : &lk->data))));
            if (!zeus_buf_align_zero(tb, (size_t)sal)) { free(sec_has_relocs); return false; }
            lo->sec_maps[si].merged_off = tb->len;
            if (!zeus_buf_push_bytes(tb, buf + soff, (size_t)ssz)) { free(sec_has_relocs); return false; }
        }
    }
    free(sec_has_relocs);

    /* Pass 2: parse .symtab */
    if (symtab_si != UINT32_MAX) {
        const uint8_t *sym_sh = buf + shoff + (size_t)symtab_si * shentsize;
        uint64_t sym_off = rd64(sym_sh + 24);
        uint64_t sym_sz = rd64(sym_sh + 32);
        uint32_t str_si = rd32(sym_sh + 40);
        uint64_t entsz = rd64(sym_sh + 56);
        if (entsz < 24u || str_si >= shnum || !el_range_ok(sym_off, sym_sz, len)) { return false; }
        const uint8_t *str_sh = buf + shoff + (size_t)str_si * shentsize;
        uint64_t str_off = rd64(str_sh + 24);
        uint64_t str_sz = rd64(str_sh + 32);
        if (!el_range_ok(str_off, str_sz, len)) { return false; }

        uint32_t nsyms = (uint32_t)(sym_sz / entsz);
        lo->sym_count = nsyms;
        lo->syms = (ElObjSym *)calloc(nsyms > 0u ? nsyms : 1u, sizeof(ElObjSym));
        if (lo->syms == NULL) { return false; }

        for (uint32_t i = 0u; i < nsyms; i++) {
            const uint8_t *se = buf + sym_off + (size_t)i * entsz;
            uint32_t st_name = rd32(se + 0);
            uint8_t st_info = se[4];
            uint8_t st_other = se[5];
            uint16_t st_shndx = rd16(se + 6);
            uint64_t st_value = rd64(se + 8);
            uint64_t st_size = rd64(se + 16);
            uint8_t bind = st_info >> 4;
            uint8_t stype = st_info & 0xfu;

            ElObjSym *ls = &lo->syms[i];
            ls->gsym_idx = UINT32_MAX;
            if (i == 0u) { continue; }
            const char *sname = "";
            if (st_name < str_sz &&
                memchr(buf + str_off + st_name, '\0', (size_t)(str_sz - st_name)) != NULL) {
                sname = (const char *)(buf + str_off + st_name);
            }
            ls->name = el_strdup(sname);
            if (ls->name == NULL) { return false; }

            if (stype == EL_STT_SECTION && st_shndx < shnum) {
                ls->is_defined = (lo->sec_maps[st_shndx].dst != ESEC_NONE);
                ls->sec = lo->sec_maps[st_shndx].dst;
                ls->off = lo->sec_maps[st_shndx].merged_off;
                continue;
            }
            bool is_ext = (bind == EL_STB_GLOBAL || bind == EL_STB_WEAK);
            ls->is_ext = is_ext;

            if (st_shndx == EL_SHN_COMMON && is_ext) {
                if (st_size > (UINT64_C(1) << 30)) {
                    el_err_sym(lk->diags, "elf_link: common symbol size overflow in", label);
                    return false;
                }
                if (st_value != 0u && !zeus_is_pow2_u64(st_value)) {
                    el_err_sym(lk->diags, "elf_link: invalid non-power-of-two common alignment in", label);
                    return false;
                }
                uint32_t gi = el_gsym_intern(lk, sname);
                if (gi == UINT32_MAX) { return false; }
                ls->gsym_idx = gi;
                ElGlobalSym *gs = &lk->gsyms[gi];
                if (!gs->is_defined) {
                    gs->is_common = true;
                    if (st_size > gs->common_size) { gs->common_size = st_size; }
                    uint32_t al = (uint32_t)(st_value > 0u && st_value <= 4096u ? st_value : 16u);
                    if (al > gs->common_align) { gs->common_align = al; }
                }
                continue;
            }

            if (st_shndx != EL_SHN_UNDEF && st_shndx < shnum &&
                lo->sec_maps[st_shndx].dst != ESEC_NONE) {
                ls->is_defined = true;
                ls->sec = lo->sec_maps[st_shndx].dst;
                ls->off = lo->sec_maps[st_shndx].merged_off + st_value;
            }

            if (is_ext && sname[0] != '\0') {
                uint32_t gi = el_gsym_intern(lk, sname);
                if (gi == UINT32_MAX) { return false; }
                ls->gsym_idx = gi;
                if (stype == EL_STT_TLS) { lk->gsyms[gi].is_tls = true; }
                if (stype == EL_STT_GNU_IFUNC && ls->is_defined) { lk->gsyms[gi].is_ifunc = true; }
                if (ls->is_defined &&
                    !el_register_def(lk, gi, ls->sec, ls->off, bind == EL_STB_WEAK)) {
                    return false;
                }
                if (ls->is_defined && (st_other & 3u) == 2u /* STV_HIDDEN */) {
                    lk->gsyms[gi].is_hidden = true;
                }
                if (!ls->is_defined && bind != EL_STB_WEAK) {
                    lk->gsyms[gi].is_strong_ref = true;
                }
            }
        }
    }

    /* Pass 3: parse all SHT_RELA sections */
    for (uint32_t si = 1u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        if (rd32(sh + 4) != EL_SHT_RELA) { continue; }
        uint32_t tgt_si = rd32(sh + 44);
        if (tgt_si >= shnum || lo->sec_maps[tgt_si].dst == ESEC_NONE ||
            lo->sec_maps[tgt_si].dst == ESEC_BSS || lo->sec_maps[tgt_si].dst == ESEC_TBSS) {
            continue;
        }
        uint64_t roff = rd64(sh + 24);
        uint64_t rsz = rd64(sh + 32);
        uint64_t rents = rd64(sh + 56);
        if (rents < 24u || !el_range_ok(roff, rsz, len)) { return false; }
        uint32_t nrel = (uint32_t)(rsz / rents);
        for (uint32_t ri = 0u; ri < nrel; ri++) {
            const uint8_t *re = buf + roff + (size_t)ri * rents;
            uint64_t r_offset = rd64(re + 0);
            uint64_t r_info = rd64(re + 8);
            int64_t r_addend = (int64_t)rd64(re + 16);
            uint64_t rel_off = 0u;
            if (r_offset > lo->sec_maps[tgt_si].size ||
                !zeus_add_u64(lo->sec_maps[tgt_si].merged_off, r_offset, &rel_off)) {
                el_err_sym(lk->diags, "elf_link: relocation offset out of section bounds in", label);
                return false;
            }
            ElReloc er;
            memset(&er, 0, sizeof(er));
            er.sec = lo->sec_maps[tgt_si].dst;
            er.off = rel_off;
            er.obj_idx = obj_idx;
            er.sym_idx = (uint32_t)(r_info >> 32);
            er.rtype = (uint32_t)(r_info & 0xffffffffu);
            er.addend = r_addend;
            if (!el_add_reloc(lk, &er)) { return false; }
        }
    }
    return true;
}

static bool el_buf_defines_sym(const uint8_t *buf, size_t len, const char *target_sym,
                               const ElfLinker *lk_undef) {
    if (len < 64u || memcmp(buf, "\x7f" "ELF", 4u) != 0 || buf[4] != 2u || buf[5] != 1u) {
        return false;
    }
    if (rd16(buf + 16) != EL_ET_REL) { return false; }
    uint64_t shoff = rd64(buf + 40);
    uint16_t shentsize = rd16(buf + 58);
    uint16_t shnum = rd16(buf + 60);
    if (shentsize < 64u || !el_range_ok(shoff, (uint64_t)shnum * shentsize, len)) { return false; }
    for (uint32_t si = 0u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        if (rd32(sh + 4) != EL_SHT_SYMTAB) { continue; }
        uint64_t soff = rd64(sh + 24);
        uint64_t ssz = rd64(sh + 32);
        uint32_t str_si = rd32(sh + 40);
        uint64_t ents = rd64(sh + 56);
        if (ents < 24u || str_si >= shnum || !el_range_ok(soff, ssz, len)) { return false; }
        const uint8_t *str_sh = buf + shoff + (size_t)str_si * shentsize;
        uint64_t troff = rd64(str_sh + 24);
        uint64_t trsz = rd64(str_sh + 32);
        if (!el_range_ok(troff, trsz, len)) { return false; }
        uint32_t nsyms = (uint32_t)(ssz / ents);
        for (uint32_t i = 1u; i < nsyms; i++) {
            const uint8_t *se = buf + soff + (size_t)i * ents;
            uint8_t bind = se[4] >> 4;
            uint16_t shndx = rd16(se + 6);
            bool is_common_def = (shndx == EL_SHN_COMMON);
            bool is_sec_def = (shndx != EL_SHN_UNDEF && shndx < shnum);
            if ((bind != EL_STB_GLOBAL && bind != EL_STB_WEAK) ||
                (!is_sec_def && !is_common_def)) {
                continue;
            }
            uint32_t st_name = rd32(se);
            if (st_name >= trsz ||
                memchr(buf + troff + st_name, '\0', (size_t)(trsz - st_name)) == NULL) {
                continue;
            }
            const char *sname = (const char *)(buf + troff + st_name);
            if (target_sym != NULL) {
                if (strcmp(sname, target_sym) == 0) { return true; }
            } else if (lk_undef != NULL) {
                uint32_t gi = el_gsym_find(lk_undef, sname);
                if (gi != UINT32_MAX && !lk_undef->gsyms[gi].is_defined &&
                    lk_undef->gsyms[gi].is_strong_ref &&
                    (!is_common_def || !lk_undef->gsyms[gi].is_common)) {
                    return true;
                }
            }
        }
    }
    return false;
}

static bool el_buf_has_init_fini(const uint8_t *buf, size_t len) {
    if (len < 64u || memcmp(buf, "\x7f" "ELF", 4u) != 0 || buf[4] != 2u || buf[5] != 1u) {
        return false;
    }
    if (rd16(buf + 16) != EL_ET_REL) { return false; }
    uint64_t shoff = rd64(buf + 40);
    uint16_t shentsize = rd16(buf + 58);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    if (shentsize < 64u || shnum == 0u || shstrndx >= shnum ||
        !el_range_ok(shoff, (uint64_t)shnum * shentsize, len)) {
        return false;
    }
    const uint8_t *shstr_sh = buf + shoff + (size_t)shstrndx * shentsize;
    uint64_t shstr_off = rd64(shstr_sh + 24);
    uint64_t shstr_sz = rd64(shstr_sh + 32);
    if (!el_range_ok(shstr_off, shstr_sz, len)) { return false; }
    for (uint32_t si = 1u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        uint32_t name_off = rd32(sh + 0);
        uint32_t stype = rd32(sh + 4);
        uint64_t sflags = rd64(sh + 8);
        uint64_t ssz = rd64(sh + 32);
        if (ssz == 0u || (sflags & EL_SHF_ALLOC) == 0u) { continue; }
        if (stype == EL_SHT_INIT_ARRAY || stype == EL_SHT_FINI_ARRAY || stype == 16u) {
            return true;
        }
        if (name_off < shstr_sz &&
            memchr(buf + shstr_off + name_off, '\0', (size_t)(shstr_sz - name_off)) != NULL) {
            const char *sname = (const char *)(buf + shstr_off + name_off);
            if (strncmp(sname, ".init_array", 11u) == 0 ||
                strncmp(sname, ".fini_array", 11u) == 0 ||
                strncmp(sname, ".preinit_array", 14u) == 0 ||
                strncmp(sname, ".ctors", 6u) == 0 ||
                strncmp(sname, ".dtors", 6u) == 0) {
                return true;
            }
        }
    }
    return false;
}

static bool el_enqueue_member(ElfLinker *lk, const uint8_t *data, size_t sz) {
    if (lk->ar_count >= lk->ar_cap) {
        uint32_t nc = lk->ar_cap != 0u ? lk->ar_cap * 2u : 32u;
        ElArMember *nm = (ElArMember *)zeus_realloc_array(lk->ar_members, (size_t)nc, sizeof(ElArMember));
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

static uint8_t *el_read_file(const char *path, size_t *out_len);

static bool el_enqueue_archive(ElfLinker *lk, const uint8_t *buf, size_t len,
                               const char *ar_path, bool is_thin) {
    const uint8_t *longnames = NULL;
    size_t longnames_len = 0u;
    size_t pos = 8u;
    while (pos <= len && len - pos >= 60u) {
        const uint8_t *hdr = buf + pos;
        char sz_str[11];
        memcpy(sz_str, hdr + 48, 10u);
        sz_str[10] = '\0';
        size_t msz = (size_t)strtoull(sz_str, NULL, 10);
        pos += 60u;
        bool is_symtab = (hdr[0] == '/' && hdr[1] == ' ') ||
                         (hdr[0] == '/' && hdr[1] == 'S' && hdr[2] == 'Y' && hdr[3] == 'M');
        bool is_longnames = (hdr[0] == '/' && hdr[1] == '/' && hdr[2] == ' ');
        if (is_symtab || is_longnames) {
            if (!el_range_ok(pos, msz, len)) { break; }
            if (is_longnames) { longnames = buf + pos; longnames_len = msz; }
            pos += msz + (msz & 1u);
            continue;
        }
        if (is_thin) {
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
                if (mname[0] == '/' || ar_path == NULL) {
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
                uint8_t *mbuf = el_read_file(full_p, &mlen);
                if (mbuf == NULL) {
                    el_err_sym(lk->diags, "elf_link: failed to read thin archive member", full_p);
                    return false;
                }
                bool ok = true;
                if (mlen >= 64u && memcmp(mbuf, "\x7f" "ELF", 4u) == 0 && rd16(mbuf + 16) == EL_ET_REL) {
                    ok = el_enqueue_member(lk, mbuf, mlen);
                }
                free(mbuf);
                if (!ok) { return false; }
            }
            continue;
        }
        if (!el_range_ok(pos, msz, len)) { break; }
        const uint8_t *mdata = buf + pos;
        size_t actual_sz = msz;
        if (hdr[0] == '#' && hdr[1] == '1' && hdr[2] == '/') {
            char nl_str[14];
            memcpy(nl_str, hdr + 3, 13u);
            nl_str[13] = '\0';
            size_t nl = (size_t)strtoull(nl_str, NULL, 10);
            if (nl <= actual_sz) { mdata += nl; actual_sz -= nl; }
        }
        if (actual_sz >= 64u && memcmp(mdata, "\x7f" "ELF", 4u) == 0 && rd16(mdata + 16) == EL_ET_REL) {
            if (!el_enqueue_member(lk, mdata, actual_sz)) { return false; }
        }
        pos += msz + (msz & 1u);
    }
    return true;
}

static bool el_resolve_archives(ElfLinker *lk) {
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 0u; i < lk->ar_count; i++) {
            if (lk->ar_members[i].loaded) { continue; }
            if (el_buf_defines_sym(lk->ar_members[i].data, lk->ar_members[i].size, NULL, lk)) {
                lk->ar_members[i].loaded = true;
                if (!el_ingest_elf_bytes(lk, lk->ar_members[i].data,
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
 * Architecture Relocation Patchers
 * ========================================================================= */

static void el_patch_arm64_adrp(uint8_t *slot, uint64_t pc_vm, uint64_t tgt_vm) {
    uint64_t pc_pg = pc_vm & ~UINT64_C(0xfff);
    uint64_t tgt_pg = tgt_vm & ~UINT64_C(0xfff);
    int64_t delta = ((int64_t)(tgt_pg - pc_pg)) >> 12;
    uint32_t insn = rd32(slot);
    uint32_t immlo = (uint32_t)(delta & 3) << 29;
    uint32_t immhi = (uint32_t)((delta >> 2) & 0x7ffff) << 5;
    zeus_write_le32(slot, (insn & 0x9f00001fu) | immlo | immhi);
}

static void el_patch_arm64_lo12(uint8_t *slot, uint64_t tgt_vm, uint32_t shift) {
    uint32_t insn = rd32(slot);
    uint32_t imm12 = (uint32_t)((tgt_vm & 0xfffu) >> shift) & 0xfffu;
    zeus_write_le32(slot, (insn & ~(0xfffu << 10)) | (imm12 << 10));
}

static bool el_patch_arm64_branch26(uint8_t *slot, uint64_t pc_vm, uint64_t tgt_vm) {
    int64_t diff = (int64_t)(tgt_vm - pc_vm);
    if ((diff & 3) != 0 || diff < -(INT64_C(1) << 27) || diff >= (INT64_C(1) << 27)) {
        return false;
    }
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03ffffff);
    zeus_write_le32(slot, (rd32(slot) & 0xfc000000u) | imm26);
    return true;
}

static uint32_t el_shstr_add(ZeusBuf *b, const char *s) {
    uint32_t off = (uint32_t)b->len;
    (void)zeus_buf_push_bytes(b, s, strlen(s) + 1u);
    return off;
}

static bool push_phdr(ZeusBuf *b, uint32_t type, uint32_t flags, uint64_t off,
                      uint64_t vaddr, uint64_t filesz, uint64_t memsz, uint64_t align) {
    return zeus_buf_push_le32(b, type) &&
           zeus_buf_push_le32(b, flags) &&
           zeus_buf_push_le64(b, off) &&
           zeus_buf_push_le64(b, vaddr) &&
           zeus_buf_push_le64(b, vaddr) &&
           zeus_buf_push_le64(b, filesz) &&
           zeus_buf_push_le64(b, memsz) &&
           zeus_buf_push_le64(b, align);
}

static bool push_shdr(ZeusBuf *b, uint32_t name, uint32_t type, uint64_t flags,
                      uint64_t addr, uint64_t off, uint64_t size,
                      uint32_t link, uint32_t info, uint64_t align, uint64_t entsz) {
    return zeus_buf_push_le32(b, name) &&
           zeus_buf_push_le32(b, type) &&
           zeus_buf_push_le64(b, flags) &&
           zeus_buf_push_le64(b, addr) &&
           zeus_buf_push_le64(b, off) &&
           zeus_buf_push_le64(b, size) &&
           zeus_buf_push_le32(b, link) &&
           zeus_buf_push_le32(b, info) &&
           zeus_buf_push_le64(b, align) &&
           zeus_buf_push_le64(b, entsz);
}

/* =========================================================================
 * GNU Symbol Versioning Scanner (.so DT_VERDEF/DT_VERSYM -> DT_VERNEED)
 * ========================================================================= */

typedef struct ElVerSymEntry {
    char *sym_name;
    char *soname;
    char *ver_name;
    uint32_t sym_hash;
    uint32_t ver_hash;
    uint64_t sym_size;
    bool is_object;
} ElVerSymEntry;

typedef struct ElVerMap {
    ElVerSymEntry *entries;
    uint32_t count;
    uint32_t cap;
    uint32_t *ht;
    uint32_t ht_cap;
} ElVerMap;

static void el_vermap_free(ElVerMap *vm) {
    for (uint32_t i = 0u; i < vm->count; i++) {
        free(vm->entries[i].sym_name);
        free(vm->entries[i].soname);
        free(vm->entries[i].ver_name);
    }
    free(vm->entries);
    free(vm->ht);
    memset(vm, 0, sizeof(*vm));
}

static uint32_t el_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

static const ElVerSymEntry *el_vermap_find(const ElVerMap *vm, const char *sym) {
    if (vm->ht_cap == 0u) { return NULL; }
    uint32_t h = el_hash(sym);
    uint32_t mask = vm->ht_cap - 1u;
    uint32_t pos = h & mask;
    while (vm->ht[pos] != 0u) {
        uint32_t idx = vm->ht[pos] - 1u;
        if (vm->entries[idx].sym_hash == h && strcmp(vm->entries[idx].sym_name, sym) == 0) {
            return &vm->entries[idx];
        }
        pos = (pos + 1u) & mask;
    }
    return NULL;
}

static bool el_vermap_rehash(ElVerMap *vm, uint32_t nc) {
    uint32_t *ht = (uint32_t *)calloc(nc, sizeof(uint32_t));
    if (ht == NULL) { return false; }
    uint32_t mask = nc - 1u;
    for (uint32_t i = 0u; i < vm->count; i++) {
        uint32_t pos = vm->entries[i].sym_hash & mask;
        while (ht[pos] != 0u) { pos = (pos + 1u) & mask; }
        ht[pos] = i + 1u;
    }
    free(vm->ht);
    vm->ht = ht;
    vm->ht_cap = nc;
    return true;
}

static bool el_vermap_add(ElVerMap *vm, const char *sym, const char *soname,
                          const char *ver, uint32_t ver_hash,
                          uint64_t sym_size, bool is_object) {
    if (sym == NULL || sym[0] == '\0' || soname == NULL || soname[0] == '\0') {
        return true;
    }
    if (el_vermap_find(vm, sym) != NULL) { return true; }
    if (vm->ht_cap == 0u || (vm->count + 1u) * 2u >= vm->ht_cap) {
        uint32_t nc = vm->ht_cap != 0u ? vm->ht_cap * 2u : 512u;
        if (!el_vermap_rehash(vm, nc)) { return false; }
    }
    if (vm->count >= vm->cap) {
        uint32_t nc = vm->cap != 0u ? vm->cap * 2u : 256u;
        ElVerSymEntry *ne = (ElVerSymEntry *)zeus_realloc_array(vm->entries, (size_t)nc,
                                                               sizeof(ElVerSymEntry));
        if (ne == NULL) { return false; }
        vm->entries = ne;
        vm->cap = nc;
    }
    char *sn = el_strdup(sym);
    char *dn = el_strdup(soname);
    char *vn = (ver != NULL && ver[0] != '\0') ? el_strdup(ver) : NULL;
    if (sn == NULL || dn == NULL || (ver != NULL && ver[0] != '\0' && vn == NULL)) {
        free(sn); free(dn); free(vn); return false;
    }
    uint32_t idx = vm->count++;
    uint32_t h = el_hash(sym);
    vm->entries[idx].sym_name = sn;
    vm->entries[idx].soname = dn;
    vm->entries[idx].ver_name = vn;
    vm->entries[idx].sym_hash = h;
    vm->entries[idx].ver_hash = (vn != NULL) ? ((ver_hash != 0u) ? ver_hash : elf_sysv_hash(vn)) : 0u;
    vm->entries[idx].sym_size = sym_size;
    vm->entries[idx].is_object = is_object;
    uint32_t mask = vm->ht_cap - 1u;
    uint32_t pos = h & mask;
    while (vm->ht[pos] != 0u) { pos = (pos + 1u) & mask; }
    vm->ht[pos] = idx + 1u;
    return true;
}

static bool el_scan_so_versions_bytes(const uint8_t *buf, size_t len, const char *fallback_soname,
                                      ElVerMap *vm, char *out_soname, size_t out_soname_cap) {
    if (out_soname != NULL && out_soname_cap > 0u) { out_soname[0] = '\0'; }
    if (len < 64u || memcmp(buf, "\x7f" "ELF", 4u) != 0 || buf[4] != 2u || buf[5] != 1u) {
        return false;
    }
    if (rd16(buf + 16u) != EL_ET_DYN) { return false; }
    uint64_t shoff = rd64(buf + 40u);
    uint16_t shentsize = rd16(buf + 58u);
    uint16_t shnum = rd16(buf + 60u);
    if (shentsize < 64u || shnum == 0u || shoff > len ||
        (uint64_t)shnum * (uint64_t)shentsize > len - shoff) {
        return true;
    }

    uint32_t dynsym_si = 0u, versym_si = 0u, verdef_si = 0u, dyn_si = 0u;
    for (uint32_t si = 1u; si < shnum; si++) {
        const uint8_t *sh = buf + shoff + (size_t)si * shentsize;
        uint32_t stype = rd32(sh + 4u);
        if (stype == EL_SHT_DYNSYM) { dynsym_si = si; }
        else if (stype == EL_SHT_GNU_VERSYM) { versym_si = si; }
        else if (stype == EL_SHT_GNU_VERDEF) { verdef_si = si; }
        else if (stype == EL_SHT_DYNAMIC) { dyn_si = si; }
    }
    if (dynsym_si == 0u) { return true; }

    const uint8_t *ds_sh = buf + shoff + (size_t)dynsym_si * shentsize;
    uint64_t ds_off = rd64(ds_sh + 24u), ds_sz = rd64(ds_sh + 32u);
    uint32_t str_si = rd32(ds_sh + 40u);
    uint64_t ds_ent = rd64(ds_sh + 56u);
    if (ds_ent < 24u || ds_off > len || ds_sz > len - ds_off || str_si >= shnum) { return true; }

    const uint8_t *st_sh = buf + shoff + (size_t)str_si * shentsize;
    uint64_t st_off = rd64(st_sh + 24u), st_sz = rd64(st_sh + 32u);
    if (st_off > len || st_sz > len - st_off) { return true; }

    const char *soname = fallback_soname;
    if (dyn_si != 0u) {
        const uint8_t *dn_sh = buf + shoff + (size_t)dyn_si * shentsize;
        uint64_t dn_off = rd64(dn_sh + 24u), dn_sz = rd64(dn_sh + 32u);
        if (dn_off <= len && dn_sz <= len - dn_off) {
            for (uint64_t p = 0u; p + 16u <= dn_sz; p += 16u) {
                uint64_t tag = rd64(buf + dn_off + p);
                uint64_t val = rd64(buf + dn_off + p + 8u);
                if (tag == EL_DT_NULL) { break; }
                if (tag == EL_DT_SONAME && val < st_sz &&
                    memchr(buf + st_off + val, '\0', (size_t)(st_sz - val)) != NULL) {
                    soname = (const char *)(buf + st_off + val);
                    break;
                }
            }
        }
    }
    if (out_soname != NULL && out_soname_cap > 1u && soname != NULL && soname[0] != '\0') {
        (void)snprintf(out_soname, out_soname_cap, "%s", soname);
    }
    if (soname == NULL || soname[0] == '\0') {
        return true;
    }

    const char *vnames[512];
    uint32_t vhashes[512];
    memset(vnames, 0, sizeof(vnames));
    memset(vhashes, 0, sizeof(vhashes));
    uint64_t vs_off = 0u, vs_sz = 0u;
    bool has_ver_tbl = false;

    if (versym_si != 0u && verdef_si != 0u) {
        const uint8_t *vs_sh = buf + shoff + (size_t)versym_si * shentsize;
        vs_off = rd64(vs_sh + 24u); vs_sz = rd64(vs_sh + 32u);
        const uint8_t *vd_sh = buf + shoff + (size_t)verdef_si * shentsize;
        uint64_t vd_off = rd64(vd_sh + 24u), vd_sz = rd64(vd_sh + 32u);
        if (vs_off <= len && vs_sz <= len - vs_off && vd_off <= len && vd_sz <= len - vd_off) {
            has_ver_tbl = true;
            /* Parse SHT_GNU_VERDEF entries: vd_ndx -> (ver_name, vd_hash) */
            uint64_t vp = 0u;
            for (uint32_t guard = 0u; guard < 1024u && vp + 20u <= vd_sz; guard++) {
                const uint8_t *vd = buf + vd_off + vp;
                uint16_t vd_flags = rd16(vd + 2u);
                uint16_t vd_ndx = rd16(vd + 4u);
                uint32_t vd_hash = rd32(vd + 8u);
                uint32_t vd_aux = rd32(vd + 12u);
                uint32_t vd_next = rd32(vd + 16u);
                if ((vd_flags & 1u) == 0u && vd_ndx >= 2u && vd_ndx < 512u &&
                    vp + (uint64_t)vd_aux + 8u <= vd_sz) {
                    uint32_t vda_name = rd32(buf + vd_off + vp + vd_aux);
                    if (vda_name < st_sz &&
                        memchr(buf + st_off + vda_name, '\0', (size_t)(st_sz - vda_name)) != NULL) {
                        vnames[vd_ndx] = (const char *)(buf + st_off + vda_name);
                        vhashes[vd_ndx] = vd_hash;
                    }
                }
                if (vd_next == 0u || (uint64_t)vd_next > vd_sz - vp) { break; }
                vp += vd_next;
            }
        }
    }

    uint64_t nsyms = ds_sz / ds_ent;
    for (uint64_t i = 1u; i < nsyms; i++) {
        const uint8_t *se = buf + ds_off + i * ds_ent;
        uint32_t st_name = rd32(se);
        uint8_t st_info = se[4];
        uint16_t st_shndx = rd16(se + 6u);
        if (st_shndx == EL_SHN_UNDEF || (st_info >> 4) == EL_STB_LOCAL) { continue; }
        const char *ver_str = NULL;
        uint32_t ver_h = 0u;
        if (has_ver_tbl && (i * 2u + 2u) <= vs_sz) {
            uint16_t vs = rd16(buf + vs_off + i * 2u);
            if ((vs & 0x8000u) != 0u) { continue; } /* hidden non-default version */
            uint16_t vndx = (uint16_t)(vs & 0x7fffu);
            if (vndx >= 2u && vndx < 512u && vnames[vndx] != NULL) {
                ver_str = vnames[vndx];
                ver_h = vhashes[vndx];
            }
        }
        if (st_name >= st_sz ||
            memchr(buf + st_off + st_name, '\0', (size_t)(st_sz - st_name)) == NULL) {
            continue;
        }
        const char *sname = (const char *)(buf + st_off + st_name);
        uint64_t st_size = rd64(se + 16u);
        bool is_obj = ((st_info & 0xfu) == EL_STT_OBJECT);
        if (!el_vermap_add(vm, sname, soname, ver_str, ver_h, st_size, is_obj)) { return false; }
    }
    return true;
}

static const char *const *el_sys_lib_dirs(ElArch arch) {
    static const char *const dirs_arm64[6] = {
        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
        "/lib64", "/usr/lib64", "/lib", "/usr/lib"
    };
    static const char *const dirs_x64[6] = {
        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
        "/lib64", "/usr/lib64", "/lib", "/usr/lib"
    };
    static const char *const dirs_rv64[6] = {
        "/usr/riscv64-linux-gnu/lib", "/lib/riscv64-linux-gnu",
        "/usr/lib/riscv64-linux-gnu", "/lib64", "/lib", "/usr/lib"
    };
    if (arch == EL_ARCH_X86_64) { return dirs_x64; }
    if (arch == EL_ARCH_RISCV64) { return dirs_rv64; }
    return dirs_arm64;
}

static bool el_ingest_input_path(ElfLinker *lk, const char *path, bool do_obj_gc,
                                 ElArch arch, ElVerMap *vermap,
                                 char **so_needed_names, uint32_t *so_needed_cnt,
                                 uint32_t script_depth);

static bool el_probe_script_dir(const char *dir, size_t dlen, const ZeusLdScriptEntry *e,
                                char *out_path, size_t out_cap) {
    if (e->is_lib && !e->is_exact) {
        static const char *const k_exts[2] = { ".so", ".a" };
        for (size_t k = 0u; k < 2u; k++) {
            int n = snprintf(out_path, out_cap, "%.*s/lib%s%s", (int)dlen, dir, e->path, k_exts[k]);
            if (n > 0 && (size_t)n < out_cap) {
                FILE *fp = fopen(out_path, "rb");
                if (fp != NULL) { fclose(fp); return true; }
            }
        }
        return false;
    }
    int n = snprintf(out_path, out_cap, "%.*s/%s", (int)dlen, dir, e->path);
    if (n > 0 && (size_t)n < out_cap) {
        FILE *fp = fopen(out_path, "rb");
        if (fp != NULL) { fclose(fp); return true; }
    }
    return false;
}

static bool el_resolve_script_entry(const char *script_path, const ZeusLdScript *script,
                                    const ZeusLdScriptEntry *e, ElArch arch,
                                    char *out_path, size_t out_cap) {
    if (e == NULL || e->path == NULL || e->path[0] == '\0') { return false; }
    if (!e->is_lib && e->path[0] == '/') {
        if (strlen(e->path) + 1u > out_cap) { return false; }
        strcpy(out_path, e->path);
        return true;
    }
    /* 1. Try relative to the linker script's directory */
    if (script_path != NULL) {
        const char *slash = strrchr(script_path, '/');
        if (slash != NULL) {
            size_t dlen = (size_t)(slash - script_path);
            if (el_probe_script_dir(script_path, dlen, e, out_path, out_cap)) { return true; }
        }
    }
    /* 2. Try script SEARCH_DIR(...) entries */
    if (script != NULL) {
        for (uint32_t i = 0u; i < script->search_dir_count; i++) {
            const char *sd = script->search_dirs[i];
            if (sd != NULL && el_probe_script_dir(sd, strlen(sd), e, out_path, out_cap)) {
                return true;
            }
        }
    }
    /* 3. Try system library search directories */
    const char *const *dirs = el_sys_lib_dirs(arch);
    for (size_t i = 0u; i < 6u; i++) {
        if (el_probe_script_dir(dirs[i], strlen(dirs[i]), e, out_path, out_cap)) {
            return true;
        }
    }
    if (!e->is_lib && strlen(e->path) + 1u <= out_cap) {
        strcpy(out_path, e->path);
        return true;
    }
    return false;
}

static bool el_ingest_linker_script(ElfLinker *lk, const uint8_t *fbytes, size_t flen,
                                    const char *script_path, bool do_obj_gc, ElArch arch,
                                    ElVerMap *vermap, char **so_needed_names,
                                    uint32_t *so_needed_cnt, uint32_t script_depth) {
    if (script_depth >= 8u) {
        el_err_sym(lk->diags, "elf_link: linker script recursion limit exceeded", script_path);
        return false;
    }
    ZeusLdScript script;
    if (!zeus_ld_script_parse(fbytes, flen, &script)) {
        el_err_sym(lk->diags, "elf_link: unrecognized linker script", script_path);
        return false;
    }
    bool ok = true;
    for (uint32_t i = 0u; i < script.entry_count && ok; i++) {
        char resolved[1024];
        if (el_resolve_script_entry(script_path, &script, &script.entries[i],
                                    arch, resolved, sizeof(resolved))) {
            FILE *chk = fopen(resolved, "rb");
            if (chk != NULL) {
                fclose(chk);
                if (!el_ingest_input_path(lk, resolved, do_obj_gc, arch, vermap,
                                          so_needed_names, so_needed_cnt,
                                          script_depth + 1u)) {
                    ok = false;
                }
            }
        }
    }
    zeus_ld_script_free(&script);
    return ok;
}

static bool el_ingest_input_path(ElfLinker *lk, const char *path, bool do_obj_gc,
                                 ElArch arch, ElVerMap *vermap,
                                 char **so_needed_names, uint32_t *so_needed_cnt,
                                 uint32_t script_depth) {
    size_t flen = 0u;
    uint8_t *fbytes = el_read_file(path, &flen);
    if (fbytes == NULL) {
        el_err_sym(lk->diags, "elf_link: failed to read input file", path);
        return false;
    }
    bool res = false;
    if (flen >= 8u && (memcmp(fbytes, "!<arch>\n", 8u) == 0 ||
                       memcmp(fbytes, "!<thin>\n", 8u) == 0)) {
        res = el_enqueue_archive(lk, fbytes, flen, path, memcmp(fbytes, "!<thin>\n", 8u) == 0);
    } else if (flen >= 64u && memcmp(fbytes, "\x7f" "ELF", 4u) == 0 &&
               fbytes[4] == 2u && rd16(fbytes + 16u) == EL_ET_DYN) {
        char sn_buf[256];
        const char *base_sn = path;
        for (const char *q = base_sn; *q != '\0'; q++) { if (*q == '/') { base_sn = q + 1; } }
        res = el_scan_so_versions_bytes(fbytes, flen, base_sn, vermap, sn_buf, sizeof(sn_buf));
        const char *add_sn = (sn_buf[0] != '\0') ? sn_buf : base_sn;
        if (res && *so_needed_cnt < 32u) {
            bool dup = false;
            for (uint32_t k = 0u; k < *so_needed_cnt; k++) {
                if (strcmp(so_needed_names[k], add_sn) == 0) { dup = true; break; }
            }
            if (!dup) {
                so_needed_names[(*so_needed_cnt)++] = el_strdup(add_sn);
            }
        }
    } else if (zeus_ld_script_is_ascii(fbytes, flen)) {
        res = el_ingest_linker_script(lk, fbytes, flen, path, do_obj_gc, arch,
                                      vermap, so_needed_names, so_needed_cnt, script_depth);
    } else if (do_obj_gc &&
               !el_buf_defines_sym(fbytes, flen, "main", NULL) &&
               !el_buf_defines_sym(fbytes, flen, "_start", NULL) &&
               !el_buf_defines_sym(fbytes, flen, "_start_c", NULL) &&
               !el_buf_has_init_fini(fbytes, flen)) {
        res = el_enqueue_member(lk, fbytes, flen);
    } else {
        res = el_ingest_elf_bytes(lk, fbytes, flen, path);
    }
    free(fbytes);
    return res;
}

static bool el_scan_needed_so_file_ex(const char *lib_name, ElArch arch, ElVerMap *vm,
                                      char *out_soname, size_t out_soname_cap,
                                      uint32_t depth);

static bool el_scan_so_or_script_bytes(const uint8_t *fb, size_t flen, const char *path,
                                       const char *fallback_name, ElArch arch, ElVerMap *vm,
                                       char *out_soname, size_t out_soname_cap, uint32_t depth) {
    if (zeus_ld_script_is_ascii(fb, flen)) {
        if (depth >= 8u) { return false; }
        ZeusLdScript script;
        if (!zeus_ld_script_parse(fb, flen, &script)) { return false; }
        bool any_ok = false;
        for (uint32_t i = 0u; i < script.entry_count; i++) {
            char resolved[1024];
            if (el_resolve_script_entry(path, &script, &script.entries[i],
                                        arch, resolved, sizeof(resolved))) {
                char tmp_sn[256];
                tmp_sn[0] = '\0';
                if (el_scan_needed_so_file_ex(resolved, arch, vm,
                                              tmp_sn, sizeof(tmp_sn), depth + 1u)) {
                    if (!any_ok && out_soname != NULL && out_soname_cap > 0u && tmp_sn[0] != '\0') {
                        (void)snprintf(out_soname, out_soname_cap, "%s", tmp_sn);
                    }
                    any_ok = true;
                }
            }
        }
        zeus_ld_script_free(&script);
        return any_ok;
    }
    return el_scan_so_versions_bytes(fb, flen, fallback_name, vm, out_soname, out_soname_cap);
}

static bool el_scan_needed_so_file_ex(const char *lib_name, ElArch arch, ElVerMap *vm,
                                      char *out_soname, size_t out_soname_cap,
                                      uint32_t depth) {
    if (out_soname != NULL && out_soname_cap > 0u) { out_soname[0] = '\0'; }
    if (lib_name == NULL || lib_name[0] == '\0') { return false; }
    const char *const *dirs = el_sys_lib_dirs(arch);
    if (strchr(lib_name, '/') != NULL) {
        size_t flen = 0u;
        uint8_t *fb = el_read_file(lib_name, &flen);
        if (fb != NULL) {
            const char *base_sn = lib_name;
            for (const char *q = base_sn; *q != '\0'; q++) { if (*q == '/') { base_sn = q + 1; } }
            bool ok_so = el_scan_so_or_script_bytes(fb, flen, lib_name, base_sn, arch, vm,
                                                    out_soname, out_soname_cap, depth);
            free(fb);
            return ok_so;
        }
        return false;
    }
    char path[512];
    for (size_t i = 0u; i < 6u; i++) {
        (void)snprintf(path, sizeof(path), "%s/%s", dirs[i], lib_name);
        size_t flen = 0u;
        uint8_t *fb = el_read_file(path, &flen);
        if (fb != NULL) {
            bool ok_so = el_scan_so_or_script_bytes(fb, flen, path, lib_name, arch, vm,
                                                    out_soname, out_soname_cap, depth);
            free(fb);
            return ok_so;
        }
    }
    return false;
}

static bool el_scan_needed_so_file(const char *lib_name, ElArch arch, ElVerMap *vm,
                                   char *out_soname, size_t out_soname_cap) {
    return el_scan_needed_so_file_ex(lib_name, arch, vm, out_soname, out_soname_cap, 0u);
}

/* =========================================================================
 * Main Native ELF64 Dynamic PIE / Shared-Object Linker
 * ========================================================================= */

static bool el_is_libgcc_helper(const char *name) {
    if (name == NULL || strncmp(name, "__", 2u) != 0) { return false; }
    if (strcmp(name, "__clear_cache") == 0) { return true; }
    static const char *const k_tf_syms[] = {
        "__addtf3", "__subtf3", "__multf3", "__divtf3", "__negtf2",
        "__eqtf2", "__netf2", "__lttf2", "__letf2", "__gttf2", "__getf2", "__unordtf2",
        "__floatsitf", "__floatunsitf", "__floatditf", "__floatunditf",
        "__floattitf", "__floatuntitf",
        "__fixtfsi", "__fixunstfsi", "__fixtfdi", "__fixunstfdi",
        "__fixtfti", "__fixunstfti",
        "__extendsftf2", "__extenddftf2", "__trunctfsf2", "__trunctfdf2",
        "__powitf2"
    };
    for (size_t i = 0u; i < sizeof(k_tf_syms) / sizeof(k_tf_syms[0]); i++) {
        if (strcmp(name, k_tf_syms[i]) == 0) { return true; }
    }
    return false;
}

/* Allocate a .bss COPY relocation slot for a shared-library global object and emit
 * canonical glibc alias symbols (e.g. __environ / environ / _environ) at the exact
 * same .bss address so libc.so.6's GOT resolves the canonical symbol to the copy slot. */
static bool el_setup_copy_reloc(ElfLinker *lk, const ElVerMap *vermap,
                                uint32_t gi, const ElVerSymEntry *ve,
                                uint32_t *io_copy_relas, ZeusDiagList *diags) {
    uint64_t aligned = 0u, next_bss = 0u;
    if (!zeus_align_up_u64(lk->bss_size, 16u, &aligned) ||
        !zeus_add_u64(aligned, ve->sym_size, &next_bss) ||
        next_bss > (UINT64_C(1) << 30)) {
        el_err(diags, "elf_link: COPY relocation .bss overflow");
        return false;
    }

    static const char *const k_copy_alias_families[4][3] = {
        { "__environ",  "environ",  "_environ" },
        { "__timezone", "timezone", NULL       },
        { "__daylight", "daylight", NULL       },
        { "__tzname",   "tzname",   NULL       }
    };
    const char *const *family = NULL;
    for (size_t fi = 0u; fi < 4u && family == NULL; fi++) {
        for (size_t mi = 0u; mi < 3u && k_copy_alias_families[fi][mi] != NULL; mi++) {
            if (strcmp(lk->gsyms[gi].name, k_copy_alias_families[fi][mi]) == 0) {
                family = k_copy_alias_families[fi];
                break;
            }
        }
    }

    uint32_t primary_gi = gi;
    if (family != NULL && strcmp(lk->gsyms[gi].name, family[0]) != 0) {
        const ElVerSymEntry *cve = el_vermap_find(vermap, family[0]);
        if (cve != NULL && cve->is_object && cve->sym_size == ve->sym_size) {
            uint32_t cgi = el_gsym_intern(lk, family[0]);
            if (cgi == UINT32_MAX) { return false; }
            if (!lk->gsyms[cgi].is_defined) {
                primary_gi = cgi;
            }
        }
    }

    lk->gsyms[primary_gi].is_defined = true;
    lk->gsyms[primary_gi].is_copy_reloc = true;
    lk->gsyms[primary_gi].is_copy_alias = false;
    lk->gsyms[primary_gi].is_weak = false;
    lk->gsyms[primary_gi].is_hidden = false;
    lk->gsyms[primary_gi].force_dynsym = true;
    lk->gsyms[primary_gi].sec = ESEC_BSS;
    lk->gsyms[primary_gi].off = aligned;
    lk->gsyms[primary_gi].sym_size = ve->sym_size;

    if (family != NULL) {
        const char *primary_name = lk->gsyms[primary_gi].name;
        for (size_t mi = 0u; mi < 3u && family[mi] != NULL; mi++) {
            if (strcmp(primary_name, family[mi]) == 0) { continue; }
            uint32_t agi = el_gsym_intern(lk, family[mi]);
            if (agi == UINT32_MAX) { return false; }
            if (!lk->gsyms[agi].is_defined) {
                lk->gsyms[agi].is_defined = true;
                lk->gsyms[agi].is_copy_reloc = false;
                lk->gsyms[agi].is_copy_alias = true;
                lk->gsyms[agi].is_weak = (mi != 0u);
                lk->gsyms[agi].is_hidden = false;
                lk->gsyms[agi].force_dynsym = true;
                lk->gsyms[agi].sec = ESEC_BSS;
                lk->gsyms[agi].off = aligned;
                lk->gsyms[agi].sym_size = ve->sym_size;
            }
        }
    }

    lk->bss_size = next_bss;
    (*io_copy_relas)++;
    return true;
}

bool zeus_link_elf(const ZeusElfLinkOptions *opts, ZeusDiagList *diags) {
    ZEUS_ASSERT(opts != NULL && opts->out_path != NULL && diags != NULL);

    ZeusLtoResult lto_res;
    memset(&lto_res, 0, sizeof(lto_res));
    ZeusElfLinkOptions eff_opts = *opts;
    const ZeusTarget *lto_tgt = zeus_target_get(opts->is_riscv64 ? ZEUS_TARGET_RISCV64_LINUX
                                                               : (opts->is_x86_64 ? ZEUS_TARGET_X86_64_LINUX
                                                                                  : ZEUS_TARGET_ARM64_LINUX));
    if (!zeus_lto_process_inputs(lto_tgt, opts->is_shared, ZEUS_OPT_O2,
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

    ElArch arch = opts->is_riscv64 ? EL_ARCH_RISCV64
                : (opts->is_x86_64 ? EL_ARCH_X86_64 : EL_ARCH_ARM64);
    const bool is_static = opts->is_static && !opts->is_shared;
    const uint64_t base_vaddr = is_static ? UINT64_C(0x400000) : 0u;
    ElfLinker lk;
    el_init(&lk, diags, arch, opts->is_shared);
    const uint64_t page_size = (arch == EL_ARCH_ARM64) ? EL_PAGE_ARM64
                             : (arch == EL_ARCH_RISCV64 ? EL_PAGE_RISCV64 : EL_PAGE_X86_64);
    const uint64_t plt_entry_sz = (arch == EL_ARCH_X86_64) ? 6u : 12u;

    bool ok = false;
    uint32_t *rv_hi20_ht = NULL;
    uint32_t rv_hi20_cap = 0u;
    ElVerMap vermap;
    memset(&vermap, 0, sizeof(vermap));
    char *so_needed_names[32];
    uint32_t so_needed_cnt = 0u;
    ZeusBuf out, dynstr, dynsym, hashtab, rela_dyn, plt_buf, dynamic_buf, shstrtab;
    ZeusBuf versym_buf, verneed_buf;
    ZeusBuf eh_buf, dbg_line_buf, dbg_info_buf, dbg_abbrev_buf;
    zeus_buf_init(&out);      zeus_buf_init(&dynstr);   zeus_buf_init(&dynsym);
    zeus_buf_init(&hashtab);  zeus_buf_init(&rela_dyn); zeus_buf_init(&plt_buf);
    zeus_buf_init(&dynamic_buf); zeus_buf_init(&shstrtab);
    zeus_buf_init(&versym_buf); zeus_buf_init(&verneed_buf);
    zeus_buf_init(&eh_buf); zeus_buf_init(&dbg_line_buf);
    zeus_buf_init(&dbg_info_buf); zeus_buf_init(&dbg_abbrev_buf);

    /* 1. Ingest all inputs (.o, .a, .so, and GNU ld ASCII linker scripts) */
    for (size_t i = 0u; i < opts->in_mem_obj_count; i++) {
        if (!el_ingest_in_mem(&lk, opts->in_mem_objs[i])) { goto cleanup; }
    }
    bool do_obj_gc = opts->gc_sections && !opts->is_shared && (opts->input_path_count > 1u);
    for (size_t i = 0u; i < opts->input_path_count; i++) {
        if (!el_ingest_input_path(&lk, opts->input_paths[i], do_obj_gc, arch,
                                  &vermap, so_needed_names, &so_needed_cnt, 0u)) {
            goto cleanup;
        }
    }
    if (lk.ar_count > 0u && !el_resolve_archives(&lk)) { goto cleanup; }

    /* Auto-pull glibc libc_nonshared.a on demand when nonshared libc stubs
     * (atexit, at_quick_exit, pthread_atfork, __stack_chk_fail_local) are referenced. */
    if (!is_static) {
        bool need_nonshared = false;
        for (uint32_t i = 0u; i < lk.gsym_count && !need_nonshared; i++) {
            const ElGlobalSym *gs = &lk.gsyms[i];
            if (gs->is_defined || gs->name == NULL) { continue; }
            if (strcmp(gs->name, "atexit") == 0 ||
                strcmp(gs->name, "at_quick_exit") == 0 ||
                strcmp(gs->name, "pthread_atfork") == 0 ||
                strcmp(gs->name, "__pthread_atfork") == 0 ||
                strcmp(gs->name, "__stack_chk_fail_local") == 0) {
                need_nonshared = true;
            }
        }
        if (need_nonshared) {
            const char *const *ns_dirs = el_sys_lib_dirs(arch);
            for (size_t di = 0u; di < 6u; di++) {
                char nspath[512];
                (void)snprintf(nspath, sizeof(nspath), "%s/libc_nonshared.a", ns_dirs[di]);
                size_t nslen = 0u;
                uint8_t *nsbytes = el_read_file(nspath, &nslen);
                if (nsbytes != NULL) {
                    bool ok_ns = (nslen >= 8u && (memcmp(nsbytes, "!<arch>\n", 8u) == 0 ||
                                                  memcmp(nsbytes, "!<thin>\n", 8u) == 0))
                                     ? (el_enqueue_archive(&lk, nsbytes, nslen, nspath,
                                                           memcmp(nsbytes, "!<thin>\n", 8u) == 0) &&
                                        el_resolve_archives(&lk))
                                     : true;
                    free(nsbytes);
                    if (!ok_ns) { goto cleanup; }
                    break;
                }
            }
        }
    }

    /* Define CRT-provided __dso_handle in .bss if referenced and still undefined
     * (e.g. pulled in by glibc libc_nonshared.a's atexit.oS / pthread_atfork.oS). */
    {
        uint32_t dso_gi = el_gsym_find(&lk, "__dso_handle");
        if (dso_gi != UINT32_MAX && !lk.gsyms[dso_gi].is_defined) {
            lk.bss_size = align64(lk.bss_size, 8u);
            lk.gsyms[dso_gi].is_defined = true;
            lk.gsyms[dso_gi].sec = ESEC_BSS;
            lk.gsyms[dso_gi].off = lk.bss_size;
            lk.bss_size += 8u;
        }
    }

    /* Finalize tentative/common symbols into .bss */
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        ElGlobalSym *gs = &lk.gsyms[i];
        if (!gs->is_defined && gs->is_common) {
            uint64_t cal = gs->common_align > 0u ? (uint64_t)gs->common_align : 16u;
            uint64_t aligned = 0u, next_bss = 0u;
            if (!zeus_align_up_u64(lk.bss_size, cal, &aligned) ||
                !zeus_add_u64(aligned, gs->common_size, &next_bss) ||
                next_bss > (UINT64_C(1) << 30)) {
                el_err(diags, "elf_link: common symbol .bss overflow");
                goto cleanup;
            }
            gs->is_defined = true;
            gs->sec = ESEC_BSS;
            gs->off = aligned;
            gs->sym_size = gs->common_size;
            lk.bss_size = next_bss;
        }
    }

    /* Reject unresolved Safe C cross-TU contract symbols (never auto-import from libc!) */
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        const ElGlobalSym *gs = &lk.gsyms[i];
        if (!gs->is_defined && gs->name != NULL &&
            strncmp(gs->name, "__safec_sig_", 12u) == 0) {
            el_err_sym(diags,
                       "elf_link: Safe C cross-TU contract mismatch (undefined contract symbol)",
                       gs->name);
            goto cleanup;
        }
    }

    /* Check main / synthesize _start for executables */
    uint32_t main_gi = UINT32_MAX;
    uint32_t libc_start_gi = UINT32_MAX;
    uint32_t start_c_gi = UINT32_MAX;
    uint64_t synth_start_off = UINT64_MAX;
    uint32_t user_start_gi = el_gsym_find(&lk, "_start");
    bool has_user_start = (user_start_gi != UINT32_MAX && lk.gsyms[user_start_gi].is_defined);
    if (!opts->is_shared && !has_user_start) {
        if (is_static) {
            start_c_gi = el_gsym_find(&lk, "_start_c");
            if (start_c_gi == UINT32_MAX || !lk.gsyms[start_c_gi].is_defined ||
                lk.gsyms[start_c_gi].sec != ESEC_TEXT) {
                el_err(diags, "elf_link: static link requires '_start' or '_start_c' (missing crt1.o)");
                goto cleanup;
            }
            if (!zeus_buf_align_zero(&lk.text, 16u)) { goto cleanup; }
            synth_start_off = lk.text.len;
            if (arch == EL_ARCH_ARM64 || arch == EL_ARCH_RISCV64) {
                if (!zeus_buf_push_zero(&lk.text, 48u)) { goto cleanup; }
            } else {
                if (!zeus_buf_push_zero(&lk.text, 37u)) { goto cleanup; }
            }
        } else {
            main_gi = el_gsym_find(&lk, "main");
            if (main_gi == UINT32_MAX || !lk.gsyms[main_gi].is_defined ||
                lk.gsyms[main_gi].sec != ESEC_TEXT) {
                el_err(diags, "elf_link: undefined entry point 'main'");
                goto cleanup;
            }
            libc_start_gi = el_gsym_intern(&lk, "__libc_start_main");
            if (libc_start_gi == UINT32_MAX) { goto cleanup; }
            if (el_get_plt(&lk, libc_start_gi) == UINT32_MAX) { goto cleanup; }

            if (!zeus_buf_align_zero(&lk.text, 16u)) { goto cleanup; }
            synth_start_off = lk.text.len;
            if (arch == EL_ARCH_ARM64 || arch == EL_ARCH_RISCV64) {
                /* Reserve 12 instructions (48 bytes) for _start */
                if (!zeus_buf_push_zero(&lk.text, 48u)) { goto cleanup; }
            } else {
                /* Reserve 37 bytes for x86_64 _start */
                if (!zeus_buf_push_zero(&lk.text, 37u)) { goto cleanup; }
            }
        }
    }

    /* Emit _IO_stdin_used = 0x20001 (.rodata + exported .dynsym) in dynamic glibc executables
     * so glibc's ld.so / libio uses the modern glibc 2.1+ FILE ABI instead of legacy fallback. */
    if (!is_static && !opts->is_shared) {
        uint32_t io_gi = el_gsym_find(&lk, "_IO_stdin_used");
        if (io_gi == UINT32_MAX || !lk.gsyms[io_gi].is_defined) {
            if (!zeus_buf_align_zero(&lk.rodata, 4u)) { goto cleanup; }
            uint64_t io_off = lk.rodata.len;
            if (!zeus_buf_push_le32(&lk.rodata, 0x00020001u)) { goto cleanup; }
            io_gi = el_gsym_intern(&lk, "_IO_stdin_used");
            if (io_gi == UINT32_MAX) { goto cleanup; }
            lk.gsyms[io_gi].is_defined = true;
            lk.gsyms[io_gi].is_common = false;
            lk.gsyms[io_gi].is_weak = false;
            lk.gsyms[io_gi].is_hidden = false;
            lk.gsyms[io_gi].sec = ESEC_RODATA;
            lk.gsyms[io_gi].off = io_off;
            lk.gsyms[io_gi].sym_size = 4u;
        }
        lk.gsyms[io_gi].force_dynsym = true;
        if (lk.gsyms[io_gi].sym_size == 0u) { lk.gsyms[io_gi].sym_size = 4u; }
    }

    /* Static link: reject any unresolved strong external symbols */
    if (is_static) {
        for (uint32_t i = 0u; i < lk.gsym_count; i++) {
            const ElGlobalSym *gs = &lk.gsyms[i];
            if (!gs->is_defined && gs->is_strong_ref && gs->name != NULL &&
                strcmp(gs->name, "_GLOBAL_OFFSET_TABLE_") != 0 &&
                strcmp(gs->name, "__dso_handle") != 0) {
                el_err_sym(diags, "elf_link: undefined symbol in static link", gs->name);
                goto cleanup;
            }
        }
    }

    /* 2a. Collect DT_NEEDED dependencies and scan on-disk .so symbol versions & object sizes
     *     BEFORE relocation scanning so non-GOT data references can emit accurate R_*_COPY slots! */
    uint32_t needed_offs[64];
    const char *needed_names[64];
    uint32_t n_needed = 0u;
    bool libc_scanned = false;
    if (!is_static) {
        if (!zeus_buf_push_u8(&dynstr, 0u)) { goto cleanup; }
        const char *libc_entry = "libc.so.6";
        for (size_t i = 0u; i < opts->extra_lib_count; i++) {
            const char *el = opts->extra_libs[i];
            if (el == NULL) { continue; }
            const char *sl = strrchr(el, '/');
            if (sl != NULL && strcmp(sl + 1, "libc.so.6") == 0) {
                libc_entry = el;
                break;
            }
        }
        needed_names[n_needed] = libc_entry;
        needed_offs[n_needed++] = el_shstr_add(&dynstr, "libc.so.6");

        /* Auto-add libgcc_s.so.1 when any undefined symbol is a compiler-rt/libgcc helper
         * (e.g. __clear_cache or IEEE binary128 long double __*tf* helpers). */
        bool need_libgcc = false;
        for (uint32_t i = 0u; i < lk.gsym_count && !need_libgcc; i++) {
            const ElGlobalSym *gs = &lk.gsyms[i];
            if (gs->is_defined || gs->name == NULL) { continue; }
            if (el_is_libgcc_helper(gs->name)) {
                need_libgcc = true;
            }
        }
        if (need_libgcc) {
            needed_names[n_needed] = "libgcc_s.so.1";
            needed_offs[n_needed++] = el_shstr_add(&dynstr, "libgcc_s.so.1");
        }

        for (size_t i = 0u; i < opts->extra_lib_count && n_needed < 64u; i++) {
            bool dup = false;
            for (uint32_t j = 0u; j < n_needed && !dup; j++) {
                if (strcmp(needed_names[j], opts->extra_libs[i]) == 0) { dup = true; }
            }
            if (!dup) {
                needed_names[n_needed] = opts->extra_libs[i];
                needed_offs[n_needed++] = el_shstr_add(&dynstr, opts->extra_libs[i]);
            }
        }
        for (uint32_t i = 0u; i < so_needed_cnt && n_needed < 64u; i++) {
            if (so_needed_names[i] == NULL) { continue; }
            bool dup = false;
            for (uint32_t j = 0u; j < n_needed && !dup; j++) {
                if (strcmp(needed_names[j], so_needed_names[i]) == 0) { dup = true; }
            }
            if (!dup) {
                needed_names[n_needed] = so_needed_names[i];
                needed_offs[n_needed++] = el_shstr_add(&dynstr, so_needed_names[i]);
            }
        }

        /* Scan on-disk needed .so dependencies for GNU symbol versions (DT_VERDEF / DT_VERSYM),
         * exact object sizes, and exported symbol tables; resolve full paths to real DT_SONAME. */
        char *resolved_sonames[64];
        memset(resolved_sonames, 0, sizeof(resolved_sonames));
        for (uint32_t i = 0u; i < n_needed; i++) {
            char sn_buf[256];
            bool ok_scan = el_scan_needed_so_file(needed_names[i], arch, &vermap,
                                                  sn_buf, sizeof(sn_buf));
            if (ok_scan && (i == 0u || strcmp(sn_buf, "libc.so.6") == 0)) {
                libc_scanned = true;
            }
            if (ok_scan && sn_buf[0] != '\0' && strchr(needed_names[i], '/') != NULL) {
                resolved_sonames[i] = el_strdup(sn_buf);
                if (resolved_sonames[i] != NULL) {
                    needed_names[i] = resolved_sonames[i];
                    needed_offs[i] = el_shstr_add(&dynstr, needed_names[i]);
                }
            }
        }
        /* Deduplicate needed_names after resolving full stub/library paths to DT_SONAME */
        {
            uint32_t wr = 0u;
            for (uint32_t i = 0u; i < n_needed; i++) {
                bool dup = false;
                for (uint32_t j = 0u; j < wr; j++) {
                    if (strcmp(needed_names[j], needed_names[i]) == 0) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    needed_names[wr] = needed_names[i];
                    needed_offs[wr] = needed_offs[i];
                    wr++;
                }
            }
            n_needed = wr;
        }
        for (uint32_t ri = 0u; ri < 64u; ri++) { free(resolved_sonames[ri]); }
    }

    /* 2b. Scan relocations to allocate .got, .plt, R_*_COPY slots, and count .rela.dyn entries */
    uint32_t n_data_relas = 0u;
    uint32_t n_copy_relas = 0u;
    for (uint32_t i = 0u; i < lk.reloc_count; i++) {
        const ElReloc *r = &lk.relocs[i];
        const ElObj *lo = &lk.objs[r->obj_idx];
        if (r->sym_idx >= lo->sym_count) {
            el_err(diags, "elf_link: relocation symbol index out of range");
            goto cleanup;
        }
        const ElObjSym *ls = &lo->syms[r->sym_idx];
        uint32_t gi = ls->is_ext ? ls->gsym_idx : UINT32_MAX;
        bool is_def = (gi != UINT32_MAX) ? lk.gsyms[gi].is_defined : ls->is_defined;
        bool is_ifunc = (gi != UINT32_MAX && lk.gsyms[gi].is_defined && lk.gsyms[gi].is_ifunc);

        if (arch == EL_ARCH_ARM64) {
            if ((r->rtype == R_AARCH64_CALL26 || r->rtype == R_AARCH64_JUMP26) &&
                (!is_def || is_ifunc) && !is_static) {
                if (gi == UINT32_MAX || el_get_plt(&lk, gi) == UINT32_MAX) { goto cleanup; }
            } else if (r->rtype == R_AARCH64_ADR_GOT_PAGE || r->rtype == R_AARCH64_LD64_GOT_LO12_NC) {
                if (gi == UINT32_MAX || el_get_got(&lk, gi) == UINT32_MAX) { goto cleanup; }
            } else if (r->rtype == R_AARCH64_TLSDESC_ADR_PAGE21 ||
                       r->rtype == R_AARCH64_TLSDESC_LD64_LO12 ||
                       r->rtype == R_AARCH64_TLSDESC_ADD_LO12 ||
                       r->rtype == R_AARCH64_TLSDESC_CALL) {
                if (gi != UINT32_MAX) { lk.gsyms[gi].is_tls = true; }
                if (el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, r->addend) == UINT32_MAX) {
                    goto cleanup;
                }
            } else if (r->rtype == R_AARCH64_ABS64) {
                if (!is_static) {
                    if (r->sec != ESEC_DATA && r->sec != ESEC_TDATA &&
                        r->sec != ESEC_INIT_ARRAY && r->sec != ESEC_FINI_ARRAY) {
                        el_err(diags, "elf_link: ABS64 relocation outside writable .data/.tdata");
                        goto cleanup;
                    }
                    n_data_relas++;
                }
            } else if (!is_def) {
                const ElVerSymEntry *ve = (!is_static && !opts->is_shared && gi != UINT32_MAX)
                                              ? el_vermap_find(&vermap, lk.gsyms[gi].name) : NULL;
                if (ve != NULL && ve->is_object && ve->sym_size > 0u) {
                    if (!el_setup_copy_reloc(&lk, &vermap, gi, ve, &n_copy_relas, diags)) {
                        goto cleanup;
                    }
                } else {
                    el_err_sym(diags, "elf_link: undefined symbol referenced by non-GOT reloc:",
                               gi != UINT32_MAX ? lk.gsyms[gi].name : ls->name);
                    goto cleanup;
                }
            }
        } else if (arch == EL_ARCH_RISCV64) {
            if (r->rtype == R_RISCV_NONE || r->rtype == R_RISCV_RELAX || r->rtype == R_RISCV_ALIGN ||
                r->rtype == R_RISCV_TPREL_ADD || r->rtype == R_RISCV_PCREL_LO12_I ||
                r->rtype == R_RISCV_PCREL_LO12_S) {
                continue;
            }
            if ((r->rtype == R_RISCV_CALL || r->rtype == R_RISCV_CALL_PLT || r->rtype == R_RISCV_JAL) &&
                (!is_def || is_ifunc) && !is_static) {
                if (gi == UINT32_MAX || el_get_plt(&lk, gi) == UINT32_MAX) { goto cleanup; }
            } else if (r->rtype == R_RISCV_GOT_HI20) {
                if (gi == UINT32_MAX || el_get_got(&lk, gi) == UINT32_MAX) { goto cleanup; }
            } else if (r->rtype == R_RISCV_TLS_GD_HI20) {
                if (gi != UINT32_MAX) { lk.gsyms[gi].is_tls = true; }
                if (el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, 0) == UINT32_MAX) {
                    goto cleanup;
                }
            } else if (r->rtype == R_RISCV_64) {
                if (!is_static) {
                    if (r->sec != ESEC_DATA && r->sec != ESEC_TDATA &&
                        r->sec != ESEC_INIT_ARRAY && r->sec != ESEC_FINI_ARRAY) {
                        el_err(diags, "elf_link: R_RISCV_64 relocation outside writable .data/.tdata");
                        goto cleanup;
                    }
                    n_data_relas++;
                }
            } else if (!is_def) {
                const ElVerSymEntry *ve = (!is_static && !opts->is_shared && gi != UINT32_MAX)
                                              ? el_vermap_find(&vermap, lk.gsyms[gi].name) : NULL;
                if (ve != NULL && ve->is_object && ve->sym_size > 0u) {
                    if (!el_setup_copy_reloc(&lk, &vermap, gi, ve, &n_copy_relas, diags)) {
                        goto cleanup;
                    }
                } else {
                    el_err_sym(diags, "elf_link: undefined symbol referenced by non-GOT reloc:",
                               gi != UINT32_MAX ? lk.gsyms[gi].name : ls->name);
                    goto cleanup;
                }
            }
        } else {
            if (r->rtype == R_X86_64_PC32 && !is_def && !is_static && !opts->is_shared &&
                gi != UINT32_MAX) {
                const ElVerSymEntry *ve = el_vermap_find(&vermap, lk.gsyms[gi].name);
                if (ve != NULL && ve->is_object && ve->sym_size > 0u) {
                    if (!el_setup_copy_reloc(&lk, &vermap, gi, ve, &n_copy_relas, diags)) {
                        goto cleanup;
                    }
                    continue;
                }
            }
            if ((r->rtype == R_X86_64_PLT32 || r->rtype == R_X86_64_PC32) &&
                (!is_def || is_ifunc) && !is_static) {
                if (gi == UINT32_MAX || el_get_plt(&lk, gi) == UINT32_MAX) { goto cleanup; }
            } else if (r->rtype == R_X86_64_GOTPCREL || r->rtype == R_X86_64_GOTPCRELX ||
                       r->rtype == R_X86_64_REX_GOTPCRELX) {
                if (gi == UINT32_MAX || el_get_got(&lk, gi) == UINT32_MAX) { goto cleanup; }
            } else if (r->rtype == R_X86_64_TLSGD) {
                if (gi != UINT32_MAX) { lk.gsyms[gi].is_tls = true; }
                if (el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, 0) == UINT32_MAX) {
                    goto cleanup;
                }
            } else if (r->rtype == R_X86_64_64) {
                if (!is_static) {
                    if (r->sec != ESEC_DATA && r->sec != ESEC_TDATA &&
                        r->sec != ESEC_INIT_ARRAY && r->sec != ESEC_FINI_ARRAY) {
                        el_err(diags, "elf_link: R_X86_64_64 relocation outside writable .data/.tdata");
                        goto cleanup;
                    }
                    n_data_relas++;
                }
            } else if (!is_def) {
                el_err_sym(diags, "elf_link: undefined symbol referenced by non-GOT reloc:",
                           gi != UINT32_MAX ? lk.gsyms[gi].name : ls->name);
                goto cleanup;
            }
        }
    }

    /* 3. Validate undefined symbols against DT_NEEDED .so exports and assign .dynsym indices */
    uint32_t n_dynsyms = 0u;
    uint32_t *dynsym_gsyms = NULL;
    uint32_t *dynsym_name_offs = NULL;
    uint32_t verneed_num = 0u;
    bool has_ver = false;
    if (!is_static) {
    /* On native Linux (libc.so.6 scanned on disk), validate every strong undefined symbol
     * in an executable against the exported symbols of all DT_NEEDED shared libraries. */
    if (!opts->is_shared && libc_scanned) {
        for (uint32_t i = 0u; i < lk.gsym_count; i++) {
            const ElGlobalSym *gs = &lk.gsyms[i];
            if (gs->is_defined || !gs->is_strong_ref || gs->name == NULL) { continue; }
            if (strcmp(gs->name, "__tls_get_addr") == 0 ||
                strcmp(gs->name, "_GLOBAL_OFFSET_TABLE_") == 0 ||
                strcmp(gs->name, "_DYNAMIC") == 0 ||
                strcmp(gs->name, "__dso_handle") == 0 ||
                strcmp(gs->name, "__libc_start_main") == 0) {
                continue;
            }
            if (el_vermap_find(&vermap, gs->name) == NULL) {
                el_err_sym(diags, "elf_link: undefined symbol", gs->name);
                goto cleanup;
            }
        }
    }

    n_dynsyms = 1u; /* index 0 = STN_UNDEF */
    dynsym_gsyms = (uint32_t *)malloc((size_t)(lk.gsym_count + 1u) * sizeof(uint32_t));
    dynsym_name_offs = (uint32_t *)malloc((size_t)(lk.gsym_count + 1u) * sizeof(uint32_t));
    if (dynsym_gsyms == NULL || dynsym_name_offs == NULL) {
        free(dynsym_gsyms); free(dynsym_name_offs);
        goto cleanup;
    }
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        ElGlobalSym *gs = &lk.gsyms[i];
        bool include = !gs->is_defined || gs->force_dynsym ||
                       (!gs->is_hidden && (opts->is_shared || opts->export_dynamic));
        if (!include) { continue; }
        gs->dynsym_idx = n_dynsyms;
        dynsym_gsyms[n_dynsyms] = i;
        dynsym_name_offs[n_dynsyms] = el_shstr_add(&dynstr, gs->name);
        n_dynsyms++;
    }

    /* Build .gnu.version (SHT_GNU_VERSYM) & .gnu.version_r (SHT_GNU_VERNEED) when any imported
     * symbol matches a versioned symbol from the linked .so dependencies! */
    if (vermap.count > 0u && n_dynsyms > 1u) {
        typedef struct VnAuxRec {
            const char *ver_name;
            uint32_t ver_hash;
            uint32_t name_off;
            uint16_t vna_other;
        } VnAuxRec;
        typedef struct VnLibRec {
            const char *soname;
            uint32_t file_off;
            VnAuxRec aux[32];
            uint32_t aux_cnt;
        } VnLibRec;
        VnLibRec vn_libs[16];
        uint32_t vn_lib_cnt = 0u;
        uint16_t next_vndx = 2u;
        uint16_t *vs_arr = (uint16_t *)calloc(n_dynsyms, sizeof(uint16_t));
        if (vs_arr == NULL) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
        vs_arr[0] = 0u;
        for (uint32_t s = 1u; s < n_dynsyms; s++) {
            const ElGlobalSym *gs = &lk.gsyms[dynsym_gsyms[s]];
            vs_arr[s] = 1u; /* VER_NDX_GLOBAL default */
            if (gs->is_defined && !gs->is_copy_reloc && !gs->is_copy_alias) { continue; }
            const ElVerSymEntry *ve = el_vermap_find(&vermap, gs->name);
            if (ve == NULL || ve->ver_name == NULL) { continue; }
            /* Find or add library group */
            uint32_t li = UINT32_MAX;
            for (uint32_t k = 0u; k < vn_lib_cnt; k++) {
                if (strcmp(vn_libs[k].soname, ve->soname) == 0) { li = k; break; }
            }
            if (li == UINT32_MAX) {
                if (vn_lib_cnt >= 16u) { continue; }
                li = vn_lib_cnt++;
                vn_libs[li].soname = ve->soname;
                vn_libs[li].file_off = el_shstr_add(&dynstr, ve->soname);
                vn_libs[li].aux_cnt = 0u;
            }
            uint16_t vndx = 0u;
            for (uint32_t k = 0u; k < vn_libs[li].aux_cnt; k++) {
                if (strcmp(vn_libs[li].aux[k].ver_name, ve->ver_name) == 0) {
                    vndx = vn_libs[li].aux[k].vna_other;
                    break;
                }
            }
            if (vndx == 0u) {
                if (vn_libs[li].aux_cnt >= 32u) { continue; }
                uint32_t ai = vn_libs[li].aux_cnt++;
                vndx = next_vndx++;
                vn_libs[li].aux[ai].ver_name = ve->ver_name;
                vn_libs[li].aux[ai].ver_hash = ve->ver_hash;
                vn_libs[li].aux[ai].name_off = el_shstr_add(&dynstr, ve->ver_name);
                vn_libs[li].aux[ai].vna_other = vndx;
            }
            vs_arr[s] = vndx;
        }
        if (vn_lib_cnt > 0u) {
            verneed_num = vn_lib_cnt;
            bool vok = true;
            for (uint32_t s = 0u; s < n_dynsyms && vok; s++) {
                vok = zeus_buf_push_le16(&versym_buf, vs_arr[s]);
            }
            for (uint32_t li = 0u; li < vn_lib_cnt && vok; li++) {
                uint32_t ac = vn_libs[li].aux_cnt;
                uint32_t vn_next = (li + 1u < vn_lib_cnt) ? (16u + ac * 16u) : 0u;
                vok = zeus_buf_push_le16(&verneed_buf, 1u) && /* vn_version */
                      zeus_buf_push_le16(&verneed_buf, (uint16_t)ac) &&
                      zeus_buf_push_le32(&verneed_buf, vn_libs[li].file_off) &&
                      zeus_buf_push_le32(&verneed_buf, 16u) && /* vn_aux */
                      zeus_buf_push_le32(&verneed_buf, vn_next);
                for (uint32_t ai = 0u; ai < ac && vok; ai++) {
                    uint32_t vna_next = (ai + 1u < ac) ? 16u : 0u;
                    vok = zeus_buf_push_le32(&verneed_buf, vn_libs[li].aux[ai].ver_hash) &&
                          zeus_buf_push_le16(&verneed_buf, 0u) && /* vna_flags */
                          zeus_buf_push_le16(&verneed_buf, vn_libs[li].aux[ai].vna_other) &&
                          zeus_buf_push_le32(&verneed_buf, vn_libs[li].aux[ai].name_off) &&
                          zeus_buf_push_le32(&verneed_buf, vna_next);
                }
            }
            if (!vok) { free(vs_arr); free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
        }
        free(vs_arr);
    }
    has_ver = (verneed_num > 0u && versym_buf.len > 0u && verneed_buf.len > 0u);

    /* Build SysV .hash table: [nbucket, nchain, buckets[nbucket], chains[nchain]] */
    uint32_t nbucket = (n_dynsyms > 1u) ? (n_dynsyms | 1u) : 1u;
    uint32_t nchain = n_dynsyms;
    uint32_t *buckets = (uint32_t *)calloc(nbucket, sizeof(uint32_t));
    uint32_t *chains = (uint32_t *)calloc(nchain, sizeof(uint32_t));
    if (buckets == NULL || chains == NULL) {
        free(buckets); free(chains); free(dynsym_gsyms); free(dynsym_name_offs);
        goto cleanup;
    }
    for (uint32_t s = 1u; s < n_dynsyms; s++) {
        uint32_t h = elf_sysv_hash(lk.gsyms[dynsym_gsyms[s]].name) % nbucket;
        chains[s] = buckets[h];
        buckets[h] = s;
    }
    bool h_ok = zeus_buf_push_le32(&hashtab, nbucket) && zeus_buf_push_le32(&hashtab, nchain);
    for (uint32_t b = 0u; b < nbucket && h_ok; b++) { h_ok = zeus_buf_push_le32(&hashtab, buckets[b]); }
    for (uint32_t c = 0u; c < nchain && h_ok; c++) { h_ok = zeus_buf_push_le32(&hashtab, chains[c]); }
    free(buckets);
    free(chains);
    if (!h_ok) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
    } /* end if (!is_static) */

    /* 4. Compute exact virtual & file layout for RX segment (LOAD 0) and RW segment (LOAD 1) */
    bool has_tls = (lk.tdata.len > 0u || lk.tbss_size > 0u);
    uint64_t tls_al = lk.tls_align > 8u ? lk.tls_align : 8u;
    uint64_t tbss_off_in_tls = align64(lk.tdata.len, tls_al);
    uint64_t tls_memsz = tbss_off_in_tls + lk.tbss_size;

    const char *interp_str = (arch == EL_ARCH_X86_64) ? "/lib64/ld-linux-x86-64.so.2"
                           : (arch == EL_ARCH_RISCV64 ? "/lib/ld-linux-riscv64-lp64d.so.1"
                              : "/lib/ld-linux-aarch64.so.1");
    size_t interp_len = (opts->is_shared || is_static) ? 0u : (strlen(interp_str) + 1u);
    bool has_abi_note = (!is_static && !opts->is_shared);
    uint8_t abi_note[32];
    if (has_abi_note) {
        /* Standard GNU .note.ABI-tag (NT_GNU_ABI_TAG = 1, ELF_NOTE_OS_LINUX = 0) */
        uint32_t k_maj = (arch == EL_ARCH_RISCV64) ? 4u : 3u;
        uint32_t k_min = (arch == EL_ARCH_RISCV64) ? 15u : (arch == EL_ARCH_ARM64 ? 7u : 2u);
        zeus_write_le32(abi_note +  0, 4u); /* n_namesz */
        zeus_write_le32(abi_note +  4, 16u); /* n_descsz */
        zeus_write_le32(abi_note +  8, 1u); /* NT_GNU_ABI_TAG */
        abi_note[12] = 'G'; abi_note[13] = 'N'; abi_note[14] = 'U'; abi_note[15] = '\0';
        zeus_write_le32(abi_note + 16, 0u); /* ELF_NOTE_OS_LINUX */
        zeus_write_le32(abi_note + 20, k_maj);
        zeus_write_le32(abi_note + 24, k_min);
        zeus_write_le32(abi_note + 28, 0u);
    }
    uint32_t n_phdrs = is_static
                           ? (3u + (has_tls ? 1u : 0u)) /* LOAD0, LOAD1, [TLS], GNU_STACK */
                           : ((opts->is_shared ? 5u : 7u) + (has_tls ? 1u : 0u));
    uint64_t phdr_off = 64u;
    uint64_t phdr_sz = (uint64_t)n_phdrs * 56u;

    uint64_t cur = phdr_off + phdr_sz;
    uint64_t interp_off = cur;
    cur += interp_len;

    uint64_t note_off = 0u;
    if (has_abi_note) {
        cur = align64(cur, 4u);
        note_off = cur;
        cur += sizeof(abi_note);
    }

    uint64_t hash_off = 0u, dynsym_off = 0u, dynsym_sz = 0u, dynstr_off = 0u;
    uint64_t versym_off = 0u, verneed_off = 0u, rela_off = 0u, rela_sz = 0u;
    if (!is_static) {
        cur = align64(cur, 8u);
        hash_off = cur;
        cur += hashtab.len;

        cur = align64(cur, 8u);
        dynsym_off = cur;
        dynsym_sz = (uint64_t)n_dynsyms * 24u;
        cur += dynsym_sz;

        dynstr_off = cur;
        cur += dynstr.len;

        if (has_ver) {
            cur = align64(cur, 2u);
            versym_off = cur;
            cur += versym_buf.len;
            cur = align64(cur, 8u);
            verneed_off = cur;
            cur += verneed_buf.len;
        }

        cur = align64(cur, 8u);
        rela_off = cur;
        uint64_t n_tls_relas = 0u;
        if (arch == EL_ARCH_ARM64) {
            n_tls_relas = (uint64_t)lk.tls_got_count;
        } else if (arch == EL_ARCH_RISCV64) {
            for (uint32_t i = 0u; i < lk.tls_got_count; i++) {
                const ElTlsGot *tg = &lk.tls_gots[i];
                bool has_dsym = (tg->is_global && lk.gsyms[tg->gsym_idx].dynsym_idx != 0u);
                n_tls_relas += has_dsym ? 2u : 1u;
            }
        } else {
            n_tls_relas = (uint64_t)lk.tls_got_count * 2u;
        }
        rela_sz = ((uint64_t)lk.got_count + n_tls_relas + (uint64_t)n_copy_relas +
                   (uint64_t)n_data_relas) * 24u;
        cur += rela_sz;
    }

    cur = align64(cur, 16u);
    uint64_t text_off = cur;
    cur += lk.text.len;

    cur = align64(cur, 16u);
    uint64_t plt_off = cur;
    uint64_t plt_sz = (uint64_t)lk.plt_count * plt_entry_sz;
    cur += plt_sz;

    cur = align64(cur, 64u);
    uint64_t rodata_off = cur;
    cur += lk.rodata.len;

    const ZeusObjImage *dbg_obj = (opts->in_mem_obj_count == 1u)
                                     ? opts->in_mem_objs[0] : NULL;
    uint64_t eh_off = 0u;
    if (dbg_obj != NULL && dbg_obj->func_count > 0u) {
        cur = align64(cur, 8u);
        eh_off = cur;
        if (!zeus_dwarf_build_eh_frame(dbg_obj, base_vaddr + text_off, base_vaddr + eh_off, false, &eh_buf, NULL)) {
            free(dynsym_gsyms); free(dynsym_name_offs);
            goto cleanup;
        }
        cur += eh_buf.len;
    }
    if (dbg_obj != NULL && dbg_obj->emit_debug_info && dbg_obj->text.len > 0u) {
        if (!zeus_dwarf_build_line(dbg_obj, base_vaddr + text_off, false, &dbg_line_buf, NULL) ||
            !zeus_dwarf_build_info(dbg_obj, base_vaddr + text_off, false,
                                  &dbg_info_buf, &dbg_abbrev_buf, NULL)) {
            free(dynsym_gsyms); free(dynsym_name_offs);
            goto cleanup;
        }
    }

    uint64_t rx_filesz = cur;
    uint64_t rw_fileoff = align64(rx_filesz, page_size);
    uint64_t rw_vaddr = base_vaddr + rw_fileoff;

    /* .dynamic count: n_needed + 10 tags + optional init/fini/ver tags + DT_NULL */
    uint32_t n_dyn_ents = is_static ? 0u
                        : (n_needed + 11u +
                           (lk.init_array.len > 0u ? 2u : 0u) +
                           (lk.fini_array.len > 0u ? 2u : 0u) +
                           (has_ver ? 3u : 0u));
    uint64_t dcur = rw_fileoff;
    uint64_t dynamic_off = dcur;
    uint64_t dynamic_sz = (uint64_t)n_dyn_ents * 16u;
    dcur += dynamic_sz;

    dcur = align64(dcur, 16u);
    uint64_t got_off = dcur;
    uint64_t reg_got_sz = (uint64_t)lk.got_count * 8u;
    uint64_t tls_got_rel_off = align64(reg_got_sz, 16u);
    uint64_t got_sz = (lk.tls_got_count > 0u)
                          ? (tls_got_rel_off + (uint64_t)lk.tls_got_count * 16u)
                          : reg_got_sz;
    dcur += got_sz;

    dcur = align64(dcur, 8u);
    uint64_t init_arr_off = dcur;
    dcur += lk.init_array.len;

    dcur = align64(dcur, 8u);
    uint64_t fini_arr_off = dcur;
    dcur += lk.fini_array.len;

    dcur = align64(dcur, tls_al);
    uint64_t tdata_off = dcur;
    dcur += lk.tdata.len;

    dcur = align64(dcur, 64u);
    uint64_t data_off = dcur;
    dcur += lk.data.len;

    uint64_t rw_filesz = dcur - rw_fileoff;
    uint64_t bss_vaddr = base_vaddr + align64(dcur, 64u);
    uint64_t rw_memsz = (bss_vaddr + lk.bss_size) - rw_vaddr;

    uint64_t got_vaddr = base_vaddr + got_off;
    uint64_t plt_vaddr = base_vaddr + plt_off;

    /* Helper macro/lambda via array: section base vaddrs */
    uint64_t sec_base[9] = {
        0u,
        base_vaddr + text_off,
        base_vaddr + rodata_off,
        base_vaddr + data_off,
        bss_vaddr,
        base_vaddr + init_arr_off,
        base_vaddr + fini_arr_off,
        base_vaddr + tdata_off,
        base_vaddr + tdata_off + tbss_off_in_tls
    };

    /* 5. Emit synthesized _start (if needed) and .plt stubs */
    if (synth_start_off != UINT64_MAX && is_static) {
        uint64_t start_pc = base_vaddr + text_off + synth_start_off;
        uint64_t sc_vm = sec_base[lk.gsyms[start_c_gi].sec] + lk.gsyms[start_c_gi].off;
        uint8_t *p = lk.text.data + synth_start_off;
        if (arch == EL_ARCH_ARM64) {
            zeus_write_le32(p +  0, 0xd280001du); /* mov x29, #0 */
            zeus_write_le32(p +  4, 0xd280001eu); /* mov x30, #0 */
            zeus_write_le32(p +  8, 0x910003e0u); /* mov x0, sp */
            zeus_write_le32(p + 12, 0xd344fc01u); /* lsr x1, x0, #4 */
            zeus_write_le32(p + 16, 0xd37cec21u); /* lsl x1, x1, #4 */
            zeus_write_le32(p + 20, 0x9100003fu); /* mov sp, x1 */
            zeus_write_le32(p + 24, 0x94000000u); /* bl _start_c */
            zeus_write_le32(p + 28, 0xd4200000u); /* brk #0 */
            if (!el_patch_arm64_branch26(p + 24, start_pc + 24u, sc_vm)) {
                free(dynsym_gsyms); free(dynsym_name_offs);
                el_err(diags, "elf_link: static _start -> _start_c branch out of range");
                goto cleanup;
            }
        } else if (arch == EL_ARCH_RISCV64) {
            uint32_t sc_hi = 0u;
            int32_t sc_lo = 0;
            zeus_rv64_split_hi20_lo12((int64_t)sc_vm - (int64_t)(start_pc + 8u), &sc_hi, &sc_lo);
            zeus_write_le32(p +  0, rv64_mv(RV64_A0, RV64_SP));
            zeus_write_le32(p +  4, rv64_andi(RV64_SP, RV64_SP, -16));
            zeus_write_le32(p +  8, rv64_auipc(RV64_RA, sc_hi));
            zeus_write_le32(p + 12, rv64_jalr(RV64_RA, RV64_RA, sc_lo));
            zeus_write_le32(p + 16, rv64_ebreak());
        } else {
            static const uint8_t x64_static_start[18] = {
                0x31u, 0xedu,                   /* xor ebp, ebp */
                0x48u, 0x89u, 0xe7u,            /* mov rdi, rsp */
                0x48u, 0x83u, 0xe4u, 0xf0u,     /* and rsp, -16 */
                0xe8u, 0,0,0,0,                 /* call _start_c (disp at +10, end +14) */
                0xf4u, 0x90u, 0x90u, 0x90u
            };
            memcpy(p, x64_static_start, 18u);
            zeus_write_le32(p + 10, (uint32_t)(int32_t)((int64_t)sc_vm - (int64_t)(start_pc + 14u)));
        }
    } else if (synth_start_off != UINT64_MAX) {
        uint64_t start_pc = text_off + synth_start_off;
        uint64_t main_vm = sec_base[lk.gsyms[main_gi].sec] + lk.gsyms[main_gi].off;
        uint64_t lsm_plt_vm = plt_off + (uint64_t)lk.gsyms[libc_start_gi].plt_idx * plt_entry_sz;
        uint8_t *p = lk.text.data + synth_start_off;
        if (arch == EL_ARCH_ARM64) {
            zeus_write_le32(p +  0, 0xd280001du); /* mov x29, #0 */
            zeus_write_le32(p +  4, 0xd280001eu); /* mov x30, #0 */
            zeus_write_le32(p +  8, 0xaa0003e5u); /* mov x5, x0 (rtld_fini) */
            zeus_write_le32(p + 12, 0xf94003e1u); /* ldr x1, [sp] (argc) */
            zeus_write_le32(p + 16, 0x910023e2u); /* add x2, sp, #8 (argv) */
            zeus_write_le32(p + 20, 0xd2800003u); /* mov x3, #0 (init) */
            zeus_write_le32(p + 24, 0xd2800004u); /* mov x4, #0 (fini) */
            zeus_write_le32(p + 28, 0x910003e6u); /* mov x6, sp (stack_end) */
            zeus_write_le32(p + 32, 0x90000000u); /* adrp x0, main@PAGE */
            zeus_write_le32(p + 36, 0x91000000u); /* add x0, x0, main@LO12 */
            zeus_write_le32(p + 40, 0x94000000u); /* bl __libc_start_main@PLT */
            zeus_write_le32(p + 44, 0xd4200000u); /* brk #0 */
            el_patch_arm64_adrp(p + 32, start_pc + 32u, main_vm);
            el_patch_arm64_lo12(p + 36, main_vm, 0u);
            if (!el_patch_arm64_branch26(p + 40, start_pc + 40u, lsm_plt_vm)) {
                free(dynsym_gsyms); free(dynsym_name_offs);
                el_err(diags, "elf_link: _start -> __libc_start_main branch out of range");
                goto cleanup;
            }
        } else if (arch == EL_ARCH_RISCV64) {
            uint32_t m_hi = 0u, l_hi = 0u;
            int32_t m_lo = 0, l_lo = 0;
            zeus_rv64_split_hi20_lo12((int64_t)main_vm - (int64_t)(start_pc + 4u), &m_hi, &m_lo);
            zeus_rv64_split_hi20_lo12((int64_t)lsm_plt_vm - (int64_t)(start_pc + 36u), &l_hi, &l_lo);
            zeus_write_le32(p +  0, rv64_mv(RV64_A5, RV64_A0));       /* rtld_fini */
            zeus_write_le32(p +  4, rv64_auipc(RV64_A0, m_hi));       /* main */
            zeus_write_le32(p +  8, rv64_addi(RV64_A0, RV64_A0, m_lo));
            zeus_write_le32(p + 12, rv64_ld(RV64_A1, RV64_SP, 0));    /* argc */
            zeus_write_le32(p + 16, rv64_addi(RV64_A2, RV64_SP, 8));  /* argv */
            zeus_write_le32(p + 20, rv64_andi(RV64_SP, RV64_SP, -16));
            zeus_write_le32(p + 24, rv64_addi(RV64_A3, RV64_ZERO, 0)); /* init */
            zeus_write_le32(p + 28, rv64_addi(RV64_A4, RV64_ZERO, 0)); /* fini */
            zeus_write_le32(p + 32, rv64_mv(RV64_A6, RV64_SP));       /* stack_end */
            zeus_write_le32(p + 36, rv64_auipc(RV64_RA, l_hi));       /* __libc_start_main@PLT */
            zeus_write_le32(p + 40, rv64_jalr(RV64_RA, RV64_RA, l_lo));
            zeus_write_le32(p + 44, rv64_ebreak());
        } else {
            static const uint8_t x64_start[37] = {
                0x31u, 0xedu,                   /* xor ebp, ebp */
                0x49u, 0x89u, 0xd1u,            /* mov r9, rdx */
                0x5eu,                          /* pop rsi */
                0x48u, 0x89u, 0xe2u,            /* mov rdx, rsp */
                0x48u, 0x83u, 0xe4u, 0xf0u,     /* and rsp, -16 */
                0x50u,                          /* push rax */
                0x54u,                          /* push rsp */
                0x45u, 0x31u, 0xc0u,            /* xor r8d, r8d */
                0x31u, 0xc9u,                   /* xor ecx, ecx */
                0x48u, 0x8du, 0x3du, 0,0,0,0,   /* lea rdi, [rip+main] (disp at +23, end +27) */
                0xe8u, 0,0,0,0,                 /* call __libc_start_main@PLT (disp at +28, end +32) */
                0xf4u, 0x90u, 0x90u, 0x90u, 0x90u
            };
            memcpy(p, x64_start, 37u);
            zeus_write_le32(p + 23, (uint32_t)(int32_t)((int64_t)main_vm - (int64_t)(start_pc + 27u)));
            zeus_write_le32(p + 28, (uint32_t)(int32_t)((int64_t)lsm_plt_vm - (int64_t)(start_pc + 32u)));
        }
    }

    for (uint32_t i = 0u; i < lk.plt_count; i++) {
        uint64_t spc = plt_off + (uint64_t)i * plt_entry_sz;
        uint64_t gvm = got_off + (uint64_t)lk.plts[i].got_idx * 8u;
        if (arch == EL_ARCH_ARM64) {
            uint8_t code[12];
            zeus_write_le32(code + 0, 0x90000010u); /* adrp x16, got@PAGE */
            zeus_write_le32(code + 4, 0xf9400210u); /* ldr x16, [x16, got@LO12] */
            zeus_write_le32(code + 8, 0xd61f0200u); /* br x16 */
            el_patch_arm64_adrp(code + 0, spc, gvm);
            el_patch_arm64_lo12(code + 4, gvm, 3u);
            if (!zeus_buf_push_bytes(&plt_buf, code, 12u)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        } else if (arch == EL_ARCH_RISCV64) {
            uint32_t hi = 0u;
            int32_t lo = 0;
            zeus_rv64_split_hi20_lo12((int64_t)gvm - (int64_t)spc, &hi, &lo);
            uint8_t code[12];
            zeus_write_le32(code + 0, rv64_auipc(RV64_T3, hi));
            zeus_write_le32(code + 4, rv64_ld(RV64_T3, RV64_T3, lo));
            zeus_write_le32(code + 8, rv64_jr(RV64_T3));
            if (!zeus_buf_push_bytes(&plt_buf, code, 12u)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        } else {
            uint8_t code[6];
            code[0] = 0xffu; code[1] = 0x25u;
            zeus_write_le32(code + 2, (uint32_t)(int32_t)((int64_t)gvm - (int64_t)(spc + 6u)));
            if (!zeus_buf_push_bytes(&plt_buf, code, 6u)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        }
    }

    /* 6. Record GOT dynamic relocations (dynamic mode only; static mode populates .got directly) */
    if (!is_static) {
    for (uint32_t i = 0u; i < lk.got_count; i++) {
        const ElGlobalSym *gs = &lk.gsyms[lk.gots[i]];
        uint64_t gvm = got_vaddr + (uint64_t)i * 8u;
        if (!gs->is_defined) {
            uint32_t rt = (arch == EL_ARCH_X86_64) ? R_X86_64_GLOB_DAT
                        : (arch == EL_ARCH_RISCV64 ? R_RISCV_64 : R_AARCH64_GLOB_DAT);
            if (!el_add_dyn_rela(&lk, gvm, gs->dynsym_idx, rt, 0)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        } else if (gs->is_ifunc) {
            uint32_t rt = (arch == EL_ARCH_X86_64) ? R_X86_64_IRELATIVE
                        : (arch == EL_ARCH_RISCV64 ? R_RISCV_IRELATIVE : R_AARCH64_IRELATIVE);
            uint64_t svm = sec_base[gs->sec] + gs->off;
            if (!el_add_dyn_rela(&lk, gvm, 0u, rt, (int64_t)svm)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        } else {
            uint32_t rt = (arch == EL_ARCH_X86_64) ? R_X86_64_RELATIVE
                        : (arch == EL_ARCH_RISCV64 ? R_RISCV_RELATIVE : R_AARCH64_RELATIVE);
            uint64_t svm = sec_base[gs->sec] + gs->off;
            if (!el_add_dyn_rela(&lk, gvm, 0u, rt, (int64_t)svm)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        }
    }
    for (uint32_t i = 0u; i < lk.tls_got_count; i++) {
        const ElTlsGot *tg = &lk.tls_gots[i];
        uint64_t td_vm = got_vaddr + tls_got_rel_off + (uint64_t)i * 16u;
        uint32_t dsym = 0u;
        int64_t toff_add = tg->addend;
        if (tg->is_global) {
            const ElGlobalSym *gs = &lk.gsyms[tg->gsym_idx];
            if (gs->dynsym_idx != 0u) {
                dsym = gs->dynsym_idx;
            } else {
                uint64_t toff = (gs->sec == ESEC_TDATA) ? gs->off
                              : ((gs->sec == ESEC_TBSS) ? (tbss_off_in_tls + gs->off) : 0u);
                toff_add = (int64_t)(toff + (uint64_t)tg->addend);
            }
        } else {
            const ElObjSym *ls = &lk.objs[tg->obj_idx].syms[tg->sym_idx];
            uint64_t toff = (ls->sec == ESEC_TDATA) ? ls->off
                          : ((ls->sec == ESEC_TBSS) ? (tbss_off_in_tls + ls->off) : 0u);
            toff_add = (int64_t)(toff + (uint64_t)tg->addend);
        }
        if (arch == EL_ARCH_ARM64) {
            if (!el_add_dyn_rela(&lk, td_vm, dsym, R_AARCH64_TLSDESC, toff_add)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        } else if (arch == EL_ARCH_RISCV64) {
            /* RISC-V glibc uses TLS_DTV_OFFSET = 0x800.
             * For local TLS (dsym == 0), glibc's R_RISCV_TLS_DTPREL64 computes (0 + A - 0x800),
             * so populate (toff_add - 0x800) statically in the GOT slot and emit ONLY DTPMOD64! */
            if (!el_add_dyn_rela(&lk, td_vm, dsym, R_RISCV_TLS_DTPMOD64, 0)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
            if (dsym != 0u) {
                if (!el_add_dyn_rela(&lk, td_vm + 8u, dsym, R_RISCV_TLS_DTPREL64, toff_add)) {
                    free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                }
            }
        } else {
            if (!el_add_dyn_rela(&lk, td_vm, dsym, R_X86_64_DTPMOD64, 0) ||
                !el_add_dyn_rela(&lk, td_vm + 8u, dsym, R_X86_64_DTPOFF64, toff_add)) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
        }
    }
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        const ElGlobalSym *gs = &lk.gsyms[i];
        if (!gs->is_copy_reloc) { continue; }
        uint32_t rt = (arch == EL_ARCH_X86_64) ? R_X86_64_COPY
                    : (arch == EL_ARCH_RISCV64 ? R_RISCV_COPY : R_AARCH64_COPY);
        uint64_t cvm = bss_vaddr + gs->off;
        if (!el_add_dyn_rela(&lk, cvm, gs->dynsym_idx, rt, 0)) {
            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
        }
    }
    } /* end if (!is_static) */

    /* 7. Apply all section relocations */
    if (arch == EL_ARCH_RISCV64 && lk.reloc_count > 0u) {
        uint32_t hi20_cnt = 0u;
        for (uint32_t k = 0u; k < lk.reloc_count; k++) {
            uint32_t rt = lk.relocs[k].rtype;
            if (rt == R_RISCV_PCREL_HI20 || rt == R_RISCV_GOT_HI20 || rt == R_RISCV_TLS_GD_HI20) {
                hi20_cnt++;
            }
        }
        if (hi20_cnt > 0u) {
            rv_hi20_cap = 64u;
            while ((uint64_t)rv_hi20_cap < (uint64_t)hi20_cnt * 2u &&
                   rv_hi20_cap < (UINT32_C(1) << 30)) {
                rv_hi20_cap <<= 1;
            }
            if (hi20_cnt >= rv_hi20_cap) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
            rv_hi20_ht = (uint32_t *)calloc(rv_hi20_cap, sizeof(uint32_t));
            if (rv_hi20_ht == NULL) {
                free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
            }
            uint32_t hmask = rv_hi20_cap - 1u;
            for (uint32_t k = 0u; k < lk.reloc_count; k++) {
                const ElReloc *cand = &lk.relocs[k];
                if (cand->rtype == R_RISCV_PCREL_HI20 ||
                    cand->rtype == R_RISCV_GOT_HI20 ||
                    cand->rtype == R_RISCV_TLS_GD_HI20) {
                    uint32_t pos = el_rv_hi20_hash(cand->sec, cand->off) & hmask;
                    while (rv_hi20_ht[pos] != 0u) {
                        const ElReloc *ex = &lk.relocs[rv_hi20_ht[pos] - 1u];
                        if (ex->sec == cand->sec && ex->off == cand->off) { break; }
                        pos = (pos + 1u) & hmask;
                    }
                    if (rv_hi20_ht[pos] == 0u) {
                        rv_hi20_ht[pos] = k + 1u;
                    }
                }
            }
        }
    }
    for (uint32_t i = 0u; i < lk.reloc_count; i++) {
        const ElReloc *r = &lk.relocs[i];
        const ElObj *lo = &lk.objs[r->obj_idx];
        const ElObjSym *ls = &lo->syms[r->sym_idx];
        uint32_t gi = ls->is_ext ? ls->gsym_idx : UINT32_MAX;
        bool is_def = (gi != UINT32_MAX) ? lk.gsyms[gi].is_defined : ls->is_defined;
        bool is_ifunc = (gi != UINT32_MAX && lk.gsyms[gi].is_defined && lk.gsyms[gi].is_ifunc);
        uint64_t tgt_vm = 0u;
        uint64_t tgt_tls_off = 0u;
        if (is_def) {
            ElSec tsec = (gi != UINT32_MAX) ? lk.gsyms[gi].sec : ls->sec;
            uint64_t toff = (gi != UINT32_MAX) ? lk.gsyms[gi].off : ls->off;
            tgt_vm = sec_base[tsec] + toff;
            if (tsec == ESEC_TDATA) { tgt_tls_off = toff; }
            else if (tsec == ESEC_TBSS) { tgt_tls_off = tbss_off_in_tls + toff; }
        }

        ZeusBuf *sbuf = (r->sec == ESEC_TEXT) ? &lk.text
                     : (r->sec == ESEC_RODATA ? &lk.rodata
                     : (r->sec == ESEC_TDATA ? &lk.tdata
                     : (r->sec == ESEC_INIT_ARRAY ? &lk.init_array
                     : (r->sec == ESEC_FINI_ARRAY ? &lk.fini_array : &lk.data))));
        uint64_t pc_vm = sec_base[r->sec] + r->off;
        if (r->off > sbuf->len || sbuf->len - r->off < 4u) {
            free(dynsym_gsyms); free(dynsym_name_offs);
            el_err(diags, "elf_link: relocation offset out of section bounds");
            goto cleanup;
        }
        uint8_t *slot = sbuf->data + r->off;

        if (!is_def && gi == UINT32_MAX &&
            !(arch == EL_ARCH_RISCV64 &&
              (r->rtype == R_RISCV_NONE || r->rtype == R_RISCV_RELAX ||
               r->rtype == R_RISCV_ALIGN || r->rtype == R_RISCV_TPREL_ADD))) {
            free(dynsym_gsyms); free(dynsym_name_offs);
            el_err(diags, "elf_link: relocation references undefined local symbol");
            goto cleanup;
        }

        if (arch == EL_ARCH_ARM64) {
            switch (r->rtype) {
                case R_AARCH64_CALL26:
                case R_AARCH64_JUMP26: {
                    bool via_plt = (!is_def) || (gi != UINT32_MAX && lk.gsyms[gi].is_ifunc);
                    if (via_plt && (gi == UINT32_MAX || lk.gsyms[gi].plt_idx == UINT32_MAX)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: ARM64 branch missing PLT slot");
                        goto cleanup;
                    }
                    uint64_t dest = via_plt ? (plt_off + (uint64_t)lk.gsyms[gi].plt_idx * plt_entry_sz)
                                            : (tgt_vm + (uint64_t)r->addend);
                    if (!el_patch_arm64_branch26(slot, pc_vm, dest)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: ARM64 branch out of +-128MiB range");
                        goto cleanup;
                    }
                    break;
                }
                case R_AARCH64_ADR_PREL_PG_HI21:
                    el_patch_arm64_adrp(slot, pc_vm, tgt_vm + (uint64_t)r->addend);
                    break;
                case R_AARCH64_ADD_ABS_LO12_NC:
                case R_AARCH64_LDST8_ABS_LO12_NC:
                    el_patch_arm64_lo12(slot, tgt_vm + (uint64_t)r->addend, 0u);
                    break;
                case R_AARCH64_LDST16_ABS_LO12_NC:
                    el_patch_arm64_lo12(slot, tgt_vm + (uint64_t)r->addend, 1u);
                    break;
                case R_AARCH64_LDST32_ABS_LO12_NC:
                    el_patch_arm64_lo12(slot, tgt_vm + (uint64_t)r->addend, 2u);
                    break;
                case R_AARCH64_LDST64_ABS_LO12_NC:
                    el_patch_arm64_lo12(slot, tgt_vm + (uint64_t)r->addend, 3u);
                    break;
                case R_AARCH64_LDST128_ABS_LO12_NC:
                    el_patch_arm64_lo12(slot, tgt_vm + (uint64_t)r->addend, 4u);
                    break;
                case R_AARCH64_ADR_GOT_PAGE: {
                    if (gi == UINT32_MAX || lk.gsyms[gi].got_idx == UINT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: ARM64 GOT relocation missing GOT slot");
                        goto cleanup;
                    }
                    uint64_t gvm = got_vaddr + (uint64_t)lk.gsyms[gi].got_idx * 8u;
                    el_patch_arm64_adrp(slot, pc_vm, gvm);
                    break;
                }
                case R_AARCH64_LD64_GOT_LO12_NC: {
                    if (gi == UINT32_MAX || lk.gsyms[gi].got_idx == UINT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: ARM64 GOT LO12 relocation missing GOT slot");
                        goto cleanup;
                    }
                    uint64_t gvm = got_vaddr + (uint64_t)lk.gsyms[gi].got_idx * 8u;
                    el_patch_arm64_lo12(slot, gvm, 3u);
                    break;
                }
                case R_AARCH64_ABS64: {
                    if (is_static) {
                        if (r->off > sbuf->len || sbuf->len - r->off < 8u) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: static ABS64 out of section bounds");
                            goto cleanup;
                        }
                        zeus_write_le64(slot, is_def ? (tgt_vm + (uint64_t)r->addend) : 0u);
                    } else if (is_def && is_ifunc) {
                        if (r->addend != 0) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: non-zero addend on IFUNC ABS64 relocation is unsupported");
                            goto cleanup;
                        }
                        if (!el_add_dyn_rela(&lk, pc_vm, 0u, R_AARCH64_IRELATIVE, (int64_t)tgt_vm)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    } else if (is_def) {
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        if (!el_add_dyn_rela(&lk, pc_vm, 0u, R_AARCH64_RELATIVE, (int64_t)dest)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    } else {
                        if (gi == UINT32_MAX || lk.gsyms[gi].dynsym_idx == 0u) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: ARM64 ABS64 relocation missing dynsym entry");
                            goto cleanup;
                        }
                        if (!el_add_dyn_rela(&lk, pc_vm, lk.gsyms[gi].dynsym_idx,
                                             R_AARCH64_ABS64, r->addend)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    }
                    break;
                }
                case R_AARCH64_PREL32:
                    zeus_write_le32(slot, (uint32_t)((tgt_vm + (uint64_t)r->addend) - pc_vm));
                    break;
                case R_AARCH64_PREL64:
                    if (r->off > sbuf->len || sbuf->len - r->off < 8u) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_AARCH64_PREL64 out of section bounds");
                        goto cleanup;
                    }
                    zeus_write_le64(slot, (tgt_vm + (uint64_t)r->addend) - pc_vm);
                    break;
                case R_AARCH64_TLSLE_ADD_TPREL_HI12: {
                    uint64_t tprel = align64(16u, tls_al) + tgt_tls_off + (uint64_t)r->addend;
                    uint32_t hi12 = (uint32_t)((tprel >> 12) & 0xfffu);
                    zeus_write_le32(slot, (rd32(slot) & ~(0xfffu << 10)) | (hi12 << 10));
                    break;
                }
                case R_AARCH64_TLSLE_ADD_TPREL_LO12_NC: {
                    uint64_t tprel = align64(16u, tls_al) + tgt_tls_off + (uint64_t)r->addend;
                    uint32_t lo12 = (uint32_t)(tprel & 0xfffu);
                    zeus_write_le32(slot, (rd32(slot) & ~(0xfffu << 10)) | (lo12 << 10));
                    break;
                }
                case R_AARCH64_TLSDESC_ADR_PAGE21: {
                    uint32_t ti = el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, r->addend);
                    if (ti == UINT32_MAX) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
                    uint64_t td_vm = got_vaddr + tls_got_rel_off + (uint64_t)ti * 16u;
                    el_patch_arm64_adrp(slot, pc_vm, td_vm);
                    break;
                }
                case R_AARCH64_TLSDESC_LD64_LO12: {
                    uint32_t ti = el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, r->addend);
                    if (ti == UINT32_MAX) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
                    uint64_t td_vm = got_vaddr + tls_got_rel_off + (uint64_t)ti * 16u;
                    el_patch_arm64_lo12(slot, td_vm, 3u);
                    break;
                }
                case R_AARCH64_TLSDESC_ADD_LO12: {
                    uint32_t ti = el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, r->addend);
                    if (ti == UINT32_MAX) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
                    uint64_t td_vm = got_vaddr + tls_got_rel_off + (uint64_t)ti * 16u;
                    el_patch_arm64_lo12(slot, td_vm, 0u);
                    break;
                }
                case R_AARCH64_TLSDESC_CALL:
                    break;
                default:
                    free(dynsym_gsyms); free(dynsym_name_offs);
                    el_err(diags, "elf_link: unsupported ARM64 ELF relocation type");
                    goto cleanup;
            }
        } else if (arch == EL_ARCH_RISCV64) {
            switch (r->rtype) {
                case R_RISCV_NONE:
                case R_RISCV_RELAX:
                case R_RISCV_ALIGN:
                case R_RISCV_TPREL_ADD:
                    break;
                case R_RISCV_CALL:
                case R_RISCV_CALL_PLT: {
                    if (r->off > sbuf->len || sbuf->len - r->off < 8u) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_CALL_PLT out of bounds");
                        goto cleanup;
                    }
                    bool via_plt = (!is_def) || (gi != UINT32_MAX && lk.gsyms[gi].is_ifunc);
                    if (via_plt && (gi == UINT32_MAX || lk.gsyms[gi].plt_idx == UINT32_MAX)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_CALL_PLT missing PLT slot");
                        goto cleanup;
                    }
                    uint64_t dest = via_plt ? (plt_off + (uint64_t)lk.gsyms[gi].plt_idx * plt_entry_sz)
                                            : (tgt_vm + (uint64_t)r->addend);
                    int64_t rel = (int64_t)dest - (int64_t)pc_vm;
                    if (!zeus_rv64_in_pcrel32_range(rel)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_CALL_PLT out of AUIPC+LO12 range");
                        goto cleanup;
                    }
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(rel, &hi, &lo12);
                    (void)zeus_rv64_patch_u_imm20(slot, hi);
                    (void)zeus_rv64_patch_i_imm12(slot + 4u, lo12);
                    break;
                }
                case R_RISCV_PCREL_HI20: {
                    int64_t rel = (int64_t)((tgt_vm + (uint64_t)r->addend) - pc_vm);
                    if (!zeus_rv64_in_pcrel32_range(rel)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_PCREL_HI20 out of AUIPC+LO12 range");
                        goto cleanup;
                    }
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(rel, &hi, &lo12);
                    (void)zeus_rv64_patch_u_imm20(slot, hi);
                    break;
                }
                case R_RISCV_GOT_HI20: {
                    if (gi == UINT32_MAX || lk.gsyms[gi].got_idx == UINT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_GOT_HI20 missing GOT slot");
                        goto cleanup;
                    }
                    uint64_t gvm = got_vaddr + (uint64_t)lk.gsyms[gi].got_idx * 8u;
                    int64_t rel = (int64_t)gvm - (int64_t)pc_vm;
                    if (!zeus_rv64_in_pcrel32_range(rel)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_GOT_HI20 out of AUIPC+LO12 range");
                        goto cleanup;
                    }
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(rel, &hi, &lo12);
                    (void)zeus_rv64_patch_u_imm20(slot, hi);
                    break;
                }
                case R_RISCV_TLS_GD_HI20: {
                    uint32_t ti = el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, 0);
                    if (ti == UINT32_MAX) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
                    uint64_t td_vm = got_vaddr + tls_got_rel_off + (uint64_t)ti * 16u;
                    int64_t rel = (int64_t)td_vm - (int64_t)pc_vm;
                    if (!zeus_rv64_in_pcrel32_range(rel)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_TLS_GD_HI20 out of AUIPC+LO12 range");
                        goto cleanup;
                    }
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(rel, &hi, &lo12);
                    (void)zeus_rv64_patch_u_imm20(slot, hi);
                    break;
                }
                case R_RISCV_PCREL_LO12_I:
                case R_RISCV_PCREL_LO12_S: {
                    uint64_t auipc_vm = tgt_vm + (uint64_t)r->addend;
                    const ElReloc *hi_r = NULL;
                    if (rv_hi20_ht != NULL && auipc_vm >= sec_base[r->sec]) {
                        uint64_t auipc_off = auipc_vm - sec_base[r->sec];
                        uint32_t hmask = rv_hi20_cap - 1u;
                        uint32_t pos = el_rv_hi20_hash(r->sec, auipc_off) & hmask;
                        while (rv_hi20_ht[pos] != 0u) {
                            const ElReloc *cand = &lk.relocs[rv_hi20_ht[pos] - 1u];
                            if (cand->sec == r->sec && cand->off == auipc_off) {
                                hi_r = cand;
                                break;
                            }
                            pos = (pos + 1u) & hmask;
                        }
                    }
                    if (hi_r == NULL) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_PCREL_LO12 missing paired HI20 reloc");
                        goto cleanup;
                    }
                    const ElObjSym *hls = &lk.objs[hi_r->obj_idx].syms[hi_r->sym_idx];
                    uint32_t hgi = hls->is_ext ? hls->gsym_idx : UINT32_MAX;
                    uint64_t dest = 0u;
                    if (hi_r->rtype == R_RISCV_GOT_HI20) {
                        if (hgi == UINT32_MAX || lk.gsyms[hgi].got_idx == UINT32_MAX) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: R_RISCV_PCREL_LO12 paired GOT_HI20 missing GOT slot");
                            goto cleanup;
                        }
                        dest = got_vaddr + (uint64_t)lk.gsyms[hgi].got_idx * 8u;
                    } else if (hi_r->rtype == R_RISCV_TLS_GD_HI20) {
                        uint32_t ti = el_get_tls_got(&lk, hgi != UINT32_MAX, hgi,
                                                     hi_r->obj_idx, hi_r->sym_idx, 0);
                        if (ti == UINT32_MAX) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
                        dest = got_vaddr + tls_got_rel_off + (uint64_t)ti * 16u;
                    } else {
                        ElSec hsec = (hgi != UINT32_MAX) ? lk.gsyms[hgi].sec : hls->sec;
                        uint64_t hoff = (hgi != UINT32_MAX) ? lk.gsyms[hgi].off : hls->off;
                        dest = (sec_base[hsec] + hoff) + (uint64_t)hi_r->addend;
                    }
                    int64_t rel_hi = (int64_t)dest - (int64_t)auipc_vm;
                    if (!zeus_rv64_in_pcrel32_range(rel_hi)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_PCREL_LO12 paired target out of range");
                        goto cleanup;
                    }
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(rel_hi, &hi, &lo12);
                    if (r->rtype == R_RISCV_PCREL_LO12_I) {
                        (void)zeus_rv64_patch_i_imm12(slot, lo12);
                    } else {
                        (void)zeus_rv64_patch_s_imm12(slot, lo12);
                    }
                    break;
                }
                case R_RISCV_TPREL_HI20: {
                    int64_t tprel = (int64_t)(tgt_tls_off + (uint64_t)r->addend);
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(tprel, &hi, &lo12);
                    (void)zeus_rv64_patch_u_imm20(slot, hi);
                    break;
                }
                case R_RISCV_TPREL_LO12_I:
                case R_RISCV_TPREL_LO12_S: {
                    int64_t tprel = (int64_t)(tgt_tls_off + (uint64_t)r->addend);
                    uint32_t hi = 0u;
                    int32_t lo12 = 0;
                    zeus_rv64_split_hi20_lo12(tprel, &hi, &lo12);
                    if (r->rtype == R_RISCV_TPREL_LO12_I) {
                        (void)zeus_rv64_patch_i_imm12(slot, lo12);
                    } else {
                        (void)zeus_rv64_patch_s_imm12(slot, lo12);
                    }
                    break;
                }
                case R_RISCV_JAL: {
                    bool via_plt = (!is_def) || (gi != UINT32_MAX && lk.gsyms[gi].is_ifunc);
                    if (via_plt && (gi == UINT32_MAX || lk.gsyms[gi].plt_idx == UINT32_MAX)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_JAL missing PLT slot");
                        goto cleanup;
                    }
                    uint64_t dest = via_plt ? (plt_off + (uint64_t)lk.gsyms[gi].plt_idx * plt_entry_sz)
                                            : (tgt_vm + (uint64_t)r->addend);
                    int64_t rel = (int64_t)dest - (int64_t)pc_vm;
                    if (!zeus_rv64_patch_jal(sbuf, (size_t)r->off, rel)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_JAL out of range");
                        goto cleanup;
                    }
                    break;
                }
                case R_RISCV_BRANCH: {
                    int64_t rel = (int64_t)((tgt_vm + (uint64_t)r->addend) - pc_vm);
                    if (!zeus_rv64_patch_branch(sbuf, (size_t)r->off, rel)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_BRANCH out of range");
                        goto cleanup;
                    }
                    break;
                }
                case R_RISCV_32_PCREL:
                    zeus_write_le32(slot, (uint32_t)((tgt_vm + (uint64_t)r->addend) - pc_vm));
                    break;
                case R_RISCV_ADD8:
                    slot[0] = (uint8_t)(slot[0] + (uint8_t)(tgt_vm + (uint64_t)r->addend));
                    break;
                case R_RISCV_SUB8:
                    slot[0] = (uint8_t)(slot[0] - (uint8_t)(tgt_vm + (uint64_t)r->addend));
                    break;
                case R_RISCV_SET8:
                    slot[0] = (uint8_t)(tgt_vm + (uint64_t)r->addend);
                    break;
                case R_RISCV_SET6:
                    slot[0] = (uint8_t)((slot[0] & 0xc0u) |
                                        ((uint8_t)(tgt_vm + (uint64_t)r->addend) & 0x3fu));
                    break;
                case R_RISCV_SUB6:
                    slot[0] = (uint8_t)((slot[0] & 0xc0u) |
                                        (((uint8_t)(slot[0] - (uint8_t)(tgt_vm + (uint64_t)r->addend))) & 0x3fu));
                    break;
                case R_RISCV_ADD16: {
                    uint16_t v16 = rd16(slot);
                    zeus_write_le16(slot, (uint16_t)(v16 + (uint16_t)(tgt_vm + (uint64_t)r->addend)));
                    break;
                }
                case R_RISCV_SUB16: {
                    uint16_t v16 = rd16(slot);
                    zeus_write_le16(slot, (uint16_t)(v16 - (uint16_t)(tgt_vm + (uint64_t)r->addend)));
                    break;
                }
                case R_RISCV_SET16:
                    zeus_write_le16(slot, (uint16_t)(tgt_vm + (uint64_t)r->addend));
                    break;
                case R_RISCV_ADD32: {
                    uint32_t v32 = rd32(slot);
                    zeus_write_le32(slot, (uint32_t)(v32 + (uint32_t)(tgt_vm + (uint64_t)r->addend)));
                    break;
                }
                case R_RISCV_SUB32: {
                    uint32_t v32 = rd32(slot);
                    zeus_write_le32(slot, (uint32_t)(v32 - (uint32_t)(tgt_vm + (uint64_t)r->addend)));
                    break;
                }
                case R_RISCV_SET32:
                    zeus_write_le32(slot, (uint32_t)(tgt_vm + (uint64_t)r->addend));
                    break;
                case R_RISCV_ADD64: {
                    if (sbuf->len - r->off < 8u) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_ADD64 out of bounds");
                        goto cleanup;
                    }
                    uint64_t v64 = rd64(slot);
                    zeus_write_le64(slot, v64 + tgt_vm + (uint64_t)r->addend);
                    break;
                }
                case R_RISCV_SUB64: {
                    if (sbuf->len - r->off < 8u) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: R_RISCV_SUB64 out of bounds");
                        goto cleanup;
                    }
                    uint64_t v64 = rd64(slot);
                    zeus_write_le64(slot, v64 - (tgt_vm + (uint64_t)r->addend));
                    break;
                }
                case R_RISCV_64: {
                    if (is_static) {
                        if (r->off > sbuf->len || sbuf->len - r->off < 8u) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: static R_RISCV_64 out of section bounds");
                            goto cleanup;
                        }
                        zeus_write_le64(slot, is_def ? (tgt_vm + (uint64_t)r->addend) : 0u);
                    } else if (is_def && is_ifunc) {
                        if (r->addend != 0) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: non-zero addend on IFUNC R_RISCV_64 relocation is unsupported");
                            goto cleanup;
                        }
                        if (!el_add_dyn_rela(&lk, pc_vm, 0u, R_RISCV_IRELATIVE, (int64_t)tgt_vm)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    } else if (is_def) {
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        if (!el_add_dyn_rela(&lk, pc_vm, 0u, R_RISCV_RELATIVE, (int64_t)dest)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    } else {
                        if (gi == UINT32_MAX || lk.gsyms[gi].dynsym_idx == 0u) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: R_RISCV_64 missing dynsym entry");
                            goto cleanup;
                        }
                        if (!el_add_dyn_rela(&lk, pc_vm, lk.gsyms[gi].dynsym_idx,
                                             R_RISCV_64, r->addend)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    }
                    break;
                }
                default:
                    free(dynsym_gsyms); free(dynsym_name_offs);
                    el_err(diags, "elf_link: unsupported RISC-V ELF relocation type");
                    goto cleanup;
            }
        } else {
            switch (r->rtype) {
                case R_X86_64_PLT32:
                case R_X86_64_PC32: {
                    bool via_plt = (!is_def) || (gi != UINT32_MAX && lk.gsyms[gi].is_ifunc);
                    if (via_plt && (gi == UINT32_MAX || lk.gsyms[gi].plt_idx == UINT32_MAX)) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: x86_64 PC32/PLT32 missing PLT slot");
                        goto cleanup;
                    }
                    uint64_t dest = via_plt ? (plt_off + (uint64_t)lk.gsyms[gi].plt_idx * plt_entry_sz)
                                            : tgt_vm;
                    int64_t rel = (int64_t)((dest + (uint64_t)r->addend) - pc_vm);
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: x86_64 PC32/PLT32 relocation out of range");
                        goto cleanup;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                case R_X86_64_GOTPCREL:
                case R_X86_64_GOTPCRELX:
                case R_X86_64_REX_GOTPCRELX: {
                    if (gi == UINT32_MAX || lk.gsyms[gi].got_idx == UINT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: x86_64 GOTPCREL missing GOT slot");
                        goto cleanup;
                    }
                    uint64_t gvm = got_vaddr + (uint64_t)lk.gsyms[gi].got_idx * 8u;
                    int64_t rel = (int64_t)((gvm + (uint64_t)r->addend) - pc_vm);
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: x86_64 GOTPCREL relocation out of range");
                        goto cleanup;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                case R_X86_64_64: {
                    if (is_static) {
                        if (r->off > sbuf->len || sbuf->len - r->off < 8u) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: static R_X86_64_64 out of section bounds");
                            goto cleanup;
                        }
                        zeus_write_le64(slot, is_def ? (tgt_vm + (uint64_t)r->addend) : 0u);
                    } else if (is_def && is_ifunc) {
                        if (r->addend != 0) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: non-zero addend on IFUNC R_X86_64_64 relocation is unsupported");
                            goto cleanup;
                        }
                        if (!el_add_dyn_rela(&lk, pc_vm, 0u, R_X86_64_IRELATIVE, (int64_t)tgt_vm)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    } else if (is_def) {
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        if (!el_add_dyn_rela(&lk, pc_vm, 0u, R_X86_64_RELATIVE, (int64_t)dest)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    } else {
                        if (gi == UINT32_MAX || lk.gsyms[gi].dynsym_idx == 0u) {
                            free(dynsym_gsyms); free(dynsym_name_offs);
                            el_err(diags, "elf_link: R_X86_64_64 missing dynsym entry");
                            goto cleanup;
                        }
                        if (!el_add_dyn_rela(&lk, pc_vm, lk.gsyms[gi].dynsym_idx,
                                             R_X86_64_64, r->addend)) {
                            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
                        }
                    }
                    break;
                }
                case R_X86_64_TPOFF32: {
                    uint64_t aligned_memsz = align64(tls_memsz, tls_al);
                    int64_t tpoff = (int64_t)((tgt_tls_off - aligned_memsz) + (uint64_t)r->addend);
                    if (tpoff < INT32_MIN || tpoff > INT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: x86_64 TPOFF32 out of range");
                        goto cleanup;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)tpoff);
                    break;
                }
                case R_X86_64_TLSGD: {
                    uint32_t ti = el_get_tls_got(&lk, gi != UINT32_MAX, gi, r->obj_idx, r->sym_idx, 0);
                    if (ti == UINT32_MAX) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
                    uint64_t td_vm = got_vaddr + tls_got_rel_off + (uint64_t)ti * 16u;
                    int64_t rel = (int64_t)((td_vm + (uint64_t)r->addend) - pc_vm);
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        free(dynsym_gsyms); free(dynsym_name_offs);
                        el_err(diags, "elf_link: x86_64 TLSGD relocation out of range");
                        goto cleanup;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                default:
                    free(dynsym_gsyms); free(dynsym_name_offs);
                    el_err(diags, "elf_link: unsupported x86_64 ELF relocation type");
                    goto cleanup;
            }
        }
    }

    /* 8. Serialize .dynsym, .rela.dyn, and .dynamic (dynamic mode only) */
    if (!is_static) {
    uint16_t cur_extra_sh = 13u;
    if (eh_buf.len > 0u) { cur_extra_sh++; }
    if (lk.init_array.len > 0u) { cur_extra_sh++; }
    if (lk.fini_array.len > 0u) { cur_extra_sh++; }
    uint16_t tdata_shndx = (lk.tdata.len > 0u) ? cur_extra_sh++ : 12u;
    uint16_t tbss_shndx = (lk.tbss_size > 0u) ? cur_extra_sh++ : tdata_shndx;
    if (!zeus_buf_push_zero(&dynsym, 24u)) { free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup; }
    for (uint32_t s = 1u; s < n_dynsyms; s++) {
        const ElGlobalSym *gs = &lk.gsyms[dynsym_gsyms[s]];
        uint8_t bind = gs->is_weak ? EL_STB_WEAK : EL_STB_GLOBAL;
        uint8_t stype = gs->is_defined
                            ? (gs->is_ifunc ? EL_STT_GNU_IFUNC
                               : ((gs->sec == ESEC_TEXT) ? EL_STT_FUNC
                                  : ((gs->sec == ESEC_TDATA || gs->sec == ESEC_TBSS) ? EL_STT_TLS
                                     : EL_STT_OBJECT)))
                            : (gs->is_tls ? EL_STT_TLS : EL_STT_NOTYPE);
        uint16_t shndx = 0u;
        uint64_t val = 0u;
        if (gs->is_defined) {
            /* Section indices in final ELF: 1=.interp, 2=.hash, 3=.dynsym, 4=.dynstr, 5=.rela.dyn,
             * 6=.text, 7=.plt, 8=.rodata, 9=.dynamic, 10=.got, 11=.data, 12=.bss */
            if (gs->sec == ESEC_TDATA) {
                shndx = tdata_shndx;
                val = gs->off; /* STT_TLS st_value is offset within PT_TLS */
            } else if (gs->sec == ESEC_TBSS) {
                shndx = tbss_shndx;
                val = tbss_off_in_tls + gs->off;
            } else {
                shndx = (gs->sec == ESEC_TEXT) ? 6u
                      : (gs->sec == ESEC_RODATA) ? 8u
                      : (gs->sec == ESEC_DATA) ? 11u : 12u;
                val = sec_base[gs->sec] + gs->off;
            }
        }
        if (!zeus_buf_push_le32(&dynsym, dynsym_name_offs[s]) ||
            !zeus_buf_push_u8(&dynsym, (uint8_t)((bind << 4) | stype)) ||
            !zeus_buf_push_u8(&dynsym, 0u) ||
            !zeus_buf_push_le16(&dynsym, shndx) ||
            !zeus_buf_push_le64(&dynsym, val) ||
            !zeus_buf_push_le64(&dynsym, gs->sym_size)) {
            free(dynsym_gsyms); free(dynsym_name_offs); goto cleanup;
        }
    }
    free(dynsym_gsyms);
    free(dynsym_name_offs);
    dynsym_gsyms = NULL;
    dynsym_name_offs = NULL;

    for (uint32_t i = 0u; i < lk.dyn_rela_count; i++) {
        const ElDynRela *dr = &lk.dyn_relas[i];
        uint64_t info = ((uint64_t)dr->sym_idx << 32) | (uint64_t)dr->rtype;
        if (!zeus_buf_push_le64(&rela_dyn, dr->offset) ||
            !zeus_buf_push_le64(&rela_dyn, info) ||
            !zeus_buf_push_le64(&rela_dyn, (uint64_t)dr->addend)) {
            goto cleanup;
        }
    }
    if (rela_dyn.len != (size_t)rela_sz) {
        el_err(diags, "elf_link: internal .rela.dyn size mismatch");
        goto cleanup;
    }

    for (uint32_t i = 0u; i < n_needed; i++) {
        if (!zeus_buf_push_le64(&dynamic_buf, EL_DT_NEEDED) ||
            !zeus_buf_push_le64(&dynamic_buf, needed_offs[i])) { goto cleanup; }
    }
    uint64_t flags1 = EL_DF_1_NOW | (opts->is_shared ? 0u : EL_DF_1_PIE);
    if (!zeus_buf_push_le64(&dynamic_buf, EL_DT_HASH)     || !zeus_buf_push_le64(&dynamic_buf, hash_off) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_STRTAB)   || !zeus_buf_push_le64(&dynamic_buf, dynstr_off) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_SYMTAB)   || !zeus_buf_push_le64(&dynamic_buf, dynsym_off) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_STRSZ)    || !zeus_buf_push_le64(&dynamic_buf, dynstr.len) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_SYMENT)   || !zeus_buf_push_le64(&dynamic_buf, 24u) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_RELA)     || !zeus_buf_push_le64(&dynamic_buf, rela_off) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_RELASZ)   || !zeus_buf_push_le64(&dynamic_buf, rela_sz) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_RELAENT)  || !zeus_buf_push_le64(&dynamic_buf, 24u) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_FLAGS)    || !zeus_buf_push_le64(&dynamic_buf, EL_DF_BIND_NOW) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_FLAGS_1)  || !zeus_buf_push_le64(&dynamic_buf, flags1) ||
        (lk.init_array.len > 0u &&
         (!zeus_buf_push_le64(&dynamic_buf, EL_DT_INIT_ARRAY)   || !zeus_buf_push_le64(&dynamic_buf, init_arr_off) ||
          !zeus_buf_push_le64(&dynamic_buf, EL_DT_INIT_ARRAYSZ) || !zeus_buf_push_le64(&dynamic_buf, lk.init_array.len))) ||
        (lk.fini_array.len > 0u &&
         (!zeus_buf_push_le64(&dynamic_buf, EL_DT_FINI_ARRAY)   || !zeus_buf_push_le64(&dynamic_buf, fini_arr_off) ||
          !zeus_buf_push_le64(&dynamic_buf, EL_DT_FINI_ARRAYSZ) || !zeus_buf_push_le64(&dynamic_buf, lk.fini_array.len))) ||
        (has_ver &&
         (!zeus_buf_push_le64(&dynamic_buf, EL_DT_VERSYM)     || !zeus_buf_push_le64(&dynamic_buf, versym_off) ||
          !zeus_buf_push_le64(&dynamic_buf, EL_DT_VERNEED)    || !zeus_buf_push_le64(&dynamic_buf, verneed_off) ||
          !zeus_buf_push_le64(&dynamic_buf, EL_DT_VERNEEDNUM) || !zeus_buf_push_le64(&dynamic_buf, verneed_num))) ||
        !zeus_buf_push_le64(&dynamic_buf, EL_DT_NULL)     || !zeus_buf_push_le64(&dynamic_buf, 0u)) {
        goto cleanup;
    }
    if (dynamic_buf.len != (size_t)dynamic_sz) {
        el_err(diags, "elf_link: internal .dynamic size mismatch");
        goto cleanup;
    }
    } /* end if (!is_static) */

    /* 9. Build .shstrtab & compute section header offset */
    (void)zeus_buf_push_u8(&shstrtab, 0u);
    uint32_t sn_interp  = is_static ? 0u : el_shstr_add(&shstrtab, ".interp");
    uint32_t sn_hash    = is_static ? 0u : el_shstr_add(&shstrtab, ".hash");
    uint32_t sn_dynsym  = is_static ? 0u : el_shstr_add(&shstrtab, ".dynsym");
    uint32_t sn_dynstr  = is_static ? 0u : el_shstr_add(&shstrtab, ".dynstr");
    uint32_t sn_rela    = is_static ? 0u : el_shstr_add(&shstrtab, ".rela.dyn");
    uint32_t sn_text    = el_shstr_add(&shstrtab, ".text");
    uint32_t sn_plt     = is_static ? 0u : el_shstr_add(&shstrtab, ".plt");
    uint32_t sn_rodata  = el_shstr_add(&shstrtab, ".rodata");
    uint32_t sn_dynamic = is_static ? 0u : el_shstr_add(&shstrtab, ".dynamic");
    uint32_t sn_got     = el_shstr_add(&shstrtab, ".got");
    uint32_t sn_data    = el_shstr_add(&shstrtab, ".data");
    uint32_t sn_bss     = el_shstr_add(&shstrtab, ".bss");
    uint32_t sn_eh      = (eh_buf.len > 0u) ? el_shstr_add(&shstrtab, ".eh_frame") : 0u;
    uint32_t sn_initarr = (lk.init_array.len > 0u) ? el_shstr_add(&shstrtab, ".init_array") : 0u;
    uint32_t sn_finiarr = (lk.fini_array.len > 0u) ? el_shstr_add(&shstrtab, ".fini_array") : 0u;
    uint32_t sn_tdata   = (lk.tdata.len > 0u) ? el_shstr_add(&shstrtab, ".tdata") : 0u;
    uint32_t sn_tbss    = (lk.tbss_size > 0u) ? el_shstr_add(&shstrtab, ".tbss") : 0u;
    uint32_t sn_versym  = has_ver ? el_shstr_add(&shstrtab, ".gnu.version") : 0u;
    uint32_t sn_verneed = has_ver ? el_shstr_add(&shstrtab, ".gnu.version_r") : 0u;
    uint32_t sn_abinote = has_abi_note ? el_shstr_add(&shstrtab, ".note.ABI-tag") : 0u;
    uint32_t sn_dline   = (dbg_line_buf.len > 0u) ? el_shstr_add(&shstrtab, ".debug_line") : 0u;
    uint32_t sn_dinfo   = (dbg_info_buf.len > 0u) ? el_shstr_add(&shstrtab, ".debug_info") : 0u;
    uint32_t sn_dabbrev = (dbg_abbrev_buf.len > 0u) ? el_shstr_add(&shstrtab, ".debug_abbrev") : 0u;
    uint32_t sn_shstr   = el_shstr_add(&shstrtab, ".shstrtab");

    uint64_t extra_cur = rw_fileoff + rw_filesz;
    uint64_t dline_fileoff = extra_cur;   extra_cur += dbg_line_buf.len;
    uint64_t dinfo_fileoff = extra_cur;   extra_cur += dbg_info_buf.len;
    uint64_t dabbrev_fileoff = extra_cur; extra_cur += dbg_abbrev_buf.len;
    uint64_t shstr_fileoff = extra_cur;
    uint64_t shdr_fileoff = align64(shstr_fileoff + shstrtab.len, 8u);
    uint16_t n_extra_sh = (uint16_t)((eh_buf.len > 0u ? 1u : 0u) +
                                     (lk.init_array.len > 0u ? 1u : 0u) +
                                     (lk.fini_array.len > 0u ? 1u : 0u) +
                                     (lk.tdata.len > 0u ? 1u : 0u) +
                                     (lk.tbss_size > 0u ? 1u : 0u) +
                                     (has_ver ? 2u : 0u) +
                                     (has_abi_note ? 1u : 0u) +
                                     (dbg_line_buf.len > 0u ? 1u : 0u) +
                                     (dbg_info_buf.len > 0u ? 1u : 0u) +
                                     (dbg_abbrev_buf.len > 0u ? 1u : 0u));
    uint16_t base_sh_cnt = is_static ? 6u : 13u; /* static: NULL, .text, .rodata, .got, .data, .bss */
    uint16_t shstr_shndx = (uint16_t)(base_sh_cnt + n_extra_sh);
    uint16_t n_shdrs = (uint16_t)(shstr_shndx + 1u);

    uint64_t entry_vaddr = 0u;
    if (!opts->is_shared) {
        entry_vaddr = (synth_start_off != UINT64_MAX)
                          ? (base_vaddr + text_off + synth_start_off)
                          : (sec_base[lk.gsyms[user_start_gi].sec] + lk.gsyms[user_start_gi].off);
    }

    /* 10. Emit ELF64 Header (64 bytes) */
    uint8_t e_ident[16] = {
        0x7fu, 'E', 'L', 'F', 2u, 1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
    };
    uint16_t out_em = (arch == EL_ARCH_X86_64) ? EL_EM_X86_64
                    : (arch == EL_ARCH_RISCV64 ? EL_EM_RISCV : EL_EM_AARCH64);
    uint32_t out_eflags = (arch == EL_ARCH_RISCV64)
                              ? (EL_EF_RISCV_RVC | EL_EF_RISCV_FLOAT_DOUBLE)
                              : 0u;
    if (!zeus_buf_push_bytes(&out, e_ident, 16u) ||
        !zeus_buf_push_le16(&out, is_static ? EL_ET_EXEC : EL_ET_DYN) ||
        !zeus_buf_push_le16(&out, out_em) ||
        !zeus_buf_push_le32(&out, 1u) ||
        !zeus_buf_push_le64(&out, entry_vaddr) ||
        !zeus_buf_push_le64(&out, phdr_off) ||
        !zeus_buf_push_le64(&out, shdr_fileoff) ||
        !zeus_buf_push_le32(&out, out_eflags) ||
        !zeus_buf_push_le16(&out, 64u) ||
        !zeus_buf_push_le16(&out, 56u) ||
        !zeus_buf_push_le16(&out, (uint16_t)n_phdrs) ||
        !zeus_buf_push_le16(&out, 64u) ||
        !zeus_buf_push_le16(&out, n_shdrs) ||
        !zeus_buf_push_le16(&out, shstr_shndx)) {
        goto cleanup;
    }

    /* Program Headers */
    if (!is_static) {
        if (!push_phdr(&out, EL_PT_PHDR, EL_PF_R, phdr_off, phdr_off, phdr_sz, phdr_sz, 8u)) {
            goto cleanup;
        }
        if (!opts->is_shared) {
            if (!push_phdr(&out, EL_PT_INTERP, EL_PF_R, interp_off, interp_off,
                           interp_len, interp_len, 1u)) {
                goto cleanup;
            }
            if (has_abi_note && !push_phdr(&out, EL_PT_NOTE, EL_PF_R, note_off, note_off,
                                           sizeof(abi_note), sizeof(abi_note), 4u)) {
                goto cleanup;
            }
        }
    }
    if (!push_phdr(&out, EL_PT_LOAD, EL_PF_R | EL_PF_X, 0u, base_vaddr, rx_filesz, rx_filesz, page_size) ||
        !push_phdr(&out, EL_PT_LOAD, EL_PF_R | EL_PF_W, rw_fileoff, rw_vaddr,
                   rw_filesz, rw_memsz, page_size) ||
        (!is_static && !push_phdr(&out, EL_PT_DYNAMIC, EL_PF_R | EL_PF_W, dynamic_off, dynamic_off,
                                  dynamic_sz, dynamic_sz, 8u)) ||
        (has_tls && !push_phdr(&out, EL_PT_TLS, EL_PF_R, tdata_off, base_vaddr + tdata_off,
                               lk.tdata.len, tls_memsz, tls_al)) ||
        !push_phdr(&out, EL_PT_GNU_STACK, EL_PF_R | EL_PF_W, 0u, 0u, 0u, 0u, 16u)) {
        goto cleanup;
    }

    /* Emit RX Segment Contents */
    if (!is_static) {
        if (interp_len > 0u && !zeus_buf_push_bytes(&out, interp_str, interp_len)) { goto cleanup; }
        if (has_abi_note && (!zeus_buf_push_zero(&out, (size_t)note_off - out.len) ||
                             !zeus_buf_push_bytes(&out, abi_note, sizeof(abi_note)))) {
            goto cleanup;
        }
        if (!zeus_buf_push_zero(&out, (size_t)hash_off - out.len) ||
            !zeus_buf_push_bytes(&out, hashtab.data, hashtab.len) ||
            !zeus_buf_push_zero(&out, (size_t)dynsym_off - out.len) ||
            !zeus_buf_push_bytes(&out, dynsym.data, dynsym.len) ||
            !zeus_buf_push_zero(&out, (size_t)dynstr_off - out.len) ||
            !zeus_buf_push_bytes(&out, dynstr.data, dynstr.len) ||
            (has_ver && (!zeus_buf_push_zero(&out, (size_t)versym_off - out.len) ||
                         !zeus_buf_push_bytes(&out, versym_buf.data, versym_buf.len) ||
                         !zeus_buf_push_zero(&out, (size_t)verneed_off - out.len) ||
                         !zeus_buf_push_bytes(&out, verneed_buf.data, verneed_buf.len))) ||
            !zeus_buf_push_zero(&out, (size_t)rela_off - out.len) ||
            (rela_dyn.len > 0u && !zeus_buf_push_bytes(&out, rela_dyn.data, rela_dyn.len))) {
            goto cleanup;
        }
    }
    if (!zeus_buf_push_zero(&out, (size_t)text_off - out.len) ||
        (lk.text.len > 0u && !zeus_buf_push_bytes(&out, lk.text.data, lk.text.len)) ||
        (!is_static && (!zeus_buf_push_zero(&out, (size_t)plt_off - out.len) ||
                        (plt_buf.len > 0u && !zeus_buf_push_bytes(&out, plt_buf.data, plt_buf.len)))) ||
        !zeus_buf_push_zero(&out, (size_t)rodata_off - out.len) ||
        (lk.rodata.len > 0u && !zeus_buf_push_bytes(&out, lk.rodata.data, lk.rodata.len)) ||
        (eh_buf.len > 0u && (!zeus_buf_push_zero(&out, (size_t)eh_off - out.len) ||
                             !zeus_buf_push_bytes(&out, eh_buf.data, eh_buf.len)))) {
        goto cleanup;
    }

    /* Emit RW Segment Contents */
    if (!is_static) {
        if (!zeus_buf_push_zero(&out, (size_t)dynamic_off - out.len) ||
            !zeus_buf_push_bytes(&out, dynamic_buf.data, dynamic_buf.len)) {
            goto cleanup;
        }
    }
    if (!zeus_buf_push_zero(&out, (size_t)got_off - out.len)) {
        goto cleanup;
    }
    size_t got_file_pos = out.len;
    if (!zeus_buf_push_zero(&out, (size_t)got_sz)) { goto cleanup; }
    /* Populate static GOT entries directly in static ET_EXEC mode (no dynamic loader) */
    if (is_static && lk.got_count > 0u) {
        for (uint32_t i = 0u; i < lk.got_count; i++) {
            const ElGlobalSym *gs = &lk.gsyms[lk.gots[i]];
            uint64_t svm = gs->is_defined ? (sec_base[gs->sec] + gs->off) : 0u;
            zeus_write_le64(out.data + got_file_pos + (size_t)i * 8u, svm);
        }
    }
    /* Populate static DTPREL64 offsets (toff - 0x800) for RV64 local TLS GOT entries (dsym == 0) */
    if (arch == EL_ARCH_RISCV64 && lk.tls_got_count > 0u) {
        for (uint32_t i = 0u; i < lk.tls_got_count; i++) {
            const ElTlsGot *tg = &lk.tls_gots[i];
            uint32_t dsym = 0u;
            int64_t toff_add = tg->addend;
            if (tg->is_global) {
                const ElGlobalSym *gs = &lk.gsyms[tg->gsym_idx];
                if (gs->dynsym_idx != 0u) {
                    dsym = gs->dynsym_idx;
                } else {
                    uint64_t toff = (gs->sec == ESEC_TDATA) ? gs->off
                                  : ((gs->sec == ESEC_TBSS) ? (tbss_off_in_tls + gs->off) : 0u);
                    toff_add = (int64_t)toff + tg->addend;
                }
            } else {
                const ElObjSym *ls = &lk.objs[tg->obj_idx].syms[tg->sym_idx];
                uint64_t toff = (ls->sec == ESEC_TDATA) ? ls->off
                              : ((ls->sec == ESEC_TBSS) ? (tbss_off_in_tls + ls->off) : 0u);
                toff_add = (int64_t)toff + tg->addend;
            }
            if (dsym == 0u) {
                size_t slot_off = got_file_pos + (size_t)tls_got_rel_off + (size_t)i * 16u + 8u;
                zeus_write_le64(out.data + slot_off, (uint64_t)toff_add - 0x800u);
            }
        }
    }
    if (!zeus_buf_push_zero(&out, (size_t)init_arr_off - out.len) ||
        (lk.init_array.len > 0u && !zeus_buf_push_bytes(&out, lk.init_array.data, lk.init_array.len)) ||
        !zeus_buf_push_zero(&out, (size_t)fini_arr_off - out.len) ||
        (lk.fini_array.len > 0u && !zeus_buf_push_bytes(&out, lk.fini_array.data, lk.fini_array.len)) ||
        !zeus_buf_push_zero(&out, (size_t)tdata_off - out.len) ||
        (lk.tdata.len > 0u && !zeus_buf_push_bytes(&out, lk.tdata.data, lk.tdata.len)) ||
        !zeus_buf_push_zero(&out, (size_t)data_off - out.len) ||
        (lk.data.len > 0u && !zeus_buf_push_bytes(&out, lk.data.data, lk.data.len))) {
        goto cleanup;
    }

    /* Emit optional non-ALLOC DWARF sections, .shstrtab, & Section Header Table */
    if ((dbg_line_buf.len > 0u && !zeus_buf_push_bytes(&out, dbg_line_buf.data, dbg_line_buf.len)) ||
        (dbg_info_buf.len > 0u && !zeus_buf_push_bytes(&out, dbg_info_buf.data, dbg_info_buf.len)) ||
        (dbg_abbrev_buf.len > 0u && !zeus_buf_push_bytes(&out, dbg_abbrev_buf.data, dbg_abbrev_buf.len))) {
        goto cleanup;
    }
    if (out.len != (size_t)shstr_fileoff) {
        el_err(diags, "elf_link: internal .shstrtab layout mismatch");
        goto cleanup;
    }
    if (!zeus_buf_push_bytes(&out, shstrtab.data, shstrtab.len) ||
        !zeus_buf_push_zero(&out, (size_t)shdr_fileoff - out.len)) {
        goto cleanup;
    }
    if (!push_shdr(&out, 0u, EL_SHT_NULL, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u) ||
        (!is_static && !push_shdr(&out, sn_interp, EL_SHT_PROGBITS, interp_len > 0u ? EL_SHF_ALLOC : 0u,
                   interp_len > 0u ? interp_off : 0u, interp_off, interp_len, 0u, 0u, 1u, 0u)) ||
        (!is_static && !push_shdr(&out, sn_hash, EL_SHT_HASH, EL_SHF_ALLOC, hash_off, hash_off, hashtab.len,
                   3u, 0u, 8u, 4u)) ||
        (!is_static && !push_shdr(&out, sn_dynsym, EL_SHT_DYNSYM, EL_SHF_ALLOC, dynsym_off, dynsym_off, dynsym_sz,
                   4u, 1u, 8u, 24u)) ||
        (!is_static && !push_shdr(&out, sn_dynstr, EL_SHT_STRTAB, EL_SHF_ALLOC, dynstr_off, dynstr_off, dynstr.len,
                   0u, 0u, 1u, 0u)) ||
        (!is_static && !push_shdr(&out, sn_rela, EL_SHT_RELA, EL_SHF_ALLOC, rela_off, rela_off, rela_sz,
                   3u, 0u, 8u, 24u)) ||
        !push_shdr(&out, sn_text, EL_SHT_PROGBITS, EL_SHF_ALLOC | EL_SHF_EXECINSTR,
                   base_vaddr + text_off, text_off, lk.text.len, 0u, 0u, 16u, 0u) ||
        (!is_static && !push_shdr(&out, sn_plt, EL_SHT_PROGBITS, EL_SHF_ALLOC | EL_SHF_EXECINSTR,
                   plt_vaddr, plt_off, plt_sz, 0u, 0u, 16u, plt_entry_sz)) ||
        !push_shdr(&out, sn_rodata, EL_SHT_PROGBITS, EL_SHF_ALLOC,
                   base_vaddr + rodata_off, rodata_off, lk.rodata.len, 0u, 0u, 64u, 0u) ||
        (!is_static && !push_shdr(&out, sn_dynamic, EL_SHT_DYNAMIC, EL_SHF_ALLOC | EL_SHF_WRITE,
                   dynamic_off, dynamic_off, dynamic_sz, 4u, 0u, 8u, 16u)) ||
        !push_shdr(&out, sn_got, EL_SHT_PROGBITS, EL_SHF_ALLOC | EL_SHF_WRITE,
                   got_vaddr, got_off, got_sz, 0u, 0u, 16u, 8u) ||
        !push_shdr(&out, sn_data, EL_SHT_PROGBITS, EL_SHF_ALLOC | EL_SHF_WRITE,
                   base_vaddr + data_off, data_off, lk.data.len, 0u, 0u, 64u, 0u) ||
        !push_shdr(&out, sn_bss, EL_SHT_NOBITS, EL_SHF_ALLOC | EL_SHF_WRITE,
                   bss_vaddr, rw_fileoff + rw_filesz, lk.bss_size, 0u, 0u, 64u, 0u) ||
        (eh_buf.len > 0u && !push_shdr(&out, sn_eh, EL_SHT_PROGBITS, EL_SHF_ALLOC,
                   base_vaddr + eh_off, eh_off, eh_buf.len, 0u, 0u, 8u, 0u)) ||
        (lk.init_array.len > 0u && !push_shdr(&out, sn_initarr, EL_SHT_INIT_ARRAY,
                   EL_SHF_ALLOC | EL_SHF_WRITE, base_vaddr + init_arr_off, init_arr_off,
                   lk.init_array.len, 0u, 0u, 8u, 8u)) ||
        (lk.fini_array.len > 0u && !push_shdr(&out, sn_finiarr, EL_SHT_FINI_ARRAY,
                   EL_SHF_ALLOC | EL_SHF_WRITE, base_vaddr + fini_arr_off, fini_arr_off,
                   lk.fini_array.len, 0u, 0u, 8u, 8u)) ||
        (lk.tdata.len > 0u && !push_shdr(&out, sn_tdata, EL_SHT_PROGBITS,
                   EL_SHF_ALLOC | EL_SHF_WRITE | EL_SHF_TLS, base_vaddr + tdata_off, tdata_off,
                   lk.tdata.len, 0u, 0u, tls_al, 0u)) ||
        (lk.tbss_size > 0u && !push_shdr(&out, sn_tbss, EL_SHT_NOBITS,
                   EL_SHF_ALLOC | EL_SHF_WRITE | EL_SHF_TLS, base_vaddr + tdata_off + tbss_off_in_tls,
                   tdata_off + lk.tdata.len, lk.tbss_size, 0u, 0u, tls_al, 0u)) ||
        (has_ver && !push_shdr(&out, sn_versym, EL_SHT_GNU_VERSYM, EL_SHF_ALLOC,
                   versym_off, versym_off, versym_buf.len, 3u, 0u, 2u, 2u)) ||
        (has_ver && !push_shdr(&out, sn_verneed, EL_SHT_GNU_VERNEED, EL_SHF_ALLOC,
                   verneed_off, verneed_off, verneed_buf.len, 4u, verneed_num, 8u, 0u)) ||
        (has_abi_note && !push_shdr(&out, sn_abinote, EL_SHT_NOTE, EL_SHF_ALLOC,
                   note_off, note_off, sizeof(abi_note), 0u, 0u, 4u, 0u)) ||
        (dbg_line_buf.len > 0u && !push_shdr(&out, sn_dline, EL_SHT_PROGBITS, 0u,
                   0u, dline_fileoff, dbg_line_buf.len, 0u, 0u, 1u, 0u)) ||
        (dbg_info_buf.len > 0u && !push_shdr(&out, sn_dinfo, EL_SHT_PROGBITS, 0u,
                   0u, dinfo_fileoff, dbg_info_buf.len, 0u, 0u, 1u, 0u)) ||
        (dbg_abbrev_buf.len > 0u && !push_shdr(&out, sn_dabbrev, EL_SHT_PROGBITS, 0u,
                   0u, dabbrev_fileoff, dbg_abbrev_buf.len, 0u, 0u, 1u, 0u)) ||
        !push_shdr(&out, sn_shstr, EL_SHT_STRTAB, 0u, 0u, shstr_fileoff, shstrtab.len,
                   0u, 0u, 1u, 0u)) {
        goto cleanup;
    }

    /* 11. Write executable atomically (skip disk write for /dev/null) */
    if (strcmp(opts->out_path, "/dev/null") != 0) {
        (void)remove(opts->out_path);
        FILE *fp = fopen(opts->out_path, "wb");
        if (fp == NULL) {
            el_err_sym(diags, "elf_link: failed to open output for writing:", opts->out_path);
            goto cleanup;
        }
        bool w_ok = (fwrite(out.data, 1u, out.len, fp) == out.len);
        if (fclose(fp) != 0) { w_ok = false; }
        if (!w_ok) {
            el_err_sym(diags, "elf_link: write error on", opts->out_path);
            goto cleanup;
        }
#if defined(__APPLE__) || defined(__linux__) || defined(__unix__)
        (void)chmod(opts->out_path, 0755);
#endif
    }
    ok = true;

cleanup:
    free(rv_hi20_ht);
    for (uint32_t i = 0u; i < so_needed_cnt; i++) { free(so_needed_names[i]); }
    el_vermap_free(&vermap);
    zeus_buf_free(&versym_buf);
    zeus_buf_free(&verneed_buf);
    zeus_buf_free(&eh_buf);
    zeus_buf_free(&dbg_line_buf);
    zeus_buf_free(&dbg_info_buf);
    zeus_buf_free(&dbg_abbrev_buf);
    zeus_buf_free(&out);      zeus_buf_free(&dynstr);   zeus_buf_free(&dynsym);
    zeus_buf_free(&hashtab);  zeus_buf_free(&rela_dyn); zeus_buf_free(&plt_buf);
    zeus_buf_free(&dynamic_buf); zeus_buf_free(&shstrtab);
    el_free(&lk);
    zeus_lto_result_free(&lto_res);
    return ok;
}

/* =========================================================================
 * Tier 3 glibc Dummy ELF64 .so Stub Synthesizer (.abilist -> ET_DYN stub)
 * ========================================================================= */

typedef struct StubSymEntry {
    char *name;
    char *ver;
    uint32_t v_maj;
    uint32_t v_min;
    uint32_t v_pat;
    uint64_t sym_size;
    bool is_data;
} StubSymEntry;

static bool el_parse_glibc_ver(const char *v, uint32_t *out_maj, uint32_t *out_min,
                               uint32_t *out_pat) {
    if (v == NULL || strncmp(v, "GLIBC_", 6u) != 0) { return false; }
    const char *p = v + 6;
    if (*p < '0' || *p > '9') { return false; }
    uint32_t maj = 0u, min = 0u, pat = 0u;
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
    if (*p == '.') {
        p++;
        while (*p >= '0' && *p <= '9') {
            pat = pat * 10u + (uint32_t)(*p - '0');
            p++;
        }
    }
    if (*p != '\0') { return false; }
    *out_maj = maj;
    *out_min = min;
    *out_pat = pat;
    return true;
}

static bool el_ver_gt(uint32_t a_maj, uint32_t a_min, uint32_t a_pat,
                      uint32_t b_maj, uint32_t b_min, uint32_t b_pat) {
    if (a_maj != b_maj) { return a_maj > b_maj; }
    if (a_min != b_min) { return a_min > b_min; }
    return a_pat > b_pat;
}

bool zeus_elf_synthesize_stub_so_multi(const char *const *abilist_paths,
                                       size_t abilist_count,
                                       const char *folded_ver,
                                       const char *out_so_path,
                                       bool is_x86_64,
                                       bool is_riscv64,
                                       uint32_t max_major,
                                       uint32_t max_minor,
                                       ZeusDiagList *diags) {
    if (abilist_paths == NULL || abilist_count == 0u || abilist_paths[0] == NULL ||
        out_so_path == NULL) {
        el_err(diags, "elf_stub: invalid arguments");
        return false;
    }

    char soname[256];
    soname[0] = '\0';
    StubSymEntry *syms = NULL;
    uint32_t sym_cnt = 0u;
    uint32_t sym_cap = 0u;

    uint32_t f_maj = 0u, f_min = 0u, f_pat = 0u;
    bool has_folded_ver = (folded_ver != NULL && folded_ver[0] != '\0' &&
                           el_parse_glibc_ver(folded_ver, &f_maj, &f_min, &f_pat));

    bool ok = true;
    for (size_t fi = 0u; fi < abilist_count && ok; fi++) {
        const char *abilist_path = abilist_paths[fi];
        if (abilist_path == NULL || abilist_path[0] == '\0') { continue; }
        size_t flen = 0u;
        uint8_t *fbytes = el_read_file(abilist_path, &flen);
        if (fbytes == NULL) {
            if (fi == 0u) {
                el_err_sym(diags, "elf_stub: failed to read abilist", abilist_path);
                ok = false;
                break;
            }
            continue;
        }
        bool is_secondary = (fi > 0u);

        /* Parse .abilist line by line: <VER> <SYM> [F|D] [<SIZE>] */
        const char *s = (const char *)fbytes;
        size_t pos = 0u;
        while (pos < flen) {
            size_t line_start = pos;
            while (pos < flen && s[pos] != '\n') { pos++; }
            size_t line_end = pos;
            if (pos < flen && s[pos] == '\n') { pos++; }
            while (line_end > line_start &&
                   (s[line_end - 1u] == '\r' || s[line_end - 1u] == ' ' || s[line_end - 1u] == '\t')) {
                line_end--;
            }
            while (line_start < line_end && (s[line_start] == ' ' || s[line_start] == '\t')) {
                line_start++;
            }
            if (line_start >= line_end) { continue; }
            if (s[line_start] == '#') {
                /* Optional "# soname: libc.so.6" directive (primary file only) */
                size_t rem = line_end - line_start;
                if (!is_secondary && rem > 9u && memcmp(s + line_start, "# soname:", 9u) == 0) {
                    size_t q = line_start + 9u;
                    while (q < line_end && (s[q] == ' ' || s[q] == '\t')) { q++; }
                    size_t slen = line_end - q;
                    if (slen > 0u && slen < sizeof(soname)) {
                        memcpy(soname, s + q, slen);
                        soname[slen] = '\0';
                    }
                }
                continue;
            }
            /* Tokenize: <VER> <SYM> [F|D] [<SIZE>] */
            char toks[4][256];
            uint32_t nt = 0u;
            size_t q = line_start;
            while (q < line_end && nt < 4u) {
                while (q < line_end && (s[q] == ' ' || s[q] == '\t')) { q++; }
                if (q >= line_end) { break; }
                size_t t0 = q;
                while (q < line_end && s[q] != ' ' && s[q] != '\t') { q++; }
                size_t tl = q - t0;
                if (tl >= sizeof(toks[0])) { tl = sizeof(toks[0]) - 1u; }
                memcpy(toks[nt], s + t0, tl);
                toks[nt][tl] = '\0';
                nt++;
            }
            if (nt < 2u) { continue; }

            uint32_t vmaj = 0u, vmin = 0u, vpat = 0u;
            bool is_glibc_ver = el_parse_glibc_ver(toks[0], &vmaj, &vmin, &vpat);
            if (is_glibc_ver && max_major > 0u) {
                if (vmaj > max_major || (vmaj == max_major && vmin > max_minor)) {
                    continue;
                }
            }
            bool is_data = (nt >= 3u && (toks[2][0] == 'D' || toks[2][0] == 'd'));
            uint64_t sym_size = is_data ? 8u : 4u;
            if (nt >= 4u) {
                char *ep = NULL;
                unsigned long long parsed_sz = strtoull(toks[3], &ep, 0);
                if (ep != toks[3] && *ep == '\0' && parsed_sz > 0ull) {
                    sym_size = (uint64_t)parsed_sz;
                }
            }

            const char *eff_ver = toks[0];
            if (is_secondary && has_folded_ver) {
                eff_ver = folded_ver;
                vmaj = f_maj;
                vmin = f_min;
                vpat = f_pat;
            }

            /* Deduplicate symbol name: keep the highest allowed version as default
             * (secondary folded libs never overwrite primary libc symbols). */
            uint32_t existing = UINT32_MAX;
            for (uint32_t i = 0u; i < sym_cnt; i++) {
                if (strcmp(syms[i].name, toks[1]) == 0) {
                    existing = i;
                    break;
                }
            }
            if (existing != UINT32_MAX) {
                if (!is_secondary &&
                    el_ver_gt(vmaj, vmin, vpat,
                              syms[existing].v_maj, syms[existing].v_min, syms[existing].v_pat)) {
                    char *nv = el_strdup(eff_ver);
                    if (nv == NULL) { ok = false; break; }
                    free(syms[existing].ver);
                    syms[existing].ver = nv;
                    syms[existing].v_maj = vmaj;
                    syms[existing].v_min = vmin;
                    syms[existing].v_pat = vpat;
                    syms[existing].is_data = is_data;
                    syms[existing].sym_size = sym_size;
                }
                continue;
            }
            if (sym_cnt >= sym_cap) {
                uint32_t nc = sym_cap != 0u ? sym_cap * 2u : 256u;
                StubSymEntry *ns = (StubSymEntry *)zeus_realloc_array(syms, (size_t)nc,
                                                                      sizeof(StubSymEntry));
                if (ns == NULL) { ok = false; break; }
                syms = ns;
                sym_cap = nc;
            }
            char *sn = el_strdup(toks[1]);
            char *vn = el_strdup(eff_ver);
            if (sn == NULL || vn == NULL) { free(sn); free(vn); ok = false; break; }
            syms[sym_cnt].name = sn;
            syms[sym_cnt].ver = vn;
            syms[sym_cnt].v_maj = vmaj;
            syms[sym_cnt].v_min = vmin;
            syms[sym_cnt].v_pat = vpat;
            syms[sym_cnt].sym_size = sym_size;
            syms[sym_cnt].is_data = is_data;
            sym_cnt++;
        }
        free(fbytes);
    }

    if (soname[0] == '\0') {
        const char *base = out_so_path;
        for (const char *p = out_so_path; *p != '\0'; p++) {
            if (*p == '/' || *p == '\\') { base = p + 1; }
        }
        (void)snprintf(soname, sizeof(soname), "%s", base);
    }

    /* Collect distinct version strings (indices 2..n_vers+1) */
    const char *ver_names[256];
    uint32_t ver_offs[256];
    uint32_t n_vers = 0u;
    uint16_t *sym_vndx = NULL;

    ZeusBuf dynstr, dynsym, versym, verdef, dynamic, shstrtab, out;
    zeus_buf_init(&dynstr);   zeus_buf_init(&dynsym);
    zeus_buf_init(&versym);   zeus_buf_init(&verdef);
    zeus_buf_init(&dynamic);  zeus_buf_init(&shstrtab);
    zeus_buf_init(&out);

    if (!ok) { goto done; }

    sym_vndx = (uint16_t *)calloc((size_t)sym_cnt + 1u, sizeof(uint16_t));
    if (sym_vndx == NULL) { ok = false; goto done; }

    if (!zeus_buf_push_u8(&dynstr, 0u)) { ok = false; goto done; }
    uint32_t soname_off = el_shstr_add(&dynstr, soname);

    for (uint32_t i = 0u; i < sym_cnt; i++) {
        uint16_t vndx = 1u;
        for (uint32_t k = 0u; k < n_vers; k++) {
            if (strcmp(ver_names[k], syms[i].ver) == 0) {
                vndx = (uint16_t)(k + 2u);
                break;
            }
        }
        if (vndx == 1u && n_vers < 256u) {
            ver_names[n_vers] = syms[i].ver;
            ver_offs[n_vers] = el_shstr_add(&dynstr, syms[i].ver);
            vndx = (uint16_t)(n_vers + 2u);
            n_vers++;
        }
        sym_vndx[i] = vndx;
    }

    /* .dynsym: index 0 = STN_UNDEF, 1..sym_cnt = global defined stubs */
    if (!zeus_buf_push_zero(&dynsym, 24u) ||
        !zeus_buf_push_le16(&versym, 0u)) {
        ok = false; goto done;
    }
    for (uint32_t i = 0u; i < sym_cnt; i++) {
        uint32_t noff = el_shstr_add(&dynstr, syms[i].name);
        uint8_t stype = syms[i].is_data ? (uint8_t)EL_STT_OBJECT : (uint8_t)EL_STT_FUNC;
        uint8_t sinfo = (uint8_t)((EL_STB_GLOBAL << 4) | stype);
        uint64_t saddr = UINT64_C(0x1000) + (uint64_t)i * 8u;
        uint64_t ssize = syms[i].sym_size;
        if (!zeus_buf_push_le32(&dynsym, noff) ||
            !zeus_buf_push_u8(&dynsym, sinfo) ||
            !zeus_buf_push_u8(&dynsym, 0u) ||
            !zeus_buf_push_le16(&dynsym, 1u) ||
            !zeus_buf_push_le64(&dynsym, saddr) ||
            !zeus_buf_push_le64(&dynsym, ssize) ||
            !zeus_buf_push_le16(&versym, sym_vndx[i])) {
            ok = false; goto done;
        }
    }

    /* .gnu.version_d: base entry (vd_ndx=1, VER_FLG_BASE) + n_vers version entries (28B each) */
    {
        uint32_t base_next = (n_vers > 0u) ? 28u : 0u;
        if (!zeus_buf_push_le16(&verdef, 1u) ||                /* vd_version */
            !zeus_buf_push_le16(&verdef, 1u) ||                /* vd_flags = VER_FLG_BASE */
            !zeus_buf_push_le16(&verdef, 1u) ||                /* vd_ndx */
            !zeus_buf_push_le16(&verdef, 1u) ||                /* vd_cnt */
            !zeus_buf_push_le32(&verdef, elf_sysv_hash(soname)) || /* vd_hash */
            !zeus_buf_push_le32(&verdef, 20u) ||               /* vd_aux */
            !zeus_buf_push_le32(&verdef, base_next) ||         /* vd_next */
            !zeus_buf_push_le32(&verdef, soname_off) ||        /* vda_name */
            !zeus_buf_push_le32(&verdef, 0u)) {                /* vda_next */
            ok = false; goto done;
        }
        for (uint32_t k = 0u; k < n_vers; k++) {
            uint32_t next_off = (k + 1u < n_vers) ? 28u : 0u;
            if (!zeus_buf_push_le16(&verdef, 1u) ||
                !zeus_buf_push_le16(&verdef, 0u) ||
                !zeus_buf_push_le16(&verdef, (uint16_t)(k + 2u)) ||
                !zeus_buf_push_le16(&verdef, 1u) ||
                !zeus_buf_push_le32(&verdef, elf_sysv_hash(ver_names[k])) ||
                !zeus_buf_push_le32(&verdef, 20u) ||
                !zeus_buf_push_le32(&verdef, next_off) ||
                !zeus_buf_push_le32(&verdef, ver_offs[k]) ||
                !zeus_buf_push_le32(&verdef, 0u)) {
                ok = false; goto done;
            }
        }
    }

    /* .dynamic: DT_SONAME + DT_NULL */
    if (!zeus_buf_push_le64(&dynamic, EL_DT_SONAME) ||
        !zeus_buf_push_le64(&dynamic, soname_off) ||
        !zeus_buf_push_le64(&dynamic, EL_DT_NULL) ||
        !zeus_buf_push_le64(&dynamic, 0u)) {
        ok = false; goto done;
    }

    /* .shstrtab */
    if (!zeus_buf_push_u8(&shstrtab, 0u)) { ok = false; goto done; }
    uint32_t sh_dynstr  = el_shstr_add(&shstrtab, ".dynstr");
    uint32_t sh_dynsym  = el_shstr_add(&shstrtab, ".dynsym");
    uint32_t sh_versym  = el_shstr_add(&shstrtab, ".gnu.version");
    uint32_t sh_verdef  = el_shstr_add(&shstrtab, ".gnu.version_d");
    uint32_t sh_dynamic = el_shstr_add(&shstrtab, ".dynamic");
    uint32_t sh_shstr   = el_shstr_add(&shstrtab, ".shstrtab");

    /* Compute section file offsets */
    uint64_t off_dynstr  = 64u;
    uint64_t off_dynsym  = align64(off_dynstr + dynstr.len, 8u);
    uint64_t off_versym  = align64(off_dynsym + dynsym.len, 2u);
    uint64_t off_verdef  = align64(off_versym + versym.len, 8u);
    uint64_t off_dynamic = align64(off_verdef + verdef.len, 8u);
    uint64_t off_shstr   = align64(off_dynamic + dynamic.len, 1u);
    uint64_t off_shdrs   = align64(off_shstr + shstrtab.len, 8u);

    uint16_t emach = is_riscv64 ? (uint16_t)EL_EM_RISCV
                   : (is_x86_64 ? (uint16_t)EL_EM_X86_64 : (uint16_t)EL_EM_AARCH64);
    uint32_t eflags = is_riscv64 ? (EL_EF_RISCV_RVC | EL_EF_RISCV_FLOAT_DOUBLE) : 0u;

    /* ELF64 header (64 bytes) */
    static const uint8_t k_eident[16] = {
        0x7fu, 'E', 'L', 'F', 2u, 1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
    };
    if (!zeus_buf_push_bytes(&out, k_eident, 16u) ||
        !zeus_buf_push_le16(&out, EL_ET_DYN) ||
        !zeus_buf_push_le16(&out, emach) ||
        !zeus_buf_push_le32(&out, 1u) ||
        !zeus_buf_push_le64(&out, 0u) ||          /* e_entry */
        !zeus_buf_push_le64(&out, 0u) ||          /* e_phoff */
        !zeus_buf_push_le64(&out, off_shdrs) ||   /* e_shoff */
        !zeus_buf_push_le32(&out, eflags) ||      /* e_flags */
        !zeus_buf_push_le16(&out, 64u) ||         /* e_ehsize */
        !zeus_buf_push_le16(&out, 56u) ||         /* e_phentsize */
        !zeus_buf_push_le16(&out, 0u) ||          /* e_phnum */
        !zeus_buf_push_le16(&out, 64u) ||         /* e_shentsize */
        !zeus_buf_push_le16(&out, 7u) ||          /* e_shnum */
        !zeus_buf_push_le16(&out, 6u)) {          /* e_shstrndx */
        ok = false; goto done;
    }

    /* Section payloads */
    if (!zeus_buf_push_zero(&out, (size_t)off_dynstr - out.len) ||
        !zeus_buf_push_bytes(&out, dynstr.data, dynstr.len) ||
        !zeus_buf_push_zero(&out, (size_t)off_dynsym - out.len) ||
        !zeus_buf_push_bytes(&out, dynsym.data, dynsym.len) ||
        !zeus_buf_push_zero(&out, (size_t)off_versym - out.len) ||
        !zeus_buf_push_bytes(&out, versym.data, versym.len) ||
        !zeus_buf_push_zero(&out, (size_t)off_verdef - out.len) ||
        !zeus_buf_push_bytes(&out, verdef.data, verdef.len) ||
        !zeus_buf_push_zero(&out, (size_t)off_dynamic - out.len) ||
        !zeus_buf_push_bytes(&out, dynamic.data, dynamic.len) ||
        !zeus_buf_push_zero(&out, (size_t)off_shstr - out.len) ||
        !zeus_buf_push_bytes(&out, shstrtab.data, shstrtab.len) ||
        !zeus_buf_push_zero(&out, (size_t)off_shdrs - out.len)) {
        ok = false; goto done;
    }

    /* 7 Section Headers */
    if (!push_shdr(&out, 0u, EL_SHT_NULL, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u) ||
        !push_shdr(&out, sh_dynstr, EL_SHT_STRTAB, EL_SHF_ALLOC,
                   off_dynstr, off_dynstr, dynstr.len, 0u, 0u, 1u, 0u) ||
        !push_shdr(&out, sh_dynsym, EL_SHT_DYNSYM, EL_SHF_ALLOC,
                   off_dynsym, off_dynsym, dynsym.len, 1u, 1u, 8u, 24u) ||
        !push_shdr(&out, sh_versym, EL_SHT_GNU_VERSYM, EL_SHF_ALLOC,
                   off_versym, off_versym, versym.len, 2u, 0u, 2u, 2u) ||
        !push_shdr(&out, sh_verdef, EL_SHT_GNU_VERDEF, EL_SHF_ALLOC,
                   off_verdef, off_verdef, verdef.len, 1u, 1u + n_vers, 8u, 0u) ||
        !push_shdr(&out, sh_dynamic, EL_SHT_DYNAMIC, EL_SHF_ALLOC | EL_SHF_WRITE,
                   off_dynamic, off_dynamic, dynamic.len, 1u, 0u, 8u, 16u) ||
        !push_shdr(&out, sh_shstr, EL_SHT_STRTAB, 0u,
                   0u, off_shstr, shstrtab.len, 0u, 0u, 1u, 0u)) {
        ok = false; goto done;
    }

    (void)remove(out_so_path);
    {
        FILE *fp = fopen(out_so_path, "wb");
        if (fp == NULL) {
            el_err_sym(diags, "elf_stub: failed to open output", out_so_path);
            ok = false;
            goto done;
        }
        bool wok = (fwrite(out.data, 1u, out.len, fp) == out.len);
        if (fclose(fp) != 0) { wok = false; }
        if (!wok) {
            el_err_sym(diags, "elf_stub: write error", out_so_path);
            ok = false;
        }
    }

done:
    free(sym_vndx);
    for (uint32_t i = 0u; i < sym_cnt; i++) {
        free(syms[i].name);
        free(syms[i].ver);
    }
    free(syms);
    zeus_buf_free(&dynstr);   zeus_buf_free(&dynsym);
    zeus_buf_free(&versym);   zeus_buf_free(&verdef);
    zeus_buf_free(&dynamic);  zeus_buf_free(&shstrtab);
    zeus_buf_free(&out);
    return ok;
}

bool zeus_elf_synthesize_stub_so(const char *abilist_path,
                                 const char *out_so_path,
                                 bool is_x86_64,
                                 bool is_riscv64,
                                 uint32_t max_major,
                                 uint32_t max_minor,
                                 ZeusDiagList *diags) {
    const char *paths[1] = { abilist_path };
    return zeus_elf_synthesize_stub_so_multi(paths, 1u, NULL, out_so_path,
                                             is_x86_64, is_riscv64,
                                             max_major, max_minor, diags);
}
