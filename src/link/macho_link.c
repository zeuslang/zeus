#include "link/macho_link.h"
#include "link/lto.h"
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
 * Mach-O 64-bit, Chained Fixups, and Code Signature Constants (Pure C11)
 * ========================================================================= */

#define ML_PAGE_SIZE_ARM64      0x4000u  /* 16 KiB ARM64 macOS page size */
#define ML_PAGE_SIZE_X86_64     0x1000u  /* 4 KiB x86_64 macOS page size */
#define ML_PAGEZERO_SIZE        UINT64_C(0x100000000)
#define ML_TEXT_VMADDR          UINT64_C(0x100000000)

#define ML_MH_MAGIC_64          0xfeedfacfu
#define ML_CPU_TYPE_X86_64      0x01000007u
#define ML_CPU_SUBTYPE_X86_64   3u
#define ML_CPU_TYPE_ARM64       0x0100000cu
#define ML_CPU_SUBTYPE_ARM64    0u
#define ML_MH_OBJECT            1u
#define ML_MH_EXECUTE           2u
#define ML_MH_DYLIB             6u
#define ML_MH_NOUNDEFS          0x00000001u
#define ML_MH_DYLDLINK          0x00000004u
#define ML_MH_TWOLEVEL          0x00000080u
#define ML_MH_PIE               0x00200000u
#define ML_MH_HAS_TLV_DESC      0x00800000u

#define ML_LC_REQ_DYLD          0x80000000u
#define ML_LC_SYMTAB            0x02u
#define ML_LC_DYSYMTAB          0x0bu
#define ML_LC_LOAD_DYLIB        0x0cu
#define ML_LC_ID_DYLIB          0x0du
#define ML_LC_LOAD_DYLINKER     0x0eu
#define ML_LC_SEGMENT_64        0x19u
#define ML_LC_UUID              0x1bu
#define ML_LC_RPATH             (0x1cu | ML_LC_REQ_DYLD)
#define ML_LC_CODE_SIGNATURE    0x1du
#define ML_LC_MAIN              (0x28u | ML_LC_REQ_DYLD)
#define ML_LC_BUILD_VERSION     0x32u
#define ML_LC_DYLD_EXPORTS_TRIE (0x33u | ML_LC_REQ_DYLD)
#define ML_LC_DYLD_CHAINED_FIXUPS (0x34u | ML_LC_REQ_DYLD)

#define ML_S_ZEROFILL           0x00000001u
#define ML_S_NON_LAZY_SYM_PTRS  0x00000006u
#define ML_S_SYMBOL_STUBS       0x00000008u
#define ML_S_MOD_INIT_FUNC_PTRS 0x00000009u
#define ML_S_MOD_TERM_FUNC_PTRS 0x0000000au
#define ML_S_INIT_FUNC_OFFSETS  0x00000016u
#define ML_S_THREAD_LOCAL_REG   0x00000011u
#define ML_S_THREAD_LOCAL_ZERO  0x00000012u
#define ML_S_THREAD_LOCAL_VARS  0x00000013u
#define ML_EXPORT_FLAGS_KIND_TLV 0x02u
#define ML_S_ATTR_PURE_INST     0x80000000u
#define ML_S_ATTR_SOME_INST     0x00000400u

#define ML_N_STAB               0xe0u
#define ML_N_TYPE               0x0eu
#define ML_N_EXT                0x01u
#define ML_N_UNDF               0x00u
#define ML_N_SECT               0x0eu

#define ML_ARM64_RELOC_UNSIGNED           0u
#define ML_ARM64_RELOC_SUBTRACTOR         1u
#define ML_ARM64_RELOC_BRANCH26           2u
#define ML_ARM64_RELOC_PAGE21             3u
#define ML_ARM64_RELOC_PAGEOFF12          4u
#define ML_ARM64_RELOC_GOT_LOAD_PAGE21    5u
#define ML_ARM64_RELOC_GOT_LOAD_PAGEOFF12 6u
#define ML_ARM64_RELOC_TLVP_LOAD_PAGE21    8u
#define ML_ARM64_RELOC_TLVP_LOAD_PAGEOFF12 9u
#define ML_ARM64_RELOC_ADDEND             10u

#define ML_X86_64_RELOC_UNSIGNED          0u
#define ML_X86_64_RELOC_SIGNED            1u
#define ML_X86_64_RELOC_BRANCH            2u
#define ML_X86_64_RELOC_GOT_LOAD          3u
#define ML_X86_64_RELOC_GOT               4u
#define ML_X86_64_RELOC_SUBTRACTOR        5u
#define ML_X86_64_RELOC_SIGNED_1          6u
#define ML_X86_64_RELOC_SIGNED_2          7u
#define ML_X86_64_RELOC_SIGNED_4          8u
#define ML_X86_64_RELOC_TLV               9u

#define ML_DYLD_CHAINED_PTR_64_OFFSET     6u
#define ML_DYLD_CHAINED_IMPORT_ADDEND     2u
#define ML_DYLD_CHAINED_PTR_START_NONE    0xffffu

#define ML_CSMAGIC_EMBEDDED_SIG           0xfade0cc0u
#define ML_CSMAGIC_CODEDIRECTORY          0xfade0c02u
#define ML_CSMAGIC_EMBEDDED_ENTITLEMENTS  0xfade7171u
#define ML_CSSLOT_CODEDIRECTORY           0u
#define ML_CSSLOT_ENTITLEMENTS            5u
#define ML_CS_ADHOC                       0x00000002u
#define ML_CS_LINKER_SIGNED               0x00020000u
#define ML_CS_EXECSEG_MAIN_BINARY         UINT64_C(0x1)

/* =========================================================================
 * Pure ISO C11 SHA-256 for Ad-Hoc macOS Code Signing
 * ========================================================================= */

static const uint32_t k_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static bool push_be32(ZeusBuf *b, uint32_t v) {
    uint8_t tmp[4];
    wr_be32(tmp, v);
    return zeus_buf_push_bytes(b, tmp, 4u);
}

static bool push_be64(ZeusBuf *b, uint64_t v) {
    return push_be32(b, (uint32_t)(v >> 32)) && push_be32(b, (uint32_t)v);
}

static void sha256_block(uint32_t h[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; i++) {
        w[i] = rd_be32(blk + i * 4u);
    }
    for (uint32_t i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (uint32_t i = 0u; i < 64u; i++) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + k_sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_compute(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t pos = 0u;
    while (pos + 64u <= len) {
        sha256_block(h, data + pos);
        pos += 64u;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0u) {
        memcpy(tail, data + pos, rem);
    }
    tail[rem] = 0x80u;
    size_t total_tail = (rem < 56u) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8u;
    for (uint32_t i = 0u; i < 8u; i++) {
        tail[total_tail - 8u + i] = (uint8_t)(bit_len >> (56u - i * 8u));
    }
    sha256_block(h, tail);
    if (total_tail == 128u) {
        sha256_block(h, tail + 64u);
    }
    for (uint32_t i = 0u; i < 8u; i++) {
        wr_be32(out + i * 4u, h[i]);
    }
}

/* =========================================================================
 * Little-Endian Read/Write & Helpers
 * ========================================================================= */

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static bool push_fixed_name16(ZeusBuf *b, const char *name) {
    uint8_t tmp[16];
    memset(tmp, 0, sizeof(tmp));
    size_t n = strlen(name);
    if (n > 16u) { n = 16u; }
    memcpy(tmp, name, n);
    return zeus_buf_push_bytes(b, tmp, 16u);
}

static uint64_t align_up64(uint64_t v, uint64_t al) {
    if (al <= 1u) { return v; }
    uint64_t m = al - 1u;
    return (v + m) & ~m;
}

static uint32_t str_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h != 0u ? h : 1u;
}

static char *dup_cstr(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static char *dup_cstr_prefixed(const char *s, bool prepend_underscore) {
    size_t n = strlen(s);
    size_t extra = prepend_underscore ? 1u : 0u;
    char *p = (char *)malloc(n + extra + 1u);
    if (p == NULL) { return NULL; }
    if (prepend_underscore) { p[0] = '_'; }
    memcpy(p + extra, s, n + 1u);
    return p;
}

static void link_err(ZeusDiagList *diags, const char *msg) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
}

static void link_err_sym(ZeusDiagList *diags, const char *prefix, const char *sym) {
    ZeusSourceLoc loc;
    memset(&loc, 0, sizeof(loc));
    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "%s '%s'", prefix, sym);
}

/* =========================================================================
 * Linker Internal Data Structures
 * ========================================================================= */

typedef enum LinkSec {
    LSEC_NONE = 0,
    LSEC_TEXT = 1,
    LSEC_RODATA = 2,
    LSEC_DATA = 3,
    LSEC_BSS = 4,
    LSEC_MOD_INIT = 5,
    LSEC_TVARS = 6,
    LSEC_TDATA = 7,
    LSEC_TBSS = 8
} LinkSec;

typedef struct LinkSecMap {
    LinkSec dst_sec;
    uint64_t orig_addr;
    uint64_t merged_off;
    uint64_t size;
} LinkSecMap;

typedef struct LinkObjSym {
    char *name;
    LinkSec sec;
    uint64_t off;      /* offset within merged section (if defined) */
    uint32_t gsym_idx; /* index into Linker.gsyms if external, else UINT32_MAX */
    bool is_defined;
    bool is_ext;
} LinkObjSym;

typedef struct LinkReloc {
    LinkSec sec;
    uint64_t off;       /* offset in merged section */
    uint32_t obj_idx;
    uint32_t sym_idx;   /* symbol index in obj, or 1-based orig sec if !is_ext */
    uint32_t sub_sym;   /* for ARM64_RELOC_SUBTRACTOR pair (UINT32_MAX if none) */
    bool sub_is_ext;
    uint8_t rtype;
    uint8_t rlen;       /* log2 byte size (2 -> 4B, 3 -> 8B) */
    bool is_ext;
    int64_t addend;
} LinkReloc;

typedef struct LinkObj {
    LinkSecMap *sec_maps; /* 1-indexed: sec_maps[1..sec_count] */
    uint32_t sec_count;
    LinkObjSym *syms;
    uint32_t sym_count;
} LinkObj;

typedef struct GlobalSym {
    char *name;
    uint32_t hash;
    LinkSec sec;
    uint64_t off;       /* offset in merged section if defined */
    bool is_defined;
    bool is_common;
    bool is_weak;
    bool is_hidden;
    bool is_referenced;
    uint64_t common_size;
    uint32_t common_align;
    uint32_t import_idx; /* index in imports[] if external undefined, else UINT32_MAX */
    uint32_t stub_idx;   /* index in stubs[] if called via BRANCH26, else UINT32_MAX */
    uint32_t got_idx;    /* index in got_entries[] if referenced via GOT, else UINT32_MAX */
} GlobalSym;

typedef struct GotEntry {
    uint32_t gsym_idx;
} GotEntry;

typedef struct StubEntry {
    uint32_t gsym_idx;
    uint32_t got_idx;
} StubEntry;

typedef struct ImportEntry {
    const char *name;
    uint32_t hash;
    int32_t addend;
    int8_t lib_ordinal; /* 1 = libSystem.B.dylib, -2 = flat lookup */
    uint32_t name_off;
} ImportEntry;

typedef struct DataFixup {
    uint64_t data_seg_off; /* offset from start of __DATA segment (must be 8-byte aligned) */
    bool is_bind;
    uint32_t import_idx;   /* if is_bind */
    uint64_t target_rtoff; /* runtime offset from __TEXT vmaddr if !is_bind (rebase) */
} DataFixup;

typedef struct ArchiveMember {
    uint8_t *data;
    size_t size;
    bool loaded;
} ArchiveMember;

typedef struct Linker {
    ZeusDiagList *diags;
    bool is_x86_64;

    ZeusBuf text;
    ZeusBuf rodata;
    ZeusBuf data;
    ZeusBuf mod_init;
    ZeusBuf tvars;
    ZeusBuf tdata;
    uint64_t bss_size;
    uint64_t tbss_size;

    LinkObj *objs;
    uint32_t obj_count;
    uint32_t obj_cap;

    LinkReloc *relocs;
    uint32_t reloc_count;
    uint32_t reloc_cap;

    GlobalSym *gsyms;
    uint32_t gsym_count;
    uint32_t gsym_cap;
    uint32_t *gsym_hash; /* stores gsym_idx + 1 */
    uint32_t gsym_hash_cap;

    GotEntry *gots;
    uint32_t got_count;
    uint32_t got_cap;

    StubEntry *stubs;
    uint32_t stub_count;
    uint32_t stub_cap;

    ImportEntry *imports;
    uint32_t import_count;
    uint32_t import_cap;
    uint32_t *import_hash; /* stores import_idx + 1 */
    uint32_t import_hash_cap;

    DataFixup *fixups;
    uint32_t fixup_count;
    uint32_t fixup_cap;

    ArchiveMember *ar_members;
    uint32_t ar_member_count;
    uint32_t ar_member_cap;
} Linker;

static void linker_init(Linker *lk, ZeusDiagList *diags) {
    memset(lk, 0, sizeof(*lk));
    lk->diags = diags;
    zeus_buf_init(&lk->text);
    zeus_buf_init(&lk->rodata);
    zeus_buf_init(&lk->data);
    zeus_buf_init(&lk->mod_init);
    zeus_buf_init(&lk->tvars);
    zeus_buf_init(&lk->tdata);
}

static void linker_free(Linker *lk) {
    zeus_buf_free(&lk->text);
    zeus_buf_free(&lk->rodata);
    zeus_buf_free(&lk->data);
    zeus_buf_free(&lk->mod_init);
    zeus_buf_free(&lk->tvars);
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
    free(lk->gsym_hash);
    free(lk->gots);
    free(lk->stubs);
    free(lk->imports);
    free(lk->import_hash);
    free(lk->fixups);
    for (uint32_t i = 0u; i < lk->ar_member_count; i++) {
        free(lk->ar_members[i].data);
    }
    free(lk->ar_members);
}

/* =========================================================================
 * Global Symbol Table & Helpers
 * ========================================================================= */

static bool gsym_rehash(Linker *lk, uint32_t new_cap) {
    uint32_t *ht = (uint32_t *)calloc(new_cap, sizeof(uint32_t));
    if (ht == NULL) { return false; }
    uint32_t mask = new_cap - 1u;
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        uint32_t pos = lk->gsyms[i].hash & mask;
        while (ht[pos] != 0u) { pos = (pos + 1u) & mask; }
        ht[pos] = i + 1u;
    }
    free(lk->gsym_hash);
    lk->gsym_hash = ht;
    lk->gsym_hash_cap = new_cap;
    return true;
}

static uint32_t gsym_find(const Linker *lk, const char *name) {
    if (lk->gsym_hash_cap == 0u) { return UINT32_MAX; }
    uint32_t h = str_hash(name);
    uint32_t mask = lk->gsym_hash_cap - 1u;
    uint32_t pos = h & mask;
    while (lk->gsym_hash[pos] != 0u) {
        uint32_t idx = lk->gsym_hash[pos] - 1u;
        if (lk->gsyms[idx].hash == h && strcmp(lk->gsyms[idx].name, name) == 0) {
            return idx;
        }
        pos = (pos + 1u) & mask;
    }
    return UINT32_MAX;
}

static uint32_t gsym_intern(Linker *lk, const char *name) {
    uint32_t existing = gsym_find(lk, name);
    if (existing != UINT32_MAX) { return existing; }
    if (lk->gsym_hash_cap == 0u || (lk->gsym_count + 1u) * 2u >= lk->gsym_hash_cap) {
        uint32_t nc = lk->gsym_hash_cap != 0u ? lk->gsym_hash_cap * 2u : 128u;
        if (!gsym_rehash(lk, nc)) { return UINT32_MAX; }
    }
    if (lk->gsym_count >= lk->gsym_cap) {
        uint32_t nc = lk->gsym_cap != 0u ? lk->gsym_cap * 2u : 64u;
        GlobalSym *ns = (GlobalSym *)zeus_realloc_array(lk->gsyms, (size_t)nc, sizeof(GlobalSym));
        if (ns == NULL) { return UINT32_MAX; }
        lk->gsyms = ns;
        lk->gsym_cap = nc;
    }
    uint32_t idx = lk->gsym_count++;
    GlobalSym *gs = &lk->gsyms[idx];
    memset(gs, 0, sizeof(*gs));
    gs->name = dup_cstr(name);
    if (gs->name == NULL) { return UINT32_MAX; }
    gs->hash = str_hash(name);
    gs->import_idx = UINT32_MAX;
    gs->stub_idx = UINT32_MAX;
    gs->got_idx = UINT32_MAX;

    uint32_t mask = lk->gsym_hash_cap - 1u;
    uint32_t pos = gs->hash & mask;
    while (lk->gsym_hash[pos] != 0u) { pos = (pos + 1u) & mask; }
    lk->gsym_hash[pos] = idx + 1u;
    return idx;
}

static bool add_reloc(Linker *lk, const LinkReloc *r) {
    if (lk->reloc_count >= lk->reloc_cap) {
        uint32_t nc = lk->reloc_cap != 0u ? lk->reloc_cap * 2u : 256u;
        LinkReloc *nr = (LinkReloc *)zeus_realloc_array(lk->relocs, (size_t)nc, sizeof(LinkReloc));
        if (nr == NULL) { return false; }
        lk->relocs = nr;
        lk->reloc_cap = nc;
    }
    lk->relocs[lk->reloc_count++] = *r;
    if (r->obj_idx < lk->obj_count) {
        const LinkObj *lo = &lk->objs[r->obj_idx];
        if (r->is_ext && r->sym_idx < lo->sym_count &&
            lo->syms[r->sym_idx].is_ext && lo->syms[r->sym_idx].gsym_idx < lk->gsym_count) {
            lk->gsyms[lo->syms[r->sym_idx].gsym_idx].is_referenced = true;
        }
        if (r->sub_is_ext && r->sub_sym != UINT32_MAX && r->sub_sym < lo->sym_count &&
            lo->syms[r->sub_sym].is_ext && lo->syms[r->sub_sym].gsym_idx < lk->gsym_count) {
            lk->gsyms[lo->syms[r->sub_sym].gsym_idx].is_referenced = true;
        }
    }
    return true;
}

static uint32_t alloc_obj_slot(Linker *lk) {
    if (lk->obj_count >= lk->obj_cap) {
        uint32_t nc = lk->obj_cap != 0u ? lk->obj_cap * 2u : 16u;
        LinkObj *no = (LinkObj *)zeus_realloc_array(lk->objs, (size_t)nc, sizeof(LinkObj));
        if (no == NULL) { return UINT32_MAX; }
        lk->objs = no;
        lk->obj_cap = nc;
    }
    uint32_t idx = lk->obj_count++;
    memset(&lk->objs[idx], 0, sizeof(LinkObj));
    return idx;
}

static uint32_t import_entry_hash(const char *name, int32_t addend) {
    uint32_t h = str_hash(name);
    h ^= (uint32_t)addend;
    h *= 16777619u;
    h ^= (h >> 16);
    return h != 0u ? h : 1u;
}

static bool import_rehash(Linker *lk, uint32_t new_cap) {
    uint32_t *ht = (uint32_t *)calloc(new_cap, sizeof(uint32_t));
    if (ht == NULL) { return false; }
    uint32_t mask = new_cap - 1u;
    for (uint32_t i = 0u; i < lk->import_count; i++) {
        uint32_t pos = lk->imports[i].hash & mask;
        while (ht[pos] != 0u) { pos = (pos + 1u) & mask; }
        ht[pos] = i + 1u;
    }
    free(lk->import_hash);
    lk->import_hash = ht;
    lk->import_hash_cap = new_cap;
    return true;
}

static uint32_t get_or_add_import(Linker *lk, const char *name, int32_t addend, int8_t lib_ord) {
    uint32_t h = import_entry_hash(name, addend);
    if (lk->import_hash_cap != 0u) {
        uint32_t mask = lk->import_hash_cap - 1u;
        uint32_t pos = h & mask;
        while (lk->import_hash[pos] != 0u) {
            uint32_t idx = lk->import_hash[pos] - 1u;
            if (lk->imports[idx].hash == h &&
                lk->imports[idx].addend == addend &&
                strcmp(lk->imports[idx].name, name) == 0) {
                return idx;
            }
            pos = (pos + 1u) & mask;
        }
    }
    if (lk->import_hash_cap == 0u || (lk->import_count + 1u) * 2u >= lk->import_hash_cap) {
        uint32_t nc = lk->import_hash_cap != 0u ? lk->import_hash_cap * 2u : 64u;
        if (!import_rehash(lk, nc)) { return UINT32_MAX; }
    }
    if (lk->import_count >= lk->import_cap) {
        uint32_t nc = lk->import_cap != 0u ? lk->import_cap * 2u : 32u;
        ImportEntry *ni = (ImportEntry *)zeus_realloc_array(lk->imports, (size_t)nc, sizeof(ImportEntry));
        if (ni == NULL) { return UINT32_MAX; }
        lk->imports = ni;
        lk->import_cap = nc;
    }
    uint32_t idx = lk->import_count++;
    lk->imports[idx].name = name;
    lk->imports[idx].hash = h;
    lk->imports[idx].addend = addend;
    lk->imports[idx].lib_ordinal = lib_ord;
    lk->imports[idx].name_off = 0u;
    uint32_t mask = lk->import_hash_cap - 1u;
    uint32_t pos = h & mask;
    while (lk->import_hash[pos] != 0u) { pos = (pos + 1u) & mask; }
    lk->import_hash[pos] = idx + 1u;
    return idx;
}

static uint32_t get_or_add_got(Linker *lk, uint32_t gsym_idx) {
    GlobalSym *gs = &lk->gsyms[gsym_idx];
    if (gs->got_idx != UINT32_MAX) { return gs->got_idx; }
    if (lk->got_count >= lk->got_cap) {
        uint32_t nc = lk->got_cap != 0u ? lk->got_cap * 2u : 32u;
        GotEntry *ng = (GotEntry *)zeus_realloc_array(lk->gots, (size_t)nc, sizeof(GotEntry));
        if (ng == NULL) { return UINT32_MAX; }
        lk->gots = ng;
        lk->got_cap = nc;
    }
    uint32_t idx = lk->got_count++;
    lk->gots[idx].gsym_idx = gsym_idx;
    gs->got_idx = idx;
    return idx;
}

static uint32_t get_or_add_stub(Linker *lk, uint32_t gsym_idx) {
    GlobalSym *gs = &lk->gsyms[gsym_idx];
    if (gs->stub_idx != UINT32_MAX) { return gs->stub_idx; }
    uint32_t got_idx = get_or_add_got(lk, gsym_idx);
    if (got_idx == UINT32_MAX) { return UINT32_MAX; }
    if (lk->stub_count >= lk->stub_cap) {
        uint32_t nc = lk->stub_cap != 0u ? lk->stub_cap * 2u : 32u;
        StubEntry *ns = (StubEntry *)zeus_realloc_array(lk->stubs, (size_t)nc, sizeof(StubEntry));
        if (ns == NULL) { return UINT32_MAX; }
        lk->stubs = ns;
        lk->stub_cap = nc;
    }
    uint32_t idx = lk->stub_count++;
    lk->stubs[idx].gsym_idx = gsym_idx;
    lk->stubs[idx].got_idx = got_idx;
    gs->stub_idx = idx;
    return idx;
}

static bool add_data_fixup(Linker *lk, uint64_t data_seg_off, bool is_bind,
                           uint32_t import_idx, uint64_t target_rtoff) {
    if (lk->fixup_count >= lk->fixup_cap) {
        uint32_t nc = lk->fixup_cap != 0u ? lk->fixup_cap * 2u : 64u;
        DataFixup *nf = (DataFixup *)zeus_realloc_array(lk->fixups, (size_t)nc, sizeof(DataFixup));
        if (nf == NULL) { return false; }
        lk->fixups = nf;
        lk->fixup_cap = nc;
    }
    DataFixup *f = &lk->fixups[lk->fixup_count++];
    f->data_seg_off = data_seg_off;
    f->is_bind = is_bind;
    f->import_idx = import_idx;
    f->target_rtoff = target_rtoff;
    return true;
}

/* =========================================================================
 * Input Ingestion: In-Memory ZeusObjImage
 * ========================================================================= */

static bool ingest_in_mem_obj(Linker *lk, const ZeusObjImage *obj) {
    uint32_t obj_idx = alloc_obj_slot(lk);
    if (obj_idx == UINT32_MAX) { return false; }
    LinkObj *lo = &lk->objs[obj_idx];
    lo->sec_count = 6u;
    lo->sec_maps = (LinkSecMap *)calloc(7u, sizeof(LinkSecMap));
    if (lo->sec_maps == NULL) { return false; }

    /* Merge sections into linker buffers */
    if (!zeus_buf_align_zero(&lk->text, 16u)) { return false; }
    lo->sec_maps[ZEUS_SEC_TEXT].dst_sec = LSEC_TEXT;
    lo->sec_maps[ZEUS_SEC_TEXT].merged_off = lk->text.len;
    lo->sec_maps[ZEUS_SEC_TEXT].size = obj->text.len;
    if (obj->text.len > 0u && !zeus_buf_push_bytes(&lk->text, obj->text.data, obj->text.len)) {
        return false;
    }

    if (!zeus_buf_align_zero(&lk->rodata, 64u)) { return false; }
    lo->sec_maps[ZEUS_SEC_RODATA].dst_sec = LSEC_RODATA;
    lo->sec_maps[ZEUS_SEC_RODATA].merged_off = lk->rodata.len;
    lo->sec_maps[ZEUS_SEC_RODATA].size = obj->rodata.len;
    if (obj->rodata.len > 0u && !zeus_buf_push_bytes(&lk->rodata, obj->rodata.data, obj->rodata.len)) {
        return false;
    }

    if (!zeus_buf_align_zero(&lk->data, 64u)) { return false; }
    lo->sec_maps[ZEUS_SEC_DATA].dst_sec = LSEC_DATA;
    lo->sec_maps[ZEUS_SEC_DATA].merged_off = lk->data.len;
    lo->sec_maps[ZEUS_SEC_DATA].size = obj->data.len;
    if (obj->data.len > 0u && !zeus_buf_push_bytes(&lk->data, obj->data.data, obj->data.len)) {
        return false;
    }

    lk->bss_size = align_up64(lk->bss_size, 64u);
    lo->sec_maps[ZEUS_SEC_BSS].dst_sec = LSEC_BSS;
    lo->sec_maps[ZEUS_SEC_BSS].merged_off = lk->bss_size;
    lo->sec_maps[ZEUS_SEC_BSS].size = obj->bss_size;
    lk->bss_size += obj->bss_size;

    uint64_t tal = obj->tls_align > 16u ? (uint64_t)obj->tls_align : 16u;
    if (!zeus_buf_align_zero(&lk->tdata, (size_t)tal)) { return false; }
    lo->sec_maps[ZEUS_SEC_TDATA].dst_sec = LSEC_TDATA;
    lo->sec_maps[ZEUS_SEC_TDATA].merged_off = lk->tdata.len;
    lo->sec_maps[ZEUS_SEC_TDATA].size = obj->tdata.len;
    if (obj->tdata.len > 0u && !zeus_buf_push_bytes(&lk->tdata, obj->tdata.data, obj->tdata.len)) {
        return false;
    }

    lk->tbss_size = align_up64(lk->tbss_size, tal);
    lo->sec_maps[ZEUS_SEC_TBSS].dst_sec = LSEC_TBSS;
    lo->sec_maps[ZEUS_SEC_TBSS].merged_off = lk->tbss_size;
    lo->sec_maps[ZEUS_SEC_TBSS].size = obj->tbss_size;
    lk->tbss_size += obj->tbss_size;

    /* Check if this object defines any TLS variables (need synthetic __tlv_bootstrap sym slot) */
    bool has_tls_defs = false;
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        if (obj->syms[i].is_defined &&
            (obj->syms[i].section == ZEUS_SEC_TDATA || obj->syms[i].section == ZEUS_SEC_TBSS)) {
            has_tls_defs = true;
            break;
        }
    }

    /* Copy & resolve symbols (+ optional __tlv_bootstrap at index obj->sym_count) */
    lo->sym_count = obj->sym_count + (has_tls_defs ? 1u : 0u);
    lo->syms = (LinkObjSym *)calloc(lo->sym_count > 0u ? lo->sym_count : 1u, sizeof(LinkObjSym));
    if (lo->syms == NULL) { return false; }

    uint32_t tlv_boot_sym_idx = obj->sym_count;
    if (has_tls_defs) {
        LinkObjSym *bs = &lo->syms[tlv_boot_sym_idx];
        bs->name = dup_cstr("__tlv_bootstrap");
        if (bs->name == NULL) { return false; }
        bs->is_defined = false;
        bs->is_ext = true;
        bs->gsym_idx = gsym_intern(lk, bs->name);
        if (bs->gsym_idx == UINT32_MAX) { return false; }
    }

    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        LinkObjSym *ls = &lo->syms[i];
        bool needs_u = obj->target->has_leading_underscore &&
                       (s->is_global || !s->is_defined);
        ls->name = dup_cstr_prefixed(s->name.ptr, needs_u);
        if (ls->name == NULL) { return false; }
        ls->is_defined = s->is_defined;
        ls->is_ext = s->is_global || !s->is_defined;
        ls->gsym_idx = UINT32_MAX;
        if (s->is_defined && (s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS)) {
            if (!zeus_buf_align_zero(&lk->tvars, 8u)) { return false; }
            uint64_t tv_off = lk->tvars.len;
            if (!zeus_buf_push_zero(&lk->tvars, 24u)) { return false; }
            ls->sec = LSEC_TVARS;
            ls->off = tv_off;
            LinkReloc r_boot;
            memset(&r_boot, 0, sizeof(r_boot));
            r_boot.sec = LSEC_TVARS;
            r_boot.off = tv_off;
            r_boot.obj_idx = obj_idx;
            r_boot.sym_idx = tlv_boot_sym_idx;
            r_boot.sub_sym = UINT32_MAX;
            r_boot.rtype = ML_ARM64_RELOC_UNSIGNED;
            r_boot.rlen = 3u;
            r_boot.is_ext = true;
            if (!add_reloc(lk, &r_boot)) { return false; }
            LinkReloc r_init;
            memset(&r_init, 0, sizeof(r_init));
            r_init.sec = LSEC_TVARS;
            r_init.off = tv_off + 16u;
            r_init.obj_idx = obj_idx;
            r_init.sym_idx = (uint32_t)s->section;
            r_init.sub_sym = UINT32_MAX;
            r_init.rtype = ML_ARM64_RELOC_UNSIGNED;
            r_init.rlen = 3u;
            r_init.is_ext = false;
            r_init.addend = (int64_t)s->offset;
            if (!add_reloc(lk, &r_init)) { return false; }
        } else if (s->is_defined && s->section >= ZEUS_SEC_TEXT && s->section <= ZEUS_SEC_BSS) {
            ls->sec = lo->sec_maps[s->section].dst_sec;
            ls->off = lo->sec_maps[s->section].merged_off + s->offset;
        }
        if (ls->is_ext) {
            uint32_t gi = gsym_intern(lk, ls->name);
            if (gi == UINT32_MAX) { return false; }
            ls->gsym_idx = gi;
            if (ls->is_defined) {
                GlobalSym *gs = &lk->gsyms[gi];
                if (gs->is_defined && !gs->is_common) {
                    if (s->is_weak) {
                        /* Existing definition wins over incoming weak def */
                    } else if (gs->is_weak) {
                        gs->is_weak = false;
                        gs->is_hidden = s->is_hidden;
                        gs->sec = ls->sec;
                        gs->off = ls->off;
                    } else {
                        link_err_sym(lk->diags, "macho_link: duplicate symbol", gs->name);
                        return false;
                    }
                } else {
                    gs->is_defined = true;
                    gs->is_common = false;
                    gs->is_weak = s->is_weak;
                    gs->is_hidden = s->is_hidden;
                    gs->sec = ls->sec;
                    gs->off = ls->off;
                }
            }
        }
    }

    /* Convert ZeusObjRelocs into LinkRelocs */
    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if ((r->section < ZEUS_SEC_TEXT || r->section > ZEUS_SEC_DATA) &&
            r->section != ZEUS_SEC_TDATA) { continue; }
        LinkReloc lr;
        memset(&lr, 0, sizeof(lr));
        lr.sec = lo->sec_maps[r->section].dst_sec;
        lr.off = lo->sec_maps[r->section].merged_off + r->offset;
        lr.obj_idx = obj_idx;
        lr.sym_idx = r->sym_idx;
        lr.sub_sym = UINT32_MAX;
        lr.is_ext = true;
        lr.addend = r->addend;
        lr.rlen = 2u;
        switch (r->kind) {
            case ZEUS_RELOC_ARM64_CALL26:   lr.rtype = ML_ARM64_RELOC_BRANCH26; break;
            case ZEUS_RELOC_ARM64_ADRP21:   lr.rtype = ML_ARM64_RELOC_PAGE21; break;
            case ZEUS_RELOC_ARM64_ADD_LO12: lr.rtype = ML_ARM64_RELOC_PAGEOFF12; break;
            case ZEUS_RELOC_ARM64_GOT_ADRP:
                if (!lo->syms[r->sym_idx].is_ext && lo->syms[r->sym_idx].is_defined) {
                    lr.rtype = ML_ARM64_RELOC_PAGE21;
                } else {
                    lr.rtype = ML_ARM64_RELOC_GOT_LOAD_PAGE21;
                }
                break;
            case ZEUS_RELOC_ARM64_GOT_LD64:
                if (!lo->syms[r->sym_idx].is_ext && lo->syms[r->sym_idx].is_defined) {
                    /* Relax LDR Xd, [Xn, #0] -> ADD Xd, Xn, #0 for local defined symbol */
                    if (lr.sec == LSEC_TEXT && lr.off <= lk->text.len &&
                        lk->text.len - lr.off >= 4u) {
                        uint32_t insn = rd_le32(lk->text.data + lr.off);
                        uint32_t rd = insn & 31u;
                        uint32_t rn = (insn >> 5) & 31u;
                        zeus_write_le32(lk->text.data + lr.off,
                                       0x91000000u | (rn << 5) | rd);
                    }
                    lr.rtype = ML_ARM64_RELOC_PAGEOFF12;
                } else {
                    lr.rtype = ML_ARM64_RELOC_GOT_LOAD_PAGEOFF12;
                }
                break;
            case ZEUS_RELOC_X86_64_BRANCH32:
                lr.rtype = ML_X86_64_RELOC_BRANCH;
                break;
            case ZEUS_RELOC_X86_64_RIP32:
                lr.rtype = ML_X86_64_RELOC_SIGNED;
                break;
            case ZEUS_RELOC_X86_64_GOTPCREL:
                if (!lo->syms[r->sym_idx].is_ext && lo->syms[r->sym_idx].is_defined) {
                    if (lr.sec == LSEC_TEXT && lr.off >= 2u && lr.off <= lk->text.len &&
                        lk->text.data[lr.off - 2u] == 0x8bu) {
                        lk->text.data[lr.off - 2u] = 0x8du; /* MOV -> LEA */
                    }
                    lr.rtype = ML_X86_64_RELOC_SIGNED;
                } else {
                    lr.rtype = ML_X86_64_RELOC_GOT_LOAD;
                }
                break;
            case ZEUS_RELOC_ARM64_TLVP_PAGE21:
                lr.rtype = ML_ARM64_RELOC_TLVP_LOAD_PAGE21;
                break;
            case ZEUS_RELOC_ARM64_TLVP_PAGEOFF12:
                lr.rtype = ML_ARM64_RELOC_TLVP_LOAD_PAGEOFF12;
                break;
            case ZEUS_RELOC_X86_64_TLVP:
                lr.rtype = ML_X86_64_RELOC_TLV;
                break;
            case ZEUS_RELOC_ABS64:
                lr.rtype = ML_ARM64_RELOC_UNSIGNED;
                lr.rlen = 3u;
                break;
            default:
                link_err(lk->diags, "macho_link: unsupported in-memory relocation kind");
                return false;
        }
        if (!add_reloc(lk, &lr)) { return false; }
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
            uint64_t off = lk->mod_init.len;
            if (!zeus_buf_push_le64(&lk->mod_init, 0u)) { free(ctors); return false; }
            LinkReloc lr;
            memset(&lr, 0, sizeof(lr));
            lr.sec = LSEC_MOD_INIT;
            lr.off = off;
            lr.obj_idx = obj_idx;
            lr.sym_idx = ctors[i].sym_idx;
            lr.sub_sym = UINT32_MAX;
            lr.is_ext = true;
            lr.rlen = 3u;
            lr.rtype = lk->is_x86_64 ? ML_X86_64_RELOC_UNSIGNED : ML_ARM64_RELOC_UNSIGNED;
            if (!add_reloc(lk, &lr)) { free(ctors); return false; }
        }
        free(ctors);
    }
    return true;
}

/* =========================================================================
 * Input Ingestion: Mach-O 64-bit .o File Parser
 * ========================================================================= */

static LinkSec classify_macho_section(const char seg[16], const char sect[16],
                                      uint32_t flags, uint32_t nreloc) {
    uint32_t stype = flags & 0xffu;
    if (stype == ML_S_ZEROFILL) { return LSEC_BSS; }
    if (stype == ML_S_THREAD_LOCAL_REG) { return LSEC_TDATA; }
    if (stype == ML_S_THREAD_LOCAL_ZERO) { return LSEC_TBSS; }
    if (stype == ML_S_THREAD_LOCAL_VARS) { return LSEC_TVARS; }
    if (stype == ML_S_MOD_INIT_FUNC_PTRS ||
        strncmp(sect, "__mod_init_func", 15u) == 0) {
        return LSEC_MOD_INIT;
    }
    if (strncmp(seg, "__TEXT", 6u) == 0) {
        if (strncmp(sect, "__text", 6u) == 0) { return LSEC_TEXT; }
        /* Any const section containing pointer relocs must live in writable __DATA for PIE! */
        if (nreloc > 0u) { return LSEC_DATA; }
        return LSEC_RODATA;
    }
    if (strncmp(seg, "__DATA", 6u) == 0 || strncmp(seg, "__DATA_CONST", 12u) == 0) {
        if (strncmp(sect, "__bss", 5u) == 0 || strncmp(sect, "__common", 8u) == 0) {
            return LSEC_BSS;
        }
        return LSEC_DATA;
    }
    return LSEC_NONE;
}

static bool ingest_macho_bytes(Linker *lk, const uint8_t *buf, size_t len, const char *label) {
    if (len < 32u || rd_le32(buf) != ML_MH_MAGIC_64) {
        link_err_sym(lk->diags, "macho_link: not a 64-bit Mach-O object:", label);
        return false;
    }
    uint32_t cputype = rd_le32(buf + 4);
    uint32_t filetype = rd_le32(buf + 12);
    uint32_t ncmds = rd_le32(buf + 16);
    uint32_t sizeofcmds = rd_le32(buf + 20);
    uint32_t want_cpu = lk->is_x86_64 ? ML_CPU_TYPE_X86_64 : ML_CPU_TYPE_ARM64;
    if (cputype != want_cpu || filetype != ML_MH_OBJECT) {
        link_err_sym(lk->diags, "macho_link: incompatible Mach-O MH_OBJECT architecture:", label);
        return false;
    }
    if ((size_t)sizeofcmds > len - 32u) {
        link_err_sym(lk->diags, "macho_link: truncated load commands in", label);
        return false;
    }

    const uint8_t *seg_cmd = NULL;
    uint32_t seg_cmdsize = 0u;
    uint32_t symoff = 0u, nsyms = 0u, stroff = 0u, strsize = 0u;

    size_t off = 32u;
    for (uint32_t ci = 0u; ci < ncmds; ci++) {
        if (off > len || len - off < 8u) { return false; }
        uint32_t cmd = rd_le32(buf + off);
        uint32_t cmdsize = rd_le32(buf + off + 4);
        if (cmdsize < 8u || (size_t)cmdsize > len - off) { return false; }
        if (cmd == ML_LC_SEGMENT_64) {
            if (cmdsize < 72u) {
                link_err_sym(lk->diags, "macho_link: truncated LC_SEGMENT_64 in", label);
                return false;
            }
            seg_cmd = buf + off;
            seg_cmdsize = cmdsize;
        } else if (cmd == ML_LC_SYMTAB && cmdsize >= 24u) {
            symoff = rd_le32(buf + off + 8);
            nsyms = rd_le32(buf + off + 12);
            stroff = rd_le32(buf + off + 16);
            strsize = rd_le32(buf + off + 20);
        }
        off += cmdsize;
    }
    if (seg_cmd == NULL) {
        link_err_sym(lk->diags, "macho_link: missing LC_SEGMENT_64 in", label);
        return false;
    }

    uint32_t nsects = rd_le32(seg_cmd + 64);
    uint64_t sect_bytes = 0u;
    uint64_t seg_need = 0u;
    size_t seg_off = (size_t)(seg_cmd - buf);
    if (!zeus_mul_u64((uint64_t)nsects, 80u, &sect_bytes) ||
        !zeus_add_u64(72u, sect_bytes, &seg_need) ||
        seg_need > (uint64_t)seg_cmdsize ||
        seg_need > (uint64_t)(len - seg_off)) {
        link_err_sym(lk->diags, "macho_link: truncated LC_SEGMENT_64 sections in", label);
        return false;
    }

    uint32_t obj_idx = alloc_obj_slot(lk);
    if (obj_idx == UINT32_MAX) { return false; }
    LinkObj *lo = &lk->objs[obj_idx];
    lo->sec_count = nsects;
    lo->sec_maps = (LinkSecMap *)calloc((size_t)nsects + 1u, sizeof(LinkSecMap));
    if (lo->sec_maps == NULL) { return false; }

    /* Pass 1: merge all sections */
    for (uint32_t si = 0u; si < nsects; si++) {
        const uint8_t *sh = seg_cmd + 72u + (size_t)si * 80u;
        char sectname[17], segname[17];
        memcpy(sectname, sh, 16u); sectname[16] = '\0';
        memcpy(segname, sh + 16, 16u); segname[16] = '\0';
        uint64_t addr = rd_le64(sh + 32);
        uint64_t size = rd_le64(sh + 40);
        uint32_t foff = rd_le32(sh + 48);
        uint32_t align_log2 = rd_le32(sh + 52);
        uint32_t nreloc = rd_le32(sh + 60);
        uint32_t flags = rd_le32(sh + 64);
        uint64_t al = (align_log2 < 14u) ? (UINT64_C(1) << align_log2) : 16u;

        LinkSec dst = classify_macho_section(segname, sectname, flags, nreloc);
        if (dst == LSEC_MOD_INIT || dst == LSEC_TVARS) { al = 8u; }
        else if (dst == LSEC_TDATA || dst == LSEC_TBSS) { if (al < 8u) { al = 8u; } }
        else if (al < 64u && dst != LSEC_TEXT) { al = 64u; }
        else if (al < 4u) { al = 4u; }
        LinkSecMap *sm = &lo->sec_maps[si + 1u];
        sm->dst_sec = dst;
        sm->orig_addr = addr;
        sm->size = size;

        if (dst == LSEC_NONE || size == 0u) {
            continue;
        }
        if (dst == LSEC_BSS) {
            uint64_t aligned = 0u, next_bss = 0u;
            if (size > (UINT64_C(1) << 30) ||
                !zeus_align_up_u64(lk->bss_size, al, &aligned) ||
                !zeus_add_u64(aligned, size, &next_bss)) {
                link_err_sym(lk->diags, "macho_link: bss section size overflow in", label);
                return false;
            }
            sm->merged_off = aligned;
            lk->bss_size = next_bss;
        } else if (dst == LSEC_TBSS) {
            uint64_t aligned = 0u, next_tbss = 0u;
            if (size > (UINT64_C(1) << 30) ||
                !zeus_align_up_u64(lk->tbss_size, al, &aligned) ||
                !zeus_add_u64(aligned, size, &next_tbss)) {
                link_err_sym(lk->diags, "macho_link: tbss section size overflow in", label);
                return false;
            }
            sm->merged_off = aligned;
            lk->tbss_size = next_tbss;
        } else {
            if ((uint64_t)foff > (uint64_t)len || size > (uint64_t)len - (uint64_t)foff) {
                link_err_sym(lk->diags, "macho_link: section data out of bounds in", label);
                return false;
            }
            ZeusBuf *target_buf = (dst == LSEC_TEXT) ? &lk->text
                               : (dst == LSEC_RODATA ? &lk->rodata
                               : (dst == LSEC_MOD_INIT ? &lk->mod_init
                               : (dst == LSEC_TVARS ? &lk->tvars
                               : (dst == LSEC_TDATA ? &lk->tdata : &lk->data))));
            if (!zeus_buf_align_zero(target_buf, (size_t)al)) { return false; }
            sm->merged_off = target_buf->len;
            if (!zeus_buf_push_bytes(target_buf, buf + foff, (size_t)size)) { return false; }
        }
    }

    /* Pass 2: parse symbol table */
    if (nsyms > 0u) {
        if ((uint64_t)symoff + (uint64_t)nsyms * 16u > len ||
            (uint64_t)stroff + (uint64_t)strsize > len) {
            link_err_sym(lk->diags, "macho_link: symbol table out of bounds in", label);
            return false;
        }
        lo->sym_count = nsyms;
        lo->syms = (LinkObjSym *)calloc(nsyms, sizeof(LinkObjSym));
        if (lo->syms == NULL) { return false; }

        for (uint32_t i = 0u; i < nsyms; i++) {
            const uint8_t *ne = buf + symoff + (size_t)i * 16u;
            uint32_t n_strx = rd_le32(ne + 0);
            uint8_t n_type = ne[4];
            uint8_t n_sect = ne[5];
            uint64_t n_value = rd_le64(ne + 8);
            LinkObjSym *ls = &lo->syms[i];
            ls->gsym_idx = UINT32_MAX;

            if ((n_type & ML_N_STAB) != 0u) { continue; }
            if (n_strx >= strsize) { return false; }
            const char *sname = (const char *)(buf + stroff + n_strx);
            if (memchr(sname, '\0', (size_t)(strsize - n_strx)) == NULL) { return false; }
            ls->name = dup_cstr(sname);
            if (ls->name == NULL) { return false; }

            uint8_t kind = n_type & ML_N_TYPE;
            bool is_ext = (n_type & ML_N_EXT) != 0u;
            ls->is_ext = is_ext;

            if (kind == ML_N_SECT && n_sect >= 1u && n_sect <= nsects) {
                const LinkSecMap *sm = &lo->sec_maps[n_sect];
                uint64_t sym_off_merged = 0u;
                if (n_value < sm->orig_addr ||
                    !zeus_add_u64(sm->merged_off, n_value - sm->orig_addr, &sym_off_merged)) {
                    link_err_sym(lk->diags, "macho_link: symbol address out of section range in", label);
                    return false;
                }
                ls->is_defined = true;
                ls->sec = sm->dst_sec;
                ls->off = sym_off_merged;
            } else if (kind == ML_N_UNDF && is_ext && n_value > 0u) {
                /* Tentative/common symbol */
                uint32_t gi = gsym_intern(lk, sname);
                if (gi == UINT32_MAX) { return false; }
                ls->gsym_idx = gi;
                GlobalSym *gs = &lk->gsyms[gi];
                if (!gs->is_defined) {
                    gs->is_common = true;
                    if (n_value > gs->common_size) { gs->common_size = n_value; }
                    if (gs->common_align < 16u) { gs->common_align = 16u; }
                }
                continue;
            }

            if (is_ext) {
                uint32_t gi = gsym_intern(lk, sname);
                if (gi == UINT32_MAX) { return false; }
                ls->gsym_idx = gi;
                if (ls->is_defined) {
                    uint16_t n_desc = (uint16_t)((uint32_t)ne[6] | ((uint32_t)ne[7] << 8));
                    bool sym_weak = (n_desc & 0x0080u) != 0u; /* N_WEAK_DEF */
                    bool sym_hidden = (n_type & 0x10u) != 0u; /* N_PEXT */
                    GlobalSym *gs = &lk->gsyms[gi];
                    if (gs->is_defined && !gs->is_common) {
                        if (sym_weak) {
                            /* Existing definition wins over incoming weak def */
                        } else if (gs->is_weak) {
                            gs->is_weak = false;
                            gs->is_hidden = sym_hidden;
                            gs->sec = ls->sec;
                            gs->off = ls->off;
                        } else {
                            link_err_sym(lk->diags, "macho_link: duplicate symbol", gs->name);
                            return false;
                        }
                    } else {
                        gs->is_defined = true;
                        gs->is_common = false;
                        gs->is_weak = sym_weak;
                        gs->is_hidden = sym_hidden;
                        gs->sec = ls->sec;
                        gs->off = ls->off;
                    }
                }
            }
        }
    }

    /* Pass 3: parse per-section relocations */
    for (uint32_t si = 0u; si < nsects; si++) {
        const uint8_t *sh = seg_cmd + 72u + (size_t)si * 80u;
        uint32_t reloff = rd_le32(sh + 56);
        uint32_t nreloc = rd_le32(sh + 60);
        const LinkSecMap *sm = &lo->sec_maps[si + 1u];
        if (nreloc == 0u || sm->dst_sec == LSEC_NONE) { continue; }
        if ((uint64_t)reloff + (uint64_t)nreloc * 8u > len) {
            link_err_sym(lk->diags, "macho_link: relocations out of bounds in", label);
            return false;
        }

        int64_t pending_addend = 0;
        bool has_pending_addend = false;
        uint32_t pending_sub_sym = UINT32_MAX;
        bool pending_sub_ext = false;

        for (uint32_t ri = 0u; ri < nreloc; ri++) {
            const uint8_t *re = buf + reloff + (size_t)ri * 8u;
            uint32_t r_addr = rd_le32(re + 0);
            uint32_t r_info = rd_le32(re + 4);
            uint32_t r_sym = r_info & 0x00ffffffu;
            uint8_t r_len = (uint8_t)((r_info >> 25) & 3u);
            bool r_ext = ((r_info >> 27) & 1u) != 0u;
            uint8_t r_type = (uint8_t)((r_info >> 28) & 0xfu);

            if (!lk->is_x86_64 && r_type == ML_ARM64_RELOC_ADDEND) {
                /* 24-bit signed addend attached to the immediately following relocation */
                int32_t s24 = (int32_t)(r_sym << 8) >> 8;
                pending_addend = (int64_t)s24;
                has_pending_addend = true;
                continue;
            }
            if ((!lk->is_x86_64 && r_type == ML_ARM64_RELOC_SUBTRACTOR) ||
                (lk->is_x86_64 && r_type == ML_X86_64_RELOC_SUBTRACTOR)) {
                pending_sub_sym = r_sym;
                pending_sub_ext = r_ext;
                continue;
            }

            LinkReloc lr;
            memset(&lr, 0, sizeof(lr));
            lr.sec = sm->dst_sec;
            lr.off = sm->merged_off + (uint64_t)r_addr;
            lr.obj_idx = obj_idx;
            lr.sym_idx = r_sym;
            lr.sub_sym = pending_sub_sym;
            lr.sub_is_ext = pending_sub_ext;
            lr.rtype = r_type;
            lr.rlen = r_len;
            lr.is_ext = r_ext;
            lr.addend = has_pending_addend ? pending_addend : 0;

            /* Read in-place addends for UNSIGNED (both arches) and x86_64 32-bit PC-relative relocs */
            if (r_type == ML_ARM64_RELOC_UNSIGNED ||
                (lk->is_x86_64 && (r_type == ML_X86_64_RELOC_SIGNED ||
                                   r_type == ML_X86_64_RELOC_SIGNED_1 ||
                                   r_type == ML_X86_64_RELOC_SIGNED_2 ||
                                   r_type == ML_X86_64_RELOC_SIGNED_4 ||
                                   r_type == ML_X86_64_RELOC_BRANCH ||
                                   r_type == ML_X86_64_RELOC_GOT_LOAD ||
                                   r_type == ML_X86_64_RELOC_GOT))) {
                ZeusBuf *sec_buf = (lr.sec == LSEC_DATA) ? &lk->data
                                : (lr.sec == LSEC_MOD_INIT ? &lk->mod_init
                                : (lr.sec == LSEC_TVARS ? &lk->tvars
                                : (lr.sec == LSEC_TDATA ? &lk->tdata
                                : (lr.sec == LSEC_RODATA ? &lk->rodata : &lk->text))));
                if (r_len == 3u && lr.off <= sec_buf->len && sec_buf->len - lr.off >= 8u) {
                    lr.addend += (int64_t)rd_le64(sec_buf->data + lr.off);
                } else if (r_len == 2u && lr.off <= sec_buf->len && sec_buf->len - lr.off >= 4u) {
                    lr.addend += (int64_t)(int32_t)rd_le32(sec_buf->data + lr.off);
                }
            }

            has_pending_addend = false;
            pending_addend = 0;
            pending_sub_sym = UINT32_MAX;
            pending_sub_ext = false;

            if (!add_reloc(lk, &lr)) { return false; }
        }
    }
    return true;
}

/* =========================================================================
 * Static Archive (.a) Reader
 * ========================================================================= */

static bool macho_member_defines_any_undef(const Linker *lk, const uint8_t *buf, size_t len) {
    if (len < 32u || rd_le32(buf) != ML_MH_MAGIC_64) { return false; }
    uint32_t ncmds = rd_le32(buf + 16);
    size_t off = 32u;
    uint32_t symoff = 0u, nsyms = 0u, stroff = 0u, strsize = 0u;
    for (uint32_t ci = 0u; ci < ncmds; ci++) {
        if (off > len || len - off < 8u) { return false; }
        uint32_t cmd = rd_le32(buf + off);
        uint32_t cmdsize = rd_le32(buf + off + 4);
        if (cmdsize < 8u || (size_t)cmdsize > len - off) { return false; }
        if (cmd == ML_LC_SYMTAB && cmdsize >= 24u) {
            symoff = rd_le32(buf + off + 8);
            nsyms = rd_le32(buf + off + 12);
            stroff = rd_le32(buf + off + 16);
            strsize = rd_le32(buf + off + 20);
        }
        off += cmdsize;
    }
    if (nsyms == 0u || (uint64_t)symoff + (uint64_t)nsyms * 16u > len ||
        (uint64_t)stroff + (uint64_t)strsize > len) {
        return false;
    }
    for (uint32_t i = 0u; i < nsyms; i++) {
        const uint8_t *ne = buf + symoff + (size_t)i * 16u;
        uint8_t n_type = ne[4];
        if ((n_type & ML_N_STAB) != 0u || (n_type & ML_N_EXT) == 0u) { continue; }
        uint8_t kind = n_type & ML_N_TYPE;
        bool is_common_def = (kind == ML_N_UNDF && rd_le64(ne + 8) > 0u);
        if (kind != ML_N_SECT && !is_common_def) { continue; }
        uint32_t n_strx = rd_le32(ne);
        if (n_strx >= strsize) { continue; }
        const char *sname = (const char *)(buf + stroff + n_strx);
        if (memchr(sname, '\0', (size_t)(strsize - n_strx)) == NULL) { continue; }
        uint32_t gi = gsym_find(lk, sname);
        if (gi != UINT32_MAX && !lk->gsyms[gi].is_defined && lk->gsyms[gi].is_referenced &&
            (!is_common_def || !lk->gsyms[gi].is_common)) {
            return true;
        }
    }
    return false;
}

static uint8_t *read_file_bytes(const char *path, size_t *out_len);

static bool enqueue_archive(Linker *lk, const uint8_t *buf, size_t len,
                            const char *ar_path, bool is_thin) {
    const uint8_t *longnames = NULL;
    size_t longnames_len = 0u;
    size_t pos = 8u; /* skip "!<arch>\n" or "!<thin>\n" */
    while (pos <= len && len - pos >= 60u) {
        const uint8_t *hdr = buf + pos;
        char sz_str[11];
        memcpy(sz_str, hdr + 48, 10u);
        sz_str[10] = '\0';
        size_t msize = (size_t)strtoull(sz_str, NULL, 10);
        pos += 60u;

        bool is_symtab = (hdr[0] == '/' && hdr[1] == ' ') ||
                         (hdr[0] == '/' && hdr[1] == 'S' && hdr[2] == 'Y' && hdr[3] == 'M');
        bool is_longnames = (hdr[0] == '/' && hdr[1] == '/' && hdr[2] == ' ');
        if (is_symtab || is_longnames) {
            if (msize > len - pos) { break; }
            if (is_longnames) {
                longnames = buf + pos;
                longnames_len = msize;
            }
            pos += msize + (msize & 1u);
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
                uint8_t *mbuf = read_file_bytes(full_p, &mlen);
                if (mbuf == NULL) {
                    link_err_sym(lk->diags, "macho_link: failed to read thin archive member", full_p);
                    return false;
                }
                if (mlen >= 32u && rd_le32(mbuf) == ML_MH_MAGIC_64 &&
                    rd_le32(mbuf + 12) == ML_MH_OBJECT) {
                    if (lk->ar_member_count >= lk->ar_member_cap) {
                        uint32_t nc = lk->ar_member_cap != 0u ? lk->ar_member_cap * 2u : 32u;
                        ArchiveMember *nm = (ArchiveMember *)zeus_realloc_array(
                            lk->ar_members, (size_t)nc, sizeof(ArchiveMember));
                        if (nm == NULL) { free(mbuf); return false; }
                        lk->ar_members = nm;
                        lk->ar_member_cap = nc;
                    }
                    lk->ar_members[lk->ar_member_count].data = mbuf;
                    lk->ar_members[lk->ar_member_count].size = mlen;
                    lk->ar_members[lk->ar_member_count].loaded = false;
                    lk->ar_member_count++;
                } else {
                    free(mbuf);
                }
            }
            continue;
        }

        if (msize > len - pos) { break; }
        const uint8_t *mdata = buf + pos;
        size_t actual_sz = msize;
        /* BSD extended filename "#1/<len>" sits at start of member payload */
        if (hdr[0] == '#' && hdr[1] == '1' && hdr[2] == '/') {
            char nl_str[14];
            memcpy(nl_str, hdr + 3, 13u);
            nl_str[13] = '\0';
            size_t namelen = (size_t)strtoull(nl_str, NULL, 10);
            if (namelen <= actual_sz) {
                mdata += namelen;
                actual_sz -= namelen;
            }
        }
        if (actual_sz >= 32u && rd_le32(mdata) == ML_MH_MAGIC_64 &&
            rd_le32(mdata + 12) == ML_MH_OBJECT) {
            if (lk->ar_member_count >= lk->ar_member_cap) {
                uint32_t nc = lk->ar_member_cap != 0u ? lk->ar_member_cap * 2u : 32u;
                ArchiveMember *nm = (ArchiveMember *)zeus_realloc_array(
                    lk->ar_members, (size_t)nc, sizeof(ArchiveMember));
                if (nm == NULL) { return false; }
                lk->ar_members = nm;
                lk->ar_member_cap = nc;
            }
            uint8_t *cp = (uint8_t *)malloc(actual_sz);
            if (cp == NULL) { return false; }
            memcpy(cp, mdata, actual_sz);
            lk->ar_members[lk->ar_member_count].data = cp;
            lk->ar_members[lk->ar_member_count].size = actual_sz;
            lk->ar_members[lk->ar_member_count].loaded = false;
            lk->ar_member_count++;
        }
        pos += msize + (msize & 1u);
    }
    return true;
}

static bool resolve_archives(Linker *lk) {
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 0u; i < lk->ar_member_count; i++) {
            if (lk->ar_members[i].loaded) { continue; }
            if (macho_member_defines_any_undef(lk, lk->ar_members[i].data,
                                               lk->ar_members[i].size)) {
                lk->ar_members[i].loaded = true;
                if (!ingest_macho_bytes(lk, lk->ar_members[i].data,
                                        lk->ar_members[i].size, "<archive>")) {
                    return false;
                }
                changed = true;
            }
        }
    }
    return true;
}

static uint8_t *read_file_bytes(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[(size_t)sz] = 0u;
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

/* =========================================================================
 * Symbol Address Resolution & Relocation Patching
 * ========================================================================= */

typedef struct Layout {
    uint64_t text_vmaddr;
    uint64_t text_fileoff;
    uint64_t text_vmsize;
    uint64_t text_filesize;

    uint64_t sec_text_vmaddr;
    uint64_t sec_text_fileoff;
    uint64_t sec_stubs_vmaddr;
    uint64_t sec_stubs_fileoff;
    uint64_t sec_stubs_size;
    uint64_t sec_rodata_vmaddr;
    uint64_t sec_rodata_fileoff;
    uint64_t sec_eh_vmaddr;
    uint64_t sec_eh_fileoff;

    uint64_t dwarf_vmaddr;
    uint64_t dwarf_fileoff;
    uint64_t dwarf_vmsize;
    uint64_t dwarf_filesize;
    uint64_t sec_dbg_line_vmaddr;
    uint64_t sec_dbg_line_fileoff;
    uint64_t sec_dbg_info_vmaddr;
    uint64_t sec_dbg_info_fileoff;
    uint64_t sec_dbg_abbrev_vmaddr;
    uint64_t sec_dbg_abbrev_fileoff;

    uint64_t data_vmaddr;
    uint64_t data_fileoff;
    uint64_t data_vmsize;
    uint64_t data_filesize;

    uint64_t sec_got_vmaddr;
    uint64_t sec_got_fileoff;
    uint64_t sec_got_size;
    uint64_t sec_mod_init_vmaddr;
    uint64_t sec_mod_init_fileoff;
    uint64_t sec_data_vmaddr;
    uint64_t sec_data_fileoff;
    uint64_t sec_tvars_vmaddr;
    uint64_t sec_tvars_fileoff;
    uint64_t sec_tdata_vmaddr;
    uint64_t sec_tdata_fileoff;
    uint64_t sec_tbss_vmaddr;
    uint64_t sec_tbss_size;
    uint64_t sec_bss_vmaddr;
    uint64_t sec_bss_size;

    uint64_t linkedit_vmaddr;
    uint64_t linkedit_fileoff;
} Layout;

static uint64_t sec_base_vmaddr(const Layout *lay, LinkSec sec) {
    switch (sec) {
        case LSEC_TEXT:     return lay->sec_text_vmaddr;
        case LSEC_RODATA:   return lay->sec_rodata_vmaddr;
        case LSEC_MOD_INIT: return lay->sec_mod_init_vmaddr;
        case LSEC_DATA:     return lay->sec_data_vmaddr;
        case LSEC_TVARS:    return lay->sec_tvars_vmaddr;
        case LSEC_TDATA:    return lay->sec_tdata_vmaddr;
        case LSEC_TBSS:     return lay->sec_tbss_vmaddr;
        case LSEC_BSS:      return lay->sec_bss_vmaddr;
        default:            return 0u;
    }
}

static bool resolve_target(const Linker *lk, const Layout *lay, uint32_t obj_idx,
                           uint32_t sym_idx, bool is_ext,
                           bool *out_is_defined, uint64_t *out_vmaddr, uint32_t *out_gsym) {
    const LinkObj *lo = &lk->objs[obj_idx];
    if (!is_ext) {
        if (sym_idx < 1u || sym_idx > lo->sec_count) { return false; }
        const LinkSecMap *sm = &lo->sec_maps[sym_idx];
        *out_is_defined = true;
        *out_vmaddr = sec_base_vmaddr(lay, sm->dst_sec) + sm->merged_off - sm->orig_addr;
        *out_gsym = UINT32_MAX;
        return true;
    }
    if (sym_idx >= lo->sym_count) { return false; }
    const LinkObjSym *ls = &lo->syms[sym_idx];
    if (!ls->is_ext) {
        *out_is_defined = ls->is_defined;
        *out_vmaddr = sec_base_vmaddr(lay, ls->sec) + ls->off;
        *out_gsym = UINT32_MAX;
        return true;
    }
    const GlobalSym *gs = &lk->gsyms[ls->gsym_idx];
    *out_is_defined = gs->is_defined;
    *out_vmaddr = gs->is_defined ? (sec_base_vmaddr(lay, gs->sec) + gs->off) : 0u;
    *out_gsym = ls->gsym_idx;
    return true;
}

static void patch_arm64_adrp(uint8_t *slot, uint64_t pc_vm, uint64_t target_vm) {
    uint64_t pc_page = pc_vm & ~UINT64_C(0xfff);
    uint64_t tgt_page = target_vm & ~UINT64_C(0xfff);
    int64_t delta = ((int64_t)(tgt_page - pc_page)) >> 12;
    uint32_t insn = rd_le32(slot);
    uint32_t immlo = (uint32_t)(delta & 3) << 29;
    uint32_t immhi = (uint32_t)((delta >> 2) & 0x7ffff) << 5;
    insn = (insn & 0x9f00001fu) | immlo | immhi;
    zeus_write_le32(slot, insn);
}

static void patch_arm64_pageoff12(uint8_t *slot, uint64_t target_vm) {
    uint32_t insn = rd_le32(slot);
    uint32_t shift = 0u;
    if ((insn & 0x1f000000u) == 0x11000000u) {
        /* ADD (immediate) */
        shift = 0u;
    } else {
        /* LDR / STR unsigned offset (GP or FP/SIMD) */
        uint32_t sz = (insn >> 30) & 3u;
        if (sz == 0u && (insn & 0x04800000u) == 0x04800000u) {
            shift = 4u; /* 128-bit Q register */
        } else {
            shift = sz;
        }
    }
    uint32_t imm12 = (uint32_t)((target_vm & 0xfffu) >> shift) & 0xfffu;
    insn = (insn & ~(0xfffu << 10)) | (imm12 << 10);
    zeus_write_le32(slot, insn);
}

static bool patch_arm64_branch26(uint8_t *slot, uint64_t pc_vm, uint64_t target_vm) {
    int64_t diff = (int64_t)(target_vm - pc_vm);
    if ((diff & 3) != 0 || diff < -(INT64_C(1) << 27) || diff >= (INT64_C(1) << 27)) {
        return false;
    }
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03ffffff);
    uint32_t insn = (rd_le32(slot) & 0xfc000000u) | imm26;
    zeus_write_le32(slot, insn);
    return true;
}

static int cmp_fixups(const void *a, const void *b) {
    const DataFixup *fa = (const DataFixup *)a;
    const DataFixup *fb = (const DataFixup *)b;
    if (fa->data_seg_off < fb->data_seg_off) { return -1; }
    if (fa->data_seg_off > fb->data_seg_off) { return 1; }
    return 0;
}

/* =========================================================================
 * Mach-O LC_DYLD_EXPORTS_TRIE Radix Trie Serializer (for MH_DYLIB)
 * ========================================================================= */

typedef struct ExportTrieNode {
    char *edge;
    bool is_term;
    uint64_t flags;
    uint64_t addr;
    struct ExportTrieNode *first_child;
    struct ExportTrieNode *next_sib;
    uint32_t offset;
} ExportTrieNode;

static uint32_t uleb128_size(uint64_t v) {
    uint32_t n = 1u;
    while (v >= 0x80u) { v >>= 7; n++; }
    return n;
}

static bool push_uleb128(ZeusBuf *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0u) { byte |= 0x80u; }
        if (!zeus_buf_push_u8(b, byte)) { return false; }
    } while (v != 0u);
    return true;
}

static ExportTrieNode *trie_new_node(const char *edge_str, size_t edge_len) {
    ExportTrieNode *n = (ExportTrieNode *)calloc(1u, sizeof(ExportTrieNode));
    if (n == NULL) { return NULL; }
    if (edge_str != NULL) {
        n->edge = (char *)malloc(edge_len + 1u);
        if (n->edge == NULL) { free(n); return NULL; }
        memcpy(n->edge, edge_str, edge_len);
        n->edge[edge_len] = '\0';
    }
    return n;
}

static void trie_free(ExportTrieNode *n) {
    if (n == NULL) { return; }
    for (ExportTrieNode *c = n->first_child; c != NULL; ) {
        ExportTrieNode *nxt = c->next_sib;
        trie_free(c);
        c = nxt;
    }
    free(n->edge);
    free(n);
}

static bool trie_insert(ExportTrieNode *root, const char *name, uint64_t flags, uint64_t addr) {
    ExportTrieNode *cur = root;
    const char *rem = name;
    for (;;) {
        if (*rem == '\0') {
            cur->is_term = true;
            cur->flags = flags;
            cur->addr = addr;
            return true;
        }
        ExportTrieNode *match = NULL;
        for (ExportTrieNode *c = cur->first_child; c != NULL; c = c->next_sib) {
            if (c->edge != NULL && c->edge[0] == rem[0]) {
                match = c;
                break;
            }
        }
        if (match == NULL) {
            ExportTrieNode *leaf = trie_new_node(rem, strlen(rem));
            if (leaf == NULL) { return false; }
            leaf->is_term = true;
            leaf->flags = flags;
            leaf->addr = addr;
            leaf->next_sib = cur->first_child;
            cur->first_child = leaf;
            return true;
        }
        size_t elen = strlen(match->edge);
        size_t k = 0u;
        while (k < elen && rem[k] != '\0' && match->edge[k] == rem[k]) { k++; }
        if (k < elen) {
            /* Split match edge into prefix [0..k) and suffix [k..elen) */
            ExportTrieNode *suf = trie_new_node(match->edge + k, elen - k);
            if (suf == NULL) { return false; }
            suf->is_term = match->is_term;
            suf->flags = match->flags;
            suf->addr = match->addr;
            suf->first_child = match->first_child;
            char *pfx = (char *)malloc(k + 1u);
            if (pfx == NULL) { free(suf->edge); free(suf); return false; }
            memcpy(pfx, match->edge, k);
            pfx[k] = '\0';
            free(match->edge);
            match->edge = pfx;
            match->is_term = false;
            match->flags = 0u;
            match->addr = 0u;
            match->first_child = suf;
        }
        cur = match;
        rem += k;
    }
}

static bool trie_collect(ExportTrieNode *n, ExportTrieNode ***arr, uint32_t *cnt, uint32_t *cap) {
    if (*cnt >= *cap) {
        uint32_t nc = *cap != 0u ? *cap * 2u : 64u;
        ExportTrieNode **na = (ExportTrieNode **)zeus_realloc_array(*arr, (size_t)nc, sizeof(ExportTrieNode *));
        if (na == NULL) { return false; }
        *arr = na;
        *cap = nc;
    }
    (*arr)[(*cnt)++] = n;
    for (ExportTrieNode *c = n->first_child; c != NULL; c = c->next_sib) {
        if (!trie_collect(c, arr, cnt, cap)) { return false; }
    }
    return true;
}

static bool build_exports_trie(const Linker *lk, const Layout *lay, ZeusBuf *out_trie) {
    ExportTrieNode *root = trie_new_node(NULL, 0u);
    if (root == NULL) { return false; }
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        const GlobalSym *gs = &lk->gsyms[i];
        if (!gs->is_defined || gs->is_hidden || gs->name == NULL || gs->name[0] == '\0') { continue; }
        uint64_t sym_off = (sec_base_vmaddr(lay, gs->sec) + gs->off) - lay->text_vmaddr;
        uint64_t sym_flags = (gs->sec == LSEC_TVARS) ? (uint64_t)ML_EXPORT_FLAGS_KIND_TLV : 0u;
        if (!trie_insert(root, gs->name, sym_flags, sym_off)) {
            trie_free(root);
            return false;
        }
    }
    ExportTrieNode **nodes = NULL;
    uint32_t ncnt = 0u, ncap = 0u;
    if (!trie_collect(root, &nodes, &ncnt, &ncap)) {
        free(nodes);
        trie_free(root);
        return false;
    }

    /* Fixpoint offset computation */
    bool converged = false;
    for (uint32_t iter = 0u; iter < 64u; iter++) {
        uint32_t off = 0u;
        bool changed = false;
        for (uint32_t i = 0u; i < ncnt; i++) {
            ExportTrieNode *n = nodes[i];
            if (n->offset != off) { n->offset = off; changed = true; }
            uint32_t term_sz = n->is_term ? (uleb128_size(n->flags) + uleb128_size(n->addr)) : 0u;
            uint32_t node_sz = uleb128_size(term_sz) + term_sz + 1u; /* terminal + child_count byte */
            for (ExportTrieNode *c = n->first_child; c != NULL; c = c->next_sib) {
                size_t edge_sz = strlen(c->edge) + 1u + (size_t)uleb128_size(c->offset);
                if (edge_sz > (size_t)(UINT32_MAX - node_sz)) {
                    link_err(lk->diags, "macho_link: exports trie size overflow");
                    free(nodes);
                    trie_free(root);
                    return false;
                }
                node_sz += (uint32_t)edge_sz;
            }
            if (node_sz > UINT32_MAX - off) {
                link_err(lk->diags, "macho_link: exports trie offset overflow");
                free(nodes);
                trie_free(root);
                return false;
            }
            off += node_sz;
        }
        if (!changed) {
            converged = true;
            break;
        }
    }
    if (!converged) {
        link_err(lk->diags, "macho_link: exports trie offset fixpoint failed to converge");
        free(nodes);
        trie_free(root);
        return false;
    }

    bool ok = true;
    for (uint32_t i = 0u; i < ncnt && ok; i++) {
        const ExportTrieNode *n = nodes[i];
        uint32_t term_sz = n->is_term ? (uleb128_size(n->flags) + uleb128_size(n->addr)) : 0u;
        ok = push_uleb128(out_trie, term_sz);
        if (ok && n->is_term) {
            ok = push_uleb128(out_trie, n->flags) && push_uleb128(out_trie, n->addr);
        }
        uint32_t nch = 0u;
        for (const ExportTrieNode *c = n->first_child; c != NULL; c = c->next_sib) { nch++; }
        ok = ok && zeus_buf_push_u8(out_trie, (uint8_t)nch);
        for (const ExportTrieNode *c = n->first_child; c != NULL && ok; c = c->next_sib) {
            ok = zeus_buf_push_bytes(out_trie, c->edge, strlen(c->edge) + 1u) &&
                 push_uleb128(out_trie, c->offset);
        }
    }
    ok = ok && zeus_buf_align_zero(out_trie, 8u);
    free(nodes);
    trie_free(root);
    return ok;
}

static bool macho_buf_has_init_term(const uint8_t *buf, size_t len) {
    if (len < 32u || rd_le32(buf) != ML_MH_MAGIC_64) { return false; }
    uint32_t ncmds = rd_le32(buf + 16);
    size_t off = 32u;
    for (uint32_t ci = 0u; ci < ncmds; ci++) {
        if (off > len || len - off < 8u) { return false; }
        uint32_t cmd = rd_le32(buf + off);
        uint32_t cmdsize = rd_le32(buf + off + 4);
        if (cmdsize < 8u || (size_t)cmdsize > len - off) { return false; }
        if (cmd == ML_LC_SEGMENT_64 && cmdsize >= 72u) {
            const uint8_t *seg = buf + off;
            uint32_t nsects = rd_le32(seg + 64);
            uint64_t sect_bytes = 0u, seg_need = 0u;
            if (!zeus_mul_u64((uint64_t)nsects, 80u, &sect_bytes) ||
                !zeus_add_u64(72u, sect_bytes, &seg_need) ||
                seg_need > (uint64_t)cmdsize) {
                return false;
            }
            for (uint32_t si = 0u; si < nsects; si++) {
                const uint8_t *sh = seg + 72u + (size_t)si * 80u;
                uint64_t sz = rd_le64(sh + 40);
                if (sz == 0u) { continue; }
                uint32_t stype = rd_le32(sh + 64) & 0xffu;
                char sectname[17];
                memcpy(sectname, sh, 16u);
                sectname[16] = '\0';
                if (stype == ML_S_MOD_INIT_FUNC_PTRS ||
                    stype == ML_S_MOD_TERM_FUNC_PTRS ||
                    stype == ML_S_INIT_FUNC_OFFSETS ||
                    strncmp(sectname, "__mod_init_func", 15u) == 0 ||
                    strncmp(sectname, "__mod_term_func", 15u) == 0 ||
                    strncmp(sectname, "__init_offsets", 14u) == 0) {
                    return true;
                }
            }
        }
        off += cmdsize;
    }
    return false;
}

static bool macho_buf_defines_sym(const uint8_t *buf, size_t len, const char *target_sym) {
    if (len < 32u || rd_le32(buf) != ML_MH_MAGIC_64) { return false; }
    uint32_t ncmds = rd_le32(buf + 16);
    size_t off = 32u;
    uint32_t symoff = 0u, nsyms = 0u, stroff = 0u, strsize = 0u;
    for (uint32_t ci = 0u; ci < ncmds; ci++) {
        if (off > len || len - off < 8u) { return false; }
        uint32_t cmd = rd_le32(buf + off);
        uint32_t cmdsize = rd_le32(buf + off + 4);
        if (cmdsize < 8u || (size_t)cmdsize > len - off) { return false; }
        if (cmd == ML_LC_SYMTAB && cmdsize >= 24u) {
            symoff = rd_le32(buf + off + 8);
            nsyms = rd_le32(buf + off + 12);
            stroff = rd_le32(buf + off + 16);
            strsize = rd_le32(buf + off + 20);
        }
        off += cmdsize;
    }
    if (nsyms == 0u || (uint64_t)symoff + (uint64_t)nsyms * 16u > len ||
        (uint64_t)stroff + (uint64_t)strsize > len) {
        return false;
    }
    for (uint32_t i = 0u; i < nsyms; i++) {
        const uint8_t *ne = buf + symoff + (size_t)i * 16u;
        uint8_t n_type = ne[4];
        if ((n_type & ML_N_STAB) != 0u || (n_type & ML_N_EXT) == 0u) { continue; }
        uint8_t kind = n_type & ML_N_TYPE;
        if (kind != ML_N_SECT && !(kind == ML_N_UNDF && rd_le64(ne + 8) > 0u)) { continue; }
        uint32_t n_strx = rd_le32(ne);
        if (n_strx < strsize &&
            memchr(buf + stroff + n_strx, '\0', (size_t)(strsize - n_strx)) != NULL &&
            strcmp((const char *)(buf + stroff + n_strx), target_sym) == 0) {
            return true;
        }
    }
    return false;
}

static bool enqueue_single_obj(Linker *lk, const uint8_t *buf, size_t len) {
    if (lk->ar_member_count >= lk->ar_member_cap) {
        uint32_t nc = lk->ar_member_cap != 0u ? lk->ar_member_cap * 2u : 32u;
        ArchiveMember *nm = (ArchiveMember *)zeus_realloc_array(
            lk->ar_members, (size_t)nc, sizeof(ArchiveMember));
        if (nm == NULL) { return false; }
        lk->ar_members = nm;
        lk->ar_member_cap = nc;
    }
    uint8_t *cp = (uint8_t *)malloc(len);
    if (cp == NULL) { return false; }
    memcpy(cp, buf, len);
    lk->ar_members[lk->ar_member_count].data = cp;
    lk->ar_members[lk->ar_member_count].size = len;
    lk->ar_members[lk->ar_member_count].loaded = false;
    lk->ar_member_count++;
    return true;
}

/* =========================================================================
 * Main Native Mach-O (ARM64 & x86_64) Executable & Dylib Linker
 * ========================================================================= */

static bool macho_scan_relocs_for_stubs_got(Linker *lk, const ZeusMachoLinkOptions *opts,
                                            int8_t imp_ordinal, ZeusDiagList *diags) {
    for (uint32_t i = 0u; i < lk->reloc_count; i++) {
        const LinkReloc *r = &lk->relocs[i];
        if (!r->is_ext) { continue; }
        const LinkObj *lo = &lk->objs[r->obj_idx];
        if (r->sym_idx >= lo->sym_count) {
            link_err(diags, "macho_link: relocation symbol index out of range");
            return false;
        }
        const LinkObjSym *ls = &lo->syms[r->sym_idx];
        if (!ls->is_ext) { continue; }
        uint32_t gi = ls->gsym_idx;
        GlobalSym *gs = &lk->gsyms[gi];

        if (!gs->is_defined && gs->name != NULL &&
            (strncmp(gs->name, "___safec_sig_", 13u) == 0 ||
             strncmp(gs->name, "__safec_sig_", 12u) == 0)) {
            link_err_sym(diags,
                         "macho_link: Safe C cross-TU contract mismatch (undefined contract symbol):",
                         gs->name);
            return false;
        }

        if (!gs->is_defined && gs->name != NULL &&
            strncmp(gs->name, "_objc_msgSend$", 14u) == 0) {
            link_err_sym(diags,
                         "macho_link: Objective-C selector stub requires Apple ld64 (link with system clang/ld):",
                         gs->name);
            return false;
        }

        if (!opts->is_x86_64) {
            if (r->rtype == ML_ARM64_RELOC_BRANCH26 && !gs->is_defined) {
                if (gs->import_idx == UINT32_MAX) {
                    gs->import_idx = get_or_add_import(lk, gs->name, 0, imp_ordinal);
                    if (gs->import_idx == UINT32_MAX) { return false; }
                }
                if (get_or_add_stub(lk, gi) == UINT32_MAX) { return false; }
            } else if (r->rtype == ML_ARM64_RELOC_GOT_LOAD_PAGE21 ||
                       r->rtype == ML_ARM64_RELOC_GOT_LOAD_PAGEOFF12) {
                if (!gs->is_defined && gs->import_idx == UINT32_MAX) {
                    gs->import_idx = get_or_add_import(lk, gs->name, 0, imp_ordinal);
                    if (gs->import_idx == UINT32_MAX) { return false; }
                }
                if (get_or_add_got(lk, gi) == UINT32_MAX) { return false; }
            } else if (r->rtype == ML_ARM64_RELOC_UNSIGNED && !gs->is_defined &&
                       r->sub_sym == UINT32_MAX) {
                if (get_or_add_import(lk, gs->name, (int32_t)r->addend, imp_ordinal) == UINT32_MAX) {
                    return false;
                }
            } else if (!gs->is_defined && r->sub_sym == UINT32_MAX) {
                link_err_sym(diags, "macho_link: undefined symbol referenced by non-GOT reloc:",
                             gs->name);
                return false;
            }
        } else {
            if (r->rtype == ML_X86_64_RELOC_BRANCH && !gs->is_defined) {
                if (gs->import_idx == UINT32_MAX) {
                    gs->import_idx = get_or_add_import(lk, gs->name, 0, imp_ordinal);
                    if (gs->import_idx == UINT32_MAX) { return false; }
                }
                if (get_or_add_stub(lk, gi) == UINT32_MAX) { return false; }
            } else if (r->rtype == ML_X86_64_RELOC_GOT_LOAD || r->rtype == ML_X86_64_RELOC_GOT) {
                if (!gs->is_defined && gs->import_idx == UINT32_MAX) {
                    gs->import_idx = get_or_add_import(lk, gs->name, 0, imp_ordinal);
                    if (gs->import_idx == UINT32_MAX) { return false; }
                }
                if (get_or_add_got(lk, gi) == UINT32_MAX) { return false; }
            } else if (r->rtype == ML_X86_64_RELOC_UNSIGNED && !gs->is_defined &&
                       r->sub_sym == UINT32_MAX) {
                if (get_or_add_import(lk, gs->name, (int32_t)r->addend, imp_ordinal) == UINT32_MAX) {
                    return false;
                }
            } else if (!gs->is_defined && r->sub_sym == UINT32_MAX) {
                link_err_sym(diags, "macho_link: undefined symbol referenced by non-GOT reloc:",
                             gs->name);
                return false;
            }
        }
    }
    return true;
}

static bool macho_emit_stubs_and_got(Linker *lk, const ZeusMachoLinkOptions *opts,
                                     const Layout *lay, uint64_t stub_entry_size,
                                     ZeusBuf *stubs_buf, ZeusBuf *got_buf) {
    for (uint32_t i = 0u; i < lk->stub_count; i++) {
        uint64_t stub_pc = lay->sec_stubs_vmaddr + (uint64_t)i * stub_entry_size;
        uint64_t got_vm = lay->sec_got_vmaddr + (uint64_t)lk->stubs[i].got_idx * 8u;
        if (!opts->is_x86_64) {
            uint8_t code[12];
            zeus_write_le32(code + 0, 0x90000010u); /* ADRP x16, #0 */
            zeus_write_le32(code + 4, 0xf9400210u); /* LDR  x16, [x16, #0] */
            zeus_write_le32(code + 8, 0xd61f0200u); /* BR   x16 */
            patch_arm64_adrp(code + 0, stub_pc, got_vm);
            patch_arm64_pageoff12(code + 4, got_vm);
            if (!zeus_buf_push_bytes(stubs_buf, code, 12u)) { return false; }
        } else {
            uint8_t code[6];
            int64_t disp = (int64_t)got_vm - (int64_t)(stub_pc + 6u);
            code[0] = 0xffu;
            code[1] = 0x25u;
            zeus_write_le32(code + 2, (uint32_t)(int32_t)disp);
            if (!zeus_buf_push_bytes(stubs_buf, code, 6u)) { return false; }
        }
    }
    if (lk->got_count > 0u) {
        if (!zeus_buf_push_zero(got_buf, (size_t)lk->got_count * 8u)) { return false; }
        for (uint32_t i = 0u; i < lk->got_count; i++) {
            const GlobalSym *gs = &lk->gsyms[lk->gots[i].gsym_idx];
            uint64_t dseg_off = (lay->sec_got_vmaddr - lay->data_vmaddr) + (uint64_t)i * 8u;
            if (!gs->is_defined) {
                if (!add_data_fixup(lk, dseg_off, true, gs->import_idx, 0u)) { return false; }
            } else {
                uint64_t sym_vm = sec_base_vmaddr(lay, gs->sec) + gs->off;
                if (!add_data_fixup(lk, dseg_off, false, 0u, sym_vm - lay->text_vmaddr)) {
                    return false;
                }
            }
        }
    }
    return true;
}

static bool macho_apply_relocations(Linker *lk, const ZeusMachoLinkOptions *opts,
                                    const Layout *lay, int8_t imp_ordinal,
                                    ZeusDiagList *diags) {
    for (uint32_t i = 0u; i < lk->reloc_count; i++) {
        const LinkReloc *r = &lk->relocs[i];
        bool is_def = false;
        uint64_t tgt_vm = 0u;
        uint32_t gi = UINT32_MAX;
        if (!resolve_target(lk, lay, r->obj_idx, r->sym_idx, r->is_ext,
                            &is_def, &tgt_vm, &gi)) {
            link_err(diags, "macho_link: failed to resolve relocation target");
            return false;
        }

        ZeusBuf *sec_buf = (r->sec == LSEC_TEXT) ? &lk->text
                        : (r->sec == LSEC_RODATA ? &lk->rodata
                        : (r->sec == LSEC_MOD_INIT ? &lk->mod_init
                        : (r->sec == LSEC_TVARS ? &lk->tvars
                        : (r->sec == LSEC_TDATA ? &lk->tdata : &lk->data))));
        uint64_t pc_vm = sec_base_vmaddr(lay, r->sec) + r->off;
        if (r->off > sec_buf->len || sec_buf->len - r->off < 4u) {
            link_err(diags, "macho_link: relocation offset out of section bounds");
            return false;
        }
        uint8_t *slot = sec_buf->data + r->off;

        if (r->sub_sym != UINT32_MAX && r->rtype == ML_ARM64_RELOC_UNSIGNED) {
            bool sub_def = false;
            uint64_t sub_vm = 0u;
            uint32_t sub_gi = UINT32_MAX;
            if (!resolve_target(lk, lay, r->obj_idx, r->sub_sym, r->sub_is_ext,
                                &sub_def, &sub_vm, &sub_gi) || !is_def || !sub_def) {
                link_err(diags, "macho_link: unresolved SUBTRACTOR relocation");
                return false;
            }
            uint64_t val = (tgt_vm - sub_vm) + (uint64_t)r->addend;
            if (r->rlen == 3u && sec_buf->len - r->off >= 8u) {
                zeus_write_le64(slot, val);
            } else {
                zeus_write_le32(slot, (uint32_t)val);
            }
            continue;
        }

        if (!opts->is_x86_64) {
            switch (r->rtype) {
                case ML_ARM64_RELOC_BRANCH26: {
                    uint64_t dest = 0u;
                    if (is_def) {
                        dest = tgt_vm + (uint64_t)r->addend;
                    } else {
                        if (gi >= lk->gsym_count || lk->gsyms[gi].stub_idx == UINT32_MAX) {
                            link_err(diags, "macho_link: invalid stub target in BRANCH26");
                            return false;
                        }
                        dest = lay->sec_stubs_vmaddr + (uint64_t)lk->gsyms[gi].stub_idx * 12u;
                    }
                    if (!patch_arm64_branch26(slot, pc_vm, dest)) {
                        link_err(diags, "macho_link: ARM64 branch target out of +-128MiB range");
                        return false;
                    }
                    break;
                }
                case ML_ARM64_RELOC_PAGE21: {
                    if (!is_def) {
                        link_err(diags, "macho_link: undefined symbol in PAGE21 relocation");
                        return false;
                    }
                    patch_arm64_adrp(slot, pc_vm, tgt_vm + (uint64_t)r->addend);
                    break;
                }
                case ML_ARM64_RELOC_PAGEOFF12: {
                    if (!is_def) {
                        link_err(diags, "macho_link: undefined symbol in PAGEOFF12 relocation");
                        return false;
                    }
                    patch_arm64_pageoff12(slot, tgt_vm + (uint64_t)r->addend);
                    break;
                }
                case ML_ARM64_RELOC_GOT_LOAD_PAGE21: {
                    if (gi >= lk->gsym_count || lk->gsyms[gi].got_idx == UINT32_MAX) {
                        link_err(diags, "macho_link: invalid GOT symbol in GOT_LOAD_PAGE21");
                        return false;
                    }
                    uint64_t got_vm = lay->sec_got_vmaddr + (uint64_t)lk->gsyms[gi].got_idx * 8u;
                    patch_arm64_adrp(slot, pc_vm, got_vm);
                    break;
                }
                case ML_ARM64_RELOC_GOT_LOAD_PAGEOFF12: {
                    if (gi >= lk->gsym_count || lk->gsyms[gi].got_idx == UINT32_MAX) {
                        link_err(diags, "macho_link: invalid GOT symbol in GOT_LOAD_PAGEOFF12");
                        return false;
                    }
                    uint64_t got_vm = lay->sec_got_vmaddr + (uint64_t)lk->gsyms[gi].got_idx * 8u;
                    patch_arm64_pageoff12(slot, got_vm);
                    break;
                }
                case ML_ARM64_RELOC_TLVP_LOAD_PAGE21: {
                    if (!is_def) {
                        link_err(diags, "macho_link: undefined symbol in TLVP_LOAD_PAGE21");
                        return false;
                    }
                    patch_arm64_adrp(slot, pc_vm, tgt_vm + (uint64_t)r->addend);
                    break;
                }
                case ML_ARM64_RELOC_TLVP_LOAD_PAGEOFF12: {
                    if (!is_def) {
                        link_err(diags, "macho_link: undefined symbol in TLVP_LOAD_PAGEOFF12");
                        return false;
                    }
                    /* Relax LDR xD, [xN, #0] -> ADD xD, xN, #0 pointing directly to TLVDescriptor */
                    uint32_t insn = rd_le32(slot);
                    if ((insn & 0x3b000000u) == 0x39000000u) {
                        uint32_t rd = insn & 31u;
                        uint32_t rn = (insn >> 5) & 31u;
                        zeus_write_le32(slot, 0x91000000u | (rn << 5) | rd);
                    }
                    patch_arm64_pageoff12(slot, tgt_vm + (uint64_t)r->addend);
                    break;
                }
                case ML_ARM64_RELOC_UNSIGNED: {
                    if ((r->sec != LSEC_DATA && r->sec != LSEC_MOD_INIT &&
                         r->sec != LSEC_TVARS && r->sec != LSEC_TDATA) ||
                        r->rlen != 3u || sec_buf->len - r->off < 8u) {
                        link_err(diags, "macho_link: unsupported UNSIGNED relocation placement");
                        return false;
                    }
                    if (r->sec == LSEC_TVARS && is_def) {
                        uint64_t tls_base = (lk->tdata.len > 0u) ? lay->sec_tdata_vmaddr
                                                                 : lay->sec_tbss_vmaddr;
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        zeus_write_le64(slot, dest - tls_base);
                        break;
                    }
                    uint64_t sec_vm = sec_base_vmaddr(lay, r->sec);
                    uint64_t dseg_off = (sec_vm - lay->data_vmaddr) + r->off;
                    if (is_def) {
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        if (!add_data_fixup(lk, dseg_off, false, 0u, dest - lay->text_vmaddr)) {
                            return false;
                        }
                    } else {
                        if (gi >= lk->gsym_count) {
                            link_err(diags, "macho_link: invalid symbol in UNSIGNED relocation");
                            return false;
                        }
                        uint32_t imp = get_or_add_import(lk, lk->gsyms[gi].name,
                                                         (int32_t)r->addend, imp_ordinal);
                        if (imp == UINT32_MAX || !add_data_fixup(lk, dseg_off, true, imp, 0u)) {
                            return false;
                        }
                    }
                    break;
                }
                default:
                    link_err(diags, "macho_link: unsupported ARM64 relocation type");
                    return false;
            }
        } else {
            switch (r->rtype) {
                case ML_X86_64_RELOC_BRANCH: {
                    uint64_t dest = 0u;
                    if (is_def) {
                        dest = tgt_vm + (uint64_t)r->addend;
                    } else {
                        if (gi >= lk->gsym_count || lk->gsyms[gi].stub_idx == UINT32_MAX) {
                            link_err(diags, "macho_link: invalid stub target in x86_64 BRANCH");
                            return false;
                        }
                        dest = lay->sec_stubs_vmaddr + (uint64_t)lk->gsyms[gi].stub_idx * 6u;
                    }
                    int64_t rel = (int64_t)dest - (int64_t)(pc_vm + 4u);
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        link_err(diags, "macho_link: x86_64 branch target out of +-2GiB range");
                        return false;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                case ML_X86_64_RELOC_SIGNED:
                case ML_X86_64_RELOC_SIGNED_1:
                case ML_X86_64_RELOC_SIGNED_2:
                case ML_X86_64_RELOC_SIGNED_4: {
                    if (!is_def) {
                        link_err(diags, "macho_link: undefined symbol in x86_64 RIP32 relocation");
                        return false;
                    }
                    uint64_t extra = (r->rtype == ML_X86_64_RELOC_SIGNED_1) ? 1u
                                   : (r->rtype == ML_X86_64_RELOC_SIGNED_2) ? 2u
                                   : (r->rtype == ML_X86_64_RELOC_SIGNED_4) ? 4u : 0u;
                    int64_t rel = (int64_t)((tgt_vm + (uint64_t)r->addend) - (pc_vm + 4u + extra));
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        link_err(diags, "macho_link: x86_64 RIP32 relocation out of range");
                        return false;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                case ML_X86_64_RELOC_GOT_LOAD:
                case ML_X86_64_RELOC_GOT: {
                    if (gi >= lk->gsym_count || lk->gsyms[gi].got_idx == UINT32_MAX) {
                        link_err(diags, "macho_link: invalid GOT symbol in x86_64 GOT relocation");
                        return false;
                    }
                    uint64_t got_vm = lay->sec_got_vmaddr + (uint64_t)lk->gsyms[gi].got_idx * 8u;
                    int64_t rel = (int64_t)got_vm - (int64_t)(pc_vm + 4u);
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        link_err(diags, "macho_link: x86_64 GOT relocation out of range");
                        return false;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                case ML_X86_64_RELOC_TLV: {
                    if (!is_def) {
                        link_err(diags, "macho_link: undefined symbol in x86_64 TLV relocation");
                        return false;
                    }
                    if (r->off >= 2u && sec_buf->data[r->off - 2u] == 0x8bu) {
                        sec_buf->data[r->off - 2u] = 0x8du; /* MOV -> LEA */
                    }
                    int64_t rel = (int64_t)((tgt_vm + (uint64_t)r->addend) - (pc_vm + 4u));
                    if (rel < INT32_MIN || rel > INT32_MAX) {
                        link_err(diags, "macho_link: x86_64 TLV relocation out of range");
                        return false;
                    }
                    zeus_write_le32(slot, (uint32_t)(int32_t)rel);
                    break;
                }
                case ML_X86_64_RELOC_UNSIGNED: {
                    if ((r->sec != LSEC_DATA && r->sec != LSEC_MOD_INIT &&
                         r->sec != LSEC_TVARS && r->sec != LSEC_TDATA) ||
                        r->rlen != 3u || sec_buf->len - r->off < 8u) {
                        link_err(diags, "macho_link: unsupported x86_64 UNSIGNED relocation placement");
                        return false;
                    }
                    if (r->sec == LSEC_TVARS && is_def) {
                        uint64_t tls_base = (lk->tdata.len > 0u) ? lay->sec_tdata_vmaddr
                                                                 : lay->sec_tbss_vmaddr;
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        zeus_write_le64(slot, dest - tls_base);
                        break;
                    }
                    uint64_t sec_vm = sec_base_vmaddr(lay, r->sec);
                    uint64_t dseg_off = (sec_vm - lay->data_vmaddr) + r->off;
                    if (is_def) {
                        uint64_t dest = tgt_vm + (uint64_t)r->addend;
                        if (!add_data_fixup(lk, dseg_off, false, 0u, dest - lay->text_vmaddr)) {
                            return false;
                        }
                    } else {
                        if (gi >= lk->gsym_count) {
                            link_err(diags, "macho_link: invalid symbol in x86_64 UNSIGNED relocation");
                            return false;
                        }
                        uint32_t imp = get_or_add_import(lk, lk->gsyms[gi].name,
                                                         (int32_t)r->addend, imp_ordinal);
                        if (imp == UINT32_MAX || !add_data_fixup(lk, dseg_off, true, imp, 0u)) {
                            return false;
                        }
                    }
                    break;
                }
                default:
                    link_err(diags, "macho_link: unsupported x86_64 relocation type");
                    return false;
            }
        }
    }
    return true;
}

static bool macho_build_chained_fixups(Linker *lk, const ZeusMachoLinkOptions *opts,
                                       const Layout *lay, uint64_t page_size,
                                       bool has_data_seg, bool has_dwarf_seg,
                                       const ZeusBuf *got_buf,
                                       ZeusBuf *data_seg_img, ZeusBuf *fixups_blob,
                                       ZeusDiagList *diags) {
    if (has_data_seg && lay->data_filesize > 0u) {
        if (!zeus_buf_push_zero(data_seg_img, (size_t)lay->data_filesize)) { return false; }
        if (got_buf->len > 0u) {
            memcpy(data_seg_img->data + (lay->sec_got_fileoff - lay->data_fileoff),
                   got_buf->data, got_buf->len);
        }
        if (lk->mod_init.len > 0u) {
            memcpy(data_seg_img->data + (lay->sec_mod_init_fileoff - lay->data_fileoff),
                   lk->mod_init.data, lk->mod_init.len);
        }
        if (lk->data.len > 0u) {
            memcpy(data_seg_img->data + (lay->sec_data_fileoff - lay->data_fileoff),
                   lk->data.data, lk->data.len);
        }
        if (lk->tvars.len > 0u) {
            memcpy(data_seg_img->data + (lay->sec_tvars_fileoff - lay->data_fileoff),
                   lk->tvars.data, lk->tvars.len);
        }
        if (lk->tdata.len > 0u) {
            memcpy(data_seg_img->data + (lay->sec_tdata_fileoff - lay->data_fileoff),
                   lk->tdata.data, lk->tdata.len);
        }
    }

    if (lk->fixup_count > 1u) {
        qsort(lk->fixups, lk->fixup_count, sizeof(DataFixup), cmp_fixups);
        /* Deduplicate identical offsets so next_words is never 0 before chain end */
        uint32_t w = 0u;
        for (uint32_t i = 0u; i < lk->fixup_count; i++) {
            if (w > 0u && lk->fixups[i].data_seg_off == lk->fixups[w - 1u].data_seg_off) {
                lk->fixups[w - 1u] = lk->fixups[i];
            } else {
                lk->fixups[w++] = lk->fixups[i];
            }
        }
        lk->fixup_count = w;
    }

    uint32_t data_pages = (has_data_seg && lay->data_filesize > 0u)
                              ? (uint32_t)(lay->data_filesize / page_size)
                              : 0u;
    uint16_t *page_starts = NULL;
    if (data_pages > 0u) {
        page_starts = (uint16_t *)malloc((size_t)data_pages * sizeof(uint16_t));
        if (page_starts == NULL) { return false; }
        for (uint32_t p = 0u; p < data_pages; p++) {
            page_starts[p] = ML_DYLD_CHAINED_PTR_START_NONE;
        }
    }

    for (uint32_t i = 0u; i < lk->fixup_count; i++) {
        const DataFixup *f = &lk->fixups[i];
        uint32_t pg = (uint32_t)(f->data_seg_off / page_size);
        uint32_t pg_off = (uint32_t)(f->data_seg_off % page_size);
        if (pg >= data_pages || f->data_seg_off + 8u > data_seg_img->len || (pg_off & 3u) != 0u) {
            free(page_starts);
            link_err(diags, "macho_link: unaligned or out-of-range chained fixup");
            return false;
        }
        if (page_starts[pg] == ML_DYLD_CHAINED_PTR_START_NONE) {
            page_starts[pg] = (uint16_t)pg_off;
        }
        uint64_t next_words = 0u;
        if (i + 1u < lk->fixup_count && (lk->fixups[i + 1u].data_seg_off / page_size) == pg) {
            next_words = (lk->fixups[i + 1u].data_seg_off - f->data_seg_off) / 4u;
        }
        uint64_t encoded = 0u;
        if (f->is_bind) {
            encoded = (UINT64_C(1) << 63) |
                      ((next_words & 0xfffu) << 51) |
                      ((uint64_t)(f->import_idx & 0xffffffu));
        } else {
            encoded = (f->target_rtoff & ((UINT64_C(1) << 36) - 1u)) |
                      ((next_words & 0xfffu) << 51);
        }
        zeus_write_le64(data_seg_img->data + f->data_seg_off, encoded);
    }

    ZeusBuf sym_pool;
    zeus_buf_init(&sym_pool);
    if (!zeus_buf_push_u8(&sym_pool, 0u)) {
        zeus_buf_free(&sym_pool);
        free(page_starts);
        return false;
    }
    for (uint32_t i = 0u; i < lk->import_count; i++) {
        lk->imports[i].name_off = (uint32_t)sym_pool.len;
        if (!zeus_buf_push_bytes(&sym_pool, lk->imports[i].name,
                                strlen(lk->imports[i].name) + 1u)) {
            zeus_buf_free(&sym_pool);
            free(page_starts);
            return false;
        }
    }
    (void)zeus_buf_align_zero(&sym_pool, 4u);

    uint32_t seg_count = (opts->is_dylib ? 2u : 3u) +
                         (has_data_seg ? 1u : 0u) +
                         (has_dwarf_seg ? 1u : 0u);
    uint32_t data_seg_idx = opts->is_dylib ? 1u : 2u;
    uint32_t starts_off = 32u;
    uint32_t starts_hdr_sz = 4u + seg_count * 4u;
    uint32_t data_seg_info_off = 0u;
    uint32_t data_seg_info_sz = 0u;
    if (has_data_seg && lk->fixup_count > 0u) {
        data_seg_info_off = (uint32_t)align_up64(starts_hdr_sz, 4u);
        data_seg_info_sz = (uint32_t)align_up64(22u + (uint64_t)data_pages * 2u, 4u);
    }
    uint32_t imports_off = (uint32_t)align_up64(
        (uint64_t)starts_off + (data_seg_info_off != 0u
                                    ? (uint64_t)(data_seg_info_off + data_seg_info_sz)
                                    : (uint64_t)starts_hdr_sz), 4u);
    uint32_t symbols_off = imports_off + lk->import_count * 8u;

    bool fx_ok = zeus_buf_push_le32(fixups_blob, 0u) &&
                 zeus_buf_push_le32(fixups_blob, starts_off) &&
                 zeus_buf_push_le32(fixups_blob, imports_off) &&
                 zeus_buf_push_le32(fixups_blob, symbols_off) &&
                 zeus_buf_push_le32(fixups_blob, lk->import_count) &&
                 zeus_buf_push_le32(fixups_blob, ML_DYLD_CHAINED_IMPORT_ADDEND) &&
                 zeus_buf_push_le32(fixups_blob, 0u) &&
                 zeus_buf_push_le32(fixups_blob, 0u);

    fx_ok = fx_ok && zeus_buf_push_le32(fixups_blob, seg_count);
    for (uint32_t s = 0u; s < seg_count && fx_ok; s++) {
        uint32_t si_off = (has_data_seg && s == data_seg_idx) ? data_seg_info_off : 0u;
        fx_ok = zeus_buf_push_le32(fixups_blob, si_off);
    }
    if (fx_ok && data_seg_info_off != 0u) {
        while (fixups_blob->len < starts_off + data_seg_info_off) {
            if (!zeus_buf_push_u8(fixups_blob, 0u)) { fx_ok = false; break; }
        }
        fx_ok = fx_ok &&
                zeus_buf_push_le32(fixups_blob, data_seg_info_sz) &&
                zeus_buf_push_le16(fixups_blob, (uint16_t)page_size) &&
                zeus_buf_push_le16(fixups_blob, (uint16_t)ML_DYLD_CHAINED_PTR_64_OFFSET) &&
                zeus_buf_push_le64(fixups_blob, lay->data_vmaddr - lay->text_vmaddr) &&
                zeus_buf_push_le32(fixups_blob, 0u) &&
                zeus_buf_push_le16(fixups_blob, (uint16_t)data_pages);
        for (uint32_t p = 0u; p < data_pages && fx_ok; p++) {
            fx_ok = zeus_buf_push_le16(fixups_blob, page_starts[p]);
        }
    }
    while (fx_ok && fixups_blob->len < imports_off) {
        fx_ok = zeus_buf_push_u8(fixups_blob, 0u);
    }
    for (uint32_t i = 0u; i < lk->import_count && fx_ok; i++) {
        uint32_t word0 = ((uint32_t)(uint8_t)lk->imports[i].lib_ordinal) |
                         ((lk->imports[i].name_off & 0x7fffffu) << 9);
        fx_ok = zeus_buf_push_le32(fixups_blob, word0) &&
                zeus_buf_push_le32(fixups_blob, (uint32_t)lk->imports[i].addend);
    }
    fx_ok = fx_ok && zeus_buf_push_bytes(fixups_blob, sym_pool.data, sym_pool.len) &&
            zeus_buf_align_zero(fixups_blob, 8u);
    zeus_buf_free(&sym_pool);
    free(page_starts);
    return fx_ok;
}

static uint8_t macho_sym_sect_no(const Linker *lk, const GlobalSym *gs,
                                 uint32_t text_nsects, uint32_t data_nsects) {
    if (gs->sec == LSEC_RODATA) { return (uint8_t)(1u + (lk->stub_count > 0u ? 1u : 0u) + 1u); }
    if (gs->sec == LSEC_DATA) {
        return (uint8_t)(text_nsects + (lk->got_count > 0u ? 1u : 0u) +
                         (lk->mod_init.len > 0u ? 1u : 0u) + 1u);
    }
    if (gs->sec == LSEC_TVARS) {
        return (uint8_t)(text_nsects + (lk->got_count > 0u ? 1u : 0u) +
                         (lk->mod_init.len > 0u ? 1u : 0u) +
                         (lk->data.len > 0u ? 1u : 0u) + 1u);
    }
    if (gs->sec == LSEC_TDATA) {
        return (uint8_t)(text_nsects + (lk->got_count > 0u ? 1u : 0u) +
                         (lk->mod_init.len > 0u ? 1u : 0u) +
                         (lk->data.len > 0u ? 1u : 0u) +
                         (lk->tvars.len > 0u ? 1u : 0u) + 1u);
    }
    if (gs->sec == LSEC_TBSS) {
        return (uint8_t)(text_nsects + (lk->got_count > 0u ? 1u : 0u) +
                         (lk->mod_init.len > 0u ? 1u : 0u) +
                         (lk->data.len > 0u ? 1u : 0u) +
                         (lk->tvars.len > 0u ? 1u : 0u) +
                         (lk->tdata.len > 0u ? 1u : 0u) + 1u);
    }
    if (gs->sec == LSEC_BSS) { return (uint8_t)(text_nsects + data_nsects); }
    return 1u;
}

static bool macho_build_symtab(const Linker *lk, const Layout *lay,
                               uint32_t text_nsects, uint32_t data_nsects,
                               int8_t imp_ordinal, ZeusBuf *symtab_buf, ZeusBuf *strtab_buf,
                               uint32_t *out_local, uint32_t *out_extdef, uint32_t *out_undef) {
    uint32_t n_local = 0u;
    uint32_t n_extdef = 0u;
    uint32_t n_undef = 0u;
    if (!zeus_buf_push_u8(strtab_buf, 0u)) { return false; }
    /* 1. Hidden defined symbols (local in linked image, not exported via N_EXT) */
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        const GlobalSym *gs = &lk->gsyms[i];
        if (!gs->is_defined || !gs->is_hidden) { continue; }
        uint32_t strx = (uint32_t)strtab_buf->len;
        if (!zeus_buf_push_bytes(strtab_buf, gs->name, strlen(gs->name) + 1u)) { return false; }
        uint8_t sect_no = macho_sym_sect_no(lk, gs, text_nsects, data_nsects);
        uint64_t sym_vm = sec_base_vmaddr(lay, gs->sec) + gs->off;
        if (!zeus_buf_push_le32(symtab_buf, strx) ||
            !zeus_buf_push_u8(symtab_buf, ML_N_SECT) ||
            !zeus_buf_push_u8(symtab_buf, sect_no) ||
            !zeus_buf_push_le16(symtab_buf, 0u) ||
            !zeus_buf_push_le64(symtab_buf, sym_vm)) {
            return false;
        }
        n_local++;
    }
    /* 2. Exported defined symbols (N_EXT) */
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        const GlobalSym *gs = &lk->gsyms[i];
        if (!gs->is_defined || gs->is_hidden) { continue; }
        uint32_t strx = (uint32_t)strtab_buf->len;
        if (!zeus_buf_push_bytes(strtab_buf, gs->name, strlen(gs->name) + 1u)) { return false; }
        uint8_t sect_no = macho_sym_sect_no(lk, gs, text_nsects, data_nsects);
        uint64_t sym_vm = sec_base_vmaddr(lay, gs->sec) + gs->off;
        if (!zeus_buf_push_le32(symtab_buf, strx) ||
            !zeus_buf_push_u8(symtab_buf, ML_N_SECT | ML_N_EXT) ||
            !zeus_buf_push_u8(symtab_buf, sect_no) ||
            !zeus_buf_push_le16(symtab_buf, 0u) ||
            !zeus_buf_push_le64(symtab_buf, sym_vm)) {
            return false;
        }
        n_extdef++;
    }
    /* 3. Undefined external imports */
    for (uint32_t i = 0u; i < lk->gsym_count; i++) {
        const GlobalSym *gs = &lk->gsyms[i];
        if (gs->is_defined) { continue; }
        uint32_t strx = (uint32_t)strtab_buf->len;
        if (!zeus_buf_push_bytes(strtab_buf, gs->name, strlen(gs->name) + 1u)) { return false; }
        int8_t sym_ord = (gs->import_idx < lk->import_count)
                             ? lk->imports[gs->import_idx].lib_ordinal
                             : imp_ordinal;
        uint16_t desc = (uint16_t)(((uint32_t)(uint8_t)sym_ord) << 8);
        if (!zeus_buf_push_le32(symtab_buf, strx) ||
            !zeus_buf_push_u8(symtab_buf, ML_N_UNDF | ML_N_EXT) ||
            !zeus_buf_push_u8(symtab_buf, 0u) ||
            !zeus_buf_push_le16(symtab_buf, desc) ||
            !zeus_buf_push_le64(symtab_buf, 0u)) {
            return false;
        }
        n_undef++;
    }
    if (!zeus_buf_align_zero(strtab_buf, 8u)) { return false; }
    *out_local = n_local;
    *out_extdef = n_extdef;
    *out_undef = n_undef;
    return true;
}

static bool macho_append_code_signature(ZeusBuf *out, const ZeusMachoLinkOptions *opts,
                                        const Layout *lay, const char *ident, size_t ident_sz,
                                        uint64_t sig_off, uint32_t sig_size, uint32_t n_code_slots,
                                        uint32_t cd_hash_off, uint32_t cd_len,
                                        uint32_t superblob_len) {
    bool has_ent = (opts->entitlements_xml != NULL && opts->entitlements_len > 0u);
    uint32_t blob_cnt = has_ent ? 2u : 1u;
    uint32_t cd_blob_off = 12u + blob_cnt * 8u;
    uint32_t n_special_slots = has_ent ? ML_CSSLOT_ENTITLEMENTS : 0u;
    /* Linker-signed flag is omitted when explicit entitlements are embedded so macOS codesign
     * validates the ad-hoc signature + entitlements blob cleanly. */
    uint32_t cs_flags = has_ent ? ML_CS_ADHOC : (ML_CS_ADHOC | ML_CS_LINKER_SIGNED);

    if (!push_be32(out, ML_CSMAGIC_EMBEDDED_SIG) ||
        !push_be32(out, superblob_len) ||
        !push_be32(out, blob_cnt) ||
        !push_be32(out, ML_CSSLOT_CODEDIRECTORY) ||
        !push_be32(out, cd_blob_off)) {
        return false;
    }
    if (has_ent) {
        if (!push_be32(out, ML_CSSLOT_ENTITLEMENTS) ||
            !push_be32(out, cd_blob_off + cd_len)) {
            return false;
        }
    }
    if (!push_be32(out, ML_CSMAGIC_CODEDIRECTORY) ||
        !push_be32(out, cd_len) ||
        !push_be32(out, 0x20400u) ||
        !push_be32(out, cs_flags) ||
        !push_be32(out, cd_hash_off) ||
        !push_be32(out, 88u) ||
        !push_be32(out, n_special_slots) ||
        !push_be32(out, n_code_slots) ||
        !push_be32(out, (uint32_t)sig_off) ||
        !zeus_buf_push_u8(out, 32u) ||
        !zeus_buf_push_u8(out, 2u) ||
        !zeus_buf_push_u8(out, 0u) ||
        !zeus_buf_push_u8(out, 12u) ||
        !push_be32(out, 0u) ||
        !push_be32(out, 0u) ||
        !push_be32(out, 0u) ||
        !push_be32(out, 0u) ||
        !push_be64(out, 0u) ||
        !push_be64(out, 0u) ||
        !push_be64(out, lay->text_filesize) ||
        !push_be64(out, opts->is_dylib ? 0u : ML_CS_EXECSEG_MAIN_BINARY) ||
        !zeus_buf_push_bytes(out, ident, ident_sz)) {
        return false;
    }

    ZeusBuf ent_blob;
    zeus_buf_init(&ent_blob);
    if (has_ent) {
        uint32_t ent_blob_len = (uint32_t)(8u + opts->entitlements_len);
        if (!push_be32(&ent_blob, ML_CSMAGIC_EMBEDDED_ENTITLEMENTS) ||
            !push_be32(&ent_blob, ent_blob_len) ||
            !zeus_buf_push_bytes(&ent_blob, opts->entitlements_xml, opts->entitlements_len)) {
            zeus_buf_free(&ent_blob);
            return false;
        }
        uint8_t ent_digest[32];
        sha256_compute(ent_blob.data, ent_blob.len, ent_digest);
        /* Special slots precede slot 0 in descending order: [-5 (entitlements), -4, -3, -2, -1] */
        if (!zeus_buf_push_bytes(out, ent_digest, 32u) ||
            !zeus_buf_push_zero(out, 4u * 32u)) {
            zeus_buf_free(&ent_blob);
            return false;
        }
    }

    if (!zeus_buf_reserve(out, (size_t)sig_off + sig_size)) {
        zeus_buf_free(&ent_blob);
        return false;
    }
    for (uint32_t s = 0u; s < n_code_slots; s++) {
        size_t start = (size_t)s * 4096u;
        size_t chunk = (size_t)sig_off - start;
        if (chunk > 4096u) { chunk = 4096u; }
        uint8_t digest[32];
        sha256_compute(out->data + start, chunk, digest);
        if (!zeus_buf_push_bytes(out, digest, 32u)) {
            zeus_buf_free(&ent_blob);
            return false;
        }
    }
    if (has_ent) {
        bool eok = zeus_buf_push_bytes(out, ent_blob.data, ent_blob.len);
        zeus_buf_free(&ent_blob);
        if (!eok) { return false; }
    }
    return zeus_buf_push_zero(out, ((size_t)sig_off + sig_size) - out->len);
}

static bool tbd_key_at(const uint8_t *buf, size_t len, size_t pos, const char *key, size_t klen) {
    if (pos + klen > len || memcmp(buf + pos, key, klen) != 0) { return false; }
    if (pos == 0u) { return true; }
    uint8_t prev = buf[pos - 1u];
    return (prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' ||
            prev == '-' || prev == '{' || prev == ',');
}

static size_t tbd_count_list_items(const uint8_t *buf, size_t len, size_t p, uint32_t *io_cnt) {
    while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == ':' ||
                       buf[p] == '\r' || buf[p] == '\n')) {
        p++;
    }
    if (p >= len || buf[p] != '[') { return p; }
    p++;
    while (p < len && buf[p] != ']') {
        while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r' ||
                           buf[p] == '\n' || buf[p] == ',')) {
            p++;
        }
        if (p >= len || buf[p] == ']') { break; }
        if (buf[p] == '\'' || buf[p] == '"') {
            uint8_t q = buf[p++];
            size_t s0 = p;
            while (p < len && buf[p] != q) { p++; }
            if (p > s0) { (*io_cnt)++; }
            if (p < len) { p++; }
        } else {
            size_t s0 = p;
            while (p < len && buf[p] != ',' && buf[p] != ']' &&
                   buf[p] != '\r' && buf[p] != '\n') {
                p++;
            }
            if (p > s0) { (*io_cnt)++; }
        }
    }
    return p;
}

/* Parse an Apple .tbd (multi-doc v4 YAML or v5 JSON) text stub safely (fuzz-hardened). */
bool zeus_macho_parse_tbd(const uint8_t *buf, size_t len, char *out_install_name,
                         size_t out_cap, uint32_t *out_sym_count) {
    if (out_install_name != NULL && out_cap > 0u) { out_install_name[0] = '\0'; }
    if (out_sym_count != NULL) { *out_sym_count = 0u; }
    if (buf == NULL || len < 12u) { return false; }

    /* Detect v4 ("--- !tapi-tbd") or v5 JSON ("tapi_tbd_version") within first 256 bytes */
    size_t hdr_lim = len < 256u ? len : 256u;
    bool is_v4 = false, is_v5 = false;
    for (size_t i = 0u; i + 12u <= hdr_lim; i++) {
        if (memcmp(buf + i, "!tapi-tbd", 9u) == 0) { is_v4 = true; break; }
        if (i + 16u <= hdr_lim && memcmp(buf + i, "tapi_tbd_version", 16u) == 0) {
            is_v5 = true;
            break;
        }
    }
    if (!is_v4 && !is_v5) { return false; }

    /* Extract primary install-name from doc 0 (v4) or install_name / install_names[].name (v5) */
    const char *key = is_v5 ? "\"install_name\"" : "install-name:";
    size_t klen = strlen(key);
    bool found_iname = false;
    for (size_t i = 0u; i + klen < len; i++) {
        if (memcmp(buf + i, key, klen) == 0) {
            size_t p = i + klen;
            while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == ':')) { p++; }
            uint8_t quote = 0u;
            if (p < len && (buf[p] == '\'' || buf[p] == '"')) { quote = buf[p++]; }
            size_t start = p;
            while (p < len) {
                uint8_t c = buf[p];
                if (quote != 0u) {
                    if (c == quote) { break; }
                } else if (c == '\r' || c == '\n' || c == ',' || c == '}') {
                    break;
                }
                p++;
            }
            size_t n = p - start;
            while (quote == 0u && n > 0u && (buf[start + n - 1u] == ' ' || buf[start + n - 1u] == '\t')) {
                n--;
            }
            if (out_install_name != NULL && out_cap > 1u && n > 0u) {
                if (n >= out_cap) { n = out_cap - 1u; }
                memcpy(out_install_name, buf + start, n);
                out_install_name[n] = '\0';
            }
            found_iname = (n > 0u);
            break;
        }
    }
    if (!found_iname && is_v5) {
        const char *k2 = "\"install_names\"";
        size_t k2len = 15u;
        for (size_t i = 0u; i + k2len < len; i++) {
            if (memcmp(buf + i, k2, k2len) != 0) { continue; }
            for (size_t j = i + k2len; j + 6u < len && buf[j] != ']'; j++) {
                if (memcmp(buf + j, "\"name\"", 6u) != 0) { continue; }
                size_t p = j + 6u;
                while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == ':' ||
                                   buf[p] == '\r' || buf[p] == '\n')) { p++; }
                if (p < len && buf[p] == '"') {
                    size_t start = ++p;
                    while (p < len && buf[p] != '"') { p++; }
                    size_t n = p - start;
                    if (out_install_name != NULL && out_cap > 1u && n > 0u) {
                        if (n >= out_cap) { n = out_cap - 1u; }
                        memcpy(out_install_name, buf + start, n);
                        out_install_name[n] = '\0';
                    }
                    found_iname = (n > 0u);
                    break;
                }
            }
            break;
        }
    }

    /* Count exported symbols across ALL documents (symbols, weak-symbols, objc-classes, objc-eh-types) */
    uint32_t sym_cnt = 0u;
    static const char *const k_v4_keys[5] = {
        "symbols:", "weak-symbols:", "weak-def-symbols:", "objc-classes:", "objc-eh-types:"
    };
    static const char *const k_v5_keys[5] = {
        "\"symbols\"", "\"weak_symbols\"", "\"weak_def_symbols\"", "\"objc_classes\"", "\"objc_eh_types\""
    };
    const char *const *skeys = is_v5 ? k_v5_keys : k_v4_keys;
    size_t sklens[5];
    for (size_t k = 0u; k < 5u; k++) { sklens[k] = strlen(skeys[k]); }

    for (size_t i = 0u; i + 8u < len; i++) {
        for (size_t k = 0u; k < 5u; k++) {
            if (tbd_key_at(buf, len, i, skeys[k], sklens[k])) {
                uint32_t before = sym_cnt;
                size_t next_p = tbd_count_list_items(buf, len, i + sklens[k], &sym_cnt);
                if (k == 3u && sym_cnt > before) {
                    /* Each objc-class contributes both OBJC_CLASS_$_ and OBJC_METACLASS_$_ */
                    sym_cnt += (sym_cnt - before);
                }
                i = next_p;
                break;
            }
        }
    }
    if (out_sym_count != NULL) { *out_sym_count = sym_cnt; }
    return (out_install_name == NULL || out_cap == 0u || out_install_name[0] != '\0');
}

/* Hash-table-assisted linear scan of an Apple .tbd (multi-doc v4 YAML / v5 JSON) stub to mark
 * exported symbols (regular, weak-symbols, objc-classes, objc-eh-types, and reexported-libraries)
 * present in imports[0..import_count-1]. Pure strict ISO C11. */
static uint32_t tbd_fnv1a(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static void tbd_mark_sym_raw(const char *sym, size_t slen,
                             const ImportEntry *imports, const uint32_t *htab,
                             uint32_t hmask, uint8_t *found) {
    if (slen == 0u) { return; }
    uint32_t h = tbd_fnv1a(sym, slen);
    uint32_t slot = h & hmask;
    while (htab[slot] != UINT32_MAX) {
        uint32_t idx = htab[slot];
        const char *nm = imports[idx].name;
        if (found[idx] == 0u && strlen(nm) == slen && memcmp(nm, sym, slen) == 0) {
            found[idx] = 1u;
        }
        slot = (slot + 1u) & hmask;
    }
}

static void tbd_mark_prefixed_sym(const char *pfx, const char *sym, size_t slen,
                                  const ImportEntry *imports, const uint32_t *htab,
                                  uint32_t hmask, uint8_t *found) {
    char tmp[320];
    size_t plen = strlen(pfx);
    if (slen == 0u || plen + slen >= sizeof(tmp)) { return; }
    memcpy(tmp, pfx, plen);
    memcpy(tmp + plen, sym, slen);
    tmp[plen + slen] = '\0';
    tbd_mark_sym_raw(tmp, plen + slen, imports, htab, hmask, found);
}

static bool tbd_resolve_reexport_path(const char *reexp_lib, const char *parent_tbd_path,
                                      const char *sysroot_dir, char *out_path, size_t out_cap) {
    if (reexp_lib == NULL || reexp_lib[0] == '\0') { return false; }
    /* Strip trailing .dylib if present to form .tbd stem */
    char stem[512];
    size_t rlen = strlen(reexp_lib);
    if (rlen >= sizeof(stem)) { return false; }
    memcpy(stem, reexp_lib, rlen + 1u);
    if (rlen > 6u && strcmp(stem + rlen - 6u, ".dylib") == 0) {
        stem[rlen - 6u] = '\0';
    }
    const char *base = stem;
    for (const char *p = stem; *p != '\0'; p++) {
        if (*p == '/') { base = p + 1; }
    }
    /* 1. Sibling .tbd in parent_tbd_path directory */
    if (parent_tbd_path != NULL && parent_tbd_path[0] != '\0') {
        const char *sl = strrchr(parent_tbd_path, '/');
        if (sl != NULL) {
            size_t dlen = (size_t)(sl - parent_tbd_path);
            int n = snprintf(out_path, out_cap, "%.*s/%s.tbd", (int)dlen, parent_tbd_path, base);
            if (n > 0 && (size_t)n < out_cap) {
                FILE *f = fopen(out_path, "rb");
                if (f != NULL) { fclose(f); return true; }
            }
        }
    }
    /* 2. sysroot_dir/darwin/lib/<base>.tbd */
    if (sysroot_dir != NULL && sysroot_dir[0] != '\0') {
        int n = snprintf(out_path, out_cap, "%s/darwin/lib/%s.tbd", sysroot_dir, base);
        if (n > 0 && (size_t)n < out_cap) {
            FILE *f = fopen(out_path, "rb");
            if (f != NULL) { fclose(f); return true; }
        }
    }
    /* 3. SDKROOT / macOS CommandLineTools SDK */
    const char *sdk = getenv("SDKROOT");
    static const char *const k_sdks[3] = {
        NULL,
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
        "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
    };
    for (size_t si = 0u; si < 3u; si++) {
        const char *root = (si == 0u) ? sdk : k_sdks[si];
        if (root == NULL || root[0] == '\0') { continue; }
        int n = snprintf(out_path, out_cap, "%s%s.tbd", root, stem);
        if (n > 0 && (size_t)n < out_cap) {
            FILE *f = fopen(out_path, "rb");
            if (f != NULL) { fclose(f); return true; }
        }
    }
    return false;
}

static bool tbd_scan_mark_exports_ex(const uint8_t *buf, size_t len, bool is_x86_64,
                                     const char *tbd_path, const char *sysroot_dir,
                                     const ImportEntry *imports, uint32_t import_count,
                                     const uint32_t *htab, uint32_t hmask, uint8_t *found,
                                     uint32_t depth) {
    if (buf == NULL || len < 12u || import_count == 0u || depth > 4u) { return false; }
    size_t hdr_lim = len < 256u ? len : 256u;
    bool is_v4 = false, is_v5 = false;
    for (size_t i = 0u; i + 12u <= hdr_lim; i++) {
        if (memcmp(buf + i, "!tapi-tbd", 9u) == 0) { is_v4 = true; break; }
        if (i + 16u <= hdr_lim && memcmp(buf + i, "tapi_tbd_version", 16u) == 0) {
            is_v5 = true;
            break;
        }
    }
    if (!is_v4 && !is_v5) { return false; }

    const char *arch_tok = is_x86_64 ? "x86_64" : "arm64";
    size_t arch_len = strlen(arch_tok);
    const char *tkey = is_v5 ? "\"targets\"" : "targets:";
    size_t tklen = strlen(tkey);
    const char *ikey = is_v5 ? "\"install_name\"" : "install-name:";
    size_t iklen = strlen(ikey);
    const char *reexp_sec_key = is_v5 ? "\"reexported_libraries\"" : "reexported-libraries:";
    size_t reexp_sec_len = strlen(reexp_sec_key);
    const char *reexp_list_key = is_v5 ? "\"names\"" : "libraries:";
    size_t reexp_list_len = strlen(reexp_list_key);

    static const char *const k_v4_skeys[5] = {
        "symbols:", "weak-symbols:", "weak-def-symbols:", "objc-classes:", "objc-eh-types:"
    };
    static const char *const k_v5_skeys[5] = {
        "\"symbols\"", "\"weak_symbols\"", "\"weak_def_symbols\"", "\"objc_classes\"", "\"objc_eh_types\""
    };
    const char *const *skeys = is_v5 ? k_v5_skeys : k_v4_skeys;
    size_t sklens[5];
    for (size_t k = 0u; k < 5u; k++) { sklens[k] = strlen(skeys[k]); }

    /* Track install-names defined by embedded docs in this file and reexported-libraries */
    char *doc_inames[64];
    uint32_t doc_iname_cnt = 0u;
    char *reexp_libs[64];
    uint32_t reexp_cnt = 0u;

    bool cur_target_ok = true;
    bool in_reexp_section = false;
    for (size_t i = 0u; i + 4u < len; i++) {
        /* Multi-document YAML separator resets per-doc state */
        if (is_v4 && i + 13u <= len && memcmp(buf + i, "--- !tapi-tbd", 13u) == 0 &&
            (i == 0u || buf[i - 1u] == '\n')) {
            cur_target_ok = true;
            in_reexp_section = false;
            i += 12u;
            continue;
        }
        if (is_v4 && tbd_key_at(buf, len, i, "exports:", 8u)) {
            in_reexp_section = false;
            i += 7u;
            continue;
        }
        if (tbd_key_at(buf, len, i, reexp_sec_key, reexp_sec_len)) {
            in_reexp_section = true;
            i += reexp_sec_len - 1u;
            continue;
        }
        if (tbd_key_at(buf, len, i, ikey, iklen) && doc_iname_cnt < 64u) {
            size_t p = i + iklen;
            while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == ':')) { p++; }
            uint8_t q = 0u;
            if (p < len && (buf[p] == '\'' || buf[p] == '"')) { q = buf[p++]; }
            size_t s0 = p;
            while (p < len && (q != 0u ? (buf[p] != q) : (buf[p] != '\r' && buf[p] != '\n' && buf[p] != ',' && buf[p] != '}'))) {
                p++;
            }
            size_t sl = p - s0;
            while (q == 0u && sl > 0u && (buf[s0 + sl - 1u] == ' ' || buf[s0 + sl - 1u] == '\t')) { sl--; }
            if (sl > 0u) {
                char *cp = (char *)malloc(sl + 1u);
                if (cp != NULL) {
                    memcpy(cp, buf + s0, sl);
                    cp[sl] = '\0';
                    doc_inames[doc_iname_cnt++] = cp;
                }
            }
            i = p;
            continue;
        }
        if (tbd_key_at(buf, len, i, tkey, tklen)) {
            size_t p = i + tklen;
            while (p < len && buf[p] != '[' && buf[p] != '\n') { p++; }
            if (p < len && buf[p] == '[') {
                p++;
                bool matched = false;
                while (p < len && buf[p] != ']') {
                    if (p + arch_len <= len && memcmp(buf + p, arch_tok, arch_len) == 0) {
                        matched = true;
                    }
                    p++;
                }
                cur_target_ok = matched;
                i = p;
                continue;
            }
        }
        if (in_reexp_section && tbd_key_at(buf, len, i, reexp_list_key, reexp_list_len)) {
            size_t p = i + reexp_list_len;
            while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == ':' ||
                               buf[p] == '\r' || buf[p] == '\n')) {
                p++;
            }
            if (p < len && buf[p] == '[') {
                p++;
                while (p < len && buf[p] != ']') {
                    while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r' ||
                                       buf[p] == '\n' || buf[p] == ',')) {
                        p++;
                    }
                    if (p >= len || buf[p] == ']') { break; }
                    size_t s0 = p, s1 = p;
                    if (buf[p] == '\'' || buf[p] == '"') {
                        uint8_t q = buf[p++];
                        s0 = p;
                        while (p < len && buf[p] != q) { p++; }
                        s1 = p;
                        if (p < len) { p++; }
                    } else {
                        s0 = p;
                        while (p < len && buf[p] != ',' && buf[p] != ']' &&
                               buf[p] != '\r' && buf[p] != '\n' && buf[p] != ' ' && buf[p] != '\t') {
                            p++;
                        }
                        s1 = p;
                    }
                    if (cur_target_ok && s1 > s0 && reexp_cnt < 64u) {
                        size_t sl = s1 - s0;
                        char *cp = (char *)malloc(sl + 1u);
                        if (cp != NULL) {
                            memcpy(cp, buf + s0, sl);
                            cp[sl] = '\0';
                            reexp_libs[reexp_cnt++] = cp;
                        }
                    }
                }
                i = p;
                continue;
            }
        }
        int matched_kind = -1;
        size_t matched_len = 0u;
        for (int k = 0; k < 5; k++) {
            if (tbd_key_at(buf, len, i, skeys[k], sklens[k])) {
                matched_kind = k;
                matched_len = sklens[k];
                break;
            }
        }
        if (matched_kind >= 0) {
            size_t p = i + matched_len;
            while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == ':' ||
                               buf[p] == '\r' || buf[p] == '\n')) {
                p++;
            }
            if (p >= len || buf[p] != '[') { continue; }
            p++;
            while (p < len && buf[p] != ']') {
                while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r' ||
                                   buf[p] == '\n' || buf[p] == ',')) {
                    p++;
                }
                if (p >= len || buf[p] == ']') { break; }
                size_t s0 = p, s1 = p;
                if (buf[p] == '\'' || buf[p] == '"') {
                    uint8_t q = buf[p++];
                    s0 = p;
                    while (p < len && buf[p] != q) { p++; }
                    s1 = p;
                    if (p < len) { p++; }
                } else {
                    s0 = p;
                    while (p < len && buf[p] != ',' && buf[p] != ']' &&
                           buf[p] != '\r' && buf[p] != '\n' && buf[p] != ' ' && buf[p] != '\t') {
                        p++;
                    }
                    s1 = p;
                }
                if (cur_target_ok && s1 > s0) {
                    const char *sym = (const char *)(buf + s0);
                    size_t slen = s1 - s0;
                    if (matched_kind <= 2) {
                        tbd_mark_sym_raw(sym, slen, imports, htab, hmask, found);
                    } else if (matched_kind == 3) {
                        /* objc-classes: exports _OBJC_CLASS_$_<Name> & _OBJC_METACLASS_$_<Name> */
                        tbd_mark_prefixed_sym("_OBJC_CLASS_$_", sym, slen, imports, htab, hmask, found);
                        tbd_mark_prefixed_sym("_OBJC_METACLASS_$_", sym, slen, imports, htab, hmask, found);
                    } else {
                        /* objc-eh-types: exports _OBJC_EHTYPE_$_<Name> */
                        tbd_mark_prefixed_sym("_OBJC_EHTYPE_$_", sym, slen, imports, htab, hmask, found);
                    }
                }
            }
            i = p;
        }
    }

    /* Follow any external reexported-libraries not already embedded as a doc in this file */
    if (depth < 4u && reexp_cnt > 0u) {
        for (uint32_t r = 0u; r < reexp_cnt; r++) {
            bool embedded = false;
            for (uint32_t d = 0u; d < doc_iname_cnt; d++) {
                if (strcmp(doc_inames[d], reexp_libs[r]) == 0) {
                    embedded = true;
                    break;
                }
            }
            if (embedded) { continue; }
            char ext_path[1024];
            if (tbd_resolve_reexport_path(reexp_libs[r], tbd_path, sysroot_dir,
                                          ext_path, sizeof(ext_path))) {
                size_t elen = 0u;
                uint8_t *eb = read_file_bytes(ext_path, &elen);
                if (eb != NULL) {
                    (void)tbd_scan_mark_exports_ex(eb, elen, is_x86_64, ext_path, sysroot_dir,
                                                   imports, import_count, htab, hmask, found,
                                                   depth + 1u);
                    free(eb);
                }
            }
        }
    }

    for (uint32_t d = 0u; d < doc_iname_cnt; d++) { free(doc_inames[d]); }
    for (uint32_t r = 0u; r < reexp_cnt; r++) { free(reexp_libs[r]); }
    return true;
}

static bool macho_validate_tbd_imports(const Linker *lk, const ZeusMachoLinkOptions *opts,
                                       char *const *tbd_paths, size_t tbd_count,
                                       ZeusDiagList *diags) {
    if (lk->import_count == 0u) { return true; }

    /* Locate libSystem.B.tbd from zeus-sysroot, SDKROOT, or standard macOS SDK paths */
    uint8_t *sys_tbd = NULL;
    size_t sys_len = 0u;
    if (opts->sysroot_dir != NULL && opts->sysroot_dir[0] != '\0') {
        char pbuf[1024];
        int n = snprintf(pbuf, sizeof(pbuf), "%s/darwin/lib/libSystem.B.tbd", opts->sysroot_dir);
        if (n > 0 && (size_t)n < sizeof(pbuf)) {
            sys_tbd = read_file_bytes(pbuf, &sys_len);
        }
    }
    const char *sdk = getenv("SDKROOT");
    if (sys_tbd == NULL && sdk != NULL && sdk[0] != '\0') {
        char pbuf[1024];
        int n = snprintf(pbuf, sizeof(pbuf), "%s/usr/lib/libSystem.B.tbd", sdk);
        if (n > 0 && (size_t)n < sizeof(pbuf)) {
            sys_tbd = read_file_bytes(pbuf, &sys_len);
        }
    }
    if (sys_tbd == NULL) {
        static const char *const k_sys_tbds[] = {
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib/libSystem.B.tbd",
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/lib/libSystem.B.tbd"
        };
        for (size_t i = 0u; i < 2u && sys_tbd == NULL; i++) {
            sys_tbd = read_file_bytes(k_sys_tbds[i], &sys_len);
        }
    }
    if (sys_tbd == NULL) {
        return true; /* Cross-compiling without macOS SDK: skip stub verification */
    }

    uint32_t hcap = 16u;
    while (hcap < lk->import_count * 2u) { hcap <<= 1; }
    uint32_t hmask = hcap - 1u;
    uint32_t *htab = (uint32_t *)malloc((size_t)hcap * sizeof(uint32_t));
    uint8_t *found = (uint8_t *)calloc(lk->import_count, 1u);
    if (htab == NULL || found == NULL) {
        free(sys_tbd);
        free(htab);
        free(found);
        return true;
    }
    for (uint32_t i = 0u; i < hcap; i++) { htab[i] = UINT32_MAX; }
    for (uint32_t i = 0u; i < lk->import_count; i++) {
        const char *nm = lk->imports[i].name;
        if (nm == NULL ||
            strcmp(nm, "_dyld_stub_binder") == 0 ||
            strcmp(nm, "___dso_handle") == 0 ||
            strcmp(nm, "__mh_execute_header") == 0 ||
            strcmp(nm, "__mh_dylib_header") == 0) {
            found[i] = 1u;
            continue;
        }
        uint32_t gi = gsym_find(lk, nm);
        if (gi != UINT32_MAX && lk->gsyms[gi].is_weak) {
            found[i] = 1u;
            continue;
        }
        uint32_t slot = tbd_fnv1a(nm, strlen(nm)) & hmask;
        while (htab[slot] != UINT32_MAX) { slot = (slot + 1u) & hmask; }
        htab[slot] = i;
    }

    (void)tbd_scan_mark_exports_ex(sys_tbd, sys_len, opts->is_x86_64,
                                   NULL, opts->sysroot_dir,
                                   lk->imports, lk->import_count, htab, hmask, found, 0u);
    free(sys_tbd);

    for (size_t ti = 0u; ti < tbd_count; ti++) {
        size_t flen = 0u;
        uint8_t *fb = read_file_bytes(tbd_paths[ti], &flen);
        if (fb != NULL) {
            (void)tbd_scan_mark_exports_ex(fb, flen, opts->is_x86_64,
                                           tbd_paths[ti], opts->sysroot_dir,
                                           lk->imports, lk->import_count, htab, hmask, found, 0u);
            free(fb);
        }
    }

    bool ok = true;
    for (uint32_t i = 0u; i < lk->import_count; i++) {
        if (found[i] == 0u) {
            link_err_sym(diags, "macho_link: undefined symbol", lk->imports[i].name);
            ok = false;
        }
    }
    free(htab);
    free(found);
    return ok;
}

/* Scan an on-disk 64-bit MH_DYLIB's LC_SYMTAB external defined symbols and mark matches */
static bool macho_dylib_scan_exports(const uint8_t *buf, size_t len, bool is_x86_64,
                                     const ImportEntry *imports, uint32_t import_count,
                                     const uint32_t *htab, uint32_t hmask, uint8_t *found) {
    if (buf == NULL || len < 32u || import_count == 0u) { return false; }
    uint32_t want_cpu = is_x86_64 ? ML_CPU_TYPE_X86_64 : ML_CPU_TYPE_ARM64;
    if (rd_le32(buf) != ML_MH_MAGIC_64 || rd_le32(buf + 4u) != want_cpu ||
        rd_le32(buf + 12u) != ML_MH_DYLIB) {
        return false;
    }
    uint32_t ncmds = rd_le32(buf + 16u);
    uint32_t sizeofcmds = rd_le32(buf + 20u);
    if (32u + (size_t)sizeofcmds > len) { return false; }
    size_t pos = 32u;
    uint32_t symoff = 0u, nsyms = 0u, stroff = 0u, strsize = 0u;
    for (uint32_t i = 0u; i < ncmds && pos + 8u <= 32u + (size_t)sizeofcmds; i++) {
        uint32_t cmd = rd_le32(buf + pos);
        uint32_t cmdsz = rd_le32(buf + pos + 4u);
        if (cmdsz < 8u || pos + (size_t)cmdsz > 32u + (size_t)sizeofcmds) { break; }
        if (cmd == ML_LC_SYMTAB && cmdsz >= 24u) {
            symoff = rd_le32(buf + pos + 8u);
            nsyms = rd_le32(buf + pos + 12u);
            stroff = rd_le32(buf + pos + 16u);
            strsize = rd_le32(buf + pos + 20u);
            break;
        }
        pos += cmdsz;
    }
    if (nsyms == 0u || (size_t)symoff + (size_t)nsyms * 16u > len ||
        (size_t)stroff + (size_t)strsize > len) {
        return false;
    }
    for (uint32_t i = 0u; i < nsyms; i++) {
        size_t noff = (size_t)symoff + (size_t)i * 16u;
        uint32_t n_strx = rd_le32(buf + noff);
        uint8_t n_type = buf[noff + 4u];
        if ((n_type & ML_N_STAB) != 0u) { continue; }
        if ((n_type & ML_N_EXT) == 0u || (n_type & ML_N_TYPE) != ML_N_SECT) { continue; }
        if (n_strx >= strsize) { continue; }
        const char *sym = (const char *)(buf + stroff + n_strx);
        size_t max_len = (size_t)(strsize - n_strx);
        const void *nul = memchr(sym, '\0', max_len);
        size_t slen = (nul != NULL) ? (size_t)((const char *)nul - sym) : max_len;
        if (slen == 0u) { continue; }
        uint32_t slot = tbd_fnv1a(sym, slen) & hmask;
        while (htab[slot] != UINT32_MAX) {
            uint32_t idx = htab[slot];
            if (found[idx] == 0u && strlen(imports[idx].name) == slen &&
                memcmp(imports[idx].name, sym, slen) == 0) {
                found[idx] = 1u;
            }
            slot = (slot + 1u) & hmask;
        }
    }
    return true;
}

/* Resolve two-level library ordinals for imports against explicit extra dylibs/.tbds & libSystem */
static void macho_assign_twolevel_ordinals(Linker *lk, const ZeusMachoLinkOptions *opts,
                                           char *const *dylib_paths, size_t dylib_count) {
    if (lk->import_count == 0u || dylib_count == 0u) { return; }
    uint32_t hcap = 16u;
    while (hcap < lk->import_count * 2u) { hcap <<= 1; }
    uint32_t hmask = hcap - 1u;
    uint32_t *htab = (uint32_t *)malloc((size_t)hcap * sizeof(uint32_t));
    uint8_t *matched = (uint8_t *)calloc(lk->import_count, 1u);
    uint8_t *assigned = (uint8_t *)calloc(lk->import_count, 1u);
    if (htab == NULL || matched == NULL || assigned == NULL) {
        free(htab); free(matched); free(assigned);
        return;
    }
    for (uint32_t i = 0u; i < hcap; i++) { htab[i] = UINT32_MAX; }
    for (uint32_t i = 0u; i < lk->import_count; i++) {
        if (lk->imports[i].name == NULL) { continue; }
        uint32_t slot = tbd_fnv1a(lk->imports[i].name, strlen(lk->imports[i].name)) & hmask;
        while (htab[slot] != UINT32_MAX) { slot = (slot + 1u) & hmask; }
        htab[slot] = i;
    }

    /* Check explicit extra dylibs first (ordinals 2, 3, ...) so e.g. OpenSSL beats LibreSSL */
    for (size_t d = 0u; d < dylib_count && d < 120u; d++) {
        if (dylib_paths[d] == NULL || dylib_paths[d][0] == '\0') { continue; }
        size_t flen = 0u;
        uint8_t *fb = read_file_bytes(dylib_paths[d], &flen);
        if (fb == NULL) { continue; }
        memset(matched, 0, lk->import_count);
        bool ok_scan = tbd_scan_mark_exports_ex(fb, flen, opts->is_x86_64,
                                                dylib_paths[d], opts->sysroot_dir,
                                                lk->imports, lk->import_count, htab, hmask,
                                                matched, 0u);
        if (!ok_scan) {
            ok_scan = macho_dylib_scan_exports(fb, flen, opts->is_x86_64,
                                               lk->imports, lk->import_count, htab, hmask, matched);
        }
        free(fb);
        if (ok_scan) {
            int8_t ord = (int8_t)(d + 2u);
            for (uint32_t i = 0u; i < lk->import_count; i++) {
                if (matched[i] != 0u && assigned[i] == 0u) {
                    lk->imports[i].lib_ordinal = ord;
                    assigned[i] = 1u;
                }
            }
        }
    }

    /* Then bind libSystem.B.tbd symbols to ordinal 1 */
    uint8_t *sys_tbd = NULL;
    size_t sys_len = 0u;
    if (opts->sysroot_dir != NULL && opts->sysroot_dir[0] != '\0') {
        char pbuf[1024];
        int n = snprintf(pbuf, sizeof(pbuf), "%s/darwin/lib/libSystem.B.tbd", opts->sysroot_dir);
        if (n > 0 && (size_t)n < sizeof(pbuf)) { sys_tbd = read_file_bytes(pbuf, &sys_len); }
    }
    const char *sdk = getenv("SDKROOT");
    if (sys_tbd == NULL && sdk != NULL && sdk[0] != '\0') {
        char pbuf[1024];
        int n = snprintf(pbuf, sizeof(pbuf), "%s/usr/lib/libSystem.B.tbd", sdk);
        if (n > 0 && (size_t)n < sizeof(pbuf)) { sys_tbd = read_file_bytes(pbuf, &sys_len); }
    }
    if (sys_tbd == NULL) {
        static const char *const k_sys_tbds[] = {
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib/libSystem.B.tbd",
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/lib/libSystem.B.tbd"
        };
        for (size_t i = 0u; i < 2u && sys_tbd == NULL; i++) {
            sys_tbd = read_file_bytes(k_sys_tbds[i], &sys_len);
        }
    }
    if (sys_tbd != NULL) {
        memset(matched, 0, lk->import_count);
        if (tbd_scan_mark_exports_ex(sys_tbd, sys_len, opts->is_x86_64,
                                     NULL, opts->sysroot_dir,
                                     lk->imports, lk->import_count, htab, hmask, matched, 0u)) {
            for (uint32_t i = 0u; i < lk->import_count; i++) {
                if (matched[i] != 0u && assigned[i] == 0u) {
                    lk->imports[i].lib_ordinal = (int8_t)1;
                    assigned[i] = 1u;
                }
            }
        }
        free(sys_tbd);
    }

    free(htab);
    free(matched);
    free(assigned);
}

/* Read LC_ID_DYLIB install name from an on-disk MH_DYLIB binary */
static bool macho_extract_dylib_install_name(const uint8_t *buf, size_t len,
                                             char *out_buf, size_t out_cap) {
    if (buf == NULL || len < 32u || rd_le32(buf) != ML_MH_MAGIC_64 ||
        rd_le32(buf + 12u) != ML_MH_DYLIB) {
        return false;
    }
    uint32_t ncmds = rd_le32(buf + 16u);
    uint32_t sizeofcmds = rd_le32(buf + 20u);
    if (32u + (size_t)sizeofcmds > len) { return false; }
    size_t pos = 32u;
    for (uint32_t i = 0u; i < ncmds && pos + 8u <= 32u + (size_t)sizeofcmds; i++) {
        uint32_t cmd = rd_le32(buf + pos);
        uint32_t cmdsz = rd_le32(buf + pos + 4u);
        if (cmdsz < 8u || pos + (size_t)cmdsz > 32u + (size_t)sizeofcmds) { break; }
        if (cmd == ML_LC_ID_DYLIB && cmdsz >= 24u) {
            uint32_t str_off = rd_le32(buf + pos + 8u);
            if (str_off < cmdsz) {
                const uint8_t *s = buf + pos + str_off;
                size_t max_n = (size_t)(cmdsz - str_off);
                const void *nul = memchr(s, '\0', max_n);
                size_t slen = (nul != NULL) ? (size_t)((const uint8_t *)nul - s) : max_n;
                if (slen > 0u && out_cap > 1u) {
                    if (slen >= out_cap) { slen = out_cap - 1u; }
                    memcpy(out_buf, s, slen);
                    out_buf[slen] = '\0';
                    return true;
                }
            }
        }
        pos += cmdsz;
    }
    return false;
}

static bool add_unique_dylib_pair(char ***list, char ***paths, size_t *cnt, size_t *cap,
                                  const char *name, const char *disk_path) {
    if (name == NULL || name[0] == '\0' || strcmp(name, "/usr/lib/libSystem.B.dylib") == 0) {
        return true;
    }
    for (size_t i = 0u; i < *cnt; i++) {
        if (strcmp((*list)[i], name) == 0) { return true; }
    }
    if (*cnt >= *cap) {
        size_t nc = *cap != 0u ? *cap * 2u : 8u;
        char **nl = (char **)zeus_realloc_array(*list, nc, sizeof(char *));
        if (nl == NULL) { return false; }
        *list = nl;
        if (paths != NULL) {
            char **np = (char **)zeus_realloc_array(*paths, nc, sizeof(char *));
            if (np == NULL) { return false; }
            *paths = np;
        }
        *cap = nc;
    }
    char *cp = dup_cstr(name);
    if (cp == NULL) { return false; }
    char *dp = (paths != NULL) ? dup_cstr(disk_path != NULL ? disk_path : "") : NULL;
    if (paths != NULL && dp == NULL) { free(cp); return false; }
    (*list)[*cnt] = cp;
    if (paths != NULL) { (*paths)[*cnt] = dp; }
    (*cnt)++;
    return true;
}

static bool add_unique_dylib(char ***list, size_t *cnt, size_t *cap, const char *name) {
    return add_unique_dylib_pair(list, NULL, cnt, cap, name, NULL);
}

bool zeus_link_macho(const ZeusMachoLinkOptions *opts, ZeusDiagList *diags) {
    ZEUS_ASSERT(opts != NULL && opts->out_path != NULL && diags != NULL);

    ZeusLtoResult lto_res;
    memset(&lto_res, 0, sizeof(lto_res));
    ZeusMachoLinkOptions eff_opts = *opts;
    const ZeusTarget *lto_tgt = zeus_target_get(opts->is_x86_64 ? ZEUS_TARGET_X86_64_DARWIN
                                                              : ZEUS_TARGET_ARM64_DARWIN);
    if (!zeus_lto_process_inputs(lto_tgt, opts->is_dylib, ZEUS_OPT_O2,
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

    Linker lk;
    linker_init(&lk, diags);
    lk.is_x86_64 = opts->is_x86_64;
    const uint64_t page_size = opts->is_x86_64 ? ML_PAGE_SIZE_X86_64 : ML_PAGE_SIZE_ARM64;
    const uint64_t stub_entry_size = opts->is_x86_64 ? 6u : 12u;

    bool ok = false;
    char **resolved_dylibs = NULL;
    char **resolved_dylib_paths = NULL;
    size_t resolved_dylib_count = 0u;
    size_t resolved_dylib_cap = 0u;
    char **tbd_paths = NULL;
    size_t tbd_path_count = 0u;
    size_t tbd_path_cap = 0u;
    bool has_opaque_dylib = false;
    ZeusBuf out;
    zeus_buf_init(&out);
    ZeusBuf stubs_buf;
    zeus_buf_init(&stubs_buf);
    ZeusBuf got_buf;
    zeus_buf_init(&got_buf);
    ZeusBuf fixups_blob;
    zeus_buf_init(&fixups_blob);
    ZeusBuf exports_blob;
    zeus_buf_init(&exports_blob);
    ZeusBuf symtab_buf;
    zeus_buf_init(&symtab_buf);
    ZeusBuf strtab_buf;
    zeus_buf_init(&strtab_buf);
    ZeusBuf eh_buf, dbg_line_buf, dbg_info_buf, dbg_abbrev_buf;
    zeus_buf_init(&eh_buf);
    zeus_buf_init(&dbg_line_buf);
    zeus_buf_init(&dbg_info_buf);
    zeus_buf_init(&dbg_abbrev_buf);

    /* 0. Resolve extra_dylibs (parsing .tbd v4/v5 stubs or reading MH_DYLIB install-names) */
    for (size_t i = 0u; i < opts->extra_dylib_count; i++) {
        const char *dp = opts->extra_dylibs[i];
        if (dp == NULL || dp[0] == '\0') { continue; }
        size_t flen = 0u;
        uint8_t *fbytes = read_file_bytes(dp, &flen);
        if (fbytes != NULL) {
            char iname[512];
            iname[0] = '\0';
            if (zeus_macho_parse_tbd(fbytes, flen, iname, sizeof(iname), NULL) && iname[0] != '\0') {
                free(fbytes);
                if (!add_unique_dylib(&tbd_paths, &tbd_path_count, &tbd_path_cap, dp)) { goto cleanup; }
                if (!add_unique_dylib_pair(&resolved_dylibs, &resolved_dylib_paths,
                                           &resolved_dylib_count, &resolved_dylib_cap, iname, dp)) {
                    goto cleanup;
                }
                continue;
            }
            if (macho_extract_dylib_install_name(fbytes, flen, iname, sizeof(iname)) && iname[0] != '\0') {
                free(fbytes);
                has_opaque_dylib = true;
                if (!add_unique_dylib_pair(&resolved_dylibs, &resolved_dylib_paths,
                                           &resolved_dylib_count, &resolved_dylib_cap, iname, dp)) {
                    goto cleanup;
                }
                continue;
            }
            free(fbytes);
        }
        has_opaque_dylib = true;
        if (!add_unique_dylib_pair(&resolved_dylibs, &resolved_dylib_paths,
                                   &resolved_dylib_count, &resolved_dylib_cap, dp, dp)) {
            goto cleanup;
        }
    }

    /* 1. Ingest all in-memory objects and on-disk .o / .a / .dylib / .tbd files */
    for (size_t i = 0u; i < opts->in_mem_obj_count; i++) {
        if (!ingest_in_mem_obj(&lk, opts->in_mem_objs[i])) { goto cleanup; }
    }
    bool do_obj_gc = opts->gc_sections && !opts->is_dylib && (opts->input_path_count > 1u);
    for (size_t i = 0u; i < opts->input_path_count; i++) {
        size_t flen = 0u;
        uint8_t *fbytes = read_file_bytes(opts->input_paths[i], &flen);
        if (fbytes == NULL) {
            link_err_sym(diags, "macho_link: failed to read input file", opts->input_paths[i]);
            goto cleanup;
        }
        bool res = false;
        char iname[512];
        iname[0] = '\0';
        if (flen >= 8u && (memcmp(fbytes, "!<arch>\n", 8u) == 0 ||
                           memcmp(fbytes, "!<thin>\n", 8u) == 0)) {
            res = enqueue_archive(&lk, fbytes, flen, opts->input_paths[i],
                                  memcmp(fbytes, "!<thin>\n", 8u) == 0);
        } else if (zeus_macho_parse_tbd(fbytes, flen, iname, sizeof(iname), NULL) && iname[0] != '\0') {
            res = add_unique_dylib(&tbd_paths, &tbd_path_count, &tbd_path_cap, opts->input_paths[i]) &&
                  add_unique_dylib_pair(&resolved_dylibs, &resolved_dylib_paths,
                                        &resolved_dylib_count, &resolved_dylib_cap, iname, opts->input_paths[i]);
        } else if (macho_extract_dylib_install_name(fbytes, flen, iname, sizeof(iname))) {
            has_opaque_dylib = true;
            res = add_unique_dylib_pair(&resolved_dylibs, &resolved_dylib_paths,
                                        &resolved_dylib_count, &resolved_dylib_cap,
                                        iname[0] != '\0' ? iname : opts->input_paths[i],
                                        opts->input_paths[i]);
        } else if (do_obj_gc &&
                   !macho_buf_defines_sym(fbytes, flen, "_main") &&
                   !macho_buf_has_init_term(fbytes, flen)) {
            res = enqueue_single_obj(&lk, fbytes, flen);
        } else {
            res = ingest_macho_bytes(&lk, fbytes, flen, opts->input_paths[i]);
        }
        free(fbytes);
        if (!res) { goto cleanup; }
    }

    if (lk.ar_member_count > 0u) {
        if (!opts->is_dylib) {
            uint32_t mgi = gsym_find(&lk, "_main");
            if (mgi == UINT32_MAX) { mgi = gsym_intern(&lk, "_main"); }
            if (mgi != UINT32_MAX) { lk.gsyms[mgi].is_referenced = true; }
        }
        if (!resolve_archives(&lk)) { goto cleanup; }
    }

    /* Finalize tentative/common symbols into BSS */
    for (uint32_t i = 0u; i < lk.gsym_count; i++) {
        GlobalSym *gs = &lk.gsyms[i];
        if (!gs->is_defined && gs->is_common) {
            lk.bss_size = align_up64(lk.bss_size, gs->common_align > 0u ? gs->common_align : 16u);
            gs->is_defined = true;
            gs->sec = LSEC_BSS;
            gs->off = lk.bss_size;
            lk.bss_size += gs->common_size;
        }
    }

    /* Locate _main entry point (executables only) */
    uint32_t main_gsym = UINT32_MAX;
    if (!opts->is_dylib) {
        main_gsym = gsym_find(&lk, "_main");
        if (main_gsym == UINT32_MAX || !lk.gsyms[main_gsym].is_defined ||
            lk.gsyms[main_gsym].sec != LSEC_TEXT) {
            link_err(diags, "macho_link: undefined entry point '_main'");
            goto cleanup;
        }
    }

    /* 2. Scan relocations to allocate __stubs, __got, and dyld imports */
    int8_t imp_ordinal = (opts->is_dylib || resolved_dylib_count > 0u) ? (int8_t)-2 : (int8_t)1;
    if (!macho_scan_relocs_for_stubs_got(&lk, opts, imp_ordinal, diags)) { goto cleanup; }
    if (resolved_dylib_count > 0u) {
        macho_assign_twolevel_ordinals(&lk, opts, resolved_dylib_paths, resolved_dylib_count);
    }
    if (!opts->is_dylib && !has_opaque_dylib) {
        if (!macho_validate_tbd_imports(&lk, opts, tbd_paths, tbd_path_count, diags)) {
            goto cleanup;
        }
    }

    /* 3. Compute exact load command sizes and page-aligned segment layout */
    const ZeusObjImage *dbg_obj = (opts->in_mem_obj_count == 1u)
                                     ? opts->in_mem_objs[0] : NULL;
    if (dbg_obj != NULL && dbg_obj->func_count > 0u) {
        if (!zeus_dwarf_build_eh_frame(dbg_obj, 0u, 0u, false, &eh_buf, NULL)) { goto cleanup; }
    }
    if (dbg_obj != NULL && dbg_obj->emit_debug_info && dbg_obj->text.len > 0u) {
        if (!zeus_dwarf_build_line(dbg_obj, 0u, false, &dbg_line_buf, NULL) ||
            !zeus_dwarf_build_info(dbg_obj, 0u, false, &dbg_info_buf, &dbg_abbrev_buf, NULL)) {
            goto cleanup;
        }
    }
    bool has_eh = (eh_buf.len > 0u);
    uint32_t dwarf_nsects = (dbg_line_buf.len > 0u ? 1u : 0u) +
                            (dbg_info_buf.len > 0u ? 1u : 0u) +
                            (dbg_abbrev_buf.len > 0u ? 1u : 0u);
    bool has_dwarf_seg = (dwarf_nsects > 0u);

    uint32_t text_nsects = 1u + (lk.stub_count > 0u ? 1u : 0u) + (lk.rodata.len > 0u ? 1u : 0u) +
                           (has_eh ? 1u : 0u);
    uint32_t data_nsects = (lk.got_count > 0u ? 1u : 0u) + (lk.mod_init.len > 0u ? 1u : 0u) +
                           (lk.data.len > 0u ? 1u : 0u) + (lk.tvars.len > 0u ? 1u : 0u) +
                           (lk.tdata.len > 0u ? 1u : 0u) + (lk.tbss_size > 0u ? 1u : 0u) +
                           (lk.bss_size > 0u ? 1u : 0u);
    bool has_data_seg = (data_nsects > 0u);

    const char *id_name = (opts->install_name != NULL && opts->install_name[0] != '\0')
                              ? opts->install_name
                              : opts->out_path;
    uint32_t id_dylib_cmdsz = opts->is_dylib ? (uint32_t)align_up64(24u + strlen(id_name) + 1u, 8u) : 0u;

    uint32_t ncmds = 0u;
    uint32_t sizeofcmds = 0u;
    if (!opts->is_dylib) {
        ncmds++; sizeofcmds += 72u;                         /* __PAGEZERO */
    }
    ncmds++; sizeofcmds += 72u + text_nsects * 80u;         /* __TEXT */
    if (has_data_seg) {
        ncmds++; sizeofcmds += 72u + data_nsects * 80u;     /* __DATA */
    }
    if (has_dwarf_seg) {
        ncmds++; sizeofcmds += 72u + dwarf_nsects * 80u;    /* __DWARF */
    }
    ncmds++; sizeofcmds += 72u;                             /* __LINKEDIT */
    ncmds++; sizeofcmds += 16u;                             /* LC_DYLD_CHAINED_FIXUPS */
    ncmds++; sizeofcmds += 16u;                             /* LC_DYLD_EXPORTS_TRIE */
    ncmds++; sizeofcmds += 24u;                             /* LC_SYMTAB */
    ncmds++; sizeofcmds += 80u;                             /* LC_DYSYMTAB */
    if (opts->is_dylib) {
        ncmds++; sizeofcmds += id_dylib_cmdsz;              /* LC_ID_DYLIB */
        ncmds++; sizeofcmds += 24u;                         /* LC_UUID */
    } else {
        ncmds++; sizeofcmds += 32u;                         /* LC_LOAD_DYLINKER */
    }
    ncmds++; sizeofcmds += 24u;                             /* LC_BUILD_VERSION */
    if (!opts->is_dylib) {
        ncmds++; sizeofcmds += 24u;                         /* LC_MAIN */
    }
    const char *sys_dylib = "/usr/lib/libSystem.B.dylib";
    uint32_t sys_dylib_cmdsz = (uint32_t)align_up64(24u + strlen(sys_dylib) + 1u, 8u);
    ncmds++; sizeofcmds += sys_dylib_cmdsz;
    for (size_t i = 0u; i < resolved_dylib_count; i++) {
        uint32_t dsz = (uint32_t)align_up64(24u + strlen(resolved_dylibs[i]) + 1u, 8u);
        ncmds++; sizeofcmds += dsz;
    }
    for (size_t i = 0u; i < opts->rpath_count; i++) {
        if (opts->rpaths[i] == NULL || opts->rpaths[i][0] == '\0') { continue; }
        uint32_t rsz = (uint32_t)align_up64(12u + strlen(opts->rpaths[i]) + 1u, 8u);
        ncmds++; sizeofcmds += rsz;
    }
    ncmds++; sizeofcmds += 16u;                             /* LC_CODE_SIGNATURE */

    Layout lay;
    memset(&lay, 0, sizeof(lay));
    lay.text_vmaddr = opts->is_dylib ? 0u : ML_TEXT_VMADDR;
    lay.text_fileoff = 0u;

    uint64_t cur = align_up64(32u + (uint64_t)sizeofcmds, 16u);
    lay.sec_text_fileoff = cur;
    lay.sec_text_vmaddr = lay.text_vmaddr + cur;
    cur += lk.text.len;

    if (lk.stub_count > 0u) {
        cur = align_up64(cur, 4u);
        lay.sec_stubs_fileoff = cur;
        lay.sec_stubs_vmaddr = lay.text_vmaddr + cur;
        lay.sec_stubs_size = (uint64_t)lk.stub_count * stub_entry_size;
        cur += lay.sec_stubs_size;
    }
    if (lk.rodata.len > 0u) {
        cur = align_up64(cur, 64u);
        lay.sec_rodata_fileoff = cur;
        lay.sec_rodata_vmaddr = lay.text_vmaddr + cur;
        cur += lk.rodata.len;
    }
    if (has_eh) {
        cur = align_up64(cur, 8u);
        lay.sec_eh_fileoff = cur;
        lay.sec_eh_vmaddr = lay.text_vmaddr + cur;
        cur += eh_buf.len;
        eh_buf.len = 0u;
        if (!zeus_dwarf_build_eh_frame(dbg_obj, lay.sec_text_vmaddr, lay.sec_eh_vmaddr,
                                      false, &eh_buf, NULL)) {
            goto cleanup;
        }
    }
    lay.text_filesize = align_up64(cur, page_size);
    lay.text_vmsize = lay.text_filesize;

    if (has_data_seg) {
        lay.data_vmaddr = lay.text_vmaddr + lay.text_vmsize;
        lay.data_fileoff = lay.text_filesize;
        uint64_t dcur = 0u;
        if (lk.got_count > 0u) {
            lay.sec_got_fileoff = lay.data_fileoff + dcur;
            lay.sec_got_vmaddr = lay.data_vmaddr + dcur;
            lay.sec_got_size = (uint64_t)lk.got_count * 8u;
            dcur += lay.sec_got_size;
        }
        if (lk.mod_init.len > 0u) {
            dcur = align_up64(dcur, 8u);
            lay.sec_mod_init_fileoff = lay.data_fileoff + dcur;
            lay.sec_mod_init_vmaddr = lay.data_vmaddr + dcur;
            dcur += lk.mod_init.len;
        }
        if (lk.data.len > 0u) {
            dcur = align_up64(dcur, 64u);
            lay.sec_data_fileoff = lay.data_fileoff + dcur;
            lay.sec_data_vmaddr = lay.data_vmaddr + dcur;
            dcur += lk.data.len;
        }
        if (lk.tvars.len > 0u) {
            dcur = align_up64(dcur, 8u);
            lay.sec_tvars_fileoff = lay.data_fileoff + dcur;
            lay.sec_tvars_vmaddr = lay.data_vmaddr + dcur;
            dcur += lk.tvars.len;
        }
        if (lk.tdata.len > 0u) {
            dcur = align_up64(dcur, 16u);
            lay.sec_tdata_fileoff = lay.data_fileoff + dcur;
            lay.sec_tdata_vmaddr = lay.data_vmaddr + dcur;
            dcur += lk.tdata.len;
        }
        lay.data_filesize = (dcur > 0u) ? align_up64(dcur, page_size) : 0u;
        if (lk.tbss_size > 0u) {
            dcur = align_up64(dcur, 16u);
            lay.sec_tbss_vmaddr = lay.data_vmaddr + dcur;
            lay.sec_tbss_size = lk.tbss_size;
            dcur += lk.tbss_size;
        }
        if (lk.bss_size > 0u) {
            dcur = align_up64(dcur, 64u);
            lay.sec_bss_vmaddr = lay.data_vmaddr + dcur;
            lay.sec_bss_size = lk.bss_size;
            dcur += lk.bss_size;
        }
        lay.data_vmsize = align_up64(dcur, page_size);
        if (lay.data_vmsize < lay.data_filesize) { lay.data_vmsize = lay.data_filesize; }
        lay.linkedit_vmaddr = lay.data_vmaddr + lay.data_vmsize;
        lay.linkedit_fileoff = lay.data_fileoff + lay.data_filesize;
    } else {
        lay.linkedit_vmaddr = lay.text_vmaddr + lay.text_vmsize;
        lay.linkedit_fileoff = lay.text_filesize;
    }

    if (has_dwarf_seg) {
        dbg_line_buf.len = 0u;
        dbg_info_buf.len = 0u;
        dbg_abbrev_buf.len = 0u;
        if (!zeus_dwarf_build_line(dbg_obj, lay.sec_text_vmaddr, false, &dbg_line_buf, NULL) ||
            !zeus_dwarf_build_info(dbg_obj, lay.sec_text_vmaddr, false,
                                  &dbg_info_buf, &dbg_abbrev_buf, NULL)) {
            goto cleanup;
        }
        lay.dwarf_vmaddr = lay.linkedit_vmaddr;
        lay.dwarf_fileoff = lay.linkedit_fileoff;
        uint64_t wcur = 0u;
        if (dbg_line_buf.len > 0u) {
            lay.sec_dbg_line_fileoff = lay.dwarf_fileoff + wcur;
            lay.sec_dbg_line_vmaddr = lay.dwarf_vmaddr + wcur;
            wcur += dbg_line_buf.len;
        }
        if (dbg_info_buf.len > 0u) {
            lay.sec_dbg_info_fileoff = lay.dwarf_fileoff + wcur;
            lay.sec_dbg_info_vmaddr = lay.dwarf_vmaddr + wcur;
            wcur += dbg_info_buf.len;
        }
        if (dbg_abbrev_buf.len > 0u) {
            lay.sec_dbg_abbrev_fileoff = lay.dwarf_fileoff + wcur;
            lay.sec_dbg_abbrev_vmaddr = lay.dwarf_vmaddr + wcur;
            wcur += dbg_abbrev_buf.len;
        }
        lay.dwarf_filesize = align_up64(wcur, page_size);
        lay.dwarf_vmsize = lay.dwarf_filesize;
        lay.linkedit_vmaddr = lay.dwarf_vmaddr + lay.dwarf_vmsize;
        lay.linkedit_fileoff = lay.dwarf_fileoff + lay.dwarf_filesize;
    }

    /* 4-5. Emit __stubs and allocate __got with chained fixups */
    if (!macho_emit_stubs_and_got(&lk, opts, &lay, stub_entry_size, &stubs_buf, &got_buf)) {
        goto cleanup;
    }

    /* 6. Apply all relocations across merged sections */
    if (!macho_apply_relocations(&lk, opts, &lay, imp_ordinal, diags)) {
        goto cleanup;
    }

    /* 7. Build LC_DYLD_CHAINED_FIXUPS payload & encode chains in __DATA image */
    ZeusBuf data_seg_img;
    zeus_buf_init(&data_seg_img);
    if (!macho_build_chained_fixups(&lk, opts, &lay, page_size, has_data_seg, has_dwarf_seg,
                                    &got_buf, &data_seg_img, &fixups_blob, diags)) {
        zeus_buf_free(&data_seg_img);
        goto cleanup;
    }

    /* 7b. Build LC_DYLD_EXPORTS_TRIE (full trie for both MH_DYLIB and MH_EXECUTE so
     * dlopen()'d C extensions / plugins can resolve host executable symbols like libpython/lua!) */
    if (!build_exports_trie(&lk, &lay, &exports_blob)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* 8. Build minimal LC_SYMTAB (hidden locals + defined global symbols + undefined imports) */
    uint32_t n_local = 0u;
    uint32_t n_extdef = 0u;
    uint32_t n_undef = 0u;
    if (!macho_build_symtab(&lk, &lay, text_nsects, data_nsects, imp_ordinal,
                            &symtab_buf, &strtab_buf, &n_local, &n_extdef, &n_undef)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* 9. Compute __LINKEDIT layout including exact LC_CODE_SIGNATURE size */
    uint64_t le_cur = lay.linkedit_fileoff;
    uint64_t fixups_off = le_cur;
    le_cur += fixups_blob.len;
    uint64_t exports_off = le_cur;
    uint32_t exports_sz = (uint32_t)exports_blob.len;
    le_cur += exports_sz;
    uint64_t symtab_off = le_cur;
    le_cur += symtab_buf.len;
    uint64_t strtab_off = le_cur;
    le_cur += strtab_buf.len;
    le_cur = align_up64(le_cur, 16u);

    uint64_t sig_off = le_cur;
    const char *ident = strrchr(opts->out_path, '/');
    ident = (ident != NULL) ? ident + 1 : opts->out_path;
    size_t ident_sz = strlen(ident) + 1u;
    uint32_t n_code_slots = (uint32_t)((sig_off + 4095u) / 4096u);
    bool has_ent = (opts->entitlements_xml != NULL && opts->entitlements_len > 0u);
    uint32_t n_special_slots = has_ent ? ML_CSSLOT_ENTITLEMENTS : 0u;
    uint32_t cd_hash_off = (uint32_t)(88u + ident_sz + (size_t)n_special_slots * 32u);
    uint32_t cd_len = cd_hash_off + n_code_slots * 32u;
    uint32_t superblob_hdr = has_ent ? 28u : 20u;
    uint32_t ent_blob_len = has_ent ? (uint32_t)(8u + opts->entitlements_len) : 0u;
    uint32_t superblob_len = superblob_hdr + cd_len + ent_blob_len;
    uint32_t sig_size = (uint32_t)align_up64(superblob_len, 16u);

    uint64_t linkedit_filesize = (sig_off + sig_size) - lay.linkedit_fileoff;
    uint64_t linkedit_vmsize = align_up64(linkedit_filesize, page_size);

    /* 10. Emit Mach-O 64-bit Header & Load Commands */
    uint32_t mh_flags = (opts->is_dylib ? 0u : ML_MH_NOUNDEFS) | ML_MH_DYLDLINK |
                        (opts->is_dylib ? 0u : ML_MH_PIE) |
                        ML_MH_TWOLEVEL |
                        (lk.tvars.len > 0u ? ML_MH_HAS_TLV_DESC : 0u);
    uint32_t cpu_type = opts->is_x86_64 ? ML_CPU_TYPE_X86_64 : ML_CPU_TYPE_ARM64;
    uint32_t cpu_sub = opts->is_x86_64 ? ML_CPU_SUBTYPE_X86_64 : ML_CPU_SUBTYPE_ARM64;
    uint32_t mh_filetype = opts->is_dylib ? ML_MH_DYLIB : ML_MH_EXECUTE;
    if (!zeus_buf_push_le32(&out, ML_MH_MAGIC_64) ||
        !zeus_buf_push_le32(&out, cpu_type) ||
        !zeus_buf_push_le32(&out, cpu_sub) ||
        !zeus_buf_push_le32(&out, mh_filetype) ||
        !zeus_buf_push_le32(&out, ncmds) ||
        !zeus_buf_push_le32(&out, sizeofcmds) ||
        !zeus_buf_push_le32(&out, mh_flags) ||
        !zeus_buf_push_le32(&out, 0u)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* LC_SEGMENT_64: __PAGEZERO (executables only) */
    if (!opts->is_dylib) {
        if (!zeus_buf_push_le32(&out, ML_LC_SEGMENT_64) ||
            !zeus_buf_push_le32(&out, 72u) ||
            !push_fixed_name16(&out, "__PAGEZERO") ||
            !zeus_buf_push_le64(&out, 0u) ||
            !zeus_buf_push_le64(&out, ML_PAGEZERO_SIZE) ||
            !zeus_buf_push_le64(&out, 0u) ||
            !zeus_buf_push_le64(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }

    /* LC_SEGMENT_64: __TEXT */
    if (!zeus_buf_push_le32(&out, ML_LC_SEGMENT_64) ||
        !zeus_buf_push_le32(&out, 72u + text_nsects * 80u) ||
        !push_fixed_name16(&out, "__TEXT") ||
        !zeus_buf_push_le64(&out, lay.text_vmaddr) ||
        !zeus_buf_push_le64(&out, lay.text_vmsize) ||
        !zeus_buf_push_le64(&out, lay.text_fileoff) ||
        !zeus_buf_push_le64(&out, lay.text_filesize) ||
        !zeus_buf_push_le32(&out, 5u) ||
        !zeus_buf_push_le32(&out, 5u) ||
        !zeus_buf_push_le32(&out, text_nsects) ||
        !zeus_buf_push_le32(&out, 0u)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }
    /* __TEXT,__text */
    if (!push_fixed_name16(&out, "__text") || !push_fixed_name16(&out, "__TEXT") ||
        !zeus_buf_push_le64(&out, lay.sec_text_vmaddr) ||
        !zeus_buf_push_le64(&out, lk.text.len) ||
        !zeus_buf_push_le32(&out, (uint32_t)lay.sec_text_fileoff) ||
        !zeus_buf_push_le32(&out, 4u) ||
        !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
        !zeus_buf_push_le32(&out, ML_S_ATTR_PURE_INST | ML_S_ATTR_SOME_INST) ||
        !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }
    /* __TEXT,__stubs */
    if (lk.stub_count > 0u) {
        if (!push_fixed_name16(&out, "__stubs") || !push_fixed_name16(&out, "__TEXT") ||
            !zeus_buf_push_le64(&out, lay.sec_stubs_vmaddr) ||
            !zeus_buf_push_le64(&out, lay.sec_stubs_size) ||
            !zeus_buf_push_le32(&out, (uint32_t)lay.sec_stubs_fileoff) ||
            !zeus_buf_push_le32(&out, 2u) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, ML_S_SYMBOL_STUBS | ML_S_ATTR_PURE_INST | ML_S_ATTR_SOME_INST) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, (uint32_t)stub_entry_size) ||
            !zeus_buf_push_le32(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    /* __TEXT,__const */
    if (lk.rodata.len > 0u) {
        if (!push_fixed_name16(&out, "__const") || !push_fixed_name16(&out, "__TEXT") ||
            !zeus_buf_push_le64(&out, lay.sec_rodata_vmaddr) ||
            !zeus_buf_push_le64(&out, lk.rodata.len) ||
            !zeus_buf_push_le32(&out, (uint32_t)lay.sec_rodata_fileoff) ||
            !zeus_buf_push_le32(&out, 4u) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    /* __TEXT,__eh_frame */
    if (has_eh) {
        if (!push_fixed_name16(&out, "__eh_frame") || !push_fixed_name16(&out, "__TEXT") ||
            !zeus_buf_push_le64(&out, lay.sec_eh_vmaddr) ||
            !zeus_buf_push_le64(&out, eh_buf.len) ||
            !zeus_buf_push_le32(&out, (uint32_t)lay.sec_eh_fileoff) ||
            !zeus_buf_push_le32(&out, 3u) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }

    /* LC_SEGMENT_64: __DATA */
    if (has_data_seg) {
        if (!zeus_buf_push_le32(&out, ML_LC_SEGMENT_64) ||
            !zeus_buf_push_le32(&out, 72u + data_nsects * 80u) ||
            !push_fixed_name16(&out, "__DATA") ||
            !zeus_buf_push_le64(&out, lay.data_vmaddr) ||
            !zeus_buf_push_le64(&out, lay.data_vmsize) ||
            !zeus_buf_push_le64(&out, lay.data_fileoff) ||
            !zeus_buf_push_le64(&out, lay.data_filesize) ||
            !zeus_buf_push_le32(&out, 3u) ||
            !zeus_buf_push_le32(&out, 3u) ||
            !zeus_buf_push_le32(&out, data_nsects) ||
            !zeus_buf_push_le32(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
        if (lk.got_count > 0u) {
            if (!push_fixed_name16(&out, "__got") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_got_vmaddr) ||
                !zeus_buf_push_le64(&out, lay.sec_got_size) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_got_fileoff) ||
                !zeus_buf_push_le32(&out, 3u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, ML_S_NON_LAZY_SYM_PTRS) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (lk.mod_init.len > 0u) {
            if (!push_fixed_name16(&out, "__mod_init_func") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_mod_init_vmaddr) ||
                !zeus_buf_push_le64(&out, lk.mod_init.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_mod_init_fileoff) ||
                !zeus_buf_push_le32(&out, 3u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, ML_S_MOD_INIT_FUNC_PTRS) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (lk.data.len > 0u) {
            if (!push_fixed_name16(&out, "__data") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_data_vmaddr) ||
                !zeus_buf_push_le64(&out, lk.data.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_data_fileoff) ||
                !zeus_buf_push_le32(&out, 4u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (lk.tvars.len > 0u) {
            if (!push_fixed_name16(&out, "__thread_vars") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_tvars_vmaddr) ||
                !zeus_buf_push_le64(&out, lk.tvars.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_tvars_fileoff) ||
                !zeus_buf_push_le32(&out, 3u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, ML_S_THREAD_LOCAL_VARS) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (lk.tdata.len > 0u) {
            if (!push_fixed_name16(&out, "__thread_data") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_tdata_vmaddr) ||
                !zeus_buf_push_le64(&out, lk.tdata.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_tdata_fileoff) ||
                !zeus_buf_push_le32(&out, 4u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, ML_S_THREAD_LOCAL_REG) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (lk.tbss_size > 0u) {
            if (!push_fixed_name16(&out, "__thread_bss") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_tbss_vmaddr) ||
                !zeus_buf_push_le64(&out, lay.sec_tbss_size) ||
                !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 4u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, ML_S_THREAD_LOCAL_ZERO) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (lk.bss_size > 0u) {
            if (!push_fixed_name16(&out, "__bss") || !push_fixed_name16(&out, "__DATA") ||
                !zeus_buf_push_le64(&out, lay.sec_bss_vmaddr) ||
                !zeus_buf_push_le64(&out, lay.sec_bss_size) ||
                !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 4u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, ML_S_ZEROFILL) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
    }

    /* LC_SEGMENT_64: __DWARF (optional -g debug sections) */
    if (has_dwarf_seg) {
        if (!zeus_buf_push_le32(&out, ML_LC_SEGMENT_64) ||
            !zeus_buf_push_le32(&out, 72u + dwarf_nsects * 80u) ||
            !push_fixed_name16(&out, "__DWARF") ||
            !zeus_buf_push_le64(&out, lay.dwarf_vmaddr) ||
            !zeus_buf_push_le64(&out, lay.dwarf_vmsize) ||
            !zeus_buf_push_le64(&out, lay.dwarf_fileoff) ||
            !zeus_buf_push_le64(&out, lay.dwarf_filesize) ||
            !zeus_buf_push_le32(&out, 1u) ||
            !zeus_buf_push_le32(&out, 1u) ||
            !zeus_buf_push_le32(&out, dwarf_nsects) ||
            !zeus_buf_push_le32(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
        if (dbg_line_buf.len > 0u) {
            if (!push_fixed_name16(&out, "__debug_line") || !push_fixed_name16(&out, "__DWARF") ||
                !zeus_buf_push_le64(&out, lay.sec_dbg_line_vmaddr) ||
                !zeus_buf_push_le64(&out, dbg_line_buf.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_dbg_line_fileoff) ||
                !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0x02000000u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (dbg_info_buf.len > 0u) {
            if (!push_fixed_name16(&out, "__debug_info") || !push_fixed_name16(&out, "__DWARF") ||
                !zeus_buf_push_le64(&out, lay.sec_dbg_info_vmaddr) ||
                !zeus_buf_push_le64(&out, dbg_info_buf.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_dbg_info_fileoff) ||
                !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0x02000000u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
        if (dbg_abbrev_buf.len > 0u) {
            if (!push_fixed_name16(&out, "__debug_abbrev") || !push_fixed_name16(&out, "__DWARF") ||
                !zeus_buf_push_le64(&out, lay.sec_dbg_abbrev_vmaddr) ||
                !zeus_buf_push_le64(&out, dbg_abbrev_buf.len) ||
                !zeus_buf_push_le32(&out, (uint32_t)lay.sec_dbg_abbrev_fileoff) ||
                !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) ||
                !zeus_buf_push_le32(&out, 0x02000000u) ||
                !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, 0u)) {
                zeus_buf_free(&data_seg_img); goto cleanup;
            }
        }
    }

    /* LC_SEGMENT_64: __LINKEDIT */
    if (!zeus_buf_push_le32(&out, ML_LC_SEGMENT_64) ||
        !zeus_buf_push_le32(&out, 72u) ||
        !push_fixed_name16(&out, "__LINKEDIT") ||
        !zeus_buf_push_le64(&out, lay.linkedit_vmaddr) ||
        !zeus_buf_push_le64(&out, linkedit_vmsize) ||
        !zeus_buf_push_le64(&out, lay.linkedit_fileoff) ||
        !zeus_buf_push_le64(&out, linkedit_filesize) ||
        !zeus_buf_push_le32(&out, 1u) ||
        !zeus_buf_push_le32(&out, 1u) ||
        !zeus_buf_push_le32(&out, 0u) ||
        !zeus_buf_push_le32(&out, 0u)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* LC_DYLD_CHAINED_FIXUPS & LC_DYLD_EXPORTS_TRIE */
    if (!zeus_buf_push_le32(&out, ML_LC_DYLD_CHAINED_FIXUPS) ||
        !zeus_buf_push_le32(&out, 16u) ||
        !zeus_buf_push_le32(&out, (uint32_t)fixups_off) ||
        !zeus_buf_push_le32(&out, (uint32_t)fixups_blob.len) ||
        !zeus_buf_push_le32(&out, ML_LC_DYLD_EXPORTS_TRIE) ||
        !zeus_buf_push_le32(&out, 16u) ||
        !zeus_buf_push_le32(&out, (uint32_t)exports_off) ||
        !zeus_buf_push_le32(&out, exports_sz)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* LC_SYMTAB & LC_DYSYMTAB */
    if (!zeus_buf_push_le32(&out, ML_LC_SYMTAB) ||
        !zeus_buf_push_le32(&out, 24u) ||
        !zeus_buf_push_le32(&out, (uint32_t)symtab_off) ||
        !zeus_buf_push_le32(&out, n_local + n_extdef + n_undef) ||
        !zeus_buf_push_le32(&out, (uint32_t)strtab_off) ||
        !zeus_buf_push_le32(&out, (uint32_t)strtab_buf.len) ||
        !zeus_buf_push_le32(&out, ML_LC_DYSYMTAB) ||
        !zeus_buf_push_le32(&out, 80u) ||
        !zeus_buf_push_le32(&out, 0u) || !zeus_buf_push_le32(&out, n_local) ||
        !zeus_buf_push_le32(&out, n_local) || !zeus_buf_push_le32(&out, n_extdef) ||
        !zeus_buf_push_le32(&out, n_local + n_extdef) || !zeus_buf_push_le32(&out, n_undef) ||
        !zeus_buf_push_zero(&out, 48u)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    if (opts->is_dylib) {
        /* LC_ID_DYLIB */
        if (!zeus_buf_push_le32(&out, ML_LC_ID_DYLIB) ||
            !zeus_buf_push_le32(&out, id_dylib_cmdsz) ||
            !zeus_buf_push_le32(&out, 24u) ||
            !zeus_buf_push_le32(&out, 1u) ||
            !zeus_buf_push_le32(&out, 0x00010000u) ||
            !zeus_buf_push_le32(&out, 0x00010000u) ||
            !zeus_buf_push_bytes(&out, id_name, strlen(id_name) + 1u) ||
            !zeus_buf_push_zero(&out, id_dylib_cmdsz - 24u - (strlen(id_name) + 1u))) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
        /* Deterministic LC_UUID (SHA-256 of install_name + text bytes, version 5 UUID bits) */
        uint8_t digest[32];
        ZeusBuf uin;
        zeus_buf_init(&uin);
        (void)zeus_buf_push_bytes(&uin, id_name, strlen(id_name));
        if (lk.text.len > 0u) { (void)zeus_buf_push_bytes(&uin, lk.text.data, lk.text.len); }
        sha256_compute(uin.data != NULL ? uin.data : (const uint8_t *)"", uin.len, digest);
        zeus_buf_free(&uin);
        digest[6] = (uint8_t)((digest[6] & 0x0fu) | 0x50u);
        digest[8] = (uint8_t)((digest[8] & 0x3fu) | 0x80u);
        if (!zeus_buf_push_le32(&out, ML_LC_UUID) ||
            !zeus_buf_push_le32(&out, 24u) ||
            !zeus_buf_push_bytes(&out, digest, 16u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    } else {
        /* LC_LOAD_DYLINKER (/usr/lib/dyld) */
        const char *dylinker = "/usr/lib/dyld";
        if (!zeus_buf_push_le32(&out, ML_LC_LOAD_DYLINKER) ||
            !zeus_buf_push_le32(&out, 32u) ||
            !zeus_buf_push_le32(&out, 12u) ||
            !zeus_buf_push_bytes(&out, dylinker, strlen(dylinker) + 1u) ||
            !zeus_buf_push_zero(&out, 32u - 12u - (strlen(dylinker) + 1u))) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }

    /* LC_BUILD_VERSION (macOS 12.0, SDK 14.0) */
    if (!zeus_buf_push_le32(&out, ML_LC_BUILD_VERSION) ||
        !zeus_buf_push_le32(&out, 24u) ||
        !zeus_buf_push_le32(&out, 1u) ||
        !zeus_buf_push_le32(&out, 0x000c0000u) ||
        !zeus_buf_push_le32(&out, 0x000e0000u) ||
        !zeus_buf_push_le32(&out, 0u)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* LC_MAIN (executables only) */
    if (!opts->is_dylib) {
        uint64_t entry_off = (lay.sec_text_vmaddr + lk.gsyms[main_gsym].off) - lay.text_vmaddr;
        if (!zeus_buf_push_le32(&out, ML_LC_MAIN) ||
            !zeus_buf_push_le32(&out, 24u) ||
            !zeus_buf_push_le64(&out, entry_off) ||
            !zeus_buf_push_le64(&out, 0u)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }

    /* LC_LOAD_DYLIB: /usr/lib/libSystem.B.dylib + any extra dylibs */
    if (!zeus_buf_push_le32(&out, ML_LC_LOAD_DYLIB) ||
        !zeus_buf_push_le32(&out, sys_dylib_cmdsz) ||
        !zeus_buf_push_le32(&out, 24u) ||
        !zeus_buf_push_le32(&out, 2u) ||
        !zeus_buf_push_le32(&out, 0x054c0000u) ||
        !zeus_buf_push_le32(&out, 0x00010000u) ||
        !zeus_buf_push_bytes(&out, sys_dylib, strlen(sys_dylib) + 1u) ||
        !zeus_buf_push_zero(&out, sys_dylib_cmdsz - 24u - (strlen(sys_dylib) + 1u))) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }
    for (size_t i = 0u; i < resolved_dylib_count; i++) {
        const char *dp = resolved_dylibs[i];
        uint32_t dsz = (uint32_t)align_up64(24u + strlen(dp) + 1u, 8u);
        if (!zeus_buf_push_le32(&out, ML_LC_LOAD_DYLIB) ||
            !zeus_buf_push_le32(&out, dsz) ||
            !zeus_buf_push_le32(&out, 24u) ||
            !zeus_buf_push_le32(&out, 2u) ||
            !zeus_buf_push_le32(&out, 0x00010000u) ||
            !zeus_buf_push_le32(&out, 0x00010000u) ||
            !zeus_buf_push_bytes(&out, dp, strlen(dp) + 1u) ||
            !zeus_buf_push_zero(&out, dsz - 24u - (strlen(dp) + 1u))) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    for (size_t i = 0u; i < opts->rpath_count; i++) {
        const char *rp = opts->rpaths[i];
        if (rp == NULL || rp[0] == '\0') { continue; }
        uint32_t rsz = (uint32_t)align_up64(12u + strlen(rp) + 1u, 8u);
        if (!zeus_buf_push_le32(&out, ML_LC_RPATH) ||
            !zeus_buf_push_le32(&out, rsz) ||
            !zeus_buf_push_le32(&out, 12u) ||
            !zeus_buf_push_bytes(&out, rp, strlen(rp) + 1u) ||
            !zeus_buf_push_zero(&out, rsz - 12u - (strlen(rp) + 1u))) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }

    /* LC_CODE_SIGNATURE */
    if (!zeus_buf_push_le32(&out, ML_LC_CODE_SIGNATURE) ||
        !zeus_buf_push_le32(&out, 16u) ||
        !zeus_buf_push_le32(&out, (uint32_t)sig_off) ||
        !zeus_buf_push_le32(&out, sig_size)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    if (out.len != 32u + (size_t)sizeofcmds) {
        link_err(diags, "macho_link: internal load-command layout mismatch");
        zeus_buf_free(&data_seg_img); goto cleanup;
    }

    /* 11. Write __TEXT, __DATA, and __LINKEDIT payloads */
    if (out.len > (size_t)lay.sec_text_fileoff ||
        !zeus_buf_push_zero(&out, (size_t)lay.sec_text_fileoff - out.len) ||
        (lk.text.len > 0u && !zeus_buf_push_bytes(&out, lk.text.data, lk.text.len))) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }
    if (lk.stub_count > 0u) {
        if (out.len > (size_t)lay.sec_stubs_fileoff ||
            !zeus_buf_push_zero(&out, (size_t)lay.sec_stubs_fileoff - out.len) ||
            !zeus_buf_push_bytes(&out, stubs_buf.data, stubs_buf.len)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    if (lk.rodata.len > 0u) {
        if (out.len > (size_t)lay.sec_rodata_fileoff ||
            !zeus_buf_push_zero(&out, (size_t)lay.sec_rodata_fileoff - out.len) ||
            !zeus_buf_push_bytes(&out, lk.rodata.data, lk.rodata.len)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    if (has_eh) {
        if (out.len > (size_t)lay.sec_eh_fileoff ||
            !zeus_buf_push_zero(&out, (size_t)lay.sec_eh_fileoff - out.len) ||
            !zeus_buf_push_bytes(&out, eh_buf.data, eh_buf.len)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    if (out.len > (size_t)lay.text_filesize ||
        !zeus_buf_push_zero(&out, (size_t)lay.text_filesize - out.len)) {
        zeus_buf_free(&data_seg_img); goto cleanup;
    }
    if (has_data_seg && data_seg_img.len > 0u) {
        if (!zeus_buf_push_bytes(&out, data_seg_img.data, data_seg_img.len)) {
            zeus_buf_free(&data_seg_img); goto cleanup;
        }
    }
    zeus_buf_free(&data_seg_img);
    if (has_dwarf_seg) {
        if (out.len != (size_t)lay.dwarf_fileoff) {
            link_err(diags, "macho_link: internal DWARF segment layout mismatch");
            goto cleanup;
        }
        if (dbg_line_buf.len > 0u && !zeus_buf_push_bytes(&out, dbg_line_buf.data, dbg_line_buf.len)) {
            goto cleanup;
        }
        if (dbg_info_buf.len > 0u && !zeus_buf_push_bytes(&out, dbg_info_buf.data, dbg_info_buf.len)) {
            goto cleanup;
        }
        if (dbg_abbrev_buf.len > 0u && !zeus_buf_push_bytes(&out, dbg_abbrev_buf.data, dbg_abbrev_buf.len)) {
            goto cleanup;
        }
        if (out.len > (size_t)(lay.dwarf_fileoff + lay.dwarf_filesize) ||
            !zeus_buf_push_zero(&out, (size_t)(lay.dwarf_fileoff + lay.dwarf_filesize) - out.len)) {
            goto cleanup;
        }
    }

    /* __LINKEDIT */
    if (out.len != (size_t)lay.linkedit_fileoff) {
        link_err(diags, "macho_link: internal LINKEDIT layout mismatch");
        goto cleanup;
    }
    if (!zeus_buf_push_bytes(&out, fixups_blob.data, fixups_blob.len) ||
        !zeus_buf_push_bytes(&out, exports_blob.data, exports_blob.len) ||
        (symtab_buf.len > 0u && !zeus_buf_push_bytes(&out, symtab_buf.data, symtab_buf.len)) ||
        !zeus_buf_push_bytes(&out, strtab_buf.data, strtab_buf.len) ||
        out.len > (size_t)sig_off ||
        !zeus_buf_push_zero(&out, (size_t)sig_off - out.len)) {
        goto cleanup;
    }
    if (out.len != (size_t)sig_off) {
        link_err(diags, "macho_link: internal code signature offset mismatch");
        goto cleanup;
    }

    /* 12. Compute & append Pure-C11 Ad-Hoc SHA-256 Code Signature (v0x20400) */
    if (!macho_append_code_signature(&out, opts, &lay, ident, ident_sz,
                                     sig_off, sig_size, n_code_slots,
                                     cd_hash_off, cd_len, superblob_len)) {
        goto cleanup;
    }

    /* 13. Write output file atomically (skip disk write for /dev/null) */
    if (strcmp(opts->out_path, "/dev/null") != 0) {
        (void)remove(opts->out_path);
        FILE *fp = fopen(opts->out_path, "wb");
        if (fp == NULL) {
            link_err_sym(diags, "macho_link: failed to open output for writing:", opts->out_path);
            goto cleanup;
        }
        bool w_ok = (fwrite(out.data, 1u, out.len, fp) == out.len);
        if (fclose(fp) != 0) { w_ok = false; }
        if (!w_ok) {
            link_err_sym(diags, "macho_link: write error on", opts->out_path);
            goto cleanup;
        }
#if defined(__APPLE__) || defined(__linux__) || defined(__unix__)
        (void)chmod(opts->out_path, 0755);
#endif
    }
    ok = true;

cleanup:
    for (size_t i = 0u; i < resolved_dylib_count; i++) {
        free(resolved_dylibs[i]);
        if (resolved_dylib_paths != NULL) { free(resolved_dylib_paths[i]); }
    }
    free(resolved_dylibs);
    free(resolved_dylib_paths);
    for (size_t i = 0u; i < tbd_path_count; i++) { free(tbd_paths[i]); }
    free(tbd_paths);
    zeus_buf_free(&eh_buf);
    zeus_buf_free(&dbg_line_buf);
    zeus_buf_free(&dbg_info_buf);
    zeus_buf_free(&dbg_abbrev_buf);
    zeus_buf_free(&out);
    zeus_buf_free(&stubs_buf);
    zeus_buf_free(&got_buf);
    zeus_buf_free(&fixups_blob);
    zeus_buf_free(&exports_blob);
    zeus_buf_free(&symtab_buf);
    zeus_buf_free(&strtab_buf);
    linker_free(&lk);
    zeus_lto_result_free(&lto_res);
    return ok;
}

bool zeus_link_macho_arm64(const ZeusMachoLinkOptions *opts, ZeusDiagList *diags) {
    return zeus_link_macho(opts, diags);
}
