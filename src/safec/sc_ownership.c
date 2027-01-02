#include "safec/sc_internal.h"
#include "safec/sc_os_contracts_gen.h"

#include <stdio.h>
#include <string.h>

#define SC_OWN_INLINE_WORDS       4u      /* 256 vars inline; arena-backed overflow above 256 */
#define SC_OWN_FIELD_INLINE_WORDS 4u      /* 256 _Owned fields inline; arena-backed overflow above 256 */
#define SC_OWN_SANITY_MAX_VARS    65536u
#define SC_OWN_SANITY_MAX_FIELDS  65536u
#define SC_OWN_SYM_ARRAY_THRESH   512u    /* P1-9 (ZEUS-045): fixed _Owned arrays > 512 elems modeled symbolically */
#define SC_OWN_MAX_SCRATCH        32u

typedef enum OwnKind {
    OWN_NONE = 0,
    OWN_OWN,
    OWN_DEAD,
    OWN_STATIC,
    OWN_BORROW,
    OWN_UNCHECKED
} OwnKind;

/* Small-buffer-optimized bitset with immutable arena-backed overflow tail (zero aliasing on copy) */
typedef struct OwnMask {
    uint64_t inl[SC_OWN_INLINE_WORDS];
    const uint64_t *ext; /* words >= SC_OWN_INLINE_WORDS; immutable once created */
    uint32_t ext_words;
} OwnMask;

typedef struct OwnFieldBits {
    uint64_t inl[SC_OWN_FIELD_INLINE_WORDS];
    const uint64_t *ext; /* words >= SC_OWN_FIELD_INLINE_WORDS; immutable once created */
    uint32_t ext_words;
} OwnFieldBits;

static inline OwnFieldBits fbits_zero(void) {
    OwnFieldBits b;
    memset(&b, 0, sizeof(b));
    return b;
}

static inline void fbits_clear(OwnFieldBits *b) {
    memset(b, 0, sizeof(*b));
}

static inline uint64_t fbits_word(const OwnFieldBits *b, uint32_t wi) {
    if (wi < SC_OWN_FIELD_INLINE_WORDS) { return b->inl[wi]; }
    uint32_t ei = wi - SC_OWN_FIELD_INLINE_WORDS;
    return (b->ext != NULL && ei < b->ext_words) ? b->ext[ei] : UINT64_C(0);
}

static inline uint32_t fbits_total_words(const OwnFieldBits *b) {
    return SC_OWN_FIELD_INLINE_WORDS + b->ext_words;
}

static void fbits_set(ZeusArena *arena, OwnFieldBits *b, uint32_t bit) {
    if (bit >= SC_OWN_SANITY_MAX_FIELDS) { return; }
    uint32_t wi = bit >> 6u;
    uint64_t mask = UINT64_C(1) << (bit & 63u);
    if (wi < SC_OWN_FIELD_INLINE_WORDS) {
        b->inl[wi] |= mask;
        return;
    }
    if (arena == NULL) { return; }
    uint32_t ei = wi - SC_OWN_FIELD_INLINE_WORDS;
    if (b->ext != NULL && ei < b->ext_words && (b->ext[ei] & mask) != 0u) {
        return;
    }
    uint32_t nw = (ei + 1u > b->ext_words) ? (ei + 1u) : b->ext_words;
    uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, nw);
    if (b->ext != NULL && b->ext_words > 0u) {
        memcpy(ne, b->ext, sizeof(uint64_t) * b->ext_words);
    }
    ne[ei] |= mask;
    b->ext = ne;
    b->ext_words = nw;
}

static void fbits_clr(ZeusArena *arena, OwnFieldBits *b, uint32_t bit) {
    if (bit >= SC_OWN_SANITY_MAX_FIELDS) { return; }
    uint32_t wi = bit >> 6u;
    uint64_t mask = UINT64_C(1) << (bit & 63u);
    if (wi < SC_OWN_FIELD_INLINE_WORDS) {
        b->inl[wi] &= ~mask;
        return;
    }
    uint32_t ei = wi - SC_OWN_FIELD_INLINE_WORDS;
    if (b->ext == NULL || ei >= b->ext_words || (b->ext[ei] & mask) == 0u) {
        return;
    }
    if (arena == NULL) { return; }
    uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, b->ext_words);
    memcpy(ne, b->ext, sizeof(uint64_t) * b->ext_words);
    ne[ei] &= ~mask;
    b->ext = ne;
}

static inline bool fbits_test(const OwnFieldBits *b, uint32_t bit) {
    if (bit >= SC_OWN_SANITY_MAX_FIELDS) { return false; }
    return ((fbits_word(b, bit >> 6u) >> (bit & 63u)) & UINT64_C(1)) != 0u;
}

static inline bool fbits_any(const OwnFieldBits *b) {
    for (uint32_t i = 0u; i < SC_OWN_FIELD_INLINE_WORDS; i++) {
        if (b->inl[i] != 0u) { return true; }
    }
    if (b->ext != NULL) {
        for (uint32_t i = 0u; i < b->ext_words; i++) {
            if (b->ext[i] != 0u) { return true; }
        }
    }
    return false;
}

static void fbits_or_inplace(ZeusArena *arena, OwnFieldBits *dst, const OwnFieldBits *src) {
    for (uint32_t i = 0u; i < SC_OWN_FIELD_INLINE_WORDS; i++) {
        dst->inl[i] |= src->inl[i];
    }
    if (src->ext == NULL || src->ext_words == 0u || arena == NULL) { return; }
    uint32_t nw = dst->ext_words > src->ext_words ? dst->ext_words : src->ext_words;
    bool ext_chg = false;
    for (uint32_t i = 0u; i < src->ext_words; i++) {
        uint64_t dw = (dst->ext != NULL && i < dst->ext_words) ? dst->ext[i] : UINT64_C(0);
        if ((dw | src->ext[i]) != dw) { ext_chg = true; break; }
    }
    if (!ext_chg) { return; }
    uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, nw);
    for (uint32_t i = 0u; i < nw; i++) {
        uint64_t dw = (dst->ext != NULL && i < dst->ext_words) ? dst->ext[i] : UINT64_C(0);
        uint64_t sw = (i < src->ext_words) ? src->ext[i] : UINT64_C(0);
        ne[i] = dw | sw;
    }
    dst->ext = ne;
    dst->ext_words = nw;
}

static bool fbits_and_inplace(ZeusArena *arena, OwnFieldBits *dst, const OwnFieldBits *src) {
    bool changed = false;
    for (uint32_t i = 0u; i < SC_OWN_FIELD_INLINE_WORDS; i++) {
        uint64_t nw = dst->inl[i] & src->inl[i];
        if (nw != dst->inl[i]) {
            dst->inl[i] = nw;
            changed = true;
        }
    }
    if (dst->ext != NULL && dst->ext_words > 0u) {
        bool ext_chg = false;
        for (uint32_t i = 0u; i < dst->ext_words; i++) {
            uint64_t sw = (src->ext != NULL && i < src->ext_words) ? src->ext[i] : UINT64_C(0);
            if ((dst->ext[i] & sw) != dst->ext[i]) { ext_chg = true; break; }
        }
        if (ext_chg) {
            changed = true;
            if (src->ext == NULL || src->ext_words == 0u || arena == NULL) {
                dst->ext = NULL;
                dst->ext_words = 0u;
            } else {
                uint32_t nw = dst->ext_words < src->ext_words ? dst->ext_words : src->ext_words;
                uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, nw);
                for (uint32_t i = 0u; i < nw; i++) { ne[i] = dst->ext[i] & src->ext[i]; }
                dst->ext = ne;
                dst->ext_words = nw;
            }
        }
    }
    return changed;
}

static void fbits_andnot_inplace(ZeusArena *arena, OwnFieldBits *dst, const OwnFieldBits *src) {
    for (uint32_t i = 0u; i < SC_OWN_FIELD_INLINE_WORDS; i++) {
        dst->inl[i] &= ~src->inl[i];
    }
    if (dst->ext == NULL || dst->ext_words == 0u || src->ext == NULL || src->ext_words == 0u) {
        return;
    }
    bool ext_chg = false;
    uint32_t lim = dst->ext_words < src->ext_words ? dst->ext_words : src->ext_words;
    for (uint32_t i = 0u; i < lim; i++) {
        if ((dst->ext[i] & src->ext[i]) != 0u) { ext_chg = true; break; }
    }
    if (!ext_chg || arena == NULL) { return; }
    uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, dst->ext_words);
    for (uint32_t i = 0u; i < dst->ext_words; i++) {
        uint64_t sw = (i < src->ext_words) ? src->ext[i] : UINT64_C(0);
        ne[i] = dst->ext[i] & ~sw;
    }
    dst->ext = ne;
}

static inline bool fbits_has_live(const OwnFieldBits *owned, const OwnFieldBits *empty) {
    uint32_t nw = fbits_total_words(owned);
    for (uint32_t i = 0u; i < nw; i++) {
        if ((fbits_word(owned, i) & ~fbits_word(empty, i)) != 0u) { return true; }
    }
    return false;
}

static inline int32_t fbits_first_live(const OwnFieldBits *owned, const OwnFieldBits *empty) {
    uint32_t nw = fbits_total_words(owned);
    for (uint32_t i = 0u; i < nw; i++) {
        uint64_t leaked = fbits_word(owned, i) & ~fbits_word(empty, i);
        if (leaked != 0u) {
            for (uint32_t b = 0u; b < 64u; b++) {
                if (((leaked >> b) & UINT64_C(1)) != 0u) {
                    return (int32_t)((i << 6u) | b);
                }
            }
        }
    }
    return -1;
}

typedef struct DynEmptySlot {
    uint32_t root_var;
    uint32_t idx_var;
    uint64_t arr_off;
    uint64_t field_off;
    uint64_t const_idx;
    bool is_const_idx;
} DynEmptySlot;

typedef struct FieldSlice {
    bool exact;        /* true => borrow is restricted to [off, off + size) on single root */
    bool is_substruct; /* true => inline struct/array slice (nested member access narrows) */
    uint64_t off;
    uint64_t size;
} FieldSlice;

static inline FieldSlice field_slice_whole(void) {
    FieldSlice fs = {false, false, 0u, 0u};
    return fs;
}

static bool field_slices_overlap(FieldSlice a, FieldSlice b) {
    if (!a.exact || !b.exact || a.size == 0u || b.size == 0u) { return true; }
    uint64_t a_end = 0u;
    uint64_t b_end = 0u;
    if (!zeus_add_u64(a.off, a.size, &a_end) || !zeus_add_u64(b.off, b.size, &b_end)) {
        return true;
    }
    return a.off < b_end && b.off < a_end;
}

static FieldSlice field_slice_join(FieldSlice a, FieldSlice b) {
    if (a.exact && b.exact && a.off == b.off && a.size == b.size) {
        FieldSlice out = a;
        out.is_substruct = a.is_substruct && b.is_substruct;
        return out;
    }
    return field_slice_whole();
}

typedef struct OwnNode {
    uint8_t kind;             /* OwnKind */
    const char *maker;        /* deallocator family: "free", "fclose", etc. */
    OwnMask root_mask;        /* bitset of possible owner/root var ids for BORROW */
    OwnMask pool_mask;        /* S6: bitset of possible owning pool var ids */
    OwnMask addr_target_mask; /* T7-7: bitset of local _Owned vars targeted by T *_Owned * */
    FieldSlice slice;         /* C7.2b: field-disjoint borrow byte slice on single root */
    bool is_stack_root;
    bool is_lifetime_bound_ret;
    bool is_const;
    bool is_null;
    bool is_until_next;
    bool is_pool_block;       /* S6: _In_pool allocation */
    int32_t awaits_var;       /* realloc: old owner p awaits result q */
    const char *awaits_maker;
    int32_t grew_var;         /* realloc: result q grew from old owner p */
    int32_t grew_field_root;  /* ZEUS-040: result q grew from struct field on root */
    OwnFieldBits grew_field_mask; /* ZEUS-040: _Owned field bitmask consumed on nonnull */
    int32_t inits_on_zero_root; /* P0-3: return value rc conditionally initializes target struct on rc == 0 */
    OwnFieldBits owned_bits;  /* multi-word bitset of _Owned fields on struct/array/pointee */
    OwnFieldBits empty_bits;  /* multi-word bitset of _Owned fields currently known empty */
    bool has_untracked_owned; /* true if aggregate exceeded 1024 _Owned slots or depth cap */
    bool maybe_dead;          /* true if dead/freed/moved on at least one incoming CFG path */
    bool out_param_live;      /* true for owner-out param T *_Owned *p until *p is cleared/taken */
    ZeusSourceLoc end_loc;
    const char *end_reason;
} OwnNode;

typedef struct ViewFieldSlot {
    uint32_t var_id;
    uint32_t field_idx;
    uint8_t kind;
    OwnMask root_mask;
    OwnMask pool_mask;
    OwnMask addr_target_mask;
    bool is_stack_root;
    ZeusSourceLoc end_loc;
    const char *end_reason;
} ViewFieldSlot;

typedef struct OwnState {
    ZeusArena *arena;
    uint32_t var_count;
    bool reachable;
    OwnNode *nodes; /* arena-allocated array of length var_count */
    ViewFieldSlot *views;
    uint32_t view_cnt;
    uint32_t view_cap;
    DynEmptySlot *dyn_empty;
    uint32_t dyn_empty_cnt;
    uint32_t dyn_empty_cap;
} OwnState;

typedef struct ExprVal {
    uint8_t kind;
    const char *maker;
    OwnMask root_mask;
    OwnMask pool_mask;
    OwnMask addr_target_mask;
    FieldSlice slice;
    bool is_stack_root;
    bool is_lifetime_bound_ret;
    bool is_null;
    bool is_until_next;
    bool is_pool_block;
    bool is_fresh_zeroed;
    bool from_take;
    int32_t realloc_from_var;
    bool realloc_src_was_null;
    int32_t realloc_field_root;
    int32_t inits_on_zero_root;
    bool is_field_cursor;
    OwnFieldBits realloc_field_mask;
    bool is_compound_lit;
    bool is_move_ret;         /* C7.2b: fresh returned struct with _Owned fields moved to caller */
    OwnFieldBits init_owned_bits;
    OwnFieldBits init_empty_bits;
    bool has_live_owned;
    bool init_overflow;
} ExprVal;

typedef struct OwnCtx {
    ScContext *sc;
    const ScCfg *cfg;
    bool emit_diags;
    OwnState *scratch[SC_OWN_MAX_SCRATCH];
    uint32_t branch_depth;
} OwnCtx;

typedef struct LvalPath {
    const ZeusExpr *root_expr;
    const ZeusType *root_ty;
    uint64_t byte_offset;
    bool exact_offset;
    bool has_const_base;
} LvalPath;

/* ---------- Dynamic SBO Bitset Helpers (C10.2) ---------- */

static inline uint64_t own_mask_word(const OwnMask *m, uint32_t wi) {
    if (wi < SC_OWN_INLINE_WORDS) { return m->inl[wi]; }
    uint32_t ei = wi - SC_OWN_INLINE_WORDS;
    return (m->ext != NULL && ei < m->ext_words) ? m->ext[ei] : UINT64_C(0);
}

static void own_mask_clear(OwnMask *m) {
    memset(m, 0, sizeof(*m));
}

static bool own_mask_equal(const OwnMask *a, const OwnMask *b) {
    for (uint32_t i = 0u; i < SC_OWN_INLINE_WORDS; i++) {
        if (a->inl[i] != b->inl[i]) { return false; }
    }
    uint32_t max_e = a->ext_words > b->ext_words ? a->ext_words : b->ext_words;
    for (uint32_t i = 0u; i < max_e; i++) {
        uint64_t aw = (a->ext != NULL && i < a->ext_words) ? a->ext[i] : UINT64_C(0);
        uint64_t bw = (b->ext != NULL && i < b->ext_words) ? b->ext[i] : UINT64_C(0);
        if (aw != bw) { return false; }
    }
    return true;
}

static void own_mask_set(ZeusArena *arena, OwnMask *m, uint32_t id) {
    if (id >= SC_OWN_SANITY_MAX_VARS) { return; }
    uint32_t wi = id >> 6u;
    uint64_t bit = UINT64_C(1) << (id & 63u);
    if (wi < SC_OWN_INLINE_WORDS) {
        m->inl[wi] |= bit;
        return;
    }
    if (arena == NULL) { return; }
    uint32_t ei = wi - SC_OWN_INLINE_WORDS;
    if (m->ext != NULL && ei < m->ext_words && (m->ext[ei] & bit) != 0u) {
        return;
    }
    uint32_t nw = (ei + 1u > m->ext_words) ? (ei + 1u) : m->ext_words;
    uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, nw);
    if (m->ext != NULL && m->ext_words > 0u) {
        memcpy(ne, m->ext, sizeof(uint64_t) * m->ext_words);
    }
    ne[ei] |= bit;
    m->ext = ne;
    m->ext_words = nw;
}

static bool own_mask_test(const OwnMask *m, uint32_t id) {
    if (id >= SC_OWN_SANITY_MAX_VARS) { return false; }
    return ((own_mask_word(m, id >> 6u) >> (id & 63u)) & UINT64_C(1)) != 0u;
}

static bool own_mask_any(const OwnMask *m) {
    for (uint32_t i = 0u; i < SC_OWN_INLINE_WORDS; i++) {
        if (m->inl[i] != 0u) { return true; }
    }
    if (m->ext != NULL) {
        for (uint32_t i = 0u; i < m->ext_words; i++) {
            if (m->ext[i] != 0u) { return true; }
        }
    }
    return false;
}

static bool own_mask_intersects(const OwnMask *a, const OwnMask *b) {
    for (uint32_t i = 0u; i < SC_OWN_INLINE_WORDS; i++) {
        if ((a->inl[i] & b->inl[i]) != 0u) { return true; }
    }
    if (a->ext != NULL && b->ext != NULL) {
        uint32_t lim = a->ext_words < b->ext_words ? a->ext_words : b->ext_words;
        for (uint32_t i = 0u; i < lim; i++) {
            if ((a->ext[i] & b->ext[i]) != 0u) { return true; }
        }
    }
    return false;
}

static bool own_mask_union_inplace(ZeusArena *arena, OwnMask *dst, const OwnMask *src) {
    bool changed = false;
    for (uint32_t i = 0u; i < SC_OWN_INLINE_WORDS; i++) {
        uint64_t nw = dst->inl[i] | src->inl[i];
        if (nw != dst->inl[i]) {
            dst->inl[i] = nw;
            changed = true;
        }
    }
    if (src->ext != NULL && src->ext_words > 0u && arena != NULL) {
        bool ext_chg = false;
        for (uint32_t i = 0u; i < src->ext_words; i++) {
            uint64_t dw = (dst->ext != NULL && i < dst->ext_words) ? dst->ext[i] : UINT64_C(0);
            if ((dw | src->ext[i]) != dw) { ext_chg = true; break; }
        }
        if (ext_chg) {
            changed = true;
            uint32_t nw = dst->ext_words > src->ext_words ? dst->ext_words : src->ext_words;
            uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, nw);
            for (uint32_t i = 0u; i < nw; i++) {
                uint64_t dw = (dst->ext != NULL && i < dst->ext_words) ? dst->ext[i] : UINT64_C(0);
                uint64_t sw = (i < src->ext_words) ? src->ext[i] : UINT64_C(0);
                ne[i] = dw | sw;
            }
            dst->ext = ne;
            dst->ext_words = nw;
        }
    }
    return changed;
}

static OwnMask own_mask_union(ZeusArena *arena, const OwnMask *a, const OwnMask *b) {
    OwnMask r = *a;
    (void)own_mask_union_inplace(arena, &r, b);
    return r;
}

static OwnMask own_mask_single(ZeusArena *arena, uint32_t id) {
    OwnMask r;
    own_mask_clear(&r);
    own_mask_set(arena, &r, id);
    return r;
}

static bool own_mask_is_singleton(const OwnMask *m, uint32_t *out_id) {
    uint32_t found = 0u;
    uint32_t fid = 0u;
    uint32_t nw = SC_OWN_INLINE_WORDS + m->ext_words;
    for (uint32_t wi = 0u; wi < nw; wi++) {
        uint64_t v = own_mask_word(m, wi);
        if (v == 0u) { continue; }
        if ((v & (v - 1u)) != 0u) { return false; }
        if (found > 0u) { return false; }
        found = 1u;
        uint32_t bit = 0u;
        while ((v & UINT64_C(1)) == 0u) {
            v >>= 1u;
            bit++;
        }
        fid = (wi << 6u) | bit;
    }
    if (found == 1u) {
        if (out_id != NULL) { *out_id = fid; }
        return true;
    }
    return false;
}

static void own_state_alloc(ZeusArena *arena, OwnState *s, uint32_t var_count) {
    memset(s, 0, sizeof(*s));
    s->arena = arena;
    s->var_count = var_count;
    if (var_count > 0u) {
        s->nodes = ZEUS_ARENA_NEW_ARRAY(arena, OwnNode, var_count);
    }
}

static void own_state_ensure_views(OwnState *s, uint32_t need) {
    if (need <= s->view_cap) { return; }
    uint32_t nc = s->view_cap != 0u ? (s->view_cap * 2u) : 16u;
    while (nc < need) { nc *= 2u; }
    ViewFieldSlot *nv = ZEUS_ARENA_NEW_ARRAY(s->arena, ViewFieldSlot, nc);
    if (s->view_cnt > 0u && s->views != NULL) {
        memcpy(nv, s->views, sizeof(ViewFieldSlot) * s->view_cnt);
    }
    s->views = nv;
    s->view_cap = nc;
}

static void own_state_ensure_dyn_empty(OwnState *s, uint32_t need) {
    if (need <= s->dyn_empty_cap) { return; }
    uint32_t nc = s->dyn_empty_cap != 0u ? (s->dyn_empty_cap * 2u) : 8u;
    while (nc < need) { nc *= 2u; }
    DynEmptySlot *nd = ZEUS_ARENA_NEW_ARRAY(s->arena, DynEmptySlot, nc);
    if (s->dyn_empty_cnt > 0u && s->dyn_empty != NULL) {
        memcpy(nd, s->dyn_empty, sizeof(DynEmptySlot) * s->dyn_empty_cnt);
    }
    s->dyn_empty = nd;
    s->dyn_empty_cap = nc;
}

static void own_state_copy(OwnState *dst, const OwnState *src, uint32_t var_count) {
    dst->reachable = src->reachable;
    dst->view_cnt = src->view_cnt;
    if (src->view_cnt > 0u) {
        own_state_ensure_views(dst, src->view_cnt);
        memcpy(dst->views, src->views, sizeof(ViewFieldSlot) * src->view_cnt);
    }
    dst->dyn_empty_cnt = src->dyn_empty_cnt;
    if (src->dyn_empty_cnt > 0u) {
        own_state_ensure_dyn_empty(dst, src->dyn_empty_cnt);
        memcpy(dst->dyn_empty, src->dyn_empty, sizeof(DynEmptySlot) * src->dyn_empty_cnt);
    }
    if (var_count > 0u && dst->nodes != NULL && src->nodes != NULL) {
        memcpy(dst->nodes, src->nodes, sizeof(OwnNode) * var_count);
    }
}

static bool dyn_empty_eq(const DynEmptySlot *a, const DynEmptySlot *b) {
    if (a->root_var != b->root_var || a->is_const_idx != b->is_const_idx ||
        a->arr_off != b->arr_off || a->field_off != b->field_off) {
        return false;
    }
    return a->is_const_idx ? (a->const_idx == b->const_idx) : (a->idx_var == b->idx_var);
}

static DynEmptySlot dyn_empty_make_const(uint32_t root_var, uint64_t byte_off) {
    DynEmptySlot k;
    memset(&k, 0, sizeof(k));
    k.root_var = root_var;
    k.const_idx = byte_off;
    k.is_const_idx = true;
    return k;
}

static bool dyn_empty_has(const OwnState *s, DynEmptySlot k) {
    for (uint32_t i = 0u; i < s->dyn_empty_cnt; i++) {
        if (dyn_empty_eq(&s->dyn_empty[i], &k)) { return true; }
    }
    return false;
}

static void dyn_empty_add(OwnState *s, DynEmptySlot k) {
    if (dyn_empty_has(s, k)) { return; }
    if (s->dyn_empty_cnt < 256u) {
        own_state_ensure_dyn_empty(s, s->dyn_empty_cnt + 1u);
        s->dyn_empty[s->dyn_empty_cnt++] = k;
    }
}

static void dyn_empty_remove(OwnState *s, DynEmptySlot k) {
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < s->dyn_empty_cnt; i++) {
        if (!dyn_empty_eq(&s->dyn_empty[i], &k)) {
            if (out != i) { s->dyn_empty[out] = s->dyn_empty[i]; }
            out++;
        }
    }
    s->dyn_empty_cnt = out;
}

static void dyn_empty_kill_var(OwnState *s, uint32_t vid) {
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < s->dyn_empty_cnt; i++) {
        bool idx_hit = !s->dyn_empty[i].is_const_idx && s->dyn_empty[i].idx_var == vid;
        if (s->dyn_empty[i].root_var != vid && !idx_hit) {
            if (out != i) { s->dyn_empty[out] = s->dyn_empty[i]; }
            out++;
        }
    }
    s->dyn_empty_cnt = out;
}

static void dyn_empty_kill_mask(OwnState *s, const OwnMask *m) {
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < s->dyn_empty_cnt; i++) {
        bool idx_hit = !s->dyn_empty[i].is_const_idx && own_mask_test(m, s->dyn_empty[i].idx_var);
        if (!own_mask_test(m, s->dyn_empty[i].root_var) && !idx_hit) {
            if (out != i) { s->dyn_empty[out] = s->dyn_empty[i]; }
            out++;
        }
    }
    s->dyn_empty_cnt = out;
}

static OwnState *own_acquire_scratch(OwnCtx *oc, uint32_t depth) {
    if (depth >= SC_OWN_MAX_SCRATCH) { return NULL; }
    if (oc->scratch[depth] == NULL) {
        oc->scratch[depth] = ZEUS_ARENA_NEW(oc->sc->arena, OwnState);
        own_state_alloc(oc->sc->arena, oc->scratch[depth], oc->cfg->var_count);
    }
    return oc->scratch[depth];
}

/* ---------- Helpers for Aggregate _Owned Field Bitmasks & Deallocator Families ---------- */

static const ZeusType *unwrap_struct_target(const ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    if (ty->kind == TY_PTR && ty->base != NULL && ty->base->kind == TY_STRUCT) {
        return ty->base->canon != NULL ? ty->base->canon : ty->base;
    }
    if (ty->kind == TY_STRUCT) {
        return ty->canon != NULL ? ty->canon : ty;
    }
    return NULL;
}

typedef struct FieldBitsBuild {
    uint64_t inl[SC_OWN_FIELD_INLINE_WORDS];
    uint64_t *ext;
    uint32_t ext_words;
    uint32_t ext_cap;
    ZeusArena *arena;
} FieldBitsBuild;

static void fbb_set(FieldBitsBuild *b, uint32_t bit) {
    uint32_t wi = bit >> 6u;
    uint64_t mask = UINT64_C(1) << (bit & 63u);
    if (wi < SC_OWN_FIELD_INLINE_WORDS) {
        b->inl[wi] |= mask;
        return;
    }
    if (b->arena == NULL) { return; }
    uint32_t ei = wi - SC_OWN_FIELD_INLINE_WORDS;
    if (ei >= b->ext_cap) {
        uint32_t nc = b->ext_cap != 0u ? (b->ext_cap * 2u) : 16u;
        while (nc <= ei) { nc *= 2u; }
        uint64_t *ne = ZEUS_ARENA_NEW_ARRAY(b->arena, uint64_t, nc);
        if (b->ext != NULL && b->ext_words > 0u) {
            memcpy(ne, b->ext, sizeof(uint64_t) * b->ext_words);
        }
        b->ext = ne;
        b->ext_cap = nc;
    }
    if (ei + 1u > b->ext_words) { b->ext_words = ei + 1u; }
    b->ext[ei] |= mask;
}

static OwnFieldBits fbb_finish(const FieldBitsBuild *b) {
    OwnFieldBits out;
    memcpy(out.inl, b->inl, sizeof(out.inl));
    out.ext = b->ext;
    out.ext_words = b->ext_words;
    return out;
}

static void collect_owned_mask_rec(const ZeusType *ty, uint64_t base_off,
                                   uint64_t find_off, bool want_find,
                                   uint32_t *bit_cur, FieldBitsBuild *mask,
                                   int32_t *out_bit, bool *overflow,
                                   bool *out_in_sym_arr, uint32_t depth) {
    if (ty == NULL) { return; }
    if (depth > 32u) {
        if (overflow != NULL) { *overflow = true; }
        return;
    }
    if (ty->canon != NULL) { ty = ty->canon; }
    if (sc_type_is_owned(ty)) {
        if (*bit_cur < SC_OWN_SANITY_MAX_FIELDS) {
            if (mask != NULL) { fbb_set(mask, *bit_cur); }
            if (want_find && base_off == find_off && out_bit != NULL && *out_bit < 0) {
                *out_bit = (int32_t)(*bit_cur);
            }
            (*bit_cur)++;
        } else if (overflow != NULL) {
            *overflow = true;
        }
        return;
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            uint64_t foff = 0u;
            if (!zeus_add_u64(base_off, f->offset, &foff)) {
                if (overflow != NULL) { *overflow = true; }
                return;
            }
            collect_owned_mask_rec(f->type, foff, find_off, want_find,
                                   bit_cur, mask, out_bit, overflow, out_in_sym_arr, depth + 1u);
        }
        return;
    }
    if (ty->kind == TY_ARRAY && ty->base != NULL &&
        sc_type_contains_owned(ty->base, depth + 1u)) {
        if (ty->is_incomplete || ty->array_len == 0u || ty->base->size == 0u ||
            ty->array_len >= SC_OWN_SANITY_MAX_FIELDS) {
            if (overflow != NULL) { *overflow = true; }
            if (ty->array_len >= SC_OWN_SANITY_MAX_FIELDS) {
                *bit_cur = SC_OWN_SANITY_MAX_FIELDS;
            }
            return;
        }
        /* P1-9 (ZEUS-045): Model large fixed-size _Owned arrays symbolically using one
         * representative element's bit(s) instead of array_len flattened bits. */
        if (ty->array_len > SC_OWN_SYM_ARRAY_THRESH) {
            uint64_t arr_bytes = 0u;
            uint64_t arr_end = 0u;
            if (!zeus_mul_u64(ty->array_len, ty->base->size, &arr_bytes) ||
                !zeus_add_u64(base_off, arr_bytes, &arr_end)) {
                if (overflow != NULL) { *overflow = true; }
                return;
            }
            bool want_here = want_find && find_off >= base_off && find_off < arr_end;
            uint64_t sub_find = want_here ? ((find_off - base_off) % ty->base->size) : 0u;
            int32_t prev_bit = (out_bit != NULL) ? *out_bit : -1;
            collect_owned_mask_rec(ty->base, 0u, sub_find, want_here,
                                   bit_cur, mask, out_bit, overflow, out_in_sym_arr, depth + 1u);
            if (want_here && out_bit != NULL && *out_bit >= 0 && *out_bit != prev_bit &&
                out_in_sym_arr != NULL) {
                *out_in_sym_arr = true;
            }
            return;
        }
        for (uint64_t i = 0u; i < ty->array_len; i++) {
            uint64_t elem_off = 0u;
            uint64_t eoff = 0u;
            if (!zeus_mul_u64(i, ty->base->size, &elem_off) ||
                !zeus_add_u64(base_off, elem_off, &eoff)) {
                if (overflow != NULL) { *overflow = true; }
                return;
            }
            collect_owned_mask_rec(ty->base, eoff, find_off, want_find,
                                   bit_cur, mask, out_bit, overflow, out_in_sym_arr, depth + 1u);
        }
    }
}

static OwnFieldBits type_owned_mask_ex(ZeusArena *arena, const ZeusType *ty, uint64_t find_off,
                                       bool want_find, int32_t *out_bit_idx, bool *out_overflow,
                                       bool *out_in_sym_arr) {
    FieldBitsBuild fb;
    memset(&fb, 0, sizeof(fb));
    fb.arena = arena;
    if (out_bit_idx != NULL) { *out_bit_idx = -1; }
    if (out_overflow != NULL) { *out_overflow = false; }
    if (out_in_sym_arr != NULL) { *out_in_sym_arr = false; }
    if (ty == NULL) { return fbits_zero(); }
    if (ty->kind != TY_STRUCT && ty->kind != TY_UNION && ty->kind != TY_ARRAY) {
        return fbits_zero();
    }
    uint32_t bit_cur = 0u;
    collect_owned_mask_rec(ty, 0u, find_off, want_find, &bit_cur,
                           arena != NULL ? &fb : NULL, out_bit_idx, out_overflow,
                           out_in_sym_arr, 0u);
    return fbb_finish(&fb);
}

static OwnFieldBits type_owned_mask(ZeusArena *arena, const ZeusType *ty, uint64_t find_off,
                                    bool want_find, int32_t *out_bit_idx, bool *out_overflow) {
    return type_owned_mask_ex(arena, ty, find_off, want_find, out_bit_idx, out_overflow, NULL);
}

static void collect_owned_submask_rec(const ZeusType *ty, uint64_t base_off,
                                      uint64_t sub_start, uint64_t sub_end,
                                      uint32_t *bit_cur, FieldBitsBuild *submask,
                                      uint32_t depth) {
    if (ty == NULL || depth > 32u) { return; }
    if (ty->canon != NULL) { ty = ty->canon; }
    if (sc_type_is_owned(ty)) {
        if (*bit_cur < SC_OWN_SANITY_MAX_FIELDS) {
            if (base_off >= sub_start && base_off < sub_end) {
                fbb_set(submask, *bit_cur);
            }
            (*bit_cur)++;
        }
        return;
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            uint64_t foff = 0u;
            if (!zeus_add_u64(base_off, f->offset, &foff)) { return; }
            collect_owned_submask_rec(f->type, foff, sub_start, sub_end,
                                      bit_cur, submask, depth + 1u);
        }
        return;
    }
    if (ty->kind == TY_ARRAY && ty->base != NULL &&
        sc_type_contains_owned(ty->base, depth + 1u)) {
        if (ty->is_incomplete || ty->array_len == 0u || ty->base->size == 0u ||
            ty->array_len >= SC_OWN_SANITY_MAX_FIELDS) {
            return;
        }
        if (ty->array_len > SC_OWN_SYM_ARRAY_THRESH) {
            uint64_t arr_bytes = 0u;
            uint64_t arr_end = 0u;
            if (!zeus_mul_u64(ty->array_len, ty->base->size, &arr_bytes) ||
                !zeus_add_u64(base_off, arr_bytes, &arr_end)) {
                return;
            }
            if (sub_start <= base_off && sub_end >= arr_end) {
                collect_owned_submask_rec(ty->base, 0u, 0u, ty->base->size,
                                          bit_cur, submask, depth + 1u);
            } else {
                collect_owned_submask_rec(ty->base, 0u, 0u, 0u,
                                          bit_cur, submask, depth + 1u);
            }
            return;
        }
        for (uint64_t i = 0u; i < ty->array_len; i++) {
            uint64_t elem_off = 0u;
            uint64_t eoff = 0u;
            if (!zeus_mul_u64(i, ty->base->size, &elem_off) ||
                !zeus_add_u64(base_off, elem_off, &eoff)) {
                return;
            }
            collect_owned_submask_rec(ty->base, eoff, sub_start, sub_end,
                                      bit_cur, submask, depth + 1u);
        }
    }
}

static OwnFieldBits type_owned_submask(ZeusArena *arena, const ZeusType *ty,
                                       uint64_t sub_start, uint64_t sub_end) {
    FieldBitsBuild fb;
    memset(&fb, 0, sizeof(fb));
    fb.arena = arena;
    if (ty == NULL) { return fbits_zero(); }
    uint32_t bit_cur = 0u;
    collect_owned_submask_rec(ty, 0u, sub_start, sub_end, &bit_cur, &fb, 0u);
    return fbb_finish(&fb);
}

static const char *collect_owned_field_name_rec(const ZeusType *ty, const char *cur_name,
                                                uint32_t target_bit, uint32_t *bit_cur,
                                                uint32_t depth) {
    if (ty == NULL || depth > 32u) { return NULL; }
    if (ty->canon != NULL) { ty = ty->canon; }
    if (sc_type_is_owned(ty)) {
        if (*bit_cur == target_bit) {
            return cur_name != NULL ? cur_name : "<field>";
        }
        (*bit_cur)++;
        return NULL;
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            const char *fn = (f->name.ptr != NULL && f->name.ptr[0] != '\0')
                                 ? f->name.ptr : cur_name;
            const char *res = collect_owned_field_name_rec(f->type, fn, target_bit,
                                                           bit_cur, depth + 1u);
            if (res != NULL) { return res; }
        }
        return NULL;
    }
    if (ty->kind == TY_ARRAY && ty->base != NULL &&
        sc_type_contains_owned(ty->base, depth + 1u)) {
        if (ty->is_incomplete || ty->array_len == 0u || ty->array_len >= SC_OWN_SANITY_MAX_FIELDS) {
            return NULL;
        }
        uint64_t n_iter = (ty->array_len > SC_OWN_SYM_ARRAY_THRESH) ? 1u : ty->array_len;
        for (uint64_t i = 0u; i < n_iter; i++) {
            const char *en = cur_name != NULL ? cur_name : "<element>";
            const char *res = collect_owned_field_name_rec(ty->base, en, target_bit,
                                                           bit_cur, depth + 1u);
            if (res != NULL) { return res; }
        }
    }
    return NULL;
}

static const char *type_owned_field_name(const ZeusType *ty, uint32_t bit_idx) {
    uint32_t bit_cur = 0u;
    const char *r = collect_owned_field_name_rec(ty, NULL, bit_idx, &bit_cur, 0u);
    return r != NULL ? r : "<field>";
}

static bool expr_const_u64(const ZeusExpr *e, uint64_t *out, uint32_t depth);

static bool extract_lval_path(const ZeusExpr *lv, LvalPath *out) {
    memset(out, 0, sizeof(*out));
    out->exact_offset = true;
    uint32_t steps = 0u;
    while (lv != NULL && steps < 64u) {
        steps++;
        if (lv->kind == EXPR_CAST && lv->cast.is_implicit) {
            lv = lv->cast.operand;
            continue;
        }
        if (lv->kind == EXPR_MEMBER) {
            const ZeusExpr *base = lv->member.base;
            if (base != NULL && base->type != NULL) {
                const ZeusType *bt = lv->member.is_arrow ? base->type->base : base->type;
                if (bt != NULL && bt->is_const) { out->has_const_base = true; }
            }
            uint64_t noff = 0u;
            if (!zeus_add_u64(out->byte_offset, lv->member.total_offset, &noff)) {
                out->exact_offset = false;
            } else {
                out->byte_offset = noff;
            }
            if (lv->member.is_arrow) {
                out->root_expr = base;
                out->root_ty = base != NULL ? unwrap_struct_target(base->type) : NULL;
                return out->root_ty != NULL;
            }
            lv = base;
            continue;
        }
        if (lv->kind == EXPR_UNARY && lv->unary.op == UN_DEREF &&
            lv->unary.operand != NULL && lv->unary.operand->kind == EXPR_BINARY &&
            lv->unary.operand->binary.op == BIN_ADD) {
            const ZeusExpr *bl = lv->unary.operand->binary.lhs;
            const ZeusExpr *br = lv->unary.operand->binary.rhs;
            const ZeusExpr *ptr_side = NULL;
            const ZeusExpr *idx_side = NULL;
            if (bl != NULL && bl->type != NULL && bl->type->kind == TY_PTR) {
                ptr_side = bl;
                idx_side = br;
            } else if (br != NULL && br->type != NULL && br->type->kind == TY_PTR) {
                ptr_side = br;
                idx_side = bl;
            }
            if (ptr_side != NULL) {
                const ZeusExpr *arr_e = ptr_side;
                while (arr_e != NULL && arr_e->kind == EXPR_CAST && arr_e->cast.is_implicit) {
                    arr_e = arr_e->cast.operand;
                }
                if (arr_e != NULL && arr_e->kind == EXPR_UNARY &&
                    arr_e->unary.op == UN_ADDR && arr_e->unary.is_decay) {
                    arr_e = arr_e->unary.operand;
                }
                if (arr_e != NULL && arr_e->type != NULL &&
                    (arr_e->type->kind == TY_ARRAY || arr_e->type->kind == TY_VECTOR)) {
                    uint64_t eoff = 0u;
                    uint64_t noff = 0u;
                    if (expr_const_u64(idx_side, &eoff, 0u) &&
                        zeus_add_u64(out->byte_offset, eoff, &noff)) {
                        out->byte_offset = noff;
                    } else {
                        out->exact_offset = false;
                    }
                    lv = arr_e;
                    continue;
                }
            }
        }
        break;
    }
    if (lv == NULL) { return false; }
    out->root_expr = lv;
    if (lv->type != NULL) {
        if (lv->type->kind == TY_ARRAY || lv->type->kind == TY_VECTOR) {
            out->root_ty = lv->type;
        } else {
            out->root_ty = unwrap_struct_target(lv->type);
        }
    }
    return out->root_ty != NULL;
}

static bool is_owner_out_param_type(const ZeusType *ty) {
    return ty != NULL && ty->kind == TY_PTR && ty->base != NULL &&
           ty->base->kind == TY_PTR && sc_type_is_owned(ty->base);
}

static const char *type_owned_family(const ZeusType *ty) {
    if (ty == NULL) { return "free"; }
    if (ty->safec != NULL && ty->safec->owned_by_fn.ptr != NULL) {
        return ty->safec->owned_by_fn.ptr;
    }
    return "free";
}

static bool expr_const_i64(const ZeusExpr *e, int64_t *out_val) {
    if (e == NULL) { return false; }
    while (e != NULL && e->kind == EXPR_CAST) { e = e->cast.operand; }
    if (e == NULL) { return false; }
    if (e->kind == EXPR_INT_LIT) {
        *out_val = (int64_t)e->int_val;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG) {
        int64_t inner = 0;
        if (expr_const_i64(e->unary.operand, &inner)) {
            *out_val = -(int64_t)((uint64_t)inner);
            return true;
        }
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_POS) {
        return expr_const_i64(e->unary.operand, out_val);
    }
    return false;
}

static bool expr_is_owned_sentinel(const ZeusExpr *e, const ZeusType *dst_ty) {
    if (!sc_type_is_owned_handle(dst_ty)) { return false; }
    int64_t cv = 0;
    if (!expr_const_i64(e, &cv)) { return false; }
    int64_t sent = dst_ty->safec->owned_sentinel;
    if (cv == sent) { return true; }
    if (sent == -1 && cv < 0) { return true; }
    return false;
}

static const char *callee_alloc_family(const ScContext *sc, const ZeusFunc *cf) {
    if (cf == NULL) { return NULL; }
    if (cf->safec != NULL && cf->safec->has_dealloc && cf->safec->dealloc_fn.ptr != NULL) {
        return cf->safec->dealloc_fn.ptr;
    }
    if (cf->type != NULL && cf->type->ret != NULL && sc_type_is_owned(cf->type->ret)) {
        return type_owned_family(cf->type->ret);
    }
    if (cf->name.ptr != NULL && sc != NULL && sc->user_contracts != NULL) {
        const ZeusSafeCUserContract *uc =
            zeus_safec_user_contract_find(sc->user_contracts, cf->name.ptr);
        if (uc != NULL && uc->owned_by_fn.ptr != NULL) {
            return uc->owned_by_fn.ptr;
        }
    }
    if (cf->name.ptr != NULL) {
        const char *fam = sc_libc_dealloc_family(cf->name.ptr);
        if (fam != NULL) { return fam; }
    }
    if (cf->safec != NULL && cf->safec->is_malloc_attr) {
        return "free";
    }
    return NULL;
}

static bool callee_is_deallocator(const ScContext *sc, const ZeusFunc *cf, const char **out_family,
                                  uint32_t *out_arg_idx) {
    if (cf == NULL || cf->name.ptr == NULL) { return false; }
    const char *n = cf->name.ptr;
    if (strcmp(n, "free") == 0 || strcmp(n, "fclose") == 0 ||
        strcmp(n, "pclose") == 0 || strcmp(n, "closedir") == 0) {
        *out_family = n;
        *out_arg_idx = 0u;
        return true;
    }
    if (sc != NULL && sc->user_contracts != NULL) {
        const ZeusSafeCUserContract *uc = zeus_safec_user_contract_find(sc->user_contracts, n);
        if (uc != NULL && uc->is_dealloc) {
            *out_family = n;
            *out_arg_idx = uc->dealloc_arg_idx;
            return true;
        }
    }
    /* Any function named in _Owned_by(f) or malloc(f, idx) or taking an _Owned param */
    if (sc != NULL && sc->dealloc_func_count > 0u) {
        for (uint32_t di = 0u; di < sc->dealloc_func_count; di++) {
            const ZeusFunc *f = sc->dealloc_funcs[di];
            if (strcmp(f->safec->dealloc_fn.ptr, n) == 0) {
                *out_family = n;
                *out_arg_idx = f->safec->dealloc_arg_idx > 0u ? f->safec->dealloc_arg_idx - 1u : 0u;
                return true;
            }
        }
    }
    return false;
}

static bool families_match(const char *a, const char *b) {
    const char *fa = (a != NULL) ? a : "free";
    const char *fb = (b != NULL) ? b : "free";
    return strcmp(fa, fb) == 0;
}

static bool is_null_zero(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) { return true; }
    if (e->kind == EXPR_CAST) { return is_null_zero(e->cast.operand); }
    return false;
}

static void init_node_default(OwnNode *n) {
    memset(n, 0, sizeof(*n));
    n->awaits_var = -1;
    n->grew_var = -1;
    n->grew_field_root = -1;
    n->inits_on_zero_root = -1;
}

static void set_view_slot(OwnCtx *oc, OwnState *s, uint32_t vid, uint32_t fi,
                          uint8_t kind, const OwnMask *roots, const OwnMask *pools,
                          const OwnMask *addr_targets, bool is_stack_root,
                          ZeusSourceLoc loc) {
    uint32_t slot = s->view_cnt;
    for (uint32_t k = 0u; k < s->view_cnt; k++) {
        if (s->views[k].var_id == vid && s->views[k].field_idx == fi) {
            slot = k;
            break;
        }
    }
    if (slot == s->view_cnt) {
        own_state_ensure_views(s, s->view_cnt + 1u);
        s->view_cnt++;
    }
    (void)oc;
    (void)loc;
    memset(&s->views[slot], 0, sizeof(s->views[slot]));
    s->views[slot].var_id = vid;
    s->views[slot].field_idx = fi;
    s->views[slot].kind = kind;
    if (roots != NULL) { s->views[slot].root_mask = *roots; }
    if (pools != NULL) { s->views[slot].pool_mask = *pools; }
    if (addr_targets != NULL) { s->views[slot].addr_target_mask = *addr_targets; }
    s->views[slot].is_stack_root = is_stack_root;
}

static void merge_view_slot(OwnCtx *oc, OwnState *s, uint32_t vid, uint32_t fi,
                            uint8_t kind, const OwnMask *roots, const OwnMask *pools,
                            const OwnMask *addr_targets, bool is_stack_root,
                            ZeusSourceLoc loc) {
    for (uint32_t k = 0u; k < s->view_cnt; k++) {
        if (s->views[k].var_id == vid && s->views[k].field_idx == fi) {
            if (s->views[k].kind == OWN_STATIC && kind == OWN_BORROW) {
                s->views[k].kind = OWN_BORROW;
            }
            if (roots != NULL) { (void)own_mask_union_inplace(s->arena, &s->views[k].root_mask, roots); }
            if (pools != NULL) { (void)own_mask_union_inplace(s->arena, &s->views[k].pool_mask, pools); }
            if (addr_targets != NULL) {
                (void)own_mask_union_inplace(s->arena, &s->views[k].addr_target_mask, addr_targets);
            }
            if (is_stack_root) { s->views[k].is_stack_root = true; }
            return;
        }
    }
    set_view_slot(oc, s, vid, fi, kind, roots, pools, addr_targets, is_stack_root, loc);
}

static void clear_var_views(OwnState *s, uint32_t vid) {
    uint32_t out = 0u;
    for (uint32_t k = 0u; k < s->view_cnt; k++) {
        if (s->views[k].var_id != vid) {
            if (out != k) { s->views[out] = s->views[k]; }
            out++;
        }
    }
    s->view_cnt = out;
}

static void kill_borrows_of_root_slice_ex(OwnState *s, uint32_t var_count, uint32_t root_id,
                                          FieldSlice mut_slice, bool include_pool_blocks,
                                          bool kill_addr_ptrs, uint32_t skip_var,
                                          ZeusSourceLoc loc, const char *reason) {
    if (root_id >= var_count) { return; }
    for (uint32_t i = 0u; i < var_count; i++) {
        OwnNode *n = &s->nodes[i];
        if (i == root_id || i == skip_var) { continue; }
        if (n->kind == OWN_BORROW && own_mask_test(&n->root_mask, root_id)) {
            if (!(n->is_pool_block && !include_pool_blocks)) {
                uint32_t srid = 0u;
                bool disjoint = mut_slice.exact && n->slice.exact &&
                                own_mask_is_singleton(&n->root_mask, &srid) && srid == root_id &&
                                !field_slices_overlap(n->slice, mut_slice);
                if (!disjoint) {
                    n->kind = OWN_DEAD;
                    n->end_loc = loc;
                    n->end_reason = reason;
                }
            }
        }
        if (kill_addr_ptrs && n->kind == OWN_BORROW &&
            own_mask_test(&n->addr_target_mask, root_id)) {
            n->kind = OWN_DEAD;
            n->end_loc = loc;
            n->end_reason = reason;
        }
        if (include_pool_blocks && n->is_pool_block && own_mask_test(&n->pool_mask, root_id) &&
            n->kind != OWN_DEAD) {
            n->kind = OWN_DEAD;
            n->end_loc = loc;
            n->end_reason = reason;
        }
    }
    for (uint32_t i = 0u; i < s->view_cnt; i++) {
        if (s->views[i].kind != OWN_BORROW) { continue; }
        bool hit = own_mask_test(&s->views[i].root_mask, root_id) ||
                   (include_pool_blocks && own_mask_test(&s->views[i].pool_mask, root_id)) ||
                   (kill_addr_ptrs && own_mask_test(&s->views[i].addr_target_mask, root_id));
        if (hit) {
            s->views[i].kind = OWN_DEAD;
            s->views[i].end_loc = loc;
            s->views[i].end_reason = reason;
        }
    }
}

static void kill_borrows_of_root_slice(OwnState *s, uint32_t var_count, uint32_t root_id,
                                       FieldSlice mut_slice, bool include_pool_blocks,
                                       bool kill_addr_ptrs, ZeusSourceLoc loc,
                                       const char *reason) {
    kill_borrows_of_root_slice_ex(s, var_count, root_id, mut_slice, include_pool_blocks,
                                  kill_addr_ptrs, UINT32_MAX, loc, reason);
}

static void kill_borrows_of_root(OwnState *s, uint32_t var_count, uint32_t root_id,
                                 bool include_pool_blocks, bool kill_addr_ptrs,
                                 ZeusSourceLoc loc, const char *reason) {
    kill_borrows_of_root_slice(s, var_count, root_id, field_slice_whole(),
                               include_pool_blocks, kill_addr_ptrs, loc, reason);
}

static void kill_borrows_of_mask_slice_ex(OwnState *s, uint32_t var_count, const OwnMask *rmask,
                                          FieldSlice mut_slice, bool include_pool_blocks,
                                          bool kill_addr_ptrs, uint32_t skip_var,
                                          ZeusSourceLoc loc, const char *reason) {
    uint32_t srid = 0u;
    bool is_single = own_mask_is_singleton(rmask, &srid);
    FieldSlice eff = is_single ? mut_slice : field_slice_whole();
    for (uint32_t i = 0u; i < var_count; i++) {
        if (own_mask_test(rmask, i)) {
            kill_borrows_of_root_slice_ex(s, var_count, i, eff, include_pool_blocks,
                                          kill_addr_ptrs, skip_var, loc, reason);
        }
    }
}

/* ZEUS-045: Preserve a local borrowed struct pointer `st` across `_Take(st->arr[i])`,
 * `_Take(st->field)`, `st->arr[i] = ...`, and `st->field = ...` (matching ZEUS-039's
 * skip_var rule while still invalidating borrows derived from `st->arr[i]` / `st->field`). */
static uint32_t borrowed_struct_base_skip_var(const ZeusExpr *lv) {
    if (lv == NULL) { return UINT32_MAX; }
    const ZeusExpr *cur = lv;
    bool crossed_arrow = false;
    for (int depth = 0; depth < 16 && cur != NULL; depth++) {
        if (cur->kind == EXPR_CAST) { cur = cur->cast.operand; continue; }
        if (cur->kind == EXPR_MEMBER) {
            if (cur->member.is_arrow) { crossed_arrow = true; }
            cur = cur->member.base;
            continue;
        }
        if (cur->kind == EXPR_UNARY &&
            (cur->unary.op == UN_DEREF || (cur->unary.op == UN_ADDR && cur->unary.is_decay))) {
            cur = cur->unary.operand;
            continue;
        }
        if (cur->kind == EXPR_BINARY &&
            (cur->binary.op == BIN_ADD || cur->binary.op == BIN_SUB)) {
            if (cur->binary.lhs != NULL && cur->binary.lhs->type != NULL &&
                (cur->binary.lhs->type->kind == TY_PTR ||
                 cur->binary.lhs->type->kind == TY_ARRAY)) {
                cur = cur->binary.lhs;
                continue;
            }
            if (cur->binary.rhs != NULL && cur->binary.rhs->type != NULL &&
                (cur->binary.rhs->type->kind == TY_PTR ||
                 cur->binary.rhs->type->kind == TY_ARRAY)) {
                cur = cur->binary.rhs;
                continue;
            }
            break;
        }
        break;
    }
    if (!crossed_arrow || cur == NULL || cur->kind != EXPR_VAR || cur->var == NULL ||
        cur->var->static_global != NULL || cur->var->id >= SC_OWN_SANITY_MAX_VARS) {
        return UINT32_MAX;
    }
    const ZeusType *vt = cur->var->type;
    if (vt == NULL || vt->kind != TY_PTR || sc_type_is_owned(vt)) {
        return UINT32_MAX;
    }
    const ZeusType *pt = (vt->base != NULL && vt->base->canon != NULL) ? vt->base->canon : vt->base;
    if (pt == NULL || (pt->kind != TY_STRUCT && pt->kind != TY_UNION)) {
        return UINT32_MAX;
    }
    return cur->var->id;
}

static void kill_borrows_of_mask_slice(OwnState *s, uint32_t var_count, const OwnMask *rmask,
                                       FieldSlice mut_slice, bool include_pool_blocks,
                                       bool kill_addr_ptrs, ZeusSourceLoc loc,
                                       const char *reason) {
    kill_borrows_of_mask_slice_ex(s, var_count, rmask, mut_slice, include_pool_blocks,
                                  kill_addr_ptrs, UINT32_MAX, loc, reason);
}

static void kill_borrows_of_mask(OwnState *s, uint32_t var_count, const OwnMask *rmask,
                                 bool include_pool_blocks, bool kill_addr_ptrs,
                                 ZeusSourceLoc loc, const char *reason) {
    kill_borrows_of_mask_slice(s, var_count, rmask, field_slice_whole(),
                               include_pool_blocks, kill_addr_ptrs, loc, reason);
}

static void kill_until_next_call(OwnState *s, uint32_t var_count, ZeusSourceLoc loc) {
    for (uint32_t i = 0u; i < var_count; i++) {
        OwnNode *n = &s->nodes[i];
        if (n->kind == OWN_BORROW && n->is_until_next) {
            n->kind = OWN_DEAD;
            n->end_loc = loc;
            n->end_reason = "invalidated by subsequent non-pure call (_Until_next_call)";
        }
    }
}

static bool own_state_join(OwnState *dst, const OwnState *src, uint32_t var_count) {
    if (!src->reachable) { return false; }
    if (!dst->reachable) {
        own_state_copy(dst, src, var_count);
        return true;
    }
    bool changed = false;
    for (uint32_t i = 0u; i < var_count; i++) {
        OwnNode *d = &dst->nodes[i];
        const OwnNode *sn = &src->nodes[i];
        if (d->kind != sn->kind) {
            if (d->kind == OWN_NONE) {
                *d = *sn;
                changed = true;
            } else if (sn->kind == OWN_NONE) {
                /* keep d */
            } else if ((d->kind == OWN_BORROW || d->kind == OWN_STATIC) && sn->kind == OWN_DEAD) {
                d->kind = OWN_DEAD;
                d->end_loc = sn->end_loc;
                d->end_reason = sn->end_reason;
                changed = true;
            } else if (d->kind == OWN_STATIC && sn->kind == OWN_BORROW) {
                d->kind = OWN_BORROW;
                d->is_null = d->is_null && sn->is_null;
                (void)own_mask_union_inplace(dst->arena, &d->root_mask, &sn->root_mask);
                (void)own_mask_union_inplace(dst->arena, &d->pool_mask, &sn->pool_mask);
                (void)own_mask_union_inplace(dst->arena, &d->addr_target_mask, &sn->addr_target_mask);
                d->is_stack_root = d->is_stack_root || sn->is_stack_root;
                d->is_until_next = d->is_until_next || sn->is_until_next;
                d->is_pool_block = d->is_pool_block || sn->is_pool_block;
                d->slice = sn->slice;
                changed = true;
            } else if (d->kind == OWN_BORROW && sn->kind == OWN_STATIC) {
                if (d->is_null && !sn->is_null) {
                    d->is_null = false;
                    changed = true;
                }
            } else if (d->kind == OWN_OWN && sn->kind == OWN_DEAD) {
                if (!d->is_null) {
                    if (!d->maybe_dead) {
                        d->maybe_dead = true;
                        d->end_loc = sn->end_loc;
                        d->end_reason = sn->end_reason;
                        changed = true;
                    }
                } else {
                    d->kind = OWN_DEAD;
                    d->end_loc = sn->end_loc;
                    d->end_reason = sn->end_reason;
                    changed = true;
                }
            } else if (d->kind == OWN_DEAD && sn->kind == OWN_OWN && !sn->is_null) {
                ZeusSourceLoc dloc = d->end_loc;
                const char *dreason = d->end_reason;
                d->kind = OWN_OWN;
                d->is_null = false;
                d->maker = sn->maker;
                d->maybe_dead = true;
                d->end_loc = dloc;
                d->end_reason = dreason;
                changed = true;
            }
        } else {
            bool d_had_roots = own_mask_any(&d->root_mask);
            bool sn_had_roots = own_mask_any(&sn->root_mask);
            if (d->grew_field_root != sn->grew_field_root) {
                d->grew_field_root = -1;
                fbits_clear(&d->grew_field_mask);
            }
            if (d->inits_on_zero_root != sn->inits_on_zero_root) {
                d->inits_on_zero_root = -1;
            }
            if (own_mask_union_inplace(dst->arena, &d->root_mask, &sn->root_mask)) {
                changed = true;
            }
            if (own_mask_union_inplace(dst->arena, &d->pool_mask, &sn->pool_mask)) {
                changed = true;
            }
            if (own_mask_union_inplace(dst->arena, &d->addr_target_mask, &sn->addr_target_mask)) {
                changed = true;
            }
            if (sn->is_pool_block && !d->is_pool_block) {
                d->is_pool_block = true;
                changed = true;
            }
            if (sn->maybe_dead && !d->maybe_dead) {
                d->maybe_dead = true;
                d->end_loc = sn->end_loc;
                d->end_reason = sn->end_reason;
                changed = true;
            }
            if (sn->out_param_live && !d->out_param_live) {
                d->out_param_live = true;
                changed = true;
            }
            if (sn->has_untracked_owned && !d->has_untracked_owned) {
                d->has_untracked_owned = true;
                changed = true;
            }
            if (d->is_null && !sn->is_null) {
                d->is_null = false;
                changed = true;
            }
            if (fbits_and_inplace(dst->arena, &d->empty_bits, &sn->empty_bits)) {
                changed = true;
            }
            if (d->is_stack_root != (d->is_stack_root || sn->is_stack_root)) {
                d->is_stack_root = true;
                changed = true;
            }
            if (d->is_until_next != (d->is_until_next || sn->is_until_next)) {
                d->is_until_next = true;
                changed = true;
            }
            /* ZEUS-051: Joining a NULL/rootless branch (`rt = NULL`) with an exact
             * struct-field borrow (`rt = a->rt`) must preserve the exact FieldSlice so
             * distinct extracted pointer fields (`a->rt` vs `a->snap`) stay disjoint
             * under [SC0016] after `if (a != NULL)` joins! */
            FieldSlice jsl;
            if (!d_had_roots && sn_had_roots) {
                jsl = sn->slice;
            } else if (d_had_roots && !sn_had_roots) {
                jsl = d->slice;
            } else {
                jsl = field_slice_join(d->slice, sn->slice);
            }
            if (jsl.exact != d->slice.exact || jsl.is_substruct != d->slice.is_substruct ||
                jsl.off != d->slice.off || jsl.size != d->slice.size) {
                d->slice = jsl;
                changed = true;
            }
        }
    }
    for (uint32_t j = 0u; j < src->view_cnt; j++) {
        const ViewFieldSlot *sv = &src->views[j];
        bool matched = false;
        for (uint32_t i = 0u; i < dst->view_cnt; i++) {
            ViewFieldSlot *dv = &dst->views[i];
            if (dv->var_id == sv->var_id && dv->field_idx == sv->field_idx) {
                matched = true;
                if ((dv->kind == OWN_BORROW || dv->kind == OWN_STATIC) && sv->kind == OWN_DEAD) {
                    dv->kind = OWN_DEAD;
                    dv->end_loc = sv->end_loc;
                    dv->end_reason = sv->end_reason;
                    changed = true;
                } else if (dv->kind == OWN_STATIC && sv->kind == OWN_BORROW) {
                    dv->kind = OWN_BORROW;
                    changed = true;
                }
                if (own_mask_union_inplace(dst->arena, &dv->root_mask, &sv->root_mask)) {
                    changed = true;
                }
                if (own_mask_union_inplace(dst->arena, &dv->pool_mask, &sv->pool_mask)) {
                    changed = true;
                }
                if (own_mask_union_inplace(dst->arena, &dv->addr_target_mask, &sv->addr_target_mask)) {
                    changed = true;
                }
                if (sv->is_stack_root && !dv->is_stack_root) {
                    dv->is_stack_root = true;
                    changed = true;
                }
                break;
            }
        }
        if (!matched) {
            own_state_ensure_views(dst, dst->view_cnt + 1u);
            dst->views[dst->view_cnt++] = *sv;
            changed = true;
        }
    }
    /* Must-empty intersection for dynamically indexed _Owned slots */
    {
        uint32_t out = 0u;
        for (uint32_t i = 0u; i < dst->dyn_empty_cnt; i++) {
            if (dyn_empty_has(src, dst->dyn_empty[i])) {
                if (out != i) { dst->dyn_empty[out] = dst->dyn_empty[i]; }
                out++;
            } else {
                changed = true;
            }
        }
        dst->dyn_empty_cnt = out;
    }
    return changed;
}

static void check_struct_fields_empty(OwnCtx *oc, const OwnNode *n, const ZeusType *agg_ty,
                                      ZeusSourceLoc loc, const char *action) {
    if (!oc->emit_diags || agg_ty == NULL) { return; }
    if (n->has_untracked_owned) {
        (void)sc_errorf(oc->sc, 4u, loc, false,
                        "reduce _Owned fields/elements per aggregate below the Safe C tracking limit",
                        "memory leak: aggregate '%s' has untracked _Owned fields/elements on %s",
                        (agg_ty->kind == TY_STRUCT && agg_ty->tag.ptr != NULL)
                            ? agg_ty->tag.ptr : "<aggregate>",
                        action);
        return;
    }
    if (!fbits_any(&n->owned_bits)) { return; }
    int32_t first_leaked = fbits_first_live(&n->owned_bits, &n->empty_bits);
    if (first_leaked < 0) { return; }
    const char *fname = type_owned_field_name(agg_ty, (uint32_t)first_leaked);
    (void)sc_errorf(oc->sc, 4u, loc, false,
                    "free or _Take() every _Owned field/element before freeing or exiting",
                    "memory leak: _Owned field '%s' of %s '%s' is not empty on %s",
                    fname,
                    agg_ty->kind == TY_ARRAY ? "array" : "struct",
                    (agg_ty->kind == TY_STRUCT && agg_ty->tag.ptr != NULL)
                        ? agg_ty->tag.ptr : "<anon>",
                    action);
}

static void check_var_leak(OwnCtx *oc, OwnState *s, const ZeusVar *v, ZeusSourceLoc loc,
                           const char *when_str) {
    if (v == NULL || v->static_global != NULL || v->id >= s->var_count) { return; }
    OwnNode *n = &s->nodes[v->id];
    if (v->type != NULL && sc_type_is_owned(v->type)) {
        if (n->kind == OWN_OWN && !n->is_null && oc->emit_diags) {
            if (sc_type_is_owned_handle(v->type)) {
                const char *dtor = type_owned_family(v->type);
                bool is_ow = (strcmp(when_str, "overwrite") == 0);
                (void)sc_errorf(oc->sc, is_ow ? 6u : 4u, loc, false,
                                "consume the handle with its destructor, return it, or move with _Take()",
                                "%s: _Owned(%s) handle '%s' is still live on %s",
                                is_ow ? "handle overwrite leak" : "resource leak",
                                dtor, v->name.ptr != NULL ? v->name.ptr : "", when_str);
            } else {
                (void)sc_errorf(oc->sc, 3u, loc, false,
                                "free it, return it, or explicitly discard with (void)_Take(p)",
                                "memory leak: _Owned variable '%s' is still live on %s",
                                v->name.ptr != NULL ? v->name.ptr : "", when_str);
            }
        }
    } else if (v->type != NULL && v->type->kind == TY_STRUCT) {
        const ZeusType *st = unwrap_struct_target(v->type);
        if (st != NULL && (fbits_any(&n->owned_bits) || n->has_untracked_owned)) {
            check_struct_fields_empty(oc, n, st, loc, when_str);
        }
    } else if (v->type != NULL && v->type->kind == TY_ARRAY) {
        if (fbits_any(&n->owned_bits) || n->has_untracked_owned) {
            check_struct_fields_empty(oc, n, v->type, loc, when_str);
        }
    }
}

static OwnMask expr_root_mask(const OwnState *s, const ZeusExpr *e);

static const ZeusVar *unwrap_subscript_index_var(const ZeusExpr *idx_side) {
    while (idx_side != NULL && idx_side->kind == EXPR_CAST) {
        idx_side = idx_side->cast.operand;
    }
    if (idx_side != NULL && idx_side->kind == EXPR_BINARY && idx_side->binary.op == BIN_MUL) {
        const ZeusExpr *l = idx_side->binary.lhs;
        const ZeusExpr *r = idx_side->binary.rhs;
        if (r != NULL && r->kind == EXPR_INT_LIT) { idx_side = l; }
        else if (l != NULL && l->kind == EXPR_INT_LIT) { idx_side = r; }
        while (idx_side != NULL && idx_side->kind == EXPR_CAST) {
            idx_side = idx_side->cast.operand;
        }
    }
    if (idx_side != NULL && idx_side->kind == EXPR_VAR && idx_side->var != NULL &&
        idx_side->var->static_global == NULL && idx_side->var->id < SC_OWN_SANITY_MAX_VARS) {
        return idx_side->var;
    }
    return NULL;
}

static bool extract_dyn_slot_key(const OwnState *s, const ZeusExpr *e, DynEmptySlot *out) {
    if (e == NULL || out == NULL) { return false; }
    memset(out, 0, sizeof(*out));
    uint64_t foff = 0u;
    uint32_t steps = 0u;
    while (e != NULL && steps < 32u) {
        steps++;
        if (e->kind == EXPR_CAST && e->cast.is_implicit) {
            e = e->cast.operand;
            continue;
        }
        if (e->kind == EXPR_MEMBER && !e->member.is_arrow) {
            uint64_t noff = 0u;
            if (!zeus_add_u64(foff, e->member.total_offset, &noff)) { return false; }
            foff = noff;
            e = e->member.base;
            continue;
        }
        break;
    }
    if (e == NULL || e->kind != EXPR_UNARY || e->unary.op != UN_DEREF ||
        e->unary.operand == NULL || e->unary.operand->kind != EXPR_BINARY ||
        e->unary.operand->binary.op != BIN_ADD) {
        return false;
    }
    const ZeusExpr *bl = e->unary.operand->binary.lhs;
    const ZeusExpr *br = e->unary.operand->binary.rhs;
    const ZeusExpr *ptr_side = NULL;
    const ZeusExpr *idx_side = NULL;
    if (bl != NULL && bl->type != NULL && bl->type->kind == TY_PTR) {
        ptr_side = bl;
        idx_side = br;
    } else if (br != NULL && br->type != NULL && br->type->kind == TY_PTR) {
        ptr_side = br;
        idx_side = bl;
    } else {
        return false;
    }
    const ZeusVar *idx_v = unwrap_subscript_index_var(idx_side);
    if (idx_v == NULL) {
        return false;
    }
    const ZeusExpr *arr_e = ptr_side;
    while (arr_e != NULL && arr_e->kind == EXPR_CAST && arr_e->cast.is_implicit) {
        arr_e = arr_e->cast.operand;
    }
    if (arr_e != NULL && arr_e->kind == EXPR_UNARY && arr_e->unary.op == UN_ADDR &&
        arr_e->unary.is_decay) {
        arr_e = arr_e->unary.operand;
    }
    if (arr_e == NULL) { return false; }
    uint32_t root_var = 0u;
    uint64_t arr_off = 0u;
    if (arr_e->kind == EXPR_VAR && arr_e->var != NULL && arr_e->var->static_global == NULL &&
        arr_e->var->id < s->var_count) {
        root_var = arr_e->var->id;
        arr_off = 0u;
    } else {
        LvalPath alp;
        if (!extract_lval_path(arr_e, &alp) || !alp.exact_offset || alp.root_expr == NULL) {
            return false;
        }
        OwnMask rm = expr_root_mask(s, alp.root_expr);
        if (!own_mask_is_singleton(&rm, &root_var) || root_var >= s->var_count) {
            return false;
        }
        arr_off = alp.byte_offset;
    }
    out->root_var = root_var;
    out->idx_var = idx_v->id;
    out->arr_off = arr_off;
    out->field_off = foff;
    return true;
}

static bool extract_for_loop_array_slot(const OwnState *s, const ZeusExpr *e, uint32_t iv_id,
                                        uint64_t loop_bound, const ZeusVar *bound_param,
                                        uint32_t *out_root_var, const ZeusType **out_root_ty,
                                        uint64_t *out_arr_off, uint64_t *out_elem_size,
                                        uint64_t *out_arr_len, uint64_t *out_field_off) {
    if (e == NULL) { return false; }
    uint64_t foff = 0u;
    uint32_t steps = 0u;
    while (e != NULL && steps < 32u) {
        steps++;
        if (e->kind == EXPR_CAST && e->cast.is_implicit) {
            e = e->cast.operand;
            continue;
        }
        if (e->kind == EXPR_MEMBER && !e->member.is_arrow) {
            uint64_t noff = 0u;
            if (!zeus_add_u64(foff, e->member.total_offset, &noff)) { return false; }
            foff = noff;
            e = e->member.base;
            continue;
        }
        break;
    }
    if (e == NULL || e->kind != EXPR_UNARY || e->unary.op != UN_DEREF ||
        e->unary.operand == NULL || e->unary.operand->kind != EXPR_BINARY ||
        e->unary.operand->binary.op != BIN_ADD) {
        return false;
    }
    const ZeusExpr *bl = e->unary.operand->binary.lhs;
    const ZeusExpr *br = e->unary.operand->binary.rhs;
    const ZeusExpr *ptr_side = NULL;
    const ZeusExpr *idx_side = NULL;
    if (bl != NULL && bl->type != NULL && bl->type->kind == TY_PTR) {
        ptr_side = bl;
        idx_side = br;
    } else if (br != NULL && br->type != NULL && br->type->kind == TY_PTR) {
        ptr_side = br;
        idx_side = bl;
    } else {
        return false;
    }
    const ZeusVar *idx_v = unwrap_subscript_index_var(idx_side);
    if (idx_v == NULL || idx_v->id != iv_id) {
        return false;
    }
    const ZeusExpr *arr_e = ptr_side;
    while (arr_e != NULL && arr_e->kind == EXPR_CAST && arr_e->cast.is_implicit) {
        arr_e = arr_e->cast.operand;
    }
    if (arr_e != NULL && arr_e->kind == EXPR_UNARY && arr_e->unary.op == UN_ADDR &&
        arr_e->unary.is_decay) {
        arr_e = arr_e->unary.operand;
    }
    /* ZEUS-052: Recognize `for (size_t i = 0; i < n; i++)` draining an `_Empties __counted_by(n)`
     * array parameter (`slots[i].owned_field`). */
    if (bound_param != NULL) {
        if (arr_e == NULL || arr_e->kind != EXPR_VAR || arr_e->var == NULL ||
            !arr_e->var->is_param || arr_e->var->static_global != NULL ||
            arr_e->var->id >= s->var_count || arr_e->var->type == NULL ||
            arr_e->var->type->kind != TY_PTR ||
            sc_type_ptr_kind(arr_e->var->type) != SC_PTR_EMPTIES ||
            arr_e->var->type->base == NULL || arr_e->var->type->base->size == 0u) {
            return false;
        }
        const ZeusSafeCTypeMeta *pm = arr_e->var->type->safec;
        bool bound_matches = false;
        if (pm != NULL && (pm->bounds_kind == SC_BND_COUNTED_BY ||
                           pm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL)) {
            if (pm->bounds_ref_param >= 0 &&
                (uint32_t)pm->bounds_ref_param == bound_param->param_idx) {
                bound_matches = true;
            } else if (pm->bounds_expr != NULL) {
                const ZeusExpr *be = pm->bounds_expr;
                while (be != NULL && be->kind == EXPR_CAST && be->cast.is_implicit) {
                    be = be->cast.operand;
                }
                if (be != NULL && be->kind == EXPR_VAR && be->var != NULL &&
                    be->var->is_param && be->var->param_idx == bound_param->param_idx) {
                    bound_matches = true;
                }
            }
        }
        if (!bound_matches) { return false; }
        *out_root_var = arr_e->var->id;
        *out_root_ty = arr_e->var->type->base;
        *out_arr_off = 0u;
        *out_elem_size = arr_e->var->type->base->size;
        *out_arr_len = 1u;
        *out_field_off = foff;
        return true;
    }
    if (arr_e == NULL || arr_e->type == NULL || arr_e->type->kind != TY_ARRAY ||
        arr_e->type->is_incomplete || arr_e->type->base == NULL || arr_e->type->base->size == 0u ||
        arr_e->type->array_len == 0u || arr_e->type->array_len > loop_bound ||
        arr_e->type->array_len > SC_OWN_SANITY_MAX_FIELDS) {
        return false;
    }
    uint32_t root_var = 0u;
    const ZeusType *root_ty = NULL;
    uint64_t arr_off = 0u;
    if (arr_e->kind == EXPR_VAR && arr_e->var != NULL && arr_e->var->static_global == NULL &&
        arr_e->var->id < s->var_count) {
        root_var = arr_e->var->id;
        root_ty = arr_e->type;
        arr_off = 0u;
    } else {
        LvalPath alp;
        if (!extract_lval_path(arr_e, &alp) || !alp.exact_offset || alp.root_expr == NULL ||
            alp.root_ty == NULL) {
            return false;
        }
        OwnMask rm = expr_root_mask(s, alp.root_expr);
        if (!own_mask_is_singleton(&rm, &root_var) || root_var >= s->var_count) {
            return false;
        }
        root_ty = alp.root_ty;
        arr_off = alp.byte_offset;
    }
    *out_root_var = root_var;
    *out_root_ty = root_ty;
    *out_arr_off = arr_off;
    *out_elem_size = arr_e->type->base->size;
    *out_arr_len = arr_e->type->array_len;
    *out_field_off = foff;
    return true;
}

static bool expr_mutates_var(const ZeusExpr *e, uint32_t vid, uint32_t depth) {
    if (e == NULL || depth > 32u) { return false; }
    switch (e->kind) {
        case EXPR_ASSIGN: {
            const ZeusExpr *lhs = e->assign.lhs;
            while (lhs != NULL && lhs->kind == EXPR_CAST && lhs->cast.is_implicit) {
                lhs = lhs->cast.operand;
            }
            if (lhs != NULL && lhs->kind == EXPR_VAR && lhs->var != NULL &&
                lhs->var->static_global == NULL && lhs->var->id == vid) {
                return true;
            }
            return expr_mutates_var(e->assign.lhs, vid, depth + 1u) ||
                   expr_mutates_var(e->assign.rhs, vid, depth + 1u);
        }
        case EXPR_UNARY:
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC || e->unary.op == UN_ADDR) {
                const ZeusExpr *op = e->unary.operand;
                while (op != NULL && op->kind == EXPR_CAST && op->cast.is_implicit) {
                    op = op->cast.operand;
                }
                if (op != NULL && op->kind == EXPR_VAR && op->var != NULL &&
                    op->var->static_global == NULL && op->var->id == vid) {
                    return true;
                }
            }
            return expr_mutates_var(e->unary.operand, vid, depth + 1u);
        case EXPR_POST_INC:
        case EXPR_POST_DEC: {
            const ZeusExpr *op = e->unary.operand;
            while (op != NULL && op->kind == EXPR_CAST && op->cast.is_implicit) {
                op = op->cast.operand;
            }
            if (op != NULL && op->kind == EXPR_VAR && op->var != NULL &&
                op->var->static_global == NULL && op->var->id == vid) {
                return true;
            }
            return expr_mutates_var(e->unary.operand, vid, depth + 1u);
        }
        case EXPR_BINARY:
            return expr_mutates_var(e->binary.lhs, vid, depth + 1u) ||
                   expr_mutates_var(e->binary.rhs, vid, depth + 1u);
        case EXPR_TERNARY:
            return expr_mutates_var(e->ternary.cond, vid, depth + 1u) ||
                   expr_mutates_var(e->ternary.then_expr, vid, depth + 1u) ||
                   expr_mutates_var(e->ternary.else_expr, vid, depth + 1u);
        case EXPR_CAST:
            return expr_mutates_var(e->cast.operand, vid, depth + 1u);
        case EXPR_MEMBER:
            return expr_mutates_var(e->member.base, vid, depth + 1u);
        case EXPR_COMMA:
            return expr_mutates_var(e->comma.lhs, vid, depth + 1u) ||
                   expr_mutates_var(e->comma.rhs, vid, depth + 1u);
        case EXPR_SAFEC_TAKE:
            return expr_mutates_var(e->safec_take.lval, vid, depth + 1u);
        case EXPR_SAFEC_INTRINSIC:
            return expr_mutates_var(e->safec_intr.arg0, vid, depth + 1u) ||
                   expr_mutates_var(e->safec_intr.arg1, vid, depth + 1u) ||
                   expr_mutates_var(e->safec_intr.arg2, vid, depth + 1u);
        case EXPR_CALL:
            if (expr_mutates_var(e->call.callee, vid, depth + 1u)) { return true; }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                if (expr_mutates_var(e->call.args[i], vid, depth + 1u)) { return true; }
            }
            return false;
        default:
            return false;
    }
}

static bool init_mutates_var(const ZeusInit *init, uint32_t vid, uint32_t depth) {
    if (init == NULL || depth > 32u) { return false; }
    if (init->kind == INIT_EXPR) {
        return expr_mutates_var(init->expr, vid, depth + 1u);
    }
    if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            if (init_mutates_var(it->value, vid, depth + 1u)) { return true; }
        }
    }
    return false;
}

static bool stmt_for_body_is_clean(const ZeusStmt *st, uint32_t iv_id, uint32_t depth) {
    if (st == NULL) { return true; }
    if (depth > 32u) { return false; }
    switch (st->kind) {
        case STMT_EMPTY:
        case STMT_ASM_BARRIER:
        case STMT_ASM_CPUID:
            return true;
        case STMT_BREAK:
        case STMT_CONTINUE:
        case STMT_RETURN:
        case STMT_GOTO:
        case STMT_GOTO_EXPR:
        case STMT_SWITCH:
            return false;
        case STMT_EXPR:
            return !expr_mutates_var(st->expr, iv_id, 0u);
        case STMT_VAR_DECL:
            return !init_mutates_var(st->var_decl.init, iv_id, 0u);
        case STMT_BLOCK:
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                if (!stmt_for_body_is_clean(c, iv_id, depth + 1u)) { return false; }
            }
            return true;
        case STMT_IF:
            return !expr_mutates_var(st->if_stmt.cond, iv_id, 0u) &&
                   stmt_for_body_is_clean(st->if_stmt.then_stmt, iv_id, depth + 1u) &&
                   stmt_for_body_is_clean(st->if_stmt.else_stmt, iv_id, depth + 1u);
        case STMT_WHILE:
        case STMT_DO_WHILE:
            return !expr_mutates_var(st->loop.cond, iv_id, 0u) &&
                   stmt_for_body_is_clean(st->loop.body, iv_id, depth + 1u);
        case STMT_FOR:
            return stmt_for_body_is_clean(st->for_stmt.init, iv_id, depth + 1u) &&
                   !expr_mutates_var(st->for_stmt.cond, iv_id, 0u) &&
                   !expr_mutates_var(st->for_stmt.post, iv_id, 0u) &&
                   stmt_for_body_is_clean(st->for_stmt.body, iv_id, depth + 1u);
        case STMT_LABEL:
            return stmt_for_body_is_clean(st->label_stmt.body, iv_id, depth + 1u);
        default:
            return false;
    }
}

static void mark_for_slot_emptied(OwnState *s, const ZeusExpr *lv, uint32_t iv_id,
                                  uint64_t loop_bound, const ZeusVar *bound_param,
                                  const DynEmptySlot *guarded_key) {
    if (guarded_key != NULL) {
        DynEmptySlot dk;
        if (!extract_dyn_slot_key(s, lv, &dk) || !dyn_empty_eq(&dk, guarded_key)) {
            return;
        }
    }
    uint32_t root_var = 0u;
    const ZeusType *root_ty = NULL;
    uint64_t arr_off = 0u;
    uint64_t elem_size = 0u;
    uint64_t arr_len = 0u;
    uint64_t field_off = 0u;
    if (!extract_for_loop_array_slot(s, lv, iv_id, loop_bound, bound_param, &root_var, &root_ty,
                                     &arr_off, &elem_size, &arr_len, &field_off)) {
        return;
    }
    uint64_t n_iter = (arr_len > SC_OWN_SYM_ARRAY_THRESH) ? 1u : arr_len;
    for (uint64_t k = 0u; k < n_iter; k++) {
        uint64_t eoff = 0u;
        uint64_t soff = 0u;
        uint64_t foff = 0u;
        if (!zeus_mul_u64(k, elem_size, &eoff) ||
            !zeus_add_u64(arr_off, eoff, &soff) ||
            !zeus_add_u64(soff, field_off, &foff)) {
            return;
        }
        int32_t bit = -1;
        (void)type_owned_mask(NULL, root_ty, foff, true, &bit, NULL);
        if (bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS) {
            fbits_set(s->arena, &s->nodes[root_var].empty_bits, (uint32_t)bit);
        }
    }
}

static void scan_for_empties_expr(OwnState *s, const ZeusExpr *e, uint32_t iv_id,
                                  uint64_t loop_bound, const ZeusVar *bound_param,
                                  const DynEmptySlot *guarded_key, uint32_t depth) {
    if (e == NULL || depth > 32u) { return; }
    switch (e->kind) {
        case EXPR_SAFEC_TAKE:
            mark_for_slot_emptied(s, e->safec_take.lval, iv_id, loop_bound, bound_param, guarded_key);
            return;
        case EXPR_CALL: {
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                     ? e->call.callee->func_ref : NULL;
            const ZeusType *ft = (cf != NULL) ? cf->type : NULL;
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                const ZeusExpr *ae = e->call.args[i];
                const ZeusType *pt = (ft != NULL && ft->kind == TY_FUNC && i < ft->param_count)
                                         ? ft->param_types[i] : NULL;
                if (guarded_key == NULL && pt != NULL && sc_type_ptr_kind(pt) == SC_PTR_EMPTIES) {
                    const ZeusExpr *au = ae;
                    while (au != NULL && au->kind == EXPR_CAST && au->cast.is_implicit) {
                        au = au->cast.operand;
                    }
                    if (au != NULL && au->kind == EXPR_UNARY && au->unary.op == UN_ADDR) {
                        uint32_t root_var = 0u;
                        const ZeusType *root_ty = NULL;
                        uint64_t arr_off = 0u;
                        uint64_t elem_size = 0u;
                        uint64_t arr_len = 0u;
                        uint64_t field_off = 0u;
                        if (extract_for_loop_array_slot(s, au->unary.operand, iv_id, loop_bound,
                                                        bound_param, &root_var, &root_ty, &arr_off,
                                                        &elem_size, &arr_len, &field_off) &&
                            field_off == 0u) {
                            uint64_t arr_bytes = 0u;
                            uint64_t arr_end = 0u;
                            if (zeus_mul_u64(arr_len, elem_size, &arr_bytes) &&
                                zeus_add_u64(arr_off, arr_bytes, &arr_end)) {
                                OwnFieldBits sub = type_owned_submask(s->arena, root_ty, arr_off, arr_end);
                                fbits_or_inplace(s->arena, &s->nodes[root_var].empty_bits, &sub);
                            }
                        }
                    }
                }
                scan_for_empties_expr(s, ae, iv_id, loop_bound, bound_param, guarded_key, depth + 1u);
            }
            return;
        }
        case EXPR_CAST:
            scan_for_empties_expr(s, e->cast.operand, iv_id, loop_bound, bound_param, guarded_key, depth + 1u);
            return;
        case EXPR_ASSIGN:
            scan_for_empties_expr(s, e->assign.rhs, iv_id, loop_bound, bound_param, guarded_key, depth + 1u);
            return;
        case EXPR_COMMA:
            scan_for_empties_expr(s, e->comma.lhs, iv_id, loop_bound, bound_param, guarded_key, depth + 1u);
            scan_for_empties_expr(s, e->comma.rhs, iv_id, loop_bound, bound_param, guarded_key, depth + 1u);
            return;
        default:
            return;
    }
}

static void scan_for_empties_stmt(OwnState *s, const ZeusStmt *st, uint32_t iv_id,
                                  uint64_t loop_bound, const ZeusVar *bound_param,
                                  const DynEmptySlot *guarded_key, uint32_t depth) {
    if (st == NULL || depth > 32u) { return; }
    switch (st->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                scan_for_empties_stmt(s, c, iv_id, loop_bound, bound_param, guarded_key, depth + 1u);
            }
            return;
        case STMT_EXPR:
            scan_for_empties_expr(s, st->expr, iv_id, loop_bound, bound_param, guarded_key, 0u);
            return;
        case STMT_VAR_DECL:
            if (st->var_decl.init != NULL && st->var_decl.init->kind == INIT_EXPR) {
                scan_for_empties_expr(s, st->var_decl.init->expr, iv_id, loop_bound, bound_param,
                                      guarded_key, 0u);
            }
            return;
        case STMT_IF: {
            if (guarded_key != NULL) { return; }
            const ZeusExpr *cond = st->if_stmt.cond;
            while (cond != NULL && cond->kind == EXPR_CAST && cond->cast.is_implicit) {
                cond = cond->cast.operand;
            }
            if (cond == NULL) { return; }
            bool neg = false;
            while (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT) {
                neg = !neg;
                cond = cond->unary.operand;
            }
            const ZeusExpr *tgt = NULL;
            bool true_means_nonnull = true;
            if (cond->kind == EXPR_BINARY &&
                (cond->binary.op == BIN_EQ || cond->binary.op == BIN_NE)) {
                if (is_null_zero(cond->binary.rhs)) {
                    tgt = cond->binary.lhs;
                    true_means_nonnull = (cond->binary.op == BIN_NE);
                } else if (is_null_zero(cond->binary.lhs)) {
                    tgt = cond->binary.rhs;
                    true_means_nonnull = (cond->binary.op == BIN_NE);
                }
            } else if (cond->type != NULL && cond->type->kind == TY_PTR) {
                tgt = cond;
                true_means_nonnull = true;
            }
            if (tgt == NULL) { return; }
            DynEmptySlot gkey;
            if (!extract_dyn_slot_key(s, tgt, &gkey) || gkey.idx_var != iv_id) { return; }
            bool nonnull_in_then = neg ? !true_means_nonnull : true_means_nonnull;
            const ZeusStmt *branch = nonnull_in_then ? st->if_stmt.then_stmt : st->if_stmt.else_stmt;
            if (branch != NULL) {
                scan_for_empties_stmt(s, branch, iv_id, loop_bound, bound_param, &gkey, depth + 1u);
            }
            return;
        }
        default:
            return;
    }
}

/* Extract non-negative compile-time integer constant, unwrapping explicit/implicit casts
 * such as `((size_t)128u)` (ZEUS-036). */
static bool expr_const_u64(const ZeusExpr *e, uint64_t *out, uint32_t depth) {
    if (e == NULL || depth > 16u) { return false; }
    if (e->kind == EXPR_INT_LIT) {
        if (e->type != NULL && !e->type->is_unsigned && (int64_t)e->int_val < 0) {
            return false;
        }
        *out = e->int_val;
        return true;
    }
    if (e->kind == EXPR_CAST && e->type != NULL && zeus_type_is_integer(e->type)) {
        uint64_t inner = 0u;
        if (!expr_const_u64(e->cast.operand, &inner, depth + 1u)) { return false; }
        uint64_t bits = e->type->size * 8u;
        uint64_t val = (bits > 0u && bits < 64u) ? (inner & ((UINT64_C(1) << bits) - 1u)) : inner;
        if (!e->type->is_unsigned && bits > 0u && bits <= 64u &&
            ((val >> (bits - 1u)) & 1u) != 0u) {
            return false;
        }
        *out = val;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_POS) {
        return expr_const_u64(e->unary.operand, out, depth + 1u);
    }
    if (e->kind == EXPR_BINARY) {
        uint64_t lv = 0u, rv = 0u;
        if (!expr_const_u64(e->binary.lhs, &lv, depth + 1u) ||
            !expr_const_u64(e->binary.rhs, &rv, depth + 1u)) {
            return false;
        }
        switch (e->binary.op) {
            case BIN_ADD: return zeus_add_u64(lv, rv, out);
            case BIN_SUB:
                if (rv > lv) { return false; }
                *out = lv - rv;
                return true;
            case BIN_MUL: return zeus_mul_u64(lv, rv, out);
            case BIN_DIV:
                if (rv == 0u) { return false; }
                *out = lv / rv;
                return true;
            case BIN_SHL:
                if (rv >= 64u) { return false; }
                *out = lv << rv;
                return true;
            case BIN_SHR:
                if (rv >= 64u) { return false; }
                *out = lv >> rv;
                return true;
            case BIN_BITAND: *out = lv & rv; return true;
            case BIN_BITOR:  *out = lv | rv; return true;
            case BIN_BITXOR: *out = lv ^ rv; return true;
            default: break;
        }
    }
    return false;
}

static void apply_for_loop_empties(OwnState *s, const ZeusStmt *for_st) {
    if (for_st == NULL || for_st->kind != STMT_FOR || for_st->for_stmt.init == NULL ||
        for_st->for_stmt.cond == NULL || for_st->for_stmt.post == NULL ||
        for_st->for_stmt.body == NULL) {
        return;
    }
    /* 1. Extract induction variable initialized to 0 */
    const ZeusVar *iv = NULL;
    const ZeusStmt *ist = for_st->for_stmt.init;
    if (ist->kind == STMT_BLOCK && ist->block.first != NULL && ist->block.first->next == NULL) {
        ist = ist->block.first;
    }
    if (ist->kind == STMT_VAR_DECL && ist->var_decl.var != NULL &&
        ist->var_decl.init != NULL && ist->var_decl.init->kind == INIT_EXPR &&
        is_null_zero(ist->var_decl.init->expr)) {
        iv = ist->var_decl.var;
    } else if (ist->kind == STMT_EXPR && ist->expr != NULL && ist->expr->kind == EXPR_ASSIGN &&
               !ist->expr->assign.is_compound && ist->expr->assign.lhs != NULL &&
               ist->expr->assign.lhs->kind == EXPR_VAR && ist->expr->assign.lhs->var != NULL &&
               is_null_zero(ist->expr->assign.rhs)) {
        iv = ist->expr->assign.lhs->var;
    }
    if (iv == NULL || iv->static_global != NULL || iv->id >= s->var_count) { return; }

    /* 2. Extract constant upper bound from `iv < N`, `iv != N`, `N > iv`, `N != iv` */
    const ZeusExpr *cond = for_st->for_stmt.cond;
    while (cond != NULL && cond->kind == EXPR_CAST && cond->cast.is_implicit) {
        cond = cond->cast.operand;
    }
    if (cond == NULL || cond->kind != EXPR_BINARY) { return; }
    const ZeusExpr *cl = cond->binary.lhs;
    const ZeusExpr *cr = cond->binary.rhs;
    while (cl != NULL && cl->kind == EXPR_CAST && cl->cast.is_implicit) { cl = cl->cast.operand; }
    while (cr != NULL && cr->kind == EXPR_CAST && cr->cast.is_implicit) { cr = cr->cast.operand; }
    uint64_t bound = 0u;
    const ZeusVar *bound_param = NULL;
    if ((cond->binary.op == BIN_LT || cond->binary.op == BIN_NE) &&
        cl != NULL && cl->kind == EXPR_VAR && cl->var == iv) {
        if (expr_const_u64(cr, &bound, 0u)) {
            /* constant bound extracted */
        } else if (cr != NULL && cr->kind == EXPR_VAR && cr->var != NULL &&
                   cr->var->is_param && cr->var->static_global == NULL) {
            bound_param = cr->var;
        } else {
            return;
        }
    } else if ((cond->binary.op == BIN_GT || cond->binary.op == BIN_NE) &&
               cr != NULL && cr->kind == EXPR_VAR && cr->var == iv) {
        if (expr_const_u64(cl, &bound, 0u)) {
            /* constant bound extracted */
        } else if (cl != NULL && cl->kind == EXPR_VAR && cl->var != NULL &&
                   cl->var->is_param && cl->var->static_global == NULL) {
            bound_param = cl->var;
        } else {
            return;
        }
    } else {
        return;
    }
    if (bound_param == NULL && (bound == 0u || bound > SC_OWN_SANITY_MAX_FIELDS)) { return; }

    /* 3. Verify step is +1 (`i++`, `++i`, `i += 1`) */
    const ZeusExpr *post = for_st->for_stmt.post;
    while (post != NULL && post->kind == EXPR_CAST && post->cast.is_implicit) {
        post = post->cast.operand;
    }
    bool step_ok = false;
    if (post != NULL && (post->kind == EXPR_POST_INC ||
                         (post->kind == EXPR_UNARY && post->unary.op == UN_PRE_INC))) {
        const ZeusExpr *op = post->unary.operand;
        while (op != NULL && op->kind == EXPR_CAST && op->cast.is_implicit) { op = op->cast.operand; }
        step_ok = (op != NULL && op->kind == EXPR_VAR && op->var == iv);
    } else if (post != NULL && post->kind == EXPR_ASSIGN && post->assign.is_compound &&
               post->assign.op == BIN_ADD) {
        const ZeusExpr *lhs = post->assign.lhs;
        const ZeusExpr *rhs = post->assign.rhs;
        while (lhs != NULL && lhs->kind == EXPR_CAST && lhs->cast.is_implicit) {
            lhs = lhs->cast.operand;
        }
        uint64_t step_val = 0u;
        step_ok = (lhs != NULL && lhs->kind == EXPR_VAR && lhs->var == iv &&
                   expr_const_u64(rhs, &step_val, 0u) && step_val == 1u);
    }
    if (!step_ok) { return; }

    /* 4. Verify body has no early exit and does not mutate induction variable (or bound param) */
    if (!stmt_for_body_is_clean(for_st->for_stmt.body, iv->id, 0u)) { return; }
    if (bound_param != NULL && !stmt_for_body_is_clean(for_st->for_stmt.body, bound_param->id, 0u)) {
        return;
    }

    /* 5. Mark every unconditionally (or null-guarded) emptied array slot as empty */
    scan_for_empties_stmt(s, for_st->for_stmt.body, iv->id, bound, bound_param, NULL, 0u);
}

static bool call_has_inits_on_zero_root(const OwnState *s, const ZeusExpr *e, uint32_t var_count) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind != EXPR_CALL || e->call.callee == NULL || e->call.callee->type == NULL) {
        return false;
    }
    const ZeusType *ft = e->call.callee->type;
    if (ft->kind == TY_PTR && ft->base != NULL) { ft = ft->base; }
    if (ft->kind != TY_FUNC) { return false; }
    for (uint32_t i = 0u; i < e->call.arg_count && i < ft->param_count; i++) {
        const ZeusType *pt = ft->param_types[i];
        if (pt != NULL && pt->safec != NULL && pt->safec->is_inits_on_zero) {
            OwnMask rm = expr_root_mask(s, e->call.args[i]);
            uint32_t rid = 0u;
            if (own_mask_is_singleton(&rm, &rid) && rid < var_count) {
                return true;
            }
        }
    }
    return false;
}

static void apply_call_inits_on_zero_failed(OwnState *s, const ZeusExpr *e, uint32_t var_count) {
    if (e == NULL) { return; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind != EXPR_CALL || e->call.callee == NULL || e->call.callee->type == NULL) {
        return;
    }
    const ZeusType *ft = e->call.callee->type;
    if (ft->kind == TY_PTR && ft->base != NULL) { ft = ft->base; }
    if (ft->kind != TY_FUNC) { return; }
    for (uint32_t i = 0u; i < e->call.arg_count && i < ft->param_count; i++) {
        const ZeusType *pt = ft->param_types[i];
        if (pt != NULL && pt->safec != NULL && pt->safec->is_inits_on_zero) {
            OwnMask rm = expr_root_mask(s, e->call.args[i]);
            uint32_t rid = 0u;
            if (own_mask_is_singleton(&rm, &rid) && rid < var_count) {
                s->nodes[rid].empty_bits = s->nodes[rid].owned_bits;
                s->nodes[rid].has_untracked_owned = false;
            }
        }
    }
}

static bool expr_is_inits_on_zero_rc(const OwnState *s, const ZeusExpr *e, uint32_t var_count) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind == EXPR_ASSIGN && !e->assign.is_compound && e->assign.lhs != NULL) {
        e = e->assign.lhs;
        while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL &&
        e->var->id < var_count && s->nodes[e->var->id].inits_on_zero_root >= 0) {
        return true;
    }
    return call_has_inits_on_zero_root(s, e, var_count);
}

static void apply_inits_on_zero_failed_expr(OwnState *s, const ZeusExpr *e, uint32_t var_count) {
    if (e == NULL) { return; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind == EXPR_ASSIGN && !e->assign.is_compound && e->assign.lhs != NULL) {
        e = e->assign.lhs;
        while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL &&
        e->var->id < var_count && s->nodes[e->var->id].inits_on_zero_root >= 0) {
        int32_t ir = s->nodes[e->var->id].inits_on_zero_root;
        if (ir >= 0 && (uint32_t)ir < var_count) {
            s->nodes[(uint32_t)ir].empty_bits = s->nodes[(uint32_t)ir].owned_bits;
            s->nodes[(uint32_t)ir].has_untracked_owned = false;
        }
        s->nodes[e->var->id].inits_on_zero_root = -1;
        return;
    }
    apply_call_inits_on_zero_failed(s, e, var_count);
}

static void apply_own_branch_edge(OwnState *s, const ZeusExpr *cond, bool is_true_edge,
                                  uint32_t var_count) {
    if (cond == NULL) { return; }
    while (cond->kind == EXPR_CAST && cond->cast.is_implicit) { cond = cond->cast.operand; }
    bool neg = false;
    while (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT) {
        neg = !neg;
        cond = cond->unary.operand;
    }
    const ZeusExpr *tgt = NULL;
    bool true_means_nonnull = true;
    bool handled_cmp = false;
    if (cond->kind == EXPR_BINARY &&
        (cond->binary.op == BIN_EQ || cond->binary.op == BIN_NE ||
         cond->binary.op == BIN_LT || cond->binary.op == BIN_LE ||
         cond->binary.op == BIN_GT || cond->binary.op == BIN_GE)) {
        const ZeusExpr *lhs = cond->binary.lhs;
        const ZeusExpr *rhs = cond->binary.rhs;
        int64_t cv = 0;
        if (cond->binary.op == BIN_EQ || cond->binary.op == BIN_NE) {
            if (is_null_zero(rhs)) {
                tgt = lhs;
                true_means_nonnull = (cond->binary.op == BIN_NE);
                handled_cmp = true;
            } else if (is_null_zero(lhs)) {
                tgt = rhs;
                true_means_nonnull = (cond->binary.op == BIN_NE);
                handled_cmp = true;
            } else if (expr_const_i64(rhs, &cv) && sc_type_is_owned_handle(lhs->type) &&
                       cv == lhs->type->safec->owned_sentinel) {
                tgt = lhs;
                true_means_nonnull = (cond->binary.op == BIN_NE);
                handled_cmp = true;
            } else if (expr_const_i64(lhs, &cv) && sc_type_is_owned_handle(rhs->type) &&
                       cv == rhs->type->safec->owned_sentinel) {
                tgt = rhs;
                true_means_nonnull = (cond->binary.op == BIN_NE);
                handled_cmp = true;
            }
        } else {
            /* Signed handle sentinel comparisons (`fd < 0` / `fd >= 0` when sentinel == -1)
             * and `_Inits_on_zero` error checks (`rc < 0` / `rc >= 0` / `rc > 0` / `rc <= 0`,
             * both on named locals and direct `fn(&x)` calls). */
            bool edge_val = (neg ? !is_true_edge : is_true_edge);
            if (expr_const_i64(rhs, &cv)) {
                if (cv == 0 && (cond->binary.op == BIN_LT || cond->binary.op == BIN_GE ||
                                cond->binary.op == BIN_GT || cond->binary.op == BIN_LE)) {
                    bool is_fd_sent = ((cond->binary.op == BIN_LT || cond->binary.op == BIN_GE) &&
                                       sc_type_is_owned_handle(lhs->type) &&
                                       lhs->type->safec->owned_sentinel == -1);
                    bool is_init_rc = expr_is_inits_on_zero_rc(s, lhs, var_count);
                    if (is_fd_sent) {
                        tgt = lhs;
                        true_means_nonnull = (cond->binary.op == BIN_GE);
                        handled_cmp = true;
                    } else if (is_init_rc) {
                        bool failed = ((cond->binary.op == BIN_LT || cond->binary.op == BIN_GT) && edge_val) ||
                                      ((cond->binary.op == BIN_GE || cond->binary.op == BIN_LE) && !edge_val);
                        if (failed) {
                            apply_inits_on_zero_failed_expr(s, lhs, var_count);
                        }
                        return;
                    }
                } else if (cv == -1 && sc_type_is_owned_handle(lhs->type) &&
                           lhs->type->safec->owned_sentinel == -1 &&
                           (cond->binary.op == BIN_LE || cond->binary.op == BIN_GT)) {
                    tgt = lhs;
                    true_means_nonnull = (cond->binary.op == BIN_GT);
                    handled_cmp = true;
                }
            } else if (expr_const_i64(lhs, &cv) && cv == 0 &&
                       expr_is_inits_on_zero_rc(s, rhs, var_count)) {
                bool failed = ((cond->binary.op == BIN_GT || cond->binary.op == BIN_LT) && edge_val) ||
                              ((cond->binary.op == BIN_LE || cond->binary.op == BIN_GE) && !edge_val);
                if (failed) {
                    apply_inits_on_zero_failed_expr(s, rhs, var_count);
                }
                return;
            }
        }
    }
    if (!handled_cmp && cond->type != NULL &&
        (cond->type->kind == TY_PTR ||
         (sc_type_is_owned_handle(cond->type) && cond->type->safec->owned_sentinel == 0) ||
         expr_is_inits_on_zero_rc(s, cond, var_count))) {
        tgt = cond;
        true_means_nonnull = true;
    }
    if (tgt == NULL) { return; }
    while (tgt->kind == EXPR_CAST && tgt->cast.is_implicit) { tgt = tgt->cast.operand; }
    if (tgt->kind == EXPR_ASSIGN && !tgt->assign.is_compound && tgt->assign.lhs != NULL) {
        tgt = tgt->assign.lhs;
        while (tgt->kind == EXPR_CAST && tgt->cast.is_implicit) { tgt = tgt->cast.operand; }
    }
    bool is_nonnull = (true_means_nonnull == (neg ? !is_true_edge : is_true_edge));
    if (tgt->kind == EXPR_CALL && call_has_inits_on_zero_root(s, tgt, var_count)) {
        if (is_nonnull) {
            apply_call_inits_on_zero_failed(s, tgt, var_count);
        }
        return;
    }
    if (tgt->kind == EXPR_MEMBER && tgt->member.field != NULL && tgt->member.base != NULL) {
        if (!is_nonnull) {
            DynEmptySlot dkey;
            if (extract_dyn_slot_key(s, tgt, &dkey)) {
                dyn_empty_add(s, dkey);
            }
            LvalPath lp;
            if (extract_lval_path(tgt, &lp) && lp.exact_offset && lp.root_expr != NULL) {
                const ZeusExpr *mb = lp.root_expr;
                while (mb->kind == EXPR_CAST && mb->cast.is_implicit) { mb = mb->cast.operand; }
                if (mb->kind == EXPR_VAR && mb->var != NULL && mb->var->static_global == NULL &&
                    mb->var->id < var_count) {
                    int32_t fbit = -1;
                    bool in_sym = false;
                    (void)type_owned_mask_ex(NULL, lp.root_ty, lp.byte_offset, true, &fbit, NULL, &in_sym);
                    if (fbit >= 0 && (uint32_t)fbit < SC_OWN_SANITY_MAX_FIELDS) {
                        if (in_sym) {
                            dyn_empty_add(s, dyn_empty_make_const(mb->var->id, lp.byte_offset));
                        } else {
                            fbits_set(s->arena, &s->nodes[mb->var->id].empty_bits, (uint32_t)fbit);
                        }
                    }
                }
            }
        }
        return;
    }
    if (tgt->kind == EXPR_UNARY && tgt->unary.op == UN_DEREF) {
        if (!is_nonnull) {
            DynEmptySlot dkey;
            if (extract_dyn_slot_key(s, tgt, &dkey)) {
                dyn_empty_add(s, dkey);
            } else {
                LvalPath lp;
                if (extract_lval_path(tgt, &lp) && lp.exact_offset && lp.root_expr != NULL &&
                    lp.root_ty != NULL) {
                    OwnMask rm = expr_root_mask(s, lp.root_expr);
                    uint32_t rid = 0u;
                    int32_t fbit = -1;
                    bool in_sym = false;
                    if (own_mask_is_singleton(&rm, &rid) && rid < var_count) {
                        (void)type_owned_mask_ex(NULL, lp.root_ty, lp.byte_offset, true,
                                                 &fbit, NULL, &in_sym);
                        if (fbit >= 0 && (uint32_t)fbit < SC_OWN_SANITY_MAX_FIELDS) {
                            if (in_sym) {
                                dyn_empty_add(s, dyn_empty_make_const(rid, lp.byte_offset));
                            } else {
                                fbits_set(s->arena, &s->nodes[rid].empty_bits, (uint32_t)fbit);
                            }
                        }
                    }
                }
            }
        }
        if (tgt->unary.operand != NULL && tgt->unary.operand->kind == EXPR_VAR &&
            tgt->unary.operand->var != NULL && tgt->unary.operand->var->static_global == NULL &&
            tgt->unary.operand->var->id < var_count &&
            is_owner_out_param_type(tgt->unary.operand->var->type)) {
            if (!is_nonnull) {
                OwnNode *pn = &s->nodes[tgt->unary.operand->var->id];
                pn->out_param_live = false;
                uint32_t tid = 0u;
                if (own_mask_is_singleton(&pn->addr_target_mask, &tid) && tid < var_count) {
                    s->nodes[tid].is_null = true;
                } else if (own_mask_is_singleton(&pn->root_mask, &tid) && tid < var_count) {
                    s->nodes[tid].out_param_live = false;
                }
            }
        }
        return;
    }
    if (tgt->kind != EXPR_VAR || tgt->var == NULL || tgt->var->static_global != NULL ||
        tgt->var->id >= var_count) {
        return;
    }
    uint32_t qid = tgt->var->id;
    /* P0-3: _Inits_on_zero return-value branching (rc == 0 keeps target live; rc != 0 marks target empty) */
    if (s->nodes[qid].inits_on_zero_root >= 0 &&
        (uint32_t)s->nodes[qid].inits_on_zero_root < var_count) {
        uint32_t tid = (uint32_t)s->nodes[qid].inits_on_zero_root;
        if (is_nonnull) {
            /* Non-zero return => init failed => target struct's _Owned fields are empty */
            s->nodes[tid].empty_bits = s->nodes[tid].owned_bits;
            s->nodes[tid].has_untracked_owned = false;
        }
        s->nodes[qid].inits_on_zero_root = -1;
        return;
    }
    if (!is_nonnull) {
        s->nodes[qid].is_null = true;
        if (s->nodes[qid].grew_var >= 0 && (uint32_t)s->nodes[qid].grew_var < var_count) {
            uint32_t pid = (uint32_t)s->nodes[qid].grew_var;
            if (s->nodes[pid].kind == OWN_DEAD && s->nodes[pid].awaits_var == (int32_t)qid) {
                s->nodes[pid].kind = OWN_OWN;
                s->nodes[pid].is_null = false;
                s->nodes[pid].maker = s->nodes[pid].awaits_maker;
                s->nodes[pid].awaits_var = -1;
            }
        }
        /* ZEUS-040: On NULL return, struct field source stays live (unconsumed)! */
        s->nodes[qid].grew_field_root = -1;
        fbits_clear(&s->nodes[qid].grew_field_mask);
    } else {
        s->nodes[qid].is_null = false;
        if (s->nodes[qid].grew_var >= 0 && (uint32_t)s->nodes[qid].grew_var < var_count) {
            s->nodes[(uint32_t)s->nodes[qid].grew_var].awaits_var = -1;
        }
        /* ZEUS-040: On non-NULL return, struct field source is now consumed (empty)! */
        if (s->nodes[qid].grew_field_root >= 0 &&
            (uint32_t)s->nodes[qid].grew_field_root < var_count) {
            uint32_t rid = (uint32_t)s->nodes[qid].grew_field_root;
            fbits_or_inplace(s->arena, &s->nodes[rid].empty_bits, &s->nodes[qid].grew_field_mask);
            s->nodes[qid].grew_field_root = -1;
            fbits_clear(&s->nodes[qid].grew_field_mask);
        }
    }
}

static OwnMask expr_root_mask(const OwnState *s, const ZeusExpr *e) {
    OwnMask res;
    own_mask_clear(&res);
    uint32_t steps = 0u;
    while (e != NULL && steps < 64u) {
        steps++;
        if (e->kind == EXPR_CAST) { e = e->cast.operand; continue; }
        if (e->kind == EXPR_UNARY && (e->unary.op == UN_ADDR || e->unary.op == UN_DEREF)) {
            e = e->unary.operand;
            continue;
        }
        if (e->kind == EXPR_MEMBER) { e = e->member.base; continue; }
        if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB)) {
            e = (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR)
                    ? e->binary.lhs : e->binary.rhs;
            continue;
        }
        if (e->kind == EXPR_TERNARY) {
            OwnMask tm = expr_root_mask(s, e->ternary.then_expr);
            OwnMask fm = expr_root_mask(s, e->ternary.else_expr);
            return own_mask_union(s->arena, &tm, &fm);
        }
        if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL) {
            uint32_t id = e->var->id;
            if (id < s->var_count && s->nodes[id].kind == OWN_BORROW) {
                if (own_mask_any(&s->nodes[id].root_mask)) {
                    return s->nodes[id].root_mask;
                }
                if (own_mask_any(&s->nodes[id].addr_target_mask)) {
                    return s->nodes[id].addr_target_mask;
                }
            }
            return own_mask_single(s->arena, id);
        }
        break;
    }
    return res;
}

static FieldSlice expr_root_slice(const OwnState *s, const ZeusExpr *e, OwnMask *out_roots,
                                  uint32_t depth) {
    FieldSlice whole = field_slice_whole();
    if (e == NULL || depth > 32u) {
        if (out_roots != NULL) { own_mask_clear(out_roots); }
        return whole;
    }
    while (e != NULL && e->kind == EXPR_CAST) { e = e->cast.operand; }
    if (e == NULL) {
        if (out_roots != NULL) { own_mask_clear(out_roots); }
        return whole;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
        return expr_root_slice(s, e->unary.operand, out_roots, depth + 1u);
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF) {
        FieldSlice bs = expr_root_slice(s, e->unary.operand, out_roots, depth + 1u);
        bs.is_substruct = false;
        return bs;
    }
    if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB)) {
        const ZeusExpr *pe = (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                              e->binary.lhs->type->kind == TY_PTR)
                                 ? e->binary.lhs : e->binary.rhs;
        FieldSlice bs = expr_root_slice(s, pe, out_roots, depth + 1u);
        bs.is_substruct = false;
        return bs;
    }
    if (e->kind == EXPR_MEMBER && e->member.base != NULL) {
        OwnMask br;
        FieldSlice bs = expr_root_slice(s, e->member.base, &br, depth + 1u);
        if (out_roots != NULL) { *out_roots = br; }
        const ZeusType *bt = e->member.base->type;
        if (e->member.is_arrow && bt != NULL && bt->kind == TY_PTR) { bt = bt->base; }
        if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
        if (bt == NULL || bt->kind != TY_STRUCT || e->member.field == NULL ||
            e->type == NULL || e->type->size == 0u) {
            return whole;
        }
        uint32_t rid = 0u;
        if (!own_mask_is_singleton(&br, &rid)) { return whole; }
        bool sub = (e->type->kind == TY_STRUCT || e->type->kind == TY_ARRAY);
        if (!bs.exact) {
            const ZeusExpr *bu = e->member.base;
            while (bu != NULL && bu->kind == EXPR_CAST && bu->cast.is_implicit) {
                bu = bu->cast.operand;
            }
            bool base_is_direct_root = (bu != NULL && bu->kind == EXPR_VAR && bu->var != NULL &&
                                        bu->var->static_global == NULL && bu->var->id == rid);
            if (base_is_direct_root) {
                FieldSlice res = {true, sub, e->member.total_offset, e->type->size};
                return res;
            }
            return whole;
        }
        if (bs.is_substruct) {
            uint64_t noff = 0u;
            if (zeus_add_u64(bs.off, e->member.total_offset, &noff)) {
                FieldSlice res = {true, sub, noff, e->type->size};
                return res;
            }
            return whole;
        }
        return bs;
    }
    if (e->kind == EXPR_TERNARY) {
        OwnMask tr;
        OwnMask fr;
        FieldSlice ts = expr_root_slice(s, e->ternary.then_expr, &tr, depth + 1u);
        FieldSlice fs = expr_root_slice(s, e->ternary.else_expr, &fr, depth + 1u);
        if (out_roots != NULL) { *out_roots = own_mask_union(s->arena, &tr, &fr); }
        uint32_t rid = 0u;
        OwnMask u = own_mask_union(s->arena, &tr, &fr);
        return own_mask_is_singleton(&u, &rid) ? field_slice_join(ts, fs) : whole;
    }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL) {
        uint32_t id = e->var->id;
        if (out_roots != NULL) { *out_roots = expr_root_mask(s, e); }
        if (id < s->var_count && s->nodes[id].kind == OWN_BORROW) {
            return s->nodes[id].slice;
        }
        return whole;
    }
    if (out_roots != NULL) { *out_roots = expr_root_mask(s, e); }
    return whole;
}

static void check_not_dead_var(OwnCtx *oc, const OwnState *s, const ZeusVar *v, ZeusSourceLoc loc) {
    if (!oc->emit_diags || v == NULL || v->static_global != NULL || v->id >= s->var_count) {
        return;
    }
    const OwnNode *n = &s->nodes[v->id];
    if (n->kind == OWN_DEAD || n->maybe_dead) {
        if (sc_errorf(oc->sc, 1u, loc, false,
                      "do not use a pointer after it was moved, freed, or its owner was invalidated",
                      "use of invalidated/moved/freed pointer '%s'",
                      v->name.ptr != NULL ? v->name.ptr : "") &&
            n->end_reason != NULL && n->end_loc.line > 0u) {
            sc_note(oc->sc, n->end_loc, "pointer '%s' became invalid here (%s)",
                    v->name.ptr != NULL ? v->name.ptr : "", n->end_reason);
        }
    }
}

/* Reject copying a struct by value when it contains _Owned fields (recursively) that are not empty */
static void check_no_owned_struct_copy(OwnCtx *oc, const OwnState *s, const ZeusExpr *src_expr,
                                       ZeusSourceLoc loc, const char *ctx_desc) {
    if (!oc->emit_diags || src_expr == NULL || src_expr->type == NULL) { return; }
    const ZeusType *ty = src_expr->type;
    if (ty->kind != TY_STRUCT && ty->kind != TY_UNION) { return; }
    if (!sc_type_contains_owned(ty, 0u)) { return; }
    const ZeusType *st = unwrap_struct_target(ty);
    bool overflow = false;
    OwnFieldBits omask = type_owned_mask(oc->sc->arena, ty, 0u, false, NULL, &overflow);
    const ZeusExpr *unw = src_expr;
    while (unw->kind == EXPR_CAST && unw->cast.is_implicit) { unw = unw->cast.operand; }
    if (unw->kind == EXPR_COMPOUND_LIT) { return; }
    if (!overflow && fbits_any(&omask)) {
        LvalPath lp;
        if (unw->kind == EXPR_VAR && unw->var != NULL && unw->var->static_global == NULL &&
            unw->var->id < s->var_count) {
            const OwnNode *sn = &s->nodes[unw->var->id];
            if (!sn->has_untracked_owned && !fbits_has_live(&omask, &sn->empty_bits)) { return; }
        } else if (extract_lval_path(unw, &lp) && lp.exact_offset && lp.root_expr != NULL &&
                   lp.root_expr->kind == EXPR_VAR && lp.root_expr->var != NULL &&
                   lp.root_expr->var->static_global == NULL &&
                   lp.root_expr->var->id < s->var_count) {
            const OwnNode *sn = &s->nodes[lp.root_expr->var->id];
            uint64_t sub_end = 0u;
            if (!sn->has_untracked_owned && zeus_add_u64(lp.byte_offset, ty->size, &sub_end)) {
                OwnFieldBits submask =
                    type_owned_submask(oc->sc->arena, lp.root_ty, lp.byte_offset, sub_end);
                if (fbits_any(&submask) && !fbits_has_live(&submask, &sn->empty_bits)) { return; }
            }
        }
    }
    (void)sc_errorf(oc->sc, 6u, loc, false,
                    "pass a pointer to the struct or move each _Owned field explicitly with _Take()",
                    "cannot copy struct '%s' containing live _Owned fields by value (%s)",
                    (st != NULL && st->tag.ptr != NULL) ? st->tag.ptr : "<anon>", ctx_desc);
}

static bool eval_own_stmt_expr_stmt(OwnCtx *oc, OwnState *s, const ZeusStmt *st,
                                    const ZeusVar **outer_locals, uint32_t *outer_cnt,
                                    uint32_t outer_cap, uint32_t depth);

static ExprVal eval_own_expr(OwnCtx *oc, OwnState *s, const ZeusExpr *e, bool consuming_owner);

static void eval_own_init(OwnCtx *oc, OwnState *s, const ZeusInit *init,
                          const ZeusType *dst_ty, uint64_t base_off,
                          const ZeusType *root_agg_ty,
                          int32_t target_var_id, bool target_is_view,
                          OwnFieldBits *io_empty_bits, bool *io_has_stack_root,
                          OwnMask *io_roots, OwnMask *io_pools,
                          uint32_t depth) {
    if (init == NULL) { return; }
    if (depth > 32u) {
        if (oc->emit_diags) {
            (void)sc_error(oc->sc, 6u, init->loc, false,
                           "initializer nesting exceeds Safe C ownership analysis limit",
                           "simplify nested aggregate initializers");
        }
        return;
    }
    if (dst_ty == NULL) { dst_ty = init->type; }
    if (init->kind == INIT_STR) { return; }

    if (init->kind == INIT_EXPR) {
        if (init->expr == NULL) { return; }
        bool is_owned = sc_type_is_owned(dst_ty);
        bool is_static = (dst_ty != NULL && dst_ty->kind == TY_PTR &&
                          sc_type_ptr_kind(dst_ty) == SC_PTR_STATIC);
        bool is_in_pool = (dst_ty != NULL && dst_ty->kind == TY_PTR &&
                           sc_type_ptr_kind(dst_ty) == SC_PTR_IN_POOL);
        bool is_unchecked = (dst_ty != NULL && dst_ty->kind == TY_PTR &&
                             sc_type_ptr_kind(dst_ty) == SC_PTR_UNCHECKED);

        ExprVal rv = eval_own_expr(oc, s, init->expr, is_owned);
        if (rv.is_stack_root && !rv.is_null && io_has_stack_root != NULL) {
            *io_has_stack_root = true;
        }
        if (io_roots != NULL) { (void)own_mask_union_inplace(oc->sc->arena, io_roots, &rv.root_mask); }
        if (io_pools != NULL) { (void)own_mask_union_inplace(oc->sc->arena, io_pools, &rv.pool_mask); }

        if (dst_ty != NULL && dst_ty->kind == TY_PTR) {
            if (is_owned) {
                int32_t bit = -1;
                bool in_sym = false;
                if (root_agg_ty != NULL) {
                    (void)type_owned_mask_ex(NULL, root_agg_ty, base_off, true, &bit, NULL, &in_sym);
                }
                if (!in_sym && bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS &&
                    io_empty_bits != NULL &&
                    !fbits_test(io_empty_bits, (uint32_t)bit) && oc->emit_diags) {
                    (void)sc_error(oc->sc, 4u, init->loc, false,
                                   "duplicate initializer overwrites a live _Owned field",
                                   "initialize each _Owned field at most once");
                }
                if (!rv.is_null) {
                    if (rv.kind != OWN_OWN && rv.kind != OWN_DEAD && oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, init->loc, false,
                                       "cannot store non-owned pointer into _Owned field",
                                       "move an _Owned pointer with _Take() or allocate with malloc/calloc");
                    } else if (rv.kind == OWN_OWN && oc->emit_diags &&
                               !families_match(type_owned_family(dst_ty), rv.maker)) {
                        (void)sc_errorf(oc->sc, 2u, init->loc, false,
                                        "match _Owned_by() deallocator families",
                                        "deallocator family mismatch initializing _Owned field");
                    }
                    if (bit >= 0 && io_empty_bits != NULL) {
                        fbits_clr(oc->sc->arena, io_empty_bits, (uint32_t)bit);
                    }
                } else if (!in_sym && bit >= 0 && io_empty_bits != NULL) {
                    fbits_set(oc->sc->arena, io_empty_bits, (uint32_t)bit);
                }
            } else if (is_static) {
                if (!rv.is_null && rv.kind != OWN_STATIC && oc->emit_diags) {
                    (void)sc_error(oc->sc, 12u, init->loc, false,
                                   "cannot assign non-static pointer to _Static field",
                                   "only string literals, globals, or _Static pointers satisfy _Static lifetime");
                }
            } else if (is_in_pool) {
                if (!rv.is_null && !rv.is_pool_block && oc->emit_diags) {
                    (void)sc_error(oc->sc, 42u, init->loc, false,
                                   "cannot store non-pool pointer into _In_pool field",
                                   "allocate the pointer from the same arena pool");
                }
            } else if (!is_unchecked) {
                if (rv.kind == OWN_OWN && !rv.is_null && oc->emit_diags) {
                    (void)sc_error(oc->sc, 3u, init->loc, false,
                                   "owned allocation stored into non-_Owned field would leak",
                                   "annotate the field with _Owned or store in a local _Owned variable");
                } else if (!target_is_view && !rv.is_null && rv.kind == OWN_BORROW &&
                           oc->emit_diags) {
                    (void)sc_error(oc->sc, 7u, init->loc, false,
                                   "cannot store a borrowed pointer into a non-_View struct field",
                                   "mark the struct 'struct _View' (for locals/params) or make the field _Owned / _In_pool / _Static");
                }
            }
            /* Track top-level and nested local struct _View pointer fields */
            if (target_is_view && target_var_id >= 0 && root_agg_ty != NULL &&
                root_agg_ty->kind == TY_STRUCT) {
                uint8_t vk = (rv.kind == OWN_STATIC || rv.is_null) ? OWN_STATIC : OWN_BORROW;
                bool matched = false;
                uint32_t fi = 0u;
                for (const ZeusField *f = root_agg_ty->fields; f != NULL; f = f->next, fi++) {
                    if (f->offset == base_off && f->type != NULL && f->type->kind == TY_PTR) {
                        set_view_slot(oc, s, (uint32_t)target_var_id, fi, vk,
                                      &rv.root_mask, &rv.pool_mask, &rv.addr_target_mask,
                                      rv.is_stack_root && !rv.is_null, init->loc);
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    fi = 0u;
                    for (const ZeusField *f = root_agg_ty->fields; f != NULL; f = f->next, fi++) {
                        uint64_t fend = 0u;
                        if (f->type != NULL && zeus_add_u64(f->offset, f->type->size, &fend) &&
                            base_off >= f->offset && base_off < fend) {
                            merge_view_slot(oc, s, (uint32_t)target_var_id, fi, vk,
                                            &rv.root_mask, &rv.pool_mask, &rv.addr_target_mask,
                                            rv.is_stack_root && !rv.is_null, init->loc);
                            break;
                        }
                    }
                }
            }
        } else if (dst_ty != NULL && (dst_ty->kind == TY_STRUCT || dst_ty->kind == TY_UNION)) {
            if (sc_type_contains_owned(dst_ty, 0u)) {
                const ZeusExpr *unw = init->expr;
                while (unw->kind == EXPR_CAST && unw->cast.is_implicit) { unw = unw->cast.operand; }
                if (unw->kind == EXPR_COMPOUND_LIT && rv.is_compound_lit) {
                    /* Transfer compound literal's live bits into parent aggregate */
                    if (rv.has_live_owned && root_agg_ty != NULL && io_empty_bits != NULL) {
                        uint64_t sub_end = 0u;
                        if (zeus_add_u64(base_off, dst_ty->size, &sub_end)) {
                            OwnFieldBits submask =
                                type_owned_submask(oc->sc->arena, root_agg_ty, base_off, sub_end);
                            fbits_andnot_inplace(oc->sc->arena, io_empty_bits, &submask);
                        }
                    }
                } else if (!rv.is_move_ret) {
                    check_no_owned_struct_copy(oc, s, init->expr, init->loc,
                                               "aggregate initialization");
                }
                if (rv.is_move_ret && rv.has_live_owned && root_agg_ty != NULL &&
                    io_empty_bits != NULL) {
                    uint64_t sub_end = 0u;
                    if (zeus_add_u64(base_off, dst_ty->size, &sub_end)) {
                        OwnFieldBits submask =
                            type_owned_submask(oc->sc->arena, root_agg_ty, base_off, sub_end);
                        fbits_andnot_inplace(oc->sc->arena, io_empty_bits, &submask);
                    }
                }
            }
        } else if (sc_type_is_owned_handle(dst_ty)) {
            int32_t bit = -1;
            bool in_sym = false;
            if (root_agg_ty != NULL) {
                (void)type_owned_mask_ex(NULL, root_agg_ty, base_off, true, &bit, NULL, &in_sym);
            }
            if (!in_sym && bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS &&
                io_empty_bits != NULL &&
                !fbits_test(io_empty_bits, (uint32_t)bit) && oc->emit_diags) {
                (void)sc_error(oc->sc, 4u, init->loc, false,
                               "duplicate initializer overwrites a live _Owned handle field",
                               "initialize each _Owned handle field at most once");
            }
            bool is_sent = expr_is_owned_sentinel(init->expr, dst_ty) ||
                           (rv.is_null && dst_ty->safec->owned_sentinel == 0);
            if (!is_sent) {
                if (rv.kind == OWN_OWN && oc->emit_diags &&
                    !families_match(type_owned_family(dst_ty), rv.maker)) {
                    (void)sc_errorf(oc->sc, 2u, init->loc, false,
                                    "match _Owned(dtor, sentinel) destructor between source and destination",
                                    "handle destructor mismatch initializing _Owned handle field");
                }
                if (rv.kind != OWN_DEAD && bit >= 0 && io_empty_bits != NULL) {
                    fbits_clr(oc->sc->arena, io_empty_bits, (uint32_t)bit);
                }
            } else if (!in_sym && bit >= 0 && io_empty_bits != NULL) {
                fbits_set(oc->sc->arena, io_empty_bits, (uint32_t)bit);
            }
        } else if (rv.kind == OWN_OWN && !rv.is_null && oc->emit_diags) {
            (void)sc_error(oc->sc, 4u, init->loc, false,
                           "owned handle stored into non-_Owned field would leak",
                           "annotate the field with _Owned_handle(dtor, sentinel) or _Owned_by(dtor, sentinel)");
        }
        return;
    }

    if (init->kind == INIT_LIST) {
        const ZeusType *cur_agg = dst_ty;
        if (cur_agg != NULL && cur_agg->canon != NULL) { cur_agg = cur_agg->canon; }
        uint32_t pos = 0u;
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next, pos++) {
            uint64_t item_off = 0u;
            if (!zeus_add_u64(base_off, it->offset, &item_off)) {
                continue;
            }
            const ZeusType *sub_ty = NULL;
            if (it->value != NULL && it->value->type != NULL) {
                sub_ty = it->value->type;
            } else if (it->field != NULL) {
                sub_ty = it->field->type;
            } else if (cur_agg != NULL && cur_agg->kind == TY_ARRAY) {
                sub_ty = cur_agg->base;
            } else if (cur_agg != NULL && (cur_agg->kind == TY_STRUCT || cur_agg->kind == TY_UNION)) {
                uint32_t fi = 0u;
                for (const ZeusField *sf = cur_agg->fields; sf != NULL; sf = sf->next, fi++) {
                    if (fi == pos) {
                        sub_ty = sf->type;
                        break;
                    }
                }
            }
            eval_own_init(oc, s, it->value, sub_ty, item_off, root_agg_ty,
                          target_var_id, target_is_view, io_empty_bits,
                          io_has_stack_root, io_roots, io_pools, depth + 1u);
        }
    }
}

static void store_into_local(OwnCtx *oc, OwnState *s, const ZeusVar *v, const ZeusExpr *rhs,
                             ZeusSourceLoc loc, bool is_init);

static void init_local_from_list(OwnCtx *oc, OwnState *s, const ZeusVar *v, const ZeusInit *init,
                                 ZeusSourceLoc loc) {
    if (v == NULL || v->static_global != NULL || v->id >= s->var_count) { return; }
    /* Scalar braced init: `int *_Owned p = { malloc(4) };` */
    if (v->type != NULL && zeus_type_is_scalar(v->type)) {
        if (init != NULL && init->items != NULL && init->items->value != NULL &&
            init->items->value->kind == INIT_EXPR) {
            store_into_local(oc, s, v, init->items->value->expr, loc, true);
            return;
        }
        OwnNode *n = &s->nodes[v->id];
        init_node_default(n);
        if (v->type->kind == TY_PTR && sc_type_is_owned(v->type)) {
            n->kind = OWN_OWN;
            n->maker = type_owned_family(v->type);
            n->is_null = true;
        } else if (v->type->kind == TY_PTR) {
            n->kind = OWN_STATIC;
            n->is_null = true;
        }
        return;
    }

    OwnNode *n = &s->nodes[v->id];
    init_node_default(n);
    clear_var_views(s, v->id);

    const ZeusType *agg_ty = (v->type != NULL && v->type->kind == TY_STRUCT)
                                 ? unwrap_struct_target(v->type) : v->type;
    bool overflow = false;
    OwnFieldBits omask = type_owned_mask(oc->sc->arena, agg_ty, 0u, false, NULL, &overflow);
    n->owned_bits = omask;
    n->empty_bits = omask; /* Unmentioned items in C11 INIT_LIST are zero-initialized */
    n->has_untracked_owned = overflow;

    bool is_view = (agg_ty != NULL && sc_type_is_view(agg_ty));
    bool has_stack = false;
    OwnMask roots;
    OwnMask pools;
    own_mask_clear(&roots);
    own_mask_clear(&pools);

    eval_own_init(oc, s, init, agg_ty, 0u, agg_ty, (int32_t)v->id, is_view,
                  &n->empty_bits, &has_stack, &roots, &pools, 0u);
    dyn_empty_kill_var(s, v->id);
}

static void store_into_local(OwnCtx *oc, OwnState *s, const ZeusVar *v, const ZeusExpr *rhs,
                             ZeusSourceLoc loc, bool is_init) {
    if (v == NULL || v->static_global != NULL || v->id >= s->var_count) { return; }

    /* Struct initialized/assigned directly from a compound literal: preserve exact fields! */
    if (v->type != NULL && v->type->kind == TY_STRUCT && rhs != NULL) {
        const ZeusExpr *ru = rhs;
        while (ru->kind == EXPR_CAST && ru->cast.is_implicit) { ru = ru->cast.operand; }
        if (ru->kind == EXPR_COMPOUND_LIT && ru->compound_lit.init != NULL) {
            if (!is_init) {
                check_var_leak(oc, s, v, loc, "overwrite");
                kill_borrows_of_root(s, oc->cfg->var_count, v->id, false, false, loc,
                                     "owner reassigned here");
            }
            init_local_from_list(oc, s, v, ru->compound_lit.init, loc);
            return;
        }
    }

    bool dst_owned_handle = (v->type != NULL && sc_type_is_owned_handle(v->type));
    bool dst_owned = (v->type != NULL && v->type->kind == TY_PTR && sc_type_is_owned(v->type)) ||
                     dst_owned_handle;
    bool dst_static = (v->type != NULL && v->type->kind == TY_PTR &&
                       sc_type_ptr_kind(v->type) == SC_PTR_STATIC);
    bool dst_in_pool = (v->type != NULL && v->type->kind == TY_PTR &&
                        sc_type_ptr_kind(v->type) == SC_PTR_IN_POOL);

    ExprVal rv = eval_own_expr(oc, s, rhs, dst_owned);

    if (!is_init) {
        /* Reject `p = realloc(p, sz)` when p may be non-null (leaks old block on OOM!) */
        if (dst_owned && rv.realloc_from_var == (int32_t)v->id && !rv.realloc_src_was_null &&
            oc->emit_diags) {
            (void)sc_error(oc->sc, 3u, loc, false,
                           "assigning realloc(p, ...) directly back into 'p' leaks the original allocation if realloc returns NULL",
                           "store realloc() into a distinct temporary _Owned variable 'tmp', handle 'if (!tmp)', then assign p = _Take(tmp)");
        }
        /* Overwrite leak check for live owned variable! */
        check_var_leak(oc, s, v, loc, "overwrite");
        /* Reassigning a root invalidates borrows of it! */
        kill_borrows_of_root(s, oc->cfg->var_count, v->id, dst_owned, false, loc,
                             "owner reassigned here");
    }
    dyn_empty_kill_var(s, v->id);

    OwnNode *n = &s->nodes[v->id];
    init_node_default(n);

    if (v->type != NULL && v->type->kind == TY_STRUCT) {
        clear_var_views(s, v->id);
        if (!rv.is_move_ret) {
            check_no_owned_struct_copy(oc, s, rhs, loc, is_init ? "initialization" : "assignment");
        }
        const ZeusType *st = unwrap_struct_target(v->type);
        bool overflow = false;
        n->owned_bits = type_owned_mask(oc->sc->arena, st, 0u, false, NULL, &overflow);
        n->has_untracked_owned = overflow;
        bool rhs_empty_local = false;
        if (rhs != NULL) {
            const ZeusExpr *ru = rhs;
            while (ru->kind == EXPR_CAST && ru->cast.is_implicit) { ru = ru->cast.operand; }
            if (ru->kind == EXPR_VAR && ru->var != NULL && ru->var->static_global == NULL &&
                ru->var->id < s->var_count && !overflow) {
                const OwnNode *sn = &s->nodes[ru->var->id];
                if (!sn->has_untracked_owned && !fbits_has_live(&n->owned_bits, &sn->empty_bits)) {
                    rhs_empty_local = true;
                }
            }
        }
        n->empty_bits = (rv.is_fresh_zeroed || rhs_empty_local) ? n->owned_bits : fbits_zero();

        /* Propagate ViewFieldSlots when assigning/initializing a local struct _View */
        if (st != NULL && sc_type_is_view(st)) {
            const ZeusExpr *ru = rhs;
            while (ru != NULL && ru->kind == EXPR_CAST && ru->cast.is_implicit) {
                ru = ru->cast.operand;
            }
            if (ru != NULL && ru->kind == EXPR_VAR && ru->var != NULL &&
                ru->var->static_global == NULL) {
                uint32_t src_id = ru->var->id;
                uint32_t cur_cnt = s->view_cnt;
                for (uint32_t k = 0u; k < cur_cnt; k++) {
                    if (s->views[k].var_id == src_id) {
                        ViewFieldSlot copy = s->views[k];
                        set_view_slot(oc, s, v->id, copy.field_idx, copy.kind,
                                      &copy.root_mask, &copy.pool_mask, &copy.addr_target_mask,
                                      copy.is_stack_root, loc);
                    }
                }
            } else {
                uint32_t fi = 0u;
                for (const ZeusField *f = st->fields; f != NULL; f = f->next, fi++) {
                    if (f->type != NULL && f->type->kind == TY_PTR) {
                        uint8_t vk = (rv.kind == OWN_STATIC || rv.is_null) ? OWN_STATIC : OWN_BORROW;
                        set_view_slot(oc, s, v->id, fi, vk,
                                      &rv.root_mask, &rv.pool_mask, &rv.addr_target_mask,
                                      rv.is_stack_root, loc);
                    }
                }
            }
        } else if (rv.kind == OWN_BORROW && rv.is_lifetime_bound_ret &&
                   (own_mask_any(&rv.root_mask) || rv.is_stack_root)) {
            n->kind = OWN_BORROW;
            n->root_mask = rv.root_mask;
            n->pool_mask = rv.pool_mask;
            n->is_stack_root = rv.is_stack_root;
            n->is_lifetime_bound_ret = true;
        }
        return;
    }

    if (dst_owned_handle) {
        const char *dst_fam = type_owned_family(v->type);
        bool is_sent = expr_is_owned_sentinel(rhs, v->type) ||
                       (rv.is_null && v->type->safec->owned_sentinel == 0);
        n->kind = OWN_OWN;
        n->maker = dst_fam;
        if (is_sent) {
            n->is_null = true;
        } else if (rv.kind == OWN_OWN) {
            if (oc->emit_diags && !families_match(dst_fam, rv.maker)) {
                (void)sc_errorf(oc->sc, 2u, loc, false,
                                "match _Owned(dtor, sentinel) destructor between source and destination",
                                "handle destructor mismatch: expected '%s', got '%s'",
                                dst_fam, rv.maker != NULL ? rv.maker : "free");
            }
            n->is_null = rv.is_null;
        } else if (rv.kind == OWN_DEAD) {
            n->is_null = true;
        } else {
            /* Raw handle acquisition (e.g. `OwnedFd fd = open(...)` or `MtlOwnedObj o = mtl_new()`) */
            n->is_null = false;
        }
        return;
    }

    if (v->type == NULL || v->type->kind != TY_PTR) {
        if (rv.kind == OWN_OWN && !rv.is_null && oc->emit_diags) {
            (void)sc_error(oc->sc, 4u, loc, false,
                           "owned handle stored into non-_Owned variable would leak",
                           "declare the variable with _Owned_handle(dtor, sentinel) or _Owned_by(dtor, sentinel)");
        }
        n->kind = OWN_NONE;
        n->inits_on_zero_root = rv.inits_on_zero_root;
        return;
    }

    if (dst_owned) {
        const char *dst_fam = type_owned_family(v->type);
        if (rv.is_null) {
            n->kind = OWN_OWN;
            n->maker = dst_fam;
            n->is_null = true;
        } else if (rv.kind == OWN_OWN) {
            if (oc->emit_diags && !families_match(dst_fam, rv.maker)) {
                (void)sc_errorf(oc->sc, 2u, loc, false,
                                "match _Owned_by() deallocator families between source and destination",
                                "deallocator family mismatch: expected '%s', got '%s'",
                                dst_fam, rv.maker != NULL ? rv.maker : "free");
            }
            n->kind = OWN_OWN;
            n->maker = dst_fam;
            n->is_null = false;
            if (rv.realloc_from_var >= 0 && rv.realloc_from_var != (int32_t)v->id &&
                (uint32_t)rv.realloc_from_var < s->var_count) {
                n->grew_var = rv.realloc_from_var;
                s->nodes[(uint32_t)rv.realloc_from_var].awaits_var = (int32_t)v->id;
            }
            if (rv.realloc_field_root >= 0 && (uint32_t)rv.realloc_field_root < s->var_count) {
                n->grew_field_root = rv.realloc_field_root;
                n->grew_field_mask = rv.realloc_field_mask;
            }
            const ZeusType *st = unwrap_struct_target(v->type);
            if (st != NULL) {
                bool overflow = false;
                n->owned_bits = type_owned_mask(oc->sc->arena, st, 0u, false, NULL, &overflow);
                n->has_untracked_owned = overflow;
                n->empty_bits = rv.is_fresh_zeroed ? n->owned_bits : fbits_zero();
            }
        } else if (oc->emit_diags && rv.kind != OWN_DEAD) {
            (void)sc_error(oc->sc, 6u, loc, false,
                           "cannot transfer ownership from a non-owned borrowed pointer",
                           "allocate a fresh owner or move from an _Owned variable with _Take()");
            n->kind = OWN_OWN;
            n->maker = dst_fam;
            n->is_null = true;
        }
    } else if (dst_static) {
        if (!rv.is_null && rv.kind != OWN_STATIC && oc->emit_diags) {
            (void)sc_error(oc->sc, 12u, loc, false,
                           "cannot assign non-static pointer to _Static variable",
                           "only string literals, globals, or _Static pointers satisfy _Static lifetime");
        }
        n->kind = OWN_STATIC;
        n->is_null = rv.is_null;
    } else if (sc_type_ptr_kind(v->type) == SC_PTR_UNCHECKED) {
        n->kind = OWN_UNCHECKED;
        n->is_null = rv.is_null;
    } else {
        /* Local borrow pointer (or local pointer-to-_Owned T *_Owned *pp) */
        if (rv.kind == OWN_STATIC || rv.is_null) {
            n->kind = OWN_STATIC;
            n->is_null = rv.is_null;
        } else if (rv.kind == OWN_OWN && !rv.is_null) {
            if (oc->emit_diags) {
                (void)sc_error(oc->sc, 3u, loc, false,
                               "owned allocation stored into non-_Owned pointer would leak",
                               "declare the variable with _Owned (e.g. T *_Owned _Nullable p = ...)");
            }
            n->kind = OWN_BORROW;
            n->root_mask = rv.root_mask;
        } else {
            n->kind = OWN_BORROW;
            n->root_mask = rv.root_mask;
            n->addr_target_mask = rv.addr_target_mask;
            n->slice = rv.slice;
            n->is_stack_root = rv.is_stack_root;
            n->is_const = (v->type->base != NULL && v->type->base->is_const);
            n->is_until_next = rv.is_until_next;
            n->is_pool_block = rv.is_pool_block || dst_in_pool;
            n->pool_mask = rv.pool_mask;
            if (rv.is_field_cursor && is_owner_out_param_type(v->type)) {
                n->out_param_live = true;
            }
        }
    }
}

static ExprVal eval_own_expr(OwnCtx *oc, OwnState *s, const ZeusExpr *e, bool consuming_owner) {
    ExprVal res;
    memset(&res, 0, sizeof(res));
    res.realloc_from_var = -1;
    res.realloc_field_root = -1;
    res.inits_on_zero_root = -1;
    if (e == NULL) { return res; }

    switch (e->kind) {
        case EXPR_INT_LIT:
            res.is_null = (e->int_val == 0u);
            res.kind = res.is_null ? OWN_STATIC : OWN_NONE;
            return res;

        case EXPR_FLOAT_LIT:
            return res;

        case EXPR_STR_LIT:
        case EXPR_FUNC_REF:
            res.kind = OWN_STATIC;
            return res;

        case EXPR_GLOBAL:
            res.kind = OWN_STATIC;
            return res;

        case EXPR_VAR: {
            const ZeusVar *v = e->var;
            if (v == NULL) { return res; }
            if (v->static_global != NULL) {
                res.kind = OWN_STATIC;
                return res;
            }
            check_not_dead_var(oc, s, v, e->loc);
            if (v->id >= s->var_count) { return res; }
            OwnNode *n = &s->nodes[v->id];

            /* Reading a local struct _View variable by value checks its tracked pointer fields */
            if (v->type != NULL && sc_type_is_view(v->type)) {
                res.kind = OWN_BORROW;
                for (uint32_t k = 0u; k < s->view_cnt; k++) {
                    if (s->views[k].var_id == v->id) {
                        if (s->views[k].kind == OWN_DEAD && oc->emit_diags) {
                            if (sc_errorf(oc->sc, 1u, e->loc, false,
                                          "do not use a struct _View after its owner was modified or freed",
                                          "use of invalidated struct _View '%s'",
                                          v->name.ptr != NULL ? v->name.ptr : "") &&
                                s->views[k].end_reason != NULL && s->views[k].end_loc.line > 0u) {
                                sc_note(oc->sc, s->views[k].end_loc, "invalidated here (%s)",
                                        s->views[k].end_reason);
                            }
                        }
                        if (s->views[k].is_stack_root) { res.is_stack_root = true; }
                        (void)own_mask_union_inplace(oc->sc->arena, &res.root_mask, &s->views[k].root_mask);
                        (void)own_mask_union_inplace(oc->sc->arena, &res.pool_mask, &s->views[k].pool_mask);
                    }
                }
                return res;
            }

            /* If consuming an _Owned variable (move), mark it DEAD and kill its borrows! */
            if (consuming_owner && n->kind == OWN_OWN) {
                res.kind = OWN_OWN;
                res.maker = n->maker;
                res.is_null = n->is_null;
                res.root_mask = own_mask_single(oc->sc->arena, v->id);
                res.is_fresh_zeroed = (fbits_any(&n->owned_bits) && !n->has_untracked_owned &&
                                       !fbits_has_live(&n->owned_bits, &n->empty_bits));
                if (!n->is_null) {
                    n->kind = OWN_DEAD;
                    n->end_loc = e->loc;
                    n->end_reason = "moved here";
                    kill_borrows_of_root(s, oc->cfg->var_count, v->id, true, false,
                                         e->loc, "owner moved here");
                }
                return res;
            }

            /* Borrowing an _Owned or local variable */
            if (n->kind == OWN_OWN) {
                res.kind = OWN_BORROW;
                res.root_mask = own_mask_single(oc->sc->arena, v->id);
                res.is_null = n->is_null;
                res.is_stack_root = false;
                res.pool_mask = own_mask_single(oc->sc->arena, v->id);
                return res;
            }
            if (n->kind == OWN_BORROW) {
                res.kind = OWN_BORROW;
                res.root_mask = n->root_mask;
                res.addr_target_mask = n->addr_target_mask;
                res.slice = n->slice;
                res.is_stack_root = n->is_stack_root;
                res.is_lifetime_bound_ret = n->is_lifetime_bound_ret;
                res.is_null = n->is_null;
                res.is_until_next = n->is_until_next;
                res.is_pool_block = n->is_pool_block;
                res.pool_mask = n->pool_mask;
                return res;
            }
            if (n->kind == OWN_STATIC) {
                res.kind = OWN_STATIC;
                res.is_null = n->is_null;
                return res;
            }
            if (n->kind == OWN_DEAD) {
                res.kind = OWN_DEAD;
                return res;
            }
            res.kind = OWN_BORROW;
            res.root_mask = own_mask_single(oc->sc->arena, v->id);
            res.is_stack_root = !v->is_param;
            return res;
        }

        case EXPR_COMPOUND_LIT: {
            res.is_compound_lit = true;
            const ZeusType *cty = e->type;
            if (cty != NULL && cty->canon != NULL) { cty = cty->canon; }
            bool overflow = false;
            OwnFieldBits omask = type_owned_mask(oc->sc->arena, cty, 0u, false, NULL, &overflow);
            OwnFieldBits emask = omask;
            bool has_stack = false;
            OwnMask roots;
            OwnMask pools;
            own_mask_clear(&roots);
            own_mask_clear(&pools);

            bool is_view = (cty != NULL && sc_type_is_view(cty));
            eval_own_init(oc, s, e->compound_lit.init, cty, 0u, cty, -1, is_view,
                          &emask, &has_stack, &roots, &pools, 0u);

            res.kind = OWN_BORROW;
            res.is_stack_root = has_stack;
            res.root_mask = roots;
            res.pool_mask = pools;
            res.init_owned_bits = omask;
            res.init_empty_bits = emask;
            res.init_overflow = overflow;
            res.has_live_owned = overflow || fbits_has_live(&omask, &emask);
            return res;
        }

        case EXPR_SAFEC_TAKE: {
            const ZeusExpr *lv = e->safec_take.lval;
            res.from_take = true;
            if (lv != NULL && lv->kind == EXPR_VAR && lv->var != NULL &&
                lv->var->static_global == NULL && lv->var->id < s->var_count) {
                const ZeusVar *v = lv->var;
                check_not_dead_var(oc, s, v, e->loc);
                OwnNode *n = &s->nodes[v->id];
                if (n->kind == OWN_OWN) {
                    res.kind = OWN_OWN;
                    res.maker = n->maker;
                    res.is_null = n->is_null;
                    res.is_fresh_zeroed = (fbits_any(&n->owned_bits) && !n->has_untracked_owned &&
                                           !fbits_has_live(&n->owned_bits, &n->empty_bits));
                    n->kind = OWN_DEAD;
                    n->is_null = true;
                    n->end_loc = e->loc;
                    n->end_reason = "moved via _Take() here";
                    kill_borrows_of_root(s, oc->cfg->var_count, v->id, true, false,
                                         e->loc, "owner moved via _Take() here");
                    return res;
                }
                if (oc->emit_diags && n->kind != OWN_DEAD) {
                    (void)sc_error(oc->sc, 6u, e->loc, false,
                                   "_Take() requires an _Owned pointer variable or field",
                                   "only _Owned pointers can be moved with _Take()");
                }
                return res;
            }
            if (lv != NULL && lv->kind == EXPR_MEMBER && lv->member.field != NULL) {
                const ZeusExpr *base = lv->member.base;
                (void)eval_own_expr(oc, s, base, false);
                LvalPath lp;
                bool have_lp = extract_lval_path(lv, &lp);
                /* Cannot _Take() through a const pointer or const struct! */
                if (oc->emit_diags) {
                    const ZeusType *bt = (base != NULL && base->type != NULL)
                                             ? (lv->member.is_arrow ? base->type->base : base->type)
                                             : NULL;
                    if ((bt != NULL && bt->is_const) || (have_lp && lp.has_const_base)) {
                        (void)sc_error(oc->sc, 8u, e->loc, false,
                                       "cannot _Take() an _Owned field through a const pointer",
                                       "pass a mutable (non-const) pointer to take ownership of a field");
                    }
                }
                OwnMask rmask;
                FieldSlice take_sl = expr_root_slice(s, lv, &rmask, 0u);
                if (!own_mask_any(&rmask)) {
                    rmask = have_lp && lp.root_expr != NULL
                                ? expr_root_mask(s, lp.root_expr)
                                : expr_root_mask(s, base);
                    take_sl = field_slice_whole();
                }
                uint32_t rid = 0u;
                if (have_lp && lp.exact_offset && own_mask_is_singleton(&rmask, &rid) &&
                    rid < s->var_count) {
                    int32_t bit = -1;
                    bool in_sym = false;
                    (void)type_owned_mask_ex(NULL, lp.root_ty, lp.byte_offset, true, &bit, NULL, &in_sym);
                    if (bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS) {
                        if (in_sym) {
                            dyn_empty_add(s, dyn_empty_make_const(rid, lp.byte_offset));
                        } else {
                            fbits_set(oc->sc->arena, &s->nodes[rid].empty_bits, (uint32_t)bit);
                        }
                    }
                }
                {
                    DynEmptySlot dkey;
                    if (extract_dyn_slot_key(s, lv, &dkey)) {
                        dyn_empty_add(s, dkey);
                    }
                }
                uint32_t take_skip = borrowed_struct_base_skip_var(lv);
                kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &rmask, take_sl, false, false,
                                              take_skip, e->loc,
                                              "owned field moved via _Take() here");
                if (sc_type_is_owned(lv->type)) {
                    res.kind = OWN_OWN;
                    res.maker = type_owned_family(lv->type);
                    res.is_null = false;
                } else if (oc->emit_diags) {
                    (void)sc_error(oc->sc, 6u, e->loc, false,
                                   "_Take() requires an _Owned field",
                                   "annotate the field with _Owned to allow moving it");
                }
                return res;
            }
            if (lv != NULL && lv->kind == EXPR_UNARY && lv->unary.op == UN_DEREF) {
                /* First check if this is an array subscript on an _Owned array (`_Take(arr[i])`),
                 * skipping pointer-to-_Owned cursors (`_Take(*cur)`) so they route to the
                 * dedicated pointer-to-_Owned branch below (clearing out_param_live & keeping cur). */
                bool is_owner_ptr_var = (lv->unary.operand != NULL &&
                                         lv->unary.operand->kind == EXPR_VAR &&
                                         lv->unary.operand->var != NULL &&
                                         lv->unary.operand->var->static_global == NULL &&
                                         is_owner_out_param_type(lv->unary.operand->var->type));
                LvalPath lp;
                if (!is_owner_ptr_var && extract_lval_path(lv, &lp) && lp.root_ty != NULL &&
                    (lp.root_ty->kind == TY_ARRAY || lp.root_ty->kind == TY_STRUCT) &&
                    sc_type_contains_owned(lp.root_ty, 0u)) {
                    (void)eval_own_expr(oc, s, lv->unary.operand, false);
                    OwnMask rmask = expr_root_mask(s, lp.root_expr);
                    uint32_t rid = 0u;
                    if (lp.exact_offset && own_mask_is_singleton(&rmask, &rid) &&
                        rid < s->var_count) {
                        int32_t bit = -1;
                        bool in_sym = false;
                        (void)type_owned_mask_ex(NULL, lp.root_ty, lp.byte_offset, true, &bit, NULL, &in_sym);
                        if (bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS) {
                            if (in_sym) {
                                dyn_empty_add(s, dyn_empty_make_const(rid, lp.byte_offset));
                            } else {
                                fbits_set(oc->sc->arena, &s->nodes[rid].empty_bits, (uint32_t)bit);
                            }
                        }
                    }
                    {
                        DynEmptySlot dkey;
                        if (extract_dyn_slot_key(s, lv, &dkey)) {
                            dyn_empty_add(s, dkey);
                        }
                    }
                    uint32_t take_skip = borrowed_struct_base_skip_var(lv);
                    kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &rmask,
                                                  field_slice_whole(), false, false, take_skip,
                                                  e->loc, "owned element moved via _Take() here");
                    if (sc_type_is_owned(lv->type)) {
                        res.kind = OWN_OWN;
                        res.maker = type_owned_family(lv->type);
                        res.is_null = false;
                    }
                    return res;
                }

                /* Pointer-to-_Owned deref: `_Take(*pp)` or `_Take(*out)` or `_Take(*(&p))` (T7-7) */
                ExprVal pv = eval_own_expr(oc, s, lv->unary.operand, false);
                {
                    DynEmptySlot dkey;
                    if (extract_dyn_slot_key(s, lv, &dkey)) {
                        dyn_empty_add(s, dkey);
                    }
                }
                if (lv->unary.operand != NULL && lv->unary.operand->kind == EXPR_VAR &&
                    lv->unary.operand->var != NULL && lv->unary.operand->var->static_global == NULL &&
                    lv->unary.operand->var->id < s->var_count &&
                    is_owner_out_param_type(lv->unary.operand->var->type)) {
                    s->nodes[lv->unary.operand->var->id].out_param_live = false;
                    if (lv->unary.operand->var->is_param) {
                        kill_borrows_of_root(s, oc->cfg->var_count, lv->unary.operand->var->id,
                                             true, false, e->loc,
                                             "owner out-parameter moved via _Take(*out) here");
                    }
                }
                if (own_mask_any(&pv.addr_target_mask)) {
                    uint32_t tid = 0u;
                    bool is_single = own_mask_is_singleton(&pv.addr_target_mask, &tid);
                    for (uint32_t id = 0u; id < oc->cfg->var_count; id++) {
                        if (!own_mask_test(&pv.addr_target_mask, id)) { continue; }
                        if (oc->cfg->vars[id] != NULL) {
                            check_not_dead_var(oc, s, oc->cfg->vars[id], e->loc);
                        }
                        OwnNode *tn = &s->nodes[id];
                        if (is_single && id == tid) {
                            if (tn->kind == OWN_OWN) {
                                res.kind = OWN_OWN;
                                res.maker = tn->maker;
                                res.is_null = tn->is_null;
                                res.is_fresh_zeroed = (fbits_any(&tn->owned_bits) &&
                                                       !tn->has_untracked_owned &&
                                                       !fbits_has_live(&tn->owned_bits,
                                                                       &tn->empty_bits));
                                tn->kind = OWN_DEAD;
                                tn->is_null = true;
                                tn->end_loc = e->loc;
                                tn->end_reason = "moved via _Take(*ptr) here";
                            }
                        } else {
                            /* Multiple possible targets: mark each maybe_dead so UAF/double-free
                             * and untaken leak are both caught conservatively. */
                            tn->maybe_dead = true;
                            tn->end_loc = e->loc;
                            tn->end_reason = "may have been moved via _Take(*ptr) here";
                        }
                        kill_borrows_of_root(s, oc->cfg->var_count, id, true, false, e->loc,
                                             "owner moved via _Take(*ptr) here");
                    }
                } else {
                    uint32_t rid = 0u;
                    if (own_mask_is_singleton(&pv.root_mask, &rid) && rid < oc->cfg->var_count &&
                        oc->cfg->vars[rid] != NULL &&
                        oc->cfg->vars[rid]->is_param &&
                        is_owner_out_param_type(oc->cfg->vars[rid]->type)) {
                        s->nodes[rid].out_param_live = false;
                    }
                    /* P1-2: keep local cursor `cur` itself alive when taking `*cur` so `*cur = _Take(v->next)` works! */
                    uint32_t cur_skip = (lv->unary.operand != NULL &&
                                         lv->unary.operand->kind == EXPR_VAR &&
                                         lv->unary.operand->var != NULL &&
                                         lv->unary.operand->var->static_global == NULL &&
                                         is_owner_out_param_type(lv->unary.operand->var->type))
                                            ? lv->unary.operand->var->id
                                            : UINT32_MAX;
                    kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &pv.root_mask,
                                                  pv.slice, true, false, cur_skip,
                                                  e->loc, "owner moved via _Take(*ptr) here");
                }
                if (sc_type_is_owned(lv->type) && res.kind == OWN_NONE) {
                    res.kind = OWN_OWN;
                    res.maker = type_owned_family(lv->type);
                    res.is_null = false;
                } else if (!sc_type_is_owned(lv->type) && oc->emit_diags) {
                    (void)sc_error(oc->sc, 6u, e->loc, false,
                                   "_Take() requires an _Owned pointer target",
                                   "only _Owned pointers can be moved with _Take()");
                }
                return res;
            }
            return res;
        }

        case EXPR_UNARY: {
            if (e->unary.op == UN_ADDR) {
                const ZeusExpr *op = e->unary.operand;
                if (op != NULL && sc_type_is_owned(op->type)) {
                    /* T7-7: allow &p for local _Owned var (tracked via addr_target_mask).
                     * P1-2: allow &s->field / &(*cur)->next for linked-list field cursors
                     * (tracked with out_param_live=true so overwrite without _Take still fails!). */
                    if (op->kind == EXPR_VAR && op->var != NULL &&
                        op->var->static_global == NULL) {
                        res.kind = OWN_BORROW;
                        res.addr_target_mask = own_mask_single(oc->sc->arena, op->var->id);
                        res.is_stack_root = true;
                        return res;
                    }
                    if (op->kind == EXPR_MEMBER && op->member.field != NULL &&
                        op->member.base != NULL) {
                        const ZeusType *bt = op->member.base->type;
                        if (op->member.is_arrow && bt != NULL && bt->kind == TY_PTR) {
                            bt = bt->base;
                        }
                        if (oc->emit_diags && bt != NULL && bt->is_const) {
                            (void)sc_error(oc->sc, 8u, e->loc, false,
                                           "cannot take mutable address of _Owned field through const pointer",
                                           "use a mutable pointer to borrow an _Owned link field");
                        }
                        ExprVal bv = eval_own_expr(oc, s, op->member.base, false);
                        OwnMask rmask;
                        FieldSlice sl = expr_root_slice(s, op, &rmask, 0u);
                        res.kind = OWN_BORROW;
                        res.root_mask = own_mask_any(&rmask) ? rmask : bv.root_mask;
                        res.slice = sl;
                        res.is_stack_root = bv.is_stack_root;
                        res.is_field_cursor = true;
                        return res;
                    }
                    if (oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, e->loc, false,
                                       "cannot take address of _Owned field or element",
                                       "move the _Owned value directly with _Take() instead of taking its address");
                    }
                    return res;
                }
                if (op != NULL && is_owner_out_param_type(op->type)) {
                    if (oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, e->loc, false,
                                       "cannot take address of pointer-to-_Owned variable",
                                       "pass the owner pointer directly as a single-level T *_Owned * out-parameter");
                    }
                    return res;
                }
                if (op != NULL && op->kind == EXPR_VAR && op->var != NULL) {
                    if (op->var->static_global != NULL) {
                        res.kind = OWN_STATIC;
                        return res;
                    }
                    res.kind = OWN_BORROW;
                    res.root_mask = own_mask_single(oc->sc->arena, op->var->id);
                    res.is_stack_root = true;
                    return res;
                }
                if (op != NULL && op->kind == EXPR_GLOBAL) {
                    res.kind = OWN_STATIC;
                    return res;
                }
                ExprVal ov = eval_own_expr(oc, s, op, false);
                if (op != NULL && op->kind == EXPR_COMPOUND_LIT) {
                    if (ov.has_live_owned && oc->emit_diags) {
                        (void)sc_error(oc->sc, 4u, e->loc, false,
                                       "taking address of compound literal with live _Owned fields leaks ownership",
                                       "store the struct in a named local variable before taking its address");
                    }
                    res.kind = OWN_BORROW;
                    res.root_mask = ov.root_mask;
                    res.is_stack_root = true;
                    return res;
                }
                res.kind = (ov.kind == OWN_STATIC) ? OWN_STATIC : OWN_BORROW;
                res.root_mask = ov.root_mask;
                res.slice = ov.slice;
                res.is_stack_root = ov.is_stack_root;
                res.pool_mask = ov.pool_mask;
                res.is_pool_block = ov.is_pool_block;
                return res;
            }
            if (e->unary.op == UN_DEREF) {
                ExprVal pv = eval_own_expr(oc, s, e->unary.operand, false);
                /* Reading *pp where pp points to local _Owned var(s) checks liveness & borrows from target! */
                if (own_mask_any(&pv.addr_target_mask)) {
                    for (uint32_t id = 0u; id < oc->cfg->var_count; id++) {
                        if (own_mask_test(&pv.addr_target_mask, id) && oc->cfg->vars[id] != NULL) {
                            check_not_dead_var(oc, s, oc->cfg->vars[id], e->loc);
                        }
                    }
                    res.kind = OWN_BORROW;
                    res.root_mask = own_mask_union(oc->sc->arena, &pv.root_mask, &pv.addr_target_mask);
                    res.is_stack_root = false;
                    res.pool_mask = pv.addr_target_mask;
                    return res;
                }
                res.kind = (pv.kind == OWN_STATIC) ? OWN_STATIC : OWN_BORROW;
                res.root_mask = pv.root_mask;
                res.slice = pv.slice;
                res.slice.is_substruct = false;
                res.is_stack_root = pv.is_stack_root;
                res.pool_mask = pv.pool_mask;
                res.is_pool_block = pv.is_pool_block;
                return res;
            }
            (void)eval_own_expr(oc, s, e->unary.operand, false);
            if ((e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) &&
                e->unary.operand != NULL && e->unary.operand->kind == EXPR_VAR &&
                e->unary.operand->var != NULL && e->unary.operand->var->static_global == NULL) {
                dyn_empty_kill_var(s, e->unary.operand->var->id);
            }
            return res;
        }

        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            (void)eval_own_expr(oc, s, e->unary.operand, false);
            if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_VAR &&
                e->unary.operand->var != NULL && e->unary.operand->var->static_global == NULL) {
                dyn_empty_kill_var(s, e->unary.operand->var->id);
            }
            return res;

        case EXPR_MEMBER: {
            ExprVal bv = eval_own_expr(oc, s, e->member.base, false);
            /* Check if reading a field of a local struct _View */
            if (!e->member.is_arrow && e->member.base != NULL &&
                e->member.base->kind == EXPR_VAR && e->member.base->var != NULL &&
                sc_type_is_view(e->member.base->type) && e->member.field != NULL) {
                uint32_t vid = e->member.base->var->id;
                uint32_t fi = 0u;
                for (const ZeusField *f = e->member.base->type->fields; f != NULL; f = f->next, fi++) {
                    if (f == e->member.field) { break; }
                }
                for (uint32_t k = 0u; k < s->view_cnt; k++) {
                    if (s->views[k].var_id == vid && s->views[k].field_idx == fi) {
                        if (s->views[k].kind == OWN_DEAD && oc->emit_diags) {
                            if (sc_errorf(oc->sc, 1u, e->loc, false,
                                          "do not use a _View field after its owner was modified or freed",
                                          "use of invalidated _View field '%s.%s'",
                                          e->member.base->var->name.ptr,
                                          e->member.field->name.ptr) &&
                                s->views[k].end_reason != NULL && s->views[k].end_loc.line > 0u) {
                                sc_note(oc->sc, s->views[k].end_loc, "invalidated here (%s)",
                                        s->views[k].end_reason);
                            }
                        }
                        res.kind = s->views[k].kind;
                        res.root_mask = s->views[k].root_mask;
                        res.pool_mask = s->views[k].pool_mask;
                        res.addr_target_mask = s->views[k].addr_target_mask;
                        res.is_stack_root = s->views[k].is_stack_root;
                        return res;
                    }
                }
            }
            if (sc_type_ptr_kind(e->type) == SC_PTR_STATIC) {
                res.kind = OWN_STATIC;
                return res;
            }
            res.kind = (bv.kind == OWN_STATIC) ? OWN_STATIC : OWN_BORROW;
            res.root_mask = bv.root_mask;
            res.is_stack_root = bv.is_stack_root;
            res.is_pool_block = (sc_type_ptr_kind(e->type) == SC_PTR_IN_POOL) || bv.is_pool_block;
            res.pool_mask = bv.pool_mask;
            {
                OwnMask sl_roots;
                FieldSlice sl = expr_root_slice(s, e, &sl_roots, 0u);
                if (sl.exact && own_mask_equal(&sl_roots, &res.root_mask)) {
                    res.slice = sl;
                }
            }
            return res;
        }

        case EXPR_CAST: {
            if (e->type != NULL && e->type->kind == TY_VOID &&
                e->cast.operand != NULL && e->cast.operand->kind == EXPR_SAFEC_TAKE) {
                (void)eval_own_expr(oc, s, e->cast.operand, true);
                return res;
            }
            ExprVal ov = eval_own_expr(oc, s, e->cast.operand, consuming_owner);
            if (e->type != NULL && e->type->kind == TY_VOID) {
                if (ov.kind == OWN_OWN && !ov.is_null && !ov.from_take && oc->emit_diags) {
                    (void)sc_error(oc->sc, 3u, e->loc, false,
                                   "discarding _Owned return value leaks memory",
                                   "store into an _Owned variable and free it");
                } else if (ov.has_live_owned && oc->emit_diags) {
                    (void)sc_error(oc->sc, 4u, e->loc, false,
                                   "discarding struct with live _Owned fields leaks memory",
                                   "capture the struct in a local variable and free its _Owned fields");
                }
                return res;
            }
            return ov;
        }

        case EXPR_BINARY: {
            /* T7-11: short-circuit && and || must split and join so RHS effects are conditional */
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                bool is_and = (e->binary.op == BIN_LOGAND);
                (void)eval_own_expr(oc, s, e->binary.lhs, false);
                OwnState *rhs_s = own_acquire_scratch(oc, oc->branch_depth);
                if (rhs_s != NULL) {
                    oc->branch_depth++;
                    own_state_copy(rhs_s, s, oc->cfg->var_count);
                    /* Short-circuit branch stays in *s */
                    apply_own_branch_edge(s, e->binary.lhs, !is_and, oc->cfg->var_count);
                    /* RHS branch runs in *rhs_s */
                    apply_own_branch_edge(rhs_s, e->binary.lhs, is_and, oc->cfg->var_count);
                    (void)eval_own_expr(oc, rhs_s, e->binary.rhs, false);
                    (void)own_state_join(s, rhs_s, oc->cfg->var_count);
                    oc->branch_depth--;
                } else {
                    if (oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, e->loc, false,
                                       "logical expression nesting exceeds Safe C ownership analysis limit",
                                       "split complex &&/|| expressions into separate statements");
                    }
                    (void)eval_own_expr(oc, s, e->binary.rhs, false);
                }
                return res;
            }
            ExprVal lv = eval_own_expr(oc, s, e->binary.lhs, false);
            ExprVal rv = eval_own_expr(oc, s, e->binary.rhs, false);
            if ((e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
                e->type != NULL && e->type->kind == TY_PTR) {
                return (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR) ? lv : rv;
            }
            return res;
        }

        case EXPR_ASSIGN: {
            const ZeusExpr *lhs = e->assign.lhs;
            if (e->assign.is_compound) {
                (void)eval_own_expr(oc, s, lhs, false);
                (void)eval_own_expr(oc, s, e->assign.rhs, false);
                if (lhs != NULL && lhs->kind == EXPR_VAR && lhs->var != NULL &&
                    lhs->var->static_global == NULL) {
                    dyn_empty_kill_var(s, lhs->var->id);
                }
                return res;
            }
            if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->static_global == NULL) {
                store_into_local(oc, s, lhs->var, e->assign.rhs, e->loc, false);
                return res;
            }
            /* Storing into a struct field `s.f = rhs` or `s->f = rhs` or nested `a.in.p = rhs` */
            if (lhs->kind == EXPR_MEMBER && lhs->member.field != NULL) {
                const ZeusExpr *base = lhs->member.base;
                ExprVal bv = eval_own_expr(oc, s, base, false);
                bool fld_owned = sc_type_is_owned(lhs->type);
                bool fld_in_pool = (sc_type_ptr_kind(lhs->type) == SC_PTR_IN_POOL);
                bool fld_static = (sc_type_ptr_kind(lhs->type) == SC_PTR_STATIC);
                bool fld_unchecked = (sc_type_ptr_kind(lhs->type) == SC_PTR_UNCHECKED);
                ExprVal rv = eval_own_expr(oc, s, e->assign.rhs, fld_owned);

                const ZeusType *st_ty = unwrap_struct_target(base->type);
                bool base_is_view = (st_ty != NULL && sc_type_is_view(st_ty));

                /* Track local struct _View pointer fields */
                if (!lhs->member.is_arrow && base->kind == EXPR_VAR && base->var != NULL &&
                    base_is_view && lhs->type != NULL && lhs->type->kind == TY_PTR) {
                    uint32_t vid = base->var->id;
                    uint32_t fi = 0u;
                    for (const ZeusField *f = st_ty->fields; f != NULL; f = f->next, fi++) {
                        if (f == lhs->member.field) { break; }
                    }
                    uint8_t vk = (rv.kind == OWN_STATIC || rv.is_null) ? OWN_STATIC : OWN_BORROW;
                    set_view_slot(oc, s, vid, fi, vk,
                                  &rv.root_mask, &rv.pool_mask, &rv.addr_target_mask,
                                  rv.is_stack_root && !rv.is_null, e->loc);
                    return res;
                }

                /* Assigning a nested struct field containing _Owned (T7-9) */
                if (lhs->type != NULL && (lhs->type->kind == TY_STRUCT || lhs->type->kind == TY_UNION) &&
                    sc_type_contains_owned(lhs->type, 0u)) {
                    const ZeusExpr *ru = e->assign.rhs;
                    while (ru != NULL && ru->kind == EXPR_CAST && ru->cast.is_implicit) {
                        ru = ru->cast.operand;
                    }
                    if (!(ru != NULL && ru->kind == EXPR_COMPOUND_LIT && rv.is_compound_lit) &&
                        !rv.is_move_ret) {
                        check_no_owned_struct_copy(oc, s, e->assign.rhs, e->loc,
                                                   "member assignment");
                    }
                    LvalPath lp;
                    if (extract_lval_path(lhs, &lp) && lp.exact_offset && lp.root_expr != NULL) {
                        OwnMask rmask = expr_root_mask(s, lp.root_expr);
                        uint64_t sub_end = 0u;
                        if (zeus_add_u64(lp.byte_offset, lhs->type->size, &sub_end)) {
                            OwnFieldBits submask =
                                type_owned_submask(oc->sc->arena, lp.root_ty, lp.byte_offset, sub_end);
                            for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                                if (!own_mask_test(&rmask, rid)) { continue; }
                                OwnNode *rn = &s->nodes[rid];
                                if (fbits_has_live(&submask, &rn->empty_bits) && oc->emit_diags) {
                                    (void)sc_error(oc->sc, 4u, e->loc, false,
                                                   "overwriting struct field containing live _Owned pointers leaks previous allocations",
                                                   "free(_Take(...)) all _Owned subfields before overwriting");
                                }
                                if (rv.has_live_owned) {
                                    fbits_andnot_inplace(oc->sc->arena, &rn->empty_bits, &submask);
                                }
                            }
                        }
                    }
                    return res;
                }

                /* Non-_View struct storing a borrow into an unannotated pointer field -> SC0007 */
                if (!base_is_view && lhs->type != NULL && lhs->type->kind == TY_PTR &&
                    !fld_owned && !fld_static && !fld_unchecked && !fld_in_pool &&
                    !rv.is_null && rv.kind == OWN_BORROW && oc->emit_diags) {
                    (void)sc_error(oc->sc, 7u, e->loc, false,
                                   "cannot store a borrowed pointer into a non-_View struct field",
                                   "mark the struct 'struct _View' (for locals/params) or make the field _Owned / _In_pool / _Static");
                }

                /* Pool rule H2/H3: storing into _In_pool field checks exact single pool_home match */
                if (fld_in_pool && !rv.is_null && oc->emit_diags) {
                    if (!rv.is_pool_block) {
                        (void)sc_error(oc->sc, 42u, e->loc, false,
                                       "cannot store non-pool pointer into _In_pool field",
                                       "allocate the pointer from the same arena pool");
                    } else if (own_mask_any(&bv.pool_mask) && own_mask_any(&rv.pool_mask)) {
                        uint32_t bp = 0u;
                        uint32_t rp = 0u;
                        bool same = own_mask_is_singleton(&bv.pool_mask, &bp) &&
                                    own_mask_is_singleton(&rv.pool_mask, &rp) &&
                                    bp == rp;
                        if (!same) {
                            (void)sc_error(oc->sc, 42u, e->loc, false,
                                           "cannot store _In_pool pointer from a different arena pool",
                                           "both source and destination blocks must belong to the same pool");
                        }
                    }
                }

                if (fld_owned) {
                    if ((rv.realloc_from_var >= 0 || rv.realloc_field_root >= 0) &&
                        !rv.realloc_src_was_null && oc->emit_diags) {
                        (void)sc_error(oc->sc, 3u, e->loc, false,
                                       "storing realloc() directly into an _Owned struct field leaks the old allocation on OOM",
                                       "store realloc() in a temporary _Owned local, check for NULL, then assign via _Take()");
                    }
                    LvalPath lp;
                    bool have_lp = extract_lval_path(lhs, &lp);
                    DynEmptySlot dkey;
                    bool is_dyn_slot = extract_dyn_slot_key(s, lhs, &dkey);
                    bool dyn_known_empty = is_dyn_slot && dyn_empty_has(s, dkey);
                    OwnMask rmask = have_lp && lp.root_expr != NULL
                                        ? expr_root_mask(s, lp.root_expr)
                                        : expr_root_mask(s, base);
                    int32_t bit = -1;
                    bool field_overflow = false;
                    bool in_sym = false;
                    if (!is_dyn_slot && have_lp && lp.exact_offset) {
                        (void)type_owned_mask_ex(NULL, lp.root_ty, lp.byte_offset, true, &bit,
                                                 &field_overflow, &in_sym);
                    }
                    int32_t dyn_sym_bit = -1;
                    if (is_dyn_slot && have_lp && lp.root_ty != NULL) {
                        bool d_sym = false;
                        uint64_t df = 0u;
                        if (zeus_add_u64(dkey.arr_off, dkey.field_off, &df)) {
                            (void)type_owned_mask_ex(NULL, lp.root_ty, df, true, &dyn_sym_bit, NULL, &d_sym);
                            if (!d_sym) { dyn_sym_bit = -1; }
                        }
                    }
                    uint32_t single_rid = 0u;
                    bool is_single_root = own_mask_is_singleton(&rmask, &single_rid);
                    bool lhs_is_handle = sc_type_is_owned_handle(lhs->type);
                    bool rhs_is_empty = lhs_is_handle
                                            ? (expr_is_owned_sentinel(e->assign.rhs, lhs->type) ||
                                               (rv.is_null && lhs->type->safec->owned_sentinel == 0))
                                            : rv.is_null;
                    for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                        if (!own_mask_test(&rmask, rid)) { continue; }
                        OwnNode *rn = &s->nodes[rid];
                        if (is_dyn_slot) {
                            if (!dyn_known_empty) {
                                bool all_empty = !rn->has_untracked_owned &&
                                                 ((dyn_sym_bit >= 0)
                                                      ? fbits_test(&rn->empty_bits, (uint32_t)dyn_sym_bit)
                                                      : !fbits_has_live(&rn->owned_bits, &rn->empty_bits));
                                if (!(all_empty && have_lp && !lp.exact_offset) && oc->emit_diags) {
                                    (void)sc_error(oc->sc, 4u, e->loc, false,
                                                   "overwriting dynamically indexed _Owned element may leak previous allocation",
                                                   "free(_Take(...)) or check '== NULL' before overwriting the element");
                                }
                            }
                            if (!rhs_is_empty) {
                                if (dyn_sym_bit >= 0) {
                                    fbits_clr(oc->sc->arena, &rn->empty_bits, (uint32_t)dyn_sym_bit);
                                } else {
                                    fbits_clear(&rn->empty_bits);
                                }
                            }
                        } else if (bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS) {
                            bool slot_empty = fbits_test(&rn->empty_bits, (uint32_t)bit) ||
                                              (in_sym && dyn_empty_has(s, dyn_empty_make_const(rid, lp.byte_offset)));
                            if (!slot_empty && oc->emit_diags) {
                                (void)sc_errorf(oc->sc, 4u, e->loc, false,
                                                "free(_Take(s->field)) before overwriting it",
                                                "overwriting non-empty _Owned field '%s' leaks previous allocation",
                                                lhs->member.field->name.ptr != NULL
                                                    ? lhs->member.field->name.ptr : "");
                            }
                            if (rhs_is_empty) {
                                if (is_single_root) {
                                    if (in_sym) {
                                        dyn_empty_add(s, dyn_empty_make_const(rid, lp.byte_offset));
                                    } else {
                                        fbits_set(oc->sc->arena, &rn->empty_bits, (uint32_t)bit);
                                    }
                                }
                            } else {
                                fbits_clr(oc->sc->arena, &rn->empty_bits, (uint32_t)bit);
                                if (in_sym) {
                                    dyn_empty_remove(s, dyn_empty_make_const(rid, lp.byte_offset));
                                }
                            }
                        } else if (!rhs_is_empty) {
                            if (have_lp && lp.exact_offset &&
                                (field_overflow || rn->has_untracked_owned)) {
                                if (oc->emit_diags) {
                                    (void)sc_errorf(oc->sc, 4u, e->loc, false,
                                                    "reduce _Owned fields/elements per aggregate below the Safe C tracking limit",
                                                    "_Owned field '%s' exceeds the Safe C per-aggregate _Owned slot tracking limit and cannot be proven empty before overwrite",
                                                    lhs->member.field->name.ptr != NULL
                                                        ? lhs->member.field->name.ptr : "");
                                }
                            } else if (fbits_has_live(&rn->owned_bits, &rn->empty_bits) &&
                                       oc->emit_diags) {
                                (void)sc_error(oc->sc, 4u, e->loc, false,
                                               "overwriting dynamically indexed _Owned element may leak previous allocation",
                                               "free(_Take(...)) the existing element before overwriting");
                            }
                            fbits_clear(&rn->empty_bits);
                        }
                    }
                    if (is_dyn_slot) {
                        if (rhs_is_empty) {
                            dyn_empty_add(s, dkey);
                        } else {
                            dyn_empty_remove(s, dkey);
                        }
                    }
                    OwnMask fsl_roots;
                    FieldSlice fsl = expr_root_slice(s, lhs, &fsl_roots, 0u);
                    if (!own_mask_equal(&fsl_roots, &rmask)) { fsl = field_slice_whole(); }
                    uint32_t assign_skip = borrowed_struct_base_skip_var(lhs);
                    kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &rmask, fsl, false, false,
                                                  assign_skip, e->loc,
                                                  "owned struct field modified here");
                    if (lhs_is_handle) {
                        if (!rhs_is_empty && rv.kind == OWN_OWN && oc->emit_diags &&
                            !families_match(type_owned_family(lhs->type), rv.maker)) {
                            (void)sc_errorf(oc->sc, 2u, e->loc, false,
                                            "match _Owned(dtor, sentinel) destructor between source and destination",
                                            "handle destructor mismatch storing into _Owned handle field");
                        }
                    } else if (!rv.is_null && rv.kind != OWN_OWN && rv.kind != OWN_DEAD && oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, e->loc, false,
                                       "cannot store non-owned pointer into _Owned field",
                                       "move an _Owned pointer with _Take() or allocate with malloc/calloc");
                    } else if (!rv.is_null && rv.kind == OWN_OWN && oc->emit_diags &&
                               !families_match(type_owned_family(lhs->type), rv.maker)) {
                        (void)sc_errorf(oc->sc, 2u, e->loc, false,
                                        "match _Owned_by() deallocator families",
                                        "deallocator family mismatch storing into _Owned field");
                    }
                }
                return res;
            }

            /* Writing through *out = rhs / *pp = rhs / arr[i] = rhs (T7-7, T7-9) */
            if (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF) {
                ExprVal pv = eval_own_expr(oc, s, lhs->unary.operand, false);
                bool dst_owned = sc_type_is_owned(lhs->type);
                ExprVal rv = eval_own_expr(oc, s, e->assign.rhs, dst_owned);
                check_no_owned_struct_copy(oc, s, e->assign.rhs, e->loc, "dereference assignment");
                if (lhs->type != NULL && sc_type_is_view(lhs->type) && oc->emit_diags) {
                    (void)sc_error(oc->sc, 7u, e->loc, false,
                                   "cannot store struct _View through a pointer dereference",
                                   "struct _View may only live in local variables and by-value parameters");
                }
                if (!dst_owned && lhs->type != NULL &&
                    (lhs->type->kind == TY_STRUCT || lhs->type->kind == TY_UNION) &&
                    sc_type_contains_owned(lhs->type, 0u)) {
                    OwnMask rmask;
                    FieldSlice sub_sl = expr_root_slice(s, lhs->unary.operand, &rmask, 0u);
                    uint32_t single_rid = 0u;
                    bool is_single = own_mask_is_singleton(&rmask, &single_rid);
                    bool rhs_empty_agg = rv.is_fresh_zeroed ||
                                         (rv.is_compound_lit && !rv.has_live_owned);
                    if (!rhs_empty_agg && e->assign.rhs != NULL) {
                        const ZeusExpr *ru = e->assign.rhs;
                        while (ru->kind == EXPR_CAST && ru->cast.is_implicit) { ru = ru->cast.operand; }
                        if (ru->kind == EXPR_VAR && ru->var != NULL &&
                            ru->var->static_global == NULL && ru->var->id < s->var_count) {
                            const OwnNode *sn = &s->nodes[ru->var->id];
                            if (!sn->has_untracked_owned &&
                                !fbits_has_live(&sn->owned_bits, &sn->empty_bits)) {
                                rhs_empty_agg = true;
                            }
                        }
                    }
                    const ZeusType *dst_st = unwrap_struct_target(lhs->type);
                    bool any_live = false;
                    for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                        if (!own_mask_test(&rmask, rid)) { continue; }
                        OwnNode *rn = &s->nodes[rid];
                        const ZeusVar *rv_var = oc->cfg->vars[rid];
                        const ZeusType *root_ty = (rv_var != NULL) ? rv_var->type : NULL;
                        const ZeusType *ragg_ty = root_ty;
                        if (ragg_ty != NULL && ragg_ty->kind == TY_PTR && ragg_ty->base != NULL) {
                            ragg_ty = ragg_ty->base;
                        }
                        bool use_sub = false;
                        OwnFieldBits submask;
                        fbits_clear(&submask);
                        uint64_t sub_end = 0u;
                        if (sub_sl.exact && ragg_ty != NULL && sub_sl.size > 0u &&
                            zeus_add_u64(sub_sl.off, sub_sl.size, &sub_end)) {
                            submask = type_owned_submask(oc->sc->arena, ragg_ty, sub_sl.off, sub_end);
                            if (fbits_any(&submask)) {
                                use_sub = true;
                            }
                        }
                        const ZeusType *root_st = unwrap_struct_target(root_ty);
                        bool whole_root = (!sub_sl.exact && dst_st != NULL && root_st != NULL &&
                                           dst_st == root_st);
                        if (rn->has_untracked_owned) {
                            any_live = true;
                        } else if (use_sub) {
                            if (fbits_has_live(&submask, &rn->empty_bits)) { any_live = true; }
                        } else if (fbits_has_live(&rn->owned_bits, &rn->empty_bits)) {
                            any_live = true;
                        }
                        if (rhs_empty_agg && is_single) {
                            if (use_sub) {
                                fbits_or_inplace(oc->sc->arena, &rn->empty_bits, &submask);
                            } else if (whole_root) {
                                rn->empty_bits = rn->owned_bits;
                            }
                        } else if (!rhs_empty_agg) {
                            if (use_sub) {
                                fbits_andnot_inplace(oc->sc->arena, &rn->empty_bits, &submask);
                            } else {
                                fbits_clear(&rn->empty_bits);
                            }
                        }
                    }
                    if ((!own_mask_any(&rmask) || any_live) && oc->emit_diags) {
                        (void)sc_error(oc->sc, 4u, e->loc, false,
                                       "overwriting struct containing live _Owned fields through a pointer leaks its _Owned fields",
                                       "empty every _Owned field with free(_Take(...)) before overwriting the struct");
                    }
                    kill_borrows_of_mask(s, oc->cfg->var_count, &rmask, false, false, e->loc,
                                         "struct containing _Owned fields overwritten here");
                }
                if (dst_owned) {
                    /* Case A: subscript into local array / struct array of _Owned (`arr[i] = rhs`)
                     * Exclude bare dereference of an owner out-parameter (`*out = rhs`), which
                     * is handled by Cases B/C (ZEUS-027). */
                    bool is_bare_owner_ptr = (lhs->unary.operand != NULL &&
                                              lhs->unary.operand->kind == EXPR_VAR &&
                                              lhs->unary.operand->var != NULL &&
                                              lhs->unary.operand->var->static_global == NULL &&
                                              is_owner_out_param_type(lhs->unary.operand->var->type));
                    LvalPath lp;
                    if (!is_bare_owner_ptr &&
                        extract_lval_path(lhs, &lp) && lp.root_expr != lhs &&
                        lp.root_ty != NULL &&
                        (lp.root_ty->kind == TY_ARRAY || lp.root_ty->kind == TY_STRUCT) &&
                        sc_type_contains_owned(lp.root_ty, 0u)) {
                        DynEmptySlot dkey;
                        bool is_dyn_slot = extract_dyn_slot_key(s, lhs, &dkey);
                        bool dyn_known_empty = is_dyn_slot && dyn_empty_has(s, dkey);
                        OwnMask rmask = expr_root_mask(s, lp.root_expr);
                        int32_t bit = -1;
                        bool field_overflow = false;
                        bool in_sym = false;
                        if (!is_dyn_slot && lp.exact_offset) {
                            (void)type_owned_mask_ex(NULL, lp.root_ty, lp.byte_offset, true, &bit,
                                                     &field_overflow, &in_sym);
                        }
                        int32_t dyn_sym_bit = -1;
                        if (is_dyn_slot && lp.root_ty != NULL) {
                            bool d_sym = false;
                            uint64_t df = 0u;
                            if (zeus_add_u64(dkey.arr_off, dkey.field_off, &df)) {
                                (void)type_owned_mask_ex(NULL, lp.root_ty, df, true, &dyn_sym_bit, NULL, &d_sym);
                                if (!d_sym) { dyn_sym_bit = -1; }
                            }
                        }
                        uint32_t single_rid = 0u;
                        bool is_single = own_mask_is_singleton(&rmask, &single_rid);
                        for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                            if (!own_mask_test(&rmask, rid)) { continue; }
                            OwnNode *rn = &s->nodes[rid];
                            if (is_dyn_slot) {
                                if (!dyn_known_empty) {
                                    bool all_empty =
                                        !rn->has_untracked_owned &&
                                        ((dyn_sym_bit >= 0)
                                             ? fbits_test(&rn->empty_bits, (uint32_t)dyn_sym_bit)
                                             : !fbits_has_live(&rn->owned_bits, &rn->empty_bits));
                                    if (!all_empty && oc->emit_diags) {
                                        (void)sc_error(oc->sc, 4u, e->loc, false,
                                                       "overwriting dynamically indexed _Owned array element may leak previous allocation",
                                                       "free(_Take(...)) or check '== NULL' before overwriting the element");
                                    }
                                }
                                if (!rv.is_null) {
                                    if (dyn_sym_bit >= 0) {
                                        fbits_clr(oc->sc->arena, &rn->empty_bits, (uint32_t)dyn_sym_bit);
                                    } else {
                                        fbits_clear(&rn->empty_bits);
                                    }
                                }
                            } else if (bit >= 0 && (uint32_t)bit < SC_OWN_SANITY_MAX_FIELDS) {
                                bool slot_empty = fbits_test(&rn->empty_bits, (uint32_t)bit) ||
                                                  (in_sym && dyn_empty_has(s, dyn_empty_make_const(rid, lp.byte_offset)));
                                if (!slot_empty && oc->emit_diags) {
                                    (void)sc_error(oc->sc, 4u, e->loc, false,
                                                   "overwriting non-empty _Owned array element leaks previous allocation",
                                                   "free(_Take(arr[i])) before overwriting it");
                                }
                                if (rv.is_null) {
                                    if (is_single) {
                                        if (in_sym) {
                                            dyn_empty_add(s, dyn_empty_make_const(rid, lp.byte_offset));
                                        } else {
                                            fbits_set(oc->sc->arena, &rn->empty_bits, (uint32_t)bit);
                                        }
                                    }
                                } else {
                                    fbits_clr(oc->sc->arena, &rn->empty_bits, (uint32_t)bit);
                                    if (in_sym) {
                                        dyn_empty_remove(s, dyn_empty_make_const(rid, lp.byte_offset));
                                    }
                                }
                            } else if (!rv.is_null) {
                                if (lp.exact_offset && (field_overflow || rn->has_untracked_owned)) {
                                    if (oc->emit_diags) {
                                        (void)sc_error(oc->sc, 4u, e->loc, false,
                                                       "_Owned element exceeds the Safe C per-aggregate _Owned slot tracking limit and cannot be proven empty before overwrite",
                                                       "reduce _Owned fields/elements per aggregate below the Safe C tracking limit");
                                    }
                                } else if (fbits_has_live(&rn->owned_bits, &rn->empty_bits) &&
                                           oc->emit_diags) {
                                    (void)sc_error(oc->sc, 4u, e->loc, false,
                                                   "overwriting dynamically indexed _Owned array element may leak previous allocation",
                                                   "free(_Take(...)) the existing element before overwriting");
                                }
                                fbits_clear(&rn->empty_bits);
                            }
                        }
                        if (is_dyn_slot) {
                            if (rv.is_null) {
                                dyn_empty_add(s, dkey);
                            } else {
                                dyn_empty_remove(s, dkey);
                            }
                        }
                        uint32_t assign_skip = borrowed_struct_base_skip_var(lhs);
                        kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &rmask,
                                                      field_slice_whole(), false, false,
                                                      assign_skip, e->loc,
                                                      "owned array element modified here");
                    }

                    /* Case B: pointer-to-local-_Owned (`int *_Owned *pp = &p; *pp = rhs;`) (T7-7) */
                    if (own_mask_any(&pv.addr_target_mask)) {
                        uint32_t single_tid = 0u;
                        bool is_single = own_mask_is_singleton(&pv.addr_target_mask, &single_tid);
                        for (uint32_t tid = 0u; tid < oc->cfg->var_count; tid++) {
                            if (!own_mask_test(&pv.addr_target_mask, tid)) { continue; }
                            if (rv.realloc_from_var == (int32_t)tid && !rv.realloc_src_was_null &&
                                oc->emit_diags) {
                                (void)sc_error(oc->sc, 3u, e->loc, false,
                                               "assigning realloc(*pp, ...) back into '*pp' leaks the original allocation if realloc returns NULL",
                                               "store realloc() into a distinct temporary _Owned variable first");
                            }
                            if (oc->cfg->vars[tid] != NULL) {
                                check_var_leak(oc, s, oc->cfg->vars[tid], e->loc,
                                               "overwrite via pointer");
                            }
                            kill_borrows_of_root(s, oc->cfg->var_count, tid, true, false, e->loc,
                                                 "owner overwritten via pointer here");
                            OwnNode *tn = &s->nodes[tid];
                            if (is_single && tid == single_tid) {
                                const char *dst_fam = type_owned_family(lhs->type);
                                init_node_default(tn);
                                tn->kind = OWN_OWN;
                                tn->maker = dst_fam;
                                tn->is_null = rv.is_null;
                                if (!rv.is_null && rv.kind == OWN_OWN) {
                                    if (oc->emit_diags && !families_match(dst_fam, rv.maker)) {
                                        (void)sc_errorf(oc->sc, 2u, e->loc, false,
                                                        "match _Owned_by() deallocator families",
                                                        "deallocator family mismatch storing through pointer");
                                    }
                                    if (rv.realloc_from_var >= 0 &&
                                        rv.realloc_from_var != (int32_t)tid &&
                                        (uint32_t)rv.realloc_from_var < s->var_count) {
                                        tn->grew_var = rv.realloc_from_var;
                                        s->nodes[(uint32_t)rv.realloc_from_var].awaits_var =
                                            (int32_t)tid;
                                    }
                                    const ZeusType *st = unwrap_struct_target(lhs->type);
                                    if (st != NULL) {
                                        bool overflow = false;
                                        tn->owned_bits =
                                            type_owned_mask(oc->sc->arena, st, 0u, false, NULL, &overflow);
                                        tn->has_untracked_owned = overflow;
                                        tn->empty_bits =
                                            rv.is_fresh_zeroed ? tn->owned_bits : fbits_zero();
                                    }
                                }
                            } else if (!rv.is_null) {
                                tn->kind = OWN_OWN;
                                tn->is_null = false;
                                tn->maybe_dead = true;
                            }
                        }
                    }

                    /* Case C: owner out-parameter (`*out = ...`) or local linked-list cursor (`*cur = ...`) */
                    if (!own_mask_any(&pv.addr_target_mask) &&
                        lhs->unary.operand != NULL && lhs->unary.operand->kind == EXPR_VAR &&
                        lhs->unary.operand->var != NULL &&
                        lhs->unary.operand->var->static_global == NULL &&
                        !lhs->unary.operand->var->is_param &&
                        lhs->unary.operand->var->id < s->var_count &&
                        is_owner_out_param_type(lhs->unary.operand->var->type)) {
                        uint32_t cid = lhs->unary.operand->var->id;
                        OwnNode *cn = &s->nodes[cid];
                        if (cn->out_param_live && oc->emit_diags) {
                            (void)sc_error(oc->sc, 4u, e->loc, false,
                                           "overwriting non-empty _Owned field cursor '*cur' leaks previous allocation",
                                           "move the existing value with _Take(*cur) or check '*cur == NULL' first");
                        }
                        cn->out_param_live = !rv.is_null;
                        if (own_mask_any(&pv.root_mask)) {
                            kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &pv.root_mask,
                                                          pv.slice, false, false, cid, e->loc,
                                                          "owned field cursor modified here");
                        }
                    } else if (!own_mask_any(&pv.addr_target_mask) && own_mask_any(&pv.root_mask)) {
                        uint32_t single_rid = 0u;
                        bool is_single = own_mask_is_singleton(&pv.root_mask, &single_rid);
                        for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                            if (!own_mask_test(&pv.root_mask, rid)) { continue; }
                            const ZeusVar *rv_var = oc->cfg->vars[rid];
                            if (rv_var == NULL || !rv_var->is_param ||
                                !is_owner_out_param_type(rv_var->type)) {
                                continue;
                            }
                            OwnNode *on = &s->nodes[rid];
                            if (on->out_param_live && oc->emit_diags) {
                                (void)sc_error(oc->sc, 3u, e->loc, false,
                                               "overwriting _Owned out-parameter '*out' without freeing or checking NULL leaks previous owner",
                                               "free(_Take(*out)) or check 'if (!*out)' before storing a new owner");
                            }
                            if (is_single && rid == single_rid) {
                                on->out_param_live = !rv.is_null;
                            } else if (!rv.is_null) {
                                on->out_param_live = true;
                            }
                            kill_borrows_of_root(s, oc->cfg->var_count, rid, true, false, e->loc,
                                                 "owner out-parameter overwritten here");
                        }
                    }
                }
                if (rv.is_stack_root && !rv.is_null && lhs->type != NULL &&
                    lhs->type->kind == TY_PTR && oc->emit_diags) {
                    (void)sc_error(oc->sc, 11u, e->loc, false,
                                   "storing address of stack local into out-parameter escapes stack frame",
                                   "heap-allocate with malloc/calloc or store a caller-owned pointer");
                }
                if (dst_owned && !rv.is_null && rv.kind != OWN_OWN && rv.kind != OWN_DEAD &&
                    oc->emit_diags) {
                    (void)sc_error(oc->sc, 6u, e->loc, false,
                                   "cannot store non-owned pointer into _Owned out-parameter",
                                   "allocate a fresh owner or move with _Take()");
                }
                return res;
            }

            (void)eval_own_expr(oc, s, lhs, false);
            (void)eval_own_expr(oc, s, e->assign.rhs, false);
            return res;
        }

        case EXPR_TERNARY: {
            (void)eval_own_expr(oc, s, e->ternary.cond, false);
            OwnState *fs = own_acquire_scratch(oc, oc->branch_depth);
            ExprVal tv;
            ExprVal fv;
            if (fs != NULL) {
                oc->branch_depth++;
                own_state_copy(fs, s, oc->cfg->var_count);
                apply_own_branch_edge(s, e->ternary.cond, true, oc->cfg->var_count);
                apply_own_branch_edge(fs, e->ternary.cond, false, oc->cfg->var_count);
                tv = eval_own_expr(oc, s, e->ternary.then_expr, consuming_owner);
                fv = eval_own_expr(oc, fs, e->ternary.else_expr, consuming_owner);
                (void)own_state_join(s, fs, oc->cfg->var_count);
                oc->branch_depth--;
            } else {
                if (oc->emit_diags) {
                    (void)sc_error(oc->sc, 6u, e->loc, false,
                                   "ternary expression nesting exceeds Safe C ownership analysis limit",
                                   "split nested ternary expressions into if/else statements");
                }
                tv = eval_own_expr(oc, s, e->ternary.then_expr, consuming_owner);
                fv = eval_own_expr(oc, s, e->ternary.else_expr, consuming_owner);
            }
            /* T7-8: merge root_mask, pool_mask, addr_target_mask across BOTH branches! */
            if (tv.kind == OWN_DEAD || fv.kind == OWN_DEAD) {
                res.kind = OWN_DEAD;
            } else if ((tv.kind == OWN_OWN && (fv.kind == OWN_OWN || fv.is_null)) ||
                       (fv.kind == OWN_OWN && (tv.kind == OWN_OWN || tv.is_null))) {
                res.kind = OWN_OWN;
                res.maker = (tv.kind == OWN_OWN && !tv.is_null) ? tv.maker : fv.maker;
                res.is_null = tv.is_null && fv.is_null;
                if (tv.kind == OWN_OWN && fv.kind == OWN_OWN && !tv.is_null && !fv.is_null &&
                    oc->emit_diags && !families_match(tv.maker, fv.maker)) {
                    (void)sc_errorf(oc->sc, 2u, e->loc, false,
                                    "match _Owned_by() deallocator families across ternary branches",
                                    "deallocator family mismatch between ternary branches: '%s' vs '%s'",
                                    tv.maker != NULL ? tv.maker : "free",
                                    fv.maker != NULL ? fv.maker : "free");
                }
            } else if (tv.kind == OWN_BORROW || fv.kind == OWN_BORROW ||
                       tv.kind == OWN_OWN || fv.kind == OWN_OWN) {
                res.kind = OWN_BORROW;
                res.is_null = tv.is_null && fv.is_null;
            } else if (tv.kind == OWN_STATIC || fv.kind == OWN_STATIC) {
                res.kind = OWN_STATIC;
                res.is_null = tv.is_null && fv.is_null;
            } else {
                res.kind = tv.kind;
                res.is_null = tv.is_null && fv.is_null;
            }
            res.root_mask = own_mask_union(oc->sc->arena, &tv.root_mask, &fv.root_mask);
            res.pool_mask = own_mask_union(oc->sc->arena, &tv.pool_mask, &fv.pool_mask);
            res.addr_target_mask = own_mask_union(oc->sc->arena, &tv.addr_target_mask, &fv.addr_target_mask);
            {
                uint32_t trid = 0u;
                res.slice = own_mask_is_singleton(&res.root_mask, &trid)
                                ? field_slice_join(tv.slice, fv.slice)
                                : field_slice_whole();
            }
            res.is_stack_root = tv.is_stack_root || fv.is_stack_root;
            res.is_until_next = tv.is_until_next || fv.is_until_next;
            res.is_pool_block = tv.is_pool_block || fv.is_pool_block;
            res.from_take = tv.from_take || fv.from_take;
            res.has_live_owned = tv.has_live_owned || fv.has_live_owned;
            res.is_move_ret = tv.is_move_ret && fv.is_move_ret;
            return res;
        }

        case EXPR_COMMA:
            (void)eval_own_expr(oc, s, e->comma.lhs, false);
            return eval_own_expr(oc, s, e->comma.rhs, consuming_owner);

        case EXPR_SAFEC_INTRINSIC: {
            if (e->safec_intr.intr_kind == SC_INTR_MAKE_INTERFACE) {
                ExprVal vt_v = eval_own_expr(oc, s, e->safec_intr.arg0, false);
                ExprVal im_v = eval_own_expr(oc, s, e->safec_intr.arg1, false);
                res.kind = OWN_BORROW;
                res.root_mask = vt_v.root_mask;
                (void)own_mask_union_inplace(oc->sc->arena, &res.root_mask, &im_v.root_mask);
                res.pool_mask = vt_v.pool_mask;
                (void)own_mask_union_inplace(oc->sc->arena, &res.pool_mask, &im_v.pool_mask);
                res.is_stack_root = vt_v.is_stack_root || im_v.is_stack_root;
                res.is_null = false;
                return res;
            }
            (void)eval_own_expr(oc, s, e->safec_intr.arg1, false);
            (void)eval_own_expr(oc, s, e->safec_intr.arg2, false);
            return eval_own_expr(oc, s, e->safec_intr.arg0, consuming_owner);
        }

        case EXPR_CALL: {
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            const char *cname = (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : NULL;
            const ZeusType *ft = (cf != NULL) ? cf->type
                                : (e->call.callee != NULL && e->call.callee->type != NULL
                                       ? (e->call.callee->type->kind == TY_PTR
                                              ? e->call.callee->type->base : e->call.callee->type)
                                       : NULL);

            /* 0. Evaluate callee expression (catches calls through freed/invalidated structs) */
            (void)eval_own_expr(oc, s, e->call.callee, false);

            /* 1. Check mutable aliasing across arguments (SC0016) with field-disjoint slices */
            if (oc->emit_diags && e->call.arg_count >= 2u) {
                OwnMask roots[32];
                FieldSlice slices[32];
                bool is_mut[32];
                bool is_pool_arg[32];
                uint32_t ac = e->call.arg_count < 32u ? e->call.arg_count : 32u;
                for (uint32_t i = 0u; i < ac; i++) {
                    const ZeusExpr *ae = e->call.args[i];
                    slices[i] = expr_root_slice(s, ae, &roots[i], 0u);
                    const ZeusType *pt = (ft != NULL && ft->kind == TY_FUNC && i < ft->param_count)
                                            ? ft->param_types[i] : ae->type;
                    ZeusSafeCPtrKind pk = sc_type_ptr_kind(pt);
                    is_pool_arg[i] = (pk == SC_PTR_IN_POOL || pk == SC_PTR_IN_POOL_OF);
                    is_mut[i] = (pt != NULL && pt->kind == TY_PTR && !is_pool_arg[i] &&
                                 (sc_type_is_owned(pt) || pk == SC_PTR_RESETS_POOL ||
                                  (pt->base != NULL && !pt->base->is_const &&
                                   (sc_type_contains_owned(pt->base, 0u) ||
                                    sc_type_is_owned(pt->base)))));
                }
                for (uint32_t i = 0u; i < ac; i++) {
                    if (!own_mask_any(&roots[i])) { continue; }
                    for (uint32_t j = i + 1u; j < ac; j++) {
                        if (own_mask_intersects(&roots[i], &roots[j]) &&
                            (is_mut[i] || is_mut[j])) {
                            uint32_t ri = 0u;
                            uint32_t rj = 0u;
                            bool same_single = own_mask_is_singleton(&roots[i], &ri) &&
                                               own_mask_is_singleton(&roots[j], &rj) && ri == rj;
                            if (same_single && !field_slices_overlap(slices[i], slices[j])) {
                                continue;
                            }
                            (void)sc_error(oc->sc, 16u, e->loc, false,
                                           "mutable aliasing: two call arguments share the same owner root while one mutates/consumes it",
                                           "copy needed values to locals before calling, or pass read-only const pointers");
                            goto done_alias_check;
                        }
                    }
                }
            done_alias_check:;
            }

            /* 2. Special case: realloc(p, sz) and _Consumes_on_nonnull parameters (ZEUS-040) */
            int32_t cond_consume_idx = -1;
            const char *cond_consume_fam = "free";
            if (cname != NULL && strcmp(cname, "realloc") == 0 && e->call.arg_count == 2u) {
                cond_consume_idx = 0;
                cond_consume_fam = "free";
            } else if (ft != NULL && ft->kind == TY_FUNC) {
                for (uint32_t ci = 0u; ci < e->call.arg_count && ci < ft->param_count; ci++) {
                    const ZeusType *cpt = ft->param_types[ci];
                    if (cpt != NULL && cpt->kind == TY_PTR && cpt->safec != NULL &&
                        cpt->safec->is_consumes_on_nonnull) {
                        cond_consume_idx = (int32_t)ci;
                        cond_consume_fam = type_owned_family(cpt);
                        break;
                    }
                }
            }
            if (cond_consume_idx >= 0) {
                uint32_t cidx = (uint32_t)cond_consume_idx;
                const ZeusExpr *p_arg = e->call.args[cidx];
                const ZeusExpr *p_unw = p_arg;
                bool had_take = false;
                while (p_unw != NULL) {
                    if (p_unw->kind == EXPR_CAST) {
                        p_unw = p_unw->cast.operand;
                    } else if (p_unw->kind == EXPR_SAFEC_TAKE) {
                        had_take = true;
                        p_unw = p_unw->safec_take.lval;
                    } else {
                        break;
                    }
                }
                int32_t p_var_id = -1;
                int32_t p_field_root = -1;
                OwnFieldBits p_field_mask = fbits_zero();
                if (p_unw != NULL && p_unw->kind == EXPR_VAR && p_unw->var != NULL &&
                    p_unw->var->static_global == NULL) {
                    p_var_id = (int32_t)p_unw->var->id;
                } else if (p_unw != NULL && p_unw->kind == EXPR_UNARY &&
                           p_unw->unary.op == UN_DEREF && p_unw->unary.operand != NULL &&
                           p_unw->unary.operand->kind == EXPR_VAR &&
                           p_unw->unary.operand->var != NULL &&
                           p_unw->unary.operand->var->static_global == NULL &&
                           p_unw->unary.operand->var->id < s->var_count) {
                    uint32_t tid = 0u;
                    if (own_mask_is_singleton(
                            &s->nodes[p_unw->unary.operand->var->id].addr_target_mask, &tid)) {
                        p_var_id = (int32_t)tid;
                    }
                } else if (!had_take && p_unw != NULL && p_unw->kind == EXPR_MEMBER) {
                    LvalPath flp;
                    uint64_t fsub_end = 0u;
                    if (extract_lval_path(p_unw, &flp) && flp.exact_offset &&
                        flp.root_expr != NULL && flp.root_ty != NULL &&
                        p_unw->type != NULL && p_unw->type->kind == TY_PTR &&
                        sc_type_is_owned(p_unw->type) &&
                        zeus_add_u64(flp.byte_offset, p_unw->type->size, &fsub_end)) {
                        const ZeusExpr *re = flp.root_expr;
                        while (re != NULL && re->kind == EXPR_CAST) { re = re->cast.operand; }
                        if (re != NULL && re->kind == EXPR_VAR && re->var != NULL &&
                            re->var->static_global == NULL && re->var->id < s->var_count) {
                            OwnFieldBits sub = type_owned_submask(
                                oc->sc->arena, flp.root_ty, flp.byte_offset, fsub_end);
                            if (fbits_any(&sub)) {
                                p_field_root = (int32_t)re->var->id;
                                p_field_mask = sub;
                            }
                        }
                    }
                }
                ExprVal pv = eval_own_expr(oc, s, p_arg, p_field_root < 0);
                for (uint32_t ai = 0u; ai < e->call.arg_count; ai++) {
                    if (ai != cidx) { (void)eval_own_expr(oc, s, e->call.args[ai], false); }
                }
                if (p_field_root >= 0) {
                    const char *ffam = type_owned_family(p_unw->type);
                    if (!pv.is_null && oc->emit_diags && !families_match(cond_consume_fam, ffam)) {
                        (void)sc_errorf(oc->sc, 2u, p_arg->loc, false,
                                        "match _Owned_by() deallocator family for conditional-consume call",
                                        "deallocator family mismatch: expected '%s', got '%s'",
                                        cond_consume_fam, ffam);
                    }
                    bool field_is_empty = !fbits_has_live(&p_field_mask,
                                                          &s->nodes[(uint32_t)p_field_root].empty_bits);
                    res.realloc_field_root = field_is_empty ? -1 : p_field_root;
                    res.realloc_field_mask = p_field_mask;
                    res.realloc_src_was_null = field_is_empty || pv.is_null;
                } else {
                    if (!pv.is_null && pv.kind != OWN_OWN && pv.kind != OWN_DEAD && oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, p_arg->loc, false,
                                       "realloc()/_Consumes_on_nonnull requires an _Owned pointer",
                                       "pass an _Owned heap pointer");
                    } else if (!pv.is_null && pv.kind == OWN_OWN && oc->emit_diags &&
                               !families_match(cond_consume_fam, pv.maker)) {
                        (void)sc_errorf(oc->sc, 2u, p_arg->loc, false,
                                        "match _Owned_by() deallocator family for realloc()/_Consumes_on_nonnull",
                                        "deallocator family mismatch in conditional-consume call: got '%s'",
                                        pv.maker != NULL ? pv.maker : "");
                    }
                    if (p_var_id >= 0 && (uint32_t)p_var_id < s->var_count && !pv.is_null) {
                        s->nodes[(uint32_t)p_var_id].awaits_maker = cond_consume_fam;
                    }
                    res.realloc_from_var = p_var_id;
                    res.realloc_src_was_null = pv.is_null;
                }
                const char *ret_fam = callee_alloc_family(oc->sc, cf);
                res.kind = OWN_OWN;
                res.maker = (ret_fam != NULL) ? ret_fam : cond_consume_fam;
                res.is_null = false;
                return res;
            }

            /* 3. Special case: deallocator call (free / fclose / _Owned_by(f)) */
            const char *dealloc_fam = NULL;
            uint32_t dealloc_idx = 0u;
            bool is_dealloc = callee_is_deallocator(oc->sc, cf, &dealloc_fam, &dealloc_idx);
            const ScFuncSummary *csum = sc_get_func_summary(oc->sc, cf);

            /* 4. Evaluate arguments */
            OwnMask first_borrow_roots;
            own_mask_clear(&first_borrow_roots);
            bool have_first_borrow = false;
            bool first_borrow_stack = false;
            bool any_arg_stack_borrow = false;
            OwnMask any_arg_roots;
            own_mask_clear(&any_arg_roots);
            bool has_lifetime_bound = false;
            OwnMask lb_roots;
            own_mask_clear(&lb_roots);
            bool lb_stack = false;
            OwnMask stack_arg_roots[32];
            OwnMask *arg_roots = stack_arg_roots;
            uint32_t arg_cap = e->call.arg_count;
            if (arg_cap > 32u) {
                arg_roots = ZEUS_ARENA_NEW_ARRAY(oc->sc->arena, OwnMask, arg_cap);
            } else {
                for (uint32_t i = 0u; i < arg_cap; i++) { own_mask_clear(&arg_roots[i]); }
            }
            for (uint32_t i = 0u; i < arg_cap; i++) {
                arg_roots[i] = expr_root_mask(s, e->call.args[i]);
            }
            uint32_t indirect_mut_ptrptr_cnt = 0u;
            uint32_t indirect_mut_ptrptr_first = UINT32_MAX;
            uint32_t indirect_stack_borrow_cnt = 0u;
            uint32_t indirect_stack_borrow_first = UINT32_MAX;

            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                const ZeusExpr *ae = e->call.args[i];
                const ZeusType *pt = (ft != NULL && ft->kind == TY_FUNC && i < ft->param_count)
                                        ? ft->param_types[i] : NULL;
                bool is_param_owned = (pt != NULL && sc_type_is_owned(pt));
                bool is_handle_dtor = (cname != NULL && ae != NULL &&
                                       sc_type_is_owned_handle(ae->type) &&
                                       strcmp(cname, type_owned_family(ae->type)) == 0);
                bool is_dealloc_arg = (is_dealloc && i == dealloc_idx) || is_handle_dtor;
                if (is_handle_dtor && !is_dealloc) {
                    dealloc_fam = type_owned_family(ae->type);
                }
                bool is_empties = (pt != NULL && sc_type_ptr_kind(pt) == SC_PTR_EMPTIES);
                bool is_inits_on_zero = (pt != NULL && pt->safec != NULL && pt->safec->is_inits_on_zero);
                bool is_inits = (pt != NULL && pt->safec != NULL &&
                                 (pt->safec->is_inits || pt->safec->is_inits_on_zero));
                bool is_resets_pool = (pt != NULL && sc_type_ptr_kind(pt) == SC_PTR_RESETS_POOL);
                bool is_out_owner = is_owner_out_param_type(pt);

                /* Reject passing struct containing live _Owned fields by value */
                if (!is_param_owned && !is_dealloc_arg) {
                    check_no_owned_struct_copy(oc, s, ae, ae->loc, "function call argument");
                }

                /* Indirect call escape tracking: mutable T** or void* alongside stack borrow */
                if (cf == NULL && pt != NULL && pt->kind == TY_PTR && pt->base != NULL &&
                    !pt->base->is_const &&
                    (pt->base->kind == TY_PTR || pt->base->kind == TY_VOID)) {
                    if (indirect_mut_ptrptr_cnt == 0u) { indirect_mut_ptrptr_first = i; }
                    indirect_mut_ptrptr_cnt++;
                }

                /* Owner out-parameter: f(&owned_local) */
                if (is_out_owner && ae->kind == EXPR_UNARY && ae->unary.op == UN_ADDR &&
                    ae->unary.operand != NULL && ae->unary.operand->kind == EXPR_VAR &&
                    ae->unary.operand->var != NULL && ae->unary.operand->var->static_global == NULL) {
                    const ZeusVar *ov = ae->unary.operand->var;
                    if (ov->id < s->var_count) {
                        check_var_leak(oc, s, ov, ae->loc, "out-parameter overwrite");
                        kill_borrows_of_root(s, oc->cfg->var_count, ov->id, true, false,
                                             ae->loc, "overwritten via out-parameter here");
                        OwnNode *on = &s->nodes[ov->id];
                        init_node_default(on);
                        on->kind = OWN_OWN;
                        on->maker = type_owned_family(pt->base);
                        on->is_null = false;
                        const ZeusType *ost = unwrap_struct_target(pt->base);
                        if (ost != NULL) {
                            bool overflow = false;
                            on->owned_bits =
                                type_owned_mask(oc->sc->arena, ost, 0u, false, NULL, &overflow);
                            on->has_untracked_owned = overflow;
                            fbits_clear(&on->empty_bits);
                        }
                    }
                    continue;
                }

                /* Before freeing a struct pointer, verify its _Owned fields are empty! */
                const ZeusExpr *ae_unw = ae;
                while (ae_unw != NULL) {
                    if (ae_unw->kind == EXPR_CAST) {
                        ae_unw = ae_unw->cast.operand;
                    } else if (ae_unw->kind == EXPR_SAFEC_TAKE) {
                        ae_unw = ae_unw->safec_take.lval;
                    } else {
                        break;
                    }
                }
                if (is_dealloc_arg && ae_unw != NULL && ae_unw->kind == EXPR_VAR &&
                    ae_unw->var != NULL && ae_unw->var->static_global == NULL &&
                    ae_unw->var->id < s->var_count) {
                    const ZeusType *st = unwrap_struct_target(ae_unw->var->type);
                    if (st != NULL &&
                        (fbits_any(&s->nodes[ae_unw->var->id].owned_bits) ||
                         s->nodes[ae_unw->var->id].has_untracked_owned) &&
                        !s->nodes[ae_unw->var->id].is_null &&
                        s->nodes[ae_unw->var->id].kind == OWN_OWN) {
                        check_struct_fields_empty(oc, &s->nodes[ae_unw->var->id], st, ae->loc,
                                                  dealloc_fam);
                    }
                }

                ExprVal av = eval_own_expr(oc, s, ae, is_param_owned || is_dealloc_arg);

                /* Owner out-parameter passed via local pointer-to-_Owned `f(pp)` or forwarded `f(out)` (T7-7) */
                if (is_out_owner) {
                    if (own_mask_any(&av.addr_target_mask)) {
                        uint32_t single_tid = 0u;
                        bool is_single = own_mask_is_singleton(&av.addr_target_mask, &single_tid);
                        for (uint32_t tid = 0u; tid < oc->cfg->var_count; tid++) {
                            if (!own_mask_test(&av.addr_target_mask, tid)) { continue; }
                            if (oc->cfg->vars[tid] != NULL) {
                                check_var_leak(oc, s, oc->cfg->vars[tid], ae->loc,
                                               "out-parameter overwrite");
                            }
                            kill_borrows_of_root(s, oc->cfg->var_count, tid, true, false, ae->loc,
                                                 "overwritten via out-parameter here");
                            OwnNode *on = &s->nodes[tid];
                            if (is_single && tid == single_tid) {
                                init_node_default(on);
                                on->kind = OWN_OWN;
                                on->maker = type_owned_family(pt->base);
                                on->is_null = false;
                                const ZeusType *ost = unwrap_struct_target(pt->base);
                                if (ost != NULL) {
                                    bool overflow = false;
                                    on->owned_bits =
                                        type_owned_mask(oc->sc->arena, ost, 0u, false, NULL, &overflow);
                                    on->has_untracked_owned = overflow;
                                    fbits_clear(&on->empty_bits);
                                }
                            } else {
                                on->kind = OWN_OWN;
                                on->is_null = false;
                                on->maybe_dead = true;
                            }
                        }
                    } else if (own_mask_any(&av.root_mask)) {
                        for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                            if (!own_mask_test(&av.root_mask, rid)) { continue; }
                            const ZeusVar *rv_var = oc->cfg->vars[rid];
                            if (rv_var == NULL || !rv_var->is_param ||
                                !is_owner_out_param_type(rv_var->type)) {
                                continue;
                            }
                            OwnNode *on = &s->nodes[rid];
                            if (on->out_param_live && oc->emit_diags) {
                                (void)sc_error(oc->sc, 3u, ae->loc, false,
                                               "passing live _Owned out-parameter to another out-parameter may leak previous owner",
                                               "free(_Take(*out)) or check 'if (!*out)' before forwarding");
                            }
                            on->out_param_live = true;
                            kill_borrows_of_root(s, oc->cfg->var_count, rid, true, false,
                                                 ae->loc, "overwritten via forwarded out-parameter here");
                        }
                    }
                    continue;
                }

                if (is_dealloc_arg) {
                    if (!av.is_null && av.kind != OWN_OWN && av.kind != OWN_DEAD && oc->emit_diags) {
                        (void)sc_errorf(oc->sc, 6u, ae->loc, false,
                                        "only _Owned pointers may be freed",
                                        "cannot pass non-owned pointer to '%s'", dealloc_fam);
                    } else if (!av.is_null && av.kind == OWN_OWN && oc->emit_diags &&
                               !families_match(dealloc_fam, av.maker)) {
                        (void)sc_errorf(oc->sc, 2u, ae->loc, false,
                                        "use the matching deallocator specified by _Owned_by()",
                                        "deallocator mismatch: pointer belongs to '%s', freed with '%s'",
                                        av.maker != NULL ? av.maker : "free", dealloc_fam);
                    }
                } else if (is_param_owned) {
                    const char *pfam = type_owned_family(pt);
                    if (!av.is_null && av.kind != OWN_OWN && av.kind != OWN_DEAD && oc->emit_diags) {
                        (void)sc_error(oc->sc, 6u, ae->loc, false,
                                       "cannot pass non-owned pointer to _Owned parameter",
                                       "allocate a fresh owner or move from an _Owned variable with _Take()");
                    } else if (!av.is_null && av.kind == OWN_OWN && oc->emit_diags &&
                               !families_match(pfam, av.maker)) {
                        (void)sc_errorf(oc->sc, 2u, ae->loc, false,
                                        "match _Owned_by() deallocator family",
                                        "deallocator family mismatch for parameter %u", i + 1u);
                    }
                } else if (pt != NULL && sc_type_ptr_kind(pt) == SC_PTR_STATIC) {
                    if (!av.is_null && av.kind != OWN_STATIC && oc->emit_diags) {
                        (void)sc_error(oc->sc, 12u, ae->loc, false,
                                       "cannot pass non-static pointer to _Static parameter",
                                       "pass a string literal, global, or _Static pointer");
                    }
                } else if (pt != NULL && sc_type_ptr_kind(pt) == SC_PTR_IN_POOL_OF &&
                           pt->safec != NULL && pt->safec->pool_ref_param >= 0 &&
                           (uint32_t)pt->safec->pool_ref_param < arg_cap) {
                    /* S6 Pool rule H3: arg must live in the exact same pool as referenced param */
                    const OwnMask *want_pool = &arg_roots[(uint32_t)pt->safec->pool_ref_param];
                    if (!av.is_null && oc->emit_diags) {
                        bool ok_pool = av.is_pool_block;
                        if (ok_pool && own_mask_any(want_pool) && own_mask_any(&av.pool_mask)) {
                            uint32_t wp = 0u;
                            uint32_t ap = 0u;
                            ok_pool = own_mask_is_singleton(want_pool, &wp) &&
                                      own_mask_is_singleton(&av.pool_mask, &ap) &&
                                      wp == ap;
                        }
                        if (!ok_pool) {
                            (void)sc_error(oc->sc, 43u, ae->loc, false,
                                           "pass a pointer allocated from the matching arena pool",
                                           "_In_pool_of parameter received pointer from wrong or non-pool origin");
                        }
                    }
                }

                /* Callback userdata without _Noescape cannot receive a stack-rooted pointer */
                if (cf != NULL && cf->safec != NULL && cf->safec->has_callback &&
                    cf->safec->callback_user_idx > 0u &&
                    i == cf->safec->callback_user_idx - 1u &&
                    av.is_stack_root && !av.is_null && oc->emit_diags) {
                    bool user_noesc = (pt != NULL && pt->safec != NULL && pt->safec->is_noescape);
                    bool cb_noesc = false;
                    if (cf->safec->callback_fn_idx > 0u && ft != NULL && ft->kind == TY_FUNC) {
                        uint32_t fi = cf->safec->callback_fn_idx - 1u;
                        if (fi < ft->param_count && ft->param_types[fi] != NULL &&
                            ft->param_types[fi]->safec != NULL &&
                            ft->param_types[fi]->safec->is_noescape) {
                            cb_noesc = true;
                        }
                    }
                    if (!user_noesc && !cb_noesc) {
                        (void)sc_error(oc->sc, 11u, ae->loc, false,
                                       "callback parameter is not '_Noescape' and may outlive this stack variable",
                                       "annotate the callback parameter with '_Noescape' or pass a static/global pointer");
                    }
                }

                /* _Empties(s) marks all _Owned fields of s empty (if singleton) and kills borrows.
                 * ZEUS-052: When s is a stack array of structs containing _Owned fields, require
                 * either an _Empties __counted_by(n) parameter with n >= array_len (clearing all
                 * elements) or a single-element slice (clearing only that element). */
                if (is_empties && own_mask_any(&arg_roots[i])) {
                    uint32_t rid = 0u;
                    if (own_mask_is_singleton(&arg_roots[i], &rid) && rid < s->var_count) {
                        const ZeusVar *rv_var = oc->cfg->vars[rid];
                        const ZeusType *rv_ty = (rv_var != NULL) ? rv_var->type : NULL;
                        bool empty_whole = true;
                        if (rv_ty != NULL && rv_ty->kind == TY_ARRAY && !rv_ty->is_incomplete &&
                            rv_ty->array_len > 1u) {
                            empty_whole = false;
                            if (pt != NULL && pt->safec != NULL &&
                                (pt->safec->bounds_kind == SC_BND_COUNTED_BY ||
                                 pt->safec->bounds_kind == SC_BND_COUNTED_BY_OR_NULL)) {
                                const ZeusExpr *cnt_e = NULL;
                                if (pt->safec->bounds_ref_param >= 0 &&
                                    (uint32_t)pt->safec->bounds_ref_param < e->call.arg_count) {
                                    cnt_e = e->call.args[(uint32_t)pt->safec->bounds_ref_param];
                                } else if (pt->safec->bounds_expr != NULL) {
                                    cnt_e = pt->safec->bounds_expr;
                                }
                                uint64_t cnt_v = 0u;
                                const ZeusExpr *ae_u = ae;
                                while (ae_u != NULL && ae_u->kind == EXPR_CAST &&
                                       ae_u->cast.is_implicit) {
                                    ae_u = ae_u->cast.operand;
                                }
                                bool starts_at_base =
                                    (ae_u != NULL && ae_u->kind == EXPR_UNARY &&
                                     ae_u->unary.op == UN_ADDR && ae_u->unary.is_decay &&
                                     ae_u->unary.operand != NULL &&
                                     ae_u->unary.operand->kind == EXPR_VAR &&
                                     ae_u->unary.operand->var == rv_var);
                                if (starts_at_base && cnt_e != NULL &&
                                    expr_const_u64(cnt_e, &cnt_v, 0u) &&
                                    cnt_v >= rv_ty->array_len) {
                                    empty_whole = true;
                                }
                            }
                            if (!empty_whole) {
                                OwnMask emp_roots;
                                FieldSlice emp_sl = expr_root_slice(s, ae, &emp_roots, 0u);
                                uint64_t emp_end = 0u;
                                if (emp_sl.exact && own_mask_equal(&emp_roots, &arg_roots[i]) &&
                                    zeus_add_u64(emp_sl.off, emp_sl.size, &emp_end)) {
                                    OwnFieldBits sub = type_owned_submask(oc->sc->arena, rv_ty,
                                                                          emp_sl.off, emp_end);
                                    fbits_or_inplace(oc->sc->arena, &s->nodes[rid].empty_bits,
                                                     &sub);
                                }
                            }
                        }
                        if (empty_whole) {
                            s->nodes[rid].empty_bits = s->nodes[rid].owned_bits;
                            s->nodes[rid].has_untracked_owned = false;
                        }
                    }
                    kill_borrows_of_mask(s, oc->cfg->var_count, &arg_roots[i], false, false,
                                         ae->loc, "emptied by _Empties call here");
                }
                /* ZEUS-053.4: _Inits(s) (dual of _Empties) requires s's _Owned fields to be
                 * empty before the call (avoiding overwriting live allocations) and marks them
                 * populated/live afterward! */
                if (is_inits && own_mask_any(&arg_roots[i])) {
                    uint32_t rid = 0u;
                    if (own_mask_is_singleton(&arg_roots[i], &rid) && rid < s->var_count) {
                        if (oc->emit_diags &&
                            (s->nodes[rid].has_untracked_owned ||
                             fbits_has_live(&s->nodes[rid].owned_bits,
                                            &s->nodes[rid].empty_bits))) {
                            (void)sc_error(oc->sc, 4u, ae->loc, false,
                                           "passing struct with live _Owned fields to _Inits function may leak previous allocations",
                                           "free or _Empties existing _Owned fields before calling an _Inits initializer");
                        }
                        fbits_clear(&s->nodes[rid].empty_bits);
                        if (is_inits_on_zero) {
                            res.inits_on_zero_root = (int32_t)rid;
                        }
                    }
                    kill_borrows_of_mask(s, oc->cfg->var_count, &arg_roots[i], false, false,
                                         ae->loc, "initialized by _Inits call here");
                }
                /* _Resets_pool(p) kills ALL pool blocks belonging to pool p (S6 H1) */
                if (is_resets_pool && own_mask_any(&arg_roots[i])) {
                    kill_borrows_of_mask(s, oc->cfg->var_count, &arg_roots[i], true, false,
                                         ae->loc, "arena pool reset here");
                }
                /* Check intra-TU callee summary & external contract flags for this argument */
                const ZeusSafeCUserContract *uc_call =
                    (cname != NULL && oc->sc != NULL && oc->sc->user_contracts != NULL)
                        ? zeus_safec_user_contract_find(oc->sc->user_contracts, cname)
                        : NULL;
                const ZeusSafeCOsContract *osc_call =
                    (cname != NULL) ? zeus_safec_os_contract_find(cname) : NULL;
                bool sum_preserves_arg_mem =
                    (csum != NULL && csum->reads_only) ||
                    (uc_call != NULL && (uc_call->flags & (SC_CONTRACT_FLAG_PURE | SC_CONTRACT_FLAG_READS_ONLY)) != 0u) ||
                    (osc_call != NULL && (osc_call->flags & (SC_OS_PURE | SC_OS_READS_ONLY)) != 0u);
                bool sum_preserves_arg_owned =
                    sum_preserves_arg_mem ||
                    (uc_call != NULL && (uc_call->flags & SC_CONTRACT_FLAG_NO_FREE) != 0u) ||
                    (osc_call != NULL && (osc_call->flags & SC_OS_NO_FREE) != 0u);
                if (!sum_preserves_arg_owned && csum != NULL && csum->no_free &&
                    !sc_summary_param_freed(csum, i)) {
                    bool aliased_freed = false;
                    for (uint32_t j = 0u; j < arg_cap; j++) {
                        if (j != i && sc_summary_param_freed(csum, j) &&
                            own_mask_intersects(&arg_roots[i], &arg_roots[j])) {
                            aliased_freed = true;
                            break;
                        }
                    }
                    if (!aliased_freed) { sum_preserves_arg_owned = true; }
                }
                /* Any mutable pointer argument may modify target scalar (idx_var) or struct slots */
                if (!is_dealloc_arg && !is_param_owned && !is_resets_pool &&
                    !sum_preserves_arg_mem &&
                    pt != NULL && pt->kind == TY_PTR && pt->base != NULL && !pt->base->is_const &&
                    own_mask_any(&arg_roots[i])) {
                    dyn_empty_kill_mask(s, &arg_roots[i]);
                }
                /* Mutable pointer arg to struct/owner invalidates overlapping borrows of that root
                 * unless intra-TU callee summary proves callee never frees or writes _Owned fields. */
                if (!is_dealloc_arg && !is_param_owned && !is_resets_pool &&
                    !(sum_preserves_arg_owned && !is_empties) &&
                    pt != NULL && pt->kind == TY_PTR && pt->base != NULL && !pt->base->is_const &&
                    sc_type_contains_owned(pt->base, 0u) && own_mask_any(&arg_roots[i])) {
                    OwnMask mut_roots;
                    FieldSlice mut_sl = expr_root_slice(s, ae, &mut_roots, 0u);
                    if (!own_mask_equal(&mut_roots, &arg_roots[i])) {
                        mut_sl = field_slice_whole();
                    }
                    if (!is_empties) {
                        uint32_t srid = 0u;
                        bool is_single = own_mask_is_singleton(&arg_roots[i], &srid);
                        uint64_t sub_end = 0u;
                        if (is_single && mut_sl.exact && srid < s->var_count &&
                            oc->cfg->vars[srid] != NULL &&
                            zeus_add_u64(mut_sl.off, mut_sl.size, &sub_end)) {
                            const ZeusType *rst = unwrap_struct_target(oc->cfg->vars[srid]->type);
                            if (rst != NULL) {
                                OwnFieldBits submask =
                                    type_owned_submask(oc->sc->arena, rst, mut_sl.off, sub_end);
                                fbits_andnot_inplace(oc->sc->arena, &s->nodes[srid].empty_bits,
                                                     &submask);
                            } else {
                                fbits_clear(&s->nodes[srid].empty_bits);
                            }
                        } else {
                            for (uint32_t rid = 0u; rid < oc->cfg->var_count; rid++) {
                                if (own_mask_test(&arg_roots[i], rid)) {
                                    fbits_clear(&s->nodes[rid].empty_bits);
                                }
                            }
                        }
                    }
                    /* ZEUS-039: Passing a borrowed struct pointer `h` to a non-consuming,
                     * non-_Empties mutating helper (`ensure_cap(h, idx)`) may mutate fields
                     * inside `*h` (killing borrows derived from `h`), but cannot free `h`
                     * itself unless the owning root is also mutated by another argument. */
                    uint32_t skip_var = UINT32_MAX;
                    if (!is_empties) {
                        const ZeusExpr *raw_ae = ae;
                        while (raw_ae->kind == EXPR_CAST && raw_ae->cast.is_implicit) {
                            raw_ae = raw_ae->cast.operand;
                        }
                        if (raw_ae->kind == EXPR_VAR && raw_ae->var != NULL &&
                            raw_ae->var->static_global == NULL &&
                            raw_ae->var->id < s->var_count &&
                            s->nodes[raw_ae->var->id].kind == OWN_BORROW) {
                            skip_var = raw_ae->var->id;
                        }
                    }
                    kill_borrows_of_mask_slice_ex(s, oc->cfg->var_count, &arg_roots[i], mut_sl,
                                                  false, false, skip_var, ae->loc,
                                                  "owner mutated by function call here");
                }

                /* ZEUS-050: Honor _Noescape on indirect function-pointer parameters so
                 * stack slices passed as _Noescape alongside void *ctx do not trigger [SC0011]. */
                bool arg_noescape = (pt != NULL && pt->safec != NULL && pt->safec->is_noescape);
                if (cf == NULL && !arg_noescape && av.is_stack_root && !av.is_null &&
                    ae->type != NULL && ae->type->kind == TY_PTR) {
                    if (indirect_stack_borrow_cnt == 0u) { indirect_stack_borrow_first = i; }
                    indirect_stack_borrow_cnt++;
                }
                if (!is_param_owned && !is_dealloc_arg && ae->type != NULL &&
                    (ae->type->kind == TY_PTR || sc_type_is_view(ae->type))) {
                    if (av.is_stack_root && !av.is_null) { any_arg_stack_borrow = true; }
                    (void)own_mask_union_inplace(oc->sc->arena, &any_arg_roots, &av.root_mask);
                    if (!have_first_borrow && ae->type->kind == TY_PTR &&
                        own_mask_any(&av.root_mask)) {
                        have_first_borrow = true;
                        first_borrow_roots = av.root_mask;
                        first_borrow_stack = av.is_stack_root;
                    }
                }
                bool is_bsearch_base = (i == 1u && cname != NULL && strcmp(cname, "bsearch") == 0);
                if ((pt != NULL && pt->safec != NULL && pt->safec->is_lifetime_bound) ||
                    is_bsearch_base) {
                    has_lifetime_bound = true;
                    if (av.is_stack_root && !av.is_null) { lb_stack = true; }
                    (void)own_mask_union_inplace(oc->sc->arena, &lb_roots, &av.root_mask);
                    (void)own_mask_union_inplace(oc->sc->arena, &lb_roots, &arg_roots[i]);
                    const ZeusExpr *lb_raw = ae;
                    while (lb_raw != NULL && lb_raw->kind == EXPR_CAST) {
                        lb_raw = lb_raw->cast.operand;
                    }
                    if (lb_raw != NULL && lb_raw->kind == EXPR_VAR && lb_raw->var != NULL &&
                        lb_raw->var->static_global == NULL && lb_raw->var->id < s->var_count) {
                        OwnMask sm = own_mask_single(oc->sc->arena, lb_raw->var->id);
                        (void)own_mask_union_inplace(oc->sc->arena, &lb_roots, &sm);
                        if (!lb_raw->var->is_param && lb_raw->var->type != NULL &&
                            lb_raw->var->type->kind != TY_PTR &&
                            sc_type_contains_owned(lb_raw->var->type, 0u)) {
                            lb_stack = true;
                        }
                    }
                }
            }

            /* Only reject when a stack-local borrow could escape into a DISTINCT mutable T** or void*
             * parameter (not when a single void* receiver like `dev.vtable->fn(dev.ctx, ...)` is
             * the sole stack borrow and sole void* argument). */
            bool indirect_can_escape =
                (indirect_mut_ptrptr_cnt > 0u && indirect_stack_borrow_cnt > 0u) &&
                (indirect_mut_ptrptr_cnt > 1u || indirect_stack_borrow_cnt > 1u ||
                 indirect_mut_ptrptr_first != indirect_stack_borrow_first);
            if (cf == NULL && indirect_can_escape && oc->emit_diags) {
                (void)sc_error(oc->sc, 11u, e->loc, false,
                               "indirect call could escape a stack-local borrow through a mutable out-pointer or void*",
                               "call a direct checked function or avoid passing stack borrows alongside mutable pointer-to-pointer/void* arguments");
            }

            /* Non-pure calls kill _Until_next_call borrows (NextCall) */
            const ZeusSafeCUserContract *uc_ret =
                (cname != NULL && oc->sc != NULL && oc->sc->user_contracts != NULL)
                    ? zeus_safec_user_contract_find(oc->sc->user_contracts, cname)
                    : NULL;
            bool is_pure = (cf != NULL &&
                            ((csum != NULL && csum->reads_only) ||
                             (csum == NULL && cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) ||
                             sc_libc_is_pure(cname) ||
                             (uc_ret != NULL && (uc_ret->flags & (SC_CONTRACT_FLAG_PURE | SC_CONTRACT_FLAG_READS_ONLY)) != 0u)));
            if (!is_pure) {
                kill_until_next_call(s, oc->cfg->var_count, e->loc);
            }

            /* 5. Classify call return value */
            const ZeusType *rty = e->type;
            if (rty != NULL && rty->kind == TY_PTR) {
                if (sc_type_ptr_kind(rty) == SC_PTR_IN_POOL ||
                    sc_type_ptr_kind(rty) == SC_PTR_IN_POOL_OF) {
                    /* S6 Pool allocator return (H1) */
                    res.kind = OWN_BORROW;
                    res.is_pool_block = true;
                    int32_t p_idx = (rty->safec != NULL && rty->safec->pool_ref_param >= 0)
                                        ? rty->safec->pool_ref_param : 0;
                    if (p_idx >= 0 && (uint32_t)p_idx < arg_cap) {
                        res.pool_mask = arg_roots[(uint32_t)p_idx];
                    }
                    res.root_mask = res.pool_mask;
                    return res;
                }
                const char *afam = callee_alloc_family(oc->sc, cf);
                if (afam == NULL && sc_type_is_owned(rty)) {
                    afam = type_owned_family(rty);
                }
                if (afam != NULL) {
                    res.kind = OWN_OWN;
                    res.maker = afam;
                    res.is_null = false;
                    res.is_fresh_zeroed = (cname != NULL &&
                                           (strcmp(cname, "malloc") == 0 ||
                                            strcmp(cname, "calloc") == 0)) ||
                                          (rty->safec != NULL && rty->safec->is_zeroed);
                    return res;
                }
                if (sc_type_ptr_kind(rty) == SC_PTR_STATIC) {
                    res.kind = OWN_STATIC;
                    return res;
                }
                res.kind = OWN_BORROW;
                if (has_lifetime_bound) {
                    res.root_mask = lb_roots;
                    res.is_stack_root = lb_stack;
                } else {
                    res.root_mask = first_borrow_roots;
                    res.is_stack_root = first_borrow_stack;
                }
                res.is_until_next = (rty->safec != NULL && rty->safec->is_until_next_call) ||
                                    (cname != NULL && strcmp(cname, "getenv") == 0);
                return res;
            }
            if (rty != NULL && sc_type_is_owned_handle(rty)) {
                res.kind = OWN_OWN;
                res.maker = type_owned_family(rty);
                res.is_null = false;
                return res;
            }
            if (rty != NULL && rty->kind == TY_STRUCT && sc_type_is_view(rty)) {
                /* T7-9: Function returning struct _View borrows from _Lifetime_bound param(s)
                 * if specified, otherwise any pointer/view argument */
                res.kind = OWN_BORROW;
                res.root_mask = has_lifetime_bound ? lb_roots : any_arg_roots;
                res.is_stack_root = has_lifetime_bound ? lb_stack : any_arg_stack_borrow;
                return res;
            }
            if (rty != NULL && rty->kind == TY_STRUCT && has_lifetime_bound &&
                sc_type_contains_pointer(rty, 0u) && !sc_type_contains_owned(rty, 0u)) {
                res.kind = OWN_BORROW;
                res.root_mask = lb_roots;
                res.is_stack_root = lb_stack;
                res.is_lifetime_bound_ret = true;
                return res;
            }
            if (rty != NULL && (rty->kind == TY_STRUCT || rty->kind == TY_UNION) &&
                sc_type_contains_owned(rty, 0u)) {
                /* C7.2b: Move-on-return of struct containing _Owned fields transfers ownership to caller */
                res.has_live_owned = true;
                res.is_move_ret = true;
            }
            return res;
        }

        case EXPR_STMT_EXPR: {
            const ZeusStmt *blk = e->stmt_expr.block;
            const ZeusVar *local_vars[64];
            uint32_t local_cnt = 0u;
            bool blk_term = false;
            if (blk != NULL && blk->kind == STMT_BLOCK) {
                for (const ZeusStmt *st = blk->block.first; st != NULL; st = st->next) {
                    if (eval_own_stmt_expr_stmt(oc, s, st, local_vars, &local_cnt, 64u, 0u)) {
                        blk_term = true;
                        break;
                    }
                }
            }
            if (!blk_term && e->stmt_expr.result != NULL) {
                res = eval_own_expr(oc, s, e->stmt_expr.result, consuming_owner);
            }
            bool res_can_escape_ptr = (e->type != NULL &&
                                       (e->type->kind == TY_PTR ||
                                        sc_type_contains_pointer(e->type, 0u)));
            for (uint32_t li = 0u; li < local_cnt; li++) {
                const ZeusVar *lv = local_vars[li];
                if (lv == NULL || lv->id >= s->var_count) { continue; }
                if (!blk_term) {
                    check_var_leak(oc, s, lv, e->loc, "scope exit");
                    bool escapes_local = res_can_escape_ptr &&
                                         ((res.kind == OWN_BORROW &&
                                           own_mask_test(&res.root_mask, lv->id)) ||
                                          own_mask_test(&res.addr_target_mask, lv->id));
                    if (escapes_local) {
                        res.kind = OWN_DEAD;
                        if (oc->emit_diags) {
                            (void)sc_error(oc->sc, 11u, e->loc, false,
                                           "statement expression returns pointer to local variable that goes out of scope",
                                           "allocate on the heap or declare the variable outside the statement expression");
                        }
                    }
                }
                kill_borrows_of_root(s, oc->cfg->var_count, lv->id, true, true, e->loc,
                                     "statement-expression local went out of scope here");
                s->nodes[lv->id].kind = OWN_NONE;
                clear_var_views(s, lv->id);
                dyn_empty_kill_var(s, lv->id);
            }
            return res;
        }

        default:
            return res;
    }
}

static void eval_own_stmt_expr_var_decl(OwnCtx *oc, OwnState *s, const ZeusStmt *st,
                                        const ZeusVar **locals, uint32_t *local_cnt,
                                        uint32_t local_cap) {
    if (st->var_decl.var == NULL || st->var_decl.var->static_global != NULL ||
        st->var_decl.var->id >= s->var_count) {
        return;
    }
    const ZeusVar *v = st->var_decl.var;
    const ZeusInit *init = st->var_decl.init;
    if (init != NULL && init->kind == INIT_EXPR) {
        store_into_local(oc, s, v, init->expr, st->loc, true);
    } else if (init != NULL && init->kind == INIT_LIST) {
        init_local_from_list(oc, s, v, init, st->loc);
    } else {
        OwnNode *dn = &s->nodes[v->id];
        init_node_default(dn);
        clear_var_views(s, v->id);
        if (v->type != NULL && sc_type_is_owned(v->type)) {
            dn->kind = OWN_OWN;
            dn->maker = type_owned_family(v->type);
            dn->is_null = true;
        } else if (v->type != NULL &&
                   (v->type->kind == TY_STRUCT || v->type->kind == TY_ARRAY)) {
            const ZeusType *agg = (v->type->kind == TY_STRUCT)
                                      ? unwrap_struct_target(v->type) : v->type;
            bool overflow = false;
            dn->owned_bits = type_owned_mask(oc->sc->arena, agg, 0u, false, NULL, &overflow);
            dn->has_untracked_owned = overflow;
            dn->empty_bits = dn->owned_bits;
        }
    }
    if (locals != NULL && local_cnt != NULL && *local_cnt < local_cap) {
        locals[(*local_cnt)++] = v;
    }
}

static bool eval_own_stmt_expr_stmt(OwnCtx *oc, OwnState *s, const ZeusStmt *st,
                                    const ZeusVar **outer_locals, uint32_t *outer_cnt,
                                    uint32_t outer_cap, uint32_t depth) {
    if (st == NULL || depth > 16u) { return false; }
    bool saved_u = oc->sc->in_unsafe;
    uint32_t saved_uid = oc->sc->active_unsafe_id;
    if ((st->safec_flags & SC_STMT_UNSAFE) != 0u) {
        oc->sc->in_unsafe = true;
        oc->sc->active_unsafe_id = st->unsafe_region_id;
    }
    bool terminates = false;
    switch (st->kind) {
        case STMT_BLOCK: {
            const ZeusVar *blk_locals[64];
            uint32_t blk_cnt = 0u;
            for (const ZeusStmt *sub = st->block.first; sub != NULL; sub = sub->next) {
                if (eval_own_stmt_expr_stmt(oc, s, sub, blk_locals, &blk_cnt, 64u, depth + 1u)) {
                    terminates = true;
                    break;
                }
            }
            for (uint32_t li = 0u; li < blk_cnt; li++) {
                const ZeusVar *lv = blk_locals[li];
                if (lv == NULL || lv->id >= s->var_count) { continue; }
                if (!terminates) {
                    check_var_leak(oc, s, lv, st->loc, "scope exit");
                }
                kill_borrows_of_root(s, oc->cfg->var_count, lv->id, true, true, st->loc,
                                     "block local went out of scope here");
                s->nodes[lv->id].kind = OWN_NONE;
                clear_var_views(s, lv->id);
                dyn_empty_kill_var(s, lv->id);
            }
            break;
        }
        case STMT_VAR_DECL:
            eval_own_stmt_expr_var_decl(oc, s, st, outer_locals, outer_cnt, outer_cap);
            break;
        case STMT_EXPR:
            if (st->expr != NULL) {
                ExprVal ev = eval_own_expr(oc, s, st->expr, false);
                if (oc->emit_diags && ev.kind == OWN_OWN && !ev.is_null && !ev.from_take) {
                    (void)sc_error(oc->sc, 3u, st->loc, false,
                                   "ignoring _Owned return value leaks allocation",
                                   "capture the return value in an _Owned variable and free it");
                }
            }
            break;
        case STMT_IF: {
            (void)eval_own_expr(oc, s, st->if_stmt.cond, false);
            OwnState *fs = own_acquire_scratch(oc, oc->branch_depth);
            if (fs != NULL) {
                oc->branch_depth++;
                own_state_copy(fs, s, oc->cfg->var_count);
                apply_own_branch_edge(s, st->if_stmt.cond, true, oc->cfg->var_count);
                apply_own_branch_edge(fs, st->if_stmt.cond, false, oc->cfg->var_count);
                bool t_term = eval_own_stmt_expr_stmt(oc, s, st->if_stmt.then_stmt,
                                                      outer_locals, outer_cnt, outer_cap, depth + 1u);
                bool f_term = (st->if_stmt.else_stmt != NULL)
                                  ? eval_own_stmt_expr_stmt(oc, fs, st->if_stmt.else_stmt,
                                                            outer_locals, outer_cnt, outer_cap, depth + 1u)
                                  : false;
                if (t_term && f_term) {
                    terminates = true;
                } else if (t_term) {
                    own_state_copy(s, fs, oc->cfg->var_count);
                } else if (!f_term) {
                    (void)own_state_join(s, fs, oc->cfg->var_count);
                }
                oc->branch_depth--;
            } else {
                (void)eval_own_stmt_expr_stmt(oc, s, st->if_stmt.then_stmt,
                                              outer_locals, outer_cnt, outer_cap, depth + 1u);
                if (st->if_stmt.else_stmt != NULL) {
                    (void)eval_own_stmt_expr_stmt(oc, s, st->if_stmt.else_stmt,
                                                  outer_locals, outer_cnt, outer_cap, depth + 1u);
                }
            }
            break;
        }
        case STMT_WHILE: {
            (void)eval_own_expr(oc, s, st->loop.cond, false);
            OwnState *ls = own_acquire_scratch(oc, oc->branch_depth);
            if (ls != NULL) {
                oc->branch_depth++;
                own_state_copy(ls, s, oc->cfg->var_count);
                apply_own_branch_edge(ls, st->loop.cond, true, oc->cfg->var_count);
                (void)eval_own_stmt_expr_stmt(oc, ls, st->loop.body, NULL, NULL, 0u, depth + 1u);
                (void)own_state_join(s, ls, oc->cfg->var_count);
                (void)eval_own_expr(oc, s, st->loop.cond, false);
                own_state_copy(ls, s, oc->cfg->var_count);
                apply_own_branch_edge(ls, st->loop.cond, true, oc->cfg->var_count);
                (void)eval_own_stmt_expr_stmt(oc, ls, st->loop.body, NULL, NULL, 0u, depth + 1u);
                (void)own_state_join(s, ls, oc->cfg->var_count);
                oc->branch_depth--;
            } else {
                (void)eval_own_stmt_expr_stmt(oc, s, st->loop.body, NULL, NULL, 0u, depth + 1u);
            }
            break;
        }
        case STMT_DO_WHILE: {
            (void)eval_own_stmt_expr_stmt(oc, s, st->loop.body, NULL, NULL, 0u, depth + 1u);
            (void)eval_own_expr(oc, s, st->loop.cond, false);
            OwnState *ls = own_acquire_scratch(oc, oc->branch_depth);
            if (ls != NULL) {
                oc->branch_depth++;
                own_state_copy(ls, s, oc->cfg->var_count);
                apply_own_branch_edge(ls, st->loop.cond, true, oc->cfg->var_count);
                (void)eval_own_stmt_expr_stmt(oc, ls, st->loop.body, NULL, NULL, 0u, depth + 1u);
                (void)own_state_join(s, ls, oc->cfg->var_count);
                oc->branch_depth--;
            }
            break;
        }
        case STMT_FOR: {
            const ZeusVar *for_locals[16];
            uint32_t for_cnt = 0u;
            for (const ZeusStmt *is = st->for_stmt.init; is != NULL; is = is->next) {
                (void)eval_own_stmt_expr_stmt(oc, s, is, for_locals, &for_cnt, 16u, depth + 1u);
            }
            if (st->for_stmt.cond != NULL) {
                (void)eval_own_expr(oc, s, st->for_stmt.cond, false);
            }
            OwnState *ls = own_acquire_scratch(oc, oc->branch_depth);
            if (ls != NULL) {
                oc->branch_depth++;
                for (int pass = 0; pass < 2; pass++) {
                    own_state_copy(ls, s, oc->cfg->var_count);
                    if (st->for_stmt.cond != NULL) {
                        apply_own_branch_edge(ls, st->for_stmt.cond, true, oc->cfg->var_count);
                    }
                    (void)eval_own_stmt_expr_stmt(oc, ls, st->for_stmt.body, NULL, NULL, 0u, depth + 1u);
                    if (st->for_stmt.post != NULL) {
                        (void)eval_own_expr(oc, ls, st->for_stmt.post, false);
                    }
                    (void)own_state_join(s, ls, oc->cfg->var_count);
                    if (st->for_stmt.cond != NULL && pass == 0) {
                        (void)eval_own_expr(oc, s, st->for_stmt.cond, false);
                    }
                }
                oc->branch_depth--;
            } else {
                (void)eval_own_stmt_expr_stmt(oc, s, st->for_stmt.body, NULL, NULL, 0u, depth + 1u);
                if (st->for_stmt.post != NULL) {
                    (void)eval_own_expr(oc, s, st->for_stmt.post, false);
                }
            }
            for (uint32_t li = 0u; li < for_cnt; li++) {
                const ZeusVar *lv = for_locals[li];
                if (lv == NULL || lv->id >= s->var_count) { continue; }
                check_var_leak(oc, s, lv, st->loc, "scope exit");
                kill_borrows_of_root(s, oc->cfg->var_count, lv->id, true, true, st->loc,
                                     "for-loop local went out of scope here");
                s->nodes[lv->id].kind = OWN_NONE;
                clear_var_views(s, lv->id);
                dyn_empty_kill_var(s, lv->id);
            }
            break;
        }
        case STMT_SWITCH:
            (void)eval_own_expr(oc, s, st->switch_stmt.cond, false);
            (void)eval_own_stmt_expr_stmt(oc, s, st->switch_stmt.body,
                                          outer_locals, outer_cnt, outer_cap, depth + 1u);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            terminates = eval_own_stmt_expr_stmt(oc, s, st->case_stmt.body,
                                                 outer_locals, outer_cnt, outer_cap, depth + 1u);
            break;
        case STMT_LABEL:
            terminates = eval_own_stmt_expr_stmt(oc, s, st->label_stmt.body,
                                                 outer_locals, outer_cnt, outer_cap, depth + 1u);
            break;
        case STMT_RETURN: {
            const ZeusType *fn_rty = (oc->cfg->func != NULL && oc->cfg->func->type != NULL)
                                         ? oc->cfg->func->type->ret : NULL;
            bool fn_ret_owned = (fn_rty != NULL && sc_type_is_owned(fn_rty));
            if (st->ret.value != NULL) {
                (void)eval_own_expr(oc, s, st->ret.value, fn_ret_owned);
            }
            terminates = true;
            break;
        }
        default:
            break;
    }
    oc->sc->in_unsafe = saved_u;
    oc->sc->active_unsafe_id = saved_uid;
    return terminates;
}

static void handle_own_decl(OwnCtx *oc, OwnState *s, const ScOp *op) {
    if (op->var == NULL) { return; }
    if (op->var->static_global != NULL) { return; }
    if (op->var->id >= s->var_count) { return; }

    if (op->init != NULL && op->init->kind == INIT_EXPR) {
        store_into_local(oc, s, op->var, op->init->expr, op->loc, true);
    } else if (op->init != NULL && op->init->kind == INIT_LIST) {
        init_local_from_list(oc, s, op->var, op->init, op->loc);
    } else {
        OwnNode *n = &s->nodes[op->var->id];
        init_node_default(n);
        clear_var_views(s, op->var->id);
        if (op->var->type != NULL && sc_type_is_owned(op->var->type)) {
            n->kind = OWN_OWN;
            n->maker = type_owned_family(op->var->type);
            n->is_null = true;
        } else if (op->var->type != NULL &&
                   (op->var->type->kind == TY_STRUCT || op->var->type->kind == TY_ARRAY)) {
            const ZeusType *agg = (op->var->type->kind == TY_STRUCT)
                                      ? unwrap_struct_target(op->var->type) : op->var->type;
            bool overflow = false;
            n->owned_bits = type_owned_mask(oc->sc->arena, agg, 0u, false, NULL, &overflow);
            n->has_untracked_owned = overflow;
            n->empty_bits = n->owned_bits; /* zero-initialized in Safe C */
        }
    }
}

static void check_nonview_struct_embedding(ScContext *sc, const ZeusType *ty, ZeusSourceLoc loc,
                                           uint32_t depth, const ZeusType **seen, uint32_t *seen_cnt,
                                           uint32_t seen_cap) {
    if (ty == NULL || depth > 8u) { return; }
    if (ty->kind == TY_PTR || ty->kind == TY_ARRAY) {
        check_nonview_struct_embedding(sc, ty->base, loc, depth + 1u, seen, seen_cnt, seen_cap);
        return;
    }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->kind != TY_STRUCT && c->kind != TY_UNION) { return; }
    if ((c->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) { return; }
    if (sc_type_is_view(c)) { return; }
    if (seen != NULL && seen_cnt != NULL) {
        for (uint32_t i = 0u; i < *seen_cnt; i++) {
            if (seen[i] == c) { return; }
        }
        if (*seen_cnt < seen_cap) {
            seen[(*seen_cnt)++] = c;
        }
    }
    bool owns_res = (c->kind == TY_STRUCT && !sc_type_is_interface(c) &&
                     sc_type_contains_owned(c, 0u));
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f->type == NULL) { continue; }
        const ZeusType *ft = f->type;
        while (ft->kind == TY_ARRAY && ft->base != NULL) { ft = ft->base; }
        if (sc_type_is_view(ft)) {
            (void)sc_errorf(sc, 7u, loc, false,
                            "mark enclosing struct 'struct _View' or store _Owned pointers instead",
                            "non-_View struct '%s' cannot embed struct _View field '%s'",
                            c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                            f->name.ptr != NULL ? f->name.ptr : "");
        } else if (owns_res && ft->kind == TY_PTR &&
                   (ft->base == NULL || ft->base->kind != TY_FUNC) &&
                   !sc_type_is_owned(ft) &&
                   sc_type_ptr_kind(ft) != SC_PTR_STATIC &&
                   sc_type_ptr_kind(ft) != SC_PTR_IN_POOL &&
                   sc_type_ptr_kind(ft) != SC_PTR_UNCHECKED) {
            (void)sc_errorf(sc, 36u, loc, false,
                            "mark the field _Owned / _Static / _In_pool, or store an integer offset instead",
                            "owning struct '%s' cannot declare non-owned borrowed pointer field '%s'",
                            c->tag.ptr != NULL ? c->tag.ptr : "<anon>",
                            f->name.ptr != NULL ? f->name.ptr : "");
        } else if (ft->kind == TY_STRUCT || ft->kind == TY_UNION) {
            check_nonview_struct_embedding(sc, ft, loc, depth + 1u, seen, seen_cnt, seen_cap);
        }
    }
}

static void check_view_struct_placement(ScContext *sc) {
    const ZeusType *seen[256];
    uint32_t seen_cnt = 0u;
    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        if (sc_global_is_system_or_legacy(g)) { continue; }
        bool saved_u = sc->in_unsafe;
        uint32_t saved_id = sc->active_unsafe_id;
        if (g->safec != NULL && g->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = g->safec->unsafe_region_id;
        }
        if (g->type != NULL && sc_type_is_view(g->type)) {
            (void)sc_error(sc, 7u, g->loc, false,
                           "struct _View cannot be stored in a global or static variable",
                           "use struct _View only as local variables or by-value function parameters");
        } else if (g->type != NULL) {
            check_nonview_struct_embedding(sc, g->type, g->loc, 0u, seen, &seen_cnt, 256u);
        }
        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_id;
    }
    for (const ZeusFunc *fn = sc->prog->funcs; fn != NULL; fn = fn->next) {
        if (sc_func_is_system_or_legacy(fn)) { continue; }
        bool saved_u = sc->in_unsafe;
        uint32_t saved_id = sc->active_unsafe_id;
        if (fn->safec != NULL && fn->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = fn->safec->unsafe_region_id;
        }
        if (fn->type != NULL) {
            check_nonview_struct_embedding(sc, fn->type->ret, fn->loc, 0u, seen, &seen_cnt, 256u);
            for (uint32_t i = 0u; i < fn->type->param_count; i++) {
                check_nonview_struct_embedding(sc, fn->type->param_types[i], fn->loc, 0u,
                                               seen, &seen_cnt, 256u);
            }
        }
        for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
            check_nonview_struct_embedding(sc, v->type, v->loc, 0u, seen, &seen_cnt, 256u);
        }
        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_id;
    }
}

static void check_pool_struct_fields_rec(ScContext *sc, const ZeusType *st, ZeusSourceLoc loc,
                                         uint32_t depth) {
    if (st == NULL || depth > 8u) { return; }
    if (st->canon != NULL) { st = st->canon; }
    if (st->kind != TY_STRUCT && st->kind != TY_UNION) { return; }
    if ((st->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) { return; }
    for (const ZeusField *f = st->fields; f != NULL; f = f->next) {
        if (f->type == NULL) { continue; }
        const ZeusType *ft = f->type;
        while (ft->kind == TY_ARRAY && ft->base != NULL) { ft = ft->base; }
        if (ft->kind == TY_PTR) {
            ZeusSafeCPtrKind pk = sc_type_ptr_kind(ft);
            if (pk != SC_PTR_IN_POOL && pk != SC_PTR_IN_POOL_OF &&
                pk != SC_PTR_STATIC && pk != SC_PTR_UNCHECKED) {
                (void)sc_errorf(sc, 44u, loc, false,
                                "annotate pool struct pointer fields with _In_pool or _Static (no _Owned or borrows)",
                                "_In_pool struct '%s' cannot contain non-pool pointer field '%s'",
                                st->tag.ptr != NULL ? st->tag.ptr : "<anon>",
                                f->name.ptr != NULL ? f->name.ptr : "");
            }
        } else if (ft->kind == TY_STRUCT || ft->kind == TY_UNION) {
            check_pool_struct_fields_rec(sc, ft, loc, depth + 1u);
        }
    }
}

static void check_pool_struct_rules(ScContext *sc, const ZeusType *ty, ZeusSourceLoc loc) {
    if (ty == NULL || ty->kind != TY_PTR) { return; }
    ZeusSafeCPtrKind pk = sc_type_ptr_kind(ty);
    if (pk != SC_PTR_IN_POOL && pk != SC_PTR_IN_POOL_OF) { return; }
    const ZeusType *st = unwrap_struct_target(ty);
    check_pool_struct_fields_rec(sc, st, loc, 0u);
}

static void analyze_func_ownership(ScContext *sc, const ScCfg *cfg) {
    if (cfg == NULL || cfg->block_count == 0u) { return; }
    const ZeusFunc *fn = cfg->func;
    uint32_t nb = cfg->block_count;

    /* Check pool struct validity on params/ret/locals (S6 H4/H5) */
    bool pool_saved_u = sc->in_unsafe;
    uint32_t pool_saved_uid = sc->active_unsafe_id;
    if (fn->safec != NULL && fn->safec->is_unsafe) {
        sc->in_unsafe = true;
        sc->active_unsafe_id = fn->safec->unsafe_region_id;
    }

    /* Sanity cap only (65536 locals); dynamic bitsets handle >1024 locals cleanly (C10.2) */
    if (cfg->var_count > SC_OWN_SANITY_MAX_VARS) {
        (void)sc_errorf(sc, 6u, fn->loc, false,
                        "split this function into smaller helpers",
                        "function '%s' has %u local variables, exceeding Safe C ownership analysis limit (%u)",
                        fn->name.ptr != NULL ? fn->name.ptr : "<anon>",
                        cfg->var_count, SC_OWN_SANITY_MAX_VARS);
        sc->in_unsafe = pool_saved_u;
        sc->active_unsafe_id = pool_saved_uid;
        return;
    }

    if (fn->type != NULL) {
        check_pool_struct_rules(sc, fn->type->ret, fn->loc);
        for (uint32_t i = 0u; i < fn->type->param_count; i++) {
            check_pool_struct_rules(sc, fn->type->param_types[i], fn->loc);
        }
    }
    for (uint32_t i = 0u; i < cfg->var_count; i++) {
        if (cfg->vars[i] != NULL) {
            check_pool_struct_rules(sc, cfg->vars[i]->type, cfg->vars[i]->loc);
        }
    }
    sc->in_unsafe = pool_saved_u;
    sc->active_unsafe_id = pool_saved_uid;

    OwnState *in_st = ZEUS_ARENA_NEW_ARRAY(sc->arena, OwnState, nb);
    for (uint32_t b = 0u; b < nb; b++) {
        own_state_alloc(sc->arena, &in_st[b], cfg->var_count);
    }
    OwnState *entry = ZEUS_ARENA_NEW(sc->arena, OwnState);
    OwnState *cur = ZEUS_ARENA_NEW(sc->arena, OwnState);
    OwnState *edge_s = ZEUS_ARENA_NEW(sc->arena, OwnState);
    own_state_alloc(sc->arena, entry, cfg->var_count);
    own_state_alloc(sc->arena, cur, cfg->var_count);
    own_state_alloc(sc->arena, edge_s, cfg->var_count);

    entry->reachable = true;
    uint32_t lim = cfg->var_count;
    for (uint32_t i = 0u; i < lim; i++) {
        init_node_default(&entry->nodes[i]);
    }

    /* Seed parameters */
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        const ZeusVar *pv = fn->params[i];
        if (pv == NULL || pv->id >= lim || pv->type == NULL) { continue; }
        OwnNode *n = &entry->nodes[pv->id];
        if (pv->type->kind == TY_PTR) {
            ZeusSafeCPtrKind pk = sc_type_ptr_kind(pv->type);
            if (pk == SC_PTR_OWNED) {
                n->kind = OWN_OWN;
                n->maker = type_owned_family(pv->type);
                n->is_null = false;
                const ZeusType *st = unwrap_struct_target(pv->type);
                if (st != NULL) {
                    bool overflow = false;
                    n->owned_bits = type_owned_mask(sc->arena, st, 0u, false, NULL, &overflow);
                    n->has_untracked_owned = overflow;
                    if (pv->type->safec != NULL &&
                        (pv->type->safec->is_inits || pv->type->safec->is_inits_on_zero)) {
                        /* ZEUS-053.4 / P0-3: _Inits / _Inits_on_zero parameter starts with empty _Owned fields */
                        n->empty_bits = n->owned_bits;
                        n->has_untracked_owned = false;
                    } else {
                        fbits_clear(&n->empty_bits);
                    }
                }
            } else if (pk == SC_PTR_STATIC) {
                n->kind = OWN_STATIC;
            } else if (pk == SC_PTR_UNCHECKED) {
                n->kind = OWN_UNCHECKED;
            } else {
                n->kind = OWN_BORROW;
                n->root_mask = own_mask_single(sc->arena, pv->id);
                n->is_stack_root = false;
                n->is_const = (pv->type->base != NULL && pv->type->base->is_const);
                n->out_param_live = is_owner_out_param_type(pv->type);
                n->is_pool_block = (pk == SC_PTR_IN_POOL || pk == SC_PTR_IN_POOL_OF);
                if (pk == SC_PTR_IN_POOL_OF && pv->type->safec != NULL &&
                    pv->type->safec->pool_ref_param >= 0 &&
                    (uint32_t)pv->type->safec->pool_ref_param < fn->param_count) {
                    n->pool_mask = own_mask_single(
                        sc->arena, fn->params[(uint32_t)pv->type->safec->pool_ref_param]->id);
                } else {
                    n->pool_mask = own_mask_single(sc->arena, pv->id);
                }
                const ZeusType *st = unwrap_struct_target(pv->type);
                if (st != NULL) {
                    bool overflow = false;
                    n->owned_bits = type_owned_mask(sc->arena, st, 0u, false, NULL, &overflow);
                    n->has_untracked_owned = overflow;
                    if (pv->type->safec != NULL &&
                        (pv->type->safec->is_inits || pv->type->safec->is_inits_on_zero)) {
                        /* ZEUS-053.4 / P0-3: _Inits / _Inits_on_zero parameter starts with empty _Owned fields */
                        n->empty_bits = n->owned_bits;
                        n->has_untracked_owned = false;
                    } else {
                        fbits_clear(&n->empty_bits);
                    }
                }
            }
        } else if (sc_type_is_owned_handle(pv->type)) {
            n->kind = OWN_OWN;
            n->maker = type_owned_family(pv->type);
            n->is_null = false;
        } else if (pv->type->kind == TY_STRUCT) {
            const ZeusType *st = unwrap_struct_target(pv->type);
            if (st != NULL) {
                bool overflow = false;
                n->owned_bits = type_owned_mask(sc->arena, st, 0u, false, NULL, &overflow);
                n->has_untracked_owned = overflow;
                fbits_clear(&n->empty_bits);
            }
        }
    }
    own_state_copy(&in_st[cfg->entry_bb], entry, cfg->var_count);

    /* C7.2b NLL: Backward variable liveness on ScCfg using flat dynamic bitsets (C10.2).
     * Any address-taken local (&v) is kept live conservatively so indirect *pp reads stay sound. */
    uint32_t live_words = (lim + 63u) / 64u;
    if (live_words == 0u) { live_words = 1u; }
    uint64_t *addr_taken_bits = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint64_t, live_words);
    uint64_t *live_in_slab = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint64_t, (size_t)nb * live_words);
    uint64_t *live_out_slab = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint64_t, (size_t)nb * live_words);
    uint64_t *cur_live = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint64_t, live_words);
    {
        /* Collect all address-taken local variables across CFG */
        for (uint32_t b = 0u; b < nb; b++) {
            const ScBlock *blk = &cfg->blocks[b];
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                const ZeusExpr *stack_e[64];
                uint32_t sp = 0u;
                if (op->expr != NULL) { stack_e[sp++] = op->expr; }
                else if (op->init != NULL && op->init->kind == INIT_EXPR && op->init->expr != NULL) {
                    stack_e[sp++] = op->init->expr;
                }
                while (sp > 0u) {
                    const ZeusExpr *ce = stack_e[--sp];
                    if (ce == NULL) { continue; }
                    if (ce->kind == EXPR_UNARY && ce->unary.op == UN_ADDR &&
                        ce->unary.operand != NULL && ce->unary.operand->kind == EXPR_VAR &&
                        ce->unary.operand->var != NULL &&
                        ce->unary.operand->var->static_global == NULL &&
                        ce->unary.operand->var->id < lim) {
                        uint32_t aid = ce->unary.operand->var->id;
                        addr_taken_bits[aid >> 6u] |= (UINT64_C(1) << (aid & 63u));
                    }
                    switch (ce->kind) {
                        case EXPR_UNARY:
                        case EXPR_POST_INC:
                        case EXPR_POST_DEC:
                            if (sp < 64u) { stack_e[sp++] = ce->unary.operand; }
                            break;
                        case EXPR_BINARY:
                            if (sp + 2u <= 64u) {
                                stack_e[sp++] = ce->binary.lhs;
                                stack_e[sp++] = ce->binary.rhs;
                            }
                            break;
                        case EXPR_ASSIGN:
                            if (sp + 2u <= 64u) {
                                stack_e[sp++] = ce->assign.lhs;
                                stack_e[sp++] = ce->assign.rhs;
                            }
                            break;
                        case EXPR_TERNARY:
                            if (sp + 3u <= 64u) {
                                stack_e[sp++] = ce->ternary.cond;
                                stack_e[sp++] = ce->ternary.then_expr;
                                stack_e[sp++] = ce->ternary.else_expr;
                            }
                            break;
                        case EXPR_CAST:
                            if (sp < 64u) { stack_e[sp++] = ce->cast.operand; }
                            break;
                        case EXPR_MEMBER:
                            if (sp < 64u) { stack_e[sp++] = ce->member.base; }
                            break;
                        case EXPR_COMMA:
                            if (sp + 2u <= 64u) {
                                stack_e[sp++] = ce->comma.lhs;
                                stack_e[sp++] = ce->comma.rhs;
                            }
                            break;
                        case EXPR_SAFEC_TAKE:
                            if (sp < 64u) { stack_e[sp++] = ce->safec_take.lval; }
                            break;
                        case EXPR_SAFEC_INTRINSIC:
                            if (sp + 3u <= 64u) {
                                stack_e[sp++] = ce->safec_intr.arg0;
                                stack_e[sp++] = ce->safec_intr.arg1;
                                stack_e[sp++] = ce->safec_intr.arg2;
                            }
                            break;
                        case EXPR_CALL:
                            if (sp < 64u) { stack_e[sp++] = ce->call.callee; }
                            for (uint32_t ai = 0u; ai < ce->call.arg_count && sp < 64u; ai++) {
                                stack_e[sp++] = ce->call.args[ai];
                            }
                            break;
                        default:
                            break;
                    }
                }
            }
        }
        /* Backward dataflow fixpoint for live_in / live_out */
        bool lchg = true;
        for (uint32_t iter = 0u; iter < 16u && lchg; iter++) {
            lchg = false;
            for (uint32_t ri = cfg->rpo_count; ri-- > 0u;) {
                uint32_t b = cfg->rpo_order[ri];
                const ScBlock *blk = &cfg->blocks[b];
                uint64_t *b_out = live_out_slab + (size_t)b * live_words;
                uint64_t *b_in = live_in_slab + (size_t)b * live_words;
                memset(cur_live, 0, sizeof(uint64_t) * live_words);
                for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                    const uint64_t *s_in = live_in_slab + (size_t)blk->succs[ei].target * live_words;
                    for (uint32_t wi = 0u; wi < live_words; wi++) { cur_live[wi] |= s_in[wi]; }
                }
                memcpy(b_out, cur_live, sizeof(uint64_t) * live_words);
                for (uint32_t oi = blk->op_count; oi-- > 0u;) {
                    const ScOp *op = &blk->ops[oi];
                    /* Full overwrite kills target var before adding RHS uses */
                    if (op->kind == SC_OP_DECL && op->var != NULL &&
                        op->var->static_global == NULL) {
                        uint32_t vid = op->var->id;
                        if (vid < lim) {
                            cur_live[vid >> 6u] &= ~(UINT64_C(1) << (vid & 63u));
                        }
                    } else if (op->kind == SC_OP_EVAL && op->expr != NULL &&
                               op->expr->kind == EXPR_ASSIGN && !op->expr->assign.is_compound &&
                               op->expr->assign.lhs != NULL &&
                               op->expr->assign.lhs->kind == EXPR_VAR &&
                               op->expr->assign.lhs->var != NULL &&
                               op->expr->assign.lhs->var->static_global == NULL) {
                        uint32_t vid = op->expr->assign.lhs->var->id;
                        if (vid < lim) {
                            cur_live[vid >> 6u] &= ~(UINT64_C(1) << (vid & 63u));
                        }
                    }
                    /* Collect all variable reads in op->expr / op->init */
                    const ZeusExpr *stack_e[128];
                    const ZeusInit *stack_i[64];
                    uint32_t sp = 0u;
                    uint32_t ip = 0u;
                    if (op->kind == SC_OP_EVAL && op->expr != NULL &&
                        op->expr->kind == EXPR_ASSIGN && !op->expr->assign.is_compound &&
                        op->expr->assign.lhs != NULL && op->expr->assign.lhs->kind == EXPR_VAR) {
                        if (op->expr->assign.rhs != NULL) { stack_e[sp++] = op->expr->assign.rhs; }
                    } else if (op->expr != NULL) {
                        stack_e[sp++] = op->expr;
                    }
                    if (op->init != NULL) { stack_i[ip++] = op->init; }
                    while (sp > 0u || ip > 0u) {
                        if (ip > 0u) {
                            const ZeusInit *ci = stack_i[--ip];
                            if (ci == NULL) { continue; }
                            if (ci->kind == INIT_EXPR && ci->expr != NULL && sp < 128u) {
                                stack_e[sp++] = ci->expr;
                            } else if (ci->kind == INIT_LIST) {
                                for (const ZeusInitItem *it = ci->items; it != NULL && ip < 64u;
                                     it = it->next) {
                                    stack_i[ip++] = it->value;
                                }
                            }
                            continue;
                        }
                        const ZeusExpr *ce = stack_e[--sp];
                        if (ce == NULL) { continue; }
                        if (ce->kind == EXPR_VAR && ce->var != NULL &&
                            ce->var->static_global == NULL && ce->var->id < lim) {
                            cur_live[ce->var->id >> 6u] |= (UINT64_C(1) << (ce->var->id & 63u));
                            continue;
                        }
                        switch (ce->kind) {
                            case EXPR_UNARY:
                            case EXPR_POST_INC:
                            case EXPR_POST_DEC:
                                if (sp < 128u) { stack_e[sp++] = ce->unary.operand; }
                                break;
                            case EXPR_BINARY:
                                if (sp + 2u <= 128u) {
                                    stack_e[sp++] = ce->binary.lhs;
                                    stack_e[sp++] = ce->binary.rhs;
                                }
                                break;
                            case EXPR_ASSIGN:
                                if (sp + 2u <= 128u) {
                                    stack_e[sp++] = ce->assign.lhs;
                                    stack_e[sp++] = ce->assign.rhs;
                                }
                                break;
                            case EXPR_TERNARY:
                                if (sp + 3u <= 128u) {
                                    stack_e[sp++] = ce->ternary.cond;
                                    stack_e[sp++] = ce->ternary.then_expr;
                                    stack_e[sp++] = ce->ternary.else_expr;
                                }
                                break;
                            case EXPR_CAST:
                                if (sp < 128u) { stack_e[sp++] = ce->cast.operand; }
                                break;
                            case EXPR_MEMBER:
                                if (sp < 128u) { stack_e[sp++] = ce->member.base; }
                                break;
                            case EXPR_COMMA:
                                if (sp + 2u <= 128u) {
                                    stack_e[sp++] = ce->comma.lhs;
                                    stack_e[sp++] = ce->comma.rhs;
                                }
                                break;
                            case EXPR_COMPOUND_LIT:
                                if (ce->compound_lit.init != NULL && ip < 64u) {
                                    stack_i[ip++] = ce->compound_lit.init;
                                }
                                break;
                            case EXPR_SAFEC_TAKE:
                                if (sp < 128u) { stack_e[sp++] = ce->safec_take.lval; }
                                break;
                            case EXPR_SAFEC_INTRINSIC:
                                if (sp + 3u <= 128u) {
                                    stack_e[sp++] = ce->safec_intr.arg0;
                                    stack_e[sp++] = ce->safec_intr.arg1;
                                    stack_e[sp++] = ce->safec_intr.arg2;
                                }
                                break;
                            case EXPR_CALL:
                                if (sp < 128u) { stack_e[sp++] = ce->call.callee; }
                                for (uint32_t ai = 0u; ai < ce->call.arg_count && sp < 128u; ai++) {
                                    stack_e[sp++] = ce->call.args[ai];
                                }
                                break;
                            default:
                                break;
                        }
                    }
                }
                if (memcmp(b_in, cur_live, sizeof(uint64_t) * live_words) != 0) {
                    memcpy(b_in, cur_live, sizeof(uint64_t) * live_words);
                    lchg = true;
                }
            }
        }
    }

    OwnCtx oc;
    memset(&oc, 0, sizeof(oc));
    oc.sc = sc;
    oc.cfg = cfg;
    oc.emit_diags = false;

    /* RPO worklist fixpoint */
    bool changed = true;
    for (uint32_t iter = 0u; iter < 16u && changed; iter++) {
        changed = false;
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            uint32_t b = cfg->rpo_order[ri];
            if (!in_st[b].reachable) { continue; }
            own_state_copy(cur, &in_st[b], cfg->var_count);
            const ScBlock *blk = &cfg->blocks[b];
            const ZeusExpr *branch_cond = NULL;

            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->kind == SC_OP_DECL && op->var != NULL) {
                    handle_own_decl(&oc, cur, op);
                } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                    (void)eval_own_expr(&oc, cur, op->expr, false);
                } else if (op->kind == SC_OP_BRANCH && op->expr != NULL) {
                    (void)eval_own_expr(&oc, cur, op->expr, false);
                    branch_cond = op->expr;
                } else if (op->kind == SC_OP_SWITCH && op->expr != NULL) {
                    (void)eval_own_expr(&oc, cur, op->expr, false);
                } else if (op->kind == SC_OP_RETURN && op->expr != NULL) {
                    const ZeusType *rty = (fn->type != NULL) ? fn->type->ret : NULL;
                    bool ret_owned = (rty != NULL && sc_type_is_owned(rty));
                    (void)eval_own_expr(&oc, cur, op->expr, ret_owned);
                    if (rty != NULL && rty->kind == TY_STRUCT && sc_type_contains_owned(rty, 0u)) {
                        const ZeusExpr *ru = op->expr;
                        while (ru->kind == EXPR_CAST && ru->cast.is_implicit) { ru = ru->cast.operand; }
                        if (ru->kind == EXPR_VAR && ru->var != NULL &&
                            ru->var->static_global == NULL && !ru->var->is_param &&
                            ru->var->id < lim) {
                            cur->nodes[ru->var->id].empty_bits = cur->nodes[ru->var->id].owned_bits;
                            cur->nodes[ru->var->id].has_untracked_owned = false;
                            kill_borrows_of_root(cur, cfg->var_count, ru->var->id, false, false,
                                                 op->loc, "struct moved by return here");
                        }
                    }
                } else if (op->kind == SC_OP_SCOPE_END) {
                    for (uint32_t vi = 0u; vi < op->scope_var_count; vi++) {
                        const ZeusVar *sv = op->scope_vars[vi];
                        if (sv == NULL || sv->id >= lim) { continue; }
                        kill_borrows_of_root(cur, cfg->var_count, sv->id, true, true,
                                             op->loc, "local variable went out of scope here");
                        cur->nodes[sv->id].kind = OWN_NONE;
                        clear_var_views(cur, sv->id);
                        dyn_empty_kill_var(cur, sv->id);
                    }
                }
            }

            /* NLL: End dead non-address-taken local borrows at block exit */
            const uint64_t *b_live_out = live_out_slab + (size_t)b * live_words;
            for (uint32_t vi = 0u; vi < lim; vi++) {
                const ZeusVar *vv = cfg->vars[vi];
                if (vv == NULL || vv->is_param ||
                    ((addr_taken_bits[vi >> 6u] >> (vi & 63u)) & UINT64_C(1)) != 0u ||
                    ((b_live_out[vi >> 6u] >> (vi & 63u)) & UINT64_C(1)) != 0u) {
                    continue;
                }
                OwnNode *vn = &cur->nodes[vi];
                if (vn->kind == OWN_BORROW && !fbits_any(&vn->owned_bits) &&
                    !vn->has_untracked_owned) {
                    vn->kind = OWN_NONE;
                    own_mask_clear(&vn->root_mask);
                    vn->slice = field_slice_whole();
                    clear_var_views(cur, vi);
                }
            }

            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                const ScEdge *ed = &blk->succs[ei];
                own_state_copy(edge_s, cur, cfg->var_count);
                if (branch_cond != NULL && (ed->kind == SC_EDGE_TRUE || ed->kind == SC_EDGE_FALSE)) {
                    apply_own_branch_edge(edge_s, branch_cond, ed->kind == SC_EDGE_TRUE,
                                          cfg->var_count);
                }
                if (ed->kind == SC_EDGE_FALSE && blk->for_loop_stmt != NULL) {
                    apply_for_loop_empties(edge_s, blk->for_loop_stmt);
                }
                if (own_state_join(&in_st[ed->target], edge_s, cfg->var_count)) {
                    changed = true;
                }
            }
        }
    }

    /* Final diagnostic pass on converged fixpoint */
    oc.emit_diags = true;
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo_order[ri];
        if (!in_st[b].reachable) { continue; }
        own_state_copy(cur, &in_st[b], cfg->var_count);
        const ScBlock *blk = &cfg->blocks[b];

        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            bool saved_u = sc->in_unsafe;
            uint32_t saved_uid = sc->active_unsafe_id;
            sc->in_unsafe = op->in_unsafe;
            sc->active_unsafe_id = op->unsafe_id;

            if (op->kind == SC_OP_DECL && op->var != NULL) {
                check_pool_struct_rules(sc, op->var->type, op->loc);
                handle_own_decl(&oc, cur, op);
            } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                ExprVal ev = eval_own_expr(&oc, cur, op->expr, false);
                if (ev.kind == OWN_OWN && !ev.is_null && !ev.from_take) {
                    (void)sc_error(sc, 3u, op->loc, false,
                                   "ignoring _Owned return value leaks allocation",
                                   "capture the return value in an _Owned variable and free it");
                } else if (ev.has_live_owned) {
                    (void)sc_error(sc, 4u, op->loc, false,
                                   "discarding aggregate expression with live _Owned fields leaks allocation",
                                   "capture the struct in a local variable and free its _Owned fields");
                }
            } else if ((op->kind == SC_OP_BRANCH || op->kind == SC_OP_SWITCH) && op->expr != NULL) {
                (void)eval_own_expr(&oc, cur, op->expr, false);
            } else if (op->kind == SC_OP_RETURN) {
                const ZeusType *rty = (fn->type != NULL) ? fn->type->ret : NULL;
                bool ret_owned = (rty != NULL && sc_type_is_owned(rty));
                bool ret_static = (rty != NULL && sc_type_ptr_kind(rty) == SC_PTR_STATIC);
                bool ret_is_null = false;
                if (op->expr != NULL) {
                    ExprVal rv = eval_own_expr(&oc, cur, op->expr, ret_owned);
                    ret_is_null = rv.is_null;
                    if (rty != NULL && sc_type_is_owned_handle(rty)) {
                        if (!expr_is_owned_sentinel(op->expr, rty) &&
                            !rv.is_null && rv.kind == OWN_OWN &&
                            !families_match(type_owned_family(rty), rv.maker)) {
                            (void)sc_errorf(sc, 2u, op->loc, false,
                                            "match _Owned(dtor, sentinel) destructor with return type",
                                            "handle destructor mismatch on return: expected '%s', got '%s'",
                                            type_owned_family(rty),
                                            rv.maker != NULL ? rv.maker : "free");
                        }
                    } else if (rty != NULL && rty->kind == TY_PTR) {
                        if (ret_owned) {
                            if (!rv.is_null && rv.kind != OWN_OWN && rv.kind != OWN_DEAD) {
                                (void)sc_error(sc, 6u, op->loc, false,
                                               "cannot return non-owned pointer from _Owned function",
                                               "allocate with malloc/calloc or return _Take(owned_var)");
                            } else if (!rv.is_null && rv.kind == OWN_OWN &&
                                       !families_match(type_owned_family(rty), rv.maker)) {
                                (void)sc_errorf(sc, 2u, op->loc, false,
                                                "match _Owned_by() deallocator family with return type",
                                                "deallocator family mismatch on return: expected '%s', got '%s'",
                                                type_owned_family(rty),
                                                rv.maker != NULL ? rv.maker : "free");
                            }
                        } else if (ret_static) {
                            if (!rv.is_null && rv.kind != OWN_STATIC) {
                                (void)sc_error(sc, 12u, op->loc, false,
                                               "cannot return non-static pointer from _Static function",
                                               "return a string literal, global address, or _Static pointer");
                            }
                        } else if (rv.is_stack_root && !rv.is_null) {
                            (void)sc_error(sc, 11u, op->loc, false,
                                           "returning pointer to stack local variable produces a dangling pointer",
                                           "return by value, heap-allocate (_Owned), or write into a caller-provided buffer");
                        } else if (rv.kind == OWN_OWN && !rv.is_null && !ret_owned) {
                            (void)sc_error(sc, 3u, op->loc, false,
                                           "returning _Owned allocation as non-owned pointer leaks ownership",
                                           "annotate the function return type with _Owned");
                        }
                    } else if (rty != NULL && rty->kind == TY_STRUCT) {
                        bool moved_ret = false;
                        if (sc_type_contains_owned(rty, 0u)) {
                            const ZeusExpr *ru = op->expr;
                            while (ru->kind == EXPR_CAST && ru->cast.is_implicit) {
                                ru = ru->cast.operand;
                            }
                            if (ru->kind == EXPR_VAR && ru->var != NULL &&
                                ru->var->static_global == NULL && !ru->var->is_param &&
                                ru->var->id < lim) {
                                /* C7.2b: Move-on-return of local struct containing _Owned fields */
                                cur->nodes[ru->var->id].empty_bits =
                                    cur->nodes[ru->var->id].owned_bits;
                                cur->nodes[ru->var->id].has_untracked_owned = false;
                                kill_borrows_of_root(cur, cfg->var_count, ru->var->id, false, false,
                                                     op->loc, "struct moved by return here");
                                moved_ret = true;
                            } else if (rv.is_compound_lit || rv.is_move_ret) {
                                moved_ret = true;
                            }
                        }
                        if (!moved_ret) {
                            check_no_owned_struct_copy(&oc, cur, op->expr, op->loc,
                                                       "return by value");
                        }
                        if (sc_type_is_view(rty)) {
                            bool view_escapes_stack = rv.is_stack_root;
                            if (!view_escapes_stack && op->expr->kind == EXPR_VAR &&
                                op->expr->var != NULL) {
                                for (uint32_t k = 0u; k < cur->view_cnt; k++) {
                                    if (cur->views[k].var_id == op->expr->var->id &&
                                        cur->views[k].is_stack_root) {
                                        view_escapes_stack = true;
                                        break;
                                    }
                                }
                            }
                            if (view_escapes_stack) {
                                (void)sc_error(sc, 11u, op->loc, false,
                                               "returning struct _View containing a pointer to a stack local",
                                               "only return _View structs borrowing from caller parameters or _Static data");
                            }
                        } else if (rv.is_lifetime_bound_ret && rv.is_stack_root &&
                                   sc_type_contains_pointer(rty, 0u)) {
                            (void)sc_error(sc, 11u, op->loc, false,
                                           "returning struct borrowing from a stack local via _Lifetime_bound produces a dangling pointer",
                                           "only return values whose _Lifetime_bound source outlives this function");
                        }
                    } else if (rv.kind == OWN_OWN && !rv.is_null && !ret_owned) {
                        (void)sc_error(sc, 4u, op->loc, false,
                                       "returning _Owned handle as non-owned value leaks resource",
                                       "annotate the function return type with _Owned_handle(dtor, sentinel) or _Owned_by(dtor, sentinel)");
                    }
                }
                /* Check parameter leaks (_Owned params not freed/moved, _Empties params not emptied) */
                for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                    const ZeusVar *pv = fn->params[pi];
                    if (pv == NULL || pv->id >= lim) { continue; }
                    if (sc_type_is_owned(pv->type)) {
                        /* ZEUS-040: _Consumes_on_nonnull parameter remains owned by caller when returning NULL */
                        if (ret_is_null && pv->type != NULL && pv->type->safec != NULL &&
                            pv->type->safec->is_consumes_on_nonnull) {
                            continue;
                        }
                        check_var_leak(&oc, cur, pv, op->loc, "function return");
                    } else if (sc_type_ptr_kind(pv->type) == SC_PTR_EMPTIES) {
                        const ZeusType *st = unwrap_struct_target(pv->type);
                        if (st != NULL) {
                            check_struct_fields_empty(&oc, &cur->nodes[pv->id], st, op->loc,
                                                      "_Empties return");
                        }
                    } else if (pv->type != NULL && pv->type->safec != NULL &&
                               pv->type->safec->is_inits_on_zero && !ret_is_null) {
                        /* P0-3: _Inits_on_zero callee MUST leave _Owned fields empty on non-zero return */
                        const ZeusType *st = unwrap_struct_target(pv->type);
                        if (st != NULL) {
                            check_struct_fields_empty(&oc, &cur->nodes[pv->id], st, op->loc,
                                                      "_Inits_on_zero non-zero return");
                        }
                    }
                }
            } else if (op->kind == SC_OP_SCOPE_END) {
                for (uint32_t vi = 0u; vi < op->scope_var_count; vi++) {
                    const ZeusVar *sv = op->scope_vars[vi];
                    if (sv == NULL || sv->id >= lim) { continue; }
                    check_var_leak(&oc, cur, sv, op->loc, "scope exit");
                    kill_borrows_of_root(cur, cfg->var_count, sv->id, true, true,
                                         op->loc, "local variable went out of scope here");
                    cur->nodes[sv->id].kind = OWN_NONE;
                    clear_var_views(cur, sv->id);
                    dyn_empty_kill_var(cur, sv->id);
                }
            }

            sc->in_unsafe = saved_u;
            sc->active_unsafe_id = saved_uid;
        }

        /* Implicit fallthrough to exit_bb (void functions without explicit return) */
        bool blk_had_ret = false;
        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            if (blk->ops[oi].kind == SC_OP_RETURN) { blk_had_ret = true; break; }
        }
        for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
            if (blk->succs[ei].target == cfg->exit_bb && !blk_had_ret) {
                bool saved_u = sc->in_unsafe;
                uint32_t saved_uid = sc->active_unsafe_id;
                if (fn->safec != NULL && fn->safec->is_unsafe) {
                    sc->in_unsafe = true;
                    sc->active_unsafe_id = fn->safec->unsafe_region_id;
                }
                for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                    const ZeusVar *pv = fn->params[pi];
                    if (pv == NULL || pv->id >= lim) { continue; }
                    if (sc_type_is_owned(pv->type)) {
                        check_var_leak(&oc, cur, pv, fn->loc, "function exit");
                    } else if (sc_type_ptr_kind(pv->type) == SC_PTR_EMPTIES) {
                        const ZeusType *st = unwrap_struct_target(pv->type);
                        if (st != NULL) {
                            check_struct_fields_empty(&oc, &cur->nodes[pv->id], st, fn->loc,
                                                      "_Empties exit");
                        }
                    }
                }
                sc->in_unsafe = saved_u;
                sc->active_unsafe_id = saved_uid;
            }
        }
    }
}

void sc_ownership_check_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL) { return; }
    if ((sc->flags & ZEUS_SAFEC_NO_OWNERSHIP) != 0u) { return; }

    check_view_struct_placement(sc);

    if (func_cfgs == NULL) { return; }
    for (uint32_t i = 0u; i < sc->prog->func_count; i++) {
        if (func_cfgs[i] != NULL) {
            analyze_func_ownership(sc, func_cfgs[i]);
        }
    }
}
