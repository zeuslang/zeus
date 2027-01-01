#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- Part 1: LZ77 Sliding-Window Compressor / Decompressor ---------- */

typedef struct {
    uint16_t dist;
    uint8_t len;
    uint8_t next;
} LzTok;

static size_t lz77_compress(const uint8_t *in, size_t in_len, LzTok *out, size_t out_cap) {
    size_t pos = 0u;
    size_t ntok = 0u;
    while (pos < in_len && ntok < out_cap) {
        size_t best_dist = 0u;
        size_t best_len = 0u;
        size_t win_start = pos > 255u ? pos - 255u : 0u;
        for (size_t cand = win_start; cand < pos; cand++) {
            size_t m = 0u;
            while (m < 32u && pos + m + 1u < in_len && in[cand + m] == in[pos + m]) {
                m++;
            }
            if (m > best_len) {
                best_len = m;
                best_dist = pos - cand;
            }
        }
        out[ntok].dist = (uint16_t)best_dist;
        out[ntok].len = (uint8_t)best_len;
        out[ntok].next = in[pos + best_len];
        ntok++;
        pos += best_len + 1u;
    }
    return ntok;
}

static size_t lz77_decompress(const LzTok *toks, size_t ntok, uint8_t *out, size_t out_cap) {
    size_t pos = 0u;
    for (size_t i = 0u; i < ntok; i++) {
        if (toks[i].len > 0u) {
            size_t src = pos - (size_t)toks[i].dist;
            for (size_t j = 0u; j < (size_t)toks[i].len && pos < out_cap; j++) {
                out[pos++] = out[src + j];
            }
        }
        if (pos < out_cap) {
            out[pos++] = toks[i].next;
        }
    }
    return pos;
}

/* ---------- Part 2: Left-Leaning Red-Black Tree ---------- */

typedef struct RbNode {
    int32_t key;
    int32_t val;
    bool red;
    struct RbNode *left;
    struct RbNode *right;
} RbNode;

static bool is_red(const RbNode *n) {
    return n != NULL && n->red;
}

static RbNode *rot_left(RbNode *h) {
    RbNode *x = h->right;
    h->right = x->left;
    x->left = h;
    x->red = h->red;
    h->red = true;
    return x;
}

static RbNode *rot_right(RbNode *h) {
    RbNode *x = h->left;
    h->left = x->right;
    x->right = h;
    x->red = h->red;
    h->red = true;
    return x;
}

static void flip_colors(RbNode *h) {
    h->red = !h->red;
    h->left->red = !h->left->red;
    h->right->red = !h->right->red;
}

static RbNode *rb_put(RbNode *h, int32_t key, int32_t val) {
    if (h == NULL) {
        RbNode *n = (RbNode *)calloc(1u, sizeof(RbNode));
        n->key = key;
        n->val = val;
        n->red = true;
        return n;
    }
    if (key < h->key) { h->left = rb_put(h->left, key, val); }
    else if (key > h->key) { h->right = rb_put(h->right, key, val); }
    else { h->val = val; }

    if (is_red(h->right) && !is_red(h->left)) { h = rot_left(h); }
    if (is_red(h->left) && is_red(h->left->left)) { h = rot_right(h); }
    if (is_red(h->left) && is_red(h->right)) { flip_colors(h); }
    return h;
}

static int32_t rb_get(const RbNode *h, int32_t key) {
    while (h != NULL) {
        if (key < h->key) { h = h->left; }
        else if (key > h->key) { h = h->right; }
        else { return h->val; }
    }
    return -1;
}

static int rb_verify_black_height(const RbNode *h, int32_t *prev_key, uint64_t *checksum) {
    if (h == NULL) { return 1; }
    int lh = rb_verify_black_height(h->left, prev_key, checksum);
    if (lh < 0) { return -1; }
    if (*prev_key >= h->key) { return -1; }
    *prev_key = h->key;
    *checksum = (*checksum * 1315423911ULL) ^ (uint64_t)(uint32_t)(h->key * 31 + h->val);
    int rh = rb_verify_black_height(h->right, prev_key, checksum);
    if (rh < 0 || lh != rh) { return -1; }
    return lh + (h->red ? 0 : 1);
}

static void rb_free(RbNode *h) {
    if (!h) { return; }
    rb_free(h->left);
    rb_free(h->right);
    free(h);
}

int main(void) {
    /* LZ77 test */
    uint8_t src[1024];
    for (size_t i = 0u; i < sizeof(src); i++) {
        src[i] = (uint8_t)("ZEUS_COMPILER_JIT_SSA_ARM64_OPTIMIZER_"[i % 37u] ^ (uint8_t)(i / 128u));
    }
    LzTok toks[1024];
    uint8_t dst[1024];
    size_t ntok = lz77_compress(src, sizeof(src), toks, 1024u);
    size_t dec_len = lz77_decompress(toks, ntok, dst, sizeof(dst));
    int eq = (dec_len == sizeof(src) && memcmp(src, dst, sizeof(src)) == 0);
    printf("lz77: ntok=%zu dec_len=%zu eq=%d\n", ntok, dec_len, eq);

    /* Red-Black Tree test */
    RbNode *root = NULL;
    uint32_t rng = 0x12345678u;
    for (int i = 0; i < 600; i++) {
        rng = rng * 1664525u + 1013904223u;
        int32_t k = (int32_t)(rng % 10000u);
        root = rb_put(root, k, i * 3 + 7);
        root->red = false;
    }
    int32_t prev = -1;
    uint64_t chk = 0x9e3779b97f4a7c15ULL;
    int bh = rb_verify_black_height(root, &prev, &chk);
    printf("rbtree: bh=%d chk=%llx get0=%d\n", bh, (unsigned long long)chk,
           rb_get(root, prev));
    rb_free(root);
    return (eq && bh > 0) ? 0 : 1;
}
