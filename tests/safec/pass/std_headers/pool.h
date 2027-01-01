/* safe-c-std compatible typed pool header (pool.h) */
#ifndef SAFEC_STD_POOL_H
#define SAFEC_STD_POOL_H

#include "arena.h"

typedef struct PoolNode {
    int value;
    struct PoolNode *_In_pool _Nullable next;
} PoolNode;

__attribute__((malloc)) __unsafe static inline PoolNode *_In_pool _Nullable pool_alloc_node(Arena *a) {
    size_t align = _Alignof(PoolNode);
    size_t off = (a->used + (align - 1u)) & ~(align - 1u);
    if (!a->mem || off + sizeof(PoolNode) > a->cap) { return NULL; }
    PoolNode *n = (PoolNode *)(a->mem + off);
    a->used = off + sizeof(PoolNode);
    n->value = 0;
    n->next = NULL;
    return n;
}

#endif
