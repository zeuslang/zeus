/* Campaign 22 M3: Safe C regression tests for zeus-fuzz c19_01 and c19_02 fixes.
 *  - C19-1: Simple assignment `head = passthrough(_Take(head));` (ISO C11 6.5.16p3 + 6.5.2.2p10)
 *           must NOT trigger false-positive [SC0112].
 *  - C19-2: Ternary return expression & ternary local assignment must preserve path-sensitive
 *           DBM bounds for _Post()/_Ensures() and __bounds_proven indexing. */
#include <safec.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct Node {
    int val;
} Node;

typedef struct Holder {
    Node *_Owned _Nullable head;
} Holder;

static Node *_Owned _Nullable passthrough(Node *_Owned _Nullable head) {
    return _Take(head);
}

_Pre(n > 0)
_Post(_Result >= 0 && _Result < n)
static int clamp_ternary(int x, int n) {
    return (x < 0) ? 0 : (x >= n ? n - 1 : x);
}

_Pre(n > 0)
_Post(_Result >= 0 && _Result < n)
static int clamp_ternary_local(int x, int n) {
    int r = (x < 0) ? 0 : (x >= n ? n - 1 : x);
    return r;
}

_Post(_Result == 0 || _Result == x)
static int clamp_nonneg_disj(int x) {
    return (x < 0) ? 0 : x;
}

__bounds_proven
_Pre(n > 0)
static int lookup_clamped(const int *__counted_by(n) arr, int n, int x) {
    int idx = (x < 0) ? 0 : (x >= n ? n - 1 : x);
    return arr[idx];
}

int main(void) {
    /* C19-1: self-reassignment via _Take() in call argument */
    Node *_Owned _Nullable head = calloc(1u, sizeof(Node));
    if (head == NULL) { return 1; }
    head->val = 42;
    head = passthrough(_Take(head));
    int out1 = (head != NULL) ? head->val : 0;
    free(_Take(head));

    /* C19-1: non-arrow struct member self-reassignment via _Take() */
    Holder h = { calloc(1u, sizeof(Node)) };
    if (h.head == NULL) { return 2; }
    h.head->val = 99;
    h.head = passthrough(_Take(h.head));
    int out2 = (h.head != NULL) ? h.head->val : 0;
    free(_Take(h.head));

    /* C19-2: ternary _Post and __bounds_proven indexing */
    int c1 = clamp_ternary(-5, 4) + clamp_ternary(2, 4) + clamp_ternary(9, 4);
    int c2 = clamp_ternary_local(-5, 4) + clamp_ternary_local(2, 4) + clamp_ternary_local(9, 4);
    int c3 = clamp_nonneg_disj(-7) + clamp_nonneg_disj(11);
    int table[4] = { 10, 20, 30, 40 };
    int c4 = lookup_clamped(table, 4, -3) + lookup_clamped(table, 4, 1) + lookup_clamped(table, 4, 99);

    printf("c22=%d,%d,%d,%d,%d,%d\n", out1, out2, c1, c2, c3, c4);
    return 0;
}
