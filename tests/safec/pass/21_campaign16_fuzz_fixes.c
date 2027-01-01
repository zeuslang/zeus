/* Campaign 16 M1: Regression tests for zeus-fuzz findings #1, #2, #3 */
#include <safec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct ScBox {
    int *_Owned _Nullable data;
    int cap;
} ScBox;

static int sc_box_init(ScBox *__single _Inits_on_zero r, int fail) {
    if (fail) {
        r->data = NULL;
        r->cap = 0;
        return -1;
    }
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (p == NULL) {
        r->data = NULL;
        r->cap = 0;
        return -1;
    }
    *p = 77;
    r->data = p;
    r->cap = 1;
    return 0;
}

static void sc_box_destroy(ScBox *__single _Empties r) {
    if (r->data != NULL) {
        free(_Take(r->data));
    }
    r->cap = 0;
}

static int test_inits_on_zero_inline_conds(void) {
    int sum = 0;

    /* 1. if (fn(&b) == 0) */
    ScBox b1 = { NULL, 0 };
    if (sc_box_init(&b1, 1) == 0) {
        sum += b1.cap;
        sc_box_destroy(&b1);
    }

    ScBox b2 = { NULL, 0 };
    if (sc_box_init(&b2, 0) == 0) {
        if (b2.data != NULL) { sum += *b2.data; }
        sc_box_destroy(&b2);
    }

    /* 2. if (!fn(&b)) */
    ScBox b3 = { NULL, 0 };
    if (!sc_box_init(&b3, 1)) {
        sc_box_destroy(&b3);
    }
    ScBox b4 = { NULL, 0 };
    if (!sc_box_init(&b4, 0)) {
        if (b4.data != NULL) { sum += *b4.data; }
        sc_box_destroy(&b4);
    }

    /* 3. if (fn(&b) != 0) else ... */
    ScBox b5 = { NULL, 0 };
    if (sc_box_init(&b5, 0) != 0) {
        sum -= 1000;
    } else {
        if (b5.data != NULL) { sum += *b5.data; }
        sc_box_destroy(&b5);
    }

    /* 4. if (fn(&b) < 0) else ... */
    ScBox b6 = { NULL, 0 };
    if (sc_box_init(&b6, 1) < 0) {
        sum += 5;
    } else {
        sc_box_destroy(&b6);
    }

    /* 5. if ((rc = fn(&b)) == 0) */
    ScBox b7 = { NULL, 0 };
    int rc = 0;
    if ((rc = sc_box_init(&b7, 0)) == 0) {
        sum += rc + b7.cap;
        sc_box_destroy(&b7);
    }

    return sum;
}

typedef enum ScTag {
    SCT_NONE = 0,
    SCT_INT  = 1,
    SCT_PAIR = 2
} ScTag;

typedef struct ScTagged {
    ScTag tag;
    union _Tagged_union(tag) {
        int i _When(SCT_INT);
        int64_t p _When(SCT_PAIR);
    } u;
} ScTagged;

static int eval_sc_tagged(const ScTagged *__single v) {
    switch (v->tag) {
        case SCT_NONE: return 10;
        case SCT_INT:  return v->u.i;
        case SCT_PAIR: return (int)v->u.p;
    }
    return 0;
}

static int test_tagged_unit_variant(void) {
    int total = 0;

    /* Assign payload-less enum tag variant directly and pass &tv */
    ScTagged tv1;
    tv1.tag = SCT_NONE;
    total += eval_sc_tagged(&tv1);

    /* Designated initializer with payload-less variant */
    ScTagged tv2 = { .tag = SCT_NONE };
    total += eval_sc_tagged(&tv2);

    /* Zero-init defaults tag to SCT_NONE (0) */
    ScTagged tv3 = { 0 };
    total += eval_sc_tagged(&tv3);

    /* Transition from payload variant back to unit variant */
    ScTagged tv4;
    tv4.tag = SCT_INT;
    tv4.u.i = 33;
    total += eval_sc_tagged(&tv4);
    tv4.tag = SCT_NONE;
    total += eval_sc_tagged(&tv4);

    return total;
}

static int64_t test_c23_label_before_decl(uint64_t x) {
    if (x == 0u) { goto done; }
    x += 1u;
done:
    int8_t s8 = (int8_t)x;
    int64_t acc = (int64_t)s8;
    switch (s8) {
        case 0:
            int64_t bonus = 100;
            acc += bonus;
            break;
        default:
            int64_t other = 200;
            acc += other;
            break;
    }
    if (acc > 0) { goto end; }
end:
    return acc;
}

int main(void) {
    int r1 = test_inits_on_zero_inline_conds();
    int r2 = test_tagged_unit_variant();
    int64_t r3 = test_c23_label_before_decl(0u) + test_c23_label_before_decl(5u);
    printf("r1=%d r2=%d r3=%lld\n", r1, r2, (long long)r3);
    return 0;
}
