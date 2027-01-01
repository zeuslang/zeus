/* EXPECT: [SC0112] */
/* Campaign 18 M1 (Bug #5 soundness): transitive static helper calling a mutating helper must fail [SC0112]. */
#include <safec.h>
#include <stdint.h>

typedef struct Tex {
    uint32_t samples;
    uint32_t fmt;
} Tex;

static uint32_t mut_samples(Tex *__single t) {
    t->samples += 1u;
    return t->samples;
}

static uint32_t get_fmt(Tex *__single t) { return t->fmt; }

static uint32_t bad_score(Tex *__single t) {
    return mut_samples(t) * 7u + (get_fmt(t) & 63u);
}

int main(void) {
    Tex a = { 8u, 80u };
    Tex b = { 1u, 40u };
    return (bad_score(&a) >= bad_score(&b)) ? 0 : 1;
}
