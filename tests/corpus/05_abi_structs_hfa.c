#include <stdint.h>

extern int printf(const char *fmt, ...);

typedef struct Small12 {
    int32_t a, b, c;
} Small12;

typedef struct Hfa3f {
    float x, y, z;
} Hfa3f;

typedef struct Hfa4d {
    double a, b, c, d;
} Hfa4d;

typedef struct Big40 {
    int64_t v[5];
} Big40;

static Small12 add_small(Small12 p, Small12 q) {
    Small12 r = { p.a + q.a, p.b + q.b, p.c + q.c };
    return r;
}

static Hfa3f scale_hfa3(Hfa3f v, float s) {
    Hfa3f r = { v.x * s, v.y * s, v.z * s };
    return r;
}

static Hfa4d add_hfa4(Hfa4d a, Hfa4d b) {
    Hfa4d r = { a.a + b.a, a.b + b.b, a.c + b.c, a.d + b.d };
    return r;
}

static Big40 make_big(Big40 in, int64_t delta) {
    Big40 out = in;
    for (int i = 0; i < 5; i++) {
        out.v[i] += delta * (i + 1);
    }
    return out;
}

int main(void) {
    Small12 s = add_small((Small12){1, 2, 3}, (Small12){10, 20, 30});
    Hfa3f h3 = scale_hfa3((Hfa3f){1.5f, 2.5f, 3.5f}, 2.0f);
    Hfa4d h4 = add_hfa4((Hfa4d){1.0, 2.0, 3.0, 4.0}, (Hfa4d){0.5, 0.25, 0.125, 0.0625});
    Big40 b0 = { .v = {10, 20, 30, 40, 50} };
    Big40 b1 = make_big(b0, 3);
    printf("small=%d,%d,%d h3=%.1f,%.1f,%.1f\n", s.a, s.b, s.c, (double)h3.x, (double)h3.y, (double)h3.z);
    printf("h4=%.4f,%.4f,%.4f,%.4f\n", h4.a, h4.b, h4.c, h4.d);
    printf("big=%lld,%lld,%lld,%lld,%lld orig0=%lld\n",
           (long long)b1.v[0], (long long)b1.v[1], (long long)b1.v[2],
           (long long)b1.v[3], (long long)b1.v[4], (long long)b0.v[0]);
    return 0;
}
