#include <stdint.h>
#include <stdio.h>

#define N 4096

static int32_t ia[N], ib[N], ic[N];
static float fa[N], fb[N], fc[N];
static double da[N], db[N], dc[N];
static uint8_t ba[N * 4], bb[N * 4], bc[N * 4];

static void vec_i32_addmul(int32_t *dst, const int32_t *x, const int32_t *y, int32_t k, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = x[i] * k + y[i];
    }
}

static int32_t vec_i32_dot(const int32_t *x, const int32_t *y, int n) {
    int32_t sum = 0;
    for (int i = 0; i < n; i++) {
        sum += x[i] * y[i];
    }
    return sum;
}

static void vec_f32_saxpy(float *y, const float *x, float a, int n) {
    for (int i = 0; i < n; i++) {
        y[i] = a * x[i] + y[i];
    }
}

static void vec_f64_daxpy(double *y, const double *x, double a, int n) {
    for (int i = 0; i < n; i++) {
        y[i] = a * x[i] + y[i];
    }
}

static void vec_u8_xor(uint8_t *dst, const uint8_t *src, uint8_t key, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = (uint8_t)(src[i] ^ key);
    }
}

int main(void) {
    for (int i = 0; i < N; i++) {
        ia[i] = (int32_t)(i * 3 - 500);
        ib[i] = (int32_t)(i * 7 + 11);
        ic[i] = 0;
        fa[i] = (float)(i & 63) * 0.25f;
        fb[i] = (float)((i * 5) & 63) * 0.125f;
        fc[i] = 0.0f;
        da[i] = (double)(i & 63) * 0.25;
        db[i] = (double)((i * 5) & 63) * 0.125;
        dc[i] = 0.0;
    }
    for (int i = 0; i < N * 4; i++) {
        ba[i] = (uint8_t)(i * 13 + 7);
        bb[i] = 0;
        bc[i] = 0;
    }

    int32_t acc = 0;
    for (int r = 0; r < 4000; r++) {
        vec_i32_addmul(ic, ia, ib, 3 + (r & 3), N);
        acc += vec_i32_dot(ic, ib, N);
        vec_f32_saxpy(fb, fa, 0.001f, N);
        vec_f64_daxpy(db, da, 0.001, N);
        vec_u8_xor(bb, ba, (uint8_t)(r & 255), N * 4);
        acc += (int32_t)bb[r & (N * 4 - 1)];
    }

    printf("acc=%d fb=%.3f db=%.3f\n", acc, (double)fb[N - 1], db[N - 1]);
    return 0;
}
