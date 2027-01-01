#include <stdint.h>
#include <stdio.h>

static void v_addmul_i32(int32_t *dst, const int32_t *a, const int32_t *b, int32_t k, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = a[i] * k + b[i];
    }
}

static int32_t v_dot_i32(const int32_t *a, const int32_t *b, int n) {
    int32_t s = 17;
    for (int i = 0; i < n; i++) {
        s += a[i] * b[i];
    }
    return s;
}

static void v_saxpy_f32(float *y, const float *x, float alpha, int n) {
    for (int i = 0; i < n; i++) {
        y[i] = alpha * x[i] + y[i];
    }
}

static void v_daxpy_f64(double *y, const double *x, double alpha, int n) {
    for (int i = 0; i < n; i++) {
        y[i] = alpha * x[i] + y[i];
    }
}

static void v_xor_u8(uint8_t *dst, const uint8_t *src, uint8_t key, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = (uint8_t)(src[i] ^ key);
    }
}

/* Deliberately aliased recurrence: dst[i] = dst[i - 1] + 1 -> MUST fall back to scalar! */
static void v_alias_shift_i32(int32_t *dst, const int32_t *src, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = src[i] + 3;
    }
}

int main(void) {
    static const int lens[] = { 0, 1, 2, 3, 4, 5, 7, 15, 16, 17, 31, 32, 33, 65 };
    int32_t a[80], b[80], c[80];
    float fx[80], fy[80];
    double dx[80], dy[80];
    uint8_t uin[80], uout[80];

    uint32_t hash = 2166136261u;
    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        int n = lens[li];
        for (int i = 0; i < 80; i++) {
            a[i] = i * 5 - 19;
            b[i] = i * 3 + 7;
            c[i] = -999;
            fx[i] = (float)(i - 10) * 0.5f;
            fy[i] = (float)(i + 3) * 0.25f;
            dx[i] = (double)(i - 10) * 0.5;
            dy[i] = (double)(i + 3) * 0.25;
            uin[i] = (uint8_t)(i * 11 + 5);
            uout[i] = 0xAAu;
        }
        v_addmul_i32(c, a, b, 7, n);
        int32_t dot = v_dot_i32(a, b, n);
        v_saxpy_f32(fy, fx, 1.5f, n);
        v_daxpy_f64(dy, dx, 1.5, n);
        v_xor_u8(uout, uin, 0x5Au, n);

        /* Aliasing forward overlap: dst = &a[1], src = &a[0] */
        v_alias_shift_i32(a + 1, a, n);
        /* Aliasing backward overlap: dst = &b[0], src = &b[1] */
        v_alias_shift_i32(b, b + 1, n);

        hash ^= (uint32_t)dot; hash *= 16777619u;
        for (int i = 0; i < n + 2; i++) {
            hash ^= (uint32_t)c[i]; hash *= 16777619u;
            hash ^= (uint32_t)a[i]; hash *= 16777619u;
            hash ^= (uint32_t)b[i]; hash *= 16777619u;
            hash ^= (uint32_t)uout[i]; hash *= 16777619u;
            hash ^= (uint32_t)(int32_t)(fy[i] * 8.0f); hash *= 16777619u;
            hash ^= (uint32_t)(int32_t)(dy[i] * 8.0); hash *= 16777619u;
        }
    }

    /* In-place alias (dst == src) must still produce exact result */
    for (int i = 0; i < 65; i++) { a[i] = i * 2 + 1; b[i] = i - 4; }
    v_addmul_i32(a, a, b, 3, 65);
    for (int i = 0; i < 65; i++) { hash ^= (uint32_t)a[i]; hash *= 16777619u; }

    printf("autovec_hash=%08x\n", hash);
    return 0;
}
