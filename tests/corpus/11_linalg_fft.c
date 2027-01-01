#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* 1. Gaussian elimination with partial pivoting (NxN linear solver) */
static int solve_linear(int n, double *a, double *b, double *x) {
    for (int col = 0; col < n; col++) {
        int piv = col;
        double max_v = fabs(a[col * n + col]);
        for (int r = col + 1; r < n; r++) {
            double v = fabs(a[r * n + col]);
            if (v > max_v) {
                max_v = v;
                piv = r;
            }
        }
        if (max_v < 1e-12) { return -1; }
        if (piv != col) {
            for (int j = col; j < n; j++) {
                double tmp = a[col * n + j];
                a[col * n + j] = a[piv * n + j];
                a[piv * n + j] = tmp;
            }
            double tb = b[col];
            b[col] = b[piv];
            b[piv] = tb;
        }
        for (int r = col + 1; r < n; r++) {
            double factor = a[r * n + col] / a[col * n + col];
            for (int j = col; j < n; j++) {
                a[r * n + j] -= factor * a[col * n + j];
            }
            b[r] -= factor * b[col];
        }
    }
    for (int r = n - 1; r >= 0; r--) {
        double sum = b[r];
        for (int j = r + 1; j < n; j++) {
            sum -= a[r * n + j] * x[j];
        }
        x[r] = sum / a[r * n + r];
    }
    return 0;
}

/* 2. Iterative Radix-2 Cooley-Tukey FFT */
static void fft_radix2(int n, double *re, double *im, int invert) {
    for (int i = 1, j = 0; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) { j ^= bit; }
        j ^= bit;
        if (i < j) {
            double tr = re[i]; re[i] = re[j]; re[j] = tr;
            double ti = im[i]; im[i] = im[j]; im[j] = ti;
        }
    }
    const double pi = 3.14159265358979323846;
    for (int len = 2; len <= n; len <<= 1) {
        double ang = 2.0 * pi / (double)len * (invert ? -1.0 : 1.0);
        double wlen_re = cos(ang);
        double wlen_im = sin(ang);
        for (int i = 0; i < n; i += len) {
            double w_re = 1.0, w_im = 0.0;
            for (int j = 0; j < len / 2; j++) {
                double u_re = re[i + j];
                double u_im = im[i + j];
                double v_re = re[i + j + len / 2] * w_re - im[i + j + len / 2] * w_im;
                double v_im = re[i + j + len / 2] * w_im + im[i + j + len / 2] * w_re;
                re[i + j] = u_re + v_re;
                im[i + j] = u_im + v_im;
                re[i + j + len / 2] = u_re - v_re;
                im[i + j + len / 2] = u_im - v_im;
                double next_w_re = w_re * wlen_re - w_im * wlen_im;
                double next_w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_w_re;
                w_im = next_w_im;
            }
        }
    }
    if (invert) {
        for (int i = 0; i < n; i++) {
            re[i] /= (double)n;
            im[i] /= (double)n;
        }
    }
}

int main(void) {
    /* Linear system 8x8 */
    enum { N = 8 };
    double a[N * N], b[N], x[N];
    for (int i = 0; i < N; i++) {
        double row_sum = 0.0;
        for (int j = 0; j < N; j++) {
            double v = (i == j) ? 10.0 + (double)i : 1.0 / (double)(1 + abs(i - j));
            a[i * N + j] = v;
            row_sum += v * (double)(j + 1);
        }
        b[i] = row_sum;
        x[i] = 0.0;
    }
    int ok = solve_linear(N, a, b, x);
    double max_err = 0.0;
    for (int i = 0; i < N; i++) {
        double e = fabs(x[i] - (double)(i + 1));
        if (e > max_err) { max_err = e; }
    }
    printf("linalg: ok=%d err_ok=%d x0=%.3f x7=%.3f\n", ok, max_err < 1e-9 ? 1 : 0, x[0], x[7]);

    /* FFT roundtrip (N = 256) */
    enum { FN = 256 };
    double *re = (double *)calloc(FN, sizeof(double));
    double *im = (double *)calloc(FN, sizeof(double));
    double *orig = (double *)calloc(FN, sizeof(double));
    for (int i = 0; i < FN; i++) {
        orig[i] = sin(0.1 * (double)i) + 0.5 * cos(0.37 * (double)i);
        re[i] = orig[i];
        im[i] = 0.0;
    }
    fft_radix2(FN, re, im, 0);
    double mag_sum = 0.0;
    for (int i = 0; i < FN; i++) { mag_sum += sqrt(re[i] * re[i] + im[i] * im[i]); }
    fft_radix2(FN, re, im, 1);
    double fft_err = 0.0;
    for (int i = 0; i < FN; i++) {
        double e = fabs(re[i] - orig[i]) + fabs(im[i]);
        if (e > fft_err) { fft_err = e; }
    }
    printf("fft: err_ok=%d mag=%.2f\n", fft_err < 1e-9 ? 1 : 0, mag_sum);
    free(re);
    free(im);
    free(orig);
    return (ok == 0 && max_err < 1e-9 && fft_err < 1e-9) ? 0 : 1;
}
