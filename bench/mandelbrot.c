#include <stdint.h>

extern int printf(const char *fmt, ...);

static int mandelbrot_count(int size, int max_iter) {
    int total = 0;
    double inv = 2.0 / (double)size;
    for (int y = 0; y < size; y++) {
        double ci = (double)y * inv - 1.0;
        for (int x = 0; x < size; x++) {
            double cr = (double)x * inv - 1.5;
            double zr = 0.0;
            double zi = 0.0;
            int iter = 0;
            while (iter < max_iter) {
                double zr2 = zr * zr;
                double zi2 = zi * zi;
                if (zr2 + zi2 > 4.0) {
                    break;
                }
                zi = 2.0 * zr * zi + ci;
                zr = zr2 - zi2 + cr;
                iter++;
            }
            total += iter;
        }
    }
    return total;
}

int main(void) {
    int sum = mandelbrot_count(600, 100);
    printf("mandelbrot=%d\n", sum);
    return sum > 0 ? 0 : 1;
}
