#include <stdio.h>

/* Internal-linkage static helpers shadowing POSIX / libc names must NOT trigger [SC0151]. */
static int send(int a, int b) {
    return a * 10 + b;
}

static int recv(int x) {
    return x + 3;
}

static int atoi(int x) {
    return x * 2;
}

typedef struct {
    int m[4][2];
} Matrix;

int main(void) {
    int bitofs[8][2];
    for (int i = 0; i < 8; i++) {
        bitofs[i][0] = i + 1;
        bitofs[i][1] = i * 2;
    }
    Matrix mat = {0};
    mat.m[3][1] = 17;
    int s = send(4, 2) + recv(5) + atoi(6) + bitofs[7][0] + bitofs[7][1] + mat.m[3][1];
    printf("static_shadow_multidim:%d\n", s);
    return 0;
}
