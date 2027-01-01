int main(void) {
    int cube[4][3][2];
    volatile int i = 1;
    volatile int j = 3;
    volatile int k = 0;
    cube[i][j][k] = 7;
    return cube[0][0][0];
}
