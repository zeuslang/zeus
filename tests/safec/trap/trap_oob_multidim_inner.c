int main(void) {
    int bitofs[32][2];
    volatile int j = 2;
    bitofs[0][j] = 42;
    return bitofs[0][0];
}
