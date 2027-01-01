int main(void) {
    int bitofs[32][2];
    volatile int i = -1;
    bitofs[i][0] = 42;
    return bitofs[0][0];
}
