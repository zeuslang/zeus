int main(void) {
    int a[4] = {10, 20, 30, 40};
    volatile int i = 4;
    return a[i];
}
