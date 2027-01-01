int main(void) {
    volatile int a = (-2147483647 - 1);
    volatile int b = -1;
    return a / b;
}
