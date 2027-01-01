int main(void) {
    volatile int a = 1;
    volatile int s = 32;
    return a << s;
}
