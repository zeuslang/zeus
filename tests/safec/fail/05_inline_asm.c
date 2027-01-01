/* EXPECT: [SC0100] */
int f(void) {
    __asm__ volatile("" ::: "memory");
    return 0;
}
