static int read_at(const int *__counted_by(n) p, int n, int idx) {
    return p[idx];
}
int main(void) {
    int a[3] = {7, 8, 9};
    volatile int idx = 3;
    return read_at(a, 3, idx);
}
