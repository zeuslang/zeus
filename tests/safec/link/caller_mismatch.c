int sc_lib_add(const int *_Nullable p, int k);

int main(void) {
    int x = 35;
    return sc_lib_add(&x, 7) == 42 ? 0 : 1;
}
