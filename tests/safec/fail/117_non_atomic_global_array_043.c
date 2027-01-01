/* ZEUS-043 negative test: non-atomic mutable global array MUST still fail [SC0024]. */
static int *g_non_atomic_ptrs[4];

int main(void) {
    return g_non_atomic_ptrs[0] == 0 ? 0 : 1;
}
