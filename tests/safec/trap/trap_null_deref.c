struct Box {
    int *_Nonnull ptr;
};

int main(void) {
    /* Zero-initialized struct with _Nonnull field: reading s.ptr traps at runtime (readIsNullChecked) */
    struct Box s;
    int *p = s.ptr;
    return *p;
}
