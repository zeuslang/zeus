/* EXPECT: [SC0211] */
struct ReqC23 {
    [[clang::require_explicit_initialization]] int id;
    int opt;
};

int bad(void) {
    struct ReqC23 r = { .opt = 1 };
    return r.opt;
}
