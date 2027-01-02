/* EXPECT: [SC0211] */
struct ReqGnu {
    int id __attribute__((require_explicit_initialization));
    int opt;
};

int bad(void) {
    struct ReqGnu r = { .opt = 1 };
    return r.opt;
}
