/* EXPECT: [SC0004] */
void my_close(int fd);

struct FdBox {
    int _Owned_by(my_close, -1) fd;
};

void bad(void) {
    struct FdBox b = { 3 };
    (void)b;
}
