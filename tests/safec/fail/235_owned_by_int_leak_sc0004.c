/* EXPECT: [SC0004] */
void my_close(int fd);

void bad(void) {
    int _Owned_by(my_close, -1) fd = 3;
    (void)fd;
}
