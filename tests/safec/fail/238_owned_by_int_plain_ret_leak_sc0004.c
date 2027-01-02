/* EXPECT: [SC0004] */
void my_close(int fd);
int _Owned_by(my_close, -1) open_fd(void);

int bad(void) {
    return open_fd();
}
