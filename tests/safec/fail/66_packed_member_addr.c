/* EXPECT: [SC0110] */
struct __attribute__((packed)) Packed {
    char c;
    int x;
};
int bad(struct Packed *p) {
    int *px = &p->x;
    return *px;
}
