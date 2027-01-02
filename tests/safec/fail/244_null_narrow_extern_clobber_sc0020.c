/* EXPECT: [SC0020] */
struct Box { int *_Nullable p; };
extern void reset_global(void);
int bad(struct Box *b) {
    if (b->p != 0) {
        reset_global();
        return *b->p;
    }
    return 0;
}
