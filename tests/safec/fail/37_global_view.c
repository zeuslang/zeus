/* EXPECT: [SC0007] */
struct _View V { const int *p; };
const struct V GV = {0};
int main(void) { return 0; }
