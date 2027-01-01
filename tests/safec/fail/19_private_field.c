/* EXPECT: [SC0170] */
struct _Private Secret { int key; };
int f(const struct Secret *s) { return s->key; }
