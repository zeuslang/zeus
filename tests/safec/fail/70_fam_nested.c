/* EXPECT: [SC0126] */
typedef struct InnerFam {
    int len;
    int data[] __counted_by(len);
} InnerFam;
typedef struct Outer {
    int tag;
    InnerFam inner;
} Outer;
int bad(const Outer *o) { return o->tag; }
