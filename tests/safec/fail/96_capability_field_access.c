/* EXPECT: [SC0027] */
typedef struct _Capability("mutex") Mu {
    int locked;
} Mu;
void bad(Mu *m) {
    m->locked = 1; /* _Capability struct fields may only be accessed inside __unsafe! */
}
