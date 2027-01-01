/* EXPECT: [SC0145] */
union U { int *p; long x; };
int f(union U *u) { return (int)u->x; }
