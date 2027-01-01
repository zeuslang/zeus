/* EXPECT: [SC0104] */
struct BadRestrictField { int *restrict p; };
int f(struct BadRestrictField s) { return *s.p; }
