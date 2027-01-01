/* EXPECT: [SC0026] */
struct _Capability("mutex") Mu { int s; };
struct Mu G_MU;
int G_X _Guarded_by(G_MU) = 0;
int f(void) { return G_X; }
