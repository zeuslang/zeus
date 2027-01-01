/* EXPECT: [SC0025] */
typedef struct _Capability("mutex") Mutex { int v; } Mutex;
static Mutex mu = {0};
static int g_x _Guarded_by(mu) = 0;
static int helper(void) _Requires_lock(mu) { return g_x; }
int bad(void) { return helper(); }
