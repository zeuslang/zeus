/* EXPECT: [SC0135] */
typedef struct _Capability("mutex") Mutex { int v; } Mutex;
static Mutex mu = {0};
int guarded_fn(void);
int guarded_fn(void) _Requires_lock(mu);
int ok(void) { return 0; }
