/* EXPECT: [SC0024] */
int g_counter = 0;
int f(void) { g_counter++; return g_counter; }
