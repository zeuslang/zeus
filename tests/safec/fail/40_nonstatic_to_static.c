/* EXPECT: [SC0012] */
static void take_s(const char *_Static s) { (void)s; }
void f(void) {
    char buf[4] = "hi";
    take_s(buf);
}
