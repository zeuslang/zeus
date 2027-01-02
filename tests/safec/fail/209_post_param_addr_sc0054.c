/* EXPECT: [SC0054] */
/* Taking the address of a parameter referenced in _Post() must be rejected. */
#include <safec.h>

static void set_val(int *p) { *p = 100; }

static int through(int n) _Post(_Result <= n) {
    set_val(&n);
    return n;
}

int main(void) { return through(5); }
