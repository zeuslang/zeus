/* EXPECT: [SC0054] */
/* Post-incrementing a parameter referenced in _Post() must be rejected. */
#include <safec.h>

static int counted(int n) _Post(_Result <= n) {
    return n++;
}

int main(void) { return counted(5); }
