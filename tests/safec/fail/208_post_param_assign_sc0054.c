/* EXPECT: [SC0054] */
/* Assigning to a parameter referenced in _Post() must be rejected (callers substitute entry value). */
#include <safec.h>

static int bump(int n) _Post(_Result <= n) {
    n = n + 1;
    return n;
}

int main(void) { return bump(5); }
