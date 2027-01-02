/* EXPECT: [SC0054] */
/* Mutating a _Post()-referenced parameter inside __unsafe invalidates entry-value proof at return. */
#include <safec.h>

static int hidden(int n) _Post(_Result < n) {
    __unsafe { n = 100; }
    return n - 1;
}

int main(void) { return hidden(5); }
