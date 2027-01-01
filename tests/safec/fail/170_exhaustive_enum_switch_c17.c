/* EXPECT: [SC0213] */
#include <safec.h>

typedef enum Mode {
    MODE_READ = 0,
    MODE_WRITE = 1,
    MODE_EXEC = 2
} Mode;

int handle_mode(Mode m) {
    switch (m) {
        case MODE_READ:  return 1;
        case MODE_WRITE: return 2;
    } /* BUG: missing MODE_EXEC without default: */
    return 0;
}

int main(void) {
    return handle_mode(MODE_READ);
}
