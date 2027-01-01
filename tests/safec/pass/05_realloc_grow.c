#include <stdio.h>
#include <stdlib.h>

int main(void) {
    int *_Owned _Nullable buf = malloc(4u * sizeof(int));
    if (!buf) { return 1; }
    buf[0] = 10;
    int *_Owned _Nullable grown = realloc(buf, 8u * sizeof(int));
    if (!grown) {
        /* Failure recovery: buf is revived and must be freed */
        free(_Take(buf));
        return 1;
    }
    int val = grown[0] + 32;
    free(_Take(grown));
    printf("%d\n", val);
    return val == 42 ? 0 : 1;
}
