#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct Packet {
    size_t len;
    int elems[] __counted_by(len);
} Packet;

static Packet *_Owned _Nullable packet_new(size_t n) {
    Packet *_Owned _Nullable p = NULL;
    __unsafe {
        p = (Packet *)calloc(1u, sizeof(Packet) + n * sizeof(int));
        if (p) { p->len = n; }
    }
    return _Take(p);
}

int main(void) {
    Packet *_Owned _Nullable p = packet_new(6u);
    if (!p) { return 1; }
    for (size_t i = 0u; i < p->len; i++) {
        p->elems[i] = (int)(i * 10u);
    }
    int sum = 0;
    for (size_t i = 0u; i < p->len; i++) {
        sum += p->elems[i];
    }
    free(_Take(p));
    printf("%d\n", sum);
    return sum == 150 ? 0 : 1;
}
