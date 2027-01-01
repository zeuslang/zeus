/* EXPECT: [SC0211] */
#include <safec.h>

typedef struct {
    _Must_init int id;
    int opt;
} JobReq;

int main(void) {
    JobReq r = { .opt = 1 }; /* BUG: omits _Must_init field 'id' */
    return r.opt;
}
