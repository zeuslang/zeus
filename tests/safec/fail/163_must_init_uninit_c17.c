/* EXPECT: [SC0211] */
#include <safec.h>

typedef struct _Must_init {
    int port;
    int retries;
} NetCfg;

int main(void) {
    NetCfg cfg; /* BUG: _Must_init struct never initialized */
    return cfg.port;
}
