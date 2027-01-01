#include <stdint.h>

extern int printf(const char *fmt, ...);

int g_init = 1234;
int g_bss;
static int g_arr[4] = {10, 20, 30, 40};
const char *g_msg = "global_hello";
int *g_elem2 = &g_arr[2];

struct Pair {
    int a;
    int b;
};

static struct Pair g_pair = { .b = 99, .a = 11 };

static int next_id(void) {
    static int counter = 100;
    counter += 5;
    return counter;
}

int main(void) {
    g_bss += 77;
    g_init += *g_elem2;
    int id1 = next_id();
    int id2 = next_id();
    printf("init=%d bss=%d msg=%s pair=%d,%d ids=%d,%d\n",
           g_init, g_bss, g_msg, g_pair.a, g_pair.b, id1, id2);
    return 0;
}
