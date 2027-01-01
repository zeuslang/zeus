#include <signal.h>
#include <stdio.h>

static void my_sig_handler(int sig) {
    int x = (int)(sig + 1);
    x++;
    x = (x > 0) ? (x - 1) : 0;
    (void)(x, x + 2);
    if (x > 10) {
        puts("unsafe in signal handler");
    } else {
        for (int i = 0; i < 1; i++) {
            while (x < 0) {
                x++;
            }
            do {
                x--;
            } while (x > 100);
        }
    }
    return;
}

int main(void) {
    (void)signal(SIGINT, my_sig_handler);
    return 0;
}
