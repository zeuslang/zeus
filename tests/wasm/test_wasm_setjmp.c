#include <setjmp.h>
#include <stdio.h>

static jmp_buf g_outer;

static void deep_throw(jmp_buf *env, int code) {
    longjmp(*env, code);
}

static int recursive_try(int depth, int target_depth, int code) {
    jmp_buf env;
    volatile int saved = depth * 100;
    int r = setjmp(env);
    if (r != 0) {
        return saved + r;
    }
    if (depth == target_depth) {
        deep_throw(&env, code);
    }
    if (depth > 0) {
        return recursive_try(depth - 1, target_depth, code) + 1;
    }
    return -1;
}

static int multi_setjmp(int which) {
    jmp_buf e1, e2;
    volatile int acc = 0;
    int r1 = setjmp(e1);
    if (r1 != 0) {
        acc += r1 * 10;
        return acc;
    }
    int r2 = setjmp(e2);
    if (r2 != 0) {
        acc += r2 * 100;
        if (which == 3) { longjmp(e1, 7); }
        return acc;
    }
    if (which == 1) { longjmp(e1, 0); } /* ISO C11: longjmp(env, 0) returns 1 */
    if (which == 2) { longjmp(e2, 4); }
    if (which == 3) { longjmp(e2, 2); }
    return 999;
}

static int repeat_jmp(void) {
    jmp_buf env;
    volatile int n = 0;
    int r = setjmp(env);
    n += r + 1;
    if (n < 10) {
        longjmp(env, n);
    }
    return n;
}

int main(void) {
    int r0 = setjmp(g_outer);
    if (r0 == 0) {
        printf("rec=%d\n", recursive_try(5, 2, 42));
        printf("rec0=%d\n", recursive_try(4, 4, 9));
        printf("m1=%d m2=%d m3=%d\n", multi_setjmp(1), multi_setjmp(2), multi_setjmp(3));
        printf("rep=%d\n", repeat_jmp());
        void (*lj)(jmp_buf, int) = longjmp;
        lj(g_outer, 77);
    }
    printf("outer=%d\n", r0);
    return 0;
}
