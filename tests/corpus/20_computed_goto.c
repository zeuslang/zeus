#include <stdio.h>

/* Threaded bytecode VM using static void *const dispatch[] (Lua/QuickJS/CPython idiom) */
static int run_vm(const unsigned char *code, int init_acc) {
    static void *const dispatch[] = { &&op_halt, &&op_add, &&op_mul, &&op_sub, &&op_xor };
    int acc = init_acc;
    int pc = 0;
    goto *dispatch[code[pc++]];

op_add:
    acc += (int)code[pc++];
    goto *dispatch[code[pc++]];
op_mul:
    acc *= (int)code[pc++];
    goto *dispatch[code[pc++]];
op_sub:
    acc -= (int)code[pc++];
    goto *dispatch[code[pc++]];
op_xor:
    acc ^= (int)code[pc++];
    goto *dispatch[code[pc++]];
op_halt:
    return acc;
}

/* Second function reusing identical label names + local dispatch table */
static int run_local_table(int x) {
    void *tab[4] = { &&op_add, &&op_mul, &&op_sub, &&op_halt };
    int res = 1;
    for (int i = 0; i < 4; i++) {
        goto *tab[(x + i) & 3];
    op_add:
        res += 7;
        continue;
    op_mul:
        res *= 3;
        continue;
    op_sub:
        res -= 2;
        continue;
    op_halt:
        res += 11;
    }
    return res;
}

static int direct_jump(int sel) {
    void *p = sel ? &&L_yes : &&L_no;
    goto *p;
L_yes:
    return 123;
L_no:
    return 456;
}

int main(void) {
    const unsigned char prog[] = {
        1, 10,  /* add 10 -> 15 */
        2, 4,   /* mul 4  -> 60 */
        3, 18,  /* sub 18 -> 42 */
        4, 7,   /* xor 7  -> 45 */
        1, 55,  /* add 55 -> 100 */
        0       /* halt */
    };
    int r1 = run_vm(prog, 5);
    int r2 = run_local_table(1);
    int r3 = direct_jump(1);
    int r4 = direct_jump(0);
    printf("vm=%d local=%d dir=%d,%d\n", r1, r2, r3, r4);
    return (r1 == 100 && r3 == 123 && r4 == 456) ? 0 : 1;
}
