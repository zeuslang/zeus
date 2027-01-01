#include "core/diag.h"
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;

#define TEST_ASSERT(cond)                                                                     \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                                          \
    do {                                                                                      \
        fn();                                                                                 \
        g_tests_run++;                                                                        \
    } while (0)

static void print_diag_cb(const ZeusDiag *diag, void *userdata) {
    (void)userdata;
    zeus_diag_print(diag, stderr);
}

static void test_jit_c11_structs_bitfields_switch_goto_fnptr(void) {
    const char *src =
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdalign.h>\n"
        "\n"
        "#define MUL2(x) ((x) * 2)\n"
        "\n"
        "typedef struct Item {\n"
        "    int32_t id;\n"
        "    union {\n"
        "        struct { int32_t a; int32_t b; };\n"
        "        int64_t combined;\n"
        "    };\n"
        "    unsigned lo : 4;\n"
        "    int sgn : 4;\n"
        "} Item;\n"
        "\n"
        "_Static_assert(offsetof(Item, a) == 8, \"anon offset\");\n"
        "_Static_assert(offsetof(Item, b) == 12, \"anon offset b\");\n"
        "_Static_assert(alignof(Item) == 8, \"item align\");\n"
        "\n"
        "static int op_add(int x, int y) { return x + y; }\n"
        "static int op_mul(int x, int y) { return x * y; }\n"
        "\n"
        "int eval_c11(int mode) {\n"
        "    Item it = { .id = 10, .a = 3, .b = 4, .lo = 13, .sgn = -3 };\n"
        "    Item *p = &it;\n"
        "    int arr[5] = { [1] = 7, [3] = 9 };\n"
        "    int (*fp)(int, int) = (mode == 0) ? op_add : op_mul;\n"
        "    int gen = _Generic(p->id, int32_t: 100, default: -1);\n"
        "    int acc = fp(p->a, p->b) + (int)p->lo + p->sgn + arr[0] + arr[1] + arr[3] + gen;\n"
        "    switch (mode) {\n"
        "        case 0:\n"
        "            acc += MUL2(5); /* fallthrough */\n"
        "        case 1:\n"
        "            acc += 3;\n"
        "            break;\n"
        "        default:\n"
        "            goto bail;\n"
        "    }\n"
        "    return acc + (int)(Item){ .a = 2 }.a;\n"
        "bail:\n"
        "    return -42;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    TEST_ASSERT(ctx != NULL);
    zeus_set_diag_cb(ctx, print_diag_cb, NULL);
    TEST_ASSERT(zeus_compile_string(ctx, "c11_jit.c", src, strlen(src)) == ZEUS_OK);
    TEST_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);

    void *sym = zeus_jit_get_symbol(ctx, "eval_c11");
    TEST_ASSERT(sym != NULL);
    typedef int (*EvalFn)(int);
    EvalFn fn = NULL;
    uintptr_t addr = (uintptr_t)sym;
    memcpy(&fn, &addr, sizeof(fn));

    /* mode=0: fp=add(3,4)=7, lo=13, sgn=-3, arr=0+7+9=16, gen=100 => acc=133
     *         switch case 0: +10, fallthrough case 1: +3 => 146, +compound_lit.a(2) => 148 */
    TEST_ASSERT(fn(0) == 148);
    /* mode=1: fp=mul(3,4)=12, lo=13, sgn=-3, arr=16, gen=100 => acc=138
     *         switch case 1: +3 => 141, +2 => 143 */
    TEST_ASSERT(fn(1) == 143);
    /* mode=2: default -> goto bail -> -42 */
    TEST_ASSERT(fn(2) == -42);

    zeus_free(ctx);
}

int main(void) {
    RUN_TEST(test_jit_c11_structs_bitfields_switch_goto_fnptr);
    printf("test_jit_m2: %d/%d C11 JIT tests passed!\n", g_tests_run, g_tests_run);
    return 0;
}
