#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

static ZeusStatus host_yield_i64(ZeusContext *ctx, void *ud, const ZeusVal *args, size_t argc,
                                ZeusVal *out) {
    (void)ud;
    (void)out;
    ZeusVal v = (argc > 0u) ? args[0] : zeus_val_i64(0);
    return zeus_interp_yield(ctx, &v);
}

static ZeusStatus host_yield_ptr(ZeusContext *ctx, void *ud, const ZeusVal *args, size_t argc,
                                ZeusVal *out) {
    (void)ud;
    (void)out;
    ZeusVal v = (argc > 0u) ? zeus_val_ptr(args[0].ptr) : zeus_val_ptr(NULL);
    return zeus_interp_yield(ctx, &v);
}

static uint32_t snap_crc32(uint32_t seed, const uint8_t *data, size_t len) {
    uint32_t crc = ~seed;
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

static void resign_zsnap(uint8_t *buf, size_t len) {
    uint32_t crc = snap_crc32(0u, buf, 16u);
    crc = snap_crc32(crc, buf + 20u, len - 20u);
    buf[16] = (uint8_t)(crc & 0xffu);
    buf[17] = (uint8_t)((crc >> 8) & 0xffu);
    buf[18] = (uint8_t)((crc >> 16) & 0xffu);
    buf[19] = (uint8_t)((crc >> 24) & 0xffu);
}

static bool write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) { return false; }
    bool ok = (len == 0u || fwrite(buf, 1u, len, fp) == len);
    return fclose(fp) == 0 && ok;
}

static bool read_file(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) { fclose(fp); return false; }
    uint8_t *b = (uint8_t *)malloc((size_t)sz);
    if (b == NULL) { fclose(fp); return false; }
    bool ok = (fread(b, 1u, (size_t)sz, fp) == (size_t)sz);
    fclose(fp);
    if (!ok) { free(b); return false; }
    *out_buf = b;
    *out_len = (size_t)sz;
    return true;
}

/* Rich guest program exercising nested calls, stack pointers, globals, heap linked list,
 * interior pointers, function pointers in heap nodes, and setjmp across yield! */
static const char k_durable_src[] =
    "#include <stdint.h>\n"
    "#include <stddef.h>\n"
    "extern void *calloc(size_t n, size_t sz);\n"
    "extern void free(void *p);\n"
    "typedef uint64_t jmp_buf[4];\n"
    "extern int setjmp(jmp_buf env);\n"
    "extern void longjmp(jmp_buf env, int val);\n"
    "extern int64_t yield_i64(int64_t v);\n"
    "typedef int64_t (*TransformFn)(int64_t);\n"
    "static int64_t tr_mul3(int64_t x) { return x * 3; }\n"
    "static int64_t tr_add7(int64_t x) { return x + 7; }\n"
    "typedef struct Node {\n"
    "    int64_t val;\n"
    "    int64_t *val_ptr; /* interior pointer to own val */\n"
    "    TransformFn fn;   /* function pointer tag */\n"
    "    struct Node *next;\n"
    "} Node;\n"
    "static int64_t g_acc = 10;\n"
    "static int64_t *g_acc_ptr = &g_acc;\n"
    "static Node *g_head = 0;\n"
    "static int64_t nested_step(int depth, int64_t *stack_accum) {\n"
    "    int64_t local_v = depth * 100;\n"
    "    int64_t *lp = &local_v;\n"
    "    if (depth > 0) {\n"
    "        int64_t sub = nested_step(depth - 1, stack_accum);\n"
    "        return sub + *lp;\n"
    "    }\n"
    "    int64_t r = yield_i64(*stack_accum + *g_acc_ptr);\n"
    "    *stack_accum += r;\n"
    "    *g_acc_ptr += r;\n"
    "    return *lp + r;\n"
    "}\n"
    "int64_t workflow(int64_t seed) {\n"
    "    int64_t stack_acc = seed;\n"
    "    /* Build a 3-node heap linked list with interior & function pointers */\n"
    "    Node *n3 = (Node *)calloc(1, sizeof(Node));\n"
    "    Node *n2 = (Node *)calloc(1, sizeof(Node));\n"
    "    Node *n1 = (Node *)calloc(1, sizeof(Node));\n"
    "    n1->val = 2; n1->val_ptr = &n1->val; n1->fn = tr_mul3; n1->next = n2;\n"
    "    n2->val = 5; n2->val_ptr = &n2->val; n2->fn = tr_add7; n2->next = n3;\n"
    "    n3->val = 9; n3->val_ptr = &n3->val; n3->fn = tr_mul3; n3->next = 0;\n"
    "    g_head = n1;\n"
    "    /* Yield 1 inside deep nested call */\n"
    "    int64_t s1 = nested_step(3, &stack_acc);\n"
    "    /* Yield 2 with setjmp active across checkpoint/restore! */\n"
    "    jmp_buf env;\n"
    "    volatile int64_t jres = 0;\n"
    "    int jv = setjmp(env);\n"
    "    if (jv == 0) {\n"
    "        int64_t r2 = yield_i64(s1 + stack_acc);\n"
    "        jres = r2;\n"
    "        longjmp(env, 42);\n"
    "    }\n"
    "    /* Walk restored heap list via interior ptrs and fn ptrs */\n"
    "    int64_t hsum = 0;\n"
    "    for (Node *cur = g_head; cur != 0; ) {\n"
    "        hsum += cur->fn(*cur->val_ptr);\n"
    "        Node *nx = cur->next;\n"
    "        free(cur);\n"
    "        cur = nx;\n"
    "    }\n"
    "    g_head = 0;\n"
    "    /* jv=42, jres=r2, hsum=(2*3)+(5+7)+(9*3)=6+12+27=45 */\n"
    "    return s1 + stack_acc + g_acc + jres + jv + hsum;\n"
    "}\n";

static int test_full_durable_roundtrip(void) {
    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    CHECK(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_interp_add_host_fn(c1, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
    CHECK(zeus_add_string(c1, "durable.c", k_durable_src, sizeof(k_durable_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);

    uint8_t *bc = NULL;
    size_t bc_len = 0u;
    CHECK(zeus_interp_save_bytecode(c1, &bc, &bc_len) == ZEUS_OK);

    ZeusVal arg = zeus_val_i64(7);
    ZeusInterpCoro *co1 = zeus_interp_coro_new(c1, "workflow", &arg, 1u);
    CHECK(co1 != NULL);

    /* Reject snapshot while READY */
    uint8_t *bad_snap = NULL;
    size_t bad_len = 0u;
    CHECK(zeus_interp_coro_snapshot(c1, co1, &bad_snap, &bad_len) == ZEUS_ERR_INVALID_ARG);

    /* Run to Yield 1 (nested depth 3, stack_acc=7, g_acc=10 -> yields 17) */
    ZeusVal y1 = zeus_val_void();
    CHECK(zeus_interp_coro_resume(co1, NULL, &y1) == ZEUS_ERR_YIELDED);
    CHECK(y1.i64 == 17);
    CHECK(zeus_interp_coro_state(co1) == ZEUS_CORO_SUSPENDED);

    /* Checkpoint 1 -> destroy old ZeusContext completely! */
    uint8_t *snap1 = NULL;
    size_t snap1_len = 0u;
    CHECK(zeus_interp_coro_snapshot(c1, co1, &snap1, &snap1_len) == ZEUS_OK);
    CHECK(snap1 != NULL && snap1_len > 144u);
    zeus_interp_coro_free(co1);
    zeus_free(c1);

    /* Restore in brand-new ZeusContext from .zbc + snap1 */
    ZeusContext *c2 = zeus_new();
    CHECK(c2 != NULL);
    CHECK(zeus_interp_add_host_fn(c2, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
    CHECK(zeus_interp_load_bytecode(c2, bc, bc_len) == ZEUS_OK);

    ZeusInterpCoro *co2 = NULL;
    CHECK(zeus_interp_coro_restore(c2, snap1, snap1_len, &co2) == ZEUS_OK);
    CHECK(co2 != NULL && zeus_interp_coro_state(co2) == ZEUS_CORO_SUSPENDED);
    zeus_free_buffer(snap1);

    /* Resume with 5 -> s1 = 0+5+100+200+300 = 605, stack_acc = 12, g_acc = 15 -> Yield 2 = 617 */
    ZeusVal r1 = zeus_val_i64(5);
    ZeusVal y2 = zeus_val_void();
    CHECK(zeus_interp_coro_resume(co2, &r1, &y2) == ZEUS_ERR_YIELDED);
    CHECK(y2.i64 == 617);

    /* Checkpoint 2 (with active setjmp!) -> destroy c2 completely! */
    uint8_t *snap2 = NULL;
    size_t snap2_len = 0u;
    CHECK(zeus_interp_coro_snapshot(c2, co2, &snap2, &snap2_len) == ZEUS_OK);
    zeus_interp_coro_free(co2);
    zeus_free(c2);

    /* Restore in third fresh ZeusContext and finish (exercises restored longjmp + heap walk!) */
    ZeusContext *c3 = zeus_new();
    CHECK(c3 != NULL);
    CHECK(zeus_interp_add_host_fn(c3, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
    CHECK(zeus_interp_load_bytecode(c3, bc, bc_len) == ZEUS_OK);

    ZeusInterpCoro *co3 = NULL;
    CHECK(zeus_interp_coro_restore(c3, snap2, snap2_len, &co3) == ZEUS_OK);
    zeus_free_buffer(snap2);

    ZeusVal r2 = zeus_val_i64(13);
    ZeusVal fin = zeus_val_void();
    CHECK(zeus_interp_coro_resume(co3, &r2, &fin) == ZEUS_OK);
    CHECK(zeus_interp_coro_state(co3) == ZEUS_CORO_DONE);
    /* s1=605, stack_acc=12, g_acc=15, jres=13, jv=42, hsum=45 => 732 */
    CHECK(fin.i64 == 732);
    CHECK(zeus_interp_get_heap_used(c3) == 0u);

    /* Reject snapshot while DONE */
    CHECK(zeus_interp_coro_snapshot(c3, co3, &bad_snap, &bad_len) == ZEUS_ERR_INVALID_ARG);

    zeus_interp_coro_free(co3);
    zeus_free(c3);
    zeus_free_buffer(bc);
    return 0;
}

static int test_safec_trap_and_step_limit_after_restore(void) {
    static const char k_src[] =
        "#include <stdint.h>\n"
        "extern int64_t yield_i64(int64_t v);\n"
        "int64_t step_and_trap(int64_t n) {\n"
        "    int arr[4] = {1, 2, 3, 4};\n"
        "    int64_t s = 0;\n"
        "    for (int64_t i = 0; i < n; i++) s += i;\n"
        "    int64_t idx = yield_i64(s);\n"
        "    return arr[idx];\n"
        "}\n";

    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    zeus_set_safe_c(c1, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    CHECK(zeus_interp_add_host_fn(c1, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
    CHECK(zeus_add_string(c1, "sc_snap.c", k_src, sizeof(k_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);

    uint8_t *bc = NULL;
    size_t bc_len = 0u;
    CHECK(zeus_interp_save_bytecode(c1, &bc, &bc_len) == ZEUS_OK);

    /* Pause via step limit, snapshot, restore, check step limit preserved, then resume to yield & trap */
    ZeusVal a = zeus_val_i64(200);
    ZeusInterpCoro *co1 = zeus_interp_coro_new(c1, "step_and_trap", &a, 1u);
    CHECK(co1 != NULL);
    zeus_interp_coro_set_step_limit(co1, 150u);
    ZeusVal out = zeus_val_void();
    CHECK(zeus_interp_coro_resume(co1, NULL, &out) == ZEUS_ERR_LIMIT);
    CHECK(zeus_interp_coro_state(co1) == ZEUS_CORO_SUSPENDED);
    uint64_t steps_before = zeus_interp_coro_get_steps_executed(co1);
    CHECK(steps_before > 100u);

    uint8_t *snap = NULL;
    size_t snap_len = 0u;
    CHECK(zeus_interp_coro_snapshot(c1, co1, &snap, &snap_len) == ZEUS_OK);
    zeus_interp_coro_free(co1);
    zeus_free(c1);

    ZeusContext *c2 = zeus_new();
    CHECK(c2 != NULL);
    CHECK(zeus_interp_add_host_fn(c2, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
    CHECK(zeus_interp_load_bytecode(c2, bc, bc_len) == ZEUS_OK);
    ZeusInterpCoro *co2 = NULL;
    CHECK(zeus_interp_coro_restore(c2, snap, snap_len, &co2) == ZEUS_OK);
    zeus_free_buffer(snap);

    /* Step limit & steps_executed must be preserved across checkpoint/restore */
    CHECK(zeus_interp_coro_get_step_limit(co2) == 150u);
    CHECK(zeus_interp_coro_get_steps_executed(co2) == steps_before);
    /* Give more gas -> reaches yield */
    zeus_interp_coro_set_step_limit(co2, 100000u);
    CHECK(zeus_interp_coro_resume(co2, NULL, &out) == ZEUS_ERR_YIELDED);
    CHECK(out.i64 == 19900); /* sum 0..199 */

    /* Resume with OOB index 9 -> Safe C trap! */
    ZeusVal bad_idx = zeus_val_i64(9);
    CHECK(zeus_interp_coro_resume(co2, &bad_idx, &out) == ZEUS_ERR_TRAP);
    CHECK(zeus_interp_coro_state(co2) == ZEUS_CORO_FAULTED);

    zeus_interp_coro_free(co2);
    zeus_free(c2);
    zeus_free_buffer(bc);
    return 0;
}

static int test_hostile_and_host_ptr_rejection(void) {
    /* 1. Reject snapshotting a coroutine holding a raw host pointer */
    static const char k_ptr_src[] =
        "#include <stdint.h>\n"
        "extern int64_t yield_i64(int64_t v);\n"
        "extern void *yield_ptr(void *p);\n"
        "int64_t use_ptr(int *p) {\n"
        "    (void)yield_i64(1);\n"
        "    return *p;\n"
        "}\n"
        "int64_t yield_raw_host(void *p) {\n"
        "    (void)yield_ptr(p);\n"
        "    return 0;\n"
        "}\n";

    ZeusContext *c1 = zeus_new();
    CHECK(c1 != NULL);
    CHECK(zeus_interp_add_host_fn(c1, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
    CHECK(zeus_interp_add_host_fn(c1, "yield_ptr", host_yield_ptr, NULL) == ZEUS_OK);
    CHECK(zeus_add_string(c1, "hptr.c", k_ptr_src, sizeof(k_ptr_src) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c1) == ZEUS_OK);

    int host_var = 999;
    ZeusVal hp = zeus_val_ptr(&host_var);
    ZeusInterpCoro *co_h = zeus_interp_coro_new(c1, "use_ptr", &hp, 1u);
    CHECK(co_h != NULL);
    ZeusVal y = zeus_val_void();
    CHECK(zeus_interp_coro_resume(co_h, NULL, &y) == ZEUS_ERR_YIELDED);
    uint8_t *sn = NULL;
    size_t sn_len = 0u;
    CHECK(zeus_interp_coro_snapshot(c1, co_h, &sn, &sn_len) == ZEUS_ERR_INVALID_ARG);
    zeus_interp_coro_free(co_h);

    /* Also reject unmapped host pointer in yield_val */
    ZeusInterpCoro *co_yp = zeus_interp_coro_new(c1, "yield_raw_host", &hp, 1u);
    CHECK(co_yp != NULL);
    CHECK(zeus_interp_coro_resume(co_yp, NULL, &y) == ZEUS_ERR_YIELDED);
    CHECK(zeus_interp_coro_snapshot(c1, co_yp, &sn, &sn_len) == ZEUS_ERR_INVALID_ARG);
    zeus_interp_coro_free(co_yp);

    /* Produce a valid snapshot with NULL ptr, then test wrong-module + corrupted + forged-raw-ptr restores */
    ZeusVal np = zeus_val_ptr(NULL);
    ZeusInterpCoro *co_ok = zeus_interp_coro_new(c1, "use_ptr", &np, 1u);
    CHECK(co_ok != NULL);
    CHECK(zeus_interp_coro_resume(co_ok, NULL, &y) == ZEUS_ERR_YIELDED);
    CHECK(zeus_interp_coro_snapshot(c1, co_ok, &sn, &sn_len) == ZEUS_OK);
    zeus_interp_coro_free(co_ok);

    /* Wrong-module restore MUST fail cleanly */
    ZeusContext *c_wrong = zeus_new();
    CHECK(c_wrong != NULL);
    static const char k_other[] = "int other(void) { return 1; }\n";
    CHECK(zeus_add_string(c_wrong, "other.c", k_other, sizeof(k_other) - 1u) == ZEUS_OK);
    CHECK(zeus_interp_finalize(c_wrong) == ZEUS_OK);
    ZeusInterpCoro *out_c = NULL;
    CHECK(zeus_interp_coro_restore(c_wrong, sn, sn_len, &out_c) == ZEUS_ERR_INVALID_ARG);
    CHECK(out_c == NULL);
    zeus_free(c_wrong);

    /* Truncated / bad magic / bad CRC */
    CHECK(zeus_interp_coro_restore(c1, sn, 10u, &out_c) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_interp_coro_restore(c1, sn, sn_len - 1u, &out_c) == ZEUS_ERR_INVALID_ARG);

    uint8_t *mut = (uint8_t *)malloc(sn_len);
    CHECK(mut != NULL);
    memcpy(mut, sn, sn_len);
    mut[0] = 'X';
    CHECK(zeus_interp_coro_restore(c1, mut, sn_len, &out_c) == ZEUS_ERR_INVALID_ARG);

    memcpy(mut, sn, sn_len);
    mut[sn_len - 1u] ^= 0x55u;
    CHECK(zeus_interp_coro_restore(c1, mut, sn_len, &out_c) == ZEUS_ERR_INVALID_ARG);

    /* Forged raw non-zero host pointer in yield_val (ZEUS_VAL_PTR = 5, yield_raw = 0xdeadbeef) with valid CRC! */
    memcpy(mut, sn, sn_len);
    mut[11] = (uint8_t)ZEUS_VAL_PTR;
    mut[52] = 0xefu; mut[53] = 0xbeu; mut[54] = 0xadu; mut[55] = 0xdeu;
    resign_zsnap(mut, sn_len);
    CHECK(zeus_interp_coro_restore(c1, mut, sn_len, &out_c) == ZEUS_ERR_INVALID_ARG);

    /* Forged OOB frame_top in resigned header */
    memcpy(mut, sn, sn_len);
    mut[48] = 99u;
    resign_zsnap(mut, sn_len);
    CHECK(zeus_interp_coro_restore(c1, mut, sn_len, &out_c) == ZEUS_ERR_INVALID_ARG);

    free(mut);
    zeus_free_buffer(sn);
    zeus_free(c1);
    return 0;
}

int main(int argc, char **argv) {
    /* Cross-process durability mode: --parent-save <zbc> <zsnap> and --child-restore <zbc> <zsnap> */
    if (argc == 4 && strcmp(argv[1], "--parent-save") == 0) {
        ZeusContext *c1 = zeus_new();
        CHECK(c1 != NULL);
        CHECK(zeus_interp_add_host_fn(c1, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
        CHECK(zeus_add_string(c1, "durable.c", k_durable_src, sizeof(k_durable_src) - 1u) == ZEUS_OK);
        CHECK(zeus_interp_finalize(c1) == ZEUS_OK);
        CHECK(zeus_interp_save_bytecode_file(c1, argv[2]) == ZEUS_OK);
        ZeusVal arg = zeus_val_i64(7);
        ZeusInterpCoro *co = zeus_interp_coro_new(c1, "workflow", &arg, 1u);
        CHECK(co != NULL);
        ZeusVal y1 = zeus_val_void();
        CHECK(zeus_interp_coro_resume(co, NULL, &y1) == ZEUS_ERR_YIELDED && y1.i64 == 17);
        uint8_t *snap = NULL;
        size_t snap_len = 0u;
        CHECK(zeus_interp_coro_snapshot(c1, co, &snap, &snap_len) == ZEUS_OK);
        CHECK(write_file(argv[3], snap, snap_len));
        zeus_free_buffer(snap);
        zeus_interp_coro_free(co);
        zeus_free(c1);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "--child-restore") == 0) {
        ZeusContext *c2 = zeus_new();
        CHECK(c2 != NULL);
        CHECK(zeus_interp_add_host_fn(c2, "yield_i64", host_yield_i64, NULL) == ZEUS_OK);
        CHECK(zeus_interp_load_bytecode_file(c2, argv[2]) == ZEUS_OK);
        uint8_t *snap = NULL;
        size_t snap_len = 0u;
        CHECK(read_file(argv[3], &snap, &snap_len));
        ZeusInterpCoro *co = NULL;
        CHECK(zeus_interp_coro_restore(c2, snap, snap_len, &co) == ZEUS_OK);
        free(snap);
        ZeusVal r1 = zeus_val_i64(5), y2 = zeus_val_void();
        CHECK(zeus_interp_coro_resume(co, &r1, &y2) == ZEUS_ERR_YIELDED && y2.i64 == 617);
        ZeusVal r2 = zeus_val_i64(13), fin = zeus_val_void();
        CHECK(zeus_interp_coro_resume(co, &r2, &fin) == ZEUS_OK && fin.i64 == 732);
        zeus_interp_coro_free(co);
        zeus_free(c2);
        printf("test_interp_snapshot: cross-process restore OK (result=%lld)\n",
               (long long)fin.i64);
        return 0;
    }

    if (test_full_durable_roundtrip() != 0) { return 1; }
    if (test_safec_trap_and_step_limit_after_restore() != 0) { return 1; }
    if (test_hostile_and_host_ptr_rejection() != 0) { return 1; }
    printf("test_interp_snapshot: ALL PASSED!\n");
    return 0;
}
