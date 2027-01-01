/*
 * examples/embed_interp.c — iOS-Safe Zero-JIT Sandboxed Safe C Scripting Engine
 *
 * Executes user C11 / Safe C scripts inside zeus_interp with:
 *   - ZERO MAP_JIT / PROT_EXEC executable memory mappings (100% App Store safe)
 *   - Direct zero-marshalling access to host structs
 *   - Typed host C callbacks (zeus_interp_add_host_fn)
 *   - Deterministic step-limit gas enforcement (ZEUS_ERR_LIMIT)
 *   - Clean non-crashing Safe C runtime trap handling (ZEUS_ERR_TRAP)
 *
 * Build against the SDK:
 *   cc -std=c11 -O2 -Ibuild/sdk/include build/sdk/examples/embed_interp.c \
 *      build/sdk/lib/libzeus.a -lm -o embed_interp
 */
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct Player {
    int32_t hp;
    int32_t score;
} Player;

static ZeusStatus host_log_bonus(ZeusContext *ctx, void *userdata,
                                const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    (void)ctx;
    int32_t *total_bonus = (int32_t *)userdata;
    if (arg_count < 1u || total_bonus == NULL) { return ZEUS_ERR_INVALID_ARG; }
    int32_t b = (int32_t)args[0].i64 * 2;
    *total_bonus += b;
    *out_ret = zeus_val_i64(b);
    return ZEUS_OK;
}

int main(void) {
    const char *script =
        "#include <stdint.h>\n"
        "typedef struct Player { int32_t hp; int32_t score; } Player;\n"
        "extern int32_t host_log_bonus(int32_t raw);\n"
        "int32_t on_tick(Player *p, int32_t idx) {\n"
        "    int32_t table[4] = { 5, 10, 15, 25 };\n"
        "    int32_t bonus = host_log_bonus(table[idx]);\n"
        "    p->score += bonus;\n"
        "    p->hp -= 1;\n"
        "    return p->score;\n"
        "}\n"
        "int32_t runaway(void) {\n"
        "    volatile int32_t x = 0;\n"
        "    while (x >= 0) { x = (x + 1) & 0x7fffffff; }\n"
        "    return x;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 1; }

    int32_t total_bonus = 0;
    (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_FORBID_UNSAFE);
    zeus_interp_set_step_limit(ctx, 20000u);
    zeus_interp_set_heap_limit(ctx, 64u * 1024u);
    (void)zeus_interp_add_host_fn(ctx, "host_log_bonus", host_log_bonus, &total_bonus);

    if (zeus_add_string(ctx, "script.c", script, strlen(script)) != ZEUS_OK ||
        zeus_interp_finalize(ctx) != ZEUS_OK) {
        fprintf(stderr, "Interpreter finalize failed\n");
        zeus_free(ctx);
        return 1;
    }

    ZeusInterpFn on_tick_fn = zeus_interp_get_fn(ctx, "on_tick");
    ZeusInterpFn runaway_fn = zeus_interp_get_fn(ctx, "runaway");
    if (on_tick_fn == ZEUS_INTERP_FN_INVALID || runaway_fn == ZEUS_INTERP_FN_INVALID) {
        zeus_free(ctx);
        return 1;
    }

    /* 1. Normal execution: mutates explicitly allowed host Player and invokes host callback */
    Player p = {100, 0};
    if (zeus_interp_allow_host_region(ctx, &p, sizeof(p), true) != ZEUS_OK) {
        zeus_free(ctx);
        return 1;
    }
    ZeusVal args[2] = { zeus_val_ptr(&p), zeus_val_i64(3) };
    ZeusVal ret = zeus_val_void();
    if (zeus_interp_call_fn(ctx, on_tick_fn, args, 2u, &ret) != ZEUS_OK) {
        zeus_free(ctx);
        return 1;
    }
    printf("embed_interp: hp=%d score=%d bonus=%d steps=%llu\n",
           p.hp, p.score, total_bonus,
           (unsigned long long)zeus_interp_get_steps_executed(ctx));
    if (p.hp != 99 || p.score != 50 || total_bonus != 50) {
        zeus_free(ctx);
        return 1;
    }

    /* 2. Safe C out-of-bounds index triggers clean ZEUS_ERR_TRAP (host does NOT crash!) */
    ZeusVal bad_args[2] = { zeus_val_ptr(&p), zeus_val_i64(9) };
    ZeusStatus trap_st = zeus_interp_call_fn(ctx, on_tick_fn, bad_args, 2u, &ret);
    printf("embed_interp: Safe C OOB caught cleanly (status=%d)\n", (int)trap_st);
    if (trap_st != ZEUS_ERR_TRAP) {
        zeus_free(ctx);
        return 1;
    }

    /* 3. Infinite loop stopped cleanly by step limit (ZEUS_ERR_LIMIT, 0 leaked bytes) */
    ZeusStatus lim_st = zeus_interp_call_fn(ctx, runaway_fn, NULL, 0u, &ret);
    printf("embed_interp: infinite loop halted by step limit (status=%d)\n", (int)lim_st);
    zeus_free(ctx);
    return (lim_st == ZEUS_ERR_LIMIT) ? 0 : 1;
}
