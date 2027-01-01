/* Standalone .zbc runner linked ONLY against ultra-tiny libzeus_vm.a (< 250 KiB) */
#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_us(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: test_zbc_vm_runner [--bench] <file.zbc> [args...]\n");
        return 2;
    }
    if (strcmp(argv[1], "--bench") == 0 && argc >= 3) {
        FILE *fp = fopen(argv[2], "rb");
        if (fp == NULL) { return 2; }
        fseek(fp, 0, SEEK_END);
        long sz = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (buf == NULL || fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
            free(buf);
            fclose(fp);
            return 2;
        }
        fclose(fp);

        /* Warmup */
        for (int w = 0; w < 20; w++) {
            ZeusContext *ctx = zeus_new();
            zeus_interp_set_stack_limit(ctx, 64u * 1024u);
            zeus_interp_set_reg_limit(ctx, 4096u);
            zeus_interp_set_call_depth_limit(ctx, 64u);
            if (zeus_interp_load_bytecode(ctx, buf, (size_t)sz) != ZEUS_OK) { return 3; }
            ZeusVal r = zeus_val_void();
            if (zeus_interp_call(ctx, "main", NULL, 0u, &r) != ZEUS_OK) { return 4; }
            zeus_free(ctx);
        }
        const int N = 500;
        double t0 = now_us();
        for (int i = 0; i < N; i++) {
            ZeusContext *ctx = zeus_new();
            zeus_interp_set_stack_limit(ctx, 64u * 1024u);
            zeus_interp_set_reg_limit(ctx, 4096u);
            zeus_interp_set_call_depth_limit(ctx, 64u);
            if (zeus_interp_load_bytecode(ctx, buf, (size_t)sz) != ZEUS_OK) { return 3; }
            ZeusVal r = zeus_val_void();
            if (zeus_interp_call(ctx, "main", NULL, 0u, &r) != ZEUS_OK) { return 4; }
            zeus_free(ctx);
        }
        double avg = (now_us() - t0) / (double)N;
        printf("libzeus_vm.a cold load+verify+run latency = %.2f us\n", avg);
        free(buf);
        return (avg < 25.0) ? 0 : 1;
    }

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 1; }
    if (zeus_interp_load_bytecode_file(ctx, argv[1]) != ZEUS_OK) {
        zeus_free(ctx);
        return 1;
    }
    if (zeus_interp_run_constructors(ctx) != ZEUS_OK) {
        zeus_free(ctx);
        return 1;
    }
    ZeusVal margs[2];
    margs[0] = zeus_val_i64(argc - 1);
    margs[1] = zeus_val_ptr(argv + 1);
    ZeusVal ret = zeus_val_void();
    ZeusStatus st = zeus_interp_call(ctx, "main", margs, 2u, &ret);
    int rc = (st == ZEUS_OK) ? (int)ret.i64 : 1;
    if (st == ZEUS_OK) {
        (void)zeus_interp_run_destructors(ctx);
    }
    zeus_free(ctx);
    return rc;
}
