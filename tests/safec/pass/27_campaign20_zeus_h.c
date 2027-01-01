/* Campaign 20 M2 Regression: include/zeus.h compiles with 0 Safe C errors
 * under `zeus -fsafe-c` AND remains 100% Apple Clang `-std=c11 -Wpedantic` clean! */
#include "../../../include/zeus.h"
#include <stdio.h>

static int exercise_zeus_vals(void *p, ZeusVal *out_ret) {
    ZeusVal v0 = zeus_val_void();
    ZeusVal v1 = zeus_val_i64(-42);
    ZeusVal v2 = zeus_val_u64(100u);
    ZeusVal v3 = zeus_val_f32(1.5f);
    ZeusVal v4 = zeus_val_f64(2.5);
    ZeusVal v5 = zeus_val_ptr(p);
    ZeusVal v6 = zeus_val_ptr(NULL);
    *out_ret = v5;
    return (int)v0.kind + (int)v1.i64 + (int)v2.u64 + (int)v3.f32 + (int)v4.f64 +
           (v5.ptr != NULL ? 10 : 0) + (v6.ptr == NULL ? 5 : 0);
}

int main(void) {
    int x = 7;
    ZeusVal out = zeus_val_void();
    int r = exercise_zeus_vals(&x, &out);
    printf("zeus_h_safec: %d %d %d\n", r, (int)out.kind, out.ptr != NULL ? 1 : 0);
    return 0;
}
