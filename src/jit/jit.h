#ifndef ZEUS_JIT_H
#define ZEUS_JIT_H

#include "core/diag.h"
#include "emit/obj.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void *(*ZeusHostSymLookupFn)(const char *name, void *userdata);

typedef struct ZeusJitSym {
    ZeusStr name;
    void *addr;
} ZeusJitSym;

typedef struct ZeusJitImage {
    uint8_t *code_mem;
    size_t code_map_size;

    uint8_t *data_mem;
    size_t data_map_size;

    ZeusJitSym *exports;
    size_t export_count;
    void *libm_handle;
    void *libgcc_handle;
    void *win_pdata;
    void *tls_state;
} ZeusJitImage;

void zeus_jit_init(ZeusJitImage *jit);
void zeus_jit_free(ZeusJitImage *jit);

bool zeus_jit_load(ZeusJitImage *jit, const ZeusObjImage *obj,
                  ZeusHostSymLookupFn host_lookup, void *lookup_userdata,
                  ZeusDiagList *diags);

void *zeus_jit_lookup(const ZeusJitImage *jit, const char *name);

#endif /* ZEUS_JIT_H */
