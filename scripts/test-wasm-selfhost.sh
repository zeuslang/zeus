#!/usr/bin/env bash
set -euo pipefail

# Test self-hosting core ZEUS C11 modules (src/core/*.c, src/frontend/*.c) and
# full libzeus (all 93 LIB_SRCS) with `zeus --target=wasm32` + bundled WASI libc,
# then execute the emitted .wasm modules live in wasmtime.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ZEUS:-${ROOT}/build/${MODE}/zeus}"
WASMTIME_BIN="${WASMTIME_BIN:-$(command -v wasmtime || true)}"
WASI_INC="${ROOT}/include/zeus_wasi"
WASI_LIBC="${WASI_INC}/wasi_libc.c"
OUT_DIR="${ROOT}/build/wasm/selfhost"

if [[ ! -x "${ZEUS}" ]]; then
    MODE="${MODE}" JOBS="${JOBS:-8}" bash "${ROOT}/scripts/build.sh"
fi

# shellcheck source=scripts/sources.sh
source "${ROOT}/scripts/sources.sh"

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

# 1. Core + Frontend (16 C11 modules) with --verify-ir
cat > "${OUT_DIR}/drv_core_fe.c" << 'EOF'
#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/target.h"
#include "frontend/cpp.h"
#include "frontend/lexer.h"
#include "frontend/parser.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 16384u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    const ZeusTarget *tgt = zeus_target_get(ZEUS_TARGET_WASM32);
    ZeusCppOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.no_fs_includes = true;

    const char *src =
        "#include <stdint.h>\n"
        "#define MUL(a, b) ((a) * (b))\n"
        "typedef struct Pair { int32_t x; int32_t y; } Pair;\n"
        "int32_t compute(Pair p) { return MUL(p.x, p.y) + 7; }\n"
        "int32_t square(int32_t v) { return MUL(v, v); }\n";

    ZeusTokenList toks;
    if (!zeus_preprocess("in_wasm.c", src, strlen(src), tgt, &opts, &arena, &intern, &diags, &toks)) {
        printf("CPP FAIL errs=%zu\n", diags.error_count);
        return 1;
    }
    ZeusProgram prog;
    if (!zeus_parse(&toks, tgt, &arena, &intern, &diags, &prog) || diags.error_count != 0u) {
        printf("PARSE FAIL errs=%zu\n", diags.error_count);
        return 2;
    }
    size_t nfuncs = 0u;
    for (const ZeusFunc *f = prog.funcs; f != NULL; f = f->next) { nfuncs++; }
    printf("CORE_FE_WASM32_OK tokens=%zu funcs=%zu target=%s\n",
           toks.count, nfuncs, tgt->name);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
    return (nfuncs == 2u) ? 0 : 3;
}
EOF

"${ZEUS}" --target=wasm32 -O2 --verify-ir \
    -I"${WASI_INC}" -I"${ROOT}/include" -I"${ROOT}/src" \
    -DZEUS_BUILTIN_INCLUDE_DIR=\"/zeus_builtin\" \
    "${WASI_LIBC}" \
    "${ROOT}/src/core/arena.c" "${ROOT}/src/core/intern.c" "${ROOT}/src/core/buf.c" \
    "${ROOT}/src/core/os.c" "${ROOT}/src/core/diag.c" "${ROOT}/src/core/target.c" \
    "${ROOT}/src/frontend/lexer.c" "${ROOT}/src/frontend/cpp.c" \
    "${ROOT}/src/frontend/cpp_macro.c" "${ROOT}/src/frontend/cpp_eval.c" \
    "${ROOT}/src/frontend/const_eval.c" "${ROOT}/src/frontend/parser.c" \
    "${ROOT}/src/frontend/parser_safec.c" "${ROOT}/src/frontend/parser_type.c" \
    "${ROOT}/src/frontend/parser_expr.c" "${ROOT}/src/frontend/parser_stmt.c" \
    "${OUT_DIR}/drv_core_fe.c" \
    -o "${OUT_DIR}/core_fe.wasm"

# 2. Full libzeus (all LIB_SRCS) self-hosted via zeus --target=wasm32 -O2
cat > "${OUT_DIR}/drv_libzeus.c" << 'EOF'
#include "zeus.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    /* A. Compile + execute Safe C program in-memory via bytecode VM */
    ZeusContext *ctx = zeus_new();
    if (!ctx) return 1;
    zeus_set_target(ctx, ZEUS_TARGET_WASM32);
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);

    const char *ok_src =
        "#include <stdint.h>\n"
        "#include <safec.h>\n"
        "int sum_sq(int n) {\n"
        "    int s = 0;\n"
        "    for (int i = 1; i <= n; i++) s += i * i;\n"
        "    return s;\n"
        "}\n"
        "int main(void) { return sum_sq(10); }\n";
    if (zeus_compile_string(ctx, "ok.c", ok_src, strlen(ok_src)) != ZEUS_OK) {
        printf("SAFE_C_OK_COMPILE_FAIL errs=%zu\n", zeus_error_count(ctx));
        zeus_free(ctx);
        return 2;
    }
    if (zeus_interp_finalize(ctx) != ZEUS_OK) {
        printf("INTERP_FINALIZE_FAIL\n");
        zeus_free(ctx);
        return 3;
    }
    ZeusVal ret = zeus_val_void();
    if (zeus_interp_call(ctx, "main", NULL, 0u, &ret) != ZEUS_OK || ret.i64 != 385) {
        printf("INTERP_CALL_FAIL ret=%lld\n", (long long)ret.i64);
        zeus_free(ctx);
        return 4;
    }
    zeus_free(ctx);

    /* B. Verify Safe C nullable deref is rejected cleanly inside self-hosted libzeus.wasm */
    ZeusContext *bad = zeus_new();
    if (!bad) return 5;
    zeus_set_target(bad, ZEUS_TARGET_ARM64_LINUX);
    zeus_set_sandbox(bad, ZEUS_SANDBOX_STRICT);
    zeus_set_safe_c(bad, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    const char *bad_src = "#include <safec.h>\nint f(int *_Nullable p) { return *p; }\n";
    ZeusStatus st = zeus_compile_string(bad, "bad.c", bad_src, strlen(bad_src));
    char dbuf[512];
    zeus_format_diags(bad, dbuf, sizeof(dbuf));
    zeus_free(bad);
    if (st == ZEUS_OK || strstr(dbuf, "[SC") == NULL) {
        printf("SAFE_C_BAD_NOT_REJECTED st=%d diag=%s\n", (int)st, dbuf);
        return 6;
    }

    printf("LIBZEUS_SELF_WASM32_OK sum_sq(10)=%lld safec_reject=OK\n", (long long)ret.i64);
    return 0;
}
EOF

FULL_SRCS=()
for src in "${LIB_SRCS[@]}"; do
    FULL_SRCS+=("${ROOT}/${src}")
done

"${ZEUS}" --target=wasm32 -O2 \
    -I"${WASI_INC}" -I"${ROOT}/include" -I"${ROOT}/src" \
    -DZEUS_BUILTIN_INCLUDE_DIR=\"/zeus_builtin\" \
    "${WASI_LIBC}" \
    "${FULL_SRCS[@]}" \
    "${OUT_DIR}/drv_libzeus.c" \
    -o "${OUT_DIR}/libzeus_self.wasm"

CORE_SZ="$(wc -c < "${OUT_DIR}/core_fe.wasm" | tr -d ' ')"
FULL_SZ="$(wc -c < "${OUT_DIR}/libzeus_self.wasm" | tr -d ' ')"
echo "[test-wasm-selfhost] built core_fe.wasm (${CORE_SZ} B, 16 TUs --verify-ir) + libzeus_self.wasm (${FULL_SZ} B, ${#LIB_SRCS[@]} TUs)"

if [[ -n "${WASMTIME_BIN}" ]]; then
    OUT1="$("${WASMTIME_BIN}" "${OUT_DIR}/core_fe.wasm")"
    echo "[test-wasm-selfhost] wasmtime core_fe: ${OUT1}"
    [[ "${OUT1}" == *"CORE_FE_WASM32_OK"* ]]

    OUT2="$("${WASMTIME_BIN}" "${OUT_DIR}/libzeus_self.wasm")"
    echo "[test-wasm-selfhost] wasmtime libzeus: ${OUT2}"
    [[ "${OUT2}" == *"LIBZEUS_SELF_WASM32_OK"* ]]
else
    echo "[test-wasm-selfhost] WARN: wasmtime not in PATH; skipped live execution"
fi

echo "[test-wasm-selfhost] ALL PASSED."
