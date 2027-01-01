# Embedding `libzeus` — JIT & iOS-Safe Sandboxed Bytecode Interpreter SDK

`libzeus` is a zero-dependency, strict ISO C11 static library (`zeus.h` + `libzeus.a` / `libzeus_interp.a`) with **zero mutable global state**. It offers two execution modes sharing the exact same ISO C11 / Safe C frontend, SSA IR, and optimizer (`-O0` / `-O1` / `-O2`):

1. **In-Process W^X Native JIT** (`libzeus.a` — macOS, Linux, Windows on ARM64 & x86_64): sub-15 µs compile+link+run latency with native `-O2` throughput.
2. **iOS-Safe Sandboxed Bytecode Interpreter (`zeus_interp`)** (`libzeus_interp.a` or `libzeus.a` — iOS, tvOS, visionOS, Android, hardened desktop/server): lowers optimized SSA IR directly to a flat 3-address register bytecode with no `MAP_JIT`, `PROT_EXEC`, `mprotect`, `VirtualProtect`, or `dlsym` references, embedded freestanding C11 headers + `safec.h`, deterministic gas/stack/reg/depth/heap caps, and non-crashing Safe C trap handling.

---

## Building the SDK

```bash
make sdk                     # Default strict ISO C11 switch VM (0 warnings under -Wpedantic -Werror)
INTERP_THREADED=1 make sdk   # Optional direct-threaded VM (2.4x faster tight loops on Clang/GCC)
```

This builds `build/sdk/`:

```
build/sdk/
├── include/
│   ├── zeus.h                        # C11 & C++17 (extern "C") public header
│   └── zeus_builtin/                 # Bundled freestanding C11 headers (also embedded in libzeus!)
├── lib/
│   ├── libzeus.a                     # Full compiler + W^X JIT + interpreter (2.0 MiB archive, 1,428 KiB __TEXT)
│   └── libzeus_interp.a              # Interpreter-only slice, zero backends/JIT (1.2 MiB archive, 850 KiB __TEXT)
└── examples/
    ├── embed_jit.c                  # Hot-kernel JIT + host callbacks + Safe C diagnostics
    ├── embed_interp.c               # iOS-safe zero-JIT sandboxed Safe C scripting engine
    └── embed_sandbox_plugin.c       # Policy and /command plugin host using libzeus_interp.a
```

Link your C11 or C++17 host application against `libzeus_interp.a` (recommended for sandboxed scripting / iOS / hardened `.app` bundles) or full `libzeus.a`:

```bash
cc  -std=c11   -O2 -Ibuild/sdk/include app.c   build/sdk/lib/libzeus_interp.a -lm -o app
c++ -std=c++17 -O2 -Ibuild/sdk/include app.cpp build/sdk/lib/libzeus_interp.a -lm -o app
```

---

## Mode 1: In-Process W^X JIT (Desktop / Server, `libzeus.a`)

See [examples/embed_jit.c](../examples/embed_jit.c) for a complete runnable program:

```c
ZeusContext *ctx = zeus_new();
zeus_set_opt_level(ctx, ZEUS_OPT_O2);
zeus_add_symbol(ctx, "host_fn", (void *)host_fn_addr);

if (zeus_compile_string(ctx, "kernel.c", src, strlen(src)) == ZEUS_OK &&
    zeus_jit_finalize(ctx) == ZEUS_OK) {
    zeus_jit_run_constructors(ctx);
    void *sym = zeus_jit_get_symbol(ctx, "entry");
    /* Call sym via function pointer ... */
    zeus_jit_run_destructors(ctx);
}
zeus_free(ctx); /* Releases 100% of arena & W^X JIT pages */
```

- **W^X Hygiene:** Pages are never writable and executable simultaneously (`MAP_JIT` + `pthread_jit_write_protect_np` + `sys_icache_invalidate` on macOS ARM64; `RW -> RX` `mprotect` on Linux; `PAGE_READWRITE -> PAGE_EXECUTE_READ` + `FlushInstructionCache` on Windows).
- **Concurrency:** Each `ZeusContext` is completely isolated; independent contexts may compile and execute concurrently across threads with zero locks and zero data races.

---

## Mode 2: Sandboxed Bytecode Interpreter (`zeus_interp`, `libzeus_interp.a`)

See [examples/embed_sandbox_plugin.c](../examples/embed_sandbox_plugin.c) and [examples/embed_interp.c](../examples/embed_interp.c) for complete runnable hosts:

```c
ZeusContext *ctx = zeus_new();
zeus_set_opt_level(ctx, ZEUS_OPT_O2);
zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);

/* Lightweight per-plugin footprint (~230 KiB live RSS per context) */
zeus_interp_set_stack_limit(ctx, 64 * 1024);
zeus_interp_set_reg_limit(ctx, 4096);
zeus_interp_set_call_depth_limit(ctx, 64);
zeus_interp_set_step_limit(ctx, 50000);
zeus_interp_set_heap_limit(ctx, 64 * 1024);

/* Expose in-memory host API header & validated host callbacks (0 host FS access) */
zeus_add_virtual_header(ctx, "plugin_api.h", api_h, strlen(api_h));
zeus_interp_add_host_fn(ctx, "host_reply", my_host_reply, &host_state);

if (zeus_add_string(ctx, "plugin.c", src, strlen(src)) != ZEUS_OK ||
    zeus_interp_finalize(ctx) != ZEUS_OK) {
    char err_buf[1024];
    zeus_format_diags(ctx, err_buf, sizeof(err_buf));
    /* Report err_buf to UI / log without FILE* */
} else {
    zeus_interp_allow_host_region(ctx, &req, sizeof(req), false);
    ZeusInterpFn fn = zeus_interp_get_fn(ctx, "on_permission");
    zeus_interp_reset_steps(ctx);
    ZeusVal arg = zeus_val_ptr(&req), ret = zeus_val_void();
    ZeusStatus st = zeus_interp_call_fn(ctx, fn, &arg, 1, &ret);
    /* st == ZEUS_OK, ZEUS_ERR_LIMIT (gas/depth/stack), or ZEUS_ERR_TRAP (Safe C / null / sandbox) */
}
zeus_free(ctx);
```

### Preprocessor Sandbox, Virtual Headers & Relocatable Packaging
- **`ZEUS_SANDBOX_NO_FS_INCLUDES`** (included in **`ZEUS_SANDBOX_STRICT`**): `#include`, `#include_next`, `__has_include`, and `__has_include_next` **never** open, `stat`, or touch the host filesystem — blocking `#include "/etc/passwd"`, `#include "../..."`, `-I`/`-isystem`, and host probing via `__has_include`.
- **`zeus_add_virtual_header(ctx, name, src, len)` / `zeus_clear_virtual_headers(ctx)`**: register or hot-replace in-memory headers resolved first for both `<name>` and `"name"`. Virtual headers are checked as Safe C project headers so host APIs declared inside them work under `ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE`.
- **Embedded Freestanding Headers + `safec.h`:** `safec.h`, `stddef.h`, `stdint.h`, `stdbool.h`, `stdarg.h`, `limits.h`, `float.h`, `inttypes.h`, `stdalign.h`, `stdnoreturn.h`, and `iso646.h` are embedded as read-only `.rodata` inside `libzeus`, so `-fsafe-c` and `#include <stdint.h>` work inside relocatable `.app` / iOS bundles with zero files on disk.

### VM Resource Limits, Trap Recovery & Pointer Validation
- **Configurable Footprint:** `zeus_interp_set_stack_limit`, `zeus_interp_set_reg_limit`, `zeus_interp_set_call_depth_limit`, `zeus_interp_set_heap_limit`, and `zeus_interp_set_step_limit` let host apps run dozens of isolated plugin contexts in a few megabytes of RAM (10 live Safe C contexts = ~2.3 MiB total).
- **Per-Call Gas & Recovery:** Call `zeus_interp_reset_steps(ctx)` before each hook invocation. After any `ZEUS_ERR_LIMIT` or `ZEUS_ERR_TRAP`, stack/reg/frame pointers unwind cleanly so the `ZeusContext` remains reusable with zero leaked stack/reg/heap memory.
- **Host Callback Pointer Safety:**
  - `zeus_interp_allow_host_region(ctx, base, len, writable)` / `zeus_interp_clear_host_regions(ctx)`
  - `zeus_interp_ptr_valid(ctx, ptr, len, write)` — overflow-safe bounds check across guest stack, `.data`/`.rodata`/`.bss`/`.tls`, live tracked guest heap allocations, and registered host regions.
  - `zeus_interp_read_cstr(ctx, ptr, max_len, &str, &len)` — verifies `ptr` is in a readable region and NUL-terminated within region bounds and `max_len` (preventing forged-pointer or missing-NUL OOB reads in host callbacks).
- **One-Shot Expression Eval:** `zeus_interp_eval_i64(ctx, expr, &val)` evaluates a sandboxed C integer expression using `ctx`'s active sandbox, Safe C, virtual-header, and resource limits.
- **Zero Executable Memory:** `libzeus_interp.a` is audited during `make sdk` to contain **zero** references to `MAP_JIT`, `PROT_EXEC`, `mprotect`, `VirtualProtect`, `dlsym`, `dlopen`, `pthread_jit_write_protect_np`, or `sys_icache_invalidate`.

---

## Measured Scripting Performance (Apple Silicon ARM64, `bench/bench_interp_scripting.c`)

| Benchmark (`libzeus_interp.a`, `-O2`) | Strict ISO C11 (`switch`) | Opt-In `INTERP_THREADED=1` |
|---|---:|---:|
| Cold compile+finalize+run+free (plain C `-O0`, `STRICT`) | **4.69 µs** | **4.67 µs** |
| Cold compile+finalize+run+free (plain C `-O2`, `STRICT`) | **7.17 µs** | **7.03 µs** |
| Cold compile+finalize+run+free (Safe C `-O2`, `STRICT`) | **69.45 µs** | **69.39 µs** |
| Warm bare scalar call `add(a, b)` | **21.94 ns/call** | **22.52 ns/call** |
| Warm Safe C policy hook `on_permission(const Req *)` | **31.77 ns/call** | **24.83 ns/call** |
| 10M numeric loop (`-O2`) | 55.57 ms (**719.8 M ops/s**) | **22.90 ms (1,746.9 M ops/s)** |
| 10.2M byte-scanning loop (`-O2`) | 239.49 ms (644.2 M ops/s) | **145.91 ms (1,057.4 M ops/s)** |
| 10 live sandboxed Safe C plugin contexts RSS | **2,320 KiB** (~232 KiB/ctx) | **2,304 KiB** (~230 KiB/ctx) |

---

## Diagnostics & Error Recovery

`libzeus` never calls `exit()` or `abort()` on user input. Register a callback with `zeus_set_diag_cb(ctx, cb, userdata)`, format all diagnostics into a bounded string buffer via `zeus_format_diags(ctx, buf, cap)`, or inspect `zeus_error_count(ctx)` / `zeus_diag_get(ctx, i)` after any non-`ZEUS_OK` status.

## Embeddable Interactive REPL (`ZeusRepl`)

For interactive C11 / Safe C consoles, host notebooks, or in-app debugging shells, `include/zeus_repl.h` provides the headless, zero-global-state `ZeusRepl` session engine in both `libzeus.a` and iOS-safe `libzeus_interp.a` (~147 µs/turn interactive latency, persistent live variables, `ZeusType` pretty-printing, `<Tab>` completion, live syntax highlighting, and `:undo` snapshots). See [`docs/REPL.md`](REPL.md) for the full CLI and embedding guide.
