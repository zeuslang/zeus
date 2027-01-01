# Getting Started with Zeus

This guide covers building Zeus from source, compiling and running C11 and Safe C 2.0 programs, cross-compiling to macOS, Linux, Windows, RISC-V, and WebAssembly without external SDKs, compiling Zeus to WebAssembly, and using its built-in developer tools.

---

## 1. Prerequisites & Building

Zeus has no external library dependencies. You only need a C11 host compiler (`clang`, `cc`, or `gcc`), `make`, and `bash`.

```bash
# Check host toolchain, linkers, and optional WASM runtimes
make doctor

# Build optimized release binary & static libraries (parallelized)
JOBS=8 make build-release

# Build debug binary (with assertions & debug symbols)
JOBS=8 make build

# Build AddressSanitizer + UndefinedBehaviorSanitizer build
JOBS=8 make build-san

# Verify strict ISO C11 compilation (0 warnings across debug, release, and san)
make check
```

Build outputs are placed under `build/<mode>/`:
- `build/release/zeus` — standalone CLI compiler, linker, archiver, JIT, bytecode VM, REPL, LSP, DAP, and debugger
- `build/release/libzeus.a` — full embeddable compiler + W^X JIT + interpreter library
- `build/release/libzeus_interp.a` — iOS-safe interpreter-only library (zero `MAP_JIT`/`PROT_EXEC`/`dlsym`)
- `build/release/libzeus_vm.a` — compact bytecode VM runtime archive (`< 250 KiB`)

Install system-wide (with `libzeus.pc` pkg-config manifest and `zeus.1` man page):

```bash
make install PREFIX=/usr/local
```

---

## 2. Compiling & Executing C11 Code

### Native AOT Compilation

```bash
# Fast -O0 single-pass compile, -O1 SSA default, or -O2 full optimizer
./build/release/zeus -O2 hello.c -o hello
./hello

# Parallel multi-TU build (-j auto uses host CPU count) + phase timing breakdown
./build/release/zeus -O2 -j auto --timings a.c b.c c.c -o app

# ThinLTO across multiple translation units & static archives
./build/release/zeus -O2 -flto -c a.c -o a.o
./build/release/zeus -O2 -flto -c b.c -o b.o
./build/release/zeus --ar rcs libab.a a.o b.o
./build/release/zeus -O2 -flto main.c libab.a -o app

# Debug info (DWARF4) & built-in SSA Undefined Behavior Sanitizer
./build/release/zeus -O0 -g -fsanitize=undefined app.c -o app_ubsan
```

### Instant Execution: W^X JIT vs. Sandboxed Bytecode VM

```bash
# Compile and execute main() immediately in-process via native W^X JIT
./build/release/zeus -O2 -run hello.c -- arg1 arg2

# Compile and execute in the iOS-safe bytecode VM (zero executable memory)
./build/release/zeus -O2 -run-interp hello.c -- arg1 arg2

# Compile once to a portable verified .zbc bytecode image and run later
./build/release/zeus -O2 --emit-zbc hello.c -o hello.zbc
./build/release/zeus -run hello.zbc
```

---

## 3. Opt-In Safe C 2.0 (`-fsafe-c`)

Zeus Safe C 2.0 adds compile-time memory safety, null safety, ownership checking, lock-rank verification, `<stdatomic.h>` ordering checks, and contracts while remaining standard ISO C11 and macro-erasable on Apple Clang and GCC.

```c
#include <stdio.h>
#include <stdlib.h>
#include <safec.h>

_Pure static int sum_slice(const int *__counted_by(n) arr, size_t n) __bounds_proven {
    int total = 0;
    for (size_t i = 0; i < n; i++) {
        total += arr[i]; /* Statically proven in bounds: 0 runtime bounds checks */
    }
    return total;
}

int main(void) {
    size_t n = 4;
    int *_Owned _Nullable __counted_by_or_null(n) buf = calloc(n, sizeof(int));
    if (!buf) { return 1; }
    buf[0] = 10; buf[1] = 20; buf[2] = 30; buf[3] = 40;
    printf("sum=%d\n", sum_slice(buf, n));
    free(_Take(buf));
    return 0;
}
```

Compile with Zeus Safe C:

```bash
./build/release/zeus -O2 -fsafe-c -fsafe-c-bounds=runtime demo.c -o demo
./build/release/zeus -O2 -fsafe-c -fsafe-c-bounds=proven  demo.c -o demo_proven
./build/release/zeus -O2 -fsafe-c -fsafe-c-overflow=warn  demo.c -o demo_ovf
```

Compile the same source with Apple Clang or GCC:

```bash
cc -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -Iinclude/zeus_builtin demo.c -o demo_clang
```

See [docs/SAFE_C_EXTENSION.md](SAFE_C_EXTENSION.md) for the complete Safe C 2.0 annotation and diagnostic reference.

---

## 4. Zero-SDK Cross-Compilation (`--target` & `--sysroot=auto`)

Zeus ships built-in Mach-O, ELF64, PE32+, and WASM linkers. Paired with `zeus-sysroot` (auto-discovered from `ZEUS_SYSROOT`, `../zeus-sysroot`, or `~/.cache/zeus/sysroot`), you can compile and link executables for any supported OS and CPU from a single host without foreign SDKs.

### Supported Target Triples

| Target Triple | Arch / ABI | Format & Linker | Runtime / C Library |
|---|---|---|---|
| `arm64-darwin` | ARM64 Darwin | Mach-O 64 + ad-hoc `LC_CODE_SIGNATURE` | Apple v4 `.tbd` stubs + Darwin headers (`--entitlements=<plist>` supported) |
| `x86_64-darwin` | x86_64 SysV | Mach-O 64 + ad-hoc `LC_CODE_SIGNATURE` | Apple v4 `.tbd` stubs + Darwin headers |
| `arm64-linux-musl` | ARM64 AAPCS64 | Static ELF64 (`ET_EXEC`) | On-demand cached `crt1.o`, modular `musl/src/*.c` → `libc.a`, `libzeus_rt.a` |
| `x86_64-linux-musl` | x86_64 SysV | Static ELF64 (`ET_EXEC`) | On-demand cached static musl + `libzeus_rt.a` |
| `riscv64-linux-musl` | RV64GC LP64D | Static ELF64 (`ET_EXEC`) | On-demand cached static musl + `libzeus_rt.a` |
| `arm64-linux-gnu.<M>.<m>` | ARM64 AAPCS64 | Dynamic ELF64 PIE (`ET_DYN`) | Version-capped `.abilist` stubs (`2.17..2.41`), auto `libc_nonshared.o`, `>= 2.34` lib folding |
| `x86_64-linux-gnu.<M>.<m>` | x86_64 SysV | Dynamic ELF64 PIE (`ET_DYN`) | Version-capped `.abilist` stubs (`2.17..2.41`), auto `libc_nonshared.o`, `>= 2.34` lib folding |
| `riscv64-linux-gnu.<M>.<m>` | RV64GC LP64D | Dynamic ELF64 PIE (`ET_DYN`) | Version-capped `.abilist` stubs, auto `libc_nonshared.o` |
| `arm64-windows` | ARM64 Win64 LLP64 | PE32+ `.exe` / `.dll` + SEH | On-demand `.def` → COFF import `.lib` synthesis + `libzeus_rt.a` |
| `x86_64-windows` | x86_64 Win64 LLP64 | PE32+ `.exe` / `.dll` + SEH | On-demand `.def` → COFF import `.lib` synthesis + `libzeus_rt.a` |
| `wasm32` / `wasm64` | WASM32 / WASM64 | `.wasm` module / WASI P2 Component | Bundled `include/zeus_wasi/` libc + `--wasi=p2` / `--wasi=component` |

### Content-Addressed Sysroot Cache

Runtime objects (`crt1.o`, `libc.a`, `libzeus_rt.a`, `libc_nonshared.o`, synthesized `.so` stubs, and `.lib` import archives) are compiled once on demand and stored atomically under:

```text
${ZEUS_CACHE_DIR:-~/.cache/zeus}/sysroot/o/<16-hex-sha256>/
```

The SHA-256 key hashes the Zeus compiler version, target triple, glibc version cap, root runtime sources, transitive `#include "..."` units (including `musl/src/*.c`), and target sysroot headers so cache entries invalidate automatically when any runtime file changes.

---

## 5. Compiling Zeus Itself to WebAssembly (`make wasm` & WASI Self-Hosting)

### Browser / Node.js Build via Emscripten (`make wasm`)

All 107 Zeus library and CLI translation units compile under `emcc` with `-std=c11 -Wall -Wextra -Werror -Wpedantic`:

```bash
# Produces build/wasm/libzeus.a, build/wasm/zeus.js (82 KiB), build/wasm/zeus.wasm (3.0 MiB)
# and runs the automated Node.js smoke test (wasm32 compile+exec, ELF/Mach-O/COFF/RV64 objs, -run-interp, Safe C)
JOBS=8 make wasm

# Emit an ES6 module instead of CommonJS/UMD
WASM_ES6=1 JOBS=8 make wasm
```

Using `build/wasm/zeus.js` from Node.js or a Web Worker:

```js
const createZeusModule = require('./build/wasm/zeus.js');

const zeus = await createZeusModule({ noInitialRun: true });
zeus.FS.writeFile('/hello.c', 'int answer(void) { return 42; }\n');
const rc = zeus.callMain(['--target=wasm32', '-O2', '/hello.c', '-o', '/hello.wasm']);
const wasmBytes = zeus.FS.readFile('/hello.wasm');
```

### Direct Self-Hosting via `zeus --target=wasm32` (`make test-wasm-selfhost`)

Zeus can also compile all 96 `libzeus` C11 modules directly to standalone WASI Preview 1 WebAssembly using `zeus --target=wasm32 -O2`:

```bash
make test-wasm-selfhost
```

This builds and executes two live WASI modules on `wasmtime`:
1. `build/wasm/selfhost/core_fe.wasm` (16 TUs: `src/core/*.c` + `src/frontend/*.c` with `--verify-ir`) — preprocesses & parses C11 code with embedded `<stdint.h>` inside WASM32.
2. `build/wasm/selfhost/libzeus_self.wasm` (all 96 `LIB_SRCS` TUs) — compiles & executes Safe C code (`sum_sq(10) == 385`) and rejects a Safe C `_Nullable` dereference with `[SC...]` inside self-hosted WebAssembly.

#### Remaining WASI P1 Self-Hosting Gaps for the Full CLI Driver

All host-OS guards inside `libzeus` are isolated cleanly in `src/core/os.c`. Compiling the remaining 6 host-tooling CLI files (`CLI_SRCS`) directly to standalone WASI Preview 1 (without Emscripten) currently depends on adding WASI shims in `include/zeus_wasi/` for:
- **WASI Preview 1 file I/O** (`path_open`, `fd_seek`, `fd_read`, `fd_write`, `path_unlink_file`) in `include/zeus_wasi/wasi_libc.c` (`fopen`/`fread`/`fwrite`/`fseek` are currently stubbed; `stdin`/`stdout`/`stderr` and in-memory `zeus_compile_string` work today).
- **CLI host headers** (`<pthread.h>` in `src/main.c` for `-j` parallel builds; `<sys/stat.h>` / `<sys/ioctl.h>` / `<termios.h>` in `src/repl/repl_{history,tui}.c`; `<dirent.h>` in `src/lsp/lsp_{index,server}.c`; `<arpa/inet.h>` / `<sys/wait.h>` / `ptrace` in `src/dap/dbg_target.c`).

---

## 6. Built-In Developer Tools & Observability

```bash
# Interactive C11 REPL (see docs/REPL.md)
./build/release/zeus --repl

# Interactive source-level CLI debugger (zero ptrace required in bytecode mode)
./build/release/zeus --debug app.c

# Language Server (LSP) and Debug Adapter (DAP) over stdio JSON-RPC
./build/release/zeus --lsp
./build/release/zeus --dap

# Inspect compiler stages & run the SSA IR verifier after every pass
./build/release/zeus --dump-tokens  app.c
./build/release/zeus --dump-ast     app.c
./build/release/zeus --dump-ir      app.c
./build/release/zeus --dump-ir-opt  -O2 app.c
./build/release/zeus --dump-asm     -O2 app.c
./build/release/zeus --verify-ir    -O2 app.c -o app
./build/release/zeus --diag-format=json -fsafe-c -fsyntax-only -fsafe-c-bounds=runtime app.c
```

---

## 7. Embedding `libzeus`

Build the self-contained C11 / C++17 SDK in `build/sdk/`:

```bash
make sdk
```

See [docs/EMBEDDING.md](EMBEDDING.md) for complete examples covering both W^X JIT embedding (`libzeus.a`) and iOS-safe sandboxed plugin scripting (`libzeus_interp.a`).

---

## 8. Verification Reference

```bash
make test                # Core suite: unit + diag + diff + ABI + SIMD + JIT
make test-safec          # Full Safe C 2.0 suite + ARM64 -O2 parity gates
make test-san            # Full suite under ASan + UBSan (zero UB, zero leaks)
make test-wasm           # WASM32/64 + WASI P1/P2 + Component Model tests
make wasm                # Emscripten build + Node.js cross-compile smoke suite
make test-wasm-selfhost  # Self-hosted libzeus compiled by zeus --target=wasm32
make test-security       # TSan (0 races), DoS caps, W^X soak & reproducibility
make bootstrap           # 3-stage self-hosting fixpoint (stage1 == stage2)
```
