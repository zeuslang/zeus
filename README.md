# Zeus

Zeus is a single-binary ISO C11 compiler, multi-target linker, in-process JIT, bytecode VM, and opt-in Safe C 2.0 checker written in C11 with no external dependencies and no mutable global state in `libzeus`.

One binary and static library (`libzeus.a`, `libzeus_interp.a`, `libzeus_vm.a`) covers the C11 toolchain:

- **Native Codegen & SSA `-O2` Optimizer:** Arena-backed CFG-SSA IR (`mem2reg`, SROA, constfold, GVN/CSE, DCE, inlining, tail-merge, switch-to-LUT, LICM, loop rotation/unrolling, auto-vectorization, SLP, linear-scan register allocation with coalescing) emitting machine code directly without an external assembler.
- **5 Architectures & Built-In Linkers:**
  - **ARM64:** macOS Mach-O with ad-hoc `LC_CODE_SIGNATURE` and entitlements, Linux ELF64 (`musl` static and `glibc 2.17..2.41` dynamic with `>= 2.34` folding), Windows PE32+ (COFF, `.def` import synthesis, SEH).
  - **x86_64:** macOS Mach-O, Linux ELF64 (`musl` / `glibc`), Windows PE32+.
  - **RISC-V 64:** `riscv64-linux` ELF64 (`musl` / `glibc`).
  - **WebAssembly:** `wasm32` and `wasm64`, SIMD128, threads/atomics, WASI Preview 1 & Preview 2, and Component Model (`--wasi=component`, `--wit-bindgen`).
  - Built-in Mach-O, ELF64, PE32+, and WASM linkers, ThinLTO (`-flto`), GNU linker scripts, and `zeus --ar`.
- **Safe C 2.0 (`-fsafe-c`):** Based on [safe-c-project/safe-c](https://github.com/safe-c-project/safe-c), Apple `-fbounds-safety`, and Clang Thread Safety Analysis, extended with `_Owned_handle`, `_Interface`, `_Lock_rank`, C11 `<stdatomic.h>` ordering analysis, verified `_Pure`/`_Post`, `_In`/`_Out`/`_Inout`, `_Distinct`, `_No_padding`, `_No_recurse`, `_Must_init`, exhaustive `switch (enum)`, and cross-TU link-hash checks. Every annotation lives in `<safec.h>` and erases cleanly to ISO C11 under Clang, GCC, and MSVC.
- **In-Process Execution (`libzeus`):**
  - **W^X Native JIT (`-run`):** In-memory linking, host callbacks, `MAP_JIT` on Apple Silicon, `RW -> RX` on Linux and Windows, and concurrent contexts.
  - **iOS-Safe Bytecode VM (`-run-interp` / `libzeus_interp.a`):** No `MAP_JIT`, `PROT_EXEC`, or `dlsym`; virtual-header sandbox, gas/stack/heap limits, and `.zbc` snapshots.
- **Included Tooling:** Interactive C REPL (`zeus --repl`), Language Server (`zeus --lsp`), Debug Adapter (`zeus --dap`), CLI debugger (`zeus --debug`), DWARF4 (`-g`), SSA UBSan (`-fsanitize=undefined`), JSON diagnostics (`--diag-format=json`), and `--timings`.
- **WebAssembly Build (`make wasm`):** Compiles `libzeus` and the CLI to `build/wasm/zeus.{js,wasm}` via Emscripten, and compiles all 93 `libzeus` units with `zeus --target=wasm32 -O2`.

---

## Scope & Non-Goals

### Scope
- **ISO C11 (`__STDC_VERSION__=201112L`) with opt-in `-std=c23`:** Full C11 `_Atomic` (1/2/4/8/16-byte lock-free plus striped spinlock fallback for larger types) and `_Thread_local` support.
- **Minimal OS header compatibility:** Supports the GCC/Clang extension subset (`__attribute__`, `__extension__`, `__restrict`, `__inline`, macOS `__asm`, `__builtin_va_list`, target NEON/SSE/AVX2 intrinsics) required to compile system SDK headers and real C codebases (SQLite 3, Lua 5.4, zlib, zstd, libpng, QuickJS, mbedTLS, libuv, Git).
- **WebAssembly self-hosting:** All 93 `libzeus` C11 modules compile via `zeus --target=wasm32 -O2` and run under `wasmtime` for in-memory compilation, Safe C checking, and bytecode execution. Compiling the full CLI driver (`src/main.c`, LSP, DAP, TUI REPL) to standalone WASI Preview 1 without Emscripten still requires WASI filesystem, `<dirent.h>`, and terminal/process shims in `include/zeus_wasi/` (`make wasm` via `emcc` builds all 104 library and CLI units).

### Non-Goals
- **C++ and Objective-C:** Out of scope.
- **Optional C11 extensions:** Explicitly predefines `__STDC_NO_VLA__=1`, `__STDC_NO_COMPLEX__=1`, and `__STDC_NO_THREADS__=1`.
- **Legacy pre-ANSI C:** K&R function definitions and trigraphs are intentionally omitted.
- **Non-erasable Safe C syntax:** Safe C 2.0 will not add control-flow syntax (such as `defer`) that cannot be macro-erased to strict ISO C11.

---

## Benchmarks & Verification

| Check | Result | Command / Reference |
|---|---|---|
| **ARM64 `-O2` Runtime** | **0.86× Apple Clang 21 `-O2` geomean** across 18 C11 library benchmarks (WebP `1.17×–1.30×`, X25519 `1.09×`, WASM JIT `1.00×`, AES-128-GCM `0.94×`, PNG+NEON `0.92×`) | `make bench-runtime` |
| **Safe C `-O2` Code Size** | **1.00× Apple Clang `-O2`** (`780 B` / `195 insns` each) on the Safe C benchmark functions | `make test-safec` |
| **Cross-OS Live Matrix** | **32 / 32 pass** across `arm64-linux-musl`, `arm64-linux-gnu.2.28`, `arm64-linux-gnu.2.36`, and `arm64-windows` executed on Debian 13 and Windows 11 | `tests/unit/test_sysroot.c` |
| **Safe C Suite** | 37 pass suites (including 77-macro strict-C11 `<safec.h>` erasure), 213 negative soundness tests, 28 hole proofs, 28 trap tests, cross-TU link checks, and 0-error `include/zeus.h` | `make test-safec` |
| **Sanitizers & Bootstrap** | 0 ASan/UBSan/TSan issues; 3-stage byte-identical bootstrap (`stage1 == stage2`) | `make test-san`, `make bootstrap` |

---

## Quick Start

### 1. Install or Build Zeus

**Prebuilt Self-Hosted Binaries:** Download Stage 2 self-hosted, DDC-verified `.zip` archives (with `lib/zeus/sysroot/` bundled for instant `--sysroot=auto` cross-compilation) for macOS (ARM64/x86_64), Linux (x86_64/ARM64/RISC-V 64), Windows (x86_64/ARM64), and WebAssembly from [GitHub Releases](https://github.com/zeuslang/zeus/releases).
- **macOS (browser downloads):** Zeus embeds an ad-hoc `LC_CODE_SIGNATURE`, but Gatekeeper quarantines browser-downloaded archives — run `xattr -dr com.apple.quarantine ./zeus-*-darwin-*` after unzipping.
- **Windows (browser downloads):** Unblock the archive in PowerShell before or after extracting (`Unblock-File -Path .\zeus-*-windows-*.zip`) to avoid SmartScreen prompts for unsigned `.exe` files.

**Build from Source** (zero external dependencies):

```bash
# macOS (Xcode CLT) & Linux (gcc or clang + make + bash)
JOBS=8 make build-release    # Optimized build -> build/release/zeus + build/release/libzeus.a
JOBS=8 make build            # Debug build     -> build/debug/zeus + build/debug/libzeus.a
make check                   # Strict C11 warning check across debug, release, and ASan+UBSan
JOBS=8 bash scripts/release-bootstrap.sh  # Self-hosted Stage 2 + DDC release archive
```

```powershell
# Windows x86_64 & ARM64 (PowerShell + llvm-mingw at C:\llvm-mingw)
pwsh -File scripts/build_windows.ps1 -Target all -Mode release
pwsh -File scripts/release_bootstrap_windows.ps1   # Self-hosted Stage 2 + DDC release zip
```

See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for per-OS prerequisites (macOS, Debian/Ubuntu, Fedora, Arch, Windows `llvm-mingw`, RISC-V 64, and Emscripten/WASM) and detailed signing/checksum verification instructions.

### 2. Compile, Run, or Check with Safe C

```bash
# Compile and execute via in-process W^X JIT
./build/release/zeus -O2 -run hello.c

# Compile and execute inside the iOS-safe sandboxed bytecode VM
./build/release/zeus -O2 -run-interp hello.c

# Compile a native executable with SSA -O2 optimization
./build/release/zeus -O2 hello.c -o hello

# Opt-in Safe C 2.0 (runtime bounds or compile-time DBM proof)
./build/release/zeus -O2 -fsafe-c -fsafe-c-bounds=runtime app.c -o app
./build/release/zeus -O2 -fsafe-c -fsafe-c-bounds=proven app.c -o app
```

### 3. Zero-SDK Cross-Compilation (`--sysroot=auto`)

With `zeus_sysroot` discovered via sibling `../zeus_sysroot` or `ZEUS_SYSROOT`, cross-compile and link directly from any host using Zeus's built-in linkers:

```bash
# Static Linux ARM64 musl ELF64
./build/release/zeus --target=arm64-linux-musl --sysroot=auto -O2 app.c -o app_linux_arm64

# Dynamic Linux glibc (pin ABI version 2.17..2.41; >= 2.34 folds pthread/dl/rt into libc.so.6)
./build/release/zeus --target=arm64-linux-gnu.2.28 --sysroot=auto -O2 app.c -lm -o app_glibc228
./build/release/zeus --target=x86_64-linux-gnu.2.36 --sysroot=auto -O2 app.c -lpthread -o app_glibc236

# Windows ARM64 / x86_64 PE32+ executable (synthesizes import .lib from .def on demand)
./build/release/zeus --target=arm64-windows --sysroot=auto -O2 app.c -lws2_32 -o app_arm64.exe
./build/release/zeus --target=x86_64-windows --sysroot=auto -O2 app.c -o app_x64.exe

# macOS ARM64 / x86_64 Mach-O (built-in linker + ad-hoc LC_CODE_SIGNATURE + entitlements)
./build/release/zeus --target=arm64-darwin --sysroot=auto -O2 app.c -o app_macos

# RISC-V 64 static musl ELF64 & WebAssembly (wasm32 / wasm64)
./build/release/zeus --target=riscv64-linux-musl --sysroot=auto -O2 app.c -o app_rv64
./build/release/zeus --target=wasm32 -O2 -Iinclude/zeus_wasi include/zeus_wasi/wasi_libc.c app.c -o app.wasm
```

### 4. Build Zeus to WebAssembly

```bash
make wasm                    # Compiles libzeus + zeus CLI via emcc -> build/wasm/zeus.{js,wasm}
make test-wasm-selfhost      # Compiles libzeus (93 TUs) via zeus --target=wasm32
```

### 5. Run Verification Suites

```bash
make test                    # Full suite: unit (20 suites) + diag (174) + diff (50x4 opt) + ABI + SIMD + JIT
make test-safec              # Full Safe C 2.0 suite (pass, fail, holes, traps, link, JIT, ARM64 -O2 parity)
make test-san                # Full suite under ASan + UBSan (0 errors, 0 leaks)
make test-wasm               # WASM32/64 + WASI P1/P2 + Component Model tests
make bootstrap               # 3-stage self-hosting fixpoint verification (stage1 == stage2)
```

---

## Documentation

| Document | Contents |
|---|---|
| [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) | Hands-on guide: building, CLI usage, Safe C 2.0, zero-SDK cross-compilation, `make wasm`, REPL/LSP/DAP, and running tests |
| [docs/SAFE_C_EXTENSION.md](docs/SAFE_C_EXTENSION.md) | Safe C 2.0 specification, Clang-erasable annotation reference, CFG/DBM/ownership architecture, and safety comparison |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Compiler pipeline, arena memory model, SSA IR, optimization passes, register allocator, and multi-target backends |
| [docs/EMBEDDING.md](docs/EMBEDDING.md) | Embedding `libzeus.a` (W^X JIT) and `libzeus_interp.a` (iOS-safe sandboxed bytecode VM) in C11 / C++17 host applications |
| [docs/REPL.md](docs/REPL.md) | Interactive C REPL (`zeus --repl`) and embeddable `ZeusRepl` API |
| [docs/zeus.1](docs/zeus.1) | UNIX man page (installed by `make install`) |
