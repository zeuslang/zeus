# Zeus Architecture & Milestone Roadmap

This document describes the internal architecture, data structures, IR design, optimization pipeline, JIT runtime, multi-target backend strategy, and implementation milestones (**M0–M9**) for **Zeus**.

---

## 1. High-Level Compilation Pipeline

Zeus uses an arena-backed pipeline shared by both **in-process JIT** (`libzeus` / `zeus -run`) and **AOT compilation** (`.o` / `.obj` / `.wasm` / executable):

```
Source Buffer(s)
   │
   ▼
┌──────────────────────────────────────────────────────────┐
│ Frontend (Target-parameterized via ZeusTarget, zero #if)  │
│  1. Lexer + C11 Preprocessor (Phases 1–4, hide sets)     │
│  2. Recursive-Descent Parser + Pratt Expressions -> AST  │
│  3. Semantic Analysis, Type Resolution & Constant Eval   │
└───────────────────────────┬──────────────────────────────┘
                            │ (Per-function lowering; FuncArena)
                            ▼
┌──────────────────────────────────────────────────────────┐
│ Compact Typed CFG-based SSA IR                           │
│  4. AST -> IR (locals as stack slots / allocas)          │
│  5. IR Verifier (debug/test invariant gate)              │
└───────────────────────────┬──────────────────────────────┘
                            │
              ┌─────────────┴─────────────┐
              │ -O0 (Instant JIT)         │ -O1 / -O2 (Optimizing)
              │   Minimal legalize        │   mem2reg -> ConstFold/Simplify
              │                           │   -> GVN/CSE -> DCE/CFG
              │                           │   -> Inline -> LICM -> InstCombine
              └─────────────┬─────────────┘
                            ▼
┌──────────────────────────────────────────────────────────┐
│ Target Backends (Common ISel + Linear-Scan RegAlloc)     │
│  • ARM64   : Darwin / Linux / Win64 ABI -> raw 32-bit    │
│  • x86_64  : SysV / Win64 ABI           -> raw x86 bytes │
│  • RISC-V  : RV64GC Linux LP64D ABI     -> raw 32-bit    │
│  • WASM    : wasm32 (ILP32) & wasm64 (memory64/table64)  │
│              WASI P1, WASI P2 & native P2 Components     │
│              (`--wasi=component`, `wit-bindgen`) -> .wasm│
└──────────────┬──────────────────────────┬────────────────┘
               │                          │
               ▼                          ▼
     ┌──────────────────┐       ┌──────────────────────────┐
     │ In-Memory JIT    │       │ Direct Object Emitters   │
     │  • W^X allocator │       │  • Mach-O 64 (.o)        │
     │  • Relocations   │       │  • ELF 64 (.o, +EM_RISCV)│
     │  • Veneers/Stubs │       │  • COFF/PE 64 (.obj)     │
     │  • Host symbols  │       │  • WASM32/64 (.wasm)     │
     │  • I-cache flush │       └──────────────────────────┘
     └──────────────────┘
```

### Design Trade-Offs: Compile Speed and Code Quality
- **Single-pass compilers (like TinyCC)** skip SSA and emit code directly from the parser. That compiles quickly, but prevents register allocation across control flow, dead-code elimination, common subexpression elimination, loop-invariant hoisting, and multi-target support (especially WASM).
- **Large optimizing compilers (like LLVM)** carry deep C++ abstractions, multiple IR layers, and heavier graph-coloring allocators.
- **Zeus's middle ground (inspired by QBE, Cranelift, and Go SSA):**
  - Flat, arena-allocated C11 structs with 32-bit indices (`uint32_t`).
  - Per-function `FuncArena` reset in O(1) after codegen to keep peak memory low and avoid per-node `free()` calls.
  - High-ROI, near-linear-time SSA passes (`mem2reg`, const-fold, GVN, DCE, inlining, LICM) plus linear-scan register allocation with lifetime holes and register coalescing.
  - Direct machine-code encoding into byte buffers without a textual assembly round-trip.

---

## 2. Memory Model & Core Data Structures (`src/core/`)

| Component | Design | Rationale |
|---|---|---|
| `ZeusArena` | Chained bump-pointer slabs (default 64 KiB, grows geometrically up to 4 MiB) with explicit `zeus_arena_reset()` | O(1) alloc, O(1) bulk free per function, zero heap fragmentation |
| `ZeusInterner` | Open-addressed FNV-1a/Wyhash table storing null-terminated immutable strings in `SessionArena` | O(1) identifier equality (`a == b`), compact storage |
| `ZeusDiag` | Structured diagnostic array/callback (`severity`, `code`, `file`, `line`, `col`, `message`, source slice) | Never prints directly or calls `exit()`; clean embedding in host languages |
| `ZeusTarget` | Value struct describing `arch`, `os`, `abi`, `obj_fmt`, `ptr_size`, `long_size`, `long_double_size`, `max_align`, `sym_prefix`, `has_red_zone`, `endian` | Complete cross-compilation from any host with zero `#ifdef` in frontend/IR |
| Checked math | `zeus_add_u64`, `zeus_mul_u64`, `zeus_align_up_u64` returning `bool` | Prevents UB and allocation/layout integer overflows on hostile inputs |

---

## 3. Embeddable Library API (`include/zeus.h`)

The CLI (`src/main.c`) is strictly a thin driver over `libzeus`. Example host usage:

```c
ZeusContext *ctx = zeus_new();
zeus_set_target(ctx, ZEUS_TARGET_HOST);      /* or e.g. ZEUS_TARGET_ARM64_LINUX */
zeus_set_opt_level(ctx, ZEUS_OPT_O1);        /* O0 (instant), O1 (fast JIT), O2 (max) */
zeus_set_diag_cb(ctx, my_diag_handler, userdata);
zeus_add_include_path(ctx, "/path/to/headers");
zeus_define_macro(ctx, "API_VERSION", "1");

/* Bind host C functions directly into JITted C code */
zeus_add_symbol(ctx, "host_log", (void *)(uintptr_t)my_host_log);

if (zeus_compile_string(ctx, "script.c", c_source, source_len) == ZEUS_OK) {
    if (zeus_jit_finalize(ctx) == ZEUS_OK) {
        typedef int (*EntryFn)(int);
        EntryFn entry = (EntryFn)(uintptr_t)zeus_jit_get_symbol(ctx, "entry");
        int result = entry(42);
    }
}
zeus_free(ctx);
```

And for AOT emission:
```c
zeus_emit_object_file(ctx, "out.o");        /* Mach-O / ELF / COFF / WASM per target */
```

---

## 4. C11 Frontend (`src/frontend/`)

1. **Translation Phases 1–4 (Lexer + Preprocessor):**
   - Line splicing (`\\\n`), comments → single space. Trigraphs and legacy K&R definitions are intentionally omitted.
   - Full C11 preprocessor: `#include` (`"..."`, `<...>`, computed `#include`), `#define` (object-like, function-like, variadic `...` / `__VA_ARGS__`), `#undef`, `#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`, `#line`, `#error`, `#pragma once`, `_Pragma(...)`, `#` stringification, `##` token pasting.
   - Exact **Prosser hide-set algorithm** for macro recursion prevention.
   - Predefined C11 conformance & target macros (`__STDC__=1`, `__STDC_VERSION__=201112L`, `__STDC_NO_VLA__=1`, `__STDC_NO_COMPLEX__=1`, `__STDC_NO_THREADS__=1`, `__STDC_NO_ATOMICS__=1`, `__aarch64__`/`__x86_64__`/`__wasm32__`, `__LP64__`/`_WIN64`, `__APPLE__`/`__linux__`/`_WIN32`, `__SIZEOF_*__`, etc.) driven by `ZeusTarget`.
   - Bundled freestanding headers in `include/zeus_builtin/` (`stddef.h`, `stdint.h`, `stdbool.h`, `stdarg.h`, `limits.h`, `float.h`, `stdalign.h`, `inttypes.h`).
   - Minimal, well-isolated system-header compatibility surface (`__attribute__`, `__extension__`, `__restrict`, `__inline`, macOS `__asm("_sym")`, `__builtin_va_list`) so real host libc headers parse cleanly.
2. **Parser & AST:**
   - Hand-written recursive descent for declarations/statements + Pratt precedence climbing for expressions.
   - Full C11 declarator grammar (pointers, arrays, function pointers, qualifiers, typedef-name disambiguation via lexical scope table).
   - Designated initializers (`.field`, `[idx]`), compound literals, `_Static_assert`, `_Alignof`, `_Alignas`, `_Generic`, anonymous structs/unions, bitfields, flexible array members, statement labels / `goto` / `switch`.
3. **Semantic Analysis & Type System:**
   - Canonicalized type objects in `SessionArena` with exact `size` and `align` computed according to `ZeusTarget`.
   - Full C11 integer promotions, usual arithmetic conversions, pointer arithmetic scaling, struct/union/bitfield layout, implicit cast insertion (so AST→IR lowering never guesses signedness or widths!).
   - Compile-time constant expression evaluator for `case` labels, array lengths, `enum` values, static initializers, and `_Static_assert`.

---

## 5. Compact Typed SSA IR (`src/ir/`)

### Design Principles
- **Flat arrays per function** (in `FuncArena`):
  - `ZeusIrBlock[]` — basic blocks (`first_inst`, `inst_count`, `preds`, `succs`, `idom`, `rpo_idx`).
  - `ZeusIrInst[]` — fixed-size compact instructions (~24–32 bytes each):
    - `op` (`uint8_t`), `type` (`ZeusIrType`: `VOID`, `I8`, `I16`, `I32`, `I64`, `F32`, `F64`, `PTR`), `flags`, `result_vreg`, `args[3]` (or side-array for `CALL`/`PHI`/`SWITCH`).
- **Instruction Set (Minimal, Orthogonal, Complete):**
  - **Constants:** `CONST_I`, `CONST_F`, `SYM_ADDR` (address of global/function/string literal).
  - **Memory & Stack:** `ALLOCA(size, align)` (in entry block), `LOAD(type, ptr)`, `STORE(type, ptr, val)`, `MEMCPY(dst, src, size)` (for struct copy/init).
  - **Integer Arithmetic & Bitwise:** `ADD`, `SUB`, `MUL`, `SDIV`, `UDIV`, `SREM`, `UREM`, `AND`, `OR`, `XOR`, `SHL`, `LSHR`, `ASHR`, `NEG`, `NOT`.
  - **Float Arithmetic:** `FADD`, `FSUB`, `FMUL`, `FDIV`, `FNEG`.
  - **Comparisons:** `ICMP(cond, a, b)` (`EQ, NE, SLT, SLE, SGT, SGE, ULT, ULE, UGT, UGE`), `FCMP(cond, a, b)` (ordered/unordered IEEE-754 predicates!).
  - **Conversions:** `SEXT`, `ZEXT`, `TRUNC`, `FEXT`, `FTRUNC`, `SITOFP`, `UITOFP`, `FPTOSI`, `FPTOUI`, `BITCAST`, `PTRTOINT`, `INTTOPTR`.
  - **SSA & Selection:** `PHI`, `SELECT(cond, t, f)` (lowers cleanly to ARM64 `CSEL`, x86_64 `CMOV`, WASM `select`).
  - **Calls & Varargs:** `CALL(callee, args..., abi_sig)`, `VA_START`, `VA_ARG`, `VA_COPY`.
  - **Terminators:** `JMP(bb)`, `BR(cond, bb_true, bb_false)`, `SWITCH(val, default_bb, cases...)`, `RET(val?)`, `UNREACHABLE`.
- **IR Verifier (`zeus_ir_verify`):**
  - Runs after IR build and after every optimization pass in debug/test builds.
  - Verifies: every block ends with a terminator, no terminators mid-block, `PHI` nodes only at block head with exact predecessor count, every used `vreg` is defined and dominates its use, exact type agreement on every operand.

---

## 6. Optimization Pipeline (`src/opt/`)

Each pass is designed to be **fast (O(N) or O(N log N))**, cleanly isolated, and independently toggleable for debugging and bisection:

| Pass | Level | Impact |
|---|---|---|
| `cfg_simplify` | O0+ | Prune unreachable blocks, thread trivial jumps, fold constant branches |
| `mem2reg` | O1+ | Promote non-address-taken `ALLOCA` slots to SSA registers + `PHI` nodes (Cooper-Harvey-Kennedy fast dominators) |
| `const_fold` + `inst_simplify` | O1+ | Constant folding, identity elimination (`x+0`, `x*1`, `x^x`), strength reduction (`* 2^k` → `<< k`, `/ const` → magic multiply), compare simplification |
| `gvn_cse` | O1+ | Scoped hash-based Global Value Numbering over dominator tree + copy propagation |
| `dce` | O1+ | Worklist-based Dead Code Elimination (unused pure instructions & dead stores to local non-escaping slots) |
| `inline` | O1+ | Cost-model inlining for small functions & `static inline` functions (capped to avoid code bloat) |
| `licm` | O1+ | Hoist loop-invariant pure expressions and loads out of natural loops |
| `tail_call` | O2 | Convert eligible tail calls into jumps (eliminates recursion stack growth) |
| `loop_opt` | O2 | Small constant loop unrolling & induction variable strength reduction |
| `peephole` / `isel_fold` | O1+ | Target-aware folding: ARM64 `MADD`/`MSUB`, shifted operands, `CBZ`/`CBNZ`/`TBNZ`, `CSEL`, pre/post-index addressing; x86_64 `LEA`/SIB folding |

---

## 7. Register Allocation & Multi-Target Backends (`src/backend/`)

### Register Allocator (`src/backend/regalloc.c`)
- **SSA-aware Linear Scan Register Allocation** (Wimmer & Franz style):
  - Compute block ordering (loop-aware RPO), exact live ranges with **lifetime holes**, and use positions.
  - Honor fixed-register constraints (ABI arg/return registers, x86_64 `rax`/`rdx` for `idiv`, `rcx` for variable shifts) cleanly via pre-colored intervals.
  - **Register hinting & copy coalescing** across `PHI` deconstruction and function call moves — eliminates most redundant `MOV` instructions.
  - Spill farthest-next-use interval on register pressure, allocating reusable stack spill slots.
  - **Fast path (`-O0`):** Single-pass local register allocator / trivial spill for minimal compile latency.

### Backend 1: ARM64 (`src/backend/arm64/`)
- Direct 32-bit little-endian instruction encoder (ALU, shift, multiply/divide, load/store with scaled/unscaled/pre/post offsets, `ADRP`+`ADD`/`LDR`, `B`/`BL`/`B.cond`/`CBZ`/`TBNZ`, `CSEL`, FP scalar `FADD`/`FMUL`/`FCVT*`/`FMOV`, `STP`/`LDP` prologue/epilogue).
- Unified instruction selection + 3 clean ABI profiles:
  - `ZEUS_ABI_ARM64_DARWIN`: `_` prefix, varargs on stack, packed sub-word stack args, `x18` reserved, 64-bit `long`, 64-bit `long double`.
  - `ZEUS_ABI_ARM64_LINUX`: no prefix, standard AAPCS64 reg varargs (`__va_list` 32-byte struct), 8-byte stack slots, 64-bit `long`.
  - `ZEUS_ABI_ARM64_WIN64`: no prefix, LLP64 (32-bit `long`), `x18` reserved, reg varargs (floats in GP regs), `__chkstk` stack probe for frames > 4 KiB.

### Backend 2: x86_64 (`src/backend/x86_64/`)
- Direct x86_64 machine-code encoder (REX, ModRM, SIB, VEX/SSE2 scalar floats, RIP-relative addressing, `LEA` folding, 32-bit/8-bit branch relaxation).
- Two ABI profiles: `ZEUS_ABI_X86_64_SYSV` (Linux/macOS) and `ZEUS_ABI_X86_64_WIN64` (Windows).

### Backend 3: RISC-V 64-Bit (`src/backend/riscv64/`)
- Target `riscv64-linux` (`ZEUS_TARGET_RISCV64_LINUX`, LP64D data model, `EM_RISCV`, `EF_RISCV_FLOAT_ABI_DOUBLE`).
- Direct 32-bit little-endian RV64IMAFD (G) machine-code encoder (`rv64_enc.{h,c}`): R/R4/I/S/B/U/J formats, RV64I ALU/loads/stores/branches, RV64M mul/div, RV64A `LR`/`SC`/`AMO*` atomics, RV64F/D single & double FP, 64-bit constant materialization, and branch/JAL relaxation.
- Complete LP64D hardware-FP calling convention (`rv64_codegen.{h,c}` + `zeus_regalloc_rv64` in `regalloc.c`): sign-extended 32-bit scalars, NaN-boxed floats, 1–2 FP structs (`fa0–fa1`), mixed `{int, FP}` structs (`a0` + `fa0`), `a7`+stack split, `>16B` hidden pointer, IEEE binary128 `long double`, `__int128`, variadic integer-register save area (`va_list = void *`), PC-relative switch jump tables, computed goto, DWARF4/`.eh_frame`, ELF64 local-exec & GD TLS, built-in RV64 `elf_link` (PIE + `.so` + PLT/GOT/dynamic TLS), and native RV64 W^X JIT with far-call veneers.

### Backend 4: WebAssembly (`src/backend/wasm/`)
- Targets `wasm32` (ILP32) and `wasm64` (`ZEUS_TARGET_WASM64`: LP64 `i64` pointers, `memory64` `0x04` limits, `table64` `0x04` limits + `i64` `call_indirect`, `i64` `$__stack_pointer`, 64-bit pointer data relocations, `memory.size`/`grow`/`copy`/`fill`, SIMD128, threads/atomics, and EH `try_table`/`throw` `setjmp`/`longjmp`).
- **CFG Structuring:** Lower SSA CFG into valid WASM structured control flow (`block`/`loop`/`if`/`br`/`br_table`) using a **Stackifier** pass (handles natural loops, forward branches, and arbitrary irreducible `goto` via a dispatch loop fallback).
- **WASI Preview 1, Preview 2 & Native Component Packaging (`-mwasi-p2` / `--wasi=component` / `zeus --wit-bindgen`):** Default `wasi_snapshot_preview1`, opt-in WASI Preview 2 (`wasi:cli/run@0.2.0#run`, `cabi_realloc`, WASI P2 stream/clock/env/exit imports), and direct WebAssembly Component Model binary emission (`wasm_component.c`, `00 61 73 6d 0d 00 01 00`) with a built-in `.wit` parser and C11/Safe C guest header generator (`wasm_wit.c`, `zeus --wit-bindgen`) emitting canonical ABI `canon lift`/`canon lower` adapters and `wasi:cli/command@0.2.0` or custom WIT world exports without `wasm-tools`.
- Direct `.wasm` binary section emitter (`type`, `import`, `function`, `table`, `memory`, `tag`, `global`, `export`, `element`, `code`, `data`, plus Component Model sections 1–11).

### Embeddable Bytecode VM, `.zbc` Verified Bytecode & Durable Coroutines (`src/interp/`, `sdk/`)
- **Three static archives (`make sdk`):**
  - `libzeus.a`: Full compiler, optimizer, multi-target backends, built-in linkers, W^X JIT, and bytecode VM.
  - `libzeus_interp.a`: Compiler + Safe C + bytecode VM with no JIT/exec-mem/shell/termios symbols (iOS / App Store safe).
  - `libzeus_vm.a` (**~240 KiB**, `-DZEUS_VM_ONLY`): Standalone VM-only runtime (`interp_vm.c`, `interp_ffi.c`, `interp_zbc.c`, `interp_snapshot.c`, `interp_vm_standalone.c`) without the compiler frontend, IR, optimizer, or backends; executes verified `.zbc` bytecode in `~2–6 µs` cold start.
- **Verified `.zbc` Bytecode (`interp_zbc.c`):** Versioned, little-endian, CRC32-checksummed binary format (`"ZEUB"`) with a strict load-time verifier (`zeus_zbc_verify`) checking section bounds, checked arithmetic, opcode validity, and register/PC/switch/import/global/rodata/data/tls ranges before execution (`zeus --emit-zbc`, `zeus -run foo.zbc`, `zeus_interp_save_bytecode` / `zeus_interp_load_bytecode`).
- **Durable Coroutine Checkpoint & Restore (`interp_snapshot.c`):** Portable `"ZSNP"` serialization (`zeus_interp_coro_snapshot` / `zeus_interp_coro_restore`) capturing a suspended `ZeusInterpCoro`, module globals/TLS, and tracked guest heap blocks with 128-bit module fingerprinting, portable pointer-graph relocation across processes and address spaces, atomic restore commit, and rejection of unmapped or raw host pointers.
- **Multi-Language SDK Bindings (`sdk/`):** C/C++17, Swift (`sdk/swift/`), Rust (`sdk/rust/`), and Python `ctypes` (`sdk/python/`) wrappers verified in `make sdk`.

---

## 8. JIT Runtime & Object Emitters (`src/jit/`, `src/emit/`)

### In-Process JIT (`src/jit/`)
1. Collect emitted code, read-only data (`.rodata`), writable data (`.data`), zero-initialized data (`.bss`), and relocation records per module.
2. Allocate separate RW data region and W^X code region:
   - macOS ARM64: `mmap(..., PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANON|MAP_JIT, -1, 0)` + `pthread_jit_write_protect_np(0)`.
   - Linux: `mmap(..., PROT_READ|PROT_WRITE, ...)` → patch → `mprotect(..., PROT_READ|PROT_EXEC)`.
   - Windows: `VirtualAlloc(PAGE_READWRITE)` → patch → `VirtualProtect(PAGE_EXECUTE_READ)`.
3. Resolve internal symbols, host-registered symbols (`zeus_add_symbol`), and optional `dlsym` fallback.
4. For ARM64 external calls beyond ±128 MiB, automatically allocate a 16-byte veneer stub in the JIT code page (`LDR X16, [PC, #8]; BR X16; .quad addr`) and patch `BL` to the veneer.
5. Flip code region to executable (`pthread_jit_write_protect_np(1)` / `mprotect` / `VirtualProtect`) and flush I-cache (`sys_icache_invalidate` / `__builtin___clear_cache` / `FlushInstructionCache`).

### Direct Object Emitters & Built-In Native Linkers (`src/emit/`, `src/link/`)
- **Mach-O 64 (`macho.c`, `macho_link.c`):** `LC_SEGMENT_64`, `__TEXT,__text`, `__TEXT,__const`, `__DATA,__data`, `__DATA,__bss`, `__LLVM,__zeus_ir` (ThinLTO), `LC_SYMTAB` (including `N_PEXT` for `-fvisibility=hidden`), `LC_DYLD_CHAINED_FIXUPS`, ad-hoc SHA-256 `LC_CODE_SIGNATURE`, BSD/GNU/thin (`!<thin>\n`) archives, `.tbd`/`.dylib` resolution, and `--gc-sections`.
- **ELF 64 (`elf.c`, `elf_link.c`):** `.text`, `.rodata`, `.data`, `.bss`, `.tdata`/`.tbss`, `.zeus.ir` (ThinLTO), `.symtab` (`STV_HIDDEN` for `-fvisibility=hidden`), `.rela.*`, PIE & shared `.so` emission across ARM64, x86_64, and RISC-V 64 (`EM_RISCV`), dynamic TLS, `DT_VERNEED`, IFUNC, GNU linker scripts, and thin archives.
- **COFF / PE32+ (`coff.c`, `pe_link.c`):** `.text`, `.rdata`, `.data`, `.bss`, `.zeusir` (ThinLTO), `.pdata`/`.xdata` SEH unwind, `.tls$`, `.CRT$XCU`, PE32+ EXE/DLL/`.lib` emission for ARM64 & x86_64 Windows, hidden symbol export filtering, and thin archives.
- **ThinLTO Cross-TU IR Linking (`src/ir/ir_bc.{h,c}`, `src/link/lto.{h,c}`):** Under `-flto`, objects embed a versioned, CRC32-checked, zero-trust-verified `"ZIR1"` binary SSA IR payload. At link time, `macho_link`, `elf_link`, and `pe_link` extract & verify embedded IR sections from `.o`/`.a` inputs, disambiguate TU-local statics, internalize non-exported definitions, run whole-program devirtualization, interprocedural constant propagation (IPCP), two-round `-O2` cross-TU inlining, and dead function/global elimination, then emit optimized native machine code directly into the output binary.
- **Drop-In `CC=zeus` Build-System Driver (`src/main.c`, `src/link/ar.{h,c}`):** Full Makefile/autotools compatibility including `-M`/`-MM`/`-MD`/`-MMD`/`-MF`/`-MT`/`-MQ`/`-MP`, recursive `@response` files (with cycle/size/arg caps), multi-token comma-separated `-Wl,...` pass-throughs, `-fvisibility=hidden|default`, per-warning `-Werror=<specific>`, `-ffunction-sections`/`-fdata-sections`, `-isystem`/`-iquote`/`-include`, and `zeus --ar --thin` / `rcsT` thin archive creation.

---

## 9. Phased Milestone Roadmap (M0–M9)

Every milestone produces a working, tested, sanitizer-clean deliverable before moving on.

| Milestone | Scope | Exit Gate / Proof |
|---|---|---|
| **M0 — Foundation & Build Harness** | `src/core/` (Arena, Interner, Vec, Diagnostics, Checked Math, `ZeusTarget`), `include/zeus.h`, `src/main.c` skeleton, `scripts/build.sh`, test runner | `make check`, `make test-unit`, `make test-san` pass with 0 warnings, 0 leaks |
| **M1 — Minimal End-to-End Vertical Slice (ARM64 macOS JIT)** | Lexer, minimal expression/statement parser, core SSA IR + **IR Verifier**, ARM64 encoder, `-O0` regalloc, macOS `MAP_JIT` runtime | JIT-compile and execute arithmetic, loops, recursion (Fibonacci), and host `printf` callback on macOS ARM64 |
| **M2 — Complete C11 Preprocessor & Frontend** | Full C11 CPP (hide sets, `#`, `##`, `#if`, `#include`, variadic macros, bundled `zeus_builtin/` headers), full C11 parser, types, structs/unions/bitfields, arrays, function pointers, designated initializers, `_Generic`, `_Static_assert`, const-eval | Parse & type-check real C11 programs + system headers; unit + negative-diagnostic + fuzz tests pass |
| **M3 — Complete ARM64 Darwin Codegen, ABI & Mach-O Emitter** | Full scalar/FP/struct/HFA/varargs Darwin AAPCS64 ABI, Mach-O `.o` emitter (linkable with system `ld`), complete `libzeus` JIT | `make test-diff` (100+ C11 corpus tests) & `make test-abi` (`clang` ↔ `zeus` interop) 100% pass under ASan/UBSan |
| **M4 — SSA Optimizer & Fast Linear-Scan RegAlloc (`-O1`/`-O2`)** | `mem2reg`, const-fold/strength-reduction, GVN/CSE, DCE, CFG simplify, inlining, LICM, SSA linear-scan with holes & coalescing, ARM64 addressing/CSEL/MADD folding | IR verifier passes after every pass; `make bench` tracks `-O2` runtime vs `clang -O2` and compile speed |
| **M5 — ARM64 Linux ELF & ARM64 Windows COFF** | ELF 64 emitter + Linux AAPCS64 ABI (reg varargs, 8-byte stack slots, `va_list`); COFF 64 emitter + Windows ARM64 ABI (LLP64, `__chkstk`, reg varargs); Linux/Windows JIT W^X paths | Verified ELF & COFF emission, plus live SSH E2E tests (`make test-linux`, `make test-win`) linking, executing, and running native JIT & ABI interop inside real ARM64 Linux & Windows VMs |
| **M6 — 3-Stage Self-Hosting Bootstrap** | Compile Zeus itself with Zeus on ARM64 macOS (and Linux); fix any C11 corner cases uncovered by compiling a real compiler | `make bootstrap`: `stage1` and `stage2` binaries are **byte-for-byte identical** and pass full `make test` |
| **M7 — x86_64 Backend (SysV + Win64)** | x86_64 instruction encoder, ISel, SysV & Win64 ABI lowering, Mach-O/ELF/COFF x86_64 relocations, x86_64 JIT support | Golden encoder tests, `lld` link tests, x86_64 differential execution tests (via Rosetta 2 / VM / CI) |
| **M8 — WebAssembly (`wasm32`) Backend** | Stackifier/Relooper CFG structuring, linear-memory shadow stack, `call_indirect` function tables, `.wasm` binary emitter | `make test-wasm`: C11 corpus compiled to `.wasm` runs in `wasmtime` & `node` matching `clang` output |
| **M9 — Hardening, Fuzzing & Release Polish** | Continuous hostile-input fuzzing, Csmith differential testing, compile-speed & code-quality profiling, `libzeus` ABI stability & docs | 0 fuzz crashes across millions of inputs, benchmark scorecard published, embeddable SDK |

---

## 10. Post-M9 Capabilities & Ongoing Work

Capabilities added after M0–M9 or remaining outside core ISO C11:

1. **Built-in Native Linkers (`src/link/`):** Implemented across Mach-O 64 (`macho_link.c`), ELF 64 (`elf_link.c` — static musl + dynamic glibc PIE/shared + GNU linker scripts), and PE32+/COFF (`pe_link.c` + `.def` import `.lib` synthesis), plus `--gc-sections` and ThinLTO (`-flto`).
2. **Auto-Vectorization (NEON / SSE2-AVX2 / WASM SIMD):** Loop and SLP vectorizers complement Zeus's scalar optimizer and idiom recognizers (`memcpy`/`memset`/CRC/dot-product) to narrow the remaining gap vs `clang -O2` on data-parallel numerical and media kernels.
3. **Register Allocation & Live-Range Splitting:** Live-range splitting around hot/cold boundaries and loop headers reduces callee-saved register pressure in large interpreter dispatch loops (`sqlite3VdbeExec`, `JS_CallInternal`, `luaV_execute`).
4. **Debug Information (DWARF 4 & Unwind):** Source line tables (`.debug_line`), subprogram and variable location lists (`.debug_info`, `.debug_abbrev`), and unwind frames (`.eh_frame` / `.pdata`) support `lldb`, `gdb`, and `zeus --debug`. Windows PDB/CodeView remains out of scope.
5. **Opt-In C23 (`-std=c23`):** Supports `typeof`, `typeof_unqual`, `auto`, `constexpr`, `nullptr`, `0b` literals, digit separators, `{}`, `[[...]]` attributes, `#embed`, and `<stdckdint.h>` while keeping `-std=c11` as the default. VLAs and `_Complex` remain intentionally excluded (`__STDC_NO_VLA__=1`, `__STDC_NO_COMPLEX__=1`).

