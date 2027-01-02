# Zeus Safe C 2.0 Extension (`-fsafe-c`)

> **Status:** Safe C S0–S8 core milestones and Zeus Safe C 2.0 extensions (`_Interface`, `_Owned_handle`, `_Take_handle`, `_Lock_rank`, verified `_Pure`, `_Post`, `_In`/`_Out`/`_Inout`, `_Nodiscard`, `_Deprecated`/`_Allow_deprecated`, `_No_padding`, `_No_recurse`, `_Must_init`, `_Distinct`/`ZB_DISTINCT`, C11 `<stdatomic.h>` memory-ordering analyzer `[SC0220]`–`[SC0225]`, exhaustive `switch (enum)` `[SC0213]`, `-fsafe-c-overflow=trap|warn|off`, external `-fsafe-c-contracts`, multi-span diagnostics, ARM64 `-O2` code-size parity with Clang, and 0-error `include/zeus.h` Safe C checking) are implemented, 100% strict ISO C11 macro-erasable, and verified by `make test-safec` and `make test-san`.

This document specifies **Zeus Safe C 2.0 (`zeus -fsafe-c`)**, an opt-in, strict ISO C11 macro-erasable memory-safe and concurrency-safe subset of ISO C11. It builds directly on **[safe-c-project/safe-c](https://github.com/safe-c-project/safe-c)** (`safe-c-v0.5.28`, commit `d63276db`), Apple `-fbounds-safety`, and Clang Thread Safety Analysis, and extends the upstream baseline with practical contracts, resource handles, interfaces, lock ranks, and `<stdatomic.h>` ordering checks across ARM64, x86_64, RISC-V 64, WebAssembly, W^X JIT, and Zeus's sandboxed bytecode VM.

> **Upstream attribution and scope:** [safe-c-project/safe-c](https://github.com/safe-c-project/safe-c) defines both **Safe C** (`safecc` / `-fsafe-c`, for ISO C) and **Safe C++** (`safec++` / `-fsafe-cxx`, for C++). Because Zeus is an ISO C11 compiler and JIT engine, Zeus implements the upstream Safe C specification (`-fsafe-c`, milestones S0–S8 below) plus the Zeus Safe C 2.0 extensions listed in Section 0, while excluding C++-specific features and non-erasable control-flow syntax extensions. Resource cleanup in Safe C 2.0 uses explicit cleanup or `goto cleanup` statically verified by `_Owned` / `_Owned_handle` + `_Take`.

---

## 0. Zeus Safe C 2.0 Additions Beyond Upstream Safe C

Every Safe C 2.0 annotation in [`include/zeus_builtin/safec.h`](../include/zeus_builtin/safec.h) is guarded behind `#if defined(__SAFE_C__)` and erases to standard ISO C11 with zero warnings under `cc -std=c11 -Wall -Wextra -Werror -Wpedantic -Iinclude/zeus_builtin` (verified exhaustively across all 76 macros in `tests/safec/pass/29_safec_h_strict_c11_erasure.c`).

### Zeus Extensions Beyond the Upstream Baseline (S0–S8)

| Extension | Spellings / Flags | Diagnostic Codes | Summary |
|---|---|---|---|
| **Safe interfaces** | `struct _Interface`, `_Make_interface(I, vt, ctx)` | `[SC0018]`, `[SC0020]`, `[SC0195]`, `[SC0196]` | Checked `{vtable, ctx}` fat interfaces: definite-init enforced, coupled `vtable`/`ctx` nullability narrowing, non-null dispatch checks, receiver pairing, no spurious `SIGTRAP` on null tests. |
| **Typed resource handles** | `_Owned_handle(dtor, sentinel)` / `_Owned_by(dtor, sentinel)` | `[SC0001]`, `[SC0004]`, `[SC0006]` | Single-owner tracking for non-pointer handles (file descriptors, OS handles) with custom destructor and invalid sentinel, paired with explicit cleanup / `goto cleanup` + `_Take` / `_Take_handle`. |
| **Deadlock-free lock hierarchy** | `_Acquired_before`, `_Acquired_after`, `_Excludes`, `_Lock_rank(n)`, `_Requires_lock`, `_Acquires_lock`, `_Releases_lock` | `[SC0025]`, `[SC0053]`, `[SC0181]` | Global lock-order DAG with cycle detection, transitive `static` lock-set inference, cross-TU `_Excludes` contracts, function-pointer restrictions, and `_Lock_rank(n)` ascending hierarchy. |
| **C11 `<stdatomic.h>` memory-ordering analyzer** | Zero new syntax (`src/safec/sc_atomics.c`) | `[SC0220]`–`[SC0225]` | Detects unpaired release/acquire (`[SC0220]`), ignored `atomic_compare_exchange_weak` result (`[SC0221]`), mixed `volatile`+`_Atomic` (`[SC0222]`), non-escaping stack `_Atomic` (`[SC0223]`), Dekker store-load missing `seq_cst` (`[SC0224]`), and mixed-size atomic ops (`[SC0225]`). |
| **Verified contracts & param flow** | `_Pure`, `_Post(cond)` with `_Result`, `_In`, `_Out`, `_Inout`, `_Inits`, `_Inits_on_zero`, `_Consumes_on_nonnull` | `[SC0054]`, `[SC0201]`, `[SC0205]`–`[SC0208]` | Tarjan-SCC-verified `_Pure`; DBM-checked postconditions (with parameter immutability and inline call subscripts) seeded into callers; write-before-read & write-before-exit `_Out` enforcement; cross-TU contract hashing. |
| **API & layout discipline** | `_Nodiscard`, `_Deprecated(msg)`/`_Allow_deprecated`, `_No_padding`, `_No_recurse`, `_Must_init` (`require_explicit_initialization`) | `[SC0203]`, `[SC0204]`, `[SC0209]`–`[SC0211]` | Prevents ignored error returns, accidental struct padding (wire/ABI structs), unbounded recursion (Tarjan SCC), and partially initialized required fields. |
| **Nominal strong typedefs & exhaustive enums** | `_Distinct` / `ZB_DISTINCT`, `switch (enum)` | `[SC0212]`, `[SC0213]` | Zero-ABI-overhead distinct scalar typedefs hashed cross-TU by nominal name; exhaustive `switch` checks on `enum` values. |
| **Checked integer overflow & DBM proofs** | `-fsafe-c-overflow=trap\|warn\|off`, `__builtin_{add,sub}_overflow` DBM proofs | `[SC0198]` | Configurable integer overflow checking; relational DBM proves guarded `a - b` / `a + b` and `span = hi - lo` slices with 0 bounds traps in `__bounds_proven` loops. |
| **External contract overlays & multi-span diagnostics** | `-fsafe-c-contracts=<file.h>`, `--diag-format=json`, `ErrorCaret` multi-span | All `[SCxxxx]` | Attach Safe C contracts to third-party C libraries without editing upstream headers; primary + secondary source spans with 80-column windowing. |
| **`include/zeus.h` Safe C closure** | `ZEUS_SAFEC_ENABLE` | 0 errors | `ZeusVal` separates scalar union from `void *_Nullable ptr`, so `zeus.h` compiles with 0 errors under both `zeus -fsafe-c` and strict Apple Clang. |

### Current Verification Snapshot (`make test-safec`)

- **Test corpus:** 30 positive differential suites (`tests/safec/pass/`, including exhaustive 76-macro `<safec.h>` strict-C11 erasure verification), 190 negative compile-time soundness tests (`tests/safec/fail/`), 28 adversarial `holes/`, 10+1 runtime trap suites (`tests/safec/trap/`), cross-TU link-hash checks across Mach-O/ELF64/PE32+/WASM32/JIT, and 3/3 `libzeus` Safe C JIT embedding suites.
- **ARM64 `-O2` code-size parity:** On the 5 Safe C parity benchmark functions (`destroy_nodes`, `keycode_to_hid`, `dispatch_mixed`, `parse_cmd`, `zero_and_encode`), `zeus -O2 -fsafe-c --verify-ir` emits 780 B (195 instructions) total — matching Apple Clang `-O2` (780 B / 195 instructions, 1.00× parity) with full Safe C checks enabled.
- **Cross-OS & WebAssembly verified:** Safe C programs execute across macOS ARM64/x86_64, Debian 13 ARM64 (`musl` and `glibc 2.28`/`2.36`), Windows 11 ARM64, RISC-V 64, WASM32/64, W^X JIT, bytecode VM, and self-hosted `libzeus.wasm`.

---

## 1. Background & Design Foundations ([safe-c-project/safe-c](https://github.com/safe-c-project/safe-c))

### 1.1 What Safe C Is
Safe C is a verifiably memory-safe, data-race-free subset of ISO C enforced at compile time via opt-in annotations (defined in `safec.h`) plus runtime bounds and UB traps where static proof is not requested or not possible.

Its core design properties compared to language rewrites (Rust) or fat-pointer runtimes (Fil-C):

| Property | Safe C (`-fsafe-c`) |
|---|---|
| **Language compatibility** | Plain ISO C11. Every annotation is a macro in `safec.h` that expands to nothing (or plain C11) on compilers without Safe C. |
| **ABI compatibility** | **100% standard C ABI.** Struct layouts, function parameters, return values, and globals remain ordinary 8-byte pointers. Safe C files link directly with plain C libraries and stock `libc`. |
| **Incremental adoption** | Per-file opt-in (`-fsafe-c`), per-block/function escape hatch (`__unsafe`), legacy header opt-out (`#pragma clang safe_c legacy`), external library contract overlays (`#pragma clang safe_c types`, like TypeScript `.d.ts` files). |
| **Spatial safety (bounds)** | Apple `-fbounds-safety` model: unannotated stored/param pointers are `__single` (1 element); buffers use `__counted_by(n)`, `__sized_by(n)`, `__ended_by(e)`, `__null_terminated`; unannotated *local* pointers are wide (`__bidi_indexable`: `{ptr, lo, hi}`) and optimized into registers. Supports both runtime checks (default) and compile-time proof (`__bounds_proven` / `-fsafe-c-bounds=proven` + `_Pre(cond)`). |
| **Temporal safety (ownership & borrows)** | Rust-like single ownership (`_Owned`, `_Owned_by(f)`, `_Take`), borrow invalidation when an owner mutates/frees/reallocates, leak detection (including struct fields & `_Empties`), view structs (`struct _View`), owner-out params (`T *_Owned _Nullable *p`), and typed arena pools (`_In_pool`, `_In_pool_of(p)`, `_Resets_pool`). |
| **Null safety** | Pointers are `_Nonnull` by default; `_Nullable` pointers must be flow-sensitively narrowed (`if (p)`) before dereference/arithmetic/passing to `_Nonnull`. |
| **Type & union safety** | Bans pointer-forging casts, `void *` overwrites of pointer-holding structs, untagged unions with pointers, and unvalidated `printf`/`scanf` formats. Adds Rust-style checked tagged unions (`_Tagged_union(f)` + `_When(V...)` + exhaustive `switch`). |
| **Thread safety** | Bans unguarded mutable globals (must be `_Thread_local`, `_Atomic`, `_Guarded_by(lock)`, `const`, or `__unsafe`); enforces lockset discipline (`_Capability`, `_Guarded_by`, `_Requires_lock`, `_Acquires_lock`, `_Releases_lock`) and `_Send` ownership transfer to threads. |
| **Cross-TU soundness** | Emits hidden contract-hash link symbols (`__safec_type_differs_or_defined_without_safe_c.<sym>.<hash>`) so mismatched signatures or non-Safe-C definitions fail at link time. |
| **Formal grounding** | 46 core rules modeled and proven sound with zero `sorry`s in Lean 4 (`safe-c-lean/`: core spatial/null/cast, ownership/borrows, leaks, out-args, deallocator families, tagged unions, pools, locks, threads, link-checking). |
| **Empirical track record** | Blocks 21/21 Magma CVE reproducers, 8,330/8,330 NIST Juliet cases, and has ported real C codebases (`zlib`, `lz4`, `zstd`, `stb_image`, `md4c`, `littlefs`, `nginx` CVE files, `cJSON`, `inih`, `parson`, `heatshrink`) at 0%–49% runtime overhead (0% in `__bounds_proven` hot loops). |

### 1.2 Inside Upstream Clang's Implementation (~20.9k LOC + 4 Clang Subsystems)

Inspecting [safe-c-project/safe-c](https://github.com/safe-c-project/safe-c) directly shows how upstream Clang builds Safe C and why Zeus can implement it with fewer IR layers and lower compile-time overhead:

| Upstream Component | File(s) | LOC | Role |
|---|---|---|---|
| **Type promises & link signatures** | `clang/include/clang/AST/SafeCTypes.h`, `clang/lib/AST/SafeCTypes.cpp` | ~960 | Pointer kind inspection, `promise()`, canonical cross-TU contract hashing, libc contract table (`Lib` enum). |
| **Subset, casts, libc, `__unsafe`** | `clang/lib/Sema/SemaSafeC.cpp`, `SafeCState.h`, `SafeCErrors.def`, `SafeCLibraryCalls.def`, `SafeCRules.h` | ~4,710 | 154 Safe C errors, 104 banned libc functions, 470+ allowlisted pure/thread-safe libc functions, `__unsafe` region tracking & `-Wunused-unsafe`, `printf`/`scanf` checks, `#pragma clang safe_c types` struct restatement merging, `_Take` builtin sema. |
| **Static bounds prover** | `clang/lib/Sema/SemaSafeCBounds.{h,cpp}` | ~5,525 | Difference-Bound Matrix (DBM) abstract domain (`x - y <= c` with ghost offset/count vars) for `__bounds_proven` and `_Pre(cond)` caller proof checking + CodeGen check elision. |
| **Tagged unions** | `clang/lib/Sema/SemaSafeCTags.cpp` | ~660 | CFG dataflow tracking active tag value(s) + `Written` bit (`_Tagged_by`, `_When`), exhaustive `switch`, banning `&s.member`. |
| **Typed `void *` callbacks** | `clang/lib/Sema/SemaSafeCCallback.cpp` | ~350 | Verifies `static` callback functions paired via `__attribute__((callback(cb, user)))` safely round-trip `void *user` to a single concrete `T *`. |
| **Inline asm restrictions** | `clang/lib/Sema/SemaSafeCAsm.{h,cpp}` | ~520 | Safe C rules for inline assembly (mostly N/A in Zeus strict C11). |
| **Ownership, borrows, leaks, pools, locks** | `clang/lib/CIR/FrontendAction/SafeCOwnership.cpp`, `SafeCOwnershipRules.h` | ~7,130 | Forward CFG dataflow over **ClangIR (MLIR)** tracking `Node` (`Own`/`Dead`/`Static`/`Borrow`), borrow parent trees, deallocator `Maker` families, `Fields` emptiness bitmaps, `realloc` failure recovery (`Grew`/`Awaits`), pool `Home`s, `_View` fields, and `Held` locksets. |
| **Migration helper (optional)** | `clang/lib/CIR/FrontendAction/SafeCInferBounds.cpp` | ~980 | Fact extractor for automated `safec-migrate` tool. |
| **Headers & contracts** | `clang/lib/Headers/safec.h`, `safec-libc*.apinotes`, `safe-c-std/*.h`, `safe-c-types/*.h` | — | Annotation macros, safe C stdlib (`vec.h`, `arena.h`, `text.h`, `map.h`, `pool.h`, `result.h`, `thread.h`, `mutex.h`, `file.h`, `net.h`, `json.h`), and 30+ third-party library types files (`zlib.h`, `sqlite3.h`, `openssl/*`, `zstd.h`, `curl`, `SDL2`, `png`, etc.). |
| **Upstream Clang subsystems relied on** | Apple `-fbounds-safety`, `NullabilitySafety.cpp` (`NULLSAFE.md`), Clang `-Wthread-safety`, `-Wuninitialized`, `-ftrivial-auto-var-init=zero`, UBSan trap mode | — | Wide local pointers, runtime bounds/null/div/shift/overflow traps, definite initialization, nullability narrowing, lock checking. |

### 1.3 Architecture Advantage in Zeus

Upstream `safecc` pays a **+30% to +110% compile-time penalty** because Clang walks **four distinct intermediate representations** per function:
1. Clang AST (`SemaSafeC`, `SemaSafeCTags`, `SemaSafeCCallback`),
2. Clang Source CFG (`NullabilitySafety`, `ThreadSafety`, `SemaSafeCBounds`, uninit),
3. **MLIR / ClangIR** (`SafeCOwnership` re-lowers the entire AST into MLIR solely to run ownership analysis),
4. LLVM IR (`-fbounds-safety` + UBSan trap codegen).

Zeus avoids that multi-IR overhead:
- **One arena-allocated Safe C Typed CFG (`src/safec/sc_cfg.c`)**: Built once per function directly from `ZeusFunc` AST in `FuncArena`, preserving `ZeusType *`, `ZeusField *`, annotations, lexical scope boundaries, and exact `ZeusSourceLoc`. All flow-sensitive analyses (definite-init, nullability, tagged unions, static bounds DBM, and ownership/borrows/pools/locks) run over this single CFG.
- **Wide pointer optimization via Zeus's existing SSA pipeline**: Decomposing local `__bidi_indexable` pointers into three scalar `IR_ALLOCA` slots (`ptr`, `lo`, `hi`) lets Zeus's existing `mem2reg`, `const_fold`, `gvn_cse`, `dce`, and `licm` passes keep bounds in registers and eliminate dead bounds checks.
- **Sub-millisecond Safe C JIT (`libzeus` + W^X JIT)**: Combining `zeus -fsafe-c` with `libzeus` gives an embeddable, compile-time borrow-checked C11 JIT engine with no mutable global state and W^X memory protection.
- **Multi-target hardened AOT & built-in link checking**: `IR_TRAP` lowers across all Zeus backends (ARM64 `BRK #1`, x86_64 `UD2`, RISC-V `EBREAK`, WASM32/64 `unreachable`), and cross-TU contract symbols work in Mach-O, ELF, COFF, WASM, Zeus's built-in linkers, and JIT.

### 1.4 Hard Invariants for Zeus Compatibility

Implementing Safe C as a Zeus extension preserves existing Zeus invariants:
1. **Opt-in (`-fsafe-c` OFF by default):** Plain ISO C11 compilation (`zeus` without `-fsafe-c`) has no behavior change, no memory overhead on hot AST/IR structs, and no compile-speed regression (the `-O0` ARM64/x86_64 fast streaming paths stay untouched when Safe C is off).
2. **Preserve struct size assertions:** `_Static_assert(sizeof(ZeusToken) == 24u)` in `src/frontend/token.h` and `_Static_assert(sizeof(ZeusIrInst) == 64u)` in `src/ir/ir.h` remain intact. Safe C metadata lives in arena-allocated side structs pointed to (or indexed) only when Safe C is enabled.
3. **Strict ISO C11 implementation:** All code in `src/safec/` compiles under `scripts/build.sh`'s warning flag set (`-std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wformat=2 -Wcast-qual -Wnull-dereference -fno-common -fstrict-aliasing`), with no mutable global state and no memory leaks under ASan/UBSan.
4. **Never `exit()` / `abort()` inside `libzeus`:** All Safe C violations emit structured `ZeusDiag` errors (with `[SCxxxx]` codes and actionable fix notes) and return `ZEUS_ERR_COMPILE`.
5. **Target independence:** Zero `#ifdef __APPLE__` / `#ifdef _WIN32` / `#ifdef __aarch64__` inside `src/safec/`; target sizes/alignments come solely from `const ZeusTarget *`.
6. **Self-hosting safe:** Including `src/safec/` in `scripts/build.sh` keeps `make bootstrap` (3-stage fixpoint) byte-for-byte deterministic.

---

## 2. Complete Safe C Surface Specification for Zeus

### 2.1 CLI & `libzeus` Public API

#### CLI Flags (`src/main.c`)
| Flag | Behavior |
|---|---|
| `-fsafe-c` | Enable Safe C checking & runtime hardening; predefine `__SAFE_C__=1`; auto-force-include `<safec.h>`; disable streaming `-O0` bypass paths. |
| `-fsafe-c-bounds=runtime` | Default under `-fsafe-c`: emit runtime bounds checks for accesses not statically proven. |
| `-fsafe-c-bounds=proven` | Require compile-time bounds proof for every function; unprovable accesses are hard errors. |
| `-fsyntax-only` | Run preprocessing, parsing, and all Safe C static checks without emitting object/JIT code. Under `-fsafe-c`, **require** explicit `-fsafe-c-bounds=proven` or `-fsafe-c-bounds=runtime` (matching `safecc` so users never mistakenly assume unchecked indexes are safe when building with another compiler). |
| `-fno-safe-c-link-check` | Opt out of cross-TU contract hash symbols for the current TU (gradual migration). |
| `-fno-safe-c-ownership` | Temporarily disable ownership/borrow checking for a single legacy-migrating TU (replaces Clang's `-mllvm -safe-c-ownership=false`). |
| `-fsafe-c-panic=trap\|msg` | Choose trap behavior: compact hardware trap (`BRK`/`UD2`/`unreachable`, default in freestanding/WASM/JIT) vs. diagnostic panic hook `__safec_panic_at(const char *fn, const char *reason, const char *file, int32_t line)` before aborting. |
| `-Wunused-unsafe` / `-Wno-unused-unsafe` | Warn on `__unsafe` blocks/functions where no Safe C check was actually suppressed (on by default under `-fsafe-c`). |
| `-Rsafe-c-unsafe` | Emit remarks listing every `__unsafe` region and `#pragma clang safe_c legacy` header encountered in the TU (for security auditing). |
| `--dump-safec-cfg` | Dump the Safe C typed CFG and inferred/annotated pointer kinds (observability for bisecting analyses). |
| **Additional CLI & `libzeus` flags** | Also supports `-fsafe-c-overflow=trap\|warn\|off`, `-fsafe-c-contracts=<file.h>`, `--diag-format=json`, and `ZEUS_SAFEC_FORBID_UNSAFE` / `ZEUS_SAFEC_OVERFLOW_{TRAP,WARN}` in `libzeus`. |
| **Refused weakening flags** | Under `-fsafe-c`, flags that silently weaken safety checks (`-w` silencing safety errors, `-fno-bounds-safety`, etc.) are rejected or ignored for safety diagnostics — safety errors are **unsilenceable**. |

#### `libzeus` API Extensions (`include/zeus.h`)
```c
typedef enum ZeusSafeCBoundsMode {
    ZEUS_SAFEC_BOUNDS_DEFAULT = 0,  /* runtime unless syntax-only (which requires explicit choice) */
    ZEUS_SAFEC_BOUNDS_RUNTIME = 1,
    ZEUS_SAFEC_BOUNDS_PROVEN  = 2
} ZeusSafeCBoundsMode;

typedef enum ZeusSafeCFlags {
    ZEUS_SAFEC_NONE           = 0u,
    ZEUS_SAFEC_ENABLE         = 1u << 0,
    ZEUS_SAFEC_NO_OWNERSHIP   = 1u << 1,
    ZEUS_SAFEC_NO_LINK_CHECK  = 1u << 2,
    ZEUS_SAFEC_PANIC_MSG      = 1u << 3,
    ZEUS_SAFEC_REPORT_UNSAFE  = 1u << 4,
    ZEUS_SAFEC_NO_UNUSED_WARN = 1u << 5
} ZeusSafeCFlags;

void zeus_set_safe_c(ZeusContext *ctx, uint32_t flags, ZeusSafeCBoundsMode bounds_mode);
uint32_t zeus_get_safe_c_flags(const ZeusContext *ctx);
ZeusSafeCBoundsMode zeus_get_safe_c_bounds_mode(const ZeusContext *ctx);
void zeus_set_syntax_only(ZeusContext *ctx, bool enable);
ZeusStatus zeus_add_safec_types_path(ZeusContext *ctx, const char *path);
```
And add `ZEUS_DUMP_SAFEC_CFG = 1u << 6` to `ZeusDumpFlags`.

### 2.2 Annotations, Pragmas & Builtins (`include/zeus_builtin/safec.h`)

To maintain source compatibility with upstream `safecc`, `safe-c-std/`, and `safe-c-types/`, Zeus ships `include/zeus_builtin/safec.h` (auto-force-included under `-fsafe-c`) and recognizes both upstream's Clang `[[...]]` / `__attribute__((...))` spellings and direct macro expansions:

| Category | Spellings Supported | Meaning in Zeus Safe C |
|---|---|---|
| **Nullability** | `_Nonnull`, `_Nullable`, `_Null_unspecified` (and `__nonnull`/`__nullable`) | Default is `_Nonnull` in Safe C; `_Nullable` requires narrowing before use. |
| **Bounds** | `__single`, `__bidi_indexable`, `__indexable`, `__unsafe_indexable`, `__counted_by(n)`, `__counted_by_or_null(n)`, `__sized_by(n)`, `__sized_by_or_null(n)`, `__ended_by(e)`, `__terminated_by(v)`, `__null_terminated` | Default: `const char *` → `__null_terminated`; other params/fields/globals → `__single`; locals → `__bidi_indexable` (3 words `{ptr, lo, hi}`). |
| **Bounds intrinsics** | `__unsafe_forge_single(T, p)`, `__unsafe_forge_bidi_indexable(T, p, sz)`, `__unsafe_forge_null_terminated(T, p)`, `__null_terminated_to_indexable(p)` | Forging allowed only inside `__unsafe`; `__null_terminated_to_indexable` scans for `\0` within bounds and produces a bounded slice. |
| **Ownership & Moves** | `_Owned`, `_Owned_handle(dtor, sentinel)`, `_Owned_by(f)`, `_Take(lv)` → `__builtin_safec_take(lv)`, `_Take_handle(lv, sentinel)`, `_Empties`, `_Static`, `_Unchecked`, `_Noescape`, `_Until_next_call` | Single ownership, move semantics, sentinel-aware handle moves, deallocator family matching, leak-free struct teardown, static-lifetime pointers, raw unchecked pointers. |
| **Structs & Unions** | `struct _View`, `struct _Private`, `union _Tagged_union(field)`, `_When(V1, ...)` | Borrow-holding view structs (locals/params only), encapsulated private structs (fields writable/readable only in `__unsafe`), Rust-like checked tagged unions. |
| **Pools / Arenas** | `_In_pool`, `_In_pool_of(p)`, `_Resets_pool`, `_Zeroed` | Typed arena regions allowing cycles/aliasing among blocks that die together on arena reset/free (proven H1–H5 rules). |
| **Threads & Locks** | `_Capability("mutex")`, `_Guarded_by(m)`, `_Requires_lock(m)`, `_Acquires_lock(m)`, `_Releases_lock(m)`, `_Lock_rank(n)`, `_Send` | Lockset verification, deadlock-free lock rank hierarchy, guarded globals/fields, unlock invalidates borrows (S4), sendable owner graphs (S2), plus automatic C11 `<stdatomic.h>` memory-ordering verification (`[SC0220]`–`[SC0225]`). |
| **Bounds modes & Contracts** | `__bounds_proven`, `_No_bounds_checks`, `_Pre(cond)`, `_Post(cond)`, `_Pure`, `_In`/`_Out`/`_Inout`, `_Nodiscard`, `_Deprecated(msg)`, `_No_padding`, `_No_recurse`, `_Must_init`, `_Distinct`/`ZB_DISTINCT`, `_Set(p, n, np, nn)`, `_Slice(T, name, base, start, n)` | Per-function proof mode, compile-time caller preconditions & postconditions (`_Result`), verified purity, parameter flow, nominal strong typedefs, layout/recursion/init guarantees, atomic pointer+count update, hoisted-check slice macro. |
| **Escape Hatches & Pragmas** | `__unsafe` (`[[clang::suppress("safe-c")]]`), `#pragma clang safe_c legacy`, `#pragma clang safe_c types`, `#pragma clang assume_nonnull begin/end` | Auditable trust boundaries. Also accepts `#pragma zeus safe_c ...` as an alias. |
| **Library Attributes** | `__attribute__((malloc))`, `__attribute__((malloc(dealloc, idx)))`, `__attribute__((alloc_size(...)))`, `__attribute__((alloc_align(n)))`, `__attribute__((callback(cb, user, ...)))`, `__attribute__((format(printf|scanf, fmt, arg)))`, `__attribute__((warn_unused_result))`, `__attribute__((pure))`, `__attribute__((const))`, `__attribute__((unavailable("...")))`, `__attribute__((ownership_returns/takes/holds(...)))` | Library allocation/deallocation contracts, callback type pairing, format checking, pure-call preservation. |

> **Portability note on `_Take(lv)` and `_Take_handle(lv, sentinel)`:** Under `zeus -fsafe-c`, both `_Take(lv)` and `_Take_handle(lv, sentinel)` expand to `__builtin_safec_take(lv)`, which resets pointer lvalues to `NULL` and `_Owned_handle(dtor, sentinel)` lvalues to their configured `sentinel`. Under plain Clang/GCC (`!defined(__SAFE_C__)`), `safec.h` resets `_Take(lv)` to `0` and `_Take_handle(lv, sentinel)` to `(sentinel)`; under MSVC `/std:c11` and other strict ISO C11 compilers, `safec.h` provides a `_Generic` fallback with zero GNU extensions that resets pointer and integer lvalues to `0` or `(sentinel)`. Use `_Take_handle(fd, -1)` for handles with non-zero sentinels so cleanup paths behave identically under both Safe C and plain ISO C11 compilers.

---

## 3. Architecture Inside Zeus

### 3.1 Compilation Pipeline Integration

```
Source Buffer(s) + auto-force-include <safec.h> (when -fsafe-c)
   │
   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 1. Lexer & Preprocessor (src/frontend/cpp.c, lexer.c)                │
│    • #include_next support (essential for safe-c-types/*.h)          │
│    • Header origin tags on ZeusTokenList.files[]:                     │
│        FILE_USER | FILE_SYSTEM | FILE_LEGACY | FILE_TYPES            │
│    • Pragmas: safe_c legacy, safe_c types, assume_nonnull begin/end  │
│    • Predefine __SAFE_C__=1; protect Safe C & system macros          │
└──────────────────────────────────┬───────────────────────────────────┘
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 2. Parser & Type System (src/frontend/parser.c, ast.h)               │
│    • Parse [[...]] & __attribute__((...)) & pointer qualifiers       │
│    • Attach optional ZeusSafeCTypeInfo / Func / Var / Stmt metadata   │
│      (NULL when -fsafe-c is off -> 0 overhead in plain C11!)         │
│    • __unsafe { ... } & __unsafe fn region recording                 │
│    • __builtin_safec_take(lv) expression node                        │
│    • #pragma clang safe_c types struct restatement merging           │
└──────────────────────────────────┬───────────────────────────────────┘
                                   │ (Only when ctx->safec_flags & ZEUS_SAFEC_ENABLE)
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 3. Safe C Static Verification Suite (src/safec/) — Arena-backed      │
│    3a. sc_subset.c      : AST subset, casts, banned libc, callbacks, │
│                           formats, _Private, globals, __unsafe       │
│    3b. sc_cfg.c         : Build ONE unified Typed CFG per ZeusFunc    │
│                           (FuncArena, reset per function)            │
│    3c. sc_init_null.c   : Definite init + Flow-sensitive Nullability │
│                           (Tarjan SCC callees-first return nonnull)  │
│    3d. sc_tags.c        : Tagged union (_Tagged_by/_When) dataflow   │
│    3e. sc_bounds_static : DBM prover (__bounds_proven, _Pre(cond)),  │
│                           coupled count-group check, proof bitset    │
│    3f. sc_ownership.c   : Ownership, borrows, leaks, _View, _Empties,│
│                           owner-out, realloc recovery, typed pools   │
│    3g. sc_threads.c     : Lockset dataflow (_Guarded_by/_Requires),  │
│                           _Send check, atomics, signal handlers      │
│    3h. sc_contract.c    : Compute cross-TU FNV-1a/SHA-256 hashes     │
└───────────────┬──────────────────────────────────┬───────────────────┘
                │ -fsyntax-only                    │ Full compile (AOT / JIT)
                ▼                                  ▼
         Return ZEUS_OK /               ┌───────────────────────────────┐
         ZEUS_ERR_COMPILE               │ 4. Hardened IR Lowering       │
                                       │    (src/ir/ir_build.c)        │
                                       │ • Wide local ptrs {ptr,lo,hi} │
                                       │ • Zero-init locals & malloc   │
                                       │ • Unproven bounds traps       │
                                       │ • Null / div / shift / f2i    │
                                       │   traps (IR_TRAP)             │
                                       │ • Cross-TU link-check syms    │
                                       └───────────────┬───────────────┘
                                                       ▼
                                       ┌───────────────────────────────┐
                                       │ 5. Existing Zeus Optimizer,    │
                                       │    RegAlloc, Backends (ARM64, │
                                       │    x86_64, RISC-V, WASM),     │
                                       │    Linkers, and W^X JIT       │
                                       └───────────────────────────────┘
```

### 3.2 Module Layout (Cohesive 300–900 LOC Files)

All Safe C analysis logic is isolated in `src/safec/` to keep existing Zeus modules modular:

```
include/
├── zeus.h                            # + ZeusSafeCFlags, ZeusSafeCBoundsMode, API setters
├── zeus_builtin/
│   └── safec.h                      # Portable single-header Safe C annotation macros
└── zeus_safec_types/                 # Bundled types-file overlays (zlib.h, sqlite3.h, etc.)
    └── README.md

src/safec/
├── sc_internal.h                    # Shared Safe C AST metadata, diag codes, CFG & analysis APIs
├── sc_diag.c                        # Unsilenceable [SCxxxx] error table + fix-it notes + __unsafe tracking
├── sc_types.c                       # Pointer kind queries, libc contract table (Lib enum), cross-TU hashing
├── sc_cfg.c                         # AST -> Unified Typed CFG builder (scopes, edge-split conds, RPO)
├── sc_subset.c                      # Language subset, cast rules, banned libc (104 fns), printf/scanf, callbacks
├── sc_init_null.c                   # Definite initialization + flow-sensitive nullability + SCC return inference
├── sc_tags.c                        # Tagged union (_Tagged_by / _When) CFG dataflow & switch exhaustiveness
├── sc_bounds_static.c               # Difference-Bound Matrix (DBM) static bounds prover + _Pre + coupled counts
├── sc_ownership.c                   # Ownership, borrows, leaks, _Empties, _View, owner-out, realloc, pools
├── sc_threads.c                     # Shared global ban, lockset checker, _Send, atomics, signal handlers
└── sc_driver.c                      # Orchestrates all Safe C passes per TU, emits link-check contract table

tests/safec/
├── run_safec_tests.sh               # Driver for compile-pass, compile-fail (checking [SCxxxx]), & runtime-trap tests
├── pass/                            # Accepted Safe C idioms (lists, vec, arena, pools, tagged unions, _Pre, threads)
├── fail/                            # One+ negative test per Safe C rule & Lean counterexample (Holes, OwnHoles, PoolHoles, ThreadHoles)
├── trap/                            # Runtime trap tests (OOB, null field read, div0, shift, float-to-int, unterminated string)
├── link/                            # Multi-TU link-check mismatch & legacy header tests
└── jit/                             # libzeus Safe C JIT execution & trap-rejection tests
```

---

## 4. Deep-Dive Design of Key Subsystems

### 4.1 Frontend Metadata & Zero-Cost Integration (`src/frontend/`)

To keep plain C11 zero-overhead and avoid bloating `ZeusToken` (24B) or `ZeusType`:

1. **Header Origin Flags & Macro Protection (`ZeusTokenList`, `src/frontend/cpp.c`):**
   - Add a small parallel `uint8_t *file_flags` array to `ZeusTokenList` (one byte per included file: `ZEUS_FILE_SYSTEM`, `ZEUS_FILE_LEGACY`, `ZEUS_FILE_TYPES`). `cpp.c` sets `ZEUS_FILE_SYSTEM` for system include paths, `ZEUS_FILE_LEGACY` when `#pragma clang safe_c legacy` is seen in a header (and rejects it in the primary TU file), and `ZEUS_FILE_TYPES` when `#pragma clang safe_c types` is seen.
   - **Protected macro guard (`macro-protected`):** Under `-fsafe-c`, mark all Safe C macros defined by `safec.h` (`_Owned`, `_Owned_by`, `_Take`, `_Static`, `_Unchecked`, `_Noescape`, `_Empties`, `_View`, `_Private`, `_Tagged_by`, `_When`, `_Guarded_by`, `_Requires`, `_Acquires`, `_Releases`, `_Capability`, `_In_pool`, `_In_pool_of`, `_Resets_pool`, `_Zeroed`, `_Send`, `_Pre`, `__bounds_proven`, `__bounds_unproven`, `_No_bounds_checks`, `__unsafe`, `__counted_by`, `__sized_by`, `__ended_by`, `__null_terminated`, `_Nullable`, `_Nonnull`, `_Set`, `_Slice`) and system bounds macros (`_LIBC_COUNT`, `_LIBC_SIZE`, `_LIBC_CSTR`, `_LIBC_BOUNDS_H_`) as protected. Any `#define` or `#undef` of a protected macro in user code is a hard error so source files cannot silently disarm safety checks.
2. **`#include_next` Support (`src/frontend/cpp.c`):**
   Essential for `safe-c-types/*.h` overlays (`#include_next <zlib.h>`). Track the include search-path index (`inc_dir_idx`) on each `IncludeFrame` in `cpp.c`; `#include_next` resumes searching from `inc_dir_idx + 1`.
3. **Pragmas Forwarded as Tokens:**
   Just like `TOK_PRAGMA_PACK`, add `TOK_PRAGMA_SAFEC` (encoding `assume_nonnull begin/end`, `safe_c legacy`, `safe_c types` in `int_suffix` — still within `ZeusTokenKind < 128`, keeping `sizeof(ZeusToken) == 24`).
4. **C23/Clang `[[...]]` Attribute Syntax (`src/frontend/parser.c`):**
   In `parse_attributes_ext()` and statement/declarator/pointer-chain parsing, recognize `[[` ... `]]` (disambiguated cleanly from array subscripts because `[[` at declaration/statement/pointer-qualifier position cannot start a C11 subscript). Extract:
   - `[[clang::suppress("safe-c")]]` → marks enclosing `ZeusStmt` (`is_unsafe_block`) or `ZeusFunc`/`ZeusGlobal`/`ZeusVar` (`is_unsafe`) and records a `ZeusSafeCUnsafeRegion` in `ZeusProgram`.
   - `[[clang::annotate_type("safec_...", ...)]]` → populates `ZeusSafeCPtrAttr` on cloned `ZeusType`.
5. **Compact Side-Metadata on AST Nodes:**
   Add a single `struct ZeusSafeCTypeMeta *safec` pointer to `ZeusType`, `struct ZeusSafeCFuncMeta *safec` to `ZeusFunc`, `struct ZeusSafeCDeclMeta *safec` to `ZeusVar`/`ZeusGlobal`/`ZeusField`, and `uint8_t safec_flags` to `ZeusStmt`/`ZeusExpr` (fitting in existing alignment padding!). When `-fsafe-c` is OFF, all pointers stay `NULL` and zero metadata is allocated.
   - `ZeusSafeCTypeMeta` stores:
     - `ptr_kind`: `SC_PTR_DEFAULT`, `SC_PTR_OWNED`, `SC_PTR_STATIC`, `SC_PTR_UNCHECKED`, `SC_PTR_EMPTIES`, `SC_PTR_IN_POOL`, `SC_PTR_IN_POOL_OF`, `SC_PTR_RESETS_POOL`.
     - `nullability`: `SC_NULL_UNSPEC`, `SC_NULL_NONNULL`, `SC_NULL_NULLABLE`.
     - `bounds_kind`: `SC_BND_DEFAULT`, `SC_BND_SINGLE`, `SC_BND_BIDI`, `SC_BND_INDEXABLE`, `SC_BND_UNSAFE_INDEXABLE`, `SC_BND_COUNTED_BY`, `SC_BND_SIZED_BY`, `SC_BND_ENDED_BY`, `SC_BND_TERMINATED_BY`.
     - `bounds_expr` (`ZeusExpr *` or raw token slice resolved against sibling fields/params — supporting forward references to later fields/params like `void f(int *__counted_by(n) p, size_t n)`!).
     - `owned_by_fn` (`ZeusStr`), `pool_ref_name` (`ZeusStr`).
     - Struct/union flags: `is_view`, `is_private`, `is_capability`, `is_restated_types`, `tagged_by_field` (`ZeusStr`).
   - **Forward-reference resolution for `__counted_by(n)` / `_Pre(cond)`:**
     Notice in C that `int sum(const int *__counted_by(n) p, size_t n)` references `n` *before* `n` is parsed! In `parser.c`, store the raw token span `[tok_start, tok_end)` of `__counted_by(...)`, `__sized_by(...)`, `__ended_by(...)`, `_Pre(...)`, `_Guarded_by(...)`, `_Requires(...)`, and resolve those expressions against the completed parameter list or struct field list right after `)` or `}`!
6. **New AST Expression Node (`EXPR_SAFEC_TAKE`):**
   `__builtin_safec_take(lv)` parses as an expression checking that `lv` is a modifiable lvalue of pointer type. In IR lowering, it reads `tmp = *&lv`, writes `NULL` to `lv` (and zeroes its coupled count if appropriate — wait: note in Safe C `rules.md`: *"a counted pointer taken keeps its bounds, and its count stays (null is valid with any count)"*, matching `_Take` semantics!), and yields `tmp`.

### 4.2 Unified Typed CFG (`src/safec/sc_cfg.c`)

Rather than duplicating CFG builders across 5 analyses (or introducing an MLIR layer), `sc_cfg.c` lowers each `ZeusFunc` once into an arena-allocated `ScCfg`:

- **Blocks (`ScBlock`):** `id`, `preds[]`, `succs[]` (with edge condition tag: `EDGE_UNCOND`, `EDGE_TRUE`, `EDGE_FALSE`, `EDGE_CASE(val)`, `EDGE_DEFAULT`), `ops[]`, `rpo_idx`, `idom`.
- **Operations (`ScOp`):** Flat typed operations pointing back to the originating `ZeusExpr*`/`ZeusStmt*`/`ZeusSourceLoc`, plus `bool in_unsafe`:
  - `SC_OP_SCOPE_BEGIN(scope_id)` / `SC_OP_SCOPE_END(scope_id, vars[])` — critical for stack-borrow invalidation and local owner leak checking!
  - `SC_OP_DECL(var, init_expr)`
  - `SC_OP_EVAL(expr)` — side-effecting expressions, assignments, derefs, calls, `_Take`, `_Set` (detected as comma-coupled assignment to ptr + count).
  - `SC_OP_BRANCH(cond_expr)` — splits short-circuit `&&`, `||`, `?:` into separate CFG blocks so `if (p && p->x)` narrows `p` before evaluating `p->x`!
  - `SC_OP_SWITCH(cond_expr)` — edge labels carry exact `int64_t` case values for tagged-union narrowing and exhaustiveness.
  - `SC_OP_RETURN(expr)` / `SC_OP_UNREACHABLE`.
- **Worklist engine (`sc_cfg_solve`):** Generic RPO worklist fixpoint driver shared by `sc_init_null.c`, `sc_tags.c`, `sc_bounds_static.c`, `sc_ownership.c`, and `sc_threads.c`. State is stored **per CFG edge** (as in `NULLSAFE.md`) so true/false branches carry distinct narrowed facts without needing artificial dummy blocks.

### 4.3 Analysis Pass Details & Lean Soundness Alignment

#### Pass 1: Fail-Closed Subset, Casts, Eval-Order, Libc, Formats & Callbacks (`src/safec/sc_subset.c`)
Enforces all syntactic/type-level Safe C rules (skipped inside `__unsafe` blocks/functions except where noted):
- **Rule 0 — Strict Fail-Closed Allowlist:** Every AST statement kind, expression kind, cast kind, type kind, attribute, pragma, and external library call MUST be on an explicit allowlist. Any construct without explicit Safe C rules (e.g., unknown `#pragma`, unknown `__attribute__`, designated-initializer override `[0] = a, [0] = b`, file-scope non-const compound literal `(int[1]){0}`, range designators with non-constant expressions, compiler builtins accessing raw memory like `__builtin_memcpy` / `__sync_*`) is a hard compile error (`not-in-safe-c`, `attr-not-in-safe-c`, `pragma-not-in-safe-c`).
- **Evaluation-Order UB (`order` rule):** Reject any expression with unsequenced evaluation order (`f(a, b)`, `a + b`, `a = b`, `a[b]`) where one subexpression reads a pointer/owner from memory that a sibling subexpression may mutate, `_Take`, or free (e.g., `f(b->data, clear(b))` or `use(p) + free_p(&p)`).
- **Casts (Lean `castAny = false`):**
  - Allow: `T *` → `void *` (only if `T` holds no pointers, OR `const void *`, OR direct arg to checked `callback`/free); `T *` → `T *` (matching inner nullability & bounds); between pointer-free types with `alignof(Dst) <= alignof(Src)` (and respecting strict aliasing unless byte/char view or `bytesStruct` alignment-1 struct).
  - Reject: integer-to-pointer, pointer-to-integer, casting `void *` back to `T *` (except fresh `malloc`/`calloc`/pool-allocator result or verified `static` callback), casting between incompatible pointer types or dropping inner `_Nonnull`/bounds qualifiers, and `aligned` typedefs that silently change pointer alignment promises (`aligned-typedef`).
- **Flexible Array Members (`T data[] __counted_by(len)`):**
  - Require `__counted_by(field)` on every flexible array member (`flex-no-count`, `flex-no-count-unsafe`).
  - Forbid whole-struct byte overwrites (`flex-bytes`), casting arbitrary buffers to a FAM struct (`flex-cast`), and embedding a FAM struct inside another struct (`flex-nested`).
- **Function Pointers & Redeclaration Consistency:**
  - `fn-promise`: Function-to-function-pointer conversions require identical ownership, bounds, and nullability promises on every parameter and return type.
  - `fn-library-pointer` / `pre-pointer`: Forbid taking the address of a libc function directly or of any function carrying `_Pre(...)`.
  - `promise-redecl` / `alloc-size-redecl` / `lock-annot-redecl` / `pre-redecl`: Reject any redeclaration that adds or alters `_Pre`, `alloc_size`, lock annotations, or `noreturn`/`pure`/`const`/`malloc`/`nonnull`/`alignment` promises after an earlier declaration.
- **Variadic Functions (`...` / `va_list`):**
  - Calling a variadic function with arguments to `...` is allowed ONLY for checked `printf`/`scanf`/`open`/`fcntl` calls or functions explicitly marked `__unsafe`.
  - Forwarding a `va_list` is allowed ONLY inside a function marked `__attribute__((format(printf, ...)))` that passes its own format and `va_list` once between `va_start` and `va_end`.
- **Unions:** Reject any union containing pointers or `_Bool` (tagged or untagged). Reject taking the address of a union member whose siblings differ in type (`union-alias`).
- **Banned libc functions (104 functions):** Complete table from `safe-c-docs/library.md` (`gets`, `strcpy`, `strncpy`, `strcat`, `sprintf`, `strtok`, `atoi`, `rand`, `localtime`, `setjmp`, `longjmp`, `setbuf`, `inet_ntoa`, etc.), each emitting the exact replacement suggestion. The first 10 unbounded string functions (`gets`..`wcscpy`) are rejected **even inside `__unsafe`**. Also refuse user code defining a reserved libc/compiler function name outside `__unsafe` (`library-function`, `compiler-function`).
- **Allowlisted non-pointer libc functions:** Table from `SafeCLibraryCalls.def` (470+ pure math/POSIX functions safe to call from any thread). Unknown external functions without a types-file contract are refused (`library-call-unknown` / `library-unchecked`).
- **Format string checking (`printf`/`scanf` family):** Format must be a string literal; reject `%n`; require `__null_terminated` for `%s`; reject `%.*s` on unbounded buffers; for `scanf`, verify exact destination type, width bound vs. array size, and non-null address of plain local.
- **Encapsulation (`_Private`, `const` counts, `restrict`, `register`, constructors):**
  - `_Private` struct fields accessible only inside `__unsafe`.
  - Reject `restrict` (unchecked promise), `alloca` with non-constant size, `realloc` on pointer-holding types (new tail bytes aren't zeroed), `over-aligned` (> 16B) `malloc` targets, and `packed-member-addr` taking unaligned addresses of packed fields.
  - Reject `constructor`/`destructor`/`no_sanitize`/`_No_bounds_checks`/`section`/`no_stack_protector` unless marked `__unsafe`.
- **Typed `void *` callbacks:** End-of-TU check verifying every `static` callback casting its `void *user` param to `T *` is only ever called directly or passed as `cb` to a function with `__attribute__((callback(cb, user, ...)))` alongside a `T *` argument of identical type & qualifiers; also verify checked bodies of `callback(...)`-annotated functions pass `user` ONLY to `cb`.
- **`__unsafe` region audit:** Every suppressed diagnostic marks its innermost enclosing `__unsafe` region `used = true`. At end of TU (if no errors occurred), warn (`-Wunused-unsafe`) on any unused user-written `__unsafe` block/function.

#### Pass 2: Definite Initialization & Nullability Safety (`src/safec/sc_init_null.c`)
- **Definite Initialization:** Forward must-analysis over `ScCfg` tracking `init_vars` bitset. Any read of a possibly-uninitialized local (on any path) is a hard error `[SC0018]` (plus all locals are zero-initialized at runtime as defense-in-depth).
- **Nullability Safety (exact `NULLSAFE.md` algorithm):**
  - **Call graph ordering:** Run Tarjan's SCC over TU-local functions (`callees-first`) to infer non-null returns for unannotated internal functions whose every `return` is provably non-null.
  - **Edge state:** `narrowed_vars` (bitset), `narrowed_members` (`(root_var, field_path[])` set), `nullable_vars`, `nullable_members`, plus helper maps for `bool_guards` (`bool ok = p != NULL; if (ok)`), `aliases` (`q = p`), `member_aliases` (`q = s->next`), and `addr_targets` (`pp = &p`).
  - **Lattice merge:** Intersect narrowed sets; union nullable sets.
  - **Soundness backstop (Lean Findings 1 & 3):** Because calls do not clear every narrowed member/global fact and zero-initialized non-null struct/array/global pointer slots start as 0, `sc_init_null.c` marks reads from fields/elements/globals of `_Nonnull` pointer type as `needs_null_trap = true` (`readIsNullChecked`) so `ir_build.c` emits a runtime null trap (unless inside `__unsafe _No_bounds_checks`).
  - **Libc nullable returns:** Built-in table (`malloc`, `calloc`, `realloc`, `aligned_alloc`, `fopen`, `getenv`, `strchr`, `strstr`, `memchr`, `bsearch`, etc.) treated as returning `_Nullable`.

#### Pass 3: Tagged Unions (`src/safec/sc_tags.c`)
- Validates `_Tagged_by(tag_field)` (exists in same struct, integer/enum/bool type, no pointer/bool union members) and `_When(V...)` (every member covered, no duplicate tag values).
- Edge-sensitive CFG dataflow mapping `TagPath = (root_var, field_path[])` → `{ known_values[], bool written }`:
  - Writing `s.tag = V` sets `known_values = {V}`, `written = false`.
  - Writing the member active for `V` sets `written = true`.
  - Reading a member requires `known_values` to be a non-empty subset of the member's `_When` set AND `written == true`!
  - `if (s.tag == V)` / `switch (s.tag)` narrows `known_values` on branch edges without forging `written = true`.
  - `switch (s.tag)` must exhaustively cover all `_When` values (or have `default:`).
  - Taking `&s.member` or `&s.tag` is rejected.

#### Pass 4: Static Bounds Prover & Coupled Counts (`src/safec/sc_bounds_static.c`)
- **Coupled count-group check (runs in BOTH `runtime` and `proven` modes):**
  - Modifying a count variable/field `n` without updating its `__counted_by(n)`/`__sized_by(n)` pointer `p` in an adjacent coupled assignment (`p = np, n = nn` or `_Set(p, n, np, nn)`) is a compile error (`count-group-between`).
  - Taking `&n` of a count field/var is rejected (`count-address`).
- **Difference-Bound Matrix (DBM) Abstract Domain (for `__bounds_proven`, `-fsafe-c-bounds=proven`, and `_Pre(cond)`):**
  - Sparse `(VarId x, VarId y) -> int64_t c` meaning `x - y <= c` (with `VarId 0 = Zero`, so `x <= c` is `(x, 0) <= c` and `x >= c` is `(0, x) <= -c`), bounded by `Big = 1LL << 61` using Zeus's overflow-checked arithmetic.
  - Tracks integer locals/params, sibling count fields, ghost variables `(ptr_offset, ptr_count)` per local pointer, and linear derived sums (`a + b`) with dependency invalidation on kill/shift.
  - Incremental transitive closure on `add_le(x, y, c)`; exact `shift(x, k)` on `i++`/`i += k`; `kill(x)` on arbitrary writes; conservative `join` (keep constraints present on both incoming edges with `max(c1, c2)`) + widening on loop backedges so loops converge in ≤3 iterations!
  - **Preconditions `_Pre(cond)`:** Parses conjunctions of linear comparisons over integer params/constants (`0 <= i && i < n`, `off + 4 <= n`); assumes them at callee entry and requires every call site to prove them from caller's DBM state (and forbids taking the address of a `_Pre` function).
  - **Proof bitset for CodeGen elision:** Every `ZeusExpr` (subscript `p[i]`, deref `*p`, member `p->f`, call buffer-size arg, count assignment) that DBM proves in-bounds sets `expr->safec_flags |= SC_EXPR_BOUNDS_PROVEN`. In `ir_build.c`, proven obligations emit **zero runtime check instructions**! In `__bounds_proven` functions, any unproven obligation outside `__unsafe` emits `[SC0031]` with the exact missing condition (e.g., `if (i >= n) return ...`).

#### Pass 5: Ownership, Borrow Checker, Leaks & Typed Pools (`src/safec/sc_ownership.c`)
Directly implements the Lean-proven ownership rules (`safe-c-lean/OWNERSHIP.md`, `Leak`, `Family`, `Out`, `NextCall`, `POOLS.md`):
- **Abstract State per CFG Edge:**
  - `nodes[var_id]`: `{ kind: OWN | DEAD | STATIC | BORROW, maker_id (deallocator family), parent_var, capable (mutable vs const), field_idx, same, is_block, pool_home, is_null, leaky, grew_var, awaits_var, before_maker, only_null, untested, story (set_loc, end_loc, reason) }`.
  - `empty_fields[var_id]`: compact bitmask/path-list tracking which `_Owned` fields of a struct (or `*ptr`) are known empty (zeroed by `calloc`, set to `NULL`, or `_Take`n).
- **Key Transfer Rules:**
  1. **Move & Use-After-Move / Double-Free:** Assigning or passing an `_Owned` local moves it (`kind = DEAD`); reusing or freeing a `DEAD` owner emits `[SC0001]` with note pointing to the move/free line.
  2. **Deallocator Family (`_Owned_by(f)` & `malloc(dealloc, idx)`):** `malloc`/`calloc`/`strdup` → family `"free"`; `fopen` → `"fclose"`; `popen` → `"pclose"`; `opendir` → `"closedir"`; `_Owned_by(f)` → `"f"`. Moving or freeing into a mismatched family is an error.
  3. **Borrow Invalidation:** Every non-owning pointer is a `BORROW` rooted at an owner, parameter, or stack local. Freeing, moving, reassigning, `_Take`ing, storing into an owned field of, or passing mutably a root kills all other borrows with the same root (except its ancestors). Reading through `const T *` sets `capable = false` (cannot mutate ownership).
  4. **Mutable Aliasing at Calls:** At `f(a1, a2, ...)`, if any argument is `_Owned` or a mutable (`!const`) pointer to an owner-holding type, no other argument may share the same root (`[SC0016]`).
  5. **Leak Detection:** At `return`, overwrite of a live `_Owned` local/field, or `SC_OP_SCOPE_END` (including loop re-declaration):
     - An `_Owned` variable not known `is_null` and not `DEAD` is a leak error (unless explicitly discarded via `(void)_Take(p)`).
     - Freeing a struct (or exiting scope of a stack struct with `_Owned` fields) requires every `_Owned` field to be known empty (`empty_fields`).
     - A parameter marked `_Empties` is checked to have all `_Owned` fields empty on every return, and callers mark the passed struct's fields empty.
  6. **Owner Out-Parameters (`T *_Owned _Nullable *p`):** Modeled as a single-field owning struct (Lean `OUTARGS.md` rules 9, 14, 15). Caller passes `&owned_local` or its own owner-out param; call ends borrows of `owned_local` and marks `owned_local` `untested = true` (requiring null test before deref unless target is `_Nonnull`).
  7. **`realloc` Failure Recovery:** `q = realloc(p, n)` marks `p` as `DEAD` with `awaits = q, before_maker = p.maker` and `q` with `grew = q`. On the `if (!q)` branch, `p` is revived as a live `OWN` again (so `if (!q) { free(p); return -1; }` compiles cleanly without false UAF or leak!).
  8. **Stack Lifetimes:** Taking `&local` roots borrows at `local`; `SC_OP_SCOPE_END` kills all borrows rooted at `local`; returning a borrow rooted at any local is `[SC0011]`.
  9. **Returned Borrows:** Default contract: a returned non-owned pointer borrows from the first borrowed pointer parameter (unless `_Static`, `_Until_next_call`, or `_In_pool_of(p)`).
  10. **`struct _View`:** Allowed only in locals and by-value parameters (never in globals or non-view structs). Each pointer field of a local `_View` is tracked as its own scalar borrow slot in `nodes[]`.
  11. **Typed Arena Pools (`_In_pool`, `_In_pool_of(p)`, `_Resets_pool` — Lean H1–H5):**
      - Pool structs may contain only numbers, arrays of numbers, `_In_pool` pointers, `_Static` pointers, and nested pool structs, with `const` counts (H4, H5).
      - Pool allocators (`_In_pool` + `__attribute__((malloc))`) return borrows tagged with `is_block = true, pool_home = arg0` that survive subsequent allocations from the same pool, and die on pool destroy (`_Owned`) or `_Resets_pool` (H1).
      - Storing into an `_In_pool` field or passing to an `_In_pool_of(p)` parameter checks `dst.pool_home == src.pool_home` (H2, H3).
  12. **`_Until_next_call`:** Marks borrow invalid upon any subsequent non-pure library call (`NextCall`).

#### Pass 6: Concurrency & Thread Safety (`src/safec/sc_threads.c`)
Directly implements `safe-c-lean/THREADS.md` (S1–S6) + `Atomic` + `Lock` + `Signal`:
- **Globals & Static Locals (S5):** Every file-scope variable or `static` local (and file-scope compound literal) must be one of: `const`, `_Thread_local`, `_Atomic`, `_Guarded_by(global_lock)`, a `_Capability("mutex")` lock initialized with `MUTEX_INIT` (or `{0}`), or explicitly `__unsafe`. Otherwise emit `[SC0024]`.
- **Lockset Dataflow (`Lock`, S3, S4):**
  - Track `held_locks` (sorted list of canonical global lock `ZeusGlobal *`s) per CFG block.
  - **Strict path agreement:** All incoming edges to a join block MUST hold the exact same lockset (mismatch is a compile error, preventing conditional double-lock/leak-lock).
  - `_Requires(m)`: lock must be held at call site AND held throughout callee body.
  - `_Acquires(m)` / `_Releases(m)`: updates `held_locks`; rejects re-acquiring a held lock or releasing an unheld lock; verifies function exits holding exactly the expected locks (`main` holds none).
  - Accessing (read, write, or `&`) a `_Guarded_by(m)` variable requires `m ∈ held_locks` (S3).
  - Releasing `m` invalidates every borrow derived from any variable guarded by `m` (S4); forbids returning a borrow derived from guarded data or passing guarded data to a function that `_Releases(m)`.
- **`_Send` Ownership Transfer (S1, S2):** Passing an `_Owned` arg to a `_Send` parameter recursively walks the pointee type (depth cap 8) verifying every reachable pointer is `_Owned` or `_Static` (never a borrow, never `_Thread_local`, never `_In_pool`).
- **Atomics & Sync Copying (`Atomic`):** Ban `atomic_init` (use assignment or `atomic_store`), ban casting `_Atomic T *` to `T *` or `void *` (except `free`), ban arithmetic/inc/dec on `_Atomic _Bool`, ban whole-struct copy/assign/`memcpy`/`memset` of any struct containing `_Atomic` or a lock.
- **Signals (`Signal`):** Non-`__unsafe` functions passed to `signal()`/`sigaction()` may call only `write` and `_exit`.

#### Pass 7: Cross-TU Contract Link Check (`src/safec/sc_contract.c`)
- For every non-`static` function and global declared or defined in a non-system/non-legacy file (when link-check is enabled):
  - Compute a deterministic 64-bit FNV-1a (or SHA-256 prefix) hash over the canonical signature string: C types, pointer ownership kinds (`_Owned`, `_Owned_by(f)`, `_Static`, `_Unchecked`, `_In_pool`, `_Empties`, `_Send`), nullability (`_Nonnull`/`_Nullable`), bounds (`__counted_by(expr_by_param_idx)`, `__sized_by`, `__null_terminated`), `_Pre(cond)` normalized by param index, `callback(...)` pair, `_Until_next_call`, and recursively reached struct definitions (cycle-safe visited map).
  - Symbol name: `__safec_sig_<name>_<16hex>`.
  - **In the defining TU:** emit a tiny 1-byte global symbol `__safec_sig_<name>_<16hex>` in `.rodata` (or `.const`).
  - **In every using TU:** emit an undefined symbol reference (e.g., via a 1-pointer entry in a tiny `.rodata` keep table or linker undefined reference) to `__safec_sig_<name>_<16hex>`.
  - Result: **zero runtime cost**, works identically across Mach-O, ELF, COFF, WASM32, system `ld`, Zeus's built-in linkers (`macho_link.c`, `elf_link.c`, `pe_link.c`), AND `libzeus` multi-TU JIT (`zeus_compile_files` / `zeus_compile_staged`).

### 4.4 Codegen & Runtime Hardening (`src/ir/` + Backends)

1. **New `IR_TRAP` Instruction (Minimal IR Addition):**
   - Add `IR_TRAP` to `ZeusIrOp` (terminator, like `IR_UNREACHABLE`, with optional `imm_u64` trap-reason code and `sym` for optional message). `sizeof(ZeusIrInst)` remains **64 bytes**.
   - Backend lowering:
     - **ARM64 (`arm64_isel.c`, `arm64_o0.c`):** `brk #1` (single 32-bit word `0xD4200020`).
     - **x86_64 (`x86_64_codegen.c`):** `ud2` (`0x0F 0x0B`).
     - **WASM32 (`wasm_codegen.c`):** `unreachable` (`0x00`).
     - When `-fsafe-c-panic=msg` is enabled (hosted builds), emit a cold out-of-line call to `__safec_panic_at(const char *fn, const char *reason, const char *file, int32_t line)` followed by `IR_TRAP` (keeping hot loops small and branch-predicted!).
   - Optimizer rule (`opt_cfg.c`, `opt_constfold.c`, `opt_ssa.c`): `IR_TRAP` is side-effecting and must NEVER be eliminated by DCE unless its guard branch folds to constant false! (When a guard `if (i >= n) trap;` folds via constant folding/GVN/range simplification to `false`, `cfg_simplify` naturally deletes the trap block!)

2. **Wide Local Pointers (`__bidi_indexable`) Without Bloat:**
   - Every local variable of pointer type (unless `__single` or `__unsafe_indexable` or `__null_terminated`) allocates **3 scalar `IR_ALLOCA`s** in `ir_build.c`: `slot_ptr`, `slot_lo`, `slot_hi` (all `IR_PTR`).
   - Initializing `int *p = arr` sets `{arr, arr, arr + sizeof(arr)}`.
   - Initializing `int *p = counted_param` (where `counted_param` has `__counted_by(n)`) sets `{param, param, param + n * sizeof(T)}` (checking for `n * sizeof(T)` multiplication overflow!).
   - Pointer arithmetic `p + k` updates `ptr` only, preserving `{lo, hi}`! (So out-of-bounds intermediate pointers never trigger UB until dereferenced/converted!)
   - Dereferencing `*p` or `p[i]` (when not marked `SC_EXPR_BOUNDS_PROVEN` and not inside `_No_bounds_checks`):
     - Compute `addr = p + i * elem_size` (with overflow check).
     - Trap if `addr < lo || addr + elem_size > hi || addr + elem_size < addr`.
   - Taking `&local` produces a wide pointer `{&local, &local, &local + sizeof(local)}`.
   - Converting a wide pointer to `__single` traps if `ptr < lo || ptr + sizeof(T) > hi` (unless NULL for `_Nullable`).
   - Converting a wide pointer to `__counted_by(m)` at a call/store traps if `m < 0` or `ptr < lo` or `(hi - ptr) < m * sizeof(T)`.
   - **Because `slot_ptr`, `slot_lo`, `slot_hi` are ordinary `IR_ALLOCA`s:** at `-O1`/`-O2`, Zeus's `mem2reg` promotes all three into SSA registers, `dce` deletes `lo`/`hi` completely whenever the pointer is never indexed or offset, and `licm` hoists invariant bounds checks out of loops automatically.

3. **Zero-Initialization & Zeroed `malloc`:**
   - In `-fsafe-c` mode, `ir_build.c` zero-initializes all uninitialized local `IR_ALLOCA`s (defense-in-depth alongside compile-time definite-init; `local_dse` removes redundant zero stores when immediately overwritten!).
   - Calls to `malloc(sz)` in `-fsafe-c` mode lower to `calloc(1, sz)` (or `malloc` + `memset(p, 0, sz)` if `p != NULL`), matching Safe C's zeroed-heap guarantee so freshly allocated structs never hold garbage pointers.

4. **Null, String-Terminator, & Integer UB Traps:**
   - **Null traps:** Any dereference of a `_Nonnull` pointer read from a struct field, array element, or global (`readIsNullChecked`) emits `if (ptr == NULL) IR_TRAP` (unless `_No_bounds_checks`).
   - **Terminated string conversion (`ntBounded`, Lean Finding 4):** Passing a bounded buffer `{ptr, lo, hi}` to a `__null_terminated` parameter (e.g., `strlen(buf)`) emits an inline scan for `0` in `[ptr, hi)`, trapping if none is found!
   - **Integer UB traps (unless `_No_bounds_checks`):**
     - Division/modulo: trap on `rhs == 0`, and for signed types trap on `lhs == INT_MIN && rhs == -1`.
     - Shifts: trap on `rhs < 0 || rhs >= width_bits`.
     - Float-to-int cast: trap on `NaN`, `Inf`, or out-of-range float before `FPTOSI`/`FPTOUI`.
     - Signed arithmetic overflow: two's-complement wrapping by default (Zeus IR lowers `ADD`/`SUB`/`MUL` to wrapping machine ops without `nsw` UB assumptions), or optional runtime trap / warning via `-fsafe-c-overflow=trap|warn`.

---

## 5. Phased Implementation Roadmap (S0–S8)

Each milestone is independently testable, sanitizer-clean (`make check` + `make test-san` with 0 warnings / 0 leaks), and leaves plain Zeus unaffected.

| Milestone | Scope | Key Deliverables & Files | Exit Gate |
|---|---|---|---|
| **S0 — Foundation, Flags, `safec.h`, `#include_next` & Attribute Parsing** | CLI flags (`-fsafe-c`, `-fsafe-c-bounds=`, `-fsyntax-only`, `-fno-safe-c-*`), `libzeus` API, `include/zeus_builtin/safec.h`, `#include_next`, header-origin flags & protected-macro guard (`macro-protected`) in `cpp.c`, `#pragma clang safe_c legacy/types`, `#pragma clang assume_nonnull`, `[[...]]` & all Safe C attributes/forward-refs parsed into compact AST side-metadata, `__builtin_safec_take(lv)` AST/IR support, types-file struct restatement merging. | `include/zeus.h`, `include/zeus_builtin/safec.h`, `src/frontend/{cpp,parser,token,ast}.*`, `src/safec/{sc_internal.h,sc_diag.c,sc_types.c,sc_driver.c}`, `src/api/zeus.c`, `src/main.c` | `make check`, `make test`, `make test-san` 100% green; `zeus -fsafe-c -fsyntax-only -fsafe-c-bounds=runtime` parses `safe-c-std/*.h` and annotated programs with 0 crashes; redefining protected macros fails cleanly. |
| **S1 — Runtime Hardening (`IR_TRAP`, Wide Local Pointers, Bounds & UB Traps)** | `IR_TRAP` op across ARM64, x86_64, WASM32; optional `__safec_panic_at` runtime helper; wide local pointers `{ptr, lo, hi}` as 3 scalar allocas; runtime bounds checks on `p[i]`, `*p`, flexible array members (`__counted_by`), `__counted_by`/`__sized_by`/`__ended_by` conversions, `__null_terminated` bounded scan (`ntBounded`); zeroed locals & `malloc`; null-field traps; div/rem/shift/float-to-int UB traps; `_No_bounds_checks` opt-out. | `src/ir/{ir.h,ir_build.c,ir_verify.c,ir_dump.c}`, `src/backend/{arm64,x86_64,wasm}/*`, `tests/safec/trap/*` | All runtime trap tests reliably trap (SIGTRAP/abort/WASM trap) on OOB, null, div0, `INT_MIN/-1`, bad shift, unterminated string across ARM64, x86_64, WASM32, and JIT; valid programs pass differential tests vs `clang`. |
| **S2 — Unified Typed CFG + Fail-Closed Subset, Eval-Order, Casts, Libc, Formats & Callbacks** | `sc_cfg.c` (edge-split CFG + scope markers + `--dump-safec-cfg`); `sc_subset.c` (Rule 0 fail-closed allowlist, evaluation-order `order` rule, strict pointer casts, FAM rules, fn-ptr `fn-promise` & redeclaration consistency checks, variadic/`va_list` rules, no pointer-forging `void *`/unions, 104 banned libc fns, 470+ pure libc allowlist, `printf`/`scanf` checks, `_Private`, `restrict`/register checks, `callback(cb, user)` pairing, `__unsafe` tracking & `-Wunused-unsafe`). | `src/safec/{sc_cfg.c,sc_subset.c}`, `tests/safec/fail/subset_*` | All subset/cast/eval-order/FAM/redecl/banned-libc/format/callback negative tests rejected with accurate `[SCxxxx]` codes & fix notes; `-Wunused-unsafe` catches redundant `__unsafe` blocks; zero ASan/UBSan hits. |
| **S3 — Definite Initialization & Flow-Sensitive Nullability (`NULLSAFE`)** | `sc_init_null.c`: definite-init analysis + edge-sensitive nullability narrowing (`NarrowedVars`, `NarrowedMembers`, bool guards, aliases, member aliases, `&p` invalidation, Tarjan SCC callees-first non-null return inference, libc nullable returns, `readIsNullChecked` marking). | `src/safec/sc_init_null.c`, `tests/safec/{pass,fail}/null_*` | Uninitialized local reads & unchecked `_Nullable` derefs/arith/args/returns rejected; null-checked paths accepted; all `NULLSAFE.md` idioms + Lean nullability counterexamples verified. |
| **S4 — Ownership, Borrow Checker, Leaks, `_View`, `_Empties`, Owner-Out & `realloc`** | `sc_ownership.c`: full `Node` + `Fields` dataflow over `ScCfg`; `_Owned`, `_Owned_by(f)`, `malloc(dealloc, idx)`, `_Take`, borrow root invalidation, mutable call-argument aliasing, leak checks (locals, struct fields, `_Empties`, scope exit, overwrite), owner-out params (`T *_Owned _Nullable *p`), `realloc` failure revival, `_View` scalar tracking, `_Static`, `_Unchecked`, `_Until_next_call`. | `src/safec/sc_ownership.c`, `tests/safec/{pass,fail}/own_*` | All 17 `safe-c-lean/OWNERSHIP.md` counterexamples rejected; all 8 idioms (singly-linked list, growable vec, arena, parser view, realloc recovery, struct leak checks) accepted; Magma UAF/double-free CVE tests blocked at compile time. |
| **S5 — Static Bounds Prover (DBM), `__bounds_proven`, `_Pre(cond)` & Check Elision** | `sc_bounds_static.c`: sparse Difference-Bound Matrix (`x - y <= c`), ghost pointer offset/count vars, derived sums, loop widening, coupled count-group assignment check (`_Set`), `_Pre(cond)` verification at call sites and assumption in callees, `SC_EXPR_BOUNDS_PROVEN` check elision in `ir_build.c`. | `src/safec/sc_bounds_static.c`, `tests/safec/{pass,fail}/bounds_*` | `__bounds_proven` and `-fsafe-c-bounds=proven` reject unproven accesses with exact missing condition; proven hot loops emit **zero** `IR_TRAP` / bounds-check instructions (verified via `--dump-ir-opt` & `--dump-asm`). |
| **S6 — Tagged Unions, Typed Arena Pools & Cross-TU Link Checks** | `sc_tags.c` (`_Tagged_by`, `_When`, `Written` bit, exhaustive `switch`); pool rules H1–H5 (`_In_pool`, `_In_pool_of(p)`, `_Resets_pool`, `bytesStruct` view casts) in `sc_ownership.c`; `sc_contract.c` (hidden `__safec_sig_*` link-check symbols across Mach-O/ELF/COFF/WASM/built-in linkers/JIT). | `src/safec/{sc_tags.c,sc_contract.c}`, `tests/safec/{pass,fail,link}/*` | Tagged union & pool Lean counterexamples (`TAGGED.md`, `POOLS.md` H1–H5) rejected; `arena.h` & tagged union programs compile & run; mismatched multi-TU signatures fail to link (and match cleanly via shared header or `legacy` pragma). |
| **S7 — Concurrency Safety & Bundled Types Files** | `sc_threads.c`: global mutability ban (S5), strict lockset dataflow (`_Capability`, `_Guarded_by`, `_Requires`, `_Acquires`, `_Releases`, unlock-ends-borrows S4), `_Send` recursive ownership check (S1–S2), atomic/sync copy checks, signal handler allowlist; bundle core `include/zeus_safec_types/` headers (`zlib.h`, `sqlite3.h`, etc.) + test with `safe-c-std/` headers (`vec.h`, `arena.h`, `text.h`, `pool.h`, `result.h`, `mutex.h`, `thread.h`). | `src/safec/sc_threads.c`, `include/zeus_safec_types/*`, `tests/safec/{pass,fail}/thread_*` | All `THREADS.md` S1–S6 counterexamples rejected; lock/atomic/TLS/thread spawn-join idioms compile & run cleanly. |
| **S8 — Hardening, Upstream `safecc` Parity, Fuzzing, Safe C JIT, Benchmarks & Bootstrap** | Add `make test-safec` target; mirror upstream `safe-c` misuse, red-team `holes/`, `try/`, `safe-c-std` tests & Lean counterexamples (plus optional live differential check against `safecc` when installed); hostile Safe C fuzz harness under ASan+UBSan; `libzeus` Safe C JIT embedding tests (compile-time rejection + runtime trap safety + multi-context thread safety + 0 leaks); compile-speed & runtime overhead benchmark (`zeus -fsafe-c -O2` vs `zeus -O2` vs `clang -O2` / `safecc -O2` on proven vs runtime bounds); verify 3-stage `make bootstrap` fixpoint remains bit-identical. | `Makefile`, `scripts/test-safec.sh`, `tests/fuzz/fuzz_safec.c`, `tests/safec/jit/*`, `bench/bench_safec.sh` | `make check`, `make test`, `make test-safec`, `make test-san`, `make test-wasm`, `make test-x86_64`, `make fuzz` (0 crashes), upstream parity suite 100%, and `make bootstrap` (stage1 == stage2) all green. |

---

## 6. Comparison & Parity Matrix vs. Upstream `safe-c` (`safecc`)

Because upstream [safe-c-project/safe-c](https://github.com/safe-c-project/safe-c) underwent 9+ adversarial memory red-team rounds and 11+ thread red-team rounds to close subtle loopholes, Zeus's Safe C extension explicitly tracks parity, intentional differences, and architectural trade-offs against `safecc`:

### 6.1 Feature & Architecture Comparison

| Dimension | Upstream `safe-c` (`safecc`, Clang/LLVM fork) | Zeus Safe C (`zeus -fsafe-c`) |
|---|---|---|
| **Compiler footprint** | Multi-hundred-MB LLVM + Clang + MLIR/ClangIR fork | Single ~10 MB zero-dependency strict ISO C11 binary + `libzeus.a` |
| **Analysis IR architecture** | 4 IRs: Clang AST → Source CFG → MLIR/ClangIR (ownership) → LLVM IR (bounds/UBSan) | 2 IRs: Zeus AST → **1 unified arena-allocated Typed CFG** (`sc_cfg.c`) → Zeus SSA IR |
| **Compile speed (`-fsafe-c`)** | +30% to +110% over Clang (`-O2`); tens of ms per file (`-fsyntax-only`) | Single-digit ms per file (`-fsyntax-only`) |
| **In-process JIT (`libzeus`)** | Not supported (AOT only) | W^X in-process Safe C JIT and iOS-safe bytecode VM (no mutable global state, host FFI binding) |
| **Targets & Linkers** | LLVM backends + system `ld`/`lld` | ARM64 (macOS/Linux/Win), x86_64 (macOS/Linux/Win), RISC-V 64, WASM32/64, plus built-in Mach-O/ELF/COFF/WASM linkers |
| **Cross-TU link check** | Hidden marker symbols (`__safec_type_differs...`); known open hole if function & marker come from two different shared libs | Hidden contract symbols (`__safec_sig_*`); Zeus's built-in linkers can verify same-object/same-library provenance |
| **`_Take(lv)` portability** | `__builtin_safec_take(lv)` in `safecc`, GNU statement-expression fallback elsewhere | `__builtin_safec_take(lv)` built directly into Zeus; strict-C11-clean `(lv) = 0` fallback on Clang/GCC |
| **Library contracts** | `#pragma clang safe_c types` headers + Clang YAML APINotes (`safec-libc*.apinotes`) | `#pragma clang safe_c types` headers + built-in libc contract table in `sc_types.c` + `-fsafe-c-contracts=<file.h>` |
| **Safe C++ (`-fsafe-cxx`)** | Supported | Explicit non-goal (Zeus targets ISO C11) |
| **Inline assembly / Blocks / VLAs / `_BitInt` / `_Complex`** | Partially checked or refused (`SemaSafeCAsm.cpp`, etc.) | Excluded by Zeus's ISO C11 scope (`__STDC_NO_VLA__=1`, `__STDC_NO_COMPLEX__=1`); fail-closed rejected under `-fsafe-c` |
| **Migration / IDE tooling (`SafeCInferBounds`, SSAF, `clangd`)** | Included in LLVM/Clang fork | Built-in `zeus --lsp` and `--diag-format=json`; inference migration tool not included |

### 6.2 Parity Verification Targets Against Upstream `safecc`
In **S8**, Zeus maintains a parity harness (`scripts/test-safec.sh`, auto-detecting `SAFECC` when installed) verifying:
1. **Zero soundness regressions vs. `safecc`:** Every negative case mirrored from upstream `safe-c`'s `try/`, `safe-c-std/misuse/`, `holes/` red-team rounds, and `safe-c-lean/*Holes.lean` is rejected by `zeus -fsafe-c` (0 false accepts).
2. **Idiom acceptance parity:** Upstream `safe-c-std/` headers (`vec.h`, `text.h`, `map.h`, `arena.h`, `pool.h`, `result.h`, `mutex.h`, `thread.h`, `file.h`, `args.h`, `json.h`) and Safe C test programs compile and pass runtime tests under `zeus -fsafe-c`.
3. **Trap parity:** Out-of-bounds, null-field, integer-UB, and unterminated-string tests trap across ARM64, x86_64, WASM32/64, and JIT.
4. **Performance comparison:** Side-by-side compile-speed and runtime benchmarks (`zeus -O2`, `zeus -fsafe-c -O2`, `zeus -fsafe-c -fsafe-c-bounds=proven -O2`, `clang -O2`, and optional `safecc -O2`).

### 6.3 Live Differential Parity Results vs. Upstream `safecc` (`safe-c-v0.5.28`)
Running `scripts/test-safec.sh` against the macOS arm64 release of `safecc` (`Safe C 0.5.28`, commit `d63276db`):
- **Negative & Adversarial Suites (`tests/safec/fail/` + `tests/safec/holes/`):** All baseline `safe-c` negative and adversarial tests are rejected by Zeus (`0` false accepts vs. `safecc`), with 17 cases intentionally stricter in Zeus.
- **Root-Cause Soundness Gaps Closed During Live Parity Audit:**
  1. `_Take(lv)` requires `lv` to be `_Nullable` (`[SC0023]`, `fail/92_take_nonnull.c`).
  2. Partial sub-member writes to tagged-union struct members (`s.u.pair.lhs = x` before writing the whole member `s.u.pair`) are rejected (`[SC0040]`, `fail/93_tag_submember_unwritten.c`).
  3. Non-pure function calls invalidate pointer-rooted tagged-union state (`p->tag`, `fail/94_tag_ptr_call_invalidation.c`).
  4. `__attribute__((malloc))` on user-defined functions outside `__unsafe` is rejected (`[SC0047]`, `fail/95_malloc_attr_on_def.c`).
  5. Direct field access on `_Capability` lock structs outside `__unsafe` is rejected (`[SC0027]`, `fail/96_capability_field_access.c`).
  6. Non-pure function calls invalidate DBM static-bounds facts on struct fields (`DBMV_MEMBER`) and address-taken locals (`fail/97_dbm_call_clobbers_member.c`).
  7. Passing stack-rooted pointers to `callback(cb, user)` without `_Noescape` is rejected (`[SC0011]`, `fail/98_callback_stack_escape.c`).
  8. Passing a mutable pointer `&s` to a non-`_Empties` callee clears `s`'s `empty_mask` so early returns without teardown are caught as leaks (`[SC0004]`, `fail/99_mut_call_may_populate_owned.c`).
- **Documented Intentional Zeus vs. `safecc` Differences:**
  - *Zeus strictly rejects (17 cases accepted by `safecc` 0.5.28):* empty inline `__asm__` (`fail/05`), unsequenced sibling calls (`fail/08`), pointer-to-integer casts (`fail/09`), unused variadic definitions (`fail/14`), deref immediately after `free(_Take(p))` (`fail/29`, caught as both `[SC0020]` null deref and `[SC0001]` UAF), unknown `__attribute__` (`fail/60`), `register` storage class (`fail/62`), `__builtin_memcpy` (`fail/64`), `alloc_size` redeclaration mismatch (`fail/76`), defining `__builtin_*` (`fail/83`), arithmetic overflow expressions inside `__counted_by(a * b)` (`holes/h09`), unrelated pointer subtraction/comparison (`holes/h10`, `h10b`), mutating `__null_terminated` string elements (`holes/h15`), and `memset` over tagged-union or `_Private` structs (`holes/h19`, `h20`).
  - *Clang-only pool allocator convention:* `safecc` recognizes typed-pool allocators only via raw `void *_In_pool` + `alloc_size` functions (as in `arena.h`), whereas Zeus also recognizes typed `T *_In_pool` arena helper functions (`pass/08_safec_containers_arena.c`, `pass/std_compat.c`). All baseline `pass/` suites (`01`–`07`, including `07_safec_json_dom.c`) compile with zero errors under both `zeus -fsafe-c` and `safecc`.

---

## 7. Safe C vs. Rust: Exact Safety Scorecard & Fundamental Limits

Assuming a codebase is compiled with `zeus -fsafe-c`, keeps `__unsafe` minimal and audited, and uses accurate `types` files for external C libraries:

### 7.1 Bug-Class Safety Scorecard

| Vulnerability / Safety Property | Safe Rust | Zeus Safe C (`-fsafe-c`) | Practical Assessment |
|---|---|---|---|
| **Out-of-bounds read/write (buffer overflow/underflow)** | Runtime bounds check (panic; elided when optimizer proves) | Runtime bounds check (trap) **or** mandatory compile-time proof (`__bounds_proven` + `_Pre`) | **Equal—and `__bounds_proven` + `_Pre` is strictly stronger than Rust's runtime-only slice indexing** (rejects unproven indexes at compile time with 0% runtime cost). |
| **Use-after-free & Double-free** | Compile time (ownership + borrow checker) | Compile time (`_Owned`, `_Owned_by(f)`, `_Take`, root invalidation, leak checks) | **Equal** for single-owner trees, slices, vectors, and arenas (100% caught on Juliet CWE-415/416 & Magma CVEs). |
| **Dangling stack pointers** | Compile time (lifetimes) | Compile time (scope-end borrow kill + return-root check) | **Equal**. |
| **Null pointer dereference** | Compile time (`Option<T>` / non-null `&T`) | Compile time (`_Nonnull` default + `_Nullable` flow narrowing) + runtime null trap on unset fields/arrays/globals (`readIsNullChecked`) | **~Equal in safety** (fields/arrays trap at runtime on zero-initialized `_Nonnull` slots instead of requiring compile-time constructors). |
| **Uninitialized memory reads** | Compile time (definite init + constructors) | Compile time (definite init for locals) + zero-init locals & zeroed `malloc` | **Equal for locals**; zero-fill defense for heap (note: `realloc` from unchecked external libs can still carry stale bytes). |
| **Type confusion / invalid casts / union punning** | Compile time (no unchecked casts, tagged `enum`) | Compile time (strict cast rules, no pointer unions, `_Tagged_by`/`_When` + exhaustive `switch`) | **Equal**. |
| **Integer UB (div0, `INT_MIN/-1`, bad shift, overflow)** | Panic on div0/shift; wrap in release / panic in debug | Trap on div0, `INT_MIN/-1`, bad shift, float-to-int overflow; wrapping signed overflow | **Equal to Rust release builds**. |
| **Format string vulnerabilities (`printf`/`scanf`)** | Compile time (`format!` macro) | Compile time (literal format, no `%n`, `__null_terminated` `%s`, `scanf` type/width checks) | **Equal**. |
| **Memory leaks** | Allowed (safe Rust does not prevent leaks!) | **Compile-time error** for `_Owned` locals, struct fields, and `_Empties` (unless explicitly discarded via `(void)_Take(p)`) | **Safe C is stricter than Rust** on single-owner leaks (still allows leaks via cycles in `__unsafe` or explicit discard). |
| **Data races & thread safety** | Compile time (`Send`/`Sync` traits, `Mutex<T>`, `Arc<T>`, scoped threads) | Compile time (no plain mutable globals, `_Guarded_by` locksets, `_Send` ownership transfer, atomics) | **~85% of Rust** (strong on globals, locks, and spawn transfer; weaker on complex lock-in-struct & shared-ownership concurrency). |

**Overall Security Verdict:** For eliminating memory-corruption CVEs (OOB, UAF, double-free, null deref, uninit reads, type confusion, format strings, and basic data races) while preserving 100% C ABI and zero GC, **properly used Safe C reaches ~90–95% of Rust's practical memory-safety guarantees**.

### 7.2 What Is Fundamentally Harder or Not Doable in Portable C (Where Rust Still Wins)

These gaps stem from **fundamental properties of ISO C** rather than missing compiler passes—closing them would require turning C into a non-C language (like Circle/P3390 or Rust itself):

1. **First-Class Lifetimes in Structs & Multi-Lifetime Signatures (`struct S<'a, 'b>`)**
   - *Rust:* Any struct, iterator, or `Vec<&'a T>` can hold arbitrary borrows with named lifetime relationships (`'a: 'b`), return borrows tied to *any* specific parameter, and split mutable borrows across disjoint struct fields (`&mut s.a, &mut s.b`).
   - *Safe C:* Non-`_View` structs cannot store borrows; `_View` structs live only in locals and by-value parameters; a returned borrow defaults to the *first* borrowed parameter; invalidation is coarse (per root, not per disjoint field path).
   - *Workaround in Safe C:* Use **integer indices into a `VEC`/`pool.h`**, **typed arena pools (`_In_pool`)**, or **`_Unchecked` + `__unsafe`** for graphs, doubly-linked lists, and parent back-pointers.
2. **Automatic Deterministic Cleanup (RAII / `Drop`)**
   - *Rust:* Compiler inserts `drop()` and unlocks `MutexGuard` automatically on every `return`, `break`, `?`, and unwind.
   - *Safe C:* C has no destructors. Safe C **catches** forgotten frees and forgotten unlocks at compile time, but programmers must still manually write cleanup (`free(_Take(...))`, `mutex_unlock(...)`) on every early-exit path.
3. **Generics, Traits & Safe Shared Ownership (`Mutex<T>`, `Arc<T>`, `Rc<T>`, `Weak<T>`, `RefCell<T>`)**
   - *Rust:* `Mutex<T>` physically wraps `T` (data is syntactically unreachable without locking); `Arc<T>`/`Rc<T>`/`Weak<T>` provide safe shared ownership; `Send`/`Sync` compose automatically over generic types.
   - *Safe C:* No generics—containers are header macros (`vec.h`, `map.h`); locks live *beside* data (`_Guarded_by(lock)`) rather than wrapping it; there is **no safe `Arc`/`Rc` shared-ownership primitive**; and lockset analysis does not handle dynamic locks embedded in heap structs or verify that a pointer and its `__counted_by` count share the same lock.
4. **Mandatory Constructors & Uninhabited Invalid States**
   - *Rust:* You cannot construct a struct with a `NonNull<T>` field zeroed out; private fields + constructors enforce arbitrary invariants before any value exists.
   - *Safe C:* `calloc` and `{0}` zero-initialize `_Nonnull` pointer fields/arrays, so Safe C relies on a **runtime null trap** on reads (`readIsNullChecked`) rather than compile-time construction proof.
5. **Single Composed Whole-Language Soundness Proof**
   - *Rust:* One unified type/ownership calculus (`RustBelt`) covering the entire safe subset compositionally.
   - *Safe C:* 46 rules proven across *separate* small Lean 4 models (core, ownership, tags, pools, threads), not yet one unified composed proof. Cross-feature interactions (especially concurrency + pointers + external library `types` files) require continuous adversarial red-teaming and fuzzing.
6. **Recoverable Unwinding / Panic Semantics**
   - *Rust:* Thread-local unwinding runs destructors (`Drop`) and poisons mutexes cleanly.
   - *Safe C:* Runtime bounds/null/UB failures immediately trap/abort the process (`BRK`/`UD2`/WASM `unreachable`).

---

## 8. Key Engineering Risks & Mitigations

| Risk / Footgun | Mitigation |
|---|---|
| **`-O0` streaming paths bypass whole-TU AST analyses** (`zeus_parse_streaming` → `ir_native_stream_cb` in `src/api/zeus.c`) | Gate all streaming paths on `(ctx->safec_flags & ZEUS_SAFEC_ENABLE) == 0u`. Safe C always parses full AST, runs `src/safec/`, and lowers via hardened `ir_build.c`. Plain C11 `-O0` speed stays untouched. |
| **Forward references in `__counted_by(n)` / `_Pre(cond)`** (parameter `p` appears before `n`) | Store raw token range during parameter/struct parsing; resolve count/precondition expressions right after the parameter list `)` or struct body `}` closes, when all sibling params/fields exist in scope. |
| **MacOS/Linux system header compatibility under `-fsafe-c`** (glibc inline `<bits/stdio.h>`, `<ctype.h>` table macros, Apple `<_bounds.h>`) | Mirror `safec.h`'s `#define __NO_CTYPE 1` / `__NO_INLINE__ 1` guards on non-Apple libc, honor `ZEUS_FILE_SYSTEM` to trust system headers without rejecting their internal macros/casts, and ship builtin libc contracts in `sc_types.c`. |
| **Optimizer removing safety traps or exploiting signed-overflow UB** | Model `IR_TRAP` as a side-effecting terminator (never dead-code eliminated unless unreachable by constant branch); audit `opt_constfold.c` and `opt_loop.c` so Safe C mode preserves two's-complement wrapping on signed integer arithmetic. |
| **Wide local pointer `sizeof(p)` & `&p` semantics** | Match `safecc`: `sizeof(local_wide_ptr)` warns and reflects wide representation (or `__single` for 8B); taking `&p` of a local wide pointer where a thin pointer slot is expected emits `address-of-wide-local` suggesting `__single`. |
| **Quadratic blowup in DBM / CFG fixpoint on giant functions** | Cap DBM active variable table per function (e.g., 256 vars, falling back gracefully to unproven rather than hanging); bound worklist iterations with widening so every pass stays near-linear and sub-millisecond on typical C files. |
| **Memory leaks / global state in `libzeus`** | Allocate all `ScCfg`, DBM tables, ownership states, and metadata strictly from `ctx->func_arena` / `ctx->session_arena` (or scoped arenas freed on every exit path). Verify with `make test-san` + multi-threaded `libzeus` Safe C JIT test. |
| **Error quality & false positives** | Follow Safe C's golden rule for diagnostics: every error prints `[SCxxxx]`, states *why* the construct is unsafe, and prints a concrete safe rewrite note (never suggest `__unsafe` first). |

---

## 9. Verification Strategy

1. **Lean Counterexample & Upstream `safe-c` Red-Team Mirror Suite (`tests/safec/fail/`):** Port counterexamples from `safe-c-lean/{Holes,OwnHoles,OutHoles,LeakHoles,LockHoles,TagHoles,PoolHoles,ThreadHoles,Family}.lean` plus representative cases from upstream `safe-c`'s `safe-c-std/misuse/`, `try/`, and `holes/` red-team rounds into C test cases and assert `zeus -fsafe-c` rejects 100% of them with the expected `[SCxxxx]` error code (0 false accepts).
2. **Idiom, `safe-c-std/` & Strict C11 Erasure Pass Suite (`tests/safec/pass/`):** Verify `vec.h`, `text.h`, `map.h`, `arena.h`, `pool.h`, `result.h`, `mutex.h`, `thread.h`, singly-linked lists, tagged-union interpreters, flexible array members, `_Pre`-checked parsers, `__bounds_proven` hot loops, and the exhaustive 76-macro `<safec.h>` strict-C11 erasure test (`29_safec_h_strict_c11_erasure.c`) compile cleanly and match `clang` output under differential testing (`-O0`, `-O1`, `-O2`, JIT and AOT).
3. **Optional Live Upstream `safecc` Differential Mode (`SAFECC=/path/to/safecc`):** When `safecc` is available on the host, compare accept/reject verdicts and runtime outputs side by side across `tests/safec/` to catch any parity drift automatically.
4. **Runtime Trap Suite (`tests/safec/trap/`):** Run compiled Safe C binaries (ARM64 native, x86_64 Rosetta/Linux, WASM32 `wasmtime`/`node`, and in-process JIT via `fork()`) and assert every bad access (OOB, null field, div0, `INT_MIN/-1`, shift ≥ width, float-to-int overflow, unterminated string) terminates with a trap rather than executing UB.
5. **Cross-TU Link-Check Suite (`tests/safec/link/`):** Verify signature mismatch (different `__counted_by`, `_Owned` vs borrow, `_Nullable` vs `_Nonnull`, struct field change, `_Pre` mismatch) fails linking, while matching headers and `#pragma clang safe_c legacy` headers link and run cleanly.
6. **Sanitizers, Fuzzing & Self-Hosting:** `make check`, `make test`, `make test-safec`, `make test-san` (ASan+UBSan, 0 leaks), `make fuzz` (including hostile malformed Safe C annotations/pragmas/deep nesting), and `make bootstrap` (3-stage fixpoint byte-for-byte identical).
