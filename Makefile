.PHONY: all help build build-release build-san wasm check install uninstall test test-unit test-diag test-cpp-diff test-diff test-abi test-abi-fuzz test-simd test-torture test-opt-sound test-lldb test-jit test-interp test-repl test-c23 test-ubsan test-lsp test-dap test-debug test-oss test-oss-tier2 test-oss-tier3 test-oss-tier4 test-oss-win test-oss-wasm test-safec test-linux test-riscv64 test-win test-wasm test-wasm-selfhost test-x86_64 test-all-os test-sister-repos test-san test-valgrind test-security test-matrix test-oracles test-realworld test-scaling test-zedpl-parity test-hostile-inputs sdk coverage fuzz fuzz-csmith fuzz-libfuzzer fuzz-interp-sandbox bench bench-runtime bootstrap bootstrap-ddc doctor clean

ROOT := $(shell pwd)
BUILD_DIR := $(ROOT)/build
CC ?= cc
PREFIX ?= /usr/local
DESTDIR ?=
ZEUS_VERSION := $(shell grep ZEUS_VERSION_STRING "$(ROOT)/include/zeus.h" | cut -d'"' -f2)
ifeq ($(shell uname -s),Darwin)
export MACOSX_DEPLOYMENT_TARGET ?= 15.0
endif

all: build

help:
	@echo "zeus Makefile targets"
	@echo ""
	@echo "Build & Diagnostics:"
	@echo "  make build                 Build debug binary (build/zeus) & static library (build/libzeus.a)"
	@echo "  make build-release         Build optimized release binary (-O2)"
	@echo "  make build-san             Build with AddressSanitizer + UndefinedBehaviorSanitizer"
	@echo "  make wasm                  Build libzeus + zeus CLI to WebAssembly via emcc (build/wasm/zeus.{js,wasm})"
	@echo "  make check                 Strict C11 warning & sanitizer compile check (0 warnings)"
	@echo "  make doctor                Check host toolchain, linkers, WASM runtimes & environment"
	@echo "  make install               Install zeus, libzeus.a, headers, libzeus.pc, and zeus.1 to $(PREFIX)"
	@echo "  make clean                 Remove build/ artifacts"
	@echo ""
	@echo "Verification & Testing:"
	@echo "  make test                  Run full test suite (unit + diff + ABI + JIT)"
	@echo "  make test-unit             Run deterministic C unit tests (core, CPP, parser, IR, encoders)"
	@echo "  make test-cpp-diff         Run differential preprocessor (-E) tests vs clang -E"
	@echo "  make test-diff             Run differential tests: ZEUS (JIT & AOT, -O0/-O1/-O2/-Os) vs clang"
	@echo "  make test-abi              Run cross-compiler ABI interop tests (clang <-> zeus)"
	@echo "  make test-abi-fuzz         Run automated >=200-signature ABI fuzzer (arm64 + x86_64 Rosetta 2)"
	@echo "  make test-simd             Run target SIMD intrinsic tests (<arm_neon.h>, <immintrin.h>, Safe C, codegen)"
	@echo "  make test-torture          Run ISO C11 N1570 & Preprocessor edge-case torture suite"
	@echo "  make test-opt-sound        Run Alive2-style optimizer soundness & -O2 vs -O2 -g invariance checks"
	@echo "  make test-lldb             Run real lldb --batch semantic debug-info oracle (-O0 -g & -O2 -g)"
	@echo "  make test-jit              Run libzeus embedding, W^X JIT, host FFI & error recovery tests"
	@echo "  make test-interp           Run iOS-safe zero-JIT SSA-IR bytecode interpreter tests"
	@echo "  make test-repl             Run embeddable ZeusRepl + interactive PTY/pipe TUI tests"
	@echo "  make test-c23              Run opt-in ISO C23 (-std=c23) differential, interp, JIT & sandbox tests"
	@echo "  make test-ubsan            Run built-in SSA UBSan (-fsanitize=undefined) tests (AOT, JIT, interp, xtarget)"
	@echo "  make test-lsp              Run zero-dep Language Server (zeus --lsp) + --diag-format=json tests"
	@echo "  make test-dap              Run zero-ptrace bytecode Debug Adapter (zeus --dap) tests"
	@echo "  make test-debug            Run interactive CLI debugger (zeus --debug) E2E tests"
	@echo "  make test-oss              Run real-world OSS gauntlet (cJSON, zlib, stb, Lua 5.4, SQLite 3)"
	@echo "  make test-oss-tier2        Run Tier-2 giant OSS gauntlet (xxHash, zstd, libpng, hiredis, QuickJS, mbedTLS, libuv)"
	@echo "  make test-oss-tier3        Run Tier-3 drop-in CC=zeus upstream build-system gauntlet (zlib, Lua 5.4, zstd, Git 2.47)"
	@echo "  make test-oss-tier4        Run Tier-4 deep-surface OSS & ThinLTO gauntlet (QBE, PCRE2, XZ, OpenLibm, MicroPython, -flto)"
	@echo "  make sdk                   Build & verify self-contained libzeus embeddable SDK in build/sdk/"
	@echo "  make test-safec            Run Safe C extension tests (pass, fail parity, traps, link, JIT)"
	@echo "  make test-linux            Run live ARM64 Linux ELF + JIT E2E tests over SSH (LINUX_SSH=...)"
	@echo "  make test-riscv64          Run RISC-V 64-bit (riscv64-linux) corpus, ABI, elf_link, JIT & OSS tests (qemu-riscv64)"
	@echo "  make test-win              Run live ARM64 Windows COFF + JIT E2E tests over SSH (WIN_SSH=...)"
	@echo "  make test-oss-win          Run all 6 Windows OSS corpora (cJSON, zlib, stb, Lua 5.4/5.5.1, SQLite 3) on Windows ARM64"
	@echo "  make test-oss-wasm         Run real-world OSS gauntlet on wasm32 & wasm64 (cJSON, zlib, Lua 5.4, zstd, SQLite 3)"
	@echo "  make test-wasm             Run WASM32 emission & execution tests (wasmtime / node)"
	@echo "  make test-wasm-selfhost    Compile core ZEUS modules & full libzeus via zeus --target=wasm32"
	@echo "  make test-x86_64           Run x86_64 Mach-O (Rosetta 2 diff + ABI) & Linux ELF tests"
	@echo "  make test-all-os           Run unified multi-OS verification matrix (macOS, x86_64, WASM, Linux, RV64, Win)"
	@echo "  make test-sister-repos     Run pure CC=zeus CI matrix on sister repos (kyte/{kui,kterm}, atlas) across macOS/Linux/Win"
	@echo "  make test-san              Run full test suite under ASan + UBSan (zero UB, zero leaks)"
	@echo "  make test-valgrind         Run Valgrind memcheck suite + 5 arena negative controls (Linux or VALGRIND_MB_VM=...)"
	@echo "  make test-security         Run TSan (0 races), DoS caps, W^X/veneer/leak soak & reproducible builds"
	@echo "  make test-matrix           Run pairwise flag-matrix verification across opt/debug/warn/safec/exec"
	@echo "  make test-oracles          Run external structural oracles (dwarfdump, otool, codesign, objdump, wasm)"
	@echo "  make test-realworld        Run read-only snapshot stress tests on available local real-world C11 repos"
	@echo "  make test-scaling          Run 1x -> 8x algorithmic compile-time scaling gate (<=10.5x)"
	@echo "  make test-zedpl-parity     Run cross-backend edge-case & ABI parity matrix (AOT/JIT/interp/WASM32)"
	@echo "  make test-hostile-inputs   Run 500+ malformed C/CPP/object/archive inputs under ASan+UBSan"
	@echo "  make coverage              Build MODE=cov, run full suite, generate llvm-cov HTML & hotspot reports"
	@echo ""
	@echo "Fuzzing, Benchmarks & Self-Hosting:"
	@echo "  make fuzz                  Run hostile C source & multi-target diff fuzzers (FUZZ_ITERS=10000)"
	@echo "  make fuzz-csmith           Run automated Csmith multi-backend differential fuzzer + delta reducer"
	@echo "  make fuzz-libfuzzer        Run 3 coverage-guided libFuzzer targets (C11, Safe C, Linkers) under ASan+UBSan"
	@echo "  make bench                 Benchmark compile speed (LOC/s, JIT us) & codegen vs clang"
	@echo "  make bootstrap             Run 3-stage self-hosting fixpoint test (stage1 == stage2)"
	@echo "  make bootstrap-ddc         Run cross-directory 3-stage bootstrap fixpoint + Diverse Double-Compiling"
	@echo ""
	@echo "Common env overrides: CC=cc OPT=O1 TARGET=arm64-darwin FUZZ_ITERS=10000 LINUX_SSH=user@host WIN_SSH=user@host"

# ---------------------------------------------------------------------------
# Build & Diagnostics
# ---------------------------------------------------------------------------

build:
	MODE=debug CC="$(CC)" bash "$(ROOT)/scripts/build.sh"

build-release:
	MODE=release CC="$(CC)" bash "$(ROOT)/scripts/build.sh"

build-san:
	MODE=san CC="$(CC)" bash "$(ROOT)/scripts/build.sh"

wasm:
	JOBS="$(or $(JOBS),8)" bash "$(ROOT)/scripts/build-wasm.sh"

check:
	bash "$(ROOT)/scripts/check.sh"

doctor:
	bash "$(ROOT)/scripts/doctor.sh"

clean:
	rm -rf "$(BUILD_DIR)"

install: build-release
	mkdir -p "$(DESTDIR)$(PREFIX)/bin"
	mkdir -p "$(DESTDIR)$(PREFIX)/lib/pkgconfig"
	mkdir -p "$(DESTDIR)$(PREFIX)/include/zeus_builtin"
	mkdir -p "$(DESTDIR)$(PREFIX)/share/man/man1"
	cp "$(BUILD_DIR)/release/zeus" "$(DESTDIR)$(PREFIX)/bin/zeus"
	chmod 755 "$(DESTDIR)$(PREFIX)/bin/zeus"
	cp "$(BUILD_DIR)/release/libzeus.a" "$(DESTDIR)$(PREFIX)/lib/libzeus.a"
	cp "$(BUILD_DIR)/release/libzeus_interp.a" "$(DESTDIR)$(PREFIX)/lib/libzeus_interp.a"
	cp "$(BUILD_DIR)/release/libzeus_vm.a" "$(DESTDIR)$(PREFIX)/lib/libzeus_vm.a"
	cp "$(ROOT)/include/zeus.h" "$(DESTDIR)$(PREFIX)/include/zeus.h"
	cp "$(ROOT)/include/zeus_repl.h" "$(DESTDIR)$(PREFIX)/include/zeus_repl.h"
	cp "$(ROOT)/include/zeus_builtin/"*.h "$(DESTDIR)$(PREFIX)/include/zeus_builtin/"
	rm -rf "$(DESTDIR)$(PREFIX)/include/zeus_wasi"
	cp -R "$(ROOT)/include/zeus_wasi" "$(DESTDIR)$(PREFIX)/include/zeus_wasi"
	cp "$(ROOT)/docs/zeus.1" "$(DESTDIR)$(PREFIX)/share/man/man1/zeus.1"
	printf '%s\n' \
		'prefix=$(PREFIX)' \
		'exec_prefix=$${prefix}' \
		'libdir=$${exec_prefix}/lib' \
		'includedir=$${prefix}/include' \
		'' \
		'Name: libzeus' \
		'Description: Fast, optimizing, embeddable ISO C11 compiler and in-process JIT library' \
		'URL: https://zeuslang.org' \
		'Version: $(ZEUS_VERSION)' \
		'Libs: -L$${libdir} -lzeus' \
		'Libs.private: -lm -lpthread' \
		'Cflags: -I$${includedir}' \
		> "$(DESTDIR)$(PREFIX)/lib/pkgconfig/libzeus.pc"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/zeus"
	rm -f "$(DESTDIR)$(PREFIX)/lib/libzeus.a"
	rm -f "$(DESTDIR)$(PREFIX)/lib/libzeus_interp.a"
	rm -f "$(DESTDIR)$(PREFIX)/lib/libzeus_vm.a"
	rm -f "$(DESTDIR)$(PREFIX)/include/zeus.h"
	rm -f "$(DESTDIR)$(PREFIX)/include/zeus_repl.h"
	rm -rf "$(DESTDIR)$(PREFIX)/include/zeus_builtin"
	rm -rf "$(DESTDIR)$(PREFIX)/include/zeus_wasi"
	rm -f "$(DESTDIR)$(PREFIX)/lib/pkgconfig/libzeus.pc"
	rm -f "$(DESTDIR)$(PREFIX)/share/man/man1/zeus.1"

# ---------------------------------------------------------------------------
# Verification & Testing
# ---------------------------------------------------------------------------

test: test-unit test-diag test-diff test-abi test-simd test-jit

test-simd: build-release
	bash "$(ROOT)/scripts/test-simd.sh"

test-unit: build
	bash "$(ROOT)/scripts/test-unit.sh"

test-diag: build
	bash "$(ROOT)/scripts/test-diag.sh"

test-cpp-diff: build
	bash "$(ROOT)/scripts/test-cpp-diff.sh"

test-diff: build
	OPT="$(or $(OPT),all)" bash "$(ROOT)/scripts/test-diff.sh"

test-abi: build
	bash "$(ROOT)/scripts/test-abi.sh"

test-abi-fuzz: build
	bash "$(ROOT)/scripts/test-abi-fuzz.sh"

test-torture: build
	bash "$(ROOT)/scripts/test-torture.sh"

test-opt-sound: build
	bash "$(ROOT)/scripts/test-opt-sound.sh"

test-lldb: build
	bash "$(ROOT)/scripts/test-lldb.sh"

test-jit: build
	bash "$(ROOT)/scripts/test-jit.sh"

test-oss: build-release
	bash "$(ROOT)/scripts/test-oss.sh"

test-oss-tier2: build-release
	bash "$(ROOT)/scripts/test-oss-tier2.sh"

test-oss-tier3: build-release
	bash "$(ROOT)/scripts/test-oss-tier3.sh"

test-oss-tier4: build-release
	bash "$(ROOT)/scripts/test-oss-tier4.sh"

test-interp: build
	bash "$(ROOT)/scripts/test-interp.sh"

test-repl: build
	bash "$(ROOT)/scripts/test-repl.sh"

test-c23: build
	bash "$(ROOT)/scripts/test-c23.sh"

test-ubsan: build
	bash "$(ROOT)/scripts/test-ubsan.sh"

test-lsp: build build-san
	bash "$(ROOT)/scripts/test-lsp.sh"

test-dap: build build-san
	bash "$(ROOT)/scripts/test-dap.sh"

test-debug: build build-san
	bash "$(ROOT)/scripts/test-debug.sh"

sdk: build-release
	bash "$(ROOT)/scripts/build-sdk.sh"

test-safec: build
	SAFECC="$(SAFECC)" bash "$(ROOT)/scripts/test-safec.sh"

test-linux: build
	LINUX_SSH="$(LINUX_SSH)" bash "$(ROOT)/scripts/test-linux.sh"

test-riscv64: build
	LINUX_SSH="$(LINUX_SSH)" bash "$(ROOT)/scripts/test-riscv64.sh"

test-win: build
	WIN_SSH="$(WIN_SSH)" bash "$(ROOT)/scripts/test-win.sh"

test-oss-win:
	PHASE="$(or $(PHASE),all)" bash "$(ROOT)/scripts/test-oss-win.sh"

test-oss-wasm: build-release
	bash "$(ROOT)/scripts/test-oss-wasm.sh"

test-wasm: build
	bash "$(ROOT)/scripts/test-wasm.sh"

test-wasm-selfhost: build-release
	bash "$(ROOT)/scripts/test-wasm-selfhost.sh"

test-x86_64: build
	bash "$(ROOT)/scripts/test-x86_64.sh"

test-all-os:
	bash "$(ROOT)/scripts/test-all-os.sh" $(ALL_OS_FLAGS)

test-sister-repos:
	bash "$(ROOT)/scripts/test-sister-repos.sh" $(SISTER_FLAGS)

test-san: build-san
	bash "$(ROOT)/scripts/test-san.sh"

test-valgrind:
	bash "$(ROOT)/scripts/test-valgrind.sh"

test-security: build-release build-san
	bash "$(ROOT)/scripts/test-security.sh"

test-matrix: build-san
	bash "$(ROOT)/scripts/test-matrix.sh"

test-oracles: build-san
	bash "$(ROOT)/scripts/test-oracles.sh"

test-realworld: build-san
	bash "$(ROOT)/scripts/test-realworld.sh"

test-scaling: build-release
	bash "$(ROOT)/scripts/test-scaling.sh"

test-zedpl-parity: build-release
	bash "$(ROOT)/scripts/test-zedpl-parity.sh"

test-hostile-inputs: build-san
	bash "$(ROOT)/scripts/test-hostile-inputs.sh"

coverage:
	bash "$(ROOT)/scripts/coverage.sh"

# ---------------------------------------------------------------------------
# Fuzzing, Benchmarks & Self-Hosting
# ---------------------------------------------------------------------------

fuzz: build-san
	FUZZ_ITERS="$(or $(FUZZ_ITERS),10000)" bash "$(ROOT)/scripts/fuzz.sh"

fuzz-csmith: build-release
	CSMT_COUNT="$(or $(CSMT_COUNT),50)" bash "$(ROOT)/scripts/fuzz-csmith.sh"

fuzz-interp-sandbox: build-san
	mkdir -p "$(BUILD_DIR)/san/fuzz"
	$(CC) -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
		-I"$(ROOT)/include" "$(ROOT)/tests/fuzz/fuzz_interp_sandbox.c" "$(BUILD_DIR)/san/libzeus.a" -lm -lpthread \
		-o "$(BUILD_DIR)/san/fuzz/fuzz_interp_sandbox"
	ASAN_OPTIONS="abort_on_error=1:halt_on_error=1" "$(BUILD_DIR)/san/fuzz/fuzz_interp_sandbox" "$(or $(FUZZ_ITERS),10000)"

fuzz-libfuzzer:
	bash "$(ROOT)/scripts/fuzz-libfuzzer.sh"

bench: build-release
	bash "$(ROOT)/scripts/bench.sh"

bench-runtime: build-release
	bash "$(ROOT)/scripts/bench-runtime.sh"

bootstrap: build-release
	bash "$(ROOT)/scripts/bootstrap.sh"

bootstrap-ddc:
	bash "$(ROOT)/scripts/test-bootstrap-ddc.sh"
