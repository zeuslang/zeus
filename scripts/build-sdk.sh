#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK_DIR="${ROOT}/build/sdk"
VERIFY_DIR="${ROOT}/build/sdk_verify"

echo "[sdk] 1/6 Building release libzeus.a, libzeus_interp.a & libzeus_vm.a..."
JOBS="${JOBS:-8}" MODE=release bash "${ROOT}/scripts/build.sh"

echo "[sdk] 2/6 Staging self-contained SDK tree in build/sdk/..."
rm -rf "${SDK_DIR}" "${VERIFY_DIR}"
mkdir -p "${SDK_DIR}/include/zeus_builtin" "${SDK_DIR}/lib" "${SDK_DIR}/examples" "${SDK_DIR}/bindings" "${VERIFY_DIR}"

cp "${ROOT}/include/zeus.h" "${SDK_DIR}/include/zeus.h"
cp "${ROOT}/include/zeus_repl.h" "${SDK_DIR}/include/zeus_repl.h"
cp "${ROOT}/include/zeus_builtin/"*.h "${SDK_DIR}/include/zeus_builtin/"
cp "${ROOT}/build/release/libzeus.a" "${SDK_DIR}/lib/libzeus.a"
cp "${ROOT}/build/release/libzeus_interp.a" "${SDK_DIR}/lib/libzeus_interp.a"
cp "${ROOT}/build/release/libzeus_vm.a" "${SDK_DIR}/lib/libzeus_vm.a"
cp "${ROOT}/examples/embed_jit.c" "${SDK_DIR}/examples/embed_jit.c"
cp "${ROOT}/examples/embed_interp.c" "${SDK_DIR}/examples/embed_interp.c"
cp "${ROOT}/examples/embed_sandbox_plugin.c" "${SDK_DIR}/examples/embed_sandbox_plugin.c"
cp -R "${ROOT}/sdk/swift" "${SDK_DIR}/bindings/swift"
cp -R "${ROOT}/sdk/rust" "${SDK_DIR}/bindings/rust"
cp -R "${ROOT}/sdk/python" "${SDK_DIR}/bindings/python"
cp "${SDK_DIR}/include/zeus.h" "${SDK_DIR}/bindings/swift/Sources/CZeus/zeus.h"

# Build shared library for Python ctypes (reusing already-compiled release archive)
if [ "$(uname -s)" = "Darwin" ]; then
    SHLIB="${SDK_DIR}/lib/libzeus_interp.dylib"
    cc -dynamiclib -Wl,-all_load "${SDK_DIR}/lib/libzeus_interp.a" -lm -o "${SHLIB}"
else
    SHLIB="${SDK_DIR}/lib/libzeus_interp.so"
    cc -shared -Wl,--whole-archive "${SDK_DIR}/lib/libzeus_interp.a" -Wl,--no-whole-archive -lm -o "${SHLIB}"
fi

echo "[sdk] Archive sizes:"
ls -lh "${SDK_DIR}/lib/libzeus.a" "${SDK_DIR}/lib/libzeus_interp.a" "${SDK_DIR}/lib/libzeus_vm.a"

# Enforce hard size gate on libzeus_vm.a (< 300 KiB on Darwin; < 360 KiB on Linux ELF with -fPIC + .eh_frame)
VM_BYTES="$(wc -c < "${SDK_DIR}/lib/libzeus_vm.a" | tr -d ' ')"
if [ "$(uname -s)" = "Darwin" ]; then
    VM_GATE=307200
    VM_GATE_LABEL="300 KiB"
else
    VM_GATE=368640
    VM_GATE_LABEL="360 KiB"
fi
if [ "${VM_BYTES}" -ge "${VM_GATE}" ]; then
    echo "[sdk] FAIL: libzeus_vm.a size (${VM_BYTES} bytes) exceeds ${VM_GATE_LABEL} gate (${VM_GATE} bytes)!" >&2
    exit 1
fi
echo "[sdk] OK: libzeus_vm.a size = ${VM_BYTES} bytes (< ${VM_GATE_LABEL} gate)"

echo "[sdk] 3/6 Auditing libzeus.a, libzeus_interp.a & libzeus_vm.a symbol hygiene, zero mutable globals & zero JIT primitives..."
for libname in libzeus.a libzeus_interp.a libzeus_vm.a; do
    libpath="${SDK_DIR}/lib/${libname}"
    BAD_SYMS="$(nm -g --defined-only "${libpath}" | awk '$2 ~ /^[TDBS]$/ {sym=$3; sub(/^_/, "", sym); if (sym !~ /^zeus_/ && sym !~ /^sc_/ && sym !~ /^arm64_/ && sym !~ /^x64_/) print $2, sym}' | sort -u)"
    if [ -n "${BAD_SYMS}" ]; then
        echo "[sdk] FAIL: accidental unprefixed exported global symbols in ${libname}:" >&2
        echo "${BAD_SYMS}" >&2
        exit 1
    fi
    if [ "$(uname -s)" = "Darwin" ]; then
        MUT_SYMS="$(nm -m "${libpath}" | grep -E '\(__DATA,(__data|__bss|__common)\)' || true)"
    else
        MUT_SYMS="$(nm -g --defined-only "${libpath}" | awk '$2 ~ /^[DBCGS]$/ {print $0}' | sort -u)"
    fi
    if [ -n "${MUT_SYMS}" ]; then
        echo "[sdk] FAIL: unexpected writable global data symbols in ${libname}:" >&2
        echo "${MUT_SYMS}" >&2
        exit 1
    fi
done
# Audit BOTH libzeus_interp.a AND libzeus_vm.a for ZERO executable-memory / dynamic-linker / shell / termios primitives (iOS / App Store safe)
for ios_lib in libzeus_interp.a libzeus_vm.a; do
    FORBIDDEN_JIT="$(nm -u "${SDK_DIR}/lib/${ios_lib}" | grep -E '(^|[^A-Za-z0-9_])_?(mprotect|VirtualProtect|dlsym|dlopen|pthread_jit_write_protect_np|sys_icache_invalidate|__clear_cache|fork|vfork|system|popen|tcsetattr|tcgetattr)([^A-Za-z0-9_]|$)' || true)"
    if [ -n "${FORBIDDEN_JIT}" ]; then
        echo "[sdk] FAIL: forbidden executable-memory / JIT / shell / termios symbol referenced in ${ios_lib}:" >&2
        echo "${FORBIDDEN_JIT}" >&2
        exit 1
    fi
done
echo "[sdk] OK: symbol hygiene clean (zero unprefixed exports, zero writable globals, zero JIT/exec-mem/shell/termios refs in libzeus_interp.a & libzeus_vm.a)"

echo "[sdk] 4/6 Compiling & running SDK C examples + test_sdk_api + libzeus_vm.a runner against build/sdk/..."
cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic \
    -I"${SDK_DIR}/include" "${SDK_DIR}/examples/embed_jit.c" "${SDK_DIR}/lib/libzeus.a" -lm \
    -o "${VERIFY_DIR}/embed_jit"
"${VERIFY_DIR}/embed_jit"

cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic \
    -I"${SDK_DIR}/include" "${SDK_DIR}/examples/embed_interp.c" "${SDK_DIR}/lib/libzeus_interp.a" -lm \
    -o "${VERIFY_DIR}/embed_interp"
"${VERIFY_DIR}/embed_interp"

cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic \
    -I"${SDK_DIR}/include" "${SDK_DIR}/examples/embed_sandbox_plugin.c" "${SDK_DIR}/lib/libzeus_interp.a" -lm \
    -o "${VERIFY_DIR}/embed_sandbox_plugin"
"${VERIFY_DIR}/embed_sandbox_plugin"

cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic \
    -I"${SDK_DIR}/include" "${ROOT}/tests/unit/test_zbc_vm_runner.c" "${SDK_DIR}/lib/libzeus_vm.a" -lm \
    -o "${VERIFY_DIR}/vm_runner"
printf 'int main(void) { int s = 0; for (int i = 1; i <= 10; i++) s += i; return s == 55 ? 0 : 1; }\n' > "${VERIFY_DIR}/vm_smoke.c"
"${ROOT}/build/release/zeus" -O2 --emit-zbc "${VERIFY_DIR}/vm_smoke.c" -o "${VERIFY_DIR}/vm_smoke.zbc"
"${VERIFY_DIR}/vm_runner" "${VERIFY_DIR}/vm_smoke.zbc"
"${VERIFY_DIR}/vm_runner" --bench "${VERIFY_DIR}/vm_smoke.zbc"

cc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic \
    -I"${SDK_DIR}/include" "${ROOT}/tests/unit/test_sdk_api.c" "${SDK_DIR}/lib/libzeus.a" -lm -lpthread \
    -o "${VERIFY_DIR}/test_sdk_api"
"${VERIFY_DIR}/test_sdk_api"

# Verify zero external non-system runtime dependencies on built binaries
if [ "$(uname -s)" = "Darwin" ]; then
    for bin in embed_sandbox_plugin vm_runner; do
        NON_SYS="$(otool -L "${VERIFY_DIR}/${bin}" | tail -n +2 | awk '{print $1}' | grep -vE '^(/usr/lib/|/System/Library/)' || true)"
        if [ -n "${NON_SYS}" ]; then
            echo "[sdk] FAIL: unexpected non-system runtime dependency in ${bin}: ${NON_SYS}" >&2
            exit 1
        fi
    done
elif command -v ldd >/dev/null 2>&1; then
    for bin in embed_sandbox_plugin vm_runner; do
        NON_SYS="$(ldd "${VERIFY_DIR}/${bin}" | awk '{print $1}' | grep -vE '^(linux-vdso|libc\.|libm\.|libpthread\.|ld-linux|/lib)' || true)"
        if [ -n "${NON_SYS}" ]; then
            echo "[sdk] FAIL: unexpected non-system runtime dependency in ${bin}: ${NON_SYS}" >&2
            exit 1
        fi
    done
fi
echo "[sdk] OK: zero external runtime dependencies verified"

echo "[sdk] 5/6 Verifying C++17 extern \"C\" header compatibility (against libzeus_interp.a & libzeus_vm.a)..."
cat > "${VERIFY_DIR}/test_cpp17.cpp" << 'EOF'
#include "zeus.h"
#include "zeus_repl.h"
#include <cstdio>
#include <cstring>

int main() {
    ZeusContext *ctx = zeus_new();
    if (!ctx) return 1;
    const char *src = "int add(int a, int b) { return a + b; }\n";
    if (zeus_add_string(ctx, "cpp.c", src, std::strlen(src)) != ZEUS_OK ||
        zeus_interp_finalize(ctx) != ZEUS_OK) {
        zeus_free(ctx);
        return 2;
    }
    uint8_t *bc = nullptr;
    size_t bc_len = 0;
    if (zeus_interp_save_bytecode(ctx, &bc, &bc_len) != ZEUS_OK || !bc || bc_len == 0) {
        zeus_free(ctx);
        return 7;
    }
    ZeusContext *ctx2 = zeus_new();
    if (!ctx2 || zeus_interp_load_bytecode(ctx2, bc, bc_len) != ZEUS_OK) {
        zeus_free_buffer(bc);
        zeus_free(ctx2);
        zeus_free(ctx);
        return 8;
    }
    zeus_free_buffer(bc);
    ZeusVal args[2] = { zeus_val_i64(20), zeus_val_i64(22) };
    ZeusVal ret = zeus_val_void();
    if (zeus_interp_call(ctx2, "add", args, 2u, &ret) != ZEUS_OK || ret.i64 != 42) {
        zeus_free(ctx2);
        zeus_free(ctx);
        return 3;
    }
    zeus_free(ctx2);
    zeus_free(ctx);
    ZeusReplConfig rcfg = zeus_repl_config_default();
    ZeusRepl *repl = zeus_repl_new(&rcfg);
    if (!repl) return 4;
    ZeusReplResult rres;
    std::memset(&rres, 0, sizeof(rres));
    if (zeus_repl_eval(repl, "20 + 22", 7u, &rres) != ZEUS_OK ||
        !rres.has_value || std::strcmp(rres.value_str, "42") != 0) {
        zeus_repl_result_free(&rres);
        zeus_repl_free(repl);
        return 5;
    }
    zeus_repl_result_free(&rres);
    if (zeus_repl_set_mode(repl, ZEUS_REPL_JIT) != ZEUS_ERR_UNSUPPORTED) {
        zeus_repl_free(repl);
        return 6;
    }
    zeus_repl_free(repl);
    std::printf("test_cpp17: OK (zeus %s, C++17 extern \"C\" ABI + .zbc + ZeusRepl verified)\n", zeus_version());
    return 0;
}
EOF
c++ -std=c++17 -O2 -Wall -Wextra -Werror \
    -I"${SDK_DIR}/include" "${VERIFY_DIR}/test_cpp17.cpp" "${SDK_DIR}/lib/libzeus_interp.a" -lm \
    -o "${VERIFY_DIR}/test_cpp17"
"${VERIFY_DIR}/test_cpp17"

echo "[sdk] 6/6 Verifying zero-dep language SDK bindings (Python, Swift, Rust)..."
if command -v python3 >/dev/null 2>&1; then
    ZEUS_LIB_PATH="${SHLIB}" python3 "${SDK_DIR}/bindings/python/test_zeus_py.py"
fi

if [ "$(uname -s)" = "Darwin" ] && command -v swiftc >/dev/null 2>&1; then
    swiftc -O \
        -I "${SDK_DIR}/bindings/swift/Sources/CZeus" \
        -Xcc -I"${SDK_DIR}/include" \
        "${SDK_DIR}/bindings/swift/Sources/ZeusRuntime/ZeusRuntime.swift" \
        "${SDK_DIR}/bindings/swift/smoke.swift" \
        "${SDK_DIR}/lib/libzeus_interp.a" -lm \
        -o "${VERIFY_DIR}/test_swift_sdk"
    "${VERIFY_DIR}/test_swift_sdk"
fi

if command -v cargo >/dev/null 2>&1; then
    ZEUS_LIB_DIR="${SDK_DIR}/lib" CARGO_TARGET_DIR="${VERIFY_DIR}/rust_target" \
        cargo test --offline --manifest-path "${SDK_DIR}/bindings/rust/Cargo.toml" -- --nocapture
    echo "[sdk] OK: Rust zero-dep crate tests passed"
fi

echo "[sdk] ALL SDK CHECKS PASSED -> ${SDK_DIR}"
