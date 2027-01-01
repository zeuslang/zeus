#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
MB_BIN="${MB_BIN:-/Applications/Moreboxed.app/Contents/MacOS/mb}"
MB_DATA_DIR="${MB_DATA_DIR:-${HOME}/.mb}"
MB_VM="${MB_VM:-}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

run_remote() {
    if [ -n "${LINUX_SSH:-}" ]; then
        ssh "${LINUX_SSH}" "$1"
    else
        "${MB_BIN}" --data-dir "${MB_DATA_DIR}" exec "${MB_VM}" -- bash -lc "$1"
    fi
}

copy_remote() {
    if [ -n "${LINUX_SSH:-}" ]; then
        scp -q "$1" "${LINUX_SSH}:$2"
    else
        "${MB_BIN}" --data-dir "${MB_DATA_DIR}" copy-to "${MB_VM}" "$1" "$2" >/dev/null
    fi
}

echo "[test-linux] 1. Cross-compiling ELF64 .o AND built-in elf_link PIE executables on host (--target=arm64-linux -O2)..."
CROSS_DIR="${ROOT}/build/${MODE}/linux_cross"
mkdir -p "${CROSS_DIR}"
for tc in 01_arith_64 05_abi_structs_hfa 06_varargs_control; do
    "${ZEUS}" --target=arm64-linux -O2 --verify-ir -c "${ROOT}/tests/corpus/${tc}.c" -o "${CROSS_DIR}/${tc}.o"
    copy_remote "${CROSS_DIR}/${tc}.o" "/tmp/zeus_cross_${tc}.o"
done

cat > "${CROSS_DIR}/elf_link_pie.c" << 'EOF'
extern int printf(const char *fmt, ...);
static int sum_sq(int n) {
    int s = 0;
    for (int i = 1; i <= n; i++) { s += i * i; }
    return s;
}
int main(void) {
    printf("elf_link_pie=%d\n", sum_sq(10));
    return 0;
}
EOF
"${ZEUS}" --target=arm64-linux -O2 --verify-ir "${CROSS_DIR}/elf_link_pie.c" -o "${CROSS_DIR}/elf_link_pie"
copy_remote "${CROSS_DIR}/elf_link_pie" "/tmp/zeus_cross_elf_link_pie"

run_remote 'set -euo pipefail
for tc in 01_arith_64 05_abi_structs_hfa 06_varargs_control; do
    cc "/tmp/zeus_cross_${tc}.o" -o "/tmp/zeus_cross_${tc}"
    out_cross=$("/tmp/zeus_cross_${tc}")
    echo "[test-linux] OK: host->linux cross-compiled ELF64 ${tc} linked & executed cleanly"
done
chmod +x /tmp/zeus_cross_elf_link_pie
pie_out=$(/tmp/zeus_cross_elf_link_pie)
if [ "${pie_out}" != "elf_link_pie=385" ]; then
    echo "[test-linux] FAIL: built-in elf_link PIE output mismatch: ${pie_out}" >&2
    exit 1
fi
echo "[test-linux] OK: host->linux built-in elf_link PIE executed natively (${pie_out})"'

echo "[test-linux] 2. Syncing repository and running native ARM64 Linux strict C11 checks (debug + release + san)..."
TAR_TMP="${CROSS_DIR}/zeus_sync.tar"
(cd "${ROOT}" && tar -cf "${TAR_TMP}" Makefile include src tests scripts)
copy_remote "${TAR_TMP}" "/tmp/zeus_sync.tar"
run_remote 'set -euo pipefail
rm -rf ~/zeus_test && mkdir -p ~/zeus_test
tar -xf /tmp/zeus_sync.tar -C ~/zeus_test
cd ~/zeus_test
JOBS=4 make build'
run_remote 'set -euo pipefail; cd ~/zeus_test && JOBS=4 make build-release'
run_remote 'set -euo pipefail; cd ~/zeus_test && JOBS=4 make build-san'

echo "[test-linux] 3. Running native ARM64 Linux make test (unit, diag, diff, ABI, JIT, interp)..."
run_remote 'set -euo pipefail; cd ~/zeus_test && bash scripts/test-unit.sh && bash scripts/test-diag.sh && bash scripts/test-abi.sh && bash scripts/test-jit.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && INTERP_SKIP_EXTRA_MODES=1 bash scripts/test-interp.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && OPT=O0 bash scripts/test-diff.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && OPT=O1 bash scripts/test-diff.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && OPT=O2 bash scripts/test-diff.sh'

echo "[test-linux] 4. Running native ARM64 Linux make test-safec + make test-abi-fuzz..."
run_remote 'set -euo pipefail; cd ~/zeus_test && bash scripts/test-safec.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && bash scripts/test-abi-fuzz.sh'

echo "[test-linux] 5. Running native ARM64 Linux make test-san (ASan+UBSan+LSan detect_leaks=1) + make test-security (TSan + W^X)..."
run_remote 'set -euo pipefail; cd ~/zeus_test && ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" MODE=san bash scripts/test-unit.sh && ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" MODE=san bash scripts/test-diag.sh && ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" MODE=san bash scripts/test-jit.sh && ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" MODE=san bash scripts/test-abi.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" MODE=san bash scripts/test-interp.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1" MODE=san bash scripts/test-safec.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && JOBS=4 MODE=tsan bash scripts/build.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && MODE=tsan bash scripts/test-interp.sh'
run_remote 'set -euo pipefail; cd ~/zeus_test && bash scripts/test-security.sh'

echo "[test-linux] 6. Running native ARM64 Linux 3-stage self-hosting fixpoint (make bootstrap)..."
run_remote 'set -euo pipefail; cd ~/zeus_test && bash scripts/bootstrap.sh'

echo "[test-linux] ALL ARM64 LINUX E2E TESTS PASSED!"
