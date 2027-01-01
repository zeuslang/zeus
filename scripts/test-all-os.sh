#!/usr/bin/env bash
# Unified Multi-OS Verification Matrix Runner for ZEUS (C10.3)
# Usage:
#   bash scripts/test-all-os.sh [--quick|--full] [--os=macos,x86_64,wasm,linux,riscv64,windows]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE_RUN="quick"
OS_FILTER="macos,x86_64,wasm,linux,riscv64,windows"
WITH_SISTERS=0
MB_BIN="${MB_BIN:-/Applications/Moreboxed.app/Contents/MacOS/mb}"
MB_DATA="${MB_DATA:-${HOME}/.mb}"
LINUX_VM="${LINUX_VM:-}"
WIN_VM="${WIN_VM:-}"

for arg in "$@"; do
    case "$arg" in
        --quick) MODE_RUN="quick" ;;
        --full)  MODE_RUN="full" ;;
        --with-sisters) WITH_SISTERS=1 ;;
        --os=*)  OS_FILTER="${arg#--os=}" ;;
        -h|--help)
            echo "Usage: $0 [--quick|--full] [--with-sisters] [--os=macos,x86_64,wasm,linux,riscv64,windows]"
            echo "  --quick        Fast cross-OS verification pass (default)"
            echo "  --full         Full CI matrix (adds ASan/UBSan, oracles, Csmith, 3-stage bootstrap, TSan, RV64)"
            echo "  --with-sisters Also run pure CC=zeus sister-repo CI (kyte/{kui,kterm}, atlas)"
            echo "  --os=...       Comma-separated target lanes to execute"
            exit 0
            ;;
        *)
            echo "[test-all-os] Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

want_os() {
    case ",${OS_FILTER}," in
        *",$1,"*) return 0 ;;
        *)        return 1 ;;
    esac
}

LOG_DIR="${ROOT}/build/all-os-logs"
mkdir -p "${LOG_DIR}"

ROW_NAMES=()
ROW_STATUS=()
ROW_SECS=()
PASS_CNT=0
FAIL_CNT=0
SKIP_CNT=0

record_row() {
    ROW_NAMES+=("$1")
    ROW_STATUS+=("$2")
    ROW_SECS+=("$3")
    case "$2" in
        PASS) PASS_CNT=$((PASS_CNT + 1)) ;;
        FAIL) FAIL_CNT=$((FAIL_CNT + 1)) ;;
        SKIP) SKIP_CNT=$((SKIP_CNT + 1)) ;;
    esac
}

run_lane() {
    local name="$1"
    shift
    local safe_name="${name//\//_}"
    local logf="${LOG_DIR}/${safe_name}.log"
    local t0
    t0="$(date +%s)"
    echo ">>> [test-all-os] Running ${name} ..."
    if "$@" > "${logf}" 2>&1; then
        local dt=$(( $(date +%s) - t0 ))
        echo "    [PASS] ${name} (${dt}s)"
        record_row "${name}" "PASS" "${dt}s"
    else
        local dt=$(( $(date +%s) - t0 ))
        echo "    [FAIL] ${name} (${dt}s) — tail of ${logf}:" >&2
        tail -n 30 "${logf}" >&2 || true
        record_row "${name}" "FAIL" "${dt}s"
    fi
}

skip_lane() {
    local name="$1"
    local why="$2"
    echo ">>> [test-all-os] Skipping ${name} (${why})"
    record_row "${name}" "SKIP" "-"
}

check_macos_invariants() {
    make -C "${ROOT}" check
    # Verify 0 mutable globals in release libzeus.a
    local mut_syms
    mut_syms="$(nm -m "${ROOT}/build/release/libzeus.a" | grep -E '\(__DATA,(__data|__bss|__common)\)' || true)"
    if [ -n "${mut_syms}" ]; then
        echo "ERROR: Mutable global state detected in build/release/libzeus.a:" >&2
        echo "${mut_syms}" >&2
        return 1
    fi
    # Verify libzeus_vm.a stays under 307,200 B (300 KiB)
    local vm_sz
    vm_sz="$(wc -c < "${ROOT}/build/release/libzeus_vm.a" | tr -d ' ')"
    if [ "${vm_sz}" -ge 307200 ]; then
        echo "ERROR: build/release/libzeus_vm.a size ${vm_sz} >= 307200 B" >&2
        return 1
    fi
    echo "[invariants] libzeus.a mutable globals=0, libzeus_vm.a=${vm_sz} B (< 307200 B)"
}

mb_vm_running() {
    local vm="$1"
    [ -x "${MB_BIN}" ] || return 1
    "${MB_BIN}" --data-dir "${MB_DATA}" vm list 2>/dev/null | grep -E "^${vm}[[:space:]]" | grep -qi "running"
}

sync_repo_to_linux_vm() {
    tar --exclude='./build' --exclude='./.git' -cf - -C "${ROOT}" . \
        | "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- \
          'rm -rf /tmp/zeus-ci && mkdir -p /tmp/zeus-ci && tar -xf - -C /tmp/zeus-ci'
}

run_linux_vm_suite() {
    sync_repo_to_linux_vm
    local remote_cmd='set -euo pipefail
cd /tmp/zeus-ci
echo "[linux] gcc=$(gcc --version | head -n 1)"
CC=gcc MODE=debug bash scripts/build.sh
CC=gcc MODE=release bash scripts/build.sh
CC=gcc bash scripts/test-unit.sh
MODE=release bash scripts/test-simd.sh
CC=gcc bash scripts/test-interp.sh
SAFECC="" CC=gcc bash scripts/test-safec.sh
python3 tests/lsp/test_lsp.py build/debug/zeus
python3 tests/dap/test_debug_cli.py build/debug/zeus
python3 tests/dap/test_dap.py build/debug/zeus
'
    if [ "${MODE_RUN}" = "full" ]; then
        remote_cmd+='
# TSan multi-threaded ZeusVmProgram/ZeusVmInstance stress check
gcc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=thread -Iinclude -Isrc \
    tests/unit/test_interp_program.c build/debug/libzeus_interp.a -lm -lpthread -o /tmp/zeus-ci/test_tsan_prog
/tmp/zeus-ci/test_tsan_prog
'
    fi
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${LINUX_VM}" -- bash -c "${remote_cmd}"
}

run_windows_vm_suite() {
    tar --exclude='./build' --exclude='./.git' -cf - -C "${ROOT}" . \
        | "${MB_BIN}" --data-dir "${MB_DATA}" shell "${WIN_VM}" -- \
          'powershell -NoProfile -Command "if (Test-Path C:\zeus-ci) { Remove-Item -Recurse -Force C:\zeus-ci }; New-Item -ItemType Directory -Force C:\zeus-ci | Out-Null; tar -xf - -C C:\zeus-ci"'
    "${MB_BIN}" --data-dir "${MB_DATA}" shell "${WIN_VM}" -- \
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "cd C:\zeus-ci; .\scripts\build_windows.ps1 -Target all -Mode release"'
}

# =========================================================================
# 1. macOS ARM64 Host Matrix
# =========================================================================
if want_os macos; then
    run_lane "macos/check+invariants" check_macos_invariants
    run_lane "macos/test-unit"        make -C "${ROOT}" test-unit
    run_lane "macos/test-diag"        make -C "${ROOT}" test-diag
    run_lane "macos/test-diff"        make -C "${ROOT}" test-diff
    run_lane "macos/test-abi"         make -C "${ROOT}" test-abi
    run_lane "macos/test-simd"        make -C "${ROOT}" test-simd
    run_lane "macos/test-jit"         make -C "${ROOT}" test-jit
    run_lane "macos/test-interp"      make -C "${ROOT}" test-interp
    run_lane "macos/test-safec"       make -C "${ROOT}" SAFECC="" test-safec
    run_lane "macos/test-lsp"         make -C "${ROOT}" test-lsp
    run_lane "macos/test-debug"       make -C "${ROOT}" test-debug
    run_lane "macos/test-dap"         make -C "${ROOT}" test-dap
    if [ "${MODE_RUN}" = "full" ]; then
        run_lane "macos/test-oracles" make -C "${ROOT}" test-oracles
        run_lane "macos/test-san"     make -C "${ROOT}" test-san
        run_lane "macos/fuzz-csmith"  env CSMT_COUNT=50 CSMT_JOBS=8 bash "${ROOT}/scripts/fuzz-csmith.sh"
        run_lane "macos/bootstrap"    make -C "${ROOT}" bootstrap
    fi
fi

# =========================================================================
# 2. x86_64 (Rosetta 2 Mach-O + ELF)
# =========================================================================
if want_os x86_64; then
    if [ "$(uname -s)" = "Darwin" ] && arch -x86_64 /usr/bin/true >/dev/null 2>&1; then
        run_lane "x86_64/test-x86_64" env MODE=release make -C "${ROOT}" test-x86_64
    else
        skip_lane "x86_64/test-x86_64" "Rosetta 2 / x86_64 host unavailable"
    fi
fi

# =========================================================================
# 3. WebAssembly (WASM32 + WASM64 via wasmtime / node)
# =========================================================================
if want_os wasm; then
    if command -v wasmtime >/dev/null 2>&1 || command -v node >/dev/null 2>&1; then
        run_lane "wasm/test-wasm" make -C "${ROOT}" test-wasm
    else
        skip_lane "wasm/test-wasm" "neither wasmtime nor node installed"
    fi
fi

# =========================================================================
# 4. Linux ARM64 (Debian GCC 14.2 + ptrace multi-thread + TSan)
# =========================================================================
if want_os linux; then
    if mb_vm_running "${LINUX_VM}"; then
        run_lane "linux/gcc+unit+interp+safec+lsp+ptrace" run_linux_vm_suite
    elif [ -n "${LINUX_SSH:-}" ]; then
        run_lane "linux/test-linux" make -C "${ROOT}" LINUX_SSH="${LINUX_SSH}" test-linux
    else
        skip_lane "linux-arm64" "VM '${LINUX_VM}' not running and LINUX_SSH unset"
    fi
fi

# =========================================================================
# 5. RISC-V 64-bit (riscv64-linux via qemu-riscv64)
# =========================================================================
if want_os riscv64; then
    if command -v qemu-riscv64 >/dev/null 2>&1 || mb_vm_running "${LINUX_VM}" || [ -n "${LINUX_SSH:-}" ]; then
        run_lane "riscv64/test-riscv64" make -C "${ROOT}" test-riscv64
    else
        skip_lane "riscv64/test-riscv64" "qemu-riscv64, '${LINUX_VM}', and LINUX_SSH unavailable"
    fi
fi

# =========================================================================
# 6. Windows ARM64/x86_64 (WIN_VM or WIN_SSH)
# =========================================================================
if want_os windows; then
    if mb_vm_running "${WIN_VM}"; then
        run_lane "windows/build_windows.ps1" run_windows_vm_suite
    elif [ -n "${WIN_SSH:-}" ]; then
        run_lane "windows/test-win" make -C "${ROOT}" WIN_SSH="${WIN_SSH}" test-win
    else
        skip_lane "windows-arm64" "VM '${WIN_VM}' not running and WIN_SSH unset"
    fi
fi

# =========================================================================
# 7. Optional Cross-OS Sister-Repo CC=zeus Matrix (--with-sisters)
# =========================================================================
if [ "${WITH_SISTERS}" -eq 1 ]; then
    run_lane "sisters/test-sister-repos" bash "${ROOT}/scripts/test-sister-repos.sh" --os=macos,linux,windows
fi

# =========================================================================
# Summary Table
# =========================================================================
echo ""
echo "==================================================================="
printf "ZEUS Multi-OS Verification Matrix (mode=%s)\n" "${MODE_RUN}"
echo "==================================================================="
printf "%-44s %-8s %s\n" "Lane" "Status" "Time"
echo "-------------------------------------------------------------------"
for i in "${!ROW_NAMES[@]}"; do
    printf "%-44s %-8s %s\n" "${ROW_NAMES[$i]}" "${ROW_STATUS[$i]}" "${ROW_SECS[$i]}"
done
echo "-------------------------------------------------------------------"
printf "Totals: %d PASS, %d SKIP, %d FAIL\n" "${PASS_CNT}" "${SKIP_CNT}" "${FAIL_CNT}"
echo "==================================================================="

if [ "${FAIL_CNT}" -ne 0 ]; then
    exit 1
fi
exit 0
