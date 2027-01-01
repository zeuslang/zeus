#!/usr/bin/env bash
set -euo pipefail

echo "=== ZEUS Environment Doctor ==="
echo "Host OS/Arch : $(uname -s) $(uname -m) ($(uname -r))"

check_tool() {
    local label="$1"
    local cmd="$2"
    local ver_flag="${3:---version}"
    if command -v "${cmd}" >/dev/null 2>&1; then
        local path
        path="$(command -v "${cmd}")"
        if [[ "${ver_flag}" == "none" ]]; then
            printf "  %-14s: OK (%s)\n" "${label}" "${path}"
        else
            local ver
            ver="$("${cmd}" "${ver_flag}" 2>&1 | head -n 1 || true)"
            printf "  %-14s: OK (%s) — %s\n" "${label}" "${path}" "${ver}"
        fi
    else
        printf "  %-14s: MISSING (%s)\n" "${label}" "${cmd}"
    fi
}

check_tool "C compiler" "${CC:-cc}"
check_tool "Clang" "clang"
check_tool "Archiver" "ar" "none"
check_tool "LLD" "lld"
check_tool "Wasmtime" "wasmtime"
check_tool "Node.js" "node"
check_tool "Python 3" "python3"
check_tool "Git" "git"
check_tool "SSH" "ssh" "-V"

echo ""
echo "Remote VM SSH Targets (optional, for make test-linux / make test-win):"
printf "  %-14s: %s\n" "LINUX_SSH" "${LINUX_SSH:-<unset>}"
printf "  %-14s: %s\n" "WIN_SSH" "${WIN_SSH:-<unset>}"
