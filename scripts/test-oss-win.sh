#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MB_BIN="${MB_BIN:-/Applications/Moreboxed.app/Contents/MacOS/mb}"
MB_DATA_DIR="${MB_DATA_DIR:-${HOME}/.mb}"
MB_VM="${MB_VM:-}"
WIN_HOME="${WIN_HOME:-C:/Temp/zeus_ci}"
PHASE="${PHASE:-all}"

copy_win() {
    "${MB_BIN}" --data-dir "${MB_DATA_DIR}" copy-to "${MB_VM}" "$1" "$2" >/dev/null
}

exec_win() {
    "${MB_BIN}" --data-dir "${MB_DATA_DIR}" exec "${MB_VM}" -- "$@"
}

WORK_DIR="${ROOT}/build/win_oss_host"
mkdir -p "${WORK_DIR}"
TAR_TMP="${WORK_DIR}/zeus_oss_src.tar"

echo "[test-oss-win] Packing ZEUS source and syncing to ${MB_VM}..."
(cd "${ROOT}" && tar -cf "${TAR_TMP}" Makefile include src tests scripts)
copy_win "${TAR_TMP}" "${WIN_HOME}/zeus_oss_src.tar"
copy_win "${ROOT}/scripts/test-oss-win.ps1" "${WIN_HOME}/test-oss-win.ps1"

if [ "${PHASE}" = "all" ]; then
    PHASES=(build cjson_o0 cjson_o2 zlib stb lua54 lua55 sqlite)
else
    PHASES=("${PHASE}")
fi

for ph in "${PHASES[@]}"; do
    echo "[test-oss-win] Running phase '${ph}' on ${MB_VM}..."
    exec_win powershell -NoProfile -ExecutionPolicy Bypass -File "${WIN_HOME}/test-oss-win.ps1" -Phase "${ph}"
done

echo "[test-oss-win] ALL 6 WINDOWS OSS CORPORA PASSED (cJSON, zlib, stb, Lua 5.4, Lua 5.5.1, SQLite 3 + pe_link)!"
