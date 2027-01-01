#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[check] building debug (strict C11, -Werror)..."
MODE=debug bash "${ROOT}/scripts/build.sh"

echo "[check] building release (strict C11, -O2, -Werror)..."
MODE=release bash "${ROOT}/scripts/build.sh"

echo "[check] building sanitizer (ASan + UBSan, -Werror)..."
MODE=san bash "${ROOT}/scripts/build.sh"

echo "[check] OK: all build modes compiled cleanly with zero warnings."
