#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
OUT_DIR="${ROOT}/build/${MODE}/lldb_oracle"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

if ! command -v lldb >/dev/null 2>&1; then
    echo "[test-lldb] SKIP: lldb not installed on host"
    exit 0
fi

echo "=== [test-lldb:${MODE}] Real lldb Semantic Debug-Info Oracle (-O0 -g and -O2 -g) ==="

SRC="${OUT_DIR}/lldb_target.c"
cat > "${SRC}" << 'EOF'
#include <stdint.h>
#include <stdio.h>

typedef struct Point {
    int32_t x;
    int32_t y;
} Point;

__attribute__((noinline))
int32_t leaf_compute(int32_t a, const Point *pt, int32_t scale) {
    int32_t local_sum = a + pt->x * scale;
    int32_t local_res = local_sum + pt->y; /* BP_LEAF */
    return local_res;
}

__attribute__((noinline))
int32_t mid_wrapper(Point p, int32_t factor) {
    int32_t base = p.x + 10;
    int32_t ans = leaf_compute(base, &p, factor); /* BP_MID */
    return ans + 1;
}

int main(void) {
    Point origin = { .x = 7, .y = 13 };
    int32_t total = mid_wrapper(origin, 4);
    printf("lldb_total=%d\n", total);
    return total == 59 ? 0 : 1;
}
EOF

BP_LEAF_LINE="$(grep -n 'BP_LEAF' "${SRC}" | cut -d: -f1)"
BP_MID_LINE="$(grep -n 'BP_MID' "${SRC}" | cut -d: -f1)"

for opt in -O0 -O2; do
    tag="${opt#-}"
    bin="${OUT_DIR}/lldb_target_${tag}"
    log="${OUT_DIR}/lldb_${tag}.log"
    "${ZEUS}" "${opt}" -g --verify-ir "${SRC}" -o "${bin}"

    # Verify binary executes correctly first
    got="$("${bin}")"
    if [ "${got}" != "lldb_total=59" ]; then
        echo "[test-lldb] FAIL (${opt}): binary output '${got}' != 'lldb_total=59'" >&2
        exit 1
    fi

    # Drive real lldb --batch: set breakpoint by file:line, inspect frame, locals/params, and bt!
    lldb --batch --no-lldbinit "${bin}" \
        -o "breakpoint set --file lldb_target.c --line ${BP_LEAF_LINE}" \
        -o "run" \
        -o "frame info" \
        -o "frame variable" \
        -o "bt" \
        -o "continue" \
        > "${log}" 2>&1

    # 1. Verify breakpoint hit at lldb_target.c:${BP_LEAF_LINE}
    if ! grep -q "lldb_target.c:${BP_LEAF_LINE}" "${log}"; then
        echo "[test-lldb] FAIL (${opt} -g): lldb did not stop at lldb_target.c:${BP_LEAF_LINE}:" >&2
        cat "${log}" >&2
        exit 1
    fi

    # 2. Verify accurate multi-frame backtrace: leaf_compute -> mid_wrapper -> main
    python3 - "${opt}" "${log}" "${BP_LEAF_LINE}" "${BP_MID_LINE}" << 'PYEOF'
import re, sys

opt, log_path, bp_leaf, bp_mid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
txt = open(log_path, "r", encoding="utf-8", errors="replace").read()

# Check backtrace frames
assert "leaf_compute" in txt, f"{opt}: missing leaf_compute in bt:\n{txt}"
assert "mid_wrapper" in txt, f"{opt}: missing mid_wrapper in bt:\n{txt}"
assert "main" in txt, f"{opt}: missing main in bt:\n{txt}"

# Verify frame order in bt output: #0 leaf_compute, #1 mid_wrapper, #2 main
m0 = re.search(r"frame #0:.*leaf_compute", txt)
m1 = re.search(r"frame #1:.*mid_wrapper", txt)
m2 = re.search(r"frame #2:.*main", txt)
assert m0 and m1 and m2 and m0.start() < m1.start() < m2.start(), (
    f"{opt}: inaccurate multi-frame backtrace order:\n{txt}"
)

# At -O0 -g, verify frame variable accurately prints parameters & locals!
if opt == "-O0":
    # a = 17, scale = 4, local_sum = 17 + 7*4 = 45, pt != NULL
    assert re.search(r"\ba\s*=\s*17\b", txt), f"-O0 -g: missing/wrong param 'a = 17':\n{txt}"
    assert re.search(r"\bscale\s*=\s*4\b", txt), f"-O0 -g: missing/wrong param 'scale = 4':\n{txt}"
    assert re.search(r"\blocal_sum\s*=\s*45\b", txt), f"-O0 -g: missing/wrong local 'local_sum = 45':\n{txt}"
    assert re.search(r"\bpt\s*=\s*0x[0-9a-fA-F]+", txt), f"-O0 -g: missing pointer param 'pt':\n{txt}"
PYEOF

    # Also test breakpoint on mid_wrapper (struct by-value parameter `Point p`) at -O0 -g!
    if [ "${opt}" = "-O0" ]; then
        log_mid="${OUT_DIR}/lldb_mid_${tag}.log"
        lldb --batch --no-lldbinit "${bin}" \
            -o "breakpoint set --file lldb_target.c --line ${BP_MID_LINE}" \
            -o "run" \
            -o "frame info" \
            -o "frame variable p factor base" \
            -o "bt" \
            -o "continue" \
            > "${log_mid}" 2>&1
        python3 - "${log_mid}" "${BP_MID_LINE}" << 'PYEOF'
import re, sys
txt = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
bp_mid = int(sys.argv[2])
assert f"lldb_target.c:{bp_mid}" in txt, f"mid breakpoint missed:\n{txt}"
assert re.search(r"\bfactor\s*=\s*4\b", txt), f"mid param factor != 4:\n{txt}"
assert re.search(r"\bbase\s*=\s*17\b", txt), f"mid local base != 17:\n{txt}"
assert re.search(r"\bx\s*=\s*7\b", txt) and re.search(r"\by\s*=\s*13\b", txt), (
    f"mid struct param p{{x=7, y=13}} not printed accurately:\n{txt}"
)
PYEOF
    fi

    echo "[test-lldb:${MODE}] OK: ${opt} -g (file:line breakpoint, locals/params/struct inspection, 3-frame bt verified!)"
done

echo "[test-lldb:${MODE}] ALL REAL LLDB DEBUG-INFO ORACLE CHECKS PASSED!"
