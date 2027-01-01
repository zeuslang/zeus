#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COV_DIR="${ROOT}/build/cov"
PROF_DIR="${COV_DIR}/prof"
HTML_DIR="${COV_DIR}/html"
PROFDATA="${COV_DIR}/zeus.profdata"
REPORT_TXT="${COV_DIR}/report.txt"
SUMMARY_TXT="${COV_DIR}/summary.txt"
HOTSPOTS_TXT="${COV_DIR}/hotspots.txt"
EXPORT_JSON="${COV_DIR}/export.json"

COV_FUZZ_ITERS="${COV_FUZZ_ITERS:-300}"
COV_LINK_ITERS="${COV_LINK_ITERS:-50}"
COV_SAFEC_ITERS="${COV_SAFEC_ITERS:-200}"

echo "[coverage] 1/5 Building ZEUS with LLVM source-based coverage (MODE=cov)..."
MODE=cov bash "${ROOT}/scripts/build.sh"

rm -rf "${PROF_DIR}" "${HTML_DIR}" "${PROFDATA}" "${REPORT_TXT}" "${SUMMARY_TXT}" "${HOTSPOTS_TXT}" "${EXPORT_JSON}"
mkdir -p "${PROF_DIR}" "${HTML_DIR}"

export LLVM_PROFILE_FILE="${PROF_DIR}/%p-%m.profraw"

echo "[coverage] 2/5 Running full test suite under coverage instrumentation..."
MODE=cov bash "${ROOT}/scripts/test-unit.sh"
MODE=cov bash "${ROOT}/scripts/test-diag.sh"
MODE=cov bash "${ROOT}/scripts/test-diff.sh"
MODE=cov bash "${ROOT}/scripts/test-abi.sh"
MODE=cov bash "${ROOT}/scripts/test-jit.sh"
MODE=cov bash "${ROOT}/scripts/test-interp.sh"
MODE=cov bash "${ROOT}/scripts/test-safec.sh"
MODE=cov bash "${ROOT}/scripts/test-torture.sh"
MODE=cov bash "${ROOT}/scripts/test-abi-fuzz.sh"
MODE=cov bash "${ROOT}/scripts/test-opt-sound.sh"
MODE=cov bash "${ROOT}/scripts/test-wasm.sh"
MODE=cov bash "${ROOT}/scripts/test-x86_64.sh"

echo "[coverage] 3/5 Running fast coverage fuzz pass..."
COV_LIB="${COV_DIR}/libzeus.a"
COV_FUZZ_DIR="${COV_DIR}/fuzz"
mkdir -p "${COV_FUZZ_DIR}"

cc -std=c11 -O0 -g -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${ROOT}/tests/fuzz/fuzz_c11.c" "${COV_LIB}" -lm \
    -fprofile-instr-generate -fcoverage-mapping -o "${COV_FUZZ_DIR}/fuzz_c11"
"${COV_FUZZ_DIR}/fuzz_c11" "${COV_FUZZ_ITERS}"

cc -std=c11 -O0 -g -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${ROOT}/tests/fuzz/fuzz_linkers.c" "${COV_LIB}" -lm \
    -fprofile-instr-generate -fcoverage-mapping -o "${COV_FUZZ_DIR}/fuzz_linkers"
"${COV_FUZZ_DIR}/fuzz_linkers" "${COV_LINK_ITERS}"

cc -std=c11 -O0 -g -Wall -Wextra -Werror -I"${ROOT}/include" \
    "${ROOT}/tests/fuzz/fuzz_safec.c" "${COV_LIB}" -lm \
    -fprofile-instr-generate -fcoverage-mapping -o "${COV_FUZZ_DIR}/fuzz_safec"
"${COV_FUZZ_DIR}/fuzz_safec" "${COV_SAFEC_ITERS}"

echo "[coverage] 4/5 Merging raw profiles..."
shopt -s nullglob
PROFRAWS=("${PROF_DIR}"/*.profraw)
if [ "${#PROFRAWS[@]}" -eq 0 ]; then
    echo "[coverage] FAIL: no .profraw files generated in ${PROF_DIR}" >&2
    exit 1
fi
echo "[coverage] merging ${#PROFRAWS[@]} .profraw files..."
xcrun llvm-profdata merge -sparse "${PROFRAWS[@]}" -o "${PROFDATA}"

# Collect all instrumented binaries that link libzeus.a
OBJ_ARGS=()
if [ -x "${COV_DIR}/zeus" ]; then
    MAIN_BIN="${COV_DIR}/zeus"
else
    echo "[coverage] FAIL: ${COV_DIR}/zeus missing" >&2
    exit 1
fi

for bin in "${COV_DIR}/tests/"* "${COV_DIR}/interp_tests/test_interp" "${COV_DIR}/safec_tests/test_safec_jit" "${COV_FUZZ_DIR}/"*; do
    if [ -f "${bin}" ] && [ -x "${bin}" ]; then
        case "${bin}" in
            *.c|*.o|*.out|*.err|*.wasm|*.s|*.d) ;;
            *) OBJ_ARGS+=(-object "${bin}") ;;
        esac
    fi
done

echo "[coverage] 5/5 Generating llvm-cov reports, HTML drill-down, and ranked hotspots..."
xcrun llvm-cov report "${MAIN_BIN}" "${OBJ_ARGS[@]}" \
    -instr-profile="${PROFDATA}" \
    --show-region-summary \
    --show-branch-summary \
    "${ROOT}/src" > "${REPORT_TXT}"

xcrun llvm-cov show "${MAIN_BIN}" "${OBJ_ARGS[@]}" \
    -instr-profile="${PROFDATA}" \
    --format=html \
    --show-branches=count \
    --show-line-counts-or-regions \
    --output-dir="${HTML_DIR}" \
    "${ROOT}/src"

xcrun llvm-cov export "${MAIN_BIN}" "${OBJ_ARGS[@]}" \
    -instr-profile="${PROFDATA}" \
    "${ROOT}/src" > "${EXPORT_JSON}"

python3 - "${ROOT}" "${EXPORT_JSON}" "${SUMMARY_TXT}" "${HOTSPOTS_TXT}" << 'PYEOF'
import json
import os
import sys
from collections import defaultdict

root = os.path.abspath(sys.argv[1])
export_path = sys.argv[2]
summary_path = sys.argv[3]
hotspots_path = sys.argv[4]

with open(export_path, "r", encoding="utf-8") as f:
    data = json.load(f)

entry = data["data"][0]
files = entry.get("files", [])
functions = entry.get("functions", [])

def rel_src(path):
    ap = os.path.abspath(path)
    if ap.startswith(root + os.sep):
        return ap[len(root) + 1:]
    return path

def subsystem_of(rel):
    parts = rel.split("/")
    if len(parts) >= 3 and parts[0] == "src":
        return parts[1]
    if rel == "src/main.c":
        return "cli"
    return "other"

def pct(cov, tot):
    if tot == 0:
        return 100.0
    return (100.0 * cov) / tot

# 1. Per-subsystem & per-file summary
sub_stats = defaultdict(lambda: {
    "files": 0,
    "lines_cov": 0, "lines_tot": 0,
    "regions_cov": 0, "regions_tot": 0,
    "funcs_cov": 0, "funcs_tot": 0,
    "branches_cov": 0, "branches_tot": 0,
})
file_rows = []
tot_stats = {
    "files": 0,
    "lines_cov": 0, "lines_tot": 0,
    "regions_cov": 0, "regions_tot": 0,
    "funcs_cov": 0, "funcs_tot": 0,
    "branches_cov": 0, "branches_tot": 0,
}

src_files = []
for fobj in files:
    rel = rel_src(fobj["filename"])
    if not rel.startswith("src/") or not rel.endswith(".c"):
        continue
    src_files.append((rel, fobj))
    s = fobj["summary"]
    sub = subsystem_of(rel)
    row = {
        "rel": rel,
        "sub": sub,
        "lines_cov": s["lines"]["covered"], "lines_tot": s["lines"]["count"],
        "regions_cov": s["regions"]["covered"], "regions_tot": s["regions"]["count"],
        "funcs_cov": s["functions"]["covered"], "funcs_tot": s["functions"]["count"],
        "branches_cov": s["branches"]["covered"], "branches_tot": s["branches"]["count"],
    }
    file_rows.append(row)
    for bucket in (sub_stats[sub], tot_stats):
        bucket["files"] += 1
        bucket["lines_cov"] += row["lines_cov"]
        bucket["lines_tot"] += row["lines_tot"]
        bucket["regions_cov"] += row["regions_cov"]
        bucket["regions_tot"] += row["regions_tot"]
        bucket["funcs_cov"] += row["funcs_cov"]
        bucket["funcs_tot"] += row["funcs_tot"]
        bucket["branches_cov"] += row["branches_cov"]
        bucket["branches_tot"] += row["branches_tot"]

sub_order = ["core", "frontend", "safec", "ir", "opt", "backend", "emit", "link", "jit", "api", "cli"]
for k in sorted(sub_stats.keys()):
    if k not in sub_order:
        sub_order.append(k)

lines_out = []
lines_out.append("=== ZEUS Coverage Summary by Subsystem (.c files under src/) ===")
lines_out.append(f"{'Subsystem':<12} {'Files':>5} {'Lines':>16} {'Regions':>16} {'Funcs':>14} {'Branches':>16}")
lines_out.append("-" * 85)
for sub in sub_order:
    if sub not in sub_stats:
        continue
    st = sub_stats[sub]
    l_s = f"{pct(st['lines_cov'], st['lines_tot']):6.2f}% ({st['lines_cov']}/{st['lines_tot']})"
    r_s = f"{pct(st['regions_cov'], st['regions_tot']):6.2f}% ({st['regions_cov']}/{st['regions_tot']})"
    fn_s = f"{pct(st['funcs_cov'], st['funcs_tot']):6.2f}% ({st['funcs_cov']}/{st['funcs_tot']})"
    b_s = f"{pct(st['branches_cov'], st['branches_tot']):6.2f}% ({st['branches_cov']}/{st['branches_tot']})"
    lines_out.append(f"{sub:<12} {st['files']:>5} {l_s:>16} {r_s:>16} {fn_s:>14} {b_s:>16}")
lines_out.append("-" * 85)
st = tot_stats
l_s = f"{pct(st['lines_cov'], st['lines_tot']):6.2f}% ({st['lines_cov']}/{st['lines_tot']})"
r_s = f"{pct(st['regions_cov'], st['regions_tot']):6.2f}% ({st['regions_cov']}/{st['regions_tot']})"
fn_s = f"{pct(st['funcs_cov'], st['funcs_tot']):6.2f}% ({st['funcs_cov']}/{st['funcs_tot']})"
b_s = f"{pct(st['branches_cov'], st['branches_tot']):6.2f}% ({st['branches_cov']}/{st['branches_tot']})"
lines_out.append(f"{'TOTAL':<12} {st['files']:>5} {l_s:>16} {r_s:>16} {fn_s:>14} {b_s:>16}")

summary_text = "\n".join(lines_out) + "\n"
with open(summary_path, "w", encoding="utf-8") as f:
    f.write(summary_text)
print(summary_text, end="")

# 2. Ranked Hotspots Report
hot = []
hot.append("=== ZEUS Coverage Hotspots Report ===\n")

# Section A: Files ranked by lowest line coverage (and branch coverage)
hot.append("1. Files Ranked by Lowest Line Coverage (all .c files under src/):")
hot.append(f"{'File':<42} {'Line%':>7} {'MissL':>6} {'Reg%':>7} {'Func%':>7} {'Br%':>7} {'MissB':>6}")
hot.append("-" * 88)
for row in sorted(file_rows, key=lambda r: (pct(r["lines_cov"], r["lines_tot"]), -(r["lines_tot"] - r["lines_cov"]))):
    miss_l = row["lines_tot"] - row["lines_cov"]
    miss_b = row["branches_tot"] - row["branches_cov"]
    hot.append(
        f"{row['rel']:<42} "
        f"{pct(row['lines_cov'], row['lines_tot']):6.2f}% "
        f"{miss_l:>6} "
        f"{pct(row['regions_cov'], row['regions_tot']):6.2f}% "
        f"{pct(row['funcs_cov'], row['funcs_tot']):6.2f}% "
        f"{pct(row['branches_cov'], row['branches_tot']):6.2f}% "
        f"{miss_b:>6}"
    )

# Section B: Lowest-coverage functions (deduplicated by filename + name)
func_map = {}
for fn in functions:
    fnames = fn.get("filenames", [])
    if not fnames:
        continue
    rel = rel_src(fnames[0])
    if not rel.startswith("src/") or not rel.endswith(".c"):
        continue
    name = fn.get("name", "<anon>")
    # Strip file prefix for static functions like "file.c:foo"
    if ":" in name:
        name = name.split(":", 1)[1]
    key = (rel, name)
    regions = fn.get("regions", [])
    # regions tuple: [line_start, col_start, line_end, col_end, exec_count, file_id, expanded_file_id, kind]
    code_regs = [r for r in regions if len(r) >= 8 and r[5] == 0 and r[7] == 0]
    if not code_regs:
        continue
    tot_r = len(code_regs)
    cov_r = sum(1 for r in code_regs if r[4] > 0)
    span_lines = max(r[2] for r in code_regs) - min(r[0] for r in code_regs) + 1
    first_line = min(r[0] for r in code_regs)
    count = fn.get("count", 0)
    prev = func_map.get(key)
    if prev is None or count > prev["count"]:
        func_map[key] = {
            "rel": rel,
            "name": name,
            "line": first_line,
            "span": span_lines,
            "count": count,
            "cov_r": cov_r,
            "tot_r": tot_r,
            "miss_r": tot_r - cov_r,
        }

hot.append("\n2. Top 60 Uncovered / Lowest-Coverage Non-Trivial Functions (by uncovered regions, >= 3 regions):")
hot.append(f"{'Location':<52} {'Calls':>8} {'Reg%':>7} {'MissR':>6} {'Span':>5}")
hot.append("-" * 84)
func_list = [v for v in func_map.values() if v["tot_r"] >= 3 and v["miss_r"] > 0]
func_list.sort(key=lambda v: (-v["miss_r"], pct(v["cov_r"], v["tot_r"]), -v["span"]))
for v in func_list[:60]:
    loc = f"{v['rel']}:{v['line']} {v['name']}()"
    if len(loc) > 52:
        loc = loc[:49] + "..."
    hot.append(
        f"{loc:<52} {v['count']:>8} {pct(v['cov_r'], v['tot_r']):6.2f}% {v['miss_r']:>6} {v['span']:>5}"
    )

# Section C: High-risk 0-hit branches (branches in executed code where one side is taken and the other is 0)
hot.append("\n3. High-Risk One-Sided (0-Hit) Branches in Hot Code (top 80 by parent execution count):")
hot.append(f"{'Location':<40} {'True':>8} {'False':>8}  Source")
hot.append("-" * 100)
one_sided = []
src_cache = {}
for rel, fobj in src_files:
    branches = fobj.get("branches", [])
    if not branches:
        continue
    full = os.path.join(root, rel)
    if full not in src_cache:
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as sf:
                src_cache[full] = sf.readlines()
        except OSError:
            src_cache[full] = []
    slines = src_cache[full]
    for br in branches:
        # llvm-cov export branch format:
        # [line_start, col_start, line_end, col_end, exec_count, false_exec_count, file_id, expanded_file_id, kind]
        if len(br) < 9 or br[6] != 0:
            continue
        t_cnt = br[4]
        f_cnt = br[5]
        if t_cnt >= 10**15 or f_cnt >= 10**15:
            continue
        if (t_cnt > 0 and f_cnt == 0) or (f_cnt > 0 and t_cnt == 0):
            line_no = br[0]
            col_no = br[1]
            snippet = ""
            if 1 <= line_no <= len(slines):
                snippet = slines[line_no - 1].strip()
            if len(snippet) > 56:
                snippet = snippet[:53] + "..."
            one_sided.append((max(t_cnt, f_cnt), rel, line_no, col_no, t_cnt, f_cnt, snippet))

one_sided.sort(key=lambda x: (-x[0], x[1], x[2]))
for _, rel, ln, col, tc, fc, snip in one_sided[:80]:
    loc = f"{rel}:{ln}:{col}"
    hot.append(f"{loc:<40} {tc:>8} {fc:>8}  {snip}")

with open(hotspots_path, "w", encoding="utf-8") as f:
    f.write("\n".join(hot) + "\n")
print(f"[coverage] Reports written:")
print(f"  - Subsystem summary : {summary_path}")
print(f"  - Full llvm-cov     : build/cov/report.txt")
print(f"  - HTML drill-down   : build/cov/html/index.html")
print(f"  - Ranked hotspots   : {hotspots_path}")
PYEOF
