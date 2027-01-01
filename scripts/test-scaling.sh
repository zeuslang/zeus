#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZEUS="${ZEUS:-${ROOT}/build/release/zeus}"

if [[ ! -x "${ZEUS}" ]]; then
    MODE=release bash "${ROOT}/scripts/build.sh"
fi

TMP_DIR="$(mktemp -d /tmp/zeus_scaling.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

python3 - "${ZEUS}" "${TMP_DIR}" <<'PY'
import os
import statistics
import subprocess
import sys
import time

zeus = sys.argv[1]
tmp = sys.argv[2]
MAX_RATIO = 10.5

def gen_locals_blocks(scale):
    n = 512 * scale
    lines = ["#include <stdint.h>", "int64_t big_ssa(int64_t seed) {"]
    for i in range(n):
        lines.append(f"    int64_t v{i} = seed + {i};")
    lines.append("    int64_t acc = seed;")
    for i in range(n):
        prev = f"v{i - 1}" if i > 0 else "seed"
        lines.append(f"    if ((acc ^ {i}) & 1) {{ v{i} = ({prev} * 3) + {i + 1}; acc += v{i}; }}")
        lines.append(f"    else {{ v{i} = ({prev} + 7) ^ {i + 3}; acc -= v{i}; }}")
    lines.append("    int64_t sum = acc;")
    for i in range(0, n, 4):
        lines.append(f"    sum += v{i};")
    lines.append("    return sum;")
    lines.append("}")
    return "\n".join(lines) + "\n"

def gen_switch_ifelse(scale):
    n = 1024 * scale
    lines = ["#include <stdint.h>", "int big_switch(int x) {", "    int r = 0;", "    switch (x) {"]
    for i in range(n):
        lines.append(f"        case {i * 3}: r = {i * 7 + 1}; break;")
    lines.append("        default: r = -1; break;")
    lines.append("    }")
    lines.append("    return r;")
    lines.append("}")
    m = 512 * scale
    lines.append("int big_ifelse(int x) {")
    for i in range(m):
        kw = "if" if i == 0 else "else if"
        lines.append(f"    {kw} (x == {i}) return {i * 5 + 3};")
    lines.append("    else return -1;")
    lines.append("}")
    return "\n".join(lines) + "\n"

def gen_structs_enums_macros(scale):
    n = 1024 * scale
    lines = ["#include <stdint.h>"]
    for i in range(n):
        lines.append(f"#define M_CONST_{i} ({i} * 3 + 1)")
    lines.append("enum BigEnum {")
    for i in range(n):
        lines.append(f"    E_ITEM_{i} = M_CONST_{i},")
    lines.append("    E_ITEM_END")
    lines.append("};")
    nf = 512 * scale
    lines.append("struct BigStruct {")
    for i in range(nf):
        lines.append(f"    int32_t f_{i};")
    lines.append("};")
    lines.append("int64_t use_tables(struct BigStruct *s) {")
    lines.append("    int64_t acc = 0;")
    for i in range(nf):
        lines.append(f"    s->f_{i} = (int32_t)E_ITEM_{i};")
        lines.append(f"    acc += s->f_{i};")
    for i in range(nf, n):
        lines.append(f"    acc += E_ITEM_{i};")
    lines.append("    return acc;")
    lines.append("}")
    return "\n".join(lines) + "\n"

def gen_safec_funcs(scale):
    n = 128 * scale
    lines = [
        "#include <safec.h>",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "static const int * _Nonnull _Lifetime_bound sc_pick(const int *__counted_by(len) _Nonnull a, size_t len, size_t idx) {",
        "    if (len == 0u) { return a; }",
        "    size_t k = idx % len;",
        "    return &a[k];",
        "}",
    ]
    for i in range(n):
        lines.extend([
            f"static int64_t sc_fn_{i}(const int *__counted_by(len) _Nonnull arr, size_t len, int *__single _Nullable out_p) {{",
            "    int64_t sum = 0;",
            "    for (size_t k = 0u; k < len; k++) {",
            f"        sum += (int64_t)arr[k] + {i};",
            "    }",
            "    if (len > 0u) {",
            f"        const int *p = sc_pick(arr, len, {i}u);",
            "        sum += *p;",
            "    }",
            "    if (out_p != (void *)0) {",
            "        *out_p = (int)sum;",
            "    }",
            "    return sum;",
            "}",
        ])
    lines.append("int64_t sc_driver(const int *__counted_by(len) _Nonnull arr, size_t len) {")
    lines.append("    int64_t total = 0;")
    lines.append("    int sink = 0;")
    for i in range(n):
        lines.append(f"    total += sc_fn_{i}(arr, len, &sink);")
    lines.append("    return total + sink;")
    lines.append("}")
    return "\n".join(lines) + "\n"

def measure_compile(name, scale, src_text, extra_flags):
    cpath = os.path.join(tmp, f"{name}_{scale}x.c")
    opath = os.path.join(tmp, f"{name}_{scale}x.o")
    with open(cpath, "w", encoding="utf-8") as f:
        f.write(src_text)
    cmd = [zeus, "-O2", "-Wall", "-Wextra"] + extra_flags + ["-c", cpath, "-o", opath]
    # Warmup
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(f"[scaling] FAIL compiling {name} ({scale}x): rc={res.returncode}\n{res.stderr}\n")
        sys.exit(1)
    samples = []
    for _ in range(3):
        t0 = time.perf_counter()
        res = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.perf_counter()
        if res.returncode != 0:
            sys.stderr.write(f"[scaling] FAIL compiling {name} ({scale}x): rc={res.returncode}\n{res.stderr}\n")
            sys.exit(1)
        samples.append((t1 - t0) * 1000.0)
    return statistics.median(samples)

# Negative control: verify ratio check rejects quadratic growth
def check_ratio(t1, t8, limit):
    return (t8 / t1) <= limit

if check_ratio(10.0, 640.0, MAX_RATIO):
    sys.stderr.write("[scaling] FAIL: negative control accepted 64x quadratic series!\n")
    sys.exit(1)

workloads = [
    ("locals_blocks_ssa", gen_locals_blocks, []),
    ("switch_ifelse", gen_switch_ifelse, []),
    ("structs_enums_macros", gen_structs_enums_macros, []),
    ("safec_funcs", gen_safec_funcs, ["-fsafe-c"]),
]

print(f"[scaling] Measuring concentric 1x -> 2x -> 4x -> 8x compile scaling (limit: t(8x)/t(1x) <= {MAX_RATIO:.1f}x)...")
failed = False
for name, gen_fn, flags in workloads:
    times = {}
    for sc in (1, 2, 4, 8):
        times[sc] = measure_compile(name, sc, gen_fn(sc), flags)
    r2 = times[2] / times[1]
    r4 = times[4] / times[1]
    r8 = times[8] / times[1]
    status = "PASS" if r8 <= MAX_RATIO else "FAIL"
    print(f"  {name:22s}: 1x={times[1]:7.2f}ms  2x={times[2]:7.2f}ms ({r2:4.2f}x)  "
          f"4x={times[4]:7.2f}ms ({r4:4.2f}x)  8x={times[8]:7.2f}ms ({r8:5.2f}x)  [{status}]")
    if r8 > MAX_RATIO:
        failed = True

if failed:
    sys.stderr.write(f"[scaling] FAILED: one or more workloads exceeded {MAX_RATIO:.1f}x at 8x scale (hidden super-linear pass)!\n")
    sys.exit(1)
print("[scaling] OK: ALL 4 workloads scaled quasi-linearly (1x -> 8x <= 10.5x)!")
PY
