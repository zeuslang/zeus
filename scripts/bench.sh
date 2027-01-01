#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZEUS="${ROOT}/build/release/zeus"
LIB="${ROOT}/build/release/libzeus.a"
OUT_DIR="${ROOT}/build/bench"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ] || [ ! -f "${LIB}" ]; then
    MODE=release bash "${ROOT}/scripts/build.sh"
fi

if [ -z "${TCC:-}" ]; then
    if [ -x "${ROOT}/../../EXPERIMENTS/mtcc/tcc" ]; then
        TCC="${ROOT}/../../EXPERIMENTS/mtcc/tcc"
    elif [ -x "${ROOT}/../../MYTE/mtcc/tcc" ]; then
        TCC="${ROOT}/../../MYTE/mtcc/tcc"
    elif command -v tcc >/dev/null 2>&1; then
        TCC="$(command -v tcc)"
    else
        TCC=""
    fi
fi

# 1. Sub-ms In-Process JIT Latency Benchmark (libzeus vs mtcc/libtcc when present)
TCC_DIR=""
if [ -n "${TCC}" ]; then
    TCC_DIR="$(dirname "${TCC}")"
fi
if [ -n "${TCC_DIR}" ] && [ -f "${TCC_DIR}/libtcc.a" ] && [ -f "${TCC_DIR}/libtcc.h" ]; then
    cc -std=c11 -O2 -Wall -Wextra -Werror \
        -DBENCH_HAS_LIBTCC -I"${ROOT}/include" -I"${TCC_DIR}" \
        "${ROOT}/bench/bench_jit_latency.c" "${LIB}" "${TCC_DIR}/libtcc.a" -lm -lpthread \
        -o "${OUT_DIR}/bench_jit_latency"
    "${OUT_DIR}/bench_jit_latency" "${TCC_DIR}"
else
    cc -std=c11 -O2 -Wall -Wextra -Werror \
        -I"${ROOT}/include" \
        "${ROOT}/bench/bench_jit_latency.c" "${LIB}" -lm \
        -o "${OUT_DIR}/bench_jit_latency"
    "${OUT_DIR}/bench_jit_latency"
fi
echo ""

# 2. Runtime Macro-Benchmarks + Compile Speed + Peak RSS + Full Self-Compile
python3 - "${ROOT}" "${ZEUS}" "${OUT_DIR}" "${TCC}" << 'PY'
import os, re, subprocess, sys, time

root, zeus, out_dir, tcc = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
has_tcc = bool(tcc) and os.path.isfile(tcc) and os.access(tcc, os.X_OK)

def run_ms(cmd):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, check=True)
    dt = (time.perf_counter() - t0) * 1000.0
    return dt, p.stdout.strip()

def run_ms_rss(cmd):
    # Measure wall-clock ms and peak RSS (MiB) via macOS /usr/bin/time -l
    t0 = time.perf_counter()
    if os.path.exists("/usr/bin/time") and sys.platform == "darwin":
        p = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True, text=True, check=True)
        dt = (time.perf_counter() - t0) * 1000.0
        m = re.search(r"(\d+)\s+maximum resident set size", p.stderr)
        rss_mb = (int(m.group(1)) / (1024.0 * 1024.0)) if m else 0.0
        return dt, rss_mb
    p = subprocess.run(cmd, capture_output=True, text=True, check=True)
    dt = (time.perf_counter() - t0) * 1000.0
    return dt, 0.0

cols = [("zeus", "-O0"), ("zeus", "-O1"), ("zeus", "-O2")]
if has_tcc:
    cols.append(("mtcc", ""))
cols.extend([("clang", "-O0"), ("clang", "-O1"), ("clang", "-O2")])

# Create looped macro-benchmark wrappers around corpus kernels so runtime >> process launch overhead
def make_macro_wrapper(name, corpus_rel, reps):
    src_in = os.path.join(root, corpus_rel)
    body = open(src_in).read()
    # Rename main(void) -> _bench_main(void) and silence printf inside loop except final iter
    assert "int main(void)" in body, f"{corpus_rel} missing int main(void)"
    out_c = os.path.join(out_dir, f"macro_{name}.c")
    wrapped = (
        "#include <stdio.h>\n"
        "static int _bench_quiet = 1;\n"
        "#define printf(...) (_bench_quiet ? 0 : printf(__VA_ARGS__))\n"
        + body.replace("int main(void)", "static int _bench_main(void)")
        + "\n#undef printf\n"
        + f"int main(void) {{\n"
        + f"    int rc = 0;\n"
        + f"    for (int _r = 0; _r < {reps}; _r++) {{\n"
        + f"        _bench_quiet = (_r + 1 < {reps});\n"
        + f"        rc |= _bench_main();\n"
        + f"    }}\n"
        + f"    return rc;\n"
        + f"}}\n"
    )
    open(out_c, "w").write(wrapped)
    return out_c

bench_specs = [
    ("fib",           os.path.join(root, "bench", "fib.c")),
    ("mandelbrot",    os.path.join(root, "bench", "mandelbrot.c")),
    ("sieve_crc",     os.path.join(root, "bench", "sieve_crc.c")),
    ("vec_kernel",    os.path.join(root, "bench", "vec_kernel.c")),
    ("07_sha256",     make_macro_wrapper("07_sha256",     "tests/corpus/07_sha256.c",     800)),
    ("08_json",       make_macro_wrapper("08_json",       "tests/corpus/08_json_parser.c", 1500)),
    ("09_lz77_rb",    make_macro_wrapper("09_lz77_rb",    "tests/corpus/09_lz77_rbtree.c", 400)),
    ("11_linalg_fft", make_macro_wrapper("11_linalg_fft", "tests/corpus/11_linalg_fft.c",  600)),
]

print("=== ZEUS Runtime Performance Benchmarks (ms, lower is better; Ratio = zeus-O2 / clang-O2) ===")
header = f"{'Benchmark':<15}" + "".join(f" {(c + ' ' + f).strip():>10}" for c, f in cols) + f" {'Ratio':>8}"
print(header)
print("-" * len(header))

ratios = []
for name, src in bench_specs:
    times = {}
    ref_out = None
    for comp, flag in cols:
        key = (comp + " " + flag).strip()
        suffix = f"{comp}_{flag[1:]}" if flag else comp
        bin_path = os.path.join(out_dir, f"{name}_{suffix}")
        if comp == "zeus":
            obj_path = bin_path + ".o"
            subprocess.run([zeus, flag, "-c", src, "-o", obj_path], check=True)
            subprocess.run(["clang", obj_path, "-o", bin_path], check=True)
        elif comp == "mtcc":
            subprocess.run([tcc, "-B", os.path.dirname(tcc), src, "-o", bin_path], check=True)
        else:
            subprocess.run(["clang", "-std=c11", "-ffp-contract=off", flag, src, "-o", bin_path], check=True)
        best_ms = 1e9
        out_str = ""
        for _ in range(3):
            dt, out = run_ms([bin_path])
            if dt < best_ms:
                best_ms = dt
                out_str = out
        if ref_out is None:
            ref_out = out_str
        elif out_str != ref_out:
            print(f"ERROR: output mismatch on {name} {key}: {out_str!r} != {ref_out!r}", file=sys.stderr)
            sys.exit(1)
        times[key] = best_ms

    ratio = times["zeus -O2"] / times["clang -O2"] if times["clang -O2"] > 0 else 0.0
    ratios.append(ratio)
    row = f"{name:<15}" + "".join(f" {times[(c + ' ' + f).strip()]:8.2f}ms" for c, f in cols) + f" {ratio:7.2f}x"
    print(row)

geomean = 1.0
for r in ratios:
    geomean *= r
geomean = geomean ** (1.0 / len(ratios))
print("-" * len(header))
print(f"Geometric mean runtime ratio (zeus -O2 / clang -O2 across {len(ratios)} benchmarks): {geomean:.2f}x")

# Compile-speed benchmarks: 4k LOC and 40k LOC (wall ms, LOC/s, peak RSS)
for label_sz, nfuncs in [("4k", 500), ("40k", 5000)]:
    big_c = os.path.join(out_dir, f"compile_speed_{label_sz}.c")
    with open(big_c, "w") as f:
        for i in range(nfuncs):
            f.write(f"int fn_{i}(int a, int b) {{\n")
            f.write(f"    int s = a + {i};\n")
            f.write(f"    for (int k = 0; k < 10; k++) {{\n")
            f.write(f"        s = (s * 3 + b) ^ (k + {i});\n")
            f.write(f"    }}\n")
            f.write(f"    return s;\n")
            f.write(f"}}\n\n")
        f.write(f"int main(void) {{ return fn_0(1, 2) + fn_{nfuncs - 1}(3, 4); }}\n")

    lines = sum(1 for _ in open(big_c))
    print(f"\n=== Compile Speed & Peak RSS ({lines:,} LOC -> .o) ===")
    cmds = [
        ("zeus -O0", [zeus, "-O0", "-c", big_c, "-o", os.path.join(out_dir, f"cs_{label_sz}_zeus0.o")]),
        ("zeus -O1", [zeus, "-O1", "-c", big_c, "-o", os.path.join(out_dir, f"cs_{label_sz}_zeus1.o")]),
        ("zeus -O2", [zeus, "-O2", "-c", big_c, "-o", os.path.join(out_dir, f"cs_{label_sz}_zeus2.o")]),
    ]
    if has_tcc:
        cmds.append(("mtcc", [tcc, "-B", os.path.dirname(tcc), "-c", big_c, "-o", os.path.join(out_dir, f"cs_{label_sz}_tcc.o")]))
    cmds.extend([
        ("clang -O0", ["clang", "-std=c11", "-O0", "-c", big_c, "-o", os.path.join(out_dir, f"cs_{label_sz}_c0.o")]),
        ("clang -O2", ["clang", "-std=c11", "-O2", "-c", big_c, "-o", os.path.join(out_dir, f"cs_{label_sz}_c2.o")]),
    ])
    for label, cmd in cmds:
        best_dt = 1e9
        best_rss = 0.0
        for _ in range(3):
            dt, rss = run_ms_rss(cmd)
            if dt < best_dt:
                best_dt = dt
                best_rss = rss
        loc_s = lines / (best_dt / 1000.0)
        print(f"  {label:<10}: {best_dt:7.2f} ms  ({loc_s:10,.0f} LOC/s)  peak RSS={best_rss:5.1f} MiB")

# Full self-compile benchmark (all ZEUS sources -> .o)
bsh = open(os.path.join(root, "scripts", "sources.sh")).read()
m = re.search(r"LIB_SRCS=\((.*?)\)", bsh, re.S)
srcs = [t.strip('"').strip("'") for t in m.group(1).split() if t.strip('"').strip("'").endswith(".c")]
srcs.append("src/main.c")
total_loc = sum(sum(1 for _ in open(os.path.join(root, s))) for s in srcs)
inc_flags = [
    f"-I{root}/include", f"-I{root}/src",
    f'-DZEUS_BUILTIN_INCLUDE_DIR="{root}/include/zeus_builtin"',
]
sc_dir = os.path.join(out_dir, "self_compile")
os.makedirs(sc_dir, exist_ok=True)
print(f"\n=== Full Self-Compile Benchmark ({len(srcs)} files, {total_loc:,} LOC -> .o, sequential) ===")
for label, comp_cmd in [
    ("zeus -O0",   [zeus, "-O0"]),
    ("zeus -O2",   [zeus, "-O2"]),
    ("clang -O0", ["clang", "-std=c11", "-O0"]),
    ("clang -O2", ["clang", "-std=c11", "-O2"]),
]:
    t0 = time.perf_counter()
    for s in srcs:
        out_o = os.path.join(sc_dir, s.replace("/", "_") + ".o")
        subprocess.run(comp_cmd + inc_flags + ["-c", os.path.join(root, s), "-o", out_o], check=True)
    dt = (time.perf_counter() - t0) * 1000.0
    loc_s = total_loc / (dt / 1000.0)
    print(f"  {label:<10}: {dt:8.1f} ms  ({loc_s:9,.0f} LOC/s)")
PY

echo ""
echo "=== Safe C Compile & Runtime Benchmark (Plain C vs Runtime vs __bounds_proven) ==="
bash "${ROOT}/bench/bench_safec.sh"
