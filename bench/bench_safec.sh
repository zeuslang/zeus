#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZEUS="${ROOT}/build/release/zeus"
OUT_DIR="${ROOT}/build/release/bench_safec"
mkdir -p "${OUT_DIR}"

if [ ! -x "${ZEUS}" ]; then
    MODE=release bash "${ROOT}/scripts/build.sh"
fi

# Generate a clean compute kernel that compiles in BOTH plain C11 and Safe C (__bounds_proven / runtime)
cat > "${OUT_DIR}/kernel_runtime.c" << 'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int64_t dot_kernel(const int *__counted_by(n) a,
                          const int *__counted_by(n) b, int n) {
    int64_t sum = 0;
    for (int i = 0; i < n; i++) {
        sum += (int64_t)a[i] * (int64_t)b[i];
    }
    return sum;
}

static int64_t stencil_kernel(const int *__counted_by(n) a, int n) {
    int64_t acc = 0;
    for (int i = 1; i + 1 < n; i++) {
        acc += (int64_t)a[i - 1] + (int64_t)a[i] * 2 + (int64_t)a[i + 1];
    }
    return acc;
}

int main(void) {
    const int N = 4096;
    int a[4096];
    int b[4096];
    for (int i = 0; i < N; i++) {
        a[i] = (i * 17 + 3) & 255;
        b[i] = (i * 31 + 7) & 255;
    }
    int64_t total = 0;
    for (int rep = 0; rep < 20000; rep++) {
        total += dot_kernel(a, b, N);
        total += stencil_kernel(a, N);
    }
    printf("%lld\n", (long long)total);
    return 0;
}
EOF

sed 's/^static int64_t dot_kernel/__bounds_proven\nstatic int64_t dot_kernel/; s/^static int64_t stencil_kernel/__bounds_proven\nstatic int64_t stencil_kernel/' \
    "${OUT_DIR}/kernel_runtime.c" > "${OUT_DIR}/kernel_proven.c"

# Also generate a ~500-LOC Safe C translation unit to benchmark compile speed
python3 - "${OUT_DIR}/compile_bench.c" << 'PY'
import sys
out = sys.argv[1]
with open(out, "w") as f:
    f.write("#include <stdint.h>\n")
    for k in range(80):
        f.write(f"""
__bounds_proven
int fn_{k}(const int *__counted_by(n) a, const int *__counted_by(n) b, int n) {{
    int s = {k};
    for (int i = 0; i < n; i++) {{
        s += a[i] * b[i];
    }}
    return s;
}}
""")
    f.write("int main(void) { int a[8]={1,2,3,4,5,6,7,8}; return fn_0(a, a, 8) == 204 ? 0 : 1; }\n")
PY

python3 - "${ZEUS}" "${ROOT}/include/zeus_builtin" "${OUT_DIR}" << 'PY'
import subprocess, sys, time, os

zeus, binc, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
cbench = f"{outdir}/compile_bench.c"
loc = sum(1 for _ in open(cbench))

def time_cmd(cmd, reps=5):
    times = []
    for _ in range(reps):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode != 0:
            print("CMD FAILED:", cmd, r.stderr.decode())
            sys.exit(1)
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    return times[len(times)//2]

print(f"=== Compile Speed Benchmark ({loc} LOC, median of 5 runs) ===")
c_zeus_plain = time_cmd([zeus, "-O2", "-I", binc, "-include", f"{binc}/safec.h", "-c", cbench, "-o", f"{outdir}/cb_plain.o"])
c_zeus_rt    = time_cmd([zeus, "-fsafe-c", "-fsafe-c-bounds=runtime", "-O2", "-c", cbench, "-o", f"{outdir}/cb_rt.o"])
c_zeus_prov  = time_cmd([zeus, "-fsafe-c", "-fsafe-c-bounds=proven", "-O2", "-c", cbench, "-o", f"{outdir}/cb_prov.o"])
c_clang     = time_cmd(["cc", "-std=c11", "-O2", "-I", binc, "-include", f"{binc}/safec.h", "-c", cbench, "-o", f"{outdir}/cb_clang.o"])

for label, ms in [
    ("zeus -O2 (plain C11)", c_zeus_plain),
    ("zeus -fsafe-c -O2 (runtime)", c_zeus_rt),
    ("zeus -fsafe-c -O2 (proven)", c_zeus_prov),
    ("clang -O2 (plain C11)", c_clang),
]:
    locs = loc / (ms / 1000.0)
    print(f"  {label:32s}: {ms:7.2f} ms  ({locs:9.0f} LOC/s)")

print("\n=== Runtime Performance Benchmark (dot + stencil, 4096 ints x 20000 reps, median of 5) ===")
bins = [
    ("zeus -O2 (plain C11)", [zeus, "-O2", "-I", binc, "-include", f"{binc}/safec.h", f"{outdir}/kernel_runtime.c", "-o", f"{outdir}/k_plain"], f"{outdir}/k_plain"),
    ("zeus -fsafe-c -O2 (runtime)", [zeus, "-fsafe-c", "-fsafe-c-bounds=runtime", "-O2", f"{outdir}/kernel_runtime.c", "-o", f"{outdir}/k_rt"], f"{outdir}/k_rt"),
    ("zeus -fsafe-c -O2 (__bounds_proven)", [zeus, "-fsafe-c", "-fsafe-c-bounds=proven", "-O2", f"{outdir}/kernel_proven.c", "-o", f"{outdir}/k_prov"], f"{outdir}/k_prov"),
    ("clang -O2 (plain C11)", ["cc", "-std=c11", "-O2", "-I", binc, "-include", f"{binc}/safec.h", f"{outdir}/kernel_runtime.c", "-o", f"{outdir}/k_clang"], f"{outdir}/k_clang"),
]
ref_out = None
plain_ms = None
for label, cmd, exe in bins:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print("BUILD FAILED:", label, r.stderr)
        sys.exit(1)
    out = subprocess.check_output([exe]).decode().strip()
    if ref_out is None: ref_out = out
    assert out == ref_out, f"Output mismatch for {label}: {out} != {ref_out}"
    ms = time_cmd([exe], reps=5)
    if plain_ms is None: plain_ms = ms
    ratio = ms / plain_ms
    print(f"  {label:36s}: {ms:7.2f} ms  ({ratio:5.2f}x vs zeus -O2)")
PY
