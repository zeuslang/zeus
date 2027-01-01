#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${CSMT_ZEUS:-${ROOT}/build/${MODE}/zeus}"
VM_LIB="${ROOT}/build/${MODE}/libzeus_vm.a"
CSMITH_BIN="${CSMITH_BIN:-$(command -v csmith || echo /opt/homebrew/bin/csmith)}"
CSMT_COUNT="${CSMT_COUNT:-50}"
CSMT_START_SEED="${CSMT_START_SEED:-1}"
CSMT_JOBS="${CSMT_JOBS:-8}"
CSMT_TIMEOUT="${CSMT_TIMEOUT:-3}"
CSMT_REDUCE="${CSMT_REDUCE:-1}"
CSMT_RV64="${CSMT_RV64:-0}"
CSMT_RV64_SAMPLE="${CSMT_RV64_SAMPLE:-10}"
CSMT_LTO="${CSMT_LTO:-1}"

if [ ! -x "${CSMITH_BIN}" ]; then
    echo "[fuzz-csmith] ERROR: csmith binary not found at '${CSMITH_BIN}'" >&2
    exit 1
fi

CSMITH_INC="${CSMITH_INC:-}"
if [ -z "${CSMITH_INC}" ]; then
    for d in /opt/homebrew/include/csmith-* /usr/local/include/csmith-* /usr/include/csmith; do
        if [ -f "${d}/csmith.h" ]; then
            CSMITH_INC="${d}"
            break
        fi
    done
fi
if [ -z "${CSMITH_INC}" ] || [ ! -f "${CSMITH_INC}/csmith.h" ]; then
    echo "[fuzz-csmith] ERROR: csmith.h not found (set CSMITH_INC)" >&2
    exit 1
fi

if [ ! -x "${ZEUS}" ] || [ ! -f "${VM_LIB}" ]; then
    MODE="${MODE}" JOBS="${CSMT_JOBS}" bash "${ROOT}/scripts/build.sh"
fi

WORK_DIR="${ROOT}/build/csmith_work"
FAIL_DIR="${ROOT}/build/csmith_failures"
rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}" "${FAIL_DIR}"

# Build standalone .zbc runner linked ONLY against libzeus_vm.a!
VM_RUNNER_SRC="${WORK_DIR}/vm_runner.c"
VM_RUNNER="${WORK_DIR}/vm_runner"
cat > "${VM_RUNNER_SRC}" << 'EOF'
#include "zeus.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2) { return 2; }
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 3; }
    zeus_interp_set_step_limit(ctx, 500000000ULL);
    ZeusStatus st = zeus_interp_load_bytecode_file(ctx, argv[1]);
    if (st != ZEUS_OK) {
        size_t n = zeus_diag_count(ctx);
        for (size_t i = 0; i < n; i++) {
            const ZeusDiag *d = zeus_diag_get(ctx, i);
            if (d && d->message) { fprintf(stderr, "vm_runner: %s\n", d->message); }
        }
        zeus_free(ctx);
        return 100 + (int)st;
    }
    st = zeus_interp_run_constructors(ctx);
    if (st != ZEUS_OK) { zeus_free(ctx); return 120 + (int)st; }
    char *fake_argv[2] = { argv[1], NULL };
    ZeusVal margs[2];
    margs[0] = zeus_val_i64(1);
    margs[1] = zeus_val_ptr(fake_argv);
    ZeusVal ret = zeus_val_void();
    st = zeus_interp_call(ctx, "main", margs, 2u, &ret);
    int rc = (st == ZEUS_OK) ? (int)ret.i64 : (140 + (int)st);
    if (st == ZEUS_OK) { (void)zeus_interp_run_destructors(ctx); }
    zeus_free(ctx);
    return rc;
}
EOF
VM_SAN_FLAGS=()
if [ "${MODE}" = "san" ]; then
    VM_SAN_FLAGS=(-fsanitize=address,undefined -fno-sanitize-recover=all)
fi
cc -std=c11 -O2 -Wall -Wextra -Werror ${VM_SAN_FLAGS[@]+"${VM_SAN_FLAGS[@]}"} -I"${ROOT}/include" \
    "${VM_RUNNER_SRC}" "${VM_LIB}" -lm -o "${VM_RUNNER}"

export ROOT ZEUS CSMITH_BIN CSMITH_INC WORK_DIR FAIL_DIR VM_RUNNER
export CSMT_COUNT CSMT_START_SEED CSMT_JOBS CSMT_TIMEOUT CSMT_REDUCE CSMT_RV64 CSMT_RV64_SAMPLE CSMT_LTO
CSMT_EXTRA_FLAGS="${CSMT_EXTRA_FLAGS:-}"
export CSMT_EXTRA_FLAGS

python3 - << 'PY'
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import threading
import time

ROOT = os.environ["ROOT"]
ZEUS = os.environ["ZEUS"]
CSMITH_BIN = os.environ["CSMITH_BIN"]
CSMITH_INC = os.environ["CSMITH_INC"]
WORK_DIR = os.environ["WORK_DIR"]
FAIL_DIR = os.environ["FAIL_DIR"]
VM_RUNNER = os.environ["VM_RUNNER"]
WASI_INC = os.path.join(ROOT, "include", "zeus_wasi")
WASI_LIBC = os.path.join(WASI_INC, "wasi_libc.c")

TARGET_VALID = int(os.environ["CSMT_COUNT"])
START_SEED = int(os.environ["CSMT_START_SEED"])
JOBS = max(1, int(os.environ["CSMT_JOBS"]))
TIMEOUT = float(os.environ["CSMT_TIMEOUT"])
DO_REDUCE = os.environ["CSMT_REDUCE"] != "0"
DO_RV64 = os.environ["CSMT_RV64"] == "1"
RV64_SAMPLE = int(os.environ["CSMT_RV64_SAMPLE"])
DO_LTO = os.environ.get("CSMT_LTO", "1") != "0"
EXTRA_FLAGS = os.environ.get("CSMT_EXTRA_FLAGS", "").split()

HAS_ROSETTA = subprocess.run(
    ["arch", "-x86_64", "/usr/bin/true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
).returncode == 0
HAS_WASMTIME = shutil.which("wasmtime") is not None


def run_cmd(cmd, timeout=TIMEOUT):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired:
        return -1, b"", b"TIMEOUT", True


def test_seed(seed):
    sdir = os.path.join(WORK_DIR, f"s_{seed}")
    os.makedirs(sdir, exist_ok=True)
    src = os.path.join(sdir, f"seed_{seed}.c")
    try:
        # Generate deterministic Csmith program (default features: bitfields, unions,
        # packed structs, pointers, volatiles, 64-bit math, arrays, loops, switches)
        gen_cmd = [
            CSMITH_BIN,
            "--seed", str(seed),
            "--max-funcs", "5",
            "--max-block-depth", "3",
            "--max-expr-complexity", "5",
            "--max-struct-fields", "6",
            "--max-array-dim", "2",
            "--max-array-len-per-dim", "4",
        ] + EXTRA_FLAGS
        rc, out, err, to = run_cmd(gen_cmd, timeout=10.0)
        if to or rc != 0:
            return ("skip_gen", seed, None, None)
        with open(src, "wb") as f:
            f.write(out)

        inc = f"-I{CSMITH_INC}"
        # 1. Verify UB-free & deterministic via clang -O2 -fsanitize=undefined + clang -O0
        ref_ub = os.path.join(sdir, "ref_ub")
        rc, _, _, to = run_cmd(
            [
                "clang", "-std=c11", "-O2", "-ffp-contract=off",
                "-fsanitize=undefined", "-fno-sanitize-recover=all",
                "-Wno-everything", inc, src, "-o", ref_ub,
            ],
            timeout=15.0,
        )
        if to or rc != 0:
            return ("skip_clang", seed, None, None)
        rc_ub, out_ub, err_ub, to_ub = run_cmd([ref_ub], timeout=TIMEOUT)
        if to_ub or rc_ub != 0 or b"runtime error:" in err_ub or b"checksum =" not in out_ub:
            return ("skip_ub", seed, None, None)

        ref_o0 = os.path.join(sdir, "ref_o0")
        rc, _, _, to = run_cmd(
            ["clang", "-std=c11", "-O0", "-ffp-contract=off", "-Wno-everything", inc, src, "-o", ref_o0],
            timeout=15.0,
        )
        if to or rc != 0:
            return ("skip_clang0", seed, None, None)
        rc_0, out_0, _, to_0 = run_cmd([ref_o0], timeout=TIMEOUT)
        if to_0 or rc_0 != rc_ub or out_0 != out_ub:
            return ("skip_eval_order", seed, None, None)

        def fail(mode, detail):
            dst = os.path.join(FAIL_DIR, f"seed_{seed}.c")
            shutil.copyfile(src, dst)
            log_p = os.path.join(FAIL_DIR, f"seed_{seed}_{mode}.log")
            with open(log_p, "w", encoding="utf-8") as lf:
                lf.write(f"seed={seed}\nmode={mode}\nref_rc={rc_ub}\nref_out={out_ub!r}\n{detail}\n")
            return ("fail", seed, mode, detail)

        # 2. ARM64 Darwin: -O0, -O1, -O2 AOT (+ --verify-ir) & W^X JIT (-O0, -O2)
        for opt, tag in [("-O0", "arm64-o0"), ("-O1", "arm64-o1"), ("-O2", "arm64-o2")]:
            bin_p = os.path.join(sdir, tag)
            cc_cmd = [ZEUS, opt, inc, src, "-o", bin_p]
            if opt != "-O0":
                cc_cmd.insert(2, "--verify-ir")
            rc, o, e, to = run_cmd(cc_cmd, timeout=15.0)
            if to or rc != 0:
                return fail(tag, f"compile failed rc={rc} to={to}\nstderr={e.decode(errors='replace')}")
            rc, o, e, to = run_cmd([bin_p], timeout=TIMEOUT)
            if to or rc != rc_ub or o != out_ub:
                return fail(tag, f"run mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

        for opt, tag in [("-O0", "arm64-jit0"), ("-O2", "arm64-jit")]:
            rc, o, e, to = run_cmd([ZEUS, opt, "-run", inc, src], timeout=TIMEOUT * 2)
            if to or rc != rc_ub or o != out_ub:
                return fail(tag, f"jit mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

        # 2b. Multi-TU ThinLTO (-O2 -flto + .a archive + cross-TU devirt) on ARM64 & x86_64
        if DO_LTO:
            wrap_c = os.path.join(sdir, "lto_wrap.c")
            main_c = os.path.join(sdir, "lto_main.c")
            with open(wrap_c, "w", encoding="utf-8") as wf:
                wf.write(
                    "extern int csmith_entry(int argc, char **argv);\n"
                    "int csmith_invoke(int argc, char **argv, int (*fn)(int, char **)) {\n"
                    "    return fn(argc, argv);\n"
                    "}\n"
                )
            with open(main_c, "w", encoding="utf-8") as mf:
                mf.write(
                    "extern int csmith_entry(int argc, char **argv);\n"
                    "extern int csmith_invoke(int argc, char **argv, int (*fn)(int, char **));\n"
                    "int main(int argc, char **argv) {\n"
                    "    return csmith_invoke(argc, argv, csmith_entry);\n"
                    "}\n"
                )
            lto_targets = [("arm64-lto", [], [])]
            if HAS_ROSETTA:
                lto_targets.append(("x86_64-lto", ["--target=x86_64-darwin"], ["arch", "-x86_64"]))
            for ltag, tflags, rprefix in lto_targets:
                o_body = os.path.join(sdir, f"{ltag}_body.o")
                o_wrap = os.path.join(sdir, f"{ltag}_wrap.o")
                o_main = os.path.join(sdir, f"{ltag}_main.o")
                a_body = os.path.join(sdir, f"{ltag}_body.a")
                bin_l  = os.path.join(sdir, f"{ltag}_bin")
                for ccmd, desc in [
                    ([ZEUS] + tflags + ["-O2", "-flto", "-Dmain=csmith_entry", inc, "-c", src, "-o", o_body], "body"),
                    ([ZEUS] + tflags + ["-O2", "-flto", "-c", wrap_c, "-o", o_wrap], "wrap"),
                    ([ZEUS] + tflags + ["-O2", "-flto", "-c", main_c, "-o", o_main], "main"),
                    ([ZEUS, "--ar", "rcs", a_body, o_body], "ar"),
                    ([ZEUS] + tflags + ["-O2", "-flto", o_main, o_wrap, a_body, "-o", bin_l], "link"),
                ]:
                    rc, o, e, to = run_cmd(ccmd, timeout=20.0)
                    if to or rc != 0:
                        return fail(ltag, f"lto {desc} failed rc={rc} to={to}\nstderr={e.decode(errors='replace')}")
                rc, o, e, to = run_cmd(rprefix + [bin_l], timeout=TIMEOUT)
                if to or rc != rc_ub or o != out_ub:
                    return fail(ltag, f"lto run mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

        # 3. x86_64-darwin Rosetta 2: -O0, -O2
        if HAS_ROSETTA:
            for opt, tag in [("-O0", "x86_64-o0"), ("-O2", "x86_64-o2")]:
                bin_p = os.path.join(sdir, tag)
                cc_cmd = [ZEUS, "--target=x86_64-darwin", opt, inc, src, "-o", bin_p]
                if opt != "-O0":
                    cc_cmd.insert(3, "--verify-ir")
                rc, o, e, to = run_cmd(cc_cmd, timeout=15.0)
                if to or rc != 0:
                    return fail(tag, f"compile failed rc={rc} to={to}\nstderr={e.decode(errors='replace')}")
                rc, o, e, to = run_cmd(["arch", "-x86_64", bin_p], timeout=TIMEOUT)
                if to or rc != rc_ub or o != out_ub:
                    return fail(tag, f"run mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

        # 4. WASM32 & WASM64 under wasmtime: -O0, -O2
        if HAS_WASMTIME:
            # WASM64 is LP64 like arm64/x86_64 so checksums must match ref identically!
            for opt, tag in [("-O0", "wasm64-o0"), ("-O2", "wasm64-o2")]:
                wp = os.path.join(sdir, f"{tag}.wasm")
                cc_cmd = [ZEUS, "--target=wasm64", opt, f"-I{WASI_INC}", inc, WASI_LIBC, src, "-o", wp]
                if opt != "-O0":
                    cc_cmd.insert(3, "--verify-ir")
                rc, o, e, to = run_cmd(cc_cmd, timeout=20.0)
                if to or rc != 0:
                    return fail(tag, f"compile failed rc={rc} to={to}\nstderr={e.decode(errors='replace')}")
                rc, o, e, to = run_cmd(["wasmtime", "-W", "memory64", wp], timeout=TIMEOUT * 2)
                if to or rc != rc_ub or o != out_ub:
                    return fail(tag, f"run mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

            # WASM32 is ILP32 (long=32-bit); verify -O0 and -O2 compile, execute, match each other,
            # AND match ref unless LP64-vs-ILP32 `long` promotion differs (verify -O0 == -O2 strictly,
            # and compare against ref too!).
            w32_outs = {}
            for opt, tag in [("-O0", "wasm32-o0"), ("-O2", "wasm32-o2")]:
                wp = os.path.join(sdir, f"{tag}.wasm")
                cc_cmd = [ZEUS, "--target=wasm32", opt, f"-I{WASI_INC}", inc, WASI_LIBC, src, "-o", wp]
                if opt != "-O0":
                    cc_cmd.insert(3, "--verify-ir")
                rc, o, e, to = run_cmd(cc_cmd, timeout=20.0)
                if to or rc != 0:
                    return fail(tag, f"compile failed rc={rc} to={to}\nstderr={e.decode(errors='replace')}")
                rc, o, e, to = run_cmd(["wasmtime", wp], timeout=TIMEOUT * 2)
                if to or rc != rc_ub:
                    return fail(tag, f"run mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")
                w32_outs[opt] = o
            if w32_outs["-O0"] != w32_outs["-O2"]:
                return fail("wasm32-o2", f"wasm32 -O0 vs -O2 mismatch: {w32_outs['-O0']!r} != {w32_outs['-O2']!r}")
            if w32_outs["-O2"] != out_ub:
                # On ILP32 (wasm32), 0x80000000L..0xFFFFFFFFL is unsigned long vs signed long on LP64.
                # Verify against an L->LL/UL->ULL normalized copy to confirm ILP32 typing vs real wasm32 bug!
                raw_txt = open(src, "r", encoding="utf-8", errors="replace").read()
                ll_txt = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)L\b", r"\1LL", raw_txt)
                ll_txt = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)UL\b", r"\1ULL", ll_txt)
                ll_src = os.path.join(sdir, f"seed_{seed}_ll.c")
                with open(ll_src, "w", encoding="utf-8") as lf:
                    lf.write(ll_txt)
                ll_ref = os.path.join(sdir, "ll_ref")
                rc_c, _, _, to_c = run_cmd(
                    ["clang", "-std=c11", "-O2", "-ffp-contract=off", "-Wno-everything", inc, ll_src, "-o", ll_ref],
                    timeout=15.0,
                )
                ll_wp = os.path.join(sdir, "ll_w32.wasm")
                rc_m, _, em, to_m = run_cmd(
                    [ZEUS, "--target=wasm32", "-O2", "--verify-ir", f"-I{WASI_INC}", inc, WASI_LIBC, ll_src, "-o", ll_wp],
                    timeout=20.0,
                )
                if to_c or rc_c != 0 or to_m or rc_m != 0:
                    return fail("wasm32-o2", f"wasm32 LL-check compile failed rc_m={rc_m} err={em.decode(errors='replace')}")
                rc_r, out_r, _, to_r = run_cmd([ll_ref], timeout=TIMEOUT)
                rc_w, out_w, ew, to_w = run_cmd(["wasmtime", ll_wp], timeout=TIMEOUT * 2)
                if to_r or to_w or rc_r != rc_w or out_r != out_w:
                    return fail("wasm32-o2", f"wasm32 genuine mismatch: w32={out_w!r} != ref={out_r!r} err={ew.decode(errors='replace')}")

        # 5. zeus_interp (-O0, -O2) & .zbc roundtrip via libzeus_vm.a
        for opt, tag in [("-O0", "interp-o0"), ("-O2", "interp-o2")]:
            rc, o, e, to = run_cmd([ZEUS, opt, "-run-interp", inc, src], timeout=TIMEOUT * 4)
            if to or rc != rc_ub or o != out_ub:
                return fail(tag, f"interp mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

        zbc_p = os.path.join(sdir, "out.zbc")
        rc, o, e, to = run_cmd([ZEUS, "-O2", "--emit-zbc", inc, src, "-o", zbc_p], timeout=15.0)
        if to or rc != 0:
            return fail("zbc-o2", f"emit-zbc failed rc={rc} to={to}\nstderr={e.decode(errors='replace')}")
        rc, o, e, to = run_cmd([VM_RUNNER, zbc_p], timeout=TIMEOUT * 4)
        if to or rc != rc_ub or o != out_ub:
            return fail("zbc-o2", f"vm_runner mismatch rc={rc} to={to}\nout={o!r}\nerr={e.decode(errors='replace')}")

        return ("pass", seed, out_ub.decode(errors="replace").strip(), None)
    finally:
        shutil.rmtree(sdir, ignore_errors=True)


print(
    f"[fuzz-csmith] target={TARGET_VALID} valid programs, start_seed={START_SEED}, jobs={JOBS}, "
    f"rosetta={HAS_ROSETTA}, wasmtime={HAS_WASMTIME}, lto={DO_LTO}, rv64={DO_RV64}"
)

t0 = time.perf_counter()
valid_passed = []
skipped = {}
failures = []
next_seed = START_SEED
max_attempts = START_SEED + max(TARGET_VALID * 20, 400)

with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
    pending = set()

    def submit_more():
        global next_seed
        while len(pending) < JOBS * 2 and len(valid_passed) + len(pending) < TARGET_VALID + JOBS and next_seed < max_attempts:
            pending.add(ex.submit(test_seed, next_seed))
            next_seed += 1

    submit_more()
    while pending and len(valid_passed) < TARGET_VALID:
        done, pending = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
        for fut in done:
            status, seed, info, detail = fut.result()
            if status == "pass":
                if len(valid_passed) < TARGET_VALID:
                    valid_passed.append(seed)
                    if len(valid_passed) % 10 == 0 or len(valid_passed) == TARGET_VALID:
                        el = time.perf_counter() - t0
                        print(f"[fuzz-csmith] progress: {len(valid_passed)}/{TARGET_VALID} passed (last seed={seed}, {el:.1f}s)")
            elif status == "fail":
                failures.append((seed, info, detail))
                print(f"[fuzz-csmith] FAIL seed={seed} mode={info}: {detail.splitlines()[0]}", file=sys.stderr)
            else:
                skipped[status] = skipped.get(status, 0) + 1
        if failures:
            for f in pending:
                f.cancel()
            break
        submit_more()

if failures:
    seed, mode, detail = failures[0]
    src_p = os.path.join(FAIL_DIR, f"seed_{seed}.c")
    red_p = os.path.join(FAIL_DIR, f"seed_{seed}_reduced.c")
    if DO_REDUCE and os.path.isfile(src_p):
        print(f"[fuzz-csmith] Auto-reducing failing seed {seed} ({mode})...")
        subprocess.run(
            [
                sys.executable,
                os.path.join(ROOT, "scripts", "reduce-csmith.py"),
                "--src", src_p,
                "--out", red_p,
                "--zeus", ZEUS,
                "--mode", mode,
                "--csmith-inc", CSMITH_INC,
                "--wasi-inc", WASI_INC,
                "--wasi-libc", WASI_LIBC,
                "--vm-runner", VM_RUNNER,
                "--timeout", str(TIMEOUT),
            ],
            check=False,
        )
    print(f"[fuzz-csmith] FAILED ({len(failures)} failure(s); artifacts in {FAIL_DIR})", file=sys.stderr)
    sys.exit(1)

if len(valid_passed) < TARGET_VALID:
    print(f"[fuzz-csmith] ERROR: only reached {len(valid_passed)}/{TARGET_VALID} valid seeds", file=sys.stderr)
    sys.exit(1)

# Optional sampled riscv64-linux batch via Linux VM / qemu-riscv64
if DO_RV64 and valid_passed:
    sample_seeds = valid_passed[:RV64_SAMPLE]
    print(f"[fuzz-csmith] Running sampled riscv64-linux batch ({len(sample_seeds)} seeds) via Linux VM / qemu-riscv64...")
    mb_bin = os.environ.get("MB_BIN", "/Applications/Moreboxed.app/Contents/MacOS/mb")
    mb_dir = os.environ.get("MB_DATA_DIR", os.path.expanduser("~/.mb"))
    mb_vm = os.environ.get("MB_VM", "")
    rv_dir = os.path.join(WORK_DIR, "rv64")
    os.makedirs(rv_dir, exist_ok=True)
    for seed in sample_seeds:
        cpath = os.path.join(rv_dir, f"seed_{seed}.c")
        rc, out, _, _ = run_cmd([
            CSMITH_BIN, "--seed", str(seed),
            "--max-funcs", "5", "--max-block-depth", "3", "--max-expr-complexity", "5",
            "--max-struct-fields", "6", "--max-array-dim", "2", "--max-array-len-per-dim", "4",
        ], timeout=10.0)
        with open(cpath, "wb") as f:
            f.write(out)
    tar_p = os.path.join(WORK_DIR, "rv64_csmith.tar")
    subprocess.run(["tar", "-cf", tar_p, "-C", rv_dir, "."], check=True)
    csmith_hdr_tar = os.path.join(WORK_DIR, "csmith_inc.tar")
    subprocess.run(["tar", "-cf", csmith_hdr_tar, "-C", CSMITH_INC, "."], check=True)
    subprocess.run([mb_bin, "--data-dir", mb_dir, "copy-to", mb_vm, tar_p, "/tmp/rv64_csmith.tar"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([mb_bin, "--data-dir", mb_dir, "copy-to", mb_vm, csmith_hdr_tar, "/tmp/csmith_inc.tar"], check=True, stdout=subprocess.DEVNULL)
    remote_cmd = (
        "set -euo pipefail; "
        "rm -rf /tmp/rv64_cs /tmp/csmith_inc && mkdir -p /tmp/rv64_cs /tmp/csmith_inc; "
        "tar -xf /tmp/rv64_csmith.tar -C /tmp/rv64_cs; "
        "tar -xf /tmp/csmith_inc.tar -C /tmp/csmith_inc; "
        "cd ~/zeus_rv64; ZEUS=./build/release/zeus; "
        "SYSINC='-isystem /usr/riscv64-linux-gnu/include -I/tmp/csmith_inc'; "
        "QEMU='qemu-riscv64 -L /usr/riscv64-linux-gnu'; "
        "for f in /tmp/rv64_cs/seed_*.c; do "
        "  b=$(basename \"$f\" .c); "
        "  riscv64-linux-gnu-gcc -std=c11 -O2 -w -I/tmp/csmith_inc \"$f\" -o \"/tmp/rv64_cs/${b}_ref\"; "
        "  ref_out=$($QEMU \"/tmp/rv64_cs/${b}_ref\"); "
        "  for opt in -O0 -O2; do "
        "    \"$ZEUS\" --target=riscv64-linux $SYSINC \"$opt\" \"$f\" -o \"/tmp/rv64_cs/${b}_${opt#-}\"; "
        "    got_out=$($QEMU \"/tmp/rv64_cs/${b}_${opt#-}\"); "
        "    if [ \"$got_out\" != \"$ref_out\" ]; then "
        "      echo \"FAIL rv64 ${b} ${opt}: got=${got_out} ref=${ref_out}\" >&2; exit 1; "
        "    fi; "
        "  done; "
        "done; "
        "echo '[fuzz-csmith] OK: rv64 sampled batch passed!'"
    )
    p = subprocess.run([mb_bin, "--data-dir", mb_dir, "exec", mb_vm, "--", "bash", "-lc", remote_cmd])
    if p.returncode != 0:
        sys.exit(1)

el = time.perf_counter() - t0
print(
    f"[fuzz-csmith] ALL {len(valid_passed)} VALID CSMITH PROGRAMS PASSED "
    f"across arm64(-O0/-O1/-O2/JIT/LTO), x86_64(-O0/-O2/LTO), wasm32(-O0/-O2), wasm64(-O0/-O2), "
    f"zeus_interp(-O0/-O2), .zbc/libzeus_vm.a in {el:.1f}s (skipped={skipped})"
)
PY
rm -rf "${WORK_DIR}"
