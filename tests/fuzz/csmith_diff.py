#!/usr/bin/env python3
"""
Differential Csmith C11 fuzzer for ZEUS across ARM64 macOS, x86_64 (Rosetta 2), and WASM32.
Usage:
  python3 tests/fuzz/csmith_diff.py --target arm64 --count 100 [--jit]
  python3 tests/fuzz/csmith_diff.py --target x86_64 --count 50
  python3 tests/fuzz/csmith_diff.py --target wasm32 --count 50
"""
import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys


def find_csmith_inc():
    for cand in [
        "/opt/homebrew/include/csmith-2.3.0",
        "/usr/local/include/csmith-2.3.0",
        "/usr/include/csmith",
    ]:
        if os.path.isdir(cand):
            return cand
    return None


def test_seed(args):
    seed, target, zeus, csmith_inc, root, out_dir, test_jit = args
    src = os.path.join(out_dir, f"csmith_{target}_{seed}.c")

    # Generate random C11 program using Csmith (strict C11: no packed-struct on wasm/strict alignment if needed,
    # keep volatiles, bitfields, pointers, structs, unions, arrays, loops, switches)
    gen_cmd = [
        "csmith",
        "--seed", str(seed),
        "--max-funcs", "6",
        "--max-block-depth", "3",
        "--max-expr-complexity", "6",
        "--no-packed-struct",
    ]
    g = subprocess.run(gen_cmd, capture_output=True, text=True, timeout=15)
    if g.returncode != 0:
        return ("skip", seed, "csmith gen failed")
    with open(src, "w") as f:
        f.write(g.stdout)

    # Compile & run reference with clang -O0 (filters infinite dead loops) and clang -O2
    ref0_bin = os.path.join(out_dir, f"csmith_{target}_{seed}_ref0")
    ref_bin = os.path.join(out_dir, f"csmith_{target}_{seed}_ref")
    base_clang = ["clang", "-arch", "x86_64"] if target == "x86_64" else ["clang"]
    rc0 = subprocess.run(base_clang + ["-std=c11", "-O0", "-w", f"-I{csmith_inc}", src, "-o", ref0_bin],
                         capture_output=True, text=True, timeout=20)
    if rc0.returncode != 0:
        return ("skip", seed, f"clang -O0 compile failed")
    run_ref0 = [ref0_bin] if target != "x86_64" else ["arch", "-x86_64", ref0_bin]
    try:
        rr0 = subprocess.run(run_ref0, capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired:
        for p in (src, ref0_bin):
            if os.path.exists(p):
                os.remove(p)
        return ("skip", seed, "clang -O0 timeout (non-terminating seed)")
    if rr0.returncode != 0 or not rr0.stdout.startswith("checksum = "):
        return ("skip", seed, f"clang -O0 ref rc={rr0.returncode}")

    rc = subprocess.run(base_clang + ["-std=c11", "-O2", "-w", f"-I{csmith_inc}", src, "-o", ref_bin],
                        capture_output=True, text=True, timeout=20)
    if rc.returncode != 0:
        return ("skip", seed, f"clang -O2 compile failed: {rc.stderr[:120]}")

    run_ref = [ref_bin] if target != "x86_64" else ["arch", "-x86_64", ref_bin]
    try:
        rr = subprocess.run(run_ref, capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired:
        return ("skip", seed, "clang -O2 ref timeout")
    if rr.returncode != 0 or rr.stdout.strip() != rr0.stdout.strip():
        return ("skip", seed, "clang -O0 vs -O2 mismatch (UB seed)")
    expected = rr.stdout.strip()
    if os.path.exists(ref0_bin):
        os.remove(ref0_bin)

    # Test ZEUS across opt levels
    opts = ("-O0", "-O1", "-O2") if target != "wasm32" else ("-O0", "-O2")
    wasi_inc = os.path.join(root, "include", "zeus_wasi")
    wasi_libc = os.path.join(wasi_inc, "wasi_libc.c")

    for opt in opts:
        if target == "arm64":
            mbin = os.path.join(out_dir, f"csmith_{target}_{seed}_zeus_{opt[1:]}")
            mcmd = [zeus, opt, "--verify-ir", f"-I{csmith_inc}", src, "-o", mbin]
            rm = subprocess.run(mcmd, capture_output=True, text=True, timeout=20)
            if rm.returncode != 0:
                return ("fail", seed, f"arm64 {opt} compile failed: {rm.stderr[:240]}")
            try:
                mr = subprocess.run([mbin], capture_output=True, text=True, timeout=5)
            except subprocess.TimeoutExpired:
                return ("fail", seed, f"arm64 {opt} runtime timeout (expected {expected})")
            if mr.returncode != 0 or mr.stdout.strip() != expected:
                return ("fail", seed, f"arm64 {opt} MISMATCH: got rc={mr.returncode} {mr.stdout.strip()!r} vs {expected!r}")
        elif target == "x86_64":
            mbin = os.path.join(out_dir, f"csmith_{target}_{seed}_zeus_{opt[1:]}")
            mcmd = [zeus, "--target=x86_64-darwin", opt, "--verify-ir", f"-I{csmith_inc}", src, "-o", mbin]
            rm = subprocess.run(mcmd, capture_output=True, text=True, timeout=20)
            if rm.returncode != 0:
                return ("fail", seed, f"x86_64 {opt} compile failed: {rm.stderr[:240]}")
            try:
                mr = subprocess.run(["arch", "-x86_64", mbin], capture_output=True, text=True, timeout=5)
            except subprocess.TimeoutExpired:
                return ("fail", seed, f"x86_64 {opt} runtime timeout (expected {expected})")
            if mr.returncode != 0 or mr.stdout.strip() != expected:
                return ("fail", seed, f"x86_64 {opt} MISMATCH: got rc={mr.returncode} {mr.stdout.strip()!r} vs {expected!r}")
        elif target == "wasm32":
            mwasm = os.path.join(out_dir, f"csmith_{target}_{seed}_zeus_{opt[1:]}.wasm")
            mcmd = [zeus, "--target=wasm32", opt, "--verify-ir", f"-I{wasi_inc}", f"-I{csmith_inc}", wasi_libc, src, "-o", mwasm]
            rm = subprocess.run(mcmd, capture_output=True, text=True, timeout=20)
            if rm.returncode != 0:
                return ("fail", seed, f"wasm32 {opt} compile failed: {rm.stderr[:240]}")
            try:
                mr = subprocess.run(["wasmtime", mwasm], capture_output=True, text=True, timeout=8)
            except subprocess.TimeoutExpired:
                return ("fail", seed, f"wasm32 {opt} runtime timeout (expected {expected})")
            if mr.returncode != 0 or mr.stdout.strip() != expected:
                return ("fail", seed, f"wasm32 {opt} MISMATCH: got rc={mr.returncode} {mr.stdout.strip()!r} vs {expected!r}")

    if target == "arm64" and test_jit:
        try:
            jr = subprocess.run([zeus, "-O2", f"-I{csmith_inc}", "-run", src],
                                capture_output=True, text=True, timeout=5)
        except subprocess.TimeoutExpired:
            return ("fail", seed, f"arm64 JIT -O2 timeout (expected {expected})")
        if jr.returncode != 0 or jr.stdout.strip() != expected:
            return ("fail", seed, f"arm64 JIT -O2 MISMATCH: got rc={jr.returncode} {jr.stdout.strip()!r} vs {expected!r}")

    # Clean up passing seed artifacts to keep disk tidy
    for p in [src, ref_bin]:
        if os.path.exists(p):
            os.remove(p)
    for opt in ("O0", "O1", "O2"):
        for ext in ("", ".wasm"):
            p = os.path.join(out_dir, f"csmith_{target}_{seed}_zeus_{opt}{ext}")
            if os.path.exists(p):
                os.remove(p)

    return ("pass", seed, expected)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["arm64", "x86_64", "wasm32"], default="arm64")
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--start-seed", type=int, default=1)
    ap.add_argument("--zeus", default="build/release/zeus")
    ap.add_argument("--jit", action="store_true")
    ap.add_argument("--jobs", type=int, default=6)
    args = ap.parse_args()

    if not shutil.which("csmith"):
        print("ERROR: csmith not found in PATH", file=sys.stderr)
        sys.exit(1)
    csmith_inc = find_csmith_inc()
    if not csmith_inc:
        print("ERROR: csmith runtime headers not found", file=sys.stderr)
        sys.exit(1)

    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    zeus = os.path.abspath(args.zeus)
    out_dir = os.path.join(root, "build", f"csmith_{args.target}")
    os.makedirs(out_dir, exist_ok=True)

    passed = 0
    skipped = 0
    failures = []
    next_seed = args.start_seed

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
        while passed < args.count and len(failures) < 5:
            need = max(args.count - passed, args.jobs)
            batch = min(need + 6, 32)
            tasks = [(next_seed + i, args.target, zeus, csmith_inc, root, out_dir, args.jit)
                     for i in range(batch)]
            next_seed += batch
            for status, seed, msg in ex.map(test_seed, tasks):
                if status == "pass":
                    passed += 1
                elif status == "skip":
                    skipped += 1
                else:
                    failures.append((seed, msg))
                    print(f"FAIL [{args.target}] seed={seed}: {msg}", flush=True)

    print(f"[csmith_diff:{args.target}] PASSED={passed} SKIPPED={skipped} FAILED={len(failures)} (seeds {args.start_seed}..{next_seed-1})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
