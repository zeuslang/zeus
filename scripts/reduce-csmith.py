#!/usr/bin/env python3
"""Zero-dependency delta-reducer for failing Csmith seeds in ZEUS.

Minimizes a failing Csmith program while preserving:
  1. UB-free deterministic behavior under `clang -O2 -fsanitize=undefined -fno-sanitize-recover=all`
     matching `clang -O0` (same exit code and stdout).
  2. The original failure under ZEUS (compile/verify crash OR exit-code/stdout mismatch).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile


def run_cmd(cmd, timeout=5.0, cwd=None):
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            cwd=cwd,
        )
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired:
        return -1, b"", b"TIMEOUT", True


def run_zeus_mode(args, src_path, tmp_dir):
    mode = args.mode
    zeus = args.zeus
    inc = f"-I{args.csmith_inc}"
    timeout = args.timeout

    if mode.startswith("arm64-"):
        opt = "-" + mode.split("-", 1)[1].upper()
        if opt == "-JIT":
            rc, out, err, to = run_cmd([zeus, "-O2", "-run", inc, src_path], timeout=timeout)
            return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err
        if opt == "-JIT0":
            rc, out, err, to = run_cmd([zeus, "-O0", "-run", inc, src_path], timeout=timeout)
            return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err
        bin_p = os.path.join(tmp_dir, "zeus_arm64")
        cc_cmd = [zeus, opt, inc, src_path, "-o", bin_p]
        if opt != "-O0":
            cc_cmd.insert(2, "--verify-ir")
        rc, out, err, to = run_cmd(cc_cmd, timeout=timeout * 2)
        if to:
            return "timeout", rc, out, err
        if rc != 0:
            return "compile_fail", rc, out, err
        rc, out, err, to = run_cmd([bin_p], timeout=timeout)
        return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err

    if mode.startswith("x86_64-"):
        opt = "-" + mode.split("-", 1)[1].upper()
        bin_p = os.path.join(tmp_dir, "zeus_x64")
        cc_cmd = [zeus, "--target=x86_64-darwin", opt, inc, src_path, "-o", bin_p]
        if opt != "-O0":
            cc_cmd.insert(3, "--verify-ir")
        rc, out, err, to = run_cmd(cc_cmd, timeout=timeout * 2)
        if to:
            return "timeout", rc, out, err
        if rc != 0:
            return "compile_fail", rc, out, err
        rc, out, err, to = run_cmd(["arch", "-x86_64", bin_p], timeout=timeout)
        return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err

    if mode.startswith("wasm32-") or mode.startswith("wasm64-"):
        arch, opt_s = mode.split("-", 1)
        opt = "-" + opt_s.upper()
        wasm_p = os.path.join(tmp_dir, f"zeus_{arch}.wasm")
        cc_cmd = [
            zeus, f"--target={arch}", opt,
            f"-I{args.wasi_inc}", inc,
            args.wasi_libc, src_path, "-o", wasm_p,
        ]
        if opt != "-O0":
            cc_cmd.insert(3, "--verify-ir")
        rc, out, err, to = run_cmd(cc_cmd, timeout=timeout * 2)
        if to:
            return "timeout", rc, out, err
        if rc != 0:
            return "compile_fail", rc, out, err
        wt_cmd = ["wasmtime"]
        if arch == "wasm64":
            wt_cmd.extend(["-W", "memory64"])
        wt_cmd.append(wasm_p)
        rc, out, err, to = run_cmd(wt_cmd, timeout=timeout)
        return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err

    if mode.startswith("interp-"):
        opt = "-" + mode.split("-", 1)[1].upper()
        rc, out, err, to = run_cmd([zeus, opt, "-run-interp", inc, src_path], timeout=timeout * 2)
        return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err

    if mode.startswith("zbc-"):
        opt = "-" + mode.split("-", 1)[1].upper()
        zbc_p = os.path.join(tmp_dir, "zeus_out.zbc")
        rc, out, err, to = run_cmd(
            [zeus, opt, "--emit-zbc", inc, src_path, "-o", zbc_p], timeout=timeout * 2
        )
        if to:
            return "timeout", rc, out, err
        if rc != 0:
            return "compile_fail", rc, out, err
        rc, out, err, to = run_cmd([args.vm_runner, zbc_p], timeout=timeout * 2)
        return ("timeout" if to else ("crash" if rc < 0 else "ok")), rc, out, err

    raise ValueError(f"Unknown mode: {mode}")


def check_ref(args, src_path, tmp_dir):
    inc = f"-I{args.csmith_inc}"
    ref_ub = os.path.join(tmp_dir, "ref_ub")
    rc, _, _, to = run_cmd(
        [
            "clang", "-std=c11", "-O2", "-ffp-contract=off",
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            "-Wno-everything", inc, src_path, "-o", ref_ub,
        ],
        timeout=args.timeout * 2,
    )
    if to or rc != 0:
        return None
    rc_ub, out_ub, err_ub, to_ub = run_cmd([ref_ub], timeout=args.timeout)
    if to_ub or rc_ub != 0 or b"runtime error:" in err_ub:
        return None

    ref_o0 = os.path.join(tmp_dir, "ref_o0")
    rc, _, _, to = run_cmd(
        ["clang", "-std=c11", "-O0", "-ffp-contract=off", "-Wno-everything", inc, src_path, "-o", ref_o0],
        timeout=args.timeout * 2,
    )
    if to or rc != 0:
        return None
    rc_0, out_0, _, to_0 = run_cmd([ref_o0], timeout=args.timeout)
    if to_0 or rc_0 != rc_ub or out_0 != out_ub:
        return None
    return (rc_ub, out_ub)


def classify_failure(args, src_path, tmp_dir):
    ref = check_ref(args, src_path, tmp_dir)
    if ref is None:
        return None
    ref_rc, ref_out = ref
    st, rc, out, _ = run_zeus_mode(args, src_path, tmp_dir)
    if st in ("compile_fail", "crash", "timeout"):
        return st
    if rc != ref_rc or out != ref_out:
        return "mismatch"
    return None


def ddmin_lines(lines, test_fn):
    n = 2
    cur = list(lines)
    while len(cur) >= 2:
        chunk = max(1, len(cur) // n)
        reduced = False
        i = 0
        while i < len(cur):
            cand = cur[:i] + cur[i + chunk :]
            if cand and test_fn(cand):
                cur = cand
                n = max(n - 1, 2)
                reduced = True
                break
            i += chunk
        if not reduced:
            if n >= len(cur):
                break
            n = min(len(cur), n * 2)
    return cur


def find_top_blocks(text):
    """Find balanced top-level `{ ... }` function/struct blocks for coarse pruning."""
    blocks = []
    depth = 0
    start = -1
    in_str = None
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == in_str:
                in_str = None
        else:
            if c in ('"', "'"):
                in_str = c
            elif c == "/" and i + 1 < n and text[i + 1] == "/":
                nl = text.find("\n", i)
                i = n if nl < 0 else nl + 1
                continue
            elif c == "/" and i + 1 < n and text[i + 1] == "*":
                end_c = text.find("*/", i + 2)
                i = n if end_c < 0 else end_c + 2
                continue
            elif c == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif c == "}":
                if depth > 0:
                    depth -= 1
                    if depth == 0 and start >= 0:
                        blocks.append((start, i + 1))
                        start = -1
        i += 1
    return blocks


def main():
    ap = argparse.ArgumentParser(description="Delta-reduce a failing Csmith program for ZEUS")
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--zeus", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--csmith-inc", required=True)
    ap.add_argument("--wasi-inc", default="")
    ap.add_argument("--wasi-libc", default="")
    ap.add_argument("--vm-runner", default="")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--max-evals", type=int, default=400)
    args = ap.parse_args()

    orig_text = open(args.src, "r", encoding="utf-8", errors="replace").read()
    tmp_dir = tempfile.mkdtemp(prefix="zeus_csmith_red_")
    try:
        cand_path = os.path.join(tmp_dir, "cand.c")
        with open(cand_path, "w", encoding="utf-8") as f:
            f.write(orig_text)
        target_fail = classify_failure(args, cand_path, tmp_dir)
        if target_fail is None:
            print("[reduce] Original input did not reproduce failure; copying as-is.", file=sys.stderr)
            shutil.copyfile(args.src, args.out)
            return 1

        evals = [0]
        best_text = orig_text

        def is_interesting(text):
            if evals[0] >= args.max_evals:
                return False
            evals[0] += 1
            with open(cand_path, "w", encoding="utf-8") as f:
                f.write(text)
            return classify_failure(args, cand_path, tmp_dir) == target_fail

        # Phase 1: Strip comments & blank lines quickly
        stripped = re.sub(r"/\*.*?\*/", "", best_text, flags=re.S)
        stripped = "\n".join(ln for ln in stripped.splitlines() if ln.strip()) + "\n"
        if len(stripped) < len(best_text) and is_interesting(stripped):
            best_text = stripped

        # Phase 2: Prune entire top-level brace blocks (e.g., unused functions)
        blocks = find_top_blocks(best_text)
        # Try replacing inner bodies of functions with `{ return 0; }` or `{}` from back to front
        for s, e in reversed(blocks):
            if evals[0] >= args.max_evals:
                break
            body = best_text[s:e]
            if len(body) < 40 or "platform_main_end" in body:
                continue
            for repl in ("{}", "{ return 0; }"):
                cand = best_text[:s] + repl + best_text[e:]
                if is_interesting(cand):
                    best_text = cand
                    break

        # Phase 3: Line-based ddmin
        lines = best_text.splitlines(keepends=True)
        lines = ddmin_lines(lines, lambda ls: is_interesting("".join(ls)))
        best_text = "".join(lines)

        # Phase 4: One more single-line cleanup pass
        lines = best_text.splitlines(keepends=True)
        i = 0
        while i < len(lines) and evals[0] < args.max_evals:
            cand = lines[:i] + lines[i + 1 :]
            if cand and is_interesting("".join(cand)):
                lines = cand
            else:
                i += 1
        best_text = "".join(lines)

        with open(args.out, "w", encoding="utf-8") as f:
            f.write(best_text)
        orig_lines = len(orig_text.splitlines())
        red_lines = len(best_text.splitlines())
        print(
            f"[reduce] {args.mode} ({target_fail}): {orig_lines} -> {red_lines} lines "
            f"({len(orig_text)} -> {len(best_text)} bytes) in {evals[0]} evals -> {args.out}"
        )
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
