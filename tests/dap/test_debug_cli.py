#!/usr/bin/env python3
"""End-to-end test suite for `zeus debug` interactive CLI debugger."""

import os
import platform
import subprocess
import sys
import tempfile
import time


def run_zdb(zeus_bin, extra_args, cmds, timeout=30):
    cmd = [zeus_bin, "--debug"] + extra_args
    proc = subprocess.run(
        cmd,
        input="\n".join(cmds) + "\n",
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return proc


def assert_contains(text, needle, label):
    if needle not in text:
        raise AssertionError(f"[{label}] expected {needle!r} in output:\n{text}")


def assert_not_contains(text, needle, label):
    if needle in text:
        raise AssertionError(f"[{label}] unexpected {needle!r} in output:\n{text}")


def test_stepping_frames_expressions_and_args(zeus_bin, td):
    src = os.path.join(td, "demo.c")
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
typedef struct Point { int x; int y; } Point;
static int g_counter = 100;
int add_mul(int a, int b) {
    int sum = a + b;
    g_counter += sum;
    return sum * 2;
}
int main(int argc, char **argv) {
    Point pt = {3, 7};
    Point *p = &pt;
    int arr[4] = {10, 20, 30, 40};
    int total = 0;
    for (int i = 0; i < 4; i++) {
        total += arr[i];
    }
    int r = add_mul(pt.x, p->y);
    printf("argc=%d arg1=%s total=%d r=%d g=%d\\n", argc, argc > 1 ? argv[1] : "none", total, r, g_counter);
    return 0;
}
"""
        )

    res = run_zdb(
        zeus_bin,
        [src, "--", "alpha_arg"],
        [
            "l",
            "n",
            "n",
            "b add_mul",
            "c",
            "bt",
            "locals",
            "p a + b * 3",
            "up",
            "p pt.x",
            "p p->y",
            "p arr[2]",
            "p *p",
            "p pt",
            "ptype pt",
            "frame 0",
            "fin",
            "globals",
            "c",
        ],
    )
    assert res.returncode == 0, f"expected rc 0, got {res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "Stopped at entry main() (demo.c:10)", "step")
    assert_contains(res.stdout, "=>   10 |     Point pt = {3, 7};", "step")
    assert_contains(res.stdout, "Breakpoint 1 hit at add_mul() (demo.c:5)", "step")
    assert_contains(res.stdout, "-> #0 add_mul() at demo.c:5", "step")
    assert_contains(res.stdout, "#1 main() at demo.c:17", "step")
    assert_contains(res.stdout, "(int) a = 3", "step")
    assert_contains(res.stdout, "(int64_t) 24", "step")
    assert_contains(res.stdout, "(int) 3", "step")
    assert_contains(res.stdout, "(int) 7", "step")
    assert_contains(res.stdout, "(int) 30", "step")
    assert_contains(res.stdout, "{ .x = 3, .y = 7 }", "step")
    assert_contains(res.stdout, "type = struct Point", "step")
    assert_contains(res.stdout, "(int) g_counter = 110", "step")
    assert_contains(res.stdout, "argc=2 arg1=alpha_arg total=100 r=20 g=110", "step")
    assert_contains(res.stdout, "Program exited with code 0.", "step")
    print("  [PASS] stepping, frames, expressions, structs, globals & args")


def test_conditional_breakpoints_and_watchpoints(zeus_bin, td):
    src = os.path.join(td, "loop.c")
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
int main(void) {
    int sum = 0;
    for (int i = 0; i < 6; i++) {
        sum += i * 10;
    }
    printf("sum=%d\\n", sum);
    return 0;
}
"""
        )

    res = run_zdb(
        zeus_bin,
        [src],
        [
            "b 5 if i == 3",
            "info b",
            "c",
            "p i",
            "p sum",
            "d 1",
            "watch sum",
            "info watch",
            "c",
            "p i",
            "unwatch 1",
            "c",
        ],
    )
    assert res.returncode == 0, f"expected rc 0, got {res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "Breakpoint 1 set at loop.c:5 if i == 3", "cond_bp")
    assert_contains(res.stdout, "Breakpoint 1 hit at main() (loop.c:5)", "cond_bp")
    assert_contains(res.stdout, "(int) 3", "cond_bp")
    assert_contains(res.stdout, "Watchpoint 1 set on 'sum' (current = 30)", "watch")
    assert_contains(res.stdout, "Watchpoint 1 (sum) changed: 30 -> 60", "watch")
    assert_not_contains(res.stdout, "60 -> 100", "unwatch")
    assert_contains(res.stdout, "sum=150", "watch")
    print("  [PASS] conditional breakpoints, delete, watch & unwatch")


def test_safec_trap_postmortem(zeus_bin, td):
    src = os.path.join(td, "safec_oob.c")
    with open(src, "w") as f:
        f.write(
            """int read_bad(int *__counted_by(n) buf, int n, int idx) {
    return buf[idx];
}
int main(void) {
    int data[3] = {11, 22, 33};
    return read_bad(data, 3, 5);
}
"""
        )

    res = run_zdb(
        zeus_bin,
        ["-fsafe-c", src],
        ["c", "bt", "locals", "p idx", "up", "q"],
    )
    assert_contains(res.stdout, "[TRAP]", "safec_trap")
    assert_contains(res.stdout, "read_bad()", "safec_trap")
    assert_contains(res.stdout, "#1 main()", "safec_trap")
    assert_contains(res.stdout, "(int) idx = 5", "safec_trap")
    assert_contains(res.stdout, "(int) 5", "safec_trap")
    assert_contains(res.stdout, "Debug session terminated.", "safec_trap")
    print("  [PASS] Safe C bounds trap interception & post-mortem inspection")


def test_ubsan_trap_postmortem(zeus_bin, td):
    src = os.path.join(td, "ubsan_ovf.c")
    with open(src, "w") as f:
        f.write(
            """#include <limits.h>
int boom(int x, int y) {
    return x + y;
}
int main(void) {
    int big = INT_MAX;
    return boom(big, 1);
}
"""
        )

    res = run_zdb(
        zeus_bin,
        ["-fsanitize=undefined", src],
        ["c", "bt", "locals", "p y", "q"],
    )
    assert_contains(res.stdout, "[TRAP]", "ubsan_trap")
    assert_contains(res.stdout, "boom()", "ubsan_trap")
    assert_contains(res.stdout, "#1 main()", "ubsan_trap")
    assert_contains(res.stdout, "(int) y = 1", "ubsan_trap")
    print("  [PASS] Built-in UBSan trap interception & post-mortem inspection")


def test_multifile_and_ex_batch(zeus_bin, td):
    helper = os.path.join(td, "helper.c")
    driver = os.path.join(td, "driver.c")
    with open(helper, "w") as f:
        f.write(
            """int compute_square(int v) {
    int sq = v * v;
    return sq + 1;
}
"""
        )
    with open(driver, "w") as f:
        f.write(
            """#include <stdio.h>
int compute_square(int v);
int main(void) {
    int ans = compute_square(7);
    printf("ans=%d\\n", ans);
    return 0;
}
"""
        )

    res = run_zdb(
        zeus_bin,
        [
            "-ex", "b helper.c:3",
            "-ex", "c",
            "-ex", "bt",
            "-ex", "p sq",
            "-ex", "c",
            driver,
            helper,
        ],
        [],
    )
    assert res.returncode == 0, f"expected rc 0, got {res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "Breakpoint 1 hit at compute_square() (helper.c:3)", "multifile")
    assert_contains(res.stdout, "=>*   3 |     return sq + 1;", "multifile")
    assert_contains(res.stdout, "-> #0 compute_square() at helper.c:3", "multifile")
    assert_contains(res.stdout, "#1 main() at driver.c:4", "multifile")
    assert_contains(res.stdout, "(int) 49", "multifile")
    assert_contains(res.stdout, "ans=50", "multifile")
    print("  [PASS] multi-file debugging (helper.c + driver.c) & -ex batch mode")


def test_step_limit_infinite_loop(zeus_bin, td):
    src = os.path.join(td, "inf.c")
    with open(src, "w") as f:
        f.write(
            """int main(void) {
    int n = 0;
    while (1) {
        n++;
    }
    return n;
}
"""
        )

    res = run_zdb(
        zeus_bin,
        ["--step-limit=5000", src],
        ["c", "bt", "p n", "q"],
    )
    assert_contains(res.stdout, "step limit exceeded", "step_limit")
    assert_contains(res.stdout, "main()", "step_limit")
    assert_contains(res.stdout, "(int) ", "step_limit")
    print("  [PASS] --step-limit infinite-loop interception & inspection")


def test_native_zeus_binary(zeus_bin, td):
    src = os.path.join(td, "nat_demo.c")
    exe = os.path.join(td, "nat_zeus")
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
typedef struct Vec2 { int x; int y; } Vec2;
int compute(int a, int b) {
    int sum = a + b;
    int prod = a * b;
    return sum + prod;
}
int main(int argc, char **argv) {
    Vec2 v = {10, 25};
    int arr[3] = {100, 200, 300};
    int r = compute(v.x, v.y);
    printf("argc=%d arg1=%s r=%d arr1=%d\\n", argc, argc > 1 ? argv[1] : "none", r, arr[1]);
    return 0;
}
"""
        )
    subprocess.run([zeus_bin, "-O0", "-g", src, "-o", exe], check=True)
    res = run_zdb(
        zeus_bin,
        [exe, "--", "native_arg"],
        [
            "l",
            "b compute",
            "c",
            "bt",
            "locals",
            "p a",
            "p b",
            "n",
            "p sum",
            "up",
            "p v",
            "p v.x",
            "p arr[2]",
            "down",
            "fin",
            "regs",
            "info threads",
            "c",
        ],
    )
    assert res.returncode == 0, f"native zeus rc={res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "zeus native debugger", "nat_zeus")
    assert_contains(res.stdout, "Stopped at main() (nat_demo.c:9)", "nat_zeus")
    assert_contains(res.stdout, "Breakpoint hit at compute() (nat_demo.c:4)", "nat_zeus")
    assert_contains(res.stdout, "#0 ", "nat_zeus")
    assert_contains(res.stdout, "in main() at nat_demo.c:11", "nat_zeus")
    assert_contains(res.stdout, "(int) 10", "nat_zeus")
    assert_contains(res.stdout, "(int) 25", "nat_zeus")
    assert_contains(res.stdout, "(int) 35", "nat_zeus")
    assert_contains(res.stdout, "{ .x = 10, .y = 25 }", "nat_zeus")
    assert_contains(res.stdout, "(int) 300", "nat_zeus")
    assert_contains(res.stdout, "Returned at main()", "nat_zeus")
    assert_contains(res.stdout, "argc=2 arg1=native_arg r=285 arr1=200", "nat_zeus")
    print("  [PASS] native OS debugger on ZEUS -O0 -g binary (bp, step, bt, structs, fin, regs)")


def test_native_hw_watchpoint_and_clang_dwarf5(zeus_bin, td):
    src = os.path.join(td, "wp.c")
    exe = os.path.join(td, "wp_z")
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
typedef struct Box { int val; int tag; } Box;
int main(void) {
    Box b = {10, 1};
    b.val = 42;
    b.val = 99;
    printf("val=%d\\n", b.val);
    return 0;
}
"""
        )
    subprocess.run([zeus_bin, "-O0", "-g", src, "-o", exe], check=True)
    res = run_zdb(
        zeus_bin,
        [exe],
        ["n", "p b.val", "watch b.val", "c", "x/2d b", "unwatch 1", "c"],
    )
    assert res.returncode == 0, f"nat watch rc={res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "Hardware watchpoint 1 set on 'b.val'", "nat_wp")
    assert_contains(res.stdout, "Hardware watchpoint hit", "nat_wp")
    assert ": 10 1" in res.stdout or ": 42 1" in res.stdout, (
        f"[nat_wp] expected ': 10 1' (ARM64 pre-store) or ': 42 1' (x86_64 post-store) in output:\n{res.stdout}"
    )
    assert_contains(res.stdout, "val=99", "nat_wp")

    # Also test native debugging of an Apple clang DWARF5 binary with .dSYM
    exe_c = os.path.join(td, "wp_clang")
    subprocess.run(["cc", "-O0", "-g", src, "-o", exe_c], check=True)
    r2 = run_zdb(
        zeus_bin,
        [exe_c],
        ["l", "n", "locals", "p b.val", "n", "p b.val", "c"],
    )
    assert r2.returncode == 0, f"nat clang rc={r2.returncode}\n{r2.stdout}\n{r2.stderr}"
    assert_contains(r2.stdout, "{ .val = 10, .tag = 1 }", "nat_clang")
    assert_contains(r2.stdout, "(int) 42", "nat_clang")
    assert_contains(r2.stdout, "val=99", "nat_clang")
    print("  [PASS] native HW watchpoint, memory examine (x/2d) & clang DWARF5 .dSYM binary")


def test_native_pid_attach_and_detach(zeus_bin, td):
    src = os.path.join(td, "spin.c")
    exe = os.path.join(td, "spin")
    with open(src, "w") as f:
        f.write(
            """#include <unistd.h>
volatile int g_tick = 0;
int main(void) {
    for (int i = 0; i < 200; i++) {
        g_tick = i + 1;
        usleep(50000);
    }
    return 0;
}
"""
        )
    subprocess.run([zeus_bin, "-O0", "-g", src, "-o", exe], check=True)
    proc = subprocess.Popen([exe])
    time.sleep(0.15)
    try:
        res = run_zdb(
            zeus_bin,
            ["-p", str(proc.pid), exe],
            ["bt", "info threads", "detach"],
        )
        assert res.returncode == 0, f"attach rc={res.returncode}\n{res.stdout}\n{res.stderr}"
        assert_contains(res.stdout, "in main() at spin.c:", "nat_attach")
        assert_contains(res.stdout, f"Detached from pid {proc.pid}.", "nat_attach")
    finally:
        proc.terminate()
        proc.wait()
    print("  [PASS] native live PID attach (-p <pid>), stack unwind & clean detach")


def test_native_o2_eh_frame_unwinding(zeus_bin, td):
    is_win = platform.system() == "Windows"
    exe_ext = ".exe" if is_win else ""
    src = os.path.join(td, "o2_unwind.c")
    exe_z = os.path.join(td, "o2_zeus" + exe_ext)
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
volatile int g_sink = 0;
__attribute__((noinline)) int leaf_fn(int x) {
    g_sink += x;
    return x * 3;
}
__attribute__((noinline)) int mid_fn(int y) {
    int v = leaf_fn(y + 1);
    return v + 5;
}
int main(void) {
    int r = mid_fn(7);
    printf("o2=%d\\n", r);
    return 0;
}
"""
        )
    # Test ZEUS -O2 -g binary
    subprocess.run([zeus_bin, "-O2", "-g", src, "-o", exe_z], check=True)
    res = run_zdb(
        zeus_bin,
        [exe_z],
        ["b leaf_fn", "c", "bt", "up", "up", "down", "fin", "bt", "c"],
    )
    assert res.returncode == 0, f"o2 zeus rc={res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "in leaf_fn()", "o2_zeus")
    assert_contains(res.stdout, "in mid_fn()", "o2_zeus")
    assert_contains(res.stdout, "in main()", "o2_zeus")
    assert_contains(res.stdout, "Returned at mid_fn()", "o2_zeus")
    assert_contains(res.stdout, "o2=29", "o2_zeus")

    # On macOS / Linux, also test host compiler -O2 -g -fomit-frame-pointer (.eh_frame CFI!)
    if platform.system() in ("Darwin", "Linux"):
        exe_cc = os.path.join(td, "o2_cc")
        cc_cmd = ["cc", "-O2", "-g", "-fomit-frame-pointer"]
        if platform.system() == "Darwin":
            # Keep DWARF .eh_frame FDEs so Apple ld_prime does not strip them to __unwind_info
            cc_cmd.append("-Wl,-no_compact_unwind")
        cc_cmd.extend([src, "-o", exe_cc])
        subprocess.run(cc_cmd, check=True)
        res2 = run_zdb(
            zeus_bin,
            [exe_cc],
            ["b leaf_fn", "c", "bt", "up", "up", "down", "fin", "bt", "c"],
        )
        assert res2.returncode == 0, f"o2 cc rc={res2.returncode}\n{res2.stdout}\n{res2.stderr}"
        assert_contains(res2.stdout, "in leaf_fn()", "o2_cc")
        assert_contains(res2.stdout, "in mid_fn()", "o2_cc")
        assert_contains(res2.stdout, "in main()", "o2_cc")
        assert_contains(res2.stdout, "Returned at mid_fn()", "o2_cc")
        assert_contains(res2.stdout, "o2=29", "o2_cc")
    print("  [PASS] native -O2 -g .eh_frame CFI unwinding (bt, up/down, fin)")


def test_native_expr_and_conditional_bp(zeus_bin, td):
    is_win = platform.system() == "Windows"
    exe_ext = ".exe" if is_win else ""
    src = os.path.join(td, "nat_expr.c")
    exe = os.path.join(td, "nat_expr" + exe_ext)
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
typedef struct Vec2 { int x; int y; } Vec2;
int main(void) {
    Vec2 v = {10, 25};
    int arr[3] = {100, 200, 300};
    int sum = 0;
    for (int i = 0; i < 6; i++) {
        sum += i * 10;
    }
    int a = 4, b = 7;
    printf("sum=%d res=%d\\n", sum, a + b + v.x + arr[2]);
    return 0;
}
"""
        )
    subprocess.run([zeus_bin, "-O0", "-g", src, "-o", exe], check=True)
    reg_expr = "$x0 + 4" if platform.machine().lower() in ("arm64", "aarch64") else "$pc + 4"
    res = run_zdb(
        zeus_bin,
        [exe],
        [
            "b 8 if i == 4",
            "info b",
            "c",
            "p i",
            "p sum",
            "p v.x == 10 && arr[2] > 200",
            "p (long)i",
            f"p {reg_expr}",
            "d 1",
            "b 11",
            "c",
            "p a + b * 3",
            "p (a | 8) ^ 1",
            "p arr[1] + v.y * 2",
            "c",
        ],
    )
    assert res.returncode == 0, f"nat expr rc={res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "if i == 4", "nat_cond")
    assert_contains(res.stdout, "(int) 4", "nat_cond")
    assert_contains(res.stdout, "(int) 60", "nat_cond")
    assert_contains(res.stdout, "(int64_t) 1", "nat_cond")
    assert_contains(res.stdout, "(long) 4", "nat_cond")
    assert_contains(res.stdout, "(int64_t) 25", "nat_arith")
    assert_contains(res.stdout, "(int64_t) 13", "nat_arith")
    assert_contains(res.stdout, "(int64_t) 250", "nat_arith")
    assert_contains(res.stdout, "sum=150 res=321", "nat_arith")
    print("  [PASS] native conditional breakpoints (b <loc> if <cond>) & C arithmetic expressions")


def test_native_rosetta2_x86_64(zeus_bin, td):
    src = os.path.join(td, "rosetta_demo.c")
    exe = os.path.join(td, "rosetta_x64")
    with open(src, "w") as f:
        f.write(
            """#include <stdio.h>
int add_pair(int a, int b) {
    int c = a + b;
    return c;
}
int main(void) {
    int r = add_pair(10, 32);
    printf("rosetta=%d\\n", r);
    return 0;
}
"""
        )
    subprocess.run([zeus_bin, "--target=x86_64-darwin", "-O0", "-g", src, "-o", exe], check=True)
    res = run_zdb(
        zeus_bin,
        [exe],
        ["b add_pair", "c", "bt", "p a", "p b", "p a + b * 3", "n", "p c", "fin", "regs", "c"],
    )
    assert res.returncode == 0, f"rosetta rc={res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "Breakpoint hit at add_pair() (rosetta_demo.c:3)", "rosetta")
    assert_contains(res.stdout, "in main() at rosetta_demo.c:7", "rosetta")
    assert_contains(res.stdout, "(int) 10", "rosetta")
    assert_contains(res.stdout, "(int) 32", "rosetta")
    assert_contains(res.stdout, "(int64_t) 106", "rosetta")
    assert_contains(res.stdout, "(int) 42", "rosetta")
    assert_contains(res.stdout, "rax", "rosetta")
    assert_contains(res.stdout, "rosetta=42", "rosetta")
    print("  [PASS] Rosetta 2 x86_64-darwin native debugging on Apple Silicon")


def test_native_multithread_cli(zeus_bin, td):
    src = os.path.join(td, "mt_cli.c")
    exe = os.path.join(td, "mt_cli")
    with open(src, "w") as f:
        f.write(
            """#include <pthread.h>
#include <stdio.h>
static volatile int g_worker_res = 0;
static void *worker_fn(void *arg) {
    int worker_val = *(int *)arg;
    int worker_sum = worker_val * 2;
    g_worker_res = worker_sum;
    return NULL;
}
int main(void) {
    int seed = 42;
    pthread_t th;
    pthread_create(&th, NULL, worker_fn, &seed);
    pthread_join(th, NULL);
    printf("mt_cli=%d\\n", g_worker_res);
    return 0;
}
"""
        )
    cmd = [zeus_bin, "-O0", "-g", src, "-o", exe]
    if platform.system() == "Linux":
        cmd.append("-lpthread")
    subprocess.run(cmd, check=True)
    res = run_zdb(
        zeus_bin,
        [exe],
        [
            "b worker_fn",
            "c",
            "info threads",
            "n",
            "p worker_val",
            "n",
            "p worker_sum",
            "thread 1",
            "bt",
            "c",
        ],
    )
    assert res.returncode == 0, f"mt_cli rc={res.returncode}\n{res.stdout}\n{res.stderr}"
    assert_contains(res.stdout, "Breakpoint hit at worker_fn()", "mt_cli")
    assert_contains(res.stdout, "* ", "mt_cli")
    assert_contains(res.stdout, "worker_fn", "mt_cli")
    assert_contains(res.stdout, "(int) 42", "mt_cli")
    assert_contains(res.stdout, "(int) 84", "mt_cli")
    assert_contains(res.stdout, "Switched to thread", "mt_cli")
    assert_contains(res.stdout, "mt_cli=84", "mt_cli")
    # Verify at least 2 threads appeared in `info threads`
    th_lines = [ln for ln in res.stdout.splitlines() if "thread 0x" in ln and "Switched" not in ln]
    assert len(th_lines) >= 2, f"expected >=2 threads in info threads, got:\n{res.stdout}"
    print("  [PASS] native multi-threaded debugging (info threads, per-thread step, thread switch)")


def main():
    if len(sys.argv) < 2:
        print("usage: test_debug_cli.py <path/to/zeus>", file=sys.stderr)
        sys.exit(2)
    zeus_bin = sys.argv[1]
    with tempfile.TemporaryDirectory() as td:
        test_stepping_frames_expressions_and_args(zeus_bin, td)
        test_conditional_breakpoints_and_watchpoints(zeus_bin, td)
        test_safec_trap_postmortem(zeus_bin, td)
        test_ubsan_trap_postmortem(zeus_bin, td)
        test_multifile_and_ex_batch(zeus_bin, td)
        test_step_limit_infinite_loop(zeus_bin, td)
        if platform.system() in ("Darwin", "Linux"):
            test_native_zeus_binary(zeus_bin, td)
            test_native_hw_watchpoint_and_clang_dwarf5(zeus_bin, td)
            test_native_pid_attach_and_detach(zeus_bin, td)
            test_native_o2_eh_frame_unwinding(zeus_bin, td)
            test_native_expr_and_conditional_bp(zeus_bin, td)
            test_native_multithread_cli(zeus_bin, td)
        if platform.system() == "Darwin" and platform.machine() == "arm64":
            rosetta_ok = False
            if os.path.exists("/Library/Apple/usr/libexec/oah/libRosettaRuntime") and not os.environ.get("CI"):
                try:
                    r = subprocess.run(
                        ["arch", "-x86_64", "/usr/bin/true"],
                        timeout=5,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    rosetta_ok = r.returncode == 0
                except Exception:
                    rosetta_ok = False
            if rosetta_ok:
                test_native_rosetta2_x86_64(zeus_bin, td)
            else:
                print("  [SKIP] Rosetta 2 x86_64-darwin native debugging (Rosetta 2 unavailable or virtualized CI)")


if __name__ == "__main__":
    main()
