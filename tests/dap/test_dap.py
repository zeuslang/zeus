#!/usr/bin/env python3
"""End-to-end stdio DAP integration test for `zeus dap` (zero-ptrace bytecode debugger)."""

import json
import os
import platform
import subprocess
import sys
import tempfile
import time


class DapClient:
    def __init__(self, zeus_bin):
        env = os.environ.copy()
        env.setdefault("ASAN_OPTIONS", "abort_on_error=1:halt_on_error=1")
        self.proc = subprocess.Popen(
            [zeus_bin, "--dap"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.seq = 0

    def send_req(self, command, arguments=None):
        self.seq += 1
        msg = {"seq": self.seq, "type": "request", "command": command}
        if arguments is not None:
            msg["arguments"] = arguments
        body = json.dumps(msg).encode("utf-8")
        hdr = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        self.proc.stdin.write(hdr + body)
        self.proc.stdin.flush()
        return self.seq

    def read_msg(self):
        headers = {}
        while True:
            line = self.proc.stdout.readline()
            if not line:
                return None
            line = line.decode("ascii", errors="replace").strip()
            if line == "":
                break
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        clen = int(headers["content-length"])
        data = self.proc.stdout.read(clen)
        return json.loads(data.decode("utf-8"))

    def wait_response(self, command, events_out=None):
        while True:
            m = self.read_msg()
            assert m is not None, f"EOF waiting for response to {command}"
            if m.get("type") == "event":
                if events_out is not None:
                    events_out.append(m)
                continue
            if m.get("type") == "response" and m.get("command") == command:
                return m

    def wait_event(self, event_name):
        while True:
            m = self.read_msg()
            assert m is not None, f"EOF waiting for event {event_name}"
            if m.get("type") == "event" and m.get("event") == event_name:
                return m

    def close(self):
        try:
            self.send_req("disconnect")
            self.wait_response("disconnect")
        except Exception:
            pass
        rc = self.proc.wait(timeout=10)
        stderr = self.proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 0, f"zeus dap exited with rc={rc}, stderr={stderr}"


def test_stepping_breakpoints_variables_and_eval(zeus_bin, tmpdir):
    prog = os.path.join(tmpdir, "dbg_demo.c")
    with open(prog, "w", encoding="utf-8") as f:
        f.write(
            "#include <stdio.h>\n"                  # 1
            "struct Point { int x; int y; };\n"     # 2
            "int g_bonus = 7;\n"                    # 3
            "int leaf(int a, int b) {\n"            # 4
            "    int sum = a + b;\n"                # 5
            "    return sum + g_bonus;\n"           # 6
            "}\n"                                   # 7
            "int main(void) {\n"                    # 8
            "    struct Point pt = { 10, 20 };\n"   # 9
            "    int arr[3] = { 3, 6, 9 };\n"       # 10
            "    int r = leaf(pt.x, pt.y);\n"       # 11
            "    int total = r + arr[2];\n"         # 12
            "    printf(\"total=%d\\n\", total);\n" # 13
            "    return 0;\n"                       # 14
            "}\n"                                   # 15
        )

    c = DapClient(zeus_bin)
    try:
        c.send_req("initialize", {"adapterID": "zeus"})
        resp = c.wait_response("initialize")
        assert resp["success"] is True
        c.wait_event("initialized")

        c.send_req("launch", {"program": prog, "stopOnEntry": True})
        assert c.wait_response("launch")["success"] is True

        # Set breakpoint at line 12 (after leaf returns)
        c.send_req("setBreakpoints", {
            "source": {"path": prog},
            "breakpoints": [{"line": 12}],
        })
        bp_resp = c.wait_response("setBreakpoints")
        assert bp_resp["success"] is True
        assert bp_resp["body"]["breakpoints"][0]["verified"] is True
        assert bp_resp["body"]["breakpoints"][0]["line"] == 12

        c.send_req("configurationDone")
        assert c.wait_response("configurationDone")["success"] is True

        # 1. Stopped on entry at line 9
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "entry"

        # Step over line 9 -> line 10, then line 10 -> line 11
        c.send_req("next")
        assert c.wait_response("next")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "step"

        c.send_req("next")
        assert c.wait_response("next")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "step"

        # Confirm we are on line 11 (`int r = leaf(pt.x, pt.y);`)
        c.send_req("stackTrace", {"threadId": 1})
        st = c.wait_response("stackTrace")["body"]["stackFrames"]
        assert st[0]["name"] == "main" and st[0]["line"] == 11, f"bad stack at line 11: {st}"

        # 2. stepIn into `leaf(pt.x, pt.y)` -> 2-frame stackTrace!
        c.send_req("stepIn")
        assert c.wait_response("stepIn")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "step"

        c.send_req("stackTrace", {"threadId": 1})
        st2 = c.wait_response("stackTrace")["body"]["stackFrames"]
        assert len(st2) == 2 and st2[0]["name"] == "leaf" and st2[1]["name"] == "main", f"bad 2-frame stack: {st2}"

        # Step over line 5 (`int sum = a + b;`) -> line 6
        c.send_req("next")
        assert c.wait_response("next")["success"] is True
        c.wait_event("stopped")

        # Inspect Locals & Globals in `leaf` + `evaluate`!
        c.send_req("scopes", {"frameId": 1})
        scopes = c.wait_response("scopes")["body"]["scopes"]
        loc_ref = scopes[0]["variablesReference"]
        glob_ref = scopes[1]["variablesReference"]

        c.send_req("variables", {"variablesReference": loc_ref})
        lvars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert lvars["a"]["value"] == "10" and lvars["b"]["value"] == "20" and lvars["sum"]["value"] == "30", f"bad leaf locals: {lvars}"

        c.send_req("variables", {"variablesReference": glob_ref})
        gvars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert gvars["g_bonus"]["value"] == "7", f"bad globals: {gvars}"

        c.send_req("evaluate", {"expression": "sum + g_bonus * 2", "frameId": 1})
        ev_r = c.wait_response("evaluate")
        assert ev_r["success"] is True and ev_r["body"]["result"] == "44", f"bad evaluate: {ev_r}"

        # 3. stepOut back to main -> stops at breakpoint line 12!
        c.send_req("stepOut")
        assert c.wait_response("stepOut")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] in ("step", "breakpoint")

        # Continue to breakpoint on line 12 if stepOut stopped on line 11
        c.send_req("stackTrace", {"threadId": 1})
        st3 = c.wait_response("stackTrace")["body"]["stackFrames"]
        if st3[0]["line"] != 12:
            c.send_req("continue")
            assert c.wait_response("continue")["success"] is True
            ev = c.wait_event("stopped")
            assert ev["body"]["reason"] == "breakpoint"

        # Inspect struct `pt` and array `arr` children in `main`!
        c.send_req("scopes", {"frameId": 1})
        m_loc_ref = c.wait_response("scopes")["body"]["scopes"][0]["variablesReference"]
        c.send_req("variables", {"variablesReference": m_loc_ref})
        mvars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert mvars["r"]["value"] == "37", f"expected r==37, got {mvars}"
        assert mvars["pt"]["variablesReference"] > 0, f"struct pt should be expandable: {mvars['pt']}"
        assert mvars["arr"]["variablesReference"] > 0, f"array arr should be expandable: {mvars['arr']}"

        # Expand struct `pt`
        c.send_req("variables", {"variablesReference": mvars["pt"]["variablesReference"]})
        pt_fields = {v["name"]: v["value"] for v in c.wait_response("variables")["body"]["variables"]}
        assert pt_fields == {"x": "10", "y": "20"}, f"bad struct pt fields: {pt_fields}"

        # Expand array `arr`
        c.send_req("variables", {"variablesReference": mvars["arr"]["variablesReference"]})
        arr_elems = {v["name"]: v["value"] for v in c.wait_response("variables")["body"]["variables"]}
        assert arr_elems == {"[0]": "3", "[1]": "6", "[2]": "9"}, f"bad array elems: {arr_elems}"

        # Evaluate struct member fast path `pt.y`
        c.send_req("evaluate", {"expression": "pt.y", "frameId": 1})
        ev_pt = c.wait_response("evaluate")
        assert ev_pt["success"] is True and ev_pt["body"]["result"] == "20"

        # Continue to program completion -> output event + exited(0) + terminated
        c.send_req("continue")
        assert c.wait_response("continue")["success"] is True
        exited = c.wait_event("exited")
        assert exited["body"]["exitCode"] == 0
        c.wait_event("terminated")
    finally:
        c.close()


def test_break_on_safec_and_ubsan_traps(zeus_bin, tmpdir):
    # 1. Safe C OOB trap inside nested function
    sc_prog = os.path.join(tmpdir, "dap_safec_trap.c")
    with open(sc_prog, "w", encoding="utf-8") as f:
        f.write(
            "int trigger_oob(int bad_idx) {\n"
            "    int buf[4] = { 1, 2, 3, 4 };\n"
            "    return buf[bad_idx];\n"
            "}\n"
            "int main(void) {\n"
            "    return trigger_oob(9);\n"
            "}\n"
        )

    c = DapClient(zeus_bin)
    try:
        c.send_req("initialize", {"adapterID": "zeus"})
        c.wait_response("initialize")
        c.wait_event("initialized")
        c.send_req("launch", {"program": sc_prog, "safec": True, "stopOnEntry": False})
        assert c.wait_response("launch")["success"] is True
        c.send_req("configurationDone")
        assert c.wait_response("configurationDone")["success"] is True

        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "exception", f"expected Safe C exception stop: {ev}"

        # Full backtrace & failing local variable intact!
        c.send_req("stackTrace", {"threadId": 1})
        st = c.wait_response("stackTrace")["body"]["stackFrames"]
        assert len(st) == 2 and st[0]["name"] == "trigger_oob" and st[1]["name"] == "main", f"bad trap stack: {st}"

        c.send_req("evaluate", {"expression": "bad_idx", "frameId": 1})
        ev_b = c.wait_response("evaluate")
        assert ev_b["success"] is True and ev_b["body"]["result"] == "9", f"bad_idx missing on trap: {ev_b}"
    finally:
        c.close()

    # 2. Built-in UBSan signed overflow trap
    ub_prog = os.path.join(tmpdir, "dap_ubsan_trap.c")
    with open(ub_prog, "w", encoding="utf-8") as f:
        f.write(
            "int boom(int x, int y) {\n"
            "    return x + y;\n"
            "}\n"
            "int main(void) {\n"
            "    return boom(2147483647, 1);\n"
            "}\n"
        )

    c2 = DapClient(zeus_bin)
    try:
        c2.send_req("initialize", {"adapterID": "zeus"})
        c2.wait_response("initialize")
        c2.wait_event("initialized")
        c2.send_req("launch", {"program": ub_prog, "ubsan": True, "stopOnEntry": False})
        assert c2.wait_response("launch")["success"] is True
        c2.send_req("configurationDone")
        assert c2.wait_response("configurationDone")["success"] is True

        ev = c2.wait_event("stopped")
        assert ev["body"]["reason"] == "exception", f"expected UBSan exception stop: {ev}"
        assert "overflow" in ev["body"].get("description", "").lower() or "ubsan" in ev["body"].get("description", "").lower(), f"bad ubsan desc: {ev}"

        c2.send_req("stackTrace", {"threadId": 1})
        st = c2.wait_response("stackTrace")["body"]["stackFrames"]
        assert st[0]["name"] == "boom" and st[1]["name"] == "main", f"bad ubsan stack: {st}"
    finally:
        c2.close()


def test_h2_adversarial_hardening(zeus_bin, tmpdir):
    # Test:
    # 1. argv host_region registration (main(int argc, char **argv) works in DAP!)
    # 2. arr[0x3FFFFFFFFFFFFFFF] uint64 overflow in dap_eval_path_fast rejected cleanly
    # 3. dap_eval_general_c: rejects #/brace injection, captures printf stdout without corrupting DAP framing,
    #    handles struct pointer in scope without breaking scalar eval
    # 4. Double configurationDone rejected; negative breakpoint line rejected
    prog = os.path.join(tmpdir, "dap_h2.c")
    with open(prog, "w", encoding="utf-8") as f:
        f.write(
            "struct Pair { int a; int b; };\n"
            "int main(int argc, char **argv) {\n"
            "    int arr[4] = { 10, 20, 30, 40 };\n"
            "    struct Pair p = { 3, 4 };\n"
            "    struct Pair *pp = &p;\n"
            "    int x = argc + arr[1] + pp->b;\n"
            "    return (argv[1][0] == 'h') ? x : 99;\n"
            "}\n"
        )

    c = DapClient(zeus_bin)
    try:
        c.send_req("initialize", {"adapterID": "zeus"})
        c.wait_response("initialize")
        c.wait_event("initialized")
        c.send_req("launch", {"program": prog, "args": ["hello"], "stopOnEntry": False})
        assert c.wait_response("launch")["success"] is True

        # Breakpoint at line 6 (`int x = ...`) plus negative line (must be unverified)
        c.send_req("setBreakpoints", {
            "source": {"path": prog},
            "breakpoints": [{"line": 6}, {"line": -5}],
        })
        bp_resp = c.wait_response("setBreakpoints")
        assert bp_resp["success"] is True
        bps = bp_resp["body"]["breakpoints"]
        assert bps[0]["verified"] is True and bps[1]["verified"] is False

        c.send_req("configurationDone")
        assert c.wait_response("configurationDone")["success"] is True

        # Stopped at line 6
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"

        # Double configurationDone must be rejected cleanly
        c.send_req("configurationDone")
        cd2 = c.wait_response("configurationDone")
        assert cd2["success"] is False

        # Overflow index in fast path: arr[4611686018427387903] (0x3FFFFFFFFFFFFFFF) must fail cleanly
        c.send_req("evaluate", {"expression": "arr[4611686018427387903]", "frameId": 1})
        ev_ovf = c.wait_response("evaluate")
        assert ev_ovf["success"] is False

        # General C eval with struct pointer `pp` in scope still evaluates scalar expr `argc + 10`!
        c.send_req("evaluate", {"expression": "argc + 10", "frameId": 1})
        ev_sc = c.wait_response("evaluate")
        assert ev_sc["success"] is True and ev_sc["body"]["result"] == "12", f"bad scalar eval: {ev_sc}"

        # Code injection with #include / braces rejected cleanly
        c.send_req("evaluate", {"expression": "0); }\n#include \"/etc/passwd\"\nint z(void){return (0", "frameId": 1})
        ev_inj = c.wait_response("evaluate")
        assert ev_inj["success"] is False

        # Continue -> argv[1][0] == 'h' succeeds and exits with argc(2) + 20 + 4 = 26!
        c.send_req("continue")
        assert c.wait_response("continue")["success"] is True
        exited = c.wait_event("exited")
        assert exited["body"]["exitCode"] == 26, f"expected exit 26 with argv=['hello'], got {exited}"
        c.wait_event("terminated")
    finally:
        c.close()


def test_native_dap_launch_and_attach(zeus_bin, tmpdir):
    is_win = platform.system() == "Windows"
    exe_ext = ".exe" if is_win else ""

    # 1. Native launch + setBreakpoints (with ASLR slide) + step + stackTrace +
    #    variables (structs/arrays/pointers/C strings/registers) + evaluate + clean exit
    src = os.path.join(tmpdir, "nat_dap.c")
    exe = os.path.join(tmpdir, "nat_dap" + exe_ext)
    with open(src, "w", encoding="utf-8") as f:
        f.write(
            "#include <stdio.h>\n"                          # 1
            "typedef struct Vec2 { int x; int y; } Vec2;\n" # 2
            "int compute(int a, int b) {\n"                 # 3
            "    int sum = a + b;\n"                        # 4
            "    int prod = a * b;\n"                       # 5
            "    return sum + prod;\n"                      # 6
            "}\n"                                           # 7
            "int main(void) {\n"                            # 8
            "    Vec2 v = { 10, 25 };\n"                    # 9
            "    Vec2 *vp = &v;\n"                          # 10
            "    const char *msg = \"hello_dap\";\n"        # 11
            "    int arr[3] = { 100, 200, 300 };\n"         # 12
            "    int r = compute(v.x, vp->y);\n"            # 13
            "    printf(\"%s r=%d arr2=%d\\n\", msg, r, arr[2]);\n" # 14
            "    return 0;\n"                               # 15
            "}\n"                                           # 16
        )
    subprocess.run([zeus_bin, "-O0", "-g", src, "-o", exe], check=True)

    c = DapClient(zeus_bin)
    try:
        c.send_req("initialize", {"adapterID": "zeus"})
        init_r = c.wait_response("initialize")
        assert init_r["success"] is True
        c.wait_event("initialized")

        # Auto-detect native binary (also supports explicit "mode": "native")
        c.send_req("launch", {"program": exe, "mode": "native", "stopOnEntry": True})
        assert c.wait_response("launch")["success"] is True

        # Set breakpoint in compute() line 4 and main() line 14
        c.send_req("setBreakpoints", {
            "source": {"path": src},
            "breakpoints": [{"line": 4}, {"line": 14}],
        })
        bp_resp = c.wait_response("setBreakpoints")
        assert bp_resp["success"] is True
        bps = bp_resp["body"]["breakpoints"]
        assert len(bps) == 2 and bps[0]["verified"] is True and bps[1]["verified"] is True
        assert bps[0].get("instructionReference", "").startswith("0x")

        c.send_req("configurationDone")
        assert c.wait_response("configurationDone")["success"] is True

        # Stopped at entry in main()
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "entry"

        c.send_req("threads")
        th_r = c.wait_response("threads")
        assert th_r["success"] is True and len(th_r["body"]["threads"]) >= 1
        tid = th_r["body"]["threads"][0]["id"]

        # Continue to breakpoint in compute() line 4
        c.send_req("continue", {"threadId": tid})
        assert c.wait_response("continue")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"

        # Step over line 4 (`int sum = a + b;`) -> line 5
        c.send_req("next", {"threadId": tid})
        assert c.wait_response("next")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "step"

        # stackTrace should show compute() -> main()
        c.send_req("stackTrace", {"threadId": tid})
        st = c.wait_response("stackTrace")["body"]["stackFrames"]
        assert len(st) >= 2 and st[0]["name"] == "compute" and st[1]["name"] == "main", f"bad native stack: {st}"

        # scopes: Locals + Registers
        c.send_req("scopes", {"frameId": 1})
        scopes = c.wait_response("scopes")["body"]["scopes"]
        scope_names = [s["name"] for s in scopes]
        assert scope_names == ["Locals", "Registers"], f"bad native scopes: {scopes}"
        loc_ref = scopes[0]["variablesReference"]
        reg_ref = scopes[1]["variablesReference"]

        # Locals in compute(): a=10, b=25, sum=35
        c.send_req("variables", {"variablesReference": loc_ref})
        lvars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert lvars["a"]["value"] == "10" and lvars["b"]["value"] == "25" and lvars["sum"]["value"] == "35", f"bad compute locals: {lvars}"

        # Registers scope must contain pc & sp
        c.send_req("variables", {"variablesReference": reg_ref})
        rvars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert "pc" in rvars and rvars["pc"]["value"].startswith("0x"), f"bad regs: {rvars}"
        assert "sp" in rvars and rvars["sp"]["value"].startswith("0x")

        # evaluate in compute(): arithmetic, $pc, &sum
        c.send_req("evaluate", {"expression": "a + b * 3", "frameId": 1})
        ev_arith = c.wait_response("evaluate")
        assert ev_arith["success"] is True and ev_arith["body"]["result"] == "85", f"bad nat eval: {ev_arith}"

        c.send_req("evaluate", {"expression": "$pc", "frameId": 1})
        ev_reg = c.wait_response("evaluate")
        assert ev_reg["success"] is True and ev_reg["body"]["result"].startswith("0x"), f"bad $pc eval: {ev_reg}"

        # Inspect caller frame (main, frameId=2): stack structs, arrays & &v
        c.send_req("scopes", {"frameId": 2})
        m_loc_ref = c.wait_response("scopes")["body"]["scopes"][0]["variablesReference"]
        c.send_req("variables", {"variablesReference": m_loc_ref})
        mvars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert mvars["v"]["variablesReference"] > 0, f"struct v should expand: {mvars}"
        assert mvars["arr"]["variablesReference"] > 0, f"array arr should expand: {mvars}"

        c.send_req("variables", {"variablesReference": mvars["v"]["variablesReference"]})
        v_fields = {v["name"]: v["value"] for v in c.wait_response("variables")["body"]["variables"]}
        assert v_fields == {"x": "10", "y": "25"}, f"bad struct v fields: {v_fields}"

        c.send_req("variables", {"variablesReference": mvars["arr"]["variablesReference"]})
        a_elems = {v["name"]: v["value"] for v in c.wait_response("variables")["body"]["variables"]}
        assert a_elems == {"[0]": "100", "[1]": "200", "[2]": "300"}, f"bad array elems: {a_elems}"

        c.send_req("evaluate", {"expression": "&v", "frameId": 2})
        ev_addr = c.wait_response("evaluate")
        assert ev_addr["success"] is True and ev_addr["body"]["result"].startswith("0x"), f"bad &v eval: {ev_addr}"

        c.send_req("evaluate", {"expression": "v.x == 10 && arr[2] > 200", "frameId": 2})
        ev_cmp = c.wait_response("evaluate")
        assert ev_cmp["success"] is True and ev_cmp["body"]["result"] == "1", f"bad cmp eval: {ev_cmp}"

        # stepOut back to main -> continue to line 14 breakpoint
        c.send_req("stepOut", {"threadId": tid})
        assert c.wait_response("stepOut")["success"] is True
        c.wait_event("stopped")

        c.send_req("continue", {"threadId": tid})
        assert c.wait_response("continue")["success"] is True
        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"

        # Now in main (frameId=1): inspect pointer vp, C string msg, (*vp).x, and r
        c.send_req("scopes", {"frameId": 1})
        m1_loc_ref = c.wait_response("scopes")["body"]["scopes"][0]["variablesReference"]
        c.send_req("variables", {"variablesReference": m1_loc_ref})
        m1vars = {v["name"]: v for v in c.wait_response("variables")["body"]["variables"]}
        assert m1vars["vp"]["variablesReference"] > 0, f"ptr vp should expand: {m1vars}"
        assert "hello_dap" in m1vars["msg"]["value"], f"C string msg missing: {m1vars['msg']}"

        c.send_req("variables", {"variablesReference": m1vars["vp"]["variablesReference"]})
        vp_fields = {v["name"]: v["value"] for v in c.wait_response("variables")["body"]["variables"]}
        assert vp_fields == {"x": "10", "y": "25"}, f"bad ptr vp expansion: {vp_fields}"

        c.send_req("evaluate", {"expression": "(*vp).x + vp->y", "frameId": 1})
        ev_deref = c.wait_response("evaluate")
        assert ev_deref["success"] is True and ev_deref["body"]["result"] == "35", f"bad (*vp).x + vp->y eval: {ev_deref}"

        c.send_req("evaluate", {"expression": "r", "frameId": 1})
        ev_r = c.wait_response("evaluate")
        assert ev_r["success"] is True and ev_r["body"]["result"] == "285", f"expected r==285: {ev_r}"

        c.send_req("continue", {"threadId": tid})
        assert c.wait_response("continue")["success"] is True
        exited = c.wait_event("exited")
        assert exited["body"]["exitCode"] == 0, f"bad native exit: {exited}"
        c.wait_event("terminated")
    finally:
        c.close()

    # 2. Live PID attach + stackTrace + clean disconnect
    spin_src = os.path.join(tmpdir, "nat_spin.c")
    spin_exe = os.path.join(tmpdir, "nat_spin" + exe_ext)
    with open(spin_src, "w", encoding="utf-8") as f:
        if is_win:
            f.write(
                "#include <windows.h>\n"
                "volatile int g_tick = 0;\n"
                "int main(void) {\n"
                "    for (int i = 0; i < 400; i++) { g_tick = i + 1; Sleep(50); }\n"
                "    return 0;\n"
                "}\n"
            )
        else:
            f.write(
                "#include <unistd.h>\n"
                "volatile int g_tick = 0;\n"
                "int main(void) {\n"
                "    for (int i = 0; i < 400; i++) { g_tick = i + 1; usleep(50000); }\n"
                "    return 0;\n"
                "}\n"
            )
    subprocess.run([zeus_bin, "-O0", "-g", spin_src, "-o", spin_exe], check=True)
    proc = subprocess.Popen([spin_exe])
    time.sleep(0.15)
    c2 = DapClient(zeus_bin)
    try:
        c2.send_req("initialize", {"adapterID": "zeus"})
        assert c2.wait_response("initialize")["success"] is True
        c2.wait_event("initialized")

        c2.send_req("attach", {"pid": proc.pid, "program": spin_exe})
        assert c2.wait_response("attach")["success"] is True

        c2.send_req("configurationDone")
        assert c2.wait_response("configurationDone")["success"] is True
        ev = c2.wait_event("stopped")
        assert ev["body"]["reason"] in ("pause", "entry")

        c2.send_req("stackTrace", {"threadId": ev["body"]["threadId"]})
        st = c2.wait_response("stackTrace")["body"]["stackFrames"]
        assert len(st) >= 1, f"expected >=1 frame on attach: {st}"
        if not is_win:
            names = [fr["name"] for fr in st]
            assert "main" in names, f"expected main in attach stackTrace: {st}"
    finally:
        c2.close()
        proc.terminate()
        proc.wait(timeout=5)


def test_native_dap_multithread(zeus_bin, tmpdir):
    src = os.path.join(tmpdir, "mt_dap.c")
    exe = os.path.join(tmpdir, "mt_dap")
    with open(src, "w", encoding="utf-8") as f:
        f.write(
            "#include <pthread.h>\n"
            "#include <stdio.h>\n"
            "static volatile int g_mt_out = 0;\n"
            "static void *worker_fn(void *arg) {\n"
            "    int worker_val = *(int *)arg;\n"
            "    int worker_sum = worker_val * 2;\n"
            "    g_mt_out = worker_sum;\n"
            "    return NULL;\n"
            "}\n"
            "int main(void) {\n"
            "    int seed = 42;\n"
            "    pthread_t th;\n"
            "    pthread_create(&th, NULL, worker_fn, &seed);\n"
            "    pthread_join(th, NULL);\n"
            "    printf(\"mt_dap=%d\\n\", g_mt_out);\n"
            "    return 0;\n"
            "}\n"
        )
    cmd = [zeus_bin, "-O0", "-g", src, "-o", exe]
    if platform.system() == "Linux":
        cmd.append("-lpthread")
    subprocess.run(cmd, check=True)

    c = DapClient(zeus_bin)
    try:
        c.send_req("initialize", {"adapterID": "zeus"})
        assert c.wait_response("initialize")["success"] is True
        c.wait_event("initialized")

        c.send_req("launch", {"program": exe, "stopOnEntry": False})
        assert c.wait_response("launch")["success"] is True

        # Break on line 6 (`int worker_sum = worker_val * 2;`) inside worker_fn
        c.send_req("setBreakpoints", {"source": {"path": src}, "breakpoints": [{"line": 6}]})
        bp_resp = c.wait_response("setBreakpoints")
        assert bp_resp["success"] is True and bp_resp["body"]["breakpoints"][0]["verified"] is True

        c.send_req("configurationDone")
        assert c.wait_response("configurationDone")["success"] is True

        ev = c.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        worker_tid = ev["body"]["threadId"]

        c.send_req("threads")
        threads = c.wait_response("threads")["body"]["threads"]
        tids = [t["id"] for t in threads]
        assert len(tids) >= 2 and worker_tid in tids, f"expected >=2 threads incl worker_tid={worker_tid}: {threads}"
        other_tid = [t for t in tids if t != worker_tid][0]

        # Query stackTrace for BOTH worker_tid and other_tid -> distinct globally unique frameIds!
        c.send_req("stackTrace", {"threadId": worker_tid})
        w_frames = c.wait_response("stackTrace")["body"]["stackFrames"]
        assert len(w_frames) >= 1 and w_frames[0]["name"] == "worker_fn", f"bad worker stack: {w_frames}"

        c.send_req("stackTrace", {"threadId": other_tid})
        o_frames = c.wait_response("stackTrace")["body"]["stackFrames"]
        assert len(o_frames) >= 1, f"bad other thread stack: {o_frames}"
        w_ids = {f["id"] for f in w_frames}
        o_ids = {f["id"] for f in o_frames}
        assert w_ids.isdisjoint(o_ids), f"frameIds collided across threads: {w_ids} vs {o_ids}"

        # Inspect worker locals & evaluate using worker's frameId EVEN AFTER querying other_tid!
        w_fid = w_frames[0]["id"]
        c.send_req("scopes", {"frameId": w_fid})
        w_loc_ref = c.wait_response("scopes")["body"]["scopes"][0]["variablesReference"]
        c.send_req("variables", {"variablesReference": w_loc_ref})
        w_vars = {v["name"]: v["value"] for v in c.wait_response("variables")["body"]["variables"]}
        assert w_vars.get("worker_val") == "42", f"expected worker_val==42, got {w_vars}"

        c.send_req("evaluate", {"expression": "worker_val + 10", "frameId": w_fid})
        ev_w = c.wait_response("evaluate")
        assert ev_w["success"] is True and ev_w["body"]["result"] == "52", f"bad worker eval: {ev_w}"

        # Step worker thread to line 7 -> worker_sum == 84
        c.send_req("next", {"threadId": worker_tid})
        assert c.wait_response("next")["success"] is True
        ev2 = c.wait_event("stopped")
        assert ev2["body"]["reason"] == "step"

        c.send_req("stackTrace", {"threadId": worker_tid})
        w_frames2 = c.wait_response("stackTrace")["body"]["stackFrames"]
        c.send_req("evaluate", {"expression": "worker_sum", "frameId": w_frames2[0]["id"]})
        ev_sum = c.wait_response("evaluate")
        assert ev_sum["success"] is True and ev_sum["body"]["result"] == "84", f"expected worker_sum==84: {ev_sum}"

        c.send_req("continue", {"threadId": worker_tid})
        assert c.wait_response("continue")["success"] is True
        exited = c.wait_event("exited")
        assert exited["body"]["exitCode"] == 0, f"bad mt exit: {exited}"
        c.wait_event("terminated")
    finally:
        c.close()


def main():
    if len(sys.argv) < 2:
        print("usage: test_dap.py <path/to/zeus>", file=sys.stderr)
        return 2
    zeus_bin = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="zeus_dap_test_") as tmpdir:
        test_stepping_breakpoints_variables_and_eval(zeus_bin, tmpdir)
        test_break_on_safec_and_ubsan_traps(zeus_bin, tmpdir)
        test_h2_adversarial_hardening(zeus_bin, tmpdir)
        if platform.system() in ("Darwin", "Linux", "Windows"):
            test_native_dap_launch_and_attach(zeus_bin, tmpdir)
        if platform.system() in ("Darwin", "Linux"):
            test_native_dap_multithread(zeus_bin, tmpdir)
    print(f"[test_dap] ALL PASSED against {zeus_bin}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
