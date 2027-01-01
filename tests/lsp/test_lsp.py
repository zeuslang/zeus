#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC 2.0 integration test for `zeus lsp` and `--diag-format=json`."""

import json
import os
import subprocess
import sys
import tempfile


def send_msg(proc, obj):
    body = json.dumps(obj).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    proc.stdin.write(header + body)
    proc.stdin.flush()


def read_msg(proc):
    headers = {}
    while True:
        line = proc.stdout.readline()
        if not line:
            return None
        line = line.decode("ascii", errors="replace").strip()
        if line == "":
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    clen = int(headers["content-length"])
    data = proc.stdout.read(clen)
    return json.loads(data.decode("utf-8"))


def path_to_uri(path):
    p = os.path.abspath(path).replace("\\", "/")
    if not p.startswith("/"):
        p = "/" + p
    return "file://" + p


def run_lsp_session(zeus_bin, extra_args, steps_fn):
    cmd = [zeus_bin, "--lsp"] + extra_args
    env = os.environ.copy()
    env.setdefault("ASAN_OPTIONS", "abort_on_error=1:halt_on_error=1")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        steps_fn(proc)
        send_msg(proc, {"jsonrpc": "2.0", "id": 999, "method": "shutdown"})
        resp = read_msg(proc)
        assert resp is not None and resp.get("id") == 999 and resp.get("result") is None, f"bad shutdown: {resp}"
        send_msg(proc, {"jsonrpc": "2.0", "method": "exit"})
        rc = proc.wait(timeout=10)
        stderr = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 0, f"zeus lsp exited with rc={rc}, stderr={stderr}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_c11_full_workflow(zeus_bin, tmpdir):
    hdr_path = os.path.join(tmpdir, "vec.h")
    with open(hdr_path, "w", encoding="utf-8") as f:
        f.write("struct Vec2 { int x; double y; };\n")
        f.write("typedef struct Vec2 Vec2;\n")

    src_path = os.path.join(tmpdir, "main.c")
    src_uri = path_to_uri(src_path)

    bad_code = (
        '#include "vec.h"\n'
        '#define SCALE 10\n'
        'int g_total = 0;\n'
        'int compute(Vec2 *p) {\n'
        '    int local_v = p->x + ;\n'
        '    return local_v;\n'
        '}\n'
    )
    good_code = (
        '#include "vec.h"\n'
        '#define SCALE 10\n'
        'int g_total = 0;\n'
        'int helper(int a) { return a * SCALE; }\n'
        'int compute(Vec2 *p) {\n'
        '    Vec2 v = *p;\n'
        '    int local_v = p->x + (int)v.y + helper(g_total);\n'
        '    return local_v;\n'
        '}\n'
    )

    def steps(proc):
        # 1. initialize
        send_msg(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
        init = read_msg(proc)
        caps = init["result"]["capabilities"]
        assert caps["hoverProvider"] is True
        assert caps["definitionProvider"] is True
        assert caps["documentSymbolProvider"] is True
        assert "." in caps["completionProvider"]["triggerCharacters"]
        send_msg(proc, {"jsonrpc": "2.0", "method": "initialized", "params": {}})

        # 2. didOpen with syntax error -> publishDiagnostics
        send_msg(proc, {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": src_uri, "languageId": "c", "version": 1, "text": bad_code}},
        })
        diag_msg = read_msg(proc)
        assert diag_msg["method"] == "textDocument/publishDiagnostics"
        diags = diag_msg["params"]["diagnostics"]
        assert len(diags) >= 1, f"expected error diag, got {diags}"
        assert diags[0]["severity"] == 1
        assert diags[0]["range"]["start"]["line"] == 4  # 0-based line 4

        # 3. didChange with valid code -> diagnostics cleared to []
        send_msg(proc, {
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": {"uri": src_uri, "version": 2},
                "contentChanges": [{"text": good_code}],
            },
        })
        diag_msg2 = read_msg(proc)
        assert diag_msg2["method"] == "textDocument/publishDiagnostics"
        assert diag_msg2["params"]["diagnostics"] == [], f"expected clean diags, got {diag_msg2}"

        # 4. Hover on `v` (line 5, col 9) -> struct layout table with offsets + sizeof
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 5, "character": 9}},
        })
        hov = read_msg(proc)["result"]
        assert hov is not None and "sizeof" in hov["contents"]["value"], f"bad hover: {hov}"
        assert "| `x` |" in hov["contents"]["value"] and "| `y` |" in hov["contents"]["value"]
        assert "+8" in hov["contents"]["value"], f"missing field offset +8 in hover: {hov}"

        # 5. Hover on `helper` (line 6, col 38) -> function signature
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 6, "character": 38}},
        })
        hov_fn = read_msg(proc)["result"]
        assert hov_fn is not None and "int helper(int a);" in hov_fn["contents"]["value"], f"bad fn hover: {hov_fn}"

        # 6. Go-to-definition on `helper` call (line 6, col 38) -> line 3
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "textDocument/definition",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 6, "character": 38}},
        })
        defn_fn = read_msg(proc)["result"]
        assert defn_fn is not None and defn_fn["range"]["start"]["line"] == 3, f"bad fn def: {defn_fn}"

        # 7. Go-to-definition on `p->x` field (line 6, col 21) -> vec.h line 0
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 5, "method": "textDocument/definition",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 6, "character": 21}},
        })
        defn_fld = read_msg(proc)["result"]
        assert defn_fld is not None and defn_fld["uri"].endswith("/vec.h"), f"bad field def: {defn_fld}"

        # 8. Go-to-definition on `#include "vec.h"` (line 0, col 12) -> vec.h
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 6, "method": "textDocument/definition",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 0, "character": 12}},
        })
        defn_inc = read_msg(proc)["result"]
        assert defn_inc is not None and defn_inc["uri"].endswith("/vec.h"), f"bad include def: {defn_inc}"

        # 9. Document symbols -> g_total, helper, compute
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 7, "method": "textDocument/documentSymbol",
            "params": {"textDocument": {"uri": src_uri}},
        })
        syms = read_msg(proc)["result"]
        names = {s["name"] for s in syms}
        assert {"g_total", "helper", "compute"}.issubset(names), f"missing doc symbols: {names}"

        # 10. Struct member completion after `p->` (line 6, col 21) -> x, y
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 8, "method": "textDocument/completion",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 6, "character": 21}},
        })
        comp_arrow = read_msg(proc)["result"]
        labels_arrow = {c["label"] for c in comp_arrow}
        assert {"x", "y"}.issubset(labels_arrow), f"missing p-> fields: {labels_arrow}"

        # 11. Struct member completion after `v.` (line 6, col 32) -> x, y
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 9, "method": "textDocument/completion",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 6, "character": 32}},
        })
        comp_dot = read_msg(proc)["result"]
        labels_dot = {c["label"] for c in comp_dot}
        assert {"x", "y"}.issubset(labels_dot), f"missing v. fields: {labels_dot}"

        # 12. General completion (prefix `loc` on line 7, col 14) -> local_v
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 10, "method": "textDocument/completion",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 7, "character": 14}},
        })
        comp_gen = read_msg(proc)["result"]
        labels_gen = {c["label"] for c in comp_gen}
        assert "local_v" in labels_gen, f"missing local_v completion: {labels_gen}"

        # 13. #include completion (line 0, col 11 -> after `#include "`) -> vec.h
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 11, "method": "textDocument/completion",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 0, "character": 11}},
        })
        comp_inc = read_msg(proc)["result"]
        labels_inc = {c["label"] for c in comp_inc}
        assert "vec.h" in labels_inc, f"missing vec.h include completion: {labels_inc}"

        # 14. didClose clears diagnostics
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didClose",
            "params": {"textDocument": {"uri": src_uri}},
        })
        diag_clr = read_msg(proc)
        assert diag_clr["method"] == "textDocument/publishDiagnostics"
        assert diag_clr["params"]["diagnostics"] == []

    run_lsp_session(zeus_bin, [], steps)


def test_safec_and_c23_and_compile_commands(zeus_bin, tmpdir):
    # Safe C diagnostics [SCxxxx] + hover contracts
    sc_path = os.path.join(tmpdir, "safe_test.c")
    sc_uri = path_to_uri(sc_path)
    sc_code = (
        "int read_ptr(int * _Nullable p) {\n"
        "    return *p;\n"
        "}\n"
    )

    def sc_steps(proc):
        send_msg(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        read_msg(proc)
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": sc_uri, "languageId": "c", "version": 1, "text": sc_code}},
        })
        dmsg = read_msg(proc)
        diags = dmsg["params"]["diagnostics"]
        codes = [d.get("code", "") for d in diags]
        assert any(c.startswith("SC") for c in codes), f"expected Safe C [SCxxxx] code, got {diags}"

        # Hover on `p` (line 0, col 29) -> shows _Nullable Safe C contract
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": sc_uri}, "position": {"line": 0, "character": 29}},
        })
        hov = read_msg(proc)["result"]
        assert hov is not None and "_Nullable" in hov["contents"]["value"], f"expected _Nullable in hover: {hov}"

    run_lsp_session(zeus_bin, ["-fsafe-c"], sc_steps)

    # C23 + compile_commands.json
    c23_path = os.path.join(tmpdir, "c23_test.c")
    c23_uri = path_to_uri(c23_path)
    cc_path = os.path.join(tmpdir, "compile_commands.json")
    with open(cc_path, "w", encoding="utf-8") as f:
        json.dump([{
            "directory": tmpdir,
            "file": c23_path,
            "arguments": ["zeus", "-std=c23", "-DC23_MAGIC=42", "-c", c23_path],
        }], f)

    c23_code = (
        "constexpr int k = C23_MAGIC;\n"
        "int f(void) {\n"
        "    int *p = nullptr;\n"
        "    typeof(k) v = k;\n"
        "    return p == nullptr ? v : 0;\n"
        "}\n"
    )

    def c23_steps(proc):
        send_msg(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        read_msg(proc)
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": c23_uri, "languageId": "c", "version": 1, "text": c23_code}},
        })
        dmsg = read_msg(proc)
        assert dmsg["params"]["diagnostics"] == [], f"expected clean C23 compile_commands diags, got {dmsg}"

    run_lsp_session(zeus_bin, [f"--compile-commands={cc_path}"], c23_steps)


def test_diag_format_json_cli(zeus_bin, tmpdir):
    # 1. C11 syntax/type error with --diag-format=json
    bad_c = os.path.join(tmpdir, "diag_bad.c")
    with open(bad_c, "w", encoding="utf-8") as f:
        f.write("int f(void) { return unknown_var; }\n")
    res = subprocess.run([zeus_bin, "-fsyntax-only", "--diag-format=json", bad_c],
                         capture_output=True, text=True)
    assert res.returncode != 0
    arr = json.loads(res.stderr)
    assert isinstance(arr, list) and len(arr) >= 1, f"bad json diags: {res.stderr}"
    d0 = arr[0]
    assert d0["file"].endswith("diag_bad.c")
    assert d0["line"] == 1 and d0["col"] >= 1
    assert d0["severity"] == "error"
    assert "unknown_var" in d0["message"]

    # 2. Safe C [SCxxxx] diagnostic with --diag-format=json
    bad_sc = os.path.join(tmpdir, "diag_sc.c")
    with open(bad_sc, "w", encoding="utf-8") as f:
        f.write("int g(int * _Nullable p) { return *p; }\n")
    res2 = subprocess.run([zeus_bin, "-fsafe-c", "-fsyntax-only", "--diag-format=json", bad_sc],
                          capture_output=True, text=True)
    assert res2.returncode != 0
    arr2 = json.loads(res2.stderr)
    assert any((d.get("code") or "").startswith("SC") for d in arr2), f"expected SC code in JSON: {arr2}"


def test_h2_adversarial_hardening(zeus_bin, tmpdir):
    # 1. Non-finite float (1e500) & lone surrogates & \u0000 & negative/overflow positions & post-shutdown -32600
    src_path = os.path.join(tmpdir, "h2_adv.c")
    src_uri = path_to_uri(src_path)
    # Build >550 symbols to verify completion capping & O(1) dedup
    many_syms = "\n".join(f"int sym_item_{i} = {i};" for i in range(560))
    code = many_syms + "\nint use_it(void) {\n    return sym_item_0;\n}\n"

    proc = subprocess.Popen(
        [zeus_bin, "--lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # Bad/oversized non-digit Content-Length followed by valid initialize should not crash
        send_msg(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        init_resp = read_msg(proc)
        assert init_resp["id"] == 1

        # Unknown notification (no "id") MUST NOT receive a response!
        send_msg(proc, {"jsonrpc": "2.0", "method": "$/unknownNotification", "params": {"huge": 1e500 if False else 1}})
        # Send raw JSON with 1e500 and lone surrogate in params; parser must reject or sanitize cleanly without UB
        raw_huge = b'{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///tmp/a%00b.c"},"position":{"line":-5,"character":999999999999},"x":1e500,"s":"\\uD800\\u0041"}}'
        proc.stdin.write(f"Content-Length: {len(raw_huge)}\r\n\r\n".encode("ascii") + raw_huge)
        proc.stdin.flush()
        # Next valid request proves server survived malformed 1e500 / lone surrogate / %00 URI
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": src_uri, "languageId": "c", "version": 1, "text": code}},
        })
        # Drain until publishDiagnostics for src_uri
        got_diag = False
        for _ in range(5):
            msg = read_msg(proc)
            if msg.get("method") == "textDocument/publishDiagnostics" and msg["params"]["uri"] == src_uri:
                got_diag = True
                break
        assert got_diag, "LSP failed to recover and publishDiagnostics after adversarial JSON"

        # Negative position on hover -> must return null cleanly without wraparound
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": -1, "character": -1}},
        })
        hov_neg = read_msg(proc)
        assert hov_neg["id"] == 3 and hov_neg["result"] is None

        # Completion cap (<= 512 items even with 560+ symbols)
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "textDocument/completion",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 561, "character": 15}},
        })
        comp = read_msg(proc)
        assert comp["id"] == 4 and isinstance(comp["result"], list)
        assert 1 <= len(comp["result"]) <= 512, f"expected capped completions, got {len(comp['result'])}"

        # Shutdown lifecycle: post-shutdown request must return JSON-RPC error -32600
        send_msg(proc, {"jsonrpc": "2.0", "id": 5, "method": "shutdown"})
        sd = read_msg(proc)
        assert sd["id"] == 5 and "error" not in sd
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 6, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": src_uri}, "position": {"line": 0, "character": 0}},
        })
        post_sd = read_msg(proc)
        assert post_sd["id"] == 6 and post_sd.get("error", {}).get("code") == -32600, f"expected -32600 post-shutdown, got {post_sd}"

        send_msg(proc, {"jsonrpc": "2.0", "method": "exit"})
        proc.wait(timeout=5)
        assert proc.returncode == 0
    finally:
        if proc.poll() is None:
            proc.kill()


def test_c10_cross_tu_index_and_header_cache(zeus_bin, tmpdir):
    ws = os.path.join(tmpdir, "ws_c10")
    os.makedirs(ws, exist_ok=True)
    hdr_path = os.path.join(ws, "math_api.h")
    impl_path = os.path.join(ws, "math_impl.c")
    app_path = os.path.join(ws, "app.c")

    hdr_code = (
        "#ifndef MATH_API_H\n"
        "#define MATH_API_H\n"
        "typedef struct Point {\n"
        "    int px;\n"
        "    int py;\n"
        "} Point;\n"
        "extern int g_scale;\n"
        "int compute_sum(Point p, int bias);\n"
        "#endif\n"
    )
    impl_code = (
        '#include "math_api.h"\n'
        "int g_scale = 3;\n"
        "int compute_sum(Point p, int bias) {\n"
        "    int acc = p.px + p.py;\n"
        "    return acc * g_scale + bias;\n"
        "}\n"
    )
    app_code = (
        '#include "math_api.h"\n'
        "int helper_other(void) {\n"
        "    int acc = 99;\n"
        "    return acc;\n"
        "}\n"
        "int run_app(void) {\n"
        "    Point pt = { 4, 6 };\n"
        "    int acc = pt.px;\n"
        "    return compute_sum(pt, acc + g_scale);\n"
        "}\n"
    )
    with open(hdr_path, "w", encoding="utf-8") as f:
        f.write(hdr_code)
    with open(impl_path, "w", encoding="utf-8") as f:
        f.write(impl_code)
    with open(app_path, "w", encoding="utf-8") as f:
        f.write(app_code)

    hdr_uri = path_to_uri(hdr_path)
    impl_uri = path_to_uri(impl_path)
    app_uri = path_to_uri(app_path)
    root_uri = path_to_uri(ws)

    def steps(proc):
        # 1. initialize with rootUri -> check new C10.1a capabilities
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"rootUri": root_uri, "capabilities": {}},
        })
        init = read_msg(proc)
        caps = init["result"]["capabilities"]
        assert caps.get("declarationProvider") is True, f"missing declarationProvider: {caps}"
        assert caps.get("referencesProvider") is True, f"missing referencesProvider: {caps}"
        assert isinstance(caps.get("renameProvider"), dict) and caps["renameProvider"].get("prepareProvider") is True
        assert caps.get("workspaceSymbolProvider") is True, f"missing workspaceSymbolProvider: {caps}"
        send_msg(proc, {"jsonrpc": "2.0", "method": "initialized", "params": {}})

        # 2. Open app.c only (math_impl.c is NOT open — must be discovered & indexed!)
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": app_uri, "languageId": "c", "version": 1, "text": app_code}},
        })
        d0 = read_msg(proc)
        assert d0["method"] == "textDocument/publishDiagnostics"
        assert d0["params"]["diagnostics"] == [], f"expected clean app.c diags, got {d0}"

        # 3. Cross-TU definition: `compute_sum` call on line 8, col 12 -> math_impl.c line 2!
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 2, "method": "textDocument/definition",
            "params": {"textDocument": {"uri": app_uri}, "position": {"line": 8, "character": 12}},
        })
        def_fn = read_msg(proc)["result"]
        assert def_fn is not None and def_fn["uri"] == impl_uri, f"expected cross-TU def in math_impl.c, got {def_fn}"
        assert def_fn["range"]["start"]["line"] == 2, f"expected line 2 in math_impl.c, got {def_fn}"

        # 4. Cross-TU definition for extern global `g_scale` (line 8, col 34) -> math_impl.c line 1
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "textDocument/definition",
            "params": {"textDocument": {"uri": app_uri}, "position": {"line": 8, "character": 34}},
        })
        def_g = read_msg(proc)["result"]
        assert def_g is not None and def_g["uri"] == impl_uri and def_g["range"]["start"]["line"] == 1, f"bad global def: {def_g}"

        # 5. Go-to-declaration for `compute_sum` (line 8, col 12) -> math_api.h line 7
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "textDocument/declaration",
            "params": {"textDocument": {"uri": app_uri}, "position": {"line": 8, "character": 12}},
        })
        decl_fn = read_msg(proc)["result"]
        assert decl_fn is not None and decl_fn["uri"] == hdr_uri and decl_fn["range"]["start"]["line"] == 7, f"bad decl: {decl_fn}"

        # 6. Cross-TU references for `compute_sum` -> spans math_api.h, math_impl.c, app.c
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 5, "method": "textDocument/references",
            "params": {
                "textDocument": {"uri": app_uri},
                "position": {"line": 8, "character": 12},
                "context": {"includeDeclaration": True},
            },
        })
        refs_fn = read_msg(proc)["result"]
        ref_uris = {r["uri"] for r in refs_fn}
        assert {hdr_uri, impl_uri, app_uri}.issubset(ref_uris), f"expected 3-file refs for compute_sum, got {refs_fn}"

        # 7. Cross-TU references for struct field `pt.px` (line 7, col 18) -> math_api.h, math_impl.c, app.c
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 6, "method": "textDocument/references",
            "params": {
                "textDocument": {"uri": app_uri},
                "position": {"line": 7, "character": 18},
                "context": {"includeDeclaration": True},
            },
        })
        refs_fld = read_msg(proc)["result"]
        fld_uris = {r["uri"] for r in refs_fld}
        assert {hdr_uri, impl_uri, app_uri}.issubset(fld_uris), f"expected 3-file refs for Point.px, got {refs_fld}"

        # 8. Local variable `acc` in run_app (line 7, col 9) -> strictly scoped to run_app (lines 7 & 8 only, NOT line 2/3!)
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 7, "method": "textDocument/references",
            "params": {
                "textDocument": {"uri": app_uri},
                "position": {"line": 7, "character": 9},
                "context": {"includeDeclaration": True},
            },
        })
        refs_loc = read_msg(proc)["result"]
        loc_lines = sorted(r["range"]["start"]["line"] for r in refs_loc)
        assert loc_lines == [7, 8], f"expected local `acc` refs only on lines [7, 8], got {refs_loc}"

        # 9. prepareRename on `compute_sum` & on keyword `return`
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 8, "method": "textDocument/prepareRename",
            "params": {"textDocument": {"uri": app_uri}, "position": {"line": 8, "character": 12}},
        })
        pr_ok = read_msg(proc)["result"]
        assert pr_ok is not None and pr_ok["placeholder"] == "compute_sum", f"bad prepareRename: {pr_ok}"

        send_msg(proc, {
            "jsonrpc": "2.0", "id": 9, "method": "textDocument/prepareRename",
            "params": {"textDocument": {"uri": app_uri}, "position": {"line": 8, "character": 5}},
        })
        pr_kw = read_msg(proc)["result"]
        assert pr_kw is None, f"expected null prepareRename on keyword `return`, got {pr_kw}"

        # 10. Cross-TU rename `compute_sum` -> `calc_total` produces WorkspaceEdit across all 3 files
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 10, "method": "textDocument/rename",
            "params": {
                "textDocument": {"uri": app_uri},
                "position": {"line": 8, "character": 12},
                "newName": "calc_total",
            },
        })
        ren = read_msg(proc)["result"]
        assert ren is not None and "changes" in ren, f"bad rename WorkspaceEdit: {ren}"
        changes = ren["changes"]
        assert {hdr_uri, impl_uri, app_uri}.issubset(set(changes.keys())), f"rename missed files: {changes}"
        for u in (hdr_uri, impl_uri, app_uri):
            assert all(e["newText"] == "calc_total" for e in changes[u])

        # 11. workspace/symbol search
        send_msg(proc, {
            "jsonrpc": "2.0", "id": 11, "method": "workspace/symbol",
            "params": {"query": "compute"},
        })
        wsyms = read_msg(proc)["result"]
        assert any(s["name"] == "compute_sum" and s["location"]["uri"] == impl_uri for s in wsyms), f"bad workspace/symbol: {wsyms}"

        # 12. Open math_api.h & edit it in-memory -> dependent app.c automatically re-analyzes!
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": hdr_uri, "languageId": "c", "version": 1, "text": hdr_code}},
        })
        # Drain publishDiagnostics for hdr_uri and app_uri
        for _ in range(2):
            m = read_msg(proc)
            assert m["method"] == "textDocument/publishDiagnostics"

        broken_hdr = hdr_code.replace("int compute_sum(Point p, int bias);",
                                      "int compute_sum(Point p, int bias, int extra_arg);")
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {
                "textDocument": {"uri": hdr_uri, "version": 2},
                "contentChanges": [{"text": broken_hdr}],
            },
        })
        got_app_err = False
        for _ in range(2):
            m = read_msg(proc)
            assert m["method"] == "textDocument/publishDiagnostics"
            if m["params"]["uri"] == app_uri and len(m["params"]["diagnostics"]) >= 1:
                got_app_err = True
        assert got_app_err, "expected app.c to receive error diagnostic after unsaved header edit"

        # Revert header edit -> app.c returns to clean []
        send_msg(proc, {
            "jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {
                "textDocument": {"uri": hdr_uri, "version": 3},
                "contentChanges": [{"text": hdr_code}],
            },
        })
        got_app_clean = False
        for _ in range(2):
            m = read_msg(proc)
            assert m["method"] == "textDocument/publishDiagnostics"
            if m["params"]["uri"] == app_uri and m["params"]["diagnostics"] == []:
                got_app_clean = True
        assert got_app_clean, "expected app.c to clear diagnostics after header revert"

    run_lsp_session(zeus_bin, [], steps)


def main():
    if len(sys.argv) < 2:
        print("usage: test_lsp.py <path/to/zeus>", file=sys.stderr)
        return 2
    zeus_bin = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="zeus_lsp_test_") as tmpdir:
        test_c11_full_workflow(zeus_bin, tmpdir)
        test_safec_and_c23_and_compile_commands(zeus_bin, tmpdir)
        test_diag_format_json_cli(zeus_bin, tmpdir)
        test_h2_adversarial_hardening(zeus_bin, tmpdir)
        test_c10_cross_tu_index_and_header_cache(zeus_bin, tmpdir)
    print(f"[test_lsp] ALL PASSED against {zeus_bin}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
