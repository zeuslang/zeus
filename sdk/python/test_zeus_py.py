"""Automated smoke test for ZEUS zero-dep Python ctypes bindings."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from zeus import CoroState, ZeusContext, ZeusError, ZeusStatus, SandboxFlags  # noqa: E402


def main() -> None:
    src = """
    #include <stdint.h>
    extern int64_t py_yield(int64_t x);
    int64_t pipeline(int64_t seed) {
        int64_t a = py_yield(seed + 10);
        return seed * 100 + a;
    }
    int64_t trap_oob(int idx) {
        int buf[4] = {1, 2, 3, 4};
        return buf[idx];
    }
    """

    with ZeusContext() as ctx1:
        ver = ctx1.version
        ctx1.set_safe_c(True)
        ctx1.set_sandbox(SandboxFlags.NO_IO | SandboxFlags.NO_DEFAULT_LIBC | SandboxFlags.PURE_MEM)
        ctx1.add_host_fn("py_yield", lambda args: ctx1.yield_value(args[0] if args else 0))
        ctx1.add_source(src, "py_plugin.c")
        ctx1.finalize_interp()

        zbc = ctx1.save_bytecode()
        assert zbc[:4] == b"ZEUB", "expected ZEUB magic"

        with ctx1.create_coroutine("pipeline", 5) as co1:
            yielded, yval = co1.resume()
            assert yielded and yval == 15, f"expected yield 15, got {(yielded, yval)}"
            assert co1.state == CoroState.SUSPENDED
            snap = co1.snapshot()
            assert snap[:4] == b"ZSNP", "expected ZSNP magic"

    with ZeusContext() as ctx2:
        ctx2.set_sandbox(SandboxFlags.NO_IO | SandboxFlags.NO_DEFAULT_LIBC | SandboxFlags.PURE_MEM)
        ctx2.add_host_fn("py_yield", lambda args: ctx2.yield_value(args[0] if args else 0))
        ctx2.load_bytecode(zbc)
        with ctx2.restore_coroutine(snap) as co2:
            yielded, res = co2.resume(23)
            assert not yielded and res == 523, f"expected 523, got {(yielded, res)}"
            assert co2.state == CoroState.DONE

        assert ctx2.call("trap_oob", 2) == 3
        trapped = False
        try:
            ctx2.call("trap_oob", 10)
        except ZeusError as e:
            assert e.status == ZeusStatus.ERR_TRAP
            trapped = True
        assert trapped, "expected Safe C OOB trap"

    print(f"test_python_sdk: ALL PASSED (zeus {ver}, zbc={len(zbc)}B, snap={len(snap)}B)")


if __name__ == "__main__":
    main()
