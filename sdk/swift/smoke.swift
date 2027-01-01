import Foundation

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL Swift SDK smoke: \(msg)\n", stderr)
        exit(1)
    }
}

@main
struct ZeusSwiftSmoke {
    static func main() {
        do {
            let ctx1 = try ZeusRuntimeContext()
            ctx1.setSafeC(enabled: true)
            ctx1.setSandbox([.noIO, .noDefaultLibc, .pureMem])
            try ctx1.addHostFunction(name: "swift_yield") { args in
                try ctx1.yield(args.first ?? .i64(0))
                return .void
            }
            try ctx1.addSource("""
                #include <stdint.h>
                extern int64_t swift_yield(int64_t x);
                int64_t workflow(int64_t a) {
                    int64_t b = swift_yield(a + 10);
                    return a * b + 5;
                }
                int64_t trap_oob(int idx) {
                    int arr[3] = {1, 2, 3};
                    return arr[idx];
                }
                """, filename: "swift_plugin.c")
            try ctx1.finalizeInterpreter()

            let zbc = try ctx1.saveBytecode()
            check(zbc.count > 64, "zbc non-empty")

            let co1 = try ctx1.createCoroutine(function: "workflow", args: [.i64(4)])
            let r1 = try co1.resume()
            check(r1 == .yielded(.i64(14)), "yielded 14")
            check(co1.isSuspended, "co1 suspended")

            let snap = try co1.snapshot()
            check(snap.count > 128, "snapshot non-empty")

            // Restore into a brand-new context from .zbc + snapshot!
            let ctx2 = try ZeusRuntimeContext()
            ctx2.setSandbox([.noIO, .noDefaultLibc, .pureMem])
            try ctx2.addHostFunction(name: "swift_yield") { args in
                try ctx2.yield(args.first ?? .i64(0))
                return .void
            }
            try ctx2.loadBytecode(zbc)
            let co2 = try ctx2.restoreCoroutine(from: snap)
            let r2 = try co2.resume(with: .i64(9))
            check(r2 == .completed(.i64(41)), "completed 4*9+5=41")
            check(co2.isDone, "co2 done")

            // Verify Safe C trap propagates cleanly as Swift ZeusError.trap!
            var trapped = false
            do {
                _ = try ctx2.call("trap_oob", args: [.i64(10)])
            } catch ZeusError.trap {
                trapped = true
            }
            check(trapped, "Safe C OOB threw ZeusError.trap")

            print("test_swift_sdk: ALL PASSED (zeus \(ZeusRuntimeContext.version), zbc=\(zbc.count)B, snap=\(snap.count)B)")
        } catch {
            fputs("FAIL Swift SDK smoke: unexpected error \(error)\n", stderr)
            exit(1)
        }
    }
}
