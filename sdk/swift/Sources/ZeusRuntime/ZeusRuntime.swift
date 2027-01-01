import Foundation
import CZeus

public enum ZeusError: Error, Equatable, CustomStringConvertible {
    case invalidArg(String)
    case outOfMemory
    case io(String)
    case limitExceeded(String)
    case compileFailed(String)
    case runtimeFailed(String)
    case trap(String)
    case unsupported
    case yielded

    public var description: String {
        switch self {
        case .invalidArg(let m): return "ZeusError.invalidArg(\(m))"
        case .outOfMemory: return "ZeusError.outOfMemory"
        case .io(let m): return "ZeusError.io(\(m))"
        case .limitExceeded(let m): return "ZeusError.limitExceeded(\(m))"
        case .compileFailed(let m): return "ZeusError.compileFailed(\(m))"
        case .runtimeFailed(let m): return "ZeusError.runtimeFailed(\(m))"
        case .trap(let m): return "ZeusError.trap(\(m))"
        case .unsupported: return "ZeusError.unsupported"
        case .yielded: return "ZeusError.yielded"
        }
    }
}

public enum ZeusValue: Equatable {
    case void
    case i64(Int64)
    case u64(UInt64)
    case f32(Float)
    case f64(Double)
    case ptr(UnsafeMutableRawPointer?)

    internal func toC() -> ZeusVal {
        switch self {
        case .void: return zeus_val_void()
        case .i64(let v): return zeus_val_i64(v)
        case .u64(let v): return zeus_val_u64(v)
        case .f32(let v): return zeus_val_f32(v)
        case .f64(let v): return zeus_val_f64(v)
        case .ptr(let p): return zeus_val_ptr(p)
        }
    }

    internal static func fromC(_ v: ZeusVal) -> ZeusValue {
        switch v.kind {
        case ZEUS_VAL_I64: return .i64(v.i64)
        case ZEUS_VAL_U64: return .u64(v.u64)
        case ZEUS_VAL_F32: return .f32(v.f32)
        case ZEUS_VAL_F64: return .f64(v.f64)
        case ZEUS_VAL_PTR: return .ptr(v.ptr)
        default: return .void
        }
    }
}

public struct ZeusSandboxOptions: OptionSet {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    public static let noIO          = ZeusSandboxOptions(rawValue: ZEUS_SANDBOX_NO_IO.rawValue)
    public static let noDefaultLibc = ZeusSandboxOptions(rawValue: ZEUS_SANDBOX_NO_DEFAULT_LIBC.rawValue)
    public static let forbidUnsafe  = ZeusSandboxOptions(rawValue: ZEUS_SANDBOX_FORBID_UNSAFE.rawValue)
    public static let noFsIncludes  = ZeusSandboxOptions(rawValue: ZEUS_SANDBOX_NO_FS_INCLUDES.rawValue)
    public static let pureMem       = ZeusSandboxOptions(rawValue: ZEUS_SANDBOX_PURE_MEM.rawValue)
    public static let strict        = ZeusSandboxOptions(rawValue: ZEUS_SANDBOX_STRICT.rawValue)
}

public enum ZeusCoroResult: Equatable {
    case yielded(ZeusValue)
    case completed(ZeusValue)
}

private final class HostFnBox {
    let handler: ([ZeusValue]) throws -> ZeusValue
    init(_ handler: @escaping ([ZeusValue]) throws -> ZeusValue) {
        self.handler = handler
    }
}

private func swiftHostTrampoline(
    _ ctx: OpaquePointer?,
    _ ud: UnsafeMutableRawPointer?,
    _ args: UnsafePointer<ZeusVal>?,
    _ argc: Int,
    _ outRet: UnsafeMutablePointer<ZeusVal>?
) -> ZeusStatus {
    guard let ud = ud else { return ZEUS_ERR_INVALID_ARG }
    let box = Unmanaged<HostFnBox>.fromOpaque(ud).takeUnretainedValue()
    var vals: [ZeusValue] = []
    if argc > 0, let args = args {
        vals.reserveCapacity(argc)
        for i in 0..<argc {
            vals.append(ZeusValue.fromC(args[i]))
        }
    }
    do {
        let rv = try box.handler(vals)
        if let outRet = outRet {
            outRet.pointee = rv.toC()
        }
        return ZEUS_OK
    } catch ZeusError.yielded {
        return ZEUS_ERR_YIELDED
    } catch ZeusError.trap {
        return ZEUS_ERR_TRAP
    } catch {
        _ = ctx
        return ZEUS_ERR_INVALID_ARG
    }
}

public final class ZeusRuntimeContext {
    internal let raw: OpaquePointer
    private var hostBoxes: [HostFnBox] = []

    public init() throws {
        guard let ptr = zeus_new() else {
            throw ZeusError.outOfMemory
        }
        self.raw = ptr
    }

    deinit {
        zeus_free(raw)
    }

    public static var version: String {
        String(cString: zeus_version())
    }

    public var diagnostics: String {
        let need = zeus_format_diags(raw, nil, 0)
        if need == 0 { return "" }
        var buf = [CChar](repeating: 0, count: need + 1)
        _ = zeus_format_diags(raw, &buf, buf.count)
        return String(cString: buf)
    }

    internal func checkStatus(_ st: ZeusStatus) throws {
        switch st {
        case ZEUS_OK: return
        case ZEUS_ERR_INVALID_ARG: throw ZeusError.invalidArg(diagnostics)
        case ZEUS_ERR_OUT_OF_MEMORY: throw ZeusError.outOfMemory
        case ZEUS_ERR_IO: throw ZeusError.io(diagnostics)
        case ZEUS_ERR_LIMIT: throw ZeusError.limitExceeded(diagnostics)
        case ZEUS_ERR_COMPILE: throw ZeusError.compileFailed(diagnostics)
        case ZEUS_ERR_TRAP: throw ZeusError.trap(diagnostics)
        case ZEUS_ERR_UNSUPPORTED: throw ZeusError.unsupported
        case ZEUS_ERR_YIELDED: throw ZeusError.yielded
        default: throw ZeusError.runtimeFailed(diagnostics)
        }
    }

    public func setSandbox(_ options: ZeusSandboxOptions) {
        zeus_set_sandbox(raw, options.rawValue)
    }

    public func setSafeC(enabled: Bool = true, provenBounds: Bool = false) {
        let flags: UInt32 = enabled ? ZEUS_SAFEC_ENABLE.rawValue : 0
        let mode = provenBounds ? ZEUS_SAFEC_BOUNDS_PROVEN : ZEUS_SAFEC_BOUNDS_RUNTIME
        zeus_set_safe_c(raw, flags, mode)
    }

    public func setStepLimit(_ steps: UInt64) {
        zeus_interp_set_step_limit(raw, steps)
    }

    public func setHeapLimit(_ bytes: Int) {
        zeus_interp_set_heap_limit(raw, bytes)
    }

    public func addSource(_ source: String, filename: String = "<swift>") throws {
        let st = source.utf8CString.withUnsafeBufferPointer { sbuf in
            filename.withCString { fptr in
                zeus_add_string(raw, fptr, sbuf.baseAddress, max(0, sbuf.count - 1))
            }
        }
        try checkStatus(st)
    }

    public func finalizeInterpreter() throws {
        try checkStatus(zeus_interp_finalize(raw))
    }

    public func saveBytecode() throws -> Data {
        var ptr: UnsafeMutablePointer<UInt8>? = nil
        var len: Int = 0
        try checkStatus(zeus_interp_save_bytecode(raw, &ptr, &len))
        defer { zeus_free_buffer(ptr) }
        guard let ptr = ptr, len > 0 else { return Data() }
        return Data(bytes: ptr, count: len)
    }

    public func loadBytecode(_ data: Data) throws {
        let st = data.withUnsafeBytes { rawBuf -> ZeusStatus in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                return ZEUS_ERR_INVALID_ARG
            }
            return zeus_interp_load_bytecode(raw, base, data.count)
        }
        try checkStatus(st)
    }

    public func addHostFunction(name: String, _ handler: @escaping ([ZeusValue]) throws -> ZeusValue) throws {
        let box = HostFnBox(handler)
        hostBoxes.append(box)
        let ud = Unmanaged.passUnretained(box).toOpaque()
        let st = name.withCString { nptr in
            zeus_interp_add_host_fn(raw, nptr, swiftHostTrampoline, ud)
        }
        try checkStatus(st)
    }

    public func yield(_ value: ZeusValue) throws {
        var cv = value.toC()
        let st = zeus_interp_yield(raw, &cv)
        if st != ZEUS_ERR_YIELDED {
            try checkStatus(st)
        }
        throw ZeusError.yielded
    }

    public func call(_ function: String, args: [ZeusValue] = []) throws -> ZeusValue {
        let cArgs = args.map { $0.toC() }
        var ret = zeus_val_void()
        let st = function.withCString { fptr in
            cArgs.withUnsafeBufferPointer { abuf in
                zeus_interp_call(raw, fptr, abuf.baseAddress, cArgs.count, &ret)
            }
        }
        try checkStatus(st)
        return ZeusValue.fromC(ret)
    }

    public func createCoroutine(function: String, args: [ZeusValue] = []) throws -> ZeusCoroutine {
        let cArgs = args.map { $0.toC() }
        let ptr = function.withCString { fptr in
            cArgs.withUnsafeBufferPointer { abuf in
                zeus_interp_coro_new(raw, fptr, abuf.baseAddress, cArgs.count)
            }
        }
        guard let coro = ptr else {
            throw ZeusError.runtimeFailed(diagnostics)
        }
        return ZeusCoroutine(context: self, raw: coro)
    }

    public func restoreCoroutine(from snapshot: Data) throws -> ZeusCoroutine {
        var coro: OpaquePointer? = nil
        let st = snapshot.withUnsafeBytes { rawBuf -> ZeusStatus in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                return ZEUS_ERR_INVALID_ARG
            }
            return zeus_interp_coro_restore(raw, base, snapshot.count, &coro)
        }
        try checkStatus(st)
        guard let coro = coro else {
            throw ZeusError.runtimeFailed("restore returned nil coroutine")
        }
        return ZeusCoroutine(context: self, raw: coro)
    }
}

public final class ZeusCoroutine {
    private let context: ZeusRuntimeContext
    internal let raw: OpaquePointer

    internal init(context: ZeusRuntimeContext, raw: OpaquePointer) {
        self.context = context
        self.raw = raw
    }

    deinit {
        zeus_interp_coro_free(raw)
    }

    public var isSuspended: Bool {
        zeus_interp_coro_state(raw) == ZEUS_CORO_SUSPENDED
    }

    public var isDone: Bool {
        zeus_interp_coro_state(raw) == ZEUS_CORO_DONE
    }

    public func resume(with value: ZeusValue? = nil) throws -> ZeusCoroResult {
        var out = zeus_val_void()
        let st: ZeusStatus
        if let v = value {
            var cv = v.toC()
            st = zeus_interp_coro_resume(raw, &cv, &out)
        } else {
            st = zeus_interp_coro_resume(raw, nil, &out)
        }
        if st == ZEUS_ERR_YIELDED {
            return .yielded(ZeusValue.fromC(out))
        }
        try context.checkStatus(st)
        return .completed(ZeusValue.fromC(out))
    }

    public func snapshot() throws -> Data {
        var ptr: UnsafeMutablePointer<UInt8>? = nil
        var len: Int = 0
        try context.checkStatus(zeus_interp_coro_snapshot(context.raw, raw, &ptr, &len))
        defer { zeus_free_buffer(ptr) }
        guard let ptr = ptr, len > 0 else { return Data() }
        return Data(bytes: ptr, count: len)
    }
}
