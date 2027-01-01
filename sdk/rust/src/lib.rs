#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_void, CStr, CString};
use std::fmt;
use std::ptr;
use std::slice;

pub mod sys {
    use super::*;

    #[repr(C)]
    pub struct ZeusContext {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct ZeusInterpCoro {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ZeusStatus {
        ZEUS_OK = 0,
        ZEUS_ERR_INVALID_ARG = 1,
        ZEUS_ERR_OUT_OF_MEMORY = 2,
        ZEUS_ERR_IO = 3,
        ZEUS_ERR_LIMIT = 4,
        ZEUS_ERR_COMPILE = 5,
        ZEUS_ERR_LINK = 6,
        ZEUS_ERR_JIT = 7,
        ZEUS_ERR_UNSUPPORTED = 8,
        ZEUS_ERR_TRAP = 9,
        ZEUS_ERR_YIELDED = 10,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ZeusValKind {
        ZEUS_VAL_VOID = 0,
        ZEUS_VAL_I64 = 1,
        ZEUS_VAL_U64 = 2,
        ZEUS_VAL_F32 = 3,
        ZEUS_VAL_F64 = 4,
        ZEUS_VAL_PTR = 5,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub union ZeusValPayload {
        pub i64_val: i64,
        pub u64_val: u64,
        pub f32_val: f32,
        pub f64_val: f64,
        pub ptr_val: *mut c_void,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct ZeusVal {
        pub kind: ZeusValKind,
        pub payload: ZeusValPayload,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ZeusInterpCoroState {
        ZEUS_CORO_READY = 0,
        ZEUS_CORO_RUNNING = 1,
        ZEUS_CORO_SUSPENDED = 2,
        ZEUS_CORO_DONE = 3,
        ZEUS_CORO_FAULTED = 4,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ZeusSafeCBoundsMode {
        ZEUS_SAFEC_BOUNDS_DEFAULT = 0,
        ZEUS_SAFEC_BOUNDS_RUNTIME = 1,
        ZEUS_SAFEC_BOUNDS_PROVEN = 2,
    }

    pub type ZeusInterpHostFn = extern "C" fn(
        ctx: *mut ZeusContext,
        userdata: *mut c_void,
        args: *const ZeusVal,
        arg_count: usize,
        out_ret: *mut ZeusVal,
    ) -> ZeusStatus;

    extern "C" {
        pub fn zeus_version() -> *const c_char;
        pub fn zeus_free_buffer(buf: *mut c_void);
        pub fn zeus_new() -> *mut ZeusContext;
        pub fn zeus_free(ctx: *mut ZeusContext);
        pub fn zeus_format_diags(ctx: *const ZeusContext, buf: *mut c_char, cap: usize) -> usize;
        pub fn zeus_set_safe_c(ctx: *mut ZeusContext, flags: u32, bounds_mode: ZeusSafeCBoundsMode);
        pub fn zeus_set_sandbox(ctx: *mut ZeusContext, sandbox_flags: u32);
        pub fn zeus_interp_set_step_limit(ctx: *mut ZeusContext, max_steps: u64);
        pub fn zeus_interp_set_heap_limit(ctx: *mut ZeusContext, max_bytes: usize);
        #[cfg(not(feature = "vm-only"))]
        pub fn zeus_add_string(
            ctx: *mut ZeusContext,
            filename: *const c_char,
            src: *const c_char,
            len: usize,
        ) -> ZeusStatus;
        #[cfg(not(feature = "vm-only"))]
        pub fn zeus_interp_finalize(ctx: *mut ZeusContext) -> ZeusStatus;
        pub fn zeus_interp_save_bytecode(
            ctx: *mut ZeusContext,
            out_buf: *mut *mut u8,
            out_len: *mut usize,
        ) -> ZeusStatus;
        pub fn zeus_interp_load_bytecode(
            ctx: *mut ZeusContext,
            buf: *const u8,
            len: usize,
        ) -> ZeusStatus;
        pub fn zeus_interp_add_host_fn(
            ctx: *mut ZeusContext,
            name: *const c_char,
            func: ZeusInterpHostFn,
            userdata: *mut c_void,
        ) -> ZeusStatus;
        pub fn zeus_interp_call(
            ctx: *mut ZeusContext,
            fn_name: *const c_char,
            args: *const ZeusVal,
            arg_count: usize,
            out_ret: *mut ZeusVal,
        ) -> ZeusStatus;
        pub fn zeus_interp_coro_new(
            ctx: *mut ZeusContext,
            fn_name: *const c_char,
            args: *const ZeusVal,
            arg_count: usize,
        ) -> *mut ZeusInterpCoro;
        pub fn zeus_interp_coro_free(coro: *mut ZeusInterpCoro);
        pub fn zeus_interp_coro_state(coro: *const ZeusInterpCoro) -> ZeusInterpCoroState;
        pub fn zeus_interp_coro_resume(
            coro: *mut ZeusInterpCoro,
            resume_val: *const ZeusVal,
            out_val: *mut ZeusVal,
        ) -> ZeusStatus;
        pub fn zeus_interp_yield(ctx: *mut ZeusContext, yield_val: *const ZeusVal) -> ZeusStatus;
        pub fn zeus_interp_coro_snapshot(
            ctx: *mut ZeusContext,
            coro: *mut ZeusInterpCoro,
            out_buf: *mut *mut u8,
            out_len: *mut usize,
        ) -> ZeusStatus;
        pub fn zeus_interp_coro_restore(
            ctx: *mut ZeusContext,
            buf: *const u8,
            len: usize,
            out_coro: *mut *mut ZeusInterpCoro,
        ) -> ZeusStatus;
    }
}

pub const SANDBOX_NO_IO: u32 = 1 << 0;
pub const SANDBOX_NO_DEFAULT_LIBC: u32 = 1 << 1;
pub const SANDBOX_FORBID_UNSAFE: u32 = 1 << 2;
pub const SANDBOX_NO_FS_INCLUDES: u32 = 1 << 3;
pub const SANDBOX_PURE_MEM: u32 = 1 << 4;
pub const SANDBOX_STRICT: u32 =
    SANDBOX_NO_IO | SANDBOX_NO_DEFAULT_LIBC | SANDBOX_FORBID_UNSAFE | SANDBOX_NO_FS_INCLUDES;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Void,
    I64(i64),
    U64(u64),
    F32(f32),
    F64(f64),
    Ptr(*mut c_void),
}

impl Val {
    fn to_raw(&self) -> sys::ZeusVal {
        match *self {
            Val::Void => sys::ZeusVal {
                kind: sys::ZeusValKind::ZEUS_VAL_VOID,
                payload: sys::ZeusValPayload { u64_val: 0 },
            },
            Val::I64(v) => sys::ZeusVal {
                kind: sys::ZeusValKind::ZEUS_VAL_I64,
                payload: sys::ZeusValPayload { i64_val: v },
            },
            Val::U64(v) => sys::ZeusVal {
                kind: sys::ZeusValKind::ZEUS_VAL_U64,
                payload: sys::ZeusValPayload { u64_val: v },
            },
            Val::F32(v) => sys::ZeusVal {
                kind: sys::ZeusValKind::ZEUS_VAL_F32,
                payload: sys::ZeusValPayload { f32_val: v },
            },
            Val::F64(v) => sys::ZeusVal {
                kind: sys::ZeusValKind::ZEUS_VAL_F64,
                payload: sys::ZeusValPayload { f64_val: v },
            },
            Val::Ptr(p) => sys::ZeusVal {
                kind: sys::ZeusValKind::ZEUS_VAL_PTR,
                payload: sys::ZeusValPayload { ptr_val: p },
            },
        }
    }

    unsafe fn from_raw(v: sys::ZeusVal) -> Self {
        match v.kind {
            sys::ZeusValKind::ZEUS_VAL_I64 => Val::I64(v.payload.i64_val),
            sys::ZeusValKind::ZEUS_VAL_U64 => Val::U64(v.payload.u64_val),
            sys::ZeusValKind::ZEUS_VAL_F32 => Val::F32(v.payload.f32_val),
            sys::ZeusValKind::ZEUS_VAL_F64 => Val::F64(v.payload.f64_val),
            sys::ZeusValKind::ZEUS_VAL_PTR => Val::Ptr(v.payload.ptr_val),
            sys::ZeusValKind::ZEUS_VAL_VOID => Val::Void,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub status: sys::ZeusStatus,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.status, self.message)
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq)]
pub enum CoroStep {
    Yielded(Val),
    Completed(Val),
}

type HostClosure = Box<dyn Fn(*mut sys::ZeusContext, &[Val]) -> Result<Val, sys::ZeusStatus>>;

extern "C" fn rust_host_trampoline(
    ctx: *mut sys::ZeusContext,
    ud: *mut c_void,
    args: *const sys::ZeusVal,
    argc: usize,
    out_ret: *mut sys::ZeusVal,
) -> sys::ZeusStatus {
    if ud.is_null() {
        return sys::ZeusStatus::ZEUS_ERR_INVALID_ARG;
    }
    let closure = unsafe { &*(ud as *const HostClosure) };
    let mut vals = Vec::with_capacity(argc);
    if argc > 0 && !args.is_null() {
        let raw_slice = unsafe { slice::from_raw_parts(args, argc) };
        for r in raw_slice {
            vals.push(unsafe { Val::from_raw(*r) });
        }
    }
    match closure(ctx, &vals) {
        Ok(rv) => {
            if !out_ret.is_null() {
                unsafe { *out_ret = rv.to_raw() };
            }
            sys::ZeusStatus::ZEUS_OK
        }
        Err(st) => st,
    }
}

pub fn version() -> &'static str {
    unsafe { CStr::from_ptr(sys::zeus_version()) }
        .to_str()
        .unwrap_or("unknown")
}

pub struct Context {
    raw: *mut sys::ZeusContext,
    host_closures: Vec<Box<HostClosure>>,
}

impl Context {
    pub fn new() -> Result<Self, Error> {
        let raw = unsafe { sys::zeus_new() };
        if raw.is_null() {
            return Err(Error {
                status: sys::ZeusStatus::ZEUS_ERR_OUT_OF_MEMORY,
                message: "zeus_new failed".into(),
            });
        }
        Ok(Self {
            raw,
            host_closures: Vec::new(),
        })
    }

    pub fn diagnostics(&self) -> String {
        let need = unsafe { sys::zeus_format_diags(self.raw, ptr::null_mut(), 0) };
        if need == 0 {
            return String::new();
        }
        let mut buf = vec![0u8; need + 1];
        unsafe {
            sys::zeus_format_diags(self.raw, buf.as_mut_ptr() as *mut c_char, buf.len());
        }
        String::from_utf8_lossy(&buf[..need]).into_owned()
    }

    fn check(&self, st: sys::ZeusStatus) -> Result<(), Error> {
        if st == sys::ZeusStatus::ZEUS_OK {
            Ok(())
        } else {
            Err(Error {
                status: st,
                message: self.diagnostics(),
            })
        }
    }

    pub fn set_safe_c(&mut self, enable: bool, proven_bounds: bool) {
        let flags = if enable { 1u32 } else { 0u32 };
        let mode = if proven_bounds {
            sys::ZeusSafeCBoundsMode::ZEUS_SAFEC_BOUNDS_PROVEN
        } else {
            sys::ZeusSafeCBoundsMode::ZEUS_SAFEC_BOUNDS_RUNTIME
        };
        unsafe { sys::zeus_set_safe_c(self.raw, flags, mode) };
    }

    pub fn set_sandbox(&mut self, flags: u32) {
        unsafe { sys::zeus_set_sandbox(self.raw, flags) };
    }

    pub fn set_step_limit(&mut self, max_steps: u64) {
        unsafe { sys::zeus_interp_set_step_limit(self.raw, max_steps) };
    }

    pub fn set_heap_limit(&mut self, max_bytes: usize) {
        unsafe { sys::zeus_interp_set_heap_limit(self.raw, max_bytes) };
    }

    #[cfg(not(feature = "vm-only"))]
    pub fn add_source(&mut self, filename: &str, src: &str) -> Result<(), Error> {
        let cf = CString::new(filename).map_err(|_| Error {
            status: sys::ZeusStatus::ZEUS_ERR_INVALID_ARG,
            message: "interior NUL in filename".into(),
        })?;
        let st = unsafe {
            sys::zeus_add_string(
                self.raw,
                cf.as_ptr(),
                src.as_ptr() as *const c_char,
                src.len(),
            )
        };
        self.check(st)
    }

    #[cfg(not(feature = "vm-only"))]
    pub fn finalize_interp(&mut self) -> Result<(), Error> {
        let st = unsafe { sys::zeus_interp_finalize(self.raw) };
        self.check(st)
    }

    pub fn save_bytecode(&self) -> Result<Vec<u8>, Error> {
        let mut ptr_out: *mut u8 = ptr::null_mut();
        let mut len_out: usize = 0;
        let st = unsafe { sys::zeus_interp_save_bytecode(self.raw, &mut ptr_out, &mut len_out) };
        self.check(st)?;
        let vec = if !ptr_out.is_null() && len_out > 0 {
            unsafe { slice::from_raw_parts(ptr_out, len_out) }.to_vec()
        } else {
            Vec::new()
        };
        unsafe { sys::zeus_free_buffer(ptr_out as *mut c_void) };
        Ok(vec)
    }

    pub fn load_bytecode(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let st = unsafe { sys::zeus_interp_load_bytecode(self.raw, bytes.as_ptr(), bytes.len()) };
        self.check(st)
    }

    pub fn add_host_fn<F>(&mut self, name: &str, f: F) -> Result<(), Error>
    where
        F: Fn(*mut sys::ZeusContext, &[Val]) -> Result<Val, sys::ZeusStatus> + 'static,
    {
        let cn = CString::new(name).map_err(|_| Error {
            status: sys::ZeusStatus::ZEUS_ERR_INVALID_ARG,
            message: "interior NUL in host fn name".into(),
        })?;
        let boxed: Box<HostClosure> = Box::new(Box::new(f));
        let ud = (&*boxed as *const HostClosure) as *mut c_void;
        self.host_closures.push(boxed);
        let st = unsafe { sys::zeus_interp_add_host_fn(self.raw, cn.as_ptr(), rust_host_trampoline, ud) };
        self.check(st)
    }

    pub fn call(&mut self, fn_name: &str, args: &[Val]) -> Result<Val, Error> {
        let cn = CString::new(fn_name).map_err(|_| Error {
            status: sys::ZeusStatus::ZEUS_ERR_INVALID_ARG,
            message: "interior NUL in fn name".into(),
        })?;
        let raw_args: Vec<sys::ZeusVal> = args.iter().map(Val::to_raw).collect();
        let mut ret = Val::Void.to_raw();
        let st = unsafe {
            sys::zeus_interp_call(
                self.raw,
                cn.as_ptr(),
                if raw_args.is_empty() { ptr::null() } else { raw_args.as_ptr() },
                raw_args.len(),
                &mut ret,
            )
        };
        self.check(st)?;
        Ok(unsafe { Val::from_raw(ret) })
    }

    pub fn coro_new<'a>(&'a mut self, fn_name: &str, args: &[Val]) -> Result<Coroutine<'a>, Error> {
        let cn = CString::new(fn_name).map_err(|_| Error {
            status: sys::ZeusStatus::ZEUS_ERR_INVALID_ARG,
            message: "interior NUL in fn name".into(),
        })?;
        let raw_args: Vec<sys::ZeusVal> = args.iter().map(Val::to_raw).collect();
        let ptr = unsafe {
            sys::zeus_interp_coro_new(
                self.raw,
                cn.as_ptr(),
                if raw_args.is_empty() { ptr::null() } else { raw_args.as_ptr() },
                raw_args.len(),
            )
        };
        if ptr.is_null() {
            return Err(Error {
                status: sys::ZeusStatus::ZEUS_ERR_INVALID_ARG,
                message: self.diagnostics(),
            });
        }
        Ok(Coroutine { ctx: self, raw: ptr })
    }

    pub fn coro_restore<'a>(&'a mut self, snap: &[u8]) -> Result<Coroutine<'a>, Error> {
        let mut coro: *mut sys::ZeusInterpCoro = ptr::null_mut();
        let st = unsafe {
            sys::zeus_interp_coro_restore(self.raw, snap.as_ptr(), snap.len(), &mut coro)
        };
        self.check(st)?;
        Ok(Coroutine { ctx: self, raw: coro })
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sys::zeus_free(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

pub struct Coroutine<'a> {
    ctx: &'a Context,
    raw: *mut sys::ZeusInterpCoro,
}

impl<'a> Coroutine<'a> {
    pub fn state(&self) -> sys::ZeusInterpCoroState {
        unsafe { sys::zeus_interp_coro_state(self.raw) }
    }

    pub fn resume(&mut self, resume_val: Option<&Val>) -> Result<CoroStep, Error> {
        let rv_raw = resume_val.map(Val::to_raw);
        let mut out = Val::Void.to_raw();
        let st = unsafe {
            sys::zeus_interp_coro_resume(
                self.raw,
                rv_raw.as_ref().map_or(ptr::null(), |v| v as *const _),
                &mut out,
            )
        };
        if st == sys::ZeusStatus::ZEUS_ERR_YIELDED {
            return Ok(CoroStep::Yielded(unsafe { Val::from_raw(out) }));
        }
        self.ctx.check(st)?;
        Ok(CoroStep::Completed(unsafe { Val::from_raw(out) }))
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, Error> {
        let mut ptr_out: *mut u8 = ptr::null_mut();
        let mut len_out: usize = 0;
        let st = unsafe {
            sys::zeus_interp_coro_snapshot(self.ctx.raw, self.raw, &mut ptr_out, &mut len_out)
        };
        self.ctx.check(st)?;
        let vec = if !ptr_out.is_null() && len_out > 0 {
            unsafe { slice::from_raw_parts(ptr_out, len_out) }.to_vec()
        } else {
            Vec::new()
        };
        unsafe { sys::zeus_free_buffer(ptr_out as *mut c_void) };
        Ok(vec)
    }
}

impl<'a> Drop for Coroutine<'a> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sys::zeus_interp_coro_free(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

pub fn yield_val(raw_ctx: *mut sys::ZeusContext, val: &Val) -> sys::ZeusStatus {
    let rv = val.to_raw();
    unsafe { sys::zeus_interp_yield(raw_ctx, &rv) }
}

#[cfg(all(test, not(feature = "vm-only")))]
mod tests {
    use super::*;

    #[test]
    fn test_zbc_coro_snapshot_and_safec() {
        let mut ctx1 = Context::new().unwrap();
        ctx1.set_safe_c(true, false);
        ctx1.set_sandbox(SANDBOX_NO_IO | SANDBOX_NO_DEFAULT_LIBC | SANDBOX_PURE_MEM);
        ctx1.add_host_fn("rs_yield", |raw_ctx, args| {
            let v = args.first().cloned().unwrap_or(Val::I64(0));
            Err(yield_val(raw_ctx, &v))
        })
        .unwrap();

        let src = r#"
            #include <stdint.h>
            extern int64_t rs_yield(int64_t v);
            int64_t task(int64_t x) {
                int64_t y = rs_yield(x + 100);
                return x * 10 + y;
            }
            int64_t bad_arr(int i) {
                int a[3] = {10, 20, 30};
                return a[i];
            }
        "#;
        ctx1.add_source("rust_test.c", src).unwrap();
        ctx1.finalize_interp().unwrap();

        let zbc = ctx1.save_bytecode().unwrap();
        assert!(zbc.starts_with(b"ZEUB"));

        let snap = {
            let mut co1 = ctx1.coro_new("task", &[Val::I64(7)]).unwrap();
            assert_eq!(co1.resume(None).unwrap(), CoroStep::Yielded(Val::I64(107)));
            assert_eq!(co1.state(), sys::ZeusInterpCoroState::ZEUS_CORO_SUSPENDED);
            co1.snapshot().unwrap()
        };
        drop(ctx1);

        let mut ctx2 = Context::new().unwrap();
        ctx2.set_sandbox(SANDBOX_NO_IO | SANDBOX_NO_DEFAULT_LIBC | SANDBOX_PURE_MEM);
        ctx2.add_host_fn("rs_yield", |raw_ctx, args| {
            let v = args.first().cloned().unwrap_or(Val::I64(0));
            Err(yield_val(raw_ctx, &v))
        })
        .unwrap();
        ctx2.load_bytecode(&zbc).unwrap();
        {
            let mut co2 = ctx2.coro_restore(&snap).unwrap();
            assert_eq!(
                co2.resume(Some(&Val::I64(5))).unwrap(),
                CoroStep::Completed(Val::I64(75))
            );
            assert_eq!(co2.state(), sys::ZeusInterpCoroState::ZEUS_CORO_DONE);
        }

        let trap_err = ctx2.call("bad_arr", &[Val::I64(9)]).unwrap_err();
        assert_eq!(trap_err.status, sys::ZeusStatus::ZEUS_ERR_TRAP);
    }
}
