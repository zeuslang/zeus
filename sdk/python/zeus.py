"""Zero-dependency ctypes Python bindings for ZEUS embeddable C11/Safe C runtime."""

from __future__ import annotations

import ctypes
import os
import platform
from enum import IntEnum, IntFlag
from pathlib import Path
from typing import Callable, Optional, Sequence, Tuple, Union


class ZeusStatus(IntEnum):
    OK = 0
    ERR_INVALID_ARG = 1
    ERR_OUT_OF_MEMORY = 2
    ERR_IO = 3
    ERR_LIMIT = 4
    ERR_COMPILE = 5
    ERR_LINK = 6
    ERR_JIT = 7
    ERR_UNSUPPORTED = 8
    ERR_TRAP = 9
    ERR_YIELDED = 10


class ZeusValKind(IntEnum):
    VOID = 0
    I64 = 1
    U64 = 2
    F32 = 3
    F64 = 4
    PTR = 5


class CoroState(IntEnum):
    READY = 0
    RUNNING = 1
    SUSPENDED = 2
    DONE = 3
    FAULTED = 4


class SandboxFlags(IntFlag):
    NONE = 0
    NO_IO = 1 << 0
    NO_DEFAULT_LIBC = 1 << 1
    FORBID_UNSAFE = 1 << 2
    NO_FS_INCLUDES = 1 << 3
    PURE_MEM = 1 << 4
    STRICT = NO_IO | NO_DEFAULT_LIBC | FORBID_UNSAFE | NO_FS_INCLUDES


class ZeusError(RuntimeError):
    def __init__(self, status: ZeusStatus, message: str = "") -> None:
        self.status = status
        super().__init__(f"{status.name}: {message}" if message else status.name)


class _ZeusValUnion(ctypes.Union):
    _fields_ = [
        ("i64", ctypes.c_int64),
        ("u64", ctypes.c_uint64),
        ("f32", ctypes.c_float),
        ("f64", ctypes.c_double),
        ("ptr", ctypes.c_void_p),
    ]


class ZeusVal(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int),
        ("_val", _ZeusValUnion),
    ]

    @classmethod
    def void(cls) -> "ZeusVal":
        v = cls()
        v.kind = ZeusValKind.VOID
        v._val.u64 = 0
        return v

    @classmethod
    def i64(cls, x: int) -> "ZeusVal":
        v = cls()
        v.kind = ZeusValKind.I64
        v._val.i64 = int(x)
        return v

    @classmethod
    def u64(cls, x: int) -> "ZeusVal":
        v = cls()
        v.kind = ZeusValKind.U64
        v._val.u64 = int(x)
        return v

    @classmethod
    def f32(cls, x: float) -> "ZeusVal":
        v = cls()
        v.kind = ZeusValKind.F32
        v._val.f32 = float(x)
        return v

    @classmethod
    def f64(cls, x: float) -> "ZeusVal":
        v = cls()
        v.kind = ZeusValKind.F64
        v._val.f64 = float(x)
        return v

    @classmethod
    def ptr(cls, p: Optional[int]) -> "ZeusVal":
        v = cls()
        v.kind = ZeusValKind.PTR
        v._val.ptr = p
        return v

    @classmethod
    def from_python(cls, value: object) -> "ZeusVal":
        if isinstance(value, ZeusVal):
            return value
        if value is None:
            return cls.void()
        if isinstance(value, bool):
            return cls.i64(1 if value else 0)
        if isinstance(value, int):
            return cls.i64(value)
        if isinstance(value, float):
            return cls.f64(value)
        raise TypeError(f"Unsupported ZeusVal conversion from {type(value).__name__}")

    def to_python(self) -> object:
        k = ZeusValKind(self.kind)
        if k == ZeusValKind.I64:
            return int(self._val.i64)
        if k == ZeusValKind.U64:
            return int(self._val.u64)
        if k == ZeusValKind.F32:
            return float(self._val.f32)
        if k == ZeusValKind.F64:
            return float(self._val.f64)
        if k == ZeusValKind.PTR:
            return self._val.ptr
        return None


_HOST_FN_TYPE = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ZeusVal),
    ctypes.c_size_t,
    ctypes.POINTER(ZeusVal),
)


def _find_library(lib_path: Optional[Union[str, Path]] = None) -> ctypes.CDLL:
    if lib_path is not None:
        return ctypes.CDLL(str(lib_path))
    env_path = os.environ.get("ZEUS_LIB_PATH")
    if env_path:
        return ctypes.CDLL(env_path)
    ext = ".dylib" if platform.system() == "Darwin" else (".dll" if platform.system() == "Windows" else ".so")
    here = Path(__file__).resolve().parent
    candidates = [
        here / f"libzeus_interp{ext}",
        here.parent.parent / "lib" / f"libzeus_interp{ext}",
        here.parent.parent / "build" / "sdk" / "lib" / f"libzeus_interp{ext}",
        here.parent.parent / "build" / "release" / f"libzeus_interp{ext}",
    ]
    for cand in candidates:
        if cand.exists():
            return ctypes.CDLL(str(cand))
    raise FileNotFoundError(f"Could not locate libzeus_interp{ext}; set ZEUS_LIB_PATH or run `make sdk`")


def _configure_lib(lib: ctypes.CDLL) -> ctypes.CDLL:
    lib.zeus_version.restype = ctypes.c_char_p
    lib.zeus_free_buffer.argtypes = [ctypes.c_void_p]
    lib.zeus_new.restype = ctypes.c_void_p
    lib.zeus_free.argtypes = [ctypes.c_void_p]
    lib.zeus_format_diags.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.zeus_format_diags.restype = ctypes.c_size_t
    lib.zeus_set_safe_c.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int]
    lib.zeus_set_sandbox.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.zeus_interp_set_step_limit.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.zeus_interp_set_heap_limit.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.zeus_add_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.zeus_add_string.restype = ctypes.c_int
    lib.zeus_interp_finalize.argtypes = [ctypes.c_void_p]
    lib.zeus_interp_finalize.restype = ctypes.c_int
    lib.zeus_interp_save_bytecode.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.zeus_interp_save_bytecode.restype = ctypes.c_int
    lib.zeus_interp_load_bytecode.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.zeus_interp_load_bytecode.restype = ctypes.c_int
    lib.zeus_interp_add_host_fn.argtypes = [ctypes.c_void_p, ctypes.c_char_p, _HOST_FN_TYPE, ctypes.c_void_p]
    lib.zeus_interp_add_host_fn.restype = ctypes.c_int
    lib.zeus_interp_call.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ZeusVal),
        ctypes.c_size_t,
        ctypes.POINTER(ZeusVal),
    ]
    lib.zeus_interp_call.restype = ctypes.c_int
    lib.zeus_interp_coro_new.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ZeusVal),
        ctypes.c_size_t,
    ]
    lib.zeus_interp_coro_new.restype = ctypes.c_void_p
    lib.zeus_interp_coro_free.argtypes = [ctypes.c_void_p]
    lib.zeus_interp_coro_state.argtypes = [ctypes.c_void_p]
    lib.zeus_interp_coro_state.restype = ctypes.c_int
    lib.zeus_interp_coro_resume.argtypes = [ctypes.c_void_p, ctypes.POINTER(ZeusVal), ctypes.POINTER(ZeusVal)]
    lib.zeus_interp_coro_resume.restype = ctypes.c_int
    lib.zeus_interp_yield.argtypes = [ctypes.c_void_p, ctypes.POINTER(ZeusVal)]
    lib.zeus_interp_yield.restype = ctypes.c_int
    lib.zeus_interp_coro_snapshot.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.zeus_interp_coro_snapshot.restype = ctypes.c_int
    lib.zeus_interp_coro_restore.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.zeus_interp_coro_restore.restype = ctypes.c_int
    return lib


class ZeusCoroutine:
    def __init__(self, ctx: "ZeusContext", handle: int) -> None:
        self._ctx = ctx
        self._handle: Optional[int] = handle

    def close(self) -> None:
        if self._handle:
            self._ctx._lib.zeus_interp_coro_free(self._handle)
            self._handle = None

    def __del__(self) -> None:
        self.close()

    def __enter__(self) -> "ZeusCoroutine":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @property
    def state(self) -> CoroState:
        return CoroState(self._ctx._lib.zeus_interp_coro_state(self._handle))

    def resume(self, value: object = None) -> Tuple[bool, object]:
        """Returns (yielded: bool, value)."""
        rv_ptr = ctypes.byref(ZeusVal.from_python(value)) if value is not None else None
        out = ZeusVal.void()
        st = ZeusStatus(self._ctx._lib.zeus_interp_coro_resume(self._handle, rv_ptr, ctypes.byref(out)))
        if st == ZeusStatus.ERR_YIELDED:
            return (True, out.to_python())
        if st != ZeusStatus.OK:
            raise ZeusError(st, self._ctx.diagnostics())
        return (False, out.to_python())

    def snapshot(self) -> bytes:
        buf_ptr = ctypes.POINTER(ctypes.c_uint8)()
        buf_len = ctypes.c_size_t(0)
        st = ZeusStatus(
            self._ctx._lib.zeus_interp_coro_snapshot(
                self._ctx._handle, self._handle, ctypes.byref(buf_ptr), ctypes.byref(buf_len)
            )
        )
        if st != ZeusStatus.OK:
            raise ZeusError(st, self._ctx.diagnostics())
        try:
            return ctypes.string_at(buf_ptr, buf_len.value)
        finally:
            self._ctx._lib.zeus_free_buffer(buf_ptr)


class ZeusContext:
    def __init__(self, lib_path: Optional[Union[str, Path]] = None) -> None:
        self._lib = _configure_lib(_find_library(lib_path))
        self._handle: Optional[int] = self._lib.zeus_new()
        if not self._handle:
            raise MemoryError("zeus_new failed")
        self._host_refs: list[object] = []

    def close(self) -> None:
        if self._handle:
            self._lib.zeus_free(self._handle)
            self._handle = None
            self._host_refs.clear()

    def __del__(self) -> None:
        self.close()

    def __enter__(self) -> "ZeusContext":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @property
    def version(self) -> str:
        return self._lib.zeus_version().decode("utf-8")

    def diagnostics(self) -> str:
        need = self._lib.zeus_format_diags(self._handle, None, 0)
        if need == 0:
            return ""
        buf = ctypes.create_string_buffer(need + 1)
        self._lib.zeus_format_diags(self._handle, buf, len(buf))
        return buf.value.decode("utf-8", errors="replace")

    def _check(self, st_int: int) -> None:
        st = ZeusStatus(st_int)
        if st != ZeusStatus.OK:
            raise ZeusError(st, self.diagnostics())

    def set_safe_c(self, enabled: bool = True, proven_bounds: bool = False) -> None:
        self._lib.zeus_set_safe_c(self._handle, 1 if enabled else 0, 2 if proven_bounds else 1)

    def set_sandbox(self, flags: SandboxFlags) -> None:
        self._lib.zeus_set_sandbox(self._handle, int(flags))

    def set_step_limit(self, max_steps: int) -> None:
        self._lib.zeus_interp_set_step_limit(self._handle, int(max_steps))

    def set_heap_limit(self, max_bytes: int) -> None:
        self._lib.zeus_interp_set_heap_limit(self._handle, int(max_bytes))

    def add_source(self, src: str, filename: str = "<python>") -> None:
        b = src.encode("utf-8")
        self._check(self._lib.zeus_add_string(self._handle, filename.encode("utf-8"), b, len(b)))

    def finalize_interp(self) -> None:
        self._check(self._lib.zeus_interp_finalize(self._handle))

    def save_bytecode(self) -> bytes:
        buf_ptr = ctypes.POINTER(ctypes.c_uint8)()
        buf_len = ctypes.c_size_t(0)
        self._check(self._lib.zeus_interp_save_bytecode(self._handle, ctypes.byref(buf_ptr), ctypes.byref(buf_len)))
        try:
            return ctypes.string_at(buf_ptr, buf_len.value)
        finally:
            self._lib.zeus_free_buffer(buf_ptr)

    def load_bytecode(self, data: bytes) -> None:
        self._check(self._lib.zeus_interp_load_bytecode(self._handle, data, len(data)))

    def yield_value(self, value: object) -> ZeusStatus:
        mv = ZeusVal.from_python(value)
        return ZeusStatus(self._lib.zeus_interp_yield(self._handle, ctypes.byref(mv)))

    def add_host_fn(self, name: str, fn: Callable[[Sequence[object]], object]) -> None:
        def _tramp(_ctx: int, _ud: int, args_ptr: object, argc: int, out_ret: object) -> int:
            py_args = [args_ptr[i].to_python() for i in range(argc)] if argc > 0 else []
            try:
                res = fn(py_args)
                if isinstance(res, ZeusStatus):
                    return int(res)
                out_ret[0] = ZeusVal.from_python(res)
                return int(ZeusStatus.OK)
            except ZeusError as e:
                return int(e.status)

        cb = _HOST_FN_TYPE(_tramp)
        self._host_refs.append(cb)
        self._check(self._lib.zeus_interp_add_host_fn(self._handle, name.encode("utf-8"), cb, None))

    def call(self, fn_name: str, *args: object) -> object:
        c_args = (ZeusVal * len(args))(*(ZeusVal.from_python(a) for a in args)) if args else None
        out = ZeusVal.void()
        self._check(
            self._lib.zeus_interp_call(self._handle, fn_name.encode("utf-8"), c_args, len(args), ctypes.byref(out))
        )
        return out.to_python()

    def create_coroutine(self, fn_name: str, *args: object) -> ZeusCoroutine:
        c_args = (ZeusVal * len(args))(*(ZeusVal.from_python(a) for a in args)) if args else None
        h = self._lib.zeus_interp_coro_new(self._handle, fn_name.encode("utf-8"), c_args, len(args))
        if not h:
            raise ZeusError(ZeusStatus.ERR_INVALID_ARG, self.diagnostics())
        return ZeusCoroutine(self, h)

    def restore_coroutine(self, snapshot: bytes) -> ZeusCoroutine:
        h = ctypes.c_void_p(0)
        self._check(self._lib.zeus_interp_coro_restore(self._handle, snapshot, len(snapshot), ctypes.byref(h)))
        return ZeusCoroutine(self, h.value)
