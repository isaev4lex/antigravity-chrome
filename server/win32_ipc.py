#!/usr/bin/env python3
"""
Windows NT Kernel Process/PEB Inspector, Authenticode Verifier, and Full-Duplex
OVERLAPPED Named Pipe Transport (zero TCP ports, current-user SDDL DACL).

License: Apache-2.0
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import socket
import threading
import time
from typing import Any

class _FileTime(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _ProcessBasicInfoWin(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_void_p),
        ("PebBaseAddress", ctypes.c_void_p),
        ("Reserved2", ctypes.c_void_p * 2),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


class _UnicodeStringWin(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _OverlappedWin(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", ctypes.c_void_p),
    ]


class _SecurityAttributesWin(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _GuidWin(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WinTrustFileInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", ctypes.c_void_p),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class _WinTrustData(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WinTrustFileInfo)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", ctypes.c_void_p),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv32 = ctypes.WinDLL("advapi32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")
_sh32 = ctypes.WinDLL("shell32", use_last_error=True)
_wintrust = ctypes.WinDLL("wintrust", use_last_error=True)

_k32.GetCurrentProcess.argtypes = []
_k32.GetCurrentProcess.restype = ctypes.c_void_p
_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.OpenProcess.restype = ctypes.c_void_p
_k32.CloseHandle.argtypes = [ctypes.c_void_p]
_k32.CloseHandle.restype = wintypes.BOOL
_k32.LocalFree.argtypes = [ctypes.c_void_p]
_k32.LocalFree.restype = ctypes.c_void_p
_k32.QueryFullProcessImageNameW.argtypes = [
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
_k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_k32.GetProcessTimes.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(_FileTime),
    ctypes.POINTER(_FileTime),
    ctypes.POINTER(_FileTime),
    ctypes.POINTER(_FileTime),
]
_k32.GetProcessTimes.restype = wintypes.BOOL
_k32.ReadProcessMemory.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_k32.ReadProcessMemory.restype = wintypes.BOOL
_k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
_k32.CreateEventW.restype = ctypes.c_void_p
_k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
_k32.WaitForSingleObject.restype = wintypes.DWORD
_k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_k32.CancelIoEx.restype = wintypes.BOOL
_k32.CreateNamedPipeW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
]
_k32.CreateNamedPipeW.restype = ctypes.c_void_p
_k32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_k32.ConnectNamedPipe.restype = wintypes.BOOL
_k32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
_k32.DisconnectNamedPipe.restype = wintypes.BOOL
_k32.GetNamedPipeClientProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
_k32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
_k32.ReadFile.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
_k32.ReadFile.restype = wintypes.BOOL
_k32.WriteFile.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
_k32.WriteFile.restype = wintypes.BOOL
_k32.GetOverlappedResult.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
]
_k32.GetOverlappedResult.restype = wintypes.BOOL

_adv32.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
_adv32.OpenProcessToken.restype = wintypes.BOOL
_adv32.GetTokenInformation.argtypes = [
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_adv32.GetTokenInformation.restype = wintypes.BOOL
_adv32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
_adv32.ConvertSidToStringSidW.restype = wintypes.BOOL
_adv32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wintypes.ULONG),
]
_adv32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

_ntdll.NtQueryInformationProcess.argtypes = [
    ctypes.c_void_p,
    ctypes.c_ulong,
    ctypes.c_void_p,
    ctypes.c_ulong,
    ctypes.POINTER(ctypes.c_ulong),
]
_ntdll.NtQueryInformationProcess.restype = ctypes.c_long

_sh32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
_sh32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
_wintrust.WinVerifyTrust.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GuidWin), ctypes.c_void_p]
_wintrust.WinVerifyTrust.restype = ctypes.c_long


def sid_from_process_handle(h_proc: Any) -> str:
    h_tok = ctypes.c_void_p()
    if not _adv32.OpenProcessToken(h_proc, 0x0008, ctypes.byref(h_tok)) or not h_tok.value:
        return ""
    try:
        needed = wintypes.DWORD(0)
        _adv32.GetTokenInformation(h_tok, 1, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return ""
        buf = ctypes.create_string_buffer(needed.value)
        if not _adv32.GetTokenInformation(h_tok, 1, buf, needed.value, ctypes.byref(needed)):
            return ""
        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        str_ptr = wintypes.LPWSTR()
        if not _adv32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
            return ""
        try:
            return str(str_ptr.value or "")
        finally:
            _k32.LocalFree(ctypes.cast(str_ptr, ctypes.c_void_p))
    finally:
        _k32.CloseHandle(h_tok)


def get_current_sid() -> str:
    return sid_from_process_handle(_k32.GetCurrentProcess())


def verify_authenticode(target_path: str) -> tuple[bool, int]:
    guid = _GuidWin(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    file_info = _WinTrustFileInfo()
    file_info.cbStruct = ctypes.sizeof(file_info)
    file_info.pcwszFilePath = target_path

    wtd = _WinTrustData()
    wtd.cbStruct = ctypes.sizeof(wtd)
    wtd.dwUIChoice = 2
    wtd.fdwRevocationChecks = 0
    wtd.dwUnionChoice = 1
    wtd.pFile = ctypes.pointer(file_info)
    wtd.dwStateAction = 1

    try:
        rc = int(_wintrust.WinVerifyTrust(ctypes.c_void_p(-1), ctypes.byref(guid), ctypes.byref(wtd)))
    finally:
        wtd.dwStateAction = 2
        _wintrust.WinVerifyTrust(ctypes.c_void_p(-1), ctypes.byref(guid), ctypes.byref(wtd))
    return (rc == 0, rc)


class WindowsKernelInspector:
    """Queries Windows NT process objects, tokens, and PEB directly via Win32 / NTDLL."""

    def __init__(self, snapshot_cls: Any) -> None:
        self._snapshot_cls = snapshot_cls

    def pid_path(self, pid: int) -> str:
        snap = self.inspect_process(pid)
        return snap.executable if snap else ""

    def inspect_process(self, pid: int) -> Any:
        pid_int = int(pid)
        if pid_int <= 0:
            return None
        h_proc = _k32.OpenProcess(0x1000, False, pid_int)
        if not h_proc:
            return None
        try:
            size = wintypes.DWORD(4096)
            exe_buf = ctypes.create_unicode_buffer(4096)
            if not _k32.QueryFullProcessImageNameW(h_proc, 0, exe_buf, ctypes.byref(size)):
                return None
            exe = os.path.normcase(os.path.realpath(exe_buf.value))
            if not exe:
                return None

            c_time, e_time, k_time, u_time = _FileTime(), _FileTime(), _FileTime(), _FileTime()
            if not _k32.GetProcessTimes(
                h_proc,
                ctypes.byref(c_time),
                ctypes.byref(e_time),
                ctypes.byref(k_time),
                ctypes.byref(u_time),
            ):
                return None
            ft64 = (int(c_time.dwHighDateTime) << 32) | int(c_time.dwLowDateTime)

            pbi = _ProcessBasicInfoWin()
            ret_len = ctypes.c_ulong(0)
            status = _ntdll.NtQueryInformationProcess(
                h_proc,
                0,
                ctypes.byref(pbi),
                ctypes.sizeof(pbi),
                ctypes.byref(ret_len),
            )
            ppid = int(pbi.InheritedFromUniqueProcessId or 0) if status == 0 else 0
            sid = sid_from_process_handle(h_proc)
            if not sid:
                return None

            return self._snapshot_cls(
                pid=pid_int,
                ppid=ppid,
                uid=sid,
                birth_sec=ft64 // 10_000_000,
                birth_usec=(ft64 % 10_000_000) // 10,
                executable=exe,
            )
        finally:
            _k32.CloseHandle(h_proc)

    def read_procargs(self, pid: int) -> tuple[list[str], list[str]]:
        if ctypes.sizeof(ctypes.c_void_p) != 8:
            return ([], [])
        h_proc = _k32.OpenProcess(0x1010, False, int(pid))
        if not h_proc:
            return ([], [])
        try:
            pbi = _ProcessBasicInfoWin()
            ret_len = ctypes.c_ulong(0)
            if (
                _ntdll.NtQueryInformationProcess(
                    h_proc,
                    0,
                    ctypes.byref(pbi),
                    ctypes.sizeof(pbi),
                    ctypes.byref(ret_len),
                )
                != 0
                or not pbi.PebBaseAddress
            ):
                return ([], [])

            params_ptr = ctypes.c_void_p(0)
            n_read = ctypes.c_size_t(0)
            if not _k32.ReadProcessMemory(
                h_proc,
                ctypes.c_void_p(pbi.PebBaseAddress + 0x20),
                ctypes.byref(params_ptr),
                ctypes.sizeof(params_ptr),
                ctypes.byref(n_read),
            ) or not params_ptr.value:
                return ([], [])

            argv = self._read_win_argv(h_proc, params_ptr.value)
            envp = self._read_win_env(h_proc, params_ptr.value)
            return (argv, envp)
        finally:
            _k32.CloseHandle(h_proc)

    def read_argv(self, pid: int) -> list[str]:
        return self.read_procargs(pid)[0]

    @staticmethod
    def _read_win_argv(h_proc: Any, params_addr: int) -> list[str]:
        cmd_ustr = _UnicodeStringWin()
        n_read = ctypes.c_size_t(0)
        if not (
            _k32.ReadProcessMemory(
                h_proc,
                ctypes.c_void_p(params_addr + 0x70),
                ctypes.byref(cmd_ustr),
                ctypes.sizeof(cmd_ustr),
                ctypes.byref(n_read),
            )
            and cmd_ustr.Length > 0
            and cmd_ustr.Buffer
        ):
            return []
        byte_len = min(int(cmd_ustr.Length), 65534)
        cmd_buf = ctypes.create_string_buffer(byte_len)
        if not _k32.ReadProcessMemory(
            h_proc,
            ctypes.c_void_p(cmd_ustr.Buffer),
            cmd_buf,
            byte_len,
            ctypes.byref(n_read),
        ):
            return []
        cmd_text = cmd_buf.raw[:byte_len].decode("utf-16-le", errors="replace")
        argc = ctypes.c_int(0)
        arr = _sh32.CommandLineToArgvW(cmd_text, ctypes.byref(argc))
        if not arr:
            return []
        try:
            return [str(arr[i]) for i in range(min(argc.value, 128))]
        finally:
            _k32.LocalFree(ctypes.cast(arr, ctypes.c_void_p))

    @staticmethod
    def _read_win_env(h_proc: Any, params_addr: int) -> list[str]:
        env_ptr = ctypes.c_void_p(0)
        n_read = ctypes.c_size_t(0)
        if not (
            _k32.ReadProcessMemory(
                h_proc,
                ctypes.c_void_p(params_addr + 0x80),
                ctypes.byref(env_ptr),
                ctypes.sizeof(env_ptr),
                ctypes.byref(n_read),
            )
            and env_ptr.value
        ):
            return []
        chunks: list[bytes] = []
        for page_idx in range(32):
            page = ctypes.create_string_buffer(4096)
            if not _k32.ReadProcessMemory(
                h_proc,
                ctypes.c_void_p(env_ptr.value + page_idx * 4096),
                page,
                4096,
                ctypes.byref(n_read),
            ) or n_read.value == 0:
                break
            chunks.append(page.raw[: n_read.value])
            if b"\x00\x00\x00\x00" in b"".join(chunks):
                break
        if not chunks:
            return []
        text = b"".join(chunks).decode("utf-16-le", errors="ignore")
        end = text.find("\x00\x00")
        if end != -1:
            text = text[:end]
        return [entry for entry in text.split("\x00") if "=" in entry][:512]


class Win32PipeConnection:
    """Full-duplex OVERLAPPED Win32 Named Pipe wrapper matching socket.socket semantics."""

    def __init__(self, handle: Any, peer_pid: int) -> None:
        self._handle = handle
        self.peer_pid = peer_pid
        self._timeout_ms: int = 0xFFFFFFFF
        self._closed = False
        self._peer_eof = False
        self._close_lock = threading.Lock()

    def settimeout(self, value: float | None) -> None:
        self._timeout_ms = 0xFFFFFFFF if value is None else max(1, int(value * 1000))

    def recv(self, bufsize: int) -> bytes:
        if self._closed:
            return b""
        buf = ctypes.create_string_buffer(bufsize)
        transferred = wintypes.DWORD(0)
        ev = _k32.CreateEventW(None, True, False, None)
        if not ev:
            raise OSError("CreateEventW failed")
        try:
            ov = _OverlappedWin()
            ov.hEvent = ev
            ok = _k32.ReadFile(self._handle, buf, bufsize, ctypes.byref(transferred), ctypes.byref(ov))
            if not ok:
                err = ctypes.get_last_error()
                if err in (109, 233):
                    self._peer_eof = True
                    return b""
                if err != 997:
                    raise OSError(err, f"NamedPipe ReadFile error {err}")
                if _k32.WaitForSingleObject(ev, self._timeout_ms) == 0x00000102:
                    _k32.CancelIoEx(self._handle, ctypes.byref(ov))
                    raise socket.timeout("Named pipe read timed out")
                if not _k32.GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(transferred), False):
                    err2 = ctypes.get_last_error()
                    if err2 in (109, 233, 995):
                        self._peer_eof = True
                        return b""
                    raise OSError(err2, f"NamedPipe GetOverlappedResult error {err2}")
            return buf.raw[: transferred.value]
        finally:
            _k32.CloseHandle(ev)

    def sendall(self, data: bytes) -> None:
        if self._closed or not data:
            return
        ev = _k32.CreateEventW(None, True, False, None)
        if not ev:
            raise OSError("CreateEventW failed")
        try:
            view = memoryview(data)
            offset = 0
            total = len(data)
            while offset < total:
                chunk = bytes(view[offset:])
                written = wintypes.DWORD(0)
                ov = _OverlappedWin()
                ov.hEvent = ev
                ok = _k32.WriteFile(self._handle, chunk, len(chunk), ctypes.byref(written), ctypes.byref(ov))
                if not ok:
                    err = ctypes.get_last_error()
                    if err != 997:
                        raise OSError(err, f"NamedPipe WriteFile error {err}")
                    if _k32.WaitForSingleObject(ev, 10_000) == 0x00000102:
                        _k32.CancelIoEx(self._handle, ctypes.byref(ov))
                        raise socket.timeout("Named pipe write timed out")
                    if not _k32.GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(written), False):
                        raise OSError(ctypes.get_last_error(), "NamedPipe write failed")
                offset += int(written.value)
        finally:
            _k32.CloseHandle(ev)

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            if not self._peer_eof:
                time.sleep(0.02)
            _k32.CancelIoEx(self._handle, None)
            _k32.DisconnectNamedPipe(self._handle)
            _k32.CloseHandle(self._handle)


class Win32NamedPipeListener:
    """Accepts local-only current-user-DACL Named Pipe clients on Windows."""

    def __init__(self, pipe_name: str, max_instances: int = 16) -> None:
        self._pipe_name = pipe_name
        self._max_instances = max_instances
        self._closed = False
        self._sd_ptr = ctypes.c_void_p(0)
        sid = get_current_sid()
        if sid:
            sd_size = wintypes.ULONG(0)
            _adv32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                f"D:P(A;;GA;;;{sid})",
                1,
                ctypes.byref(self._sd_ptr),
                ctypes.byref(sd_size),
            )
        self._pending_pipe: Any = self._create_pipe_instance()

    def _create_pipe_instance(self) -> Any:
        sec = _SecurityAttributesWin()
        sec.nLength = ctypes.sizeof(sec)
        sec.lpSecurityDescriptor = self._sd_ptr.value
        sec.bInheritHandle = False
        sec_arg = ctypes.byref(sec) if self._sd_ptr.value else None

        h_pipe = _k32.CreateNamedPipeW(
            self._pipe_name,
            0x00000003 | 0x40000000,
            0x00000000 | 0x00000008,
            self._max_instances,
            65536,
            65536,
            0,
            sec_arg,
        )
        if not h_pipe or h_pipe == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_last_error(), f"CreateNamedPipeW failed for {self._pipe_name}")
        return h_pipe

    def accept(self) -> tuple[Win32PipeConnection, str]:
        if self._closed:
            raise OSError("Listener closed")
        h_pipe = self._pending_pipe
        self._pending_pipe = None
        if not h_pipe:
            h_pipe = self._create_pipe_instance()

        ev = _k32.CreateEventW(None, True, False, None)
        if not ev:
            _k32.CloseHandle(h_pipe)
            raise OSError("CreateEventW failed")

        try:
            ov = _OverlappedWin()
            ov.hEvent = ev
            if not _k32.ConnectNamedPipe(h_pipe, ctypes.byref(ov)):
                err = ctypes.get_last_error()
                if err == 535:
                    pass
                elif err == 997:
                    while not self._closed:
                        rc = _k32.WaitForSingleObject(ev, 250)
                        if rc == 0:
                            break
                        if rc != 0x00000102:
                            raise OSError(ctypes.get_last_error(), "ConnectNamedPipe wait failed")
                    if self._closed:
                        _k32.CancelIoEx(h_pipe, ctypes.byref(ov))
                        _k32.CloseHandle(h_pipe)
                        raise OSError("Listener closed")
                else:
                    _k32.CloseHandle(h_pipe)
                    raise OSError(err, f"ConnectNamedPipe failed ({err})")

            if not self._closed:
                try:
                    self._pending_pipe = self._create_pipe_instance()
                except OSError:
                    pass

            client_pid = wintypes.ULONG(0)
            if not _k32.GetNamedPipeClientProcessId(h_pipe, ctypes.byref(client_pid)):
                _k32.DisconnectNamedPipe(h_pipe)
                _k32.CloseHandle(h_pipe)
                raise OSError("GetNamedPipeClientProcessId failed")

            return (Win32PipeConnection(h_pipe, int(client_pid.value)), "")
        finally:
            _k32.CloseHandle(ev)

    def close(self) -> None:
        self._closed = True
        if self._pending_pipe:
            _k32.CloseHandle(self._pending_pipe)
            self._pending_pipe = None
        if self._sd_ptr.value:
            _k32.LocalFree(self._sd_ptr)
            self._sd_ptr = ctypes.c_void_p(0)
