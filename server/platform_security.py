#!/usr/bin/env python3
"""
Cross-Platform OS Kernel Process Inspection, Binary Authenticity Verification,
File Locking, and Zero-TCP Local IPC Helpers (macOS, Linux, Windows).

License: Apache-2.0
"""
from __future__ import annotations

import ctypes
import ctypes.util
from dataclasses import dataclass
import hashlib
import ntpath
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any

IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import msvcrt
    import win32_ipc
else:
    import fcntl

SOL_LOCAL = 0
LOCAL_PEERCRED = 1
LOCAL_PEERPID = 2
CTL_KERN = 1
KERN_PROCARGS2 = 49
PROC_PIDTBSDINFO = 3
PROC_PIDPATHINFO_MAXSIZE = 4096


@dataclass(frozen=True)
class ProcessSnapshot:
    pid: int
    ppid: int
    uid: int | str
    birth_sec: int
    birth_usec: int
    executable: str


def normalize_exec_path(raw_path: str) -> str:
    if not raw_path:
        return ""
    try:
        resolved = os.path.realpath(raw_path)
    except OSError:
        resolved = os.path.abspath(raw_path)
    return os.path.normcase(resolved) if IS_WINDOWS else resolved


def resolve_default_ipc_endpoint(home_dir: str, platform_name: str | None = None) -> str:
    plat = platform_name or sys.platform
    if plat == "win32":
        norm_home = ntpath.abspath(home_dir).rstrip("\\").lower()
        digest = hashlib.sha256(norm_home.encode("utf-8")).hexdigest()[:20]
        return rf"\\.\pipe\ag-chrome-bridge-{digest}"
    return os.path.join(home_dir, ".gemini", "chrome-bridge", "bridge.sock")


def current_process_uid() -> int | str:
    return win32_ipc.get_current_sid() if IS_WINDOWS else os.getuid()


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


class DarwinKernelInspector:
    """Queries macOS XNU kernel process tables directly via libSystem.B.dylib."""

    def __init__(self) -> None:
        lib_name = ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib"
        self._libc = ctypes.CDLL(lib_name)
        self._libc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        self._libc.proc_pidpath.restype = ctypes.c_int
        self._libc.proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        self._libc.proc_pidinfo.restype = ctypes.c_int
        self._libc.sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self._libc.sysctl.restype = ctypes.c_int

    def pid_path(self, pid: int) -> str:
        buf = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
        rc = self._libc.proc_pidpath(int(pid), buf, PROC_PIDPATHINFO_MAXSIZE)
        if rc <= 0:
            return ""
        return os.path.realpath(buf.value.decode("utf-8", errors="replace"))

    def inspect_process(self, pid: int) -> ProcessSnapshot | None:
        info = _ProcBsdInfo()
        expected_size = ctypes.sizeof(info)
        rc = self._libc.proc_pidinfo(int(pid), PROC_PIDTBSDINFO, 0, ctypes.byref(info), expected_size)
        if rc != expected_size:
            return None
        exe = self.pid_path(pid)
        if not exe:
            return None
        return ProcessSnapshot(
            pid=int(info.pbi_pid),
            ppid=int(info.pbi_ppid),
            uid=int(info.pbi_uid),
            birth_sec=int(info.pbi_start_tvsec),
            birth_usec=int(info.pbi_start_tvusec),
            executable=exe,
        )

    def read_procargs(self, pid: int) -> tuple[list[str], list[str]]:
        mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, int(pid))
        size = ctypes.c_size_t(0)
        if self._libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 4:
            return ([], [])
        buf = ctypes.create_string_buffer(size.value)
        if self._libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return ([], [])
        raw = buf.raw[: size.value]
        (argc,) = struct.unpack_from("<i", raw, 0)
        cursor = raw.find(b"\x00", 4)
        if cursor == -1:
            return ([], [])
        while cursor < len(raw) and raw[cursor] == 0:
            cursor += 1
        argv: list[str] = []
        for _ in range(max(0, min(argc, 128))):
            nul = raw.find(b"\x00", cursor)
            if nul == -1:
                break
            argv.append(raw[cursor:nul].decode("utf-8", errors="replace"))
            cursor = nul + 1
        envp: list[str] = []
        for _ in range(512):
            if cursor >= len(raw) or raw[cursor] == 0:
                break
            nul = raw.find(b"\x00", cursor)
            if nul == -1:
                break
            entry = raw[cursor:nul].decode("utf-8", errors="replace")
            if not entry:
                break
            envp.append(entry)
            cursor = nul + 1
        return (argv, envp)

    def read_argv(self, pid: int) -> list[str]:
        return self.read_procargs(pid)[0]


class LinuxProcInspector:
    """Queries Linux /proc/<pid> pseudo-filesystem with comm-spoofing protection."""

    def __init__(self, proc_root: str = "/proc") -> None:
        self._proc_root = proc_root

    def pid_path(self, pid: int) -> str:
        exe_link = os.path.join(self._proc_root, str(int(pid)), "exe")
        try:
            target = os.readlink(exe_link)
        except OSError:
            return ""
        if target.endswith(" (deleted)"):
            return ""
        return os.path.realpath(target)

    def inspect_process(self, pid: int) -> ProcessSnapshot | None:
        pid_int = int(pid)
        if pid_int <= 0:
            return None
        proc_dir = os.path.join(self._proc_root, str(pid_int))
        try:
            st = os.stat(proc_dir)
            with open(os.path.join(proc_dir, "stat"), "rb") as fh:
                stat_raw = fh.read(4096).decode("utf-8", errors="replace")
        except OSError:
            return None

        _head, sep, after_comm = stat_raw.rpartition(")")
        if not sep:
            return None
        fields = after_comm.strip().split()
        if len(fields) < 20:
            return None
        try:
            ppid = int(fields[1])
            start_ticks = int(fields[19])
        except ValueError:
            return None

        exe = self.pid_path(pid_int)
        if not exe:
            return None
        return ProcessSnapshot(
            pid=pid_int,
            ppid=ppid,
            uid=int(st.st_uid),
            birth_sec=start_ticks // 1_000_000,
            birth_usec=start_ticks % 1_000_000,
            executable=exe,
        )

    def read_procargs(self, pid: int) -> tuple[list[str], list[str]]:
        proc_dir = os.path.join(self._proc_root, str(int(pid)))
        argv = self._read_nul_list(os.path.join(proc_dir, "cmdline"), 128)
        envp = self._read_nul_list(os.path.join(proc_dir, "environ"), 512)
        return (argv, envp)

    def read_argv(self, pid: int) -> list[str]:
        return self.read_procargs(pid)[0]

    @staticmethod
    def _read_nul_list(path: str, max_items: int) -> list[str]:
        try:
            with open(path, "rb") as fh:
                raw = fh.read(262144)
        except OSError:
            return []
        if not raw:
            return []
        parts = raw.rstrip(b"\x00").split(b"\x00")
        return [p.decode("utf-8", errors="replace") for p in parts[:max_items] if p]


def create_kernel_inspector() -> Any:
    if IS_MACOS:
        return DarwinKernelInspector()
    if IS_LINUX:
        return LinuxProcInspector()
    if IS_WINDOWS:
        return win32_ipc.WindowsKernelInspector(ProcessSnapshot)
    raise RuntimeError(f"Unsupported platform: {sys.platform}")


class CodeSignatureVerifier:
    """Verifies platform binary authenticity with (dev, ino, mtime_ns) caching."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[tuple[Any, ...], tuple[bool, str]] = {}

    def verify(
        self,
        target_path: str,
        required_team_id: str = "",
        required_identifier: str | None = None,
        allowed_sha256: list[str] | None = None,
    ) -> tuple[bool, str]:
        try:
            st = os.stat(target_path)
        except OSError as exc:
            return (False, f"stat failed for {target_path}: {exc}")

        sha_tuple = tuple(sorted(s.lower() for s in (allowed_sha256 or []) if s))
        key = (
            target_path,
            st.st_dev,
            st.st_ino,
            st.st_mtime_ns,
            required_team_id,
            required_identifier,
            sha_tuple,
        )
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                return cached

        if IS_MACOS:
            result = self._run_codesign(target_path, required_team_id, required_identifier)
        elif IS_WINDOWS:
            result = self._verify_windows_binary(target_path, sha_tuple)
        elif IS_LINUX:
            result = self._verify_linux_binary(target_path, st, sha_tuple)
        else:
            result = (False, f"Unsupported OS: {sys.platform}")

        with self._lock:
            if len(self._cache) > 64:
                self._cache.clear()
            self._cache[key] = result
        return result

    @staticmethod
    def compute_sha256(target_path: str) -> str:
        digest = hashlib.sha256()
        with open(target_path, "rb") as fh:
            while True:
                chunk = fh.read(131072)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest().lower()

    @staticmethod
    def _run_codesign(
        target_path: str,
        required_team_id: str,
        required_identifier: str | None,
    ) -> tuple[bool, str]:
        try:
            verify_proc = subprocess.run(
                ["/usr/bin/codesign", "--verify", "--strict", target_path],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if verify_proc.returncode != 0:
                return (False, f"codesign verify failed: {verify_proc.stderr.strip()}")

            meta_proc = subprocess.run(
                ["/usr/bin/codesign", "-dv", "--verbose=2", target_path],
                capture_output=True,
                text=True,
                timeout=8,
            )
            combined = f"{meta_proc.stderr or ''}\n{meta_proc.stdout or ''}"
            if not required_team_id or not re.search(
                rf"^TeamIdentifier={re.escape(required_team_id)}$",
                combined,
                re.MULTILINE,
            ):
                return (False, f"TeamIdentifier mismatch on {target_path}")
            if required_identifier and not re.search(
                rf"^Identifier={re.escape(required_identifier)}$",
                combined,
                re.MULTILINE,
            ):
                return (False, f"Bundle Identifier mismatch on {target_path}")
            return (True, "ok")
        except Exception as exc:
            return (False, f"codesign execution error: {exc}")

    @classmethod
    def _verify_linux_binary(
        cls,
        target_path: str,
        st: os.stat_result,
        allowed_sha256: tuple[str, ...],
    ) -> tuple[bool, str]:
        if not stat.S_ISREG(st.st_mode):
            return (False, f"Not a regular file: {target_path}")
        if (st.st_mode & 0o002) != 0:
            return (False, f"Refusing world-writable binary: {target_path}")
        if st.st_uid == 0 and (st.st_mode & 0o022) == 0:
            return (True, "ok")
        if allowed_sha256:
            try:
                actual = cls.compute_sha256(target_path)
            except OSError as exc:
                return (False, f"SHA-256 read error: {exc}")
            if actual in allowed_sha256:
                return (True, "ok")
            return (False, f"SHA-256 mismatch for {target_path}")
        return (False, f"Unverified user-writable binary without SHA-256 pin: {target_path}")

    @classmethod
    def _verify_windows_binary(
        cls,
        target_path: str,
        allowed_sha256: tuple[str, ...],
    ) -> tuple[bool, str]:
        if not os.path.isfile(target_path):
            return (False, f"Missing executable: {target_path}")
        ok_sig, rc = win32_ipc.verify_authenticode(target_path)
        if ok_sig:
            return (True, "ok")
        if allowed_sha256:
            try:
                if cls.compute_sha256(target_path) in allowed_sha256:
                    return (True, "ok")
            except OSError:
                pass
        return (False, f"Authenticode WinVerifyTrust failed (0x{rc & 0xFFFFFFFF:08x})")


class CrossPlatformFileLock:
    """Exclusive non-blocking single-instance broker file lock (POSIX flock / Windows msvcrt)."""

    def __init__(self, lock_path: str) -> None:
        self._path = lock_path
        self._fd: int | None = None

    def acquire(self, retries: int = 15, delay_sec: float = 0.1) -> bool:
        fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                os.chmod(self._path, 0o600)
            except OSError:
                pass

            for _ in range(retries):
                try:
                    if IS_WINDOWS:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._fd = fd
                    return True
                except OSError:
                    time.sleep(delay_sec)
        except Exception:
            os.close(fd)
            raise

        os.close(fd)
        return False

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is None:
            return
        try:
            if IS_WINDOWS:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def create_ipc_listener(endpoint: str) -> tuple[Any, int | None]:
    if IS_WINDOWS:
        return (win32_ipc.Win32NamedPipeListener(endpoint), None)
    try:
        os.unlink(endpoint)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    prev_umask = os.umask(0o177)
    try:
        srv.bind(endpoint)
    finally:
        os.umask(prev_umask)
    os.chmod(endpoint, 0o600)
    sock_inode = os.stat(endpoint).st_ino
    srv.listen(16)
    return (srv, sock_inode)


def extract_socket_peer_credentials(
    conn: Any,
    kernel: Any,
) -> tuple[bool, str, int, int | str]:
    if IS_MACOS:
        try:
            cred_raw = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76)
            _version, peer_uid = struct.unpack_from("<II", cred_raw, 0)
            pid_raw = conn.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4)
            (peer_pid,) = struct.unpack("<i", pid_raw)
            return (True, "ok", int(peer_pid), int(peer_uid))
        except OSError as exc:
            return (False, f"getsockopt LOCAL_PEERCRED/PID failed: {exc}", -1, -1)

    if IS_LINUX:
        so_peercred = getattr(socket, "SO_PEERCRED", 17)
        try:
            raw = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
            peer_pid, peer_uid, _peer_gid = struct.unpack("3i", raw)
            return (True, "ok", int(peer_pid), int(peer_uid))
        except OSError as exc:
            return (False, f"getsockopt SO_PEERCRED failed: {exc}", -1, -1)

    if IS_WINDOWS:
        peer_pid = int(getattr(conn, "peer_pid", -1))
        if peer_pid <= 0:
            return (False, "GetNamedPipeClientProcessId returned invalid PID", -1, "")
        snap = kernel.inspect_process(peer_pid)
        if snap is None:
            return (False, f"Unable to inspect pipe client pid={peer_pid}", peer_pid, "")
        return (True, "ok", peer_pid, snap.uid)

    return (False, f"Unsupported platform: {sys.platform}", -1, -1)
