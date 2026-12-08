#!/usr/bin/env python3
"""
Antigravity Chrome Native Messaging Host, Kernel-Verified Local IPC Broker,
and Local Antigravity Conversation Bridge (v3.7.4).

Security Architecture (OWASP Top 10 Hardened, macOS + Linux + Windows):
- Zero TCP listeners: Binds an atomic 0600 AF_UNIX socket (macOS/Linux) or current-user-DACL Named Pipe (Windows).
- Origin-locked Chrome pipe: Native Messaging manifest restricts allowed_origins to one extension ID.
- OS Kernel Peer Verification (zero /bin/ps subprocesses, PID-reuse TOCTOU-immune):
  1. macOS LOCAL_PEERCRED/LOCAL_PEERPID, Linux SO_PEERCRED, or Windows GetNamedPipeClientProcessId + TokenUser SID.
  2. Kernel birth timestamp + UID/SID + executable path + exact argv/env inspection (XNU / /proc / Win32 PEB).
  3. Parent binary verified inside signed/pinned Google Antigravity installation (codesign / WinVerifyTrust / SHA-256).
  4. Constant-time 256-bit token auth (hmac.compare_digest) + post-auth birth-timestamp re-check.
- Verified Antigravity Hub Client:
  - Connects to local ConversationService / LanguageServerService / agentapi ONLY after verifying
    the daemon PID in ~/.gemini/antigravity/daemon/hub_*.json belongs to the signed Antigravity language_server.
  - Dynamically discovers real Antigravity models, effort tiers, and quota buckets directly via local
    LanguageServerService HTTP RPCs (never spawning standalone `agy` CLI subprocesses that touch macOS Keychain).
  - Queues follow-up Side Panel prompts atomically (0700/0600) for the PreInvocation hook so
    Antigravity Desktop renders genuine USER_INPUT turns.

License: Apache-2.0
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import glob
import hmac
import io
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

from platform_security import (  # noqa: E402
    CTL_KERN,
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    KERN_PROCARGS2,
    LOCAL_PEERCRED,
    LOCAL_PEERPID,
    PROC_PIDPATHINFO_MAXSIZE,
    PROC_PIDTBSDINFO,
    SOL_LOCAL,
    CodeSignatureVerifier,
    CrossPlatformFileLock,
    DarwinKernelInspector,
    LinuxProcInspector,
    ProcessSnapshot,
    create_ipc_listener,
    create_kernel_inspector,
    current_process_uid,
    extract_socket_peer_credentials,
    normalize_exec_path,
    resolve_default_ipc_endpoint,
)

if IS_WINDOWS:
    import msvcrt

BROKER_VERSION = "3.7.4"
MAX_SOCKET_LINE_BYTES = 16 * 1024 * 1024
MAX_CHROME_FRAME_BYTES = 64 * 1024 * 1024
MAX_HOST_TO_CHROME_BYTES = 980_000
MAX_TRANSCRIPT_TAIL_BYTES = 550_000
MAX_CONCURRENT_CLIENTS = 16
MAX_INFLIGHT_PER_CLIENT = 32
AUDIT_LOG_MAX_BYTES = 2 * 1024 * 1024
MODELS_CACHE_TTL_SECONDS = 30.0
MODELS_BG_REFRESH_SECONDS = 10.0
HUB_CACHE_TTL_SECONDS = 10.0
CALLER_TICKET_TTL_SECONDS = 30.0
IDENTITY_ARG_KEYS: tuple[str, ...] = (
    "tabId",
    "url",
    "urls",
    "filePath",
    "savePath",
    "ref",
    "selector",
    "query",
    "text",
    "urlIncludes",
    "fromRef",
    "toRef",
    "fromSelector",
    "toSelector",
    "triggerSelector",
    "triggerText",
    "frameUrlIncludes",
    "key",
    "expression",
    "method",
    "mode",
    "urlFilter",
    "windowId",
)

STRING_TOOL_ARG_KEYS: frozenset[str] = frozenset(
    {
        "ServerName",
        "ToolName",
        "button",
        "expression",
        "filePath",
        "filter",
        "format",
        "frameUrlIncludes",
        "fromRef",
        "fromSelector",
        "key",
        "label",
        "level",
        "method",
        "mode",
        "promptText",
        "query",
        "ref",
        "rootRef",
        "savePath",
        "selector",
        "state",
        "text",
        "toRef",
        "toSelector",
        "triggerSelector",
        "triggerText",
        "url",
        "urlFilter",
        "urlIncludes",
        "value",
    }
)

MAX_ATTACHMENTS_PER_PROMPT = 8
MAX_SINGLE_ATTACHMENT_BYTES = 25 * 1024 * 1024
MAX_TOTAL_ATTACHMENTS_BYTES = 35 * 1024 * 1024
MAX_NATIVE_PREVIEW_RAW_BYTES = 550 * 1024

BLOCKED_EXECUTABLE_EXTS: set[str] = {
    ".exe", ".dll", ".msi", ".msp", ".bat", ".cmd", ".com", ".scr", ".vbs", ".ps1",
    ".app", ".dmg", ".pkg", ".mpkg", ".iso", ".dylib", ".so", ".ko", ".sys", ".elf",
    ".deb", ".rpm", ".apk", ".ipa",
}

UNIVERSAL_WEB_IMAGE_EXTS: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".jpe": "image/jpeg",
    ".jfif": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}

SIPS_TRANSCODE_IMAGE_EXTS: set[str] = {
    ".heic", ".heics", ".heif", ".hif", ".avif", ".avci", ".jxl",
    ".tif", ".tiff", ".bmp", ".dib", ".ico", ".cur", ".icns",
    ".jp2", ".j2k", ".psd", ".tga", ".exr", ".pbm", ".dds", ".dcm",
    ".dng", ".cr2", ".cr3", ".crw", ".nef", ".nrw", ".arw", ".srf", ".sr2",
    ".orf", ".rw2", ".raf", ".pef", ".srw", ".raw", ".rwl", ".3fr", ".iiq",
}

PREVIEWABLE_IMAGE_EXTS: set[str] = set(UNIVERSAL_WEB_IMAGE_EXTS.keys()) | SIPS_TRANSCODE_IMAGE_EXTS

KNOWN_MIME_BY_EXT: dict[str, str] = {
    **UNIVERSAL_WEB_IMAGE_EXTS,
    ".svg": "image/svg+xml",
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".avif": "image/avif",
    ".jxl": "image/jxl",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".bmp": "image/bmp",
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".doc": "application/msword",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".xls": "application/vnd.ms-excel",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".rtf": "application/rtf",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".zip": "application/zip",
    ".gz": "application/gzip",
    ".tgz": "application/gzip",
    ".tar": "application/x-tar",
    ".7z": "application/x-7z-compressed",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".ogg": "audio/ogg",
    ".oga": "audio/ogg",
    ".opus": "audio/opus",
    ".flac": "audio/flac",
    ".aiff": "audio/aiff",
    ".aif": "audio/aiff",
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".mkv": "video/x-matroska",
    ".avi": "video/x-msvideo",
    ".3gp": "video/3gpp",
    ".ics": "text/calendar",
    ".vcf": "text/vcard",
    ".eml": "message/rfc822",
    ".har": "application/json",
    ".jsonl": "application/jsonl",
}

MIME_TO_DEFAULT_EXT: dict[str, str] = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "image/heic": ".heic",
    "image/heif": ".heif",
    "image/avif": ".avif",
    "image/jxl": ".jxl",
    "image/tiff": ".tiff",
    "image/bmp": ".bmp",
    "image/svg+xml": ".svg",
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "text/csv": ".csv",
    "application/json": ".json",
    "audio/mpeg": ".mp3",
    "audio/wav": ".wav",
    "audio/mp4": ".m4a",
    "audio/x-m4a": ".m4a",
    "audio/aac": ".aac",
    "audio/ogg": ".ogg",
    "audio/opus": ".opus",
    "audio/flac": ".flac",
    "video/mp4": ".mp4",
    "video/webm": ".webm",
    "video/quicktime": ".mov",
}

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SENDER_UUID_RE = re.compile(
    r"\bsender=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b"
)
MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,80}$")
SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,16}$")
MEDIA_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.[A-Za-z0-9]{1,16}$")
ATTACHED_LINK_RE = re.compile(r"\[Attached:\s*([^\]]+)\]\(file://(/[^)\s]+)\)")
RPC_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.]+$")
LOOPBACK_HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
PANEL_MSG_MARKER = "[CHROME_SIDE_PANEL_USER_MESSAGE]"


class RotatingAuditLogger:
    """Thread-safe 0600 audit logger with size-bounded single-backup rotation."""

    def __init__(self, log_path: str, max_bytes: int = AUDIT_LOG_MAX_BYTES) -> None:
        self._path = log_path
        self._backup_path = f"{log_path}.1"
        self._max_bytes = max_bytes
        self._lock = threading.Lock()

    def write(self, message: str) -> None:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        record = f"{timestamp} [pid:{os.getpid()}] {message}\n"
        with self._lock:
            try:
                self._rotate_if_needed()
                fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as handle:
                    handle.write(record)
            except OSError:
                pass

    def _rotate_if_needed(self) -> None:
        try:
            st = os.stat(self._path)
            if st.st_size >= self._max_bytes:
                os.replace(self._path, self._backup_path)
                os.chmod(self._backup_path, 0o600)
        except OSError:
            pass


class PeerSecurityGuard:
    """Enforces kernel peer credentials, ancestry, code signatures, and secret token auth."""

    def __init__(
        self,
        policy_path: str,
        token_path: str,
        kernel: Any,
        codesign: CodeSignatureVerifier,
    ) -> None:
        self._policy_path = policy_path
        self._token_path = token_path
        self._kernel = kernel
        self._codesign = codesign

    def load_policy(self) -> dict[str, Any]:
        with open(self._policy_path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    def verify_socket_peer(self, conn: Any) -> tuple[bool, str, ProcessSnapshot | None]:
        cred_ok, cred_reason, peer_pid, peer_uid = extract_socket_peer_credentials(conn, self._kernel)
        if not cred_ok:
            return (False, cred_reason, None)

        expected_uid = current_process_uid()
        if peer_uid != expected_uid:
            return (False, f"UID mismatch: peer={peer_uid} expected={expected_uid}", None)
        if peer_pid <= 1:
            return (False, f"Invalid peer PID: {peer_pid}", None)

        snap = self._kernel.inspect_process(peer_pid)
        if snap is None or snap.uid != expected_uid:
            return (False, f"Unable to inspect kernel process state for pid={peer_pid}", None)

        try:
            policy = self.load_policy()
        except Exception as exc:
            return (False, f"Policy load failure: {exc}", snap)

        allowed_exes = {
            normalize_exec_path(p) for p in policy.get("allowed_client_executables", []) if p
        }
        if not allowed_exes or normalize_exec_path(snap.executable) not in allowed_exes:
            return (False, f"Disallowed peer executable: {snap.executable}", snap)

        raw_script = str(policy.get("allowed_client_script") or "").strip()
        if not raw_script:
            return (False, "Policy missing allowed_client_script", snap)
        allowed_script = normalize_exec_path(raw_script)

        argv, envp = self._kernel.read_procargs(peer_pid)
        if len(argv) != 2:
            return (False, f"Client argc={len(argv)} rejected (expected exact [node, script])", snap)
        if normalize_exec_path(argv[1]) != allowed_script:
            return (False, "Client argv[1] does not match registered MCP server script", snap)

        blocked_env_prefixes = (
            "NODE_OPTIONS=",
            "DYLD_INSERT_LIBRARIES=",
            "DYLD_LIBRARY_PATH=",
            "DYLD_FRAMEWORK_PATH=",
            "DYLD_FALLBACK_LIBRARY_PATH=",
            "DYLD_FORCE_FLAT_NAMESPACE=",
            "LD_PRELOAD=",
            "LD_LIBRARY_PATH=",
            "LD_AUDIT=",
        )
        for entry in envp:
            upper_entry = entry.upper() if IS_WINDOWS else entry
            for prefix in blocked_env_prefixes:
                if upper_entry.startswith(prefix) and entry[len(prefix) :].strip():
                    return (False, f"Rejected dangerous client env variable: {prefix[:-1]}", snap)

        parent_snap = self._kernel.inspect_process(snap.ppid)
        if parent_snap is None or parent_snap.uid != expected_uid:
            return (False, f"Parent process pid={snap.ppid} missing or UID mismatch", snap)

        allowed_parents = {
            normalize_exec_path(p) for p in policy.get("allowed_parent_paths", []) if p
        }
        if not allowed_parents or normalize_exec_path(parent_snap.executable) not in allowed_parents:
            return (False, f"Disallowed parent binary: {parent_snap.executable}", snap)

        team_id = str(policy.get("required_team_id") or "").strip()
        if IS_MACOS and not team_id:
            return (False, "Policy missing required_team_id", snap)
        allowed_hashes = policy.get("allowed_parent_sha256")
        ok_parent, msg_parent = self._codesign.verify(
            parent_snap.executable,
            team_id,
            allowed_sha256=allowed_hashes if isinstance(allowed_hashes, list) else None,
        )
        if not ok_parent:
            return (False, f"Parent signature rejected: {msg_parent}", snap)

        if IS_MACOS or policy.get("allowed_app_bundles"):
            return self._verify_macos_bundle_ancestry(policy, team_id, snap, parent_snap)

        return (True, "verified", snap)

    def _verify_macos_bundle_ancestry(
        self,
        policy: dict[str, Any],
        team_id: str,
        snap: ProcessSnapshot,
        parent_snap: ProcessSnapshot,
    ) -> tuple[bool, str, ProcessSnapshot | None]:
        raw_bundles = [b for b in policy.get("allowed_app_bundles", []) if b]
        if not raw_bundles:
            return (False, "Policy missing allowed_app_bundles", snap)
        matched_bundle = None
        for bundle in raw_bundles:
            real_bundle = os.path.realpath(bundle)
            if parent_snap.executable.startswith(real_bundle + os.sep):
                matched_bundle = real_bundle
                break
        if not matched_bundle:
            return (False, "Parent binary resides outside allowed .app bundle", snap)

        ok_bundle, msg_bundle = self._codesign.verify(
            matched_bundle,
            team_id,
            policy.get("required_bundle_id"),
        )
        if not ok_bundle:
            return (False, f"App bundle signature rejected: {msg_bundle}", snap)

        if parent_snap.ppid > 1:
            grand_snap = self._kernel.inspect_process(parent_snap.ppid)
            if grand_snap and not grand_snap.executable.startswith(matched_bundle + os.sep):
                return (
                    False,
                    f"Grandparent outside allowed .app bundle: {grand_snap.executable}",
                    snap,
                )
        return (True, "verified", snap)

    def verify_token_and_recheck_birth(self, provided_token: str, initial_snap: ProcessSnapshot) -> tuple[bool, str]:
        try:
            with open(self._token_path, "r", encoding="utf-8") as handle:
                expected_token = handle.read().strip()
        except OSError as exc:
            return (False, f"Token file unreadable: {exc}")

        if not expected_token or not hmac.compare_digest(provided_token, expected_token):
            return (False, "Invalid secret token")

        current_snap = self._kernel.inspect_process(initial_snap.pid)
        if (
            current_snap is None
            or current_snap.birth_sec != initial_snap.birth_sec
            or current_snap.birth_usec != initial_snap.birth_usec
            or normalize_exec_path(current_snap.executable) != normalize_exec_path(initial_snap.executable)
        ):
            return (False, "Peer process identity changed during handshake (TOCTOU blocked)")

        return (True, "authenticated")


class AntigravityHubClient:
    """
    Securely bridges the Chrome Side Panel & Extension to the local Antigravity
    ConversationService, official `agy models` CLI, `agentapi`, and transcripts
    after verifying the daemon's Apple signature.
    """

    def __init__(
        self,
        kernel: DarwinKernelInspector,
        codesign: CodeSignatureVerifier,
        guard: PeerSecurityGuard,
    ) -> None:
        self._home = os.path.expanduser("~")
        self._ag_dir = os.path.join(self._home, ".gemini", "antigravity")
        self._projects_dir = os.path.join(self._home, ".gemini", "config", "projects")
        self._pending_msg_root = os.path.join(self._home, ".gemini", "chrome-bridge", "pending-messages")
        agentapi_name = "agentapi.exe" if IS_WINDOWS else "agentapi"
        self._agentapi_bin = os.path.join(self._ag_dir, "bin", agentapi_name)
        if IS_WINDOWS and not os.path.isfile(self._agentapi_bin):
            alt_bin = os.path.join(self._ag_dir, "bin", "agentapi")
            if os.path.isfile(alt_bin):
                self._agentapi_bin = alt_bin
        self._kernel = kernel
        self._codesign = codesign
        self._guard = guard

        self._models_lock = threading.Lock()
        self._models_cache: tuple[float, list[dict[str, str]]] = (0.0, [])
        self._effort_order_cache: tuple[float, list[str]] = (0.0, [])
        self._quota_cache: tuple[float, list[dict[str, Any]]] = (0.0, [])
        self._catalog_refreshing = False
        self._title_cache_lock = threading.Lock()
        self._title_cache: dict[str, tuple[float, str, bool]] = {}
        self._parent_conv_lock = threading.Lock()
        self._parent_conv_cache: dict[str, tuple[float, str]] = {}
        self._default_ag_dir = os.path.abspath(self._ag_dir)
        self._default_tickets_dir = os.path.join(self._home, ".gemini", "chrome-bridge", "caller-tickets")
        self._caller_tickets_dir: str | None = None
        self._caller_lock = threading.Lock()
        self._mcp_call_bindings: dict[str, tuple[float, str, str]] = {}
        self._claimed_step_slots: dict[tuple[str, str], tuple[float, set[int]]] = {}
        self._hub_cache_lock = threading.Lock()
        self._hub_cache: tuple[float, int, int, int, dict[str, Any]] | None = None

    def warm_caches_async(self) -> None:
        """Pre-warms live LanguageServerService model, effort, and quota caches in background."""
        with self._models_lock:
            if self._catalog_refreshing:
                return
            self._catalog_refreshing = True
        threading.Thread(target=self._safe_warm_models, daemon=True).start()

    def _safe_warm_models(self) -> None:
        try:
            threads = [
                threading.Thread(target=self._refresh_ls_models_and_effort, daemon=True),
                threading.Thread(target=self.get_quota_groups, kwargs={"force_refresh": True}, daemon=True),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=8.0)
        except Exception:
            pass
        finally:
            with self._models_lock:
                self._catalog_refreshing = False

    @staticmethod
    def _decode_transcript_args(raw_args: Any, *, nested_parsed: bool = False) -> dict[str, Any]:
        if isinstance(raw_args, str):
            try:
                parsed = json.loads(raw_args)
                if isinstance(parsed, dict):
                    return AntigravityHubClient._decode_transcript_args(parsed, nested_parsed=True)
                return {}
            except Exception:
                return {}
        if not isinstance(raw_args, dict):
            return {}
        if nested_parsed:
            return dict(raw_args)
        out: dict[str, Any] = {}
        for k, v in raw_args.items():
            if isinstance(v, str):
                stripped = v.strip()
                is_quoted_str = len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"'
                can_parse = is_quoted_str or (
                    k not in STRING_TOOL_ARG_KEYS
                    and bool(stripped)
                    and (
                        stripped[0] in ("{", "[")
                        or stripped in ("true", "false", "null")
                        or stripped.lstrip("-").isdigit()
                    )
                )
                if can_parse:
                    try:
                        out[k] = json.loads(stripped)
                        continue
                    except Exception:
                        pass
            out[k] = v
        return out

    @classmethod
    def _extract_chrome_tool_calls(cls, step: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        raw_calls = step.get("tool_calls")
        if not isinstance(raw_calls, list) or not raw_calls:
            return []
        extracted: list[tuple[str, dict[str, Any]]] = []
        for call in raw_calls:
            if not isinstance(call, dict):
                continue
            raw_name = str(call.get("name") or "")
            c_args = cls._decode_transcript_args(call.get("args") or call.get("arguments"))
            if raw_name == "call_mcp_tool":
                if c_args.get("ServerName") != "chrome-bridge_local_chrome":
                    continue
                tname = str(c_args.get("ToolName") or "")
                raw_inner = c_args.get("Arguments")
                targs = cls._decode_transcript_args(raw_inner, nested_parsed=isinstance(raw_inner, dict))
                if tname.startswith("chrome_"):
                    extracted.append((tname, targs))
            elif "chrome_" in raw_name:
                idx = raw_name.find("chrome_")
                extracted.append((raw_name[idx:], c_args))
        return extracted

    def _get_active_tickets_dir(self) -> str:
        if self._caller_tickets_dir:
            return self._caller_tickets_dir
        if os.path.abspath(self._ag_dir) == self._default_ag_dir:
            return self._default_tickets_dir
        return os.path.join(self._ag_dir, "caller-tickets")

    def _prune_caller_ledgers(self, now: float) -> None:
        stale_calls = [k for k, (ts, _, _) in self._mcp_call_bindings.items() if (now - ts) > 120.0]
        for k in stale_calls:
            self._mcp_call_bindings.pop(k, None)
        stale_steps = [k for k, (ts, _) in self._claimed_step_slots.items() if (now - ts) > 180.0]
        for k in stale_steps:
            self._claimed_step_slots.pop(k, None)

    @staticmethod
    def _arg_values_equal(req_val: Any, cand_val: Any) -> bool:
        if req_val == cand_val and type(req_val) is type(cand_val):
            return True
        if isinstance(req_val, bool) or isinstance(cand_val, bool):
            return type(req_val) is type(cand_val) and req_val == cand_val
        if isinstance(req_val, (int, float, str)) and isinstance(cand_val, (int, float, str)):
            return str(req_val) == str(cand_val)
        return req_val == cand_val

    @classmethod
    def _tool_args_match(
        cls,
        expected_args: dict[str, Any],
        candidate_args: dict[str, Any],
        *,
        exact_keys: bool = False,
        legacy_upload_eval: bool = False,
    ) -> tuple[bool, int]:
        keys = ("tabId", "frameUrlIncludes") if legacy_upload_eval else IDENTITY_ARG_KEYS
        bonus = 0
        for key in keys:
            req_val = expected_args.get(key)
            cand_val = candidate_args.get(key)
            req_present = req_val is not None and req_val != ""
            cand_present = cand_val is not None and cand_val != ""
            if req_present:
                if not cand_present or not cls._arg_values_equal(req_val, cand_val):
                    return (False, 0)
                bonus += 500
            elif exact_keys and cand_present:
                return (False, 0)
        return (True, bonus)

    def _consume_caller_ticket(
        self,
        effective_tool: str,
        effective_args: dict[str, Any],
        exact_keys: bool,
        now: float,
    ) -> str:
        tickets_dir = self._get_active_tickets_dir()
        try:
            if os.path.islink(tickets_dir) or not os.path.isdir(tickets_dir):
                return ""
            st_dir = os.lstat(tickets_dir)
            if getattr(os, "getuid", None) is not None and st_dir.st_uid != os.getuid():
                return ""
            names = sorted(
                n for n in os.listdir(tickets_dir) if n.endswith(".json") and not n.startswith(".")
            )
        except OSError:
            return ""

        for name in names:
            tpath = os.path.join(tickets_dir, name)
            try:
                if os.path.islink(tpath):
                    os.unlink(tpath)
                    continue
                with open(tpath, "r", encoding="utf-8") as fh:
                    item = json.load(fh)
            except Exception:
                self._unlink_quiet(tpath)
                continue

            ts = float(item.get("ts") or 0.0) if isinstance(item, dict) else 0.0
            if not isinstance(item, dict) or (ts > 0.0 and (now - ts) > CALLER_TICKET_TTL_SECONDS):
                self._unlink_quiet(tpath)
                continue

            t_cid = str(item.get("conversationId") or "").strip()
            t_tool = str(item.get("toolName") or "").strip()
            raw_ticket_args = item.get("args")
            t_args = self._decode_transcript_args(
                raw_ticket_args,
                nested_parsed=isinstance(raw_ticket_args, dict),
            )
            if not UUID_RE.match(t_cid):
                self._unlink_quiet(tpath)
                continue
            if effective_tool and t_tool != effective_tool:
                continue
            matched, _ = self._tool_args_match(effective_args, t_args, exact_keys=exact_keys)
            if not matched:
                continue

            self._unlink_quiet(tpath)
            return t_cid
        return ""

    @staticmethod
    def _read_transcript_steps_tail(tr_path: str, max_bytes: int = 131072) -> list[dict[str, Any]]:
        try:
            size = os.path.getsize(tr_path)
            with open(tr_path, "rb") as fh:
                if size > max_bytes:
                    fh.seek(size - max_bytes)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []

        steps: list[dict[str, Any]] = []
        for line in raw_lines:
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    steps.append(parsed)
            except json.JSONDecodeError:
                continue
        return steps

    def _find_unclaimed_step_match(
        self,
        cid: str,
        tr_path: str,
        effective_tool: str,
        effective_args: dict[str, Any],
        *,
        exact_keys: bool = False,
        allow_legacy_upload: bool = True,
    ) -> tuple[int, tuple[str, str], int] | None:
        steps = self._read_transcript_steps_tail(tr_path)
        if not steps:
            return None

        last_planner_idx = -1
        for idx in range(len(steps) - 1, -1, -1):
            if steps[idx].get("type") == "PLANNER_RESPONSE":
                last_planner_idx = idx
                break
        if last_planner_idx < 0:
            return None

        trailing = steps[last_planner_idx + 1 :]
        if any(s.get("type") == "USER_INPUT" for s in trailing):
            return None

        planner = steps[last_planner_idx]
        raw_calls = planner.get("tool_calls")
        if not isinstance(raw_calls, list) or not raw_calls:
            return None

        completed_generics = sum(1 for s in trailing if s.get("type") == "GENERIC")
        if completed_generics >= len(raw_calls):
            return None

        step_uid = f"{planner.get('step_index', last_planner_idx)}:{planner.get('created_at', '')}:{len(raw_calls)}"
        step_key = (cid, step_uid)
        claimed_entry = self._claimed_step_slots.get(step_key)
        claimed_indices = claimed_entry[1] if claimed_entry is not None else set()

        best: tuple[int, tuple[str, str], int] | None = None
        for slot_idx, (tool_name, tool_args) in enumerate(self._extract_chrome_tool_calls(planner)):
            if slot_idx in claimed_indices:
                continue
            is_legacy_up = (
                allow_legacy_upload
                and effective_tool == "chrome_eval"
                and tool_name == "chrome_upload_file"
            )
            if effective_tool and tool_name != effective_tool and not is_legacy_up:
                continue
            ok, arg_bonus = self._tool_args_match(
                effective_args,
                tool_args,
                exact_keys=exact_keys,
                legacy_upload_eval=is_legacy_up,
            )
            if not ok:
                continue
            score = 1600 + arg_bonus
            if best is None or score > best[0]:
                best = (score, step_key, slot_idx)
        return best

    def _claim_step_slot(self, step_key: tuple[str, str], slot_idx: int, now: float) -> None:
        entry = self._claimed_step_slots.get(step_key)
        if entry is None:
            self._claimed_step_slots[step_key] = (now, {slot_idx})
        else:
            entry[1].add(slot_idx)
            self._claimed_step_slots[step_key] = (now, entry[1])

    def _score_transcript_caller(
        self,
        tr_path: str,
        expected_tool: str,
        params: dict[str, Any],
    ) -> int:
        match = self._find_unclaimed_step_match(
            "__probe__",
            tr_path,
            expected_tool,
            params if isinstance(params, dict) else {},
            exact_keys=False,
            allow_legacy_upload=True,
        )
        return match[0] if match is not None else 0

    @staticmethod
    def _extract_spawned_subagent_cid(content: str) -> str:
        if not content or "Command exited with code" in content or "Showing lines " in content:
            return ""
        stripped = content.strip()
        json_slice = ""
        if stripped.startswith("{"):
            json_slice = stripped
        else:
            marker_pos = stripped.find("Created the following subagent:")
            if marker_pos >= 0:
                brace_pos = stripped.find("{", marker_pos)
                if brace_pos >= 0:
                    json_slice = stripped[brace_pos:]
        if not json_slice:
            return ""
        try:
            obj, _ = json.JSONDecoder().raw_decode(json_slice)
        except Exception:
            return ""
        if not isinstance(obj, dict):
            return ""
        nested = obj.get("result") if isinstance(obj.get("result"), dict) else {}
        cand = str(obj.get("conversationId") or nested.get("conversationId") or "").strip()
        return cand if UUID_RE.match(cand) else ""

    @classmethod
    def _transcript_proves_subagent_parent(cls, parent_tr_path: str, child_cid: str) -> bool:
        needle_b = child_cid.encode("ascii")
        try:
            size = os.path.getsize(parent_tr_path)
            with open(parent_tr_path, "rb") as fh:
                if size > 524288:
                    fh.seek(size - 524288)
                    fh.readline()
                blob = fh.read()
        except OSError:
            return False

        if needle_b not in blob:
            return False

        remaining_generics = 0
        for line in blob.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                step = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(step, dict):
                continue
            stype = step.get("type")
            if stype == "PLANNER_RESPONSE":
                raw_calls = step.get("tool_calls") if isinstance(step.get("tool_calls"), list) else []
                has_spawn = any(
                    isinstance(tc, dict) and tc.get("name") in ("invoke_subagent", "run_workflow")
                    for tc in raw_calls
                )
                remaining_generics = len(raw_calls) if has_spawn else 0
            elif stype == "USER_INPUT":
                remaining_generics = 0
            elif stype == "GENERIC" and remaining_generics > 0:
                remaining_generics -= 1
                if cls._extract_spawned_subagent_cid(str(step.get("content") or "")) == child_cid:
                    return True
        return False

    @staticmethod
    def _inspect_child_first_step(child_tr_path: str) -> tuple[bool, str]:
        try:
            with open(child_tr_path, "rb") as fh:
                head = fh.read(8192).decode("utf-8", errors="replace")
        except OSError:
            return (False, "")
        for line in head.splitlines():
            if not line.strip():
                continue
            try:
                first_step = json.loads(line)
            except json.JSONDecodeError:
                return (False, "")
            if not isinstance(first_step, dict):
                return (False, "")
            stype = first_step.get("type")
            if stype == "USER_INPUT":
                return (True, "")
            if stype == "SYSTEM_MESSAGE":
                m = SENDER_UUID_RE.search(str(first_step.get("content") or ""))
                return (False, m.group(1) if m else "")
            return (False, "")
        return (False, "")

    def _find_spawning_parent_cid(self, child_cid: str, brain_dir: str) -> str:
        child_tr = os.path.join(brain_dir, child_cid, ".system_generated", "logs", "transcript.jsonl")
        is_top_level_user, sender_hint = self._inspect_child_first_step(child_tr)
        if is_top_level_user:
            return ""
        if sender_hint and sender_hint != child_cid:
            hint_tr = os.path.join(brain_dir, sender_hint, ".system_generated", "logs", "transcript.jsonl")
            if self._transcript_proves_subagent_parent(hint_tr, child_cid):
                return sender_hint

        now = time.time()
        candidates: list[tuple[float, str, str]] = []
        try:
            for entry in os.scandir(brain_dir):
                if not entry.is_dir() or entry.name == child_cid or not UUID_RE.match(entry.name):
                    continue
                tr_path = os.path.join(entry.path, ".system_generated", "logs", "transcript.jsonl")
                try:
                    st = os.stat(tr_path)
                except OSError:
                    continue
                if now - st.st_mtime <= 86400.0:
                    candidates.append((st.st_mtime, entry.name, tr_path))
        except OSError:
            return ""

        candidates.sort(key=lambda item: item[0], reverse=True)
        for _mtime, cand_cid, tr_path in candidates[:24]:
            if self._transcript_proves_subagent_parent(tr_path, child_cid):
                return cand_cid
        return ""

    def _lookup_hub_root_cid(self, cid: str) -> str:
        hub = self._discover_verified_hub()
        if hub is None:
            return ""
        try:
            conv = self._post_conversation_rpc(hub, "GetConversation", {"conversationId": cid})
        except Exception:
            return ""
        if not isinstance(conv, dict) or not isinstance(conv.get("metadata"), dict):
            return ""
        meta = conv["metadata"]
        root_cid = str(meta.get("rootConversationId") or "").strip()
        if UUID_RE.match(root_cid):
            return root_cid
        parent_cid = str(meta.get("parentConversationId") or "").strip()
        if not parent_cid:
            return cid
        return ""

    def _cache_resolved_root(self, cid: str, root_cid: str, now: float) -> None:
        with self._parent_conv_lock:
            if len(self._parent_conv_cache) > 256:
                self._parent_conv_cache.clear()
            self._parent_conv_cache[cid] = (now, root_cid)

    def _resolve_root_conversation_id(self, cid: str, brain_dir: str) -> str:
        if not UUID_RE.match(cid):
            return cid
        now = time.time()
        with self._parent_conv_lock:
            cached = self._parent_conv_cache.get(cid)
        if cached is not None and (now - cached[0]) < 300.0:
            return cached[1]

        hub_root = self._lookup_hub_root_cid(cid)
        if hub_root:
            self._cache_resolved_root(cid, hub_root, now)
            return hub_root

        current = cid
        for _hop in range(3):
            parent_cid = self._find_spawning_parent_cid(current, brain_dir)
            if not parent_cid or parent_cid == current:
                break
            current = parent_cid
        self._cache_resolved_root(cid, current, now)
        return current

    def _scan_inflight_transcript_matches(
        self,
        brain_dir: str,
        effective_tool: str,
        effective_args: dict[str, Any],
        *,
        exact_keys: bool,
        allow_legacy_upload: bool,
        now: float,
    ) -> list[tuple[int, float, str, tuple[str, str], int]]:
        candidates: list[tuple[float, str, str]] = []
        try:
            for entry in os.scandir(brain_dir):
                if not entry.is_dir() or not UUID_RE.match(entry.name):
                    continue
                tr_path = os.path.join(entry.path, ".system_generated", "logs", "transcript.jsonl")
                try:
                    st = os.stat(tr_path)
                except OSError:
                    continue
                if now - st.st_mtime <= 120.0:
                    candidates.append((st.st_mtime, entry.name, tr_path))
        except OSError:
            return []

        candidates.sort(key=lambda item: item[0], reverse=True)
        matches: list[tuple[int, float, str, tuple[str, str], int]] = []
        for mtime, cid, tr_path in candidates[:20]:
            m = self._find_unclaimed_step_match(
                cid,
                tr_path,
                effective_tool,
                effective_args,
                exact_keys=exact_keys,
                allow_legacy_upload=allow_legacy_upload,
            )
            if m is not None:
                matches.append((m[0], mtime, cid, m[1], m[2]))
        matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return matches

    def _disambiguate_tied_matches(
        self,
        tied: list[tuple[int, float, str, tuple[str, str], int]],
        brain_dir: str,
    ) -> tuple[int, float, str, tuple[str, str], int] | None:
        if len(tied) == 1:
            return tied[0]

        hub = self._discover_verified_hub()
        filtered = tied
        if hub is not None:
            running: list[tuple[int, float, str, tuple[str, str], int]] = []
            for item in tied:
                try:
                    conv = self._post_conversation_rpc(hub, "GetConversation", {"conversationId": item[2]})
                    if str((conv.get("state") or {}).get("runState") or "") == "RUN_STATE_RUNNING":
                        running.append(item)
                except Exception:
                    continue
            if running:
                filtered = running

        roots = {self._resolve_root_conversation_id(item[2], brain_dir) for item in filtered}
        if len(roots) > 1:
            return None
        return filtered[0]

    def detect_active_browser_caller(
        self,
        action_name: str = "",
        params: dict[str, Any] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        """
        Deterministically resolves the calling Antigravity root `conversationId`:
        1. Reuses existing `mcpCallId` binding for multi-step compound calls (`chrome_upload_file`).
        2. Consumes synchronous `PreToolUse` caller ticket written by `pre-invocation-hook.py`.
        3. Matches strictly unclaimed slots in the final uncompleted `PLANNER_RESPONSE` step,
           resolving subagents to their root conversation via verified `GetConversation` metadata.
        """
        brain_dir = os.path.join(self._ag_dir, "brain")
        safe_params = params if isinstance(params, dict) else {}
        safe_meta = meta if isinstance(meta, dict) else {}
        mcp_call_id = str(safe_meta.get("mcpCallId") or "").strip()
        meta_tool = str(safe_meta.get("mcpToolName") or "").strip()
        effective_tool = meta_tool or (f"chrome_{action_name}" if action_name else "")
        raw_meta_args = safe_meta.get("mcpToolArgs")
        effective_args = raw_meta_args if isinstance(raw_meta_args, dict) else safe_params
        exact_keys = bool(meta_tool)
        allow_legacy_upload = not exact_keys

        now = time.time()
        with self._caller_lock:
            self._prune_caller_ledgers(now)
            if mcp_call_id and mcp_call_id in self._mcp_call_bindings:
                _, bound_cid, bound_title = self._mcp_call_bindings[mcp_call_id]
                return (bound_cid, bound_title)
            ticket_cid = self._consume_caller_ticket(effective_tool, effective_args, exact_keys, now)
            if ticket_cid:
                ticket_tr = os.path.join(brain_dir, ticket_cid, ".system_generated", "logs", "transcript.jsonl")
                slot_match = self._find_unclaimed_step_match(
                    ticket_cid,
                    ticket_tr,
                    effective_tool,
                    effective_args,
                    exact_keys=exact_keys,
                    allow_legacy_upload=allow_legacy_upload,
                )
                if slot_match is not None:
                    self._claim_step_slot(slot_match[1], slot_match[2], now)

        if ticket_cid:
            root_cid = self._resolve_root_conversation_id(ticket_cid, brain_dir)
            title = str(self.get_conversation_title(root_cid).get("title") or "")
            if mcp_call_id:
                with self._caller_lock:
                    self._mcp_call_bindings[mcp_call_id] = (time.time(), root_cid, title)
            return (root_cid, title)

        if not os.path.isdir(brain_dir):
            return ("", "")

        for attempt in range(12):
            now = time.time()
            chosen: tuple[int, float, str, tuple[str, str], int] | None = None
            saw_ambiguous_tie = False
            with self._caller_lock:
                matches = self._scan_inflight_transcript_matches(
                    brain_dir,
                    effective_tool,
                    effective_args,
                    exact_keys=exact_keys,
                    allow_legacy_upload=allow_legacy_upload,
                    now=now,
                )
                if matches:
                    top_score = matches[0][0]
                    tied = [m for m in matches if m[0] == top_score]
                    chosen = self._disambiguate_tied_matches(tied, brain_dir)
                    if chosen is not None:
                        self._claim_step_slot(chosen[3], chosen[4], now)
                    else:
                        saw_ambiguous_tie = True

            if saw_ambiguous_tie:
                return ("", "")

            if chosen is not None:
                root_cid = self._resolve_root_conversation_id(chosen[2], brain_dir)
                title = str(self.get_conversation_title(root_cid).get("title") or "")
                if mcp_call_id:
                    with self._caller_lock:
                        self._mcp_call_bindings[mcp_call_id] = (time.time(), root_cid, title)
                return (root_cid, title)

            if attempt < 11:
                time.sleep(0.025)

        return ("", "")

    def dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "ag_get_bootstrap":
            return self.get_bootstrap(force_refresh_models=bool(params.get("refreshModels")))
        if method == "ag_get_session":
            return self.get_session(str(params.get("conversationId", "")))
        if method == "ag_get_title":
            return self.get_conversation_title(str(params.get("conversationId", "")), bypass_cache=True)
        if method == "ag_check_conversations":
            return self.check_conversations(params.get("conversationIds"))
        if method == "ag_find_conversation_by_title":
            return self.find_conversation_by_title(
                str(params.get("title") or ""),
                params.get("excludeConversationIds"),
            )
        if method == "ag_send_prompt":
            return self.send_prompt(params)
        if method == "ag_get_media_preview":
            return self.get_media_preview(
                str(params.get("conversationId") or ""),
                str(params.get("mediaId") or ""),
            )
        if method == "ag_render_attachment_preview":
            return self.render_attachment_preview(
                str(params.get("name") or ""),
                str(params.get("dataBase64") or ""),
            )
        if method == "ag_open_desktop_app":
            return self.open_desktop_app()
        raise ValueError(f"Unsupported host method: {method}")

    def get_bootstrap(self, force_refresh_models: bool = False) -> dict[str, Any]:
        hub = self._discover_verified_hub()
        projects = self._load_projects_map()
        if force_refresh_models:
            self._safe_warm_models()
        models = self.list_models(force_refresh=False)
        effort_order = self.get_effort_order(force_refresh=False)
        quota_groups = self.get_quota_groups(force_refresh=False)
        valid_ids = {m["id"] for m in models}
        desktop_model = self._detect_active_desktop_model(valid_ids)
        if not models and desktop_model:
            models = [
                {
                    "id": desktop_model,
                    "label": desktop_model,
                    "family": desktop_model,
                    "variant": "",
                }
            ]
        families = self.group_models_into_families(models, effort_order, quota_groups)
        if not desktop_model and families:
            desktop_model = families[0]["defaultId"]
        return {
            "available": hub is not None,
            "models": models,
            "modelFamilies": families,
            "quotaGroups": quota_groups,
            "defaultModelId": desktop_model,
            "projects": sorted(projects.values(), key=lambda p: p["name"].lower()),
        }

    def _detect_active_desktop_model(self, valid_ids: set[str]) -> str:
        """Reads the newest active model ID used in Antigravity Desktop so Chrome matches it out of the box."""
        brain_dir = os.path.join(self._ag_dir, "brain")
        if not os.path.isdir(brain_dir):
            return ""
        candidates: list[tuple[float, str]] = []
        try:
            for entry in os.scandir(brain_dir):
                if not entry.is_dir() or not UUID_RE.match(entry.name):
                    continue
                tr_path = os.path.join(entry.path, ".system_generated", "logs", "transcript.jsonl")
                try:
                    st = os.stat(tr_path)
                    candidates.append((st.st_mtime, tr_path))
                except OSError:
                    continue
        except OSError:
            return ""

        candidates.sort(key=lambda item: item[0], reverse=True)
        for _mtime, tr_path in candidates[:8]:
            try:
                size = os.path.getsize(tr_path)
                with open(tr_path, "rb") as fh:
                    if size > 32768:
                        fh.seek(size - 32768)
                        fh.readline()
                    lines = fh.read().decode("utf-8", errors="replace").splitlines()
                for line in reversed(lines):
                    if not line.strip():
                        continue
                    try:
                        step = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if step.get("type") == "PLANNER_RESPONSE":
                        mid = str(step.get("model") or "").strip()
                        if mid and (not valid_ids or mid in valid_ids):
                            return mid
            except OSError:
                continue
        return ""

    def _refresh_ls_models_and_effort(self) -> tuple[list[dict[str, str]], list[str]]:
        hub = self._discover_verified_hub()
        if hub is not None:
            try:
                avail = self._post_ls_rpc(hub, "GetAvailableModels", {})
                cascade = self._post_ls_rpc(hub, "GetCascadeModelConfigData", {})
                models, effort_order = self.parse_ls_model_catalog(avail, cascade)
                now = time.time()
                with self._models_lock:
                    if models:
                        self._models_cache = (now, models)
                    if effort_order:
                        self._effort_order_cache = (now, effort_order)
            except Exception:
                pass
        with self._models_lock:
            return (list(self._models_cache[1]), list(self._effort_order_cache[1]))

    def list_models(self, force_refresh: bool = False) -> list[dict[str, str]]:
        """Fetches the live model catalog from the verified local language_server without spawning CLI binaries."""
        now = time.time()
        should_bg_refresh = False
        cached_copy: list[dict[str, str]] | None = None
        with self._models_lock:
            cached_at, cached_models = self._models_cache
            age = now - cached_at
            if not force_refresh and cached_models and age < MODELS_CACHE_TTL_SECONDS:
                should_bg_refresh = age >= MODELS_BG_REFRESH_SECONDS
                cached_copy = list(cached_models)
        if cached_copy is not None:
            if should_bg_refresh:
                self.warm_caches_async()
            return cached_copy
        models, _ = self._refresh_ls_models_and_effort()
        return models

    @classmethod
    def parse_ls_model_catalog(
        cls,
        avail_payload: dict[str, Any],
        cascade_payload: dict[str, Any],
    ) -> tuple[list[dict[str, str]], list[str]]:
        avail_root = avail_payload.get("response") if isinstance(avail_payload.get("response"), dict) else avail_payload
        raw_models = avail_root.get("models") if isinstance(avail_root, dict) else {}
        if not isinstance(raw_models, dict):
            raw_models = {}

        by_placeholder: dict[str, tuple[str, dict[str, Any]]] = {}
        for mid in sorted(raw_models.keys()):
            info = raw_models.get(mid)
            if not isinstance(info, dict):
                continue
            placeholder = str(info.get("model") or "").strip()
            if not placeholder:
                continue
            existing = by_placeholder.get(placeholder)
            if existing is None or ("tiered" in existing[0].lower() and "tiered" not in mid.lower()):
                by_placeholder[placeholder] = (mid, info)

        candidates: list[tuple[str, str, dict[str, Any]]] = []
        cascade_cfgs = cascade_payload.get("clientModelConfigs") if isinstance(cascade_payload, dict) else None
        if isinstance(cascade_cfgs, list) and cascade_cfgs:
            for cfg in cascade_cfgs:
                if not isinstance(cfg, dict):
                    continue
                alias = cfg.get("modelOrAlias") if isinstance(cfg.get("modelOrAlias"), dict) else {}
                ph = str(alias.get("model") or "").strip()
                matched = by_placeholder.get(ph)
                if matched is None:
                    continue
                mid, info = matched
                label = str(cfg.get("label") or info.get("displayName") or "").strip()
                candidates.append((mid, label, info))
        else:
            for mid, info in raw_models.items():
                if not isinstance(info, dict) or "tiered" in str(mid).lower():
                    continue
                label = str(info.get("displayName") or "").strip()
                if label:
                    candidates.append((str(mid), label, info))

        models: list[dict[str, str]] = []
        seen: set[str] = set()
        effort_levels: dict[str, tuple[int, int]] = {}
        for idx, (model_id, label, info) in enumerate(candidates):
            if not model_id or not label or not MODEL_ID_RE.match(model_id) or model_id in seen:
                continue
            if "orchestrator" in model_id.lower():
                continue
            seen.add(model_id)
            fam_match = re.match(r"^(.+?)\s*\(([^)]+)\)$", label)
            family = fam_match.group(1).strip() if fam_match else label
            variant = fam_match.group(2).strip() if fam_match else ""
            models.append({"id": model_id, "label": label, "family": family, "variant": variant})
            level = info.get("thinkingLevel")
            if variant and isinstance(level, int) and not isinstance(level, bool):
                vlow = variant.lower()
                prev = effort_levels.get(vlow)
                if prev is None or level < prev[0]:
                    effort_levels[vlow] = (level, idx if prev is None else prev[1])

        effort_order = [
            vlow for vlow, _meta in sorted(effort_levels.items(), key=lambda item: (item[1][0], item[1][1]))
        ]
        return (models, effort_order)

    def get_effort_order(self, force_refresh: bool = False) -> list[str]:
        """Returns lightest-to-heaviest effort tier order derived from local LanguageServerService thinkingLevel."""
        now = time.time()
        with self._models_lock:
            cached_at, cached_order = self._effort_order_cache
            if not force_refresh and cached_order and (now - cached_at) < 300.0:
                return list(cached_order)
        _, effort_order = self._refresh_ls_models_and_effort()
        return effort_order

    def get_quota_groups(self, force_refresh: bool = False) -> list[dict[str, Any]]:
        """Fetches live 5-hour and weekly remaining quota percentages via local RetrieveUserQuotaSummary RPC."""
        now = time.time()
        should_bg_refresh = False
        cached_copy: list[dict[str, Any]] | None = None
        with self._models_lock:
            cached_at, cached_groups = self._quota_cache
            age = now - cached_at
            if not force_refresh and cached_groups and age < 45.0:
                should_bg_refresh = age >= 15.0
                cached_copy = list(cached_groups)
        if cached_copy is not None:
            if should_bg_refresh:
                self.warm_caches_async()
            return cached_copy

        hub = self._discover_verified_hub()
        if hub is None:
            return list(cached_groups) if cached_groups else []

        try:
            payload = self._post_ls_rpc(hub, "RetrieveUserQuotaSummary", {})
            parsed = self.parse_quota_summary(payload)
            if parsed:
                with self._models_lock:
                    self._quota_cache = (time.time(), parsed)
                return list(parsed)
        except Exception:
            pass
        return list(cached_groups) if cached_groups else []

    @staticmethod
    def parse_quota_summary(payload: dict[str, Any]) -> list[dict[str, Any]]:
        resp_groups = (payload.get("response") or {}).get("groups") if isinstance(payload, dict) else None
        cmd_groups = ((payload.get("command") or {}).get("data") or {}).get("groups") if isinstance(payload, dict) else None
        raw_groups = resp_groups if isinstance(resp_groups, list) else cmd_groups
        if not isinstance(raw_groups, list):
            return []

        out: list[dict[str, Any]] = []
        for grp in raw_groups:
            if not isinstance(grp, dict):
                continue
            gname = str(grp.get("displayName") or grp.get("name") or "").strip()
            gdesc = str(grp.get("description") or "").strip()
            buckets = grp.get("buckets") if isinstance(grp.get("buckets"), list) else []

            five_h_pct: int | None = None
            weekly_pct: int | None = None
            five_h_desc = ""
            weekly_desc = ""

            for b in buckets:
                if not isinstance(b, dict):
                    continue
                win = str(b.get("window") or "").strip().lower()
                frac = b.get("remainingFraction")
                if frac is None:
                    frac = b.get("remaining_fraction")
                if not isinstance(frac, (int, float)) or isinstance(frac, bool):
                    continue
                pct = max(0, min(100, int(round(float(frac) * 100.0))))
                bdesc = str(b.get("description") or "").strip()
                if win == "5h":
                    five_h_pct = pct
                    five_h_desc = bdesc
                elif win == "weekly":
                    weekly_pct = pct
                    weekly_desc = bdesc

            out.append(
                {
                    "name": gname,
                    "description": gdesc,
                    "fiveHourPct": five_h_pct,
                    "weeklyPct": weekly_pct,
                    "fiveHourHint": five_h_desc,
                    "weeklyHint": weekly_desc,
                }
            )
        return out

    parse_agy_usage_json = parse_quota_summary

    @staticmethod
    def _match_quota_for_family(family: str, quota_groups: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not family or not quota_groups:
            return None
        fam_low = family.lower()
        for grp in quota_groups:
            desc_low = str(grp.get("description") or "").lower()
            if fam_low in desc_low:
                return {
                    "fiveHourPct": grp.get("fiveHourPct"),
                    "weeklyPct": grp.get("weeklyPct"),
                    "fiveHourHint": grp.get("fiveHourHint") or "",
                    "weeklyHint": grp.get("weeklyHint") or "",
                }
        first_token = fam_low.split()[0] if fam_low.split() else ""
        if first_token:
            for grp in quota_groups:
                name_low = str(grp.get("name") or "").lower()
                if first_token in name_low:
                    return {
                        "fiveHourPct": grp.get("fiveHourPct"),
                        "weeklyPct": grp.get("weeklyPct"),
                        "fiveHourHint": grp.get("fiveHourHint") or "",
                        "weeklyHint": grp.get("weeklyHint") or "",
                    }
        return None

    @classmethod
    def group_models_into_families(
        cls,
        models: list[dict[str, str]],
        effort_order: list[str] | None = None,
        quota_groups: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Dynamically groups flat `(id, label)` model entries from `agy models`, ordering
        variants by Antigravity's `/effort` tier order and attaching live `/usage` quotas,
        with zero hardcoded model or effort strings.
        """
        rank_map = {name.lower(): idx for idx, name in enumerate(effort_order or [])}
        order: list[str] = []
        grouped: dict[str, list[dict[str, str]]] = {}

        for item in models:
            fam = item.get("family") or item.get("label") or item["id"]
            if fam not in grouped:
                order.append(fam)
                grouped[fam] = []
            grouped[fam].append(
                {
                    "id": item["id"],
                    "variant": item.get("variant") or "",
                    "label": item["label"],
                }
            )

        out: list[dict[str, Any]] = []
        for fam in order:
            raw_variants = grouped[fam]
            default_id = raw_variants[0]["id"]
            if rank_map and all(v["variant"].lower() in rank_map for v in raw_variants):
                variants = sorted(raw_variants, key=lambda v: rank_map[v["variant"].lower()])
            else:
                variants = raw_variants

            out.append(
                {
                    "family": fam,
                    "defaultId": default_id,
                    "variants": variants,
                    "quota": cls._match_quota_for_family(fam, quota_groups or []),
                }
            )
        return out

    @staticmethod
    def _is_conversation_not_found(exc: urllib.error.HTTPError) -> bool:
        if exc.code != 404:
            return False
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return "not_found" in body

    def _cleanup_deleted_conversation(self, cid: str) -> None:
        with self._title_cache_lock:
            self._title_cache.pop(cid, None)
        if not UUID_RE.match(cid):
            return
        conv_dir = os.path.join(self._pending_msg_root, cid)
        try:
            if os.path.isdir(conv_dir) and not os.path.islink(conv_dir):
                shutil.rmtree(conv_dir, ignore_errors=True)
        except OSError:
            pass

    def check_conversations(self, raw_ids: Any) -> dict[str, Any]:
        if not isinstance(raw_ids, list) or not raw_ids:
            return {"hubRunning": False, "deletedIds": [], "titles": {}}

        hub = self._discover_verified_hub()
        if hub is None:
            return {"hubRunning": False, "deletedIds": [], "titles": {}}

        seen: set[str] = set()
        deleted_ids: list[str] = []
        titles: dict[str, str] = {}

        for raw in raw_ids[:32]:
            cid = str(raw or "").strip()
            if not UUID_RE.match(cid) or cid in seen:
                continue
            seen.add(cid)
            try:
                conv = self._post_conversation_rpc(hub, "GetConversation", {"conversationId": cid})
                annotations = conv.get("annotations") or {}
                if annotations.get("archived") is True:
                    deleted_ids.append(cid)
                    self._cleanup_deleted_conversation(cid)
                    continue
                ann_title = str(annotations.get("title") or "").strip()
                raw_summary = str((conv.get("state") or {}).get("summary") or "").strip()
                if raw_summary.startswith("[CONTINUITY HANDOFF"):
                    raw_summary = ""
                resolved_title = ann_title or raw_summary
                if resolved_title:
                    titles[cid] = resolved_title
            except urllib.error.HTTPError as exc:
                if self._is_conversation_not_found(exc):
                    deleted_ids.append(cid)
                    self._cleanup_deleted_conversation(cid)
            except Exception:
                continue

        return {
            "hubRunning": True,
            "deletedIds": deleted_ids,
            "titles": titles,
        }

    @staticmethod
    def _format_chip_title(raw: str, max_len: int = 42) -> str:
        collapsed = re.sub(r"\s+", " ", str(raw or "")).strip()
        if not collapsed:
            return ""
        if len(collapsed) <= max_len:
            return collapsed
        return collapsed[: max_len - 3].rstrip() + "..."

    def find_conversation_by_title(
        self,
        raw_title: str,
        exclude_ids: Any = None,
    ) -> dict[str, Any]:
        target = re.sub(r"\s+", " ", str(raw_title or "")).strip()
        if not target or target in ("Antigravity", "New Chat"):
            return {"conversationId": "", "title": "", "model": ""}

        excluded = {
            str(x).strip()
            for x in (exclude_ids if isinstance(exclude_ids, list) else [])
            if UUID_RE.match(str(x or "").strip())
        }
        prefix = target[:-3].rstrip() if target.endswith("...") and len(target) >= 12 else ""

        hub = self._discover_verified_hub()
        if hub is None:
            return {"conversationId": "", "title": "", "model": ""}

        try:
            res = self._post_conversation_rpc(
                hub,
                "ListConversations",
                {"pageSize": 60, "includeArchived": False},
            )
        except Exception:
            return {"conversationId": "", "title": "", "model": ""}

        conversations = res.get("conversations")
        if not isinstance(conversations, list):
            return {"conversationId": "", "title": "", "model": ""}

        matches: list[tuple[str, str]] = []
        for conv in conversations:
            if not isinstance(conv, dict):
                continue
            cid = str(conv.get("id") or "").strip()
            if not UUID_RE.match(cid) or cid in excluded:
                continue
            meta = conv.get("metadata") if isinstance(conv.get("metadata"), dict) else {}
            if meta.get("parentConversationId"):
                continue
            root_meta = str(meta.get("rootConversationId") or "").strip()
            if root_meta and root_meta != cid:
                continue
            annotations = conv.get("annotations") or {}
            if annotations.get("archived") is True:
                continue
            ann_title = str(annotations.get("title") or "").strip()
            raw_summary = str((conv.get("state") or {}).get("summary") or "").strip()
            if raw_summary.startswith("[CONTINUITY HANDOFF"):
                raw_summary = ""
            resolved = re.sub(r"\s+", " ", ann_title or raw_summary).strip()
            if not resolved:
                continue
            matched = (
                resolved == target
                or self._format_chip_title(resolved, 42) == target
                or self._format_chip_title(resolved, 32) == target
                or (bool(prefix) and resolved.startswith(prefix))
            )
            if matched:
                matches.append((cid, resolved))

        if len(matches) != 1:
            return {"conversationId": "", "title": "", "model": ""}

        win_cid, win_title = matches[0]
        _, _, detected_model = self._read_transcript_tail(win_cid, is_running=False, max_messages=4)
        return {
            "conversationId": win_cid,
            "title": win_title,
            "model": detected_model,
        }

    def get_conversation_title(self, conversation_id: str, bypass_cache: bool = False) -> dict[str, Any]:
        cid = conversation_id.strip()
        if not UUID_RE.match(cid):
            return {"id": cid, "title": "", "hasFinalTitle": False}

        now = time.time()
        if not bypass_cache:
            with self._title_cache_lock:
                entry = self._title_cache.get(cid)
                if entry is not None:
                    cached_at, cached_title, has_final = entry
                    ttl = 8.0 if has_final else 0.8
                    if (now - cached_at) < ttl:
                        return {"id": cid, "title": cached_title, "hasFinalTitle": has_final}

        hub = self._discover_verified_hub()
        if hub is None:
            return {"id": cid, "title": "", "hasFinalTitle": False}

        try:
            conv = self._post_conversation_rpc(hub, "GetConversation", {"conversationId": cid})
            annotations = conv.get("annotations") or {}
            if annotations.get("archived") is True:
                self._cleanup_deleted_conversation(cid)
                return {"id": cid, "deleted": True, "title": "", "hasFinalTitle": False}
            ann_title = str(annotations.get("title") or "").strip()
            raw_summary = str((conv.get("state") or {}).get("summary") or "").strip()
            if raw_summary.startswith("[CONTINUITY HANDOFF"):
                raw_summary = ""
            resolved = ann_title or raw_summary
            has_final = bool(ann_title)
            with self._title_cache_lock:
                if len(self._title_cache) > 128:
                    self._title_cache.clear()
                self._title_cache[cid] = (now, resolved, has_final)
            return {"id": cid, "title": resolved, "hasFinalTitle": has_final}
        except urllib.error.HTTPError as exc:
            if self._is_conversation_not_found(exc):
                self._cleanup_deleted_conversation(cid)
                return {"id": cid, "deleted": True, "title": "", "hasFinalTitle": False}
            return {"id": cid, "title": "", "hasFinalTitle": False}
        except Exception:
            return {"id": cid, "title": "", "hasFinalTitle": False}

    def get_session(self, conversation_id: str) -> dict[str, Any]:
        cid = conversation_id.strip()
        if not UUID_RE.match(cid):
            raise ValueError("Invalid conversation UUID")

        projects = self._load_projects_map()
        hub = self._discover_verified_hub()
        run_state = "RUN_STATE_IDLE"
        title = ""
        has_final_title = False
        project_id = ""

        if hub is not None:
            try:
                conv = self._post_conversation_rpc(hub, "GetConversation", {"conversationId": cid})
                annotations = conv.get("annotations") or {}
                if annotations.get("archived") is True:
                    self._cleanup_deleted_conversation(cid)
                    return {"id": cid, "deleted": True, "messages": []}
                run_state = str((conv.get("state") or {}).get("runState") or "RUN_STATE_IDLE")
                ann_title = str(annotations.get("title") or "").strip()
                raw_summary = str((conv.get("state") or {}).get("summary") or "").strip()
                if raw_summary.startswith("[CONTINUITY HANDOFF"):
                    raw_summary = ""
                title = ann_title or raw_summary
                has_final_title = bool(ann_title)
                project_id = str((conv.get("metadata") or {}).get("projectId") or "")
            except urllib.error.HTTPError as exc:
                if self._is_conversation_not_found(exc):
                    self._cleanup_deleted_conversation(cid)
                    return {"id": cid, "deleted": True, "messages": []}
            except Exception:
                pass

        messages, active_step, detected_model = self._read_transcript_tail(
            cid,
            is_running=(run_state == "RUN_STATE_RUNNING"),
            max_messages=40,
        )
        proj_info = projects.get(project_id)
        return {
            "id": cid,
            "title": title,
            "hasFinalTitle": has_final_title,
            "projectId": project_id,
            "projectName": proj_info["name"] if proj_info else "",
            "model": detected_model,
            "runState": run_state,
            "activeStep": active_step,
            "messages": messages,
        }

    @staticmethod
    def _resolve_attachment_type(raw_name: str, raw_mime: str, decoded: bytes) -> tuple[str, str, bool]:
        _, ext = os.path.splitext(raw_name.lower())
        if not ext:
            ext = MIME_TO_DEFAULT_EXT.get(raw_mime, "")
        if ext in BLOCKED_EXECUTABLE_EXTS:
            raise ValueError(
                f"Executable or disk-image file '{raw_name or ext}' is blocked for security."
            )

        if not ext or not SAFE_EXT_RE.match(ext):
            is_likely_text = b"\x00" not in decoded[:4096]
            ext = ".txt" if is_likely_text else ".dat"

        if ext in BLOCKED_EXECUTABLE_EXTS:
            raise ValueError(f"Executable file '{raw_name}' is blocked for security.")

        guessed_mime = KNOWN_MIME_BY_EXT.get(ext) or mimetypes.guess_type(f"file{ext}")[0] or ""
        if not guessed_mime:
            if raw_mime and "/" in raw_mime and not raw_mime.endswith("octet-stream"):
                guessed_mime = raw_mime
            elif b"\x00" not in decoded[:4096]:
                guessed_mime = "text/plain"
            else:
                guessed_mime = "application/octet-stream"

        is_image = (
            ext in PREVIEWABLE_IMAGE_EXTS
            or ext == ".svg"
            or guessed_mime.startswith("image/")
        )
        return (ext, guessed_mime, is_image)

    @staticmethod
    def _transcode_image_with_sips(
        raw_bytes: bytes,
        src_ext: str,
        work_dir: str,
        max_edge_px: int = 3072,
        jpeg_quality: int = 90,
    ) -> bytes | None:
        sips_bin = "/usr/bin/sips"
        magick_bin = shutil.which("magick") or ("" if IS_WINDOWS else (shutil.which("convert") or ""))
        heif_bin = shutil.which("heif-convert") or ""
        ffmpeg_bin = shutil.which("ffmpeg") or ""
        if not (os.path.isfile(sips_bin) or magick_bin or heif_bin or ffmpeg_bin):
            return None

        safe_ext = src_ext if SAFE_EXT_RE.match(src_ext) else ".img"
        fd_in, tmp_in = tempfile.mkstemp(prefix=".ag_in_", suffix=safe_ext, dir=work_dir)
        fd_out, tmp_out = tempfile.mkstemp(prefix=".ag_out_", suffix=".jpg", dir=work_dir)
        os.close(fd_out)
        try:
            with os.fdopen(fd_in, "wb") as fh:
                fh.write(raw_bytes)
            os.chmod(tmp_in, 0o600)
            os.chmod(tmp_out, 0o600)

            commands: list[list[str]] = []
            if os.path.isfile(sips_bin):
                commands.append(
                    [
                        sips_bin,
                        "-s",
                        "format",
                        "jpeg",
                        "-s",
                        "formatOptions",
                        str(jpeg_quality),
                        "-Z",
                        str(max_edge_px),
                        tmp_in,
                        "--out",
                        tmp_out,
                    ]
                )
            if magick_bin:
                commands.append(
                    [
                        magick_bin,
                        tmp_in,
                        "-resize",
                        f"{max_edge_px}x{max_edge_px}>",
                        "-quality",
                        str(jpeg_quality),
                        tmp_out,
                    ]
                )
            if heif_bin and safe_ext in (".heic", ".heif", ".hif", ".avif"):
                commands.append([heif_bin, "-q", str(jpeg_quality), tmp_in, tmp_out])
            if ffmpeg_bin:
                commands.append(
                    [
                        ffmpeg_bin,
                        "-y",
                        "-loglevel",
                        "error",
                        "-i",
                        tmp_in,
                        "-vf",
                        f"scale='min({max_edge_px},iw)':'min({max_edge_px},ih)':force_original_aspect_ratio=decrease",
                        "-frames:v",
                        "1",
                        tmp_out,
                    ]
                )

            for cmd in commands:
                try:
                    proc = subprocess.run(cmd, capture_output=True, timeout=10)
                    if proc.returncode == 0 and os.path.isfile(tmp_out) and os.path.getsize(tmp_out) > 0:
                        with open(tmp_out, "rb") as out_fh:
                            return out_fh.read()
                except Exception:
                    continue
        finally:
            AntigravityHubClient._unlink_quiet(tmp_in)
            AntigravityHubClient._unlink_quiet(tmp_out)
        return None

    def render_attachment_preview(self, raw_name: str, data_base64: str) -> dict[str, Any]:
        """Generates a <550 KB JPEG dataUrl preview for HEIC/HEIF/AVIF/JXL/TIFF/BMP/RAW attachments."""
        b64 = data_base64.strip()
        if not b64:
            return {"dataUrl": ""}
        try:
            decoded = base64.b64decode(b64, validate=True)
        except Exception:
            return {"dataUrl": ""}
        if not decoded or len(decoded) > MAX_SINGLE_ATTACHMENT_BYTES:
            return {"dataUrl": ""}

        _, ext = os.path.splitext(os.path.basename(raw_name).lower())
        os.makedirs(self._pending_msg_root, mode=0o700, exist_ok=True)
        jpg_bytes = self._transcode_image_with_sips(
            decoded,
            ext or ".heic",
            self._pending_msg_root,
            max_edge_px=520,
            jpeg_quality=78,
        )
        if not jpg_bytes or len(jpg_bytes) > MAX_NATIVE_PREVIEW_RAW_BYTES:
            return {"dataUrl": ""}
        encoded = base64.b64encode(jpg_bytes).decode("ascii")
        return {"dataUrl": f"data:image/jpeg;base64,{encoded}"}

    def _validate_attachments(self, raw_attachments: Any) -> list[dict[str, Any]]:
        if not isinstance(raw_attachments, list) or not raw_attachments:
            return []
        if len(raw_attachments) > MAX_ATTACHMENTS_PER_PROMPT:
            raise ValueError(f"Maximum {MAX_ATTACHMENTS_PER_PROMPT} attachments allowed per message")

        validated: list[dict[str, Any]] = []
        total_bytes = 0
        for item in raw_attachments:
            if not isinstance(item, dict):
                continue
            raw_name = os.path.basename(str(item.get("name") or "attachment")).strip()
            raw_mime = str(item.get("mimeType") or "").strip().lower()
            b64_data = str(item.get("dataBase64") or "").strip()
            if not b64_data:
                raise ValueError("Attachment payload is empty")

            try:
                decoded = base64.b64decode(b64_data, validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 encoding for '{raw_name}'") from exc

            size_b = len(decoded)
            if size_b == 0:
                raise ValueError(f"Attachment '{raw_name}' is empty (0 bytes)")
            if size_b > MAX_SINGLE_ATTACHMENT_BYTES:
                raise ValueError(f"Attachment '{raw_name}' exceeds 25 MB limit")
            total_bytes += size_b
            if total_bytes > MAX_TOTAL_ATTACHMENTS_BYTES:
                raise ValueError("Total attachments size exceeds 35 MB limit")

            ext, canonical_mime, is_image = self._resolve_attachment_type(raw_name, raw_mime, decoded)
            orig_stem, orig_ext = os.path.splitext(raw_name)
            clean_stem = re.sub(r"[^a-zA-Z0-9._ -]", "_", orig_stem or raw_name).strip() or "attachment"
            shown_ext = orig_ext if orig_ext else ""
            display_name = f"{clean_stem[:72]}{shown_ext}" if shown_ext else clean_stem[:72]
            validated.append(
                {
                    "displayName": display_name,
                    "ext": ext,
                    "mimeType": canonical_mime,
                    "decoded": decoded,
                    "sizeBytes": size_b,
                    "isImage": is_image,
                }
            )
        return validated

    @staticmethod
    def _prune_temp_media_dir(temp_dir: str, max_age_sec: float = 7 * 86400.0) -> None:
        now = time.time()
        try:
            for entry in os.scandir(temp_dir):
                if not entry.name.startswith("media_") or entry.is_symlink():
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                    if entry.is_file(follow_symlinks=False) and (now - st.st_mtime) > max_age_sec:
                        os.unlink(entry.path)
                except OSError:
                    continue
        except OSError:
            pass

    @staticmethod
    def _ensure_safe_dir(path: str) -> None:
        if os.path.islink(path):
            raise RuntimeError(f"Refusing to write to symlinked directory: {path}")
        os.makedirs(path, mode=0o700, exist_ok=True)

    def _write_attachments_to_dir(
        self,
        target_dir: str,
        validated: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        saved: list[dict[str, Any]] = []
        try:
            for item in validated:
                ext = item["ext"]
                payload_bytes = item["decoded"]
                final_mime = item["mimeType"]

                if ext in SIPS_TRANSCODE_IMAGE_EXTS:
                    transcoded = self._transcode_image_with_sips(
                        payload_bytes,
                        ext,
                        target_dir,
                        max_edge_px=3072,
                        jpeg_quality=90,
                    )
                    if transcoded:
                        ext = ".jpg"
                        payload_bytes = transcoded
                        final_mime = "image/jpeg"

                ts_ms = int(time.time() * 1000)
                media_id = f"media_{ts_ms}_{secrets.token_hex(4)}{ext}"
                tmp_path = os.path.join(target_dir, f".tmp_{media_id}")
                final_path = os.path.join(target_dir, media_id)

                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(payload_bytes)
                    os.chmod(tmp_path, 0o600)
                    os.replace(tmp_path, final_path)
                except Exception:
                    self._unlink_quiet(tmp_path)
                    raise

                saved.append(
                    {
                        "id": media_id,
                        "name": item["displayName"],
                        "mimeType": final_mime,
                        "path": os.path.realpath(final_path),
                        "sizeBytes": len(payload_bytes),
                        "isImage": item["isImage"],
                    }
                )
        except Exception:
            for prev in saved:
                self._unlink_quiet(prev.get("path") or "")
            raise

        return saved

    def _write_validated_attachments(
        self,
        conversation_id: str,
        validated: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not validated:
            return []
        if not UUID_RE.match(conversation_id):
            raise ValueError("Invalid conversation UUID for media upload")

        brain_root = os.path.join(self._ag_dir, "brain")
        self._ensure_safe_dir(brain_root)
        conv_brain = os.path.join(brain_root, conversation_id)
        self._ensure_safe_dir(conv_brain)
        upload_dir = os.path.join(conv_brain, ".user_uploaded")
        self._ensure_safe_dir(upload_dir)
        return self._write_attachments_to_dir(upload_dir, validated)

    def _stage_new_conversation_attachments(
        self,
        validated: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not validated:
            return []
        brain_root = os.path.join(self._ag_dir, "brain")
        self._ensure_safe_dir(brain_root)
        temp_dir = os.path.join(brain_root, "tempmediaStorage")
        self._ensure_safe_dir(temp_dir)
        self._prune_temp_media_dir(temp_dir)
        return self._write_attachments_to_dir(temp_dir, validated)

    def _link_staged_attachments_to_conversation(
        self,
        conversation_id: str,
        staged: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not staged or not UUID_RE.match(conversation_id):
            return staged
        brain_root = os.path.join(self._ag_dir, "brain")
        self._ensure_safe_dir(brain_root)
        conv_brain = os.path.join(brain_root, conversation_id)
        self._ensure_safe_dir(conv_brain)
        upload_dir = os.path.join(conv_brain, ".user_uploaded")
        self._ensure_safe_dir(upload_dir)

        linked: list[dict[str, Any]] = []
        for item in staged:
            src_path = item["path"]
            dest_path = os.path.join(upload_dir, item["id"])
            if not os.path.exists(dest_path):
                try:
                    os.link(src_path, dest_path)
                except OSError:
                    tmp_dest = os.path.join(upload_dir, f".tmp_{item['id']}")
                    fd = os.open(tmp_dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    try:
                        with open(src_path, "rb") as rf, os.fdopen(fd, "wb") as wf:
                            shutil.copyfileobj(rf, wf)
                        os.chmod(tmp_dest, 0o600)
                        os.replace(tmp_dest, dest_path)
                    except Exception:
                        self._unlink_quiet(tmp_dest)
                        raise
            linked.append({**item, "path": os.path.realpath(dest_path)})
        return linked

    def _store_conversation_attachments(
        self,
        conversation_id: str,
        raw_attachments: Any,
    ) -> list[dict[str, Any]]:
        """
        Atomically validates and stores user-uploaded media inside Antigravity's native
        `~/.gemini/antigravity/brain/<conversationId>/.user_uploaded/` directory (0700/0600,
        symlink-guarded, strict extension/MIME allowlist, size-capped).
        """
        if not UUID_RE.match(conversation_id):
            raise ValueError("Invalid conversation UUID for media upload")
        validated = self._validate_attachments(raw_attachments)
        return self._write_validated_attachments(conversation_id, validated)

    def get_media_preview(self, conversation_id: str, media_id: str) -> dict[str, Any]:
        """
        Returns a Chrome Native Messaging safe (<1 MiB) dataUrl preview for an image inside
        `~/.gemini/antigravity/brain/<conversationId>/.user_uploaded/<mediaId>`.
        """
        cid = conversation_id.strip()
        mid = media_id.strip()
        if not UUID_RE.match(cid) or not MEDIA_FILENAME_RE.match(mid):
            raise ValueError("Invalid media preview identifier")

        _, ext = os.path.splitext(mid.lower())
        if ext not in PREVIEWABLE_IMAGE_EXTS:
            return {"id": mid, "dataUrl": ""}

        upload_dir = os.path.realpath(os.path.join(self._ag_dir, "brain", cid, ".user_uploaded"))
        target = os.path.join(upload_dir, mid)
        if os.path.islink(target) or not os.path.isfile(target):
            return {"id": mid, "dataUrl": ""}
        resolved = os.path.realpath(target)
        if os.path.dirname(resolved) != upload_dir:
            return {"id": mid, "dataUrl": ""}

        size_b = os.path.getsize(resolved)
        if ext in UNIVERSAL_WEB_IMAGE_EXTS and size_b <= MAX_NATIVE_PREVIEW_RAW_BYTES:
            mime = UNIVERSAL_WEB_IMAGE_EXTS[ext]
            with open(resolved, "rb") as fh:
                b64 = base64.b64encode(fh.read()).decode("ascii")
            return {"id": mid, "dataUrl": f"data:{mime};base64,{b64}"}

        with open(resolved, "rb") as fh:
            raw_bytes = fh.read()
        jpg_bytes = self._transcode_image_with_sips(
            raw_bytes,
            ext,
            upload_dir,
            max_edge_px=560,
            jpeg_quality=76,
        )
        if jpg_bytes and len(jpg_bytes) <= MAX_NATIVE_PREVIEW_RAW_BYTES:
            b64 = base64.b64encode(jpg_bytes).decode("ascii")
            return {"id": mid, "dataUrl": f"data:image/jpeg;base64,{b64}"}

        return {"id": mid, "dataUrl": ""}

    @staticmethod
    def _compose_tab_context_prompt(
        raw_text: str,
        tab_ctx: Any,
        has_attachments: bool = False,
    ) -> str:
        if isinstance(tab_ctx, dict) and tab_ctx.get("url") and (raw_text or has_attachments):
            tab_id = tab_ctx.get("tabId")
            tab_title = str(tab_ctx.get("title") or "").strip()[:140]
            tab_url = str(tab_ctx.get("url") or "").strip()[:600]
            header = (
                f"[Active Chrome Tab #{tab_id}: \"{tab_title}\" - {tab_url}]\n"
                f"(Use chrome-bridge_local_chrome MCP tools visually on tabId={tab_id} if browser inspection or interaction is needed.)"
            )
            return f"{header}\n\n{raw_text}" if raw_text else header
        return raw_text

    @staticmethod
    def _format_attachment_prompt_blocks(saved_attachments: list[dict[str, Any]]) -> tuple[str, str]:
        if not saved_attachments:
            return ("", "")
        links_block = "\n".join(
            f"[Attached: {att['name']}]({Path(att['path']).as_uri()})"
            for att in saved_attachments
        )
        att_lines = "\n".join(
            f"- {att['mimeType']}: {att['path']} ({att['name']})"
            for att in saved_attachments
        )
        instruction = (
            f"<ATTACHMENT_INSTRUCTION>\n"
            f"The user uploaded {len(saved_attachments)} file(s):\n{att_lines}\n"
            f"Immediately call read_file on each image/PDF/audio/video/text file path above "
            f"(or inspect Office/archive/binary containers via python) before responding.\n"
            f"</ATTACHMENT_INSTRUCTION>"
        )
        return (links_block, instruction)

    def _build_outbound_panel_message(
        self,
        target_id: str,
        raw_text: str,
        composed: str,
        tab_ctx: Any,
        run_state: str,
        saved_attachments: list[dict[str, Any]],
    ) -> tuple[str, str]:
        if run_state == "RUN_STATE_RUNNING":
            links_block, instruction = self._format_attachment_prompt_blocks(saved_attachments)
            body_parts = [p for p in (composed, links_block, instruction) if p]
            return (f"{PANEL_MSG_MARKER}\n" + "\n\n".join(body_parts), "")

        queued_path = self._queue_pending_user_message(target_id, raw_text, saved_attachments)
        if isinstance(tab_ctx, dict) and tab_ctx.get("url"):
            tab_id = tab_ctx.get("tabId")
            tab_title = str(tab_ctx.get("title") or "").strip()[:140]
            tab_url = str(tab_ctx.get("url") or "").strip()[:600]
            outbound = (
                f"[CHROME_SIDE_PANEL_CONTEXT] Active Chrome Tab #{tab_id}: "
                f"\"{tab_title}\" - {tab_url}. "
                f"Use chrome-bridge_local_chrome MCP tools visually with live mouse on tabId={tab_id} if browser inspection or interaction is needed."
            )
        else:
            outbound = "[CHROME_SIDE_PANEL_CONTEXT] Message sent from Antigravity Chrome Side Panel."
        return (outbound, queued_path)

    def _deliver_agentapi_message(
        self,
        hub: dict[str, Any],
        target_id: str,
        outbound_message: str,
        queued_path: str,
        saved_attachments: list[dict[str, Any]],
    ) -> None:
        env: dict[str, str] = {
            "HOME": self._home,
            "PATH": os.environ.get("PATH", "/usr/bin:/bin") if IS_WINDOWS else "/usr/bin:/bin",
            "ANTIGRAVITY_LS_ADDRESS": f"127.0.0.1:{hub['httpPort']}",
            "ANTIGRAVITY_CSRF_TOKEN": str(hub["csrfToken"]),
        }
        if IS_WINDOWS:
            for key in ("SYSTEMROOT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
                if os.environ.get(key):
                    env[key] = os.environ[key]
        try:
            proc = subprocess.run(
                [self._agentapi_bin, "send-message", target_id, outbound_message],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception:
            self._unlink_quiet(queued_path)
            for item in saved_attachments:
                self._unlink_quiet(item.get("path") or "")
            raise

        if proc.returncode != 0:
            self._unlink_quiet(queued_path)
            for item in saved_attachments:
                self._unlink_quiet(item.get("path") or "")
            err_detail = (proc.stderr or proc.stdout or "agentapi send-message failed").strip()
            raise RuntimeError(err_detail)

    def _start_new_conversation_rpc(
        self,
        hub: dict[str, Any],
        composed: str,
        model: str,
        project_id: str,
        validated_attachments: list[dict[str, Any]],
    ) -> dict[str, Any]:
        staged = self._stage_new_conversation_attachments(validated_attachments)
        links_block, instruction = self._format_attachment_prompt_blocks(staged)
        initial_prompt = "\n\n".join(p for p in (composed, links_block, instruction) if p)

        create_body: dict[str, Any] = {"prompt": [{"text": initial_prompt}]}
        if UUID_RE.match(project_id):
            create_body["projectId"] = project_id
        if model and MODEL_ID_RE.match(model):
            create_body["model"] = model

        try:
            created = self._post_conversation_rpc(hub, "CreateConversation", create_body)
            new_id = str((created.get("conversation") or {}).get("id") or "").strip()
            if not UUID_RE.match(new_id):
                raise RuntimeError("CreateConversation returned an invalid conversation UUID")
        except Exception:
            for item in staged:
                self._unlink_quiet(item.get("path") or "")
            raise

        linked = self._link_staged_attachments_to_conversation(new_id, staged)
        return {
            "conversationId": new_id,
            "created": True,
            "model": model,
            "attachments": [
                {
                    "id": a["id"],
                    "name": a["name"],
                    "mimeType": a["mimeType"],
                    "sizeBytes": a["sizeBytes"],
                    "isImage": a["isImage"],
                }
                for a in linked
            ],
        }

    def send_prompt(self, params: dict[str, Any]) -> dict[str, Any]:
        hub = self._discover_verified_hub()
        if hub is None:
            raise RuntimeError("Antigravity desktop app is not running. Launch Antigravity first.")

        raw_text = str(params.get("text") or "").strip()
        raw_attachments = params.get("attachments") if isinstance(params.get("attachments"), list) else []
        if not raw_text and not raw_attachments:
            raise ValueError("Prompt text or media attachment is required")
        if len(raw_text) > 32000:
            raise ValueError("Prompt text exceeds maximum length (32000 chars)")

        validated_attachments = self._validate_attachments(raw_attachments)
        tab_ctx = params.get("tabContext")
        composed = self._compose_tab_context_prompt(
            raw_text,
            tab_ctx,
            has_attachments=bool(validated_attachments),
        )

        target_id = str(params.get("conversationId") or "").strip()
        model = str(params.get("model") or "").strip()
        project_id = str(params.get("projectId") or "").strip()

        if not target_id or target_id == "__new__":
            return self._start_new_conversation_rpc(
                hub,
                composed,
                model,
                project_id,
                validated_attachments,
            )

        if not UUID_RE.match(target_id):
            raise ValueError("Invalid target conversation UUID")

        run_state = "RUN_STATE_IDLE"
        not_found = False
        try:
            live_conv = self._post_conversation_rpc(hub, "GetConversation", {"conversationId": target_id})
            run_state = str((live_conv.get("state") or {}).get("runState") or "RUN_STATE_IDLE")
        except urllib.error.HTTPError as exc:
            if self._is_conversation_not_found(exc):
                not_found = True
        except Exception:
            run_state = "RUN_STATE_IDLE"

        tr_path = os.path.join(
            self._ag_dir,
            "brain",
            target_id,
            ".system_generated",
            "logs",
            "transcript.jsonl",
        )
        if not_found or (not os.path.isfile(tr_path) and run_state != "RUN_STATE_RUNNING"):
            if not not_found:
                try:
                    self._post_conversation_rpc(hub, "DeleteConversation", {"conversationId": target_id})
                except Exception:
                    pass
            self._cleanup_deleted_conversation(target_id)
            return self._start_new_conversation_rpc(
                hub,
                composed,
                model,
                project_id,
                validated_attachments,
            )

        if not os.path.isfile(self._agentapi_bin):
            raise RuntimeError("Antigravity agentapi binary not found")

        saved_attachments = self._write_validated_attachments(target_id, validated_attachments)
        outbound_message, queued_path = self._build_outbound_panel_message(
            target_id,
            raw_text,
            composed,
            tab_ctx,
            run_state,
            saved_attachments,
        )
        self._deliver_agentapi_message(hub, target_id, outbound_message, queued_path, saved_attachments)

        return {
            "conversationId": target_id,
            "created": False,
            "model": model,
            "attachments": [
                {
                    "id": a["id"],
                    "name": a["name"],
                    "mimeType": a["mimeType"],
                    "sizeBytes": a["sizeBytes"],
                    "isImage": a["isImage"],
                }
                for a in saved_attachments
            ],
        }

    def _queue_pending_user_message(
        self,
        conversation_id: str,
        text: str,
        attachments: list[dict[str, Any]] | None = None,
    ) -> str:
        if not UUID_RE.match(conversation_id):
            raise ValueError("Invalid conversation UUID for message queue")
        if os.path.islink(self._pending_msg_root):
            raise RuntimeError("Refusing to write to symlinked pending-messages root")
        os.makedirs(self._pending_msg_root, mode=0o700, exist_ok=True)
        os.chmod(self._pending_msg_root, 0o700)

        conv_dir = os.path.join(self._pending_msg_root, conversation_id)
        if os.path.islink(conv_dir):
            raise RuntimeError("Refusing to write to symlinked conversation queue directory")
        os.makedirs(conv_dir, mode=0o700, exist_ok=True)
        os.chmod(conv_dir, 0o700)

        stem = f"{time.time_ns()}_{secrets.token_hex(4)}"
        tmp_path = os.path.join(conv_dir, f".tmp_{stem}.json")
        final_path = os.path.join(conv_dir, f"{stem}.json")
        payload = json.dumps(
            {
                "text": text,
                "attachments": [
                    {"id": a["id"], "name": a["name"], "mimeType": a["mimeType"]}
                    for a in (attachments or [])
                ],
                "ts": time.time(),
            },
            ensure_ascii=False,
        ).encode("utf-8")

        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, final_path)
        except Exception:
            self._unlink_quiet(tmp_path)
            raise
        return final_path

    @staticmethod
    def _unlink_quiet(path: str) -> None:
        try:
            if path:
                os.unlink(path)
        except OSError:
            pass

    @staticmethod
    def open_desktop_app() -> dict[str, Any]:
        if IS_MACOS:
            candidates = [
                "/Applications/Antigravity.app",
                os.path.join(os.path.expanduser("~"), "Applications", "Antigravity.app"),
            ]
            for app_path in candidates:
                if os.path.exists(app_path):
                    subprocess.run(["/usr/bin/open", "-a", app_path], check=False, timeout=5)
                    return {"opened": True}
            proc = subprocess.run(
                ["/usr/bin/open", "-b", "com.google.antigravity"],
                capture_output=True,
                check=False,
                timeout=5,
            )
            if proc.returncode == 0:
                return {"opened": True}
            raise RuntimeError("Google Antigravity.app was not found in /Applications or ~/Applications")

        if IS_WINDOWS:
            win_candidates = [
                os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Antigravity", "Antigravity.exe"),
                os.path.join(os.environ.get("ProgramFiles", ""), "Antigravity", "Antigravity.exe"),
                shutil.which("antigravity") or "",
            ]
            for exe_path in win_candidates:
                if exe_path and os.path.isfile(exe_path):
                    subprocess.Popen([exe_path], close_fds=True)
                    return {"opened": True}
            raise RuntimeError("Google Antigravity executable was not found on Windows")

        linux_candidates = [
            shutil.which("antigravity") or "",
            "/usr/bin/antigravity",
            "/opt/Antigravity/antigravity",
            "/opt/google/antigravity/antigravity",
            os.path.join(os.path.expanduser("~"), ".local", "bin", "antigravity"),
        ]
        for bin_path in linux_candidates:
            if bin_path and os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
                subprocess.Popen([bin_path], start_new_session=True, close_fds=True)
                return {"opened": True}
        raise RuntimeError("Google Antigravity binary was not found on Linux")

    def _discover_verified_hub(self) -> dict[str, Any] | None:
        now = time.time()
        expected_uid = current_process_uid()
        with self._hub_cache_lock:
            cached = self._hub_cache
        if cached is not None:
            cached_at, c_pid, c_bsec, c_busec, c_hub = cached
            if (now - cached_at) < HUB_CACHE_TTL_SECONDS:
                snap = self._kernel.inspect_process(c_pid)
                if (
                    snap is not None
                    and snap.uid == expected_uid
                    and snap.birth_sec == c_bsec
                    and snap.birth_usec == c_busec
                ):
                    return dict(c_hub)

        daemon_dir = os.path.join(self._ag_dir, "daemon")
        if not os.path.isdir(daemon_dir):
            return None

        candidates = sorted(
            glob.glob(os.path.join(daemon_dir, "hub_*.json")),
            key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0,
            reverse=True,
        )
        try:
            policy = self._guard.load_policy()
        except Exception:
            return None

        allowed_parents = {
            normalize_exec_path(p) for p in policy.get("allowed_parent_paths", []) if p
        }
        if not allowed_parents:
            return None
        team_id = str(policy.get("required_team_id") or "").strip()
        if IS_MACOS and not team_id:
            return None
        allowed_hashes = policy.get("allowed_parent_sha256")

        for hub_file in candidates:
            try:
                with open(hub_file, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                pid = int(data.get("pid") or 0)
                port = int(data.get("httpPort") or 0)
                csrf = str(data.get("csrfToken") or "").strip()
                if pid <= 1 or not (1024 <= port <= 65535) or not csrf:
                    continue

                snap = self._kernel.inspect_process(pid)
                if snap is None or snap.uid != expected_uid:
                    continue
                if normalize_exec_path(snap.executable) not in allowed_parents:
                    continue
                sig_ok, _ = self._codesign.verify(
                    snap.executable,
                    team_id,
                    allowed_sha256=allowed_hashes if isinstance(allowed_hashes, list) else None,
                )
                if not sig_ok:
                    continue
                resolved_hub = {"pid": pid, "httpPort": port, "csrfToken": csrf}
                with self._hub_cache_lock:
                    self._hub_cache = (time.time(), pid, snap.birth_sec, snap.birth_usec, resolved_hub)
                return dict(resolved_hub)
            except Exception:
                continue
        return None

    @staticmethod
    def _post_loopback_connect_rpc(
        hub: dict[str, Any],
        service: str,
        method: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        port = int(hub["httpPort"])
        if not (1024 <= port <= 65535):
            raise ValueError("Invalid local hub port")
        if not RPC_SEGMENT_RE.match(service) or not RPC_SEGMENT_RE.match(method):
            raise ValueError("Invalid Connect RPC service or method")
        url = f"http://127.0.0.1:{port}/{service}/{method}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
                "x-antigravity-csrf-token": str(hub["csrfToken"]),
            },
            method="POST",
        )
        with LOOPBACK_HTTP_OPENER.open(req, timeout=6) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @classmethod
    def _post_conversation_rpc(cls, hub: dict[str, Any], method: str, payload: dict[str, Any]) -> dict[str, Any]:
        return cls._post_loopback_connect_rpc(hub, "product.v1.ConversationService", method, payload)

    @classmethod
    def _post_ls_rpc(cls, hub: dict[str, Any], method: str, payload: dict[str, Any]) -> dict[str, Any]:
        return cls._post_loopback_connect_rpc(
            hub,
            "exa.language_server_pb.LanguageServerService",
            method,
            payload,
        )

    def _load_projects_map(self) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = {}
        if not os.path.isdir(self._projects_dir):
            return out
        for fn in os.listdir(self._projects_dir):
            if not fn.endswith(".json"):
                continue
            fp = os.path.join(self._projects_dir, fn)
            try:
                with open(fp, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                pid = str(data.get("id") or "").strip()
                name = str(data.get("name") or "").strip()
                if UUID_RE.match(pid) and name:
                    out[pid] = {"id": pid, "name": name}
            except Exception:
                continue
        return out

    @classmethod
    def _summarize_tool_call(cls, call: dict[str, Any]) -> str:
        raw_name = str(call.get("name") or "").strip()
        if not raw_name or raw_name in ("update_steps", "update_focus"):
            return ""
        args = cls._decode_transcript_args(call.get("args") or call.get("arguments"))

        if raw_name == "call_mcp_tool":
            tname = str(args.get("ToolName") or "").strip()
            targs = cls._decode_transcript_args(args.get("Arguments"))
        elif "chrome_" in raw_name:
            tname = raw_name[raw_name.find("chrome_") :]
            targs = args
        else:
            tname = raw_name
            targs = args

        if tname in ("chrome_detach", "update_steps", "update_focus"):
            return ""

        static_labels = {
            "chrome_status": "Checked browser status",
            "chrome_list_tabs": "Checked open tabs",
            "chrome_group_tabs": "Updated tab group",
            "chrome_activate_tab": "Switched tab",
            "chrome_close_tab": "Closed tab",
            "chrome_read_page": "Read page",
            "chrome_get_page_text": "Read page text",
            "chrome_click": "Clicked element",
            "chrome_move_cursor": "Moved cursor",
            "chrome_drag": "Dragged element",
            "chrome_type": "Typed into field",
            "chrome_select_option": "Selected option",
            "chrome_scroll": "Scrolled page",
            "chrome_wait_for": "Waited for page",
            "chrome_screenshot": "Captured screenshot",
            "chrome_eval": "Inspected frame",
            "chrome_read_console": "Read console",
            "chrome_handle_dialog": "Handled dialog",
            "chrome_cdp": "Ran browser command",
            "read_file": "Read file",
            "edit_file": "Edited file",
            "write_file": "Wrote file",
            "run_command": "Ran command",
            "search_web": "Searched web",
        }
        if tname in ("chrome_open_tab", "chrome_navigate"):
            raw_url = str(targs.get("url") or "").strip()
            if raw_url == "reload":
                return "Reloaded page"
            host = urllib.parse.urlparse(raw_url).hostname or raw_url[:36]
            verb = "Opened" if tname == "chrome_open_tab" else "Navigated to"
            return f"{verb} {host}" if host else f"{verb} page"
        if tname == "chrome_find":
            query = str(targs.get("query") or "").strip()
            return f'Searched for "{query[:28]}"' if query else "Searched elements"
        if tname == "chrome_press_key":
            key = str(targs.get("key") or "").strip()
            return f"Pressed {key[:16]}" if key else "Pressed key"
        return static_labels.get(tname, f"Used {tname[:28]}")

    @staticmethod
    def _new_assistant_turn(ts: str = "") -> dict[str, Any]:
        return {
            "segments": [],
            "steps": [],
            "actionCount": 0,
            "concluded": False,
            "ts": ts,
        }

    @staticmethod
    def _finalize_assistant_turn(turn: dict[str, Any] | None, is_live: bool) -> dict[str, Any] | None:
        if not turn:
            return None
        segments: list[dict[str, Any]] = turn["segments"]
        steps: list[dict[str, Any]] = list(turn["steps"])
        action_count = int(turn["actionCount"])

        if is_live:
            live_note = segments[-1]["text"][:1200] if segments else ""
            if not live_note and not steps:
                return None
            return {
                "role": "assistant",
                "text": "",
                "liveNote": live_note,
                "steps": steps[-24:],
                "actionCount": action_count,
                "pending": True,
                "ts": turn["ts"],
            }

        trailing_final: list[str] = []
        for seg in reversed(segments):
            if not seg["hasTools"]:
                trailing_final.append(seg["text"])
            else:
                break
        trailing_final.reverse()

        if trailing_final:
            final_text = "\n\n".join(trailing_final)
        elif segments:
            final_text = segments[-1]["text"]
            for idx in range(len(steps) - 1, -1, -1):
                if steps[idx].get("kind") == "note" and steps[idx].get("text") == final_text[:600]:
                    steps.pop(idx)
                    break
        else:
            final_text = ""

        if not final_text and not steps:
            return None
        return {
            "role": "assistant",
            "text": final_text[:8000],
            "liveNote": "",
            "steps": steps[-24:],
            "actionCount": action_count,
            "pending": False,
            "ts": turn["ts"],
        }

    @classmethod
    def _consume_transcript_step(
        cls,
        step: dict[str, Any],
        messages: list[dict[str, Any]],
        current_turn: dict[str, Any] | None,
        active_step: str,
        detected_model: str,
    ) -> tuple[dict[str, Any] | None, str, str]:
        stype = step.get("type")
        created_at = str(step.get("created_at") or "")
        content = step.get("content")

        if stype == "USER_INPUT" and isinstance(content, str):
            text, step_attachments = cls._extract_user_turn(content, step.get("media"))
            if text or step_attachments:
                flushed = cls._finalize_assistant_turn(current_turn, is_live=False)
                if flushed:
                    messages.append(flushed)
                current_turn = None
                messages.append(
                    {
                        "role": "user",
                        "text": text[:4000],
                        "attachments": step_attachments,
                        "ts": created_at,
                    }
                )
                active_step = "Thinking..."
            return (current_turn, active_step, detected_model)

        if stype == "SYSTEM_MESSAGE" and isinstance(content, str) and PANEL_MSG_MARKER in content:
            after = content.split(PANEL_MSG_MARKER, 1)[1].strip()
            after = re.sub(
                r"<ATTACHMENT_INSTRUCTION>.*?</ATTACHMENT_INSTRUCTION>",
                "",
                after,
                flags=re.DOTALL,
            )
            after = re.sub(r"</?[A-Z_]+>", "", after).strip()
            display_text, step_attachments = cls._extract_user_turn(after)
            if display_text or step_attachments:
                flushed = cls._finalize_assistant_turn(current_turn, is_live=False)
                if flushed:
                    messages.append(flushed)
                current_turn = None
                messages.append(
                    {
                        "role": "user",
                        "text": display_text[:4000],
                        "attachments": step_attachments,
                        "ts": created_at,
                    }
                )
                active_step = "Thinking..."
            return (current_turn, active_step, detected_model)

        if stype == "PLANNER_RESPONSE":
            if current_turn is None:
                current_turn = cls._new_assistant_turn(created_at)
            elif created_at:
                current_turn["ts"] = created_at

            step_model = str(step.get("model") or "").strip()
            if step_model:
                detected_model = step_model

            tool_calls = step.get("tool_calls")
            has_tools = isinstance(tool_calls, list) and len(tool_calls) > 0
            clean_text = content.strip()[:8000] if isinstance(content, str) else ""

            if has_tools:
                current_turn["concluded"] = False
                if clean_text:
                    current_turn["segments"].append(
                        {"text": clean_text, "hasTools": True, "ts": created_at}
                    )
                    current_turn["steps"].append({"kind": "note", "text": clean_text[:600]})
                for call in tool_calls:
                    if not isinstance(call, dict):
                        continue
                    label = cls._summarize_tool_call(call)
                    if label:
                        current_turn["actionCount"] += 1
                        current_turn["steps"].append({"kind": "tool", "text": label})
                        active_step = label
            else:
                current_turn["concluded"] = True
                active_step = ""
                if clean_text:
                    current_turn["segments"].append(
                        {"text": clean_text, "hasTools": False, "ts": created_at}
                    )
        return (current_turn, active_step, detected_model)

    def _read_transcript_tail(
        self,
        conversation_id: str,
        is_running: bool = False,
        max_messages: int = 40,
    ) -> tuple[list[dict[str, Any]], str, str]:
        transcript_path = os.path.join(
            self._ag_dir,
            "brain",
            conversation_id,
            ".system_generated",
            "logs",
            "transcript.jsonl",
        )
        if not os.path.isfile(transcript_path):
            return ([], "", "")

        messages: list[dict[str, Any]] = []
        current_turn: dict[str, Any] | None = None
        active_step = ""
        detected_model = ""

        try:
            size = os.path.getsize(transcript_path)
            with open(transcript_path, "rb") as handle:
                if size > 524288:
                    handle.seek(size - 524288)
                    handle.readline()
                raw_lines = handle.read().decode("utf-8", errors="replace").splitlines()

            for line in raw_lines:
                if not line.strip():
                    continue
                try:
                    step = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(step, dict):
                    current_turn, active_step, detected_model = self._consume_transcript_step(
                        step,
                        messages,
                        current_turn,
                        active_step,
                        detected_model,
                    )
        except OSError:
            return ([], "", "")

        if current_turn is not None:
            is_live = bool(is_running and not current_turn["concluded"])
            flushed = self._finalize_assistant_turn(current_turn, is_live=is_live)
            if flushed:
                messages.append(flushed)

        trimmed = messages[-max_messages:]
        bounded_rev: list[dict[str, Any]] = []
        used_bytes = 0
        for item in reversed(trimmed):
            item_bytes = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
            if bounded_rev and used_bytes + item_bytes > MAX_TRANSCRIPT_TAIL_BYTES:
                break
            if item_bytes > MAX_TRANSCRIPT_TAIL_BYTES:
                clipped = dict(item)
                clipped["text"] = str(item.get("text") or "")[:2000]
                bounded_rev.append(clipped)
                break
            bounded_rev.append(item)
            used_bytes += item_bytes
        bounded_rev.reverse()

        return (bounded_rev, active_step, detected_model)

    @classmethod
    def _extract_user_turn(
        cls,
        raw_content: str,
        raw_media: Any = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        text = cls._extract_clean_user_text(raw_content)
        attachments: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        # 1. Native Antigravity Desktop media array (`[{"mime_type": "...", "uri": ".../.user_uploaded/media_..."}]`)
        if isinstance(raw_media, list):
            for item in raw_media:
                if not isinstance(item, dict):
                    continue
                uri = urllib.parse.unquote(str(item.get("uri") or "").replace("file://", "").strip())
                mid = os.path.basename(uri.replace("\\", "/"))
                if not MEDIA_FILENAME_RE.match(mid) or mid in seen_ids:
                    continue
                seen_ids.add(mid)
                _, ext = os.path.splitext(mid.lower())
                mime = str(
                    item.get("mime_type")
                    or KNOWN_MIME_BY_EXT.get(ext)
                    or mimetypes.guess_type(mid)[0]
                    or "application/octet-stream"
                )
                attachments.append(
                    {
                        "id": mid,
                        "name": mid,
                        "mimeType": mime,
                        "isImage": ext in PREVIEWABLE_IMAGE_EXTS,
                    }
                )

        # 2. Chrome Side Panel `[Attached: name](file:///.../.user_uploaded/media_...)` links
        if text:
            for disp_name, fpath in ATTACHED_LINK_RE.findall(text):
                mid = os.path.basename(urllib.parse.unquote(fpath.strip()))
                if not MEDIA_FILENAME_RE.match(mid) or mid in seen_ids:
                    continue
                seen_ids.add(mid)
                _, ext = os.path.splitext(mid.lower())
                mime = (
                    KNOWN_MIME_BY_EXT.get(ext)
                    or mimetypes.guess_type(mid)[0]
                    or "application/octet-stream"
                )
                attachments.append(
                    {
                        "id": mid,
                        "name": disp_name.strip() or mid,
                        "mimeType": mime,
                        "isImage": ext in PREVIEWABLE_IMAGE_EXTS,
                    }
                )
            text = ATTACHED_LINK_RE.sub("", text).strip()

        return (text, attachments)

    @staticmethod
    def _extract_clean_user_text(raw_content: str) -> str:
        match = USER_REQ_RE.search(raw_content)
        extracted = match.group(1).strip() if match else raw_content.strip()
        if extracted.startswith("[CONTINUITY HANDOFF") or ("<CONTEXT_SUMMARY>" in raw_content and not match):
            return ""
        extracted = re.sub(
            r"\s*<ATTACHMENT_INSTRUCTION>.*?</ATTACHMENT_INSTRUCTION>\s*",
            "\n\n",
            extracted,
            flags=re.DOTALL,
        ).strip()
        return AntigravityHubClient._strip_tab_header(extracted)

    @staticmethod
    def _strip_tab_header(text: str) -> str:
        if text.startswith("[Active Chrome Tab #"):
            parts = text.split("\n\n", 1)
            return parts[1].strip() if len(parts) == 2 else ""
        return text.strip()


class NativeMessagingPipe:
    """Framing codec for Chrome Native Messaging 32-bit little-endian length-prefixed stdio."""

    def __init__(self) -> None:
        self._write_lock = threading.Lock()
        if IS_WINDOWS:
            for stream in (sys.stdin, sys.stdout):
                try:
                    msvcrt.setmode(stream.fileno(), os.O_BINARY)
                except (OSError, AttributeError, io.UnsupportedOperation):
                    pass

    def send(self, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_HOST_TO_CHROME_BYTES:
            raise ValueError(
                f"Native Messaging frame ({len(encoded)} bytes) exceeds Chrome 1 MiB host-to-extension limit"
            )
        header = struct.pack("<I", len(encoded))
        with self._write_lock:
            sys.stdout.buffer.write(header)
            sys.stdout.buffer.write(encoded)
            sys.stdout.buffer.flush()

    def read_next(self) -> dict[str, Any] | None:
        header = self._read_exact(4)
        if len(header) < 4:
            return None
        (size,) = struct.unpack("<I", header)
        if size == 0 or size > MAX_CHROME_FRAME_BYTES:
            raise ValueError(f"Invalid Chrome Native Messaging frame size: {size}")
        raw = self._read_exact(size)
        if len(raw) < size:
            return None
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None

    @staticmethod
    def _read_exact(count: int) -> bytes:
        parts: list[bytes] = []
        remaining = count
        stream = sys.stdin.buffer
        while remaining > 0:
            chunk = stream.read(remaining)
            if not chunk:
                return b""
            parts.append(chunk)
            remaining -= len(chunk)
        return b"".join(parts)


class NativeBridgeBroker:
    """Multiplexes verified local MCP socket clients and Side Panel host RPCs."""

    def __init__(self, runtime_dir: str, ipc_endpoint: str | None = None) -> None:
        self._runtime_dir = runtime_dir
        default_home = os.path.expanduser("~")
        if ipc_endpoint:
            self._sock_path = ipc_endpoint
        elif IS_WINDOWS:
            self._sock_path = resolve_default_ipc_endpoint(default_home)
        else:
            self._sock_path = os.path.join(runtime_dir, "bridge.sock")
        self._lock_path = os.path.join(runtime_dir, "bridge.lock")
        self._broker_lock = CrossPlatformFileLock(self._lock_path)
        self._logger = RotatingAuditLogger(os.path.join(runtime_dir, "native-host.log"))
        self._kernel = create_kernel_inspector()
        self._codesign = CodeSignatureVerifier()
        self._guard = PeerSecurityGuard(
            policy_path=os.path.join(runtime_dir, "policy.json"),
            token_path=os.path.join(runtime_dir, "secret.token"),
            kernel=self._kernel,
            codesign=self._codesign,
        )
        self._hub_client = AntigravityHubClient(
            kernel=self._kernel,
            codesign=self._codesign,
            guard=self._guard,
        )
        self._chrome = NativeMessagingPipe()

        self._client_slots = threading.BoundedSemaphore(MAX_CONCURRENT_CLIENTS)
        self._action_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="ag-act")
        self._pending_lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._seq = 0

        self._srv_sock: Any = None
        self._sock_inode: int | None = None
        self._shutdown_lock = threading.Lock()
        self._stopping = False
        self._self_script_path = os.path.abspath(__file__)
        self._boot_script_sig = self._stat_self_script()

    def _stat_self_script(self) -> tuple[int, int]:
        try:
            st = os.stat(self._self_script_path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return (0, 0)

    def _acquire_broker_lock(self) -> bool:
        return self._broker_lock.acquire()

    def run(self) -> None:
        os.makedirs(self._runtime_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self._runtime_dir, 0o700)
        except OSError:
            pass

        if not self._acquire_broker_lock():
            self._logger.write("Another NativeBridgeBroker instance holds bridge.lock; exiting")
            return

        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, lambda *_: self.shutdown(0))
        signal.signal(signal.SIGINT, lambda *_: self.shutdown(0))

        srv, sock_inode = create_ipc_listener(self._sock_path)
        self._sock_inode = sock_inode
        self._srv_sock = srv
        self._logger.write(f"Native broker v{BROKER_VERSION} listening on {self._sock_path}")
        try:
            self._chrome.send({"type": "broker_hello", "version": BROKER_VERSION})
        except Exception:
            pass

        self._hub_client.warm_caches_async()
        threading.Thread(target=self._accept_loop, args=(srv,), daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()

        try:
            self._chrome_read_loop()
        except Exception as exc:
            self._logger.write(f"Chrome read loop terminated: {exc}")
        finally:
            self.shutdown(0)

    def shutdown(self, exit_code: int = 0) -> None:
        with self._shutdown_lock:
            if self._stopping:
                return
            self._stopping = True
        try:
            if self._srv_sock is not None:
                self._srv_sock.close()
        except OSError:
            pass
        try:
            if self._sock_inode is not None and os.stat(self._sock_path).st_ino == self._sock_inode:
                os.unlink(self._sock_path)
        except OSError:
            pass
        self._broker_lock.release()
        self._logger.write("Native broker exited cleanly")
        os._exit(exit_code)

    def _accept_loop(self, srv: socket.socket) -> None:
        while not self._stopping:
            try:
                conn, _ = srv.accept()
            except OSError:
                if self._stopping:
                    break
                continue

            if not self._client_slots.acquire(blocking=False):
                try:
                    self._send_socket_json(conn, {"type": "auth_err", "error": "Too many concurrent clients"})
                    conn.close()
                except OSError:
                    pass
                continue

            threading.Thread(target=self._serve_client, args=(conn,), daemon=True).start()

    @staticmethod
    def _parse_timeout_seconds(raw_timeout: Any) -> float:
        try:
            parsed = float(raw_timeout) if raw_timeout is not None else 45000.0
            if parsed != parsed:
                parsed = 45000.0
        except (TypeError, ValueError):
            parsed = 45000.0
        return max(1.0, min(parsed / 1000.0, 120.0))

    def _forward_client_action(
        self,
        conn: socket.socket,
        write_lock: threading.Lock,
        msg: dict[str, Any],
        release_inflight: Any,
    ) -> None:
        client_req_id = msg.get("id")
        timeout_s = self._parse_timeout_seconds(msg.get("timeoutMs"))

        with self._pending_lock:
            self._seq += 1
            internal_id = f"b_{self._seq}_{int(time.time() * 1000)}"
            timer = threading.Timer(timeout_s, self._expire_request, args=(internal_id, timeout_s))
            timer.daemon = True
            self._pending[internal_id] = {
                "conn": conn,
                "write_lock": write_lock,
                "client_req_id": client_req_id,
                "timer": timer,
                "on_done": release_inflight,
            }
            timer.start()

        action_name = msg["action"]
        req_params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        req_meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else None
        source_cid, source_title = self._hub_client.detect_active_browser_caller(
            action_name,
            req_params,
            req_meta,
        )
        try:
            self._chrome.send(
                {
                    "id": internal_id,
                    "action": action_name,
                    "params": req_params,
                    "sourceConversationId": source_cid,
                    "sourceConversationTitle": source_title,
                }
            )
        except Exception as send_exc:
            with self._pending_lock:
                failed_entry = self._pending.pop(internal_id, None)
            if failed_entry:
                failed_entry["timer"].cancel()
                failed_entry["on_done"]()
            self._send_socket_json(
                conn,
                {"type": "res", "id": client_req_id, "ok": False, "error": str(send_exc)},
                write_lock,
            )

    def _handle_client_frame(
        self,
        conn: socket.socket,
        write_lock: threading.Lock,
        snap: ProcessSnapshot,
        authenticated: bool,
        msg: dict[str, Any],
        try_acquire_inflight: Any,
        release_inflight: Any,
    ) -> tuple[bool, bool]:
        if not authenticated:
            if msg.get("type") != "auth":
                self._send_socket_json(conn, {"type": "auth_err", "error": "Expected auth frame"}, write_lock)
                return (False, True)
            tok_ok, tok_reason = self._guard.verify_token_and_recheck_birth(str(msg.get("token", "")), snap)
            if not tok_ok:
                self._logger.write(f"REJECTED auth pid={snap.pid}: {tok_reason}")
                self._send_socket_json(conn, {"type": "auth_err", "error": tok_reason}, write_lock)
                return (False, True)
            conn.settimeout(None)
            self._logger.write(f"Accepted verified client pid={snap.pid} ppid={snap.ppid}")
            self._send_socket_json(conn, {"type": "auth_ok", "pid": os.getpid()}, write_lock)
            return (True, False)

        if msg.get("type") == "ping":
            self._send_socket_json(conn, {"type": "pong", "ts": int(time.time() * 1000)}, write_lock)
            return (True, False)

        if msg.get("type") == "req" and isinstance(msg.get("action"), str):
            if not try_acquire_inflight():
                self._send_socket_json(
                    conn,
                    {
                        "type": "res",
                        "id": msg.get("id"),
                        "ok": False,
                        "error": "Too many concurrent in-flight requests",
                    },
                    write_lock,
                )
                return (True, False)
            self._action_pool.submit(
                self._forward_client_action,
                conn,
                write_lock,
                msg,
                release_inflight,
            )
        return (True, False)

    def _serve_client(self, conn: socket.socket) -> None:
        write_lock = threading.Lock()
        peer_pid = -1
        inflight_count = 0
        inflight_lock = threading.Lock()

        def try_acquire_inflight() -> bool:
            nonlocal inflight_count
            with inflight_lock:
                if inflight_count >= MAX_INFLIGHT_PER_CLIENT:
                    return False
                inflight_count += 1
                return True

        def release_inflight() -> None:
            nonlocal inflight_count
            with inflight_lock:
                inflight_count = max(0, inflight_count - 1)

        try:
            ok, reason, snap = self._guard.verify_socket_peer(conn)
            peer_pid = snap.pid if snap else -1
            if not ok or snap is None:
                self._logger.write(f"REJECTED peer pid={peer_pid}: {reason}")
                self._send_socket_json(
                    conn,
                    {"type": "auth_err", "error": f"Peer verification failed: {reason}"},
                    write_lock,
                )
                return

            conn.settimeout(3.0)
            buf = b""
            authenticated = False

            while not self._stopping:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_SOCKET_LINE_BYTES:
                    self._logger.write(f"Client buffer limit exceeded (pid={peer_pid})")
                    break

                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        return
                    if not isinstance(msg, dict):
                        return
                    authenticated, should_close = self._handle_client_frame(
                        conn,
                        write_lock,
                        snap,
                        authenticated,
                        msg,
                        try_acquire_inflight,
                        release_inflight,
                    )
                    if should_close:
                        return
        except socket.timeout:
            self._logger.write(f"Client handshake timed out (pid={peer_pid})")
        except Exception as exc:
            self._logger.write(f"Client session error (pid={peer_pid}): {exc}")
        finally:
            with self._pending_lock:
                stale_ids = [k for k, v in self._pending.items() if v["conn"] is conn]
                for k in stale_ids:
                    entry = self._pending.pop(k, None)
                    if entry:
                        entry["timer"].cancel()
            try:
                conn.close()
            except OSError:
                pass
            self._client_slots.release()

    def _expire_request(self, internal_id: str, timeout_s: float) -> None:
        with self._pending_lock:
            entry = self._pending.pop(internal_id, None)
        if entry is None:
            return
        entry["on_done"]()
        self._send_socket_json(
            entry["conn"],
            {
                "type": "res",
                "id": entry["client_req_id"],
                "ok": False,
                "error": f"Chrome extension timed out after {int(timeout_s * 1000)}ms",
            },
            entry["write_lock"],
        )

    def _handle_extension_host_rpc(self, msg: dict[str, Any]) -> None:
        req_id = str(msg.get("id") or "")
        method = str(msg.get("method") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if not req_id or not method:
            return
        try:
            result = self._hub_client.dispatch(method, params)
            self._chrome.send({"type": "host_res", "id": req_id, "ok": True, "result": result})
        except Exception as exc:
            try:
                self._chrome.send(
                    {
                        "type": "host_res",
                        "id": req_id,
                        "ok": False,
                        "error": str(exc)[:2000],
                    }
                )
            except Exception:
                pass

    def _chrome_read_loop(self) -> None:
        while not self._stopping:
            msg = self._chrome.read_next()
            if msg is None:
                break
            if msg.get("type") == "pong":
                continue

            if msg.get("type") == "host_req":
                threading.Thread(
                    target=self._handle_extension_host_rpc,
                    args=(msg,),
                    daemon=True,
                ).start()
                continue

            internal_id = msg.get("id")
            if not isinstance(internal_id, str):
                continue
            with self._pending_lock:
                entry = self._pending.pop(internal_id, None)
            if entry is None:
                continue
            entry["timer"].cancel()
            entry["on_done"]()
            self._send_socket_json(
                entry["conn"],
                {
                    "type": "res",
                    "id": entry["client_req_id"],
                    "ok": bool(msg.get("ok")),
                    "result": msg.get("result"),
                    "error": msg.get("error"),
                },
                entry["write_lock"],
            )

    def _heartbeat_loop(self) -> None:
        ticks = 0
        while not self._stopping:
            time.sleep(5)
            if self._stopping:
                break
            ticks += 1
            if self._boot_script_sig != (0, 0):
                cur_sig = self._stat_self_script()
                if cur_sig != (0, 0) and cur_sig != self._boot_script_sig:
                    with self._pending_lock:
                        busy = len(self._pending) > 0
                    if not busy:
                        self._logger.write("Detected updated native-host.py on disk; restarting broker")
                        self.shutdown(0)
                        return
            if ticks >= 5:
                ticks = 0
                try:
                    self._chrome.send({"type": "ping", "ts": int(time.time() * 1000)})
                except Exception:
                    self.shutdown(0)

    @staticmethod
    def _send_socket_json(
        conn: socket.socket,
        payload: dict[str, Any],
        lock: threading.Lock | None = None,
    ) -> None:
        frame = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            if lock is not None:
                with lock:
                    conn.sendall(frame)
            else:
                conn.sendall(frame)
        except OSError:
            pass


def main() -> None:
    runtime_dir = os.path.join(os.path.expanduser("~"), ".gemini", "chrome-bridge")
    broker = NativeBridgeBroker(runtime_dir)
    broker.run()


if __name__ == "__main__":
    main()
