#!/usr/bin/env python3
"""
Antigravity Lifecycle Hook (`PreInvocation` & `PreToolUse`) for Chrome Bridge.

1. `PreInvocation` (Side Panel User Messages & Media Uploads):
   Atomically claims queued Side Panel prompts/attachments from
   `~/.gemini/chrome-bridge/pending-messages/<conversationId>/` and injects a visible
   `userMessage` bubble plus attachment `read_file` instructions.
2. `PreToolUse` (Deterministic 1:1 Caller Conversation Attribution):
   Before `call_mcp_tool` (targeting `chrome-bridge_local_chrome`) or any direct `chrome_*`
   MCP tool executes, atomically writes a short-lived `0600` caller ticket under
   `~/.gemini/chrome-bridge/caller-tickets/` carrying the authoritative `conversationId`
   supplied by `language_server`, eliminating cross-conversation transcript-flush races.

Security properties (OWASP Top 10):
- Strict UUID regex validation on conversationId (blocks path traversal).
- Verifies uploaded paths reside strictly inside `brain/<conversationId>/.user_uploaded/`.
- Refuses symlinks and foreign-UID directories/files on both queues.
- Atomic `O_CREAT | O_EXCL` write + `os.replace` guarantees race-free delivery.
- Automatic TTL expiry (120s messages, 30s caller tickets) prevents stale state buildup.

License: Apache-2.0
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Any

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
MEDIA_FILENAME_RE = re.compile(r"^media_[0-9]{10,16}_[0-9a-f]{6,16}\.[a-z0-9]{1,16}$")
MESSAGE_TTL_SECONDS = 120.0
CALLER_TICKET_TTL_SECONDS = 30.0
MAX_USER_MESSAGE_CHARS = 32000


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _load_stdin_json() -> dict[str, Any]:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return {}
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _owned_by_current_user(st: os.stat_result) -> bool:
    getuid = getattr(os, "getuid", None)
    return True if getuid is None else (st.st_uid == getuid())


def _is_safe_regular_dir(path: str) -> bool:
    try:
        if os.path.islink(path):
            return False
        st = os.lstat(path)
        return os.path.isdir(path) and _owned_by_current_user(st)
    except OSError:
        return False


def _ensure_safe_private_dir(path: str) -> bool:
    try:
        if os.path.islink(path):
            return False
        os.makedirs(path, mode=0o700, exist_ok=True)
        return _is_safe_regular_dir(path)
    except OSError:
        return False


STRING_ARG_KEYS: frozenset[str] = frozenset(
    {
        "ServerName",
        "ToolName",
        "button",
        "expression",
        "expressionFile",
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


def _decode_dict(raw: Any, *, nested_parsed: bool = False) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return _decode_dict(parsed, nested_parsed=True)
            return {}
        except Exception:
            return {}
    if not isinstance(raw, dict):
        return {}
    if nested_parsed:
        return dict(raw)
    out: dict[str, Any] = {}
    for key, val in raw.items():
        if isinstance(val, str):
            stripped = val.strip()
            is_quoted_json_str = len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"'
            can_parse = is_quoted_json_str or (
                key not in STRING_ARG_KEYS
                and bool(stripped)
                and (
                    stripped[0] in ("{", "[")
                    or stripped in ("true", "false", "null")
                    or stripped.lstrip("-").isdigit()
                )
            )
            if can_parse:
                try:
                    out[key] = json.loads(stripped)
                    continue
                except Exception:
                    pass
        out[key] = val
    return out


def _extract_chrome_pre_tool_call(
    payload: dict[str, Any],
) -> tuple[str, dict[str, Any], str] | None:
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        raw_name = str(tool_call.get("name") or "").strip()
        raw_args = _decode_dict(tool_call.get("args") or tool_call.get("arguments"))
        call_id = str(tool_call.get("id") or "").strip()
    else:
        raw_name = str(payload.get("toolName") or payload.get("tool_name") or "").strip()
        raw_args = _decode_dict(payload.get("toolInput") or payload.get("tool_input"))
        call_id = str(payload.get("toolCallId") or "").strip()

    if not raw_name:
        return None

    if raw_name == "call_mcp_tool":
        if raw_args.get("ServerName") != "chrome-bridge_local_chrome":
            return None
        target_tool = str(raw_args.get("ToolName") or "").strip()
        if not target_tool.startswith("chrome_"):
            return None
        return (target_tool, _decode_dict(raw_args.get("Arguments"), nested_parsed=isinstance(raw_args.get("Arguments"), dict)), call_id)

    if "chrome_" in raw_name:
        target_tool = raw_name[raw_name.find("chrome_") :]
        return (target_tool, raw_args, call_id)

    return None


def _prune_stale_tickets(tickets_dir: str, now: float) -> None:
    try:
        for entry in os.scandir(tickets_dir):
            if entry.name.startswith(".") or not entry.name.endswith(".json"):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
                if (now - st.st_mtime) > CALLER_TICKET_TTL_SECONDS:
                    os.unlink(entry.path)
            except OSError:
                continue
    except OSError:
        pass


def _record_pre_tool_caller_ticket(conversation_id: str, payload: dict[str, Any]) -> None:
    extracted = _extract_chrome_pre_tool_call(payload)
    if extracted is None:
        return
    tool_name, tool_args, tool_call_id = extracted

    home = os.path.expanduser("~")
    gemini_dir = os.path.join(home, ".gemini")
    runtime_dir = os.path.join(gemini_dir, "chrome-bridge")
    tickets_dir = os.path.join(runtime_dir, "caller-tickets")
    if (
        not _ensure_safe_private_dir(gemini_dir)
        or not _ensure_safe_private_dir(runtime_dir)
        or not _ensure_safe_private_dir(tickets_dir)
    ):
        return

    now = time.time()
    _prune_stale_tickets(tickets_dir, now)

    nonce = secrets.token_hex(6)
    pid = os.getpid()
    ts_ns = time.time_ns()
    tmp_path = os.path.join(tickets_dir, f".tmp_{pid}_{nonce}.json")
    final_path = os.path.join(tickets_dir, f"{ts_ns:020d}_{pid}_{nonce}.json")
    ticket = {
        "ts": now,
        "conversationId": conversation_id,
        "stepIdx": payload.get("stepIdx"),
        "toolCallId": tool_call_id,
        "toolName": tool_name,
        "args": tool_args,
    }
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(ticket, fh, separators=(",", ":"))
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, final_path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _sanitize_attachments(conversation_id: str, raw_list: Any) -> list[dict[str, str]]:
    if not isinstance(raw_list, list) or not raw_list:
        return []
    expected_dir = os.path.realpath(
        os.path.join(
            os.path.expanduser("~"),
            ".gemini",
            "antigravity",
            "brain",
            conversation_id,
            ".user_uploaded",
        )
    )
    safe: list[dict[str, str]] = []
    for raw in raw_list[:8]:
        if not isinstance(raw, dict):
            continue
        media_id = str(raw.get("id") or "").strip()
        if not MEDIA_FILENAME_RE.match(media_id):
            continue
        candidate_path = os.path.join(expected_dir, media_id)
        try:
            if os.path.islink(candidate_path) or not os.path.isfile(candidate_path):
                continue
            resolved = os.path.realpath(candidate_path)
            if os.path.dirname(resolved) != expected_dir:
                continue
        except OSError:
            continue

        raw_name = str(raw.get("name") or media_id).strip()
        clean_name = re.sub(r"[\[\]\r\n\t()]", "_", raw_name)[:80] or media_id
        mime_type = str(raw.get("mimeType") or "application/octet-stream").strip()[:80]
        safe.append(
            {
                "id": media_id,
                "name": clean_name,
                "mimeType": mime_type,
                "path": resolved,
            }
        )
    return safe


def _consume_queued_messages(conversation_id: str) -> list[dict[str, Any]]:
    queue_root = os.path.join(
        os.path.expanduser("~"),
        ".gemini",
        "chrome-bridge",
        "pending-messages",
    )
    conv_dir = os.path.join(queue_root, conversation_id)

    if not _is_safe_regular_dir(conv_dir):
        return []

    try:
        entries = sorted(
            name
            for name in os.listdir(conv_dir)
            if name.endswith(".json") and not name.startswith(".")
        )
    except OSError:
        return []

    now = time.time()
    claimed_items: list[dict[str, Any]] = []
    pid = os.getpid()

    for name in entries:
        src = os.path.join(conv_dir, name)
        claimed = os.path.join(conv_dir, f".claimed.{pid}.{name}")
        try:
            if os.path.islink(src):
                continue
            os.replace(src, claimed)
        except OSError:
            continue

        try:
            st = os.lstat(claimed)
            if not _owned_by_current_user(st):
                continue
            with open(claimed, "r", encoding="utf-8") as fh:
                item = json.load(fh)
            if not isinstance(item, dict):
                continue
            ts = float(item.get("ts") or 0.0)
            if ts > 0 and (now - ts) > MESSAGE_TTL_SECONDS:
                continue
            text = str(item.get("text") or "").strip()
            attachments = _sanitize_attachments(conversation_id, item.get("attachments"))
            if not text and not attachments:
                continue
            claimed_items.append(
                {
                    "text": text[:MAX_USER_MESSAGE_CHARS],
                    "attachments": attachments,
                }
            )
        except Exception:
            continue
        finally:
            try:
                os.unlink(claimed)
            except OSError:
                pass

    try:
        if not os.listdir(conv_dir):
            os.rmdir(conv_dir)
    except OSError:
        pass

    return claimed_items


def _handle_pre_invocation(cid: str) -> None:
    if not UUID_RE.match(cid):
        _emit({})
        return

    items = _consume_queued_messages(cid)
    if not items:
        _emit({})
        return

    inject_steps: list[dict[str, Any]] = []
    for item in items:
        text = item["text"]
        attachments = item["attachments"]
        links_block = "\n".join(
            f"[Attached: {att['name']}]({Path(att['path']).as_uri()})"
            for att in attachments
        )
        if text and links_block:
            user_msg = f"{text}\n\n{links_block}"
        elif links_block:
            user_msg = links_block
        else:
            user_msg = text

        inject_steps.append({"userMessage": user_msg})

        if attachments:
            att_lines = "\n".join(
                f"- {att['mimeType']}: {att['path']} ({att['name']})" for att in attachments
            )
            sys_hint = (
                f"The user uploaded {len(attachments)} file(s) with this message:\n"
                f"{att_lines}\n"
                "Immediately call read_file on each image/PDF/audio/video/text file path above (or inspect Office/archive/binary containers via python) before responding."
            )
            inject_steps.append(
                {
                    "systemMessage": {
                        "systemMessage": sys_hint,
                        "metadata": {"user_markdown": ""},
                    }
                }
            )

    _emit({"injectSteps": inject_steps})


def main() -> None:
    payload = _load_stdin_json()
    cid = str(payload.get("conversationId") or payload.get("conversation_id") or "").strip()
    event_name = str(payload.get("hookEventName") or "").strip()

    if event_name == "PreToolUse" or "toolCall" in payload:
        if UUID_RE.match(cid):
            _record_pre_tool_caller_ticket(cid, payload)
        _emit({"decision": "allow"})
        return

    _handle_pre_invocation(cid)


if __name__ == "__main__":
    main()
