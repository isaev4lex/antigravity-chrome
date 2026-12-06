#!/usr/bin/env python3
"""
Antigravity PreInvocation Hook for Chrome Side Panel User Messages & Media Uploads.

When the user sends a prompt or media attachment(s) from the Chrome Side Panel into
an Antigravity conversation, native-host.py stores uploaded media atomically under
~/.gemini/antigravity/brain/<conversationId>/.user_uploaded/ and queues the message
metadata in ~/.gemini/chrome-bridge/pending-messages/<conversationId>/.

On the resulting PreInvocation event, this hook atomically claims and removes any
queued item(s) for `conversationId`, injects a native `userMessage` bubble (with
clickable `file://` attachment links when present), and attaches an invisible-in-UI
`systemMessage` (`metadata.user_markdown = ""`) instructing the model to inspect
uploaded files via `read_file`.

Security properties (OWASP Top 10):
- Strict UUID regex validation on conversationId (blocks path traversal).
- Verifies uploaded paths reside strictly inside `brain/<conversationId>/.user_uploaded/`.
- Refuses symlinks on queue directory and files.
- Atomic rename-before-read guarantees exactly-once delivery.
- Automatic TTL expiry (120s) prevents stale message injection.
- O(1) single-stat fast path (~1ms) when no message is queued.

License: Apache-2.0
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
import urllib.parse

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
MEDIA_FILENAME_RE = re.compile(r"^media_[0-9]{10,16}_[0-9a-f]{6,16}\.[a-z0-9]{1,16}$")
MESSAGE_TTL_SECONDS = 120.0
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


def main() -> None:
    payload = _load_stdin_json()
    cid = str(payload.get("conversationId") or payload.get("conversation_id") or "").strip()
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


if __name__ == "__main__":
    main()
