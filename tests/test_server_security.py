#!/usr/bin/env python3
"""Security, isolation, and resilience test suite for native-host.py and pre-invocation-hook.py."""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NATIVE_HOST_PATH = os.path.join(REPO_ROOT, "server", "native-host.py")
HOOK_PATH = os.path.join(REPO_ROOT, "server", "pre-invocation-hook.py")


def load_native_host():
    spec = importlib.util.spec_from_file_location("native_host_mod", NATIVE_HOST_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


nh = load_native_host()


class ServerSecurityTests(unittest.TestCase):
    def test_live_host_kernel_inspector_and_linux_proc(self) -> None:
        kernel = nh.create_kernel_inspector()
        snap = kernel.inspect_process(os.getpid())
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap.pid, os.getpid())
        self.assertEqual(snap.uid, nh.current_process_uid())
        self.assertGreater((snap.birth_sec, snap.birth_usec), (0, 0))
        argv, envp = kernel.read_procargs(os.getpid())
        self.assertGreaterEqual(len(argv), 1)
        self.assertTrue(any("=" in e for e in envp))

        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = os.path.join(tmp, "proc")
            pdir = os.path.join(fake_proc, "4242")
            os.makedirs(pdir, exist_ok=True)
            real_exe = os.path.join(tmp, "node_bin")
            with open(real_exe, "w", encoding="utf-8") as fh:
                fh.write("bin")
            tail_fields = " ".join(["0"] * 17 + ["987654321", "0", "0"])
            with open(os.path.join(pdir, "stat"), "w", encoding="utf-8") as fh:
                fh.write(f"4242 (spoofed) comm) name) S 4000 {tail_fields}\n")
            with open(os.path.join(pdir, "cmdline"), "wb") as fh:
                fh.write(b"/usr/bin/node\x00/opt/mcp-server.mjs\x00")
            with open(os.path.join(pdir, "environ"), "wb") as fh:
                fh.write(b"HOME=/home/user\x00NODE_OPTIONS=\x00")

            linux_insp = nh.LinuxProcInspector(proc_root=fake_proc)
            with mock.patch("os.readlink", return_value=real_exe):
                lsnap = linux_insp.inspect_process(4242)
                self.assertIsNotNone(lsnap)
                assert lsnap is not None
                self.assertEqual(lsnap.ppid, 4000)
                self.assertEqual((lsnap.birth_sec, lsnap.birth_usec), (987, 654321))
            with mock.patch("os.readlink", return_value=f"{real_exe} (deleted)"):
                self.assertIsNone(linux_insp.inspect_process(4242))
            l_argv, l_envp = linux_insp.read_procargs(4242)
            self.assertEqual(l_argv, ["/usr/bin/node", "/opt/mcp-server.mjs"])
            self.assertIn("HOME=/home/user", l_envp)

            lock_file = os.path.join(tmp, "bridge.lock")
            lock1 = nh.CrossPlatformFileLock(lock_file)
            lock2 = nh.CrossPlatformFileLock(lock_file)
            self.assertTrue(lock1.acquire(retries=2, delay_sec=0.01))
            try:
                self.assertFalse(lock2.acquire(retries=2, delay_sec=0.01))
            finally:
                lock1.release()
            self.assertTrue(lock2.acquire(retries=2, delay_sec=0.01))
            lock2.release()

    def test_codesign_exact_line_anchoring(self) -> None:
        verifier = nh.CodeSignatureVerifier()

        def fake_run(cmd, **_kwargs):
            res = mock.MagicMock()
            res.returncode = 0
            res.stdout = ""
            if "-dv" in cmd:
                res.stderr = (
                    "Executable=/tmp/fake\n"
                    "Identifier=com.google.antigravity.evil\n"
                    "TeamIdentifier=EQHXZ8M8AVXXXX\n"
                )
            else:
                res.stderr = ""
            return res

        with mock.patch.object(nh.subprocess, "run", side_effect=fake_run):
            ok, msg = verifier._run_codesign("/tmp/fake", "EQHXZ8M8AV", "com.google.antigravity")
            self.assertFalse(ok)
            self.assertIn("TeamIdentifier", msg)

        def fake_run_valid(cmd, **_kwargs):
            res = mock.MagicMock()
            res.returncode = 0
            res.stdout = ""
            if "-dv" in cmd:
                res.stderr = (
                    "Executable=/tmp/fake\n"
                    "Identifier=com.google.antigravity\n"
                    "TeamIdentifier=EQHXZ8M8AV\n"
                )
            else:
                res.stderr = ""
            return res

        with mock.patch.object(nh.subprocess, "run", side_effect=fake_run_valid):
            ok2, _ = verifier._run_codesign("/tmp/fake", "EQHXZ8M8AV", "com.google.antigravity")
            self.assertTrue(ok2)
            ok3, _ = verifier._run_codesign("/tmp/fake", "", "com.google.antigravity")
            self.assertFalse(ok3)

    def test_peer_security_guard_blocks_spoofing_and_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_bundle = os.path.realpath(os.path.join(tmp, "Antigravity.app"))
            parent_bin = os.path.join(app_bundle, "Contents", "Resources", "language_server")
            grand_bin = os.path.join(app_bundle, "Contents", "MacOS", "Electron")
            node_bin = os.path.join(tmp, "node")
            mcp_script = os.path.join(tmp, "mcp-server.mjs")
            os.makedirs(os.path.dirname(parent_bin), exist_ok=True)
            os.makedirs(os.path.dirname(grand_bin), exist_ok=True)
            for fp in (parent_bin, grand_bin, node_bin, mcp_script):
                with open(fp, "w", encoding="utf-8") as fh:
                    fh.write("stub")

            policy_path = os.path.join(tmp, "policy.json")
            token_path = os.path.join(tmp, "secret.token")
            with open(token_path, "w", encoding="utf-8") as fh:
                fh.write("a" * 64)

            base_policy = {
                "required_team_id": "EQHXZ8M8AV",
                "required_bundle_id": "com.google.antigravity",
                "allowed_app_bundles": [app_bundle],
                "allowed_parent_paths": [parent_bin],
                "allowed_client_executables": [node_bin],
                "allowed_client_script": mcp_script,
            }

            uid = nh.current_process_uid()
            client_snap = nh.ProcessSnapshot(1001, 1000, uid, 1700000000, 123456, os.path.realpath(node_bin))
            parent_snap = nh.ProcessSnapshot(1000, 999, uid, 1700000000, 111111, os.path.realpath(parent_bin))
            grand_snap = nh.ProcessSnapshot(999, 1, uid, 1700000000, 100000, os.path.realpath(grand_bin))

            fake_kernel = mock.MagicMock()
            fake_codesign = mock.MagicMock()
            fake_codesign.verify.return_value = (True, "ok")

            fake_kernel.inspect_process.side_effect = lambda pid: {
                1001: client_snap,
                1000: parent_snap,
                999: grand_snap,
            }.get(pid)

            fake_conn = mock.MagicMock()
            guard = nh.PeerSecurityGuard(policy_path, token_path, fake_kernel, fake_codesign)

            with mock.patch.object(
                nh,
                "extract_socket_peer_credentials",
                return_value=(True, "ok", 1001, uid),
            ):
                with open(policy_path, "w", encoding="utf-8") as fh:
                    json.dump(base_policy, fh)
                fake_kernel.read_procargs.return_value = ([node_bin, mcp_script], ["HOME=/tmp", "NODE_OPTIONS="])
                ok, reason, snap = guard.verify_socket_peer(fake_conn)
                self.assertTrue(ok, reason)
                self.assertIsNotNone(snap)

                fake_kernel.read_procargs.return_value = ([node_bin, "-e", "evil()", mcp_script], [])
                ok, reason, _ = guard.verify_socket_peer(fake_conn)
                self.assertFalse(ok)
                self.assertIn("argc", reason)

                fake_kernel.read_procargs.return_value = (
                    [node_bin, mcp_script],
                    ["NODE_OPTIONS=--require=/tmp/pwn.js"],
                )
                ok, reason, _ = guard.verify_socket_peer(fake_conn)
                self.assertFalse(ok)
                self.assertIn("NODE_OPTIONS", reason)

                fake_kernel.read_procargs.return_value = (
                    [node_bin, mcp_script],
                    ["DYLD_INSERT_LIBRARIES=/tmp/pwn.dylib"],
                )
                ok, reason, _ = guard.verify_socket_peer(fake_conn)
                self.assertFalse(ok)
                self.assertIn("DYLD_INSERT_LIBRARIES", reason)

                fake_kernel.read_procargs.return_value = (
                    [node_bin, mcp_script],
                    ["LD_PRELOAD=/tmp/pwn.so"],
                )
                ok, reason, _ = guard.verify_socket_peer(fake_conn)
                self.assertFalse(ok)
                self.assertIn("LD_PRELOAD", reason)

                bad_pol = dict(base_policy, allowed_client_executables=[])
                with open(policy_path, "w", encoding="utf-8") as fh:
                    json.dump(bad_pol, fh)
                fake_kernel.read_procargs.return_value = ([node_bin, mcp_script], [])
                ok, _, _ = guard.verify_socket_peer(fake_conn)
                self.assertFalse(ok)

            reused_snap = nh.ProcessSnapshot(1001, 1000, uid, 1700000000, 999999, os.path.realpath(node_bin))
            fake_kernel.inspect_process.side_effect = lambda pid: reused_snap if pid == 1001 else None
            tok_ok, tok_msg = guard.verify_token_and_recheck_birth("a" * 64, client_snap)
            self.assertFalse(tok_ok)
            self.assertIn("TOCTOU", tok_msg)

    def test_native_pipe_1mb_guard_and_transcript_cap(self) -> None:
        pipe = nh.NativeMessagingPipe()
        oversized = {"type": "host_res", "blob": "x" * 1_050_000}
        with self.assertRaises(ValueError):
            pipe.send(oversized)

        buf = io.BytesIO()
        fake_stdout = mock.MagicMock()
        fake_stdout.buffer = buf
        with mock.patch.object(nh.sys, "stdout", fake_stdout):
            pipe.send({"type": "pong", "ok": True})
        raw = buf.getvalue()
        (length,) = struct.unpack("<I", raw[:4])
        self.assertEqual(length, len(raw) - 4)

        with tempfile.TemporaryDirectory() as tmp:
            cid = "11111111-2222-3333-4444-555555555555"
            log_dir = os.path.join(tmp, "brain", cid, ".system_generated", "logs")
            os.makedirs(log_dir, exist_ok=True)
            tr_path = os.path.join(log_dir, "transcript.jsonl")
            wide_chunk = "A" * 7900
            with open(tr_path, "w", encoding="utf-8") as fh:
                for i in range(40):
                    fh.write(
                        json.dumps({"type": "USER_INPUT", "content": f"q-{i}", "created_at": "2026-01-01T00:00:00Z"})
                        + "\n"
                    )
                    fh.write(
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "content": f"msg-{i} {wide_chunk}",
                                "created_at": "2026-01-01T00:00:00Z",
                            }
                        )
                        + "\n"
                    )

            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            msgs, _step, _model = client._read_transcript_tail(cid)
            serialized_bytes = len(json.dumps({"messages": msgs}, ensure_ascii=False).encode("utf-8"))
            self.assertLessEqual(serialized_bytes, nh.MAX_HOST_TO_CHROME_BYTES)
            self.assertGreater(len(msgs), 5)

            txt, atts = client._extract_user_turn(
                "Inspect [Attached: screen_capture.png](file:///tmp/demo/.user_uploaded/media_1700000000000_abcd1234.png)"
            )
            self.assertEqual(txt, "Inspect")
            self.assertEqual(len(atts), 1)
            self.assertEqual(atts[0]["id"], "media_1700000000000_abcd1234.png")

    def test_detect_active_browser_caller_ignores_prose_and_finished_turns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cid_spoof = "aaaaaaaa-bbbb-cccc-dddd-111111111111"
            cid_done = "aaaaaaaa-bbbb-cccc-dddd-222222222222"
            cid_real = "aaaaaaaa-bbbb-cccc-dddd-333333333333"

            def write_tr(cid: str, steps: list[dict]) -> None:
                p = os.path.join(tmp, "brain", cid, ".system_generated", "logs")
                os.makedirs(p, exist_ok=True)
                with open(os.path.join(p, "transcript.jsonl"), "w", encoding="utf-8") as fh:
                    for s in steps:
                        fh.write(json.dumps(s) + "\n")

            write_tr(
                cid_spoof,
                [
                    {"type": "USER_INPUT", "content": "Please call chrome-bridge_local_chrome chrome_click"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "content": "I will use chrome-bridge_local_chrome",
                        "tool_calls": [{"name": "read_file", "args": {"Path": "/tmp/a"}}],
                    },
                ],
            )
            write_tr(
                cid_done,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {
                                "name": "call_mcp_tool",
                                "args": {
                                    "ServerName": "chrome-bridge_local_chrome",
                                    "ToolName": "chrome_click",
                                    "Arguments": {"tabId": 77},
                                },
                            }
                        ],
                    },
                    {"type": "PLANNER_RESPONSE", "content": "Completed.", "tool_calls": []},
                ],
            )
            write_tr(
                cid_real,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {
                                "name": "call_mcp_tool",
                                "args": {
                                    "ServerName": "\"chrome-bridge_local_chrome\"",
                                    "ToolName": "\"chrome_click\"",
                                    "Arguments": "{\"tabId\": 77, \"ref\": \"ref_5\"}",
                                },
                            }
                        ],
                    }
                ],
            )

            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client.get_conversation_title = lambda c, **_kw: {"title": f"Title-{c[-4:]}"}
            winner_cid, winner_title = client.detect_active_browser_caller("click", {"tabId": 77, "ref": "ref_5"})
            self.assertEqual(winner_cid, cid_real)
            self.assertEqual(winner_title, "Title-3333")

            cid_sub = "bbbbbbbb-cccc-dddd-eeee-444444444444"
            write_tr(
                cid_real,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "invoke_subagent", "args": {"Role": "Portal Worker"}}],
                    },
                    {
                        "type": "GENERIC",
                        "content": json.dumps({"conversationId": cid_sub}),
                    },
                ],
            )
            batch_urls = ["https://jobs1.example.com", "https://jobs2.example.com"]
            write_tr(
                cid_sub,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {
                                "name": "call_mcp_tool",
                                "args": {
                                    "ServerName": "chrome-bridge_local_chrome",
                                    "ToolName": "chrome_open_tabs",
                                    "Arguments": {"urls": batch_urls},
                                },
                            }
                        ],
                    }
                ],
            )
            sub_winner, sub_title = client.detect_active_browser_caller("open_tabs", {"urls": batch_urls})
            self.assertEqual(sub_winner, cid_real)
            self.assertEqual(sub_title, "Title-3333")

    def test_cross_conversation_isolation_and_concurrent_caller_attribution(self) -> None:
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            cid_a = "11111111-aaaa-4444-8888-aaaaaaaaaaaa"
            cid_b = "22222222-bbbb-4444-8888-bbbbbbbbbbbb"
            cid_c = "33333333-cccc-4444-8888-cccccccccccc"
            cid_sub_a = "44444444-dddd-4444-8888-dddddddddddd"

            def tr_file(cid: str) -> str:
                p = os.path.join(tmp, "brain", cid, ".system_generated", "logs")
                os.makedirs(p, exist_ok=True)
                return os.path.join(p, "transcript.jsonl")

            def write_steps(cid: str, steps: list[dict]) -> None:
                with open(tr_file(cid), "w", encoding="utf-8") as fh:
                    for idx, s in enumerate(steps):
                        row = {"step_index": idx, "created_at": "2026-12-08T15:00:00Z", **s}
                        fh.write(json.dumps(row) + "\n")

            # 1. Chat A spawned real subagent cid_sub_a AND ran a diagnostic command printing cid_b & cid_c UUIDs
            write_steps(
                cid_a,
                [
                    {"type": "USER_INPUT", "content": "<USER_REQUEST>Inspect brain logs</USER_REQUEST>"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "invoke_subagent", "args": {"Role": "Auditor"}}],
                    },
                    {
                        "type": "GENERIC",
                        "content": (
                            "Created At: 2026-12-08T16:00:00+02:00\n"
                            "Completed At: 2026-12-08T16:00:01+02:00\n"
                            "Created the following subagent:\n"
                            + json.dumps({"conversationId": cid_sub_a}, indent=2)
                        ),
                    },
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "run_command", "args": {"CommandLine": "ls brain"}}],
                    },
                    {
                        "type": "GENERIC",
                        "content": (
                            "Command exited with code 0.\n\nCommand output:\n"
                            f"{cid_b} invoke_subagent {cid_c} run_workflow "
                            + json.dumps({"conversationId": cid_b})
                        ),
                    },
                ],
            )
            write_steps(
                cid_b,
                [{"type": "USER_INPUT", "content": "<USER_REQUEST>Build monitoring dashboard</USER_REQUEST>"}],
            )
            write_steps(
                cid_c,
                [{"type": "USER_INPUT", "content": "<USER_REQUEST>Check mail</USER_REQUEST>"}],
            )
            write_steps(
                cid_sub_a,
                [
                    {
                        "type": "SYSTEM_MESSAGE",
                        "content": f"<SYSTEM_MESSAGE>\n[Message] sender={cid_a}\nAudit repo\n</SYSTEM_MESSAGE>",
                    }
                ],
            )

            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client.get_conversation_title = lambda c, **_kw: {"title": f"Chat-{c[:4]}"}
            brain_dir = os.path.join(tmp, "brain")

            self.assertEqual(client._resolve_root_conversation_id(cid_b, brain_dir), cid_b)
            self.assertEqual(client._resolve_root_conversation_id(cid_c, brain_dir), cid_c)
            self.assertEqual(client._resolve_root_conversation_id(cid_a, brain_dir), cid_a)
            self.assertEqual(client._resolve_root_conversation_id(cid_sub_a, brain_dir), cid_a)

            # 2. Completed chrome_list_tabs step in Chat A + active run_command in Chat A MUST score 0,
            #    and delayed 60ms transcript flush in Chat B MUST resolve to Chat B (never Chat A!)
            write_steps(
                cid_a,
                [
                    {"type": "USER_INPUT", "content": "Check tabs then run pytest"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {
                                "name": "call_mcp_tool",
                                "args": {
                                    "ServerName": "chrome-bridge_local_chrome",
                                    "ToolName": "chrome_list_tabs",
                                    "Arguments": {},
                                },
                            },
                            {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                        ],
                    },
                    {"type": "GENERIC", "content": '{"isolationMode":"conversation_tab_group_only","tabs":[]}'},
                ],
            )

            # First call claims Chat A's single chrome_list_tabs slot while pytest is still running
            first_cid, _ = client.detect_active_browser_caller(
                "list_tabs",
                {},
                {"mcpCallId": "call-a-1", "mcpToolName": "chrome_list_tabs", "mcpToolArgs": {}},
            )
            self.assertEqual(first_cid, cid_a)

            # 60ms later, Chat B flushes its own chrome_list_tabs({}) while Chat A's pytest is STILL running
            def delayed_flush_b() -> None:
                time.sleep(0.06)
                write_steps(
                    cid_b,
                    [
                        {"type": "USER_INPUT", "content": "List my tabs in Chat B"},
                        {
                            "type": "PLANNER_RESPONSE",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "chrome-bridge_local_chrome",
                                        "ToolName": "chrome_list_tabs",
                                        "Arguments": {},
                                    },
                                }
                            ],
                        },
                    ],
                )

            flusher = threading.Thread(target=delayed_flush_b, daemon=True)
            flusher.start()
            second_cid, second_title = client.detect_active_browser_caller(
                "list_tabs",
                {},
                {"mcpCallId": "call-b-1", "mcpToolName": "chrome_list_tabs", "mcpToolArgs": {}},
            )
            flusher.join(timeout=1.0)
            self.assertEqual(second_cid, cid_b)
            self.assertEqual(second_title, "Chat-2222")

            # 3. Contradictory URL arguments must fail closed (never match Chat C's open_tab for another URL)
            write_steps(
                cid_c,
                [
                    {"type": "USER_INPUT", "content": "Open site C"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {
                                "name": "call_mcp_tool",
                                "args": {
                                    "ServerName": "chrome-bridge_local_chrome",
                                    "ToolName": "chrome_open_tab",
                                    "Arguments": {"url": "https://only-chat-c.example.com/"},
                                },
                            }
                        ],
                    },
                ],
            )
            mismatch_cid, _ = client.detect_active_browser_caller(
                "open_tab",
                {"url": "https://different-site.example.org/"},
                {
                    "mcpCallId": "call-mismatch",
                    "mcpToolName": "chrome_open_tab",
                    "mcpToolArgs": {"url": "https://different-site.example.org/"},
                },
            )
            self.assertEqual(mismatch_cid, "")

            # 4. PreToolUse hook synchronous caller ticket + multi-chunk chrome_upload_file mcpCallId reuse
            fake_home = os.path.join(tmp, "fake_home")
            tickets_dir = os.path.join(fake_home, ".gemini", "chrome-bridge", "caller-tickets")
            client._caller_tickets_dir = tickets_dir
            env = dict(os.environ, HOME=fake_home, USERPROFILE=fake_home)
            hook_input = {
                "conversationId": cid_b,
                "hookEventName": "PreToolUse",
                "stepIdx": 42,
                "toolCall": {
                    "id": "toolu_up_1",
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "chrome-bridge_local_chrome",
                        "ToolName": "chrome_upload_file",
                        "Arguments": {"tabId": 55, "filePath": "/tmp/resume.docx"},
                    },
                },
            }
            proc = subprocess.run(
                [sys.executable, HOOK_PATH],
                input=json.dumps(hook_input),
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(json.loads(proc.stdout.strip()), {"decision": "allow"})

            upload_meta = {
                "mcpCallId": "mcp-upload-chunks-1",
                "mcpToolName": "chrome_upload_file",
                "mcpToolArgs": {"tabId": 55, "filePath": "/tmp/resume.docx"},
            }
            for chunk_idx in range(3):
                up_cid, _ = client.detect_active_browser_caller(
                    "eval",
                    {"tabId": 55, "expression": f"stageChunk({chunk_idx})"},
                    upload_meta,
                )
                self.assertEqual(up_cid, cid_b)

            # 5. Ambiguous duplicate titles in find_conversation_by_title fail closed unless disambiguated by exclude_ids
            client._discover_verified_hub = lambda: {"pid": 1, "httpPort": 9999, "csrfToken": "t"}
            client._post_conversation_rpc = lambda _h, _m, _p: {
                "conversations": [
                    {
                        "id": cid_a,
                        "metadata": {"rootConversationId": cid_a},
                        "annotations": {"title": "Work Main", "archived": False},
                        "state": {},
                    },
                    {
                        "id": cid_b,
                        "metadata": {"rootConversationId": cid_b},
                        "annotations": {"title": "Work Main", "archived": False},
                        "state": {},
                    },
                ]
            }
            self.assertEqual(client.find_conversation_by_title("Work Main")["conversationId"], "")
            self.assertEqual(
                client.find_conversation_by_title("Work Main", [cid_a])["conversationId"],
                cid_b,
            )

    def test_send_prompt_prevalidates_before_rpc_and_steers_running_turn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client._pending_msg_root = os.path.join(tmp, "pending-messages")
            fake_agentapi = os.path.join(tmp, "agentapi")
            with open(fake_agentapi, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake_agentapi, 0o700)
            client._agentapi_bin = fake_agentapi

            client._discover_verified_hub = lambda: {"pid": 123, "httpPort": 45678, "csrfToken": "tok"}
            rpc_calls = []

            def fake_rpc(_hub, method, payload):
                rpc_calls.append((method, payload))
                if method == "GetConversation":
                    return {"state": {"runState": "RUN_STATE_RUNNING"}}
                return {"conversation": {"id": "99999999-8888-7777-6666-555555555555"}}

            client._post_conversation_rpc = fake_rpc

            with self.assertRaises(ValueError):
                client.send_prompt(
                    {
                        "conversationId": "__new__",
                        "text": "hello",
                        "attachments": [
                            {
                                "name": "installer.exe",
                                "mimeType": "application/x-msdownload",
                                "dataBase64": base64.b64encode(b"MZ").decode("ascii"),
                            }
                        ],
                    }
                )
            self.assertEqual(len(rpc_calls), 0)

            sent_cmds = []

            def fake_subproc(cmd, **_kwargs):
                sent_cmds.append(cmd)
                r = mock.MagicMock()
                r.returncode = 0
                r.stdout = ""
                r.stderr = ""
                return r

            cid = "99999999-8888-7777-6666-555555555555"
            with mock.patch.object(nh.subprocess, "run", side_effect=fake_subproc):
                out = client.send_prompt(
                    {
                        "conversationId": cid,
                        "text": "Focus on the second section instead",
                        "attachments": [
                            {
                                "name": "notes.txt",
                                "mimeType": "text/plain",
                                "dataBase64": base64.b64encode(b"hello").decode("ascii"),
                            }
                        ],
                    }
                )
            self.assertEqual(out["conversationId"], cid)
            self.assertEqual(len(sent_cmds), 1)
            delivered_msg = sent_cmds[0][3]
            self.assertIn(nh.PANEL_MSG_MARKER, delivered_msg)
            self.assertIn("Focus on the second section instead", delivered_msg)
            self.assertIn("<ATTACHMENT_INSTRUCTION>", delivered_msg)

    def test_pre_invocation_hook_atomic_single_claim_and_url_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as fake_home:
            cid = "12345678-1234-1234-1234-123456789abc"
            qdir = os.path.join(fake_home, ".gemini", "chrome-bridge", "pending-messages", cid)
            up_dir = os.path.join(fake_home, ".gemini", "antigravity", "brain", cid, ".user_uploaded")
            os.makedirs(qdir, mode=0o700, exist_ok=True)
            os.makedirs(up_dir, mode=0o700, exist_ok=True)

            media_id = "media_1700000000000_abcd1234.png"
            with open(os.path.join(up_dir, media_id), "wb") as fh:
                fh.write(b"\x89PNG\r\n")

            msg_file = os.path.join(qdir, "1000_abcd1234.json")
            with open(msg_file, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "text": "Inspect this screenshot",
                        "attachments": [{"id": media_id, "name": "screenshot (1).png", "mimeType": "image/png"}],
                    },
                    fh,
                )

            def invoke_hook():
                env = dict(os.environ, HOME=fake_home, USERPROFILE=fake_home)
                proc = subprocess.run(
                    [sys.executable, HOOK_PATH],
                    input=json.dumps({"conversation_id": cid, "prompt": ""}),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 0)
                return proc.stdout.strip()

            with ThreadPoolExecutor(max_workers=8) as pool:
                outputs = list(pool.map(lambda _: invoke_hook(), range(8)))

            parsed = [json.loads(o) for o in outputs if o]
            self.assertEqual(len(parsed), 8)
            claimed = [d for d in parsed if d.get("injectSteps")]
            empty = [d for d in parsed if d == {}]
            self.assertEqual(len(claimed), 1)
            self.assertEqual(len(empty), 7)
            steps = claimed[0]["injectSteps"]
            self.assertEqual(len(steps), 2)
            self.assertIn("Inspect this screenshot", steps[0]["userMessage"])
            self.assertIn(media_id, steps[0]["userMessage"])
            self.assertIn("read_file", steps[1]["systemMessage"]["systemMessage"])

    def test_multi_step_planner_turn_coalesced_and_title_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cid = "dddd1111-2222-3333-4444-555555555555"
            log_dir = os.path.join(tmp, "brain", cid, ".system_generated", "logs")
            os.makedirs(log_dir, exist_ok=True)
            tr_path = os.path.join(log_dir, "transcript.jsonl")

            in_progress_steps = [
                {"type": "USER_INPUT", "content": "Deduplicate open tabs in this group"},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Checking grouped tabs...",
                    "model": "gemini-pro",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_list_tabs",
                                "Arguments": {},
                            },
                        }
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "Closing duplicate tab and navigating to login...",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_close_tab",
                                "Arguments": {"tabId": 12},
                            },
                        },
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_navigate",
                                "Arguments": {"tabId": 13, "url": "https://portal.example.com/login"},
                            },
                        },
                    ],
                },
            ]

            with open(tr_path, "w", encoding="utf-8") as fh:
                for item in in_progress_steps:
                    fh.write(json.dumps(item) + "\n")

            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp

            live_msgs, live_step, live_model = client._read_transcript_tail(cid, is_running=True)
            self.assertEqual(len(live_msgs), 2)
            self.assertTrue(live_msgs[1]["pending"])
            self.assertEqual(live_msgs[1]["actionCount"], 3)
            self.assertEqual(live_model, "gemini-pro")
            self.assertIn("portal.example.com", live_step)

            with open(tr_path, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "content": "Removed duplicates and kept the login tab.",
                            "tool_calls": [],
                        }
                    )
                    + "\n"
                )

            done_msgs, done_step, _ = client._read_transcript_tail(cid, is_running=False)
            self.assertEqual(len(done_msgs), 2)
            self.assertFalse(done_msgs[1]["pending"])
            self.assertEqual(done_msgs[1]["text"], "Removed duplicates and kept the login tab.")
            self.assertEqual(done_step, "")

            full_title = "Quarterly Billing Portal Reconciliation Workflow"
            truncated_42 = client._format_chip_title(full_title, 42)
            truncated_32 = client._format_chip_title(full_title, 32)
            client._discover_verified_hub = lambda: {"pid": 1, "httpPort": 9999, "csrfToken": "t"}
            client._post_conversation_rpc = lambda _h, _m, _p: {
                "conversations": [
                    {
                        "id": cid,
                        "annotations": {"title": full_title, "archived": False},
                        "state": {"summary": ""},
                    }
                ]
            }
            for chip in (truncated_42, truncated_32):
                recovered = client.find_conversation_by_title(chip)
                self.assertEqual(recovered["conversationId"], cid)
                self.assertEqual(recovered["title"], full_title)

    def test_heic_transcoding_and_turn1_conversation_startup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cid = "eeee1111-2222-3333-4444-555555555555"
            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client._pending_msg_root = os.path.join(tmp, "pending")
            client._discover_verified_hub = lambda: {"pid": 123, "httpPort": 45678, "csrfToken": "tok"}

            png_bytes = base64.b64decode(
                "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAFElEQVR4nGP8z8AARIQB46hC5wAA8f8B/f4pX6wAAAAASUVORK5CYII="
            )
            fake_jpeg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
            has_macos_sips = os.path.isfile("/usr/bin/sips")
            if has_macos_sips:
                src_png = os.path.join(tmp, "seed.png")
                sample_heic = os.path.join(tmp, "sample_photo.HEIC")
                with open(src_png, "wb") as fh:
                    fh.write(png_bytes)
                subprocess.run(
                    ["/usr/bin/sips", "-s", "format", "heic", src_png, "--out", sample_heic],
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
                with open(sample_heic, "rb") as fh:
                    heic_b64 = base64.b64encode(fh.read()).decode("ascii")
            else:
                heic_b64 = base64.b64encode(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00heic").decode("ascii")
                client._transcode_image_with_sips = lambda *_args, **_kwargs: fake_jpeg_bytes

            prev = client.render_attachment_preview("sample_photo.HEIC", heic_b64)
            self.assertTrue(prev["dataUrl"].startswith("data:image/jpeg;base64,"))

            saved = client._store_conversation_attachments(
                cid,
                [
                    {"name": "sample_photo.HEIC", "mimeType": "", "dataBase64": heic_b64},
                    {
                        "name": "Dockerfile",
                        "mimeType": "",
                        "dataBase64": base64.b64encode(b"FROM python:3.12-slim\n").decode("ascii"),
                    },
                    {
                        "name": ".gitignore",
                        "mimeType": "",
                        "dataBase64": base64.b64encode(b"node_modules/\n").decode("ascii"),
                    },
                ],
            )
            self.assertEqual(len(saved), 3)
            self.assertTrue(saved[0]["id"].endswith(".jpg"))
            if sys.platform != "win32":
                self.assertEqual(os.stat(saved[0]["path"]).st_mode & 0o777, 0o600)

            new_cid = "aaaa1111-2222-3333-4444-555555555555"
            upgraded_cid = "bbbb1111-2222-3333-4444-555555555555"
            dead_stub_cid = "cccc1111-2222-3333-4444-555555555555"
            rpc_calls: list[tuple[str, dict]] = []
            next_ids = [new_cid, upgraded_cid]

            def fake_rpc(_hub, method, payload):
                rpc_calls.append((method, payload))
                if method == "CreateConversation":
                    return {"conversation": {"id": next_ids.pop(0)}}
                if method == "GetConversation":
                    return {"state": {"runState": "RUN_STATE_IDLE"}}
                if method == "DeleteConversation":
                    return {}
                raise AssertionError(f"Unexpected RPC: {method}")

            client._post_conversation_rpc = fake_rpc
            client._agentapi_bin = os.path.join(tmp, "missing_agentapi")

            out = client.send_prompt(
                {
                    "conversationId": "__new__",
                    "text": "Find matching ceramic cups on this store page.",
                    "model": "gemini-pro",
                    "tabContext": {
                        "tabId": 42,
                        "title": "Store",
                        "url": "https://shop.example.com/search",
                    },
                    "attachments": [
                        {"name": "sample_photo.HEIC", "mimeType": "image/heic", "dataBase64": heic_b64}
                    ],
                }
            )
            self.assertEqual(out["conversationId"], new_cid)
            media_id = out["attachments"][0]["id"]
            self.assertTrue(client.get_media_preview(new_cid, media_id)["dataUrl"].startswith("data:image/jpeg;base64,"))

            sent_prompt = rpc_calls[0][1]["prompt"][0]["text"]
            clean_txt, extracted_atts = client._extract_user_turn(
                f"<USER_REQUEST>\n{sent_prompt}\n</USER_REQUEST>"
            )
            self.assertEqual(clean_txt, "Find matching ceramic cups on this store page.")
            self.assertEqual(len(extracted_atts), 1)
            self.assertEqual(extracted_atts[0]["id"], media_id)

            rpc_calls.clear()
            out2 = client.send_prompt(
                {
                    "conversationId": dead_stub_cid,
                    "text": "",
                    "model": "gemini-pro",
                    "tabContext": {
                        "tabId": 42,
                        "title": "Store",
                        "url": "https://shop.example.com/search",
                    },
                    "attachments": [
                        {"name": "sample_photo.HEIC", "mimeType": "image/heic", "dataBase64": heic_b64}
                    ],
                }
            )
            self.assertEqual(out2["conversationId"], upgraded_cid)
            self.assertEqual([m for m, _ in rpc_calls], ["GetConversation", "DeleteConversation", "CreateConversation"])

    def test_zero_agy_ls_rpc_models_effort_and_quotas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            self.assertFalse(hasattr(client, "_resolve_agy_binary"))
            client._discover_verified_hub = lambda: {"pid": 321, "httpPort": 51205, "csrfToken": "tok"}

            def fake_ls_rpc(_hub: dict, method: str, _payload: dict) -> dict:
                if method == "GetAvailableModels":
                    return {
                        "response": {
                            "defaultAgentModelId": "gemini-4-neon-high",
                            "models": {
                                "gemini-4-neon-high": {
                                    "displayName": "Gemini 4 Neon (High)",
                                    "model": "MODEL_PLACEHOLDER_M532",
                                    "thinkingLevel": 3,
                                },
                                "gemini-4-neon-xhigh": {
                                    "displayName": "Gemini 4 Neon (XHigh)",
                                    "model": "MODEL_PLACEHOLDER_M535",
                                    "thinkingLevel": 100,
                                },
                                "gemini-4-neon-medium": {
                                    "displayName": "Gemini 4 Neon (Medium)",
                                    "model": "MODEL_PLACEHOLDER_M533",
                                    "thinkingLevel": 2,
                                },
                                "gemini-4-neon-low": {
                                    "displayName": "Gemini 4 Neon (Low)",
                                    "model": "MODEL_PLACEHOLDER_M534",
                                    "thinkingLevel": 1,
                                },
                                "gemini-4-carbon-medium": {
                                    "displayName": "Gemini 4 Carbon (Medium)",
                                    "model": "MODEL_PLACEHOLDER_M437",
                                    "thinkingLevel": 2,
                                },
                                "gemini-4-carbon-high": {
                                    "displayName": "Gemini 4 Carbon (High)",
                                    "model": "MODEL_PLACEHOLDER_M427",
                                    "thinkingLevel": 3,
                                },
                                "gemini-4-carbon-low": {
                                    "displayName": "Gemini 4 Carbon (Low)",
                                    "model": "MODEL_PLACEHOLDER_M438",
                                    "thinkingLevel": 1,
                                },
                                "gemini-4-hydrogen-tiered-high": {
                                    "displayName": "Gemini 4 Hydrogen (High)",
                                    "model": "MODEL_PLACEHOLDER_M530",
                                    "thinkingLevel": 3,
                                },
                                "orchestrator-neon": {
                                    "displayName": "Orchestrator (Neon)",
                                    "model": "MODEL_PLACEHOLDER_M537",
                                    "thinkingLevel": 3,
                                },
                                "claude-opus-5-5-low": {
                                    "displayName": "Claude Opus 5.5 (Low)",
                                    "model": "MODEL_PLACEHOLDER_M400",
                                    "thinkingLevel": 1,
                                },
                                "claude-opus-5-5-medium": {
                                    "displayName": "Claude Opus 5.5 (Medium)",
                                    "model": "MODEL_PLACEHOLDER_M401",
                                    "thinkingLevel": 2,
                                },
                                "claude-opus-5-5-high": {
                                    "displayName": "Claude Opus 5.5 (High)",
                                    "model": "MODEL_PLACEHOLDER_M402",
                                    "thinkingLevel": 3,
                                },
                            },
                        }
                    }
                if method == "GetCascadeModelConfigData":
                    return {
                        "defaultOverrideModelConfig": {
                            "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M532"}
                        },
                        "clientModelConfigs": [
                            {"label": "Gemini 4 Neon (High)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M532"}},
                            {"label": "Gemini 4 Neon (XHigh)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M535"}},
                            {"label": "Gemini 4 Neon (Medium)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M533"}},
                            {"label": "Gemini 4 Neon (Low)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M534"}},
                            {"label": "Gemini 4 Carbon (Medium)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M437"}},
                            {"label": "Gemini 4 Carbon (High)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M427"}},
                            {"label": "Gemini 4 Carbon (Low)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M438"}},
                            {"label": "Orchestrator (Neon)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M537"}},
                            {"label": "Claude Opus 5.5 (Low)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M400"}},
                            {"label": "Claude Opus 5.5 (Medium)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M401"}},
                            {"label": "Claude Opus 5.5 (High)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M402"}},
                        ],
                    }
                if method == "RetrieveUserQuotaSummary":
                    return {
                        "response": {
                            "groups": [
                                {
                                    "displayName": "Gemini Models",
                                    "description": "Models within this group: Gemini 4 Neon, Gemini 4 Carbon",
                                    "buckets": [
                                        {"window": "weekly", "remainingFraction": 0.942, "description": "6d left"},
                                        {"window": "5h", "remainingFraction": 0.918, "description": "3h left"},
                                    ],
                                },
                                {
                                    "displayName": "Claude and GPT models",
                                    "description": "Models within this group: Claude Opus 5.5, Claude Sonnet 5.5",
                                    "buckets": [
                                        {"window": "weekly", "remainingFraction": 0.502, "description": "2d left"},
                                        {"window": "5h", "remainingFraction": 1},
                                    ],
                                },
                            ]
                        }
                    }
                raise AssertionError(f"Unexpected LS RPC: {method}")

            # Even if a recent subagent/chat transcript on disk ran gemini-4-neon-xhigh,
            # defaultModelId MUST come from LanguageServerService (gemini-4-neon-high), NEVER transcript scraping!
            polluted_tr_dir = os.path.join(
                tmp,
                "brain",
                "11111111-2222-3333-4444-555555555555",
                ".system_generated",
                "logs",
            )
            os.makedirs(polluted_tr_dir, exist_ok=True)
            with open(os.path.join(polluted_tr_dir, "transcript.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "model": "gemini-4-neon-xhigh"}) + "\n")

            client._post_ls_rpc = fake_ls_rpc
            with mock.patch.object(
                nh.subprocess,
                "run",
                side_effect=AssertionError("subprocess.run must never be called for models/effort/quotas"),
            ):
                boot = client.get_bootstrap(force_refresh_models=True)

            self.assertTrue(boot["available"])
            self.assertEqual(boot["defaultModelId"], "gemini-4-neon-high")
            model_ids = [m["id"] for m in boot["models"]]
            self.assertEqual(
                model_ids,
                [
                    "gemini-4-neon-high",
                    "gemini-4-neon-xhigh",
                    "gemini-4-neon-medium",
                    "gemini-4-neon-low",
                    "gemini-4-carbon-medium",
                    "gemini-4-carbon-high",
                    "gemini-4-carbon-low",
                    "claude-opus-5-5-low",
                    "claude-opus-5-5-medium",
                    "claude-opus-5-5-high",
                ],
            )
            self.assertEqual(client.get_effort_order(), ["low", "medium", "high", "xhigh"])
            fams = {f["family"]: f for f in boot["modelFamilies"]}
            self.assertEqual(fams["Gemini 4 Neon"]["defaultId"], "gemini-4-neon-high")
            self.assertEqual(fams["Gemini 4 Carbon"]["defaultId"], "gemini-4-carbon-medium")
            self.assertEqual(fams["Claude Opus 5.5"]["defaultId"], "claude-opus-5-5-high")
            self.assertEqual(
                [v["variant"] for v in fams["Gemini 4 Neon"]["variants"]],
                ["Low", "Medium", "High", "XHigh"],
            )
            self.assertEqual(fams["Gemini 4 Neon"]["quota"]["fiveHourPct"], 92)
            self.assertEqual(fams["Gemini 4 Neon"]["quota"]["weeklyPct"], 94)
            self.assertEqual(fams["Claude Opus 5.5"]["quota"]["fiveHourPct"], 100)
            self.assertEqual(fams["Claude Opus 5.5"]["quota"]["weeklyPct"], 50)

            with self.assertRaises(ValueError):
                nh.AntigravityHubClient._post_ls_rpc(
                    {"httpPort": 80, "csrfToken": "tok"},
                    "GetAvailableModels",
                    {},
                )
            with self.assertRaises(ValueError):
                nh.AntigravityHubClient._post_ls_rpc(
                    {"httpPort": 51205, "csrfToken": "tok"},
                    "GetAvailableModels/../../bad",
                    {},
                )
            self.assertNotIn(
                "ProxyHandler",
                [type(h).__name__ for h in nh.LOOPBACK_HTTP_OPENER.handlers],
            )
            import http.server
            import threading

            class _TinyHandler(http.server.BaseHTTPRequestHandler):
                def do_POST(self) -> None:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > 0:
                        self.rfile.read(n)
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *_args: object) -> None:
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), _TinyHandler)
            try:
                srv_thread = threading.Thread(target=srv.handle_request, daemon=True)
                srv_thread.start()
                with mock.patch.dict(
                    os.environ,
                    {
                        "HTTP_PROXY": "http://127.0.0.1:1",
                        "http_proxy": "http://127.0.0.1:1",
                        "ALL_PROXY": "http://127.0.0.1:1",
                    },
                ):
                    res = nh.AntigravityHubClient._post_ls_rpc(
                        {"httpPort": srv.server_address[1], "csrfToken": "tok"},
                        "GetAvailableModels",
                        {},
                    )
                self.assertEqual(res, {"ok": True})
                srv_thread.join(timeout=1.0)
            finally:
                srv.server_close()

    def test_release_packager_builds_deterministic_archives(self) -> None:
        pkg_path = os.path.join(REPO_ROOT, "scripts", "package_release.py")
        spec = importlib.util.spec_from_file_location("pkg_release_mod", pkg_path)
        assert spec and spec.loader
        pkg_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pkg_mod)
        with tempfile.TemporaryDirectory() as tmp_dist:
            built = pkg_mod.build_release_artifacts(out_dir=tmp_dist)
            self.assertEqual(len(built), 4)
            for p in built:
                self.assertTrue(os.path.isfile(p))
                self.assertGreater(os.path.getsize(p), 32)

    def test_numeric_string_tool_args_preserve_caller_attribution(self) -> None:
        hook_path = os.path.join(REPO_ROOT, "server", "pre-invocation-hook.py")
        spec = importlib.util.spec_from_file_location("pre_inv_hook_mod", hook_path)
        assert spec and spec.loader
        hook_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook_mod)

        mcp_payload = {
            "toolCall": {
                "id": "tc_phone_1",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": '"chrome-bridge_local_chrome"',
                    "ToolName": '"chrome_type"',
                    "Arguments": '{"clear":true,"ref":"ref_10","tabId":20757530,"text":"555123456"}',
                },
            }
        }
        extracted = hook_mod._extract_chrome_pre_tool_call(mcp_payload)
        self.assertIsNotNone(extracted)
        assert extracted is not None
        tool_name, tool_args, call_id = extracted
        self.assertEqual(tool_name, "chrome_type")
        self.assertEqual(call_id, "tc_phone_1")
        self.assertIsInstance(tool_args["text"], str)
        self.assertEqual(tool_args["text"], "555123456")
        self.assertEqual(tool_args["tabId"], 20757530)

        direct_payload = {
            "toolCall": {
                "id": "tc_phone_2",
                "name": "mcp_chrome-bridge_local_chrome_chrome_type",
                "args": {
                    "tabId": "20757533",
                    "ref": '"ref_9"',
                    "clear": "true",
                    "text": '"555123456"',
                },
            }
        }
        extracted_direct = hook_mod._extract_chrome_pre_tool_call(direct_payload)
        self.assertIsNotNone(extracted_direct)
        assert extracted_direct is not None
        self.assertIsInstance(extracted_direct[1]["text"], str)
        self.assertEqual(extracted_direct[1]["text"], "555123456")
        self.assertEqual(extracted_direct[1]["tabId"], 20757533)

        planner_step = {
            "type": "PLANNER_RESPONSE",
            "tool_calls": [
                {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": '"chrome-bridge_local_chrome"',
                        "ToolName": '"chrome_type"',
                        "Arguments": '{"clear":true,"ref":"ref_10","tabId":20757530,"text":"555123456"}',
                    },
                }
            ],
        }
        parsed_calls = nh.AntigravityHubClient._extract_chrome_tool_calls(planner_step)
        self.assertEqual(len(parsed_calls), 1)
        self.assertIsInstance(parsed_calls[0][1]["text"], str)
        self.assertEqual(parsed_calls[0][1]["text"], "555123456")

        matched, bonus = nh.AntigravityHubClient._tool_args_match(
            {"tabId": 20757530, "ref": "ref_10", "clear": True, "text": "555123456"},
            parsed_calls[0][1],
            exact_keys=True,
        )
        self.assertTrue(matched)
        self.assertGreater(bonus, 1000)

    def test_live_ipc_listener_and_kernel_peer_credentials(self) -> None:
        import shutil
        import threading

        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin)
        assert node_bin is not None

        sock_dir = None
        if sys.platform == "win32":
            endpoint = rf"\\.\pipe\ag-chrome-test-{os.getpid()}"
        else:
            base_tmp = "/tmp" if os.path.isdir("/tmp") else None
            sock_dir = tempfile.mkdtemp(prefix="agipc-", dir=base_tmp)
            endpoint = os.path.join(sock_dir, "b.sock")

        kernel = nh.create_kernel_inspector()
        listener, _inode = nh.create_ipc_listener(endpoint)
        server_result: dict[str, object] = {}

        def accept_once() -> None:
            try:
                conn, _ = listener.accept()
                try:
                    conn.settimeout(5.0)
                    line = conn.recv(4096).decode("utf-8").strip()
                    ok, reason, peer_pid, peer_uid = nh.extract_socket_peer_credentials(conn, kernel)
                    conn.sendall(b'{"type":"auth_ok"}\n')
                    conn.recv(64)
                    server_result.update(ok=ok, reason=reason, pid=peer_pid, uid=peer_uid, line=line)
                finally:
                    conn.close()
            except Exception as exc:
                server_result["err"] = str(exc)

        try:
            t = threading.Thread(target=accept_once, daemon=True)
            t.start()
            js_client = (
                "const net = require('node:net');"
                f"const s = net.createConnection({json.dumps(endpoint)}, () => s.write('ping_ipc\\n'));"
                "s.setEncoding('utf8');"
                "s.on('data', (d) => { process.stdout.write(d); s.end(); });"
            )
            proc = subprocess.Popen(
                [node_bin, "-e", js_client],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            out, err = proc.communicate(timeout=8)
            t.join(timeout=5)
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("auth_ok", out)
            self.assertNotIn("err", server_result, str(server_result))
            self.assertTrue(server_result.get("ok"), str(server_result))
            self.assertEqual(server_result.get("pid"), proc.pid)
            self.assertEqual(server_result.get("uid"), nh.current_process_uid())
            self.assertEqual(server_result.get("line"), "ping_ipc")
        finally:
            listener.close()
            if sock_dir:
                shutil.rmtree(sock_dir, ignore_errors=True)

    def test_ag_stop_conversation_cancels_cascade_tree_and_purges_pending_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client._pending_msg_root = os.path.join(tmp, "pending-messages")
            client._discover_verified_hub = lambda: {"pid": 321, "httpPort": 51205, "csrfToken": "tok"}

            running_cid = "aaaa1111-2222-3333-4444-555555555555"
            idle_cid = "bbbb1111-2222-3333-4444-555555555555"
            q_running = client._queue_pending_user_message(running_cid, "Queued follow-up")
            q_idle = client._queue_pending_user_message(idle_cid, "Idle draft")
            self.assertTrue(os.path.isfile(q_running))
            self.assertTrue(os.path.isfile(q_idle))

            with self.assertRaises(ValueError):
                client.dispatch("ag_stop_conversation", {"conversationId": "../traversal"})

            ls_calls: list[tuple[str, dict]] = []
            run_states = {running_cid: "RUN_STATE_RUNNING", idle_cid: "RUN_STATE_IDLE"}

            def fake_conv_rpc(_hub: dict, method: str, payload: dict) -> dict:
                self.assertEqual(method, "GetConversation")
                cid = payload["conversationId"]
                return {"state": {"runState": run_states[cid]}}

            def fake_ls_stop(_hub: dict, method: str, payload: dict) -> dict:
                ls_calls.append((method, payload))
                if method == "CancelCascadeInvocation":
                    run_states[payload["cascadeId"]] = "RUN_STATE_IDLE"
                return {}

            client._post_conversation_rpc = fake_conv_rpc
            client._post_ls_rpc = fake_ls_stop

            res = client.dispatch(
                "ag_stop_conversation",
                {"conversationIds": [running_cid, idle_cid], "onlyRunning": True},
            )
            self.assertTrue(res["stopped"])
            self.assertEqual(res["stoppedIds"], [running_cid])
            self.assertEqual(res["runState"], "RUN_STATE_IDLE")
            self.assertFalse(os.path.exists(q_running))
            self.assertTrue(os.path.isfile(q_idle))
            self.assertEqual(
                ls_calls,
                [
                    ("CancelCascadeInvocation", {"cascadeId": running_cid, "killBackgroundTasks": True}),
                    ("ForceStopCascadeTree", {"conversationId": running_cid}),
                ],
            )

    def test_mid_conversation_model_and_effort_switch_uses_send_user_cascade_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cid = "cccc1111-2222-3333-4444-555555555555"
            tr_dir = os.path.join(tmp, "brain", cid, ".system_generated", "logs")
            os.makedirs(tr_dir, exist_ok=True)
            with open(os.path.join(tr_dir, "transcript.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "USER_INPUT", "content": "turn 1"}) + "\n")
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "model": "gemini-4-neon-xhigh",
                            "content": "done turn 1",
                        }
                    )
                    + "\n"
                )

            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client._discover_verified_hub = lambda: {"pid": 321, "httpPort": 51205, "csrfToken": "tok"}
            client._post_conversation_rpc = lambda _h, _m, _p: {"state": {"runState": "RUN_STATE_IDLE"}}

            sent_cascade_msgs: list[dict] = []

            def fake_ls_rpc(_hub: dict, method: str, payload: dict) -> dict:
                if method == "GetAvailableModels":
                    return {
                        "response": {
                            "defaultAgentModelId": "gemini-4-neon-high",
                            "models": {
                                "gemini-4-neon-xhigh": {
                                    "displayName": "Gemini 4 Neon (XHigh)",
                                    "model": "MODEL_PLACEHOLDER_M535",
                                    "thinkingLevel": 100,
                                },
                                "gemini-4-neon-high": {
                                    "displayName": "Gemini 4 Neon (High)",
                                    "model": "MODEL_PLACEHOLDER_M532",
                                    "thinkingLevel": 3,
                                },
                                "claude-opus-5-5-high": {
                                    "displayName": "Claude Opus 5.5 (High)",
                                    "model": "MODEL_PLACEHOLDER_M402",
                                    "thinkingLevel": 3,
                                },
                            },
                        }
                    }
                if method == "GetCascadeModelConfigData":
                    return {
                        "defaultOverrideModelConfig": {"modelOrAlias": {"model": "MODEL_PLACEHOLDER_M532"}},
                        "clientModelConfigs": [
                            {"label": "Gemini 4 Neon (High)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M532"}},
                            {"label": "Gemini 4 Neon (XHigh)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M535"}},
                            {"label": "Claude Opus 5.5 (High)", "modelOrAlias": {"model": "MODEL_PLACEHOLDER_M402"}},
                        ],
                    }
                if method == "SendUserCascadeMessage":
                    sent_cascade_msgs.append(payload)
                    return {}
                raise AssertionError(f"Unexpected LS RPC: {method}")

            client._post_ls_rpc = fake_ls_rpc

            # Switch effort mid-chat from XHigh -> High
            res_high = client.send_prompt(
                {
                    "conversationId": cid,
                    "text": "Continue on High effort",
                    "model": "gemini-4-neon-high",
                }
            )
            self.assertEqual(res_high["conversationId"], cid)
            self.assertFalse(res_high["created"])
            self.assertEqual(res_high["model"], "gemini-4-neon-high")
            self.assertEqual(len(sent_cascade_msgs), 1)
            self.assertEqual(
                sent_cascade_msgs[0]["cascadeConfig"]["plannerConfig"]["requestedModel"],
                {"model": "MODEL_PLACEHOLDER_M532"},
            )

            # Switch family mid-chat to Claude Opus 5.5 (High)
            res_opus = client.send_prompt(
                {
                    "conversationId": cid,
                    "text": "Now audit with Claude Opus",
                    "model": "claude-opus-5-5-high",
                }
            )
            self.assertEqual(res_opus["model"], "claude-opus-5-5-high")
            self.assertEqual(len(sent_cascade_msgs), 2)
            self.assertEqual(
                sent_cascade_msgs[1]["cascadeConfig"]["plannerConfig"]["requestedModel"],
                {"model": "MODEL_PLACEHOLDER_M402"},
            )

    def test_chrome_eval_expression_file_caller_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cid_a = "11112222-3333-4444-8888-aaaaaaaaaaaa"
            cid_b = "11112222-3333-4444-8888-bbbbbbbbbbbb"
            script_a = os.path.join(tmp, "audit_a.js")
            script_b = os.path.join(tmp, "audit_b.js")

            def write_eval_tr(cid: str, exp_file: str) -> None:
                p = os.path.join(tmp, "brain", cid, ".system_generated", "logs")
                os.makedirs(p, exist_ok=True)
                step = {
                    "step_index": 1,
                    "created_at": "2026-12-26T10:00:00Z",
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {
                                "ServerName": "chrome-bridge_local_chrome",
                                "ToolName": "chrome_eval",
                                "Arguments": {"tabId": 20, "expressionFile": exp_file},
                            },
                        }
                    ],
                }
                with open(os.path.join(p, "transcript.jsonl"), "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(step) + "\n")

            write_eval_tr(cid_a, script_a)
            write_eval_tr(cid_b, script_b)

            client = nh.AntigravityHubClient(mock.MagicMock(), mock.MagicMock(), mock.MagicMock())
            client._ag_dir = tmp
            client.get_conversation_title = lambda c, **_kw: {"title": f"Group-{c[-4:]}"}

            win_b, title_b = client.detect_active_browser_caller(
                "eval",
                {"tabId": 20, "expression": "(() => ({ tag: 'B' }))()"},
                {
                    "mcpCallId": "eval-file-b",
                    "mcpToolName": "chrome_eval",
                    "mcpToolArgs": {"tabId": 20, "expressionFile": script_b},
                },
            )
            self.assertEqual(win_b, cid_b)
            self.assertEqual(title_b, "Group-bbbb")

            mismatch_cid, _ = client.detect_active_browser_caller(
                "eval",
                {"tabId": 20, "expression": "1"},
                {
                    "mcpCallId": "eval-file-miss",
                    "mcpToolName": "chrome_eval",
                    "mcpToolArgs": {"tabId": 20, "expressionFile": os.path.join(tmp, "other.js")},
                },
            )
            self.assertEqual(mismatch_cid, "")

    def test_mcp_server_expression_file_and_screenshot_dimensions(self) -> None:
        import shutil
        import threading

        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin)
        assert node_bin is not None

        sock_base = "/tmp" if (sys.platform != "win32" and os.path.isdir("/tmp")) else None
        fake_home = tempfile.mkdtemp(prefix="agmcp-", dir=sock_base)
        try:
            script_a = os.path.join(fake_home, "audit_a.js")
            with open(script_a, "w", encoding="utf-8") as fh:
                fh.write("(() => ({ tag: 'A', sum: 40 + 2 }))()")

            rt_dir = os.path.join(fake_home, ".gemini", "chrome-bridge")
            os.makedirs(rt_dir, mode=0o700, exist_ok=True)
            with open(os.path.join(rt_dir, "secret.token"), "w", encoding="utf-8") as fh:
                fh.write("f" * 64 + "\n")

            endpoint = nh.resolve_default_ipc_endpoint(fake_home)
            listener, _ = nh.create_ipc_listener(endpoint)
            ihdr = struct.pack(">IIBBBBB", 780, 1688, 8, 6, 0, 0, 0)
            png_bytes = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"
            png_b64 = base64.b64encode(png_bytes).decode("ascii")
            seen_reqs: list[dict] = []

            def mock_broker() -> None:
                conn, _ = listener.accept()
                try:
                    buf, authed = b"", False
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            raw_line, buf = buf.split(b"\n", 1)
                            if not raw_line.strip():
                                continue
                            msg = json.loads(raw_line.decode("utf-8"))
                            if not authed:
                                authed = True
                                conn.sendall(b'{"type":"auth_ok"}\n')
                                continue
                            seen_reqs.append(msg)
                            res = (
                                {"mimeType": "image/png", "dataBase64": png_b64}
                                if msg["action"] == "screenshot"
                                else {"value": {"evaluated": True}}
                            )
                            reply = json.dumps({"type": "res", "id": msg["id"], "ok": True, "result": res}) + "\n"
                            conn.sendall(reply.encode("utf-8"))
                finally:
                    conn.close()

            broker_thread = threading.Thread(target=mock_broker, daemon=True)
            broker_thread.start()
            save_shot = os.path.join(fake_home, "mobile_390.png")
            frames = (
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "chrome_eval", "arguments": {"tabId": 20, "expressionFile": script_a}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "chrome_eval",
                        "arguments": {"tabId": 20, "expressionFile": "~/.ssh/id_ed25519.js"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "chrome_screenshot",
                        "arguments": {"tabId": 20, "format": "png", "savePath": save_shot},
                    },
                },
            )
            try:
                env = dict(os.environ, HOME=fake_home, USERPROFILE=fake_home, NODE_OPTIONS="")
                responses: dict[int, dict] = {}
                with subprocess.Popen(
                    [node_bin, os.path.join(REPO_ROOT, "server", "mcp-server.mjs")],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    text=True,
                ) as proc:
                    assert proc.stdin is not None and proc.stdout is not None
                    for frame in frames:
                        proc.stdin.write(json.dumps(frame) + "\n")
                        proc.stdin.flush()
                        line = proc.stdout.readline()
                        self.assertTrue(line, "Expected JSON-RPC response line")
                        obj = json.loads(line)
                        responses[obj["id"]] = obj
                    proc.stdin.close()
                    proc.wait(timeout=5)
                    self.assertEqual(proc.returncode, 0)
                self.assertEqual(responses[1]["result"]["serverInfo"]["version"], "3.9.0")
                self.assertNotIn("isError", responses[2]["result"])
                self.assertTrue(responses[3]["result"]["isError"])
                self.assertIn("(image/png, 780x1688)", responses[4]["result"]["content"][0]["text"])
                self.assertEqual(seen_reqs[0]["params"]["expression"], "(() => ({ tag: 'A', sum: 40 + 2 }))()")
                self.assertEqual(seen_reqs[0]["meta"]["mcpToolArgs"], {"tabId": 20, "expressionFile": script_a})
            finally:
                listener.close()
                broker_thread.join(timeout=2.0)
        finally:
            shutil.rmtree(fake_home, ignore_errors=True)

    def test_cross_manifest_version_parity(self) -> None:
        with open(os.path.join(REPO_ROOT, "extension", "manifest.json"), encoding="utf-8") as fh:
            ext_ver = json.load(fh)["version"]
        with open(os.path.join(REPO_ROOT, "plugin", "plugin.json"), encoding="utf-8") as fh:
            plug_ver = json.load(fh)["version"]
        with open(os.path.join(REPO_ROOT, "plugin", "mcp_config.json"), encoding="utf-8") as fh:
            mcp_cfg_ver = json.load(fh)["mcpServers"]["local_chrome"]["env"]["AG_CHROME_BRIDGE_VERSION"]
        self.assertEqual(ext_ver, "3.9.0")
        self.assertEqual(ext_ver, plug_ver)
        self.assertEqual(ext_ver, mcp_cfg_ver)
        self.assertEqual(ext_ver, nh.BROKER_VERSION)


if __name__ == "__main__":
    unittest.main(verbosity=2)
