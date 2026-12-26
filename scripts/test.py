#!/usr/bin/env python3
"""Cross-platform syntax, AST complexity, and security/unit test runner (macOS, Linux, Windows)."""
from __future__ import annotations

import ast
import os
import py_compile
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PY_FILES = [
    "server/native-host.py",
    "server/model_catalog.py",
    "server/platform_security.py",
    "server/win32_ipc.py",
    "server/pre-invocation-hook.py",
    "scripts/test.py",
    "scripts/package_release.py",
    "tests/test_server_security.py",
]

AST_CHECK_FILES = [
    ("server/native-host.py", 3500),
    ("server/model_catalog.py", 650),
    ("server/platform_security.py", 650),
    ("server/win32_ipc.py", 650),
    ("server/pre-invocation-hook.py", 650),
]

JS_FILES = [
    "server/mcp-server.mjs",
    "server/ephemeral-screenshot-reaper.mjs",
    "server/screenshot-file-guard.mjs",
    "server/upload-file-guard.mjs",
    "extension/background/constants.js",
    "extension/background/security-policy.js",
    "extension/background/settings-store.js",
    "extension/background/activity-journal.js",
    "extension/background/native-transport.js",
    "extension/background/group-enforcer.js",
    "extension/background/tab-group-coordinator.js",
    "extension/background/debugger-session-pool.js",
    "extension/background/sidepanel-hub.js",
    "extension/background/action-controller.js",
    "extension/background/main.js",
    "extension/content/scene-graph.js",
    "extension/content/hud.js",
    "extension/sidepanel/markdown.js",
    "extension/sidepanel/sidepanel.js",
    "tests/test_extension_security.mjs",
]


def main() -> int:
    os.chdir(REPO_ROOT)
    print("==> Checking Python syntax & AST module invariants...")
    for rel in PY_FILES:
        if os.path.isfile(rel):
            py_compile.compile(rel, doraise=True)

    for rel, max_mod_lines in AST_CHECK_FILES:
        with open(rel, "r", encoding="utf-8") as fh:
            src = fh.read()
        line_count = len(src.splitlines())
        if line_count > max_mod_lines:
            raise AssertionError(f"{rel} exceeds module line budget ({line_count} > {max_mod_lines})")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = (node.end_lineno or node.lineno) - node.lineno + 1
                if span > 140:
                    raise AssertionError(f"{rel}:{node.name} exceeds 140 lines ({span})")
    print("Python AST checks passed.")

    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node binary not found in PATH")

    print("==> Checking JavaScript syntax...")
    for js_rel in JS_FILES:
        subprocess.run([node_bin, "--check", js_rel], check=True)

    print("==> Running server security & protocol tests...")
    subprocess.run([sys.executable, "tests/test_server_security.py"], check=True)

    print("==> Running extension capability-membrane & MCP tests...")
    subprocess.run([node_bin, "tests/test_extension_security.mjs"], check=True)

    print("ALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
