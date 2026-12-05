#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> Checking Python syntax & AST module invariants..."
python3 -m py_compile server/native-host.py server/pre-invocation-hook.py tests/test_server_security.py
python3 - <<'PY'
import ast

for path in ("server/native-host.py", "server/pre-invocation-hook.py"):
    with open(path, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= 140, f"{path}:{node.name} exceeds 140 lines ({span})"
print("Python AST checks passed.")
PY

echo "==> Checking JavaScript syntax..."
for js_file in \
  server/mcp-server.mjs \
  extension/background/constants.js \
  extension/background/security-policy.js \
  extension/background/settings-store.js \
  extension/background/activity-journal.js \
  extension/background/native-transport.js \
  extension/background/group-enforcer.js \
  extension/background/tab-group-coordinator.js \
  extension/background/debugger-session-pool.js \
  extension/background/sidepanel-hub.js \
  extension/background/action-controller.js \
  extension/background/main.js \
  extension/content/scene-graph.js \
  extension/content/hud.js \
  extension/sidepanel/markdown.js \
  extension/sidepanel/sidepanel.js \
  tests/test_extension_security.mjs; do
  node --check "${js_file}"
done

echo "==> Running server security & protocol tests..."
python3 tests/test_server_security.py

echo "==> Running extension capability-membrane & MCP tests..."
node tests/test_extension_security.mjs

echo "ALL CHECKS PASSED."
