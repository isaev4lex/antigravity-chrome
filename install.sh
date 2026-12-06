#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/chrome-bridge"
RUNTIME_DIR="${HOME}/.gemini/chrome-bridge"
EXT_ID="eafjanjkfecnganeedkccdidbpbfojlb"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: Antigravity for Chrome requires macOS (uses XNU LOCAL_PEERPID, proc_pidinfo, KERN_PROCARGS2, and Apple codesign)." >&2
  exit 1
fi

NODE_BIN="$(command -v node || true)"
if [[ -z "${NODE_BIN}" ]]; then
  for cand in \
    "/opt/homebrew/bin/node" \
    "/usr/local/bin/node" \
    "${HOME}/.volta/bin/node" \
    "${HOME}/.local/share/fnm/aliases/default/bin/node"; do
    if [[ -x "${cand}" ]]; then
      NODE_BIN="${cand}"
      break
    fi
  done
fi
if [[ -z "${NODE_BIN}" ]] && compgen -G "${HOME}/.nvm/versions/node/*/bin/node" >/dev/null 2>&1; then
  NODE_BIN="$(ls -1 "${HOME}"/.nvm/versions/node/*/bin/node | sort -V | tail -n 1)"
fi
if [[ -z "${NODE_BIN}" ]]; then
  echo "Error: Node.js (v18+) is required. Install it via Homebrew (brew install node) or nodejs.org." >&2
  exit 1
fi

PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "${PYTHON_BIN}" && -x "/usr/bin/python3" ]]; then
  PYTHON_BIN="/usr/bin/python3"
fi
if [[ -z "${PYTHON_BIN}" ]]; then
  echo "Error: python3 (3.9+) is required." >&2
  exit 1
fi

APP_BUNDLE="/Applications/Antigravity.app"
if [[ ! -d "${APP_BUNDLE}" && -d "${HOME}/Applications/Antigravity.app" ]]; then
  APP_BUNDLE="${HOME}/Applications/Antigravity.app"
fi
LANG_SERVER="${APP_BUNDLE}/Contents/Resources/bin/language_server"
if [[ ! -x "${LANG_SERVER}" ]]; then
  echo "Warning: ${LANG_SERVER} was not found. Install Google Antigravity in /Applications or ~/Applications first." >&2
fi

PRIMARY_NM_DIR="${HOME}/Library/Application Support/Google/Chrome/NativeMessagingHosts"
mkdir -p "${PLUGIN_DIR}" "${PRIMARY_NM_DIR}"
install -d -m 0700 "${RUNTIME_DIR}"

RESET_RULES=0
if [[ "${1:-}" == "--reset-rules" ]]; then
  RESET_RULES=1
fi

STAGE_DIR="${PLUGIN_DIR}/.stage_install_$$"
cleanup_stage() {
  rm -rf "${STAGE_DIR}"
}
trap cleanup_stage EXIT

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"
cp -R "${REPO_DIR}/extension" "${STAGE_DIR}/extension"
cp -R "${REPO_DIR}/server" "${STAGE_DIR}/server"
cp -R "${REPO_DIR}/plugin/skills" "${STAGE_DIR}/skills"
cp -R "${REPO_DIR}/plugin/assets" "${STAGE_DIR}/assets"
cp "${REPO_DIR}/plugin/plugin.json" "${STAGE_DIR}/plugin.json"
find "${STAGE_DIR}" -name "__pycache__" -exec rm -rf {} +
find "${STAGE_DIR}" -name ".DS_Store" -delete

# Pin resolved python3/node shebangs so GUI LaunchServices never depends on interactive shell PATH
"${PYTHON_BIN}" - "${STAGE_DIR}/server/native-host.py" "${STAGE_DIR}/server/pre-invocation-hook.py" "${STAGE_DIR}/server/mcp-server.mjs" "${PYTHON_BIN}" "${NODE_BIN}" <<'PY'
import sys

native_py, hook_py, mcp_mjs, py_bin, node_bin = sys.argv[1:6]
for target, interp in ((native_py, py_bin), (hook_py, py_bin), (mcp_mjs, node_bin)):
    with open(target, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines(True)
    if lines and lines[0].startswith("#!"):
        lines[0] = f"#!{interp}\n"
    else:
        lines.insert(0, f"#!{interp}\n")
    with open(target, "w", encoding="utf-8") as fh:
        fh.writelines(lines)
PY

chmod 0755 "${STAGE_DIR}/server/native-host.py" "${STAGE_DIR}/server/mcp-server.mjs" "${STAGE_DIR}/server/pre-invocation-hook.py"

for subdir in extension server skills assets; do
  rm -rf "${PLUGIN_DIR:?}/${subdir}"
  mv "${STAGE_DIR}/${subdir}" "${PLUGIN_DIR}/${subdir}"
done
mv "${STAGE_DIR}/plugin.json" "${PLUGIN_DIR}/plugin.json"

if [[ "${RESET_RULES}" -eq 1 ]] || ! compgen -G "${PLUGIN_DIR}/rules/*.md" >/dev/null 2>&1; then
  cp -R "${REPO_DIR}/plugin/rules" "${STAGE_DIR}/rules"
  find "${STAGE_DIR}/rules" -name ".DS_Store" -delete
  rm -rf "${PLUGIN_DIR}/rules"
  mv "${STAGE_DIR}/rules" "${PLUGIN_DIR}/rules"
fi
rm -rf "${STAGE_DIR}"

# Write hooks.json, mcp_config.json, NativeMessaging manifest(s), 0600 secret.token, and 0600 policy.json atomically
"${PYTHON_BIN}" - "${PLUGIN_DIR}" "${RUNTIME_DIR}" "${EXT_ID}" "${NODE_BIN}" "${PYTHON_BIN}" "${APP_BUNDLE}" <<'PY'
import json
import os
import secrets
import shlex
import sys

plugin_dir, runtime_dir, ext_id, node_bin, py_bin, detected_bundle = sys.argv[1:7]
home = os.path.expanduser("~")
pid = os.getpid()


def write_json_atomic(target_path: str, payload: dict, mode: int) -> None:
    tmp_path = f"{target_path}.tmp.{pid}"
    try:
        os.unlink(tmp_path)
    except FileNotFoundError:
        pass
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


hook_script = os.path.join(plugin_dir, "server", "pre-invocation-hook.py")
hooks_cfg = {
    "chrome-sidepanel-user-message": {
        "PreInvocation": [
            {
                "type": "command",
                "command": f"{shlex.quote(py_bin)} {shlex.quote(hook_script)}",
                "timeout": 5,
            }
        ]
    }
}
write_json_atomic(os.path.join(plugin_dir, "hooks.json"), hooks_cfg, 0o644)

mcp_cfg = {
    "mcpServers": {
        "local_chrome": {
            "command": node_bin,
            "args": ["${PLUGIN_ROOT}/server/mcp-server.mjs"],
            "env": {
                "AG_CHROME_BRIDGE_VERSION": "3.5.1",
                "NODE_OPTIONS": "",
            },
        }
    }
}
write_json_atomic(os.path.join(plugin_dir, "mcp_config.json"), mcp_cfg, 0o644)

token_path = os.path.join(runtime_dir, "secret.token")
if not os.path.exists(token_path) or os.path.getsize(token_path) < 32:
    tmp_tok = f"{token_path}.tmp.{pid}"
    try:
        os.unlink(tmp_tok)
    except FileNotFoundError:
        pass
    fd_t = os.open(tmp_tok, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd_t, "w", encoding="utf-8") as handle:
        handle.write(secrets.token_hex(32) + "\n")
    os.chmod(tmp_tok, 0o600)
    os.replace(tmp_tok, token_path)
else:
    os.chmod(token_path, 0o600)

bundle_candidates = [
    "/Applications/Antigravity.app",
    os.path.join(home, "Applications", "Antigravity.app"),
]
allowed_bundles = [b for b in bundle_candidates if os.path.isdir(b)] or [detected_bundle]
allowed_parents = [
    os.path.join(b, "Contents", "Resources", "bin", "language_server")
    for b in allowed_bundles
]

policy = {
    "allowed_client_executables": [os.path.realpath(node_bin)],
    "allowed_client_script": os.path.join(plugin_dir, "server", "mcp-server.mjs"),
    "allowed_parent_paths": allowed_parents,
    "allowed_app_bundles": allowed_bundles,
    "required_team_id": "EQHXZ8M8AV",
    "required_bundle_id": "com.google.antigravity",
}
write_json_atomic(os.path.join(runtime_dir, "policy.json"), policy, 0o600)

nm_manifest = {
    "name": "com.local.chromebridge",
    "description": "Antigravity Chrome Native Messaging Host (hardened 0600 Unix socket)",
    "path": os.path.join(plugin_dir, "server", "native-host.py"),
    "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"],
}

app_support = os.path.join(home, "Library", "Application Support")
browser_roots = [
    os.path.join(app_support, "Google", "Chrome"),
    os.path.join(app_support, "Google", "Chrome Beta"),
    os.path.join(app_support, "Google", "Chrome Canary"),
    os.path.join(app_support, "Google", "Chrome for Testing"),
    os.path.join(app_support, "Chromium"),
]

for idx, browser_dir in enumerate(browser_roots):
    if idx == 0 or os.path.isdir(browser_dir):
        nm_dir = os.path.join(browser_dir, "NativeMessagingHosts")
        os.makedirs(nm_dir, exist_ok=True)
        write_json_atomic(os.path.join(nm_dir, "com.local.chromebridge.json"), nm_manifest, 0o644)
PY

if [[ -n "${ANTIGRAVITY_CSRF_TOKEN:-}" && -n "${ANTIGRAVITY_LS_ADDRESS:-}" ]]; then
  curl -sf --max-time 4 -H "Content-Type: application/json" \
    -H "x-codeium-csrf-token: ${ANTIGRAVITY_CSRF_TOKEN}" \
    -d '{"serverName": "chrome-bridge_local_chrome"}' \
    "http://${ANTIGRAVITY_LS_ADDRESS}/exa.language_server_pb.LanguageServerService/RefreshMcpServers" >/dev/null 2>&1 || true
fi

echo "Installed Antigravity for Chrome v3.5.1 at: ${PLUGIN_DIR}"
echo "Load unpacked extension in chrome://extensions from:"
echo "  ${PLUGIN_DIR}/extension"
