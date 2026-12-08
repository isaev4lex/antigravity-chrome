$ErrorActionPreference = "Stop"

$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$UserHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$PluginDir = Join-Path $UserHome ".gemini\config\plugins\chrome-bridge"
$RuntimeDir = Join-Path $UserHome ".gemini\chrome-bridge"
$ExtId = "eafjanjkfecnganeedkccdidbpbfojlb"
$ResetRules = ($args -contains "--reset-rules")

function Resolve-NodeBinary {
  $cmd = Get-Command node -ErrorAction SilentlyContinue
  if ($cmd -and (Test-Path $cmd.Source)) { return $cmd.Source }
  foreach ($cand in @(
    "$env:ProgramFiles\nodejs\node.exe",
    "$env:LOCALAPPDATA\Programs\nodejs\node.exe",
    "$env:NVM_SYMLINK\node.exe"
  )) {
    if ($cand -and (Test-Path $cand)) { return $cand }
  }
  throw "Node.js (v18+) is required. Install it from https://nodejs.org or winget install OpenJS.NodeJS.LTS."
}

function Resolve-PythonBinary {
  $candidates = @()
  foreach ($name in @("python", "python3")) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and ($cmd.Source -notlike "*\WindowsApps\*")) {
      $candidates += $cmd.Source
    }
  }
  $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
  if ($pyLauncher) {
    try {
      $resolved = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null).Trim()
      if ($resolved -and (Test-Path $resolved)) { $candidates += $resolved }
    } catch {}
  }
  if ($env:LOCALAPPDATA) {
    $localPy = Get-ChildItem -Path "$env:LOCALAPPDATA\Programs\Python\Python*\python.exe" -ErrorAction SilentlyContinue |
      Sort-Object FullName -Descending |
      Select-Object -ExpandProperty FullName
    if ($localPy) { $candidates += $localPy }
  }
  foreach ($cand in $candidates) {
    try {
      $exe = (& $cand -c "import sys; assert sys.version_info >= (3, 9); print(sys.executable)" 2>$null).Trim()
      if ($exe -and (Test-Path $exe)) { return $exe }
    } catch {}
  }
  throw "Python 3.9+ is required. Install it from https://python.org or winget install Python.Python.3.12."
}

$NodeBin = Resolve-NodeBinary
$PythonBin = Resolve-PythonBinary

New-Item -ItemType Directory -Force -Path $PluginDir | Out-Null
New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

# Lock runtime directory ACL strictly to current Windows user
try {
  $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  & icacls $RuntimeDir /inheritance:r /grant:r "${CurrentUser}:(OI)(CI)F" | Out-Null
} catch {}

foreach ($sub in @("extension", "server", "skills", "assets")) {
  $dst = Join-Path $PluginDir $sub
  if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
}

Copy-Item -Recurse -Force (Join-Path $RepoDir "extension") (Join-Path $PluginDir "extension")
Copy-Item -Recurse -Force (Join-Path $RepoDir "server") (Join-Path $PluginDir "server")
Copy-Item -Recurse -Force (Join-Path $RepoDir "plugin\skills") (Join-Path $PluginDir "skills")
Copy-Item -Recurse -Force (Join-Path $RepoDir "plugin\assets") (Join-Path $PluginDir "assets")
Copy-Item -Force (Join-Path $RepoDir "plugin\plugin.json") (Join-Path $PluginDir "plugin.json")

$RulesDst = Join-Path $PluginDir "rules"
if ($ResetRules -or -not (Test-Path (Join-Path $RulesDst "*.md"))) {
  if (Test-Path $RulesDst) { Remove-Item -Recurse -Force $RulesDst }
  Copy-Item -Recurse -Force (Join-Path $RepoDir "plugin\rules") $RulesDst
}

Get-ChildItem -Path $PluginDir -Recurse -Force -Include "__pycache__", ".DS_Store" -ErrorAction SilentlyContinue |
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

$CmdLauncher = Join-Path $PluginDir "server\native-host.cmd"
$NativePy = Join-Path $PluginDir "server\native-host.py"
$LauncherContent = "@echo off`r`n`"$PythonBin`" -u `"$NativePy`" %*`r`n"
Set-Content -Path $CmdLauncher -Value $LauncherContent -Encoding ASCII

$SetupScript = @'
import hashlib
import json
import os
import secrets
import subprocess
import sys

plugin_dir, runtime_dir, ext_id, node_bin, py_bin, cmd_launcher, home = sys.argv[1:8]

def write_json(target_path: str, payload: dict) -> None:
    tmp_path = f"{target_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")
    os.replace(tmp_path, target_path)

hook_script = os.path.join(plugin_dir, "server", "pre-invocation-hook.py")
hook_cmd = subprocess.list2cmdline([py_bin, hook_script])
hooks_cfg = {
    "chrome-sidepanel-user-message": {
        "PreInvocation": [
            {
                "type": "command",
                "command": hook_cmd,
                "timeout": 5,
            }
        ],
        "PreToolUse": [
            {
                "matcher": "call_mcp_tool|.*chrome-bridge.*|chrome_.*",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 5,
                    }
                ],
            }
        ],
    }
}
write_json(os.path.join(plugin_dir, "hooks.json"), hooks_cfg)

mcp_cfg = {
    "mcpServers": {
        "local_chrome": {
            "command": node_bin,
            "args": ["${PLUGIN_ROOT}/server/mcp-server.mjs"],
            "env": {
                "AG_CHROME_BRIDGE_VERSION": "3.7.2",
                "NODE_OPTIONS": "",
            },
        }
    }
}
write_json(os.path.join(plugin_dir, "mcp_config.json"), mcp_cfg)

token_path = os.path.join(runtime_dir, "secret.token")
if not os.path.exists(token_path) or os.path.getsize(token_path) < 32:
    with open(token_path, "w", encoding="utf-8") as fh:
        fh.write(secrets.token_hex(32) + "\n")

search_roots = [
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Antigravity"),
    os.path.join(os.environ.get("ProgramFiles", ""), "Antigravity"),
    os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Antigravity"),
    os.path.join(home, ".gemini", "antigravity"),
]
parent_bins: list[str] = []
parent_hashes: list[str] = []
for root in search_roots:
    if not root or not os.path.isdir(root):
        continue
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            low = fn.lower()
            if low.startswith("language_server") and low.endswith(".exe"):
                full = os.path.normcase(os.path.realpath(os.path.join(dirpath, fn)))
                if full not in parent_bins:
                    parent_bins.append(full)
                    try:
                        h = hashlib.sha256()
                        with open(full, "rb") as bfh:
                            for chunk in iter(lambda: bfh.read(131072), b""):
                                h.update(chunk)
                        parent_hashes.append(h.hexdigest().lower())
                    except OSError:
                        pass

policy = {
    "allowed_client_executables": [os.path.normcase(os.path.realpath(node_bin))],
    "allowed_client_script": os.path.normcase(os.path.realpath(os.path.join(plugin_dir, "server", "mcp-server.mjs"))),
    "allowed_parent_paths": parent_bins,
    "allowed_parent_sha256": parent_hashes,
    "allowed_app_bundles": [],
    "required_team_id": "",
    "required_bundle_id": "",
}
write_json(os.path.join(runtime_dir, "policy.json"), policy)

nm_manifest_path = os.path.join(plugin_dir, "server", "com.local.chromebridge.json")
nm_manifest = {
    "name": "com.local.chromebridge",
    "description": "Antigravity Chrome Native Messaging Host (current-user Named Pipe)",
    "path": cmd_launcher,
    "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"],
}
write_json(nm_manifest_path, nm_manifest)
'@

$TempPy = Join-Path $env:TEMP "ag_chrome_setup_$PID.py"
try {
  Set-Content -Path $TempPy -Value $SetupScript -Encoding UTF8
  & $PythonBin $TempPy $PluginDir $RuntimeDir $ExtId $NodeBin $PythonBin $CmdLauncher $UserHome
  if ($LASTEXITCODE -ne 0) { throw "Manifest configuration script failed" }
} finally {
  Remove-Item -Force $TempPy -ErrorAction SilentlyContinue
}

$ManifestJsonPath = Join-Path $PluginDir "server\com.local.chromebridge.json"
foreach ($regBase in @(
  "HKCU:\Software\Google\Chrome\NativeMessagingHosts",
  "HKCU:\Software\Chromium\NativeMessagingHosts"
)) {
  $keyPath = Join-Path $regBase "com.local.chromebridge"
  New-Item -Path $keyPath -Force | Out-Null
  Set-ItemProperty -Path $keyPath -Name "(Default)" -Value $ManifestJsonPath
}

Write-Host "Installed Antigravity for Chrome v3.7.2 at: $PluginDir"
Write-Host "Load unpacked extension in chrome://extensions from:"
Write-Host "  $(Join-Path $PluginDir 'extension')"
