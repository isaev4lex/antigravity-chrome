# Security Policy & Architecture

## Defense-in-Depth Overview

Antigravity for Chrome bridges a desktop AI agent (`Google Antigravity`) to a user's live, authenticated Google Chrome profile. Because live browsers hold active session cookies, passkeys, and personal tabs, every boundary in this project is fail-closed by default.

### 1. Zero TCP Listeners & Cross-Platform Kernel Peer Verification (`server/native-host.py`, `server/platform_security.py`, `server/win32_ipc.py`)
- **No `--remote-debugging-port`:** No TCP or HTTP listener is ever opened on any operating system.
- **OS-Locked Local IPC Transport:**
  - **macOS & Linux:** `~/.gemini/chrome-bridge/bridge.sock` is serialized by `CrossPlatformFileLock` (`flock` on `bridge.lock`) and bound under `umask(0177)` so its inode permissions are `0600` before `bind()` returns.
  - **Windows:** `\\.\pipe\ag-chrome-bridge-<sha256_home_20>` is opened as a full-duplex `FILE_FLAG_OVERLAPPED` Named Pipe with `PIPE_REJECT_REMOTE_CLIENTS` and an explicit NT Kernel SDDL DACL (`D:P(A;;GA;;;{SID})`) restricting access strictly to the current Windows user's SID.
- **Kernel Credential, Ancestry & Signature Chain (Zero `/bin/ps` or `tasklist` Subprocesses):**
  1. **Peer Identity:**
     - **macOS:** `getsockopt(SOL_LOCAL, LOCAL_PEERCRED)` + `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` + `proc_pidinfo(PROC_PIDTBSDINFO)` via `libSystem.B.dylib`.
     - **Linux:** `getsockopt(SOL_SOCKET, SO_PEERCRED)` + `/proc/<pid>/{stat,exe}` parsed via `rpartition(")")` (defeating process `comm` parenthesis spoofing and rejecting ` (deleted)` unlinked binaries).
     - **Windows:** `GetNamedPipeClientProcessId` + `OpenProcess` + `OpenProcessToken`/`ConvertSidToStringSidW` + `QueryFullProcessImageNameW` + `GetProcessTimes` (`FILETIME` 100-ns creation timestamp) + `NtQueryInformationProcess` (`InheritedFromUniqueProcessId`).
  2. **Invocation & Environment Inspection:** Reads peer `argv` and `envp` directly from kernel/PEB memory (`KERN_PROCARGS2` on macOS, `/proc/<pid>/{cmdline,environ}` on Linux, 64-bit `RTL_USER_PROCESS_PARAMETERS` via `ReadProcessMemory` on Windows), requiring exact 2-argument `[node, mcp-server.mjs]` and rejecting runtime injection variables (`NODE_OPTIONS`, `DYLD_*`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`).
  3. **Binary Authenticity:**
     - **macOS:** Verifies `language_server` and `Antigravity.app` via `/usr/bin/codesign --verify --strict` against Apple Developer Team ID `EQHXZ8M8AV` and bundle identifier `com.google.antigravity`.
     - **Linux:** Requires root-owned non-writable system binaries (`uid == 0`, no group/world write) or an install-pinned SHA-256 binary digest.
     - **Windows:** Verifies Microsoft Authenticode signatures via `wintrust.WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) or an install-pinned SHA-256 binary digest.
  4. **TOCTOU Birth Recheck:** Constant-time 256-bit token authentication (`hmac.compare_digest`) is followed by a second kernel process birth-timestamp check before accepting any command, defeating PID-reuse TOCTOU races across all three OS kernels.

### 2. Non-Bypassable Object-Capability Membrane (`extension/background/group-enforcer.js`)
- At Service Worker startup, `GroupCapabilityEnforcer` captures the raw `chrome.tabs`, `chrome.windows`, `chrome.tabGroups`, `chrome.scripting`, and `chrome.debugger` bindings into ES2022 hardware-private `#` fields and seals their public methods with `{ writable: false, configurable: false }`.
- Personal ungrouped tabs and foreign tab groups have their `url`, `pendingUrl`, `title`, and `favIconUrl` redacted at the capability layer and cannot be scripted, debugged, screenshotted, duplicated, or grouped without an explicit user gesture.
- Each Antigravity conversation is strictly isolated 1:1 to its own blue Chrome Tab Group (`TAB_WRONG_CONVERSATION` / `TAB_OUTSIDE_GROUP`).

### 3. CDP Exfiltration & SSRF Protections (`extension/background/security-policy.js`)
- `CdpCommandGuard` blocks browser-wide and credential-exfiltrating CDP methods (`Network.getAllCookies`, `Network.getCookies`, `Storage.*`, `IndexedDB.*`, `CacheStorage.*`, `ServiceWorker.*`, `DOM.setFileInputFiles`, `IO.*`, `FileSystem.*`, `Target.*`, `Browser.*`, `Fetch.*`, `Page.setBypassCSP`, `Security.setIgnoreCertificateErrors`).
- `UrlAccessPolicy` restricts automation to `http:` and `https:` and blocks IPv4/IPv6 cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`, `0.0.0.0/8`, `[::]`, and IPv4-mapped IPv6 forms).
- `ElementSemantics.isSensitive` automatically redacts password, TOTP, PIN, and payment-card fields from scene snapshots, HUD chips, and activity journals.

### 4. Zero Supply-Chain Dependencies
- `0` npm dependencies (`server/mcp-server.mjs` uses Node.js built-ins only).
- `0` PyPI dependencies (`server/native-host.py` and `server/pre-invocation-hook.py` use Python standard library only).
- Zero `.innerHTML` across the entire extension (`extension_pages` CSP enforces `script-src 'self'; object-src 'none'`).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Instead, use GitHub's **Report a vulnerability** button under this repository's **Security -> Advisories** tab so findings can be triaged and patched privately before disclosure.
