# Security Policy & Architecture

## Defense-in-Depth Overview

Antigravity for Chrome bridges a desktop AI agent (`Google Antigravity`) to a user's live, authenticated Google Chrome profile. Because live browsers hold active session cookies, passkeys, and personal tabs, every boundary in this project is fail-closed by default.

### 1. Zero TCP Listeners & XNU Kernel Peer Verification (`server/native-host.py`)
- **No `--remote-debugging-port`:** No TCP or HTTP listener is ever opened.
- **Atomic `0600` Socket:** `~/.gemini/chrome-bridge/bridge.sock` is serialized by `flock` (`bridge.lock`) and bound under `umask(0177)` so its inode permissions are `0600` before `bind()` returns.
- **Kernel Credential & Ancestry Chain:** On every Unix socket connection, `PeerSecurityGuard` queries XNU kernel tables directly via `libSystem.B.dylib` (zero `/bin/ps` subprocesses):
  1. `getsockopt(SOL_LOCAL, LOCAL_PEERCRED)` and `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` verify peer UID matches `getuid()`.
  2. `proc_pidinfo(PROC_PIDTBSDINFO)` + `proc_pidpath` record the peer executable, PPID, and microsecond birth time `(pbi_start_tvsec, pbi_start_tvusec)`.
  3. `sysctl(CTL_KERN, KERN_PROCARGS2)` requires exact 2-argument invocation `[node, mcp-server.mjs]` and rejects dangerous environment injection (`NODE_OPTIONS`, `DYLD_INSERT_LIBRARIES`, `DYLD_*_PATH`).
  4. Parent (`language_server`) and app bundle (`Antigravity.app`) signatures are verified via `/usr/bin/codesign --verify --strict` against Apple Developer Team ID `EQHXZ8M8AV` and bundle identifier `com.google.antigravity`.
  5. Constant-time 256-bit token authentication (`hmac.compare_digest`) is followed by a second `proc_pidinfo` birth-timestamp check to defeat PID-reuse TOCTOU races.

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
