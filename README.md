# Antigravity for Chrome

[![CI](https://github.com/isaev4lex/antigravity-chrome/actions/workflows/ci.yml/badge.svg)](https://github.com/isaev4lex/antigravity-chrome/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/isaev4lex/antigravity-chrome)](https://github.com/isaev4lex/antigravity-chrome/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A clean-room, OWASP-hardened Manifest V3 Chrome extension, Chrome Side Panel, Gemini Sapphire live HUD, and Native Messaging MCP server for **macOS, Linux, and Windows** that connects **Google Antigravity** directly to a user's live signed-in Google Chrome session **with zero TCP ports, zero remote debugging, and zero third-party dependencies**.

## Why This Exists

Standard browser automation workflows force an unacceptable security and UX trade-off:
- Turning on `chrome://inspect/#remote-debugging` (`--remote-debugging-port`) opens a local TCP debugging endpoint reachable by other local user-space processes, or
- Falling back to an isolated headless/webview browser discards the user's existing authenticated sessions, cookies, hardware passkeys, and tab organization.

**Antigravity for Chrome** replaces TCP remote debugging with Chrome's Native Messaging pipeline bridged over an OS-locked local IPC channel (`0600` Unix domain socket on macOS/Linux; current-user SDDL `OVERLAPPED` Named Pipe on Windows) verified directly against OS kernel process tables and binary signatures.

## Architecture

```mermaid
flowchart LR
  AG["Google Antigravity\n(language_server on macOS / Linux / Windows)"] -->|stdio JSON-RPC 2.0| MCP["mcp-server.mjs\n(PersistentBridgeClient, 26 tools)"]
  MCP -->|0600 Unix Socket or SDDL Named Pipe\nKernel PID/UID/SID + argv/envp + Signature\n+ 256-bit CSPRNG token| NH["native-host.py\n(NativeBridgeBroker)"]
  NH -->|Chrome Native Messaging\n32-bit LE length-prefixed stdio| EXT["Antigravity MV3 Extension\n(Capability Membrane + Side Panel + HUD)"]
```

### Repository Layout

```text
extension/
├── manifest.json                      # MV3, strict CSP, http/https host scope, ⌘E / ⌘⇧E / ⌘⇧X
├── background/
│   ├── main.js                        # ExtensionApplication root orchestrator
│   ├── group-enforcer.js              # Non-bypassable Object-Capability Membrane sealing chrome.tabs/scripting/debugger
│   ├── constants.js                   # Immutable protocol & timing constants
│   ├── security-policy.js             # UrlAccessPolicy, CdpCommandGuard, SenderOriginGuard, PayloadSanitizer
│   ├── settings-store.js              # SettingsRepository (chrome.storage.local)
│   ├── activity-journal.js            # Bounded ring buffer (zero keystroke persistence)
│   ├── native-transport.js            # NativeMessagingTransport (jittered backoff + keepalive)
│   ├── tab-group-coordinator.js       # AsyncKeyedMutex + TabGroupCoordinator (1:1 blue Tab Groups)
│   ├── debugger-session-pool.js       # DebuggerSessionPool (coalesced attach, 6s auto-detach, JS dialogs, console)
│   ├── sidepanel-hub.js               # SidePanelHub (tab-scoped panel preserving group chat on close)
│   └── action-controller.js           # BrowserActionController (25 commands + parallel multi-tab engine)
├── content/
│   ├── scene-graph.js                 # WeakNodeRegistry, ElementSemantics, Shadow-DOM SceneGraphEngine
│   └── hud.js                         # Closed ShadowRoot + CSSStyleSheet + HermitePointerAnimator
└── sidepanel/
    ├── sidepanel.html                 # Accessible Gemini-themed Side Panel + image lightbox
    ├── sidepanel.css                  # Light/Dark Frosted Glass token system, reduced-motion/transparency support
    ├── markdown.js                    # Pure-DOM Markdown & code-block renderer (zero .innerHTML)
    └── sidepanel.js                   # PanelPortConnection + single-bubble turn coalescing Side Panel
server/
├── native-host.py                     # NativeBridgeBroker + AntigravityHubClient + PeerSecurityGuard
├── platform_security.py               # Cross-platform kernel inspectors (XNU / Linux /proc / Win32) & signature verifiers
├── win32_ipc.py                       # Windows SDDL OVERLAPPED Named Pipe + NT PEB / WinVerifyTrust inspector
├── mcp-server.mjs                     # SchemaGuard + PersistentBridgeClient + McpStdioServer
├── screenshot-file-guard.mjs          # ScreenshotFileGuard + EvalScriptGuard (0600 WxH screenshot writer & zero-token .js/.mjs eval loader)
├── ephemeral-screenshot-reaper.mjs    # EphemeralScreenshotReaper (TTL auto-cleanup preserving active/cited images)
├── upload-file-guard.mjs              # UploadFileGuard (OWASP-hardened local file reader & zero-dialog DOM/picker injector)
└── pre-invocation-hook.py             # Antigravity PreInvocation hook injecting visible USER_INPUT steps from Side Panel
plugin/
├── plugin.json                        # Antigravity plugin manifest
├── hooks.json                         # PreInvocation hook registration for Chrome Side Panel user messages
├── rules/chrome-usage.md              # Mandatory visual-first & tab-group-isolation usage rules
└── skills/chrome-bridge/SKILL.md      # Tool reference skill
scripts/
├── test.py                            # Cross-platform Python/Node syntax, AST, and security test runner
├── test.sh                            # POSIX wrapper for scripts/test.py
└── package_release.py                 # Deterministic release archive & SHA-256 builder
install.sh / uninstall.sh              # macOS & Linux installer and uninstaller
install.ps1 / uninstall.ps1            # Windows PowerShell installer and uninstaller
tests/
├── test_server_security.py            # Cross-platform kernel inspector, peer auth, transcript & media tests
└── test_extension_security.mjs        # Capability membrane, SSRF/CDP policy, focus & isolation tests
```

## Security Model (OWASP Top 10 Alignment)

See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability disclosure policy.

| Category | Threat Mitigated | Control Implemented |
| :--- | :--- | :--- |
| **A01: Broken Access Control** | Unauthorized local processes connecting to Chrome; agent or module accessing private non-grouped browser tabs or another conversation's tabs; static content scripts running in personal tabs; subframe spoofing; arbitrary file write via screenshots | Cross-platform kernel peer verification (`LOCAL_PEERPID` + `proc_pidinfo` + `KERN_PROCARGS2` + `codesign` on macOS; `SO_PEERCRED` + `/proc/<pid>` + root/SHA-256 verification on Linux; SDDL Named Pipe + `GetNamedPipeClientProcessId` + NT PEB + `WinVerifyTrust`/SHA-256 on Windows; `NODE_OPTIONS`/`DYLD_*`/`LD_PRELOAD` blocking); **Non-Bypassable Object-Capability Membrane (`GroupCapabilityEnforcer`)** sealing `chrome.tabs`, `chrome.windows`, `chrome.tabGroups`, `chrome.scripting`, and `chrome.debugger` (`writable: false, configurable: false`) at Service Worker startup so non-grouped tabs cannot be scripted, debugged, screenshotted, seized, or have their URLs/titles read; **Zero Static Content Scripts** + full `AG_CONTENT_TEARDOWN` on ungroup; **1:1 Fail-Closed Conversation-to-Tab-Group Isolation**; strict `SenderOriginGuard`; `ScreenshotFileGuard` realpath & pre-`mkdirSync` protected-dir check across macOS, Linux, and Windows |
| **A02: Cryptographic Failures** | Socket/token race conditions (`umask` exposure) or timing attacks; sensitive input leakage | `bridge.sock` guarded by `bridge.lock` (`flock`) and bound under `os.umask(0o177)` (`0600` at inode creation); `secret.token` created via `os.open(..., 0o600)`; 256-bit `secrets.token_hex(32)` verified via `hmac.compare_digest` + post-auth kernel birth-timestamp TOCTOU re-check; automatic password/OTP/card redaction in DOM tree, HUD, and logs |
| **A03: Injection** | DOM XSS in Side Panel / HUD; prototype pollution; selector script injection; webpage prompt injection | Zero `.innerHTML` across entire codebase; strict `extension_pages` CSP (`script-src 'self'; object-src 'none'`); `SchemaGuard` & `PayloadSanitizer` strip `__proto__`/`constructor`/`prototype`; parameterized `executeScript` / message passing; `<untrusted_webpage_content>` framing |
| **A04: Insecure Design** | Local file exfiltration, cross-domain `HttpOnly` cookie theft, storage theft, focus hijacking, or cross-target escape via raw CDP | `CdpCommandGuard` blocks `DOM.setFileInputFiles`, `Storage.*`, `IndexedDB.*`, `CacheStorage.*`, `ServiceWorker.*`, `IO.*`, `FileSystem.*`, `Network.getAllCookies`, `Network.getCookies`, `Network.clearBrowserCookies`, `Browser.*`, `Target.*`, `Fetch.*`, `Page.setDownloadBehavior`, `Page.setBypassCSP`, `Page.bringToFront`, and `Security.setIgnoreCertificateErrors` |
| **A05: Security Misconfiguration** | `file://` local filesystem reads, `chrome://` settings tampering, extension fingerprinting | `host_permissions` scoped strictly to `http://*/*` and `https://*/*`; zero `web_accessible_resources`; closed Shadow DOM + `adoptedStyleSheets` (`CSSStyleSheet`) |
| **A06: Vulnerable Components** | Supply-chain compromises in npm/PyPI dependencies | **Zero external dependencies** (`0` npm packages, `0` PyPI packages) |
| **A07: AuthN Failures** | PID recycling race between socket connect and token verification | `PeerSecurityGuard` records kernel microsecond process start time `(pbi_start_tvsec, pbi_start_tvusec)` before and after token check |
| **A08: Data Integrity** | Malformed JSON-RPC frames, Native Messaging 1 MiB overflow, or unbounded memory consumption | Strict JSON Schema validation (including array items), 980 KB Host->Extension frame guard + 550 KB transcript byte cap, 24 MiB stream caps, bounded client semaphores (`MAX_CONCURRENT_CLIENTS=16`, `MAX_INFLIGHT_PER_CLIENT=32`) |
| **A09: Logging & Monitoring** | Unbounded log disk growth or keystroke logging | `RotatingAuditLogger` (`0600`, 2 MB cap) logs connection security events without action payloads or typed text |
| **A10: SSRF** | Cloud metadata pivot, link-local / wildcard pivot, or `javascript:`/`data:`/`file:` navigation | `UrlAccessPolicy` enforces `http:`/`https:` across top-level tabs and subframes, strips trailing dots, and blocks `0.0.0.0/8`, `169.254.0.0/16` (`169.254.169.254`, `169.254.170.2`), `metadata.google.internal`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`, and IPv4-mapped IPv6 equivalents |

## Key Capabilities

- **1:1 Chrome Tab Group = 1 Antigravity Conversation:**
  - Click the **Antigravity** toolbar icon or press `⌘E` (`Ctrl+E`) on any ungrouped tab to create a dedicated **blue Chrome Tab Group** and start a clean **New Conversation** in Chrome's Side Panel.
  - Sending your first prompt starts a real **Antigravity Conversation** (visible immediately in Antigravity Desktop) and **automatically renames the blue Chrome Tab Group to match the conversation's auto-generated title**.
  - Closing the Side Panel (`×` or `⌘E`) preserves the blue Tab Group and its bound conversation so reopening the panel inside that group resumes the exact same chat; clicking `× Ungroup` or deleting/archiving the conversation in Antigravity Desktop ungroups all tabs in that group.
- **Single-Bubble Turn Coalescing & Live Action Trace:**
  - Multi-step browser turns coalesce intermediate tool invocations and progress notes into a single assistant card with an expandable `N actions` trace and one final response.
- **Real Antigravity Model Catalog & Live 5h / 7d Quotas:**
  - Dynamically fetches your account's live model catalog, canonical effort tiers, and remaining 5-hour (`5h`) and weekly (`7d`) quotas directly from the verified local `LanguageServerService` (`GetAvailableModels`, `GetCascadeModelConfigData`, `RetrieveUserQuotaSummary`) in ~3 ms with zero hardcoded model IDs and zero standalone CLI subprocesses touching macOS Keychain.
- **Universal File & Photo Uploads (`+`, Drag & Drop, `⌘V` / `Ctrl+V` Paste, `.HEIC` / RAW Support):**
  - Attach screenshots, `.HEIC` / `.HEIF` / `.AVIF` / `.JXL` / `.TIFF` / `.BMP` / Camera RAW photos (transcoded automatically via macOS `/usr/bin/sips` or Linux/Windows `magick` / `heif-convert` / `ffmpeg` when installed), PDFs, Office docs, audio, video, code, or extensionless dotfiles (`Dockerfile`, `Makefile`, `.gitignore`).
  - Only dangerous executable/installer binaries (`.exe`, `.dmg`, `.pkg`, `.app`, `.dylib`, etc.) are blocked.
- **Parallel Multi-Tab Fleet Execution, Smart Deduplication & Zero Focus Stealing:**
  - `chrome_open_tabs` and lock-split `chrome_open_tab` spawn and load up to 20 background tabs concurrently in parallel inside the conversation's blue Tab Group (including child subagents via automatic parent-conversation group inheritance), while clicks, typing, key presses, and scrolling execute concurrently across hidden background tabs without dropping events.
  - Duplicate requests for the same URL automatically coalesce and reuse the already-open grouped tab (canonicalizing trailing slashes, `www.`, HSTS upgrades, SPA boot hashes, locale homepages, and redirects) so identical tabs never pile up.
  - All agent actions (`chrome_open_tab`, `chrome_activate_tab`, `target="_blank"` / `window.open` popups triggered during agent clicks, and `Page.bringToFront` blocking) preserve your active tab and window focus 100% mechanically in the background until you choose to view a tab yourself.
  - Automatically falls back to top-frame W3C DOM synthesis and pre-/post-verified `captureAuthorizedActiveTab` when password managers or privacy extensions inject `chrome-extension://` subframes that block `chrome.debugger.attach`.
- **Gemini Sapphire Live HUD:**
  - Dispatches multi-step curved CDP `mouseMoved` hover waypoints, natural click dwell, and trusted `mouseWheel` scrolling synchronized with a Cubic Hermite Spline pointer, click shockwaves, and double-rAF screenshot cloaking.

## Requirements

- **Operating System:** **macOS** 13+ (Apple Silicon or Intel), **Linux** (x86_64 or ARM64), or **Windows** 10/11 (x64 or ARM64)
- **Google Antigravity** desktop installation
- **Google Chrome** 116+ (Stable, Beta, Canary, Dev, or Chromium)
- **Python** 3.9+ and **Node.js** 18+ (standard library only; zero npm or PyPI packages)

## Quick Install

You can either download the latest pre-packaged archive (`antigravity-chrome-v*.zip` or `.tar.gz`, verified against `SHA256SUMS.txt`) from [**GitHub Releases**](https://github.com/isaev4lex/antigravity-chrome/releases/latest) or clone the repository directly.

### macOS & Linux

```bash
git clone https://github.com/isaev4lex/antigravity-chrome.git
cd antigravity-chrome
chmod +x install.sh uninstall.sh scripts/test.sh
./install.sh
```

### Windows (PowerShell)

```powershell
git clone https://github.com/isaev4lex/antigravity-chrome.git
cd antigravity-chrome
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

### Load the Extension in Google Chrome

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select:
   - **macOS / Linux:** `~/.gemini/config/plugins/chrome-bridge/extension`
   - **Windows:** `%USERPROFILE%\.gemini\config\plugins\chrome-bridge\extension`
3. Restart or refresh MCP servers in **Google Antigravity** so `chrome-bridge_local_chrome` loads.

### Uninstall

- **macOS & Linux:** `./uninstall.sh`
- **Windows:** `powershell -ExecutionPolicy Bypass -File .\uninstall.ps1`

## Running the Security & Unit Test Suite

```bash
# macOS, Linux, or Windows:
python3 scripts/test.py
# (or `python scripts/test.py` on Windows, or `./scripts/test.sh` on macOS/Linux)
```

## Keyboard Shortcuts

| Shortcut (macOS / Windows & Linux) | Action |
| :--- | :--- |
| `⌘E` / `Ctrl+E` | Toggle Antigravity Side Panel (creates a new blue Tab Group if tab is ungrouped) |
| `⌘⇧E` / `Ctrl+Shift+E` | Open and focus the Side Panel prompt input |
| `⌘⇧X` / `Ctrl+Shift+X` | Immediately stop all active browser actions and detach debugger |

## 26 MCP Tools Reference

| Tool | Debugger Bar | Description |
| :--- | :---: | :--- |
| `chrome_status` | No | Connection status, version, `isolationMode`, this conversation's blue Tab Group, grouped tab count, and open JS dialogs |
| `chrome_list_tabs` | No | List open tabs strictly inside this conversation's own blue Tab Group (`windowId`, `urlFilter`) |
| `chrome_group_tabs` | No | List or release tabs from this conversation's blue Tab Group (`list`, `ungroup_tab`, `ungroup_all`) |
| `chrome_open_tab` | No | Open or reuse `http(s)` URL strictly in the background inside this conversation's blue Tab Group (lock-free parallel loading; auto-deduplicates same-URL & redirected tabs; zero focus stealing) |
| `chrome_open_tabs` | No | Open 1 to 20 `http(s)` URLs simultaneously in parallel inside this conversation's blue Tab Group for concurrent multi-tab execution |
| `chrome_navigate` | No | Navigate tab to `http(s)` URL or `"reload"` |
| `chrome_activate_tab` | No | Background readiness check preserving the user's active tab and window focus |
| `chrome_close_tab` | No | Close tab by `tabId` |
| `chrome_read_page` | No | Semantic accessibility & interactive tree (pierces open Shadow DOM, `[ref_N]` handles, redacts credentials) |
| `chrome_find` | No | Ranked search across visible DOM + open Shadow DOM by label, testid, role, or selector |
| `chrome_get_page_text` | No | Extract visible `innerText` across frames |
| `chrome_wait_for` | No | `MutationObserver` wait for selector, text, or URL substring (`visible` / `hidden`) |
| `chrome_move_cursor` | Auto-detaches | Fly live Hermite-spline Gemini cursor to `ref`, `selector`, or `(x, y)` |
| `chrome_click` | Auto-detaches | Fly cursor, render shockwave, and dispatch trusted click (`left`, `right`, `middle`, double-click) |
| `chrome_drag` | Auto-detaches | Drag smoothly between elements/coordinates with Bezier vector trail |
| `chrome_type` | Auto-detaches | Focus target, optional cross-platform `clear`, type UTF-8 text, auto-redact sensitive fields |
| `chrome_select_option` | No | Select native `<select>` option by `value`, `label`, or `optionIndex` |
| `chrome_upload_file` | Auto-detaches | Attach local document/image to `<input type="file">`, Shadow DOM inputs, or dynamic upload buttons without opening OS file dialogs |
| `chrome_press_key` | Auto-detaches | Send trusted key press with optional modifiers |
| `chrome_scroll` | Auto-detaches | Scroll window or scrollable container (`ref` or `selector`) |
| `chrome_handle_dialog` | Auto-detaches | Accept or dismiss `alert`, `confirm`, `prompt`, or `beforeunload` modal dialogs |
| `chrome_read_console` | Auto-detaches | Read buffered console logs/warnings/errors and uncaught page exceptions |
| `chrome_eval` | Auto-detaches | Evaluate inline JS `expression` or local `.js`/`.mjs` `expressionFile` via CDP (`awaitPromise`, `frameUrlIncludes`) |
| `chrome_screenshot` | Auto-detaches | Capture clean viewport or full-page screenshot (double-rAF HUD cloak + safe `savePath` with `WxH` pixel receipt) |
| `chrome_cdp` | Auto-detaches | Send tab-scoped CDP command (cookie-exfiltration & browser-escape methods blocked) |
| `chrome_detach` | - | Immediately detach debugger from one or all tabs |

## Proposed Upstream Antigravity RPCs (For First-Party Google Integration)

Today, `product.v1.ConversationService` exposes `CreateConversation`, `ListConversations`, `GetConversation`, `UpdateConversation`, and `DeleteConversation`, `exa.language_server_pb.LanguageServerService` serves live model/effort/quota catalogs, and `agentapi send-message` + `PreInvocation` hooks deliver follow-up turns into an existing conversation. Adding two public Connect RPCs to `product.v1.ConversationService` would make first-party Chrome integration completely self-contained on stable public contracts:

1. `SendUserMessage(conversationId, prompt, media?, model?)` - appends a first-class visible `USER_INPUT` turn (including native media URIs) directly to an existing conversation timeline without requiring a `PreInvocation` hook.
2. `ListModels()` - exposes the user's entitled model catalog, effort tiers, and quota buckets on `product.v1.ConversationService` alongside conversation lifecycle RPCs.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
