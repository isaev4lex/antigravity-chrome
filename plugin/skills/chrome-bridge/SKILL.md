---
name: chrome-bridge
description: Control the user's live signed-in Google Chrome via the Antigravity Chrome extension (`chrome-bridge_local_chrome` MCP server: blue tab grouping, live Gemini cursor/HUD, zero-banner DOM scene graph, zero TCP ports, zero remote debugging).
---

# Antigravity for Chrome (`chrome-bridge_local_chrome`)

## Architecture & Security Guarantees
- **Zero TCP ports & zero remote debugging (macOS, Linux, Windows):** Uses Chrome Native Messaging over an atomic `0600` Unix domain socket (`~/.gemini/chrome-bridge/bridge.sock` on macOS/Linux) or an explicit current-user SDDL `OVERLAPPED` Named Pipe (`\\.\pipe\ag-chrome-bridge-<hash>` on Windows) verified via OS kernel process credentials (`LOCAL_PEERPID` + `proc_pidinfo` + `KERN_PROCARGS2` + Apple `codesign` on macOS; `SO_PEERCRED` + `/proc/<pid>` + root/SHA-256 check on Linux; `GetNamedPipeClientProcessId` + NT PEB + `WinVerifyTrust`/SHA-256 on Windows; `NODE_OPTIONS`/`DYLD_*`/`LD_PRELOAD` env rejection) + constant-time 256-bit token.
- **Persistent Multiplexed Client:** Authenticates once and streams concurrent RPC calls in `<0.3ms`.
- **OWASP Hardened:** Blocks `file:`, `javascript:`, `chrome:`, `0.0.0.0`, link-local `169.254.0.0/16` / `fe80::/10`, cloud metadata SSRF IPs (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `fd00:ec2::254`, IPv4-mapped IPv6), file-upload/cookie/storage-exfiltration & target-escape CDP methods (`DOM.setFileInputFiles`, `Storage.*`, `IndexedDB.*`, `CacheStorage.*`, `ServiceWorker.*`, `Network.getAllCookies`, `Network.clearBrowserCookies`, `Page.setBypassCSP`, `Target.*`, `Browser.*`, `Fetch.*`), and sensitive input leaks (`password`, `one-time-code`, `cc-*`).
- **Unbypassable 1:1 Tab-Group Capability Membrane (`GroupCapabilityEnforcer`, OWASP A01):** Zero content scripts run on personal tabs (`manifest.json` has no static `content_scripts`), and `GroupCapabilityEnforcer` seals `chrome.tabs`, `chrome.windows`, `chrome.tabGroups`, `chrome.scripting`, and `chrome.debugger` (`writable: false, configurable: false`) at Service Worker boot so non-grouped tabs can NEVER be inspected, mutated, debugged, screenshotted, seized, or even have their URLs/titles read. When a third-party extension (`1Password`, `Proton Pass`, `Ghostery`) injects a `chrome-extension://` subframe that blocks `chrome.debugger.attach`, actions fall back seamlessly to top-frame W3C DOM synthesis and pre-/post-verified `captureAuthorizedActiveTab`. Each Antigravity conversation owns one dedicated blue Chrome Tab Group whose title mirrors the conversation's auto-generated title. Closing the Side Panel (`×` or `⌘E`) preserves the blue Tab Group and its bound conversation so reopening the panel inside the group resumes the exact same chat; clicking `× Ungroup` or deleting the conversation in Antigravity Desktop automatically ungroups its Chrome tabs. Opening a new tab (`⌘T`) or switching outside a conversation's blue group natively hides the Side Panel (`enabled: false` globally, `open({ tabId })` per grouped tab). Clicking the toolbar icon or pressing `⌘E` on an ungrouped tab creates a brand-new blue Tab Group named `"Antigravity"` and opens a fresh chat in 1 click; `⌘⇧E` focuses input; `⌘⇧X` stops all actions immediately.
- **Real Antigravity Models & Visible User-Message Sync (`hooks.json`):** The Side Panel fetches the live model catalog, effort tiers, and 5h/7d quotas directly from the verified local `LanguageServerService` RPCs (`GetAvailableModels`, `GetCascadeModelConfigData`, `RetrieveUserQuotaSummary`) without spawning CLI subprocesses, and injects follow-up prompts into existing Antigravity conversations as native `userMessage` steps via the bundled `PreInvocation` hook so they render visibly as user bubbles in Antigravity Desktop.

## 26 MCP Tools (`chrome-bridge_local_chrome`)
- `chrome_status` - extension health, version, `isolationMode`, this conversation's blue Tab Group, grouped tab count, and open JS dialogs.
- `chrome_list_tabs` - list open tabs strictly inside this conversation's own blue Tab Group (`windowId?`, `urlFilter?`). Call first to see open grouped tabs.
- `chrome_group_tabs` - list or release tabs from this conversation's blue Tab Group (`list`, `ungroup_tab`, `ungroup_all`; agents cannot seize ungrouped personal tabs).
- `chrome_open_tab` - open `http(s)` URL strictly in the background inside this conversation's blue Tab Group (lock-free parallel loading; reuses any existing tab in this group that already has the same page open; never steals the user's active tab focus).
- `chrome_open_tabs` - open 1 to 20 `http(s)` URLs simultaneously in parallel inside this conversation's blue Tab Group and return all `tabId`s at once for parallel multi-tab workflows.
- `chrome_navigate` - navigate tab to `http(s)` URL or `"reload"`.
- `chrome_activate_tab` - no-op background readiness check (preserves the user's active tab and window focus; all tools work directly on background tabs).
- `chrome_close_tab` - close tab.
- `chrome_read_page` - semantic accessibility/interactive tree piercing open Shadow DOM with `[ref_N]` handles (zero debugger bar).
- `chrome_find` - ranked search across visible DOM + open Shadow DOM returning `[ref_N]` handles and coordinates (zero debugger bar).
- `chrome_get_page_text` - extract visible `innerText` across frames (zero debugger bar).
- `chrome_wait_for` - `MutationObserver`-backed wait for `selector`, `text`, or `urlIncludes` (`visible` / `hidden`, zero debugger bar).
- `chrome_move_cursor` - fly live Hermite-spline Gemini cursor to `ref`, `selector`, or `(x, y)`.
- `chrome_click` - fly cursor, render shockwave ripple, and dispatch trusted click (`left`, `right`, `middle`, `clickCount`).
- `chrome_drag` - drag between elements/coordinates with Bezier vector trail.
- `chrome_type` - focus target, optional cross-platform `clear`, type UTF-8 `text`, optional `pressEnter`, auto-redaction on sensitive fields.
- `chrome_select_option` - select native `<select>` option by `value`, `label`, or `optionIndex` with bubbling `input`/`change` events (zero debugger bar).
- `chrome_upload_file` - attach a local file (`filePath`, `.pdf`/`.docx`/`.png`/`.heic`/etc.) to `<input type="file">`, open Shadow DOM file inputs, or dynamic `"Upload resume"` / `showOpenFilePicker` triggers with zero OS file dialogs and zero focus stealing.
- `chrome_press_key` - trusted key press (`Enter`, `Escape`, `Tab`, `Space`, `Backspace`, arrows) with `modifiers`.
- `chrome_scroll` - scroll window or container (`ref` or `selector`, trusted `mouseWheel`, auto-detaches debugger).
- `chrome_handle_dialog` - accept or dismiss open `alert` / `confirm` / `prompt` / `beforeunload` dialogs.
- `chrome_read_console` - read buffered console messages (`error`, `warn`, `log`) and uncaught page exceptions.
- `chrome_eval` - evaluate JS via extension CDP (`expression` or zero-token local `.js`/`.mjs` `expressionFile`, `awaitPromise`, `frameUrlIncludes?`).
- `chrome_screenshot` - capture clean viewport or full-page screenshot (HUD cloaked with double-rAF compositor flush; safe `savePath` returning verified `WxH` pixel dimensions).
- `chrome_cdp` - tab-scoped CDP command (cookie/credential exfiltration methods blocked).
- `chrome_detach` - immediately detach debugger (also auto-detaches after 6s idle).
