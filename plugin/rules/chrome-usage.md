---
trigger: always_on
description: Visual-first usage and 1:1 Tab-Group isolation rules for the live Google Chrome MCP bridge.
---

# Live Google Chrome - Mandatory Usage Rules

The user's live Google Chrome browser is connected through the **`chrome-bridge_local_chrome`** MCP server (`Antigravity` v3.7.0 MV3 extension for macOS, Linux, and Windows with unbypassable `GroupCapabilityEnforcer` 1:1 Conversation-to-Tab-Group isolation, parallel multi-tab execution (`chrome_open_tabs` + subagent group inheritance), zero static content scripts on personal tabs, persistent group-bound chat across Side Panel close/reopen, auto-titled blue Chrome Tab Groups matching each conversation's title, live conversation deletion sync, dynamic models & live 5h/7d quotas via verified local `LanguageServerService` RPCs, `+` media/file uploads + `⌘V`/`Ctrl+V` screenshot/clipboard paste, tab-scoped Side Panel auto-hide, visible user-message hook sync, automatic in-group tab deduplication/reuse across redirects, mechanical zero-focus-stealing background execution, always-on sapphire cursor/HUD, and Native Messaging over an OS-locked `0600` Unix socket or Windows SDDL Named Pipe verified via kernel process credentials, ancestry, binary signatures, and a 256-bit secret token).

## Mandatory Rules
1. **Use `chrome-bridge_local_chrome` MCP tools immediately** (`call_mcp_tool` with `ServerName: "chrome-bridge_local_chrome"`) whenever the user asks to inspect, open, or interact with websites, dashboards, webmail, calendars, or authenticated web apps in Google Chrome.
2. **Do not use the isolated built-in `browser` subagent for authenticated Chrome tasks** - the built-in webview has an isolated cookie store and does not share the user's live Chrome sessions.
3. **Zero manual browser setup:** Never ask the user to open `chrome://inspect/#remote-debugging` or pass `--remote-debugging-port`. Zero TCP ports and zero remote debugging are enforced by design.
4. **Act visually like a human (live mouse + trusted clicks, not headless JS scraping):**
   - Inspect pages with `chrome_read_page`, `chrome_find`, and `chrome_get_page_text`, and interact visibly via `chrome_click`, `chrome_move_cursor`, `chrome_type`, `chrome_scroll`, `chrome_press_key`, and `chrome_select_option` so Chrome dispatches real trusted mouse trajectories (`isTrusted: true`).
   - Reserve `chrome_eval` strictly for cross-frame inspection when standard semantic tree tools do not reach a sandboxed iframe.
5. **Parallel Multi-Tab Fan-Out, Smart Same-URL Reuse & Cleanup:**
   - Each conversation (including any child subagents it spawns) owns one dedicated blue Chrome Tab Group named identically to the conversation title. `chrome_list_tabs` returns ONLY tabs inside this conversation's blue Tab Group.
   - **Same page -> reuse; multiple pages/portals/items -> fan out in parallel:** Reuse an existing tab ONLY when accessing that same URL/page. Whenever a task spans multiple portals, search pages, or items (e.g. searching/applying across multiple job boards or listings, comparing multiple pages, or checking multiple accounts), NEVER crawl serially one URL after another in a single tab: call `chrome_open_tabs` (or batch parallel `chrome_open_tab` calls) to open 4-15 background tabs at once, then batch `chrome_read_page` / `chrome_find` / `chrome_click` / `chrome_type` across all open `tabId`s in parallel on each turn, closing finished item tabs via `chrome_close_tab`.
   - Call `chrome_detach` (`{}`) as the final step so the active HUD and Chrome's debugger infobar clear immediately when the task completes.
