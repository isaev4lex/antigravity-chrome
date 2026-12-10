/**
 * @fileoverview Executes all 24 browser automation commands with:
 * - Zero focus stealing: new tabs open quietly in background and background actions never hijack active tab
 * - Human-like multi-step trusted mouse trajectories (Input.dispatchMouseEvent waypoints + dwell)
 * - Trusted mouseWheel scrolling at live cursor coordinates
 * - Continuous Gemini Sapphire HUD glow & target element highlight box
 * - Strict OWASP Top 10 URL/CDP/redaction security enforcement
 * @license Apache-2.0
 */

import { EXTENSION_VERSION, LIMITS, MSG } from "./constants.js";
import { PayloadSanitizer, SecurityViolationError, UrlAccessPolicy } from "./security-policy.js";
import { AsyncKeyedMutex } from "./tab-group-coordinator.js";

const KEY_DEFINITIONS = Object.freeze({
  Enter: { key: "Enter", code: "Enter", keyCode: 13, text: "\r" },
  Tab: { key: "Tab", code: "Tab", keyCode: 9 },
  Escape: { key: "Escape", code: "Escape", keyCode: 27 },
  Esc: { key: "Escape", code: "Escape", keyCode: 27 },
  Backspace: { key: "Backspace", code: "Backspace", keyCode: 8 },
  Delete: { key: "Delete", code: "Delete", keyCode: 46 },
  Insert: { key: "Insert", code: "Insert", keyCode: 45 },
  Space: { key: " ", code: "Space", keyCode: 32, text: " " },
  " ": { key: " ", code: "Space", keyCode: 32, text: " " },
  ArrowUp: { key: "ArrowUp", code: "ArrowUp", keyCode: 38 },
  ArrowDown: { key: "ArrowDown", code: "ArrowDown", keyCode: 40 },
  ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", keyCode: 37 },
  ArrowRight: { key: "ArrowRight", code: "ArrowRight", keyCode: 39 },
  Home: { key: "Home", code: "Home", keyCode: 36 },
  End: { key: "End", code: "End", keyCode: 35 },
  PageUp: { key: "PageUp", code: "PageUp", keyCode: 33 },
  PageDown: { key: "PageDown", code: "PageDown", keyCode: 34 },
  F1: { key: "F1", code: "F1", keyCode: 112 },
  F2: { key: "F2", code: "F2", keyCode: 113 },
  F3: { key: "F3", code: "F3", keyCode: 114 },
  F4: { key: "F4", code: "F4", keyCode: 115 },
  F5: { key: "F5", code: "F5", keyCode: 116 },
  F6: { key: "F6", code: "F6", keyCode: 117 },
  F7: { key: "F7", code: "F7", keyCode: 118 },
  F8: { key: "F8", code: "F8", keyCode: 119 },
  F9: { key: "F9", code: "F9", keyCode: 120 },
  F10: { key: "F10", code: "F10", keyCode: 121 },
  F11: { key: "F11", code: "F11", keyCode: 122 },
  F12: { key: "F12", code: "F12", keyCode: 123 },
});

const US_PUNCTUATION_KEY_SPECS = Object.freeze({
  "-": { code: "Minus", keyCode: 189 },
  _: { code: "Minus", keyCode: 189 },
  "=": { code: "Equal", keyCode: 187 },
  "+": { code: "Equal", keyCode: 187 },
  "[": { code: "BracketLeft", keyCode: 219 },
  "{": { code: "BracketLeft", keyCode: 219 },
  "]": { code: "BracketRight", keyCode: 221 },
  "}": { code: "BracketRight", keyCode: 221 },
  "\\": { code: "Backslash", keyCode: 220 },
  "|": { code: "Backslash", keyCode: 220 },
  ";": { code: "Semicolon", keyCode: 186 },
  ":": { code: "Semicolon", keyCode: 186 },
  "'": { code: "Quote", keyCode: 222 },
  '"': { code: "Quote", keyCode: 222 },
  ",": { code: "Comma", keyCode: 188 },
  "<": { code: "Comma", keyCode: 188 },
  ".": { code: "Period", keyCode: 190 },
  ">": { code: "Period", keyCode: 190 },
  "/": { code: "Slash", keyCode: 191 },
  "?": { code: "Slash", keyCode: 191 },
  "`": { code: "Backquote", keyCode: 192 },
  "~": { code: "Backquote", keyCode: 192 },
  "!": { code: "Digit1", keyCode: 49 },
  "@": { code: "Digit2", keyCode: 50 },
  "#": { code: "Digit3", keyCode: 51 },
  $: { code: "Digit4", keyCode: 52 },
  "%": { code: "Digit5", keyCode: 53 },
  "^": { code: "Digit6", keyCode: 54 },
  "&": { code: "Digit7", keyCode: 55 },
  "*": { code: "Digit8", keyCode: 56 },
  "(": { code: "Digit9", keyCode: 57 },
  ")": { code: "Digit0", keyCode: 48 },
});

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout(promise, ms, fallbackValue) {
  let timer;
  return Promise.race([
    promise,
    new Promise((resolve) => {
      timer = setTimeout(() => resolve(fallbackValue), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

/**
 * Detects Chromium C++ `DebuggerAttachFunction` / `executeScript` rejection when a
 * third-party extension (e.g. 1Password, Proton Pass, Ghostery) injects a
 * `chrome-extension://<other-id>/` iframe into the page.
 * @param {unknown} err
 * @returns {boolean}
 */
function isExtensionSubframeBlock(err) {
  const msg = String(err?.message || err || "");
  return (
    err?.code === "INPUT_COMPOSITOR_STALL" ||
    /chrome-extension:\/\/|different extension|Cannot access a chrome-extension/i.test(msg)
  );
}

export class BrowserActionController {
  /**
   * @param {{
   *   settings: import("./settings-store.js").SettingsRepository,
   *   urlPolicy: UrlAccessPolicy,
   *   injector: import("./tab-group-coordinator.js").ContentScriptInjector,
   *   tabGroups: import("./tab-group-coordinator.js").TabGroupCoordinator,
   *   debuggerPool: import("./debugger-session-pool.js").DebuggerSessionPool,
   *   enforcer?: ReturnType<typeof import("./group-enforcer.js").installGroupCapabilityMembrane>,
   *   isPanelVisibleInWindow?: (windowId: number) => boolean,
   *   journal: import("./activity-journal.js").ActivityJournal,
   *   onStateChange: () => void
   * }} deps
   */
  constructor({
    settings,
    urlPolicy,
    injector,
    tabGroups,
    debuggerPool,
    enforcer,
    isPanelVisibleInWindow,
    journal,
    onStateChange,
  }) {
    this._settings = settings;
    this._urlPolicy = urlPolicy;
    this._injector = injector;
    this._tabGroups = tabGroups;
    this._debugger = debuggerPool;
    this._enforcer = enforcer || null;
    this._isPanelVisibleInWindow = isPanelVisibleInWindow || (() => false);
    this._journal = journal;
    this._onStateChange = onStateChange;

    this._openTabMutex = new AsyncKeyedMutex();
    this._tabActionMutex = new AsyncKeyedMutex();
    /** @type {Map<string, Map<string, Promise<Record<string, any>>>>} */
    this._inflightOpens = new Map();
    this._abortGeneration = 0;
    this._activeCount = 0;
    /** @type {number | null} */
    this._lastActiveTabId = null;
    /** @type {Map<number, { x: number, y: number }>} Per-tab last trusted mouse coordinates */
    this._lastPointerPos = new Map();
    /** @type {Map<number, ReturnType<typeof setTimeout>>} */
    this._hudDecayTimers = new Map();
    /** @type {Map<number, { requestedBaseKey: string, requestedFullKey: string, landedBaseKey: string, landedFullKey: string }>} */
    this._tabNavMemory = new Map();
    /** @type {Map<number, { until: number, conversationId: string, conversationTitle: string }>} */
    this._automatingTabs = new Map();

    chrome.tabs.onRemoved.addListener((tabId) => {
      this._clearHudTimer(tabId);
      this._lastPointerPos.delete(tabId);
      this._tabNavMemory.delete(tabId);
      this._automatingTabs.delete(tabId);
      if (this._lastActiveTabId === tabId) {
        this._lastActiveTabId = null;
      }
    });

    chrome.tabs.onCreated.addListener((newTab) => {
      this._handlePossibleAgentPopupTab(newTab).catch(() => {});
    });
  }

  get activeCount() {
    return this._activeCount;
  }

  get lastActiveTabId() {
    return this._lastActiveTabId;
  }

  async stopAll(reason = "Stopped by user") {
    this._abortGeneration += 1;
    this._activeCount = 0;

    const groupInfo = await this._tabGroups.listGroupedTabsSummary();
    for (const tab of groupInfo.tabs) {
      if (tab.tabId == null) continue;
      this._clearHudTimer(tab.tabId);
      this._tabGroups.markTabWorking?.(tab.tabId, false)?.catch?.(() => {});
      chrome.tabs
        .sendMessage(tab.tabId, { type: MSG.HUD_SET_IDLE, groupActive: true }, { frameId: 0 })
        .catch(() => {});
    }

    await this._tabGroups.clearConversationWorking?.("")?.catch?.(() => {});
    const detached = await this._debugger.detachAll();
    this._journal.record({
      action: "stop",
      detail: reason,
      status: "stopped",
    });
    this._onStateChange();
    return { stopped: true, reason, detached };
  }

  async execute(action, params = {}, callerContext = {}) {
    const startGen = this._abortGeneration;
    const startedAt = performance.now();
    const checkCancelled = () => {
      if (this._abortGeneration !== startGen) {
        const err = new Error("Browser action cancelled by Stop command");
        err.code = "CANCELLED";
        throw err;
      }
    };

    const caller = {
      conversationId: String(callerContext?.conversationId || ""),
      conversationTitle: String(callerContext?.conversationTitle || ""),
    };

    this._activeCount += 1;
    this._onStateChange();

    let targetTabId = typeof params.tabId === "number" ? params.tabId : null;
    let targetHost = "";

    try {
      const runAction = () => {
        checkCancelled();
        return this._route(action, params, caller, checkCancelled, (tab) => {
          targetTabId = tab?.id ?? targetTabId;
          targetHost = UrlAccessPolicy.extractHost(tab?.url || params?.url || "");
        });
      };
      const shouldSerializeOnTab =
        typeof params?.tabId === "number" &&
        Number.isInteger(params.tabId) &&
        params.tabId > 0 &&
        action !== "open_tab" &&
        action !== "open_tabs";
      const result = shouldSerializeOnTab
        ? await this._tabActionMutex.runExclusive(params.tabId, runAction)
        : await runAction();

      const elapsed = performance.now() - startedAt;
      if (action !== "status" && action !== "list_tabs") {
        this._journal.record({
          action,
          tabId: targetTabId,
          host: targetHost,
          detail: BrowserActionController._summarizeSuccess(action, params, result),
          status: "ok",
          durationMs: elapsed,
        });
      }
      return result;
    } catch (err) {
      const elapsed = performance.now() - startedAt;
      const isBlocked = err?.name === "SecurityViolationError";
      const isStopped = err?.code === "CANCELLED";
      this._journal.record({
        action,
        tabId: targetTabId,
        host: targetHost,
        detail: String(err?.message || err),
        status: isStopped ? "stopped" : isBlocked ? "blocked" : "error",
        durationMs: elapsed,
      });
      throw err;
    } finally {
      this._activeCount = Math.max(0, this._activeCount - 1);
      this._onStateChange();
    }
  }

  async _route(action, params, caller, checkCancelled, reportContext) {
    switch (action) {
      case "status":
        return await this._actionStatus(caller);
      case "list_tabs":
        return await this._actionListTabs(params, caller);
      case "group_tabs":
        return await this._tabGroups.executeMcpOperation(params, caller.conversationId);
      case "open_tab":
        return await this._actionOpenTab(params, caller, reportContext);
      case "open_tabs":
        return await this._actionOpenTabs(params, caller, reportContext);
      case "navigate":
        return await this._actionNavigate(params, caller, reportContext);
      case "activate_tab": {
        const tab = await this._requireGroupedTab(params.tabId, caller, reportContext);
        return {
          ...BrowserActionController.serializeTab(tab),
          focusPreserved: true,
          backgroundReady: true,
        };
      }
      case "close_tab": {
        const tab = await this._requireGroupedTab(params.tabId, caller, reportContext);
        await this._debugger.detach(tab.id);
        await chrome.tabs.remove(tab.id);
        return { closed: tab.id };
      }
      case "read_page": {
        const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
        await this._setHudActive(tab.id, "Reading page");
        const resp = await this._sendSceneCommand(tab.id, MSG.SCENE_SNAPSHOT, {
          filter: params.filter || "all",
          maxDepth: params.maxDepth,
          maxChars: params.maxChars,
          rootRef: params.rootRef,
          viewportOnly: Boolean(params.viewportOnly),
        });
        this._scheduleHudIdle(tab.id);
        return resp;
      }
      case "find": {
        const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
        const label = params.query ? `Looking for "${String(params.query).slice(0, 26)}"` : "Finding elements";
        await this._setHudActive(tab.id, label);
        const resp = await this._sendSceneCommand(tab.id, MSG.SCENE_QUERY, {
          query: params.query,
          selector: params.selector,
          role: params.role,
          limit: params.limit,
        });
        this._scheduleHudIdle(tab.id);
        return resp;
      }
      case "get_page_text":
        return await this._actionGetPageText(params, caller, reportContext);
      case "wait_for":
        return await this._actionWaitFor(params, caller, reportContext);
      case "move_cursor": {
        const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
        const target = await this._resolvePoint(tab.id, params, { forCdpInput: Boolean(tab.active) });
        checkCancelled();
        await this._moveHumanMouse(tab.id, target, `Moving to ${target.label || "target"}`, 0, checkCancelled);
        this._scheduleHudIdle(tab.id);
        return {
          movedTo: { x: Math.round(target.x), y: Math.round(target.y) },
          target,
        };
      }
      case "click":
        return await this._actionClick(params, caller, checkCancelled, reportContext);
      case "drag":
        return await this._actionDrag(params, caller, checkCancelled, reportContext);
      case "type":
        return await this._actionType(params, caller, checkCancelled, reportContext);
      case "select_option": {
        const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
        const target = await this._resolvePoint(tab.id, params);
        checkCancelled();
        await this._flyHudPointer(tab.id, target, "Selecting option", 1);
        const resp = await this._sendSceneCommand(tab.id, MSG.SCENE_SELECT_OPTION, {
          ref: params.ref,
          selector: params.selector,
          index: params.index || 0,
          value: params.value,
          label: params.label,
          optionIndex: params.optionIndex,
        });
        this._scheduleHudIdle(tab.id);
        return resp;
      }
      case "press_key":
        return await this._actionPressKey(params, caller, reportContext);
      case "scroll":
        return await this._actionScroll(params, caller, reportContext);
      case "handle_dialog": {
        const tab = await this._requireGroupedTab(params.tabId, caller, reportContext);
        await this._setHudActive(tab.id, "Handling dialog");
        const res = await this._debugger.handleDialog(tab.id, {
          accept: params.accept !== false,
          promptText: params.promptText,
        });
        this._scheduleHudIdle(tab.id);
        return res;
      }
      case "read_console": {
        const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
        await this._setHudActive(tab.id, "Reading console");
        await this._debugger.ensureAttached(tab.id);
        this._debugger.scheduleIdleDetach(tab.id);
        const messages = this._debugger.readConsole(tab.id, {
          level: params.level,
          clear: Boolean(params.clear),
          limit: params.limit,
        });
        this._scheduleHudIdle(tab.id);
        return { tabId: tab.id, count: messages.length, messages };
      }
      case "eval":
        return await this._actionEval(params, caller, checkCancelled, reportContext);
      case "screenshot":
        return await this._actionScreenshot(params, caller, reportContext);
      case "cdp": {
        const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
        const method = String(params.method || "");
        const cdpArgs = params.params || {};
        let cdpHudLabel = `Running ${method}`;
        if (method === "Emulation.setDeviceMetricsOverride" && cdpArgs.width && cdpArgs.height) {
          cdpHudLabel = `Viewport ${cdpArgs.width}x${cdpArgs.height}${cdpArgs.mobile ? " (Mobile)" : ""}`;
        } else if (method === "Emulation.clearDeviceMetricsOverride") {
          cdpHudLabel = "Restoring desktop viewport";
        }
        await this._setHudActive(tab.id, cdpHudLabel);
        const res = await this._debugger.send(tab.id, method, cdpArgs, { checkGuard: true });
        this._scheduleHudIdle(tab.id);
        return res;
      }
      case "detach":
        return await this._actionDetach(params, caller, reportContext);
      default:
        throw new Error(`Unsupported browser action: ${action}`);
    }
  }

  async _actionStatus(caller) {
    const groupInfo = await this._tabGroups.listGroupedTabsSummary({
      conversationId: caller.conversationId,
      requireConversation: true,
    });
    const tabIdSet = new Set(groupInfo.tabs.map((t) => t.tabId));
    return {
      connected: true,
      extensionName: "Antigravity",
      version: EXTENSION_VERSION,
      extensionId: chrome.runtime.id,
      isolationMode: "conversation_tab_group_only",
      conversationId: caller.conversationId || undefined,
      antigravityGroups: groupInfo.groups,
      groupedTabCount: groupInfo.tabs.length,
      attachedTabs: this._debugger.attachedTabIds.filter((id) => tabIdSet.has(id)),
      openDialogs: this._debugger.openDialogs.filter((d) => tabIdSet.has(d.tabId)),
      lastActiveTabId:
        this._lastActiveTabId != null && tabIdSet.has(this._lastActiveTabId)
          ? this._lastActiveTabId
          : null,
    };
  }

  async _actionListTabs(params, caller) {
    const windowIdFilter = params.windowId != null ? Number(params.windowId) : null;
    const groupInfo = await this._tabGroups.listGroupedTabsSummary({
      windowId: windowIdFilter,
      conversationId: caller.conversationId,
      requireConversation: true,
    });
    let list = groupInfo.tabs.map((t) => ({
      tabId: t.tabId,
      windowId: t.windowId,
      groupId: t.groupId,
      index: t.index,
      active: t.active,
      pinned: t.pinned,
      status: t.status,
      title: t.title,
      url: t.url,
    }));

    if (params.urlFilter) {
      const needle = String(params.urlFilter).toLowerCase();
      list = list.filter(
        (t) =>
          t.url.toLowerCase().includes(needle) ||
          t.title.toLowerCase().includes(needle)
      );
    }
    return { isolationMode: "conversation_tab_group_only", tabs: list };
  }

  async _actionOpenTabs(params, caller, reportContext) {
    if (!caller.conversationId) {
      throw new SecurityViolationError(
        "CALLER_CONVERSATION_UNKNOWN",
        "Cannot verify calling Antigravity conversation identity for chrome_open_tabs. Retry the tool call."
      );
    }
    const rawUrls = Array.isArray(params.urls) ? params.urls : [];
    if (rawUrls.length === 0 || rawUrls.length > 20) {
      throw new Error("chrome_open_tabs requires between 1 and 20 URLs");
    }
    const safeUrls = rawUrls.map((u) => this._urlPolicy.validateNavigationTarget(String(u || "")));
    const tabs = await Promise.all(
      safeUrls.map((url) =>
        this._actionOpenTab(
          {
            url,
            waitForLoad: params.waitForLoad,
            timeoutMs: params.timeoutMs,
          },
          caller,
          reportContext
        )
      )
    );
    return { count: tabs.length, tabs };
  }

  async _actionOpenTab(params, caller, reportContext) {
    if (!caller.conversationId) {
      throw new SecurityViolationError(
        "CALLER_CONVERSATION_UNKNOWN",
        "Cannot verify calling Antigravity conversation identity for chrome_open_tab. Retry the tool call."
      );
    }
    const convId = caller.conversationId;
    const safeUrl = this._urlPolicy.validateNavigationTarget(String(params.url || ""));
    const timeout = Math.min(
      Math.max(Number(params.timeoutMs) || LIMITS.DEFAULT_NAVIGATION_TIMEOUT_MS, 1000),
      60_000
    );
    const normReq = BrowserActionController.normalizeUrlIdentity(safeUrl);
    const inflightKey = normReq ? normReq.fullKey : safeUrl;

    let convInflight = this._inflightOpens.get(convId);
    if (!convInflight) {
      convInflight = new Map();
      this._inflightOpens.set(convId, convInflight);
    }

    let resolveInflight = null;
    let rejectInflight = null;

    // Phase 1 (<15ms under mutex): check open/in-flight tabs, or create & group tab without blocking on network load
    const reservation = await this._openTabMutex.runExclusive(convId, async () => {
      const existingGid = await this._tabGroups.getGroupIdForConversation(convId);

      if (existingGid != null) {
        const groupTabs = await chrome.tabs.query({ groupId: existingGid }).catch(() => []);
        const matchedTab = this._findMatchingGroupedTab(groupTabs, safeUrl);
        if (matchedTab?.id != null) {
          return { kind: "existing", tab: matchedTab };
        }

        const pendingSame = convInflight.get(inflightKey);
        if (pendingSame) {
          return { kind: "inflight", promise: pendingSame };
        }

        const reusableBlank =
          groupTabs.find(
            (t) =>
              t.id != null &&
              !t.active &&
              BrowserActionController._isBlankNewTabUrl(t.url || t.pendingUrl || "")
          ) ||
          groupTabs.find(
            (t) =>
              t.id != null &&
              BrowserActionController._isBlankNewTabUrl(t.url || t.pendingUrl || "")
          );
        if (reusableBlank?.id != null) {
          const reusedId = reusableBlank.id;
          const updatedBlank = await chrome.tabs.update(reusedId, { url: safeUrl });
          const p = new Promise((res, rej) => {
            resolveInflight = res;
            rejectInflight = rej;
          });
          convInflight.set(inflightKey, p);
          return { kind: "blank", tab: updatedBlank, groupId: existingGid };
        }
      } else {
        const pendingSame = convInflight.get(inflightKey);
        if (pendingSame) {
          return { kind: "inflight", promise: pendingSame };
        }
      }

      let targetWinId =
        existingGid != null ? this._tabGroups.getBinding(existingGid)?.windowId ?? null : null;
      if (targetWinId == null) {
        const allWins = await chrome.windows.getAll().catch(() => []);
        const visibleNormal = allWins.find(
          (w) =>
            w?.id != null &&
            w.state !== "minimized" &&
            (!w.type || w.type === "normal")
        );
        if (visibleNormal?.id != null) {
          targetWinId = visibleNormal.id;
        } else {
          const [curWinTab] = await chrome.tabs
            .query({ active: true, lastFocusedWindow: true })
            .catch(() => []);
          targetWinId = curWinTab?.windowId ?? null;
        }
      }

      let showOnIdleBlankNewTab = false;
      if (targetWinId != null) {
        const targetWin = await chrome.windows.get(targetWinId).catch(() => null);
        if (targetWin && targetWin.focused === false) {
          const [winActiveTab] = await chrome.tabs
            .query({ active: true, windowId: targetWinId })
            .catch(() => []);
          if (
            winActiveTab &&
            BrowserActionController._isBlankNewTabUrl(
              winActiveTab.url || winActiveTab.pendingUrl || ""
            )
          ) {
            showOnIdleBlankNewTab = true;
          }
        }
        if (!showOnIdleBlankNewTab) {
          await this._enforcer?.snapshotUserActiveTab?.(targetWinId);
        }
      }

      const created = await chrome.tabs.create({
        url: safeUrl,
        active: showOnIdleBlankNewTab,
        ...(targetWinId != null ? { windowId: targetWinId } : {}),
      });

      let attachRes = null;
      if (created.id != null) {
        attachRes = await this._tabGroups.attachAgentTabToConversationGroup(created.id, {
          conversationId: convId,
          title: caller.conversationTitle,
        });
        if (targetWinId != null && !showOnIdleBlankNewTab) {
          await this._enforcer?.restoreSnapshottedActiveTab?.(targetWinId, created.id);
        }
      }

      const p = new Promise((res, rej) => {
        resolveInflight = res;
        rejectInflight = rej;
      });
      convInflight.set(inflightKey, p);
      return {
        kind: "created",
        tab: created,
        groupId: attachRes?.groupId ?? existingGid,
      };
    });

    // Phase 2 (100% lock-free parallel network loading across N tabs simultaneously)
    if (reservation.kind === "existing") {
      const matchedTab = reservation.tab;
      reportContext(matchedTab);
      const readyTab =
        params.waitForLoad !== false && matchedTab.status === "loading"
          ? await this._waitForTabComplete(matchedTab.id, timeout)
          : BrowserActionController.serializeTab(matchedTab);
      await this._setHudActive(matchedTab.id, "Using open tab");
      this._scheduleHudIdle(matchedTab.id);
      return { ...readyTab, reusedExisting: true };
    }

    if (reservation.kind === "inflight") {
      const shared = await reservation.promise;
      return { ...shared, reusedExisting: true };
    }

    const activeTabObj = reservation.tab;
    reportContext(activeTabObj);

    try {
      let finalTabResult;
      if (reservation.kind === "blank") {
        const reusedId = activeTabObj.id;
        if (params.waitForLoad !== false) {
          const loaded = await this._waitForTabComplete(reusedId, timeout, { waitForNavStart: true });
          this._recordTabNavigation(reusedId, safeUrl, loaded.url || safeUrl);
          await this._setHudActive(reusedId, `Opened ${UrlAccessPolicy.extractHost(safeUrl)}`);
          this._scheduleHudIdle(reusedId);
          finalTabResult = loaded;
        } else {
          this._recordTabNavigation(reusedId, safeUrl, safeUrl);
          finalTabResult = BrowserActionController.serializeTab(await chrome.tabs.get(reusedId));
        }
      } else if (params.waitForLoad !== false && activeTabObj.id != null) {
        const loaded = await this._waitForTabComplete(activeTabObj.id, timeout);
        const dupExisting = await this._openTabMutex.runExclusive(convId, async () => {
          return await this._deduplicatePostRedirectTab(
            reservation.groupId,
            activeTabObj.id,
            safeUrl,
            loaded.url || ""
          );
        });
        if (dupExisting) {
          reportContext(dupExisting);
          await this._setHudActive(dupExisting.id, "Using open tab");
          this._scheduleHudIdle(dupExisting.id);
          finalTabResult = { ...BrowserActionController.serializeTab(dupExisting), reusedExisting: true };
        } else {
          this._recordTabNavigation(activeTabObj.id, safeUrl, loaded.url || safeUrl);
          await this._setHudActive(activeTabObj.id, `Opened ${UrlAccessPolicy.extractHost(safeUrl)}`);
          this._scheduleHudIdle(activeTabObj.id);
          finalTabResult = loaded;
        }
      } else {
        if (activeTabObj.id != null) {
          this._recordTabNavigation(activeTabObj.id, safeUrl, safeUrl);
        }
        finalTabResult = BrowserActionController.serializeTab(await chrome.tabs.get(activeTabObj.id));
      }

      resolveInflight?.(finalTabResult);
      return finalTabResult;
    } catch (err) {
      rejectInflight?.(err);
      throw err;
    } finally {
      convInflight.delete(inflightKey);
      if (convInflight.size === 0) {
        this._inflightOpens.delete(convId);
      }
    }
  }

  async _actionNavigate(params, caller, reportContext) {
    const tab = await this._requireGroupedTab(params.tabId, caller, reportContext);
    const tabId = tab.id;
    const isReload = params.url === "reload";
    let targetUrl = "reload";
    if (isReload) {
      this._urlPolicy.assertTabAccessible(tab);
    } else {
      targetUrl = this._urlPolicy.validateNavigationTarget(String(params.url || ""));
    }

    await this._setHudActive(
      tabId,
      isReload ? "Reloading page" : `Opening ${UrlAccessPolicy.extractHost(targetUrl)}`
    );

    if (isReload) {
      await chrome.tabs.reload(tabId);
    } else {
      await chrome.tabs.update(tabId, { url: targetUrl });
    }

    const timeout = Math.min(
      Math.max(Number(params.timeoutMs) || LIMITS.DEFAULT_NAVIGATION_TIMEOUT_MS, 1000),
      60_000
    );
    const updated =
      params.waitForLoad !== false
        ? await this._waitForTabComplete(tabId, timeout, { waitForNavStart: true })
        : BrowserActionController.serializeTab(await chrome.tabs.get(tabId));
    if (!isReload) {
      this._recordTabNavigation(tabId, targetUrl, updated.url || targetUrl);
    }
    await this._setHudActive(tabId, `Viewing ${UrlAccessPolicy.extractHost(updated.url || targetUrl)}`);
    this._scheduleHudIdle(tabId);
    return updated;
  }

  async _actionGetPageText(params, caller, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    if (!(await this._tabGroups.isTabInAnyGroup(tab.id))) {
      throw new SecurityViolationError(
        "TAB_OUTSIDE_GROUP",
        `Physical isolation guard: refusing text read on non-grouped tab #${tab.id}`
      );
    }
    await this._setHudActive(tab.id, "Reading page content");

    const includeIframes = params.includeIframes !== false;
    const maxChars = Math.min(Math.max(Number(params.maxChars) || 120_000, 500), 500_000);
    const extractFunc = () => ({
      url: location.href,
      title: document.title,
      text: document.body ? document.body.innerText : "",
    });

    let frameResults;
    try {
      frameResults = await chrome.scripting.executeScript({
        target: { tabId: tab.id, ...(includeIframes ? { allFrames: true } : { frameIds: [0] }) },
        func: extractFunc,
      });
    } catch (err) {
      if (includeIframes && isExtensionSubframeBlock(err)) {
        frameResults = await chrome.scripting.executeScript({
          target: { tabId: tab.id, frameIds: [0] },
          func: extractFunc,
        });
      } else {
        throw err;
      }
    }

    let budget = maxChars;
    const frames = [];
    for (const item of frameResults) {
      if (!item?.result) continue;
      const raw = item.result.text || "";
      const sliced = budget > 0 ? raw.slice(0, budget) : "";
      budget -= sliced.length;
      frames.push({
        frameId: item.frameId,
        url: item.result.url,
        title: String(item.result.title || "").replace(/^(?:◉\s+)+/, ""),
        text: sliced,
        truncated: sliced.length < raw.length,
      });
    }

    this._scheduleHudIdle(tab.id);
    return {
      tabId: tab.id,
      url: tab.url || "",
      title: String(tab.title || "").replace(/^(?:◉\s+)+/, ""),
      frames,
    };
  }

  async _actionWaitFor(params, caller, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    const timeoutMs = Math.min(
      Math.max(Number(params.timeoutMs) || 10_000, 100),
      LIMITS.MAX_WAIT_TIMEOUT_MS
    );
    await this._setHudActive(tab.id, "Waiting for page update");

    if (params.urlIncludes) {
      const res = await this._waitForUrlSubstring(tab.id, String(params.urlIncludes), timeoutMs);
      this._scheduleHudIdle(tab.id);
      return res;
    }

    const resp = await this._sendSceneCommand(tab.id, MSG.SCENE_WAIT_FOR, {
      selector: params.selector,
      text: params.text,
      state: params.state || "visible",
      timeoutMs,
    });
    this._scheduleHudIdle(tab.id);
    return resp;
  }

  async _actionClick(params, caller, checkCancelled, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    await this._markTabAutomating(tab, caller);
    const target = await this._resolvePoint(tab.id, params, { forCdpInput: Boolean(tab.active) });
    const button = params.button === "right" || params.button === "middle" ? params.button : "left";
    const clickCount = Math.min(Math.max(Number(params.clickCount) || 1, 1), 3);
    const verb =
      button === "right" ? "Right-clicking" : clickCount === 2 ? "Double-clicking" : "Clicking";
    const step = target.label ? `${verb}: ${target.label}` : verb;

    checkCancelled();
    await this._moveHumanMouse(
      tab.id,
      target,
      step,
      button === "right" ? -1 : clickCount,
      checkCancelled
    );
    checkCancelled();

    await this._dispatchHumanClick(
      tab.id,
      target.x,
      target.y,
      button,
      clickCount,
      Boolean(target.documentHidden),
      params
    );
    this._scheduleHudIdle(tab.id);
    return {
      clicked: { x: Math.round(target.x), y: Math.round(target.y), button, clickCount },
      target,
      ...(target.documentHidden ? { documentHidden: true } : {}),
    };
  }

  async _actionDrag(params, caller, checkCancelled, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    const forCdp = Boolean(tab.active);
    const from = await this._resolvePoint(
      tab.id,
      {
        ref: params.fromRef,
        selector: params.fromSelector,
        x: params.fromX,
        y: params.fromY,
      },
      { forCdpInput: forCdp }
    );
    const to = await this._resolvePoint(
      tab.id,
      {
        ref: params.toRef,
        selector: params.toSelector,
        x: params.toX,
        y: params.toY,
        scrollIntoView: false,
      },
      { forCdpInput: forCdp }
    );
    const isHidden = Boolean(from.documentHidden || to.documentHidden);

    checkCancelled();
    await this._moveHumanMouse(tab.id, from, "Grabbing element", 1, checkCancelled);

    chrome.tabs
      .sendMessage(
        tab.id,
        {
          type: MSG.HUD_DRAG_POINTER,
          fromX: from.x,
          fromY: from.y,
          toX: to.x,
          toY: to.y,
          step: "Dragging",
        },
        { frameId: 0 }
      )
      .catch(() => {});

    try {
      const dragInputTimeout = isHidden ? 1200 : 2500;
      if (isHidden) {
        await this._sendInputCdp(
          tab.id,
          "Input.dispatchMouseEvent",
          { type: "mouseMoved", x: from.x, y: from.y, buttons: 0 },
          dragInputTimeout
        );
      }
      await this._sendInputCdp(
        tab.id,
        "Input.dispatchMouseEvent",
        { type: "mousePressed", x: from.x, y: from.y, button: "left", buttons: 1, clickCount: 1 },
        dragInputTimeout
      );

      let lastX = from.x;
      let lastY = from.y;
      try {
        const steps = isHidden ? 3 : 8;
        const budgetMs = isHidden ? 1500 : 700;
        const dragStart = performance.now();
        for (let i = 1; i <= steps; i++) {
          checkCancelled();
          const overBudget = i < steps && performance.now() - dragStart > budgetMs;
          const t = overBudget ? 1 : i / steps;
          const ease = t * t * (3 - 2 * t);
          lastX = from.x + (to.x - from.x) * ease;
          lastY = from.y + (to.y - from.y) * ease;
          await this._sendInputCdp(
            tab.id,
            "Input.dispatchMouseEvent",
            { type: "mouseMoved", x: lastX, y: lastY, button: "left", buttons: 1 },
            dragInputTimeout
          );
          if (overBudget) break;
          if (i < steps) await sleep(14);
        }
      } finally {
        await this._sendInputCdp(
          tab.id,
          "Input.dispatchMouseEvent",
          { type: "mouseReleased", x: lastX, y: lastY, button: "left", buttons: 0, clickCount: 1 },
          1200
        ).catch(() => {});
      }
      this._lastPointerPos.set(tab.id, { x: lastX, y: lastY });
    } catch (err) {
      if (!isExtensionSubframeBlock(err)) throw err;
      await this._sendSceneCommand(tab.id, MSG.SCENE_DRAG, {
        fromX: from.x,
        fromY: from.y,
        toX: to.x,
        toY: to.y,
      });
      this._lastPointerPos.set(tab.id, { x: to.x, y: to.y });
    }

    this._scheduleHudIdle(tab.id);
    return {
      from: { x: Math.round(from.x), y: Math.round(from.y) },
      to: { x: Math.round(to.x), y: Math.round(to.y) },
    };
  }

  async _performClearBeforeType(tabId, prep) {
    if (prep?.useCdpSelectAll) {
      await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
        type: "rawKeyDown",
        key: "a",
        code: "KeyA",
        windowsVirtualKeyCode: 65,
        commands: ["selectAll"],
      });
      await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
        type: "keyUp",
        key: "a",
        code: "KeyA",
        windowsVirtualKeyCode: 65,
      });
      await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
        type: "rawKeyDown",
        key: "Backspace",
        code: "Backspace",
        windowsVirtualKeyCode: 8,
      });
      await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
        type: "keyUp",
        key: "Backspace",
        code: "Backspace",
        windowsVirtualKeyCode: 8,
      });
    } else if (prep?.shouldBackspace) {
      await sleep(20);
      await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
        type: "rawKeyDown",
        key: "Backspace",
        code: "Backspace",
        windowsVirtualKeyCode: 8,
      });
      await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
        type: "keyUp",
        key: "Backspace",
        code: "Backspace",
        windowsVirtualKeyCode: 8,
      });
    }
  }

  async _actionType(params, caller, checkCancelled, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    await this._markTabAutomating(tab, caller);
    const text = String(params.text ?? "");
    let isSensitive = Boolean(params.redact);
    let target = null;
    if (params.ref || params.selector) {
      target = await this._resolvePoint(tab.id, params, { forCdpInput: Boolean(tab.active) });
      isSensitive = isSensitive || Boolean(target.sensitive);
    }

    const isHiddenTab = Boolean(target?.documentHidden || !tab.active);
    if (isHiddenTab) {
      const hudStep = isSensitive
        ? "Typing [protected]"
        : `Typing "${text.length > 20 ? text.slice(0, 18) + "..." : text}"`;
      if (target) {
        await this._moveHumanMouse(tab.id, target, hudStep, 1, checkCancelled);
      } else {
        await this._setHudActive(tab.id, hudStep);
      }
      checkCancelled();
      await this._sendSceneCommand(tab.id, MSG.SCENE_TYPE, {
        ref: params.ref,
        selector: params.selector,
        index: params.index || 0,
        text,
        clear: Boolean(params.clear),
        pressEnter: Boolean(params.pressEnter),
      });
      this._scheduleHudIdle(tab.id);
      return {
        typedChars: isSensitive ? undefined : text.length,
        redacted: isSensitive,
        pressedEnter: Boolean(params.pressEnter),
        documentHidden: true,
      };
    }

    if (params.ref || params.selector) {
      const hudStep = isSensitive
        ? "Typing [protected]"
        : `Typing "${text.length > 20 ? text.slice(0, 18) + "..." : text}"`;
      checkCancelled();
      await this._moveHumanMouse(tab.id, target, hudStep, 1, checkCancelled);
      await this._dispatchHumanClick(
        tab.id,
        target.x,
        target.y,
        "left",
        1,
        false,
        params
      );
      await sleep(35);
    } else {
      const hudStep = isSensitive ? "Typing [protected]" : `Typing (${text.length} chars)`;
      await this._setHudActive(tab.id, hudStep);
    }

    checkCancelled();
    try {
      const prepArgs = {
        ref: params.ref,
        selector: params.selector,
        index: params.index || 0,
        selectForClear: Boolean(params.clear),
      };
      let prep = await this._sendSceneCommand(tab.id, MSG.SCENE_PREPARE_TYPE, prepArgs).catch(() => null);

      if (target && prep && !prep.focused) {
        await this._dispatchHumanClick(
          tab.id,
          target.x,
          target.y,
          "left",
          1,
          Boolean(target.documentHidden),
          params
        );
        await sleep(35);
        checkCancelled();
        prep = await this._sendSceneCommand(tab.id, MSG.SCENE_PREPARE_TYPE, prepArgs).catch(() => null);
      }

      if (params.clear) {
        await this._performClearBeforeType(tab.id, prep);
      }
      if (text.length > 0) {
        await this._debugger.send(tab.id, "Input.insertText", { text });
      }
      if (params.pressEnter) {
        await this._dispatchKeySpec(tab.id, KEY_DEFINITIONS.Enter, 0);
      }
    } catch (err) {
      if (!isExtensionSubframeBlock(err)) throw err;
      await this._sendSceneCommand(tab.id, MSG.SCENE_TYPE, {
        ref: params.ref,
        selector: params.selector,
        index: params.index || 0,
        text,
        clear: Boolean(params.clear),
        pressEnter: Boolean(params.pressEnter),
      });
    }

    this._scheduleHudIdle(tab.id);
    return {
      typedChars: isSensitive ? undefined : text.length,
      redacted: isSensitive,
      pressedEnter: Boolean(params.pressEnter),
      ...(target?.documentHidden ? { documentHidden: true } : {}),
    };
  }

  async _actionPressKey(params, caller, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    await this._markTabAutomating(tab, caller);
    const spec = BrowserActionController.resolveKeySpec(params.key);
    const modifiers = BrowserActionController.encodeModifierMask(params.modifiers || []);
    const label =
      (Array.isArray(params.modifiers) && params.modifiers.length > 0
        ? params.modifiers.join("+") + "+"
        : "") + spec.key;

    await this._setHudActive(tab.id, `Pressing ${label}`);
    if (!tab.active) {
      await this._sendSceneCommand(tab.id, MSG.SCENE_PRESS_KEY, {
        key: spec.key,
        code: spec.code,
        keyCode: spec.keyCode,
        modifiers,
      });
      this._scheduleHudIdle(tab.id);
      return { key: spec.key, modifiers, documentHidden: true };
    }
    try {
      await this._dispatchKeySpec(tab.id, spec, modifiers);
    } catch (err) {
      if (!isExtensionSubframeBlock(err)) throw err;
      await this._sendSceneCommand(tab.id, MSG.SCENE_PRESS_KEY, {
        key: spec.key,
        code: spec.code,
        keyCode: spec.keyCode,
        modifiers,
      });
    }
    this._scheduleHudIdle(tab.id);
    return { key: spec.key, modifiers };
  }

  async _actionScroll(params, caller, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    const dx = Number(params.deltaX) || 0;
    const dy = params.deltaY !== undefined ? Number(params.deltaY) : 600;
    const dir = dy > 0 ? "Scrolling down" : dy < 0 ? "Scrolling up" : "Scrolling";

    let scrollPoint = this._lastPointerPos.get(tab.id) || { x: 640, y: 400 };
    let targetHidden = !tab.active;
    if (params.ref || params.selector) {
      const target = await this._resolvePoint(tab.id, params);
      targetHidden = targetHidden || Boolean(target.documentHidden);
      scrollPoint = { x: target.x, y: target.y };
      await this._flyHudPointer(tab.id, target, dir, 0);
    } else {
      await this._flyHudPointer(tab.id, { ...scrollPoint, width: 1, height: 1 }, dir, 0);
    }

    if (targetHidden) {
      await this._sendSceneCommand(tab.id, MSG.SCENE_SCROLL, {
        deltaX: dx,
        deltaY: dy,
        ref: params.ref,
        selector: params.selector,
        x: scrollPoint.x,
        y: scrollPoint.y,
      });
      this._scheduleHudIdle(tab.id);
      return { scrolled: true, deltaX: dx, deltaY: dy, at: scrollPoint, documentHidden: true };
    }

    try {
      await this._sendInputCdp(
        tab.id,
        "Input.dispatchMouseEvent",
        { type: "mouseWheel", x: scrollPoint.x, y: scrollPoint.y, deltaX: dx, deltaY: dy },
        1500
      );
      await sleep(60);
    } catch (err) {
      if (!isExtensionSubframeBlock(err)) throw err;
      await this._sendSceneCommand(tab.id, MSG.SCENE_SCROLL, {
        deltaX: dx,
        deltaY: dy,
        ref: params.ref,
        selector: params.selector,
        x: scrollPoint.x,
        y: scrollPoint.y,
      });
    }
    this._scheduleHudIdle(tab.id);
    return { scrolled: true, deltaX: dx, deltaY: dy, at: scrollPoint };
  }

  async _actionEval(params, caller, checkCancelled, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    await this._markTabAutomating(tab, caller);
    await this._setHudActive(tab.id, "Inspecting page");
    checkCancelled();

    const expression = String(params.expression || "");
    const awaitPromise = params.awaitPromise !== false;
    const evalParams = {
      expression,
      awaitPromise,
      returnByValue: true,
      userGesture: true,
    };
    try {
      if (params.frameUrlIncludes) {
        evalParams.contextId = await this._resolveIframeContext(
          tab.id,
          String(params.frameUrlIncludes)
        );
      }

      const res = await this._debugger.send(tab.id, "Runtime.evaluate", evalParams);
      this._scheduleHudIdle(tab.id);
      if (res.exceptionDetails) {
        const msg =
          res.exceptionDetails.exception?.description ||
          res.exceptionDetails.text ||
          "Evaluation threw an exception";
        throw new Error(msg);
      }
      return { value: res.result?.value };
    } catch (err) {
      if (params.frameUrlIncludes) {
        const msg = String(err?.message || err || "");
        if (/No iframe matched URL substring/i.test(msg) || isExtensionSubframeBlock(err)) {
          return await this._evalInMatchingSubframe(
            tab.id,
            String(params.frameUrlIncludes),
            expression,
            awaitPromise
          );
        }
        throw err;
      }
      if (!isExtensionSubframeBlock(err)) throw err;
      const [execRes] = await chrome.scripting.executeScript({
        target: { tabId: tab.id, frameIds: [0] },
        world: "MAIN",
        args: [expression, awaitPromise],
        func: async (expr, waitPromise) => {
          const indirectEval = globalThis.eval;
          const out = indirectEval(expr);
          return waitPromise ? await out : out;
        },
      });
      this._scheduleHudIdle(tab.id);
      return { value: execRes?.result };
    }
  }

  async _actionScreenshot(params, caller, reportContext) {
    const tab = await this._requireAccessibleTab(params.tabId, caller, reportContext);
    await this._tabGroups.markTabWorking?.(tab.id, true)?.catch?.(() => {});
    await this._injector.ensureReady(tab.id);

    await chrome.tabs
      .sendMessage(tab.id, { type: MSG.HUD_SET_CLOAK, cloak: true }, { frameId: 0 })
      .catch(() => {});

    const explicitPng = params.format === "png";
    let format = explicitPng ? "png" : "jpeg";
    const quality = Math.min(Math.max(Number(params.quality) || 82, 10), 100);
    let dataBase64 = "";

    try {
      try {
        let clip;
        if (params.fullPage) {
          const metrics = await this._debugger.send(tab.id, "Page.getLayoutMetrics", {}).catch(() => null);
          const contentSize = metrics?.cssContentSize || metrics?.contentSize;
          if (contentSize?.width > 0 && contentSize?.height > 0) {
            clip = {
              x: 0,
              y: 0,
              width: Math.min(Math.ceil(contentSize.width), 16384),
              height: Math.min(Math.ceil(contentSize.height), 16384),
              scale: 1,
            };
          }
        }

        let shot = await this._debugger.send(tab.id, "Page.captureScreenshot", {
          format,
          ...(format === "jpeg" ? { quality } : {}),
          ...(clip ? { clip, captureBeyondViewport: true } : {}),
        });
        if (shot.data.length > LIMITS.MAX_SCREENSHOT_BASE64_CHARS && !explicitPng) {
          format = "jpeg";
          shot = await this._debugger.send(tab.id, "Page.captureScreenshot", {
            format: "jpeg",
            quality: 60,
            captureBeyondViewport: false,
          });
        }
        if (shot.data.length > LIMITS.MAX_SCREENSHOT_BASE64_CHARS) {
          throw new Error("Captured screenshot exceeds maximum transfer size");
        }
        dataBase64 = shot.data;
      } catch (err) {
        if (!isExtensionSubframeBlock(err) || !this._enforcer?.captureAuthorizedActiveTab) {
          throw err;
        }
        const dataUrl = await this._enforcer.captureAuthorizedActiveTab(tab.id, {
          format,
          ...(format === "jpeg" ? { quality } : {}),
        });
        const converted = await BrowserActionController._extractDataUrlMatchingFormat(
          dataUrl,
          format,
          quality
        );
        format = converted.format;
        dataBase64 = converted.dataBase64;
      }
    } finally {
      await chrome.tabs
        .sendMessage(tab.id, { type: MSG.HUD_SET_CLOAK, cloak: false }, { frameId: 0 })
        .catch(() => {});
    }

    await this._setHudActive(tab.id, "Captured screenshot");
    this._scheduleHudIdle(tab.id);
    return {
      mimeType: format === "png" ? "image/png" : "image/jpeg",
      dataBase64,
    };
  }

  async _actionDetach(params, caller, reportContext) {
    if (params.tabId != null) {
      const tab = await this._requireGroupedTab(params.tabId, caller, reportContext);
      this._clearHudTimer(tab.id);
      await this._debugger.detach(tab.id);
      await this._tabGroups.markTabWorking?.(tab.id, false)?.catch?.(() => {});
      chrome.tabs
        .sendMessage(tab.id, { type: MSG.HUD_SET_IDLE, groupActive: true }, { frameId: 0 })
        .catch(() => {});
      return { detached: [tab.id] };
    }
    if (!caller.conversationId) {
      throw new SecurityViolationError(
        "CALLER_CONVERSATION_UNKNOWN",
        "Cannot verify calling Antigravity conversation identity for chrome_detach."
      );
    }
    const groupInfo = await this._tabGroups.listGroupedTabsSummary({
      conversationId: caller.conversationId,
      requireConversation: true,
    });
    const detached = [];
    for (const t of groupInfo.tabs) {
      if (t.tabId == null) continue;
      this._clearHudTimer(t.tabId);
      await this._debugger.detach(t.tabId);
      await this._tabGroups.markTabWorking?.(t.tabId, false)?.catch?.(() => {});
      detached.push(t.tabId);
      chrome.tabs
        .sendMessage(t.tabId, { type: MSG.HUD_SET_IDLE, groupActive: true }, { frameId: 0 })
        .catch(() => {});
    }
    await this._tabGroups.clearConversationWorking?.(caller.conversationId)?.catch?.(() => {});
    return { detached };
  }

  /**
   * Sends a CDP Input command with a bounded compositor-ack timeout so background/occluded
   * tabs where Chromium pauses BeginFrame fall back to W3C DOM dispatch instead of hanging 45s.
   */
  _sendInputCdp(tabId, method, cdpParams, timeoutMs = 2000) {
    let timer;
    return Promise.race([
      this._debugger.send(tabId, method, cdpParams),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const stallErr = new Error(`Compositor input ack stalled after ${timeoutMs}ms`);
          stallErr.code = "INPUT_COMPOSITOR_STALL";
          reject(stallErr);
        }, timeoutMs);
      }),
    ]).finally(() => clearTimeout(timer));
  }

  /**
   * Moves BOTH the visible Gemini Sapphire HUD pointer AND real trusted Chromium
   * `Input.dispatchMouseEvent("mouseMoved")` waypoints along a smooth curved trajectory,
   * gracefully keeping the HUD animation alive if an extension subframe or compositor stall blocks CDP.
   */
  async _moveHumanMouse(tabId, target, stepLabel, clickIndicator, checkCancelled) {
    if (target.documentHidden) {
      this._flyHudPointer(tabId, target, stepLabel, clickIndicator).catch(() => {});
      this._lastPointerPos.set(tabId, { x: target.x, y: target.y });
      if (clickIndicator === 0) {
        await this._sendInputCdp(
          tabId,
          "Input.dispatchMouseEvent",
          {
            type: "mouseMoved",
            x: target.x,
            y: target.y,
            buttons: 0,
          },
          1000
        ).catch((err) => {
          if (!isExtensionSubframeBlock(err)) throw err;
        });
      }
      return;
    }

    const start = this._lastPointerPos.get(tabId) || {
      x: Math.max(80, target.x - 160),
      y: Math.max(80, target.y - 90),
    };
    const dx = target.x - start.x;
    const dy = target.y - start.y;
    const dist = Math.hypot(dx, dy);

    const hudPromise = this._flyHudPointer(tabId, target, stepLabel, clickIndicator);

    const steps = dist < 12 ? 1 : Math.min(5, Math.max(2, Math.round(dist / 160)));
    const arcScale = Math.min(dist * 0.1, 22) * (dx >= 0 ? 1 : -1);
    const nx = dist > 1 ? -dy / dist : 0;
    const ny = dist > 1 ? dx / dist : 0;
    const moveStart = performance.now();

    for (let i = 1; i <= steps; i++) {
      checkCancelled();
      const overBudget = i < steps && performance.now() - moveStart > 500;
      const u = overBudget ? 1 : i / steps;
      const ease = u * u * (3 - 2 * u);
      const lateral = Math.sin(Math.PI * ease) * arcScale;
      const px = start.x + dx * ease + nx * lateral;
      const py = start.y + dy * ease + ny * lateral;

      try {
        await this._sendInputCdp(
          tabId,
          "Input.dispatchMouseEvent",
          {
            type: "mouseMoved",
            x: px,
            y: py,
            buttons: 0,
          },
          1000
        );
      } catch (err) {
        if (isExtensionSubframeBlock(err)) break;
        throw err;
      }
      if (overBudget) break;
      if (i < steps) await sleep(14);
    }

    await withTimeout(hudPromise, 450, undefined);
    this._lastPointerPos.set(tabId, { x: target.x, y: target.y });
    await sleep(25);
  }

  /**
   * Dispatches trusted mousePressed -> dwell -> mouseReleased, falling back to W3C DOM
   * pointer/mouse/click synthesis when an extension subframe or compositor stall blocks CDP.
   */
  async _dispatchHumanClick(tabId, x, y, button, clickCount, isHidden = false, rawParams = {}) {
    const buttonMask = button === "right" ? 2 : button === "middle" ? 4 : 1;
    if (isHidden) {
      await this._sendSceneCommand(tabId, MSG.SCENE_CLICK, {
        ref: rawParams?.ref,
        selector: rawParams?.selector,
        index: rawParams?.index || 0,
        x,
        y,
        button,
        clickCount,
      });
      return;
    }
    try {

      for (let c = 1; c <= clickCount; c++) {
        await this._sendInputCdp(
          tabId,
          "Input.dispatchMouseEvent",
          {
            type: "mousePressed",
            x,
            y,
            button,
            buttons: buttonMask,
            clickCount: c,
          },
          2500
        );
        await sleep(50 + Math.floor(Math.random() * 26));
        await this._sendInputCdp(
          tabId,
          "Input.dispatchMouseEvent",
          {
            type: "mouseReleased",
            x,
            y,
            button,
            buttons: 0,
            clickCount: c,
          },
          2500
        );
        if (c < clickCount) await sleep(65);
      }
    } catch (err) {
      if (!isExtensionSubframeBlock(err)) throw err;
      await this._sendSceneCommand(tabId, MSG.SCENE_CLICK, {
        ref: rawParams?.ref,
        selector: rawParams?.selector,
        index: rawParams?.index || 0,
        x,
        y,
        button,
        clickCount,
      });
    }
  }

  /**
   * OWASP A01 Hard Isolation Guard: verifies target tab exists AND belongs to the
   * calling conversation's own blue Tab Group (never personal tabs or another conversation's group).
   */
  async _requireGroupedTab(rawTabId, caller, reportContext) {
    const tabId = PayloadSanitizer.requireTabId(rawTabId);
    const tab = await chrome.tabs.get(tabId);
    const binding = await this._tabGroups.assertTabInGroup(tabId, caller?.conversationId || "");
    if (caller?.conversationTitle && binding?.groupId != null) {
      this._tabGroups.updateGroupTitle(binding.groupId, caller.conversationTitle).catch(() => {});
    }
    reportContext(tab);
    return tab;
  }

  async _requireAccessibleTab(rawTabId, caller, reportContext) {
    const tab = await this._requireGroupedTab(rawTabId, caller, reportContext);
    this._urlPolicy.assertTabAccessible(tab);
    return tab;
  }

  async _sendSceneCommand(tabId, type, params) {
    const ready = await this._injector.ensureReady(tabId);
    if (!ready) {
      throw new Error("Content script cannot run on this tab URL");
    }
    const resp = await chrome.tabs.sendMessage(tabId, { type, params }, { frameId: 0 });
    if (!resp?.ok) {
      throw new Error(resp?.error || `Content command ${type} failed`);
    }
    return resp.result;
  }

  async _resolvePoint(tabId, params, options = {}) {
    await this._injector.ensureReady(tabId);
    const hasCoords = typeof params.x === "number" && typeof params.y === "number";
    if (options.forCdpInput && (params.ref || params.selector)) {
      const alreadyAttached =
        Array.isArray(this._debugger?.attachedTabIds) &&
        this._debugger.attachedTabIds.includes(tabId);
      if (!alreadyAttached && typeof this._debugger?.ensureAttached === "function") {
        const attachedNow = await this._debugger.ensureAttached(tabId).then(
          () => true,
          (err) => {
            if (isExtensionSubframeBlock(err)) return false;
            throw err;
          }
        );
        if (attachedNow) {
          this._debugger.scheduleIdleDetach?.(tabId);
          await sleep(45);
        }
      }
    }
    if (params.ref || params.selector || hasCoords) {
      const resp = await chrome.tabs
        .sendMessage(
          tabId,
          {
            type: MSG.SCENE_RESOLVE_POINT,
            params: {
              ref: params.ref,
              selector: params.selector,
              index: params.index || 0,
              x: params.x,
              y: params.y,
              scrollIntoView: params.scrollIntoView !== false,
            },
          },
          { frameId: 0 }
        )
        .catch(() => null);
      if (resp) {
        if (!resp.ok) throw new Error(resp.error || "Failed to locate element");
        const liveTab = await chrome.tabs.get(tabId).catch(() => null);
        return {
          ...resp.result,
          documentHidden: Boolean(resp.result?.documentHidden || (liveTab && !liveTab.active)),
        };
      }
    }

    if (hasCoords) {
      const liveTab = await chrome.tabs.get(tabId).catch(() => null);
      return {
        x: params.x,
        y: params.y,
        width: 1,
        height: 1,
        label: `(${Math.round(params.x)}, ${Math.round(params.y)})`,
        sensitive: false,
        documentHidden: Boolean(liveTab && !liveTab.active),
      };
    }

    throw new Error("Target requires ref, selector, or numeric x and y coordinates");
  }

  async _dispatchKeySpec(tabId, spec, modifiers) {
    const hasPlainText = Boolean(spec.text && modifiers === 0);
    await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
      type: hasPlainText ? "keyDown" : "rawKeyDown",
      key: spec.key,
      code: spec.code,
      windowsVirtualKeyCode: spec.keyCode,
      modifiers,
      ...(hasPlainText ? { text: spec.text, unmodifiedText: spec.text } : {}),
    });
    await sleep(32);
    await this._debugger.send(tabId, "Input.dispatchKeyEvent", {
      type: "keyUp",
      key: spec.key,
      code: spec.code,
      windowsVirtualKeyCode: spec.keyCode,
      modifiers,
    });
  }

  async _resolveIframeContext(tabId, urlSubstring) {
    const tree = await this._debugger.send(tabId, "Page.getFrameTree", {});
    const matched = [];
    const visit = (node) => {
      if (!node) return;
      if (node.frame?.url?.includes(urlSubstring)) {
        matched.push(node.frame);
      }
      for (const child of node.childFrames || []) {
        visit(child);
      }
    };
    visit(tree?.frameTree);
    if (matched.length === 0) {
      throw new Error(`No iframe matched URL substring "${urlSubstring}"`);
    }
    this._urlPolicy.assertSubframeUrlAllowed(matched[0].url);
    const world = await this._debugger.send(tabId, "Page.createIsolatedWorld", {
      frameId: matched[0].id,
      worldName: "ag_isolated_eval",
      grantUniveralAccess: true,
    });
    return world.executionContextId;
  }

  async _evalInMatchingSubframe(tabId, urlSubstring, expression, awaitPromise) {
    const frames = await chrome.scripting.executeScript({
      target: { tabId, allFrames: true },
      func: () => location.href,
    });
    const subframes = (frames || []).filter(
      (item) => typeof item?.result === "string" && item.result.includes(urlSubstring)
    );
    const matched = subframes.find((f) => f.frameId !== 0) || subframes[0];
    if (!matched) {
      throw new Error(`No iframe matched URL substring "${urlSubstring}"`);
    }
    this._urlPolicy.assertSubframeUrlAllowed(matched.result);
    const [execRes] = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [matched.frameId] },
      world: "MAIN",
      args: [expression, awaitPromise],
      func: async (expr, waitPromise) => {
        const indirectEval = globalThis.eval;
        const out = indirectEval(expr);
        return waitPromise ? await out : out;
      },
    });
    this._scheduleHudIdle(tabId);
    return { value: execRes?.result };
  }

  async _setHudActive(tabId, stepLabel) {
    this._lastActiveTabId = tabId;
    this._clearHudTimer(tabId);
    await this._tabGroups.markTabWorking?.(tabId, true)?.catch?.(() => {});

    const ready = await this._injector.ensureReady(tabId);
    if (!ready) return;
    const grouped = await this._tabGroups.isTabInAnyGroup(tabId);
    await chrome.tabs
      .sendMessage(
        tabId,
        {
          type: MSG.HUD_SET_ACTIVE,
          step: stepLabel,
          groupActive: grouped,
        },
        { frameId: 0 }
      )
      .catch(() => {});
  }

  async _flyHudPointer(tabId, target, stepLabel, clickIndicator = 0) {
    this._lastActiveTabId = tabId;
    this._clearHudTimer(tabId);
    await this._tabGroups.markTabWorking?.(tabId, true)?.catch?.(() => {});

    const ready = await this._injector.ensureReady(tabId);
    if (!ready) return;
    await withTimeout(
      chrome.tabs
        .sendMessage(
          tabId,
          {
            type: MSG.HUD_FLY_POINTER,
            x: target.x,
            y: target.y,
            width: target.width || 0,
            height: target.height || 0,
            step: stepLabel,
            clickIndicator,
          },
          { frameId: 0 }
        )
        .catch(() => {}),
      700,
      undefined
    );
  }

  _scheduleHudIdle(tabId) {
    this._clearHudTimer(tabId);
    const timer = setTimeout(async () => {
      this._hudDecayTimers.delete(tabId);
      await this._tabGroups.markTabWorking?.(tabId, false)?.catch?.(() => {});
      const grouped = await this._tabGroups.isTabInAnyGroup(tabId);
      chrome.tabs
        .sendMessage(
          tabId,
          { type: MSG.HUD_SET_IDLE, groupActive: grouped },
          { frameId: 0 }
        )
        .catch(() => {});
    }, LIMITS.IDLE_HUD_DECAY_MS);
    this._hudDecayTimers.set(tabId, timer);
  }

  _clearHudTimer(tabId) {
    const t = this._hudDecayTimers.get(tabId);
    if (t) {
      clearTimeout(t);
      this._hudDecayTimers.delete(tabId);
    }
  }

  _waitForTabComplete(tabId, timeoutMs, { waitForNavStart = false } = {}) {
    return new Promise((resolve) => {
      let done = false;
      let sawNavigationEvent = !waitForNavStart;
      let navGraceTimer = null;
      let domReadyProbe = null;
      const startedMs = Date.now();

      const finish = async () => {
        if (done) return;
        done = true;
        chrome.tabs.onUpdated.removeListener(onUpdated);
        clearTimeout(timer);
        if (navGraceTimer) clearTimeout(navGraceTimer);
        if (domReadyProbe) clearInterval(domReadyProbe);
        try {
          resolve(BrowserActionController.serializeTab(await chrome.tabs.get(tabId)));
        } catch {
          resolve({ tabId, status: "closed" });
        }
      };

      const onUpdated = (id, info) => {
        if (id !== tabId) return;
        if (info.status === "loading" || "url" in info) {
          sawNavigationEvent = true;
        }
        if (info.status === "complete") {
          finish();
        }
      };

      chrome.tabs.onUpdated.addListener(onUpdated);
      const timer = setTimeout(finish, timeoutMs);

      if (timeoutMs >= 2200 && chrome.scripting?.executeScript) {
        domReadyProbe = setInterval(async () => {
          if (done || !sawNavigationEvent || Date.now() - startedMs < 1800) return;
          try {
            const live = await chrome.tabs.get(tabId);
            if (!live || live.status === "complete") {
              finish();
              return;
            }
            if (!/^https?:\/\//i.test(String(live.url || ""))) return;
            const [probe] = await chrome.scripting.executeScript({
              target: { tabId, frameIds: [0] },
              func: () => ({
                readyState: document.readyState,
                hasBody: Boolean(document.body && document.body.childElementCount > 0),
              }),
            });
            const rs = probe?.result?.readyState;
            if (
              rs === "complete" ||
              (rs === "interactive" && probe?.result?.hasBody && Date.now() - startedMs >= 3200)
            ) {
              finish();
            }
          } catch {}
        }, 850);
      }

      if (waitForNavStart) {
        navGraceTimer = setTimeout(() => {
          if (done || sawNavigationEvent) return;
          chrome.tabs
            .get(tabId)
            .then((t) => {
              if (t.status === "complete") finish();
            })
            .catch(finish);
        }, 180);
      } else {
        chrome.tabs
          .get(tabId)
          .then((t) => {
            if (t.status === "complete") finish();
          })
          .catch(finish);
      }
    });
  }

  _waitForUrlSubstring(tabId, substring, timeoutMs) {
    return new Promise((resolve, reject) => {
      let done = false;
      const cleanup = () => {
        chrome.tabs.onUpdated.removeListener(onUpdated);
        clearTimeout(timer);
      };
      const checkLiveTab = () => {
        chrome.tabs
          .get(tabId)
          .then((tab) => {
            if (!done && tab?.url?.includes(substring)) {
              done = true;
              cleanup();
              resolve({ matched: true, url: tab.url });
            }
          })
          .catch(() => {});
      };
      const onUpdated = (id, _info, tab) => {
        if (id !== tabId) return;
        if (tab?.url?.includes(substring)) {
          done = true;
          cleanup();
          resolve({ matched: true, url: tab.url });
        } else {
          checkLiveTab();
        }
      };
      chrome.tabs.onUpdated.addListener(onUpdated);
      const timer = setTimeout(() => {
        if (done) return;
        done = true;
        cleanup();
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for URL containing "${substring}"`));
      }, timeoutMs);

      checkLiveTab();
    });
  }

  static async _extractDataUrlMatchingFormat(dataUrl, requestedFormat, quality) {
    const comma = dataUrl.indexOf(",");
    if (comma === -1) {
      throw new Error("Invalid screenshot data URL");
    }
    const header = dataUrl.slice(0, comma).toLowerCase();
    const rawBase64 = dataUrl.slice(comma + 1);
    const actualFormat = header.includes("image/png") ? "png" : "jpeg";

    if (actualFormat === requestedFormat || typeof OffscreenCanvas === "undefined") {
      return { format: actualFormat, dataBase64: rawBase64 };
    }

    const bin = atob(rawBase64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const srcBlob = new Blob([bytes], {
      type: actualFormat === "png" ? "image/png" : "image/jpeg",
    });
    const bitmap = await createImageBitmap(srcBlob);
    try {
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
      const ctx = canvas.getContext("2d");
      ctx.drawImage(bitmap, 0, 0);
      const outMime = requestedFormat === "png" ? "image/png" : "image/jpeg";
      const outBlob = await canvas.convertToBlob({
        type: outMime,
        ...(requestedFormat === "jpeg" ? { quality: quality / 100 } : {}),
      });
      const buf = new Uint8Array(await outBlob.arrayBuffer());
      let str = "";
      for (let i = 0; i < buf.length; i += 8192) {
        str += String.fromCharCode(...buf.subarray(i, i + 8192));
      }
      return { format: requestedFormat, dataBase64: btoa(str) };
    } finally {
      bitmap.close?.();
    }
  }

  async _markTabAutomating(tab, caller) {
    if (!tab || typeof tab.id !== "number") return;
    if (typeof tab.windowId === "number") {
      await this._enforcer?.snapshotUserActiveTab?.(tab.windowId);
    }
    this._automatingTabs.set(tab.id, {
      until: Date.now() + 2500,
      conversationId: String(caller?.conversationId || ""),
      conversationTitle: String(caller?.conversationTitle || ""),
    });
  }

  async _handlePossibleAgentPopupTab(newTab) {
    if (!newTab || typeof newTab.id !== "number" || typeof newTab.openerTabId !== "number") {
      return;
    }
    const autoCtx = this._automatingTabs.get(newTab.openerTabId);
    if (!autoCtx || Date.now() > autoCtx.until || !autoCtx.conversationId) {
      return;
    }

    this._enforcer?.authorizeAgentPopupTab?.(newTab.id);
    if (newTab.active && typeof newTab.windowId === "number") {
      await this._enforcer?.restoreSnapshottedActiveTab?.(newTab.windowId, newTab.id);
    }

    const attachRes = await this._tabGroups.attachAgentTabToConversationGroup(newTab.id, {
      conversationId: autoCtx.conversationId,
      title: autoCtx.conversationTitle,
    });
    if (typeof newTab.windowId === "number") {
      await this._enforcer?.restoreSnapshottedActiveTab?.(newTab.windowId, newTab.id);
    }

    const loaded = await this._waitForTabComplete(newTab.id, 12_000);
    if (attachRes?.groupId != null && loaded?.url) {
      await this._deduplicatePostRedirectTab(attachRes.groupId, newTab.id, loaded.url, loaded.url);
    }
  }

  _recordTabNavigation(tabId, requestedUrl, landedUrl) {
    if (typeof tabId !== "number") return;
    const req = BrowserActionController.normalizeUrlIdentity(requestedUrl);
    const land = BrowserActionController.normalizeUrlIdentity(landedUrl || requestedUrl);
    if (!req || !land) return;
    this._tabNavMemory.set(tabId, {
      requestedBaseKey: req.baseKey,
      requestedFullKey: req.fullKey,
      landedBaseKey: land.baseKey,
      landedFullKey: land.fullKey,
    });
  }

  _findMatchingGroupedTab(groupTabs, requestedUrl) {
    if (!Array.isArray(groupTabs) || groupTabs.length === 0) return null;
    const ordered = [...groupTabs].sort((a, b) => {
      const aComplete = a?.status === "complete" ? 0 : 1;
      const bComplete = b?.status === "complete" ? 0 : 1;
      return aComplete - bComplete;
    });
    for (const tab of ordered) {
      if (!tab || tab.id == null) continue;
      const candUrl = tab.url || tab.pendingUrl || "";
      if (BrowserActionController._isBlankNewTabUrl(candUrl)) continue;
      if (
        BrowserActionController.urlsMatchForTabReuse(
          requestedUrl,
          candUrl,
          this._tabNavMemory.get(tab.id)
        )
      ) {
        return tab;
      }
    }
    return null;
  }

  async _deduplicatePostRedirectTab(groupId, createdTabId, requestedUrl, landedUrl) {
    if (groupId == null || !landedUrl || BrowserActionController._isBlankNewTabUrl(landedUrl)) {
      return null;
    }
    const postTabs = await chrome.tabs.query({ groupId }).catch(() => []);
    for (const other of postTabs) {
      if (!other || other.id == null || other.id === createdTabId) continue;
      const otherUrl = other.url || other.pendingUrl || "";
      if (BrowserActionController.urlsMatchAfterRedirect(landedUrl, otherUrl)) {
        this._recordTabNavigation(other.id, requestedUrl, otherUrl || landedUrl);
        await this._debugger.detach(createdTabId).catch(() => {});
        await chrome.tabs.remove(createdTabId).catch(() => {});
        return other;
      }
    }
    return null;
  }

  static normalizeUrlIdentity(rawUrl) {
    const str = String(rawUrl || "").trim();
    if (!str) return null;
    let parsed;
    try {
      parsed = new URL(str);
    } catch {
      return null;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }

    const host = parsed.hostname
      .toLowerCase()
      .replace(/\.+$/, "")
      .replace(/^www\./, "");
    if (!host) return null;

    const isDefaultPort =
      !parsed.port ||
      (parsed.protocol === "https:" && parsed.port === "443") ||
      (parsed.protocol === "http:" && parsed.port === "80");
    const portPart = isDefaultPort ? "" : `:${parsed.port}`;

    let cleanPath = parsed.pathname.replace(/\/{2,}/g, "/");
    try {
      cleanPath = decodeURI(cleanPath);
    } catch {}
    if (cleanPath.length > 1) {
      cleanPath = cleanPath.replace(/\/+$/, "");
    }
    if (cleanPath === "/") cleanPath = "";

    const ignoredParams = new Set([
      "utm_source",
      "utm_medium",
      "utm_campaign",
      "utm_term",
      "utm_content",
      "fbclid",
      "gclid",
    ]);
    const pairs = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      if (ignoredParams.has(k.toLowerCase())) continue;
      pairs.push([k, v]);
    }
    pairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
    const query = pairs
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join("&");

    const hash = parsed.hash ? parsed.hash.slice(1).trim().toLowerCase() : "";
    const hostPortKey = `${host}${portPart}`;
    const baseKey = `${hostPortKey}${cleanPath}${query ? "?" + query : ""}`;
    const fullKey = `${baseKey}${hash ? "#" + hash : ""}`;
    const isBareRoot = cleanPath === "" && query === "" && hash === "";
    const isLocaleRoot =
      query === "" &&
      hash === "" &&
      (cleanPath === "" || /^\/[a-z]{2}(?:-[a-z]{2})?$/i.test(cleanPath));

    return {
      hostPortKey,
      baseKey,
      fullKey,
      hash,
      isBareRoot,
      isLocaleRoot,
    };
  }

  static urlsMatchForTabReuse(requestedUrl, candidateUrl, navEntry = null) {
    const req = BrowserActionController.normalizeUrlIdentity(requestedUrl);
    const cand = BrowserActionController.normalizeUrlIdentity(candidateUrl);
    if (!req || !cand) return false;

    if (req.fullKey === cand.fullKey) return true;
    if (req.baseKey === cand.baseKey && req.hash === "") return true;
    if (
      req.baseKey === cand.baseKey &&
      cand.hash === "" &&
      req.hash !== "" &&
      !req.hash.startsWith("/") &&
      !req.hash.startsWith("!")
    ) {
      return true;
    }
    if (req.isBareRoot && cand.isLocaleRoot && req.hostPortKey === cand.hostPortKey) {
      return true;
    }
    if (navEntry && cand.baseKey === navEntry.landedBaseKey) {
      if (req.fullKey === navEntry.requestedFullKey) return true;
      if (req.hash === "" && req.baseKey === navEntry.requestedBaseKey) return true;
    }
    return false;
  }

  static urlsMatchAfterRedirect(landedUrl, existingTabUrl) {
    const land = BrowserActionController.normalizeUrlIdentity(landedUrl);
    const exist = BrowserActionController.normalizeUrlIdentity(existingTabUrl);
    if (!land || !exist) return false;
    return land.fullKey === exist.fullKey;
  }

  static _isBlankNewTabUrl(rawUrl) {
    const u = String(rawUrl || "").trim().toLowerCase();
    return (
      u === "" ||
      u === "about:blank" ||
      u.startsWith("chrome://newtab") ||
      u.startsWith("chrome://new-tab-page")
    );
  }

  static serializeTab(tab) {
    return {
      tabId: tab.id,
      windowId: tab.windowId,
      groupId: tab.groupId,
      index: tab.index,
      active: Boolean(tab.active),
      pinned: Boolean(tab.pinned),
      status: tab.status || "",
      title: String(tab.title || "").replace(/^(?:◉\s+)+/, ""),
      url: tab.url || "",
    };
  }

  static resolveKeySpec(rawKey) {
    if (KEY_DEFINITIONS[rawKey]) return KEY_DEFINITIONS[rawKey];
    const str = String(rawKey || "");
    if (str.length === 1) {
      const punct = US_PUNCTUATION_KEY_SPECS[str];
      if (punct) {
        return {
          key: str,
          code: punct.code,
          keyCode: punct.keyCode,
          text: str,
        };
      }
      const upper = str.toUpperCase();
      const isAlpha = upper >= "A" && upper <= "Z";
      const isDigit = str >= "0" && str <= "9";
      return {
        key: str,
        code: isAlpha ? `Key${upper}` : isDigit ? `Digit${str}` : "",
        keyCode: isAlpha || isDigit ? upper.charCodeAt(0) : 0,
        text: str,
      };
    }
    return { key: str, code: str, keyCode: 0 };
  }

  static encodeModifierMask(modifiers = []) {
    let mask = 0;
    for (const mod of modifiers) {
      const m = String(mod).toLowerCase();
      if (m === "alt" || m === "option") mask |= 1;
      else if (m === "ctrl" || m === "control") mask |= 2;
      else if (m === "meta" || m === "cmd" || m === "command") mask |= 4;
      else if (m === "shift") mask |= 8;
    }
    return mask;
  }

  static _summarizeSuccess(action, params, result) {
    switch (action) {
      case "open_tab": {
        const host = UrlAccessPolicy.extractHost(params.url) || params.url;
        return result?.reusedExisting ? `Reused open tab (${host})` : `Opened ${host}`;
      }
      case "open_tabs":
        return `Opened ${result?.count ?? (params.urls?.length || 0)} tabs in parallel`;
      case "navigate":
        return params.url === "reload"
          ? "Reloaded tab"
          : `Navigated to ${UrlAccessPolicy.extractHost(params.url) || params.url}`;
      case "read_page":
        return `Read page (${result?.nodeCount ?? 0} nodes)`;
      case "find":
        return `Found ${result?.matches?.length ?? 0} element(s)`;
      case "get_page_text":
        return `Read text (${result?.frames?.length ?? 0} frame(s))`;
      case "wait_for":
        return "Page ready";
      case "move_cursor":
        return `Moved mouse to ${result?.target?.label || "target"}`;
      case "click":
        return `Clicked ${result?.target?.label || "target"}`;
      case "drag":
        return "Dragged element";
      case "type":
        return result?.redacted
          ? "Typed [protected input]"
          : `Typed ${result?.typedChars ?? 0} character(s)`;
      case "select_option":
        return `Selected "${result?.selectedLabel || result?.selectedValue || "option"}"`;
      case "press_key":
        return `Pressed ${result?.key || params.key}`;
      case "scroll":
        return `Scrolled (${params.deltaY ?? 600}px)`;
      case "handle_dialog":
        return result?.accepted ? "Accepted dialog" : "Cancelled dialog";
      case "read_console":
        return `Read ${result?.count ?? 0} console log(s)`;
      case "eval":
        return "Inspected page";
      case "screenshot":
        return "Captured screenshot";
      case "cdp":
        return `CDP ${params.method}`;
      case "detach":
        return "Finished browser control";
      case "group_tabs":
        return `Updated tab group`;
      case "activate_tab":
        return `Verified background tab #${params.tabId}`;
      case "close_tab":
        return `Closed tab #${params.tabId}`;
      default:
        return action;
    }
  }
}
