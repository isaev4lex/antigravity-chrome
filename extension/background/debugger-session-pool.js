/**
 * @fileoverview Coalesced Chrome Debugger (CDP 1.3) session pool with automatic idle
 * detachment, per-tab console/exception ring buffer, and JavaScript dialog tracking.
 * @license Apache-2.0
 */

import { LIMITS } from "./constants.js";
import { CdpCommandGuard, SecurityViolationError } from "./security-policy.js";
import { AsyncKeyedMutex } from "./tab-group-coordinator.js";

export class DebuggerSessionPool {
  /**
   * @param {{
   *   settings: import("./settings-store.js").SettingsRepository,
   *   isBusy: () => boolean,
   *   onChange: () => void,
   *   isTabAllowed?: (tabId: number) => Promise<boolean>
   * }} deps
   */
  constructor({ settings, isBusy, onChange, isTabAllowed }) {
    this._settings = settings;
    this._isBusy = isBusy;
    this._onChange = onChange;
    this._isTabAllowed = isTabAllowed || null;
    this._attachMutex = new AsyncKeyedMutex();

    /** @type {Set<number>} */
    this._attachedTabs = new Set();
    /** @type {Set<number>} */
    this._domainsEnabledTabs = new Set();
    /** @type {Map<number, ReturnType<typeof setTimeout>>} */
    this._idleTimers = new Map();
    /** @type {Map<number, Array<Record<string, any>>>} */
    this._consoleBuffers = new Map();
    /** @type {Map<number, { type: string, message: string, defaultPrompt: string, url: string, ts: number }>} */
    this._openDialogs = new Map();
    /** @type {Map<number, { deviceMetrics?: Record<string, any>, userAgent?: Record<string, any>, touch?: Record<string, any> }>} */
    this._emulationOverrides = new Map();

    chrome.debugger.onDetach.addListener((source) => {
      if (source.tabId != null) {
        this._cleanupTabState(source.tabId, false);
        this._onChange();
      }
    });

    chrome.debugger.onEvent.addListener((source, method, params) => {
      if (source.tabId == null) return;
      this._handleCdpEvent(source.tabId, method, params || {});
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      this._cleanupTabState(tabId, true);
      this._onChange();
    });
  }

  /**
   * Returns array of currently attached tab IDs.
   */
  get attachedTabIds() {
    return [...this._attachedTabs];
  }

  /**
   * Returns active JS modal dialogs across attached tabs.
   */
  get openDialogs() {
    const out = [];
    for (const [tabId, info] of this._openDialogs.entries()) {
      out.push({ tabId, ...info });
    }
    return out;
  }

  /**
   * Fail-closed physical isolation check: debugger may ONLY attach to or send CDP
   * commands to tabs inside a registered Antigravity Tab Group.
   * @param {number} tabId
   */
  async _assertTabAllowed(tabId) {
    if (!this._isTabAllowed || !(await this._isTabAllowed(tabId))) {
      if (this._attachedTabs.has(tabId)) {
        await this.detach(tabId);
      }
      throw new SecurityViolationError(
        "TAB_OUTSIDE_GROUP",
        `Physical isolation guard: debugger access denied on non-grouped tab #${tabId}`
      );
    }
  }

  /**
   * Attaches CDP 1.3 to `tabId` (coalesced across concurrent callers) and enables
   * lightweight Runtime + Page event notifications for console & JS dialog capture.
   * @param {number} tabId
   */
  async ensureAttached(tabId) {
    await this._assertTabAllowed(tabId);
    this._clearIdleTimer(tabId);
    if (this._attachedTabs.has(tabId) && this._domainsEnabledTabs.has(tabId)) return;

    await this._attachMutex.runExclusive(tabId, async () => {
      await this._assertTabAllowed(tabId);
      if (!this._attachedTabs.has(tabId)) {
        try {
          await chrome.debugger.attach({ tabId }, "1.3");
          this._attachedTabs.add(tabId);
          this._onChange();
        } catch (err) {
          const msg = String(err?.message || err);
          if (msg.includes("Already attached")) {
            this._attachedTabs.add(tabId);
          } else {
            throw err;
          }
        }
      }

      if (!this._domainsEnabledTabs.has(tabId)) {
        this._domainsEnabledTabs.add(tabId);
        await Promise.allSettled([
          chrome.debugger.sendCommand({ tabId }, "Runtime.enable", {}),
          chrome.debugger.sendCommand({ tabId }, "Page.enable", {}),
        ]);
        await this._reapplyStoredEmulation(tabId);
      }
    });
  }

  hasActiveEmulation(tabId) {
    const entry = this._emulationOverrides.get(tabId);
    return Boolean(entry && (entry.deviceMetrics || entry.userAgent || entry.touch));
  }

  async _reapplyStoredEmulation(tabId) {
    const entry = this._emulationOverrides.get(tabId);
    if (!entry) return;
    const tasks = [];
    if (entry.deviceMetrics) {
      tasks.push(chrome.debugger.sendCommand({ tabId }, "Emulation.setDeviceMetricsOverride", entry.deviceMetrics));
    }
    if (entry.userAgent) {
      tasks.push(chrome.debugger.sendCommand({ tabId }, "Emulation.setUserAgentOverride", entry.userAgent));
    }
    if (entry.touch) {
      tasks.push(chrome.debugger.sendCommand({ tabId }, "Emulation.setTouchEmulationEnabled", entry.touch));
    }
    if (tasks.length > 0) {
      await Promise.allSettled(tasks);
    }
  }

  _recordEmulationCommand(tabId, method, params) {
    if (!method.startsWith("Emulation.")) return;
    const cur = this._emulationOverrides.get(tabId) || {};
    if (method === "Emulation.setDeviceMetricsOverride") {
      cur.deviceMetrics = { ...params };
    } else if (method === "Emulation.clearDeviceMetricsOverride") {
      delete cur.deviceMetrics;
    } else if (method === "Emulation.setUserAgentOverride") {
      if (params && String(params.userAgent || "").length > 0) {
        cur.userAgent = { ...params };
      } else {
        delete cur.userAgent;
      }
    } else if (method === "Emulation.setTouchEmulationEnabled") {
      if (params && params.enabled) {
        cur.touch = { ...params };
      } else {
        delete cur.touch;
      }
    } else {
      return;
    }
    if (cur.deviceMetrics || cur.userAgent || cur.touch) {
      this._emulationOverrides.set(tabId, cur);
    } else {
      this._emulationOverrides.delete(tabId);
    }
  }

  /**
   * Sends a CDP command and schedules automatic idle debugger detachment.
   * @param {number} tabId
   * @param {string} method
   * @param {Record<string, any>} params
   * @param {{ checkGuard?: boolean, timeoutMs?: number }} options
   */
  async send(tabId, method, params = {}, { checkGuard = false, timeoutMs = 20_000 } = {}) {
    await this._assertTabAllowed(tabId);
    if (checkGuard) {
      CdpCommandGuard.assertAllowed(method);
    }
    await this.ensureAttached(tabId);
    let timer = null;
    try {
      const cmdPromise = chrome.debugger.sendCommand({ tabId }, method, params);
      const out = !(timeoutMs > 0)
        ? await cmdPromise
        : await Promise.race([
            cmdPromise,
            new Promise((_, reject) => {
              timer = setTimeout(() => {
                reject(new Error(`CDP "${method}" timed out after ${timeoutMs}ms`));
              }, timeoutMs);
            }),
          ]);
      this._recordEmulationCommand(tabId, method, params);
      return out;
    } finally {
      if (timer) clearTimeout(timer);
      this.scheduleIdleDetach(tabId);
    }
  }

  /**
   * Schedules automatic debugger detachment after `IDLE_DEBUGGER_DETACH_MS` if enabled.
   * Does not detach if a JS dialog is currently open on that tab.
   * @param {number} tabId
   */
  scheduleIdleDetach(tabId) {
    this._clearIdleTimer(tabId);
    if (!this._settings.snapshot().autoDetachDebugger) return;
    if (!this._attachedTabs.has(tabId)) return;

    const detachDelayMs = this.hasActiveEmulation(tabId)
      ? LIMITS.EMULATION_DEBUGGER_DETACH_MS || 180_000
      : LIMITS.IDLE_DEBUGGER_DETACH_MS;
    const timer = setTimeout(() => {
      this._idleTimers.delete(tabId);
      if (!this._attachedTabs.has(tabId)) return;
      if (this._isBusy() || this._openDialogs.has(tabId)) {
        this.scheduleIdleDetach(tabId);
        return;
      }
      this.detach(tabId).catch(() => {});
    }, detachDelayMs);

    this._idleTimers.set(tabId, timer);
  }

  /**
   * Immediately detaches the debugger from `tabId` (serialized with `ensureAttached`).
   * @param {number} tabId
   */
  async detach(tabId) {
    await this._attachMutex.runExclusive(tabId, async () => {
      const wasAttached = this._attachedTabs.has(tabId);
      this._emulationOverrides.delete(tabId);
      this._cleanupTabState(tabId, false);
      if (wasAttached) {
        try {
          await chrome.debugger.detach({ tabId });
        } catch {}
      }
      this._onChange();
    });
  }

  /**
   * Immediately detaches the debugger from all attached tabs.
   */
  async detachAll() {
    const ids = [...this._attachedTabs];
    for (const id of ids) {
      await this.detach(id);
    }
    return ids;
  }

  /**
   * Accepts or dismisses an open JavaScript `alert`/`confirm`/`prompt`/`beforeunload` dialog.
   * @param {number} tabId
   * @param {{ accept?: boolean, promptText?: string }} options
   */
  async handleDialog(tabId, { accept = true, promptText } = {}) {
    const pending = this._openDialogs.get(tabId) || null;
    await this.send(tabId, "Page.handleJavaScriptDialog", {
      accept: Boolean(accept),
      ...(typeof promptText === "string" ? { promptText } : {}),
    });
    this._openDialogs.delete(tabId);
    this._onChange();
    return {
      handled: true,
      accepted: Boolean(accept),
      previousDialog: pending,
    };
  }

  /**
   * Reads buffered console messages and uncaught exceptions for `tabId`.
   * @param {number} tabId
   * @param {{ level?: string, clear?: boolean, limit?: number }} options
   */
  readConsole(tabId, { level, clear = false, limit = 50 } = {}) {
    const list = this._consoleBuffers.get(tabId) || [];
    const filtered = level
      ? list.filter((entry) => entry.level === level.toLowerCase())
      : list;
    const result = filtered.slice(-Math.min(Math.max(Number(limit) || 50, 1), 120));
    if (clear) {
      this._consoleBuffers.delete(tabId);
    }
    return result;
  }

  _handleCdpEvent(tabId, method, params) {
    if (method === "Page.javascriptDialogOpening") {
      this._openDialogs.set(tabId, {
        type: String(params.type || "alert"),
        message: String(params.message || "").slice(0, 500),
        defaultPrompt: String(params.defaultPrompt || "").slice(0, 200),
        url: String(params.url || ""),
        ts: Date.now(),
      });
      this._onChange();
      return;
    }

    if (method === "Page.javascriptDialogClosed") {
      this._openDialogs.delete(tabId);
      this._onChange();
      return;
    }

    if (method === "Runtime.consoleAPICalled") {
      const rawType = String(params.type || "log").toLowerCase();
      const level = rawType === "warning" ? "warn" : rawType;
      const text = (params.args || [])
        .map((arg) => {
          if (arg.value !== undefined) return String(arg.value);
          if (arg.description) return String(arg.description);
          return arg.type || "";
        })
        .join(" ")
        .slice(0, 600);
      this._pushConsoleEntry(tabId, {
        ts: Date.now(),
        level,
        text,
        url: params.stackTrace?.callFrames?.[0]?.url || "",
        line: params.stackTrace?.callFrames?.[0]?.lineNumber ?? null,
      });
      return;
    }

    if (method === "Runtime.exceptionThrown") {
      const details = params.exceptionDetails || {};
      const text =
        details.exception?.description ||
        details.text ||
        "Uncaught page exception";
      this._pushConsoleEntry(tabId, {
        ts: Date.now(),
        level: "error",
        text: String(text).slice(0, 800),
        url: details.url || "",
        line: details.lineNumber ?? null,
      });
    }
  }

  _pushConsoleEntry(tabId, item) {
    let buf = this._consoleBuffers.get(tabId);
    if (!buf) {
      buf = [];
      this._consoleBuffers.set(tabId, buf);
    }
    buf.push(item);
    if (buf.length > LIMITS.MAX_CONSOLE_ENTRIES_PER_TAB) {
      buf.shift();
    }
  }

  _clearIdleTimer(tabId) {
    const t = this._idleTimers.get(tabId);
    if (t) {
      clearTimeout(t);
      this._idleTimers.delete(tabId);
    }
  }

  _cleanupTabState(tabId, removeConsole) {
    this._clearIdleTimer(tabId);
    this._attachedTabs.delete(tabId);
    this._domainsEnabledTabs.delete(tabId);
    this._openDialogs.delete(tabId);
    if (removeConsole) {
      this._consoleBuffers.delete(tabId);
      this._emulationOverrides.delete(tabId);
    }
  }
}
