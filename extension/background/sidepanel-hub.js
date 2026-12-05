/**
 * @fileoverview Manages strictly Tab-Scoped Chrome Side Panel visibility while preserving
 * 1:1 Tab Group <-> Conversation bindings across panel close/reopen:
 * - Global Side Panel availability is explicitly DISABLED (`setOptions({ enabled: false })`)
 *   so every personal tab and every brand-new Cmd+T (`chrome://newtab/`) tab has ZERO
 *   enabled side panel at t = 0.0ms in Chromium C++.
 * - Closing the Side Panel (`x` button, Cmd+E, or toolbar icon) ONLY closes the panel UI:
 *   the blue Chrome Tab Group and its bound Antigravity conversation remain 100% intact
 *   so reopening the panel inside the group immediately resumes the exact same chat.
 *
 * @license Apache-2.0
 */

import { MSG, PANEL_PORT_NAME } from "./constants.js";
import { SenderOriginGuard } from "./security-policy.js";

const PANEL_PATH = "sidepanel/sidepanel.html";

function buildContextualPanelPath(tabId, windowId) {
  const qs = new URLSearchParams();
  if (typeof tabId === "number" && tabId > 0) qs.set("tabId", String(tabId));
  if (typeof windowId === "number" && windowId > 0) qs.set("windowId", String(windowId));
  const query = qs.toString();
  return query ? `${PANEL_PATH}?${query}` : PANEL_PATH;
}

export class SidePanelHub {
  /**
   * @param {(windowId: number, tabId?: number | null) => Promise<Record<string, any>>} snapshotBuilder
   */
  constructor(snapshotBuilder) {
    this._snapshotBuilder = snapshotBuilder;

    /**
     * Connected contextual Side Panel instances.
     * @type {Map<chrome.runtime.Port, {
     *   windowId: number,
     *   tabId: number | null,
     *   visible: boolean
     * }>}
     */
    this._ports = new Map();
    this._broadcastScheduled = false;

    this.enforceGlobalDisabled();

    chrome.runtime.onConnect.addListener((port) => {
      this._handleConnect(port);
    });

    chrome.tabs.onActivated.addListener(() => {
      this.scheduleBroadcast();
    });
  }

  /**
   * Ensures the global window-wide Side Panel entry is disabled so Chrome natively hides
   * the panel on Cmd+T and on every tab outside Antigravity Tab Groups.
   */
  enforceGlobalDisabled() {
    chrome.sidePanel
      .setOptions({
        enabled: false,
      })
      .catch(() => {});
  }

  /**
   * Returns true if any contextual Side Panel is currently visible in any window.
   */
  hasVisiblePanel() {
    for (const entry of this._ports.values()) {
      if (entry.visible) return true;
    }
    return false;
  }

  /**
   * Returns true if any contextual Side Panel is currently visible in `windowId`.
   * @param {number} windowId
   */
  isVisibleInWindow(windowId) {
    for (const entry of this._ports.values()) {
      if (entry.windowId === windowId && entry.visible) {
        return true;
      }
    }
    return false;
  }

  /**
   * Enables or disables Side Panel availability on a specific `tabId`.
   * @param {number} tabId
   * @param {boolean} enabled
   * @param {number} [windowId]
   */
  setTabEnabled(tabId, enabled, windowId) {
    if (typeof tabId !== "number" || tabId <= 0) return;
    if (enabled) {
      chrome.sidePanel
        .setOptions({
          tabId,
          path: buildContextualPanelPath(tabId, windowId),
          enabled: true,
        })
        .catch(() => {});
      return;
    }

    for (const [port, entry] of this._ports.entries()) {
      if (entry.tabId === tabId) {
        entry.visible = false;
        try {
          port.postMessage({ type: MSG.PANEL_CLOSE });
        } catch {}
      }
    }

    chrome.sidePanel
      .setOptions({
        tabId,
        enabled: false,
      })
      .catch(() => {});
  }

  /**
   * Returns true if a contextual Side Panel is currently open and visible for `(tabId, windowId)`.
   * @param {number} tabId
   * @param {number} windowId
   */
  isVisibleForTab(tabId, windowId) {
    return Boolean(this._findVisiblePort(tabId, windowId));
  }

  /**
   * Closes the visible Side Panel UI for `(tabId, windowId)` WITHOUT ungrouping tabs or
   * clearing the group's bound conversation.
   * @param {number} tabId
   * @param {number} windowId
   * @returns {boolean}
   */
  closeForTabSync(tabId, windowId) {
    const openPortEntry = this._findVisiblePort(tabId, windowId);
    if (!openPortEntry) return false;
    const [port, entry] = openPortEntry;
    entry.visible = false;
    try {
      port.postMessage({ type: MSG.PANEL_CLOSE });
    } catch {
      this._ports.delete(port);
    }
    return true;
  }

  /**
   * Enables the contextual Side Panel on `tabId` and opens it strictly for `tabId`
   * on a SINGLE user click.
   * @param {number} tabId
   * @param {number} [windowId]
   */
  enableAndOpenSync(tabId, windowId) {
    if (typeof tabId !== "number" || tabId <= 0) return;
    const setOptsPromise = chrome.sidePanel.setOptions({
      tabId,
      path: buildContextualPanelPath(tabId, windowId),
      enabled: true,
    });
    chrome.sidePanel.open({ tabId }).catch(() => {});
    setOptsPromise
      .then(() => {
        chrome.sidePanel.open({ tabId }).catch(() => {});
      })
      .catch(() => {});
  }

  /**
   * Synchronously toggles the contextual Side Panel UI for a grouped tab without ungrouping.
   * @param {number} tabId
   * @param {number} windowId
   * @returns {"closed" | "opened"}
   */
  toggleGroupedTabSync(tabId, windowId) {
    if (this.closeForTabSync(tabId, windowId)) {
      return "closed";
    }
    this.enableAndOpenSync(tabId, windowId);
    return "opened";
  }

  /**
   * Synchronously enables, opens (if needed), and focuses the composer inside `tabId`'s panel.
   * @param {number} tabId
   * @param {number} windowId
   */
  focusGroupedTabSync(tabId, windowId) {
    this.enableAndOpenSync(tabId, windowId);
    const target = this._findPortForTab(tabId, windowId);
    if (target) {
      try {
        target[0].postMessage({ type: MSG.PANEL_FOCUS });
      } catch {}
    }
  }

  /**
   * Coalesces state snapshot broadcasts to all currently visible Side Panel documents.
   */
  scheduleBroadcast() {
    if (this._ports.size === 0 || this._broadcastScheduled) return;
    this._broadcastScheduled = true;
    queueMicrotask(async () => {
      this._broadcastScheduled = false;
      if (this._ports.size === 0) return;

      /** @type {Map<string, Record<string, any>>} */
      const snapshotsByKey = new Map();

      for (const [port, entry] of [...this._ports.entries()]) {
        if (!entry.visible || typeof entry.windowId !== "number") continue;
        try {
          const cacheKey = `${entry.windowId}:${entry.tabId ?? "active"}`;
          let snapshot = snapshotsByKey.get(cacheKey);
          if (!snapshot) {
            snapshot = await this._snapshotBuilder(entry.windowId, entry.tabId);
            snapshotsByKey.set(cacheKey, snapshot);
          }
          port.postMessage({ type: MSG.PANEL_STATE, snapshot });
        } catch {}
      }
    });
  }

  _findVisiblePort(tabId, windowId) {
    for (const [port, entry] of this._ports.entries()) {
      if (!entry.visible) continue;
      if (entry.tabId === tabId) return [port, entry];
    }
    for (const [port, entry] of this._ports.entries()) {
      if (!entry.visible) continue;
      if (entry.tabId == null && entry.windowId === windowId) return [port, entry];
    }
    return null;
  }

  _findPortForTab(tabId, windowId) {
    for (const [port, entry] of this._ports.entries()) {
      if (entry.tabId === tabId) return [port, entry];
    }
    return this._findVisiblePort(tabId, windowId);
  }

  _handleConnect(port) {
    if (port.name !== PANEL_PORT_NAME) return;
    if (!SenderOriginGuard.isPrivilegedPanel(port.sender)) {
      try {
        port.disconnect();
      } catch {}
      return;
    }

    port.onMessage.addListener((msg) => {
      if (msg?.type === MSG.PANEL_HELLO && typeof msg.windowId === "number") {
        const resolvedTabId = typeof msg.tabId === "number" && msg.tabId > 0 ? msg.tabId : null;
        const entry = {
          windowId: msg.windowId,
          tabId: resolvedTabId,
          visible: msg.visible !== false,
        };
        this._ports.set(port, entry);
        this._snapshotBuilder(entry.windowId, entry.tabId)
          .then((snapshot) => {
            try {
              port.postMessage({ type: MSG.PANEL_STATE, snapshot });
            } catch {}
          })
          .catch(() => {});
      } else if (msg?.type === MSG.PANEL_VISIBILITY) {
        const entry = this._ports.get(port);
        if (!entry) return;
        const nextVisible = Boolean(msg.visible);
        if (entry.tabId == null && typeof msg.tabId === "number" && msg.tabId > 0) {
          entry.tabId = msg.tabId;
        }
        if (typeof msg.windowId === "number" && msg.windowId > 0) {
          entry.windowId = msg.windowId;
        }
        entry.visible = nextVisible;
        if (nextVisible) {
          this._snapshotBuilder(entry.windowId, entry.tabId)
            .then((snapshot) => {
              try {
                port.postMessage({ type: MSG.PANEL_STATE, snapshot });
              } catch {}
            })
            .catch(() => {});
        }
      }
    });

    port.onDisconnect.addListener(() => {
      this._ports.delete(port);
    });
  }
}
