/**
 * @fileoverview Bounded ring-buffer activity journal for Side Panel observability.
 * Never persists raw keystrokes to disk and automatically truncates long strings.
 * @license Apache-2.0
 */

import { LIMITS } from "./constants.js";

export class ActivityJournal {
  /**
   * @param {number} capacity
   */
  constructor(capacity = LIMITS.MAX_ACTIVITY_ENTRIES) {
    this._capacity = capacity;
    /** @type {Array<Record<string, any>>} */
    this._entries = [];
    this._seq = 0;
    this._listeners = new Set();
  }

  /**
   * Appends a sanitized activity entry and notifies live subscribers.
   * @param {{
   *   action: string,
   *   tabId?: number | null,
   *   host?: string,
   *   detail?: string,
   *   status?: "ok" | "error" | "stopped" | "blocked",
   *   durationMs?: number
   * }} entry
   */
  record(entry) {
    const item = Object.freeze({
      id: `act_${Date.now()}_${++this._seq}`,
      ts: Date.now(),
      action: String(entry.action || "event").slice(0, 40),
      tabId: typeof entry.tabId === "number" ? entry.tabId : null,
      host: String(entry.host || "").slice(0, 80),
      detail: String(entry.detail || "").slice(0, 160),
      status: entry.status || "ok",
      durationMs: typeof entry.durationMs === "number" ? Math.max(0, Math.round(entry.durationMs)) : null,
    });

    this._entries.unshift(item);
    if (this._entries.length > this._capacity) {
      this._entries.length = this._capacity;
    }
    this._notify(item);
    return item;
  }

  /**
   * Clears all recorded session entries.
   */
  clear() {
    this._entries.length = 0;
    this._notify(null);
  }

  /**
   * Returns up to `limit` newest entries.
   * @param {number} limit
   */
  list(limit = 40) {
    return this._entries.slice(0, limit);
  }

  /**
   * @param {(latest: Record<string, any> | null) => void} fn
   */
  subscribe(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  _notify(item) {
    for (const fn of this._listeners) {
      try {
        fn(item);
      } catch {}
    }
  }
}
