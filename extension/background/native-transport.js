/**
 * @fileoverview Resilient Chrome Native Messaging transport supporting both
 * Host->Extension browser commands and Extension->Host Antigravity session RPCs.
 * @license Apache-2.0
 */

import { KEEPALIVE_ALARM_NAME, LIMITS, NATIVE_HOST_ID } from "./constants.js";
import { PayloadSanitizer } from "./security-policy.js";

export class NativeMessagingTransport {
  /**
   * @param {(request: { id: string, action: string, params: Record<string, any> }) => Promise<any>} requestHandler
   * @param {{ onDisconnect?: () => void }} [hooks]
   */
  constructor(requestHandler, hooks = {}) {
    this._requestHandler = requestHandler;
    this._onDisconnect = hooks.onDisconnect || null;
    this._onBrokerHello = hooks.onBrokerHello || null;
    /** @type {chrome.runtime.Port | null} */
    this._port = null;
    this._connected = false;
    this._lastError = "";
    this._backoffMs = LIMITS.MIN_RECONNECT_MS;
    this._reconnectTimer = null;
    this._stateListeners = new Set();

    this._hostReqSeq = 0;
    this._inflightActionCount = 0;
    /** @type {Map<string, { resolve: Function, reject: Function, timer: ReturnType<typeof setTimeout> }>} */
    this._pendingHostCalls = new Map();
  }

  get isConnected() {
    return this._connected;
  }

  get lastError() {
    return this._lastError;
  }

  start() {
    chrome.alarms.create(KEEPALIVE_ALARM_NAME, { periodInMinutes: 0.5 });
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === KEEPALIVE_ALARM_NAME && !this._port) {
        this.connect();
      }
    });
    this.connect();
  }

  connect() {
    if (this._port) return;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }

    try {
      const port = chrome.runtime.connectNative(NATIVE_HOST_ID);
      this._port = port;
      this._connected = true;
      this._lastError = "";
      this._backoffMs = LIMITS.MIN_RECONNECT_MS;
      this._syncToolbarIndicator();
      this._emitState();

      port.onMessage.addListener((rawMsg) => {
        this._onMessage(rawMsg);
      });

      port.onDisconnect.addListener(() => {
        const errText = chrome.runtime.lastError?.message || "Local host disconnected";
        if (this._port === port) {
          const hadInflight = this._inflightActionCount > 0;
          this._port = null;
          this._connected = false;
          this._lastError = errText;
          this._rejectPendingHostCalls(new Error(errText));
          if (hadInflight && this._onDisconnect) {
            try {
              this._onDisconnect();
            } catch {}
          }
          this._syncToolbarIndicator();
          this._emitState();
          this._scheduleReconnect();
        }
      });
    } catch (err) {
      this._port = null;
      this._connected = false;
      this._lastError = String(err?.message || err);
      this._rejectPendingHostCalls(err);
      this._syncToolbarIndicator();
      this._emitState();
      this._scheduleReconnect();
    }
  }

  forceReconnect() {
    if (this._port) {
      try {
        this._port.disconnect();
      } catch {}
      this._port = null;
    }
    this._connected = false;
    this._rejectPendingHostCalls(new Error("Reconnecting native host"));
    this._backoffMs = LIMITS.MIN_RECONNECT_MS;
    this.connect();
  }

  /**
   * Invokes an Extension->Host RPC method (`ag_list_sessions`, `ag_get_session`,
   * `ag_send_prompt`, `ag_open_desktop_app`) on native-host.py.
   * @param {string} method
   * @param {Record<string, any>} params
   * @param {number} timeoutMs
   */
  callHost(method, params = {}, timeoutMs = 12_000) {
    if (!this._port) {
      this.connect();
    }
    if (!this._port) {
      return Promise.reject(new Error("Native Messaging host is not connected"));
    }

    const reqId = `h_${++this._hostReqSeq}_${Date.now()}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingHostCalls.delete(reqId);
        reject(new Error(`Host RPC "${method}" timed out`));
      }, timeoutMs);

      this._pendingHostCalls.set(reqId, { resolve, reject, timer });
      const sent = this.send({
        type: "host_req",
        id: reqId,
        method,
        params,
      });
      if (!sent) {
        clearTimeout(timer);
        this._pendingHostCalls.delete(reqId);
        reject(new Error("Failed to write to Native Messaging host"));
      }
    });
  }

  send(payload) {
    if (!this._port) return false;
    try {
      this._port.postMessage(payload);
      return true;
    } catch (err) {
      this._lastError = String(err?.message || err);
      try {
        this._port.disconnect();
      } catch {}
      this._port = null;
      this._connected = false;
      this._rejectPendingHostCalls(err);
      this._syncToolbarIndicator();
      this._emitState();
      this._scheduleReconnect();
      return false;
    }
  }

  onStateChange(fn) {
    this._stateListeners.add(fn);
    return () => this._stateListeners.delete(fn);
  }

  _rejectPendingHostCalls(err) {
    for (const [id, entry] of this._pendingHostCalls.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err instanceof Error ? err : new Error(String(err)));
      this._pendingHostCalls.delete(id);
    }
  }

  _scheduleReconnect() {
    if (this._reconnectTimer) return;
    const jitter = Math.floor(Math.random() * 250);
    const delay = this._backoffMs + jitter;
    this._backoffMs = Math.min(this._backoffMs * 2, LIMITS.MAX_RECONNECT_MS);
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this.connect();
    }, delay);
  }

  async _onMessage(rawMsg) {
    if (!rawMsg || typeof rawMsg !== "object") return;

    if (rawMsg.type === "broker_hello" && typeof rawMsg.version === "string") {
      if (this._onBrokerHello) {
        try {
          this._onBrokerHello(rawMsg.version);
        } catch {}
      }
      return;
    }

    if (rawMsg.type === "ping") {
      this.send({ type: "pong", ts: Date.now() });
      return;
    }

    if (rawMsg.type === "host_res" && typeof rawMsg.id === "string") {
      const waiter = this._pendingHostCalls.get(rawMsg.id);
      if (waiter) {
        clearTimeout(waiter.timer);
        this._pendingHostCalls.delete(rawMsg.id);
        if (rawMsg.ok) waiter.resolve(rawMsg.result);
        else waiter.reject(new Error(rawMsg.error || "Host RPC failed"));
      }
      return;
    }

    const id = typeof rawMsg.id === "string" ? rawMsg.id : null;
    const action = typeof rawMsg.action === "string" ? rawMsg.action : null;
    if (!id || !action) return;

    this._inflightActionCount += 1;
    this._syncToolbarIndicator();
    try {
      const params = PayloadSanitizer.sanitize(rawMsg.params || {});
      const sourceConversationId =
        typeof rawMsg.sourceConversationId === "string" ? rawMsg.sourceConversationId : "";
      const sourceConversationTitle =
        typeof rawMsg.sourceConversationTitle === "string" ? rawMsg.sourceConversationTitle : "";
      const result = await this._requestHandler({
        id,
        action,
        params,
        sourceConversationId,
        sourceConversationTitle,
      });
      this.send({ id, ok: true, result });
    } catch (err) {
      this.send({
        id,
        ok: false,
        error: String(err?.message || err),
        code: err?.code || "ACTION_ERROR",
      });
    } finally {
      this._inflightActionCount = Math.max(0, this._inflightActionCount - 1);
      this._syncToolbarIndicator();
    }
  }

  _syncToolbarIndicator() {
    if (this._connected) {
      if (this._inflightActionCount > 0) {
        chrome.action.setBadgeBackgroundColor({ color: "#1A73E8" }).catch(() => {});
        chrome.action.setBadgeText({ text: "LIVE" }).catch(() => {});
        chrome.action
          .setTitle({ title: "Antigravity - Running in Chrome (⌘E)" })
          .catch(() => {});
      } else {
        chrome.action.setBadgeText({ text: "" }).catch(() => {});
        chrome.action.setTitle({ title: "Antigravity (⌘E)" }).catch(() => {});
      }
    } else {
      chrome.action.setBadgeBackgroundColor({ color: "#D97706" }).catch(() => {});
      chrome.action.setBadgeText({ text: "!" }).catch(() => {});
      chrome.action
        .setTitle({ title: "Antigravity - Reconnecting..." })
        .catch(() => {});
    }
  }

  _emitState() {
    for (const fn of this._stateListeners) {
      try {
        fn();
      } catch {}
    }
  }
}
