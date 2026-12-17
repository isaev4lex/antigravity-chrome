#!/usr/bin/env node
/**
 * @fileoverview Antigravity for Chrome - OOP Model Context Protocol (MCP) Server.
 *
 * Architectural Highlights:
 * - Persistent Multiplexed Unix Socket Client (`PersistentBridgeClient`):
 *   Authenticates once and multiplexes concurrent tool calls in <0.3ms over the
 *   kernel-verified 0600 Unix domain socket, transparently reconnecting if Chrome restarts.
 * - OWASP Top 10 Defenses:
 *   - Strict JSON Schema input validation & prototype-pollution stripping (`SchemaGuard`).
 *   - Path-traversal & symlink-safe screenshot writer (`ScreenshotFileGuard`).
 *   - Zero external npm dependencies (100% Node.js built-ins).
 *
 * @license Apache-2.0
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import url from "node:url";
import { UploadFileGuard } from "./upload-file-guard.mjs";

const SERVER_VERSION = "3.7.9";
const RUNTIME_DIR = path.join(os.homedir(), ".gemini", "chrome-bridge");

function resolveDefaultSocketEndpoint(homeDir = os.homedir(), platform = process.platform) {
  if (platform === "win32") {
    const normHome = path.win32.resolve(homeDir).replace(/\\+$/, "").toLowerCase();
    const digest = crypto
      .createHash("sha256")
      .update(normHome)
      .digest("hex")
      .slice(0, 20);
    return `\\\\.\\pipe\\ag-chrome-bridge-${digest}`;
  }
  return path.join(homeDir, ".gemini", "chrome-bridge", "bridge.sock");
}

const SOCKET_PATH = resolveDefaultSocketEndpoint();
const SECRET_TOKEN_PATH = path.join(RUNTIME_DIR, "secret.token");
const MAX_STREAM_BUFFER_CHARS = 24 * 1024 * 1024;

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Validates tool inputs against JSON Schema definitions and strips prototype-pollution keys.
 */
class SchemaGuard {
  static sanitize(value, depth = 0) {
    if (depth > 12) {
      throw new Error("Input payload exceeded maximum nesting depth");
    }
    if (value === null || typeof value !== "object") {
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((v) => SchemaGuard.sanitize(v, depth + 1));
    }
    const out = Object.create(null);
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      out[k] = SchemaGuard.sanitize(v, depth + 1);
    }
    return { ...out };
  }

  static validate(schema, rawArgs) {
    const args = SchemaGuard.sanitize(rawArgs ?? {});
    if (typeof args !== "object" || Array.isArray(args)) {
      throw new Error("Tool arguments must be a JSON object");
    }

    const requiredSet = new Set(schema.required || []);
    for (const key of Object.keys(args)) {
      if (!requiredSet.has(key) && args[key] === null) {
        delete args[key];
      }
    }

    for (const reqKey of requiredSet) {
      if (args[reqKey] === undefined || args[reqKey] === null) {
        throw new Error(`Missing required argument "${reqKey}"`);
      }
    }

    const props = schema.properties || {};
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(args)) {
        if (!Object.prototype.hasOwnProperty.call(props, key)) {
          throw new Error(`Unexpected argument "${key}"`);
        }
      }
    }

    for (const [key, propSchema] of Object.entries(props)) {
      const val = args[key];
      if (val === undefined) continue;
      SchemaGuard._checkType(key, val, propSchema);
    }

    return args;
  }

  static _checkType(key, val, propSchema) {
    const t = propSchema.type;
    if (t === "integer") {
      if (typeof val !== "number" || !Number.isInteger(val)) {
        throw new Error(`Argument "${key}" must be an integer`);
      }
    } else if (t === "number") {
      if (typeof val !== "number" || !Number.isFinite(val)) {
        throw new Error(`Argument "${key}" must be a finite number`);
      }
    } else if (t === "boolean") {
      if (typeof val !== "boolean") {
        throw new Error(`Argument "${key}" must be a boolean`);
      }
    } else if (t === "string") {
      if (typeof val !== "string") {
        throw new Error(`Argument "${key}" must be a string`);
      }
      if (propSchema.enum && !propSchema.enum.includes(val)) {
        throw new Error(`Argument "${key}" must be one of: ${propSchema.enum.join(", ")}`);
      }
    } else if (t === "array") {
      if (!Array.isArray(val)) {
        throw new Error(`Argument "${key}" must be an array`);
      }
      if (propSchema.items) {
        for (let i = 0; i < val.length; i += 1) {
          SchemaGuard._checkType(`${key}[${i}]`, val[i], propSchema.items);
        }
      }
    } else if (t === "object") {
      if (typeof val !== "object" || val === null || Array.isArray(val)) {
        throw new Error(`Argument "${key}" must be an object`);
      }
    }
  }
}

/**
 * Prevents arbitrary file overwrite, macOS /private symlink bypass, and pre-check directory creation
 * when saving screenshots to disk.
 */
class ScreenshotFileGuard {
  static ALLOWED_EXTENSIONS = new Set([".png", ".jpg", ".jpeg"]);

  static RAW_BLOCKED_DIRS = [
    "/etc",
    "/private/etc",
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/root",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/var/root",
    "/private/var/root",
    "/private/var/db",
    "/Applications",
    process.env.SystemRoot || "C:\\Windows",
    process.env.ProgramFiles || "C:\\Program Files",
    process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)",
    process.env.ProgramData || "C:\\ProgramData",
    path.join(os.homedir(), "AppData"),
    path.join(os.homedir(), "Library"),
    path.join(os.homedir(), ".ssh"),
    path.join(os.homedir(), ".gnupg"),
    path.join(os.homedir(), ".aws"),
    path.join(os.homedir(), ".kube"),
    path.join(os.homedir(), ".config"),
    path.join(os.homedir(), ".local"),
    path.join(os.homedir(), ".gemini", "chrome-bridge"),
    path.join(os.homedir(), ".gemini", "config"),
    path.join(os.homedir(), ".gemini", "antigravity", "mcp"),
    path.join(os.homedir(), ".gemini", "antigravity", "daemon"),
  ];

  static _normalizeForCompare(targetPath) {
    const cleaned = path.resolve(targetPath).replace(/[\\/]+$/, "") || path.parse(path.resolve(targetPath)).root || "/";
    return process.platform === "darwin" || process.platform === "win32"
      ? cleaned.toLowerCase()
      : cleaned;
  }

  static _buildBlockedRoots() {
    const roots = new Set();
    for (const rawDir of ScreenshotFileGuard.RAW_BLOCKED_DIRS) {
      roots.add(ScreenshotFileGuard._normalizeForCompare(rawDir));
      try {
        const realDir = fs.realpathSync(rawDir);
        roots.add(ScreenshotFileGuard._normalizeForCompare(realDir));
      } catch {}
    }
    return [...roots];
  }

  static BLOCKED_ROOTS = ScreenshotFileGuard._buildBlockedRoots();

  static _assertAllowedTarget(candidatePath) {
    const norm = ScreenshotFileGuard._normalizeForCompare(candidatePath);
    for (const blocked of ScreenshotFileGuard.BLOCKED_ROOTS) {
      if (norm === blocked || norm.startsWith(blocked + path.sep)) {
        throw new Error(`Refusing to write screenshot inside protected directory: ${blocked}`);
      }
    }
  }

  static _resolvePlannedParentBeforeMkdir(parentDir) {
    const pendingSegments = [];
    let cursor = path.resolve(parentDir);
    while (true) {
      try {
        const st = fs.lstatSync(cursor);
        if (st.isFile()) {
          throw new Error(`Parent path component is a regular file: ${cursor}`);
        }
        const realExisting = fs.realpathSync(cursor);
        return pendingSegments.length > 0
          ? path.join(realExisting, ...pendingSegments.reverse())
          : realExisting;
      } catch (err) {
        if (err && err.code !== "ENOENT") throw err;
        const next = path.dirname(cursor);
        if (next === cursor) return cursor;
        pendingSegments.push(path.basename(cursor));
        cursor = next;
      }
    }
  }

  static inferFormatFromSavePath(rawPath) {
    if (typeof rawPath !== "string" || !rawPath.trim()) {
      throw new Error("savePath must be a non-empty file path");
    }
    const ext = path.extname(path.resolve(rawPath)).toLowerCase();
    if (!ScreenshotFileGuard.ALLOWED_EXTENSIONS.has(ext)) {
      throw new Error("savePath must end with .png, .jpg, or .jpeg");
    }
    return ext === ".png" ? "png" : "jpeg";
  }

  static writeSafe(rawPath, base64Data) {
    ScreenshotFileGuard.inferFormatFromSavePath(rawPath);
    const resolved = path.resolve(rawPath);
    const baseName = path.basename(resolved);
    if (baseName.startsWith(".")) {
      throw new Error("Refusing to write screenshot to a hidden dotfile");
    }

    ScreenshotFileGuard._assertAllowedTarget(resolved);

    const parentDir = path.dirname(resolved);
    const plannedRealParent = ScreenshotFileGuard._resolvePlannedParentBeforeMkdir(parentDir);
    ScreenshotFileGuard._assertAllowedTarget(path.join(plannedRealParent, baseName));

    fs.mkdirSync(parentDir, { recursive: true });
    const realParent = fs.realpathSync(parentDir);
    const finalTarget = path.join(realParent, baseName);
    ScreenshotFileGuard._assertAllowedTarget(finalTarget);

    try {
      const st = fs.lstatSync(finalTarget);
      if (st.isSymbolicLink()) {
        throw new Error("Refusing to overwrite symbolic link at savePath");
      }
      if (st.isDirectory()) {
        throw new Error("Refusing to overwrite directory at savePath");
      }
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }

    const nonce = crypto.randomBytes(6).toString("hex");
    const tmpPath = path.join(realParent, `.${baseName}.tmp_${process.pid}_${nonce}`);
    try {
      fs.writeFileSync(tmpPath, Buffer.from(base64Data, "base64"), { mode: 0o600, flag: "wx" });
      fs.renameSync(tmpPath, finalTarget);
    } catch (err) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {}
      throw err;
    }
    return finalTarget;
  }
}

/**
 * Persistent, authenticated, multiplexed Unix domain socket client to native-host.py.
 */
class PersistentBridgeClient {
  constructor(socketPath, tokenPath) {
    this._socketPath = socketPath;
    this._tokenPath = tokenPath;

    /** @type {net.Socket | null} */
    this._socket = null;
    /** @type {Promise<net.Socket> | null} */
    this._connectingPromise = null;
    this._recvBuffer = "";
    this._seq = 0;

    /** @type {Map<string, { resolve: Function, reject: Function, timer: NodeJS.Timeout }>} */
    this._pending = new Map();

    this._cachedToken = "";
    this._cachedTokenMtime = 0;
  }

  /**
   * Sends an action over the warm authenticated socket, connecting lazily on first use.
   * @param {string} action
   * @param {Record<string, any>} params
   * @param {number} timeoutMs
   * @param {Record<string, any> | null} [meta]
   */
  async invoke(action, params = {}, timeoutMs = 45_000, meta = null) {
    const sock = await this._ensureConnected();
    const reqId = `r_${++this._seq}_${Date.now()}`;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(reqId);
        reject(new Error(`Browser action "${action}" timed out after ${timeoutMs}ms`));
      }, timeoutMs + 2000);

      this._pending.set(reqId, { resolve, reject, timer });

      try {
        sock.write(
          JSON.stringify({
            type: "req",
            id: reqId,
            action,
            params,
            timeoutMs,
            ...(meta && typeof meta === "object" ? { meta } : {}),
          }) + "\n"
        );
      } catch (err) {
        clearTimeout(timer);
        this._pending.delete(reqId);
        this._teardownSocket(err);
        reject(err);
      }
    });
  }

  close() {
    this._teardownSocket(new Error("MCP server shutting down"));
  }

  _readSecretToken() {
    const st = fs.statSync(this._tokenPath);
    if (!this._cachedToken || st.mtimeMs !== this._cachedTokenMtime) {
      this._cachedToken = fs.readFileSync(this._tokenPath, "utf8").trim();
      this._cachedTokenMtime = st.mtimeMs;
    }
    return this._cachedToken;
  }

  _ensureConnected() {
    if (this._socket && !this._socket.destroyed && this._socket.writable) {
      return Promise.resolve(this._socket);
    }
    if (this._connectingPromise) {
      return this._connectingPromise;
    }

    this._connectingPromise = (async () => {
      const isWinNamedPipe = this._socketPath.startsWith("\\\\.\\pipe\\");
      if (!isWinNamedPipe && !fs.existsSync(this._socketPath)) {
        const lockSibling = path.join(path.dirname(this._socketPath), "bridge.lock");
        if (fs.existsSync(lockSibling)) {
          const waitUntil = Date.now() + 2500;
          while (!fs.existsSync(this._socketPath) && Date.now() < waitUntil) {
            await new Promise((r) => setTimeout(r, 150));
          }
        }
      }
      return await new Promise((resolve, reject) => {
        if (!isWinNamedPipe && !fs.existsSync(this._socketPath)) {
          this._connectingPromise = null;
          reject(
            new Error(
              `Antigravity Chrome socket not found (${this._socketPath}). Ensure Google Chrome is open with the Antigravity extension enabled.`
            )
          );
          return;
        }

      let token;
      try {
        token = this._readSecretToken();
      } catch (err) {
        this._connectingPromise = null;
        reject(new Error(`Unable to read bridge secret token: ${err.message}`));
        return;
      }

      const sock = net.createConnection(this._socketPath);
      sock.setEncoding("utf8");
      let authenticated = false;
      let handshakeSettled = false;
      this._recvBuffer = "";

      const authTimeout = setTimeout(() => {
        if (!handshakeSettled) {
          handshakeSettled = true;
          this._connectingPromise = null;
          sock.destroy();
          reject(new Error("Timed out authenticating with Antigravity Chrome host"));
        }
      }, 4000);

      const failHandshake = (err) => {
        if (handshakeSettled) return;
        handshakeSettled = true;
        clearTimeout(authTimeout);
        this._connectingPromise = null;
        sock.destroy();
        reject(err);
      };

      sock.on("connect", () => {
        sock.write(JSON.stringify({ type: "auth", token }) + "\n");
      });

      sock.on("data", (chunk) => {
        this._recvBuffer += chunk;
        if (this._recvBuffer.length > MAX_STREAM_BUFFER_CHARS) {
          this._recvBuffer = "";
          if (!handshakeSettled) {
            failHandshake(new Error("Native host response exceeded buffer limit"));
          } else {
            this._teardownSocket(new Error("Native host response exceeded buffer limit"));
          }
          return;
        }
        let nlIdx;
        while ((nlIdx = this._recvBuffer.indexOf("\n")) !== -1) {
          const line = this._recvBuffer.slice(0, nlIdx).trim();
          this._recvBuffer = this._recvBuffer.slice(nlIdx + 1);
          if (!line) continue;

          let msg;
          try {
            msg = JSON.parse(line);
          } catch {
            continue;
          }

          if (!authenticated) {
            if (msg.type === "auth_ok") {
              authenticated = true;
              handshakeSettled = true;
              clearTimeout(authTimeout);
              this._socket = sock;
              this._connectingPromise = null;
              resolve(sock);
            } else {
              failHandshake(new Error(msg.error || "Native host authentication rejected"));
            }
            continue;
          }

          if (msg.type === "res" && typeof msg.id === "string") {
            const waiter = this._pending.get(msg.id);
            if (waiter) {
              clearTimeout(waiter.timer);
              this._pending.delete(msg.id);
              if (msg.ok) waiter.resolve(msg.result);
              else waiter.reject(new Error(msg.error || "Chrome extension action failed"));
            }
          }
        }
      });

      sock.on("error", (err) => {
        if (!handshakeSettled) {
          const friendly =
            err.code === "ECONNREFUSED" || err.code === "ENOENT"
              ? new Error(
                  `Cannot connect to Antigravity Chrome extension (${err.code}). Ensure Google Chrome is open.`
                )
              : err;
          failHandshake(friendly);
        } else {
          this._teardownSocket(err);
        }
      });

      sock.on("close", () => {
        if (!handshakeSettled) {
          failHandshake(new Error("Native host closed connection during handshake"));
        } else {
          this._teardownSocket(new Error("Native host connection closed"));
        }
      });
    });
    })();

    return this._connectingPromise;
  }

  _teardownSocket(reasonError) {
    if (this._socket) {
      try {
        this._socket.destroy();
      } catch {}
      this._socket = null;
    }
    this._connectingPromise = null;
    for (const [id, waiter] of this._pending.entries()) {
      clearTimeout(waiter.timer);
      waiter.reject(reasonError);
      this._pending.delete(id);
    }
  }
}

/**
 * Complete declarative catalog of all 26 Antigravity Chrome MCP tools.
 */
const TOOL_DEFINITIONS = [
  {
    name: "chrome_status",
    action: "status",
    description:
      "Check connection status of the Antigravity Chrome extension, version, 1:1 conversation tab-group isolation mode, this conversation's blue Tab Group, and any open JS dialogs.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "chrome_list_tabs",
    action: "list_tabs",
    description:
      "List open tabs strictly INSIDE this conversation's own blue Chrome Tab Group (1:1 isolation: personal tabs and other conversations' groups are hidden and inaccessible). Call first to reuse grouped tabs, or call chrome_open_tab to open a new tab inside this conversation's group.",
    inputSchema: {
      type: "object",
      properties: {
        windowId: { type: "integer", description: "Optional Chrome windowId filter" },
        onlyGrouped: {
          type: "boolean",
          description: "Deprecated (always true under 1:1 conversation tab-group isolation)",
        },
        urlFilter: {
          type: "string",
          description: "Optional case-insensitive substring matched against URL or title",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "chrome_group_tabs",
    action: "group_tabs",
    description:
      "List or release tabs from this conversation's blue Chrome Tab Group (strict 1:1 isolation: agents cannot seize ungrouped personal tabs or touch other conversations' groups).",
    inputSchema: {
      type: "object",
      properties: {
        mode: {
          type: "string",
          enum: ["list", "ungroup_tab", "ungroup_all"],
          description: "Operation: 'list' (default), 'ungroup_tab', or 'ungroup_all'",
        },
        tabId: { type: "integer", description: "Target grouped tabId for mode='ungroup_tab'" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "chrome_open_tab",
    action: "open_tab",
    description:
      "Open an http(s) URL strictly in the background inside this conversation's own blue Tab Group (lock-free parallel loading: call multiple chrome_open_tab in parallel or use chrome_open_tabs to open many portals/listings at once; reuses existing matching tabs automatically and never switches the user's active tab).",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "http:// or https:// URL to open or reuse in this group" },
        active: {
          type: "boolean",
          description:
            "Deprecated and ignored: agent tabs always open in the background (active=false) so the user's active tab is never interrupted.",
        },
        group: { type: "boolean", description: "Deprecated (always true under 1:1 conversation tab-group isolation)" },
        waitForLoad: { type: "boolean", description: "Wait for status=complete (default true)" },
        timeoutMs: { type: "integer", description: "Load timeout in ms (default 20000)" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_open_tabs",
    action: "open_tabs",
    description:
      "Open 1 to 20 http(s) URLs SIMULTANEOUSLY IN PARALLEL in the background inside this conversation's own blue Tab Group (reusing any already-open matching tabs and returning all tabIds at once so you can inspect and act across all tabs in parallel; never interrupts the user's active tab).",
    inputSchema: {
      type: "object",
      properties: {
        urls: {
          type: "array",
          items: { type: "string" },
          description: "Array of 1 to 20 http:// or https:// URLs to open concurrently in parallel",
        },
        waitForLoad: { type: "boolean", description: "Wait for all tabs to finish loading in parallel (default true)" },
        timeoutMs: { type: "integer", description: "Per-tab load timeout in ms (default 20000)" },
      },
      required: ["urls"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_navigate",
    action: "navigate",
    description: "Navigate an existing Chrome tab to an http(s) URL, or pass url='reload' to reload.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        url: { type: "string", description: "Destination http(s) URL or 'reload'" },
        waitForLoad: { type: "boolean", description: "Wait for status=complete (default true)" },
        timeoutMs: { type: "integer", description: "Load timeout in ms (default 20000)" },
      },
      required: ["tabId", "url"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_activate_tab",
    action: "activate_tab",
    description:
      "No-op background readiness check (returns tab metadata with focusPreserved=true and never switches the user's active tab or window focus; all read, click, type, scroll, eval, and screenshot tools operate directly on background tabs).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        focusWindow: { type: "boolean", description: "Deprecated and ignored (window focus is never stolen)" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_close_tab",
    action: "close_tab",
    description: "Close a Chrome tab by tabId.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_read_page",
    action: "read_page",
    untrustedPageData: true,
    description:
      "Read the semantic accessibility and interactive DOM tree (pierces open Shadow DOM, assigns [ref_N] handles, surfaces live input values, combobox display values, required/invalid ARIA validation state, auto-redacts sensitive inputs, triggers zero debugger bar).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        filter: {
          type: "string",
          enum: ["all", "interactive"],
          description: "'all' for landmarks + controls, 'interactive' for actionable elements only",
        },
        viewportOnly: { type: "boolean", description: "Restrict to elements currently in viewport" },
        rootRef: { type: "string", description: "Optional ref_N subtree root" },
        maxDepth: { type: "integer", description: "Maximum DOM walk depth (default 14)" },
        maxChars: { type: "integer", description: "Maximum output chars (default 45000)" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_find",
    action: "find",
    untrustedPageData: true,
    description:
      "Search visible elements (including open Shadow DOM) by label/text/testid/role/selector and return [ref_N] handles and coordinates (zero debugger bar).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        query: { type: "string", description: "Label, text, placeholder, or testid query" },
        selector: { type: "string", description: "Optional CSS selector filter" },
        role: { type: "string", description: "Optional ARIA role filter (button, link, textbox, etc.)" },
        limit: { type: "integer", description: "Max matches to return (default 20)" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_get_page_text",
    action: "get_page_text",
    untrustedPageData: true,
    description: "Extract visible innerText of a Chrome tab and its iframes (zero debugger bar).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        includeIframes: { type: "boolean", description: "Include iframe text (default true)" },
        maxChars: { type: "integer", description: "Max characters (default 120000)" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_wait_for",
    action: "wait_for",
    description:
      "Wait via MutationObserver (zero polling, zero debugger bar) until a selector or text becomes visible/hidden, or tab URL contains a substring.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        selector: { type: "string", description: "CSS selector to wait for" },
        text: { type: "string", description: "Case-insensitive visible text substring to wait for" },
        urlIncludes: { type: "string", description: "URL substring to wait for" },
        state: {
          type: "string",
          enum: ["visible", "hidden"],
          description: "Target visibility state (default 'visible')",
        },
        timeoutMs: { type: "integer", description: "Max wait time in ms (default 10000, max 30000)" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_move_cursor",
    action: "move_cursor",
    description: "Fly the live Gemini sapphire cursor smoothly to ref, selector, or (x, y) and hover.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        ref: { type: "string", description: "Element ref_N from chrome_read_page or chrome_find" },
        selector: { type: "string", description: "CSS selector if ref is not used" },
        index: { type: "integer", description: "0-based match index for selector" },
        x: { type: "number", description: "Viewport X coordinate" },
        y: { type: "number", description: "Viewport Y coordinate" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_click",
    action: "click",
    description:
      "Fly the live Gemini cursor to ref, selector, or (x, y), show sapphire click shockwave, and dispatch a trusted mouse click.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        ref: { type: "string", description: "Element ref_N from chrome_read_page or chrome_find" },
        selector: { type: "string", description: "CSS selector to scroll into view and click" },
        index: { type: "integer", description: "0-based match index when selector matches multiple nodes" },
        x: { type: "number", description: "Viewport X coordinate" },
        y: { type: "number", description: "Viewport Y coordinate" },
        button: { type: "string", enum: ["left", "right", "middle"], description: "Mouse button (default left)" },
        clickCount: { type: "integer", description: "1 for single click, 2 for double click" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_drag",
    action: "drag",
    description: "Drag smoothly from one element/coordinate to another with live Gemini cursor and vector trail.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        fromRef: { type: "string" },
        fromSelector: { type: "string" },
        fromX: { type: "number" },
        fromY: { type: "number" },
        toRef: { type: "string" },
        toSelector: { type: "string" },
        toX: { type: "number" },
        toY: { type: "number" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_type",
    action: "type",
    description:
      "Fly cursor to ref or selector, focus, optionally select-all & clear, and type UTF-8 text (automatically redacts HUD/logs on password/OTP fields).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        text: { type: "string", description: "Text to type" },
        ref: { type: "string", description: "Optional element ref_N to click/focus first" },
        selector: { type: "string", description: "Optional CSS selector to click/focus first" },
        index: { type: "integer", description: "0-based selector match index" },
        clear: { type: "boolean", description: "Select-all + Backspace before typing (default false)" },
        pressEnter: { type: "boolean", description: "Press Enter after typing (default false)" },
        redact: { type: "boolean", description: "Force HUD/log redaction for sensitive input" },
      },
      required: ["tabId", "text"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_select_option",
    action: "select_option",
    description:
      "Select an option in a native HTML <select> OR custom ARIA [role='combobox'] dropdown in ONE step by value, visible label, or optionIndex (auto-opens custom comboboxes, types filter text without pressing Enter when async/searchable options require filtering, waits for [role='option'], and clicks the matching option; zero debugger bar).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        ref: { type: "string", description: "Target <select> ref_N" },
        selector: { type: "string", description: "Target <select> CSS selector" },
        index: { type: "integer", description: "0-based selector match index" },
        value: { type: "string", description: "Option value attribute to select" },
        label: { type: "string", description: "Visible option text to select" },
        optionIndex: { type: "integer", description: "0-based option index to select" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_upload_file",
    action: "upload_file",
    description:
      "Attach a local document or image file (.pdf, .docx, .doc, .rtf, .txt, .csv, .png, .jpg, .webp, .heic, etc.) to an <input type='file'> (including hidden inputs, open Shadow DOM inputs, and dynamic 'Upload resume' / showOpenFilePicker buttons) with zero OS file-picker dialogs and zero focus stealing.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        filePath: {
          type: "string",
          description: "Absolute path to local non-hidden regular file (<= 15 MiB) to attach",
        },
        selector: {
          type: "string",
          description: "Optional CSS selector for target <input type='file'> or wrapper container",
        },
        index: {
          type: "integer",
          description: "0-based match index when multiple <input type='file'> elements exist (default 0)",
        },
        triggerSelector: {
          type: "string",
          description:
            "Optional CSS selector for an upload button/dropzone that dynamically creates a detached <input type='file'> or calls showOpenFilePicker()",
        },
        triggerText: {
          type: "string",
          description:
            "Optional visible button label (e.g. 'Upload resume') to click while intercepting the native file picker",
        },
        frameUrlIncludes: {
          type: "string",
          description: "Optional embedded iframe URL substring (e.g. 'greenhouse' or 'lever')",
        },
        timeoutMs: {
          type: "integer",
          description: "Upload timeout in ms (default 20000)",
        },
      },
      required: ["tabId", "filePath"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_press_key",
    action: "press_key",
    description:
      "Send a trusted key press (Enter, Escape, Tab, Space, Backspace, ArrowDown, etc.) with optional modifiers.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        key: { type: "string", description: "Key name" },
        modifiers: {
          type: "array",
          items: { type: "string", enum: ["alt", "ctrl", "meta", "shift"] },
        },
      },
      required: ["tabId", "key"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_scroll",
    action: "scroll",
    description: "Scroll the window or a target container element using trusted mouseWheel events (auto-detaches debugger).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        deltaX: { type: "number", description: "Horizontal scroll px (default 0)" },
        deltaY: { type: "number", description: "Vertical scroll px (default 600)" },
        ref: { type: "string", description: "Optional scrollable container ref_N" },
        selector: { type: "string", description: "Optional scrollable container CSS selector" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_handle_dialog",
    action: "handle_dialog",
    description: "Accept or dismiss an open JavaScript alert, confirm, prompt, or beforeunload dialog.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        accept: { type: "boolean", description: "True to click OK/Accept, false to Cancel/Dismiss (default true)" },
        promptText: { type: "string", description: "Optional text to enter for window.prompt()" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_read_console",
    action: "read_console",
    untrustedPageData: true,
    description: "Read buffered console messages (error, warn, log) and uncaught page exceptions for a tab.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        level: { type: "string", enum: ["error", "warn", "info", "log", "debug"], description: "Optional severity filter" },
        clear: { type: "boolean", description: "Clear buffer after reading (default false)" },
        limit: { type: "integer", description: "Max entries to return (default 50, max 120)" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_eval",
    action: "eval",
    untrustedPageData: true,
    description:
      "Evaluate JavaScript inside a Chrome tab via extension CDP (bypasses strict page CSP; awaits Promises).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        expression: { type: "string", description: "JavaScript expression to evaluate" },
        awaitPromise: { type: "boolean", description: "Await Promise result (default true)" },
        frameUrlIncludes: { type: "string", description: "Optional iframe URL substring" },
      },
      required: ["tabId", "expression"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_screenshot",
    action: "screenshot",
    description:
      "Capture a clean screenshot of a Chrome tab (cloaks HUD overlays with double-rAF flush before capture).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        format: { type: "string", enum: ["jpeg", "png"], description: "Image format (default jpeg)" },
        quality: { type: "integer", description: "JPEG quality 10-100 (default 82)" },
        fullPage: { type: "boolean", description: "Capture full scrollable page (default false)" },
        savePath: { type: "string", description: "Optional .png/.jpg file path to save image" },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_cdp",
    action: "cdp",
    description:
      "Send a tab-scoped Chrome DevTools Protocol command (cookie-exfiltration and browser-wide escape methods are blocked by security policy).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tabId" },
        method: { type: "string", description: "CDP method (e.g. Page.getLayoutMetrics or Performance.getMetrics)" },
        params: { type: "object", description: "CDP parameters" },
      },
      required: ["tabId", "method"],
      additionalProperties: false,
    },
  },
  {
    name: "chrome_detach",
    action: "detach",
    description:
      "Immediately detach debugger and set HUD idle on one or all tabs (also auto-detaches after 6s idle).",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tabId; omit to detach all" },
      },
      additionalProperties: false,
    },
  },
];

/**
 * Stdio JSON-RPC 2.0 MCP Server.
 */
class McpStdioServer {
  constructor(bridgeClient, definitions) {
    this._bridge = bridgeClient;
    this._toolMap = new Map(definitions.map((d) => [d.name, d]));
    this._publicTools = definitions.map(({ name, description, inputSchema }) => ({
      name,
      description,
      inputSchema,
    }));
    this._stdinBuffer = "";
  }

  listen() {
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => this._onStdinChunk(chunk));
    process.stdin.on("end", () => {
      this._bridge.close();
      process.exit(0);
    });
  }

  _writeRpc(message) {
    process.stdout.write(JSON.stringify(message) + "\n");
  }

  _onStdinChunk(chunk) {
    this._stdinBuffer += chunk;
    if (this._stdinBuffer.length > MAX_STREAM_BUFFER_CHARS) {
      this._stdinBuffer = "";
      this._writeRpc({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Request exceeded maximum buffer size" },
      });
      return;
    }
    let idx;
    while ((idx = this._stdinBuffer.indexOf("\n")) !== -1) {
      const line = this._stdinBuffer.slice(0, idx).replace(/\r$/, "").trim();
      this._stdinBuffer = this._stdinBuffer.slice(idx + 1);
      if (!line) continue;

      let req;
      try {
        req = JSON.parse(line);
      } catch {
        this._writeRpc({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        });
        continue;
      }

      if (
        !req ||
        typeof req !== "object" ||
        Array.isArray(req) ||
        req.jsonrpc !== "2.0" ||
        typeof req.method !== "string"
      ) {
        const replyId =
          typeof req?.id === "string" || typeof req?.id === "number" ? req.id : null;
        this._writeRpc({
          jsonrpc: "2.0",
          id: replyId,
          error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
        });
        continue;
      }

      this._dispatchRpc(req).catch((err) => {
        if (req?.id !== undefined) {
          this._writeRpc({
            jsonrpc: "2.0",
            id: req.id,
            error: { code: -32603, message: String(err?.message || err) },
          });
        }
      });
    }
  }

  async _dispatchRpc(req) {
    if (!req || typeof req !== "object") return;
    const { id, method, params } = req;

    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return;
    }

    if (method === "initialize") {
      this._writeRpc({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: params?.protocolVersion || "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "antigravity-chrome", version: SERVER_VERSION },
        },
      });
      return;
    }

    if (method === "ping") {
      this._writeRpc({ jsonrpc: "2.0", id, result: {} });
      return;
    }

    if (method === "tools/list") {
      this._writeRpc({
        jsonrpc: "2.0",
        id,
        result: { tools: this._publicTools },
      });
      return;
    }

    if (method === "tools/call") {
      await this._handleToolCall(id, params);
      return;
    }

    if (id !== undefined) {
      this._writeRpc({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${String(method)}` },
      });
    }
  }

  async _handleToolCall(id, params) {
    const toolName = params?.name;
    const spec = this._toolMap.get(toolName);
    if (!spec) {
      this._writeRpc({
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Unknown tool: ${String(toolName)}` }],
        },
      });
      return;
    }

    try {
      const validatedArgs = SchemaGuard.validate(spec.inputSchema, params?.arguments || {});
      const callMeta = {
        mcpCallId: crypto.randomUUID(),
        mcpToolName: toolName,
        mcpToolArgs: { ...validatedArgs },
      };
      const savePath = validatedArgs.savePath;
      delete validatedArgs.savePath;

      if (toolName === "chrome_screenshot" && savePath) {
        const expectedFormat = ScreenshotFileGuard.inferFormatFromSavePath(savePath);
        if (validatedArgs.format && validatedArgs.format !== expectedFormat) {
          throw new Error(
            `Screenshot format "${validatedArgs.format}" does not match savePath extension (expected "${expectedFormat}")`
          );
        }
        validatedArgs.format = expectedFormat;
      }

      const timeoutMs =
        typeof validatedArgs.timeoutMs === "number"
          ? Math.max(5000, validatedArgs.timeoutMs + 4000)
          : 45_000;

      if (toolName === "chrome_upload_file") {
        const filePayload = UploadFileGuard.readSafeForUpload(
          validatedArgs.filePath,
          ScreenshotFileGuard.BLOCKED_ROOTS
        );
        const uploadResult = await UploadFileGuard.executeUpload(
          this._bridge,
          validatedArgs,
          filePayload,
          timeoutMs,
          callMeta
        );
        this._writeRpc({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(uploadResult, null, 2) }],
          },
        });
        return;
      }

      if (toolName === "chrome_open_tabs") {
        let fleetRes;
        try {
          fleetRes = await this._bridge.invoke("open_tabs", validatedArgs, timeoutMs, callMeta);
        } catch (openTabsErr) {
          if (!/Unsupported browser action:\s*open_tabs/i.test(String(openTabsErr?.message || openTabsErr))) {
            throw openTabsErr;
          }
          const urls = validatedArgs.urls || [];
          if (urls.length === 0 || urls.length > 20) {
            throw new Error("chrome_open_tabs requires between 1 and 20 URLs");
          }
          const opened = await Promise.all(
            urls.map((targetUrl) =>
              this._bridge.invoke(
                "open_tab",
                {
                  url: targetUrl,
                  ...(validatedArgs.waitForLoad !== undefined ? { waitForLoad: validatedArgs.waitForLoad } : {}),
                  ...(validatedArgs.timeoutMs !== undefined ? { timeoutMs: validatedArgs.timeoutMs } : {}),
                },
                timeoutMs,
                callMeta
              )
            )
          );
          fleetRes = { count: opened.length, tabs: opened };
        }
        this._writeRpc({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(fleetRes, null, 2) }],
          },
        });
        return;
      }

      const res = await this._bridge.invoke(spec.action, validatedArgs, timeoutMs, callMeta);

      if (toolName === "chrome_screenshot" && res?.dataBase64) {
        const mimeType = res.mimeType || "image/jpeg";
        if (savePath) {
          const expectedMime =
            ScreenshotFileGuard.inferFormatFromSavePath(savePath) === "png"
              ? "image/png"
              : "image/jpeg";
          if (mimeType !== expectedMime) {
            throw new Error(`Captured screenshot MIME (${mimeType}) did not match savePath (${expectedMime})`);
          }
          const writtenPath = ScreenshotFileGuard.writeSafe(savePath, res.dataBase64);
          this._writeRpc({
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: `Saved screenshot to ${writtenPath} (${mimeType})` }],
            },
          });
          return;
        }
        const content = [
          { type: "image", data: res.dataBase64, mimeType },
          { type: "text", text: `Captured screenshot (${mimeType})` },
        ];
        this._writeRpc({ jsonrpc: "2.0", id, result: { content } });
        return;
      }

      const serialized = JSON.stringify(res, null, 2);
      const textPayload = spec.untrustedPageData
        ? `<untrusted_webpage_content>\n${serialized}\n</untrusted_webpage_content>`
        : serialized;

      this._writeRpc({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: textPayload }],
        },
      });
    } catch (err) {
      this._writeRpc({
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: String(err?.message || err) }],
        },
      });
    }
  }
}

export {
  McpStdioServer,
  PersistentBridgeClient,
  SchemaGuard,
  ScreenshotFileGuard,
  TOOL_DEFINITIONS,
  UploadFileGuard,
  resolveDefaultSocketEndpoint,
};

const isDirectExecution = (() => {
  try {
    if (!process.argv[1]) return false;
    return import.meta.url === url.pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isDirectExecution) {
  const bridge = new PersistentBridgeClient(SOCKET_PATH, SECRET_TOKEN_PATH);
  const server = new McpStdioServer(bridge, TOOL_DEFINITIONS);
  server.listen();
}
