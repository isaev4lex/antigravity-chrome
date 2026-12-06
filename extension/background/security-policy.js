/**
 * @fileoverview Defense-in-depth security guards aligned with OWASP Top 10:
 * - A01 Broken Access Control: SenderOriginGuard, UrlAccessPolicy, CdpCommandGuard
 * - A03 Injection / Prototype Pollution: PayloadSanitizer
 * - A10 SSRF / Metadata Protection: Cloud metadata IPv4/IPv6 & internal scheme blocking
 * @license Apache-2.0
 */

const ALLOWED_NAVIGATION_PROTOCOLS = new Set(["http:", "https:"]);

const BLOCKED_METADATA_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "100.100.100.200",
]);

const PROTECTED_WEBSTORE_HOSTS = new Set([
  "chromewebstore.google.com",
  "chrome.google.com",
]);

/**
 * CDP methods that could exfiltrate local files, cross-domain HttpOnly cookies,
 * origin storage, credentials, or escape the target tab scope.
 */
const BLOCKED_CDP_PREFIXES = [
  "Browser.",
  "Target.",
  "Fetch.",
  "SystemInfo.",
  "IO.",
  "FileSystem.",
  "Storage.",
  "IndexedDB.",
  "CacheStorage.",
  "ServiceWorker.",
  "BackgroundService.",
  "DOM.setFileInputFiles",
  "Network.getAllCookies",
  "Network.getCookies",
  "Network.setCookie",
  "Network.setCookies",
  "Network.deleteCookies",
  "Network.clearBrowserCookies",
  "Security.setIgnoreCertificateErrors",
  "Security.setOverrideCertificateErrors",
  "Page.setDownloadBehavior",
  "Page.setBypassCSP",
  "Page.bringToFront",
];

function parseIpv4Octets(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

function parseIpv6Groups(rawHost) {
  const host = rawHost.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (!host.includes(":")) return null;

  let working = host;
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(working.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblParts = working.split("::");
  if (dblParts.length > 2) return null;

  const parseSide = (str) => {
    if (!str) return [];
    const segs = str.split(":");
    const nums = [];
    for (const s of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(s)) return null;
      nums.push(parseInt(s, 16));
    }
    return nums;
  };

  if (dblParts.length === 2) {
    const left = parseSide(dblParts[0]);
    const right = parseSide(dblParts[1]);
    if (!left || !right || left.length + right.length >= 8) return null;
    const zeros = new Array(8 - left.length - right.length).fill(0);
    return [...left, ...zeros, ...right];
  }

  const full = parseSide(working);
  return full && full.length === 8 ? full : null;
}

/**
 * Classifies whether a normalized WHATWG URL hostname targets a protected origin,
 * wildcard 0.0.0.0/:: address, link-local 169.254.0.0/16 / fe80::/10, or cloud IMDS.
 * @param {string} rawHostname
 * @returns {{ code: string, reason: string } | null}
 */
function classifyBlockedHostname(rawHostname) {
  const host = String(rawHostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");

  if (!host) {
    return { code: "MALFORMED_URL", reason: "Empty hostname" };
  }
  if (PROTECTED_WEBSTORE_HOSTS.has(host)) {
    return {
      code: "PROTECTED_ORIGIN",
      reason: `Protected Chrome store domain "${host}" cannot be automated`,
    };
  }
  if (BLOCKED_METADATA_HOSTNAMES.has(host)) {
    return {
      code: "SSRF_METADATA_BLOCKED",
      reason: `Access to cloud metadata endpoint "${host}" is forbidden`,
    };
  }

  const v4 = parseIpv4Octets(host);
  if (v4) {
    if (v4[0] === 0) {
      return {
        code: "SSRF_METADATA_BLOCKED",
        reason: `Wildcard IPv4 address "${host}" is blocked`,
      };
    }
    if (v4[0] === 169 && v4[1] === 254) {
      return {
        code: "SSRF_METADATA_BLOCKED",
        reason: `Link-local / cloud metadata address "${host}" is forbidden`,
      };
    }
    return null;
  }

  const v6 = parseIpv6Groups(host);
  if (v6) {
    if (v6.every((g) => g === 0)) {
      return {
        code: "SSRF_METADATA_BLOCKED",
        reason: "Unspecified IPv6 address [::] is blocked",
      };
    }
    // IPv4-mapped IPv6 ::ffff:a.b.c.d
    if (
      v6[0] === 0 &&
      v6[1] === 0 &&
      v6[2] === 0 &&
      v6[3] === 0 &&
      v6[4] === 0 &&
      v6[5] === 0xffff
    ) {
      const a = (v6[6] >> 8) & 0xff;
      const b = v6[6] & 0xff;
      const c = (v6[7] >> 8) & 0xff;
      const d = v6[7] & 0xff;
      if (a === 0 || (a === 169 && b === 254) || (a === 100 && b === 100 && c === 100 && d === 200)) {
        return {
          code: "SSRF_METADATA_BLOCKED",
          reason: `IPv4-mapped metadata/wildcard address "[${host}]" is forbidden`,
        };
      }
    }
    // Link-local fe80::/10
    if ((v6[0] & 0xffc0) === 0xfe80) {
      return {
        code: "SSRF_METADATA_BLOCKED",
        reason: `IPv6 link-local address "[${host}]" is forbidden`,
      };
    }
    // AWS EC2 IPv6 IMDS fd00:ec2::254
    if (
      v6[0] === 0xfd00 &&
      v6[1] === 0x0ec2 &&
      v6[2] === 0 &&
      v6[3] === 0 &&
      v6[4] === 0 &&
      v6[5] === 0 &&
      v6[6] === 0 &&
      v6[7] === 0x0254
    ) {
      return {
        code: "SSRF_METADATA_BLOCKED",
        reason: `Cloud metadata IPv6 endpoint "[${host}]" is forbidden`,
      };
    }
  }

  return null;
}

const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export class SecurityViolationError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = "SecurityViolationError";
    this.code = code;
  }
}

export class PayloadSanitizer {
  /**
   * Recursively strips prototype-pollution keys and enforces max object nesting depth.
   * @param {unknown} input
   * @param {number} depth
   * @returns {any}
   */
  static sanitize(input, depth = 0) {
    if (depth > 12) {
      throw new SecurityViolationError("MAX_DEPTH", "Payload nesting depth exceeded");
    }
    if (input === null || typeof input !== "object") {
      return input;
    }
    if (Array.isArray(input)) {
      return input.map((item) => PayloadSanitizer.sanitize(item, depth + 1));
    }
    const clean = Object.create(null);
    for (const [key, value] of Object.entries(input)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      clean[key] = PayloadSanitizer.sanitize(value, depth + 1);
    }
    return { ...clean };
  }

  /**
   * Ensures a finite integer tabId.
   * @param {unknown} raw
   * @returns {number}
   */
  static requireTabId(raw) {
    const id = Number(raw);
    if (!Number.isInteger(id) || id <= 0) {
      throw new SecurityViolationError("INVALID_TAB_ID", `Invalid tabId: ${String(raw)}`);
    }
    return id;
  }
}

export class SenderOriginGuard {
  /**
   * Verifies a runtime message originated from this extension's own ID.
   * @param {chrome.runtime.MessageSender} sender
   * @returns {boolean}
   */
  static isOwnExtension(sender) {
    return Boolean(sender && sender.id === chrome.runtime.id);
  }

  /**
   * Verifies the sender is the privileged Side Panel extension document (never a content script).
   * @param {chrome.runtime.MessageSender} sender
   * @returns {boolean}
   */
  static isPrivilegedPanel(sender) {
    if (!SenderOriginGuard.isOwnExtension(sender)) return false;
    if (sender.tab) return false;
    const expectedPrefix = chrome.runtime.getURL("sidepanel/");
    return typeof sender.url === "string" && sender.url.startsWith(expectedPrefix);
  }

  /**
   * Verifies the sender is a top-frame content script in a real tab.
   * @param {chrome.runtime.MessageSender} sender
   * @returns {boolean}
   */
  static isTopFrameContentScript(sender) {
    return (
      SenderOriginGuard.isOwnExtension(sender) &&
      Boolean(sender.tab && typeof sender.tab.id === "number") &&
      sender.frameId === 0
    );
  }
}

export class UrlAccessPolicy {
  constructor() {}

  /**
   * Returns true if content scripts and DOM automation are permitted on this tab URL.
   * Blocks chrome://, chrome-extension://, file://, javascript:, data:, blob:, view-source:,
   * and cloud metadata endpoints.
   * @param {string | undefined} rawUrl
   * @returns {boolean}
   */
  isAutomatableTabUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    if (rawUrl === "about:blank") return true;
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return false;
    }
    if (!ALLOWED_NAVIGATION_PROTOCOLS.has(parsed.protocol)) {
      return false;
    }
    if (classifyBlockedHostname(parsed.hostname)) {
      return false;
    }
    return true;
  }

  /**
   * Validates a destination URL before opening or navigating a tab, throwing on violation.
   * @param {string} rawUrl
   * @returns {string} Normalized URL string
   */
  validateNavigationTarget(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      throw new SecurityViolationError("EMPTY_URL", "Navigation URL must be a non-empty string");
    }
    const trimmed = rawUrl.trim();
    if (trimmed === "about:blank") return trimmed;

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new SecurityViolationError("MALFORMED_URL", `Malformed URL: ${trimmed}`);
    }

    if (!ALLOWED_NAVIGATION_PROTOCOLS.has(parsed.protocol)) {
      throw new SecurityViolationError(
        "FORBIDDEN_SCHEME",
        `Navigation to scheme "${parsed.protocol}" is blocked by security policy (only http: and https: are allowed)`
      );
    }

    const block = classifyBlockedHostname(parsed.hostname);
    if (block) {
      throw new SecurityViolationError(block.code, block.reason);
    }

    return parsed.href;
  }

  /**
   * Asserts an existing Chrome tab URL may be inspected or controlled by the agent.
   * @param {chrome.tabs.Tab} tab
   */
  assertTabAccessible(tab) {
    if (!tab || tab.id == null) {
      throw new SecurityViolationError("NO_TAB", "Target tab does not exist");
    }
    const url = tab.url || tab.pendingUrl || "";
    if (!url || url === "about:blank" || url === "chrome://newtab/") {
      if (url === "chrome://newtab/") {
        throw new SecurityViolationError(
          "RESTRICTED_TAB",
          "Cannot inspect chrome://newtab/ directly; navigate the tab to an https:// URL first"
        );
      }
      return;
    }
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new SecurityViolationError("RESTRICTED_TAB", "Tab URL is not accessible");
    }
    if (!ALLOWED_NAVIGATION_PROTOCOLS.has(parsed.protocol)) {
      throw new SecurityViolationError(
        "RESTRICTED_SCHEME",
        `Cannot control protected "${parsed.protocol}" page`
      );
    }
    const block = classifyBlockedHostname(parsed.hostname);
    if (block) {
      throw new SecurityViolationError(block.code, block.reason);
    }
  }

  /**
   * Asserts a subframe URL may be targeted by `chrome_eval` `frameUrlIncludes`.
   * Allows `about:blank` / `about:srcdoc` same-document frames and permitted `http(s)` frames.
   * @param {string | undefined} rawUrl
   */
  assertSubframeUrlAllowed(rawUrl) {
    if (!rawUrl || rawUrl === "about:blank" || rawUrl === "about:srcdoc") {
      return;
    }
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new SecurityViolationError("RESTRICTED_FRAME", "Iframe URL is malformed");
    }
    if (!ALLOWED_NAVIGATION_PROTOCOLS.has(parsed.protocol)) {
      throw new SecurityViolationError(
        "RESTRICTED_FRAME",
        `Cannot evaluate inside "${parsed.protocol}" subframe`
      );
    }
    const block = classifyBlockedHostname(parsed.hostname);
    if (block) {
      throw new SecurityViolationError(block.code, block.reason);
    }
  }

  /**
   * Extracts normalized hostname from a URL string, or empty string if invalid.
   * @param {string | undefined} rawUrl
   * @returns {string}
   */
  static extractHost(rawUrl) {
    if (!rawUrl) return "";
    try {
      const u = new URL(rawUrl);
      if (u.protocol === "http:" || u.protocol === "https:") {
        return u.hostname.toLowerCase();
      }
      return "";
    } catch {
      return "";
    }
  }
}

export class CdpCommandGuard {
  /**
   * Validates raw CDP method names to prevent cookie exfiltration, certificate bypass,
   * or browser-wide escape outside the target tab.
   * @param {string} method
   */
  static assertAllowed(method) {
    if (typeof method !== "string" || !/^[A-Z][A-Za-z0-9]*\.[a-z][A-Za-z0-9]*$/.test(method)) {
      throw new SecurityViolationError("INVALID_CDP_METHOD", `Invalid CDP method format: ${String(method)}`);
    }
    for (const blocked of BLOCKED_CDP_PREFIXES) {
      if (method === blocked || (blocked.endsWith(".") && method.startsWith(blocked))) {
        throw new SecurityViolationError(
          "BLOCKED_CDP_METHOD",
          `CDP method "${method}" is blocked by security policy to protect browser credentials and cookies`
        );
      }
    }
  }
}
