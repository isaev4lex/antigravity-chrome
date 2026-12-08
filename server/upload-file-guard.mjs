/**
 * @fileoverview OWASP-hardened local file reader and in-page <input type="file"> / picker injector
 * for chrome_upload_file (supports DOM, open Shadow DOM, detached React file inputs, and File System Access API
 * without opening native OS file dialogs or enabling raw CDP DOM.setFileInputFiles).
 * @license Apache-2.0
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MIME_BY_EXT = Object.freeze({
  ".pdf": "application/pdf",
  ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ".doc": "application/msword",
  ".rtf": "application/rtf",
  ".odt": "application/vnd.oasis.opendocument.text",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".xls": "application/vnd.ms-excel",
  ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  ".ppt": "application/vnd.ms-powerpoint",
  ".csv": "text/csv",
  ".tsv": "text/tab-separated-values",
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".json": "application/json",
  ".xml": "application/xml",
  ".html": "text/html",
  ".htm": "text/html",
  ".yaml": "application/yaml",
  ".yml": "application/yaml",
  ".zip": "application/zip",
  ".gz": "application/gzip",
  ".tar": "application/x-tar",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".svg": "image/svg+xml",
  ".bmp": "image/bmp",
  ".ico": "image/x-icon",
  ".tiff": "image/tiff",
  ".tif": "image/tiff",
  ".heic": "image/heic",
  ".heif": "image/heif",
  ".avif": "image/avif",
  ".jxl": "image/jxl",
  ".mp4": "video/mp4",
  ".mov": "video/quicktime",
  ".webm": "video/webm",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".ogg": "audio/ogg",
});

class UploadFileGuard {
  static MAX_UPLOAD_BYTES = 15 * 1024 * 1024;
  // Chrome Native Messaging caps Host -> Extension frames at 1 MiB (980 KB guard in native-host.py).
  static MAX_CHUNK_BASE64_CHARS = 550_000;

  static BLOCKED_EXTENSIONS = new Set([
    ".exe", ".dll", ".msi", ".msp", ".bat", ".cmd", ".com", ".scr", ".vbs", ".ps1", ".sh",
    ".app", ".dmg", ".pkg", ".mpkg", ".iso", ".dylib", ".so", ".ko", ".sys", ".elf",
    ".deb", ".rpm", ".apk", ".ipa",
    ".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore", ".der", ".sqlite", ".db",
  ]);

  static BLOCKED_BASENAMES = new Set([
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    "secret.token",
    "credentials.json",
    "cookies",
    "cookies.sqlite",
    "login data",
    "web data",
    "key4.db",
    "logins.json",
  ]);

  static _normalizeForCompare(targetPath) {
    const cleaned =
      path.resolve(targetPath).replace(/[\\/]+$/, "") ||
      path.parse(path.resolve(targetPath)).root ||
      "/";
    return process.platform === "darwin" || process.platform === "win32"
      ? cleaned.toLowerCase()
      : cleaned;
  }

  static _assertSafeUploadPath(candidatePath, blockedRoots = []) {
    const resolved = path.resolve(candidatePath);
    const norm = UploadFileGuard._normalizeForCompare(resolved);
    for (const blocked of blockedRoots) {
      if (norm === blocked || norm.startsWith(blocked + path.sep)) {
        throw new Error(`Refusing to upload file from protected directory: ${blocked}`);
      }
    }

    const slashNorm = norm.replace(/\\/g, "/");
    const allowBrainSandbox =
      slashNorm.includes("/.gemini/antigravity/brain/") &&
      !slashNorm.includes("/.system_generated/");

    const segments = resolved.split(/[\\/]+/).filter(Boolean);
    for (const seg of segments) {
      if (seg === "." || seg === "..") continue;
      if (seg.startsWith(".")) {
        if (allowBrainSandbox && seg.toLowerCase() === ".gemini") continue;
        throw new Error("Refusing to upload hidden dotfile or file inside a hidden dot-directory");
      }
    }

    const lowerBase = path.basename(resolved).toLowerCase();
    if (UploadFileGuard.BLOCKED_BASENAMES.has(lowerBase)) {
      throw new Error(`Refusing to upload protected credential file: ${lowerBase}`);
    }
    const ext = path.extname(lowerBase);
    if (ext && UploadFileGuard.BLOCKED_EXTENSIONS.has(ext)) {
      throw new Error(`Refusing to upload blocked executable or key file extension: ${ext}`);
    }
  }

  static inferMimeType(filePath, buffer) {
    const ext = path.extname(filePath).toLowerCase();
    if (ext && Object.prototype.hasOwnProperty.call(MIME_BY_EXT, ext)) {
      return MIME_BY_EXT[ext];
    }
    const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
    if (!sample.includes(0)) {
      try {
        new TextDecoder("utf-8", { fatal: true }).decode(sample);
        return "text/plain";
      } catch {}
    }
    return "application/octet-stream";
  }

  static readSafeForUpload(rawPath, blockedRoots = []) {
    if (typeof rawPath !== "string" || !rawPath.trim()) {
      throw new Error("filePath must be a non-empty string");
    }
    const resolved = path.resolve(rawPath);
    UploadFileGuard._assertSafeUploadPath(resolved, blockedRoots);

    let lstat;
    try {
      lstat = fs.lstatSync(resolved);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        throw new Error(`Upload file does not exist: ${resolved}`);
      }
      throw err;
    }

    if (lstat.isSymbolicLink()) {
      throw new Error("Refusing to upload symbolic link at filePath");
    }
    if (!lstat.isFile()) {
      throw new Error("Upload filePath must point to a regular file");
    }

    const realTarget = fs.realpathSync(resolved);
    UploadFileGuard._assertSafeUploadPath(realTarget, blockedRoots);

    const realStat = fs.statSync(realTarget);
    if (!realStat.isFile()) {
      throw new Error("Resolved upload target is not a regular file");
    }
    if (realStat.size <= 0) {
      throw new Error("Refusing to upload empty 0-byte file");
    }
    if (realStat.size > UploadFileGuard.MAX_UPLOAD_BYTES) {
      throw new Error(
        `Upload file exceeds maximum size (${realStat.size} > ${UploadFileGuard.MAX_UPLOAD_BYTES} bytes)`
      );
    }

    const buffer = fs.readFileSync(realTarget);
    const fileName = path.basename(realTarget);
    const mimeType = UploadFileGuard.inferMimeType(realTarget, buffer);
    return {
      filePath: realTarget,
      fileName,
      mimeType,
      sizeBytes: buffer.length,
      base64Data: buffer.toString("base64"),
    };
  }

  static buildStageChunkExpression(uploadId, chunk, isFirst) {
    const payload = JSON.stringify({ uploadId, chunk, isFirst: Boolean(isFirst) });
    return `(() => {
      const p = ${payload};
      if (!window.__agUploadStaging) {
        Object.defineProperty(window, "__agUploadStaging", {
          value: new Map(),
          configurable: true,
          enumerable: false,
          writable: false,
        });
      }
      if (p.isFirst || !window.__agUploadStaging.has(p.uploadId)) {
        window.__agUploadStaging.set(p.uploadId, [p.chunk]);
      } else {
        window.__agUploadStaging.get(p.uploadId).push(p.chunk);
      }
      return { staged: true };
    })()`;
  }

  static buildCleanupStageExpression(uploadId) {
    return `(() => {
      try { window.__agUploadStaging?.delete(${JSON.stringify(uploadId)}); } catch {}
      return true;
    })()`;
  }

  static buildApplyExpression(spec) {
    const serialized = JSON.stringify({
      uploadId: spec.uploadId || "",
      inlineBase64: spec.inlineBase64 || "",
      fileName: spec.fileName,
      mimeType: spec.mimeType,
      selector: spec.selector || "",
      index: typeof spec.index === "number" ? spec.index : 0,
      triggerSelector: spec.triggerSelector || "",
      triggerText: spec.triggerText || "",
    });

    return `(async () => {
      const cfg = ${serialized};
      let b64 = cfg.inlineBase64;
      if (cfg.uploadId) {
        const parts = window.__agUploadStaging?.get(cfg.uploadId);
        window.__agUploadStaging?.delete(cfg.uploadId);
        if (!Array.isArray(parts) || parts.length === 0) {
          return { uploaded: false, error: "Staged upload chunks missing in target frame" };
        }
        b64 = parts.join("");
      }

      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        bytes[i] = bin.charCodeAt(i);
      }
      const file = new File([bytes], cfg.fileName, {
        type: cfg.mimeType || "application/octet-stream",
        lastModified: Date.now(),
      });
      const dt = new DataTransfer();
      dt.items.add(file);

      const isFileInput = (node) =>
        Boolean(node && node.tagName === "INPUT" && String(node.type || "").toLowerCase() === "file");

      const walkRoots = (root, visit, depth = 0) => {
        if (!root || depth > 12) return;
        visit(root);
        const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
        for (let i = 0; i < all.length; i += 1) {
          if (all[i].shadowRoot) {
            walkRoots(all[i].shadowRoot, visit, depth + 1);
          }
        }
      };

      const collectFileInputs = (root, sel) => {
        const found = [];
        const seen = new Set();
        const pushInput = (el) => {
          if (isFileInput(el) && !el.disabled && !seen.has(el)) {
            seen.add(el);
            found.push(el);
          }
        };
        walkRoots(root, (scope) => {
          if (sel) {
            let matches = [];
            try { matches = scope.querySelectorAll(sel); } catch {}
            for (let i = 0; i < matches.length; i += 1) {
              const m = matches[i];
              if (isFileInput(m)) {
                pushInput(m);
              } else if (m.querySelectorAll) {
                const nested = m.querySelectorAll('input[type="file"]');
                for (let j = 0; j < nested.length; j += 1) pushInput(nested[j]);
              }
            }
          } else {
            const inputs = scope.querySelectorAll('input[type="file"]');
            for (let i = 0; i < inputs.length; i += 1) pushInput(inputs[i]);
          }
        });
        return found;
      };

      const findTargetInputs = () => {
        if (!cfg.selector) {
          const dialogs = document.querySelectorAll('[role="dialog"], [aria-modal="true"], dialog[open]');
          for (let i = dialogs.length - 1; i >= 0; i -= 1) {
            const modalInputs = collectFileInputs(dialogs[i], "");
            if (modalInputs.length > 0) return modalInputs;
          }
        }
        return collectFileInputs(document, cfg.selector);
      };

      const attachToInput = (inputEl, mode) => {
        if (inputEl._valueTracker && typeof inputEl._valueTracker.setValue === "function") {
          try { inputEl._valueTracker.setValue(""); } catch {}
        }
        const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "files")?.set;
        if (nativeSetter) {
          nativeSetter.call(inputEl, dt.files);
        } else {
          inputEl.files = dt.files;
        }
        inputEl.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
        inputEl.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
        return {
          uploaded: true,
          mode,
          fileName: file.name,
          mimeType: file.type,
          sizeBytes: file.size,
          filesCount: inputEl.files ? inputEl.files.length : 1,
          targetId: inputEl.id || "",
          targetName: inputEl.name || "",
        };
      };

      const hasExplicitTrigger = Boolean(cfg.triggerSelector || cfg.triggerText);
      if (!hasExplicitTrigger) {
        const directInputs = findTargetInputs();
        if (directInputs.length > 0) {
          const idx = Math.max(0, Math.min(cfg.index, directInputs.length - 1));
          return attachToInput(directInputs[idx], "direct_input");
        }
      }

      const findTriggerElement = () => {
        let match = null;
        if (cfg.triggerSelector) {
          walkRoots(document, (scope) => {
            if (match) return;
            try { match = scope.querySelector(cfg.triggerSelector); } catch {}
          });
          return match;
        }
        const autoPattern =
          /\\b(upload\\s*(resume|cv|file|document)|attach\\s*(resume|cv|file)|choose\\s*file)\\b|\\u05d4\\u05e2\\u05dc\\u05d0\\u05ea\\s*\\u05e7\\u05d5\\u05e8\\u05d5\\u05ea|\\u05e6\\u05e8\\u05e3\\s*\\u05e7\\u05d5\\u05d1\\u05e5/i;
        const needle = cfg.triggerText ? cfg.triggerText.trim().toLowerCase() : "";
        const searchScopes = [];
        const dialogs = document.querySelectorAll('[role="dialog"], [aria-modal="true"], dialog[open]');
        for (let i = dialogs.length - 1; i >= 0; i -= 1) searchScopes.push(dialogs[i]);
        searchScopes.push(document);

        for (const topScope of searchScopes) {
          walkRoots(topScope, (scope) => {
            if (match) return;
            const candidates = scope.querySelectorAll('button, [role="button"], label, a');
            for (let i = 0; i < candidates.length; i += 1) {
              const el = candidates[i];
              const label = (
                (el.innerText || el.textContent || "") +
                " " +
                (el.getAttribute?.("aria-label") || "")
              ).replace(/\\s+/g, " ").trim();
              if (!label) continue;
              if (needle ? label.toLowerCase().includes(needle) : autoPattern.test(label)) {
                match = el;
                return;
              }
            }
          });
          if (match) return match;
        }
        return null;
      };

      const triggerEl = findTriggerElement();
      if (!triggerEl) {
        const candidateFrames = [];
        try {
          const iframes = document.querySelectorAll("iframe[src]");
          for (let i = 0; i < iframes.length; i += 1) {
            const rawSrc = String(iframes[i].src || "").trim();
            if (/^https?:\\/\\//i.test(rawSrc)) {
              candidateFrames.push(rawSrc);
            }
          }
        } catch {}
        return {
          uploaded: false,
          candidateFrames,
          error: cfg.selector
            ? \`No <input type="file"> matched selector: \${cfg.selector}\`
            : "No <input type=\\"file\\"> or upload button found on page",
        };
      }

      if (isFileInput(triggerEl)) {
        return attachToInput(triggerEl, "direct_input");
      }

      let interceptedResult = null;
      let pickerIntercepted = false;
      const origInputClick = HTMLInputElement.prototype.click;
      const origShowPicker = window.showOpenFilePicker;

      HTMLInputElement.prototype.click = function patchedUploadClick(... clickArgs) {
        if (isFileInput(this)) {
          interceptedResult = attachToInput(this, "intercepted_input_click");
          return undefined;
        }
        return origInputClick.apply(this, clickArgs);
      };

      if (typeof origShowPicker === "function") {
        window.showOpenFilePicker = async () => {
          pickerIntercepted = true;
          return [
            {
              kind: "file",
              name: file.name,
              getFile: async () => file,
            },
          ];
        };
      }

      try {
        triggerEl.click();
        await new Promise((r) => setTimeout(r, 60));
      } finally {
        HTMLInputElement.prototype.click = origInputClick;
        if (typeof origShowPicker === "function") {
          window.showOpenFilePicker = origShowPicker;
        }
      }

      if (interceptedResult) {
        return interceptedResult;
      }
      if (pickerIntercepted) {
        return {
          uploaded: true,
          mode: "intercepted_file_picker",
          fileName: file.name,
          mimeType: file.type,
          sizeBytes: file.size,
          filesCount: 1,
          targetId: triggerEl.id || "",
          targetName: "",
        };
      }

      const postInputs = findTargetInputs();
      if (postInputs.length > 0) {
        const idx = Math.max(0, Math.min(cfg.index, postInputs.length - 1));
        return attachToInput(postInputs[idx], "mounted_after_trigger");
      }

      if (hasExplicitTrigger && typeof DragEvent === "function") {
        for (const evType of ["dragenter", "dragover", "drop"]) {
          triggerEl.dispatchEvent(
            new DragEvent(evType, {
              bubbles: true,
              cancelable: true,
              composed: true,
              dataTransfer: dt,
            })
          );
        }
        return {
          uploaded: true,
          mode: "drop_event",
          fileName: file.name,
          mimeType: file.type,
          sizeBytes: file.size,
          filesCount: 1,
          targetId: triggerEl.id || "",
          targetName: "",
        };
      }

      return {
        uploaded: false,
        error: "Clicked upload trigger without opening a file input or picker",
      };
    })()`;
  }

  static _rankCandidateIframes(rawUrls) {
    if (!Array.isArray(rawUrls) || rawUrls.length === 0) return [];
    const skipRe =
      /(?:recaptcha\.net|google\.com\/recaptcha|gstatic\.com|googleapis\.com|googletagmanager\.com|doubleclick\.net|cookiebot\.com|onetrust\.com|facebook\.com|linkedin\.com\/embed)/i;
    const atsPriorityRe =
      /(?:greenhouse\.io|lever\.co|ashbyhq\.com|workable\.com|smartrecruiters\.com|comeet\.co|breezy\.hr|recruitee\.com|applytojob\.com|bamboohr\.com|icims\.com|jobvite\.com|personio|teamtailor)/i;

    const uniqueKeys = [];
    const seen = new Set();
    for (const raw of rawUrls) {
      if (typeof raw !== "string" || skipRe.test(raw)) continue;
      try {
        const parsed = new URL(raw);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") continue;
        const matchKey = `${parsed.origin}${parsed.pathname}`;
        if (!seen.has(matchKey)) {
          seen.add(matchKey);
          uniqueKeys.push(matchKey);
        }
      } catch {}
    }
    uniqueKeys.sort((a, b) => (atsPriorityRe.test(b) ? 1 : 0) - (atsPriorityRe.test(a) ? 1 : 0));
    return uniqueKeys.slice(0, 4);
  }

  static async _attemptUploadInFrame(bridge, args, filePayload, frameOpt, timeoutMs, callMeta = null) {
    const b64 = filePayload.base64Data;
    const chunkLimit = UploadFileGuard.MAX_CHUNK_BASE64_CHARS;

    if (b64.length <= chunkLimit) {
      const expression = UploadFileGuard.buildApplyExpression({
        inlineBase64: b64,
        fileName: filePayload.fileName,
        mimeType: filePayload.mimeType,
        selector: args.selector,
        index: args.index,
        triggerSelector: args.triggerSelector,
        triggerText: args.triggerText,
      });
      const res = await bridge.invoke(
        "eval",
        { tabId: args.tabId, expression, awaitPromise: true, ...frameOpt },
        timeoutMs,
        callMeta
      );
      return res?.value || { uploaded: false, error: "Failed to attach file in target tab" };
    }

    const uploadId = crypto.randomUUID();
    try {
      for (let offset = 0; offset < b64.length; offset += chunkLimit) {
        const slice = b64.slice(offset, offset + chunkLimit);
        const stageExpr = UploadFileGuard.buildStageChunkExpression(uploadId, slice, offset === 0);
        await bridge.invoke(
          "eval",
          { tabId: args.tabId, expression: stageExpr, awaitPromise: false, ...frameOpt },
          timeoutMs,
          callMeta
        );
      }
      const applyExpr = UploadFileGuard.buildApplyExpression({
        uploadId,
        fileName: filePayload.fileName,
        mimeType: filePayload.mimeType,
        selector: args.selector,
        index: args.index,
        triggerSelector: args.triggerSelector,
        triggerText: args.triggerText,
      });
      const res = await bridge.invoke(
        "eval",
        { tabId: args.tabId, expression: applyExpr, awaitPromise: true, ...frameOpt },
        timeoutMs,
        callMeta
      );
      return res?.value || { uploaded: false, error: "Failed to attach chunked file in target tab" };
    } catch (err) {
      const cleanupExpr = UploadFileGuard.buildCleanupStageExpression(uploadId);
      await bridge
        .invoke(
          "eval",
          { tabId: args.tabId, expression: cleanupExpr, awaitPromise: false, ...frameOpt },
          5000,
          callMeta
        )
        .catch(() => {});
      throw err;
    }
  }

  static async executeUpload(bridge, args, filePayload, timeoutMs = 45_000, callMeta = null) {
    const explicitFrame = args.frameUrlIncludes ? { frameUrlIncludes: args.frameUrlIncludes } : {};
    const topRes = await UploadFileGuard._attemptUploadInFrame(
      bridge,
      args,
      filePayload,
      explicitFrame,
      timeoutMs,
      callMeta
    );
    if (topRes?.uploaded) {
      return topRes;
    }

    if (!args.frameUrlIncludes) {
      const rawFrames = Array.isArray(topRes?.candidateFrames) ? topRes.candidateFrames : [];
      const candidateFrames = UploadFileGuard._rankCandidateIframes(rawFrames);
      let sawOopifMiss = false;
      for (const frameKey of candidateFrames) {
        try {
          const subRes = await UploadFileGuard._attemptUploadInFrame(
            bridge,
            args,
            filePayload,
            { frameUrlIncludes: frameKey },
            timeoutMs,
            callMeta
          );
          if (subRes?.uploaded) {
            return { ...subRes, frameUrl: frameKey };
          }
        } catch (subErr) {
          if (/No iframe matched URL substring/i.test(String(subErr?.message || subErr))) {
            sawOopifMiss = true;
          }
        }
      }
      if (sawOopifMiss && candidateFrames.length > 0) {
        const fullEmbedded =
          rawFrames.find((u) => typeof u === "string" && u.startsWith(candidateFrames[0])) ||
          candidateFrames[0];
        throw new Error(
          `Cross-origin embedded form iframe detected (${fullEmbedded}), and Chrome's in-memory extension Service Worker has not been reloaded to v3.7.1+ yet. Reload the unpacked Antigravity extension in chrome://extensions for in-place OOPIF upload, or open ${fullEmbedded} directly via chrome_open_tab / chrome_navigate.`
        );
      }
    }

    throw new Error(topRes?.error || "Failed to attach file in target tab");
  }
}

export { UploadFileGuard };
