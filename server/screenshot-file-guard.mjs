/**
 * @fileoverview OWASP-hardened screenshot file writer, pixel-dimension inspector,
 * and zero-token local JavaScript evaluation guard for Antigravity for Chrome.
 *
 * Prevents arbitrary file overwrite, protected-directory reads, macOS /private symlink
 * bypass, and pre-check directory creation, and registers ephemeral screenshot saves
 * with EphemeralScreenshotReaper.
 *
 * @license Apache-2.0
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EphemeralScreenshotReaper } from "./ephemeral-screenshot-reaper.mjs";

const CAPTURE_OUTPUT_SUFFIXES = new Set([".png", ".jpg", ".jpeg"]);
const EVAL_SCRIPT_SUFFIXES = new Set([".js", ".mjs"]);
const MAX_DIMENSION_HEADER_B64_CHARS = 524_288;
const MAX_IMAGE_AXIS_PX = 262_144;

class ScreenshotFileGuard {
  static CAPTURE_OUTPUT_SUFFIXES = CAPTURE_OUTPUT_SUFFIXES;

  static get ALLOWED_EXTENSIONS() {
    return CAPTURE_OUTPUT_SUFFIXES;
  }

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
    const cleaned =
      path.resolve(targetPath).replace(/[\\/]+$/, "") || path.parse(path.resolve(targetPath)).root || "/";
    return process.platform === "darwin" || process.platform === "win32"
      ? cleaned.toLowerCase()
      : cleaned;
  }

  static _expandNormalizedVariants(rawDirs) {
    const roots = new Set();
    for (const rawDir of rawDirs) {
      if (!rawDir) continue;
      roots.add(ScreenshotFileGuard._normalizeForCompare(rawDir));
      try {
        const realDir = fs.realpathSync(rawDir);
        roots.add(ScreenshotFileGuard._normalizeForCompare(realDir));
      } catch {}
    }
    return [...roots];
  }

  static _buildBlockedRoots() {
    return ScreenshotFileGuard._expandNormalizedVariants(ScreenshotFileGuard.RAW_BLOCKED_DIRS);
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
    if (!CAPTURE_OUTPUT_SUFFIXES.has(ext)) {
      throw new Error("savePath must end with .png, .jpg, or .jpeg");
    }
    return ext === ".png" ? "png" : "jpeg";
  }

  static _parseJpegDimensions(buf) {
    let offset = 2;
    while (offset + 1 < buf.length) {
      if (buf[offset] !== 0xff) return null;
      while (offset < buf.length && buf[offset] === 0xff) {
        offset += 1;
      }
      if (offset >= buf.length) return null;
      const marker = buf[offset];
      offset += 1;
      if (marker === 0x00 || marker === 0xd9 || marker === 0xda) return null;
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        continue;
      }
      if (offset + 2 > buf.length) return null;
      const segLen = buf.readUInt16BE(offset);
      if (segLen < 2 || offset + segLen > buf.length) return null;
      const isSof =
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf);
      if (isSof) {
        if (segLen < 7) return null;
        const height = buf.readUInt16BE(offset + 3);
        const width = buf.readUInt16BE(offset + 5);
        return width > 0 && height > 0 && width <= MAX_IMAGE_AXIS_PX && height <= MAX_IMAGE_AXIS_PX
          ? { width, height }
          : null;
      }
      offset += segLen;
    }
    return null;
  }

  static extractBase64Dimensions(dataBase64, format = "") {
    if (typeof dataBase64 !== "string" || dataBase64.length < 16) {
      return null;
    }
    const sliceLen = Math.min(dataBase64.length, MAX_DIMENSION_HEADER_B64_CHARS);
    const alignedLen = sliceLen - (sliceLen % 4);
    if (alignedLen < 16) return null;

    let buf;
    try {
      buf = Buffer.from(dataBase64.slice(0, alignedLen), "base64");
    } catch {
      return null;
    }

    const fmtLow = typeof format === "string" ? format.toLowerCase() : "";
    const allowPng = !fmtLow || fmtLow === "png" || fmtLow === "image/png";
    const allowJpeg =
      !fmtLow || fmtLow === "jpeg" || fmtLow === "jpg" || fmtLow === "image/jpeg";

    if (
      allowPng &&
      buf.length >= 24 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a &&
      buf[12] === 0x49 &&
      buf[13] === 0x48 &&
      buf[14] === 0x44 &&
      buf[15] === 0x52
    ) {
      const width = buf.readUInt32BE(16);
      const height = buf.readUInt32BE(20);
      return width > 0 && height > 0 && width <= MAX_IMAGE_AXIS_PX && height <= MAX_IMAGE_AXIS_PX
        ? { width, height }
        : null;
    }

    if (allowJpeg && buf.length >= 11 && buf[0] === 0xff && buf[1] === 0xd8) {
      return ScreenshotFileGuard._parseJpegDimensions(buf);
    }
    return null;
  }

  static formatSavedReceipt(writtenPath, mimeType, dataBase64) {
    const fmt = mimeType === "image/png" ? "png" : mimeType === "image/jpeg" ? "jpeg" : "";
    const dims = ScreenshotFileGuard.extractBase64Dimensions(dataBase64, fmt);
    if (dims) {
      return `Saved screenshot to ${writtenPath} (${mimeType}, ${dims.width}x${dims.height})`;
    }
    return `Saved screenshot to ${writtenPath} (${mimeType})`;
  }

  static prepareScreenshotArgs(validatedArgs, savePath) {
    if (!savePath) return;
    const expectedFormat = ScreenshotFileGuard.inferFormatFromSavePath(savePath);
    if (validatedArgs.format && validatedArgs.format !== expectedFormat) {
      throw new Error(
        `Screenshot format "${validatedArgs.format}" does not match savePath extension (expected "${expectedFormat}")`
      );
    }
    validatedArgs.format = expectedFormat;
  }

  static buildScreenshotContent(res, savePath) {
    const mimeType = res.mimeType || "image/jpeg";
    if (savePath) {
      const expectedMime =
        ScreenshotFileGuard.inferFormatFromSavePath(savePath) === "png"
          ? "image/png"
          : "image/jpeg";
      if (mimeType !== expectedMime) {
        throw new Error(
          `Captured screenshot MIME (${mimeType}) did not match savePath (${expectedMime})`
        );
      }
      const writtenPath = ScreenshotFileGuard.writeSafe(savePath, res.dataBase64);
      EphemeralScreenshotReaper.scheduleSweep();
      return [
        {
          type: "text",
          text: ScreenshotFileGuard.formatSavedReceipt(writtenPath, mimeType, res.dataBase64),
        },
      ];
    }
    return [
      { type: "image", data: res.dataBase64, mimeType },
      { type: "text", text: `Captured screenshot (${mimeType})` },
    ];
  }

  static writeSafe(rawPath, base64Data, reaperOptions = {}) {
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

    EphemeralScreenshotReaper.recordIfEphemeral(finalTarget, reaperOptions);
    return finalTarget;
  }
}

class EvalScriptGuard {
  static ALLOWED_EXTENSIONS = EVAL_SCRIPT_SUFFIXES;
  static MAX_SCRIPT_BYTES = 512 * 1024;

  static EXTRA_BLOCKED_DIRS = [
    "/var",
    "/private/var",
    path.join(os.homedir(), ".docker"),
  ];

  static BLOCKED_ROOTS = [
    ...new Set([
      ...ScreenshotFileGuard.BLOCKED_ROOTS,
      ...ScreenshotFileGuard._expandNormalizedVariants(EvalScriptGuard.EXTRA_BLOCKED_DIRS),
    ]),
  ];

  static _expandHomePrefix(rawPath) {
    const trimmed = rawPath.trim();
    if (trimmed === "~") return os.homedir();
    if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
      return path.join(os.homedir(), trimmed.slice(2));
    }
    return trimmed;
  }

  static _isScopedException(normTarget, blockedRoot) {
    const geminiConfigRoots = ScreenshotFileGuard._expandNormalizedVariants([
      path.join(os.homedir(), ".gemini", "config"),
    ]);
    if (geminiConfigRoots.includes(blockedRoot)) {
      const pluginRoots = ScreenshotFileGuard._expandNormalizedVariants([
        path.join(os.homedir(), ".gemini", "config", "plugins"),
      ]);
      return pluginRoots.some((root) => normTarget.startsWith(root + path.sep));
    }

    const osTmpParentRoots = ScreenshotFileGuard._expandNormalizedVariants([
      "/var",
      "/private/var",
      path.join(os.homedir(), "AppData"),
    ]);
    if (osTmpParentRoots.includes(blockedRoot)) {
      const tmpRoots = ScreenshotFileGuard._expandNormalizedVariants([os.tmpdir()]).filter(
        (root) => root.split(/[\\/]+/).filter(Boolean).length >= 3
      );
      return tmpRoots.some((root) => normTarget.startsWith(root + path.sep));
    }
    return false;
  }

  static _assertNoHiddenDotSegments(normPath) {
    const allowedGeminiRoots = ScreenshotFileGuard._expandNormalizedVariants([
      path.join(os.homedir(), ".gemini", "config", "plugins"),
      path.join(os.homedir(), ".gemini", "antigravity", "brain"),
    ]);
    let checkTarget = normPath;
    for (const allowedRoot of allowedGeminiRoots) {
      if (normPath.startsWith(allowedRoot + path.sep)) {
        checkTarget = normPath.slice(allowedRoot.length + 1);
        break;
      }
    }
    const segments = checkTarget.split(/[\\/]+/).filter(Boolean);
    for (const seg of segments) {
      if (seg.startsWith(".") && seg !== "." && seg !== "..") {
        throw new Error(`Refusing to evaluate hidden dotfile or dot-directory in expressionFile: ${seg}`);
      }
    }
  }

  static _assertAllowedEvalPath(candidatePath) {
    const norm = ScreenshotFileGuard._normalizeForCompare(candidatePath);
    for (const blocked of EvalScriptGuard.BLOCKED_ROOTS) {
      if (norm === blocked || norm.startsWith(blocked + path.sep)) {
        if (EvalScriptGuard._isScopedException(norm, blocked)) {
          continue;
        }
        throw new Error(`Refusing to read expressionFile inside protected directory: ${blocked}`);
      }
    }
    EvalScriptGuard._assertNoHiddenDotSegments(norm);
  }

  static resolveEvalExpression(validatedArgs) {
    const args = validatedArgs && typeof validatedArgs === "object" ? validatedArgs : {};
    const { expressionFile: rawFile, ...rest } = args;
    const rawExpr = rest.expression;
    const hasExpr = typeof rawExpr === "string" && rawExpr.trim().length > 0;
    const hasFile = typeof rawFile === "string" && rawFile.trim().length > 0;

    if (!hasFile) {
      if (!hasExpr) {
        throw new Error('Missing required argument "expression" (or "expressionFile")');
      }
      return rest;
    }

    if (hasExpr) {
      throw new Error('Pass either "expression" or "expressionFile", not both');
    }
    if (rawFile.includes("\0")) {
      throw new Error("Invalid null byte in expressionFile");
    }

    const resolved = path.resolve(EvalScriptGuard._expandHomePrefix(rawFile));
    const ext = path.extname(resolved).toLowerCase();
    if (!EVAL_SCRIPT_SUFFIXES.has(ext)) {
      throw new Error("expressionFile must end with .js or .mjs");
    }

    EvalScriptGuard._assertAllowedEvalPath(resolved);
    const plannedParent = ScreenshotFileGuard._resolvePlannedParentBeforeMkdir(
      path.dirname(resolved)
    );
    EvalScriptGuard._assertAllowedEvalPath(path.join(plannedParent, path.basename(resolved)));

    let lstat;
    try {
      lstat = fs.lstatSync(resolved);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        throw new Error(`expressionFile does not exist: ${resolved}`);
      }
      throw err;
    }
    if (lstat.isSymbolicLink()) {
      throw new Error("Refusing to evaluate symbolic link at expressionFile");
    }
    if (!lstat.isFile()) {
      throw new Error("expressionFile must point to a regular .js or .mjs file");
    }

    const realPath = fs.realpathSync(resolved);
    EvalScriptGuard._assertAllowedEvalPath(realPath);
    if (!EVAL_SCRIPT_SUFFIXES.has(path.extname(realPath).toLowerCase())) {
      throw new Error("Resolved expressionFile must end with .js or .mjs");
    }

    const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(realPath, openFlags);
    let source = "";
    try {
      const realStat = fs.fstatSync(fd);
      if (!realStat.isFile()) {
        throw new Error("Resolved expressionFile is not a regular file");
      }
      if (typeof process.getuid === "function" && realStat.uid !== process.getuid()) {
        throw new Error("Refusing to evaluate expressionFile owned by another OS user");
      }
      if (realStat.size <= 0) {
        throw new Error("Refusing to evaluate empty 0-byte expressionFile");
      }
      if (realStat.size > EvalScriptGuard.MAX_SCRIPT_BYTES) {
        throw new Error(
          `expressionFile exceeds maximum size (${realStat.size} > ${EvalScriptGuard.MAX_SCRIPT_BYTES} bytes)`
        );
      }
      const buf = Buffer.alloc(realStat.size);
      const bytesRead = fs.readSync(fd, buf, 0, realStat.size, 0);
      source = buf.subarray(0, bytesRead).toString("utf8").replace(/^\uFEFF/, "");
    } finally {
      fs.closeSync(fd);
    }
    if (!source.trim()) {
      throw new Error("Refusing to evaluate whitespace-only expressionFile");
    }
    return { ...rest, expression: source };
  }
}

export { EphemeralScreenshotReaper, EvalScriptGuard, ScreenshotFileGuard };
