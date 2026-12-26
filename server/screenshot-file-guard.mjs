/**
 * @fileoverview OWASP-hardened screenshot file writer for Antigravity for Chrome.
 *
 * Prevents arbitrary file overwrite, macOS /private symlink bypass, and pre-check
 * directory creation when saving screenshots to disk, and registers ephemeral saves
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
    if (!CAPTURE_OUTPUT_SUFFIXES.has(ext)) {
      throw new Error("savePath must end with .png, .jpg, or .jpeg");
    }
    return ext === ".png" ? "png" : "jpeg";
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

export { EphemeralScreenshotReaper, ScreenshotFileGuard };
