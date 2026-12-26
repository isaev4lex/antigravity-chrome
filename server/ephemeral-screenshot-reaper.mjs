/**
 * @fileoverview TTL ephemeral screenshot reaper for Antigravity for Chrome.
 *
 * Tracks and garbage-collects temporary Chrome screenshots in brain/<uuid>/scratch/,
 * unreferenced top-level brain/<uuid>/ captures, and system temp directories without
 * racing active turns or deleting user uploads, Markdown/HTML embeds, or reply-cited files.
 *
 * @license Apache-2.0
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const REAPER_IMAGE_SUFFIXES = new Set([".png", ".jpg", ".jpeg", ".webp"]);
const UUID_DIR_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const PROTECTED_PATH_SEGMENTS = [
  "/.user_uploaded/",
  "/.system_generated/",
  "/.tempmediastorage/",
  "/tempmediastorage/",
  "/browser_sandbox/uploads/",
  "/browser_sandbox/references/",
];

const DEFAULT_RUNTIME_DIR = path.join(os.homedir(), ".gemini", "chrome-bridge");
const DEFAULT_BRAIN_DIR = path.join(os.homedir(), ".gemini", "antigravity", "brain");
const DEFAULT_LEDGER_PATH = path.join(DEFAULT_RUNTIME_DIR, "ephemeral-screenshots.json");
const DEFAULT_TTL_MS = 45 * 60 * 1000;
const ACTIVE_TRANSCRIPT_GRACE_MS = 15 * 60 * 1000;
const MIN_SWEEP_INTERVAL_MS = 5 * 60 * 1000;
const MAX_LEDGER_ENTRIES = 512;
const MAX_SWEEP_CONVERSATIONS = 250;
const MAX_ARTIFACT_DOC_BYTES = 524_288;
const MAX_TRANSCRIPT_REF_TAIL_BYTES = 524_288;

function toForwardLower(p) {
  return p.replace(/\\/g, "/").toLowerCase();
}

function safeRealpath(target) {
  try {
    return fs.realpathSync(target);
  } catch {
    return "";
  }
}

function resolvePlannedRealPath(targetPath) {
  const pending = [];
  let cursor = path.resolve(targetPath);
  while (true) {
    try {
      fs.lstatSync(cursor);
      const realBase = fs.realpathSync(cursor);
      return pending.length > 0 ? path.join(realBase, ...pending.reverse()) : realBase;
    } catch (err) {
      if (err && err.code !== "ENOENT") return "";
      const next = path.dirname(cursor);
      if (next === cursor) return cursor;
      pending.push(path.basename(cursor));
      cursor = next;
    }
  }
}

function buildSystemTempRoots() {
  const candidates = [os.tmpdir()];
  if (process.platform !== "win32") {
    candidates.push("/tmp", "/private/tmp");
  }
  const roots = [];
  for (const cand of candidates) {
    if (!cand) continue;
    for (const variant of [path.resolve(cand), safeRealpath(cand)]) {
      if (!variant) continue;
      const norm = toForwardLower(variant).replace(/\/+$/, "");
      if (norm.length >= 4 && !roots.includes(norm)) {
        roots.push(norm);
      }
    }
  }
  return roots;
}

function hasNoInnerSymlinks(candidatePath, realRootLow) {
  let cur = path.resolve(candidatePath);
  for (let i = 0; i < 32; i += 1) {
    const curReal = safeRealpath(cur);
    if (curReal && toForwardLower(curReal).replace(/\/+$/, "") === realRootLow) {
      return true;
    }
    try {
      if (fs.lstatSync(cur).isSymbolicLink()) return false;
    } catch (err) {
      if (err && err.code !== "ENOENT") return false;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
  return false;
}

function isBasenameReferenced(filename, blobLow) {
  if (!filename || !blobLow) return false;
  const baseLow = filename.toLowerCase();
  if (blobLow.includes(baseLow)) return true;
  const encodedLow = encodeURIComponent(filename).toLowerCase();
  return encodedLow !== baseLow && blobLow.includes(encodedLow);
}

class EphemeralScreenshotReaper {
  static _lastSweepMs = 0;

  static _buildBrainPrefixes(brainDir) {
    const resolvedBrain = path.resolve(brainDir || DEFAULT_BRAIN_DIR);
    const prefixes = [toForwardLower(resolvedBrain).replace(/\/+$/, "")];
    const realBrain = safeRealpath(resolvedBrain);
    if (realBrain) {
      const rb = toForwardLower(realBrain).replace(/\/+$/, "");
      if (!prefixes.includes(rb)) prefixes.push(rb);
    }
    return prefixes;
  }

  static _extractBrainConversationId(realTargetPath, brainPrefixes) {
    const normLow = toForwardLower(realTargetPath);
    for (const prefix of brainPrefixes) {
      if (normLow.startsWith(prefix + "/")) {
        const rel = normLow.slice(prefix.length + 1);
        const parts = rel.split("/").filter(Boolean);
        if (parts.length >= 2 && UUID_DIR_RE.test(parts[0])) {
          return { cid: parts[0], parts };
        }
      }
    }
    return null;
  }

  static classifyEphemeralTarget(targetPath, options = {}) {
    if (typeof targetPath !== "string" || !targetPath.trim()) return false;
    const resolved = path.resolve(targetPath);
    const ext = path.extname(resolved).toLowerCase();
    if (!REAPER_IMAGE_SUFFIXES.has(ext)) return false;

    try {
      const st = fs.lstatSync(resolved);
      if (st.isSymbolicLink()) return false;
    } catch (err) {
      if (err && err.code !== "ENOENT") return false;
    }

    const realParent = resolvePlannedRealPath(path.dirname(resolved));
    if (!realParent) return false;
    const realTarget = path.join(realParent, path.basename(resolved));
    const normLow = toForwardLower(realTarget);
    for (const seg of PROTECTED_PATH_SEGMENTS) {
      if (normLow.includes(seg)) return false;
    }

    const brainPrefixes = EphemeralScreenshotReaper._buildBrainPrefixes(options.brainDir);
    const brainMatch = EphemeralScreenshotReaper._extractBrainConversationId(realTarget, brainPrefixes);
    if (brainMatch) {
      const { cid, parts } = brainMatch;
      const convReal = safeRealpath(path.join(path.resolve(options.brainDir || DEFAULT_BRAIN_DIR), cid));
      const convRealLow = convReal ? toForwardLower(convReal).replace(/\/+$/, "") : "";
      if (convRealLow && !hasNoInnerSymlinks(resolved, convRealLow)) return false;
      if (parts.length >= 3 && parts[1] === "scratch") return true;
      if (parts.length === 2) return true;
      return false;
    }
    const rawLow = toForwardLower(resolved);
    for (const prefix of brainPrefixes) {
      if (normLow === prefix || normLow.startsWith(prefix + "/") || rawLow.startsWith(prefix + "/")) {
        return false;
      }
    }

    const tmpRoots = (options.tmpRoots || buildSystemTempRoots()).map((r) =>
      toForwardLower(safeRealpath(r) || r).replace(/\/+$/, "")
    );
    return tmpRoots.some(
      (root) => root.length >= 4 && normLow.startsWith(root + "/") && hasNoInnerSymlinks(resolved, root)
    );
  }

  static recordIfEphemeral(finalTarget, options = {}) {
    try {
      if (!EphemeralScreenshotReaper.classifyEphemeralTarget(finalTarget, options)) {
        return false;
      }
      const ledgerPath = path.resolve(options.ledgerPath || DEFAULT_LEDGER_PATH);
      const ledgerDir = path.dirname(ledgerPath);
      if (!fs.existsSync(ledgerDir) || fs.lstatSync(ledgerDir).isSymbolicLink()) {
        return false;
      }
      const nowMs = typeof options.nowMs === "number" ? options.nowMs : Date.now();
      const entries = EphemeralScreenshotReaper._readLedger(ledgerPath).filter(
        (item) => item && typeof item.path === "string" && item.path !== finalTarget
      );
      entries.push({ path: finalTarget, recordedAtMs: nowMs });
      const trimmed =
        entries.length > MAX_LEDGER_ENTRIES ? entries.slice(entries.length - MAX_LEDGER_ENTRIES) : entries;
      EphemeralScreenshotReaper._writeLedgerAtomic(ledgerPath, trimmed);
      return true;
    } catch {
      return false;
    }
  }

  static scheduleSweep(options = {}) {
    const timer = setImmediate(() => {
      try {
        EphemeralScreenshotReaper.sweepStale(options);
      } catch {}
    });
    if (timer && typeof timer.unref === "function") {
      timer.unref();
    }
  }

  static sweepStale(options = {}) {
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : Date.now();
    const force = Boolean(options.force);
    if (!force && nowMs - EphemeralScreenshotReaper._lastSweepMs < MIN_SWEEP_INTERVAL_MS) {
      return 0;
    }
    EphemeralScreenshotReaper._lastSweepMs = nowMs;

    const ttlMs = typeof options.ttlMs === "number" ? Math.max(60_000, options.ttlMs) : DEFAULT_TTL_MS;
    const cutoffMs = nowMs - ttlMs;
    const activeCutoffMs = nowMs - Math.min(ttlMs, ACTIVE_TRANSCRIPT_GRACE_MS);
    const brainDir = path.resolve(options.brainDir || DEFAULT_BRAIN_DIR);
    const ledgerPath = path.resolve(options.ledgerPath || DEFAULT_LEDGER_PATH);

    let removed = 0;
    removed += EphemeralScreenshotReaper._sweepLedgerEntries({
      ledgerPath,
      brainDir,
      cutoffMs,
      activeCutoffMs,
      options,
    });
    removed += EphemeralScreenshotReaper._sweepBrainScratchDirs({
      brainDir,
      cutoffMs,
    });
    return removed;
  }

  static _sweepLedgerEntries({ ledgerPath, brainDir, cutoffMs, activeCutoffMs, options }) {
    const entries = EphemeralScreenshotReaper._readLedger(ledgerPath);
    if (entries.length === 0) return 0;

    const brainPrefixes = EphemeralScreenshotReaper._buildBrainPrefixes(brainDir);
    const refCache = new Map();
    const kept = [];
    let removed = 0;
    let changed = false;

    for (const entry of entries) {
      const target = entry?.path;
      if (typeof target !== "string" || !target) {
        changed = true;
        continue;
      }
      let st;
      try {
        st = fs.lstatSync(target);
      } catch (err) {
        if (err && err.code === "ENOENT") {
          changed = true;
          continue;
        }
        kept.push(entry);
        continue;
      }
      if (st.isSymbolicLink() || !st.isFile()) {
        changed = true;
        continue;
      }
      const realParent = safeRealpath(path.dirname(target));
      if (!realParent) {
        changed = true;
        continue;
      }
      const realTarget = path.join(realParent, path.basename(target));
      if (
        !EphemeralScreenshotReaper.classifyEphemeralTarget(target, { ...options, brainDir }) ||
        !EphemeralScreenshotReaper.classifyEphemeralTarget(realTarget, { ...options, brainDir })
      ) {
        changed = true;
        continue;
      }
      if (st.mtimeMs > cutoffMs) {
        kept.push(entry);
        continue;
      }
      const brainMatch = EphemeralScreenshotReaper._extractBrainConversationId(realTarget, brainPrefixes);
      if (brainMatch) {
        const { cid } = brainMatch;
        const convDir = path.join(brainDir, cid);
        if (!EphemeralScreenshotReaper._isConversationIdle(convDir, activeCutoffMs)) {
          kept.push(entry);
          continue;
        }
        if (!refCache.has(cid)) {
          refCache.set(cid, EphemeralScreenshotReaper._readPreservedRefs(convDir));
        }
        if (isBasenameReferenced(path.basename(realTarget), refCache.get(cid))) {
          changed = true;
          continue;
        }
      }
      if (EphemeralScreenshotReaper._unlinkAndPruneScratch(realTarget)) {
        removed += 1;
        changed = true;
      } else {
        kept.push(entry);
      }
    }

    if (changed) {
      EphemeralScreenshotReaper._writeLedgerAtomic(ledgerPath, kept);
    }
    return removed;
  }

  static _sweepBrainScratchDirs({ brainDir, cutoffMs }) {
    try {
      if (!fs.existsSync(brainDir) || fs.lstatSync(brainDir).isSymbolicLink()) {
        return 0;
      }
    } catch {
      return 0;
    }

    let entries;
    try {
      entries = fs.readdirSync(brainDir, { withFileTypes: true });
    } catch {
      return 0;
    }

    let removed = 0;
    let scanned = 0;
    for (const dirent of entries) {
      if (scanned >= MAX_SWEEP_CONVERSATIONS) break;
      if (dirent.isSymbolicLink() || !dirent.isDirectory() || !UUID_DIR_RE.test(dirent.name)) {
        continue;
      }
      const convDir = path.join(brainDir, dirent.name);
      const scratchDir = path.join(convDir, "scratch");
      try {
        if (!fs.existsSync(scratchDir) || fs.lstatSync(scratchDir).isSymbolicLink()) {
          continue;
        }
      } catch {
        continue;
      }
      scanned += 1;
      if (!EphemeralScreenshotReaper._isConversationIdle(convDir, cutoffMs)) {
        continue;
      }
      const refsBlob = EphemeralScreenshotReaper._readPreservedRefs(convDir);
      removed += EphemeralScreenshotReaper._sweepScratchSubtree(scratchDir, cutoffMs, refsBlob);
    }
    return removed;
  }

  static _sweepScratchSubtree(scratchDir, cutoffMs, refsBlob) {
    let removed = 0;
    const subdirs = [];
    const stack = [scratchDir];
    while (stack.length > 0) {
      const cur = stack.pop();
      let items;
      try {
        items = fs.readdirSync(cur, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const item of items) {
        if (item.isSymbolicLink()) continue;
        const full = path.join(cur, item.name);
        if (item.isDirectory()) {
          stack.push(full);
          subdirs.push(full);
          continue;
        }
        if (!item.isFile()) continue;
        const ext = path.extname(item.name).toLowerCase();
        if (!REAPER_IMAGE_SUFFIXES.has(ext)) continue;
        if (isBasenameReferenced(item.name, refsBlob)) continue;
        try {
          const st = fs.lstatSync(full);
          if (!st.isSymbolicLink() && st.isFile() && st.mtimeMs <= cutoffMs) {
            fs.unlinkSync(full);
            removed += 1;
          }
        } catch {}
      }
    }
    subdirs.sort((a, b) => b.length - a.length);
    for (const dir of subdirs) {
      try {
        fs.rmdirSync(dir);
      } catch {}
    }
    try {
      fs.rmdirSync(scratchDir);
    } catch {}
    return removed;
  }

  static _isConversationIdle(convDir, cutoffMs) {
    const logsDir = path.join(convDir, ".system_generated", "logs");
    let checked = false;
    for (const fn of ["transcript.jsonl", "transcript_full.jsonl"]) {
      const fp = path.join(logsDir, fn);
      try {
        const st = fs.lstatSync(fp);
        if (st.isSymbolicLink()) return false;
        if (st.isFile()) {
          checked = true;
          if (st.mtimeMs > cutoffMs) return false;
        }
      } catch (err) {
        if (err && err.code !== "ENOENT") return false;
      }
    }
    if (checked) return true;
    try {
      return fs.lstatSync(convDir).mtimeMs <= cutoffMs;
    } catch {
      return false;
    }
  }

  static _readPreservedRefs(convDir) {
    const parts = [];
    try {
      const items = fs.readdirSync(convDir, { withFileTypes: true });
      for (const item of items) {
        if (item.isSymbolicLink() || !item.isFile()) continue;
        const low = item.name.toLowerCase();
        if (!low.endsWith(".md") && !low.endsWith(".html") && !low.endsWith(".htm")) continue;
        const full = path.join(convDir, item.name);
        const st = fs.lstatSync(full);
        if (!st.isSymbolicLink() && st.size <= MAX_ARTIFACT_DOC_BYTES) {
          parts.push(fs.readFileSync(full, "utf8").toLowerCase());
        }
      }
    } catch {}

    const txPath = path.join(convDir, ".system_generated", "logs", "transcript.jsonl");
    try {
      const st = fs.lstatSync(txPath);
      if (!st.isSymbolicLink() && st.isFile() && st.size > 0) {
        const fd = fs.openSync(txPath, "r");
        try {
          const readLen = Math.min(st.size, MAX_TRANSCRIPT_REF_TAIL_BYTES);
          const offset = Math.max(0, st.size - readLen);
          const buf = Buffer.allocUnsafe(readLen);
          const actual = fs.readSync(fd, buf, 0, readLen, offset);
          let chunk = buf.subarray(0, actual).toString("utf8");
          if (offset > 0) {
            const nl = chunk.indexOf("\n");
            chunk = nl >= 0 ? chunk.slice(nl + 1) : "";
          }
          for (const line of chunk.split("\n")) {
            if (!line.includes('"PLANNER_RESPONSE"')) continue;
            try {
              const obj = JSON.parse(line);
              if (
                obj &&
                obj.type === "PLANNER_RESPONSE" &&
                (!Array.isArray(obj.tool_calls) || obj.tool_calls.length === 0) &&
                typeof obj.content === "string" &&
                obj.content.trim()
              ) {
                parts.push(obj.content.toLowerCase());
              }
            } catch {}
          }
        } finally {
          fs.closeSync(fd);
        }
      }
    } catch {}

    return parts.join("\n");
  }

  static _unlinkAndPruneScratch(targetPath) {
    try {
      fs.unlinkSync(targetPath);
    } catch (err) {
      return Boolean(err && err.code === "ENOENT");
    }
    let parent = path.dirname(path.resolve(targetPath));
    for (let i = 0; i < 4; i += 1) {
      try {
        if (fs.lstatSync(parent).isSymbolicLink()) break;
      } catch {
        break;
      }
      const norm = toForwardLower(parent);
      if (!norm.endsWith("/scratch") && !norm.includes("/scratch/")) break;
      try {
        fs.rmdirSync(parent);
      } catch {
        break;
      }
      parent = path.dirname(parent);
    }
    return true;
  }

  static _readLedger(ledgerPath) {
    try {
      if (!fs.existsSync(ledgerPath) || fs.lstatSync(ledgerPath).isSymbolicLink()) {
        return [];
      }
      const parsed = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  static _writeLedgerAtomic(ledgerPath, entries) {
    const dir = path.dirname(ledgerPath);
    try {
      if (!fs.existsSync(dir) || fs.lstatSync(dir).isSymbolicLink()) return;
      if (fs.existsSync(ledgerPath) && fs.lstatSync(ledgerPath).isSymbolicLink()) return;
    } catch {
      return;
    }
    const nonce = crypto.randomBytes(6).toString("hex");
    const tmp = path.join(dir, `.ephemeral-screenshots.tmp_${process.pid}_${nonce}`);
    try {
      fs.writeFileSync(tmp, JSON.stringify(entries), { mode: 0o600, flag: "wx" });
      fs.renameSync(tmp, ledgerPath);
    } catch {
      try {
        fs.unlinkSync(tmp);
      } catch {}
    }
  }
}

export { EphemeralScreenshotReaper };
