#!/usr/bin/env node
/**
 * Security, capability-membrane, and resilience test suite for:
 * - server/mcp-server.mjs (SchemaGuard, ScreenshotFileGuard, McpStdioServer)
 * - extension/background/security-policy.js (UrlAccessPolicy, CdpCommandGuard, PayloadSanitizer)
 * - extension/background/group-enforcer.js (installGroupCapabilityMembrane)
 * - extension/background/tab-group-coordinator.js (TabGroupCoordinator)
 * - extension/background/action-controller.js (BrowserActionController + zero-debugger fallbacks)
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import url from "node:url";

const REPO_ROOT = path.resolve(path.dirname(url.fileURLToPath(import.meta.url)), "..");

import {
  EphemeralScreenshotReaper,
  EvalScriptGuard,
  McpStdioServer,
  SchemaGuard,
  ScreenshotFileGuard,
  TOOL_DEFINITIONS,
  UploadFileGuard,
  resolveDefaultSocketEndpoint,
} from "../server/mcp-server.mjs";
import {
  CdpCommandGuard,
  SecurityViolationError,
  UrlAccessPolicy,
} from "../extension/background/security-policy.js";
import { installGroupCapabilityMembrane } from "../extension/background/group-enforcer.js";
import {
  ContentScriptInjector,
  TabGroupCoordinator,
} from "../extension/background/tab-group-coordinator.js";
import { BrowserActionController } from "../extension/background/action-controller.js";
import { DebuggerSessionPool } from "../extension/background/debugger-session-pool.js";
import { SidePanelHub } from "../extension/background/sidepanel-hub.js";
import { PANEL_PORT_NAME } from "../extension/background/constants.js";

async function expectRejects(fn, codeOrPattern, label) {
  let threw = false;
  try {
    await fn();
  } catch (err) {
    threw = true;
    const hay = `${err?.code || ""} ${err?.message || err}`;
    if (codeOrPattern instanceof RegExp) {
      assert.match(hay, codeOrPattern, `${label}: unexpected error "${hay}"`);
    } else if (codeOrPattern) {
      assert.ok(hay.includes(codeOrPattern), `${label}: expected "${codeOrPattern}" in "${hay}"`);
    }
  }
  assert.ok(threw, `${label}: expected rejection, but succeeded`);
}

function expectThrows(fn, codeOrPattern, label) {
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
    const hay = `${err?.code || ""} ${err?.message || err}`;
    if (codeOrPattern instanceof RegExp) {
      assert.match(hay, codeOrPattern, `${label}: unexpected error "${hay}"`);
    } else if (codeOrPattern) {
      assert.ok(hay.includes(codeOrPattern), `${label}: expected "${codeOrPattern}" in "${hay}"`);
    }
  }
  assert.ok(threw, `${label}: expected throw, but succeeded`);
}

async function runTests() {
  console.log("1. Testing SchemaGuard & ScreenshotFileGuard...");
  {
    const pressKeySpec = TOOL_DEFINITIONS.find((t) => t.name === "chrome_press_key");
    assert.ok(pressKeySpec);

    const cleaned = SchemaGuard.validate(
      TOOL_DEFINITIONS.find((t) => t.name === "chrome_click").inputSchema,
      JSON.parse('{"tabId": 5, "ref": null, "__proto__": {"polluted": true}}')
    );
    assert.equal(cleaned.tabId, 5);
    assert.equal("ref" in cleaned, false);
    assert.equal({}.polluted, undefined);

    expectThrows(
      () =>
        SchemaGuard.validate(pressKeySpec.inputSchema, {
          tabId: 5,
          key: "Enter",
          modifiers: ["ctrl", "super_evil"],
        }),
      /modifiers\[1\]/,
      "Invalid array item enum"
    );

    const fakeSshSub = path.join(os.homedir(), ".ssh", `ag_never_create_${process.pid}`, "x.png");
    const fakeSshParent = path.dirname(fakeSshSub);
    expectThrows(
      () => ScreenshotFileGuard.writeSafe(fakeSshSub, "iVBORw0KGgo="),
      /protected directory/,
      "Block ~/.ssh write"
    );
    assert.equal(fs.existsSync(fakeSshParent), false, "Must NOT mkdir inside ~/.ssh before check!");

    const platformBlocked =
      process.platform === "win32"
        ? [
            path.join(process.env.SystemRoot || "C:\\Windows", "evil.png"),
            path.join(process.env.ProgramFiles || "C:\\Program Files", "evil.png"),
            path.join(os.homedir(), "AppData", "evil.png"),
          ]
        : [
            "/etc/evil.png",
            "/usr/evil.png",
            ...(process.platform === "darwin"
              ? ["/private/etc/evil.png", "/PRIVATE/ETC/evil.png"]
              : []),
          ];

    for (const badPath of [
      ...platformBlocked,
      path.join(os.homedir(), ".gemini", "chrome-bridge", "evil.png"),
      path.join(os.homedir(), ".gemini", "config", "evil.png"),
    ]) {
      expectThrows(
        () => ScreenshotFileGuard.writeSafe(badPath, "iVBORw0KGgo="),
        /protected directory/,
        `Block ${badPath}`
      );
    }

    // Cross-language IPC endpoint parity (Node.js mcp-server.mjs <-> Python platform_security.py)
    const pyExe = process.platform === "win32" ? "python" : "python3";
    const pyEndpointsRaw = execFileSync(
      pyExe,
      [
        "-c",
        [
          "import json, sys",
          `sys.path.insert(0, ${JSON.stringify(path.join(REPO_ROOT, "server"))})`,
          "import platform_security as ps",
          'print(json.dumps({"win": ps.resolve_default_ipc_endpoint("C:\\\\Users\\\\Alice\\\\", "win32"), "linux": ps.resolve_default_ipc_endpoint("/home/alice", "linux")}))',
        ].join("; "),
      ],
      { encoding: "utf8" }
    ).trim();
    const pyEndpoints = JSON.parse(pyEndpointsRaw);
    assert.equal(
      resolveDefaultSocketEndpoint("C:\\Users\\Alice\\", "win32"),
      pyEndpoints.win,
      "Windows Named Pipe endpoint must match Python byte-for-byte"
    );
    assert.equal(
      resolveDefaultSocketEndpoint("/home/alice", "linux").replace(/\\/g, "/"),
      pyEndpoints.linux.replace(/\\/g, "/"),
      "POSIX socket endpoint must match Python"
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-shot-test-"));
    try {
      expectThrows(
        () => ScreenshotFileGuard.writeSafe(path.join(tmpDir, ".hidden.png"), "iVBORw0KGgo="),
        /dotfile/,
        "Block dotfile"
      );
      expectThrows(
        () => ScreenshotFileGuard.writeSafe(path.join(tmpDir, "shell.sh"), "iVBORw0KGgo="),
        /\.png, \.jpg, or \.jpeg/,
        "Block non-image extension"
      );

      const symTarget = path.join(tmpDir, "real.png");
      fs.writeFileSync(symTarget, "orig");
      const symLink = path.join(tmpDir, "link.png");
      let symlinkCreated = false;
      try {
        fs.symlinkSync(symTarget, symLink);
        symlinkCreated = true;
      } catch (err) {
        if (process.platform !== "win32" || err.code !== "EPERM") throw err;
      }
      if (symlinkCreated) {
        expectThrows(
          () => ScreenshotFileGuard.writeSafe(symLink, "iVBORw0KGgo="),
          /symbolic link/,
          "Block symlink overwrite"
        );
      }

      const okOut = ScreenshotFileGuard.writeSafe(path.join(tmpDir, "sub", "valid.png"), "iVBORw0KGgo=");
      const st = fs.statSync(okOut);
      if (process.platform !== "win32") {
        assert.equal(st.mode & 0o777, 0o600, "Written screenshot must have 0600 permissions");
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  console.log("2. Testing UrlAccessPolicy & CdpCommandGuard...");
  {
    const policy = new UrlAccessPolicy();

    const mustBlockUrls = [
      "http://169.254.169.254/latest/meta-data/",
      "http://169.254.169.254./latest/meta-data/",
      "http://169.254.170.2/v2/credentials",
      "http://0.0.0.0:8080/",
      "http://[::]/",
      "http://[::ffff:169.254.169.254]/",
      "http://[fe80::1]/",
      "http://[fd00:ec2::254]/",
      "http://[fd00:0ec2:0:0:0:0:0:0254]/",
      "http://metadata.google.internal/",
      "http://metadata.google.internal./",
      "https://chrome.google.com/webstore/detail/abc",
      "https://chromewebstore.google.com/detail/abc",
      "file:///etc/passwd",
      "javascript:alert(1)",
      "chrome://settings",
      "chrome-extension://otherext/popup.html",
    ];

    for (const u of mustBlockUrls) {
      assert.equal(policy.isAutomatableTabUrl(u), false, `isAutomatableTabUrl must block ${u}`);
      assert.throws(
        () => policy.validateNavigationTarget(u),
        (err) => err instanceof SecurityViolationError && Boolean(err.code),
        `validateNavigationTarget ${u}`
      );
      assert.throws(
        () => policy.assertSubframeUrlAllowed(u),
        (err) => err instanceof SecurityViolationError && Boolean(err.code),
        `assertSubframeUrlAllowed ${u}`
      );
    }

    const mustAllowUrls = [
      "https://app.example.com/dashboard",
      "https://mail.example.org/inbox",
      "http://192.168.1.50:3000/",
      "http://localhost:8000/admin",
      "http://127.0.0.1:5173/",
    ];
    for (const u of mustAllowUrls) {
      assert.equal(policy.isAutomatableTabUrl(u), true, `isAutomatableTabUrl must allow ${u}`);
      assert.ok(policy.validateNavigationTarget(u));
      policy.assertSubframeUrlAllowed(u);
    }

    for (const blockedMethod of [
      "Network.getAllCookies",
      "Network.deleteCookies",
      "Network.clearBrowserCookies",
      "Storage.getCookies",
      "Storage.clearDataForOrigin",
      "IndexedDB.requestData",
      "CacheStorage.requestEntries",
      "ServiceWorker.enable",
      "BackgroundService.startObserving",
      "DOM.setFileInputFiles",
      "IO.read",
      "FileSystem.requestDirectoryContent",
      "Page.setBypassCSP",
      "Page.bringToFront",
      "Security.setOverrideCertificateErrors",
      "Target.createTarget",
      "Fetch.enable",
    ]) {
      expectThrows(() => CdpCommandGuard.assertAllowed(blockedMethod), "BLOCKED_CDP_METHOD", blockedMethod);
    }

    for (const allowedMethod of ["Page.getLayoutMetrics", "Input.dispatchMouseEvent", "Performance.getMetrics"]) {
      CdpCommandGuard.assertAllowed(allowedMethod);
    }
  }

  console.log("3. Testing Capability Membrane, 1:1 Group Isolation & Zero-Debugger Fallbacks...");
  {
    const CONV_A = "aaaa1111-2222-3333-4444-555555555555";
    const CONV_B = "bbbb1111-2222-3333-4444-555555555555";

    const mockTabs = new Map([
      [10, { id: 10, windowId: 1, groupId: -1, index: 0, active: false, pinned: false, status: "complete", title: "Personal Tab", url: "https://personal.example.com/account", favIconUrl: "https://personal.example.com/fav.ico" }],
      [20, { id: 20, windowId: 1, groupId: 100, index: 1, active: true, pinned: false, status: "complete", title: "Dashboard", url: "https://app.example.com/devices", favIconUrl: "" }],
      [30, { id: 30, windowId: 1, groupId: 200, index: 2, active: false, pinned: false, status: "complete", title: "Other Chat Tab", url: "https://example.org/", favIconUrl: "" }],
      [40, { id: 40, windowId: 1, groupId: 300, index: 3, active: false, pinned: false, status: "complete", title: "Draft SidePanel Tab", url: "https://docs.example.com/", favIconUrl: "" }],
      [50, { id: 50, windowId: 1, groupId: 999, index: 4, active: false, pinned: false, status: "complete", title: "User Manual Group Tab", url: "https://private.example.com/", favIconUrl: "" }],
    ]);

    const mockGroups = new Map([
      [100, { id: 100, windowId: 1, title: "Chat A", color: "blue", collapsed: false }],
      [200, { id: 200, windowId: 1, title: "Chat B", color: "blue", collapsed: false }],
      [300, { id: 300, windowId: 1, title: "Antigravity", color: "blue", collapsed: false }],
      [999, { id: 999, windowId: 1, title: "Reading", color: "green", collapsed: false }],
    ]);

    const storageState = {
      ag_group_bindings_v3: [
        { groupId: 100, windowId: 1, conversationId: CONV_A, title: "Chat A", model: "", createdAt: 1 },
        { groupId: 200, windowId: 1, conversationId: CONV_B, title: "Chat B", model: "", createdAt: 2 },
        { groupId: 300, windowId: 1, conversationId: "", title: "Antigravity", model: "", createdAt: 3 },
      ],
    };

    const sceneCalls = [];
    let simulateExtensionSubframeBlock = false;
    let simulateCompositorStall = false;
    let flipActiveMidScreenshot = false;
    let panelVisibleInWin1 = false;
    let nextCreatedTabId = 60;

    const noopListener = () => ({ addListener() {}, removeListener() {} });
    const createdTabListeners = [];
    const updatedTabListeners = [];
    let simulateCreateLoadDelayMs = 0;
    let simulateRedirectMap = new Map();
    let createCallCount = 0;

    const dbgAttachCalls = [];
    const dbgEnableOrder = [];
    let connectListener = null;

    globalThis.chrome = {
      runtime: {
        id: "eafjanjkfecnganeedkccdidbpbfojlb",
        getURL: (p) => `chrome-extension://eafjanjkfecnganeedkccdidbpbfojlb/${p.replace(/^\//, "")}`,
        onMessage: noopListener(),
        onConnect: {
          addListener(fn) {
            connectListener = fn;
          },
          removeListener() {},
        },
      },
      sidePanel: {
        async setOptions() {},
        async open() {},
      },
      storage: {
        local: {
          async get(defaults) {
            return { ...defaults, ...storageState };
          },
          async set(patch) {
            Object.assign(storageState, patch);
          },
        },
      },
      tabGroups: {
        TAB_GROUP_ID_NONE: -1,
        async get(gid) {
          const g = mockGroups.get(gid);
          if (!g) throw new Error("No group");
          return { ...g };
        },
        async query(q = {}) {
          return [...mockGroups.values()].filter((g) => q.windowId == null || g.windowId === q.windowId);
        },
        async update(gid, patch) {
          const g = mockGroups.get(gid);
          if (!g) throw new Error("No group");
          Object.assign(g, patch);
          return { ...g };
        },
        async move(gid) {
          return mockGroups.get(gid);
        },
        onRemoved: noopListener(),
        onUpdated: noopListener(),
      },
      tabs: {
        async get(tabId) {
          const t = mockTabs.get(tabId);
          if (!t) throw new Error(`No tab ${tabId}`);
          return { ...t };
        },
        async query(q = {}) {
          return [...mockTabs.values()]
            .filter((t) => {
              if (q.groupId != null && t.groupId !== q.groupId) return false;
              if (q.windowId != null && t.windowId !== q.windowId) return false;
              if (q.active != null && t.active !== q.active) return false;
              return true;
            })
            .map((t) => ({ ...t }));
        },
        async update(tabId, patch) {
          const t = mockTabs.get(tabId);
          if (!t) throw new Error(`No tab ${tabId}`);
          if (patch.active) {
            for (const other of mockTabs.values()) {
              if (other.windowId === t.windowId) other.active = false;
            }
          }
          Object.assign(t, patch);
          return { ...t };
        },
        async create(props) {
          createCallCount += 1;
          const id = nextCreatedTabId++;
          const winId = props.windowId ?? 1;
          if (props.active) {
            for (const other of mockTabs.values()) {
              if (other.windowId === winId) other.active = false;
            }
          }
          const finalUrl = simulateRedirectMap.get(props.url) || props.url || "about:blank";
          const isDelayed = simulateCreateLoadDelayMs > 0;
          const created = {
            id,
            windowId: winId,
            groupId: -1,
            index: mockTabs.size,
            active: Boolean(props.active),
            pinned: false,
            status: isDelayed ? "loading" : "complete",
            title: "New",
            url: finalUrl,
          };
          mockTabs.set(id, created);
          for (const fn of createdTabListeners) {
            fn({ ...created });
          }
          if (isDelayed) {
            setTimeout(() => {
              const live = mockTabs.get(id);
              if (live) {
                live.status = "complete";
                for (const fn of updatedTabListeners) {
                  fn(id, { status: "complete" }, { ...live });
                }
              }
            }, simulateCreateLoadDelayMs);
          }
          return { ...created };
        },
        async group({ groupId, tabIds }) {
          const gid = groupId ?? 400;
          if (!mockGroups.has(gid)) {
            mockGroups.set(gid, { id: gid, windowId: 1, title: "Antigravity", color: "blue", collapsed: false });
          }
          for (const id of Array.isArray(tabIds) ? tabIds : [tabIds]) {
            const t = mockTabs.get(id);
            if (t) t.groupId = gid;
          }
          return gid;
        },
        async ungroup(tabIds) {
          for (const id of Array.isArray(tabIds) ? tabIds : [tabIds]) {
            const t = mockTabs.get(id);
            if (t) t.groupId = -1;
          }
        },
        async remove(tabId) {
          mockTabs.delete(tabId);
        },
        async reload() {},
        async duplicate() {
          throw new Error("Should be blocked before raw duplicate");
        },
        async highlight() {},
        async goBack() {},
        async goForward() {},
        async discard() {},
        async detectLanguage() {
          return "en";
        },
        async getZoom() {
          return 1;
        },
        async setZoom() {},
        async captureVisibleTab() {
          if (flipActiveMidScreenshot) {
            mockTabs.get(20).active = false;
            mockTabs.get(10).active = true;
          }
          return "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/";
        },
        async sendMessage(tabId, msg) {
          sceneCalls.push({ tabId, type: msg.type, params: msg.params });
          if (msg.type === "AG_CONTENT_PING") {
            return { ok: true, sceneReady: true, hudReady: true };
          }
          if (msg.type === "AG_SCENE_RESOLVE_POINT") {
            return {
              ok: true,
              result: { x: 120, y: 240, width: 80, height: 32, label: "Save", sensitive: false, documentHidden: false },
            };
          }
          return { ok: true, result: { fallback: msg.type } };
        },
        onRemoved: noopListener(),
        onUpdated: {
          addListener(fn) {
            updatedTabListeners.push(fn);
          },
          removeListener(fn) {
            const idx = updatedTabListeners.indexOf(fn);
            if (idx !== -1) updatedTabListeners.splice(idx, 1);
          },
        },
        onActivated: noopListener(),
        onCreated: {
          addListener(fn) {
            createdTabListeners.push(fn);
          },
          removeListener() {},
        },
      },
      windows: {
        async get(wid, opts) {
          return {
            id: wid,
            focused: true,
            ...(opts?.populate ? { tabs: [...mockTabs.values()].map((t) => ({ ...t })) } : {}),
          };
        },
        async getCurrent(opts) {
          return this.get(1, opts);
        },
        async getLastFocused(opts) {
          return this.get(1, opts);
        },
        async getAll(opts) {
          return [await this.get(1, opts)];
        },
        async update(wid) {
          return { id: wid, focused: true };
        },
      },
      scripting: {
        async executeScript(injection) {
          if (injection?.target?.allFrames) {
            return [
              { frameId: 0, result: "https://www.axonius.com/company/careers" },
              { frameId: 101, result: "https://job-boards.greenhouse.io/embed/job_app?for=axonius&token=7886132" },
            ];
          }
          const frameIds = injection?.target?.frameIds;
          if (Array.isArray(frameIds) && frameIds[0] === 101) {
            const res = await injection.func(...(injection.args || []));
            return [{ frameId: 101, result: res }];
          }
          assert.deepEqual(frameIds, [0], "executeScript must target frameIds:[0] when avoiding third-party extension subframes");
          return [{ frameId: 0, result: { url: "https://app.example.com/devices", title: "Dashboard", text: "Hello" } }];
        },
      },
      debugger: {
        async attach(target) {
          dbgAttachCalls.push(target.tabId);
        },
        async detach() {},
        async sendCommand(_target, method) {
          dbgEnableOrder.push(method);
          return {};
        },
        onEvent: noopListener(),
        onDetach: noopListener(),
      },
    };

    const fakeSettings = { snapshot: () => ({ autoDetachDebugger: true }) };
    const urlPolicy = new UrlAccessPolicy();
    const injector = new ContentScriptInjector(urlPolicy);

    let coordinatorRef = null;
    const enforcer = installGroupCapabilityMembrane({
      isRegisteredGroup: (gid) => coordinatorRef.isRegisteredGroupAsync(gid),
      isKnownGroupSync: (gid) => coordinatorRef.isKnownGroupId(gid),
      wasFormerMemberTab: (tid) => coordinatorRef.hasKnownMemberTab(tid),
    });

    const coordinator = new TabGroupCoordinator({
      settings: fakeSettings,
      injector,
      urlPolicy,
      onChange: () => {},
      onTabMembershipChanged: () => {},
    });
    coordinatorRef = coordinator;
    injector.setTabAccessGuard((tabId) => coordinator.isTabInAnyGroup(tabId));
    await coordinator.reconcileAllTabs();

    await expectRejects(() => chrome.tabs.sendMessage(10, { type: "ANY" }), /OUTSIDE_GROUP|MEMBRANE/, "Block personal tab sendMessage");
    await expectRejects(() => chrome.tabs.duplicate(20), "DUPLICATE_TAB_FORBIDDEN", "Block tabs.duplicate");
    await expectRejects(() => chrome.tabGroups.update(999, { title: "Pwned" }), /FORBIDDEN|OUTSIDE_GROUP/, "Block foreign group update");
    await expectRejects(() => chrome.tabs.captureVisibleTab(1, { format: "png" }), /SCREENSHOT|FORBIDDEN|BLOCKED/, "Block raw captureVisibleTab");

    const allWins = await chrome.windows.getAll({ populate: true });
    const personalTabView = allWins[0].tabs.find((t) => t.id === 10);
    const groupedTabView = allWins[0].tabs.find((t) => t.id === 20);
    assert.equal(personalTabView.url, "", "Personal tab URL must be stripped");
    assert.equal(personalTabView.title, "", "Personal tab title must be stripped");
    assert.equal(personalTabView.favIconUrl, "", "Personal tab favIconUrl must be stripped");
    assert.equal(groupedTabView.url, "https://app.example.com/devices");

    await expectRejects(
      () => enforcer.captureAuthorizedActiveTab(10, { format: "jpeg" }),
      /OUTSIDE_GROUP|SCREENSHOT|MEMBRANE/,
      "Reject personal tab screenshot"
    );
    flipActiveMidScreenshot = true;
    await expectRejects(
      () => enforcer.captureAuthorizedActiveTab(20, { format: "jpeg" }),
      "CAPTURE_RACE_ABORTED",
      "Abort screenshot if active tab changes mid-capture"
    );
    flipActiveMidScreenshot = false;
    mockTabs.get(10).active = false;
    mockTabs.get(20).active = true;

    assert.throws(() => {
      chrome.debugger.attach = () => {};
    });
    assert.throws(() => {
      chrome.tabs.query = () => {};
    });

    const realPool = new DebuggerSessionPool({
      settings: fakeSettings,
      isBusy: () => false,
      onChange: () => {},
      isTabAllowed: (tid) => coordinator.isTabInAnyGroup(tid),
    });
    dbgAttachCalls.length = 0;
    dbgEnableOrder.length = 0;
    await Promise.all([realPool.ensureAttached(20), realPool.ensureAttached(20), realPool.ensureAttached(20)]);
    assert.equal(dbgAttachCalls.length, 1);
    assert.deepEqual(dbgEnableOrder.slice(0, 2), ["Runtime.enable", "Page.enable"]);
    await realPool.detachAll();

    const fakeDebuggerPool = {
      attachedTabIds: [20],
      openDialogs: [],
      async send(_tabId, method) {
        if (simulateExtensionSubframeBlock) {
          throw new Error("Cannot access a chrome-extension:// URL of different extension");
        }
        if (simulateCompositorStall && method.startsWith("Input.")) {
          return new Promise(() => {});
        }
        return {};
      },
      async ensureAttached() {},
      scheduleIdleDetach() {},
      async detach() {},
      async detachAll() {
        return [];
      },
    };

    const controller = new BrowserActionController({
      settings: { getSnapshot: () => ({ blockedDomains: [] }) },
      urlPolicy,
      injector,
      tabGroups: coordinator,
      debuggerPool: fakeDebuggerPool,
      enforcer,
      isPanelVisibleInWindow: (winId) => winId === 1 && panelVisibleInWin1,
      journal: { record() {} },
      onStateChange: () => {},
    });

    const anonTabs = await controller.execute("list_tabs", {}, { conversationId: "" });
    assert.deepEqual(anonTabs.tabs, []);
    await expectRejects(
      () => controller.execute("open_tab", { url: "https://example.com" }, { conversationId: "" }),
      "CALLER_CONVERSATION_UNKNOWN",
      "Fail-closed open_tab without conversationId"
    );
    await expectRejects(
      () => controller.execute("click", { tabId: 30, ref: "ref_1" }, { conversationId: CONV_A }),
      "TAB_WRONG_CONVERSATION",
      "Block cross-conversation tab IDOR"
    );
    await expectRejects(
      () => controller.execute("click", { tabId: 40, ref: "ref_1" }, { conversationId: CONV_A }),
      "TAB_DRAFT_GROUP_UNBOUND",
      "Block unbound Side Panel draft tab seizure"
    );

    simulateExtensionSubframeBlock = true;
    sceneCalls.length = 0;
    await controller.execute("click", { tabId: 20, ref: "ref_1" }, { conversationId: CONV_A });
    assert.ok(sceneCalls.some((c) => c.type === "AG_SCENE_CLICK"));

    sceneCalls.length = 0;
    const shotRes = await controller.execute("screenshot", { tabId: 20, format: "jpeg" }, { conversationId: CONV_A });
    assert.equal(shotRes.mimeType, "image/jpeg");
    simulateExtensionSubframeBlock = false;

    simulateCompositorStall = true;
    mockTabs.get(20).active = false;
    sceneCalls.length = 0;
    const t0 = Date.now();
    await controller.execute("click", { tabId: 20, x: 600, y: 748 }, { conversationId: CONV_A });
    assert.ok(Date.now() - t0 < 3500);
    assert.ok(sceneCalls.some((c) => c.type === "AG_SCENE_CLICK"));
    simulateCompositorStall = false;

    // User switches to their own personal tab #10 (Side Panel auto-hides: panelVisibleInWin1 = false)
    mockTabs.get(20).active = false;
    mockTabs.get(10).active = true;
    panelVisibleInWin1 = false;

    const bgTab1 = await controller.execute(
      "open_tab",
      { url: "https://portal.example.com/home", active: true },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(bgTab1.active, false, "open_tab must ignore active:true even when Side Panel is closed");
    assert.equal(bgTab1.groupId, 100);
    assert.equal(mockTabs.get(10).active, true, "Personal tab #10 must remain active");

    // Calling open_tab again for the same page (with www., trailing slash, or anchor) must reuse bgTab1
    const prevCreates = createCallCount;
    const reused1 = await controller.execute(
      "open_tab",
      { url: "https://www.portal.example.com/home/#overview" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(reused1.tabId, bgTab1.tabId, "Must reuse existing grouped tab instead of duplicating");
    assert.equal(reused1.reusedExisting, true);
    assert.equal(createCallCount, prevCreates, "Zero new tabs created when reusing open tab");
    assert.equal(mockTabs.get(10).active, true);

    // SPA boot hash (#/login) and locale homepage (/he) reuse
    const spaTab = await controller.execute(
      "open_tab",
      { url: "https://ps.example.gov.il/#/login" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    const spaReused = await controller.execute(
      "open_tab",
      { url: "https://ps.example.gov.il/" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(spaReused.tabId, spaTab.tabId, "Hashless entrypoint must reuse open SPA tab");
    assert.equal(spaReused.reusedExisting, true);

    const localeTab = await controller.execute(
      "open_tab",
      { url: "https://www.bank.example.co.il/he" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    const localeReused = await controller.execute(
      "open_tab",
      { url: "https://bank.example.co.il" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(localeReused.tabId, localeTab.tabId, "Bare domain root must reuse locale homepage tab");

    // Post-redirect deduplication + remembered redirect alias reuse
    simulateRedirectMap.set("https://short.example.com/devices", "https://app.example.com/devices/");
    const redirReused1 = await controller.execute(
      "open_tab",
      { url: "https://short.example.com/devices" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(redirReused1.tabId, 20, "Redirecting onto already-open tab #20 must deduplicate and reuse #20");
    assert.equal(redirReused1.reusedExisting, true);
    const createsAfterFirstRedir = createCallCount;
    const redirReused2 = await controller.execute(
      "open_tab",
      { url: "https://short.example.com/devices" },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(redirReused2.tabId, 20);
    assert.equal(createCallCount, createsAfterFirstRedir, "Second call to remembered redirect must reuse pre-open");

    // activate_tab from AI must NEVER switch focus away from personal tab #10
    const actRes = await controller.execute(
      "activate_tab",
      { tabId: 20, focusWindow: true },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(actRes.focusPreserved, true);
    assert.equal(mockTabs.get(10).active, true, "activate_tab must never steal user's active tab");
    assert.equal(mockTabs.get(20).active, false);

    // target="_blank" popup spawned during an AI click on grouped tab #20 must adopt into group 100 AND restore personal tab #10 focus
    await controller.execute("click", { tabId: 20, x: 100, y: 100 }, { conversationId: CONV_A, conversationTitle: "Chat A" });
    mockTabs.get(10).active = false;
    const popupTab = {
      id: 95,
      openerTabId: 20,
      windowId: 1,
      groupId: -1,
      index: 9,
      active: true,
      pinned: false,
      status: "complete",
      title: "Popup Portal",
      url: "https://sub.example.com/sso",
    };
    mockTabs.set(95, popupTab);
    for (const fn of createdTabListeners) {
      fn({ ...popupTab });
    }
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(mockTabs.get(10).active, true, "Popup spawned by AI click must restore user's active tab #10");
    assert.equal(mockTabs.get(95).active, false);
    assert.equal(mockTabs.get(95).groupId, 100, "Popup spawned by AI click must be grouped into conversation group 100");

    panelVisibleInWin1 = true;
    const bgTab2 = await controller.execute(
      "open_tab",
      { url: "https://portal.example.org/", active: true },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    assert.equal(bgTab2.active, false);
    assert.equal(mockTabs.get(10).active, true);

    // Parallel multi-tab fan-out: opening 8 slow-loading (150ms each) URLs + 1 duplicate via open_tabs
    // must load all 8 in parallel (<600ms wall-clock vs 1200ms+ serialized) and coalesce the duplicate!
    simulateCreateLoadDelayMs = 150;
    const beforeFleetCreates = createCallCount;
    const fleetStart = Date.now();
    const fleetUrls = [
      "https://jobs1.example.com/view/101",
      "https://jobs2.example.com/view/102",
      "https://jobs3.example.com/view/103",
      "https://jobs4.example.com/view/104",
      "https://jobs5.example.com/view/105",
      "https://jobs6.example.com/view/106",
      "https://jobs7.example.com/view/107",
      "https://jobs8.example.com/view/108",
      "https://www.jobs1.example.com/view/101/",
    ];
    const fleetRes = await controller.execute(
      "open_tabs",
      { urls: fleetUrls },
      { conversationId: CONV_A, conversationTitle: "Chat A" }
    );
    const fleetElapsed = Date.now() - fleetStart;
    simulateCreateLoadDelayMs = 0;

    assert.equal(fleetRes.count, 9);
    assert.equal(createCallCount - beforeFleetCreates, 8, "In-flight duplicate URL must coalesce onto 1 tab");
    assert.equal(fleetRes.tabs[8].tabId, fleetRes.tabs[0].tabId);
    assert.equal(fleetRes.tabs[8].reusedExisting, true);
    assert.ok(
      fleetElapsed < 750,
      `8x150ms tabs must load in parallel (<750ms), took ${fleetElapsed}ms`
    );
    assert.equal(mockTabs.get(10).active, true, "Parallel fleet launch must never steal personal tab focus");

    // Concurrent actions across multiple hidden background tabs (active=false) must route directly to W3C DOM scene handlers
    sceneCalls.length = 0;
    await Promise.all([
      controller.execute("click", { tabId: fleetRes.tabs[0].tabId, ref: "ref_1" }, { conversationId: CONV_A }),
      controller.execute("type", { tabId: fleetRes.tabs[1].tabId, ref: "ref_1", text: "Alex", clear: true }, { conversationId: CONV_A }),
      controller.execute("press_key", { tabId: fleetRes.tabs[2].tabId, key: "Enter" }, { conversationId: CONV_A }),
      controller.execute("scroll", { tabId: fleetRes.tabs[3].tabId, deltaY: 500 }, { conversationId: CONV_A }),
    ]);

    // Cross-origin OOPIF eval fallback when Page.getFrameTree omits isolated child renderer frames
    const oopifEval = await controller.execute(
      "eval",
      {
        tabId: 20,
        frameUrlIncludes: "greenhouse.io/embed",
        expression: "({ inOopif: true, sum: 20 + 22 })",
      },
      { conversationId: CONV_A }
    );
    assert.deepEqual(oopifEval.value, { inOopif: true, sum: 42 });
    assert.ok(sceneCalls.some((c) => c.tabId === fleetRes.tabs[0].tabId && c.type === "AG_SCENE_CLICK"));
    assert.ok(sceneCalls.some((c) => c.tabId === fleetRes.tabs[1].tabId && c.type === "AG_SCENE_TYPE"));
    assert.ok(sceneCalls.some((c) => c.tabId === fleetRes.tabs[2].tabId && c.type === "AG_SCENE_PRESS_KEY"));
    assert.ok(sceneCalls.some((c) => c.tabId === fleetRes.tabs[3].tabId && c.type === "AG_SCENE_SCROLL"));

    // Collapsed group auto-expansion + live `◉ ` group beacon + per-tab FIFO serialization ([cdp, eval, screenshot] must NOT race or cloak HUD mid-eval!)
    mockGroups.get(100).collapsed = true;
    const tab20Timeline = [];
    const origSendDbg = fakeDebuggerPool.send;
    fakeDebuggerPool.send = async (tid, method, params) => {
      if (tid === 20) {
        tab20Timeline.push(`dbg_start:${method}`);
        await new Promise((r) => setTimeout(r, 25));
        tab20Timeline.push(`dbg_end:${method}`);
        if (method === "Page.captureScreenshot") {
          return { data: "iVBORw0KGgo=" };
        }
        if (method === "Runtime.evaluate") {
          return { result: { value: { vw: 390 } } };
        }
      }
      return origSendDbg(tid, method, params);
    };
    sceneCalls.length = 0;
    await Promise.all([
      controller.execute(
        "cdp",
        {
          tabId: 20,
          method: "Emulation.setDeviceMetricsOverride",
          params: { width: 390, height: 844, deviceScaleFactor: 2, mobile: true },
        },
        { conversationId: CONV_A, conversationTitle: "Chat A" }
      ),
      controller.execute(
        "eval",
        { tabId: 20, expression: "({ vw: innerWidth })" },
        { conversationId: CONV_A, conversationTitle: "Chat A" }
      ),
      controller.execute(
        "screenshot",
        { tabId: 20, format: "png" },
        { conversationId: CONV_A, conversationTitle: "Chat A" }
      ),
    ]);
    fakeDebuggerPool.send = origSendDbg;

    assert.equal(mockGroups.get(100).collapsed, false, "Active work must auto-expand collapsed blue Tab Group");
    assert.equal(
      mockGroups.get(100).title,
      "◉ Chat A",
      "Active Tab Group chip must show live ◉ indicator while working"
    );
    assert.deepEqual(
      tab20Timeline,
      [
        "dbg_start:Emulation.setDeviceMetricsOverride",
        "dbg_end:Emulation.setDeviceMetricsOverride",
        "dbg_start:Runtime.evaluate",
        "dbg_end:Runtime.evaluate",
        "dbg_start:Page.captureScreenshot",
        "dbg_end:Page.captureScreenshot",
      ],
      "Same-tab [cdp, eval, screenshot] batch must execute strictly FIFO without racing"
    );
    assert.ok(
      sceneCalls.some(
        (c) =>
          c.tabId === 20 &&
          c.type === "AG_HUD_SET_ACTIVE"
      ),
      "HUD must activate visibly on cdp/eval/screenshot"
    );
    await controller.execute("detach", { tabId: 20 }, { conversationId: CONV_A });
    assert.equal(
      mockGroups.get(100).title,
      "◉ Chat A",
      "Group chip stays lit while sibling tabs in the same group still hold active HUD decay"
    );
    await controller.execute("detach", {}, { conversationId: CONV_A });
    assert.equal(
      mockGroups.get(100).title,
      "Chat A",
      "Conversation-wide detach must restore clean Tab Group chip title immediately"
    );

    // Pre-infobar coordinate drift regression test: active foreground click by ref must attach debugger BEFORE AG_SCENE_RESOLVE_POINT
    const infobarOrder = [];
    const origEnsureAttached = fakeDebuggerPool.ensureAttached;
    fakeDebuggerPool.attachedTabIds = [];
    fakeDebuggerPool.ensureAttached = async (tid) => {
      infobarOrder.push(`ensureAttached:${tid}`);
      if (!fakeDebuggerPool.attachedTabIds.includes(tid)) {
        fakeDebuggerPool.attachedTabIds.push(tid);
      }
    };
    mockTabs.get(20).active = true;
    sceneCalls.length = 0;
    await controller.execute("click", { tabId: 20, ref: "ref_1" }, { conversationId: CONV_A });
    const resolveIdx = sceneCalls.findIndex((c) => c.type === "AG_SCENE_RESOLVE_POINT");
    assert.deepEqual(infobarOrder, ["ensureAttached:20"], "Active foreground click must attach debugger once before resolving rect");
    assert.ok(resolveIdx >= 0, "AG_SCENE_RESOLVE_POINT must execute after debugger attach");

    // Background inactive tab click must NEVER attach debugger
    infobarOrder.length = 0;
    fakeDebuggerPool.attachedTabIds = [];
    mockTabs.get(20).active = false;
    await controller.execute("click", { tabId: 20, ref: "ref_1" }, { conversationId: CONV_A });
    assert.deepEqual(infobarOrder, [], "Background tab click must not attach debugger");
    fakeDebuggerPool.ensureAttached = origEnsureAttached;
    fakeDebuggerPool.attachedTabIds = [20];

    const hudSrc = fs.readFileSync(path.join(REPO_ROOT, "extension/content/hud.js"), "utf8");
    assert.equal(/mousemove/i.test(hudSrc), false);
    assert.ok(hudSrc.includes('matches(":hover")'));

    const hub = new SidePanelHub(async () => ({ ok: true }));
    let msgListener = null;
    let disconnectListener = null;
    const closedMessages = [];
    const fakePort = {
      name: PANEL_PORT_NAME,
      sender: {
        id: "eafjanjkfecnganeedkccdidbpbfojlb",
        url: "chrome-extension://eafjanjkfecnganeedkccdidbpbfojlb/sidepanel/sidepanel.html?tabId=20&windowId=1",
      },
      onMessage: { addListener(fn) { msgListener = fn; } },
      onDisconnect: { addListener(fn) { disconnectListener = fn; } },
      postMessage(m) {
        if (m?.type === "AG_PANEL_CLOSE") closedMessages.push(m);
      },
      disconnect() {},
    };
    connectListener(fakePort);
    msgListener({ type: "AG_PANEL_HELLO", windowId: 1, tabId: 20, visible: true });
    assert.equal(hub.toggleGroupedTabSync(20, 1), "closed");
    disconnectListener();
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(mockTabs.get(20).groupId, 100);
    assert.equal(coordinator.getBinding(100)?.conversationId, CONV_A);

    const coldCoordinator = new TabGroupCoordinator({
      settings: fakeSettings,
      injector,
      urlPolicy,
      onChange: () => {},
      onTabMembershipChanged: () => {},
    });
    mockGroups.set(777, { id: 777, windowId: 1, title: "Quarterly Billing ...", color: "blue", collapsed: false });
    mockTabs.set(77, { id: 77, windowId: 1, groupId: 777, index: 9, active: true, pinned: false, status: "complete", title: "Billing", url: "https://billing.example.com/", favIconUrl: "" });
    const recoveredBinding = await coldCoordinator.ensureGroupForGestureTab(77, async () => ({
      conversationId: "cccc1111-2222-3333-4444-555555555555",
      title: "Quarterly Billing Workflow",
      model: "gemini-pro",
    }));
    assert.equal(recoveredBinding?.conversationId, "cccc1111-2222-3333-4444-555555555555");

    const LIVE_UPGRADED = "dddd1111-2222-3333-4444-555555555555";
    await coldCoordinator.bindGroupToConversation(777, LIVE_UPGRADED, { model: "gemini-pro" });
    assert.equal(
      coldCoordinator.getBoundConversationIds().includes("cccc1111-2222-3333-4444-555555555555"),
      false
    );
    await coldCoordinator.handleConversationDeleted("cccc1111-2222-3333-4444-555555555555");
    assert.equal(mockTabs.get(77).groupId, 777);

    // Dead stored binding sharing a duplicate title ("Work Main") with a live group MUST NEVER steal the live group's conversationId
    const CONV_DEAD_DUP = "eeee1111-0000-4444-8888-000000000001";
    const CONV_LIVE_DUP = "ffff1111-0000-4444-8888-000000000002";
    mockGroups.set(888, { id: 888, windowId: 1, title: "Work Main", color: "blue", collapsed: false });
    mockTabs.set(88, { id: 88, windowId: 1, groupId: 888, index: 10, active: false, pinned: false, status: "complete", title: "Dashboard", url: "http://127.0.0.1:8080/", favIconUrl: "" });
    storageState.ag_group_bindings_v3 = [
      { groupId: 999111, windowId: 1, conversationId: CONV_DEAD_DUP, title: "Work Main", model: "", createdAt: 10 },
      { groupId: 888, windowId: 1, conversationId: CONV_LIVE_DUP, title: "Work Main", model: "", createdAt: 20 },
    ];
    const dupSafeCoordinator = new TabGroupCoordinator({
      settings: fakeSettings,
      injector,
      urlPolicy,
      onChange: () => {},
      onTabMembershipChanged: () => {},
    });
    await dupSafeCoordinator.reconcileAllTabs();
    assert.equal(
      dupSafeCoordinator.getBinding(888)?.conversationId,
      CONV_LIVE_DUP,
      "Closed group entry with duplicate title must never overwrite live group's conversationId"
    );
    assert.equal(await dupSafeCoordinator.getGroupIdForConversation(CONV_DEAD_DUP), null);
  }

  console.log("4. Testing McpStdioServer JSON-RPC 2.0 envelope & format parity...");
  {
    const written = [];
    const srv = new McpStdioServer(
      {
        async invoke(action, args) {
          if (action === "screenshot") {
            return { mimeType: args.format === "png" ? "image/png" : "image/jpeg", dataBase64: "iVBORw0KGgo=" };
          }
          return { ok: true };
        },
        close() {},
      },
      TOOL_DEFINITIONS
    );
    srv._writeRpc = (msg) => written.push(msg);

    srv._onStdinChunk(JSON.stringify({ id: 99, method: "ping" }) + "\n");
    assert.equal(written.at(-1)?.error?.code, -32600);

    written.length = 0;
    await srv._dispatchRpc({
      jsonrpc: "2.0",
      id: 101,
      method: "tools/call",
      params: {
        name: "chrome_screenshot",
        arguments: { tabId: 20, format: "png", savePath: path.join(os.tmpdir(), "mismatch.jpg") },
      },
    });
    assert.equal(written.at(-1)?.result?.isError, true);
    assert.match(written.at(-1)?.result?.content?.[0]?.text || "", /does not match savePath/);

    const validPngPath = path.join(os.tmpdir(), `ag_shot_${process.pid}.png`);
    try {
      written.length = 0;
      await srv._dispatchRpc({
        jsonrpc: "2.0",
        id: 102,
        method: "tools/call",
        params: {
          name: "chrome_screenshot",
          arguments: { tabId: 20, format: "png", savePath: validPngPath },
        },
      });
      const savedBlocks = written.at(-1)?.result?.content || [];
      assert.equal(savedBlocks.length, 1);
      assert.equal(savedBlocks[0]?.type, "text");
      assert.match(savedBlocks[0]?.text || "", /Saved screenshot to /);

      written.length = 0;
      await srv._dispatchRpc({
        jsonrpc: "2.0",
        id: 103,
        method: "tools/call",
        params: { name: "chrome_screenshot", arguments: { tabId: 20 } },
      });
      const inlineBlocks = written.at(-1)?.result?.content || [];
      assert.equal(inlineBlocks[0]?.type, "image");
    } finally {
      try {
        fs.unlinkSync(validPngPath);
      } catch {}
    }

    // Backward-compatible chrome_open_tabs fan-out when live extension Service Worker has not reloaded yet
    written.length = 0;
    const legacySrv = new McpStdioServer(
      {
        async invoke(action, args) {
          if (action === "open_tabs") {
            throw new Error("Unsupported browser action: open_tabs");
          }
          if (action === "open_tab") {
            return { tabId: args.url.endsWith("1") ? 101 : 102, url: args.url };
          }
          return { ok: true };
        },
        close() {},
      },
      TOOL_DEFINITIONS
    );
    legacySrv._writeRpc = (msg) => written.push(msg);
    await legacySrv._dispatchRpc({
      jsonrpc: "2.0",
      id: 105,
      method: "tools/call",
      params: {
        name: "chrome_open_tabs",
        arguments: { urls: ["https://jobs.example.com/1", "https://jobs.example.com/2"] },
      },
    });
    const fallbackFleet = JSON.parse(written.at(-1)?.result?.content?.[0]?.text || "{}");
    assert.equal(fallbackFleet.count, 2);
    assert.deepEqual(
      fallbackFleet.tabs.map((t) => t.tabId),
      [101, 102]
    );
  }

  console.log("5. Testing UploadFileGuard & chrome_upload_file (DOM, Shadow DOM, and Detached Picker Interception)...");
  {
    assert.equal(TOOL_DEFINITIONS.length, 26, "Expected 26 MCP tools including chrome_upload_file");
    const uploadTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-upload-test-"));
    try {
      const validDocx = path.join(uploadTmp, "Alex Resume Clean.docx");
      const docxBytes = Buffer.from("PK\x03\x04mock-docx-payload-2026-11-24");
      fs.writeFileSync(validDocx, docxBytes);

      const dotEnv = path.join(uploadTmp, ".env");
      fs.writeFileSync(dotEnv, "SECRET=1");

      const dotDir = path.join(uploadTmp, ".git");
      fs.mkdirSync(dotDir);
      const gitCfg = path.join(dotDir, "config");
      fs.writeFileSync(gitCfg, "[core]");

      const badExe = path.join(uploadTmp, "payload.exe");
      fs.writeFileSync(badExe, "MZ");

      const badPem = path.join(uploadTmp, "private.pem");
      fs.writeFileSync(badPem, "-----BEGIN PRIVATE KEY-----");

      const emptyFile = path.join(uploadTmp, "empty.pdf");
      fs.writeFileSync(emptyFile, "");

      const heicFile = path.join(uploadTmp, "photo.heic");
      fs.writeFileSync(heicFile, "ftypheic-mock");

      expectThrows(
        () => UploadFileGuard.readSafeForUpload(dotEnv, ScreenshotFileGuard.BLOCKED_ROOTS),
        /dotfile|dot-directory/,
        "Block .env upload"
      );
      expectThrows(
        () => UploadFileGuard.readSafeForUpload(gitCfg, ScreenshotFileGuard.BLOCKED_ROOTS),
        /dotfile|dot-directory/,
        "Block .git/config upload"
      );
      expectThrows(
        () =>
          UploadFileGuard.readSafeForUpload(
            path.join(os.homedir(), ".ssh", "id_ed25519"),
            ScreenshotFileGuard.BLOCKED_ROOTS
          ),
        /protected directory|dot-directory/,
        "Block ~/.ssh/id_ed25519 upload"
      );
      expectThrows(
        () => UploadFileGuard.readSafeForUpload(badExe, ScreenshotFileGuard.BLOCKED_ROOTS),
        /blocked executable/,
        "Block .exe upload"
      );
      expectThrows(
        () => UploadFileGuard.readSafeForUpload(badPem, ScreenshotFileGuard.BLOCKED_ROOTS),
        /blocked executable or key/,
        "Block .pem upload"
      );
      expectThrows(
        () => UploadFileGuard.readSafeForUpload(emptyFile, ScreenshotFileGuard.BLOCKED_ROOTS),
        /empty 0-byte/,
        "Block 0-byte upload"
      );

      const symLinkDocx = path.join(uploadTmp, "symlink.docx");
      let symCreated = false;
      try {
        fs.symlinkSync(validDocx, symLinkDocx);
        symCreated = true;
      } catch (err) {
        if (process.platform !== "win32" || err.code !== "EPERM") throw err;
      }
      if (symCreated) {
        expectThrows(
          () => UploadFileGuard.readSafeForUpload(symLinkDocx, ScreenshotFileGuard.BLOCKED_ROOTS),
          /symbolic link/,
          "Block symlink upload"
        );
      }

      const loadedDocx = UploadFileGuard.readSafeForUpload(validDocx, ScreenshotFileGuard.BLOCKED_ROOTS);
      assert.equal(loadedDocx.fileName, "Alex Resume Clean.docx");
      assert.equal(
        loadedDocx.mimeType,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
      );
      assert.equal(loadedDocx.sizeBytes, docxBytes.length);

      const loadedHeic = UploadFileGuard.readSafeForUpload(heicFile, ScreenshotFileGuard.BLOCKED_ROOTS);
      assert.equal(loadedHeic.mimeType, "image/heic");

      // Mock browser globals to test all 3 DOM upload modes (direct DOM, open Shadow DOM, detached click interception)
      class MockInputElement {
        constructor(type = "file", id = "", name = "") {
          this.tagName = "INPUT";
          this.type = type;
          this.id = id;
          this.name = name;
          this.disabled = false;
          this.files = null;
          this.events = [];
          this._listeners = new Map();
          this._valueTracker = { resetCalled: false, setValue() { this.resetCalled = true; } };
        }
        click() {
          throw new Error("OS native file picker MUST NEVER open!");
        }
        addEventListener(type, fn) {
          this._listeners.set(type, fn);
        }
        dispatchEvent(ev) {
          this.events.push(ev.type);
          const fn = this._listeners.get(ev.type);
          if (fn) fn(ev);
          return true;
        }
      }

      class MockDataTransfer {
        constructor() {
          const list = [];
          this.files = list;
          this.items = {
            add(f) {
              list.push(f);
            },
          };
        }
      }

      const prevGlobals = {
        window: globalThis.window,
        document: globalThis.document,
        HTMLInputElement: globalThis.HTMLInputElement,
        DataTransfer: globalThis.DataTransfer,
      };

      try {
        globalThis.HTMLInputElement = MockInputElement;
        globalThis.DataTransfer = MockDataTransfer;

        // Mode A: Direct <input type="file"> + open Shadow DOM <input type="file">
        const shadowFileInput = new MockInputElement("file", "spl-dropzone-file-input-1", "resume");
        const shadowHost = {
          shadowRoot: {
            querySelectorAll(sel) {
              return sel === 'input[type="file"]' || sel === "#spl-dropzone-file-input-1"
                ? [shadowFileInput]
                : [];
            },
          },
        };
        globalThis.window = {};
        globalThis.document = {
          querySelectorAll(sel) {
            if (sel === "*") return [shadowHost];
            return [];
          },
        };

        const shadowExpr = UploadFileGuard.buildApplyExpression({
          inlineBase64: loadedDocx.base64Data,
          fileName: loadedDocx.fileName,
          mimeType: loadedDocx.mimeType,
        });
        const shadowRes = await (0, eval)(shadowExpr);
        assert.equal(shadowRes.uploaded, true);
        assert.equal(shadowRes.mode, "direct_input");
        assert.equal(shadowRes.targetId, "spl-dropzone-file-input-1");
        assert.equal(shadowFileInput.files.length, 1);
        assert.equal(shadowFileInput.files[0].name, "Alex Resume Clean.docx");
        assert.equal(shadowFileInput.files[0].size, docxBytes.length);
        assert.equal(shadowFileInput._valueTracker.resetCalled, true);
        assert.deepEqual(shadowFileInput.events, ["input", "change"]);

        // Mode B: Detached <input type="file"> created inside "Upload resume" click handler (LinkedIn Easy Apply SDUI)
        let detachedChangedFile = null;
        const uploadResumeBtn = {
          tagName: "BUTTON",
          id: "li-upload-resume-btn",
          innerText: "Upload resume",
          getAttribute: () => "Upload resume button",
          click() {
            const detached = new MockInputElement("file", "detached-sdui-file", "file");
            detached.addEventListener("change", () => {
              detachedChangedFile = detached.files?.[0] || null;
            });
            detached.click();
          },
        };
        const modalDialog = {
          querySelectorAll(sel) {
            if (sel === 'button, [role="button"], label, a') return [uploadResumeBtn];
            return [];
          },
        };
        globalThis.document = {
          querySelectorAll(sel) {
            if (sel === '[role="dialog"], [aria-modal="true"], dialog[open]') return [modalDialog];
            return [];
          },
        };

        const detachedExpr = UploadFileGuard.buildApplyExpression({
          inlineBase64: loadedDocx.base64Data,
          fileName: loadedDocx.fileName,
          mimeType: loadedDocx.mimeType,
        });
        const detachedRes = await (0, eval)(detachedExpr);
        assert.equal(detachedRes.uploaded, true);
        assert.equal(detachedRes.mode, "intercepted_input_click");
        assert.ok(detachedChangedFile, "Detached input change listener must receive uploaded file");
        assert.equal(detachedChangedFile.name, "Alex Resume Clean.docx");
        // Prototype click must be restored cleanly after upload
        expectThrows(() => new MockInputElement("file").click(), /MUST NEVER open/, "Prototype click restored");

        // Mode C: End-to-end McpStdioServer tools/call + multi-chunk staging over PersistentBridgeClient
        const directPageInput = new MockInputElement("file", "greenhouse-resume", "resume");
        globalThis.document = {
          querySelectorAll(sel) {
            if (sel === 'input[type="file"]') return [directPageInput];
            return [];
          },
        };

        const origChunkMax = UploadFileGuard.MAX_CHUNK_BASE64_CHARS;
        UploadFileGuard.MAX_CHUNK_BASE64_CHARS = 12;
        const evalCalls = [];
        const rpcOut = [];
        const uploadSrv = new McpStdioServer(
          {
            async invoke(action, args) {
              assert.equal(action, "eval");
              evalCalls.push(args);
              const val = await (0, eval)(args.expression);
              return { value: val };
            },
            close() {},
          },
          TOOL_DEFINITIONS
        );
        uploadSrv._writeRpc = (m) => rpcOut.push(m);

        try {
          await uploadSrv._dispatchRpc({
            jsonrpc: "2.0",
            id: 202,
            method: "tools/call",
            params: {
              name: "chrome_upload_file",
              arguments: { tabId: 20, filePath: validDocx },
            },
          });
        } finally {
          UploadFileGuard.MAX_CHUNK_BASE64_CHARS = origChunkMax;
        }

        assert.ok(evalCalls.length >= 3, "Chunked upload must stage multiple slices before final apply");
        const parsedReply = JSON.parse(rpcOut.at(-1)?.result?.content?.[0]?.text || "{}");
        assert.equal(parsedReply.uploaded, true);
        assert.equal(parsedReply.targetId, "greenhouse-resume");
        assert.equal(directPageInput.files[0].size, docxBytes.length);
        assert.equal(globalThis.window.__agUploadStaging?.size ?? 0, 0, "Staging map must be emptied after apply");
      } finally {
        globalThis.window = prevGlobals.window;
        globalThis.document = prevGlobals.document;
        globalThis.HTMLInputElement = prevGlobals.HTMLInputElement;
        globalThis.DataTransfer = prevGlobals.DataTransfer;
      }
    } finally {
      fs.rmSync(uploadTmp, { recursive: true, force: true });
    }
  }

  console.log("6. Testing SceneGraph Shadow DOM <slot> labels & opacity:0 custom radio/checkbox controls...");
  {
    const vm = await import("node:vm");
    class FakeNode {
      constructor() {
        this.childNodes = [];
        this.children = [];
        this.parentElement = null;
        this._rootNode = null;
      }
      getRootNode() {
        return this._rootNode || fakeDoc;
      }
    }
    class FakeText extends FakeNode {
      constructor(text) {
        super();
        this.nodeType = 3;
        this.textContent = text;
      }
    }
    class FakeElement extends FakeNode {
      constructor(tag, attrs = {}, rect = { left: 10, top: 10, width: 64, height: 36 }, style = {}) {
        super();
        this.nodeType = 1;
        this.tagName = tag.toUpperCase();
        this._attrs = new Map(Object.entries(attrs));
        this.id = attrs.id || "";
        this._rect = { ...rect, right: rect.left + rect.width, bottom: rect.top + rect.height };
        this._style = { display: "block", visibility: "visible", opacity: "1", ...style };
        this.shadowRoot = null;
        this.isConnected = true;
      }
      getAttribute(k) { return this._attrs.has(k) ? String(this._attrs.get(k)) : null; }
      hasAttribute(k) { return this._attrs.has(k); }
      getBoundingClientRect() { return this._rect; }
      closest() { return null; }
      get textContent() {
        return this.childNodes.map((c) => c.textContent || "").join("");
      }
      querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => {
          for (const ch of n.children || []) {
            if (sel === "slot" && ch instanceof FakeSlot) out.push(ch);
            walk(ch);
          }
        };
        walk(this);
        return out;
      }
      append(...nodes) {
        for (const n of nodes) {
          n.parentElement = this;
          n._rootNode = this._rootNode;
          this.childNodes.push(n);
          if (n instanceof FakeElement) this.children.push(n);
        }
      }
    }
    class FakeHTMLElement extends FakeElement {}
    class FakeInput extends FakeHTMLElement {
      constructor(attrs, rect, style) {
        super("input", attrs, rect, style);
        this.type = attrs.type || "text";
        this.value = attrs.value ?? "on";
        this.checked = Boolean(attrs.checked);
      }
    }
    class FakeSlot extends FakeHTMLElement {
      constructor(assigned) {
        super("slot", {}, { left: 0, top: 0, width: 0, height: 0 }, { display: "contents" });
        this._assigned = assigned;
      }
      assignedNodes() { return this._assigned; }
    }
    class FakeShadowRoot {
      constructor(host) {
        this.mode = "open";
        this.host = host;
        this.children = [];
      }
      querySelector() { return null; }
      elementFromPoint() { return this.children[0] || null; }
    }

    const fakeBody = new FakeHTMLElement("body", {}, { left: 0, top: 0, width: 1440, height: 900 });
    const mdRadio = new FakeHTMLElement("md-radio", { id: "h100-opt" }, { left: 630, top: 308, width: 20, height: 20 });
    const radioSr = new FakeShadowRoot(mdRadio);
    const hiddenRadio = new FakeInput(
      { type: "radio", checked: true },
      { left: 630, top: 308, width: 1, height: 1 },
      { opacity: "0" }
    );
    hiddenRadio._rootNode = radioSr;
    radioSr.children.push(hiddenRadio);
    mdRadio.shadowRoot = radioSr;
    const radioLabel = new FakeHTMLElement("label", { for: "h100-opt" }, { left: 660, top: 308, width: 90, height: 20 });
    radioLabel.append(new FakeText("H100 GPU"));

    const saveText = new FakeText("Save");
    const mdBtn = new FakeHTMLElement("md-filled-button", {}, { left: 948, top: 608, width: 64, height: 36 });
    mdBtn.append(saveText);
    const btnSr = new FakeShadowRoot(mdBtn);
    const innerBtn = new FakeHTMLElement("button", { id: "button" }, { left: 948, top: 608, width: 64, height: 36 });
    innerBtn._rootNode = btnSr;
    const slotEl = new FakeSlot([saveText]);
    slotEl._rootNode = btnSr;
    innerBtn.append(slotEl);
    btnSr.children.push(innerBtn);
    mdBtn.shadowRoot = btnSr;

    fakeBody.append(mdRadio, radioLabel, mdBtn);
    const fakeDoc = {
      body: fakeBody,
      documentElement: fakeBody,
      title: "Runtime Dialog",
      hidden: false,
      querySelector(sel) {
        if (sel === 'label[for="h100-opt"]') return radioLabel;
        return null;
      },
      elementFromPoint(x) { return x < 800 ? mdRadio : mdBtn; },
    };

    const sceneCode = fs.readFileSync(path.join(REPO_ROOT, "extension/content/scene-graph.js"), "utf8");
    const symKey = Symbol.for("com.antigravity.content.sceneGraph.v2");
    const ctx = vm.createContext({
      Symbol,
      WeakRef,
      WeakMap,
      Map,
      Set,
      Element: FakeElement,
      HTMLElement: FakeHTMLElement,
      HTMLInputElement: FakeInput,
      HTMLTextAreaElement: class extends FakeHTMLElement {},
      HTMLSelectElement: class extends FakeHTMLElement {},
      HTMLLabelElement: class extends FakeHTMLElement {},
      HTMLSlotElement: FakeSlot,
      HTMLButtonElement: class extends FakeHTMLElement {},
      HTMLAnchorElement: class extends FakeHTMLElement {},
      HTMLIFrameElement: class extends FakeHTMLElement {},
      SVGElement: class extends FakeElement {},
      ShadowRoot: FakeShadowRoot,
      Document: Object,
      Node: { TEXT_NODE: 3 },
      CSS: { escape: (s) => String(s) },
      getComputedStyle: (el) => el._style,
      document: fakeDoc,
      location: { href: "https://console.example.com/" },
      innerWidth: 1440,
      innerHeight: 900,
      chrome: { runtime: { id: "ext1", onMessage: { addListener() {}, removeListener() {} } } },
    });
    vm.runInContext(sceneCode, ctx);
    const sceneEngine = vm.runInContext("globalThis[Symbol.for('com.antigravity.content.sceneGraph.v2')]", ctx);

    const snap = sceneEngine.snapshot({ filter: "interactive" });
    assert.match(snap.tree, /radio "H100 GPU" \[ref_\d+\] \(checked\)/, "Shadow DOM opacity:0 radio must appear with host label");
    assert.match(snap.tree, /button "Save" \[ref_\d+\]/, "Shadow DOM <slot> button must expose projected 'Save' label");

    const foundSave = sceneEngine.query({ query: "Save", role: "button" });
    assert.equal(foundSave.matches.length, 1);
    assert.equal(foundSave.matches[0].label, "Save");

    const foundRadio = sceneEngine.query({ query: "H100 GPU", role: "radio" });
    assert.equal(foundRadio.matches.length, 1);
    const radioPt = sceneEngine.resolvePoint({ ref: foundRadio.matches[0].ref });
    assert.equal(radioPt.width, 20, "Visually-hidden radio must resolve Shadow host's 20x20 bounding box");
    assert.equal(radioPt.height, 20);
  }

  console.log("7. Testing Stop cancellation across queued tab mutex & Side Panel default-model invariants...");
  {
    const panelSrc = fs.readFileSync(path.join(REPO_ROOT, "extension/sidepanel/sidepanel.js"), "utf8");
    const mainSrc = fs.readFileSync(path.join(REPO_ROOT, "extension/background/main.js"), "utf8");

    assert.equal(
      panelSrc.includes("famObj.variants[famObj.variants.length - 1]"),
      false,
      "_selectFamily must NEVER fall back to variants[last] (XHigh)"
    );
    assert.ok(
      panelSrc.includes('remove(["preferredModelId", "familyVariantsMap"])'),
      "Side Panel init() must purge legacy auto-saved preferredModelId pollution"
    );
    const loadBootMatch = panelSrc.match(/async loadBootstrap[\s\S]*?\n  \}/);
    assert.ok(loadBootMatch, "loadBootstrap method must exist");
    assert.equal(
      loadBootMatch[0].includes("_persistModelChoice"),
      false,
      "loadBootstrap must NEVER auto-persist server default models into chrome.storage.local"
    );
    assert.ok(
      panelSrc.includes('this._rpc("ag_stop_conversation"') &&
        mainSrc.includes('callHost("ag_stop_conversation"'),
      "Stop button must invoke ag_stop_conversation end-to-end"
    );
    assert.equal(
      panelSrc.includes("if (this._conversationId) return;"),
      false,
      "Model and Effort pickers must NEVER be locked inside an existing conversation"
    );
    assert.equal(
      panelSrc.includes("Model is fixed once conversation starts"),
      false,
      "Legacy model-lock tooltip must be completely removed"
    );

    // Verify queued per-tab mutex actions abort immediately when stopAll() fires
    let secondActionRan = false;
    let releaseFirst = null;
    const stopController = new BrowserActionController({
      settings: { snapshot: () => ({ autoDetachDebugger: true }) },
      urlPolicy: new UrlAccessPolicy(),
      injector: { async ensureReady() { return true; } },
      tabGroups: {
        async listGroupedTabsSummary() { return { groups: [], tabs: [{ tabId: 20 }] }; },
        async assertTabInGroup() { return { groupId: 100, conversationId: "aaaa1111-2222-3333-4444-555555555555" }; },
        async isTabInAnyGroup() { return true; },
        async markTabWorking() {},
        async clearConversationWorking() {},
      },
      debuggerPool: {
        attachedTabIds: [20],
        openDialogs: [],
        async send(_tid, method) {
          if (method === "Runtime.evaluate") {
            await new Promise((r) => { releaseFirst = r; });
            return { result: { value: 1 } };
          }
          secondActionRan = true;
          return {};
        },
        async detachAll() { return [20]; },
      },
      journal: { record() {} },
      onStateChange: () => {},
    });

    const p1 = stopController.execute(
      "eval",
      { tabId: 20, expression: "1" },
      { conversationId: "aaaa1111-2222-3333-4444-555555555555" }
    );
    const p2 = stopController.execute(
      "cdp",
      { tabId: 20, method: "Page.getLayoutMetrics", params: {} },
      { conversationId: "aaaa1111-2222-3333-4444-555555555555" }
    );
    await new Promise((r) => setTimeout(r, 25));
    await stopController.stopAll("User clicked Stop");
    releaseFirst?.();
    await p1;
    await expectRejects(() => p2, /CANCELLED|cancelled by Stop/, "Queued tab action must abort immediately on Stop");
    assert.equal(secondActionRan, false, "Queued action after Stop must never dispatch CDP commands");

    // Verify DebuggerSessionPool preserves Emulation.setDeviceMetricsOverride across multi-turn pauses & external re-attaches
    let onDetachCb = null;
    const sentCdp = [];
    const origChrome = globalThis.chrome;
    globalThis.chrome = {
      debugger: {
        onDetach: { addListener(fn) { onDetachCb = fn; } },
        onEvent: { addListener() {} },
        async attach() {},
        async detach() {},
        async sendCommand(target, method, cdpParams) {
          sentCdp.push({ tabId: target.tabId, method, params: cdpParams });
          return { data: "iVBORw0KGgo=" };
        },
      },
      tabs: { onRemoved: { addListener() {} } },
    };
    try {
      const emuPool = new DebuggerSessionPool({
        settings: { snapshot: () => ({ autoDetachDebugger: true }) },
        isBusy: () => false,
        onChange: () => {},
        isTabAllowed: async () => true,
      });
      await emuPool.send(42, "Emulation.setDeviceMetricsOverride", {
        width: 390,
        height: 844,
        deviceScaleFactor: 2,
        mobile: true,
      });
      assert.equal(emuPool.hasActiveEmulation(42), true, "Mobile viewport override must mark active emulation");
      onDetachCb?.({ tabId: 42 });
      sentCdp.length = 0;
      await emuPool.send(42, "Page.captureScreenshot", { format: "png" });
      const emuIdx = sentCdp.findIndex((c) => c.method === "Emulation.setDeviceMetricsOverride");
      const shotIdx = sentCdp.findIndex((c) => c.method === "Page.captureScreenshot");
      assert.ok(emuIdx >= 0 && emuIdx < shotIdx, "Re-attach must restore 390x844 mobile viewport BEFORE screenshot");
      assert.equal(sentCdp[emuIdx].params.width, 390);
      await emuPool.send(42, "Emulation.clearDeviceMetricsOverride", {});
      assert.equal(emuPool.hasActiveEmulation(42), false, "clearDeviceMetricsOverride must release emulation lease");
      await emuPool.detach(42);
    } finally {
      globalThis.chrome = origChrome;
    }

    // Verify EphemeralScreenshotReaper auto-cleans stale scratch/ephemeral screenshots while preserving fresh, Markdown-embedded, .user_uploaded, and user-folder saves
    const reaperRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ag-reaper-test-"));
    try {
      const fakeBrain = path.join(reaperRoot, "brain");
      const ledgerPath = path.join(reaperRoot, "ephemeral-screenshots.json");
      const userDesk = path.join(reaperRoot, "Desktop");
      const staleCid = "11111111-2222-3333-4444-555555555555";
      const activeCid = "22222222-2222-3333-4444-555555555555";
      const staleConv = path.join(fakeBrain, staleCid);
      const activeConv = path.join(fakeBrain, activeCid);
      for (const d of [
        path.join(staleConv, "scratch", "sub"),
        path.join(staleConv, ".user_uploaded"),
        path.join(staleConv, ".system_generated", "logs"),
        path.join(activeConv, "scratch"),
        path.join(activeConv, ".system_generated", "logs"),
        userDesk,
      ]) {
        fs.mkdirSync(d, { recursive: true });
      }
      const nowMs = Date.now();
      const oldSec = (nowMs - 2 * 3600 * 1000) / 1000;
      const staleTx = path.join(staleConv, ".system_generated", "logs", "transcript.jsonl");
      const activeTx = path.join(activeConv, ".system_generated", "logs", "transcript.jsonl");
      fs.writeFileSync(staleTx, "{}\n");
      fs.utimesSync(staleTx, oldSec, oldSec);
      fs.writeFileSync(activeTx, "{}\n");

      const opts = { brainDir: fakeBrain, ledgerPath, tmpRoots: [path.join(reaperRoot, "tmp").toLowerCase()], nowMs };
      const staleScratchShot = ScreenshotFileGuard.writeSafe(
        path.join(staleConv, "scratch", "sub", "gabriela.jpg"),
        "iVBORw0KGgo=",
        opts
      );
      const staleTopQa = ScreenshotFileGuard.writeSafe(
        path.join(staleConv, "qa_1440.png"),
        "iVBORw0KGgo=",
        opts
      );
      const embeddedArtifactImg = ScreenshotFileGuard.writeSafe(
        path.join(staleConv, "architecture.png"),
        "iVBORw0KGgo=",
        opts
      );
      const activeScratchShot = ScreenshotFileGuard.writeSafe(
        path.join(activeConv, "scratch", "inflight.png"),
        "iVBORw0KGgo=",
        opts
      );
      const userDesktopSave = ScreenshotFileGuard.writeSafe(
        path.join(userDesk, "my_receipt.png"),
        "iVBORw0KGgo=",
        opts
      );
      const userUploadedImg = path.join(staleConv, ".user_uploaded", "media_1.png");
      fs.writeFileSync(userUploadedImg, "user");
      const urlEncodedArtifactImg = ScreenshotFileGuard.writeSafe(
        path.join(staleConv, "scratch", "Architecture Overview.png"),
        "iVBORw0KGgo=",
        opts
      );
      const replyCitedScratchImg = ScreenshotFileGuard.writeSafe(
        path.join(staleConv, "scratch", "delivered_receipt.png"),
        "iVBORw0KGgo=",
        opts
      );
      // Post-write directory-swap TOCTOU symlink simulation in tmp
      const swapDir = path.join(reaperRoot, "tmp", "swap_sub");
      fs.mkdirSync(swapDir, { recursive: true });
      const swappedLedgerTarget = ScreenshotFileGuard.writeSafe(
        path.join(swapDir, "victim.png"),
        "iVBORw0KGgo=",
        opts
      );
      const outsideVictim = path.join(userDesk, "victim.png");
      fs.writeFileSync(outsideVictim, "precious");
      fs.rmSync(swapDir, { recursive: true, force: true });
      fs.symlinkSync(userDesk, swapDir);

      fs.writeFileSync(
        path.join(staleConv, "summary.md"),
        "![Arch](./architecture.png)\n![Overview](scratch/Architecture%20Overview.png)\n"
      );
      fs.writeFileSync(
        staleTx,
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: `Saved receipt at [delivered_receipt.png](file://${replyCitedScratchImg}).`,
        }) + "\n"
      );
      fs.utimesSync(staleTx, oldSec, oldSec);

      for (const f of [
        staleScratchShot,
        staleTopQa,
        embeddedArtifactImg,
        urlEncodedArtifactImg,
        replyCitedScratchImg,
        activeScratchShot,
        userDesktopSave,
        outsideVictim,
        userUploadedImg,
      ]) {
        fs.utimesSync(f, oldSec, oldSec);
      }

      const removed = EphemeralScreenshotReaper.sweepStale({ ...opts, force: true });
      assert.equal(removed, 2, "Must reap only stale unreferenced scratch and top-level QA captures");
      assert.equal(fs.existsSync(staleScratchShot), false, "Stale scratch/sub/gabriela.jpg must be deleted");
      assert.equal(fs.existsSync(staleTopQa), false, "Stale unreferenced top-level qa_1440.png must be deleted");
      assert.equal(fs.existsSync(embeddedArtifactImg), true, "Markdown-referenced artifact image must be preserved");
      assert.equal(fs.existsSync(urlEncodedArtifactImg), true, "URL-encoded Markdown artifact image must be preserved");
      assert.equal(fs.existsSync(replyCitedScratchImg), true, "Reply-cited scratch screenshot must be preserved across TTL");
      assert.equal(fs.existsSync(outsideVictim), true, "Post-write symlink directory swap must NEVER delete outside file");
      assert.equal(fs.existsSync(activeScratchShot), true, "Active conversation scratch screenshot must be preserved");
      assert.equal(fs.existsSync(userDesktopSave), true, "User Desktop screenshot must NEVER be auto-deleted");
      assert.equal(fs.existsSync(userUploadedImg), true, ".user_uploaded attachment must NEVER be touched");
    } finally {
      fs.rmSync(reaperRoot, { recursive: true, force: true });
    }
  }

  console.log("8. Testing EvalScriptGuard (expressionFile) & ScreenshotFileGuard WxH receipts...");
  {
    const makePngBase64 = (width, height) => {
      const buf = Buffer.alloc(33);
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
      buf.writeUInt32BE(13, 8);
      buf.write("IHDR", 12, "ascii");
      buf.writeUInt32BE(width, 16);
      buf.writeUInt32BE(height, 20);
      buf[24] = 8;
      buf[25] = 6;
      return buf.toString("base64");
    };

    const makeJpegBase64 = (width, height, sofMarker = 0xc0) => {
      // SOI (FF D8) + APP0 (FF E0, len=16) + fill FF + SOF (FF C0/C2, len=11) + EOI (FF D9)
      const buf = Buffer.alloc(34);
      buf[0] = 0xff;
      buf[1] = 0xd8;
      buf[2] = 0xff;
      buf[3] = 0xe0;
      buf.writeUInt16BE(16, 4);
      buf.write("JFIF\0", 6, "ascii");
      buf[20] = 0xff;
      buf[21] = 0xff;
      buf[22] = sofMarker;
      buf.writeUInt16BE(11, 23);
      buf[25] = 8;
      buf.writeUInt16BE(height, 26);
      buf.writeUInt16BE(width, 28);
      buf[30] = 3;
      buf[32] = 0xff;
      buf[33] = 0xd9;
      return buf.toString("base64");
    };

    assert.deepEqual(
      ScreenshotFileGuard.extractBase64Dimensions(makePngBase64(2880, 1800), "png"),
      { width: 2880, height: 1800 }
    );
    assert.deepEqual(
      ScreenshotFileGuard.extractBase64Dimensions(makeJpegBase64(780, 1688, 0xc2), "jpeg"),
      { width: 780, height: 1688 }
    );
    assert.equal(ScreenshotFileGuard.extractBase64Dimensions("iVBORw0KGgo=", "png"), null);

    // Scoped ~/.gemini/config/plugins exception vs blocked ~/.gemini/config & ~/.gemini/chrome-bridge
    EvalScriptGuard._assertAllowedEvalPath(
      path.join(
        os.homedir(),
        ".gemini",
        "config",
        "plugins",
        "senior-standards",
        "skills",
        "product-ui-ux-qa",
        "scripts",
        "audit_dom_geometry.js"
      )
    );
    expectThrows(
      () => EvalScriptGuard._assertAllowedEvalPath(path.join(os.homedir(), ".gemini", "config", "secret.js")),
      /protected directory/,
      "Block ~/.gemini/config outside plugins"
    );
    expectThrows(
      () => EvalScriptGuard._assertAllowedEvalPath(path.join(os.homedir(), ".gemini", "chrome-bridge", "evil.js")),
      /protected directory/,
      "Block ~/.gemini/chrome-bridge"
    );

    const evalTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-eval-guard-"));
    try {
      const validJs = path.join(evalTmp, "geometry_probe.js");
      const validMjs = path.join(evalTmp, "helper_probe.MJS");
      const nonJsTxt = path.join(evalTmp, "notes.txt");
      const emptyJs = path.join(evalTmp, "empty.js");
      const hugeJs = path.join(evalTmp, "oversized.js");

      fs.writeFileSync(validJs, "(() => ({ ok: true, vw: 1440 }))()");
      fs.writeFileSync(validMjs, "\uFEFF(() => ({ mjs: true }))()");
      fs.writeFileSync(nonJsTxt, "(() => 1)()");
      fs.writeFileSync(emptyJs, "");
      fs.writeFileSync(hugeJs, "a".repeat(520 * 1024));

      const resolvedMjs = EvalScriptGuard.resolveEvalExpression({
        tabId: 20,
        expressionFile: validMjs,
        awaitPromise: true,
      });
      assert.equal("expressionFile" in resolvedMjs, false, "expressionFile must be stripped before bridge invoke");
      assert.equal(resolvedMjs.expression, "(() => ({ mjs: true }))()");

      // End-to-end McpStdioServer tools/call for chrome_eval(expressionFile) + chrome_screenshot(savePath) WxH
      const bridgeCalls = [];
      const rpcReplies = [];
      const realPng2x = makePngBase64(2880, 1800);
      const realJpgMobile = makeJpegBase64(780, 3240, 0xc0);
      const evalShotSrv = new McpStdioServer(
        {
          async invoke(action, args, _timeoutMs, meta) {
            bridgeCalls.push({ action, args, meta });
            if (action === "eval") {
              return { value: (0, eval)(args.expression) };
            }
            if (action === "screenshot") {
              return args.format === "png"
                ? { mimeType: "image/png", dataBase64: realPng2x }
                : { mimeType: "image/jpeg", dataBase64: realJpgMobile };
            }
            return { ok: true };
          },
          close() {},
        },
        TOOL_DEFINITIONS
      );
      evalShotSrv._writeRpc = (m) => rpcReplies.push(m);

      await evalShotSrv._dispatchRpc({
        jsonrpc: "2.0",
        id: 301,
        method: "tools/call",
        params: {
          name: "chrome_eval",
          arguments: { tabId: 20, expressionFile: validJs, awaitPromise: true },
        },
      });
      assert.equal(rpcReplies.at(-1)?.result?.isError, undefined);
      assert.match(rpcReplies.at(-1)?.result?.content?.[0]?.text || "", /"vw": 1440/);
      assert.equal(bridgeCalls.at(-1)?.action, "eval");
      assert.equal("expressionFile" in bridgeCalls.at(-1).args, false);
      assert.equal(bridgeCalls.at(-1)?.meta?.mcpToolArgs?.expressionFile, validJs);
      assert.equal("expression" in (bridgeCalls.at(-1)?.meta?.mcpToolArgs || {}), false);

      // Rejections: ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.config/gcloud, /etc, /var, /System, non-.js, 0-byte, >512KB, both, neither
      const blockedCandidates = [
        "~/.ssh/id_ed25519.js",
        path.join(os.homedir(), ".ssh", "probe.js"),
        path.join(os.homedir(), ".aws", "creds.js"),
        path.join(os.homedir(), ".gnupg", "key.js"),
        path.join(os.homedir(), ".kube", "config.js"),
        path.join(os.homedir(), ".config", "gcloud", "adc.js"),
        ...(process.platform === "win32"
          ? [path.join(process.env.SystemRoot || "C:\\Windows", "win.js")]
          : ["/etc/evil.js", "/var/evil.js", ...(process.platform === "darwin" ? ["/System/evil.js"] : [])]),
      ];
      for (const badFile of blockedCandidates) {
        await evalShotSrv._dispatchRpc({
          jsonrpc: "2.0",
          id: 302,
          method: "tools/call",
          params: { name: "chrome_eval", arguments: { tabId: 20, expressionFile: badFile } },
        });
        assert.equal(rpcReplies.at(-1)?.result?.isError, true, `Must block ${badFile}`);
        assert.match(rpcReplies.at(-1)?.result?.content?.[0]?.text || "", /protected directory/);
      }

      // Leaf symlink & inner directory symlink escaping to blocked directory
      const leafSym = path.join(evalTmp, "leaf_link.js");
      const dirSym = path.join(evalTmp, "ssh_escape_dir");
      let symlinksOk = false;
      try {
        fs.symlinkSync(validJs, leafSym);
        fs.symlinkSync(path.join(os.homedir(), ".ssh"), dirSym);
        symlinksOk = true;
      } catch (err) {
        if (process.platform !== "win32" || err.code !== "EPERM") throw err;
      }
      if (symlinksOk) {
        expectThrows(
          () => EvalScriptGuard.resolveEvalExpression({ tabId: 20, expressionFile: leafSym }),
          /symbolic link/,
          "Reject leaf symlink at expressionFile"
        );
        expectThrows(
          () =>
            EvalScriptGuard.resolveEvalExpression({
              tabId: 20,
              expressionFile: path.join(dirSym, "escaped.js"),
            }),
          /protected directory/,
          "Reject directory symlink escaping into ~/.ssh"
        );
      }

      for (const [badArgs, errRe, label] of [
        [{ tabId: 20, expressionFile: nonJsTxt }, /\.js or \.mjs/, "Reject non-.js/.mjs extension"],
        [{ tabId: 20, expressionFile: emptyJs }, /empty 0-byte/, "Reject 0-byte script"],
        [{ tabId: 20, expressionFile: hugeJs }, /exceeds maximum size/, "Reject >512 KiB script"],
        [
          { tabId: 20, expression: "1 + 1", expressionFile: validJs },
          /not both/,
          "Reject both expression and expressionFile",
        ],
        [{ tabId: 20 }, /Missing required argument "expression"/, "Reject neither set"],
        [
          { tabId: 20, expression: "   " },
          /Missing required argument "expression"/,
          "Reject whitespace-only expression",
        ],
      ]) {
        await evalShotSrv._dispatchRpc({
          jsonrpc: "2.0",
          id: 303,
          method: "tools/call",
          params: { name: "chrome_eval", arguments: badArgs },
        });
        assert.equal(rpcReplies.at(-1)?.result?.isError, true, label);
        assert.match(rpcReplies.at(-1)?.result?.content?.[0]?.text || "", errRe, label);
      }

      // Hidden dotfile / dot-directory exfiltration attempts (e.g. .env.js, .pm2/ecosystem.config.js) MUST be rejected
      const dotDir = path.join(evalTmp, ".pm2");
      fs.mkdirSync(dotDir, { recursive: true });
      const hiddenCfgJs = path.join(dotDir, "ecosystem.config.js");
      fs.writeFileSync(hiddenCfgJs, "module.exports = { secret: 1 };\n", "utf8");
      const dotEnvJs = path.join(evalTmp, ".env.js");
      fs.writeFileSync(dotEnvJs, "window.__leak = 1;\n", "utf8");
      assert.throws(
        () => EvalScriptGuard.resolveEvalExpression({ tabId: 20, expressionFile: hiddenCfgJs }),
        /hidden dotfile or dot-directory/i,
        "Dot-directory .pm2/ecosystem.config.js must be blocked"
      );
      assert.throws(
        () => EvalScriptGuard.resolveEvalExpression({ tabId: 20, expressionFile: dotEnvJs }),
        /hidden dotfile or dot-directory/i,
        "Hidden dotfile .env.js must be blocked"
      );

      // Verify chrome_screenshot(savePath=...) embeds exact (image/png, WxH) and (image/jpeg, WxH)
      const shotPngOut = path.join(evalTmp, "desktop_1440_2x.png");
      const shotJpgOut = path.join(evalTmp, "mobile_390_full.jpg");
      await evalShotSrv._dispatchRpc({
        jsonrpc: "2.0",
        id: 304,
        method: "tools/call",
        params: {
          name: "chrome_screenshot",
          arguments: { tabId: 20, format: "png", savePath: shotPngOut },
        },
      });
      assert.match(
        rpcReplies.at(-1)?.result?.content?.[0]?.text || "",
        /\(image\/png, 2880x1800\)$/,
        "PNG screenshot savePath receipt must report exact IHDR WxH"
      );

      await evalShotSrv._dispatchRpc({
        jsonrpc: "2.0",
        id: 305,
        method: "tools/call",
        params: {
          name: "chrome_screenshot",
          arguments: { tabId: 20, format: "jpeg", fullPage: true, savePath: shotJpgOut },
        },
      });
      assert.match(
        rpcReplies.at(-1)?.result?.content?.[0]?.text || "",
        /\(image\/jpeg, 780x3240\)$/,
        "JPEG screenshot savePath receipt must report exact SOF WxH"
      );
    } finally {
      fs.rmSync(evalTmp, { recursive: true, force: true });
    }
  }

  console.log("ALL_EXTENSION_AND_MCP_SECURITY_TESTS_PASSED");
  process.exit(0);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
