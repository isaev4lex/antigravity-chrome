/**
 * @fileoverview Non-Bypassable Object-Capability Membrane (`GroupCapabilityEnforcer`):
 *
 * Captures the raw Chrome MV3 APIs (`chrome.tabs`, `chrome.windows`, `chrome.tabGroups`,
 * `chrome.scripting`, `chrome.debugger`) into ES2022 hardware-private `#` fields at Service
 * Worker startup and replaces them with non-writable, non-configurable (`writable: false,
 * configurable: false`) capability guards that verify live Tab Group membership on EVERY call.
 *
 * @license Apache-2.0
 */

import { MSG } from "./constants.js";
import { CdpCommandGuard, PayloadSanitizer, SecurityViolationError } from "./security-policy.js";

function sealMethod(targetObj, propName, fn) {
  if (!targetObj) return;
  Object.defineProperty(targetObj, propName, {
    value: fn,
    writable: false,
    configurable: false,
    enumerable: true,
  });
}

function sanitizeTabView(tab, authorized) {
  if (!tab || typeof tab !== "object") return tab;
  if (authorized) return tab;
  return {
    id: tab.id,
    openerTabId: typeof tab.openerTabId === "number" ? tab.openerTabId : undefined,
    index: tab.index,
    windowId: tab.windowId,
    groupId: tab.groupId,
    active: Boolean(tab.active),
    pinned: Boolean(tab.pinned),
    status: tab.status || "",
    url: "",
    pendingUrl: "",
    title: "",
    favIconUrl: "",
  };
}

function wrapTabEvent(eventObj, transformArgs) {
  if (!eventObj || typeof eventObj.addListener !== "function") return;
  const rawAdd = eventObj.addListener.bind(eventObj);
  const rawRemove = eventObj.removeListener ? eventObj.removeListener.bind(eventObj) : null;
  const rawHas = eventObj.hasListener ? eventObj.hasListener.bind(eventObj) : null;
  const wrapperMap = new WeakMap();

  sealMethod(eventObj, "addListener", (fn) => {
    if (typeof fn !== "function") return;
    let wrapped = wrapperMap.get(fn);
    if (!wrapped) {
      wrapped = (...args) => fn(...transformArgs(args));
      wrapperMap.set(fn, wrapped);
    }
    return rawAdd(wrapped);
  });

  if (rawRemove) {
    sealMethod(eventObj, "removeListener", (fn) => {
      const wrapped = wrapperMap.get(fn);
      if (wrapped) {
        wrapperMap.delete(fn);
        return rawRemove(wrapped);
      }
    });
  }

  if (rawHas) {
    sealMethod(eventObj, "hasListener", (fn) => {
      const wrapped = wrapperMap.get(fn);
      return wrapped ? rawHas(wrapped) : false;
    });
  }
}

class GroupCapabilityMembrane {
  #isRegisteredGroup;
  #isKnownGroupSync;
  #wasFormerMemberTab;
  #userGestureTickets = new Map();
  #freshlySpawnedTickets = new Map();
  #pinnedUserActiveByWindow = new Map();

  #rawTabsGet;
  #rawTabsQuery;
  #rawTabsCreate;
  #rawTabsUpdate;
  #rawTabsReload;
  #rawTabsRemove;
  #rawTabsMove;
  #rawTabsGroup;
  #rawTabsUngroup;
  #rawTabsGoBack;
  #rawTabsGoForward;
  #rawTabsDiscard;
  #rawTabsDetectLanguage;
  #rawTabsGetZoom;
  #rawTabsSetZoom;
  #rawTabsCaptureVisibleTab;
  #rawTabsSendMessage;

  #rawWindowsGet;
  #rawWindowsGetCurrent;
  #rawWindowsGetLastFocused;
  #rawWindowsGetAll;

  #rawTabGroupsUpdate;
  #rawTabGroupsMove;

  #rawScriptingExecute;
  #rawScriptingInsertCss;
  #rawScriptingRemoveCss;

  #rawDebuggerAttach;
  #rawDebuggerDetach;
  #rawDebuggerSendCommand;

  constructor({ isRegisteredGroup, isKnownGroupSync, wasFormerMemberTab }) {
    this.#isRegisteredGroup = isRegisteredGroup;
    this.#isKnownGroupSync = isKnownGroupSync;
    this.#wasFormerMemberTab = wasFormerMemberTab;

    this.#rawTabsGet = chrome.tabs.get.bind(chrome.tabs);
    this.#rawTabsQuery = chrome.tabs.query.bind(chrome.tabs);
    this.#rawTabsCreate = chrome.tabs.create.bind(chrome.tabs);
    this.#rawTabsUpdate = chrome.tabs.update.bind(chrome.tabs);
    this.#rawTabsReload = chrome.tabs.reload ? chrome.tabs.reload.bind(chrome.tabs) : null;
    this.#rawTabsRemove = chrome.tabs.remove ? chrome.tabs.remove.bind(chrome.tabs) : null;
    this.#rawTabsMove = chrome.tabs.move ? chrome.tabs.move.bind(chrome.tabs) : null;
    this.#rawTabsGroup = chrome.tabs.group.bind(chrome.tabs);
    this.#rawTabsUngroup = chrome.tabs.ungroup ? chrome.tabs.ungroup.bind(chrome.tabs) : null;
    this.#rawTabsGoBack = chrome.tabs.goBack ? chrome.tabs.goBack.bind(chrome.tabs) : null;
    this.#rawTabsGoForward = chrome.tabs.goForward ? chrome.tabs.goForward.bind(chrome.tabs) : null;
    this.#rawTabsDiscard = chrome.tabs.discard ? chrome.tabs.discard.bind(chrome.tabs) : null;
    this.#rawTabsDetectLanguage = chrome.tabs.detectLanguage
      ? chrome.tabs.detectLanguage.bind(chrome.tabs)
      : null;
    this.#rawTabsGetZoom = chrome.tabs.getZoom ? chrome.tabs.getZoom.bind(chrome.tabs) : null;
    this.#rawTabsSetZoom = chrome.tabs.setZoom ? chrome.tabs.setZoom.bind(chrome.tabs) : null;
    this.#rawTabsCaptureVisibleTab = chrome.tabs.captureVisibleTab
      ? chrome.tabs.captureVisibleTab.bind(chrome.tabs)
      : null;
    this.#rawTabsSendMessage = chrome.tabs.sendMessage.bind(chrome.tabs);

    this.#rawWindowsGet = chrome.windows?.get ? chrome.windows.get.bind(chrome.windows) : null;
    this.#rawWindowsGetCurrent = chrome.windows?.getCurrent
      ? chrome.windows.getCurrent.bind(chrome.windows)
      : null;
    this.#rawWindowsGetLastFocused = chrome.windows?.getLastFocused
      ? chrome.windows.getLastFocused.bind(chrome.windows)
      : null;
    this.#rawWindowsGetAll = chrome.windows?.getAll
      ? chrome.windows.getAll.bind(chrome.windows)
      : null;

    this.#rawTabGroupsUpdate = chrome.tabGroups?.update
      ? chrome.tabGroups.update.bind(chrome.tabGroups)
      : null;
    this.#rawTabGroupsMove = chrome.tabGroups?.move
      ? chrome.tabGroups.move.bind(chrome.tabGroups)
      : null;

    this.#rawScriptingExecute = chrome.scripting.executeScript.bind(chrome.scripting);
    this.#rawScriptingInsertCss = chrome.scripting.insertCSS
      ? chrome.scripting.insertCSS.bind(chrome.scripting)
      : null;
    this.#rawScriptingRemoveCss = chrome.scripting.removeCSS
      ? chrome.scripting.removeCSS.bind(chrome.scripting)
      : null;

    this.#rawDebuggerAttach = chrome.debugger.attach.bind(chrome.debugger);
    this.#rawDebuggerDetach = chrome.debugger.detach.bind(chrome.debugger);
    this.#rawDebuggerSendCommand = chrome.debugger.sendCommand.bind(chrome.debugger);
  }

  install() {
    this.#sealPassiveReadApis();
    this.#sealTabCoreMutationApis();
    this.#sealTabNavigationAndGroupApis();
    this.#sealScriptingAndDebuggerApis();

    return Object.freeze({
      authorizeUserGestureTab: (tabId) => {
        this.#grantTicket(this.#userGestureTickets, tabId, 5000);
      },
      authorizeAgentPopupTab: (tabId) => {
        this.#grantTicket(this.#freshlySpawnedTickets, tabId, 15_000);
      },
      snapshotUserActiveTab: async (windowId) => {
        if (typeof windowId !== "number" || windowId <= 0) return;
        try {
          const [active] = await this.#rawTabsQuery({ active: true, windowId });
          if (active && typeof active.id === "number" && active.id > 0) {
            this.#pinnedUserActiveByWindow.set(windowId, {
              tabId: active.id,
              expiresAt: Date.now() + 3000,
            });
          }
        } catch {}
      },
      restoreSnapshottedActiveTab: async (windowId, stolenByTabId) => {
        if (
          typeof windowId !== "number" ||
          windowId <= 0 ||
          typeof stolenByTabId !== "number" ||
          stolenByTabId <= 0
        ) {
          return false;
        }
        const pinned = this.#pinnedUserActiveByWindow.get(windowId);
        if (!pinned || Date.now() > pinned.expiresAt || pinned.tabId === stolenByTabId) {
          return false;
        }
        try {
          const [curActive] = await this.#rawTabsQuery({ active: true, windowId });
          if (curActive && curActive.id === stolenByTabId) {
            await this.#rawTabsUpdate(pinned.tabId, { active: true });
            return true;
          }
        } catch {}
        return false;
      },
      revokeTabTickets: (tabId) => {
        this.#clearTicket(this.#userGestureTickets, tabId);
        this.#clearTicket(this.#freshlySpawnedTickets, tabId);
      },
      getTabReadOnly: (tabId) => chrome.tabs.get(tabId),
      captureAuthorizedActiveTab: (tabId, options) =>
        this.#captureAuthorizedActiveTab(tabId, options),
    });
  }

  #grantTicket(map, tabId, ttlMs) {
    if (typeof tabId !== "number" || tabId <= 0) return;
    const prev = map.get(tabId);
    if (prev) clearTimeout(prev);
    const timer = setTimeout(() => {
      map.delete(tabId);
    }, ttlMs);
    map.set(tabId, timer);
  }

  #clearTicket(map, tabId) {
    const prev = map.get(tabId);
    if (prev) {
      clearTimeout(prev);
      map.delete(tabId);
    }
  }

  #isTabObjectAuthorizedSync(tab) {
    if (!tab || typeof tab.id !== "number" || tab.id <= 0) return false;
    if (this.#userGestureTickets.has(tab.id) || this.#freshlySpawnedTickets.has(tab.id)) {
      return true;
    }
    if (tab.groupId === chrome.tabGroups.TAB_GROUP_ID_NONE) return false;
    return Boolean(this.#isKnownGroupSync(tab.groupId));
  }

  async #isTabObjectAuthorized(tab) {
    if (!tab || typeof tab.id !== "number" || tab.id <= 0) return false;
    if (this.#userGestureTickets.has(tab.id) || this.#freshlySpawnedTickets.has(tab.id)) {
      return true;
    }
    if (tab.groupId === chrome.tabGroups.TAB_GROUP_ID_NONE) return false;
    return Boolean(await this.#isRegisteredGroup(tab.groupId));
  }

  async #isTabCurrentlyAuthorized(tabId) {
    if (typeof tabId !== "number" || !Number.isInteger(tabId) || tabId <= 0) {
      return false;
    }
    if (this.#userGestureTickets.has(tabId)) return true;
    try {
      const tab = await this.#rawTabsGet(tabId);
      if (!tab || tab.groupId === chrome.tabGroups.TAB_GROUP_ID_NONE) return false;
      return Boolean(await this.#isRegisteredGroup(tab.groupId));
    } catch {
      return false;
    }
  }

  async #assertAuthorizedTab(rawId, apiName) {
    const tabId = PayloadSanitizer.requireTabId(rawId);
    if (!(await this.#isTabCurrentlyAuthorized(tabId))) {
      throw new SecurityViolationError(
        "TAB_OUTSIDE_GROUP",
        `Blocked by GroupCapabilityEnforcer (${apiName}): tab #${tabId} is outside Antigravity tab groups`
      );
    }
    return tabId;
  }

  async #sanitizeWindowView(win) {
    if (!win || typeof win !== "object" || !Array.isArray(win.tabs)) return win;
    const sanitizedTabs = [];
    for (const tab of win.tabs) {
      const auth = await this.#isTabObjectAuthorized(tab);
      sanitizedTabs.push(sanitizeTabView(tab, auth));
    }
    return { ...win, tabs: sanitizedTabs };
  }

  #sealPassiveReadApis() {
    sealMethod(chrome.tabs, "get", async (tabId) => {
      const id = PayloadSanitizer.requireTabId(tabId);
      const tab = await this.#rawTabsGet(id);
      return sanitizeTabView(tab, await this.#isTabObjectAuthorized(tab));
    });

    sealMethod(chrome.tabs, "query", async (queryInfo = {}) => {
      const list = await this.#rawTabsQuery(queryInfo);
      if (!Array.isArray(list)) return [];
      const out = [];
      for (const tab of list) {
        out.push(sanitizeTabView(tab, await this.#isTabObjectAuthorized(tab)));
      }
      return out;
    });

    if (this.#rawWindowsGet) {
      sealMethod(chrome.windows, "get", async (windowId, queryOptions) =>
        this.#sanitizeWindowView(await this.#rawWindowsGet(windowId, queryOptions))
      );
    }
    if (this.#rawWindowsGetCurrent) {
      sealMethod(chrome.windows, "getCurrent", async (queryOptions) =>
        this.#sanitizeWindowView(await this.#rawWindowsGetCurrent(queryOptions))
      );
    }
    if (this.#rawWindowsGetLastFocused) {
      sealMethod(chrome.windows, "getLastFocused", async (queryOptions) =>
        this.#sanitizeWindowView(await this.#rawWindowsGetLastFocused(queryOptions))
      );
    }
    if (this.#rawWindowsGetAll) {
      sealMethod(chrome.windows, "getAll", async (queryOptions) => {
        const list = await this.#rawWindowsGetAll(queryOptions);
        if (!Array.isArray(list)) return [];
        const out = [];
        for (const win of list) {
          out.push(await this.#sanitizeWindowView(win));
        }
        return out;
      });
    }

    wrapTabEvent(chrome.tabs.onCreated, ([tab]) => [
      sanitizeTabView(tab, this.#isTabObjectAuthorizedSync(tab)),
    ]);

    wrapTabEvent(chrome.tabs.onUpdated, ([tabId, changeInfo, tab]) => {
      const auth =
        this.#isTabObjectAuthorizedSync(tab) ||
        (typeof tabId === "number" &&
          (this.#userGestureTickets.has(tabId) || this.#freshlySpawnedTickets.has(tabId)));
      if (auth) return [tabId, changeInfo, tab];
      const safeInfo = {};
      if (changeInfo && typeof changeInfo === "object") {
        if ("groupId" in changeInfo) safeInfo.groupId = changeInfo.groupId;
        if ("status" in changeInfo) safeInfo.status = changeInfo.status;
      }
      return [tabId, safeInfo, sanitizeTabView(tab, false)];
    });
  }

  #sealTabCoreMutationApis() {
    sealMethod(chrome.tabs, "create", async (createProperties = {}) => {
      const created = await this.#rawTabsCreate(createProperties);
      if (created?.id != null) {
        this.#grantTicket(this.#freshlySpawnedTickets, created.id, 15_000);
      }
      return created;
    });

    sealMethod(chrome.tabs, "group", async (options = {}) => {
      const rawIds = Array.isArray(options?.tabIds) ? options.tabIds : [options?.tabIds];
      const ids = rawIds.map((id) => PayloadSanitizer.requireTabId(id));
      for (const id of ids) {
        const permitted =
          this.#userGestureTickets.has(id) ||
          this.#freshlySpawnedTickets.has(id) ||
          (await this.#isTabCurrentlyAuthorized(id));
        if (!permitted) {
          throw new SecurityViolationError(
            "UNGROUPED_SEIZURE_FORBIDDEN",
            `Blocked by GroupCapabilityEnforcer (tabs.group): cannot seize personal non-grouped tab #${id} without user action`
          );
        }
      }
      return await this.#rawTabsGroup(options);
    });

    sealMethod(chrome.tabs, "update", async (tabId, updateProperties) => {
      const verifiedId = await this.#assertAuthorizedTab(tabId, "tabs.update");
      return await this.#rawTabsUpdate(verifiedId, updateProperties);
    });

    if (this.#rawTabsReload) {
      sealMethod(chrome.tabs, "reload", async (tabId, reloadProperties) => {
        const verifiedId = await this.#assertAuthorizedTab(tabId, "tabs.reload");
        return await this.#rawTabsReload(verifiedId, reloadProperties);
      });
    }

    if (this.#rawTabsRemove) {
      sealMethod(chrome.tabs, "remove", async (tabIds) => {
        const list = Array.isArray(tabIds) ? tabIds : [tabIds];
        const verified = [];
        for (const rawId of list) {
          verified.push(await this.#assertAuthorizedTab(rawId, "tabs.remove"));
        }
        return await this.#rawTabsRemove(Array.isArray(tabIds) ? verified : verified[0]);
      });
    }

    if (this.#rawTabsMove) {
      sealMethod(chrome.tabs, "move", async (tabIds, moveProperties) => {
        const list = Array.isArray(tabIds) ? tabIds : [tabIds];
        const verified = [];
        for (const rawId of list) {
          const id = PayloadSanitizer.requireTabId(rawId);
          if (!this.#freshlySpawnedTickets.has(id)) {
            await this.#assertAuthorizedTab(id, "tabs.move");
          }
          verified.push(id);
        }
        return await this.#rawTabsMove(Array.isArray(tabIds) ? verified : verified[0], moveProperties);
      });
    }

    sealMethod(chrome.tabs, "sendMessage", async (tabId, message, options) => {
      const id = PayloadSanitizer.requireTabId(tabId);
      if (message?.type === MSG.CONTENT_TEARDOWN && this.#wasFormerMemberTab(id)) {
        return await this.#rawTabsSendMessage(id, message, options);
      }
      await this.#assertAuthorizedTab(id, "tabs.sendMessage");
      return await this.#rawTabsSendMessage(id, message, options);
    });
  }

  #sealTabNavigationAndGroupApis() {
    if (this.#rawTabsUngroup) {
      sealMethod(chrome.tabs, "ungroup", async (tabIds) => {
        const list = Array.isArray(tabIds) ? tabIds : [tabIds];
        const verified = [];
        for (const rawId of list) {
          const id = PayloadSanitizer.requireTabId(rawId);
          const permitted = (await this.#isTabCurrentlyAuthorized(id)) || this.#wasFormerMemberTab(id);
          if (!permitted) {
            throw new SecurityViolationError(
              "TAB_OUTSIDE_GROUP",
              `Blocked by GroupCapabilityEnforcer (tabs.ungroup): tab #${id} is outside Antigravity tab groups`
            );
          }
          verified.push(id);
        }
        return await this.#rawTabsUngroup(Array.isArray(tabIds) ? verified : verified[0]);
      });
    }

    sealMethod(chrome.tabs, "duplicate", async () => {
      throw new SecurityViolationError(
        "DUPLICATE_TAB_FORBIDDEN",
        "Tab duplication is disabled by GroupCapabilityEnforcer"
      );
    });

    sealMethod(chrome.tabs, "highlight", async () => {
      throw new SecurityViolationError(
        "HIGHLIGHT_FORBIDDEN",
        "Window-level tab highlight is disabled by GroupCapabilityEnforcer"
      );
    });

    const singleTabWrappers = [
      ["goBack", this.#rawTabsGoBack],
      ["goForward", this.#rawTabsGoForward],
      ["discard", this.#rawTabsDiscard],
      ["detectLanguage", this.#rawTabsDetectLanguage],
      ["getZoom", this.#rawTabsGetZoom],
    ];
    for (const [name, rawFn] of singleTabWrappers) {
      if (rawFn) {
        sealMethod(chrome.tabs, name, async (tabId) => {
          const id = await this.#assertAuthorizedTab(tabId, `tabs.${name}`);
          return await rawFn(id);
        });
      }
    }

    if (this.#rawTabsSetZoom) {
      sealMethod(chrome.tabs, "setZoom", async (tabId, zoomFactor) => {
        const id = await this.#assertAuthorizedTab(tabId, "tabs.setZoom");
        return await this.#rawTabsSetZoom(id, zoomFactor);
      });
    }

    if (this.#rawTabGroupsUpdate) {
      sealMethod(chrome.tabGroups, "update", async (groupId, updateProperties) => {
        if (typeof groupId !== "number" || !(await this.#isRegisteredGroup(groupId))) {
          throw new SecurityViolationError(
            "FOREIGN_GROUP_FORBIDDEN",
            `Blocked by GroupCapabilityEnforcer (tabGroups.update): group #${String(groupId)} is not owned by Antigravity`
          );
        }
        return await this.#rawTabGroupsUpdate(groupId, updateProperties);
      });
    }

    if (this.#rawTabGroupsMove) {
      sealMethod(chrome.tabGroups, "move", async (groupId, moveProperties) => {
        if (typeof groupId !== "number" || !(await this.#isRegisteredGroup(groupId))) {
          throw new SecurityViolationError(
            "FOREIGN_GROUP_FORBIDDEN",
            `Blocked by GroupCapabilityEnforcer (tabGroups.move): group #${String(groupId)} is not owned by Antigravity`
          );
        }
        return await this.#rawTabGroupsMove(groupId, moveProperties);
      });
    }

    sealMethod(chrome.tabs, "captureVisibleTab", async () => {
      throw new SecurityViolationError(
        "CAPTURE_VISIBLE_TAB_FORBIDDEN",
        "Window-wide captureVisibleTab is disabled to guarantee non-grouped tab isolation"
      );
    });
  }

  #sealScriptingAndDebuggerApis() {
    sealMethod(chrome.scripting, "executeScript", async (injection) => {
      const tabId = await this.#assertAuthorizedTab(injection?.target?.tabId, "scripting.executeScript");
      return await this.#rawScriptingExecute({
        ...injection,
        target: { ...injection.target, tabId },
      });
    });

    if (this.#rawScriptingInsertCss) {
      sealMethod(chrome.scripting, "insertCSS", async (injection) => {
        const tabId = await this.#assertAuthorizedTab(injection?.target?.tabId, "scripting.insertCSS");
        return await this.#rawScriptingInsertCss({
          ...injection,
          target: { ...injection.target, tabId },
        });
      });
    }

    if (this.#rawScriptingRemoveCss) {
      sealMethod(chrome.scripting, "removeCSS", async (injection) => {
        const tabId = await this.#assertAuthorizedTab(injection?.target?.tabId, "scripting.removeCSS");
        return await this.#rawScriptingRemoveCss({
          ...injection,
          target: { ...injection.target, tabId },
        });
      });
    }

    const blockDynamicRegistration = async () => {
      throw new SecurityViolationError(
        "DYNAMIC_CONTENT_SCRIPTS_FORBIDDEN",
        "Global content script registration is permanently disabled"
      );
    };
    sealMethod(chrome.scripting, "registerContentScripts", blockDynamicRegistration);
    sealMethod(chrome.scripting, "updateContentScripts", blockDynamicRegistration);

    const extractDebuggeeTabId = (target, apiName) => {
      if (!target || typeof target !== "object" || "targetId" in target || "extensionId" in target) {
        throw new SecurityViolationError(
          "DEBUGGER_TARGET_FORBIDDEN",
          `Blocked by GroupCapabilityEnforcer (${apiName}): debugger target must specify tabId only`
        );
      }
      return PayloadSanitizer.requireTabId(target.tabId);
    };

    sealMethod(chrome.debugger, "attach", async (target, requiredVersion) => {
      const tabId = extractDebuggeeTabId(target, "debugger.attach");
      await this.#assertAuthorizedTab(tabId, "debugger.attach");
      return await this.#rawDebuggerAttach({ tabId }, requiredVersion);
    });

    sealMethod(chrome.debugger, "detach", async (target) => {
      const tabId = extractDebuggeeTabId(target, "debugger.detach");
      const permitted = (await this.#isTabCurrentlyAuthorized(tabId)) || this.#wasFormerMemberTab(tabId);
      if (!permitted) {
        throw new SecurityViolationError(
          "TAB_OUTSIDE_GROUP",
          `Blocked by GroupCapabilityEnforcer (debugger.detach): tab #${tabId} is outside Antigravity tab groups`
        );
      }
      return await this.#rawDebuggerDetach({ tabId });
    });

    sealMethod(chrome.debugger, "sendCommand", async (target, method, commandParams) => {
      const tabId = extractDebuggeeTabId(target, "debugger.sendCommand");
      CdpCommandGuard.assertAllowed(String(method || ""));
      if (!(await this.#isTabCurrentlyAuthorized(tabId))) {
        await this.#rawDebuggerDetach({ tabId }).catch(() => {});
        throw new SecurityViolationError(
          "TAB_OUTSIDE_GROUP",
          `Blocked by GroupCapabilityEnforcer (debugger.sendCommand): tab #${tabId} is outside Antigravity tab groups`
        );
      }
      return await this.#rawDebuggerSendCommand({ tabId }, method, commandParams);
    });

    sealMethod(chrome.debugger, "getTargets", async () => {
      throw new SecurityViolationError(
        "GET_TARGETS_FORBIDDEN",
        "Enumerating browser-wide debugger targets is disabled to protect non-grouped tabs"
      );
    });
  }

  async #captureAuthorizedActiveTab(tabId, options = { format: "jpeg", quality: 82 }) {
    if (!this.#rawTabsCaptureVisibleTab) {
      throw new SecurityViolationError("CAPTURE_UNAVAILABLE", "captureVisibleTab is unavailable");
    }
    const id = await this.#assertAuthorizedTab(tabId, "captureAuthorizedActiveTab");
    const tab = await this.#rawTabsGet(id);
    if (!tab || !tab.active || typeof tab.windowId !== "number") {
      throw new SecurityViolationError(
        "TAB_NOT_ACTIVE",
        `Fallback screenshot requires grouped tab #${id} to be active in its window`
      );
    }
    const [preActive] = await this.#rawTabsQuery({ active: true, windowId: tab.windowId });
    if (!preActive || preActive.id !== id || !(await this.#isTabObjectAuthorized(preActive))) {
      throw new SecurityViolationError(
        "CAPTURE_RACE_ABORTED",
        `Active tab in window #${tab.windowId} is not grouped tab #${id}`
      );
    }
    const dataUrl = await this.#rawTabsCaptureVisibleTab(tab.windowId, options);
    const [postActive] = await this.#rawTabsQuery({ active: true, windowId: tab.windowId });
    if (!postActive || postActive.id !== id || !(await this.#isTabObjectAuthorized(postActive))) {
      throw new SecurityViolationError(
        "CAPTURE_RACE_ABORTED",
        "Active tab changed during fallback capture; frame discarded"
      );
    }
    return dataUrl;
  }
}

export function installGroupCapabilityMembrane(hooks) {
  return new GroupCapabilityMembrane(hooks).install();
}
