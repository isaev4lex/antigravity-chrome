/**
 * @fileoverview 1:1 Conversation-to-Tab-Group Coordinator (v3.0.0):
 * - Each Antigravity conversation owns its own dedicated blue Chrome Tab Group.
 * - The Chrome Tab Group's title mirrors the conversation's auto-generated title
 *   (starts as "New Chat", automatically renames once Antigravity generates the title).
 * - Strict OWASP A01 Isolation: a conversation can ONLY list, inspect, navigate,
 *   click, type, eval, screenshot, or close tabs inside ITS OWN blue Tab Group.
 *   Ungrouped personal tabs and other conversations' Tab Groups are invisible and blocked.
 * - Bindings are persisted in chrome.storage.local to survive Service Worker hibernation.
 * @license Apache-2.0
 */

import { MSG, TAB_GROUP_DEFAULTS } from "./constants.js";
import { SecurityViolationError } from "./security-policy.js";

const BINDINGS_STORAGE_KEY = "ag_group_bindings_v3";
const WORKING_GROUP_PREFIX = "◉ ";

/**
 * Keyed async mutex preventing duplicate group creation or double script injection
 * when concurrent commands target the same conversationId, windowId, or tabId.
 */
export class AsyncKeyedMutex {
  constructor() {
    /** @type {Map<string | number, Promise<any>>} */
    this._locks = new Map();
  }

  /**
   * @template T
   * @param {string | number} key
   * @param {() => Promise<T>} task
   * @returns {Promise<T>}
   */
  runExclusive(key, task) {
    const prev = this._locks.get(key) || Promise.resolve();
    const next = prev.then(task, task);
    const cleanup = () => {
      if (this._locks.get(key) === tracked) {
        this._locks.delete(key);
      }
    };
    const tracked = next.then(cleanup, cleanup);
    this._locks.set(key, tracked);
    return next;
  }
}

export class ContentScriptInjector {
  /**
   * @param {import("./security-policy.js").UrlAccessPolicy} urlPolicy
   * @param {((tabId: number) => Promise<boolean>) | null} [isTabAllowed]
   */
  constructor(urlPolicy, isTabAllowed = null) {
    this._urlPolicy = urlPolicy;
    this._isTabAllowed = isTabAllowed;
    this._mutex = new AsyncKeyedMutex();
  }

  /**
   * Wires the fail-closed group membership check before any content script can run.
   * @param {(tabId: number) => Promise<boolean>} fn
   */
  setTabAccessGuard(fn) {
    this._isTabAllowed = fn;
  }

  /**
   * Ensures both scene-graph.js (all frames) and hud.js (top frame) are active in `tabId`.
   * Fail-closed: physically refuses to inject into any tab outside registered Antigravity groups.
   * @param {number} tabId
   * @returns {Promise<boolean>}
   */
  ensureReady(tabId) {
    return this._mutex.runExclusive(tabId, async () => {
      if (!this._isTabAllowed || !(await this._isTabAllowed(tabId))) {
        throw new SecurityViolationError(
          "TAB_OUTSIDE_GROUP",
          `Physical isolation guard: content script injection denied on non-grouped tab #${tabId}`
        );
      }

      let tab;
      try {
        tab = await chrome.tabs.get(tabId);
      } catch {
        return false;
      }
      if (!this._urlPolicy.isAutomatableTabUrl(tab.url)) {
        return false;
      }

      try {
        const pong = await chrome.tabs.sendMessage(
          tabId,
          { type: MSG.CONTENT_PING },
          { frameId: 0 }
        );
        if (pong?.ok && pong.sceneReady && pong.hudReady) {
          return true;
        }
      } catch {}

      try {
        await chrome.scripting.executeScript({
          target: { tabId, frameIds: [0] },
          files: ["content/scene-graph.js"],
        });
        await chrome.scripting.executeScript({
          target: { tabId, frameIds: [0] },
          files: ["content/hud.js"],
        });
        return true;
      } catch {
        return false;
      }
    });
  }

  /**
   * Warms content scripts ONLY in tabs inside registered Antigravity Tab Groups.
   * @param {number[]} tabIds
   */
  async warmTabs(tabIds) {
    for (const tabId of tabIds) {
      if (typeof tabId === "number" && tabId > 0) {
        this.ensureReady(tabId).catch(() => {});
      }
    }
  }
}

/**
 * @typedef {{
 *   groupId: number,
 *   windowId: number,
 *   conversationId: string,
 *   title: string,
 *   model: string,
 *   createdAt: number
 * }} GroupBinding
 */

export class TabGroupCoordinator {
  /**
   * @param {{
   *   settings: import("./settings-store.js").SettingsRepository,
   *   urlPolicy: import("./security-policy.js").UrlAccessPolicy,
   *   injector: ContentScriptInjector,
   *   onChange: () => void,
   *   onTabMembershipChanged?: (tabId: number, inGroup: boolean) => void
   * }} deps
   */
  constructor({ settings, urlPolicy, injector, onChange, onTabMembershipChanged }) {
    this._settings = settings;
    this._urlPolicy = urlPolicy;
    this._injector = injector;
    this._onChange = onChange;
    this._onTabMembershipChanged = onTabMembershipChanged || null;
    this._mutex = new AsyncKeyedMutex();

    /** @type {Map<number, GroupBinding>} groupId -> binding */
    this._groupsById = new Map();
    /** @type {Map<string, number>} conversationId -> groupId */
    this._groupByConversation = new Map();
    /** @type {Set<number>} Tabs currently mid-grouping (immune to enabled:false races) */
    this._adoptingTabIds = new Set();
    /** @type {Set<number>} Tabs that have entered an Antigravity group (only these get teardown on exit) */
    this._knownMemberTabIds = new Set();
    /** @type {Map<number, Set<number>>} groupId -> currently active working tabIds */
    this._workingTabsByGroup = new Map();

    this._ready = false;
    /** @type {Promise<number[]> | null} */
    this._reconcileInFlight = null;
    this._readyPromise = Promise.resolve([]);

    chrome.tabGroups.onRemoved.addListener((group) => {
      const removed = this._groupsById.get(group.id);
      this._workingTabsByGroup.delete(group.id);
      if (removed) {
        this._groupsById.delete(group.id);
        if (removed.conversationId && this._groupByConversation.get(removed.conversationId) === group.id) {
          this._groupByConversation.delete(removed.conversationId);
        }
        this._persistBindings();
        this.reconcileAllTabs().catch(() => {});
        this._onChange();
      }
    });

    // Immediately enforce Side Panel state on brand-new tabs (e.g., Cmd+T)
    chrome.tabs.onCreated.addListener((tab) => {
      if (tab?.id == null) return;
      const inGroup =
        tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE &&
        this._groupsById.has(tab.groupId);
      if (inGroup) {
        this._knownMemberTabIds.add(tab.id);
      }
      this._notifyTabMembership(tab.id, inGroup, tab.windowId);
    });

    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if ("groupId" in changeInfo) {
        this.isTabInAnyGroup(tabId)
          .then((inGroup) => {
            if (inGroup) {
              this._knownMemberTabIds.add(tabId);
              this._notifyTabMembership(tabId, true, tab?.windowId);
            } else if (this._knownMemberTabIds.has(tabId)) {
              this._teardownFormerMemberTab(tabId);
            } else {
              this._notifyTabMembership(tabId, false, tab?.windowId);
            }
            this._onChange();
          })
          .catch(() => {});
      } else if (
        ("title" in changeInfo || "favIconUrl" in changeInfo) &&
        this._knownMemberTabIds.has(tabId)
      ) {
        this._onChange();
      }
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      this._knownMemberTabIds.delete(tabId);
      this._adoptingTabIds.delete(tabId);
      this.markTabWorking(tabId, false).catch(() => {});
    });

    // Enforce Side Panel visibility on every tab activation (safety net after SW wake)
    chrome.tabs.onActivated.addListener(({ tabId, windowId }) => {
      this.isTabInAnyGroup(tabId)
        .then((inGroup) => {
          this._notifyTabMembership(tabId, inGroup, windowId);
          this._onChange();
        })
        .catch(() => {});
    });

    // Begin loading persisted bindings immediately on SW boot so _ensureReady() never resolves empty
    this.reconcileAllTabs().catch(() => {});
  }

  static stripWorkingPrefix(raw) {
    return String(raw || "").replace(/^(?:◉\s+)+/, "").trim();
  }

  /**
   * Formats a conversation title cleanly for Chrome's Tab Group chip.
   * @param {string} raw
   * @returns {string}
   */
  static formatGroupTitle(raw) {
    const collapsed = TabGroupCoordinator.stripWorkingPrefix(raw)
      .replace(/[\r\n\t]+/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    if (!collapsed) return TAB_GROUP_DEFAULTS.FALLBACK_TITLE;
    if (collapsed.length <= TAB_GROUP_DEFAULTS.MAX_TITLE_LENGTH) return collapsed;
    return collapsed.slice(0, TAB_GROUP_DEFAULTS.MAX_TITLE_LENGTH - 3).trimEnd() + "...";
  }

  static formatWorkingGroupTitle(cleanTitle) {
    const base = TabGroupCoordinator.formatGroupTitle(cleanTitle);
    const maxBase = Math.max(8, TAB_GROUP_DEFAULTS.MAX_TITLE_LENGTH - WORKING_GROUP_PREFIX.length);
    const clipped =
      base.length <= maxBase ? base : base.slice(0, maxBase - 3).trimEnd() + "...";
    return `${WORKING_GROUP_PREFIX}${clipped}`;
  }

  /**
   * Synchronously marks `tabId` as entering an Antigravity group in tick 0 of a user
   * gesture so concurrent `tabs.onUpdated` / `reconcileAllTabs` events can NEVER
   * disable and close its freshly-opened Side Panel while `chrome.tabs.group()` runs.
   * @param {number} tabId
   */
  markTabAdoptingSync(tabId) {
    if (typeof tabId === "number" && tabId > 0) {
      this._adoptingTabIds.add(tabId);
    }
  }

  /**
   * Returns true if `tabId` is currently mid-adoption into a new Antigravity group.
   * @param {number} tabId
   * @returns {boolean}
   */
  isTabAdopting(tabId) {
    return this._adoptingTabIds.has(tabId);
  }

  /**
   * Returns all conversation UUIDs currently bound to open Chrome Tab Groups.
   * @returns {string[]}
   */
  getBoundConversationIds() {
    const ids = new Set();
    for (const cid of this._groupByConversation.keys()) {
      if (cid) ids.add(cid);
    }
    for (const b of this._groupsById.values()) {
      if (b.conversationId) ids.add(b.conversationId);
    }
    return [...ids];
  }

  /**
   * Tears down and ungroups the Chrome Tab Group bound to a conversation that was
   * deleted or archived in Antigravity Desktop, closing its Side Panel immediately.
   * @param {string} conversationId
   */
  async handleConversationDeleted(conversationId) {
    await this._ensureReady();
    if (!conversationId) return { ungrouped: [] };

    const matchingGroupIds = new Set();
    const mappedGid = this._groupByConversation.get(conversationId);
    if (mappedGid != null) matchingGroupIds.add(mappedGid);
    for (const [gid, b] of this._groupsById.entries()) {
      if (b.conversationId === conversationId) {
        matchingGroupIds.add(gid);
      }
    }

    this._groupByConversation.delete(conversationId);
    const ungrouped = [];
    for (const gid of matchingGroupIds) {
      const res = await this._ungroupGroup(gid);
      ungrouped.push(...res.ungrouped);
    }
    await this._persistBindings();
    this._onChange();
    return { ungrouped };
  }

  /**
   * Synchronous O(1) check used in tick-0 user-gesture handlers.
   * @param {number | undefined} groupId
   * @returns {boolean}
   */
  isKnownGroupId(groupId) {
    return (
      typeof groupId === "number" &&
      groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE &&
      this._groupsById.has(groupId)
    );
  }

  /**
   * Async check used by GroupCapabilityEnforcer after ensuring storage reconciliation.
   * @param {number | undefined} groupId
   * @returns {Promise<boolean>}
   */
  async isRegisteredGroupAsync(groupId) {
    if (this.isKnownGroupId(groupId)) return true;
    await this._ensureReady();
    return this.isKnownGroupId(groupId);
  }

  /**
   * Returns true if `tabId` is currently tracked as a member (or tearing-down former member)
   * of an Antigravity Tab Group.
   * @param {number} tabId
   * @returns {boolean}
   */
  hasKnownMemberTab(tabId) {
    return this._knownMemberTabIds.has(tabId);
  }

  /**
   * Ungroups whichever registered Antigravity Tab Group `tabId` belongs to (called
   * automatically when the user closes the extension Side Panel).
   * @param {number} tabId
   */
  async ungroupGroupForTab(tabId) {
    await this._ensureReady();
    if (typeof tabId !== "number" || tabId <= 0) return { ungrouped: [] };
    const binding = await this.getBindingForTab(tabId);
    if (!binding) return { ungrouped: [] };
    return await this._ungroupGroup(binding.groupId);
  }

  /**
   * Returns a defensive copy of the binding for `groupId`, if registered.
   * @param {number} groupId
   * @returns {GroupBinding | null}
   */
  getBinding(groupId) {
    const b = this._groupsById.get(groupId);
    return b ? { ...b } : null;
  }

  /**
   * Returns the Chrome groupId currently bound to `conversationId`, or null.
   * @param {string} conversationId
   * @returns {Promise<number | null>}
   */
  async getGroupIdForConversation(conversationId) {
    await this._ensureReady();
    if (!conversationId) return null;
    const gid = this._groupByConversation.get(conversationId);
    if (gid == null) return null;
    try {
      await chrome.tabGroups.get(gid);
      return gid;
    } catch {
      this._groupsById.delete(gid);
      this._groupByConversation.delete(conversationId);
      this._persistBindings();
      return null;
    }
  }

  /**
   * Loads persisted 1:1 bindings from chrome.storage.local, prunes closed groups,
   * and enforces per-tab Side Panel visibility across all open tabs.
   * @returns {Promise<number[]>}
   */
  reconcileAllTabs() {
    if (!this._reconcileInFlight) {
      this._reconcileInFlight = this._mutex
        .runExclusive("__reconcile__", () => this._doReconcile())
        .finally(() => {
          this._reconcileInFlight = null;
        });
      this._readyPromise = this._reconcileInFlight;
    }
    return this._reconcileInFlight;
  }

  async _ensureReady() {
    if (!this._ready) {
      await this._readyPromise;
    }
  }

  async _doReconcile() {
    const stored = await this._loadStoredBindings();
    const liveGroups = await chrome.tabGroups.query({}).catch(() => []);
    const liveById = new Map(liveGroups.map((g) => [g.id, g]));

    // Preserve any bindings created in-memory while storage was loading, pruning only dead groups
    for (const existingGid of [...this._groupsById.keys()]) {
      if (!liveById.has(existingGid)) {
        const gone = this._groupsById.get(existingGid);
        this._groupsById.delete(existingGid);
        if (gone?.conversationId && this._groupByConversation.get(gone.conversationId) === existingGid) {
          this._groupByConversation.delete(gone.conversationId);
        }
      }
    }

    const unmatchedStored = [];
    for (const item of stored) {
      const live = liveById.get(item.groupId);
      if (!live) {
        unmatchedStored.push(item);
        continue;
      }
      if (this._groupsById.has(live.id)) continue;
      if (item.conversationId && this._groupByConversation.has(item.conversationId)) continue;
      /** @type {GroupBinding} */
      const binding = {
        groupId: live.id,
        windowId: live.windowId,
        conversationId: item.conversationId || "",
        title:
          TabGroupCoordinator.stripWorkingPrefix(live.title) ||
          TabGroupCoordinator.stripWorkingPrefix(item.title) ||
          TAB_GROUP_DEFAULTS.INITIAL_TITLE,
        model: item.model || "",
        createdAt: item.createdAt || Date.now(),
      };
      this._groupsById.set(live.id, binding);
      if (binding.conversationId) {
        this._groupByConversation.set(binding.conversationId, live.id);
      }
    }

    const unclaimedTitleCounts = new Map();
    for (const item of unmatchedStored) {
      if (
        item.conversationId &&
        item.title &&
        item.title !== TAB_GROUP_DEFAULTS.INITIAL_TITLE &&
        item.title !== "New Chat"
      ) {
        unclaimedTitleCounts.set(item.title, (unclaimedTitleCounts.get(item.title) || 0) + 1);
      }
    }

    for (const item of unmatchedStored) {
      if (
        !item.conversationId ||
        this._groupByConversation.has(item.conversationId) ||
        !item.title ||
        unclaimedTitleCounts.get(item.title) !== 1
      ) {
        continue;
      }
      const candidates = liveGroups.filter(
        (g) =>
          !this._groupsById.has(g.id) &&
          g.color === TAB_GROUP_DEFAULTS.COLOR &&
          TabGroupCoordinator.stripWorkingPrefix(g.title) === TabGroupCoordinator.stripWorkingPrefix(item.title)
      );
      if (candidates.length !== 1) continue;
      const live = candidates[0];
      /** @type {GroupBinding} */
      const binding = {
        groupId: live.id,
        windowId: live.windowId,
        conversationId: item.conversationId,
        title:
          TabGroupCoordinator.stripWorkingPrefix(live.title) ||
          TabGroupCoordinator.stripWorkingPrefix(item.title) ||
          TAB_GROUP_DEFAULTS.INITIAL_TITLE,
        model: item.model || "",
        createdAt: item.createdAt || Date.now(),
      };
      this._groupsById.set(live.id, binding);
      this._groupByConversation.set(binding.conversationId, live.id);
    }

    this._ready = true;
    await this._persistBindings();

    const tabs = await chrome.tabs.query({}).catch(() => []);
    const groupedTabIds = [];
    for (const tab of tabs) {
      if (tab.id == null) continue;
      const inGroup =
        this._adoptingTabIds.has(tab.id) ||
        (tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE &&
          this._groupsById.has(tab.groupId));
      if (inGroup) {
        this._knownMemberTabIds.add(tab.id);
        this._notifyTabMembership(tab.id, true, tab.windowId);
        groupedTabIds.push(tab.id);
      } else if (this._knownMemberTabIds.has(tab.id)) {
        this._teardownFormerMemberTab(tab.id);
      } else {
        // Never message or inspect personal tabs outside Antigravity groups
        this._notifyTabMembership(tab.id, false, tab.windowId);
      }
    }
    return groupedTabIds;
  }

  /**
   * Checks whether `tabId` belongs to ANY registered Antigravity Tab Group.
   * @param {number} tabId
   * @returns {Promise<boolean>}
   */
  async isTabInAnyGroup(tabId) {
    if (this._adoptingTabIds.has(tabId)) return true;
    await this._ensureReady();
    if (this._adoptingTabIds.has(tabId)) return true;
    try {
      const tab = await chrome.tabs.get(tabId);
      if (!tab || tab.groupId === chrome.tabGroups.TAB_GROUP_ID_NONE) return false;
      return this._groupsById.has(tab.groupId);
    } catch {
      return false;
    }
  }

  /**
   * Returns the GroupBinding for `tabId`, or null if the tab is outside all Antigravity groups.
   * @param {number} tabId
   * @returns {Promise<GroupBinding | null>}
   */
  async getBindingForTab(tabId) {
    await this._ensureReady();
    try {
      const tab = await chrome.tabs.get(tabId);
      if (!tab || tab.groupId === chrome.tabGroups.TAB_GROUP_ID_NONE) return null;
      const b = this._groupsById.get(tab.groupId);
      return b ? { ...b } : null;
    } catch {
      return null;
    }
  }

  /**
   * OWASP A01 Hard Isolation Boundary (Fail-Closed):
   * - Rejects any tab outside registered Antigravity Tab Groups (`TAB_OUTSIDE_GROUP`).
   * - Requires a verified `conversationId` unless `allowUnscoped` is explicitly set by
   *   a privileged user-facing Side Panel command.
   * - Rejects tabs belonging to another conversation's group or an unbound user draft group.
   * @param {number} tabId
   * @param {string} [conversationId]
   * @param {{ allowUnscoped?: boolean }} [options]
   * @returns {Promise<GroupBinding>}
   */
  async assertTabInGroup(tabId, conversationId = "", { allowUnscoped = false } = {}) {
    await this._ensureReady();
    const binding = await this.getBindingForTab(tabId);
    if (!binding) {
      throw new SecurityViolationError(
        "TAB_OUTSIDE_GROUP",
        `Access denied: tab #${tabId} is outside any Antigravity conversation tab group. Use chrome_open_tab to open a tab inside this conversation's group, or ask the user to drag the tab into the group.`
      );
    }

    if (!allowUnscoped && !conversationId) {
      throw new SecurityViolationError(
        "CALLER_CONVERSATION_UNKNOWN",
        "Cannot verify calling Antigravity conversation identity for tab isolation. Retry the Chrome tool call."
      );
    }

    if (conversationId) {
      if (!binding.conversationId) {
        throw new SecurityViolationError(
          "TAB_DRAFT_GROUP_UNBOUND",
          `Access denied: tab #${tabId} belongs to an unbound Side Panel draft group. Use chrome_open_tab to open a tab in this conversation's group.`
        );
      }
      if (binding.conversationId !== conversationId) {
        throw new SecurityViolationError(
          "TAB_WRONG_CONVERSATION",
          `Access denied: tab #${tabId} belongs to a different conversation's tab group ("${binding.title}").`
        );
      }
    }
    return this.getBinding(binding.groupId) || binding;
  }

  /**
   * Ensures `tabId` has a registered Antigravity Tab Group when the user explicitly opens
   * the Side Panel (toolbar click or Cmd+E / Cmd+Shift+E):
   * - If `tabId` is already in a registered group, preserves its bound `conversationId` 100%.
   * - If `tabId` is inside an existing Chrome Tab Group not yet in `_groupsById` (e.g. after
   *   extension reload or Chrome restart), adopts that group in-place without ripping `tabId`
   *   into a new group, and optionally recovers its matching Antigravity conversation by title.
   * - If `tabId` is ungrouped, creates a brand-new blue Tab Group named "Antigravity".
   * @param {number} tabId
   * @param {((groupTitle: string) => Promise<{ conversationId?: string, title?: string, model?: string } | null>) | null} [recoverConversationByTitle]
   * @returns {Promise<GroupBinding | null>}
   */
  async ensureGroupForGestureTab(tabId, recoverConversationByTitle = null) {
    this.markTabAdoptingSync(tabId);
    try {
      await this._ensureReady();
      return await this._mutex.runExclusive(`tab_${tabId}`, async () => {
        const tab = await chrome.tabs.get(tabId).catch(() => null);
        if (!tab || tab.id == null || tab.pinned) return null;

        if (tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE) {
          return await this._adoptOrResumeExistingTabGroup(tab, recoverConversationByTitle);
        }
        return await this._createFreshDraftGroup(tab);
      });
    } finally {
      this._adoptingTabIds.delete(tabId);
      this._onChange();
    }
  }

  async createDraftGroupForTab(tabId) {
    return await this.ensureGroupForGestureTab(tabId, null);
  }

  async _adoptOrResumeExistingTabGroup(tab, recoverConversationByTitle) {
    const gid = tab.groupId;
    let binding = this._groupsById.get(gid) || null;
    const liveGroup = await chrome.tabGroups.get(gid).catch(() => null);
    const groupTitle =
      TabGroupCoordinator.stripWorkingPrefix(liveGroup?.title) ||
      TabGroupCoordinator.stripWorkingPrefix(binding?.title) ||
      TAB_GROUP_DEFAULTS.INITIAL_TITLE;

    if (
      (!binding || !binding.conversationId) &&
      typeof recoverConversationByTitle === "function" &&
      groupTitle &&
      groupTitle !== TAB_GROUP_DEFAULTS.INITIAL_TITLE &&
      groupTitle !== "New Chat"
    ) {
      const recovered = await recoverConversationByTitle(groupTitle).catch(() => null);
      const existingBoundGid = recovered?.conversationId
        ? this._groupByConversation.get(recovered.conversationId)
        : null;
      if (recovered?.conversationId && (existingBoundGid == null || existingBoundGid === gid)) {
        if (binding) {
          binding.conversationId = recovered.conversationId;
          if (recovered.model) binding.model = recovered.model;
          this._groupByConversation.set(recovered.conversationId, gid);
        } else {
          binding = {
            groupId: gid,
            windowId: tab.windowId,
            conversationId: recovered.conversationId,
            title: TabGroupCoordinator.formatGroupTitle(recovered.title || groupTitle),
            model: recovered.model || "",
            createdAt: Date.now(),
          };
          this._groupsById.set(gid, binding);
          this._groupByConversation.set(recovered.conversationId, gid);
        }
      }
    }

    if (!binding) {
      binding = {
        groupId: gid,
        windowId: tab.windowId,
        conversationId: "",
        title: groupTitle,
        model: "",
        createdAt: Date.now(),
      };
      this._groupsById.set(gid, binding);
    }

    const memberTabs = await chrome.tabs.query({ groupId: gid }).catch(() => [tab]);
    for (const m of memberTabs) {
      if (m.id != null) {
        this._knownMemberTabIds.add(m.id);
        this._notifyTabMembership(m.id, true, m.windowId);
      }
    }
    await this._persistBindings();
    await this._warmGroupedTabScripts(tab.id, tab.url);
    this._onChange();
    return { ...binding };
  }

  async _createFreshDraftGroup(tab) {
    try {
      const groupId = await chrome.tabs.group({
        createProperties: { windowId: tab.windowId },
        tabIds: [tab.id],
      });

      /** @type {GroupBinding} */
      const binding = {
        groupId,
        windowId: tab.windowId,
        conversationId: "",
        title: TAB_GROUP_DEFAULTS.INITIAL_TITLE,
        model: "",
        createdAt: Date.now(),
      };
      this._groupsById.set(groupId, binding);
      this._knownMemberTabIds.add(tab.id);
      this._notifyTabMembership(tab.id, true, tab.windowId);

      await chrome.tabGroups.update(groupId, {
        title: TAB_GROUP_DEFAULTS.INITIAL_TITLE,
        color: TAB_GROUP_DEFAULTS.COLOR,
        collapsed: false,
      });

      await this._persistBindings();
      await this._warmGroupedTabScripts(tab.id, tab.url);
      this._onChange();
      return { ...binding };
    } catch {
      return null;
    }
  }

  /**
   * Permanently binds a Chrome Tab Group (`groupId`) 1:1 to an Antigravity `conversationId`.
   * @param {number} groupId
   * @param {string} conversationId
   * @param {{ title?: string, model?: string }} [meta]
   * @returns {Promise<GroupBinding | null>}
   */
  async bindGroupToConversation(groupId, conversationId, meta = {}) {
    await this._ensureReady();
    if (!conversationId) return null;

    const binding = this._groupsById.get(groupId);
    if (!binding) return null;

    // Clear stale mapping if this group was bound to an unstarted stub or conversation moved
    if (binding.conversationId && binding.conversationId !== conversationId) {
      if (this._groupByConversation.get(binding.conversationId) === groupId) {
        this._groupByConversation.delete(binding.conversationId);
      }
    }
    const prevGid = this._groupByConversation.get(conversationId);
    if (prevGid != null && prevGid !== groupId) {
      this._groupByConversation.delete(conversationId);
    }

    binding.conversationId = conversationId;
    if (meta.model) binding.model = meta.model;
    this._groupByConversation.set(conversationId, groupId);

    if (meta.title) {
      await this.updateGroupTitle(groupId, meta.title);
    } else {
      await this._persistBindings();
      this._onChange();
    }
    return { ...binding };
  }

  /**
   * Renames a registered blue Antigravity Tab Group to match its conversation's real title.
   * @param {number} groupId
   * @param {string} rawTitle
   */
  async updateGroupTitle(groupId, rawTitle) {
    await this._ensureReady();
    const binding = this._groupsById.get(groupId);
    if (!binding) return;
    const clean = TabGroupCoordinator.formatGroupTitle(rawTitle);
    if (!clean) return;

    const isWorking = (this._workingTabsByGroup.get(groupId)?.size || 0) > 0;
    const desiredChipTitle = isWorking
      ? TabGroupCoordinator.formatWorkingGroupTitle(clean)
      : clean;

    let liveTitle = "";
    try {
      const g = await chrome.tabGroups.get(groupId);
      liveTitle = g?.title || "";
    } catch {
      return;
    }

    const titleChanged = binding.title !== clean;
    binding.title = clean;
    if (!titleChanged && liveTitle === desiredChipTitle) return;

    try {
      await chrome.tabGroups.update(groupId, {
        title: desiredChipTitle,
        color: TAB_GROUP_DEFAULTS.COLOR,
      });
      if (titleChanged) {
        await this._persistBindings();
      }
      this._onChange();
    } catch {}
  }

  /**
   * Expands the conversation's blue Tab Group (`collapsed: false`) and toggles a live
   * `◉ <Title>` chip indicator while agent actions are executing on `tabId` so work in
   * Chrome is always immediately visible on the tab strip.
   * @param {number} tabId
   * @param {boolean} isWorking
   */
  async markTabWorking(tabId, isWorking) {
    if (typeof tabId !== "number" || tabId <= 0) return;
    await this._ensureReady();

    let targetGroupId = null;
    if (isWorking) {
      const b = await this.getBindingForTab(tabId);
      if (!b) return;
      targetGroupId = b.groupId;
      let activeSet = this._workingTabsByGroup.get(targetGroupId);
      if (!activeSet) {
        activeSet = new Set();
        this._workingTabsByGroup.set(targetGroupId, activeSet);
      }
      activeSet.add(tabId);
    } else {
      for (const [gid, set] of this._workingTabsByGroup.entries()) {
        if (set.delete(tabId)) {
          targetGroupId = gid;
          if (set.size === 0) {
            this._workingTabsByGroup.delete(gid);
          }
        }
      }
      if (targetGroupId == null) {
        const b = await this.getBindingForTab(tabId);
        if (b) targetGroupId = b.groupId;
      }
    }

    if (targetGroupId == null) return;
    const binding = this._groupsById.get(targetGroupId);
    if (!binding) return;

    const groupStillWorking = (this._workingTabsByGroup.get(targetGroupId)?.size || 0) > 0;
    const desiredChipTitle = groupStillWorking
      ? TabGroupCoordinator.formatWorkingGroupTitle(binding.title)
      : TabGroupCoordinator.formatGroupTitle(binding.title);

    try {
      const liveGroup = await chrome.tabGroups.get(targetGroupId);
      const patch = {};
      if (isWorking && liveGroup?.collapsed) {
        patch.collapsed = false;
      }
      if (liveGroup?.title !== desiredChipTitle) {
        patch.title = desiredChipTitle;
        patch.color = TAB_GROUP_DEFAULTS.COLOR;
      }
      if (Object.keys(patch).length > 0) {
        await chrome.tabGroups.update(targetGroupId, patch);
      }
    } catch {}
  }

  async clearConversationWorking(conversationId = "") {
    await this._ensureReady();
    const targetGids = conversationId
      ? [this._groupByConversation.get(conversationId)].filter((g) => g != null)
      : [...this._workingTabsByGroup.keys()];
    for (const gid of targetGids) {
      this._workingTabsByGroup.delete(gid);
      const binding = this._groupsById.get(gid);
      if (!binding) continue;
      const clean = TabGroupCoordinator.formatGroupTitle(binding.title);
      try {
        const live = await chrome.tabGroups.get(gid);
        if (live && live.title !== clean) {
          await chrome.tabGroups.update(gid, {
            title: clean,
            color: TAB_GROUP_DEFAULTS.COLOR,
          });
        }
      } catch {}
    }
  }

  /**
   * Updates the group title for whichever Chrome Tab Group is bound to `conversationId`.
   * @param {string} conversationId
   * @param {string} rawTitle
   * @param {string} [model]
   */
  async syncConversationMetadata(conversationId, rawTitle, model = "") {
    await this._ensureReady();
    if (!conversationId) return;
    const gid = this._groupByConversation.get(conversationId);
    if (gid == null) return;
    const binding = this._groupsById.get(gid);
    if (!binding) return;

    let changed = false;
    if (model && binding.model !== model) {
      binding.model = model;
      changed = true;
    }
    if (rawTitle) {
      await this.updateGroupTitle(gid, rawTitle);
      return;
    }
    if (changed) {
      await this._persistBindings();
      this._onChange();
    }
  }

  /**
   * Places a freshly created agent tab (`tabId`) into the calling conversation's dedicated
   * blue Tab Group (creating a new blue group named with the conversation's real title if
   * this conversation does not yet have one).
   * @param {number} tabId
   * @param {{ conversationId?: string, title?: string }} ctx
   * @returns {Promise<{ groupId: number | null, createdNewGroup: boolean }>}
   */
  async attachAgentTabToConversationGroup(tabId, { conversationId = "", title = "" } = {}) {
    this.markTabAdoptingSync(tabId);
    try {
      await this._ensureReady();
      const lockKey = conversationId ? `conv_${conversationId}` : `anon_tab_${tabId}`;
      return await this._mutex.runExclusive(lockKey, async () => {
        let tab;
        try {
          tab = await chrome.tabs.get(tabId);
        } catch {
          return { groupId: null, createdNewGroup: false };
        }
        if (!tab || tab.id == null) return { groupId: null, createdNewGroup: false };

        try {
          let existingGroupId = conversationId
            ? await this.getGroupIdForConversation(conversationId)
            : null;

          if (existingGroupId != null) {
            const existingBinding = this._groupsById.get(existingGroupId);
            if (existingBinding && existingBinding.windowId !== tab.windowId) {
              try {
                await chrome.tabs.move(tab.id, { windowId: existingBinding.windowId, index: -1 });
              } catch {
                existingGroupId = null;
              }
            }
          }

          let groupId;
          let createdNewGroup = false;
          const desiredTitle = TabGroupCoordinator.formatGroupTitle(
            title || TAB_GROUP_DEFAULTS.FALLBACK_TITLE
          );

          if (existingGroupId != null) {
            groupId = await chrome.tabs.group({
              groupId: existingGroupId,
              tabIds: [tab.id],
            });
            this._knownMemberTabIds.add(tab.id);
            this._notifyTabMembership(tab.id, true, tab.windowId);
            const liveExisting = await chrome.tabGroups.get(groupId).catch(() => null);
            if (liveExisting?.collapsed) {
              await chrome.tabGroups.update(groupId, { collapsed: false }).catch(() => {});
            }
            if (title) {
              await this.updateGroupTitle(groupId, title);
            }
          } else {
            createdNewGroup = true;
            groupId = await chrome.tabs.group({
              createProperties: { windowId: tab.windowId },
              tabIds: [tab.id],
            });
            /** @type {GroupBinding} */
            const binding = {
              groupId,
              windowId: tab.windowId,
              conversationId,
              title: desiredTitle,
              model: "",
              createdAt: Date.now(),
            };
            // Register synchronously BEFORE awaiting tabGroups.update so tabs.onUpdated sees inGroup=true!
            this._groupsById.set(groupId, binding);
            if (conversationId) {
              this._groupByConversation.set(conversationId, groupId);
            }
            this._knownMemberTabIds.add(tab.id);
            this._notifyTabMembership(tab.id, true, tab.windowId);

            await chrome.tabGroups.update(groupId, {
              title: desiredTitle,
              color: TAB_GROUP_DEFAULTS.COLOR,
              collapsed: false,
            });
            await this._persistBindings();
          }

          await this._warmGroupedTabScripts(tab.id, tab.url);
          this._onChange();
          return { groupId, createdNewGroup };
        } catch {
          return { groupId: null, createdNewGroup: false };
        }
      });
    } finally {
      this._adoptingTabIds.delete(tabId);
    }
  }

  /**
   * Restricted MCP-facing tab group operation (OWASP A01):
   * Agents may ONLY list or release tabs inside THEIR OWN conversation's blue Tab Group.
   * Agents can NEVER seize ungrouped personal tabs or touch another conversation's group.
   * @param {{ mode?: string, tabId?: number }} params
   * @param {string} [conversationId]
   */
  async executeMcpOperation(params = {}, conversationId = "") {
    await this._ensureReady();
    if (!conversationId) {
      throw new SecurityViolationError(
        "CALLER_CONVERSATION_UNKNOWN",
        "Cannot verify calling Antigravity conversation identity for tab-group operation."
      );
    }
    const mode = params.mode || "list";

    if (mode === "list") {
      return await this.listGroupedTabsSummary({
        conversationId,
        requireConversation: true,
      });
    }

    if (mode === "ungroup_all") {
      const gid = await this.getGroupIdForConversation(conversationId);
      if (gid == null) return { ungrouped: [] };
      return await this._ungroupGroup(gid);
    }

    if (mode === "ungroup_tab" && params.tabId != null) {
      const id = Number(params.tabId);
      await this.assertTabInGroup(id, conversationId);
      return await this._ungroupSingle(id);
    }

    throw new SecurityViolationError(
      "GROUP_OPT_IN_REQUIRED",
      `Tab group mode "${mode}" is restricted: only the user can add an existing tab to a conversation's blue group (Cmd+E, toolbar click, or drag). Call chrome_open_tab to open a new tab inside this conversation's group.`
    );
  }

  /**
   * Privileged user-initiated group operation from Chrome Side Panel UI.
   * @param {{ mode?: string, tabId?: number, groupId?: number }} params
   */
  async executeUserOperation(params = {}) {
    await this._ensureReady();
    const mode = params.mode || "ungroup_tab";

    if (mode === "ungroup_group" && typeof params.groupId === "number") {
      if (!this._groupsById.has(params.groupId)) return { ungrouped: [] };
      return await this._ungroupGroup(params.groupId);
    }

    if (mode === "ungroup_tab" && params.tabId != null) {
      const id = Number(params.tabId);
      const binding = await this.getBindingForTab(id);
      if (!binding) return { ungrouped: [] };
      return await this._ungroupSingle(id);
    }

    throw new Error(`Unsupported user group operation: ${mode}`);
  }

  async _ungroupGroup(groupId) {
    const tabs = await chrome.tabs.query({ groupId }).catch(() => []);
    const ids = tabs.map((t) => t.id).filter((id) => id != null);

    const removed = this._groupsById.get(groupId);
    if (removed) {
      this._groupsById.delete(groupId);
      if (removed.conversationId && this._groupByConversation.get(removed.conversationId) === groupId) {
        this._groupByConversation.delete(removed.conversationId);
      }
      await this._persistBindings();
    }

    if (ids.length > 0) {
      await chrome.tabs.ungroup(ids).catch(() => {});
      for (const id of ids) {
        this._teardownFormerMemberTab(id);
      }
    }
    this._onChange();
    return { ungrouped: ids };
  }

  async _ungroupSingle(id) {
    await chrome.tabs.ungroup([id]).catch(() => {});
    this._teardownFormerMemberTab(id);
    this._onChange();
    return { ungrouped: [id] };
  }

  _teardownFormerMemberTab(tabId) {
    this._notifyTabMembership(tabId, false);
    chrome.tabs
      .sendMessage(tabId, { type: MSG.CONTENT_TEARDOWN })
      .catch(() => {})
      .finally(() => {
        this._knownMemberTabIds.delete(tabId);
      });
  }

  /**
   * Lists registered Antigravity Tab Groups and their member tabs, optionally scoped
   * to a single `conversationId`, `groupId`, or `windowId`.
   * Never includes ungrouped personal tabs or foreign Chrome Tab Groups.
   * @param {{ windowId?: number | null, conversationId?: string, groupId?: number | null }} [filter]
   */
  async listGroupedTabsSummary(filter = {}) {
    await this._ensureReady();
    const {
      windowId = null,
      conversationId = "",
      groupId = null,
      requireConversation = false,
    } = filter;

    if (requireConversation && !conversationId) {
      return { groups: [], tabs: [] };
    }

    const groupDescriptors = [];
    const groupedTabs = [];

    for (const binding of this._groupsById.values()) {
      if (typeof windowId === "number" && binding.windowId !== windowId) continue;
      if (typeof groupId === "number" && binding.groupId !== groupId) continue;
      if (conversationId && binding.conversationId !== conversationId) continue;

      let liveGroup;
      try {
        liveGroup = await chrome.tabGroups.get(binding.groupId);
      } catch {
        continue;
      }

      groupDescriptors.push({
        groupId: liveGroup.id,
        windowId: liveGroup.windowId,
        title: TabGroupCoordinator.stripWorkingPrefix(liveGroup.title) || binding.title,
        color: liveGroup.color,
        collapsed: liveGroup.collapsed,
        conversationId: binding.conversationId,
      });

      const tabs = await chrome.tabs.query({ groupId: liveGroup.id }).catch(() => []);
      for (const t of tabs) {
        if (t.id == null) continue;
        groupedTabs.push({
          tabId: t.id,
          windowId: t.windowId,
          groupId: t.groupId,
          conversationId: binding.conversationId,
          index: t.index,
          active: Boolean(t.active),
          pinned: Boolean(t.pinned),
          status: t.status || "",
          title: TabGroupCoordinator.stripWorkingPrefix(t.title) || "Untitled",
          url: t.url || "",
          favIconUrl: t.favIconUrl && /^https?:\/\//i.test(t.favIconUrl) ? t.favIconUrl : "",
        });
      }
    }

    return {
      groups: groupDescriptors,
      tabs: groupedTabs,
    };
  }

  async _warmGroupedTabScripts(tabId, url) {
    if (this._urlPolicy.isAutomatableTabUrl(url)) {
      await this._injector.ensureReady(tabId).catch(() => {});
    }
  }

  _notifyTabMembership(tabId, inGroup, windowId) {
    if (!inGroup && this._adoptingTabIds.has(tabId)) {
      return;
    }
    if (this._onTabMembershipChanged) {
      try {
        this._onTabMembershipChanged(tabId, inGroup, windowId);
      } catch {}
    }
  }

  async _loadStoredBindings() {
    try {
      const data = await chrome.storage.local.get({ [BINDINGS_STORAGE_KEY]: [] });
      return Array.isArray(data[BINDINGS_STORAGE_KEY]) ? data[BINDINGS_STORAGE_KEY] : [];
    } catch {
      return [];
    }
  }

  async _persistBindings() {
    try {
      const list = [...this._groupsById.values()];
      await chrome.storage.local.set({ [BINDINGS_STORAGE_KEY]: list });
    } catch {}
  }
}
