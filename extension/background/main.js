/**
 * @fileoverview Root Service Worker application (v3.0.0):
 * - 1:1 Chrome Tab Group <-> Antigravity Conversation architecture (no chat switcher).
 * - Opening Antigravity on any ungrouped tab creates a brand-new blue Tab Group and
 *   starts a new Antigravity Conversation on first prompt, automatically renaming the
 *   Chrome Tab Group to match the conversation's auto-generated title.
 * - Tab-Group-Scoped Side Panel Auto-Hide: Side Panel is visible ONLY on tabs inside a
 *   registered Antigravity Tab Group and hides automatically on new/personal tabs.
 * - Strict OWASP A01 Isolation: each conversation can ONLY access tabs in its own group.
 * @license Apache-2.0
 */

import { ActivityJournal } from "./activity-journal.js";
import { BrowserActionController } from "./action-controller.js";
import { EXTENSION_VERSION, KEEPALIVE_ALARM_NAME, MSG } from "./constants.js";
import { DebuggerSessionPool } from "./debugger-session-pool.js";
import { installGroupCapabilityMembrane } from "./group-enforcer.js";
import { NativeMessagingTransport } from "./native-transport.js";
import { PayloadSanitizer, SenderOriginGuard, UrlAccessPolicy } from "./security-policy.js";
import { SettingsRepository } from "./settings-store.js";
import { SidePanelHub } from "./sidepanel-hub.js";
import { ContentScriptInjector, TabGroupCoordinator } from "./tab-group-coordinator.js";

class ExtensionApplication {
  constructor() {
    this.settings = new SettingsRepository();
    this.urlPolicy = new UrlAccessPolicy();
    this.injector = new ContentScriptInjector(this.urlPolicy);
    this.journal = new ActivityJournal();

    /** @type {Map<string, ReturnType<typeof setTimeout>>} */
    this._titleSyncTimers = new Map();
    this._convSyncInFlight = false;
    this._pendingBrokerReloadVersion = "";

    // Install unbypassable object-capability membrane on chrome.tabs / scripting / debugger
    this.enforcer = installGroupCapabilityMembrane({
      isRegisteredGroup: (gid) => this.tabGroups.isRegisteredGroupAsync(gid),
      isKnownGroupSync: (gid) => this.tabGroups.isKnownGroupId(gid),
      wasFormerMemberTab: (tid) => this.tabGroups.hasKnownMemberTab(tid),
    });

    this.panelHub = new SidePanelHub((windowId, tabId) =>
      this.buildPanelSnapshot(windowId, tabId)
    );

    this.debuggerPool = new DebuggerSessionPool({
      settings: this.settings,
      isBusy: () => this.actions?.activeCount > 0,
      onChange: () => this.panelHub.scheduleBroadcast(),
      isTabAllowed: (tabId) => this.tabGroups.isTabInAnyGroup(tabId),
    });

    this.tabGroups = new TabGroupCoordinator({
      settings: this.settings,
      urlPolicy: this.urlPolicy,
      injector: this.injector,
      onChange: () => this.panelHub.scheduleBroadcast(),
      onTabMembershipChanged: (tabId, inGroup, windowId) => {
        this.panelHub.setTabEnabled(tabId, inGroup, windowId);
        if (!inGroup) {
          this.enforcer.revokeTabTickets(tabId);
          this.debuggerPool.detach(tabId).catch(() => {});
        }
      },
    });
    this.injector.setTabAccessGuard((tabId) => this.tabGroups.isTabInAnyGroup(tabId));

    this.actions = new BrowserActionController({
      settings: this.settings,
      urlPolicy: this.urlPolicy,
      injector: this.injector,
      tabGroups: this.tabGroups,
      debuggerPool: this.debuggerPool,
      enforcer: this.enforcer,
      isPanelVisibleInWindow: (winId) => this.panelHub.isVisibleInWindow(winId),
      journal: this.journal,
      onStateChange: () => this.panelHub.scheduleBroadcast(),
    });

    this.transport = new NativeMessagingTransport(
      async ({ action, params, sourceConversationId, sourceConversationTitle }) => {
        return await this.actions.execute(action, params, {
          conversationId: sourceConversationId,
          conversationTitle: sourceConversationTitle,
        });
      },
      {
        onDisconnect: () => {
          this.actions.stopAll("Native host disconnected").catch(() => {});
        },
        onBrokerHello: (brokerVersion) => {
          this._maybeAutoReloadForUpgradedBroker(brokerVersion).catch(() => {});
        },
      }
    );

    this.journal.subscribe(() => this.panelHub.scheduleBroadcast());
    this.settings.subscribe(() => this.panelHub.scheduleBroadcast());
    this.transport.onStateChange(() => this.panelHub.scheduleBroadcast());
  }

  async _maybeAutoReloadForUpgradedBroker(brokerVersion) {
    if (!brokerVersion || brokerVersion === EXTENSION_VERSION) {
      this._pendingBrokerReloadVersion = "";
      return;
    }
    this._pendingBrokerReloadVersion = brokerVersion;
    if (this.actions.activeCount > 0 || this.panelHub.hasVisiblePanel()) return;
    const key = "ag_auto_reloaded_broker_ver";
    const stored = await chrome.storage.local.get({ [key]: "" }).catch(() => ({}));
    if (stored?.[key] === brokerVersion) return;
    await chrome.storage.local.set({ [key]: brokerVersion }).catch(() => {});
    if (this.actions.activeCount === 0 && !this.panelHub.hasVisiblePanel()) {
      chrome.runtime.reload();
    }
  }

  boot() {
    this._registerToolbarAndShortcuts();
    this._registerRuntimeMessages();
    this._startConversationSyncLoop();

    chrome.runtime.onStartup.addListener(() => {
      this.panelHub.enforceGlobalDisabled();
      Promise.all([this.settings.load(), this.tabGroups.reconcileAllTabs()])
        .then(() => {
          this.transport.connect();
        })
        .catch(() => {});
    });

    chrome.runtime.onInstalled.addListener(() => {
      this.panelHub.enforceGlobalDisabled();
      Promise.all([this.settings.load(), this.tabGroups.reconcileAllTabs()])
        .then(([, groupedIds]) => {
          this.transport.connect();
          this.injector.warmTabs(groupedIds);
        })
        .catch(() => {});
    });

    this.panelHub.enforceGlobalDisabled();
    Promise.all([this.settings.load(), this.tabGroups.reconcileAllTabs()])
      .then(() => {
        this.transport.start();
      })
      .catch(() => {});
  }

  /**
   * Reconciles bound Chrome Tab Groups against Antigravity ConversationService when a
   * Side Panel is visible, on user window/tab focus transitions, or on 30s keepalive ticks.
   */
  _startConversationSyncLoop() {
    setInterval(() => {
      if (this.panelHub.hasVisiblePanel()) {
        this._reconcileBoundConversations().catch(() => {});
      } else if (this._pendingBrokerReloadVersion) {
        this._maybeAutoReloadForUpgradedBroker(this._pendingBrokerReloadVersion).catch(() => {});
      }
    }, 3500);

    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === KEEPALIVE_ALARM_NAME) {
        this._reconcileBoundConversations().catch(() => {});
      }
    });

    chrome.windows.onFocusChanged.addListener((windowId) => {
      if (windowId !== chrome.windows.WINDOW_ID_NONE) {
        this._reconcileBoundConversations().catch(() => {});
      }
    });

    chrome.tabs.onActivated.addListener(() => {
      this._reconcileBoundConversations().catch(() => {});
    });
  }

  async _reconcileBoundConversations() {
    if (this._convSyncInFlight || !this.transport.isConnected) return;
    const conversationIds = this.tabGroups.getBoundConversationIds();
    if (conversationIds.length === 0) return;

    this._convSyncInFlight = true;
    try {
      const res = await this.transport.callHost(
        "ag_check_conversations",
        { conversationIds },
        6000
      );
      if (!res?.hubRunning) return;

      if (Array.isArray(res.deletedIds) && res.deletedIds.length > 0) {
        for (const deletedId of res.deletedIds) {
          this._clearTitleSyncTimer(deletedId);
          await this.tabGroups.handleConversationDeleted(deletedId);
        }
      }

      if (res.titles && typeof res.titles === "object") {
        for (const [cid, title] of Object.entries(res.titles)) {
          if (title) {
            await this.tabGroups.syncConversationMetadata(cid, String(title));
          }
        }
      }
    } catch {
      // Ignore transient disconnect while Chrome or Antigravity restarts
    } finally {
      this._convSyncInFlight = false;
    }
  }

  _clearTitleSyncTimer(conversationId) {
    const t = this._titleSyncTimers.get(conversationId);
    if (t) {
      clearTimeout(t);
      this._titleSyncTimers.delete(conversationId);
    }
  }

  async buildPanelSnapshot(windowId, preferredTabId = null) {
    const [commands, activeTabs] = await Promise.all([
      chrome.commands.getAll().catch(() => []),
      chrome.tabs
        .query(
          typeof windowId === "number" && windowId > 0
            ? { active: true, windowId }
            : { active: true, lastFocusedWindow: true }
        )
        .catch(() => []),
    ]);

    let currentTab = activeTabs[0] || null;
    if (
      (!currentTab || currentTab.id == null) &&
      typeof preferredTabId === "number" &&
      preferredTabId > 0
    ) {
      currentTab = await chrome.tabs.get(preferredTabId).catch(() => null);
    }
    const binding =
      currentTab?.id != null ? await this.tabGroups.getBindingForTab(currentTab.id) : null;

    let groupTabs = [];
    let groupDialogs = [];
    if (binding) {
      const summary = await this.tabGroups.listGroupedTabsSummary({ groupId: binding.groupId });
      groupTabs = summary.tabs;
      const tabIdSet = new Set(groupTabs.map((t) => t.tabId));
      groupDialogs = this.debuggerPool.openDialogs.filter((d) => tabIdSet.has(d.tabId));
    }

    const currentHost = binding ? UrlAccessPolicy.extractHost(currentTab?.url || "") : "";

    return {
      version: EXTENSION_VERSION,
      isolationMode: "conversation_tab_group_only",
      connected: this.transport.isConnected,
      lastError: this.transport.lastError,
      activeActionCount: this.actions.activeCount,
      lastActiveTabId: this.actions.lastActiveTabId,
      adoptingActiveTab: currentTab?.id != null ? this.tabGroups.isTabAdopting(currentTab.id) : false,
      activeGroup: binding
        ? {
            groupId: binding.groupId,
            conversationId: binding.conversationId,
            title: binding.title,
            model: binding.model,
            tabs: groupTabs,
          }
        : null,
      openDialogs: groupDialogs,
      recentBrowserAction: this.journal.list(1)[0] || null,
      currentTab:
        currentTab && binding
          ? {
              tabId: currentTab.id,
              windowId: currentTab.windowId,
              groupId: binding.groupId,
              title: currentTab.title || "Untitled",
              url: currentTab.url || "",
              favIconUrl:
                currentTab.favIconUrl && /^https?:\/\//i.test(currentTab.favIconUrl)
                  ? currentTab.favIconUrl
                  : "",
              host: currentHost,
              inGroup: true,
              automatable: this.urlPolicy.isAutomatableTabUrl(currentTab.url),
            }
          : null,
      shortcuts: commands
        .filter((c) => c.name && c.name !== "_execute_action")
        .map((c) => ({
          name: c.name,
          description: c.description || c.name,
          shortcut: c.shortcut || "",
        })),
      settings: this.settings.snapshot(),
    };
  }

  /**
   * Polls Antigravity after CreateConversation until the real auto-generated title
   * (`annotations.title`) arrives, then mirrors it onto the blue Chrome Tab Group chip.
   * @param {number} groupId
   * @param {string} conversationId
   */
  _scheduleTitleSync(groupId, conversationId) {
    const existing = this._titleSyncTimers.get(conversationId);
    if (existing) clearTimeout(existing);

    const delays = [500, 1000, 1600, 2600, 4500, 8000, 14000];
    let attempt = 0;

    const tick = async () => {
      this._titleSyncTimers.delete(conversationId);
      try {
        const res = await this.transport.callHost("ag_get_title", { conversationId }, 6000);
        if (res?.deleted) {
          await this.tabGroups.handleConversationDeleted(conversationId);
          return;
        }
        if (res?.title) {
          await this.tabGroups.updateGroupTitle(groupId, res.title);
          if (res.hasFinalTitle) {
            return;
          }
        }
      } catch {}

      if (attempt < delays.length) {
        const waitMs = delays[attempt++];
        const timer = setTimeout(tick, waitMs);
        this._titleSyncTimers.set(conversationId, timer);
      }
    };

    const firstTimer = setTimeout(tick, delays[attempt++]);
    this._titleSyncTimers.set(conversationId, firstTimer);
  }

  async _ensureGroupAndRecoverChat(tabId) {
    return await this.tabGroups.ensureGroupForGestureTab(tabId, async (groupTitle) => {
      if (!this.transport.isConnected) {
        this.transport.connect();
      }
      return await this.transport.callHost(
        "ag_find_conversation_by_title",
        {
          title: groupTitle,
          excludeConversationIds: this.tabGroups.getBoundConversationIds(),
        },
        5000
      );
    });
  }

  _registerToolbarAndShortcuts() {
    // Clicking the toolbar icon or pressing Cmd+E:
    // - If Side Panel is currently open on this tab: closes ONLY the Side Panel UI
    //   (preserving the blue Tab Group and its bound conversationId!).
    // - Otherwise: opens the Side Panel in tick 0 and resumes this group's bound chat
    //   (or creates a new blue Tab Group if the tab is ungrouped).
    const handleToggleOrStartNewChat = (tab) => {
      if (!tab || tab.id == null || tab.windowId == null || tab.pinned) return;
      if (this.panelHub.isVisibleForTab(tab.id, tab.windowId)) {
        this.panelHub.closeForTabSync(tab.id, tab.windowId);
        return;
      }
      this.enforcer.authorizeUserGestureTab(tab.id);
      this.tabGroups.markTabAdoptingSync(tab.id);
      this.panelHub.enableAndOpenSync(tab.id, tab.windowId);
      this._ensureGroupAndRecoverChat(tab.id).catch(() => {});
      if (!this.transport.isConnected) {
        this.transport.connect();
      }
    };

    chrome.action.onClicked.addListener((tab) => {
      handleToggleOrStartNewChat(tab);
    });

    chrome.commands.onCommand.addListener((command, tab) => {
      if (command === "stop-agent") {
        this._stopEverything({
          tabId: tab?.id ?? null,
          allRunningIfUnbound: true,
          reason: "Stopped via shortcut",
        }).catch(() => {});
        return;
      }

      if (!tab || tab.id == null || tab.windowId == null || tab.pinned) return;

      if (command === "toggle-side-panel") {
        handleToggleOrStartNewChat(tab);
        return;
      }

      if (command === "focus-side-panel") {
        this.enforcer.authorizeUserGestureTab(tab.id);
        this.tabGroups.markTabAdoptingSync(tab.id);
        this.panelHub.focusGroupedTabSync(tab.id, tab.windowId);
        this._ensureGroupAndRecoverChat(tab.id).catch(() => {});
      }
    });
  }

  _registerRuntimeMessages() {
    chrome.runtime.onMessage.addListener((rawMsg, sender, sendResponse) => {
      if (!rawMsg || typeof rawMsg !== "object") return false;
      if (!SenderOriginGuard.isOwnExtension(sender)) return false;

      if (rawMsg.type === MSG.USER_STOP_ALL) {
        if (
          !SenderOriginGuard.isTopFrameContentScript(sender) &&
          !SenderOriginGuard.isPrivilegedPanel(sender)
        ) {
          return false;
        }
        const safeStop = PayloadSanitizer.sanitize(rawMsg);
        this._stopEverything({
          conversationId: String(safeStop.conversationId || ""),
          groupId: typeof safeStop.groupId === "number" ? safeStop.groupId : null,
          tabId: sender.tab?.id ?? (typeof safeStop.tabId === "number" ? safeStop.tabId : null),
          allRunningIfUnbound: sender.tab?.id == null && !safeStop.conversationId,
          reason: "Stopped from UI",
        })
          .then((res) => sendResponse({ ok: true, result: res }))
          .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
        return true;
      }

      if (rawMsg.type === MSG.USER_OPEN_PANEL) {
        if (SenderOriginGuard.isTopFrameContentScript(sender) && sender.tab?.id != null) {
          this.enforcer.authorizeUserGestureTab(sender.tab.id);
          this.tabGroups.markTabAdoptingSync(sender.tab.id);
          this.panelHub.enableAndOpenSync(sender.tab.id, sender.tab.windowId);
          this._ensureGroupAndRecoverChat(sender.tab.id).catch(() => {});
          sendResponse({ ok: true });
        }
        return false;
      }

      if (rawMsg.type === MSG.PANEL_COMMAND) {
        if (!SenderOriginGuard.isPrivilegedPanel(sender)) {
          sendResponse({ ok: false, error: "Forbidden sender origin" });
          return false;
        }
        const safeMsg = PayloadSanitizer.sanitize(rawMsg);
        this._handlePanelCommand(safeMsg)
          .then((result) => sendResponse({ ok: true, result }))
          .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
        return true;
      }

      return false;
    });
  }

  async _resolvePanelContextTab(msg) {
    if (typeof msg.tabId === "number" && msg.tabId > 0) {
      const direct = await chrome.tabs.get(msg.tabId).catch(() => null);
      if (direct && direct.id != null) return direct;
    }
    const query =
      typeof msg.windowId === "number" && msg.windowId > 0
        ? { active: true, windowId: msg.windowId }
        : { active: true, lastFocusedWindow: true };
    const [active] = await chrome.tabs.query(query).catch(() => []);
    return active || null;
  }

  async _handlePanelSendPrompt(msg) {
    const active = await this._resolvePanelContextTab(msg);
    let binding =
      typeof msg.groupId === "number" ? this.tabGroups.getBinding(msg.groupId) : null;
    if (!binding && active?.id != null) {
      binding = await this.tabGroups.getBindingForTab(active.id);
    }
    if (!binding) {
      throw new Error("Active tab is not inside an Antigravity conversation group");
    }

    let verifiedTabCtx = null;
    if (msg.tabContext?.tabId != null) {
      const tid = Number(msg.tabContext.tabId);
      const tabBinding = await this.tabGroups.getBindingForTab(tid);
      if (tabBinding && tabBinding.groupId === binding.groupId) {
        verifiedTabCtx = msg.tabContext;
      }
    }

    const safeAttachments = Array.isArray(msg.attachments)
      ? msg.attachments.slice(0, 8).map((a) => ({
          name: String(a?.name || "attachment").slice(0, 120),
          mimeType: String(a?.mimeType || "").slice(0, 80),
          dataBase64: String(a?.dataBase64 || ""),
        }))
      : [];

    // Strict 1:1 lock: reuse bound conversationId (auto-upgraded by host only if unstarted 0-turn stub).
    const targetConversationId = binding.conversationId || "__new__";
    const chosenModel = String(msg.model || binding.model || "");
    const res = await this.transport.callHost(
      "ag_send_prompt",
      {
        conversationId: targetConversationId,
        text: String(msg.text || ""),
        projectId: String(msg.projectId || ""),
        model: chosenModel,
        tabContext: verifiedTabCtx,
        attachments: safeAttachments,
      },
      45_000
    );

    if (res?.conversationId && res.conversationId !== binding.conversationId) {
      if (binding.conversationId) {
        this._clearTitleSyncTimer(binding.conversationId);
      }
      await this.tabGroups.bindGroupToConversation(binding.groupId, res.conversationId, {
        model: res.model || chosenModel,
      });
      this._scheduleTitleSync(binding.groupId, res.conversationId);
    } else if (res?.conversationId && (res.model || chosenModel)) {
      await this.tabGroups.syncConversationMetadata(
        res.conversationId,
        "",
        res.model || chosenModel
      );
    }

    return {
      ...res,
      groupId: binding.groupId,
    };
  }

  async _handlePanelCommand(msg) {
    switch (msg.command) {
      case "ag_get_bootstrap":
        return await this.transport.callHost("ag_get_bootstrap", {
          refreshModels: Boolean(msg.refreshModels),
        });

      case "ag_get_session": {
        const cid = String(msg.conversationId || "").trim();
        const detail = await this.transport.callHost("ag_get_session", { conversationId: cid });
        if (detail?.deleted) {
          this._clearTitleSyncTimer(cid);
          await this.tabGroups.handleConversationDeleted(cid);
          return detail;
        }
        if (detail?.id && (detail.title || detail.model)) {
          await this.tabGroups.syncConversationMetadata(detail.id, detail.title || "", detail.model || "");
        }
        return detail;
      }

      case "ag_get_media_preview":
        return await this.transport.callHost(
          "ag_get_media_preview",
          {
            conversationId: String(msg.conversationId || ""),
            mediaId: String(msg.mediaId || ""),
          },
          10_000
        );

      case "ag_render_attachment_preview":
        return await this.transport.callHost(
          "ag_render_attachment_preview",
          {
            name: String(msg.name || "").slice(0, 140),
            dataBase64: String(msg.dataBase64 || ""),
          },
          12_000
        );

      case "ag_send_prompt":
        return await this._handlePanelSendPrompt(msg);

      case "ag_stop_conversation":
        return await this._stopEverything({
          conversationId: String(msg.conversationId || ""),
          groupId: typeof msg.groupId === "number" ? msg.groupId : null,
          tabId: typeof msg.tabId === "number" ? msg.tabId : null,
          reason: "Stopped from Side Panel",
        });

      case "get_page_selection": {
        const active = await this._resolvePanelContextTab(msg);
        if (!active || active.id == null || !this.urlPolicy.isAutomatableTabUrl(active.url)) {
          return { selection: "" };
        }
        if (!(await this.tabGroups.isTabInAnyGroup(active.id))) {
          return { selection: "" };
        }
        const ready = await this.injector.ensureReady(active.id);
        if (!ready) return { selection: "" };
        const resp = await chrome.tabs
          .sendMessage(active.id, { type: MSG.SCENE_GET_SELECTION }, { frameId: 0 })
          .catch(() => null);
        return { selection: resp?.result?.selection || "" };
      }

      case "ag_open_desktop_app":
        return await this.transport.callHost("ag_open_desktop_app", {});

      case "ungroup_tab":
        return await this.tabGroups.executeUserOperation({ mode: "ungroup_tab", tabId: msg.tabId });

      case "close_current_group": {
        const active = await this._resolvePanelContextTab(msg);
        const gid =
          typeof msg.groupId === "number"
            ? msg.groupId
            : active?.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE
            ? active?.groupId
            : null;
        if (typeof gid !== "number") return { ungrouped: [] };
        return await this.tabGroups.executeUserOperation({ mode: "ungroup_group", groupId: gid });
      }

      case "activate_tab": {
        const id = PayloadSanitizer.requireTabId(msg.tabId);
        await this.tabGroups.assertTabInGroup(id, "", { allowUnscoped: true });
        const tab = await chrome.tabs.update(id, { active: true });
        if (tab?.windowId != null) {
          await chrome.windows.update(tab.windowId, { focused: true });
        }
        return BrowserActionController.serializeTab(tab);
      }

      case "handle_dialog": {
        const id = PayloadSanitizer.requireTabId(msg.tabId);
        await this.tabGroups.assertTabInGroup(id, "", { allowUnscoped: true });
        return await this.debuggerPool.handleDialog(id, {
          accept: Boolean(msg.accept),
          promptText: msg.promptText,
        });
      }

      case "update_settings":
        return await this.settings.update(msg.settings || {});

      case "open_shortcuts":
        await chrome.tabs.create({ url: "chrome://extensions/shortcuts", active: true });
        return { opened: true };

      default:
        throw new Error(`Unknown panel command: ${String(msg.command)}`);
    }
  }

  async _stopEverything({
    conversationId = "",
    groupId = null,
    tabId = null,
    allRunningIfUnbound = false,
    reason = "Stopped by user",
  } = {}) {
    const localStop = await this.actions.stopAll(reason).catch(() => ({ stopped: true, reason }));
    const targetIds = new Set();

    const cleanExplicit = String(conversationId || "").trim();
    if (cleanExplicit && cleanExplicit !== "__new__") {
      targetIds.add(cleanExplicit);
    }
    if (typeof groupId === "number") {
      const grpBinding = this.tabGroups.getBinding(groupId);
      if (grpBinding?.conversationId) {
        targetIds.add(grpBinding.conversationId);
      }
    }
    if (typeof tabId === "number" && tabId > 0) {
      const tabBinding = await this.tabGroups.getBindingForTab(tabId).catch(() => null);
      if (tabBinding?.conversationId) {
        targetIds.add(tabBinding.conversationId);
      }
    }

    let hostStop = null;
    if (this.transport.isConnected) {
      if (targetIds.size > 0) {
        hostStop = await this.transport
          .callHost("ag_stop_conversation", { conversationIds: [...targetIds] }, 6000)
          .catch(() => null);
      } else if (allRunningIfUnbound) {
        const boundIds = this.tabGroups.getBoundConversationIds();
        if (boundIds.length > 0) {
          hostStop = await this.transport
            .callHost(
              "ag_stop_conversation",
              { conversationIds: boundIds, onlyRunning: true },
              6000
            )
            .catch(() => null);
        }
      }
    }

    this.panelHub.scheduleBroadcast();
    return {
      ...localStop,
      stoppedIds: hostStop?.stoppedIds || [...targetIds],
      runState: hostStop?.runState || "RUN_STATE_IDLE",
    };
  }
}

const app = new ExtensionApplication();
app.boot();
