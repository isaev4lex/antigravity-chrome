/**
 * @fileoverview 1:1 Conversation Side Panel Controller (v3.1.0):
 * - Zero native OS dropdowns: custom-crafted two-level Model Popover matching
 *   Antigravity Desktop (6 clean dynamic families + effort drill-down from `agy models`)
 *   and custom Settings switches/selectors.
 * - Immediately displays the user's real active Antigravity model.
 * - Single clean header bar, crisp SVG icons, automatic tab context attachment,
 *   1:1 Tab-Group <-> Conversation lock, and live title mirroring.
 * @license Apache-2.0
 */

import { MSG, PANEL_PORT_NAME } from "../background/constants.js";
import { SafeMarkdownRenderer } from "./markdown.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const SHORTCUT_NAMES = {
  "toggle-side-panel": "Open / close panel",
  "focus-side-panel": "Focus input",
  "stop-agent": "Stop immediately",
};

const STARTER_PROMPTS = {
  summarize: "Read this page and give me a clear, concise summary of the key points.",
  extract: "Extract the structured key facts, numbers, links, or details from this page.",
};

class SvgFactory {
  static create(width, height, childrenSpecs) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(width));
    svg.setAttribute("height", String(height));
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const spec of childrenSpecs) {
      const node = document.createElementNS(SVG_NS, spec.tag);
      for (const [k, v] of Object.entries(spec.attrs)) {
        node.setAttribute(k, v);
      }
      svg.appendChild(node);
    }
    return svg;
  }

  static check(size = 15) {
    return SvgFactory.create(size, size, [{ tag: "polyline", attrs: { points: "20 6 9 17 4 12" } }]);
  }

  static chevronRight(size = 14) {
    return SvgFactory.create(size, size, [{ tag: "polyline", attrs: { points: "9 18 15 12 9 6" } }]);
  }

  static chevronDown(size = 11) {
    return SvgFactory.create(size, size, [{ tag: "polyline", attrs: { points: "6 9 12 15 18 9" } }]);
  }

  static closeX(size = 12) {
    return SvgFactory.create(size, size, [{ tag: "path", attrs: { d: "M18 6L6 18M6 6l12 12" } }]);
  }

  static fileDoc(size = 16) {
    return SvgFactory.create(size, size, [
      { tag: "path", attrs: { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" } },
      { tag: "polyline", attrs: { points: "14 2 14 8 20 8" } },
    ]);
  }
}

const MAX_ATTACHMENTS = 8;
const MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024;
const MAX_TOTAL_FILES_BYTES = 35 * 1024 * 1024;
const MAX_INLINE_PREVIEW_BYTES = 4 * 1024 * 1024;
const WEB_NATIVE_IMAGE_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/webp",
  "image/gif",
  "image/avif",
]);
const WEB_NATIVE_IMAGE_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".jpe",
  ".jfif",
  ".webp",
  ".gif",
  ".avif",
  ".svg",
]);
const TRANSCODED_IMAGE_EXTS = new Set([
  ".heic", ".heics", ".heif", ".hif", ".avci", ".jxl",
  ".tif", ".tiff", ".bmp", ".dib", ".ico", ".cur", ".icns",
  ".jp2", ".j2k", ".psd", ".tga", ".exr", ".pbm", ".dds", ".dcm",
  ".dng", ".cr2", ".cr3", ".crw", ".nef", ".nrw", ".arw", ".srf", ".sr2",
  ".orf", ".rw2", ".raf", ".pef", ".srw", ".raw", ".rwl", ".3fr", ".iiq",
]);
const BLOCKED_EXECUTABLE_EXTS = new Set([
  ".exe", ".dll", ".msi", ".msp", ".bat", ".cmd", ".com", ".scr", ".vbs", ".ps1",
  ".app", ".dmg", ".pkg", ".mpkg", ".iso", ".dylib", ".so", ".ko", ".sys", ".elf",
  ".deb", ".rpm", ".apk", ".ipa",
]);
const SAFE_DATA_IMG_RE = /^data:image\/(?:png|jpeg|jpg|webp|gif|avif);base64,[A-Za-z0-9+/=]+$/;

class PanelPortConnection {
  constructor({ onSnapshot, onClose, onFocus }) {
    this._onSnapshot = onSnapshot;
    this._onClose = onClose;
    this._onFocus = onFocus;
    this._port = null;

    const urlParams = new URLSearchParams(location.search);
    const paramWin = Number(urlParams.get("windowId"));
    const paramTab = Number(urlParams.get("tabId"));
    this._windowId = Number.isInteger(paramWin) && paramWin > 0 ? paramWin : null;
    this._tabId = Number.isInteger(paramTab) && paramTab > 0 ? paramTab : null;
    this._retryTimer = null;
  }

  get windowId() {
    return this._windowId;
  }

  get tabId() {
    return this._tabId;
  }

  async start() {
    if (this._windowId == null || this._tabId == null) {
      try {
        const [win, activeTabs] = await Promise.all([
          chrome.windows.getCurrent().catch(() => null),
          chrome.tabs.query({ active: true, currentWindow: true }).catch(() => []),
        ]);
        if (this._windowId == null) this._windowId = win?.id ?? null;
        if (this._tabId == null) this._tabId = activeTabs[0]?.id ?? null;
      } catch {}
    }
    document.addEventListener("visibilitychange", () => {
      this._sendVisibility();
    });
    this._connect();
  }

  _sendVisibility() {
    if (!this._port || this._windowId == null) return;
    try {
      this._port.postMessage({
        type: MSG.PANEL_VISIBILITY,
        windowId: this._windowId,
        tabId: this._tabId,
        visible: !document.hidden,
      });
    } catch {}
  }

  _connect() {
    if (this._port) return;
    try {
      const port = chrome.runtime.connect({ name: PANEL_PORT_NAME });
      this._port = port;
      if (this._windowId != null) {
        port.postMessage({
          type: MSG.PANEL_HELLO,
          windowId: this._windowId,
          tabId: this._tabId,
          visible: !document.hidden,
        });
      }
      port.onMessage.addListener((msg) => {
        if (!msg || typeof msg !== "object") return;
        if (msg.type === MSG.PANEL_CLOSE) this._onClose();
        else if (msg.type === MSG.PANEL_FOCUS) this._onFocus();
        else if (msg.type === MSG.PANEL_STATE && msg.snapshot) this._onSnapshot(msg.snapshot);
      });
      port.onDisconnect.addListener(() => {
        if (this._port === port) {
          this._port = null;
          this._scheduleRetry();
        }
      });
    } catch {
      this._port = null;
      this._scheduleRetry();
    }
  }

  _scheduleRetry() {
    if (this._retryTimer) return;
    this._retryTimer = setTimeout(() => {
      this._retryTimer = null;
      this._connect();
    }, 450);
  }
}

class ConversationSidePanel {
  constructor() {
    this._els = {
      tabFavicon: document.getElementById("tab-favicon"),
      headerTitle: document.getElementById("header-title"),
      headerSub: document.getElementById("header-sub"),
      btnLeaveGroup: document.getElementById("btn-leave-group"),
      btnOpenSettings: document.getElementById("btn-open-settings"),

      dialogBanner: document.getElementById("dialog-banner"),
      dialogTitle: document.getElementById("dialog-title"),
      dialogMessage: document.getElementById("dialog-message"),
      dialogPromptInput: document.getElementById("dialog-prompt-input"),
      btnDialogAccept: document.getElementById("btn-dialog-accept"),
      btnDialogDismiss: document.getElementById("btn-dialog-dismiss"),

      emptyState: document.getElementById("empty-state"),
      emptyHeading: document.getElementById("empty-heading"),
      starterList: document.getElementById("starter-list"),
      chatMessages: document.getElementById("chat-messages"),

      runningBar: document.getElementById("running-bar"),
      runningLabel: document.getElementById("running-label"),

      modelPopover: document.getElementById("model-popover"),
      modelPopoverBody: document.getElementById("model-popover-body"),

      composerForm: document.getElementById("composer-form"),
      fileInput: document.getElementById("file-input"),
      selectionRow: document.getElementById("selection-row"),
      selectionLabel: document.getElementById("selection-label"),
      btnClearSelection: document.getElementById("btn-clear-selection"),
      attachmentsRow: document.getElementById("attachments-row"),
      promptInput: document.getElementById("prompt-input"),
      btnAttachMedia: document.getElementById("btn-attach-media"),
      btnModelPicker: document.getElementById("btn-model-picker"),
      btnEffortPicker: document.getElementById("btn-effort-picker"),
      modelTriggerFamily: document.getElementById("model-trigger-family"),
      modelTriggerVariant: document.getElementById("model-trigger-variant"),
      modelTriggerChevron: document.getElementById("model-trigger-chevron"),
      effortTriggerChevron: document.getElementById("effort-trigger-chevron"),
      btnStop: document.getElementById("btn-stop"),
      btnSend: document.getElementById("btn-send"),
      composerError: document.getElementById("composer-error"),

      settingsDrawer: document.getElementById("settings-drawer"),
      btnCloseDrawer: document.getElementById("btn-close-drawer"),
      tabsGroupCard: document.getElementById("tabs-group-card"),
      btnCloseGroup: document.getElementById("btn-close-group"),
      groupedTabsList: document.getElementById("grouped-tabs-list"),
      swAutoDetach: document.getElementById("sw-autodetach"),
      projectCard: document.getElementById("project-card"),
      btnProjectPicker: document.getElementById("btn-project-picker"),
      projectPickerLabel: document.getElementById("project-picker-label"),
      projectOptions: document.getElementById("project-options"),
      btnCustomizeShortcuts: document.getElementById("btn-customize-shortcuts"),
      shortcutRows: document.getElementById("shortcut-rows"),
      btnOpenApp: document.getElementById("btn-open-app"),
      imageLightbox: document.getElementById("image-lightbox"),
      lightboxImg: document.getElementById("lightbox-img"),
      btnCloseLightbox: document.getElementById("btn-close-lightbox"),
    };

    this._snap = null;
    /** @type {number | null} */
    this._boundGroupId = null;
    this._conversationId = "";
    this._activeModelId = "";
    this._conversationModelOverride = "";
    this._activeDialogKey = "";

    /** @type {Array<{ id: string, label: string, family: string, variant: string }>} */
    this._models = [];
    /** @type {Array<{ family: string, defaultId: string, variants: Array<{ id: string, variant: string, label: string }> }>} */
    this._families = [];
    /** @type {Map<string, { id: string, label: string, family: string, variant: string }>} */
    this._modelById = new Map();
    /** @type {Map<string, string>} family -> preferred modelId for that family */
    this._familySelectedVariant = new Map();

    this._selectedModelId = "";
    this._hasExplicitUserModel = false;
    this._lastModelsSyncTs = 0;
    this._popoverOpen = false;
    /** @type {"model" | "effort" | null} */
    this._popoverMode = null;

    /** @type {Array<{ id: string, name: string }>} */
    this._projects = [];
    this._preferredProjectId = "";

    this._chatRunState = "RUN_STATE_IDLE";
    this._chatActiveStep = "";
    this._renderedSignature = "";
    this._hasPendingAssistantCard = false;
    /** @type {Set<string>} */
    this._expandedMessageKeys = new Set();
    /** @type {Set<string>} */
    this._expandedStepKeys = new Set();
    /** @type {{ text: string, attachments: Array<any>, ts: number } | null} */
    this._optimisticUserTurn = null;

    this._pageSelection = "";
    /**
     * @type {Array<{
     *   localId: string,
     *   name: string,
     *   mimeType: string,
     *   sizeBytes: number,
     *   isImage: boolean,
     *   previewUrl: string,
     *   objectUrl: string,
     *   dataBase64: string
     * }>}
     */
    this._pendingAttachments = [];
    /** @type {Map<string, string>} mediaId -> verified dataUrl */
    this._mediaPreviewCache = new Map();
    /** @type {Set<string>} */
    this._mediaPreviewInflight = new Set();

    this._lastNativePasteTs = 0;
    this._lastNativeCopyTs = 0;
    this._lastNativeCutTs = 0;
    this._dragDepth = 0;

    this._sending = false;
    this._stopping = false;
    this._stopSeq = 0;
    this._pollTimer = null;

    this._port = new PanelPortConnection({
      onSnapshot: (snap) => this._handleSnapshot(snap),
      onClose: () => window.close(),
      onFocus: () => this._els.promptInput?.focus(),
    });
  }

  async init() {
    this._bindEvents();
    this._els.promptInput.focus();

    try {
      const saved = await chrome.storage.local.get({
        userSelectedModelId: "",
        preferredProjectId: "",
        userFamilyVariantsMap: {},
      });
      this._selectedModelId =
        typeof saved.userSelectedModelId === "string" ? saved.userSelectedModelId : "";
      this._hasExplicitUserModel = Boolean(this._selectedModelId);
      this._preferredProjectId =
        typeof saved.preferredProjectId === "string" ? saved.preferredProjectId : "";
      if (saved.userFamilyVariantsMap && typeof saved.userFamilyVariantsMap === "object") {
        for (const [fam, id] of Object.entries(saved.userFamilyVariantsMap)) {
          if (typeof id === "string") this._familySelectedVariant.set(fam, id);
        }
      }
      chrome.storage.local.remove(["preferredModelId", "familyVariantsMap"]).catch(() => {});
    } catch {}

    await this._port.start();
    await Promise.all([this.loadBootstrap(false), this.refreshPageSelection()]);
    if (!document.activeElement || document.activeElement === document.body) {
      this._els.promptInput.focus();
    }
    this._startAdaptivePolling();
  }

  async _rpc(command, extra = {}) {
    const resp = await chrome.runtime.sendMessage({
      type: MSG.PANEL_COMMAND,
      command,
      windowId: this._port.windowId,
      tabId: extra.tabId ?? this._snap?.currentTab?.tabId ?? this._port.tabId,
      ...extra,
    });
    if (!resp?.ok) {
      throw new Error(resp?.error || `Command ${command} failed`);
    }
    return resp.result;
  }

  _bindEvents() {
    this._els.btnLeaveGroup.addEventListener("click", () => {
      this._rpc("close_current_group", { groupId: this._boundGroupId }).catch(() => {});
    });

    this._els.btnOpenSettings.addEventListener("click", () => {
      this._closeModelPopover();
      this._els.settingsDrawer.classList.remove("hidden");
    });

    this._els.btnCloseDrawer.addEventListener("click", () => {
      this._els.settingsDrawer.classList.add("hidden");
      this._els.projectOptions.classList.add("hidden");
      this._els.btnProjectPicker.setAttribute("aria-expanded", "false");
    });

    this._els.btnOpenApp.addEventListener("click", () => {
      this._rpc("ag_open_desktop_app").catch((e) => this._showError(e.message));
    });

    this._els.btnCloseLightbox?.addEventListener("click", () => this._closeLightbox());
    this._els.imageLightbox?.addEventListener("click", (ev) => {
      if (ev.target === this._els.imageLightbox) {
        this._closeLightbox();
      }
    });

    this._bindClipboardAndKeyboardShortcuts();
    this._bindDragDropAndDismissEvents();
    this._bindDialogAndPopoverEvents();
    this._bindComposerAndSettingsEvents();
  }

  _bindClipboardAndKeyboardShortcuts() {
    window.addEventListener(
      "paste",
      (ev) => {
        this._lastNativePasteTs = performance.now();
        this._handlePasteEvent(ev);
      },
      true
    );
    window.addEventListener(
      "copy",
      () => {
        this._lastNativeCopyTs = performance.now();
      },
      true
    );
    window.addEventListener(
      "cut",
      () => {
        this._lastNativeCutTs = performance.now();
      },
      true
    );

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (this._els.imageLightbox && !this._els.imageLightbox.classList.contains("hidden")) {
          this._closeLightbox();
          ev.stopPropagation();
        } else if (this._popoverOpen) {
          this._closeModelPopover();
          ev.stopPropagation();
        } else if (!this._els.settingsDrawer.classList.contains("hidden")) {
          this._els.settingsDrawer.classList.add("hidden");
        }
        return;
      }

      if (!(ev.metaKey || ev.ctrlKey) || ev.altKey || ev.shiftKey) return;
      if (!this._els.settingsDrawer.classList.contains("hidden")) return;

      const keyLower = (ev.key || "").toLowerCase();
      if (ev.code === "KeyV" || keyLower === "v") {
        const downTs = performance.now();
        setTimeout(() => {
          if (this._lastNativePasteTs >= downTs - 8) return;
          this._fallbackClipboardPaste();
        }, 28);
        return;
      }

      if (document.activeElement !== this._els.promptInput) return;
      const el = this._els.promptInput;
      if (ev.code === "KeyA" || keyLower === "a") {
        ev.preventDefault();
        el.select();
      } else if (ev.code === "KeyC" || keyLower === "c") {
        const selText = el.value.slice(el.selectionStart, el.selectionEnd);
        if (selText) {
          const downTs = performance.now();
          setTimeout(() => {
            if (this._lastNativeCopyTs < downTs - 8) {
              navigator.clipboard?.writeText(selText).catch(() => {});
            }
          }, 28);
        }
      } else if (ev.code === "KeyX" || keyLower === "x") {
        const start = el.selectionStart;
        const end = el.selectionEnd;
        const selText = el.value.slice(start, end);
        if (selText) {
          const downTs = performance.now();
          setTimeout(() => {
            if (this._lastNativeCutTs < downTs - 8) {
              navigator.clipboard?.writeText(selText).catch(() => {});
              el.setRangeText("", start, end, "end");
              this._syncComposerHeight();
            }
          }, 28);
        }
      }
    });
  }

  _bindDragDropAndDismissEvents() {
    document.addEventListener("dragenter", (ev) => {
      if (!ev.dataTransfer?.types?.includes("Files")) return;
      ev.preventDefault();
      this._dragDepth += 1;
      this._els.composerForm.classList.add("drag-over");
    });

    document.addEventListener("dragover", (ev) => {
      if (!ev.dataTransfer?.types?.includes("Files")) return;
      ev.preventDefault();
      ev.dataTransfer.dropEffect = "copy";
      this._els.composerForm.classList.add("drag-over");
    });

    document.addEventListener("dragleave", (ev) => {
      if (!ev.dataTransfer?.types?.includes("Files")) return;
      this._dragDepth = Math.max(0, this._dragDepth - 1);
      if (this._dragDepth === 0) {
        this._els.composerForm.classList.remove("drag-over");
      }
    });

    document.addEventListener("drop", (ev) => {
      if (!ev.dataTransfer?.types?.includes("Files")) return;
      ev.preventDefault();
      this._dragDepth = 0;
      this._els.composerForm.classList.remove("drag-over");
      if (ev.dataTransfer.files?.length) {
        this._ingestAttachmentFiles(ev.dataTransfer.files);
      }
    });

    document.addEventListener("pointerdown", (ev) => {
      if (!this._popoverOpen) return;
      const target = /** @type {Node} */ (ev.target);
      if (
        !this._els.modelPopover.contains(target) &&
        !this._els.btnModelPicker.contains(target) &&
        !this._els.btnEffortPicker.contains(target)
      ) {
        this._closeModelPopover();
      }
    });

    this._els.composerForm.addEventListener("mousedown", (ev) => {
      const target = /** @type {HTMLElement} */ (ev.target);
      if (target.closest("button") || target === this._els.promptInput) return;
      requestAnimationFrame(() => this._els.promptInput.focus());
    });

    window.addEventListener("focus", () => this.refreshPageSelection());
  }

  _bindDialogAndPopoverEvents() {
    const submitActiveDialog = (accept) => {
      const d = this._snap?.openDialogs?.[0];
      if (!d) return;
      const promptText =
        accept && d.type === "prompt" ? this._els.dialogPromptInput.value : undefined;
      this._rpc("handle_dialog", {
        tabId: d.tabId,
        accept,
        ...(promptText !== undefined ? { promptText } : {}),
      }).catch(() => {});
    };

    this._els.btnDialogAccept.addEventListener("click", () => submitActiveDialog(true));
    this._els.btnDialogDismiss.addEventListener("click", () => submitActiveDialog(false));
    this._els.dialogPromptInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitActiveDialog(true);
      } else if (ev.key === "Escape" && this._snap?.openDialogs?.[0]?.type !== "alert") {
        ev.preventDefault();
        submitActiveDialog(false);
      }
    });

    this._els.modelPopover.addEventListener("keydown", (ev) => {
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(ev.key)) return;
      const opts = [...this._els.modelPopoverBody.querySelectorAll('[role="option"]')];
      if (opts.length === 0) return;
      ev.preventDefault();
      const curIdx = opts.indexOf(/** @type {HTMLElement} */ (document.activeElement));
      let nextIdx = 0;
      if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = opts.length - 1;
      else if (ev.key === "ArrowDown") nextIdx = curIdx < 0 ? 0 : (curIdx + 1) % opts.length;
      else if (ev.key === "ArrowUp") nextIdx = curIdx <= 0 ? opts.length - 1 : curIdx - 1;
      opts[nextIdx]?.focus();
    });
  }

  _bindComposerAndSettingsEvents() {
    for (const btn of this._els.emptyState.querySelectorAll(".starter-row")) {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-action") || "";
        const prompt = STARTER_PROMPTS[key];
        if (!prompt) return;
        this._els.promptInput.value = prompt;
        this._syncComposerHeight();
        this._sendPrompt();
      });
    }

    this._els.btnAttachMedia.addEventListener("click", () => {
      this._closeModelPopover();
      this._els.fileInput.click();
    });

    this._els.fileInput.addEventListener("change", () => {
      if (this._els.fileInput.files?.length) {
        this._ingestAttachmentFiles(this._els.fileInput.files);
      }
      this._els.fileInput.value = "";
    });

    this._els.btnModelPicker.addEventListener("click", () => {
      if (this._sending) return;
      if (this._popoverOpen && this._popoverMode === "model") {
        this._closeModelPopover();
      } else {
        this._openModelPopover("model");
      }
    });

    this._els.btnEffortPicker.addEventListener("click", () => {
      if (this._sending) return;
      if (this._popoverOpen && this._popoverMode === "effort") {
        this._closeModelPopover();
      } else {
        this._openModelPopover("effort");
      }
    });

    this._els.btnClearSelection.addEventListener("click", () => {
      this._pageSelection = "";
      this._renderSelectionChip();
    });

    this._els.btnStop.addEventListener("click", () => {
      this._stopConversation();
    });

    this._els.promptInput.addEventListener("input", () => {
      this._syncComposerHeight();
      this._els.composerError.classList.add("hidden");
    });

    this._els.promptInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) {
        ev.preventDefault();
        this._sendPrompt();
      }
    });

    this._els.btnSend.addEventListener("click", () => this._sendPrompt());
    this._els.composerForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      this._sendPrompt();
    });

    this._els.swAutoDetach.addEventListener("click", () => {
      const next = this._els.swAutoDetach.getAttribute("aria-checked") !== "true";
      this._els.swAutoDetach.setAttribute("aria-checked", String(next));
      this._rpc("update_settings", { settings: { autoDetachDebugger: next } }).catch(() => {});
    });

    this._els.btnProjectPicker.addEventListener("click", () => {
      const open = this._els.projectOptions.classList.toggle("hidden") === false;
      this._els.btnProjectPicker.setAttribute("aria-expanded", String(open));
    });

    this._els.btnCustomizeShortcuts.addEventListener("click", () => {
      this._rpc("open_shortcuts").catch(() => {});
    });

    this._els.btnCloseGroup.addEventListener("click", () => {
      this._rpc("close_current_group", { groupId: this._boundGroupId }).catch(() => {});
    });
  }

  async loadBootstrap(refreshModels = false) {
    try {
      const data = await this._rpc("ag_get_bootstrap", { refreshModels });
      this._lastModelsSyncTs = Date.now();
      this._models = Array.isArray(data.models) ? data.models : [];
      this._families = Array.isArray(data.modelFamilies) ? data.modelFamilies : [];
      this._projects = Array.isArray(data.projects) ? data.projects : [];

      this._modelById.clear();
      for (const m of this._models) {
        if (m?.id) {
          this._modelById.set(m.id, m);
        }
      }

      // Prune any removed or renamed families/variants so stale entries never linger
      const liveFamilies = new Set(this._families.map((f) => f.family));
      for (const [fam, id] of [...this._familySelectedVariant.entries()]) {
        if (!liveFamilies.has(fam) || !this._modelById.has(id)) {
          this._familySelectedVariant.delete(fam);
        }
      }

      for (const fam of this._families) {
        const savedVar = this._familySelectedVariant.get(fam.family);
        if (!savedVar || !this._modelById.has(savedVar)) {
          this._familySelectedVariant.set(fam.family, fam.defaultId);
        }
      }

      // Resolve real active model strictly against Antigravity's live catalog (never auto-persisting server defaults)
      if (
        !this._hasExplicitUserModel ||
        !this._selectedModelId ||
        !this._modelById.has(this._selectedModelId)
      ) {
        if (this._selectedModelId && !this._modelById.has(this._selectedModelId)) {
          this._hasExplicitUserModel = false;
        }
        const desktopModel = typeof data.defaultModelId === "string" ? data.defaultModelId : "";
        if (desktopModel && this._modelById.has(desktopModel)) {
          this._selectedModelId = desktopModel;
        } else if (this._families.length > 0) {
          this._selectedModelId = this._families[0].defaultId;
        } else {
          this._selectedModelId = "";
        }
      }

      const activeMeta = this._modelById.get(this._selectedModelId);
      if (this._hasExplicitUserModel && activeMeta?.family) {
        this._familySelectedVariant.set(activeMeta.family, activeMeta.id);
      }

      this._renderModelTrigger();
      this._renderProjectOptions();
    } catch {
      this._renderModelTrigger();
    }
  }

  _getEffectiveModelId() {
    if (this._conversationId) {
      return (
        this._conversationModelOverride ||
        this._activeModelId ||
        this._selectedModelId
      );
    }
    return this._selectedModelId;
  }

  _selectModelId(modelId) {
    const meta = this._modelById.get(modelId);
    if (!meta) return;
    this._selectedModelId = meta.id;
    this._hasExplicitUserModel = true;
    if (this._conversationId) {
      this._conversationModelOverride = meta.id;
    }
    if (meta.family) {
      this._familySelectedVariant.set(meta.family, meta.id);
    }
    this._persistModelChoice(meta);
    this._renderModelTrigger();
    this._closeModelPopover();
    this._els.promptInput.focus();
  }

  _persistModelChoice(meta) {
    const mapObj = Object.fromEntries(this._familySelectedVariant.entries());
    chrome.storage.local
      .set({
        userSelectedModelId: meta.id,
        userFamilyVariantsMap: mapObj,
      })
      .catch(() => {});
  }

  _selectFamily(famObj) {
    if (!famObj || !Array.isArray(famObj.variants) || famObj.variants.length === 0) return;
    const currentMeta = this._modelById.get(this._getEffectiveModelId()) || null;
    const currentVariantLower = (currentMeta?.variant || "").toLowerCase();

    // Keep the user's current effort tier when available; otherwise fall back to remembered or family default (never XHigh)
    let targetId = "";
    if (currentVariantLower) {
      const sameTier = famObj.variants.find(
        (v) => (v.variant || "").toLowerCase() === currentVariantLower
      );
      if (sameTier) {
        targetId = sameTier.id;
      } else {
        targetId =
          this._familySelectedVariant.get(famObj.family) ||
          famObj.defaultId ||
          famObj.variants[0].id;
      }
    } else {
      targetId =
        this._familySelectedVariant.get(famObj.family) ||
        famObj.defaultId ||
        famObj.variants[0].id;
    }

    this._selectModelId(targetId);
  }

  /**
   * Opens either the Model list (with 5h & weekly limits) or the compact Effort list.
   * @param {"model" | "effort"} mode
   */
  async _openModelPopover(mode = "model") {
    if (this._families.length === 0) {
      await this.loadBootstrap(true);
      if (this._families.length === 0) return;
    }
    this._popoverOpen = true;
    this._popoverMode = mode;

    this._els.btnModelPicker.setAttribute("aria-expanded", String(mode === "model"));
    this._els.btnEffortPicker.setAttribute("aria-expanded", String(mode === "effort"));
    this._els.modelPopover.classList.toggle("compact-effort", mode === "effort");
    this._els.modelPopover.classList.remove("hidden");

    if (mode === "effort") {
      // Align compact effort menu cleanly above the effort button
      const wrapRect = this._els.composerForm.parentElement?.getBoundingClientRect();
      const btnRect = this._els.btnEffortPicker.getBoundingClientRect();
      if (wrapRect && btnRect.width > 0) {
        const rawLeft = Math.round(btnRect.left - wrapRect.left);
        const maxLeft = Math.max(10, Math.round(wrapRect.width - 156));
        this._els.modelPopover.style.left = `${Math.max(10, Math.min(rawLeft, maxLeft))}px`;
      } else {
        this._els.modelPopover.style.left = "10px";
      }
    } else {
      this._els.modelPopover.style.left = "";
    }

    this._renderModelPopoverContent();
    const activeOpt =
      this._els.modelPopoverBody.querySelector('[role="option"][aria-selected="true"]') ||
      this._els.modelPopoverBody.querySelector('[role="option"]');
    activeOpt?.focus();

    if (Date.now() - this._lastModelsSyncTs > 15_000) {
      this.loadBootstrap(true);
    }
  }

  _closeModelPopover() {
    this._popoverOpen = false;
    this._popoverMode = null;
    this._els.btnModelPicker.setAttribute("aria-expanded", "false");
    this._els.btnEffortPicker.setAttribute("aria-expanded", "false");
    this._els.modelPopover.classList.remove("compact-effort");
    this._els.modelPopover.style.left = "";
    this._els.modelPopover.classList.add("hidden");
  }

  static _quotaToneClass(pct) {
    if (typeof pct !== "number") return "";
    if (pct <= 5) return " low";
    if (pct <= 25) return " warn";
    return "";
  }

  _renderModelPopoverContent() {
    const body = this._els.modelPopoverBody;
    const effectiveModelId = this._getEffectiveModelId();
    const currentMeta = this._modelById.get(effectiveModelId) || null;

    // Mode 1: Clean Compact Effort Popover (ONLY effort tiers, zero model repetition)
    if (this._popoverMode === "effort") {
      const famObj =
        this._families.find((f) => f.family === currentMeta?.family) || this._families[0];
      if (famObj && famObj.variants.length > 0) {
        const header = document.createElement("div");
        header.className = "popover-header";
        const titleSpan = document.createElement("span");
        titleSpan.textContent = "Effort";
        header.appendChild(titleSpan);

        const rows = famObj.variants.map((v) => {
          const isSelected = v.id === effectiveModelId;
          const btn = document.createElement("button");
          btn.type = "button";
          btn.setAttribute("role", "option");
          btn.setAttribute("aria-selected", String(isSelected));
          btn.className = `effort-direct-row${isSelected ? " selected" : ""}`;
          const labelSpan = document.createElement("span");
          labelSpan.textContent = v.variant || v.label;
          btn.appendChild(labelSpan);
          if (isSelected) {
            btn.appendChild(SvgFactory.check(15));
          }
          btn.addEventListener("click", () => this._selectModelId(v.id));
          return btn;
        });

        body.replaceChildren(header, ...rows);
        return;
      }
    }

    // Mode 2: Clean Model List ONLY + Live 5h & Weekly Remaining Quota Columns
    const hasAnyQuota = this._families.some(
      (f) => f.quota && (typeof f.quota.fiveHourPct === "number" || typeof f.quota.weeklyPct === "number")
    );

    const header = document.createElement("div");
    header.className = "popover-header";
    const hLeft = document.createElement("span");
    hLeft.textContent = "Model";
    header.appendChild(hLeft);

    if (hasAnyQuota) {
      const hRight = document.createElement("div");
      hRight.className = "quota-cols-head";
      const c5 = document.createElement("span");
      c5.className = "quota-col-lbl";
      c5.title = "5-hour limit remaining";
      c5.textContent = "5h";
      const c7 = document.createElement("span");
      c7.className = "quota-col-lbl";
      c7.title = "Weekly limit remaining";
      c7.textContent = "7d";
      hRight.append(c5, c7);
      header.appendChild(hRight);
    }

    const rows = this._families.map((fam) => {
      const isActiveFamily = currentMeta?.family === fam.family;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", String(isActiveFamily));
      btn.className = `model-select-row${isActiveFamily ? " selected" : ""}`;

      const left = document.createElement("div");
      left.className = "model-select-left";
      const nameSpan = document.createElement("span");
      nameSpan.className = "model-row-name";
      nameSpan.textContent = fam.family;
      left.appendChild(nameSpan);

      if (isActiveFamily) {
        const chk = document.createElement("span");
        chk.className = "model-check";
        chk.appendChild(SvgFactory.check(14));
        left.appendChild(chk);
      }
      btn.appendChild(left);

      if (hasAnyQuota) {
        const q = fam.quota || {};
        const qWrap = document.createElement("div");
        qWrap.className = "quota-cols";

        const v5 = document.createElement("span");
        v5.className = `quota-val${ConversationSidePanel._quotaToneClass(q.fiveHourPct)}`;
        v5.textContent = typeof q.fiveHourPct === "number" ? `${q.fiveHourPct}%` : "-";

        const v7 = document.createElement("span");
        v7.className = `quota-val${ConversationSidePanel._quotaToneClass(q.weeklyPct)}`;
        v7.textContent = typeof q.weeklyPct === "number" ? `${q.weeklyPct}%` : "-";

        const hints = [q.fiveHourHint, q.weeklyHint].filter(Boolean).join(" ");
        if (hints) {
          btn.title = hints;
        }

        qWrap.append(v5, v7);
        btn.appendChild(qWrap);
      }

      btn.addEventListener("click", () => this._selectFamily(fam));
      return btn;
    });

    body.replaceChildren(header, ...rows);
  }

  _renderModelTrigger() {
    const modelIdToDisplay = this._getEffectiveModelId();
    const meta = this._modelById.get(modelIdToDisplay);
    const famObj = meta ? this._families.find((f) => f.family === meta.family) : null;
    const showEffortBtn = Boolean(meta?.variant && (!famObj || famObj.variants.length > 1));

    if (meta) {
      this._els.modelTriggerFamily.textContent = meta.family || meta.label;
      this._els.modelTriggerVariant.textContent = meta.variant || "";
    } else if (modelIdToDisplay) {
      this._els.modelTriggerFamily.textContent = modelIdToDisplay;
      this._els.modelTriggerVariant.textContent = "";
    }

    this._els.btnEffortPicker.classList.toggle("hidden", !showEffortBtn);
    this._els.btnModelPicker.classList.remove("locked");
    this._els.btnEffortPicker.classList.remove("locked");
    this._els.modelTriggerChevron.classList.remove("hidden");
    this._els.effortTriggerChevron.classList.remove("hidden");
    this._els.btnModelPicker.title = "Choose model";
    this._els.btnEffortPicker.title = "Choose effort level";
    if (this._popoverOpen) {
      this._renderModelPopoverContent();
    }
  }

  _renderProjectOptions() {
    this._els.projectCard.classList.toggle("hidden", this._projects.length === 0);
    if (this._projects.length === 0) return;

    const allItems = [{ id: "", name: "No project folder" }, ...this._projects];
    const current = allItems.find((p) => p.id === this._preferredProjectId) || allItems[0];
    this._els.projectPickerLabel.textContent = current.name;

    this._els.projectOptions.replaceChildren(
      ...allItems.map((item) => {
        const isSelected = item.id === current.id;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.setAttribute("role", "option");
        btn.setAttribute("aria-selected", String(isSelected));
        btn.className = `inline-opt-btn${isSelected ? " selected" : ""}`;
        const span = document.createElement("span");
        span.textContent = item.name;
        btn.appendChild(span);
        if (isSelected) {
          btn.appendChild(SvgFactory.check(14));
        }
        btn.addEventListener("click", () => {
          this._preferredProjectId = item.id;
          chrome.storage.local.set({ preferredProjectId: item.id }).catch(() => {});
          this._els.projectOptions.classList.add("hidden");
          this._els.btnProjectPicker.setAttribute("aria-expanded", "false");
          this._renderProjectOptions();
        });
        return btn;
      })
    );
  }

  _startAdaptivePolling() {
    const tick = async () => {
      const busy =
        this._chatRunState === "RUN_STATE_RUNNING" ||
        (this._snap?.activeActionCount || 0) > 0;
      const delay = busy ? 900 : 3500;

      if (!document.hidden && this._conversationId) {
        await this._refreshConversation(false);
      }
      this._pollTimer = setTimeout(tick, delay);
    };
    this._pollTimer = setTimeout(tick, 1000);
  }

  async refreshPageSelection() {
    try {
      const res = await this._rpc("get_page_selection");
      if (res?.selection) {
        this._pageSelection = String(res.selection);
        this._renderSelectionChip();
      }
    } catch {}
  }

  _handleSnapshot(snap) {
    // Close ONLY if this panel was already bound to a group that has since been ungrouped
    if (
      !document.hidden &&
      this._boundGroupId !== null &&
      !snap.activeGroup &&
      !snap.adoptingActiveTab
    ) {
      window.close();
      return;
    }

    const prevTabId = this._snap?.currentTab?.tabId;
    this._snap = snap;

    if (snap.currentTab?.tabId !== prevTabId) {
      this.refreshPageSelection();
    }

    const cur = snap.currentTab;
    const grp = snap.activeGroup;

    // 1. Favicon & Group Sync
    if (cur) {
      this._els.tabFavicon.src = cur.favIconUrl || "../icons/icon-16.png";
      this._els.tabFavicon.onerror = () => {
        this._els.tabFavicon.src = "../icons/icon-16.png";
      };
      this._els.btnLeaveGroup.disabled = false;
    } else {
      this._els.tabFavicon.src = "../icons/icon-16.png";
      this._els.btnLeaveGroup.disabled = true;
    }

    // 2. 1:1 Group <-> Conversation State
    if (grp) {
      const switchedGroup = grp.groupId !== this._boundGroupId;
      const boundChanged = grp.conversationId !== this._conversationId;
      this._boundGroupId = grp.groupId;

      if (switchedGroup || boundChanged) {
        const wasSameGroupBind = !switchedGroup && Boolean(grp.conversationId);
        this._conversationId = grp.conversationId || "";
        if (switchedGroup) {
          this._activeModelId = grp.model || "";
          this._conversationModelOverride = "";
          this._chatRunState = "RUN_STATE_IDLE";
          this._chatActiveStep = "";
          this._hasPendingAssistantCard = false;
          this._optimisticUserTurn = null;
          this._expandedMessageKeys.clear();
          this._expandedStepKeys.clear();
        } else if (grp.model) {
          this._activeModelId = grp.model;
        }
        this._renderedSignature = "";
        if (!wasSameGroupBind) {
          this._els.chatMessages.replaceChildren();
        }

        if (this._conversationId) {
          this._showConversationStage();
          this._refreshConversation(true);
        } else {
          this._showEmptyNewChatStage();
        }
      }

      if (grp.model && !this._activeModelId) {
        this._activeModelId = grp.model;
      }

      this._updateHeaderDisplay(cur, grp);
      this._renderGroupedTabs(grp.tabs || []);
      this._renderModelTrigger();
    } else {
      this._els.headerTitle.textContent = cur?.host || "Antigravity";
      this._els.headerSub.classList.add("hidden");
      this._renderGroupedTabs([]);
    }

    this._renderSelectionChip();

    // 3. JS Dialog Banner (alert / confirm / prompt / beforeunload)
    const dlg = snap.openDialogs?.[0] || null;
    if (dlg) {
      const dlgKey = `${dlg.tabId}:${dlg.ts || ""}:${dlg.type}`;
      this._els.dialogBanner.classList.remove("hidden");
      this._els.dialogTitle.textContent = `Page ${dlg.type} dialog`;
      this._els.dialogMessage.textContent = dlg.message || "(empty)";
      this._els.btnDialogDismiss.classList.toggle("hidden", dlg.type === "alert");

      const isPrompt = dlg.type === "prompt";
      this._els.dialogPromptInput.classList.toggle("hidden", !isPrompt);
      if (this._activeDialogKey !== dlgKey) {
        this._activeDialogKey = dlgKey;
        if (isPrompt) {
          this._els.dialogPromptInput.value = dlg.defaultPrompt || "";
          this._els.dialogPromptInput.focus();
        }
      }
    } else {
      this._activeDialogKey = "";
      this._els.dialogBanner.classList.add("hidden");
      this._els.dialogPromptInput.classList.add("hidden");
    }

    // 4. Settings Switches & Shortcuts
    if (Array.isArray(snap.shortcuts) && snap.shortcuts.length > 0) {
      this._renderShortcuts(snap.shortcuts);
    }

    if (snap.settings) {
      this._els.swAutoDetach.setAttribute(
        "aria-checked",
        String(snap.settings.autoDetachDebugger !== false)
      );
    }

    this._renderRunningState();
  }

  _updateHeaderDisplay(cur, grp) {
    const hasWebPage = Boolean(cur?.automatable && cur?.host);
    const domainLabel = hasWebPage ? cur.host : cur?.automatable ? cur?.title || "Current tab" : "New Chat";

    // Adapt empty-state copy & page-summary actions to whether an actual webpage is open
    if (this._els.emptyHeading && this._els.starterList) {
      this._els.emptyHeading.textContent = cur?.automatable
        ? "How can I help on this page?"
        : "What would you like to do?";
      this._els.starterList.classList.toggle("hidden", !cur?.automatable);
    }

    if (!this._conversationId) {
      this._els.headerTitle.textContent = domainLabel;
      this._els.headerSub.classList.add("hidden");
      return;
    }

    const chatTitle =
      grp?.title && grp.title !== "Antigravity" ? grp.title : this._els.headerTitle.textContent;
    this._els.headerTitle.textContent = chatTitle || "Antigravity";
    const tabCount = grp?.tabs?.length || 1;
    this._els.headerSub.textContent =
      tabCount > 1 ? `${domainLabel} · ${tabCount} tabs` : domainLabel;
    this._els.headerSub.classList.remove("hidden");
  }

  _showEmptyNewChatStage() {
    this._els.emptyState.classList.remove("hidden");
    this._els.chatMessages.classList.add("hidden");
    this._els.promptInput.placeholder = "Ask anything, paste an image (⌘V), or attach files...";
    this._renderModelTrigger();
  }

  _showConversationStage() {
    this._els.emptyState.classList.add("hidden");
    this._els.chatMessages.classList.remove("hidden");
    this._els.promptInput.placeholder = "Reply or paste media (⌘V)...";
    this._renderModelTrigger();
  }

  async _refreshConversation(forceScroll) {
    const cid = this._conversationId;
    if (!cid) return;
    try {
      const detail = await this._rpc("ag_get_session", { conversationId: cid });
      if (cid !== this._conversationId) return;
      if (detail?.deleted) {
        window.close();
        return;
      }

      if (detail.title) {
        this._els.headerTitle.textContent = detail.title;
        const cur = this._snap?.currentTab;
        const domainLabel = cur?.host || cur?.title || "Current tab";
        const tabCount = this._snap?.activeGroup?.tabs?.length || 1;
        this._els.headerSub.textContent =
          tabCount > 1 ? `${domainLabel} · ${tabCount} tabs` : domainLabel;
        this._els.headerSub.classList.remove("hidden");
      }
      if (detail.model) {
        this._activeModelId = detail.model;
        if (this._conversationModelOverride && detail.model === this._conversationModelOverride) {
          this._conversationModelOverride = "";
        }
        this._renderModelTrigger();
      }
      this._chatRunState = detail.runState || "RUN_STATE_IDLE";
      this._chatActiveStep = detail.activeStep || "";

      const messages = Array.isArray(detail.messages) ? detail.messages : [];
      this._renderMessages(messages, forceScroll);
      this._renderRunningState();
    } catch {}
  }

  _insertTextIntoPrompt(text) {
    if (!text) return;
    const el = this._els.promptInput;
    el.focus();
    const start = typeof el.selectionStart === "number" ? el.selectionStart : el.value.length;
    const end = typeof el.selectionEnd === "number" ? el.selectionEnd : el.value.length;
    el.setRangeText(text, start, end, "end");
    this._els.composerError.classList.add("hidden");
    this._syncComposerHeight();
  }

  _handlePasteEvent(ev) {
    if (!this._els.settingsDrawer.classList.contains("hidden")) return;
    const cd = ev.clipboardData;
    if (!cd) return;

    const extractedFiles = [];
    if (cd.items && cd.items.length > 0) {
      for (const item of cd.items) {
        if (item.kind === "file") {
          const f = item.getAsFile();
          if (f) extractedFiles.push(f);
        }
      }
    }
    if (extractedFiles.length === 0 && cd.files && cd.files.length > 0) {
      for (const f of cd.files) {
        extractedFiles.push(f);
      }
    }

    if (extractedFiles.length > 0) {
      ev.preventDefault();
      ev.stopPropagation();
      this._ingestAttachmentFiles(extractedFiles);
      const plain = cd.getData("text/plain") || "";
      if (plain && !(extractedFiles.length === 1 && plain.trim() === extractedFiles[0].name)) {
        this._insertTextIntoPrompt(plain);
      } else {
        this._els.promptInput.focus();
      }
      return;
    }

    if (document.activeElement !== this._els.promptInput && document.activeElement !== this._els.dialogPromptInput) {
      const plain = cd.getData("text/plain") || "";
      if (plain) {
        ev.preventDefault();
        this._insertTextIntoPrompt(plain);
      }
    }
  }

  async _fallbackClipboardPaste() {
    try {
      if (navigator.clipboard?.read) {
        const clipItems = await navigator.clipboard.read();
        const mediaFiles = [];
        let plainText = "";

        for (const item of clipItems) {
          const mediaType = item.types.find(
            (t) => t.startsWith("image/") || t === "application/pdf"
          );
          if (mediaType) {
            const blob = await item.getType(mediaType);
            const ext =
              mediaType === "application/pdf"
                ? "pdf"
                : mediaType.split("/")[1]?.replace("jpeg", "jpg") || "png";
            mediaFiles.push(new File([blob], `pasted-${Date.now()}.${ext}`, { type: mediaType }));
          } else if (!plainText && item.types.includes("text/plain")) {
            const textBlob = await item.getType("text/plain");
            plainText = await textBlob.text();
          }
        }

        if (mediaFiles.length > 0) {
          await this._ingestAttachmentFiles(mediaFiles);
          this._els.promptInput.focus();
          return;
        }
        if (plainText) {
          this._insertTextIntoPrompt(plainText);
          return;
        }
      }
    } catch {}

    try {
      if (navigator.clipboard?.readText) {
        const txt = await navigator.clipboard.readText();
        if (txt) {
          this._insertTextIntoPrompt(txt);
        }
      }
    } catch {}
  }

  static _readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error(`Could not read "${file.name}"`));
      reader.readAsDataURL(file);
    });
  }

  static _formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  static _extractLowerExt(fileName) {
    const base = String(fileName || "").trim().toLowerCase();
    const dot = base.lastIndexOf(".");
    return dot > 0 ? base.slice(dot) : "";
  }

  static _isAllowedFile(file) {
    const ext = ConversationSidePanel._extractLowerExt(file.name);
    return !BLOCKED_EXECUTABLE_EXTS.has(ext);
  }

  static _classifyImageFile(file) {
    const ext = ConversationSidePanel._extractLowerExt(file.name);
    const mime = String(file.type || "").toLowerCase();
    if (TRANSCODED_IMAGE_EXTS.has(ext) || mime === "image/heic" || mime === "image/heif") {
      return { isImage: true, needsHostPreview: true, ext: ext || ".heic" };
    }
    if (WEB_NATIVE_IMAGE_EXTS.has(ext) || WEB_NATIVE_IMAGE_MIMES.has(mime)) {
      return { isImage: true, needsHostPreview: false, ext: ext || ".png" };
    }
    if (mime.startsWith("image/")) {
      return { isImage: true, needsHostPreview: true, ext: ext || ".img" };
    }
    return { isImage: false, needsHostPreview: false, ext };
  }

  _openLightbox(src, alt = "") {
    if (!src || !this._els.imageLightbox || !this._els.lightboxImg) return;
    if (!SAFE_DATA_IMG_RE.test(src) && !src.startsWith("blob:")) return;
    this._els.lightboxImg.src = src;
    this._els.lightboxImg.alt = alt;
    this._els.imageLightbox.classList.remove("hidden");
  }

  _closeLightbox() {
    if (!this._els.imageLightbox || !this._els.lightboxImg) return;
    this._els.imageLightbox.classList.add("hidden");
    this._els.lightboxImg.src = "";
  }

  _fetchTranscodedThumbnail(att) {
    this._rpc("ag_render_attachment_preview", {
      name: att.name,
      dataBase64: att.dataBase64,
    })
      .then((res) => {
        const url = typeof res?.dataUrl === "string" ? res.dataUrl : "";
        if (url && SAFE_DATA_IMG_RE.test(url)) {
          att.previewUrl = url;
          this._renderPendingAttachments();
        }
      })
      .catch(() => {});
  }

  async _ingestAttachmentFiles(fileList) {
    const incoming = Array.from(fileList || []);
    if (incoming.length === 0) return;
    this._els.composerError.classList.add("hidden");

    for (const file of incoming) {
      if (this._pendingAttachments.length >= MAX_ATTACHMENTS) {
        this._showError(`Maximum ${MAX_ATTACHMENTS} files per message.`);
        break;
      }
      if (file.size === 0) {
        this._showError(`"${file.name || "File"}" is empty.`);
        continue;
      }
      if (file.size > MAX_SINGLE_FILE_BYTES) {
        this._showError(`"${file.name}" exceeds the 25 MB per-file limit.`);
        continue;
      }
      if (!ConversationSidePanel._isAllowedFile(file)) {
        this._showError(`Executable or disk-image file "${file.name}" is blocked for security.`);
        continue;
      }
      const currentTotal = this._pendingAttachments.reduce((acc, a) => acc + a.sizeBytes, 0);
      if (currentTotal + file.size > MAX_TOTAL_FILES_BYTES) {
        this._showError("Total attached files exceed 35 MB.");
        break;
      }

      try {
        const dataUrl = await ConversationSidePanel._readFileAsDataUrl(file);
        const commaIdx = dataUrl.indexOf(",");
        if (commaIdx < 0) continue;
        const dataBase64 = dataUrl.slice(commaIdx + 1);
        const mimeType = (file.type || "application/octet-stream").toLowerCase();
        const imgSpec = ConversationSidePanel._classifyImageFile(file);
        const fallbackExt = imgSpec.isImage ? imgSpec.ext.replace(/^\./, "") || "png" : "txt";
        const fallbackName = imgSpec.isImage
          ? `screenshot-${Date.now()}.${fallbackExt}`
          : "attachment.txt";
        const rawName = (file.name && file.name !== "image.png" ? file.name : fallbackName).trim();

        let previewUrl = "";
        let objectUrl = "";
        if (imgSpec.isImage && !imgSpec.needsHostPreview) {
          if (
            imgSpec.ext !== ".svg" &&
            file.size <= MAX_INLINE_PREVIEW_BYTES &&
            SAFE_DATA_IMG_RE.test(dataUrl)
          ) {
            previewUrl = dataUrl;
          } else {
            const safeBlob =
              imgSpec.ext === ".svg" && !mimeType.includes("svg")
                ? new Blob([file], { type: "image/svg+xml" })
                : file;
            objectUrl = URL.createObjectURL(safeBlob);
            previewUrl = objectUrl;
          }
        }

        const entry = {
          localId: `att_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
          name: rawName,
          mimeType,
          sizeBytes: file.size,
          isImage: imgSpec.isImage,
          previewUrl,
          objectUrl,
          dataBase64,
        };
        this._pendingAttachments.push(entry);

        if (imgSpec.isImage && imgSpec.needsHostPreview) {
          this._fetchTranscodedThumbnail(entry);
        }
      } catch (err) {
        this._showError(String(err?.message || err));
      }
    }

    this._renderPendingAttachments();
    this._syncComposerHeight();
    this._els.promptInput.focus();
  }

  _removePendingAttachment(localId) {
    const removed = this._pendingAttachments.find((a) => a.localId === localId);
    if (removed?.objectUrl) {
      try {
        URL.revokeObjectURL(removed.objectUrl);
      } catch {}
    }
    this._pendingAttachments = this._pendingAttachments.filter((a) => a.localId !== localId);
    this._renderPendingAttachments();
    this._syncComposerHeight();
  }

  _renderPendingAttachments() {
    const list = this._pendingAttachments;
    this._els.attachmentsRow.classList.toggle("hidden", list.length === 0);
    if (list.length === 0) {
      this._els.attachmentsRow.replaceChildren();
      return;
    }

    this._els.attachmentsRow.replaceChildren(
      ...list.map((att) => {
        if (att.isImage) {
          const card = document.createElement("div");
          card.className = `att-thumb-card${att.previewUrl ? "" : " loading"}`;
          card.title = `${att.name} (${ConversationSidePanel._formatBytes(att.sizeBytes)})`;

          if (att.previewUrl) {
            const img = document.createElement("img");
            img.className = "att-thumb-img";
            img.src = att.previewUrl;
            img.alt = att.name;
            img.addEventListener("click", () => this._openLightbox(att.previewUrl, att.name));
            card.appendChild(img);
          }

          const rm = document.createElement("button");
          rm.type = "button";
          rm.className = "att-remove-btn";
          rm.title = `Remove ${att.name}`;
          rm.setAttribute("aria-label", `Remove ${att.name}`);
          rm.appendChild(SvgFactory.closeX(12));
          rm.addEventListener("click", (ev) => {
            ev.stopPropagation();
            this._removePendingAttachment(att.localId);
          });

          card.appendChild(rm);
          return card;
        }

        const card = document.createElement("div");
        card.className = "att-file-card";

        const iconWrap = document.createElement("span");
        iconWrap.className = "att-file-icon";
        iconWrap.appendChild(SvgFactory.fileDoc(16));

        const meta = document.createElement("div");
        meta.className = "att-file-meta";
        const nameEl = document.createElement("span");
        nameEl.className = "att-file-name";
        nameEl.dataset.ellipsisAllowed = "true";
        nameEl.textContent = att.name;
        const sizeEl = document.createElement("span");
        sizeEl.className = "att-file-size";
        sizeEl.textContent = ConversationSidePanel._formatBytes(att.sizeBytes);
        meta.append(nameEl, sizeEl);

        const rm = document.createElement("button");
        rm.type = "button";
        rm.className = "att-file-remove";
        rm.title = `Remove ${att.name}`;
        rm.setAttribute("aria-label", `Remove ${att.name}`);
        rm.appendChild(SvgFactory.closeX(12));
        rm.addEventListener("click", (ev) => {
          ev.stopPropagation();
          this._removePendingAttachment(att.localId);
        });

        card.append(iconWrap, meta, rm);
        return card;
      })
    );
  }

  _loadMediaPreviewInto(mediaId, imgNode) {
    if (!mediaId || !this._conversationId) return;
    const cached = this._mediaPreviewCache.get(mediaId);
    if (cached) {
      imgNode.src = cached;
      return;
    }
    const key = `${this._conversationId}:${mediaId}`;
    if (this._mediaPreviewInflight.has(key)) return;
    this._mediaPreviewInflight.add(key);

    this._rpc("ag_get_media_preview", {
      conversationId: this._conversationId,
      mediaId,
    })
      .then((res) => {
        const url = typeof res?.dataUrl === "string" ? res.dataUrl : "";
        if (url && SAFE_DATA_IMG_RE.test(url)) {
          if (this._mediaPreviewCache.size > 80) {
            const oldestKey = this._mediaPreviewCache.keys().next().value;
            if (oldestKey) this._mediaPreviewCache.delete(oldestKey);
          }
          this._mediaPreviewCache.set(mediaId, url);
          imgNode.src = url;
        }
      })
      .catch(() => {})
      .finally(() => {
        this._mediaPreviewInflight.delete(key);
      });
  }

  _buildBubbleMediaGrid(attachments) {
    if (!Array.isArray(attachments) || attachments.length === 0) return null;
    const grid = document.createElement("div");
    grid.className = "bubble-media-grid";

    for (const att of attachments) {
      if (att.isImage) {
        const img = document.createElement("img");
        img.className = "bubble-media-img";
        img.alt = att.name || "Attached image";
        img.title = att.name || "";
        img.addEventListener("click", () => {
          if (img.src) this._openLightbox(img.src, img.alt);
        });
        if (
          att.previewUrl &&
          (SAFE_DATA_IMG_RE.test(att.previewUrl) || att.previewUrl.startsWith("blob:"))
        ) {
          img.src = att.previewUrl;
        } else if (att.id && this._mediaPreviewCache.has(att.id)) {
          img.src = this._mediaPreviewCache.get(att.id);
        } else if (att.id) {
          this._loadMediaPreviewInto(att.id, img);
        }
        grid.appendChild(img);
      } else {
        const pill = document.createElement("div");
        pill.className = "bubble-file-pill";
        pill.appendChild(SvgFactory.fileDoc(15));
        const span = document.createElement("span");
        span.className = "bubble-file-name";
        span.dataset.ellipsisAllowed = "true";
        span.textContent = att.name || att.id || "Attachment";
        pill.appendChild(span);
        grid.appendChild(pill);
      }
    }
    return grid;
  }

  async _sendPrompt() {
    if (this._sending) return;
    const rawInput = this._els.promptInput.value.trim();
    const outgoingAttachments = [...this._pendingAttachments];
    if (!rawInput && outgoingAttachments.length === 0) return;

    this._sending = true;
    this._els.btnSend.disabled = true;
    this._els.composerError.classList.add("hidden");
    this._closeModelPopover();

    const wasNewChat = !this._conversationId;
    const previousSelection = this._pageSelection;
    let finalPrompt = rawInput;
    if (this._pageSelection) {
      finalPrompt = finalPrompt
        ? `Selected text on page:\n"""\n${this._pageSelection}\n"""\n\n${finalPrompt}`
        : `Selected text on page:\n"""\n${this._pageSelection}\n"""`;
      this._pageSelection = "";
      this._renderSelectionChip();
    }

    // Automatically attach active tab context whenever on an allowed http(s) page
    const cur = this._snap?.currentTab;
    const tabContext = cur?.automatable
      ? {
          tabId: cur.tabId,
          title: cur.title,
          url: cur.url,
        }
      : null;

    const chosenModel = this._getEffectiveModelId();
    const chosenProject = wasNewChat ? this._preferredProjectId : "";

    if (chosenModel) {
      this._activeModelId = chosenModel;
      if (!wasNewChat) {
        this._conversationModelOverride = chosenModel;
      }
    }

    this._showConversationStage();
    const optimisticNode = this._appendUserBubble(rawInput, outgoingAttachments);
    this._optimisticUserTurn = {
      text: rawInput,
      attachments: outgoingAttachments,
      ts: Date.now(),
    };
    this._els.promptInput.value = "";
    this._pendingAttachments = [];
    this._renderPendingAttachments();
    this._syncComposerHeight();

    this._chatRunState = "RUN_STATE_RUNNING";
    this._chatActiveStep = this._conversationId ? "Thinking..." : "Starting conversation...";
    this._renderRunningState();

    const sendStopSeq = this._stopSeq;
    try {
      const res = await this._rpc("ag_send_prompt", {
        groupId: this._boundGroupId,
        text: finalPrompt,
        projectId: chosenProject,
        model: chosenModel,
        tabContext,
        attachments: outgoingAttachments.map((a) => ({
          name: a.name,
          mimeType: a.mimeType,
          dataBase64: a.dataBase64,
        })),
      });

      if (Array.isArray(res?.attachments)) {
        res.attachments.forEach((saved, i) => {
          const local = outgoingAttachments[i];
          if (saved?.id && local?.previewUrl && SAFE_DATA_IMG_RE.test(local.previewUrl)) {
            this._mediaPreviewCache.set(saved.id, local.previewUrl);
          }
        });
      }

      if (res?.conversationId) {
        this._conversationId = res.conversationId;
        this._renderModelTrigger();
        if (this._stopSeq !== sendStopSeq) {
          await this._rpc("ag_stop_conversation", {
            conversationId: res.conversationId,
            groupId: this._boundGroupId,
          }).catch(() => {});
          this._chatRunState = "RUN_STATE_IDLE";
          this._chatActiveStep = "";
          this._renderRunningState();
          setTimeout(() => this._refreshConversation(false), 250);
          return;
        }
      }
      setTimeout(() => this._refreshConversation(true), 600);
    } catch (err) {
      this._optimisticUserTurn = null;
      optimisticNode?.remove();
      this._renderedSignature = "";
      if (wasNewChat && this._els.chatMessages.childElementCount === 0) {
        this._activeModelId = "";
        this._showEmptyNewChatStage();
      }
      this._chatRunState = "RUN_STATE_IDLE";
      this._renderRunningState();
      this._pendingAttachments = outgoingAttachments;
      this._renderPendingAttachments();
      if (previousSelection && !this._pageSelection) {
        this._pageSelection = previousSelection;
        this._renderSelectionChip();
      }
      if (rawInput && !this._els.promptInput.value) {
        this._els.promptInput.value = rawInput;
      }
      this._showError(String(err?.message || err));
    } finally {
      this._sending = false;
      this._syncComposerHeight();
    }
  }

  _renderMessages(messages, forceScroll) {
    const effective = [...messages];
    if (this._optimisticUserTurn) {
      const opt = this._optimisticUserTurn;
      const expired = Date.now() - opt.ts > 15_000;
      const matchedInTranscript = messages.some(
        (m) =>
          m.role === "user" &&
          ((opt.text && m.text.includes(opt.text.slice(0, 64))) ||
            (!opt.text && Array.isArray(m.attachments) && m.attachments.length > 0))
      );
      if (matchedInTranscript || expired) {
        for (const a of opt.attachments || []) {
          if (a?.objectUrl) {
            try {
              URL.revokeObjectURL(a.objectUrl);
            } catch {}
          }
        }
        this._optimisticUserTurn = null;
      } else {
        effective.push({
          role: "user",
          text: opt.text,
          attachments: opt.attachments,
          ts: "optimistic",
        });
      }
    }

    const sig = JSON.stringify(
      effective.map((m) => [
        m.role,
        Boolean(m.pending),
        (m.text || "").length,
        (m.text || "").slice(-32),
        (m.liveNote || "").slice(-48),
        Number(m.actionCount) || 0,
        Array.isArray(m.steps) ? m.steps.length : 0,
        Array.isArray(m.attachments) ? m.attachments.map((a) => a.id || a.localId).join(",") : "",
      ])
    );
    if (sig === this._renderedSignature) return;

    const box = this._els.chatMessages;
    const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 90;
    this._renderedSignature = sig;
    this._hasPendingAssistantCard = effective.some((m) => m.role === "assistant" && m.pending);

    if (effective.length === 0) return;

    let lastAssistantIdx = -1;
    for (let i = effective.length - 1; i >= 0; i--) {
      if (effective[i].role === "assistant") {
        lastAssistantIdx = i;
        break;
      }
    }

    box.replaceChildren(
      ...effective.map((m, idx) => {
        const wrap = document.createElement("div");
        wrap.className = `msg-wrap ${m.role === "user" ? "user" : "assistant"}`;

        if (m.role === "user") {
          const mediaGrid = this._buildBubbleMediaGrid(m.attachments);
          if (mediaGrid) {
            wrap.appendChild(mediaGrid);
          }
          if (m.text) {
            const b = document.createElement("div");
            b.className = "bubble-user";
            b.textContent = m.text;
            wrap.appendChild(b);
          }
        } else {
          wrap.appendChild(this._buildAssistantTurnElement(m, idx, idx === lastAssistantIdx));
        }
        return wrap;
      })
    );

    if (forceScroll || nearBottom) {
      box.scrollTop = box.scrollHeight;
    }
  }

  _buildAssistantTurnElement(m, idx, isLastAssistant) {
    const isPending = Boolean(m.pending);
    const steps = Array.isArray(m.steps) ? m.steps : [];
    const actionCount = Number(m.actionCount) || 0;

    const bubble = document.createElement("div");
    bubble.className = `bubble-assistant${isPending ? " is-pending" : ""}`;

    if (steps.length > 0) {
      const stepKey = `turn_${idx}`;
      let isExpanded = this._expandedStepKeys.has(stepKey);

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "turn-steps-btn";
      toggleBtn.setAttribute("aria-expanded", String(isExpanded));

      if (isPending) {
        const dot = document.createElement("span");
        dot.className = "running-dot";
        dot.setAttribute("aria-hidden", "true");
        toggleBtn.appendChild(dot);
      } else {
        const chk = document.createElement("span");
        chk.className = "steps-done-icon";
        chk.appendChild(SvgFactory.check(12));
        toggleBtn.appendChild(chk);
      }

      const lastTool = [...steps].reverse().find((s) => s?.kind === "tool")?.text || "";
      const summaryLabel = isPending
        ? lastTool
          ? actionCount > 1
            ? `${lastTool} (${actionCount})`
            : lastTool
          : "Working..."
        : actionCount > 0
        ? `${actionCount} ${actionCount === 1 ? "action" : "actions"}`
        : `${steps.length} ${steps.length === 1 ? "step" : "steps"}`;

      const summarySpan = document.createElement("span");
      summarySpan.className = "turn-steps-summary";
      summarySpan.textContent = summaryLabel;

      const chev = document.createElement("span");
      chev.className = "turn-steps-chevron";
      chev.appendChild(SvgFactory.chevronRight(12));

      toggleBtn.append(summarySpan, chev);

      const stepsBody = document.createElement("div");
      stepsBody.className = `turn-steps-body${isExpanded ? "" : " hidden"}`;
      for (const item of steps) {
        if (!item?.text) continue;
        const row = document.createElement("div");
        row.className = `step-row ${item.kind === "tool" ? "tool" : "note"}`;
        const bullet = document.createElement("span");
        bullet.className = "step-bullet";
        const txt = document.createElement("span");
        txt.className = "step-text";
        txt.textContent = item.text;
        row.append(bullet, txt);
        stepsBody.appendChild(row);
      }

      toggleBtn.addEventListener("click", () => {
        isExpanded = !isExpanded;
        if (isExpanded) this._expandedStepKeys.add(stepKey);
        else this._expandedStepKeys.delete(stepKey);
        toggleBtn.setAttribute("aria-expanded", String(isExpanded));
        stepsBody.classList.toggle("hidden", !isExpanded);
      });

      bubble.append(toggleBtn, stepsBody);
    }

    if (isPending) {
      if (m.liveNote) {
        const liveNode = document.createElement("div");
        liveNode.className = "turn-live-note";
        SafeMarkdownRenderer.renderInto(liveNode, m.liveNote, { collapsible: false });
        bubble.appendChild(liveNode);
      }
      return bubble;
    }

    if (m.text) {
      const contentNode = document.createElement("div");
      contentNode.className = "turn-final-body";
      const msgKey = `${idx}:${m.ts || ""}:${m.text.slice(0, 48)}`;
      SafeMarkdownRenderer.renderInto(contentNode, m.text, {
        collapsible: !isLastAssistant,
        expanded: this._expandedMessageKeys.has(msgKey),
        onToggleExpand: (isExp) => {
          if (isExp) this._expandedMessageKeys.add(msgKey);
          else this._expandedMessageKeys.delete(msgKey);
        },
      });

      const bar = document.createElement("div");
      bar.className = "bubble-toolbar";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "reply-copy-btn";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => {
        navigator.clipboard?.writeText(m.text).then(() => {
          copyBtn.textContent = "Copied";
          setTimeout(() => {
            copyBtn.textContent = "Copy";
          }, 1200);
        });
      });
      bar.appendChild(copyBtn);

      bubble.append(contentNode, bar);
    }
    return bubble;
  }

  _appendUserBubble(text, attachments = []) {
    const wrap = document.createElement("div");
    wrap.className = "msg-wrap user";
    const mediaGrid = this._buildBubbleMediaGrid(attachments);
    if (mediaGrid) {
      wrap.appendChild(mediaGrid);
    }
    if (text) {
      const b = document.createElement("div");
      b.className = "bubble-user";
      b.textContent = text;
      wrap.appendChild(b);
    }
    this._els.chatMessages.appendChild(wrap);
    this._els.chatMessages.scrollTop = this._els.chatMessages.scrollHeight;
    return wrap;
  }

  async _stopConversation() {
    if (this._stopping) return;
    this._stopSeq += 1;
    this._stopping = true;
    this._els.btnStop.disabled = true;
    this._els.runningBar.classList.remove("hidden");
    this._els.runningLabel.textContent = "Stopping...";

    try {
      await this._rpc("ag_stop_conversation", {
        conversationId: this._conversationId,
        groupId: this._boundGroupId,
      });
    } catch {
      await chrome.runtime
        .sendMessage({
          type: MSG.USER_STOP_ALL,
          conversationId: this._conversationId,
          groupId: this._boundGroupId,
        })
        .catch(() => {});
    } finally {
      this._stopping = false;
      this._els.btnStop.disabled = false;
      this._chatRunState = "RUN_STATE_IDLE";
      this._chatActiveStep = "";
      this._renderRunningState();
      this._syncComposerHeight();
    }

    if (this._conversationId) {
      await this._refreshConversation(false);
      setTimeout(() => this._refreshConversation(false), 450);
    }
  }

  _renderRunningState() {
    if (this._stopping) {
      this._els.runningBar.classList.remove("hidden");
      this._els.runningLabel.textContent = "Stopping...";
      this._els.btnStop.classList.remove("hidden");
      this._els.btnSend.classList.add("hidden");
      return;
    }
    const browserBusy = (this._snap?.activeActionCount || 0) > 0;
    const chatBusy = Boolean(this._conversationId) && this._chatRunState === "RUN_STATE_RUNNING";
    const busy = browserBusy || chatBusy;
    const showBottomBar = busy && (browserBusy || !this._hasPendingAssistantCard);

    this._els.runningBar.classList.toggle("hidden", !showBottomBar);
    this._els.btnStop.classList.toggle("hidden", !busy);
    this._els.btnSend.classList.toggle("hidden", busy);

    if (showBottomBar) {
      this._els.runningLabel.textContent = browserBusy
        ? this._snap?.recentBrowserAction?.detail || "Controlling browser..."
        : this._chatActiveStep || "Thinking...";
    }
  }

  _renderSelectionChip() {
    if (this._pageSelection) {
      this._els.selectionRow.classList.remove("hidden");
      const preview =
        this._pageSelection.length > 38
          ? `${this._pageSelection.slice(0, 36)}...`
          : this._pageSelection;
      this._els.selectionLabel.textContent = `"${preview}"`;
    } else {
      this._els.selectionRow.classList.add("hidden");
    }
  }

  _renderShortcuts(shortcuts) {
    this._els.shortcutRows.replaceChildren(
      ...shortcuts.map((s) => {
        const row = document.createElement("div");
        row.className = "shortcut-row";

        const label = document.createElement("span");
        label.textContent = SHORTCUT_NAMES[s.name] || s.description || s.name;

        const kbd = document.createElement("kbd");
        if (s.shortcut) {
          kbd.textContent = s.shortcut;
        } else {
          kbd.textContent = "Assign";
          kbd.className = "missing";
          kbd.addEventListener("click", () => {
            this._rpc("open_shortcuts").catch(() => {});
          });
        }

        row.append(label, kbd);
        return row;
      })
    );
  }

  _renderGroupedTabs(tabs) {
    // Only show "Tabs in This Group" when there are 2 or more tabs in the group
    const hasMultipleTabs = Array.isArray(tabs) && tabs.length > 1;
    this._els.tabsGroupCard.classList.toggle("hidden", !hasMultipleTabs);
    if (!hasMultipleTabs) {
      this._els.groupedTabsList.replaceChildren();
      return;
    }

    this._els.groupedTabsList.replaceChildren(
      ...tabs.map((t) => {
        const row = document.createElement("div");
        row.className = "mini-row";
        row.addEventListener("click", () => {
          this._rpc("activate_tab", { tabId: t.tabId }).catch(() => {});
        });
        const title = document.createElement("span");
        title.textContent = t.title || t.url || `Tab #${t.tabId}`;
        const rm = document.createElement("button");
        rm.type = "button";
        rm.title = "Remove tab from group";
        rm.setAttribute("aria-label", `Remove ${title.textContent} from group`);
        rm.appendChild(SvgFactory.closeX(12));
        rm.addEventListener("click", (ev) => {
          ev.stopPropagation();
          this._rpc("ungroup_tab", { tabId: t.tabId }).catch(() => {});
        });
        row.append(title, rm);
        return row;
      })
    );
  }

  _syncComposerHeight() {
    const el = this._els.promptInput;
    el.style.height = "auto";
    el.style.height = `${Math.min(Math.max(el.scrollHeight, 40), 120)}px`;
    this._els.btnSend.disabled =
      this._sending || (!el.value.trim() && this._pendingAttachments.length === 0);
  }

  _showError(msg) {
    this._els.composerError.textContent = msg;
    this._els.composerError.classList.remove("hidden");
  }
}

const panel = new ConversationSidePanel();
panel.init();
