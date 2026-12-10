/**
 * @fileoverview Clean-room OOP DOM Scene Graph, Shadow-DOM-aware element query engine,
 * native <select> controller, and MutationObserver condition waiter.
 * Runs in Chrome's isolated content-script world with zero main-world globals.
 * @license Apache-2.0
 */

{
  const GUARD_SYMBOL = Symbol.for("com.antigravity.content.sceneGraph.v2");
  if (!globalThis[GUARD_SYMBOL]) {

  const IGNORED_TAGS = new Set([
    "script",
    "style",
    "noscript",
    "template",
    "meta",
    "link",
    "head",
    "title",
    "path",
    "defs",
    "clippath",
    "lineargradient",
    "radialgradient",
    "stop",
    "symbol",
    "use",
    "g",
    "circle",
    "rect",
    "line",
    "polyline",
    "polygon",
    "ellipse",
  ]);

  const NATIVE_INTERACTIVE_TAGS = new Set([
    "a",
    "button",
    "input",
    "select",
    "textarea",
    "summary",
    "details",
    "option",
  ]);

  const INTERACTIVE_ARIA_ROLES = new Set([
    "button",
    "link",
    "textbox",
    "searchbox",
    "checkbox",
    "radio",
    "combobox",
    "listbox",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "tab",
    "switch",
    "slider",
    "spinbutton",
    "option",
  ]);

  const STRUCTURAL_LANDMARK_TAGS = new Set([
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "main",
    "nav",
    "header",
    "footer",
    "section",
    "article",
    "aside",
    "form",
    "table",
    "dialog",
  ]);

  const SENSITIVE_AUTOCOMPLETE_TOKENS = [
    "current-password",
    "new-password",
    "one-time-code",
    "cc-number",
    "cc-csc",
    "cc-exp",
    "cc-name",
  ];

  const OVERLAY_HOST_ID = "ag-overlay-root";

  const NON_TEXT_INPUT_TYPES = new Set([
    "button",
    "submit",
    "reset",
    "checkbox",
    "radio",
    "file",
    "image",
    "range",
    "color",
    "hidden",
  ]);

  const SEGMENTED_INPUT_TYPES = new Set([
    "date",
    "time",
    "datetime-local",
    "month",
    "week",
  ]);

  class TextNormalizer {
    static compact(value, maxLen = 120) {
      if (!value) return "";
      const singleLine = String(value).replace(/\s+/g, " ").trim();
      if (singleLine.length <= maxLen) return singleLine;
      return `${singleLine.slice(0, maxLen - 3)}...`;
    }
  }

  /**
   * Maintains garbage-collection-safe element handles (`ref_1`, `ref_2`, ...)
   * backed by WeakRef + WeakMap.
   */
  class WeakNodeRegistry {
    constructor() {
      /** @type {Map<string, WeakRef<Element>>} */
      this._byId = new Map();
      /** @type {WeakMap<Element, string>} */
      this._byNode = new WeakMap();
      this._counter = 0;
    }

    /**
     * @param {Element} el
     * @returns {string}
     */
    intern(el) {
      const existing = this._byNode.get(el);
      if (existing && this._byId.get(existing)?.deref() === el) {
        return existing;
      }
      const handle = `ref_${++this._counter}`;
      this._byId.set(handle, new WeakRef(el));
      this._byNode.set(el, handle);
      return handle;
    }

    /**
     * Accepts "ref_12", "[ref_12]", or "12".
     * @param {string} rawHandle
     * @returns {Element | null}
     */
    resolve(rawHandle) {
      if (!rawHandle) return null;
      const cleaned = String(rawHandle).trim().replace(/^\[|\]$/g, "");
      const key = /^\d+$/.test(cleaned) ? `ref_${cleaned}` : cleaned;
      const weak = this._byId.get(key);
      if (!weak) return null;
      const el = weak.deref();
      if (!el || !el.isConnected) {
        this._byId.delete(key);
        return null;
      }
      return el;
    }

    sweep() {
      if (this._byId.size < 250) return;
      for (const [key, weak] of this._byId.entries()) {
        const el = weak.deref();
        if (!el || !el.isConnected) {
          this._byId.delete(key);
        }
      }
    }

    clear() {
      this._byId.clear();
    }
  }

  /**
   * Resolves WAI-ARIA roles, accessible labels, visibility, and credential sensitivity.
   */
  class ElementSemantics {
    /**
     * @param {Element} el
     * @returns {boolean}
     */
    static isSensitive(el) {
      if (!(el instanceof HTMLElement)) return false;
      if (el.hasAttribute("data-ag-sensitive")) return true;

      const inputType = (el.getAttribute("type") || "").toLowerCase();
      if (inputType === "password" || inputType === "hidden") return true;

      const autoComplete = (el.getAttribute("autocomplete") || "").toLowerCase();
      if (SENSITIVE_AUTOCOMPLETE_TOKENS.some((tok) => autoComplete.includes(tok))) {
        return true;
      }

      const nameAndId = `${el.getAttribute("name") || ""} ${el.id || ""}`.toLowerCase();
      if (/\b(passwd|password|passcode|totp|cvv|cvc|pin_code)\b/.test(nameAndId)) {
        return true;
      }

      const tag = el.tagName.toLowerCase();
      if (tag === "input" || tag === "textarea") {
        const style = getComputedStyle(el);
        if (style.webkitTextSecurity && style.webkitTextSecurity !== "none") {
          return true;
        }
      }
      return false;
    }

    /**
     * @param {Element} el
     * @returns {string}
     */
    static computeRole(el) {
      const roleAttr = (el.getAttribute("role") || "").trim().split(/\s+/)[0];
      if (roleAttr) return roleAttr.toLowerCase();

      const tag = el.tagName.toLowerCase();
      if (tag === "a" && el.hasAttribute("href")) return "link";
      if (tag === "button" || tag === "summary") return "button";
      if (tag === "textarea") return "textbox";
      if (tag === "select") return "combobox";
      if (tag === "img") return "image";
      if (/^h[1-6]$/.test(tag)) return "heading";
      if (tag === "input") {
        const t = (el.getAttribute("type") || "text").toLowerCase();
        if (t === "checkbox") return "checkbox";
        if (t === "radio") return "radio";
        if (t === "search") return "searchbox";
        if (t === "file") return "file-input";
        if (t === "range") return "slider";
        if (t === "submit" || t === "button" || t === "reset" || t === "image") return "button";
        return "textbox";
      }
      if (STRUCTURAL_LANDMARK_TAGS.has(tag)) return tag;
      return "generic";
    }

    /**
     * @param {Element} el
     * @param {string} role
     * @returns {boolean}
     */
    static isInteractive(el, role) {
      const tag = el.tagName.toLowerCase();
      if (NATIVE_INTERACTIVE_TAGS.has(tag)) return true;
      if (INTERACTIVE_ARIA_ROLES.has(role)) return true;
      if (el.getAttribute("contenteditable") === "true" || el.getAttribute("contenteditable") === "") {
        return true;
      }
      const tabIdx = el.getAttribute("tabindex");
      if (tabIdx !== null && Number(tabIdx) >= 0) return true;
      return false;
    }

    /**
     * Returns true when `el` kills visibility for its entire subtree (`display: none`,
     * `opacity: 0`, `[hidden]`, or `inert`). Note that `display: contents` and `<slot>`
     * have `0x0` bounding boxes while still rendering visible children!
     * @param {Element} el
     * @returns {boolean}
     */
    static isCheckableInput(el) {
      if (!(el instanceof Element) || el.tagName?.toLowerCase() !== "input") return false;
      const t = (el.getAttribute("type") || "").toLowerCase();
      return t === "radio" || t === "checkbox";
    }

    static getCheckableVisualAnchor(el) {
      if (!ElementSemantics.isCheckableInput(el)) return null;
      if (el.hasAttribute("hidden") || (el instanceof HTMLElement && el.inert)) return null;
      const st = getComputedStyle(el);
      if (st.display === "none" || st.visibility === "hidden") return null;
      const rootNode = el.getRootNode?.();
      const candidates = [];
      if (typeof ShadowRoot !== "undefined" && rootNode instanceof ShadowRoot && rootNode.host instanceof Element) {
        candidates.push(rootNode.host);
      }
      const labelWrap = el.closest?.("label");
      if (labelWrap) candidates.push(labelWrap);
      if (el.parentElement) candidates.push(el.parentElement);
      for (const cand of candidates) {
        if (cand.hasAttribute("hidden") || (cand instanceof HTMLElement && cand.inert)) continue;
        const cst = getComputedStyle(cand);
        if (cst.display === "none" || cst.visibility === "hidden" || Number(cst.opacity) === 0) continue;
        const r = cand.getBoundingClientRect();
        if (r.width > 2 && r.height > 2 && r.width <= 600 && r.height <= 160) return cand;
      }
      return null;
    }

    static extractSlotAwareText(el) {
      if (!(el instanceof Element)) return "";
      if (!el.querySelector?.("slot") && !(typeof HTMLSlotElement !== "undefined" && el instanceof HTMLSlotElement)) {
        return el.textContent || "";
      }
      const parts = [];
      const walk = (node) => {
        if (!node) return;
        if (node.nodeType === 3) {
          if (node.textContent) parts.push(node.textContent);
          return;
        }
        if (typeof HTMLSlotElement !== "undefined" && node instanceof HTMLSlotElement) {
          const assigned = node.assignedNodes?.({ flatten: true }) || [];
          if (assigned.length > 0) {
            for (const a of assigned) walk(a);
            return;
          }
        }
        if (node.childNodes) {
          for (const child of node.childNodes) walk(child);
        }
      };
      walk(el);
      return parts.join(" ");
    }

    static isSubtreeDead(el) {
      if (!(el instanceof Element)) return true;
      if (el.hasAttribute("hidden")) return true;
      if (el instanceof HTMLElement && el.inert) return true;
      const st = getComputedStyle(el);
      if (st.display === "none") return true;
      if (Number(st.opacity) === 0) {
        return !ElementSemantics.getCheckableVisualAnchor(el);
      }
      return false;
    }

    /**
     * Computes an effective bounding client rect even for `display: contents` wrappers
     * and visually-hidden Shadow DOM / custom radio & checkbox inputs.
     * @param {Element} el
     * @returns {DOMRect}
     */
    static getEffectiveRect(el) {
      const rect = el.getBoundingClientRect();
      if (ElementSemantics.isCheckableInput(el)) {
        if (rect.width <= 2 || rect.height <= 2 || Number(getComputedStyle(el).opacity) === 0) {
          const anchor = ElementSemantics.getCheckableVisualAnchor(el);
          if (anchor) return anchor.getBoundingClientRect();
        }
      }
      if (rect.width > 0 && rect.height > 0) return rect;
      if (getComputedStyle(el).display === "contents") {
        const kids = ElementSemantics.childElementsWithShadow(el);
        for (const kid of kids) {
          const kr = ElementSemantics.getEffectiveRect(kid);
          if (kr.width > 0 && kr.height > 0) return kr;
        }
      }
      return rect;
    }

    /**
     * @param {Element} el
     * @returns {boolean}
     */
    static isVisible(el) {
      if (!(el instanceof Element)) return false;
      const st = getComputedStyle(el);
      if (st.display === "none" || st.visibility === "hidden") {
        return false;
      }
      if (Number(st.opacity) === 0 && !ElementSemantics.getCheckableVisualAnchor(el)) {
        return false;
      }
      const rect = ElementSemantics.getEffectiveRect(el);
      return rect.width > 0 && rect.height > 0;
    }

    /**
     * Queries `selector` across both light DOM and all open Shadow DOM roots.
     * @param {string} selector
     * @param {Document | ShadowRoot | Element} [root]
     * @returns {Element[]}
     */
    static querySelectorAllDeep(selector, root = document) {
      const seen = new Set();
      const results = [];
      const visitRoot = (scope) => {
        try {
          for (const match of scope.querySelectorAll(selector)) {
            if (!seen.has(match)) {
              seen.add(match);
              results.push(match);
            }
          }
        } catch (err) {
          if (scope === root) throw err;
        }
        const walkerRoot = scope instanceof Document ? scope.documentElement : scope;
        if (!walkerRoot) return;
        const stack = [walkerRoot];
        while (stack.length > 0) {
          const node = stack.pop();
          if (!(node instanceof Element)) continue;
          if (node.id === OVERLAY_HOST_ID) continue;
          if (node.shadowRoot && node.shadowRoot.mode === "open") {
            visitRoot(node.shadowRoot);
          }
          for (let i = node.children.length - 1; i >= 0; i--) {
            stack.push(node.children[i]);
          }
        }
      };
      visitRoot(root);
      return results;
    }

    /**
     * Drills `elementFromPoint` through nested open Shadow DOM roots.
     * @param {number} x
     * @param {number} y
     * @returns {Element | null}
     */
    static deepElementFromPoint(x, y) {
      let hit = document.elementFromPoint(x, y);
      let guard = 0;
      while (hit && hit.shadowRoot && hit.shadowRoot.mode === "open" && guard++ < 12) {
        const inner = hit.shadowRoot.elementFromPoint(x, y);
        if (!inner || inner === hit) break;
        hit = inner;
      }
      return hit;
    }

    /**
     * Checks ancestor/descendant ownership across Shadow DOM host boundaries.
     * @param {Element} target
     * @param {Element | null} hit
     * @returns {boolean}
     */
    static isSameOrShadowRelated(target, hit) {
      if (!hit) return false;
      if (target === hit) return true;
      const walkUp = (start, goal) => {
        let cur = start;
        while (cur) {
          if (cur === goal) return true;
          if (cur.parentElement) {
            cur = cur.parentElement;
          } else {
            const rootNode = cur.getRootNode?.();
            cur = rootNode instanceof ShadowRoot ? rootNode.host : null;
          }
        }
        return false;
      };
      return walkUp(hit, target) || walkUp(target, hit);
    }

    /**
     * Computes accessible label while strictly redacting sensitive values.
     * @param {Element} el
     * @returns {string}
     */
    static computeAccessibleName(el) {
      const ariaLabel = el.getAttribute("aria-label");
      if (ariaLabel && ariaLabel.trim()) {
        return TextNormalizer.compact(ariaLabel, 110);
      }

      const labelledBy = el.getAttribute("aria-labelledby");
      if (labelledBy) {
        const rootNode = el.getRootNode() instanceof Document || el.getRootNode() instanceof ShadowRoot
          ? el.getRootNode()
          : document;
        const segments = labelledBy
          .trim()
          .split(/\s+/)
          .map((id) => rootNode.getElementById?.(id)?.textContent || document.getElementById(id)?.textContent || "")
          .filter(Boolean);
        if (segments.length > 0) {
          return TextNormalizer.compact(segments.join(" "), 110);
        }
      }

      if (el instanceof SVGElement) {
        const svgTitle = el.querySelector("title");
        if (svgTitle?.textContent?.trim()) {
          return TextNormalizer.compact(svgTitle.textContent, 100);
        }
      }

      if (el.id) {
        try {
          const rootNode = el.getRootNode();
          const scope = rootNode instanceof ShadowRoot ? rootNode : document;
          const associated =
            scope.querySelector(`label[for="${CSS.escape(el.id)}"]`) ||
            document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
          if (associated?.textContent?.trim()) {
            return TextNormalizer.compact(associated.textContent, 110);
          }
        } catch {}
      }

      const parentLabel = el.closest?.("label");
      if (parentLabel && parentLabel !== el) {
        const cloneText = TextNormalizer.compact(parentLabel.textContent || "", 110);
        if (cloneText) return cloneText;
      }

      const rootForHost = el.getRootNode?.();
      if (typeof ShadowRoot !== "undefined" && rootForHost instanceof ShadowRoot && rootForHost.host instanceof Element) {
        const host = rootForHost.host;
        const hostAria = host.getAttribute("aria-label");
        if (hostAria && hostAria.trim()) {
          return TextNormalizer.compact(hostAria, 110);
        }
        if (host.id) {
          try {
            const hostRoot = host.getRootNode?.();
            const hostScope = typeof ShadowRoot !== "undefined" && hostRoot instanceof ShadowRoot ? hostRoot : document;
            const hostAssoc =
              hostScope.querySelector?.(`label[for="${CSS.escape(host.id)}"]`) ||
              document.querySelector?.(`label[for="${CSS.escape(host.id)}"]`);
            if (hostAssoc?.textContent?.trim()) {
              return TextNormalizer.compact(hostAssoc.textContent, 110);
            }
          } catch {}
        }
        const hostLabel = host.closest?.("label");
        if (hostLabel && hostLabel.textContent?.trim()) {
          return TextNormalizer.compact(hostLabel.textContent, 110);
        }
      }

      const tag = el.tagName.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") {
        if (ElementSemantics.isSensitive(el)) {
          const hint = el.getAttribute("placeholder") || el.getAttribute("name") || "";
          return hint ? `${TextNormalizer.compact(hint, 60)} [redacted]` : "[redacted]";
        }
        const placeholder = el.getAttribute("placeholder");
        if (placeholder && placeholder.trim()) {
          return TextNormalizer.compact(placeholder, 100);
        }
        if (
          "value" in el &&
          typeof el.value === "string" &&
          el.value.trim() &&
          !(ElementSemantics.isCheckableInput(el) && el.value.trim().toLowerCase() === "on")
        ) {
          return TextNormalizer.compact(el.value, 80);
        }
      }

      const titleOrAlt = el.getAttribute("title") || el.getAttribute("alt");
      if (titleOrAlt && titleOrAlt.trim()) {
        return TextNormalizer.compact(titleOrAlt, 100);
      }

      let ownText = "";
      for (const child of el.childNodes) {
        if (child.nodeType === Node.TEXT_NODE) {
          ownText += ` ${child.textContent}`;
        }
      }
      if (ownText.trim()) {
        return TextNormalizer.compact(ownText, 110);
      }

      if (tag === "button" || tag === "a" || /^h[1-6]$/.test(tag) || tag === "option" || tag === "summary") {
        return TextNormalizer.compact(ElementSemantics.extractSlotAwareText(el), 110);
      }

      const computedRole = ElementSemantics.computeRole(el);
      if (INTERACTIVE_ARIA_ROLES.has(computedRole) && !ElementSemantics.isSensitive(el)) {
        const rawText = ElementSemantics.extractSlotAwareText(el);
        if (rawText.length > 0 && rawText.length <= 600) {
          return TextNormalizer.compact(rawText, 110);
        }
      }

      return "";
    }

    /**
     * Returns child elements including open Shadow DOM roots when present.
     * @param {Element} el
     * @returns {Element[]}
     */
    static childElementsWithShadow(el) {
      if (el.shadowRoot && el.shadowRoot.mode === "open") {
        return [...el.shadowRoot.children, ...el.children];
      }
      return [...el.children];
    }

    /**
     * Walks activeElement through any open Shadow DOM roots.
     * @param {Document | ShadowRoot} [root]
     * @returns {Element | null}
     */
    static getDeepActiveElement(root = document) {
      let cur = root.activeElement || null;
      while (cur && cur.shadowRoot && cur.shadowRoot.mode === "open" && cur.shadowRoot.activeElement) {
        cur = cur.shadowRoot.activeElement;
      }
      return cur;
    }

    /**
     * Returns true if `el` is an enabled, non-readonly text input, textarea, or contenteditable.
     * @param {Element | null} el
     * @returns {boolean}
     */
    static isEditableTextControl(el) {
      if (!el || !(el instanceof HTMLElement)) return false;
      if (el instanceof HTMLTextAreaElement) {
        return !el.disabled && !el.readOnly;
      }
      if (el instanceof HTMLInputElement) {
        if (el.disabled || el.readOnly) return false;
        const type = (el.type || "text").toLowerCase();
        return !NON_TEXT_INPUT_TYPES.has(type);
      }
      return el.isContentEditable;
    }

    /**
     * Resolves the underlying editable text control for a target element, label, or wrapper.
     * @param {Element | null} el
     * @returns {HTMLElement | null}
     */
    /**
     * Extracts current input/select/combobox value, displayed custom combobox value (e.g. "+972"),
     * required marker, and validation error state (`aria-invalid` / linked error message) for snapshots.
     * @param {Element} el
     * @param {string} role
     * @param {string} accessibleName
     * @returns {string}
     */
    static formatFormControlState(el, role, accessibleName) {
      const isFormRole =
        role === "textbox" ||
        role === "searchbox" ||
        role === "combobox" ||
        role === "spinbutton";
      const isNativeField =
        el instanceof HTMLInputElement ||
        el instanceof HTMLTextAreaElement ||
        el instanceof HTMLSelectElement;
      if (!isFormRole && !isNativeField) return "";

      let out = "";
      const sensitive = ElementSemantics.isSensitive(el);
      const esc = (s) => String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');

      if (sensitive) {
        if ("value" in el && typeof el.value === "string" && el.value.length > 0) {
          out += ' value="[redacted]"';
        }
      } else if (el instanceof HTMLSelectElement) {
        const selText = el.selectedOptions?.[0]?.text || el.value || "";
        const compactSel = TextNormalizer.compact(selText, 80);
        if (compactSel) out += ` value="${esc(compactSel)}"`;
      } else if (
        (el instanceof HTMLInputElement &&
          !NON_TEXT_INPUT_TYPES.has((el.type || "text").toLowerCase())) ||
        el instanceof HTMLTextAreaElement
      ) {
        const rawVal = typeof el.value === "string" ? el.value : "";
        if (rawVal.length > 0) {
          out += ` value="${esc(TextNormalizer.compact(rawVal, 90))}"`;
        } else if (role === "combobox" || el.hasAttribute("aria-autocomplete")) {
          const disp = ElementSemantics._extractComboboxDisplayValue(el, accessibleName);
          if (disp) out += ` display="${esc(disp)}"`;
        } else {
          const ph = TextNormalizer.compact(el.getAttribute("placeholder") || "", 60);
          if (ph && ph.toLowerCase() !== (accessibleName || "").toLowerCase()) {
            out += ` placeholder="${esc(ph)}"`;
          }
        }
      } else if (role === "combobox" && !(el instanceof HTMLInputElement)) {
        const ownDisp = TextNormalizer.compact(el.textContent || "", 60);
        if (ownDisp && ownDisp !== accessibleName) {
          out += ` display="${esc(ownDisp)}"`;
        }
      }

      if (
        ("required" in el && el.required === true) ||
        el.getAttribute("aria-required") === "true"
      ) {
        out += " (required)";
      }

      const ariaInvalid = el.getAttribute("aria-invalid");
      const isInvalid = ariaInvalid === "true" || ariaInvalid === "grammar" || ariaInvalid === "spelling";
      const errMsg = ElementSemantics._extractLinkedErrorMessage(el, isInvalid);
      if (isInvalid || errMsg) {
        out += " (invalid)";
        if (errMsg) out += ` error="${esc(errMsg)}"`;
      }
      return out;
    }

    static _extractComboboxDisplayValue(el, accessibleName) {
      const searchRoot = el instanceof HTMLInputElement ? el.parentElement : el;
      if (!searchRoot) return "";
      const ctrl =
        searchRoot.closest?.(
          '[class*="control"], [class*="select"], [class*="Select"], [class*="combobox"], [class*="dropdown"], [role="combobox"]'
        ) ||
        el.parentElement?.parentElement ||
        el.parentElement;
      if (!ctrl || !(ctrl instanceof HTMLElement)) return "";
      const singleVal = ctrl.querySelector?.(
        '[class*="single-value"], [class*="singleValue"], [class*="selected-value"], [class*="selectedValue"]'
      );
      const rawSource =
        singleVal instanceof HTMLElement
          ? singleVal.innerText || singleVal.textContent || ""
          : ctrl.innerText || ctrl.textContent || "";
      const txt = TextNormalizer.compact(rawSource, 60);
      if (!txt || txt === accessibleName) return "";
      if (accessibleName && txt.startsWith(accessibleName)) {
        return TextNormalizer.compact(txt.slice(accessibleName.length), 50);
      }
      return txt.length <= 50 ? txt : "";
    }

    static _extractLinkedErrorMessage(el, isInvalid) {
      const ids = `${el.getAttribute("aria-errormessage") || ""} ${
        isInvalid ? el.getAttribute("aria-describedby") || "" : ""
      }`
        .trim()
        .split(/\s+/)
        .filter(Boolean);
      const rootNode =
        el.getRootNode() instanceof ShadowRoot ? /** @type {ShadowRoot} */ (el.getRootNode()) : document;
      for (const id of ids) {
        const node = rootNode.getElementById?.(id) || document.getElementById(id);
        if (node && ElementSemantics.isVisible(node)) {
          const msg = TextNormalizer.compact(node.textContent || "", 80);
          if (msg) return msg;
        }
      }
      return "";
    }

    static isComboboxElement(el) {
      if (!el || !(el instanceof Element)) return false;
      const role = ElementSemantics.computeRole(el);
      return (
        role === "combobox" ||
        el.hasAttribute("aria-autocomplete") ||
        el.hasAttribute("aria-expanded") ||
        Boolean(el.getAttribute("aria-controls") || el.closest?.('[role="combobox"]'))
      );
    }

    static findEditableTarget(el) {
      if (!el) return null;
      if (ElementSemantics.isEditableTextControl(el)) {
        return /** @type {HTMLElement} */ (el);
      }
      if (
        el instanceof HTMLLabelElement &&
        el.control &&
        ElementSemantics.isEditableTextControl(el.control)
      ) {
        return el.control;
      }
      const candidates = ElementSemantics.querySelectorAllDeep(
        'input, textarea, [contenteditable="true"], [contenteditable=""]',
        el
      );
      for (const cand of candidates) {
        if (ElementSemantics.isVisible(cand) && ElementSemantics.isEditableTextControl(cand)) {
          return /** @type {HTMLElement} */ (cand);
        }
      }
      let p = el.parentElement;
      while (p) {
        if (p.isContentEditable && ElementSemantics.isEditableTextControl(el)) {
          return /** @type {HTMLElement} */ (el);
        }
        p = p.parentElement;
      }
      return null;
    }
  }

  /**
   * Builds compact, indentation-structured semantic page trees, resolves coordinates,
   * and executes zero-debugger W3C DOM actions when extension subframes block CDP.
   */
  class SceneGraphEngine {
    /**
     * @param {WeakNodeRegistry} registry
     */
    constructor(registry) {
      this._registry = registry;
      /** @type {Set<() => void>} */
      this._activeWaitAborts = new Set();
    }

    destroy() {
      for (const abort of [...this._activeWaitAborts]) {
        try {
          abort();
        } catch {}
      }
      this._activeWaitAborts.clear();
      this._registry.clear();
    }

    _tryFormatSnapshotRow(el, tag, depth, mode, viewportOnly) {
      if (!ElementSemantics.isVisible(el)) return null;
      if (viewportOnly) {
        const r = ElementSemantics.getEffectiveRect(el);
        if (r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth) {
          return null;
        }
      }
      if (
        tag === "svg" &&
        !el.hasAttribute("role") &&
        !el.hasAttribute("aria-label") &&
        !el.hasAttribute("aria-labelledby") &&
        !el.hasAttribute("data-testid") &&
        !el.hasAttribute("tabindex")
      ) {
        return null;
      }

      const role = ElementSemantics.computeRole(el);
      const interactive = ElementSemantics.isInteractive(el, role);
      const name = ElementSemantics.computeAccessibleName(el);
      const shouldEmit =
        mode === "interactive"
          ? interactive
          : interactive ||
            STRUCTURAL_LANDMARK_TAGS.has(tag) ||
            (role !== "generic" && role !== "image") ||
            name.length > 0;
      if (!shouldEmit) return null;

      const handle = this._registry.intern(el);
      const indent = "  ".repeat(Math.min(depth, 12));
      let row = `${indent}${role}`;
      if (name) {
        row += ` "${name.replace(/"/g, '\\"')}"`;
      }
      row += ` [${handle}]`;

      const testId = el.getAttribute("data-testid") || el.getAttribute("data-test-id");
      if (testId) row += ` testid="${TextNormalizer.compact(testId, 50)}"`;

      const href = el.getAttribute("href");
      if (href && !/^\s*(javascript|data|vbscript):/i.test(href)) {
        row += ` href="${TextNormalizer.compact(href, 90)}"`;
      }

      if (el.disabled || el.getAttribute("aria-disabled") === "true") row += " (disabled)";
      if (el.checked === true || el.getAttribute("aria-checked") === "true") row += " (checked)";
      if (el.getAttribute("aria-expanded") === "true") row += " (expanded)";

      const stateSuffix = ElementSemantics.formatFormControlState(el, role, name);
      if (stateSuffix) row += stateSuffix;
      return row;
    }

    snapshot(options = {}) {
      this._registry.sweep();
      const mode = options.filter === "interactive" ? "interactive" : "all";
      const maxDepth = Math.min(Math.max(Number(options.maxDepth) || 14, 1), 30);
      const maxChars = Math.min(Math.max(Number(options.maxChars) || 45_000, 1000), 250_000);
      const viewportOnly = Boolean(options.viewportOnly);

      let root = document.body || document.documentElement;
      if (options.rootRef) {
        const resolved = this._registry.resolve(options.rootRef);
        if (!resolved) {
          throw new Error(
            `Handle "${options.rootRef}" is stale or detached. Call chrome_read_page without rootRef first.`
          );
        }
        root = resolved;
      }
      if (!root) {
        return {
          url: location.href,
          title: document.title,
          viewport: { width: innerWidth, height: innerHeight },
          nodeCount: 0,
          truncated: false,
          tree: "",
        };
      }

      const lines = [];
      let emitted = 0;
      const nodeCap = 4000;

      const traverse = (el, depth) => {
        if (emitted >= nodeCap || depth > maxDepth) return;
        const tag = el.tagName?.toLowerCase();
        if (!tag || IGNORED_TAGS.has(tag) || el.id === OVERLAY_HOST_ID) return;
        if (mode === "interactive" && el.getAttribute("aria-hidden") === "true") return;
        if (ElementSemantics.isSubtreeDead(el)) return;

        let childDepth = depth;
        const row = this._tryFormatSnapshotRow(el, tag, depth, mode, viewportOnly);
        if (row !== null) {
          lines.push(row);
          emitted += 1;
          childDepth = depth + 1;
        }

        if (tag === "svg") return;
        const children = ElementSemantics.childElementsWithShadow(el);
        for (let i = 0; i < children.length; i++) {
          traverse(children[i], childDepth);
          if (emitted >= nodeCap) break;
        }
      };

      traverse(root, 0);

      let serialized = lines.join("\n");
      let truncated = false;
      if (serialized.length > maxChars) {
        const boundary = serialized.lastIndexOf("\n", maxChars);
        serialized =
          serialized.slice(0, boundary > 0 ? boundary : maxChars) +
          `\n[truncated at ${maxChars} chars]`;
        truncated = true;
      }

      return {
        url: location.href,
        title: document.title,
        viewport: { width: innerWidth, height: innerHeight },
        ...(document.hidden ? { documentHidden: true } : {}),
        nodeCount: emitted,
        truncated,
        tree: serialized,
      };
    }

    query(options = {}) {
      this._registry.sweep();
      const q = String(options.query || "").trim().toLowerCase();
      const selector = options.selector ? String(options.selector) : null;
      const roleFilter = options.role ? String(options.role).toLowerCase() : null;
      const limit = Math.min(Math.max(Number(options.limit) || 20, 1), 100);

      const candidates = [];
      if (selector) {
        candidates.push(...ElementSemantics.querySelectorAllDeep(selector));
      } else {
        const collectAll = (rootEl) => {
          const stack = [rootEl];
          while (stack.length > 0 && candidates.length < 8000) {
            const curr = stack.pop();
            if (!(curr instanceof Element)) continue;
            if (curr.id === OVERLAY_HOST_ID) continue;
            if (ElementSemantics.isSubtreeDead(curr)) continue;
            candidates.push(curr);
            if (curr.tagName?.toLowerCase() === "svg") continue;
            const kids = ElementSemantics.childElementsWithShadow(curr);
            for (let i = kids.length - 1; i >= 0; i--) {
              stack.push(kids[i]);
            }
          }
        };
        if (document.body || document.documentElement) {
          collectAll(document.body || document.documentElement);
        }
      }

      const scored = [];
      for (const el of candidates) {
        const tag = el.tagName?.toLowerCase();
        if (!tag || IGNORED_TAGS.has(tag)) continue;
        if (
          tag === "svg" &&
          !selector &&
          !el.hasAttribute("role") &&
          !el.hasAttribute("aria-label") &&
          !el.hasAttribute("data-testid") &&
          !el.hasAttribute("tabindex")
        ) {
          continue;
        }
        if (!ElementSemantics.isVisible(el)) continue;

        const role = ElementSemantics.computeRole(el);
        if (roleFilter && role !== roleFilter) continue;

        const interactive = ElementSemantics.isInteractive(el, role);
        const label = ElementSemantics.computeAccessibleName(el);
        const testId = el.getAttribute("data-testid") || el.getAttribute("data-test-id") || "";
        const idAttr = el.id || "";
        const nameAttr = el.getAttribute("name") || "";
        const corpus = `${label} ${testId} ${idAttr} ${nameAttr} ${role}`.toLowerCase();

        let rank = 0;
        if (!q) {
          if (!selector && !interactive) continue;
          rank = interactive ? 12 : 6;
        } else {
          const lowerLabel = label.toLowerCase();
          const lowerTest = testId.toLowerCase();
          if (lowerLabel === q || lowerTest === q) rank = 100;
          else if (lowerLabel.startsWith(q)) rank = 82;
          else if (corpus.includes(q)) rank = 58;
          else {
            const tokens = q.split(/\s+/).filter(Boolean);
            if (tokens.length > 1 && tokens.every((t) => corpus.includes(t))) {
              rank = 42;
            }
          }
          if (rank === 0) continue;
          if (interactive) rank += 15;
        }

        const rect = ElementSemantics.getEffectiveRect(el);
        const inViewport =
          rect.bottom > 0 && rect.top < innerHeight && rect.right > 0 && rect.left < innerWidth;
        if (inViewport) rank += 5;

        scored.push({
          rank,
          ref: this._registry.intern(el),
          role,
          tag,
          label:
            label ||
            (ElementSemantics.isSensitive(el)
              ? "[redacted]"
              : TextNormalizer.compact(ElementSemantics.extractSlotAwareText(el), 80)),
          testId: testId || undefined,
          sensitive: ElementSemantics.isSensitive(el),
          inViewport,
          rect: {
            x: Math.round(rect.left + rect.width / 2),
            y: Math.round(rect.top + rect.height / 2),
            width: Math.round(rect.width),
            height: Math.round(rect.height),
          },
        });
      }

      scored.sort((a, b) => b.rank - a.rank);
      return {
        matches: scored.slice(0, limit).map(({ rank: _r, ...item }) => item),
        totalMatched: scored.length,
      };
    }

    resolveTargetElement(params = {}) {
      if (params.ref) {
        const el = this._registry.resolve(params.ref);
        if (!el) {
          throw new Error(
            `Element "${params.ref}" is detached or stale. Run chrome_read_page or chrome_find again.`
          );
        }
        return el;
      }
      if (params.selector) {
        const matches = ElementSemantics.querySelectorAllDeep(String(params.selector));
        const idx = Math.max(0, Number(params.index) || 0);
        const visibleMatches = matches.filter((m) => ElementSemantics.isVisible(m));
        const el = visibleMatches[idx] || matches[idx] || null;
        if (!el) {
          throw new Error(
            `Selector "${params.selector}" did not match at index ${idx} (found ${matches.length})`
          );
        }
        return el;
      }
      return null;
    }

    resolvePoint(params = {}) {
      const el = this.resolveTargetElement(params);
      if (!el) {
        if (typeof params.x === "number" && typeof params.y === "number") {
          const hit = ElementSemantics.deepElementFromPoint(params.x, params.y);
          const sensitive = hit ? ElementSemantics.isSensitive(hit) : false;
          const label = hit
            ? ElementSemantics.computeAccessibleName(hit) || hit.tagName.toLowerCase()
            : "";
          return {
            x: params.x,
            y: params.y,
            width: 1,
            height: 1,
            role: hit ? ElementSemantics.computeRole(hit) : "point",
            label: TextNormalizer.compact(label, 60),
            sensitive,
            documentHidden: Boolean(document.hidden),
          };
        }
        throw new Error("Target requires ref, selector, or numeric x and y coordinates");
      }

      let rect = ElementSemantics.getEffectiveRect(el);
      const alreadyVisible =
        rect.width > 0 &&
        rect.height > 0 &&
        rect.top >= 20 &&
        rect.bottom <= innerHeight - 20 &&
        rect.left >= 0 &&
        rect.right <= innerWidth;
      let didScrollIntoView = false;
      if (params.scrollIntoView !== false && !alreadyVisible) {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        didScrollIntoView = true;
        rect = ElementSemantics.getEffectiveRect(el);
      }
      if (rect.width === 0 && rect.height === 0) {
        throw new Error("Target element has zero visible bounding box");
      }

      const computeClippedCenter = (r) => {
        const vL = Math.max(r.left, 0);
        const vR = Math.min(r.right, innerWidth);
        const vT = Math.max(r.top, 0);
        const vB = Math.min(r.bottom, innerHeight);
        const vW = Math.max(0, vR - vL);
        const vH = Math.max(0, vB - vT);
        return {
          visLeft: vL,
          visTop: vT,
          visW: vW,
          visH: vH,
          cx: vW > 0 ? vL + vW / 2 : r.left + r.width / 2,
          cy: vH > 0 ? vT + vH / 2 : r.top + r.height / 2,
        };
      };

      let { visLeft, visTop, visW, visH, cx, cy } = computeClippedCenter(rect);
      let hit = ElementSemantics.deepElementFromPoint(cx, cy);

      if (
        !ElementSemantics.isSameOrShadowRelated(el, hit) &&
        params.scrollIntoView !== false &&
        !didScrollIntoView
      ) {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        rect = ElementSemantics.getEffectiveRect(el);
        ({ visLeft, visTop, visW, visH, cx, cy } = computeClippedCenter(rect));
        hit = ElementSemantics.deepElementFromPoint(cx, cy);
      }

      let coveredBy = "";
      if (!ElementSemantics.isSameOrShadowRelated(el, hit) && visW > 4 && visH > 4) {
        const probes = [
          [visLeft + visW * 0.25, visTop + visH * 0.5],
          [visLeft + visW * 0.75, visTop + visH * 0.5],
          [visLeft + visW * 0.5, visTop + visH * 0.25],
          [visLeft + visW * 0.5, visTop + visH * 0.75],
          [visLeft + Math.min(16, visW * 0.15), visTop + visH * 0.5],
        ];
        let found = false;
        for (const [px, py] of probes) {
          const pHit = ElementSemantics.deepElementFromPoint(px, py);
          if (ElementSemantics.isSameOrShadowRelated(el, pHit)) {
            cx = px;
            cy = py;
            found = true;
            break;
          }
        }
        if (!found && hit) {
          const cls =
            typeof hit.className === "string"
              ? hit.className.trim().split(/\s+/).slice(0, 2).join(".")
              : "";
          coveredBy = `${hit.tagName.toLowerCase()}${hit.id ? "#" + hit.id : ""}${cls ? "." + cls : ""}`;
        }
      }

      const sensitive = ElementSemantics.isSensitive(el);
      const role = ElementSemantics.computeRole(el);
      const label =
        ElementSemantics.computeAccessibleName(el) ||
        (sensitive ? "[redacted]" : TextNormalizer.compact(ElementSemantics.extractSlotAwareText(el), 60)) ||
        el.tagName.toLowerCase();

      return {
        ref: this._registry.intern(el),
        x: cx,
        y: cy,
        width: rect.width,
        height: rect.height,
        role,
        tag: el.tagName.toLowerCase(),
        label,
        sensitive,
        documentHidden: Boolean(document.hidden),
        ...(coveredBy ? { coveredBy } : {}),
      };
    }

    async selectOption(params = {}) {
      const el = this.resolveTargetElement(params);
      if (!el) {
        throw new Error("Select target element not found");
      }
      if (!(el instanceof HTMLSelectElement)) {
        return await this._selectCustomComboboxOption(el, params);
      }

      const opts = [...el.options];
      let chosen = null;

      if (typeof params.optionIndex === "number") {
        chosen = opts[params.optionIndex] || null;
      } else if (params.value !== undefined) {
        chosen = opts.find((o) => o.value === String(params.value)) || null;
      } else if (params.label !== undefined) {
        const needle = String(params.label).trim().toLowerCase();
        chosen =
          opts.find((o) => o.text.trim().toLowerCase() === needle) ||
          opts.find((o) => o.text.trim().toLowerCase().includes(needle)) ||
          null;
      }

      if (!chosen) {
        throw new Error("Requested <select> option was not found");
      }

      el.focus();
      el.value = chosen.value;
      chosen.selected = true;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));

      return {
        selectedValue: chosen.value,
        selectedLabel: TextNormalizer.compact(chosen.text, 90),
        selectedIndex: chosen.index,
      };
    }

    _listVisibleComboboxOptions(el) {
      const controlsId =
        el.getAttribute("aria-controls") ||
        el.getAttribute("aria-owns") ||
        el.querySelector?.("[aria-controls]")?.getAttribute("aria-controls") ||
        "";
      const scope = controlsId ? document.getElementById(controlsId) : null;
      return ElementSemantics.querySelectorAllDeep(
        '[role="option"]:not([aria-disabled="true"])',
        scope || document
      ).filter((node) => {
        if (!ElementSemantics.isVisible(node)) return false;
        const txt = TextNormalizer.compact(node.textContent || "", 80);
        return !/^(loading|searching)\.{0,3}$/i.test(txt);
      });
    }

    _matchComboboxOption(rawOptions, needle) {
      const clean = needle.trim().toLowerCase();
      if (!clean) return -1;
      const exactIdx = rawOptions.findIndex((o) => {
        const dv = (o.getAttribute("data-value") || "").trim().toLowerCase();
        const tx = TextNormalizer.compact(o.textContent || "", 120).toLowerCase();
        return dv === clean || tx === clean;
      });
      if (exactIdx >= 0) return exactIdx;

      const subIdx = rawOptions.findIndex((o) =>
        TextNormalizer.compact(o.textContent || "", 120).toLowerCase().includes(clean)
      );
      if (subIdx >= 0) return subIdx;

      const compactNeedle = clean.replace(/[^a-z0-9+\u0080-\uffff]/g, "");
      if (compactNeedle.length >= 3) {
        return rawOptions.findIndex((o) =>
          TextNormalizer.compact(o.textContent || "", 120)
            .toLowerCase()
            .replace(/[^a-z0-9+\u0080-\uffff]/g, "")
            .includes(compactNeedle)
        );
      }
      return -1;
    }

    async _waitForComboboxOptions(el, timeoutMs, predicate = null) {
      const deadline = Date.now() + timeoutMs;
      while (true) {
        const opts = this._listVisibleComboboxOptions(el);
        if (opts.length > 0 && (!predicate || predicate(opts))) {
          return opts;
        }
        if (Date.now() >= deadline) return opts;
        await new Promise((r) => setTimeout(r, 45));
      }
    }

    async _filterComboboxAndPick(el, rawQuery) {
      const editable =
        ElementSemantics.findEditableTarget(el) ||
        (el instanceof HTMLInputElement ? el : el.querySelector?.("input"));
      if (!(editable instanceof HTMLElement)) {
        return { options: this._listVisibleComboboxOptions(el), chosenIdx: -1 };
      }

      const tryQuery = async (queryText, matchNeedle) => {
        this.domType({
          ref: this._registry.intern(editable),
          text: queryText,
          clear: true,
          pressEnter: false,
        });
        const opts = await this._waitForComboboxOptions(
          el,
          950,
          (list) => this._matchComboboxOption(list, matchNeedle) >= 0
        );
        return { options: opts, chosenIdx: this._matchComboboxOption(opts, matchNeedle) };
      };

      const fullAttempt = await tryQuery(rawQuery, rawQuery);
      if (fullAttempt.chosenIdx >= 0) return fullAttempt;

      const firstWord = (rawQuery.trim().split(/[\s,/-]+/)[0] || "").trim();
      const stem = firstWord.length >= 3 ? firstWord : rawQuery.trim().slice(0, 6);
      if (stem && stem.toLowerCase() !== rawQuery.trim().toLowerCase()) {
        return await tryQuery(stem, stem);
      }
      return fullAttempt;
    }

    async _selectCustomComboboxOption(el, params = {}) {
      if (el.getAttribute("aria-expanded") !== "true") {
        const trigger = el.closest?.('[class*="control"], [role="combobox"]') || el;
        const r = ElementSemantics.getEffectiveRect(trigger);
        this.domClick({
          ref: this._registry.intern(trigger),
          x: Math.round(r.left + r.width / 2),
          y: Math.round(r.top + r.height / 2),
        });
      }

      let rawOptions = await this._waitForComboboxOptions(el, 320);
      let chosen = null;
      let chosenIdx = -1;

      if (typeof params.optionIndex === "number") {
        chosen = rawOptions[params.optionIndex] || null;
        chosenIdx = chosen ? params.optionIndex : -1;
      } else {
        const rawQuery = String(params.label ?? params.value ?? "").trim();
        if (!rawQuery) {
          throw new Error("chrome_select_option requires label, value, or optionIndex");
        }
        chosenIdx = this._matchComboboxOption(rawOptions, rawQuery);
        if (chosenIdx === -1) {
          const filtered = await this._filterComboboxAndPick(el, rawQuery);
          rawOptions = filtered.options;
          chosenIdx = filtered.chosenIdx;
        }
        chosen = chosenIdx >= 0 ? rawOptions[chosenIdx] : null;
      }

      if (!chosen) {
        if (rawOptions.length === 0) {
          throw new Error(
            "No visible [role='option'] items found after clicking/filtering combobox."
          );
        }
        const preview = rawOptions
          .slice(0, 8)
          .map((o) => TextNormalizer.compact(o.textContent || "", 50))
          .join(" | ");
        throw new Error(`Combobox option not found. Visible options sample: ${preview}`);
      }

      const optRect = ElementSemantics.getEffectiveRect(chosen);
      this.domClick({
        ref: this._registry.intern(chosen),
        x: Math.round(optRect.left + optRect.width / 2),
        y: Math.round(optRect.top + optRect.height / 2),
      });
      const label = TextNormalizer.compact(chosen.textContent || "", 90);
      return {
        selectedValue: chosen.getAttribute("data-value") || label,
        selectedLabel: label,
        selectedIndex: chosenIdx,
        customCombobox: true,
      };
    }

    scroll(params = {}) {
      const dx = Number(params.deltaX) || 0;
      const dy = params.deltaY !== undefined ? Number(params.deltaY) : 600;

      const isScrollableContainer = (node) => {
        if (!(node instanceof HTMLElement)) return false;
        if (node === document.body || node === document.documentElement) return false;
        const st = getComputedStyle(node);
        const canY =
          dy !== 0 &&
          /^(auto|scroll|overlay)$/.test(st.overflowY) &&
          node.scrollHeight > node.clientHeight + 1;
        const canX =
          dx !== 0 &&
          /^(auto|scroll|overlay)$/.test(st.overflowX) &&
          node.scrollWidth > node.clientWidth + 1;
        return canY || canX;
      };

      let startNode = null;
      let cx = typeof params.x === "number" ? params.x : Math.round(innerWidth / 2);
      let cy = typeof params.y === "number" ? params.y : Math.round(innerHeight / 2);

      if (params.ref || params.selector) {
        startNode = this.resolveTargetElement(params);
        if (!startNode) throw new Error("Scroll container not found");
        const r = ElementSemantics.getEffectiveRect(startNode);
        if (r.width > 0 && r.height > 0) {
          cx = Math.round(r.left + r.width / 2);
          cy = Math.round(r.top + r.height / 2);
        }
      } else if (typeof params.x === "number" && typeof params.y === "number") {
        startNode = ElementSemantics.deepElementFromPoint(params.x, params.y);
      }

      if (startNode) {
        startNode.dispatchEvent(
          new WheelEvent("wheel", {
            deltaX: dx,
            deltaY: dy,
            clientX: cx,
            clientY: cy,
            bubbles: true,
            cancelable: true,
            composed: true,
          })
        );
      }

      let cur = startNode;
      while (cur) {
        if (isScrollableContainer(cur)) {
          cur.scrollBy({ left: dx, top: dy, behavior: "instant" });
          return {
            scrolled: true,
            scrollTop: Math.round(cur.scrollTop),
            scrollLeft: Math.round(cur.scrollLeft),
            scrollHeight: Math.round(cur.scrollHeight),
          };
        }
        if (cur.parentElement) {
          cur = cur.parentElement;
        } else {
          const rn = cur.getRootNode?.();
          cur = rn instanceof ShadowRoot ? rn.host : null;
        }
      }

      if (params.ref || params.selector) {
        startNode.scrollBy({ left: dx, top: dy, behavior: "instant" });
        if (startNode.scrollTop !== 0 || startNode.scrollLeft !== 0) {
          return {
            scrolled: true,
            scrollTop: Math.round(startNode.scrollTop),
            scrollLeft: Math.round(startNode.scrollLeft),
            scrollHeight: Math.round(startNode.scrollHeight),
          };
        }
      }

      window.scrollBy({ left: dx, top: dy, behavior: "instant" });
      return {
        scrolled: true,
        scrollY: Math.round(window.scrollY),
        scrollX: Math.round(window.scrollX),
        scrollHeight: Math.round(document.documentElement?.scrollHeight || 0),
      };
    }

    /**
     * Zero-debugger W3C pointer/mouse/click fallback used when a third-party
     * extension subframe blocks `chrome.debugger.attach`.
     */
    domClick(params = {}) {
      let target = null;
      if (params.ref || params.selector) {
        target = this.resolveTargetElement(params);
      }
      const x = typeof params.x === "number" ? params.x : 0;
      const y = typeof params.y === "number" ? params.y : 0;
      if (!target) {
        target = ElementSemantics.deepElementFromPoint(x, y);
      }
      if (!target) {
        throw new Error("No DOM element found at click target");
      }

      const buttonName =
        params.button === "right" || params.button === "middle" ? params.button : "left";
      const buttonCode = buttonName === "right" ? 2 : buttonName === "middle" ? 1 : 0;
      const buttonsMask = buttonName === "right" ? 2 : buttonName === "middle" ? 4 : 1;
      const clickCount = Math.min(Math.max(Number(params.clickCount) || 1, 1), 3);

      const baseInit = {
        bubbles: true,
        cancelable: true,
        composed: true,
        view: window,
        clientX: x,
        clientY: y,
        screenX: x,
        screenY: y,
      };

      target.dispatchEvent(new PointerEvent("pointerover", { ...baseInit, pointerId: 1, pointerType: "mouse", isPrimary: true }));
      target.dispatchEvent(new MouseEvent("mouseover", baseInit));
      target.dispatchEvent(new PointerEvent("pointermove", { ...baseInit, pointerId: 1, pointerType: "mouse", isPrimary: true }));
      target.dispatchEvent(new MouseEvent("mousemove", baseInit));

      for (let c = 1; c <= clickCount; c++) {
        target.dispatchEvent(
          new PointerEvent("pointerdown", {
            ...baseInit,
            button: buttonCode,
            buttons: buttonsMask,
            detail: c,
            pointerId: 1,
            pointerType: "mouse",
            isPrimary: true,
          })
        );
        const downNotCancelled = target.dispatchEvent(
          new MouseEvent("mousedown", {
            ...baseInit,
            button: buttonCode,
            buttons: buttonsMask,
            detail: c,
          })
        );

        if (c === 1 && buttonCode === 0 && downNotCancelled) {
          const focusable =
            target instanceof HTMLElement &&
            (ElementSemantics.isEditableTextControl(target) ||
              NATIVE_INTERACTIVE_TAGS.has(target.tagName.toLowerCase()) ||
              target.hasAttribute("tabindex"))
              ? target
              : target.closest?.('button, a[href], input, select, textarea, summary, [tabindex]');
          if (focusable instanceof HTMLElement) {
            try {
              focusable.focus({ preventScroll: true });
            } catch {}
          }
        }

        target.dispatchEvent(
          new PointerEvent("pointerup", {
            ...baseInit,
            button: buttonCode,
            buttons: 0,
            detail: c,
            pointerId: 1,
            pointerType: "mouse",
            isPrimary: true,
          })
        );
        target.dispatchEvent(
          new MouseEvent("mouseup", {
            ...baseInit,
            button: buttonCode,
            buttons: 0,
            detail: c,
          })
        );

        if (buttonName === "right") {
          target.dispatchEvent(
            new MouseEvent("contextmenu", {
              ...baseInit,
              button: 2,
              buttons: 0,
              detail: 1,
            })
          );
        } else if (buttonName === "left") {
          if (c === 1 && target instanceof HTMLElement) {
            target.click();
          } else {
            target.dispatchEvent(
              new MouseEvent("click", {
                ...baseInit,
                button: 0,
                buttons: 0,
                detail: c,
              })
            );
          }
          if (c === 2) {
            target.dispatchEvent(
              new MouseEvent("dblclick", {
                ...baseInit,
                button: 0,
                buttons: 0,
                detail: 2,
              })
            );
          }
        }
      }

      return { fallback: "dom_events", tag: target.tagName.toLowerCase() };
    }

    /**
     * Zero-debugger DOM text entry fallback supporting React/Vue controlled inputs,
     * native textareas, and ProseMirror/Lexical/Slate contenteditable editors.
     */
    domType(params = {}) {
      const text = String(params.text ?? "");
      if (params.ref || params.selector) {
        const resolved = this.resolveTargetElement(params);
        const editable = ElementSemantics.findEditableTarget(resolved) || resolved;
        if (editable instanceof HTMLElement) {
          if (
            ElementSemantics.isComboboxElement(editable) &&
            editable.getAttribute("aria-expanded") !== "true"
          ) {
            const trigger = editable.closest?.('[class*="control"], [role="combobox"]') || editable;
            const r = ElementSemantics.getEffectiveRect(trigger);
            try {
              this.domClick({
                ref: this._registry.intern(trigger),
                x: Math.round(r.left + r.width / 2),
                y: Math.round(r.top + r.height / 2),
              });
            } catch {}
          }
          try {
            editable.focus({ preventScroll: true });
          } catch {}
        }
      }

      const active = ElementSemantics.getDeepActiveElement();
      if (!active || !(active instanceof HTMLElement)) {
        throw new Error("No focused editable element found for typing");
      }

      const setNativeInputValue = (inputEl, nextVal) => {
        const proto =
          inputEl instanceof HTMLTextAreaElement
            ? HTMLTextAreaElement.prototype
            : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
        if (setter) {
          setter.call(inputEl, nextVal);
        } else {
          inputEl.value = nextVal;
        }
      };

      if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) {
        if (params.clear && active.value) {
          setNativeInputValue(active, "");
          active.dispatchEvent(
            new InputEvent("input", {
              bubbles: true,
              composed: true,
              inputType: "deleteContentBackward",
            })
          );
        }
        if (text.length > 0) {
          const prevVal = active.value;
          let insertedByExec = false;
          try {
            insertedByExec =
              document.execCommand("insertText", false, text) && active.value !== prevVal;
          } catch {
            insertedByExec = false;
          }
          if (!insertedByExec) {
            const canSlice =
              typeof active.selectionStart === "number" && typeof active.selectionEnd === "number";
            const start = canSlice ? active.selectionStart : prevVal.length;
            const end = canSlice ? active.selectionEnd : prevVal.length;
            const nextVal = prevVal.slice(0, start) + text + prevVal.slice(end);
            setNativeInputValue(active, nextVal);
            if (canSlice) {
              try {
                const caret = start + text.length;
                active.setSelectionRange(caret, caret);
              } catch {}
            }
            active.dispatchEvent(
              new InputEvent("input", {
                bubbles: true,
                composed: true,
                data: text,
                inputType: "insertText",
              })
            );
          }
          active.dispatchEvent(new Event("change", { bubbles: true }));
        }
      } else if (active.isContentEditable) {
        let ceRoot = active;
        while (ceRoot.parentElement && ceRoot.parentElement.isContentEditable) {
          ceRoot = ceRoot.parentElement;
        }
        if (params.clear) {
          const sel = window.getSelection();
          if (sel) {
            const r = document.createRange();
            r.selectNodeContents(ceRoot);
            sel.removeAllRanges();
            sel.addRange(r);
          }
          try {
            if (!document.execCommand("delete", false)) {
              ceRoot.textContent = "";
            }
          } catch {
            ceRoot.textContent = "";
          }
          ceRoot.dispatchEvent(
            new InputEvent("input", {
              bubbles: true,
              composed: true,
              inputType: "deleteContentBackward",
            })
          );
        }
        if (text.length > 0) {
          let okExec = false;
          try {
            okExec = document.execCommand("insertText", false, text);
          } catch {
            okExec = false;
          }
          if (!okExec) {
            const sel = window.getSelection();
            if (sel && sel.rangeCount > 0) {
              const range = sel.getRangeAt(0);
              range.deleteContents();
              range.insertNode(document.createTextNode(text));
              range.collapse(false);
            } else {
              ceRoot.appendChild(document.createTextNode(text));
            }
            ceRoot.dispatchEvent(
              new InputEvent("input", {
                bubbles: true,
                composed: true,
                data: text,
                inputType: "insertText",
              })
            );
          }
        }
      } else {
        throw new Error("Focused element is not an editable input, textarea, or contenteditable");
      }

      if (params.pressEnter) {
        this.domPressKey({ key: "Enter", code: "Enter", keyCode: 13, modifiers: 0 });
      }
      return { fallback: "dom_type" };
    }

    /**
     * Zero-debugger KeyboardEvent fallback with native Enter form/button activation.
     */
    domPressKey(params = {}) {
      const key = String(params.key || "Enter");
      const code = String(params.code || key);
      const keyCode = Number(params.keyCode) || 0;
      const mask = Number(params.modifiers) || 0;
      const target =
        ElementSemantics.getDeepActiveElement() || document.body || document.documentElement;

      const init = {
        key,
        code,
        keyCode,
        which: keyCode,
        altKey: Boolean(mask & 1),
        ctrlKey: Boolean(mask & 2),
        metaKey: Boolean(mask & 4),
        shiftKey: Boolean(mask & 8),
        bubbles: true,
        cancelable: true,
        composed: true,
      };

      const notCancelled = target.dispatchEvent(new KeyboardEvent("keydown", init));
      if (notCancelled && (key === "Enter" || key.length === 1) && !(mask & 6)) {
        target.dispatchEvent(new KeyboardEvent("keypress", init));
      }
      target.dispatchEvent(new KeyboardEvent("keyup", init));

      if (notCancelled && mask === 0 && target instanceof HTMLElement) {
        const role = ElementSemantics.computeRole(target);
        if (key === "Enter") {
          if (
            target instanceof HTMLButtonElement ||
            target instanceof HTMLAnchorElement ||
            role === "button" ||
            role === "link" ||
            role === "menuitem" ||
            role === "menuitemcheckbox" ||
            role === "menuitemradio" ||
            role === "option" ||
            role === "tab" ||
            role === "switch"
          ) {
            target.click();
          } else if (ElementSemantics.isComboboxElement(target)) {
            const activeDescId = target.getAttribute("aria-activedescendant");
            const activeOpt = activeDescId ? document.getElementById(activeDescId) : null;
            if (activeOpt && ElementSemantics.isVisible(activeOpt)) {
              const r = ElementSemantics.getEffectiveRect(activeOpt);
              this.domClick({
                ref: this._registry.intern(activeOpt),
                x: Math.round(r.left + r.width / 2),
                y: Math.round(r.top + r.height / 2),
              });
            }
          } else if (target instanceof HTMLInputElement && target.form) {
            if (typeof target.form.requestSubmit === "function") {
              target.form.requestSubmit();
            } else {
              target.form.dispatchEvent(new SubmitEvent("submit", { bubbles: true, cancelable: true }));
            }
          }
        } else if (
          key === " " &&
          !ElementSemantics.isEditableTextControl(target) &&
          (target instanceof HTMLButtonElement ||
            role === "button" ||
            role === "checkbox" ||
            role === "radio" ||
            role === "menuitemcheckbox" ||
            role === "menuitemradio" ||
            role === "option" ||
            role === "switch")
        ) {
          target.click();
        }
      }
      return { fallback: "dom_key", key };
    }

    /**
     * Zero-debugger pointer + HTML5 DragEvent fallback.
     */
    domDrag(params = {}) {
      const fromX = Number(params.fromX) || 0;
      const fromY = Number(params.fromY) || 0;
      const toX = Number(params.toX) || 0;
      const toY = Number(params.toY) || 0;
      const src = ElementSemantics.deepElementFromPoint(fromX, fromY) || document.body;
      const dst = ElementSemantics.deepElementFromPoint(toX, toY) || document.body;
      if (!src || !dst) throw new Error("Drag target missing");

      const dt = new DataTransfer();
      src.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, composed: true, clientX: fromX, clientY: fromY, button: 0, buttons: 1, pointerId: 1, isPrimary: true }));
      src.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, composed: true, clientX: fromX, clientY: fromY, button: 0, buttons: 1 }));
      src.dispatchEvent(new DragEvent("dragstart", { bubbles: true, cancelable: true, composed: true, clientX: fromX, clientY: fromY, dataTransfer: dt }));

      const steps = 5;
      for (let i = 1; i <= steps; i++) {
        const px = fromX + ((toX - fromX) * i) / steps;
        const py = fromY + ((toY - fromY) * i) / steps;
        const over = ElementSemantics.deepElementFromPoint(px, py) || dst;
        over.dispatchEvent(new PointerEvent("pointermove", { bubbles: true, cancelable: true, composed: true, clientX: px, clientY: py, button: 0, buttons: 1, pointerId: 1, isPrimary: true }));
        over.dispatchEvent(new MouseEvent("mousemove", { bubbles: true, cancelable: true, composed: true, clientX: px, clientY: py, button: 0, buttons: 1 }));
        over.dispatchEvent(new DragEvent("dragover", { bubbles: true, cancelable: true, composed: true, clientX: px, clientY: py, dataTransfer: dt }));
      }

      dst.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, composed: true, clientX: toX, clientY: toY, dataTransfer: dt }));
      src.dispatchEvent(new DragEvent("dragend", { bubbles: true, cancelable: true, composed: true, clientX: toX, clientY: toY, dataTransfer: dt }));
      dst.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, cancelable: true, composed: true, clientX: toX, clientY: toY, button: 0, buttons: 0, pointerId: 1, isPrimary: true }));
      dst.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, cancelable: true, composed: true, clientX: toX, clientY: toY, button: 0, buttons: 0 }));
      return { fallback: "dom_drag" };
    }

    waitFor(params = {}) {
      const selector = params.selector ? String(params.selector) : null;
      const text = params.text ? String(params.text).toLowerCase() : null;
      const wantHidden = params.state === "hidden";
      const timeoutMs = Math.min(Math.max(Number(params.timeoutMs) || 10_000, 100), 30_000);

      const evaluateCondition = () => {
        if (selector) {
          const matches = ElementSemantics.querySelectorAllDeep(selector);
          const el = matches.find((m) => ElementSemantics.isVisible(m)) || matches[0] || null;
          const visible = Boolean(el && ElementSemantics.isVisible(el));
          if (wantHidden ? !visible : visible) {
            return {
              matched: true,
              ref: el && !wantHidden ? this._registry.intern(el) : undefined,
              state: wantHidden ? "hidden" : "visible",
            };
          }
          return null;
        }
        if (text) {
          const bodyText = (document.body?.innerText || "").toLowerCase();
          const present = bodyText.includes(text);
          if (wantHidden ? !present : present) {
            return { matched: true, state: wantHidden ? "hidden" : "visible" };
          }
          return null;
        }
        throw new Error("chrome_wait_for requires selector, text, or urlIncludes");
      };

      const immediate = evaluateCondition();
      if (immediate) return Promise.resolve(immediate);

      return new Promise((resolve, reject) => {
        let settled = false;
        let rafPending = false;
        let fallbackPoll = null;
        const abortOnTeardown = () => finish(new Error("Tab removed from Antigravity group"));
        const finish = (err, val) => {
          if (settled) return;
          settled = true;
          this._activeWaitAborts.delete(abortOnTeardown);
          observer.disconnect();
          clearTimeout(timer);
          if (fallbackPoll) clearInterval(fallbackPoll);
          if (err) reject(err);
          else resolve(val);
        };
        this._activeWaitAborts.add(abortOnTeardown);

        const runCheck = () => {
          rafPending = false;
          if (settled) return;
          try {
            const hit = evaluateCondition();
            if (hit) finish(null, hit);
          } catch (err) {
            finish(err);
          }
        };

        const observer = new MutationObserver(() => {
          if (settled || rafPending) return;
          rafPending = true;
          if (document.hidden) {
            setTimeout(runCheck, 80);
          } else {
            requestAnimationFrame(runCheck);
          }
        });

        observer.observe(document.documentElement || document, {
          childList: true,
          subtree: true,
          attributes: true,
          characterData: Boolean(text),
        });

        fallbackPoll = setInterval(runCheck, 250);

        const timer = setTimeout(() => {
          finish(new Error(`Timed out after ${timeoutMs}ms waiting for page condition`));
        }, timeoutMs);
      });
    }

    /**
     * Ensures the intended editable control is focused and, when `selectForClear` is true,
     * selects ONLY the contents inside that control (never triggering document-wide selectAll).
     * @param {{ ref?: string, selector?: string, index?: number, selectForClear?: boolean }} [params]
     */
    prepareType(params = {}) {
      let active = ElementSemantics.getDeepActiveElement();
      const hadTarget = Boolean(params.ref || params.selector);

      if (hadTarget) {
        let targetEl = null;
        try {
          targetEl = this.resolveTargetElement(params);
        } catch {
          targetEl = null;
        }
        const editable = ElementSemantics.findEditableTarget(targetEl);
        if (editable) {
          const alreadyFocused =
            active === editable ||
            (editable.isContentEditable && active && editable.contains(active));
          if (!alreadyFocused) {
            try {
              editable.focus({ preventScroll: true });
            } catch {}
            active = ElementSemantics.getDeepActiveElement();
          }
        }
      }

      if (!params.selectForClear) {
        const focused = Boolean(
          active && (ElementSemantics.isEditableTextControl(active) || active instanceof HTMLIFrameElement)
        );
        return {
          focused,
          mode: "focus_only",
          shouldBackspace: false,
          useCdpSelectAll: false,
        };
      }

      if (active instanceof HTMLIFrameElement) {
        return {
          focused: true,
          mode: "iframe_fallback",
          shouldBackspace: true,
          useCdpSelectAll: true,
        };
      }

      if (!ElementSemantics.isEditableTextControl(active)) {
        return {
          focused: false,
          mode: "not_editable",
          shouldBackspace: false,
          useCdpSelectAll: false,
        };
      }

      if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) {
        if (
          active instanceof HTMLInputElement &&
          SEGMENTED_INPUT_TYPES.has((active.type || "").toLowerCase())
        ) {
          return {
            focused: true,
            mode: "segmented_input",
            shouldBackspace: false,
            useCdpSelectAll: false,
          };
        }
        if (!active.value) {
          return {
            focused: true,
            mode: "already_empty",
            shouldBackspace: false,
            useCdpSelectAll: false,
          };
        }
        try {
          active.select();
        } catch {}
        return {
          focused: true,
          mode: "input_selected",
          shouldBackspace: true,
          useCdpSelectAll: false,
        };
      }

      let ceRoot = /** @type {HTMLElement} */ (active);
      while (ceRoot.parentElement && ceRoot.parentElement.isContentEditable) {
        ceRoot = ceRoot.parentElement;
      }

      if ((ceRoot.textContent || "").length === 0 && !ceRoot.querySelector("img, hr, table, iframe")) {
        return {
          focused: true,
          mode: "already_empty",
          shouldBackspace: false,
          useCdpSelectAll: false,
        };
      }

      const sel = window.getSelection();
      if (sel) {
        const range = document.createRange();
        range.selectNodeContents(ceRoot);
        sel.removeAllRanges();
        sel.addRange(range);
      }
      return {
        focused: true,
        mode: "contenteditable_selected",
        shouldBackspace: true,
        useCdpSelectAll: false,
      };
    }
  }

  const registry = new WeakNodeRegistry();
  const engine = new SceneGraphEngine(registry);
  globalThis[GUARD_SYMBOL] = engine;

  const onRuntimeMessage = (msg, sender, sendResponse) => {
    // Only accept commands sent by our own extension background service worker (never subframes)
    if (!sender || sender.id !== chrome.runtime.id || sender.tab) {
      return false;
    }
    if (!msg || typeof msg !== "object") return false;

    switch (msg.type) {
      case "AG_CONTENT_PING":
        sendResponse({
          ok: true,
          sceneReady: true,
          hudReady: Boolean(globalThis[Symbol.for("com.antigravity.content.hud.v2")]),
        });
        return false;

      case "AG_CONTENT_TEARDOWN":
        engine.destroy();
        chrome.runtime.onMessage.removeListener(onRuntimeMessage);
        delete globalThis[GUARD_SYMBOL];
        sendResponse({ ok: true, tornDown: true });
        return false;

      case "AG_SCENE_SNAPSHOT":
        try {
          sendResponse({ ok: true, result: engine.snapshot(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_QUERY":
        try {
          sendResponse({ ok: true, result: engine.query(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_RESOLVE_POINT":
        try {
          sendResponse({ ok: true, result: engine.resolvePoint(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_SELECT_OPTION":
        engine
          .selectOption(msg.params || {})
          .then((result) => sendResponse({ ok: true, result }))
          .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
        return true;

      case "AG_SCENE_SCROLL":
        try {
          sendResponse({ ok: true, result: engine.scroll(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_CLICK":
        try {
          sendResponse({ ok: true, result: engine.domClick(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_TYPE":
        try {
          sendResponse({ ok: true, result: engine.domType(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_PRESS_KEY":
        try {
          sendResponse({ ok: true, result: engine.domPressKey(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_DRAG":
        try {
          sendResponse({ ok: true, result: engine.domDrag(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      case "AG_SCENE_GET_SELECTION": {
        try {
          const active = ElementSemantics.getDeepActiveElement();
          if (active && ElementSemantics.isSensitive(active)) {
            sendResponse({ ok: true, result: { selection: "" } });
            return false;
          }
          const sel = (window.getSelection?.()?.toString() || "").trim().slice(0, 4000);
          sendResponse({ ok: true, result: { selection: sel } });
        } catch {
          sendResponse({ ok: true, result: { selection: "" } });
        }
        return false;
      }

      case "AG_SCENE_WAIT_FOR":
        engine
          .waitFor(msg.params || {})
          .then((result) => sendResponse({ ok: true, result }))
          .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
        return true;

      case "AG_SCENE_PREPARE_TYPE":
        try {
          sendResponse({ ok: true, result: engine.prepareType(msg.params || {}) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return false;

      default:
        return false;
    }
  };

  chrome.runtime.onMessage.addListener(onRuntimeMessage);
  }
}
