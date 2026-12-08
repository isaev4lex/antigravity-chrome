/**
 * @fileoverview Clean-room OOP Gemini Sapphire Live HUD:
 * - Closed Shadow DOM + Constructable CSSStyleSheet (immune to strict page style-src CSP)
 * - Self-healing root MutationObserver across SPA body replacements
 * - Cubic Hermite Spline pointer kinematics with analytical velocity bank tilt
 * - Command capsule that dodges agent click targets only (never runs away from user's mouse)
 * - Double-rAF compositor flush cloak for clean screenshots
 * @license Apache-2.0
 */

{
  const HUD_SYMBOL = Symbol.for("com.antigravity.content.hud.v2");
  if (!globalThis[HUD_SYMBOL] && window === window.top) {

  const SVG_NS = "http://www.w3.org/2000/svg";
  const HOST_ELEMENT_ID = "ag-overlay-root";
  const GEMINI_SPARK_PATH =
    "M9 1.2C9.35 5.05 10.95 6.65 14.8 7C10.95 7.35 9.35 8.95 9 12.8C8.65 8.95 7.05 7.35 3.2 7C7.05 6.65 8.65 5.05 9 1.2Z";

  const HUD_STYLESHEET_TEXT = `
    :host {
      all: initial !important;
      display: contents !important;
    }

    @keyframes ag-breathe {
      0%, 100% { opacity: 0.70; }
      50% { opacity: 1; }
    }

    @keyframes ag-spark-turn {
      0% { transform: rotate(0deg) scale(0.95); }
      50% { transform: rotate(180deg) scale(1.08); }
      100% { transform: rotate(360deg) scale(0.95); }
    }

    @keyframes ag-shockwave {
      0% { transform: translate(-50%, -50%) scale(0.20); opacity: 0.96; }
      100% { transform: translate(-50%, -50%) scale(1.35); opacity: 0; }
    }

    #ag-frame {
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 2147483645;
      opacity: 0;
      transition: opacity 200ms cubic-bezier(0.16, 1, 0.3, 1);
    }

    #ag-frame[data-visible="true"] {
      opacity: 1;
    }

    #ag-frame::after {
      content: "";
      position: absolute;
      inset: 0;
      box-shadow: inset 0 0 0 3px #4285F4;
    }

    #ag-aura {
      position: absolute;
      inset: 0;
      box-shadow:
        inset 0 0 28px rgba(66, 133, 244, 0.72),
        inset 0 0 60px rgba(56, 189, 248, 0.34);
      animation: ag-breathe 2.2s ease-in-out infinite;
    }

    #ag-target-ring {
      position: fixed;
      top: 0;
      left: 0;
      pointer-events: none;
      z-index: 2147483646;
      border-radius: 8px;
      border: 2px solid #60A5FA;
      background: rgba(66, 133, 244, 0.14);
      box-shadow: 0 0 18px rgba(66, 133, 244, 0.55);
      opacity: 0;
      transition: opacity 220ms ease-out;
    }

    #ag-target-ring[data-visible="true"] {
      opacity: 1;
    }

    #ag-frame[data-mode="group"]::after {
      box-shadow: inset 0 0 0 1.5px rgba(66, 133, 244, 0.42);
    }

    #ag-frame[data-mode="group"] #ag-aura {
      box-shadow: inset 0 0 12px rgba(66, 133, 244, 0.16);
      animation: none;
    }

    #ag-vector-canvas {
      position: fixed;
      inset: 0;
      width: 100vw;
      height: 100vh;
      pointer-events: none;
      z-index: 2147483646;
    }

    #ag-pointer-plane {
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 2147483647;
      user-select: none;
      direction: ltr;
    }

    #ag-pointer-node {
      position: absolute;
      top: 0;
      left: 0;
      will-change: transform;
      opacity: 0;
      transition: opacity 150ms ease-out;
    }

    #ag-pointer-node[data-visible="true"] {
      opacity: 1;
    }

    #ag-pointer-glyph {
      width: 25px;
      height: 25px;
      transform-origin: 3px 2px;
      filter:
        drop-shadow(0 2px 5px rgba(11, 19, 43, 0.48))
        drop-shadow(0 0 10px rgba(66, 133, 244, 0.55));
      transition: opacity 200ms ease;
    }

    #ag-pointer-node[data-resting="true"] #ag-pointer-glyph {
      opacity: 0.76;
    }

    #ag-pointer-chip {
      position: absolute;
      top: 19px;
      left: 17px;
      max-width: 260px;
      padding: 4px 10px;
      border-radius: 4px 11px 11px 11px;
      background: linear-gradient(135deg, #1A73E8, #2563EB);
      border: 1px solid rgba(191, 219, 254, 0.48);
      color: #F8FAFC;
      font: 600 12px/16px -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      letter-spacing: -0.01em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      box-shadow: 0 8px 20px rgba(15, 23, 42, 0.36);
      transition: opacity 180ms ease-out, transform 180ms ease-out;
    }

    #ag-pointer-chip::before {
      content: attr(data-label);
    }

    #ag-pointer-chip:not([data-label]),
    #ag-pointer-chip[data-label=""],
    #ag-pointer-chip[data-faded="true"] {
      opacity: 0;
      transform: translateY(2px);
    }

    .ag-shockwave {
      position: absolute;
      width: 38px;
      height: 38px;
      border-radius: 999px;
      border: 2.5px solid #60A5FA;
      background: rgba(66, 133, 244, 0.26);
      box-shadow: 0 0 14px rgba(66, 133, 244, 0.62);
      animation: ag-shockwave 560ms cubic-bezier(0.16, 1, 0.3, 1) forwards;
    }

    .ag-shockwave[data-alt="true"] {
      border-color: #38BDF8;
      border-style: dashed;
    }

    #ag-capsule {
      position: fixed;
      top: 0;
      left: 50%;
      transform: translateX(-50%);
      z-index: 2147483647;
      display: none;
      align-items: center;
      gap: 9px;
      height: 42px;
      max-width: calc(100vw - 24px);
      padding: 2px 8px 0 14px;
      border-radius: 0 0 14px 14px;
      background: rgba(12, 19, 36, 0.93);
      backdrop-filter: blur(16px) saturate(165%);
      -webkit-backdrop-filter: blur(16px) saturate(165%);
      border: 1px solid rgba(96, 165, 250, 0.44);
      border-top: none;
      box-shadow: 0 10px 28px rgba(11, 19, 43, 0.44);
      color: #F1F5F9;
      font: 600 13px/18px -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      white-space: nowrap;
      user-select: none;
      pointer-events: auto;
      direction: ltr;
    }

    #ag-capsule[data-visible="true"] {
      display: inline-flex;
    }

    #ag-capsule[data-dock="bottom"] {
      top: auto;
      bottom: 0;
      padding: 0 8px 2px 14px;
      border-radius: 14px 14px 0 0;
      border-top: 1px solid rgba(96, 165, 250, 0.44);
      border-bottom: none;
    }

    #ag-capsule-spark {
      width: 18px;
      height: 18px;
      flex: none;
      animation: ag-spark-turn 4.2s linear infinite;
    }

    #ag-capsule-brand::before {
      content: "Antigravity";
      color: #93C5FD;
      font-weight: 700;
    }

    #ag-capsule-step {
      color: #E2E8F0;
      font-weight: 500;
      max-width: 240px;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    #ag-capsule-step::before {
      content: attr(data-step);
    }

    .ag-hud-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 5px;
      height: 28px;
      padding: 0 10px;
      border-radius: 8px;
      border: 1px solid rgba(148, 163, 184, 0.26);
      background: rgba(30, 41, 59, 0.88);
      color: #F8FAFC;
      font: 600 12px/16px -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      cursor: pointer;
      transition: background 160ms cubic-bezier(0.22, 1, 0.36, 1), transform 140ms cubic-bezier(0.22, 1, 0.36, 1);
    }

    .ag-hud-btn:hover {
      background: rgba(51, 65, 85, 0.96);
    }

    .ag-hud-btn:active {
      transform: scale(0.98);
    }

    .ag-hud-btn:focus-visible {
      outline: 2px solid #60A5FA;
      outline-offset: 1px;
    }

    #ag-btn-flip {
      width: 28px;
      padding: 0;
    }

    #ag-btn-stop {
      background: #DC2626;
      border-color: rgba(252, 165, 165, 0.45);
      color: #FFFFFF;
    }

    #ag-btn-stop:hover {
      background: #B91C1C;
    }

    .ag-cloaked,
    .ag-cloaked * {
      opacity: 0 !important;
      transition: none !important;
      animation-play-state: paused !important;
    }

    @media (prefers-reduced-transparency: reduce) {
      #ag-capsule {
        background: #0F172A;
        backdrop-filter: none;
        -webkit-backdrop-filter: none;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      #ag-aura,
      #ag-capsule-spark {
        animation: none !important;
      }
      #ag-frame,
      #ag-pointer-node,
      #ag-pointer-chip,
      .ag-hud-btn {
        transition: none !important;
      }
    }
  `;

  function clamp(val, min, max) {
    return Math.max(min, Math.min(max, val));
  }

  function createSvgElement(width, height, viewBox, populate) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("width", String(width));
    svg.setAttribute("height", String(height));
    svg.setAttribute("viewBox", viewBox);
    svg.setAttribute("aria-hidden", "true");
    populate(svg);
    return svg;
  }

  /**
   * Computes smooth Cubic Hermite Spline pointer trajectories with analytical
   * tangent velocity tilt and shockwave click indicators.
   */
  class HermitePointerAnimator {
    /**
     * @param {{
     *   node: HTMLElement,
     *   glyph: SVGSVGElement,
     *   chip: HTMLElement,
     *   rippleContainer: HTMLElement,
     *   vectorSvg: SVGSVGElement,
     *   isCloaked: () => boolean
     * }} elements
     */
    constructor(elements) {
      this._node = elements.node;
      this._glyph = elements.glyph;
      this._chip = elements.chip;
      this._ripples = elements.rippleContainer;
      this._vectors = elements.vectorSvg;
      this._isCloaked = elements.isCloaked;

      /** @type {{ x: number, y: number } | null} */
      this._pos = null;
      /** @type {Animation | null} */
      this._activeAnim = null;
      this._chipFadeTimer = null;
      this._restTimer = null;
    }

    hide() {
      if (this._activeAnim) {
        this._activeAnim.cancel();
        this._activeAnim = null;
      }
      this._node.dataset.visible = "false";
    }

    destroy() {
      this.hide();
      clearTimeout(this._chipFadeTimer);
      clearTimeout(this._restTimer);
    }

    setChipLabel(text) {
      const clean = text ? String(text).slice(0, 88) : "";
      if (!clean) return;
      this._chip.dataset.label = clean;
      this._chip.dataset.faded = "false";
      clearTimeout(this._chipFadeTimer);
      this._chipFadeTimer = setTimeout(() => {
        this._chip.dataset.faded = "true";
      }, 1500);
    }

    /**
     * Flies the live pointer along a Cubic Hermite curve from current position to `(rawX, rawY)`.
     * `clickIndicator`: 0 = hover, 1 = single click, 2 = double click, -1 = right click.
     */
    flyTo(rawX, rawY, label = "", clickIndicator = 0) {
      const tx = clamp(Math.round(rawX), 2, Math.max(4, innerWidth - 6));
      const ty = clamp(Math.round(rawY), 2, Math.max(4, innerHeight - 6));

      if (label) this.setChipLabel(label);
      this._node.dataset.visible = "true";
      this._node.dataset.resting = "false";
      clearTimeout(this._restTimer);

      if (!this._pos) {
        this._pos = { x: Math.round(innerWidth * 0.5), y: Math.round(innerHeight * 0.5) };
      }

      const p0 = { ...this._pos };
      const dx = tx - p0.x;
      const dy = ty - p0.y;
      const distance = Math.hypot(dx, dy);

      if (this._activeAnim) {
        this._activeAnim.cancel();
        this._activeAnim = null;
      }

      this._pos = { x: tx, y: ty };
      this._placeChipWithinViewport(tx, ty);

      const skipMotion =
        document.hidden ||
        matchMedia("(prefers-reduced-motion: reduce)").matches ||
        distance < 4;

      if (skipMotion) {
        this._node.style.transform = `translate3d(${tx}px, ${ty}px, 0)`;
        if (clickIndicator !== 0) this._emitShockwave(tx, ty, clickIndicator);
        this._scheduleRest();
        return Promise.resolve({ x: tx, y: ty, durationMs: 0 });
      }

      // Fitts-like sublinear duration scaling (140ms .. 350ms)
      const durationMs = Math.round(clamp(100 + 64 * Math.log2(distance / 20 + 1), 140, 350));

      // Orthogonal lateral control tangent for natural human-wrist arc
      const lateralMag = clamp(distance * 0.14, 0, 34) * (dx * 0.65 - dy * 0.45 >= 0 ? 1 : -1);
      const nx = -dy / distance;
      const ny = dx / distance;

      const m0x = dx * 0.85 + nx * lateralMag * 1.6;
      const m0y = dy * 0.85 + ny * lateralMag * 1.6;
      const m1x = dx * 0.85 - nx * lateralMag * 0.8;
      const m1y = dy * 0.85 - ny * lateralMag * 0.8;

      const steps = 20;
      const posFrames = [];
      const tiltFrames = [];

      for (let i = 0; i <= steps; i++) {
        const u = i / steps;
        // Smoothstep S-curve parameter s(u) = u^2 * (3 - 2u)
        const s = u * u * (3 - 2 * u);
        const s2 = s * s;
        const s3 = s2 * s;

        // Cubic Hermite basis functions
        const h00 = 2 * s3 - 3 * s2 + 1;
        const h10 = s3 - 2 * s2 + s;
        const h01 = -2 * s3 + 3 * s2;
        const h11 = s3 - s2;

        const px = h00 * p0.x + h10 * m0x + h01 * tx + h11 * m1x;
        const py = h00 * p0.y + h10 * m0y + h01 * ty + h11 * m1y;
        posFrames.push({ transform: `translate3d(${px.toFixed(1)}px, ${py.toFixed(1)}px, 0)` });

        const bankDeg =
          i === 0 || i === steps
            ? 0
            : clamp((dx / durationMs) * 5.2, -7.5, 7.5) * Math.sin(Math.PI * u);
        tiltFrames.push({ transform: `rotate(${bankDeg.toFixed(2)}deg)` });
      }

      this._node.style.transform = `translate3d(${tx}px, ${ty}px, 0)`;
      const anim = this._node.animate(posFrames, { duration: durationMs, easing: "linear" });
      this._glyph.animate(tiltFrames, { duration: durationMs, easing: "linear" });
      this._activeAnim = anim;

      return new Promise((resolve) => {
        let settled = false;
        const finish = (reportedDuration) => {
          if (settled) return;
          settled = true;
          clearTimeout(guardTimer);
          if (this._activeAnim === anim) this._activeAnim = null;
          if (clickIndicator !== 0) this._emitShockwave(tx, ty, clickIndicator);
          this._scheduleRest();
          resolve({ x: tx, y: ty, durationMs: reportedDuration });
        };
        const guardTimer = setTimeout(() => {
          try {
            anim.cancel();
          } catch {}
          finish(durationMs);
        }, durationMs + 250);
        anim.onfinish = () => finish(durationMs);
        anim.oncancel = () => finish(0);
      });
    }

    renderDragVector(fromX, fromY, toX, toY) {
      if (document.hidden || this._isCloaked()) return;
      this._vectors.setAttribute("viewBox", `0 0 ${innerWidth} ${innerHeight}`);
      const mx = (fromX + toX) / 2;
      const my = (fromY + toY) / 2 - 18;

      const path = document.createElementNS(SVG_NS, "path");
      path.setAttribute("d", `M ${fromX} ${fromY} Q ${mx} ${my} ${toX} ${toY}`);
      path.setAttribute("fill", "none");
      path.setAttribute("stroke", "#60A5FA");
      path.setAttribute("stroke-width", "2.5");
      path.setAttribute("stroke-dasharray", "6 4");
      path.setAttribute("stroke-linecap", "round");
      path.style.transition = "opacity 420ms ease-out";
      this._vectors.appendChild(path);

      setTimeout(() => {
        path.style.opacity = "0";
        setTimeout(() => path.remove(), 440);
      }, 520);
    }

    _emitShockwave(x, y, indicator) {
      if (document.hidden || this._isCloaked()) return;
      const isAlt = indicator < 0;
      const count = isAlt ? 1 : Math.min(indicator, 2);

      const spawn = (delay) => {
        setTimeout(() => {
          if (this._isCloaked()) return;
          const el = document.createElement("div");
          el.className = "ag-shockwave";
          if (isAlt) el.dataset.alt = "true";
          el.style.left = `${x}px`;
          el.style.top = `${y}px`;
          this._ripples.appendChild(el);
          setTimeout(() => el.remove(), 600);
        }, delay);
      };

      spawn(0);
      if (count >= 2) spawn(115);
    }

    _placeChipWithinViewport(x, y) {
      const chipWidth = this._chip.offsetWidth || 148;
      const nearRight = x + 24 + chipWidth > innerWidth - 10;
      const nearBottom = y + 48 > innerHeight - 10;
      this._chip.style.left = `${nearRight ? -chipWidth - 8 : 17}px`;
      this._chip.style.top = `${nearBottom ? -28 : 19}px`;
      this._chip.style.borderRadius = nearRight ? "11px 4px 11px 11px" : "4px 11px 11px 11px";
    }

    _scheduleRest() {
      clearTimeout(this._restTimer);
      this._restTimer = setTimeout(() => {
        if (!this._activeAnim) {
          this._node.dataset.resting = "true";
        }
      }, 850);
    }
  }

  /**
   * Main closed-Shadow-DOM HUD controller with self-healing DOM attachment,
   * agent-target-dodge command capsule, and screenshot compositor cloaking.
   */
  class HudOverlayController {
    constructor() {
      /** @type {HTMLDivElement | null} */
      this._host = null;
      /** @type {ShadowRoot | null} */
      this._shadow = null;
      /** @type {HTMLElement | null} */
      this._frame = null;
      /** @type {HTMLElement | null} */
      this._capsule = null;
      /** @type {HTMLElement | null} */
      this._capsuleStep = null;
      /** @type {SVGSVGElement | null} */
      this._vectorSvg = null;
      /** @type {HTMLElement | null} */
      this._targetRing = null;
      this._targetRingTimer = null;
      /** @type {MutationObserver | null} */
      this._rootObserver = null;
      /** @type {HermitePointerAnimator | null} */
      this._pointer = null;

      this._working = false;
      this._groupActive = false;
      this._hudEnabled = true;
      this._dockEdge = "top";
      this._cloaked = false;
      this._titleDecorated = false;
      this._onVisibilityChange = () => {
        if (!document.hidden && this._working) {
          this._ensureMounted();
          this._syncState();
        }
      };
      document.addEventListener("visibilitychange", this._onVisibilityChange);

      this._installRootWatcher();
    }

    setActive(stepText, groupActive) {
      this._working = true;
      if (typeof groupActive === "boolean") this._groupActive = groupActive;
      this._ensureMounted();
      this._syncState();
      if (stepText) {
        this._setStepText(stepText);
      }
    }

    async flyPointer(x, y, stepText, clickIndicator, width = 0, height = 0) {
      this._working = true;
      this._ensureMounted();
      this._syncState();
      this._dodgeIfOverlapping(x, y);
      if (stepText) this._setStepText(stepText);
      const res = await this._pointer.flyTo(x, y, stepText, clickIndicator);
      if (width > 4 && height > 4 && !this._cloaked) {
        this._flashTargetRing(x, y, width, height);
      }
      return res;
    }

    _flashTargetRing(cx, cy, w, h) {
      if (!this._targetRing) return;
      const pad = 4;
      const rw = clamp(Math.round(w + pad * 2), 16, innerWidth - 8);
      const rh = clamp(Math.round(h + pad * 2), 16, innerHeight - 8);
      const rx = clamp(Math.round(cx - rw / 2), 2, innerWidth - rw - 2);
      const ry = clamp(Math.round(cy - rh / 2), 2, innerHeight - rh - 2);
      this._targetRing.style.width = `${rw}px`;
      this._targetRing.style.height = `${rh}px`;
      this._targetRing.style.transform = `translate3d(${rx}px, ${ry}px, 0)`;
      this._targetRing.dataset.visible = "true";
      clearTimeout(this._targetRingTimer);
      this._targetRingTimer = setTimeout(() => {
        if (this._targetRing) this._targetRing.dataset.visible = "false";
      }, 720);
    }

    async dragPointer(fromX, fromY, toX, toY, stepText) {
      this._working = true;
      this._ensureMounted();
      this._syncState();
      this._dodgeIfOverlapping(toX, toY);
      this._pointer.renderDragVector(fromX, fromY, toX, toY);
      return await this._pointer.flyTo(toX, toY, stepText || "Dragging", 1);
    }

    setIdle(groupActive) {
      this._working = false;
      if (typeof groupActive === "boolean") this._groupActive = groupActive;
      if (this._host) {
        this._syncState();
      }
    }

    /**
     * Cloaks/uncloaks all HUD visuals and waits two animation frames when cloaking
     * so Chrome's compositor paints pure page pixels before screenshot capture.
     * @param {boolean} cloak
     */
    async setCloak(cloak) {
      this._cloaked = Boolean(cloak);
      if (!this._host || !this._shadow) return;
      for (const el of [this._frame, this._capsule, this._vectorSvg, this._targetRing]) {
        if (el) el.classList.toggle("ag-cloaked", this._cloaked);
      }
      const plane = this._shadow.getElementById("ag-pointer-plane");
      if (plane) plane.classList.toggle("ag-cloaked", this._cloaked);

      if (this._cloaked) {
        this._syncTitleIndicator(false);
      } else if (this._working) {
        this._syncTitleIndicator(true);
      }

      if (this._cloaked && !document.hidden) {
        await new Promise((resolve) => {
          let settled = false;
          const finish = () => {
            if (!settled) {
              settled = true;
              resolve();
            }
          };
          setTimeout(finish, 50);
          requestAnimationFrame(() => requestAnimationFrame(finish));
        });
      }
    }

    _setStepText(text) {
      const clean = String(text || "").slice(0, 88);
      if (this._capsuleStep && clean) {
        this._capsuleStep.dataset.step = clean;
      }
      if (this._pointer && clean) {
        this._pointer.setChipLabel(clean);
      }
    }

    _dodgeIfOverlapping(x, y) {
      if (!this._capsule || !this._working) return;
      if (this._capsule.matches(":hover")) return;
      const rect = this._capsule.getBoundingClientRect();
      if (rect.width === 0) return;
      const withinX = x >= rect.left - 16 && x <= rect.right + 16;
      const withinY =
        this._dockEdge === "top" ? y <= rect.bottom + 18 : y >= rect.top - 18;
      if (withinX && withinY) {
        this._dockEdge = this._dockEdge === "top" ? "bottom" : "top";
        this._capsule.dataset.dock = this._dockEdge;
      }
    }

    _syncTitleIndicator(active) {
      const prefix = "◉ ";
      const current = String(document.title || "");
      if (active && !this._cloaked) {
        if (current && !current.startsWith(prefix)) {
          document.title = `${prefix}${current}`;
          this._titleDecorated = true;
        }
      } else if (this._titleDecorated || current.startsWith(prefix)) {
        const clean = current.replace(/^(?:◉\s+)+/, "");
        if (clean !== current) {
          document.title = clean;
        }
        this._titleDecorated = false;
      }
    }

    _syncState() {
      if (!this._host) return;
      if (!this._hudEnabled || !this._working) {
        this._frame.dataset.visible = "false";
        this._capsule.dataset.visible = "false";
        this._pointer?.hide();
        this._syncTitleIndicator(false);
        return;
      }

      this._frame.dataset.mode = "working";
      this._frame.dataset.visible = "true";
      this._capsule.dataset.visible = "true";
      this._syncTitleIndicator(true);
    }

    _ensureMounted() {
      if (!this._host) {
        this._buildDomTree();
      }
      const mountTarget = document.body || document.documentElement;
      if (mountTarget && this._host.parentNode !== mountTarget) {
        mountTarget.appendChild(this._host);
      }
    }

    _buildDomTree() {
      const host = document.createElement("div");
      host.id = HOST_ELEMENT_ID;
      const shadow = host.attachShadow({ mode: "closed" });

      try {
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(HUD_STYLESHEET_TEXT);
        shadow.adoptedStyleSheets = [sheet];
      } catch {
        const fallbackStyle = document.createElement("style");
        fallbackStyle.textContent = HUD_STYLESHEET_TEXT;
        shadow.appendChild(fallbackStyle);
      }

      // 1. Decorative Viewport Sapphire Frame (aria-hidden)
      const frame = document.createElement("div");
      frame.id = "ag-frame";
      frame.setAttribute("aria-hidden", "true");
      const aura = document.createElement("div");
      aura.id = "ag-aura";
      frame.appendChild(aura);
      shadow.appendChild(frame);

      // 2. Drag Vector Canvas & Target Element Highlight Ring (aria-hidden)
      const vectorSvg = createSvgElement(innerWidth, innerHeight, `0 0 ${innerWidth} ${innerHeight}`, () => {});
      vectorSvg.id = "ag-vector-canvas";
      shadow.appendChild(vectorSvg);

      const targetRing = document.createElement("div");
      targetRing.id = "ag-target-ring";
      targetRing.setAttribute("aria-hidden", "true");
      shadow.appendChild(targetRing);

      // 3. Live Pointer & Shockwaves (aria-hidden)
      const pointerPlane = document.createElement("div");
      pointerPlane.id = "ag-pointer-plane";
      pointerPlane.setAttribute("aria-hidden", "true");
      const rippleContainer = document.createElement("div");
      pointerPlane.appendChild(rippleContainer);

      const pointerNode = document.createElement("div");
      pointerNode.id = "ag-pointer-node";
      const pointerGlyph = createSvgElement(25, 25, "0 0 24 24", (svg) => {
        const outer = document.createElementNS(SVG_NS, "path");
        outer.setAttribute("d", "M2.6 2.0L19.4 9.2L11.6 11.7L8.8 19.3Z");
        outer.setAttribute("fill", "#1A73E8");
        outer.setAttribute("stroke", "#FFFFFF");
        outer.setAttribute("stroke-width", "1.8");
        outer.setAttribute("stroke-linejoin", "round");
        svg.appendChild(outer);
      });
      pointerGlyph.id = "ag-pointer-glyph";

      const pointerChip = document.createElement("div");
      pointerChip.id = "ag-pointer-chip";
      pointerNode.append(pointerGlyph, pointerChip);
      pointerPlane.appendChild(pointerNode);
      shadow.appendChild(pointerPlane);

      // 4. Accessible Dockable Command Capsule
      const { capsule, stepEl } = this._buildCapsuleDom();
      shadow.appendChild(capsule);

      this._host = host;
      this._shadow = shadow;
      this._frame = frame;
      this._capsule = capsule;
      this._capsuleStep = stepEl;
      this._vectorSvg = vectorSvg;
      this._targetRing = targetRing;
      this._pointer = new HermitePointerAnimator({
        node: pointerNode,
        glyph: pointerGlyph,
        chip: pointerChip,
        rippleContainer,
        vectorSvg,
        isCloaked: () => this._cloaked,
      });
    }

    _buildCapsuleDom() {
      const capsule = document.createElement("div");
      capsule.id = "ag-capsule";
      capsule.setAttribute("role", "region");
      capsule.setAttribute("aria-label", "Antigravity browser controls");
      capsule.dataset.dock = this._dockEdge;

      const spark = createSvgElement(18, 18, "0 0 18 18", (svg) => {
        const p = document.createElementNS(SVG_NS, "path");
        p.setAttribute("d", GEMINI_SPARK_PATH);
        p.setAttribute("fill", "#8AB4F8");
        svg.appendChild(p);
      });
      spark.id = "ag-capsule-spark";

      const brand = document.createElement("span");
      brand.id = "ag-capsule-brand";

      const stepEl = document.createElement("span");
      stepEl.id = "ag-capsule-step";
      stepEl.dataset.step = "is using your browser";

      const flipBtn = document.createElement("button");
      flipBtn.type = "button";
      flipBtn.id = "ag-btn-flip";
      flipBtn.className = "ag-hud-btn";
      flipBtn.title = "Dock bar to opposite edge";
      flipBtn.setAttribute("aria-label", "Dock bar to opposite edge");
      flipBtn.appendChild(
        createSvgElement(14, 14, "0 0 24 24", (svg) => {
          svg.setAttribute("fill", "none");
          svg.setAttribute("stroke", "currentColor");
          svg.setAttribute("stroke-width", "2.1");
          svg.setAttribute("stroke-linecap", "round");
          svg.setAttribute("stroke-linejoin", "round");
          const p = document.createElementNS(SVG_NS, "path");
          p.setAttribute("d", "M7 15l5 5 5-5M7 9l5-5 5 5");
          svg.appendChild(p);
        })
      );
      flipBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        this._dockEdge = this._dockEdge === "top" ? "bottom" : "top";
        capsule.dataset.dock = this._dockEdge;
      });

      const panelBtn = document.createElement("button");
      panelBtn.type = "button";
      panelBtn.className = "ag-hud-btn";
      panelBtn.textContent = "Panel";
      panelBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        chrome.runtime.sendMessage({ type: "AG_USER_OPEN_PANEL" }).catch(() => {});
      });

      const stopBtn = document.createElement("button");
      stopBtn.type = "button";
      stopBtn.id = "ag-btn-stop";
      stopBtn.className = "ag-hud-btn";
      stopBtn.title = "Stop Antigravity immediately (⌘⇧X)";
      stopBtn.setAttribute("aria-label", "Stop Antigravity immediately");
      const stopIcon = createSvgElement(11, 11, "0 0 24 24", (svg) => {
        const rect = document.createElementNS(SVG_NS, "rect");
        rect.setAttribute("x", "3");
        rect.setAttribute("y", "3");
        rect.setAttribute("width", "18");
        rect.setAttribute("height", "18");
        rect.setAttribute("rx", "3.5");
        rect.setAttribute("fill", "currentColor");
        svg.appendChild(rect);
      });
      const stopText = document.createElement("span");
      stopText.textContent = "Stop";
      stopBtn.append(stopIcon, stopText);
      stopBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        this.setIdle(this._groupActive);
        chrome.runtime.sendMessage({ type: "AG_USER_STOP_ALL" }).catch(() => {});
      });

      for (const evt of ["mousedown", "pointerdown", "click", "dblclick", "contextmenu"]) {
        capsule.addEventListener(evt, (ev) => ev.stopPropagation());
      }
      capsule.append(spark, brand, stepEl, flipBtn, panelBtn, stopBtn);
      return { capsule, stepEl };
    }

    _installRootWatcher() {
      const root = document.documentElement;
      if (!root) return;
      const obs = new MutationObserver(() => {
        if (this._host && this._working) {
          const target = document.body || document.documentElement;
          if (target && !this._host.isConnected) {
            target.appendChild(this._host);
          }
        }
      });
      obs.observe(root, { childList: true });
      this._rootObserver = obs;
    }

    destroy() {
      this._working = false;
      this._groupActive = false;
      this._syncTitleIndicator(false);
      document.removeEventListener("visibilitychange", this._onVisibilityChange);
      clearTimeout(this._targetRingTimer);
      this._pointer?.destroy();
      this._rootObserver?.disconnect();
      this._rootObserver = null;
      this._host?.remove();
      this._host = null;
      this._shadow = null;
    }
  }

  const controller = new HudOverlayController();
  globalThis[HUD_SYMBOL] = controller;

  const onRuntimeMessage = (msg, sender, sendResponse) => {
    if (!sender || sender.id !== chrome.runtime.id || sender.tab) {
      return false;
    }
    if (!msg || typeof msg !== "object") return false;

    switch (msg.type) {
      case "AG_CONTENT_TEARDOWN":
        controller.destroy();
        chrome.runtime.onMessage.removeListener(onRuntimeMessage);
        delete globalThis[HUD_SYMBOL];
        sendResponse({ ok: true, tornDown: true });
        return false;
      case "AG_HUD_SET_ACTIVE":
        controller.setActive(msg.step || "", msg.groupActive);
        sendResponse({ ok: true });
        return false;

      case "AG_HUD_FLY_POINTER":
        controller
          .flyPointer(
            msg.x,
            msg.y,
            msg.step || "",
            Number(msg.clickIndicator) || 0,
            Number(msg.width) || 0,
            Number(msg.height) || 0
          )
          .then((res) => sendResponse({ ok: true, ...res }));
        return true;

      case "AG_HUD_DRAG_POINTER":
        controller
          .dragPointer(msg.fromX, msg.fromY, msg.toX, msg.toY, msg.step || "Dragging")
          .then((res) => sendResponse({ ok: true, ...res }));
        return true;

      case "AG_HUD_SET_IDLE":
        controller.setIdle(msg.groupActive);
        sendResponse({ ok: true });
        return false;

      case "AG_HUD_SET_CLOAK":
        controller.setCloak(Boolean(msg.cloak)).then(() => sendResponse({ ok: true }));
        return true;

      default:
        return false;
    }
  };

  chrome.runtime.onMessage.addListener(onRuntimeMessage);
  }
}
