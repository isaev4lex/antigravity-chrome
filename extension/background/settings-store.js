/**
 * @fileoverview Persistent user settings repository backed by chrome.storage.local.
 * Live Gemini Sapphire cursor & page glow are permanently active by design, and
 * tab access is strictly governed by 1:1 Chrome Tab Group membership.
 * @license Apache-2.0
 */

const DEFAULT_SETTINGS = Object.freeze({
  autoDetachDebugger: true,
});

export class SettingsRepository {
  constructor() {
    this._state = { ...DEFAULT_SETTINGS };
    this._listeners = new Set();
    this._loaded = false;
  }

  /**
   * Loads persisted settings from chrome.storage.local once on startup.
   */
  async load() {
    try {
      const raw = await chrome.storage.local.get(DEFAULT_SETTINGS);
      this._state = SettingsRepository.normalize(raw);
      this._loaded = true;
      this._emit();
    } catch {
      this._loaded = true;
    }
    return this.snapshot();
  }

  /**
   * Returns a defensive copy of current settings.
   */
  snapshot() {
    return {
      autoDetachDebugger: this._state.autoDetachDebugger,
    };
  }

  /**
   * Updates partial settings, persists to chrome.storage.local, and notifies listeners.
   * @param {Partial<typeof DEFAULT_SETTINGS>} patch
   */
  async update(patch = {}) {
    if (!this._loaded) {
      await this.load();
    }
    const merged = SettingsRepository.normalize({
      ...this._state,
      ...patch,
    });
    this._state = merged;
    await chrome.storage.local.set(merged);
    this._emit();
    return this.snapshot();
  }

  /**
   * Subscribes to settings updates.
   * @param {(settings: ReturnType<SettingsRepository['snapshot']>) => void} fn
   * @returns {() => void}
   */
  subscribe(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  _emit() {
    const snap = this.snapshot();
    for (const fn of this._listeners) {
      try {
        fn(snap);
      } catch {}
    }
  }

  static normalize(raw = {}) {
    return {
      autoDetachDebugger: raw.autoDetachDebugger !== false,
    };
  }
}
