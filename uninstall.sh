#!/usr/bin/env bash
set -euo pipefail

PLUGIN_DIR="${HOME}/.gemini/config/plugins/chrome-bridge"
RUNTIME_DIR="${HOME}/.gemini/chrome-bridge"
APP_SUPPORT="${HOME}/Library/Application Support"
CFG_ROOT="${XDG_CONFIG_HOME:-${HOME}/.config}"

for browser_sub in \
  "Google/Chrome" \
  "Google/Chrome Beta" \
  "Google/Chrome Canary" \
  "Google/Chrome for Testing" \
  "Chromium"; do
  manifest="${APP_SUPPORT}/${browser_sub}/NativeMessagingHosts/com.local.chromebridge.json"
  [[ -f "${manifest}" ]] && rm -f "${manifest}"
done

for linux_sub in \
  "google-chrome" \
  "google-chrome-beta" \
  "google-chrome-unstable" \
  "chromium"; do
  manifest="${CFG_ROOT}/${linux_sub}/NativeMessagingHosts/com.local.chromebridge.json"
  [[ -f "${manifest}" ]] && rm -f "${manifest}"
done

rm -rf "${PLUGIN_DIR}" "${RUNTIME_DIR}"

echo "Uninstalled Antigravity for Chrome plugin and Native Messaging host."
echo "Remove the unpacked extension card in chrome://extensions if still listed."
