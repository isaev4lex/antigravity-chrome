#!/usr/bin/env bash
set -euo pipefail

PLUGIN_DIR="${HOME}/.gemini/config/plugins/chrome-bridge"
RUNTIME_DIR="${HOME}/.gemini/chrome-bridge"
APP_SUPPORT="${HOME}/Library/Application Support"

for browser_sub in \
  "Google/Chrome" \
  "Google/Chrome Beta" \
  "Google/Chrome Canary" \
  "Google/Chrome for Testing" \
  "Chromium"; do
  manifest="${APP_SUPPORT}/${browser_sub}/NativeMessagingHosts/com.local.chromebridge.json"
  if [[ -f "${manifest}" ]]; then
    rm -f "${manifest}"
  fi
done

rm -rf "${PLUGIN_DIR}" "${RUNTIME_DIR}"

echo "Uninstalled Antigravity for Chrome plugin and Native Messaging host."
echo "Remove the unpacked extension card in chrome://extensions if still listed."
