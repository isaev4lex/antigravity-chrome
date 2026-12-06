$ErrorActionPreference = "Stop"

$UserHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$PluginDir = Join-Path $UserHome ".gemini\config\plugins\chrome-bridge"
$RuntimeDir = Join-Path $UserHome ".gemini\chrome-bridge"

foreach ($keyPath in @(
  "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.local.chromebridge",
  "HKCU:\Software\Chromium\NativeMessagingHosts\com.local.chromebridge"
)) {
  if (Test-Path $keyPath) {
    Remove-Item -Recurse -Force $keyPath -ErrorAction SilentlyContinue
  }
}

foreach ($dir in @($PluginDir, $RuntimeDir)) {
  if (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  }
}

Write-Host "Uninstalled Antigravity for Chrome plugin and Native Messaging host."
Write-Host "Remove the unpacked extension card in chrome://extensions if still listed."
