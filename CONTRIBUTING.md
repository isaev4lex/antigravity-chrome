# Contributing to Antigravity for Chrome

Thank you for your interest in contributing to **Antigravity for Chrome**.

## Core Engineering Invariants

1. **Zero External Dependencies:** Keep `server/` and `extension/` 100% free of third-party npm or PyPI packages to eliminate supply-chain risk.
2. **Zero TCP Ports & Zero Remote Debugging:** All communication between Antigravity and Chrome must flow exclusively through the kernel-verified `0600` Unix socket and Chrome Native Messaging stdio pipe.
3. **1:1 Tab-Group Isolation:** Never weaken `GroupCapabilityEnforcer` (`extension/background/group-enforcer.js`) or allow agent commands to read, script, screenshot, or seize tabs outside the calling conversation's own blue Chrome Tab Group.
4. **Zero `.innerHTML`:** Construct all Side Panel and HUD DOM nodes via safe DOM APIs (`document.createElement`, `textContent`, `CSSStyleSheet`).
5. **Zero Focus Stealing:** Background browser actions must never steal window, tab, or Side Panel input focus unless explicitly requested by the user.

## Running Verification Locally

Before submitting a pull request, ensure the full test suite passes on macOS:

```bash
./scripts/test.sh
```

This runs:
- Python bytecode compilation & AST function-size verification (`server/*.py`)
- JavaScript ES module syntax verification (`extension/**/*.js`, `server/mcp-server.mjs`)
- Server security & media transcoding unit tests (`tests/test_server_security.py`)
- Extension capability-membrane, SSRF, CDP guard, and isolation tests (`tests/test_extension_security.mjs`)

## License

By contributing to this repository, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
