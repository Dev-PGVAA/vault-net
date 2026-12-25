# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security bugs, traffic leaks, privilege-escalation vectors, or secret-exposure findings.

Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the **Security** tab of this repository).

When reporting, include:
- VaultNet commit SHA or release version, plus macOS version and architecture
- Steps to reproduce (redacting any real proxy URIs, keys, or personal IPs)
- Affected component (`egressgate`, `vaultnet-helper`, `killswitch`, `vault`, `cages`, `api`, `mcp`, etc.)
- Observed impact and any suggested fix

## Security Scope

Issues in the following areas are treated as high priority:

- **Fail-closed leaks:** Packets bypassing `EgressGate`, Safebox proxies, or the `pf` kill switch (`com.vaultnet.ks`) onto a physical interface.
- **Privileged helper boundary:** Arbitrary command execution, flag injection, or file tampering via `cmd/vaultnet-helper`.
- **Secret exposure:** Raw proxy credentials, subscription URLs, SSH keys, or encrypted vault contents appearing in `/api/*`, diagnostic exports, logs, or `vaultnet mcp` output.
- **Local daemon CSRF / DNS rebinding:** Unauthorized cross-origin access to `127.0.0.1:24800`.
- **Cage / quarantine bypass:** Containerized agents modifying quarantined host autorun paths without review or escaping intended mount boundaries.

## Local Hygiene Reminder

VaultNet stores runtime configuration and encrypted credentials locally (default: `~/.config/vaultnet`). Never commit `state.json`, `vault.enc`, `.vault.key`, real subscription URLs, or proxy share links to Git.
