<p align="center">
  <img src="assets/icon-1024.png" width="84" height="84" alt="VaultNet icon" />
</p>

<h1 align="center">VaultNet</h1>

<p align="center">
  macOS VPN aggregator, fail-closed Safeboxes &amp; Linux cages, and channel/leak diagnostics — built in Go, React, and AppKit.
</p>

<p align="center">
  <a href="https://github.com/Dev-PGVAA/vault-net/actions/workflows/ci.yml"><img src="https://github.com/Dev-PGVAA/vault-net/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg" alt="macOS | Linux | Windows" />
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/overview-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/screenshots/overview-light.jpg" />
    <img src="assets/screenshots/overview-dark.jpg" alt="VaultNet Overview — System VPN, interactive globe, routing, and Safeboxes" width="100%" />
  </picture>
</p>

---

VaultNet combines a system VPN client, per-account isolated workspaces, and a network leak/benchmark suite in one local-first desktop application. It runs `sing-box` as an external sidecar process, ships a native macOS window and menu bar HUD (`AppKit` + `WKWebView`), and provides a cross-platform CLI (`vaultnet`) with an embedded Web UI and a local stdio MCP server.

## Interface Tour

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/screenshots/diagnostics.jpg" alt="VaultNet Diagnostics — 21-endpoint visibility and Multi-IP leak audit" width="100%" />
      <p align="center"><strong>Visibility &amp; Leak Diagnostics</strong><br /><sub>21-endpoint AI/CDN trace audit, exit IP reputation, DNS/STUN/IPv6 checks, and Multi-IP split detection.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="assets/screenshots/cages.jpg" alt="VaultNet Cages — Isolated Docker workspaces with resource monitoring and project quarantine" width="100%" />
      <p align="center"><strong>Isolated Cages &amp; Safeboxes</strong><br /><sub>Per-account Docker cages pinned to a Safebox gate, live CPU/RAM/disk metrics, project quarantine review, and embedded terminal.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/screenshots/vps.jpg" alt="VaultNet VPS & Tools — 1-click VLESS-REALITY and Hysteria2 SSH bootstrapper" width="100%" />
      <p align="center"><strong>1-Click Stealth VPS Setup</strong><br /><sub>Same-ASN REALITY SNI scanner, pinned SSH host-key verification, and standalone Ubuntu/Debian bootstrap script generator.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="assets/screenshots/settings.jpg" alt="VaultNet Settings — Lifecycle, timezone sync, and appearance controls" width="100%" />
      <p align="center"><strong>Native Controls &amp; Themes</strong><br /><sub>Launch at login, auto-arm kill switch, macOS app timezone sync, telemetry cadence, and Dark OLED / Light Alabaster modes.</sub></p>
    </td>
  </tr>
</table>

<details>
  <summary><strong>Dark OLED &amp; Light Alabaster themes side-by-side</strong></summary>
  <br />
  <table>
    <tr>
      <td width="50%"><img src="assets/screenshots/overview-dark.jpg" alt="VaultNet Dark OLED theme" width="100%" /></td>
      <td width="50%"><img src="assets/screenshots/overview-light.jpg" alt="VaultNet Light Alabaster theme" width="100%" /></td>
    </tr>
  </table>
</details>

## Features

### Proxy & Subscription Aggregator
- **Local client auto-discovery (read-only):** Reads existing profiles and subscription URLs from Clash Verge Rev, Mihomo Party, Clash Nyanpasu, ClashX / ClashX Meta, FlClash, Surge Mac, and local `sing-box` configs without modifying third-party apps.
- **Protocol & format support:** `vless://` (XTLS-Vision, REALITY, `tcp`/`ws`/`grpc`/`httpupgrade`/`xhttp`), `hysteria2://` / `hy2://`, `trojan://`, `vmess://`, `ss://`, `tuic://`, `wireguard`, `socks5://`, `http://`, `ssh://`, Base64 subscriptions, Clash YAML, and Surge configs.
- **Import sanitizer:** Strips `DIRECT` fallbacks, local loopback overrides, and placeholder traffic/expiry entries; reports skipped items without echoing credentials.
- **Multi-hop chains:** Route a failover/lowest-latency transit pool into a single pinned final exit node (`Transit Pool -> Pinned Exit`), with optional Xray bridge support for `xhttp` transports.

### System VPN & `pf` Kill Switch
- **System TUN (`utun99`):** Supports `Smart Split`, `Full Tunnel`, and `Safeboxes Only` modes.
- **Hardened macOS `pf` anchor (`com.vaultnet.ks`):** Pins allow rules to the active TUN interface (never wildcard `utun*`) and drops direct egress to protected CIDR sets via a small, allowlisted privileged helper (`vaultnet-helper`).

### Fail-Closed Safeboxes & Cages
- **EgressGate per Safebox:** Dedicated local SOCKS5/HTTP gate (`127.0.0.1`) bound directly to the physical interface, with a 90-second dual-clock lease, exit IP/country/region pinning, bounded hold queue on transient drops, anti-SSRF netguard, and optional TLS `ClientHello` splitting.
- **Native Safeboxes:** Hardened Chromium profile launcher (`--disable-quic`, non-proxied UDP disabled, remote DNS enforcement), sanitized environment (`TZ`/`LC_ALL`), and `BROWSER` OAuth interception (`vaultnet open`).
- **Docker / OrbStack Linux Cages:** Isolated container workspaces with an embedded PTY terminal (`xterm.js`), CLI agent harness installer (Claude Code, Codex CLI, Antigravity, OpenCode, Cursor Agent, GitHub CLI), autorun file quarantine review (`.git/hooks`, `.claude`, `.mcp.json`, etc.), and 1-click Remote SSH IDE connections.
- **Host-side Credential & TOTP Vault:** Stores per-cage credentials and 2FA seeds encrypted on the host (`vault.enc`, `XChaCha20-Poly1305` with key in macOS Keychain); never mounts the vault inside containers or returns raw secrets over HTTP/MCP.
- **Host-side MCP server:** `vaultnet mcp` exposes read/control tools over stdio with zero secret access and no destructive delete endpoints.

### Channel & Leak Diagnostics
- **21-endpoint leak & visibility audit:** Probes `/cdn-cgi/trace` across AI and CDN hosts plus Google DNS TXT and direct control checks.
- **Multi-IP root-cause classifier:** Distinguishes `direct_leak`, `ipv4_ipv6_split`, `warp_cf_split`, and `multi_exit_pool`.
- **Channel benchmark:** Measures DNS, TCP, TLS/REALITY, remote DoH, and HTTP/2 stage latencies, burst RTT/jitter/loss, PQ-TLS handshake stability, and on-demand Cloudflare throughput.

### 1-Click VPS Setup
- Interactive SSH bootstrapper (strict host-key verification, Same-ASN REALITY SNI scanner) and standalone Ubuntu/Debian script generator for `VLESS-REALITY` + `Hysteria2`.

## Requirements & Platform Support

| Platform | Package | Included | Platform Notes |
|---|---|---|---|
| **macOS 13+** (`arm64` / `amd64`) | `VaultNet-<ver>-macos-<arch>.dmg` | Native `VaultNet.app` (AppKit + WKWebView + Menu Bar HUD), `vaultnet` CLI, `vaultnet-helper` | Full feature set: `utun99` System TUN, `pf` kill switch, Keychain Vault, local client auto-discovery, Safeboxes, Docker/OrbStack cages + PTY, diagnostics, VPS deployer |
| **Linux** (`amd64` / `arm64`) | `vaultnet-<ver>-linux-<arch>.tar.gz` | `vaultnet` CLI + local daemon with embedded Web UI (`vaultnet serve --open`) | Proxy/subscription import, multi-hop, `sing-box` Safeboxes & `EgressGate`, isolated Chromium launcher, Docker cages + PTY, file-key Vault, MCP, diagnostics, VPS deployer. macOS `pf`/TUN helper & AppKit shell are macOS-only. |
| **Windows** (`amd64` / `arm64`) | `vaultnet-<ver>-windows-<arch>.zip` | `vaultnet.exe` + embedded Web UI + `Start-VaultNet.bat` | Proxy/subscription import, multi-hop, `sing-box` Safeboxes & `EgressGate`, isolated Chrome/Edge launcher, file-key Vault, MCP, diagnostics, VPS deployer. Embedded Unix PTY, `pf`/TUN helper, and AppKit shell are not available on Windows. |

- **Build tools:** Go `1.26.4+`, Node.js, `pnpm` (plus Xcode Command Line Tools on macOS for `.app`/`.dmg`)
- **Runtime tools:**
  - [`sing-box`](https://sing-box.sagernet.org/) (required for VPN tunnels and Safebox sidecars)
  - [`xray`](https://github.com/XTLS/Xray-core) (optional, only for `xhttp` transport bridge)
  - Docker or OrbStack (optional, only for Linux container cages)

## Build & Run

```sh
# 1. Install frontend dependencies
pnpm --dir web install --frozen-lockfile

# 2. Build embedded UI, privileged helper (macOS), and CLI binary
make build

# 3. Run Go test suite with race detector
make test
```

> Go embeds the compiled frontend from `webui/dist` (which is gitignored). Run `make build` or `make ui` after editing files under `web/`.

### Packaging Releases (`.dmg`, Linux, Windows)

```sh
# Start local daemon and open the web UI in your browser (macOS / Linux / Windows)
make run

# Package and install native macOS VaultNet.app (macOS only)
make app

# Build macOS drag-to-Applications disk image (dist/VaultNet-<version>-macos-<arch>.dmg)
make dmg

# Cross-compile Linux (.tar.gz) and Windows (.zip) release archives into dist/
make release-linux
make release-windows

# Build everything on macOS: macOS arm64+amd64 DMGs, Linux & Windows archives, and SHA256SUMS.txt
make release-all
```

Pushing a version tag (e.g. `git tag v0.1.0 && git push origin v0.1.0`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which verifies tests across macOS, Linux, and Windows and publishes all 6 platform archives + `SHA256SUMS.txt` to GitHub Releases.

## CLI Reference

```sh
vaultnet serve [--addr 127.0.0.1:24800] [--open]     # Start local daemon & web UI
vaultnet scan [--proxy socks5://...] [--hide-ip] [--json]
                                                     # Run 21-service leak & Multi-IP audit
vaultnet bench [--proxy socks5://...] [--samples 24] [--speed] [--json]
                                                     # Run channel quality benchmark
vaultnet import <uri-or-file>                        # Import nodes or subscriptions
vaultnet login <account>                             # Open isolated Safebox browser for OAuth
vaultnet claude [--account <name>] [args...]         # Run Claude Code inside a Safebox
vaultnet run --vault <id> -- <command...>            # Run any CLI tool inside an armed Safebox
vaultnet cage-run --cage <id> -- [--login] [args...] # Execute a configured cage program
vaultnet mcp [--daemon http://127.0.0.1:24800]       # Start host-side stdio MCP server
vaultnet vps-script [--host <ip>] [--sni <host>]     # Print Ubuntu/Debian VPS bootstrap script
```

## Local Data & Security Model

- **State directory:** `~/.config/vaultnet` by default. Set `VAULTNET_HOME` to isolate state for testing; cage wrappers install into `~/.local/bin` (override `HOME` for a fully isolated test run).
- **Loopback-only control plane:** The daemon refuses non-loopback bind addresses and enforces `Origin` and per-session authentication checks.
- **No secret echo:** Imported proxy passwords, UUIDs, REALITY keys, subscription URLs, and vault entries are redacted from `/api/state`, diagnostic exports, logs, and MCP responses.
- **Sidecar process boundary:** `sing-box` runs strictly as an external process communicating over local configs and loopback sockets.
- **Never commit local state:** Keep `state.json`, `vault.enc`, `.vault.key`, subscription URLs, and proxy URIs out of version control.

## Project Layout

```text
cmd/
  vaultnet/         CLI and localhost HTTP/SSE daemon
  vaultnet-app/     Native macOS AppKit + WKWebView + Menu Bar shell
  vaultnet-helper/  Allowlisted privileged helper for TUN and pf kill switch
internal/
  aggregator/       Local client discovery and subscription refresh
  api/              Local REST + SSE server
  cages/            Docker/OrbStack cages, PTY terminal, harnesses, quarantine, SSH connect
  channeltest/      Latency, jitter, loss, PQ-TLS, and throughput benchmarks
  egressgate/       Fail-closed SOCKS5/HTTP gate with exit pinning and hold queue
  killswitch/       macOS pf anchor builder and CIDR table management
  launcher/         Isolated Chromium and environment launcher
  mcp/              Host-side stdio MCP server
  netguard/         Anti-SSRF / loopback / RFC1918 / host-NIC egress guard
  proxy/            URI/YAML/Surge parsers and sing-box/Xray config builders
  scanner/          21-service leak scanner and Multi-IP root-cause classifier
  vault/            Encrypted credential and TOTP store (XChaCha20-Poly1305)
  vps/              SSH VPS deployer and bootstrap script generator
web/                React 19 + TypeScript + Vite frontend
webui/              Go embed wrapper for compiled frontend assets
build/macos/        Info.plist and AppIcon.icns for VaultNet.app
scripts/            macOS .app packaging script
```

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local verification commands and coding invariants.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Disclaimer

VaultNet is intended for personal privacy, network diagnostics, and isolated development environments. Use it in compliance with applicable laws and the terms of service of the networks and services you access.

## License

Released under the [MIT License](LICENSE).
