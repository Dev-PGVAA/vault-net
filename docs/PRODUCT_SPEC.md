# VaultNet — Complete Product & Engineering Specification

> **Product Type:** Personal macOS VPN Client Aggregator + Claude-Cage Isolation Engine + Channel & Leak Test Suite  
> **UI Language:** English · **Design System:** [`design/DESIGN_SYSTEM.md`](../design/DESIGN_SYSTEM.md) & [`design/tokens.css`](../design/tokens.css)  
> **Runtime Stack:** Go 1.24+ (`go1.26.4` installed) + `sing-box 1.14.3` sidecars + React 19 / TypeScript / Vite (Wails v3 native `.app` + macOS Menu Bar target)

---

## 1. Product Vision & Core Problem

Power users running **Claude Code, Claude Desktop, Google Antigravity, Gemini, Cursor, Windsurf, and OpenAI/Codex** currently juggle four disconnected tools:
1. Proxy/subscription clients (Clash Verge, Mihomo, Surge, Shadowrocket links, or raw `sing-box` configs).
2. Personal VPS scripts (`VLESS-REALITY`, `Hysteria2`) and residential/static ISP second-hop proxies.
3. Firewall scripts (`antigravity-killswitch` / `pf`) to stop millisecond leaks when a tunnel drops.
4. External web checkers (`bogdanovmedia.ru/check`, browser fingerprint/leak sites, speed tests) to verify why a VPN splits traffic across 2+ exit IPs or triggers account bans.

**VaultNet aggregates all four into one Fail-Closed desktop instrument:**
- **Pulls nodes from everywhere** (installed macOS proxy apps, subscription URLs, share links, or 1-click SSH personal VPS) without running those third-party clients or trusting their `DIRECT` rules.
- **Runs both daily System VPN (Smart Split) AND isolated per-account Safeboxes (Claude-Cage style)** simultaneously without route conflicts, because Safeboxes bind directly to the physical NIC (`en0`).
- **Tests both channel quality (speed, latency, jitter, loss, PQ-TLS EOF, AI SSE stream) and leak/anti-fraud visibility (21 AI endpoints, Multi-IP diagnosis, DNS/IPv6/WebRTC/TZ/Worker)** before opening traffic.

---

## 2. System Architecture Overview

```mermaid
flowchart TB
    subgraph UI["English Desktop UI (Signal Graphite) + CLI (`vaultnet`) + Menu Bar"]
        V1["1. Command Deck (Master Arm Switch + Dot-Matrix Route)"]
        V2["2. Aggregator & Chains (Local App Scanner + Subs + Multi-Hop)"]
        V3["3. Safeboxes / Cages (Per-Account Claude/AGY/Cursor Isolation)"]
        V4["4. Channel & Leak Test (Speed/Jitter/EOF + 21-Service Audit)"]
        V5["5. Routing & pf Kill Switch"]
        V6["6. Setup & Scripts (1-Click SSH VPS + sing-box/pf Export)"]
    end

    subgraph Control["Go Control Plane (`vaultnetd` · 127.0.0.1 Only)"]
        Agg["Source Aggregator & Sanitizer (Clash/Mihomo/Surge/URI/Subs)"]
        Chain["Chain Compiler (Transit Pool -> Pinned Final Exit)"]
        Gate["EgressGate per Safebox (90s Dual-Clock Lease + Hold Queue + Netguard)"]
        Bench["Channel Benchmark + 11-Vector Leak & Visibility Engine"]
        Acct["Account & Identity Registry (TZ/Locale/OAuth/Exit Pinning)"]
        SSH["SSH VPS Bootstrapper + Same-ASN REALITY SNI Scanner"]
        Helper["Privileged macOS Helper (TUN utun99 + pf com.vaultnet.ks)"]
    end

    subgraph Data["Data Plane (`sing-box 1.14+` Sidecars)"]
        SysSB["System TUN Sidecar (`utun99` · Smart Split / Full Tunnel)"]
        VaultSB["Safebox #N Sidecar (`127.0.0.1:2485N` · `bind_interface: en0`)"]
        VM["Optional Hardened Linux VM (`Lima + gvisor-tap-vsock` · Write-Guard)"]
    end

    UI <--> Control
    Agg --> Chain
    Chain --> SysSB
    Chain --> VaultSB
    Gate --> VaultSB
    VM --> Gate
    Helper --> SysSB
```

---

## 3. Functional Specification by Module

### Module 1: VPN Client & Subscription Aggregator (`internal/aggregator`, `internal/proxy`)

VaultNet acts as a universal node hub so the user never has to copy-paste configs between apps manually.

#### 1.1. Auto-Discovery of Local macOS Proxy Clients (Read-Only Import)
Scans known macOS configuration directories (never modifies or executes third-party binaries/scripts):
- **Clash Verge / Clash Verge Rev:** `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/` (profiles + cached providers + subscription URLs)
- **Mihomo Party / Clash Party:** `~/Library/Application Support/mihomo-party/`
- **Clash Nyanpasu:** `~/Library/Application Support/clash-nyanpasu/`
- **FlClash:** `~/Library/Application Support/com.follow.clash/` (detects plain YAML; if encrypted `age`/`FLEN` format is detected, reports clear reason `"Encrypted vendor profile — export plain YAML or paste subscription URL"`)
- **ClashX / ClashX Meta:** `~/.config/clash/`, `~/.config/clash.meta/`
- **Surge Mac:** `~/Library/Application Support/com.nssurge.surge-mac/` (`[Proxy]`, `[Proxy Group]`, local `#!include`, converts `underlying-proxy` into VaultNet multi-hop chains)
- **sing-box local configs:** `~/.config/sing-box/`

#### 1.2. Supported Share Links, Subscriptions & Manual Protocols
- **Share URIs & Base64 Subscriptions:**
  - `vless://` (XTLS-Vision, REALITY `pbk`/`sid`/`sni`/`fp`, `tcp`/`ws`/`grpc`/`httpupgrade`/`xhttp`, Shadowrocket `remarks`/`obfs`/`pbk` format; defaults missing REALITY fingerprint to `chrome`)
  - `hysteria2://` / `hy2://` (password auth, `salamander` obfs, `mport` port-hopping, `upmbps`/`downmbps`, `pinSHA256`)
  - `trojan://` (`tcp`/`ws`/`grpc`, TLS/uTLS)
  - `vmess://` (standard JSON base64 + Shadowrocket query format; maps `uid` fallback to `uuid`)
  - `ss://` (SIP002 & legacy base64, `2022-blake3-*` ciphers, `simple-obfs`)
  - `tuic://` (v5 UUID:password, BBR/cubic)
  - `wg://` & Clash `type: wireguard` (including `amnezia-wg-option` obfuscation parameters where supported by `sing-box` / sidecar)
  - `socks5://`, `http://`, `https://` (primary use: Static ISP / Residential last-hop exits)
  - `ssh://` (host, port, user, Keychain / `~/.ssh` key path)
- **Subscription Manager:**
  - Periodic or manual HTTPS refresh (fetched either via Direct Bootstrap DoH or through an already active proxy).
  - Preserves user-built chains across subscription refreshes: if a refresh drops dead transit nodes from a pool, surviving pool nodes keep working; if a refresh removes a **pinned static exit node**, VaultNet **rejects overwriting that active anchor**, keeps the previous working config, and alerts the user.

#### 1.3. Mandatory Import Sanitizer (Zero Silent Fallbacks)
Every imported source runs through a deterministic sanitizer that produces an **Import Audit Summary**:
1. **Strips all host-hijacking & leak rules:** drops `DIRECT`, `system` stack overrides, `tun` definitions, external local ports (`127.0.0.1:*`), and third-party DNS hijack rules.
2. **Filters fake quota/ad placeholder nodes:** automatically skips dummy subscription entries like `"Remaining Traffic: 84 GB"` or `"Expire: 2027-01-01"` pointing to `8.8.8.8:8` / `1.1.1.1:1` / `0.0.0.0` and lists them under *"Skipped: Subscription Info Placeholders"*.
3. **Transparent Skip Ledger:** unsupported proprietary protocols (e.g., `nexo`, `ninja`, uncached remote-only providers) are never silently dropped — they appear in a clean `Skipped Reasons` drawer without exposing raw credentials.

#### 1.4. Multi-Hop Chain Builder (`Transit Pool → Fixed Final Exit`)
- **Pattern:** `VaultNet → [Transit Hop: 1 node OR Auto-Failover Pool / Whole Subscription] → [Final Exit: 1 Pinned Node] → Target`.
- **Why this matters:** Residential/Static ISP proxies (`SOCKS5`/`HTTP`) often cannot be reached directly from Russia/censored ISPs or have high packet loss. Putting a pool of fast VLESS-REALITY / Hysteria2 transit nodes in front gives censorship resistance + automatic failover (`lowest-latency` or `priority-failover`), while **websites always see the single pinned Final Exit IP**.
- **If every transit node in the pool dies:** Fail-Closed (`0` packets fall back to Direct).

---

### Module 2: Safeboxes — Claude-Cage Isolation Engine (`internal/egressgate`, `internal/launcher`, `internal/accounts`)

Directly addresses every real-world ban vector for **Claude Code, Claude Desktop, Google Antigravity, Cursor, Windsurf, and OpenAI**:

#### 2.1. Two Isolation Tiers
1. **Tier 1 — Native Safebox (Default, ~50 MB overhead, 0 UI lag):**
   - Dedicated `EgressGate` listener (`127.0.0.1:24801..24849`) + dedicated `sing-box` sidecar (`127.0.0.1:24851..24899`) with **`bind_interface: <phys_nic>`** (`en0`), completely independent of whatever System VPN is doing on the Mac.
   - Isolated Chromium profile (`--user-data-dir`, `--proxy-server=socks5://127.0.0.1:<port>`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, Sync/DoH/WPAD disabled).
   - Sanitized process environment: strips all host `*_PROXY`, sets `TZ=<IANA>` (auto-matched to Exit IP geolocation or manually pinned), `LANG`, `LC_ALL`, and **`BROWSER="vaultnet open --vault=<id>"`** so `claude login`, `gh auth`, Antigravity sign-in, and OAuth callbacks **always** open inside that Safebox's isolated browser.
   - Optional macOS CLI `pf` group lock (`_vault_<id>`) dropping any non-loopback packet from CLI child trees.
2. **Tier 2 — Hardened Linux Micro-VM Cage (Claude-Cage Full Parity Mode):**
   - Lightweight Debian 13 micro-VM (`Lima` / `Apple Virtualization.framework`) wired through user-space **`gvisor-tap-vsock` → `EgressGate`** (requires **no `root`** on macOS and **no Apple NetworkExtension entitlement**).
   - Inside the VM there is literally no physical NIC — 100% mathematical network containment even for statically linked binaries that ignore `HTTP_PROXY`.
   - **Scoped Folder Sharing & Write-Guard:** shares only explicitly selected project directories (never `~`, `~/.ssh`, `~/.claude` host credentials, or Keychain); prompts before allowing an agent inside the VM to modify execution hooks (`.git/hooks/*`, `.envrc`, `.vscode/tasks.json`, `.claude/settings.json`, `.cursor/mcp.json`).
   - **Controlled Host MCP Bridge:** optional permission-gated MCP relay allowing caged Claude to invoke approved host tools with explicit user confirmation prompts.

#### 2.2. Per-Account Exit Registry & CLI Workflow (Inspired by `cage claude` / `cage <account>`)
- **Account Profiles:** Create named AI identities (e.g., `claude-main`, `claude-work`, `agy-pro`, `openai-us`), each bound to a specific Safebox, Exit Anchor (`static` IP, `country`, or `region`), browser cookie profile, and isolated CLI config directory (`CLAUDE_CONFIG_DIR`).
- **Terminal Ergonomics:**
  - `vaultnet login <account>` — arms the account's Safebox (verifying exit IP first) and opens its isolated browser / OAuth flow.
  - `vaultnet claude [--account <name>] [args...]` — runs `claude` in the current project directory routed strictly through that account's armed Safebox with isolated config, synced `TZ`, and OAuth hook.
  - `vaultnet run --vault <id> -- <command>` — wraps any CLI agent (`codex`, `aider`, `python`, `npm`, `curl`) inside the Safebox.

#### 2.3. Fail-Closed `EgressGate` State Machine & Resilience
- **States:** `LOCKED_IDLE` → `ARMING_VERIFYING` → `ACTIVE_GUARDED` (90s dual-clock monotonic + wall-clock lease) → `DEGRADED_HOLD` (0–15s bounded Hold Queue so transient Wi-Fi/transit hiccups don't throw `ECONNREFUSED` in active Claude streams) → `FROZEN_PAUSED` (severs active sockets + optional `SIGSTOP` on background CLI trees if exit IP drifts or lease expires).
- **Sleep / Wake & Network-Change Guard:** Subscribes to macOS power wake & interface events; waking the Mac immediately invalidates the wall-clock lease and holds traffic until a fast 3-probe Exit Anchor re-check passes (with backoff `15s → 30s → 60s → 120s → 240s → 300s`).
- **TLS `ClientHello` Splitting Option:** Optional fragmentation of initial TLS `ClientHello > 1000 B` into 2 TCP segments (`~30ms` gap) to eliminate post-quantum `X25519MLKEM768` handshake `EOF` drops on DPI/middleboxes.

---

### Module 3: Channel & Leak Test Lab — "Test Канала" (`internal/channeltest`, `internal/scanner`)

A dedicated, truthfulness-first diagnostic laboratory answering two distinct questions: **(A) Is this channel fast and stable for AI & daily work?** and **(B) Is my identity airtight across every service?**

#### 3.1. Suite A — Channel Quality & Protocol Benchmark
Can test **a single node**, **an active Multi-Hop chain**, **a batch of nodes side-by-side**, or **an active Safebox**:
1. **Stage Latency Breakdown:**
   - `Bootstrap DNS ms` → `TCP Connect ms` → `TLS 1.3 / REALITY Handshake ms` → `Remote DoH ms` → `HTTP/2 204 TTFB ms`.
   - Pinpoints exact failure stage with human-readable error codes (e.g., `REALITY_CLOCK_SKEW`, `TLS_EOF_PQ_CLIENTHELLO`, `UPSTREAM_AUTH_REJECTED`, `EXIT_SOCKS_TIMEOUT`).
2. **Stability & Loss Probe (20–60 packet burst):**
   - Median RTT, P95 RTT, **Jitter (`±ms`)**, and **Packet / Probe Loss (`%`)** visualized on the `<DotMatrixRoute />` 64-column pulse histogram.
3. **Throughput Test (On-Demand Bandwidth):**
   - Configurable **Download** (`10 MB` / `50 MB` Cloudflare `speed.cloudflare.com/__down`) and **Upload** (`5 MB` / `25 MB` `__up`) speed in `Mbps` with live sparkline — never runs automatically in background to avoid wasting VPS bandwidth.
4. **AI Streaming & Post-Quantum Stress Check:**
   - **PQ-TLS Handshake Probe:** verifies large `ClientHello` (`X25519MLKEM768`) does not trigger middlebox `EOF` reset (recommends enabling `TLS Split` on that node if it fails).
   - **Long-Lived SSE Stream Probe:** holds a chunked streaming HTTP/2 response for 10 seconds to detect idle-timeout proxy drops that break Claude Code / ChatGPT streaming responses.

#### 3.2. Suite B — Leak, Multi-IP & 11-Vector Isolation Scanner
1. **"How Services See You" (21+ Endpoints):**
   - Probes `/cdn-cgi/trace` across 18 AI hosts (`chatgpt.com`, `api.openai.com`, `auth.openai.com`, `sora.chatgpt.com`, `claude.ai`, `api.anthropic.com`, `platform.claude.com`, `www.perplexity.ai`, `grok.com`, `chat.mistral.ai`, `copilot.microsoft.com`, `www.midjourney.com`, `suno.com`, `openrouter.ai`, `poe.com`, `character.ai`, `lmarena.ai`, `www.notion.so`) + `1.1.1.1/cdn-cgi/trace` + Google DNS TXT (`o-o.myaddr.l.google.com`) + Direct RU control (`ya.ru`).
2. **Multi-IP Root-Cause Classifier:**
   - Automatically detects if 2+ unique Exit IPs appear across AI services and classifies the exact mechanism:
     - `direct_leak` (critical: RU/BY/ISP IP leaked on a subset of endpoints)
     - `ipv4_ipv6_split` (some hosts exit over IPv6 while others exit over IPv4)
     - `warp_cf_split` (VPS routes Cloudflare-fronted hosts via WARP IP and Google/non-CF hosts via raw VPS IP)
     - `multi_exit_pool` (VPN subscription load-balances domains across multiple servers)
3. **5-Source Exit Geo Consensus & IP Purity:**
   - Cross-checks exit geolocation/ASN across `ipapi.is`, `ipwho.is`, `ip.sb`, `geojs.io` (with optional `ipinfo.io` fallback) so stale GeoIP databases don't cause false positives; flags Tor, open proxy, abuse history, and Hosting vs Residential ISP ASN.
4. **Browser & OS Vector Checks (Real Headless Chromium Probe Option):**
   - Spawns the target Safebox's Chromium in `--headless=new` against a local ephemeral loop/STUN check to verify **actual WebRTC ICE candidates**, **`Intl.DateTimeFormat().resolvedOptions().timeZone`** in both `Window` and **`ServiceWorker`**, `navigator.languages`, and `navigator.webdriver == false`.
5. **Active Fail-Closed Fault-Injection Check:**
   - Temporarily pauses `EgressGate` upstream for `500 ms` while firing test probes — passes only if `0` packets escape over the host NIC.
6. **Host vs Safebox Diff Mode:**
   - Runs Host scan and Safebox scan side-by-side to visually prove complete separation of Exit IP, DNS resolver, IPv6, and Timezone.

---

### Module 4: System VPN, Split Routing & Hardened `pf` Kill Switch (`internal/proxy`, `internal/killswitch`, `cmd/vaultnet-helper`)

1. **System VPN Modes (`sing-box 1.14` TUN `utun99`):**
   - `Smart Split (Default)`: AI & Google/Antigravity/OpenAI/Anthropic/Cursor + foreign traffic → Proxy/Chain; Russian domains (`ru`, `su`, `рф`, banks, marketplaces) + LAN → Direct; Remote DoH inside tunnel, Bootstrap DoH (`1.1.1.1` / `9.9.9.9` numeric IP) for proxy server resolution.
   - `Full Tunnel`: Everything except RFC1918 LAN → Proxy/Chain.
   - `Safeboxes Only`: System TUN off; zero system-wide routing changes.
2. **Hardened macOS `pf` Target Kill Switch (`com.vaultnet.ks`):**
   - Blocks direct host packets to protected CIDR tables (**Google / Antigravity ~1,300+ prefixes**, plus optional **Anthropic** and **OpenAI** published ASN/IP ranges) even if `sing-box` crashes completely.
   - **Fixes `agswitch.sh` bugs:**
     - Pins `pass out quick on utun99 to <vaultnet_ks> keep state` to VaultNet's exact TUN interface (never wildcard `utun*`, which matches macOS iCloud/Continuity `utun0..3`).
     - Immediately follows with `block drop out log quick to <vaultnet_ks>` so later rules in `/etc/pf.conf` cannot override the drop.
   - **Interactive Selftest & Boot Fail-Closed:** Manual toggle runs a 2-leg selftest (protected target via tunnel + neutral direct site `ya.ru`/`1.1.1.1`) and auto-rolls back only if *both* fail interactively; boot/daemon mode keeps `pf` locked (`keep` mode).
   - **Orphan Rule Recovery:** On app startup after an OS crash/reboot, detects any leftover `com.vaultnet.ks` state and displays it clearly on the Command Deck (`Armed` vs `Disarm`).

---

### Module 5: Setup, 1-Click VPS Deployer & Scripts Hub (`internal/vps`)

1. **Interactive 1-Click SSH VPS Deployer (`golang.org/x/crypto/ssh`):**
   - Connects via `~/.ssh/config`, `SSH_AUTH_SOCK` agent, or SSH key with strict **Host-Key Fingerprint verification** (TOFU prompt / known_hosts check, never `InsecureIgnoreHostKey`).
   - **Same-ASN REALITY SNI Scanner:** probes neighboring `/24` IPs in the VPS's own datacenter ASN for live `TLS 1.3 + HTTP/2` corporate domains without redirects, picking a high-trust SNI mask instead of overused defaults.
   - Configures `chrony` (`<500ms` NTP), `BBR`, `ufw`, SSH hardening, and `sing-box 1.14+` (`VLESS-XTLS-Vision-REALITY` TCP/443 + `Hysteria2` Salamander UDP/8443), then **auto-imports the new nodes directly into VaultNet**.
2. **Script & Config Export Workbench:**
   - Standalone idempotent `.sh` VPS bootstrapper download/copy.
   - Validated `sing-box 1.14` JSON config viewer & exporter (`sing-box check` verified).
   - Hardened `pf` anchor + Enable / Disable / Live `pflog` drop-monitor commands.
   - `vaultnet` CLI symlink & shell integration installer (`~/.zshrc` helper aliases).

---

## 4. Security & Privacy Invariants

1. **Localhost + Origin/Token Isolation:** Daemon binds strictly to `127.0.0.1` (or Unix domain socket `0600`) and validates `Origin` + per-launch bearer token so random browser tabs cannot invoke local APIs via CSRF or DNS rebinding.
2. **Zero Secret Echo:** Once a node, subscription, or SSH key is imported, API responses (`GET /api/state`, logs, diagnostics, Markdown reports) return **metadata only** — UUIDs, passwords, REALITY keys, and subscription tokens never travel back to the frontend DOM or clipboard exports (`internal/redact`).
3. ** Privileged Helper Minimalism:** Root operations (`utun99` lifecycle and `pfctl` on anchor `com.vaultnet.ks`) are isolated into a tiny, auditable helper with strict allowlisted arguments (interface regex `^utun[0-9]{1,3}$`, validated file ownership `0600`, table size `>= 100` prefixes) — never arbitrary shell execution.
4. **GPLv3 Clean Boundary:** `sing-box` runs strictly as an external sidecar process communicating over standard local SOCKS5/HTTP/JSON config files.
