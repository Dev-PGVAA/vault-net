# VaultNet Design System — "Signal Graphite"

> **UI Language:** English (strictly across all screens, labels, statuses, tooltips, and exported reports)  
> **Token Source of Truth:** [`design/tokens.css`](./tokens.css)  
> **Interactive Visual Specimen:** [`design/preview.html`](./preview.html)

---

## 1. Visual Direction & Reference Synthesis

VaultNet is a **personal macOS network aggregator, Claude-Cage workspace controller, and channel/leak diagnostics suite**. Most VPN apps look like consumer toys (giant glowing power buttons on empty gradients and decorative world maps that hide actual routing). Most proxy tools (Clash/Mihomo clients) look like raw spreadsheet tables where you cannot tell in two seconds whether your real IP is exposed.

**Signal Graphite** merges the strongest mechanics of three chosen references into one coherent instrument:

| Reference | What We Take | What We Reject |
|---|---|---|
| **Conceptzilla — VPN Service Design** (`21571426`) | **Color palette & Hero Switch:** Deep dark graphite backdrop (`#0B0C0E` / `#121417`), laser-thin `1px` structural HUD lines (`#262A31`), electric mint-green (`#3CF59A`) for verified protection, electric violet (`#8B7CFF`) for interactive focus/controls, crimson-magenta (`#FF5C7A`) for leaks/blocks, and a **signature tactile Arm Switch** with live status ring and micro-detent transitions. | Illegible sci-fi display fonts, decorative fake code symbols, or background neon fog behind data tables. |
| **Alcove VPN — Mrh Raju** (`27974951`) | **UX Hierarchy, Mustard Indicator & Dot-Matrix:** Instant plain-English answers to *"Am I protected?"* and *"Where do I appear to be?"* at the top of the screen; **mustard amber (`#F2C830`)** acting strictly like a physical hardware indicator light (`ARMING`, `HOLD QUEUE`, `MULTI-IP SPLIT`); and an **LED dot-matrix display** (`6px` grid cells, `3px` pitch) rendering active multi-hop route chains (`Mac en0 → Transit Pool → Static Exit → Target`) and live throughput/packet loss. | Single-tunnel consumer simplicity that hides multi-hop chains or per-app Safebox cages. |
| **WarpProxy — Mahdi Rabiee** (`23531414`) | **Modular Proxy Dashboard Density:** Crisp bento-style operational modules for proxy node pools, latency/speed sparklines, protocol pills (`VLESS-REALITY`, `HY2`, `WG`, `SOCKS5`), and clean side-by-side comparison cards. | Marketing landing-page fluff or symmetric 3-card filler grids. |

---

## 2. Three Non-Negotiable Visual Laws

1. **Color = Signal, Never Wallpaper.**
   - Surfaces stay disciplined graphite (`--vn-bg`, `--vn-surface-1`, `--vn-surface-2`) divided by `1px` hairlines (`--vn-line`).
   - **Electric Mint (`--vn-ok: #3CF59A`)**, **Mustard (`--vn-warn: #F2C830`)**, and **Crimson (`--vn-bad: #FF5C7A`)** behave like physical LEDs on rack hardware: if a pixel on screen is green, yellow, or red, it is reporting a live measured state.
   - **Electric Violet (`--vn-accent: #8B7CFF`)** is exclusively for *selection, active tabs, focus rings, and interactive links/buttons*. Violet never means "connected" or "error".
2. **Glow Budget = Two Elements Max Per Screen.**
   - Box/ring glow (`--vn-glow-ok`, `--vn-glow-warn`, `--vn-glow-bad`) is allowed **only** on the **Arm Switch** thumb/ring and live `6px` status LEDs. Cards, tables, and inputs never glow or use `backdrop-blur` spam.
3. **Plain Sentence First, Telemetry Second.**
   - Every primary view leads with a human-readable English sentence stating the exact operational truth (e.g., *"Protected · System Smart Split via LT-Vilnius + 2 isolated Safeboxes armed"* or *"Hold Queue (11s left) · Transit node reconnecting; 0 packets leaked"*), immediately backed by tabular monospace telemetry (`IP`, `ASN`, `RTT`, `Jitter`, `Loss`, `Lease`).

---

## 3. Token Architecture

All values live in [`design/tokens.css`](./tokens.css). Never hardcode hex values in React components.

### 3.1. Color Roles (Dark Primary + Light Secondary)

| Token | Dark (Primary) | Light (Secondary) | Exact Role |
|---|---|---|---|
| `--vn-bg` | `#0B0C0E` | `#F4F4F1` | App window canvas |
| `--vn-surface-1` | `#121417` | `#FFFFFF` | Primary panels, left rail, inspector drawer |
| `--vn-surface-2` | `#181B1F` | `#F8F8F6` | Inputs, code blocks, recessed switch track, row hover |
| `--vn-surface-3` | `#20242A` | `#EEEEEA` | Selected row, active segmented pill |
| `--vn-line` | `#262A31` | `#E3E3DE` | `1px` structural panel & table borders |
| `--vn-line-strong` | `#353B44` | `#CFCFC8` | Input borders, interactive control strokes |
| `--vn-text` | `#ECEEF1` (16.9:1) | `#121316` | Primary text & numerals |
| `--vn-text-2` | `#A9AFB9` (9.0:1) | `#4A4F58` | Descriptions, table secondary cells |
| `--vn-text-3` | `#7C8390` (5.1:1) | `#6A707B` | Eyebrows, captions (`>= 11px` uppercase or `>= 12px`) |
| `--vn-accent` | `#8B7CFF` (6.0:1) | `#5B4CE0` | Interactive accent, focus ring, selected tab marker, route editor links |
| `--vn-ok` | `#3CF59A` (13.0:1) | `#0F8A4F` | Verified protected, `ACTIVE_GUARDED`, test pass, 0% packet loss |
| `--vn-warn` | `#F2C830` (12.0:1) | `#9A6A00` | `ARMING_VERIFYING`, `DEGRADED_HOLD`, Multi-IP split, datacenter ASN notice |
| `--vn-bad` | `#FF5C7A` (6.4:1) | `#C8243F` | Direct leak, anchor drift, `FROZEN_PAUSED`, geo-blocked, failed probe |
| `--vn-info` | `#5CC8FF` | `#0B6FA8` | Running channel benchmark, informational note |
| `--vn-off` | `#4A505A` | `#B8BCC3` | Unlit dot-matrix cell, disarmed LED |

### 3.2. Typography & Numeric Discipline

- **Display / Headlines (`--vn-font-display`):** `'Space Grotesk'`, fallback `'Inter'`, `-apple-system`. Tight tracking (`-0.02em`) on hero status sentences, exit city/country headers (`24px–32px`), and section titles (`20px`).
- **UI Body (`--vn-font-ui`):** `'Inter'`, `-apple-system`, `'SF Pro Text'`. Clean, neutral legibility at `13px–14px` (`line-height: 1.45`).
- **Telemetry & Code (`--vn-font-mono`):** `'JetBrains Mono'`, `'SF Mono'`, `ui-monospace` with **`font-variant-numeric: tabular-nums`** enforced globally on:
  - IPv4 / IPv6 addresses & CIDR blocks
  - Ports (`127.0.0.1:24801`), interface names (`en0`, `utun99`), PIDs
  - Scores (`94/100`), RTT (`38 ms`), jitter (`±2.1 ms`), throughput (`312 Mbps`), packet loss (`0.0%`)
  - Dual-clock lease countdowns (`84s / 90s`)
  - Table headers & eyebrows (`11px`, uppercase, `letter-spacing: 0.08em`)

### 3.3. Spatial Grid & Chrome Proportions

- **App Shell:** Fixed left navigation rail (`224px`) + fluid main workspace (`max-width: 1240px`, `24px–32px` padding) + collapsible right **Inspector Drawer** (`400px`) for node details, probe raw traces, or Safebox logs without leaving the current screen.
- **Hairline Grid Over Card Nesting:** Never nest bordered cards inside bordered cards. Group sub-metrics inside a panel using `1px` internal hairlines (`border-top` / CSS grid `1px` gap over `--vn-line`), giving the interface Conceptzilla's laser-cut HUD feel.
- **Compact Desktop Density:** Control height `34px` (`28px` compact), table row height `44px`, panel radius `12px`, hero switch housing `18px`.

---

## 4. Signature Components Specification

### 4.1. The Tactile Arm Switch (`<ArmSwitch />`) — Conceptzilla × Hardware Breaker

The centerpiece control used in **two sizes**:
1. **Hero Master Switch (`220px × 68px` pill housing)** on the Command Deck for System VPN + `pf` Kill Switch.
2. **Compact Cage Breaker (`132px × 42px`)** on each Safebox card (`LOCKED` ↔ `ARMED`).

**Anatomy & 5 Deterministic States:**
- **Housing:** Recessed track (`--vn-surface-2`), `1px` inner border (`--vn-line-strong`), subtle laser tick marks along the travel rail, and a machined sliding thumb carrying a glowing status ring + state icon.
- **States:**
  1. **`DISARMED` (`LOCKED_IDLE`):** Thumb left. Ring `--vn-off`. Label: `DISARMED` (System VPN) or `GATE LOCKED` (Safebox — zero egress allowed).
  2. **`ARMING` (`ARMING_VERIFYING`):** Thumb centered/detent. Ring `--vn-warn` (`#F2C830`) pulsing every `1400ms` (steady under `prefers-reduced-motion`). Sub-caption shows live step: `Checking exit IP & DNS… (2/5)`. Clicking cancels arming cleanly.
  3. **`PROTECTED` (`ACTIVE_GUARDED`):** Thumb right (`cubic-bezier(0.34, 1.4, 0.64, 1)`, `420ms`). Ring `--vn-ok` (`#3CF59A`) with `--vn-glow-ok`. Sub-caption shows live lease (`Lease 87s`) or tunnel uptime.
  4. **`HOLDING` (`DEGRADED_HOLD`):** Thumb stays right (tunnel is *not* dropped to direct!). Ring shifts to `--vn-warn` (`#F2C830`) with countdown (`Hold Queue · 12s`). Explains transient reconnect without scaring the user or leaking packets.
  5. **`TRIPPED / BLOCKED` (`FROZEN_PAUSED`):** Thumb snaps to locked-safe detent with `--vn-bad` (`#FF5C7A`) ring + `--vn-glow-bad`. Appears when Exit Anchor drifts or self-test fails. Traffic stays Fail-Closed (`0 B leaked`), with explicit `Re-verify` or `Approve New Exit IP` action.

**Accessibility:** Implemented as `role="switch"` (or stateful button with `aria-checked` + `aria-busy` during `ARMING`), operable via `Space`/`Enter`, visible `2px` `--vn-focus` outline (`offset: 3px`), and `aria-live="polite"` status region announcing transitions.

---

### 4.2. LED Dot-Matrix Route & Telemetry Display (`<DotMatrixRoute />`) — Alcove Signature

Instead of a cliché vector world map, VaultNet renders a **hardware dot-matrix strip** (`6px × 6px` cells, `3px` gap, rounded `1.5px`):
- **Chain Visualizer:** Displays the real active packet path as lit node clusters connected by animated/steady dot-matrix traces:
  - `HOST [en0]` → `TRANSIT POOL [3 nodes · best 28ms]` → `EXIT ANCHOR [US-ISP · 198.51.100.42]` → `TARGETS [Claude / Antigravity / OpenAI]`
- **Color Coding on Matrix:**
  - Unlit background grid: `--vn-off` at `22%` opacity.
  - Active verified hop & trace: `--vn-ok` (`#3CF59A`).
  - Re-routing / standby hop / multi-IP split branch: `--vn-warn` (`#F2C830`).
  - Severed / blocked direct path (`pf` drop or `EgressGate` closed): `--vn-bad` (`#FF5C7A`) with an `×` matrix glyph proving direct egress is blocked.
- **Channel Test Spark-Matrix:** In the **Channel Test** tab, the same dot-matrix renders a 40-column live RTT & packet-loss histogram (lit column height = latency; crimson top dot = dropped packet).

---

### 4.3. Status Sentence Banner (`<TruthHeader />`)

Top of **Command Deck**, **Safebox Detail**, and **Channel & Leak Test**:
- **Eyebrow (mono uppercase `11px`):** `PROTECTION STATUS · UPDATED 4S AGO`
- **Primary Sentence (`22px–28px` Space Grotesk):**
  - *Good:* `"Protected. AI traffic exits via Amsterdam (NL), Russian services go direct."`
  - *Warn:* `"Split exit detected: services see 2 different IPs (IPv4 + IPv6)."`
  - *Bad:* `"Fail-closed lock active. Exit IP drifted from pinned anchor — traffic paused."`
- **Quick Pill Strip:** `[IP Mask: OFF]` `[Kill Switch: utun99 · 1,340 CIDRs]` `[Safeboxes: 2 Armed]` `[Score: 96/100]`

---

### 4.4. Core Operational Components

1. **Node & Source Row (`<NodeRow />`):**
   - Protocol tag (`VLESS-REALITY`, `HY2`, `TROJAN`, `WG`, `SOCKS5`, `SSH`) in mono uppercase.
   - Source origin badge (`Clash Verge`, `Surge`, `Subscription`, `My VPS`, `Manual`).
   - Live metrics columns (tabular mono): `TCP/TLS Handshake ms`, `HTTP 204 RTT`, `Jitter`, `Loss %`, `Exit Country + ASN Type (ISP / Hosting)`.
   - Quick Chain actions: `[+ Transit]` `[Pin as Exit]` `[Test Channel]`.
2. **Safebox Workspace Card (`<SafeboxCard />`):**
   - Left colored country/account rail + Workspace title + assigned Account profile (`Claude Pro #1`, `Antigravity Main`, `OpenAI Dev`).
   - Compact `<ArmSwitch />` + 90s Lease progress hairline (`2px` bar along card bottom).
   - Environment capsule: `TZ: America/New_York` · `NIC: en0 (bypasses host VPN)` · `OAuth: vaultnet-open` · `Anchor: Static IP`.
   - One-click launchers: `[Browser]` `[Terminal]` `[Claude Code]` `[Cursor]` `[Test Cage]`.
3. **Channel & Leak Matrix (`<ServiceVisibilityTable />`):**
   - 21+ endpoints grouped or filterable by `All`, `OpenAI`, `Anthropic`, `Google / Antigravity`, `Other AI`, `Direct Control (RU)`.
   - Instant visual diff: any row whose observed Exit IP differs from Primary Exit IP gets a `--vn-warn-soft` row highlight and a `[DIFF IP]` pill.
   - Segmented wording switch: **`Plain English`** vs **`Technical`** (inspired by `bogdanovmedia.ru/check` + Alcove).
   - Privacy controls: **`Hide IP`** (`198.•••.•••.42` / `2a09:••••::`) across the entire UI + **`Copy Diagnostic Report (MD / JSON)`** with automatic secret redaction.
4. **Script & Config Workbench (`<CodeWorkbench />`):**
   - Tabbed or stepped technical blocks in **Setup & Scripts** with live parameter inputs, validation status pill (`sing-box check: PASS`, `pfctl -nf: VALID`), one-click `Copy`, `Download`, and `Run via Helper`.

---

## 5. Information Architecture (6 Focused Navigation Views)

Left sidebar (`224px`), top-to-bottom:

1. **`Command Deck` (Home):** Master `<ArmSwitch />`, `<TruthHeader />` plain-English status, `<DotMatrixRoute />` live packet path, active System VPN node/chain picker, active Safeboxes strip, and latest Channel & Leak health summary.
2. **`Aggregator & Chains` (Nodes, Subscriptions & Local Clients):** Auto-import from installed macOS proxy apps (Clash Verge Rev, Mihomo Party, ClashX Meta, FlClash, Surge, Shadowrocket links), subscription manager, manual node editor, and visual **Multi-Hop Chain Builder** (`Transit Pool [auto-failover / lowest-RTT] → Fixed Static Exit`).
3. **`Safeboxes (Cages)` (Claude-Cage Workspaces):** Lightweight Native Safeboxes + optional Hardened Linux VM Cages; per-account exit pinning (`Claude Account A → US Static`, `Antigravity → LT VPS`); isolated Browser, Terminal, Claude Code, Cursor/Windsurf launchers; OAuth capture; controlled folder/MCP bridge.
4. **`Channel & Leak Test` ("Test Канала"):** Unified two-part diagnostic lab:
   - **Part A — Channel Quality Benchmark:** Download/Upload throughput, latency (TCP, TLS 1.3, HTTP/2, QUIC/UDP), jitter, packet loss, VLESS-REALITY / post-quantum `X25519MLKEM768` ClientHello EOF test, streaming/AI SSE stability test, multi-node comparison table.
   - **Part B — Leak & AI Visibility Audit:** 21-service "How Services See You" matrix, Multi-IP root-cause classifier (`direct_leak`, `warp_cf_split`, `multi_exit_pool`, `ipv4_ipv6_split`), 11-vector isolation check (DNS/DoH, IPv6, WebRTC, LAN/metadata block, NTP clock `<500ms`, TZ/ServiceWorker match, Fail-Closed 500ms fault-injection test). Can run against **Host**, **Any Node**, or **Inside Any Safebox** (including **Host vs Safebox side-by-side diff**).
5. **`Routing & Kill Switch`:** Visual split-routing rule groups (`AI & Antigravity → Proxy`, `RU Banks & Local → Direct`, `Custom Domains/Processes`), Remote DoH + Bootstrap DoH settings, and hardened macOS `pf` Target Kill Switch (`com.vaultnet.ks` pinned strictly to `utun99`, CIDR sync for Google/Anthropic/OpenAI, live blocked-packet counter).
6. **`Setup & Scripts`:** 1-click SSH Personal VPS Deployer (`VLESS-REALITY` + `Hysteria2` + Same-ASN SNI scanner + `BBR` + `chrony` + `UFW`), live `sing-box 1.14` JSON generator/exporter, `pf` anchor & CLI automation scripts, `cage`/`vaultnet` terminal wrapper installer.

*(Plus macOS **Menu Bar Popover**: compact `320px` dark HUD with Master Arm Switch, current Exit IP/Country, active Safebox quick-launch buttons, and 1-click "Quick Test".)*

---

## 6. Copywriting & Anti-Slop Checklist (For the Implementing Model)

- **English UI everywhere:** Crisp operational verbs (`Arm Safebox`, `Sync CIDRs`, `Test Channel`, `Pin Static Exit`, `Mask IPs`).
- **Never use:**
  - Generic SaaS slogans (*"Supercharge your privacy"*, *"Military-grade encryption"*, *"Seamless next-gen proxy"*).
  - Unmotivated purple/cyan background blobs or glowing card borders.
  - Emoji as structural icons (use `lucide-react` `15px–16px`, `1.75px` stroke; country codes in clean `2-letter` mono pills like `[NL]`, `[US]`, `[LT]` rather than inconsistent OS flag emojis).
  - Raw secrets (UUIDs, passwords, REALITY private/public keys, subscription tokens) rendered in DOM state after import.
- **Accessibility gates:**
  - Every text/surface pair must maintain WCAG AA (`>= 4.5:1` body, `>= 3:1` large numerals & switch borders).
  - Status is never communicated by color alone: every LED pairs with a concise text label (`GUARDED`, `HOLD 12s`, `LEAK`, `LOCKED`).
  - Full keyboard navigation (`Tab`, `Space`/`Enter` on `<ArmSwitch />`, `Esc` closes Inspector Drawer) and zero flashing animations under `prefers-reduced-motion: reduce`.
