# Apple macOS Design Rules & VaultNet Redesign Specification

> **Basis:** Official Apple Human Interface Guidelines (`developer.apple.com/design/human-interface-guidelines` — Foundations, Materials / Liquid Glass, Typography, Color, Dark Mode, Layout, Sidebars, Toolbars, Toggles, Segmented Controls, Lists & Tables, Charts, Writing, Settings, Motion).  
> **Scope of this document:** Authoritative design rules, root-cause critique of the current VaultNet UI, and exact screen blueprints for the **Connection Screen** and **Premium Diagnostics Screen** prior to code changes.

---

## 1. Core Apple macOS Design Laws (Official HIG)

### 1.1. The Three Pillars & Layer Separation
Apple structures modern macOS interfaces around **Hierarchy**, **Harmony**, and **Consistency**, enforced through strict separation between two spatial layers:
1. **Functional Chrome Layer (Navigation & Controls):** Sidebars and window toolbars float above content using translucent system materials (`NSVisualEffectView` `.sidebar` / Liquid Glass *Regular* material). They never compete with content using loud borders, brand banners, or neon accents.
2. **Content Layer (Canvas & Inset Groups):** Uses calm, opaque/elevated semantic surfaces (`windowBackgroundColor`, `controlBackgroundColor`) — **never** glass-on-glass stacking (`materials`: *"Don't use Liquid Glass in the content layer"*), and **never** glowing colored borders around data cards.

### 1.2. Authentic macOS Dark & Light Color Architecture
Apple explicitly forbids two patterns that make web dashboards look cheap:
- **No pitch-black `#000000` / `#08090C` backgrounds on macOS:** Pure or near-black causes halation (vibrating white text) and destroys elevation depth because shadows cannot register against black. macOS Dark Aqua elevates surfaces through **luminance steps of neutral charcoal**:
  - Window Canvas (`windowBackgroundColor`): `#1E1E1E` (Dark) / `#F5F5F7` (Light)
  - Sidebar Translucent Material: `rgba(40, 40, 43, 0.78)` + `backdrop-filter: blur(24px) saturate(180%)` (Dark) / `rgba(234, 234, 238, 0.78)` (Light)
  - Elevated Group / Card (`controlBackgroundColor`): `#28282B` or `rgba(255, 255, 255, 0.055)` (Dark) / `#FFFFFF` (Light)
  - Secondary Fill / Input (`quaternaryLabel` / recessed control): `rgba(255, 255, 255, 0.06)` (Dark) / `rgba(0, 0, 0, 0.045)` (Light)
  - Hairline Separator (`separatorColor`): `rgba(255, 255, 255, 0.09)` (Dark) / `rgba(0, 0, 0, 0.08)` (Light) — subtle `0.5pt–1pt` dividers, never heavy `1px` bright gray boxes.
- **Tiered Alpha Labels (Same Hue, Four Luminance Tiers):**
  - `labelColor` (Primary): `rgba(255, 255, 255, 0.88)` Dark / `#1D1D1F` Light
  - `secondaryLabelColor`: `rgba(235, 235, 245, 0.58)` Dark / `rgba(60, 60, 67, 0.62)` Light
  - `tertiaryLabelColor`: `rgba(235, 235, 245, 0.32)` Dark / `rgba(60, 60, 67, 0.36)` Light
  - `quaternaryLabelColor`: `rgba(235, 235, 245, 0.18)` Dark / `rgba(60, 60, 67, 0.18)` Light
- **Disciplined Accent & Semantic Colors (`color`: *"Apply color sparingly... Refrain from adding color to the background of multiple controls"*):**
  - **System Accent (`controlAccentColor`):** Apple System Blue (`#0A84FF` Dark / `#007AFF` Light) — calm, native, zero neon drop-shadow glow. Reserved strictly for the single primary CTA per view, active selection, and active switches/links.
  - **Status Colors:** System Green (`#30D158` / `#28CD41`), System Orange (`#FF9F0A` / `#FF9500`), System Red (`#FF453A` / `#FF3B30`). Used **only** on small status glyphs, gauge arcs, or concise status text — **never** as full-card colored borders or muddy tinted card gradients.

### 1.3. Official macOS SF Pro Typography & Optical Tracking
Unlike iOS (`17pt` body) or web SaaS (`14–16px` body with `-0.04em` crushed tracking), macOS uses **13 pt** as its canonical body scale and specific optical tracking values from Apple's HIG specification:

| macOS Text Style | Weight | Size | Line Height | Official Tracking | Role in VaultNet |
|---|---|---|---|---|---|
| **Hero Metric** (Display) | Light / Medium (`300–500`) | `44–52 pt` | `52–58 pt` | `+0.35 pt` (`tabular-nums`) | Diagnostic score (`94`), big latency readout |
| **Large Title** | Bold (`700`) | `26 pt` | `32 pt` | `+0.22 pt` (`+0.008em`) | Primary connection state (`Protected`, `Disconnected`) |
| **Title 1** | Bold (`700`) | `22 pt` | `26 pt` | `-0.26 pt` (`-0.012em`) | Top-level view title when shown in canvas |
| **Title 2** | Semibold (`600`) | `17 pt` | `22 pt` | `-0.43 pt` (`-0.025em`) | Major section / card group header |
| **Title 3** | Semibold (`600`) | `15 pt` | `20 pt` | `-0.23 pt` (`-0.015em`) | Prominent card title (Exit country / Safebox title) |
| **Headline** | Semibold / Bold (`600`) | `13 pt` | `16 pt` | `-0.08 pt` (`-0.006em`) | Toolbar title, setting row title, table primary cell |
| **Body** | Regular (`400`) | `13 pt` | `16–18 pt` | `-0.08 pt` (`-0.006em`) | Default macOS UI text |
| **Callout** | Regular (`400`) | `12 pt` | `15 pt` | `0.0 pt` | Setting row subtitle, secondary description |
| **Subheadline** | Regular / Medium (`500`) | `11 pt` | `14 pt` | `+0.06 pt` | Section headers, table column headers (Sentence case, **not** shouty ALL-CAPS) |
| **Footnote / Caption** | Regular / Medium | `10 pt` | `13 pt` | `+0.12 pt` | Axis ticks, timestamps, subtle metadata |

**Font rule:** Use `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display"` for all prose and numbers, and `"SF Mono", ui-monospace` **only** for raw addresses (`198.51.100.42:443`, `utun99`, `en0`, CLI snippets). Do not set human labels or table headers in monospace.

### 1.4. Window Anatomy: Sidebar, 3-Zone Toolbar & Form Width
1. **Sidebar (`sidebars`):**
   - Top-left belongs exclusively to macOS traffic lights (`Close / Minimize / Zoom`) with generous breathing room. **No app icon banner, no version subtitle, and no theme toggle buttons inside the sidebar header.**
   - Navigation rows (`28–30pt` height, `6–7pt` corner radius, `13pt` text, `15pt` consistent stroke icons) use subtle active pill fill (`rgba(255,255,255,0.10)` in neutral sidebar style, or `controlAccentColor` tint on the leading glyph).
   - **Never place critical status boxes at the bottom of the sidebar** (*"Avoid putting critical information or actions at the bottom of a sidebar. People often relocate a window in a way that hides its bottom edge"*).
2. **Unified 3-Zone Window Toolbar (`toolbars`, `52pt` height):**
   - **Leading:** Current view title (`13–15pt Semibold`) + concise live status dot/text.
   - **Center:** Optional view-mode `SegmentedControl` (text-only noun segments of equal visual weight — **never** mix icons and text inside segments: *"Prefer using either text or images — not a mix of both"*).
   - **Trailing:** Context actions (e.g., Target picker, `Hide IP` toggle icon button without border, and at most **one** `.prominent` primary button on the far right).
3. **Desktop Width & Ergonomics (`layout`, macOS System Settings analysis):**
   - Never stretch form rows across `1100px` so labels and switches sit `900px` apart.
   - Settings and Connection flows constrain to a centered **`660–720px` comfortable reading column** (or a **2-column Master–Detail Split View** for Nodes / Diagnostics), with `20pt` minimum outer window margins.
4. **Controls (`toggles`, `buttons`):**
   - Switches are reserved strictly for **instant-effect** binary states. Inside macOS grouped rows, use **compact macOS switch proportions (`34×20pt` primary, `28×16pt` row switch)** so rows stay crisp (`40–44pt` height) instead of bloated mobile touch rows.
   - Maximum **one** accent-filled primary button per view. All secondary buttons use subtle neutral control fill (`rgba(255,255,255,0.08)` Dark / `#FFFFFF` with subtle shadow border in Light).
5. **Writing & Zero Jargon (`writing`):**
   - Sentence case everywhere. No ALL-CAPS monospace eyebrows.
   - **Never expose internal enums or protocol codes** (e.g., `ipv4_ipv6_split`, `urltest`, `ACTIVE_GUARDED`) in user-facing badges. Translate every state into natural English (`Split Exit (IPv4 & IPv6)`, `Automatic Fastest`, `Protected`).
   - Describe what a setting does when ON in one short line; never write filler instructions telling the user how to click a switch (*"Flip the switch to verify exit..."*).

---

## 2. Post-Mortem: Why the Current VaultNet UI Violates Apple Standards

Inspecting the current screens (`after_overview.png`, `after_check.png`, `after_routing.png`, `after_safeboxes.png`) against §1 reveals seven concrete defects:

1. **Web-SaaS / Gaming Palette Instead of macOS Dark Aqua:** Pitch-black `#08090C` background + electric purple `#635BFF` glowing CTA buttons + neon green/yellow card borders (`score-showcase.warn`) look like a crypto/gaming web template, not an Apple desktop app.
2. **Cluttered Sidebar Chrome:** App icon + truncated status + bordered eye/theme square buttons crammed at the top of the sidebar, plus a bordered `System TUN / pf Kill Switch` widget pinned to the bottom edge of the sidebar (explicitly discouraged by HIG).
3. **No Real Connection Screen:** `Overview` dumps 14 competing containers on screen at once (verbose instructional paragraph, 3 technical pills, 4 pipeline boxes with dashed lines and a red `×`, a 64-slot bar chart mostly filled with empty gray dashes, 4 huge KPI cards, and 2 multi-row settings tables). There is no calm focal connection experience.
4. **Amateur Diagnostics Styling:**
   - Exposes raw snake_case backend code (`⚠ ipv4_ipv6_split`) directly in a UI badge.
   - Giant `68px` heavy yellow numeral inside a yellow-bordered card with an orange `1536 ms` pill looks loud and unrefined.
   - Double stacked toolbars (dropdown + 3 buttons on row 1, icon+text segmented tabs on row 2).
   - "How Services See You" renders ragged wrapping chips with bright colored LED dots on every single chip (`• ChatGPT 149ms`, `• OpenAI API 297ms`), creating visual measles instead of clean scannable hierarchy.
5. **Icon + Text Mixing in Segmented Controls:** Violates Apple's `NSSegmentedControl` rule and creates uneven, noisy tab bars.
6. **Over-Wide Stretched Settings Rows:** `Routing, Apps & DNS` stretches single rows across ~1000px width, forcing the eye to jump from far-left text to far-right switches, and still places an `"Apply All Changes"` purple button at the top despite switches claiming to auto-save.
7. **Monospace Overuse:** Using monospace badges and subtitles on non-code metadata (`process_name: Claude`, `17 services`, `ISP / Residential`) makes screens feel like raw debug logs rather than a consumer-grade Apple product.

---

## 3. Blueprint: Apple-Grade Connection Screen (`Connect`)

Inspired by **macOS Wi-Fi / iCloud Private Relay**, **AirPods Connection Sheet**, and **Mullvad / Proton Quick Connect** — designed around **one calm centerpiece** and **progressive disclosure**.

### 3.1. Layout Structure (Centered `640px` Stage inside Fluid Canvas)
- **Top Unified Toolbar (`52pt`):**
  - Leading: `Connect` (`15pt Semibold`)
  - Center: Mode Segmented Control (text-only): `Safebox Cage` | `System VPN`
  - Trailing: Privacy IP mask icon (`eye.slash`, borderless toolbar item) + `pf` Shield indicator pill (`Kill Switch On` when armed).
- **Hero Connection Card (Clean Elevated Surface `#28282B` / `#FFFFFF`, `14pt` radius, zero colored border):**
  - **Top Status Pill:** Minimal indicator dot + single clear state (`Disconnected`, `Verifying Exit…`, `Protected · 86s lease`, or `Connection Blocked`).
  - **Location & Exit Identity:**
    - Large country flag + `24pt Bold` Location / Workspace Title (e.g., `United States · Frankfurt-Stealth → US Static` or `Claude & Antigravity`).
    - Quiet `13pt` secondary line: Exit IP (`198.•••.•••.42` in `SF Mono`) · `ISP / Residential` · `42 ms`.
  - **Primary Tactile Action:**
    - Clean, authoritative pill button (`Connect` in System Blue `#0A84FF`, or `Disconnect` in calm translucent neutral with subtle red hover / status ring) — **or** clean Apple Hero Switch, paired with a thin circular/linear lease indicator when connected. Zero instructional paragraphs.
  - **Inline Route & Profile Selector Row (Inset divider inside Hero Card):**
    - Two clean macOS pop-up / drill-down rows right beneath the main action:
      1. `Workspace / Route` → Select active Safebox or Node Chain (`Transit Pool → Pinned Exit`) inline.
      2. `Traffic Policy` → `Smart Split` / `Full Tunnel` + `Kernel Kill Switch` compact switch.
- **Contextual Quick Launch Strip (Visible immediately below Hero when Safebox mode is selected):**
  - Clean inset group (`Launch in Isolated Cage`): one horizontal row of tactile macOS action buttons with app icons — `Browser`, `Terminal`, `Claude`, `Cursor`, `Antigravity` (disabled softly when disconnected, instant 1-click launch when Protected).
- **Compact Health Summary Row (Bottom of Connect stage, 3 calm cells inside one inset group):**
  - `Exit Consistency` (`Single IP · 21/21 services`) · `Latency` (`48 ms · 0% loss`) · `DNS & IPv6` (`Encrypted DoH · IPv6 Off`) — clicking any cell opens **Diagnostics**.

---

## 4. Blueprint: Premium Apple-Grade Diagnostics (`Diagnostics`)

Inspired by **Apple Health**, **macOS Network Quality / Wireless Diagnostics**, and **Geekbench 6** — combining the analytical power of `bogdanovmedia.ru/check` ("How Services See You") with calm, editorial precision.

### 4.1. Unified Window Toolbar (`52pt`)
- **Leading:** `Diagnostics`
- **Center:** Text-only `NSSegmentedControl`: `Visibility & Leaks` | `Speed & Stability` | `Hermetic Audit`
- **Trailing:** Compact Target Pop-up (`Host Network` / `Safebox: Claude Pro`) + Secondary `Export` icon button + Single `.prominent` System Blue `Run Check` button. (Plain/Technical toggle sits quietly inside the Findings section header, never cluttering the main toolbar).

### 4.2. Sub-View A: `Visibility & Leaks`
1. **Editorial Summary Header Card (2-Column Asymmetric Split inside a single calm elevated container, no neon borders):**
   - **Left (`220px` Precision Ring Gauge):**
     - Thin (`6pt` stroke) Apple Activity/Health-style SVG circular arc (`#30D158` Green for `90–100`, `#FF9F0A` Orange for `70–89`, `#FF453A` Red for `<70`) framing a `44pt Light/Medium` `SF Pro Display` tabular score (`96`) with `/ 100` in `tertiaryLabelColor`.
   - **Right (Human Verdict & Key Properties Grid):**
     - `17pt Semibold` plain-English verdict headline (e.g., `"All AI services see one consistent US exit"` or `"Traffic splits across 2 different exit addresses"` — **never** `ipv4_ipv6_split`).
     - `13pt` calm explanation + one-line fix banner (if needed, with a direct link button `Fix in DNS Settings →` per HIG `writing`: *"provide a direct link or button, rather than trying to describe its location"*).
     - Clean 4-column property strip separated by `0.5pt` hairlines:
       - `Primary Exit` (`198.•••.•••.42 · US`)
       - `Network Type` (`Residential ISP` / `Datacenter ASN`)
       - `DNS & IPv6` (`Encrypted · IPv6 Off`)
       - `Environment` (`America/New_York · 12 ms`)

2. **Exit Topology — "How Services See You" (Premium Master Cards + Clean Table):**
   - Section Header: `How Services See You` (`15pt Semibold`) + subtle view switch (`Grouped by Exit` | `All 21 Endpoints`).
   - **Grouped Exit Cards (Clean neutral cards, `12pt` radius):**
     - **Card Header:** Country Flag + `16pt Semibold SF Mono` IP (`198.•••.•••.42`) + Human Role Pill (`Primary Tunnel` in subtle green tint, `Secondary Split Exit` in subtle orange tint, or `Direct Local Route` in neutral gray) + right-aligned share counter (`18 of 21`) with a thin `4pt` proportion bar.
     - **Subtitle:** `United States · New York · AT&T Services (AS7018)`.
     - **Service Grid (Replacing messy dot-chips):** A clean 3-column aligned mini-list inside the card where each service row has: Service Name (`13ptMedium`, e.g., `Claude`, `ChatGPT`, `Gemini`) on the left and quiet tabular latency (`142 ms` in `tertiaryLabelColor`, or an explicit `Blocked` pill if geo-blocked) on the right. Clean services don't need 18 redundant glowing green dots; **only anomalies/warnings get a colored indicator**, making actual problems pop in 0.2 seconds!

3. **Diagnostic Checks List (Apple Settings Inset Group, not heavy 2-column boxes):**
   - Header: `Checks` + `Summary / Technical` segmented pill.
   - Single crisp inset list where failed/warning checks sort to the top with a subtle orange/red SF-style icon, concise title, 1-line explanation, and inline action button; passed checks sit cleanly below with a quiet green checkmark and `Passed` label.

### 4.3. Sub-View B: `Speed & Stability` (Swift Charts Discipline)
1. **Chart Card Lead with Summary Sentence (`charts`: *"Summarize the main message of your chart"*):**
   - Headline: `48 ms median latency · No packet loss` (`17pt Semibold`), subtitle `±4.2 ms jitter across 32 HTTP/2 probes`.
   - **Swift Charts-Style Plot Area:** Full-width clean plot with 3 horizontal dashed reference gridlines (`0 ms`, `100 ms`, `250 ms` labeled on the trailing edge per HIG `charts`), smooth rounded vertical `BarMark`s in calm System Blue / Green (with Orange/Red only on spikes or drops), and full-area pointer scrubbing readout.
2. **4 Equal Metric Tiles:** `Latency (Median / P95)`, `Jitter & Loss`, `Throughput (Down / Up Mbps)`, `Post-Quantum TLS & Streaming` (`ML-KEM Passed` / `ClientHello Split Recommended`).
3. **Handshake Waterfall Card:** Clean proportional stacked bar (`DNS`, `TCP`, `TLS 1.3`, `First Byte`) with `2px` gaps between segments (`charts`: *"adding separators between contiguous areas of color"*) and aligned legend values below.

### 4.4. Sub-View C: `Hermetic Audit` (11-Vector `vault-safety/1`)
- Renders like **macOS Security & Integrity Verification**: calm progress header (`11 of 11 Security Vectors Verified · 410 ms`), followed by a single clean inset grouped list of the 11 vectors with status glyph, clear human title, technical evidence subtitle, and right-aligned duration.

---

## 5. Remaining Screens Alignment (Apple Consistency Rules)

- **Sidebar Navigation (5 Clean Top-Level Destinations):**
  1. `Connect` (Hero connection + active workspace quick launch)
  2. `Diagnostics` (Visibility & Leaks, Speed & Stability, 11-Vector Audit)
  3. `Safeboxes` (Per-account isolated workspaces & CLI account bindings, constrained `720px` width)
  4. `Nodes` (Master–Detail or clean Source Switcher + searchable sortable macOS bordered table with alternating rows per `lists-and-tables`)
  5. `Network & Tools` (Clean macOS Tab View for `Routing & Apps`, `Encrypted DNS`, `Kill Switch`, and `VPS & Privacy` — constrained to `700px` centered inset groups so labels and switches sit at natural desktop reading distance, with zero redundant "Apply" buttons on instant-save switches).
