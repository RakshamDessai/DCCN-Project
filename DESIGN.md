---
name: NetShield DNS
description: AdGuard Home-inspired dark security console for real-time DNS sinkholing, per-device CIDR policies, RTT failover routing, and raw RFC 1035 packet dissection.
colors:
  canvas: "#0f172a"
  surface: "#1e293b"
  surface-elevated: "#273549"
  surface-deep: "#020617"
  border: "#334155"
  text-primary: "#f1f5f9"
  text-secondary: "#cbd5e1"
  accent-sky: "#38bdf8"
  action-primary: "#0369a1"
  action-primary-hover: "#0284c7"
  status-healthy: "#10b981"
  status-healthy-action: "#047857"
  status-blocked: "#f43f5e"
  status-warning: "#f59e0b"
typography:
  display:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  headline:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "0em"
  title:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"
    fontSize: "1rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0em"
  body:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
  label:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0.06em"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, Liberation Mono, Courier New, monospace"
    fontSize: "0.75rem"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
rounded:
  sm: "6px"
  md: "8px"
  lg: "12px"
  xl: "16px"
  pill: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  "2xl": "24px"
components:
  button-primary:
    backgroundColor: "{colors.action-primary}"
    textColor: "#ffffff"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "8px 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "{colors.action-primary-hover}"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.text-primary}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
    height: "38px"
  button-recovery:
    backgroundColor: "{colors.status-healthy-action}"
    textColor: "#ffffff"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
    height: "40px"
  card-panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.text-primary}"
    rounded: "{rounded.lg}"
    padding: "20px"
  input-field:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.text-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "8px 12px"
    height: "40px"
  tab-active:
    backgroundColor: "rgba(56, 189, 248, 0.14)"
    textColor: "#7dd3fc"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "8px 16px"
    height: "40px"
  status-badge:
    backgroundColor: "rgba(244, 63, 94, 0.15)"
    textColor: "#fecdd3"
    typography: "{typography.mono}"
    rounded: "4px"
    padding: "2px 8px"
---

# Design System: NetShield DNS

## Overview

**Creative North Star: "The Packet-First Telemetry Console"**

NetShield DNS is an AdGuard Home-inspired dark security workbench engineered for live network administration and Semester V DCCN lab demonstrations. Every surface prioritizes immediate operational scanability—putting real-time DNS filtering metrics, RTT-based upstream routing, per-device CIDR policies, and wire-level RFC 1035 packet dissection in front of the operator with zero build tooling or decorative clutter.

Instead of mimicking a marketing SaaS dashboard with heavy drop shadows or stacked cards, the console relies on disciplined flat slate layers separated by crisp `1px` hairlines (`gap-px` grids and divider rows). Semantic status hues carry strict protocol meaning so operators and evaluators on a classroom projector can distinguish upstream resolution, TTL cache hits, `0.0.0.0` sinkholes, and failover states at a glance.

**Key Characteristics:**
- Zero-build static architecture (`static/index.html`, `static/styles.css`, `static/app.js`) served directly by FastAPI with offline zero-specificity `:where(...)` CSS fallbacks and inline chart fallbacks when external CDNs are unreachable.
- Flat hairline-layered slate surfaces (`#0f172a` canvas, `#1e293b` panels, `#020617` wire wells) with elevation shadows reserved strictly for floating modals and toast alerts.
- Strict WCAG AA projection legibility (`>=4.5:1` body/button contrast, `tabular-nums` alignment across all counters and latencies, and geometric non-color cues alongside semantic colors).

## Colors

The palette pairs cool midnight-slate neutrals with four disciplined protocol accents so neutral surfaces recede while live traffic states speak clearly.

### Primary
- **Deep Cerulean Action** (`#0369a1`, hover `#0284c7`): Owns primary form submissions (`Save Policy`, `Add Rule`, `nslookup`) and the HTTP Block Page CTA (`5.9:1` AA contrast with `#ffffff`).
- **Telemetry Cyan-Sky** (`#38bdf8`): Owns active tab borders, `:focus-visible` outlines (`2px` solid), RTT latency readouts, `ALLOWED` upstream status, and RFC 1035 header values.

### Secondary
- **Protected Emerald** (`#10b981`, action `#047857`): Owns healthy/protected states (`Protection Active`, `ACTIVE` upstream node, `CACHED` hits, `Resume Protection`, `Restore`, `ping`).
- **Sinkhole Rose** (`#f43f5e`): Owns blocked/sinkholed queries (`0.0.0.0`), Top Blocked bar tracks, `SIMULATED DOWN` / `UNREACHABLE` upstream states, and destructive `Clear` / `Delete` / `Remove` actions.
- **Failover Amber** (`#f59e0b`): Reserved strictly for warning states (`Protection Paused` banner, `BLOCK_PAGE` redirects, inactive port-80 notice, and `Simulate Failure` demo triggers).

### Neutral
- **Midnight Slate Canvas** (`#0f172a`): Base page background, form input wells, and the HTTP Block Page canvas.
- **Console Slate Surface** (`#1e293b`): Primary panel containers, KPI telemetry cells, and inactive header controls (`rgba(30, 41, 59, 0.9)`).
- **Obsidian Wire Well** (`#020617`): Table headers, diagnostic terminal output (`#diag-output`), Packet Dissector header cells, and raw hex dump wells.
- **Hairline Slate Border** (`#334155`): `1px` container borders, `gap-px` telemetry dividers, and custom scrollbar thumbs.
- **Crisp Slate White** (`#f1f5f9`) & **Projection Muted Slate** (`#cbd5e1`): Primary foreground copy and high-contrast secondary metadata tuned to avoid dark-mode halation while staying legible at projection distance.

### Named Rules
**The Non-Color Cue Rule.** Color never stands alone: `Blocked Queries` pairs Sinkhole Rose with a dashed chart stroke and triangle point markers, `CACHED` and `BLOCK_PAGE` badges pair hue with dashed borders and rotated square/diamond glyphs, and `ACTIVE`/`DOWN` upstream nodes pair semantic dots with explicit uppercase pills.

**The AA Button Floor Rule.** White text on solid primary or recovery buttons always uses `#0369a1` (`action-primary`) or `#047857` (`status-healthy-action`)—never lighter midtones whose contrast drops below `4.5:1`.

## Typography

**Display & Body Font:** `ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif` (offline zero-latency system stack matching Windows 11 `Segoe UI` and Android `Roboto`).
**Mono / Protocol Font:** `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace` with `font-variant-numeric: tabular-nums`.

**Character:** System sans-serif provides crisp geometric scanability for UI controls and headings, while tabular monospace anchors every IP address, CIDR mask, domain name, latency millisecond reading, and raw byte offset so live WebSocket ticks never jitter horizontally.

### Hierarchy
- **Display (`h1` & KPI Figures)** (`700`, `1.5rem` / `24px`, `1.25` line-height, `-0.015em` tracking on `h1`): Console brand title (`NetShield DNS`), Overview KPI metrics, Blocklists summary counts, and Block Page heading.
- **Headline (`h2`)** (`600`, `1.125rem` / `18px`, `1.35` line-height, `text-wrap: balance`): Section and panel titles (`Real-Time DNS Traffic`, `Upstream Resolver Routing`, `Device & CIDR Policies`, `Blocklists & Domain Overrides`, `TCP/IP Network Diagnostics`).
- **Title (`h3`)** (`600`, `1rem` / `16px` in modal `#modal-title`; `0.875rem` / `14px` uppercase `0.06em` tracking on sub-panels like `Custom Rules` and `ARP Discovered Neighbors`).
- **Body & UI Controls** (`400`–`500`, `0.875rem`–`1rem` / `14px`–`16px`, `1.5` line-height; `1.625` line-height and `65ch` max-width on `.ns-prose` banners and setup instructions).
- **Label & `<thead>`** (`500`–`600`, `0.75rem` / `12px`, `1.4` line-height, `0.06em` uppercase tracking): KPI headers, table column headers, and RFC 1035 field labels. No text drops below `12px`.
- **Mono / Hex & Terminal** (`400`, `0.75rem`–`0.8125rem` / `12px`–`13px`, `1.6` line-height, `tabular-nums`): Wireshark hex dumps, diagnostic `<pre>` output, and query log cells.

### Named Rules
**The Tabular Lock Rule.** Every live counter, timestamp, latency (`ms`), RTT figure, and byte offset uses `tabular-nums` so streaming updates never shift column edges.

## Layout

- **Container & Rhythm:** Centered `1280px` (`max-w-7xl`) canvas with `16px`–`24px` (`px-4 sm:px-6 py-5 sm:py-6`) outer padding and `20px`–`24px` (`space-y-5` / `space-y-6`) vertical cadence across sections.
- **Header & Persistent Telemetry:** Sticky header on `sm+` (`640px+`) only so `390px` mobile viewports retain full scroll space; collapsible **Hotspot Guide** and **Protection Paused** alert sit inside `<main>` rather than expanding sticky chrome. Below `<header>`, a unified `gap-px` hairline KPI strip switches cleanly from `2x2` (`grid-cols-2`) on mobile to `4x1` (`lg:grid-cols-4`) on desktop, followed by a horizontally scrollable WAI-ARIA tab bar (`.ns-tablist`).
- **Tab Topologies:**
  - **Overview:** Asymmetric `2:1` row (`lg:col-span-2` **Real-Time DNS Traffic** line chart + `1` col **Resolution Breakdown** doughnut, fixed `256px` / `h-64` chart wells) above a `1:1` `items-start` row (**Top Blocked Domains** + **Upstream Resolver Routing**).
  - **Live Query Log:** Filter/search bar (`/` shortcut) paired with right-aligned stream controls (`Pause`, two-step `Clear`) above an 8-column horizontally scrollable table (`120` rendered rows, `250` buffered).
  - **Devices & Policies:** Proportional `12`-column policy form (`5 / 4 / 3` cols at `md+`) with inline `Discover Devices (arp -a)` drawer directly inside the editor card, above a sticky-header scrollable (`max-h-[540px]`) policy toggle matrix.
  - **Blocklists & Rules:** Header + `Reload Lists` directly paired with the `gap-px` `2x2` / `4x1` list-counts strip and domain rule form, above a filterable custom rules table.
  - **Diagnostics:** Target-bound `nslookup` / `ping` group separated by a vertical border divider (`lg:border-l`) from `Scan ARP (arp -a)`, above a color-coded monospace output well (`min-h-[240px]`).

## Elevation & Depth

Surfaces are **flat by default**. Depth between the `#0f172a` canvas, `#1e293b` operational panels, and `#020617` wire wells is conveyed through stepped slate luminance and crisp `1px solid #334155` borders rather than ambient card shadows. Shadows appear exclusively on transient floating layers above the console (`#packet-modal` at `z-50` and `#toast-region` at `z-[60]`).

### Shadow Vocabulary
- **Floating Modal (`box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.55)`):** Separates the Packet Dissector Modal and HTTP Block Page card over the dimmed backdrop.
- **Toast Notification (`box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.45)`):** Elevates live status and confirmation toasts above both `<main>` and `#packet-modal`.

### Named Rules
**The No-Nested-Cards Rule.** Containers never nest rounded bordered cards inside rounded bordered cards: multi-item groups inside a panel use `gap-px` hairline grids (`#kpi-strip`, `#list-counts-grid`, modal summary & 12-byte header grids) or `divide-y` list rows (`#upstream-cards`).

## Shapes

- **Panel & Modal Radii:** `12px` (`rounded-xl`) on primary cards, telemetry strips, banners, and `<pre>` wells; `16px` (`rounded-2xl`) on `#packet-modal` and the Block Page card.
- **Control & Input Radii:** `8px` (`rounded-lg`) on buttons, inputs, selects, and navigation tabs (`40px` minimum height on primary controls, `36px`–`38px` on compact table actions, `44px × 40px` hit wrappers on policy checkboxes).
- **Badge & Pill Geometry:** `9999px` (`rounded-full`) reserved for `#ws-badge` and the master `Protection Active` switch track; `4px` (`rounded`) rectangular chips with solid or dashed `1px` borders for DNS status and rule badges (`ALLOWED`, `CACHED`, `BLOCKED`, `BLOCK_PAGE`).

## Components

### Buttons
- **Shape:** Gently rounded (`8px`), `min-height: 36px–40px`, `font-weight: 500–600`, `2px` `#38bdf8` `:focus-visible` ring with `2px` offset.
- **Primary:** Deep Cerulean (`#0369a1`, hover `#0284c7`) with `#ffffff` text for form submissions (`Save Policy`, `Add Rule`, `nslookup`) and Block Page CTA (`min-height: 44px`).
- **Recovery / Healthy:** Deep Emerald (`#047857`, hover `#059669`) with `#ffffff` text for `Resume Protection`, `Restore`, and `ping`.
- **Secondary / Utility:** Console Slate (`#1e293b` / `#334155`, hover `#475569`) with `#f1f5f9` text for `Hotspot Guide`, `Flush`, `Probe Now`, `Pause`, and `Inspect`.
- **Destructive / Chaos:** Translucent Rose (`rgba(244, 63, 94, 0.2)`, border `rgba(244, 63, 94, 0.4)`, text `#fecdd3`) with two-step inline confirmation (`Confirm?`) on `Clear`, `Flush`, and `Delete Policy`; Amber (`rgba(245, 158, 11, 0.2)`) reserved for `Simulate Failure` on the active upstream node.

### Chips & Status Badges
- **Live WebSocket Pill:** Pill (`9999px`) slate surface with animated `.live-dot` (disabled under `prefers-reduced-motion: reduce`) and `tabular-nums` reconnect count.
- **Action & Rule Badges:** `4px` monospace chips pairing semantic background/border tint with a `6px` geometric dot (`circle` or `rotate-45` diamond) and solid (`ALLOWED`, `BLOCKED`) vs dashed (`CACHED`, `BLOCK_PAGE`) borders.

### Cards & Hairline Strips
- **Standard Panel:** `12px` radius, `#1e293b` surface (`90%`–`95%`), `1px solid #334155`, `20px` padding (`16px` on telemetry cells).
- **Hairline Strip (`gap-px`):** `1px` `#334155` background gap between `#1e293b` or `#020617` cells inside a single `12px` bordered frame—used for KPIs, list counts, modal summary, and the 12-byte header register grid.

### Inputs & Toggle Controls
- **Text / Select Inputs:** `#0f172a` / `#020617` fill, `1px solid #334155`, `8px` radius, `40px` height, explicit `<label>` or `sr-only` label, `#94a3b8`/`#cbd5e1` placeholder/label contrast, and `:focus-visible` sky ring.
- **Master Toggle (`Protection Active`):** Pill switch (`44px × 24px`) with `peer-checked:bg-emerald-600`, `peer-focus-visible:ring-2`, dynamic `"Protection Active"` / `"Protection Paused"` copy, and top warning banner (`#paused-banner`) when paused.

### Navigation
- **WAI-ARIA Tablist:** Horizontal scroll-snap strip (`.ns-tablist`) with roving `tabindex` (`0` / `-1`), Arrow/Home/End keyboard navigation, URL hash persistence (`#overview`..`#diagnostics`), and sky-tinted active pill (`rgba(56, 189, 248, 0.14)` + `rgba(56, 189, 248, 0.55)` border).

### Signature Components: Packet Dissector Modal & HTTP Block Page
- **Packet Dissector Modal (`#packet-modal`):** `z-50` focus-trapped dialog (`Esc` close, focus restoration) structured in a `flex-col max-h-[90vh]` shell with sticky header and independent `#modal-body` scroll. Displays a 4-cell Status/Source/Latency/CRC32 strip, **Quick Actions** (`+ Blacklist`, `+ Whitelist`, `+ Policy`), 8-cell `12-Byte DNS Header` (`struct.unpack "!HHHHHH"`), Question & Answer RRs, and Wireshark-aligned `Offset | Hex | ASCII` Request/Response hex dumps with **Copy Hex**.
- **HTTP Block Page (`netshield/block_page.py`):** Centered `32.5rem` (`520px`) `<main>` card on `#0f172a` displaying `<h1>Blocked by NetShield DNS</h1>`, a rose-bordered `.meta` block (`Host`, `Path`, `Client IP`), and a `44px`-tall `#0369a1` return button to the dashboard.

## Do's and Don'ts

### Do:
- **Do** use `gap-px` hairline grids or `divide-y` rows for grouped metrics and lists so no container nests rounded cards inside rounded cards.
- **Do** pair semantic status colors with geometric markers, dashed/solid borders, or chart dash patterns and `tabular-nums` alignment.
- **Do** maintain `>=4.5:1` contrast on every button and label (`#0369a1` sky action, `#047857` emerald recovery, `#cbd5e1` muted text) and keep all interactive controls keyboard-accessible with `:focus-visible` rings.
- **Do** guard external CDN dependencies (`Chart`) and keep zero-specificity `:where(...)` offline fallbacks intact so the console runs cleanly on an isolated laptop hotspot.

### Don't:
- **Don't** place `Simulate Failure` buttons on standby nodes or execute destructive clears (`Flush`, `Clear`, `Delete Policy`) without inline two-step confirmation.
- **Don't** drop text sizes below `12px` (`0.75rem`) or leave multi-line prose unconstrained past `65ch`.
- **Don't** introduce Node.js, npm, or frontend build steps—all styles and scripts must remain static assets served directly by FastAPI.
- **Don't** render toast regions at equal or lower `z-index` than `#packet-modal` (`z-50`); floating notifications must remain at `z-[60]` above any open dialog.
