# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary Operators (Lab Team & Local Admins):** Computer engineering students (Semester V DCCN Lab, Goa College of Engineering) and everyday laptop/LAN users running NetShield DNS on Windows 11 (Mobile Hotspot) or Linux to block ads/trackers and manage local client policies.
- **Secondary Evaluators & Connected Clients:** Lab examiners/faculty evaluating live protocol behavior during the 5-minute viva demo, plus smartphones/laptops connected to the hotspot whose DNS traffic is filtered in real time.

## Product Purpose

NetShield DNS is a network-wide DNS sinkhole, per-device/CIDR policy controller, latency-monitored upstream router, and live DNS packet inspector. Success means blocking advertising, tracking, and policy-restricted domains across all connected devices with zero client software, demonstrating sub-2 ms TTL cache hits and live upstream failover convergence, and exposing raw 12-byte DNS headers and wire hex dumps side-by-side with Wireshark.

## Positioning

Unlike browser-only ad-block extensions (which miss native mobile apps and OS telemetry) or dedicated hardware appliances like Pi-hole on a Raspberry Pi, NetShield DNS runs from a single Python 3.11+ command directly on a Windows 11/Linux laptop hotspot with raw `socket` + `struct` packet dissection, dynamic RTT failover routing, and a zero-build web console.

## Operating Context

- **Live Demo Environment:** Windows 11 laptop hosting Mobile Hotspot (`192.168.137.1`) with Android smartphone clients (Private DNS Off, Static DNS set to `192.168.137.1`) alongside Wireshark (`udp.port == 53 || dns`).
- **Fallback / Local Testing Environment:** Single-machine verification on unprivileged ports (`--dns-port 5354 --web-port 8080 --block-port 8081`) and automated suite `python tests/test_smoke.py`.
- **Supporting Reference Docs:** `AGENTS.md`, `ARCHITECTURE.md`, `DESIGN.md`, and `DEMO_AND_VIVA.md`.

## Capabilities and Constraints

- **Zero-Build Static Web Stack:** Static HTML5 + Tailwind CSS (CDN) + Chart.js (CDN) + Vanilla JS served directly by FastAPI (`static/index.html`, `static/app.js`, `static/styles.css`). No Node.js, npm, webpack, Vite, Docker, or Debian-only tools (`dnsmasq`, `lighttpd`, `apt`).
- **Raw Socket & Header Layer:** Python 3.11+ UDP/TCP port 53 server (`netshield/dns_server.py`) with manual 12-byte header unpacking via `struct.unpack("!HHHHHH", ...)` (`netshield/packet_parser.py`).
- **Core Features:** O(labels) domain sinkhole (`0.0.0.0` / `::`), whitelist precedence, toggleable social media profile, aggressive keyword mode, `ipaddress.ip_network` longest-prefix CIDR per-device policies, thread-safe TTL cache, RTT-based upstream failover (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), sanitized diagnostics (`arp -a`, `nslookup`, `ping`), optional port-80 HTML block page, SQLite persistence (`data/netshield.db`), and live `/ws/live` WebSocket streaming.
- **Offline / Zero-Hardware Readiness:** Must operate on a single laptop hotspot or locally offline without external hardware.

## Brand Commitments

- **Product Name:** NetShield DNS.
- **Visual Identity Commitment (Confirmed):** Preserve the AdGuard Home-inspired dark slate security-console identity (`DESIGN.md`) and clean, zero-clutter operational layout.

## Evidence on Hand

- **Real Blocklists & Profiles:** `data/blocklist.txt` (79,257 domains sourced from `dns_hole` + curated ad/tracker domains), `data/whitelist.txt`, and `data/social_block.txt`.
- **Automated Verification & Benchmarks:** `tests/test_smoke.py` (12 end-to-end checks verifying upstream resolution, `0.0.0.0` sinkholing, sub-2 ms TTL cache hits, malformed `FORMERR` resilience, CIDR policies, failover, diagnostics sanitization, HTTP block page, and `/ws/live`).
- **Do Not Fabricate:** Do not invent customer quotes, production deployment claims, or external telemetry benchmarks beyond measured local runs.

## Product Principles

1. **Protocol Transparency First:** Surface real wire-level behavior (12-byte header bit-fields, hex dumps, TTL decrements, RTT link costs) clearly for live demo and viva inspection.
2. **Zero-Friction Single-Command Operation:** Everything starts from `python run.py` with graceful fallbacks for port privileges and zero frontend build tooling.
3. **Instantaneous Feedback:** Dashboard KPIs, charts, query logs, and failover states reflect live network events over WebSockets without manual page refreshes.
4. **Legibility Under Projection & Daily Use:** Prioritize scanability, high-contrast status differentiation, and predictable control placement over decorative clutter.

## Accessibility & Inclusion

- High-contrast dark-mode legibility (targeting WCAG AA contrast) suitable for overhead lab projection as well as desktop administration.
