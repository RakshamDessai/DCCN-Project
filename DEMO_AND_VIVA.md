# DEMO_AND_VIVA.md — Live DCCN Demo Runbook & Viva Guide

## 1. Pre-Demo Setup Checklist (Windows 11 Laptop + Android Phone)

1. **Enable Windows Mobile Hotspot:**
   - Open *Settings -> Network & internet -> Mobile hotspot*.
   - Turn **Mobile hotspot** ON (2.4 GHz or 5 GHz). Note the SSID and password.
   - Windows assigns the hotspot gateway IP **`192.168.137.1`** by default (verify with `ipconfig` under `Local Area Connection*`).
2. **Open Windows Defender Firewall Ports (one-time setup in Admin PowerShell):**
   ```powershell
   New-NetFirewallRule -DisplayName "NetShield DNS UDP 53" -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow
   New-NetFirewallRule -DisplayName "NetShield DNS TCP 53" -Direction Inbound -Protocol TCP -LocalPort 53 -Action Allow
   New-NetFirewallRule -DisplayName "NetShield Web UI 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
   New-NetFirewallRule -DisplayName "NetShield Block Page 80" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow
   ```
   *(Note: Windows Mobile Hotspot's `SharedAccess`/ICS service binds UDP port 53 on `0.0.0.0` once started. If you see `WinError 10048` on port 53, either start `python run.py` before enabling Mobile Hotspot, or stop/restart conflicting local DNS services; for unprivileged local testing, use `--dns-port 5354` since Windows mDNS often holds UDP 5353.)*
3. **Start NetShield DNS as Administrator:**
   ```powershell
   cd C:\Users\Vibhav\Documents\Projects\DCCN-Project
   .venv\Scripts\Activate.ps1
   python run.py
   ```
   Open `http://localhost:8080` in your browser.
4. **Configure Android Smartphone:**
   - Connect Android phone to the Windows Mobile Hotspot Wi-Fi.
   - **CRITICAL:** Go to *Settings -> Network & internet -> Private DNS* and set it to **Off** (otherwise Android uses DNS-over-TLS on port 853 and bypasses port 53).
   - Open the Wi-Fi network settings -> *Edit -> Advanced -> IP settings* -> **Static**:
     - Keep the assigned IP (e.g., `192.168.137.x`), Gateway `192.168.137.1`
     - Set **DNS 1** to `192.168.137.1` and **DNS 2** to `192.168.137.1` (do NOT leave `8.8.8.8` as DNS 2!).
   - Also disable browser "Secure DNS / Use DNS-over-HTTPS" in Chrome if enabled.

---

## 2. 5-Minute Live Demo Script

- **Minute 1 — Before & After Ad-Blocking:**
  - Flip the dashboard's **"Protection Active"** switch **OFF**.
  - On the phone, open an ad-heavy site (e.g., a news/test page like `speedtest.net` or `cricbuzz.com`) — ads load normally.
  - Flip **"Protection Active"** **ON**, clear/reload the page on the phone -> banner/tracker requests hit `doubleclick.net` / `googlesyndication.com`, ads vanish, and the dashboard KPI strip & live chart spike in real time.
- **Minute 2 — Per-Device Policy & Custom HTTP Block Page:**
  - Open **Connected Devices & Policies**, click **Discover Devices** (runs `arp -a`), locate the Android phone's IP.
  - Enable **Social Media Block** and **Custom Block Page** ONLY for the phone.
  - Visit `http://instagram.com` (or `http://tiktok.com`) on the phone -> NetShield returns the laptop's IP and port 80 serves the **"Blocked by NetShield DNS"** HTML page, while the laptop itself can still resolve it normally.
- **Minute 3 — Live Packet Dissector vs. Wireshark:**
  - Open Wireshark on the hotspot interface with display filter `udp.port == 53 || dns`.
  - Click any row in the dashboard **Live Query Log** to open the **Raw Packet Dissector Modal**.
  - Compare the Transaction ID, `QR/RD/RA/RCODE` flags, and hex bytes side-by-side with Wireshark.
- **Minute 4 — TTL Cache Hit & Dynamic Upstream Failover:**
  - Run in PowerShell:
    ```powershell
    nslookup doubleclick.net 192.168.137.1
    nslookup wikipedia.org 192.168.137.1
    nslookup wikipedia.org 192.168.137.1
    ```
  - Point out `0.0.0.0` for `doubleclick.net`, upstream latency (~20–50 ms) on the first `wikipedia.org` query, and `<1 ms` **CACHED** latency with decremented TTL on the second query.
  - In **Overview**, click **"Simulate Primary Failure"** on the active upstream (`1.1.1.1` / `8.8.8.8`) and show immediate failover convergence to the next lowest-RTT healthy resolver.
- **Minute 5 — Network Diagnostics Tab:**
  - Switch to **Network Diagnostics** and run `arp -a`, `nslookup`, and `ping` directly from the web console.

---

## 3. Emergency Backup Plan (Zero-Network / Wi-Fi Issues)

If the college Wi-Fi/hotspot environment blocks client isolation or ICS binds port 53:
1. Run NetShield locally on an unprivileged port (use `5354` on Windows if mDNS holds `5353`):
   ```powershell
   python run.py --dns-port 5354 --web-port 8080 --block-port 8081
   ```
2. Run the automated verification & benchmark script (which tests UDP/TCP queries, cache hits, and malformed packets directly):
   ```powershell
   python tests/test_smoke.py
   ```
3. Watch the live dashboard at `http://localhost:8080` as queries stream in (note: Windows `nslookup.exe` always targets port 53, so use `tests/test_smoke.py` when testing on port `5354`, or `nslookup <domain> 127.0.0.1` when running as Admin on port `53`).
4. Keep a pre-captured Wireshark `.pcapng` of `192.168.137.x` DNS/HTTP block-page traffic ready to open as proof of smartphone testing.

---

## 4. Top 10 Likely Viva Questions & Crisp Answers

1. **Why does DNS primarily use UDP port 53 instead of TCP?**
   UDP avoids the 3-way handshake overhead for small single-packet request/response lookups (<= 512 bytes), minimizing latency. TCP port 53 is used as a fallback when a response exceeds 512 bytes and sets the `TC` (Truncated) flag, or for zone transfers.
2. **What is the Transaction ID in the 12-byte DNS header?**
   It is a 16-bit identifier (`struct.unpack("!H", ...)` at bytes 0–1) generated by the client and echoed verbatim by the server so concurrent UDP queries can be matched to their replies.
3. **Why sinkhole blocked domains to `0.0.0.0` instead of `NXDOMAIN` or `127.0.0.1`?**
   `0.0.0.0` (the unspecified IPv4 address) fails immediately at the client socket layer (`ECONNREFUSED` / non-routable) without waiting for timeouts or accidentally hitting a service listening on the client's own `127.0.0.1` loopback.
4. **How does your TTL cache stay RFC-compliant?**
   Each cached entry stores `expires_at = time.monotonic() + min_rr_ttl`. On a cache hit, we rewrite the Transaction ID to match the new client query and decrement each Answer RR's TTL to `max(1, int(expires_at - now))` so clients never cache stale records past the original upstream expiry.
5. **How does CIDR subnet matching work in `filter_engine.py`?**
   Using Python's `ipaddress.ip_network(strict=False)`, we evaluate client IPs against configured policies and pick the most specific matching prefix (longest `prefixlen`, e.g. `/32` device IP overrides `/24` hotspot subnet).
6. **Why does HTTPS block pages fail or show certificate warnings compared to HTTP?**
   HTTPS validates a TLS certificate signed for the requested domain (e.g., `instagram.com`). Since our local block page server cannot forge a trusted CA certificate for external domains, HTTP requests show the custom block page cleanly while HTTPS/ad connections fail cleanly at `0.0.0.0` or TLS handshake.
7. **How can clients bypass a port 53 DNS sinkhole, and how did you prevent it in the demo?**
   Modern phones and browsers use DoT (DNS-over-TLS, port 853) or DoH (DNS-over-HTTPS, port 443) or hardcoded fallback DNS (`8.8.8.8`). During the demo, we disable Android Private DNS and set both DNS1 and DNS2 to the laptop's IP.
8. **How does your upstream router model DCCN dynamic routing?**
   It treats `1.1.1.1`, `8.8.8.8`, and `9.9.9.9` as candidate next-hop gateways, periodically probes them with lightweight DNS queries to measure RTT (`ms`) as link cost, and converges to the lowest-cost healthy upstream automatically on link failure.
9. **What happens if a malformed or truncated packet arrives on UDP port 53?**
   `packet_parser.py` checks minimum 12-byte header length, question section bounds, and label pointer limits before parsing. Malformed frames are safely logged with their hex dump and either dropped or answered with `RCODE=1 (FORMERR)` without crashing the server thread.
10. **What is the time complexity of your domain blocklist lookup?**
    O(L) where L is the number of domain labels (typically 2–5), independent of the ~80,000-domain blocklist size, because we walk suffixes right-to-left against a Python `set` hash table.
