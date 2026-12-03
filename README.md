# NetShield DNS

**Real-Time Network-Wide DNS Sinkhole, Per-Device Policy Controller, Latency-Monitored Upstream Router & Live Packet Inspector**  
*Semester V Data Communication & Computer Networks (DCCN) Laboratory Project*

NetShield DNS runs directly on a Windows 11 (or Linux) laptop with zero external hardware and zero frontend build steps. It intercepts UDP/TCP DNS queries on port `53`, manually unpacks the 12-byte RFC 1035 DNS header (`struct`), enforces whitelist/blocklist/CIDR per-device policies, caches responses with decremented TTLs, routes uncached queries to the lowest-RTT healthy upstream (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) with automatic failover, and streams every packet live over WebSockets to an AdGuard Home-inspired dark dashboard.

---

## 1. Setup & Installation

**Requirements:** Python `3.11+` (tested on Python `3.13`). No Node.js, npm, Docker, or external DNS daemons required.

### Windows PowerShell
```powershell
git clone https://github.com/RakshamDessai/DCCN-Project.git
cd DCCN-Project

# Using venv
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Or using uv (faster)
uv venv --python 3.13 .venv
uv pip install -r requirements.txt
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 2. How to Run

### Option A: Local Testing (No Administrator Privileges Required)
Windows 11 often reserves UDP port `5353` for mDNS, so use `--dns-port 5354` for unprivileged local testing:

```powershell
.venv\Scripts\python.exe run.py --dns-port 5354 --web-port 8080 --block-port 8081
```

- **Web Dashboard:** [http://localhost:8080](http://localhost:8080)
- **HTTP Block Page:** [http://localhost:8081](http://localhost:8081)
- **Automated Verification & Latency Benchmark (12 checks):**
  ```powershell
  .venv\Scripts\python.exe tests\test_smoke.py
  ```

### Option B: Live Wi-Fi Hotspot Demo (Port 53 & Port 80 — Admin Required)
Run PowerShell **as Administrator**:

```powershell
.venv\Scripts\python.exe run.py
```

> **Windows 11 Hotspot Tip:** Windows Mobile Hotspot's `SharedAccess` (ICS) service binds UDP port `53` once started. If you encounter `WinError 10048` on port `53`, start `python run.py` **before** toggling Mobile Hotspot ON, or check `netstat -ano | findstr :53`.

---

## 3. Step-by-Step Live Demo Guide (Laptop + Android Phone)

### Pre-Demo Checklist
1. **Open Windows Defender Firewall Ports** (one-time setup in Admin PowerShell):
   ```powershell
   New-NetFirewallRule -DisplayName "NetShield DNS UDP 53" -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow
   New-NetFirewallRule -DisplayName "NetShield DNS TCP 53" -Direction Inbound -Protocol TCP -LocalPort 53 -Action Allow
   New-NetFirewallRule -DisplayName "NetShield Web UI 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
   New-NetFirewallRule -DisplayName "NetShield Block Page 80" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow
   ```
2. **Start NetShield DNS** as Administrator (`python run.py`) and open [http://localhost:8080](http://localhost:8080).
3. **Enable Windows Mobile Hotspot** (*Settings -> Network & internet -> Mobile hotspot*; default gateway IP is `192.168.137.1`, confirm with `ipconfig`).
4. **Configure the Android Smartphone:**
   - Connect to the laptop's Mobile Hotspot Wi-Fi.
   - Set **Settings -> Network & internet -> Private DNS** to **Off** (prevents DNS-over-TLS on port `853` from bypassing port `53`).
   - Edit the hotspot Wi-Fi network -> **Advanced -> IP settings -> Static**:
     - Keep the assigned IP (`192.168.137.x`) and Gateway (`192.168.137.1`).
     - Set **DNS 1** = `192.168.137.1` and **DNS 2** = `192.168.137.1` (do not leave `8.8.8.8` as DNS 2).
   - *(Optional)* Disable "Secure DNS / Use DNS-over-HTTPS" in Chrome on the phone.

### 5-Minute Demo Walkthrough
1. **Real-Time Ad-Blocking Toggle:**
   - Flip **Protection Active** **OFF** in the dashboard header -> load an ad-heavy page on the phone -> ads appear.
   - Flip **Protection Active** **ON** -> reload -> tracker/ad requests (`doubleclick.net`, `googlesyndication.com`) sinkhole to `0.0.0.0`, ads disappear, and KPIs/charts spike live over `/ws/live`.
2. **Per-Device CIDR Policy & HTTP Block Page:**
   - Open **Devices & Policies** -> click **Discover Devices (`arp -a`)** -> select the phone's IP (`/32`).
   - Enable **Social** and **Block Page** only for the phone.
   - Open `http://instagram.com` on the phone -> NetShield serves the **"Blocked by NetShield DNS"** HTML page from port `80` while other devices remain unaffected.
3. **Live Packet Dissector vs. Wireshark:**
   - Open Wireshark on the hotspot adapter with filter `udp.port == 53 || dns`.
   - Open **Live Query Log**, click **Pause** if traffic is busy, and click **Inspect** on any row to compare the Transaction ID, 12-byte RFC 1035 flags, Question/Answer RRs, and Wireshark-formatted `Offset | Hex | ASCII` dump side-by-side.
4. **TTL Cache Hit & Dynamic Upstream Failover:**
   - Run two lookups from PowerShell against the server:
     ```powershell
     nslookup doubleclick.net 192.168.137.1
     nslookup wikipedia.org 192.168.137.1
     nslookup wikipedia.org 192.168.137.1
     ```
     Show `0.0.0.0` sinkholing, upstream latency (~15–40 ms) on the first query, and `<3 ms` **CACHED** resolution with decremented TTL on the second query.
   - On **Overview -> Upstream Resolver Routing**, click **Simulate Failure** on the `ACTIVE` node (`1.1.1.1` / `8.8.8.8`) to demonstrate instant convergence to the next lowest-RTT healthy resolver.
5. **TCP/IP Network Diagnostics:**
   - Open **Diagnostics** and run `nslookup`, `ping`, and `Scan ARP (arp -a)` directly from the console.

### Offline / Backup Demo Mode
If college Wi-Fi or hotspot client isolation interferes:
```powershell
.venv\Scripts\python.exe run.py --dns-port 5354 --web-port 8080 --block-port 8081
.venv\Scripts\python.exe tests\test_smoke.py
```
*(Note: Windows `nslookup.exe` always queries port `53`; use `tests\test_smoke.py` when testing on port `5354`.)*

---

## 4. Project Structure

```text
├── run.py                  # Single entrypoint (DNS + UpstreamRouter + BlockPage + FastAPI)
├── requirements.txt        # dnslib, fastapi, uvicorn[standard], websockets
├── netshield/
│   ├── config.py           # Ports, upstream list, TTL config, hotspot IP detection
│   ├── packet_parser.py    # Manual 12-byte struct header unpacking, CRC32, hex dump
│   ├── filter_engine.py    # O(labels) suffix matcher, whitelist, aggressive & CIDR policies
│   ├── cache.py            # Thread-safe LRU + TTL cache with decremented RR TTLs
│   ├── upstream_router.py  # RTT probing (1.1.1.1, 8.8.8.8, 9.9.9.9) & auto-failover
│   ├── dns_server.py       # Raw AF_INET UDP + TCP fallback DNS listener
│   ├── block_page.py       # Lightweight port-80 HTTP block page server
│   ├── diagnostics.py      # Sanitized shell=False wrappers for arp -a, nslookup, ping
│   ├── database.py         # SQLite persistence (query_logs, device_policies, custom_rules)
│   └── web_api.py          # FastAPI REST endpoints & /ws/live WebSocket broadcaster
├── static/                 # Static HTML5 + Tailwind CDN + Chart.js CDN + Vanilla JS UI
├── data/                   # blocklist.txt (79,257 domains), whitelist.txt, social_block.txt
├── tests/test_smoke.py     # 12-check automated verification & latency benchmark suite
├── ARCHITECTURE.md         # System diagram, WebSocket/SQLite schemas & DCCN Expt mapping
├── DESIGN.md               # Visual design system & component tokens
└── DEMO_AND_VIVA.md        # Detailed viva runbook & top 10 viva Q&As
```

---

## 5. Additional Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) — System architecture, JSON/SQLite schemas, and DCCN Lab Experiment mapping (Expts 8–18).
- [DESIGN.md](DESIGN.md) — UI/UX design system and tokens.
- [DEMO_AND_VIVA.md](DEMO_AND_VIVA.md) — Full viva checklist and top 10 viva questions & answers.
