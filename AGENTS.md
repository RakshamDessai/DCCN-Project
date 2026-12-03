# AGENTS.md — NetShield DNS Project Guardrails

## 1. Build & Run Commands
```powershell
# Setup (Windows PowerShell with uv or venv)
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run full NetShield DNS (Admin required for UDP/TCP port 53 & HTTP port 80)
python run.py

# Non-admin local testing on unprivileged ports
python run.py --dns-port 5353 --web-port 8080 --block-port 8081

# Milestone 1 standalone DNS server test
python -m netshield.dns_server --dns-port 5353

# Run smoke & latency test suite
python tests/test_smoke.py
```

## 2. Strict Technical Constraints
- **Python 3.11+ only** (modern type hints, `asyncio`, `ipaddress`, `sqlite3`, `struct`).
- **Zero build step:** No Node.js, npm, webpack, Vite, Docker, or Debian-only tools (`dnsmasq`, `lighttpd`, `apt`).
- **Frontend stack:** Static HTML5 + Tailwind CSS CDN + Chart.js CDN + Vanilla JS served directly by FastAPI.
- **Cross-platform:** Windows 11 primary (Mobile Hotspot demo), Linux compatible.
- **Raw Socket & Header Layer:** DNS UDP/TCP listener MUST use raw `socket` (`AF_INET`, `SOCK_DGRAM` / `SOCK_STREAM`), and `packet_parser.py` MUST unpack the 12-byte DNS header manually via `struct.unpack("!HHHHHH", raw_data[:12])` before using `dnslib.DNSRecord.parse()`.

## 3. Code Style & Safety Rules
- **Thread-safe shared state:** Guard cache, policy maps, and upstream router metrics with `threading.RLock()` / `threading.Lock()`.
- **Async bridge:** DNS worker threads push live WebSocket events to the FastAPI event loop via `asyncio.run_coroutine_threadsafe(...)` without blocking UDP packet handling.
- **Resilience:** Never crash the DNS listener on malformed, truncated, or fuzzed UDP/TCP packets; log and drop or return `FORMERR` safely.
- **Command sanitization:** In `diagnostics.py`, NEVER use `shell=True`. Validate hostnames/IPs strictly with regex (`^[A-Za-z0-9.\-:]+$`) and pass argument lists to `subprocess.run()`.
- **Graceful Port Binding:** Detect `PermissionError` / `WinError 10013` on port 53 with actionable Admin instructions; gracefully skip port 80 block-page binding if busy or unprivileged.

## 4. Demo Readiness Rule
- Every feature must work offline or on a single laptop Wi-Fi hotspot (`192.168.137.1`) with zero external hardware (no Raspberry Pi or dedicated router).
