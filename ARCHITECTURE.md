# ARCHITECTURE.md — NetShield DNS System & Schema Contracts

## 1. System Architecture Diagram

```text
+-----------------------------------------------------------------------------+
|  Client Devices (Android Smartphone / Laptop on Windows 11 Mobile Hotspot)  |
|  DNS Server: 192.168.137.1:53 (or 127.0.0.1:5353 for local testing)         |
+--------------------------------------+--------------------------------------+
                                       | UDP / TCP Port 53 (Raw DNS Wire Frame)
                                       v
+-----------------------------------------------------------------------------+
|  1. dns_server.py (Raw socket: AF_INET, SOCK_DGRAM + SOCK_STREAM fallback)  |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|  2. packet_parser.py                                                        |
|     - struct.unpack("!HHHHHH", raw[:12]) -> ID, Flags, QD/AN/NS/AR counts   |
|     - Malformed/truncated frame validation + UDP header length checks       |
|     - Hex dump formatter + dnslib.DNSRecord.parse() for Question/Answer RRs |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|  3. filter_engine.py (Per-Device & CIDR Subnet Policy Engine)               |
|     - ipaddress.ip_network() matches client IP -> device/subnet profile     |
|     - Precedence: Whitelist > Custom Block/Social/AdBlock/Aggressive Mode   |
|     - Action: ALLOW | SINKHOLE (0.0.0.0) | BLOCK_PAGE (local LAN IP)        |
+------------------+-----------------------------------+----------------------+
                   | Blocked                           | Allowed
                   v                                   v
+----------------------------------+    +-------------------------------------+
|  Synthesize DNS Reply (dnslib)   |    |  4. cache.py (Thread-Safe TTL Cache)|
|  - 0.0.0.0 / :: or Local IP      |    |     - Key: (qname, qtype, qclass)   |
|  - Optional HTTP Block Page :80  |    |     - Decrements remaining TTL      |
|    served by block_page.py       |    +------------------+------------------+
+------------------+---------------+                       | Cache Miss
                   |                                       v
                   |                    +-------------------------------------+
                   |                    |  5. upstream_router.py              |
                   |                    |     - Probes 1.1.1.1, 8.8.8.8,      |
                   |                    |       9.9.9.9 RTT latency (ms)      |
                   |                    |     - Routes to fastest healthy DNS |
                   |                    |       with automatic failover       |
                   +--------------------+------------------+------------------+
                                                           |
                                                           v
+-----------------------------------------------------------------------------+
|  6. database.py (SQLite: data/netshield.db) & web_api.py (FastAPI :8080)    |
|     - Persists query_logs, device_policies, custom_rules                    |
|     - Broadcasts live events over WebSocket /ws/live -> Dashboard UI        |
|     - Exposes diagnostics.py (arp -a, nslookup, ping)                       |
+-----------------------------------------------------------------------------+
```

## 2. WebSocket Live Event Schema (`/ws/live`)

Every resolved, cached, blocked, or malformed DNS transaction pushes the following JSON object to connected dashboard clients:

```json
{
  "id": 1042,
  "timestamp": "2026-12-03T16:50:12.345Z",
  "client_ip": "192.168.137.42",
  "domain": "pagead2.googlesyndication.com",
  "qtype": "A",
  "action": "BLOCKED",
  "reason": "ad_block",
  "upstream": "SINKHOLE (0.0.0.0)",
  "latency_ms": 0.24,
  "ttl": 60,
  "answer_ips": ["0.0.0.0"],
  "header_fields": {
    "transaction_id": "0x4a1f",
    "qr": 0,
    "opcode": 0,
    "aa": 0,
    "tc": 0,
    "rd": 1,
    "ra": 0,
    "z": 0,
    "rcode": 0,
    "qdcount": 1,
    "ancount": 0,
    "nscount": 0,
    "arcount": 0
  },
  "answers": [
    {
      "name": "pagead2.googlesyndication.com",
      "rtype": "A",
      "ttl": 60,
      "rdata": "0.0.0.0"
    }
  ],
  "raw_hex": "4a 1f 01 00 00 01 00 00  00 00 00 00 07 70 61 67 ..."
}
```

Valid `action` values: `"ALLOWED"`, `"CACHED"`, `"BLOCKED"`, `"BLOCK_PAGE"`, `"MALFORMED"`, `"ERROR"`.

## 3. SQLite Database Schemas (`data/netshield.db`)

```sql
CREATE TABLE IF NOT EXISTS query_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    upstream TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    ttl INTEGER NOT NULL DEFAULT 0,
    header_json TEXT NOT NULL,
    answers_json TEXT NOT NULL,
    raw_hex TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_policies (
    target TEXT PRIMARY KEY,          -- IPv4/IPv6 address or CIDR (e.g., '192.168.137.0/24')
    label TEXT NOT NULL DEFAULT '',   -- Friendly name (e.g., 'Android Phone')
    ad_block INTEGER NOT NULL DEFAULT 1,
    social_block INTEGER NOT NULL DEFAULT 0,
    aggressive_mode INTEGER NOT NULL DEFAULT 0,
    redirect_to_block_page INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL UNIQUE,
    rule_type TEXT NOT NULL CHECK(rule_type IN ('blacklist', 'whitelist', 'social')),
    created_at TEXT NOT NULL
);
```

## 4. DCCN Laboratory Experiment Mapping

| Module / Component | DCCN Lab Expt | Concept & Implementation |
| --- | --- | --- |
| `netshield/packet_parser.py` | **Expt 8** (Error Detection & Framing) | Manual 12-byte DNS header unpacking via `struct`, frame-length & malformed-packet validation, raw hex dump. |
| `netshield/diagnostics.py` | **Expt 9** (TCP/IP Networking Commands) | Safe cross-platform wrappers for `arp -a` (client MAC/IP discovery), `nslookup`, and `ping` RTT checks. |
| `netshield/filter_engine.py` | **Expts 10 & 11** (FLSM / VLSM & CIDR Subnetting) | `ipaddress.ip_network` longest-prefix matching for per-device and subnet-level filtering policies. |
| `netshield/upstream_router.py` | **Expts 12 & 13** (Dynamic Routing & Convergence) | Active RTT probing of `1.1.1.1`, `8.8.8.8`, `9.9.9.9` as next-hop cost metrics with automatic failover convergence. |
| `netshield/dns_server.py` & `block_page.py` | **Expt 16** (Application Layer: DNS & HTTP) | Recursive/forwarding DNS server with TTL caching + port 80 HTTP custom block page server. |
| `netshield/dns_server.py` | **Expt 17** (Python Socket Programming) | Raw `socket.AF_INET` UDP (`SOCK_DGRAM`) and TCP (`SOCK_STREAM`, 2-byte length prefix) listeners & forwarders. |
| `static/app.js` (Packet Modal) & `tests/` | **Expt 18** (Wireshark Traffic Analysis) | Side-by-side raw hex and 12-byte flag inspection matching Wireshark `udp.port == 53 || dns` captures. |
