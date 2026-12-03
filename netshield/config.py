"""Central configuration and runtime state for NetShield DNS."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"

DB_PATH = DATA_DIR / "netshield.db"
BLOCKLIST_PATH = DATA_DIR / "blocklist.txt"
WHITELIST_PATH = DATA_DIR / "whitelist.txt"
SOCIAL_BLOCK_PATH = DATA_DIR / "social_block.txt"

DEFAULT_UPSTREAMS: list[tuple[str, int, str]] = [
    ("1.1.1.1", 53, "Cloudflare"),
    ("8.8.8.8", 53, "Google"),
    ("9.9.9.9", 53, "Quad9"),
]


def detect_local_ip() -> str:
    """Detect the host's Windows Mobile Hotspot IP (192.168.137.1) or active LAN IPv4."""
    try:
        local_ips = [
            ai[4][0] for ai in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        ]
        if "192.168.137.1" in local_ips:
            return "192.168.137.1"
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect(("1.1.1.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip and not hostname_ip.startswith("127."):
            return hostname_ip
    except OSError:
        pass
    return "127.0.0.1"


@dataclass
class NetShieldConfig:
    """Runtime configuration shared across DNS server, router, filter engine, and Web API."""

    dns_host: str = "0.0.0.0"
    dns_port: int = 53
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    block_page_port: int = 80
    local_block_ip: str = field(default_factory=detect_local_ip)

    protection_enabled: bool = True
    upstream_timeout_sec: float = 3.0
    probe_interval_sec: float = 15.0

    cache_max_size: int = 4096
    block_ttl: int = 60
    min_ttl: int = 5
    max_ttl: int = 86400

    upstreams: list[tuple[str, int, str]] = field(
        default_factory=lambda: list(DEFAULT_UPSTREAMS)
    )
