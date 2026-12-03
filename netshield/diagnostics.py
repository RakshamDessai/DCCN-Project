"""Safe, cross-platform subprocess wrappers for arp -a, nslookup, and ping.

Maps to DCCN Lab Experiment 9 (TCP/IP Networking Commands).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any

SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9.\-:]+$")

# Matches Windows arp -a lines: "  192.168.137.42        aa-bb-cc-dd-ee-ff     dynamic"
WIN_ARP_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)",
    re.MULTILINE,
)

# Matches Linux arp -a / ip neigh lines
LINUX_ARP_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})",
)


def validate_target(target: str) -> str:
    """Strictly sanitize hostnames and IP addresses before subprocess invocation."""
    cleaned = target.strip()
    if not cleaned or len(cleaned) > 253 or not SAFE_TARGET_RE.match(cleaned):
        raise ValueError(
            "Invalid hostname or IP address. Allowed characters: letters, digits, '.', '-', ':'."
        )
    if cleaned.startswith("-"):
        raise ValueError("Target must not begin with '-'.")
    return cleaned


def parse_arp_output(raw_output: str) -> list[dict[str, str]]:
    """Parse Windows or Linux ARP table output into normalized neighbor records."""
    devices: list[dict[str, str]] = []
    seen_ips: set[str] = set()

    for match in WIN_ARP_RE.finditer(raw_output):
        ip, mac, arp_type = match.groups()
        # Skip broadcast/multicast noise so real hotspot clients stand out
        if ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255") or ip == "255.255.255.255":
            continue
        if ip not in seen_ips:
            seen_ips.add(ip)
            devices.append(
                {
                    "ip": ip,
                    "mac": mac.replace("-", ":").lower(),
                    "type": arp_type.lower(),
                }
            )

    if not devices:
        for match in LINUX_ARP_RE.finditer(raw_output):
            ip, mac = match.groups()
            if ip not in seen_ips:
                seen_ips.add(ip)
                devices.append({"ip": ip, "mac": mac.lower(), "type": "dynamic"})

    return devices


def run_arp_scan() -> dict[str, Any]:
    """Run arp -a (or ip neigh on Linux) safely with shell=False."""
    if os.name == "nt":
        cmd = ["arp", "-a"]
    elif shutil.which("arp"):
        cmd = ["arp", "-a"]
    else:
        cmd = ["ip", "neigh"]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, shell=False)
    output = (proc.stdout or "") + (proc.stderr or "")
    devices = parse_arp_output(output)
    return {
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "output": output.strip() or "(no output)",
        "devices": devices,
    }


def run_nslookup(target: str, dns_server: str = "127.0.0.1", dns_port: int = 53) -> dict[str, Any]:
    """Run nslookup safely against NetShield (when port 53) or local resolver."""
    clean_target = validate_target(target)
    if dns_port == 53:
        cmd = ["nslookup", clean_target, dns_server]
    else:
        cmd = ["nslookup", clean_target]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, shell=False)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if dns_port != 53:
        output = (
            f"[Note: Windows nslookup targets port 53; NetShield is running on port {dns_port}.]\n\n"
            + output
        )
    return {
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "output": output or "(no output)",
    }


def run_ping(target: str) -> dict[str, Any]:
    """Run cross-platform ICMP ping (3 packets) safely with shell=False."""
    clean_target = validate_target(target)
    count_flag = "-n" if os.name == "nt" else "-c"
    cmd = ["ping", count_flag, "3", clean_target]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=12, shell=False)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return {
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "output": output or "(no output)",
    }
