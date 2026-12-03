"""Health-monitored upstream DNS router with RTT probing and automatic failover.

Maps to DCCN Lab Experiments 12 & 13 (Dynamic Routing Metrics & Convergence).
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any

from dnslib import DNSRecord


@dataclass
class UpstreamNode:
    """State and latency metrics for a single candidate upstream DNS resolver."""

    host: str
    port: int
    label: str
    healthy: bool = True
    rtt_ms: float | None = None
    simulated_down: bool = False
    fail_count: int = 0
    last_checked: float = 0.0


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            return b""
        buf.extend(chunk)
    return bytes(buf)


class UpstreamRouter:
    """Monitors RTT to upstream DNS servers and routes queries to the fastest healthy node."""

    def __init__(
        self,
        upstreams: list[tuple[str, int, str]],
        timeout_sec: float = 3.0,
        probe_interval_sec: float = 15.0,
    ) -> None:
        self._timeout = timeout_sec
        self._probe_interval = probe_interval_sec
        self._lock = threading.RLock()
        self._nodes: list[UpstreamNode] = [
            UpstreamNode(host=h, port=p, label=lbl) for h, p, lbl in upstreams
        ]
        self._stop_event = threading.Event()
        self._probe_thread: threading.Thread | None = None

    def start(self) -> None:
        """Run an initial probe and start background periodic RTT monitoring."""
        self._stop_event.clear()
        self.probe_all()
        self._probe_thread = threading.Thread(
            target=self._probe_loop, name="upstream-rtt-monitor", daemon=True
        )
        self._probe_thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _probe_loop(self) -> None:
        while not self._stop_event.wait(self._probe_interval):
            self.probe_all()

    def probe_all(self) -> list[dict[str, Any]]:
        """Measure UDP DNS query RTT to each configured upstream resolver."""
        probe_wire = bytes(DNSRecord.question("example.com", "A").pack())
        for node in self._nodes:
            with self._lock:
                if node.simulated_down:
                    node.healthy = False
                    node.last_checked = time.time()
                    continue
            rtt = self._measure_rtt(node.host, node.port, probe_wire)
            with self._lock:
                if node.simulated_down:
                    node.healthy = False
                elif rtt is not None:
                    node.healthy = True
                    node.rtt_ms = round(rtt, 2)
                    node.fail_count = 0
                else:
                    node.fail_count += 1
                    node.healthy = False
                    node.rtt_ms = None
                node.last_checked = time.time()
        return self.status()

    def _measure_rtt(self, host: str, port: int, probe_wire: bytes) -> float | None:
        t0 = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(min(self._timeout, 2.0))
                s.sendto(probe_wire, (host, port))
                data, _ = s.recvfrom(4096)
                if data:
                    return (time.perf_counter() - t0) * 1000.0
        except OSError:
            return None
        return None

    def simulate_failure(self, host: str, down: bool) -> list[dict[str, Any]]:
        """Force an upstream node offline/online to demonstrate live failover convergence."""
        with self._lock:
            for node in self._nodes:
                if node.host == host:
                    node.simulated_down = bool(down)
                    if down:
                        node.healthy = False
                    else:
                        node.healthy = True
                        node.fail_count = 0
                    break
        if not down:
            # Re-measure RTT right away when restored
            self.probe_all()
        return self.status()

    def _ordered_candidates(self) -> list[UpstreamNode]:
        with self._lock:
            healthy = [n for n in self._nodes if n.healthy and not n.simulated_down]
            healthy.sort(key=lambda n: (n.rtt_ms is None, n.rtt_ms if n.rtt_ms is not None else 9999.0))
            if healthy:
                return healthy
            # Last-resort fallback: try non-simulated nodes even if probe previously missed
            fallback = [n for n in self._nodes if not n.simulated_down]
            return fallback if fallback else list(self._nodes)

    def forward(self, query_bytes: bytes, use_tcp: bool = False) -> tuple[bytes, str]:
        """Forward a raw DNS query to the lowest-latency healthy upstream with failover."""
        candidates = self._ordered_candidates()
        last_exc: Exception | None = None

        for node in candidates:
            with self._lock:
                if node.simulated_down:
                    continue
            t0 = time.perf_counter()
            try:
                if use_tcp:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(self._timeout)
                        s.connect((node.host, node.port))
                        s.sendall(struct.pack("!H", len(query_bytes)) + query_bytes)
                        len_buf = _recv_exact(s, 2)
                        if len(len_buf) < 2:
                            raise OSError("Empty TCP DNS length header")
                        resp_len = struct.unpack("!H", len_buf)[0]
                        resp = _recv_exact(s, resp_len)
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(self._timeout)
                        s.sendto(query_bytes, (node.host, node.port))
                        resp, _ = s.recvfrom(4096)

                if not resp:
                    raise OSError("Empty DNS response")

                rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                with self._lock:
                    if not node.simulated_down:
                        node.healthy = True
                        node.fail_count = 0
                        node.rtt_ms = rtt_ms
                return resp, f"{node.host} ({node.label})"
            except OSError as exc:
                last_exc = exc
                with self._lock:
                    node.fail_count += 1
                    node.healthy = False
                    node.rtt_ms = None
                continue

        raise RuntimeError(f"All upstream DNS resolvers failed: {last_exc}")

    def status(self) -> list[dict[str, Any]]:
        """Return upstream node metrics and identify the active primary route."""
        with self._lock:
            healthy_sorted = sorted(
                [n for n in self._nodes if n.healthy and not n.simulated_down],
                key=lambda n: (n.rtt_ms is None, n.rtt_ms if n.rtt_ms is not None else 9999.0),
            )
            active_host = healthy_sorted[0].host if healthy_sorted else None
            return [
                {
                    "host": n.host,
                    "port": n.port,
                    "label": n.label,
                    "healthy": n.healthy and not n.simulated_down,
                    "rtt_ms": n.rtt_ms,
                    "active": n.host == active_host,
                    "simulated_down": n.simulated_down,
                    "fail_count": n.fail_count,
                }
                for n in self._nodes
            ]
