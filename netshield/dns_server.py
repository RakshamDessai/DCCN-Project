"""Raw socket UDP/TCP DNS sinkhole & forwarding proxy (Port 53 / configurable).

Maps to DCCN Lab Experiments 16 (DNS Application Layer) & 17 (Python Sockets).
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

from dnslib import A, AAAA, QTYPE, RCODE, RR, DNSHeader, DNSRecord

from netshield.cache import DNSCache
from netshield.config import NetShieldConfig
from netshield.filter_engine import FilterEngine
from netshield.packet_parser import parse_dns_packet

EventCallback = Callable[[dict[str, Any]], None]
UpstreamForwarder = Callable[[bytes, bool], tuple[bytes, str]]


def _default_forward_upstream(
    query_bytes: bytes,
    use_tcp: bool,
    upstreams: list[tuple[str, int, str]],
    timeout: float,
) -> tuple[bytes, str]:
    """Simple fallback upstream forwarder used before Milestone 3 UpstreamRouter."""
    last_exc: Exception | None = None
    for host, port, label in upstreams:
        try:
            if use_tcp:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    s.connect((host, port))
                    framed = struct.pack("!H", len(query_bytes)) + query_bytes
                    s.sendall(framed)
                    len_buf = _recv_exact(s, 2)
                    if not len_buf:
                        continue
                    resp_len = struct.unpack("!H", len_buf)[0]
                    resp = _recv_exact(s, resp_len)
                    if resp:
                        return resp, f"{host} ({label})"
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(timeout)
                    s.sendto(query_bytes, (host, port))
                    resp, _ = s.recvfrom(4096)
                    if resp:
                        return resp, f"{host} ({label})"
        except OSError as exc:
            last_exc = exc
            continue
    raise RuntimeError(f"All upstream DNS resolvers unreachable: {last_exc}")


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            return b""
        buf.extend(chunk)
    return bytes(buf)


def build_sinkhole_reply(
    request_record: DNSRecord,
    sinkhole_ip: str = "0.0.0.0",
    ttl: int = 60,
    block_page_mode: bool = False,
) -> bytes:
    """Synthesize a valid DNS response pointing blocked domains to 0.0.0.0 or block page IP."""
    reply = request_record.reply()
    reply.header.aa = 1
    reply.header.ra = 1
    q = request_record.questions[0]
    qtype_str = str(QTYPE.get(q.qtype, q.qtype))

    if qtype_str == "A":
        reply.add_answer(RR(q.qname, QTYPE.A, rdata=A(sinkhole_ip), ttl=ttl))
    elif qtype_str == "AAAA":
        if block_page_mode:
            # Return NODATA for AAAA when redirecting HTTP to local IPv4 block page
            # so clients fall back to the local IPv4 A record.
            pass
        else:
            reply.add_answer(RR(q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=ttl))
    # For HTTPS/SVCB/MX/TXT etc., NOERROR with 0 answers (NODATA) stops fallback retries fast.
    return bytes(reply.pack())


def build_error_reply(raw_data: bytes, rcode: int = RCODE.FORMERR) -> bytes | None:
    """Construct a minimal DNS error reply if a 12-byte header is intact."""
    if len(raw_data) < 2:
        return None
    tx_id = struct.unpack("!H", raw_data[:2])[0]
    header = DNSHeader(id=tx_id, qr=1, ra=1, rcode=rcode)
    return bytes(DNSRecord(header=header).pack())


class NetShieldDNSServer:
    """Dual UDP/TCP raw socket DNS server with filtering, TTL cache, and event callbacks."""

    def __init__(
        self,
        config: NetShieldConfig | None = None,
        filter_engine: FilterEngine | None = None,
        cache: DNSCache | None = None,
        upstream_forwarder: UpstreamForwarder | None = None,
        event_callback: EventCallback | None = None,
    ) -> None:
        self.config = config or NetShieldConfig()
        self.filter_engine = filter_engine or FilterEngine()
        self.cache = cache or DNSCache(
            max_size=self.config.cache_max_size,
            min_ttl=self.config.min_ttl,
            max_ttl=self.config.max_ttl,
        )
        self.upstream_forwarder = upstream_forwarder
        self.event_callback = event_callback

        self._udp_sock: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        """Bind UDP and TCP sockets on the configured DNS port and start listener threads."""
        host = self.config.dns_host
        port = self.config.dns_port
        self._stop_event.clear()

        self._udp_sock = self._bind_socket(socket.SOCK_DGRAM, host, port)
        try:
            self._tcp_sock = self._bind_socket(socket.SOCK_STREAM, host, port)
            self._tcp_sock.listen(64)
        except OSError as exc:
            # Keep UDP active if TCP fallback bind fails on unusual setups, but log clearly
            print(f"[NetShield][WARN] TCP fallback bind on {host}:{port} failed: {exc}")
            self._tcp_sock = None

        udp_thread = threading.Thread(target=self._udp_loop, name="dns-udp-listener", daemon=True)
        udp_thread.start()
        self._threads.append(udp_thread)

        if self._tcp_sock is not None:
            tcp_thread = threading.Thread(target=self._tcp_loop, name="dns-tcp-listener", daemon=True)
            tcp_thread.start()
            self._threads.append(tcp_thread)

        self._running = True
        print(
            f"[NetShield] DNS server listening on {host}:{port} (UDP + {'TCP' if self._tcp_sock else 'UDP-only'})"
        )

    def stop(self) -> None:
        """Gracefully close sockets and stop listener threads."""
        self._stop_event.set()
        self._running = False
        for sock in (self._udp_sock, self._tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._udp_sock = None
        self._tcp_sock = None

    def _bind_socket(self, sock_type: int, host: str, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, sock_type)
        if sock_type == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        try:
            sock.bind((host, port))
            return sock
        except PermissionError as exc:
            sock.close()
            raise PermissionError(self._format_bind_error(port, exc)) from exc
        except OSError as exc:
            sock.close()
            winerr = getattr(exc, "winerror", None)
            if winerr in (10013, 13):
                raise PermissionError(self._format_bind_error(port, exc)) from exc
            if winerr in (10048, 98):
                alt_port = 5354 if port == 5353 else 5353
                raise OSError(
                    f"Port {port} is already in use ({exc}). "
                    f"On Windows, port 5353 is often used by mDNS and port 53 by ICS/SharedAccess; "
                    f"try '--dns-port {alt_port}' (e.g., 5354) or '--dns-host <hotspot-ip>'."
                ) from exc
            raise

    @staticmethod
    def _format_bind_error(port: int, exc: Exception) -> str:
        if port < 1024:
            if os.name == "nt":
                return (
                    f"Cannot bind DNS port {port} ({exc}). Windows 11 requires Administrator privileges "
                    "for port 53.\n"
                    "  -> For live hotspot demo: right-click PowerShell -> 'Run as Administrator' and run 'python run.py'.\n"
                    "  -> For non-admin local testing: run 'python run.py --dns-port 5353'."
                )
            return (
                f"Cannot bind DNS port {port} ({exc}). Privileged ports require root/CAP_NET_BIND_SERVICE.\n"
                "  -> Run with sudo or pass '--dns-port 5353' for unprivileged testing."
            )
        return f"Cannot bind DNS port {port}: {exc}"

    def _udp_loop(self) -> None:
        assert self._udp_sock is not None
        while not self._stop_event.is_set():
            try:
                data, client_addr = self._udp_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            threading.Thread(
                target=self._handle_udp_packet,
                args=(data, client_addr),
                daemon=True,
            ).start()

    def _tcp_loop(self) -> None:
        assert self._tcp_sock is not None
        while not self._stop_event.is_set():
            try:
                conn, client_addr = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            threading.Thread(
                target=self._handle_tcp_client,
                args=(conn, client_addr),
                daemon=True,
            ).start()

    def _handle_udp_packet(self, data: bytes, client_addr: tuple[str, int]) -> None:
        reply_bytes = self.process_dns_query(data, client_addr[0], use_tcp=False)
        if reply_bytes and self._udp_sock is not None:
            try:
                self._udp_sock.sendto(reply_bytes, client_addr)
            except OSError:
                pass

    def _handle_tcp_client(self, conn: socket.socket, client_addr: tuple[str, int]) -> None:
        try:
            conn.settimeout(3.0)
            len_buf = _recv_exact(conn, 2)
            if len(len_buf) < 2:
                return
            msg_len = struct.unpack("!H", len_buf)[0]
            if msg_len == 0 or msg_len > 65535:
                return
            data = _recv_exact(conn, msg_len)
            if len(data) < msg_len:
                return
            reply_bytes = self.process_dns_query(data, client_addr[0], use_tcp=True)
            if reply_bytes:
                conn.sendall(struct.pack("!H", len(reply_bytes)) + reply_bytes)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def process_dns_query(
        self, raw_query: bytes, client_ip: str, use_tcp: bool = False
    ) -> bytes | None:
        """Parse, filter, resolve (cache or upstream), and emit telemetry event."""
        start_ns = time.perf_counter_ns()
        parsed = parse_dns_packet(raw_query, expect_query=True)

        if not parsed.is_valid or parsed.record is None or parsed.header is None:
            latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
            self._emit_event(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "client_ip": client_ip,
                    "domain": parsed.qname or "<malformed>",
                    "qtype": parsed.qtype,
                    "action": "MALFORMED",
                    "reason": parsed.error or "invalid_frame",
                    "upstream": "DROP",
                    "latency_ms": latency_ms,
                    "ttl": 0,
                    "answer_ips": [],
                    "header_fields": parsed.header.to_dict() if parsed.header else {},
                    "answers": [],
                    "raw_hex": parsed.raw_hex,
                    "crc32": parsed.crc32,
                }
            )
            return build_error_reply(raw_query, RCODE.FORMERR)

        qname = parsed.qname
        qtype = parsed.qtype
        qclass = parsed.qclass
        req_id = parsed.header.transaction_id

        decision = self.filter_engine.evaluate(client_ip, qname, qtype)

        reply_bytes: bytes | None = None
        action = "ALLOWED"
        reason = decision.reason
        upstream = ""
        ttl = 0

        if decision.action in ("BLOCK", "BLOCK_PAGE"):
            is_block_page = decision.action == "BLOCK_PAGE"
            target_ip = self.config.local_block_ip if is_block_page else "0.0.0.0"
            ttl = self.config.block_ttl
            reply_bytes = build_sinkhole_reply(
                parsed.record,
                sinkhole_ip=target_ip,
                ttl=ttl,
                block_page_mode=is_block_page,
            )
            action = "BLOCK_PAGE" if is_block_page else "BLOCKED"
            upstream = f"BLOCK_PAGE ({target_ip})" if is_block_page else "SINKHOLE (0.0.0.0)"
        else:
            cached = self.cache.get(qname, qtype, qclass, req_id)
            if cached is not None:
                reply_bytes, ttl, cached_upstream = cached
                action = "CACHED"
                reason = "cache_hit"
                upstream = f"CACHE ({cached_upstream})"
            else:
                try:
                    if self.upstream_forwarder is not None:
                        reply_bytes, upstream_label = self.upstream_forwarder(raw_query, use_tcp)
                    else:
                        reply_bytes, upstream_label = _default_forward_upstream(
                            raw_query,
                            use_tcp,
                            self.config.upstreams,
                            self.config.upstream_timeout_sec,
                        )
                    upstream = f"UPSTREAM ({upstream_label})"
                    ttl = self.cache.put(qname, qtype, qclass, reply_bytes, upstream_label)
                    action = "ALLOWED"
                except Exception as exc:
                    reply_bytes = build_error_reply(raw_query, RCODE.SERVFAIL)
                    action = "ERROR"
                    reason = str(exc)
                    upstream = "SERVFAIL"

        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)

        # Inspect reply packet for Packet Dissector answers/header when available
        resp_parsed = (
            parse_dns_packet(reply_bytes, expect_query=False) if reply_bytes else None
        )
        answers = resp_parsed.answers if resp_parsed and resp_parsed.is_valid else []
        if ttl == 0 and answers:
            ttl = answers[0]["ttl"]
        answer_ips = [a["rdata"] for a in answers if a["rtype"] in ("A", "AAAA")]

        self._emit_event(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "client_ip": client_ip,
                "domain": qname,
                "qtype": qtype,
                "action": action,
                "reason": reason,
                "upstream": upstream,
                "latency_ms": latency_ms,
                "ttl": ttl,
                "answer_ips": answer_ips,
                "header_fields": parsed.header.to_dict(),
                "response_header_fields": (
                    resp_parsed.header.to_dict()
                    if resp_parsed and resp_parsed.header
                    else {}
                ),
                "answers": answers,
                "raw_hex": parsed.raw_hex,
                "response_raw_hex": resp_parsed.raw_hex if resp_parsed else "",
                "crc32": parsed.crc32,
            }
        )

        return reply_bytes

    def _emit_event(self, event: dict[str, Any]) -> None:
        if self.event_callback is not None:
            try:
                self.event_callback(event)
            except Exception:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description="NetShield DNS — Milestone 1 Standalone Server")
    parser.add_argument("--dns-host", default="0.0.0.0", help="Bind IP for DNS server")
    parser.add_argument("--dns-port", type=int, default=53, help="UDP/TCP port (default 53; use 5353 non-admin)")
    args = parser.parse_args()

    cfg = NetShieldConfig(dns_host=args.dns_host, dns_port=args.dns_port)

    def _console_log(ev: dict[str, Any]) -> None:
        ans = ", ".join(ev["answer_ips"]) if ev["answer_ips"] else ev["reason"]
        print(
            f"[{ev['action']:<9}] {ev['client_ip']:<15} | {ev['qtype']:<5} {ev['domain']:<35} | "
            f"{ev['upstream']:<22} | {ev['latency_ms']:.2f} ms | {ans}",
            flush=True,
        )

    server = NetShieldDNSServer(config=cfg, event_callback=_console_log)
    counts = server.filter_engine.list_counts()
    print(
        f"[NetShield] Loaded {counts['blocklist']} blocklist domains, "
        f"{counts['whitelist']} whitelist domains, {counts['social_block']} social domains."
    )

    try:
        server.start()
        while True:
            time.sleep(1.0)
    except PermissionError as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[NetShield] Shutting down DNS server...")
        server.stop()


if __name__ == "__main__":
    main()
