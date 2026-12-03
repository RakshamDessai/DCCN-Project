"""Automated smoke, resilience, failover, and latency benchmark suite for NetShield DNS."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn
import websockets
from dnslib import DNSRecord

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from netshield import diagnostics
from netshield.block_page import BlockPageServer
from netshield.cache import DNSCache
from netshield.config import NetShieldConfig
from netshield.database import NetShieldDB
from netshield.dns_server import NetShieldDNSServer
from netshield.filter_engine import DevicePolicy, FilterEngine
from netshield.packet_parser import parse_dns_packet
from netshield.upstream_router import UpstreamRouter
from netshield.web_api import AppRuntimeState, create_app

TEST_DNS_PORT = 15354
TEST_WEB_PORT = 18080
TEST_BLOCK_PORT = 18081


def udp_query(domain: str, port: int = TEST_DNS_PORT, qtype: str = "A") -> tuple[DNSRecord, float]:
    q = DNSRecord.question(domain, qtype)
    t0 = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4.0)
        s.sendto(bytes(q.pack()), ("127.0.0.1", port))
        resp, _ = s.recvfrom(4096)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return DNSRecord.parse(resp), elapsed_ms


def tcp_query(domain: str, port: int = TEST_DNS_PORT) -> DNSRecord:
    q = DNSRecord.question(domain, "A")
    wire = bytes(q.pack())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(4.0)
        s.connect(("127.0.0.1", port))
        s.sendall(struct.pack("!H", len(wire)) + wire)
        len_buf = s.recv(2)
        assert len(len_buf) == 2, "Missing TCP DNS length prefix"
        msg_len = struct.unpack("!H", len_buf)[0]
        body = bytearray()
        while len(body) < msg_len:
            chunk = s.recv(msg_len - len(body))
            assert chunk, "Truncated TCP DNS response"
            body.extend(chunk)
    return DNSRecord.parse(bytes(body))


def http_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=4.0) as resp:
        return resp.status, resp.read().decode("utf-8")


def http_post(url: str, body: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=4.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def run_suite() -> None:
    tmp_dir = tempfile.TemporaryDirectory()
    temp_db_path = Path(tmp_dir.name) / "test_netshield.db"

    cfg = NetShieldConfig(
        dns_host="127.0.0.1",
        dns_port=TEST_DNS_PORT,
        web_host="127.0.0.1",
        web_port=TEST_WEB_PORT,
        block_page_port=TEST_BLOCK_PORT,
        local_block_ip="127.0.0.1",
    )

    db = NetShieldDB(db_path=temp_db_path)
    filter_engine = FilterEngine()
    cache = DNSCache(max_size=cfg.cache_max_size, min_ttl=cfg.min_ttl, max_ttl=cfg.max_ttl)
    router = UpstreamRouter(cfg.upstreams, timeout_sec=3.0, probe_interval_sec=60.0)
    router.start()

    state = AppRuntimeState(
        config=cfg,
        db=db,
        filter_engine=filter_engine,
        cache=cache,
        upstream_router=router,
    )
    dns_server = NetShieldDNSServer(
        config=cfg,
        filter_engine=filter_engine,
        cache=cache,
        upstream_forwarder=router.forward,
        event_callback=state.handle_dns_event,
    )
    block_page = BlockPageServer(
        host="127.0.0.1",
        port=TEST_BLOCK_PORT,
        dashboard_url=f"http://127.0.0.1:{TEST_WEB_PORT}",
    )

    dns_server.start()
    assert block_page.start(), "Test HTTP BlockPageServer failed to bind on 18081"

    app = create_app(state)
    uv_config = uvicorn.Config(app, host="127.0.0.1", port=TEST_WEB_PORT, log_level="warning")
    uv_server = uvicorn.Server(uv_config)
    uv_thread = threading.Thread(target=uv_server.run, daemon=True)
    uv_thread.start()

    # Wait for FastAPI readiness
    for _ in range(30):
        try:
            code, _ = http_get(f"http://127.0.0.1:{TEST_WEB_PORT}/api/health")
            if code == 200:
                break
        except Exception:
            time.sleep(0.1)

    try:
        print("=== NetShield DNS Automated Smoke & Benchmark Suite ===")

        # 1. Manual 12-byte header unpacking & malformed validation
        raw_sample = bytes(DNSRecord.question("google.com", "A").pack())
        parsed = parse_dns_packet(raw_sample, expect_query=True)
        assert parsed.is_valid and parsed.header is not None
        assert parsed.header.qr == 0 and parsed.header.qdcount == 1
        assert not parse_dns_packet(b"\x00\x01\x02", expect_query=True).is_valid
        print("[PASS] 1. Manual 12-byte header unpacking & malformed checks")

        # 2. Allowed query
        rep_ok, ms_upstream = udp_query("wikipedia.org")
        assert rep_ok.header.rcode == 0 and len(rep_ok.rr) >= 1
        print(f"[PASS] 2. Allowed UDP query (wikipedia.org -> {rep_ok.rr[0].rdata}, {ms_upstream:.2f} ms)")

        # 3. Blocked query (sinkhole 0.0.0.0)
        rep_blk, ms_block = udp_query("doubleclick.net")
        assert len(rep_blk.rr) == 1 and str(rep_blk.rr[0].rdata) == "0.0.0.0"
        assert ms_block < 25.0
        print(f"[PASS] 3. Blocked UDP sinkhole (doubleclick.net -> 0.0.0.0, {ms_block:.2f} ms)")

        # 4. Whitelist precedence over custom blacklist
        filter_engine.add_custom_rule("custom-blocked.test", "blacklist")
        assert filter_engine.evaluate("127.0.0.1", "custom-blocked.test").action == "BLOCK"
        filter_engine.add_custom_rule("custom-blocked.test", "whitelist")
        assert filter_engine.evaluate("127.0.0.1", "custom-blocked.test").action == "ALLOW"
        filter_engine.remove_custom_rule("custom-blocked.test")
        print("[PASS] 4. Whitelist precedence verified")

        # 5. TTL cache hit & latency benchmark
        ttl_first = int(rep_ok.rr[0].ttl)
        time.sleep(1.1)
        rep_cached, ms_cached = udp_query("wikipedia.org")
        ttl_second = int(rep_cached.rr[0].ttl)
        assert len(rep_cached.rr) >= 1
        assert ms_cached < 10.0
        assert ttl_second <= max(1, ttl_first), f"Expected TTL <= {ttl_first}, got {ttl_second}"
        print(
            f"[PASS] 5. TTL cache hit benchmark ({ms_cached:.2f} ms vs {ms_upstream:.2f} ms upstream; TTL {ttl_first}s -> {ttl_second}s)"
        )

        # 6. TCP fallback query
        rep_tcp = tcp_query("example.com")
        assert rep_tcp.header.rcode == 0 and len(rep_tcp.rr) >= 1
        print(f"[PASS] 6. TCP fallback query (example.com -> {rep_tcp.rr[0].rdata})")

        # 7. Malformed / truncated / fuzzed UDP packets
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(b"\xab\xcd\x01\x00\x00\x01", ("127.0.0.1", TEST_DNS_PORT))
            err_resp, _ = s.recvfrom(4096)
            assert parse_dns_packet(err_resp, expect_query=False).header.rcode == 1  # FORMERR
            # Zero-QDCOUNT query
            s.sendto(struct.pack("!HHHHHH", 0x1122, 0x0100, 0, 0, 0, 0), ("127.0.0.1", TEST_DNS_PORT))
            err_resp2, _ = s.recvfrom(4096)
            assert parse_dns_packet(err_resp2, expect_query=False).header.rcode == 1
        # Confirm server is still healthy after malformed packets
        rep_after, _ = udp_query("google.com")
        assert rep_after.header.rcode == 0
        print("[PASS] 7. Malformed/fuzzed packet resilience (FORMERR, server stays alive)")

        # 8. Per-device & CIDR subnet longest-prefix policy matching
        filter_engine.set_policy(
            DevicePolicy(
                target="192.168.137.0/24",
                label="Hotspot Subnet",
                ad_block=True,
                social_block=True,
                aggressive_mode=True,
                redirect_to_block_page=True,
            )
        )
        filter_engine.set_policy(
            DevicePolicy(
                target="192.168.137.99/32",
                label="Admin Phone",
                ad_block=True,
                social_block=False,
                aggressive_mode=False,
                redirect_to_block_page=False,
            )
        )
        d_phone = filter_engine.evaluate("192.168.137.42", "instagram.com", "A")
        d_admin = filter_engine.evaluate("192.168.137.99", "instagram.com", "A")
        d_aggr = filter_engine.evaluate("192.168.137.42", "ads.example.org", "A")
        assert d_phone.action == "BLOCK_PAGE" and d_phone.reason == "social_block"
        assert d_admin.action == "ALLOW"
        assert d_aggr.action == "BLOCK_PAGE" and d_aggr.reason == "aggressive_keyword"
        print("[PASS] 8. CIDR longest-prefix, social block, aggressive mode & block-page policy")

        # 9. Smart upstream failover
        st_before = router.status()
        primary = next((u["host"] for u in st_before if u["active"]), None)
        assert primary is not None, "No active healthy upstream detected"
        st_fail = router.simulate_failure(primary, True)
        backup = next((u["host"] for u in st_fail if u["active"]), None)
        assert backup is not None and backup != primary, "Failover did not switch active upstream"
        rep_failover, _ = udp_query("cloudflare.com")
        assert rep_failover.header.rcode == 0 and len(rep_failover.rr) >= 1
        router.simulate_failure(primary, False)
        print(f"[PASS] 9. Upstream RTT failover ({primary} -> {backup}, query succeeded)")

        # 10. Diagnostics sanitization & arp/ping check
        arp_res = diagnostics.run_arp_scan()
        assert arp_res["returncode"] == 0
        for bad_input in ("8.8.8.8 && dir", "google.com; whoami", "-n 1"):
            try:
                diagnostics.validate_target(bad_input)
                raise AssertionError(f"Injection payload was not rejected: {bad_input}")
            except ValueError:
                pass
        print(f"[PASS] 10. Diagnostics arp -a ({len(arp_res['devices'])} neighbors) & strict sanitization")

        # 11. HTTP Block Page verification
        bp_code, bp_html = http_get(
            f"http://127.0.0.1:{TEST_BLOCK_PORT}/",
            headers={"Host": "instagram.com"},
        )
        assert bp_code == 200 and "Blocked by NetShield DNS" in bp_html and "instagram.com" in bp_html
        print("[PASS] 11. Custom HTTP Block Page (200 OK, 'Blocked by NetShield DNS')")

        # 12. WebSocket live broadcast + REST API checks
        async def check_ws_and_api() -> None:
            async with websockets.connect(f"ws://127.0.0.1:{TEST_WEB_PORT}/ws/live") as ws:
                snap = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert snap["type"] == "snapshot" and len(snap["logs"]) >= 1
                udp_query("googlesyndication.com")
                ev_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert ev_msg["type"] == "query_event"
                assert ev_msg["event"]["domain"] == "googlesyndication.com"
                assert ev_msg["event"]["action"] == "BLOCKED"

        asyncio.run(check_ws_and_api())
        _, stats_body = http_get(f"http://127.0.0.1:{TEST_WEB_PORT}/api/stats")
        stats_json = json.loads(stats_body)
        assert stats_json["total_queries"] >= 5 and stats_json["blocked_queries"] >= 2
        st_prot, prot_body = http_post(
            f"http://127.0.0.1:{TEST_WEB_PORT}/api/protection", {"enabled": True}
        )
        assert st_prot == 200 and prot_body["protection_enabled"] is True
        print("[PASS] 12. FastAPI REST & WebSocket /ws/live streaming verified")

        print("\nALL 12 SMOKE & BENCHMARK CHECKS PASSED!")
    finally:
        uv_server.should_exit = True
        block_page.stop()
        dns_server.stop()
        router.stop()
        db.close()
        tmp_dir.cleanup()


if __name__ == "__main__":
    run_suite()
