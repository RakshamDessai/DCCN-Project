"""Single-command entrypoint starting NetShield DNS, Upstream Router, Block Page, and Dashboard."""

from __future__ import annotations

import argparse
import sys
import uvicorn

from netshield.block_page import BlockPageServer
from netshield.cache import DNSCache
from netshield.config import NetShieldConfig
from netshield.database import NetShieldDB
from netshield.dns_server import NetShieldDNSServer
from netshield.filter_engine import FilterEngine
from netshield.upstream_router import UpstreamRouter
from netshield.web_api import AppRuntimeState, create_app


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="NetShield DNS — Network-Wide DNS Sinkhole & Live Packet Inspector"
    )
    parser.add_argument("--dns-host", default="0.0.0.0", help="Bind IP for DNS server")
    parser.add_argument(
        "--dns-port",
        type=int,
        default=53,
        help="UDP/TCP port for DNS server (default 53; use 5354 for non-admin testing)",
    )
    parser.add_argument("--web-host", default="0.0.0.0", help="Bind IP for web dashboard")
    parser.add_argument("--web-port", type=int, default=8080, help="Port for FastAPI dashboard")
    parser.add_argument(
        "--block-port",
        type=int,
        default=80,
        help="Port for optional HTTP block page server (gracefully skipped if busy/unprivileged)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    cfg = NetShieldConfig(
        dns_host=args.dns_host,
        dns_port=args.dns_port,
        web_host=args.web_host,
        web_port=args.web_port,
        block_page_port=args.block_port,
    )

    db = NetShieldDB()
    filter_engine = FilterEngine()
    cache = DNSCache(
        max_size=cfg.cache_max_size,
        min_ttl=cfg.min_ttl,
        max_ttl=cfg.max_ttl,
    )
    upstream_router = UpstreamRouter(
        upstreams=cfg.upstreams,
        timeout_sec=cfg.upstream_timeout_sec,
        probe_interval_sec=cfg.probe_interval_sec,
    )
    upstream_router.start()

    runtime_state = AppRuntimeState(
        config=cfg,
        db=db,
        filter_engine=filter_engine,
        cache=cache,
        upstream_router=upstream_router,
    )

    dns_server = NetShieldDNSServer(
        config=cfg,
        filter_engine=filter_engine,
        cache=cache,
        upstream_forwarder=upstream_router.forward,
        event_callback=runtime_state.handle_dns_event,
    )

    try:
        dns_server.start()
    except (PermissionError, OSError) as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        upstream_router.stop()
        db.close()
        sys.exit(1)

    block_page = BlockPageServer(
        host=cfg.web_host,
        port=cfg.block_page_port,
        dashboard_url=f"http://{cfg.local_block_ip}:{cfg.web_port}",
    )
    runtime_state.block_page_active = block_page.start()

    app = create_app(runtime_state)
    print(f"[NetShield] Web Dashboard running at http://localhost:{cfg.web_port}")
    print(f"[NetShield] Hotspot / LAN IP detected: {cfg.local_block_ip}")

    try:
        uvicorn.run(
            app,
            host=cfg.web_host,
            port=cfg.web_port,
            log_level="warning",
        )
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[NetShield] Shutting down...")
        block_page.stop()
        dns_server.stop()
        upstream_router.stop()
        db.close()


if __name__ == "__main__":
    main()
