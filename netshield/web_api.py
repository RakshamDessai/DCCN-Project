"""FastAPI REST API & WebSocket live query broadcaster for NetShield DNS."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from netshield import diagnostics
from netshield.cache import DNSCache
from netshield.config import STATIC_DIR, NetShieldConfig
from netshield.database import NetShieldDB
from netshield.filter_engine import DevicePolicy, FilterEngine


class ProtectionToggleRequest(BaseModel):
    enabled: bool


class CustomRuleRequest(BaseModel):
    domain: str = Field(..., min_length=2, max_length=253)
    rule_type: str = Field(..., pattern="^(blacklist|whitelist|social)$")


class PolicyUpsertRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=64)
    label: str = ""
    ad_block: bool = True
    social_block: bool = False
    aggressive_mode: bool = False
    redirect_to_block_page: bool = False


class SimulateFailureRequest(BaseModel):
    host: str = Field(..., min_length=3, max_length=64)
    down: bool = True


class DiagnosticTargetRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)


class WebSocketManager:
    """Manages active dashboard WebSocket connections for live event fan-out."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, payload: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._connections)
        if not targets:
            return
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.discard(ws)


class AppRuntimeState:
    """Shared container linking DNS worker threads to FastAPI's asyncio event loop."""

    def __init__(
        self,
        config: NetShieldConfig,
        db: NetShieldDB,
        filter_engine: FilterEngine,
        cache: DNSCache,
        upstream_router: Any = None,
        diagnostics: Any = None,
    ) -> None:
        self.config = config
        self.db = db
        self.filter_engine = filter_engine
        self.cache = cache
        self.upstream_router = upstream_router
        self.diagnostics = diagnostics
        self.block_page_active: bool = False
        self.ws_manager = WebSocketManager()
        self.loop: asyncio.AbstractEventLoop | None = None

    def build_stats_payload(self) -> dict[str, Any]:
        """Build a unified stats + upstream + cache snapshot for REST and WebSocket."""
        cache_stats = self.cache.stats()
        stats = self.db.get_stats(cache_stats)
        stats["cache"] = cache_stats
        stats["lists"] = self.filter_engine.list_counts()
        stats["protection_enabled"] = self.filter_engine.protection_enabled
        if self.upstream_router is not None:
            stats["upstreams"] = self.upstream_router.status()
        else:
            stats["upstreams"] = [
                {
                    "host": host,
                    "port": port,
                    "label": label,
                    "healthy": True,
                    "rtt_ms": None,
                    "active": idx == 0,
                    "simulated_down": False,
                }
                for idx, (host, port, label) in enumerate(self.config.upstreams)
            ]
        return stats

    def handle_dns_event(self, event: dict[str, Any]) -> None:
        """Persist DNS event to SQLite and push to WebSocket subscribers thread-safely."""
        row_id = self.db.log_query(event)
        event_out = dict(event)
        event_out["id"] = row_id

        if self.loop is not None and not self.loop.is_closed():
            stats = self.build_stats_payload()
            payload = {"type": "query_event", "event": event_out, "stats": stats}
            asyncio.run_coroutine_threadsafe(
                self.ws_manager.broadcast(payload),
                self.loop,
            )


def create_app(state: AppRuntimeState) -> FastAPI:
    """Construct the FastAPI application with REST endpoints, WebSocket, and static UI."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state.loop = asyncio.get_running_loop()
        # Hydrate filter engine with persisted DB policies and custom rules
        for p in state.db.get_policies():
            state.filter_engine.set_policy(
                DevicePolicy(
                    target=p["target"],
                    label=p["label"],
                    ad_block=p["ad_block"],
                    social_block=p["social_block"],
                    aggressive_mode=p["aggressive_mode"],
                    redirect_to_block_page=p["redirect_to_block_page"],
                )
            )
        rules = [(r["domain"], r["rule_type"]) for r in state.db.get_custom_rules()]
        state.filter_engine.set_custom_rules(rules)
        yield
        state.loop = None

    app = FastAPI(title="NetShield DNS", version="1.0.0", lifespan=lifespan)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def serve_dashboard() -> FileResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Dashboard static/index.html missing")
        return FileResponse(str(index_path))

    @app.get("/api/health")
    async def get_health() -> dict[str, Any]:
        return {
            "status": "ok",
            "dns_host": state.config.dns_host,
            "dns_port": state.config.dns_port,
            "web_port": state.config.web_port,
            "block_page_port": state.config.block_page_port,
            "block_page_active": state.block_page_active,
            "local_ip": state.config.local_block_ip,
            "protection_enabled": state.filter_engine.protection_enabled,
            "lists": state.filter_engine.list_counts(),
            "cache": state.cache.stats(),
        }

    @app.get("/api/stats")
    async def get_stats() -> dict[str, Any]:
        return state.build_stats_payload()

    @app.get("/api/logs")
    async def get_logs(
        limit: int = Query(default=100, ge=1, le=500),
        action: str | None = Query(default=None),
        search: str | None = Query(default=None),
    ) -> dict[str, Any]:
        logs = state.db.get_recent_logs(limit=limit, action=action, search=search)
        return {"logs": logs, "count": len(logs)}

    @app.get("/api/logs/{log_id}")
    async def get_log_detail(log_id: int) -> dict[str, Any]:
        item = state.db.get_log_by_id(log_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Query log entry not found")
        return item

    @app.delete("/api/logs")
    async def clear_logs() -> dict[str, Any]:
        deleted = state.db.clear_logs()
        return {"deleted": deleted}

    @app.post("/api/protection")
    async def toggle_protection(body: ProtectionToggleRequest) -> dict[str, Any]:
        state.filter_engine.protection_enabled = bool(body.enabled)
        state.config.protection_enabled = bool(body.enabled)
        return {"protection_enabled": state.filter_engine.protection_enabled}

    @app.post("/api/cache/flush")
    async def flush_cache() -> dict[str, Any]:
        evicted = state.cache.clear()
        return {"evicted": evicted, "cache": state.cache.stats()}

    # --- Custom Rules ---

    @app.get("/api/rules")
    async def get_rules() -> dict[str, Any]:
        return {
            "custom_rules": state.db.get_custom_rules(),
            "lists": state.filter_engine.list_counts(),
        }

    @app.post("/api/rules")
    async def add_rule(body: CustomRuleRequest) -> dict[str, Any]:
        clean = state.filter_engine.add_custom_rule(body.domain, body.rule_type)
        saved = state.db.add_custom_rule(clean, body.rule_type)
        return {"rule": saved, "lists": state.filter_engine.list_counts()}

    @app.delete("/api/rules")
    async def delete_rule(domain: str = Query(..., min_length=2)) -> dict[str, Any]:
        state.filter_engine.remove_custom_rule(domain)
        removed = state.db.delete_custom_rule(domain)
        return {"removed": removed, "lists": state.filter_engine.list_counts()}

    @app.post("/api/rules/reload")
    async def reload_rules() -> dict[str, Any]:
        counts = state.filter_engine.reload_lists()
        return {"lists": counts}

    # --- Per-Device / CIDR Policies ---

    @app.get("/api/policies")
    async def get_policies() -> dict[str, Any]:
        return {"policies": state.filter_engine.get_policies()}

    @app.post("/api/policies")
    async def upsert_policy(body: PolicyUpsertRequest) -> dict[str, Any]:
        try:
            normalized = state.filter_engine.set_policy(
                DevicePolicy(
                    target=body.target,
                    label=body.label,
                    ad_block=body.ad_block,
                    social_block=body.social_block,
                    aggressive_mode=body.aggressive_mode,
                    redirect_to_block_page=body.redirect_to_block_page,
                )
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid IP/CIDR target: {exc}") from exc

        state.db.upsert_policy(
            normalized.target,
            normalized.label,
            normalized.ad_block,
            normalized.social_block,
            normalized.aggressive_mode,
            normalized.redirect_to_block_page,
        )
        return {"policy": normalized.to_dict(), "policies": state.filter_engine.get_policies()}

    @app.delete("/api/policies")
    async def delete_policy(target: str = Query(...)) -> dict[str, Any]:
        ok = state.filter_engine.delete_policy(target)
        if not ok:
            raise HTTPException(status_code=400, detail="Cannot delete default or missing policy")
        state.db.delete_policy(target)
        return {"deleted": True, "policies": state.filter_engine.get_policies()}

    # --- Upstream Health & Failover (Expts 12 & 13) ---

    @app.get("/api/upstreams")
    async def get_upstreams() -> dict[str, Any]:
        if state.upstream_router is None:
            return {"upstreams": state.build_stats_payload()["upstreams"]}
        return {"upstreams": state.upstream_router.status()}

    @app.post("/api/upstreams/probe")
    async def probe_upstreams() -> dict[str, Any]:
        if state.upstream_router is None:
            raise HTTPException(status_code=503, detail="UpstreamRouter not initialized")
        upstreams = await asyncio.to_thread(state.upstream_router.probe_all)
        return {"upstreams": upstreams}

    @app.post("/api/upstreams/simulate-failure")
    async def simulate_upstream_failure(body: SimulateFailureRequest) -> dict[str, Any]:
        if state.upstream_router is None:
            raise HTTPException(status_code=503, detail="UpstreamRouter not initialized")
        upstreams = await asyncio.to_thread(
            state.upstream_router.simulate_failure, body.host, body.down
        )
        return {"upstreams": upstreams}

    # --- Network Diagnostics (Expt 9) ---

    @app.get("/api/diagnostics/arp")
    async def diag_arp() -> dict[str, Any]:
        return await asyncio.to_thread(diagnostics.run_arp_scan)

    @app.post("/api/diagnostics/nslookup")
    async def diag_nslookup(body: DiagnosticTargetRequest) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(
                diagnostics.run_nslookup,
                body.target,
                "127.0.0.1",
                state.config.dns_port,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/diagnostics/ping")
    async def diag_ping(body: DiagnosticTargetRequest) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(diagnostics.run_ping, body.target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- WebSocket Stream ---

    @app.websocket("/ws/live")
    async def websocket_live(ws: WebSocket) -> None:
        await state.ws_manager.connect(ws)
        try:
            await ws.send_json(
                {
                    "type": "snapshot",
                    "stats": state.build_stats_payload(),
                    "logs": state.db.get_recent_logs(limit=60),
                }
            )
            while True:
                # Keep socket alive and process client pings if sent
                await ws.receive_text()
        except WebSocketDisconnect:
            await state.ws_manager.disconnect(ws)
        except Exception:
            await state.ws_manager.disconnect(ws)

    return app
