"""Thread-safe SQLite persistence for query logs, per-device policies, and custom rules."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netshield.config import DB_PATH


class NetShieldDB:
    """SQLite storage layer using WAL mode and an RLock for multi-thread safety."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(
                """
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
                    raw_hex TEXT NOT NULL,
                    extra_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_query_logs_action ON query_logs(action);
                CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs(domain);

                CREATE TABLE IF NOT EXISTS device_policies (
                    target TEXT PRIMARY KEY,
                    label TEXT NOT NULL DEFAULT '',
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
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def log_query(self, event: dict[str, Any]) -> int:
        """Insert a DNS query telemetry event and return its assigned row ID."""
        extra = {
            "answer_ips": event.get("answer_ips", []),
            "response_header_fields": event.get("response_header_fields", {}),
            "response_raw_hex": event.get("response_raw_hex", ""),
            "crc32": event.get("crc32", ""),
        }
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO query_logs (
                    timestamp, client_ip, domain, qtype, action, reason,
                    upstream, latency_ms, ttl, header_json, answers_json, raw_hex, extra_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.get("timestamp", datetime.now(timezone.utc).isoformat()),
                    event.get("client_ip", ""),
                    event.get("domain", ""),
                    event.get("qtype", "A"),
                    event.get("action", "ALLOWED"),
                    event.get("reason", ""),
                    event.get("upstream", ""),
                    float(event.get("latency_ms", 0.0)),
                    int(event.get("ttl", 0)),
                    json.dumps(event.get("header_fields", {})),
                    json.dumps(event.get("answers", [])),
                    event.get("raw_hex", ""),
                    json.dumps(extra),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        extra = json.loads(row["extra_json"] or "{}")
        return {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "client_ip": row["client_ip"],
            "domain": row["domain"],
            "qtype": row["qtype"],
            "action": row["action"],
            "reason": row["reason"],
            "upstream": row["upstream"],
            "latency_ms": row["latency_ms"],
            "ttl": row["ttl"],
            "header_fields": json.loads(row["header_json"] or "{}"),
            "answers": json.loads(row["answers_json"] or "[]"),
            "raw_hex": row["raw_hex"],
            "answer_ips": extra.get("answer_ips", []),
            "response_header_fields": extra.get("response_header_fields", {}),
            "response_raw_hex": extra.get("response_raw_hex", ""),
            "crc32": extra.get("crc32", ""),
        }

    def get_recent_logs(
        self,
        limit: int = 100,
        action: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if action and action.upper() != "ALL":
            act = action.upper()
            if act == "BLOCKED":
                clauses.append("action IN ('BLOCKED', 'BLOCK_PAGE')")
            else:
                clauses.append("action = ?")
                params.append(act)
        if search:
            clauses.append("(domain LIKE ? OR client_ip LIKE ?)")
            term = f"%{search.strip()}%"
            params.extend([term, term])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM query_logs {where} ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_log_by_id(self, log_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM query_logs WHERE id = ?", (log_id,)
            ).fetchone()
        return self._row_to_event(row) if row else None

    def clear_logs(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM query_logs")
            self._conn.commit()
            return cur.rowcount

    def get_stats(self, cache_stats: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            agg = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN action IN ('BLOCKED', 'BLOCK_PAGE') THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN action = 'CACHED' THEN 1 ELSE 0 END) AS cached,
                    SUM(CASE WHEN action = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed,
                    AVG(latency_ms) AS avg_latency
                FROM query_logs
                """
            ).fetchone()

            top_blocked_rows = self._conn.execute(
                """
                SELECT domain, COUNT(*) AS cnt
                FROM query_logs
                WHERE action IN ('BLOCKED', 'BLOCK_PAGE')
                GROUP BY domain
                ORDER BY cnt DESC
                LIMIT 8
                """
            ).fetchall()

            top_clients_rows = self._conn.execute(
                """
                SELECT client_ip, COUNT(*) AS cnt
                FROM query_logs
                GROUP BY client_ip
                ORDER BY cnt DESC
                LIMIT 8
                """
            ).fetchall()

            timeline_rows = self._conn.execute(
                """
                SELECT
                    substr(timestamp, 12, 5) AS bucket,
                    COUNT(*) AS total,
                    SUM(CASE WHEN action IN ('BLOCKED', 'BLOCK_PAGE') THEN 1 ELSE 0 END) AS blocked
                FROM query_logs
                GROUP BY bucket
                ORDER BY MAX(id) DESC
                LIMIT 20
                """
            ).fetchall()

        total = int(agg["total"] or 0)
        blocked = int(agg["blocked"] or 0)
        cached = int(agg["cached"] or 0)
        allowed = int(agg["allowed"] or 0)
        avg_latency = round(float(agg["avg_latency"] or 0.0), 2)
        blocked_pct = round((blocked / total) * 100.0, 1) if total > 0 else 0.0

        # Cache hit ratio across cacheable (non-blocked) queries or total cache lookups
        if cache_stats and (cache_stats.get("hits", 0) + cache_stats.get("misses", 0)) > 0:
            cache_hit_pct = float(cache_stats["hit_ratio_pct"])
        else:
            non_blocked = allowed + cached
            cache_hit_pct = round((cached / non_blocked) * 100.0, 1) if non_blocked > 0 else 0.0

        timeline = [
            {"bucket": r["bucket"], "total": int(r["total"]), "blocked": int(r["blocked"])}
            for r in reversed(timeline_rows)
        ]

        return {
            "total_queries": total,
            "blocked_queries": blocked,
            "blocked_pct": blocked_pct,
            "cached_queries": cached,
            "allowed_queries": allowed,
            "cache_hit_pct": cache_hit_pct,
            "avg_latency_ms": avg_latency,
            "top_blocked": [
                {"domain": r["domain"], "count": int(r["cnt"])} for r in top_blocked_rows
            ],
            "top_clients": [
                {"client_ip": r["client_ip"], "count": int(r["cnt"])}
                for r in top_clients_rows
            ],
            "timeline": timeline,
        }

    # --- Device Policies ---

    def get_policies(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM device_policies ORDER BY updated_at ASC"
            ).fetchall()
        return [
            {
                "target": r["target"],
                "label": r["label"],
                "ad_block": bool(r["ad_block"]),
                "social_block": bool(r["social_block"]),
                "aggressive_mode": bool(r["aggressive_mode"]),
                "redirect_to_block_page": bool(r["redirect_to_block_page"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def upsert_policy(
        self,
        target: str,
        label: str,
        ad_block: bool,
        social_block: bool,
        aggressive_mode: bool,
        redirect_to_block_page: bool,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_policies (
                    target, label, ad_block, social_block, aggressive_mode,
                    redirect_to_block_page, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target) DO UPDATE SET
                    label=excluded.label,
                    ad_block=excluded.ad_block,
                    social_block=excluded.social_block,
                    aggressive_mode=excluded.aggressive_mode,
                    redirect_to_block_page=excluded.redirect_to_block_page,
                    updated_at=excluded.updated_at
                """,
                (
                    target,
                    label,
                    int(ad_block),
                    int(social_block),
                    int(aggressive_mode),
                    int(redirect_to_block_page),
                    now,
                ),
            )
            self._conn.commit()

    def delete_policy(self, target: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM device_policies WHERE target = ?", (target,))
            self._conn.commit()

    # --- Custom Rules ---

    def get_custom_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, domain, rule_type, created_at FROM custom_rules ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def add_custom_rule(self, domain: str, rule_type: str) -> dict[str, Any]:
        clean = domain.strip().lower().rstrip(".")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO custom_rules (domain, rule_type, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    rule_type=excluded.rule_type,
                    created_at=excluded.created_at
                """,
                (clean, rule_type, now),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT id, domain, rule_type, created_at FROM custom_rules WHERE domain = ?",
                (clean,),
            ).fetchone()
        return dict(row) if row else {"domain": clean, "rule_type": rule_type, "created_at": now}

    def delete_custom_rule(self, domain: str) -> bool:
        clean = domain.strip().lower().rstrip(".")
        with self._lock:
            cur = self._conn.execute("DELETE FROM custom_rules WHERE domain = ?", (clean,))
            self._conn.commit()
            return cur.rowcount > 0
