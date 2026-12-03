"""Thread-safe in-memory TTL-aware DNS response cache.

Inspired by instigator's TTL normalization and cache-expiry patterns, refactored
into clean Python 3.11+ with OrderedDict LRU eviction and RLock synchronization.
"""

from __future__ import annotations

import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from dnslib import DNSError, DNSRecord, RCODE


@dataclass
class CacheEntry:
    """Cached wire-format DNS response with monotonic expiration timestamp."""

    wire_bytes: bytes
    expires_at: float
    original_ttl: int
    upstream: str
    hits: int = 0


class DNSCache:
    """Thread-safe LRU + TTL DNS cache that rewrites Transaction IDs and decrements TTLs."""

    def __init__(self, max_size: int = 4096, min_ttl: int = 5, max_ttl: int = 86400) -> None:
        self._max_size = max_size
        self._min_ttl = min_ttl
        self._max_ttl = max_ttl
        self._entries: OrderedDict[tuple[str, str, str], CacheEntry] = OrderedDict()
        self._lock = threading.RLock()
        self._hits = 0
        self._misses = 0

    @staticmethod
    def _make_key(qname: str, qtype: str, qclass: str) -> tuple[str, str, str]:
        return (qname.rstrip(".").lower(), qtype.upper(), qclass.upper())

    def get(
        self, qname: str, qtype: str, qclass: str, request_id: int
    ) -> tuple[bytes, int, str] | None:
        """Retrieve a valid cached DNS reply with updated TX ID and decremented RR TTLs."""
        key = self._make_key(qname, qtype, qclass)
        now = time.monotonic()

        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None

            remaining_ttl = int(entry.expires_at - now)
            if remaining_ttl <= 0:
                del self._entries[key]
                self._misses += 1
                return None

            entry.hits += 1
            self._hits += 1
            self._entries.move_to_end(key)
            wire_bytes = entry.wire_bytes
            upstream = entry.upstream

        try:
            record = DNSRecord.parse(wire_bytes)
            record.header.id = request_id
            effective_ttl = max(1, remaining_ttl)
            for rr in record.rr:
                rr.ttl = effective_ttl
            for rr in record.auth:
                rr.ttl = effective_ttl
            for rr in record.ar:
                if rr.rtype != 41:  # Preserve OPT pseudo-RR fields
                    rr.ttl = effective_ttl
            packed = bytes(record.pack())
        except (DNSError, ValueError, struct.error):
            # Fast fallback: rewrite only the 2-byte transaction ID
            packed = struct.pack("!H", request_id) + wire_bytes[2:]
            effective_ttl = max(1, remaining_ttl)

        return packed, effective_ttl, upstream

    def put(
        self,
        qname: str,
        qtype: str,
        qclass: str,
        wire_bytes: bytes,
        upstream: str,
    ) -> int:
        """Store an upstream DNS wire response according to its RR TTLs."""
        try:
            record = DNSRecord.parse(wire_bytes)
        except (DNSError, ValueError):
            return 0

        rcode_name = str(RCODE.get(record.header.rcode, record.header.rcode))
        if rcode_name not in ("NOERROR", "NXDOMAIN"):
            return 0

        if record.rr:
            raw_ttl = min(int(rr.ttl) for rr in record.rr)
        elif rcode_name == "NXDOMAIN" or not record.rr:
            # Negative / NODATA short cache
            raw_ttl = 30
        else:
            raw_ttl = 0

        if raw_ttl <= 0:
            return 0

        ttl = max(self._min_ttl, min(raw_ttl, self._max_ttl))
        key = self._make_key(qname, qtype, qclass)
        entry = CacheEntry(
            wire_bytes=wire_bytes,
            expires_at=time.monotonic() + ttl,
            original_ttl=ttl,
            upstream=upstream,
        )

        with self._lock:
            self._entries[key] = entry
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_size:
                self._entries.popitem(last=False)

        return ttl

    def clear(self) -> int:
        """Flush all cached records and return the number of evicted entries."""
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
            return count

    def stats(self) -> dict[str, Any]:
        """Return cache utilization and hit-ratio metrics."""
        now = time.monotonic()
        with self._lock:
            expired = [k for k, v in self._entries.items() if v.expires_at <= now]
            for k in expired:
                del self._entries[k]
            total = self._hits + self._misses
            hit_ratio = round((self._hits / total) * 100.0, 2) if total > 0 else 0.0
            return {
                "size": len(self._entries),
                "max_size": self._max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_ratio_pct": hit_ratio,
            }
