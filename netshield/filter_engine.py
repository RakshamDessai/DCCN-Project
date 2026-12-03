"""O(1)-per-label domain matching, whitelist precedence, and CIDR per-device policy engine.

Maps to DCCN Lab Experiments 10 & 11 (Subnetting FLSM/VLSM & CIDR).
"""

from __future__ import annotations

import ipaddress
import re
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from netshield.config import BLOCKLIST_PATH, SOCIAL_BLOCK_PATH, WHITELIST_PATH

AGGRESSIVE_PATTERN = re.compile(
    r"(^|[.\-_])(ads?|adservice|adserver|adsystem|adnxs|doubleclick|pagead|popunder|"
    r"tracker|tracking|telemetry|analytics|beacon|sponsor)([.\-_]|$)"
)


@dataclass
class DevicePolicy:
    """Filtering profile applied to a single client IP or CIDR subnet."""

    target: str
    label: str = "Default Network"
    ad_block: bool = True
    social_block: bool = False
    aggressive_mode: bool = False
    redirect_to_block_page: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FilterDecision:
    """Outcome of evaluating a DNS query against global, whitelist, and device policies."""

    action: str  # "ALLOW" | "BLOCK" | "BLOCK_PAGE"
    reason: str
    matched_rule: str = ""
    policy_target: str = "0.0.0.0/0"


def _load_domain_file(path: Path) -> set[str]:
    if not path.exists():
        return set()
    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            item = line.strip().lower().rstrip(".")
            if not item or item.startswith("#"):
                continue
            # Support hosts-file style lines ("0.0.0.0 bad.com") just in case
            parts = item.split()
            domain = parts[-1] if len(parts) >= 2 else parts[0]
            if "." in domain and not domain.startswith("."):
                domains.add(domain)
    return domains


def _domain_in_set(domain: str, domain_set: set[str]) -> str | None:
    """Walk domain suffixes right-to-left for O(labels) lookup independent of list size."""
    if not domain_set or not domain:
        return None
    clean = domain.strip().lower().rstrip(".")
    labels = clean.split(".")
    fqdn = ""
    for label in reversed(labels):
        fqdn = f"{label}.{fqdn}" if fqdn else label
        if fqdn in domain_set:
            return fqdn
    return None


class FilterEngine:
    """Thread-safe domain filter and CIDR longest-prefix device policy controller."""

    def __init__(
        self,
        blocklist_path: Path = BLOCKLIST_PATH,
        whitelist_path: Path = WHITELIST_PATH,
        social_block_path: Path = SOCIAL_BLOCK_PATH,
    ) -> None:
        self._blocklist_path = blocklist_path
        self._whitelist_path = whitelist_path
        self._social_block_path = social_block_path

        self._lock = threading.RLock()
        self.protection_enabled: bool = True

        self._blocklist: set[str] = set()
        self._whitelist: set[str] = set()
        self._social_block: set[str] = set()

        self._custom_blacklist: set[str] = set()
        self._custom_whitelist: set[str] = set()
        self._custom_social: set[str] = set()

        self._policies: dict[str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, DevicePolicy]] = {}
        self.set_policy(
            DevicePolicy(
                target="0.0.0.0/0",
                label="Default Global Policy",
                ad_block=True,
                social_block=False,
                aggressive_mode=False,
                redirect_to_block_page=False,
            )
        )
        self.reload_lists()

    def reload_lists(self) -> dict[str, int]:
        """Load file-based blocklist, whitelist, and social lists into memory."""
        block = _load_domain_file(self._blocklist_path)
        white = _load_domain_file(self._whitelist_path)
        social = _load_domain_file(self._social_block_path)
        with self._lock:
            self._blocklist = block
            self._whitelist = white
            self._social_block = social
        return self.list_counts()

    def set_custom_rules(self, rules: list[tuple[str, str]]) -> None:
        """Replace runtime custom rules from database rows of (domain, rule_type)."""
        bl: set[str] = set()
        wl: set[str] = set()
        sl: set[str] = set()
        for raw_domain, rule_type in rules:
            dom = raw_domain.strip().lower().rstrip(".")
            if not dom:
                continue
            if rule_type == "blacklist":
                bl.add(dom)
            elif rule_type == "whitelist":
                wl.add(dom)
            elif rule_type == "social":
                sl.add(dom)
        with self._lock:
            self._custom_blacklist = bl
            self._custom_whitelist = wl
            self._custom_social = sl

    def add_custom_rule(self, domain: str, rule_type: str) -> str:
        dom = domain.strip().lower().rstrip(".")
        with self._lock:
            self._custom_blacklist.discard(dom)
            self._custom_whitelist.discard(dom)
            self._custom_social.discard(dom)
            if rule_type == "blacklist":
                self._custom_blacklist.add(dom)
            elif rule_type == "whitelist":
                self._custom_whitelist.add(dom)
            elif rule_type == "social":
                self._custom_social.add(dom)
            else:
                raise ValueError(f"Unsupported rule_type: {rule_type}")
        return dom

    def remove_custom_rule(self, domain: str) -> None:
        dom = domain.strip().lower().rstrip(".")
        with self._lock:
            self._custom_blacklist.discard(dom)
            self._custom_whitelist.discard(dom)
            self._custom_social.discard(dom)

    def set_policy(self, policy: DevicePolicy) -> DevicePolicy:
        """Register or update a per-device IP or CIDR subnet policy."""
        network = ipaddress.ip_network(policy.target.strip(), strict=False)
        normalized = DevicePolicy(
            target=str(network),
            label=policy.label or str(network),
            ad_block=bool(policy.ad_block),
            social_block=bool(policy.social_block),
            aggressive_mode=bool(policy.aggressive_mode),
            redirect_to_block_page=bool(policy.redirect_to_block_page),
        )
        with self._lock:
            self._policies[normalized.target] = (network, normalized)
        return normalized

    def delete_policy(self, target: str) -> bool:
        network = str(ipaddress.ip_network(target.strip(), strict=False))
        if network == "0.0.0.0/0":
            return False
        with self._lock:
            return self._policies.pop(network, None) is not None

    def get_policies(self) -> list[dict[str, Any]]:
        with self._lock:
            items = [p for _, p in self._policies.values()]
        items.sort(key=lambda p: (p.target != "0.0.0.0/0", p.target))
        return [p.to_dict() for p in items]

    def resolve_policy(self, client_ip: str) -> DevicePolicy:
        """Select the longest-prefix CIDR policy matching client_ip."""
        try:
            addr = ipaddress.ip_address(client_ip.split("%")[0])
        except ValueError:
            with self._lock:
                return self._policies["0.0.0.0/0"][1]

        best_prefix = -1
        best_policy: DevicePolicy | None = None
        with self._lock:
            for network, policy in self._policies.values():
                if addr.version == network.version and addr in network:
                    if network.prefixlen > best_prefix:
                        best_prefix = network.prefixlen
                        best_policy = policy
            if best_policy is None:
                best_policy = self._policies["0.0.0.0/0"][1]
        return best_policy

    def evaluate(self, client_ip: str, domain: str, qtype: str = "A") -> FilterDecision:
        """Evaluate whether a query should be allowed, sinkholed, or sent to block page."""
        clean_domain = domain.strip().lower().rstrip(".")
        with self._lock:
            if not self.protection_enabled:
                return FilterDecision(action="ALLOW", reason="protection_disabled")

            # Whitelist always takes highest precedence
            white_match = _domain_in_set(clean_domain, self._custom_whitelist) or _domain_in_set(
                clean_domain, self._whitelist
            )
            if white_match:
                return FilterDecision(
                    action="ALLOW",
                    reason="whitelisted",
                    matched_rule=white_match,
                )

            policy = self.resolve_policy(client_ip)

            # Explicit custom blacklist
            custom_match = _domain_in_set(clean_domain, self._custom_blacklist)
            if custom_match:
                action = (
                    "BLOCK_PAGE"
                    if policy.redirect_to_block_page and qtype in ("A", "AAAA")
                    else "BLOCK"
                )
                return FilterDecision(
                    action=action,
                    reason="custom_blacklist",
                    matched_rule=custom_match,
                    policy_target=policy.target,
                )

            # Ad & tracker blocklist
            if policy.ad_block:
                ad_match = _domain_in_set(clean_domain, self._blocklist)
                if ad_match:
                    action = (
                        "BLOCK_PAGE"
                        if policy.redirect_to_block_page and qtype in ("A", "AAAA")
                        else "BLOCK"
                    )
                    return FilterDecision(
                        action=action,
                        reason="ad_block",
                        matched_rule=ad_match,
                        policy_target=policy.target,
                    )

            # Toggleable social media profile
            if policy.social_block:
                social_match = _domain_in_set(clean_domain, self._custom_social) or _domain_in_set(
                    clean_domain, self._social_block
                )
                if social_match:
                    action = (
                        "BLOCK_PAGE"
                        if policy.redirect_to_block_page and qtype in ("A", "AAAA")
                        else "BLOCK"
                    )
                    return FilterDecision(
                        action=action,
                        reason="social_block",
                        matched_rule=social_match,
                        policy_target=policy.target,
                    )

            # Aggressive keyword heuristic mode
            if policy.aggressive_mode:
                kw_match = AGGRESSIVE_PATTERN.search(clean_domain)
                if kw_match:
                    action = (
                        "BLOCK_PAGE"
                        if policy.redirect_to_block_page and qtype in ("A", "AAAA")
                        else "BLOCK"
                    )
                    return FilterDecision(
                        action=action,
                        reason="aggressive_keyword",
                        matched_rule=kw_match.group(2),
                        policy_target=policy.target,
                    )

            return FilterDecision(
                action="ALLOW",
                reason="clean",
                policy_target=policy.target,
            )

    def list_counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "blocklist": len(self._blocklist),
                "whitelist": len(self._whitelist),
                "social_block": len(self._social_block),
                "custom_blacklist": len(self._custom_blacklist),
                "custom_whitelist": len(self._custom_whitelist),
                "custom_social": len(self._custom_social),
                "total_active_blocked": len(self._blocklist) + len(self._custom_blacklist),
            }
