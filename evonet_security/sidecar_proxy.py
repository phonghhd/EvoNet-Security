"""Standalone AI Security Sidecar Reverse Proxy (`evonet-security/v1`).

Sits in front of any AI / LLM / RAG / MCP / FastAPI upstream backend to enforce:
- Bounded request body anti-DoW limits (`413 Payload Too Large`)
- Decree 13 / GDPR safe salted SHA-256 `actor_hash` tracking (anti-spoofing `trust_proxy`)
- Canary / Honeypot traps (`403` synthetic decoy + bounded async tarpit — never hits upstream)
- Automated scanner & exploit probe scoring + 4xx distinct-path recon-burst escalation
- Indirect Prompt Injection & Unicode Tag smuggling defense (Community: sanitize; Pro/Enterprise: strict `403` block)
- MCP Tool-Chain Guard (SSRF, path traversal, shell injection, budget cap, Read-Sensitive → Exfil chain)
- Optional multi-pod Redis HA synchronization (gated by `ha_redis_sync` Pro/Enterprise entitlement)
- Fail-closed Control Plane (`/_evonet_sec/*`) with hot `license.key` reload and Prometheus metrics
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
import urllib.parse
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from evonet_security._vai_bridge import (
    ACTOR_HASH_REGEX,
    DEFAULT_CANARY_PATHS,
    EVONET_SECURITY_SCHEMA,
    MAX_TARPIT_DELAY_MS,
    USING_CORE_VAI_AGENT_DEFENSE,
    DefensePolicyV1,
    IndirectInjectionResult,
    IndirectPromptInjectionScanner,
    McpToolChainGuard,
    McpToolGuardDecision,
    ScannerProbeResult,
    SecurityEventV1,
    compute_actor_hash,
    compute_defense_action,
    detect_automated_scanner_probe,
    extract_coarse_ua_family,
    is_canary_path,
    normalize_defense_policy,
    sanitize_path_pattern,
)
from evonet_security.edition import (
    UPGRADE_URL,
    EntitlementRequiredError,
    SecurityEntitlement,
    SecurityLicenseVerifier,
)
from evonet_security.threat_intel import (
    OsvSbomCorrelator,
    build_local_threat_intel_snapshot,
    parse_cyclonedx_sbom_dict,
    verify_signed_threat_intel_snapshot,
)

_BLOCK_DURATION_MS = 15 * 60_000
_MAX_EVENTS_PER_ACTOR = 50
_RECON_BURST_FIRST_CROSS_BONUS = 40.0
_RECON_BURST_CONTINUED_BONUS = 25.0

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_RESPONSE_STRIP_HEADERS = _HOP_BY_HOP_HEADERS | frozenset({"content-encoding"})

_AI_PATH_MARKERS: Tuple[str, ...] = (
    "/v1/chat",
    "/v1/completions",
    "/v1/responses",
    "/v1/embeddings",
    "/chat",
    "/rag",
    "/ingest",
    "/documents",
    "/knowledge",
    "/query",
    "/prompt",
    "/agent",
    "/completions",
    "/generate",
    "/mcp",
    "/api/ai",
    "/api/rag",
    "/api/chat",
    "/api/v1/",
)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _utc_iso_from_ms(ts_ms: int) -> str:
    return datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _apply_exponential_decay(
    risk_score: float,
    updated_at_ms: int,
    now_ms: int,
    half_life_seconds: int,
) -> float:
    if not math.isfinite(risk_score) or risk_score <= 0:
        return 0.0
    if updated_at_ms <= 0 or now_ms <= updated_at_ms:
        return round(risk_score, 2)
    elapsed_sec = (now_ms - updated_at_ms) / 1000.0
    half_life = max(30.0, float(half_life_seconds))
    decayed = risk_score * (0.5 ** (elapsed_sec / half_life))
    return 0.0 if decayed < 0.01 else round(decayed, 2)


def _validate_upstream_url(upstream_url: str) -> str:
    cleaned = str(upstream_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid upstream_url '{upstream_url}': must be an http:// or https:// URL.")
    return cleaned


def _is_mcp_path(path: str) -> bool:
    norm = sanitize_path_pattern(path)
    return (
        norm == "/mcp"
        or norm.startswith("/mcp/")
        or "/mcp/" in norm
        or norm.endswith("/mcp")
        or norm.startswith("/api/enterprise/mcp")
    )


def _is_ai_payload_path(path: str) -> bool:
    if _is_mcp_path(path):
        return True
    norm = sanitize_path_pattern(path)
    return any(marker in norm for marker in _AI_PATH_MARKERS)


def _extract_mcp_invocations(
    payload: Any,
    headers: Dict[str, str],
    actor_hash: str,
) -> List[Tuple[str, str, Any, str, str]]:
    """Extract `(session_id, tool_name, arguments, connector_type, target)` tuples from REST or JSON-RPC MCP bodies."""
    items = payload if isinstance(payload, list) else [payload]
    header_sid = (headers.get("x-mcp-session-id") or headers.get("mcp-session-id") or "").strip()
    out: List[Tuple[str, str, Any, str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        params = item.get("params") if isinstance(item.get("params"), dict) else None
        if params is not None:
            tool_name = str(
                params.get("name")
                or params.get("tool_name")
                or params.get("tool")
                or item.get("method")
                or "mcp_call"
            )
            arguments = params.get("arguments", params.get("args", params.get("input", params)))
            connector_type = str(params.get("connector_type") or item.get("connector_type") or "")
            target = str(params.get("target") or item.get("target") or "")
            sid = header_sid or str(params.get("session_id") or item.get("session_id") or "").strip() or actor_hash
        else:
            tool_name = str(
                item.get("tool_name")
                or item.get("tool")
                or item.get("name")
                or item.get("method")
                or "mcp_call"
            )
            arguments = item.get("arguments", item.get("args", item.get("input", item)))
            connector_type = str(item.get("connector_type") or "")
            target = str(item.get("target") or "")
            sid = header_sid or str(item.get("session_id") or "").strip() or actor_hash
        out.append((sid, tool_name, arguments, connector_type, target))
    return out


def _scan_and_sanitize_json(
    obj: Any,
    scanner: IndirectPromptInjectionScanner,
    *,
    max_depth: int = 16,
    max_nodes: int = 2000,
) -> Tuple[bool, int, List[str], str, Any]:
    """Recursively scan all JSON string values with `IndirectPromptInjectionScanner` within safe bounds."""
    detected_any = False
    max_risk = 0
    categories: List[str] = []
    digests: List[str] = []
    visited = [0]

    def _walk(node: Any, depth: int) -> Any:
        nonlocal detected_any, max_risk
        if visited[0] >= max_nodes or depth > max_depth:
            return node
        visited[0] += 1
        if isinstance(node, str):
            res = scanner.scan(node)
            if res.detected:
                detected_any = True
                if res.risk_score > max_risk:
                    max_risk = res.risk_score
                for cat in res.categories:
                    if cat not in categories:
                        categories.append(cat)
                if res.evidence_digest:
                    digests.append(res.evidence_digest)
                return res.sanitized_text
            return node
        if isinstance(node, list):
            return [_walk(elem, depth + 1) for elem in node]
        if isinstance(node, dict):
            return {k: _walk(v, depth + 1) for k, v in node.items()}
        return node

    cleaned = _walk(obj, 0)
    combined_digest = (
        hashlib.sha256(":".join(digests).encode("utf-8")).hexdigest()[:16] if digests else ""
    )
    return detected_any, max_risk, categories, combined_digest, cleaned


@dataclass
class _ActorRecord:
    actor_hash: str
    risk_score: float = 0.0
    canary_hits: int = 0
    recon_4xx_count: int = 0
    blocked_until_ms: int = 0
    updated_at_ms: int = 0
    probe_paths: Dict[str, int] = field(default_factory=dict)
    recent_events: List[Dict[str, Any]] = field(default_factory=list)

    def to_storage_dict(self) -> Dict[str, Any]:
        return {
            "actor_hash": self.actor_hash,
            "risk_score": self.risk_score,
            "canary_hits": self.canary_hits,
            "recon_4xx_count": self.recon_4xx_count,
            "blocked_until_ms": self.blocked_until_ms,
            "updated_at_ms": self.updated_at_ms,
            "probe_paths": dict(self.probe_paths),
            "recent_events": list(self.recent_events[:_MAX_EVENTS_PER_ACTOR]),
        }

    @classmethod
    def from_storage_dict(cls, data: Dict[str, Any]) -> "_ActorRecord":
        return cls(
            actor_hash=str(data.get("actor_hash") or ""),
            risk_score=float(data.get("risk_score") or 0.0),
            canary_hits=int(data.get("canary_hits") or 0),
            recon_4xx_count=int(data.get("recon_4xx_count") or 0),
            blocked_until_ms=int(data.get("blocked_until_ms") or 0),
            updated_at_ms=int(data.get("updated_at_ms") or 0),
            probe_paths={str(k): int(v) for k, v in (data.get("probe_paths") or {}).items()},
            recent_events=list(data.get("recent_events") or [])[:_MAX_EVENTS_PER_ACTOR],
        )


class SidecarDefenseState:
    """Thread-safe bounded-LRU state engine for the standalone AI security sidecar proxy."""

    def __init__(
        self,
        *,
        policy: Optional[Union[Dict[str, Any], DefensePolicyV1]] = None,
        entitlement: Optional[SecurityEntitlement] = None,
        max_actors: int = 4096,
        salt: Optional[str] = None,
        redis_url: Optional[str] = None,
        tarpit_delay_ms: Optional[int] = None,
        threat_intel_snapshot: Optional[Dict[str, Any]] = None,
        threat_intel_verified: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._max_actors = max(64, int(max_actors))
        self._actors: "OrderedDict[str, _ActorRecord]" = OrderedDict()
        self._entitlement: SecurityEntitlement = entitlement or SecurityEntitlement()
        self._policy: DefensePolicyV1 = normalize_defense_policy(policy)
        # Never allow Pro-only strict blocking on Community edition even via initial policy dict
        if not self._entitlement.security_shield_pro and self._policy.rag_injection_action == "block":
            self._policy.rag_injection_action = "sanitize"

        self._salt = str(salt or os.environ.get("EVONET_AGENT_DEFENSE_SALT", "") or "evonet-sidecar-defense-v1")
        self._tarpit_delay_override_ms: Optional[int] = (
            min(MAX_TARPIT_DELAY_MS, max(0, int(tarpit_delay_ms))) if tarpit_delay_ms is not None else None
        )

        self.prompt_scanner = IndirectPromptInjectionScanner()
        self.mcp_guard = McpToolChainGuard(max_calls_per_session=self._policy.mcp_max_calls_per_session)

        self._threat_intel_snapshot: Optional[Dict[str, Any]] = (
            dict(threat_intel_snapshot) if isinstance(threat_intel_snapshot, dict) else None
        )
        self._threat_intel_verified: bool = bool(threat_intel_verified and self._threat_intel_snapshot is not None)

        self._redis_url: str = str(
            redis_url if redis_url is not None else os.environ.get("EVONET_REDIS_URL", "")
        ).strip()
        self._redis_client: Optional[Any] = None
        self._configure_redis_locked()

        # Prometheus counters
        self.evonet_security_requests_total: int = 0
        self.evonet_security_blocks_total: int = 0
        self.evonet_security_tarpits_total: int = 0
        self.evonet_security_canary_hits_total: int = 0
        self.evonet_security_rag_injections_total: int = 0
        self.evonet_security_mcp_blocks_total: int = 0
        self._scanner_probes_total: int = 0

    def _configure_redis_locked(self) -> None:
        """Connect Redis HA backend ONLY when entitled (`ha_redis_sync=True`) and URL is configured."""
        if not self._entitlement.ha_redis_sync or not self._redis_url:
            if self._redis_client is not None:
                try:
                    self._redis_client.close()
                except Exception:
                    pass
                self._redis_client = None
            return
        if self._redis_client is not None:
            return
        try:
            import redis  # type: ignore[import-not-found]

            self._redis_client = redis.Redis.from_url(
                self._redis_url,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
                decode_responses=True,
            )
        except Exception:
            self._redis_client = None

    @property
    def salt(self) -> str:
        return self._salt

    @property
    def redis_active(self) -> bool:
        with self._lock:
            return bool(self._redis_client is not None and self._entitlement.ha_redis_sync)

    @property
    def entitlement(self) -> SecurityEntitlement:
        with self._lock:
            return self._entitlement

    def set_entitlement(self, entitlement: SecurityEntitlement) -> None:
        with self._lock:
            self._entitlement = entitlement
            if not entitlement.security_shield_pro and self._policy.rag_injection_action == "block":
                self._policy.rag_injection_action = "sanitize"
            self._configure_redis_locked()

    def get_threat_intel_snapshot(self) -> Tuple[Optional[Dict[str, Any]], bool]:
        with self._lock:
            if self._threat_intel_snapshot is None:
                return None, False
            return dict(self._threat_intel_snapshot), bool(self._threat_intel_verified)

    def set_threat_intel_snapshot(
        self,
        snapshot_payload: Dict[str, Any],
        *,
        air_gapped_verified: bool = False,
    ) -> None:
        with self._lock:
            self._threat_intel_snapshot = dict(snapshot_payload)
            self._threat_intel_verified = bool(air_gapped_verified)

    def enable_redis_sync(self, redis_url: str) -> bool:
        """Enable Redis HA sync (strictly enforces `ha_redis_sync` Pro/Enterprise entitlement)."""
        with self._lock:
            self._entitlement.require_feature("ha_redis_sync")
            cleaned = str(redis_url or "").strip()
            if cleaned:
                self._redis_url = cleaned
            self._configure_redis_locked()
            return self._redis_client is not None

    def resolve_tarpit_delay_ms(self) -> int:
        if self._tarpit_delay_override_ms is not None:
            return self._tarpit_delay_override_ms
        env_val = os.environ.get("EVONET_AGENT_DEFENSE_TARPIT_MS", "").strip()
        if env_val:
            try:
                return min(MAX_TARPIT_DELAY_MS, max(0, int(float(env_val))))
            except ValueError:
                pass
        with self._lock:
            return min(MAX_TARPIT_DELAY_MS, max(0, int(self._policy.tarpit_max_delay_ms)))

    def get_policy_obj(self) -> DefensePolicyV1:
        with self._lock:
            if self._redis_client is not None:
                try:
                    raw = self._redis_client.get("evonet_sec:policy:global")
                    if raw:
                        loaded = normalize_defense_policy(json.loads(raw), self._policy)
                        if not self._entitlement.security_shield_pro and loaded.rag_injection_action == "block":
                            loaded.rag_injection_action = "sanitize"
                        self._policy = loaded
                except Exception:
                    pass
            return normalize_defense_policy(self._policy)

    def get_policy(self) -> Dict[str, Any]:
        return self.get_policy_obj().to_dict()

    def update_policy(self, partial: Union[Dict[str, Any], DefensePolicyV1]) -> Dict[str, Any]:
        with self._lock:
            self._policy = normalize_defense_policy(partial, self._policy)
            if not self._entitlement.security_shield_pro and self._policy.rag_injection_action == "block":
                self._policy.rag_injection_action = "sanitize"
            self.mcp_guard.max_calls_per_session = self._policy.mcp_max_calls_per_session
            pol_dict = self._policy.to_dict()
            if self._redis_client is not None:
                try:
                    self._redis_client.set("evonet_sec:policy:global", json.dumps(pol_dict), ex=86400)
                except Exception:
                    pass
            return pol_dict

    def _load_actor_locked(self, actor_hash: str) -> Optional[_ActorRecord]:
        rec = self._actors.get(actor_hash)
        if self._redis_client is not None:
            try:
                raw = self._redis_client.get(f"evonet_sec:actor:{actor_hash}")
                if raw:
                    rec = _ActorRecord.from_storage_dict(json.loads(raw))
                    self._actors[actor_hash] = rec
                    self._actors.move_to_end(actor_hash)
                    while len(self._actors) > self._max_actors:
                        self._actors.popitem(last=False)
                    return rec
            except Exception:
                pass
        if rec is not None:
            self._actors.move_to_end(actor_hash)
        return rec

    def _save_actor_locked(self, rec: _ActorRecord, policy: DefensePolicyV1) -> None:
        self._actors[rec.actor_hash] = rec
        self._actors.move_to_end(rec.actor_hash)
        while len(self._actors) > self._max_actors:
            self._actors.popitem(last=False)
        if self._redis_client is not None:
            try:
                ttl = max(900, int(policy.window_seconds) * 2)
                self._redis_client.set(
                    f"evonet_sec:actor:{rec.actor_hash}",
                    json.dumps(rec.to_storage_dict(), ensure_ascii=False),
                    ex=ttl,
                )
            except Exception:
                pass

    @staticmethod
    def _prune_probe_paths(rec: _ActorRecord, now_ms: int, window_seconds: int) -> None:
        cutoff = now_ms - max(30, int(window_seconds)) * 1000
        for path_key in [k for k, ts in rec.probe_paths.items() if ts < cutoff]:
            rec.probe_paths.pop(path_key, None)

    def inspect_actor(self, actor_hash: str, *, now_ms: Optional[int] = None) -> Dict[str, Any]:
        ah = str(actor_hash or "").strip().lower()
        now = _now_ms() if now_ms is None else int(now_ms)
        with self._lock:
            policy = self.get_policy_obj()
            rec = self._load_actor_locked(ah)
            if rec is None:
                action = compute_defense_action(0.0, 0, now, ah, policy)
                return {
                    "actor_hash": ah,
                    "risk_score": 0.0,
                    "action": action,
                    "canary_hits": 0,
                    "recon_4xx_count": 0,
                    "distinct_probe_paths": 0,
                    "blocked_until_ms": 0,
                    "recent_events": [],
                }
            self._prune_probe_paths(rec, now, policy.window_seconds)
            decayed = _apply_exponential_decay(rec.risk_score, rec.updated_at_ms, now, policy.decay_half_life_seconds)
            blocked_until = rec.blocked_until_ms if rec.blocked_until_ms > now else 0
            rec.risk_score = decayed
            rec.blocked_until_ms = blocked_until
            rec.updated_at_ms = now
            action = compute_defense_action(decayed, blocked_until, now, ah, policy)
            return {
                "actor_hash": ah,
                "risk_score": decayed,
                "action": action,
                "canary_hits": rec.canary_hits,
                "recon_4xx_count": rec.recon_4xx_count,
                "distinct_probe_paths": len(rec.probe_paths),
                "blocked_until_ms": blocked_until,
                "recent_events": list(rec.recent_events[:_MAX_EVENTS_PER_ACTOR]),
            }

    def record_signal(
        self,
        *,
        actor_hash: str,
        category: str,
        risk_delta: float,
        path_pattern: str,
        evidence_digest: str = "",
        is_4xx_recon: bool = False,
        now_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        ah = str(actor_hash or "").strip().lower()
        now = _now_ms() if now_ms is None else int(now_ms)
        clean_path = sanitize_path_pattern(path_pattern)
        clean_digest = re.sub(r"[^a-f0-9]", "", str(evidence_digest or "").lower())[:64]

        with self._lock:
            policy = self.get_policy_obj()
            rec = self._load_actor_locked(ah)
            if rec is None:
                rec = _ActorRecord(actor_hash=ah, updated_at_ms=now)

            self._prune_probe_paths(rec, now, policy.window_seconds)
            base_risk = _apply_exponential_decay(rec.risk_score, rec.updated_at_ms, now, policy.decay_half_life_seconds)
            blocked_until = rec.blocked_until_ms if rec.blocked_until_ms > now else 0
            effective_delta = max(0.0, float(risk_delta) if math.isfinite(float(risk_delta)) else 0.0)

            if is_4xx_recon:
                rec.recon_4xx_count += 1
                if clean_path in rec.probe_paths:
                    rec.probe_paths[clean_path] = now
                    effective_delta = 0.0
                else:
                    rec.probe_paths[clean_path] = now
                    distinct_now = len(rec.probe_paths)
                    if distinct_now == policy.recon_distinct_4xx_threshold:
                        effective_delta += _RECON_BURST_FIRST_CROSS_BONUS
                    elif distinct_now > policy.recon_distinct_4xx_threshold:
                        effective_delta += _RECON_BURST_CONTINUED_BONUS

            if category == "canary_hit":
                rec.canary_hits += 1
                self.evonet_security_canary_hits_total += 1
            elif category == "scanner_probe":
                self._scanner_probes_total += 1

            total_risk = min(1000.0, round(base_risk + effective_delta, 2))
            if total_risk >= policy.block_threshold:
                blocked_until = max(blocked_until, now + _BLOCK_DURATION_MS)

            action = compute_defense_action(total_risk, blocked_until, now, ah, policy)
            rec.risk_score = total_risk
            rec.blocked_until_ms = blocked_until
            rec.updated_at_ms = now

            if effective_delta > 0 or category != "recon_burst":
                ev = SecurityEventV1(
                    schema=EVONET_SECURITY_SCHEMA,
                    event_id=f"sec_{now:x}_{uuid.uuid4().hex[:8]}",
                    ts_utc=_utc_iso_from_ms(now),
                    source="sidecar_proxy",
                    actor_hash=ah,
                    category=str(category),
                    risk_delta=round(effective_delta, 2),
                    total_risk=total_risk,
                    action=action,
                    path_pattern=clean_path,
                    evidence_digest=clean_digest,
                ).to_dict()
                rec.recent_events.insert(0, ev)
                if len(rec.recent_events) > _MAX_EVENTS_PER_ACTOR:
                    del rec.recent_events[_MAX_EVENTS_PER_ACTOR:]

            self._save_actor_locked(rec, policy)
            return {
                "actor_hash": ah,
                "risk_score": total_risk,
                "action": action,
                "canary_hits": rec.canary_hits,
                "recon_4xx_count": rec.recon_4xx_count,
                "distinct_probe_paths": len(rec.probe_paths),
                "blocked_until_ms": blocked_until,
                "recent_events": list(rec.recent_events),
            }

    def reset_actor(self, actor_hash: str) -> Dict[str, Any]:
        ah = str(actor_hash or "").strip().lower()
        with self._lock:
            existed = self._actors.pop(ah, None) is not None
            if ah in self._policy.blocked_actor_hashes:
                self._policy.blocked_actor_hashes = [h for h in self._policy.blocked_actor_hashes if h != ah]
                existed = True
            if self._redis_client is not None:
                try:
                    if self._redis_client.delete(f"evonet_sec:actor:{ah}"):
                        existed = True
                    self._redis_client.set("evonet_sec:policy:global", json.dumps(self._policy.to_dict()), ex=86400)
                except Exception:
                    pass
            return {"reset": True, "actor_hash": ah, "was_tracked": existed}

    def record_request(self) -> None:
        with self._lock:
            self.evonet_security_requests_total += 1

    def record_block_enforcement(self) -> None:
        with self._lock:
            self.evonet_security_blocks_total += 1

    def record_tarpit_enforcement(self) -> None:
        with self._lock:
            self.evonet_security_tarpits_total += 1

    def record_rag_injection(self) -> None:
        with self._lock:
            self.evonet_security_rag_injections_total += 1

    def record_mcp_block(self) -> None:
        with self._lock:
            self.evonet_security_mcp_blocks_total += 1

    def stats_summary(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "requests_total": self.evonet_security_requests_total,
                "blocks_total": self.evonet_security_blocks_total,
                "tarpits_total": self.evonet_security_tarpits_total,
                "canary_hits_total": self.evonet_security_canary_hits_total,
                "scanner_probes_total": self._scanner_probes_total,
                "rag_injections_total": self.evonet_security_rag_injections_total,
                "mcp_blocks_total": self.evonet_security_mcp_blocks_total,
                "active_tracked_actors": len(self._actors),
                "backend": "redis" if self.redis_active else "memory",
            }

    def render_prometheus_metrics(self) -> str:
        with self._lock:
            edition = self._entitlement.edition
            lic_valid = "true" if self._entitlement.license_valid else "false"
            lines = [
                "# HELP evonet_security_requests_total Total HTTP requests inspected by EvoNet-Security sidecar.",
                "# TYPE evonet_security_requests_total counter",
                f"evonet_security_requests_total {self.evonet_security_requests_total}",
                "# HELP evonet_security_blocks_total Total requests blocked (403) by EvoNet-Security sidecar.",
                "# TYPE evonet_security_blocks_total counter",
                f"evonet_security_blocks_total {self.evonet_security_blocks_total}",
                "# HELP evonet_security_tarpits_total Total requests tarpitted (429) by EvoNet-Security sidecar.",
                "# TYPE evonet_security_tarpits_total counter",
                f"evonet_security_tarpits_total {self.evonet_security_tarpits_total}",
                "# HELP evonet_security_canary_hits_total Total honeypot/canary path probes intercepted.",
                "# TYPE evonet_security_canary_hits_total counter",
                f"evonet_security_canary_hits_total {self.evonet_security_canary_hits_total}",
                "# HELP evonet_security_rag_injections_total Total indirect prompt injections detected in JSON payloads.",
                "# TYPE evonet_security_rag_injections_total counter",
                f"evonet_security_rag_injections_total {self.evonet_security_rag_injections_total}",
                "# HELP evonet_security_mcp_blocks_total Total MCP tool calls blocked by McpToolChainGuard.",
                "# TYPE evonet_security_mcp_blocks_total counter",
                f"evonet_security_mcp_blocks_total {self.evonet_security_mcp_blocks_total}",
                "# HELP evonet_security_active_actors Currently tracked actors in bounded LRU.",
                "# TYPE evonet_security_active_actors gauge",
                f"evonet_security_active_actors {len(self._actors)}",
                "# HELP evonet_security_info Build and license entitlement metadata.",
                "# TYPE evonet_security_info gauge",
                f'evonet_security_info{{edition="{edition}",license_valid="{lic_valid}"}} 1',
            ]
            return "\n".join(lines) + "\n"


def _resolve_client_ip(request: Request, *, trust_proxy: bool) -> str:
    if trust_proxy:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop:
                return first_hop
    if request.client and request.client.host:
        return str(request.client.host).strip()
    return "unknown"


def _extract_admin_token(request: Request) -> str:
    direct = request.headers.get("x-evonet-security-token", "").strip()
    if direct:
        return direct
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _require_admin_auth(request: Request, expected_token: str) -> Optional[JSONResponse]:
    """Fail-closed constant-time admin token verification."""
    if not expected_token:
        return JSONResponse(
            status_code=401,
            content={
                "schema": EVONET_SECURITY_SCHEMA,
                "detail": "Admin control plane is locked (EVONET_SECURITY_ADMIN_TOKEN not configured).",
            },
            headers={"Cache-Control": "no-store"},
        )
    provided = _extract_admin_token(request)
    if not provided or not hmac.compare_digest(provided, expected_token):
        return JSONResponse(
            status_code=401,
            content={
                "schema": EVONET_SECURITY_SCHEMA,
                "detail": "Unauthorized: invalid or missing EvoNet-Security admin token.",
            },
            headers={"Cache-Control": "no-store"},
        )
    return None


def _build_forward_headers(request: Request, *, sanitized: bool = False) -> Dict[str, str]:
    conn_tokens = {
        tok.strip().lower()
        for tok in request.headers.get("connection", "").split(",")
        if tok.strip()
    }
    strip_set = _HOP_BY_HOP_HEADERS | conn_tokens
    headers: Dict[str, str] = {}
    for k, v in request.headers.items():
        if k.lower() in strip_set:
            continue
        headers[k] = v
    if sanitized:
        headers["X-EvoNet-Security-Sanitized"] = "true"
    return headers


async def _read_bounded_body(request: Request, max_body_bytes: int) -> Tuple[Optional[bytes], bool]:
    """Read request body incrementally up to `max_body_bytes` to prevent memory-exhaustion DoW."""
    cl_raw = request.headers.get("content-length", "").strip()
    if cl_raw:
        try:
            if int(cl_raw) > max_body_bytes:
                return None, True
        except ValueError:
            pass
    chunks: List[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_body_bytes:
            return None, True
        chunks.append(chunk)
    return b"".join(chunks), False


def create_security_sidecar_app(
    *,
    upstream_url: str,
    entitlement: Optional[SecurityEntitlement] = None,
    verifier: Optional[SecurityLicenseVerifier] = None,
    admin_token: Optional[str] = None,
    tarpit_delay_ms: Optional[int] = None,
    trust_proxy: bool = False,
    max_body_bytes: int = 10 * 1024 * 1024,
    threat_intel_snapshot: Optional[Dict[str, Any]] = None,
    threat_intel_verified: bool = False,
    osv_correlator: Optional[OsvSbomCorrelator] = None,
) -> FastAPI:
    """Create the standalone FastAPI AI Security Sidecar Reverse Proxy application."""
    normalized_upstream = _validate_upstream_url(upstream_url)
    eff_verifier = verifier if verifier is not None else SecurityLicenseVerifier()
    initial_ent = entitlement if entitlement is not None else eff_verifier.current_entitlement()
    eff_admin_token = str(
        admin_token if admin_token is not None else os.environ.get("EVONET_SECURITY_ADMIN_TOKEN", "")
    ).strip()
    eff_max_body = max(1024, int(max_body_bytes))
    eff_correlator = osv_correlator if osv_correlator is not None else OsvSbomCorrelator()

    defense_state = SidecarDefenseState(
        entitlement=initial_ent,
        tarpit_delay_ms=tarpit_delay_ms,
        threat_intel_snapshot=threat_intel_snapshot,
        threat_intel_verified=threat_intel_verified,
    )

    client_holder: Dict[str, Optional[httpx.AsyncClient]] = {"client": None}

    async def _get_http_client() -> httpx.AsyncClient:
        client = client_holder["client"]
        if client is None or client.is_closed:
            client = httpx.AsyncClient(
                base_url=normalized_upstream,
                follow_redirects=False,
                timeout=httpx.Timeout(60.0, connect=10.0),
            )
            client_holder["client"] = client
        return client

    @asynccontextmanager
    async def _lifespan(app_inst: FastAPI):
        await _get_http_client()
        try:
            yield
        finally:
            cli = client_holder["client"]
            if cli is not None and not cli.is_closed:
                await cli.aclose()
            client_holder["client"] = None

    app = FastAPI(
        title="EvoNet-Security AI Sidecar Reverse Proxy",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.state.upstream_url = normalized_upstream
    app.state.verifier = eff_verifier
    app.state.defense_state = defense_state
    app.state.trust_proxy = bool(trust_proxy)

    # ------------------------------------------------------------------
    # Control Plane Endpoints (/_evonet_sec/*)
    # ------------------------------------------------------------------

    @app.get("/_evonet_sec/health")
    async def sidecar_health() -> JSONResponse:
        ent = defense_state.entitlement
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "schema": EVONET_SECURITY_SCHEMA,
                "service": "evonet-security-sidecar",
                "edition": ent.edition,
                "tier": ent.tier,
                "license_valid": bool(ent.license_valid),
                "upstream_configured": bool(normalized_upstream),
                "core_vai_bridge": USING_CORE_VAI_AGENT_DEFENSE,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/_evonet_sec/metrics")
    async def sidecar_metrics(request: Request) -> Response:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        return PlainTextResponse(
            content=defense_state.render_prometheus_metrics(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/_evonet_sec/admin/status")
    async def sidecar_admin_status(request: Request, actor_hash: Optional[str] = None) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        body: Dict[str, Any] = {
            "schema": EVONET_SECURITY_SCHEMA,
            "entitlement": defense_state.entitlement.to_dict(),
            "policy": defense_state.get_policy(),
            "stats": defense_state.stats_summary(),
            "core_vai_bridge": USING_CORE_VAI_AGENT_DEFENSE,
            "ha_redis_active": defense_state.redis_active,
        }
        if actor_hash:
            body["actor"] = defense_state.inspect_actor(actor_hash)
        return JSONResponse(status_code=200, content=body, headers={"Cache-Control": "no-store"})

    @app.put("/_evonet_sec/admin/policy")
    async def sidecar_update_policy(request: Request) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        try:
            payload = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": f"Invalid JSON policy body: {exc}"},
            )
        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": "Policy payload must be a JSON object."},
            )

        ent = defense_state.entitlement
        requested_rag_action = str(payload.get("rag_injection_action") or "").strip().lower()
        requested_redis_sync = bool(payload.get("ha_redis_sync") is True or str(payload.get("redis_url") or "").strip())

        try:
            if requested_rag_action == "block":
                ent.require_feature("security_shield")
            if requested_redis_sync:
                ent.require_feature("ha_redis_sync")
        except EntitlementRequiredError as exc:
            return JSONResponse(
                status_code=exc.http_status,
                content=exc.to_http_body(),
                headers={"Cache-Control": "no-store"},
            )

        if requested_redis_sync:
            defense_state.enable_redis_sync(str(payload.get("redis_url") or os.environ.get("EVONET_REDIS_URL", "")))

        updated = defense_state.update_policy(payload)
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "schema": EVONET_SECURITY_SCHEMA,
                "policy": updated,
                "ha_redis_active": defense_state.redis_active,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/_evonet_sec/admin/reset-actor")
    async def sidecar_reset_actor(request: Request, actor_hash: Optional[str] = None) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        target_hash = str(actor_hash or "").strip()
        if not target_hash:
            try:
                body = await request.json()
                if isinstance(body, dict):
                    target_hash = str(body.get("actor_hash") or "").strip()
            except Exception:
                target_hash = ""
        if not target_hash:
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": "Missing required 'actor_hash'."},
            )
        res = defense_state.reset_actor(target_hash)
        return JSONResponse(
            status_code=200,
            content={"ok": True, "schema": EVONET_SECURITY_SCHEMA, **res},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/_evonet_sec/admin/license/reload")
    async def sidecar_reload_license(request: Request) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        reloaded = eff_verifier.reload()
        defense_state.set_entitlement(reloaded)
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "schema": EVONET_SECURITY_SCHEMA,
                "entitlement": reloaded.to_dict(),
                "ha_redis_active": defense_state.redis_active,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/_evonet_sec/admin/threat-intel")
    async def sidecar_get_threat_intel(request: Request) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        ent = defense_state.entitlement
        try:
            ent.require_feature("security_threat_intel")
        except EntitlementRequiredError as exc:
            return JSONResponse(
                status_code=exc.http_status,
                content=exc.to_http_body(),
                headers={"Cache-Control": "no-store"},
            )
        snap, verified = defense_state.get_threat_intel_snapshot()
        effective_snap = snap if snap is not None else build_local_threat_intel_snapshot([], source_mode="curated_baseline")
        cves = effective_snap.get("radar_cves") if isinstance(effective_snap.get("radar_cves"), list) else []
        kev_count = sum(1 for item in cves if isinstance(item, dict) and item.get("kev") is True)
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "schema": EVONET_SECURITY_SCHEMA,
                "edition": ent.edition,
                "snapshot_loaded": snap is not None,
                "air_gapped_verified": verified,
                "source_mode": effective_snap.get("source_mode", "curated_baseline"),
                "snapshot_id": effective_snap.get("snapshot_id"),
                "generated_at_utc": effective_snap.get("generated_at_utc"),
                "expires_at_utc": effective_snap.get("expires_at_utc"),
                "radar_cve_count": len(cves),
                "kev_count": kev_count,
                "snapshot": effective_snap,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/_evonet_sec/admin/threat-intel/snapshot")
    async def sidecar_load_threat_intel_snapshot(request: Request) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        ent = defense_state.entitlement
        try:
            ent.require_feature("security_threat_intel")
        except EntitlementRequiredError as exc:
            return JSONResponse(
                status_code=exc.http_status,
                content=exc.to_http_body(),
                headers={"Cache-Control": "no-store"},
            )
        try:
            envelope = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": f"Invalid Threat Intel JSON: {exc}"},
                headers={"Cache-Control": "no-store"},
            )
        if not isinstance(envelope, dict):
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": "Signed snapshot body must be a JSON object."},
                headers={"Cache-Control": "no-store"},
            )
        ed_pub = eff_verifier._effective_ed25519_pub()
        ml_pub = eff_verifier._effective_mldsa65_pub(envelope, ed_pub)
        ok, verified_payload, err = verify_signed_threat_intel_snapshot(
            envelope,
            ed25519_public_key_hex=ed_pub,
            pqc_mldsa65_public_key_b64=ml_pub,
        )
        if not ok:
            return JSONResponse(
                status_code=400,
                content={
                    "schema": EVONET_SECURITY_SCHEMA,
                    "error": "snapshot_verification_failed",
                    "detail": err,
                },
                headers={"Cache-Control": "no-store"},
            )
        defense_state.set_threat_intel_snapshot(verified_payload, air_gapped_verified=True)
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "schema": EVONET_SECURITY_SCHEMA,
                "air_gapped_verified": True,
                "snapshot_id": verified_payload.get("snapshot_id"),
                "source_mode": verified_payload.get("source_mode"),
                "radar_cve_count": len(verified_payload.get("radar_cves") or []),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/_evonet_sec/admin/threat-intel/scan-sbom")
    async def sidecar_scan_sbom(request: Request) -> JSONResponse:
        auth_err = _require_admin_auth(request, eff_admin_token)
        if auth_err is not None:
            return auth_err
        try:
            body = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": f"Invalid CycloneDX SBOM JSON: {exc}"},
                headers={"Cache-Control": "no-store"},
            )
        if not isinstance(body, dict):
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": "Request body must be a JSON object."},
                headers={"Cache-Control": "no-store"},
            )

        if "sbom" in body and isinstance(body["sbom"], dict):
            sbom_doc = body["sbom"]
            offline_flag = bool(body.get("offline", True))
            sbom_label = str(body.get("sbom_source") or "submitted.cdx.json")
        else:
            sbom_doc = body
            offline_flag = True
            meta = sbom_doc.get("metadata") if isinstance(sbom_doc.get("metadata"), dict) else {}
            meta_comp = meta.get("component") if isinstance(meta.get("component"), dict) else {}
            sbom_label = str(meta_comp.get("name") or "submitted.cdx.json")

        try:
            components = parse_cyclonedx_sbom_dict(sbom_doc)
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": str(exc)},
                headers={"Cache-Control": "no-store"},
            )

        snap, verified = defense_state.get_threat_intel_snapshot()
        try:
            report = eff_correlator.correlate(
                components,
                snapshot_payload=snap,
                offline=offline_flag,
                air_gapped_verified=verified,
                sbom_source=sbom_label,
            )
        except Exception as exc:
            return JSONResponse(
                status_code=502,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": f"SBOM correlation error: {exc}"},
                headers={"Cache-Control": "no-store"},
            )

        return JSONResponse(
            status_code=200,
            content=report.to_dict(),
            headers={"Cache-Control": "no-store"},
        )

    # ------------------------------------------------------------------
    # Reverse Proxy Catch-All (/{full_path:path})
    # ------------------------------------------------------------------

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    async def reverse_proxy(full_path: str, request: Request) -> Response:
        path = request.url.path or "/"
        # Never leak unknown /_evonet_sec/* paths to upstream
        if path == "/_evonet_sec" or path.startswith("/_evonet_sec/"):
            return JSONResponse(
                status_code=404,
                content={"schema": EVONET_SECURITY_SCHEMA, "detail": "Control plane endpoint not found."},
            )

        defense_state.record_request()
        method = request.method.upper()

        # 1. Anti-DoW request body cap (413 Payload Too Large)
        body_bytes, too_large = await _read_bounded_body(request, eff_max_body)
        if too_large or body_bytes is None:
            defense_state.record_block_enforcement()
            return JSONResponse(
                status_code=413,
                content={
                    "schema": EVONET_SECURITY_SCHEMA,
                    "detail": f"Payload Too Large (exceeds sidecar limit of {eff_max_body} bytes).",
                    "action": "block",
                },
                headers={"X-EvoNet-Defense-Action": "block", "Cache-Control": "no-store"},
            )

        # 2. Decree 13 safe salted actor_hash
        raw_path_bytes = request.scope.get("raw_path")
        raw_path = raw_path_bytes.decode("latin-1", errors="ignore") if isinstance(raw_path_bytes, (bytes, bytearray)) else path
        query = request.url.query or ""
        ua = request.headers.get("user-agent", "")
        client_ip = _resolve_client_ip(request, trust_proxy=bool(trust_proxy))
        actor_hash = compute_actor_hash(client_ip, ua, defense_state.salt)

        policy = defense_state.get_policy_obj()

        if policy.enabled:
            # 3. Canary / Honeypot Trap (NEVER reaches upstream)
            if is_canary_path(raw_path or path, policy) or is_canary_path(path, policy):
                canary_id = hashlib.sha256(f"canary:{method}:{path}:{actor_hash}".encode("utf-8")).hexdigest()[:16]
                snap = defense_state.record_signal(
                    actor_hash=actor_hash,
                    category="canary_hit",
                    risk_delta=100.0,
                    path_pattern=path,
                    evidence_digest=canary_id,
                )
                action = str(snap.get("action") or "block")
                if action == "tarpit":
                    defense_state.record_tarpit_enforcement()
                else:
                    defense_state.record_block_enforcement()
                delay_ms = defense_state.resolve_tarpit_delay_ms()
                if delay_ms > 0:
                    await asyncio.sleep(delay_ms / 1000.0)
                return JSONResponse(
                    status_code=403,
                    content={
                        "schema": EVONET_SECURITY_SCHEMA,
                        "status": "honeypot_trapped",
                        "action": action,
                        "canary_id": canary_id,
                        "path": sanitize_path_pattern(path),
                        "notice": "Synthetic decoy response — probe blocked by EvoNet-Security sidecar.",
                    },
                    headers={
                        "Cache-Control": "no-store",
                        "X-EvoNet-Defense-Action": action,
                        "X-EvoNet-Canary-Id": canary_id,
                    },
                )

            # 4. Scanner probes + progressive actor escalation state
            signal_recorded = False
            pending_action: Optional[str] = None
            actor_snap: Optional[Dict[str, Any]] = None

            probe = detect_automated_scanner_probe(raw_path or path, query, ua)
            if probe.matched:
                probe_digest = hashlib.sha256(f"scanner:{probe.reason}:{method}:{path}".encode("utf-8")).hexdigest()[:16]
                actor_snap = defense_state.record_signal(
                    actor_hash=actor_hash,
                    category="scanner_probe",
                    risk_delta=float(probe.risk_delta),
                    path_pattern=path,
                    evidence_digest=probe_digest,
                )
                signal_recorded = True
            else:
                actor_snap = defense_state.inspect_actor(actor_hash)

            cur_action = str(actor_snap.get("action") or "allow")
            if cur_action == "block":
                defense_state.record_block_enforcement()
                return JSONResponse(
                    status_code=403,
                    content={
                        "schema": EVONET_SECURITY_SCHEMA,
                        "detail": "Blocked by EvoNet-Security Sidecar Defense.",
                        "action": "block",
                        "reason": probe.reason if probe.matched else "risk_threshold_exceeded",
                    },
                    headers={"X-EvoNet-Defense-Action": "block", "Cache-Control": "no-store"},
                )

            if cur_action == "tarpit":
                defense_state.record_tarpit_enforcement()
                delay_ms = defense_state.resolve_tarpit_delay_ms()
                if delay_ms > 0:
                    await asyncio.sleep(delay_ms / 1000.0)
                if not signal_recorded:
                    persist_digest = hashlib.sha256(f"tarpit:{method}:{path}:{_now_ms()}".encode("utf-8")).hexdigest()[:16]
                    defense_state.record_signal(
                        actor_hash=actor_hash,
                        category="recon_burst",
                        risk_delta=25.0,
                        path_pattern=path,
                        evidence_digest=persist_digest,
                        is_4xx_recon=False,
                    )
                return JSONResponse(
                    status_code=429,
                    content={
                        "schema": EVONET_SECURITY_SCHEMA,
                        "detail": "Rate limited by EvoNet-Security Sidecar Tarpit.",
                        "action": "tarpit",
                        "reason": probe.reason if probe.matched else "progressive_tarpit",
                    },
                    headers={
                        "Retry-After": "60",
                        "X-EvoNet-Defense-Action": "tarpit",
                        "Cache-Control": "no-store",
                    },
                )

            if cur_action == "challenge":
                pending_action = "challenge"
        else:
            signal_recorded = False
            pending_action = None

        # 5. Deep JSON inspection on AI/RAG/Chat/MCP POST/PUT/PATCH routes
        forward_body: bytes = body_bytes
        was_sanitized = False

        if policy.enabled and method in ("POST", "PUT", "PATCH") and body_bytes:
            content_type = request.headers.get("content-type", "").lower()
            looks_json = ("json" in content_type) or body_bytes.lstrip().startswith((b"{", b"["))
            is_mcp = _is_mcp_path(path)
            is_ai = _is_ai_payload_path(path)

            if looks_json and (is_mcp or is_ai):
                parsed_json: Any = None
                try:
                    parsed_json = json.loads(body_bytes.decode("utf-8"))
                except Exception:
                    parsed_json = None

                if parsed_json is not None:
                    # 5a. MCP Tool-Chain Guard (SSRF / Traversal / Cmd Injection / Exfil Chain / Budget)
                    if is_mcp:
                        hdr_map = {k.lower(): v for k, v in request.headers.items()}
                        invocations = _extract_mcp_invocations(parsed_json, hdr_map, actor_hash)
                        for sid, tname, targs, ctype, target in invocations:
                            decision = defense_state.mcp_guard.check_call(
                                sid,
                                tname,
                                targs,
                                connector_type=ctype,
                                target=target,
                            )
                            if not decision.allowed:
                                defense_state.record_mcp_block()
                                defense_state.record_block_enforcement()
                                mcp_digest = hashlib.sha256(
                                    f"mcp:{decision.category}:{tname}:{path}".encode("utf-8")
                                ).hexdigest()[:16]
                                defense_state.record_signal(
                                    actor_hash=actor_hash,
                                    category="mcp_block",
                                    risk_delta=float(decision.risk_delta),
                                    path_pattern=path,
                                    evidence_digest=mcp_digest,
                                )
                                return JSONResponse(
                                    status_code=403,
                                    content={
                                        "schema": EVONET_SECURITY_SCHEMA,
                                        "detail": decision.reason,
                                        "action": "block",
                                        "category": decision.category,
                                    },
                                    headers={
                                        "X-EvoNet-Defense-Action": "block",
                                        "X-EvoNet-MCP-Category": decision.category,
                                        "Cache-Control": "no-store",
                                    },
                                )

                    # 5b. Indirect Prompt Injection & Unicode Smuggling Shield
                    detected, max_risk, categories, inj_digest, cleaned_json = _scan_and_sanitize_json(
                        parsed_json, defense_state.prompt_scanner
                    )
                    if detected:
                        defense_state.record_rag_injection()
                        ent = defense_state.entitlement
                        strict_block = bool(
                            policy.rag_injection_action == "block" and ent.security_shield_pro
                        )
                        if strict_block:
                            defense_state.record_block_enforcement()
                            defense_state.record_signal(
                                actor_hash=actor_hash,
                                category="rag_injection",
                                risk_delta=float(max_risk),
                                path_pattern=path,
                                evidence_digest=inj_digest,
                            )
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "schema": EVONET_SECURITY_SCHEMA,
                                    "detail": "Blocked indirect prompt injection / hidden Unicode smuggling.",
                                    "action": "block",
                                    "categories": categories,
                                    "upgrade_url": UPGRADE_URL,
                                },
                                headers={
                                    "X-EvoNet-Defense-Action": "block",
                                    "X-EvoNet-Injection-Categories": ",".join(categories),
                                    "Cache-Control": "no-store",
                                },
                            )
                        forward_body = json.dumps(cleaned_json, ensure_ascii=False).encode("utf-8")
                        was_sanitized = True

        # 6. Forward clean/sanitized request to upstream via shared httpx.AsyncClient
        target_rel = f"{path}?{query}" if query else path
        fwd_headers = _build_forward_headers(request, sanitized=was_sanitized)
        client = await _get_http_client()
        try:
            upstream_resp = await client.request(
                method=method,
                url=target_rel,
                headers=fwd_headers,
                content=forward_body if forward_body else None,
            )
        except httpx.HTTPError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "schema": EVONET_SECURITY_SCHEMA,
                    "detail": f"Upstream unreachable: {exc}",
                },
                headers={"Cache-Control": "no-store"},
            )

        # Post-response 401/403/404 recon-burst tracking
        if policy.enabled and not signal_recorded and upstream_resp.status_code in (401, 403, 404):
            recon_digest = hashlib.sha256(
                f"recon:{upstream_resp.status_code}:{method}:{sanitize_path_pattern(path)}".encode("utf-8")
            ).hexdigest()[:16]
            defense_state.record_signal(
                actor_hash=actor_hash,
                category="recon_burst",
                risk_delta=6.0,
                path_pattern=path,
                evidence_digest=recon_digest,
                is_4xx_recon=True,
            )

        # Construct downstream response stripping hop-by-hop and stale encoding/length headers
        out_resp = Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
        )
        upstream_conn_tokens = {
            tok.strip().lower()
            for tok in upstream_resp.headers.get("connection", "").split(",")
            if tok.strip()
        }
        strip_resp = _RESPONSE_STRIP_HEADERS | upstream_conn_tokens
        for k, v in upstream_resp.headers.multi_items():
            if k.lower() in strip_resp:
                continue
            out_resp.headers.append(k, v)
        if pending_action:
            out_resp.headers["X-EvoNet-Defense-Action"] = pending_action
        if was_sanitized:
            out_resp.headers["X-EvoNet-Security-Sanitized"] = "true"
        return out_resp

    return app


__all__ = [
    "EVONET_SECURITY_SCHEMA",
    "DEFAULT_CANARY_PATHS",
    "MAX_TARPIT_DELAY_MS",
    "USING_CORE_VAI_AGENT_DEFENSE",
    "DefensePolicyV1",
    "SecurityEventV1",
    "IndirectPromptInjectionScanner",
    "McpToolChainGuard",
    "compute_actor_hash",
    "compute_defense_action",
    "detect_automated_scanner_probe",
    "is_canary_path",
    "normalize_defense_policy",
    "sanitize_path_pattern",
    "SidecarDefenseState",
    "create_security_sidecar_app",
]
