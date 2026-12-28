"""EvoNet-Security Threat Intelligence Engine & OSV.dev CycloneDX SBOM Correlator (`evonet-security/v1`).

Provides:
- `CloudflareRadarClient`: Queries real Cloudflare Radar v4 endpoints (`/radar/cves`,
  `/radar/cves/{cve_id}`, `/radar/attacks/layer7/timeseries_groups/mitigation_product`,
  `/radar/ai/bots/summary/user_agent`) when `CLOUDFLARE_RADAR_API_TOKEN` is supplied.
  Fails cleanly when unconfigured rather than fabricating live data.
- `load_cyclonedx_sbom` / `parse_cyclonedx_sbom_dict`: Parses CycloneDX 1.5 JSON SBOMs across
  `pkg:pypi/...`, `pkg:cargo/...`, `pkg:npm/...` (including scoped packages).
- `OsvSbomCorrelator`: Batches up to 100 components per `POST https://api.osv.dev/v1/querybatch`
  request (plus 100% air-gapped offline correlation against signed `ThreatIntelSnapshotV1`),
  enriching findings with Cloudflare Radar KEV + EPSS + CVSS and deterministic 0..100 risk ranking.
- `verify_signed_threat_intel_snapshot`: Strictly Verify-Only PQC Hybrid v4 (`Ed25519` + FIPS 204
  `ML-DSA-65`) verifier matching `evonet-studio-portal/src/crypto/pqc.ts` bit-for-bit over the
  `evonet-artifact-pqc-hybrid-v4:` domain.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from evonet_security._vai_bridge import EVONET_SECURITY_SCHEMA
from evonet_security.edition import (
    DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX,
    DEFAULT_PORTAL_MLDSA65_FP_SHA256,
    PQC_HYBRID_SCHEME,
)

try:
    from vietnamese_ai.crypto.pqc import (  # type: ignore[import-not-found]
        verify_pqc_hybrid_envelope as _vai_verify_pqc_hybrid_envelope,
    )

    USING_CORE_VAI_PQC_TI = True
except ImportError:
    _vai_verify_pqc_hybrid_envelope = None
    USING_CORE_VAI_PQC_TI = False

CLOUDFLARE_RADAR_BASE_URL: str = "https://api.cloudflare.com/client/v4/radar"
OSV_QUERYBATCH_URL: str = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE: str = "https://api.osv.dev/v1/vulns/{vuln_id}"
PORTAL_THREAT_INTEL_DEFAULT_URL: str = "https://portal.evonetai.cloud/api/security/threat-intel/latest.json"

# Matches `evonet-studio-portal/src/crypto/pqc.ts` and `vietnamese_ai/crypto/pqc.py` bit-for-bit
PQC_ARTIFACT_DOMAIN: bytes = b"evonet-artifact-pqc-hybrid-v4:"
THREAT_INTEL_ENVELOPE_TYPE: str = "artifact"

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_PKG_NORM_RE = re.compile(r"[-_.]+")
_CVSS_FLOAT_RE = re.compile(r"\b(10(?:\.0)?|[0-9](?:\.[0-9])?)\b")

ECOSYSTEM_TO_OSV: Dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "golang": "Go",
    "go": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
}

CURATED_BASELINE_CANARY_ADDITIONS: Tuple[str, ...] = (
    "/cgi-bin/.%2e/.%2e/etc/passwd",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/_ignition/execute-solution",
    "/api/v1/mcp/debug",
    "/.aws/credentials",
)


class CloudflareRadarError(RuntimeError):
    """Raised when live Cloudflare Radar queries fail or API token is missing."""


def _utc_now_iso(now_utc: Optional[datetime.datetime] = None) -> str:
    dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    else:
        dt = dt.astimezone(datetime.timezone.utc)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(iso_str: str) -> datetime.datetime:
    cleaned = str(iso_str or "").strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _canonical_json_bytes(payload: Any) -> bytes:
    """Deterministic canonical JSON matching `evonet-studio-portal/src/crypto/schnorr.ts` bit-for-bit."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _b64d(text: str) -> bytes:
    return base64.b64decode(str(text or "").strip().encode("ascii"), validate=True)


def _normalize_pkg_name(name: str) -> str:
    return _PKG_NORM_RE.sub("-", str(name or "").strip().lower()).strip("-")


def _to_finite_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num or num in (float("inf"), float("-inf")):
        return None
    return num


def _clean_number(val: Optional[float], *, decimals: int = 4) -> Optional[Union[int, float]]:
    """Normalize numbers cleanly for cross-language JS/Python canonical JSON parity."""
    if val is None:
        return None
    rounded = round(float(val), decimals)
    if rounded.is_integer():
        return int(rounded)
    return rounded


def _parse_purl(purl: str) -> Tuple[str, str, str]:
    """Parse Package URL (`pkg:<ecosystem>/<name>@<version>`) into `(ecosystem, name, version)`."""
    raw = str(purl or "").strip()
    if not raw.startswith("pkg:"):
        return ("unknown", "", "")
    body = raw[4:]
    # Strip qualifiers (?...) and subpath (#...)
    body = body.split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return (body.lower() or "unknown", "", "")
    ecosystem, rest = body.split("/", 1)
    eco_clean = ecosystem.strip().lower() or "unknown"

    version = ""
    pkg_part = rest
    at_idx = rest.rfind("@")
    if at_idx > 0:
        pkg_part = rest[:at_idx]
        version = urllib.parse.unquote(rest[at_idx + 1 :]).strip()

    name = urllib.parse.unquote(pkg_part).strip()
    return (eco_clean, name, version)


@dataclass(frozen=True)
class SbomComponent:
    """Normalized CycloneDX 1.5 library component."""

    name: str
    version: str
    purl: str
    ecosystem: str
    scope: str = "required"

    @property
    def osv_ecosystem(self) -> Optional[str]:
        return ECOSYSTEM_TO_OSV.get(self.ecosystem.lower())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "ecosystem": self.ecosystem,
            "scope": self.scope,
        }


@dataclass(frozen=True)
class RadarCveEntry:
    """Normalized CVE/KEV/EPSS/CVSS record from Cloudflare Radar or signed Threat Intel snapshot."""

    cve_id: str
    description: str = ""
    cvss: Optional[float] = None
    epss: Optional[float] = None
    kev: bool = False
    kev_date_added: Optional[str] = None
    kev_due_date: Optional[str] = None
    cwe: Tuple[str, ...] = ()
    affected_products: Tuple[str, ...] = ()
    published_at: Optional[str] = None
    source: str = "cloudflare_radar"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "cvss": _clean_number(self.cvss, decimals=2),
            "epss": _clean_number(self.epss, decimals=4),
            "kev": bool(self.kev),
            "kev_date_added": self.kev_date_added,
            "kev_due_date": self.kev_due_date,
            "cwe": list(self.cwe),
            "affected_products": list(self.affected_products),
            "published_at": self.published_at,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any], *, default_source: str = "cloudflare_radar") -> Optional["RadarCveEntry"]:
        if not isinstance(raw, dict):
            return None
        cve_raw = str(
            raw.get("cve_id") or raw.get("id") or raw.get("cveId") or raw.get("cve") or ""
        ).strip().upper()
        if not _CVE_ID_RE.match(cve_raw):
            return None

        # CVSS extraction (scalar or nested object)
        cvss_val: Optional[float] = None
        raw_cvss = raw.get("cvss")
        if isinstance(raw_cvss, dict):
            cvss_val = _to_finite_float(
                raw_cvss.get("score")
                if raw_cvss.get("score") is not None
                else raw_cvss.get("baseScore", raw_cvss.get("base_score"))
            )
        else:
            cvss_val = _to_finite_float(
                raw_cvss
                if raw_cvss is not None
                else (
                    raw.get("cvssScore")
                    if raw.get("cvssScore") is not None
                    else (
                        raw.get("cvss_score")
                        if raw.get("cvss_score") is not None
                        else raw.get("cvssV3Score")
                    )
                )
            )
        if cvss_val is not None:
            cvss_val = round(min(10.0, max(0.0, cvss_val)), 2)

        # EPSS extraction (scalar or nested object)
        epss_val: Optional[float] = None
        raw_epss = raw.get("epss")
        if isinstance(raw_epss, dict):
            epss_val = _to_finite_float(raw_epss.get("score"))
        else:
            epss_val = _to_finite_float(
                raw_epss
                if raw_epss is not None
                else (raw.get("epssScore") if raw.get("epssScore") is not None else raw.get("epss_score"))
            )
        if epss_val is not None:
            epss_val = round(min(1.0, max(0.0, epss_val)), 4)

        # KEV extraction (bool, nested object, or sibling flags)
        raw_kev = raw.get("kev")
        kev_date_added: Optional[str] = None
        kev_due_date: Optional[str] = None
        if isinstance(raw_kev, bool):
            is_kev = raw_kev
        elif isinstance(raw_kev, dict):
            if raw_kev.get("inKev") is False or raw_kev.get("isKev") is False:
                is_kev = False
            else:
                is_kev = True
            kev_date_added = str(raw_kev.get("dateAdded") or raw_kev.get("date_added") or "").strip() or None
            kev_due_date = str(raw_kev.get("dueDate") or raw_kev.get("due_date") or "").strip() or None
        else:
            is_kev = bool(
                raw.get("inKev") is True
                or raw.get("is_kev") is True
                or raw.get("kevDateAdded")
                or raw.get("kev_date_added")
            )

        if not kev_date_added:
            kev_date_added = str(raw.get("kev_date_added") or raw.get("kevDateAdded") or "").strip() or None
        if not kev_due_date:
            kev_due_date = str(raw.get("kev_due_date") or raw.get("kevDueDate") or "").strip() or None

        # CWE list extraction
        cwes: List[str] = []
        raw_cwes = raw.get("cwe") or raw.get("cwes") or raw.get("weaknesses") or []
        if isinstance(raw_cwes, str):
            raw_cwes = [raw_cwes]
        if isinstance(raw_cwes, (list, tuple)):
            for item in raw_cwes:
                if isinstance(item, str):
                    tok = item.strip().upper()
                elif isinstance(item, dict):
                    tok = str(item.get("id") or item.get("cweId") or item.get("name") or "").strip().upper()
                else:
                    continue
                if tok and tok not in cwes:
                    cwes.append(tok[:32])

        # Affected products extraction
        products: List[str] = []
        raw_affected = (
            raw.get("affected_products")
            or raw.get("affected")
            or raw.get("affectedProducts")
            or raw.get("products")
            or []
        )
        if isinstance(raw_affected, (list, tuple)):
            for item in raw_affected:
                if isinstance(item, str):
                    p_str = item.strip()
                elif isinstance(item, dict):
                    prod = str(item.get("product") or item.get("package") or item.get("name") or "").strip()
                    vendor = str(item.get("vendor") or "").strip()
                    p_str = prod or vendor
                else:
                    continue
                if p_str and p_str not in products:
                    products.append(p_str[:128])
        pkg_single = str(raw.get("package") or "").strip()
        if pkg_single and pkg_single not in products:
            products.append(pkg_single[:128])

        desc = str(raw.get("description") or raw.get("summary") or "").strip()[:512]
        published = str(
            raw.get("published_at") or raw.get("published") or raw.get("datePublished") or ""
        ).strip() or None
        source = str(raw.get("source") or default_source).strip() or default_source

        return cls(
            cve_id=cve_raw,
            description=desc,
            cvss=cvss_val,
            epss=epss_val,
            kev=is_kev,
            kev_date_added=kev_date_added,
            kev_due_date=kev_due_date,
            cwe=tuple(cwes[:16]),
            affected_products=tuple(products[:32]),
            published_at=published,
            source=source,
        )


@dataclass
class CorrelatedVulnerability:
    """Single SBOM component vulnerability finding enriched with Radar KEV/EPSS/CVSS priority."""

    vuln_id: str
    cve_ids: List[str]
    component_name: str
    component_version: str
    component_purl: str
    ecosystem: str
    kev: bool
    kev_due_date: Optional[str]
    epss: Optional[float]
    cvss: Optional[float]
    cwe: List[str]
    priority_score: int
    priority_bucket: str
    summary: str = ""
    fixed_versions: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "cve_ids": list(self.cve_ids),
            "component_name": self.component_name,
            "component_version": self.component_version,
            "component_purl": self.component_purl,
            "ecosystem": self.ecosystem,
            "kev": bool(self.kev),
            "kev_due_date": self.kev_due_date,
            "epss": _clean_number(self.epss, decimals=4),
            "cvss": _clean_number(self.cvss, decimals=2),
            "cwe": list(self.cwe),
            "priority_score": int(self.priority_score),
            "priority_bucket": self.priority_bucket,
            "summary": self.summary,
            "fixed_versions": list(self.fixed_versions),
            "sources": list(self.sources),
        }


@dataclass
class SbomRiskReportV1:
    """Structured `evonet-security/v1` SBOM correlation & KEV/EPSS prioritization report."""

    schema: str = EVONET_SECURITY_SCHEMA
    generated_at_utc: str = field(default_factory=_utc_now_iso)
    sbom_source: str = ""
    total_components_scanned: int = 0
    by_ecosystem: Dict[str, int] = field(default_factory=dict)
    matched_vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    immediate_action_kev: List[Dict[str, Any]] = field(default_factory=list)
    high_priority: List[Dict[str, Any]] = field(default_factory=list)
    watch_list: List[Dict[str, Any]] = field(default_factory=list)
    radar_source_mode: str = "osv_only"
    air_gapped_verified: bool = False
    snapshot_id: Optional[str] = None
    osv_queried: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "generated_at_utc": self.generated_at_utc,
            "sbom_source": self.sbom_source,
            "total_components_scanned": int(self.total_components_scanned),
            "by_ecosystem": dict(self.by_ecosystem),
            "matched_vulnerabilities": list(self.matched_vulnerabilities),
            "immediate_action_kev": list(self.immediate_action_kev),
            "high_priority": list(self.high_priority),
            "watch_list": list(self.watch_list),
            "radar_source_mode": self.radar_source_mode,
            "air_gapped_verified": bool(self.air_gapped_verified),
            "snapshot_id": self.snapshot_id,
            "osv_queried": bool(self.osv_queried),
        }


# ---------------------------------------------------------------------------
# Cloudflare Radar Defensive Parsers & Client
# ---------------------------------------------------------------------------


def parse_cloudflare_radar_cves(raw_json: Any) -> List[RadarCveEntry]:
    """Defensively parse Cloudflare Radar `GET /radar/cves` or `/radar/cves/{id}` JSON responses."""
    if not isinstance(raw_json, dict):
        return []
    result = raw_json.get("result")
    raw_items: List[Any] = []
    if isinstance(result, dict):
        for key in ("cves", "vulnerabilities", "items"):
            val = result.get(key)
            if isinstance(val, list):
                raw_items = val
                break
        if not raw_items and isinstance(result.get("cve"), dict):
            raw_items = [result["cve"]]
        elif not raw_items and any(k in result for k in ("id", "cveId", "cve_id")):
            raw_items = [result]
    elif isinstance(result, list):
        raw_items = result
    elif isinstance(raw_json.get("cves"), list):
        raw_items = raw_json["cves"]

    by_id: Dict[str, RadarCveEntry] = {}
    for item in raw_items:
        parsed = RadarCveEntry.from_dict(item, default_source="cloudflare_radar")
        if parsed is not None:
            by_id[parsed.cve_id] = parsed

    return sorted(
        by_id.values(),
        key=lambda e: (not e.kev, -(e.epss or 0.0), -(e.cvss or 0.0), e.cve_id),
    )


def parse_cloudflare_radar_l7_trends(raw_json: Any, *, date_range: str = "1d") -> Dict[str, Any]:
    """Defensively parse Cloudflare Radar L7 `mitigation_product` timeseries_groups or summary JSON."""
    shares: Dict[str, float] = {}
    sample_points = 0

    result = raw_json.get("result") if isinstance(raw_json, dict) else None
    if isinstance(result, dict):
        serie = result.get("serie_0")
        summary = result.get("summary_0")
        if isinstance(serie, dict):
            ts_list = serie.get("timestamps")
            if isinstance(ts_list, list):
                sample_points = len(ts_list)
            for key, series_vals in serie.items():
                if key == "timestamps" or not isinstance(series_vals, list):
                    continue
                nums = [n for n in (_to_finite_float(v) for v in series_vals) if n is not None]
                if nums:
                    shares[str(key)] = round(sum(nums) / len(nums), 2)
                    sample_points = max(sample_points, len(nums))
        elif isinstance(summary, dict):
            sample_points = 1
            for key, raw_val in summary.items():
                num = _to_finite_float(raw_val)
                if num is not None:
                    shares[str(key)] = round(num, 2)

    ordered = dict(sorted(shares.items(), key=lambda kv: (-kv[1], kv[0])))
    top_product = next(iter(ordered.keys()), None)
    return {
        "date_range": str(date_range or "1d"),
        "source": "cloudflare_radar" if ordered else "curated_baseline",
        "mitigation_product_shares": ordered,
        "top_mitigation_product": top_product,
        "sample_points": int(sample_points),
    }


def parse_cloudflare_radar_ai_bot_trends(raw_json: Any, *, date_range: str = "7d") -> Dict[str, Any]:
    """Defensively parse Cloudflare Radar AI bot user-agent summary JSON."""
    top_agents: Dict[str, float] = {}
    result = raw_json.get("result") if isinstance(raw_json, dict) else None
    if isinstance(result, dict):
        summary = result.get("summary_0")
        top_list = result.get("top_0")
        if isinstance(summary, dict):
            for k, v in summary.items():
                num = _to_finite_float(v)
                if num is not None:
                    top_agents[str(k)] = round(num, 2)
        elif isinstance(top_list, list):
            for entry in top_list:
                if not isinstance(entry, dict):
                    continue
                ua = str(entry.get("userAgent") or entry.get("user_agent") or entry.get("name") or "").strip()
                num = _to_finite_float(entry.get("value"))
                if ua and num is not None:
                    top_agents[ua] = round(num, 2)
    ordered = dict(sorted(top_agents.items(), key=lambda kv: (-kv[1], kv[0])))
    return {
        "date_range": str(date_range or "7d"),
        "source": "cloudflare_radar" if ordered else "curated_baseline",
        "top_user_agents": ordered,
        "note": (
            "Live Cloudflare Radar AI bot user-agent distribution."
            if ordered
            else "No live AI bot telemetry returned."
        ),
    }


class CloudflareRadarClient:
    """Official Cloudflare Radar v4 REST API client (strictly fails cleanly when token is unset)."""

    def __init__(
        self,
        *,
        api_token: Optional[str] = None,
        base_url: str = CLOUDFLARE_RADAR_BASE_URL,
        timeout: float = 10.0,
        http_client: Optional[httpx.Client] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        raw_tok = api_token if api_token is not None else os.environ.get("CLOUDFLARE_RADAR_API_TOKEN", "")
        self._api_token = str(raw_tok or "").strip()
        self.base_url = str(base_url or CLOUDFLARE_RADAR_BASE_URL).rstrip("/")
        self.timeout = max(1.0, float(timeout))
        self._http_client = http_client
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self._api_token)

    def _require_token(self) -> str:
        if not self._api_token:
            raise CloudflareRadarError(
                "CLOUDFLARE_RADAR_API_TOKEN is not configured. Supply an official Cloudflare Radar "
                "API token (Read:Radar) or use a PQC-signed Portal Threat Intel snapshot."
            )
        return self._api_token

    def _get_json(self, rel_path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        token = self._require_token()
        url = f"{self.base_url}/{rel_path.lstrip('/')}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "EvoNet-Security/0.1.0",
        }
        try:
            if self._http_client is not None:
                resp = self._http_client.get(url, params=params, headers=headers)
            else:
                with httpx.Client(transport=self._transport, timeout=self.timeout) as client:
                    resp = client.get(url, params=params, headers=headers)
        except httpx.HTTPError as exc:
            raise CloudflareRadarError(f"Cloudflare Radar network error on {rel_path}: {exc}") from exc

        if resp.status_code != 200:
            raise CloudflareRadarError(
                f"Cloudflare Radar returned HTTP {resp.status_code} for {rel_path}."
            )
        try:
            data = resp.json()
        except Exception as exc:
            raise CloudflareRadarError(f"Cloudflare Radar returned invalid JSON for {rel_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise CloudflareRadarError(f"Cloudflare Radar response for {rel_path} was not a JSON object.")
        if data.get("success") is False:
            errs = data.get("errors") or []
            raise CloudflareRadarError(f"Cloudflare Radar API error on {rel_path}: {errs}")
        return data

    def fetch_critical_kev_cves(
        self,
        *,
        date_range: str = "4w",
        limit: int = 25,
        severity: str = "CRITICAL",
        kev: bool = True,
    ) -> List[RadarCveEntry]:
        params: Dict[str, Any] = {
            "severity": str(severity or "CRITICAL").upper(),
            "kev": "true" if kev else "false",
            "dateRange": str(date_range or "4w"),
            "limit": min(100, max(1, int(limit))),
        }
        data = self._get_json("cves", params=params)
        return parse_cloudflare_radar_cves(data)

    def fetch_cve_detail(self, cve_id: str) -> Optional[RadarCveEntry]:
        clean = str(cve_id or "").strip().upper()
        if not _CVE_ID_RE.match(clean):
            raise ValueError(f"Invalid CVE identifier format: {cve_id!r}")
        data = self._get_json(f"cves/{clean}")
        parsed = parse_cloudflare_radar_cves(data)
        return parsed[0] if parsed else None

    def fetch_l7_attack_trends(self, *, date_range: str = "1d") -> Dict[str, Any]:
        params = {"dateRange": str(date_range or "1d"), "format": "json"}
        data = self._get_json("attacks/layer7/timeseries_groups/mitigation_product", params=params)
        return parse_cloudflare_radar_l7_trends(data, date_range=date_range)

    def fetch_ai_bot_trends(self, *, date_range: str = "7d") -> Dict[str, Any]:
        params = {"dateRange": str(date_range or "7d"), "format": "json"}
        try:
            data = self._get_json("ai/bots/summary/user_agent", params=params)
            return parse_cloudflare_radar_ai_bot_trends(data, date_range=date_range)
        except CloudflareRadarError as exc:
            return {
                "date_range": str(date_range or "7d"),
                "source": "unavailable",
                "top_user_agents": {},
                "note": f"AI bot trends unavailable on current token scope: {exc}",
            }

    def fetch_live_snapshot_payload(
        self,
        *,
        date_range: str = "4w",
        limit: int = 25,
        l7_date_range: str = "1d",
        ai_date_range: str = "7d",
    ) -> Dict[str, Any]:
        cves = self.fetch_critical_kev_cves(date_range=date_range, limit=limit, severity="CRITICAL", kev=True)
        l7 = self.fetch_l7_attack_trends(date_range=l7_date_range)
        ai = self.fetch_ai_bot_trends(date_range=ai_date_range)
        return build_local_threat_intel_snapshot(
            radar_cves=cves,
            l7_trends=l7,
            ai_trends=ai,
            source_mode="cloudflare_radar_live",
        )


# ---------------------------------------------------------------------------
# CycloneDX 1.5 SBOM Loader & OSV.dev + KEV/EPSS Correlator
# ---------------------------------------------------------------------------


def parse_cyclonedx_sbom_dict(doc: Dict[str, Any]) -> List[SbomComponent]:
    """Parse a CycloneDX 1.5 JSON dict into normalized `SbomComponent` entries."""
    if not isinstance(doc, dict):
        raise ValueError("Invalid CycloneDX SBOM: expected JSON object.")
    bom_format = str(doc.get("bomFormat") or "").strip()
    if bom_format != "CycloneDX":
        raise ValueError(f"Unsupported SBOM bomFormat {bom_format!r}: expected 'CycloneDX'.")
    raw_comps = doc.get("components")
    if not isinstance(raw_comps, list):
        raise ValueError("Invalid CycloneDX SBOM: 'components' must be a list.")

    out: List[SbomComponent] = []
    for item in raw_comps:
        if not isinstance(item, dict):
            continue
        purl = str(item.get("purl") or "").strip()
        purl_eco, purl_name, purl_ver = _parse_purl(purl) if purl else ("unknown", "", "")

        eco = purl_eco
        if eco == "unknown":
            props = item.get("properties")
            if isinstance(props, list):
                for prop in props:
                    if isinstance(prop, dict) and str(prop.get("name") or "") == "evonet:ecosystem":
                        cand = str(prop.get("value") or "").strip().lower()
                        if cand:
                            eco = cand
                            break

        name = str(item.get("name") or purl_name or "").strip()
        if not name:
            continue
        version = str(item.get("version") or purl_ver or "unpinned").strip() or "unpinned"
        scope = str(item.get("scope") or "required").strip().lower() or "required"
        if not purl:
            ver_suffix = f"@{urllib.parse.quote(version, safe='')}" if version and version != "unpinned" else ""
            purl = f"pkg:{eco}/{urllib.parse.quote(name, safe='/')}{ver_suffix}"

        out.append(
            SbomComponent(
                name=name,
                version=version,
                purl=purl,
                ecosystem=eco,
                scope=scope,
            )
        )
    return out


def load_cyclonedx_sbom(path: Union[str, Path]) -> List[SbomComponent]:
    """Load and parse a CycloneDX 1.5 JSON SBOM file from disk."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"CycloneDX SBOM file not found: {target}")
    doc = json.loads(target.read_text(encoding="utf-8"))
    return parse_cyclonedx_sbom_dict(doc)


def compute_risk_priority(
    *,
    kev: bool,
    epss: Optional[float],
    cvss: Optional[float],
) -> Tuple[int, str]:
    """Compute deterministic 0..100 risk priority score and bucket.

    - `kev == True` -> strictly `immediate_action_kev` (`90..100`)
    - `not kev` and (`epss >= 0.5` or `cvss >= 9.0` or `cvss >= 7.0`) -> `high_priority` (`60..89`)
    - otherwise -> `watch_list` (`10..59`)
    """
    eff_epss = min(1.0, max(0.0, float(epss))) if epss is not None else 0.0
    eff_cvss = min(10.0, max(0.0, float(cvss))) if cvss is not None else 0.0

    if kev:
        score = 90 + min(5, int(round(eff_epss * 5.0))) + min(5, int(round((eff_cvss / 10.0) * 5.0)))
        return min(100, max(90, score)), "immediate_action_kev"

    if eff_epss >= 0.5 or eff_cvss >= 9.0:
        score = 72 + int(round(eff_epss * 10.0)) + int(round((eff_cvss / 10.0) * 7.0))
        return min(89, max(75, score)), "high_priority"

    if eff_cvss >= 7.0 or eff_epss >= 0.2:
        score = 55 + int(round(eff_epss * 10.0)) + int(round((eff_cvss / 10.0) * 12.0))
        return min(74, max(60, score)), "high_priority"

    score = 15 + int(round(eff_epss * 25.0)) + int(round((eff_cvss / 10.0) * 35.0))
    return min(59, max(10, score)), "watch_list"


def _extract_osv_cvss(vuln: Dict[str, Any]) -> Optional[float]:
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        for key in ("cvss_score", "cvssScore", "score"):
            num = _to_finite_float(db_spec.get(key))
            if num is not None and 0.0 <= num <= 10.0:
                return round(num, 2)
        sev_label = str(db_spec.get("severity") or "").strip().upper()
        if sev_label == "CRITICAL":
            return 9.5
        if sev_label == "HIGH":
            return 7.8
        if sev_label == "MODERATE" or sev_label == "MEDIUM":
            return 5.5
        if sev_label == "LOW":
            return 3.0

    sev_list = vuln.get("severity")
    if isinstance(sev_list, list):
        for item in sev_list:
            if not isinstance(item, dict):
                continue
            raw_score = item.get("score")
            num = _to_finite_float(raw_score)
            if num is not None and 0.0 <= num <= 10.0:
                return round(num, 2)
            if isinstance(raw_score, str) and not raw_score.upper().startswith("CVSS:"):
                m = _CVSS_FLOAT_RE.search(raw_score)
                if m:
                    return round(float(m.group(1)), 2)
    return None


def _extract_osv_fixed_versions(vuln: Dict[str, Any]) -> List[str]:
    fixed: List[str] = []
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return fixed
    for aff in affected:
        if not isinstance(aff, dict):
            continue
        ranges = aff.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            for ev in events:
                if isinstance(ev, dict) and ev.get("fixed"):
                    ver = str(ev["fixed"]).strip()
                    if ver and ver not in fixed:
                        fixed.append(ver)
    return fixed[:10]


def _extract_osv_cve_ids(vuln: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    vid = str(vuln.get("id") or "").strip().upper()
    if _CVE_ID_RE.match(vid):
        found.append(vid)
    for field_name in ("aliases", "related"):
        items = vuln.get(field_name)
        if isinstance(items, list):
            for tok in items:
                clean = str(tok or "").strip().upper()
                if _CVE_ID_RE.match(clean) and clean not in found:
                    found.append(clean)
    return found


class OsvSbomCorrelator:
    """Queries OSV.dev `/v1/querybatch` (batched by 100) and correlates with Radar KEV/EPSS/CVSS."""

    def __init__(
        self,
        *,
        osv_batch_url: str = OSV_QUERYBATCH_URL,
        batch_size: int = 100,
        timeout: float = 15.0,
        http_client: Optional[httpx.Client] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.osv_batch_url = str(osv_batch_url or OSV_QUERYBATCH_URL).strip()
        self.batch_size = min(1000, max(1, int(batch_size)))
        self.timeout = max(1.0, float(timeout))
        self._http_client = http_client
        self._transport = transport

    def query_osv_batch(
        self,
        components: Sequence[SbomComponent],
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Batch-query OSV.dev `/v1/querybatch` (up to `batch_size=100` per request)."""
        queryable: List[Tuple[SbomComponent, Dict[str, Any]]] = []
        for comp in components:
            if not comp.version or comp.version.lower() == "unpinned":
                continue
            osv_eco = comp.osv_ecosystem
            if osv_eco:
                query = {
                    "version": comp.version,
                    "package": {"name": comp.name, "ecosystem": osv_eco},
                }
            elif comp.purl.startswith("pkg:"):
                query = {"package": {"purl": comp.purl}}
            else:
                continue
            queryable.append((comp, query))

        if not queryable:
            return {}

        findings: Dict[str, List[Dict[str, Any]]] = {}
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "EvoNet-Security/0.1.0",
        }

        def _run_with_client(cli: httpx.Client) -> None:
            for start in range(0, len(queryable), self.batch_size):
                chunk = queryable[start : start + self.batch_size]
                payload = {"queries": [q for _, q in chunk]}
                resp = cli.post(self.osv_batch_url, json=payload, headers=headers)
                if resp.status_code != 200:
                    raise RuntimeError(f"OSV.dev querybatch returned HTTP {resp.status_code}.")
                body = resp.json()
                results = body.get("results") if isinstance(body, dict) else None
                if not isinstance(results, list):
                    continue
                for idx, res in enumerate(results):
                    if idx >= len(chunk) or not isinstance(res, dict):
                        continue
                    vulns = res.get("vulns")
                    if isinstance(vulns, list) and vulns:
                        comp = chunk[idx][0]
                        findings.setdefault(comp.purl, []).extend(
                            v for v in vulns if isinstance(v, dict)
                        )

        if self._http_client is not None:
            _run_with_client(self._http_client)
        else:
            with httpx.Client(transport=self._transport, timeout=self.timeout) as cli:
                _run_with_client(cli)

        return findings

    def correlate(
        self,
        components: Sequence[SbomComponent],
        *,
        radar_cves: Optional[Sequence[Union[RadarCveEntry, Dict[str, Any]]]] = None,
        snapshot_payload: Optional[Dict[str, Any]] = None,
        offline: bool = False,
        air_gapped_verified: bool = False,
        sbom_source: str = "sbom.cdx.json",
    ) -> SbomRiskReportV1:
        """Correlate CycloneDX SBOM components with OSV.dev and Cloudflare Radar KEV/EPSS metadata."""
        comp_list = list(components)
        by_eco: Dict[str, int] = {}
        for comp in comp_list:
            by_eco[comp.ecosystem] = by_eco.get(comp.ecosystem, 0) + 1

        # Build CVE lookup map + product index from snapshot and/or explicit radar_cves
        cve_by_id: Dict[str, RadarCveEntry] = {}
        cves_by_product: Dict[str, List[RadarCveEntry]] = {}
        snapshot_id: Optional[str] = None
        source_mode = "osv_only"

        def _ingest_entry(item: Union[RadarCveEntry, Dict[str, Any]], default_src: str) -> None:
            entry = item if isinstance(item, RadarCveEntry) else RadarCveEntry.from_dict(item, default_source=default_src)
            if entry is None:
                return
            cve_by_id[entry.cve_id] = entry
            for prod in entry.affected_products:
                norm = _normalize_pkg_name(prod)
                if norm:
                    lst = cves_by_product.setdefault(norm, [])
                    if all(e.cve_id != entry.cve_id for e in lst):
                        lst.append(entry)

        if isinstance(snapshot_payload, dict):
            snapshot_id = str(snapshot_payload.get("snapshot_id") or "").strip() or None
            source_mode = str(snapshot_payload.get("source_mode") or "offline_snapshot").strip() or "offline_snapshot"
            snap_cves = snapshot_payload.get("radar_cves")
            if isinstance(snap_cves, list):
                for raw_item in snap_cves:
                    _ingest_entry(raw_item, source_mode)

        if radar_cves is not None:
            if source_mode == "osv_only":
                source_mode = "cloudflare_radar_live"
            for item in radar_cves:
                _ingest_entry(item, "cloudflare_radar")

        osv_hits: Dict[str, List[Dict[str, Any]]] = {}
        osv_queried = False
        if not offline:
            osv_hits = self.query_osv_batch(comp_list)
            osv_queried = True

        correlated: List[CorrelatedVulnerability] = []
        seen_keys: set[Tuple[str, str]] = set()

        # 1. Correlate OSV findings with Radar KEV/EPSS/CVSS
        for comp in comp_list:
            for vuln in osv_hits.get(comp.purl, []):
                vid = str(vuln.get("id") or "").strip()
                if not vid:
                    continue
                cve_ids = _extract_osv_cve_ids(vuln)
                matched_radar: Optional[RadarCveEntry] = None
                for cid in cve_ids:
                    if cid in cve_by_id:
                        matched_radar = cve_by_id[cid]
                        break

                is_kev = bool(matched_radar.kev) if matched_radar else False
                kev_due = matched_radar.kev_due_date if matched_radar else None
                epss_val = matched_radar.epss if matched_radar else None
                osv_cvss = _extract_osv_cvss(vuln)
                cvss_val = (
                    matched_radar.cvss
                    if (matched_radar is not None and matched_radar.cvss is not None)
                    else osv_cvss
                )
                cwes = list(matched_radar.cwe) if matched_radar else []
                score, bucket = compute_risk_priority(kev=is_kev, epss=epss_val, cvss=cvss_val)

                sources = ["osv"]
                if matched_radar is not None:
                    sources.append("cloudflare_radar_kev" if is_kev else "cloudflare_radar")

                dedup_id = cve_ids[0] if cve_ids else vid
                dedup_key = (comp.purl, dedup_id)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                summary = str(vuln.get("summary") or (matched_radar.description if matched_radar else "") or "").strip()[:512]
                correlated.append(
                    CorrelatedVulnerability(
                        vuln_id=vid,
                        cve_ids=cve_ids,
                        component_name=comp.name,
                        component_version=comp.version,
                        component_purl=comp.purl,
                        ecosystem=comp.ecosystem,
                        kev=is_kev,
                        kev_due_date=kev_due,
                        epss=epss_val,
                        cvss=cvss_val,
                        cwe=cwes,
                        priority_score=score,
                        priority_bucket=bucket,
                        summary=summary,
                        fixed_versions=_extract_osv_fixed_versions(vuln),
                        sources=sources,
                    )
                )

        # 2. Air-gapped / offline product correlation against Radar/Snapshot KEV entries
        if cves_by_product:
            for comp in comp_list:
                norm_name = _normalize_pkg_name(comp.name)
                if not norm_name:
                    continue
                candidates = cves_by_product.get(norm_name)
                if not candidates and "/" in comp.name:
                    # Also match unscoped npm package tail if explicitly listed
                    tail = _normalize_pkg_name(comp.name.rsplit("/", 1)[-1])
                    candidates = cves_by_product.get(tail)
                if not candidates:
                    continue
                for entry in candidates:
                    dedup_key = (comp.purl, entry.cve_id)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    score, bucket = compute_risk_priority(
                        kev=entry.kev,
                        epss=entry.epss,
                        cvss=entry.cvss,
                    )
                    src_tag = (
                        "offline_snapshot_kev"
                        if (offline and entry.kev)
                        else ("offline_snapshot" if offline else "radar_product_match")
                    )
                    correlated.append(
                        CorrelatedVulnerability(
                            vuln_id=entry.cve_id,
                            cve_ids=[entry.cve_id],
                            component_name=comp.name,
                            component_version=comp.version,
                            component_purl=comp.purl,
                            ecosystem=comp.ecosystem,
                            kev=entry.kev,
                            kev_due_date=entry.kev_due_date,
                            epss=entry.epss,
                            cvss=entry.cvss,
                            cwe=list(entry.cwe),
                            priority_score=score,
                            priority_bucket=bucket,
                            summary=entry.description,
                            fixed_versions=[],
                            sources=[src_tag],
                        )
                    )

        # Deterministic risk ranking: KEV + highest priority score first
        correlated.sort(
            key=lambda c: (
                -c.priority_score,
                not c.kev,
                -(c.epss or 0.0),
                -(c.cvss or 0.0),
                c.vuln_id,
                c.component_purl,
            )
        )

        all_dicts = [c.to_dict() for c in correlated]
        kev_list = [d for d in all_dicts if d["priority_bucket"] == "immediate_action_kev"]
        high_list = [d for d in all_dicts if d["priority_bucket"] == "high_priority"]
        watch_list = [d for d in all_dicts if d["priority_bucket"] == "watch_list"]

        return SbomRiskReportV1(
            schema=EVONET_SECURITY_SCHEMA,
            generated_at_utc=_utc_now_iso(),
            sbom_source=str(sbom_source),
            total_components_scanned=len(comp_list),
            by_ecosystem=dict(sorted(by_eco.items())),
            matched_vulnerabilities=all_dicts,
            immediate_action_kev=kev_list,
            high_priority=high_list,
            watch_list=watch_list,
            radar_source_mode=source_mode,
            air_gapped_verified=bool(air_gapped_verified),
            snapshot_id=snapshot_id,
            osv_queried=osv_queried,
        )


# ---------------------------------------------------------------------------
# PQC Hybrid v4 Signed Threat Intel Snapshot Verification (Strictly Verify-Only)
# ---------------------------------------------------------------------------


def resolve_snapshot_verification_keys(
    envelope: Optional[Dict[str, Any]] = None,
    *,
    ed25519_public_key_hex: Optional[str] = None,
    pqc_mldsa65_public_key_b64: Optional[str] = None,
) -> Tuple[str, str]:
    """Resolve Verify-Only Ed25519 & ML-DSA-65 public keys from args, env vars, or Portal pin."""
    ed_pub = str(
        ed25519_public_key_hex
        if ed25519_public_key_hex is not None and str(ed25519_public_key_hex).strip()
        else os.environ.get("EVONET_ED25519_PUBLIC_KEY", "")
    ).strip().lower()
    explicit_ed = bool(ed_pub)
    if not ed_pub:
        ed_pub = DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX

    ml_pub = str(
        pqc_mldsa65_public_key_b64
        if pqc_mldsa65_public_key_b64 is not None and str(pqc_mldsa65_public_key_b64).strip()
        else os.environ.get("EVONET_PQC_MLDSA65_PUBLIC_KEY", "")
    ).strip()

    if (
        not ml_pub
        and not explicit_ed
        and ed_pub == DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX
        and isinstance(envelope, dict)
    ):
        sig = envelope.get("signature")
        cand = str(sig.get("mldsa65_pub") or "").strip() if isinstance(sig, dict) else ""
        if cand:
            try:
                raw = _b64d(cand)
                if len(raw) == 1952:
                    fp = hashlib.sha256(raw).hexdigest()[:16].lower()
                    if hmac.compare_digest(fp, DEFAULT_PORTAL_MLDSA65_FP_SHA256):
                        ml_pub = cand
            except Exception:
                ml_pub = ""

    return ed_pub, ml_pub


def verify_signed_threat_intel_snapshot(
    envelope: Union[Dict[str, Any], str],
    *,
    ed25519_public_key_hex: str,
    pqc_mldsa65_public_key_b64: str,
    now_utc: Optional[datetime.datetime] = None,
) -> Tuple[bool, Dict[str, Any], str]:
    """Strictly Verify-Only PQC Hybrid v4 (`Ed25519` + `ML-DSA-65`) snapshot verifier.

    Verifies BOTH Ed25519 and ML-DSA-65 (NIST FIPS 204) signatures over the exact canonical
    domain-separated payload signed by `evonet-studio-portal`'s `signPqcHybridEnvelope(..., "artifact")`,
    checks `schema == "evonet-security/v1"`, and enforces strict future UTC `expires_at_utc`.
    Fails closed on any missing/invalid/tampered/expired input.
    """
    if isinstance(envelope, str):
        try:
            parsed_env = json.loads(envelope)
        except Exception as exc:
            return False, {}, f"Invalid Threat Intel snapshot JSON: {exc}"
    else:
        parsed_env = envelope

    if not isinstance(parsed_env, dict):
        return False, {}, "Invalid Threat Intel snapshot envelope: expected JSON object."

    exp_ed_pub = str(ed25519_public_key_hex or "").strip().lower()
    exp_ml_pub_b64 = str(pqc_mldsa65_public_key_b64 or "").strip()
    if len(exp_ed_pub) != 64 or not exp_ml_pub_b64:
        return (
            False,
            {},
            "Both Ed25519 (64-char hex) and ML-DSA-65 (base64) public keys are required for fail-closed verification.",
        )

    # 1. Verify dual PQC Hybrid v4 signature (`Ed25519` AND `ML-DSA-65` over `artifact` domain)
    if _vai_verify_pqc_hybrid_envelope is not None:
        try:
            sig_ok, sig_res = _vai_verify_pqc_hybrid_envelope(
                parsed_env,
                expected_ed25519_pub_hex=exp_ed_pub,
                expected_mldsa65_pub_b64=exp_ml_pub_b64,
                expected_envelope_type=THREAT_INTEL_ENVELOPE_TYPE,
            )
        except RuntimeError as exc:
            return False, {}, f"PQC Hybrid verification unavailable: {exc}"
        if not sig_ok or not isinstance(sig_res, dict):
            return False, {}, str(sig_res)
        payload = sig_res
    else:
        try:
            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        except Exception as exc:
            return False, {}, f"ML-DSA-65 (FIPS 204) requires cryptography>=46 with OpenSSL 3.5+: {exc}"

        try:
            ver = parsed_env.get("version")
            if type(ver) is not int or ver != 4:
                return False, {}, f"Unsupported pqc-hybrid-v4 version: {ver!r}"
            if parsed_env.get("scheme") != PQC_HYBRID_SCHEME:
                return False, {}, f"Unsupported snapshot signature scheme: {parsed_env.get('scheme')!r}"
            if str(parsed_env.get("envelope_type") or "") != THREAT_INTEL_ENVELOPE_TYPE:
                return False, {}, "Domain separation violation: expected envelope_type='artifact'."

            payload = parsed_env.get("payload")
            sig_block = parsed_env.get("signature")
            if not isinstance(payload, dict) or not isinstance(sig_block, dict):
                return False, {}, "Malformed pqc-hybrid-v4 Threat Intel envelope."

            got_ed_pub = str(sig_block.get("ed25519_pub") or "").strip().lower()
            if len(got_ed_pub) != 64 or not hmac.compare_digest(got_ed_pub, exp_ed_pub):
                return False, {}, "Ed25519 public key mismatch in Threat Intel snapshot."

            got_ml_pub = _b64d(str(sig_block.get("mldsa65_pub") or ""))
            exp_ml_pub = _b64d(exp_ml_pub_b64)
            if len(got_ml_pub) != 1952 or len(exp_ml_pub) != 1952 or not hmac.compare_digest(got_ml_pub, exp_ml_pub):
                return False, {}, "ML-DSA-65 public key mismatch in Threat Intel snapshot."

            ed_sig = bytes.fromhex(str(sig_block.get("ed25519_sig") or "").strip())
            ml_sig = _b64d(str(sig_block.get("mldsa65_sig") or ""))
            if len(ed_sig) != 64 or len(ml_sig) != 3309:
                return False, {}, "Invalid hybrid signature component length."

            msg = PQC_ARTIFACT_DOMAIN + _canonical_json_bytes(payload)
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(got_ed_pub)).verify(ed_sig, msg)
            MLDSA65PublicKey.from_public_bytes(got_ml_pub).verify(ml_sig, msg)
        except InvalidSignature:
            return False, {}, "Threat Intel pqc-hybrid-v4 signature verification failed (tampered payload or signature)."
        except Exception as exc:
            return False, {}, f"Threat Intel pqc-hybrid-v4 verification failed: {exc}"

    # 2. Validate ThreatIntelSnapshotPayload contract & prevent cross-artifact confusion
    if payload.get("schema") != EVONET_SECURITY_SCHEMA:
        return (
            False,
            {},
            f"Invalid Threat Intel payload schema: expected {EVONET_SECURITY_SCHEMA!r}, got {payload.get('schema')!r}.",
        )
    if "revoked_license_ids" in payload or str(payload.get("tier") or "").upper() == "CRL":
        return False, {}, "CRL or license payload rejected as Threat Intel snapshot."
    snapshot_id = str(payload.get("snapshot_id") or "").strip()
    if not snapshot_id:
        return False, {}, "Missing required 'snapshot_id' in Threat Intel snapshot payload."
    if not isinstance(payload.get("radar_cves"), list):
        return False, {}, "Missing or malformed 'radar_cves' array in Threat Intel snapshot payload."

    # 3. Enforce strict future UTC expiry (`expires_at_utc`)
    exp_raw = payload.get("expires_at_utc")
    if not exp_raw:
        return False, {}, "Missing required 'expires_at_utc' in Threat Intel snapshot payload."
    try:
        exp_dt = _parse_utc_iso(str(exp_raw))
    except Exception as exc:
        return False, {}, f"Invalid 'expires_at_utc' timestamp: {exc}"

    current_utc = now_utc or datetime.datetime.now(datetime.timezone.utc)
    if current_utc.tzinfo is None:
        current_utc = current_utc.replace(tzinfo=datetime.timezone.utc)
    else:
        current_utc = current_utc.astimezone(datetime.timezone.utc)

    if exp_dt <= current_utc:
        return False, {}, f"Threat Intel snapshot expired at {exp_dt.isoformat().replace('+00:00', 'Z')}."

    return True, payload, ""


def build_local_threat_intel_snapshot(
    radar_cves: Sequence[Union[RadarCveEntry, Dict[str, Any]]],
    l7_trends: Optional[Dict[str, Any]] = None,
    ai_trends: Optional[Dict[str, Any]] = None,
    source_mode: str = "curated_baseline",
    *,
    kid: str = "local",
    ttl_hours: int = 24,
    recommended_canary_additions: Optional[Sequence[str]] = None,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Build a canonical `ThreatIntelSnapshotPayload` matching Portal's wire format."""
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now = now.astimezone(datetime.timezone.utc)
    now = now.replace(microsecond=0)
    exp = now + datetime.timedelta(hours=max(1, int(ttl_hours)))

    normalized_cves: List[Dict[str, Any]] = []
    for item in radar_cves:
        if isinstance(item, RadarCveEntry):
            normalized_cves.append(item.to_dict())
        elif isinstance(item, dict):
            parsed = RadarCveEntry.from_dict(item, default_source=source_mode)
            if parsed is not None:
                normalized_cves.append(parsed.to_dict())

    gen_iso = now.isoformat().replace("+00:00", "Z")
    exp_iso = exp.isoformat().replace("+00:00", "Z")
    id_seed = f"{source_mode}|{gen_iso}|{len(normalized_cves)}|{','.join(c['cve_id'] for c in normalized_cves[:5])}"
    snap_id = f"ti-{now.strftime('%Y%m%dT%H%M%SZ')}-{hashlib.sha256(id_seed.encode('utf-8')).hexdigest()[:8]}"

    eff_l7 = dict(l7_trends) if isinstance(l7_trends, dict) else {
        "date_range": "1d",
        "source": "curated_baseline",
        "mitigation_product_shares": {},
        "top_mitigation_product": None,
        "sample_points": 0,
    }
    eff_ai = dict(ai_trends) if isinstance(ai_trends, dict) else {
        "date_range": "7d",
        "source": "curated_baseline",
        "top_user_agents": {},
        "note": "Local snapshot without live AI bot summary.",
    }
    canaries = (
        list(recommended_canary_additions)
        if recommended_canary_additions is not None
        else list(CURATED_BASELINE_CANARY_ADDITIONS)
    )

    return {
        "schema": EVONET_SECURITY_SCHEMA,
        "snapshot_id": snap_id,
        "generated_at_utc": gen_iso,
        "expires_at_utc": exp_iso,
        "source_mode": str(source_mode or "curated_baseline"),
        "kid": str(kid or "local"),
        "radar_cves": normalized_cves,
        "l7_attack_trends": eff_l7,
        "ai_bot_trends": eff_ai,
        "recommended_canary_additions": canaries,
    }


def fetch_portal_threat_intel_snapshot(
    portal_url: Optional[str] = None,
    *,
    timeout: float = 15.0,
    http_client: Optional[httpx.Client] = None,
    transport: Optional[httpx.BaseTransport] = None,
) -> Dict[str, Any]:
    """Fetch a PQC-signed `ThreatIntelSnapshotV1` envelope from EvoNet Portal."""
    base = str(portal_url or os.environ.get("EVONET_PORTAL_URL", "") or "").strip()
    if not base:
        target = PORTAL_THREAT_INTEL_DEFAULT_URL
    elif base.endswith("/latest.json"):
        target = base
    else:
        target = f"{base.rstrip('/')}/api/security/threat-intel/latest.json"

    headers = {"Accept": "application/json", "User-Agent": "EvoNet-Security/0.1.0"}
    if http_client is not None:
        resp = http_client.get(target, headers=headers)
    else:
        with httpx.Client(transport=transport, timeout=max(1.0, float(timeout))) as cli:
            resp = cli.get(target, headers=headers)

    if resp.status_code != 200:
        raise RuntimeError(f"Portal threat intel endpoint returned HTTP {resp.status_code}: {target}")
    data = resp.json()
    if not isinstance(data, dict):
        raise RuntimeError("Portal threat intel response was not a JSON object.")
    return data


__all__ = [
    "CLOUDFLARE_RADAR_BASE_URL",
    "CURATED_BASELINE_CANARY_ADDITIONS",
    "ECOSYSTEM_TO_OSV",
    "OSV_QUERYBATCH_URL",
    "OSV_VULN_URL_TEMPLATE",
    "PORTAL_THREAT_INTEL_DEFAULT_URL",
    "PQC_ARTIFACT_DOMAIN",
    "THREAT_INTEL_ENVELOPE_TYPE",
    "USING_CORE_VAI_PQC_TI",
    "CloudflareRadarClient",
    "CloudflareRadarError",
    "CorrelatedVulnerability",
    "OsvSbomCorrelator",
    "RadarCveEntry",
    "SbomComponent",
    "SbomRiskReportV1",
    "build_local_threat_intel_snapshot",
    "compute_risk_priority",
    "fetch_portal_threat_intel_snapshot",
    "load_cyclonedx_sbom",
    "parse_cloudflare_radar_ai_bot_trends",
    "parse_cloudflare_radar_cves",
    "parse_cloudflare_radar_l7_trends",
    "parse_cyclonedx_sbom_dict",
    "resolve_snapshot_verification_keys",
    "verify_signed_threat_intel_snapshot",
]
