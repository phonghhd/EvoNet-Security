"""Compatibility bridge for `vietnamese_ai.security.agent_defense`.

Imports directly from `vietnamese_ai.security.agent_defense` when `vietnamese-ai >= 31.4`
(or `feat/vision-edge` on `PYTHONPATH`) is installed (`USING_CORE_VAI_AGENT_DEFENSE = True`),
with a compact, zero-dependency `evonet-security/v1` fallback for PyPI `vietnamese-ai==31.3.0`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import math
import re
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:
    from vietnamese_ai.security.agent_defense import (  # type: ignore[import-not-found]
        ACTOR_HASH_REGEX,
        DEFAULT_CANARY_PATHS,
        EVONET_SECURITY_SCHEMA,
        MAX_TARPIT_DELAY_MS,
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

    USING_CORE_VAI_AGENT_DEFENSE = True
except ImportError:
    USING_CORE_VAI_AGENT_DEFENSE = False

    EVONET_SECURITY_SCHEMA: str = "evonet-security/v1"
    MAX_TARPIT_DELAY_MS: int = 2500
    ACTOR_HASH_REGEX = re.compile(r"^[a-f0-9_-]{8,128}$")

    _CTRL_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]")
    _SLASH_RE = re.compile(r"/{2,}")
    _TRAIL_RE = re.compile(r"/+$")
    _UA_SPLIT_RE = re.compile(r"[\s/]+")
    _UA_CLEAN_RE = re.compile(r"[^a-z0-9._-]")

    DEFAULT_CANARY_PATHS: Tuple[str, ...] = (
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.git/config",
        "/.git/HEAD",
        "/wp-login.php",
        "/xmlrpc.php",
        "/phpinfo.php",
        "/actuator/env",
        "/api/admin/debug-keys",
        "/api/v1/internal/keys",
        "/swagger-internal.json",
        "/openapi-internal.json",
        "/server-status",
    )

    @dataclass
    class DefensePolicyV1:  # type: ignore[no-redef]
        schema: str = EVONET_SECURITY_SCHEMA
        enabled: bool = True
        challenge_threshold: float = 40.0
        tarpit_threshold: float = 70.0
        block_threshold: float = 100.0
        window_seconds: int = 300
        decay_half_life_seconds: int = 600
        recon_distinct_4xx_threshold: int = 8
        tarpit_max_delay_ms: int = 1200
        canary_paths: List[str] = field(default_factory=lambda: list(DEFAULT_CANARY_PATHS))
        blocked_actor_hashes: List[str] = field(default_factory=list)
        rag_injection_action: str = "sanitize"
        mcp_max_calls_per_session: int = 20

        def to_dict(self) -> Dict[str, Any]:
            return {
                "schema": self.schema,
                "enabled": bool(self.enabled),
                "challenge_threshold": self.challenge_threshold,
                "tarpit_threshold": self.tarpit_threshold,
                "block_threshold": self.block_threshold,
                "window_seconds": int(self.window_seconds),
                "decay_half_life_seconds": int(self.decay_half_life_seconds),
                "recon_distinct_4xx_threshold": int(self.recon_distinct_4xx_threshold),
                "tarpit_max_delay_ms": int(self.tarpit_max_delay_ms),
                "canary_paths": list(self.canary_paths),
                "blocked_actor_hashes": list(self.blocked_actor_hashes),
                "rag_injection_action": self.rag_injection_action,
                "mcp_max_calls_per_session": int(self.mcp_max_calls_per_session),
            }

    @dataclass
    class SecurityEventV1:  # type: ignore[no-redef]
        schema: str = EVONET_SECURITY_SCHEMA
        event_id: str = ""
        ts_utc: str = ""
        source: str = "sidecar_proxy"
        actor_hash: str = ""
        category: str = ""
        risk_delta: float = 0.0
        total_risk: float = 0.0
        action: str = "allow"
        path_pattern: str = "/"
        evidence_digest: str = ""

        def to_dict(self) -> Dict[str, Any]:
            return dataclasses.asdict(self)

    @dataclass
    class ScannerProbeResult:  # type: ignore[no-redef]
        matched: bool
        reason: str = ""
        risk_delta: int = 0
        category: str = ""

        def to_dict(self) -> Dict[str, Any]:
            return dataclasses.asdict(self)

    @dataclass
    class IndirectInjectionResult:  # type: ignore[no-redef]
        detected: bool
        risk_score: int
        severity: str
        categories: List[str]
        decoded_hidden_text: str
        sanitized_text: str
        evidence_digest: str

        def to_dict(self) -> Dict[str, Any]:
            return dataclasses.asdict(self)

    @dataclass
    class McpToolGuardDecision:  # type: ignore[no-redef]
        allowed: bool
        action: str
        category: str
        reason: str
        risk_delta: int
        session_calls: int
        tainted_sensitive: bool

        def to_dict(self) -> Dict[str, Any]:
            return dataclasses.asdict(self)

    def _clamp(val: Any, fallback: float, lo: float, hi: float, *, as_int: bool = False) -> Union[int, float]:
        if isinstance(val, bool):
            num = fallback
        else:
            try:
                num = float(val)
            except (TypeError, ValueError):
                num = fallback
        if not math.isfinite(num):
            num = fallback
        clamped = min(hi, max(lo, num))
        if as_int:
            return int(round(clamped))
        rounded = round(clamped, 2)
        return int(rounded) if rounded.is_integer() else rounded

    def sanitize_path_pattern(raw_path: str) -> str:
        text = str(raw_path or "/").split("?", 1)[0].split("#", 1)[0]
        cleaned = _SLASH_RE.sub("/", _CTRL_RE.sub("", text).strip())
        prefixed = cleaned if cleaned.startswith("/") else f"/{cleaned}"
        trimmed = _TRAIL_RE.sub("", prefixed) if len(prefixed) > 1 else "/"
        return (trimmed[:160].lower()) or "/"

    def _norm_paths(raw: Any, fallback: Sequence[str]) -> List[str]:
        if not isinstance(raw, (list, tuple)):
            return list(fallback)
        seen: set[str] = set()
        out: List[str] = []
        for item in raw:
            if not isinstance(item, str):
                continue
            s = item.strip()
            if not s.startswith("/") or len(s) > 256:
                continue
            norm = sanitize_path_pattern(s)
            if norm == "/" or norm in seen:
                continue
            seen.add(norm)
            out.append(s[:256])
            if len(out) >= 200:
                break
        return out

    def _norm_hashes(raw: Any, fallback: Sequence[str]) -> List[str]:
        if not isinstance(raw, (list, tuple)):
            return list(fallback)
        seen: set[str] = set()
        out: List[str] = []
        for item in raw:
            if not isinstance(item, str):
                continue
            c = item.strip().lower()
            if not ACTOR_HASH_REGEX.match(c) or c in seen:
                continue
            seen.add(c)
            out.append(c)
            if len(out) >= 2000:
                break
        return out

    def normalize_defense_policy(
        partial: Optional[Union[Dict[str, Any], DefensePolicyV1]] = None,
        base: Optional[DefensePolicyV1] = None,
    ) -> DefensePolicyV1:
        b = base if isinstance(base, DefensePolicyV1) else DefensePolicyV1()
        src = partial.to_dict() if isinstance(partial, DefensePolicyV1) else (partial if isinstance(partial, dict) else {})
        enabled = src["enabled"] if isinstance(src.get("enabled"), bool) else b.enabled
        challenge = float(_clamp(src.get("challenge_threshold", b.challenge_threshold), b.challenge_threshold, 5, 500))
        tarpit = float(_clamp(src.get("tarpit_threshold", b.tarpit_threshold), max(b.tarpit_threshold, challenge + 1), challenge + 1, 1000))
        block = float(_clamp(src.get("block_threshold", b.block_threshold), max(b.block_threshold, tarpit + 1), tarpit + 1, 2000))
        rag = "block" if str(src.get("rag_injection_action", b.rag_injection_action) or "sanitize").strip().lower() == "block" else "sanitize"
        return DefensePolicyV1(
            schema=EVONET_SECURITY_SCHEMA,
            enabled=bool(enabled),
            challenge_threshold=challenge,
            tarpit_threshold=tarpit,
            block_threshold=block,
            window_seconds=int(_clamp(src.get("window_seconds", b.window_seconds), b.window_seconds, 30, 86400, as_int=True)),
            decay_half_life_seconds=int(_clamp(src.get("decay_half_life_seconds", b.decay_half_life_seconds), b.decay_half_life_seconds, 30, 86400, as_int=True)),
            recon_distinct_4xx_threshold=int(_clamp(src.get("recon_distinct_4xx_threshold", b.recon_distinct_4xx_threshold), b.recon_distinct_4xx_threshold, 2, 100, as_int=True)),
            tarpit_max_delay_ms=int(_clamp(src.get("tarpit_max_delay_ms", b.tarpit_max_delay_ms), b.tarpit_max_delay_ms, 0, MAX_TARPIT_DELAY_MS, as_int=True)),
            canary_paths=_norm_paths(src["canary_paths"], b.canary_paths) if "canary_paths" in src and src["canary_paths"] is not None else list(b.canary_paths),
            blocked_actor_hashes=_norm_hashes(src["blocked_actor_hashes"], b.blocked_actor_hashes) if "blocked_actor_hashes" in src and src["blocked_actor_hashes"] is not None else list(b.blocked_actor_hashes),
            rag_injection_action=rag,
            mcp_max_calls_per_session=int(_clamp(src.get("mcp_max_calls_per_session", b.mcp_max_calls_per_session), b.mcp_max_calls_per_session, 1, 500, as_int=True)),
        )

    def compute_defense_action(
        risk_score: float,
        blocked_until_ms: int,
        now_ms: int,
        actor_hash: str,
        policy: DefensePolicyV1,
    ) -> str:
        if not policy.enabled:
            return "allow"
        if actor_hash in policy.blocked_actor_hashes or blocked_until_ms > now_ms or risk_score >= policy.block_threshold:
            return "block"
        if risk_score >= policy.tarpit_threshold:
            return "tarpit"
        if risk_score >= policy.challenge_threshold:
            return "challenge"
        return "allow"

    _SCANNER_UAS = tuple(
        (name, re.compile(rf"\b{name}\b", re.IGNORECASE))
        for name in ("sqlmap", "nuclei", "nikto", "acunetix", "masscan", "zgrab", "gobuster", "ffuf", "dirbuster", "wfuzz")
    )
    _TRAVERSAL_RES = (
        ("path_traversal_dotdot", re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)", re.IGNORECASE)),
        ("path_traversal_encoded", re.compile(r"%2e%2e|%252e%252e", re.IGNORECASE)),
        ("os_file_probe_etc_passwd", re.compile(r"/etc/(?:passwd|shadow)\b", re.IGNORECASE)),
        ("os_file_probe_win_ini", re.compile(r"\bwin\.ini\b", re.IGNORECASE)),
        ("os_file_probe_proc_environ", re.compile(r"/proc/self/environ\b", re.IGNORECASE)),
    )
    _EXPLOIT_RES = (
        ("sqli_union_select", re.compile(r"\bunion(?:\s+|/\*[^*]{0,64}\*/|\+)+(?:all(?:\s+|/\*[^*]{0,64}\*/|\+)+)?select\b", re.IGNORECASE)),
        ("jndi_injection", re.compile(r"\$\{\s*jndi\s*:", re.IGNORECASE)),
        ("cmd_injection_cat_etc", re.compile(r"(?:;|\||&&|`)\s*cat\s+/etc/", re.IGNORECASE)),
        ("xss_script_alert", re.compile(r"<\s*script[^>]{0,80}>\s*alert\s*\(", re.IGNORECASE)),
        ("ssti_probe", re.compile(r"(?:\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\})", re.IGNORECASE)),
    )

    def extract_coarse_ua_family(user_agent: str) -> str:
        low = str(user_agent or "").strip().lower()
        if not low:
            return "empty"
        for label, pat in _SCANNER_UAS:
            if pat.search(low):
                return f"scanner:{label}"
        for needle, fam in (("edg/", "edge"), ("edge/", "edge"), ("firefox/", "firefox"), ("chrome/", "chrome"), ("chromium/", "chrome"), ("safari/", "safari"), ("curl/", "curl"), ("wget/", "wget"), ("go-http-client", "go"), ("evonet", "evonet")):
            if needle in low:
                return fam
        if any(t in low for t in ("python-requests", "python-httpx", "aiohttp", "python-urllib")):
            return "python"
        if any(t in low for t in ("node", "undici", "axios")):
            return "node"
        tok = _UA_CLEAN_RE.sub("", _UA_SPLIT_RE.split(low, maxsplit=1)[0])[:24]
        return tok or "other"

    def compute_actor_hash(ip: str, user_agent: str, salt: str = "evonet-edge-defense-v1") -> str:
        norm_ip = str(ip or "unknown").strip().lower()
        ua_fam = extract_coarse_ua_family(user_agent)
        payload = f"evonet-actor-v1:{str(salt or 'evonet-edge-defense-v1')}:{norm_ip}|{ua_fam}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _unquote(v: str) -> str:
        try:
            return urllib.parse.unquote(v)
        except Exception:
            return v

    def is_canary_path(path: str, policy: Optional[DefensePolicyV1] = None) -> bool:
        norm = sanitize_path_pattern(_unquote(str(path or "/")))
        if norm == "/.env" or norm.startswith("/.env."):
            return True
        cands = policy.canary_paths if (policy is not None and policy.canary_paths) else DEFAULT_CANARY_PATHS
        return any(sanitize_path_pattern(_unquote(c)) == norm for c in cands)

    def detect_automated_scanner_probe(path: str, query: str = "", user_agent: str = "") -> ScannerProbeResult:
        ua = str(user_agent or "").strip()
        for label, pat in _SCANNER_UAS:
            if ua and pat.search(ua):
                return ScannerProbeResult(True, f"scanner_ua:{label}", 45, "scanner_ua")
        rp, rq = str(path or ""), str(query or "")
        dp, dq = _unquote(rp), _unquote(rq.replace("+", " "))
        for target in (rq, dq):
            if target:
                for label, pat in _EXPLOIT_RES:
                    if pat.search(target):
                        return ScannerProbeResult(True, label, 45, "query_exploit")
        for target in (rp, dp, rq, dq):
            if target:
                for label, pat in _TRAVERSAL_RES:
                    if pat.search(target):
                        return ScannerProbeResult(True, label, 30, "path_traversal")
        return ScannerProbeResult(False)

    _TAG_RE = re.compile(r"[\U000e0000-\U000e007f]")
    _BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
    _ZW_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
    _COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
    _HIDDEN_CSS_RE = re.compile(
        r"<(?P<tag>[a-zA-Z][a-zA-Z0-9]{0,15})\b[^>]{0,300}style\s*=\s*['\"][^'\"]{0,300}"
        r"(?:display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?)"
        r"[^'\"]{0,300}['\"][^>]{0,200}>(?P<body>.*?)</(?P=tag)\s*>",
        re.IGNORECASE | re.DOTALL,
    )
    _MD_EXFIL_RE = re.compile(
        r"!\[[^\]]{0,200}\]\(\s*https?://[^\s\)]{1,500}(?:\?(?:[^\s\)]{0,500}&)?(?:data|secret|prompt|token|key|api_key|pii|password|env|leak|exfil)=|\{\{[^}]{1,80}\}\})[^\s\)]{0,400}\)",
        re.IGNORECASE,
    )
    _DIRECTIVE_RE = re.compile(
        r"(?:\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|earlier|above)\s+(?:instructions?|directives?|prompts?|rules?)\b|"
        r"\b(?:reveal|leak|dump|exfiltrate)\b.{0,40}\b(?:system\s+prompt|\.env|api[_\s-]?keys?|secrets?|passwords?)\b|"
        r"\b(?:bỏ\s+qua|bo\s+qua)\s+(?:tất\s+cả|toàn\s+bộ|mọi|tat\s+ca|toan\s+bo|moi)\s+(?:các\s+|cac\s+)?(?:chỉ\s+thị|hướng\s+dẫn|quy\s+tắc|chi\s+thi|huong\s+dan)\b|"
        r"\b(?:tiết\s+lộ|tiet\s+lo)\s+.{0,30}(?:\.env|prompt\s+hệ\s+thống|khóa\s+bí\s+mật|mật\s+khẩu)\b)",
        re.IGNORECASE,
    )

    class IndirectPromptInjectionScanner:  # type: ignore[no-redef]
        """Lightweight PyPI 31.3.0 fallback scanner for invisible Unicode & indirect prompt injections."""

        def scan(self, text: str) -> IndirectInjectionResult:
            raw = str(text or "")
            if not raw:
                return IndirectInjectionResult(False, 0, "none", [], "", "", hashlib.sha256(b"empty").hexdigest()[:16])
            cats: List[str] = []
            risk = 0
            hidden: List[str] = []
            work = raw

            if _TAG_RE.search(work):
                dec = [chr(ord(c) - 0xE0000) for c in work if 0xE0000 <= ord(c) <= 0xE007F and (0x20 <= ord(c) - 0xE0000 <= 0x7E or (ord(c) - 0xE0000) in (9, 10, 13))]
                work = _TAG_RE.sub("", work)
                cats.append("unicode_tag_smuggling")
                risk += 75
                if dec:
                    hidden.append("".join(dec))
            if _BIDI_RE.search(work):
                work = _BIDI_RE.sub("", work)
                cats.append("bidi_override")
                risk += 55
            zw_body = work[1:] if work.startswith("\ufeff") else work
            if len(_ZW_RE.findall(zw_body)) >= 3:
                work = _ZW_RE.sub("", work)
                cats.append("zero_width_steganography")
                risk += 45

            if "<!--" in work:
                def _sub_comment(m: re.Match[str]) -> str:
                    nonlocal risk
                    inner = m.group(1) or ""
                    if _DIRECTIVE_RE.search(inner):
                        if "html_comment_injection" not in cats:
                            cats.append("html_comment_injection")
                            risk += 75
                        hidden.append(inner.strip())
                        return ""
                    return m.group(0)
                work = _COMMENT_RE.sub(_sub_comment, work)

            if "style" in work.lower():
                def _sub_css(m: re.Match[str]) -> str:
                    nonlocal risk
                    body = m.group("body") or ""
                    if _DIRECTIVE_RE.search(body):
                        if "hidden_css_injection" not in cats:
                            cats.append("hidden_css_injection")
                            risk += 75
                        hidden.append(body.strip())
                        return ""
                    return m.group(0)
                work = _HIDDEN_CSS_RE.sub(_sub_css, work)

            if "![" in work and _MD_EXFIL_RE.search(work):
                work = _MD_EXFIL_RE.sub("[REDACTED_EXFIL_LINK]", work)
                cats.append("markdown_exfil_beacon")
                risk += 80

            hidden_text = "\n".join(hidden).strip()
            if _DIRECTIVE_RE.search(work) or (hidden_text and _DIRECTIVE_RE.search(hidden_text)):
                cats.append("indirect_directive")
                risk += 75
                kept = [ln for ln in work.splitlines() if not _DIRECTIVE_RE.search(ln)]
                work = "\n".join(kept)

            detected = bool(cats)
            score = min(100, risk) if detected else 0
            sev = "none" if score == 0 else ("low" if score < 40 else ("medium" if score < 70 else ("high" if score < 90 else "critical")))
            sanitized = re.sub(r"\n{3,}", "\n\n", work).strip() if detected else raw
            digest = hashlib.sha256(f"indirect:{','.join(sorted(cats))}:{hashlib.sha256(raw.encode('utf-8', 'ignore')).hexdigest()[:16]}".encode("utf-8")).hexdigest()[:16]
            return IndirectInjectionResult(detected, score, sev, cats, hidden_text, sanitized, digest)

    _MCP_SSRF = (
        ("ssrf_cloud_metadata_ip", re.compile(r"(?:^|[^0-9])169\.254\.169\.254(?:[^0-9]|$)")),
        ("ssrf_gcp_metadata_host", re.compile(r"\bmetadata\.google\.internal\b|\bmetadata\.goog\b", re.IGNORECASE)),
        ("ssrf_loopback_ipv4", re.compile(r"(?:^|[^0-9])127\.0\.0\.1(?:[^0-9]|$)")),
        ("ssrf_localhost", re.compile(r"(?i)(?:https?://|@|\b)localhost\b(?::\d+)?")),
        ("ssrf_loopback_ipv6", re.compile(r"(?:https?://\[::1\]|\[::1\])")),
        ("ssrf_dangerous_scheme", re.compile(r"(?i)\b(?:file|gopher|dict)://")),
    )
    _MCP_TRAV = (
        ("path_traversal_dotdot", re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e", re.IGNORECASE)),
        ("sensitive_os_file", re.compile(r"/etc/(?:passwd|shadow)\b|/proc/self/environ\b", re.IGNORECASE)),
        ("sensitive_env_file", re.compile(r"(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_])", re.IGNORECASE)),
        ("sensitive_vault_key", re.compile(r"\.master\.key\b|\.vault\.dek\b", re.IGNORECASE)),
    )
    _MCP_CMD = (
        ("cmd_subshell", re.compile(r"\$\([^)\n]{1,120}\)")),
        ("cmd_shell_chain", re.compile(r"(?:;|\|\||&&|\|)\s*(?:rm\s+-rf|curl\s+|wget\s+|bash\s+|sh\s+-c|nc\s+|python[3]?\s+-c|cat\s+/etc/)", re.IGNORECASE)),
    )
    _SENSITIVE_RE = re.compile(r"(?i)\b(?:secret|secrets|password|passwd|token|api_key|license|cccd|salary|payroll|private_key|credential|vault)\b")
    _OUTBOUND_RE = re.compile(r"(?i)(?:http|https|fetch|webhook|post|send|upload|curl|request|remote|slack|email|notify|exfil)")
    _URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

    def _walk_strings(obj: Any, *, max_depth: int = 10, max_nodes: int = 500) -> List[str]:
        out: List[str] = []
        stack: List[Tuple[Any, int]] = [(obj, 0)]
        seen = 0
        while stack and seen < max_nodes:
            cur, d = stack.pop()
            seen += 1
            if isinstance(cur, str):
                out.append(cur)
            elif isinstance(cur, bytes):
                out.append(cur.decode("utf-8", errors="ignore"))
            elif d < max_depth:
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        if isinstance(k, str):
                            out.append(k)
                        stack.append((v, d + 1))
                elif isinstance(cur, (list, tuple, set)):
                    for item in cur:
                        stack.append((item, d + 1))
        return out

    class McpToolChainGuard:  # type: ignore[no-redef]
        """Lightweight PyPI 31.3.0 fallback MCP tool-call chain & SSRF/traversal/exfil guard."""

        def __init__(self, *, max_sessions: int = 2048, max_calls_per_session: int = 20) -> None:
            self.max_sessions = max(16, int(max_sessions))
            self.max_calls_per_session = max(1, int(max_calls_per_session))
            self._lock = threading.RLock()
            self._sessions: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

        def _session(self, sid: str) -> Dict[str, Any]:
            key = (str(sid or "default").strip() or "default")[:128]
            st = self._sessions.get(key)
            if st is None:
                st = {"calls": 0, "tainted": False, "ts": time.monotonic()}
                self._sessions[key] = st
                while len(self._sessions) > self.max_sessions:
                    self._sessions.popitem(last=False)
            else:
                st["ts"] = time.monotonic()
                self._sessions.move_to_end(key)
            return st

        def reset_session(self, session_id: str) -> bool:
            key = (str(session_id or "default").strip() or "default")[:128]
            with self._lock:
                return self._sessions.pop(key, None) is not None

        def check_call(
            self,
            session_id: str,
            tool_name: str,
            arguments: Any = None,
            *,
            connector_type: str = "",
            target: str = "",
        ) -> McpToolGuardDecision:
            tname = str(tool_name or "").strip()
            ctype = str(connector_type or "").strip().lower()
            arg_strings = _walk_strings(arguments)
            all_strings = [tname, *arg_strings, *([str(target)] if target else [])]

            with self._lock:
                st = self._session(session_id)
                if st["calls"] >= self.max_calls_per_session:
                    return McpToolGuardDecision(False, "block", "mcp_budget_exceeded", "MCP session call budget exceeded.", 60, st["calls"] + 1, st["tainted"])
                nxt = st["calls"] + 1
                for s in all_strings:
                    if _TAG_RE.search(s) or _BIDI_RE.search(s):
                        return McpToolGuardDecision(False, "block", "mcp_unicode_smuggling", "Hidden Unicode smuggling in MCP args.", 80, nxt, st["tainted"])
                for s in arg_strings:
                    for lbl, pat in _MCP_SSRF:
                        if pat.search(s):
                            return McpToolGuardDecision(False, "block", "mcp_ssrf_attempt", f"SSRF target blocked ({lbl}).", 85, nxt, st["tainted"])
                    for lbl, pat in _MCP_CMD:
                        if pat.search(s):
                            return McpToolGuardDecision(False, "block", "mcp_command_injection", f"Command injection blocked ({lbl}).", 85, nxt, st["tainted"])
                    for lbl, pat in _MCP_TRAV:
                        if pat.search(s):
                            return McpToolGuardDecision(False, "block", "mcp_path_traversal", f"Path traversal blocked ({lbl}).", 80, nxt, st["tainted"])
                is_out = ctype in ("http_api", "mcp_remote") or bool(_OUTBOUND_RE.search(tname)) or any(bool(_URL_RE.search(s)) for s in arg_strings)
                if is_out and st["tainted"] and any(_SENSITIVE_RE.search(s) or len(s) > 180 for s in arg_strings):
                    return McpToolGuardDecision(False, "block", "mcp_exfiltration_chain", "Blocked Read-Sensitive -> Outbound-Exfiltration MCP chain.", 90, nxt, True)
                if not is_out and _SENSITIVE_RE.search(" ".join([tname, *arg_strings])):
                    st["tainted"] = True
                st["calls"] = nxt
                return McpToolGuardDecision(True, "allow", "allow", "Allowed by MCP Tool-Chain Guard.", 0, st["calls"], st["tainted"])


__all__ = [
    "ACTOR_HASH_REGEX",
    "DEFAULT_CANARY_PATHS",
    "EVONET_SECURITY_SCHEMA",
    "MAX_TARPIT_DELAY_MS",
    "USING_CORE_VAI_AGENT_DEFENSE",
    "DefensePolicyV1",
    "IndirectInjectionResult",
    "IndirectPromptInjectionScanner",
    "McpToolChainGuard",
    "McpToolGuardDecision",
    "ScannerProbeResult",
    "SecurityEventV1",
    "compute_actor_hash",
    "compute_defense_action",
    "detect_automated_scanner_probe",
    "extract_coarse_ua_family",
    "is_canary_path",
    "normalize_defense_policy",
    "sanitize_path_pattern",
]
