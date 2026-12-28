"""Unified 1-License Open-Core Entitlement Gate (Strictly Verify-Only).

Verifies the exact wire formats of EvoNet Portal & LicenseManager `license.key` JSON envelopes:
- `pqc-hybrid-v4`: Dual Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204) hybrid signatures
- `ed25519-v3`: Ed25519 signature with domain separation (`evonet-license-ed25519-v3:`)
- `schnorr-rfc5114`: Schnorr / Fiat-Shamir RFC 5114 (`vietnamese_ai.crypto.schnorr`)

SECURITY INVARIANT:
This module is strictly **Verify-Only**. It holds ZERO private keys, NEVER derives or accepts
private signing secrets, rejects CRL revocation documents, enforces strict future UTC expiry,
and fails closed to Community Free edition on any missing/invalid/tampered/expired license.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from vietnamese_ai.crypto.schnorr import (
    tinh_thach_thuc_fiat_shamir,
    xac_thuc_schnorr_rfc5114,
)

try:
    from vietnamese_ai.crypto.pqc import (  # type: ignore[import-not-found]
        verify_pqc_hybrid_envelope as _vai_verify_pqc_hybrid_envelope,
    )

    USING_CORE_VAI_PQC = True
except ImportError:
    _vai_verify_pqc_hybrid_envelope = None
    USING_CORE_VAI_PQC = False

EVONET_SECURITY_SCHEMA: str = "evonet-security/v1"
UPGRADE_URL: str = "https://portal.evonetai.cloud/#pricing"

PRO_FEATURES = frozenset({"security_shield", "security_threat_intel"})
ENTERPRISE_FEATURES = frozenset({"security_edge_cf", "security_purple_team"})

# Domain prefixes matching evonet-studio-enterprise & evonet-studio-portal bit-for-bit
SCHNORR_LICENSE_DOMAIN: bytes = b"evonet-license-rfc5114-v2:"
ED25519_LICENSE_DOMAIN: bytes = b"evonet-license-ed25519-v3:"
PQC_HYBRID_SCHEME: str = "pqc-hybrid-v4"
PQC_LICENSE_DOMAIN: bytes = b"evonet-license-pqc-hybrid-v4:"

# Non-secret official EvoNet Portal verify-only public keys (override via args or ENV)
DEFAULT_PORTAL_PUBLIC_KEY_HEX: str = (
    "3e3a91678272289230804cf5d981ab9fbff562efa0a0a30fdb45121d8c5427da"
    "e6a64a256acf585234c9ac062f1cb4e43449b62a61b9e2456043cbbf19227d9d"
    "b34e96f815838d97ea8ec0a6d32c5f1de2bb5c372e81e60826bd6a6b9d4fffcb"
    "10c49ad481511b9a406241ad89c0730131fd451221e7d6e47eb2ccef8bb0dadf"
    "a3b3bfab523194ebaa84231fd1200766d18bdc2a5e7f10b75379d3fe64f8710b"
    "9fce828d1e45b36471f317e0347fc558a41de11aa5d7d2b058706cc9065f734d"
    "069a7c315e55eafd81e73f9f3b0bbf74b368dc320c9d7bc522b9fd8d76b512fa"
    "e36c30f40147f80cff06b3d7799a38f03c6f6e6f398865830193adbb41a872b9"
)
DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX: str = (
    "58df9a0444d5e696bbfa21c404af2907ca29245ba4d05c2fe3eae613f21e8fe0"
)
DEFAULT_PORTAL_MLDSA65_FP_SHA256: str = "954325725e568718"

_FEATURE_TIER_MAP: Dict[str, str] = {
    "security_shield": "pro",
    "security_shield_pro": "pro",
    "rag_injection_block": "pro",
    "ha_redis_sync": "pro",
    "security_threat_intel": "pro",
    "security_edge_cf": "enterprise",
    "security_purple_team": "enterprise",
    "security_purple_team_full": "enterprise",
}


class EntitlementRequiredError(PermissionError):
    """Raised when an operation requires a Pro or Enterprise unified license claim."""

    def __init__(
        self,
        feature: str,
        required_tier: str = "pro",
        upgrade_url: str = UPGRADE_URL,
        detail: Optional[str] = None,
    ) -> None:
        self.feature: str = str(feature)
        self.required_tier: str = str(required_tier)
        self.upgrade_url: str = str(upgrade_url or UPGRADE_URL)
        self.http_status: int = 403
        msg = detail or (
            f"Feature '{self.feature}' requires EvoNet-Security {self.required_tier.title()} edition "
            f"(unified license.key). Upgrade at {self.upgrade_url}"
        )
        super().__init__(msg)

    def to_http_body(self) -> Dict[str, Any]:
        return {
            "schema": EVONET_SECURITY_SCHEMA,
            "error": "entitlement_required",
            "feature": self.feature,
            "required_tier": self.required_tier,
            "upgrade_url": self.upgrade_url,
            "detail": str(self),
        }


@dataclass(frozen=True)
class SecurityEntitlement:
    """Resolved Open-Core security entitlement state (`evonet-security/v1`)."""

    schema: str = EVONET_SECURITY_SCHEMA
    edition: str = "community"
    license_valid: bool = False
    license_id: Optional[str] = None
    company_name: Optional[str] = None
    tier: str = "community"
    signature_scheme: Optional[str] = None
    expires_at: Optional[str] = None
    features: Tuple[str, ...] = ()
    security_shield_pro: bool = False
    security_threat_intel: bool = False
    security_edge_cf: bool = False
    security_purple_team_full: bool = False
    ha_redis_sync: bool = False
    verification_error: Optional[str] = None

    def has_feature(self, feature: str) -> bool:
        norm = str(feature or "").strip().lower()
        if not norm:
            return False
        if norm in ("security_shield", "security_shield_pro", "rag_injection_block"):
            return self.security_shield_pro
        if norm == "security_threat_intel":
            return self.security_threat_intel
        if norm == "security_edge_cf":
            return self.security_edge_cf
        if norm in ("security_purple_team", "security_purple_team_full"):
            return self.security_purple_team_full
        if norm == "ha_redis_sync":
            return self.ha_redis_sync
        return norm in self.features

    def require_feature(self, feature: str) -> None:
        norm = str(feature or "").strip().lower()
        if not self.has_feature(norm):
            req_tier = _FEATURE_TIER_MAP.get(
                norm,
                "enterprise" if norm in ENTERPRISE_FEATURES else "pro",
            )
            raise EntitlementRequiredError(feature=norm, required_tier=req_tier, upgrade_url=UPGRADE_URL)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "edition": self.edition,
            "license_valid": bool(self.license_valid),
            "license_id": self.license_id,
            "company_name": self.company_name,
            "tier": self.tier,
            "signature_scheme": self.signature_scheme,
            "expires_at": self.expires_at,
            "features": list(self.features),
            "security_shield_pro": bool(self.security_shield_pro),
            "security_threat_intel": bool(self.security_threat_intel),
            "security_edge_cf": bool(self.security_edge_cf),
            "security_purple_team_full": bool(self.security_purple_team_full),
            "ha_redis_sync": bool(self.ha_redis_sync),
            "verification_error": self.verification_error,
        }


def _canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64d(text: str) -> bytes:
    return base64.b64decode(str(text or "").strip().encode("ascii"), validate=True)


def _parse_utc_iso(iso_str: str) -> datetime.datetime:
    cleaned = str(iso_str or "").strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _is_crl_envelope_or_payload(envelope: Dict[str, Any], payload: Dict[str, Any]) -> bool:
    if str(envelope.get("envelope_type") or "").strip().lower() == "crl":
        return True
    tier_norm = str(payload.get("tier") or "").strip().upper()
    feats = payload.get("features")
    has_crl_feat = isinstance(feats, list) and any(str(f or "").strip().lower() == "crl" for f in feats)
    return tier_norm == "CRL" or has_crl_feat or ("revoked_license_ids" in payload)


def _verify_pqc_hybrid_v4_verify_only(
    envelope: Dict[str, Any],
    *,
    expected_ed25519_pub_hex: str,
    expected_mldsa65_pub_b64: str,
) -> Tuple[bool, Any]:
    """Strict verify-only check of `pqc-hybrid-v4` (`Ed25519` + `ML-DSA-65`, FIPS 204)."""
    if _vai_verify_pqc_hybrid_envelope is not None:
        try:
            return _vai_verify_pqc_hybrid_envelope(
                envelope,
                expected_ed25519_pub_hex=expected_ed25519_pub_hex,
                expected_mldsa65_pub_b64=expected_mldsa65_pub_b64,
                expected_envelope_type="license",
            )
        except RuntimeError as exc:
            return False, f"PQC Hybrid verification unavailable: {exc}"

    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except Exception as exc:
        return False, f"ML-DSA-65 (FIPS 204) requires cryptography>=46 with OpenSSL 3.5+: {exc}"

    try:
        if not isinstance(envelope, dict):
            return False, "Invalid pqc-hybrid-v4 envelope: expected JSON object."
        ver = envelope.get("version")
        if type(ver) is not int or ver != 4:
            return False, f"Unsupported pqc-hybrid-v4 version: {ver!r}"
        if envelope.get("scheme") != PQC_HYBRID_SCHEME:
            return False, "Invalid pqc-hybrid-v4 scheme."
        if str(envelope.get("envelope_type") or "") != "license":
            return False, "Domain separation violation in pqc-hybrid-v4 envelope."

        payload = envelope.get("payload")
        sig = envelope.get("signature")
        if not isinstance(payload, dict) or not isinstance(sig, dict):
            return False, "Malformed pqc-hybrid-v4 envelope."

        got_ed_pub = str(sig.get("ed25519_pub") or "").strip().lower()
        exp_ed_pub = str(expected_ed25519_pub_hex or "").strip().lower()
        if len(got_ed_pub) != 64 or not exp_ed_pub or not hmac.compare_digest(got_ed_pub, exp_ed_pub):
            return False, "Ed25519 public key mismatch in pqc-hybrid-v4 envelope."

        got_ml_pub = _b64d(str(sig.get("mldsa65_pub") or ""))
        exp_ml_pub = _b64d(str(expected_mldsa65_pub_b64 or ""))
        if len(got_ml_pub) != 1952 or len(exp_ml_pub) != 1952 or not hmac.compare_digest(got_ml_pub, exp_ml_pub):
            return False, "ML-DSA-65 public key mismatch in pqc-hybrid-v4 envelope."

        ed_sig = bytes.fromhex(str(sig.get("ed25519_sig") or "").strip())
        ml_sig = _b64d(str(sig.get("mldsa65_sig") or ""))
        if len(ed_sig) != 64 or len(ml_sig) != 3309:
            return False, "Invalid hybrid signature component length."

        msg = PQC_LICENSE_DOMAIN + _canonical_json_bytes(payload)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(got_ed_pub)).verify(ed_sig, msg)
        MLDSA65PublicKey.from_public_bytes(got_ml_pub).verify(ml_sig, msg)
        return True, payload
    except InvalidSignature:
        return False, "pqc-hybrid-v4 signature verification failed (invalid or tampered signature)."
    except Exception as exc:
        return False, f"pqc-hybrid-v4 verification failed: {exc}"


def _verify_ed25519_v3_verify_only(
    envelope: Dict[str, Any],
    *,
    expected_ed25519_pub_hex: str,
) -> Tuple[bool, Any]:
    """Strict verify-only check of `ed25519-v3` matching `ed25519_license.py`."""
    if not isinstance(envelope, dict) or envelope.get("scheme") != "ed25519-v3":
        return False, "Not an ed25519-v3 envelope."
    env_type = str(envelope.get("envelope_type") or "license").strip().lower()
    if env_type != "license":
        return False, "Domain separation violation in ed25519-v3 envelope."

    payload = envelope.get("payload")
    sig = envelope.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig, dict):
        return False, "Malformed ed25519-v3 envelope."

    sig_hex = str(sig.get("sig") or "").strip().lower()
    pub_hex = str(sig.get("pub") or "").strip().lower()
    exp_pub = str(expected_ed25519_pub_hex or "").strip().lower()
    if len(pub_hex) != 64 or len(sig_hex) != 128:
        return False, "Malformed Ed25519 public key or signature length."
    if not exp_pub or not hmac.compare_digest(pub_hex, exp_pub):
        return False, "Invalid License Signature: Ed25519 public key mismatch."

    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False, "Invalid Ed25519 hexadecimal encoding."

    msg = ED25519_LICENSE_DOMAIN + _canonical_json_bytes(payload)
    try:
        pub_key.verify(sig_bytes, msg)
    except InvalidSignature:
        return False, "Invalid License Signature: Ed25519 verification failed (tampered payload)."
    return True, payload


def _verify_schnorr_rfc5114_verify_only(
    envelope: Dict[str, Any],
    *,
    expected_public_key_hex: str,
) -> Tuple[bool, Any]:
    """Strict verify-only check of `schnorr-rfc5114` using `vietnamese_ai.crypto.schnorr`."""
    if not isinstance(envelope, dict) or envelope.get("scheme") != "schnorr-rfc5114":
        return False, "Not a schnorr-rfc5114 envelope."
    payload = envelope.get("payload")
    sig = envelope.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig, dict):
        return False, "Malformed schnorr-rfc5114 envelope."

    r_hex = str(sig.get("r") or "").strip().lower()
    s_hex = str(sig.get("s") or "").strip().lower()
    y_hex = str(sig.get("y") or "").strip().lower()
    exp_pub = str(expected_public_key_hex or "").strip().lower()
    if not r_hex or not s_hex or not y_hex:
        return False, "Missing Schnorr RFC 5114 signature fields."
    if not exp_pub or not hmac.compare_digest(y_hex, exp_pub):
        return False, "Invalid License Signature: Schnorr public key mismatch."

    challenge = tinh_thach_thuc_fiat_shamir(
        r_hex,
        y_hex,
        _canonical_json_bytes(payload),
        tien_to_mien=SCHNORR_LICENSE_DOMAIN,
    )
    try:
        ok = xac_thuc_schnorr_rfc5114(int(r_hex, 16), int(s_hex, 16), int(y_hex, 16), challenge)
    except ValueError:
        return False, "Invalid License Signature: malformed hexadecimal Schnorr values."
    if not ok:
        return False, "Invalid License Signature: Schnorr RFC 5114 verification failed."
    return True, payload


def _community_entitlement(verification_error: Optional[str] = None) -> SecurityEntitlement:
    return SecurityEntitlement(
        schema=EVONET_SECURITY_SCHEMA,
        edition="community",
        license_valid=False,
        license_id=None,
        company_name=None,
        tier="community",
        signature_scheme=None,
        expires_at=None,
        features=(),
        security_shield_pro=False,
        security_threat_intel=False,
        security_edge_cf=False,
        security_purple_team_full=False,
        ha_redis_sync=False,
        verification_error=verification_error,
    )


class SecurityLicenseVerifier:
    """Strictly Verify-Only unified 1-license verifier for EvoNet-Security Open-Core."""

    def __init__(
        self,
        *,
        license_file: Optional[Union[str, Path]] = None,
        public_key_hex: Optional[str] = None,
        ed25519_public_key_hex: Optional[str] = None,
        pqc_mldsa65_public_key_b64: Optional[str] = None,
    ) -> None:
        self._lock = threading.RLock()
        raw_lic = license_file if license_file is not None else os.environ.get("EVONET_LICENSE_FILE", "")
        self.license_file: Optional[Path] = Path(raw_lic) if str(raw_lic or "").strip() else None

        self._explicit_schnorr_pub = (public_key_hex or "").strip().lower()
        self._explicit_ed25519_pub = (ed25519_public_key_hex or "").strip().lower()
        self._explicit_mldsa65_pub = (pqc_mldsa65_public_key_b64 or "").strip()

        self._cached_entitlement: Optional[SecurityEntitlement] = None

    def _effective_schnorr_pub(self) -> str:
        val = self._explicit_schnorr_pub or os.environ.get("EVONET_LICENSE_PUBLIC_KEY", "").strip().lower()
        return val or DEFAULT_PORTAL_PUBLIC_KEY_HEX

    def _effective_ed25519_pub(self) -> str:
        val = self._explicit_ed25519_pub or os.environ.get("EVONET_ED25519_PUBLIC_KEY", "").strip().lower()
        if val:
            return val
        if self._explicit_schnorr_pub and len(self._explicit_schnorr_pub) == 64:
            return self._explicit_schnorr_pub
        return DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX

    def _effective_mldsa65_pub(self, envelope: Dict[str, Any], ed_pub_hex: str) -> str:
        explicit_or_env = self._explicit_mldsa65_pub or os.environ.get("EVONET_PQC_MLDSA65_PUBLIC_KEY", "").strip()
        if explicit_or_env:
            return explicit_or_env
        # Support pinned Portal ML-DSA-65 SHA-256 fingerprint ONLY when using the official default Portal Ed25519 key
        if ed_pub_hex == DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX and not self._explicit_ed25519_pub:
            sig = envelope.get("signature")
            cand = str(sig.get("mldsa65_pub") or "").strip() if isinstance(sig, dict) else ""
            if cand:
                try:
                    raw = _b64d(cand)
                    if len(raw) == 1952:
                        fp = hashlib.sha256(raw).hexdigest()[:16].lower()
                        if hmac.compare_digest(fp, DEFAULT_PORTAL_MLDSA65_FP_SHA256):
                            return cand
                except Exception:
                    return ""
        return ""

    def verify_envelope_text(
        self,
        raw_text: str,
        *,
        now_utc: Optional[datetime.datetime] = None,
    ) -> SecurityEntitlement:
        cleaned = str(raw_text or "").strip()
        if not cleaned:
            return _community_entitlement("License file is empty.")

        try:
            envelope = json.loads(cleaned)
        except Exception as exc:
            return _community_entitlement(f"Invalid license JSON: {exc}")

        if not isinstance(envelope, dict):
            return _community_entitlement("Invalid license envelope: expected JSON object.")

        scheme = str(envelope.get("scheme") or "").strip()
        if scheme not in (PQC_HYBRID_SCHEME, "ed25519-v3", "schnorr-rfc5114"):
            return _community_entitlement(
                f"Unsupported license scheme '{scheme}' (expected pqc-hybrid-v4, ed25519-v3, or schnorr-rfc5114)."
            )

        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            return _community_entitlement("Malformed license envelope: missing payload object.")

        # 1. Reject CRL revocation documents immediately
        if _is_crl_envelope_or_payload(envelope, payload):
            return _community_entitlement("CRL revocation documents cannot be used as security licenses.")

        # 2. Verify cryptographic signature in strict Verify-Only mode
        if scheme == PQC_HYBRID_SCHEME:
            ed_pub = self._effective_ed25519_pub()
            ml_pub = self._effective_mldsa65_pub(envelope, ed_pub)
            if not ed_pub or not ml_pub:
                return _community_entitlement(
                    "Both Ed25519 and ML-DSA-65 public keys are required for pqc-hybrid-v4 verification."
                )
            ok, res = _verify_pqc_hybrid_v4_verify_only(
                envelope,
                expected_ed25519_pub_hex=ed_pub,
                expected_mldsa65_pub_b64=ml_pub,
            )
        elif scheme == "ed25519-v3":
            ed_pub = self._effective_ed25519_pub()
            ok, res = _verify_ed25519_v3_verify_only(envelope, expected_ed25519_pub_hex=ed_pub)
        else:
            schnorr_pub = self._effective_schnorr_pub()
            ok, res = _verify_schnorr_rfc5114_verify_only(envelope, expected_public_key_hex=schnorr_pub)

        if not ok or not isinstance(res, dict):
            return _community_entitlement(str(res))

        # 3. Validate expiry timestamp (strictly in future UTC)
        expiry_raw = res.get("expiry_date")
        if not expiry_raw:
            return _community_entitlement("Invalid license payload: missing expiry_date.")
        try:
            exp_dt = _parse_utc_iso(str(expiry_raw))
        except Exception as exc:
            return _community_entitlement(f"Invalid expiry_date timestamp: {exc}")

        current_utc = now_utc or datetime.datetime.now(datetime.timezone.utc)
        if exp_dt <= current_utc:
            return _community_entitlement(f"License expired on {exp_dt.isoformat().replace('+00:00', 'Z')}.")

        # 4. Map verified features[] and tier into SecurityEntitlement
        raw_features = res.get("features")
        norm_features_list = []
        seen_feats: set[str] = set()
        if isinstance(raw_features, (list, tuple)):
            for item in raw_features:
                norm = str(item or "").strip().lower()
                if norm and norm not in seen_feats:
                    seen_feats.add(norm)
                    norm_features_list.append(norm)
        features_tuple = tuple(norm_features_list)
        feat_set = frozenset(features_tuple)

        tier_str = str(res.get("tier") or "community").strip()
        tier_low = tier_str.lower()
        has_ent_feature = bool(feat_set & ENTERPRISE_FEATURES)
        has_pro_feature = bool(feat_set & PRO_FEATURES)
        is_enterprise_tier = "enterprise" in tier_low

        if has_ent_feature or (is_enterprise_tier and "security_shield" in feat_set):
            edition = "enterprise"
        elif has_pro_feature:
            edition = "pro"
        else:
            edition = "community"

        security_shield_pro = ("security_shield" in feat_set) or has_ent_feature
        security_threat_intel = "security_threat_intel" in feat_set
        security_edge_cf = "security_edge_cf" in feat_set
        security_purple_team_full = "security_purple_team" in feat_set
        ha_redis_sync = security_shield_pro or ("ha_redis_sync" in feat_set)

        license_id = str(res.get("license_id") or "").strip() or None
        company_name = str(res.get("company_name") or "").strip() or None
        expires_at = exp_dt.isoformat().replace("+00:00", "Z")

        return SecurityEntitlement(
            schema=EVONET_SECURITY_SCHEMA,
            edition=edition,
            license_valid=True,
            license_id=license_id,
            company_name=company_name,
            tier=tier_str,
            signature_scheme=scheme,
            expires_at=expires_at,
            features=features_tuple,
            security_shield_pro=security_shield_pro,
            security_threat_intel=security_threat_intel,
            security_edge_cf=security_edge_cf,
            security_purple_team_full=security_purple_team_full,
            ha_redis_sync=ha_redis_sync,
            verification_error=None,
        )

    def verify_file(self, path: Optional[Union[str, Path]] = None) -> SecurityEntitlement:
        target = Path(path) if path is not None else self.license_file
        if target is None:
            env_path = os.environ.get("EVONET_LICENSE_FILE", "").strip()
            target = Path(env_path) if env_path else None
        if target is None:
            return _community_entitlement("No license file configured (Community Free edition).")
        if not target.is_file():
            return _community_entitlement(f"License file not found: {target}")
        try:
            raw_text = target.read_text(encoding="utf-8")
        except OSError as exc:
            return _community_entitlement(f"Unable to read license file: {exc}")
        return self.verify_envelope_text(raw_text)

    def current_entitlement(self) -> SecurityEntitlement:
        with self._lock:
            if self._cached_entitlement is None:
                self._cached_entitlement = self.verify_file()
            return self._cached_entitlement

    def reload(self, license_file: Optional[Union[str, Path]] = None) -> SecurityEntitlement:
        with self._lock:
            if license_file is not None:
                self.license_file = Path(license_file)
            ent = self.verify_file(self.license_file)
            self._cached_entitlement = ent
            return ent

    def require_feature(self, feature: str) -> SecurityEntitlement:
        ent = self.current_entitlement()
        ent.require_feature(feature)
        return ent


__all__ = [
    "EVONET_SECURITY_SCHEMA",
    "UPGRADE_URL",
    "PRO_FEATURES",
    "ENTERPRISE_FEATURES",
    "USING_CORE_VAI_PQC",
    "DEFAULT_PORTAL_PUBLIC_KEY_HEX",
    "DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX",
    "DEFAULT_PORTAL_MLDSA65_FP_SHA256",
    "EntitlementRequiredError",
    "SecurityEntitlement",
    "SecurityLicenseVerifier",
]
