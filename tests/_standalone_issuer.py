"""Standalone test-only cryptographic license issuer & SBOM helper for `evonet-security`.

STRICTLY FOR TESTS (`tests/` only — NEVER imported by production `evonet_security/` package).
Allows the entire `evonet-security` test suite to run 100% standalone on GitHub Actions or any
developer machine without requiring private sibling repo `evonet-studio-enterprise` on disk,
while staying bit-for-bit wire-compatible with `LicenseManager` & `evonet-studio-portal`:
- `pqc-hybrid-v4`: Dual Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204)
- `ed25519-v3`: Ed25519 (`evonet-license-ed25519-v3:`)
- `schnorr-rfc5114`: Schnorr / Fiat-Shamir RFC 5114 (`vietnamese_ai.crypto.schnorr`)
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import tomllib
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from vietnamese_ai.crypto.schnorr import (
    ky_schnorr_rfc5114,
    suy_dan_khoa_bi_mat,
    tinh_khoa_cong_khai_hex,
)

from evonet_security.edition import (
    ED25519_LICENSE_DOMAIN,
    PQC_HYBRID_SCHEME,
    PQC_LICENSE_DOMAIN,
    SCHNORR_LICENSE_DOMAIN,
)

_ED25519_KEY_DOMAIN = b"evonet-ed25519-key-v3:"
_MLDSA65_KEY_DOMAIN = b"evonet-mldsa65-key-v4:"
_SCHNORR_KEY_DOMAIN = b"evonet-license-rfc5114-key:"
_SCHNORR_NONCE_DOMAIN = b"evonet-license-rfc5114-nonce:"
_PQC_CRL_DOMAIN = b"evonet-crl-pqc-hybrid-v4:"
_PEP508_NAME_VER_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:[><=!~]+\s*([A-Za-z0-9_.*+-]+))?")


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


class StandaloneTestLicenseIssuer:
    """Drop-in standalone test issuer matching `LicenseManager`'s cryptographic wire formats."""

    def __init__(self, license_file: str = "", secret_key: str = "evonet-standalone-test-secret") -> None:
        self.license_file = str(license_file)
        sb = str(secret_key).encode("utf-8")

        # 1. Schnorr RFC 5114 keypair
        self._schnorr_secret_bytes = sb
        self._schnorr_scalar = suy_dan_khoa_bi_mat(sb, tien_to_mien=_SCHNORR_KEY_DOMAIN)
        self.public_key_hex: str = tinh_khoa_cong_khai_hex(self._schnorr_scalar)

        # 2. Ed25519 keypair
        ed_seed = hashlib.sha256(_ED25519_KEY_DOMAIN + sb).digest()
        self._ed_priv = Ed25519PrivateKey.from_private_bytes(ed_seed)
        self.ed25519_public_key_hex: str = self._ed_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

        # 3. ML-DSA-65 (NIST FIPS 204) keypair
        ml_seed = hashlib.sha256(_MLDSA65_KEY_DOMAIN + sb).digest()
        self._ml_priv = MLDSA65PrivateKey.from_seed_bytes(ml_seed)
        self.pqc_mldsa65_public_key_b64: str = base64.b64encode(
            self._ml_priv.public_key().public_bytes_raw()
        ).decode("ascii")

    def _sign_pqc_envelope(self, payload: Dict[str, Any], *, envelope_type: str, domain: bytes) -> str:
        msg = domain + _canonical_json_bytes(payload)
        envelope = {
            "version": 4,
            "scheme": PQC_HYBRID_SCHEME,
            "algorithms": ["Ed25519", "ML-DSA-65"],
            "envelope_type": envelope_type,
            "payload": payload,
            "signature": {
                "ed25519_sig": self._ed_priv.sign(msg).hex(),
                "ed25519_pub": self.ed25519_public_key_hex,
                "mldsa65_sig": base64.b64encode(self._ml_priv.sign(msg)).decode("ascii"),
                "mldsa65_pub": self.pqc_mldsa65_public_key_b64,
            },
        }
        return json.dumps(envelope, ensure_ascii=False)

    def sign_pqc_hybrid_license_data(self, payload: Dict[str, Any]) -> str:
        return self._sign_pqc_envelope(payload, envelope_type="license", domain=PQC_LICENSE_DOMAIN)

    def sign_pqc_hybrid_crl_data(self, payload: Dict[str, Any]) -> str:
        return self._sign_pqc_envelope(payload, envelope_type="crl", domain=_PQC_CRL_DOMAIN)

    def sign_ed25519_license_data(self, payload: Dict[str, Any]) -> str:
        msg = ED25519_LICENSE_DOMAIN + _canonical_json_bytes(payload)
        envelope = {
            "version": 3,
            "scheme": "ed25519-v3",
            "envelope_type": "license",
            "payload": payload,
            "signature": {
                "sig": self._ed_priv.sign(msg).hex(),
                "pub": self.ed25519_public_key_hex,
            },
        }
        return json.dumps(envelope, ensure_ascii=False)

    def generate_license(
        self,
        company_name: str,
        mac_address: str = "ANY",
        days_valid: int = 90,
        tier: str = "pro_team",
        features: Optional[List[str]] = None,
        write_to_file: bool = False,
    ) -> str:
        expiry_iso = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=int(days_valid))
        ).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        payload = {
            "license_id": f"LIC-SCHNORR-{uuid.uuid4().hex[:8].upper()}",
            "company_name": company_name,
            "mac_address": mac_address,
            "binding_mode": "org_floating" if mac_address == "ANY" else "node_bound",
            "tier": tier,
            "expiry_date": expiry_iso,
            "features": list(features or []),
        }
        r_hex, s_hex, _ = ky_schnorr_rfc5114(
            self._schnorr_secret_bytes,
            self._schnorr_scalar,
            self.public_key_hex,
            _canonical_json_bytes(payload),
            tien_to_nonce=_SCHNORR_NONCE_DOMAIN,
            tien_to_thach_thuc=SCHNORR_LICENSE_DOMAIN,
        )
        envelope = {
            "version": 2,
            "scheme": "schnorr-rfc5114",
            "payload": payload,
            "signature": {
                "r": r_hex,
                "s": s_hex,
                "y": self.public_key_hex,
            },
        }
        raw = json.dumps(envelope, ensure_ascii=False)
        if write_to_file and self.license_file:
            Path(self.license_file).write_text(raw, encoding="utf-8")
        return raw


def build_standalone_security_sbom(repo_root: Path, out_path: Path) -> Dict[str, Any]:
    """Build a real CycloneDX 1.5 SBOM strictly from `evonet-security`'s own manifests & lockfiles."""
    components_by_purl: Dict[str, Dict[str, Any]] = {}

    # 1. PyPI deps from pyproject.toml
    pyproject_path = repo_root / "pyproject.toml"
    if pyproject_path.is_file():
        py_doc = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        proj = py_doc.get("project") or {}
        all_specs: List[str] = list(proj.get("dependencies") or [])
        for extras in (proj.get("optional-dependencies") or {}).values():
            if isinstance(extras, list):
                all_specs.extend(extras)
        for spec in all_specs:
            m = _PEP508_NAME_VER_RE.match(str(spec))
            if not m:
                continue
            name = m.group(1).strip().lower()
            ver = (m.group(2) or "0.0.0").strip()
            purl = f"pkg:pypi/{urllib.parse.quote(name, safe='')}@{urllib.parse.quote(ver, safe='')}"
            components_by_purl[purl] = {"type": "library", "name": name, "version": ver, "purl": purl}

    # 2. npm lockfiles (edge-cloudflare + desktop)
    for lock_rel in ("edge-cloudflare/package-lock.json", "desktop/package-lock.json"):
        lock_path = repo_root / lock_rel
        if not lock_path.is_file():
            continue
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        for pkg_key, meta in (lock.get("packages") or {}).items():
            if not pkg_key or not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            name = str(meta.get("name") or pkg_key.split("node_modules/")[-1]).strip()
            if not name or not ver:
                continue
            if name.startswith("@") and "/" in name:
                scope, sub = name[1:].split("/", 1)
                purl = f"pkg:npm/%40{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(sub, safe='')}@{urllib.parse.quote(ver, safe='')}"
            else:
                purl = f"pkg:npm/{urllib.parse.quote(name, safe='')}@{urllib.parse.quote(ver, safe='')}"
            components_by_purl[purl] = {"type": "library", "name": name, "version": ver, "purl": purl}

    # 3. Cargo lockfiles (desktop + desktop/src-tauri)
    for cargo_rel in ("desktop/Cargo.lock", "desktop/src-tauri/Cargo.lock"):
        cargo_path = repo_root / cargo_rel
        if not cargo_path.is_file():
            continue
        cargo_doc = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
        for pkg in cargo_doc.get("package") or []:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            ver = str(pkg.get("version") or "").strip()
            if not name or not ver:
                continue
            purl = f"pkg:cargo/{urllib.parse.quote(name, safe='')}@{urllib.parse.quote(ver, safe='')}"
            components_by_purl[purl] = {"type": "library", "name": name, "version": ver, "purl": purl}

    components = [components_by_purl[k] for k in sorted(components_by_purl.keys())]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "evonet-security",
                "version": "0.1.0",
            }
        },
        "components": components,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bom
