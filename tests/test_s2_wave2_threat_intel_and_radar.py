"""S2-Wave 2 Verification Suite: Cloudflare Radar CVE KEV/EPSS, OSV.dev SBOM Correlator & PQC Signed Snapshots."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from evonet_security import (
    EVONET_SECURITY_SCHEMA,
    UPGRADE_URL,
    CloudflareRadarClient,
    CloudflareRadarError,
    OsvSbomCorrelator,
    RadarCveEntry,
    SbomComponent,
    SecurityLicenseVerifier,
    build_local_threat_intel_snapshot,
    create_security_sidecar_app,
    load_cyclonedx_sbom,
    verify_signed_threat_intel_snapshot,
)
from evonet_security.cli import main as cli_main
from evonet_security.threat_intel import PQC_ARTIFACT_DOMAIN, _canonical_json_bytes
from tests._standalone_issuer import StandaloneTestLicenseIssuer, build_standalone_security_sbom

REPO_ROOT = Path(__file__).resolve().parent.parent
ECOSYSTEM_ROOT = REPO_ROOT.parent
ENTERPRISE_REPO_ROOT = ECOSYSTEM_ROOT / "evonet-studio-enterprise"
SBOM_GENERATOR_SCRIPT = ENTERPRISE_REPO_ROOT / "ops" / "generate_ecosystem_sbom.py"

ED25519_KEY_DOMAIN = b"evonet-ed25519-key-v3:"
MLDSA65_KEY_DOMAIN = b"evonet-mldsa65-key-v4:"


def _load_enterprise_license_manager():
    return StandaloneTestLicenseIssuer


def _sign_pqc_hybrid_artifact(secret: str, payload: Dict[str, Any], kid: str = "k-s2w2-test") -> Dict[str, Any]:
    """Deterministic PQC Hybrid v4 (`Ed25519` + `ML-DSA-65`) artifact signer matching Portal `src/crypto/pqc.ts` bit-for-bit."""
    sb = secret.encode("utf-8")
    ed_priv = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(ED25519_KEY_DOMAIN + sb).digest())
    ed_pub_hex = ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()

    ml_priv = MLDSA65PrivateKey.from_seed_bytes(hashlib.sha256(MLDSA65_KEY_DOMAIN + sb).digest())
    ml_pub_b64 = base64.b64encode(ml_priv.public_key().public_bytes_raw()).decode("ascii")

    msg = PQC_ARTIFACT_DOMAIN + _canonical_json_bytes(payload)
    ed_sig_hex = ed_priv.sign(msg).hex()
    ml_sig_b64 = base64.b64encode(ml_priv.sign(msg)).decode("ascii")

    return {
        "schema": EVONET_SECURITY_SCHEMA,
        "version": 4,
        "scheme": "pqc-hybrid-v4",
        "kid": kid,
        "algorithms": ["Ed25519", "ML-DSA-65"],
        "envelope_type": "artifact",
        "payload": payload,
        "signature": {
            "ed25519_sig": ed_sig_hex,
            "ed25519_pub": ed_pub_hex,
            "mldsa65_sig": ml_sig_b64,
            "mldsa65_pub": ml_pub_b64,
        },
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LocalPortalMockServer:
    """Minimal real loopback HTTP server serving a PQC-signed Threat Intel snapshot for CLI `sync-radar` test."""

    def __init__(self, envelope: Dict[str, Any]) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        app = FastAPI()

        @app.get("/api/security/threat-intel/latest.json")
        async def latest() -> JSONResponse:
            return JSONResponse(status_code=200, content=envelope)

        cfg = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error", access_log=False)
        self._server = uvicorn.Server(cfg)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}/api/security/threat-intel/latest.json", timeout=0.5)
                if r.status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError("Local portal test server failed to start.")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)


@pytest.mark.threat_intel
def test_real_ecosystem_cyclonedx_15_sbom_loading_all_5_repos(tmp_path: Path) -> None:
    """Verify real CycloneDX 1.5 SBOM loading across all 6 ecosystem repos (or standalone `evonet-security` lockfiles in isolated CI)."""
    out_dir = tmp_path / "sboms"
    if not SBOM_GENERATOR_SCRIPT.is_file():
        # Standalone CI mode (EvoNet-Security repo without private sibling evonet-studio-enterprise):
        # Generate a real CycloneDX 1.5 SBOM directly from evonet-security's own pyproject.toml,
        # edge-cloudflare/package-lock.json, desktop/package-lock.json, and desktop Cargo.lock files.
        standalone_sbom = out_dir / "sbom-security.cdx.json"
        bom = build_standalone_security_sbom(REPO_ROOT, standalone_sbom)
        comps = load_cyclonedx_sbom(standalone_sbom)
        assert len(comps) == len(bom["components"])
        assert len(comps) >= 500, f"Expected >= 500 standalone security components, got {len(comps)}"
        ecosystems_seen: Dict[str, int] = {}
        for comp in comps:
            assert comp.name
            assert comp.version
            assert comp.purl.startswith("pkg:")
            assert comp.ecosystem in ("pypi", "npm", "cargo")
            ecosystems_seen[comp.ecosystem] = ecosystems_seen.get(comp.ecosystem, 0) + 1
        assert set(ecosystems_seen.keys()) == {"pypi", "npm", "cargo"}
        print(
            f"\n[S2-Wave2 Standalone CycloneDX 1.5 SBOM Audit] verified {len(comps)} components: {ecosystems_seen}"
        )
        return

    proc = subprocess.run(
        [
            sys.executable,
            str(SBOM_GENERATOR_SCRIPT),
            "--ecosystem-root",
            str(ECOSYSTEM_ROOT),
            "--output-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert proc.returncode == 0
    summary = json.loads((out_dir / "sbom-summary.json").read_text(encoding="utf-8"))
    has_security_repo = (ECOSYSTEM_ROOT / "evonet-security").is_dir()
    expected_count = 6 if has_security_repo else 5
    assert summary["sbom_count"] == expected_count

    expected_files = [
        "sbom-enterprise.cdx.json",
        "sbom-oss-studio.cdx.json",
        "sbom-portal.cdx.json",
        "sbom-desktop.cdx.json",
        "sbom-vietnamese-ai.cdx.json",
    ]
    if has_security_repo:
        expected_files.append("sbom-security.cdx.json")
    total_loaded = 0
    ecosystems_seen: Dict[str, int] = {}

    for fname in expected_files:
        sbom_path = out_dir / fname
        assert sbom_path.is_file(), f"Missing generated SBOM: {sbom_path}"
        comps = load_cyclonedx_sbom(sbom_path)
        assert len(comps) > 0
        total_loaded += len(comps)
        for comp in comps:
            assert comp.name
            assert comp.version
            assert comp.purl.startswith("pkg:")
            assert comp.ecosystem in ("pypi", "npm", "cargo")
            ecosystems_seen[comp.ecosystem] = ecosystems_seen.get(comp.ecosystem, 0) + 1

    assert total_loaded == int(summary["total_components"])
    assert total_loaded >= 1000, f"Expected >= 1000 real ecosystem components, got {total_loaded}"
    assert set(ecosystems_seen.keys()) == {"pypi", "npm", "cargo"}
    print(
        f"\n[S2-Wave2 Real CycloneDX 1.5 SBOM Audit] verified {total_loaded} components across {expected_count} repos: {ecosystems_seen}"
    )


@pytest.mark.threat_intel
def test_cloudflare_radar_client_and_osv_correlator_kev_epss_ranking(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify real Radar endpoint contracts, fail-clean missing token, OSV batching by 100, and strict KEV/EPSS ranking."""
    monkeypatch.delenv("CLOUDFLARE_RADAR_API_TOKEN", raising=False)
    unconfigured = CloudflareRadarClient()
    assert unconfigured.is_configured is False
    with pytest.raises(CloudflareRadarError):
        unconfigured.fetch_critical_kev_cves()

    radar_requests: List[httpx.Request] = []

    def radar_handler(request: httpx.Request) -> httpx.Response:
        radar_requests.append(request)
        assert request.headers.get("Authorization") == "Bearer test-radar-token-live"
        path = request.url.path
        if path.endswith("/radar/cves"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": {
                        "cves": [
                            {
                                "id": "CVE-2023-44487",
                                "description": "HTTP/2 Rapid Reset DoS (CISA KEV)",
                                "cvss": {"score": 7.5},
                                "epss": {"score": 0.944},
                                "kev": {"dateAdded": "2023-10-10", "dueDate": "2023-10-31"},
                                "cwe": ["CWE-400"],
                                "affected": [{"vendor": "python-hyper", "product": "h2"}],
                            },
                            {
                                "id": "CVE-2024-21626",
                                "description": "runc container escape (CISA KEV)",
                                "cvss": {"score": 8.6},
                                "epss": {"score": 0.892},
                                "kev": {"dateAdded": "2024-02-01", "dueDate": "2024-02-22"},
                                "cwe": ["CWE-668"],
                                "affected": [{"vendor": "opencontainers", "product": "runc"}],
                            },
                            {
                                "id": "CVE-2024-23334",
                                "description": "aiohttp static path traversal (high EPSS, non-KEV)",
                                "cvss": {"score": 7.5},
                                "epss": {"score": 0.854},
                                "kev": False,
                                "cwe": ["CWE-22"],
                                "affected": [{"vendor": "aio-libs", "product": "aiohttp"}],
                            },
                            {
                                "id": "CVE-2024-99999",
                                "description": "Low EPSS medium severity advisory",
                                "cvss": {"score": 5.3},
                                "epss": {"score": 0.04},
                                "kev": False,
                                "cwe": ["CWE-200"],
                                "affected": [{"vendor": "demo", "product": "demo-low-pkg"}],
                            },
                        ]
                    },
                },
            )
        if path.endswith("/radar/cves/CVE-2023-44487"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": {
                        "id": "CVE-2023-44487",
                        "cvss": {"score": 7.5},
                        "epss": {"score": 0.944},
                        "kev": {"dateAdded": "2023-10-10", "dueDate": "2023-10-31"},
                    },
                },
            )
        if path.endswith("/radar/attacks/layer7/timeseries_groups/mitigation_product"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": {
                        "serie_0": {
                            "timestamps": ["2026-12-27T00:00:00Z", "2026-12-27T12:00:00Z"],
                            "DDOS": ["52.0", "48.0"],
                            "WAF": ["31.0", "29.0"],
                            "BOT_MANAGEMENT": ["17.0", "23.0"],
                        }
                    },
                },
            )
        if path.endswith("/radar/ai/bots/summary/user_agent"):
            return httpx.Response(
                200,
                json={"success": True, "result": {"summary_0": {"GPTBot": "41.5", "ClaudeBot": "22.5"}}},
            )
        return httpx.Response(404, json={"success": False})

    radar_client = CloudflareRadarClient(
        api_token="test-radar-token-live",
        transport=httpx.MockTransport(radar_handler),
    )
    radar_cves = radar_client.fetch_critical_kev_cves(date_range="4w", limit=25)
    assert len(radar_cves) == 4
    detail = radar_client.fetch_cve_detail("CVE-2023-44487")
    assert detail is not None and detail.kev is True
    l7 = radar_client.fetch_l7_attack_trends(date_range="1d")
    assert l7["top_mitigation_product"] == "DDOS"
    assert l7["mitigation_product_shares"]["WAF"] == 30.0
    ai = radar_client.fetch_ai_bot_trends(date_range="7d")
    assert ai["top_user_agents"]["GPTBot"] == 41.5

    # Build 205 SBOM components to verify OSV.dev batching strictly by 100 (3 HTTP POSTs: 100, 100, 5)
    components: List[SbomComponent] = [
        SbomComponent("h2", "4.1.0", "pkg:pypi/h2@4.1.0", "pypi"),
        SbomComponent("aiohttp", "3.9.1", "pkg:pypi/aiohttp@3.9.1", "pypi"),
        SbomComponent("demo-low-pkg", "1.0.0", "pkg:npm/demo-low-pkg@1.0.0", "npm"),
    ]
    for idx in range(202):
        components.append(
            SbomComponent(f"clean-lib-{idx}", "1.2.3", f"pkg:pypi/clean-lib-{idx}@1.2.3", "pypi")
        )

    osv_batch_sizes: List[int] = []

    def osv_handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert str(request.url) == "https://api.osv.dev/v1/querybatch"
        body = json.loads(request.content.decode("utf-8"))
        queries = body["queries"]
        osv_batch_sizes.append(len(queries))
        results: List[Dict[str, Any]] = []
        for q in queries:
            pkg = q.get("package", {}).get("name")
            if pkg == "h2":
                results.append(
                    {
                        "vulns": [
                            {
                                "id": "GHSA-h2-rapid-reset",
                                "aliases": ["CVE-2023-44487"],
                                "summary": "HTTP/2 Rapid Reset in h2",
                                "affected": [{"ranges": [{"events": [{"fixed": "4.2.0"}]}]}],
                            }
                        ]
                    }
                )
            elif pkg == "aiohttp":
                results.append(
                    {
                        "vulns": [
                            {
                                "id": "GHSA-aiohttp-trav",
                                "aliases": ["CVE-2024-23334"],
                                "summary": "Directory traversal in aiohttp",
                                "affected": [{"ranges": [{"events": [{"fixed": "3.9.2"}]}]}],
                            }
                        ]
                    }
                )
            elif pkg == "demo-low-pkg":
                results.append(
                    {
                        "vulns": [
                            {
                                "id": "GHSA-demo-low",
                                "aliases": ["CVE-2024-99999"],
                                "summary": "Low EPSS info leak",
                            }
                        ]
                    }
                )
            else:
                results.append({})
        return httpx.Response(200, json={"results": results})

    correlator = OsvSbomCorrelator(batch_size=100, transport=httpx.MockTransport(osv_handler))
    report = correlator.correlate(
        components,
        radar_cves=radar_cves,
        offline=False,
        sbom_source="ecosystem-batch-test.cdx.json",
    )

    assert osv_batch_sizes == [100, 100, 5]
    assert report.schema == EVONET_SECURITY_SCHEMA
    assert report.total_components_scanned == 205
    assert report.osv_queried is True
    assert report.radar_source_mode == "cloudflare_radar_live"
    assert len(report.matched_vulnerabilities) == 3

    # Strict KEV/EPSS ranking invariants
    assert len(report.immediate_action_kev) == 1
    assert report.immediate_action_kev[0]["cve_ids"] == ["CVE-2023-44487"]
    assert report.immediate_action_kev[0]["kev"] is True
    assert report.immediate_action_kev[0]["priority_score"] >= 90
    assert report.immediate_action_kev[0]["fixed_versions"] == ["4.2.0"]

    assert len(report.high_priority) == 1
    assert report.high_priority[0]["cve_ids"] == ["CVE-2024-23334"]
    assert 75 <= report.high_priority[0]["priority_score"] < 90

    assert len(report.watch_list) == 1
    assert report.watch_list[0]["cve_ids"] == ["CVE-2024-99999"]
    assert report.watch_list[0]["priority_score"] < 60

    # Overall matched_vulnerabilities list is strictly ordered: KEV > High EPSS > Low EPSS
    scores = [v["priority_score"] for v in report.matched_vulnerabilities]
    assert scores == sorted(scores, reverse=True)
    assert report.matched_vulnerabilities[0]["cve_ids"] == ["CVE-2023-44487"]
    assert report.matched_vulnerabilities[-1]["cve_ids"] == ["CVE-2024-99999"]


@pytest.mark.threat_intel
@pytest.mark.security
def test_pqc_hybrid_v4_signed_threat_intel_snapshot_fail_closed() -> None:
    """Verify real PQC Hybrid v4 (Ed25519 + ML-DSA-65) snapshot verification passes valid envelopes & fails closed on tampering/expiry."""
    signing_secret = "evonet-s2-wave2-pqc-snapshot-secret-2026"
    payload = build_local_threat_intel_snapshot(
        radar_cves=[
            RadarCveEntry(
                cve_id="CVE-2023-44487",
                description="HTTP/2 Rapid Reset DoS",
                cvss=7.5,
                epss=0.944,
                kev=True,
                kev_due_date="2023-10-31",
                cwe=("CWE-400",),
                affected_products=("h2", "uvicorn"),
            )
        ],
        source_mode="cloudflare_radar_live",
        kid="k-pqc-2026",
        ttl_hours=24,
    )
    envelope = _sign_pqc_hybrid_artifact(signing_secret, payload, kid="k-pqc-2026")
    ed_pub = envelope["signature"]["ed25519_pub"]
    ml_pub = envelope["signature"]["mldsa65_pub"]

    # 1. Valid envelope passes
    ok, verified_payload, err = verify_signed_threat_intel_snapshot(
        envelope,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    assert ok is True, f"Expected valid PQC snapshot to verify, got err={err!r}"
    assert err == ""
    assert verified_payload["snapshot_id"] == payload["snapshot_id"]
    assert verified_payload["schema"] == EVONET_SECURITY_SCHEMA

    # 2. Tampered CVE payload -> FAIL CLOSED
    tampered_payload_env = json.loads(json.dumps(envelope))
    tampered_payload_env["payload"]["radar_cves"][0]["kev"] = False
    ok2, _, err2 = verify_signed_threat_intel_snapshot(
        tampered_payload_env,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    assert ok2 is False
    assert err2

    # 3. Bad Ed25519 signature (ML-DSA-65 intact) -> FAIL CLOSED
    bad_ed_env = json.loads(json.dumps(envelope))
    orig_ed = bad_ed_env["signature"]["ed25519_sig"]
    bad_ed_env["signature"]["ed25519_sig"] = ("0" if orig_ed[0] != "0" else "1") + orig_ed[1:]
    ok3, _, err3 = verify_signed_threat_intel_snapshot(
        bad_ed_env,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    assert ok3 is False
    assert err3

    # 4. Bad ML-DSA-65 signature (Ed25519 intact) -> FAIL CLOSED
    bad_ml_env = json.loads(json.dumps(envelope))
    raw_ml = bytearray(base64.b64decode(bad_ml_env["signature"]["mldsa65_sig"]))
    raw_ml[0] ^= 0xFF
    bad_ml_env["signature"]["mldsa65_sig"] = base64.b64encode(bytes(raw_ml)).decode("ascii")
    ok4, _, err4 = verify_signed_threat_intel_snapshot(
        bad_ml_env,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    assert ok4 is False
    assert err4

    # 5. Expired snapshot -> FAIL CLOSED
    past_now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=48)
    expired_payload = build_local_threat_intel_snapshot(
        radar_cves=payload["radar_cves"],
        source_mode="curated_baseline",
        ttl_hours=1,
        now_utc=past_now,
    )
    expired_env = _sign_pqc_hybrid_artifact(signing_secret, expired_payload)
    ok5, _, err5 = verify_signed_threat_intel_snapshot(
        expired_env,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    assert ok5 is False
    assert "expired" in err5.lower()

    # 6. Cross-domain replay (`license` envelope) -> FAIL CLOSED
    wrong_domain = json.loads(json.dumps(envelope))
    wrong_domain["envelope_type"] = "license"
    ok6, _, _ = verify_signed_threat_intel_snapshot(
        wrong_domain,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    assert ok6 is False


@pytest.mark.threat_intel
@pytest.mark.security
def test_open_core_edition_gate_cli_and_sidecar_threat_intel(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Community Free gets offline scan-sbom, fails closed on sync-radar/admin threat-intel, and Pro license unlocks immediately."""
    monkeypatch.delenv("EVONET_LICENSE_FILE", raising=False)
    monkeypatch.delenv("CLOUDFLARE_RADAR_API_TOKEN", raising=False)

    LicenseManager = _load_enterprise_license_manager()
    issuer_secret = "evonet-s2-wave2-edition-gate-secret-2026"
    issuer = LicenseManager(license_file=str(tmp_path / "issuer.key"), secret_key=issuer_secret)

    # Create a real CycloneDX 1.5 SBOM + PQC-signed Threat Intel snapshot
    sbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "test-ai-app", "version": "1.0.0"}},
        "components": [
            {"type": "library", "name": "pillow", "version": "10.0.0", "purl": "pkg:pypi/pillow@10.0.0"},
            {"type": "library", "name": "aiohttp", "version": "3.9.1", "purl": "pkg:pypi/aiohttp@3.9.1"},
            {"type": "library", "name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"},
        ],
    }
    sbom_file = tmp_path / "app.cdx.json"
    sbom_file.write_text(json.dumps(sbom_doc), encoding="utf-8")

    snap_payload = build_local_threat_intel_snapshot(
        radar_cves=[
            RadarCveEntry(
                cve_id="CVE-2023-4863",
                description="libwebp/pillow heap buffer overflow (CISA KEV)",
                cvss=8.8,
                epss=0.921,
                kev=True,
                kev_due_date="2023-10-03",
                cwe=("CWE-787",),
                affected_products=("pillow", "libwebp"),
            ),
            RadarCveEntry(
                cve_id="CVE-2024-23334",
                description="aiohttp static traversal",
                cvss=7.5,
                epss=0.854,
                kev=False,
                cwe=("CWE-22",),
                affected_products=("aiohttp",),
            ),
        ],
        source_mode="cloudflare_radar_live",
        kid="k-s2w2-gate",
    )
    signed_snap = _sign_pqc_hybrid_artifact(issuer_secret, snap_payload, kid="k-s2w2-gate")
    ed_pub = signed_snap["signature"]["ed25519_pub"]
    ml_pub = signed_snap["signature"]["mldsa65_pub"]
    assert ed_pub == issuer.ed25519_public_key_hex
    assert ml_pub == issuer.pqc_mldsa65_public_key_b64

    snap_file = tmp_path / "threat-intel.signed.json"
    snap_file.write_text(json.dumps(signed_snap), encoding="utf-8")

    # 1. Community Free CAN run `scan-sbom --offline` with verified PQC-signed snapshot -> rc == 0
    rc_scan = cli_main(
        [
            "scan-sbom",
            "--sbom",
            str(sbom_file),
            "--snapshot",
            str(snap_file),
            "--ed25519-pub",
            ed_pub,
            "--pqc-pub",
            ml_pub,
            "--offline",
            "--json",
        ]
    )
    assert rc_scan == 0
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["schema"] == EVONET_SECURITY_SCHEMA
    assert scan_out["air_gapped_verified"] is True
    assert scan_out["total_components_scanned"] == 3
    assert len(scan_out["immediate_action_kev"]) == 1
    assert scan_out["immediate_action_kev"][0]["cve_ids"] == ["CVE-2023-4863"]
    assert len(scan_out["high_priority"]) == 1
    assert scan_out["high_priority"][0]["cve_ids"] == ["CVE-2024-23334"]

    # 2. Tampered snapshot rejected fail-closed by `scan-sbom`
    tampered_file = tmp_path / "tampered.signed.json"
    bad_snap = json.loads(json.dumps(signed_snap))
    bad_snap["payload"]["radar_cves"][0]["kev"] = False
    tampered_file.write_text(json.dumps(bad_snap), encoding="utf-8")
    rc_bad = cli_main(
        [
            "scan-sbom",
            "--sbom",
            str(sbom_file),
            "--snapshot",
            str(tampered_file),
            "--ed25519-pub",
            ed_pub,
            "--pqc-pub",
            ml_pub,
            "--offline",
            "--json",
        ]
    )
    assert rc_bad != 0
    bad_out = json.loads(capsys.readouterr().out)
    assert bad_out["error"] == "snapshot_verification_failed"

    # 3. Community Free gets fail-closed upgrade prompt on CLI `sync-radar`
    rc_sync_free = cli_main(["sync-radar", "--json"])
    assert rc_sync_free != 0
    sync_free_out = json.loads(capsys.readouterr().out)
    assert sync_free_out["error"] == "entitlement_required"
    assert sync_free_out["feature"] == "security_threat_intel"
    assert sync_free_out["upgrade_url"] == UPGRADE_URL

    # 4. Sidecar API: Community Free blocked on GET /_evonet_sec/admin/threat-intel (403) & unlocked on Pro reload!
    lic_file = tmp_path / "license.key"
    verifier = SecurityLicenseVerifier(
        license_file=lic_file,
        public_key_hex=issuer.public_key_hex,
        ed25519_public_key_hex=ed_pub,
        pqc_mldsa65_public_key_b64=ml_pub,
    )
    admin_tok = "s2-wave2-admin-token-445566"
    app = create_security_sidecar_app(
        upstream_url="http://127.0.0.1:9",
        verifier=verifier,
        admin_token=admin_tok,
        tarpit_delay_ms=0,
        threat_intel_snapshot=snap_payload,
        threat_intel_verified=True,
    )
    auth_hdrs = {"Authorization": f"Bearer {admin_tok}"}

    with TestClient(app) as client:
        # Unauthenticated fails closed 401
        assert client.get("/_evonet_sec/admin/threat-intel").status_code == 401
        assert client.post("/_evonet_sec/admin/threat-intel/scan-sbom", json=sbom_doc).status_code == 401

        # Community Free: GET threat-intel returns 403 upgrade prompt
        r_ti_free = client.get("/_evonet_sec/admin/threat-intel", headers=auth_hdrs)
        assert r_ti_free.status_code == 403
        assert r_ti_free.json()["error"] == "entitlement_required"
        assert r_ti_free.json()["feature"] == "security_threat_intel"
        assert r_ti_free.json()["upgrade_url"] == UPGRADE_URL

        # Community Free: POST scan-sbom works against loaded Threat Intel snapshot!
        r_scan_api = client.post("/_evonet_sec/admin/threat-intel/scan-sbom", headers=auth_hdrs, json=sbom_doc)
        assert r_scan_api.status_code == 200
        scan_api_body = r_scan_api.json()
        assert scan_api_body["schema"] == EVONET_SECURITY_SCHEMA
        assert scan_api_body["air_gapped_verified"] is True
        assert len(scan_api_body["immediate_action_kev"]) == 1
        assert scan_api_body["immediate_action_kev"][0]["cve_ids"] == ["CVE-2023-4863"]

        # Load a valid Pro pqc-hybrid-v4 license.key with `security_threat_intel` and hot-reload
        future_exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)).isoformat().replace("+00:00", "Z")
        pro_lic = issuer.sign_pqc_hybrid_license_data(
            {
                "license_id": "LIC-S2W2-PRO-001",
                "company_name": "Threat Intel Pro Co",
                "binding_mode": "org_floating",
                "tier": "pro_team",
                "expiry_date": future_exp,
                "features": ["rbac", "security_shield", "security_threat_intel"],
            }
        )
        lic_file.write_text(pro_lic, encoding="utf-8")
        assert client.post("/_evonet_sec/admin/license/reload", headers=auth_hdrs).status_code == 200

        # Pro immediately unlocks GET /_evonet_sec/admin/threat-intel -> 200!
        r_ti_pro = client.get("/_evonet_sec/admin/threat-intel", headers=auth_hdrs)
        assert r_ti_pro.status_code == 200
        ti_pro_body = r_ti_pro.json()
        assert ti_pro_body["ok"] is True
        assert ti_pro_body["edition"] == "pro"
        assert ti_pro_body["air_gapped_verified"] is True
        assert ti_pro_body["kev_count"] == 1

        # Air-gapped snapshot upload verifies PQC Hybrid v4 signature fail-closed
        assert (
            client.post("/_evonet_sec/admin/threat-intel/snapshot", headers=auth_hdrs, json=bad_snap).status_code == 400
        )
        r_load_ok = client.post("/_evonet_sec/admin/threat-intel/snapshot", headers=auth_hdrs, json=signed_snap)
        assert r_load_ok.status_code == 200
        assert r_load_ok.json()["air_gapped_verified"] is True

    # 5. CLI `sync-radar` with valid Pro license syncs & PQC-verifies live over real loopback HTTP!
    portal_srv = _LocalPortalMockServer(signed_snap)
    portal_srv.start()
    try:
        synced_out_file = tmp_path / "synced_snapshot.json"
        rc_sync_pro = cli_main(
            [
                "sync-radar",
                "--license",
                str(lic_file),
                "--ed25519-pub",
                ed_pub,
                "--pqc-pub",
                ml_pub,
                "--portal-url",
                portal_srv.base_url,
                "--output",
                str(synced_out_file),
                "--json",
            ]
        )
        assert rc_sync_pro == 0
        sync_pro_out = json.loads(capsys.readouterr().out)
        assert sync_pro_out["ok"] is True
        assert sync_pro_out["edition"] == "pro"
        assert sync_pro_out["pqc_verified"] is True
        assert sync_pro_out["radar_cve_count"] == 2
        assert synced_out_file.is_file()
    finally:
        portal_srv.stop()
