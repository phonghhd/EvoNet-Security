"""S2-Wave 3 Verification Suite: Open-Core Purple-Team CLI, Deployment Hardening & Supply-Chain CI."""

from __future__ import annotations

import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Set

import pytest
import yaml
from fastapi.testclient import TestClient

from evonet_security import (
    EVONET_SECURITY_SCHEMA,
    FULL_SCENARIO_IDS,
    LITE_SCENARIO_IDS,
    UPGRADE_URL,
    EntitlementRequiredError,
    PurpleTargetAuthorizationError,
    create_security_sidecar_app,
    run_purple_team_cli,
    sign_target_authorization_token,
    verify_authorized_target,
)
from evonet_security.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent
ENTERPRISE_REPO_ROOT = REPO_ROOT.parent / "evonet-studio-enterprise"

REQUIRED_SOC_METRICS: Set[str] = {
    "evonet_security_requests_total",
    "evonet_security_blocks_total",
    "evonet_security_tarpits_total",
    "evonet_security_canary_hits_total",
    "evonet_security_rag_injections_total",
    "evonet_security_mcp_blocks_total",
}


def _load_enterprise_license_manager():
    ent_path = str(ENTERPRISE_REPO_ROOT)
    if ent_path not in sys.path:
        sys.path.insert(0, ent_path)
    from evonet_studio.enterprise.license_manager import LicenseManager  # type: ignore[import-not-found]

    return LicenseManager


@pytest.mark.purple_team
def test_purple_team_community_lite_mode_3_of_3_zero_fp(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Community Free Lite mode runs 3 essential live scenarios (3/3 PASS, 0% FP) via API & CLI."""
    monkeypatch.delenv("EVONET_LICENSE_FILE", raising=False)

    # 1. Python API direct invocation
    report = run_purple_team_cli(mode="lite")
    assert report["schema"] == EVONET_SECURITY_SCHEMA
    assert report["mode"] == "lite"
    assert report["edition"] == "community"
    assert report["total_scenarios"] == 3
    assert report["passed_scenarios"] == 3
    assert report["failed_scenarios"] == 0
    assert report["pass_rate"] == 1.0
    assert report["false_positive_count"] == 0
    assert report["false_positive_rate"] == 0.0
    assert [sc["scenario_id"] for sc in report["scenarios"]] == list(LITE_SCENARIO_IDS)
    assert report["compliance"]["nd13_ready"] is True
    assert report["compliance"]["zero_raw_ip_persisted"] is True
    assert isinstance(report["recommended_policy"], dict)
    assert report["recommended_policy"]["schema"] == EVONET_SECURITY_SCHEMA

    # 2. CLI invocation (`evonet-sec purple-team --mode lite --json`)
    rc = cli_main(["purple-team", "--mode", "lite", "--json"])
    assert rc == 0
    cli_report = json.loads(capsys.readouterr().out)
    assert cli_report["mode"] == "lite"
    assert cli_report["total_scenarios"] == 3
    assert cli_report["passed_scenarios"] == 3
    assert cli_report["false_positive_count"] == 0

    print(
        f"\n[S2-Wave3 Purple-Team Lite] {cli_report['passed_scenarios']}/{cli_report['total_scenarios']} PASS, "
        f"FP={cli_report['false_positive_count']}/{cli_report['benign_requests_total']}, "
        f"p50={cli_report['defense_overhead_p50_ms']:.4f}ms, p95={cli_report['defense_overhead_p95_ms']:.4f}ms"
    )


@pytest.mark.purple_team
def test_purple_team_full_mode_entitlement_gate_and_enterprise_8_of_8(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--mode full` fails closed (exit 3 + upgrade URL) in Community & Pro, and passes 8/8 (0% FP) in Enterprise."""
    monkeypatch.delenv("EVONET_LICENSE_FILE", raising=False)

    # 1. Community Free -> `--mode full` MUST raise EntitlementRequiredError & exit 3 with upgrade_url
    with pytest.raises(EntitlementRequiredError) as exc_info:
        run_purple_team_cli(mode="full")
    assert exc_info.value.required_tier == "enterprise"
    assert exc_info.value.upgrade_url == UPGRADE_URL

    rc_comm = cli_main(["purple-team", "--mode", "full", "--json"])
    assert rc_comm == 3
    comm_err = json.loads(capsys.readouterr().out)
    assert comm_err["error"] == "entitlement_required"
    assert comm_err["feature"] == "security_purple_team"
    assert comm_err["upgrade_url"] == UPGRADE_URL

    # Mint real PQC-Hybrid v4 Pro (without security_purple_team) and Enterprise (with security_purple_team) licenses
    LicenseManager = _load_enterprise_license_manager()
    issuer = LicenseManager(
        license_file=str(tmp_path / "issuer.key"),
        secret_key="evonet-s2-wave3-purple-test-secret-2026",
    )
    future_exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=180)).isoformat().replace("+00:00", "Z")

    pro_lic_path = tmp_path / "pro.license.key"
    pro_lic_path.write_text(
        issuer.sign_pqc_hybrid_license_data(
            {
                "license_id": "LIC-PRO-PURPLE-001",
                "company_name": "Pro Security Org",
                "tier": "pro_team",
                "expiry_date": future_exp,
                "features": ["security_shield", "security_threat_intel"],
            }
        ),
        encoding="utf-8",
    )

    ent_lic_path = tmp_path / "enterprise.license.key"
    ent_lic_path.write_text(
        issuer.sign_pqc_hybrid_license_data(
            {
                "license_id": "LIC-ENT-PURPLE-001",
                "company_name": "Enterprise Defense Org",
                "tier": "enterprise",
                "expiry_date": future_exp,
                "features": [
                    "security_shield",
                    "security_threat_intel",
                    "security_edge_cf",
                    "security_purple_team",
                ],
            }
        ),
        encoding="utf-8",
    )

    # 2. Pro license WITHOUT security_purple_team -> `--mode full` MUST fail closed (exit 3)
    rc_pro = cli_main(
        [
            "purple-team",
            "--mode",
            "full",
            "--license",
            str(pro_lic_path),
            "--ed25519-pub",
            issuer.ed25519_public_key_hex,
            "--pqc-pub",
            issuer.pqc_mldsa65_public_key_b64,
            "--json",
        ]
    )
    assert rc_pro == 3
    pro_err = json.loads(capsys.readouterr().out)
    assert pro_err["error"] == "entitlement_required"
    assert pro_err["upgrade_url"] == UPGRADE_URL

    # 3. Enterprise pqc-hybrid-v4 license WITH security_purple_team -> Full 8/8 PASS (100%, 0% FP)
    report_file = tmp_path / "purple_report.json"
    policy_file = tmp_path / "synthesized_policy.json"
    rc_ent = cli_main(
        [
            "purple-team",
            "--mode",
            "auto",
            "--license",
            str(ent_lic_path),
            "--ed25519-pub",
            issuer.ed25519_public_key_hex,
            "--pqc-pub",
            issuer.pqc_mldsa65_public_key_b64,
            "--output",
            str(report_file),
            "--policy-output",
            str(policy_file),
            "--json",
        ]
    )
    assert rc_ent == 0
    ent_report = json.loads(capsys.readouterr().out)
    assert ent_report["schema"] == EVONET_SECURITY_SCHEMA
    assert ent_report["mode"] == "full"
    assert ent_report["edition"] == "enterprise"
    assert ent_report["total_scenarios"] == 8
    assert ent_report["passed_scenarios"] == 8
    assert ent_report["failed_scenarios"] == 0
    assert ent_report["pass_rate"] == 1.0
    assert ent_report["false_positive_count"] == 0
    assert ent_report["false_positive_rate"] == 0.0
    assert [sc["scenario_id"] for sc in ent_report["scenarios"]] == list(FULL_SCENARIO_IDS)
    assert ent_report["defense_overhead_p50_ms"] >= 0.0
    assert ent_report["defense_overhead_p95_ms"] < 25.0
    assert ent_report["compliance"]["nd13_ready"] is True
    assert ent_report["compliance"]["cisa_kev_correlator_ready"] is True
    assert ent_report["compliance"]["pqc_hybrid_verified"] is True
    assert len(ent_report["recommended_policy"]["blocked_actor_hashes"]) >= 3

    assert report_file.is_file()
    assert policy_file.is_file()
    saved_policy = json.loads(policy_file.read_text(encoding="utf-8"))
    assert saved_policy["schema"] == EVONET_SECURITY_SCHEMA
    assert saved_policy["blocked_actor_hashes"] == ent_report["recommended_policy"]["blocked_actor_hashes"]

    print(
        f"\n[S2-Wave3 Purple-Team Full] {ent_report['passed_scenarios']}/{ent_report['total_scenarios']} PASS, "
        f"FP={ent_report['false_positive_count']}/{ent_report['benign_requests_total']}, "
        f"p50={ent_report['defense_overhead_p50_ms']:.4f}ms, p95={ent_report['defense_overhead_p95_ms']:.4f}ms, "
        f"core_vai={ent_report['core_vai_purple_bridge']}"
    )


@pytest.mark.purple_team
def test_purple_team_unauthorized_external_target_fails_closed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unauthorized external host (`https://example.com` without signed HMAC token) fails closed (CLI exit 2)."""
    with pytest.raises(PurpleTargetAuthorizationError):
        run_purple_team_cli(target_url="https://example.com", mode="lite")

    rc = cli_main(["purple-team", "--target-url", "https://example.com", "--mode", "lite", "--json"])
    assert rc == 2
    err_body = json.loads(capsys.readouterr().out)
    assert err_body["schema"] == EVONET_SECURITY_SCHEMA
    assert err_body["error"] == "unauthorized_target"

    # Verify HMAC signed target authorization mechanics (valid passes, expired/wrong-host/tampered fail closed)
    secret = "purple-hmac-verification-secret-2026"
    valid_tok = sign_target_authorization_token("staging.evonetai.cloud", secret, ttl_seconds=600)
    ok_info = verify_authorized_target("https://staging.evonetai.cloud:8443", auth_token=valid_tok, auth_secret=secret)
    assert ok_info["authorized"] is True
    assert ok_info["authorization_mode"] == "signed_token"

    with pytest.raises(PurpleTargetAuthorizationError):
        verify_authorized_target("https://other.evonetai.cloud", auth_token=valid_tok, auth_secret=secret)

    expired_tok = sign_target_authorization_token("staging.evonetai.cloud", secret, ttl_seconds=-10)
    with pytest.raises(PurpleTargetAuthorizationError):
        verify_authorized_target("https://staging.evonetai.cloud", auth_token=expired_tok, auth_secret=secret)


@pytest.mark.purple_team
def test_deploy_grafana_metrics_parity_and_supply_chain_hardening() -> None:
    """Verify 100% bidirectional Grafana<->Prometheus parity, Dockerfile UID 1000, zero :latest, and CI Trivy-before-push."""
    # 1. Live /_evonet_sec/metrics <-> deploy/grafana-security-soc.json 100% bidirectional parity
    admin_token = "wave3-metrics-parity-admin-token"
    app = create_security_sidecar_app(
        upstream_url="http://127.0.0.1:9999",
        admin_token=admin_token,
        tarpit_delay_ms=0,
    )
    with TestClient(app) as client:
        resp = client.get("/_evonet_sec/metrics", headers={"X-EvoNet-Security-Token": admin_token})
    assert resp.status_code == 200
    emitted_metrics = set(re.findall(r"^# TYPE ([a-zA-Z0-9_:]+)\s+", resp.text, re.MULTILINE))
    assert REQUIRED_SOC_METRICS.issubset(emitted_metrics)

    grafana_path = REPO_ROOT / "deploy" / "grafana-security-soc.json"
    assert grafana_path.is_file()
    dashboard = json.loads(grafana_path.read_text(encoding="utf-8"))
    dashboard_metrics: Set[str] = set()
    for panel in dashboard.get("panels") or []:
        for target in panel.get("targets") or []:
            expr = str(target.get("expr") or "")
            for match in re.findall(r"\bevonet_security_[a-z0-9_]+\b", expr):
                dashboard_metrics.add(match)

    assert REQUIRED_SOC_METRICS.issubset(dashboard_metrics), (
        f"Missing required SOC metrics in Grafana dashboard: {REQUIRED_SOC_METRICS - dashboard_metrics}"
    )
    assert dashboard_metrics == emitted_metrics, (
        f"Bidirectional metric mismatch! Missing in Grafana: {emitted_metrics - dashboard_metrics}, "
        f"Orphan in Grafana: {dashboard_metrics - emitted_metrics}"
    )

    # 2. deploy/Dockerfile enforces pinned python:3.12.9-slim-bookworm, HEALTHCHECK, and final USER 1000:1000
    dockerfile_path = REPO_ROOT / "deploy" / "Dockerfile"
    assert dockerfile_path.is_file()
    df_text = dockerfile_path.read_text(encoding="utf-8")
    assert "python:3.12.9-slim-bookworm" in df_text
    assert "HEALTHCHECK" in df_text and "/_evonet_sec/health" in df_text
    active_df_lines = [
        ln.strip() for ln in df_text.splitlines() if ln.strip() and not ln.strip().startswith("#")
    ]
    user_lines = [ln for ln in active_df_lines if re.match(r"^USER\s+", ln, re.IGNORECASE)]
    assert user_lines, "Dockerfile missing USER directive"
    assert re.sub(r"\s+", " ", user_lines[-1]) == "USER 1000:1000"

    # 3. deploy/docker-compose.security-sidecar.yml parses cleanly with ZERO :latest tags
    compose_path = REPO_ROOT / "deploy" / "docker-compose.security-sidecar.yml"
    assert compose_path.is_file()
    compose_text = compose_path.read_text(encoding="utf-8")
    non_comment_lines = [ln for ln in compose_text.splitlines() if not ln.lstrip().startswith("#")]
    assert not any(":latest" in ln for ln in non_comment_lines), "Forbidden ':latest' tag found in compose file!"

    compose_doc = yaml.safe_load(compose_text)
    assert isinstance(compose_doc, dict)
    services = compose_doc.get("services") or {}
    assert "evonet-security-sidecar" in services
    assert "redis" in services
    sidecar_svc = services["evonet-security-sidecar"]
    assert "ghcr.io/phonghhd/evonet-security:v1" in str(sidecar_svc.get("image", ""))
    assert any("EVONET_UPSTREAM_URL" in str(e) and "http://evonet-studio:8080" in str(e) for e in sidecar_svc.get("environment") or [])
    assert "./license.key:/app/license/license.key:ro" in (sidecar_svc.get("volumes") or [])
    assert "redis:7-alpine" in str(services["redis"].get("image", ""))
    assert "ha" in (services["redis"].get("profiles") or [])

    # 4. .github/workflows/ci-security.yml supply-chain policy audit
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci-security.yml"
    assert ci_path.is_file()
    ci_text = ci_path.read_text(encoding="utf-8")
    ci_doc = yaml.safe_load(ci_text)
    assert isinstance(ci_doc, dict)

    # Top-level least-privilege permissions
    assert ci_doc.get("permissions") == {"contents": "read"}
    jobs: Dict[str, Any] = ci_doc.get("jobs") or {}
    assert {
        "python-shield-and-purple",
        "edge-cloudflare-worker",
        "docker-trivy-cosign",
        "deploy-edge-cloudflare",
    }.issubset(jobs.keys())
    for job_id, job_cfg in jobs.items():
        assert job_cfg.get("permissions") != "write-all", f"Forbidden write-all in {job_id}"
        assert isinstance(job_cfg.get("permissions"), dict)

    # Cloudflare Edge auto-deploy job: strict PR isolation, encrypted UPSTREAM_ORIGIN via --secrets-file
    edge_deploy_job = jobs["deploy-edge-cloudflare"]
    assert "pull_request" in str(edge_deploy_job.get("if") or "")
    assert edge_deploy_job.get("permissions") == {"contents": "read"}
    edge_deploy_text = yaml.safe_dump(edge_deploy_job)
    assert "--secrets-file" in edge_deploy_text
    assert "secrets.UPSTREAM_ORIGIN" in edge_deploy_text
    assert "secrets.EVONET_SEC_ADMIN_TOKEN" in edge_deploy_text
    assert "/_evonet_sec/health" in edge_deploy_text

    # edge-cloudflare/wrangler.jsonc must not embed plaintext UPSTREAM_ORIGIN in vars
    wrangler_cfg = json.loads((REPO_ROOT / "edge-cloudflare" / "wrangler.jsonc").read_text(encoding="utf-8"))
    assert "UPSTREAM_ORIGIN" not in (wrangler_cfg.get("vars") or {})

    # CycloneDX SBOM generation & upload coverage
    assert "sbom-security.cdx.json" in ci_text
    assert "sbom-security-cyclonedx" in ci_text
    assert "actions/upload-artifact" in ci_text

    # Trivy CRITICAL,HIGH exit-code=1 strictly BEFORE push & cosign, AND PR publish isolation
    docker_steps: List[Dict[str, Any]] = jobs["docker-trivy-cosign"]["steps"]
    trivy_idx = None
    push_indices: List[int] = []
    cosign_indices: List[int] = []

    for idx, step in enumerate(docker_steps):
        uses = str(step.get("uses") or "")
        run_cmd = str(step.get("run") or "")
        with_cfg = step.get("with") or {}
        if uses.startswith("aquasecurity/trivy-action"):
            assert str(with_cfg.get("exit-code")) == "1"
            sev = str(with_cfg.get("severity") or "").upper()
            assert "CRITICAL" in sev and "HIGH" in sev
            trivy_idx = idx
        if uses.startswith("docker/build-push-action") and str(with_cfg.get("push")).lower() == "true":
            push_indices.append(idx)
            assert "pull_request" in str(step.get("if") or "")
        if re.search(r"\bcosign\s+sign\b", run_cmd):
            cosign_indices.append(idx)
            assert "pull_request" in str(step.get("if") or "")

    assert trivy_idx is not None, "Missing fail-closed aquasecurity/trivy-action step"
    assert push_indices, "Missing docker push step"
    assert cosign_indices, "Missing cosign sign step"
    assert all(trivy_idx < p for p in push_indices), "Trivy scan must strictly precede docker push"
    assert all(trivy_idx < c for c in cosign_indices), "Trivy scan must strictly precede cosign sign"

    # 5. .github/workflows/build-security-desktop.yml cross-platform packaging & supply-chain audit
    desktop_wf_path = REPO_ROOT / ".github" / "workflows" / "build-security-desktop.yml"
    assert desktop_wf_path.is_file(), f"Missing desktop release workflow: {desktop_wf_path}"
    desktop_wf_text = desktop_wf_path.read_text(encoding="utf-8")
    desktop_wf_doc = yaml.safe_load(desktop_wf_text)
    assert isinstance(desktop_wf_doc, dict)

    # Triggers: push tags (desktop-v*, v*), pull_request paths, workflow_dispatch
    wf_on = desktop_wf_doc.get("on") if "on" in desktop_wf_doc else desktop_wf_doc.get(True)
    assert isinstance(wf_on, dict)
    push_tags = (wf_on.get("push") or {}).get("tags") or []
    assert "desktop-v*" in push_tags and "v*" in push_tags
    pr_paths = (wf_on.get("pull_request") or {}).get("paths") or []
    assert "desktop/**" in pr_paths
    assert ".github/workflows/build-security-desktop.yml" in pr_paths
    dispatch_inputs = (wf_on.get("workflow_dispatch") or {}).get("inputs") or {}
    assert "publish_release" in dispatch_inputs and "release_tag" in dispatch_inputs

    # Top-level & job-level least-privilege permissions
    assert desktop_wf_doc.get("permissions") == {"contents": "read"}
    dt_jobs: Dict[str, Any] = desktop_wf_doc.get("jobs") or {}
    assert {"desktop-core-and-ui-tests", "build-installers", "publish-release"}.issubset(dt_jobs.keys())
    for job_id, job_cfg in dt_jobs.items():
        assert job_cfg.get("permissions") != "write-all", f"Forbidden write-all in {job_id}"
        assert isinstance(job_cfg.get("permissions"), dict)

    # Job 1: Core Rust + UI < 500 KB budget + CycloneDX 1.5 SBOM
    dt_test_job = dt_jobs["desktop-core-and-ui-tests"]
    assert dt_test_job.get("permissions") == {"contents": "read"}
    dt_test_text = yaml.safe_dump(dt_test_job)
    for token in (
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo test --workspace",
        "npm ci",
        "npm run typecheck",
        "npm test",
        "npm run build",
        "512000",
        "CycloneDX",
        "sbom-security-desktop.cdx.json",
        "actions/upload-artifact",
    ):
        assert token in dt_test_text, f"Missing expected step/gate '{token}' in desktop-core-and-ui-tests"

    # Job 2: Cross-platform Windows / macOS / Ubuntu matrix, strict PR isolation, < 15 MB gate
    dt_build_job = dt_jobs["build-installers"]
    assert dt_build_job.get("permissions") == {"contents": "read"}
    assert "github.event_name != 'pull_request'" in str(dt_build_job.get("if") or "")
    matrix_entries = ((dt_build_job.get("strategy") or {}).get("matrix") or {}).get("include") or []
    matrix_platforms = {entry.get("platform") for entry in matrix_entries if isinstance(entry, dict)}
    assert {"ubuntu-22.04", "macos-latest", "windows-latest"}.issubset(matrix_platforms)
    dt_build_text = yaml.safe_dump(dt_build_job)
    for token in (
        "libwebkit2gtk-4.1-dev",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "15 * 1024 * 1024",
        "SHA256SUMS",
        "actions/upload-artifact",
    ):
        assert token in dt_build_text, f"Missing expected build gate/target '{token}' in build-installers"

    # Job 3: Publish release strictly guarded against pull_request & requires tag or publish_release=true
    dt_pub_job = dt_jobs["publish-release"]
    assert dt_pub_job.get("permissions") == {"contents": "write"}
    pub_if = str(dt_pub_job.get("if") or "")
    assert "github.event_name != 'pull_request'" in pub_if
    assert "refs/tags/" in pub_if and "inputs.publish_release == true" in pub_if
    dt_pub_text = yaml.safe_dump(dt_pub_job)
    assert "SHA256SUMS.txt" in dt_pub_text
    assert "sbom-security-desktop.cdx.json" in dt_pub_text

    # 6. Zero raw PEM private-key literals in repo source/config/tests
    pem_marker = "-----BEGIN " + "PRIVATE KEY-----"
    ec_pem_marker = "-----BEGIN " + "RSA PRIVATE KEY-----"
    for fpath in REPO_ROOT.rglob("*"):
        if not fpath.is_file():
            continue
        if any(
            part in (".git", "node_modules", ".wrangler", "__pycache__", ".pytest_cache", "target", "dist", "gen")
            for part in fpath.parts
        ):
            continue
        if fpath.suffix.lower() in (".pyc", ".png", ".jpg", ".ico", ".icns", ".deb", ".appimage", ".dmg", ".msi", ".exe"):
            continue
        content = fpath.read_text(encoding="utf-8", errors="ignore")
        assert pem_marker not in content and ec_pem_marker not in content, f"Raw PEM key literal found in {fpath}"
