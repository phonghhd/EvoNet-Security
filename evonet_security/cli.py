"""CLI Entrypoint for EvoNet-Security (`evonet-sec`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from evonet_security._vai_bridge import EVONET_SECURITY_SCHEMA, USING_CORE_VAI_AGENT_DEFENSE
from evonet_security.edition import (
    UPGRADE_URL,
    EntitlementRequiredError,
    PQC_HYBRID_SCHEME,
    SecurityLicenseVerifier,
)
from evonet_security.purple_cli import (
    PurpleTargetAuthorizationError,
    format_purple_report_table,
    run_purple_team_cli,
)
from evonet_security.sidecar_proxy import create_security_sidecar_app
from evonet_security.threat_intel import (
    CloudflareRadarClient,
    CloudflareRadarError,
    OsvSbomCorrelator,
    fetch_portal_threat_intel_snapshot,
    load_cyclonedx_sbom,
    resolve_snapshot_verification_keys,
    verify_signed_threat_intel_snapshot,
)

__version__ = "0.1.0"


def _emit_error(code: str, detail: str, *, as_json: bool, extra: Optional[Dict[str, Any]] = None) -> int:
    payload: Dict[str, Any] = {
        "schema": EVONET_SECURITY_SCHEMA,
        "error": code,
        "detail": detail,
    }
    if extra:
        payload.update(extra)
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        sys.stderr.write(f"ERROR [{code}]: {detail}\n")
    return 2


def _cmd_status(args: argparse.Namespace) -> int:
    verifier = SecurityLicenseVerifier(license_file=args.license)
    ent = verifier.current_entitlement()
    payload = {
        "schema": EVONET_SECURITY_SCHEMA,
        "service": "evonet-security",
        "version": __version__,
        "core_vai_bridge": USING_CORE_VAI_AGENT_DEFENSE,
        "upgrade_url": UPGRADE_URL,
        "entitlement": ent.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"EvoNet-Security v{__version__} ({EVONET_SECURITY_SCHEMA})")
    print(f"  Edition           : {ent.edition.upper()} (tier={ent.tier})")
    print(f"  License Valid     : {ent.license_valid} (scheme={ent.signature_scheme or 'none'})")
    if ent.company_name:
        print(f"  Organization      : {ent.company_name}")
    if ent.expires_at:
        print(f"  Expires At (UTC)  : {ent.expires_at}")
    print(f"  Core VAI Bridge   : {USING_CORE_VAI_AGENT_DEFENSE}")
    print(
        "  Capabilities      : "
        f"shield_pro={ent.security_shield_pro}, "
        f"threat_intel={ent.security_threat_intel}, "
        f"edge_cf={ent.security_edge_cf}, "
        f"purple_team={ent.security_purple_team_full}, "
        f"ha_redis={ent.ha_redis_sync}"
    )
    if ent.verification_error:
        print(f"  Notice            : {ent.verification_error}")
    if ent.edition == "community":
        print(f"  Upgrade Unified   : {UPGRADE_URL}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    upstream = str(args.upstream or os.environ.get("EVONET_UPSTREAM_URL", "")).strip()
    if not upstream:
        return _emit_error(
            "missing_upstream",
            "Upstream URL is required via --upstream or EVONET_UPSTREAM_URL environment variable.",
            as_json=False,
        )
    env_trust = os.environ.get("EVONET_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    trust_proxy = bool(args.trust_proxy or env_trust)

    verifier = SecurityLicenseVerifier(license_file=args.license)
    app = create_security_sidecar_app(
        upstream_url=upstream,
        verifier=verifier,
        admin_token=args.admin_token,
        tarpit_delay_ms=args.tarpit_delay_ms,
        trust_proxy=trust_proxy,
    )
    uvicorn.run(app, host=args.host, port=int(args.port))
    return 0


def _cmd_scan_sbom(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", False))
    sbom_path = Path(args.sbom)
    try:
        components = load_cyclonedx_sbom(sbom_path)
    except Exception as exc:
        return _emit_error("invalid_sbom", f"Failed to load CycloneDX 1.5 SBOM '{sbom_path}': {exc}", as_json=as_json)

    snapshot_payload: Optional[Dict[str, Any]] = None
    air_gapped_verified = False

    if args.snapshot:
        snap_path = Path(args.snapshot)
        if not snap_path.is_file():
            return _emit_error("snapshot_not_found", f"Threat Intel snapshot file not found: {snap_path}", as_json=as_json)
        try:
            snap_doc = json.loads(snap_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return _emit_error("invalid_snapshot_json", f"Malformed snapshot JSON '{snap_path}': {exc}", as_json=as_json)
        if not isinstance(snap_doc, dict):
            return _emit_error("invalid_snapshot_json", "Threat Intel snapshot must be a JSON object.", as_json=as_json)

        explicit_keys_given = bool((args.ed25519_pub or "").strip() or (args.pqc_pub or "").strip())
        is_signed_envelope = (
            snap_doc.get("scheme") == PQC_HYBRID_SCHEME
            or ("signature" in snap_doc and "payload" in snap_doc)
        )
        if explicit_keys_given or is_signed_envelope:
            if explicit_keys_given:
                ed_pub = str(args.ed25519_pub or "").strip()
                ml_pub = str(args.pqc_pub or "").strip()
            else:
                ed_pub, ml_pub = resolve_snapshot_verification_keys(snap_doc)
            ok, verified_payload, err = verify_signed_threat_intel_snapshot(
                snap_doc,
                ed25519_public_key_hex=ed_pub,
                pqc_mldsa65_public_key_b64=ml_pub,
            )
            if not ok:
                return _emit_error("snapshot_verification_failed", err, as_json=as_json)
            snapshot_payload = verified_payload
            air_gapped_verified = True
        else:
            if snap_doc.get("schema") != EVONET_SECURITY_SCHEMA or not isinstance(snap_doc.get("radar_cves"), list):
                return _emit_error(
                    "invalid_snapshot_payload",
                    "Unsigned snapshot must conform to evonet-security/v1 with 'radar_cves' list.",
                    as_json=as_json,
                )
            snapshot_payload = snap_doc
            air_gapped_verified = False

    correlator = OsvSbomCorrelator()
    try:
        report = correlator.correlate(
            components,
            snapshot_payload=snapshot_payload,
            offline=bool(args.offline),
            air_gapped_verified=air_gapped_verified,
            sbom_source=str(sbom_path),
        )
    except Exception as exc:
        return _emit_error("sbom_correlation_failed", f"SBOM correlation failed: {exc}", as_json=as_json)

    report_dict = report.to_dict()
    if as_json:
        print(json.dumps(report_dict, indent=2, ensure_ascii=False))
        return 0

    print(f"EvoNet-Security SBOM Risk Report ({EVONET_SECURITY_SCHEMA})")
    print(f"  SBOM Source         : {report.sbom_source}")
    print(f"  Components Scanned  : {report.total_components_scanned} ({report.by_ecosystem})")
    print(f"  Radar Source Mode   : {report.radar_source_mode} (air_gapped_verified={report.air_gapped_verified})")
    print(f"  Immediate Action KEV: {len(report.immediate_action_kev)}")
    print(f"  High Priority       : {len(report.high_priority)}")
    print(f"  Watch List          : {len(report.watch_list)}")
    return 0


def _cmd_sync_radar(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", False))
    verifier = SecurityLicenseVerifier(
        license_file=args.license,
        ed25519_public_key_hex=args.ed25519_pub,
        pqc_mldsa65_public_key_b64=args.pqc_pub,
    )
    ent = verifier.current_entitlement()
    try:
        ent.require_feature("security_threat_intel")
    except EntitlementRequiredError as exc:
        if as_json:
            print(json.dumps(exc.to_http_body(), indent=2, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR [entitlement_required]: {exc}\n")
        return 2

    radar_token = os.environ.get("CLOUDFLARE_RADAR_API_TOKEN", "").strip()
    use_portal = bool(args.portal_url) or not radar_token

    if use_portal:
        try:
            envelope = fetch_portal_threat_intel_snapshot(args.portal_url)
        except Exception as exc:
            return _emit_error("portal_sync_failed", f"Failed to fetch Portal Threat Intel snapshot: {exc}", as_json=as_json)

        ed_pub, ml_pub = resolve_snapshot_verification_keys(
            envelope,
            ed25519_public_key_hex=args.ed25519_pub,
            pqc_mldsa65_public_key_b64=args.pqc_pub,
        )
        ok, verified_payload, err = verify_signed_threat_intel_snapshot(
            envelope,
            ed25519_public_key_hex=ed_pub,
            pqc_mldsa65_public_key_b64=ml_pub,
        )
        if not ok:
            return _emit_error("snapshot_verification_failed", err, as_json=as_json)

        out_doc: Dict[str, Any] = envelope
        summary_payload: Dict[str, Any] = verified_payload
        verified = True
    else:
        try:
            client = CloudflareRadarClient(api_token=radar_token)
            live_payload = client.fetch_live_snapshot_payload()
        except CloudflareRadarError as exc:
            return _emit_error("radar_sync_failed", str(exc), as_json=as_json)
        out_doc = live_payload
        summary_payload = live_payload
        verified = False

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(out_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    result = {
        "schema": EVONET_SECURITY_SCHEMA,
        "ok": True,
        "edition": ent.edition,
        "snapshot_id": summary_payload.get("snapshot_id"),
        "source_mode": summary_payload.get("source_mode"),
        "generated_at_utc": summary_payload.get("generated_at_utc"),
        "expires_at_utc": summary_payload.get("expires_at_utc"),
        "pqc_verified": verified,
        "radar_cve_count": len(summary_payload.get("radar_cves") or []),
        "output_file": str(args.output) if args.output else None,
    }
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"EvoNet-Security Radar Sync OK ({result['source_mode']}, pqc_verified={verified})")
        print(f"  Snapshot ID : {result['snapshot_id']}")
        print(f"  CVEs Loaded : {result['radar_cve_count']}")
        if args.output:
            print(f"  Saved To    : {args.output}")
    return 0


def _cmd_purple_team(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", False))
    try:
        report = run_purple_team_cli(
            target_url=args.target_url,
            mode=args.mode,
            license_file=args.license,
            ed25519_public_key_hex=args.ed25519_pub,
            pqc_mldsa65_public_key_b64=args.pqc_pub,
            auth_token=args.auth_token,
            auth_secret=args.auth_secret,
            admin_token=args.admin_token,
        )
    except PurpleTargetAuthorizationError as exc:
        return _emit_error("unauthorized_target", str(exc), as_json=as_json)
    except EntitlementRequiredError as exc:
        if as_json:
            print(json.dumps(exc.to_http_body(), indent=2, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR [entitlement_required]: {exc}\n")
        return 3
    except Exception as exc:
        return _emit_error("purple_team_failed", str(exc), as_json=as_json)

    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    if args.policy_output:
        pol_path = Path(args.policy_output)
        pol_path.parent.mkdir(parents=True, exist_ok=True)
        pol_path.write_text(
            json.dumps(report.get("recommended_policy") or {}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if as_json:
        print(rendered)
    else:
        print(format_purple_report_table(report))

    ok = (
        int(report.get("total_scenarios", 0)) > 0
        and int(report.get("failed_scenarios", 1)) == 0
        and int(report.get("false_positive_count", 1)) == 0
    )
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evonet-sec",
        description="EvoNet-Security Open-Core CLI — Standalone AI Security Sidecar, Threat Intel & Purple-Team",
    )
    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="Inspect unified 1-license security edition and capabilities")
    p_status.add_argument("--license", default=None, help="Path to unified license.key (default: EVONET_LICENSE_FILE)")
    p_status.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_serve = sub.add_parser("serve", help="Run the standalone AI Security Sidecar Reverse Proxy")
    p_serve.add_argument(
        "--upstream",
        default=None,
        help="Upstream HTTP/HTTPS backend URL (default: EVONET_UPSTREAM_URL env var)",
    )
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8090, help="Bind port (default: 8090)")
    p_serve.add_argument("--license", default=None, help="Path to unified license.key")
    p_serve.add_argument("--trust-proxy", action="store_true", help="Honor X-Forwarded-For behind a trusted reverse proxy")
    p_serve.add_argument("--admin-token", default=None, help="Admin token for /_evonet_sec/metrics & /_evonet_sec/admin/*")
    p_serve.add_argument("--tarpit-delay-ms", type=int, default=None, help="Override bounded tarpit delay (ms)")

    p_sbom = sub.add_parser("scan-sbom", help="Scan CycloneDX 1.5 SBOM against OSV.dev & KEV/EPSS Threat Intel")
    p_sbom.add_argument("--sbom", required=True, help="Path to CycloneDX 1.5 JSON SBOM file")
    p_sbom.add_argument("--snapshot", default=None, help="Path to PQC-signed or local ThreatIntelSnapshotV1 JSON")
    p_sbom.add_argument("--ed25519-pub", default=None, help="Expected Ed25519 public key hex (64 chars) for snapshot verification")
    p_sbom.add_argument("--pqc-pub", default=None, help="Expected ML-DSA-65 public key base64 for snapshot verification")
    p_sbom.add_argument("--offline", action="store_true", help="Air-gapped offline mode (correlate solely against snapshot, zero network calls)")
    p_sbom.add_argument("--json", action="store_true", help="Output machine-readable JSON report")

    p_radar = sub.add_parser("sync-radar", help="Sync PQC-signed Portal or live Cloudflare Radar Threat Intel (Pro: security_threat_intel)")
    p_radar.add_argument("--license", default=None, help="Path to unified license.key (default: EVONET_LICENSE_FILE)")
    p_radar.add_argument("--ed25519-pub", default=None, help="Expected Ed25519 public key hex for license/snapshot verification")
    p_radar.add_argument("--pqc-pub", default=None, help="Expected ML-DSA-65 public key base64 for license/snapshot verification")
    p_radar.add_argument("--portal-url", default=None, help="EvoNet Portal URL for signed Threat Intel feed")
    p_radar.add_argument("--output", default=None, help="Destination path to save synced Threat Intel snapshot JSON")
    p_radar.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_purple = sub.add_parser(
        "purple-team",
        help="Run authorized Open-Core Purple-Team adversarial suite (Lite 3-scenario MIT / Full 8-scenario Enterprise)",
    )
    p_purple.add_argument("--target-url", default=None, help="Authorized target URL (default: auto-spawn ephemeral loopback sidecar)")
    p_purple.add_argument("--mode", choices=["auto", "lite", "full"], default="auto", help="Execution tier: auto | lite | full")
    p_purple.add_argument("--license", default=None, help="Path to unified license.key (default: EVONET_LICENSE_FILE)")
    p_purple.add_argument("--ed25519-pub", default=None, help="Expected Ed25519 public key hex for license verification")
    p_purple.add_argument("--pqc-pub", default=None, help="Expected ML-DSA-65 public key base64 for license verification")
    p_purple.add_argument("--auth-token", default=None, help="Signed HMAC-SHA256 authorization token for non-loopback targets")
    p_purple.add_argument("--auth-secret", default=None, help="HMAC-SHA256 secret for target authorization (default: EVONET_PURPLE_AUTH_SECRET)")
    p_purple.add_argument("--admin-token", default=None, help="Optional sidecar admin token when targeting an external instance")
    p_purple.add_argument("--output", default=None, help="Destination path to save PurpleReportV1 JSON")
    p_purple.add_argument("--policy-output", default=None, help="Destination path to save synthesized DefensePolicyV1 JSON")
    p_purple.add_argument("--json", action="store_true", help="Output machine-readable JSON report")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "status":
        return _cmd_status(args)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "scan-sbom":
        return _cmd_scan_sbom(args)
    if args.command == "sync-radar":
        return _cmd_sync_radar(args)
    if args.command == "purple-team":
        return _cmd_purple_team(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
