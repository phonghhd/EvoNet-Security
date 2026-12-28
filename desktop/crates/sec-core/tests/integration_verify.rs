//! Integration & Cross-Language Interop Tests for `sec-core` (Strictly Verify-Only public API).

use sec_core::{
    load_and_verify_offline_threat_intel, scan_project_directory_with_osv_url,
    verify_threat_intel_envelope_text, RadarCveEntry, RemoteEdgeSocClient, SecError,
    SecurityEntitlement, SecurityLicenseVerifier, ThreatIntelSnapshot, ThreatIntelVerifierKeys,
    EVONET_SECURITY_SCHEMA,
};
use serde_json::json;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

async fn read_simple_req(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<(String, String)>, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    if reader.read_line(&mut first).await.ok()? == 0 {
        return None;
    }
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let mut headers = Vec::new();
    let mut cl = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.ok()? == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            }
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = vec![0u8; cl];
    if cl > 0 {
        reader.read_exact(&mut body).await.ok()?;
    }
    Some((method, target, headers, body))
}

async fn write_simple_json(stream: &mut tokio::net::TcpStream, status: u16, body: &serde_json::Value) {
    let bytes = serde_json::to_vec(body).unwrap();
    let head = format!(
        "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        bytes.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&bytes).await;
}

#[tokio::test]
async fn remote_edge_soc_client_live_loopback_e2e() {
    let expected_token = format!("{}-{}", "soc-admin-test", "9f8e7d6c5b4a");
    let expected_clone = expected_token.clone();
    let last_policy = Arc::new(Mutex::new(serde_json::Value::Null));
    let last_policy_srv = Arc::clone(&last_policy);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    let tok = expected_clone.clone();
                    let lp = Arc::clone(&last_policy_srv);
                    tokio::spawn(async move {
                        let Some((method, target, headers, body)) = read_simple_req(&mut stream).await else { return };
                        if method == "GET" && target == "/_evonet_sec/health" {
                            write_simple_json(&mut stream, 200, &json!({
                                "ok": true,
                                "schema": EVONET_SECURITY_SCHEMA,
                                "service": "evonet-security-edge"
                            })).await;
                            return;
                        }
                        let got_tok = headers.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("x-evonet-security-token"))
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        if got_tok != tok {
                            write_simple_json(&mut stream, 401, &json!({"error": "unauthorized"})).await;
                            return;
                        }
                        if method == "GET" && target.starts_with("/_evonet_sec/admin/status") {
                            write_simple_json(&mut stream, 200, &json!({
                                "ok": true,
                                "schema": EVONET_SECURITY_SCHEMA,
                                "defense_enabled": true
                            })).await;
                        } else if method == "PUT" && target == "/_evonet_sec/admin/policy" {
                            let val: serde_json::Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                            *lp.lock().unwrap() = val.clone();
                            write_simple_json(&mut stream, 200, &json!({"ok": true, "policy": val})).await;
                        } else if method == "POST" && target == "/_evonet_sec/admin/reset-actor" {
                            let val: serde_json::Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                            write_simple_json(&mut stream, 200, &json!({"ok": true, "reset": val["actor_hash"]})).await;
                        } else {
                            write_simple_json(&mut stream, 404, &json!({"error": "not_found"})).await;
                        }
                    });
                }
            }
        }
    });

    let soc = RemoteEdgeSocClient::new_with_options(
        &format!("http://{}", addr),
        Some(expected_token),
        true,
    )
    .unwrap();

    // Public health succeeds without Enterprise entitlement
    let h = soc.health().await.unwrap();
    assert_eq!(h["ok"], true);
    assert_eq!(h["schema"], EVONET_SECURITY_SCHEMA);

    // Community fails closed on admin ops
    let comm = SecurityEntitlement::default();
    assert!(matches!(
        soc.admin_status(&comm, None).await,
        Err(SecError::Entitlement(_))
    ));

    // Enterprise unlocks admin ops
    let ent = SecurityEntitlement {
        edition: "enterprise".to_string(),
        license_valid: true,
        security_edge_cf: true,
        ..Default::default()
    };

    let st = soc
        .admin_status(&ent, Some("abcdef0123456789"))
        .await
        .unwrap();
    assert_eq!(st["ok"], true);

    let upd = soc
        .update_policy(&ent, &json!({"block_threshold": 90, "rag_injection_action": "block"}))
        .await
        .unwrap();
    assert_eq!(upd["ok"], true);
    assert_eq!(last_policy.lock().unwrap()["block_threshold"], 90);

    let rst = soc.reset_actor(&ent, "abcdef0123456789").await.unwrap();
    assert_eq!(rst["reset"], "abcdef0123456789");

    let _ = tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn scanner_correlates_live_mock_osv_batch_with_kev_snapshot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    tokio::spawn(async move {
                        let Some((_, _, _, body)) = read_simple_req(&mut stream).await else { return };
                        let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                        let queries = req_json["queries"].as_array().cloned().unwrap_or_default();
                        let results: Vec<serde_json::Value> = queries.iter().map(|q| {
                            let pkg = q["package"]["name"].as_str().unwrap_or("");
                            if pkg == "fastapi" {
                                json!({
                                    "vulns": [{
                                        "id": "GHSA-demo-fastapi-1",
                                        "aliases": ["CVE-2026-44444"],
                                        "summary": "Demo OSV advisory enriched by Radar KEV",
                                        "database_specific": { "severity": "CRITICAL" },
                                        "affected": [{
                                            "ranges": [{ "events": [{ "fixed": "0.116.0" }] }]
                                        }]
                                    }]
                                })
                            } else {
                                json!({})
                            }
                        }).collect();
                        write_simple_json(&mut stream, 200, &json!({ "results": results })).await;
                    });
                }
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("requirements.txt"), "fastapi==0.115.0\n").unwrap();

    let snapshot = ThreatIntelSnapshot {
        schema: EVONET_SECURITY_SCHEMA.to_string(),
        snapshot_id: "ti-osv-enrich-01".to_string(),
        generated_at_utc: "2026-12-01T00:00:00Z".to_string(),
        expires_at_utc: "2099-12-01T00:00:00Z".to_string(),
        source_mode: "cloudflare_radar_live".to_string(),
        kid: "portal-v4".to_string(),
        radar_cves: vec![RadarCveEntry {
            cve_id: "CVE-2026-44444".to_string(),
            description: "Exploited in the wild".to_string(),
            cvss: Some(9.6),
            epss: Some(0.89),
            kev: true,
            kev_date_added: Some("2026-12-01".to_string()),
            kev_due_date: Some("2026-12-20".to_string()),
            cwe: vec!["CWE-78".to_string()],
            affected_products: vec![],
            published_at: None,
            source: "cloudflare_radar".to_string(),
        }],
        l7_attack_trends: json!({}),
        ai_bot_trends: json!({}),
        recommended_canary_additions: vec![],
    };

    let report = scan_project_directory_with_osv_url(
        tmp.path(),
        Some(&snapshot),
        true,
        &format!("http://{}/v1/querybatch", addr),
    )
    .await
    .expect("online OSV + KEV correlation succeeds");

    assert!(report.osv_queried);
    assert_eq!(report.immediate_action_kev.len(), 1);
    assert_eq!(report.immediate_action_kev[0].vuln_id, "GHSA-demo-fastapi-1");
    assert_eq!(
        report.immediate_action_kev[0].fixed_versions,
        vec!["0.116.0".to_string()]
    );
    assert!(report.immediate_action_kev[0].priority_score >= 95);

    let _ = tx.send(true);
    let _ = task.await;
}

/// Cross-language bit-for-bit Python (`LicenseManager` + OpenSSL 3.5 ML-DSA-65) ↔ Rust (`sec-core` FIPS 204)
/// interop verifier. Activated strictly when `EVONET_INTEROP_DIR` points to minted Python fixtures.
#[test]
fn python_rust_pqc_hybrid_v4_bit_for_bit_interop() {
    let Ok(dir_str) = std::env::var("EVONET_INTEROP_DIR") else {
        eprintln!("[interop] EVONET_INTEROP_DIR not set; skipping external fixture interop check.");
        return;
    };
    let dir = PathBuf::from(dir_str);
    let keys_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("keys.json")).unwrap()).unwrap();
    let ed_pub = keys_json["ed25519_pub_hex"].as_str().unwrap();
    let ml_pub = keys_json["mldsa65_pub_b64"].as_str().unwrap();
    let ml_fp = keys_json["mldsa65_fp_sha256"].as_str().unwrap();

    // 1. Verify Python-minted `pqc-hybrid-v4` license.key via BOTH full ML-DSA-65 pubkey & 16-char FP pin
    let lic_path = dir.join("license_pqc_v4.key");
    let verifier_full = SecurityLicenseVerifier::with_keys(ed_pub, Some(ml_pub.to_string()), None);
    let verifier_fp = SecurityLicenseVerifier::with_keys(ed_pub, None, Some(ml_fp.to_string()));

    let ent_full = verifier_full.verify_file(&lic_path);
    assert!(
        ent_full.license_valid,
        "Python-minted pqc-hybrid-v4 license failed Rust verification: {:?}",
        ent_full.verification_error
    );
    assert_eq!(ent_full.edition, "enterprise");
    assert_eq!(ent_full.signature_scheme.as_deref(), Some("pqc-hybrid-v4"));
    assert!(ent_full.security_shield_pro);
    assert!(ent_full.security_threat_intel);
    assert!(ent_full.security_edge_cf);
    assert!(ent_full.security_purple_team_full);

    let ent_fp = verifier_fp.verify_file(&lic_path);
    assert!(ent_fp.license_valid);
    assert_eq!(ent_fp.license_id, ent_full.license_id);

    // Tampered Python license MUST fail closed in Rust
    let mut tampered_lic: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&lic_path).unwrap()).unwrap();
    tampered_lic["payload"]["company_name"] = json!("Tampered Corp");
    let ent_tampered = verifier_full.verify_envelope_text(&tampered_lic.to_string());
    assert!(!ent_tampered.license_valid);
    assert_eq!(ent_tampered.edition, "community");

    // 2. Verify Python-minted `pqc-hybrid-v4` Threat Intel Snapshot (`artifact` domain)
    let ti_path = dir.join("threat_intel_pqc_v4.json");
    let ti_keys_full = ThreatIntelVerifierKeys::custom(ed_pub, Some(ml_pub.to_string()), None);
    let ti_keys_fp = ThreatIntelVerifierKeys::custom(ed_pub, None, Some(ml_fp.to_string()));

    let snap_full = load_and_verify_offline_threat_intel(&ti_path, &ti_keys_full)
        .expect("Python-minted pqc-hybrid-v4 Threat Intel Snapshot must verify in Rust");
    let snap_fp = load_and_verify_offline_threat_intel(&ti_path, &ti_keys_fp)
        .expect("Python-minted pqc-hybrid-v4 Threat Intel Snapshot must verify via FP pin");
    assert_eq!(snap_full.snapshot_id, snap_fp.snapshot_id);
    assert!(!snap_full.radar_cves.is_empty());

    // Tampered Python snapshot MUST fail closed in Rust
    let mut tampered_ti: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ti_path).unwrap()).unwrap();
    tampered_ti["payload"]["snapshot_id"] = json!("ti-tampered");
    assert!(verify_threat_intel_envelope_text(
        &tampered_ti.to_string(),
        &ti_keys_full,
        chrono::Utc::now()
    )
    .is_err());

    eprintln!(
        "[interop] PASS: Python LicenseManager (Ed25519+ML-DSA-65) license_id={:?} & ThreatIntel snapshot_id={} verified bit-for-bit in Rust sec-core!",
        ent_full.license_id, snap_full.snapshot_id
    );
}
