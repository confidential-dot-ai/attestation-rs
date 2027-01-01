//! Evidence that carries its collateral: attached where the evidence is made,
//! verified with nothing but the compiled-in roots.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

use crate::collateral::{
    Collateral, Fmspc, PckCa, PckCrl, RootCrl, Source, TcbInfo, VersionFloors, GRACE,
};
use crate::context::HeldResponse;
use crate::platforms::snp::certs;
use crate::testing::{self, NOW};
use crate::types::ProcessorGeneration;
use crate::{
    verify_attached_current, AttestationError, AttestationEvidence, Context, PlatformResult,
    Policies, SnpParams, Verified, Verifier,
};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/");

fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{DATA}{file}")).unwrap()
}

fn envelope(platform: &str, evidence: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "platform": platform, "evidence": evidence })).unwrap()
}

fn tdx() -> Vec<u8> {
    envelope(
        "tdx",
        serde_json::json!({ "quote": BASE64.encode(read("tdx_quote_00a06d080000.dat")) }),
    )
}

/// The live Genoa evidence without its VCEK, so the VCEK is attached too.
fn snp() -> Vec<u8> {
    let mut e: serde_json::Value =
        serde_json::from_slice(&read("snp/live-evidence-genoa.json")).unwrap();
    e["evidence"].as_object_mut().unwrap().remove("cert_chain");
    serde_json::to_vec(&e).unwrap()
}

fn gcp_tdx() -> Vec<u8> {
    envelope(
        "gcp-tdx",
        serde_json::json!({ "quote": BASE64.encode(read("gcp_tdx/boot-quote.dat")) }),
    )
}

fn gcp_snp() -> Vec<u8> {
    let mut e: serde_json::Value =
        serde_json::from_slice(&read("gcp_snp/evidence-boot1.json")).unwrap();
    e["platform"] = "gcp-snp".into();
    serde_json::to_vec(&e).unwrap()
}

/// Every vendor response the fixtures can answer for the URLs a verifier of
/// `envelope` asks for.
async fn vendor_for(envelope: &[u8]) -> Vec<HeldResponse> {
    let probe = Verifier::new(testing::context(testing::intel()));
    let _ = probe.evaluate(envelope, &Policies::all()).await;
    let mut held = testing::intel();
    for url in probe.context().store().missing() {
        let body = if url.ends_with("/Genoa/crl") {
            read("collateral/2026-10-14/amd_crl_genoa.der")
        } else if url.ends_with("/Milan/crl") {
            read("collateral/2026-10-14/amd_crl_milan.der")
        } else if url.contains("kdsintf.amd.com") {
            read("snp/live-vcek-genoa.der")
        } else if url.contains("gcp_tdx") || url.contains("/tdx/") {
            read("gcp_tdx/endorsement-c1ee9c16.binarypb")
        } else {
            read("gcp_snp/endorsement-0e017d2f.binarypb")
        };
        held.push((url, body, None));
    }
    held
}

/// `envelope` with its collateral attached by an attester whose store holds
/// the vendor responses.
async fn attached(envelope: &[u8]) -> Vec<u8> {
    let attester = Verifier::new(testing::context(vendor_for(envelope).await));
    attester.attach_collateral(envelope, &[]).await.unwrap()
}

/// A verifier with no network, no cache and nothing held, at `at`.
fn roots_only(at: i64) -> Verifier {
    Verifier::new(Context::held([]).at(at).unwrap())
}

async fn verify_at(envelope: &[u8], policies: &Policies, at: i64) -> crate::Result<Verified> {
    let verifier = roots_only(at);
    let verified = verifier.evaluate(envelope, policies).await;
    // A piece that does not pass is listed for the caller to fetch.
    let passed = verified.as_ref().map_or(true, |v| v.passed());
    assert_eq!(verifier.context().store().missing().is_empty(), passed);
    verified
}

#[tokio::test]
async fn every_platform_verifies_with_roots_only_from_attached_collateral() {
    for (platform, evidence) in [
        ("tdx", tdx()),
        ("snp", snp()),
        ("gcp-tdx", gcp_tdx()),
        ("gcp-snp", gcp_snp()),
    ] {
        let err = roots_only(NOW)
            .verify(&evidence, &Policies::all())
            .await
            .unwrap_err();
        assert!(err.is_retryable(), "{platform}: {err}");

        let with = attached(&evidence).await;
        let verified = verify_at(&with, &Policies::all(), NOW).await.unwrap();
        assert!(verified.passed(), "{platform}");
        assert!(!verified.collateral.is_empty());
        assert!(verified
            .collateral
            .iter()
            .all(|c| c.from == Source::Attached));
    }
}

#[tokio::test]
async fn attached_collateral_carries_no_root_and_each_chain_once() {
    let with = attached(&tdx()).await;
    let envelope: crate::AttestationEvidence = serde_json::from_slice(&with).unwrap();
    let chains: Vec<&String> = envelope
        .collateral
        .iter()
        .filter_map(|c| c.issuer_chain.as_ref())
        .collect();
    // TCB Info and QE Identity share the TCB Signing chain; the PCK CRL has
    // the PCK Platform CA's.
    assert_eq!((envelope.collateral.len(), chains.len()), (4, 2));
    for chain in chains {
        let certs = ::pem::parse_many(chain).unwrap();
        assert_eq!(certs.len(), 1);
        assert_ne!(
            certs[0].contents(),
            crate::platforms::tdx::dcap::INTEL_SGX_ROOT_CA
        );
    }
}

#[tokio::test]
async fn attached_collateral_is_checked_like_any_other() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&attached(&tdx()).await).unwrap();
    for piece in envelope["collateral"].as_array_mut().unwrap() {
        if piece["url"].as_str().unwrap().contains("/tcb?") {
            let mut body = BASE64.decode(piece["body"].as_str().unwrap()).unwrap();
            let text = String::from_utf8(body.clone()).unwrap();
            body = text.replacen("UpToDate", "OutOfDate", 1).into_bytes();
            piece["body"] = BASE64.encode(body).into();
        }
    }
    let err = roots_only(NOW)
        .verify(&serde_json::to_vec(&envelope).unwrap(), &Policies::all())
        .await
        .unwrap_err();
    assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
    assert!(!err.is_retryable());
}

/// The TDX evidence with its collateral, the QE Identity replaced by `file`.
async fn tdx_with_qe_identity(file: &str) -> Vec<u8> {
    let mut envelope: crate::AttestationEvidence =
        serde_json::from_slice(&attached(&tdx()).await).unwrap();
    let mut held = envelope.held_collateral().unwrap();
    for (url, body, _) in &mut held {
        if url.ends_with("/qe/identity") {
            *body = read(&format!("collateral/2026-10-14/{file}"));
        }
    }
    envelope.attach(held);
    serde_json::to_vec(&envelope).unwrap()
}

fn qe_identity(verified: &Verified) -> &crate::CollateralUsed {
    verified
        .collateral
        .iter()
        .find(|c| c.name == "qe-identity")
        .unwrap()
}

#[tokio::test]
async fn an_older_valid_copy_passes_only_at_or_above_the_floor() {
    let older = tdx_with_qe_identity("td_qe_identity_eval21.json").await;
    let newest = tdx_with_qe_identity("td_qe_identity_early.json").await;

    let verified = verify_at(&older, &Policies::all(), NOW).await.unwrap();
    assert_eq!(qe_identity(&verified).version, Some(21));
    assert_eq!(qe_identity(&verified).floor, Some(20));
    assert!(verified.passed());

    let raised = Policies {
        floors: VersionFloors {
            intel_qe_identity: 22,
            ..Default::default()
        },
        ..Policies::all()
    };
    let verifier = roots_only(NOW);
    let verified = verifier
        .evaluate(&older, &raised)
        .await
        .expect("below the floor is a value");
    assert_eq!(qe_identity(&verified).version, Some(21));
    assert_eq!(qe_identity(&verified).floor, Some(22));
    assert!(verified.platform.passed());
    assert!(!verified.passed());
    // Listed, so a held-only caller (the WASM wrapper) fetches a newer one.
    let missing = verifier.context().store().missing();
    assert!(missing.len() == 1 && missing[0].ends_with("/qe/identity"));
    assert!(verify_at(&newest, &raised, NOW).await.unwrap().passed());
}

#[tokio::test]
async fn the_amd_crl_floor_applies_per_generation() {
    let with = attached(&snp()).await;
    let raised = Policies {
        floors: VersionFloors {
            amd_crl_genoa: 12,
            ..Default::default()
        },
        ..Policies::all()
    };
    let verified = verify_at(&with, &raised, NOW).await.unwrap();
    let crl = verified
        .collateral
        .iter()
        .find(|c| c.name.starts_with("amd-crl"))
        .unwrap();
    assert_eq!((crl.version, crl.floor), (Some(11), Some(12)));
    assert!(!verified.passed());
    let milan_raised = Policies {
        floors: VersionFloors {
            amd_crl_milan: 99,
            ..Default::default()
        },
        ..Policies::all()
    };
    assert!(verify_at(&with, &milan_raised, NOW).await.unwrap().passed());
}

#[tokio::test]
async fn past_next_update_passes_stale_for_the_grace_period_then_fails() {
    let with = attached(&tdx()).await;
    let verified = verify_at(&with, &Policies::all(), NOW).await.unwrap();
    let expiring: Vec<i64> = verified
        .collateral
        .iter()
        .filter_map(|c| c.next_update)
        .filter(|n| *n < NOW + 60 * 86400)
        .collect();
    let (first, last) = (
        *expiring.iter().min().unwrap(),
        *expiring.iter().max().unwrap(),
    );
    assert!(last - first < GRACE - 86400);

    let inside = verify_at(&with, &Policies::all(), last + 3600)
        .await
        .unwrap();
    assert!(inside.collateral.iter().any(|c| c.stale && !c.current));
    assert!(inside.collateral.iter().all(|c| c.current || c.stale));
    assert!(inside.passed());

    let after = verify_at(&with, &Policies::all(), first + GRACE + 1)
        .await
        .unwrap();
    assert!(after.collateral.iter().any(|c| !c.current && !c.stale));
    assert!(after.platform.passed());
    assert!(!after.passed());
}

/// The TDX evidence with its collateral, the platform PCK CRL replaced by
/// `file`.
async fn tdx_with_pck_crl(file: &str) -> Vec<u8> {
    let mut envelope: crate::AttestationEvidence =
        serde_json::from_slice(&attached(&tdx()).await).unwrap();
    let mut held = envelope.held_collateral().unwrap();
    for (url, body, _) in &mut held {
        if url.contains("/pckcrl?ca=platform") {
            *body = read(&format!("collateral/2026-10-14/{file}"));
        }
    }
    envelope.attach(held);
    serde_json::to_vec(&envelope).unwrap()
}

/// [`testing::intel`] with the QE Identity replaced by `file`.
fn intel_with_qe_identity(file: &str) -> Vec<HeldResponse> {
    let mut held = testing::intel();
    for (url, body, _) in &mut held {
        if url.ends_with("/qe/identity") {
            *body = read(&format!("collateral/2026-10-14/{file}"));
        }
    }
    held
}

fn piece<'a>(verified: &'a Verified, prefix: &str) -> &'a crate::CollateralUsed {
    verified
        .collateral
        .iter()
        .find(|c| c.name.starts_with(prefix))
        .unwrap()
}

#[tokio::test]
async fn an_older_attached_piece_never_replaces_a_newer_held_one() {
    let older = tdx_with_qe_identity("td_qe_identity_eval21.json").await;
    let verifier = Verifier::new(testing::context(intel_with_qe_identity(
        "td_qe_identity_early.json",
    )));
    let verified = verifier.verify(&older, &Policies::all()).await.unwrap();
    let qe = qe_identity(&verified);
    assert_eq!((qe.version, qe.from), (Some(22), Source::Held));

    // Same CRL Number, older thisUpdate.
    let older = tdx_with_pck_crl("pck_crl_platform_2026-03-16_expired.der").await;
    let verifier = Verifier::new(testing::context(testing::intel()));
    let verified = verifier.verify(&older, &Policies::all()).await.unwrap();
    let crl = piece(&verified, "pck-crl");
    assert_eq!(crl.from, Source::Held);
    assert!(crl.current);
    assert!(verified.passed());
}

#[tokio::test]
async fn a_newer_attached_piece_replaces_an_older_held_one() {
    let newer = tdx_with_qe_identity("td_qe_identity_eval21.json").await;
    let verifier = Verifier::new(testing::context(testing::intel()));
    let verified = verifier.verify(&newer, &Policies::all()).await.unwrap();
    let qe = qe_identity(&verified);
    assert_eq!((qe.version, qe.from), (Some(21), Source::Attached));
}

#[tokio::test]
async fn an_older_attached_piece_never_replaces_a_newer_cached_one() {
    let dir = tempfile::tempdir().unwrap();
    let (url, body, chain) = intel_with_qe_identity("td_qe_identity_early.json")
        .into_iter()
        .find(|(url, ..)| url.ends_with("/qe/identity"))
        .unwrap();
    crate::collateral::save_to_cache_dir(dir.path(), &url, &body, chain.as_deref());
    let verifier = Verifier::new(
        Context::offline()
            .with_cache_dir(dir.path())
            .at(NOW)
            .unwrap(),
    );
    let older = tdx_with_qe_identity("td_qe_identity_eval21.json").await;
    let verified = verifier.verify(&older, &Policies::all()).await.unwrap();
    let qe = qe_identity(&verified);
    assert_eq!((qe.version, qe.from), (Some(22), Source::Disk));
}

#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn gpu_collateral_is_attached_and_used_without_network() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let quote = read("tdx_quote_00a06d080000.dat");
    let report_data = crate::platforms::tdx::verify::parse_tdx_quote(&quote)
        .unwrap()
        .body
        .report_data
        .to_vec();
    let bundle = crate::types::NvidiaGpuEvidenceBundle {
        devices: vec![crate::types::NvidiaGpuDeviceEvidence {
            arch: crate::types::NvidiaGpuArch::Hopper,
            uuid: "GPU-0".into(),
            evidence_b64: String::new(),
            cert_chain_b64: String::new(),
        }],
        binding: Default::default(),
    };
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx()).unwrap();
    envelope["nvidia_gpu"] = serde_json::to_value(&bundle).unwrap();
    let envelope = serde_json::to_vec(&envelope).unwrap();

    // NRAS's answer, as NRAS would send it for this nonce, under a key it
    // publishes. The signature is not NVIDIA's: no NVIDIA-signed token is
    // available as a fixture.
    let jwks = read("collateral/2026-10-14/nras_jwks.json");
    let set: serde_json::Value = serde_json::from_slice(&jwks).unwrap();
    let kid = set["keys"][0]["kid"].as_str().unwrap().to_string();
    let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"ES384","kid":"{kid}"}}"#));
    let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{}}}"#, NOW + 60));
    let token = format!("{header}.{claims}.{}", URL_SAFE_NO_PAD.encode([0u8; 96]));
    let answer = serde_json::json!([["JWT", token], { "GPU-0": token }]);
    let nonce = hex::encode(crate::platforms::nvidia_gpu::gpu_nonce(
        &report_data,
        &bundle.binding,
    ));
    let nras = crate::platforms::nvidia_gpu::provider::NRAS_GPU_URL;
    let jwks_url = crate::platforms::nvidia_gpu::jwks_url_for_endpoint(nras).unwrap();
    let mut held = vendor_for(&tdx()).await;
    held.push((
        format!("{nras}#arch=HOPPER&nonce={nonce}"),
        serde_json::to_vec(&answer).unwrap(),
        None,
    ));
    held.push((jwks_url.clone(), jwks.clone(), None));

    let mut rotated = held.clone();
    let mut other_keys = set.clone();
    for key in other_keys["keys"].as_array_mut().unwrap() {
        key["kid"] = "unrelated".into();
    }
    rotated.iter_mut().find(|(u, ..)| *u == jwks_url).unwrap().1 =
        serde_json::to_vec(&other_keys).unwrap();
    let partial = Verifier::new(testing::context(rotated))
        .attach_collateral(&envelope, &report_data)
        .await
        .unwrap();
    let partial_envelope: crate::AttestationEvidence = serde_json::from_slice(&partial).unwrap();
    assert!(!partial_envelope
        .collateral
        .iter()
        .any(|c| c.url == jwks_url));
    let partial_policies = Policies {
        gpu: Some(crate::NvidiaGpuParams {
            user_nonce: Some(report_data.clone()),
            ..Default::default()
        }),
        ..Policies::all().with_report_data(&report_data)
    };
    assert!(roots_only(NOW)
        .verify(&partial, &partial_policies)
        .await
        .unwrap_err()
        .is_retryable());

    let attester = Verifier::new(testing::context(held));
    let with = attester
        .attach_collateral(&envelope, &report_data)
        .await
        .unwrap();
    let attached: crate::AttestationEvidence = serde_json::from_slice(&with).unwrap();
    let keys = attached
        .collateral
        .iter()
        .find(|c| c.url == jwks_url)
        .map(|c| serde_json::from_slice::<serde_json::Value>(&c.body).unwrap())
        .unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    assert_eq!(keys["keys"][0]["kid"], kid.as_str());

    let policies = Policies {
        gpu: Some(crate::NvidiaGpuParams {
            user_nonce: Some(report_data.clone()),
            ..Default::default()
        }),
        ..Policies::all().with_report_data(&report_data)
    };
    let verifier = roots_only(NOW);
    let err = verifier.verify(&with, &policies).await.unwrap_err();
    assert!(verifier.context().store().missing().is_empty());
    assert!(matches!(err, AttestationError::JwsVerification(_)), "{err}");

    // An attached key set without the tokens' key: not genuine, as a retry
    // gets the same set.
    let mut renamed: serde_json::Value = serde_json::from_slice(&with).unwrap();
    for piece in renamed["collateral"].as_array_mut().unwrap() {
        if piece["url"] == jwks_url.as_str() {
            let mut keys: serde_json::Value =
                serde_json::from_slice(&BASE64.decode(piece["body"].as_str().unwrap()).unwrap())
                    .unwrap();
            keys["keys"][0]["kid"] = "another".into();
            piece["body"] = BASE64.encode(serde_json::to_vec(&keys).unwrap()).into();
        }
    }
    let renamed = serde_json::to_vec(&renamed).unwrap();
    let err = roots_only(NOW)
        .verify(&renamed, &policies)
        .await
        .unwrap_err();
    assert!(!err.is_retryable(), "{err}");
}

#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn an_expired_attached_nras_answer_is_not_used() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let quote = read("tdx_quote_00a06d080000.dat");
    let report_data = crate::platforms::tdx::verify::parse_tdx_quote(&quote)
        .unwrap()
        .body
        .report_data
        .to_vec();
    let bundle = crate::types::NvidiaGpuEvidenceBundle {
        devices: vec![crate::types::NvidiaGpuDeviceEvidence {
            arch: crate::types::NvidiaGpuArch::Hopper,
            uuid: "GPU-0".into(),
            evidence_b64: String::new(),
            cert_chain_b64: String::new(),
        }],
        binding: Default::default(),
    };
    let jwks = read("collateral/2026-10-14/nras_jwks.json");
    let set: serde_json::Value = serde_json::from_slice(&jwks).unwrap();
    let kid = set["keys"][0]["kid"].as_str().unwrap();
    let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"ES384","kid":"{kid}"}}"#));
    let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{}}}"#, NOW - 61));
    let token = format!("{header}.{claims}.{}", URL_SAFE_NO_PAD.encode([0u8; 96]));
    let live = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{}}}"#, NOW + 120));
    let overall = format!("{header}.{live}.{}", URL_SAFE_NO_PAD.encode([0u8; 96]));
    let answer = serde_json::json!([["JWT", overall], { "GPU-0": token }]);
    let nonce = hex::encode(crate::platforms::nvidia_gpu::gpu_nonce(
        &report_data,
        &bundle.binding,
    ));
    let nras = crate::platforms::nvidia_gpu::provider::NRAS_GPU_URL;
    let jwks_url = crate::platforms::nvidia_gpu::jwks_url_for_endpoint(nras).unwrap();
    let mut envelope: crate::AttestationEvidence =
        serde_json::from_slice(&attached(&tdx()).await).unwrap();
    envelope.nvidia_gpu = Some(bundle);
    let mut held = envelope.held_collateral().unwrap();
    held.push((
        format!("{nras}#arch=HOPPER&nonce={nonce}"),
        serde_json::to_vec(&answer).unwrap(),
        None,
    ));
    held.push((jwks_url, jwks, None));
    envelope.attach(held);
    let envelope = serde_json::to_vec(&envelope).unwrap();
    let policies = Policies {
        gpu: Some(crate::NvidiaGpuParams {
            user_nonce: Some(report_data.clone()),
            ..Default::default()
        }),
        ..Policies::all().with_report_data(&report_data)
    };
    // NRAS is asked again, which a verifier without network cannot do.
    let err = roots_only(NOW)
        .verify(&envelope, &policies)
        .await
        .unwrap_err();
    assert!(err.is_retryable(), "{err}");
    // Before its exp the same answer is used (and its forged signature refused).
    let err = roots_only(NOW - 2)
        .verify(&envelope, &policies)
        .await
        .unwrap_err();
    assert!(matches!(err, AttestationError::JwsVerification(_)), "{err}");
}

#[tokio::test]
async fn excessive_attached_collateral_entries_are_refused() {
    let mut envelope: crate::AttestationEvidence = serde_json::from_slice(&tdx()).unwrap();
    envelope.collateral = (0..=crate::types::MAX_ATTACHED_COLLATERAL)
        .map(|i| crate::AttachedCollateral {
            url: format!("https://example.invalid/{i}"),
            body: Vec::new(),
            issuer_chain: None,
        })
        .collect();
    assert!(matches!(
        envelope.held_collateral(),
        Err(AttestationError::EvidenceDeserialize(_))
    ));
    let raw = serde_json::to_vec(&envelope).unwrap();
    let err = roots_only(NOW)
        .verify(&raw, &Policies::all())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::EvidenceDeserialize(_)),
        "{err}"
    );
}

#[tokio::test]
async fn duplicate_attached_collateral_urls_are_refused() {
    let mut envelope: crate::AttestationEvidence =
        serde_json::from_slice(&attached(&tdx()).await).unwrap();
    let valid_first = envelope.collateral[0].clone();
    let mut poisoned = valid_first.clone();
    poisoned.body = b"corrupted".to_vec();
    envelope.collateral.insert(0, poisoned);

    assert!(matches!(
        envelope.held_collateral(),
        Err(AttestationError::EvidenceDeserialize(_))
    ));
    let raw = serde_json::to_vec(&envelope).unwrap();
    let err = roots_only(NOW)
        .verify(&raw, &Policies::all())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::EvidenceDeserialize(ref msg) if !msg.contains(&valid_first.url)),
        "{err}"
    );
}

#[tokio::test]
async fn carried_issuer_chain_amplification_beyond_evidence_limit_is_refused() {
    let mut envelope: crate::AttestationEvidence = serde_json::from_slice(&tdx()).unwrap();
    let chain_len = 512 * 1024;
    let count = crate::MAX_EVIDENCE_SIZE / chain_len + 1;
    envelope.collateral.push(crate::AttachedCollateral {
        url: "https://example.invalid/0".into(),
        body: Vec::new(),
        issuer_chain: Some("A".repeat(chain_len)),
    });
    for i in 1..count {
        envelope.collateral.push(crate::AttachedCollateral {
            url: format!("https://example.invalid/{i}"),
            body: Vec::new(),
            issuer_chain: None,
        });
    }
    assert!(matches!(
        envelope.held_collateral(),
        Err(AttestationError::EvidenceTooLarge { .. })
    ));
    let raw = serde_json::to_vec(&envelope).unwrap();
    assert!(raw.len() < crate::MAX_EVIDENCE_SIZE);
    let err = roots_only(NOW)
        .verify(&raw, &Policies::all())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::EvidenceTooLarge { .. }),
        "{err}"
    );
    let disallowed = roots_only(NOW)
        .verify(&raw, &Policies::default())
        .await
        .unwrap_err();
    assert!(
        matches!(disallowed, AttestationError::PlatformNotAllowed(_)),
        "{disallowed}"
    );
    #[cfg(feature = "nvidia-gpu")]
    {
        let gpu_required = Policies {
            gpu: Some(crate::NvidiaGpuParams {
                required: true,
                ..Default::default()
            }),
            ..Policies::all()
        };
        let missing_gpu = roots_only(NOW)
            .verify(&raw, &gpu_required)
            .await
            .unwrap_err();
        assert!(
            matches!(missing_gpu, AttestationError::NvidiaGpuRequired),
            "{missing_gpu}"
        );
    }
}

/// The FMSPC of the platform that made the TDX quote.
const TDX_FMSPC: Fmspc = [0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00];

fn tdx_pieces() -> [String; 4] {
    ["pck-crl", "qe-identity", "root-crl", "tcb-info"].map(String::from)
}

fn snp_pieces() -> [String; 2] {
    ["amd-crl", "vcek"].map(String::from)
}

fn genoa_crl_url() -> String {
    testing::amd_crl(ProcessorGeneration::Genoa).0
}

fn attached_body(with: &[u8], url: &str) -> Vec<u8> {
    let envelope: AttestationEvidence = serde_json::from_slice(with).unwrap();
    let piece = envelope.collateral.into_iter().find(|c| c.url == url);
    piece.unwrap().body
}

/// `with` without its attached piece at `url`.
fn without_attached(with: &[u8], url: &str) -> Vec<u8> {
    let mut envelope: AttestationEvidence = serde_json::from_slice(with).unwrap();
    envelope.collateral.retain(|c| c.url != url);
    serde_json::to_vec(&envelope).unwrap()
}

/// thisUpdate and nextUpdate of a DER CRL, read without verifying it.
fn crl_window(der: &[u8]) -> (i64, i64) {
    let (_, crl) = CertificateRevocationList::from_der(der).unwrap();
    let next_update = crl.next_update().unwrap();
    (crl.last_update().timestamp(), next_update.timestamp())
}

/// notBefore and notAfter of a DER certificate, read without verifying it.
fn validity_period(der: &[u8]) -> (i64, i64) {
    let (_, cert) = X509Certificate::from_der(der).unwrap();
    let validity = cert.validity();
    (
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    )
}

/// issueDate of Intel's signed TCB Info, read without verifying it.
fn tcb_info_issue_date(json: &[u8]) -> i64 {
    let body: serde_json::Value = serde_json::from_slice(json).unwrap();
    let issued = body["tcbInfo"]["issueDate"].as_str().unwrap();
    chrono::DateTime::parse_from_rfc3339(issued)
        .unwrap()
        .timestamp()
}

/// The kind a `CollateralOutsideValidity` refusal names.
fn kind_outside(result: crate::Result<Verified>) -> String {
    match result {
        Err(AttestationError::CollateralOutsideValidity { collateral }) => collateral,
        other => panic!("not refused for validity: {:?}", other.map(|_| ())),
    }
}

/// The sorted kinds of the pieces a passing verdict used.
fn used_kinds(result: crate::Result<Verified>) -> Vec<String> {
    let verified = result.unwrap();
    let mut kinds: Vec<String> = verified
        .collateral
        .iter()
        .map(|c| c.kind().into())
        .collect();
    kinds.sort();
    kinds
}

fn policy_failures(result: crate::Result<Verified>) -> Vec<String> {
    match result {
        Err(AttestationError::PolicyRejected { failures, .. }) => failures,
        other => panic!("not a policy rejection: {:?}", other.map(|_| ())),
    }
}

fn is_final_certificate_refusal(error: &AttestationError) -> bool {
    matches!(error, AttestationError::CertChainError(_)) && !error.is_retryable()
}

// The PCK CRL at its nextUpdate and a second later are the instants of
// test-vectors/hardware.json cases tdx-last and tdx-after in
// github.com/confidential-dot-ai/attestation-spec@1d476b6e.
#[tokio::test]
async fn tdx_holds_from_tcb_info_issue_through_pck_crl_next_update() {
    let with = attached(&tdx()).await;
    let from = tcb_info_issue_date(&attached_body(&with, &TcbInfo::url(&TDX_FMSPC)));
    let (_, to) = crl_window(&attached_body(&with, &PckCrl::url(&PckCa::Platform)));
    let policies = Policies::all();
    let at = |t| verify_attached_current(&with, &policies, t);
    assert_eq!(kind_outside(at(from - 1).await), "tcb-info");
    assert_eq!(used_kinds(at(from).await), tdx_pieces());
    assert_eq!(used_kinds(at(to).await), tdx_pieces());
    let after = at(to + 1).await;
    let message = "collateral pck-crl is outside its validity window at the evaluation time";
    assert_eq!(after.as_ref().unwrap_err().to_string(), message);
    assert_eq!(kind_outside(after), "pck-crl");
}

/// `with` without its attached collateral, and that collateral as held responses.
fn detached(with: &[u8]) -> (Vec<u8>, Vec<HeldResponse>) {
    let mut envelope: AttestationEvidence = serde_json::from_slice(with).unwrap();
    let held = envelope.held_collateral().unwrap();
    envelope.collateral.clear();
    (serde_json::to_vec(&envelope).unwrap(), held)
}

async fn verify_current_at(bare: &[u8], held: &[HeldResponse], t: i64) -> crate::Result<Verified> {
    let context = Context::held(held.to_vec()).at(t).unwrap();
    Verifier::new(context)
        .verify_current(bare, &Policies::all())
        .await
}

#[tokio::test]
async fn verify_current_gives_held_tdx_collateral_no_grace() {
    let with = attached(&tdx()).await;
    let (bare, held) = detached(&with);
    let from = tcb_info_issue_date(&attached_body(&with, &TcbInfo::url(&TDX_FMSPC)));
    let (_, to) = crl_window(&attached_body(&with, &PckCrl::url(&PckCa::Platform)));
    let at = |t| verify_current_at(&bare, &held, t);
    assert_eq!(kind_outside(at(from - 1).await), "tcb-info");
    assert_eq!(used_kinds(at(to).await), tdx_pieces());
    assert_eq!(kind_outside(at(to + 1).await), "pck-crl");
}

#[tokio::test]
async fn snp_holds_from_amd_crl_this_update_through_its_next_update() {
    let with = attached(&snp()).await;
    let (from, to) = crl_window(&attached_body(&with, &genoa_crl_url()));
    let policies = Policies::all();
    let at = |t| verify_attached_current(&with, &policies, t);
    assert_eq!(kind_outside(at(from - 1).await), "amd-crl");
    assert_eq!(used_kinds(at(from).await), snp_pieces());
    assert_eq!(used_kinds(at(to).await), snp_pieces());
    assert_eq!(kind_outside(at(to + 1).await), "amd-crl");
}

#[tokio::test]
async fn verify_still_passes_a_pck_crl_a_second_past_next_update_as_stale() {
    let with = attached(&tdx()).await;
    let (_, to) = crl_window(&attached_body(&with, &PckCrl::url(&PckCa::Platform)));
    let verified = roots_only(to + 1)
        .verify(&with, &Policies::all())
        .await
        .unwrap();
    assert!(piece(&verified, "pck-crl").stale);
}

#[tokio::test]
async fn an_expired_pck_crl_or_qe_identity_alone_is_outside_validity() {
    let policies = Policies::all();
    let pck_crl = tdx_with_pck_crl("pck_crl_platform_2026-03-16_expired.der").await;
    let result = verify_attached_current(&pck_crl, &policies, NOW).await;
    assert_eq!(kind_outside(result), "pck-crl");
    let qe = tdx_with_qe_identity("td_qe_identity_2026-03-16_eval18_expired.json").await;
    let result = verify_attached_current(&qe, &policies, NOW).await;
    assert_eq!(kind_outside(result), "qe-identity");
}

/// The VCEK carried in `evidence_json`, DER.
fn inline_vcek(evidence_json: &[u8]) -> Vec<u8> {
    let envelope: serde_json::Value = serde_json::from_slice(evidence_json).unwrap();
    let vcek = envelope["evidence"]["cert_chain"]["vcek"].as_str().unwrap();
    BASE64.decode(vcek).unwrap()
}

// Instants of attestation-spec@1d476b6e hardware.json snp-before, snp-first, snp-last, snp-after.
#[tokio::test]
async fn a_vcek_outside_its_validity_attached_or_inline_is_expired_vcek_collateral() {
    let inline = read("snp/live-evidence-genoa.json");
    let inline_vcek = inline_vcek(&inline);
    for (evidence, vcek) in [
        (snp(), read("snp/live-vcek-genoa.der")),
        (inline, inline_vcek),
    ] {
        let with = attached(&evidence).await;
        let (not_before, not_after) = validity_period(&vcek);
        for vcek_edge in [not_before, not_after] {
            let result = verify_attached_current(&with, &Policies::all(), vcek_edge).await;
            assert_eq!(kind_outside(result), "amd-crl");
        }
        for t in [not_before - 1, not_after + 1] {
            let result = verify_attached_current(&with, &Policies::all(), t).await;
            assert!(!result.as_ref().unwrap_err().is_retryable());
            assert_eq!(kind_outside(result), "vcek");
            let result = roots_only(t).verify(&with, &Policies::all()).await;
            assert_eq!(kind_outside(result), "vcek");
        }
    }
}

/// Genuine Genoa evidence is refused outside its bundled ASK or ARK validity.
#[tokio::test]
async fn bundled_amd_issuers_outside_their_validity_are_a_final_refusal() {
    let genoa = ProcessorGeneration::Genoa;
    let (ask_from, _) = validity_period(certs::get_ask(genoa));
    let (_, ark_to) = validity_period(certs::get_ark(genoa));
    for evidence in [snp(), read("snp/live-evidence-genoa.json")] {
        let with = attached(&evidence).await;
        for (t, named) in [(ask_from - 1, "SEV-Genoa"), (ark_to + 1, "ARK-Genoa")] {
            let refused = verify_attached_current(&with, &Policies::all(), t).await;
            let refused = refused.unwrap_err();
            assert!(is_final_certificate_refusal(&refused), "at {t}");
            let text = refused.to_string();
            assert!(text.contains(&format!("certificate {named} is")), "{text}");
        }
    }
}

#[tokio::test]
async fn an_attached_vcek_outside_its_validity_is_unavailable_to_a_strict_offline_verify() {
    let with = attached(&snp()).await;
    let (not_before, _) = validity_period(&read("snp/live-vcek-genoa.der"));
    let result = roots_only(not_before - 1)
        .verify_offline(&with, &Policies::all(), false)
        .await;
    assert!(matches!(
        result,
        Err(AttestationError::CollateralUnavailable { .. })
    ));
}

#[tokio::test]
async fn collateral_the_evidence_does_not_carry_is_a_final_refusal() {
    let tdx_without_root_crl = without_attached(&attached(&tdx()).await, &RootCrl::url(&()));
    let snp_without_crl = without_attached(&attached(&snp()).await, &genoa_crl_url());
    for evidence in [tdx(), tdx_without_root_crl, snp(), snp_without_crl] {
        let result = verify_attached_current(&evidence, &Policies::all(), NOW).await;
        assert!(is_final_certificate_refusal(&result.unwrap_err()));
    }
}

#[tokio::test]
async fn a_duplicate_attached_url_is_malformed_evidence() {
    for evidence in [tdx(), snp()] {
        let mut envelope: AttestationEvidence =
            serde_json::from_slice(&attached(&evidence).await).unwrap();
        envelope.collateral.push(envelope.collateral[0].clone());
        let raw = serde_json::to_vec(&envelope).unwrap();
        let result = verify_attached_current(&raw, &Policies::all(), NOW).await;
        assert!(matches!(
            result,
            Err(AttestationError::EvidenceDeserialize(_))
        ));
    }
}

#[tokio::test]
async fn a_tdx_report_data_pin_holds_or_breaks_as_in_verify() {
    let with = attached(&tdx()).await;
    let quote = read("tdx_quote_00a06d080000.dat");
    let parsed = crate::platforms::tdx::verify::parse_tdx_quote(&quote).unwrap();
    let pinned = Policies::all().with_report_data(&parsed.body.report_data);
    assert!(verify_attached_current(&with, &pinned, NOW).await.is_ok());

    let wrong = Policies::all().with_report_data(&[7; 64]);
    let failures = policy_failures(verify_attached_current(&with, &wrong, NOW).await);
    assert_eq!(failures, ["report_data_match"]);
    assert_eq!(
        failures,
        policy_failures(roots_only(NOW).verify(&with, &wrong).await)
    );
}

fn launch_digest_pin(digest: [u8; 48]) -> Policies {
    Policies {
        snp: Some(SnpParams {
            launch_digest: Some(vec![digest]),
            ..Default::default()
        }),
        ..Policies::all()
    }
}

#[tokio::test]
async fn an_snp_launch_digest_pin_holds_or_breaks_as_in_verify() {
    let with = attached(&snp()).await;
    let envelope: serde_json::Value = serde_json::from_slice(&with).unwrap();
    let report = BASE64
        .decode(envelope["evidence"]["attestation_report"].as_str().unwrap())
        .unwrap();
    let measurement = crate::platforms::snp::verify::parse_report(&report)
        .unwrap()
        .measurement;
    let pinned = launch_digest_pin(measurement);
    assert!(verify_attached_current(&with, &pinned, NOW).await.is_ok());

    let wrong = launch_digest_pin([0; 48]);
    let failures = policy_failures(verify_attached_current(&with, &wrong, NOW).await);
    assert_eq!(failures, ["launch_digest_match"]);
    assert_eq!(
        failures,
        policy_failures(roots_only(NOW).verify(&with, &wrong).await)
    );
}

fn crl_ok(verified: &Verified) -> Option<bool> {
    match &verified.platform {
        PlatformResult::Tdx(result) => result.crl_ok,
        PlatformResult::Snp(result) => result.crl_ok,
        _ => None,
    }
}

#[tokio::test]
async fn version_floors_and_revocation_still_apply() {
    let snp = attached(&snp()).await;
    let raised = Policies {
        floors: VersionFloors {
            amd_crl_genoa: 99,
            ..Default::default()
        },
        ..Policies::all()
    };
    let failures = policy_failures(verify_attached_current(&snp, &raised, NOW).await);
    assert_eq!(failures, ["collateral amd-crl genoa"]);
    assert_eq!(
        failures,
        policy_failures(roots_only(NOW).verify(&snp, &raised).await)
    );
    for with in [snp, attached(&tdx()).await] {
        let verified = verify_attached_current(&with, &Policies::all(), NOW).await;
        assert_eq!(crl_ok(&verified.unwrap()), Some(true));
    }
}

/// [`Policies::all`] admitting GPU evidence where this build verifies it.
fn policies_admitting_gpu() -> Policies {
    Policies {
        #[cfg(feature = "nvidia-gpu")]
        gpu: Some(crate::NvidiaGpuParams::default()),
        ..Policies::all()
    }
}

/// `tdx_envelope` carrying a GPU bundle without devices.
fn tdx_with_gpu_bundle(tdx_envelope: &[u8]) -> Vec<u8> {
    let mut envelope: serde_json::Value = serde_json::from_slice(tdx_envelope).unwrap();
    envelope["nvidia_gpu"] = serde_json::json!({ "devices": [], "binding": { "kind": "concat" } });
    serde_json::to_vec(&envelope).unwrap()
}

#[tokio::test]
async fn only_bare_tdx_or_snp_evidence_without_gpu_evidence_is_allowed() {
    let gcp = attached(&gcp_tdx()).await;
    let gpu = tdx_with_gpu_bundle(&attached(&tdx()).await);
    for (evidence, refused) in [(gcp, "gcp-tdx"), (gpu, "nvidia-gpu")] {
        let result = verify_attached_current(&evidence, &policies_admitting_gpu(), NOW).await;
        assert!(matches!(
            result,
            Err(AttestationError::PlatformNotAllowed(ref platform)) if platform == refused
        ));
    }
}

#[tokio::test]
async fn a_tcb_info_with_a_forged_next_update_fails_its_signature() {
    let with = attached(&tdx()).await;
    let (_, pck_crl_end) = crl_window(&attached_body(&with, &PckCrl::url(&PckCa::Platform)));
    let url = TcbInfo::url(&TDX_FMSPC);
    let mut envelope: AttestationEvidence = serde_json::from_slice(&with).unwrap();
    let tcb_info = envelope
        .collateral
        .iter_mut()
        .find(|c| c.url == url)
        .unwrap();
    let json = String::from_utf8(tcb_info.body.clone()).unwrap();
    assert!(json.contains(r#""nextUpdate":""#));
    let forged = r#""nextUpdate":"2099-01-01T00:00:00Z","replaced":""#;
    tcb_info.body = json.replacen(r#""nextUpdate":""#, forged, 1).into_bytes();
    let raw = serde_json::to_vec(&envelope).unwrap();
    for t in [NOW, pck_crl_end + 1] {
        let result = verify_attached_current(&raw, &Policies::all(), t).await;
        assert!(matches!(result, Err(AttestationError::CertChainError(_))));
    }
}

/// `with` with one more attached piece, given as JSON.
fn with_extra_attachment(with: &[u8], piece: serde_json::Value) -> Vec<u8> {
    let mut envelope: serde_json::Value = serde_json::from_slice(with).unwrap();
    envelope["collateral"].as_array_mut().unwrap().push(piece);
    serde_json::to_vec(&envelope).unwrap()
}

#[tokio::test]
async fn an_unknown_attachment_is_treated_as_verify_treats_it() {
    let unknown_url = serde_json::json!({ "url": "https://example.invalid/x", "body": "" });
    let unknown_field =
        serde_json::json!({ "url": "https://example.invalid/y", "body": "", "x": 1 });
    for evidence in [tdx(), snp()] {
        let with = attached(&evidence).await;
        let unused = with_extra_attachment(&with, unknown_url.clone());
        assert!(verify_attached_current(&unused, &Policies::all(), NOW)
            .await
            .is_ok());
        assert!(roots_only(NOW)
            .verify(&unused, &Policies::all())
            .await
            .is_ok());
        let malformed = with_extra_attachment(&with, unknown_field.clone());
        let result = verify_attached_current(&malformed, &Policies::all(), NOW).await;
        assert!(matches!(
            result,
            Err(AttestationError::EvidenceDeserialize(_))
        ));
    }
}
