//! The TDX RTMR[3] vector from real hardware, shared byte for byte with
//! attestation-go (`runtimemeasure/testdata/tdx-rtmr3-hw`). The guest seeded
//! RTMR[3] from `anchor.pem`, measured the four `digests.txt` through Go's
//! journal, took the quote, then measured a fifth: `journal.txt` runs one
//! ahead. `manifest.json` documents every file.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

use super::*;
use crate::platform::Verified;
use crate::{AttestationError, Context, Policies, TdxParams, Verifier};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/tdx-rtmr3-hw/");

/// 2026-12-04T09:15:19Z, the capture time; the collateral is current then.
const CAPTURED: i64 = 1_796_375_719;

/// RTMR[3] in the quote: `from_digests_seeded(seed(anchor), digests.txt)`.
const EXPECTED_RTMR3: &str = "7026a45a1a338edb2fdcb89baefa136bc60707d5b8088332308110b56afcaa13211079090fc49fd762359b0c4f932852";

fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{file}")).unwrap()
}

fn lines(file: &str) -> Vec<String> {
    String::from_utf8(read(file))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A verifier offline at the capture time, with the collateral recorded then
/// as the cache, and `params` pinned to the quote's nonce.
fn verifier(params: TdxParams) -> (Verifier, Policies) {
    let ctx = Context::offline()
        .with_cache_dir(format!("{DIR}collateral/rs-cache/attestation"))
        .at(CAPTURED)
        .unwrap();
    let policies = Policies {
        tdx: Some(TdxParams {
            report_data: Some(read("nonce.bin")),
            accepted_tcb_statuses: vec![crate::TdxTcbStatus::UpToDate],
            ..params
        }),
        ..Default::default()
    };
    (Verifier::new(ctx), policies)
}

async fn verify(evidence: &[u8], params: TdxParams) -> crate::Result<Verified> {
    let (verifier, policies) = verifier(params);
    verifier.verify(evidence, &policies).await
}

async fn evaluate(evidence: &[u8], params: TdxParams) -> crate::Result<Verified> {
    let (verifier, policies) = verifier(params);
    verifier.evaluate(evidence, &policies).await
}

/// The rules `verify` refused the evidence for.
async fn rejected(evidence: &[u8], params: TdxParams) -> Vec<String> {
    match verify(evidence, params).await {
        Err(AttestationError::PolicyRejected { failures, .. }) => failures,
        other => panic!("want PolicyRejected, got {other:?}"),
    }
}

#[test]
fn the_vector_is_self_consistent() {
    let captured = String::from_utf8(read("capture-time.txt")).unwrap();
    let at = chrono::DateTime::parse_from_rfc3339(captured.trim()).unwrap();
    assert_eq!(at.timestamp(), CAPTURED);
    let digests = lines("digests.txt");
    let journal = lines("journal.txt");
    assert_eq!((digests.len(), journal.len()), (4, 5));
    assert_eq!(journal[..4], digests[..]);
    assert_eq!(
        hex::encode(from_digests_seeded(&seed(&read("anchor.pem")), &digests)),
        EXPECTED_RTMR3
    );
    let parsed = parse_journal(&read("journal.txt")).unwrap();
    assert_eq!((parsed.digests, parsed.skipped.len()), (journal, 0));
}

#[tokio::test]
async fn the_quote_verifies_and_binds_its_anchor_and_four_workloads() {
    let verified = verify(&read("evidence.json"), TdxParams::default())
        .await
        .unwrap();
    assert!(verified.passed());
    let result = &verified;
    assert_eq!(
        result.platform.claims().platform_data["rtmr_3"],
        EXPECTED_RTMR3
    );

    let anchor = read("anchor.pem");
    let digests = lines("digests.txt");
    let journal = lines("journal.txt");
    verify_binding(result, &anchor, &digests).unwrap();
    assert_eq!(
        binding(result).unwrap(),
        hex::decode(EXPECTED_RTMR3).unwrap()
    );
    let as_quoted: Vec<Extension> = digests
        .iter()
        .map(|d| Extension::workload(d).unwrap())
        .collect();
    assert_eq!(
        TdxRtmr3.binding(result).unwrap(),
        TdxRtmr3.expect(Some(&anchor), &as_quoted).unwrap()
    );
    assert!(matches!(
        SnpHostData.binding(result),
        Err(Error::Invalid(_))
    ));
    #[cfg(feature = "snp")]
    assert!(matches!(SnpKmr.binding(result), Err(Error::NoRegister(_))));

    // The journal ran one extend past the quote: only its prefix is proven.
    assert!(matches!(
        verify_binding(result, &anchor, &journal),
        Err(Error::Mismatch(_))
    ));
    assert_eq!(match_binding_prefix(result, &anchor, &journal).unwrap(), 4);
    let digest = launch_file_digest(Family::Tdx, &anchor).unwrap();
    assert_eq!(
        match_launch_file_digest_prefix(result, &digest, &journal).unwrap(),
        4
    );

    let none: &[String] = &[];
    let wrong_anchor = b"-----BEGIN PUBLIC KEY-----\nother\n-----END PUBLIC KEY-----\n";
    assert!(verify_binding(result, wrong_anchor, &digests).is_err());
    assert!(match_binding_prefix(result, wrong_anchor, &journal).is_err());
    assert!(verify_binding(result, &anchor, none).is_err());
    assert!(match_binding_prefix(result, &anchor, none).is_err());
}

/// A genuine quote that failed its policy proves nothing about RTMR[3].
#[tokio::test]
async fn a_result_that_did_not_pass_binds_nothing() {
    let wrong_mrtd = || TdxParams {
        mrtd: Some(vec![[0; SIZE]]),
        ..Default::default()
    };
    let evidence = read("evidence.json");
    assert_eq!(rejected(&evidence, wrong_mrtd()).await, ["mrtd_match"]);
    let verified = evaluate(&evidence, wrong_mrtd()).await.unwrap();
    assert!(!verified.passed());
    let result = &verified;
    let anchor = read("anchor.pem");
    let digests = lines("digests.txt");
    let none: &[String] = &[];
    let digest = launch_file_digest(Family::Tdx, &anchor).unwrap();
    for got in [
        binding(result).map(|_| 0),
        verify_binding(result, &anchor, &digests).map(|_| 0),
        match_binding_prefix(result, &anchor, none),
        match_launch_file_digest_prefix(result, &digest, none),
        TdxRtmr3.binding(result).map(|_| 0),
    ] {
        assert!(matches!(got, Err(Error::NotPassed)), "{got:?}");
    }

    // Collateral past its grace period fails the verdict, not the platform rules.
    let mut stale = verify(&read("evidence.json"), TdxParams::default())
        .await
        .unwrap();
    assert!(stale.passed());
    stale.collateral[0].current = false;
    stale.collateral[0].stale = false;
    assert!(stale.platform.passed() && !stale.passed());
    assert!(matches!(
        verify_binding(&stale, &anchor, &digests),
        Err(Error::NotPassed)
    ));
}

#[tokio::test]
async fn the_rtmr3_binding_pin_is_a_rule() {
    let anchor = read("anchor.pem");
    let pin = |anchor: &[u8], extends: Vec<String>| TdxParams {
        rtmr3_binding: Some(BindingPin {
            anchor: Some(anchor.to_vec()),
            extends,
            ..Default::default()
        }),
        ..Default::default()
    };
    let by_digest = TdxParams {
        rtmr3_binding: Some(BindingPin {
            anchor_digest: Some(launch_file_digest(Family::Tdx, &anchor).unwrap()),
            extends: lines("digests.txt"),
            ..Default::default()
        }),
        ..Default::default()
    };
    let cases = [
        (
            "anchor and quoted digests",
            pin(&anchor, lines("digests.txt")),
            true,
        ),
        ("anchor digest and quoted digests", by_digest, true),
        (
            "the journal, one ahead",
            pin(&anchor, lines("journal.txt")),
            false,
        ),
        ("no workloads", pin(&anchor, vec![]), false),
        (
            "wrong anchor",
            pin(b"wrong anchor\n", lines("digests.txt")),
            false,
        ),
    ];
    let evidence = read("evidence.json");
    for (name, params, want) in cases {
        let verified = evaluate(&evidence, params.clone()).await.unwrap();
        let json = serde_json::to_value(&verified).unwrap();
        assert_eq!(json["platform"], "tdx", "{name}");
        assert_eq!(json["rtmr3_binding_match"], want, "{name}");
        assert_eq!(verified.passed(), want, "{name}");
        if want {
            assert!(verify(&evidence, params).await.unwrap().passed(), "{name}");
        } else {
            assert_eq!(
                rejected(&evidence, params).await,
                ["rtmr3_binding_match"],
                "{name}"
            );
        }
    }
}

/// The CCEL replays to the quoted RTMR[0..2]. It never logs the runtime
/// extends, so its RTMR[3] is not the quoted one.
#[test]
fn the_event_log_replays_to_the_quoted_boot_registers() {
    use crate::platforms::tdx::{ccel, verify::parse_tdx_quote};
    let envelope: serde_json::Value = serde_json::from_slice(&read("evidence.json")).unwrap();
    let ccel_data = read("ccel/data_CCEL");
    assert_eq!(
        envelope["evidence"]["cc_eventlog"],
        BASE64.encode(&ccel_data)
    );
    let body = parse_tdx_quote(&read("quote.bin")).unwrap().body;
    let replayed = ccel::replay_rtmrs(&ccel::parse_ccel(&ccel_data).unwrap());
    assert_eq!(replayed[..3], [body.rtmr_0, body.rtmr_1, body.rtmr_2]);
    assert_ne!(replayed[3], body.rtmr_3);
    assert_eq!(hex::encode(body.rtmr_3), EXPECTED_RTMR3);
}

/// RTMR[0..2] replay from the CCEL is what passing proves; a log that does
/// not replay to the quote is not genuine.
#[tokio::test]
async fn a_tampered_event_log_is_refused() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&read("evidence.json")).unwrap();
    let mut ccel = read("ccel/data_CCEL");
    // The first crypto-agile event follows the 32-byte Spec ID header and its
    // data; its SHA-384 digest starts 14 bytes in.
    let header = 32 + u32::from_le_bytes(ccel[28..32].try_into().unwrap()) as usize;
    assert_eq!(ccel[header + 12..header + 14], [0x0c, 0x00], "SHA-384");
    ccel[header + 14] ^= 1;
    envelope["evidence"]["cc_eventlog"] = BASE64.encode(&ccel).into();
    let err = verify(envelope.to_string().as_bytes(), TdxParams::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::EventlogIntegrityFailed(_)),
        "{err}"
    );
}
