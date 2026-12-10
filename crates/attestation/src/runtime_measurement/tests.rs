//! Vectors and reject cases ported from attestation-go `runtimemeasure`
//! (6b3b146: runtimemeasure_test.go, binding_test.go, launchfile_test.go,
//! journal_test.go, register_test.go), plus the real-hardware RTMR[3]
//! vector both libraries share.

use super::binding::{
    binding_from_digest, binding_of, expected_binding, match_prefix_of, verify_binding_of,
};
use super::*;
use crate::types::{Claims, TcbInfo};

const DIGEST_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The anchor behind Go's hardware-confirmed `Seed` vector, trailing newline
/// included.
const TEST_ANCHOR: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtO+wEJtA/q+o7spl3iXUdzT9pLY/
Ln7t8a7OvDkCwGUhGYtOC2MGQ08BTMRqi2Q306MP5Xh9TnKAf0I/5QOglA==
-----END PUBLIC KEY-----
";

const ANCHOR: &[u8] = b"anchor-bytes-v1\n";

fn d(byte: &str) -> String {
    format!("sha256:{}", byte.repeat(32))
}

fn tdx_claims(rtmr3: &[u8]) -> Claims {
    Claims {
        launch_digest: String::new(),
        report_data: vec![],
        signed_data: vec![],
        init_data: vec![0; SIZE],
        tcb: TcbInfo::Tdx { tcb_svn: vec![] },
        platform_data: serde_json::json!({ "rtmr_3": hex::encode(rtmr3) }),
    }
}

fn snp_claims(host_data: &[u8]) -> Claims {
    Claims {
        init_data: host_data.to_vec(),
        platform_data: serde_json::json!({}),
        ..tdx_claims(&[])
    }
}

/// A changed vector breaks the measurer and every verifier at once: treat a
/// failure as a breaking change to the attestation contract.
#[test]
fn convention_golden_vectors() {
    let cases: [(&str, [u8; SIZE], &str); 5] = [
        ("event(A)", event(DIGEST_A), "a3f24413601f0cebf6316f0e499927cbf4adae24d5421f94abdc135fa464bbbb2afb7075b075976eff5379cd25c3f8f2"),
        ("from_digests[A]", from_digests(&[DIGEST_A]), "c22e78b178c845f91bdc8f575cd3e3b058a7903892807f81129f878df35bdf6566bd18dbcc5dce9177963b1d0e2889f3"),
        ("from_digests[A,B]", from_digests(&[DIGEST_A, DIGEST_B]), "6e06070a4178ba9617ce1598f0e749a05c2e0b9c59e74236265f04d505348e203204ff3a7f920009b87ab272b34c3146"),
        // Hardware-confirmed: RTMR[3] read back from a TD launched with this anchor.
        ("seed(TEST_ANCHOR)", seed(TEST_ANCHOR.as_bytes()), "a9b91d920971de864899fb5925c4b5230bf88750dd59866d8d34aeb975e86761ea7488ade961908d9595b6202c9e6470"),
        ("from_digests_seeded(seed(TEST_ANCHOR),[A,B])", from_digests_seeded(&seed(TEST_ANCHOR.as_bytes()), &[DIGEST_A, DIGEST_B]), "ed90ff0e91dd3dd4304808ca32436d0cd6db768381ca0c7e20b1ff375b3e15d8515f3ca97009d73a253a4266386c6a14"),
    ];
    for (name, got, want) in cases {
        assert_eq!(hex::encode(got), want, "{name}");
    }
}

#[test]
fn seed_matches_hardware() {
    let anchor_digest: [u8; SIZE] = hex::decode("0c06aa4f364e480ece13c58b1585dab43d7222fa331ccc9ff05ea18fdd39a4d9d75e87d711ac6aeda2782c2e339de7c1").unwrap().try_into().unwrap();
    assert_eq!(
        hex::encode(extend(&ZERO, &anchor_digest)),
        "db479dfe6333f8d3a2761494b6004bc4332688c6d5b72577b48ecfc0409e4cb53988dcd26b89ec605a81b00e7f0e0863"
    );
}

#[test]
fn folds_compose() {
    let none: [&str; 0] = [];
    assert_eq!(from_digests(&none), ZERO);
    assert_eq!(
        extend(&extend(&ZERO, &event(DIGEST_A)), &event(DIGEST_B)),
        from_digests(&[DIGEST_A, DIGEST_B])
    );
    let anchor = b"some anchor bytes\n";
    assert_eq!(seed(anchor), extend(&ZERO, &Sha384::digest(anchor).into()));
    assert_eq!(
        from_digests_seeded(&ZERO, &[DIGEST_A]),
        from_digests(&[DIGEST_A])
    );
    let seeded = from_digests_seeded(&seed(anchor), &[DIGEST_A]);
    assert_eq!(seeded, extend(&seed(anchor), &event(DIGEST_A)));
    assert_ne!(seeded, from_digests(&[DIGEST_A]));
}

#[test]
fn seed_and_host_data_are_byte_exact() {
    assert_ne!(seed(b"anchor bytes\n"), seed(b"anchor bytes"));
    assert_ne!(host_data(b"anchor bytes\n"), host_data(b"anchor bytes"));
    assert_eq!(
        hex::encode(host_data(
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
        )),
        "f61b347fbb8e6469f294c1faa146d37688e5c1c8a6b1b25653ee85ad10b7447a"
    );
}

#[test]
fn canonical_digest_accepts_only_pinned_lowercase_sha256() {
    let hex64 = "ab".repeat(32);
    let canonical = format!("sha256:{hex64}");
    let cases: Vec<(&str, String, Option<&str>)> = vec![
        ("bare canonical digest", canonical.clone(), Some(&canonical)),
        (
            "digest-pinned ref",
            format!("ghcr.io/acme/api@sha256:{hex64}"),
            Some(&canonical),
        ),
        (
            "digest-pinned ref with ignored tag",
            format!("ghcr.io/acme/api:v1@sha256:{hex64}"),
            Some(&canonical),
        ),
        ("tag ref", "ghcr.io/acme/api:v1".into(), None),
        ("floating tag", "nginx:latest".into(), None),
        ("bare name", "nginx".into(), None),
        (
            "uppercase hex",
            format!("sha256:{}", hex64.to_uppercase()),
            None,
        ),
        (
            "mixed-case hex in ref",
            format!("acme/api@sha256:AB{}", "ab".repeat(31)),
            None,
        ),
        ("too short", format!("sha256:{}", &hex64[..62]), None),
        ("too long", format!("sha256:{hex64}ab"), None),
        (
            "wrong algorithm",
            format!("sha512:{}", "ab".repeat(64)),
            None,
        ),
        (
            "wrong algorithm in ref",
            format!("acme/api@sha512:{}", "ab".repeat(64)),
            None,
        ),
        ("empty name before @", format!("@sha256:{hex64}"), None),
        ("non-hex chars", format!("sha256:{}", "zz".repeat(32)), None),
        (
            "multibyte chars",
            format!("sha256:{}é", "a".repeat(62)),
            None,
        ),
        ("empty", String::new(), None),
    ];
    for (name, reference, want) in cases {
        match want {
            Some(want) => assert_eq!(canonical_digest(&reference).unwrap(), want, "{name}"),
            None => assert!(
                matches!(canonical_digest(&reference), Err(Error::Invalid(_))),
                "{name}"
            ),
        }
    }
}

const LAUNCH_FILE: &[u8] = b"schemaVersion: c8s-worker/v1\n";

#[test]
fn launch_file_digest_is_the_anchor_fold() {
    let snp = launch_file_digest(Family::Snp, LAUNCH_FILE).unwrap();
    assert_eq!(snp, host_data(LAUNCH_FILE));
    let tdx: [u8; SIZE] = launch_file_digest(Family::Tdx, LAUNCH_FILE)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(extend(&ZERO, &tdx), seed(LAUNCH_FILE));
    for family in [Family::Snp, Family::Tdx] {
        assert!(launch_file_digest(family, &[]).is_err(), "{family}");
    }
}

#[test]
fn parse_launch_file_digest_refuses_what_binds_nothing() {
    let snp = hex::encode(launch_file_digest(Family::Snp, LAUNCH_FILE).unwrap());
    let tdx = hex::encode(launch_file_digest(Family::Tdx, LAUNCH_FILE).unwrap());
    let empty_snp = hex::encode(Sha256::digest([]));
    let empty_tdx = hex::encode(Sha384::digest([]));
    let cases: Vec<(&str, Family, String, bool)> = vec![
        ("snp", Family::Snp, snp.clone(), true),
        ("tdx", Family::Tdx, tdx.clone(), true),
        ("tdx width on snp", Family::Snp, tdx.clone(), false),
        ("snp width on tdx", Family::Tdx, snp.clone(), false),
        ("uppercase", Family::Snp, snp.to_uppercase(), false),
        ("0x prefix", Family::Snp, format!("0x{}", &snp[2..]), false),
        (
            "algorithm prefix",
            Family::Snp,
            format!("sha256:{snp}"),
            false,
        ),
        ("odd length", Family::Snp, snp[..63].into(), false),
        (
            "surrounding space",
            Family::Snp,
            format!(" {}", &snp[1..]),
            false,
        ),
        ("empty", Family::Snp, String::new(), false),
        ("all zero snp", Family::Snp, "0".repeat(64), false),
        ("all zero tdx", Family::Tdx, "0".repeat(96), false),
        ("empty file snp", Family::Snp, empty_snp, false),
        ("empty file tdx", Family::Tdx, empty_tdx, false),
    ];
    for (name, family, digest, ok) in cases {
        let got = parse_launch_file_digest(family, &digest);
        assert_eq!(got.is_ok(), ok, "{name}: {got:?}");
        if ok {
            assert_eq!(hex::encode(got.unwrap()), digest, "{name}");
        }
    }
}

#[test]
fn binding_reads_the_right_field() {
    let s = seed(ANCHOR);
    let h = host_data(ANCHOR);
    assert_eq!(binding_of(PlatformType::Tdx, &tdx_claims(&s)).unwrap(), s);
    assert_eq!(binding_of(PlatformType::Snp, &snp_claims(&h)).unwrap(), h);
    let cases: Vec<(&str, PlatformType, Claims)> = vec![
        // A TDX MRCONFIGID reaching the SNP arm is refused by width, never cut.
        (
            "48-byte HOSTDATA",
            PlatformType::Snp,
            snp_claims(&[0; SIZE]),
        ),
        ("short RTMR[3]", PlatformType::Tdx, tdx_claims(&[0; 47])),
        (
            "uppercase RTMR[3]",
            PlatformType::Tdx,
            Claims {
                platform_data: serde_json::json!({ "rtmr_3": "AB".repeat(SIZE) }),
                ..tdx_claims(&s)
            },
        ),
        ("no RTMR[3]", PlatformType::Tdx, snp_claims(&h)),
    ];
    for (name, platform, claims) in cases {
        assert!(
            matches!(binding_of(platform, &claims), Err(Error::Invalid(_))),
            "{name}"
        );
    }
    assert!(matches!(
        binding_of(PlatformType::Dstack, &tdx_claims(&s)),
        Err(Error::UnknownPlatform(_))
    ));
    // The Azure paravisor owns HOSTDATA, and the refusal says so.
    let az = binding_of(PlatformType::AzSnp, &snp_claims(&h)).unwrap_err();
    assert!(
        matches!(&az, Error::NoRegister(m) if m.contains("paravisor")),
        "{az}"
    );
}

// A guest that extended a raw reference instead of its digest must not bind,
// even when the register holds exactly that chain.
#[test]
fn verify_binding_refuses_non_canonical_digests() {
    let raw = ["nginx:latest".to_string()];
    let claims = tdx_claims(&from_digests_seeded(&seed(ANCHOR), &raw));
    let got = verify_binding_of(PlatformType::Tdx, &claims, ANCHOR, &raw);
    assert!(matches!(got, Err(Error::Invalid(_))), "{got:?}");
}

#[test]
fn verify_binding_resolves_the_family() {
    let digests = [d("ab")];
    let seeded = from_digests_seeded(&seed(ANCHOR), &digests);
    let bare = seed(ANCHOR);
    let h = host_data(ANCHOR);
    let none: &[String] = &[];
    let cases: Vec<(&str, PlatformType, Claims, &[String], bool)> = vec![
        (
            "tdx bare seed",
            PlatformType::Tdx,
            tdx_claims(&bare),
            none,
            true,
        ),
        (
            "tdx seeded chain",
            PlatformType::Tdx,
            tdx_claims(&seeded),
            &digests,
            true,
        ),
        (
            "tdx cloud overlay",
            PlatformType::AzTdx,
            tdx_claims(&bare),
            none,
            true,
        ),
        (
            "tdx chain where none expected",
            PlatformType::Tdx,
            tdx_claims(&seeded),
            none,
            false,
        ),
        (
            "tdx wrong key",
            PlatformType::Tdx,
            tdx_claims(&ZERO),
            none,
            false,
        ),
        (
            "snp hostdata",
            PlatformType::Snp,
            snp_claims(&h),
            none,
            true,
        ),
        (
            "snp cloud overlay",
            PlatformType::GcpSnp,
            snp_claims(&h),
            none,
            true,
        ),
        (
            "snp wrong key",
            PlatformType::Snp,
            snp_claims(&[0; HOST_DATA_SIZE]),
            none,
            false,
        ),
        (
            "snp with workload digests",
            PlatformType::Snp,
            snp_claims(&h),
            &digests,
            false,
        ),
        (
            "a truncated TDX seed as HOSTDATA",
            PlatformType::Snp,
            snp_claims(&bare[..HOST_DATA_SIZE]),
            none,
            false,
        ),
    ];
    for (name, platform, claims, workloads, ok) in cases {
        let got = verify_binding_of(platform, &claims, ANCHOR, workloads);
        assert_eq!(got.is_ok(), ok, "{name}: {got:?}");
    }
    let mismatch = verify_binding_of(PlatformType::Tdx, &tdx_claims(&ZERO), ANCHOR, none);
    assert!(matches!(&mismatch, Err(Error::Mismatch(m)) if m.contains("RTMR[3]")));
    let snp_with_digests = verify_binding_of(PlatformType::Snp, &snp_claims(&h), ANCHOR, &digests);
    assert!(matches!(snp_with_digests, Err(Error::NoRegister(_))));
}

/// An empty anchor hashes to a public constant: bound to nothing.
#[test]
fn an_empty_anchor_binds_nothing() {
    let none: &[String] = &[];
    let tdx = verify_binding_of(PlatformType::Tdx, &tdx_claims(&seed(&[])), &[], none);
    assert!(matches!(tdx, Err(Error::Invalid(_))), "{tdx:?}");
    let snp = verify_binding_of(PlatformType::Snp, &snp_claims(&host_data(&[])), &[], none);
    assert!(matches!(snp, Err(Error::Invalid(_))), "{snp:?}");
}

#[test]
fn lists_over_the_cap_are_refused_before_hashing() {
    let long = vec![DIGEST_A.to_string(); MAX_EXTENDS + 1];
    let claims = tdx_claims(&seed(ANCHOR));
    for got in [
        verify_binding_of(PlatformType::Tdx, &claims, ANCHOR, &long).map(|_| 0),
        match_prefix_of(PlatformType::Tdx, &claims, &long, |_| Ok(vec![])),
    ] {
        assert!(matches!(got, Err(Error::TooLarge { .. })), "{got:?}");
    }
}

fn match_prefix(platform: PlatformType, claims: &Claims, claimed: &[String]) -> Result<usize> {
    match_prefix_of(platform, claims, claimed, |p| {
        expected_binding::<&str>(p, ANCHOR, &[])
    })
}

#[test]
fn match_binding_prefix_finds_the_proven_prefix() {
    let claimed = vec![d("01"), d("02"), d("03")];
    let at = |k: usize| from_digests_seeded(&seed(ANCHOR), &claimed[..k]);
    let twice = from_digests_seeded(&seed(ANCHOR), &[&claimed[0], &claimed[0]]);
    let h = host_data(ANCHOR);
    let dup = vec![claimed[0].clone(), claimed[0].clone()];
    /// Name, platform, claims, claimed list, the proven prefix (`None`: an error).
    type Case = (
        &'static str,
        PlatformType,
        Claims,
        Vec<String>,
        Option<usize>,
    );
    let cases: Vec<Case> = vec![
        (
            "bare seed, no list",
            PlatformType::Tdx,
            tdx_claims(&at(0)),
            vec![],
            Some(0),
        ),
        (
            "bare seed, list ahead",
            PlatformType::Tdx,
            tdx_claims(&at(0)),
            claimed.clone(),
            Some(0),
        ),
        (
            "middle prefix",
            PlatformType::Tdx,
            tdx_claims(&at(2)),
            claimed.clone(),
            Some(2),
        ),
        (
            "whole list",
            PlatformType::AzTdx,
            tdx_claims(&at(3)),
            claimed.clone(),
            Some(3),
        ),
        (
            "extended, empty list",
            PlatformType::Tdx,
            tdx_claims(&at(1)),
            vec![],
            None,
        ),
        (
            "duplicate extended twice",
            PlatformType::Tdx,
            tdx_claims(&twice),
            dup.clone(),
            Some(2),
        ),
        (
            "duplicate extended once",
            PlatformType::Tdx,
            tdx_claims(&at(1)),
            dup,
            Some(1),
        ),
        (
            "extended past the list",
            PlatformType::Tdx,
            tdx_claims(&at(3)),
            claimed[..2].to_vec(),
            None,
        ),
        (
            "reordered list",
            PlatformType::Tdx,
            tdx_claims(&at(2)),
            vec![claimed[1].clone(), claimed[0].clone()],
            None,
        ),
        (
            "wrong anchor",
            PlatformType::Tdx,
            tdx_claims(&ZERO),
            claimed.clone(),
            None,
        ),
        (
            "non-canonical entry",
            PlatformType::Tdx,
            tdx_claims(&at(1)),
            vec![claimed[0].clone(), format!("img@{}", claimed[1])],
            None,
        ),
        (
            "uppercase entry",
            PlatformType::Tdx,
            tdx_claims(&at(0)),
            vec![claimed[0].to_uppercase()],
            None,
        ),
        (
            "snp ignores list",
            PlatformType::Snp,
            snp_claims(&h),
            claimed.clone(),
            Some(0),
        ),
        (
            "snp wrong anchor",
            PlatformType::Snp,
            snp_claims(&[0; HOST_DATA_SIZE]),
            vec![],
            None,
        ),
        (
            "az-snp refused",
            PlatformType::AzSnp,
            snp_claims(&h),
            vec![],
            None,
        ),
    ];
    for (name, platform, claims, list, want) in cases {
        let got = match_prefix(platform, &claims, &list);
        assert_eq!(got.as_ref().ok(), want.as_ref(), "{name}: {got:?}");
    }
}

/// Without a claimed list, a mismatch reads as `verify_binding`'s does.
#[test]
fn match_prefix_without_a_list_fails_like_verify_binding() {
    let none: &[String] = &[];
    let claims = tdx_claims(&ZERO);
    let got = match_prefix(PlatformType::Tdx, &claims, none).unwrap_err();
    let want = verify_binding_of(PlatformType::Tdx, &claims, ANCHOR, none).unwrap_err();
    assert_eq!(got.to_string(), want.to_string());
}

#[test]
fn match_launch_file_digest_prefix_refuses_digests_that_bind_nothing() {
    let snp = launch_file_digest(Family::Snp, LAUNCH_FILE).unwrap();
    let tdx = launch_file_digest(Family::Tdx, LAUNCH_FILE).unwrap();
    let claimed = vec![d("01"), d("02")];
    let file_seed = seed(LAUNCH_FILE);
    let extended = from_digests_seeded(&file_seed, &claimed[..1]);
    let other_seed = seed(b"another file\n");
    let empty_snp = Sha256::digest([]).to_vec();
    let empty_tdx = Sha384::digest([]).to_vec();
    let empty_seed = extend(&ZERO, &empty_tdx.clone().try_into().unwrap());
    let zero_seed = extend(&ZERO, &ZERO);
    /// Name, platform, claims, digest, claimed list, the proven prefix.
    type Case = (
        &'static str,
        PlatformType,
        Claims,
        Vec<u8>,
        Vec<String>,
        Option<usize>,
    );
    let cases: Vec<Case> = vec![
        (
            "tdx bare seed",
            PlatformType::Tdx,
            tdx_claims(&file_seed),
            tdx.clone(),
            vec![],
            Some(0),
        ),
        (
            "tdx extended",
            PlatformType::Tdx,
            tdx_claims(&extended),
            tdx.clone(),
            claimed.clone(),
            Some(1),
        ),
        (
            "tdx extended, no list",
            PlatformType::Tdx,
            tdx_claims(&extended),
            tdx.clone(),
            vec![],
            None,
        ),
        (
            "tdx other file",
            PlatformType::Tdx,
            tdx_claims(&other_seed),
            tdx.clone(),
            vec![],
            None,
        ),
        (
            "snp",
            PlatformType::Snp,
            snp_claims(&snp),
            snp.clone(),
            claimed.clone(),
            Some(0),
        ),
        (
            "snp other file",
            PlatformType::Snp,
            snp_claims(&other_seed[..HOST_DATA_SIZE]),
            snp.clone(),
            vec![],
            None,
        ),
        (
            "zero digest on keyless snp",
            PlatformType::Snp,
            snp_claims(&[0; HOST_DATA_SIZE]),
            vec![0; HOST_DATA_SIZE],
            vec![],
            None,
        ),
        (
            "zero digest on tdx",
            PlatformType::Tdx,
            tdx_claims(&zero_seed),
            ZERO.to_vec(),
            vec![],
            None,
        ),
        (
            "empty file on snp",
            PlatformType::Snp,
            snp_claims(&empty_snp),
            empty_snp.clone(),
            vec![],
            None,
        ),
        (
            "empty file on tdx",
            PlatformType::Tdx,
            tdx_claims(&empty_seed),
            empty_tdx.clone(),
            vec![],
            None,
        ),
        (
            "non-canonical claim",
            PlatformType::Tdx,
            tdx_claims(&extended),
            tdx.clone(),
            vec![claimed[0].to_uppercase()],
            None,
        ),
        (
            "az-snp refused",
            PlatformType::AzSnp,
            snp_claims(&snp),
            snp.clone(),
            vec![],
            None,
        ),
        (
            "dstack refused",
            PlatformType::Dstack,
            tdx_claims(&file_seed),
            tdx.clone(),
            vec![],
            None,
        ),
        (
            "tdx digest cut to snp width",
            PlatformType::Tdx,
            tdx_claims(&file_seed),
            tdx[..HOST_DATA_SIZE].to_vec(),
            vec![],
            None,
        ),
        (
            "snp digest on tdx",
            PlatformType::Tdx,
            tdx_claims(&file_seed),
            snp.clone(),
            vec![],
            None,
        ),
        (
            "tdx digest on snp",
            PlatformType::Snp,
            snp_claims(&snp),
            tdx.clone(),
            vec![],
            None,
        ),
        (
            "no digest",
            PlatformType::Tdx,
            tdx_claims(&file_seed),
            vec![],
            vec![],
            None,
        ),
    ];
    for (name, platform, claims, digest, list, want) in cases {
        let got = match_prefix_of(platform, &claims, &list, |p| {
            binding_from_digest::<&str>(p, &digest, &[])
        });
        assert_eq!(got.as_ref().ok(), want.as_ref(), "{name}: {got:?}");
    }
}

#[test]
fn binding_pin_refuses_what_it_cannot_check() {
    let tdx_digest = launch_file_digest(Family::Tdx, ANCHOR).unwrap();
    let pin = |anchor: Option<&[u8]>, digest: Option<Vec<u8>>, extends: Vec<String>| BindingPin {
        anchor: anchor.map(<[u8]>::to_vec),
        anchor_digest: digest,
        extends,
    };
    let cases: Vec<(&str, BindingPin, PlatformType)> = vec![
        (
            "neither anchor nor digest",
            pin(None, None, vec![]),
            PlatformType::Tdx,
        ),
        (
            "both anchor and digest",
            pin(Some(ANCHOR), Some(tdx_digest.clone()), vec![]),
            PlatformType::Tdx,
        ),
        (
            "empty anchor",
            pin(Some(b""), None, vec![]),
            PlatformType::Tdx,
        ),
        (
            "all-zero digest",
            pin(None, Some(vec![0; SIZE]), vec![]),
            PlatformType::Tdx,
        ),
        (
            "empty-file digest",
            pin(None, Some(Sha384::digest([]).to_vec()), vec![]),
            PlatformType::Tdx,
        ),
        (
            "snp-width digest on tdx",
            pin(None, Some(tdx_digest[..32].to_vec()), vec![]),
            PlatformType::Tdx,
        ),
        (
            "non-canonical extend",
            pin(Some(ANCHOR), None, vec![format!("img@{DIGEST_A}")]),
            PlatformType::Tdx,
        ),
        (
            "extends over the cap",
            pin(Some(ANCHOR), None, vec![DIGEST_A.into(); MAX_EXTENDS + 1]),
            PlatformType::Tdx,
        ),
        (
            "extends on snp",
            pin(Some(ANCHOR), None, vec![DIGEST_A.into()]),
            PlatformType::Snp,
        ),
        (
            "az-snp",
            pin(Some(ANCHOR), None, vec![]),
            PlatformType::AzSnp,
        ),
        (
            "dstack",
            pin(Some(ANCHOR), None, vec![]),
            PlatformType::Dstack,
        ),
    ];
    for (name, pin, platform) in cases {
        assert!(pin.expected(platform).is_err(), "{name}");
        assert!(!pin.matches(platform, &[0; SIZE]), "{name}");
    }
}

#[test]
fn binding_pin_by_anchor_or_digest_is_the_same_value() {
    let extends = vec![DIGEST_A.to_string(), DIGEST_B.to_string()];
    let want = from_digests_seeded(&seed(ANCHOR), &extends);
    let by_anchor = BindingPin {
        anchor: Some(ANCHOR.to_vec()),
        extends: extends.clone(),
        ..Default::default()
    };
    let by_digest = BindingPin {
        anchor_digest: Some(launch_file_digest(Family::Tdx, ANCHOR).unwrap()),
        extends,
        ..Default::default()
    };
    for pin in [by_anchor, by_digest] {
        assert_eq!(pin.expected(PlatformType::GcpTdx).unwrap(), want);
        assert!(pin.matches(PlatformType::Tdx, &want));
        assert!(!pin.matches(PlatformType::Tdx, &seed(ANCHOR)));
    }
    let snp = BindingPin {
        anchor: Some(ANCHOR.to_vec()),
        ..Default::default()
    };
    assert!(snp.matches(PlatformType::Snp, &host_data(ANCHOR)));
    let json = serde_json::json!({ "anchor": "AQI=", "extends": [DIGEST_A] });
    let parsed: BindingPin = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(parsed.anchor.as_deref(), Some(&[1, 2][..]));
    assert_eq!(serde_json::to_value(&parsed).unwrap(), json);
    assert!(serde_json::from_value::<BindingPin>(serde_json::json!({ "anchr": "AQI=" })).is_err());
}

#[test]
fn parse_journal_keeps_order_and_skips_malformed_lines() {
    let (a, b) = (d("aa"), d("bb"));
    let cases: Vec<(&str, Vec<u8>, Vec<&String>, usize)> = vec![
        ("empty file", vec![], vec![], 0),
        ("order kept", format!("{b}\n{a}\n").into(), vec![&b, &a], 0),
        (
            "duplicates dropped",
            format!("{a}\n{b}\n{a}\n").into(),
            vec![&a, &b],
            0,
        ),
        (
            "partial last line skipped",
            format!("{a}\n{}", &b[..20]).into(),
            vec![&a],
            1,
        ),
        (
            "malformed line skipped",
            format!("tag:latest\n{a}\n").into(),
            vec![&a],
            1,
        ),
        (
            "surrounding space trimmed",
            format!("  {a}\t\r\n").into(),
            vec![&a],
            0,
        ),
        (
            "non-utf8 line skipped",
            [b"\xff\xfe\n".to_vec(), format!("{a}\n").into()].concat(),
            vec![&a],
            1,
        ),
        (
            "reference not canonical",
            format!("ghcr.io/x@{a}\n{}\n", a.to_uppercase()).into(),
            vec![],
            2,
        ),
    ];
    for (name, file, digests, skipped) in cases {
        let parsed = parse_journal(&file).unwrap();
        assert_eq!(parsed.digests.iter().collect::<Vec<_>>(), digests, "{name}");
        assert_eq!(parsed.skipped.len(), skipped, "{name}");
    }
}

#[test]
fn parse_journal_refuses_oversized_input() {
    let big = vec![b'\n'; MAX_LOG_LEN + 1];
    assert!(matches!(parse_journal(&big), Err(Error::TooLarge { .. })));
    let many: String = (0..=MAX_EXTENDS)
        .map(|i| format!("sha256:{i:064x}\n"))
        .collect();
    assert!(many.len() <= MAX_LOG_LEN);
    assert!(matches!(
        parse_journal(many.as_bytes()),
        Err(Error::TooLarge { .. })
    ));
    let at_cap: String = (0..MAX_EXTENDS)
        .map(|i| format!("sha256:{i:064x}\n"))
        .collect();
    assert_eq!(
        parse_journal(at_cap.as_bytes()).unwrap().digests.len(),
        MAX_EXTENDS
    );
}

#[test]
fn for_platform_picks_the_default_backend() {
    let cases = [
        (PlatformType::Tdx, Some((1, Holder::Platform))),
        (PlatformType::AzTdx, Some((1, Holder::Platform))),
        (PlatformType::GcpTdx, Some((1, Holder::Platform))),
        (PlatformType::Snp, Some((0, Holder::Launch))),
        (PlatformType::GcpSnp, Some((0, Holder::Launch))),
        (PlatformType::AzSnp, None),
        (PlatformType::Dstack, None),
    ];
    for (platform, want) in cases {
        let got = for_platform(platform).map(|b| {
            let c = b.capability();
            (c.registers, c.holder)
        });
        assert_eq!(got.as_ref().ok(), want.as_ref(), "{platform}: {got:?}");
    }
    assert!(matches!(
        for_platform(PlatformType::AzSnp),
        Err(Error::NoRegister(_))
    ));
    assert!(matches!(
        for_platform(PlatformType::Dstack),
        Err(Error::UnknownPlatform(_))
    ));
}

#[test]
fn backends_expect_the_free_function_values() {
    let workloads = [DIGEST_A, DIGEST_B];
    let extends: Vec<Extension> = workloads
        .iter()
        .map(|w| Extension::workload(w).unwrap())
        .collect();
    assert_eq!(
        TdxRtmr3.expect(Some(ANCHOR), &extends).unwrap(),
        Binding::Rtmr3(from_digests_seeded(&seed(ANCHOR), &workloads))
    );
    assert_eq!(
        SnpHostData.expect(Some(ANCHOR), &[]).unwrap(),
        Binding::HostData(host_data(ANCHOR))
    );
    assert!(Extension::workload("nginx:latest").is_err());

    let off_index = Extension {
        index: 0,
        ..extends[0]
    };
    let too_many = vec![extends[0]; MAX_EXTENDS + 1];
    type Case<'a> = (&'a str, &'a dyn Backend, Option<&'a [u8]>, &'a [Extension]);
    let cases: Vec<Case> = vec![
        ("tdx without anchor", &TdxRtmr3, None, &[]),
        ("tdx empty anchor", &TdxRtmr3, Some(b""), &[]),
        (
            "tdx register other than 3",
            &TdxRtmr3,
            Some(ANCHOR),
            std::slice::from_ref(&off_index),
        ),
        ("tdx over the cap", &TdxRtmr3, Some(ANCHOR), &too_many),
        ("hostdata without anchor", &SnpHostData, None, &[]),
        (
            "hostdata with extends",
            &SnpHostData,
            Some(ANCHOR),
            &extends,
        ),
    ];
    for (name, backend, anchor, extends) in cases {
        assert!(backend.expect(anchor, extends).is_err(), "{name}");
    }
    assert!(TdxRtmr3.replay(&[]).is_err());
    assert!(SnpHostData.replay(&[]).is_err());
}

#[cfg(feature = "snp")]
mod kmr {
    use super::*;
    use crate::platform::{Platform, PlatformResult, Verified};
    use crate::platforms::snp::{evidence::SnpEvidence, Snp, SnpParams};
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

    const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/snp/");

    fn read(file: &str) -> Vec<u8> {
        std::fs::read(format!("{DATA}{file}")).unwrap()
    }

    fn log() -> Vec<u8> {
        read("kmr-full-event-log.bin")
    }

    /// The kernel fixture verified in measurement-register mode, at a time
    /// inside its VCEK's window.
    async fn verified(expected: Vec<[u8; SIZE]>) -> Verified {
        verified_with(Some(expected)).await
    }

    async fn verified_with(expected: Option<Vec<[u8; SIZE]>>) -> Verified {
        const AT: i64 = 1_792_454_400;
        let report = read("kmr-full-report.bin");
        let evidence: SnpEvidence = serde_json::from_value(serde_json::json!({
            "attestation_report": BASE64.encode(&report),
            "cert_chain": { "vcek": BASE64.encode(read("kmr-vcek.der")) },
            "event_log": BASE64.encode(log()),
        }))
        .unwrap();
        let params = SnpParams {
            // Outside measurement-register mode REPORT_DATA is the commitment.
            report_data: expected.is_some().then(|| read("kmr-full-caller-data.bin")),
            launch_digest: Some(vec![report[0x90..0xC0].try_into().unwrap()]),
            measurement_registers: expected,
            ..Default::default()
        };
        let responses = vec![crate::testing::amd_crl(
            crate::types::ProcessorGeneration::Genoa,
        )];
        let ctx = crate::context::Context::held(responses).at(AT).unwrap();
        let (collateral, _) = Snp::gather(&evidence, ctx.store(), AT).await.unwrap();
        Verified {
            platform: PlatformResult::Snp(
                Snp::evaluate(&evidence, &params, &collateral, AT).unwrap(),
            ),
            #[cfg(feature = "nvidia-gpu")]
            gpu: None,
            collateral: vec![],
        }
    }

    #[tokio::test]
    async fn the_kmr_backend_wraps_the_verified_registers() {
        let Binding::Registers(replayed) = SnpKmr.replay(&log()).unwrap() else {
            panic!("KMR replays to registers")
        };
        assert_eq!(replayed.len(), 16);
        let result = verified(replayed.clone()).await;
        assert!(result.passed());
        assert_eq!(
            SnpKmr.binding(&result).unwrap(),
            Binding::Registers(replayed.clone())
        );

        // A failing result exposes no registers, so it has no binding.
        let failed = verified(vec![[1; SIZE]]).await;
        assert!(!failed.passed());
        assert!(matches!(SnpKmr.binding(&failed), Err(Error::NotPassed)));
        for got in [
            SnpHostData.binding(&failed).map(|_| ()),
            binding(&failed).map(|_| ()),
            verify_binding::<&str>(&failed, ANCHOR, &[]),
        ] {
            assert!(matches!(got, Err(Error::NotPassed)), "{got:?}");
        }

        // A passing SNP result has HOSTDATA (all zero here) and no RTMR[3].
        assert_eq!(
            SnpHostData.binding(&result).unwrap(),
            Binding::HostData([0; HOST_DATA_SIZE])
        );
        assert!(matches!(TdxRtmr3.binding(&result), Err(Error::Invalid(_))));
        // Outside measurement-register mode there are no registers to bind.
        let plain = verified_with(None).await;
        assert!(plain.passed());
        assert!(matches!(SnpKmr.binding(&plain), Err(Error::Invalid(_))));

        let extends: Vec<Extension> = log()
            .chunks(49)
            .map(|e| Extension {
                index: e[0],
                event: e[1..].try_into().unwrap(),
            })
            .collect();
        assert_eq!(
            SnpKmr.expect(None, &extends).unwrap(),
            Binding::Registers(replayed)
        );
    }

    #[test]
    fn the_kmr_backend_refuses_what_it_cannot_hold() {
        let capability = SnpKmr.capability();
        assert_eq!(
            (capability.registers, capability.seed, capability.holder),
            (16, SeedKind::None, Holder::GuestKernel)
        );
        assert_ne!(capability.holder, TdxRtmr3.capability().holder);
        assert!(SnpKmr.expect(Some(ANCHOR), &[]).is_err(), "anchor");
        let index_16 = Extension {
            index: 16,
            event: ZERO,
        };
        assert!(SnpKmr.expect(None, &[index_16]).is_err(), "register 16");
        assert!(SnpKmr.replay(&log()[..48]).is_err(), "partial entry");
        let mut bad_index = log();
        bad_index[0] = 16;
        assert!(SnpKmr.replay(&bad_index).is_err(), "register 16 in the log");
        let big = vec![0u8; MAX_LOG_LEN + 49 - (MAX_LOG_LEN % 49)];
        assert!(matches!(SnpKmr.replay(&big), Err(Error::TooLarge { .. })));
    }

    #[test]
    fn host_data_binding_is_a_rule_on_the_report() {
        use crate::platforms::snp::verify::{check_report_bindings, evaluate_report, parse_report};
        let mut report = parse_report(&read("live-report-v5-genoa.bin")).unwrap();
        let params = SnpParams {
            host_data_binding: Some(BindingPin {
                anchor: Some(ANCHOR.to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        };
        params.validate().unwrap();
        let check = |report: &sev::firmware::guest::AttestationReport| {
            let mut r = evaluate_report(report, &params, Some(true));
            check_report_bindings(&mut r, report, &params).unwrap();
            r
        };
        let zero = check(&report);
        assert_eq!(zero.host_data_binding_match, Some(false));
        assert!(!zero.passed());
        report.host_data = host_data(ANCHOR);
        let bound = check(&report);
        assert_eq!(bound.host_data_binding_match, Some(true));
        assert!(bound.passed());
    }

    #[test]
    fn host_data_binding_params_are_validated() {
        let pin = |extends: Vec<String>| BindingPin {
            anchor: Some(ANCHOR.to_vec()),
            extends,
            ..Default::default()
        };
        let snp = |pin| SnpParams {
            host_data_binding: Some(pin),
            ..Default::default()
        };
        snp(pin(vec![])).validate().unwrap();
        assert!(snp(pin(vec![DIGEST_A.into()]))
            .validate()
            .unwrap_err()
            .is_invalid_params());
        #[cfg(feature = "az-snp")]
        assert!(crate::AzSnpParams {
            snp: snp(pin(vec![])),
            ..Default::default()
        }
        .validate()
        .unwrap_err()
        .is_invalid_params());
    }
}

#[cfg(feature = "tdx")]
mod tdx_params {
    use super::*;
    use crate::TdxParams;

    #[test]
    fn rtmr3_binding_params_are_validated() {
        let tdx = |pin| TdxParams {
            rtmr3_binding: Some(pin),
            ..Default::default()
        };
        tdx(BindingPin {
            anchor: Some(ANCHOR.to_vec()),
            extends: vec![DIGEST_A.into()],
            ..Default::default()
        })
        .validate()
        .unwrap();
        for bad in [
            BindingPin::default(),
            BindingPin {
                anchor: Some(ANCHOR.to_vec()),
                extends: vec!["nginx:latest".into()],
                ..Default::default()
            },
        ] {
            assert!(tdx(bad).validate().unwrap_err().is_invalid_params());
        }
        #[cfg(feature = "dstack")]
        assert!(crate::DstackParams {
            tdx: tdx(BindingPin {
                anchor: Some(ANCHOR.to_vec()),
                ..Default::default()
            })
        }
        .validate()
        .unwrap_err()
        .is_invalid_params());
    }
}

/// The pins sit in the flattened cloud params too, and the platforms whose
/// binding carries no anchor refuse them.
#[cfg(all(
    feature = "az-tdx",
    feature = "gcp-snp",
    feature = "az-snp",
    feature = "dstack"
))]
#[test]
fn binding_pins_round_trip_in_policies() {
    let pin = serde_json::json!({ "anchor": "AQI=", "extends": [DIGEST_A] });
    let json = serde_json::json!({
        "az-tdx": { "rtmr3_binding": pin },
        "gcp-snp": { "host_data_binding": { "anchor": "AQI=" } },
    });
    let policies: crate::Policies = serde_json::from_value(json.clone()).unwrap();
    let az = policies.az_tdx.as_ref().unwrap();
    az.validate().unwrap();
    assert_eq!(az.tdx.rtmr3_binding.as_ref().unwrap().extends, [DIGEST_A]);
    let gcp = policies.gcp_snp.as_ref().unwrap();
    assert_eq!(
        gcp.snp
            .host_data_binding
            .as_ref()
            .unwrap()
            .anchor
            .as_deref(),
        Some(&[1, 2][..])
    );
    assert_eq!(
        serde_json::to_value(&policies).unwrap()["az-tdx"]["rtmr3_binding"],
        pin
    );

    let refused = serde_json::json!({
        "dstack": { "rtmr3_binding": { "anchor": "AQI=" } },
        "az-snp": { "host_data_binding": { "anchor": "AQI=" } },
    });
    let policies: crate::Policies = serde_json::from_value(refused).unwrap();
    assert!(policies
        .dstack
        .unwrap()
        .validate()
        .unwrap_err()
        .is_invalid_params());
    assert!(policies
        .az_snp
        .unwrap()
        .validate()
        .unwrap_err()
        .is_invalid_params());
}

#[cfg(all(feature = "tdx", not(target_arch = "wasm32")))]
mod hardware;

#[cfg(all(feature = "attest", target_os = "linux"))]
mod guest;
