//! Verify a [`NvidiaGpuEvidenceBundle`] using NRAS.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::collateral::{Collateral, CollateralUsed, NrasJwks, Store};
use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::provider::{Jwks, NrasEvidenceEntry, NrasRequest};
use crate::platforms::nvidia_gpu::rules::{
    arch_nonce, attested_device_claims, attests_group, check_submodule_nonce, device_policy_holds,
    gpu_result, group_by_arch, user_nonce,
};
use crate::types::{
    NvidiaDeviceKind, NvidiaGpuArch, NvidiaGpuClaims, NvidiaGpuEvidenceBundle, NvidiaGpuParams,
    NvidiaGpuResult,
};

/// The GPU collateral set: NRAS's attestation for
/// each architecture group, and its signing keys.
pub struct GpuCollateralSet {
    pub nras: std::collections::BTreeMap<NvidiaGpuArch, serde_json::Value>,
    pub jwks: NrasJwks,
}

pub(crate) async fn verify_with_nras(
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
    store: &Store,
    now: i64,
) -> Result<(NvidiaGpuResult, Vec<CollateralUsed>)> {
    let (answers, signing_keys_used) = gather_bundle(bundle, params, store, now).await?;
    let result = verify_bundle(bundle, params, &answers, now)?;
    Ok((result, vec![signing_keys_used]))
}

/// Send each architecture group of the bundle to NRAS and get its signing
/// keys, refetching them once if a token names a key they lack.
pub(crate) async fn gather_bundle(
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
    store: &Store,
    now: i64,
) -> Result<(GpuCollateralSet, CollateralUsed)> {
    let user_nonce = user_nonce(params)?;
    let jwks_url = store.nras_jwks_url()?;
    let mut requests = Vec::new();
    for (arch, devices) in group_by_arch(bundle) {
        let request = NrasRequest {
            nonce: hex::encode(arch_nonce(arch, user_nonce, bundle)),
            evidence_list: devices
                .iter()
                .map(|d| NrasEvidenceEntry {
                    evidence: d.evidence_b64.clone(),
                    certificate: d.cert_chain_b64.clone(),
                })
                .collect(),
            arch,
            claims_version: "2.0".into(),
        };
        requests.push(request);
    }
    let answers = requests
        .iter()
        .map(|request| nras_attest(store, request, now));
    let answers = futures_util::future::try_join_all(answers).await?;
    let nras: std::collections::BTreeMap<_, _> =
        requests.iter().map(|r| r.arch).zip(answers).collect();
    let mut jwks = store.get::<NrasJwks>(&jwks_url, now).await?;
    let known = |jwks: &NrasJwks| {
        nras.values().all(|response| {
            split_eat_response(response).is_ok_and(|(overall, subs)| {
                std::iter::once(&overall)
                    .chain(subs.iter().map(|(_, t)| t))
                    .all(|t| {
                        jwt_kid(t).is_none_or(|kid| jwks.jwks.keys.iter().any(|k| k.kid == kid))
                    })
            })
        })
    };
    if !known(&jwks.0) {
        if jwks.1.from == crate::collateral::Source::Attached {
            // The attester cut the set to the keys its tokens name: a
            // missing one will not appear on retry.
            return Err(AttestationError::JwsVerification(
                "the attached NRAS key set lacks a key the tokens name".into(),
            ));
        }
        store.refresh::<NrasJwks>(&jwks_url, now).await?;
        jwks = store.get::<NrasJwks>(&jwks_url, now).await?;
        if !known(&jwks.0) {
            return Err(crate::error::Unavailable::detail(
                "NRAS signed with a key it has not published yet",
            )
            .into_error(&NrasJwks::name(&jwks_url)));
        }
    }
    let (jwks, used) = jwks;
    Ok((GpuCollateralSet { nras, jwks }, used))
}

/// NRAS's answer for `request`: held (attached by the attester, which asked
/// NRAS with the same nonce) unless expired at `now`, else asked now. The
/// answer is NVIDIA-signed and bound to the nonce, so who asked does not
/// matter. Only the answer is verified: a held answer is not checked against
/// the bundle's device evidence, which then carries no weight (an attester
/// could always relay another GPU's evidence under the same nonce).
async fn nras_attest(store: &Store, request: &NrasRequest, now: i64) -> Result<serde_json::Value> {
    let key = nras_answer_url(request);
    let body = match store
        .held_or_attached_body(&key)
        .filter(|b| !expired(b, now))
    {
        Some(body) => body.to_vec(),
        None => store.nras_attest(request).await?,
    };
    let answer = serde_json::from_slice(&body)
        .map_err(|e| AttestationError::NrasResponseParse(e.to_string()))?;
    store.record(key, body, None);
    Ok(answer)
}

/// Invalid time claims on any token require a fresh NRAS answer.
/// Malformed payloads are left to verification.
fn expired(answer: &[u8], now: i64) -> bool {
    let tokens = || -> Option<Vec<String>> {
        let (overall, subs) = split_eat_response(&serde_json::from_slice(answer).ok()?).ok()?;
        Some(
            std::iter::once(overall)
                .chain(subs.into_iter().map(|(_, t)| t))
                .collect(),
        )
    };
    tokens().is_some_and(|tokens| {
        tokens.iter().any(|token| {
            token
                .split('.')
                .nth(1)
                .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
                .and_then(|payload| serde_json::from_slice::<serde_json::Value>(&payload).ok())
                .is_some_and(|claims| enforce_time_claims(&claims, now).is_err())
        })
    })
}

/// Where an NRAS answer is held: NVIDIA's NRAS endpoint for the request's
/// architecture, the architecture and the request nonce, whichever NRAS URL
/// either side uses. Hopper and Blackwell groups share the GPU endpoint and
/// nonce, so without the architecture one group's answer would be found for
/// the other.
fn nras_answer_url(request: &NrasRequest) -> String {
    use crate::platforms::nvidia_gpu::provider::{NRAS_GPU_URL, NRAS_SWITCH_URL};
    let url = match request.arch {
        NvidiaGpuArch::Ls10 => NRAS_SWITCH_URL,
        _ => NRAS_GPU_URL,
    };
    format!("{url}#arch={}&nonce={}", request.arch, request.nonce)
}

/// `jwks` (a key set) with only the keys the tokens in `answers` name.
pub(crate) fn keys_used(jwks: &[u8], answers: &GpuCollateralSet) -> Vec<u8> {
    let kids: Vec<String> = answers
        .nras
        .values()
        .filter_map(|a| split_eat_response(a).ok())
        .flat_map(|(overall, subs)| {
            std::iter::once(overall)
                .chain(subs.into_iter().map(|(_, t)| t))
                .collect::<Vec<_>>()
        })
        .filter_map(|t| jwt_kid(&t))
        .collect();
    let Ok(mut set) = serde_json::from_slice::<Jwks>(jwks) else {
        return jwks.to_vec();
    };
    set.keys.retain(|k| kids.contains(&k.kid));
    serde_json::to_vec(&set).expect("a key set serializes")
}

/// The `kid` a compact JWS names, if it can be read.
fn jwt_kid(token: &str) -> Option<String> {
    let header = URL_SAFE_NO_PAD.decode(token.split('.').next()?).ok()?;
    let header: serde_json::Value = serde_json::from_slice(&header).ok()?;
    header.get("kid")?.as_str().map(String::from)
}

/// Verify a GPU bundle against NRAS's answers:
/// - JWS-verify each overall and submodule token, check every `eat_nonce`
///   against the SPDM nonce derived from `params.user_nonce`.
/// - Evaluate the params' rules (arch allowlist, device policy, device count)
///   and NRAS's `x-nvidia-overall-att-result` into the result.
///
/// `now` is the evaluation time (Unix seconds) for token and certificate
/// validity. Caller is responsible for asserting the CPU ↔ GPU coupling (the
/// same `user_nonce` was used as the CPU report data).
pub(crate) fn verify_bundle(
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
    collateral: &GpuCollateralSet,
    now: i64,
) -> Result<NvidiaGpuResult> {
    let user_nonce = user_nonce(params)?;
    let mut claims = NvidiaGpuClaims {
        overall_ok: true,
        eat_nonce: None,
        devices: Vec::with_capacity(bundle.devices.len()),
        overall_raw: serde_json::Value::Null,
    };
    let mut device_policy_met = true;
    let mut device_count_match = true;

    for (arch, devices) in group_by_arch(bundle) {
        let response = collateral.nras.get(&arch).ok_or_else(|| {
            AttestationError::NrasResponseParse(format!("no NRAS answer for {arch:?}"))
        })?;
        let group = verify_arch_group(
            response,
            arch.kind(),
            &arch_nonce(arch, user_nonce, bundle),
            params,
            &collateral.jwks.jwks,
            now,
        )?;
        device_policy_met &= group.device_policy_met;
        device_count_match &= attests_group(arch, devices.len(), &group.devices);
        fold_arch_group(&mut claims, group);
    }

    if !claims.overall_ok {
        log::warn!("NVIDIA GPU attestation: NRAS overall result is false");
    }
    Ok(gpu_result(
        claims,
        params,
        device_count_match,
        device_policy_met,
    ))
}

/// Result of attesting + verifying one arch group. The caller folds these
/// into the running [`NvidiaGpuClaims`] aggregate.
struct ArchGroupResult {
    overall_ok: bool,
    eat_nonce: Option<String>,
    overall_raw: serde_json::Value,
    devices: Vec<crate::types::NvidiaGpuDeviceClaims>,
    device_policy_met: bool,
}

/// JWS-verify NRAS's overall and per-submodule tokens for one architecture
/// group of `kind` devices, and check the eat_nonce binding against the
/// derived SPDM nonce.
fn verify_arch_group(
    response: &serde_json::Value,
    kind: NvidiaDeviceKind,
    nonce_bytes: &[u8; 32],
    params: &NvidiaGpuParams,
    jwks: &Jwks,
    now: i64,
) -> Result<ArchGroupResult> {
    let (overall_jwt, submodule_jwts) = split_eat_response(response)?;
    let overall_claims = verify_jws_es384(&overall_jwt, jwks, now)?;
    let overall_ok = overall_claims
        .get("x-nvidia-overall-att-result")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // DEVIATION (RFC 9711): the spec encodes the JSON `eat_nonce` as a base64url
    // string (and permits an array of strings). NRAS instead returns a single
    // hex string, so we hex-decode below. An array form is not produced by NRAS;
    // if one appears, `as_str()` yields None and the binding check fails closed.
    let eat_nonce = overall_claims
        .get("eat_nonce")
        .and_then(|v| v.as_str())
        .map(String::from);
    let nonce_binding_ok = eat_nonce
        .as_deref()
        .and_then(|n| hex::decode(n).ok())
        .is_some_and(|decoded| {
            use subtle::ConstantTimeEq;
            decoded.ct_eq(nonce_bytes).into()
        });
    if !nonce_binding_ok {
        log::warn!("NVIDIA GPU attestation: nonce binding mismatch");
        return Err(AttestationError::NvidiaGpuBindingMismatch);
    }

    let mut device_claims = Vec::with_capacity(submodule_jwts.len());
    let mut device_policy_met = true;
    for (name, sub_jwt) in submodule_jwts {
        let sub_claims = verify_jws_es384(&sub_jwt, jwks, now)?;
        // Bind this submodule to the session: its `eat_nonce` must equal the
        // SPDM nonce we derived. The overall token's `eat_nonce` alone does not
        // cover the submodule JWTs (NRAS's RFC 9711 `submods` DIGEST is computed
        // over an intermediate that excludes the issued JWT's time claims, so it
        // is not byte-verifiable against the returned compact JWS — see the
        // module docs). Per-submodule `eat_nonce` is the cheaper, robust subset:
        // a submodule spliced from another session carries a different nonce and
        // is rejected here.
        check_submodule_nonce(&name, &sub_claims, nonce_bytes)?;
        let dc = attested_device_claims(&name, &sub_claims, kind)?;
        device_policy_met &= device_policy_holds(&name, &dc, &params.device_policy);
        device_claims.push(dc);
    }

    Ok(ArchGroupResult {
        overall_ok,
        eat_nonce,
        overall_raw: overall_claims,
        devices: device_claims,
        device_policy_met,
    })
}

/// Merge a per-arch result into the running aggregate. `overall_raw` overwrites
/// each iteration — fine for v1, where multiple arches in one bundle is rare.
fn fold_arch_group(aggregated: &mut NvidiaGpuClaims, group: ArchGroupResult) {
    aggregated.overall_ok &= group.overall_ok;
    if aggregated.eat_nonce.is_none() {
        aggregated.eat_nonce = group.eat_nonce;
    }
    aggregated.overall_raw = group.overall_raw;
    aggregated.devices.extend(group.devices);
}

/// NRAS returns a 2-tuple "detached EAT" of the shape
/// `[ ["JWT", "<overall>"], { "<name>": "<jwt>", ... } ]`, where the object
/// carries one signed submodule JWT per attested device.
///
/// A bare JWT string is *not* a usable attestation here: it carries no
/// per-device submodules, so it would always fail the downstream device-count
/// check. We reject it at the parse site with a clear error rather than letting
/// it surface as a misleading `DeviceCountMismatch`. Likewise, a submodule
/// whose value is not a string is a malformed entry and is reported as a parse
/// error instead of being silently dropped (which would also masquerade as a
/// count mismatch).
fn split_eat_response(v: &serde_json::Value) -> Result<(String, Vec<(String, String)>)> {
    if v.is_string() {
        return Err(AttestationError::NrasResponseParse(
            "NRAS returned a bare JWT string with no per-device submodules; \
             expected a detached EAT 2-tuple"
                .into(),
        ));
    }
    if let Some(arr) = v.as_array() {
        if arr.len() == 2 {
            let inner = arr[0].as_array().ok_or_else(|| {
                AttestationError::NrasResponseParse("EAT[0] is not an array".into())
            })?;
            if inner.first().and_then(|v| v.as_str()) != Some("JWT") {
                return Err(AttestationError::NrasResponseParse(
                    "EAT[0][0] is not \"JWT\"".into(),
                ));
            }
            let overall = inner
                .get(1)
                .and_then(|j| j.as_str())
                .ok_or_else(|| {
                    AttestationError::NrasResponseParse("missing overall JWT in EAT".into())
                })?
                .to_string();
            let map = arr[1].as_object().ok_or_else(|| {
                AttestationError::NrasResponseParse("EAT[1] is not a submodule object".into())
            })?;
            let mut subs = Vec::with_capacity(map.len());
            for (k, val) in map {
                let s = val.as_str().ok_or_else(|| {
                    AttestationError::NrasResponseParse(format!(
                        "EAT submodule \"{k}\" value is not a JWT string"
                    ))
                })?;
                subs.push((k.clone(), s.to_string()));
            }
            return Ok((overall, subs));
        }
    }
    let preview = {
        let s = v.to_string();
        if s.len() > 512 {
            let mut end = 512;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &s[..end])
        } else {
            s
        }
    };
    Err(AttestationError::NrasResponseParse(format!(
        "unexpected NRAS response shape: {preview}"
    )))
}

/// Verify an ES384-signed compact JWS against a JWKS at `now` (Unix seconds),
/// returning the decoded claims body.
pub fn verify_jws_es384(token: &str, jwks: &Jwks, now: i64) -> Result<serde_json::Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AttestationError::JwsVerification(
            "not a compact JWS".into(),
        ));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| AttestationError::JwsVerification(format!("header b64: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| AttestationError::JwsVerification(format!("header json: {e}")))?;
    let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if alg != "ES384" {
        return Err(AttestationError::JwsVerification(format!(
            "unsupported alg {alg}"
        )));
    }
    // RFC 7515 §4.1.11: any extension marked critical that we don't understand
    // makes the JWS invalid. We support no extensions, so reject any `crit`.
    if header.get("crit").is_some() {
        return Err(AttestationError::JwsVerification(
            "unsupported crit header parameter".into(),
        ));
    }
    let kid = header
        .get("kid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AttestationError::JwsVerification("missing kid".into()))?;
    let key = jwks
        .keys
        .iter()
        .find(|k| k.kid == kid)
        .ok_or_else(|| AttestationError::JwksKidNotFound(kid.to_string()))?;

    let verifying_key = es384_verifying_key_from_jwks_entry(key, Some(now))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| AttestationError::JwsVerification(format!("sig b64: {e}")))?;
    let signature = p384::ecdsa::Signature::from_slice(&sig_bytes)
        .map_err(|e| AttestationError::JwsVerification(format!("ES384 sig parse: {e}")))?;
    {
        use p384::ecdsa::signature::Verifier as _;
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|e| AttestationError::JwsVerification(format!("ES384 verify: {e}")))?;
    }

    let payload = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| AttestationError::JwsVerification(format!("payload b64: {e}")))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|e| AttestationError::JwsVerification(format!("payload json: {e}")))?;

    enforce_time_claims(&claims, now)?;

    Ok(claims)
}

/// Enforce the RFC 7519 time-based claims on a JWT body.
///
/// `exp` is REQUIRED and must be numeric: a missing or non-numeric `exp` would
/// otherwise fail open, accepting a token with no expiry that is replayable
/// indefinitely (and, combined with submodule binding, a foreign submodule that
/// never ages out). `nbf` is optional but enforced when present.
///
/// RFC 7519 permits fractional NumericDate values, which `as_i64` rejects, so we
/// parse via `as_f64`. We `floor` `exp` and `ceil` `nbf` so a fractional second
/// never widens the validity window past the whole-second boundary.
///
/// `now` is the evaluation time in Unix seconds.
fn enforce_time_claims(claims: &serde_json::Value, now: i64) -> Result<()> {
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| {
            AttestationError::JwsVerification("JWT missing or non-numeric exp".into())
        })?;
    if now > exp.floor() as i64 {
        return Err(AttestationError::JwsVerification(
            "JWT has expired (exp)".into(),
        ));
    }

    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf.as_f64().ok_or_else(|| {
            AttestationError::JwsVerification("JWT nbf is present but non-numeric".into())
        })?;
        if now < nbf.ceil() as i64 {
            return Err(AttestationError::JwsVerification(
                "JWT is not yet valid (nbf)".into(),
            ));
        }
    }

    Ok(())
}

/// `now: None` checks the chain without the certificates' validity windows.
pub(crate) fn es384_verifying_key_from_jwks_entry(
    key: &crate::platforms::nvidia_gpu::provider::JwksKey,
    now: Option<i64>,
) -> Result<p384::ecdsa::VerifyingKey> {
    // The signing key MUST come from an x5c chain that validates up to the
    // pinned NVIDIA trust anchor. The raw JWK `(x, y)` coordinates carry no
    // chain and no pin, so accepting them would degrade trust to WebPKI TLS for
    // the JWKS host (which is itself overridable via `NV_NRAS_GPU_URL`): a MITM
    // serving a JWKS of attacker-chosen coordinates could forge every EAT. We
    // therefore require x5c and never fall back to bare coordinates.
    match &key.x5c {
        Some(chain) if !chain.is_empty() => verify_x5c_chain_and_extract_key(chain, now),
        _ => Err(AttestationError::JwsVerification(
            "JWKS entry has no x5c chain; raw (x,y) coordinates are not accepted \
             because they bypass the pinned NVIDIA trust anchor"
                .into(),
        )),
    }
}

/// SHA-256 hashes of trusted NRAS intermediate CA Subject Public Key Info (SPKI).
/// The topmost certificate in the x5c chain must have an SPKI matching one of these.
///
/// Both are issued by CN=NVIDIA Attestation Service CA 001 (same authority key
/// identifier); NRAS signs with keys under either.
/// - GPU Intermediate 004 — valid 2025-12-08 to 2029-12-08
/// - GPU Intermediate 005 — valid 2026-10-08 to 2030-10-08
const NRAS_TRUSTED_SPKI_SHA256: &[&str] = &[
    "fd32837f954e2c45db073105166dfe6985ae0480bb113fba63b091a75affe896",
    "ba14d00377699189b6762c22c744a9dbdc62aa9396097ada7150426c6ff39afc",
];

/// The most certificates an x5c chain may carry. NRAS serves a signing leaf
/// and the pinned intermediate (two); the cap leaves room for one more CA tier
/// and bounds the parsing and signature checks a JWKS entry can demand.
const MAX_X5C_CHAIN_LEN: usize = 4;

/// Whether `spki_sha256` is a pinned NRAS anchor. Unit tests also pin the
/// anchor they sign NRAS-shaped tokens under.
fn is_trusted_nras_anchor(spki_sha256: &str) -> bool {
    #[cfg(test)]
    if spki_sha256 == super::nras_token_tests::anchor_spki_sha256() {
        return true;
    }
    NRAS_TRUSTED_SPKI_SHA256.contains(&spki_sha256)
}

/// Validate the x5c certificate chain and return the leaf's P-384 verifying key.
///
/// Checks, for a leaf-first chain:
/// - the chain holds at most `MAX_X5C_CHAIN_LEN` certs;
/// - every cert is within its validity period;
/// - cert[i] is signed by cert[i+1] (EC or RSA);
/// - each issuer (cert[i+1]) is a CA permitted to sign cert[i]: basicConstraints
///   cA=TRUE, pathLenConstraint satisfied, keyUsage (when present) includes
///   keyCertSign, and its subject matches cert[i]'s issuer (RFC 5280 §6.1 name
///   chaining);
/// - the leaf is a signing certificate: keyUsage includes digitalSignature and
///   it is not a CA;
/// - the topmost cert's SPKI matches a pinned NVIDIA trust anchor.
///
/// This is the load-bearing trust check: there is no raw-coordinate fallback
/// (see `es384_verifying_key_from_jwks_entry`), so every accepted signing key
/// chains to the pinned anchor through these constraints.
fn verify_x5c_chain_and_extract_key(
    chain: &[String],
    now: Option<i64>,
) -> Result<p384::ecdsa::VerifyingKey> {
    use sha2::Digest;
    use spki::DecodePublicKey;
    use x509_cert::der::Decode;

    if chain.is_empty() {
        return Err(AttestationError::JwsVerification(
            "x5c chain is empty".into(),
        ));
    }
    if chain.len() > MAX_X5C_CHAIN_LEN {
        return Err(AttestationError::JwsVerification(format!(
            "x5c chain has {} certificates, more than {MAX_X5C_CHAIN_LEN}",
            chain.len()
        )));
    }

    let certs: Vec<(Vec<u8>, x509_cert::Certificate)> = chain
        .iter()
        .enumerate()
        .map(|(i, b64)| {
            let der = STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| AttestationError::JwsVerification(format!("x5c[{i}] b64: {e}")))?;
            let cert = x509_cert::Certificate::from_der(&der).map_err(|e| {
                AttestationError::JwsVerification(format!("x5c[{i}] cert parse: {e}"))
            })?;
            Ok((der, cert))
        })
        .collect::<Result<Vec<_>>>()?;

    // Enforce certificate validity periods at the evaluation time.
    if let Some(now_secs) = now {
        for (i, (_der, cert)) in certs.iter().enumerate() {
            let validity = &cert.tbs_certificate.validity;
            let nb_unix: i64 = validity
                .not_before
                .to_date_time()
                .unix_duration()
                .as_secs()
                .try_into()
                .map_err(|_| {
                    AttestationError::JwsVerification(format!("x5c[{i}] not_before overflow"))
                })?;
            if now_secs < nb_unix {
                return Err(AttestationError::JwsVerification(format!(
                    "x5c[{i}] certificate not yet valid"
                )));
            }
            let na_unix: i64 = validity
                .not_after
                .to_date_time()
                .unix_duration()
                .as_secs()
                .try_into()
                .map_err(|_| {
                    AttestationError::JwsVerification(format!("x5c[{i}] not_after overflow"))
                })?;
            if now_secs > na_unix {
                return Err(AttestationError::JwsVerification(format!(
                    "x5c[{i}] certificate has expired"
                )));
            }
        }
    }

    // Verify chain signatures and RFC 5280 path constraints: cert[i] must be
    // signed by cert[i+1], and cert[i+1] must be a CA permitted to issue it.
    // The chain is leaf-first, so cert[i+1] is the issuer of cert[i].
    for i in 0..certs.len().saturating_sub(1) {
        verify_cert_signature(&certs[i].1, &certs[i + 1].1, i)?;
        // `i` intermediate certs sit between this issuer and the leaf (cert[0]),
        // i.e. the issuer is at path depth `i`. RFC 5280 pathLenConstraint on
        // the issuer must allow at least that many subordinate CA certs.
        check_issuer_is_ca(&certs[i + 1].1, &certs[i].1, i + 1, i)?;
    }
    check_leaf_is_signer(&certs[0].1)?;

    // Pin the topmost cert against trusted SPKI hashes instead of requiring
    // self-signature (the NRAS intermediate is signed by an offline root CA
    // that is not included in the x5c chain).
    let top = &certs[certs.len() - 1].1;
    let top_spki_der = spki::der::Encode::to_der(&top.tbs_certificate.subject_public_key_info)
        .map_err(|e| AttestationError::JwsVerification(format!("x5c top spki encode: {e}")))?;
    let top_spki_hash = hex::encode(sha2::Sha256::digest(&top_spki_der));
    if !is_trusted_nras_anchor(&top_spki_hash) {
        return Err(AttestationError::JwsVerification(format!(
            "x5c chain root SPKI not in trusted set (got {top_spki_hash})"
        )));
    }

    // Extract leaf public key.
    let leaf_spki = &certs[0].1.tbs_certificate.subject_public_key_info;
    let leaf_spki_der = spki::der::Encode::to_der(leaf_spki)
        .map_err(|e| AttestationError::JwsVerification(format!("x5c leaf spki encode: {e}")))?;
    p384::ecdsa::VerifyingKey::from_public_key_der(&leaf_spki_der)
        .map_err(|e| AttestationError::JwsVerification(format!("x5c leaf ES384 key: {e}")))
}

/// Enforce the RFC 5280 §4.2.1 constraints that make `issuer` eligible to sign
/// `subject` as a CA: basicConstraints cA=TRUE (and present), pathLenConstraint
/// satisfied for the number of intermediates below it, keyUsage keyCertSign when
/// the extension is present, and issuer-subject name chaining.
///
/// `issuer_index` / `subject_index` are positions in the leaf-first chain, used
/// for error messages. `intermediates_below` is the count of CA certs between
/// `issuer` and the leaf (RFC 5280's path length for `issuer`).
fn check_issuer_is_ca(
    issuer: &x509_cert::Certificate,
    subject: &x509_cert::Certificate,
    issuer_index: usize,
    intermediates_below: usize,
) -> Result<()> {
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

    // basicConstraints must be present with cA=TRUE for any cert that issues
    // another. Absent basicConstraints means "not a CA" (RFC 5280 §4.2.1.9).
    let bc = issuer
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|e| {
            AttestationError::JwsVerification(format!(
                "x5c[{issuer_index}] basicConstraints decode: {e}"
            ))
        })?;
    let Some((_critical, bc)) = bc else {
        return Err(AttestationError::JwsVerification(format!(
            "x5c[{issuer_index}] is not a CA (no basicConstraints) but signs x5c[{subject_index}]",
            subject_index = issuer_index - 1
        )));
    };
    if !bc.ca {
        return Err(AttestationError::JwsVerification(format!(
            "x5c[{issuer_index}] basicConstraints cA=FALSE but it signs another certificate"
        )));
    }
    // pathLenConstraint, when present, bounds the number of non-self-issued
    // intermediate CA certs that may follow this one in a valid path.
    if let Some(max_path_len) = bc.path_len_constraint {
        if intermediates_below as u32 > u32::from(max_path_len) {
            return Err(AttestationError::JwsVerification(format!(
                "x5c[{issuer_index}] pathLenConstraint {max_path_len} exceeded \
                 ({intermediates_below} intermediate CA(s) below it)"
            )));
        }
    }

    // keyUsage, when present, must assert keyCertSign for a cert-signing CA.
    let ku = issuer.tbs_certificate.get::<KeyUsage>().map_err(|e| {
        AttestationError::JwsVerification(format!("x5c[{issuer_index}] keyUsage decode: {e}"))
    })?;
    if let Some((_critical, ku)) = ku {
        if !ku.key_cert_sign() {
            return Err(AttestationError::JwsVerification(format!(
                "x5c[{issuer_index}] keyUsage lacks keyCertSign but it signs a certificate"
            )));
        }
    }

    // Name chaining: issuer.subject must equal subject.issuer. Compare canonical
    // DER encodings of the Name structures.
    let issuer_subject_der = spki::der::Encode::to_der(&issuer.tbs_certificate.subject)
        .map_err(|e| AttestationError::JwsVerification(format!("x5c subject name encode: {e}")))?;
    let subject_issuer_der = spki::der::Encode::to_der(&subject.tbs_certificate.issuer)
        .map_err(|e| AttestationError::JwsVerification(format!("x5c issuer name encode: {e}")))?;
    if issuer_subject_der != subject_issuer_der {
        return Err(AttestationError::JwsVerification(format!(
            "x5c[{issuer_index}] subject does not match issuer of x5c[{subject_index}] \
             (broken name chain)",
            subject_index = issuer_index - 1
        )));
    }

    Ok(())
}

/// Enforce that the leaf, whose key verifies the NRAS token, is a signing
/// certificate (RFC 5280 §4.2.1.3, §4.2.1.9): keyUsage present with
/// digitalSignature, and basicConstraints, when present, cA=FALSE.
///
/// NRAS signing certificates carry keyUsage digitalSignature and no
/// basicConstraints. Their extendedKeyUsage is serverAuth/clientAuth, which
/// does not name a token-signing purpose, so it is not checked.
fn check_leaf_is_signer(leaf: &x509_cert::Certificate) -> Result<()> {
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

    let ku = leaf
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|e| AttestationError::JwsVerification(format!("x5c[0] keyUsage decode: {e}")))?;
    if !ku.is_some_and(|(_critical, ku)| ku.digital_signature()) {
        return Err(AttestationError::JwsVerification(
            "x5c[0] keyUsage does not allow digitalSignature".into(),
        ));
    }
    let bc = leaf
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|e| {
            AttestationError::JwsVerification(format!("x5c[0] basicConstraints decode: {e}"))
        })?;
    if bc.is_some_and(|(_critical, bc)| bc.ca) {
        return Err(AttestationError::JwsVerification(
            "x5c[0] is a CA (basicConstraints cA=TRUE) and cannot sign NRAS tokens".into(),
        ));
    }
    Ok(())
}

/// Verify that `cert` was signed by `issuer`, dispatching on the certificate's
/// `signatureAlgorithm` OID. Supports the algorithms NRAS uses today:
/// ECDSA with SHA-256/SHA-384 and RSA PKCS#1 v1.5 with SHA-256/SHA-384.
pub(super) fn verify_cert_signature(
    cert: &x509_cert::Certificate,
    issuer: &x509_cert::Certificate,
    index: usize,
) -> Result<()> {
    use der::oid::db::rfc5912::{
        ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, SHA_256_WITH_RSA_ENCRYPTION,
        SHA_384_WITH_RSA_ENCRYPTION,
    };

    let issuer_spki_der = spki::der::Encode::to_der(
        &issuer.tbs_certificate.subject_public_key_info,
    )
    .map_err(|e| AttestationError::JwsVerification(format!("x5c issuer spki encode: {e}")))?;
    let tbs_der = spki::der::Encode::to_der(&cert.tbs_certificate)
        .map_err(|e| AttestationError::JwsVerification(format!("x5c[{index}] tbs encode: {e}")))?;
    let sig_bytes = cert.signature.raw_bytes();
    let sig_alg = cert.signature_algorithm.oid;

    let verified = match sig_alg {
        ECDSA_WITH_SHA_384 => verify_ecdsa_p384(&issuer_spki_der, &tbs_der, sig_bytes),
        ECDSA_WITH_SHA_256 => verify_ecdsa_p256(&issuer_spki_der, &tbs_der, sig_bytes),
        SHA_256_WITH_RSA_ENCRYPTION => verify_rsa_sha256(&issuer_spki_der, &tbs_der, sig_bytes),
        SHA_384_WITH_RSA_ENCRYPTION => verify_rsa_sha384(&issuer_spki_der, &tbs_der, sig_bytes),
        other => {
            return Err(AttestationError::JwsVerification(format!(
                "x5c[{index}] unsupported signatureAlgorithm: {other}"
            )));
        }
    };
    if verified {
        Ok(())
    } else {
        Err(AttestationError::JwsVerification(format!(
            "x5c[{index}] not signed by x5c[{}]",
            index + 1
        )))
    }
}

fn verify_ecdsa_p384(issuer_spki: &[u8], tbs: &[u8], sig_bytes: &[u8]) -> bool {
    use p384::ecdsa::signature::Verifier as _;
    use spki::DecodePublicKey as _;
    let Ok(key) = p384::ecdsa::VerifyingKey::from_public_key_der(issuer_spki) else {
        return false;
    };
    let Ok(sig) = p384::ecdsa::DerSignature::from_bytes(sig_bytes) else {
        return false;
    };
    key.verify(tbs, &sig).is_ok()
}

fn verify_ecdsa_p256(issuer_spki: &[u8], tbs: &[u8], sig_bytes: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier as _;
    use spki::DecodePublicKey as _;
    let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(issuer_spki) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::DerSignature::from_bytes(sig_bytes) else {
        return false;
    };
    key.verify(tbs, &sig).is_ok()
}

fn verify_rsa_sha256(issuer_spki: &[u8], tbs: &[u8], sig_bytes: &[u8]) -> bool {
    use signature::Verifier as _;
    use spki::DecodePublicKey as _;
    let Ok(key) = rsa::RsaPublicKey::from_public_key_der(issuer_spki) else {
        return false;
    };
    let verifier = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key);
    let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig_bytes) else {
        return false;
    };
    verifier.verify(tbs, &sig).is_ok()
}

fn verify_rsa_sha384(issuer_spki: &[u8], tbs: &[u8], sig_bytes: &[u8]) -> bool {
    use signature::Verifier as _;
    use spki::DecodePublicKey as _;
    let Ok(key) = rsa::RsaPublicKey::from_public_key_der(issuer_spki) else {
        return false;
    };
    let verifier = rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key);
    let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig_bytes) else {
        return false;
    };
    verifier.verify(tbs, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platforms::nvidia_gpu::provider::JwksKey;
    use crate::platforms::nvidia_gpu::rules::check_preconditions;
    use crate::platforms::nvidia_gpu::{gpu_nonce, MIN_GPU_USER_NONCE_LEN};
    use crate::types::{
        NvidiaGpuArch, NvidiaGpuBinding, NvidiaGpuDeviceEvidence, NvidiaGpuEvidenceBundle,
        NvidiaGpuParams,
    };

    fn one_device_bundle() -> NvidiaGpuEvidenceBundle {
        NvidiaGpuEvidenceBundle {
            devices: vec![NvidiaGpuDeviceEvidence {
                arch: NvidiaGpuArch::Blackwell,
                uuid: "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                evidence_b64: String::new(),
                cert_chain_b64: String::new(),
            }],
            binding: NvidiaGpuBinding::default(),
        }
    }

    #[test]
    fn an_empty_allowed_bindings_is_invalid_params() {
        let params = NvidiaGpuParams {
            user_nonce: Some(vec![0; MIN_GPU_USER_NONCE_LEN]),
            allowed_bindings: Some(vec![]),
            ..Default::default()
        };
        let err = check_preconditions(&one_device_bundle(), &params).unwrap_err();
        assert!(err.is_invalid_params(), "{err:?}");
    }

    /// A Hopper and a Blackwell group share the GPU nonce. With only the
    /// Hopper group's NRAS answer held, the Blackwell group must still be
    /// sent to NRAS (offline here), not answered with the Hopper answer.
    #[tokio::test]
    async fn a_held_nras_answer_is_used_only_for_its_own_arch_group() {
        const NOW: i64 = 1_792_022_400;
        let user_nonce = vec![7u8; MIN_GPU_USER_NONCE_LEN];
        let device = |arch, uuid: &str| NvidiaGpuDeviceEvidence {
            arch,
            uuid: uuid.into(),
            evidence_b64: uuid.into(),
            cert_chain_b64: String::new(),
        };
        let bundle = NvidiaGpuEvidenceBundle {
            devices: vec![
                device(NvidiaGpuArch::Hopper, "GPU-H"),
                device(NvidiaGpuArch::Blackwell, "GPU-B"),
            ],
            binding: NvidiaGpuBinding::default(),
        };
        let jwks = include_bytes!("../../../test_data/collateral/2026-10-14/nras_jwks.json");
        let kid = serde_json::from_slice::<Jwks>(jwks).unwrap().keys[0]
            .kid
            .clone();
        let part = |v: serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let token = format!(
            "{}.{}.c2ln",
            part(serde_json::json!({ "alg": "ES384", "kid": kid })),
            part(serde_json::json!({ "exp": NOW + 3600 })),
        );
        let answer = serde_json::json!([["JWT", token], { "GPU-H": token }]);
        let hopper = NrasRequest {
            nonce: hex::encode(gpu_nonce(&user_nonce, &bundle.binding)),
            evidence_list: vec![NrasEvidenceEntry {
                evidence: "GPU-H".into(),
                certificate: String::new(),
            }],
            arch: NvidiaGpuArch::Hopper,
            claims_version: "2.0".into(),
        };
        let jwks_url = crate::context::Context::held([])
            .store()
            .nras_jwks_url()
            .unwrap();
        let ctx = crate::context::Context::held([
            (
                nras_answer_url(&hopper),
                serde_json::to_vec(&answer).unwrap(),
                None,
            ),
            (jwks_url, jwks.to_vec(), None),
        ]);
        let params = NvidiaGpuParams {
            user_nonce: Some(user_nonce),
            ..Default::default()
        };
        let err = gather_bundle(&bundle, &params, ctx.store(), NOW)
            .await
            .map(|(set, _)| set.nras.into_keys().collect::<Vec<_>>())
            .unwrap_err();
        assert!(err.is_retryable(), "{err}");
    }

    #[test]
    fn split_eat_parses_valid_detached_eat() {
        let v = serde_json::json!([
            ["JWT", "overall.jwt.sig"],
            { "GPU-0": "gpu0.jwt.sig", "GPU-1": "gpu1.jwt.sig" }
        ]);
        let (overall, mut subs) = split_eat_response(&v).expect("valid EAT must parse");
        assert_eq!(overall, "overall.jwt.sig");
        subs.sort();
        assert_eq!(
            subs,
            vec![
                ("GPU-0".to_string(), "gpu0.jwt.sig".to_string()),
                ("GPU-1".to_string(), "gpu1.jwt.sig".to_string()),
            ]
        );
    }

    /// A bare JWT string carries no per-device submodules. It used to parse to
    /// zero submodules and fail later as a `DeviceCountMismatch`; now it errors
    /// at the parse site with a precise message.
    #[test]
    fn split_eat_rejects_bare_jwt_string() {
        let v = serde_json::json!("just.a.jwt");
        assert!(matches!(
            split_eat_response(&v),
            Err(AttestationError::NrasResponseParse(_))
        ));
    }

    /// A submodule entry whose value is not a string is malformed and must be
    /// reported as a parse error, not silently dropped (which would surface as
    /// a misleading count mismatch).
    #[test]
    fn split_eat_rejects_non_string_submodule() {
        let v = serde_json::json!([
            ["JWT", "overall.jwt.sig"],
            { "GPU-0": "gpu0.jwt.sig", "GPU-1": 42 }
        ]);
        assert!(matches!(
            split_eat_response(&v),
            Err(AttestationError::NrasResponseParse(_))
        ));
    }

    /// RFC 7515 §4.1.11: a JWS carrying a critical (`crit`) header extension we
    /// don't understand must be rejected. The check must fire before key
    /// lookup, so an empty JWKS still yields the crit error (not a kid miss).
    #[test]
    fn verify_jws_rejects_crit_header() {
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::json!({ "alg": "ES384", "kid": "k1", "crit": ["exp"] }).to_string(),
        );
        let token = format!("{header}.eyJhIjoxfQ.c2ln");
        let jwks = Jwks { keys: vec![] };
        // The `crit` check must fire before key lookup: with an empty JWKS, a
        // kid miss would surface as `JwksKidNotFound`, so getting the
        // `JwsVerification` variant proves the crit rejection ran first.
        assert!(matches!(
            verify_jws_es384(&token, &jwks, now()),
            Err(AttestationError::JwsVerification(_))
        ));
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    // SEC-1: the raw-coordinate JWKS path is gone; only x5c is accepted.

    #[test]
    fn jwks_entry_without_usable_x5c_is_rejected() {
        // A well-formed P-384 (x, y) entry that pre-SEC-1 would have been
        // accepted with no chain validation and no pin. Both a missing chain
        // and an empty one must now fail closed.
        for x5c in [None, Some(vec![])] {
            let key = JwksKey {
                kid: "k1".into(),
                kty: "EC".into(),
                alg: Some("ES384".into()),
                crv: Some("P-384".into()),
                x: Some(URL_SAFE_NO_PAD.encode([1u8; 48])),
                y: Some(URL_SAFE_NO_PAD.encode([2u8; 48])),
                x5c,
            };
            assert!(
                es384_verifying_key_from_jwks_entry(&key, Some(now())).is_err(),
                "raw (x,y) without an x5c chain must be rejected"
            );
        }
    }

    // SEC-5: exp required + numeric (fractional ok); nbf enforced when present.
    // `enforce_time_claims` is the load-bearing logic, tested directly so we do
    // not need a JWKS that chains to the pinned anchor.

    #[test]
    fn time_claims_reject_missing_or_non_numeric_exp() {
        // No exp, or an exp that is not a number, must fail closed (no fail-open
        // "accept a token with no expiry").
        assert!(enforce_time_claims(&serde_json::json!({ "foo": 1 }), now()).is_err());
        assert!(enforce_time_claims(&serde_json::json!({ "exp": "not-a-number" }), now()).is_err());
    }

    #[test]
    fn time_claims_reject_expired() {
        let claims = serde_json::json!({ "exp": now() - 60 });
        assert!(enforce_time_claims(&claims, now()).is_err());
    }

    #[test]
    fn time_claims_accept_fractional_future_exp() {
        // RFC 7519 permits a fractional NumericDate; `as_i64` would reject it.
        let claims = serde_json::json!({ "exp": (now() + 3600) as f64 + 0.5 });
        enforce_time_claims(&claims, now()).expect("fractional future exp must be accepted");
    }

    #[test]
    fn time_claims_reject_not_yet_valid_nbf() {
        let claims = serde_json::json!({ "exp": now() + 3600, "nbf": now() + 600 });
        assert!(enforce_time_claims(&claims, now()).is_err());
    }

    #[test]
    fn time_claims_accept_past_nbf_and_future_exp() {
        let claims = serde_json::json!({ "exp": now() + 3600, "nbf": now() - 600 });
        enforce_time_claims(&claims, now()).expect("past nbf with valid exp must be accepted");
    }

    // SEC-3: per-submodule eat_nonce binding.

    // SEC-3: per-device policy gates.

    #[test]
    fn gpu_result_passes_only_when_every_rule_holds() {
        let passing = || NvidiaGpuResult {
            claims: NvidiaGpuClaims {
                overall_ok: true,
                ..Default::default()
            },
            archs_allowed: Some(true),
            device_count_match: true,
            device_policy_met: true,
        };
        assert!(passing().passed());
        let failing: &[fn(&mut NvidiaGpuResult)] = &[
            |r| r.claims.overall_ok = false,
            |r| r.archs_allowed = Some(false),
            |r| r.device_count_match = false,
            |r| r.device_policy_met = false,
        ];
        for (i, f) in failing.iter().enumerate() {
            let mut r = passing();
            f(&mut r);
            assert!(!r.passed(), "rule #{i} must fail passed()");
        }
    }

    // SEC-4: x5c RFC 5280 path validation. These negative tests mutate a real
    // NRAS chain captured from production
    // (`test_data/nvidia_gpu/nras_gpu_x5c_chain.json`: [leaf GPU cert,
    // Intermediate 004], intermediate = pinned anchor) to confirm each rejection
    // branch fires. The positive (valid-chain-accepted) case is deliberately not
    // a unit test: the captured leaf has a ~2-day validity window, so asserting
    // acceptance would make the test fail once the cert ages out. It was
    // validated once live during development.

    fn nras_x5c_fixture() -> Vec<String> {
        let raw = include_str!("../../../test_data/nvidia_gpu/nras_gpu_x5c_chain.json");
        let v: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        v["x5c"]
            .as_array()
            .expect("x5c array")
            .iter()
            .map(|c| c.as_str().expect("x5c entry is a string").to_string())
            .collect()
    }

    // NRAS signs with keys under both pinned intermediates. Each captured chain
    // is checked at a time inside its leaf's validity window.
    #[test]
    fn x5c_chains_under_both_intermediates_are_accepted() {
        let chain_005: Vec<String> = serde_json::from_str::<serde_json::Value>(include_str!(
            "../../../test_data/nvidia_gpu/nras_gpu_x5c_chain_005.json"
        ))
        .unwrap()["x5c"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        for (chain, at) in [(nras_x5c_fixture(), 1780951820), (chain_005, 1792051921)] {
            assert!(verify_x5c_chain_and_extract_key(&chain, Some(at)).is_ok());
            let mut unpinned = chain.clone();
            unpinned.pop();
            assert!(verify_x5c_chain_and_extract_key(&unpinned, Some(at)).is_err());
        }
    }

    #[test]
    fn x5c_reversed_chain_breaks_name_linkage() {
        // Swapping leaf and intermediate breaks both the signature linkage and
        // the issuer<->subject name chain; either way it must be rejected.
        let mut chain = nras_x5c_fixture();
        chain.reverse();
        match verify_x5c_chain_and_extract_key(&chain, Some(now())) {
            Err(AttestationError::JwsVerification(_)) => {}
            other => panic!("reversed chain must be rejected, got {other:?}"),
        }
    }

    #[test]
    fn x5c_single_leaf_only_is_rejected() {
        // Leaf alone: no intermediate, so the topmost SPKI is the leaf's, which
        // is not in the pinned trusted set. (If the captured leaf has aged out,
        // the validity check rejects it first — either way it must not pass.)
        let chain = vec![nras_x5c_fixture()[0].clone()];
        match verify_x5c_chain_and_extract_key(&chain, Some(now())) {
            Err(AttestationError::JwsVerification(_)) => {}
            other => panic!("leaf-only chain must be rejected, got {other:?}"),
        }
    }

    fn signing_leaf() -> rcgen::CertificateParams {
        // rcgen 0.13 writes keyUsage only beside another extension, here a SAN.
        let mut leaf = rcgen::CertificateParams::new(vec!["nras-signer".into()]).unwrap();
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "Test NRAS signer");
        leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf
    }

    /// A leaf-first x5c chain that ends at the pinned test anchor, with
    /// `intermediates` unconstrained CAs between it and `leaf`.
    fn x5c_under_test_anchor(leaf: rcgen::CertificateParams, intermediates: usize) -> Vec<String> {
        let p384 = &rcgen::PKCS_ECDSA_P384_SHA384;
        let (mut issuer, mut issuer_key, anchor_der) =
            super::super::nras_token_tests::test_anchor();
        let mut top_down = vec![anchor_der.to_vec()];
        for depth in 0..intermediates {
            let key = rcgen::KeyPair::generate_for(p384).unwrap();
            let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca.distinguished_name
                .push(rcgen::DnType::CommonName, format!("Test NRAS CA {depth}"));
            let ca = ca.signed_by(&key, &issuer, &issuer_key).unwrap();
            top_down.push(ca.der().to_vec());
            (issuer, issuer_key) = (ca, key);
        }
        let leaf_key = rcgen::KeyPair::generate_for(p384).unwrap();
        let leaf = leaf.signed_by(&leaf_key, &issuer, &issuer_key).unwrap();
        top_down.push(leaf.der().to_vec());
        top_down
            .iter()
            .rev()
            .map(|der| STANDARD.encode(der))
            .collect()
    }

    fn x5c_error(chain: &[String]) -> String {
        match verify_x5c_chain_and_extract_key(chain, Some(now())) {
            Err(AttestationError::JwsVerification(e)) => e,
            other => panic!("chain must be rejected, got {other:?}"),
        }
    }

    #[test]
    fn x5c_signing_leaf_under_the_anchor_is_accepted() {
        let mut explicit_not_ca = signing_leaf();
        explicit_not_ca.is_ca = rcgen::IsCa::ExplicitNoCa;
        for leaf in [signing_leaf(), explicit_not_ca] {
            let chain = x5c_under_test_anchor(leaf, 0);
            let r = verify_x5c_chain_and_extract_key(&chain, Some(now()));
            assert!(r.is_ok(), "{r:?}");
        }
        let longest = x5c_under_test_anchor(signing_leaf(), MAX_X5C_CHAIN_LEN - 2);
        assert_eq!(longest.len(), MAX_X5C_CHAIN_LEN);
        assert!(verify_x5c_chain_and_extract_key(&longest, Some(now())).is_ok());
    }

    // A CA issued under the pinned intermediate can sign certificates; it must
    // not also be accepted as the key that signs NRAS tokens.
    #[test]
    fn x5c_leaf_that_is_a_ca_is_rejected() {
        let mut leaf = signing_leaf();
        leaf.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        leaf.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
        ];
        let e = x5c_error(&x5c_under_test_anchor(leaf, 0));
        assert!(e.contains("x5c[0]") && e.contains("CA"), "{e}");
    }

    #[test]
    fn x5c_leaf_without_digital_signature_is_rejected() {
        let mut no_key_usage = signing_leaf();
        no_key_usage.key_usages = vec![];
        let mut encipher_only = signing_leaf();
        encipher_only.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment];
        for leaf in [no_key_usage, encipher_only] {
            let e = x5c_error(&x5c_under_test_anchor(leaf, 0));
            assert!(
                e.contains("x5c[0]") && e.contains("digitalSignature"),
                "{e}"
            );
        }
    }

    #[test]
    fn x5c_chain_over_the_length_cap_is_rejected() {
        let chain = x5c_under_test_anchor(signing_leaf(), MAX_X5C_CHAIN_LEN - 1);
        assert_eq!(chain.len(), MAX_X5C_CHAIN_LEN + 1);
        let e = x5c_error(&chain);
        assert!(e.contains("certificates"), "{e}");
        // The count is refused before any entry is decoded.
        let e = x5c_error(&vec!["not base64".to_string(); MAX_X5C_CHAIN_LEN + 1]);
        assert!(e.contains("certificates"), "{e}");
    }
}
