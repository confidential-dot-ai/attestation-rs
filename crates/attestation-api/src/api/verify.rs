use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

use crate::api::legacy;
use crate::config::{normalize_platform, AttestationConfig};
use crate::error::ApiError;
use crate::token::issuer::PassedVerification;
use crate::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    /// Platform for the platform-specific evidence returned by /attest.
    pub platform: Option<String>,
    pub evidence: Value,
    /// NVIDIA GPU evidence bundle, as returned by /attest with `nvidia_gpu: true`.
    /// When present, `policies.nvidia_gpu` must be set.
    #[serde(default)]
    pub nvidia_gpu: Option<Value>,
    /// The collateral /attest attached, `[{url, body, issuer_chain}]`.
    pub collateral: Option<Value>,
    /// Accepted platforms and their params. Evidence for a platform without an
    /// entry is refused. Issued tokens carry it as their `policy` claim.
    #[serde(default, deserialize_with = "some_api_policies")]
    pub policies: Option<attestation::Policies>,
    /// The v0.6.0 request shape, in place of `policies`; see [`legacy`].
    #[serde(default, deserialize_with = "object")]
    pub params: Option<legacy::Params>,
    #[serde(default)]
    pub issue_token: bool,
}

/// A member that is present is a JSON object: `null` is not absence, and an
/// array is not its fields in order.
fn object<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    let object = Object(std::marker::PhantomData);
    deserializer.deserialize_map(object).map(Some)
}

fn some_api_policies<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<attestation::Policies>, D::Error> {
    api_policies(deserializer).map(Some)
}

// Filter keys while streaming, so library serde still rejects duplicate keys.
// Feature unification must not expand the service's accepted policy surface.
fn api_policies<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<attestation::Policies, D::Error> {
    struct ApiPolicies;
    impl<'de> serde::de::Visitor<'de> for ApiPolicies {
        type Value = attestation::Policies;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("supported API policies")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            struct Supported<M>(M);
            impl<'de, M: serde::de::MapAccess<'de>> serde::de::MapAccess<'de> for Supported<M> {
                type Error = M::Error;
                fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
                    &mut self,
                    seed: K,
                ) -> Result<Option<K::Value>, Self::Error> {
                    use serde::de::IntoDeserializer;
                    let Some(key) = self.0.next_key::<String>()? else {
                        return Ok(None);
                    };
                    if !crate::config::SUPPORTED_ATTESTATION_PLATFORMS.contains(&key.as_str())
                        && !matches!(key.as_str(), "floors" | "nvidia_gpu")
                    {
                        return Err(serde::de::Error::custom(format!(
                            "unsupported policy: {key}"
                        )));
                    }
                    seed.deserialize(key.into_deserializer()).map(Some)
                }
                fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
                    &mut self,
                    seed: V,
                ) -> Result<V::Value, Self::Error> {
                    self.0.next_value_seed(seed)
                }
            }
            attestation::Policies::deserialize(serde::de::value::MapAccessDeserializer::new(
                Supported(map),
            ))
        }
    }
    deserializer.deserialize_map(ApiPolicies)
}

/// What `/verify` answers: the shape of the contract the request was made in.
#[derive(Serialize)]
#[serde(untagged)]
pub enum VerifyAnswer {
    Policies(VerifyResponse),
    Params(legacy::Response),
}

#[derive(Serialize)]
pub struct VerifyResponse {
    pub result: attestation::Verified,
    /// True when the evidence satisfied every rule in the policies.
    pub passed: bool,
    /// Issued only when requested and `passed` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl VerifyResponse {
    pub(crate) fn without_token(result: attestation::Verified) -> Self {
        Self {
            passed: result.passed(),
            result,
            token: None,
        }
    }
}

pub async fn handler(
    State(state): State<AppState>,
    payload: Result<Json<VerifyRequest>, JsonRejection>,
) -> Response {
    let req = match payload {
        Ok(Json(req)) => req,
        Err(rejection) => return ApiError::from(rejection).into_response(),
    };
    // An error is answered in the contract of its request, as a result is.
    let in_params = req.params.is_some();
    match answer(state, req).await {
        Ok(answer) => answer.into_response(),
        Err(error) => error.respond(in_params),
    }
}

async fn answer(state: AppState, req: VerifyRequest) -> Result<Json<VerifyAnswer>, ApiError> {
    let platform = canonical_platform(req.platform.as_deref())?;
    let (policies, in_params) = match (req.policies, req.params) {
        (policies, None) => (policies.unwrap_or_default(), false),
        (None, Some(params)) => {
            legacy_allowed(&state.config.attestation, req.issue_token)?;
            // That contract had no such member, and has no grace period for one.
            if req.collateral.is_some() {
                return Err(ApiError::BadRequest(
                    "collateral requires policies, not params".to_string(),
                ));
            }
            (legacy::policies(platform, params)?, true)
        }
        (Some(_), Some(_)) => {
            return Err(ApiError::BadRequest(
                "send policies or params, not both".to_string(),
            ))
        }
    };
    check_server_floors(&policies, &state.config.attestation)?;
    if req.issue_token && policies.report_data(platform).is_none_or(<[u8]>::is_empty) {
        return Err(ApiError::BadRequest(format!(
            "issue_token requires a non-empty policies.{platform}.report_data"
        )));
    }
    let mut request = Verification {
        platform,
        policies,
        in_params,
        issue_token: req.issue_token,
        gpu_evidence: req.nvidia_gpu.is_some(),
        attached_collateral: req.collateral.is_some(),
        evidence: Vec::new(),
    };
    state.mode.admit_verify(&request)?;
    request.evidence = build_evidence_envelope(
        &platform.to_string(),
        req.evidence,
        req.nvidia_gpu,
        req.collateral,
    )?;
    let verified = state.mode.verify(&state, request).await?;
    Ok(Json(if in_params {
        VerifyAnswer::Params(legacy::Response::of(verified.result)?)
    } else {
        VerifyAnswer::Policies(verified)
    }))
}

/// A `/verify` request with its policies resolved and its evidence enveloped.
pub(crate) struct Verification {
    pub platform: attestation::PlatformType,
    pub policies: attestation::Policies,
    /// Made in the v0.6.0 `params` shape.
    pub in_params: bool,
    pub issue_token: bool,
    pub gpu_evidence: bool,
    pub attached_collateral: bool,
    pub evidence: Vec<u8>,
}

impl Verification {
    pub(crate) fn asks_for_gpu(&self) -> bool {
        self.gpu_evidence || self.policy_asks_for_gpu()
    }

    /// A `params` request always carries a GPU policy, which counts only when it names a check.
    fn policy_asks_for_gpu(&self) -> bool {
        match &self.policies.gpu {
            Some(gpu) if self.in_params => names_a_gpu_check(gpu),
            Some(_) => true,
            None => false,
        }
    }
}

fn names_a_gpu_check(gpu: &attestation::NvidiaGpuParams) -> bool {
    gpu.required || gpu.user_nonce.is_some() || gpu.expected_archs.is_some()
}

/// Verify offline on a worker; if collateral or an NRAS answer is missing, fetch it all once.
pub(crate) async fn with_vendor_collateral(
    state: &AppState,
    verifier: &Arc<attestation::Verifier>,
    request: Verification,
) -> Result<VerifyResponse, ApiError> {
    let nonce = request.policies.report_data(request.platform);
    let nonce = Vec::from(nonce.unwrap_or_default());
    let (policies, token) = (Arc::new(request.policies), request.issue_token);
    let job = |evidence: Arc<Vec<u8>>, fetched: bool| {
        let (state, verifier, policies) = (state.clone(), verifier.clone(), policies.clone());
        let runtime = tokio::runtime::Handle::current();
        move || {
            let verified = verify(&state, &verifier, &evidence, &policies, token, fetched);
            runtime.block_on(verified)
        }
    };
    let evidence = Arc::new(request.evidence);
    match state.admission.run(job(evidence.clone(), false)).await? {
        Err(ApiError::Verification(e)) if e.is_retryable() => {}
        verified => return verified,
    }
    let fetch = state.admission.fetch(verifier, &evidence, nonce);
    let attached = Arc::new(fetch.await?);
    state.admission.run(job(attached, true)).await?
}

/// A request in the v0.6.0 shape is served unless the server config turns
/// that contract off. Its token carried a result this service no longer
/// produces, so a token needs `policies`.
fn legacy_allowed(config: &AttestationConfig, issue_token: bool) -> Result<(), ApiError> {
    if !config.allow_legacy_params {
        return Err(ApiError::BadRequest(
            "params is disabled by server configuration; send policies".to_string(),
        ));
    }
    if issue_token {
        return Err(ApiError::BadRequest(
            "issue_token requires policies, not params".to_string(),
        ));
    }
    Ok(())
}

/// Verify, and sign a token for a passing result when asked.
async fn verify(
    state: &AppState,
    verifier: &attestation::Verifier,
    evidence: &[u8],
    policies: &attestation::Policies,
    issue_token: bool,
    fetched: bool,
) -> Result<VerifyResponse, ApiError> {
    let result = verifier.evaluate_offline(evidence, policies, fetched);
    let result = result.await?;
    let passed = PassedVerification::new(&result);

    let token = match &passed {
        Some(passed) if issue_token => {
            let issuer = state
                .token_issuer
                .as_ref()
                .ok_or(ApiError::TokenNotConfigured)?;
            Some(issuer.issue(passed, policies)?)
        }
        _ => None,
    };
    let passed = passed.is_some();

    Ok(VerifyResponse {
        result,
        passed,
        token,
    })
}

/// Params below the server's floors are refused unless its config allows
/// them: `allow_debug`, a `Revoked` or `NoMatchingLevel` TCB status, and `max_vmpl`
/// above 0. Collateral floors below the shipped ones and a GPU device policy
/// weaker than the default are always refused.
fn check_server_floors(
    policies: &attestation::Policies,
    config: &AttestationConfig,
) -> Result<(), ApiError> {
    let refuse = |what: &str| {
        Err(ApiError::BadRequest(format!(
            "{what} is disabled by server configuration"
        )))
    };
    let gpu = policies.gpu.as_ref().map(|p| &p.device_policy);
    let debug = policies.tdx_params().any(|p| p.allow_debug)
        || policies.snp_params().any(|p| p.allow_debug)
        || gpu.is_some_and(|p| p.allow_debug);
    if debug && !config.allow_debug {
        return refuse("allow_debug");
    }
    if !config.allow_revoked_or_unlisted_tcb {
        let mut statuses = policies.tdx_params().flat_map(|p| &p.accepted_tcb_statuses);
        if let Some(status) = statuses.find(|s| !attestation::TdxTcbStatus::VALID.contains(s)) {
            return refuse(&format!("accepting TCB status {status}"));
        }
    }
    if !config.allow_nonzero_vmpl && policies.snp_params().any(|p| p.max_vmpl > 0) {
        return refuse("max_vmpl above 0");
    }
    if policies
        .floors
        .lowers(&attestation::collateral::VersionFloors::default())
    {
        return Err(ApiError::BadRequest(
            "floors may raise, not lower, the collateral versions accepted".to_string(),
        ));
    }
    if gpu.is_some_and(|p| !p.require_secboot || !p.require_measres_success) {
        return Err(ApiError::BadRequest(
            "nvidia_gpu.device_policy must require secboot and measres success".to_string(),
        ));
    }
    if let Some(gpu_policy) = gpu {
        gpu_policy
            .validate()
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    Ok(())
}

fn canonical_platform(platform: Option<&str>) -> Result<attestation::PlatformType, ApiError> {
    let platform = platform.ok_or_else(|| {
        ApiError::BadRequest("platform is required for evidence verification".to_string())
    })?;
    normalize_platform(platform)
        .and_then(|p| serde_json::from_value(p.into()).ok())
        .ok_or_else(|| ApiError::BadRequest(format!("unknown platform: {platform}")))
}

fn build_evidence_envelope(
    platform: &str,
    evidence: Value,
    nvidia_gpu: Option<Value>,
    collateral: Option<Value>,
) -> Result<Vec<u8>, ApiError> {
    if is_attestation_envelope(&evidence) {
        return Err(ApiError::BadRequest(
            "evidence must be platform-specific evidence; put platform at the top level"
                .to_string(),
        ));
    }

    let mut envelope = serde_json::json!({
        "platform": platform,
        "evidence": evidence,
    });
    if let Some(gpu) = nvidia_gpu {
        envelope["nvidia_gpu"] = gpu;
    }
    if let Some(collateral) = collateral {
        envelope["collateral"] = collateral;
    }

    serde_json::to_vec(&envelope)
        .map_err(|e| ApiError::BadRequest(format!("invalid evidence JSON: {e}")))
}

fn is_attestation_envelope(evidence: &Value) -> bool {
    evidence.get("platform").is_some() && evidence.get("evidence").is_some()
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::{build_evidence_envelope, canonical_platform};
    use crate::error::ApiError;

    #[test]
    fn build_evidence_envelope_wraps_split_form_with_canonical_platform() {
        let normalized: Value = serde_json::from_slice(
            &build_evidence_envelope(
                &canonical_platform(Some("SNP")).unwrap().to_string(),
                json!({ "report": "abc" }),
                None,
                None,
            )
            .unwrap(),
        )
        .expect("normalized evidence should be JSON");

        assert_eq!(normalized["platform"], "snp");
        assert_eq!(normalized["evidence"]["report"], "abc");
        assert!(normalized.get("nvidia_gpu").is_none());
    }

    #[test]
    fn build_evidence_envelope_includes_gpu_bundle_when_present() {
        let gpu = json!({ "devices": [], "binding": { "kind": "concat" } });
        let normalized: Value = serde_json::from_slice(
            &build_evidence_envelope("tdx", json!({ "quote": "abc" }), Some(gpu.clone()), None)
                .unwrap(),
        )
        .expect("normalized evidence should be JSON");

        assert_eq!(normalized["platform"], "tdx");
        assert_eq!(normalized["nvidia_gpu"], gpu);
    }

    #[test]
    fn build_evidence_envelope_rejects_full_envelope_evidence() {
        let err = build_evidence_envelope(
            "snp",
            json!({
                "platform": "snp",
                "evidence": { "report": "abc" }
            }),
            None,
            None,
        )
        .unwrap_err();

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn policy_boundary_preserves_duplicate_key_rejection() {
        let valid = r#"{"evidence":{},"policies":{"tdx":{}}}"#;
        assert!(serde_json::from_str::<super::VerifyRequest>(valid).is_ok());
        for policies in [
            r#"{"tdx":{},"tdx":{}}"#,
            r#"{"dstack":null}"#,
            r#"{"future":{}}"#,
        ] {
            let request = format!(r#"{{"evidence":{{}},"policies":{policies}}}"#);
            assert!(serde_json::from_str::<super::VerifyRequest>(&request).is_err());
        }
    }

    #[test]
    fn gpu_expected_ueids_reach_the_policies() {
        let request = r#"{"evidence":{},"policies":{"nvidia_gpu":{"expected_ueids":["1"]}}}"#;
        let request: super::VerifyRequest = serde_json::from_str(request).unwrap();
        let gpu = request.policies.unwrap().gpu.unwrap();
        assert_eq!(gpu.expected_ueids, Some(vec!["1".to_string()]));
    }

    #[test]
    fn platform_is_required_and_must_be_known() {
        assert!(matches!(
            canonical_platform(None),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            canonical_platform(Some("not-a-platform")),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn is_attestation_envelope_detects_nested_envelope_shape() {
        assert!(super::is_attestation_envelope(&json!({
            "platform": "snp",
            "evidence": { "report": "abc" }
        })));
    }
}
