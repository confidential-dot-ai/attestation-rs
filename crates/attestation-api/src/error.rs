use attestation::AttestationError;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("verification failed: {0}")]
    Verification(#[from] AttestationError),

    #[error("no TEE platform detected")]
    NoPlatform,

    #[error("attestation is disabled")]
    AttestNotAvailable,

    #[error("invalid request: {0}")]
    BadRequest(String),

    #[error("invalid request: {0}")]
    Body(#[from] JsonRejection),

    /// Genuine evidence that did not satisfy a request in the v0.6.0 `params`
    /// shape, where that is an error and not a result.
    #[error("verification failed: {0}")]
    Refused(String),

    #[error("token issuer not configured")]
    TokenNotConfigured,

    #[error("internal error: {0}")]
    Internal(String),

    #[error("overloaded, retry later")]
    Overloaded,
}

/// The longest wait passed on to callers, whatever the vendor asked for.
const MAX_RETRY_AFTER: u64 = 3600;

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.respond(false)
    }
}

impl ApiError {
    /// The response. With `in_params`, to a request in the v0.6.0 `params`
    /// shape: the same response under the error code of that contract.
    pub(crate) fn respond(self, in_params: bool) -> Response {
        let (status, error_key) = match &self {
            // v0.6.0 had two answers to a verifier error, whatever its kind.
            ApiError::Verification(AttestationError::CollateralUnavailable { .. }) if in_params => {
                (StatusCode::BAD_GATEWAY, "cert_fetch_failed")
            }
            ApiError::Verification(_) if in_params => {
                (StatusCode::UNPROCESSABLE_ENTITY, "verification_failed")
            }
            // Collateral this service could not fetch, so it is the upstream that
            // failed and not the submitted evidence. Retryable.
            ApiError::Verification(AttestationError::CollateralUnavailable { .. }) => {
                (StatusCode::BAD_GATEWAY, "collateral_unavailable")
            }
            ApiError::Verification(e) if e.is_invalid_params() => {
                (StatusCode::BAD_REQUEST, "bad_request")
            }
            ApiError::Verification(AttestationError::PlatformNotAllowed(_)) => {
                (StatusCode::UNPROCESSABLE_ENTITY, "platform_not_allowed")
            }
            ApiError::Verification(_) | ApiError::Refused(_) => {
                (StatusCode::UNPROCESSABLE_ENTITY, "verification_failed")
            }
            ApiError::NoPlatform => (StatusCode::SERVICE_UNAVAILABLE, "no_platform"),
            ApiError::AttestNotAvailable => (StatusCode::BAD_REQUEST, "attest_not_available"),
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            ApiError::Body(rejection) => match rejection.status() {
                StatusCode::PAYLOAD_TOO_LARGE => {
                    (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
                }
                StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                    (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
                }
                _ => (StatusCode::BAD_REQUEST, "bad_request"),
            },
            ApiError::TokenNotConfigured => (StatusCode::BAD_REQUEST, "token_not_configured"),
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            ApiError::Overloaded => (StatusCode::SERVICE_UNAVAILABLE, "overloaded"),
        };

        let message = match &self {
            ApiError::Internal(detail) => {
                tracing::error!(detail, "internal error");
                "an internal error occurred".to_string()
            }
            // The inner error alone: these are not verdicts on the evidence, so
            // `Verification`'s "verification failed" prefix would mislead.
            ApiError::Verification(inner) if inner.is_retryable() || inner.is_invalid_params() => {
                inner.to_string()
            }
            other => other.to_string(),
        };

        let retry_after = match &self {
            ApiError::Verification(inner) if inner.is_retryable() => {
                Some(inner.retry_after().unwrap_or(1).min(MAX_RETRY_AFTER))
            }
            ApiError::Overloaded => Some(1),
            _ => None,
        };
        let body = ErrorBody {
            error: error_key,
            message,
        };
        let mut response = (status, axum::Json(body)).into_response();
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, seconds.into());
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn error_key(resp: Response) -> String {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read error body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("error body is JSON");
        json["error"].as_str().expect("error key").to_string()
    }

    #[tokio::test]
    async fn collateral_this_service_could_not_fetch_is_an_upstream_failure() {
        let resp = ApiError::Verification(AttestationError::CollateralUnavailable {
            collateral: "amd-crl genoa".into(),
            retry_after: None,
            detail: "HTTP 503".into(),
        })
        .into_response();

        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(resp.headers()["retry-after"], "1");
        assert_eq!(error_key(resp).await, "collateral_unavailable");
    }

    #[tokio::test]
    async fn a_params_request_is_told_so_in_the_code_of_its_contract() {
        let unavailable = |collateral: &str| {
            ApiError::Verification(AttestationError::CollateralUnavailable {
                collateral: collateral.into(),
                retry_after: Some(7),
                detail: "HTTP 429".into(),
            })
        };
        let resp = unavailable("vcek genoa").respond(true);
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(resp.headers()["retry-after"], "7");
        assert_eq!(error_key(resp).await, "cert_fetch_failed");

        let invalid = || ApiError::Verification(AttestationError::InvalidParams("x".into()));
        assert_eq!(invalid().respond(false).status(), StatusCode::BAD_REQUEST);
        let refused = ApiError::Refused("report_data mismatch".into());
        for refused in [refused, invalid()] {
            let resp = refused.respond(true);
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(error_key(resp).await, "verification_failed");
        }
    }

    #[tokio::test]
    async fn a_vendor_retry_after_is_passed_on() {
        let resp = ApiError::Verification(AttestationError::CollateralUnavailable {
            collateral: "tcb-info 70a06d070000".into(),
            retry_after: Some(120),
            detail: "HTTP 429".into(),
        })
        .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(resp.headers()["retry-after"], "120");

        let resp = ApiError::Verification(AttestationError::CollateralUnavailable {
            collateral: "tcb-info 70a06d070000".into(),
            retry_after: Some(u64::MAX),
            detail: "HTTP 429".into(),
        })
        .into_response();
        assert_eq!(resp.headers()["retry-after"], "3600");
    }

    #[tokio::test]
    async fn a_chain_that_does_not_validate_is_still_a_verdict() {
        let resp = ApiError::Verification(AttestationError::CertChainError(
            "VCEK is not signed by the ASK".to_string(),
        ))
        .into_response();

        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error_key(resp).await, "verification_failed");
    }

    #[tokio::test]
    async fn invalid_params_are_a_bad_request() {
        for err in [
            AttestationError::InvalidParams("accepted_tcb_statuses is empty".to_string()),
            AttestationError::ReportDataTooLarge { max: 64 },
        ] {
            let resp = ApiError::Verification(err).into_response();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_eq!(error_key(resp).await, "bad_request");
        }
    }
}
