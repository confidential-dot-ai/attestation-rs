//! A site generation's NVIDIA objects, checked at its preparation time as
//! local verification will use them.

use der::{Decode, Encode};
use x509_ocsp::{BasicOcspResponse, OcspRequest, OcspResponse, Request, TbsRequest, Version};

use super::rim::NvidiaSignedRim;
use super::rim_url;
use super::status::{CertIdDigest, ClaimedStatus};
use crate::collateral::refused;
use crate::context::HeldResponse;
use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::site::STATUS_URL_PREFIX;

/// Refuse unless every RIM among `objects` passes and its signer chain began
/// by `at` (Unix seconds), and every certificate status is good at `at` for
/// the certificate its URL names. Other objects are not looked at.
pub(crate) fn check_selected(objects: &[HeldResponse], at: i64) -> Result<()> {
    let rims = rim_url("");
    for (url, body, _) in objects {
        if url.starts_with(&rims) {
            let rim = NvidiaSignedRim::of(body)?;
            if rim.signer_chain_began() > at {
                return Err(refused(format!(
                    "{url}: its signer chain begins after {at}"
                )));
            }
        } else if url.starts_with(STATUS_URL_PREFIX) {
            check_status(url, body, at).map_err(|e| naming(url, e))?;
        }
    }
    Ok(())
}

/// `body`, stored at `url`, good at `at` for the certificate `url` names.
fn check_status(url: &str, body: &[u8], at: i64) -> Result<()> {
    let cert_id = CertIdDigest::of_request(&request_for(body)?)?;
    if cert_id.status_url() != url {
        return Err(refused("the status answers for another certificate"));
    }
    ClaimedStatus::parse(body, cert_id)?.check_at(at)?;
    Ok(())
}

/// A status request for each certificate `response` answers for, as the SDK
/// sends one.
fn request_for(response: &[u8]) -> Result<Vec<u8>> {
    let unreadable = |e: der::Error| refused(format!("unreadable certificate status: {e}"));
    let response = OcspResponse::from_der(response).map_err(unreadable)?;
    let body = response
        .response_bytes
        .ok_or_else(|| refused("certificate status carries no basic response"))?;
    let basic = BasicOcspResponse::from_der(body.response.as_bytes()).map_err(unreadable)?;
    let requests = basic.tbs_response_data.responses.into_iter();
    let request = OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: requests
                .map(|single| Request {
                    req_cert: single.cert_id,
                    single_request_extensions: None,
                })
                .collect(),
            request_extensions: None,
        },
        optional_signature: None,
    };
    request.to_der().map_err(unreadable)
}

fn naming(url: &str, error: AttestationError) -> AttestationError {
    match error {
        AttestationError::CertChainError(why) => refused(format!("{url}: {why}")),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::super::b200::{cert_ids, read, CAPTURED, DAY, DEVICE_CHAIN_STATUS_TIME, RIMS};
    use super::*;

    fn status(cert_id: &str) -> HeldResponse {
        let body = read(&format!("ocsp-responses/{cert_id}.der"));
        (format!("{STATUS_URL_PREFIX}{cert_id}"), body, None)
    }

    fn rims() -> Vec<HeldResponse> {
        let rim = |id: &str| (rim_url(id), read(&format!("rims/{id}.json")), None);
        RIMS.iter().map(|id| rim(id)).collect()
    }

    /// The B200's RIMs and statuses, and an object of Intel's.
    fn generation() -> Vec<HeldResponse> {
        let intel = (
            "https://api.trustedservices.intel.com/x".into(),
            vec![0],
            None,
        );
        let statuses = cert_ids().into_iter().map(|id| status(&id));
        rims().into_iter().chain(statuses).chain([intel]).collect()
    }

    fn refusal(objects: &[HeldResponse], at: i64) -> String {
        let err = check_selected(objects, at).unwrap_err();
        assert!(
            matches!(err, AttestationError::CertChainError(_)),
            "refused as a certificate-chain error"
        );
        err.to_string()
    }

    #[test]
    fn the_b200_objects_pass_while_every_status_counts() {
        check_selected(&generation(), CAPTURED).unwrap();
        check_selected(&generation(), DEVICE_CHAIN_STATUS_TIME + DAY).unwrap();
        let early = refusal(&generation(), DEVICE_CHAIN_STATUS_TIME - 1);
        assert!(
            early.contains("dated after"),
            "a status dated after the verification time"
        );
        let late = refusal(&generation(), DEVICE_CHAIN_STATUS_TIME + DAY + 1);
        assert!(
            late.contains("past its nextUpdate"),
            "a status past its nextUpdate"
        );
        assert!(
            late.contains(STATUS_URL_PREFIX),
            "the refusal names the status URL"
        );
    }

    #[test]
    fn a_status_stored_for_another_certificate_is_refused() {
        let ids = cert_ids();
        let mut swapped = status(&ids[0]);
        swapped.1 = status(&ids[1]).1;
        let why = refusal(&[swapped], CAPTURED);
        assert!(
            why.contains("answers for another certificate"),
            "a status answering for another certificate"
        );
        let mut garbled = status(&ids[0]);
        garbled.1.truncate(40);
        assert!(refusal(&[garbled], CAPTURED).contains("unreadable"));
    }

    #[test]
    fn a_rim_that_fails_or_whose_signers_had_not_begun_is_refused() {
        // The driver RIM signer's certificate begins last: 2026-04-24T05:42:55Z.
        let driver_signer_start = 1_777_009_375;
        check_selected(&rims(), driver_signer_start).unwrap();
        let why = refusal(&rims(), driver_signer_start - 1);
        assert!(
            why.contains("signer chain begins after"),
            "a RIM signer chain that begins after the time"
        );
        let mut altered = rims();
        altered[0].1.truncate(100);
        refusal(&altered, CAPTURED);
    }
}
