//! NVIDIA's statement that a certificate was not revoked (an OCSP response),
//! as a site stores it, and the rules for relying on it later. NVIDIA's
//! signature on a response is checked by the SDK, not here.

use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use x509_ocsp::{BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse};

use crate::collateral::refused;
use crate::error::Result;
use crate::platforms::nvidia_gpu::site::STATUS_URL_PREFIX;

const BASIC_RESPONSE: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");

/// SHA-256 of the DER `CertID` that names one certificate to a status
/// responder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CertIdDigest([u8; 32]);

impl CertIdDigest {
    fn of(cert_id: &CertId) -> Result<Self> {
        let der = cert_id
            .to_der()
            .map_err(|e| refused(format!("status certificate id: {e}")))?;
        Ok(Self(Sha256::digest(der).into()))
    }

    /// The one certificate a status request asks about.
    pub(crate) fn of_request(request: &[u8]) -> Result<Self> {
        let request = OcspRequest::from_der(request)
            .map_err(|e| refused(format!("unreadable status request: {e}")))?;
        let [only] = request.tbs_request.request_list.as_slice() else {
            return Err(refused(
                "a status request must ask about exactly one certificate",
            ));
        };
        Self::of(&only.req_cert)
    }

    /// Where a site stores NVIDIA's status for this certificate.
    pub(crate) fn status_url(&self) -> String {
        format!("{STATUS_URL_PREFIX}{}", hex::encode(self.0))
    }
}

/// What a stored status response claims, "good" for one certificate,
/// before the SDK checks NVIDIA's signature on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaimedStatus {
    this_update: i64,
    next_update: i64,
    responder_not_before: i64,
    responder_not_after: i64,
}

/// A [`ClaimedStatus`] whose validity window and responder certificate
/// checked out at `checked_at` (Unix seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CheckedStatus {
    validity_end: i64,
    checked_at: i64,
}

impl CheckedStatus {
    /// The last second this status counts: its nextUpdate, or when its
    /// responder's certificate expires if sooner.
    pub(crate) fn validity_end(&self) -> i64 {
        self.validity_end
    }

    /// The verification time (Unix seconds) at which this status passed.
    #[cfg(any(test, all(feature = "nvidia-gpu-attest", target_os = "linux")))]
    pub(crate) fn checked_at(&self) -> i64 {
        self.checked_at
    }
}

impl ClaimedStatus {
    /// `response`, when it is a successful status answering "good" for
    /// exactly the certificate `asked` names and for nothing else, until a
    /// nextUpdate no earlier than its thisUpdate.
    pub(crate) fn parse(response: &[u8], asked: CertIdDigest) -> Result<Self> {
        let response = OcspResponse::from_der(response)
            .map_err(|e| refused(format!("unreadable certificate status: {e}")))?;
        if response.response_status != x509_ocsp::OcspResponseStatus::Successful {
            return Err(refused(format!(
                "certificate status is {:?}, not successful",
                response.response_status
            )));
        }
        let body = response
            .response_bytes
            .filter(|bytes| bytes.response_type == BASIC_RESPONSE)
            .ok_or_else(|| refused("certificate status carries no basic response"))?;
        let basic = BasicOcspResponse::from_der(body.response.as_bytes())
            .map_err(|e| refused(format!("unreadable certificate status: {e}")))?;
        let [single] = basic.tbs_response_data.responses.as_slice() else {
            return Err(refused(
                "a stored status must answer for exactly one certificate",
            ));
        };
        if CertIdDigest::of(&single.cert_id)? != asked {
            return Err(refused(
                "certificate status answers for another certificate",
            ));
        }
        if !matches!(single.cert_status, CertStatus::Good(_)) {
            return Err(refused("certificate status is not good"));
        }
        // INVARIANT: the one carried certificate is the responder's; the SDK checks its signature.
        let [responder] = basic.certs.as_deref().unwrap_or_default() else {
            return Err(refused(
                "a stored status must carry exactly its responder's certificate",
            ));
        };
        let next_update = single
            .next_update
            .ok_or_else(|| refused("a stored status must carry a nextUpdate"))?;
        let validity = &responder.tbs_certificate.validity;
        let status = Self {
            this_update: unix_seconds(single.this_update.0.to_unix_duration()),
            next_update: unix_seconds(next_update.0.to_unix_duration()),
            responder_not_before: unix_seconds(validity.not_before.to_unix_duration()),
            responder_not_after: unix_seconds(validity.not_after.to_unix_duration()),
        };
        if status.next_update < status.this_update {
            return Err(refused("certificate status ends before it begins"));
        }
        if status.responder_not_after < status.responder_not_before {
            return Err(refused(
                "the certificate status responder's certificate ends before it begins",
            ));
        }
        Ok(status)
    }

    /// Refuse this status at `now` (Unix seconds) unless
    /// `thisUpdate <= now <= nextUpdate` and its responder's certificate is
    /// valid at `now`.
    pub(crate) fn check_at(self, now: i64) -> Result<CheckedStatus> {
        self.check_status_window(now)?;
        self.check_responder_window(now)?;
        Ok(CheckedStatus {
            validity_end: self.next_update.min(self.responder_not_after),
            checked_at: now,
        })
    }

    fn check_status_window(&self, now: i64) -> Result<()> {
        if now < self.this_update {
            return Err(refused(format!(
                "certificate status made at {} is dated after the verification time {}",
                utc(self.this_update),
                utc(now)
            )));
        }
        if now > self.next_update {
            return Err(refused(format!(
                "certificate status made at {} is past its nextUpdate {} at {}",
                utc(self.this_update),
                utc(self.next_update),
                utc(now)
            )));
        }
        Ok(())
    }

    fn check_responder_window(&self, now: i64) -> Result<()> {
        if !(self.responder_not_before..=self.responder_not_after).contains(&now) {
            return Err(refused(format!(
                "the certificate status responder's certificate is valid from {} to {}, not at {}",
                utc(self.responder_not_before),
                utc(self.responder_not_after),
                utc(now)
            )));
        }
        Ok(())
    }
}

/// DER times end in year 9999, so the seconds always fit.
pub(super) fn unix_seconds(since_epoch: std::time::Duration) -> i64 {
    since_epoch.as_secs() as i64
}

fn utc(unix_seconds: i64) -> String {
    chrono::DateTime::from_timestamp(unix_seconds, 0)
        .map_or_else(|| unix_seconds.to_string(), |t| t.to_rfc3339())
}

#[cfg(test)]
mod tests {
    use super::super::b200::{self, DAY, DEVICE_CHAIN_STATUS_TIME};
    use super::*;

    fn digest(cert_id: &str) -> CertIdDigest {
        CertIdDigest(hex::decode(cert_id).unwrap().try_into().unwrap())
    }

    /// Every saved status response, with the digest of the certificate its
    /// file is named after.
    fn saved_responses() -> Vec<(CertIdDigest, Vec<u8>)> {
        b200::cert_ids()
            .into_iter()
            .map(|id| (digest(&id), b200::read(&format!("ocsp-responses/{id}.der"))))
            .collect()
    }

    /// The saved response for one certificate of the GPU's own chain.
    fn device_chain_response() -> (CertIdDigest, Vec<u8>) {
        let name = "09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9";
        (
            digest(name),
            b200::read(&format!("ocsp-responses/{name}.der")),
        )
    }

    fn basic_response(response: &[u8]) -> BasicOcspResponse {
        let response = OcspResponse::from_der(response).unwrap();
        BasicOcspResponse::from_der(response.response_bytes.unwrap().response.as_bytes()).unwrap()
    }

    /// `bytes` with `patch` written over the start of the one occurrence of
    /// `marker`.
    fn patched(bytes: &[u8], marker: &[u8], patch: &[u8]) -> Vec<u8> {
        let at: Vec<_> = (0..bytes.len())
            .filter(|&i| bytes[i..].starts_with(marker))
            .collect();
        let [at] = at.as_slice() else {
            panic!("{} occurrences of {marker:02x?}", at.len());
        };
        let mut patched = bytes.to_vec();
        patched[*at..*at + patch.len()].copy_from_slice(patch);
        patched
    }

    #[test]
    fn every_saved_status_is_good_for_its_own_certificate() {
        for (digest, body) in saved_responses() {
            let status = ClaimedStatus::parse(&body, digest).unwrap();
            assert!(
                [DEVICE_CHAIN_STATUS_TIME, DEVICE_CHAIN_STATUS_TIME + 1]
                    .contains(&status.this_update),
                "{status:?}"
            );
            assert_eq!(status.next_update, status.this_update + DAY);
        }
    }

    #[test]
    fn a_status_is_refused_for_any_other_certificate() {
        let saved = saved_responses();
        for (digest, _) in &saved {
            for (other, body) in &saved {
                if other != digest {
                    assert!(ClaimedStatus::parse(body, *digest).is_err());
                }
            }
        }
        let (_, body) = device_chain_response();
        let mut cert_id = basic_response(&body).tbs_response_data.responses[0]
            .cert_id
            .clone();
        let mut key_hash = cert_id.issuer_key_hash.as_bytes().to_vec();
        key_hash[0] ^= 1;
        cert_id.issuer_key_hash = der::asn1::OctetString::new(key_hash).unwrap();
        let same_serial_other_issuer = CertIdDigest::of(&cert_id).unwrap();
        assert!(ClaimedStatus::parse(&body, same_serial_other_issuer).is_err());
    }

    #[test]
    fn each_status_request_the_sdk_sent_names_its_saved_status() {
        for (digest, _) in saved_responses() {
            let name = hex::encode(digest.0);
            let request = b200::read(&format!("ocsp-requests/{name}.der"));
            assert_eq!(CertIdDigest::of_request(&request).unwrap(), digest);
        }
    }

    #[test]
    fn a_status_request_for_two_certificates_is_refused() {
        let (digest, _) = device_chain_response();
        let name = hex::encode(digest.0);
        let request = b200::read(&format!("ocsp-requests/{name}.der"));
        let mut two = OcspRequest::from_der(&request).unwrap();
        let first = two.tbs_request.request_list[0].clone();
        two.tbs_request.request_list.push(first);
        assert!(CertIdDigest::of_request(&two.to_der().unwrap()).is_err());
        assert!(CertIdDigest::of_request(b"not a request").is_err());
    }

    #[test]
    fn the_status_time_is_when_the_certificate_was_stated_good() {
        let (digest, body) = device_chain_response();
        let produced_at_moved = patched(&body, b"\x18\x0f20261201041824Z\x30", b"\x18\x0f2025");
        let data = basic_response(&produced_at_moved).tbs_response_data;
        assert_ne!(data.produced_at, data.responses[0].this_update);
        let status = ClaimedStatus::parse(&produced_at_moved, digest).unwrap();
        assert_eq!(status.this_update, DEVICE_CHAIN_STATUS_TIME);
    }

    #[test]
    fn a_status_other_than_good_or_successful_is_refused() {
        let (digest, body) = device_chain_response();
        let unknown = patched(&body, b"\x80\x00\x18\x0f", b"\x82");
        let single = &basic_response(&unknown).tbs_response_data.responses[0];
        assert!(matches!(single.cert_status, CertStatus::Unknown(_)));
        assert!(ClaimedStatus::parse(&unknown, digest).is_err());

        let try_later = patched(&body, b"\x0a\x01\x00\xa0", b"\x0a\x01\x03");
        let response = OcspResponse::from_der(&try_later).unwrap();
        assert_eq!(
            response.response_status,
            x509_ocsp::OcspResponseStatus::TryLater
        );
        assert!(ClaimedStatus::parse(&try_later, digest).is_err());

        for garbage in [&b""[..], b"<html>", &body[..body.len() - 1]] {
            assert!(ClaimedStatus::parse(garbage, digest).is_err());
        }
    }

    #[test]
    fn a_status_counts_from_its_this_update_through_its_next_update() {
        let (digest, body) = device_chain_response();
        let status = ClaimedStatus::parse(&body, digest).unwrap();
        let made = DEVICE_CHAIN_STATUS_TIME;
        let checked = status.check_at(made).unwrap();
        assert_eq!(checked.validity_end(), made + DAY);
        assert_eq!(checked.checked_at(), made);
        status.check_at(made + DAY).unwrap();
        let stale = status.check_at(made + DAY + 1).unwrap_err();
        assert!(stale.to_string().contains("past its nextUpdate"));
        let early = status.check_at(made - 1).unwrap_err();
        assert!(early.to_string().contains("dated after"));
    }

    #[test]
    fn a_status_counts_only_while_its_responders_certificate_is_valid() {
        let (digest, body) = device_chain_response();
        let saved = ClaimedStatus::parse(&body, digest).unwrap();
        // NVIDIA OCSP Responder L2 GB100: 2024-03-19T00:00:00Z to 2027-03-18T23:59:59Z.
        assert_eq!(saved.responder_not_before, 1_710_806_400);
        assert_eq!(saved.responder_not_after, 1_805_414_399);

        let made = DEVICE_CHAIN_STATUS_TIME;
        let responder_inside_status = ClaimedStatus {
            responder_not_before: made + 1,
            responder_not_after: made + DAY - 1,
            ..saved
        };
        let checked = responder_inside_status.check_at(made + 1).unwrap();
        assert_eq!(checked.validity_end(), made + DAY - 1);
        responder_inside_status.check_at(made + DAY - 1).unwrap();
        for outside in [made, made + DAY] {
            let err = responder_inside_status.check_at(outside).unwrap_err();
            assert!(
                err.to_string().contains("responder's certificate"),
                "at {outside}"
            );
        }
    }

    /// `response` with its basic response changed by `edit`, unsigned.
    fn edited(response: &[u8], edit: impl FnOnce(&mut BasicOcspResponse)) -> Vec<u8> {
        let mut response = OcspResponse::from_der(response).unwrap();
        let bytes = response.response_bytes.as_mut().unwrap();
        let mut basic = BasicOcspResponse::from_der(bytes.response.as_bytes()).unwrap();
        edit(&mut basic);
        bytes.response = der::asn1::OctetString::new(basic.to_der().unwrap()).unwrap();
        response.to_der().unwrap()
    }

    #[test]
    fn a_status_without_a_next_update_or_with_an_inverted_window_is_refused() {
        let (digest, body) = device_chain_response();
        assert!(ClaimedStatus::parse(&edited(&body, |_| {}), digest).is_ok());
        type Edit = fn(&mut BasicOcspResponse);
        let edits: [(Edit, &str); 3] = [
            (
                |basic| basic.tbs_response_data.responses[0].next_update = None,
                "a stored status must carry a nextUpdate",
            ),
            (
                |basic| {
                    let single = &mut basic.tbs_response_data.responses[0];
                    let next_update = single.next_update.replace(single.this_update);
                    single.this_update = next_update.unwrap();
                },
                "certificate status ends before it begins",
            ),
            (
                |basic| {
                    let validity = &mut basic.certs.as_mut().unwrap()[0].tbs_certificate.validity;
                    std::mem::swap(&mut validity.not_before, &mut validity.not_after);
                },
                "responder's certificate ends before it begins",
            ),
        ];
        for (case, (edit, why)) in edits.into_iter().enumerate() {
            let refusal = ClaimedStatus::parse(&edited(&body, edit), digest).unwrap_err();
            assert!(refusal.to_string().contains(why), "case {case}");
        }
    }

    #[test]
    fn a_status_must_carry_exactly_its_responders_certificate() {
        let (digest, body) = device_chain_response();
        let carrying =
            |certs: Option<Vec<x509_cert::Certificate>>| edited(&body, |basic| basic.certs = certs);
        let responder = basic_response(&body).certs.unwrap().remove(0);
        let saved = ClaimedStatus::parse(&body, digest).unwrap();
        let rebuilt = carrying(Some(vec![responder.clone()]));
        assert_eq!(ClaimedStatus::parse(&rebuilt, digest).unwrap(), saved);
        for certs in [None, Some(vec![]), Some(vec![responder.clone(), responder])] {
            assert!(ClaimedStatus::parse(&carrying(certs), digest).is_err());
        }
    }

    #[test]
    fn a_status_is_stored_under_its_certificate() {
        let (digest, _) = device_chain_response();
        assert_eq!(
            digest.status_url(),
            "https://ocsp.ndis.nvidia.com#cert-id=\
             09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9"
        );
    }
}
