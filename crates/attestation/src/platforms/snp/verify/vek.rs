//! AMD SEV-SNP VEK (VCEK / VLEK) certificate chain, validity, and TCB OID checks.

use der::Decode;
use sev::certs::snp::{Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;
use x509_parser::prelude::{FromDer as X509FromDer, X509Certificate};

use crate::collateral::AmdKey;
use crate::error::{AttestationError, Result};
use crate::platforms::snp::certs;
use crate::types::{ProcessorGeneration, SnpTcb};

use super::policy::snp_tcb;

// OID constants from AMD SEV-SNP ABI specification.
const HW_ID_OID: &str = "1.3.6.1.4.1.3704.1.4";
const UCODE_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.8";
const SNP_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.3";
const TEE_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.2";
const LOADER_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.1";
const FMC_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.9";

/// Verify the AMD certificate chain: ARK (self-signed) -> ASK -> VCEK.
/// Delegates to the sev crate's Verifiable trait.
pub fn verify_cert_chain(ark_der: &[u8], ask_der: &[u8], vcek_der: &[u8]) -> Result<()> {
    let chain = Chain::from_der(ark_der, ask_der, vcek_der)
        .map_err(|e| AttestationError::CertChainError(format!("chain parse: {e}")))?;
    chain
        .verify()
        .map_err(|e| AttestationError::CertChainError(format!("chain verify: {e}")))?;
    Ok(())
}

fn outside_validity(cert: &X509Certificate<'_>, now: i64) -> Result<bool> {
    let validity = cert.validity();
    let now = crate::utils::asn1_time(now)?;
    Ok(now < validity.not_before || now > validity.not_after)
}

fn vek_outside_validity() -> AttestationError {
    AttestationError::CertChainError("VEK certificate is outside its validity".into())
}

/// Verify a VEK (VCEK/VLEK) certificate's validity period (notBefore/notAfter)
/// at `now` (Unix seconds). Outside it, a [`AttestationError::CertChainError`]:
/// without its issuer verified, the certificate's key type is unknown.
pub fn verify_vek_validity_period(vek_der: &[u8], now: i64) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(vek_der).map_err(|e| {
        AttestationError::CertChainError(format!("VEK x509 parse for validity: {e}"))
    })?;
    if outside_validity(&cert, now)? {
        return Err(vek_outside_validity());
    }
    Ok(())
}

/// Verify the full endorsement-key policy for an inline VEK against the
/// bundled AMD roots: the ASK/ASVK → VEK link (VLEK auto-detected from
/// the certificate CN), the bundled ARK and ASK/ASVK valid at `now` (else
/// [`AttestationError::CertChainError`]), the VEK validity period (outside it,
/// a VCEK is [`AttestationError::CollateralOutsideValidity`]), and the VEK's
/// chip-id/TCB OID cross-validation against the report. This is step 6 of
/// [`super::Snp::evaluate`] as one unit, for callers that resolve the VEK
/// themselves. Revocation is out of scope; use [`super::Snp`] for verification
/// with AMD revocation checks.
pub fn verify_vek_endorsement(
    report: &AttestationReport,
    vek_der: &[u8],
    processor_gen: ProcessorGeneration,
    now: i64,
) -> Result<()> {
    ParsedVek::parse(vek_der)?
        .verify_endorsement(report, processor_gen, now)
        .map(|_| ())
}

/// The bundled ARK of `processor_gen`, and its ASK or ASVK that issues
/// `key`, are valid at `now`.
fn check_issuers_valid(key: AmdKey, processor_gen: ProcessorGeneration, now: i64) -> Result<()> {
    check_bundled_valid(certs::get_ark(processor_gen), now)?;
    check_bundled_valid(issuer_der(key, processor_gen), now)
}

fn check_bundled_valid(der: &[u8], now: i64) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| AttestationError::CertChainError(format!("bundled AMD certificate: {e}")))?;
    if outside_validity(&cert, now)? {
        return Err(AttestationError::CertChainError(format!(
            "bundled AMD certificate {} is outside its validity at the evaluation time",
            cert_common_name(&cert)?
        )));
    }
    Ok(())
}

pub(super) fn issuer_der(key: AmdKey, processor_gen: ProcessorGeneration) -> &'static [u8] {
    match key {
        AmdKey::Vcek => certs::get_ask(processor_gen),
        AmdKey::Vlek => certs::get_asvk(processor_gen),
    }
}

/// Parsed AMD VEK (VCEK or VLEK) with its X.509 certificate and key kind resolved once.
pub(super) struct ParsedVek<'a> {
    der: &'a [u8],
    cert: X509Certificate<'a>,
    pub(super) key: AmdKey,
}

impl<'a> ParsedVek<'a> {
    pub(super) fn parse(der: &'a [u8]) -> Result<Self> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| AttestationError::CertChainError(format!("VEK x509 parse: {e}")))?;
        let key = if cert_common_name(&cert)?.contains("VLEK") {
            AmdKey::Vlek
        } else {
            AmdKey::Vcek
        };
        Ok(Self { der, cert, key })
    }

    fn key_name(&self) -> &'static str {
        match self.key {
            AmdKey::Vcek => "VCEK",
            AmdKey::Vlek => "VLEK",
        }
    }

    /// Outside its validity a VCEK is expired `vcek` collateral, the only
    /// VEK kind the evidence names; a VLEK is a chain error.
    fn check_validity(&self, now: i64) -> Result<()> {
        if !outside_validity(&self.cert, now)? {
            return Ok(());
        }
        Err(match self.key {
            AmdKey::Vcek => AttestationError::CollateralOutsideValidity {
                collateral: "vcek".into(),
            },
            AmdKey::Vlek => vek_outside_validity(),
        })
    }

    fn extension(&self, oid: &str) -> Option<&[u8]> {
        self.cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_string() == oid)
            .map(|e| e.value)
    }

    pub(super) fn verify_endorsement(
        &self,
        report: &AttestationReport,
        processor_gen: ProcessorGeneration,
        now: i64,
    ) -> Result<Certificate> {
        let vek = self.verify_issuer_signature(processor_gen)?;
        check_issuers_valid(self.key, processor_gen, now)?;
        self.check_validity(now)?;
        self.check_binding(
            &report.chip_id,
            &snp_tcb(&report.reported_tcb),
            processor_gen,
        )?;
        Ok(vek)
    }

    fn verify_issuer_signature(&self, processor_gen: ProcessorGeneration) -> Result<Certificate> {
        // The bundled ARK and its ASK/ASVK links are checked by a test, not here.
        let parse = |der, what| {
            Certificate::from_der(der)
                .map_err(|e| AttestationError::CertChainError(format!("{what} parse: {e}")))
        };
        let issuer = parse(issuer_der(self.key, processor_gen), "VEK issuer")?;
        let vek = parse(self.der, "VEK")?;
        (&issuer, &vek)
            .verify()
            .map_err(|e| AttestationError::CertChainError(format!("VEK signature: {e}")))?;
        Ok(vek)
    }

    pub(super) fn check_binding(
        &self,
        chip_id: &[u8; 64],
        tcb: &SnpTcb,
        processor_gen: ProcessorGeneration,
    ) -> Result<()> {
        if self.key == AmdKey::Vcek {
            self.check_chip_id(chip_id, processor_gen)?;
        }
        self.check_tcb_spls(tcb)?;
        self.check_fmc_spl(tcb.fmc, processor_gen)
    }

    fn check_chip_id(
        &self,
        report_chip_id: &[u8; 64],
        processor_gen: ProcessorGeneration,
    ) -> Result<()> {
        let ext_value = self.extension(HW_ID_OID).ok_or_else(|| {
            AttestationError::TcbMismatch("VCEK missing required HW_ID OID extension".to_string())
        })?;
        let cert_chip_id = get_oid_octets(ext_value).ok_or_else(|| {
            AttestationError::TcbMismatch("VCEK HW_ID OID has unparseable value".to_string())
        })?;
        if !chip_id_matches(cert_chip_id, report_chip_id, processor_gen) {
            return Err(AttestationError::TcbMismatch(
                "VCEK chip_id does not match report chip_id".to_string(),
            ));
        }
        Ok(())
    }

    fn check_tcb_spls(&self, tcb: &SnpTcb) -> Result<()> {
        let checks: &[(&str, u8, &str)] = &[
            (LOADER_SPL_OID, tcb.bootloader, "bootloader"),
            (TEE_SPL_OID, tcb.tee, "tee"),
            (SNP_SPL_OID, tcb.snp, "snp"),
            (UCODE_SPL_OID, tcb.microcode, "microcode"),
        ];
        for &(oid, expected, name) in checks {
            self.check_spl_oid(oid, expected, name)?;
        }
        Ok(())
    }

    fn check_spl_oid(&self, oid: &str, expected: u8, name: &str) -> Result<()> {
        let key_name = self.key_name();
        let ext_value = self.extension(oid).ok_or_else(|| {
            AttestationError::TcbMismatch(format!(
                "{key_name} missing required OID extension: {name}"
            ))
        })?;
        let cert_val = get_oid_int(ext_value).ok_or_else(|| {
            AttestationError::TcbMismatch(format!("{key_name} {name} OID has unparseable value"))
        })?;
        if cert_val != expected {
            return Err(AttestationError::TcbMismatch(format!(
                "{key_name} {name} SPL {cert_val} does not match report {expected}"
            )));
        }
        Ok(())
    }

    fn check_fmc_spl(&self, fmc: Option<u8>, processor_gen: ProcessorGeneration) -> Result<()> {
        let Some(fmc_expected) = fmc else {
            return Ok(());
        };
        let key_name = self.key_name();
        let Some(ext_value) = self.extension(FMC_SPL_OID) else {
            if fmc_expected != 0 || processor_gen == ProcessorGeneration::Turin {
                return Err(AttestationError::TcbMismatch(format!(
                    "report FMC SPL is {fmc_expected} but {key_name} certificate lacks FMC OID extension"
                )));
            }
            return Ok(());
        };
        let cert_val = get_oid_int(ext_value).ok_or_else(|| {
            AttestationError::TcbMismatch(format!("{key_name} FMC OID has unparseable value"))
        })?;
        if cert_val != fmc_expected {
            return Err(AttestationError::TcbMismatch(format!(
                "{key_name} fmc SPL {cert_val} does not match report {fmc_expected}"
            )));
        }
        Ok(())
    }
}

fn cert_common_name<'a>(cert: &'a X509Certificate<'a>) -> Result<&'a str> {
    cert.subject()
        .iter_common_name()
        .next()
        .ok_or_else(|| {
            AttestationError::CertChainError("VEK certificate has no Common Name".to_string())
        })?
        .as_str()
        .map_err(|e| {
            AttestationError::CertChainError(format!("VEK Common Name is not valid UTF-8: {e}"))
        })
}

fn chip_id_matches(
    cert_chip_id: &[u8],
    report_chip_id: &[u8; 64],
    processor_gen: ProcessorGeneration,
) -> bool {
    match processor_gen {
        ProcessorGeneration::Turin => turin_chip_id_matches(cert_chip_id, report_chip_id),
        ProcessorGeneration::Milan | ProcessorGeneration::Genoa => {
            cert_chip_id.len() == report_chip_id.len()
                && crate::utils::constant_time_eq(cert_chip_id, report_chip_id)
        }
    }
}

/// Turin's VCEK HW_ID is shorter than the report's 64-byte chip_id field
/// (8 meaningful bytes + 56 zero pad): compare the prefix in constant time
/// and confirm the remainder is zero.
fn turin_chip_id_matches(cert_chip_id: &[u8], report_chip_id: &[u8; 64]) -> bool {
    const MIN_CHIP_ID_LEN: usize = 8;
    let prefix_len = cert_chip_id.len();
    prefix_len >= MIN_CHIP_ID_LEN
        && prefix_len <= report_chip_id.len()
        && crate::utils::constant_time_eq(cert_chip_id, &report_chip_id[..prefix_len])
        && report_chip_id[prefix_len..].iter().all(|b| *b == 0)
}

/// Check if a VEK certificate is a VLEK (versioned loaded endorsement key)
/// by examining its Common Name.
pub(crate) fn is_vlek_cert(vek_der: &[u8]) -> Result<bool> {
    Ok(ParsedVek::parse(vek_der)?.key == AmdKey::Vlek)
}

/// Extract a u8 integer value from a DER-encoded extension value.
/// AMD VCEK TCB extensions encode SPL values as DER INTEGERs.
fn get_oid_int(ext_value: &[u8]) -> Option<u8> {
    <u8 as Decode>::from_der(ext_value).ok()
}

/// Extract the chip_id bytes from the VCEK HW_ID extension value.
///
/// Some VCEK certificates encode the chip_id as a DER OCTET STRING,
/// while others (notably Azure VCEK certs from THIM/IMDS) encode it
/// as raw bytes without an inner DER wrapper. This matches the approach
/// used by the Trustee reference implementation.
fn get_oid_octets(ext_value: &[u8]) -> Option<&[u8]> {
    if let Ok(octet_string) = der::asn1::OctetStringRef::from_der(ext_value) {
        return Some(octet_string.as_bytes());
    }
    if !ext_value.is_empty() {
        return Some(ext_value);
    }
    None
}

/// Verify that a VEK certificate was issued for the report's chip and TCB.
pub fn verify_vcek_tcb(
    report: &AttestationReport,
    vcek_der: &[u8],
    processor_gen: ProcessorGeneration,
) -> Result<()> {
    check_vek_binding(
        vcek_der,
        &report.chip_id,
        &snp_tcb(&report.reported_tcb),
        processor_gen,
    )
}

/// Verify that a VEK certificate's TCB extensions name `chip_id` and `tcb`.
///
/// - For "VCEK" certificates: validates chip_id and TCB SPL exact equality.
/// - For "VLEK" certificates: skips chip_id check, only validates TCB SPLs.
///
/// `processor_gen` gates the chip_id comparison: only Turin uses a short
/// (8-byte + zero-pad) HW_ID, so the short-prefix path is taken there alone.
/// Milan/Genoa must match the full 64-byte chip_id exactly.
pub fn check_vek_binding(
    vcek_der: &[u8],
    chip_id: &[u8; 64],
    tcb: &SnpTcb,
    processor_gen: ProcessorGeneration,
) -> Result<()> {
    ParsedVek::parse(vcek_der)?.check_binding(chip_id, tcb, processor_gen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platforms::snp::verify::parse_report;
    use crate::platforms::snp::verify::tests::{
        now_secs, valid_window, IMDS_VCEK, LIVE_REPORT_V5, LIVE_VCEK_GENOA, TEST_REPORT, TEST_VCEK,
    };
    use time::macros::datetime;
    use time::OffsetDateTime;

    fn mint_leaf(serial: &[u8], not_before: OffsetDateTime, not_after: OffsetDateTime) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(serial));
        params.not_before = not_before;
        params.not_after = not_after;
        params.self_signed(&key).unwrap().der().to_vec()
    }

    const LEAF_SERIAL: &[u8] = &[0x01, 0x02, 0x03, 0x04];

    #[test]
    fn test_get_oid_int_and_octets() {
        assert_eq!(get_oid_int(&[0x02, 0x01, 0x73]), Some(115));
        assert_eq!(get_oid_int(&[0x02, 0x01, 0x00]), Some(0));
        assert_eq!(get_oid_int(&[0x02, 0x01, 0x7F]), Some(127));
        assert_eq!(get_oid_int(&[0x02, 0x01, 0xFF]), None); // negative signed DER
        assert_eq!(get_oid_int(&[0x02, 0x02, 0x00, 0xDB]), Some(219));
        assert_eq!(get_oid_int(&[0x02, 0x02, 0x00, 0x80]), Some(128));
        assert_eq!(get_oid_int(&[0x02, 0x02, 0x00, 0xFF]), Some(255));
        for bad in [
            &[][..],
            &[0x04, 0x01, 0x00],
            &[0x02],
            &[0x02, 0x00],
            &[0x02, 0x03, 0x01, 0x00, 0x00],
        ] {
            assert_eq!(get_oid_int(bad), None);
        }

        let raw = [0x06u8; 64];
        assert_eq!(get_oid_octets(&raw), Some(raw.as_slice()));
        let wrapped = [0x04, 0x03, 0xAA, 0xBB, 0xCC];
        assert_eq!(get_oid_octets(&wrapped), Some(&[0xAA, 0xBB, 0xCC][..]));
        assert_eq!(get_oid_octets(&[]), None);
    }

    #[test]
    fn test_verify_vcek_tcb_and_vlek_detection() {
        let milan = parse_report(TEST_REPORT).unwrap();
        verify_vcek_tcb(&milan, TEST_VCEK, ProcessorGeneration::Milan).unwrap();

        let mut genoa = parse_report(LIVE_REPORT_V5).unwrap();
        verify_vcek_tcb(&genoa, LIVE_VCEK_GENOA, ProcessorGeneration::Genoa).unwrap();
        genoa.reported_tcb.microcode = genoa.reported_tcb.microcode.wrapping_add(1);
        assert!(matches!(
            verify_vcek_tcb(&genoa, LIVE_VCEK_GENOA, ProcessorGeneration::Genoa),
            Err(AttestationError::TcbMismatch(_))
        ));

        for vcek in [TEST_VCEK, LIVE_VCEK_GENOA, IMDS_VCEK] {
            assert!(!is_vlek_cert(vcek).unwrap());
        }
    }

    #[test]
    fn a_turin_vcek_must_carry_the_fmc_spl() {
        fn vcek(fmc: Option<u8>) -> Vec<u8> {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "SEV-VCEK");
            let ext = |oid: &str, content: Vec<u8>| {
                let arcs: Vec<u64> = oid.split('.').map(|a| a.parse().unwrap()).collect();
                rcgen::CustomExtension::from_oid_content(&arcs, content)
            };
            params.custom_extensions = vec![ext(HW_ID_OID, vec![0x04, 8, 7, 7, 7, 7, 7, 7, 7, 7])];
            for oid in [LOADER_SPL_OID, TEE_SPL_OID, SNP_SPL_OID, UCODE_SPL_OID] {
                params.custom_extensions.push(ext(oid, vec![0x02, 1, 1]));
            }
            if let Some(fmc) = fmc {
                params
                    .custom_extensions
                    .push(ext(FMC_SPL_OID, vec![0x02, 1, fmc]));
            }
            params.self_signed(&key).unwrap().der().to_vec()
        }
        let mut chip_id = [0u8; 64];
        chip_id[..8].fill(7);
        let tcb = SnpTcb {
            bootloader: 1,
            tee: 1,
            snp: 1,
            microcode: 1,
            fmc: Some(0),
        };
        let turin = ProcessorGeneration::Turin;
        assert!(check_vek_binding(&vcek(Some(0)), &chip_id, &tcb, turin).is_ok());
        assert!(check_vek_binding(&vcek(None), &chip_id, &tcb, turin).is_err());
    }

    #[test]
    fn test_vek_validity_period_and_cn_requirement() {
        let expired = mint_leaf(
            LEAF_SERIAL,
            datetime!(2020-01-01 0:00 UTC),
            datetime!(2021-01-01 0:00 UTC),
        );
        verify_vek_validity_period(&expired, datetime!(2020-06-01 0:00 UTC).unix_timestamp())
            .unwrap();
        assert!(matches!(
            verify_vek_validity_period(&expired, now_secs()),
            Err(AttestationError::CertChainError(_))
        ));

        let future = mint_leaf(
            LEAF_SERIAL,
            datetime!(2100-01-01 0:00 UTC),
            datetime!(2101-01-01 0:00 UTC),
        );
        verify_vek_validity_period(&future, datetime!(2100-06-01 0:00 UTC).unix_timestamp())
            .unwrap();
        assert!(matches!(
            verify_vek_validity_period(&future, now_secs()),
            Err(AttestationError::CertChainError(_))
        ));

        let (not_before, not_after) = valid_window();
        verify_vek_validity_period(&mint_leaf(LEAF_SERIAL, not_before, not_after), now_secs())
            .unwrap();

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.not_before = not_before;
        params.not_after = not_after;
        let cn_less = params.self_signed(&key).unwrap().der().to_vec();
        verify_vek_validity_period(&cn_less, now_secs()).unwrap();
        assert!(matches!(
            is_vlek_cert(&cn_less),
            Err(AttestationError::CertChainError(_))
        ));
    }

    fn window(der: &[u8]) -> (i64, i64) {
        let (_, cert) = X509Certificate::from_der(der).unwrap();
        let validity = cert.validity();
        (
            validity.not_before.timestamp(),
            validity.not_after.timestamp(),
        )
    }

    #[test]
    fn an_issued_vcek_outside_its_validity_is_expired_collateral_and_a_vlek_a_chain_error() {
        let vlek = include_bytes!("../../../../test_data/snp/test-vlek.der");
        for der in [LIVE_VCEK_GENOA, vlek] {
            let vek = ParsedVek::parse(der).unwrap();
            let (from, to) = window(der);
            vek.check_validity(from).unwrap();
            vek.check_validity(to).unwrap();
            for outside in [from - 1, to + 1] {
                let refused = vek.check_validity(outside).unwrap_err();
                match vek.key {
                    AmdKey::Vcek => assert!(matches!(
                        refused,
                        AttestationError::CollateralOutsideValidity { ref collateral }
                            if collateral == "vcek"
                    )),
                    AmdKey::Vlek => assert!(matches!(refused, AttestationError::CertChainError(_))),
                }
            }
        }
    }

    /// The common name of the bundled certificate a refusal at `at` names:
    /// the ARK when it is outside its validity, else the issuer.
    fn named_by_refusal(ark: &[u8], issuer: &[u8], at: i64) -> String {
        let (ark_from, ark_to) = window(ark);
        let named = if at < ark_from || at > ark_to {
            ark
        } else {
            issuer
        };
        let (_, cert) = X509Certificate::from_der(named).unwrap();
        cert_common_name(&cert).unwrap().to_string()
    }

    #[test]
    fn bundled_issuers_are_valid_only_where_both_windows_hold() {
        let families = [
            ProcessorGeneration::Milan,
            ProcessorGeneration::Genoa,
            ProcessorGeneration::Turin,
        ];
        for family in families {
            for key in [AmdKey::Vcek, AmdKey::Vlek] {
                let (ark, issuer) = (certs::get_ark(family), issuer_der(key, family));
                let (ark_from, ark_to) = window(ark);
                let (issuer_from, issuer_to) = window(issuer);
                let (from, to) = (ark_from.max(issuer_from), ark_to.min(issuer_to));
                check_issuers_valid(key, family, from).unwrap();
                check_issuers_valid(key, family, to).unwrap();
                let before_both = ark_from.min(issuer_from) - 1;
                for outside in [before_both, from - 1, to + 1] {
                    let refused = check_issuers_valid(key, family, outside).unwrap_err();
                    let AttestationError::CertChainError(text) = refused else {
                        panic!("{family:?} {key:?} at {outside}: {refused}");
                    };
                    let named = named_by_refusal(ark, issuer, outside);
                    assert!(text.contains(&format!("certificate {named} is")), "{text}");
                }
            }
        }
    }

    #[test]
    fn a_vek_of_another_family_fails_its_signature_before_any_date() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let milan = ProcessorGeneration::Milan;
        let (_, milan_ark_to) = window(certs::get_ark(milan));
        let refused = verify_vek_endorsement(&report, LIVE_VCEK_GENOA, milan, milan_ark_to + 1);
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("VEK signature"), "{refused}");
        let genoa = ProcessorGeneration::Genoa;
        let (_, genoa_ark_to) = window(certs::get_ark(genoa));
        let refused = verify_vek_endorsement(&report, LIVE_VCEK_GENOA, genoa, genoa_ark_to + 1);
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("certificate ARK-Genoa is"), "{refused}");
    }
}
