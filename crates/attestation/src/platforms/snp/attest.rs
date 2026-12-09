use std::path::Path;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

use sev::firmware::guest::Firmware;

use crate::attest::{json_value, AttestOptions, Attester, EvidenceFuture};
use crate::error::{AttestationError, Result};
use crate::platforms::tsm;
use crate::utils::pad_report_data;
use crate::{Platform, PlatformType};

use super::evidence::{SnpCertChain, SnpEvidence};
use super::Snp;

/// SNP guest attestation character device.
const SEV_GUEST_DEVICE_PATH: &str = "/dev/sev-guest";

/// The guest kernel's measurement-register event log (absent on kernels without
/// the provider).
const EVENT_LOG_PATH: &str = "/sys/class/misc/sev-guest/event_log";

/// The name the SNP guest driver registers with the kernel's TSM interface.
const TSM_PROVIDER: &str = "sev_guest";

/// Check if SNP hardware is available on this machine: through the device
/// node, or through ConfigFS TSM where a container runtime passed no node.
pub fn is_available() -> bool {
    Path::new(SEV_GUEST_DEVICE_PATH).exists()
        || tsm::has_provider(Path::new(tsm::REPORT_PATH), TSM_PROVIDER)
}

/// The event log, base64 encoded; `None` only when the file does not exist
/// (a kernel without the provider). Any other read error is returned.
fn read_event_log(path: &Path) -> Result<Option<String>> {
    match std::fs::read(path) {
        Ok(log) => Ok(Some(BASE64.encode(log))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AttestationError::HardwareAccessFailed(format!(
            "read {}: {e}",
            path.display()
        ))),
    }
}

/// Certificate GUIDs of a certificate table, in the byte order the `sev`
/// crate reads them from the device.
const GUID_VCEK: [u8; 16] = [
    0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd,
];
const GUID_VLEK: [u8; 16] = [
    0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1,
];
const GUID_ASK: [u8; 16] = [
    0x4a, 0xb7, 0xb3, 0x79, 0xbb, 0xac, 0x4f, 0xe4, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7, 0x82,
];
const GUID_ARK: [u8; 16] = [
    0xc0, 0xb4, 0x06, 0xa4, 0xa8, 0x03, 0x49, 0x52, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0, 0xae,
];

/// Signing key declared by a 1184-byte SNP report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportSigner {
    Vcek,
    Vlek,
}

impl ReportSigner {
    /// Classify `report` by SIGNING_KEY (offset 0x48, bits 4:2) and CHIP_ID
    /// (offset 0x1a0..0x1e0). Returns an error on wrong report length, unknown
    /// signing keys, or a VCEK-signed report whose CHIP_ID is all zero.
    fn of(report: &[u8]) -> Result<Self> {
        const REPORT_SIZE: usize = 1184;
        let report: &[u8; REPORT_SIZE] = report.try_into().map_err(|_| {
            AttestationError::HardwareAccessFailed(format!(
                "SNP report is {} bytes; expected {REPORT_SIZE}",
                report.len()
            ))
        })?;
        match (report[0x48] >> 2) & 0b111 {
            0 if report[0x1a0..0x1e0] != [0; 64] => Ok(Self::Vcek),
            0 => Err(AttestationError::HardwareAccessFailed(
                "the SNP report is VCEK-signed and masks its chip ID".to_string(),
            )),
            1 => Ok(Self::Vlek),
            key => Err(AttestationError::HardwareAccessFailed(format!(
                "the SNP report names signing key {key}, which is neither a VCEK nor a VLEK"
            ))),
        }
    }

    fn cert_guid(self) -> [u8; 16] {
        match self {
            Self::Vcek => GUID_VCEK,
            Self::Vlek => GUID_VLEK,
        }
    }
}

const CERT_TABLE_ENTRY_LEN: usize = 24;

/// The certificate chain in the table a TSM report carries beside it: entries
/// of a GUID, an offset and a length, ended by an all-zero entry, then the
/// certificates. The host writes the table, so every offset is checked
/// against it. A host that supplied none leaves it empty, and a verifier then
/// fetches the chain; a table that does not parse is treated the same way.
/// `signer` selects the matching entry when a table carries both VCEK and VLEK.
fn aux_chain(table: &[u8], signer: ReportSigner) -> Option<SnpCertChain> {
    let (entries, certs_start) = cert_table_entries(table)?;
    let signer_guid = signer.cert_guid();
    let (mut vcek, mut ask, mut ark) = (None, None, None);
    for entry in entries {
        let Some((guid, cert)) = parse_cert_table_entry(entry, table, certs_start) else {
            log::warn!("ignoring an SNP certificate table whose entry names no certificate");
            return None;
        };
        let encoded = Some(BASE64.encode(cert));
        match guid {
            g if g == signer_guid => vcek = encoded,
            GUID_ASK => ask = encoded,
            GUID_ARK => ark = encoded,
            _ => {}
        }
    }
    vcek.map(|v| SnpCertChain { vcek: v, ask, ark })
}

fn cert_table_entries(table: &[u8]) -> Option<(&[[u8; CERT_TABLE_ENTRY_LEN]], usize)> {
    let entries = table.as_chunks::<CERT_TABLE_ENTRY_LEN>().0;
    let Some(end) = entries.iter().position(|entry| entry[..16] == [0; 16]) else {
        if !table.is_empty() {
            log::warn!("ignoring an SNP certificate table with no end entry");
        }
        return None;
    };
    // Certificates follow the end entry; none may lie in the entries.
    Some((&entries[..end], (end + 1) * CERT_TABLE_ENTRY_LEN))
}

fn parse_cert_table_entry<'a>(
    entry: &[u8; CERT_TABLE_ENTRY_LEN],
    table: &'a [u8],
    certs_start: usize,
) -> Option<([u8; 16], &'a [u8])> {
    let guid: [u8; 16] = entry[..16].try_into().ok()?;
    let offset = u32::from_le_bytes(entry[16..20].try_into().ok()?) as usize;
    let length = u32::from_le_bytes(entry[20..24].try_into().ok()?) as usize;
    let end = offset.checked_add(length)?;
    let cert = table
        .get(offset..end)
        .filter(|cert| offset >= certs_start && !cert.is_empty())?;
    Some((guid, cert))
}

/// The certificate chain for a TSM report: the host's, when its certificate
/// passes what a verifier holds an inline one to with no collateral. A report
/// no verifier supports, and evidence nobody can verify, are errors here.
fn tsm_chain(report: &[u8], aux: &[u8]) -> Result<Option<SnpCertChain>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64);
    tsm_chain_at(report, aux, now)
}

fn tsm_chain_at(report: &[u8], aux: &[u8], now: i64) -> Result<Option<SnpCertChain>> {
    let (parsed, gen) = super::verify::supported_report(report)?;
    chain_that(report, aux, |_, cert| {
        super::verify::check_report(&parsed, cert, gen, now).is_ok()
    })
}

/// [`tsm_chain`] with `signed` deciding whether a certificate, in DER, signed
/// the report.
///
/// A verifier checks a VCEK against the chip the report names and can fetch
/// it by that name; it can fetch no VLEK. So a VCEK-signed report must name
/// its chip, with or without a certificate beside it, and goes out without
/// one the host got wrong; a VLEK-signed report needs the one that signed it.
fn chain_that(
    report: &[u8],
    aux: &[u8],
    signed: impl Fn(&[u8], &[u8]) -> bool,
) -> Result<Option<SnpCertChain>> {
    let signer = ReportSigner::of(report)?;
    let chain = aux_chain(aux, signer).filter(|chain| aux_chain_is_usable(chain, report, &signed));
    match (signer, chain) {
        (ReportSigner::Vlek, None) => Err(AttestationError::HardwareAccessFailed(
            "the SNP report is signed with a VLEK and the host supplied no VLEK certificate that signed it"
                .to_string(),
        )),
        (_, chain) => Ok(chain),
    }
}

fn aux_chain_is_usable(
    chain: &SnpCertChain,
    report: &[u8],
    signed: &impl Fn(&[u8], &[u8]) -> bool,
) -> bool {
    let usable = BASE64
        .decode(&chain.vcek)
        .is_ok_and(|cert| signed(report, &cert));
    if !usable {
        log::warn!(
            "ignoring an SNP certificate table whose certificate a verifier would not accept for the report"
        );
    }
    usable
}

/// The report alone from `/dev/sev-guest`: the guest asks for no certificate
/// table, so the host supplies none.
fn device_report(data: [u8; 64]) -> Result<Vec<u8>> {
    let mut firmware = Firmware::open().map_err(|e| {
        AttestationError::HardwareAccessFailed(format!("Firmware::open failed: {e}"))
    })?;
    firmware
        .get_report(None, Some(data), Some(0))
        .map_err(|e| AttestationError::HardwareAccessFailed(format!("get_report failed: {e}")))
}

/// The certificate chain for a report that came without one: none, which a
/// verifier can stand in for only on a VCEK-signed report that names its chip.
fn device_chain(report: &[u8]) -> Result<Option<SnpCertChain>> {
    match ReportSigner::of(report)? {
        ReportSigner::Vcek => Ok(None),
        ReportSigner::Vlek => Err(AttestationError::HardwareAccessFailed(
            "the SNP report is signed with a VLEK, and /dev/sev-guest returns no certificate; \
             a VLEK-signed guest needs ConfigFS TSM"
                .to_string(),
        )),
    }
}

/// The report data block: `report_data` zero-padded to 64 bytes.
fn report_data_block(report_data: &[u8]) -> Result<[u8; 64]> {
    pad_report_data(report_data, 64)?
        .try_into()
        .map_err(|_| AttestationError::ReportDataTooLarge { max: 64 })
}

fn tsm_is_available() -> bool {
    tsm::has_provider(Path::new(tsm::REPORT_PATH), TSM_PROVIDER)
}

/// Generate SNP attestation evidence, with the host's certificate chain when
/// ConfigFS TSM supplies one a verifier would accept.
pub async fn generate_evidence(report_data: &[u8]) -> Result<SnpEvidence> {
    let data = report_data_block(report_data)?;
    let (report_bytes, cert_chain) = if tsm_is_available() {
        collect_tsm_report(data)?
    } else {
        collect_device_report(data)?
    };
    with_event_log(&report_bytes, cert_chain)
}

fn collect_tsm_report(data: [u8; 64]) -> Result<(Vec<u8>, Option<SnpCertChain>)> {
    let tsm::Report { report, aux } =
        tsm::report(Path::new(tsm::REPORT_PATH), TSM_PROVIDER, &data)?;
    log::info!("SNP report generated via ConfigFS TSM");
    let chain = tsm_chain(&report, &aux)?;
    Ok((report, chain))
}

fn collect_device_report(data: [u8; 64]) -> Result<(Vec<u8>, Option<SnpCertChain>)> {
    let report = device_report(data)?;
    let chain = device_chain(&report)?;
    Ok((report, chain))
}

/// Generate SNP evidence for a site verifier: the raw VCEK-signed report and
/// the event log, without any certificate the host could supply.
pub(crate) async fn generate_site_evidence(report_data: &[u8]) -> Result<SnpEvidence> {
    let data = report_data_block(report_data)?;
    // Prefer the report-only device request; stock mode uses TSM for its certificate table.
    let report = if Path::new(SEV_GUEST_DEVICE_PATH).exists() {
        device_report(data)?
    } else {
        tsm::report_only(Path::new(tsm::REPORT_PATH), TSM_PROVIDER, &data)?
    };
    check_site_report(&report)?;
    with_event_log(&report, None)
}

/// A site verifier selects its held VCEK by the chip the report names.
fn check_site_report(report: &[u8]) -> Result<()> {
    match ReportSigner::of(report)? {
        ReportSigner::Vcek => Ok(()),
        ReportSigner::Vlek => Err(AttestationError::HardwareAccessFailed(
            "site mode takes VCEK-signed SNP reports, and this one is VLEK-signed".to_string(),
        )),
    }
}

fn with_event_log(report: &[u8], cert_chain: Option<SnpCertChain>) -> Result<SnpEvidence> {
    // Read after the report: the log then holds the prefix the report commits to.
    let event_log = read_event_log(Path::new(EVENT_LOG_PATH))?;
    Ok(SnpEvidence {
        attestation_report: BASE64.encode(report),
        cert_chain,
        event_log,
    })
}

impl Attester for Snp {
    fn platform(&self) -> PlatformType {
        Self::KIND
    }

    fn is_available(&self) -> bool {
        is_available()
    }

    fn evidence<'a>(
        &self,
        report_data: &'a [u8],
        _options: &'a AttestOptions,
    ) -> EvidenceFuture<'a> {
        json_value(generate_evidence(report_data))
    }
    fn site_evidence<'a>(
        &self,
        report_data: &'a [u8],
        _options: &'a AttestOptions,
    ) -> EvidenceFuture<'a> {
        json_value(generate_site_evidence(report_data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate table of the given entries, laid out as a host writes it.
    fn cert_table(certs: &[([u8; 16], &[u8])]) -> Vec<u8> {
        let mut offset = (certs.len() + 1) * 24;
        let (mut head, mut body) = (Vec::new(), Vec::new());
        for (guid, cert) in certs {
            head.extend_from_slice(guid);
            head.extend_from_slice(&(offset as u32).to_le_bytes());
            head.extend_from_slice(&(cert.len() as u32).to_le_bytes());
            body.extend_from_slice(cert);
            offset += cert.len();
        }
        head.extend_from_slice(&[0; 24]);
        head.extend_from_slice(&body);
        head
    }

    #[test]
    fn a_tsm_certificate_table_becomes_the_chain() {
        let table = cert_table(&[(GUID_ARK, b"ark"), (GUID_VCEK, b"vcek"), (GUID_ASK, b"ask")]);
        let chain = aux_chain(&table, ReportSigner::Vcek).unwrap();
        assert_eq!(chain.vcek, BASE64.encode("vcek"));
        assert_eq!(chain.ask, Some(BASE64.encode("ask")));
        assert_eq!(chain.ark, Some(BASE64.encode("ark")));
        assert!(aux_chain(&cert_table(&[(GUID_ASK, b"ask")]), ReportSigner::Vcek).is_none());
    }

    #[test]
    fn an_empty_or_malformed_certificate_table_yields_no_chain() {
        assert!(aux_chain(&[], ReportSigner::Vcek).is_none());
        let table = cert_table(&[(GUID_VCEK, b"vcek")]);
        // No end entry, and an entry that points past the table.
        assert!(aux_chain(&table[..24], ReportSigner::Vcek).is_none());
        let mut past = table.clone();
        past[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(aux_chain(&past, ReportSigner::Vcek).is_none());
        let mut wrapped = table;
        wrapped[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(aux_chain(&wrapped, ReportSigner::Vcek).is_none());
    }

    /// A signature check that accepts every certificate.
    fn any(_: &[u8], _: &[u8]) -> bool {
        true
    }

    /// An SNP report whose key information word names `signing_key`.
    fn report_signed_by(signing_key: u32) -> Vec<u8> {
        let mut report = vec![0u8; 1184];
        report[0x1a0] = 7;
        report[0x48..0x4c].copy_from_slice(&(signing_key << 2 | 0b11).to_le_bytes());
        report
    }

    #[test]
    fn the_signing_key_picks_the_certificate_in_either_table_order() {
        for table in [
            cert_table(&[(GUID_VCEK, b"vcek"), (GUID_VLEK, b"vlek")]),
            cert_table(&[(GUID_VLEK, b"vlek"), (GUID_VCEK, b"vcek")]),
        ] {
            let by_vcek = chain_that(&report_signed_by(0), &table, any)
                .unwrap()
                .unwrap();
            assert_eq!(by_vcek.vcek, BASE64.encode("vcek"));
            let by_vlek = chain_that(&report_signed_by(1), &table, any)
                .unwrap()
                .unwrap();
            assert_eq!(by_vlek.vcek, BASE64.encode("vlek"));
        }
    }

    #[test]
    fn a_vlek_report_without_its_certificate_is_an_error() {
        let vcek_only = cert_table(&[(GUID_VCEK, b"vcek")]);
        assert!(chain_that(&report_signed_by(1), &[], any).is_err());
        assert!(chain_that(&report_signed_by(1), &vcek_only, any).is_err());
        // A VCEK-signed report leaves the chain to the verifier.
        assert!(chain_that(&report_signed_by(0), &[], any)
            .unwrap()
            .is_none());
        assert!(chain_that(&[0; 16], &[], any).is_err());
        assert!(chain_that(&report_signed_by(7), &[], any).is_err());
        // Unless it masks the chip the verifier would ask about.
        let mut masked = report_signed_by(0);
        masked[0x1a0] = 0;
        assert!(chain_that(&masked, &[], any).is_err());
        assert!(chain_that(&masked, &vcek_only, any).is_err());
    }

    #[test]
    fn a_report_version_no_verifier_supports_is_an_error() {
        // A version 2 report that names its chip and is VCEK-signed.
        let v2 = include_bytes!("../../../test_data/snp/test-report.bin");
        assert!(chain_that(v2, &[], any).unwrap().is_none());
        assert!(tsm_chain(v2, &[]).is_err());
    }

    #[test]
    fn a_certificate_that_did_not_sign_the_report_is_left_out() {
        let none = |_: &[u8], _: &[u8]| false;
        let table = cert_table(&[(GUID_VCEK, b"vcek"), (GUID_VLEK, b"vlek")]);
        // The verifier fetches the right VCEK by the chip the report names.
        assert!(chain_that(&report_signed_by(0), &table, none)
            .unwrap()
            .is_none());
        assert!(chain_that(&report_signed_by(1), &table, none).is_err());
        let only_vlek = |_: &[u8], cert: &[u8]| cert == b"vlek";
        assert!(chain_that(&report_signed_by(1), &table, only_vlek)
            .unwrap()
            .is_some());
    }

    #[test]
    fn a_certificate_entry_must_name_bytes_after_the_entries() {
        let table = cert_table(&[(GUID_VCEK, b"vcek")]);
        let mut empty = table.clone();
        empty[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert!(aux_chain(&empty, ReportSigner::Vcek).is_none());
        let mut in_entries = table;
        in_entries[16..20].copy_from_slice(&0u32.to_le_bytes());
        assert!(aux_chain(&in_entries, ReportSigner::Vcek).is_none());
    }

    #[test]
    fn a_report_without_a_chain_is_refused_when_vlek_signed_or_chip_masked() {
        assert!(device_chain(&report_signed_by(0)).unwrap().is_none());
        let refused = device_chain(&report_signed_by(1)).unwrap_err();
        assert!(refused.to_string().contains("VLEK"), "{refused}");
        let mut masked = report_signed_by(0);
        masked[0x1a0] = 0;
        assert!(device_chain(&masked).is_err());
        assert!(device_chain(&report_signed_by(7)).is_err());
    }

    #[test]
    fn site_evidence_takes_only_a_vcek_signed_report_that_names_its_chip() {
        check_site_report(&report_signed_by(0)).unwrap();
        let vlek = check_site_report(&report_signed_by(1)).unwrap_err();
        assert!(vlek.to_string().contains("VLEK-signed"), "{vlek}");
        assert!(check_site_report(&report_signed_by(7)).is_err());
        let mut masked = report_signed_by(0);
        masked[0x1a0] = 0;
        let refused = check_site_report(&masked).unwrap_err();
        assert!(refused.to_string().contains("masks"), "{refused}");
        assert!(check_site_report(&[0; 16]).is_err());
    }

    #[test]
    fn report_only_collection_requires_the_exact_firmware_report_size() {
        let report = report_signed_by(0);
        let mut oversized = report.clone();
        oversized.push(0);
        for wrong_size in [&report[..report.len() - 1], &oversized[..]] {
            assert!(check_site_report(wrong_size).is_err());
            assert!(device_chain(wrong_size).is_err());
        }
    }

    #[test]
    fn report_data_is_padded_to_one_block() {
        let mut expected = [0; 64];
        expected[..3].copy_from_slice(b"abc");
        assert_eq!(report_data_block(b"abc").unwrap(), expected);
        assert!(report_data_block(&[1; 65]).is_err());
    }

    #[test]
    fn only_a_missing_event_log_means_no_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("event_log");
        assert_eq!(read_event_log(&log).unwrap(), None);
        std::fs::write(&log, [1, 2, 3]).unwrap();
        assert_eq!(
            read_event_log(&log).unwrap(),
            Some(BASE64.encode([1, 2, 3]))
        );
        // A read that fails for another reason (here ENOTDIR) is an error.
        assert!(read_event_log(&log.join("child")).is_err());
    }

    #[test]
    fn tsm_chain_verifies_real_fixture_and_allows_masked_vlek() {
        let report = include_bytes!("../../../test_data/snp/live-report-v5-genoa.bin");
        let vcek = include_bytes!("../../../test_data/snp/live-vcek-genoa.der");
        let table = cert_table(&[(GUID_VCEK, vcek)]);

        let chain = tsm_chain_at(report, &table, crate::testing::NOW)
            .unwrap()
            .unwrap();
        assert_eq!(chain.vcek, BASE64.encode(vcek));

        // Expired timestamp, tampered VCEK, or tampered report drops the host's chain.
        assert!(tsm_chain_at(report, &table, 0).unwrap().is_none());
        let mut bad_vcek = vcek.to_vec();
        *bad_vcek.last_mut().unwrap() ^= 1;
        assert!(tsm_chain_at(
            report,
            &cert_table(&[(GUID_VCEK, &bad_vcek)]),
            crate::testing::NOW
        )
        .unwrap()
        .is_none());
        let mut bad_report = report.to_vec();
        bad_report[0x50] ^= 1;
        assert!(tsm_chain_at(&bad_report, &table, crate::testing::NOW)
            .unwrap()
            .is_none());

        // Masked CHIP_ID is allowed for VLEK reports when the host supplies a valid VLEK.
        let mut masked_vlek = report_signed_by(1);
        masked_vlek[0x1a0] = 0;
        let vlek_table = cert_table(&[(GUID_VLEK, b"vlek")]);
        assert!(chain_that(&masked_vlek, &vlek_table, any)
            .unwrap()
            .is_some());
        assert!(chain_that(&masked_vlek, &[], any).is_err());
    }
}
