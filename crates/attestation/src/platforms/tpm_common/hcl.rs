//! Azure HCL report envelope parsing and TEE `var_data` binding.

use crate::error::{AttestationError, Result};
use crate::utils::{constant_time_eq, sha256};

/// HCL report header magic: "HCLA".
const HCL_MAGIC: [u8; 4] = *b"HCLA";

/// Offset of the TEE report within the HCL report.
const HCL_TEE_REPORT_OFFSET: usize = 0x20;

/// Size of the TEE report area (both SNP and TDX use 1184 bytes).
#[cfg(test)]
pub(super) const HCL_TEE_REPORT_SIZE: usize = 1184;
#[cfg(not(test))]
const HCL_TEE_REPORT_SIZE: usize = 1184;

/// Size of the var_data header after the TEE report (5 × u32 LE).
const HCL_VARDATA_HEADER_SIZE: usize = 20;

/// HCL report type: AMD SEV-SNP.
pub const HCL_REPORT_TYPE_SNP: u32 = 2;

/// HCL report type: Intel TDX.
pub const HCL_REPORT_TYPE_TDX: u32 = 4;

/// Verify HCL var_data binding: report_data[..32] == SHA-256(var_data).
pub(super) fn verify_hcl_var_data_binding(report_data: &[u8], var_data: &[u8]) -> Result<()> {
    let hash = sha256(var_data);
    let report_data_prefix = report_data.get(..32).ok_or_else(|| {
        AttestationError::QuoteParseFailed("report_data shorter than 32 bytes".to_string())
    })?;
    if !constant_time_eq(report_data_prefix, &hash) {
        return Err(AttestationError::SignatureVerificationFailed(
            "HCL var_data binding failed: report_data[..32] != SHA-256(var_data)".to_string(),
        ));
    }
    Ok(())
}

/// Parsed HCL report data.
pub struct HclReportData {
    /// Raw TEE report bytes (1184 bytes).
    pub tee_report: Vec<u8>,
    /// Report type (2=SNP, 4=TDX).
    pub report_type: u32,
    /// Null-trimmed var_data content (JSON with JWK keys).
    pub var_data: Vec<u8>,
}

/// Parse an HCL report blob into its raw `(tee_report, report_type, var_data)` slices.
fn parse_hcl_raw(hcl_report: &[u8]) -> Result<(&[u8], u32, &[u8])> {
    let tee_report_end = HCL_TEE_REPORT_OFFSET + HCL_TEE_REPORT_SIZE;
    let content_start = tee_report_end + HCL_VARDATA_HEADER_SIZE;

    if hcl_report.len() < content_start {
        return Err(AttestationError::QuoteParseFailed(format!(
            "HCL report too short: {} < {}",
            hcl_report.len(),
            content_start
        )));
    }

    if hcl_report[..4] != HCL_MAGIC {
        return Err(AttestationError::QuoteParseFailed(format!(
            "invalid HCL magic: {:02X}{:02X}{:02X}{:02X}",
            hcl_report[0], hcl_report[1], hcl_report[2], hcl_report[3]
        )));
    }

    let tee_report = &hcl_report[HCL_TEE_REPORT_OFFSET..tee_report_end];

    let header = &hcl_report[tee_report_end..content_start];
    let report_type = u32::from_le_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| AttestationError::QuoteParseFailed("HCL header slice".to_string()))?,
    );
    let content_length =
        u32::from_le_bytes(header[16..20].try_into().map_err(|_| {
            AttestationError::QuoteParseFailed("HCL content_length slice".to_string())
        })?) as usize;

    let available = hcl_report.len() - content_start;
    if content_length > available {
        return Err(AttestationError::QuoteParseFailed(format!(
            "HCL content_length ({content_length}) exceeds available data ({available})"
        )));
    }

    let content = &hcl_report[content_start..content_start + content_length];
    let trimmed_len = content.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);

    if trimmed_len == 0 {
        return Err(AttestationError::QuoteParseFailed(
            "HCL var_data is empty after null trimming".to_string(),
        ));
    }

    Ok((tee_report, report_type, &content[..trimmed_len]))
}

/// Parse an HCL report blob into its components.
///
/// The HCL report structure:
/// - Bytes 0x00..0x1F: Header (starts with "HCLA" magic)
/// - Bytes 0x20..0x4BF: TEE report (1184 bytes, SNP or TDX)
/// - Bytes 0x4C0..0x4D3: var_data header (20 bytes, 5 × LE u32)
///   - total_remaining, count, report_type, version, content_length
/// - Bytes 0x4D4..end: var_data content (JSON with JWK keys, null-padded)
pub fn parse_hcl_report(hcl_report: &[u8]) -> Result<HclReportData> {
    let (tee_report, report_type, var_data) = parse_hcl_raw(hcl_report)?;
    Ok(HclReportData {
        tee_report: tee_report.to_vec(),
        report_type,
        var_data: var_data.to_vec(),
    })
}

/// Null-trimmed HCL `var_data` validated for its expected TEE platform.
#[must_use]
pub(crate) struct HclVarData(Vec<u8>);

impl HclVarData {
    fn parse_for_type<'a>(hcl: &'a [u8], expected: u32, label: &str) -> Result<(&'a [u8], Self)> {
        let (tee_report, report_type, var_data) = parse_hcl_raw(hcl)?;
        if report_type != expected {
            return Err(AttestationError::QuoteParseFailed(format!(
                "HCL report_type is {report_type} (expected {expected} for {label})"
            )));
        }
        Ok((tee_report, Self(var_data.to_vec())))
    }

    #[cfg(any(feature = "az-snp", test))]
    pub(crate) fn parse_snp(hcl_report: &[u8]) -> Result<(Vec<u8>, Self)> {
        let (tee, var_data) = Self::parse_for_type(hcl_report, HCL_REPORT_TYPE_SNP, "SNP")?;
        Ok((tee.to_vec(), var_data))
    }

    #[cfg(any(feature = "az-tdx", test))]
    pub(crate) fn parse_tdx(hcl_report: &[u8]) -> Result<Self> {
        Ok(Self::parse_for_type(hcl_report, HCL_REPORT_TYPE_TDX, "TDX")?.1)
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    #[cfg(test)]
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
pub(super) fn build_hcl_report(tee_report: &[u8], report_type: u32, content: &[u8]) -> Vec<u8> {
    let tee_end = HCL_TEE_REPORT_OFFSET + HCL_TEE_REPORT_SIZE;
    let content_start = tee_end + HCL_VARDATA_HEADER_SIZE;
    let mut hcl = vec![0u8; content_start + content.len()];

    hcl[0..4].copy_from_slice(&HCL_MAGIC);
    let copy_len = tee_report.len().min(HCL_TEE_REPORT_SIZE);
    hcl[HCL_TEE_REPORT_OFFSET..HCL_TEE_REPORT_OFFSET + copy_len]
        .copy_from_slice(&tee_report[..copy_len]);

    let total = (HCL_VARDATA_HEADER_SIZE + content.len()) as u32;
    hcl[tee_end..tee_end + 4].copy_from_slice(&total.to_le_bytes());
    hcl[tee_end + 4..tee_end + 8].copy_from_slice(&1u32.to_le_bytes());
    hcl[tee_end + 8..tee_end + 12].copy_from_slice(&report_type.to_le_bytes());
    hcl[tee_end + 12..tee_end + 16].copy_from_slice(&1u32.to_le_bytes());
    hcl[tee_end + 16..tee_end + 20].copy_from_slice(&(content.len() as u32).to_le_bytes());
    hcl[content_start..].copy_from_slice(content);
    hcl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hcl_report_valid_snp() {
        let content = br#"{"keys":[]}"#;
        let hcl = build_hcl_report(&[0u8; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_SNP, content);

        let parsed = parse_hcl_report(&hcl).unwrap();
        assert_eq!(parsed.tee_report.len(), HCL_TEE_REPORT_SIZE);
        assert_eq!(parsed.report_type, HCL_REPORT_TYPE_SNP);
        assert_eq!(parsed.var_data, content);
    }

    #[test]
    fn test_parse_hcl_report_valid_tdx() {
        let content = br#"{"keys":[]}"#;
        let hcl = build_hcl_report(&[0u8; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_TDX, content);

        let parsed = parse_hcl_report(&hcl).unwrap();
        assert_eq!(parsed.report_type, HCL_REPORT_TYPE_TDX);
        assert_eq!(parsed.var_data, content);
    }

    #[test]
    fn test_parse_hcl_report_trims_nulls() {
        let content = b"test data";
        let mut hcl = build_hcl_report(&[0u8; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_SNP, content);
        hcl.extend_from_slice(&[0u8; 100]);

        let parsed = parse_hcl_report(&hcl).unwrap();
        assert_eq!(parsed.var_data, content);
    }

    #[test]
    fn test_parse_hcl_report_too_short() {
        let hcl = vec![0u8; 100];
        assert!(parse_hcl_report(&hcl).is_err());
    }

    #[test]
    fn test_parse_hcl_report_bad_magic() {
        let mut hcl = build_hcl_report(&[0u8; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_SNP, b"{}");
        hcl[0..4].copy_from_slice(b"BAAD");
        assert!(parse_hcl_report(&hcl).is_err());
    }

    #[test]
    fn test_hcl_var_data_parse_enforces_report_type() {
        let snp_hcl = build_hcl_report(&[0x11; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_SNP, b"{}");
        let tdx_hcl = build_hcl_report(&[0x22; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_TDX, b"{}");
        let unknown_hcl = build_hcl_report(&[0x33; HCL_TEE_REPORT_SIZE], 99, b"{}");

        let (tee, var_data) = HclVarData::parse_snp(&snp_hcl).unwrap();
        assert_eq!(tee, vec![0x11; HCL_TEE_REPORT_SIZE]);
        assert_eq!(var_data.as_bytes(), b"{}");
        assert_eq!(HclVarData::parse_tdx(&tdx_hcl).unwrap().as_bytes(), b"{}");

        for err in [
            HclVarData::parse_tdx(&snp_hcl).err(),
            HclVarData::parse_snp(&tdx_hcl).err(),
            HclVarData::parse_snp(&unknown_hcl).err(),
            HclVarData::parse_tdx(&unknown_hcl).err(),
        ] {
            assert!(matches!(err, Some(AttestationError::QuoteParseFailed(_))));
        }
    }
}
