use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use scroll::Pread;

use serde::{Deserialize, Serialize};
use x509_parser::prelude::CertificateRevocationList;

use crate::utils::b64;

use crate::collateral::{
    CollateralUsed, Fmspc, PckCa, PckCrl, QeIdentity, RootCrl, Store, TcbInfo,
};
use crate::error::{AttestationError, Result};
use crate::platform::Platform;
use crate::types::{Claims, DcapVerificationStatus, PlatformType, TdxTcbStatus};

use super::claims::extract_claims;
use super::dcap::QuoteAuthData;
use super::evidence::TdxEvidence;

/// TDX Quote header (48 bytes).
#[derive(Debug, Clone)]
pub struct QuoteHeader {
    pub version: u16,
    pub att_key_type: u16,
    pub tee_type: u32,
    pub reserved: [u8; 2],
    pub vendor_id: [u8; 16],
    pub user_data: [u8; 20],
}

/// TDX Quote Report Body (v4/v5 compatible).
#[derive(Debug, Clone)]
pub struct TdxReportBody {
    pub tee_tcb_svn: [u8; 16],
    pub mr_seam: [u8; 48],
    pub mrsigner_seam: [u8; 48],
    pub seam_attributes: [u8; 8],
    pub td_attributes: [u8; 8],
    pub xfam: [u8; 8],
    pub mr_td: [u8; 48],
    pub mr_config_id: [u8; 48],
    pub mr_owner: [u8; 48],
    pub mr_owner_config: [u8; 48],
    pub rtmr_0: [u8; 48],
    pub rtmr_1: [u8; 48],
    pub rtmr_2: [u8; 48],
    pub rtmr_3: [u8; 48],
    pub report_data: [u8; 64],
    /// Additional TCB SVN for TDX 1.5 (present only in V5 body_type=3).
    pub tee_tcb_svn2: Option<[u8; 16]>,
    /// Service TD measurement for TDX 1.5 TD Partitioning (present only in V5 body_type=3).
    pub mr_servicetd: Option<[u8; 48]>,
}

/// Parsed TDX quote (supports v4 and v5 formats).
#[derive(Debug, Clone)]
pub struct TdxQuote {
    pub header: QuoteHeader,
    pub body: TdxReportBody,
    pub quote_version: QuoteVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteVersion {
    V4,
    V5Tdx10,
    V5Tdx15,
}

pub(crate) const QUOTE_HEADER_SIZE: usize = 48;
pub(crate) const REPORT_BODY_SIZE: usize = 584;
pub(super) const TDX_ATTR_DEBUG: u64 = 1 << 0;
pub(super) const TDX_ATTR_SEPTVE_DISABLE: u64 = 1 << 28;
pub(super) const TDX_ATTR_MIGRATABLE: u64 = 1 << 29;
pub(super) const TDX_ATTR_PROTECTION_KEYS: u64 = 1 << 30;
pub(super) const TDX_ATTR_KEY_LOCKER: u64 = 1 << 31;
pub(super) const TDX_ATTR_PERFMON: u64 = 1 << 63;

impl QuoteHeader {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < QUOTE_HEADER_SIZE {
            return Err(AttestationError::QuoteParseFailed(format!(
                "quote header too short: {} bytes",
                data.len()
            )));
        }

        let version = data
            .pread_with::<u16>(0, scroll::LE)
            .map_err(|e| AttestationError::QuoteParseFailed(format!("version: {e}")))?;
        let att_key_type = data
            .pread_with::<u16>(2, scroll::LE)
            .map_err(|e| AttestationError::QuoteParseFailed(format!("att_key_type: {e}")))?;
        let tee_type = data
            .pread_with::<u32>(4, scroll::LE)
            .map_err(|e| AttestationError::QuoteParseFailed(format!("tee_type: {e}")))?;

        let mut reserved = [0u8; 2];
        reserved.copy_from_slice(&data[8..10]);

        let mut vendor_id = [0u8; 16];
        vendor_id.copy_from_slice(&data[12..28]);

        let mut user_data = [0u8; 20];
        user_data.copy_from_slice(&data[28..48]);

        Ok(Self {
            version,
            att_key_type,
            tee_type,
            reserved,
            vendor_id,
            user_data,
        })
    }
}

impl TdxReportBody {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < REPORT_BODY_SIZE {
            return Err(AttestationError::QuoteParseFailed(format!(
                "report body too short: {} bytes, expected {}",
                data.len(),
                REPORT_BODY_SIZE
            )));
        }

        let mut offset = 0;

        macro_rules! read_bytes {
            ($size:expr) => {{
                let mut buf = [0u8; $size];
                buf.copy_from_slice(&data[offset..offset + $size]);
                offset += $size;
                buf
            }};
        }

        let tee_tcb_svn = read_bytes!(16);
        let mr_seam = read_bytes!(48);
        let mrsigner_seam = read_bytes!(48);
        let seam_attributes = read_bytes!(8);
        let td_attributes = read_bytes!(8);
        let xfam = read_bytes!(8);
        let mr_td = read_bytes!(48);
        let mr_config_id = read_bytes!(48);
        let mr_owner = read_bytes!(48);
        let mr_owner_config = read_bytes!(48);
        let rtmr_0 = read_bytes!(48);
        let rtmr_1 = read_bytes!(48);
        let rtmr_2 = read_bytes!(48);
        let rtmr_3 = read_bytes!(48);
        let report_data = read_bytes!(64);

        // TDX 1.5 extra fields (64 bytes: tee_tcb_svn2[16] + mr_servicetd[48])
        let (tee_tcb_svn2, mr_servicetd) = if data.len() >= offset + 64 {
            let svn2 = read_bytes!(16);
            let svc = read_bytes!(48);
            (Some(svn2), Some(svc))
        } else {
            (None, None)
        };
        let _ = offset; // suppress unused assignment warning from macro

        Ok(Self {
            tee_tcb_svn,
            mr_seam,
            mrsigner_seam,
            seam_attributes,
            td_attributes,
            xfam,
            mr_td,
            mr_config_id,
            mr_owner,
            mr_owner_config,
            rtmr_0,
            rtmr_1,
            rtmr_2,
            rtmr_3,
            report_data,
            tee_tcb_svn2,
            mr_servicetd,
        })
    }

    pub fn is_debug(&self) -> bool {
        u64::from_le_bytes(self.td_attributes) & TDX_ATTR_DEBUG != 0
    }

    pub fn is_migratable(&self) -> bool {
        u64::from_le_bytes(self.td_attributes) & TDX_ATTR_MIGRATABLE != 0
    }
}

/// Parse a TDX quote from raw bytes. Supports v4 and v5 formats.
/// Expected TDX TEE type value in the quote header.
const TDX_TEE_TYPE: u32 = 0x81;

pub fn parse_tdx_quote(data: &[u8]) -> Result<TdxQuote> {
    let header = QuoteHeader::from_bytes(data)?;

    // Validate TEE type is TDX (0x81)
    if header.tee_type != TDX_TEE_TYPE {
        return Err(AttestationError::QuoteParseFailed(format!(
            "invalid TEE type: expected 0x{:02X} (TDX), got 0x{:02X}",
            TDX_TEE_TYPE, header.tee_type
        )));
    }

    match header.version {
        4 => {
            // v4: header (48) + body (584) + auth data
            if data.len() < QUOTE_HEADER_SIZE + REPORT_BODY_SIZE {
                return Err(AttestationError::QuoteParseFailed(format!(
                    "v4 quote too short: need {} bytes, have {}",
                    QUOTE_HEADER_SIZE + REPORT_BODY_SIZE,
                    data.len()
                )));
            }
            let body = TdxReportBody::from_bytes(
                &data[QUOTE_HEADER_SIZE..QUOTE_HEADER_SIZE + REPORT_BODY_SIZE],
            )?;
            Ok(TdxQuote {
                header,
                body,
                quote_version: QuoteVersion::V4,
            })
        }
        5 => {
            // v5: header (48) + type (2) + size (4) + body
            if data.len() < QUOTE_HEADER_SIZE + 6 {
                return Err(AttestationError::QuoteParseFailed(
                    "v5 quote too short for type/size fields".to_string(),
                ));
            }

            let body_type = data
                .pread_with::<u16>(QUOTE_HEADER_SIZE, scroll::LE)
                .map_err(|e| AttestationError::QuoteParseFailed(format!("v5 type: {e}")))?;
            let body_size = data
                .pread_with::<u32>(QUOTE_HEADER_SIZE + 2, scroll::LE)
                .map_err(|e| AttestationError::QuoteParseFailed(format!("v5 size: {e}")))?
                as usize;

            // Validate body_size matches expected size for the body type
            let expected_body_size = match body_type {
                2 => REPORT_BODY_SIZE,      // TDX 1.0: 584 bytes
                3 => REPORT_BODY_SIZE + 64, // TDX 1.5: 648 bytes (584 + 64 for TEE_TCB_SVN2)
                _ => 0,                     // will be caught below
            };
            if expected_body_size > 0 && body_size != expected_body_size {
                return Err(AttestationError::QuoteParseFailed(format!(
                    "v5 body_size {body_size} does not match expected {expected_body_size} for type {body_type}"
                )));
            }

            let body_offset = QUOTE_HEADER_SIZE + 6;
            if data.len() < body_offset + body_size {
                return Err(AttestationError::QuoteParseFailed(format!(
                    "v5 quote too short: need {} bytes, have {}",
                    body_offset + body_size,
                    data.len()
                )));
            }

            let body = TdxReportBody::from_bytes(&data[body_offset..body_offset + body_size])?;

            let quote_version = match body_type {
                2 => QuoteVersion::V5Tdx10, // TDX 1.0
                3 => QuoteVersion::V5Tdx15, // TDX 1.5
                _ => {
                    return Err(AttestationError::QuoteParseFailed(format!(
                        "unknown v5 body type: {body_type}"
                    )));
                }
            };

            Ok(TdxQuote {
                header,
                body,
                quote_version,
            })
        }
        v => Err(AttestationError::QuoteParseFailed(format!(
            "unsupported quote version: {v}"
        ))),
    }
}

/// Extract and verify the ECDSA P-256 quote signature.
///
/// The TDX quote auth data follows the report body and contains:
/// - sig_data_len (4 bytes LE)
/// - ECDSA P-256 signature (64 bytes: `R[32]` || `S[32]`)
/// - ECDSA attestation public key (64 bytes: `X[32]` || `Y[32]`)
/// - QE certification data (variable)
///
/// The signature covers SHA-256(header + body).
pub fn verify_quote_signature(quote_bytes: &[u8], quote: &TdxQuote) -> Result<bool> {
    // Determine where the body ends (and auth data begins)
    let body_end = super::dcap::compute_body_end(quote_bytes, quote.quote_version)?;

    // Need at least sig_data_len(4) + signature(64) + attest_key(64) = 132 bytes of auth data
    if quote_bytes.len() < body_end + 132 {
        return Err(AttestationError::QuoteParseFailed(
            "quote too short for auth data (signature + attestation key)".to_string(),
        ));
    }

    let sig_data_len = quote_bytes
        .pread_with::<u32>(body_end, scroll::LE)
        .map_err(|e| AttestationError::QuoteParseFailed(format!("sig_data_len: {e}")))?
        as usize;

    if sig_data_len < 128 {
        return Err(AttestationError::QuoteParseFailed(format!(
            "sig_data_len too small: {sig_data_len} (need at least 128 for sig + key)"
        )));
    }

    // Extract ECDSA P-256 signature (64 bytes: R || S)
    let sig_offset = body_end + 4;
    let sig_r = &quote_bytes[sig_offset..sig_offset + 32];
    let sig_s = &quote_bytes[sig_offset + 32..sig_offset + 64];

    // Extract attestation public key (64 bytes: X || Y)
    let key_offset = sig_offset + 64;
    let key_x = &quote_bytes[key_offset..key_offset + 32];
    let key_y = &quote_bytes[key_offset + 32..key_offset + 64];

    // The signed data is the quote header + body
    let signed_data = &quote_bytes[..body_end];

    // Compute SHA-256 hash of the signed data
    let hash = crate::utils::sha256(signed_data);

    // Construct the ECDSA P-256 signature
    let mut r_arr = [0u8; 32];
    let mut s_arr = [0u8; 32];
    r_arr.copy_from_slice(sig_r);
    s_arr.copy_from_slice(sig_s);
    let signature =
        Signature::from_scalars(p256::FieldBytes::from(r_arr), p256::FieldBytes::from(s_arr))
            .map_err(|e| {
                AttestationError::SignatureVerificationFailed(format!("construct P-256 sig: {e}"))
            })?;

    // Construct the verifying key from the uncompressed public key point
    // SEC1 uncompressed point format: 0x04 || X || Y
    let mut uncompressed = vec![0x04u8];
    uncompressed.extend_from_slice(key_x);
    uncompressed.extend_from_slice(key_y);

    let verifying_key = VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|e| {
        AttestationError::SignatureVerificationFailed(format!("parse attestation key: {e}"))
    })?;

    // Verify: the signature is over the raw SHA-256 hash (pre-hashed)
    // DCAP signs SHA-256(header+body), so we need to use verify_prehash
    match verifying_key.verify_prehash(&hash, &signature) {
        Ok(()) => Ok(true),
        Err(e) => Err(AttestationError::SignatureVerificationFailed(format!(
            "ECDSA P-256 DCAP: {e}"
        ))),
    }
}

/// What a caller can ask of TDX evidence. In JSON, byte values are base64
/// and each allowed set is one value or an array.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TdxParams {
    /// Expected `report_data` (at most 64 bytes, zero-padded). Result in
    /// [`TdxResult::report_data_match`]. On Azure (vTPM) this is checked
    /// against the vTPM quote nonce instead.
    #[serde(with = "b64::bytes")]
    pub report_data: Option<Vec<u8>>,
    /// Expected init data: MRCONFIGID (at most 48 bytes, zero-padded). On
    /// Azure (vTPM) a 32-byte hash checked against `PCR[8]`.
    #[serde(with = "b64::bytes")]
    pub init_data: Option<Vec<u8>>,
    /// Allowed MRTD values: the MRTD must equal one of them. Cloud firmware
    /// varies by host build, memory size and machine type. Must not be empty.
    #[serde(with = "b64::digests")]
    pub mrtd: Option<Vec<[u8; 48]>>,
    /// Allowed RTMR[0..4] values, as for `mrtd`.
    #[serde(with = "b64::digests")]
    pub rtmr0: Option<Vec<[u8; 48]>>,
    #[serde(with = "b64::digests")]
    pub rtmr1: Option<Vec<[u8; 48]>>,
    #[serde(with = "b64::digests")]
    pub rtmr2: Option<Vec<[u8; 48]>>,
    #[serde(with = "b64::digests")]
    pub rtmr3: Option<Vec<[u8; 48]>>,
    /// Accept a TD with the debug attribute set. Default: false.
    pub allow_debug: bool,
    /// TCB statuses the caller accepts when DCAP collateral is evaluated.
    /// Applies to the TD's launch grade and, for a TDX 1.5 quote, the current platform's grade.
    /// Default: `UpToDate` only; list any other status to accept it. Must
    /// not be empty.
    pub accepted_tcb_statuses: Vec<TdxTcbStatus>,
    /// RTMR[3] must be the anchor's seed extended with exactly these
    /// workloads (attestation-go's `runtimemeasure` convention). Result in
    /// [`TdxResult::rtmr3_binding_match`]. Refused on dstack, whose RTMR[3]
    /// holds dstack's own events. RTMR[3] is guest-extendable, so pin `mrtd`
    /// and the boot RTMRs of an image whose initrd seeds it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr3_binding: Option<crate::runtime_measurement::BindingPin>,
}

impl Default for TdxParams {
    fn default() -> Self {
        Self {
            report_data: None,
            init_data: None,
            mrtd: None,
            rtmr0: None,
            rtmr1: None,
            rtmr2: None,
            rtmr3: None,
            allow_debug: false,
            rtmr3_binding: None,
            accepted_tcb_statuses: vec![TdxTcbStatus::UpToDate],
        }
    }
}

impl TdxParams {
    /// Reject params that cannot be applied. Runs before any collateral is
    /// fetched, so caller misuse is never reported as a retryable error.
    pub fn validate(&self) -> Result<()> {
        if self.report_data.as_ref().is_some_and(|d| d.len() > 64) {
            return Err(AttestationError::ReportDataTooLarge { max: 64 });
        }
        if self.init_data.as_ref().is_some_and(|d| d.len() > 48) {
            return Err(AttestationError::InvalidParams(
                "init_data exceeds 48 bytes".into(),
            ));
        }
        if self.accepted_tcb_statuses.is_empty() {
            return Err(AttestationError::InvalidParams(
                "accepted_tcb_statuses is empty".into(),
            ));
        }
        crate::utils::check_allowed_set("mrtd", self.mrtd.as_deref())?;
        let rtmrs = [&self.rtmr0, &self.rtmr1, &self.rtmr2, &self.rtmr3];
        for (i, rtmr) in rtmrs.into_iter().enumerate() {
            crate::utils::check_allowed_set(&format!("rtmr{i}"), rtmr.as_deref())?;
        }
        if let Some(pin) = &self.rtmr3_binding {
            pin.expected(PlatformType::Tdx)
                .map_err(|e| AttestationError::InvalidParams(format!("rtmr3_binding: {e}")))?;
        }
        Ok(())
    }
}

/// The answer for genuine TDX evidence. Every `*_match` is `None` when the
/// params did not ask, `Some(false)` on a mismatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[must_use]
pub struct TdxResult {
    pub claims: Claims,
    pub report_data_match: Option<bool>,
    pub init_data_match: Option<bool>,
    pub mrtd_match: Option<bool>,
    pub rtmr_match: [Option<bool>; 4],
    /// The TD's debug attribute is set.
    pub debug: bool,
    /// The params allowed a debug TD.
    pub allow_debug: bool,
    /// The TD's MIGRATABLE attribute (bit 29) is set.
    #[serde(default)]
    pub migratable: bool,
    /// Neither the PCK certificate nor its issuing CA is listed in Intel's
    /// CRLs (`None` when collateral was not evaluated).
    pub crl_ok: Option<bool>,
    /// TCB status from Intel collateral (`None` when not evaluated).
    pub tcb_status: Option<DcapVerificationStatus>,
    /// The TCB status and any current TCB status are in `accepted_tcb_statuses`
    /// (`None` when not evaluated).
    pub tcb_status_accepted: Option<bool>,
    /// RTMR[3] is what `rtmr3_binding` requires (`None` when not pinned).
    #[serde(default)]
    pub rtmr3_binding_match: Option<bool>,
}

impl TdxResult {
    /// True when the evidence satisfied every rule in the params.
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// The rules behind a `passed()` of false, named by their result field.
    pub fn failures(&self) -> Vec<String> {
        let [r0, r1, r2, r3] = self.rtmr_match;
        crate::platform::failed(&[
            ("report_data_match", self.report_data_match),
            ("init_data_match", self.init_data_match),
            ("mrtd_match", self.mrtd_match),
            ("rtmr_match[0]", r0),
            ("rtmr_match[1]", r1),
            ("rtmr_match[2]", r2),
            ("rtmr_match[3]", r3),
            ("crl_ok", self.crl_ok),
            ("tcb_status_accepted", self.tcb_status_accepted),
            ("rtmr3_binding_match", self.rtmr3_binding_match),
            ("debug", Some(!self.debug || self.allow_debug)),
            ("migratable", Some(!self.migratable)),
        ])
    }
}

/// The TDX collateral set: Intel's collateral for
/// the quote's platform.
pub struct TdxCollateralSet {
    pub tcb_info: TcbInfo,
    pub qe_identity: QeIdentity,
    pub pck_crl: PckCrl,
    pub root_crl: RootCrl,
}

impl TdxCollateralSet {
    /// Gather the collateral for a quote whose signature and PCK chain have
    /// already been verified.
    pub(crate) async fn gather(
        quote_bytes: &[u8],
        quote: &TdxQuote,
        store: &Store,
        now: i64,
    ) -> Result<(Self, Vec<CollateralUsed>)> {
        let pck = PckChain::of(&auth_data(quote_bytes, quote)?)?;
        Self::gather_for(pck.extension.fmspc, pck.ca, store, now).await
    }

    async fn gather_for(
        fmspc: Fmspc,
        ca: PckCa,
        store: &Store,
        now: i64,
    ) -> Result<(Self, Vec<CollateralUsed>)> {
        let (tcb_info, qe_identity, pck_crl, root_crl) = futures_util::join!(
            store.get::<TcbInfo>(&fmspc, now),
            store.get::<QeIdentity>(&(), now),
            store.get::<PckCrl>(&ca, now),
            store.get::<RootCrl>(&(), now)
        );
        let ((tcb_info, u1), (qe_identity, u2), (pck_crl, u3), (root_crl, u4)) =
            (tcb_info?, qe_identity?, pck_crl?, root_crl?);
        let collateral = Self {
            tcb_info,
            qe_identity,
            pck_crl,
            root_crl,
        };
        Ok((collateral, vec![u1, u2, u3, u4]))
    }
}

/// Check a site generation's four Intel objects, their signers and CRLs, at its
/// preparation time `prepared_at`, without a quote. The generation names the
/// FMSPC and the PCK CA; grading a platform needs a quote.
pub async fn check_selected_tdx_collateral(
    fmspc: Fmspc,
    ca: PckCa,
    responses: Vec<crate::HeldResponse>,
    prepared_at: i64,
) -> Result<()> {
    if responses.len() != 4 {
        return Err(AttestationError::CertChainError(
            "expected the generation's four Intel objects".into(),
        ));
    }
    let context = crate::Context::held(responses).at(prepared_at)?;
    let (set, used) = TdxCollateralSet::gather_for(fmspc, ca, context.store(), prepared_at)
        .await
        .map_err(|e| {
            if e.is_retryable() {
                AttestationError::CertChainError(
                    "Intel collateral is missing or outside its validity or version floor".into(),
                )
            } else {
                e
            }
        })?;
    // INVARIANT: an Intel object counts through its nextUpdate, as in Intel's QVL.
    for piece in used {
        if !piece.current || !piece.acceptable() || piece.next_update.is_none() {
            return Err(AttestationError::CertChainError(format!(
                "{} is outside its validity or below the shipped version floor",
                piece.name
            )));
        }
    }
    // INVARIANT: each signer is valid at `prepared_at` as well as at its object's issue date.
    set.check_site(prepared_at)
}

impl TdxCollateralSet {
    /// The TCB Info in full, Intel's root and every signer valid at `now`,
    /// and no signer revoked.
    fn check_site(&self, now: i64) -> Result<()> {
        super::dcap::TcbInfoJson::parse(&self.tcb_info.json)?;
        super::dcap::verify_cert_validity_period(
            super::dcap::INTEL_SGX_ROOT_CA,
            "Intel SGX Root CA",
            now,
        )?;
        let root_crl = super::dcap::parse_crl(&self.root_crl.der)?;
        self.check_tcb_signers(now, &root_crl)?;
        let pck_ca = self.pck_crl.ca.signer();
        super::dcap::verify_cert_validity_period(&self.pck_crl.signer, pck_ca, now)?;
        refuse_revoked(&self.pck_crl.signer, pck_ca, &root_crl)
    }

    fn check_tcb_signers(&self, now: i64, root_crl: &CertificateRevocationList) -> Result<()> {
        for signer in [&self.tcb_info.signer, &self.qe_identity.signer] {
            super::dcap::verify_cert_validity_period(signer, super::dcap::TCB_SIGNING, now)?;
            refuse_revoked(signer, "TCB Signing", root_crl)?;
        }
        Ok(())
    }
}

fn refuse_revoked(signer: &[u8], name: &str, root_crl: &CertificateRevocationList) -> Result<()> {
    if super::dcap::cert_revoked(signer, root_crl)? {
        return Err(AttestationError::CertChainError(format!(
            "Intel revoked the {name} certificate"
        )));
    }
    Ok(())
}

/// What the quote's PCK chain says about which collateral applies.
struct PckChain {
    der: Vec<Vec<u8>>,
    extension: super::dcap::PckExtension,
    ca: PckCa,
}

fn auth_data<'a>(quote_bytes: &'a [u8], quote: &TdxQuote) -> Result<QuoteAuthData<'a>> {
    let body_end = super::dcap::compute_body_end(quote_bytes, quote.quote_version)?;
    super::dcap::parse_auth_data(quote_bytes, body_end)
}

impl PckChain {
    fn of(auth: &QuoteAuthData) -> Result<Self> {
        let der = super::dcap::parse_pem_to_der(auth.pck_cert_chain_pem)?;
        Ok(Self {
            extension: super::dcap::PckExtension::of(&der)?,
            ca: super::dcap::determine_ca_type_from_der(&der)?,
            der,
        })
    }
}

/// Bare-metal Intel TDX (DCAP quote, optional CC event log).
pub struct Tdx;

impl Platform for Tdx {
    const KIND: PlatformType = PlatformType::Tdx;
    type Evidence = TdxEvidence;
    type Params = TdxParams;
    type Result = TdxResult;
    type CollateralSet = TdxCollateralSet;

    fn validate(params: &TdxParams) -> Result<()> {
        params.validate()
    }

    /// The quote's signature and PCK chain are verified before anything is
    /// fetched, so a forged quote never names collateral.
    async fn gather(
        evidence: &TdxEvidence,
        store: &Store,
        now: i64,
    ) -> Result<(TdxCollateralSet, Vec<CollateralUsed>)> {
        let (quote_bytes, quote) = genuine_quote(evidence, now)?;
        TdxCollateralSet::gather(&quote_bytes, &quote, store, now).await
    }

    fn evaluate(
        evidence: &TdxEvidence,
        params: &TdxParams,
        collateral: &TdxCollateralSet,
        now: i64,
    ) -> Result<TdxResult> {
        params.validate()?;
        let genuine = genuine_quote(evidence, now)?;
        Self::evaluate_genuine(evidence, params, collateral, now, genuine)
    }

    /// The quote's signature and PCK chain are checked once.
    async fn gather_and_evaluate(
        evidence: &TdxEvidence,
        params: &TdxParams,
        store: &Store,
        now: i64,
    ) -> Result<(TdxResult, Vec<CollateralUsed>)> {
        let (quote_bytes, quote) = genuine_quote(evidence, now)?;
        let (collateral, used) = TdxCollateralSet::gather(&quote_bytes, &quote, store, now).await?;
        let result =
            Self::evaluate_genuine(evidence, params, &collateral, now, (quote_bytes, quote));
        Ok((result?, used))
    }
}

impl Tdx {
    /// [`Platform::evaluate`] of what [`genuine_quote`] returned.
    fn evaluate_genuine(
        evidence: &TdxEvidence,
        params: &TdxParams,
        collateral: &TdxCollateralSet,
        now: i64,
        (quote_bytes, quote): (Vec<u8>, TdxQuote),
    ) -> Result<TdxResult> {
        params.validate()?;
        let mut result = quote_rules(&quote, params);

        result.report_data_match = params
            .report_data
            .as_deref()
            .map(|expected| {
                let padded = crate::utils::pad_report_data(expected, 64)?;
                Ok::<_, AttestationError>(crate::utils::constant_time_eq(
                    &quote.body.report_data,
                    &padded,
                ))
            })
            .transpose()?;
        result.init_data_match = params
            .init_data
            .as_deref()
            .map(|expected| {
                let padded = crate::utils::pad_report_data(expected, 48)?;
                Ok::<_, AttestationError>(crate::utils::constant_time_eq(
                    &quote.body.mr_config_id,
                    &padded,
                ))
            })
            .transpose()?;

        if let Some(ref eventlog_b64) = evidence.cc_eventlog {
            crate::utils::check_field_size("cc_eventlog", eventlog_b64.len())?;
            let ccel_data = BASE64.decode(eventlog_b64).map_err(|e| {
                AttestationError::EventlogIntegrityFailed(format!("CCEL base64: {e}"))
            })?;
            super::ccel::verify_ccel_against_rtmrs(
                &ccel_data,
                &quote.body.rtmr_0,
                &quote.body.rtmr_1,
                &quote.body.rtmr_2,
                &quote.body.rtmr_3,
            )?;
        }

        check_collateral(&mut result, &quote_bytes, &quote, params, collateral, now)?;
        Ok(result)
    }
}

/// The quote, once its signature and PCK chain (at `now`) have verified:
/// the checks that need no collateral.
pub(crate) fn genuine_quote(evidence: &TdxEvidence, now: i64) -> Result<(Vec<u8>, TdxQuote)> {
    let quote_bytes = decode_quote(evidence)?;
    let quote = parse_tdx_quote(&quote_bytes)?;
    verify_quote_signature(&quote_bytes, &quote)?;
    super::dcap::verify_dcap_chain(&quote_bytes, quote.quote_version, now)?;
    Ok((quote_bytes, quote))
}

fn decode_quote(evidence: &TdxEvidence) -> Result<Vec<u8>> {
    crate::utils::check_field_size("quote", evidence.quote.len())?;
    BASE64
        .decode(&evidence.quote)
        .map_err(|e| AttestationError::EvidenceDeserialize(format!("quote base64: {e}")))
}

/// Verify a TD quote (signature, DCAP chain) and evaluate the params' quote
/// rules: MRTD, RTMRs, debug. `report_data_match` and `init_data_match` are
/// left `None`: where those values live depends on the platform (quote body
/// or vTPM). Collateral is [`check_collateral`], once every genuineness check
/// of the platform has passed.
#[cfg(any(test, feature = "az-tdx"))]
pub(crate) fn verify_quote(
    quote_bytes: &[u8],
    params: &TdxParams,
    now: i64,
) -> Result<(TdxQuote, TdxResult)> {
    let quote = parse_tdx_quote(quote_bytes)?;
    verify_quote_signature(quote_bytes, &quote)?;
    super::dcap::verify_dcap_chain(quote_bytes, quote.quote_version, now)?;
    let result = quote_rules(&quote, params);
    Ok((quote, result))
}

/// The params' quote rules on a quote whose signature and chain verified.
fn quote_rules(quote: &TdxQuote, params: &TdxParams) -> TdxResult {
    let body = &quote.body;
    let compare = |allowed: &Option<Vec<[u8; 48]>>, actual: &[u8; 48]| {
        crate::utils::match_any(actual, allowed.as_deref())
    };
    TdxResult {
        claims: extract_claims(quote),
        report_data_match: None,
        init_data_match: None,
        mrtd_match: compare(&params.mrtd, &body.mr_td),
        rtmr_match: [
            compare(&params.rtmr0, &body.rtmr_0),
            compare(&params.rtmr1, &body.rtmr_1),
            compare(&params.rtmr2, &body.rtmr_2),
            compare(&params.rtmr3, &body.rtmr_3),
        ],
        debug: body.is_debug(),
        allow_debug: params.allow_debug,
        migratable: body.is_migratable(),
        crl_ok: None,
        tcb_status: None,
        tcb_status_accepted: None,
        rtmr3_binding_match: params
            .rtmr3_binding
            .as_ref()
            .map(|pin| pin.matches(PlatformType::Tdx, &body.rtmr_3)),
    }
}

/// Evaluate Intel's collateral for a genuine quote into `result`: PCK
/// revocation, the TCB status (the platform's combined with the QE's), and
/// whether the params accept it. A QE that is not Intel's (MRSIGNER,
/// ISVPRODID, MISCSELECT, ATTRIBUTES) is an error about the quote.
pub(crate) fn check_collateral(
    result: &mut TdxResult,
    quote_bytes: &[u8],
    quote: &TdxQuote,
    params: &TdxParams,
    collateral: &TdxCollateralSet,
    now: i64,
) -> Result<()> {
    let auth = auth_data(quote_bytes, quote)?;
    let pck = PckChain::of(&auth)?;
    if collateral.tcb_info.fmspc != pck.extension.fmspc || collateral.pck_crl.ca != pck.ca {
        return Err(AttestationError::CertChainError(
            "the collateral is not for this quote's platform".into(),
        ));
    }
    let root_crl = super::dcap::parse_crl(&collateral.root_crl.der)?;
    collateral.check_tcb_signers(now, &root_crl)?;
    // A CA name alone cannot bind a CRL to the issuing key in this quote's PCK chain.
    let pck_issuer = pck
        .der
        .get(1)
        .filter(|issuer| **issuer == collateral.pck_crl.signer)
        .ok_or_else(|| {
            AttestationError::CertChainError(
                "PCK CRL signer differs from quote's PCK issuer".into(),
            )
        })?;
    let pck_revoked = super::dcap::cert_revoked_from_der(&pck.der, &collateral.pck_crl.der)?
        || super::dcap::cert_revoked(pck_issuer, &root_crl)?;

    let info = super::dcap::TcbInfoJson::parse(&collateral.tcb_info.json)?;
    info.check_module_identity(&quote.body)?;
    let launch = info.status(&quote.body.tee_tcb_svn, &pck.extension, now)?;
    let (qe_status, qe_advisory_ids) =
        super::dcap::grade_qe_report(auth.qe_report_body, &collateral.qe_identity.identity)?;
    // Intel evaluates the current platform separately. The launch vector identifies the TD's module.
    let current = quote
        .body
        .tee_tcb_svn2
        .as_ref()
        .map(|svn| info.status(svn, &pck.extension, now))
        .transpose()?;
    let mut advisory_ids = launch.advisory_ids;
    if let Some(current) = &current {
        super::dcap::add_advisory_ids(&mut advisory_ids, &current.advisory_ids);
    }
    super::dcap::add_advisory_ids(&mut advisory_ids, qe_advisory_ids);
    let status = DcapVerificationStatus {
        tcb_status: super::dcap::combine_tcb_status(launch.tcb_status, qe_status),
        qe_tcb_status: Some(qe_status),
        current_tcb_status: current
            .map(|current| super::dcap::combine_tcb_status(current.tcb_status, qe_status)),
        advisory_ids,
        ..launch
    };

    let accepted = |grade: TdxTcbStatus| params.accepted_tcb_statuses.contains(&grade);
    result.tcb_status_accepted =
        Some(accepted(status.tcb_status) && status.current_tcb_status.is_none_or(accepted));
    result.tcb_status = Some(status);
    result.crl_ok = Some(!pck_revoked);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_tdx15_report_grades_the_current_platform_separately() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_5.dat");
        let mut quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let check = |quote: &TdxQuote| {
            let mut result = quote_rules(quote, &TdxParams::default());
            check_collateral(&mut result, bytes, quote, &TdxParams::default(), &set, now)?;
            Ok::<_, AttestationError>(result.tcb_status.unwrap())
        };
        let grade = check(&quote).unwrap();
        assert!(grade.current_tcb_status.is_some());
        assert_eq!(
            grade.current_tcb_status,
            Some(grade.tcb_status),
            "the recorded vectors are equal"
        );
        quote.body.tee_tcb_svn2 = None;
        let launch_only = check(&quote).unwrap();
        assert_eq!(launch_only.tcb_status, grade.tcb_status);
        assert!(launch_only.current_tcb_status.is_none());

        // Exercise two distinct signed levels with the same valid launch and PCK chain.
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let mut quote = parse_tdx_quote(bytes).unwrap();
        let (set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let mut current = quote.body.tee_tcb_svn;
        current[0] = 3;
        quote.body.tee_tcb_svn2 = Some(current);
        let verify = |quote: &TdxQuote, params: &TdxParams| {
            let mut result = quote_rules(quote, params);
            check_collateral(&mut result, bytes, quote, params, &set, now).unwrap();
            result
        };
        let out_of_date = TdxParams {
            accepted_tcb_statuses: vec![TdxTcbStatus::UpToDate, TdxTcbStatus::OutOfDate],
            ..TdxParams::default()
        };
        let result = verify(&quote, &out_of_date);
        let grade = result.tcb_status.as_ref().unwrap();
        assert_eq!(grade.tcb_status, TdxTcbStatus::UpToDate);
        assert_eq!(grade.current_tcb_status, Some(TdxTcbStatus::OutOfDate));
        assert_eq!(result.tcb_status_accepted, Some(true));
        let result = verify(&quote, &TdxParams::default());
        assert_eq!(result.tcb_status_accepted, Some(false));
        assert!(!result.passed());
        quote.body.tee_tcb_svn2 = None;
        let result = verify(&quote, &TdxParams::default());
        assert_eq!(result.tcb_status_accepted, Some(true));
    }

    #[tokio::test]
    async fn module_and_qe_levels_add_their_advisory_ids() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let mut quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (mut set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let mut identity: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../test_data/collateral/2026-10-14/td_qe_identity.json"
        ))
        .unwrap();
        identity["enclaveIdentity"]["tcbLevels"][0]["advisoryIDs"] =
            serde_json::json!(["INTEL-SA-01312", "INTEL-SA-01367"]);
        set.qe_identity.identity =
            super::super::dcap::parse_qe_identity(&serde_json::to_vec(&identity).unwrap()).unwrap();
        quote.body.tee_tcb_svn[0] = 4;
        let mut result = quote_rules(&quote, &TdxParams::default());
        check_collateral(&mut result, bytes, &quote, &TdxParams::default(), &set, now).unwrap();
        let grade = result.tcb_status.unwrap();
        assert_eq!(grade.module_tcb_status, Some(TdxTcbStatus::OutOfDate));
        assert_eq!(
            grade.advisory_ids,
            ["INTEL-SA-01245", "INTEL-SA-01312", "INTEL-SA-01367"]
        );
    }

    #[tokio::test]
    async fn a_module_below_every_level_does_not_hide_a_revoked_qe() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let mut quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (mut set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let mut identity: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../test_data/collateral/2026-10-14/td_qe_identity.json"
        ))
        .unwrap();
        identity["enclaveIdentity"]["tcbLevels"] =
            serde_json::json!([{ "tcb": { "isvsvn": 0 }, "tcbStatus": "Revoked" }]);
        set.qe_identity.identity =
            super::super::dcap::parse_qe_identity(&serde_json::to_vec(&identity).unwrap()).unwrap();
        quote.body.tee_tcb_svn[0] = 2;
        let params = TdxParams {
            accepted_tcb_statuses: vec![TdxTcbStatus::NoMatchingLevel],
            ..TdxParams::default()
        };
        let mut result = quote_rules(&quote, &params);
        check_collateral(&mut result, bytes, &quote, &params, &set, now).unwrap();
        let grade = result.tcb_status.as_ref().unwrap();
        assert_eq!(grade.module_tcb_status, Some(TdxTcbStatus::NoMatchingLevel));
        assert_eq!(grade.qe_tcb_status, Some(TdxTcbStatus::Revoked));
        assert_eq!(grade.tcb_status, TdxTcbStatus::Revoked);
        assert_eq!(result.tcb_status_accepted, Some(false));
    }

    #[tokio::test]
    async fn a_platform_below_every_level_does_not_hide_a_revoked_module() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (mut set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let mut info: serde_json::Value = serde_json::from_slice(&set.tcb_info.json).unwrap();
        for level in info["tcbInfo"]["tcbLevels"].as_array_mut().unwrap() {
            level["tcb"]["pcesvn"] = u16::MAX.into();
        }
        for module in info["tcbInfo"]["tdxModuleIdentities"]
            .as_array_mut()
            .unwrap()
        {
            module["tcbLevels"] =
                serde_json::json!([{ "tcb": { "isvsvn": 0 }, "tcbStatus": "Revoked" }]);
        }
        set.tcb_info.json = serde_json::to_vec(&info).unwrap();
        let params = TdxParams {
            accepted_tcb_statuses: vec![TdxTcbStatus::NoMatchingLevel],
            ..TdxParams::default()
        };
        let mut result = quote_rules(&quote, &params);
        check_collateral(&mut result, bytes, &quote, &params, &set, now).unwrap();
        let grade = result.tcb_status.as_ref().unwrap();
        assert_eq!(grade.module_tcb_status, Some(TdxTcbStatus::Revoked));
        assert_eq!(grade.tcb_status, TdxTcbStatus::Revoked);
        assert_eq!(result.tcb_status_accepted, Some(false));
    }

    #[tokio::test]
    async fn a_tdx15_current_platform_adds_its_advisory_ids() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let mut quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let advisory_ids = |quote: &TdxQuote| {
            let mut result = quote_rules(quote, &TdxParams::default());
            check_collateral(&mut result, bytes, quote, &TdxParams::default(), &set, now).unwrap();
            result.tcb_status.unwrap().advisory_ids
        };
        assert!(advisory_ids(&quote).is_empty());
        let mut current = quote.body.tee_tcb_svn;
        current[0] = 3;
        quote.body.tee_tcb_svn2 = Some(current);
        assert_eq!(advisory_ids(&quote), ["INTEL-SA-01245", "INTEL-SA-01312"]);
    }

    #[tokio::test]
    async fn a_pck_chain_without_an_issuer_is_refused() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        // Renaming every PEM marker after the leaf's leaves the leaf alone.
        let mut leaf_alone = bytes.to_vec();
        let marker = b"CERTIFICATE-----";
        let at: Vec<usize> = (0..bytes.len())
            .filter(|&i| bytes[i..].starts_with(marker))
            .collect();
        assert_eq!(at.len(), 6);
        for i in &at[2..] {
            leaf_alone[i + 10] = b'X';
        }
        let params = TdxParams::default();
        let mut result = quote_rules(&quote, &params);
        let checked = check_collateral(&mut result, &leaf_alone, &quote, &params, &set, now);
        assert!(matches!(
            checked,
            Err(AttestationError::CertChainError(why)) if why.contains("PCK CRL signer differs")
        ));
    }

    #[tokio::test]
    async fn collateral_signed_by_a_revoked_tcb_signing_certificate_is_refused() {
        let quote_bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let quote = parse_tdx_quote(quote_bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (mut set, _) = TdxCollateralSet::gather(quote_bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let check = |set: &TdxCollateralSet| {
            let mut result = verify_quote(quote_bytes, &TdxParams::default(), now)
                .unwrap()
                .1;
            check_collateral(
                &mut result,
                quote_bytes,
                &quote,
                &TdxParams::default(),
                set,
                now,
            )
        };
        assert!(check(&set).is_ok());
        let signer = std::mem::take(&mut set.pck_crl.signer);
        assert!(check(&set).is_err());
        set.pck_crl.signer = signer;

        let (_, signer) =
            <x509_parser::prelude::X509Certificate as x509_parser::prelude::FromDer<_>>::from_der(
                &set.tcb_info.signer,
            )
            .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2026, 1, 1),
            next_update: rcgen::date_time_ymd(2027, 1, 1),
            crl_number: rcgen::SerialNumber::from(2u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(signer.raw_serial()),
                revocation_time: rcgen::date_time_ymd(2026, 1, 1),
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&ca, &key)
        .unwrap();
        set.root_crl.der = crl.der().to_vec();
        assert!(matches!(
            check(&set),
            Err(AttestationError::CertChainError(_))
        ));

        // A CRL listing the PCK leaf and its Platform CA, as the PCK CRL, then
        // as the Root CRL: crl_ok is false. An unaccepted TCB status fails.
        let pck = PckChain::of(&auth_data(quote_bytes, &quote).unwrap()).unwrap();
        let serial = |der: &[u8]| {
            let (_, cert) = <x509_parser::prelude::X509Certificate as x509_parser::prelude::FromDer<_>>::from_der(der).unwrap();
            rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(cert.raw_serial()),
                revocation_time: rcgen::date_time_ymd(2026, 1, 1),
                reason_code: None,
                invalidity_date: None,
            }
        };
        let listing = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2026, 1, 1),
            next_update: rcgen::date_time_ymd(2027, 1, 1),
            crl_number: rcgen::SerialNumber::from(2u64),
            issuing_distribution_point: None,
            revoked_certs: vec![serial(&pck.der[0]), serial(&pck.der[1])],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&ca, &key)
        .unwrap();
        let result = |set: &TdxCollateralSet, params: &TdxParams| {
            let mut result = verify_quote(quote_bytes, params, now).unwrap().1;
            check_collateral(&mut result, quote_bytes, &quote, params, set, now).unwrap();
            result
        };
        let (fresh, _) = TdxCollateralSet::gather(quote_bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        let mut params = TdxParams::default();
        assert_eq!(result(&fresh, &params).crl_ok, Some(true));
        set.root_crl.der = fresh.root_crl.der.clone();
        set.pck_crl.der = listing.der().to_vec();
        assert_eq!(result(&set, &params).crl_ok, Some(false));
        (set.root_crl.der, set.pck_crl.der) = (listing.der().to_vec(), fresh.pck_crl.der.clone());
        assert_eq!(result(&set, &params).crl_ok, Some(false));
        assert!(set
            .check_site(now)
            .unwrap_err()
            .to_string()
            .contains("revoked the Intel SGX PCK Platform CA"));

        // Isolate signer validity from object nextUpdate using the already-verified collateral.
        let mut cert = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        cert.not_before = rcgen::date_time_ymd(2026, 10, 1);
        cert.not_after = rcgen::date_time_ymd(2026, 10, 16) - std::time::Duration::from_secs(1);
        set.root_crl.der = fresh.root_crl.der.clone();
        set.tcb_info.signer = cert.self_signed(&key).unwrap().der().to_vec();
        assert!(now < set.tcb_info.next_update);
        assert!(set.check_site(set.tcb_info.issue_date).is_ok());
        let expired = set.check_site(now).unwrap_err();
        assert!(expired.to_string().contains("certificate has expired"));
        assert!(!expired.is_retryable());
        let status = result(&fresh, &params).tcb_status.unwrap().tcb_status;
        params.accepted_tcb_statuses = TdxTcbStatus::VALID.to_vec();
        params.accepted_tcb_statuses.retain(|s| *s != status);
        assert!(!result(&fresh, &params).passed());
    }

    #[tokio::test]
    async fn selected_tdx_preflight_checks_all_four_vendor_signatures_without_a_quote() {
        let check = |responses| {
            check_selected_tdx_collateral(
                [0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00],
                PckCa::Platform,
                responses,
                crate::testing::NOW,
            )
        };
        assert!(check(crate::testing::selected()).await.is_ok());
        for i in 0..4 {
            let mut pieces = crate::testing::selected();
            let (url, body, _) = &mut pieces[i];
            if url.contains("/tcb?") || url.ends_with("/identity") {
                let prefix = br#""signature":""#;
                let at = body
                    .windows(prefix.len())
                    .position(|part| part == prefix)
                    .unwrap()
                    + prefix.len();
                body[at] = if body[at] == b'1' { b'2' } else { b'1' };
            } else {
                // Flip a CRL signature bit while keeping the DER object parseable.
                *body.last_mut().unwrap() ^= 1;
            }
            assert!(check(pieces).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_site_counts_intel_objects_through_their_next_update() {
        const FMSPC: Fmspc = [0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00];
        let check = |at| {
            check_selected_tdx_collateral(FMSPC, PckCa::Platform, crate::testing::selected(), at)
        };
        let ctx = crate::testing::context(crate::testing::selected());
        let now = crate::testing::NOW;
        let (_, used) = TdxCollateralSet::gather_for(FMSPC, PckCa::Platform, ctx.store(), now)
            .await
            .unwrap();
        let end = used.iter().filter_map(|piece| piece.next_update).min();
        let end = end.unwrap();
        assert!(check(end).await.is_ok());
        assert!(check(end + 1).await.is_err());
    }

    #[tokio::test]
    async fn a_site_refuses_a_tcb_info_that_would_refuse_every_quote() {
        let bytes = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let quote = parse_tdx_quote(bytes).unwrap();
        let ctx = crate::testing::context(crate::testing::intel());
        let now = crate::testing::NOW;
        let (mut set, _) = TdxCollateralSet::gather(bytes, &quote, ctx.store(), now)
            .await
            .unwrap();
        assert!(set.check_site(now).is_ok());
        let mut info: serde_json::Value = serde_json::from_slice(&set.tcb_info.json).unwrap();
        info["tcbInfo"]["tcbLevels"][1]["tcbStatus"] = "Unknown".into();
        set.tcb_info.json = serde_json::to_vec(&info).unwrap();
        assert!(matches!(
            set.check_site(now),
            Err(AttestationError::CertChainError(_))
        ));
    }

    // Load real test fixtures at compile time
    const V4_QUOTE: &[u8] = include_bytes!("../../../test_data/tdx_quote_4.dat");
    const V5_QUOTE: &[u8] = include_bytes!("../../../test_data/tdx_quote_5.dat");

    #[test]
    fn test_parse_v4_quote() {
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        assert_eq!(quote.header.version, 4);
        assert_eq!(quote.quote_version, QuoteVersion::V4);
        // TDX TEE type is 0x81
        assert_eq!(quote.header.tee_type, 0x81);
    }

    #[test]
    fn test_parse_v5_quote() {
        let quote = parse_tdx_quote(V5_QUOTE).unwrap();
        assert_eq!(quote.header.version, 5);
        assert!(matches!(
            quote.quote_version,
            QuoteVersion::V5Tdx10 | QuoteVersion::V5Tdx15
        ));
    }

    #[test]
    fn test_parse_invalid_version() {
        let mut data = vec![0u8; 700];
        // Set version to 99
        data[0] = 99;
        assert!(parse_tdx_quote(&data).is_err());
    }

    // ---------------------------------------------------------------
    // Tests using real TDX quote fixtures
    // ---------------------------------------------------------------

    #[test]
    fn test_v4_quote_header_fields() {
        let quote = parse_tdx_quote(V4_QUOTE).expect("failed to parse v4 quote");

        assert_eq!(quote.header.version, 4);
        assert_eq!(quote.header.att_key_type, 2); // ECDSA-256-with-P-256 curve
        assert_eq!(quote.header.tee_type, 0x81); // TDX TEE type
        assert_eq!(quote.quote_version, QuoteVersion::V4);

        // Vendor ID should be populated (Intel QE vendor ID)
        assert!(
            quote.header.vendor_id.iter().any(|&b| b != 0),
            "vendor_id should not be all zeroes"
        );
        assert_eq!(quote.header.vendor_id[0], 0x93);
    }

    #[test]
    fn test_v5_quote_header_fields() {
        let quote = parse_tdx_quote(V5_QUOTE).expect("failed to parse v5 quote");

        assert_eq!(quote.header.version, 5);
        assert_eq!(quote.header.att_key_type, 2);
        assert_eq!(quote.header.tee_type, 0x81);

        // V5 with body type 3 => TDX 1.5
        assert_eq!(quote.quote_version, QuoteVersion::V5Tdx15);

        // V5 TDX 1.5 should have extra fields
        if quote.quote_version == QuoteVersion::V5Tdx15 {
            if let Some(ref svn2) = quote.body.tee_tcb_svn2 {
                assert_eq!(svn2.len(), 16);
            }
            if let Some(ref svc) = quote.body.mr_servicetd {
                assert_eq!(svc.len(), 48);
            }
        }
    }

    #[test]
    fn test_v4_has_no_tdx15_fields() {
        let quote = parse_tdx_quote(V4_QUOTE).expect("failed to parse v4 quote");
        assert!(
            quote.body.tee_tcb_svn2.is_none(),
            "V4 quote should not have tee_tcb_svn2"
        );
        assert!(
            quote.body.mr_servicetd.is_none(),
            "V4 quote should not have mr_servicetd"
        );
    }

    #[test]
    fn test_quote_truncation_header_only() {
        // A quote with only the header (48 bytes) but no body should fail
        let truncated = &V4_QUOTE[..QUOTE_HEADER_SIZE];
        let result = parse_tdx_quote(truncated);
        assert!(
            result.is_err(),
            "truncated quote with header only should fail"
        );
    }

    #[test]
    fn test_quote_truncation_one_byte_short() {
        // V4: header (48) + body (584) = 632 minimum
        // One byte short of a complete body
        let min_size = QUOTE_HEADER_SIZE + REPORT_BODY_SIZE;
        let truncated = &V4_QUOTE[..min_size - 1];
        let result = parse_tdx_quote(truncated);
        assert!(
            result.is_err(),
            "quote one byte short of minimum should fail"
        );
    }

    #[test]
    fn test_quote_truncation_exact_minimum_v4() {
        // V4: exactly header + body should parse OK
        let min_size = QUOTE_HEADER_SIZE + REPORT_BODY_SIZE;
        let truncated = &V4_QUOTE[..min_size];
        let result = parse_tdx_quote(truncated);
        assert!(
            result.is_ok(),
            "exact minimum v4 quote should parse: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_quote_truncation_v5_no_type_size() {
        // V5 needs header + type(2) + size(4) = 54 bytes minimum before body
        // Truncate to just the header
        let truncated = &V5_QUOTE[..QUOTE_HEADER_SIZE + 2]; // Has type but no size
        let result = parse_tdx_quote(truncated);
        assert!(result.is_err(), "v5 quote without size field should fail");
    }

    #[test]
    fn test_quote_truncation_v5_no_body() {
        // V5 header + type + size but no body
        let truncated = &V5_QUOTE[..QUOTE_HEADER_SIZE + 6];
        let result = parse_tdx_quote(truncated);
        assert!(result.is_err(), "v5 quote without body should fail");
    }

    #[test]
    fn test_quote_truncation_empty() {
        let result = parse_tdx_quote(&[]);
        assert!(result.is_err(), "empty quote should fail");
    }

    #[test]
    fn test_v5_invalid_body_type() {
        // Create a v5 quote with an invalid body type
        let mut data = V5_QUOTE.to_vec();
        // body_type is at offset 48 (after header), set to invalid value 99
        data[48] = 99;
        data[49] = 0;
        let result = parse_tdx_quote(&data);
        assert!(
            result.is_err(),
            "v5 quote with invalid body type should fail"
        );
    }

    #[test]
    fn test_debug_policy_enforcement() {
        // v4 fixture has debug bit set, v5 does not
        let v4 = parse_tdx_quote(V4_QUOTE).unwrap();
        assert_eq!(
            v4.body.td_attributes[0] & 0x01,
            1,
            "v4 fixture has debug bit set"
        );
        let v5 = parse_tdx_quote(V5_QUOTE).unwrap();
        assert_eq!(
            v5.body.td_attributes[0] & 0x01,
            0,
            "v5 fixture should not have debug bit set"
        );
    }

    #[tokio::test]
    async fn test_verify_evidence_debug_td_is_a_value() {
        // v4 fixture has debug bit set: genuine evidence, so Ok, but it fails
        // the default policy (allow_debug = false).
        let evidence = make_tdx_evidence(V4_QUOTE);
        let r = verify(&evidence, &TdxParams::default())
            .await
            .expect("a debug TD is still genuine evidence");
        assert!(r.debug);
        assert!(!r.passed(), "debug TD must not pass without allow_debug");
    }

    #[tokio::test]
    async fn test_verify_evidence_debug_td_allowed() {
        // v4 fixture has debug bit set — passes with allow_debug=true
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V4_QUOTE);
        let params = TdxParams {
            report_data: Some(quote.body.report_data.to_vec()),
            allow_debug: true,
            accepted_tcb_statuses: TdxTcbStatus::VALID.to_vec(),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert!(r.debug);
        assert!(r.passed(), "debug TD with allow_debug should pass");
    }

    #[test]
    fn a_migratable_td_never_passes() {
        const MIGRATABLE_BIT_29: u64 = 1 << 29;
        for (raw, td_attributes_offset) in [
            (V4_QUOTE, QUOTE_HEADER_SIZE + 120),
            (V5_QUOTE, QUOTE_HEADER_SIZE + 6 + 120),
        ] {
            let allow_debug = TdxParams {
                allow_debug: true,
                ..TdxParams::default()
            };
            let clean_quote = parse_tdx_quote(raw).unwrap();
            assert!(!clean_quote.body.is_migratable());
            let clean = quote_rules(&clean_quote, &allow_debug);
            assert!(!clean.migratable && clean.passed());
            assert_eq!(
                clean.claims.platform_data["td_attributes_parsed"]["migratable"],
                false
            );

            let mut raw_migratable = raw.to_vec();
            let range = td_attributes_offset..td_attributes_offset + 8;
            let attrs = u64::from_le_bytes(raw_migratable[range.clone()].try_into().unwrap())
                | MIGRATABLE_BIT_29;
            raw_migratable[range].copy_from_slice(&attrs.to_le_bytes());

            let quote = parse_tdx_quote(&raw_migratable).unwrap();
            assert!(quote.body.is_migratable());
            let migratable = quote_rules(&quote, &allow_debug);
            assert!(migratable.migratable && !migratable.passed());
            assert_eq!(migratable.failures(), ["migratable"]);
            assert_eq!(
                migratable.claims.platform_data["td_attributes_parsed"]["migratable"],
                true
            );
        }
    }

    #[test]
    fn a_result_without_migratable_deserializes() {
        let quote = parse_tdx_quote(V5_QUOTE).unwrap();
        let mut json = serde_json::to_value(quote_rules(&quote, &TdxParams::default())).unwrap();
        json.as_object_mut().unwrap().remove("migratable").unwrap();
        let r: TdxResult = serde_json::from_value(json).unwrap();
        assert!(!r.migratable);
    }

    #[test]
    fn test_quote_header_from_bytes_too_short() {
        let data = vec![0u8; 20]; // Less than 48 bytes
        let result = QuoteHeader::from_bytes(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_report_body_from_bytes_too_short() {
        let data = vec![0u8; 100]; // Less than 584 bytes
        let result = TdxReportBody::from_bytes(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_dcap_signature_verification_v4() {
        // Verify the real ECDSA P-256 signature on the v4 quote
        let quote = parse_tdx_quote(V4_QUOTE).expect("failed to parse v4 quote");
        let result = verify_quote_signature(V4_QUOTE, &quote);
        assert!(
            result.is_ok(),
            "v4 DCAP sig verification should succeed: {:?}",
            result.err()
        );
        assert!(result.unwrap(), "v4 DCAP signature should be valid");
    }

    #[test]
    fn test_dcap_signature_verification_v5() {
        // Verify the real ECDSA P-256 signature on the v5 quote
        let quote = parse_tdx_quote(V5_QUOTE).expect("failed to parse v5 quote");
        let result = verify_quote_signature(V5_QUOTE, &quote);
        assert!(
            result.is_ok(),
            "v5 DCAP sig verification should succeed: {:?}",
            result.err()
        );
        assert!(result.unwrap(), "v5 DCAP signature should be valid");
    }

    #[test]
    fn test_dcap_signature_tamper_detection() {
        // Flip a byte in the quote body and verify the sig fails
        let mut tampered = V4_QUOTE.to_vec();
        tampered[100] ^= 0xFF; // Flip a byte in the report body
        let quote = parse_tdx_quote(&tampered).expect("parse should still work");
        let result = verify_quote_signature(&tampered, &quote);
        assert!(
            result.is_err(),
            "tampered quote should fail DCAP sig verification"
        );
    }

    #[test]
    fn test_dcap_signature_truncated_auth_data() {
        // Quote with just header + body but no auth data
        let body_end = QUOTE_HEADER_SIZE + REPORT_BODY_SIZE;
        let truncated = &V4_QUOTE[..body_end + 10]; // Some bytes but not enough
        let quote = parse_tdx_quote(truncated).expect("parse should work");
        let result = verify_quote_signature(truncated, &quote);
        assert!(
            result.is_err(),
            "truncated auth data should fail verification"
        );
    }

    // ---------------------------------------------------------------
    // Tdx::evaluate report_data tests (bare TDX path)
    // ---------------------------------------------------------------

    fn make_tdx_evidence(quote_bytes: &[u8]) -> TdxEvidence {
        TdxEvidence {
            quote: BASE64.encode(quote_bytes),
            cc_eventlog: None,
        }
    }

    /// Verify through the platform contract with the fixture collateral.
    async fn verify(evidence: &TdxEvidence, params: &TdxParams) -> Result<TdxResult> {
        crate::testing::evaluate::<Tdx>(evidence, params, crate::testing::intel()).await
    }

    #[tokio::test]
    async fn test_verify_evidence_v4_no_expected_report_data() {
        let evidence = make_tdx_evidence(V4_QUOTE);
        // v4 fixture has debug bit set, so allow_debug must be true
        let params = TdxParams {
            allow_debug: true,
            ..Default::default()
        };

        let r = verify(&evidence, &params).await.unwrap();
        assert!(r.report_data_match.is_none(), "no expected value → None");
        assert_eq!(r.crl_ok, Some(true), "collateral should be evaluated");
        assert!(r.tcb_status.is_some(), "tcb_status should be populated");
    }

    #[tokio::test]
    async fn test_verify_evidence_v4_matching_report_data() {
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V4_QUOTE);

        let params = TdxParams {
            report_data: Some(quote.body.report_data.to_vec()),
            allow_debug: true,
            ..Default::default()
        };

        let result = verify(&evidence, &params).await;
        assert!(
            result.is_ok(),
            "verify with matching report_data should succeed: {:?}",
            result.err()
        );
        assert_eq!(result.unwrap().report_data_match, Some(true));

        let result = verify(&evidence, &params).await;
        assert!(
            result.is_ok(),
            "verify with collateral + matching report_data should succeed: {:?}",
            result.err()
        );
        let r = result.unwrap();
        assert_eq!(r.report_data_match, Some(true));
        assert_eq!(r.crl_ok, Some(true));
    }

    #[tokio::test]
    async fn test_verify_evidence_v4_wrong_report_data_is_some_false() {
        let evidence = make_tdx_evidence(V4_QUOTE);

        let params = TdxParams {
            report_data: Some(vec![0xFF; 64]),
            allow_debug: true,
            ..Default::default()
        };
        let r = verify(&evidence, &params)
            .await
            .expect("a report_data mismatch is a value, not an error");
        assert_eq!(r.report_data_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_v5_matching_report_data() {
        let quote = parse_tdx_quote(V5_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V5_QUOTE);

        let params = TdxParams {
            report_data: Some(quote.body.report_data.to_vec()),
            ..Default::default()
        };

        let result = verify(&evidence, &params).await;
        assert!(
            result.is_ok(),
            "v5 verify with matching report_data should succeed: {:?}",
            result.err()
        );
        assert_eq!(result.unwrap().report_data_match, Some(true));

        // NOTE: v5 fixture's PCK TCB values predate the current Intel TCB
        // Info levels (CompSVN [1,1,...] < required [3,3,...]), so collateral
        // verification cannot find a matching SGX TCB level. Collateral
        // testing for the v5 code path is covered by the v4 tests above,
        // which share the same TCB Info and QE Identity grading.
    }

    #[tokio::test]
    async fn test_verify_evidence_v5_wrong_report_data_is_some_false() {
        let evidence = make_tdx_evidence(V5_QUOTE);

        let params = TdxParams {
            report_data: Some(vec![0x00; 64]),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert_eq!(r.report_data_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_report_data_too_large() {
        let evidence = make_tdx_evidence(V4_QUOTE);

        let params = TdxParams {
            report_data: Some(vec![0xAA; 65]),
            allow_debug: true,
            ..Default::default()
        };
        let result = verify(&evidence, &params).await;
        assert!(result.is_err(), "65-byte report_data should be rejected");
    }

    // expected_mrtd / expected_rtmrs tests

    #[tokio::test]
    async fn test_verify_evidence_no_expected_measurements_yields_none() {
        // Sanity: when the caller supplies no expected_* values, the result
        // fields are None — distinguishing "skipped" from "failed".
        let evidence = make_tdx_evidence(V4_QUOTE);
        let params = TdxParams {
            allow_debug: true,
            accepted_tcb_statuses: TdxTcbStatus::VALID.to_vec(),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert!(r.mrtd_match.is_none(), "no mrtd pin → None");
        assert_eq!(r.rtmr_match, [None; 4], "no rtmr pins → None");
        assert!(r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_matching_mrtd() {
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V4_QUOTE);
        let params = TdxParams {
            allow_debug: true,
            mrtd: Some(vec![quote.body.mr_td]),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert_eq!(r.mrtd_match, Some(true));
    }

    #[tokio::test]
    async fn test_verify_evidence_wrong_mrtd_is_some_false() {
        // Wrong MRTD must record Some(false) without failing verification.
        let evidence = make_tdx_evidence(V4_QUOTE);
        let params = TdxParams {
            allow_debug: true,
            mrtd: Some(vec![[0xAA; 48]]),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert_eq!(r.mrtd_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_partial_rtmr_check() {
        // Caller pins only rtmr0; the other rtmrN_match fields stay None.
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V4_QUOTE);
        let params = TdxParams {
            allow_debug: true,
            rtmr0: Some(vec![quote.body.rtmr_0]),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert_eq!(r.rtmr_match, [Some(true), None, None, None]);
    }

    #[tokio::test]
    async fn test_verify_evidence_init_data_match_and_mismatch() {
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V4_QUOTE);
        let verify_with = |init_data: Vec<u8>| {
            let params = TdxParams {
                allow_debug: true,
                init_data: Some(init_data),
                ..Default::default()
            };
            let evidence = evidence.clone();
            async move { verify(&evidence, &params).await }
        };

        let r = verify_with(quote.body.mr_config_id.to_vec()).await.unwrap();
        assert_eq!(r.init_data_match, Some(true));
        let mut wrong = quote.body.mr_config_id;
        wrong[0] ^= 0xFF;
        let r = verify_with(wrong.to_vec()).await.unwrap();
        assert_eq!(r.init_data_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_mixed_rtmr_match_and_mismatch() {
        let quote = parse_tdx_quote(V4_QUOTE).unwrap();
        let evidence = make_tdx_evidence(V4_QUOTE);
        let params = TdxParams {
            allow_debug: true,
            // rtmr0 matches, rtmr1 does not, rtmr2 is not asked, rtmr3 matches
            rtmr0: Some(vec![quote.body.rtmr_0]),
            rtmr1: Some(vec![[0xFF; 48]]),
            rtmr3: Some(vec![quote.body.rtmr_3]),
            ..Default::default()
        };
        let r = verify(&evidence, &params).await.unwrap();
        assert_eq!(r.rtmr_match, [Some(true), Some(false), None, Some(true)]);
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_tcb_status_outside_accepted_set_is_a_value() {
        let evidence = make_tdx_evidence(V4_QUOTE);
        let accepted = TdxParams {
            allow_debug: true,
            accepted_tcb_statuses: TdxTcbStatus::VALID.to_vec(),
            ..Default::default()
        };
        let r = verify(&evidence, &accepted).await.unwrap();
        let status = r
            .tcb_status
            .as_ref()
            .expect("collateral evaluated")
            .tcb_status;
        assert_eq!(r.tcb_status_accepted, Some(true));
        assert!(r.passed());

        let refused = TdxParams {
            accepted_tcb_statuses: TdxTcbStatus::VALID
                .into_iter()
                .filter(|s| *s != status)
                .collect(),
            ..accepted
        };
        let r = verify(&evidence, &refused).await.unwrap();
        assert_eq!(r.tcb_status_accepted, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn only_up_to_date_is_accepted_unless_listed() {
        let evidence = make_tdx_evidence(V4_QUOTE);
        let debug = |accepted_tcb_statuses| TdxParams {
            allow_debug: true,
            accepted_tcb_statuses,
            ..Default::default()
        };
        let r = verify(&evidence, &debug(vec![TdxTcbStatus::UpToDate]))
            .await
            .unwrap();
        let status = r.tcb_status.as_ref().unwrap().tcb_status;
        assert_ne!(status, TdxTcbStatus::UpToDate, "the fixture is behind");
        assert_eq!(
            TdxParams::default().accepted_tcb_statuses,
            [TdxTcbStatus::UpToDate]
        );
        assert_eq!(r.tcb_status_accepted, Some(false));
        let r = verify(&evidence, &debug(vec![TdxTcbStatus::UpToDate, status]))
            .await
            .unwrap();
        assert_eq!(r.tcb_status_accepted, Some(true));
    }

    #[tokio::test]
    async fn test_empty_accepted_tcb_statuses_is_invalid_params() {
        let params = TdxParams {
            accepted_tcb_statuses: vec![],
            allow_debug: true,
            ..Default::default()
        };
        let err = verify(&make_tdx_evidence(V4_QUOTE), &params)
            .await
            .expect_err("an empty accepted set cannot be satisfied");
        assert!(matches!(err, AttestationError::InvalidParams(_)));
    }

    #[tokio::test]
    async fn test_mrtd_allowlist() {
        let mrtd = parse_tdx_quote(V4_QUOTE).unwrap().body.mr_td;
        let evidence = make_tdx_evidence(V4_QUOTE);
        let verify_with = |allowed: Vec<[u8; 48]>| {
            let params = TdxParams {
                allow_debug: true,
                mrtd: Some(allowed),
                ..Default::default()
            };
            let evidence = evidence.clone();
            async move { verify(&evidence, &params).await }
        };

        let r = verify_with(vec![[0xAA; 48], mrtd]).await.unwrap();
        assert_eq!(r.mrtd_match, Some(true));
        let r = verify_with(vec![[0xAA; 48], [0xBB; 48]]).await.unwrap();
        assert_eq!(r.mrtd_match, Some(false));
        let err = verify_with(vec![]).await.unwrap_err();
        assert!(matches!(err, AttestationError::InvalidParams(_)));
    }
}
