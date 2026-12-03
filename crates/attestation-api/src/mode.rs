//! How the service verifies, chosen once at startup: stock, with collateral
//! from the vendors, or site, against one generation loaded at startup. This
//! is the only module that tells the two apart.

use std::sync::Arc;

use attestation::{PlatformType, Verifier};

use crate::api::health::ModeHealth;
use crate::api::verify::{Verification, VerifyResponse};
use crate::error::ApiError;
use crate::site::Site;
use crate::AppState;

#[derive(Clone)]
pub enum Mode {
    Stock(Arc<Verifier>),
    Site(Arc<Site>),
}

impl Mode {
    /// The platform this guest attests as, detected once per process.
    #[cfg(target_os = "linux")]
    pub fn detect_platform(&self) -> Result<PlatformType, ApiError> {
        match self {
            Mode::Stock(_) => crate::api::detect_platform(),
            Mode::Site(site) => site.detect_platform(),
        }
    }

    /// Pieces of collateral kept between requests.
    pub(crate) fn held_collateral(&self) -> u64 {
        match self {
            Mode::Stock(verifier) => verifier.context().store().count(),
            Mode::Site(site) => site.held_objects(),
        }
    }

    pub(crate) fn health(&self) -> ModeHealth {
        match self {
            Mode::Stock(_) => ModeHealth::Stock,
            Mode::Site(site) => ModeHealth::Site {
                generation: site.digest().to_owned(),
            },
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn admit_attest(&self, platform: PlatformType) -> Result<(), ApiError> {
        match self {
            Mode::Stock(_) => Ok(()),
            Mode::Site(site) => Ok(site.admit_platform(platform)?),
        }
    }

    /// `evidence`, with collateral attached where this mode attaches it.
    #[cfg(target_os = "linux")]
    pub(crate) async fn attach_collateral(&self, evidence: Vec<u8>, report_data: &[u8]) -> Vec<u8> {
        match self {
            Mode::Stock(verifier) => {
                crate::api::attest::with_collateral(verifier, evidence, report_data).await
            }
            Mode::Site(_) => evidence,
        }
    }

    pub(crate) fn admit_verify(&self, request: &Verification) -> Result<(), ApiError> {
        match self {
            Mode::Stock(_) => Ok(()),
            Mode::Site(site) => site.admit_verify(request),
        }
    }

    pub(crate) async fn verify(
        &self,
        state: &AppState,
        request: Verification,
    ) -> Result<VerifyResponse, ApiError> {
        match self {
            Mode::Stock(verifier) => {
                crate::api::verify::with_vendor_collateral(state, verifier, request).await
            }
            Mode::Site(site) => site.clone().verify(&state.admission, request).await,
        }
    }
}
