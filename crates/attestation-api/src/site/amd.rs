//! A site generation's AMD objects: the enrolled VCEKs and each enrolled
//! family's VCEK CRL.

use std::collections::HashSet;

use anyhow::ensure;
use attestation::platforms::snp::site::{vcek_crl_family, vcek_identity, SITE_FAMILIES};
use attestation::{HeldResponse, ProcessorGeneration, SnpSiteFloors};

#[derive(Clone, Copy)]
pub(super) enum AmdKind {
    Vcek(ProcessorGeneration),
    Crl(ProcessorGeneration),
}

impl AmdKind {
    fn vcek_family(&self) -> Option<ProcessorGeneration> {
        match *self {
            AmdKind::Vcek(family) => Some(family),
            AmdKind::Crl(_) => None,
        }
    }

    fn crl_family(&self) -> Option<ProcessorGeneration> {
        match *self {
            AmdKind::Crl(family) => Some(family),
            AmdKind::Vcek(_) => None,
        }
    }
}

/// The kind of AMD object `url` names, if it is the canonical URL of a site
/// family's VCEK or VCEK CRL.
pub(super) fn classify(url: &str) -> Option<AmdKind> {
    if let Some((family, ..)) = vcek_identity(url) {
        return Some(AmdKind::Vcek(family));
    }
    vcek_crl_family(url).map(AmdKind::Crl)
}

pub(super) struct AmdObjects {
    pub(super) floors: SnpSiteFloors,
    pub(super) objects: Vec<HeldResponse>,
}

impl AmdObjects {
    /// Each object once, and for each family either a VCEK, its CRL and its
    /// floor in `floors`, or none of them.
    pub(super) fn new(
        objects: Vec<(AmdKind, HeldResponse)>,
        floors: SnpSiteFloors,
    ) -> anyhow::Result<Self> {
        let mut urls = HashSet::new();
        for (_, (url, ..)) in &objects {
            ensure!(urls.insert(url.as_str()), "duplicate AMD object {url}");
        }
        for family in SITE_FAMILIES {
            let has = |wanted: fn(&AmdKind) -> Option<ProcessorGeneration>| {
                objects.iter().any(|(kind, _)| wanted(kind) == Some(family))
            };
            let enrolled = has(AmdKind::vcek_family);
            let has_crl = has(AmdKind::crl_family);
            let has_floor = floors.for_family(family).is_some();
            if enrolled {
                ensure!(has_crl, "missing the {family:?} VCEK CRL");
                ensure!(has_floor, "missing the {family:?} snp_min_tcb");
            } else {
                ensure!(!has_crl, "a {family:?} VCEK CRL without a {family:?} VCEK");
                ensure!(
                    !has_floor,
                    "a {family:?} snp_min_tcb without a {family:?} VCEK"
                );
            }
        }
        let objects = objects.into_iter().map(|(_, response)| response).collect();
        Ok(Self { floors, objects })
    }

    /// Every VCEK and CRL, their signers, and the VCEKs' floors, at the
    /// preparation time.
    pub(super) fn check(&self, prepared_at: i64) -> attestation::Result<()> {
        attestation::check_selected_snp_collateral(&self.objects, &self.floors, prepared_at)
    }
}
