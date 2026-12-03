//! A site generation's Intel objects: the four TDX collateral objects for one
//! platform.

use std::collections::HashSet;

use anyhow::{ensure, Context as _};
use attestation::collateral::{Collateral, Fmspc, PckCa, PckCrl, QeIdentity, RootCrl, TcbInfo};
use attestation::HeldResponse;

const INTEL_KINDS: usize = 4;

#[derive(Clone, Copy)]
pub(super) enum IntelKind {
    TcbInfo(Fmspc),
    QeIdentity,
    PckCrl(PckCa),
    RootCrl,
}

impl IntelKind {
    /// Intel's signed objects carry the chain Intel PCS sent; the Root CA CRL
    /// carries none.
    pub(super) fn issuer_chain_is_valid(self, chain: Option<&str>) -> bool {
        match self {
            IntelKind::TcbInfo(_) | IntelKind::QeIdentity | IntelKind::PckCrl(_) => {
                chain.is_some_and(|chain| !chain.is_empty())
            }
            IntelKind::RootCrl => chain.is_none(),
        }
    }
}

/// The Intel kind `url` names and the URL the store holds it under, which
/// omits `&encoding=der`.
pub(super) fn classify(url: &str) -> Option<(IntelKind, String)> {
    if let Some((_, id)) = url.rsplit_once("?fmspc=") {
        let id = hex::decode(id).ok()?.try_into().ok()?;
        let expected = TcbInfo::url(&id);
        return (url == expected).then_some((IntelKind::TcbInfo(id), expected));
    }
    if url == QeIdentity::url(&()) {
        return Some((IntelKind::QeIdentity, url.to_string()));
    }
    for ca in [PckCa::Platform, PckCa::Processor] {
        let expected = PckCrl::url(&ca);
        if url.strip_suffix("&encoding=der") == Some(&expected) {
            return Some((IntelKind::PckCrl(ca), expected));
        }
    }
    (url == RootCrl::url(&())).then(|| (IntelKind::RootCrl, url.to_string()))
}

/// Intel's four objects, and the platform they are for.
pub(super) struct IntelObjects {
    pub(super) fmspc: Fmspc,
    pub(super) ca: PckCa,
    pub(super) objects: Vec<HeldResponse>,
}

impl IntelObjects {
    /// Each of Intel's four kinds of object exactly once.
    pub(super) fn new(objects: Vec<(IntelKind, HeldResponse)>) -> anyhow::Result<Self> {
        let mut kinds = HashSet::new();
        let (mut fmspc, mut ca) = (None, None);
        for (kind, _) in &objects {
            ensure!(
                kinds.insert(std::mem::discriminant(kind)),
                "duplicate Intel object"
            );
            match *kind {
                IntelKind::TcbInfo(id) => fmspc = Some(id),
                IntelKind::PckCrl(issuer) => ca = Some(issuer),
                IntelKind::QeIdentity | IntelKind::RootCrl => {}
            }
        }
        ensure!(kinds.len() == INTEL_KINDS, "missing Intel object");
        Ok(Self {
            fmspc: fmspc.context("missing TCB Info")?,
            ca: ca.context("missing PCK CRL")?,
            objects: objects.into_iter().map(|(_, response)| response).collect(),
        })
    }

    /// Intel's four objects, their signers and CRLs, at the preparation time.
    pub(super) async fn check(&self, prepared_at: i64) -> attestation::Result<()> {
        attestation::check_selected_tdx_collateral(
            self.fmspc,
            self.ca,
            self.objects.clone(),
            prepared_at,
        )
        .await
    }
}
