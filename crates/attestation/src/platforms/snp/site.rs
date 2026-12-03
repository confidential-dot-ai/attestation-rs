//! A site's SEV-SNP profile: the processor families it enrolls, the canonical
//! URL of each enrolled object, and the operator's firmware floor per family.

use serde::{Deserialize, Deserializer};

use crate::collateral::{AmdCrl, AmdKey, Collateral, Vcek};
use crate::types::{ProcessorGeneration, SnpTcb};

/// The processor families a site may enroll.
pub const SITE_FAMILIES: [ProcessorGeneration; 2] =
    [ProcessorGeneration::Milan, ProcessorGeneration::Genoa];

/// A VCEK's identity: family, CHIP_ID and the reported TCB it signs for.
pub type VcekId = <Vcek as Collateral>::Id;

/// The identity of the enrolled VCEK at `url`, if `url` is exactly
/// [`Vcek::url`] of a Milan or Genoa identity.
pub fn vcek_identity(url: &str) -> Option<VcekId> {
    let (family, rest) = url
        .strip_prefix("https://kdsintf.amd.com/vcek/v1/")?
        .split_once('/')?;
    let family = site_family(family)?;
    let (chip_id, query) = rest.split_once('?')?;
    let chip_id = hex::decode(chip_id).ok()?.try_into().ok()?;
    let id = (family, chip_id, reported_tcb(query)?);
    (Vcek::url(&id) == url).then_some(id)
}

/// The family of the VCEK CRL at `url`, if `url` is exactly [`AmdCrl::url`]
/// of a Milan or Genoa VCEK CRL.
pub fn vcek_crl_family(url: &str) -> Option<ProcessorGeneration> {
    SITE_FAMILIES
        .into_iter()
        .find(|&family| AmdCrl::url(&(family, AmdKey::Vcek)) == url)
}

fn site_family(name: &str) -> Option<ProcessorGeneration> {
    SITE_FAMILIES
        .into_iter()
        .find(|family| family.product_name() == name)
}

/// The TCB a VCEK URL's query names: the four components, by name, in KDS
/// order. Other spellings fail the canonical comparison in [`vcek_identity`].
fn reported_tcb(query: &str) -> Option<SnpTcb> {
    let components: Vec<(&str, &str)> = query
        .split('&')
        .map(|pair| pair.split_once('='))
        .collect::<Option<_>>()?;
    let [("blSPL", bootloader), ("teeSPL", tee), ("snpSPL", snp), ("ucodeSPL", microcode)] =
        components[..]
    else {
        return None;
    };
    Some(SnpTcb {
        bootloader: bootloader.parse().ok()?,
        tee: tee.parse().ok()?,
        snp: snp.parse().ok()?,
        microcode: microcode.parse().ok()?,
        fmc: None,
    })
}

/// The operator's minimum TCB for each enrolled family (`snp_min_tcb` in a
/// site generation): each of the four components of every reported,
/// committed and launch TCB must be at least its family's minimum.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "FloorsFile")]
pub struct SnpSiteFloors {
    milan: Option<SnpTcb>,
    genoa: Option<SnpTcb>,
}

impl SnpSiteFloors {
    /// The minimum TCB for `family`, if the site enrolls it.
    pub fn for_family(&self, family: ProcessorGeneration) -> Option<SnpTcb> {
        match family {
            ProcessorGeneration::Milan => self.milan,
            ProcessorGeneration::Genoa => self.genoa,
            ProcessorGeneration::Turin => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FloorsFile {
    #[serde(rename = "Milan", default, deserialize_with = "present")]
    milan: Option<FamilyMinimum>,
    #[serde(rename = "Genoa", default, deserialize_with = "present")]
    genoa: Option<FamilyMinimum>,
}

/// A family's key is either absent or holds a minimum, never `null`.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<FamilyMinimum>, D::Error> {
    FamilyMinimum::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FamilyMinimum {
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
}

impl FamilyMinimum {
    fn tcb(&self) -> SnpTcb {
        SnpTcb {
            bootloader: self.bootloader,
            tee: self.tee,
            snp: self.snp,
            microcode: self.microcode,
            fmc: None,
        }
    }

    fn is_all_zero(&self) -> bool {
        self.bootloader == 0 && self.tee == 0 && self.snp == 0 && self.microcode == 0
    }
}

impl TryFrom<FloorsFile> for SnpSiteFloors {
    type Error = String;

    fn try_from(file: FloorsFile) -> Result<Self, String> {
        if file.milan.is_none() && file.genoa.is_none() {
            return Err("snp_min_tcb names no family".into());
        }
        if [&file.milan, &file.genoa]
            .into_iter()
            .flatten()
            .any(FamilyMinimum::is_all_zero)
        {
            return Err("an all-zero minimum TCB".into());
        }
        Ok(Self {
            milan: file.milan.as_ref().map(FamilyMinimum::tcb),
            genoa: file.genoa.as_ref().map(FamilyMinimum::tcb),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const GENOA_CHIP: &str = "b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0\
                              d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce";
    const TCB: SnpTcb = SnpTcb {
        bootloader: 10,
        tee: 0,
        snp: 27,
        microcode: 28,
        fmc: None,
    };

    fn vcek_url(family: &str, chip_id: &str, query: &str) -> String {
        format!("https://kdsintf.amd.com/vcek/v1/{family}/{chip_id}?{query}")
    }

    const QUERY: &str = "blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=28";

    #[test]
    fn a_canonical_vcek_url_names_its_identity() {
        let id = vcek_identity(&vcek_url("Genoa", GENOA_CHIP, QUERY)).unwrap();
        assert_eq!(id.0, ProcessorGeneration::Genoa);
        assert_eq!(hex::encode(id.1), GENOA_CHIP);
        assert_eq!(id.2, TCB);
        let milan = vcek_url(
            "Milan",
            &"ab".repeat(64),
            "blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115",
        );
        let (family, _, tcb) = vcek_identity(&milan).unwrap();
        assert_eq!(family, ProcessorGeneration::Milan);
        assert_eq!(tcb.microcode, 115);
    }

    #[test]
    fn any_other_vcek_url_spelling_names_nothing() {
        let turin_query = format!("{QUERY}&fmcSPL=01");
        let refused = [
            vcek_url("Genoa", &GENOA_CHIP.to_uppercase(), QUERY),
            vcek_url("genoa", GENOA_CHIP, QUERY),
            vcek_url("Turin", &GENOA_CHIP[..16], &turin_query),
            vcek_url("Turin", GENOA_CHIP, QUERY),
            vcek_url("Genoa", &GENOA_CHIP[..16], QUERY),
            vcek_url("Genoa", &GENOA_CHIP[..126], QUERY),
            vcek_url(
                "Genoa",
                GENOA_CHIP,
                "blSPL=10&teeSPL=0&snpSPL=27&ucodeSPL=28",
            ),
            vcek_url(
                "Genoa",
                GENOA_CHIP,
                "blSPL=010&teeSPL=00&snpSPL=27&ucodeSPL=28",
            ),
            vcek_url(
                "Genoa",
                GENOA_CHIP,
                "blSPL=+10&teeSPL=00&snpSPL=27&ucodeSPL=28",
            ),
            vcek_url(
                "Genoa",
                GENOA_CHIP,
                "teeSPL=00&blSPL=10&snpSPL=27&ucodeSPL=28",
            ),
            vcek_url("Genoa", GENOA_CHIP, "blSPL=10&teeSPL=00&snpSPL=27"),
            vcek_url(
                "Genoa",
                GENOA_CHIP,
                "blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=256",
            ),
            vcek_url("Genoa", GENOA_CHIP, &format!("{QUERY}&fmcSPL=00")),
            vcek_url("Genoa", GENOA_CHIP, &format!("{QUERY}&")),
            vcek_url("Genoa", GENOA_CHIP, &format!("{QUERY}#")),
            vcek_url("Genoa", GENOA_CHIP, "").replace('?', ""),
            vcek_url("Genoa", GENOA_CHIP, QUERY).replace("https", "http"),
            vcek_url("Genoa", GENOA_CHIP, QUERY).replace("/vcek/", "/vlek/"),
        ];
        for (case, url) in refused.iter().enumerate() {
            assert_eq!(vcek_identity(url), None, "case {case}: {url}");
        }
    }

    #[test]
    fn only_milan_and_genoa_vcek_crls_are_named() {
        let crl =
            |family: &str, key: &str| format!("https://kdsintf.amd.com/{key}/v1/{family}/crl");
        assert_eq!(
            vcek_crl_family(&crl("Milan", "vcek")),
            Some(ProcessorGeneration::Milan)
        );
        assert_eq!(
            vcek_crl_family(&crl("Genoa", "vcek")),
            Some(ProcessorGeneration::Genoa)
        );
        assert_eq!(vcek_crl_family(&crl("Turin", "vcek")), None);
        assert_eq!(vcek_crl_family(&crl("Genoa", "vlek")), None);
        assert_eq!(vcek_crl_family(&format!("{}/", crl("Genoa", "vcek"))), None);
    }

    fn floors(text: &str) -> Result<SnpSiteFloors, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    #[test]
    fn floors_hold_one_complete_minimum_per_enrolled_family() {
        let both = json!({
            "Milan": {"bootloader": 3, "tee": 0, "snp": 8, "microcode": 115},
            "Genoa": {"bootloader": 10, "tee": 0, "snp": 27, "microcode": 28},
        });
        let both = floors(&both.to_string()).unwrap();
        assert_eq!(both.for_family(ProcessorGeneration::Genoa), Some(TCB));
        assert_eq!(
            both.for_family(ProcessorGeneration::Milan)
                .map(|t| t.microcode),
            Some(115)
        );
        assert_eq!(both.for_family(ProcessorGeneration::Turin), None);
        let genoa = floors(r#"{"Genoa": {"bootloader": 0, "tee": 0, "snp": 0, "microcode": 1}}"#);
        let genoa = genoa.unwrap();
        assert_eq!(genoa.for_family(ProcessorGeneration::Milan), None);
    }

    #[test]
    fn malformed_floors_are_refused() {
        let genoa = |minimum: &str| format!(r#"{{"Genoa": {minimum}}}"#);
        let refused = [
            ("{}".to_string(), "names no family"),
            (
                genoa(r#"{"bootloader": 0, "tee": 0, "snp": 0, "microcode": 0}"#),
                "all-zero",
            ),
            ("null".to_string(), "invalid type"),
            (genoa("null"), "invalid type"),
            (
                genoa(r#"{"bootloader": 10, "tee": 0, "snp": 27}"#),
                "missing field `microcode`",
            ),
            (
                genoa(r#"{"bootloader": 10, "tee": 0, "snp": 27, "microcode": 28, "fmc": 1}"#),
                "unknown field `fmc`",
            ),
            (
                genoa(r#"{"bootloader": 10, "tee": 0, "tee": 1, "snp": 27, "microcode": 28}"#),
                "duplicate field `tee`",
            ),
            (
                genoa(r#"{"bootloader": 256, "tee": 0, "snp": 27, "microcode": 28}"#),
                "invalid value",
            ),
            (
                genoa(r#"{"bootloader": -1, "tee": 0, "snp": 27, "microcode": 28}"#),
                "invalid value",
            ),
            (
                genoa(r#"{"bootloader": 1.0, "tee": 0, "snp": 27, "microcode": 28}"#),
                "invalid type",
            ),
            (
                genoa(r#"{"bootloader": "10", "tee": 0, "snp": 27, "microcode": 28}"#),
                "invalid type",
            ),
            (
                r#"{"Turin": {"bootloader": 1, "tee": 0, "snp": 1, "microcode": 1}}"#.to_string(),
                "unknown field `Turin`",
            ),
            (
                r#"{"genoa": {"bootloader": 1, "tee": 0, "snp": 1, "microcode": 1}}"#.to_string(),
                "unknown field `genoa`",
            ),
            (
                format!(
                    r#"{{"Genoa": {m}, "Genoa": {m}}}"#,
                    m = r#"{"bootloader": 1, "tee": 0, "snp": 1, "microcode": 1}"#
                ),
                "duplicate field `Genoa`",
            ),
        ];
        for (case, (text, reason)) in refused.iter().enumerate() {
            let error = floors(text).unwrap_err();
            assert!(error.contains(reason), "case {case}: {error}");
        }
    }
}
