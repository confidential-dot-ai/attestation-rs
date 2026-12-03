//! A site's SEV-SNP profile: the processor families it enrolls, the canonical
//! URL of each enrolled object, and the operator's firmware floor per family.

use serde::{Deserialize, Deserializer};

use super::verify::{min_tcb_met, vek_revoked};
use crate::collateral::{AmdCrl, AmdKey, Collateral, Vcek, VersionFloors};
use crate::context::HeldResponse;
use crate::error::{AttestationError, Result};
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
    let (chip_id_hex, query) = rest.split_once('?')?;
    let mut chip_id = [0; 64];
    hex::decode_to_slice(chip_id_hex, &mut chip_id).ok()?;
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

/// Check a site generation's AMD objects at its preparation time
/// `prepared_at`, without a report. Each VCEK is AMD's for the family, chip
/// and reported TCB its URL names, valid at `prepared_at`, and at or above
/// its family's minimum in `floors`. Each VCEK CRL is signed by its family's
/// bundled ARK, current at `prepared_at` without grace, at or above its
/// shipped version floor, and does not revoke the ASK of an enrolled VCEK.
/// There is at least one VCEK and at most one CRL per family.
pub fn check_selected_snp_collateral(
    objects: &[HeldResponse],
    floors: &SnpSiteFloors,
    prepared_at: i64,
) -> Result<()> {
    refuse_foreign_objects(objects)?;
    let vceks = enrolled_vceks(objects, floors, prepared_at)?;
    let crls = family_crls(objects, prepared_at)?;
    refuse_revoked_issuers(&vceks, &crls)
}

/// Every object is a site family's VCEK or VCEK CRL.
fn refuse_foreign_objects(objects: &[HeldResponse]) -> Result<()> {
    let is_site_object = |url: &str| vcek_identity(url).is_some() || vcek_crl_family(url).is_some();
    match objects.iter().find(|(url, ..)| !is_site_object(url)) {
        Some((url, ..)) => Err(refused(format!("{url} is not a site's AMD object"))),
        None => Ok(()),
    }
}

/// The VCEK objects, each verified by [`enrolled_vcek`], with their
/// families. There is at least one.
fn enrolled_vceks(
    objects: &[HeldResponse],
    floors: &SnpSiteFloors,
    prepared_at: i64,
) -> Result<Vec<(ProcessorGeneration, Vcek)>> {
    let vceks = objects
        .iter()
        .filter_map(|(url, body, _)| Some((vcek_identity(url)?, body)))
        .map(|(id, body)| Ok((id.0, enrolled_vcek(body, &id, floors, prepared_at)?)))
        .collect::<Result<Vec<_>>>()?;
    if vceks.is_empty() {
        return Err(refused("no enrolled VCEK".into()));
    }
    Ok(vceks)
}

/// The VCEK CRL objects, each verified by [`family_crl`]. There is at
/// most one per family.
fn family_crls(objects: &[HeldResponse], prepared_at: i64) -> Result<Vec<AmdCrl>> {
    let mut crls: Vec<AmdCrl> = Vec::new();
    for (url, body, _) in objects {
        let Some(family) = vcek_crl_family(url) else {
            continue;
        };
        if crls.iter().any(|crl| crl.generation == family) {
            return Err(refused(format!("a second {family:?} VCEK CRL")));
        }
        crls.push(family_crl(body, family, prepared_at)?);
    }
    Ok(crls)
}

/// Each VCEK's family has a CRL, and it does not revoke the VCEK's ASK.
fn refuse_revoked_issuers(vceks: &[(ProcessorGeneration, Vcek)], crls: &[AmdCrl]) -> Result<()> {
    for (family, vcek) in vceks {
        let crl = crls
            .iter()
            .find(|crl| crl.generation == *family)
            .ok_or_else(|| refused(format!("no {family:?} VCEK CRL")))?;
        refuse_revoked_issuer(vcek, crl)?;
    }
    Ok(())
}

/// The VCEK `der`, verified as AMD's for `id`, valid at `prepared_at`, and
/// for a reported TCB at or above its family's minimum.
fn enrolled_vcek(
    der: &[u8],
    id: &VcekId,
    floors: &SnpSiteFloors,
    prepared_at: i64,
) -> Result<Vcek> {
    let name = Vcek::name(id);
    let vcek = Vcek::verify(der, None, id).map_err(|e| refused(format!("{name}: {e}")))?;
    if prepared_at < vcek.not_before || vcek.not_after < prepared_at {
        return Err(refused(format!(
            "{name} is outside its validity at the preparation time"
        )));
    }
    let (family, _, reported_tcb) = id;
    let minimum = floors
        .for_family(*family)
        .ok_or_else(|| refused(format!("snp_min_tcb has no {family:?} minimum")))?;
    if !min_tcb_met(reported_tcb, &minimum) {
        return Err(refused(format!("{name} is below its family's snp_min_tcb")));
    }
    Ok(vcek)
}

/// The VCEK CRL `der` of `family`, verified as signed by its ARK, and
/// current and at or above its version floor at `prepared_at`.
fn family_crl(der: &[u8], family: ProcessorGeneration, prepared_at: i64) -> Result<AmdCrl> {
    let id = (family, AmdKey::Vcek);
    let crl = AmdCrl::verify(der, None, &id)
        .map_err(|e| refused(format!("{}: {e}", AmdCrl::name(&id))))?;
    check_crl_current(&crl, prepared_at)?;
    Ok(crl)
}

/// From thisUpdate through nextUpdate inclusive, and with a CRL Number at
/// or above the shipped floor.
fn check_crl_current(crl: &AmdCrl, prepared_at: i64) -> Result<()> {
    let id = (crl.generation, crl.key);
    let name = AmdCrl::name(&id);
    if prepared_at < crl.this_update || crl.next_update < prepared_at {
        return Err(refused(format!(
            "{name} is outside its validity at the preparation time"
        )));
    }
    let floor = AmdCrl::floor(&id, &VersionFloors::default());
    let meets_floor = match (crl.number, floor) {
        (Some(number), Some(floor)) => number >= floor,
        (None, Some(_)) => false,
        (_, None) => true,
    };
    if !meets_floor {
        return Err(refused(format!("{name} is below its version floor")));
    }
    Ok(())
}

fn refuse_revoked_issuer(vcek: &Vcek, crl: &AmdCrl) -> Result<()> {
    if vek_revoked(&vcek.der, crl, crl.generation)? {
        return Err(refused(format!(
            "the {:?} VCEK CRL revokes the ASK of an enrolled VCEK",
            crl.generation
        )));
    }
    Ok(())
}

fn refused(reason: String) -> AttestationError {
    AttestationError::CertChainError(reason)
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
fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<FamilyMinimum>, D::Error> {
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

    fn try_from(file: FloorsFile) -> std::result::Result<Self, String> {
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
            vcek_url("Genoa", &GENOA_CHIP[..127], QUERY),
            vcek_url("Genoa", &format!("{GENOA_CHIP}00"), QUERY),
            vcek_url("Genoa", &GENOA_CHIP.replacen('b', "g", 1), QUERY),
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

    fn floors(text: &str) -> std::result::Result<SnpSiteFloors, String> {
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

    mod startup {
        use super::*;
        use crate::testing;

        const VCEK: &str = "2026-10-14/amd_vcek_genoa.der";
        /// The Genoa VCEK's notBefore, 2026-10-13T23:11:15Z.
        const VCEK_NOT_BEFORE: i64 = 1_791_933_075;
        /// The AMD CRLs' nextUpdate, 2026-11-09T01:00:00Z.
        const CRL_NEXT_UPDATE: i64 = 1_794_186_000;

        fn genoa_chip() -> [u8; 64] {
            hex::decode(GENOA_CHIP).unwrap().try_into().unwrap()
        }

        fn vcek_at(family: ProcessorGeneration, chip_id: [u8; 64], tcb: SnpTcb) -> HeldResponse {
            let (body, _) = testing::raw(VCEK, None);
            (Vcek::url(&(family, chip_id, tcb)), body, None)
        }

        fn genoa_objects() -> Vec<HeldResponse> {
            vec![
                vcek_at(ProcessorGeneration::Genoa, genoa_chip(), TCB),
                testing::amd_crl(ProcessorGeneration::Genoa),
            ]
        }

        fn genoa_floor(tcb: SnpTcb) -> SnpSiteFloors {
            let SnpTcb {
                bootloader,
                tee,
                snp,
                microcode,
                ..
            } = tcb;
            let minimum =
                json!({"bootloader": bootloader, "tee": tee, "snp": snp, "microcode": microcode});
            serde_json::from_value(json!({ "Genoa": minimum })).unwrap()
        }

        fn check(objects: &[HeldResponse], floors: &SnpSiteFloors, at: i64) -> Result<()> {
            check_selected_snp_collateral(objects, floors, at)
        }

        fn refusal(objects: &[HeldResponse], floors: &SnpSiteFloors, at: i64) -> String {
            check(objects, floors, at).unwrap_err().to_string()
        }

        #[test]
        fn a_genuine_generation_passes_at_its_floor() {
            check(&genoa_objects(), &genoa_floor(TCB), testing::NOW).unwrap();
        }

        #[test]
        fn a_vcek_below_its_family_minimum_is_refused() {
            let raised: [fn(&mut SnpTcb); 4] = [
                |t| t.bootloader += 1,
                |t| t.tee += 1,
                |t| t.snp += 1,
                |t| t.microcode += 1,
            ];
            for (case, raise) in raised.iter().enumerate() {
                let mut floor = TCB;
                raise(&mut floor);
                let refused = refusal(&genoa_objects(), &genoa_floor(floor), testing::NOW);
                assert!(
                    refused.contains("below its family's snp_min_tcb"),
                    "case {case}: {refused}"
                );
            }
            let milan: SnpSiteFloors = serde_json::from_value(
                json!({"Milan": {"bootloader": 1, "tee": 0, "snp": 1, "microcode": 1}}),
            )
            .unwrap();
            let refused = refusal(&genoa_objects(), &milan, testing::NOW);
            assert!(refused.contains("no Genoa minimum"), "{refused}");
        }

        #[test]
        fn a_vcek_under_another_identity_is_refused() {
            let floors = genoa_floor(SnpTcb { snp: 26, ..TCB });
            let crl = testing::amd_crl(ProcessorGeneration::Genoa);
            let elsewhere = [
                vcek_at(ProcessorGeneration::Genoa, [0xab; 64], TCB),
                vcek_at(
                    ProcessorGeneration::Genoa,
                    genoa_chip(),
                    SnpTcb { snp: 26, ..TCB },
                ),
            ];
            for (case, vcek) in elsewhere.into_iter().enumerate() {
                assert!(
                    check(&[vcek, crl.clone()], &floors, testing::NOW).is_err(),
                    "case {case}"
                );
            }
        }

        #[test]
        fn a_body_that_is_not_its_urls_object_is_refused() {
            let floors = genoa_floor(TCB);
            let [vcek, crl] = <[HeldResponse; 2]>::try_from(genoa_objects()).unwrap();
            let swapped = [
                (vcek.0.clone(), crl.1.clone(), None),
                (crl.0.clone(), vcek.1.clone(), None),
            ];
            assert!(check(&swapped, &floors, testing::NOW).is_err());
            let milan_crl = testing::amd_crl(ProcessorGeneration::Milan).1;
            let other_family = [vcek.clone(), (crl.0.clone(), milan_crl, None)];
            assert!(check(&other_family, &floors, testing::NOW).is_err());
            for flipped in [0, 1] {
                let mut objects = genoa_objects();
                *objects[flipped].1.last_mut().unwrap() ^= 1;
                assert!(
                    check(&objects, &floors, testing::NOW).is_err(),
                    "object {flipped}"
                );
            }
            let unexpected = [
                vcek,
                crl,
                (
                    "https://kdsintf.amd.com/vlek/v1/Genoa/crl".into(),
                    vec![1],
                    None,
                ),
            ];
            let refused = refusal(&unexpected, &floors, testing::NOW);
            assert!(refused.contains("is not a site's AMD object"), "{refused}");
        }

        #[test]
        fn each_vcek_needs_one_crl_of_its_family() {
            let refused = refusal(&genoa_objects()[..1], &genoa_floor(TCB), testing::NOW);
            assert!(refused.contains("no Genoa VCEK CRL"), "{refused}");
            let crl = genoa_objects()[1].clone();
            let refused = refusal(std::slice::from_ref(&crl), &genoa_floor(TCB), testing::NOW);
            assert!(refused.contains("no enrolled VCEK"), "{refused}");
            let twice = [genoa_objects(), vec![crl]].concat();
            let refused = refusal(&twice, &genoa_floor(TCB), testing::NOW);
            assert!(refused.contains("a second Genoa VCEK CRL"), "{refused}");
        }

        #[test]
        fn only_vceks_and_vcek_crls_of_site_families_are_site_objects() {
            refuse_foreign_objects(&genoa_objects()).unwrap();
            let vlek_crl = (
                "https://kdsintf.amd.com/vlek/v1/Genoa/crl".into(),
                vec![1],
                None,
            );
            let refused =
                refuse_foreign_objects(&[genoa_objects(), vec![vlek_crl]].concat()).unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("vlek/v1/Genoa/crl is not a site's AMD object"),
                "{refused}"
            );
        }

        #[test]
        fn vceks_and_crls_are_verified_apart_then_paired_by_family() {
            let (objects, floors) = (genoa_objects(), genoa_floor(TCB));
            let vceks = enrolled_vceks(&objects, &floors, testing::NOW).unwrap();
            let families: Vec<_> = vceks.iter().map(|(family, _)| *family).collect();
            assert_eq!(families, [ProcessorGeneration::Genoa]);
            let crls = family_crls(&objects, testing::NOW).unwrap();
            let families: Vec<_> = crls.iter().map(|crl| crl.generation).collect();
            assert_eq!(families, [ProcessorGeneration::Genoa]);
            refuse_revoked_issuers(&vceks, &crls).unwrap();

            let refused = refuse_revoked_issuers(&vceks, &[]).unwrap_err();
            assert!(
                refused.to_string().contains("no Genoa VCEK CRL"),
                "{refused}"
            );
            assert!(family_crls(&objects[..1], testing::NOW).unwrap().is_empty());
            let refused = enrolled_vceks(&objects[1..], &floors, testing::NOW).unwrap_err();
            assert!(
                refused.to_string().contains("no enrolled VCEK"),
                "{refused}"
            );
            let twice = [objects.clone(), vec![objects[1].clone()]].concat();
            let refused = family_crls(&twice, testing::NOW).unwrap_err();
            assert!(
                refused.to_string().contains("a second Genoa VCEK CRL"),
                "{refused}"
            );
        }

        #[test]
        fn the_generation_is_judged_at_its_preparation_time_without_grace() {
            let (objects, floors) = (genoa_objects(), genoa_floor(TCB));
            check(&objects, &floors, VCEK_NOT_BEFORE).unwrap();
            check(&objects, &floors, CRL_NEXT_UPDATE).unwrap();
            let refused = refusal(&objects, &floors, VCEK_NOT_BEFORE - 1);
            assert!(refused.contains("vcek genoa"), "{refused}");
            for late in [
                CRL_NEXT_UPDATE + 1,
                CRL_NEXT_UPDATE + crate::collateral::GRACE - 1,
            ] {
                let refused = refusal(&objects, &floors, late);
                assert!(
                    refused.contains("amd-crl genoa is outside its validity"),
                    "{refused}"
                );
            }
        }

        fn genoa_crl(this_update: i64, next_update: i64, number: Option<u64>) -> AmdCrl {
            AmdCrl {
                der: Vec::new(),
                generation: ProcessorGeneration::Genoa,
                key: AmdKey::Vcek,
                this_update,
                next_update,
                number,
            }
        }

        #[test]
        fn a_crl_counts_from_this_update_through_next_update() {
            let crl = genoa_crl(100, 200, Some(11));
            check_crl_current(&crl, 100).unwrap();
            check_crl_current(&crl, 200).unwrap();
            assert!(check_crl_current(&crl, 99).is_err());
            assert!(check_crl_current(&crl, 201).is_err());
        }

        #[test]
        fn a_crl_below_its_version_floor_is_refused() {
            let genoa_floor = VersionFloors::default().amd_crl_genoa;
            check_crl_current(&genoa_crl(100, 200, Some(genoa_floor)), 150).unwrap();
            for number in [Some(genoa_floor - 1), None] {
                let refused = check_crl_current(&genoa_crl(100, 200, number), 150).unwrap_err();
                assert!(
                    refused.to_string().contains("below its version floor"),
                    "{number:?}"
                );
            }
        }

        /// The issuer is a throwaway key, not AMD's: the decision under test
        /// is only whether the CRL lists the VCEK's ASK.
        #[test]
        fn a_crl_listing_the_asks_serial_refuses_its_vceks() {
            use x509_parser::prelude::{FromDer, X509Certificate};
            let ask = crate::platforms::snp::certs::get_ask(ProcessorGeneration::Genoa);
            let (_, ask) = X509Certificate::from_der(ask).unwrap();
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let issuer = params.self_signed(&key).unwrap();
            let listing = |serial: &[u8]| {
                let now = time::OffsetDateTime::now_utc();
                rcgen::CertificateRevocationListParams {
                    this_update: now,
                    next_update: now + time::Duration::days(1),
                    crl_number: rcgen::SerialNumber::from(1u64),
                    issuing_distribution_point: None,
                    revoked_certs: vec![rcgen::RevokedCertParams {
                        serial_number: rcgen::SerialNumber::from_slice(serial),
                        revocation_time: now,
                        reason_code: None,
                        invalidity_date: None,
                    }],
                    key_identifier_method: rcgen::KeyIdMethod::Sha256,
                }
                .signed_by(&issuer, &key)
                .unwrap()
                .der()
                .to_vec()
            };
            let (der, _) = testing::raw(VCEK, None);
            let vcek = Vcek {
                der,
                not_before: 0,
                not_after: 0,
            };
            let revoking = AmdCrl {
                der: listing(ask.raw_serial()),
                ..genoa_crl(0, 0, None)
            };
            let refused = refuse_revoked_issuer(&vcek, &revoking).unwrap_err();
            assert!(refused.to_string().contains("revokes the ASK"), "{refused}");
            let other = AmdCrl {
                der: listing(&[0x7f; 8]),
                ..genoa_crl(0, 0, None)
            };
            refuse_revoked_issuer(&vcek, &other).unwrap();
        }
    }
}
