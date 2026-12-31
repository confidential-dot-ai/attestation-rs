//! A SEV-SNP floor (minimum TCB) per processor family, shaped as
//! `snp_min_tcb` in the attestation-spec `schemas/verify-policy.schema.json`.

use std::marker::PhantomData;

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::error::{AttestationError, Result};
use crate::types::{ProcessorGeneration, SnpTcb};

/// The floor (minimum TCB) for each processor family a caller accepts. In
/// JSON: `{"milan": {..}, "genoa": {..}, "turin": {..}}`, at least one
/// family, each floor an object with `bootloader`, `tee`, `snp` and
/// `microcode`, plus `fmc` for Turin only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnpFamilyFloors {
    pub milan: Option<SnpTcb>,
    pub genoa: Option<SnpTcb>,
    pub turin: Option<SnpTcb>,
}

impl SnpFamilyFloors {
    /// The floor for `family`, or `None` if the caller does not accept it.
    pub fn for_family(&self, family: ProcessorGeneration) -> Option<SnpTcb> {
        match family {
            ProcessorGeneration::Milan => self.milan,
            ProcessorGeneration::Genoa => self.genoa,
            ProcessorGeneration::Turin => self.turin,
        }
    }

    /// Refuse floors that name no family, a Turin floor without FMC, or a
    /// Milan or Genoa floor with FMC.
    pub(crate) fn validate(&self) -> Result<()> {
        match self.defect() {
            Some(why) => Err(AttestationError::InvalidParams(format!(
                "SEV-SNP floors: {why}"
            ))),
            None => Ok(()),
        }
    }

    /// The rule of `snp_min_tcb` these floors break, if any.
    fn defect(&self) -> Option<&'static str> {
        if self.milan.is_none() && self.genoa.is_none() && self.turin.is_none() {
            return Some("no family has a floor");
        }
        if self.turin.is_some_and(|floor| floor.fmc.is_none()) {
            return Some("the Turin floor names no FMC");
        }
        if [self.milan, self.genoa]
            .iter()
            .flatten()
            .any(|floor| floor.fmc.is_some())
        {
            return Some("a Milan or Genoa floor names FMC");
        }
        None
    }
}

impl<'de> Deserialize<'de> for SnpFamilyFloors {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let json: FloorsJson = object(deserializer)?;
        let floors = Self {
            milan: json.milan,
            genoa: json.genoa,
            turin: json.turin,
        };
        floors
            .defect()
            .map_or(Ok(floors), |why| Err(serde::de::Error::custom(why)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FloorsJson {
    #[serde(default, deserialize_with = "floor")]
    milan: Option<SnpTcb>,
    #[serde(default, deserialize_with = "floor")]
    genoa: Option<SnpTcb>,
    #[serde(default, deserialize_with = "floor")]
    turin: Option<SnpTcb>,
}

/// One floor as JSON: `SnpTcb`'s own serde accepts unknown fields and a
/// `null` FMC.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FloorJson {
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
    #[serde(default, deserialize_with = "present")]
    fmc: Option<u8>,
}

/// A family key that is present holds a floor object.
fn floor<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<SnpTcb>, D::Error> {
    let json: FloorJson = object(deserializer)?;
    Ok(Some(SnpTcb {
        bootloader: json.bootloader,
        tee: json.tee,
        snp: json.snp,
        microcode: json.microcode,
        fmc: json.fmc,
    }))
}

/// A JSON object: `null` is not absence, and an array is not its fields in
/// order.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(Object(PhantomData))
}

/// A key that is present holds a value, never `null`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn floors(text: &str) -> std::result::Result<SnpFamilyFloors, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    const MILAN: &str = r#"{"bootloader": 3, "tee": 0, "snp": 14, "microcode": 209}"#;
    const GENOA: &str = r#"{"bootloader": 4, "tee": 0, "snp": 22, "microcode": 213}"#;
    const TURIN: &str = r#"{"bootloader": 5, "tee": 0, "snp": 10, "microcode": 50, "fmc": 1}"#;

    fn tcb(bootloader: u8, snp: u8, microcode: u8, fmc: Option<u8>) -> SnpTcb {
        SnpTcb {
            bootloader,
            tee: 0,
            snp,
            microcode,
            fmc,
        }
    }

    // attestation-spec@1d476b6e test-vectors/verdict-schemas.json case all-channels.
    #[test]
    fn json_floors_map_each_contract_key_to_its_family() {
        let all = format!(r#"{{"milan": {MILAN}, "genoa": {GENOA}, "turin": {TURIN}}}"#);
        let all = floors(&all).unwrap();
        let floor = |family| all.for_family(family);
        assert_eq!(
            floor(ProcessorGeneration::Milan),
            Some(tcb(3, 14, 209, None))
        );
        assert_eq!(
            floor(ProcessorGeneration::Genoa),
            Some(tcb(4, 22, 213, None))
        );
        assert_eq!(
            floor(ProcessorGeneration::Turin),
            Some(tcb(5, 10, 50, Some(1)))
        );
        let turin = floors(&format!(r#"{{"turin": {TURIN}}}"#)).unwrap();
        assert_eq!(turin.for_family(ProcessorGeneration::Milan), None);
        assert_eq!(turin.for_family(ProcessorGeneration::Genoa), None);
    }

    /// A one-family floors document: `family` holding the four components
    /// plus `extra` fields.
    fn one(family: &str, extra: &str) -> String {
        let components = r#""bootloader": 5, "tee": 0, "snp": 10, "microcode": 50"#;
        format!(r#"{{"{family}": {{{components}{extra}}}}}"#)
    }

    // attestation-spec@1d476b6e test-vectors/verdict-schemas.json cases
    // turin-without-fmc, genoa-with-fmc and byte-overflow.
    #[test]
    fn json_floors_outside_the_contract_shape_are_refused() {
        let refused = [
            ("{}".to_string(), "no family has a floor"),
            ("null".into(), "invalid type"),
            (format!("[{MILAN}, {GENOA}]"), "invalid type: sequence"),
            (
                r#"{"turin": [5, 0, 10, 50, 1]}"#.into(),
                "invalid type: sequence",
            ),
            (one("turin", ""), "the Turin floor names no FMC"),
            (
                one("genoa", r#", "fmc": 1"#),
                "a Milan or Genoa floor names FMC",
            ),
            (one("turin", r#", "fmc": 256"#), "invalid value"),
            (one("turin", r#", "fmc": null"#), "invalid type"),
            (r#"{"milan": null}"#.into(), "invalid type"),
            (
                r#"{"milan": {"tee": 0}}"#.into(),
                "missing field `bootloader`",
            ),
            (one("milan", r#", "x": 1"#), "unknown field `x`"),
            (one("Milan", ""), "unknown field `Milan`"),
            (
                format!(r#"{{"milan": {MILAN}, "milan": {MILAN}}}"#),
                "duplicate field `milan`",
            ),
        ];
        for (case, (text, reason)) in refused.iter().enumerate() {
            let error = floors(text).unwrap_err();
            assert!(error.contains(reason), "case {case}: {error}");
        }
    }
}
