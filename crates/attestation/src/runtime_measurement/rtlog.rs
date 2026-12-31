use sha2::{Digest, Sha384};

use super::{extend, Error, Result, MAX_EXTENDS, MAX_LOG_LEN, SIZE, ZERO};

/// Compute the `confos-rtlog/v1` register for all `(kind, value)` pairs in order.
/// Callers validate the workload profile and compare with authenticated RTMR[3] or KMR[0].
/// Reject NUL, more than [`MAX_EXTENDS`] events or over [`MAX_LOG_LEN`] bytes of UTF-8 text.
pub fn replay_rtlog(events: &[(&str, &str)]) -> Result<[u8; SIZE]> {
    validate_events(events)?;
    let mut register = ZERO;
    for &(kind, value) in events {
        register = extend(&register, &event_digest(kind, value));
    }
    Ok(register)
}

fn validate_events(events: &[(&str, &str)]) -> Result<()> {
    if events.len() > MAX_EXTENDS {
        return Err(Error::TooLarge {
            what: "rtlog event count",
            len: events.len(),
            max: MAX_EXTENDS,
        });
    }
    let mut len = 0usize;
    for &(kind, value) in events {
        len = len.saturating_add(kind.len()).saturating_add(value.len());
        if len > MAX_LOG_LEN {
            return Err(Error::TooLarge {
                what: "rtlog text length",
                len,
                max: MAX_LOG_LEN,
            });
        }
        if kind.contains('\0') || value.contains('\0') {
            return Err(Error::Invalid("rtlog kind or value contains NUL".into()));
        }
    }
    Ok(())
}

fn event_digest(kind: &str, value: &str) -> [u8; SIZE] {
    Sha384::new()
        .chain_update(b"confos-rtlog/v1\0")
        .chain_update(kind)
        .chain_update(b"\0")
        .chain_update(value)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Step {
        kind: &'static str,
        value: &'static str,
        digest: &'static str,
        register: &'static str,
    }

    fn check_steps(steps: &[Step]) -> Result<()> {
        let mut events = Vec::new();
        for step in steps {
            events.push((step.kind, step.value));
            assert_eq!(
                hex::encode(event_digest(step.kind, step.value)),
                step.digest
            );
            assert_eq!(hex::encode(replay_rtlog(&events)?), step.register);
        }
        Ok(())
    }

    // confidential-dot-ai/attestation-spec@1d476b6e4e7368f4cedc8a2f4cfa79b08b0fab75
    // Suite SHA-256: af85babc8cd7492d3ce63b2f8c5d0f9bbdb170dbcbd8782d321a83c6f2fd8e13
    // test-vectors/rtlog.json SHA-256: 3d8ba83f78bdb5acc173cdbbb1fc1de8782e327630ef914aaa0625268b29021b
    #[test]
    fn matches_each_event_digest_and_register() -> Result<()> {
        check_steps(&[
            Step {
                kind: "app",
                value: "café <>&",
                digest: "088cf7acb5d714f95f6b99afe92d9e86cdde21a6e07c5f7d975423c16e6aec7ff6bf98e90f574aefea0a790cd971b649",
                register: "a3504066c7dbc10cd2f4cebb3825f41834a05ecd676ceea43b533a504dc244230086ac3e816628ee814913a00e8c36dd",
            },
        ])?;
        check_steps(&[
            Step {
                kind: "rootfs",
                value: "sha256:3c47ef972d531d524daa15fa33dd885dd23de6221bbd10a29eb42ecfcf2ef422",
                digest: "944636ae5360a6d5c287f4328aa9fe17da1f99cca1b907b817e16e91cee3ebb7d05946c3915176ffa2af2acd3ef73536",
                register: "52f44a9d666ce4f6bd92973e19c6e6f52f659a58c1d2bac91b7190cdfb3da179e4c411df5a766e567f023472adead706",
            },
            Step {
                kind: "trust-anchor",
                value: "sha256:6e95d0c05a1e7860960df04e887fc66823dc0e93e08898cacfa05e8ccbc6a48e",
                digest: "dc8611e0571f469164744b92f3db8e1ccb452c36c379b8a551834563b4b4ce907c5ba2772090bb974ee520d118345a5d",
                register: "45a57de429881ae61b01f25afed7529fa6fceb41be63ef23d4d57c078e762dfac59120af5fa46df7fe030f5e87b12792",
            },
            Step {
                kind: "allowlist",
                value: "sha256:559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd",
                digest: "00c550c2fc98f962ba33b8325feffa3e6c813d81c879207edae0ccb8c3b7682141158ebcb39051cd48ef033de8c076bc",
                register: "cfa3dc443601eb0d17219f53fc28f049af03152d2e68fe5b49358e63f2a39a5be21b6c33f44cde51bc5dd53400bd0d5d",
            },
        ])?;
        Ok(())
    }

    #[test]
    fn empty_log_leaves_the_register_at_zero() -> Result<()> {
        assert_eq!(replay_rtlog(&[])?, ZERO);
        Ok(())
    }

    #[test]
    fn preserves_order_and_repeated_events() -> Result<()> {
        let first = ("image", "a");
        let second = ("image", "b");
        let ordered = replay_rtlog(&[first, second])?;
        assert_ne!(replay_rtlog(&[second, first])?, ordered);
        assert_ne!(replay_rtlog(&[first, second, first])?, ordered);
        Ok(())
    }

    #[test]
    fn hashes_utf8_without_normalizing_or_trimming() -> Result<()> {
        let register = replay_rtlog(&[("測定", "e\u{301}\n")])?;
        assert_eq!(
            hex::encode(register),
            "512f4893fb01a8bb593b4b7e7ab16d6e3449f8d119e5fabc83fc1253687ce0d801e20804e348d8869c5a3a9e0290d5cf"
        );
        Ok(())
    }

    #[test]
    fn rejects_nul_in_either_field_even_in_the_last_event() {
        let first = ("kind", "value");
        let bad_kind = [first, ("x\0y", "z")];
        let bad_value = [first, ("x", "y\0z")];
        assert!(matches!(replay_rtlog(&bad_kind), Err(Error::Invalid(_))));
        assert!(matches!(replay_rtlog(&bad_value), Err(Error::Invalid(_))));
    }

    #[test]
    fn bounds_the_event_count_even_for_empty_fields() -> Result<()> {
        let events = vec![("", ""); MAX_EXTENDS + 1];
        let digest = event_digest("", "");
        let expected = (0..MAX_EXTENDS).fold(ZERO, |register, _| extend(&register, &digest));
        let register = replay_rtlog(&events[..MAX_EXTENDS])?;
        assert_ne!(register, ZERO);
        assert_eq!(register, expected);
        assert!(matches!(replay_rtlog(&events), Err(Error::TooLarge { .. })));
        Ok(())
    }

    #[test]
    fn bounds_the_combined_utf8_bytes_of_all_fields() -> Result<()> {
        let text = "a".repeat(MAX_LOG_LEN - 3);
        let first = ("é", text.as_str());
        replay_rtlog(&[first, ("b", "")])?;
        assert!(matches!(
            replay_rtlog(&[first, ("b", "c")]),
            Err(Error::TooLarge { .. })
        ));
        Ok(())
    }
}
