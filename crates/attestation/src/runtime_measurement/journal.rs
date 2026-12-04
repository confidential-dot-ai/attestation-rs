//! The journal file format: one canonical digest per line, in extend order,
//! as attestation-go's `runtimemeasure.Journal` writes it.

use super::{is_canonical, Error, Result, MAX_EXTENDS, MAX_LOG_LEN};

/// A parsed journal: the digests in extend order, deduplicated, and the lines
/// skipped as malformed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedJournal {
    /// Canonical digests, first occurrence only, in file order.
    pub digests: Vec<String>,
    /// Non-empty lines that are not canonical digests, trimmed. A partial
    /// last line from a crash mid-append lands here.
    pub skipped: Vec<String>,
}

/// Parse a journal file. Malformed lines are skipped, not fatal, as in Go: a
/// crash during an append leaves a partial last line that was never
/// extended. A file over [`MAX_LOG_LEN`] bytes or with more than
/// [`MAX_EXTENDS`] digests is refused.
pub fn parse_journal(file: &[u8]) -> Result<ParsedJournal> {
    if file.len() > MAX_LOG_LEN {
        return Err(Error::TooLarge {
            what: "journal length",
            len: file.len(),
            max: MAX_LOG_LEN,
        });
    }
    let mut parsed = ParsedJournal::default();
    let mut seen = std::collections::HashSet::new();
    for raw in file.split(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(raw);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !is_canonical(line) {
            parsed.skipped.push(line.to_owned());
            continue;
        }
        if !seen.insert(line.to_owned()) {
            continue;
        }
        if parsed.digests.len() == MAX_EXTENDS {
            return Err(Error::TooLarge {
                what: "journal digest count",
                len: MAX_EXTENDS + 1,
                max: MAX_EXTENDS,
            });
        }
        parsed.digests.push(line.to_owned());
    }
    Ok(parsed)
}
