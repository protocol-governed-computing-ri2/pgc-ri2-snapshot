//! The platform's explanations of its conditions: one plain sentence for each, and one example that it refuses.
//!
//! A person writes them in a Markdown page outside every seal, and `--explain <file>` names it. The inspector
//! holds none of its own. It shows an entry only beside the exact condition it explains: the same owner, and a
//! condition with the same digest. So a changed condition loses its explanation, and never keeps a stale one.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use pgc_ri2_snapshot_format::{canonical_value, digest, Value};

pub(super) struct Entry {
    pub says: String,
    pub refuses: String,
}

type Entries = BTreeMap<String, Entry>;

static EXPLAINED: OnceLock<Entries> = OnceLock::new();

/// Read the page that `--explain` names, once, before the server starts.
pub fn load(file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let entries = parse(&text);
    if entries.is_empty() {
        return Err(format!("{} explains no condition", file.display()));
    }
    let _ = EXPLAINED.set(entries);
    Ok(())
}

/// An entry's heading is `<owner> · <n> · <condition> · <digest>`, or the bare name of a refusal that construction's
/// own code reports.
fn parse(text: &str) -> Entries {
    let mut entries = Entries::new();
    for part in text.split("\n### ").skip(1) {
        let mut lines = part.lines().map(str::trim).filter(|l| !l.is_empty());
        let (Some(head), Some(says), Some(example)) = (lines.next(), lines.next(), lines.next()) else { continue };
        let Some(refuses) = example.strip_prefix("Refuses: ") else { continue };
        let words: Vec<&str> = head.split(" · ").collect();
        let key = match words[..] {
            [owner, _, _, digest] => format!("{owner} {}", digest.trim_matches('`')),
            _ => head.to_string(),
        };
        entries.insert(key, Entry { says: says.into(), refuses: refuses.into() });
    }
    entries
}

/// The explanation of one condition of `owner`, an artifact's identity.
pub(super) fn condition(owner: &str, condition: &Value) -> Option<&'static Entry> {
    let owner = owner.strip_prefix("platform::")?;
    let digest = digest(&canonical_value(condition).ok()?);
    EXPLAINED.get()?.get(&format!("{owner} {}", digest.get(..12)?))
}

/// The explanation of a refusal that construction's own code reports.
pub(super) fn built_in(name: &str) -> Option<&'static Entry> {
    EXPLAINED.get()?.get(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgc_ri2_snapshot_format::from_canonical;

    #[test]
    fn an_explanation_stands_only_beside_the_exact_condition_of_its_owner() {
        let one = from_canonical(br#"{"check":"x == 1","condition":"one"}"#).unwrap();
        let changed = from_canonical(br#"{"check":"x == 2","condition":"one"}"#).unwrap();
        let mark = &digest(&canonical_value(&one).unwrap())[..12];
        let text = format!("# Title\n\n### K · 1 · one · `{mark}`\n\nIt is one.\n\nRefuses: A two.\n\n### own_code\n\nIt fits.\n\nRefuses: A misfit.\n\n### unfinished\n\nNo example.\n");
        let _ = EXPLAINED.set(parse(&text));
        assert_eq!(condition("platform::K", &one).unwrap().says, "It is one.");
        assert_eq!(condition("platform::K", &one).unwrap().refuses, "A two.");
        assert!(condition("platform::K", &changed).is_none());
        assert!(condition("platform::L", &one).is_none());
        assert!(condition("shop::K", &one).is_none());
        assert_eq!(built_in("own_code").unwrap().refuses, "A misfit.");
        assert!(built_in("unfinished").is_none());
    }
}
