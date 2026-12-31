//! What two versions of one artifact differ in, by fragment.
//!
//! A kind's definition lists in `fragments` each fragment its artifacts hold: its code, and the field that
//! names each entry (`PPKD_KIND_DEFINITION`). The code is the field that holds the fragment. So a change of
//! who may start a workflow shows as `GS/command`, and a change of how it works as `ST/update_contact`,
//! though both sit in one artifact. A fragment with no named entries shows by its code alone, such as `CC`.
//! Every other field of a declaration stands for itself, by its own name.

use pgc_ri2_snapshot_format::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The address, after the artifact's identity, of each fragment in which two declarations of one kind
/// differ, and the name of each other field in which they do.
pub fn differences(old: &Value, new: &Value, fragments: &[Value]) -> Vec<String> {
    let (a, b) = (pieces(old, fragments), pieces(new, fragments));
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    names.into_iter().filter(|n| a.get(*n) != b.get(*n)).cloned().collect()
}

/// A declaration cut into the entries of its fragments, each by its address, and its other fields.
fn pieces<'a>(declaration: &'a Value, fragments: &[Value]) -> BTreeMap<String, &'a Value> {
    let mut out = BTreeMap::new();
    for (field, value) in &declaration.map().0 {
        let named_by = fragments.iter().find(|f| f.str_at(&["fragment"]) == Some(field.as_str())).and_then(|f| f.str_at(&["named_by"]));
        let Some(named_by) = named_by else {
            out.insert(field.clone(), value);
            continue;
        };
        for entry in value.as_list().unwrap_or(std::slice::from_ref(value)) {
            out.insert(format!("{field}/{}", entry.str_at(&[named_by]).unwrap_or("")), entry);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgc_ri2_snapshot_format::from_canonical;

    fn read(text: &str) -> Value {
        from_canonical(text.as_bytes()).unwrap()
    }

    /// The fragments a workflow's definition lists, and one that names no entry, as a transform's does.
    fn table() -> Value {
        read(r#"[{"fragment":"TI","named_by":"path"},{"fragment":"GS","named_by":"path"},{"fragment":"ST","named_by":"step"},{"fragment":"GD","named_by":"step"},{"fragment":"EV","named_by":"event"},{"fragment":"CC"}]"#)
    }

    const BEFORE: &str = r#"{"CC":{"inputs":["note"]},"EV":{"event":"forgotten","meaning":"gone"},"GD":[{"any_of":["owner"],"step":"update"}],"GS":[{"actors":["a"],"path":"command","reason":"asked"}],"ST":[{"on":["passed"],"step":"update"}],"TI":[{"command":{"normalization":["x"]},"path":"command"}],"subdomain":"s"}"#;

    fn changed(from: &str, to: &str) -> Vec<String> {
        assert!(BEFORE.contains(from));
        differences(&read(BEFORE), &read(&BEFORE.replace(from, to)), table().list())
    }

    #[test]
    fn a_change_shows_as_the_fragment_that_holds_it() {
        assert_eq!(changed(r#"["a"]"#, r#"["a","b"]"#), ["GS/command"], "who may start it");
        assert_eq!(changed("asked", "granted"), ["GS/command"], "why the owner lets them");
        assert_eq!(changed(r#"["x"]"#, r#"["z"]"#), ["TI/command"], "how the path fills the inputs");
        assert_eq!(changed(r#"["owner"]"#, r#"["anyone"]"#), ["GD/update"], "what the step tests");
        assert_eq!(changed(r#"["passed"]"#, r#"["refused"]"#), ["ST/update"], "where the step leads");
        assert_eq!(changed("gone", "erased"), ["EV/forgotten"], "what the event means");
        assert_eq!(changed(r#"["note"]"#, r#"["text"]"#), ["CC"], "a fragment that names no entry");
        assert_eq!(changed(r#""subdomain":"s""#, r#""subdomain":"t""#), ["subdomain"], "a field that is no fragment");
    }

    #[test]
    fn a_fragment_that_comes_or_goes_is_a_difference() {
        assert_eq!(changed(r#""GD":[{"any_of":["owner"],"step":"update"}],"#, ""), ["GD/update"]);
        assert_eq!(changed(r#""path":"command""#, r#""path":"again""#), ["GS/again", "GS/command", "TI/again", "TI/command"]);
        assert!(changed("a", "a").is_empty());
    }
}
