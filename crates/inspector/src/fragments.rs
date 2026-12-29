//! What two versions of one artifact differ in, by fragment.
//!
//! A kind's definition lists in `fragments` each type of fragment its artifacts hold: the field that names
//! one, and the fields that belong to it (`PPKD_KIND_DEFINITION`). A field belongs to the type that lists it
//! most closely. So a change of who may start a workflow shows as `grant/command`, and a change of how it
//! works as `step/update_contact`, though both sit in one artifact. Every other field of a declaration
//! stands for itself, by its own name.

use pgc_ri2_snapshot_format::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The address, after the artifact's identity, of each fragment in which two declarations of one kind
/// differ, and the name of each other field in which they do.
pub fn differences(old: &Value, new: &Value, fragments: &[Value]) -> Vec<String> {
    let (a, b) = (pieces(old, fragments), pieces(new, fragments));
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    names.into_iter().filter(|n| a.get(*n) != b.get(*n)).cloned().collect()
}

/// A declaration cut into its fragments, each by its type and name, and its other fields.
fn pieces(declaration: &Value, fragments: &[Value]) -> BTreeMap<String, Vec<Value>> {
    let mut out = BTreeMap::new();
    for (field, value) in &declaration.map().0 {
        // each type that cuts this field: its word, the path of its name, and the path of each field it takes
        let types: Vec<(&str, Vec<&str>, Vec<Vec<&str>>)> = fragments.iter().filter_map(|f| {
            let takes = f.get("fields")?.strs().into_iter().filter_map(|p| below(p, field)).collect();
            Some((f.str_at(&["fragment"])?, below(f.str_at(&["named_by"])?, field)?, takes))
        }).collect();
        if types.is_empty() {
            out.insert(field.clone(), vec![value.clone()]);
            continue;
        }
        let closer: Vec<&Vec<&str>> = types.iter().flat_map(|(_, _, takes)| takes).filter(|p| !p.is_empty()).collect();
        for item in value.as_list().unwrap_or(std::slice::from_ref(value)) {
            for (kind, named, takes) in &types {
                let held: Vec<Value> = takes.iter().filter_map(|p| if p.is_empty() { Some(without(item, &closer)) } else { item.at(p).cloned() }).collect();
                if !held.is_empty() {
                    out.insert(format!("{kind}/{}", item.str_at(named).unwrap_or("")), held);
                }
            }
        }
    }
    out
}

/// The rest of a path inside `field`, or nothing for a path that leads elsewhere.
fn below<'a>(path: &'a str, field: &str) -> Option<Vec<&'a str>> {
    let mut words = path.split('.');
    (words.next() == Some(field)).then(|| words.collect())
}

/// A value without the field at each of `paths`.
fn without(value: &Value, paths: &[&Vec<&str>]) -> Value {
    let Some(m) = value.as_map() else { return value.clone() };
    Value::Map(Map(m.0.iter().filter(|(k, _)| !paths.iter().any(|p| p.as_slice() == [k.as_str()])).map(|(k, v)| {
        let deeper: Vec<Vec<&str>> = paths.iter().filter(|p| p.len() > 1 && p[0] == k).map(|p| p[1..].to_vec()).collect();
        (k.clone(), without(v, &deeper.iter().collect::<Vec<_>>()))
    }).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgc_ri2_snapshot_format::from_canonical;

    fn read(text: &str) -> Value {
        from_canonical(text.as_bytes()).unwrap()
    }

    /// The types a workflow's definition lists for its starts and its steps.
    fn types() -> Value {
        read(r#"[{"fields":["starts"],"fragment":"start","named_by":"starts.path"},{"fields":["starts.command.actors","starts.reason"],"fragment":"grant","named_by":"starts.path"},{"fields":["steps"],"fragment":"step","named_by":"steps.step"},{"fields":["steps.guard"],"fragment":"guard","named_by":"steps.step"},{"fields":["announces"],"fragment":"event","named_by":"announces.event"}]"#)
    }

    const BEFORE: &str = r#"{"announces":{"event":"forgotten","meaning":"gone"},"starts":[{"command":{"actors":["a"],"normalization":["x"]},"path":"command","reason":"asked"}],"steps":[{"guard":["owner"],"on":["passed"],"step":"update"}],"subdomain":"s"}"#;

    fn changed(from: &str, to: &str) -> Vec<String> {
        assert!(BEFORE.contains(from));
        differences(&read(BEFORE), &read(&BEFORE.replace(from, to)), types().list())
    }

    #[test]
    fn a_change_shows_as_the_fragment_that_holds_it() {
        assert_eq!(changed(r#"["a"]"#, r#"["a","b"]"#), ["grant/command"], "who may start it");
        assert_eq!(changed("asked", "granted"), ["grant/command"], "why the owner lets them");
        assert_eq!(changed(r#"["x"]"#, r#"["z"]"#), ["start/command"], "how the path fills the inputs");
        assert_eq!(changed(r#"["owner"]"#, r#"["anyone"]"#), ["guard/update"], "what the step tests");
        assert_eq!(changed(r#"["passed"]"#, r#"["refused"]"#), ["step/update"], "where the step leads");
        assert_eq!(changed("gone", "erased"), ["event/forgotten"], "what the event means");
        assert_eq!(changed(r#""subdomain":"s""#, r#""subdomain":"t""#), ["subdomain"], "a field no type lists");
    }

    #[test]
    fn a_fragment_that_comes_or_goes_is_a_difference() {
        assert_eq!(changed(r#""guard":["owner"],"#, ""), ["guard/update"]);
        assert_eq!(changed(r#""path":"command""#, r#""path":"again""#), ["grant/again", "grant/command", "start/again", "start/command"]);
        assert!(changed("a", "a").is_empty());
    }
}
