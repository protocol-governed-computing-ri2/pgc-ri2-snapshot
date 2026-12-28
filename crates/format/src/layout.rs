//! Where each leaf lives (SPECIFICATION.md §3.4). The path comes from the leaf's name, so a person
//! finds a leaf by the name its artifact declares.

use std::path::PathBuf;

use crate::canonical::Refusal;

fn plain(s: &str, upper: bool) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c == '_' || c.is_ascii_digit() || if upper { c.is_ascii_uppercase() } else { c.is_ascii_lowercase() })
}

/// The path of a leaf. An artifact sits in its system's folder at
/// `artifacts/<namespace>/<KIND>/<NAME>/<m>.json`, and a component at
/// `components/<namespace>/<NAME>/<m>.wasm`, where `<m>` is the release that first sealed those
/// bytes (D43). `<KIND>` is the artifact's kind in capitals. A projection sits in its seal's folder
/// at `projections/<name>.json`, and takes no release number.
pub fn leaf_path(leaf_type: &str, name: &str, kind: Option<&str>, release: u64) -> Result<PathBuf, Refusal> {
    let identity = |folder: PathBuf, ext: &str| match name.split_once("::") {
        Some((ns, n)) if plain(ns, false) && plain(n, true) => Ok((folder.join(ns), n.to_string(), format!("{release}.{ext}"))),
        _ => Err(Refusal(format!("{name} is not an identity of the form <namespace>::<NAME>"))),
    };
    match leaf_type {
        "artifact" => match kind {
            Some(k) if plain(k, false) => identity(PathBuf::from("artifacts"), "json")
                .map(|(ns, n, file)| ns.join(k.to_ascii_uppercase()).join(n).join(file)),
            _ => Err(Refusal(format!("artifact {name} needs a kind of lowercase letters and underscores"))),
        },
        "component" => identity(PathBuf::from("components"), "wasm").map(|(ns, n, file)| ns.join(n).join(file)),
        "projection" if plain(name, false) => Ok(PathBuf::from("projections").join(format!("{name}.json"))),
        "projection" => Err(Refusal(format!("{name} is not a projection name"))),
        other => Err(Refusal(format!("{other} is not a leaf type"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_names() {
        assert_eq!(
            leaf_path("artifact", "platform::PPCN_SNAPSHOT", Some("platform_constitution"), 0).unwrap(),
            PathBuf::from("artifacts/platform/PLATFORM_CONSTITUTION/PPCN_SNAPSHOT/0.json")
        );
        assert_eq!(leaf_path("component", "web_mail::DBCS_SEND", None, 2).unwrap(), PathBuf::from("components/web_mail/DBCS_SEND/2.wasm"));
        assert_eq!(leaf_path("projection", "identity_index", None, 3).unwrap(), PathBuf::from("projections/identity_index.json"));
        assert!(leaf_path("artifact", "platform::PBPL_X", None, 0).is_err());
        assert!(leaf_path("artifact", "../x", Some("placement"), 0).is_err());
        assert!(leaf_path("artifact", "platform::PBPL_X", Some("../x"), 0).is_err());
        assert!(leaf_path("projection", "Kind/Index", None, 0).is_err());
    }
}
