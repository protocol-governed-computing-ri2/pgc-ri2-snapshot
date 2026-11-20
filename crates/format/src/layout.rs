//! Where each leaf lives in a snapshot folder (SPECIFICATION.md §3.4). The path comes from the
//! leaf's name, so a person finds a leaf by the name its artifact declares.

use std::path::PathBuf;

use crate::canonical::Refusal;

fn plain(s: &str, upper: bool) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c == '_' || c.is_ascii_digit() || if upper { c.is_ascii_uppercase() } else { c.is_ascii_lowercase() })
}

/// The path of a leaf, relative to the snapshot folder:
/// `artifacts/<namespace>/<KIND>/<NAME>.json`, `projections/<name>.json` or
/// `components/<namespace>/<NAME>.wasm`. `<KIND>` is the artifact's kind in capitals.
pub fn leaf_path(leaf_type: &str, name: &str, kind: Option<&str>) -> Result<PathBuf, Refusal> {
    let identity = |folder: PathBuf, ext: &str| match name.split_once("::") {
        Some((ns, n)) if plain(ns, false) && plain(n, true) => Ok(folder.join(ns).join(format!("{n}.{ext}"))),
        _ => Err(Refusal(format!("{name} is not an identity of the form <namespace>::<NAME>"))),
    };
    match leaf_type {
        "artifact" => match kind {
            Some(k) if plain(k, false) => identity(PathBuf::from("artifacts"), "json").map(|p| {
                let file = p.file_name().unwrap().to_owned();
                p.parent().unwrap().join(k.to_ascii_uppercase()).join(file)
            }),
            _ => Err(Refusal(format!("artifact {name} needs a kind of lowercase letters and underscores"))),
        },
        "component" => identity(PathBuf::from("components"), "wasm"),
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
            leaf_path("artifact", "platform::PPCN_SNAPSHOT_V0", Some("platform_constitution")).unwrap(),
            PathBuf::from("artifacts/platform/PLATFORM_CONSTITUTION/PPCN_SNAPSHOT_V0.json")
        );
        assert_eq!(leaf_path("projection", "identity_index", None).unwrap(), PathBuf::from("projections/identity_index.json"));
        assert!(leaf_path("artifact", "platform::PBPL_X_V0", None).is_err());
        assert!(leaf_path("artifact", "../x", Some("placement")).is_err());
        assert!(leaf_path("artifact", "platform::PBPL_X_V0", Some("../x")).is_err());
        assert!(leaf_path("projection", "Kind/Index", None).is_err());
    }
}
