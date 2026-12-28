//! Snapshot names (D42, SPECIFICATION.md §3.5). A snapshot carries a name for people and its digest
//! for machines. The root declares the name, the folder follows it, and the store's names index
//! binds each name to one identity.
//!
//! A release name is `<system>.<n>` for a platform, or `<domain>.<m>@<platform>.<n>` for a domain
//! on a platform. A seal's name adds the part it sealed: `local_unsigned.0:policy`,
//! `address_book.0@local_unsigned.0:binding`. A domain's release number is its change request's
//! number. A name on a platform at release 0 is development. A federation's seal names the platform
//! whose policy judged it, and its part is `manifest`: `regression_suite.0@local_unsigned.0:manifest`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::{canonical, digest, from_canonical, Map, Value, PARTS};

/// The file in a store that binds each name to its identity.
pub const INDEX: &str = "names.json";

/// One system and its release number, as in `address_book.3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub system: String,
    pub number: u64,
}

/// A seal's name, read apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// The domain, for a domain seal; the platform, for a genesis seal.
    pub own: Release,
    /// The platform a domain stands on. A genesis names none.
    pub platform: Option<Release>,
    pub part: String,
}

fn release(s: &str) -> Result<Release, String> {
    let (system, n) = s.rsplit_once('.').ok_or_else(|| format!("{s} is not <system>.<release number>"))?;
    let plain = !system.is_empty() && system.chars().all(|c| c == '_' || c.is_ascii_lowercase() || c.is_ascii_digit());
    let number_ok = !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) && (n == "0" || !n.starts_with('0'));
    if !plain || !number_ok {
        return Err(format!("{s} is not <system>.<release number>: lowercase letters, digits and underscores, then a whole number"));
    }
    Ok(Release { system: system.into(), number: n.parse().map_err(|_| format!("{s}: the release number is too large"))? })
}

/// The folder that holds a platform release's own seals, beside its domains' folders.
pub const GENESIS: &str = "genesis";

/// The folder that holds every federation, beside the platforms' folders. A federation's members
/// may stand on several platforms, so no platform folder holds it.
pub const FEDERATIONS: &str = "federations";

/// The part a federation seals.
pub const MANIFEST: &str = "manifest";

/// Read a release name: `<system>.<n>` or `<domain>.<m>@<platform>.<n>`. A domain may not be named
/// `genesis`, since that folder holds its platform's own seals.
pub fn parse_release(s: &str) -> Result<(Release, Option<Release>), String> {
    match s.split_once('@') {
        Some((own, platform)) => {
            let own = release(own)?;
            if own.system == GENESIS {
                return Err(format!("{s}: a domain may not be named {GENESIS}, which holds its platform's own seals"));
            }
            Ok((own, Some(release(platform)?)))
        }
        None => Ok((release(s)?, None)),
    }
}

/// Read a seal's name: a release name, `:`, and one of the three parts.
pub fn parse(name: &str) -> Result<Name, String> {
    let (rel, part) = name.rsplit_once(':').ok_or_else(|| format!("{name} names no part: write <release name>:<part>"))?;
    if !PARTS.contains(&part) {
        return Err(format!("{name} names part {part}, which is none of {}", PARTS.join(", ")));
    }
    let (own, platform) = parse_release(rel)?;
    Ok(Name { own, platform, part: part.into() })
}

/// The folder of the releases each system keeps: `<system>/releases/<m>/<part>/`.
pub const RELEASES: &str = "releases";

/// The folder of the system a seal's name belongs to, relative to the store:
/// `<platform>.<n>/genesis/` for a genesis seal, `<platform>.<n>/<domain>/` for a domain seal, and
/// `federations/<federation>/` for a federation's manifest.
/// Each child of a platform release's folder holds one system: its artifacts and components, each
/// stored once, and the seals of every release (D43).
pub fn system_folder(name: &str) -> Result<PathBuf, String> {
    let n = parse(name)?;
    if n.part == MANIFEST {
        if n.platform.is_none() {
            return Err(format!("{name}: a manifest names the platform whose policy judged it: write <federation>.<m>@<platform>.<n>:{MANIFEST}"));
        }
        return Ok(PathBuf::from(FEDERATIONS).join(&n.own.system));
    }
    Ok(match &n.platform {
        None => PathBuf::from(format!("{}.{}", n.own.system, n.own.number)).join(GENESIS),
        Some(p) => PathBuf::from(format!("{}.{}", p.system, p.number)).join(&n.own.system),
    })
}

/// The release number a seal's name gives: the domain's change request, or the platform's release.
pub fn release_number(name: &str) -> Result<u64, String> {
    Ok(parse(name)?.own.number)
}

/// The folder a seal's name gives, relative to the store: its system's folder, then
/// `releases/<m>/<part>/`. A genesis seal of `local_unsigned.0` sits in
/// `local_unsigned.0/genesis/releases/0/<part>/`, and a seal of `address_book.3@local_unsigned.1` in
/// `local_unsigned.1/address_book/releases/3/<part>/`.
pub fn folder(name: &str) -> Result<PathBuf, String> {
    let n = parse(name)?;
    Ok(system_folder(name)?.join(RELEASES).join(n.own.number.to_string()).join(&n.part))
}

/// A name is development while its platform is at release 0: a genesis `<platform>.0`, or any
/// domain on one. Rebuilding replaces a development snapshot. Every other name binds one identity
/// forever, so a change to a domain on a released platform takes a new change request.
pub fn development(name: &str) -> Result<bool, String> {
    let n = parse(name)?;
    Ok(n.platform.as_ref().unwrap_or(&n.own).number == 0)
}

/// The store a snapshot folder sits in: the folder with the path its name gives taken off the end.
pub fn store_of(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let rel = folder(name)?;
    let n = rel.components().count();
    let tail: PathBuf = dir.components().rev().take(n).collect::<Vec<_>>().into_iter().rev().collect();
    if tail != rel {
        return Err(format!("identity: the root names {name}, so its folder ends in {}, and this folder is {}", rel.display(), dir.display()));
    }
    let mut store = dir.to_path_buf();
    for _ in 0..n {
        store.pop();
    }
    Ok(store)
}

/// The names index of a store, name to identity. A store with no index holds no snapshot yet.
pub fn read_index(store: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = store.join(INDEX);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let v = from_canonical(&bytes).map_err(|r| format!("{}: {}", path.display(), r.0))?;
    let mut out = BTreeMap::new();
    for e in v.list() {
        let (Some(name), Some(id)) = (e.get("name").and_then(Value::as_str), e.get("identity").and_then(Value::as_str)) else {
            return Err(format!("{}: an entry without a name or an identity", path.display()));
        };
        if out.insert(name.to_string(), id.to_string()).is_some() {
            return Err(format!("{}: {name} is listed twice", path.display()));
        }
    }
    Ok(out)
}

/// Write a store's names index, in canonical form, sorted by name.
pub fn write_index(store: &Path, index: &BTreeMap<String, String>) -> Result<(), String> {
    let list = Value::List(index.iter().map(|(n, i)| Value::Map(Map(vec![
        ("identity".to_string(), Value::Str(i.clone())),
        ("name".to_string(), Value::Str(n.clone())),
    ]))).collect());
    let bytes = canonical(&list).map_err(|r| r.0)?;
    std::fs::create_dir_all(store).map_err(|e| e.to_string())?;
    // the index changes whole: a reader sees the old file or the new one, never a part
    let tmp = store.join(format!(".{INDEX}.{}", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, store.join(INDEX)).map_err(|e| e.to_string())
}

/// The file whose lock a store's names index changes under.
pub const LOCK: &str = ".names.lock";

/// Bind one name to an identity in a store's names index. Seals may run at once, so each takes the
/// store's lock, reads the index again under it, adds its own name and writes the index whole. No
/// seal loses another's name. The lock ends when the binding does.
pub fn bind(store: &Path, name: &str, identity: &str) -> Result<(), String> {
    std::fs::create_dir_all(store).map_err(|e| e.to_string())?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(store.join(LOCK)).map_err(|e| format!("{LOCK}: {e}"))?;
    lock.lock().map_err(|e| format!("{LOCK}: {e}"))?;
    let mut index = read_index(store)?;
    index.insert(name.to_string(), identity.to_string());
    write_index(store, &index)
}

/// The folder of the snapshot an identity names, found through the store's names index.
pub fn locate(store: &Path, identity: &str) -> Result<PathBuf, String> {
    let index = read_index(store)?;
    let name = index.iter().find(|(_, i)| i.as_str() == identity).map(|(n, _)| n)
        .ok_or_else(|| format!("{} names no snapshot {identity}", store.join(INDEX).display()))?;
    Ok(store.join(folder(name)?))
}

/// A snapshot folder's identity, name and store, from its root's bytes and the name it declares.
pub fn placed(dir: &Path) -> Result<(String, String, PathBuf), String> {
    let bytes = std::fs::read(dir.join("root.json")).map_err(|e| format!("root.json: {e}"))?;
    let root = from_canonical(&bytes).map_err(|r| format!("root.json: {}", r.0))?;
    let name = root.get("name").and_then(Value::as_str).ok_or("identity: the root declares no name")?.to_string();
    let store = store_of(dir, &name)?;
    Ok((digest(&bytes), name, store))
}

#[cfg(test)]
mod tests {
    /// Seals that bind at the same time each keep their name in the index.
    #[test]
    fn bindings_at_once_each_keep_their_name() {
        let store = std::env::temp_dir().join(format!("names-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&store);
        let threads: Vec<_> = (0..16).map(|n| {
            let store = store.clone();
            std::thread::spawn(move || bind(&store, &format!("d{n}.0@p.0:behavior"), &format!("{}{:02x}", "f".repeat(62), n)).unwrap())
        }).collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(read_index(&store).unwrap().len(), 16);
        let _ = std::fs::remove_dir_all(&store);
    }

    use super::*;

    #[test]
    fn names_give_folders() {
        assert_eq!(folder("local_unsigned.0:policy").unwrap(), PathBuf::from("local_unsigned.0/genesis/releases/0/policy"));
        assert!(folder("genesis.1@local_unsigned.0:policy").is_err());
        assert_eq!(folder("address_book.3@local_unsigned.1:binding").unwrap(), PathBuf::from("local_unsigned.1/address_book/releases/3/binding"));
        assert_eq!(system_folder("address_book.3@local_unsigned.1:binding").unwrap(), PathBuf::from("local_unsigned.1/address_book"));
        assert_eq!(folder("regression_suite.2@local_unsigned.0:manifest").unwrap(), PathBuf::from("federations/regression_suite/releases/2/manifest"));
        assert!(folder("regression_suite.2:manifest").is_err());
        assert_eq!(release_number("address_book.3@local_unsigned.1:binding").unwrap(), 3);
        assert!(folder("address_book.3@local_unsigned.1").is_err());
        assert!(folder("Address.1:policy").is_err());
        assert!(folder("a.01:policy").is_err());
        assert!(folder("a.1:other").is_err());
        assert!(development("address_book.3@local_unsigned.0:policy").unwrap());
        assert!(!development("address_book.3@local_unsigned.1:policy").unwrap());
        assert!(!development("address_book.0@local_unsigned.1:policy").unwrap());
        assert!(development("local_unsigned.0:policy").unwrap());
        assert!(!development("local_unsigned.1:policy").unwrap());
        assert_eq!(store_of(Path::new("/s/local_unsigned.0/genesis/releases/0/policy"), "local_unsigned.0:policy").unwrap(), PathBuf::from("/s"));
        assert!(store_of(Path::new("/s/local_unsigned.0/genesis/policy"), "local_unsigned.0:policy").is_err());
    }
}
