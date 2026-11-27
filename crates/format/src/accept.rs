//! Acceptance checks 1 to 5 (SPECIFICATION.md §4), and reading a checked snapshot back.
//!
//! These checks need the format alone: identity, integrity, totality, the claimed profile and the
//! store index. Check 6 runs the composition rules again, so it lives with the rule evaluator in
//! construction. Every reader of a snapshot runs these checks before it trusts a leaf.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::{canonical, digest, from_canonical, leaf_path, Value};

/// The format a root declares. Construction writes it, and acceptance requires it.
pub const FORMAT: &str = "pgc-ri2-snapshot-v1";

/// The three parts of every system, in the order they seal (D41).
pub const PARTS: [&str; 3] = ["policy", "behavior", "binding"];

/// The digest of one part: the digest of the canonical form of its list of leaf entries.
pub fn part_digest(leaves: &[Value]) -> Result<String, String> {
    let bytes = canonical(&Value::List(leaves.to_vec())).map_err(|r| format!("a part's leaves have no canonical form: {}", r.0))?;
    Ok(digest(&bytes))
}

/// Every leaf entry a root lists: each member's parts in order, then the projections. Check the
/// tree on the way: members sorted and distinct, each member's parts in sealing order and distinct,
/// and each part's digest equal to the digest of its leaves (SPECIFICATION.md §3.3).
pub fn listed(root: &Value) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let mut last_member: Option<&str> = None;
    for m in root.get("members").map(Value::list).unwrap_or(&[]) {
        let member = m.get("member").and_then(Value::as_str).ok_or("integrity: a member without a name")?;
        if last_member.is_some_and(|l| l >= member) {
            return Err(format!("integrity: member {member} is out of order or listed twice"));
        }
        last_member = Some(member);
        let mut last_part: Option<usize> = None;
        for p in m.get("parts").map(Value::list).unwrap_or(&[]) {
            let part = p.get("part").and_then(Value::as_str).unwrap_or("");
            let at = PARTS.iter().position(|x| *x == part).ok_or_else(|| format!("integrity: member {member} lists part {part}, which is none of {}", PARTS.join(", ")))?;
            if last_part.is_some_and(|l| l >= at) {
                return Err(format!("integrity: member {member} lists part {part} out of order or twice"));
            }
            last_part = Some(at);
            let leaves = p.get("leaves").map(Value::list).unwrap_or(&[]);
            if leaves.is_empty() {
                return Err(format!("integrity: member {member} lists an empty {part} part"));
            }
            if p.get("digest").and_then(Value::as_str) != Some(part_digest(leaves)?.as_str()) {
                return Err(format!("integrity: the {part} part of {member} lists another digest than its leaves give"));
            }
            out.extend(leaves.iter().cloned());
        }
    }
    out.extend(root.get("projections").map(Value::list).unwrap_or(&[]).iter().cloned());
    Ok(out)
}

/// The parts a root holds, as (member, part).
pub fn parts_of(root: &Value) -> Vec<(String, String)> {
    root.get("members").map(Value::list).unwrap_or(&[]).iter().flat_map(|m| {
        let member = m.get("member").and_then(Value::as_str).unwrap_or("").to_string();
        m.get("parts").map(Value::list).unwrap_or(&[]).iter()
            .map(move |p| (member.clone(), p.get("part").and_then(Value::as_str).unwrap_or("").to_string())).collect::<Vec<_>>()
    }).collect()
}

/// A snapshot is complete when every member holds all three parts. Only a complete snapshot runs.
pub fn complete(root: &Value) -> bool {
    let members = root.get("members").map(Value::list).unwrap_or(&[]);
    !members.is_empty() && members.iter().all(|m| m.get("parts").map(Value::list).unwrap_or(&[]).len() == PARTS.len())
}

/// What checks 1 to 5 established about a snapshot.
pub struct Checked {
    /// The snapshot's identity: the digest of its root's bytes.
    pub identity: String,
    pub root: Value,
    /// The claimed profile's identity.
    pub claimed: String,
    /// The claimed profile's leaf.
    pub profile: Value,
    /// The names of the projection leaves.
    pub projections: Vec<String>,
    /// How many leaves the root lists.
    pub leaves: usize,
}

/// One leaf, read from disk and checked against the digest the root lists for it.
pub struct Leaf {
    pub name: String,
    pub leaf_type: String,
    /// The artifact's kind, for an artifact leaf.
    pub kind: Option<String>,
    pub path: PathBuf,
    pub digest: String,
    pub bytes: Vec<u8>,
}

fn root_of(dir: &Path) -> Result<(String, Value), String> {
    let root_bytes = std::fs::read(dir.join("root.json")).map_err(|e| format!("root.json: {e}"))?;
    let id = digest(&root_bytes);
    let root = from_canonical(&root_bytes).map_err(|r| format!("root.json: {}", r.0))?;
    Ok((id, root))
}

/// Whether a leaf of this type is stored once in a release folder, shared by the seals of the
/// release, rather than in the seal's own folder (D43). Artifacts and components are; a projection
/// belongs to its seal.
pub fn shared(leaf_type: &str) -> bool {
    leaf_type != "projection"
}

/// The release folders that may hold a seal's artifact and component leaves, nearest first: the
/// seal's own release folder, then the release folder of each seal down its baseline chain, as far
/// as the store's names index follows it (D43). A leaf is stored once, in the folder of the first
/// release that sealed those bytes, and every later seal reads it there.
pub fn holders(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut at = dir.to_path_buf();
    loop {
        let release = at.parent().ok_or_else(|| format!("{} sits in no release folder", at.display()))?.to_path_buf();
        if !out.contains(&release) {
            out.push(release);
        }
        let (id, root) = root_of(&at)?;
        let baseline = root.at(&["provenance", "baseline"]).and_then(Value::as_str).unwrap_or("none");
        if !seen.insert(id) || baseline == "none" {
            break;
        }
        let Ok((_, _, store)) = crate::names::placed(&at) else { break };
        match crate::names::locate(&store, baseline) {
            Ok(next) if next.join("root.json").is_file() => at = next,
            _ => break,
        }
    }
    Ok(out)
}

/// Read one listed leaf and check its digest against the root. A projection sits in the seal's
/// folder; an artifact or a component sits in the nearest release folder that holds those bytes.
fn read_listed(dir: &Path, holders: &[PathBuf], l: &Value) -> Result<Leaf, String> {
    let d = l.get("digest").and_then(Value::as_str).ok_or("integrity: a leaf without a digest")?;
    let name = l.get("name").and_then(Value::as_str).unwrap_or("");
    let leaf_type = l.get("type").and_then(Value::as_str).unwrap_or("");
    let kind = l.get("kind").and_then(Value::as_str);
    let path = leaf_path(leaf_type, name, kind).map_err(|r| format!("integrity: {}", r.0))?;
    let bytes = if shared(leaf_type) {
        holders.iter().find_map(|h| std::fs::read(h.join(&path)).ok().filter(|b| digest(b) == d))
            .ok_or_else(|| format!("integrity: leaf {name} ({}) with digest {d} is in no release folder down the chain", path.display()))?
    } else {
        let bytes = std::fs::read(dir.join(&path)).map_err(|e| format!("integrity: leaf {name} ({}): {e}", path.display()))?;
        if digest(&bytes) != d {
            return Err(format!("integrity: leaf {name} has digest {}, the root lists {d}", digest(&bytes)));
        }
        bytes
    };
    Ok(Leaf { name: name.into(), leaf_type: leaf_type.into(), kind: kind.map(String::from), path, digest: d.into(), bytes })
}

/// The artifact and component files of a release folder that no seal in it lists with those bytes
/// (D43). Acceptance refuses a release folder that holds any; construction removes them once a
/// development seal replaces the seal that listed them.
pub fn unlisted(release: &Path) -> Result<Vec<PathBuf>, String> {
    let mut listed_here: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for e in std::fs::read_dir(release).map_err(|e| format!("{}: {e}", release.display()))? {
        let seal = e.map_err(|e| e.to_string())?.path();
        if !seal.join("root.json").is_file() {
            continue;
        }
        let (_, root) = root_of(&seal)?;
        for l in listed(&root)? {
            let leaf_type = l.get("type").and_then(Value::as_str).unwrap_or("");
            if !shared(leaf_type) {
                continue;
            }
            let path = leaf_path(leaf_type, l.get("name").and_then(Value::as_str).unwrap_or(""), l.get("kind").and_then(Value::as_str)).map_err(|r| r.0)?;
            listed_here.entry(path).or_default().insert(l.get("digest").and_then(Value::as_str).unwrap_or("").to_string());
        }
    }
    let mut present = Vec::new();
    for folder in ["artifacts", "components"] {
        if release.join(folder).is_dir() {
            files_under(release, &release.join(folder), &mut present).map_err(|e| e.to_string())?;
        }
    }
    let mut out = Vec::new();
    for p in present {
        let bytes = std::fs::read(release.join(&p)).map_err(|e| e.to_string())?;
        if !listed_here.get(&p).is_some_and(|ds| ds.contains(&digest(&bytes))) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

/// Run acceptance checks 1 to 5. Refuse the snapshot whole at the first failure (SN-9).
pub fn check(dir: &Path) -> Result<Checked, String> {
    let (id, root) = root_of(dir)?;
    // The root declares its name, the folder follows the name, and the store's names index binds
    // the name to this identity (D42).
    let (_, name, store) = crate::names::placed(dir)?;
    match crate::names::read_index(&store)?.get(&name) {
        Some(bound) if *bound == id => {}
        Some(bound) => return Err(format!("identity: the names index binds {name} to {bound}, and the root's digest is {id}")),
        None => return Err(format!("identity: the names index of {} lists no {name}", store.display())),
    }
    if root.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(format!("root.json does not declare format {FORMAT}"));
    }
    let listed = listed(&root)?;
    let holders = holders(dir)?;
    let claimed = root.get("claimed_profile").and_then(Value::as_str).unwrap_or("").to_string();
    let mut profile: Option<Value> = None;
    let mut projections = Vec::new();
    let mut sizes: BTreeMap<String, (i64, String)> = BTreeMap::new();
    let mut store_index: Option<Vec<u8>> = None;
    let mut expected: Vec<PathBuf> = vec!["root.json".into()];
    for l in &listed {
        let leaf = read_listed(dir, &holders, l)?;
        if !shared(&leaf.leaf_type) {
            expected.push(leaf.path.clone());
        }
        if leaf.leaf_type == "component" {
            sizes.insert(leaf.digest.clone(), (leaf.bytes.len() as i64, leaf.leaf_type.clone()));
            continue;
        }
        let value = from_canonical(&leaf.bytes).map_err(|r| format!("integrity: leaf {}: {}", leaf.name, r.0))?;
        if leaf.leaf_type == "artifact" {
            if value.at(&["envelope", "identity"]).and_then(Value::as_str) != Some(leaf.name.as_str()) {
                return Err(format!("integrity: leaf {} declares another identity", leaf.name));
            }
            if value.at(&["envelope", "kind"]).and_then(Value::as_str) != leaf.kind.as_deref() {
                return Err(format!("integrity: leaf {} declares another kind than the root lists", leaf.name));
            }
            if leaf.name == claimed && leaf.kind.as_deref() == Some("platform_profile") {
                profile = Some(value);
            }
        }
        if leaf.leaf_type == "projection" {
            projections.push(leaf.name.clone());
        }
        if leaf.name == "store_index" && leaf.leaf_type == "projection" {
            store_index = Some(leaf.bytes);
        } else {
            sizes.insert(leaf.digest, (leaf.bytes.len() as i64, leaf.leaf_type));
        }
    }
    let mut present = Vec::new();
    files_under(dir, dir, &mut present).map_err(|e| e.to_string())?;
    present.sort();
    expected.sort();
    if present != expected {
        let extra: Vec<String> = present.iter().filter(|p| !expected.contains(p)).map(|p| p.display().to_string()).collect();
        return Err(format!("totality: the folder holds files the root does not list: {}", extra.join(", ")));
    }
    // The release folder holds the artifacts and components its seals store, and nothing else (D43).
    let release = dir.parent().ok_or("totality: the snapshot sits in no release folder")?;
    let extra = unlisted(release)?;
    if !extra.is_empty() {
        let shown: Vec<String> = extra.iter().map(|p| p.display().to_string()).collect();
        return Err(format!("totality: the release folder holds files no seal of it lists: {}", shown.join(", ")));
    }
    let Some(profile) = profile else {
        return Err(format!("claimed profile: {claimed} is not a platform profile leaf of this snapshot"));
    };
    if let Some(si) = store_index {
        let entries = from_canonical(&si).map_err(|r| r.0)?;
        let recorded: BTreeMap<String, (i64, String)> = entries.list().iter().map(|e| (
            e.get("digest").and_then(Value::as_str).unwrap_or("").to_string(),
            (match e.get("size") { Some(Value::Int(n)) => *n, _ => -1 }, e.get("leaf_type").and_then(Value::as_str).unwrap_or("").to_string()),
        )).collect();
        if recorded != sizes {
            return Err("integrity: the store index disagrees with the leaves".into());
        }
    }
    Ok(Checked { identity: id, leaves: listed.len(), root, claimed, profile, projections })
}

/// Every artifact a snapshot holds, by identity, in the order its root lists them. Each leaf's digest
/// is checked against the root.
pub fn artifacts(dir: &Path) -> Result<Vec<(String, Value)>, String> {
    let (_, root) = root_of(dir)?;
    let holders = holders(dir)?;
    let mut out = Vec::new();
    for l in listed(&root)? {
        if l.get("type").and_then(Value::as_str) != Some("artifact") {
            continue;
        }
        let leaf = read_listed(dir, &holders, &l)?;
        let value = from_canonical(&leaf.bytes).map_err(|r| format!("{}: {}", leaf.name, r.0))?;
        out.push((leaf.name, value));
    }
    Ok(out)
}

/// One leaf of a given type, found by its name, with its digest checked against the root. A
/// platform side effect's component shares its name with its artifact, so a component is read by
/// type and name together.
pub fn leaf_of(dir: &Path, leaf_type: &str, name: &str) -> Result<Leaf, String> {
    let (_, root) = root_of(dir)?;
    let all = listed(&root)?;
    let found = all.iter()
        .find(|l| l.get("name").and_then(Value::as_str) == Some(name) && l.get("type").and_then(Value::as_str) == Some(leaf_type))
        .ok_or_else(|| format!("the snapshot lists no {leaf_type} leaf named {name}"))?;
    read_listed(dir, &holders(dir)?, found)
}

/// One leaf of a snapshot, found by its name, with its digest checked against the root.
pub fn leaf(dir: &Path, name: &str) -> Result<Leaf, String> {
    let (_, root) = root_of(dir)?;
    let all = listed(&root)?;
    let found = all.iter()
        .find(|l| l.get("name").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| format!("the snapshot lists no leaf named {name}"))?;
    read_listed(dir, &holders(dir)?, found)
}

/// Every file under `dir`, as a path relative to `root`. Hidden files, whose names start with `.`,
/// are left out: they hold what an operating system or an editor keeps, and no leaf path starts
/// with `.` (SPECIFICATION.md §3.4).
fn files_under(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let path = e?.path();
        if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        if path.is_dir() {
            files_under(root, &path, out)?;
        } else {
            out.push(path.strip_prefix(root).unwrap().to_path_buf());
        }
    }
    Ok(())
}
