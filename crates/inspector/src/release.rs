//! `inspect --release <package>`: verify a release package before anyone reads it (P3, RP5, RP6).
//!
//! The checks run in order, and the first failure refuses the package whole. The verifier writes
//! nothing.
//!
//! 1. **Identity.** The folder's name is the SHA-256 of `release.json`, and those bytes are
//!    canonical.
//! 2. **Members.** Each member the root lists exists, and its digest matches. An evidence member is
//!    digested on its determinative part, so its observational part may differ.
//! 3. **Totality.** The folder holds no file the root leaves out. A name that starts with a dot,
//!    such as a Finder file, is ignored, as acceptance ignores it.
//! 4. **Snapshots.** Each snapshot passes acceptance checks 1 to 5. The chain from `head` through
//!    each root's `baseline` reaches every snapshot, and only those.
//! 5. **Changed.** A first release lists every artifact of its head. A later release's list waits
//!    for the release chain (P5).

use std::collections::BTreeSet;
use std::path::Path;

use pgc_ri2_snapshot_format::{accept, canonical_value, digest, from_canonical, Value};

/// The format a package root declares.
pub const FORMAT: &str = "pgc-ri2-release-v0";

fn read(dir: &Path, path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(dir.join(path)).map_err(|e| format!("{path}: {e}"))
}

fn files(base: &Path, dir: &Path, out: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        // a file whose name starts with a dot, such as a Finder file, is no member, as in acceptance
        if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        if p.is_dir() {
            files(base, &p, out)?;
        } else if let Ok(rel) = p.strip_prefix(base) {
            out.push(rel.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/"));
        }
    }
    Ok(())
}

fn str_of<'a>(v: &'a Value, key: &str, check: &str) -> Result<&'a str, String> {
    v.get(key).and_then(Value::as_str).ok_or(format!("{check}: the root has no {key}"))
}

/// Verify the package in `dir`. Gives the line to print, or the check that refused and why.
pub fn verify(dir: &Path) -> Result<String, String> {
    let dir = dir.canonicalize().map_err(|e| format!("identity: {}: {e}", dir.display()))?;

    // 1. identity
    let bytes = read(&dir, "release.json").map_err(|e| format!("identity: {e}"))?;
    let id = digest(&bytes);
    let named = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if named != id {
        return Err(format!("identity: the folder is named {named}, and the root's digest is {id}"));
    }
    let root = from_canonical(&bytes).map_err(|r| format!("identity: release.json: {}", r.0))?;
    if root.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(format!("identity: release.json does not declare format {FORMAT}"));
    }

    // 2. members
    let mut listed = BTreeSet::new();
    for m in root.get("members").map(Value::list).unwrap_or(&[]) {
        let path = str_of(m, "path", "members")?;
        let want = str_of(m, "digest", "members")?;
        if path.starts_with('/') || path.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            return Err(format!("members: {path} is no path inside the package"));
        }
        let b = read(&dir, path).map_err(|e| format!("members: missing {e}"))?;
        let got = if path.starts_with("evidence/") {
            let record = from_canonical(&b).map_err(|r| format!("members: {path}: {}", r.0))?;
            let det = record.get("determinative").ok_or(format!("members: {path} has no determinative part"))?;
            digest(&canonical_value(det).map_err(|r| format!("members: {path}: {}", r.0))?)
        } else {
            digest(&b)
        };
        if got != want {
            return Err(format!("members: {path} has digest {got}, and the root lists {want}"));
        }
        if !listed.insert(path.to_string()) {
            return Err(format!("members: the root lists {path} twice"));
        }
    }

    // 3. totality
    let mut present = Vec::new();
    files(&dir, &dir, &mut present).map_err(|e| format!("totality: {e}"))?;
    present.sort();
    if let Some(extra) = present.iter().find(|p| p.as_str() != "release.json" && !listed.contains(p.as_str())) {
        return Err(format!("totality: the package holds {extra}, which the root does not list"));
    }

    // 4. snapshots and their chain
    let snaps: BTreeSet<String> = std::fs::read_dir(dir.join("snapshots"))
        .map_err(|e| format!("snapshots: {e}"))?
        .filter_map(|e| e.ok().and_then(|e| e.file_name().to_str().map(String::from)))
        .filter(|n| !n.starts_with('.'))
        .collect();
    for s in &snaps {
        accept::check(&dir.join("snapshots").join(s)).map_err(|e| format!("snapshots: {s}: {e}"))?;
    }
    let head = str_of(&root, "head", "snapshots")?.to_string();
    let mut chain = BTreeSet::new();
    let mut at = head.clone();
    while at != "none" {
        if !snaps.contains(&at) || !chain.insert(at.clone()) {
            return Err(format!("snapshots: the chain from the head names {at}, which the package does not hold"));
        }
        let r = from_canonical(&read(&dir, &format!("snapshots/{at}/root.json"))?).map_err(|r| r.0)?;
        at = r.str_at(&["provenance", "baseline"]).unwrap_or("none").to_string();
    }
    if let Some(off) = snaps.iter().find(|s| !chain.contains(*s)) {
        return Err(format!("snapshots: {off} is not on the chain from the head"));
    }

    // 5. changed
    if str_of(&root, "predecessor", "changed")? == "none" {
        let r = from_canonical(&read(&dir, &format!("snapshots/{head}/root.json"))?).map_err(|r| r.0)?;
        let mut all: Vec<&str> = r.get("leaves").map(Value::list).unwrap_or(&[]).iter()
            .filter(|l| l.get("type").and_then(Value::as_str) == Some("artifact"))
            .filter_map(|l| l.get("name").and_then(Value::as_str))
            .collect();
        all.sort();
        let said: Vec<&str> = root.get("changed").map(Value::strs).unwrap_or_default();
        if said != all {
            return Err("changed: a first release lists every artifact of its head, and this root does not".into());
        }
    }

    Ok(format!("verified release {id}: {} members, {} snapshots, head {head}", listed.len(), snaps.len()))
}
