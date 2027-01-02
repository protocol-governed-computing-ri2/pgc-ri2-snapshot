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
//! 5. **Signatures.** Where the claimed profile asks for a signed snapshot, each snapshot carries the
//!    operator's signature, and one key signed them all. `--trust <public key file>` names the key the
//!    reader trusts. With none, the verifier prints the key, for the reader to compare.
//! 6. **Changed.** A first release lists every artifact of its head. A later release names its
//!    predecessor's head, which must lie on its own chain, and lists each artifact whose leaf
//!    differs between the two heads (RP14).
//!
//! 7. **Attestations.** The package attests at least one runtime (P6). Each attestation is named by
//!    its runtime's digest, names the head, and names a run record the package holds. That record
//!    ran against the head and found what the attestation says.
//! 8. **Predecessor.** A later release needs its predecessor's package beside it, in a folder named
//!    by the predecessor's identity. The verifier verifies that package first, and so the whole
//!    chain back to the first release. The predecessor releases the same system, and its head is
//!    the head this release names. So altering any past release breaks every release after it (P5).

use std::collections::BTreeSet;
use std::path::Path;

use crate::change_request::{self, Rule};
use pgc_ri2_snapshot_format::{accept, canonical_value, digest, from_canonical, names, signature, Value};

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

/// Verify the package in `dir`, trusting whichever key its signatures name.
pub fn verify(dir: &Path) -> Result<String, String> {
    verify_by(dir, None)
}

/// Verify the package in `dir` against the operator's public key the reader trusts, when they name
/// one. Gives the line to print, or the check that refused and why.
pub fn verify_by(dir: &Path, trusted: Option<&str>) -> Result<String, String> {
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
    // The package's snapshots sit by name, and its own names index binds each name to one identity (D42).
    let store = dir.join("snapshots");
    let snaps: BTreeSet<String> = names::read_index(&store).map_err(|e| format!("snapshots: {e}"))?.into_values().collect();
    let at_of = |id: &str| names::locate(&store, id).map_err(|e| format!("snapshots: {e}"));
    let mut signed = Vec::new();
    for s in &snaps {
        if signature::required(&accept::check(&at_of(s)?).map_err(|e| format!("snapshots: {s}: {e}"))?.profile) {
            signed.push(s);
        }
    }
    let head = str_of(&root, "head", "snapshots")?.to_string();
    // The release carries its name, and its head is a seal of that release (D42).
    let release_name = str_of(&root, "name", "snapshots")?;
    let head_name = names::placed(&at_of(&head)?)?.1;
    if head_name.rsplit_once(':').map(|(r, _)| r) != Some(release_name) {
        return Err(format!("snapshots: the release is named {release_name}, and its head is {head_name}"));
    }
    let mut chain = BTreeSet::new();
    let mut at = head.clone();
    while at != "none" {
        if !snaps.contains(&at) || !chain.insert(at.clone()) {
            return Err(format!("snapshots: the chain from the head names {at}, which the package does not hold"));
        }
        let r = from_canonical(&std::fs::read(at_of(&at)?.join("root.json")).map_err(|e| e.to_string())?).map_err(|r| r.0)?;
        at = r.str_at(&["provenance", "baseline"]).unwrap_or("none").to_string();
    }
    if let Some(off) = snaps.iter().find(|s| !chain.contains(*s)) {
        return Err(format!("snapshots: {off} is not on the chain from the head"));
    }

    // 5. signatures
    let mut key = trusted.map(String::from);
    for s in &signed {
        let at = at_of(s)?;
        let by = match &key {
            Some(k) => k.clone(),
            None => signature::named_key(&at).map_err(|e| format!("signatures: {s}: {e}"))?,
        };
        signature::verify(&at, &by).map_err(|e| format!("signatures: {s}: {e}"))?;
        key = Some(by);
    }
    let signed_by = if signed.is_empty() { String::new() } else { format!(", signed by {}", key.as_deref().unwrap_or("")) };

    // 6. changed
    let leaves = |at: &str| -> Result<std::collections::BTreeMap<String, String>, String> {
        let r = from_canonical(&std::fs::read(at_of(at)?.join("root.json")).map_err(|e| e.to_string())?).map_err(|r| r.0)?;
        Ok(pgc_ri2_snapshot_format::listed(&r)?.iter()
            .filter(|l| l.get("type").and_then(Value::as_str) == Some("artifact"))
            .filter_map(|l| Some((l.get("name")?.as_str()?.to_string(), l.get("digest")?.as_str()?.to_string())))
            .collect())
    };
    let said: Vec<&str> = root.get("changed").map(Value::strs).unwrap_or_default();
    let predecessor = str_of(&root, "predecessor", "changed")?.to_string();
    let now = leaves(&head)?;
    if predecessor == "none" {
        if !said.iter().copied().eq(now.keys().map(String::as_str)) {
            return Err("changed: a first release lists every artifact of its head, and this root does not".into());
        }
    } else {
        let before_head = str_of(&root, "predecessor_head", "changed")?.to_string();
        if before_head == head || !chain.contains(&before_head) {
            return Err(format!("changed: the predecessor's head {before_head} does not lie on the chain before the head"));
        }
        let before = leaves(&before_head)?;
        let names: BTreeSet<&String> = now.keys().chain(before.keys()).collect();
        let differ: Vec<&str> = names.into_iter().filter(|n| now.get(*n) != before.get(*n)).map(String::as_str).collect();
        if said != differ {
            return Err(format!("changed: {} artifacts differ from the predecessor's head, and the root lists {}", differ.len(), said.len()));
        }
    }

    // 7. attestations
    let attested: Vec<&String> = listed.iter().filter(|p| p.starts_with("attestations/")).collect();
    if attested.is_empty() {
        return Err("attestations: the package attests no runtime".into());
    }
    for path in &attested {
        let a = from_canonical(&read(&dir, path)?).map_err(|r| format!("attestations: {path}: {}", r.0))?;
        let digest = a.str_at(&["runtime", "digest"]).unwrap_or("");
        if path.as_str() != format!("attestations/{digest}.json") {
            return Err(format!("attestations: {path} is not named by its runtime's digest {digest}"));
        }
        if a.get("head").and_then(Value::as_str) != Some(head.as_str()) {
            return Err(format!("attestations: {path} names another head than {head}"));
        }
        let record = a.get("record").and_then(Value::as_str).unwrap_or("");
        let at = format!("evidence/{record}.json");
        if !listed.contains(&at) {
            return Err(format!("attestations: {path} names the record {record}, which the package does not hold"));
        }
        let r = from_canonical(&read(&dir, &at)?).map_err(|r| r.0)?;
        let det = r.get("determinative").ok_or(format!("attestations: {at} has no determinative part"))?;
        if det.get("record_type").and_then(Value::as_str) != Some("run_cases") || det.get("input_ref").and_then(Value::as_str) != Some(head.as_str()) {
            return Err(format!("attestations: {at} is no run of the cases against the head"));
        }
        if det.get("resulting_state") != a.get("held") {
            return Err(format!("attestations: {path} says the run held {}, and its record says {}",
                               a.str_at(&["held"]).unwrap_or("nothing"), det.str_at(&["resulting_state"]).unwrap_or("nothing")));
        }
    }

    // 8. predecessor: the package beside this one, verified first, so the whole chain holds
    let mut after = String::new();
    if predecessor != "none" {
        let beside = dir.parent().map(|p| p.join(&predecessor)).ok_or("predecessor: the package has no folder beside it")?;
        if !beside.is_dir() {
            return Err(format!("predecessor: the release {predecessor} is not beside this package"));
        }
        verify_by(&beside, trusted).map_err(|e| format!("predecessor: {predecessor}: {e}"))?;
        let before = from_canonical(&read(&beside, "release.json")?).map_err(|r| r.0)?;
        if before.get("system") != root.get("system") {
            return Err(format!("predecessor: {predecessor} releases another system"));
        }
        if before.get("head") != root.get("predecessor_head") {
            return Err(format!("predecessor: {predecessor} has another head than the one this release names"));
        }
        after = format!(", after release {predecessor}");
    }

    Ok(format!("verified release {id}: {} members, {} snapshots, {} runtime attested{signed_by}, head {head}{after}", listed.len(), snaps.len(), attested.len()))
}

/// The change requests the root lists, by path and text.
fn requirements(dir: &Path, root: &Value) -> Vec<(String, String)> {
    root.get("members").map(Value::list).unwrap_or(&[]).iter()
        .filter_map(|m| m.get("path").and_then(Value::as_str))
        .filter(|p| p.starts_with("requirements/change_requests/") && p.ends_with(".md"))
        .filter_map(|p| std::fs::read_to_string(dir.join(p)).ok().map(|t| (p.to_string(), t)))
        .collect()
}

/// Trace each named artifact of the package's head back to the rules behind it (P4), in order, one block
/// each. The package must verify first, once. The packaged change requests must hold each rule that an
/// artifact's provenance names, at its address and with its digest, and the packaged manifest must hold a
/// signed approval of the change that the rule stands in, by a key that `owner` appointed. A refusal names the artifact it stopped at.
pub fn trace(dir: &Path, owner: &str, identities: &[&str]) -> Result<String, String> {
    verify(dir)?;
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let root = from_canonical(&read(&dir, "release.json")?).map_err(|r| r.0)?;
    let head = str_of(&root, "head", "trace")?;
    let system = str_of(&root, "system", "trace")?;
    let leaves = accept::artifacts(&names::locate(&dir.join("snapshots"), head)?)?;
    let rules = change_request::rules(&requirements(&dir, &root)).map_err(|e| format!("trace: {e}"))?;
    let manifest = String::from_utf8(read(&dir, &format!("requirements/MANIFEST_{}.yaml", system.to_uppercase()))?).map_err(|e| e.to_string())?;
    let mut blocks = Vec::new();
    for identity in identities {
        blocks.push(trace_one(&rules, (&manifest, owner), head, &leaves, identity).map_err(|why| format!("{identity}: {why}"))?);
    }
    Ok(blocks.join("\n\n"))
}

fn trace_one(rules: &[Rule], (manifest, owner): (&str, &str), head: &str, leaves: &[(String, Value)], identity: &str) -> Result<String, String> {
    let (_, leaf) = leaves.iter().find(|(n, _)| n == identity).ok_or(format!("trace: the head holds no artifact {identity}"))?;
    let kind = leaf.str_at(&["envelope", "kind"]).unwrap_or("");
    let mut out = vec![format!("{identity}, of kind {kind}, in head {head}")];
    let prov = leaf.at(&["declaration", "provenance"]).ok_or(format!("trace: {identity} names no provenance"))?;
    if let Some(seed) = prov.get("seed").and_then(Value::as_str) {
        let items = prov.get("items").map(Value::strs).unwrap_or_default().join(", ");
        out.push(format!("  the platform seeded it from {seed}, items {items}"));
        out.push("  the platform's own ledger travels in the platform's release".into());
        return Ok(out.join("\n"));
    }
    let answers = prov.get("from").map(Value::list).unwrap_or(&[]);
    if answers.is_empty() {
        return Err(format!("trace: {identity} names no rule"));
    }
    for a in answers {
        let at = a.get("rule").and_then(Value::as_str).unwrap_or("");
        let d = a.get("digest").and_then(Value::as_str).unwrap_or("");
        let r = rules.iter().find(|r| r.address == at && r.digest == d).ok_or(format!("trace: no change request in the package holds the rule {at} with the digest {d}"))?;
        let by = change_request::approved_by(manifest, owner, r.change).map_err(|why| format!("trace: {why}, where the rule {at} stands"))?;
        out.push(format!("  {at} · {}", r.heading));
        out.push(format!("    in {}, approved by the holder of the key {by}, whom the owner appointed", r.file));
        out.extend(r.says.iter().map(|s| format!("    {s}")));
    }
    Ok(out.join("\n"))
}

/// The reading view of each named artifact of the package's head, in order. The package must
/// verify first, once.
pub fn view(dir: &Path, identities: &[&str]) -> Result<String, String> {
    verify(dir)?;
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let root = from_canonical(&read(&dir, "release.json")?).map_err(|r| r.0)?;
    let head = str_of(&root, "head", "view")?;
    let leaves = accept::artifacts(&names::locate(&dir.join("snapshots"), head)?)?;
    let mut out = String::new();
    for identity in identities {
        let (_, leaf) = leaves.iter().find(|(n, _)| n == identity).ok_or(format!("view: the head holds no artifact {identity}"))?;
        out.push_str(&pgc_ri2_snapshot_inspector::view(leaf));
    }
    Ok(out)
}
