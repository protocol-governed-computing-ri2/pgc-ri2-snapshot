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
//! **A public copy may withhold the decision logs (RP12).** It keeps `release.json` byte for byte,
//! so it keeps the release identity, and lists what it withholds in `withheld.json` beside the root.
//! The verifier accepts a listed member that is absent only when `withheld.json` names it, and only
//! under `requirements/`. Every member it holds must still match its digest.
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

    // a public copy names what it withholds
    let withheld: BTreeSet<String> = match std::fs::read(dir.join("withheld.json")) {
        Err(_) => BTreeSet::new(),
        Ok(b) => {
            let w = from_canonical(&b).map_err(|r| format!("withheld: withheld.json: {}", r.0))?;
            w.get("withheld").map(Value::strs).unwrap_or_default().into_iter().map(String::from).collect()
        }
    };
    if let Some(bad) = withheld.iter().find(|p| !p.starts_with("requirements/")) {
        return Err(format!("withheld: a public copy withholds only requirements, and it names {bad}"));
    }

    // 2. members
    let mut listed = BTreeSet::new();
    for m in root.get("members").map(Value::list).unwrap_or(&[]) {
        let path = str_of(m, "path", "members")?;
        let want = str_of(m, "digest", "members")?;
        if path.starts_with('/') || path.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            return Err(format!("members: {path} is no path inside the package"));
        }
        if withheld.contains(path) {
            if dir.join(path).exists() {
                return Err(format!("withheld: {path} is named withheld, and the copy holds it"));
            }
            listed.insert(path.to_string());
            continue;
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
    if let Some(extra) = present.iter().find(|p| p.as_str() != "release.json" && p.as_str() != "withheld.json" && !listed.contains(p.as_str())) {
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

    let public = if withheld.is_empty() { String::new() } else { format!(", a public copy that withholds {}", withheld.len()) };
    Ok(format!("verified release {id}: {} members, {} snapshots, {} runtime attested{signed_by}{public}, head {head}{after}", listed.len(), snaps.len(), attested.len()))
}

/// The requirement files the root lists, by path and text.
fn requirements(dir: &Path, root: &Value) -> Vec<(String, String)> {
    root.get("members").map(Value::list).unwrap_or(&[]).iter()
        .filter_map(|m| m.get("path").and_then(Value::as_str))
        .filter(|p| p.starts_with("requirements/") && p.ends_with(".md"))
        .filter_map(|p| std::fs::read_to_string(dir.join(p)).ok().map(|t| (p.to_string(), t)))
        .collect()
}

/// The decision entry that confirms `digest` for `question`, as its lines.
fn entry<'a>(log: &'a str, question: &str, digest: &str) -> Option<Vec<&'a str>> {
    let mut current: Vec<&str> = Vec::new();
    let mut found = None;
    for line in log.lines().chain(std::iter::once("- question: end")) {
        if line.starts_with("- question: ") {
            if current.first() == Some(&format!("- question: {question}").as_str())
                && current.iter().any(|l| l.trim() == format!("answer_digest: {digest}")) {
                found = Some(current.clone());
            }
            current.clear();
        }
        current.push(line);
    }
    found
}

fn field<'a>(lines: &[&'a str], key: &str) -> Option<&'a str> {
    let at = lines.iter().position(|l| l.trim_start().starts_with(&format!("{key}:")))?;
    let v = lines[at].trim_start()[key.len() + 1..].trim();
    if v == ">-" || v == ">" || v == "|" {
        lines.get(at + 1).map(|l| l.trim())
    } else {
        Some(v)
    }
}

/// Trace each named artifact of the package's head back to the ledger questions behind it (P4), in
/// order, one block each. The package must verify first, once. Each answer an artifact's provenance
/// names must have an entry in the packaged decision log that confirms it. A refusal names the
/// artifact it stopped at.
pub fn trace(dir: &Path, identities: &[&str]) -> Result<String, String> {
    verify(dir)?;
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let root = from_canonical(&read(&dir, "release.json")?).map_err(|r| r.0)?;
    let head = str_of(&root, "head", "trace")?;
    let leaves = accept::artifacts(&names::locate(&dir.join("snapshots"), head)?)?;
    let mut blocks = Vec::new();
    for identity in identities {
        blocks.push(trace_one(&dir, &root, head, &leaves, identity).map_err(|why| format!("{identity}: {why}"))?);
    }
    Ok(blocks.join("\n\n"))
}

fn trace_one(dir: &Path, root: &Value, head: &str, leaves: &[(String, Value)], identity: &str) -> Result<String, String> {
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
    let ledger_id = prov.get("ledger").and_then(Value::as_str).ok_or(format!("trace: {identity} names no ledger"))?;
    let files = requirements(dir, root);
    let (ledger_path, ledger) = files.iter().find(|(_, t)| t.lines().any(|l| l.starts_with(&format!("identity: `{ledger_id}`"))))
        .ok_or(format!("trace: the package holds no ledger {ledger_id}"))?;
    let public = dir.join("withheld.json").exists();
    let log = files.iter().find(|(_, t)| t.lines().any(|l| l.starts_with("identity: ") && l.contains(&format!("· ledger `{ledger_id}`"))));
    match (log, public) {
        (Some((log_path, _)), _) => out.push(format!("  from the ledger {ledger_id}, {ledger_path}, confirmed in {log_path}")),
        (None, true) => out.push(format!("  from the ledger {ledger_id}, {ledger_path}; this public copy withholds its decision log")),
        (None, false) => return Err(format!("trace: the package holds no decision log for {ledger_id}")),
    }
    for a in prov.get("answers").map(Value::list).unwrap_or(&[]) {
        let q = a.get("question").and_then(Value::as_str).unwrap_or("");
        let d = a.get("digest").and_then(Value::as_str).unwrap_or("");
        let heading = ledger.lines().find(|l| l.starts_with('#') && l.trim_start_matches('#').trim_start().starts_with(&format!("{q} · ")))
            .map(|l| l.trim_start_matches('#').trim()).ok_or(format!("trace: the ledger asks no question {q}"))?;
        out.push(format!("  {heading}"));
        let Some((_, log)) = log else {
            out.push(format!("    answer {}…, its confirmation withheld", &d[..12]));
            continue;
        };
        let e = entry(log, q, d).ok_or(format!("trace: no entry in the decision log confirms answer {d} to {q}"))?;
        out.push(format!("    answer {}…, confirmed by {} ({}, {})", &d[..12], field(&e, "confirmed_by").unwrap_or("nobody named"),
                         field(&e, "confirmation").unwrap_or("?"), field(&e, "origin").unwrap_or("?")));
        if let Some(said) = field(&e, "designer_said") {
            out.push(format!("    the designer said: {said}"));
        }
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
