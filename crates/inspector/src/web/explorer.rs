//! A store is a directory of independent seals. Only the names index supplies paths.
//! URLs select already accepted identities, so different tabs never share a selection.
use super::{Page, Response, authored, canonical_text, definition, document, esc, map, route, rules};
use pgc_ri2_snapshot_format::{PARTS, Value, names};
use pgc_ri2_snapshot_inspector::{Inputs, Snapshot, access, fragments};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

mod systems;

const HOME: &str = r#"<a href="/">All Systems</a><a href="/seals">Explorer</a>"#;

pub(super) struct Store {
    seals: BTreeMap<String, Seal>,
    indexed: usize,
}

struct Seal {
    snap: Snapshot,
    name: names::Name,
    actor: String,
}

pub(super) fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Seal {
    fn open(dir: &Path, name: &str, id: &str, file: &Path, evidence: &Path) -> Result<(Self, String), String> {
        let path = dir.join(names::folder(name)?);
        let token = access::operator_token(&path, file)?;
        let snap = Snapshot::open(&path, Some(evidence))?;
        if snap.identity != id || snap.name != name {
            return Err("the index disagrees with the accepted root".into());
        }
        let actor = snap.token_holder()?;
        snap.standing(&actor)?;
        Ok((
            Self {
                snap,
                name: names::parse(name)?,
                actor,
            },
            token,
        ))
    }

    fn page<'a>(&'a self, evidence: &'a Path) -> Page<'a> {
        Page {
            snap: &self.snap,
            principal: &self.actor,
            evidence,
            used: vec![],
        }
    }

    fn link(&self, label: &str) -> String {
        format!(
            r#"<a href="/s/{}/" title="{}">{}</a>"#,
            self.snap.identity,
            self.snap.identity,
            esc(label)
        )
    }
}

impl Page<'_> {
    fn record_trace(self, trace: &mut Option<Vec<Value>>) {
        if let Some(trace) = trace {
            trace.push(map(vec![
                ("snapshot", Value::Str(self.snap.identity.clone())),
                ("reads", Value::List(self.used)),
            ]));
        }
    }

    // Only reveal artifact names that the seal's declared kind reads return.
    fn check_names(&mut self, inventory: &BTreeMap<String, String>) -> Result<(), String> {
        let mut names = BTreeSet::new();
        for entry in self.vocabulary()?.get("vocabulary").ok_or("Missing vocabulary")?.list().iter().filter(|e| authored(e)) {
            names.extend(self.identities(entry.str_at(&["kind"]).ok_or("Missing kind")?)?);
        }
        if !inventory.keys().all(|name| names.contains(name)) {
            return Err("Cannot compare seals without declared identities for every artifact".into());
        }
        Ok(())
    }
}

impl Store {
    pub(super) fn open(dir: &Path, file: &Path, evidence: &Path) -> Result<(Self, String), String> {
        let index = names::read_index(dir)?;
        let mut store = Self {
            seals: BTreeMap::new(),
            indexed: index.len(),
        };
        let mut token = String::new();
        for (name, id) in index {
            match Seal::open(dir, &name, &id, file, evidence) {
                Ok((seal, t)) => {
                    if !token.is_empty() && !access::same_token(&token, &t) {
                        return Err("the operator token changed while opening the store".into());
                    }
                    token = t;
                    store.seals.insert(id, seal);
                }
                Err(why) => eprintln!("Skipping {name}: {why}"),
            }
        }
        if store.seals.is_empty() {
            return Err("no indexed seals are available to this operator".into());
        }
        Ok((store, token))
    }

    pub(super) fn denied(&self, target: &str, evidence: &Path) -> Response {
        // Record a refusal against the requested seal, or one local seal for an index request.
        let id = target.split('/').nth(2).unwrap_or("");
        let seal = self
            .seals
            .get(id)
            .unwrap_or_else(|| self.seals.values().next().unwrap());
        let reason =
            "The explorer needs the operator cookie. Open the full URL printed at startup or use --serve --open.";
        let _ = seal
            .snap
            .determined::<()>(access::UNIDENTIFIED, evidence, "page:explorer", &Inputs::new(), |_| {
                Err(reason.into())
            });
        ("403 Forbidden", "text/html", document("Refused", reason, HOME, "", "/"))
    }

    pub(super) fn route(&self, target: &str, evidence: &Path) -> Response {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut trace = query.split('&').any(|key| key == "json").then(Vec::new);
        let missing = || {
            (
                "404 Not Found",
                "text/html",
                document("Unavailable", "No such page or available seal.", HOME, "", "/"),
            )
        };
        let result = if path == "/seals" || (path == "/" && query.split('&').any(|q|q.starts_with("from=")||q.starts_with("to="))) {
            self.index(query, evidence, &mut trace)
        } else if path == "/" || path.starts_with("/all/") {
            self.systems(path,query,evidence,&mut trace)
        } else if let Some((id, rest)) = target.strip_prefix("/s/").and_then(|p| p.split_once('/')) {
            let Some(seal) = self.seals.get(id) else {
                return missing();
            };
            return route(&seal.snap, &format!("/{rest}"), &seal.actor, evidence, true);
        } else if let Some((id, tab)) = path.strip_prefix("/family/").and_then(|p| p.split_once('/')) {
            let Some(seal) = self.seals.get(id) else {
                return missing();
            };
            if seal.name.part != names::MANIFEST || !matches!(tab, "rules" | "patterns") {
                return missing();
            }
            self.family(seal, tab, query, evidence, &mut trace)
        } else {
            return missing();
        };
        match result {
            Err(why) => (
                "400 Bad Request",
                "text/html",
                document("Unavailable", &esc(&why), HOME, "", "/"),
            ),
            Ok(html) => match trace {
                Some(reads) => ("200 OK", "application/json", canonical_text(&Value::List(reads)) + "\n"),
                None => ("200 OK", "text/html", html),
            },
        }
    }

    fn index(&self, query: &str, evidence: &Path, trace: &mut Option<Vec<Value>>) -> Result<String, String> {
        let param = |key| {
            query
                .split('&')
                .filter_map(|q| q.split_once('='))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v)
        };
        let mut groups = BTreeMap::new();
        let mut inventories = BTreeMap::new();
        let mut unique = BTreeSet::new();
        for (id, seal) in &self.seals {
            let mut page = seal.page(evidence);
            let inventory = seal.snap.artifact_versions(&page.snapshot_self()?)?;
            if param("from") == Some(id) || param("to") == Some(id) {
                page.check_names(inventory)?;
            }
            page.record_trace(trace);
            unique.extend(inventory.values());
            inventories.insert(id.as_str(), inventory);
            let n = &seal.name;
            let platform = n.platform.as_ref().unwrap_or(&n.own);
            let kind = if n.part == names::MANIFEST {
                "Federation"
            } else if n.platform.is_none() {
                "Platform"
            } else {
                "Domain"
            };
            let group = (
                kind != "Federation",
                kind,
                &n.own.system,
                format!("{}.{}", platform.system, platform.number),
            );
            groups
                .entry(group)
                .or_insert_with(BTreeMap::new)
                .entry(n.own.number)
                .or_insert_with(Vec::new)
                .push(seal);
        }
        let mut body = format!(
            r#"<div class=report><span><b>{}</b> of {} indexed seals · <b>{}</b> distinct artifact versions</span>
            <a href="/seals#compare">Compare seals ↓</a></div>
            <p class=muted>Open a seal to inspect it. Family rules follow the exact releases named by a manifest. Shared artifacts count once per digest.</p>"#,
            self.seals.len(),
            self.indexed,
            unique.len()
        );
        if self.seals.len() < self.indexed {
            body.push_str("<p class=muted>Some seals are unavailable. Each must pass acceptance and grant standing to its own operator. See the startup log for details.</p>");
        }
        body.push_str("<div class=catalog>");
        let mut options = vec![];
        for ((_, kind, system, platform), releases) in groups {
            write!(
                body,
                r#"<section><h2>{system}</h2><p class=muted>{kind} · {platform}</p>"#
            )
            .unwrap();
            for (i, (number, mut seals)) in releases.into_iter().rev().enumerate() {
                seals.sort_by_key(|s| PARTS.iter().position(|p| *p == s.name.part));
                let latest = if i == 0 { " <small>Latest</small>" } else { "" };
                write!(body, "<div class=release><b>R{number}{latest}</b>").unwrap();
                for s in seals {
                    let id = &s.snap.identity;
                    options.push(s);
                    write!(
                        body,
                        "<span>{} <small>{} of {}</small></span>",
                        s.link(&s.name.part),
                        s.snap.artifact_count(),
                        s.snap.leaves
                    )
                    .unwrap();
                    if s.name.part == names::MANIFEST {
                        write!(body, r#"<a href="/family/{id}/rules">Family rules →</a>"#).unwrap();
                    }
                }
                body.push_str("</div>");
            }
            body.push_str("</section>");
        }
        body.push_str(r#"</div><p class=muted>Counts show artifact leaves out of all leaves in each seal. Latest means the highest visible release number.</p>
            <h2 id=compare>Compare seals</h2><form class="filters compare" method=get action="/seals#compare">"#);
        for (key, label) in [("from", "From"), ("to", "To")] {
            write!(
                body,
                r#"<label>{label}<select required name="{key}"><option value="">Choose a seal</option>"#
            )
            .unwrap();
            for seal in &options {
                let id = &seal.snap.identity;
                let selected = if param(key) == Some(id) { " selected" } else { "" };
                write!(
                    body,
                    r#"<option value="{id}"{selected}>{}</option>"#,
                    esc(&seal.snap.name)
                )
                .unwrap();
            }
            body.push_str("</select></label>");
        }
        body.push_str("<button>Compare artifacts</button></form>");
        if let (Some(a), Some(b)) = (param("from"), param("to")) {
            let get = |key| inventories.get(key).copied().ok_or("Choose two available seals");
            let page = |key| self.seals.get(key).map(|seal| seal.page(evidence)).ok_or("Choose two available seals");
            let (mut old, mut new) = (page(a)?, page(b)?);
            let vocabulary = new.vocabulary()?;
            let mut types: BTreeMap<String, Value> = BTreeMap::new();
            compare(&mut body, (a, get(a)?), (b, get(b)?), &mut |id| {
                let (was, is) = (old.artifact_read(id)?, new.artifact_read(id)?);
                let kind = is.str_at(&["kind"]).unwrap_or("").to_string();
                if !types.contains_key(&kind) {
                    let found = definition(&vocabulary, &kind).map(|d| new.artifact_read(&d)).transpose()?;
                    types.insert(kind.clone(), found.and_then(|d| d.at(&["declaration", "fragments"]).cloned()).unwrap_or(Value::List(vec![])));
                }
                let empty = Value::List(vec![]);
                Ok(fragments::differences(was.get("declaration").unwrap_or(&empty), is.get("declaration").unwrap_or(&empty), types[&kind].list()))
            })?;
            old.record_trace(trace);
            new.record_trace(trace);
        }
        Ok(document("Snapshot explorer", &body, HOME, "", "/"))
    }

    fn family(
        &self,
        manifest: &Seal,
        tab: &str,
        query: &str,
        evidence: &Path,
        trace: &mut Option<Vec<Value>>,
    ) -> Result<String, String> {
        let mut page = manifest.page(evidence);
        let ids = page.identities("manifest")?;
        let [id] = ids.as_slice() else {
            return Err("Expected one manifest".into());
        };
        let declaration = page.artifact_read(id)?;
        let members = declaration
            .at(&["declaration", "members"])
            .ok_or("Missing member list")?
            .list();
        let mut family = vec![(manifest, page)];
        for member in members {
            let id = member.str_at(&["seal"]).ok_or("Missing member seal")?;
            let release = member.str_at(&["release"]).ok_or("Missing member release")?;
            let Some(seal) = self.seals.get(id) else {
                return Err(format!(
                    "The pinned seal for {release} is unavailable. No other release was substituted."
                ));
            };
            if !matches!(seal.name.part.as_str(), "binding" | "behavior")
                || member.str_at(&["domain"]) != Some(&seal.name.own.system)
                || seal.snap.name.split_once(':').map(|p| p.0) != Some(release)
            {
                return Err(format!("Member {release} disagrees with its pinned seal"));
            }
            family.push((seal, seal.page(evidence)));
        }
        let mut all = vec![];
        let mut seen = BTreeSet::new();
        let mut distinct = BTreeSet::new();
        let mut links = String::new();
        for (seal, mut page) in family {
            let inventory = seal.snap.artifact_versions(&page.snapshot_self()?)?;
            distinct.extend(inventory.values());
            page.collect_rules(&mut all, Some((inventory, &mut seen)))?;
            page.record_trace(trace);
            if seal.snap.identity != manifest.snap.identity {
                write!(links, "<span>{}</span>", seal.link(&seal.snap.name)).unwrap();
            }
        }
        let (title, html) = rules::render(all, query, tab == "patterns");
        let digest = &manifest.snap.identity;
        let nav = format!(
            r#"{HOME}<a href="/s/{digest}/members">Manifest members</a><a href="./rules">Family rules</a><a href="./patterns">Family patterns</a>"#
        );
        let body = format!(
            r#"<p>{} · {} pinned members · {} distinct artifact versions</p><div class=pins>{links}</div>{html}"#,
            manifest.link(&manifest.snap.name),
            members.len(),
            distinct.len()
        );
        Ok(document(
            &format!("Family {}", title.to_lowercase()),
            &body,
            &nav,
            "",
            &format!("/family/{digest}/"),
        ))
    }
}

type Inventory<'a> = (&'a str, &'a BTreeMap<String, String>);

/// Which artifacts two seals differ in. For each one both hold, `differs` gives the fragments and fields
/// that changed, so a changed grant shows by name.
fn compare(body: &mut String, (a, left): Inventory, (b, right): Inventory, differs: &mut dyn FnMut(&str) -> Result<Vec<String>, String>) -> Result<(), String> {
    let mut rows = String::new();
    let (mut added, mut removed, mut changed, mut unchanged) = (0, 0, 0, 0);
    for name in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
        let old = left.get(name);
        let new = right.get(name);
        let status = match (old, new) {
            (None, _) => {
                added += 1;
                "Added"
            }
            (_, None) => {
                removed += 1;
                "Removed"
            }
            _ if old != new => {
                changed += 1;
                "Changed"
            }
            _ => {
                unchanged += 1;
                continue;
            }
        };
        let link = |id: &str, value: Option<&String>| {
            value.map_or_else(
                || "—".into(),
                |digest| {
                    format!(
                        r#"<a href="/s/{id}/artifact/{}" title="{digest}"><code>{}…</code></a>"#,
                        rules::encode(name),
                        &digest[..12]
                    )
                },
            )
        };
        let within = if status == "Changed" { differs(name)?.iter().map(|f| format!("<code>{}</code>", esc(f))).collect::<Vec<_>>().join("<br>") } else { "—".into() };
        write!(
            rows,
            "<tr><td>{status}</td><td><code>{}</code></td><td>{within}</td><td>{}</td><td>{}</td></tr>",
            esc(name),
            link(a, old),
            link(b, new)
        )
        .unwrap();
    }
    write!(
        body,
        "<p>{added} added · {removed} removed · {changed} changed · {unchanged} unchanged</p>"
    )
    .unwrap();
    if !rows.is_empty() {
        write!(
            body,
            "<table><tr><th>Change</th><th>Artifact</th><th>Differs in</th><th>From</th><th>To</th></tr>{rows}</table>"
        )
        .unwrap();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_links_each_change_to_the_seal_that_contains_it() {
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        let left = BTreeMap::from([
            ("gone".into(), old.clone()),
            ("updated".into(), old.clone()),
            ("shared".into(), old.clone()),
        ]);
        let right = BTreeMap::from([
            ("new".into(), new.clone()),
            ("updated".into(), new.clone()),
            ("shared".into(), old),
        ]);
        let mut html = String::new();
        compare(&mut html, ("before", &left), ("after", &right), &mut |id| Ok(vec![format!("grant/{id}")])).unwrap();
        assert!(html.contains("<code>grant/updated</code>"));
        assert!(!html.contains("grant/new") && !html.contains("grant/shared"), "only an artifact both seals hold differs in a part");
        assert!(html.contains("1 added · 1 removed · 1 changed · 1 unchanged"));
        assert!(html.contains("/s/before/artifact/gone"));
        assert!(!html.contains("/s/after/artifact/gone"));
        assert!(html.contains("/s/after/artifact/new"));
        assert_eq!(html.matches("/artifact/updated").count(), 2);
        assert!(!html.contains("/artifact/shared"));
    }
}
