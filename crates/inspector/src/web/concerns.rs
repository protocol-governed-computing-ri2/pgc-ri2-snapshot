//! A platform by its concerns: each question about a run, with what this seal holds to answer it.
//!
//! The concerns organize, and they grant nothing (CA-6). A person keeps them in a catalog outside every seal, and
//! `--concerns <file>` names it. The inspector holds none of its own. Every artifact, count and setting on the page
//! comes from the seal, through its declared reads. Where the catalog and the seal disagree, the page says so, because
//! a reader may open an older release with a newer catalog.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use super::{esc, link, Page, Value};
use pgc_ri2_snapshot_inspector::{canonical_text, pretty};

#[derive(Default)]
struct Place {
    name: String,
    asks: String,
    kinds: Vec<String>,
    sections: Vec<String>,
    constitutions: Vec<String>,
}

#[derive(Default)]
struct Catalog {
    /// The kind that serves several concerns, with a section for each.
    in_sections: String,
    concerns: Vec<Place>,
    frame: Vec<Place>,
    /// Why a kind holds no artifact, by kind.
    empty: BTreeMap<String, String>,
    gaps: Vec<BTreeMap<String, String>>,
}

static CATALOG: OnceLock<Catalog> = OnceLock::new();

/// Read the catalog that `--concerns` names, once, before the server starts.
pub fn load(file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let _ = CATALOG.set(parse(&text).map_err(|why| format!("{}: {why}", file.display()))?);
    Ok(())
}

/// Whether the server was given a catalog, so the page has something to show.
pub(super) fn given() -> bool {
    CATALOG.get().is_some()
}

/// The catalog's one block, in the one layout it is written in. A line of any other form is refused.
fn parse(text: &str) -> Result<Catalog, String> {
    let block = text.split_once("```yaml\n").and_then(|(_, b)| b.split_once("\n```")).ok_or("it holds no yaml block")?.0;
    let mut catalog = Catalog::default();
    let mut part = "";
    for line in block.lines() {
        let other = || format!("no catalog of concerns holds the line {line:?}");
        if let Some(kind) = line.strip_prefix("in_sections: ") {
            catalog.in_sections = kind.into();
        } else if let Some(name) = line.strip_suffix(':').filter(|n| ["concerns", "frame", "empty_kinds", "gaps"].contains(n)) {
            part = name;
        } else if let Some(name) = line.strip_prefix("  - name: ") {
            let place = Place { name: name.into(), ..Place::default() };
            match part {
                "concerns" => catalog.concerns.push(place),
                "frame" => catalog.frame.push(place),
                _ => return Err(other()),
            }
        } else if let Some((field, value)) = line.strip_prefix("    ").and_then(|l| l.split_once(": ")) {
            let places = if part == "concerns" { &mut catalog.concerns } else { &mut catalog.frame };
            let place = places.last_mut().ok_or_else(other)?;
            let listed = || Some(value.strip_prefix('[')?.strip_suffix(']')?.split(", ").filter(|w| !w.is_empty()).map(String::from).collect::<Vec<_>>());
            match field {
                "asks" => place.asks = value.into(),
                "kinds" => place.kinds = listed().ok_or_else(other)?,
                "sections" => place.sections = listed().ok_or_else(other)?,
                "constitutions" => place.constitutions = listed().ok_or_else(other)?,
                _ => return Err(other()),
            }
        } else if let Some(entry) = line.strip_prefix("  - ").and_then(entry) {
            let has = |fields: &[&str]| entry.keys().map(String::as_str).collect::<BTreeSet<_>>() == fields.iter().copied().collect();
            match part {
                "empty_kinds" if has(&["kind", "because"]) => {
                    catalog.empty.insert(entry["kind"].clone(), entry["because"].clone());
                }
                "gaps" if has(&["concern", "in", "what", "because"]) => catalog.gaps.push(entry),
                _ => return Err(other()),
            }
        } else {
            return Err(other());
        }
    }
    if catalog.concerns.is_empty() {
        return Err("it names no concern".into());
    }
    Ok(catalog)
}

/// One entry, `{field: word, field: "a sentence, with a comma"}`.
fn entry(text: &str) -> Option<BTreeMap<String, String>> {
    let mut rest = text.strip_prefix('{')?.strip_suffix('}')?;
    let mut out = BTreeMap::new();
    while !rest.is_empty() {
        let (field, after) = rest.split_once(": ")?;
        let (value, more) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_at(after.find(',').unwrap_or(after.len())),
        };
        out.insert(field.to_string(), value.to_string());
        rest = if more.is_empty() { more } else { more.strip_prefix(", ")? };
    }
    Some(out)
}

/// A sentence of the catalog, with each word between backticks as code.
fn sentence(text: &str) -> String {
    text.split('`').enumerate().map(|(n, part)| if n % 2 == 1 { format!("<code>{}</code>", esc(part)) } else { esc(part) }).collect()
}

fn spaced(word: &str) -> String {
    esc(&word.replace('_', " "))
}

/// The fields of one section, a line for each. A field that holds fields of its own keeps its full form.
fn settings(section: &Value) -> String {
    let Value::Map(fields) = section else { return format!("<pre>{}</pre>", esc(&pretty(section))) };
    fields.0.iter().map(|(name, v)| match v {
        Value::Map(_) => format!("<details><summary><code>{}</code></summary><pre>{}</pre></details>", esc(name), esc(&pretty(v))),
        Value::Str(word) => format!("<code>{}</code>: {}<br>", esc(name), esc(word)),
        Value::List(_) if v.strs().len() == v.list().len() => format!("<code>{}</code>: {}<br>", esc(name), esc(&v.strs().join(", "))),
        _ => format!("<code>{}</code>: {}<br>", esc(name), esc(&canonical_text(v))),
    }).collect()
}

/// What the seal holds of the platform: each kind a person authors, with its code, its track and its artifacts.
struct Held {
    code: String,
    track: String,
    ids: Vec<String>,
}

impl Page<'_> {
    /// The page, with its links under `base`: this seal's own pages, or the seal's pages from the view of all systems.
    pub(super) fn concerns(&mut self, base: &str) -> Result<(String, String), String> {
        let catalog = CATALOG.get().ok_or("nobody gave this server the concerns: start it with --concerns <file>")?;
        let vocabulary = self.vocabulary()?;
        let mut held: BTreeMap<String, Held> = BTreeMap::new();
        for e in vocabulary.get("vocabulary").map(Value::list).unwrap_or_default() {
            let (Some(kind), Some(code), Some("platform"), Some(track)) = (e.str_at(&["kind"]), e.str_at(&["code"]), e.str_at(&["road"]), e.str_at(&["track"])) else { continue };
            let ids = self.identities(kind)?.into_iter().filter(|i| i.starts_with("platform::")).collect();
            held.insert(kind.into(), Held { code: code.into(), track: track.into(), ids });
        }
        // the one artifact that serves several concerns. A policy part holds none yet
        let split = match held.get(&catalog.in_sections).and_then(|h| h.ids.first()).cloned() {
            Some(id) => self.artifact_read(&id)?.get("declaration").cloned().map(|d| (id, d)),
            None => None,
        };
        let laws = held.get("platform_constitution").map(|h| h.ids.clone()).unwrap_or_default();

        let mut body = String::from("<p>Follow one run, and ask what crosses its edge. Each crossing is one concern, and a frame serves them all.</p>\
<p class=muted>The concerns come from outside the seal, and they grant nothing. Every artifact, count and setting below comes from this seal.</p>");
        let wrong = disagreements(catalog, &held, split.as_ref().map(|(_, d)| d), &laws);
        if !wrong.is_empty() {
            body.push_str(&format!("<p class=refused>The catalog and this seal disagree, so this page is not the whole platform:</p><ul>{}</ul>",
                wrong.iter().map(|w| format!("<li>{w}</li>")).collect::<String>()));
        }
        for (title, places) in [("The concerns", &catalog.concerns), ("The frame", &catalog.frame)] {
            body.push_str(&format!("<h2>{title}</h2><table><tr><th></th><th>The question it answers</th><th>Policy</th><th>Behavior</th><th>Binding</th></tr>"));
            for p in places {
                body.push_str(&format!("<tr><td><a href=\"./concerns#{}\"><b>{}</b></a></td><td>{}</td>", self.anchor(p), esc(&p.name), esc(&p.asks)));
                for track in ["policy", "behavior", "binding"] {
                    let mut cell: Vec<String> = p.kinds.iter().filter_map(|k| Some((k, held.get(k).filter(|h| h.track == track)?)))
                        .map(|(k, h)| format!("<a href=\"./kind/{}\">{}</a>: {}", esc(k), spaced(k), h.ids.len())).collect();
                    if split.is_some() && held[&catalog.in_sections].track == track {
                        cell.extend(p.sections.iter().map(|s| spaced(s)));
                    }
                    body.push_str(&format!("<td>{}</td>", if cell.is_empty() { "—".into() } else { cell.join("<br>") }));
                }
                body.push_str("</tr>");
            }
            body.push_str("</table>");
        }
        for p in catalog.concerns.iter().chain(&catalog.frame) {
            body.push_str(&self.place(p, catalog, &held, split.as_ref(), &laws));
        }
        for page in ["kind", "artifact"] {
            body = body.replace(&format!("href=\"./{page}/"), &format!("href=\"{base}/{page}/"));
        }
        Ok(("Concerns".into(), body))
    }

    /// Where a concern stands on the page. It names the seal too, because one page may show several platforms.
    fn anchor(&self, p: &Place) -> String {
        format!("{}-{}", self.snap.identity.get(..12).unwrap_or(""), esc(&p.name))
    }

    /// One concern: its question, what the seal holds for it, its rules, and what no artifact states yet.
    fn place(&self, p: &Place, catalog: &Catalog, held: &BTreeMap<String, Held>, split: Option<&(String, Value)>, laws: &[String]) -> String {
        let mut out = format!("<h2 id=\"{}\">{}</h2><p>{}</p>", self.anchor(p), esc(&p.name), esc(&p.asks));
        let mut rows = String::new();
        for (kind, h) in p.kinds.iter().filter_map(|k| Some((k, held.get(k)?))) {
            let links = h.ids.iter().map(|i| link(i)).collect::<Vec<_>>().join("<br>");
            let holds = match h.ids.len() {
                0 => catalog.empty.get(kind).map_or_else(|| "none in this seal".into(), |why| format!("none. {}", sentence(why))),
                // a library is for looking up, so it opens on demand
                n if n > 12 => format!("<details><summary>{n} artifacts</summary>{links}</details>"),
                _ => links,
            };
            rows.push_str(&format!("<tr><td><code>{}</code> <a href=\"./kind/{}\">{}</a></td><td>{holds}</td></tr>", esc(&h.code), esc(kind), spaced(kind)));
        }
        if let Some((id, d)) = split {
            for s in &p.sections {
                let Some(says) = d.get(s) else { continue };
                let from = d.at(&["provenance", "items", s]).map(|l| l.strs().join(", ")).unwrap_or_default();
                rows.push_str(&format!("<tr><td>{}<br>section {}</td><td>{}<span class=muted>Ledger {}</span></td></tr>", link(id), spaced(s), settings(says), esc(&from)));
            }
        }
        out.push_str(&if rows.is_empty() { "<p>No artifact of this seal has its home here.</p>".into() } else { format!("<table><tr><th>Kind or section</th><th>What this seal holds</th></tr>{rows}</table>") });
        let rules: Vec<String> = p.constitutions.iter().map(|c| format!("platform::PPCN_{c}")).filter(|c| laws.contains(c)).map(|c| link(&c)).collect();
        if !rules.is_empty() {
            out.push_str(&format!("<p>Its rules: {}</p>", rules.join(", ")));
        }
        let gaps: String = catalog.gaps.iter().filter(|g| g["concern"] == p.name)
            .map(|g| format!("<li><b>{}:</b> {}. {}.</li>", if g["in"] == "code" { "Decided in code alone" } else { "Missing" }, sentence(&g["what"]), sentence(&g["because"]))).collect();
        if !gaps.is_empty() {
            out.push_str(&format!("<p class=muted>What no artifact states, as the catalog tells it:</p><ul>{gaps}</ul>"));
        }
        out
    }
}

/// Everything the seal holds without a home, or with two, and every home that names what the seal lacks.
fn disagreements(catalog: &Catalog, held: &BTreeMap<String, Held>, split: Option<&Value>, laws: &[String]) -> Vec<String> {
    let places = || catalog.concerns.iter().chain(&catalog.frame);
    let mut wrong = Vec::new();
    let mut compare = |what: &str, named: Vec<&String>, real: BTreeSet<String>| {
        let once: BTreeSet<String> = named.iter().map(|n| n.to_string()).collect();
        wrong.extend(once.iter().filter(|n| named.iter().filter(|m| **m == *n).count() > 1).map(|n| format!("the {what} {} has two homes", esc(n))));
        wrong.extend(real.difference(&once).map(|n| format!("the {what} {} has no home", esc(n))));
        wrong.extend(once.difference(&real).map(|n| format!("the catalog names the {what} {}, which this seal lacks", esc(n))));
    };
    let mut kinds: Vec<&String> = places().flat_map(|p| &p.kinds).collect();
    kinds.push(&catalog.in_sections);
    compare("kind", kinds, held.keys().cloned().collect());
    if let Some(Value::Map(d)) = split {
        compare("section", places().flat_map(|p| &p.sections).collect(), d.0.iter().map(|(k, _)| k).filter(|k| *k != "provenance").cloned().collect());
    }
    compare("constitution", places().flat_map(|p| &p.constitutions).collect(), laws.iter().filter_map(|l| l.strip_prefix("platform::PPCN_")).map(String::from).collect());
    wrong
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "# C\n\n```yaml\nin_sections: model\nconcerns:\n  - name: Reach\n    asks: What does it reach?\n    kinds: [door, port]\n    sections: [effects]\n    constitutions: [COMPONENT]\nframe:\n  - name: Rules\n    asks: What must hold?\n    kinds: []\n    constitutions: []\nempty_kinds:\n  - {kind: port, because: \"None yet, so far\"}\ngaps:\n  - {concern: Reach, in: code, what: \"A call ends, after 30 seconds\", because: \"Nobody asks\"}\n```\n";

    fn of(track: &str, ids: &[&str]) -> Held {
        Held { code: "PBXX".into(), track: track.into(), ids: ids.iter().map(|i| i.to_string()).collect() }
    }

    #[test]
    fn the_catalog_reads_in_its_one_layout_and_in_no_other() {
        let c = parse(TEXT).unwrap();
        assert_eq!((c.in_sections.as_str(), c.concerns.len(), c.frame.len()), ("model", 1, 1));
        assert_eq!(c.concerns[0].kinds, ["door", "port"]);
        assert!(c.frame[0].kinds.is_empty());
        assert_eq!(c.empty["port"], "None yet, so far");
        assert_eq!(c.gaps[0]["what"], "A call ends, after 30 seconds");
        assert_eq!(sentence("the door `A_B` & more"), "the door <code>A_B</code> &amp; more");
        for (from, to) in [("    asks: What must", "    says: What must"), ("[door, port]", "door"), ("in: code, ", ""), ("gaps:", "holes:"), ("```yaml", "```json")] {
            assert!(parse(&TEXT.replacen(from, to, 1)).is_err(), "{to}");
        }
    }

    #[test]
    fn a_seal_the_catalog_does_not_fit_is_named() {
        let c = parse(TEXT).unwrap();
        let laws = vec!["platform::PPCN_COMPONENT".to_string()];
        let mut held = BTreeMap::from([("door".to_string(), of("behavior", &[])), ("port".to_string(), of("policy", &[])), ("model".to_string(), of("behavior", &[]))]);
        assert!(disagreements(&c, &held, None, &laws).is_empty());
        held.remove("port");
        held.insert("budget".into(), of("behavior", &["platform::PBBG_A"]));
        let wrong = disagreements(&c, &held, None, &["platform::PPCN_COMPONENT".into(), "platform::PPCN_RUNTIME".into()]);
        assert_eq!(wrong, ["the kind budget has no home", "the catalog names the kind port, which this seal lacks", "the constitution RUNTIME has no home"]);
    }
}
