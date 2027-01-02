//! Who may run what, from the people outward: each actor, the workflows a grant lets them start, and what
//! those workflows do to records. `authority.rs` says who may change the rules.
//!
//! Every fact comes from a declared read. The inspector joins the facts itself, and the page says so.
//! It also lists what the declarations leave open, so a gap shows as a gap.
use super::{Page, Value, esc};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// The four things a state operation can do to a record, by its declared verb.
const VERBS: [(&str, &str); 4] = [("create", "C"), ("read", "R"), ("update", "U"), ("delete", "D")];

pub(super) fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.str_at(&[key]).unwrap_or("")
}

pub(super) fn list<'a>(v: &'a Value, path: &[&str]) -> &'a [Value] {
    v.at(path).map(Value::list).unwrap_or_default()
}

pub(super) fn strs<'a>(v: &'a Value, path: &[&str]) -> Vec<&'a str> {
    v.at(path).map(|l| l.strs()).unwrap_or_default()
}

pub(super) fn owner(id: &str) -> &str {
    id.split_once("::").map_or("", |(ns, _)| ns)
}

/// `accept_kyc` reads as `accept kyc`, escaped.
pub(super) fn words(s: &str) -> String {
    esc(&s.replace('_', " "))
}

pub(super) fn title(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |first| words(&(first.to_uppercase().collect::<String>() + c.as_str())))
}

/// `web_shop::DPRT_ORDER` reads as `order`, and `web_shop::DBWF_PAY_ORDER#EV/order_paid` as `order paid`.
fn noun(id: &str) -> String {
    if let Some((_, fragment)) = id.split_once('#') {
        return words(fragment.rsplit('/').next().unwrap_or(fragment));
    }
    let name = id.split_once("::").map_or(id, |(_, n)| n);
    words(&name.split_once('_').map_or(name, |(_, n)| n).to_lowercase())
}

pub(super) fn to(base: &str, id: &str, label: &str) -> String {
    format!(r#"<a href="{base}/artifact/{}" title="{}">{label}</a>"#, esc(id), esc(id))
}

/// What this page answers, with a link to its gaps.
pub(super) fn heading(path: &str, gaps: &Gaps) -> String {
    gaps.link(path) + "<p class=muted>Start from a person. Each card says how the platform knows them, what they may do, what that does to records and what still limits them. The inspector joins these facts from declared reads. Who may change the rules stands on the <a href=./authority>Authority</a> page.</p>"
}

/// What the declarations leave open. An entry carries the text and where it was found.
#[derive(Default)]
pub(super) struct Gaps(BTreeMap<String, BTreeSet<String>>);

/// The page of a seal that holds nothing this view could check. It claims no result about gaps.
pub(super) const NOTHING: &str = "<p>This seal identifies no actor, so nobody may start anything from it. Open a domain’s binding seal.</p>";

impl Gaps {
    /// The link from the top of a page to its gaps, when it has any.
    pub(super) fn link(&self, path: &str) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        format!(r#"<a class=toGaps href="{path}#gaps">{} in the data model ↓</a>"#, count(self.0.len(), "gap"))
    }

    pub(super) fn add(&mut self, gap: &str, found: String) {
        let places = self.0.entry(gap.to_owned()).or_default();
        if !found.is_empty() {
            places.insert(found);
        }
    }

    pub(super) fn render(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let mut out = format!("<h2 id=gaps>Gaps in the data model <span>{}</span></h2><p class=muted>Each entry is a question that this view should answer and that the declarations or the declared reads leave open.</p><ul class=gaps>", self.0.len());
        for (gap, places) in &self.0 {
            write!(out, "<li>{gap}").unwrap();
            if !places.is_empty() {
                write!(out, "<details><summary>Found in {}</summary>{}</details>", places.len(),
                    places.iter().cloned().collect::<Vec<_>>().join("<br>")).unwrap();
            }
            out.push_str("</li>");
        }
        out + "</ul>"
    }
}

struct Effect {
    verb: String,
    record: String,
    says: String,
}

/// One start path of one workflow.
struct Start {
    actors: Vec<String>,
    how: String,
    reason: String,
    needs: Vec<String>,
    grant: String,
    workflow: String,
    operation: String,
    effects: Vec<Effect>,
    /// Limits that hold for everyone, then the guard's alternatives, of which one must hold.
    limits: Vec<String>,
    guards: Vec<Vec<Value>>,
}

struct Actor {
    decl: Value,
    identification: Option<(String, Value)>,
}

fn verb_chip(verb: &str, on: bool, why: &str) -> String {
    let letter = VERBS.iter().find(|(v, _)| *v == verb).map_or("?", |(_, l)| l);
    if on {
        format!(r#"<abbr class="verb {}" title="{}">{letter}</abbr>"#, esc(verb), esc(why))
    } else {
        "<span class=verb aria-hidden=true>·</span>".into()
    }
}

/// The trigger of a start path that no person fires, in words.
fn automatic(path: &Value, base: &str) -> Option<String> {
    if let Some(e) = path.get("event") {
        let id = field(e, "event");
        return Some(format!("When {} happens", to(base, id, &noun(id))));
    }
    if let Some(r) = path.get("reply") {
        let contract = field(r, "contract");
        return Some(format!("When {} answers {} with <i>{}</i>", words(owner(contract)), noun(contract), words(field(r, "outcome"))));
    }
    let d = path.get("deadline")?;
    let record = field(d, "record");
    Some(format!("When a {} stays <i>{}</i> too long", to(base, record, &noun(record)), words(field(d, "state"))))
}

impl Page<'_> {
    /// The execution view: one section for each domain whose grants this seal holds.
    pub(super) fn people(&mut self, base: &str, gaps: &mut Gaps) -> Result<String, String> {
        let mut actors = BTreeMap::new();
        for id in self.identities("actor")? {
            let decl = self.artifact_read(&id)?.get("declaration").cloned().ok_or("Missing actor")?;
            actors.insert(id, Actor { decl, identification: None });
        }
        let known = self.identities("domain_identification")?;
        if known.is_empty() {
            return Ok(NOTHING.into());
        }
        for id in known {
            let decl = self.artifact_read(&id)?.get("declaration").cloned().ok_or("Missing identification")?;
            if let Some(actor) = actors.get_mut(field(&decl, "identifies")) {
                actor.identification = Some((id, decl));
            }
        }
        let mut constitutions = BTreeMap::new();
        for id in self.identities("domain_constitution")? {
            let decl = self.artifact_read(&id)?.get("declaration").cloned().ok_or("Missing constitution")?;
            constitutions.insert(owner(&id).to_owned(), (id, decl));
        }
        let mut verbs = BTreeMap::new();
        let mut starts: BTreeMap<String, Vec<Start>> = BTreeMap::new();
        for workflow in self.identities("atomic_workflow")? {
            let wf = self.artifact_read(&workflow)?.get("declaration").cloned().ok_or("Missing workflow")?;
            let operation = wf.str_at(&["intent", "operation"]).unwrap_or("").to_owned();
            for path in list(&wf, &["TI"]) {
                let grant = list(&wf, &["GS"]).iter().find(|g| field(g, "path") == field(path, "path")).ok_or("Missing grant")?;
                let mut limits = vec![];
                let (mut who, mut needs, mut how) = (vec![], vec![], String::new());
                if path.get("command").is_some() {
                    who = strs(grant, &["actors"]).into_iter().map(String::from).collect();
                    needs = strs(grant, &["needs"]).into_iter().map(String::from).collect();
                    how = "by asking".into();
                    if let Some(a) = grant.get("account") {
                        let record = field(a, "record_type");
                        let none = if field(a, "if_none") == "refuse" { "they need one first" } else { "they may start without one" };
                        limits.push(format!("Acts through their own {} record; {none}", to(base, record, &noun(record))));
                    }
                } else if let Some(s) = path.get("service") {
                    who = vec![field(grant, "from").to_owned()];
                    how = format!("through {}", to(base, field(s, "contract"), &noun(field(s, "contract"))));
                } else if let Some(text) = automatic(path, base) {
                    how = text;
                } else {
                    gaps.add("A start path has a trigger that this view does not know.", to(base, &workflow, &esc(&workflow)));
                }
                let (mut effects, mut guards) = (Vec::<Effect>::new(), Vec::<Vec<Value>>::new());
                for step in list(&wf, &["ST"]) {
                    if let Some(asked) = step.str_at(&["ask"]) {
                        limits.push(format!("Asks {} for {} on the way", words(owner(asked)), noun(asked)));
                    }
                    let Some(state) = step.str_at(&["state"]) else { continue };
                    if !verbs.contains_key(state) {
                        let verb = self.artifact_read(state)?.str_at(&["declaration", "verb"]).unwrap_or("").to_owned();
                        verbs.insert(state.to_owned(), verb);
                    }
                    let (verb, record) = (verbs[state].clone(), field(step, "record_type").to_owned());
                    let change = list(&wf, &["intent", "affects"]).iter()
                        .find(|a| verb != "read" && a.str_at(&["target"]) == Some(&record));
                    let mut says = change.map(|a| {
                        let from = match a.get("from") {
                            Some(Value::Str(one)) => words(one),
                            Some(many) if many.strs().len() > 3 => format!("any of {} states", many.strs().len()),
                            Some(many) => many.strs().into_iter().map(words).collect::<Vec<_>>().join(" or "),
                            None => String::new(),
                        };
                        format!("{from} → {}", words(field(a, "change")))
                    }).unwrap_or_default();
                    let erased = strs(step, &["erases"]).len();
                    if erased > 0 {
                        write!(says, ", erases {erased} fields").unwrap();
                    }
                    if !effects.iter().any(|e| e.verb == verb && e.record == record) {
                        effects.push(Effect { verb, record, says });
                    }
                }
                guards.extend(list(&wf, &["GD"]).iter().filter(|g| g.get("any_of").is_some()).map(|g| list(g, &["any_of"]).to_vec()));
                let tests: usize = list(&wf, &["GD"]).iter().map(|g| list(g, &["tests"]).len()).sum();
                if tests > 0 {
                    limits.push(format!("Must pass {}", to(base, &workflow, &format!("{} of what they give", count(tests, "test")))));
                }
                if let Some((source, decl)) = constitutions.get(owner(&workflow)) {
                    for s in list(decl, &["separations"]) {
                        if strs(s, &["operations"]).contains(&operation.as_str()) {
                            let own = if field(s, "own_record") == "refused" { "Never on their own record" } else { "Their own record is allowed" };
                            limits.push(format!("{own} {}", to(base, source, &esc(field(s, "requirement")))));
                        }
                    }
                }
                for a in &who {
                    if !actors.contains_key(a) {
                        gaps.add("A grant admits an actor that no declaration in the seal describes.", to(base, &workflow, &esc(a)));
                    }
                }
                starts.entry(owner(&workflow).to_owned()).or_default().push(Start {
                    actors: who, how, needs, reason: field(grant, "reason").to_owned(),
                    grant: format!("{workflow}#GS/{}", field(grant, "path")), workflow: workflow.clone(),
                    operation: operation.clone(), effects, limits, guards,
                });
            }
        }
        if starts.is_empty() {
            return Ok(NOTHING.into());
        }
        for (id, a) in &actors {
            if a.identification.is_none() {
                gaps.add("Nothing says how the platform knows an actor.", to(base, id, &esc(id)));
            }
            if !starts.values().flatten().any(|s| s.actors.contains(id)) {
                gaps.add("An actor is declared, and no grant lets them start anything. Either a grant is missing, or the actor only answers requests and nothing says so.", to(base, id, &esc(id)));
            }
            if field(&a.decl, "kind") == "role" {
                gaps.add("Nothing in a snapshot says <b>who holds a role</b>. The runtime store keeps the holdings, and no declared read returns them.", to(base, id, &words(&format!("{} in {}", field(&a.decl, "actor"), owner(id)))));
                gaps.add("Nothing declares <b>who may assign or revoke a role</b>. The runtime gives that to the domain’s stakeholder, at the address in the domain’s authority, by its own code.", String::new());
            }
        }
        gaps.add("<b>No declared read answers “what may this person do?”</b> The inspector joins actors, grants and workflows itself, so this page is its answer and not the snapshot’s.", String::new());
        let mut out = String::new();
        for (domain, starts) in &starts {
            write!(out, "<h2>{}</h2>", esc(domain)).unwrap();
            let mut mine: Vec<_> = actors.iter().filter(|(id, _)| owner(id) == domain).collect();
            let rank = |a: &Actor| ["person", "role", "member"].iter().position(|k| *k == field(&a.decl, "kind")).unwrap_or(9);
            mine.sort_by_key(|(id, a)| (rank(a), id.as_str()));
            out.push_str(&matrix(base, &mine, starts));
            let constitution = constitutions.get(domain);
            for (id, actor) in mine {
                out.push_str(&card(base, id, actor, starts, constitution));
            }
            let alone: Vec<_> = starts.iter().filter(|s| s.actors.is_empty()).collect();
            if !alone.is_empty() {
                write!(out, "<details class=card><summary><b>Nobody</b><span>The system does this by itself</span><small>{}</small></summary><div class=inside>{}</div></details>",
                    count(alone.len(), "automatic start"), table(base, &alone, None)).unwrap();
            }
        }
        Ok(out)
    }
}

pub(super) fn count(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// Actors down, record types across, and in each cell what the actor can cause.
fn matrix(base: &str, actors: &[(&String, &Actor)], starts: &[Start]) -> String {
    let records: BTreeSet<&str> = starts.iter().flat_map(|s| &s.effects).map(|e| e.record.as_str()).collect();
    if records.is_empty() {
        return "<p class=muted>No workflow of this domain touches a record.</p>".into();
    }
    let mut out = String::from("<div class=matrix-scroll><table class=reach><tr><th>Who</th><th>May start</th>");
    for r in &records {
        write!(out, "<th>{}</th>", to(base, r, &noun(r))).unwrap();
    }
    out.push_str("</tr>");
    let mut row = |label: String, mine: Vec<&Start>| {
        write!(out, "<tr><th>{label}</th><td>{}</td>", mine.len()).unwrap();
        for r in &records {
            out.push_str("<td>");
            for (verb, _) in VERBS {
                let by: BTreeSet<_> = mine.iter().filter(|s| s.effects.iter().any(|e| e.verb == verb && e.record == *r))
                    .map(|s| s.operation.replace('_', " ")).collect();
                let why = format!("{verb}: {}", by.iter().cloned().collect::<Vec<_>>().join(", "));
                out.push_str(&verb_chip(verb, !by.is_empty(), &why));
            }
            out.push_str("</td>");
        }
        out.push_str("</tr>");
    };
    for (id, a) in actors {
        row(format!("{} <small>{}</small>", to(base, id, &title(field(&a.decl, "actor"))), words(field(&a.decl, "kind"))),
            starts.iter().filter(|s| s.actors.contains(id)).collect());
    }
    let alone: Vec<_> = starts.iter().filter(|s| s.actors.is_empty()).collect();
    if !alone.is_empty() {
        row("Nobody <small>automatic</small>".into(), alone);
    }
    out + "</table></div><p class=muted>C creates, R reads, U updates and D deletes a record. Point at a letter to see through which action. A letter shows what a start can cause. A guard, a separation or a rule can still refuse one case.</p>"
}

fn card(base: &str, id: &String, actor: &Actor, starts: &[Start], constitution: Option<&(String, Value)>) -> String {
    let (name, kind) = (field(&actor.decl, "actor"), field(&actor.decl, "kind"));
    let mine: Vec<_> = starts.iter().filter(|s| s.actors.contains(id)).collect();
    let is = match kind {
        "person" => "Anyone who signs in, acting for themselves",
        "role" => "A person, while they hold this role",
        "member" => "Another system of the federation",
        _ => "An actor",
    };
    let open = if kind == "member" { "" } else { " open" };
    let mut out = format!("<details class=card{open}><summary><b>{}</b><span>{is}</span><small>{}</small></summary><div class=inside><dl class=fields>",
        title(name), if mine.is_empty() { "may start nothing".to_owned() } else { format!("may start {}", count(mine.len(), "action")) });
    out.push_str("<dt>Known by</dt><dd>");
    match &actor.identification {
        Some((source, d)) => {
            let proves = strs(d, &["proves"]).into_iter().map(words).collect::<Vec<_>>().join(", ");
            // an identification names the credential it checks, or the member whose word it takes
            let how = match (d.str_at(&["credential"]), d.str_at(&["signs_in_through"])) {
                (Some(c), _) => format!("A {}", words(c)),
                (None, Some(asked)) => format!("The word of {}", words(owner(asked))),
                _ => title(field(d, "method")),
            };
            write!(out, "{}, which proves: {proves}. Lasts {}.<br><span class=muted>Taken on trust: {}</span>",
                to(base, source, &how), esc(field(d, "lasts")),
                esc(d.str_at(&["trusts", "covers"]).unwrap_or("nothing declared"))).unwrap();
        }
        None => out.push_str("<span class=refused>Gap: nothing says how</span>"),
    }
    out.push_str("</dd>");
    let shared = shared_needs(&mine);
    if !shared.is_empty() {
        write!(out, "<dt>Must prove first</dt><dd>{}</dd>", facts(shared)).unwrap();
    }
    if let Some((source, decl)) = constitution {
        let apart: Vec<_> = list(decl, &["separations"]).iter().filter(|s| strs(s, &["roles"]).contains(&name)).map(|s| {
            let others: Vec<_> = strs(s, &["roles"]).into_iter().filter(|r| *r != name).map(words).collect();
            format!("Never also the {} {}", others.join(" or "), to(base, source, &esc(field(s, "requirement"))))
        }).collect();
        if !apart.is_empty() {
            write!(out, "<dt>Kept apart</dt><dd>{}</dd>", apart.join("<br>")).unwrap();
        }
        let sees: Vec<_> = list(decl, &["disclosures"]).iter().filter(|d| field(d, "to") == name).map(|d| {
            let what = match strs(d, &["classes"]) {
                c if c.is_empty() => format!("the outcome <i>{}</i> of {}", words(field(d, "outcome")), words(field(d, "operation"))),
                c => c.into_iter().map(words).collect::<Vec<_>>().join(", "),
            };
            format!("{what}, about {} {}", words(field(d, "about")), to(base, source, &esc(field(d, "requirement"))))
        }).collect();
        if !sees.is_empty() {
            write!(out, "<dt>May learn</dt><dd>{}</dd>", sees.join("<br>")).unwrap();
        }
    }
    out.push_str("</dl>");
    if !mine.is_empty() {
        out.push_str(&table(base, &mine, Some(&actor.decl)));
    }
    out + "</div></details>"
}

fn facts(needs: &[String]) -> String {
    needs.iter().map(|n| words(n)).collect::<Vec<_>>().join(", ")
}

/// The facts that every one of these starts needs, when they all need the same.
fn shared_needs<'a>(starts: &[&'a Start]) -> &'a [String] {
    match starts {
        [first, rest @ ..] if rest.iter().all(|s| s.needs == first.needs) => &first.needs,
        _ => &[],
    }
}

/// One row for each start path: what it does, its effect on records, its limits and the reason.
fn table(base: &str, starts: &[&Start], actor: Option<&Value>) -> String {
    let first = if actor.is_some() { "May" } else { "Starts" };
    let mut out = format!("<div class=matrix-scroll><table class=acts><tr><th>{first}</th><th>Effect on records</th><th>Limits</th><th>Why the owner allows it</th></tr>");
    for s in starts {
        let effects: Vec<_> = s.effects.iter().map(|e| {
            let says = if e.says.is_empty() { String::new() } else { format!(" <span class=muted>{}</span>", e.says) };
            format!("{} {}{says}", verb_chip(&e.verb, true, &e.verb), to(base, &e.record, &noun(&e.record)))
        }).collect();
        let mut limits = s.limits.clone();
        for g in &s.guards {
            limits.push(guard(g, actor));
        }
        if !s.needs.is_empty() && (actor.is_none() || shared_needs(starts).is_empty()) {
            limits.push(format!("Must have proved: {}", facts(&s.needs)));
        }
        write!(out, "<tr><td><b>{}</b><br><span class=muted>{}</span></td><td>{}</td><td>{}</td><td>{} {}</td></tr>",
            to(base, &s.workflow, &title(&s.operation)), s.how,
            if effects.is_empty() { "<span class=muted>none</span>".into() } else { effects.join("<br>") },
            if limits.is_empty() { "<span class=muted>none declared here</span>".into() } else { limits.join("<br>") },
            esc(&s.reason), to(base, &s.grant, "grant")).unwrap();
    }
    out + "</table></div>"
}

/// A guard lists alternatives. A step passes when one of them holds.
fn guard(alternatives: &[Value], actor: Option<&Value>) -> String {
    if let Some(a) = actor {
        if alternatives.iter().any(|g| g.str_at(&["caller_is"]).is_some_and(|r| r == field(a, "declared_as"))) {
            return "Any record".into();
        }
    }
    let each: Vec<_> = alternatives.iter()
        .filter(|g| actor.is_none() || g.get("caller_is").is_none())
        .map(|g| match (g.str_at(&["caller_is"]), g.str_at(&["field"])) {
            (Some(role), _) => format!("the caller is the {}", words(role)),
            (_, Some(f)) => format!("the record’s {} is their own", words(f)),
            _ => "the record stands in the state the guard names".into(),
        }).collect();
    format!("Only when {}", each.join(", or "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::map;

    fn s(x: &str) -> Value { Value::Str(x.into()) }

    #[test]
    fn a_guard_says_what_it_means_for_the_actor() {
        let guard_of = [map(vec![("caller_is", s("contacts administrator"))]), map(vec![("equals", s("caller")), ("field", s("current_email"))])];
        let admin = map(vec![("declared_as", s("contacts administrator"))]);
        let person = map(vec![("declared_as", s("person"))]);
        assert_eq!(guard(&guard_of, Some(&admin)), "Any record");
        assert_eq!(guard(&guard_of, Some(&person)), "Only when the record’s current email is their own");
    }
}
