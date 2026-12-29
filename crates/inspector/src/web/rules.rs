//! View declarations through the same recorded reads as the artifact pages.
//! A requirement may refer to several checks, all local to its declaration.
use super::{Page, Value, decode, esc, link, pretty};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub(super) const KINDS: [&str; 6] = [
    "domain_constitution",
    "atomic_workflow",
    "manifest",
    "federation_constitution",
    "platform_constitution",
    "kind_definition",
];

pub(super) struct Rule {
    origin: String,
    source: String,
    category: &'static str,
    key: String,
    title: String,
    row: Value,
    checks: Vec<(usize, Value)>,
}

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.str_at(&[key]).unwrap_or("")
}

/// The fields of `one`, then each field of `other` that `one` lacks.
fn beside(one: &Value, other: Option<&Value>) -> Value {
    let mut joined = one.as_map().cloned().unwrap_or_default();
    for (k, v) in other.and_then(Value::as_map).map(|m| m.0.as_slice()).unwrap_or_default() {
        if joined.get(k).is_none() {
            joined.insert(k.clone(), v.clone());
        }
    }
    Value::Map(joined)
}

fn collect(out: &mut Vec<Rule>, origin: &str, id: &str, kind: &str, decl: &Value) {
    let list = |key| decl.get(key).map(Value::list).unwrap_or_default();
    let mut add = |category, key: &str, title: String, row: &Value, checks| {
        out.push(Rule { origin: origin.into(), source: id.into(), category, key: key.into(), title, row: row.clone(), checks });
    };
    let conditions = list("conditions");
    let mut referenced = vec![false; conditions.len()];
    for row in list("enforcement") {
        let mut checks = vec![];
        if let Some(name) = row.str_at(&["refuses_when"]) {
            for (i, c) in conditions.iter().enumerate() {
                if field(c, "condition") == name {
                    referenced[i] = true;
                    checks.push((i + 1, c.clone()));
                }
            }
        }
        let group = if kind == "domain_constitution" { "Domain requirements" } else { "Platform requirements" };
        add(group, field(row, "requirement"), field(row, "title").into(), row, checks);
    }
    for (i, c) in conditions.iter().enumerate() {
        if !referenced[i] {
            let group = if kind == "kind_definition" { "Kind conditions" } else { "Other conditions" };
            let title = c.str_at(&["says"]).unwrap_or(field(c, "condition"));
            add(group, &format!("Condition {}", i + 1), title.into(), c, vec![]);
        }
    }
    // a workflow's grants, each with the reason the owner gives it and beside the start path it admits: the
    // command grant names people and roles, and each other path starts on a request, an event, a deadline or a reply
    for g in list("GS") {
        let path = list("TI").iter().find(|p| field(p, "path") == field(g, "path"));
        let group = [("command", "Command grants"), ("service", "Service grants"),
            ("event", "Event grants"), ("deadline", "Deadline grants"), ("reply", "Reply grants")]
            .into_iter().find(|(key, _)| path.is_some_and(|p| p.get(key).is_some())).map_or("Grants", |(_, label)| label);
        add(group, &format!("{}#GS/{}", id, field(g, "path")), field(g, "reason").into(), &beside(g, path), vec![]);
    }
    let op = decl.str_at(&["intent", "operation"]).unwrap_or("");
    // a workflow's guards, each beside the step it holds back
    for g in list("GD") {
        let at = list("ST").iter().position(|s| field(s, "step") == field(g, "step"));
        let title = format!("Step {} · {}", at.map_or(0, |i| i + 1), field(g, "step"));
        add("Workflow guards", op, title, &beside(g, at.map(|i| &list("ST")[i])), vec![]);
    }
    for sep in list("separations") {
        add("Separations", field(sep, "requirement"), field(sep, "says").into(), sep, vec![]);
    }
    for one in list("disclosures") {
        add("Disclosures", field(one, "requirement"), field(one, "to").into(), one, vec![]);
    }
    for duty in list("duties") {
        add("Federation duties", field(duty, "concerns"), field(duty, "rule").into(), duty, vec![]);
    }
    for call in list("requests") {
        add("Federation requests", field(call, "caller"), field(call, "contract").into(), call, vec![]);
    }
    for call in list("RQ") {
        add("Workflow requests", op, field(call, "contract").into(), call, vec![]);
    }
}

impl Rule {
    fn facet(&self, key: &str) -> &str {
        match key {
            "scope" => self.source.split_once("::").map_or(&self.source, |s| s.0),
            "source" => &self.source,
            "category" => self.category,
            _ => field(&self.row, key),
        }
    }

    fn matches(&self, terms: &[&str]) -> bool {
        if terms.is_empty() {
            return true;
        }
        let mut text = format!("{} {} {} {} {}", self.source, self.category, self.key, self.title, pretty(&self.row));
        for (_, check) in &self.checks {
            text.push(' ');
            text.push_str(&pretty(check));
        }
        let text = text.to_lowercase();
        terms.iter().all(|term| text.contains(term))
    }

    fn card(&self, html: &mut String, open: bool) {
        let open = if open { " open" } else { "" };
        write!(
            html,
            r#"<details class=card{open}><summary><b>{}</b><span>{}</span>"#,
            esc(&self.key),
            esc(&self.title)
        )
        .unwrap();
        let status = self.facet("gap");
        if !status.is_empty() {
            write!(html, "<small>{}</small>", esc(&status.replace('_', " "))).unwrap();
        }
        write!(html, "<code>{}</code></summary><div class=inside>", esc(&self.source)).unwrap();
        fields(html, &self.row);
        for (n, c) in &self.checks {
            write!(html, "<h4>Condition {n}</h4>").unwrap();
            fields(html, c);
        }
        write!(
            html,
            "<p>Source {} · <a href=\"./rules?source={}\">All rules here</a></p>",
            if self.origin.is_empty() { link(&self.source) } else {
                format!(r#"<a href="/s/{}/artifact/{}"><code>{}</code></a>"#, self.origin, encode(&self.source), esc(&self.source))
            },
            encode(&self.source)
        )
        .unwrap();
        html.push_str("<details class=raw><summary>Raw JSON</summary>");
        for value in std::iter::once(&self.row).chain(self.checks.iter().map(|(_, v)| v)) {
            write!(html, "<pre>{}</pre>", esc(&pretty(value))).unwrap();
        }
        html.push_str("</details></div></details>");
    }
}

fn fields(html: &mut String, row: &Value) {
    html.push_str("<dl class=fields>");
    for (key, label) in [
        ("operation", "Operation"),
        ("checked", "Enforcement"),
        ("evidence", "Evidence"),
        ("reason", "Reason"),
        ("proof", "Proof"),
        ("path", "Start path"),
        ("actors", "Who may command it"),
        ("needs", "Facts it needs"),
        ("account", "Account"),
        ("on_record", "Record check"),
        ("from", "Member it admits"),
        ("command", "Command"),
        ("service", "Service"),
        ("reply", "Reply"),
        ("event", "Event"),
        ("deadline", "Deadline"),
        ("roles", "Roles kept apart"),
        ("operations", "Operations"),
        ("own_record", "Own record"),
        ("on", "Trigger"),
        ("record_type", "Record type"),
        ("any_of", "Guard"),
        ("takes", "Inputs"),
        ("refuses_when", "Refusal condition"),
        ("condition", "Condition"),
        ("over", "Scope"),
        ("kind", "Kind"),
        ("at", "Field"),
        ("let", "Bindings"),
        ("each", "For each"),
        ("when", "When"),
        ("check", "Check"),
        ("says", "Message"),
        ("refuses_with", "Refusal"),
    ] {
        let Some(value) = row.get(key) else { continue };
        let text = value.as_str().map(str::to_owned).unwrap_or_else(|| pretty(value));
        let class = match key {
            "check" | "when" | "any_of" | "let" | "each" => "expression",
            "says" | "refuses_with" => "message",
            _ => "value",
        };
        write!(html, "<dt>{label}</dt><dd class={class}>{}</dd>", esc(&text)).unwrap();
    }
    html.push_str("</dl>");
}

pub(super) fn encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}

const FACETS: [&str; 6] = ["scope", "category", "source", "checked", "evidence", "gap"];
type Filters = BTreeMap<&'static str, String>;

fn url(path: &str, filters: &Filters, key: &'static str, value: &str) -> String {
    let mut params = filters.clone();
    params.insert(key, value.into());
    let q = params
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&amp;");
    if q.is_empty() { path.into() } else { format!("{path}?{q}") }
}

type Counts<'a> = BTreeMap<&'static str, BTreeMap<&'a str, usize>>;

impl Page<'_> {
    pub(super) fn rules(&mut self, query: &str, patterns: bool) -> Result<(String, String), String> {
        let mut rules = Vec::new();
        self.collect_rules(&mut rules, None)?;
        Ok(render(rules, query, patterns))
    }

    pub(super) fn collect_rules(&mut self, rules: &mut Vec<Rule>,
        mut family: Option<(&BTreeMap<String, String>, &mut BTreeSet<String>)>) -> Result<(), String> {
        for kind in KINDS {
            for id in self.identities(kind)? {
                if let Some((inventory, seen)) = &mut family {
                    let digest = inventory.get(&id).ok_or_else(|| format!("Missing artifact {id}"))?;
                    if !seen.insert(digest.clone()) { continue; }
                }
                let artifact = self.artifact_read(&id)?;
                let decl = artifact.get("declaration").ok_or_else(|| format!("Missing declaration for {id}"))?;
                let origin = if family.is_some() { self.snap.identity.as_str() } else { "" };
                collect(rules, origin, &id, kind, decl);
            }
        }
        Ok(())
    }
}

pub(super) fn render(mut rules: Vec<Rule>, query: &str, patterns: bool) -> (String, String) {
    rules.sort_by_key(|r| (r.facet("scope") == "platform", r.category));
    let filters: Filters = FACETS
        .into_iter()
        .chain(["q"])
        .map(|key| {
            let value = query
                .split('&')
                .filter_map(|p| p.split_once('='))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| decode(v))
                .unwrap_or_default();
            (key, value)
        })
        .collect();
    let lower = filters["q"].to_lowercase();
    let terms: Vec<_> = lower.split_whitespace().collect();
    let mut counts: Counts = FACETS.iter().map(|&key| (key, BTreeMap::new())).collect();
    let mut totals = Counts::new();
    let mut selected = vec![];
    for rule in &rules {
        for key in ["category", "source"] {
            *totals.entry(key).or_default().entry(rule.facet(key)).or_default() += 1;
        }
        if !rule.matches(&terms) {
            continue;
        }
        // Each facet shows what would match if only that selection changed.
        let matches = |k: &str| filters[k].is_empty() || filters[k] == rule.facet(k);
        for key in FACETS {
            if FACETS.iter().all(|&k| k == key || matches(k)) {
                *counts.get_mut(key).unwrap().entry(rule.facet(key)).or_default() += 1;
            }
        }
        if FACETS.iter().all(|k| matches(k)) {
            selected.push(rule);
        }
    }
    let (title, path, other, target) = if patterns {
        ("Patterns", "./patterns", "Browse rules", "./rules")
    } else {
        ("Rules", "./rules", "Compare patterns", "./patterns")
    };
    let mut html = format!(
        r#"<div class=rules><div class=report><span><b>{}</b> of {} entries · <b>{}</b> of {} rule sources</span>
        <a href="{}">{other} →</a></div>"#,
        selected.len(),
        rules.len(),
        selected.iter().map(|r| &r.source).collect::<BTreeSet<_>>().len(),
        totals.get("source").map_or(0, BTreeMap::len),
        url(target, &filters, "q", &filters["q"])
    );
    controls(&mut html, path, &filters, &counts, &totals);
    html.push_str("<section class=results>");
    if selected.is_empty() {
        write!(html, r#"<div class=empty><h2>No matching rules</h2><a href="{path}">Clear all filters</a></div>"#)
            .unwrap();
    } else if patterns {
        compare(&mut html, &selected);
    } else {
        let mut last = "";
        for rule in &selected {
            if last != rule.category {
                last = rule.category;
                write!(html, "<h2>{last} <span>{} of {}</span></h2>", counts["category"][last], totals["category"][last]).unwrap();
            }
            rule.card(&mut html, selected.len() == 1);
        }
    }
    html.push_str("</section></div></div>");
    (title.into(), html)
}

fn controls(html: &mut String, path: &str, filters: &Filters, counts: &Counts, totals: &Counts) {
    write!(html,r#"<form id=filters class=filters action="{path}" method=get>
        <label class=find>Search<input type=search name=q value="{}" placeholder="Rule, message or expression"></label>"#,esc(&filters["q"])).unwrap();
    for (key, label) in
        [("scope", "System"), ("checked", "Enforcement"), ("evidence", "Evidence"), ("gap", "Declared gap")]
    {
        write!(html, "<label>{label}<select name={key}><option value=\"\">All</option>").unwrap();
        let current = &filters[key];
        for (&value, count) in &counts[key] {
            if value.is_empty() {
                continue;
            }
            let selected = if value == current { " selected" } else { "" };
            write!(
                html,
                r#"<option value="{}"{selected}>{} ({count})</option>"#,
                esc(value),
                esc(&value.replace('_', " "))
            )
            .unwrap();
        }
        if !current.is_empty() && !counts[key].contains_key(current.as_str()) {
            write!(html, r#"<option selected value="{}">{} (0)</option>"#, esc(current), esc(current)).unwrap();
        }
        html.push_str("</select></label>");
    }
    for key in ["category", "source"] {
        if !filters[key].is_empty() {
            write!(html, r#"<input type=hidden name="{key}" value="{}">"#, esc(&filters[key])).unwrap();
        }
    }
    html.push_str("<button>Apply</button></form>");
    for key in ["category", "source"] {
        if !filters[key].is_empty() {
            write!(html, r#"<a class=chip href="{}">{} ×</a>"#, url(path, filters, key, ""), esc(&filters[key]))
                .unwrap();
        }
    }
    html.push_str("<div class=explorer><aside>");
    write!(html, r#"<div class=asidehead>Filters <a href="{path}">Clear all</a></div>"#).unwrap();
    for (key, label) in [("category", "Categories"), ("source", "Artifacts")] {
        let value = &filters[key];
        let options = &counts[key];
        let total = totals.get(key);
        write!(html, "<details open><summary>{label} · {} of {}</summary>", options.len(), total.map_or(0, BTreeMap::len)).unwrap();
        let mut system = String::new();
        let mut item = |v: &str, label: &str, n: usize| {
            let label = if let Some((ns, short)) = label.split_once("::") {
                if system != ns {
                    system = ns.to_string();
                    write!(html, "<h4>{}</h4>", esc(ns)).unwrap();
                }
                short
            } else {
                label
            };
            let selected = if v == value { " aria-current=true" } else { "" };
            let all = if v.is_empty() {
                total.map_or(0, |items| items.values().sum())
            } else {
                total.and_then(|items| items.get(v)).copied().unwrap_or(0)
            };
            let count = if n == all { n.to_string() } else { format!("{n} of {all}") };
            write!(
                html,
                r#"<a class=pick href="{}"{selected}><span>{}</span><b title="Matching rule entries">{count}</b></a>"#,
                url(path, filters, key, v),
                esc(label)
            )
            .unwrap();
        };
        item("", &format!("All {}", label.to_lowercase()), options.values().sum());
        if !value.is_empty() && !options.contains_key(value.as_str()) {
            item(value, value, 0);
        }
        for (&v, &n) in options {
            item(v, v, n);
        }
        html.push_str("</details>");
    }
    html.push_str("</aside>");
}

// Compare exact declared text only. Keep distinct conditions with the same diagnostic name.
fn compare<'a>(html: &mut String, rules: &[&'a Rule]) {
    let mut sets = BTreeMap::<(&str, &str), Vec<&Rule>>::new();
    for &r in rules {
        let mut add = |kind, value: &'a str| {
            if !value.is_empty() {
                sets.entry((kind, value)).or_default().push(r);
            }
        };
        if r.category.ends_with(" grants") {
            add("Grant reason", field(&r.row, "reason"));
        }
        for c in std::iter::once(&r.row).chain(r.checks.iter().map(|(_, c)| c)) {
            add("Check", field(c, "check"));
            add("Message expression", field(c, "says"));
        }
        if r.row.get("requirement").is_some() {
            add("Requirement ID", &r.key);
        }
        add("Declared gap", field(&r.row, "gap"));
        if r.checks.len() > 1 {
            add("Review", "Multiple checks for one requirement");
        }
        if r.category == "Other conditions" {
            add("Review", "No local enforcement reference");
        }
    }
    html.push_str("<p class=hint>Exact text matches within your selection. Compare the scopes and messages before deciding whether two rules mean the same thing. Gap labels come from the source.</p>");
    let mut last = "";
    for ((kind, value), mut entries) in sets {
        entries.dedup_by(|a, b| std::ptr::eq(*a, *b));
        if kind != "Review" && kind != "Declared gap" && entries.len() < 2 {
            continue;
        }
        if last != kind {
            last = kind;
            let title = match kind {
                "Authorization" => "Shared reasons for an authorization",
                "Check" => "Repeated checks",
                "Refusal message" => "Repeated refusal messages",
                "Message expression" => "Repeated message expressions",
                "Requirement ID" => "Requirement IDs used more than once",
                "Declared gap" => "Declared gaps by status",
                _ => "Items to review",
            };
            write!(html, "<h2>{title}</h2>").unwrap();
        }
        let unit = if entries.len() == 1 { "entry" } else { "entries" };
        write!(
            html,
            r#"<details class=cluster><summary><b>{kind}</b><span>{}</span><small>{} {unit}</small></summary>"#,
            esc(value),
            entries.len()
        )
        .unwrap();
        for entry in entries {
            entry.card(html, false);
        }
        html.push_str("</details>");
    }
    if last.is_empty() {
        html.push_str("<p class=empty>No repeated text, declared gaps or review items in this selection. Try a broader filter.</p>");
    }
}
