//! Who may change the rules: who proposes a change, which role accepts it, where each authority's power comes
//! from, and the artifacts it covers. `authorization.rs` says who may run a workflow.
//!
//! Every fact comes from a declared read. The inspector joins the facts itself, and the page says so.
//! It also lists what the declarations leave open, so a gap shows as a gap.
use super::authorization::{Gaps, count, field, owner, strs, title, to, words};
use super::{Page, Value, authored, esc};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// What this page answers, with a link to its gaps.
pub(super) fn heading(path: &str, gaps: &Gaps) -> String {
    gaps.link(path) + "<p class=muted>Every rule stands under one authority. This page says who may propose a change to it, and which role must accept the change. The inspector joins these facts from declared reads. Who may run a workflow stands on the <a href=./authorization>Authorization</a> page.</p>"
}

/// What an authority governs, in words: `web_shop`, or `the platform`.
fn governs(id: &str, d: &Value) -> String {
    match (owner(id), field(d, "who")) {
        ("platform", "owner") => "The profiles and the authorities".into(),
        ("platform", "platform") => "The platform".into(),
        ("platform", "domains") => "Each domain’s authority".into(),
        ("platform", "federations") => "The federations".into(),
        ("platform", who) => title(who),
        (domain, _) => esc(domain),
    }
}

impl Page<'_> {
    /// Collect what the page needs from this seal.
    pub(super) fn deciders(&mut self, base: &str, view: &mut Deciders) -> Result<(), String> {
        let claimed = self.snap.claimed.clone();
        let profile = self.artifact_read(&claimed)?.get("declaration").cloned().ok_or("Missing profile")?;
        view.profile.entry(claimed).or_insert((base.to_owned(), profile));
        for entry in self.vocabulary()?.get("vocabulary").ok_or("Missing vocabulary")?.list().iter().filter(|e| authored(e)) {
            let kind = field(entry, "kind").to_owned();
            let ids = self.identities(&kind)?;
            if kind == "platform_authority" || kind == "domain_authority" {
                for id in &ids {
                    if !view.authorities.contains_key(id) {
                        let decl = self.artifact_read(id)?.get("declaration").cloned().ok_or("Missing authority")?;
                        view.authorities.insert(id.clone(), (base.to_owned(), decl));
                    }
                }
            }
            view.roads.insert(kind.clone(), field(entry, "road").to_owned());
            view.artifacts.entry(kind).or_default().extend(ids);
        }
        Ok(())
    }
}

/// What the page collects, across one seal or many.
#[derive(Default)]
pub(super) struct Deciders {
    authorities: BTreeMap<String, (String, Value)>,
    profile: BTreeMap<String, (String, Value)>,
    artifacts: BTreeMap<String, BTreeSet<String>>,
    roads: BTreeMap<String, String>,
}

impl Deciders {
    /// The authority whose jurisdiction covers an artifact: its own domain's first, then the platform's.
    fn over(&self, kind: &str, id: &str) -> Option<&str> {
        let covers = |a: &Value| strs(a, &["jurisdiction", "subjects"]).contains(&kind);
        let near = |a: &&String| owner(a) == owner(id) && owner(a) != "platform";
        let mut found = self.authorities.iter().filter(|(a, (_, d))| near(a) && covers(d));
        found.next().or_else(|| self.authorities.iter().find(|(a, (_, d))| owner(a) == "platform" && covers(d))).map(|(a, _)| a.as_str())
    }

    /// The authorities that `parent` created, each above those it created in turn.
    fn tree<'a>(&'a self, under: &dyn Fn(&str) -> Vec<&'a str>, parent: &str, depth: usize) -> String {
        let children = under(parent);
        if children.is_empty() || depth > self.authorities.len() {
            return String::new();
        }
        let each: String = children.into_iter().map(|id| {
            let (base, d) = &self.authorities[id];
            let accepts = d.str_at(&["accepts_by"]).map_or(String::new(), |r| format!(" <span class=muted>accepts through the {}</span>", words(r)));
            format!("<li><b>{}</b>{accepts}{}</li>", to(base, id, &governs(id, d)), self.tree(under, id, depth + 1))
        }).collect();
        format!("<ul class=powers>{each}</ul>")
    }

    pub(super) fn render(&self, gaps: &mut Gaps) -> String {
        let mut covered: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
        for (kind, ids) in &self.artifacts {
            for id in ids {
                match self.over(kind, id) {
                    Some(a) => *covered.entry(a).or_default().entry(kind).or_default() += 1,
                    None => gaps.add("No authority’s jurisdiction covers an artifact, so nobody is answerable for a change to it.", esc(id)),
                }
            }
            if !self.authorities.values().any(|(_, d)| strs(d, &["jurisdiction", "subjects"]).contains(&kind.as_str())) {
                gaps.add("No authority’s jurisdiction names a kind that people write.", words(kind));
            }
        }
        let mut proposers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (_, p) in self.profile.values() {
            for road in ["platform", "domain", "federation"] {
                for who in strs(p, &["proposers", road]) {
                    proposers.entry(who).or_default().insert(road);
                }
            }
        }
        if proposers.is_empty() {
            gaps.add("The profile names nobody who may propose a change.", String::new());
        }
        let mut order: Vec<_> = self.authorities.iter().collect();
        order.sort_by_key(|(id, (_, d))| (owner(id) != "platform", field(d, "constituted_by") != "genesis", id.as_str()));
        let road = |k: &str| self.roads.get(k).map(String::as_str).unwrap_or("");
        // one row for each authority: who proposes to it, who accepts for it, and how much it covers
        let hears = |d: &Value| -> BTreeSet<String> {
            let subjects = strs(d, &["jurisdiction", "subjects"]);
            proposers.iter().filter(|(_, roads)| subjects.iter().any(|k| roads.contains(road(k)))).map(|(w, _)| title(w)).collect()
        };
        let mut out = String::from("<h2>Who proposes, and who accepts</h2><p class=muted>A change enters a release only when one role proposes it and the role that the authority names accepts it.</p><div class=matrix-scroll><table><tr><th>A change to</th><th>Proposed by</th><th>Accepted by</th><th>Artifacts</th></tr>");
        for (id, (base, d)) in &order {
            let n: usize = covered.get(id.as_str()).map_or(0, |m| m.values().sum());
            let accepts = d.str_at(&["accepts_by"]).map_or("<span class=refused>no role named</span>".into(), title);
            write!(out, "<tr><td>{}</td><td>{}</td><td>{accepts}</td><td>{n}</td></tr>", to(base, id, &governs(id, d)),
                hears(d).into_iter().collect::<Vec<_>>().join(", ")).unwrap();
        }
        out.push_str("</table></div>");
        let under = |parent: &str| order.iter().filter(|(_, (_, d))| field(d, "constituted_by") == parent).map(|(id, _)| id.as_str()).collect::<Vec<_>>();
        out.push_str("<h2>Where the power comes from</h2><p class=muted>Each authority exists because the one above it created it.</p>");
        out.push_str(&self.tree(&under, "genesis", 0));
        out.push_str("<h2>What each authority decides</h2>");
        for (id, (base, d)) in order {
            let domain = owner(id) != "platform";
            let mine = covered.get(id.as_str());
            let n: usize = mine.map_or(0, |m| m.values().sum());
            let role = d.str_at(&["accepts_by"]);
            let who = governs(id, d);
            let is = if domain { "The domain’s own authority" } else { "An authority of the platform" };
            write!(out, "<details class=card><summary><b>{who}</b><span>{is}</span><small>decides on {}</small></summary><div class=inside><dl class=fields>", count(n, "artifact")).unwrap();
            let decides: Vec<_> = strs(d, &["jurisdiction", "decisions"]).into_iter().map(title).collect();
            write!(out, "<dt>May</dt><dd>{}</dd><dt>Accepts through</dt><dd>", decides.join("<br>")).unwrap();
            if let Some(role) = role {
                write!(out, "The {}, named in {}", words(role), to(base, id, &esc(id))).unwrap();
                gaps.add("An authority names the role that accepts for it. The runtime store keeps <b>who holds that role</b>, and no declared read returns it.", to(base, id, &esc(id)));
            } else {
                write!(out, "<span class=refused>Gap: {} names no role</span>", to(base, id, &esc(id))).unwrap();
                gaps.add("An authority does not say <b>which role accepts for it</b>.", to(base, id, &esc(id)));
            }
            let from = field(d, "constituted_by");
            write!(out, "</dd><dt>Power comes from</dt><dd>{}</dd>", if from.contains("::") { to(base, from, &esc(from)) } else { format!("The platform’s {}", words(from)) }).unwrap();
            let subjects = strs(d, &["jurisdiction", "subjects"]);
            write!(out, "<dt>Hears from</dt><dd>{}</dd><dt>Covers</dt><dd>", hears(d).into_iter().collect::<Vec<_>>().join(", ")).unwrap();
            let (mut closer, mut none) = (vec![], vec![]);
            for kind in &subjects {
                match mine.and_then(|m| m.get(kind)) {
                    Some(n) => write!(out, r#"<a class=chip href="{base}/kind/{}">{} · {n}</a>"#, esc(kind), words(kind)).unwrap(),
                    None if !domain && self.artifacts.get(*kind).is_some_and(|ids| !ids.is_empty()) => closer.push(words(kind)),
                    None => none.push(words(kind)),
                }
            }
            if n == 0 {
                out.push_str("<span class=muted>no artifact in this view</span>");
            }
            out.push_str("</dd>");
            for (label, kinds) in [("Decided closer", closer), ("Nothing yet", none)] {
                if !kinds.is_empty() {
                    write!(out, "<dt>{label}</dt><dd class=muted>{}</dd>", kinds.join(", ")).unwrap();
                }
            }
            out.push_str("</dl></div></details>");
        }
        out.push_str("<h2>Who may look</h2><p class=muted>Reading the governance changes nothing. It still needs permission.</p><div class=matrix-scroll><table><tr><th>Reader</th><th>Open to</th><th>How they reach it</th><th>Reads name the reader</th></tr>");
        for (id, (base, p)) in &self.profile {
            let s = |k| words(p.str_at(&["read_surface", k]).unwrap_or(""));
            let named = p.at(&["read_surface", "reads_attributed"]) == Some(&Value::Bool(true));
            write!(out, "<tr><td><b>{}</b></td><td>{}</td><td>{}</td><td>{} {}</td></tr>",
                strs(p, &["read_surface", "readers"]).into_iter().map(title).collect::<Vec<_>>().join(", "),
                s("openness"), s("reach"), if named { "yes" } else { "no" }, to(base, id, "profile")).unwrap();
        }
        out.push_str("</table></div>");
        gaps.add("<b>Who proposed and who accepted an artifact</b> is sealed in its envelope, and no declared read returns it. This view works out the decider from each authority’s jurisdiction instead.", String::new());
        gaps.add("<b>No declared read answers “who may change this?”</b> The inspector joins authorities, kinds and the profile itself.", String::new());
        gaps.add("The owner replaces a domain’s stakeholder by a recorded act, and nothing shows that <b>the parties signed it</b>.", String::new());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::map;

    fn s(x: &str) -> Value { Value::Str(x.into()) }

    #[test]
    fn the_nearest_authority_decides_and_an_uncovered_artifact_is_a_gap() {
        let authority = |kinds: &[&str]| ("/s/x".to_owned(), map(vec![("jurisdiction", map(vec![("subjects", Value::List(kinds.iter().map(|k| s(k)).collect()))]))]));
        let mut view = Deciders::default();
        view.authorities.insert("platform::PPAU_DOMAINS".into(), authority(&["actor", "domain_authority"]));
        view.authorities.insert("shop::DPAU_SHOP".into(), authority(&["actor"]));
        assert_eq!(view.over("actor", "shop::DBAC_CLERK"), Some("shop::DPAU_SHOP"));
        assert_eq!(view.over("domain_authority", "shop::DPAU_SHOP"), Some("platform::PPAU_DOMAINS"));
        assert_eq!(view.over("transform", "shop::DBCT_PRICE"), None);
        view.artifacts.insert("transform".into(), BTreeSet::from(["shop::DBCT_PRICE".to_owned()]));
        view.roads.insert("transform".into(), "domain".into());
        let mut gaps = Gaps::default();
        view.render(&mut gaps);
        assert!(gaps.render().contains("shop::DBCT_PRICE"));
    }

    #[test]
    fn an_authority_shows_its_accepting_role_under_the_one_that_created_it() {
        let authority = |who: &str, from: &str, role: Option<&str>| {
            let mut of = vec![("who", s(who)), ("constituted_by", s(from)), ("jurisdiction", map(vec![("subjects", Value::List(vec![]))]))];
            of.extend(role.map(|r| ("accepts_by", s(r))));
            ("/s/x".to_owned(), map(of))
        };
        let mut view = Deciders::default();
        view.authorities.insert("platform::PPAU_OWNER".into(), authority("owner", "genesis", Some("owner")));
        view.authorities.insert("shop::DPAU_SHOP".into(), authority("shop", "platform::PPAU_OWNER", None));
        let mut gaps = Gaps::default();
        let page = view.render(&mut gaps);
        let (above, below) = (page.find("accepts through the owner"), page.rfind(">shop</a>"));
        assert!(above.is_some() && above < below);
        // a release sealed before authorities named a role still shows, with its gap
        assert!(page.contains("no role named") && gaps.render().contains("which role accepts for it"));
    }
}
