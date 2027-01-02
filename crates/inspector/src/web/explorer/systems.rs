//! Federate permitted reads without manufacturing a new snapshot.
use super::super::{authority, authorization, concerns, kind_index};
use super::{BTreeMap, BTreeSet, Path, Seal, Store, Value, document, esc, names, rules};
use std::fmt::Write;

const TABS: [(&str, &str); 9] = [
    ("", "All Systems"),
    ("concerns", "Concerns"),
    ("kinds", "Kinds map"),
    ("kind-index", "Kind index"),
    ("authorization", "Authorization"),
    ("authority", "Authority"),
    ("operations", "Workflows"),
    ("rules", "Rules"),
    ("patterns", "Patterns"),
];

impl Seal {
    fn scope(&self) -> &'static str {
        if self.name.part == names::MANIFEST {
            "Federation"
        } else if self.name.platform.is_none() {
            "Platform"
        } else {
            "Domain"
        }
    }
}

impl Store {
    fn selected(&self, history: bool) -> Vec<&Seal> {
        let mut selected = BTreeMap::new();
        for seal in self.seals.values() {
            let n = &seal.name;
            if n.part != names::MANIFEST && !seal.snap.complete {
                continue;
            }
            let key = (
                (seal.scope() != "Platform", seal.scope()),
                &n.own.system,
                n.platform.as_ref().map(|p| &p.system),
                history.then_some(&seal.snap.name),
            );
            let rank = |s: &Seal| {
                (
                    s.name.own.number,
                    s.name.platform.as_ref().map(|p| p.number),
                )
            };
            let current = selected.entry(key).or_insert(seal);
            if rank(seal) > rank(current) {
                *current = seal;
            }
        }
        selected.into_values().collect()
    }

    pub(super) fn systems(
        &self,
        path: &str,
        query: &str,
        evidence: &Path,
        trace: &mut Option<Vec<Value>>,
    ) -> Result<String, String> {
        let (mode, tab) = if path == "/" {
            ("latest", "")
        } else {
            path.strip_prefix("/all/")
                .and_then(|p| p.split_once('/'))
                .ok_or("Unknown view")?
        };
        let title = TABS
            .iter()
            .find(|(t, _)| *t == tab)
            .ok_or("Unknown view")?
            .1;
        let history = match mode {
            "latest" => false,
            "history" => true,
            _ => return Err("Unknown release selection".into()),
        };
        let seals = self.selected(history);
        let filters = if matches!(tab, "kind-index" | "rules" | "patterns") && !query.is_empty() {
            format!("?{}", esc(query))
        } else {
            String::new()
        };
        let mut nav = String::new();
        for (t, label) in TABS.into_iter().filter(|(t, _)| *t != "concerns" || concerns::given()) {
            let active = if t == tab { " aria-current=page" } else { "" };
            write!(nav, r#"<a href="./{t}"{active}>{label}</a>"#).unwrap();
        }
        nav.push_str(r#"<a href="/seals">Explorer</a>"#);
        let mut body = String::from("<div class=report><div class=pins>");
        for (m, label) in [
            ("latest", "Latest complete"),
            ("history", "All complete releases"),
        ] {
            if mode == m {
                write!(body, "<strong>{label}</strong>").unwrap();
            } else {
                write!(body, r#"<a href="/all/{m}/{tab}{filters}">{label}</a>"#).unwrap();
            }
        }
        write!(body,r#"</div><a href="/seals#compare">Compare seals</a></div><p class=muted>{} selected seals including manifests. Each system is selected independently.{}</p>"#,seals.len(),
            if matches!(tab, "authorization" | "authority" | "concerns" | "operations") { "" } else { " The index, map and rules count shared versions once per digest. Open a manifest’s family rules for its pinned releases." }).unwrap();
        if self.indexed > self.seals.len() {
            body.push_str("<p>Some indexed seals are unavailable to this operator.</p>");
        }
        if seals.is_empty() {
            body.push_str("<p>No complete releases or manifests available. Open Explorer for partial seals.</p>");
        }
        if !tab.is_empty() {
            write!(body,"<details class=cluster><summary><b>Scope</b><span>All Systems · open an individual seal</span></summary><div class=inside>").unwrap();
            for seal in &seals {
                write!(
                    body,
                    r#"<a class=chip href="/s/{}/{tab}{filters}">{}</a>"#,
                    seal.snap.identity,
                    esc(&seal.snap.name)
                )
                .unwrap();
            }
            body.push_str("</div></details>");
        }
        let mut sources = Vec::new();
        let mut collected = Vec::new();
        let mut seen = BTreeSet::new();
        let mut inventories = BTreeMap::new();
        let mut identities = BTreeSet::new();
        let mut deciders = authority::Deciders::default();
        let mut gaps = authorization::Gaps::default();
        let mut people = String::new();
        if tab.is_empty() {
            let complete = self.selected(true).len();
            let visible = self.seals.len();
            write!(body, "<h2>Snapshot inventory</h2><div class=report><span><b>{}</b> indexed</span><span><b>{visible}</b> available</span><span><b>{complete}</b> complete including manifests</span><span><b>{}</b> partial</span><span><b>{}</b> unavailable</span></div>", self.indexed, visible - complete, self.indexed - visible).unwrap();
            body.push_str("<details class=cluster><summary>All available snapshots · artifact counts</summary><table><tr><th>Snapshot</th><th>Scope</th><th>Status</th><th>Artifacts</th></tr>");
            let mut available: Vec<_> = self.seals.values().collect();
            available.sort_by_key(|seal| &seal.snap.name);
            for seal in available {
                let mut page = seal.page(evidence);
                let inventory = seal.snap.artifact_versions(&page.snapshot_self()?)?;
                page.record_trace(trace);
                inventories.insert(&seal.snap.identity, inventory);
                let state = if seal.name.part == names::MANIFEST { "Manifest" }
                    else if seal.snap.complete { "Complete" } else { "Partial" };
                write!(body, "<tr><td>{}</td><td>{}</td><td>{state}</td><td>{}</td></tr>",
                    seal.link(&seal.snap.name), seal.scope(), inventory.len()).unwrap();
            }
            body.push_str("</table></details><h2>Selected releases</h2>");
            body.push_str("<p><a class=chip href='./kind-index'>Browse all kinds →</a> <a href='/seals'>Explore individual releases and partial seals</a></p><table><tr><th>Scope</th><th>Selected seal</th><th>Artifacts</th><th>Inspect</th></tr>");
        }
        for seal in seals {
            let mut page = seal.page(evidence);
            let snap = &seal.snap;
            match tab {
                "" => {
                    let inventory = inventories[&snap.identity];
                    identities.extend(inventory.keys());
                    seen.extend(inventory.values().cloned());
                    let id = &snap.identity;
                    let extra = if seal.name.part == names::MANIFEST {
                        format!(r#"<a href="/family/{id}/rules">Family rules</a>"#)
                    } else {
                        format!(r#"<a href="/s/{id}/authorization">Authorization</a> · <a href="/s/{id}/operations">Workflows</a>"#)
                    };
                    write!(body,r#"<tr><td>{}</td><td>{}</td><td>{}</td><td><a href="/s/{id}/kind-index">Kind index</a> · {extra}</td></tr>"#,seal.scope(),seal.link(&snap.name),inventory.len()).unwrap();
                }
                "kinds" | "kind-index" => {
                    let inventory = snap.artifact_versions(&page.snapshot_self()?)?;
                    let vocab = page.vocabulary()?;
                    let mut ids = BTreeMap::new();
                    for e in vocab.get("vocabulary").ok_or("Missing vocabulary")?.list().iter().filter(|entry| super::super::authored(entry)) {
                        let k = e.str_at(&["kind"]).ok_or("Missing kind")?;
                        ids.insert(k.to_owned(), page.identities(k)?);
                    }
                    sources.push(kind_index::Source {
                        snap,
                        vocab,
                        inventory,
                        ids,
                    });
                }
                "concerns" => {
                    if seal.scope() == "Platform" {
                        let (_, html) = page.concerns(&format!("/s/{}", snap.identity))?;
                        write!(body, "<p class=seal>{}</p>{html}", seal.link(&snap.name)).unwrap();
                    }
                }
                "operations" => {
                    if seal.scope() == "Domain" {
                        let (_, html) = page.operations(&format!("/s/{}", snap.identity))?;
                        write!(body, "<h2>{}</h2>{}", seal.link(&snap.name), html).unwrap();
                    }
                }
                "authorization" => {
                    let base = format!("/s/{}", snap.identity);
                    if seal.scope() == "Domain" {
                        write!(people, "<p class=seal>{}</p>{}", seal.link(&snap.name), page.people(&base, &mut gaps)?).unwrap();
                    }
                }
                "authority" => page.deciders(&format!("/s/{}", snap.identity), &mut deciders)?,
                "rules" | "patterns" => {
                    let inventory = snap.artifact_versions(&page.snapshot_self()?)?;
                    page.collect_rules(&mut collected, Some((inventory, &mut seen)))?;
                }
                _ => unreachable!(),
            }
            if !tab.is_empty() {
                page.record_trace(trace);
            }
        }
        match tab {
            "" => write!(
                body,
                "</table><p>{} distinct artifact identities · {} distinct artifact versions</p>",
                identities.len(),
                seen.len()
            )
            .unwrap(),
            "kinds" | "kind-index" => {
                body.push_str(&kind_index::combined(&sources, query, tab == "kinds")?)
            }
            "authorization" => {
                body.push_str(&authorization::heading("./authorization", &gaps));
                body.push_str(&people);
                body.push_str(&gaps.render());
            }
            "authority" => {
                let content = deciders.render(&mut gaps);
                body.push_str(&authority::heading("./authority", &gaps));
                body.push_str(&content);
                body.push_str(&gaps.render());
            }
            "rules" | "patterns" => {
                body.push_str(&rules::render(collected, query, tab == "patterns").1)
            }
            _ => {}
        }
        Ok(document(title, &body, &nav, "", &format!("/all/{mode}/")))
    }
}

#[test]
#[ignore = "requires RI2_STORE with multiple domains and an empty RI2_TEMP directory"]
fn store_views() {
    let temp = std::path::PathBuf::from(std::env::var_os("RI2_TEMP").unwrap());
    let dir = std::path::PathBuf::from(std::env::var_os("RI2_STORE").unwrap());
    let token = temp.join("operator");
    super::access::new_token(&token).unwrap();
    let (store, _) = Store::open(&dir, &token, &temp).unwrap();
    let page = |p: &str| {
        let (status, _, body) = store.route(p, &temp);
        eprintln!("{p}: {status}, {} bytes", body.len());
        assert_eq!(
            status,
            "200 OK",
            "{}",
            body.split("<main")
                .last()
                .unwrap()
                .chars()
                .take(350)
                .collect::<String>()
        );
        body
    };
    let home = page("/");
    assert!(home.contains("All Systems"));
    assert!(home.contains(">Workflows</a>"));
    assert!(home.contains(&format!("<b>{}</b> indexed", store.indexed)));
    assert!(home.contains(&format!("<b>{}</b> available", store.seals.len())));
    for seal in store.seals.values() {
        assert!(home.contains(&seal.link(&seal.snap.name)));
    }
    page("/all/history/kinds");
    page("/all/history/");
    for t in ["kinds", "kind-index", "operations", "rules", "patterns"] {
        page(&format!("/all/latest/{t}"));
    }
    let coded = page("/all/latest/rules?code=ALL");
    if coded.contains("web_wallet::DBWF_OPEN_ETH_WALLET#RGUA/active_user") {
        let wallet = page("/all/latest/rules?code=ALL&scope=web_wallet");
        eprintln!("Wallet coded entries: {}", wallet.matches("<details class=card").count());
        for code in ["RGNT", "RTRG", "RGUA", "RACT", "RRSP", "RDEF", "RCON", "RBAN", "RDTY", "RTRT"] {
            assert!(wallet.contains(&format!("#{code}")), "Missing {code}");
        }
        let guards = page("/all/latest/rules?code=RGUA&scope=web_wallet");
        assert!(guards.contains("/all/history/rules?code=RGUA&amp;scope=web_wallet"));
        assert!(guards.contains("web_wallet::DBWF_OPEN_ETH_WALLET#RGUA/kind"));
        assert!(!guards.contains("#RGNT/"));
        let exact = page("/all/latest/rules?q=web_wallet%3A%3ADBWF_OPEN_ETH_WALLET%23RGUA%2Factive_user");
        assert_eq!(exact.matches("<details class=card").count(), 1);
        assert!(exact.contains("web_wallet::DBWF_OPEN_ETH_WALLET#RGUA/active_user"));
    }
    let unused = page("/all/latest/kind-index?usage=Unused");
    if store.seals.values().any(|s| s.snap.name == "web_contacts.1@signed_federated.0:binding") {
        assert!(unused.contains("<code>DEEO</code>"));
        let workflows = page("/all/history/operations");
        assert!(workflows.contains("Start paths (4)") && workflows.contains("DBWF_FAIL_NOTICE"));
        assert!(workflows.contains("<th>Changes</th>"));
    }
    // Authorization says who may run what, Authority who may change the rules, and each shows its gaps
    let people = page("/all/latest/authorization");
    assert!(people.contains(">Authority</a>") && people.contains("id=gaps"));
    let deciders = page("/all/latest/authority");
    assert!(deciders.contains("/all/history/authority") && deciders.contains("Who proposes, and who accepts") && deciders.contains("id=gaps"));
    page("/all/history/authority");
    page("/all/history/authorization");
    for id in store.seals.keys() {
        page(&format!("/s/{id}/authorization"));
        page(&format!("/s/{id}/authority"));
    }
    let kinds = page("/all/latest/kind-index?q=DBWF");
    assert!(kinds.contains("/all/history/kind-index?q=DBWF"));
    assert!(kinds.matches("<summary>").count() > 2);
    let shared = page("/all/latest/kind-index?q=PPKV");
    assert!(shared.contains("Shared by "));
    assert_eq!(shared.matches("artifact/platform::PPKV\"").count(), 1);
    for link in kinds
        .split("href=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap())
        .filter(|s| s.contains("/artifact/"))
        .take(2)
    {
        page(link);
    }
    page("/all/history/kind-index");
    page("/seals");
}
