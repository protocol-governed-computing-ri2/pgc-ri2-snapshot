//! Compare each kind's lane with the instances visible in one or more seals. Runs produce the kinds
//! that have no code, so this index leaves them out.
use super::{Page, Value, authored, decode, esc, lane, link};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

struct Instance {
    id: String,
    origin: String,
    label: String,
    shared: String,
}

struct Kind<'a> {
    code: &'a str,
    name: &'a str,
    lane: String,
    category: &'a str,
    definition: Option<&'a str>,
    base: String,
    instances: BTreeMap<String, Vec<Instance>>,
}

impl<'a> Kind<'a> {
    fn new(entry: &'a Value, registry: &'a [Value], ids: Vec<String>) -> Result<Self, String> {
        let name = entry.str_at(&["kind"]).ok_or("Missing kind")?;
        let mut instances = BTreeMap::<String, Vec<Instance>>::new();
        for id in ids {
            let ns = id.split_once("::").map_or("Unqualified", |(ns, _)| ns);
            instances.entry(ns.to_owned()).or_default().push(Instance {
                id,
                origin: String::new(),
                label: String::new(),
                shared: String::new(),
            });
        }
        Ok(Self {
            name,
            base: ".".into(),
            code: entry.str_at(&["code"]).ok_or("Missing kind code")?,
            lane: lane(entry),
            category: entry.str_at(&["category"]).unwrap_or(""),
            definition: registry
                .iter()
                .find(|r| r.str_at(&["kind"]) == Some(name))
                .and_then(|r| r.str_at(&["definition"])),
            instances,
        })
    }
    fn count(&self) -> usize {
        self.instances.values().map(Vec::len).sum()
    }
}

impl Page<'_> {
    pub(super) fn kind_index(&mut self, query: &str) -> Result<(String, String), String> {
        let vocab = self.vocabulary()?;
        let entries = vocab.get("vocabulary").ok_or("Missing vocabulary")?.list();
        let registry = vocab.get("registry").map(Value::list).unwrap_or_default();
        let mut rows = Vec::new();
        for entry in entries.iter().filter(|e| authored(e)) {
            let ids = self.identities(entry.str_at(&["kind"]).ok_or("Missing kind")?)?;
            rows.push(Kind::new(entry, registry, ids)?);
        }
        Ok(("Kind Code Index".into(), render(rows, query)))
    }
}

fn number(n: usize, of: &str) -> String {
    format!("{n} {of}{}", if n == 1 { "" } else { "s" })
}

/// Where a lane's block stands: the platform, then a domain, then a federation, and in each policy, behavior, binding.
fn rank(lane: &str) -> (usize, usize) {
    let (road, track) = lane.split_once(' ').unwrap_or((lane, ""));
    let at = |order: [&str; 3], word: &str| order.iter().position(|o| *o == word).unwrap_or(order.len());
    (at(["platform", "domain", "federation"], road), at(["policy", "behavior", "binding"], track))
}

fn render(mut rows: Vec<Kind<'_>>, query: &str) -> String {
    let param = |key: &str| {
        query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| decode(v))
            .unwrap_or_default()
    };
    let q = param("q");
    let mut html = format!(
        r#"<p>Open a code for its fields and definition in one source seal. Expand a namespace to inspect its artifacts in this selection. Sort by suffix to compare related codes across roads.</p>
 <form class="filters kind-controls" action="./kind-index" method="get"><label class="find">Code or kind<input type="search" name="q" placeholder="RB or binding" value="{}"></label>"#,
        esc(&q)
    );
    let mut select = |name: &str, label: &str, options: Vec<&str>| {
        let current = param(name);
        write!(html, "<label>{label}<select name={name}>").unwrap();
        for opt in options {
            let selected = if opt == current { " selected" } else { "" };
            write!(
                html,
                r#"<option value="{}"{selected}>{}</option>"#,
                esc(opt),
                if opt.is_empty() {
                    "All".into()
                } else {
                    esc(opt)
                }
            )
            .unwrap();
        }
        html.push_str("</select></label>");
        current
    };
    fn choices<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
        std::iter::once("")
            .chain(values.collect::<BTreeSet<_>>())
            .collect()
    }
    let place = select(
        "lane",
        "Lane",
        choices(rows.iter().map(|r| r.lane.as_str())),
    );
    let cat = select(
        "category",
        "Category",
        choices(rows.iter().map(|r| r.category)),
    );
    let ns = select(
        "namespace",
        "Namespace",
        choices(
            rows.iter()
                .flat_map(|r| r.instances.keys().map(String::as_str)),
        ),
    );
    let usage = select("usage", "Usage", vec!["", "Present", "Unused"]);
    let sort = select(
        "sort",
        "Sort by",
        vec!["Code", "Kind", "Most artifacts", "Suffix"],
    );
    html.push_str("<button>Apply</button></form>");
    let total = rows.len();
    let term = q.trim().to_ascii_lowercase().replace(' ', "_");
    rows.retain_mut(|r| {
        if !ns.is_empty() {
            r.instances.retain(|k, _| k == &ns);
        }
        (r.code.to_ascii_lowercase().contains(&term) || r.name.to_ascii_lowercase().contains(&term))
            && (place.is_empty() || r.lane == place)
            && (cat.is_empty() || r.category == cat)
            && match usage.as_str() {
                "Unused" => r.instances.is_empty(),
                "Present" => !r.instances.is_empty(),
                _ => ns.is_empty() || !r.instances.is_empty(),
            }
    });
    rows.sort_by(|a, b| {
        match sort.as_str() {
            "Kind" => a.name.cmp(b.name),
            "Most artifacts" => b.count().cmp(&a.count()),
            "Suffix" => a.code.get(2..).cmp(&b.code.get(2..)),
            _ => std::cmp::Ordering::Equal,
        }
        .then(a.code.cmp(b.code))
    });
    write!(html,"<div class=report><strong>{} of {total} kinds · {} artifacts</strong><a href='./kind-index'>Reset filters</a><a href='./kinds'>Kinds map</a></div>",rows.len(),rows.iter().map(Kind::count).sum::<usize>()).unwrap();
    html.push_str("<p class=muted>The lane, a road and its track, comes from the vocabulary. Usage counts instances in the selected namespace or the whole selection. Choose Unused to find kinds with zero instances there.</p>");
    if rows.is_empty() {
        html.push_str("<p>No kinds match these filters.</p>");
        return html;
    }
    // a comparison by suffix runs across the lanes, so it stays one list and names each lane in a column
    let across = sort == "Suffix";
    write!(html, "<table class=kind-index><thead><tr><th>Code</th><th>Kind</th>{}<th>Category</th><th>Definition</th><th>Instances by namespace</th></tr></thead><tbody>", if across { "<th>Lane</th>" } else { "" }).unwrap();
    if !across {
        rows.sort_by_key(|r| rank(&r.lane));
    }
    let size: BTreeMap<String, (usize, usize)> = rows.iter().fold(BTreeMap::new(), |mut size, r| {
        let of = size.entry(r.lane.clone()).or_default();
        *of = (of.0 + 1, of.1 + r.count());
        size
    });
    let mut block = String::new();
    for r in rows {
        if !across && block != r.lane {
            let (kinds, artifacts) = size[&r.lane];
            write!(html, "</tbody><tbody><tr class=lane><th colspan=5 scope=rowgroup>{} <span>{} · {}</span></th></tr>", esc(&r.lane), number(kinds, "kind"), number(artifacts, "artifact")).unwrap();
            block.clone_from(&r.lane);
        }
        let lane = if across { format!("<td>{}</td>", esc(&r.lane)) } else { String::new() };
        write!(html,r#"<tr><th scope="row"><a href="{}/kind/{}"><code>{}</code></a></th><td>{}</td>{lane}<td>{}</td><td>{}</td><td>"#,r.base,esc(r.name),esc(r.code),esc(r.name),esc(r.category),r.definition.map(|id|link(id).replacen("./artifact/", &format!("{}/artifact/",r.base),1)).unwrap_or_else(||"—".into())).unwrap();
        if r.instances.is_empty() {
            html.push_str("<span class=muted>0</span>");
        }
        for (namespace, ids) in r.instances {
            write!(
                html,
                "<details><summary>{} ({})</summary>",
                esc(&namespace),
                ids.len()
            )
            .unwrap();
            for item in ids {
                if item.origin.is_empty() {
                    html.push_str(&link(&item.id));
                } else {
                    write!(
                        html,
                        r#"<a href="/s/{}/artifact/{}"><code>{}</code> <small>{}</small></a>"#,
                        item.origin,
                        esc(&item.id),
                        esc(&item.id),
                        esc(&item.label)
                    )
                    .unwrap();
                    html.push_str(&item.shared);
                }
            }
            html.push_str("</details>");
        }
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table>");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgc_ri2_snapshot_inspector::map;
    fn example(query: &str) -> String {
        let s = |v: &str| Value::Str(v.into());
        let registry = [map(vec![
            ("kind", s("domain_binding_example")),
            ("definition", s("platform::PPKD_EXAMPLE")),
        ])];
        let domain = map(vec![
            ("kind", s("domain_binding_example")),
            ("code", s("DERB")),
            ("road", s("domain")),
            ("track", s("binding")),
            ("category", s("operational")),
        ]);
        let platform = map(vec![
            ("kind", s("platform_binding_example")),
            ("code", s("PERB")),
            ("road", s("platform")),
            ("track", s("binding")),
        ]);
        let wf = map(vec![
            ("kind", s("atomic_workflow")),
            ("code", s("DBWF")),
            ("road", s("domain")),
            ("track", s("behavior")),
        ]);
        render(
            vec![
                Kind::new(
                    &domain,
                    &registry,
                    vec!["mail::DERB_SEND".into(), "shop::DERB_BUY".into()],
                )
                .unwrap(),
                Kind::new(&platform, &registry, vec!["platform::PERB_RUN".into()]).unwrap(),
                Kind::new(&wf, &registry, vec![]).unwrap(),
            ],
            query,
        )
    }
    #[test]
    fn groups_by_observed_namespace_and_keeps_each_lane() {
        let h = example(
            "q=rb&lane=domain+binding&category=operational&namespace=mail&usage=Present",
        );
        for needle in [
            "1 of 3 kinds",
            "./kind/domain_binding_example",
            "./artifact/platform::PPKD_EXAMPLE",
            "./artifact/mail::DERB_SEND",
            "mail (1)",
            "scope=rowgroup>domain binding <span>1 kind · 1 artifact</span>",
        ] {
            assert!(h.contains(needle), "{needle}");
        }
        assert!(!h.contains("shop::DERB_BUY") && !h.contains("<th>Lane</th>"));
        let all = example("");
        let at = |lane: &str| all.find(&format!("scope=rowgroup>{lane} ")).unwrap();
        assert!(at("platform binding") < at("domain behavior") && at("domain behavior") < at("domain binding"));
    }
    #[test]
    fn compares_suffixes_and_keeps_unused_kinds() {
        let h = example("sort=Suffix");
        assert!(h.contains("3 of 3 kinds") && h.contains("<td>platform binding</td>"));
        assert!(
            h.find("DERB").unwrap() < h.find("PERB").unwrap()
                && h.find("PERB").unwrap() < h.find("DBWF").unwrap()
        );
        assert!(example("usage=Unused").contains("1 of 3 kinds"));
        assert!(example("namespace=platform&usage=Unused").contains("2 of 3 kinds"));
        assert!(example("q=domain+binding").contains("1 of 3 kinds"));
        assert!(example("q=%22%3C").contains("&quot;&lt;"));
    }
}

pub(super) struct Source<'a> {
    pub snap: &'a pgc_ri2_snapshot_inspector::Snapshot,
    pub vocab: Value,
    pub inventory: &'a BTreeMap<String, String>,
    pub ids: BTreeMap<String, Vec<String>>,
}

pub(super) fn combined(
    sources: &[Source<'_>],
    query: &str,
    matrix: bool,
) -> Result<String, String> {
    let mut rows = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut membership = BTreeMap::<&str, Vec<_>>::new();
    for source in sources {
        for digest in source.inventory.values() {
            membership.entry(digest).or_default().push(source.snap);
        }
    }
    for source in sources {
        let registry = source
            .vocab
            .get("registry")
            .map(Value::list)
            .unwrap_or_default();
        for entry in source
            .vocab
            .get("vocabulary")
            .ok_or("Missing vocabulary")?
            .list()
            .iter()
            .filter(|e| authored(e))
        {
            let name = entry.str_at(&["kind"]).ok_or("Missing kind")?;
            let mut ids = Vec::new();
            for id in &source.ids[name] {
                let digest = source
                    .inventory
                    .get(id)
                    .ok_or_else(|| format!("Missing artifact {id}"))?;
                if seen.insert(digest) {
                    ids.push(id.clone());
                }
            }
            let mut row = Kind::new(entry, registry, ids)?;
            row.base = format!("/s/{}", source.snap.identity);
            for item in row.instances.values_mut().flatten() {
                item.origin = source.snap.identity.clone();
                item.label = source.snap.name.clone();
                let members = &membership[source.inventory[&item.id].as_str()];
                if members.len() > 1 {
                    write!(item.shared, "<details><summary>Shared by {} seals</summary>", members.len()).unwrap();
                    for snap in members {
                        write!(item.shared, r#"<a href="/s/{}/">{}</a>"#, snap.identity, esc(&snap.name)).unwrap();
                    }
                    item.shared.push_str("</details>");
                }
            }
            // Keep differing definitions separate even if the code is unchanged.
            let key = (
                super::canonical_text(entry),
                row.definition,
                row.definition.and_then(|id| source.inventory.get(id)),
            );
            let instances = std::mem::take(&mut row.instances);
            let base = row.base.clone();
            let merged = rows.entry(key).or_insert(row);
            // Prefer a definition page that also has instances of this kind.
            if merged.instances.is_empty() && !instances.is_empty() {
                merged.base = base;
            }
            for (ns, mut items) in instances {
                merged.instances.entry(ns).or_default().append(&mut items);
            }
        }
    }
    let mut rows: Vec<_> = rows.into_values().collect();
    rows.sort_by_key(|r| r.code);
    if !matrix {
        return Ok(render(rows, query));
    }
    let lanes: BTreeSet<_> = rows.iter().map(|r| &r.lane).collect();
    let categories: BTreeSet<_> = rows.iter().map(|r| r.category).collect();
    let mut html = String::from(
        "<p>Distinct artifact versions by lane and category. Select a code to inspect its instances across systems.</p><div class=matrix-scroll><table><tr><th>Category</th>",
    );
    for l in &lanes {
        write!(html, "<th>{}</th>", esc(l)).unwrap();
    }
    html.push_str("</tr>");
    for category in categories {
        write!(html, "<tr><th>{}</th>", esc(category)).unwrap();
        for l in &lanes {
            html.push_str("<td>");
            for r in rows
                .iter()
                .filter(|r| r.category == category && &r.lane == *l)
            {
                write!(
                    html,
                    r#"<a class=chip href="./kind-index?q={}">{} ({})</a>"#,
                    super::rules::encode(r.code),
                    esc(r.code),
                    r.count()
                )
                .unwrap();
            }
            html.push_str("</td>");
        }
        html.push_str("</tr>");
    }
    html.push_str("</table></div>");
    Ok(html)
}
