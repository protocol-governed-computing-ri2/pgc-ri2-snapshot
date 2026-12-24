//! Compare declared placement with instances visible in one seal.
use super::{Page, Value, decode, esc, group, link};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

struct Kind<'a> {
    code: &'a str,
    name: &'a str,
    placement: String,
    category: &'a str,
    contract: Option<&'a str>,
    instances: BTreeMap<String, Vec<String>>,
}

impl<'a> Kind<'a> {
    fn new(entry: &'a Value, registry: &'a [Value], ids: Vec<String>) -> Result<Self, String> {
        let name = entry.str_at(&["kind"]).ok_or("Missing kind")?;
        let label = if entry.get("lane").is_some() {
            "Lane"
        } else {
            "Part"
        };
        let mut instances = BTreeMap::<String, Vec<String>>::new();
        for id in ids {
            let ns = id.split_once("::").map_or("Unqualified", |(ns, _)| ns);
            instances.entry(ns.to_owned()).or_default().push(id);
        }
        Ok(Self {
            name,
            code: entry.str_at(&["code"]).ok_or("Missing kind code")?,
            placement: format!(
                "{label} · {}",
                group(entry)
                    .ok_or("Missing lane or part")?
                    .replace('_', " ")
            ),
            category: entry.str_at(&["category"]).unwrap_or(""),
            contract: registry
                .iter()
                .find(|r| r.str_at(&["kind"]) == Some(name))
                .and_then(|r| r.str_at(&["contract"])),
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
        for entry in entries {
            let ids = self.identities(entry.str_at(&["kind"]).ok_or("Missing kind")?)?;
            rows.push(Kind::new(entry, registry, ids)?);
        }
        Ok(("Kind Code Index".into(), render(rows, query)))
    }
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
        r#"<p>Open a code for its fields and contract. Expand a namespace to inspect its artifacts in this seal. Sort by suffix to compare related codes across scopes.</p>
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
        "place",
        "Lane or part",
        choices(rows.iter().map(|r| r.placement.as_str())),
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
            && (place.is_empty() || r.placement == place)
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
    html.push_str("<p class=muted>Placement comes from the vocabulary. Usage counts instances in the selected namespace or the whole seal. Choose Unused to find kinds with zero instances there.</p>");
    if rows.is_empty() {
        html.push_str("<p>No kinds match these filters.</p>");
        return html;
    }
    html.push_str("<table class=kind-index><thead><tr><th>Code</th><th>Kind</th><th>Declared placement</th><th>Category</th><th>Contract</th><th>Instances by namespace</th></tr></thead><tbody>");
    for r in rows {
        write!(html,r#"<tr><th scope="row"><a href="./kind/{}"><code>{}</code></a></th><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>"#,esc(r.name),esc(r.code),esc(r.name),esc(&r.placement),esc(r.category),r.contract.map(link).unwrap_or_else(||"—".into())).unwrap();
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
            for id in ids {
                html.push_str(&link(&id));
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
            ("contract", s("platform::PPKC_EXAMPLE")),
        ])];
        let old = map(vec![
            ("kind", s("domain_binding_example")),
            ("code", s("DERB")),
            ("part", s("domain_binding")),
            ("category", s("operational")),
        ]);
        let new = map(vec![
            ("kind", s("platform_binding_example")),
            ("code", s("PERB")),
            ("lane", s("platform_binding")),
        ]);
        let wf = map(vec![
            ("kind", s("workflow")),
            ("code", s("DBWF")),
            ("lane", s("domain_behavior")),
        ]);
        render(
            vec![
                Kind::new(
                    &old,
                    &registry,
                    vec!["mail::DERB_SEND".into(), "shop::DERB_BUY".into()],
                )
                .unwrap(),
                Kind::new(&new, &registry, vec!["platform::PERB_RUN".into()]).unwrap(),
                Kind::new(&wf, &registry, vec![]).unwrap(),
            ],
            query,
        )
    }
    #[test]
    fn groups_by_observed_namespace_and_preserves_declared_placement() {
        let h = example(
            "q=rb&place=Part+%C2%B7+domain+binding&category=operational&namespace=mail&usage=Present",
        );
        for needle in [
            "1 of 3 kinds",
            "./kind/domain_binding_example",
            "./artifact/platform::PPKC_EXAMPLE",
            "./artifact/mail::DERB_SEND",
            "mail (1)",
            "<td>Part · domain binding</td>",
        ] {
            assert!(h.contains(needle), "{needle}");
        }
        assert!(!h.contains("shop::DERB_BUY"));
    }
    #[test]
    fn compares_suffixes_and_keeps_unused_kinds() {
        let h = example("sort=Suffix");
        assert!(h.contains("3 of 3 kinds") && h.contains("<td>Lane · platform binding</td>"));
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
