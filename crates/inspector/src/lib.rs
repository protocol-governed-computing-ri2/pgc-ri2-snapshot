//! The snapshot inspector: answers the reads a sealed snapshot declares.
//!
//! The inspector opens a snapshot only after acceptance checks 1 to 5 pass (SPECIFICATION.md §4).
//! It answers a question only when one of the snapshot's own `read_operation` artifacts declares it.
//! It checks the inputs against the declaration's `inputs`, uses only the projections the
//! declaration `reads`, and checks its answer against the declaration's `answer`. It refuses a
//! question no declaration covers, and one it cannot answer (IN-9). It never falls back to another
//! source (IN-10).
//!
//! The code knows how to produce each answer field, such as `identities` or `governed_by`. It holds
//! no list of questions: the snapshot's declarations are the questions.
//!
//! Every read passes [`access`] first: the claimed profile decides who may read, and each read leaves
//! a record.

pub mod access;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pgc_ri2_snapshot_format::{accept, canonical, digest, from_canonical, Map, Value};

/// The inputs of one question, by name.
pub type Inputs = BTreeMap<String, String>;

/// A sealed snapshot that passed acceptance checks 1 to 5, held in memory for reading.
pub struct Snapshot {
    pub complete: bool,
    /// Release name from the accepted root, for the inspector header.
    pub name: String,
    pub identity: String,
    pub claimed: String,
    pub leaves: usize,
    /// Parts actually present, including parts inherited from the baseline.
    pub parts: Vec<(String, String)>,
    artifact_digests: BTreeMap<String, String>,
    artifacts: BTreeMap<String, Value>,
    order: Vec<String>,
    projections: BTreeMap<String, Value>,
    evidence: Option<PathBuf>,
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

pub fn map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}

fn is_digest(x: &str) -> bool {
    x.len() == 64 && x.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn is_name(x: &str) -> bool {
    match x.split_once("::") {
        Some((ns, n)) => {
            !ns.is_empty() && ns.chars().all(|c| c == '_' || c.is_ascii_lowercase())
                && !n.is_empty() && n.chars().all(|c| c == '_' || c.is_ascii_digit() || c.is_ascii_uppercase())
        }
        None => false,
    }
}

/// An identity names an artifact (`namespace::NAME`) or, by its digest, a snapshot or a proposal.
fn is_identity(x: &str) -> bool {
    is_name(x) || is_digest(x)
}

fn is_word(x: &str) -> bool {
    !x.is_empty() && x.chars().all(|c| c == '_' || c.is_ascii_digit() || c.is_ascii_lowercase())
}

fn required(def: &Value) -> bool {
    matches!(def.get("required"), Some(Value::Bool(true))) || def.str_at(&["required"]) == Some("true")
}

/// Whether a value fits a declared shape: `holds` with its `of` and `fields`.
fn fits(v: &Value, def: &Value) -> bool {
    fits_holds(v, def.str_at(&["holds"]).unwrap_or(""), def)
}

fn fits_holds(v: &Value, holds: &str, def: &Value) -> bool {
    match holds {
        "identity" => v.as_str().is_some_and(is_identity),
        "kind" | "word" => v.as_str().is_some_and(is_word),
        "digest" => v.as_str().is_some_and(is_digest),
        "number" => matches!(v, Value::Int(_)),
        "list" => {
            let of = def.str_at(&["of"]).unwrap_or("");
            v.as_list().is_some_and(|l| l.iter().all(|x| fits_holds(x, of, def)))
        }
        "mapping" | "kind_declaration" => match (v.as_map(), def.get("fields")) {
            (Some(m), Some(fields)) => fits_fields(m, fields.map()),
            (Some(_), None) => true,
            _ => false,
        },
        _ => false,
    }
}

fn fits_fields(m: &Map, fields: &Map) -> bool {
    fields.0.iter().all(|(k, def)| match m.get(k) {
        Some(v) => fits(v, def),
        None => !required(def),
    }) && m.keys().all(|k| fields.contains(k))
}

/// Every string value inside a value.
fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Str(x) => out.push(x),
        Value::List(l) => l.iter().for_each(|x| strings(x, out)),
        Value::Map(m) => m.0.iter().for_each(|(_, x)| strings(x, out)),
        _ => {}
    }
}

/// Whether a record's determinative content names an identity: as a value, as the artifact of a
/// violation (`<artifact>#…`), as the baseline of a change (`…@<baseline>`), or as the snapshot a
/// determination sealed (`sealed:<identity>`).
fn mentions(v: &Value, id: &str) -> bool {
    let mut all = Vec::new();
    strings(v, &mut all);
    all.into_iter().any(|x| {
        x == id || x.starts_with(&format!("{id}#")) || x.ends_with(&format!("@{id}")) || x == format!("sealed:{id}")
    })
}

impl Snapshot {
    /// Open a snapshot: run acceptance checks 1 to 5, then read every artifact and projection leaf.
    /// `evidence` is the folder of determination records that sits beside the snapshot.
    pub fn open(dir: &Path, evidence: Option<&Path>) -> Result<Self, String> {
        let c = accept::check(dir)?;
        let mut artifacts = BTreeMap::new();
        let mut order = Vec::new();
        for (id, v) in accept::artifacts(dir)? {
            order.push(id.clone());
            artifacts.insert(id, v);
        }
        let mut projections = BTreeMap::new();
        for name in &c.projections {
            let leaf = accept::leaf(dir, name)?;
            let v = from_canonical(&leaf.bytes).map_err(|r| format!("projection {name}: {}", r.0))?;
            projections.insert(name.clone(), v);
        }
        let name = c.root.str_at(&["name"]).unwrap_or_default().to_string();
        let artifact_digests = accept::listed(&c.root)?.iter()
            .filter(|leaf| leaf.str_at(&["type"]) == Some("artifact"))
            .map(|leaf| Ok((leaf.str_at(&["name"]).ok_or("missing artifact name")?.to_owned(),
                            leaf.str_at(&["digest"]).ok_or("missing artifact digest")?.to_owned())))
            .collect::<Result<_, String>>()?;
        let parts = accept::parts_of(&c.root);
        Ok(Snapshot { complete: accept::complete(&c.root), name, parts, artifact_digests, identity: c.identity, claimed: c.claimed, leaves: c.leaves, artifacts, order, projections, evidence: evidence.map(Path::to_path_buf) })
    }

    /// Classify the constituents of a declared snapshot-self answer using accepted leaf metadata.
    pub fn artifact_versions(&self, answer: &Value) -> Result<&BTreeMap<String, String>, String> {
        let digests: BTreeSet<_> = answer.get("constituents").ok_or("Missing constituents")?.strs().into_iter().collect();
        if answer.str_at(&["snapshot"]) != Some(&self.identity) || !self.artifact_digests.values().all(|d| digests.contains(d.as_str())) {
            return Err("Snapshot constituents disagree with the accepted root".into());
        }
        Ok(&self.artifact_digests)
    }

    /// Artifact leaves in the accepted root, in contrast to all leaves.
    pub fn artifact_count(&self) -> usize { self.order.len() }

    /// Includes the store index itself.
    pub fn projection_count(&self) -> usize { self.projections.len() }

    /// Every read the snapshot declares, by identity, with its declaration.
    pub fn reads(&self) -> Vec<(&str, &Value)> {
        self.order.iter()
            .map(|id| (id.as_str(), &self.artifacts[id]))
            .filter(|(_, a)| a.str_at(&["envelope", "kind"]) == Some("read_operation"))
            .filter_map(|(id, a)| a.get("declaration").map(|d| (id, d)))
            .collect()
    }

    /// The one declared read whose answer holds exactly these fields.
    pub fn read_answering(&self, fields: &[&str]) -> Result<String, String> {
        let want: BTreeSet<&str> = fields.iter().copied().collect();
        let found: Vec<&str> = self.reads().into_iter()
            .filter(|(_, d)| d.get("answer").is_some_and(|a| a.map().keys().collect::<BTreeSet<_>>() == want))
            .map(|(id, _)| id)
            .collect();
        match found.as_slice() {
            [one] => Ok(one.to_string()),
            [] => Err(format!("the snapshot declares no read that answers {}", fields.join(", "))),
            many => Err(format!("more than one declared read answers {}: {}", fields.join(", "), many.join(", "))),
        }
    }

    fn index_row(&self, id: &str) -> Option<&Value> {
        self.projections.get("identity_index")?.list().iter().find(|r| r.str_at(&["identity"]) == Some(id))
    }

    /// The identities the kind index lists for one kind.
    fn of_kind(&self, kind: &str) -> Vec<String> {
        self.projections.get("kind_index").map(Value::list).unwrap_or(&[]).iter()
            .find(|r| r.str_at(&["kind"]) == Some(kind))
            .map(|r| r.get("identities").map(|l| l.strs().into_iter().map(String::from).collect()).unwrap_or_default())
            .unwrap_or_default()
    }

    /// Every operation of one system, found by reference from its workflow, one row each: the
    /// ingress and egress the workflow names, the contracts its steps go
    /// through in order, the capabilities that realize them, the bindings of those capabilities, the
    /// events it announces. An empty list is an absence the ledger decided. Beside the rows: each
    /// artifact of these kinds in the system that no workflow reaches, and for each column the ledger
    /// questions its artifacts answer, which are the questions that decide a column's absences.
    fn operations(&self, system: &str) -> (Vec<Value>, Vec<Value>, Value) {
        let own = |id: &String| id.split_once("::").is_some_and(|(ns, _)| ns == system);
        let decl = |id: &str| self.artifacts.get(id).and_then(|a| a.get("declaration"));
        let field = |id: &str, f: &str| decl(id).and_then(|d| d.str_at(&[f])).map(String::from);
        let naming = |kinds: &[&str], f: &str, targets: &[String]| -> Vec<String> {
            kinds.iter().flat_map(|k| self.of_kind(k)).filter(|i| field(i, f).is_some_and(|t| targets.contains(&t))).collect()
        };
        let mut rows = Vec::new();
        let mut reached: BTreeSet<String> = BTreeSet::new();
        for wf in self.of_kind("atomic_workflow").into_iter().filter(own) {
            let steps: Vec<String> = decl(&wf).and_then(|d| d.get("steps")).map(Value::list).unwrap_or(&[]).iter()
                .filter_map(|st| st.str_at(&["contract"]).map(String::from)).collect();
            let capabilities = naming(&["side_effect", "transform"], "realizes", &steps);
            let bindings = naming(&["domain_realization_binding"], "capability", &capabilities);
            let ingress: Vec<String> = field(&wf, "ingress").into_iter().collect();
            let egress: Vec<String> = field(&wf, "egress").into_iter().collect();
            let announces: Vec<String> = decl(&wf).and_then(|d| d.get("announces")).map(|l| l.strs().into_iter().map(String::from).collect()).unwrap_or_default();
            // the workflow's subdomain, and each record type it reads; a read of another subdomain's type is a
            // dependency across subdomains (`6c` §5.3)
            let subdomain = field(&wf, "subdomain").unwrap_or_default();
            let reads: Vec<String> = decl(&wf).and_then(|d| d.at(&["intent", "reads"])).map(|l| l.strs().into_iter().map(String::from).collect()).unwrap_or_default();
            let across: Vec<String> = reads.iter().filter(|r| field(r, "subdomain").unwrap_or_default() != subdomain).cloned().collect();
            for x in [vec![wf.clone()], ingress.clone(), egress.clone(), steps.clone(), capabilities.clone(), bindings.clone(), announces.clone()].concat() {
                reached.insert(x);
            }
            let list = |v: Vec<String>| Value::List(v.into_iter().map(|x| s(&x)).collect());
            rows.push(map(vec![
                ("workflow", s(&wf)),
                ("ingress", list(ingress)),
                ("egress", list(egress)),
                ("steps", list(steps)),
                ("capabilities", list(capabilities)),
                ("bindings", list(bindings)),
                ("announces", list(announces)),
                ("subdomain", s(&subdomain)),
                ("reads", list(reads)),
                ("reads_across", list(across)),
            ]));
        }
        let kinds = ["ingress", "egress", "component_contract", "side_effect",
                     "transform", "domain_realization_binding", "event"];
        let unreached = kinds.iter().flat_map(|k| self.of_kind(k)).filter(|i| own(i) && !reached.contains(i)).map(|i| s(&i)).collect();
        let columns: [(&str, &[&str]); 7] = [
            ("workflow", &["atomic_workflow"]), ("ingress", &["ingress"]), ("egress", &["egress"]),
            ("steps", &["component_contract"]), ("capabilities", &["side_effect", "transform"]),
            ("bindings", &["domain_realization_binding"]), ("announces", &["event"]),
        ];
        let mut decided = Map::default();
        for (column, kinds) in columns {
            let mut questions: BTreeSet<String> = BTreeSet::new();
            for i in kinds.iter().flat_map(|k| self.of_kind(k)).filter(own) {
                for q in decl(&i).and_then(|d| d.at(&["provenance", "answers"])).map(Value::list).unwrap_or(&[]).iter().filter_map(|a| a.str_at(&["question"])) {
                    questions.insert(q.to_string());
                }
            }
            decided.insert(column.to_string(), Value::List(questions.into_iter().map(|q| s(&q)).collect()));
        }
        (rows, unreached, Value::Map(decided))
    }

    /// A record type's transitions. The record type lists its moves, and each workflow claims in its
    /// intent the moves it takes, so a transition is one move and one workflow that claims it. A
    /// move two workflows claim is two transitions, and a move no workflow claims keeps its row.
    fn transitions(&self, id: &str) -> Vec<Value> {
        let part = |i: &str, path: &[&str]| {
            self.artifacts.get(i).and_then(|a| a.get("declaration")).and_then(|d| d.at(path)).cloned()
        };
        let workflows = self.of_kind("atomic_workflow");
        let mut rows = Vec::new();
        for m in part(id, &["lifecycle", "moves"]).as_ref().map(Value::list).unwrap_or(&[]) {
            let claims = |w: &&String| {
                part(w, &["intent", "affects"]).as_ref().map(Value::list).unwrap_or(&[]).iter().any(|a| {
                    let from = match a.get("from") {
                        Some(Value::List(l)) => m.get("from").is_some_and(|f| l.contains(f)),
                        one => one == m.get("from"),
                    };
                    a.str_at(&["target"]) == Some(id) && a.get("to") == m.get("to") && from
                })
            };
            let takers: Vec<&String> = workflows.iter().filter(claims).collect();
            let row = m.as_map().cloned().unwrap_or_default();
            if takers.is_empty() {
                rows.push(Value::Map(row.clone()));
            }
            for w in takers {
                let mut row = row.clone();
                if let Some(operation) = part(w, &["intent", "operation"]) {
                    row.insert("operation".into(), operation);
                }
                row.insert("workflow".into(), s(w));
                rows.push(Value::Map(row));
            }
        }
        rows
    }

    /// Answer one declared read.
    pub fn answer(&self, read: &str, inputs: &Inputs) -> Result<Value, String> {
        let d = self.reads().into_iter().find(|(id, _)| *id == read).map(|(_, d)| d)
            .ok_or_else(|| format!("the snapshot declares no read {read}"))?;
        let declared_inputs = d.get("inputs").map(Value::map).cloned().unwrap_or_default();
        for (k, def) in &declared_inputs.0 {
            if required(def) && !inputs.contains_key(k) {
                return Err(format!("{read} needs the input {k}"));
            }
        }
        for (k, v) in inputs {
            let def = declared_inputs.get(k).ok_or_else(|| format!("{read} declares no input {k}"))?;
            if !fits(&s(v), def) {
                return Err(format!("{read}: {k}={v} does not fit what the input holds"));
            }
        }
        let projection_of = |contract: &str| self.artifacts.get(contract).and_then(|a| a.str_at(&["declaration", "projection"]));
        let declared: BTreeSet<&str> = d.get("reads").map(|r| r.strs()).unwrap_or_default().into_iter().filter_map(projection_of).collect();
        let need = |p: &str| -> Result<(), String> {
            if !declared.contains(p) {
                return Err(format!("{read} does not declare that it reads the {p} projection"));
            }
            if p != "canonical_form" && !self.projections.contains_key(p) {
                return Err(format!("the snapshot holds no {p} projection"));
            }
            Ok(())
        };
        let input = |k: &str| inputs.get(k).map(String::as_str).ok_or_else(|| format!("{read} needs the input {k}"));
        let known = |id: &str| self.index_row(id).ok_or_else(|| format!("the identity index lists no {id}"));
        let answer_def = d.get("answer").map(Value::map).cloned().unwrap_or_default();
        let mut out = Map::default();
        for (field, _) in &answer_def.0 {
            let value = match field.as_str() {
                "identities" => {
                    need("kind_index")?;
                    let k = input("kind")?;
                    let row = self.projections["kind_index"].list().iter().find(|r| r.str_at(&["kind"]) == Some(k))
                        .ok_or_else(|| format!("the kind index lists no kind {k}"))?;
                    row.get("identities").cloned().unwrap_or(Value::List(vec![]))
                }
                "kind" => {
                    need("identity_index")?;
                    known(input("identity")?)?.get("kind").cloned().ok_or("the identity index row names no kind")?
                }
                "declaration" => {
                    need("canonical_form")?;
                    let id = input("identity")?;
                    known(id)?;
                    self.artifacts[id].get("declaration").cloned().unwrap_or(Value::Map(Map::default()))
                }
                "governed_by" => {
                    need("canonical_form")?;
                    let id = input("identity")?;
                    known(id)?;
                    let follows = d.at(&["class", "follows"]).map(|f| f.strs()).unwrap_or_default();
                    if follows.is_empty() {
                        return Err(format!("{read} names no field to follow"));
                    }
                    Value::List(self.follow(id, &follows).into_iter().map(|x| s(&x)).collect())
                }
                "records" => {
                    need("identity_index")?;
                    let id = input("identity")?;
                    known(id)?;
                    if d.get("evidence") != Some(&Value::Bool(true)) && d.str_at(&["evidence"]) != Some("true") {
                        return Err(format!("{read} does not declare that it reads evidence"));
                    }
                    Value::List(self.records_about(id)?)
                }
                "steps" => {
                    need("kind_index")?;
                    need("canonical_form")?;
                    if d.get("evidence") != Some(&Value::Bool(true)) && d.str_at(&["evidence"]) != Some("true") {
                        return Err(format!("{read} does not declare that it reads evidence"));
                    }
                    Value::List(self.profile(input("system")?)?)
                }
                "writers" => {
                    need("kind_index")?;
                    need("canonical_form")?;
                    let id = input("identity")?;
                    known(id)?;
                    let mut writers = Vec::new();
                    for workflow in self.of_kind("atomic_workflow") {
                        let decl = self.artifacts[&workflow].at(&["declaration", "intent"]);
                        let operation = decl.and_then(|d| d.get("operation")).cloned().unwrap_or(s(""));
                        for a in decl.and_then(|d| d.get("affects")).map(Value::list).unwrap_or(&[]) {
                            if a.str_at(&["target"]) != Some(id) {
                                continue;
                            }
                            let mut entry = Map::default();
                            entry.insert("workflow".into(), s(&workflow));
                            entry.insert("operation".into(), operation.clone());
                            for (k, v) in a.as_map().map(|m| m.0.clone()).unwrap_or_default() {
                                if k != "target" {
                                    entry.insert(k, v);
                                }
                            }
                            writers.push(Value::Map(entry));
                        }
                    }
                    Value::List(writers)
                }
                "transitions" => {
                    need("kind_index")?;
                    need("canonical_form")?;
                    let id = input("identity")?;
                    if known(id)?.str_at(&["kind"]) != Some("record_type") {
                        return Err(format!("{id} is no record type, so it has no lifecycle"));
                    }
                    Value::List(self.transitions(id))
                }
                "operations" | "unreached" | "decided_by" => {
                    need("kind_index")?;
                    need("canonical_form")?;
                    let (operations, unreached, decided_by) = self.operations(input("system")?);
                    match field.as_str() {
                        "operations" => Value::List(operations),
                        "unreached" => Value::List(unreached),
                        _ => decided_by,
                    }
                }
                "snapshot" => s(&self.identity),
                "claimed_profile" => s(&self.claimed),
                "constituents" => {
                    need("store_index")?;
                    Value::List(self.projections["store_index"].list().iter().filter_map(|r| r.get("digest").cloned()).collect())
                }
                other => return Err(format!("this inspector cannot produce the answer field {other}")),
            };
            out.insert(field.clone(), value);
        }
        let answer = Value::Map(out);
        let Value::Map(m) = &answer else { unreachable!() };
        if !fits_fields(m, &answer_def) {
            return Err(format!("fault: the answer to {read} does not fit its declared answer"));
        }
        Ok(answer)
    }

    /// Every identity reached from `id` through the named fields, in the order first reached. A
    /// field is read from the envelope's governance and from the declaration.
    fn follow(&self, id: &str, fields: &[&str]) -> Vec<String> {
        let mut reached: Vec<String> = Vec::new();
        let mut queue = vec![id.to_string()];
        while !queue.is_empty() {
            let x = queue.remove(0);
            let Some(a) = self.artifacts.get(&x) else { continue };
            for f in fields {
                let mut found = Vec::new();
                if *f == "references" {
                    if let Some(d) = a.get("declaration") {
                        strings(d, &mut found);
                    }
                } else {
                    for at in [a.at(&["envelope", "governance", f]), a.at(&["declaration", f])].into_iter().flatten() {
                        strings(at, &mut found);
                    }
                }
                for y in found {
                    if y != id && self.artifacts.contains_key(y) && !reached.iter().any(|r| r == y) {
                        reached.push(y.to_string());
                        queue.push(y.to_string());
                    }
                }
            }
        }
        reached
    }

    /// Every record in the evidence folder, in file-name order. Each must be named by its own
    /// digest, or the inspector refuses the folder.
    fn evidence_records(&self) -> Result<Vec<Value>, String> {
        let dir = self.evidence.as_ref().ok_or("this read answers from the evidence folder: give --evidence <dir>")?;
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir).map_err(|e| format!("evidence: {e}"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| !n.starts_with('.')))
            .collect();
        entries.sort();
        let mut out = Vec::new();
        for path in entries {
            let bytes = std::fs::read(&path).map_err(|e| format!("evidence: {e}"))?;
            let stem = path.file_stem().and_then(|n| n.to_str()).unwrap_or("");
            if stem != digest(&bytes) || path.extension().and_then(|e| e.to_str()) != Some("json") {
                return Err(format!("evidence: {} is not named by its digest", path.display()));
            }
            out.push(from_canonical(&bytes).map_err(|r| format!("evidence: {}: {}", path.display(), r.0))?);
        }
        Ok(out)
    }

    /// The fuel profile of `system` under this snapshot: one row per realization binding, with the
    /// workflow and step its component serves, the binding's costs, and the fuel each run of the
    /// component used, as the execution records under this snapshot show it. The peak is the most
    /// any run used of the fuel it earned. Fuel counts the same on every machine, so the same
    /// evidence gives the same rows.
    fn profile(&self, system: &str) -> Result<Vec<Value>, String> {
        let prefix = format!("{system}::");
        let mut serves: BTreeMap<String, (String, String)> = BTreeMap::new();
        for wf in self.of_kind("atomic_workflow").into_iter().filter(|w| w.starts_with(&prefix)) {
            for step in self.artifacts[&wf].at(&["declaration", "steps"]).map(Value::list).unwrap_or(&[]) {
                if let Some(c) = step.str_at(&["contract"]) {
                    serves.insert(c.to_string(), (wf.clone(), c.to_string()));
                }
            }
        }
        let mut fuel: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        let mut peak: BTreeMap<String, i64> = BTreeMap::new();
        let under = format!("@{}", self.identity);
        for record in self.evidence_records()? {
            let Some(det) = record.get("determinative") else { continue };
            if det.str_at(&["record_type"]) != Some("execution") || !det.str_at(&["input_ref"]).is_some_and(|r| r.ends_with(&under)) {
                continue;
            }
            for step in det.get("path").map(Value::list).unwrap_or(&[]) {
                if let (Some(c), Some(Value::Int(f))) = (step.str_at(&["component"]), step.get("fuel")) {
                    if c.starts_with(&prefix) {
                        fuel.entry(c.to_string()).or_default().push(*f);
                        if let Some(Value::Int(credit)) = step.get("credit").filter(|v| matches!(v, Value::Int(n) if *n > 0)) {
                            let p = peak.entry(c.to_string()).or_default();
                            *p = (*p).max(*f * 100 / credit);
                        }
                    }
                }
            }
        }
        let mut rows = Vec::new();
        for binding in self.of_kind("domain_realization_binding").into_iter().filter(|b| b.starts_with(&prefix)) {
            let d = self.artifacts[&binding].get("declaration").ok_or_else(|| format!("{binding} holds no declaration"))?;
            let component = d.str_at(&["capability"]).ok_or_else(|| format!("{binding} binds no capability"))?;
            let cost = |k: &str| match d.get(k) { Some(Value::Int(b)) if *b >= 0 => Ok(*b), _ => Err(format!("{binding} gives no {k}")) };
            let (base, per_record, per_byte) = (cost("base")?, cost("per_record")?, cost("per_byte")?);
            let realizes = self.artifacts.get(component).and_then(|c| c.str_at(&["declaration", "realizes"])).unwrap_or("");
            let (workflow, step) = serves.get(realizes).cloned().ok_or_else(|| format!("{component} realizes {realizes}, which no workflow of {system} steps through"))?;
            let mut runs = fuel.get(component).cloned().unwrap_or_default();
            runs.sort_unstable();
            let n = runs.len();
            let at = |rank: usize| if n == 0 { 0 } else { runs[rank.min(n) - 1] };
            let max = at(n);
            rows.push(map(vec![
                ("workflow", s(&workflow)),
                ("step", s(&step)),
                ("component", s(component)),
                ("base", Value::Int(base)),
                ("per_record", Value::Int(per_record)),
                ("per_byte", Value::Int(per_byte)),
                ("runs", Value::Int(n as i64)),
                ("median", Value::Int(at(n.div_ceil(2)))),
                ("p95", Value::Int(at((n * 95).div_ceil(100)))),
                ("max", Value::Int(max)),
                ("peak_percent", Value::Int(peak.get(component).copied().unwrap_or(0))),
            ]));
        }
        Ok(rows)
    }

    /// The records in the evidence folder whose determinative content names `id`. Each record file
    /// must be named by its own digest, or the inspector refuses the folder.
    fn records_about(&self, id: &str) -> Result<Vec<Value>, String> {
        let mut found = Vec::new();
        for record in self.evidence_records()? {
            let Some(det) = record.get("determinative") else { continue };
            // A read record is about a read, never about the artifact the read named (access.rs).
            if det.str_at(&["record_type"]) == Some("read") {
                continue;
            }
            if mentions(det, id) {
                let field = |k: &str| det.get(k).cloned().unwrap_or(s(""));
                // A role change names its subject as `<snapshot>#<role>`. The read answers with an
                // identity, so it gives the snapshot, and the record keeps the role.
                let subject = det.str_at(&["subject_ref"]).unwrap_or("");
                let subject = subject.split_once('#').map_or(subject, |(identity, _)| identity);
                found.push(map(vec![
                    ("record_type", field("record_type")),
                    ("consequence", field("consequence")),
                    ("governing_ref", field("governing_ref")),
                    ("subject_ref", s(subject)),
                ]));
            }
        }
        Ok(found)
    }
}

/// A value in canonical form, as text.
pub fn canonical_text(v: &Value) -> String {
    String::from_utf8(canonical(v).unwrap_or_default()).unwrap_or_default()
}

/// A value indented for people. The bytes on disk stay canonical.
pub fn pretty(v: &Value) -> String {
    let mut out = String::new();
    indent(v, 0, &mut out);
    out
}

fn indent(v: &Value, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth + 1);
    let close = "  ".repeat(depth);
    match v {
        Value::List(l) if !l.is_empty() => {
            out.push_str("[\n");
            for (n, x) in l.iter().enumerate() {
                out.push_str(&pad);
                indent(x, depth + 1, out);
                out.push_str(if n + 1 < l.len() { ",\n" } else { "\n" });
            }
            out.push_str(&close);
            out.push(']');
        }
        Value::Map(m) if !m.0.is_empty() => {
            let mut keys: Vec<&(String, Value)> = m.0.iter().collect();
            keys.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push_str("{\n");
            for (n, (k, x)) in keys.iter().enumerate() {
                out.push_str(&pad);
                out.push_str(&canonical_text(&Value::Str(k.clone())));
                out.push_str(": ");
                indent(x, depth + 1, out);
                out.push_str(if n + 1 < keys.len() { ",\n" } else { "\n" });
            }
            out.push_str(&close);
            out.push('}');
        }
        other => out.push_str(&canonical_text(other)),
    }
}

/// A reading view of one artifact leaf, written from its machine block alone, so it cannot drift
/// from it: the identity, the envelope as a table, and each declaration field in the leaf's order.
/// A list of mappings becomes a table. The inspector renders it on demand; no snapshot or release
/// holds it. `tools/lanes/draw_reading_views.py` writes the same view from the same block.
pub fn view(leaf: &Value) -> String {
    let env = leaf.get("envelope");
    let gov = env.and_then(|e| e.get("governance"));
    let at = |v: Option<&Value>, k: &str| v.and_then(|x| x.get(k)).map(inline).unwrap_or_else(|| "None".into());
    let mut lines = vec![
        format!("# {}", at(env, "identity")),
        String::new(),
        "| | |".into(),
        "|---|---|".into(),
        format!("| Kind | `{}` |", at(env, "kind")),
    ];
    for (label, key) in [("Authority", "authority"), ("Governed by", "governed_by"), ("Proposed by", "proposed_by"), ("Accepted by", "accepted_by")] {
        if let Some(v) = gov.and_then(|g| g.get(key)) {
            lines.push(format!("| {label} | {} |", cell(v)));
        }
    }
    lines.extend(["".into(), "## Declaration".into(), "".into()]);
    if let Some(Value::Map(d)) = leaf.get("declaration") {
        for (k, v) in &d.0 {
            lines.extend(section(k, v));
        }
    }
    lines.join("\n").trim_end().to_string() + "\n"
}

/// One value on one line.
fn inline(v: &Value) -> String {
    match v {
        Value::Map(m) => format!("{{{}}}", m.0.iter().map(|(k, x)| format!("{k}: {}", inline(x))).collect::<Vec<_>>().join(", ")),
        Value::List(l) => format!("[{}]", l.iter().map(inline).collect::<Vec<_>>().join(", ")),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Str(s) => s.clone(),
    }
}

fn cell(v: &Value) -> String {
    inline(v).replace('|', "\\|")
}

/// One declaration field as Markdown.
fn section(name: &str, v: &Value) -> Vec<String> {
    let mut out = vec![format!("### {name}"), String::new()];
    match v {
        Value::List(l) if !l.is_empty() && l.iter().all(|x| matches!(x, Value::Map(_))) => {
            let mut cols: Vec<&str> = vec![];
            for x in l {
                for k in x.map().keys() {
                    if !cols.contains(&k) {
                        cols.push(k);
                    }
                }
            }
            out.push(format!("| {} |", cols.join(" | ")));
            out.push(format!("|{}", "---|".repeat(cols.len())));
            for x in l {
                out.push(format!("| {} |", cols.iter().map(|c| x.get(c).map(cell).unwrap_or_default()).collect::<Vec<_>>().join(" | ")));
            }
        }
        Value::Map(m) if m.0.is_empty() => out.push("none".into()),
        Value::Map(m) => out.extend(m.0.iter().map(|(k, x)| format!("- **{k}**: {}", inline(x)))),
        Value::List(l) if l.is_empty() => out.push("none".into()),
        Value::List(l) => out.push(l.iter().map(|x| format!("`{}`", inline(x))).collect::<Vec<_>>().join(", ")),
        other => out.push(format!("`{}`", inline(other))),
    }
    out.push(String::new());
    out
}
