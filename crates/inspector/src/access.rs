//! Who may read, and the record of each read (SM-13, AI-18, `5b` §11).
//!
//! The snapshot declares who may read. Each `reader` artifact declares one principal, and its
//! `platform_identification` says how the inspector knows it. The claimed profile's
//! `read_surface.readers` names the readers that hold standing. Reaching the inspector gives no
//! standing: a reader on the same host is still unidentified until it shows what its identification asks for.
//!
//! - **The inspector identifies a reader first, then checks its standing.** The principal is a
//!   declared reader, or `unidentified`. Standing comes only from the profile's readers. The reader
//!   `every_caller` stands for everybody, so naming it gives every reader standing.
//! - **The operator token identifies the reader whose credential it is.** It is a file of 64
//!   hex characters that only its owner can read, owned by the account that owns the snapshot.
//!   `inspect --new-token <file>` writes one. A reader identified by a declared name is known
//!   by the name it gives. The inspector knows no reader that has no identification.
//! - **The inspector determines every read before it answers.** It checks the reader's standing
//!   first, then answers. It writes one record of the read or the refusal into the evidence folder,
//!   whatever the outcome, so a read leaves the same kind of evidence as any other determination.
//! - **A read record is about a read.** The inspector leaves read records out of the answer to
//!   "what was determined about this artifact", so asking a question never changes the next answer.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pgc_ri2_snapshot_format::{canonical, canonical_value, digest, Value};

use crate::{map, Inputs, Snapshot};

/// The principal of a reader the inspector identified as no declared actor.
pub const UNIDENTIFIED: &str = "unidentified";

/// The reader that stands for everybody.
const EVERY_CALLER: &str = "every_caller";

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Write a new operator token into `path`, readable by its owner alone. Refuse a path that exists,
/// so a token is never replaced by accident.
pub fn new_token(path: &Path) -> Result<(), String> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).map_err(|e| format!("random bytes: {e}"))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(format!("{token}\n").as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Read the operator token in `path`. The file must be readable by its owner alone, owned by the
/// account that owns the snapshot in `dir`, and hold 64 hex characters.
pub fn operator_token(dir: &Path, path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("token {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("token {}: other accounts can read it, so it identifies no one", path.display()));
    }
    let owner = std::fs::metadata(dir.join("root.json")).map_err(|e| format!("snapshot {}: {e}", dir.display()))?.uid();
    if meta.uid() != owner {
        return Err(format!("token {}: another account owns it than the one that owns the snapshot", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("token {}: {e}", path.display()))?;
    let token = text.trim().to_string();
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)) {
        return Err(format!("token {}: it holds no token. Write one with inspect --new-token <file>", path.display()));
    }
    Ok(token)
}

/// Whether two tokens are equal, compared in time that does not depend on where they differ.
pub fn same_token(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Snapshot {
    fn read_surface(&self) -> Option<&Value> {
        self.artifacts.get(&self.claimed).and_then(|p| p.at(&["declaration", "read_surface"]))
    }

    /// Every declared reader, as (identity, actor word, how the platform knows it): the credential its
    /// identification verifies, or else its method, or nothing for a reader with no identification.
    pub fn actors(&self) -> Vec<(&str, &str, &str)> {
        let of_kind = |kind: &'static str| self.artifacts.iter().filter(move |(_, a)| a.str_at(&["envelope", "kind"]) == Some(kind));
        of_kind("reader").map(|(id, a)| {
            let known_by = of_kind("platform_identification").find(|(_, i)| i.str_at(&["declaration", "identifies"]) == Some(id.as_str()))
                .and_then(|(_, i)| i.str_at(&["declaration", "credential"]).or_else(|| i.str_at(&["declaration", "method"])));
            (id.as_str(), a.str_at(&["declaration", "actor"]).unwrap_or(""), known_by.unwrap_or(""))
        }).collect()
    }

    /// The one declared actor the operator token identifies, or why there is none.
    pub fn token_holder(&self) -> Result<String, String> {
        match self.actors().iter().filter(|(_, _, by)| *by == "operator_token").map(|(id, _, _)| *id).collect::<Vec<_>>()[..] {
            [id] => Ok(id.to_string()),
            [] => Err("no reader is identified by the operator token".into()),
            _ => Err("more than one reader is identified by the operator token".into()),
        }
    }

    /// The declared actor a reader names, when that actor is identified by the name it gives.
    pub fn named_actor(&self, name: &str) -> Option<String> {
        self.actors().iter().find(|(_, actor, by)| *actor == name && *by == "declared_name").map(|(id, _, _)| id.to_string())
    }

    /// The profile field that gives `principal` standing to read, or why nothing does. `principal`
    /// is a declared actor's identity, or `unidentified`.
    pub fn standing(&self, principal: &str) -> Result<String, String> {
        let readers = self.read_surface().and_then(|r| r.get("readers")).map(Value::strs).unwrap_or_default();
        let actors = self.actors();
        let named = |id: &str| actors.iter().any(|(a, actor, _)| *a == id && readers.contains(actor));
        let everyone = readers.contains(&EVERY_CALLER) && actors.iter().any(|(_, actor, _)| *actor == EVERY_CALLER);
        if everyone || named(principal) {
            return Ok(format!("{}#read_surface.readers", self.claimed));
        }
        let list = if readers.is_empty() { "no actor".to_string() } else { readers.join(", ") };
        Err(format!("the reader {principal} has no standing: {} gives standing to {list}", self.claimed))
    }

    /// Determine one read for `principal`: its standing first, then its answer. Write the record of
    /// the read, or of the refusal, into `evidence` either way.
    pub fn read_as(&self, principal: &str, evidence: &Path, read: &str, inputs: &Inputs) -> Result<Value, String> {
        self.determined(principal, evidence, read, inputs, |snap| snap.answer(read, inputs))
    }

    /// Determine a read that is not one declared read, such as the list of declared reads, under the
    /// same standing and with the same record. `subject` names what was read.
    pub fn determined<T>(&self, principal: &str, evidence: &Path, subject: &str, inputs: &Inputs, answer: impl FnOnce(&Self) -> Result<T, String>) -> Result<T, String> {
        let started = Instant::now();
        let standing = self.standing(principal);
        let outcome = match &standing {
            Ok(_) => answer(self),
            Err(why) => Err(why.clone()),
        };
        let record = self.read_record(principal, subject, inputs, &standing, outcome.as_ref().err(), started)?;
        let bytes = canonical(&record).map_err(|r| format!("the read record has no canonical form: {}", r.0))?;
        std::fs::create_dir_all(evidence).map_err(|e| format!("evidence {}: {e}", evidence.display()))?;
        std::fs::write(evidence.join(format!("{}.json", digest(&bytes))), &bytes).map_err(|e| format!("evidence {}: {e}", evidence.display()))?;
        outcome
    }

    fn read_record(&self, principal: &str, subject: &str, inputs: &Inputs, standing: &Result<String, String>, refused: Option<&String>, started: Instant) -> Result<Value, String> {
        let input_map = Value::Map(pgc_ri2_snapshot_format::Map(inputs.iter().map(|(k, v)| (k.clone(), s(v))).collect()));
        let input_ref = format!("{}@{}", digest(&canonical_value(&input_map).map_err(|r| r.0)?), self.identity);
        let authority = |id: &str| self.artifacts.get(id).and_then(|a| a.str_at(&["envelope", "governance", "authority"])).unwrap_or("").to_string();
        let mut closure = vec![map(vec![("element", s(&self.claimed)), ("authority", s(&authority(&self.claimed)))])];
        if self.artifacts.contains_key(subject) {
            closure.push(map(vec![("element", s(subject)), ("authority", s(&authority(subject)))]));
        }
        let rule_standing = format!("{}#read_surface.readers", self.claimed);
        let rule_answer = format!("{subject}#answer");
        let result = |rule: &str, holds: bool| map(vec![("rule", s(rule)), ("result", s(if holds { "holds" } else { "violated" })), ("violations", Value::List(Vec::new()))]);
        let (consequence, results, rules) = match (standing, refused) {
            (Err(_), _) => ("refused_closure_failure", vec![result(&rule_standing, false)], vec![rule_standing]),
            (Ok(_), Some(_)) => ("refused_by_rule", vec![result(&rule_standing, true), result(&rule_answer, false)], vec![rule_standing, rule_answer]),
            (Ok(_), None) => ("admitted", vec![result(&rule_standing, true), result(&rule_answer, true)], vec![rule_standing, rule_answer]),
        };
        // a reader without standing leaves the closure without a prerequisite, and the record names it (EN-8)
        let missing = standing.as_ref().err().map(|why| ("missing", map(vec![("prerequisite", s(&format!("{}#read_surface.readers", self.claimed))), ("basis", s(why))])));
        Ok(map(vec![
            ("determinative", map(vec![
                ("record_type", s("read")),
                ("consequence", s(consequence)),
                ("governing_ref", s(&self.claimed)),
                ("subject_ref", s(subject)),
                ("input_ref", s(&input_ref)),
                ("closure", Value::List(closure)),
                ("rules_supplied", Value::List(rules.iter().map(|r| s(r)).collect())),
                ("results", Value::List(results)),
                ("resulting_state", s(if consequence == "admitted" { "answered_nothing_changed" } else { "nothing_proceeded" })),
                ("captured_inputs", Value::List(Vec::new())),
                ("principal", s(principal)),
                ("standing_ref", s(standing.as_deref().unwrap_or("none"))),
            ].into_iter().chain(missing).collect())),
            ("observational", map(vec![
                ("occurred_at", s(&now_utc())),
                ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
                ("node", s("local")),
                ("recorder", s("inspector")),
            ])),
        ]))
    }
}

/// The time now, in UTC, to the millisecond, so two reads in one second leave two records.
fn now_utc() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (now.as_secs() as i64, now.subsec_millis());
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}
