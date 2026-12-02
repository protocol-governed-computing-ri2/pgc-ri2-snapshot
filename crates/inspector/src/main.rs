//! `inspect`: answer the reads a sealed snapshot declares, to a reader that has standing.
//!
//! `inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <class>] <read> [<input>=<value> ...]`
//! prints the answer in canonical form, or the refusal. `--reads` lists the declared reads. `--show
//! <name>` prints one leaf indented for people. `--serve [--port <n>]` serves the answers as a web
//! page on 127.0.0.1. Every form opens the snapshot only after acceptance checks 1 to 5 pass.
//!
//! **Every read is determined, and leaves a record in the evidence folder** (`access.rs`). The
//! claimed profile says how the inspector identifies a reader. Under `operator_token`, `--token`
//! names the operator's token file. Under `declared_by_caller`, `--as` names the reader's class. A
//! reader that shows neither is unidentified. `inspect --new-token <file>` writes a new token.
//!
//! `inspect --release <package>` verifies a release package and writes nothing (`release.rs`).
//! `--trace <identity>` then follows one artifact of its head back to the ledger questions behind it.
//! A stranger checks a release without access to the platform (AI-16), so these need no token.

mod release;
mod web;

use std::path::Path;

use pgc_ri2_snapshot_format::{accept, from_canonical};
use pgc_ri2_snapshot_inspector::access::{self, OPERATOR, UNIDENTIFIED};
use pgc_ri2_snapshot_inspector::{canonical_text, pretty, Inputs, Snapshot};

const USAGE: &str = "usage: inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <class>] <read> [<input>=<value> ...]
       inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <class>] --reads
       inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <class>] --show <leaf-name>
       inspect <snapshot-dir> --evidence <dir> --token <file> --serve [--port <n>]
       inspect --new-token <file>
       inspect --release <package> [--trace <identity>]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args.iter().map(String::as_str).collect::<Vec<_>>()));
}

fn refuse(why: &str) -> i32 {
    println!("refused: {why}");
    1
}

/// How a reader asked to be identified.
#[derive(Default)]
struct Shown<'a> {
    evidence: Option<&'a str>,
    token: Option<&'a str>,
    claimed_class: Option<&'a str>,
}

fn run(a: &[&str]) -> i32 {
    if let ["--new-token", file] = a {
        return match access::new_token(Path::new(file)) {
            Ok(()) => {
                println!("wrote a new operator token to {file}. Only its owner can read it.");
                0
            }
            Err(why) => refuse(&why),
        };
    }
    if let ["--release", package, "--trace", identity] = a {
        return match release::trace(Path::new(package), identity) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(why) => refuse(&format!("release {package}: {why}")),
        };
    }
    if let ["--release", package] = a {
        return match release::verify(Path::new(package)) {
            Ok(line) => {
                println!("{line}");
                0
            }
            Err(why) => refuse(&format!("release {package}: {why}")),
        };
    }
    let [dir, rest @ ..] = a else {
        eprintln!("{USAGE}");
        return 2;
    };
    let mut rest: &[&str] = rest;
    let dir = Path::new(dir);
    let mut shown = Shown::default();
    loop {
        match rest {
            ["--evidence", e, more @ ..] => (shown.evidence, rest) = (Some(*e), more),
            ["--token", t, more @ ..] => (shown.token, rest) = (Some(*t), more),
            ["--as", c, more @ ..] => (shown.claimed_class, rest) = (Some(*c), more),
            _ => break,
        }
    }
    let Some(evidence) = shown.evidence.map(Path::new) else {
        return refuse("every read leaves a record: give --evidence <dir>");
    };
    let snap = match Snapshot::open(dir, Some(evidence)) {
        Ok(s) => s,
        Err(why) => return refuse(&format!("snapshot {}: {why}", dir.display())),
    };
    let (class, token, note) = match identify(&snap, dir, &shown) {
        Ok(found) => found,
        Err(why) => return refuse(&why),
    };
    let refuse_read = |why: String| refuse(&match &note {
        Some(n) => format!("{why} ({n})"),
        None => why,
    });
    match rest {
        ["--reads"] => match snap.determined(&class, evidence, "declared_reads", &Inputs::new(), |s| {
            Ok(s.reads().into_iter().map(|(id, d)| {
                let names = |k: &str| d.get(k).map(|m| m.map().keys().collect::<Vec<_>>().join(", ")).unwrap_or_default();
                format!("{id}\n  inputs: {}\n  answer: {}", names("inputs"), names("answer"))
            }).collect::<Vec<_>>())
        }) {
            Ok(lines) => {
                lines.iter().for_each(|l| println!("{l}"));
                0
            }
            Err(why) => refuse_read(why),
        },
        ["--show", name] => match snap.determined(&class, evidence, &format!("leaf:{name}"), &Inputs::new(), |_| show(dir, name)) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(why) => refuse_read(why),
        },
        ["--serve"] => web::serve(&snap, 7878, token, evidence),
        ["--serve", "--port", p] => match p.parse() {
            Ok(port) => web::serve(&snap, port, token, evidence),
            Err(_) => refuse(&format!("{p} is not a port")),
        },
        [read, inputs @ ..] if !read.starts_with("--") => {
            let mut parsed = Inputs::new();
            for i in inputs {
                let Some((k, v)) = i.split_once('=') else {
                    return refuse(&format!("{i} is not <input>=<value>"));
                };
                parsed.insert(k.to_string(), v.to_string());
            }
            match snap.read_as(&class, evidence, read, &parsed) {
                Ok(answer) => {
                    println!("{}", canonical_text(&answer));
                    0
                }
                Err(why) => refuse_read(why),
            }
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// The reader's class, the operator token when the reader showed a valid one, and a note on why a
/// reader that showed something stays unidentified. The claimed profile decides what counts.
fn identify(snap: &Snapshot, dir: &Path, shown: &Shown) -> Result<(String, Option<String>, Option<String>), String> {
    match snap.identified_by()?.as_str() {
        "operator_token" => {
            let note = shown.claimed_class.map(|c| format!("{} identifies a reader by the operator token, so --as {c} counts for nothing", snap.claimed));
            match shown.token {
                Some(t) => match access::operator_token(dir, Path::new(t)) {
                    Ok(token) => Ok((OPERATOR.into(), Some(token), note)),
                    Err(why) => Ok((UNIDENTIFIED.into(), None, Some(why))),
                },
                None => Ok((UNIDENTIFIED.into(), None, note.or(Some("no --token was given".into())))),
            }
        }
        "declared_by_caller" => Ok((shown.claimed_class.unwrap_or(UNIDENTIFIED).to_string(), None, None)),
        other => Err(format!("{} identifies a reader by {other}, which this inspector cannot do", snap.claimed)),
    }
}

/// One leaf, found by its name, indented for people.
fn show(dir: &Path, name: &str) -> Result<String, String> {
    accept::check(dir)?;
    let leaf = accept::leaf(dir, name)?;
    if leaf.leaf_type == "component" {
        return Ok(format!("{name}: a component of {} bytes, digest {}", leaf.bytes.len(), leaf.digest));
    }
    let value = from_canonical(&leaf.bytes).map_err(|r| r.0)?;
    Ok(format!("# {name}\n# {}  digest {}\n{}", leaf.path.display(), leaf.digest, pretty(&value)))
}
